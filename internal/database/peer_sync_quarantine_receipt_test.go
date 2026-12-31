package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncQuarantineCollisionValue(t *testing.T) {
	if got := quarantineCollisionValue("192.0.2.9"); got != "192.0.2.9" {
		t.Fatalf("canonical collision value = %v", got)
	}
	for _, input := range []string{"", "not-an-address", "2001:db8::1"} {
		if got := quarantineCollisionValue(input); got != true {
			t.Fatalf("non-IPv4 collision input %q became %v, want presence marker", input, got)
		}
	}
}

func TestPeerSyncQuarantineRetainsRecordedAddress(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	user := models.User{Enabled: true}
	for _, tc := range []struct {
		name    string
		key     string
		params  map[string]any
		present bool
		kind    PeerSyncEffectKind
		ip      string
	}{
		{
			name: "supported quarantine keeps the retained collision address", key: "public",
			params:  map[string]any{"config_regeneration_required": true, "quarantined_ip_collision": "192.0.2.9"},
			present: true, kind: PeerSyncEffectInvalid, ip: "192.0.2.9",
		},
		{
			name: "partial row without quarantine evidence stays addressless", key: "public",
			params:  nil,
			present: true, kind: PeerSyncEffectInvalid, ip: "",
		},
		{
			name: "quarantine without regeneration flag is not supported evidence", key: "public",
			params:  map[string]any{"quarantined_ip_collision": "192.0.2.9"},
			present: true, kind: PeerSyncEffectInvalid, ip: "",
		},
		{
			name: "quarantine with malformed collision text stays addressless", key: "public",
			params:  map[string]any{"config_regeneration_required": true, "quarantined_ip_collision": "not-an-address"},
			present: true, kind: PeerSyncEffectInvalid, ip: "",
		},
		{
			name: "quarantine with non-IPv4 collision text stays addressless", key: "public",
			params:  map[string]any{"config_regeneration_required": true, "quarantined_ip_collision": "2001:db8::1"},
			present: true, kind: PeerSyncEffectInvalid, ip: "",
		},
		{
			name: "retired keypair quarantine has no portal identity left", key: "",
			params:  map[string]any{"config_regeneration_required": true, "quarantined_ip_collision": "192.0.2.9"},
			present: false,
		},
		{
			name: "quarantine flags on a row that still holds an address keep that address", key: "public",
			params: map[string]any{
				"assigned_ip": "192.0.2.2", "config_regeneration_required": true, "quarantined_ip_collision": "192.0.2.9",
			},
			present: true, kind: PeerSyncEffectAbsent, ip: "192.0.2.2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := models.UserConnection{ID: "connection", UserID: "user", Protocol: "awg", ClientID: tc.key, ClientParams: tc.params}
			target, present := PeerSyncConnectionTarget(user, c, now)
			if present != tc.present || (present && (target.Kind != tc.kind || target.AssignedIP != tc.ip)) {
				t.Fatalf("present=%v target=%+v, want present=%v kind=%v ip=%q", present, target, tc.present, tc.kind, tc.ip)
			}
		})
	}
}

func TestPeerSyncPresentGrantRequirement(t *testing.T) {
	absentTarget := PeerSyncTarget{UserID: "user", ConnectionID: "grant-conn", PeerPublicKey: "public-grant",
		AssignedIP: "192.0.2.1", Kind: PeerSyncEffectAbsent}
	presentTarget := receiptTarget("grant-conn")

	t.Run("satisfied absence is not grant success", func(t *testing.T) {
		d := new(DB)
		o := receiptObserver(t, d)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		r.RequirePresentGrant("grant-conn")
		d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, absentTarget))
		if err := r.Seal(); err != nil {
			t.Fatal(err)
		}
		receiptSettle(o, 1, PeerSyncResultConfirmed)
		receiptWant(t, r, PeerSyncResultSuperseded)
	})
	t.Run("confirmed own Present grant succeeds", func(t *testing.T) {
		d := new(DB)
		o := receiptObserver(t, d)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		r.RequirePresentGrant("grant-conn")
		d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, presentTarget))
		if err := r.Seal(); err != nil {
			t.Fatal(err)
		}
		receiptSettle(o, 1, PeerSyncResultConfirmed)
		receiptWant(t, r, PeerSyncResultConfirmed)
		r.RequirePresentGrant("late")
		r.RequirePresentGrant("")
		receiptWant(t, r, PeerSyncResultConfirmed)
	})
	(*PeerSyncReceipt)(nil).RequirePresentGrant("ignored")
	t.Run("refused own Present grant keeps its refusal", func(t *testing.T) {
		d := new(DB)
		o := receiptObserver(t, d)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		r.RequirePresentGrant("grant-conn")
		d.publishPeerSyncTargets(receiptBind(t, d, ctx, 1, presentTarget))
		if err := r.Seal(); err != nil {
			t.Fatal(err)
		}
		receiptSettle(o, 1, PeerSyncResultRefused)
		receiptWant(t, r, PeerSyncResultRefused)
	})
	t.Run("confirmation-required operation with no Present member fails", func(t *testing.T) {
		d := new(DB)
		o := receiptObserver(t, d)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		r.RequirePresentGrant("grant-conn")
		writer, err := d.admitPeerSyncWrite(ctx)
		if err != nil {
			t.Fatal(err)
		}
		d.finishPeerSyncWrite(writer)
		if err := r.Seal(); err != nil {
			t.Fatal(err)
		}
		receiptWant(t, r, PeerSyncResultSuperseded)
		if len(o.Snapshot(1)) != 0 {
			t.Fatal("no-member operation manufactured an obligation")
		}
	})
	t.Run("management-only mode keeps no-observer behavior", func(t *testing.T) {
		d := new(DB)
		ctx, r := d.BeginPeerRuntimeChange(t.Context())
		defer r.Release()
		r.RequirePresentGrant("grant-conn")
		receiptBind(t, d, ctx, 1, presentTarget)
		if err := r.Seal(); err != nil {
			t.Fatal(err)
		}
		receiptWant(t, r, PeerSyncResultNoEffect)
	})
}

func TestPeerSyncWithoutScopeKeepsCancellationAndValues(t *testing.T) {
	type otherKey struct{}
	d := new(DB)
	parent, cancel := context.WithDeadline(context.WithValue(t.Context(), otherKey{}, "kept"), time.Now().Add(time.Minute))
	defer cancel()
	ctx, r := d.BeginPeerRuntimeChange(parent)
	defer r.Release()

	stripped := WithoutPeerRuntimeScope(ctx)
	if stripped.Value(peerSyncScopeKey{}) != nil {
		t.Fatal("maintenance context retained the operation scope")
	}
	if ctx.Value(peerSyncScopeKey{}) == nil {
		t.Fatal("original context lost its own scope")
	}
	if stripped.Value(otherKey{}) != "kept" {
		t.Fatal("maintenance context dropped an ordinary value")
	}
	if _, ok := stripped.Deadline(); !ok {
		t.Fatal("maintenance context dropped the deadline")
	}
	receipt, err := d.admitPeerSyncWrite(stripped)
	if err != nil || receipt != nil {
		t.Fatalf("maintenance write kept receipt ownership: receipt=%v err=%v", receipt, err)
	}
	if same := WithoutPeerRuntimeScope(parent); same != parent {
		t.Fatal("an unscoped context was needlessly wrapped")
	}
	cancel()
	if !errors.Is(stripped.Err(), context.Canceled) {
		t.Fatalf("maintenance context lost cancellation: %v", stripped.Err())
	}
	select {
	case <-stripped.Done():
	default:
		t.Fatal("maintenance context done channel did not close")
	}
}
