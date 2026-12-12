//go:build integration

package database

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncEffectsAssignedIPShape(t *testing.T) {
	for _, tc := range []struct {
		name    string
		params  map[string]any
		kind    PeerSyncEffectKind
		present bool
	}{
		{"absent", nil, PeerSyncEffectUnknown, false},
		{"empty", map[string]any{"assigned_ip": ""}, PeerSyncEffectUnknown, false},
		{"number", map[string]any{"assigned_ip": 42}, PeerSyncEffectInvalid, true},
		{"object", map[string]any{"assigned_ip": map[string]any{"private_key": "synthetic-not-retained"}}, PeerSyncEffectInvalid, true},
		{"array", map[string]any{"assigned_ip": []any{}}, PeerSyncEffectInvalid, true},
		{"boolean", map[string]any{"assigned_ip": false}, PeerSyncEffectInvalid, true},
		{"null", map[string]any{"assigned_ip": nil}, PeerSyncEffectInvalid, true},
		{"malformed", map[string]any{"assigned_ip": "not-an-address"}, PeerSyncEffectInvalid, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, enabled := range []bool{true, false} {
				for _, key := range []string{"", "public"} {
					c := models.UserConnection{ID: "row", UserID: "user", ClientID: key, Protocol: "awg", ClientParams: tc.params}
					target, present := PeerSyncConnectionTarget(models.User{Enabled: enabled}, c, time.Now())
					wantKind, wantPresent := tc.kind, tc.present
					if key != "" {
						wantKind, wantPresent = PeerSyncEffectInvalid, true
					}
					if present != wantPresent || target.Kind != wantKind || target.AssignedIP != "" {
						t.Fatalf("enabled=%v key-present=%v: present=%v target=%+v", enabled, key != "", present, target)
					}
				}
			}
		})
	}
}

func TestPeerSyncEffectsMalformedCreateAndUserToggle(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"number", 42}, {"object", map[string]any{"private_key": "synthetic-not-retained"}},
		{"array", []any{}}, {"boolean", false}, {"null", nil}, {"malformed-text", "not-an-address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := setupTestDB(t)
			u, err := d.CreateUser(t.Context(), &models.User{Username: "shape-user", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			o := receiptObserver(t, d)
			ctx, created := d.BeginPeerRuntimeChange(t.Context())
			defer created.Release()
			id, err := d.CreateConnection(ctx, &models.UserConnection{UserID: u, Protocol: "awg", ClientParams: map[string]any{"assigned_ip": tc.value}})
			if err != nil {
				t.Fatal(err)
			}
			assertInvalid := func(r *PeerSyncReceipt) {
				t.Helper()
				stored, err := d.GetConnection(t.Context(), id)
				if err != nil || stored == nil {
					t.Fatal("missing durable row", err)
				}
				user, err := d.GetUserByID(t.Context(), u)
				if err != nil || user == nil {
					t.Fatal("missing user", err)
				}
				target, present := PeerSyncConnectionTarget(*user, *stored, time.Now())
				members := o.Snapshot(d.PeerAuthorityRevision())
				if !present || target.Kind != PeerSyncEffectInvalid || len(members) != 1 || members[0].Target != target {
					t.Fatalf("invalid shape lost: pure=%+v present=%v members=%+v", target, present, members)
				}
				receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultFailed)
				effectsWant(t, r, PeerSyncResultFailed)
			}
			assertInvalid(created)
			for _, enabled := range []bool{false, true} {
				ctx, toggled := d.BeginPeerRuntimeChange(t.Context())
				defer toggled.Release()
				if _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": enabled}); err != nil {
					t.Fatal(err)
				}
				assertInvalid(toggled)
			}
			if len(d.peerSync.pending) != 0 || len(d.peerSync.publications) != 0 || len(d.peerSync.dispatches) != 0 {
				t.Fatal("retained observation")
			}
		})
	}
}

func TestPeerSyncEffectsBlankCreateAndUserToggle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params map[string]any
	}{
		{"absent", nil}, {"empty-text", map[string]any{"assigned_ip": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := setupTestDB(t)
			u, err := d.CreateUser(t.Context(), &models.User{Username: "blank-user", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			o := receiptObserver(t, d)
			ctx, r := d.BeginPeerRuntimeChange(t.Context())
			defer r.Release()
			id, err := d.CreateConnection(ctx, &models.UserConnection{UserID: u, Protocol: "awg", ClientParams: tc.params})
			if err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{false, true} {
				if _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": enabled}); err != nil {
					t.Fatal(err)
				}
			}
			stored, err := d.GetConnection(t.Context(), id)
			if err != nil || stored == nil {
				t.Fatal("blank durable row lost", err)
			}
			if len(o.Snapshot(d.PeerAuthorityRevision())) != 0 || r.pinned {
				t.Fatal("blank write allocated obligation or pinned scope")
			}
			effectsWant(t, r, PeerSyncResultNoEffect)
		})
	}
}

func TestPeerSyncEffectsAdmissionAcrossSQL(t *testing.T) {
	d, old, u, c, _ := effectsFixture(t)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		p, err := d.commitPeerRuntimeChange(ctx, func() (peerSyncWrite, error) {
			close(entered)
			<-resume // admitted under G; SQL and binding have not run
			return d.capturePeerSyncWrite(ctx, "c.id = ?", []any{c}, func() (peerSyncWrite, error) {
				_, err := d.sqlDB.ExecContext(ctx, "UPDATE user_connections SET name = ? WHERE id = ?", "committed-after-retire", c)
				return peerSyncWrite{keys: []PeerAuthorityKey{{UserID: u, ConnectionID: c}}}, err
			})
		})
		if err == nil {
			p.Publish()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not enter")
	}
	old.Retire()
	fresh := receiptObserver(t, d)
	close(resume)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not finish")
	}
	stored, err := d.GetConnection(context.Background(), c)
	if err != nil || stored == nil || stored.Name != "committed-after-retire" {
		t.Fatal("SQL did not commit", err)
	}
	receiptSettle(fresh, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, r, PeerSyncResultUnavailable)
	if len(fresh.Snapshot(d.PeerAuthorityRevision())) != 0 || len(d.peerSync.pending) != 0 {
		t.Fatal("replacement adopted old SQL")
	}
}
