//go:build integration

package database

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func effectsFixture(t *testing.T) (*DB, *PeerSyncObserver, string, string, *atomic.Int32) {
	t.Helper()
	d, _ := setupTestDB(t)
	u, c := authorityFixture(t, d, "effects-user")
	if _, err := d.UpdateConnection(t.Context(), c, map[string]any{"client_params": map[string]any{"assigned_ip": "192.0.2.2"}}); err != nil {
		t.Fatal(err)
	}
	kicks := new(atomic.Int32)
	o, err := d.AttachPeerRuntimeSync(func() bool { kicks.Add(1); return true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Retire)
	return d, o, u, c, kicks
}

func effectsWant(t *testing.T, r *PeerSyncReceipt, kind PeerSyncResultKind) {
	t.Helper()
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	receiptWant(t, r, kind)
}

func TestPeerSyncEffectsClassification(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	for _, tc := range []struct {
		name    string
		user    models.User
		params  map[string]any
		key     string
		server  int64
		kind    PeerSyncEffectKind
		present bool
	}{
		{"present", models.User{Enabled: true}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectPresent, true},
		{"blank", models.User{Enabled: true}, nil, "", 0, PeerSyncEffectUnknown, false},
		{"partial-key", models.User{Enabled: true}, nil, "public", 0, PeerSyncEffectInvalid, true},
		{"partial-ip", models.User{Enabled: true}, map[string]any{"assigned_ip": "192.0.2.2"}, "", 0, PeerSyncEffectInvalid, true},
		{"malformed-ip", models.User{Enabled: true}, map[string]any{"assigned_ip": "invalid"}, "public", 0, PeerSyncEffectInvalid, true},
		{"remote", models.User{Enabled: true}, nil, "public", 1, PeerSyncEffectUnknown, false},
		{"disabled-user", models.User{}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectAbsent, true},
		{"expired", models.User{Enabled: true, ExpiresAt: &past}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectAbsent, true},
		{"expiration-date", models.User{Enabled: true, ExpirationDate: &past}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectAbsent, true},
		{"quota", models.User{Enabled: true, TrafficLimit: 5, TrafficUsed: 5}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectAbsent, true},
		{"disabled-row", models.User{Enabled: true}, map[string]any{"assigned_ip": "192.0.2.2", "disabled": true}, "public", 0, PeerSyncEffectAbsent, true},
		{"regeneration", models.User{Enabled: true}, map[string]any{"assigned_ip": "192.0.2.2", "config_regeneration_required": true}, "public", 0, PeerSyncEffectAbsent, true},
		{"collision", models.User{Enabled: true}, map[string]any{"assigned_ip": "192.0.2.2", "quarantined_ip_collision": false}, "public", 0, PeerSyncEffectAbsent, true},
		{"future", models.User{Enabled: true, ExpiresAt: &future}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectPresent, true},
		{"exact-expiration", models.User{Enabled: true, ExpiresAt: &now}, map[string]any{"assigned_ip": "192.0.2.2"}, "public", 0, PeerSyncEffectPresent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := models.UserConnection{ID: "connection", UserID: "user", Protocol: "awg", ServerID: tc.server, ClientID: tc.key, ClientParams: tc.params}
			target, present := PeerSyncConnectionTarget(tc.user, c, now)
			if present != tc.present || target.Kind != tc.kind {
				t.Fatalf("target=%+v present=%v", target, present)
			}
		})
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[peerSyncProjection](), reflect.TypeFor[PeerSyncTarget]()} {
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if field.Type == reflect.TypeFor[models.User]() || field.Type == reflect.TypeFor[models.UserConnection]() || field.Type.Kind() == reflect.Map {
				t.Fatalf("projection retains broad data: %v", field)
			}
		}
	}
}

func TestPeerSyncEffectsManagedAdmissions(t *testing.T) {
	d, _, u, c, _ := effectsFixture(t)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	effectsWant(t, r, PeerSyncResultNoEffect)
	for _, tc := range []struct {
		name  string
		write func() error
	}{
		{"create", func() error {
			_, err := d.CreateConnection(ctx, &models.UserConnection{UserID: u, Protocol: "awg"})
			return err
		}},
		{"metadata", func() error { _, err := d.UpdateConnection(ctx, c, map[string]any{"name": "changed"}); return err }},
		{"empty", func() error { _, err := d.UpdateConnection(ctx, c, nil); return err }},
		{"delete-miss", func() error { _, err := d.DeleteConnection(ctx, "missing"); return err }},
		{"client-miss", func() error { _, err := d.DeleteConnectionByClientID(ctx, "missing", 0); return err }},
		{"user-connections-miss", func() error { _, err := d.DeleteConnectionsByUserID(ctx, "missing"); return err }},
		{"user-metadata", func() error { _, err := d.UpdateUser(ctx, u, map[string]any{"description": "changed"}); return err }},
		{"user-bump", func() error { _, _, err := d.UpdateUserAndBumpSession(ctx, u, nil); return err }},
		{"user-delete-miss", func() error { _, err := d.DeleteUser(ctx, "missing"); return err }},
		{"toggle-miss", func() error { _, err := d.ToggleConnection(ctx, "missing", true); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.write(); !errors.Is(err, ErrPeerRuntimeSync) {
				t.Fatalf("admitted sealed scope: %v", err)
			}
		})
	}
	stored, err := d.GetConnection(t.Context(), c)
	if err != nil || stored == nil || stored.Name == "changed" {
		t.Fatalf("sealed write reached SQL: %+v %v", stored, err)
	}
}

func TestPeerSyncEffectsCompoundAndDisplacedIdentity(t *testing.T) {
	d, o, u, _, _ := effectsFixture(t)
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	id, err := d.CreateConnection(ctx, &models.UserConnection{UserID: u, Protocol: "awg"})
	if err != nil {
		t.Fatal(err)
	}
	if got := o.Snapshot(d.PeerAuthorityRevision()); len(got) != 0 {
		t.Fatal("blank insert bound", got)
	}
	params := map[string]any{"assigned_ip": "192.0.2.3", "private_key": "synthetic-not-retained"}
	if _, err = d.UpdateConnection(ctx, id, map[string]any{"client_id": "public-compound", "client_params": params}); err != nil {
		t.Fatal(err)
	}
	members := o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 1 || members[0].Target.Kind != PeerSyncEffectPresent {
		t.Fatalf("grant: %+v", members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultRefused)
	if _, terminal := r.Result(); terminal {
		t.Fatal("open compound completed")
	}
	if _, err = d.UpdateConnection(ctx, id, map[string]any{"client_id": "replacement-public", "client_params": map[string]any{"assigned_ip": "192.0.2.4"}}); err != nil {
		t.Fatal(err)
	}
	members = o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 2 || members[0].Target.Kind != PeerSyncEffectAbsent || members[0].Target.AssignedIP != "192.0.2.3" || members[1].Target.Kind != PeerSyncEffectPresent {
		t.Fatalf("displacement: %+v", members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, r, PeerSyncResultRefused)
	if len(d.peerSync.pending) != 0 || len(d.peerSync.dispatches) != 0 || len(d.peerSync.publications) != 0 {
		t.Fatal("retained ownership")
	}
}

func TestPeerSyncEffectsSemanticSupersessionAndTraffic(t *testing.T) {
	d, o, u, c, kicks := effectsFixture(t)
	if _, err := d.UpdateUser(t.Context(), u, map[string]any{"traffic_limit": 100}); err != nil {
		t.Fatal(err)
	}
	ctx, r := d.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	if _, err := d.ToggleConnection(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	before, wakes := d.PeerAuthorityRevision(), kicks.Load()
	if _, err := d.AddUserTraffic(t.Context(), u, 20, 10); err != nil {
		t.Fatal(err)
	}
	if d.PeerAuthorityRevision() != before || kicks.Load() != wakes || len(o.Snapshot(before)) != 1 {
		t.Fatal("quiet traffic changed obligation/revision/wake")
	}
	if _, err := d.CreateConnection(t.Context(), &models.UserConnection{UserID: u, Protocol: "awg", ClientID: "sibling-public", ClientParams: map[string]any{"assigned_ip": "192.0.2.5"}}); err != nil {
		t.Fatal(err)
	}
	if len(o.Snapshot(d.PeerAuthorityRevision())) != 1 {
		t.Fatal("sibling superseded grant")
	}
	if _, err := d.AddUserTraffic(t.Context(), u, 70, 0); err != nil {
		t.Fatal(err)
	}
	if d.PeerAuthorityRevision() <= before || len(o.Snapshot(d.PeerAuthorityRevision())) != 0 {
		t.Fatal("crossing did not supersede")
	}
	if _, err := d.AddUserTraffic(t.Context(), u, -1, 0); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, r, PeerSyncResultSuperseded)
	ctx, repeat := d.BeginPeerRuntimeChange(t.Context())
	defer repeat.Release()
	if _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if len(o.Snapshot(d.PeerAuthorityRevision())) != 2 {
		t.Fatal("user access restatement omitted rows")
	}
	if _, err := d.UpdateUser(t.Context(), u, map[string]any{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateUser(t.Context(), u, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, repeat, PeerSyncResultSuperseded)
}

func TestPeerSyncEffectsActualDispatchFencesRestore(t *testing.T) {
	d, o, u, c, kicks := effectsFixture(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	detach := d.SubscribePeerRevokes(funcBackedRecorder(func(context.Context, PeerRevokeEvent) { close(entered); <-resume }))
	defer detach()
	ctx, disabled := d.BeginPeerRuntimeChange(t.Context())
	defer disabled.Release()
	done := make(chan error, 1)
	go func() { _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": false}); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatch not reached")
	}
	// Authority is released while the real dispatcher is held. An abandoned
	// disable cannot erase its still-executing user-wide revoke token.
	disabled.Release()
	ctx, restored := d.BeginPeerRuntimeChange(t.Context())
	defer restored.Release()
	if _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if len(o.Snapshot(d.PeerAuthorityRevision())) != 0 {
		t.Fatal("restore certified before older dispatch")
	}
	stored, err := d.GetConnection(t.Context(), c)
	if err != nil || stored == nil {
		t.Fatal("lost durable restore", err)
	}
	before := kicks.Load()
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if kicks.Load() <= before || len(o.Snapshot(d.PeerAuthorityRevision())) != 1 {
		t.Fatal("dispatch completion did not rearm restore")
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, restored, PeerSyncResultConfirmed)
	effectsWant(t, disabled, PeerSyncResultReleased)
	if len(d.peerSync.dispatches) != 0 {
		t.Fatal("dispatch leaked")
	}
}
