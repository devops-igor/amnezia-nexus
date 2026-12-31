//go:build integration

package database

import (
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncEffectsBatchDeletesFreezeEveryIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(*DB, string) error
	}{
		{"client", func(d *DB, _ string) error {
			_, err := d.DeleteConnectionByClientID(t.Context(), "batch-public", 0)
			return err
		}},
		{"user-connections", func(d *DB, u string) error { _, err := d.DeleteConnectionsByUserID(t.Context(), u); return err }},
		{"user", func(d *DB, u string) error { _, err := d.DeleteUser(t.Context(), u); return err }},
		{"server", func(d *DB, _ string) error { _, err := d.DeleteConnectionsByServerID(t.Context(), 0); return err }},
		{"protocol", func(d *DB, _ string) error {
			_, err := d.DeleteConnectionsByServerAndProtocol(t.Context(), 0, "awg")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, o, u, original, _ := effectsFixture(t)
			if _, err := d.UpdateConnection(t.Context(), original, map[string]any{"client_id": "batch-public"}); err != nil {
				t.Fatal(err)
			}
			if _, err := d.CreateConnection(t.Context(), &models.UserConnection{UserID: u, Protocol: "awg", ClientID: "batch-public", ClientParams: map[string]any{"assigned_ip": "192.0.2.3"}}); err != nil {
				t.Fatal(err)
			}
			ctx, grant := d.BeginPeerRuntimeChange(t.Context())
			defer grant.Release()
			if _, err := d.ToggleConnection(ctx, original, true); err != nil {
				t.Fatal(err)
			}
			if err := tc.remove(d, u); err != nil {
				t.Fatal(err)
			}
			effectsWant(t, grant, PeerSyncResultSuperseded)
			if got := o.Snapshot(d.PeerAuthorityRevision()); len(got) != 0 {
				t.Fatal("unscoped delete allocated receipt", got)
			}
			rows, err := d.GetConnectionsByUserID(t.Context(), u)
			if err != nil || len(rows) != 0 {
				t.Fatalf("durable rows: %v %v", rows, err)
			}
		})
	}
	// Scoped client batches bind both exact old identities despite sharing a key.
	d, o, u, c, _ := effectsFixture(t)
	stored, err := d.GetConnection(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateConnection(t.Context(), &models.UserConnection{UserID: u, Protocol: "awg", ClientID: stored.ClientID, ClientParams: map[string]any{"assigned_ip": "192.0.2.3"}}); err != nil {
		t.Fatal(err)
	}
	ctx, removed := d.BeginPeerRuntimeChange(t.Context())
	defer removed.Release()
	if ok, err := d.DeleteConnectionByClientID(ctx, stored.ClientID, 0); err != nil || !ok {
		t.Fatal(ok, err)
	}
	members := o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 2 || members[0].Target.ConnectionID == members[1].Target.ConnectionID {
		t.Fatalf("batch identities: %+v", members)
	}
	for _, m := range members {
		if m.Target.Kind != PeerSyncEffectAbsent {
			t.Fatal(m)
		}
	}
	if ok, err := d.DeleteConnection(ctx, "missing"); err != nil || ok {
		t.Fatal(ok, err)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, removed, PeerSyncResultConfirmed)
}

func TestPeerSyncEffectsQuarantineProjectionCapturesRetainedAddress(t *testing.T) {
	d, o, _, c, _ := effectsFixture(t)
	if _, err := d.UpdateConnection(t.Context(), c, map[string]any{
		"client_id": "quarantine-public",
		"client_params": map[string]any{
			"config_regeneration_required": true,
			"quarantined_ip_collision":     "192.0.2.9",
		},
	}); err != nil {
		t.Fatal(err)
	}
	projections, err := d.readPeerSyncProjections(t.Context(), "c.id = ?", c)
	if err != nil || len(projections) != 1 || projections[0].target.Kind != PeerSyncEffectInvalid ||
		projections[0].target.AssignedIP != "192.0.2.9" {
		t.Fatalf("projection lost the retained quarantine address: %+v err=%v", projections, err)
	}
	ctx, removed := d.BeginPeerRuntimeChange(t.Context())
	defer removed.Release()
	if ok, err := d.DeleteConnection(ctx, c); err != nil || !ok {
		t.Fatal(ok, err)
	}
	members := o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 1 || members[0].Target.Kind != PeerSyncEffectAbsent ||
		members[0].Target.AssignedIP != "192.0.2.9" || members[0].Target.ConnectionID != c {
		t.Fatalf("retired quarantine obligation lost its address: %+v", members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, removed, PeerSyncResultConfirmed)
}

func TestPeerSyncEffectsNoEffectAndSQLFailure(t *testing.T) {
	d, o, u, c, _ := effectsFixture(t)
	ctx, quiet := d.BeginPeerRuntimeChange(t.Context())
	defer quiet.Release()
	if _, err := d.UpdateConnection(ctx, c, map[string]any{"name": "metadata"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateUser(ctx, u, map[string]any{"password_hash": "synthetic-hash"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ToggleConnection(ctx, "missing", false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateConnection(ctx, &models.UserConnection{UserID: u, Protocol: "vless", ClientID: "remote-public"}); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, quiet, PeerSyncResultNoEffect)
	ctx, failed := d.BeginPeerRuntimeChange(t.Context())
	defer failed.Release()
	before := d.PeerAuthorityRevision()
	if _, err := d.UpdateConnection(ctx, c, map[string]any{"client_id": "new-public", "unknown_column": true}); err == nil || errors.Is(err, ErrPeerRuntimeSync) {
		t.Fatalf("lost SQL error: %v", err)
	}
	if d.PeerAuthorityRevision() != before || len(o.Snapshot(before)) != 0 {
		t.Fatal("failed SQL bound effect")
	}
	// Admission is finished on errors, so a legal followup remains possible.
	if _, err := d.UpdateUser(ctx, u, map[string]any{"description": "metadata"}); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, failed, PeerSyncResultNoEffect)
	ctx, absent := d.BeginPeerRuntimeChange(t.Context())
	defer absent.Release()
	if _, err := d.ToggleConnection(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	members := o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 1 || members[0].Target.Kind != PeerSyncEffectAbsent {
		t.Fatal(members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	effectsWant(t, absent, PeerSyncResultConfirmed)
}

func TestPeerSyncEffectsQuietUnlimitedAndOtherUserCrossing(t *testing.T) {
	d, o, u, c, kicks := effectsFixture(t)
	ctx, grant := d.BeginPeerRuntimeChange(t.Context())
	defer grant.Release()
	if _, err := d.UpdateUser(ctx, u, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	before, wakes := d.PeerAuthorityRevision(), kicks.Load()
	if _, err := d.AddUserTraffic(t.Context(), u, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	if d.PeerAuthorityRevision() != before || kicks.Load() != wakes {
		t.Fatal("unlimited accounting recorded authority")
	}
	other, _ := authorityFixture(t, d, "other-effects")
	if _, err := d.UpdateUser(t.Context(), other, map[string]any{"traffic_limit": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddUserTraffic(t.Context(), other, 1, 0); err != nil {
		t.Fatal(err)
	}
	members := o.Snapshot(d.PeerAuthorityRevision())
	if len(members) != 1 || members[0].Target.ConnectionID != c {
		t.Fatal("other user's crossing chose result", members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultConfirmed)
	if _, err := d.UpdateUser(t.Context(), u, map[string]any{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, grant, PeerSyncResultConfirmed)
}

func TestPeerSyncEffectsFailedPostReadCannotBecomeNoEffect(t *testing.T) {
	d, o, u, c, _ := effectsFixture(t)
	ctx, old := d.BeginPeerRuntimeChange(t.Context())
	defer old.Release()
	if _, err := d.ToggleConnection(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	ctx, changed := d.BeginPeerRuntimeChange(t.Context())
	defer changed.Release()
	// Inject a real scan failure after the atomic write, not a fake returned
	// error. SQLite's dynamic type is legal here but cannot decode as a bool.
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		return d.capturePeerSyncWrite(ctx, "c.id = ?", []any{c}, func() (peerSyncWrite, error) {
			_, err := d.sqlDB.ExecContext(ctx, "UPDATE users SET enabled = 'not-a-bool' WHERE id = ?", u)
			return peerSyncWrite{keys: []PeerAuthorityKey{{UserID: u}}, notify: true}, err
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	effectsWant(t, old, PeerSyncResultFailed)
	members := o.Snapshot(d.PeerAuthorityRevision())
	unknown := false
	for _, m := range members {
		unknown = unknown || m.Target.Kind == PeerSyncEffectUnknown
	}
	if !unknown {
		t.Fatalf("failed post-read lost explicit unknown: %+v", members)
	}
	receiptSettle(o, d.PeerAuthorityRevision(), PeerSyncResultFailed)
	effectsWant(t, changed, PeerSyncResultFailed)
	var stored string
	if err := d.sqlDB.QueryRowContext(t.Context(), "SELECT enabled FROM users WHERE id = ?", u).Scan(&stored); err != nil || stored != "not-a-bool" {
		t.Fatal("committed statement lost/replayed", stored, err)
	}
}

func TestPeerSyncEffectsCompatibleRestatementAndCollisionABA(t *testing.T) {
	d, o, u, c, _ := effectsFixture(t)
	ctx, first := d.BeginPeerRuntimeChange(t.Context())
	defer first.Release()
	if _, err := d.ToggleConnection(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	ctx, second := d.BeginPeerRuntimeChange(t.Context())
	defer second.Release()
	if _, err := d.ToggleConnection(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	if len(o.Snapshot(d.PeerAuthorityRevision())) != 2 {
		t.Fatal("compatible repeat superseded")
	}
	collision, err := d.CreateConnection(t.Context(), &models.UserConnection{UserID: u, Protocol: "awg", ClientID: "different-public", ClientParams: map[string]any{"assigned_ip": "192.0.2.2"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteConnection(t.Context(), collision); err != nil {
		t.Fatal(err)
	}
	effectsWant(t, first, PeerSyncResultSuperseded)
	effectsWant(t, second, PeerSyncResultSuperseded)
}

func TestPeerSyncEffectsConnectionAccessInputForms(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params any
		want   bool
	}{
		{"map-any", map[string]any{"disabled": true}, true},
		{"map-string", map[string]string{"assigned_ip": "192.0.2.2"}, true},
		{"json", `{"config_regeneration_required":true}`, true},
		{"malformed", `{`, true},
		{"metadata-map", map[string]any{"label": "metadata"}, false},
		{"metadata-json", `{"label":"metadata"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := connectionRequestsAccess(map[string]any{"client_params": tc.params}); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
