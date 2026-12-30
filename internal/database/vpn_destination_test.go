package database

import (
	"errors"
	"testing"
	"time"
)

func targetDestination(f *moveFixture) MigrationDestination {
	return MigrationDestination{TunnelID: f.targetID, ServerID: f.targetSrv}
}

func execSQL(t *testing.T, f *moveFixture, query string, args ...any) {
	t.Helper()
	if _, err := f.db.sqlDB.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestCommitPeerAffinityDestinationRefusesBeforePublication(t *testing.T) {
	f := newMoveFixture(t)
	f.markTargetAbsent(t)
	published := false
	err := f.db.CommitPeerAffinityDestination(t.Context(), targetDestination(f), func() { published = true })
	if !errors.Is(err, ErrDestinationProviderAbsent) || published {
		t.Fatalf("marked destination: error=%v published=%t", err, published)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatalf("refused affinity move changed durable backend to %d", got.BackendTunnelID)
	}
	f.clearTargetAbsent(t)
	if err := f.db.CommitPeerAffinityDestination(t.Context(), targetDestination(f), func() { published = true }); err != nil || !published {
		t.Fatalf("cleared destination: error=%v published=%t", err, published)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatal("affinity-only destination rewrote a durable session")
	}
}

func TestCommitPeerAffinityDestinationSerializesPublicationWithInventory(t *testing.T) {
	f := newMoveFixture(t)
	writerDone := make(chan error, 1)
	err := f.db.CommitPeerAffinityDestination(t.Context(), targetDestination(f), func() {
		// Holding exactly the inventory writer's lock proves the ordering
		// without relying on scheduling a competing writer within a delay.
		if f.db.writeMu.TryLock() {
			f.db.writeMu.Unlock()
			t.Error("publication is not serialized with inventory writes")
		}
		go func() {
			writerDone <- f.db.SetServerProviderAbsence(t.Context(), f.targetSrv, time.Now().UTC(), "fixture-account")
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-writerDone; err != nil {
		t.Fatal(err)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatal("affinity-only destination changed the durable session")
	}
}

// The administrative destination policy requires the expected durable row and
// server to exist, be enabled and active, and be unmarked. Each ineligibility is
// a typed pre-publication refusal; an unreadable store is unknown instead.
func TestCommitPeerAffinityDestinationAdministrativePolicy(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(t *testing.T, f *moveFixture)
		refused  bool // ErrDestinationRefused expected
		unknown  bool // any non-refusal error expected
		absent   bool // ErrDestinationProviderAbsent expected
		wantCall bool
	}{
		{
			name:     "eligible destination publishes",
			mutate:   func(*testing.T, *moveFixture) {},
			wantCall: true,
		},
		{
			name: "missing durable row refuses",
			mutate: func(t *testing.T, f *moveFixture) {
				execSQL(t, f, "DELETE FROM backend_tunnels WHERE id = ?", f.targetID)
			},
			refused: true,
		},
		{
			name: "disabled durable row refuses",
			mutate: func(t *testing.T, f *moveFixture) {
				execSQL(t, f, "UPDATE backend_tunnels SET enabled = 0 WHERE id = ?", f.targetID)
			},
			refused: true,
		},
		{
			name: "non-active durable row refuses",
			mutate: func(t *testing.T, f *moveFixture) {
				execSQL(t, f, "UPDATE backend_tunnels SET status = 'degraded' WHERE id = ?", f.targetID)
			},
			refused: true,
		},
		{
			name:    "provider absence stays recognizable",
			mutate:  func(t *testing.T, f *moveFixture) { f.markTargetAbsent(t) },
			absent:  true,
			refused: false,
		},
		{
			name: "changed server refuses",
			mutate: func(t *testing.T, f *moveFixture) {
				execSQL(t, f, "UPDATE backend_tunnels SET server_id = ? WHERE id = ?", f.sourceSrv, f.targetID)
			},
			refused: true,
		},
		{
			name: "unreadable store is unknown",
			mutate: func(t *testing.T, f *moveFixture) {
				if _, err := f.db.sqlDB.ExecContext(t.Context(), "ALTER TABLE servers RENAME COLUMN provider_absent_at TO unavailable_observation"); err != nil {
					t.Fatal(err)
				}
			},
			unknown: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMoveFixture(t)
			tc.mutate(t, f)
			published := false
			err := f.db.CommitPeerAffinityDestination(t.Context(), targetDestination(f), func() { published = true })
			if tc.wantCall {
				if err != nil || !published {
					t.Fatalf("eligible destination: error=%v published=%t", err, published)
				}
				return
			}
			if published {
				t.Fatal("ineligible destination published a hint")
			}
			if tc.absent && !errors.Is(err, ErrDestinationProviderAbsent) {
				t.Fatalf("error=%v, want ErrDestinationProviderAbsent", err)
			}
			if tc.refused && !errors.Is(err, ErrDestinationRefused) {
				t.Fatalf("error=%v, want ErrDestinationRefused", err)
			}
			if tc.unknown && (err == nil || errors.Is(err, ErrDestinationRefused) || errors.Is(err, ErrDestinationProviderAbsent)) {
				t.Fatalf("error=%v, want an unknown read error", err)
			}
			if got := f.session(t); got.BackendTunnelID != f.sourceID {
				t.Fatalf("refused affinity move changed durable backend to %d", got.BackendTunnelID)
			}
		})
	}
}

func TestCommitPeerAffinityDestinationErrorsNeverPublish(t *testing.T) {
	for _, mode := range []string{"read_failure", "affinity_only_marked"} {
		t.Run(mode, func(t *testing.T) {
			f := newMoveFixture(t)
			switch mode {
			case "read_failure":
				if _, err := f.db.sqlDB.ExecContext(t.Context(), "ALTER TABLE servers RENAME COLUMN provider_absent_at TO unavailable_observation"); err != nil {
					t.Fatal(err)
				}
			case "affinity_only_marked":
				f.markTargetAbsent(t)
			}
			published := false
			err := f.db.CommitPeerAffinityDestination(t.Context(), targetDestination(f), func() { published = true })
			if err == nil || published {
				t.Fatalf("error=%v published=%t", err, published)
			}
		})
	}
}
