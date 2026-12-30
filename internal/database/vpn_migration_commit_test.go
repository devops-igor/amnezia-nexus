package database

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestConnectedMigrationCommitOrdersInventoryAndPublication(t *testing.T) {
	f := newMoveFixture(t)
	done := make(chan error, 1)
	err := f.db.CommitVPNSessionMigration(t.Context(), f.sessionID, f.sourceID, f.targetID, func() error {
		if f.db.writeMu.TryLock() {
			f.db.writeMu.Unlock()
			t.Error("inventory lock released before publication")
		}
		if got := f.session(t); got.BackendTunnelID != f.targetID {
			t.Error("durable acceptance did not precede publication")
		}
		go func() { done <- f.db.SetServerProviderAbsence(t.Context(), f.targetSrv, time.Now().UTC(), "fixture") }()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.session(t); got.BackendTunnelID != f.targetID {
		t.Fatal("later mark revoked held placement")
	}
}

func TestConnectedMigrationCommitRefusesWithoutPublishing(t *testing.T) {
	f := newMoveFixture(t)
	f.markTargetAbsent(t)
	published := false
	err := f.db.CommitVPNSessionMigration(t.Context(), f.sessionID, f.sourceID, f.targetID, func() error { published = true; return nil })
	if !errors.Is(err, ErrDestinationProviderAbsent) || published {
		t.Fatalf("error=%v published=%t", err, published)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatal("refusal changed row")
	}
}

func TestConnectedMigrationPublicationFailureRestoresMarkedSource(t *testing.T) {
	f := newMoveFixture(t)
	source, err := f.db.GetBackendTunnelByID(t.Context(), f.sourceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetServerProviderAbsence(t.Context(), source.ServerID, time.Now().UTC(), "fixture"); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("publication refused")
	err = f.db.CommitVPNSessionMigration(t.Context(), f.sessionID, f.sourceID, f.targetID, func() error { return failure })
	if !errors.Is(err, failure) {
		t.Fatalf("lost publication error: %v", err)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatal("compensation refused marked previous destination")
	}
}

// The administrative observed-destination commit is the same serialized
// source-conditional write under the stricter destination policy: the expected
// durable row and server must exist, be enabled and active, and be unmarked.
func TestObservedConnectedMigrationCommitPolicy(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(t *testing.T, f *moveFixture)
		refused  bool
		absent   bool
		unknown  bool
		wantMove bool
	}{
		{
			name:     "eligible destination moves the connected row",
			mutate:   func(*testing.T, *moveFixture) {},
			wantMove: true,
		},
		{
			name: "missing durable row refuses even when the pool says active",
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
			name: "changed durable server refuses",
			mutate: func(t *testing.T, f *moveFixture) {
				execSQL(t, f, "UPDATE backend_tunnels SET server_id = ? WHERE id = ?", f.sourceSrv, f.targetID)
			},
			refused: true,
		},
		{
			name:   "provider absence stays recognizable",
			mutate: func(t *testing.T, f *moveFixture) { f.markTargetAbsent(t) },
			absent: true,
		},
		{
			name: "unreadable destination policy is unknown",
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
			err := f.db.CommitVPNSessionMigrationObserved(t.Context(), f.sessionID, f.sourceID, targetDestination(f), func() error {
				published = true
				return nil
			})
			row := f.session(t)
			if tc.wantMove {
				if err != nil || !published || row.BackendTunnelID != f.targetID || row.Status != "connected" {
					t.Fatalf("eligible destination: error=%v published=%t row=%+v", err, published, row)
				}
				return
			}
			if published || row.BackendTunnelID != f.sourceID || row.Status != "connected" {
				t.Fatalf("refused destination published=%t row=%+v", published, row)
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
		})
	}
}

func TestObservedConnectedMigrationCommitOrdersInventoryAndCompensates(t *testing.T) {
	f := newMoveFixture(t)
	done := make(chan error, 1)
	err := f.db.CommitVPNSessionMigrationObserved(t.Context(), f.sessionID, f.sourceID, targetDestination(f), func() error {
		if f.db.writeMu.TryLock() {
			f.db.writeMu.Unlock()
			t.Error("inventory lock released before publication")
		}
		if got := f.session(t); got.BackendTunnelID != f.targetID {
			t.Error("durable acceptance did not precede publication")
		}
		go func() { done <- f.db.SetServerProviderAbsence(t.Context(), f.targetSrv, time.Now().UTC(), "fixture") }()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.session(t); got.BackendTunnelID != f.targetID {
		t.Fatal("later mark revoked held placement")
	}

	// A failed publication restores only the still-matching connected row on the
	// just-written target, independent of a caller context canceled meanwhile.
	f2 := newMoveFixture(t)
	failure := errors.New("publication refused")
	cancelCtx, cancel := context.WithCancel(context.Background())
	err = f2.db.CommitVPNSessionMigrationObserved(cancelCtx, f2.sessionID, f2.sourceID, targetDestination(f2), func() error {
		cancel()
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("lost publication error: %v", err)
	}
	if got := f2.session(t).BackendTunnelID; got != f2.sourceID {
		t.Fatalf("compensation did not restore the connected source row: %d", got)
	}
}
