package database

import (
	"errors"
	"testing"
	"time"
)

func TestCommitPeerAffinityDestinationRefusesBeforePublication(t *testing.T) {
	f := newMoveFixture(t)
	f.markTargetAbsent(t)
	published := false
	err := f.db.CommitPeerAffinityDestination(t.Context(), f.targetID, func() { published = true })
	if !errors.Is(err, ErrDestinationProviderAbsent) || published {
		t.Fatalf("marked destination: error=%v published=%t", err, published)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatalf("refused affinity move changed durable backend to %d", got.BackendTunnelID)
	}
	f.clearTargetAbsent(t)
	if err := f.db.CommitPeerAffinityDestination(t.Context(), f.targetID, func() { published = true }); err != nil || !published {
		t.Fatalf("cleared destination: error=%v published=%t", err, published)
	}
	if got := f.session(t); got.BackendTunnelID != f.sourceID {
		t.Fatal("affinity-only destination rewrote a durable session")
	}
}

func TestCommitPeerAffinityDestinationSerializesPublicationWithInventory(t *testing.T) {
	f := newMoveFixture(t)
	writerDone := make(chan error, 1)
	err := f.db.CommitPeerAffinityDestination(t.Context(), f.targetID, func() {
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
			err := f.db.CommitPeerAffinityDestination(t.Context(), f.targetID, func() { published = true })
			if err == nil || published {
				t.Fatalf("error=%v published=%t", err, published)
			}
		})
	}
}
