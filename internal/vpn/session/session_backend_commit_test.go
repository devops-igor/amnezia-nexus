package session

import (
	"errors"
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestBackendMigrationCommitPinsObservedSession asserts that a refused commit
// leaves the placement epoch untouched while a commit error carrying the
// restored-placement marker advances only that epoch, never the live lifecycle
// version. The epoch is advanced inside the session lock, so a snapshot reader
// that captured the earlier epoch rejects its sample.
func TestBackendMigrationCommitPlacementEpochTracksRestoredOnly(t *testing.T) {
	observed := models.VPNSession{ID: "session", PeerPublicKey: "peer", BackendTunnelID: 1, Status: "connected"}
	t.Run("refused_commit_keeps_epoch", func(t *testing.T) {
		live := observed
		sm := &SessionManager{sessionsByID: map[string]*models.VPNSession{observed.ID: &live}}
		if err := sm.CommitBackendMigration(observed, 2, func(func()) error {
			return errors.New("placement refused")
		}); err == nil {
			t.Fatal("refused commit reported success")
		}
		if sm.PlacementVersion() != 0 || sm.LifecycleVersion() != 0 {
			t.Fatalf("refused commit moved epochs: placement=%d lifecycle=%d", sm.PlacementVersion(), sm.LifecycleVersion())
		}
	})
	t.Run("restored_placement_advances_epoch_under_lock", func(t *testing.T) {
		live := observed
		sm := &SessionManager{sessionsByID: map[string]*models.VPNSession{observed.ID: &live}}
		err := sm.CommitBackendMigration(observed, 2, func(publish func()) error {
			if sm.mu.TryLock() {
				sm.mu.Unlock()
				t.Error("session owner not pinned during commit")
			}
			return fmt.Errorf("ambiguous update: %w", database.ErrMigrationCommitRestored)
		})
		if !errors.Is(err, database.ErrMigrationCommitRestored) {
			t.Fatalf("commit error = %v, want the restored marker preserved", err)
		}
		if sm.PlacementVersion() != 1 {
			t.Fatalf("replaced placement epoch = %d, want 1", sm.PlacementVersion())
		}
		if sm.LifecycleVersion() != 0 {
			t.Fatalf("restored placement advanced live lifecycle version to %d, want 0", sm.LifecycleVersion())
		}
		if live.BackendTunnelID != observed.BackendTunnelID || live.Status != "connected" {
			t.Fatalf("restored placement changed the live session: %+v", live)
		}
	})
}

func TestBackendMigrationCommitPinsObservedSession(t *testing.T) {
	observed := models.VPNSession{ID: "session", PeerPublicKey: "peer", BackendTunnelID: 1, Status: "connected", Generation: 4}
	for _, mode := range []string{"accepted", "refused", "replaced", "missing", "source", "status", "peer"} {
		t.Run(mode, func(t *testing.T) {
			live := observed
			sm := &SessionManager{sessionsByID: map[string]*models.VPNSession{observed.ID: &live}}
			switch mode {
			case "replaced":
				live.Generation++
			case "missing":
				delete(sm.sessionsByID, observed.ID)
			case "source":
				live.BackendTunnelID = 99
			case "status":
				live.Status = "draining"
			case "peer":
				live.PeerPublicKey = "other-peer"
			}
			before := live
			called, published := false, false
			err := sm.CommitBackendMigration(observed, 2, func(publish func()) error {
				called = true
				if sm.mu.TryLock() {
					sm.mu.Unlock()
					t.Error("session owner not pinned")
				}
				if mode == "refused" {
					return errors.New("placement refused")
				}
				publish()
				published = true
				return nil
			})
			if mode == "accepted" {
				if !called || err != nil || live.BackendTunnelID != 2 || live.Status != "connected" || sm.LifecycleVersion() != 1 {
					t.Fatalf("accepted placement: called=%t live=%+v error=%v version=%d", called, live, err, sm.LifecycleVersion())
				}
				return
			}
			if mode == "refused" {
				if !called || published || err == nil {
					t.Fatalf("refused placement: called=%t published=%t error=%v", called, published, err)
				}
			} else {
				if called || published {
					t.Errorf("stale %s proposal invoked the commit callback", mode)
				}
				if mode == "missing" && !errors.Is(err, ErrSessionNotFound) {
					t.Fatalf("missing session error = %v, want ErrSessionNotFound", err)
				}
				if mode != "missing" && !errors.Is(err, ErrSessionStale) {
					t.Fatalf("stale %s proposal error = %v, want ErrSessionStale", mode, err)
				}
			}
			if err == nil || live != before || sm.LifecycleVersion() != 0 {
				t.Fatalf("unaccepted placement changed state: live=%+v before=%+v error=%v version=%d", live, before, err, sm.LifecycleVersion())
			}
		})
	}
}
