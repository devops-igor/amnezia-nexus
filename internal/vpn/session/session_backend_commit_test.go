package session

import (
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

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
