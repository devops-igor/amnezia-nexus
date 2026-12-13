package xray

import (
	"sync"
	"testing"
	"testing/synctest"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestServerStatusPublicationOrdersLifecycleEffects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewXrayManager(nil)
		server := &models.Server{ID: 1}
		observation := mgr.SnapshotServerStatus(server.ID)
		first := requireStatusPublication(t, observation)
		defer first()
		second := requireStatusPublication(t, observation)
		defer second()

		// Both mutation scopes have to wait at admission, not just the first.
		// A mutation would be free to run its remote command once it enters.
		admitted := make(chan struct{}, 2)
		for range 2 {
			go func() {
				defer mgr.BeginServerStatusMutation(server)()
				admitted <- struct{}{}
			}()
		}
		synctest.Wait()
		if len(admitted) != 0 {
			t.Fatalf("%d lifecycle effects admitted before publication finished", len(admitted))
		}
		duringMutation := mgr.SnapshotServerStatus(server.ID)
		assertNoStatusPublication(t, observation)
		assertNoStatusPublication(t, duringMutation)

		// An unrelated server must not wait for either the pending mutation
		// or the publication on this server.
		other := &models.Server{ID: 2}
		mgr.BeginServerStatusMutation(other)() // Advances its own epoch only.
		requireStatusPublication(t, mgr.SnapshotServerStatus(other.ID))()

		first()
		synctest.Wait()
		if len(admitted) != 0 {
			t.Fatalf("%d lifecycle effects admitted while a publication remained", len(admitted))
		}
		second()
		synctest.Wait()
		if len(admitted) != 2 {
			t.Fatalf("admitted %d lifecycle effects after publication, want 2", len(admitted))
		}

		assertNoStatusPublication(t, observation)
		assertNoStatusPublication(t, duringMutation)
		requireStatusPublication(t, mgr.SnapshotServerStatus(server.ID))()
	})
}

func requireStatusPublication(t *testing.T, status ServerStatusSnapshot) func() {
	t.Helper()
	release := status.BeginPublication()
	if release == nil {
		t.Fatal("a current observation was denied publication")
	}
	return sync.OnceFunc(release)
}

func assertNoStatusPublication(t *testing.T, status ServerStatusSnapshot) {
	t.Helper()
	if release := status.BeginPublication(); release != nil {
		release()
		t.Error("a superseded or unsettled observation was allowed to publish")
	}
}
