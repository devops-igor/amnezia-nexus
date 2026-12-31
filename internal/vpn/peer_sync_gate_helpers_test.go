package vpn

// Shared lifecycle test helpers moved out of peer_sync_lifecycle_test.go so
// that file stays inside the repository size ceiling. The code is identical.

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// gatedPortalDevice blocks the n-th Status call until releases[n-1] is
// closed, and reports every entry on entered. It is how these tests prove the
// worker is INSIDE a reconcile pass without sleeping or polling a flag: the
// pass announces itself, then parks where the test wants it. Calls beyond the
// staged releases are not blocked.
type gatedPortalDevice struct {
	mu       sync.Mutex
	calls    int
	entered  chan int
	releases []chan struct{}
}

func newGatedPortalDevice(staged int) *gatedPortalDevice {
	device := &gatedPortalDevice{entered: make(chan int, 32), releases: make([]chan struct{}, staged)}
	for i := range device.releases {
		device.releases[i] = make(chan struct{})
	}
	return device
}

func (d *gatedPortalDevice) Status() (clientawg.Status, error) {
	d.mu.Lock()
	d.calls++
	n := d.calls
	d.mu.Unlock()
	d.entered <- n
	if n <= len(d.releases) {
		<-d.releases[n-1]
	}
	return clientawg.Status{}, errors.New("portal unavailable")
}

func (d *gatedPortalDevice) AddPeer(clientawg.Peer) error { return errors.New("portal unavailable") }

func (d *gatedPortalDevice) RemovePeer(string) error { return errors.New("portal unavailable") }

// waitGateEntered waits until the gate reports the wanted pass as started.
func waitGateEntered(t *testing.T, gate *gatedPortalDevice, want int) {
	t.Helper()
	select {
	case n := <-gate.entered:
		if n != want {
			t.Fatalf("portal pass %d entered, want pass %d", n, want)
		}
	case <-time.After(syncTestBound):
		t.Fatalf("portal pass %d never started", want)
	}
}

// waitQuiesced proves quiesceNotifyWorker returns instead of spinning. The
// pre-fix defect hung exactly here, for seven minutes, until the package
// alarm fired; the bound turns that hang into a fast, attributable failure.
func waitQuiesced(t *testing.T, ps *peerSynchronizer) {
	t.Helper()
	quiesced := make(chan struct{})
	go func() {
		ps.quiesceNotifyWorker()
		close(quiesced)
	}()
	select {
	case <-quiesced:
	case <-time.After(syncTestBound):
		t.Fatalf("quiesceNotifyWorker spun for %s: queued=%d running=%v",
			syncTestBound, ps.pending.Load(), ps.running.Load())
	}
}
