package awg

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// lockOrderHost models the one part of the target host that decides the ownership
// order under test: the canonical interface lock is exclusive, so a second
// acquisition has to wait until the current holder releases it. Every other
// command is answered by the shared AWG host mock.
//
// The acquisition handshake is split in two so a test can place a competing writer
// in its own critical section while the first caller is still inside it: the first
// acquisition owns the interface lock at firstGranted and, when deliverFirst is
// non-nil, its success response is withheld until the test closes that channel.
// Withholding it models the SSH round trip that separates the remote ownership
// publication from the caller's next local step.
type lockOrderHost struct {
	*mockAWGSSHClient

	interfaceLock chan struct{}
	firstGranted  chan struct{}
	secondWaiting chan struct{}
	deliverFirst  chan struct{}

	firstOnce  sync.Once
	secondOnce sync.Once

	mu     sync.Mutex
	issued []string
}

func (h *lockOrderHost) record(cmd string) {
	h.mu.Lock()
	h.issued = append(h.issued, cmd)
	h.mu.Unlock()
}

func (h *lockOrderHost) snapshotCommands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.issued...)
}

func newLockOrderHost(deliverFirst chan struct{}) *lockOrderHost {
	return &lockOrderHost{
		mockAWGSSHClient: newMockAWGSSHClient(),
		interfaceLock:    make(chan struct{}, 1),
		firstGranted:     make(chan struct{}),
		secondWaiting:    make(chan struct{}),
		deliverFirst:     deliverFirst,
	}
}

// isReleaseCommand identifies the remote release command. Both generated commands
// carry the capability probe and both name the lock path, so release is identified
// by the ownership re-read it performs, which acquisition never emits.
func isReleaseCommand(cmd string) bool {
	return strings.Contains(cmd, "cur_owner=") && !strings.Contains(cmd, "while true")
}

func (h *lockOrderHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	h.record(cmd)
	switch {
	case isAcquireCommand(cmd):
		isFirst := false
		h.firstOnce.Do(func() {
			isFirst = true
			h.interfaceLock <- struct{}{}
			close(h.firstGranted)
		})
		if isFirst {
			if h.deliverFirst != nil {
				select {
				case <-h.deliverFirst:
				case <-ctx.Done():
					return "", "", 1, ctx.Err()
				}
			}
			return "", "", 0, nil
		}
		// A later acquisition contends for the same exclusive interface lock.
		h.secondOnce.Do(func() { close(h.secondWaiting) })
		select {
		case h.interfaceLock <- struct{}{}:
			return "", "", 0, nil
		case <-ctx.Done():
			return "", "", 1, ctx.Err()
		}
	case isReleaseCommand(cmd):
		select {
		case <-h.interfaceLock:
		default:
		}
		return "", "", 0, nil
	}
	return h.mockAWGSSHClient.RunSudoCommand(ctx, cmd)
}

const (
	lockOrderStepWait = 15 * time.Second
	lockOrderTargetID = int64(9079)
	lockOrderTarget   = "198.51.100.79"
)

func newLockOrderManager(t *testing.T, host *lockOrderHost) (*AWGManager, *models.Server) {
	t.Helper()
	mgr := NewAWGManager(&testAWGSSHProvider{client: host})
	mgr.SetLockHeartbeatConfig(time.Hour, time.Minute)
	return mgr, &models.Server{ID: lockOrderTargetID, Host: lockOrderTarget, SSHPort: 22}
}

// An uninstall that owns the interface lock and a peer writer that owns the
// manager mutex and is waiting for that same interface lock must both return.
//
// The interleaving is fixed rather than raced: the uninstaller's acquisition owns
// the lock and its success response is withheld, the peer writer then takes its own
// locks and parks on the interface lock, and only then does the uninstaller's
// acquisition complete. Whatever the uninstaller does next, it must not need a lock
// the parked writer is holding, because that writer cannot release anything until
// the interface lock it is waiting for becomes free.
//
// On the pre-fix order the peer writer holds the manager mutex while it waits for
// the interface lock, the uninstaller holds the interface lock and then asks for
// the manager mutex, and neither call returns: the cycle only unwinds when the
// acquisition budget or the caller's deadline expires. This test would fail there
// without cancelling either wait, which is why the two calls completing is the
// assertion.
func TestUninstall_OverlappingPeerWriterMakesProgress(t *testing.T) {
	deliverFirst := make(chan struct{})
	host := newLockOrderHost(deliverFirst)
	mgr, server := newLockOrderManager(t, host)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	uninstallDone := make(chan error, 1)
	go func() { uninstallDone <- mgr.Uninstall(ctx, server) }()

	select {
	case <-host.firstGranted:
	case <-time.After(lockOrderStepWait):
		t.Fatal("uninstall never reached the interface lock")
	}

	// The same interface, through the same manager: this is the writer whose
	// local-then-remote order the uninstall must not invert.
	peerDone := make(chan error, 1)
	go func() { peerDone <- mgr.RemoveClient(ctx, server, "pubkey1") }()

	select {
	case <-host.secondWaiting:
	case <-time.After(lockOrderStepWait):
		t.Fatal("the peer writer never reached the interface lock; the overlap did not run")
	}

	// The peer writer now holds the per-server and manager mutexes and is waiting
	// for the interface lock. Complete the uninstaller's acquisition.
	close(deliverFirst)

	waitReturned := func(name string, done <-chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(lockOrderStepWait):
			t.Fatalf("%s did not return while the other operation held its own locks: circular wait", name)
			return nil
		}
	}

	uninstallErr := waitReturned("uninstall", uninstallDone)
	peerErr := waitReturned("peer writer", peerDone)

	if uninstallErr != nil {
		t.Fatalf("uninstall of a supported target failed: %v", uninstallErr)
	}
	if peerErr != nil {
		t.Fatalf("peer writer failed after the overlap: %v", peerErr)
	}
}

// A serial uninstall followed by the same peer writer on the same interface keeps
// working. This is the positive control for the host model above: the acquisition
// handshake grants, holds and releases the interface lock for callers that never
// overlap, so the overlap test above cannot pass merely because that model refuses
// to let anyone through.
func TestUninstall_SerialPeerWriterControl(t *testing.T) {
	host := newLockOrderHost(nil)
	mgr, server := newLockOrderManager(t, host)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if err := mgr.Uninstall(ctx, server); err != nil {
		t.Fatalf("serial uninstall failed: %v", err)
	}
	if err := mgr.RemoveClient(ctx, server, "pubkey1"); err != nil {
		t.Fatalf("peer writer after a serial uninstall failed: %v", err)
	}
	for _, want := range []string{"docker stop 'amnezia-awg'", "rm -rf /opt/amnezia/amnezia-awg"} {
		found := false
		for _, event := range host.snapshotCommands() {
			if strings.Contains(event, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("serial uninstall did not issue %q", want)
		}
	}
}
