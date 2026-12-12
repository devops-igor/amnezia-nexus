package awg

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// TestAcquireRemoteServerLockReleasesAfterLostOutcome proves a lock attempt whose
// outcome nobody read is not abandoned. The attempt may have published its owner
// record after the caller stopped waiting, and no heartbeat worker exists for a
// lock the caller does not believe it holds, so the acquisition must attempt a
// token-checked release. A reported non-zero exit is settled and releases
// nothing: no lock was taken.
func TestAcquireRemoteServerLockReleasesAfterLostOutcome(t *testing.T) {
	cases := []struct {
		name        string
		exit        int
		err         error
		wantRelease bool
	}{
		{"missing terminal status", -1, &gossh.ExitMissingError{}, true},
		{"caller deadline", -1, ssh.ErrCommandTimeout, true},
		{"dispatch never acknowledged", -1, ssh.ErrCommandOutcomeUnknown, true},
		{"reported failure", 2, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The compensating release runs beside the response, so its counters
			// are read from both goroutines.
			var acquisitions, releases atomic.Int64
			client := newMockAWGSSHClient()
			client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
				switch {
				case strings.Contains(cmd, "guard_wait="):
					releases.Add(1)
					return "", "", 0, nil
				case strings.Contains(cmd, "flock_path="):
					acquisitions.Add(1)
					return "", "acquisition failed", tc.exit, tc.err
				}
				return "", "", 0, nil
			}

			unlock, err := AcquireRemoteServerLockWithHeartbeat(
				context.Background(), client, "iface_awg0", time.Minute, time.Second)
			t.Logf("acquisitions=%d releases=%d err=%v", acquisitions.Load(), releases.Load(), err)

			if err == nil {
				unlock()
				t.Fatal("a failed acquisition reported success")
			}
			if unlock != nil {
				t.Fatal("a failed acquisition returned a release closure")
			}
			if got := acquisitions.Load(); got != 1 {
				t.Fatalf("acquisition attempts = %d, want exactly 1", got)
			}
			// The compensating release runs beside the response rather than
			// holding it, so give it a moment to land.
			deadline := time.Now().Add(2 * time.Second)
			for releases.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if tc.wantRelease && releases.Load() != 1 {
				t.Fatalf("release attempts = %d, want exactly 1 after an unread acquisition outcome", releases.Load())
			}
			if !tc.wantRelease && releases.Load() != 0 {
				t.Fatalf("release attempts = %d, want none after a reported failure", releases.Load())
			}
		})
	}
}

// TestReleaseBudgetIsBoundedByTheCaller keeps the release share explicit: a
// release invoked by a caller that supplied its own bound runs under that bound,
// so a stalled release cannot hold a response past the deadline the caller
// already promised. The mock records the context each command ran with.
func TestReleaseBudgetIsBoundedByTheCaller(t *testing.T) {
	client := newDeadlineRecordingSSHClient()
	budget := 40 * time.Millisecond
	unlock, err := AcquireRemoteServerLockWithReleaseBudget(context.Background(), client, "iface_awg0",
		0, 0, budget)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	unlock()

	releaseDeadline, ok := client.deadlineFor("guard_wait=")
	if !ok {
		t.Fatal("the release command did not run")
	}
	if remaining := time.Until(releaseDeadline); remaining <= 0 || remaining > budget {
		t.Fatalf("release budget = %v, want a positive bound no larger than %v", remaining, budget)
	}
}

// deadlineRecordingSSHClient records the context deadline of every command it is
// asked to run.
type deadlineRecordingSSHClient struct {
	mu        sync.Mutex
	deadlines map[string]time.Time
}

func newDeadlineRecordingSSHClient() *deadlineRecordingSSHClient {
	return &deadlineRecordingSSHClient{deadlines: make(map[string]time.Time)}
}

func (c *deadlineRecordingSSHClient) record(cmd string, ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, marker := range []string{"guard_wait=", "flock_path="} {
		if strings.Contains(cmd, marker) {
			c.deadlines[marker] = deadline
		}
	}
}

func (c *deadlineRecordingSSHClient) deadlineFor(marker string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline, ok := c.deadlines[marker]
	return deadline, ok
}

func (c *deadlineRecordingSSHClient) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.record(cmd, ctx)
	return "", "", 0, nil
}

func (c *deadlineRecordingSSHClient) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.record(cmd, ctx)
	return "", "", 0, nil
}

func (c *deadlineRecordingSSHClient) RunScript(context.Context, string) (string, string, int, error) {
	return "", "", 0, nil
}

func (c *deadlineRecordingSSHClient) RunSudoScript(context.Context, string) (string, string, int, error) {
	return "", "", 0, nil
}

func (c *deadlineRecordingSSHClient) UploadFile(context.Context, string, []byte, os.FileMode) error {
	return nil
}

func (c *deadlineRecordingSSHClient) UploadSudoFile(context.Context, string, []byte, os.FileMode) error {
	return nil
}

func (c *deadlineRecordingSSHClient) DownloadFile(context.Context, string) ([]byte, error) {
	return nil, nil
}

func (c *deadlineRecordingSSHClient) DownloadSudoFile(context.Context, string) ([]byte, error) {
	return nil, nil
}

func (c *deadlineRecordingSSHClient) FileExists(context.Context, string) (bool, error) {
	return false, nil
}

func (c *deadlineRecordingSSHClient) TestConnection(context.Context) (string, error) {
	return "", nil
}

func (c *deadlineRecordingSSHClient) Close() error { return nil }

func (c *deadlineRecordingSSHClient) IsAlive() bool { return true }

func (c *deadlineRecordingSSHClient) GetUnderlyingClient() *gossh.Client { return nil }

func (c *deadlineRecordingSSHClient) GetHost() string { return "fixture" }

func (c *deadlineRecordingSSHClient) GetPort() int { return 22 }

func (c *deadlineRecordingSSHClient) GetUser() string { return "root" }

func (c *deadlineRecordingSSHClient) GetServerID() *int64 { return nil }

func (c *deadlineRecordingSSHClient) GetLastActive() time.Time { return time.Time{} }

func (c *deadlineRecordingSSHClient) InUse() bool { return false }
