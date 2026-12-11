package awg

import (
	"context"
	"strings"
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
		{"reported failure", 2, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var acquisitions, releases int
			client := newMockAWGSSHClient()
			client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
				switch {
				case strings.Contains(cmd, "guard_wait="):
					releases++
					return "", "", 0, nil
				case strings.Contains(cmd, "flock_path="):
					acquisitions++
					return "", "acquisition failed", tc.exit, tc.err
				}
				return "", "", 0, nil
			}

			unlock, err := AcquireRemoteServerLockWithHeartbeat(
				context.Background(), client, "iface_awg0", time.Minute, time.Second)
			t.Logf("acquisitions=%d releases=%d err=%v", acquisitions, releases, err)

			if err == nil {
				unlock()
				t.Fatal("a failed acquisition reported success")
			}
			if unlock != nil {
				t.Fatal("a failed acquisition returned a release closure")
			}
			if acquisitions != 1 {
				t.Fatalf("acquisition attempts = %d, want exactly 1", acquisitions)
			}
			if tc.wantRelease && releases != 1 {
				t.Fatalf("release attempts = %d, want exactly 1 after an unread acquisition outcome", releases)
			}
			if !tc.wantRelease && releases != 0 {
				t.Fatalf("release attempts = %d, want none after a reported failure", releases)
			}
		})
	}
}
