package awg

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// applyFailHost separates the two facts a peer setter has to keep in agreement:
// the configuration bytes stored in the container and the membership of the
// running interface. A configuration copy changes only the saved bytes; the
// running interface changes only when a sync is accepted. failSync models an
// interrupted apply — the copy lands, the checked sync exits nonzero twice (the
// write path retries once after checking the link), and the link itself is up,
// so the interface-down recovery cannot mask the fault. runtime is the
// configuration the running interface actually holds: it moves only on an
// accepted sync, which is what makes an observation distinguishable from a
// saved-file read.
type applyFailHost struct {
	client       *mockAWGSSHClient
	runtime      string
	peerActive   bool
	failSync     bool
	failObserve  bool
	copies       int
	syncAttempts int
}

func newApplyFailHost(t *testing.T, initialPeers string, enabled, failSync bool) (*applyFailHost, *AWGManager, *models.Server) {
	t.Helper()
	clients := defaultLegacyClients()
	clients[0].UserData.Enabled = enabled
	client, mgr, server := newLegacyServerMock(initialPeers, clients)
	saved := string(client.files[legacyConfigPath])
	host := &applyFailHost{
		client:     client,
		runtime:    saved,
		peerActive: strings.Contains(saved, testLegacyPeerPubKey),
		failSync:   failSync,
	}
	client.sudoCmdHandler = host.handle
	return host, mgr, server
}

func (h *applyFailHost) handle(cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_edit_config"):
		h.copies++
	case strings.Contains(cmd, " syncconf "):
		h.syncAttempts++
		if h.failSync {
			return "", "fixture: transient apply failure", 1, nil
		}
		h.runtime = string(h.client.files[legacyConfigPath])
		h.peerActive = strings.Contains(h.runtime, testLegacyPeerPubKey)
	case strings.Contains(cmd, "showconf awg0"):
		if h.failObserve {
			return "", "fixture: running interface unreadable", 1, nil
		}
		return h.runtime, "", 0, nil
	case strings.Contains(cmd, "ip link show"):
		// The link is up; the failure is the apply itself.
		return "state UP", "", 0, nil
	}
	return h.client.defaultRunSudo(cmd)
}

func (h *applyFailHost) savedPeer() bool {
	return strings.Contains(string(h.client.files[legacyConfigPath]), testLegacyPeerPubKey)
}

func (h *applyFailHost) tableEnabled(t *testing.T) bool {
	t.Helper()
	table, err := ParseClientsTable(string(h.client.files[clientsTablePath]))
	if err != nil || len(table) != 1 {
		t.Fatalf("clients table unreadable after the setter: err=%v rows=%d", err, len(table))
	}
	return table[0].UserData.Enabled
}

// A caller that retries after "copy succeeded, apply failed" must not be told
// the peer converged while the running interface still holds the opposite
// state. The saved configuration already carries the requested state on the
// retry, so saved bytes alone cannot answer the question; the recorded clients
// flag still names the previous state and is the evidence that an apply was
// interrupted. The retry has to re-apply the running interface (without
// rewriting the unchanged file) before the flag may be committed.
func TestPeerSetterRetryAfterFailedApplyConvergesRunningInterface(t *testing.T) {
	for _, operation := range []string{"toggle", "edit"} {
		for _, enable := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/enabled=%t", operation, enable), func(t *testing.T) {
				initial := ""
				if !enable {
					// Keep an unrelated peer after the target: removing a final
					// peer can leave a trailing separator that forces an
					// incidental rewrite and hides the apply gap.
					initial = testLegacyPeerSec + peerSection("neighbour-peer-1234567890123456789012=", "10.100.0.3")
				}
				host, mgr, server := newApplyFailHost(t, initial, !enable, true)
				ctx := context.Background()

				set := func() error {
					if operation == "edit" {
						return mgr.EditClient(ctx, server, testLegacyPeerPubKey, map[string]any{"enabled": enable})
					}
					return mgr.ToggleClient(ctx, server, testLegacyPeerPubKey, enable)
				}

				if err := set(); err == nil || !strings.Contains(err.Error(), "fixture: transient apply failure") {
					t.Fatalf("first attempt must report the checked apply failure, got %v", err)
				}
				if host.copies != 1 {
					t.Fatalf("first attempt issued %d configuration copies, want 1", host.copies)
				}
				if host.syncAttempts != 2 {
					t.Fatalf("first attempt issued %d sync attempts, want the two bounded attempts of the write path", host.syncAttempts)
				}
				if host.savedPeer() != enable {
					t.Fatalf("fixture must leave the saved configuration at the requested state %t", enable)
				}
				if host.peerActive == enable {
					t.Fatalf("fixture must leave the running interface at the opposite state (%t)", !enable)
				}
				if got := host.tableEnabled(t); got == enable {
					t.Fatalf("a failed apply must not record enabled=%t in the clients table", enable)
				}

				firstSyncAttempts := host.syncAttempts
				host.failSync = false

				if err := set(); err != nil {
					t.Fatalf("retry after the apply recovered returned an error: %v", err)
				}
				if host.peerActive != enable {
					t.Fatalf("retry reported success while the running interface membership is %t, want %t", host.peerActive, enable)
				}
				if host.syncAttempts == firstSyncAttempts {
					t.Fatalf("retry claimed convergence without ever re-applying the running interface")
				}
				if host.copies != 1 {
					t.Fatalf("retry rewrote the unchanged saved configuration (%d copies, want 1)", host.copies)
				}
				if got := host.tableEnabled(t); got != enable {
					t.Fatalf("retry recorded enabled=%t, want %t", got, enable)
				}
			})
		}
	}
}

// Control in the opposite direction: a genuinely settled peer — saved state and
// recorded flag already agree — must stay a true no-write no-op, so the
// recovery above cannot be reached by a repeat request that has nothing to
// recover.
func TestPeerSetterSettledStateRemainsNoWriteNoOp(t *testing.T) {
	host, mgr, server := newApplyFailHost(t, testLegacyPeerSec, true, false)
	before := string(host.client.files[legacyConfigPath])

	if err := mgr.ToggleClient(context.Background(), server, testLegacyPeerPubKey, true); err != nil {
		t.Fatalf("repeat enable of a settled peer failed: %v", err)
	}

	if after := string(host.client.files[legacyConfigPath]); after != before {
		t.Fatalf("repeat enable rewrote a settled configuration\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if host.copies != 0 {
		t.Fatalf("repeat enable issued %d configuration copies, want 0", host.copies)
	}
	if host.syncAttempts != 0 {
		t.Fatalf("repeat enable re-applied the running interface %d times, want 0", host.syncAttempts)
	}
	if !host.tableEnabled(t) {
		t.Fatalf("repeat enable changed the recorded enabled flag")
	}
}
