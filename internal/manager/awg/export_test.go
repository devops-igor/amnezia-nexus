package awg

import (
	"context"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

var (
	RemoteLockAcquireCmd   = remoteLockAcquireCmd
	RemoteLockReleaseCmd   = remoteLockReleaseCmd
	RemoteLockHeartbeatCmd = remoteLockHeartbeatCmd
	RemoteLockPath         = remoteLockPath
	RemoteLockGuardPath    = remoteLockGuardPath
	RemoteLockResourcePath = remoteLockResourcePath
	GenerateLockToken      = generateLockToken
)

func (m *AWGManager) AcquireRemoteServerLock(ctx context.Context, client ssh.SSHClient, serverID int64) (func(), error) {
	return m.acquireRemoteServerLock(ctx, client, serverID)
}

// ServerLockForTest returns the in-process server mutex for testing preconditions.
func (m *AWGManager) ServerLockForTest(serverID int64) *sync.Mutex {
	return m.getServerLock(serverID)
}

// NewAWGManagerWithServerLocks creates a new AWGManager instance with a custom ServerLockRegistry for test isolation.
func NewAWGManagerWithServerLocks(pool SSHProvider, r *ServerLockRegistry) *AWGManager {
	if r == nil {
		panic("NewAWGManagerWithServerLocks: nil registry")
	}
	mgr := NewAWGManager(pool)
	mgr.serverLocks = r
	return mgr
}

// SetInstallHookForTest registers an interception hook called with the generated AWGParams during Install.
func (m *AWGManager) SetInstallHookForTest(h func(*AWGParams)) {
	m.installHook = h
}

// The preserved-adoption host fixture that models a container's disk is declared
// in this package's internal test files. A case that also needs a real database
// round trip cannot live there: internal/database imports this package, so an
// internal test importing it is a cycle. These wrappers expose the same fixture
// to the external test package instead.

// NewRework4HostForTest returns the command-modelling host fixture in the given
// container state.
func NewRework4HostForTest(t *testing.T, status string) ssh.SSHClient {
	t.Helper()
	return newRework4Host(t, status)
}

// Rework4HostConfig returns the saved configuration the fixture currently holds
// on the container's disk.
func Rework4HostConfig(client ssh.SSHClient) string {
	h, ok := client.(*rework4Host)
	if !ok {
		return ""
	}
	return h.config
}

// NewPreservedAdoptionManagerForTest returns a manager over the given fixture.
func NewPreservedAdoptionManagerForTest(client ssh.SSHClient) *AWGManager {
	return NewAWGManager(&testAWGSSHProvider{client: client})
}
