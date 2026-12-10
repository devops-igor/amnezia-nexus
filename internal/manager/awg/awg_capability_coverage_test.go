package awg

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// capabilityHost models a target that either enforces the exclusive kernel file
// lock every protected operation needs or cannot, and records every remote effect
// command an operation issues. A refusal can then be proven to precede those
// effects instead of merely being returned at some point.
type capabilityHost struct {
	*mockAWGSSHClient
	mu            sync.Mutex
	events        []string
	refuseLock    bool
	dockerMissing bool
}

func (c *capabilityHost) record(event string) {
	c.mu.Lock()
	c.events = append(c.events, event)
	c.mu.Unlock()
}

func (c *capabilityHost) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.events...)
}

func (c *capabilityHost) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if c.dockerMissing && cmd == "docker --version" {
		return "", "docker: command not found", 127, nil
	}
	return c.mockAWGSSHClient.RunCommand(ctx, cmd)
}

// isAcquireCommand reports whether cmd is the acquisition command. The release
// command also carries the probe text, so the acquisition is identified by its
// retry loop, which only acquisition emits.
func isAcquireCommand(cmd string) bool {
	return strings.Contains(cmd, "cap_probe=") && strings.Contains(cmd, "while true")
}

func (c *capabilityHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.record(cmd)
	if c.refuseLock && isAcquireCommand(cmd) {
		return "", "capability probe failed with status 11; refusing to acquire remote lock", remoteLockExitCapabilityUnsupported, nil
	}
	return c.mockAWGSSHClient.RunSudoCommand(ctx, cmd)
}

func (c *capabilityHost) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	c.record(script)
	return c.mockAWGSSHClient.RunSudoScript(ctx, script)
}

func (c *capabilityHost) requireEvent(t *testing.T, marker string) int {
	t.Helper()
	for i, event := range c.snapshot() {
		if strings.Contains(event, marker) {
			return i
		}
	}
	t.Fatalf("expected a remote event containing %q, got %d events", marker, len(c.snapshot()))
	return -1
}

// A refused uninstall must return the typed capability error and must not issue a
// single container or directory command. The paired supported control keeps the
// existing cleanup behaviour, so the refusal is a boundary and not a removal.
func TestUninstall_CapabilityBoundaryPrecedesTeardown(t *testing.T) {
	const forbiddenNote = "the refused uninstall issued a teardown command"

	t.Run("unsupported_capability_refuses_with_no_effects", func(t *testing.T) {
		host := &capabilityHost{mockAWGSSHClient: newMockAWGSSHClient(), refuseLock: true}
		mgr := NewAWGManager(&testAWGSSHProvider{client: host})
		mgr.SetLockHeartbeatConfig(time.Hour, time.Minute)
		server := &models.Server{ID: 71, Host: "198.51.100.71", SSHPort: 22}

		err := mgr.Uninstall(context.Background(), server)
		if !errors.Is(err, ErrRemoteLockCapabilityUnsupported) {
			t.Fatalf("Uninstall error = %v, want the capability refusal", err)
		}
		for _, event := range host.snapshot() {
			for _, forbidden := range []string{"docker stop", "docker rm -fv", "docker rmi", "rm -rf /opt/amnezia"} {
				if strings.Contains(event, forbidden) {
					t.Errorf("%s: %q", forbiddenNote, event)
				}
			}
		}
	})

	t.Run("supported_capability_keeps_cleanup", func(t *testing.T) {
		host := &capabilityHost{mockAWGSSHClient: newMockAWGSSHClient()}
		mgr := NewAWGManager(&testAWGSSHProvider{client: host})
		mgr.SetLockHeartbeatConfig(time.Hour, time.Minute)
		server := &models.Server{ID: 72, Host: "198.51.100.72", SSHPort: 22}

		if err := mgr.Uninstall(context.Background(), server); err != nil {
			t.Fatalf("supported uninstall failed: %v", err)
		}
		for _, want := range []string{
			"docker stop 'amnezia-awg'",
			"docker rm -fv 'amnezia-awg'",
			"docker rmi 'amnezia-awg'",
			"docker stop 'amnezia-awg2'",
			"rm -rf /opt/amnezia/amnezia-awg /opt/amnezia/amnezia-awg2 /opt/amnezia/awg",
		} {
			host.requireEvent(t, want)
		}
	})
}

// A refused install must not bootstrap Docker: the capability check precedes the
// package update/install and the daemon enable/start. The supported control proves
// the bootstrap still happens and that the acquisition came first.
func TestInstall_CapabilityBoundaryPrecedesDockerBootstrap(t *testing.T) {
	const (
		bootstrapMarker = "enable --now docker"
	)

	t.Run("unsupported_capability_refuses_before_bootstrap", func(t *testing.T) {
		host := &capabilityHost{mockAWGSSHClient: newMockAWGSSHClient(), refuseLock: true, dockerMissing: true}
		mgr := NewAWGManager(&testAWGSSHProvider{client: host})
		mgr.SetLockHeartbeatConfig(time.Hour, time.Minute)
		server := &models.Server{ID: 81, Host: "198.51.100.81", SSHPort: 22}

		err := mgr.Install(context.Background(), server, map[string]any{"port": "51820"})
		if !errors.Is(err, ErrRemoteLockCapabilityUnsupported) {
			t.Fatalf("Install error = %v, want the capability refusal", err)
		}
		if got := len(host.snapshot()); got != 1 {
			t.Fatalf("refused install issued %d remote events, want only the failed acquisition: %v", got, host.snapshot())
		}
		for _, forbidden := range []string{bootstrapMarker, "docker pull", "docker build", "docker run", "docker cp"} {
			for _, event := range host.snapshot() {
				if strings.Contains(event, forbidden) {
					t.Errorf("refused install issued %q", event)
				}
			}
		}
		if meta, ok := server.Protocols["awg"]; ok {
			t.Fatalf("refused install published AWG metadata: %v", meta)
		}
	})

	t.Run("supported_capability_bootstraps_under_the_lock", func(t *testing.T) {
		host := &capabilityHost{mockAWGSSHClient: newMockAWGSSHClient(), dockerMissing: true}
		mgr := NewAWGManager(&testAWGSSHProvider{client: host})
		mgr.SetLockHeartbeatConfig(time.Hour, time.Minute)
		server := &models.Server{ID: 82, Host: "198.51.100.82", SSHPort: 22}

		if err := mgr.Install(context.Background(), server, map[string]any{"port": "51820"}); err != nil {
			t.Fatalf("supported install failed: %v", err)
		}
		acquireAt := host.requireEvent(t, "cap_probe=")
		if !isAcquireCommand(host.snapshot()[acquireAt]) {
			t.Fatalf("event %d is not the acquisition command", acquireAt)
		}
		bootstrapAt := host.requireEvent(t, bootstrapMarker)
		if bootstrapAt < acquireAt {
			t.Fatalf("Docker bootstrap ran at event %d before acquisition at event %d", bootstrapAt, acquireAt)
		}
	})
}
