package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestXrayInstall_FreshFailureReportsLeftoverConfigNotRollback proves a failed
// fresh installation reports the real leftover state: there was no previous
// configuration to restore, the newly uploaded configuration stays on disk and
// removal of the failed container is not confirmed. It must not claim a
// rollback.
func TestXrayInstall_FreshFailureReportsLeftoverConfigNotRollback(t *testing.T) {
	mockSSH := &rollbackFaultMockSSHClient{
		mockXraySSHClient: newMockXraySSHClient(),
		failDockerRun:     true,
	}
	mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	server := &models.Server{ID: 961, Host: "192.0.2.161"}

	err := mgr.Install(context.Background(), server, map[string]any{"engine_profile": "modern_pq", "port": 443})
	if err == nil {
		t.Fatal("expected the injected docker run fault to fail the fresh installation")
	}
	if !errors.Is(err, ErrXrayFreshInstallLeftover) {
		t.Fatalf("error = %v, want ErrXrayFreshInstallLeftover", err)
	}
	if !errors.Is(err, ErrXrayContainerStart) {
		t.Fatalf("error = %v, want the failing stage ErrXrayContainerStart preserved", err)
	}
	if errors.Is(err, ErrXrayRollback) || errors.Is(err, ErrXrayConfigRestoredCleanupUnconfirmed) {
		t.Fatalf("error = %v, a fresh failure must not report a rollback outcome", err)
	}
	for _, want := range []string{
		"fresh installation failed",
		"new configuration remains on disk",
		"failed container removal was not confirmed",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "rolled back to previous container") {
		t.Fatalf("error = %q, a fresh failure must not claim a rollback", err.Error())
	}

	if mockSSH.uploads != 1 {
		t.Errorf("uploads = %d, want exactly the admitted configuration with no restore upload", mockSSH.uploads)
	}
	if hasCmd(mockSSH.commands, "docker rename", "amnezia-xray-backup") {
		t.Errorf("fresh failure must not rename a backup container; commands: %v", mockSSH.commands)
	}
	if !hasCmd(mockSSH.commands, "docker rm", "amnezia-xray") {
		t.Errorf("rollback must attempt to remove the failed container; commands: %v", mockSSH.commands)
	}

	leftover := mockSSH.files[XrayConfigPath]
	if len(leftover) == 0 {
		t.Fatal("expected the newly uploaded configuration to remain on disk")
	}
	parsed, parseErr := ParseXrayConfig(leftover)
	if parseErr != nil {
		t.Fatalf("ParseXrayConfig(leftover): %v", parseErr)
	}
	if len(parsed.Inbounds) == 0 || parsed.Inbounds[0].Port != 443 {
		t.Fatalf("leftover configuration inbounds = %+v, want the new port 443 listener", parsed.Inbounds)
	}
}

// cleanupRefusingMockSSH refuses the rollback's stop/remove of the failed
// container, leaving it on the host so the reported cleanup uncertainty
// describes a container that really is still present.
type cleanupRefusingMockSSH struct {
	*mockXraySSHClient
}

func (m *cleanupRefusingMockSSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if (strings.Contains(cmd, "docker stop") || strings.Contains(cmd, "docker rm")) &&
		strings.Contains(cmd, "amnezia-xray") && !strings.Contains(cmd, "amnezia-xray-backup") {
		return "", "permission denied", 1, fmt.Errorf("exit status 1")
	}
	return m.mockXraySSHClient.RunSudoCommand(ctx, cmd)
}

// TestXrayInstall_FreshReadinessFailureWithFailedCleanupReportsUncertainCleanup
// proves a fresh installation that fails readiness reports the config left on
// disk and the unconfirmed container cleanup, even when the removal command
// actually failed and the failed container is still present.
func TestXrayInstall_FreshReadinessFailureWithFailedCleanupReportsUncertainCleanup(t *testing.T) {
	base := newMockXraySSHClient()
	mockSSH := &cleanupRefusingMockSSH{mockXraySSHClient: base}
	mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	mgr.SetVLESSProbeFunc(func(context.Context, string, models.VLESSRealityParams, time.Duration) (int64, error) {
		return 0, errors.New("readiness handshake refused")
	})

	err := mgr.Install(context.Background(), &models.Server{ID: 962, Host: "192.0.2.162"}, map[string]any{"engine_profile": "modern_pq", "port": 443})
	if err == nil {
		t.Fatal("expected the failed readiness probe to fail the fresh installation")
	}
	if !errors.Is(err, ErrXrayFreshInstallLeftover) {
		t.Fatalf("error = %v, want ErrXrayFreshInstallLeftover", err)
	}
	if !errors.Is(err, ErrXrayReadiness) {
		t.Fatalf("error = %v, want the failing stage ErrXrayReadiness preserved", err)
	}
	if errors.Is(err, ErrXrayRollback) || errors.Is(err, ErrXrayConfigRestoredCleanupUnconfirmed) {
		t.Fatalf("error = %v, a fresh failure must not report a rollback outcome", err)
	}
	for _, want := range []string{"new configuration remains on disk", "failed container removal was not confirmed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("error = %q, a fresh failure must not claim a rollback", err.Error())
	}
	if !base.dockerAlive {
		t.Fatal("expected the refused removal to leave the failed container on the host")
	}
	if len(base.files[XrayConfigPath]) == 0 {
		t.Fatal("expected the newly uploaded configuration to remain on disk")
	}
	if base.uploads != 1 {
		t.Errorf("uploads = %d, want exactly the admitted configuration with no restore upload", base.uploads)
	}
}

// TestXrayInstall_ConfigOnlyFailureRestoresConfigButReportsUncertainCleanup
// drives a failed replacement that has a previous configuration but no previous
// container: the previous configuration is restored, and the outcome reports
// that cleanup of the failed container is not confirmed instead of claiming a
// full rollback.
func TestXrayInstall_ConfigOnlyFailureRestoresConfigButReportsUncertainCleanup(t *testing.T) {
	base := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "f1111111-2222-4333-8444-555555555555")
	base.files[XrayConfigPath] = append([]byte(nil), oldCfg...)
	no := false
	base.existingContainer = &no
	mockSSH := &rollbackFaultMockSSHClient{mockXraySSHClient: base, failDockerRun: true}
	mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	server := &models.Server{
		ID:   963,
		Host: "192.0.2.163",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "engine_profile": "legacy"},
		},
	}

	err := mgr.Install(context.Background(), server, map[string]any{"engine_profile": "modern_pq", "port": 9443})
	if err == nil {
		t.Fatal("expected the injected docker run fault to fail the replacement")
	}
	if !errors.Is(err, ErrXrayConfigRestoredCleanupUnconfirmed) {
		t.Fatalf("error = %v, want ErrXrayConfigRestoredCleanupUnconfirmed", err)
	}
	if !errors.Is(err, ErrXrayContainerStart) {
		t.Fatalf("error = %v, want the failing stage ErrXrayContainerStart preserved", err)
	}
	if errors.Is(err, ErrXrayRollback) || errors.Is(err, ErrXrayFreshInstallLeftover) {
		t.Fatalf("error = %v, want only the restored-config/unconfirmed-cleanup outcome", err)
	}
	for _, want := range []string{"previous configuration restored", "failed container removal was not confirmed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "rolled back to previous container") {
		t.Fatalf("error = %q, there was no previous container to roll back to", err.Error())
	}
	if !bytes.Equal(base.files[XrayConfigPath], oldCfg) {
		t.Fatal("rollback must restore the previous configuration bytes")
	}
	if base.uploads != 2 {
		t.Errorf("uploads = %d, want the admitted configuration followed by one restore upload", base.uploads)
	}
	if hasCmd(base.commands, "docker rename", "amnezia-xray-backup") {
		t.Errorf("no previous container existed, so no backup rename is expected; commands: %v", base.commands)
	}
}

// runAndRestoreFaultMockSSH fails the container launch and the rollback's
// restore upload, so a failed restoration is observable for a host that has a
// previous configuration but no previous container.
type runAndRestoreFaultMockSSH struct {
	*mockXraySSHClient
	mu      sync.Mutex
	uploads int
}

func (m *runAndRestoreFaultMockSSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "docker run") {
		return "", "docker: Error response from daemon: failed to create shim task", 125, fmt.Errorf("exit status 125")
	}
	return m.mockXraySSHClient.RunSudoCommand(ctx, cmd)
}

func (m *runAndRestoreFaultMockSSH) UploadSudoFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode) error {
	m.mu.Lock()
	m.uploads++
	n := m.uploads
	m.mu.Unlock()
	if n >= 2 {
		return errors.New("remote disk full")
	}
	return m.mockXraySSHClient.UploadSudoFile(ctx, remotePath, content, mode)
}

// TestXrayInstall_ConfigOnlyRestoreFailureReportsRollbackFailed proves a failed
// replacement that cannot restore its previous configuration reports the
// rollback failure instead of any rollback or leftover outcome.
func TestXrayInstall_ConfigOnlyRestoreFailureReportsRollbackFailed(t *testing.T) {
	base := newMockXraySSHClient()
	oldCfg := setupInitialXrayConfig(t, "e2222222-3333-4444-8555-666666666666")
	base.files[XrayConfigPath] = append([]byte(nil), oldCfg...)
	no := false
	base.existingContainer = &no
	mockSSH := &runAndRestoreFaultMockSSH{mockXraySSHClient: base}
	mgr := newTestXrayManagerWithServerLocks(&mockXrayPool{client: mockSSH}, awg.NewServerLockRegistry())
	server := &models.Server{
		ID:   964,
		Host: "192.0.2.164",
		Protocols: map[string]any{
			models.ProtocolVLESS: map[string]any{"installed": true, "port": 8443, "engine_profile": "legacy"},
		},
	}

	err := mgr.Install(context.Background(), server, map[string]any{"engine_profile": "modern_pq", "port": 9443})
	if err == nil {
		t.Fatal("expected the injected docker run fault to fail the replacement")
	}
	if !errors.Is(err, ErrXrayRollback) {
		t.Fatalf("error = %v, want ErrXrayRollback", err)
	}
	if !errors.Is(err, ErrXrayContainerStart) {
		t.Fatalf("error = %v, want the failing stage ErrXrayContainerStart preserved", err)
	}
	if errors.Is(err, ErrXrayFreshInstallLeftover) || errors.Is(err, ErrXrayConfigRestoredCleanupUnconfirmed) {
		t.Fatalf("error = %v, a failed restore must not report a restored or leftover outcome", err)
	}
	if !strings.Contains(err.Error(), "rollback failed to restore previous config") {
		t.Fatalf("error = %q, want rollback restore failure detail", err.Error())
	}
	if bytes.Equal(base.files[XrayConfigPath], oldCfg) {
		t.Fatal("the refused restore upload cannot have restored the previous configuration bytes")
	}
	if mockSSH.uploads != 2 {
		t.Errorf("uploads = %d, want the admitted configuration followed by the failed restore attempt", mockSSH.uploads)
	}
}
