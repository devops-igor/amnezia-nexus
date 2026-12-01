package awg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// TestRemoteLock_CanonicalClaimProtectsSuccessors pins the claim protocol's generation-safe
// reclamation and proves it functionally below. The acquisition guard is a kernel lock, so
// these snippets are the canonical lock's own protocol and nothing else.
func TestRemoteLock_CanonicalClaimProtectsSuccessors(t *testing.T) {
	ctx := context.Background()

	// 1. Verify that the generated claim protocol keeps the generation-safe TOCTOU
	//    verification and rollback, and that it is fenced by the kernel guard rather than by
	//    a gate directory.
	cmdStr := remoteLockAcquireCmd("test_resource", "test_token")
	expectedTokens := []string{
		`exec 9>>"$gate_path"`,
		`if ! flock -x -w "$remaining" 9; then`,
		`if [ "$claimed" -eq 1 ]; then acq_now=$(date +%s); published=0;`,
		`if [ "$ren_token" = "$stale_token" ] && [ $((ren_now - ren_mtime)) -ge 60 ] && { [ -z "$stale_ts" ] || [ "$ren_ts" = "$stale_ts" ]; } && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge 60 ]; }; then rm -rf "$flock_path.stale.$now.$$"; if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi;`,
		`if { [ ! -s "$flock_path.ownerless.$now.$$/owner" ] || [ -z "$ren_token" ]; } && [ $((ren_now - ren_mtime)) -ge 60 ]; then rm -rf "$flock_path.ownerless.$now.$$"; if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi;`,
		`if [ "$published" -ne 1 ]; then rm -rf "$flock_path" 2>/dev/null;`,
	}
	for _, expected := range expectedTokens {
		if !strings.Contains(cmdStr, expected) {
			t.Fatalf("remoteLockAcquireCmd missing expected claim-protocol snippet:\nExpected: %s\nGot cmd: %s", expected, cmdStr)
		}
	}
	// The guard must live on a name the pre-#222 directory gate never used, so a leftover
	// directory cannot block acquisition, and the legacy path may only be inspected.
	guardPath := remoteLockGuardPath("test_resource")
	if !strings.Contains(cmdStr, guardPath) {
		t.Fatalf("acquisition guard is not at the non-colliding guard path %q:\n%s", guardPath, cmdStr)
	}
	if strings.Contains(cmdStr, `gate_path=`+ssh.EscapeShellArg(remoteLockLegacyGatePath("test_resource"))) {
		t.Fatalf("acquisition guard reuses the legacy gate directory path:\n%s", cmdStr)
	}
	if !strings.Contains(cmdStr, "legacy_path=") || !strings.Contains(cmdStr, "before this version runs") {
		t.Fatalf("acquisition command is missing the quiesce refusal for legacy gate debris:\n%s", cmdStr)
	}
	// The retired mixed-version behaviour must not come back: an unproven legacy directory is
	// refused, never reported as a notice while acquisition proceeds beside it.
	if strings.Contains(cmdStr, "legacy-gate-notice") {
		t.Fatalf("acquisition command still carries the retired proceed-alongside notice:\n%s", cmdStr)
	}

	// The pre-fix gate directory must be gone: no gate owner record, no gate mkdir, and no
	// stale-gate recovery branch.
	for _, retired := range []string{`"$gate_path/owner"`, `mkdir "$gate_path"`, `mkdir "$flock_path.gate"`, `.stale.$g_now.`} {
		if strings.Contains(cmdStr, retired) {
			t.Fatalf("remoteLockAcquireCmd still carries the retired directory-gate step %q:\n%s", retired, cmdStr)
		}
	}

	// 2. Functional test: Existing owner token mismatch rolls back and preserves successor
	t.Run("ExistingOwner_SuccessorTokenMismatch_RollsBackAndPreservesSuccessor", func(t *testing.T) {
		runExistingOwnerMismatchRollbackTest(t, ctx)
	})

	// 3. Functional test: Ownerless directory where owner appears rolls back and preserves successor
	t.Run("OwnerlessStale_SuccessorWritesOwner_RollsBackAndPreservesSuccessor", func(t *testing.T) {
		runOwnerlessSuccessorWritesOwnerRollbackTest(t, ctx)
	})

	// 4. Functional test: Matching stale token correctly reclaims and deletes stale directory
	t.Run("MatchingStaleToken_RemovesStaleDirAndAllowsAcquisition", func(t *testing.T) {
		runMatchingStaleTokenReclaimTest(t, ctx)
	})

	// 5. End-to-end acquire and release execution with stale reclamation
	t.Run("EndToEnd_RemoteLockAcquireCmd_ReclaimsStaleLockCleanly", func(t *testing.T) {
		runEndToEndStaleReclaimTest(t, ctx)
	})
}

func runExistingOwnerMismatchRollbackTest(t *testing.T, ctx context.Context) {
	tempDir := t.TempDir()
	flockPath := filepath.Join(tempDir, "test.lock")
	staleToken := "stale-owner-token"
	successorToken := "successor-owner-token"

	now := time.Now().Unix()
	pid := os.Getpid()
	staleRenamedDir := fmt.Sprintf("%s.stale.%d.%d", flockPath, now, pid)

	if err := os.MkdirAll(staleRenamedDir, 0755); err != nil {
		t.Fatalf("failed to create simulated stale directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleRenamedDir, "owner"), []byte(successorToken+"\n"), 0644); err != nil {
		t.Fatalf("failed to write successor owner file: %v", err)
	}

	shCmd := fmt.Sprintf(
		`flock_path="%s"; stale_token="%s"; now="%d"; ren_now="%d"; ren_mtime=0; ren_info=$(cat "%s.stale.%d.%d/owner" 2>/dev/null); set -- $ren_info; ren_token="$1"; ren_ts="$2"; if [ "$ren_token" = "$stale_token" ] && [ $((ren_now - ren_mtime)) -ge 60 ] && { [ -z "$stale_ts" ] || [ "$ren_ts" = "$stale_ts" ]; } && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge 60 ]; }; then rm -rf "%s.stale.%d.%d"; else mv "%s.stale.%d.%d" "$flock_path" 2>/dev/null; fi`,
		flockPath, staleToken, now, now+100, flockPath, now, pid, flockPath, now, pid, flockPath, now, pid,
	)
	out, err := exec.CommandContext(ctx, "bash", "-c", shCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("failed executing shell TOCTOU block: %v (out: %s)", err, string(out))
	}

	if _, err := os.Stat(flockPath); os.IsNotExist(err) {
		t.Fatalf("successor lock directory was not restored after token mismatch!")
	}

	ownerBytes, err := os.ReadFile(filepath.Join(flockPath, "owner"))
	if err != nil {
		t.Fatalf("failed to read restored owner file: %v", err)
	}
	if strings.TrimSpace(string(ownerBytes)) != successorToken {
		t.Fatalf("expected restored owner %s, got: %s", successorToken, strings.TrimSpace(string(ownerBytes)))
	}

	if _, err := os.Stat(staleRenamedDir); !os.IsNotExist(err) {
		t.Fatalf("stale renamed directory still exists after restore!")
	}
}

func runOwnerlessSuccessorWritesOwnerRollbackTest(t *testing.T, ctx context.Context) {
	tempDir := t.TempDir()
	flockPath := filepath.Join(tempDir, "test.lock")
	successorToken := "successor-ownerless-token"

	now := time.Now().Unix()
	pid := os.Getpid()
	ownerlessRenamedDir := fmt.Sprintf("%s.ownerless.%d.%d", flockPath, now, pid)

	if err := os.MkdirAll(ownerlessRenamedDir, 0755); err != nil {
		t.Fatalf("failed to create simulated ownerless directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ownerlessRenamedDir, "owner"), []byte(successorToken+"\n"), 0644); err != nil {
		t.Fatalf("failed to write successor owner file: %v", err)
	}

	shCmd := fmt.Sprintf(
		`flock_path="%s"; now="%d"; ren_now="%d"; ren_mtime=0; ren_info=$(cat "%s.ownerless.%d.%d/owner" 2>/dev/null); set -- $ren_info; ren_token="$1"; if { [ ! -s "%s.ownerless.%d.%d/owner" ] || [ -z "$ren_token" ]; } && [ $((ren_now - ren_mtime)) -ge 60 ]; then rm -rf "%s.ownerless.%d.%d"; else mv "%s.ownerless.%d.%d" "$flock_path" 2>/dev/null; fi`,
		flockPath, now, now+100, flockPath, now, pid, flockPath, now, pid, flockPath, now, pid, flockPath, now, pid,
	)
	out, err := exec.CommandContext(ctx, "bash", "-c", shCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("failed executing shell TOCTOU block: %v (out: %s)", err, string(out))
	}

	if _, err := os.Stat(flockPath); os.IsNotExist(err) {
		t.Fatalf("successor lock directory was not restored after owner file detected!")
	}

	ownerBytes, err := os.ReadFile(filepath.Join(flockPath, "owner"))
	if err != nil {
		t.Fatalf("failed to read restored owner file: %v", err)
	}
	if strings.TrimSpace(string(ownerBytes)) != successorToken {
		t.Fatalf("expected restored owner %s, got: %s", successorToken, strings.TrimSpace(string(ownerBytes)))
	}
}

func runMatchingStaleTokenReclaimTest(t *testing.T, ctx context.Context) {
	tempDir := t.TempDir()
	flockPath := filepath.Join(tempDir, "test.lock")
	staleToken := "matching-stale-token"

	now := time.Now().Unix()
	pid := os.Getpid()
	staleRenamedDir := fmt.Sprintf("%s.stale.%d.%d", flockPath, now, pid)

	if err := os.MkdirAll(staleRenamedDir, 0755); err != nil {
		t.Fatalf("failed to create simulated stale directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleRenamedDir, "owner"), []byte(staleToken+"\n"), 0644); err != nil {
		t.Fatalf("failed to write stale owner file: %v", err)
	}

	shCmd := fmt.Sprintf(
		`flock_path="%s"; stale_token="%s"; now="%d"; ren_now="%d"; ren_mtime=0; ren_info=$(cat "%s.stale.%d.%d/owner" 2>/dev/null); set -- $ren_info; ren_token="$1"; ren_ts="$2"; if [ "$ren_token" = "$stale_token" ] && [ $((ren_now - ren_mtime)) -ge 60 ] && { [ -z "$stale_ts" ] || [ "$ren_ts" = "$stale_ts" ]; } && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge 60 ]; }; then rm -rf "%s.stale.%d.%d"; else mv "%s.stale.%d.%d" "$flock_path" 2>/dev/null; fi`,
		flockPath, staleToken, now, now+100, flockPath, now, pid, flockPath, now, pid, flockPath, now, pid,
	)
	out, err := exec.CommandContext(ctx, "bash", "-c", shCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("failed executing shell TOCTOU block: %v (out: %s)", err, string(out))
	}

	if _, err := os.Stat(staleRenamedDir); !os.IsNotExist(err) {
		t.Fatalf("stale directory should have been removed when tokens matched!")
	}
}

func runEndToEndStaleReclaimTest(t *testing.T, ctx context.Context) {
	resName := fmt.Sprintf("toctou_e2e_%d", time.Now().UnixNano())
	lockPath := remoteLockPath(resName)
	_ = os.RemoveAll(lockPath)
	defer func() { _ = os.RemoveAll(lockPath) }()

	if err := os.MkdirAll(lockPath, 0755); err != nil {
		t.Fatalf("failed to create lock directory: %v", err)
	}
	staleToken := "old-stale-token-123"
	if err := os.WriteFile(filepath.Join(lockPath, "owner"), []byte(staleToken+"\n"), 0644); err != nil {
		t.Fatalf("failed to write owner file: %v", err)
	}
	past := time.Now().Add(-120 * time.Second)
	_ = os.Chtimes(lockPath, past, past)

	newToken := "new-successor-token-456"
	acqCmd := remoteLockAcquireCmd(resName, newToken)
	cmd := exec.CommandContext(ctx, "bash", "-c", acqCmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to acquire lock after stale reclamation: %v (out: %s)", err, string(out))
	}

	ownerData, err := os.ReadFile(filepath.Join(lockPath, "owner"))
	if err != nil {
		t.Fatalf("failed to read acquired owner: %v", err)
	}
	fields := strings.Fields(string(ownerData))
	if len(fields) == 0 || fields[0] != newToken {
		t.Fatalf("expected owner token %s, got: %s", newToken, strings.TrimSpace(string(ownerData)))
	}
	if len(fields) < 2 {
		t.Fatalf("expected generation metadata timestamp in owner file, got: %s", strings.TrimSpace(string(ownerData)))
	}

	relCmd := remoteLockReleaseCmd(resName, newToken)
	if relOut, relErr := exec.CommandContext(ctx, "bash", "-c", relCmd).CombinedOutput(); relErr != nil {
		t.Fatalf("failed to release lock: %v (out: %s)", relErr, string(relOut))
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock directory still exists after release!")
	}
}

func setupAbandonedStaleLock(t *testing.T, lockPath, token string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(lockPath, 0755); err != nil {
		t.Fatalf("failed to create initial lock dir: %v", err)
	}
	pastTime := time.Now().Add(-age)
	if err := os.WriteFile(filepath.Join(lockPath, "owner"), []byte(fmt.Sprintf("%s %d\n", token, pastTime.Unix())), 0644); err != nil {
		t.Fatalf("failed to write initial owner: %v", err)
	}
	if err := os.Chtimes(lockPath, pastTime, pastTime); err != nil {
		t.Fatalf("failed to set past mtime: %v", err)
	}
}

func waitForBarrierFile(t *testing.T, barrierFile string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(barrierFile); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for barrier file: %s", barrierFile)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertLockOwnerEquals(t *testing.T, lockPath, expectedToken, errorContext string) {
	t.Helper()
	ownerBytes, err := os.ReadFile(filepath.Join(lockPath, "owner"))
	if err != nil {
		t.Fatalf("%s: failed to read owner file: %v", errorContext, err)
	}
	fields := strings.Fields(string(ownerBytes))
	if len(fields) == 0 || fields[0] != expectedToken {
		t.Fatalf("%s: expected owner %s, got %s", errorContext, expectedToken, strings.TrimSpace(string(ownerBytes)))
	}
}

func releaseLockAssertSuccess(t *testing.T, ctx context.Context, resName, token string) {
	t.Helper()
	relCmd := remoteLockReleaseCmd(resName, token)
	out, err := exec.CommandContext(ctx, "bash", "-c", relCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("failed to release lock for %s: %v (out: %s)", token, err, string(out))
	}
}

func TestAWGManager_ResolveLockResource_StableUnderTransientDiscoveryGlitch(t *testing.T) {
	ctx := context.Background()

	// 1. Transient discovery error resolves to physical interface target
	t.Run("TransientDiscoveryError_ResolvesPhysicalInterface", func(t *testing.T) {
		client := newMockAWGSSHClient()
		client.host = "192.0.2.1"
		client.port = 22

		client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "docker ps") {
				return "", "transient docker daemon glitch", 1, errors.New("transient docker daemon glitch")
			}
			return "OK", "", 0, nil
		}

		mgr := NewAWGManager(&mockAWGSSHProvider{client: client})
		res := mgr.ResolveLockResource(ctx, client, 42)

		if res != "iface_awg0" {
			t.Fatalf("expected iface_awg0 under transient error, got: %s", res)
		}
		if p := remoteLockPath(res); p != "/tmp/amnezia_awg_iface_awg0.lock" {
			t.Fatalf("expected lock path /tmp/amnezia_awg_iface_awg0.lock, got: %s", p)
		}
	})

	// 2. Cached container for server keeps resolution stable on physical interface
	t.Run("CachedContainerForServer_StableWhenClientDiscoveryFails", func(t *testing.T) {
		client := newMockAWGSSHClient()
		client.host = "192.0.2.2"
		client.port = 22

		client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "docker ps") {
				return "", "docker daemon unreachable", 1, errors.New("docker daemon unreachable")
			}
			return "OK", "", 0, nil
		}

		mgr := NewAWGManager(&mockAWGSSHProvider{client: client})
		mgr.setCachedContainer("id:42", "amnezia-awg")

		res := mgr.ResolveLockResource(ctx, client, 42)
		if res != "iface_awg0" {
			t.Fatalf("expected iface_awg0, got: %s", res)
		}
	})

	// 3. Cached container for client keeps resolution stable on physical interface
	t.Run("CachedContainerForClient_StableAcrossCalls", func(t *testing.T) {
		client := newMockAWGSSHClient()
		client.host = "192.0.2.3"
		client.port = 22

		mgr := NewAWGManager(&mockAWGSSHProvider{client: client})
		mgr.setCachedContainerForClient(client, "amnezia-awg")

		res := mgr.ResolveLockResource(ctx, client, 42)
		if res != "iface_awg0" {
			t.Fatalf("expected iface_awg0, got: %s", res)
		}
	})

	// 4. Nil client resolves to physical interface target
	t.Run("NilClient_UsesCachedServerContainer", func(t *testing.T) {
		mgr := NewAWGManager(nil)
		mgr.setCachedContainer("id:55", "amnezia-awg")

		res := mgr.ResolveLockResource(ctx, nil, 55)
		if res != "iface_awg0" {
			t.Fatalf("expected iface_awg0 from cached server container, got: %s", res)
		}
	})

	// 5. Distinct server IDs resolve to identical physical interface lock
	t.Run("NilClient_NoCache_FallsBackToServerID", func(t *testing.T) {
		mgr := NewAWGManager(nil)
		res1 := mgr.ResolveLockResource(ctx, nil, 99)
		res2 := mgr.ResolveLockResource(ctx, nil, 101)
		if res1 != "iface_awg0" || res2 != "iface_awg0" {
			t.Fatalf("expected iface_awg0 for both server IDs, got %s and %s", res1, res2)
		}
		if res1 != res2 {
			t.Fatalf("distinct server IDs must resolve to identical lock resource: %s != %s", res1, res2)
		}
	})
}

func newSharedHostSSHClient(serverID int64, dockerHealthy *atomic.Bool, configPath string) *mockAWGSSHClient {
	_ = configPath
	mock := newMockAWGSSHClient()
	mock.host = "192.0.2.100"
	mock.port = 22
	mock.serverID = &serverID

	mock.sudoCmdHandler = func(cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "docker ps") {
			if !dockerHealthy.Load() {
				return "", "docker daemon unreachable", 1, errors.New("docker daemon unreachable")
			}
			return "amnezia-awg\n", "", 0, nil
		}
		execCmd := exec.Command("bash", "-c", cmd)
		out, err := execCmd.CombinedOutput()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return string(out), string(out), exitErr.ExitCode(), err
			}
			return string(out), string(out), 1, err
		}
		return string(out), "", 0, nil
	}

	return mock
}

func runSharedHostWorker(
	ctx context.Context,
	wg *sync.WaitGroup,
	mgr *AWGManager,
	client ssh.SSHClient,
	serverID int64,
	peerBlock string,
	configPath string,
	startGate <-chan struct{},
	dockerHealthy *atomic.Bool,
	activeCount *atomic.Int32,
	maxConcurrent *atomic.Int32,
	errs chan<- error,
) {
	defer wg.Done()
	<-startGate

	unlock, err := mgr.acquireRemoteServerLock(ctx, client, serverID)
	if err != nil {
		errs <- fmt.Errorf("server %d failed to acquire lock: %w", serverID, err)
		return
	}
	defer unlock()

	cur := activeCount.Add(1)
	defer activeCount.Add(-1)

	for {
		max := maxConcurrent.Load()
		if cur > max {
			if maxConcurrent.CompareAndSwap(max, cur) {
				break
			}
		} else {
			break
		}
	}

	// Simulate Docker recovery during configuration read/write
	dockerHealthy.Store(true)

	currentBytes, err := os.ReadFile(configPath)
	if err != nil {
		errs <- fmt.Errorf("server %d failed to read config: %w", serverID, err)
		return
	}

	// Sleep briefly to force contention and verify mutual exclusion prevents lost updates
	time.Sleep(60 * time.Millisecond)

	newContent := string(currentBytes) + peerBlock
	if err := os.WriteFile(configPath, []byte(newContent), 0600); err != nil {
		errs <- fmt.Errorf("server %d failed to write updated config: %w", serverID, err)
		return
	}
}

func TestRemoteLock_DiscoveryFailureAndRecovery_ZeroLostUpdates(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available on this environment")
	}

	ctx := context.Background()
	serverID1 := int64(301)
	serverID2 := int64(302)

	canonicalLockPath := "/tmp/amnezia_awg_iface_awg0.lock"
	_ = os.RemoveAll(canonicalLockPath)
	_ = os.RemoveAll(remoteLockGuardPath("iface_awg0"))
	_ = os.RemoveAll(remoteLockLegacyGatePath("iface_awg0"))
	defer func() {
		_ = os.RemoveAll(canonicalLockPath)
		_ = os.RemoveAll(remoteLockGuardPath("iface_awg0"))
		_ = os.RemoveAll(remoteLockLegacyGatePath("iface_awg0"))
	}()

	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "awg0.conf")
	initialConfig := "[Interface]\nAddress = 10.66.66.1/24\nListenPort = 51820\nPrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	if err := os.WriteFile(configPath, []byte(initialConfig), 0600); err != nil {
		t.Fatalf("failed to write initial config: %v", err)
	}

	var dockerHealthy atomic.Bool
	dockerHealthy.Store(false)

	client1 := newSharedHostSSHClient(serverID1, &dockerHealthy, configPath)
	client2 := newSharedHostSSHClient(serverID2, &dockerHealthy, configPath)

	mgr1 := NewAWGManager(&mockAWGSSHProvider{client: client1})
	mgr2 := NewAWGManager(&mockAWGSSHProvider{client: client2})

	// 1. Assert both distinct server IDs resolve to the exact same physical lock path under discovery failure
	res1 := mgr1.ResolveLockResource(ctx, client1, serverID1)
	res2 := mgr2.ResolveLockResource(ctx, client2, serverID2)

	if res1 != "iface_awg0" || res2 != "iface_awg0" {
		t.Fatalf("expected both to resolve to iface_awg0, got res1=%s res2=%s", res1, res2)
	}
	if res1 != res2 {
		t.Fatalf("expected identical resource across server IDs, got res1=%s res2=%s", res1, res2)
	}

	path1 := remoteLockPath(res1)
	path2 := remoteLockPath(res2)
	if path1 != canonicalLockPath || path2 != canonicalLockPath {
		t.Fatalf("expected canonical lock path %s, got path1=%s path2=%s", canonicalLockPath, path1, path2)
	}

	// 2. Assert concurrent lock acquisition serializes strictly and survives Docker recovery with zero lost updates
	var (
		activeCount   atomic.Int32
		maxConcurrent atomic.Int32
		wg            sync.WaitGroup
		errs          = make(chan error, 2)
	)

	startGate := make(chan struct{})

	peer1Block := "\n[Peer]\nPublicKey = PeerKey1111111111111111111111111111111111111\nAllowedIPs = 10.66.66.2/32\n"
	peer2Block := "\n[Peer]\nPublicKey = PeerKey2222222222222222222222222222222222222\nAllowedIPs = 10.66.66.3/32\n"

	wg.Add(2)
	go runSharedHostWorker(ctx, &wg, mgr1, client1, serverID1, peer1Block, configPath, startGate, &dockerHealthy, &activeCount, &maxConcurrent, errs)
	go runSharedHostWorker(ctx, &wg, mgr2, client2, serverID2, peer2Block, configPath, startGate, &dockerHealthy, &activeCount, &maxConcurrent, errs)

	close(startGate)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("worker failed: %v", err)
		}
	}

	if max := maxConcurrent.Load(); max != 1 {
		t.Fatalf("MUTUAL EXCLUSION BROKEN: expected maxConcurrent=1, got: %d", max)
	}

	finalBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("failed to read final config: %v", err)
	}
	finalContent := string(finalBytes)

	if !strings.Contains(finalContent, "PeerKey1111111111111111111111111111111111111") {
		t.Fatalf("LOST UPDATE: Peer 1 was overwritten or missing from final config:\n%s", finalContent)
	}
	if !strings.Contains(finalContent, "PeerKey2222222222222222222222222222222222222") {
		t.Fatalf("LOST UPDATE: Peer 2 was overwritten or missing from final config:\n%s", finalContent)
	}

	if _, err := os.Stat(canonicalLockPath); !os.IsNotExist(err) {
		t.Fatalf("canonical lock directory still exists after both released")
	}
}

func awaitNextContenderAcquisition(t *testing.T, numContenders int, completed []bool, contenderAcquired []chan struct{}, contenderErrs []chan error) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i := 0; i < numContenders; i++ {
			if completed[i] {
				continue
			}
			select {
			case <-contenderAcquired[i]:
				return i
			case err := <-contenderErrs[i]:
				t.Fatalf("contender %d error: %v", i+1, err)
			default:
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for next contender to acquire lock")
	return -1
}

func assertNoOtherContenderAcquired(t *testing.T, winnerIdx int, numContenders int, completed []bool, contenderAcquired []chan struct{}) {
	t.Helper()
	for i := 0; i < numContenders; i++ {
		if i == winnerIdx || completed[i] {
			continue
		}
		select {
		case <-contenderAcquired[i]:
			t.Fatalf("MUTUAL EXCLUSION BROKEN: contender %d acquired while contender %d was holding lock", i+1, winnerIdx+1)
		default:
		}
	}
}
