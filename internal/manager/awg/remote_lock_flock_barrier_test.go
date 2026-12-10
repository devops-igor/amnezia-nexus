package awg

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// Barrier controls for the kernel-flock acquisition guard. Each test parks a real
// subprocess at a named point of the generated shell with a file barrier, asserts the
// property while that subprocess is provably parked, and then pairs the assertion with a
// negative control that runs the pre-fix directory-gate command through the same steps:
// the guarded property must hold only for the delivered command, and the pre-fix command
// must be seen to lose it.
//
// No test here sleeps as a synchronisation primitive: the barrier file is the only signal
// that the parked participant has reached its point, and every wait is bounded and fails
// with the participant's own output.

// TestRemoteLock_GuardFencesVacantCanonicalLock covers the state the pre-fix gate mutex
// existed for - a held guard with a vacant canonical lock - and the state that replaces its
// stale-gate recovery: a guard file left on disk with nobody holding it.
func TestRemoteLock_GuardFencesVacantCanonicalLock(t *testing.T) {
	t.Run("a held guard fences a vacant canonical lock", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		snippet, waitHit, resume := barrier(t)
		holder, holderOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, "guard-keeper"), `claimed=0; `, snippet))
		waitHit()
		if !guardIsHeld(t, guardPath) {
			t.Fatal("guard is not held while its holder is parked")
		}

		code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "vacant-contender")))
		if code != 1 || !strings.Contains(out, "timed out waiting for remote lock") {
			t.Fatalf("contender acquired or failed differently against a held guard: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatal("contender created the canonical lock while the guard was held")
		}

		resume()
		if code := waitForExit(t, holder, holderOut, 10*time.Second); code != 0 {
			t.Fatalf("guard keeper exited %d, output:\n%s", code, holderOut.String())
		}
		assertLockOwnerEquals(t, lockPath, "guard-keeper", "guard keeper acquired after its barrier")
		releaseLockAssertSuccess(t, t.Context(), res, "guard-keeper")
	})

	t.Run("a leftover guard file is inert and is never removed", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		// Nobody holds this guard; its presence and age carry no ownership meaning.
		if err := os.WriteFile(guardPath, nil, 0o644); err != nil {
			t.Fatalf("failed to stage a leftover guard file: %v", err)
		}
		aged := time.Now().Add(-time.Hour)
		if err := os.Chtimes(guardPath, aged, aged); err != nil {
			t.Fatalf("failed to age the leftover guard file: %v", err)
		}

		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "inert-guard-holder"))); code != 0 {
			t.Fatalf("a leftover guard file blocked acquisition: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, "inert-guard-holder", "acquired past a leftover guard file")
		releaseLockAssertSuccess(t, t.Context(), res, "inert-guard-holder")

		// Removing the guard would let a later contender lock a fresh inode, so neither
		// acquisition nor release may delete it.
		if _, err := os.Lstat(guardPath); err != nil {
			t.Fatalf("guard file was removed by acquisition or release: %v", err)
		}
	})
}

// TestRemoteLock_GuardRequiresFlock proves acquisition refuses with a specific error when
// the host has no flock, rather than reporting the acquisition timeout for a guard it never
// held, and that the same command acquires when flock is present.
func TestRemoteLock_GuardRequiresFlock(t *testing.T) {
	res, lockPath := scratchLock(t)
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock not available on this environment")
	}

	// A PATH holding everything the guard needs except flock. Every external command the
	// refusal path can reach must be present, or the test would pass for the wrong reason.
	binDir := t.TempDir()
	for _, name := range []string{"date", "mkdir", "stat", "cat", "mv", "rm", "sleep"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not available on this environment", name)
		}
		if err := os.Symlink(target, filepath.Join(binDir, name)); err != nil {
			t.Fatalf("failed to stage %s in the restricted PATH: %v", name, err)
		}
	}

	restricted := exec.Command("bash", "-c", bounded(remoteLockAcquireCmd(res, "no-flock-host")))
	restricted.Env = append(os.Environ(), "PATH="+binDir)
	out, err := restricted.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != remoteLockExitCapabilityUnsupported {
		t.Fatalf("acquisition without flock did not fail closed: err=%v out=%s", err, out)
	}
	if !strings.Contains(string(out), "flock is not available on this host") {
		t.Fatalf("refusal did not name the missing flock prerequisite: out=%s", out)
	}
	if _, statErr := os.Lstat(lockPath); !os.IsNotExist(statErr) {
		t.Fatal("acquisition without flock left a canonical lock behind")
	}

	// Control: the same generated command acquires when flock is on PATH.
	if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "no-flock-host"))); code != 0 {
		t.Fatalf("control acquisition with flock present failed: exit=%d out=%s", code, out)
	}
	assertLockOwnerEquals(t, lockPath, "no-flock-host", "control acquisition")

	// Release refuses on the same prerequisite and leaves the lock in place.
	restrictedRelease := exec.Command("bash", "-c", remoteLockReleaseCmd(res, "no-flock-host"))
	restrictedRelease.Env = append(os.Environ(), "PATH="+binDir)
	relOut, relErr := restrictedRelease.CombinedOutput()
	var relExit *exec.ExitError
	if !errors.As(relErr, &relExit) || relExit.ExitCode() != remoteLockExitCapabilityUnsupported {
		t.Fatalf("release without flock did not fail closed: err=%v out=%s", relErr, relOut)
	}
	if !strings.Contains(string(relOut), "refusing to release") {
		t.Fatalf("release refusal did not name the missing flock prerequisite: out=%s", relOut)
	}
	assertLockOwnerEquals(t, lockPath, "no-flock-host", "release without flock left the lock in place")

	releaseLockAssertSuccess(t, t.Context(), res, "no-flock-host")
}

// lockedBuffer collects a subprocess's output while the test may read it concurrently.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// pauseAfter inserts one barrier statement immediately after a unique anchor of a
// generated command. An absent or ambiguous anchor fails the test instead of silently
// parking nothing.
func pauseAfter(t *testing.T, cmd, anchor, snippet string) string {
	t.Helper()
	if got := strings.Count(cmd, anchor); got != 1 {
		t.Fatalf("expected exactly 1 occurrence of anchor %q, found %d", anchor, got)
	}
	return strings.Replace(cmd, anchor, anchor+snippet, 1)
}

// startHolder runs a generated command in its own process group, so a test can kill the
// holder together with everything it spawned. That is what "the holder died" means for a
// kernel lock held on an inherited descriptor.
func startHolder(t *testing.T, cmd string) (*exec.Cmd, *lockedBuffer) {
	t.Helper()
	c := exec.Command("bash", "-c", cmd)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &lockedBuffer{}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		t.Fatalf("start holder subprocess: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		_ = c.Wait()
	})
	return c, out
}

// waitForExit waits for a holder subprocess to exit and returns its status. Expiry kills
// the process group and fails with what the subprocess printed.
func waitForExit(t *testing.T, c *exec.Cmd, out *lockedBuffer, bound time.Duration) int {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(bound):
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		<-done
		t.Fatalf("holder subprocess did not exit within %v. output:\n%s", bound, out.String())
	}
	return c.ProcessState.ExitCode()
}

// guardIsHeld reports whether some process currently holds a kernel lock on the guard.
// A probe on the guard itself is a separate open file description, so it cannot be
// satisfied by the probing process's own inheritance.
func guardIsHeld(t *testing.T, guardPath string) bool {
	t.Helper()
	probe := "flock -n " + ssh.EscapeShellArg(guardPath) + " -c true"
	out, err := exec.Command("bash", "-c", probe).CombinedOutput()
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return true
	}
	t.Fatalf("guard probe on %s could not run: %v (out: %s)", guardPath, err, out)
	return false
}

// ageCanonicalLock moves the canonical lock directory's modification time into the past,
// which is the clock every reclaim decision reads. A claim that holds the guard for longer
// than the stale-object age - a suspended or badly loaded host - reaches exactly this
// state, and no test may reach it by waiting.
func ageCanonicalLock(t *testing.T, lockPath string, age time.Duration) {
	t.Helper()
	past := time.Now().Add(-age)
	if err := os.Chtimes(lockPath, past, past); err != nil {
		t.Fatalf("failed to age canonical lock %s: %v", lockPath, err)
	}
}

// assertNoStagingOfOtherClaims proves a refused contender left no renamed or staged object
// behind, which is what a partially executed reclaim would produce.
func assertNoStagingOfOtherClaims(t *testing.T, lockPath string) {
	t.Helper()
	for _, pattern := range []string{lockPath + ".stale.*", lockPath + ".ownerless.*", lockPath + ".objstale.*"} {
		if matches := mustGlob(t, pattern); len(matches) > 0 {
			t.Fatalf("refused contender staged objects from another participant's claim: %v", matches)
		}
	}
}

// TestRemoteLock_OwnerMetadataPublishedBeforeGuardRelease parks a participant between the
// canonical mkdir and the publication of its owner record, then asks whether a second
// contender can treat that half-built lock as an abandoned, ownerless one.
func TestRemoteLock_OwnerMetadataPublishedBeforeGuardRelease(t *testing.T) {
	const custodian = "publication-owner"

	t.Run("guard holds the window shut", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)
		ownerPath := filepath.Join(lockPath, "owner")

		snippet, waitHit, resume := barrier(t)
		holder, holderOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, custodian),
			`if [ "$claimed" -eq 1 ]; then `, snippet))
		waitHit()

		// The window under test: the canonical directory exists, its owner record does not,
		// and the participant is still inside the guarded region.
		if fi, err := os.Lstat(lockPath); err != nil || !fi.IsDir() {
			t.Fatalf("expected the canonical lock directory inside the guarded region: %v", err)
		}
		if _, err := os.Lstat(ownerPath); !os.IsNotExist(err) {
			t.Fatalf("owner record already published before the barrier: %v", err)
		}
		if !guardIsHeld(t, guardPath) {
			t.Fatal("acquisition guard is not held while a participant is inside the guarded region")
		}

		// A slow claim can hold this window past the stale-object age.
		ageCanonicalLock(t, lockPath, 2*remoteLockObjectStaleSeconds*time.Second)

		contender := bounded(remoteLockAcquireCmd(res, "contender-under-publication"))
		code, out := runShell(t, contender)
		if code != 1 || !strings.Contains(out, "timed out waiting for remote lock") {
			t.Fatalf("contender was not refused while the owner record was unpublished: exit=%d out=%s", code, out)
		}
		if data, err := os.ReadFile(ownerPath); err == nil {
			t.Fatalf("contender published an owner record inside another participant's claim: %q", data)
		}
		assertNoStagingOfOtherClaims(t, lockPath)

		resume()
		if code := waitForExit(t, holder, holderOut, 10*time.Second); code != 0 {
			t.Fatalf("custodian exited %d, output:\n%s", code, holderOut.String())
		}
		assertLockOwnerEquals(t, lockPath, custodian, "owner record published before the guard was released")
		releaseLockAssertSuccess(t, t.Context(), res, custodian)
	})

	t.Run("pre-fix directory gate admits a contender inside the window", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		ownerPath := filepath.Join(lockPath, "owner")

		snippet, waitHit, resume := barrier(t)
		// The pre-fix command releases its gate directory before it leaves the loop, and
		// publishes the owner record afterwards, so the window is between `done` and the
		// publication.
		holder, holderOut := startHolder(t, pauseAfter(t,
			legacyAcquireCmd(res, custodian), `done; `, snippet))
		waitHit()

		if fi, err := os.Lstat(lockPath); err != nil || !fi.IsDir() {
			t.Fatalf("expected the pre-fix canonical lock directory: %v", err)
		}
		if _, err := os.Lstat(ownerPath); !os.IsNotExist(err) {
			t.Fatalf("owner record already published before the barrier: %v", err)
		}
		ageCanonicalLock(t, lockPath, 2*remoteLockObjectStaleSeconds*time.Second)

		const intruder = "contender-under-publication"
		code, out := runShell(t, bounded(legacyAcquireCmd(res, intruder)))
		if code != 0 {
			t.Fatalf("pre-fix control did not reproduce the defect: contender was refused, exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, intruder, "pre-fix: contender claimed the ownerless lock")

		resume()
		waitForExit(t, holder, holderOut, 10*time.Second)
		// The original custodian now overwrites the record of the lock somebody else holds,
		// which is the mutual-exclusion loss this control reproduces.
		assertLockOwnerEquals(t, lockPath, custodian, "pre-fix: custodian overwrote the contender's record")
	})
}

// TestRemoteLock_ReleaseDoesNotDisplaceContenderHoldingGuard parks a contender inside the
// guarded region and asks whether the lock holder's release disturbs it.
func TestRemoteLock_ReleaseDoesNotDisplaceContenderHoldingGuard(t *testing.T) {
	const holderToken = "release-owner"
	const contenderToken = "guard-holder"

	t.Run("release waits for the guard instead of removing the lock", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		if code, out := runShell(t, remoteLockAcquireCmd(res, holderToken)); code != 0 {
			t.Fatalf("initial acquire failed: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, holderToken, "initial holder")

		snippet, waitHit, resume := barrier(t)
		contender, contenderOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, contenderToken), `claimed=0; `, snippet))
		waitHit()
		if !guardIsHeld(t, guardPath) {
			t.Fatal("contender is not holding the acquisition guard")
		}

		// A release that cannot take the guard must refuse: removing the canonical lock now
		// would pull it out from under the contender's critical section.
		refusingRelease := strings.Replace(remoteLockReleaseCmd(res, holderToken), "guard_wait=3", "guard_wait=0", 1)
		if code, out := runShell(t, refusingRelease); code == 0 || !strings.Contains(out, "refusing to release") {
			t.Fatalf("release did not refuse while a contender held the guard: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, holderToken, "canonical lock intact while the contender held the guard")
		if _, err := os.Lstat(guardPath); err != nil {
			t.Fatalf("release removed or renamed the guard: %v", err)
		}
		if !guardIsHeld(t, guardPath) {
			t.Fatal("release disturbed the guard a contender holds")
		}

		// The contender resumes, finds the lock live and backs off; release then completes
		// through the same guard, and the contender is the next holder.
		resume()
		if code, out := runShell(t, remoteLockReleaseCmd(res, holderToken)); code != 0 {
			t.Fatalf("release after the contender left the guard failed: exit=%d out=%s", code, out)
		}
		if code := waitForExit(t, contender, contenderOut, 20*time.Second); code != 0 {
			t.Fatalf("contender exited %d after the holder released, output:\n%s", code, contenderOut.String())
		}
		assertLockOwnerEquals(t, lockPath, contenderToken, "contender acquired after the coordinated release")
		releaseLockAssertSuccess(t, t.Context(), res, contenderToken)
	})

	t.Run("pre-fix release removes the lock under a parked contender", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		gatePath := remoteLockLegacyGatePath(res)

		if code, out := runShell(t, legacyAcquireCmd(res, holderToken)); code != 0 {
			t.Fatalf("pre-fix acquire failed: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, holderToken, "pre-fix initial holder")

		snippet, waitHit, resume := barrier(t)
		gateOwnerWrite := `echo '` + contenderToken + `' "$g_acq_ts" > "$gate_path/owner" 2>/dev/null;`
		contender, contenderOut := startHolder(t, pauseAfter(t,
			legacyAcquireCmd(res, contenderToken), gateOwnerWrite, snippet))
		waitHit()
		if _, err := os.Lstat(gatePath); err != nil {
			t.Fatalf("pre-fix contender is not holding the gate directory: %v", err)
		}

		code, out := runShell(t, legacyReleaseCmd(res, holderToken))
		if code != 0 {
			t.Fatalf("pre-fix release failed: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatal("pre-fix control did not reproduce the defect: release left the lock intact")
		}
		t.Log("pre-fix release removed the canonical lock while a contender was parked inside the gate directory")
		resume()
		waitForExit(t, contender, contenderOut, 10*time.Second)
	})
}

// TestRemoteLock_GuardReleasedWhenHolderDies proves the guard disappears with its holder
// and that the next participant therefore proceeds with no cleanup step at all.
func TestRemoteLock_GuardReleasedWhenHolderDies(t *testing.T) {
	const dyingHolder = "dying-holder"
	const nextHolder = "next-holder"

	t.Run("kernel releases the guard with the holder", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		snippet, waitHit, _ := barrier(t)
		holder, holderOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, dyingHolder), `claimed=0; `, snippet))
		waitHit()
		if !guardIsHeld(t, guardPath) {
			t.Fatal("holder is parked without holding the acquisition guard")
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatal("holder created the canonical lock before the barrier")
		}

		if err := syscall.Kill(-holder.Process.Pid, syscall.SIGKILL); err != nil {
			t.Fatalf("kill holder process group: %v", err)
		}
		waitForExit(t, holder, holderOut, 10*time.Second)

		if guardIsHeld(t, guardPath) {
			t.Fatal("guard is still held after the holder died, so a stale-guard recovery path would still be needed")
		}
		code, out := runShell(t, bounded(remoteLockAcquireCmd(res, nextHolder)))
		if code != 0 {
			t.Fatalf("acquisition after the holder died needed cleanup: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, nextHolder, "next holder acquired after the holder died")
		if _, err := os.Lstat(guardPath); err != nil {
			t.Fatalf("guard file was removed, so a later contender could lock a fresh inode: %v", err)
		}
		releaseLockAssertSuccess(t, t.Context(), res, nextHolder)
	})

	t.Run("pre-fix gate directory survives its holder", func(t *testing.T) {
		res, _ := scratchLock(t)
		gatePath := remoteLockLegacyGatePath(res)

		snippet, waitHit, _ := barrier(t)
		gateOwnerWrite := `echo '` + dyingHolder + `' "$g_acq_ts" > "$gate_path/owner" 2>/dev/null;`
		holder, holderOut := startHolder(t, pauseAfter(t,
			legacyAcquireCmd(res, dyingHolder), gateOwnerWrite, snippet))
		waitHit()

		if err := syscall.Kill(-holder.Process.Pid, syscall.SIGKILL); err != nil {
			t.Fatalf("kill holder process group: %v", err)
		}
		waitForExit(t, holder, holderOut, 10*time.Second)

		if _, err := os.Lstat(gatePath); err != nil {
			t.Fatalf("pre-fix control lost its gate directory, so it cannot demonstrate the stale gate: %v", err)
		}
		code, out := runShell(t, bounded(legacyAcquireCmd(res, nextHolder)))
		if code != 1 || !strings.Contains(out, "timed out waiting for remote lock") {
			t.Fatalf("pre-fix control did not reproduce the defect: exit=%d out=%s", code, out)
		}
		t.Log("pre-fix gate directory outlived its holder and blocked the next participant until its 15s recovery window")
	})
}
