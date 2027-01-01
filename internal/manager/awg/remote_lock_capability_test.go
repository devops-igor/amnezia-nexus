package awg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This file covers issue #879's two questions against the kernel-flock implementation.
//
// The original #879 counterexample was a composed sequence against the pre-#222 directory
// gate: a dead canonical holder, an observer parked inside the gate before its stale mv, a
// contender whose gate mkdir falsely reported success, and therefore two participants
// writing the gate's owner record and removing each other's gate directory until a third
// contender was admitted as well. Two of them reached their protected-operation marker.
//
// The first test re-runs the parts of that sequence that still exist and asserts what the
// kernel guard now does with them, and the second pins the structural reason the entry step
// no longer exists. The remaining tests cover the capability the guard itself depends on.

// TestRemoteLock_ComposedGateSequenceCannotReachProtectedOperation re-drives the original
// #879 composition against the shipped command: a dead holder leaves an aged canonical lock,
// one participant is parked inside the acquisition guard, and two later contenders try to
// enter the window that used to admit them.
func TestRemoteLock_ComposedGateSequenceCannotReachProtectedOperation(t *testing.T) {
	t.Run("a stale-reclaim window held by one participant admits nobody else", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		// Origin of the counterexample: a legitimate holder acquired and then died without
		// releasing, so the canonical lock is aged past every reclaim bound.
		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "dead-holder"))); code != 0 {
			t.Fatalf("initial acquire failed: exit=%d out=%s", code, out)
		}
		ageCanonicalLock(t, lockPath, 2*remoteLockObjectStaleSeconds*time.Second)
		ageCanonicalOwnerRecord(t, lockPath, "dead-holder")
		deadDir, err := os.Stat(lockPath)
		if err != nil {
			t.Fatalf("stat the abandoned canonical lock: %v", err)
		}

		// The observer holds the guard and is parked before it examines the canonical lock,
		// which is the window the pre-fix gate lost control of.
		snippet, waitHit, resume := barrier(t)
		observer, observerOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, "stale-reclaimer"), `claimed=0; `, snippet))
		waitHit()
		if !guardIsHeld(t, guardPath) {
			t.Fatal("stale reclaimer is parked without holding the acquisition guard")
		}

		for _, token := range []string{"contender-under-reclaim", "late-contender"} {
			code, out := runShell(t, bounded(remoteLockAcquireCmd(res, token)))
			if code != 1 || !strings.Contains(out, "timed out waiting for remote lock") {
				t.Fatalf("%s was not refused inside the guarded window: exit=%d out=%s", token, code, out)
			}
		}
		// No protected effect: the abandoned holder's directory is untouched, nothing was
		// staged from it, and no contender published an owner record over it.
		if data, err := os.ReadFile(filepath.Join(lockPath, "owner")); err != nil || !strings.HasPrefix(string(data), "dead-holder ") {
			t.Fatalf("a contender changed the canonical owner record: %q err=%v", data, err)
		}
		if fi, err := os.Stat(lockPath); err != nil || !os.SameFile(deadDir, fi) {
			t.Fatalf("a contender replaced the abandoned canonical lock directory: %v", err)
		}
		assertNoStagingOfOtherClaims(t, lockPath)
		if leftovers := mustGlob(t, lockPath+".guard.probe.*"); len(leftovers) > 0 {
			t.Fatalf("capability probe files were left behind: %v", leftovers)
		}

		// Only the participant that held the guard may reclaim, and only after it resumes.
		resume()
		if code := waitForExit(t, observer, observerOut, 20*time.Second); code != 0 {
			t.Fatalf("stale reclaimer exited %d, output:\n%s", code, observerOut.String())
		}
		assertLockOwnerEquals(t, lockPath, "stale-reclaimer", "the parked participant reclaimed after resuming")
		releaseLockAssertSuccess(t, t.Context(), res, "stale-reclaimer")

		// The late contender proceeds only once the guard is free again.
		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "late-contender"))); code != 0 {
			t.Fatalf("late contender failed after the reclaimer released: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, "late-contender", "the late contender acquired after the release")
		releaseLockAssertSuccess(t, t.Context(), res, "late-contender")
	})

	t.Run("the gate carries no directory whose mkdir return code grants entry", func(t *testing.T) {
		res, _ := scratchLock(t)
		shipped := remoteLockAcquireCmd(res, "mechanism-guard")
		for _, want := range []string{`exec 9>>"$gate_path"`, `flock -x -w "$remaining" 9`} {
			if !strings.Contains(shipped, want) {
				t.Fatalf("acquisition does not take the gate as a kernel lock (%q missing):\n%s", want, shipped)
			}
		}
		for _, banned := range []string{`mkdir "$gate_path"`, `> "$gate_path/owner"`} {
			if strings.Contains(shipped, banned) {
				t.Fatalf("acquisition reintroduced a directory gate ownership step (%q present):\n%s", banned, shipped)
			}
		}

		// Control: the pre-fix command carries exactly those two steps, so the assertions
		// above can fail and are not vacuous.
		legacy := legacyAcquireCmd(res, "mechanism-guard")
		for _, want := range []string{`mkdir "$gate_path" 2>/dev/null`, `> "$gate_path/owner"`} {
			if !strings.Contains(legacy, want) {
				t.Fatalf("pre-fix control lost the gate ownership step (%q missing), so the guard cannot be shown to remove it", want)
			}
		}

		// The same property from the other side: every canonical mkdir runs between taking
		// and releasing the kernel guard. This is what keeps two participants from creating
		// the canonical path at once, which is the only state in which the pre-fix ownership
		// decision (a mkdir return code) could be misled by a concurrent creator.
		guardHeld := strings.Index(shipped, `if ! flock -x -w "$remaining" 9;`)
		claim := strings.Index(shipped, `if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi;`)
		guardReleased := strings.Index(shipped, `flock -u 9; break;`)
		if guardHeld < 0 || claim < 0 || guardReleased < 0 {
			t.Fatalf("acquisition no longer has the guarded claim shape (guard=%d claim=%d release=%d):\n%s",
				guardHeld, claim, guardReleased, shipped)
		}
		if !(guardHeld < claim && claim < guardReleased) {
			t.Fatalf("the canonical claim is not confined between taking and releasing the guard (guard=%d claim=%d release=%d)",
				guardHeld, claim, guardReleased)
		}
	})
}

// ageCanonicalOwnerRecord rewrites the owner record's own timestamp into the past. The
// stale-reclaim decision reads this clock beside the directory's modification time, so a
// fixture that only ages the directory is not an abandoned lock.
func ageCanonicalOwnerRecord(t *testing.T, lockPath, token string) {
	t.Helper()
	record := fmt.Sprintf("%s %d\n", token, time.Now().Add(-2*remoteLockObjectStaleSeconds*time.Second).Unix())
	if err := os.WriteFile(filepath.Join(lockPath, "owner"), []byte(record), 0o644); err != nil {
		t.Fatalf("failed to age the canonical owner record: %v", err)
	}
}

// flockStubPath stages an executable named flock that always exits with status and returns a
// PATH that resolves it first while every other command still comes from the real system.
// The only capability substituted is the lock program itself.
func flockStubPath(t *testing.T, status int) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nexit " + strconv.Itoa(status) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "flock"), []byte(script), 0o755); err != nil {
		t.Fatalf("stage the flock stub: %v", err)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// runShellWithPath runs a generated command with an explicit PATH, which is how the tests
// substitute a host's flock implementation.
func runShellWithPath(t *testing.T, cmd, path string) (int, string) {
	t.Helper()
	c := exec.Command("bash", "-c", cmd)
	c.Env = append(os.Environ(), "PATH="+path)
	out, err := c.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("shell did not run: %v; output=%s", err, out)
	}
	if exitErr == nil {
		return 0, string(out)
	}
	return exitErr.ExitCode(), string(out)
}

// TestRemoteLock_RefusesUnprovenKernelLockCapability covers the prerequisite the guard
// depends on. A program named flock that is reachable but does not exclude participants is
// indistinguishable from a working one by its presence alone, so the acquisition path has to
// ask the kernel. Both arms assert the refusal is safe: no canonical lock, no owner record,
// no gate removal, and nothing that a later acquisition could mistake for a live owner.
func TestRemoteLock_RefusesUnprovenKernelLockCapability(t *testing.T) {
	const capabilityRefusal = "cannot enforce the kernel file lock"

	t.Run("a flock that never excludes is refused before any protected effect", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		code, out := runShellWithPath(t, bounded(remoteLockAcquireCmd(res, "fake-guard-holder")), flockStubPath(t, 0))
		if code != 4 {
			t.Fatalf("a non-excluding flock was not refused with the capability status: exit=%d out=%s", code, out)
		}
		if !strings.Contains(out, capabilityRefusal) {
			t.Fatalf("refusal did not name the missing capability: out=%s", out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatalf("acquisition on an unproven target created the canonical lock: %v", err)
		}
		if leftovers := mustGlob(t, lockPath+".guard.probe.*"); len(leftovers) > 0 {
			t.Fatalf("refusal left capability probe files behind: %v", leftovers)
		}
		if guardIsHeld(t, remoteLockGuardPath(res)) {
			t.Fatal("refusal left the guard locked")
		}
	})

	t.Run("a flock that cannot lock is refused rather than reported as a timeout", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		code, out := runShellWithPath(t, bounded(remoteLockAcquireCmd(res, "broken-flock-holder")), flockStubPath(t, 1))
		if code != 4 {
			t.Fatalf("a broken flock was not refused with the capability status: exit=%d out=%s", code, out)
		}
		if !strings.Contains(out, capabilityRefusal) {
			t.Fatalf("refusal did not name the missing capability: out=%s", out)
		}
		if strings.Contains(out, "timed out waiting for remote lock") {
			t.Fatalf("a missing capability was misreported as contention: out=%s", out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatalf("acquisition on an unproven target created the canonical lock: %v", err)
		}
	})

	t.Run("release on an unproven target leaves the lock in place", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "supported-holder"))); code != 0 {
			t.Fatalf("control acquisition on a supported host failed: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, "supported-holder", "control acquisition")

		code, out := runShellWithPath(t, remoteLockReleaseCmd(res, "supported-holder"), flockStubPath(t, 0))
		if code != 4 {
			t.Fatalf("release on an unproven target was not refused: exit=%d out=%s", code, out)
		}
		if !strings.Contains(out, capabilityRefusal) {
			t.Fatalf("release refusal did not name the missing capability: out=%s", out)
		}
		if strings.Contains(out, "refusing to release") == false {
			t.Fatalf("release refusal did not say the lock stays in place: out=%s", out)
		}
		assertLockOwnerEquals(t, lockPath, "supported-holder", "refused release left the canonical lock in place")
		if guardIsHeld(t, remoteLockGuardPath(res)) {
			t.Fatal("refused release left the guard locked")
		}

		// Control: the same release succeeds on a host whose flock really locks.
		if code, out := runShell(t, remoteLockReleaseCmd(res, "supported-holder")); code != 0 {
			t.Fatalf("control release on a supported host failed: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatalf("control release did not remove the canonical lock: %v", err)
		}
	})
}

// TestRemoteLockCapabilityRefusalIsTyped proves the capability refusal reaches callers as a
// recognizable error that carries no remote output, which is what lets a handler answer with a
// fixed administrator instruction instead of rendering a lock program's diagnostics.
func TestRemoteLockCapabilityRefusalIsTyped(t *testing.T) {
	err := remoteLockAcquireError("server_7", "flock: 8: No locks available", remoteLockExitCapabilityUnsupported, nil)
	if !errors.Is(err, ErrRemoteLockCapabilityUnsupported) {
		t.Fatalf("capability refusal is not typed: %v", err)
	}
	if errors.Is(err, ErrRemoteLockLegacyGateUnproven) {
		t.Fatalf("capability refusal was classified as the legacy-gate refusal: %v", err)
	}
	for _, leaked := range []string{"No locks available", "flock:"} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("typed refusal carries remote output (%q): %v", leaked, err)
		}
	}

	// Controls: the existing classifications are unchanged.
	if legacy := remoteLockAcquireError("server_7", "detail", remoteLockExitLegacyGateUnproven, nil); !errors.Is(legacy, ErrRemoteLockLegacyGateUnproven) {
		t.Fatalf("legacy-gate refusal classification changed: %v", legacy)
	}
	plain := remoteLockAcquireError("server_7", "detail", 1, nil)
	if errors.Is(plain, ErrRemoteLockCapabilityUnsupported) || errors.Is(plain, ErrRemoteLockLegacyGateUnproven) {
		t.Fatalf("an ordinary failure was turned into a typed refusal: %v", plain)
	}
	if transport := remoteLockAcquireError("server_7", "detail", remoteLockExitCapabilityUnsupported, errors.New("connection reset")); errors.Is(transport, ErrRemoteLockCapabilityUnsupported) {
		t.Fatalf("a transport failure was classified from an unreliable exit status: %v", transport)
	}
}

// flockTimedWaitRejectingPath stages a wrapper named flock that delegates to the real lock
// program for every invocation except one carrying the timed-wait option, which it refuses
// the way a lock implementation without that option does. It models a target whose flock
// can take plain exclusive locks but cannot perform the timed wait the guards are built on,
// so the wrapper is the only capability substituted.
func flockTimedWaitRejectingPath(t *testing.T) string {
	t.Helper()
	realFlock, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("flock not available on this environment")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"$arg\" in\n" +
		"    -w|-w*|--wait|--wait=*|--timeout|--timeout=*) echo \"flock: unrecognized option '$arg'\" >&2; exit 1;;\n" +
		"  esac\n" +
		"done\n" +
		"exec " + sq(t, realFlock) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "flock"), []byte(script), 0o755); err != nil {
		t.Fatalf("stage the timed-wait-rejecting flock wrapper: %v", err)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// TestRemoteLock_RefusesTimedWaitUnsupported covers a target whose lock program accepts
// plain exclusive locks (so the earlier probe steps pass) but rejects the timed-wait option
// the acquisition and release guards use. Such a target must be refused as a missing
// capability before any protected command runs, not surfaced as lock contention: the
// refusal carries the recognizable capability status, names the missing capability, never
// says the lock wait timed out, and leaves no canonical lock, no guard and no probe file
// behind. Genuine contention on a supported target stays a timeout.
func TestRemoteLock_RefusesTimedWaitUnsupported(t *testing.T) {
	const (
		capabilityRefusal = "cannot enforce the kernel file lock"
		timeoutRefusal    = "timed out waiting for remote lock"
	)

	t.Run("acquisition refuses the target as capability, not contention", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		path := flockTimedWaitRejectingPath(t)

		code, out := runShellWithPath(t, bounded(remoteLockAcquireCmd(res, "timed-wait-holder")), path)
		if code != remoteLockExitCapabilityUnsupported {
			t.Fatalf("unsupported timed flock was not refused with capability status %d: exit=%d out=%s",
				remoteLockExitCapabilityUnsupported, code, out)
		}
		if !strings.Contains(out, capabilityRefusal) {
			t.Fatalf("refusal does not name the missing capability: out=%s", out)
		}
		if strings.Contains(out, timeoutRefusal) {
			t.Fatalf("unsupported timed flock was reported as contention: out=%s", out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatalf("capability refusal created the canonical lock: %v", err)
		}
		if _, err := os.Lstat(remoteLockGuardPath(res)); !os.IsNotExist(err) {
			t.Fatalf("capability refusal opened the lock guard: %v", err)
		}
		if leftovers := mustGlob(t, lockPath+".guard.probe.*"); len(leftovers) > 0 {
			t.Fatalf("refusal left capability probe files behind: %v", leftovers)
		}
		if guardIsHeld(t, remoteLockGuardPath(res)) {
			t.Fatal("capability refusal left the guard locked")
		}
	})

	t.Run("release guard refuses the target as capability, not contention", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		path := flockTimedWaitRejectingPath(t)
		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "supported-holder"))); code != 0 {
			t.Fatalf("control acquisition on a supported host failed: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, lockPath, "supported-holder", "control acquisition")
		guardBefore, err := os.Stat(remoteLockGuardPath(res))
		if err != nil {
			t.Fatalf("control acquisition did not create the guard file: %v", err)
		}

		code, out := runShellWithPath(t, remoteLockReleaseCmd(res, "supported-holder"), path)
		if code != remoteLockExitCapabilityUnsupported {
			t.Fatalf("release on a target without timed flock wait was not refused with capability status %d: exit=%d out=%s",
				remoteLockExitCapabilityUnsupported, code, out)
		}
		if !strings.Contains(out, capabilityRefusal) {
			t.Fatalf("release refusal does not name the missing capability: out=%s", out)
		}
		if !strings.Contains(out, "refusing to release") {
			t.Fatalf("release refusal does not say the lock stays in place: out=%s", out)
		}
		if strings.Contains(out, timeoutRefusal) || strings.Contains(out, "timed out waiting for remote lock guard") {
			t.Fatalf("unsupported timed flock was reported as contention: out=%s", out)
		}
		assertLockOwnerEquals(t, lockPath, "supported-holder", "refused release left the canonical lock untouched")
		guardAfter, err := os.Stat(remoteLockGuardPath(res))
		if err != nil {
			t.Fatalf("refused release removed the guard file: %v", err)
		}
		if !os.SameFile(guardBefore, guardAfter) {
			t.Fatal("refused release replaced the guard file")
		}
		if guardIsHeld(t, remoteLockGuardPath(res)) {
			t.Fatal("refused release left the guard locked")
		}

		// Control: the same release succeeds on a host whose flock supports the timed wait.
		if code, out := runShell(t, remoteLockReleaseCmd(res, "supported-holder")); code != 0 {
			t.Fatalf("control release on a supported host failed: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatalf("control release did not remove the canonical lock: %v", err)
		}
	})

	t.Run("supported contention still reports a timeout", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		guardPath := remoteLockGuardPath(res)

		snippet, waitHit, resume := barrier(t)
		holder, holderOut := startHolder(t, pauseAfter(t,
			remoteLockAcquireCmd(res, "guard-holder"), `claimed=0; `, snippet))
		waitHit()
		if !guardIsHeld(t, guardPath) {
			t.Fatal("guard holder is parked without holding the acquisition guard")
		}

		code, out := runShell(t, bounded(remoteLockAcquireCmd(res, "supported-contender")))
		if code != 1 || !strings.Contains(out, timeoutRefusal) {
			t.Fatalf("supported contention was not reported as a timeout: exit=%d out=%s", code, out)
		}
		if code == remoteLockExitCapabilityUnsupported || strings.Contains(out, capabilityRefusal) {
			t.Fatalf("supported contention was misclassified as a capability refusal: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatal("timed-out contender created the canonical lock")
		}

		resume()
		if code := waitForExit(t, holder, holderOut, 10*time.Second); code != 0 {
			t.Fatalf("guard holder exited %d, output:\n%s", code, holderOut.String())
		}
		assertLockOwnerEquals(t, lockPath, "guard-holder", "guard holder acquired after its barrier")
		releaseLockAssertSuccess(t, t.Context(), res, "guard-holder")
	})
}

// TestRemoteLock_TimedWaitRefusalReachesTypedError runs the real acquisition command against
// the timed-wait-rejecting target, then feeds its exact exit status and output to the caller
// path. The result must be the existing typed capability refusal (which the management
// handler answers with its fixed operator instruction), carrying neither timeout text nor
// any of the remote command's output.
func TestRemoteLock_TimedWaitRefusalReachesTypedError(t *testing.T) {
	res, _ := scratchLock(t)
	path := flockTimedWaitRejectingPath(t)

	code, realOutput := runShellWithPath(t, bounded(remoteLockAcquireCmd(res, "server_9191")), path)
	if code != remoteLockExitCapabilityUnsupported {
		t.Fatalf("real acquisition command did not refuse the timed-wait-rejecting target with status %d: exit=%d out=%s",
			remoteLockExitCapabilityUnsupported, code, realOutput)
	}

	client := newMockAWGSSHClient()
	client.sudoCmdHandler = func(string) (string, string, int, error) {
		return "", realOutput, code, nil
	}
	unlock, err := AcquireRemoteServerLockWithHeartbeat(context.Background(), client, "server_9191", time.Hour, time.Second)
	if unlock != nil {
		unlock()
		t.Fatal("a refused acquisition returned an unlock function")
	}
	if !errors.Is(err, ErrRemoteLockCapabilityUnsupported) {
		t.Fatalf("caller error = %v, want the typed capability refusal", err)
	}
	if errors.Is(err, ErrRemoteLockLegacyGateUnproven) {
		t.Fatalf("capability refusal was classified as the legacy-gate refusal: %v", err)
	}
	for _, leaked := range []string{"timed out", "capability probe failed", "/tmp/", "unrecognized option"} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("typed refusal carries %q: %v", leaked, err)
		}
	}
}
