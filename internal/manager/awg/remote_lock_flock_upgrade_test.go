package awg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// round1AcquireCmdText is the acquisition command exactly as the round 1 head emitted it:
// a kernel guard opened on the legacy directory name. It is the negative control for the
// upgrade state, so it is preserved verbatim and only the resource and token are slotted.
const round1AcquireCmdText = `flock_path='/tmp/amnezia_awg_ROUND1RES.lock'; gate_path='/tmp/amnezia_awg_ROUND1RES.lock.gate'; ` +
	`timeout=30; command -v flock >/dev/null 2>&1 || { echo "flock is not available on this host; ` +
	`refusing to acquire remote lock on $flock_path" >&2; exit 1; }; start=$(date +%s); ` +
	`exec 9>>"$gate_path" || { echo "cannot open remote lock guard $gate_path; ` +
	`refusing to acquire" >&2; exit 1; }; while true; do now=$(date +%s); ` +
	`remaining=$((start + timeout - now)); if [ "$remaining" -le 0 ]; ` +
	`then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; ` +
	`if ! flock -x -w "$remaining" 9; ` +
	`then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; claimed=0; ` +
	`if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi; if [ -L "$flock_path" ]; ` +
	`then echo "unsafe symbolic link at remote lock path $flock_path; refusing to acquire" >&2; ` +
	`exit 1; fi; if [ ! -d "$flock_path" ] && [ -e "$flock_path" ]; then if [ ! -f "$flock_path" ]; ` +
	`then echo "unsafe object at remote lock path $flock_path; refusing to acquire" >&2; exit 1; fi; ` +
	`os_now=$(date +%s); ` +
	`os_mt=$(stat -c %Y "$flock_path" 2>/dev/null || stat -f %m "$flock_path" 2>/dev/null); ` +
	`case "$os_mt" in ''|*[!0-9]*) os_mt="$os_now" ;; esac; if [ $((os_now - os_mt)) -ge 60 ]; ` +
	`then os_ino=$(stat -c %i "$flock_path" 2>/dev/null || stat -f %i "$flock_path" 2>/dev/null); ` +
	`os_ren="$flock_path".objstale.$os_now.$$; ` +
	`if [ -n "$os_ino" ] && mv "$flock_path" "$os_ren" 2>/dev/null; ` +
	`then os_ren_ino=$(stat -c %i "$os_ren" 2>/dev/null || stat -f %i "$os_ren" 2>/dev/null); ` +
	`os_ren_now=$(date +%s); ` +
	`os_ren_mt=$(stat -c %Y "$os_ren" 2>/dev/null || stat -f %m "$os_ren" 2>/dev/null); ` +
	`case "$os_ren_mt" in ''|*[!0-9]*) os_ren_mt="$os_ren_now" ;; esac; ` +
	`if [ -f "$os_ren" ] && [ ! -L "$os_ren" ] && [ "$os_ren_ino" = "$os_ino" ] && [ $((os_ren_now - os_ren_mt)) -ge 60 ]; ` +
	`then rm -f "$os_ren"; elif [ ! -d "$os_ren" ] || [ -L "$os_ren" ] || [ ! -e "$os_ren" ]; ` +
	`then echo "concurrent replacement at remote lock path $flock_path; refusing to reclaim" >&2; ` +
	`exit 1; else os_ren_own=$(cat "$os_ren/owner" 2>/dev/null); set -- $os_ren_own; ` +
	`os_ren_own_ts="$2"; case "$os_ren_own_ts" in ''|*[!0-9]*) os_ren_own_ts="$os_ren_now" ;; esac; ` +
	`if [ $((os_ren_now - os_ren_own_ts)) -ge 60 ] || [ -e "$flock_path" ] || [ -L "$flock_path" ]; ` +
	`then echo "concurrent replacement at remote lock path $flock_path; refusing to reclaim" >&2; ` +
	`exit 1; fi; mv "$os_ren" "$flock_path" 2>/dev/null; fi; fi; fi; fi;  if [ -d "$flock_path" ]; ` +
	`then now=$(date +%s); ` +
	`mtime=$(stat -c %Y "$flock_path" 2>/dev/null || stat -f %m "$flock_path" 2>/dev/null); ` +
	`case "$mtime" in ''|*[!0-9]*) mtime="$now" ;; esac; if [ $((now - mtime)) -ge 60 ]; ` +
	`then stale_info=$(cat "$flock_path/owner" 2>/dev/null); set -- $stale_info; stale_token="$1"; ` +
	`stale_ts="$2"; if [ -n "$stale_token" ]; then cur_now=$(date +%s); ` +
	`cur_mtime=$(stat -c %Y "$flock_path" 2>/dev/null || stat -f %m "$flock_path" 2>/dev/null); ` +
	`case "$cur_mtime" in ''|*[!0-9]*) cur_mtime="$cur_now" ;; esac; ` +
	`if [ $((cur_now - cur_mtime)) -ge 60 ] && { [ -z "$stale_ts" ] || [ $((cur_now - stale_ts)) -ge 60 ]; ` +
	`}; then if mv "$flock_path" "$flock_path.stale.$now.$$" 2>/dev/null; then ren_now=$(date +%s); ` +
	`ren_mtime=$(stat -c %Y "$flock_path.stale.$now.$$" 2>/dev/null || stat -f %m "$flock_path.stale.$now.$$" 2>/dev/null); ` +
	`case "$ren_mtime" in ''|*[!0-9]*) ren_mtime="$ren_now" ;; esac; ` +
	`ren_info=$(cat "$flock_path.stale.$now.$$/owner" 2>/dev/null); set -- $ren_info; ` +
	`ren_token="$1"; ren_ts="$2"; ` +
	`if [ "$ren_token" = "$stale_token" ] && [ $((ren_now - ren_mtime)) -ge 60 ] && { [ -z "$stale_ts" ] || [ "$ren_ts" = "$stale_ts" ]; ` +
	`} && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge 60 ]; }; ` +
	`then rm -rf "$flock_path.stale.$now.$$"; if mkdir "$flock_path" 2>/dev/null; then claimed=1; ` +
	`fi; else if [ ! -d "$flock_path" ]; ` +
	`then mv "$flock_path.stale.$now.$$" "$flock_path" 2>/dev/null; ` +
	`else rm -rf "$flock_path.stale.$now.$$"; fi; fi; fi; fi; ` +
	`elif [ ! -s "$flock_path/owner" ] || [ -z "$stale_token" ]; then cur_now=$(date +%s); ` +
	`cur_mtime=$(stat -c %Y "$flock_path" 2>/dev/null || stat -f %m "$flock_path" 2>/dev/null); ` +
	`case "$cur_mtime" in ''|*[!0-9]*) cur_mtime="$cur_now" ;; esac; ` +
	`if [ $((cur_now - cur_mtime)) -ge 60 ]; ` +
	`then if mv "$flock_path" "$flock_path.ownerless.$now.$$" 2>/dev/null; then ren_now=$(date +%s); ` +
	`ren_mtime=$(stat -c %Y "$flock_path.ownerless.$now.$$" 2>/dev/null || stat -f %m "$flock_path.ownerless.$now.$$" 2>/dev/null); ` +
	`case "$ren_mtime" in ''|*[!0-9]*) ren_mtime="$ren_now" ;; esac; ` +
	`ren_info=$(cat "$flock_path.ownerless.$now.$$/owner" 2>/dev/null); set -- $ren_info; ` +
	`ren_token="$1"; if { [ ! -s "$flock_path.ownerless.$now.$$/owner" ] || [ -z "$ren_token" ]; ` +
	`} && [ $((ren_now - ren_mtime)) -ge 60 ]; then rm -rf "$flock_path.ownerless.$now.$$"; ` +
	`if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi; else if [ ! -d "$flock_path" ]; ` +
	`then mv "$flock_path.ownerless.$now.$$" "$flock_path" 2>/dev/null; ` +
	`else rm -rf "$flock_path.ownerless.$now.$$"; fi; fi; fi; fi; fi; fi; fi; ` +
	` if [ "$claimed" -eq 1 ]; then acq_now=$(date +%s); published=0; ` +
	`if printf '%s %s\n' 'ROUND1TOKEN' "$acq_now" > "$flock_path/owner" 2>/dev/null; ` +
	`then acq_chk=$(cat "$flock_path/owner" 2>/dev/null); set -- $acq_chk; ` +
	`if [ "$1" = 'ROUND1TOKEN' ] && [ -n "$2" ]; then published=1; fi; fi; ` +
	`if [ "$published" -ne 1 ]; then rm -rf "$flock_path" 2>/dev/null; ` +
	`echo "failed to publish remote lock owner metadata at $flock_path; refusing to acquire" >&2; ` +
	`exit 1; fi; flock -u 9; break; fi; flock -u 9; now=$(date +%s); ` +
	`if [ $((now - start)) -ge $timeout ]; ` +
	`then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; ` +
	`sleep 0.05 2>/dev/null || sleep 0.1 2>/dev/null || sleep 1; continue; done`

func round1AcquireCmd(resName, token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(round1AcquireCmdText, "ROUND1RES", resName), "ROUND1TOKEN", token)
}

// Upgrade controls for the acquisition guard.
//
// The pre-#222 protocol used a *directory* at remoteLockLegacyGateSuffix as its acquisition
// gate, and that directory is an independent fence from the kernel guard: neither excludes
// the other. Upgrades are therefore quiescent only. These tests pin the contract:
//
//   - a provably stale legacy directory is reclaimed and the operation proceeds;
//   - a directory that cannot be proven stale makes acquisition REFUSE, naming the quiesce
//     requirement, without touching the directory and without opening the guard;
//   - the two removed mixed-version behaviours (proceeding beside a live directory, and
//     reporting it as a warning) cannot come back.
//
// Every delivered assertion is paired with the round 1 command on the same state, rendered
// from the round 1 head and preserved verbatim above.

// runShellStreams runs a generated command and reports exit status, stdout and stderr
// separately, so a refusal is proven to be a failure on stderr and not a diagnostic.
func runShellStreams(t *testing.T, cmd string) (code int, stdout, stderr string) {
	t.Helper()
	c := exec.Command("bash", "-c", cmd)
	var out, errOut strings.Builder
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, out.String(), errOut.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), out.String(), errOut.String()
	default:
		t.Fatalf("shell did not run: %v (stdout=%q stderr=%q)", err, out.String(), errOut.String())
		return 0, "", ""
	}
}

// seedLegacyGate stages the state the pre-#222 protocol leaves behind: a directory at the
// legacy gate path, optionally holding the "<token> <timestamp>" ownership record that
// protocol wrote there. mtimeAge and ownerAge are how far the directory and its record sit
// behind the wall clock.
func seedLegacyGate(t *testing.T, legacyPath, token string, mtimeAge, ownerAge time.Duration) {
	t.Helper()
	if err := os.MkdirAll(legacyPath, 0o755); err != nil {
		t.Fatalf("failed to create the legacy gate directory: %v", err)
	}
	if token != "" {
		record := fmt.Sprintf("%s %d\n", token, time.Now().Add(-ownerAge).Unix())
		if err := os.WriteFile(filepath.Join(legacyPath, "owner"), []byte(record), 0o644); err != nil {
			t.Fatalf("failed to write the legacy gate owner record: %v", err)
		}
	}
	past := time.Now().Add(-mtimeAge)
	if err := os.Chtimes(legacyPath, past, past); err != nil {
		t.Fatalf("failed to age the legacy gate directory: %v", err)
	}
}

// legacyGateRecord reads the ownership record the old protocol wrote, or "" when there is
// none.
func legacyGateRecord(t *testing.T, legacyPath string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(legacyPath, "owner"))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("failed to read the legacy gate owner record: %v", err)
	}
	return string(raw)
}

// assertLegacyGateSurvives proves the legacy directory and its metadata are exactly as they
// were seeded.
func assertLegacyGateSurvives(t *testing.T, legacyPath, wantRecord string) {
	t.Helper()
	fi, err := os.Lstat(legacyPath)
	if err != nil || !fi.IsDir() {
		t.Fatalf("legacy gate directory did not survive as a directory: err=%v", err)
	}
	if got := legacyGateRecord(t, legacyPath); got != wantRecord {
		t.Fatalf("legacy gate owner record changed: %q -> %q", wantRecord, got)
	}
	if staged := mustGlob(t, legacyPath+".reclaimed.*"); len(staged) != 0 {
		t.Fatalf("a refused acquisition staged the directory it must leave alone: %v", staged)
	}
}

// assertQuiesceRefusal proves the refusal names the quiesce requirement and both paths, and
// that nothing on the host was touched by it.
func assertQuiesceRefusal(t *testing.T, res, legacyPath, stdout, stderr string, code int) {
	t.Helper()
	if code != remoteLockExitLegacyGateUnproven {
		t.Fatalf("expected the acquisition to fail closed with the recognizable refusal status %d, got exit=%d stdout=%q stderr=%q",
			remoteLockExitLegacyGateUnproven, code, stdout, stderr)
	}
	for _, want := range []string{
		"cannot be proven stale",
		"before this version runs",
		legacyPath,
		remoteLockPath(res),
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("refusal does not mention %q: stderr=%q", want, stderr)
		}
	}
	if strings.TrimSpace(stdout) != "" {
		t.Fatalf("a refusal wrote to stdout, so a caller could read it as progress: %q", stdout)
	}
	if _, err := os.Lstat(remoteLockPath(res)); !os.IsNotExist(err) {
		t.Fatalf("a refused acquisition created the canonical lock: %v", err)
	}
	if _, err := os.Lstat(remoteLockGuardPath(res)); !os.IsNotExist(err) {
		t.Fatalf("a refused acquisition opened or created the guard: %v", err)
	}
}

// TestRemoteLock_UpgradeFromLegacyDirectoryGate is the F222-01 regression: the upgrade state
// that used to fail every later operation for the resource.
func TestRemoteLock_UpgradeFromLegacyDirectoryGate(t *testing.T) {
	const newHolder = "upgrade-holder"

	t.Run("acquisition reclaims an abandoned legacy gate directory", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-dead-owner", 5*time.Minute, 5*time.Minute)

		code, stdout, stderr := runShellStreams(t, bounded(remoteLockAcquireCmd(res, newHolder)))
		if code != 0 {
			t.Fatalf("acquisition did not reclaim a provably stale legacy gate directory: exit=%d stdout=%q stderr=%q",
				code, stdout, stderr)
		}
		assertLockOwnerEquals(t, lockPath, newHolder, "canonical owner published by the upgraded command")
		if _, err := os.Lstat(legacyPath); !os.IsNotExist(err) {
			t.Fatalf("abandoned legacy gate directory was not reclaimed: %v", err)
		}
		if staged := mustGlob(t, legacyPath+".reclaimed.*"); len(staged) != 0 {
			t.Fatalf("reclaim left staging debris behind: %v", staged)
		}
		releaseLockAssertSuccess(t, t.Context(), res, newHolder)
	})

	t.Run("round 1 head fails on the same state", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-dead-owner", 5*time.Minute, 5*time.Minute)

		code, out := runShell(t, bounded(round1AcquireCmd(res, newHolder)))
		if code != 1 || !strings.Contains(out, "cannot open remote lock guard") {
			t.Fatalf("round 1 control did not reproduce the upgrade failure: exit=%d out=%s", code, out)
		}
		if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
			t.Fatal("round 1 control created a canonical lock over the legacy directory")
		}
		if fi, err := os.Lstat(legacyPath); err != nil || !fi.IsDir() {
			t.Fatalf("round 1 control changed the legacy directory it could not use: %v", err)
		}
	})
}

// TestRemoteLock_UnprovenLegacyGateRefuses replaces the round 2 regression that asserted
// acquisition alongside a live legacy gate. That behaviour was rejected: the two guard kinds
// do not exclude each other, so proceeding beside a possibly live old gate can hand the
// canonical lock to two owners. The upgrade contract is quiescent only.
func TestRemoteLock_UnprovenLegacyGateRefuses(t *testing.T) {
	const newHolder = "quiesce-holder"

	t.Run("acquisition refuses and names the quiesce requirement", func(t *testing.T) {
		res, _ := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-live-owner", 0, 0)
		before := legacyGateRecord(t, legacyPath)

		code, stdout, stderr := runShellStreams(t, bounded(remoteLockAcquireCmd(res, newHolder)))
		assertQuiesceRefusal(t, res, legacyPath, stdout, stderr, code)
		assertLegacyGateSurvives(t, legacyPath, before)

		// Retrying changes nothing until the host is quiesced: that is the contract, and it
		// is what tells the operator to finish old work instead of retrying blindly.
		code, stdout, stderr = runShellStreams(t, bounded(remoteLockAcquireCmd(res, newHolder)))
		assertQuiesceRefusal(t, res, legacyPath, stdout, stderr, code)
		assertLegacyGateSurvives(t, legacyPath, before)

		// Once the legacy directory is gone - the operator cleared it after old work settled,
		// or it aged past the bound - the same command acquires. The debris really was the
		// only obstacle.
		if err := os.RemoveAll(legacyPath); err != nil {
			t.Fatalf("failed to clear the legacy directory for the recovery control: %v", err)
		}
		if code, out := runShell(t, bounded(remoteLockAcquireCmd(res, newHolder))); code != 0 {
			t.Fatalf("acquisition did not proceed after the legacy directory was cleared: exit=%d out=%s", code, out)
		}
		assertLockOwnerEquals(t, remoteLockPath(res), newHolder, "canonical owner published after quiescing")
		releaseLockAssertSuccess(t, t.Context(), res, newHolder)
	})

	t.Run("round 1 head fails on the same state, twice", func(t *testing.T) {
		res, _ := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-live-owner", 0, 0)
		before := legacyGateRecord(t, legacyPath)

		// Round 1 refused for a different reason and permanently: it could not open the
		// directory as a guard, and retrying never changed that.
		for attempt := 1; attempt <= 2; attempt++ {
			code, out := runShell(t, bounded(round1AcquireCmd(res, newHolder)))
			if code != 1 || !strings.Contains(out, "cannot open remote lock guard") {
				t.Fatalf("round 1 attempt %d did not fail on the legacy directory: exit=%d out=%s", attempt, code, out)
			}
		}
		assertLegacyGateSurvives(t, legacyPath, before)
	})
}

// TestRemoteLock_LegacyGateStalenessBound pins the reclaim/refuse boundary in both
// directions: reclaim only on the old protocol's own 15 s evidence, refuse everything else.
func TestRemoteLock_LegacyGateStalenessBound(t *testing.T) {
	const longAgo = 5 * time.Minute
	cases := []struct {
		name          string
		token         string
		mtimeAge      time.Duration
		ownerAge      time.Duration
		wantReclaimed bool
	}{
		{name: "owner older than the legacy bound", token: "dead-owner", mtimeAge: longAgo, ownerAge: longAgo, wantReclaimed: true},
		{name: "ownerless crashed gate older than the legacy bound", token: "", mtimeAge: longAgo, wantReclaimed: true},
		{name: "directory fresh and owner fresh", token: "live-owner", mtimeAge: 0, ownerAge: 0},
		{name: "directory older than the bound but owner record fresh", token: "live-owner", mtimeAge: longAgo, ownerAge: 0},
		{name: "directory fresh but owner record older than the bound", token: "dead-owner", mtimeAge: 0, ownerAge: longAgo},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, lockPath := scratchLock(t)
			legacyPath := remoteLockLegacyGatePath(res)
			seedLegacyGate(t, legacyPath, tc.token, tc.mtimeAge, tc.ownerAge)
			before := legacyGateRecord(t, legacyPath)

			// Negative control on this exact state: the round 1 head cannot acquire at all,
			// so every assertion below is a change of behaviour rather than a restatement.
			if code, out := runShell(t, bounded(round1AcquireCmd(res, "round1-control"))); code != 1 ||
				!strings.Contains(out, "cannot open remote lock guard") {
				t.Fatalf("round 1 control did not fail on this state: exit=%d out=%s", code, out)
			}
			assertLegacyGateSurvives(t, legacyPath, before)

			code, stdout, stderr := runShellStreams(t, bounded(remoteLockAcquireCmd(res, "staleness-holder")))

			if !tc.wantReclaimed {
				assertQuiesceRefusal(t, res, legacyPath, stdout, stderr, code)
				assertLegacyGateSurvives(t, legacyPath, before)
				return
			}

			if code != 0 {
				t.Fatalf("acquisition did not reclaim provably stale debris: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			assertLockOwnerEquals(t, lockPath, "staleness-holder", "canonical owner published")
			if _, err := os.Lstat(legacyPath); !os.IsNotExist(err) {
				t.Fatalf("provably stale legacy directory was not reclaimed: %v", err)
			}
			releaseLockAssertSuccess(t, t.Context(), res, "staleness-holder")
		})
	}
}

// TestRemoteLock_QuiesceRefusalReachesCaller proves the operator-facing half of the
// contract: the refusal text the command actually emits is what a caller's error carries, so
// the person who started the operation is told to let old remote work settle. The production
// text is captured from the real command rather than restated here.
func TestRemoteLock_QuiesceRefusalReachesCaller(t *testing.T) {
	res, _ := scratchLock(t)
	legacyPath := remoteLockLegacyGatePath(res)
	seedLegacyGate(t, legacyPath, "legacy-live-owner", 0, 0)

	code, _, realStderr := runShellStreams(t, bounded(remoteLockAcquireCmd(res, "caller-holder")))
	if code != remoteLockExitLegacyGateUnproven || !strings.Contains(realStderr, "before this version runs") {
		t.Fatalf("expected a quiesce refusal from the real command: exit=%d stderr=%q", code, realStderr)
	}

	client := newMockAWGSSHClient()
	client.sudoCmdHandler = func(string) (string, string, int, error) {
		return "", realStderr, 1, nil
	}
	unlock, err := AcquireRemoteServerLockWithHeartbeat(context.Background(), client, "server_9102", time.Hour, time.Second)
	if unlock != nil {
		unlock()
	}
	if err == nil {
		t.Fatal("acquisition over unproven legacy debris returned no error")
	}
	for _, want := range []string{"before this version runs", legacyPath, "cannot be proven stale"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("caller error does not carry %q: %v", want, err)
		}
	}
}

// TestRemoteLock_LegacyGateRefusalIsRecognizable pins the contract the management handlers
// map: the quiesce refusal surfaces as ErrRemoteLockLegacyGateUnproven without any remote
// output in the error, and every other acquisition failure keeps its existing error.
func TestRemoteLock_LegacyGateRefusalIsRecognizable(t *testing.T) {
	const remoteDetail = "remote lock on /tmp/amnezia_awg_server_9.lock refused: legacy gate directory " +
		"/tmp/amnezia_awg_server_9.lock.gate cannot be proven stale, so an older panel may still be mutating this host."

	t.Run("the refusal is recognisable and carries no remote output", func(t *testing.T) {
		client := newMockAWGSSHClient()
		client.sudoCmdHandler = func(string) (string, string, int, error) {
			return "", remoteDetail, remoteLockExitLegacyGateUnproven, nil
		}

		unlock, err := AcquireRemoteServerLockWithHeartbeat(context.Background(), client, "server_9", time.Hour, time.Second)
		if unlock != nil {
			t.Fatal("a refused acquisition returned an unlock function")
		}
		if !errors.Is(err, ErrRemoteLockLegacyGateUnproven) {
			t.Fatalf("refusal is not recognisable: %v", err)
		}
		if strings.Contains(err.Error(), "legacy gate directory") || strings.Contains(err.Error(), "/tmp/") {
			t.Fatalf("refusal error carries remote output: %v", err)
		}
	})

	t.Run("an unrelated failure keeps its existing error", func(t *testing.T) {
		client := newMockAWGSSHClient()
		client.sudoCmdHandler = func(string) (string, string, int, error) {
			return "", "timed out waiting for remote lock on /tmp/amnezia_awg_server_9.lock", 1, nil
		}

		_, err := AcquireRemoteServerLockWithHeartbeat(context.Background(), client, "server_9", time.Hour, time.Second)
		if err == nil {
			t.Fatal("expected the acquisition to fail")
		}
		if errors.Is(err, ErrRemoteLockLegacyGateUnproven) {
			t.Fatalf("a timeout was classified as a quiesce refusal: %v", err)
		}
		if !strings.Contains(err.Error(), "timed out waiting for remote lock") {
			t.Fatalf("unrelated failure lost its existing detail: %v", err)
		}
	})
}
