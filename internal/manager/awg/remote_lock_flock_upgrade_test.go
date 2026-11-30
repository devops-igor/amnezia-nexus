package awg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
// gate. An interrupted holder leaves one on the target host, /tmp survives a panel restart,
// and a guard that opened that name would fail on it forever. These tests pin three things:
// the upgrade state acquires anyway, a legacy directory that is not provably stale survives
// untouched (an old binary in a rolling upgrade can still hold it), and the staleness rule
// reclaims only what the old protocol itself would have recovered.
//
// Every delivered assertion is paired with the round 1 command on the same state, rendered
// from the round 1 head and preserved verbatim above.

// runShellStreams runs a generated command and reports exit status, stdout and stderr
// separately: the legacy-debris notice is a stdout diagnostic and must not be confused with
// a failure message on stderr.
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
// behind the wall clock; a negative ownerAge or an empty token stages the corresponding
// homeless/fresh variants.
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
		t.Fatalf("the sweep staged a directory it was not allowed to reclaim: %v", staged)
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
			t.Fatalf("acquisition did not survive an abandoned legacy gate directory: exit=%d stdout=%q stderr=%q",
				code, stdout, stderr)
		}
		assertLockOwnerEquals(t, lockPath, newHolder, "canonical owner published by the upgraded command")
		if _, err := os.Lstat(legacyPath); !os.IsNotExist(err) {
			t.Fatalf("abandoned legacy gate directory was not reclaimed: %v", err)
		}
		if staged := mustGlob(t, legacyPath+".reclaimed.*"); len(staged) != 0 {
			t.Fatalf("reclaim left staging debris behind: %v", staged)
		}
		if strings.Contains(stdout, legacyGateNoticePrefix) {
			t.Fatalf("a reclaimed legacy gate still produced a leftover notice: %q", stdout)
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

// TestRemoteLock_LiveLegacyGateIsNotDisturbed pins PM's second decision: a legacy directory
// an old binary can still be holding is never reclaimed, and the upgrade proceeds anyway.
func TestRemoteLock_LiveLegacyGateIsNotDisturbed(t *testing.T) {
	const newHolder = "live-upgrade-holder"

	t.Run("acquisition proceeds and leaves the live legacy gate alone", func(t *testing.T) {
		res, lockPath := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-live-owner", 0, 0)
		before := legacyGateRecord(t, legacyPath)

		code, stdout, stderr := runShellStreams(t, bounded(remoteLockAcquireCmd(res, newHolder)))
		if code != 0 {
			t.Fatalf("acquisition did not proceed past a live legacy gate: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		assertLockOwnerEquals(t, lockPath, newHolder, "canonical owner published while the legacy gate was live")
		assertLegacyGateSurvives(t, legacyPath, before)
		if got := strings.Count(stdout, legacyGateNoticePrefix); got != 1 {
			t.Fatalf("expected exactly 1 legacy-debris notice, got %d (stdout=%q)", got, stdout)
		}
		if strings.Contains(stderr, legacyGateNoticePrefix) {
			t.Fatalf("the notice must be a stdout diagnostic, not a failure on stderr: %q", stderr)
		}

		releaseLockAssertSuccess(t, t.Context(), res, newHolder)
		assertLegacyGateSurvives(t, legacyPath, before)
	})

	t.Run("round 1 head fails on the same state, twice", func(t *testing.T) {
		res, _ := scratchLock(t)
		legacyPath := remoteLockLegacyGatePath(res)
		seedLegacyGate(t, legacyPath, "legacy-live-owner", 0, 0)
		before := legacyGateRecord(t, legacyPath)

		// The harm is permanent: retrying changes nothing until somebody deletes the
		// directory by hand.
		for attempt := 1; attempt <= 2; attempt++ {
			code, out := runShell(t, bounded(round1AcquireCmd(res, newHolder)))
			if code != 1 || !strings.Contains(out, "cannot open remote lock guard") {
				t.Fatalf("round 1 attempt %d did not fail on the legacy directory: exit=%d out=%s", attempt, code, out)
			}
		}
		assertLegacyGateSurvives(t, legacyPath, before)
	})
}

// TestRemoteLock_LegacyGateStalenessBound pins the reclaim rule in both directions: the old
// protocol's own 15 s bound on the directory and on the ownership record it left.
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
			if code != 0 {
				t.Fatalf("acquisition failed over legacy debris: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			assertLockOwnerEquals(t, lockPath, "staleness-holder", "canonical owner published")

			_, statErr := os.Lstat(legacyPath)
			reclaimed := os.IsNotExist(statErr)
			if reclaimed != tc.wantReclaimed {
				t.Fatalf("reclaimed=%t, want %t (stderr=%q)", reclaimed, tc.wantReclaimed, stderr)
			}
			if !tc.wantReclaimed {
				assertLegacyGateSurvives(t, legacyPath, before)
				if got := strings.Count(stdout, legacyGateNoticePrefix); got != 1 {
					t.Fatalf("expected exactly 1 leftover notice, got %d (stdout=%q)", got, stdout)
				}
			} else if strings.Contains(stdout, legacyGateNoticePrefix) {
				t.Fatalf("reclaimed debris still produced a leftover notice: %q", stdout)
			}
			releaseLockAssertSuccess(t, t.Context(), res, "staleness-holder")
		})
	}
}

// TestLegacyGateNotice pins the stdout marker reader the caller uses to log the leftover
// exactly once.
func TestLegacyGateNotice(t *testing.T) {
	cases := []struct {
		name   string
		stdout string
		want   string
	}{
		{name: "no output", stdout: "", want: ""},
		{name: "unrelated output", stdout: "OK\n", want: ""},
		{name: "marker only", stdout: legacyGateNoticePrefix + "detail\n", want: "detail"},
		{name: "marker after noise", stdout: "noise\n" + legacyGateNoticePrefix + "legacy gate directory x is not provably stale\n", want: "legacy gate directory x is not provably stale"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := legacyGateNotice(tc.stdout); got != tc.want {
				t.Fatalf("legacyGateNotice(%q) = %q, want %q", tc.stdout, got, tc.want)
			}
		})
	}
}

// TestRemoteLock_LegacyGateNoticeLoggedOnce proves the caller reports the leftover instead of
// failing or waiting, and reports it exactly once per acquisition.
func TestRemoteLock_LegacyGateNoticeLoggedOnce(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	client := newMockAWGSSHClient()
	notice := "legacy gate directory /tmp/amnezia_awg_iface_awg0.lock.gate is not provably stale; continuing on /tmp/amnezia_awg_iface_awg0.lock.guard"
	client.sudoCmdHandler = func(cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "cur_owner=") {
			return "", "", 0, nil
		}
		return legacyGateNoticePrefix + notice + "\n", "", 0, nil
	}

	unlock, err := AcquireRemoteServerLockWithHeartbeat(context.Background(), client, "server_9101", time.Hour, time.Second)
	if err != nil {
		t.Fatalf("acquisition with leftover legacy debris failed: %v", err)
	}
	unlock()

	if got := strings.Count(logs.String(), notice); got != 1 {
		t.Fatalf("the leftover was reported %d times, want exactly 1. logs:\n%s", got, logs.String())
	}
}
