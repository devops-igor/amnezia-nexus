package awg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// ServerLockRegistry provides per-server mutex synchronization across manager instances.
type ServerLockRegistry struct {
	mu    sync.Mutex
	locks map[int64]*sync.Mutex
}

var globalServerLocks = NewServerLockRegistry()

// NewServerLockRegistry creates a new ServerLockRegistry instance.
func NewServerLockRegistry() *ServerLockRegistry {
	return &ServerLockRegistry{
		locks: make(map[int64]*sync.Mutex),
	}
}

func (r *ServerLockRegistry) getLock(serverID int64) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.locks[serverID]
	if !ok {
		l = &sync.Mutex{}
		r.locks[serverID] = l
	}
	return l
}

// GetLock retrieves or creates a per-server mutex.
func (r *ServerLockRegistry) GetLock(serverID int64) *sync.Mutex {
	if r == nil {
		return globalServerLocks.getLock(serverID)
	}
	return r.getLock(serverID)
}

// GlobalServerLocks returns the global per-server lock registry.
func GlobalServerLocks() *ServerLockRegistry {
	return globalServerLocks
}

func (m *AWGManager) getServerLock(serverID int64) *sync.Mutex {
	if m != nil && m.serverLocks != nil {
		return m.serverLocks.getLock(serverID)
	}
	return globalServerLocks.getLock(serverID)
}

const (
	defaultRemoteLockHeartbeatInterval = 10 * time.Second
	defaultRemoteLockHeartbeatTimeout  = 5 * time.Second
)

const (
	// remoteLockAcquireTimeoutSeconds bounds the whole acquisition wait: every retry and
	// every wait for the acquisition guard together.
	remoteLockAcquireTimeoutSeconds = 30
	// remoteLockExitLegacyGateUnproven is the exit status the acquisition command uses when it
	// refuses because a legacy gate directory on the target host cannot be proven stale. It is
	// distinct from every other refusal and from a timeout so callers can recognize the
	// condition without parsing remote output.
	remoteLockExitLegacyGateUnproven = 3
	// remoteLockExitCapabilityUnsupported is the exit status acquisition and release use when
	// the target cannot establish the exclusive kernel file lock they are built on. It is
	// distinct from a timeout (1) and from the legacy-gate refusal (3), so a caller turns it
	// into a specific operator instruction instead of parsing remote output.
	remoteLockExitCapabilityUnsupported = 4
	// remoteLockReleaseGuardSeconds bounds how long a release waits for the acquisition
	// guard before giving up. A release that cannot take the guard leaves the canonical
	// lock in place rather than removing it while a contender is inside its own critical
	// section; the abandoned lock is then reclaimed by the ordinary stale-object path.
	remoteLockReleaseGuardSeconds = 3
	// remoteLockObjectStaleSeconds is the age at which an abandoned canonical lock object
	// may be reclaimed. Age alone is not ownership proof: every reclaim protocol
	// re-verifies type, inode and generation after renaming the object it inspected.
	remoteLockObjectStaleSeconds = 60
	// remoteLockGuardSuffix names the kernel lock file that serializes acquisition and
	// release of the canonical lock for one resource. See remoteLockGuardPath.
	//
	// It is deliberately a different name from the one the pre-#222 shell protocol used for
	// its acquisition gate. That protocol created a *directory* at
	// remoteLockLegacyGateSuffix, and an interrupted holder leaves one behind on a target
	// host whose /tmp survives a panel restart. A guard that reused that name could not be
	// opened while such a directory existed, which failed every later operation for the
	// resource; the two namespaces stay separate for good.
	//
	// The two kinds of guard do not exclude each other, so a mixed-version window is not a
	// supported state: while an older panel is still working on a host, an old command could
	// reclaim the canonical lock that a stalled new command holds under this guard, and both
	// would believe they own it. Upgrades are therefore quiescent only - every remote
	// mutation command started by the old version must settle before this version runs, and
	// acquisition refuses while a legacy gate directory cannot be proven stale instead of
	// proceeding beside it. See remoteLockLegacyGateSweepShell.
	//
	// Target hosts need util-linux `flock` for AWG, NaiveProxy and Xray management, because
	// acquisition and release of their remote lock both take this guard.
	remoteLockGuardSuffix = ".guard"
	// remoteLockLegacyGateSuffix names the directory the pre-#222 protocol used as its
	// acquisition gate. It is only inspected, and removed only when provably stale.
	remoteLockLegacyGateSuffix = ".gate"
	// remoteLockLegacyGateStaleSeconds is the pre-#222 protocol's own documented gate
	// bound. That protocol reclaimed a gate directory once both the directory and the
	// ownership record inside it were older than 15 seconds, and a holder of it could not
	// exceed its own 30 s acquisition budget, so a directory younger than this may still be
	// held by an old binary and is never disturbed.
	remoteLockLegacyGateStaleSeconds = 15
)

// SetLockHeartbeatConfig configures the interval and timeout for remote lock renewal heartbeats.
func (m *AWGManager) SetLockHeartbeatConfig(interval, timeout time.Duration) {
	if m == nil {
		return
	}
	m.lockHeartbeatIntervalNs.Store(int64(interval))
	m.lockHeartbeatTimeoutNs.Store(int64(timeout))
}

func (m *AWGManager) getLockHeartbeatConfig() (time.Duration, time.Duration) {
	if m == nil {
		return defaultRemoteLockHeartbeatInterval, defaultRemoteLockHeartbeatTimeout
	}
	interval := time.Duration(m.lockHeartbeatIntervalNs.Load())
	if interval <= 0 {
		interval = defaultRemoteLockHeartbeatInterval
	}
	timeout := time.Duration(m.lockHeartbeatTimeoutNs.Load())
	if timeout <= 0 {
		timeout = defaultRemoteLockHeartbeatTimeout
	}
	return interval, timeout
}

func generateLockToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func remoteLockPath(resource any) string {
	var target string
	switch v := resource.(type) {
	case int64:
		target = fmt.Sprintf("server_%d", v)
	case int:
		target = fmt.Sprintf("server_%d", v)
	case string:
		target = strings.TrimSpace(v)
		if strings.HasPrefix(target, "/tmp/amnezia_awg_") && strings.HasSuffix(target, ".lock") {
			return target
		}
	case fmt.Stringer:
		target = v.String()
	default:
		target = fmt.Sprintf("%v", v)
	}
	if target == "" {
		target = "server_0"
	}
	return fmt.Sprintf("/tmp/amnezia_awg_%s.lock", target)
}

func remoteLockResourcePath(resource string) string {
	return remoteLockPath(resource)
}

// lockObjectReclaimBranchShell returns the shell statements that run after a failed
// mkdir on pathExpr. It deliberately falls through to the caller's existing
// directory-handling branch: nothing here loops or breaks, so the acquisition timeout
// budget still applies. The text is passed to fmt.Sprintf as an argument, so it may
// contain bare '%' characters without escaping.
//
// A symbolic link is never followed and never removed, so it fails closed instead of
// being treated as an empty lock. A stale plain regular file (age >= ttl) is reclaimed
// through the same rename -> re-verify -> remove protocol as stale directory recovery:
// type, inode and age are re-checked after the rename, and the displaced object is put
// back when the canonical path is unexpectedly free again, so a live owner or a
// concurrent successor is never displaced. Age alone is not ownership proof, so any
// other object type, and any replacement detected during reclaim, fails closed with a
// bounded error rather than being silently removed.
func lockObjectReclaimBranchShell(pathExpr, label string, ttl int) string {
	pathVar := strings.Trim(pathExpr, `"`)
	refuseAcquire := func(what string) string {
		return `echo "unsafe ` + what + ` at remote ` + label + ` ` + pathVar +
			`; refusing to acquire" >&2; exit 1; `
	}
	// os_ren is the object after the rename; it is only removed once type, inode and
	// age all still match, and it is put back rather than deleted if the canonical
	// path was reoccupied by a successor in the meantime.
	return `if [ -L ` + pathExpr + ` ]; then ` + refuseAcquire("symbolic link") +
		`fi; if [ ! -d ` + pathExpr + ` ] && [ -e ` + pathExpr + ` ]; then ` +
		`if [ ! -f ` + pathExpr + ` ]; then ` + refuseAcquire("object") + `fi; ` +
		`os_now=$(date +%s); ` +
		`os_mt=$(stat -c %Y ` + pathExpr + ` 2>/dev/null || stat -f %m ` + pathExpr + ` 2>/dev/null); ` +
		`case "$os_mt" in ''|*[!0-9]*) os_mt="$os_now" ;; esac; ` +
		fmt.Sprintf(`if [ $((os_now - os_mt)) -ge %d ]; then `, ttl) +
		`os_ino=$(stat -c %i ` + pathExpr + ` 2>/dev/null || stat -f %i ` + pathExpr + ` 2>/dev/null); ` +
		`os_ren=` + pathExpr + `.objstale.$os_now.$$; ` +
		`if [ -n "$os_ino" ] && mv ` + pathExpr + ` "$os_ren" 2>/dev/null; then ` +
		`os_ren_ino=$(stat -c %i "$os_ren" 2>/dev/null || stat -f %i "$os_ren" 2>/dev/null); ` +
		`os_ren_now=$(date +%s); ` +
		`os_ren_mt=$(stat -c %Y "$os_ren" 2>/dev/null || stat -f %m "$os_ren" 2>/dev/null); ` +
		`case "$os_ren_mt" in ''|*[!0-9]*) os_ren_mt="$os_ren_now" ;; esac; ` +
		// Ownership-bearing directory at the staging name: either we moved a live successor
		// that appeared between inspection and mv, or the staging name was replaced. These
		// states are indistinguishable by type alone, so the owner record decides: a holder
		// of this protocol keeps its owner fresh, while a dead/planted object does not.
		// Restore only a fresh-owned directory and never remove it; anything else refuses.
		`if [ -f "$os_ren" ] && [ ! -L "$os_ren" ] && [ "$os_ren_ino" = "$os_ino" ] && ` +
		fmt.Sprintf(`[ $((os_ren_now - os_ren_mt)) -ge %d ]; then rm -f "$os_ren"; `, ttl) +
		`elif [ ! -d "$os_ren" ] || [ -L "$os_ren" ] || [ ! -e "$os_ren" ]; then ` +
		`echo "concurrent replacement at remote ` + label + ` ` + pathVar + `; refusing to reclaim" >&2; exit 1; ` +
		`else os_ren_own=$(cat "$os_ren/owner" 2>/dev/null); set -- $os_ren_own; os_ren_own_ts="$2"; ` +
		`case "$os_ren_own_ts" in ''|*[!0-9]*) os_ren_own_ts="$os_ren_now" ;; esac; ` +
		fmt.Sprintf(`if [ $((os_ren_now - os_ren_own_ts)) -ge %d ] || [ -e `, ttl) + pathExpr + ` ] || [ -L ` + pathExpr + ` ]; then ` +
		`echo "concurrent replacement at remote ` + label + ` ` + pathVar + `; refusing to reclaim" >&2; exit 1; fi; ` +
		`mv "$os_ren" ` + pathExpr + ` 2>/dev/null; fi; ` +
		`fi; fi; fi; `
}

// remoteLockCanonicalClaimFormat is the claim half of the acquisition guard: what a
// participant does, while it holds the kernel lock on the guard, when mkdir did not admit
// it to the canonical lock directory. The directory protocol is the pre-fix one byte for
// byte; the fence around it is what changed. Argument 1 is the object-reclaim shell, which
// fails closed on symbolic links, other non-directory objects and unjustifiable replace-
// ments; argument 2 is the stale-object age in seconds.
const remoteLockCanonicalClaimFormat = `if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi; %[1]s if [ -d "$flock_path" ]; ` +
	`then now=$(date +%%s); ` +
	`mtime=$(stat -c %%Y "$flock_path" 2>/dev/null || stat -f %%m "$flock_path" 2>/dev/null); ` +
	`case "$mtime" in ''|*[!0-9]*) mtime="$now" ;; esac; if [ $((now - mtime)) -ge %[2]d ]; ` +
	`then stale_info=$(cat "$flock_path/owner" 2>/dev/null); set -- $stale_info; ` +
	`stale_token="$1"; stale_ts="$2"; if [ -n "$stale_token" ]; then cur_now=$(date +%%s); ` +
	`cur_mtime=$(stat -c %%Y "$flock_path" 2>/dev/null || stat -f %%m "$flock_path" 2>/dev/null); ` +
	`case "$cur_mtime" in ''|*[!0-9]*) cur_mtime="$cur_now" ;; esac; ` +
	`if [ $((cur_now - cur_mtime)) -ge %[2]d ] && { [ -z "$stale_ts" ] || [ $((cur_now - stale_ts)) -ge %[2]d ]; ` +
	`}; then if mv "$flock_path" "$flock_path.stale.$now.$$" 2>/dev/null; ` +
	`then ren_now=$(date +%%s); ` +
	`ren_mtime=$(stat -c %%Y "$flock_path.stale.$now.$$" 2>/dev/null || stat -f %%m "$flock_path.stale.$now.$$" 2>/dev/null); ` +
	`case "$ren_mtime" in ''|*[!0-9]*) ren_mtime="$ren_now" ;; esac; ` +
	`ren_info=$(cat "$flock_path.stale.$now.$$/owner" 2>/dev/null); set -- $ren_info; ` +
	`ren_token="$1"; ren_ts="$2"; ` +
	`if [ "$ren_token" = "$stale_token" ] && [ $((ren_now - ren_mtime)) -ge %[2]d ] && { [ -z "$stale_ts" ] || [ "$ren_ts" = "$stale_ts" ]; ` +
	`} && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge %[2]d ]; }; ` +
	`then rm -rf "$flock_path.stale.$now.$$"; if mkdir "$flock_path" 2>/dev/null; ` +
	`then claimed=1; fi; else if [ ! -d "$flock_path" ]; ` +
	`then mv "$flock_path.stale.$now.$$" "$flock_path" 2>/dev/null; ` +
	`else rm -rf "$flock_path.stale.$now.$$"; fi; fi; fi; fi; ` +
	`elif [ ! -s "$flock_path/owner" ] || [ -z "$stale_token" ]; then cur_now=$(date +%%s); ` +
	`cur_mtime=$(stat -c %%Y "$flock_path" 2>/dev/null || stat -f %%m "$flock_path" 2>/dev/null); ` +
	`case "$cur_mtime" in ''|*[!0-9]*) cur_mtime="$cur_now" ;; esac; ` +
	`if [ $((cur_now - cur_mtime)) -ge %[2]d ]; ` +
	`then if mv "$flock_path" "$flock_path.ownerless.$now.$$" 2>/dev/null; ` +
	`then ren_now=$(date +%%s); ` +
	`ren_mtime=$(stat -c %%Y "$flock_path.ownerless.$now.$$" 2>/dev/null || stat -f %%m "$flock_path.ownerless.$now.$$" 2>/dev/null); ` +
	`case "$ren_mtime" in ''|*[!0-9]*) ren_mtime="$ren_now" ;; esac; ` +
	`ren_info=$(cat "$flock_path.ownerless.$now.$$/owner" 2>/dev/null); set -- $ren_info; ` +
	`ren_token="$1"; if { [ ! -s "$flock_path.ownerless.$now.$$/owner" ] || [ -z "$ren_token" ]; ` +
	`} && [ $((ren_now - ren_mtime)) -ge %[2]d ]; then rm -rf "$flock_path.ownerless.$now.$$"; ` +
	`if mkdir "$flock_path" 2>/dev/null; then claimed=1; fi; else if [ ! -d "$flock_path" ]; ` +
	`then mv "$flock_path.ownerless.$now.$$" "$flock_path" 2>/dev/null; ` +
	`else rm -rf "$flock_path.ownerless.$now.$$"; fi; fi; fi; fi; fi; fi; fi; `

// remoteLockCanonicalClaimShell returns the shell that decides, while the acquisition guard
// is held, whether this participant can claim the canonical lock directory. It sets
// claimed=1 when the canonical lock now belongs to this participant and leaves claimed=0
// when a live owner holds it. Every object it cannot justify is refused with exit 1.
func remoteLockCanonicalClaimShell() string {
	return fmt.Sprintf(remoteLockCanonicalClaimFormat,
		lockObjectReclaimBranchShell(`"$flock_path"`, "lock path", remoteLockObjectStaleSeconds),
		remoteLockObjectStaleSeconds,
	)
}

// remoteLockGuardPath returns the path of the kernel lock file that guards acquisition and
// release of the canonical remote lock for a resource. The name is deliberately distinct from
// the legacy gate directory the pre-#222 protocol left behind (remoteLockLegacyGatePath), so
// such debris can never be opened as the guard.
//
// This guard and that legacy directory are independent fences that do not exclude each
// other, so this version does not support running beside an older one: every remote mutation
// command started by the old version must settle first, and acquisition refuses while a
// legacy directory cannot be proven stale rather than proceeding next to it.
//
// The guard carries no ownership state: it exists only while some process holds a lock on
// it, and the kernel drops that lock when the holder exits, so an abandoned guard needs no
// recovery path. The file must never be removed, and neither acquisition nor release does
// so: removing it while a contender holds the lock would let a third party open a fresh
// inode, lock that, and enter the critical section alongside the holder.
func remoteLockGuardPath(resource any) string {
	return remoteLockPath(resource) + remoteLockGuardSuffix
}

// remoteLockCapabilityProbeShell returns the shell that establishes, before anything on the
// target is touched, that its filesystem enforces the exclusive kernel file lock the
// acquisition and release guards are built on.
//
// `command -v flock` can only prove that something named flock is reachable. A program that
// reports success without asking the kernel for a lock looks exactly like a working one from
// outside, and would let two participants into the critical section while every later step
// still reported success. The probe therefore asks the kernel directly, on a private file
// beside the guard: it takes an exclusive lock, then asks for a second exclusive lock through
// a second open file description. A filesystem that enforces advisory locks refuses the
// second; one that does not grants both. Either answer is definite for this host, and neither
// depends on a distribution name, a version string or a timeout.
//
// The probe file is private to this invocation, so it cannot be contended, and it is removed
// on every path. The probe is not part of the lock protocol: nothing on the host is read,
// written or removed because of it apart from the probe file itself. It runs before the legacy
// gate sweep, so a target whose lock support is unproven is not even asked to give up a
// provably stale legacy gate directory.
func remoteLockCapabilityProbeShell(action string) string {
	return `cap_probe="$gate_path.probe.$$"; cap_rc=0; ` +
		`( exec 8>>"$cap_probe" 2>/dev/null || exit 11; ` +
		`flock -x -n 8 2>/dev/null || exit 12; ` +
		`exec 7>>"$cap_probe" 2>/dev/null || exit 13; ` +
		`if flock -x -n 7 2>/dev/null; then flock -u 7 2>/dev/null; exit 14; fi; ` +
		`flock -u 7 2>/dev/null; exec 7>&- 2>/dev/null; ` +
		`flock -u 8 2>/dev/null; exec 8>&- 2>/dev/null; exit 0 ) || cap_rc=$?; ` +
		`rm -f "$cap_probe" 2>/dev/null; ` +
		fmt.Sprintf(`if [ "$cap_rc" -ne 0 ]; then echo "remote lock refused: this target cannot enforce the kernel file lock required for safe remote locking (capability probe failed with status $cap_rc); refusing to %s remote lock on $flock_path" >&2; exit %d; fi; `,
			action, remoteLockExitCapabilityUnsupported)
}

// remoteLockLegacyGatePath returns the path of the directory the pre-#222 shell protocol
// used as its acquisition gate for a resource.
func remoteLockLegacyGatePath(resource any) string {
	return remoteLockPath(resource) + remoteLockLegacyGateSuffix
}

// remoteLockLegacyGateSweepShell returns the best-effort step that clears a legacy
// acquisition gate directory, so an upgrade cannot inherit one as a guard.
//
// The old protocol created that directory and wrote "<token> <timestamp>" into it right
// after acquiring it, and never refreshed either the directory or the record. A directory is
// therefore provably stale when both its own modification time and its recorded timestamp
// are older than that protocol's own gate bound (remoteLockLegacyGateStaleSeconds), and
// provably abandoned when it carries no usable ownership record and is that old. Anything
// else - above all a directory whose recorded owner is younger than the bound, which an old
// binary in a rolling upgrade can still be holding - is left completely alone.
//
// Reclaiming keeps the old protocol's generation-safe shape: rename the directory, re-verify
// the object that was actually moved (same ownership record, still stale, legacy name still
// free) and only then remove it; otherwise put it back. Nothing is deleted unless it is
// provably stale.
//
// When the directory cannot be proven stale the acquisition REFUSES, before the guard is
// opened and before anything on the host is touched. The new guard and the legacy directory
// are independent fences: neither excludes the other, so running beside a possibly live old
// gate would let an old command reclaim the canonical lock this participant holds, and both
// would believe they own it. Upgrades are quiescent only, and the refusal says so.
//
// The staleness bound is the old protocol's own gate bound, not proof that an arbitrary
// suspended process has died, which is exactly why the only supported answer for an unproven
// directory is an operator quiescing the host rather than this command guessing.
func remoteLockLegacyGateSweepShell() string {
	ttl := remoteLockLegacyGateStaleSeconds
	return `legacy_path="$flock_path` + remoteLockLegacyGateSuffix + `"; ` +
		`if [ -d "$legacy_path" ] && [ ! -L "$legacy_path" ]; then ` +
		fmt.Sprintf(`gate_now=$(date +%%s); gate_mtime=$(stat -c %%Y "$legacy_path" 2>/dev/null || stat -f %%m "$legacy_path" 2>/dev/null); `+
			`case "$gate_mtime" in ''|*[!0-9]*) gate_mtime="$gate_now" ;; esac; `+
			`gate_info=$(cat "$legacy_path/owner" 2>/dev/null); set -- $gate_info; gate_token="$1"; gate_ts="$2"; `+
			`case "$gate_ts" in ''|*[!0-9]*) gate_ts="" ;; esac; `+
			`if [ $((gate_now - gate_mtime)) -ge %d ] && { [ -z "$gate_ts" ] || [ $((gate_now - gate_ts)) -ge %d ]; }; then `+
			`gate_ren="$legacy_path.reclaimed.$gate_now.$$"; `+
			`if mv "$legacy_path" "$gate_ren" 2>/dev/null; then `+
			`ren_now=$(date +%%s); ren_mtime=$(stat -c %%Y "$gate_ren" 2>/dev/null || stat -f %%m "$gate_ren" 2>/dev/null); `+
			`case "$ren_mtime" in ''|*[!0-9]*) ren_mtime="$ren_now" ;; esac; `+
			`ren_info=$(cat "$gate_ren/owner" 2>/dev/null); set -- $ren_info; ren_token="$1"; ren_ts="$2"; `+
			`case "$ren_ts" in ''|*[!0-9]*) ren_ts="" ;; esac; `+
			`if [ "$ren_token" = "$gate_token" ] && [ "$ren_ts" = "$gate_ts" ] && [ $((ren_now - ren_mtime)) -ge %d ] && { [ -z "$ren_ts" ] || [ $((ren_now - ren_ts)) -ge %d ]; } && [ ! -e "$legacy_path" ] && [ ! -L "$legacy_path" ]; then rm -rf "$gate_ren"; `+
			`elif [ ! -e "$legacy_path" ] && [ ! -L "$legacy_path" ]; then mv "$gate_ren" "$legacy_path" 2>/dev/null; fi; fi; fi; `+
			`if [ -d "$legacy_path" ] && [ ! -L "$legacy_path" ]; then echo "remote lock on $flock_path refused: legacy gate directory $legacy_path cannot be proven stale, so an older panel may still be mutating this host. Let old remote operations finish (or clear that directory once no older panel is running) before this version runs, then retry." >&2; exit %d; fi; `,
			ttl, ttl, ttl, ttl, remoteLockExitLegacyGateUnproven) +
		`fi; `
}

// remoteLockAcquireCmd returns the shell that acquires the remote lock for a resource.
//
// The acquisition gate is a kernel file lock on $gate_path, held for the whole attempt and
// released only after the participant has published and verified its owner record inside
// the canonical lock. Because the kernel drops that lock when the holding process dies, a
// crashed holder leaves nothing to reclaim and there is no stale-gate protocol.
//
// The total wait is bounded: every wait for the guard is given the remaining part of
// remoteLockAcquireTimeoutSeconds, and the loop reports that bound with an explicit error.
func remoteLockAcquireCmd(resource any, token string) string {
	lockDir := remoteLockPath(resource)
	escapedToken := ssh.EscapeShellArg(token)
	return fmt.Sprintf(
		`flock_path=%s; gate_path=%s; timeout=%d; `+
			`command -v flock >/dev/null 2>&1 || { echo "flock is not available on this host; refusing to acquire remote lock on $flock_path" >&2; exit %d; }; `+
			`%s`+
			`%s`+
			`start=$(date +%%s); `+
			`exec 9>>"$gate_path" || { echo "cannot open remote lock guard $gate_path; refusing to acquire" >&2; exit 1; }; `+
			`while true; do now=$(date +%%s); remaining=$((start + timeout - now)); `+
			`if [ "$remaining" -le 0 ]; then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; `+
			`if ! flock -x -w "$remaining" 9; then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; `+
			`claimed=0; `+
			`%s `+
			`if [ "$claimed" -eq 1 ]; then acq_now=$(date +%%s); published=0; `+
			`if printf '%%s %%s\n' %s "$acq_now" > "$flock_path/owner" 2>/dev/null; then `+
			`acq_chk=$(cat "$flock_path/owner" 2>/dev/null); set -- $acq_chk; `+
			`if [ "$1" = %s ] && [ -n "$2" ]; then published=1; fi; fi; `+
			`if [ "$published" -ne 1 ]; then rm -rf "$flock_path" 2>/dev/null; `+
			`echo "failed to publish remote lock owner metadata at $flock_path; refusing to acquire" >&2; exit 1; fi; `+
			`flock -u 9; break; fi; `+
			`flock -u 9; now=$(date +%%s); if [ $((now - start)) -ge $timeout ]; then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; `+
			`sleep 0.05 2>/dev/null || sleep 0.1 2>/dev/null || sleep 1; continue; done`,
		ssh.EscapeShellArg(lockDir),
		ssh.EscapeShellArg(remoteLockGuardPath(resource)),
		remoteLockAcquireTimeoutSeconds,
		remoteLockExitCapabilityUnsupported,
		remoteLockCapabilityProbeShell("acquire"),
		remoteLockLegacyGateSweepShell(),
		remoteLockCanonicalClaimShell(),
		escapedToken,
		escapedToken,
	)
}

// remoteLockReleaseCmd returns the shell that releases the remote lock for a resource.
//
// Release is coordinated through the same kernel lock as acquisition: it removes the
// canonical lock directory only while holding the guard, after re-reading the owner record
// under that guard. A release that cannot take the guard within its bound refuses instead
// of removing the lock, because a contender may be inside its own critical section, and it
// never removes or renames the guard file itself.
func remoteLockReleaseCmd(resource any, token string) string {
	lockDir := remoteLockPath(resource)
	escapedToken := ssh.EscapeShellArg(token)
	return fmt.Sprintf(
		`flock_path=%s; gate_path=%s; guard_wait=%d; `+
			`command -v flock >/dev/null 2>&1 || { echo "flock is not available on this host; refusing to release remote lock on $flock_path" >&2; exit %d; }; `+
			`%s`+
			`exec 9>>"$gate_path" || { echo "cannot open remote lock guard $gate_path; refusing to release" >&2; exit 1; }; `+
			`if ! flock -x -w "$guard_wait" 9; then echo "timed out waiting for remote lock guard $gate_path; refusing to release" >&2; exit 1; fi; `+
			`cur_owner=$(cat "$flock_path/owner" 2>/dev/null); `+
			`if [ -n %s ] && { [ "$cur_owner" = %s ] || [ "${cur_owner%%%% *}" = %s ]; }; then rm -rf "$flock_path" 2>/dev/null; fi; `+
			`flock -u 9`,
		ssh.EscapeShellArg(lockDir),
		ssh.EscapeShellArg(remoteLockGuardPath(resource)),
		remoteLockReleaseGuardSeconds,
		remoteLockExitCapabilityUnsupported,
		remoteLockCapabilityProbeShell("release"),
		escapedToken,
		escapedToken,
		escapedToken,
	)
}

func remoteLockHeartbeatCmd(resource any, token string) string {
	lockDir := remoteLockPath(resource)
	escapedTok := ssh.EscapeShellArg(token)
	return fmt.Sprintf(
		`cur_owner=$(cat %s/owner 2>/dev/null); if [ -d %s ] && [ -n %s ] && { [ "$cur_owner" = %s ] || [ "${cur_owner%%%% *}" = %s ]; }; then touch -m -c %s; fi`,
		ssh.EscapeShellArg(lockDir),
		ssh.EscapeShellArg(lockDir),
		escapedTok,
		escapedTok,
		escapedTok,
		ssh.EscapeShellArg(lockDir),
	)
}

// resolveLockResource anchors remote mutation locking to the physical AWG interface/target
// on the remote host (e.g. iface_awg0). Because lock files reside on the target host filesystem,
// the host is already its natural namespace. Scoping the lock to the physical interface guarantees
// that all Server.ID records and manager instances targeting the same host interface serialize on
// the exact same lock path regardless of container discovery state (success, failure, retry, recovery).
func (m *AWGManager) resolveLockResource(ctx context.Context, client ssh.SSHClient, serverID int64) string {
	_ = ctx
	_ = client
	_ = serverID

	iface := "awg0"
	if m != nil {
		if name := strings.TrimSpace(m.interfaceName()); name != "" {
			iface = name
		}
	}
	iface = strings.ToLower(iface)
	if strings.HasPrefix(iface, "iface_") {
		return iface
	}
	return fmt.Sprintf("iface_%s", iface)
}

// ResolveLockResource returns the physical lock target resource identifier for the remote server.
func (m *AWGManager) ResolveLockResource(ctx context.Context, client ssh.SSHClient, serverID int64) string {
	return m.resolveLockResource(ctx, client, serverID)
}

// remoteLockAcquireError turns a failed acquisition into the error a caller receives: the
// recognizable quiesce refusal when the command used its dedicated status, the recognizable
// capability refusal when it could not establish the kernel lock it requires, and otherwise
// the existing detailed failure. The remote detail is logged in both recognizable cases and
// only ever reaches an operator through a handler's fixed message.
func remoteLockAcquireError(resource any, errOut string, code int, transportErr error) error {
	if transportErr == nil {
		switch code {
		case remoteLockExitLegacyGateUnproven:
			slog.Warn("remote lock acquisition refused: the target host has an unfinished operation from an older panel version",
				"resource", resource, "detail", strings.TrimSpace(errOut))
			return fmt.Errorf("%w (resource %v)", ErrRemoteLockLegacyGateUnproven, resource)
		case remoteLockExitCapabilityUnsupported:
			slog.Warn("remote lock acquisition refused: the target host cannot establish the kernel file lock required for safe remote locking",
				"resource", resource, "detail", strings.TrimSpace(errOut))
			return fmt.Errorf("%w (resource %v)", ErrRemoteLockCapabilityUnsupported, resource)
		}
	}
	return fmt.Errorf("failed to acquire remote server lock on resource %v (exit code %d): %s: %w", resource, code, strings.TrimSpace(errOut), transportErr)
}

// ErrRemoteLockLegacyGateUnproven reports that acquisition was refused because a legacy gate
// directory left by an older panel on the target host cannot be proven stale.
//
// It is the one acquisition failure a management handler maps to a fixed operator
// instruction: the host must finish or clear its old remote operations before this version
// runs. The error deliberately carries no remote command output, so a handler cannot leak one
// by rendering it, and every other acquisition failure keeps its existing handling.
var ErrRemoteLockLegacyGateUnproven = errors.New("remote lock refused: the target host still has an unfinished operation from an older panel version")

// ErrRemoteLockCapabilityUnsupported reports that acquisition was refused because the target
// host could not establish that it enforces the exclusive kernel file lock the panel's remote
// locking is built on: the lock program is missing, cannot take a lock, or the filesystem does
// not keep two exclusive locks apart.
//
// Nothing on that host was changed before the refusal: no canonical lock, no configuration
// write, no container restart and no lock removal. Like ErrRemoteLockLegacyGateUnproven it
// carries no remote command output, so a handler cannot leak one by rendering it, and every
// other acquisition failure keeps its existing handling.
var ErrRemoteLockCapabilityUnsupported = errors.New("remote lock refused: the target host cannot enforce the kernel file lock the panel requires")

// AcquireRemoteServerLock acquires a remote shell lock for the given resource on the target host.
func AcquireRemoteServerLock(ctx context.Context, client ssh.SSHClient, resource any) (func(), error) {
	return AcquireRemoteServerLockWithHeartbeat(ctx, client, resource, defaultRemoteLockHeartbeatInterval, defaultRemoteLockHeartbeatTimeout)
}

// remoteLockDefaultReleaseBudget bounds how long the release path may spend after
// the caller's work has finished: waiting for the heartbeat worker, then the
// token-checked release command itself.
const remoteLockDefaultReleaseBudget = 5 * time.Second

// releaseLostAcquisition attempts a token-checked release after an acquisition
// attempt whose outcome was never read — the caller's deadline fired, or the
// session ended without the peer's exit status. The attempt may have published
// the owner record after the caller stopped waiting, and nothing else would ever
// release it: no heartbeat worker exists for a lock nobody believes it holds.
// The release command removes the lock only while it still carries this
// attempt's token, so an attempt that never acquired anything cannot remove a
// different owner's lock. The budget is independent of the ended context.
//
// #nosec G118 -- the release must outlive the context that ended the acquisition;
// inheriting it is what would leave the lock published with no owner.
func releaseLostAcquisition(client ssh.SSHClient, resource any, token string, acquireErr error) {
	releaseCtx, cancel := context.WithTimeout(context.Background(),
		time.Duration(remoteLockReleaseGuardSeconds+2)*time.Second)
	defer cancel()
	_, releaseOut, code, err := client.RunSudoCommand(releaseCtx, remoteLockReleaseCmd(resource, token))
	if err != nil || code != 0 {
		slog.Warn("release attempt after an unacknowledged remote lock acquisition failed",
			"resource", resource, "code", code, "error", err, "stderr", strings.TrimSpace(releaseOut),
			"acquire_error", acquireErr)
		return
	}
	slog.Warn("released the remote server lock after an unacknowledged acquisition outcome",
		"resource", resource)
}

// AcquireRemoteServerLockWithHeartbeat acquires a remote shell lock with custom heartbeat settings.
func AcquireRemoteServerLockWithHeartbeat(ctx context.Context, client ssh.SSHClient, resource any, interval, timeout time.Duration) (func(), error) {
	return AcquireRemoteServerLockWithReleaseBudget(ctx, client, resource, interval, timeout, remoteLockDefaultReleaseBudget)
}

// AcquireRemoteServerLockWithReleaseBudget is AcquireRemoteServerLockWithHeartbeat
// with an explicit bound for the release path. The release runs after the
// protected work has finished, so a caller whose request carries its own deadline
// passes what is left of that budget instead of spending a fixed share of it: a
// stalled release must not hold the response past the deadline the operator's
// request is already bound by.
func AcquireRemoteServerLockWithReleaseBudget(ctx context.Context, client ssh.SSHClient, resource any, interval, timeout, releaseBudget time.Duration) (func(), error) {
	if client == nil {
		return func() {}, nil
	}
	if releaseBudget <= 0 {
		releaseBudget = remoteLockDefaultReleaseBudget
	}
	token := generateLockToken()
	cmd := remoteLockAcquireCmd(resource, token)
	_, errOut, code, err := client.RunSudoCommand(ctx, cmd)
	if err != nil || code != 0 {
		acquireErr := remoteLockAcquireError(resource, errOut, code, err)
		if ssh.CommandOutcomeUnknown(acquireErr) {
			// #nosec G118 -- the compensating release must outlive the context
			// that ended the acquisition, and must not delay the response.
			go releaseLostAcquisition(client, resource, token, acquireErr)
		}
		return nil, acquireErr
	}

	if interval <= 0 {
		interval = defaultRemoteLockHeartbeatInterval
	}
	if timeout <= 0 {
		timeout = defaultRemoteLockHeartbeatTimeout
	}
	heartbeatCtx, cancelHeartbeat := context.WithCancel(context.Background())
	touchCmd := remoteLockHeartbeatCmd(resource, token)

	var heartbeatWg sync.WaitGroup
	heartbeatWg.Add(1)
	go func() {
		defer heartbeatWg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				touchCtx, touchCancel := context.WithTimeout(heartbeatCtx, timeout)
				_, errOut, code, err := client.RunSudoCommand(touchCtx, touchCmd)
				touchCancel()
				if err != nil || code != 0 {
					if !errors.Is(touchCtx.Err(), context.Canceled) {
						slog.Debug("failed to refresh remote server lock heartbeat", "resource", resource, "code", code, "error", err, "stderr", strings.TrimSpace(errOut))
					}
				}
			}
		}
	}()

	var once sync.Once
	unlock := func() {
		once.Do(func() {
			cancelHeartbeat()
			done := make(chan struct{})
			go func() {
				heartbeatWg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(releaseBudget):
				slog.Warn("remote server lock heartbeat worker did not exit promptly on cancel")
			}

			relCtx, cancel := context.WithTimeout(context.Background(), releaseBudget)
			defer cancel()
			relCmd := remoteLockReleaseCmd(resource, token)
			_, errOut, code, err := client.RunSudoCommand(relCtx, relCmd)
			if err != nil || code != 0 {
				slog.Warn("failed to release remote server lock", "resource", resource, "code", code, "error", err, "stderr", strings.TrimSpace(errOut))
			}
		})
	}
	return unlock, nil
}

func (m *AWGManager) acquireRemoteServerLock(ctx context.Context, client ssh.SSHClient, serverID int64) (func(), error) {
	if client == nil || serverID <= 0 {
		return func() {}, nil
	}
	resource := m.resolveLockResource(ctx, client, serverID)
	interval, timeout := m.getLockHeartbeatConfig()
	return AcquireRemoteServerLockWithHeartbeat(ctx, client, resource, interval, timeout)
}
