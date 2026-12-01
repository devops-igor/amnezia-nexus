package awg

import "strings"

// Pre-fix lock commands, preserved verbatim for the negative controls that prove each
// barrier test below fails against the directory-gate behaviour it replaces. The only
// change is the resource and token slots, substituted by the helpers at the end.
const legacyAcquireCmdText = `flock_path='/tmp/amnezia_awg_LEGACYRES.lock'; gate_path="$flock_path.gate"; timeout=30; ` +
	`start=$(date +%s); while true; do if ! mkdir "$gate_path" 2>/dev/null; ` +
	`then if [ -L "$gate_path" ]; then echo "unsafe symbolic link at remote lock gate $gate_path; ` +
	`refusing to acquire" >&2; exit 1; fi; if [ ! -d "$gate_path" ] && [ -e "$gate_path" ]; ` +
	`then if [ ! -f "$gate_path" ]; then echo "unsafe object at remote lock gate $gate_path; ` +
	`refusing to acquire" >&2; exit 1; fi; os_now=$(date +%s); ` +
	`os_mt=$(stat -c %Y "$gate_path" 2>/dev/null || stat -f %m "$gate_path" 2>/dev/null); ` +
	`case "$os_mt" in ''|*[!0-9]*) os_mt="$os_now" ;; esac; if [ $((os_now - os_mt)) -ge 15 ]; ` +
	`then os_ino=$(stat -c %i "$gate_path" 2>/dev/null || stat -f %i "$gate_path" 2>/dev/null); ` +
	`os_ren="$gate_path".objstale.$os_now.$$; ` +
	`if [ -n "$os_ino" ] && mv "$gate_path" "$os_ren" 2>/dev/null; ` +
	`then os_ren_ino=$(stat -c %i "$os_ren" 2>/dev/null || stat -f %i "$os_ren" 2>/dev/null); ` +
	`os_ren_now=$(date +%s); ` +
	`os_ren_mt=$(stat -c %Y "$os_ren" 2>/dev/null || stat -f %m "$os_ren" 2>/dev/null); ` +
	`case "$os_ren_mt" in ''|*[!0-9]*) os_ren_mt="$os_ren_now" ;; esac; ` +
	`if [ -f "$os_ren" ] && [ ! -L "$os_ren" ] && [ "$os_ren_ino" = "$os_ino" ] && [ $((os_ren_now - os_ren_mt)) -ge 15 ]; ` +
	`then rm -f "$os_ren"; elif [ ! -d "$os_ren" ] || [ -L "$os_ren" ] || [ ! -e "$os_ren" ]; ` +
	`then echo "concurrent replacement at remote lock gate $gate_path; refusing to reclaim" >&2; ` +
	`exit 1; else os_ren_own=$(cat "$os_ren/owner" 2>/dev/null); set -- $os_ren_own; ` +
	`os_ren_own_ts="$2"; case "$os_ren_own_ts" in ''|*[!0-9]*) os_ren_own_ts="$os_ren_now" ;; esac; ` +
	`if [ $((os_ren_now - os_ren_own_ts)) -ge 15 ] || [ -e "$gate_path" ] || [ -L "$gate_path" ]; ` +
	`then echo "concurrent replacement at remote lock gate $gate_path; refusing to reclaim" >&2; ` +
	`exit 1; fi; mv "$os_ren" "$gate_path" 2>/dev/null; fi; fi; fi; fi;  if [ -d "$gate_path" ]; ` +
	`then g_now=$(date +%s); ` +
	`g_mtime=$(stat -c %Y "$gate_path" 2>/dev/null || stat -f %m "$gate_path" 2>/dev/null); ` +
	`case "$g_mtime" in ''|*[!0-9]*) g_mtime="$g_now" ;; esac; ` +
	`g_info=$(cat "$gate_path/owner" 2>/dev/null); set -- $g_info; g_tok="$1"; g_ts="$2"; ` +
	`case "$g_ts" in *[!0-9]*) g_ts="" ;; esac; ` +
	`if [ $((g_now - g_mtime)) -ge 15 ] && { [ -z "$g_ts" ] || [ $((g_now - g_ts)) -ge 15 ]; }; ` +
	`then g_ren_dir="$gate_path.stale.$g_now.$$"; if mv "$gate_path" "$g_ren_dir" 2>/dev/null; ` +
	`then g_ren_now=$(date +%s); ` +
	`g_ren_mtime=$(stat -c %Y "$g_ren_dir" 2>/dev/null || stat -f %m "$g_ren_dir" 2>/dev/null); ` +
	`case "$g_ren_mtime" in ''|*[!0-9]*) g_ren_mtime="$g_ren_now" ;; esac; ` +
	`g_ren_info=$(cat "$g_ren_dir/owner" 2>/dev/null); set -- $g_ren_info; g_ren_tok="$1"; ` +
	`g_ren_ts="$2"; case "$g_ren_ts" in *[!0-9]*) g_ren_ts="" ;; esac; ` +
	`if [ "$g_ren_tok" = "$g_tok" ] && [ $((g_ren_now - g_ren_mtime)) -ge 15 ] && { [ -z "$g_ts" ] || [ "$g_ren_ts" = "$g_ts" ]; ` +
	`} && { [ -z "$g_ren_ts" ] || [ $((g_ren_now - g_ren_ts)) -ge 15 ]; }; then rm -rf "$g_ren_dir"; ` +
	`else if [ ! -d "$gate_path" ]; then mv "$g_ren_dir" "$gate_path" 2>/dev/null; ` +
	`else rm -rf "$g_ren_dir"; fi; fi; fi; fi; fi; now=$(date +%s); ` +
	`if [ $((now - start)) -ge $timeout ]; ` +
	`then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; ` +
	`sleep 0.05 2>/dev/null || sleep 0.1 2>/dev/null || sleep 1; continue; fi; g_acq_ts=$(date +%s); ` +
	`echo 'LEGACYTOKEN' "$g_acq_ts" > "$gate_path/owner" 2>/dev/null; ` +
	`if mkdir "$flock_path" 2>/dev/null; ` +
	`then rmdir "$gate_path" 2>/dev/null || rm -rf "$gate_path" 2>/dev/null; break; fi; ` +
	`if [ -L "$flock_path" ]; then echo "unsafe symbolic link at remote lock path $flock_path; ` +
	`refusing to acquire" >&2; exit 1; fi; if [ ! -d "$flock_path" ] && [ -e "$flock_path" ]; ` +
	`then if [ ! -f "$flock_path" ]; then echo "unsafe object at remote lock path $flock_path; ` +
	`refusing to acquire" >&2; exit 1; fi; os_now=$(date +%s); ` +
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
	`then rm -rf "$flock_path.stale.$now.$$"; if mkdir "$flock_path" 2>/dev/null; ` +
	`then rmdir "$gate_path" 2>/dev/null || rm -rf "$gate_path" 2>/dev/null; break; fi; ` +
	`else if [ ! -d "$flock_path" ]; then mv "$flock_path.stale.$now.$$" "$flock_path" 2>/dev/null; ` +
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
	`if mkdir "$flock_path" 2>/dev/null; ` +
	`then rmdir "$gate_path" 2>/dev/null || rm -rf "$gate_path" 2>/dev/null; break; fi; ` +
	`else if [ ! -d "$flock_path" ]; ` +
	`then mv "$flock_path.ownerless.$now.$$" "$flock_path" 2>/dev/null; ` +
	`else rm -rf "$flock_path.ownerless.$now.$$"; fi; fi; fi; fi; fi; fi; fi; ` +
	`rmdir "$gate_path" 2>/dev/null || rm -rf "$gate_path" 2>/dev/null; now=$(date +%s); ` +
	`if [ $((now - start)) -ge $timeout ]; ` +
	`then echo "timed out waiting for remote lock on $flock_path" >&2; exit 1; fi; ` +
	`sleep 0.05 2>/dev/null || sleep 0.1 2>/dev/null || sleep 1; done; acq_now=$(date +%s); ` +
	`echo 'LEGACYTOKEN' "$acq_now" > "$flock_path/owner"`

const legacyReleaseCmdText = `cur_owner=$(cat '/tmp/amnezia_awg_LEGACYRES.lock'/owner 2>/dev/null); ` +
	`if [ -n 'LEGACYTOKEN' ] && { [ "$cur_owner" = 'LEGACYTOKEN' ] || [ "${cur_owner%% *}" = 'LEGACYTOKEN' ]; ` +
	`}; then rm -rf '/tmp/amnezia_awg_LEGACYRES.lock' 2>/dev/null; fi`

func legacyAcquireCmd(resName, token string) string {
	return legacySlot(legacyAcquireCmdText, resName, token)
}

func legacyReleaseCmd(resName, token string) string {
	return legacySlot(legacyReleaseCmdText, resName, token)
}

func legacySlot(text, resName, token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "LEGACYRES", resName), "LEGACYTOKEN", token)
}
