package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// TestRawConfigSaveUnacknowledgedReloadIsUnknown proves the three outcomes are
// told apart at the mutating boundary. A restart whose exit status is never read
// established nothing: the operator must be told that the effect is
// unconfirmed, be told what was attempted, and still find the predecessor on the
// server. Reporting it as a definite reload failure claims the opposite of what
// is known.
func TestRawConfigSaveUnacknowledgedReloadIsUnknown(t *testing.T) {
	const previous = "PROXY_PORT='443'\n"
	const candidate = "PROXY_PORT='8443'\n"
	host := newRawConfigDeadlineHost(func(context.Context) (string, string, int, error) {
		return "", "", -1, &gossh.ExitMissingError{}
	})
	path := mtproxyl.DefaultSettingsPath
	host.files[path] = []byte(previous)
	router, serverID := setupRawConfigSaveTest(t, host.rawConfigHost, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", candidate)
	body := w.Body.String()
	_, recorded := host.files[path+rawConfigAppliedSuffix]
	t.Logf("status=%d releases=%d saved=%q body=%s", w.Code, host.releases, string(host.files[path]), body)

	assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
	if !strings.Contains(body, "may or may not be in effect") {
		t.Fatalf("an unknown outcome was not reported as unknown: %s", body)
	}
	if !strings.Contains(body, "restarting the service") {
		t.Fatalf("the unknown-outcome answer does not name what was attempted: %s", body)
	}
	if recorded {
		t.Fatal("a save with no confirmed outcome published the applied record")
	}
	if got := string(host.files[path]); got != candidate {
		t.Fatalf("the save restored over a mutation it could not confirm: %q", got)
	}
	if got := string(host.files[path+rawConfigBackupSuffix]); got != previous {
		t.Fatalf("the retained recovery copy is %q, want the previous settings %q", got, previous)
	}
	if host.releases != 1 {
		t.Fatalf("remote lock released %d times, want exactly 1", host.releases)
	}
}

// TestRawConfigSaveKnownExitIsDefiniteFailure is the control beside it: a
// restart that reported a non-zero exit is settled, so it keeps the step answer
// and the restore, and it does not retain a recovery copy it no longer needs.
func TestRawConfigSaveKnownExitIsDefiniteFailure(t *testing.T) {
	const previous = "PROXY_PORT='443'\n"
	host := newRawConfigDeadlineHost(func(context.Context) (string, string, int, error) {
		return "", "regeneration failed", 1, nil
	})
	path := mtproxyl.DefaultSettingsPath
	host.files[path] = []byte(previous)
	router, serverID := setupRawConfigSaveTest(t, host.rawConfigHost, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")
	body := w.Body.String()
	t.Logf("status=%d releases=%d saved=%q body=%s", w.Code, host.releases, string(host.files[path]), body)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if strings.Contains(body, "unknown") || strings.Contains(body, "may or may not be in effect") {
		t.Fatalf("a settled failure was reported as unknown: %s", body)
	}
	if got := string(host.files[path]); got != previous {
		t.Fatalf("previous settings were not restored after a definite reload failure: %q", got)
	}
	if _, retained := host.files[path+rawConfigBackupSuffix]; retained {
		t.Fatal("a confirmed restore left its recovery copy behind")
	}
}

// TestRawConfigSaveDeadlineBeforeMutationChangesNothing covers an outcome nobody
// read before the first write: the lock was never confirmed, or the state the
// save starts from could not be read. Both are bounded timeouts, but neither may
// send the interrupted-save sentence, because no configuration was written. The
// lock arm also proves a possibly-acquired marker is released instead of being
// left to the stale sweep.
func TestRawConfigSaveDeadlineBeforeMutationChangesNothing(t *testing.T) {
	for _, boundary := range []string{"lock", "initial-read"} {
		t.Run(boundary, func(t *testing.T) {
			host := newRawConfigHost()
			releases := 0
			inner := host.client.cmdFunc
			host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				if strings.Contains(cmd, "guard_wait=") {
					releases++
					return inner(ctx, cmd)
				}
				if boundary == "lock" && strings.Contains(cmd, "flock_path=") {
					return "", "", -1, ssh.ErrCommandTimeout
				}
				return inner(ctx, cmd)
			}
			if boundary == "initial-read" {
				host.client.fileExistsFn = func(context.Context, string) (bool, error) {
					return false, context.DeadlineExceeded
				}
			}
			router, serverID := setupRawConfigSaveTest(t, host, "dns")

			w := performServerConfigSave(t, router, serverID, "dns", testDNSConfig)
			body := w.Body.String()
			t.Logf("status=%d releases=%d uploads=%d body=%s", w.Code, releases, host.uploads, body)

			assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
			if !strings.Contains(body, "Nothing was written") {
				t.Fatalf("a pre-mutation timeout must not imply the configuration changed: %s", body)
			}
			if strings.Contains(body, "may or may not be in effect") {
				t.Fatalf("a save that changed nothing was reported as an unknown effect: %s", body)
			}
			if host.uploads != 0 {
				t.Fatalf("a save that timed out before its first write uploaded %d file(s)", host.uploads)
			}
			if releases != 1 {
				t.Fatalf("remote lock release attempts = %d, want exactly 1", releases)
			}
		})
	}
}

// TestRawConfigSaveDNSUnknownOutcomeKeepsRecoveryCopies proves the same rule on
// the DNS path: a restart whose exit was never read stops the save from
// restoring over it, and the staged candidate and captured predecessor stay on
// the server as the material recovery needs.
func TestRawConfigSaveDNSUnknownOutcomeKeepsRecoveryCopies(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	updated := applied + "  do-ip6: no\n"
	host.files[path] = []byte(applied)
	host.files[rawConfigTestDNSContainerKey] = []byte(applied)
	inner := host.client.cmdFunc
	host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if strings.HasPrefix(cmd, "docker restart") {
			host.events = append(host.events, "restart")
			host.restarts++
			return "", "", -1, &gossh.ExitMissingError{}
		}
		return inner(ctx, cmd)
	}
	router, serverID := setupRawConfigSaveTest(t, host, "dns")

	w := performServerConfigSave(t, router, serverID, "dns", updated)
	body := w.Body.String()
	t.Logf("status=%d restarts=%d saved=%q body=%s", w.Code, host.restarts, string(host.files[path]), body)

	assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
	if got := string(host.files[path]); got != updated {
		t.Fatalf("the DNS save restored over a restart it could not confirm: %q", got)
	}
	for _, suffix := range []string{".nexus-pending", ".nexus-backup"} {
		if _, retained := host.files[path+suffix]; !retained {
			t.Fatalf("recovery copy %s was not retained after an unknown outcome", suffix)
		}
	}
	if host.restarts != 1 {
		t.Fatalf("restart attempts = %d, want exactly 1 (a second restart would race the unconfirmed one)", host.restarts)
	}
}
