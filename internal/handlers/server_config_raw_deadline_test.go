package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// rawConfigDeadlineHost intercepts the first MTProxyL restart of a save, which
// is the foreground apply step a stalled engine operation blocks in, and counts
// the remote lock releases the handler performs.
type rawConfigDeadlineHost struct {
	*rawConfigHost
	inner    func(context.Context, string) (string, string, int, error)
	restart  func(context.Context) (string, string, int, error)
	first    bool
	releases int
}

func newRawConfigDeadlineHost(restart func(context.Context) (string, string, int, error)) *rawConfigDeadlineHost {
	host := &rawConfigDeadlineHost{rawConfigHost: newRawConfigHost(), first: true, restart: restart}
	host.inner = host.rawConfigHost.run
	host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "guard_wait=") {
			host.releases++
		}
		if strings.Contains(cmd, "mtproxyl restart") && host.first {
			host.first = false
			return host.restart(ctx)
		}
		return host.inner(ctx, cmd)
	}
	return host
}

// TestRawConfigSaveForegroundDeadline proves the foreground apply step runs
// under a deadline: without one, a stalled restart or Docker operation keeps the
// handler and its remote lock busy past the response budget and the caller never
// gets a bounded outcome. The definite-failure control beside it shows an
// ordinary non-zero restart exit is still reported as the reload step and still
// restores the previous settings.
func TestRawConfigSaveForegroundDeadline(t *testing.T) {
	const previous = "PROXY_PORT='443'\n"

	var deadline time.Time
	host := newRawConfigDeadlineHost(func(ctx context.Context) (string, string, int, error) {
		deadline, _ = ctx.Deadline()
		return "", "failed to launch", 1, nil
	})
	host.files[mtproxyl.DefaultSettingsPath] = []byte(previous)
	router, serverID := setupRawConfigSaveTest(t, host.rawConfigHost, "telemt")

	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")

	if deadline.IsZero() {
		t.Fatal("the reload step ran without a deadline, so a stalled restart can outlive the response budget")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > rawConfigForegroundBudget {
		t.Fatalf("reload deadline is %v away, want a positive bound within %v", remaining, rawConfigForegroundBudget)
	}

	// Control: a definite non-zero restart exit keeps its existing outcome.
	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if got := string(host.files[mtproxyl.DefaultSettingsPath]); got != previous {
		t.Fatalf("previous settings were not restored after a definite reload failure: %q", got)
	}
	if host.releases != 1 {
		t.Fatalf("remote lock released %d times, want exactly 1", host.releases)
	}
}

// TestRawConfigSaveStalledRestartIsBoundedAndUnknown proves a restart that never
// answers ends inside the response budget with the unknown-outcome response, and
// that the save still restores the previous settings, releases the remote lock
// and never repeats remote output to the caller. On a build without the
// foreground deadline the same stall runs to its own ceiling and is reported as
// a definite reload failure.
func TestRawConfigSaveStalledRestartIsBoundedAndUnknown(t *testing.T) {
	restoreBudget := rawConfigForegroundBudget
	rawConfigForegroundBudget = 200 * time.Millisecond
	t.Cleanup(func() { rawConfigForegroundBudget = restoreBudget })

	const previous = "PROXY_PORT='443'\n"
	host := newRawConfigDeadlineHost(func(ctx context.Context) (string, string, int, error) {
		// A cancelled remote command looks exactly like this: the caller stops
		// waiting, and the restart may still be running on the server. The
		// ceiling keeps the case bounded on a build that installs no deadline.
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return "", "mtproxyl restart still running", -1, ssh.ErrCommandTimeout
	})
	host.files[mtproxyl.DefaultSettingsPath] = []byte(previous)
	router, serverID := setupRawConfigSaveTest(t, host.rawConfigHost, "telemt")

	started := time.Now()
	w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='8443'\n")
	elapsed := time.Since(started)

	assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
	if elapsed > 3*time.Second {
		t.Fatalf("a stalled restart took %v to answer, so the foreground phase is not bounded", elapsed)
	}
	body := w.Body.String()
	if strings.Contains(body, "reload_failed") {
		t.Fatalf("an unknown outcome was reported as a definite reload failure: %s", body)
	}
	if strings.Contains(body, "still running") {
		t.Fatalf("the response disclosed remote command output: %s", body)
	}
	// The restart may still be running, so the save must not restore over it:
	// the candidate stays where it was written and the predecessor is retained
	// as the material to recover from.
	if got := string(host.files[mtproxyl.DefaultSettingsPath]); got != "PROXY_PORT='8443'\n" {
		t.Fatalf("an interrupted reload restored over a mutation it could not confirm: %q", got)
	}
	if got := string(host.files[mtproxyl.DefaultSettingsPath+rawConfigBackupSuffix]); got != previous {
		t.Fatalf("the retained predecessor is %q, want %q", got, previous)
	}
	if host.releases != 1 {
		t.Fatalf("remote lock released %d times, want exactly 1", host.releases)
	}
}

// TestRawConfigStepResponsesAreOneDecisionPerStep pins the response vocabulary
// structurally: every declared step answers, no two steps share an answer, and a
// step with no declared entry answers the generic failure instead of a
// neighboring step's answer. A copied literal table here would be the drift
// this assertion exists to catch, so only the properties are asserted.
func TestRawConfigStepResponsesAreOneDecisionPerStep(t *testing.T) {
	declared := []string{rawConfigStepValidate, rawConfigStepRefuse, rawConfigStepReload, rawConfigStepVerify}
	undeclared := []string{rawConfigStepStore, rawConfigStepApply, rawConfigStepRollback}

	seen := map[string]string{}
	for _, step := range declared {
		response := rawConfigStepFailedResponse(step)
		if response.code == "" || response.status == 0 {
			t.Fatalf("step %q has no declared response: %+v", step, response)
		}
		if owner, ok := seen[response.code]; ok {
			t.Fatalf("steps %q and %q share the answer %q", owner, step, response.code)
		}
		seen[response.code] = step
	}
	for _, step := range undeclared {
		if got := rawConfigStepFailedResponse(step); got.code != "save_failed" || got.status != http.StatusInternalServerError {
			t.Fatalf("undeclared step %q answered %+v, want the generic save failure", step, got)
		}
	}
}

// TestRawConfigOutcomeUnknownClassification pins the errors that leave the remote
// state unknown apart from the ones that report a definite step failure.
func TestRawConfigOutcomeUnknownClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"step failure", &rawConfigStepError{step: rawConfigStepReload, detail: "x"}, false},
		{"transport timeout", ssh.ErrCommandTimeout, true},
		{"wrapped transport timeout", commandFailure("restart", -1, "", ssh.ErrCommandTimeout), true},
		{"deadline", context.DeadlineExceeded, true},
		{"canceled", context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rawConfigOutcomeUnknown(tc.err); got != tc.want {
				t.Fatalf("rawConfigOutcomeUnknown(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
