package main

// The deployment configuration has to agree with the panel's shutdown budget.
// The application settles for at most four bounded steps and then deliberately
// abandons its dependencies; a container stop grace shorter than that path makes
// Docker SIGKILL the panel in the middle of it, losing the settlement, the
// abandonment line and the durable result of an in-flight install.
//
// This check reads the shipped launch configuration and compares its stop grace
// with the budget constants in this package, so the two cannot drift apart
// silently when either number changes.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// minStopGraceHeadroom is how much longer than the pure settlement budget the
// container grace has to be, so ordinary scheduling delays do not turn a settled
// shutdown into a SIGKILL.
const minStopGraceHeadroom = 30 * time.Second

// composeDuration matches the duration forms the Compose file may use. Anything
// else is rejected explicitly rather than guessed at.
var composeDuration = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h)$`)

// shutdownBudget is the complete bounded path: stop admission, settle the admitted
// requests, stop the supervised workers, join them.
func shutdownBudget() time.Duration {
	return httpDrainAllowance +
		handlerSettlementAllowance +
		supervisorStopAllowance +
		supervisorJoinAllowance
}

// repoRoot resolves the checked-out repository from this test file.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate this test file, so the shipped configuration cannot be read")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// launchConfigPath is the shipped launch configuration. PANEL_LAUNCH_CONFIG lets a
// caller point the same check at a variant of the file (the evidence run uses it to
// prove the check fails on a lowered grace); production and CI use the shipped file.
func launchConfigPath(t *testing.T) string {
	t.Helper()
	if override := os.Getenv("PANEL_LAUNCH_CONFIG"); override != "" {
		return override
	}
	return filepath.Join(repoRoot(t), "README.md")
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	return string(data)
}

// readPanelStopGrace extracts the stop grace configured for the amnezia-panel
// service.
//
// It understands exactly the shape the README example ships: a ```yaml block with
// the service at two-space indentation and one `key: value` per line. Every way it
// can fail to understand the file — no yaml block, no amnezia-panel service, no
// stop_grace_period, a duplicate key, a duration it cannot parse — fails the test
// with the reason instead of being skipped.
func readPanelStopGrace(t *testing.T, doc string) time.Duration {
	t.Helper()

	inYAMLBlock := false
	inPanelService := false
	var grace time.Duration
	found := false

	for _, raw := range strings.Split(doc, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "```") {
			switch {
			case !inYAMLBlock && strings.HasPrefix(strings.TrimPrefix(trimmed, "```"), "yaml"):
				inYAMLBlock, inPanelService = true, false
			case inYAMLBlock:
				inYAMLBlock, inPanelService = false, false
			}
			continue
		}
		if !inYAMLBlock {
			continue
		}

		switch {
		case line == "  amnezia-panel:":
			inPanelService = true
		case inPanelService && strings.HasPrefix(line, "    stop_grace_period:"):
			value := strings.TrimSpace(strings.TrimPrefix(line, "    stop_grace_period:"))
			if !composeDuration.MatchString(value) {
				t.Fatalf("stop_grace_period %q is not a duration this check can read", value)
			}
			parsed, err := time.ParseDuration(value)
			if err != nil {
				t.Fatalf("stop_grace_period %q cannot be parsed: %v", value, err)
			}
			if found {
				t.Fatalf("stop_grace_period is set more than once for amnezia-panel; cannot tell which value the container uses")
			}
			grace, found = parsed, true
		case inPanelService && trimmed != "" && !strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "  #"):
			// The next sibling service or top-level key ended the panel block.
			inPanelService = false
		}
	}

	if !found {
		t.Fatalf("the launch configuration does not set stop_grace_period for amnezia-panel; Docker's 10s default would SIGKILL the panel before its %s shutdown budget can finish", shutdownBudget())
	}
	return grace
}

// TestShippedStopGraceCoversShutdownBudget ties the container's stop grace to the
// panel's own budget constants.
func TestShippedStopGraceCoversShutdownBudget(t *testing.T) {
	path := launchConfigPath(t)
	doc := readText(t, path)
	grace := readPanelStopGrace(t, doc)
	budget := shutdownBudget()

	if grace <= budget {
		t.Fatalf("stop_grace_period %s in %s does not exceed the panel's %s shutdown budget (HTTP drain %s + settlement %s + supervisor stop %s + join %s); Docker would SIGKILL the panel mid-settlement",
			grace, path, budget,
			httpDrainAllowance, handlerSettlementAllowance, supervisorStopAllowance, supervisorJoinAllowance)
	}
	if grace < budget+minStopGraceHeadroom {
		t.Fatalf("stop_grace_period %s in %s leaves only %s of headroom over the %s budget; want at least %s",
			grace, path, grace-budget, budget, minStopGraceHeadroom)
	}

	// The documentation has to state the same number the configuration ships, and
	// name the budgets it covers. The expected sentence is derived from the parsed
	// value, so changing the configuration without updating the documentation fails
	// here.
	documented := fmt.Sprintf("stop grace is %d seconds", int(grace.Seconds()))
	if !strings.Contains(doc, documented) {
		t.Fatalf("%s does not document the shipped grace (expected %q)", path, documented)
	}
	for _, budgetName := range []string{"HTTP drain", "admitted-request settlement", "supervisor stop", "supervisor join"} {
		if !strings.Contains(doc, budgetName) {
			t.Fatalf("%s documents the stop grace without naming the %q budget it must cover", path, budgetName)
		}
	}
}

// TestDockerfileDeliversSIGTERMToThePanel checks the signal path the grace depends
// on. The panel only runs its bounded shutdown when SIGTERM reaches it directly,
// which requires an exec-form entrypoint naming the binary: a shell-form entrypoint
// would make the shell PID 1, swallow the signal, and turn every stop into SIGKILL
// at the end of the grace no matter how large it is.
func TestDockerfileDeliversSIGTERMToThePanel(t *testing.T) {
	path := filepath.Join(repoRoot(t), "Dockerfile")
	dockerfile := readText(t, path)

	if !strings.Contains(dockerfile, `ENTRYPOINT ["/app/panel"]`) {
		t.Fatalf("%s does not use an exec-form entrypoint naming the panel binary; a wrapper would swallow SIGTERM and the stop grace could only ever end in SIGKILL", path)
	}
	if m := regexp.MustCompile(`(?m)^STOPSIGNAL\s+(\S+)`).FindStringSubmatch(dockerfile); m != nil && !strings.EqualFold(m[1], "SIGTERM") {
		t.Fatalf("%s sets STOPSIGNAL %s; the panel's bounded shutdown starts on SIGTERM or SIGINT only", path, m[1])
	}
}
