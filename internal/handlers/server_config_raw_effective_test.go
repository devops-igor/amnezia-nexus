package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
)

// TestRawConfigSaveTelemtCertifiesTheGeneratedListener proves the save proves
// the listener that will actually serve, not the port the settings text asks for
// and not the port the CLI's status repeats back from the settings reader.
//
// The arms differ only in what the generated engine configuration ends up
// naming: the requested listener (control, including the explicit
// [[server.listeners]] form a WEB frontend produces), or an expert override that
// the renderer applies last. A save that certified the settings port would
// answer 200 and publish the digest in the override arm.
func TestRawConfigSaveTelemtCertifiesTheGeneratedListener(t *testing.T) {
	const previous = "PROXY_PORT='8443'\n"
	cases := []struct {
		name       string
		expertPort int
		explicit   bool
		status     int
		code       string
	}{
		{"requested-listener-is-generated", 0, false, http.StatusOK, ""},
		{"explicit-listeners-block-names-it", 0, true, http.StatusOK, ""},
		{"expert-override-moves-the-listener", 8443, false, http.StatusInternalServerError, "verify_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := mtproxyl.DefaultSettingsPath
			host.files[path] = []byte(previous)
			host.expertPort = tc.expertPort
			host.explicitListeners = tc.explicit
			router, serverID := setupRawConfigSaveTest(t, host, "telemt")

			w := performServerConfigSave(t, router, serverID, "telemt", "PROXY_PORT='9443'\n")
			_, recorded := host.files[path+rawConfigAppliedSuffix]
			t.Logf("status=%d recorded=%t saved=%q reloads=%d engine=%q",
				w.Code, recorded, string(host.files[path]), host.reloads, host.engineConfig)

			assertServerConfigResponse(t, w, tc.status, tc.code)
			if tc.status == http.StatusOK {
				if !recorded || string(host.files[path]) != "PROXY_PORT='9443'\n" {
					t.Fatal("a converged save did not record the applied text")
				}
				if !strings.Contains(host.engineConfig, "9443") {
					t.Fatalf("the control arm did not render the requested listener: %q", host.engineConfig)
				}
				return
			}
			if recorded {
				t.Fatal("a listener the engine will not serve was certified with the applied record")
			}
			if got := string(host.files[path]); got != previous {
				t.Fatalf("previous settings were not restored after the listener refusal: %q", got)
			}
			if strings.Contains(string(host.files[path+rawConfigBackupSuffix]), "9443") {
				t.Fatal("the retained recovery copy was not the previous configuration")
			}
		})
	}
}

// TestRawConfigSaveTelemtRefusesValuesTheReaderRewrites covers the second half
// of the same class: a setting the reader normalises before the engine sees it
// can never be established as requested, so it is refused at validation instead
// of being certified. The control beside it shows the canonical value applies.
func TestRawConfigSaveTelemtRefusesValuesTheReaderRewrites(t *testing.T) {
	const previous = "PROXY_PORT='8443'\nPROXY_PROTOCOL='false'\nMASKING_ENABLED='true'\n"
	cases := []struct {
		name, candidate string
		status          int
		code            string
	}{
		{"canonical-boolean-applies", "PROXY_PORT='8443'\nPROXY_PROTOCOL='true'\nMASKING_ENABLED='true'\n", http.StatusOK, ""},
		{"proxy-protocol-normalized", "PROXY_PORT='8443'\nPROXY_PROTOCOL='yes'\nMASKING_ENABLED='true'\n", http.StatusBadRequest, "validation_failed"},
		{"masking-switch-normalized", "PROXY_PORT='8443'\nPROXY_PROTOCOL='false'\nMASKING_ENABLED='yes'\n", http.StatusBadRequest, "validation_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := mtproxyl.DefaultSettingsPath
			host.files[path] = []byte(previous)
			router, serverID := setupRawConfigSaveTest(t, host, "telemt")

			w := performServerConfigSave(t, router, serverID, "telemt", tc.candidate)
			_, recorded := host.files[path+rawConfigAppliedSuffix]
			t.Logf("status=%d body=%s uploads=%d reloads=%d engine=%q",
				w.Code, w.Body.String(), host.uploads, host.reloads, host.engineConfig)

			assertServerConfigResponse(t, w, tc.status, tc.code)
			if tc.status == http.StatusOK {
				if !recorded || !strings.Contains(host.engineConfig, "proxy_protocol = true") {
					t.Fatal("the canonical boolean was not rendered as requested")
				}
				return
			}
			if recorded || host.uploads != 0 || host.reloads != 0 {
				t.Fatal("a value the reader would rewrite still reached the host")
			}
			if got := string(host.files[path]); got != previous {
				t.Fatalf("refusal changed the settings file: %q", got)
			}
		})
	}
}

// TestRawConfigSaveTelemtRepeatNeedsTheRunningTarget proves the recorded digest
// is not proof on its own: an identical save answers 200 without writing or
// restarting only while the target still serves the recorded listener, and it is
// no longer acknowledged as applied once the target was stopped independently.
func TestRawConfigSaveTelemtRepeatNeedsTheRunningTarget(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const applied = "PROXY_PORT='8443'\n"
	host.files[path] = []byte("PROXY_PORT='443'\n")
	router, serverID := setupRawConfigSaveTest(t, host, "telemt")

	if w := performServerConfigSave(t, router, serverID, "telemt", applied); w.Code != http.StatusOK {
		t.Fatalf("first save = %d, want 200: %s", w.Code, w.Body.String())
	}
	uploads, reloads := host.uploads, host.reloads
	if uploads == 0 || reloads != 1 {
		t.Fatalf("first save did not apply: uploads=%d reloads=%d", uploads, reloads)
	}

	if w := performServerConfigSave(t, router, serverID, "telemt", applied); w.Code != http.StatusOK {
		t.Fatalf("converged repeat = %d, want 200: %s", w.Code, w.Body.String())
	}
	if host.uploads != uploads || host.reloads != reloads {
		t.Fatalf("converged repeat wrote or restarted: uploads=%d reloads=%d", host.uploads, host.reloads)
	}

	host.running = false
	w := performServerConfigSave(t, router, serverID, "telemt", applied)
	t.Logf("repeat after the target stopped: status=%d body=%s", w.Code, w.Body.String())
	if w.Code == http.StatusOK {
		t.Fatal("a repeat acknowledged a target that is no longer running")
	}
	if host.uploads != uploads || host.reloads != reloads {
		t.Fatalf("the repeat after the target stopped wrote or restarted: uploads=%d reloads=%d", host.uploads, host.reloads)
	}
}
