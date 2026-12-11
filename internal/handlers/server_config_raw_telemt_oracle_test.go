package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
)

func TestRawConfigSaveTelemtReaderOracle(t *testing.T) {
	const old = "PROXY_PORT='443'\n"
	for _, tc := range []struct {
		name, text, code string
		status           int
	}{
		{"LF", "PROXY_PORT='8443'\n", "", http.StatusOK},
		{"unterminated", "PROXY_PORT='8443'", "validation_failed", http.StatusBadRequest},
		{"CRLF", "PROXY_PORT='8443'\r\n", "validation_failed", http.StatusBadRequest},
		{"normalizes-port", "PROXY_PORT='65536'\n", "validation_failed", http.StatusBadRequest},
		{"external-candidate", "PROXY_PORT='8443'\nMTPROXYL_MODE='reanimator'\n", "apply_refused", http.StatusConflict},
		{"manual-candidate", "PROXY_PORT='8443'\nSUPEREXPERT_ENABLED='true'\n", "apply_refused", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := mtproxyl.DefaultSettingsPath
			host.files[path] = []byte(old)
			host.runtimePort = 443
			router, id := setupRawConfigSaveTest(t, host, "telemt")
			for range 2 {
				assertServerConfigResponse(t, performServerConfigSave(t, router, id, "telemt", tc.text), tc.status, tc.code)
			}
			_, recorded := host.files[path+".nexus-applied"]
			if tc.status == http.StatusOK {
				if !recorded || host.runtimePort != 8443 || host.reloads != 1 || string(host.files[path]) != tc.text {
					t.Fatal("valid candidate did not converge to its exact bytes and effective port")
				}
			} else if recorded || host.runtimePort != 443 || host.reloads != 0 || host.uploads != 0 || string(host.files[path]) != old {
				t.Fatal("refusal or repeated refusal wrote, restarted or certified the candidate")
			}
		})
	}
}

func TestRawConfigSaveTelemtRejectsUnverifiedTarget(t *testing.T) {
	for _, tc := range []struct{ name, response string }{
		{"wrong-port", `{"status":"running","mode":"manager","port":443}`},
		{"wrong-mode", `{"status":"running","mode":"reanimator","port":8443}`},
		{"missing-observation", `{"status":"running"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := mtproxyl.DefaultSettingsPath
			const old = "PROXY_PORT='443'\n"
			host.files[path] = []byte(old)
			host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				if strings.HasSuffix(cmd, "mtproxyl status --json") && host.reloads == 1 {
					return tc.response, "", 0, nil
				}
				return host.run(ctx, cmd)
			}
			router, id := setupRawConfigSaveTest(t, host, "telemt")
			assertServerConfigResponse(t, performServerConfigSave(t, router, id, "telemt", "PROXY_PORT='8443'\n"), http.StatusInternalServerError, "verify_failed")
			if _, ok := host.files[path+".nexus-applied"]; ok || string(host.files[path]) != old || host.runtimePort != 443 || host.reloads != 2 {
				t.Fatal("unverified target was certified or not restored")
			}
		})
	}
}

func TestRawConfigSaveTelemtOldDigestIsNotProof(t *testing.T) {
	host := newRawConfigHost()
	path := mtproxyl.DefaultSettingsPath
	const ignored = "PROXY_PORT='8443'"
	host.files[path] = []byte(ignored)
	recordRawConfigApplied(host, path, ignored)
	router, id := setupRawConfigSaveTest(t, host, "telemt")
	assertServerConfigResponse(t, performServerConfigSave(t, router, id, "telemt", ignored), http.StatusBadRequest, "validation_failed")
	if host.reloads != 0 || host.uploads != 0 {
		t.Fatal("refusal changed the host")
	}
}
