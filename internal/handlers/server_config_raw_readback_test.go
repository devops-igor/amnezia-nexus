package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestRawConfigSaveDNSReadbackBytes(t *testing.T) {
	for _, tc := range []struct {
		name, text string
	}{
		{"final-LF", "server:\n  verbosity: 2\n"},
		{"blank-boundaries", "\nserver:\n  verbosity: 2\n\n"},
		{"no-final-LF", "server:\n  verbosity: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newRawConfigHost()
			path := dnsConfigPath(t)
			old := []byte("server:\n  verbosity: 1\n")
			host.files[path], host.files[rawConfigTestDNSContainerKey] = old, old
			router, id := setupRawConfigSaveTest(t, host, "dns")
			for range 2 {
				assertServerConfigResponse(t, performServerConfigSave(t, router, id, "dns", tc.text), http.StatusOK, "")
				if string(host.files[path]) != tc.text || string(host.files[rawConfigTestDNSContainerKey]) != tc.text {
					t.Fatal("save did not preserve the exact candidate bytes")
				}
			}
			if host.restarts != 1 || host.uploads != 3 {
				t.Fatalf("expected one apply, then no-op: restarts=%d uploads=%d", host.restarts, host.uploads)
			}
		})
	}
}

func TestRawConfigSaveDNSReadbackRejectsDifferentBytes(t *testing.T) {
	host := newRawConfigHost()
	path := dnsConfigPath(t)
	const old = "server:\n  verbosity: 1\n"
	const candidate = "server:\n  verbosity: 2\n"
	host.files[path], host.files[rawConfigTestDNSContainerKey] = []byte(old), []byte(old)
	host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		out, stderr, code, err := host.run(ctx, cmd)
		if strings.HasPrefix(cmd, "docker restart") && host.restarts == 1 {
			host.files[rawConfigTestDNSContainerKey] = []byte(strings.TrimSuffix(candidate, "\n"))
		}
		return out, stderr, code, err
	}
	router, id := setupRawConfigSaveTest(t, host, "dns")
	assertServerConfigResponse(t, performServerConfigSave(t, router, id, "dns", candidate), http.StatusInternalServerError, "verify_failed")
	if string(host.files[path]) != old || string(host.files[rawConfigTestDNSContainerKey]) != old || host.restarts != 2 {
		t.Fatal("byte mismatch was not compensated")
	}
	if _, ok := host.files[path+".nexus-applied"]; ok {
		t.Fatal("byte mismatch was certified")
	}
}

func checkServerConfigRoundTrip(t *testing.T, r http.Handler, sCfgID int64) {
	t.Helper()
	for _, p := range []string{"awg", "telemt", "dns"} {
		router, id := r, sCfgID
		var predecessor string
		if p != "awg" {
			host := newRawConfigHost()
			path, _ := models.ConfigPathForProtocol(p)
			predecessor = "PROXY_PORT='8443'\n"
			if p == "dns" {
				predecessor = "server:\n  verbosity: 1\n"
				host.files[rawConfigTestDNSContainerKey] = []byte(predecessor)
			}
			host.files[path] = []byte(predecessor)
			router, id = setupRawConfigSaveTest(t, host, p)
		}
		bodyGet, _ := json.Marshal(models.ProtocolRequest{Protocol: p})
		reqGet := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config", id), bytes.NewReader(bodyGet))
		wGet := httptest.NewRecorder()
		router.ServeHTTP(wGet, reqGet)
		if wGet.Code != http.StatusOK {
			t.Fatalf("expected 200 get config %s, got %d", p, wGet.Code)
		}
		if predecessor != "" {
			var response struct{ Config string }
			if err := json.Unmarshal(wGet.Body.Bytes(), &response); err != nil || response.Config != predecessor {
				t.Fatalf("get config %s did not return the exact predecessor bytes", p)
			}
		}

		bodySave, _ := json.Marshal(models.ServerConfigSaveRequest{Protocol: p, Config: saveTestConfig(t, p)})
		reqSave := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config/save", id), bytes.NewReader(bodySave))
		wSave := httptest.NewRecorder()
		router.ServeHTTP(wSave, reqSave)
		if wSave.Code != http.StatusOK {
			t.Fatalf("expected 200 save config %s, got %d: %s", p, wSave.Code, wSave.Body.String())
		}
	}
}
