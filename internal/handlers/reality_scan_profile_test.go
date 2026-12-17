package handlers

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestScanEngineProfileRefusesUnsupportedConfiguredProfile(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocols map[string]any
		want      string
		wantOK    bool
	}{
		{name: "unconfigured uses the default", protocols: nil, want: "legacy", wantOK: true},
		{name: "legacy resolves", protocols: map[string]any{models.ProtocolVLESS: map[string]any{"engine_profile": "legacy"}}, want: "legacy", wantOK: true},
		{name: "modern alias resolves", protocols: map[string]any{models.ProtocolVLESS: map[string]any{"engine_profile": "26.10.29"}}, want: "modern_pq", wantOK: true},
		{name: "unsupported configured profile is refused with its name", protocols: map[string]any{models.ProtocolVLESS: map[string]any{"engine_profile": "mystery_profile"}}, want: "mystery_profile", wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := scanEngineProfile(&models.Server{Protocols: tc.protocols})
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("scanEngineProfile = (%q, %t), want (%q, %t)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestScanRealitySNIHandlerRefusesUnsupportedEngineProfile(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "authorized.example.test"
	var connections atomic.Int32
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	peer.Start()
	t.Cleanup(peer.Close)
	endpoint := netip.MustParseAddrPort(peer.Listener.Addr().String())
	serverID, err := db.CreateServer(t.Context(), &models.Server{
		Name: "unsupported-profile", Host: endpoint.Addr().String(), SSHPort: int(endpoint.Port()),
		SSHUser: "root", SSHPass: "fixture-credential",
		Protocols: map[string]any{models.ProtocolVLESS: map[string]any{"installed": true, "engine_profile": "mystery_profile"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := realityScanRequest(t, h, fmt.Sprint(serverID), `{}`, false)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HTTP %d %s, want 422 for an unsupported configured engine profile", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, marker := range []string{"unsupported_engine_profile", "mystery_profile", "legacy", "modern_pq"} {
		if !strings.Contains(body, marker) {
			t.Fatalf("response = %s, want %q named", body, marker)
		}
	}
	if strings.Contains(body, `"results"`) || strings.Contains(body, `"outcome"`) {
		t.Fatalf("response carried a scan report instead of an explicit refusal: %s", body)
	}
	if n := connections.Load(); n != 0 {
		t.Fatalf("unsupported profile opened %d SSH connections, want none", n)
	}
}
