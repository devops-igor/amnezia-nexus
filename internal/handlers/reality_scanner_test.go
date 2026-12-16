package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

func realityScanRequest(t *testing.T, h *Handlers, id string, body string, chunked bool) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/servers/"+id+"/reality/scan-sni", strings.NewReader(body))
	if chunked {
		r.ContentLength = -1
		r.TransferEncoding = []string{"chunked"}
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", id)
	w := httptest.NewRecorder()
	h.ScanRealitySNIHandler(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx)))
	return w
}

func TestScanRealitySNIHandler_Unit(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "authorized.example.test"
	var connections atomic.Int32
	// Real loopback TCP peer with no SSH service: acquisition fails without a
	// candidate lookup or any panel-side TLS probe.
	peer := httptest.NewUnstartedServer(http.NotFoundHandler())
	peer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	peer.Config.ReadHeaderTimeout = time.Second
	peer.Start()
	t.Cleanup(peer.Close)
	endpoint := netip.MustParseAddrPort(peer.Listener.Addr().String())
	serverID, err := db.CreateServer(t.Context(), &models.Server{
		Name: "scan-fixture", Host: endpoint.Addr().String(), SSHPort: int(endpoint.Port()), SSHUser: "root", SSHPass: "fixture-credential",
	})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(serverID)

	for _, tc := range []struct {
		name, id, body, marker string
		status                 int
	}{
		{"invalid server id", "abc", "", "invalid_parameter", http.StatusBadRequest},
		{"missing server", "9999", "", "not_found", http.StatusNotFound},
		{"explicit empty list", id, `{"domains":[]}`, "no_authorized_targets", http.StatusOK},
		{"malformed JSON", id, `{"domains":`, "invalid_scan_request", http.StatusBadRequest},
		{"trailing JSON", id, `{} {}`, "invalid_scan_request", http.StatusBadRequest},
		{"null root", id, `null`, "invalid_scan_request", http.StatusBadRequest},
		{"null domains", id, `{"domains":null}`, "invalid_scan_request", http.StatusBadRequest},
		{"unsupported port field", id, `{"port":443}`, "invalid_scan_request", http.StatusBadRequest},
		{"host and port", id, `{"domains":["authorized.example.test:443"]}`, "invalid_scan_inventory", http.StatusBadRequest},
		{"unauthorized target", id, `{"domains":["other.example.test"]}`, "unauthorized_scan_target", http.StatusForbidden},
		{"too many targets", id, `{"domains":[` + strings.Repeat(`"authorized.example.test",`, scanner.MaxCandidates) + `"authorized.example.test"]}`, "invalid_scan_inventory", http.StatusBadRequest},
		{"concurrency limit", id, `{"concurrency":21}`, "invalid_scan_request", http.StatusBadRequest},
		{"deadline limit", id, `{"timeout_sec":31}`, "invalid_scan_request", http.StatusBadRequest},
		{"body limit", id, `{} ` + strings.Repeat(" ", maxScanBody), "scan_body_too_large", http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := realityScanRequest(t, h, tc.id, tc.body, true)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.marker) {
				t.Fatalf("HTTP %d %s; want %d with %q", w.Code, w.Body, tc.status, tc.marker)
			}
			if n := connections.Load(); n != 0 {
				t.Fatalf("refused request opened %d SSH connections", n)
			}
		})
	}

	t.Run("SSH unavailable", func(t *testing.T) {
		w := realityScanRequest(t, h, id, `{"domains":["Authorized.Example.Test."]}`, false)
		assertUnavailableReport(t, w, "ssh_unavailable")
		if n := connections.Load(); n != 1 {
			t.Fatalf("authorized request opened %d SSH connections, want one", n)
		}
	})

	t.Run("global scan limit", func(t *testing.T) {
		for range cap(scanSlots) {
			scanSlots <- struct{}{}
			defer func() { <-scanSlots }()
		}
		w := realityScanRequest(t, h, id, `{}`, false)
		assertUnavailableReport(t, w, "scan_busy")
		if n := connections.Load(); n != 1 {
			t.Fatalf("busy request opened another SSH connection: %d", n)
		}
	})

	t.Run("provider absent", func(t *testing.T) {
		if err := db.SetServerProviderAbsence(t.Context(), serverID, time.Now(), "scan_fixture_account"); err != nil {
			t.Fatal(err)
		}
		w := realityScanRequest(t, h, id, `{}`, false)
		assertUnavailableReport(t, w, `"provider_absent":true`)
		if body := w.Body.String(); !strings.Contains(body, `"not_measured":true`) || !strings.Contains(body, `"status":"provider_absent"`) {
			t.Fatalf("provider absence contract changed: %s", body)
		}
		if n := connections.Load(); n != 1 {
			t.Fatalf("absent server was contacted: %d connections", n)
		}
	})
}

func assertUnavailableReport(t *testing.T, w *httptest.ResponseRecorder, marker string) {
	t.Helper()
	var report scanner.ScanReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || report.Outcome != scanner.OutcomeUnavailable || report.Scope != "" || report.ServerIP != "" ||
		len(report.Results) != 0 || report.Results == nil || !report.ScannedAt.IsZero() || !strings.Contains(w.Body.String(), marker) {
		t.Fatalf("wanted unavailable without measurement evidence (%s): HTTP %d %s", marker, w.Code, w.Body)
	}
}
