package handlers

// Owner boundary coverage for #1141: explicit operator permission attestation
// and grants bound to the observed managed host identity.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestSNIWorkflowAuthorizationRequiresPermissionAttestation(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	server := createSNIWorkflowServer(t, db, "attestation", "10.0.0.10")
	capture := captureAudit(t)

	for _, body := range []string{`{"domain":"mail.ru"}`, `{"domain":"mail.ru","permission_confirmed":false}`} {
		w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), body, server.ID, models.RoleAdmin)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"error":"permission_attestation_required"`) {
			t.Fatalf("unattested authorize body %s = %d %s, want 400 permission_attestation_required", body, w.Code, w.Body.String())
		}
	}
	if records, err := db.ListSNIServerAuthorizations(t.Context(), server.ID); err != nil || len(records) != 0 {
		t.Fatalf("unattested requests persisted rows: %+v err=%v", records, err)
	}
	if events := capture.all(); len(events) != 0 {
		t.Fatalf("unattested requests emitted audit events: %+v", events)
	}

	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), `{"domain":"mail.ru","permission_confirmed":true}`, server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("attested authorize = %d %s", w.Code, w.Body.String())
	}
	state := decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 1 || !state.Authorized[0].PermissionConfirmed ||
		state.Authorized[0].ServerHost != "10.0.0.10" || state.Authorized[0].HostFingerprint != "" {
		t.Fatalf("attested record = %+v", state.Authorized)
	}
	var authorizeEvents []map[string]any
	for _, rec := range capture.all() {
		if rec["event"] == "server.reality_sni_authorize" {
			authorizeEvents = append(authorizeEvents, rec)
		}
	}
	if len(authorizeEvents) != 1 {
		t.Fatalf("attested authorize audit events = %d, want 1", len(authorizeEvents))
	}
	event := authorizeEvents[0]
	if event["permission_confirmed"] != true || event["actor"] != "admin-user" ||
		event["server_host"] != "10.0.0.10" ||
		event["authorized_at"] != sniCatalogHandlerNow.UTC().Format(time.RFC3339) {
		t.Fatalf("attestation audit record = %+v", event)
	}

	// A workflow read neither authorizes nor emits another audit event.
	if w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("workflow read after attestation = %d %s", w.Code, w.Body.String())
	}
	if records, err := db.ListSNIServerAuthorizations(t.Context(), server.ID); err != nil || len(records) != 1 {
		t.Fatalf("workflow read changed authorizations: %+v err=%v", records, err)
	}
	auditCount := 0
	for _, rec := range capture.all() {
		if rec["event"] == "server.reality_sni_authorize" {
			auditCount++
		}
	}
	if auditCount != 1 {
		t.Fatalf("workflow read emitted authorize audit events: count %d", auditCount)
	}
}

func TestSNIWorkflowAuthorizationBoundToHostAndFingerprint(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	h.cfg.RealityScanDomains = ""
	serverA := createSNIWorkflowServer(t, db, "bound-a", "10.0.0.10")
	serverB := createSNIWorkflowServer(t, db, "bound-b", "10.0.0.20")
	serverC := createSNIWorkflowServer(t, db, "bound-c", "10.0.0.30")
	if err := db.SaveKnownHostFingerprint(t.Context(), serverA.ID, "SHA256:aaa"); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(t.Context(), serverB.ID, "SHA256:bbb"); err != nil {
		t.Fatal(err)
	}
	authorize := func(serverID int64) *httptest.ResponseRecorder {
		return callSNIWorkflow(t, h, http.MethodPost, authorizePath(serverID),
			`{"domain":"mail.ru","permission_confirmed":true}`, serverID, models.RoleAdmin)
	}
	readState := func(serverID int64) sniWorkflowState {
		t.Helper()
		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(serverID), "", serverID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow read %d = %d %s", serverID, w.Code, w.Body.String())
		}
		return decodeSNIWorkflowState(t, w)
	}
	admit := func(serverID int64, domain string) (bool, int) {
		t.Helper()
		rec := httptest.NewRecorder()
		_, _, ok := h.admitScanOptions(rec, httptest.NewRequest(http.MethodPost, "/", nil),
			serverID, ScanRealitySNIRequest{}, []string{domain})
		return ok, rec.Code
	}

	if w := authorize(serverA.ID); w.Code != http.StatusOK {
		t.Fatalf("authorize server-a = %d %s", w.Code, w.Body.String())
	}
	if w := authorize(serverB.ID); w.Code != http.StatusOK {
		t.Fatalf("authorize server-b = %d %s", w.Code, w.Body.String())
	}
	stateA, stateB := readState(serverA.ID), readState(serverB.ID)
	if len(stateA.Authorized) != 1 || stateA.Authorized[0].HostFingerprint != "SHA256:aaa" ||
		len(stateB.Authorized) != 1 || stateB.Authorized[0].HostFingerprint != "SHA256:bbb" {
		t.Fatalf("initial grants = A %+v B %+v", stateA.Authorized, stateB.Authorized)
	}
	if ok, code := admit(serverA.ID, "mail.ru"); !ok {
		t.Fatalf("server-a initial admission refused: %d", code)
	}
	if ok, code := admit(serverB.ID, "mail.ru"); !ok {
		t.Fatalf("server-b initial admission refused: %d", code)
	}

	// Host replacement on server-a deactivates its grant; server-b is unaffected.
	if err := db.UpdateServer(t.Context(), serverA.ID, map[string]any{"host": "10.0.0.11"}); err != nil {
		t.Fatal(err)
	}
	stateA = readState(serverA.ID)
	if len(stateA.Authorized) != 0 || stateA.ScanEligible || stateA.Candidates[0].Authorized {
		t.Fatalf("server-a state after host change = %+v", stateA)
	}
	if ok, code := admit(serverA.ID, "mail.ru"); ok || code != http.StatusForbidden {
		t.Fatalf("server-a admission after host change = ok %v code %d, want refused 403", ok, code)
	}
	stateB = readState(serverB.ID)
	if len(stateB.Authorized) != 1 {
		t.Fatalf("server-b lost grant after server-a host change: %+v", stateB.Authorized)
	}
	if ok, code := admit(serverB.ID, "mail.ru"); !ok {
		t.Fatalf("server-b admission affected by server-a host change: %d", code)
	}

	if w := authorize(serverA.ID); w.Code != http.StatusOK {
		t.Fatalf("re-authorize server-a after host change = %d %s", w.Code, w.Body.String())
	}
	stateA = readState(serverA.ID)
	if len(stateA.Authorized) != 1 || stateA.Authorized[0].ServerHost != "10.0.0.11" ||
		stateA.Authorized[0].HostFingerprint != "SHA256:aaa" {
		t.Fatalf("server-a after host re-auth = %+v", stateA.Authorized)
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), serverA.ID); err != nil ||
		len(grants) != 1 || generation != 2 {
		t.Fatalf("server-a grants after host re-auth = %+v generation %d err %v", grants, generation, err)
	}

	// Fingerprint change on server-a also deactivates the grant until re-auth.
	if err := db.SaveKnownHostFingerprint(t.Context(), serverA.ID, "SHA256:ccc"); err != nil {
		t.Fatal(err)
	}
	stateA = readState(serverA.ID)
	if len(stateA.Authorized) != 0 || stateA.Candidates[0].Authorized {
		t.Fatalf("server-a state after fingerprint change = %+v", stateA)
	}
	if ok, code := admit(serverA.ID, "mail.ru"); ok || code != http.StatusForbidden {
		t.Fatalf("server-a admission after fingerprint change = ok %v code %d, want refused 403", ok, code)
	}
	if w := authorize(serverA.ID); w.Code != http.StatusOK {
		t.Fatalf("re-authorize server-a after fingerprint change = %d %s", w.Code, w.Body.String())
	}
	stateA = readState(serverA.ID)
	if len(stateA.Authorized) != 1 || stateA.Authorized[0].HostFingerprint != "SHA256:ccc" {
		t.Fatalf("server-a after fingerprint re-auth = %+v", stateA.Authorized)
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), serverA.ID); err != nil ||
		len(grants) != 1 || grants[0].HostFingerprint != "SHA256:ccc" || generation != 3 {
		t.Fatalf("server-a grants after fingerprint re-auth = %+v generation %d err %v", grants, generation, err)
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), serverB.ID); err != nil ||
		len(grants) != 1 || generation != 1 {
		t.Fatalf("server-b grants changed by server-a fingerprint change = %+v generation %d err %v", grants, generation, err)
	}

	// A server with no known fingerprint binds the host with an empty
	// fingerprint; a later verified fingerprint requires re-authorization.
	if w := authorize(serverC.ID); w.Code != http.StatusOK {
		t.Fatalf("authorize server-c without fingerprint = %d %s", w.Code, w.Body.String())
	}
	stateC := readState(serverC.ID)
	if len(stateC.Authorized) != 1 || stateC.Authorized[0].HostFingerprint != "" {
		t.Fatalf("server-c grant without fingerprint = %+v", stateC.Authorized)
	}
	if ok, code := admit(serverC.ID, "mail.ru"); !ok {
		t.Fatalf("server-c admission without fingerprint refused: %d", code)
	}
	if err := db.SaveKnownHostFingerprint(t.Context(), serverC.ID, "SHA256:ddd"); err != nil {
		t.Fatal(err)
	}
	stateC = readState(serverC.ID)
	if len(stateC.Authorized) != 0 {
		t.Fatalf("server-c grant active after later fingerprint: %+v", stateC.Authorized)
	}
	if ok, code := admit(serverC.ID, "mail.ru"); ok || code != http.StatusForbidden {
		t.Fatalf("server-c admission after later fingerprint = ok %v code %d, want refused 403", ok, code)
	}
	if w := authorize(serverC.ID); w.Code != http.StatusOK {
		t.Fatalf("re-authorize server-c with fingerprint = %d %s", w.Code, w.Body.String())
	}
	stateC = readState(serverC.ID)
	if len(stateC.Authorized) != 1 || stateC.Authorized[0].HostFingerprint != "SHA256:ddd" {
		t.Fatalf("server-c after fingerprint re-auth = %+v", stateC.Authorized)
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), serverC.ID); err != nil ||
		len(grants) != 1 || generation != 2 {
		t.Fatalf("server-c grants after fingerprint re-auth = %+v generation %d err %v", grants, generation, err)
	}
}
