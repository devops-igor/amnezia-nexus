package handlers

// Host-binding regressions for the authorization POST: an operator's
// confirmation is bound to the host identity the panel presented, so a
// confirmation from an old view cannot attest a replacement host.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func authorizeBodyFromState(t *testing.T, state sniWorkflowState, domain string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"domain": domain, "permission_confirmed": true,
		"server_host": state.ServerHost, "host_fingerprint": state.HostFingerprint,
	})
	if err != nil {
		t.Fatalf("marshal authorize body from presented view: %v", err)
	}
	return string(body)
}

func TestSNIWorkflowStaleHostConfirmationIsRefusedAndRequiresFreshConfirmation(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	server := createSNIWorkflowServer(t, db, "edge-moving", "10.0.0.10")
	if err := db.SaveKnownHostFingerprint(t.Context(), server.ID, "SHA256:aaa"); err != nil {
		t.Fatal(err)
	}
	capture := captureAudit(t)
	readState := func() sniWorkflowState {
		t.Helper()
		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow read status = %d body = %s", w.Code, w.Body.String())
		}
		return decodeSNIWorkflowState(t, w)
	}
	authorizeEvents := func() []map[string]any {
		var events []map[string]any
		for _, record := range capture.all() {
			if record["event"] == "server.reality_sni_authorize" {
				events = append(events, record)
			}
		}
		return events
	}
	active := func() ([]models.SNIServerAuthorization, int64) {
		t.Helper()
		grants, generation, err := db.SNIServerAuthorizations(t.Context(), server.ID)
		if err != nil {
			t.Fatalf("read active grants: %v", err)
		}
		return grants, generation
	}

	// An attestation without the presented host identity is refused before any
	// store write or audit event.
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID),
		`{"domain":"mail.ru","permission_confirmed":true}`, server.ID, models.RoleAdmin); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), `"error":"invalid_parameter"`) {
		t.Fatalf("unbound authorize status = %d body = %s, want 400 invalid_parameter", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 0 || generation != 0 {
		t.Fatalf("unbound authorize persisted state: %+v generation %d", grants, generation)
	}
	if events := authorizeEvents(); len(events) != 0 {
		t.Fatalf("unbound authorize emitted audit events: %+v", events)
	}

	// Same-identity control: the view the operator saw authorizes that host.
	stateA := readState()
	if stateA.ServerHost != "10.0.0.10" || stateA.HostFingerprint != "SHA256:aaa" {
		t.Fatalf("presented identity A = host %q fingerprint %q", stateA.ServerHost, stateA.HostFingerprint)
	}
	bodyA := authorizeBodyFromState(t, stateA, "mail.ru")
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), bodyA, server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("same-identity authorize status = %d body = %s", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 1 || grants[0].ServerHost != "10.0.0.10" ||
		grants[0].HostFingerprint != "SHA256:aaa" || generation != 1 {
		t.Fatalf("same-identity grant = %+v generation %d", grants, generation)
	}
	if events := authorizeEvents(); len(events) != 1 {
		t.Fatalf("same-identity authorize audit events = %d, want 1", len(events))
	}

	// Replacement host/fingerprint while the old view stays open.
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"host": "10.0.0.20"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveKnownHostFingerprint(t.Context(), server.ID, "SHA256:bbb"); err != nil {
		t.Fatal(err)
	}
	stateB := readState()
	if stateB.ServerHost != "10.0.0.20" || stateB.HostFingerprint != "SHA256:bbb" ||
		len(stateB.Authorized) != 0 || stateB.ScanEligible {
		t.Fatalf("replacement view = host %q fingerprint %q authorized %+v eligible %v",
			stateB.ServerHost, stateB.HostFingerprint, stateB.Authorized, stateB.ScanEligible)
	}

	// The stale confirmation names A. It must be refused, leave no active
	// grant, keep the generation and emit no new attestation audit.
	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), bodyA, server.ID, models.RoleAdmin)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"error":"sni_candidate_changed"`) {
		t.Fatalf("stale confirmation status = %d body = %s, want 409 sni_candidate_changed", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 0 || generation != 1 {
		t.Fatalf("stale confirmation changed durable state: %+v generation %d", grants, generation)
	}
	if events := authorizeEvents(); len(events) != 1 {
		t.Fatalf("stale confirmation emitted audit events: count %d", len(events))
	}
	afterStale := readState()
	if len(afterStale.Authorized) != 0 || afterStale.ScanEligible || afterStale.ServerHost != "10.0.0.20" ||
		afterStale.HostFingerprint != "SHA256:bbb" {
		t.Fatalf("refreshed state after stale confirmation = %+v", afterStale)
	}

	// A fresh confirmation of the replacement host succeeds.
	bodyB := authorizeBodyFromState(t, afterStale, "mail.ru")
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), bodyB, server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("fresh replacement authorize status = %d body = %s", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 1 || grants[0].ServerHost != "10.0.0.20" ||
		grants[0].HostFingerprint != "SHA256:bbb" || generation != 2 {
		t.Fatalf("fresh replacement grant = %+v generation %d", grants, generation)
	}
	events := authorizeEvents()
	if len(events) != 2 || events[1]["server_host"] != "10.0.0.20" || events[1]["host_fingerprint"] != "SHA256:bbb" {
		t.Fatalf("replacement attestation audit = %+v", events)
	}

	// A verified fingerprint change alone invalidates the old confirmation too.
	if err := db.SaveKnownHostFingerprint(t.Context(), server.ID, "SHA256:ccc"); err != nil {
		t.Fatal(err)
	}
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), bodyB, server.ID, models.RoleAdmin); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), `"error":"sni_candidate_changed"`) {
		t.Fatalf("stale fingerprint confirmation status = %d body = %s, want 409", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 0 || generation != 2 {
		t.Fatalf("stale fingerprint confirmation changed state: %+v generation %d", grants, generation)
	}
	if events := authorizeEvents(); len(events) != 2 {
		t.Fatalf("stale fingerprint confirmation emitted audit events: count %d", len(events))
	}
	stateC := readState()
	if stateC.HostFingerprint != "SHA256:ccc" || len(stateC.Authorized) != 0 || stateC.ScanEligible {
		t.Fatalf("state after fingerprint change = %+v", stateC)
	}
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID),
		authorizeBodyFromState(t, stateC, "mail.ru"), server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("fresh fingerprint authorize status = %d body = %s", w.Code, w.Body.String())
	}
	if grants, generation := active(); len(grants) != 1 || grants[0].HostFingerprint != "SHA256:ccc" || generation != 3 {
		t.Fatalf("fresh fingerprint grant = %+v generation %d", grants, generation)
	}
	events = authorizeEvents()
	if len(events) != 3 || events[2]["host_fingerprint"] != "SHA256:ccc" {
		t.Fatalf("fingerprint attestation audit = %+v", events)
	}
}
