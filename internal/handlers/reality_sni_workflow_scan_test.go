package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestSNIWorkflowScanUsesOnlyCurrentAuthorization(t *testing.T) {
	h, db, feed := setupSNIWorkflowFixture(t, true)
	h.cfg.RealityScanDomains = "mail.ru"
	h.sniGeoDB = geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x7f000001, EndIP: 0x7f000001, Country: [2]byte{'R', 'U'}},
	})
	fixture, addr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	importRUCatalog(t, h)
	id := fmt.Sprint(server.ID)
	body := `{"domain":"yandex.ru","permission_confirmed":true}`
	revokeBody := `{"domain":"yandex.ru"}`

	if w := realityScanRequest(t, h, id, `{"domains":["yandex.ru"]}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("catalog-only scan returned %d: %s", w.Code, w.Body)
	}
	fetches := feed.requests()
	if w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("workflow read returned %d: %s", w.Code, w.Body)
	}
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), body, server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("authorize returned %d: %s", w.Code, w.Body)
	}
	if len(fixture.commandsSnapshot()) != 0 || feed.requests() != fetches {
		t.Fatal("read or authorization attempted to scan or fetch the catalog")
	}

	var fresh scanner.ScanReport
	post := realityScanRequest(t, h, id, `{}`, false)
	if err := json.Unmarshal(post.Body.Bytes(), &fresh); err != nil || post.Code != http.StatusOK || fresh.Outcome != scanner.OutcomeMeasured {
		t.Fatalf("scan returned %d: %s (decode: %v)", post.Code, post.Body, err)
	}
	var domains []string
	for _, row := range fresh.Results {
		domains = append(domains, row.Domain)
	}
	slices.Sort(domains)
	if !slices.Equal(domains, []string{"mail.ru", "yandex.ru"}) {
		t.Fatalf("measured domains = %v", domains)
	}
	before := len(fixture.commandsSnapshot())
	if w := realityEvidenceRequest(t, h, id); !strings.Contains(w.Body.String(), `"domain":"yandex.ru"`) {
		t.Fatalf("GET evidence did not find the positive scan in the captured scope: %s", w.Body)
	}
	if w := callSNIWorkflow(t, h, http.MethodPost, revokePath(server.ID), revokeBody, server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("revoke returned %d: %s", w.Code, w.Body)
	}
	if w := realityScanRequest(t, h, id, `{"domains":["yandex.ru"]}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("revoked target scan returned %d: %s", w.Code, w.Body)
	}
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), body, server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("re-authorize returned %d: %s", w.Code, w.Body)
	}
	if w := realityEvidenceRequest(t, h, id); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reason":"no_cached_evidence"`) {
		t.Fatalf("re-authorize resurrected old evidence: %d %s", w.Code, w.Body)
	}
	if len(fixture.commandsSnapshot()) != before || feed.requests() != fetches {
		t.Fatal("revoke, evidence read or re-authorization attempted to scan or fetch the catalog")
	}
}

func TestSNIWorkflowScanLimitCountsDistinctTargets(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	global := []string{"MAIL.RU."}
	for i := 1; i < scanner.MaxCandidates; i++ {
		global = append(global, fmt.Sprintf("global-%d.example.test", i))
	}
	h.cfg.RealityScanDomains = strings.Join(global, ",")
	post := func(body string) *httptest.ResponseRecorder {
		return callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), body, server.ID, models.RoleAdmin)
	}
	if w := post(`{"domain":"mail.ru","permission_confirmed":true}`); w.Code != http.StatusOK || !decodeSNIWorkflowState(t, w).ScanEligible {
		t.Fatalf("overlapping grant at capacity returned %d: %s", w.Code, w.Body)
	}
	if w := post(`{"domain":"yandex.ru","permission_confirmed":true}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"error":"sni_authorization_limit"`) {
		t.Fatalf("distinct grant over capacity returned %d: %s", w.Code, w.Body)
	}
	grants, generation, err := db.SNIServerAuthorizations(t.Context(), server.ID)
	if err != nil || len(grants) != 1 || grants[0].Domain != "mail.ru" || generation != 1 {
		t.Fatalf("capacity refusal changed state: %+v, generation %d, err %v", grants, generation, err)
	}
}
