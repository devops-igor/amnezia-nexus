package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
	"github.com/go-chi/chi/v5"
)

// sniWorkflowTestGeoDB maps two documentation ranges to uppercase country
// codes so the workflow resolves countries through the same GeoDB Lookup the
// scanner uses without depending on the embedded table contents.
func sniWorkflowTestGeoDB() *geodb.GeoDB {
	return geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x0A000000, EndIP: 0x0A0000FF, ASN: 100, Country: [2]byte{'R', 'U'}},
		{StartIP: 0x0A000100, EndIP: 0x0A0001FF, ASN: 200, Country: [2]byte{'D', 'E'}},
	})
}

func setupSNIWorkflowFixture(t *testing.T, enabled bool) (*Handlers, *database.DB, *sniCatalogFixtureServer) {
	t.Helper()
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru": sniCatalogListing(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t,
			"origin,rank\nhttps://mail.ru,1000\nhttps://www.google.com,1000\nhttps://yandex.ru,10000\n"),
	})
	h, db := setupSNICatalogHandlersWithSwitch(t, fixture, sniCatalogHandlerNow, enabled)
	h.sniGeoDB = sniWorkflowTestGeoDB()
	return h, db, fixture
}

func createSNIWorkflowServer(t *testing.T, db *database.DB, name, host string) *models.Server {
	t.Helper()
	server := &models.Server{Name: name, Host: host, SSHPort: 22}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatalf("create workflow server %q: %v", name, err)
	}
	server.ID = id
	return server
}

func importRUCatalog(t *testing.T, h *Handlers) {
	t.Helper()
	if w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`); w.Code != http.StatusOK {
		t.Fatalf("refresh ru status = %d body = %s", w.Code, w.Body.String())
	}
}

// callSNIWorkflow invokes one workflow handler directly with the chi server_id
// route parameter and an optional session role.
func callSNIWorkflow(t *testing.T, h *Handlers, method, path, body string, serverID int64, role models.UserRole) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", strconv.FormatInt(serverID, 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	if role != "" {
		req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
			UserID:   string(role) + "-id",
			Username: string(role) + "-user",
			Role:     role,
		}))
	}
	w := httptest.NewRecorder()
	switch {
	case method == http.MethodGet:
		h.RealitySNIWorkflowHandler(w, req)
	case strings.HasSuffix(path, "/revoke"):
		h.RevokeRealitySNIDomainHandler(w, req)
	default:
		h.AuthorizeRealitySNIDomainHandler(w, req)
	}
	return w
}

func decodeSNIWorkflowState(t *testing.T, w *httptest.ResponseRecorder) sniWorkflowState {
	t.Helper()
	var state sniWorkflowState
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode workflow state %q: %v", w.Body.String(), err)
	}
	return state
}

func workflowPath(serverID int64) string {
	return fmt.Sprintf("/api/servers/%d/reality/sni-workflow", serverID)
}

func authorizePath(serverID int64) string {
	return fmt.Sprintf("/api/servers/%d/reality/sni-authorizations", serverID)
}

// authorizeScanBody builds an authorization request bound to the server's
// current host identity, matching what the panel's confirmation view sends.
func authorizeScanBody(t *testing.T, db *database.DB, serverID int64, domain string) string {
	t.Helper()
	server, err := db.GetServer(t.Context(), serverID)
	if err != nil || server == nil {
		t.Fatalf("load server %d for authorization body: server=%+v err=%v", serverID, server, err)
	}
	fingerprint, err := db.GetKnownHostFingerprint(t.Context(), serverID)
	if err != nil {
		t.Fatalf("load known host fingerprint for %d: %v", serverID, err)
	}
	body, err := json.Marshal(map[string]any{
		"domain": domain, "permission_confirmed": true,
		"server_host": server.Host, "host_fingerprint": fingerprint,
	})
	if err != nil {
		t.Fatalf("marshal authorization body: %v", err)
	}
	return string(body)
}

func revokePath(serverID int64) string {
	return fmt.Sprintf("/api/servers/%d/reality/sni-authorizations/revoke", serverID)
}

func TestSNIWorkflowReadReturnsRetainedContextWithoutSideEffects(t *testing.T) {
	h, db, fixture := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	h.cfg.RealityScanDomains = "mail.ru, other.example.test"
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	requestsBefore := fixture.requests()

	w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
	}
	state := decodeSNIWorkflowState(t, w)
	if state.ServerName != "edge-ru" || state.Country != "ru" {
		t.Fatalf("server context = %q/%q", state.ServerName, state.Country)
	}
	if state.Snapshot == nil {
		t.Fatal("retained ru snapshot missing")
	}
	wantSource := fixture.server.URL + "/data/country/ru/202611.csv.gz"
	if state.Snapshot.Month != "202611" || state.Snapshot.Stale || !state.Snapshot.FreshnessKnown ||
		state.Snapshot.SourceURL != wantSource || !state.Snapshot.ImportedAt.Equal(sniCatalogHandlerNow) ||
		state.Snapshot.Attribution != snicatalog.Attribution {
		t.Fatalf("snapshot metadata = %+v", state.Snapshot)
	}
	if !state.RefreshEnabled {
		t.Fatal("refresh_enabled = false, want true for the enabled switch")
	}
	if state.Limit != sniCatalogDefaultLimit || state.Count != 3 || state.Total != 3 {
		t.Fatalf("candidate counts = count %d total %d limit %d", state.Count, state.Total, state.Limit)
	}
	wantHosts := []string{"mail.ru", "www.google.com", "yandex.ru"}
	for i, host := range wantHosts {
		candidate := state.Candidates[i]
		if candidate.Hostname != host || candidate.Origin != "https://"+host || candidate.Snapshot != "202611" {
			t.Fatalf("candidate %d = %+v", i, candidate)
		}
		if candidate.Authorized {
			t.Fatalf("candidate %s reported authorized before any authorization", host)
		}
	}
	if !state.Candidates[0].GlobalAuthorized || state.Candidates[1].GlobalAuthorized || state.Candidates[2].GlobalAuthorized {
		t.Fatalf("global_authorized flags = %+v", state.Candidates)
	}
	if state.Candidates[0].PopularityBucket != 1000 || state.Candidates[2].PopularityBucket != 10000 {
		t.Fatalf("popularity buckets = %d/%d", state.Candidates[0].PopularityBucket, state.Candidates[2].PopularityBucket)
	}
	if len(state.Authorized) != 0 || state.GlobalAuthorizedCount != 2 || !state.ScanEligible {
		t.Fatalf("authorization summary = authorized %d global %d scan_eligible %v",
			len(state.Authorized), state.GlobalAuthorizedCount, state.ScanEligible)
	}

	// Reading is side-effect free: no catalog fetch, no authorization record,
	// no catalog mutation and no server mutation.
	if fixture.requests() != requestsBefore {
		t.Fatalf("workflow read performed %d catalog request(s)", fixture.requests()-requestsBefore)
	}
	records, err := db.ListSNIServerAuthorizations(t.Context(), server.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("workflow read created authorizations: %+v err=%v", records, err)
	}
	entries, total, err := db.SearchSNICatalog(t.Context(), "", "ru", 50)
	if err != nil || total != 3 || len(entries) != 3 {
		t.Fatalf("catalog after workflow read = %d/%d err=%v", len(entries), total, err)
	}
	stored, err := db.GetServer(t.Context(), server.ID)
	if err != nil || stored == nil || stored.Name != "edge-ru" || stored.Host != "10.0.0.10" || len(stored.Protocols) != 0 {
		t.Fatalf("server mutated by workflow read: %+v err=%v", stored, err)
	}
}

func TestSNIWorkflowReadCountryAndSnapshotStates(t *testing.T) {
	t.Run("country unknown", func(t *testing.T) {
		h, db, fixture := setupSNIWorkflowFixture(t, false)
		server := createSNIWorkflowServer(t, db, "unknown", "10.0.2.10")
		requestsBefore := fixture.requests()

		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
		}
		state := decodeSNIWorkflowState(t, w)
		if state.Country != "" || state.Snapshot != nil || state.Count != 0 || state.Total != 0 ||
			state.RefreshEnabled || state.ScanEligible {
			t.Fatalf("unknown-country state = %+v", state)
		}
		body := w.Body.String()
		if !strings.Contains(body, `"candidates":[]`) || !strings.Contains(body, `"authorized":[]`) || !strings.Contains(body, `"snapshot":null`) {
			t.Fatalf("unknown-country body encoded null collections: %s", body)
		}
		if fixture.requests() != requestsBefore {
			t.Fatal("unknown-country read fetched the catalog")
		}
	})

	t.Run("known country without snapshot", func(t *testing.T) {
		h, db, fixture := setupSNIWorkflowFixture(t, true)
		server := createSNIWorkflowServer(t, db, "edge-de", "10.0.1.10")
		requestsBefore := fixture.requests()

		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
		}
		state := decodeSNIWorkflowState(t, w)
		if state.Country != "de" || state.Snapshot != nil || state.Count != 0 || state.Total != 0 || !state.RefreshEnabled {
			t.Fatalf("missing-snapshot state = %+v", state)
		}
		if fixture.requests() != requestsBefore {
			t.Fatal("missing-snapshot read fetched the catalog")
		}
	})

	t.Run("stale snapshot freshness", func(t *testing.T) {
		h, db, _ := setupSNIWorkflowFixture(t, true)
		importRUCatalog(t, h)
		h.sniCatalogNow = func() time.Time { return time.Date(2028, 2, 1, 12, 0, 0, 0, time.UTC) }
		server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")

		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
		}
		state := decodeSNIWorkflowState(t, w)
		if state.Snapshot == nil || !state.Snapshot.Stale || !state.Snapshot.FreshnessKnown {
			t.Fatalf("stale snapshot metadata = %+v", state.Snapshot)
		}
	})

	t.Run("default embedded GeoDB path", func(t *testing.T) {
		h, db, _ := setupSNIWorkflowFixture(t, false)
		h.sniGeoDB = nil
		server := createSNIWorkflowServer(t, db, "edge-public", "8.8.8.8")

		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
		}
		state := decodeSNIWorkflowState(t, w)
		if len(state.Country) != 2 || state.Country != strings.ToLower(state.Country) || !snicatalog.ValidCountry(state.Country) {
			t.Fatalf("embedded GeoDB country = %q, want lowercase two-letter code", state.Country)
		}
	})

	t.Run("hostname server is unknown", func(t *testing.T) {
		h, db, _ := setupSNIWorkflowFixture(t, false)
		server := createSNIWorkflowServer(t, db, "hostname", "panel.example.test")

		w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusOK {
			t.Fatalf("workflow status = %d body = %s", w.Code, w.Body.String())
		}
		if state := decodeSNIWorkflowState(t, w); state.Country != "" {
			t.Fatalf("hostname server country = %q, want unknown", state.Country)
		}
	})
}

func TestSNIWorkflowAuthorizeAndRevokePersistExplicitProvenance(t *testing.T) {
	h, db, fixture := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	h.cfg.SNICatalogRefreshEnabled = false
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	requestsBefore := fixture.requests()

	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "Yandex.RU."), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("authorize status = %d body = %s", w.Code, w.Body.String())
	}
	state := decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 1 {
		t.Fatalf("authorized after authorize = %+v", state.Authorized)
	}
	record := state.Authorized[0]
	if record.Domain != "yandex.ru" || record.Country != "ru" || record.Snapshot != "202611" || !record.AuthorizedAt.Equal(sniCatalogHandlerNow) {
		t.Fatalf("authorization provenance = %+v", record)
	}
	if !state.Candidates[2].Authorized || state.Candidates[0].Authorized || !state.ScanEligible {
		t.Fatalf("candidate authorization flags = %+v scan_eligible=%v", state.Candidates, state.ScanEligible)
	}
	if state.RefreshEnabled || h.cfg.SNICatalogRefreshEnabled {
		t.Fatal("authorize enabled catalog refresh")
	}
	if fixture.requests() != requestsBefore {
		t.Fatal("authorize fetched the catalog")
	}
	stored, err := db.GetServer(t.Context(), server.ID)
	if err != nil || stored == nil || stored.Host != "10.0.0.10" || len(stored.Protocols) != 0 {
		t.Fatalf("authorize mutated the server: %+v err=%v", stored, err)
	}

	// Repeat authorization is idempotent and keeps the original timestamp.
	h.sniCatalogNow = func() time.Time { return sniCatalogHandlerNow.Add(time.Hour) }
	w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "yandex.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("repeat authorize status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 1 || !state.Authorized[0].AuthorizedAt.Equal(sniCatalogHandlerNow) {
		t.Fatalf("repeat authorize changed record: %+v", state.Authorized)
	}
	records, err := db.ListSNIServerAuthorizations(t.Context(), server.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("stored authorizations after repeat = %+v err=%v", records, err)
	}

	// Authorizing a second candidate adds only that named candidate.
	w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("authorize mail.ru status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 2 || state.Authorized[0].Domain != "mail.ru" || state.Authorized[1].Domain != "yandex.ru" {
		t.Fatalf("authorized list order = %+v", state.Authorized)
	}

	// Revoke removes only the named domain and is idempotent for this server.
	w = callSNIWorkflow(t, h, http.MethodPost, revokePath(server.ID), `{"domain":"yandex.ru"}`, server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 1 || state.Authorized[0].Domain != "mail.ru" || state.Candidates[2].Authorized {
		t.Fatalf("state after revoke = authorized %+v candidates %+v", state.Authorized, state.Candidates)
	}
	w = callSNIWorkflow(t, h, http.MethodPost, revokePath(server.ID), `{"domain":"yandex.ru"}`, server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("repeat revoke status = %d body = %s", w.Code, w.Body.String())
	}
	if fixture.requests() != requestsBefore {
		t.Fatal("revoke fetched the catalog")
	}
	if h.cfg.SNICatalogRefreshEnabled {
		t.Fatal("revoke enabled catalog refresh")
	}

	w = callSNIWorkflow(t, h, http.MethodPost, revokePath(server.ID), `{"domain":"mail.ru"}`, server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke mail.ru status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 0 || state.ScanEligible {
		t.Fatalf("state after final revoke = authorized %d scan_eligible %v", len(state.Authorized), state.ScanEligible)
	}
	for _, candidate := range state.Candidates {
		if candidate.Authorized {
			t.Fatalf("candidate %s still authorized after revoke", candidate.Hostname)
		}
	}
}

func TestSNIWorkflowAuthorizeRejectsInvalidAndUnknownInput(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	ruServer := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	deServer := createSNIWorkflowServer(t, db, "edge-de", "10.0.1.10")
	unknownCountry := createSNIWorkflowServer(t, db, "edge-unknown", "10.0.2.10")

	malformed := []string{
		``,
		`{}`,
		`{"domain":""}`,
		`{"domain":"https://mail.ru"}`,
		`{"domain":"user@mail.ru"}`,
		`{"domain":"1.2.3.4"}`,
		`{"domain":"mail.ru:443"}`,
		`{"domain":"mail.ru/path"}`,
		`{"domain":"bad_host.ru"}`,
		`{"domain":"` + strings.Repeat("a", 254) + `.ru"}`,
		`{"domain":"mail.ru","extra":true}`,
		`not json`,
	}
	for _, body := range malformed {
		w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(ruServer.ID), body, ruServer.ID, models.RoleAdmin)
		if w.Code != http.StatusBadRequest {
			t.Errorf("authorize body %q status = %d, want 400; response=%s", body, w.Code, w.Body.String())
		}
		w = callSNIWorkflow(t, h, http.MethodPost, revokePath(ruServer.ID), body, ruServer.ID, models.RoleAdmin)
		if w.Code != http.StatusBadRequest {
			t.Errorf("revoke body %q status = %d, want 400; response=%s", body, w.Code, w.Body.String())
		}
	}

	for _, tc := range []struct {
		name     string
		serverID int64
		wantCode int
	}{
		{"unknown server", 999999, http.StatusNotFound},
		{"unknown country", unknownCountry.ID, http.StatusNotFound},
		{"no retained snapshot", deServer.ID, http.StatusNotFound},
	} {
		body := `{"domain":"mail.ru","permission_confirmed":true,"server_host":"192.0.2.1","host_fingerprint":""}`
		if tc.serverID != 999999 {
			body = authorizeScanBody(t, db, tc.serverID, "mail.ru")
		}
		w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(tc.serverID), body, tc.serverID, models.RoleAdmin)
		if w.Code != tc.wantCode {
			t.Errorf("%s authorize status = %d, want %d; body=%s", tc.name, w.Code, tc.wantCode, w.Body.String())
		}
	}
	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(ruServer.ID), authorizeScanBody(t, db, ruServer.ID, "not-in-catalog.ru"), ruServer.ID, models.RoleAdmin)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown candidate status = %d, want 404; body=%s", w.Code, w.Body.String())
	}

	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser, ""} {
		w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(ruServer.ID), authorizeScanBody(t, db, ruServer.ID, "mail.ru"), ruServer.ID, role)
		if w.Code != http.StatusForbidden {
			t.Errorf("authorize role %q status = %d, want 403", role, w.Code)
		}
		w = callSNIWorkflow(t, h, http.MethodPost, revokePath(ruServer.ID), `{"domain":"mail.ru"}`, ruServer.ID, role)
		if w.Code != http.StatusForbidden {
			t.Errorf("revoke role %q status = %d, want 403", role, w.Code)
		}
		w = callSNIWorkflow(t, h, http.MethodGet, workflowPath(ruServer.ID), "", ruServer.ID, role)
		if w.Code != http.StatusForbidden {
			t.Errorf("workflow read role %q status = %d, want 403", role, w.Code)
		}
	}
	records, err := db.ListSNIServerAuthorizations(t.Context(), ruServer.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("rejected requests persisted authorizations: %+v err=%v", records, err)
	}

	// Control: the same valid request succeeds after every refusal.
	w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(ruServer.ID), authorizeScanBody(t, db, ruServer.ID, "mail.ru"), ruServer.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("valid authorize status = %d body = %s", w.Code, w.Body.String())
	}
	// Revoking a valid but never authorized domain is an idempotent no-op.
	w = callSNIWorkflow(t, h, http.MethodPost, revokePath(ruServer.ID), `{"domain":"www.google.com"}`, ruServer.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent revoke status = %d body = %s", w.Code, w.Body.String())
	}
}

func TestSNIWorkflowAuthorizedRecordsSurviveSnapshotChangesAndRequireReauthOnHostChange(t *testing.T) {
	h, db, fixture := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	h.cfg.RealityScanDomains = ""
	server := createSNIWorkflowServer(t, db, "edge-moving", "10.0.0.10")

	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("authorize status = %d body = %s", w.Code, w.Body.String())
	}

	// A server host change (replacement) deactivates the old grant: it is not
	// admitted, not shown as authorized, and requires explicit re-authorization.
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"host": "10.0.0.11"}); err != nil {
		t.Fatalf("update server host: %v", err)
	}
	w = callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("workflow after host change status = %d body = %s", w.Code, w.Body.String())
	}
	state := decodeSNIWorkflowState(t, w)
	if state.Country != "ru" || state.Snapshot == nil {
		t.Fatalf("state after host change = %+v", state)
	}
	if len(state.Authorized) != 0 || state.ScanEligible {
		t.Fatalf("stale host grant still authorized: %+v scan_eligible=%v", state.Authorized, state.ScanEligible)
	}
	if state.Candidates[0].Authorized {
		t.Fatalf("stale host grant still flags candidate: %+v", state.Candidates[0])
	}
	if _, _, ok := h.admitScanOptions(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil),
		server.ID, ScanRealitySNIRequest{}, []string{"mail.ru"}); ok {
		t.Fatal("stale host grant was admitted for scanning")
	}

	// Explicit re-authorization on the new host replaces the stale row.
	w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("re-authorize after host change status = %d body = %s", w.Code, w.Body.String())
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), server.ID); err != nil ||
		len(grants) != 1 || grants[0].ServerHost != "10.0.0.11" || generation != 2 {
		t.Fatalf("grants after host re-authorization = %+v generation %d err %v", grants, generation, err)
	}

	// A newer retained snapshot replaces the candidates; the earlier
	// authorization keeps its own provenance and still flags the same domain.
	nextNow := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	h.sniCatalogNow = func() time.Time { return nextNow }
	h.sniCatalogImporter.Now = func() time.Time { return nextNow }
	fixture.setFile("/data/country/ru", sniCatalogListing(t, "202611.csv.gz", "202612.csv.gz"))
	fixture.setFile("/data/country/ru/202612.csv.gz", sniCatalogGzipCSV(t,
		"origin,rank\nhttps://mail.ru,1000\nhttps://new.ru,1000\n"))
	if w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`); w.Code != http.StatusOK {
		t.Fatalf("refresh newer snapshot status = %d body = %s", w.Code, w.Body.String())
	}
	w = callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("workflow after snapshot change status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if state.Snapshot == nil || state.Snapshot.Month != "202612" {
		t.Fatalf("snapshot after refresh = %+v", state.Snapshot)
	}
	if len(state.Candidates) != 2 || state.Candidates[0].Hostname != "mail.ru" || state.Candidates[1].Hostname != "new.ru" {
		t.Fatalf("candidates after snapshot change = %+v", state.Candidates)
	}
	if !state.Candidates[0].Authorized || state.Candidates[1].Authorized {
		t.Fatalf("authorized flags after snapshot change = %+v", state.Candidates)
	}
	if len(state.Authorized) != 1 || state.Authorized[0].Snapshot != "202611" || !state.Authorized[0].AuthorizedAt.Equal(sniCatalogHandlerNow) {
		t.Fatalf("provenance after snapshot change = %+v", state.Authorized)
	}

	// Authorizing a candidate of the new snapshot records the new provenance.
	w = callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "new.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("authorize new.ru status = %d body = %s", w.Code, w.Body.String())
	}
	state = decodeSNIWorkflowState(t, w)
	if len(state.Authorized) != 2 || state.Authorized[1].Domain != "new.ru" ||
		state.Authorized[1].Snapshot != "202612" || !state.Authorized[1].AuthorizedAt.Equal(nextNow) {
		t.Fatalf("new snapshot provenance = %+v", state.Authorized)
	}
}

func TestSNIWorkflowReadLimitAndServerValidation(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")

	w := callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID)+"?limit=1", "", server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("limited workflow status = %d body = %s", w.Code, w.Body.String())
	}
	state := decodeSNIWorkflowState(t, w)
	if state.Count != 1 || state.Total != 3 || state.Limit != 1 || len(state.Candidates) != 1 || state.Candidates[0].Hostname != "mail.ru" {
		t.Fatalf("limited workflow state = count %d total %d limit %d candidates %+v",
			state.Count, state.Total, state.Limit, state.Candidates)
	}
	for _, limit := range []string{"0", "201", "abc", "-1"} {
		w = callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID)+"?limit="+limit, "", server.ID, models.RoleAdmin)
		if w.Code != http.StatusBadRequest {
			t.Errorf("limit %q status = %d, want 400", limit, w.Code)
		}
	}

	w = callSNIWorkflow(t, h, http.MethodGet, workflowPath(999999), "", 999999, models.RoleAdmin)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown server workflow status = %d, want 404", w.Code)
	}

	// A malformed server_id is a 400, not a lookup.
	req := httptest.NewRequest(http.MethodGet, "/api/servers/abc/reality/sni-workflow", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", "abc")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-id", Username: "admin-user", Role: models.RoleAdmin,
	}))
	bad := httptest.NewRecorder()
	h.RealitySNIWorkflowHandler(bad, req)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("malformed server_id status = %d, want 400", bad.Code)
	}
}

func grantSNIWorkflowFixtureDomain(t *testing.T, db *database.DB, server *models.Server, domain string) {
	t.Helper()
	snapshot := models.SNICatalogSnapshot{Country: "ru", Snapshot: "202611", ImportedAt: sniCatalogHandlerNow}
	var entries []models.SNICatalogEntry
	for _, hostname := range []string{"mail.ru", "yandex.ru", "other.example.test"} {
		entries = append(entries, models.SNICatalogEntry{Hostname: hostname, PopularityBucket: 1000})
	}
	if err := db.ReplaceSNICatalogSnapshot(t.Context(), snapshot, entries); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := db.GetKnownHostFingerprint(t.Context(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.AuthorizeSNIServerDomain(t.Context(), database.SNIServerAuthorizationRequest{
		ServerID: server.ID, ServerHost: server.Host, HostFingerprint: fingerprint,
		Domain: domain, Country: snapshot.Country, Snapshot: snapshot.Snapshot,
		MaxTargets: scanner.MaxCandidates, AuthorizedAt: sniCatalogHandlerNow, PermissionConfirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSNIWorkflowScanAdmissionUsesUnionAndRevokeRemovesTarget(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "global.example.test"
	server := createSNIWorkflowServer(t, db, "admission", "192.0.2.10")
	other := createSNIWorkflowServer(t, db, "other", "192.0.2.11")

	admit := func(domains []string) (*httptest.ResponseRecorder, scanner.ScannerOptions, []string, bool) {
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reality/scan-sni", server.ID), nil)
		w := httptest.NewRecorder()
		opts, authorization, ok := h.admitScanOptions(w, req, server.ID, ScanRealitySNIRequest{}, domains)
		return w, opts, authorization.domains, ok
	}

	_, opts, configured, ok := admit(nil)
	if !ok || opts.Inventory.Empty() || len(configured) != 1 || configured[0] != "global.example.test" {
		t.Fatalf("global-only admission = ok %v configured %v inventory empty %v", ok, configured, opts.Inventory.Empty())
	}
	w, _, _, ok := admit([]string{"mail.ru"})
	if ok || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"unauthorized_scan_target"`) {
		t.Fatalf("unauthorized request before authorize = ok %v status %d body %s", ok, w.Code, w.Body.String())
	}

	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")
	grantSNIWorkflowFixtureDomain(t, db, other, "other.example.test")
	_, opts, configured, ok = admit(nil)
	if !ok || opts.Inventory.Empty() || len(configured) != 2 ||
		configured[0] != "global.example.test" || configured[1] != "mail.ru" {
		t.Fatalf("union admission = ok %v configured %v", ok, configured)
	}
	if _, _, _, ok := admit([]string{"mail.ru"}); !ok {
		t.Fatal("requested authorized domain was refused")
	}
	if _, _, _, ok := admit([]string{"global.example.test", "mail.ru"}); !ok {
		t.Fatal("requested union subset was refused")
	}
	// Another server's authorization is not admitted for this server.
	w, _, _, ok = admit([]string{"other.example.test"})
	if ok || w.Code != http.StatusForbidden {
		t.Fatalf("other server authorization admitted: ok %v status %d", ok, w.Code)
	}

	// With the global list empty, a per-server authorization is sufficient.
	cfg.RealityScanDomains = ""
	_, opts, configured, ok = admit(nil)
	if !ok || opts.Inventory.Empty() || len(configured) != 1 || configured[0] != "mail.ru" {
		t.Fatalf("local-only admission = ok %v configured %v", ok, configured)
	}

	if removed, err := db.RevokeSNIServerDomain(t.Context(), server.ID, "mail.ru"); err != nil || !removed {
		t.Fatalf("revoke mail.ru: removed=%v err=%v", removed, err)
	}
	_, opts, configured, ok = admit(nil)
	if !ok || !opts.Inventory.Empty() || len(configured) != 0 {
		t.Fatalf("admission after revoke = ok %v configured %v inventory empty %v", ok, configured, opts.Inventory.Empty())
	}
	w, _, _, ok = admit([]string{"mail.ru"})
	if ok || w.Code != http.StatusForbidden {
		t.Fatalf("revoked domain still admitted: ok %v status %d body %s", ok, w.Code, w.Body.String())
	}
}

func TestSNIWorkflowEvidenceScopeTracksAuthorizedSet(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "global.example.test"
	server := testEvidenceServer(t, db, "192.0.2.10")
	profile := scanner.EngineProfileLegacy

	base := mustEvidenceScope(t, h, server, profile)
	if _, verified, err := h.sniEvidenceScope(t.Context(), server, profile); err != nil || !verified {
		t.Fatalf("base scope verified=%v err=%v", verified, err)
	}
	now := time.Now().UTC()
	record := evidenceRecordFromResult(eligibleEvidenceResult("global.example.test"), now, now.Add(scanner.EvidenceTTL))
	if err := db.ReplaceSNIEvidence(t.Context(), base, []models.SNIEvidenceRecord{record}, now); err != nil {
		t.Fatalf("seed base-scope evidence: %v", err)
	}
	baseline := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var baselineReport scanner.ScanReport
	if err := json.Unmarshal(baseline.Body.Bytes(), &baselineReport); err != nil {
		t.Fatalf("decode baseline evidence: %v", err)
	}
	if len(baselineReport.Results) != 1 || baselineReport.Results[0].Domain != "global.example.test" {
		t.Fatalf("baseline evidence report = %+v", baselineReport)
	}

	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")
	authorizedScope := mustEvidenceScope(t, h, server, profile)
	if authorizedScope == base || authorizedScope.NetworkContext == base.NetworkContext {
		t.Fatalf("authorize did not change the evidence scope: base=%+v authorized=%+v", base, authorizedScope)
	}
	rows, err := db.GetSNIEvidence(t.Context(), authorizedScope, now)
	if err != nil || len(rows) != 0 {
		t.Fatalf("authorized scope returned stale-scope rows: %+v err=%v", rows, err)
	}
	if rows, err := db.GetSNIEvidence(t.Context(), base, now); err != nil || len(rows) != 1 {
		t.Fatalf("base-scope row was deleted instead of rescoped: %+v err=%v", rows, err)
	}
	afterAuthorize := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var afterAuthorizeReport scanner.ScanReport
	if err := json.Unmarshal(afterAuthorize.Body.Bytes(), &afterAuthorizeReport); err != nil {
		t.Fatalf("decode post-authorize evidence: %v", err)
	}
	if afterAuthorizeReport.Outcome != scanner.OutcomeUnavailable || afterAuthorizeReport.Reason != "no_cached_evidence" ||
		len(afterAuthorizeReport.Results) != 0 {
		t.Fatalf("post-authorize evidence report = %+v, want no cached evidence", afterAuthorizeReport)
	}

	// A different authorized set is another scope, even with the same evidence
	// still stored under the original set.
	if _, err := db.RevokeSNIServerDomain(t.Context(), server.ID, "mail.ru"); err != nil {
		t.Fatalf("revoke mail.ru: %v", err)
	}
	grantSNIWorkflowFixtureDomain(t, db, server, "yandex.ru")
	otherScope := mustEvidenceScope(t, h, server, profile)
	if otherScope == base || otherScope == authorizedScope {
		t.Fatalf("different authorized set produced the same scope: %+v", otherScope)
	}
	otherReport := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var decodedOther scanner.ScanReport
	if err := json.Unmarshal(otherReport.Body.Bytes(), &decodedOther); err != nil {
		t.Fatalf("decode other-scope evidence: %v", err)
	}
	if decodedOther.Reason != "no_cached_evidence" || len(decodedOther.Results) != 0 {
		t.Fatalf("other-scope evidence report = %+v", decodedOther)
	}

	if _, err := db.RevokeSNIServerDomain(t.Context(), server.ID, "yandex.ru"); err != nil {
		t.Fatalf("revoke yandex.ru: %v", err)
	}
	if restored := mustEvidenceScope(t, h, server, profile); restored == base {
		t.Fatal("revoking the last grant reactivated the previous global-only evidence scope")
	}
	if err := db.ReplaceSNIEvidence(t.Context(), authorizedScope, []models.SNIEvidenceRecord{record}, now); err != nil {
		t.Fatal(err)
	}
	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")
	readded := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var report scanner.ScanReport
	if err := json.Unmarshal(readded.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Reason != "no_cached_evidence" || len(report.Results) > 0 {
		t.Fatalf("re-authorization resurfaced retired evidence: %+v", report)
	}
}

func TestSNICatalogImportAndSearchDoNotAuthorize(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	importRUCatalog(t, h)

	w, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?q=mail&country=ru")
	if w.Code != http.StatusOK || search.Count != 1 || !search.ReferenceOnly {
		t.Fatalf("catalog search status=%d count=%d reference_only=%v", w.Code, search.Count, search.ReferenceOnly)
	}
	records, err := db.ListSNIServerAuthorizations(t.Context(), server.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("catalog import/search created authorizations: %+v err=%v", records, err)
	}
	state := decodeSNIWorkflowState(t, callSNIWorkflow(t, h, http.MethodGet, workflowPath(server.ID), "", server.ID, models.RoleAdmin))
	if len(state.Authorized) != 0 || state.ScanEligible {
		t.Fatalf("workflow shows authorization after import/search: %+v", state)
	}
	for _, candidate := range state.Candidates {
		if candidate.Authorized || candidate.GlobalAuthorized {
			t.Fatalf("candidate %s authorized after import/search: %+v", candidate.Hostname, candidate)
		}
	}

	// Scan admission still refuses the catalog-only origin until an explicit
	// authorization exists, and the authorized control is admitted.
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reality/scan-sni", server.ID), nil)
	rec := httptest.NewRecorder()
	_, authorization, ok := h.admitScanOptions(rec, req, server.ID, ScanRealitySNIRequest{}, []string{"mail.ru"})
	if ok || rec.Code != http.StatusForbidden || len(authorization.domains) != 0 {
		t.Fatalf("catalog-only admission = ok %v status %d configured %v", ok, rec.Code, authorization.domains)
	}
	rec = httptest.NewRecorder()
	opts, _, ok := h.admitScanOptions(rec, httptest.NewRequest(http.MethodPost, "/", nil), server.ID, ScanRealitySNIRequest{}, nil)
	if !ok || !opts.Inventory.Empty() {
		t.Fatalf("empty inventory admission = ok %v empty %v", ok, opts.Inventory.Empty())
	}

	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleAdmin); w.Code != http.StatusOK {
		t.Fatalf("explicit authorize control status = %d body = %s", w.Code, w.Body.String())
	}
	rec = httptest.NewRecorder()
	if _, _, ok := h.admitScanOptions(rec, httptest.NewRequest(http.MethodPost, "/", nil), server.ID, ScanRealitySNIRequest{}, []string{"mail.ru"}); !ok {
		t.Fatalf("explicitly authorized control refused: status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestSNIWorkflowAuditEvents(t *testing.T) {
	h, db, _ := setupSNIWorkflowFixture(t, true)
	importRUCatalog(t, h)
	server := createSNIWorkflowServer(t, db, "edge-ru", "10.0.0.10")
	capture := captureAudit(t)

	w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("authorize status = %d body = %s", w.Code, w.Body.String())
	}
	w = callSNIWorkflow(t, h, http.MethodPost, revokePath(server.ID), `{"domain":"mail.ru"}`, server.ID, models.RoleAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke status = %d body = %s", w.Code, w.Body.String())
	}
	// A refused authorization attempt must not emit a state-change audit event.
	if w := callSNIWorkflow(t, h, http.MethodPost, authorizePath(server.ID), authorizeScanBody(t, db, server.ID, "mail.ru"), server.ID, models.RoleSupport); w.Code != http.StatusForbidden {
		t.Fatalf("support authorize status = %d, want 403", w.Code)
	}

	var authorizeEvents, revokeEvents []map[string]any
	for _, rec := range capture.all() {
		event, _ := rec["event"].(string)
		switch event {
		case "server.reality_sni_authorize":
			authorizeEvents = append(authorizeEvents, rec)
		case "server.reality_sni_revoke":
			revokeEvents = append(revokeEvents, rec)
		}
	}
	if len(authorizeEvents) != 1 {
		t.Fatalf("authorize audit events = %d, want 1", len(authorizeEvents))
	}
	authorize := authorizeEvents[0]
	if authorize["server_id"] != server.ID || authorize["domain"] != "mail.ru" ||
		authorize["country"] != "ru" || authorize["snapshot"] != "202611" ||
		authorize["created"] != true || authorize["actor"] != "admin-user" ||
		authorize["permission_confirmed"] != true || authorize["server_host"] != "10.0.0.10" {
		t.Fatalf("authorize audit record = %+v", authorize)
	}
	if authorizedAt, _ := authorize["authorized_at"].(string); authorizedAt != sniCatalogHandlerNow.UTC().Format(time.RFC3339) {
		t.Fatalf("authorize audit timestamp = %q, want %q", authorizedAt, sniCatalogHandlerNow.UTC().Format(time.RFC3339))
	}
	if len(revokeEvents) != 1 {
		t.Fatalf("revoke audit events = %d, want 1", len(revokeEvents))
	}
	revoke := revokeEvents[0]
	if revoke["server_id"] != server.ID || revoke["domain"] != "mail.ru" ||
		revoke["removed"] != true || revoke["actor"] != "admin-user" {
		t.Fatalf("revoke audit record = %+v", revoke)
	}
}
