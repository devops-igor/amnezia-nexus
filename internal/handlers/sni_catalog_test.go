package handlers

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

var sniCatalogHandlerNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type sniCatalogFixtureServer struct {
	mu           sync.Mutex
	files        map[string][]byte
	status       map[string]int
	requestCount int
	server       *httptest.Server
}

func newSNICatalogFixtureServer(t *testing.T, files map[string][]byte) *sniCatalogFixtureServer {
	t.Helper()
	f := &sniCatalogFixtureServer{files: files, status: map[string]int{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requestCount++
		status := f.status[r.URL.Path]
		body, ok := f.files[r.URL.Path]
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "unavailable")
			return
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404: Not Found")
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *sniCatalogFixtureServer) setFile(path string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = body
}

func (f *sniCatalogFixtureServer) setStatus(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[path] = status
}

func (f *sniCatalogFixtureServer) requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requestCount
}

func sniCatalogGzipCSV(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func sniCatalogListing(t *testing.T, names ...string) []byte {
	t.Helper()
	entries := make([]map[string]any, 0, len(names))
	for _, name := range names {
		entries = append(entries, map[string]any{"name": name, "size": 1024})
	}
	body, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal listing: %v", err)
	}
	return body
}

// setupSNICatalogHandlers builds a handler with the refresh source explicitly
// enabled and one controlled clock shared by the importer fixture and the
// search freshness evaluation.
func setupSNICatalogHandlers(t *testing.T, fixture *sniCatalogFixtureServer, now time.Time) (*Handlers, *database.DB) {
	t.Helper()
	return setupSNICatalogHandlersWithSwitch(t, fixture, now, true)
}

func setupSNICatalogHandlersWithSwitch(t *testing.T, fixture *sniCatalogFixtureServer, now time.Time, enabled bool) (*Handlers, *database.DB) {
	t.Helper()
	h, db, cfg := setupTestHandlers(t)
	cfg.SNICatalogRefreshEnabled = enabled
	imp := snicatalog.NewImporter()
	imp.RawBaseURL = fixture.server.URL
	imp.ContentsBaseURL = fixture.server.URL
	imp.Now = func() time.Time { return now }
	h.sniCatalogImporter = imp
	h.sniCatalogNow = func() time.Time { return now }
	return h, db
}

func sniCatalogRequest(method, target, body string, role models.UserRole) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if role != "" {
		req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
			UserID:   string(role) + "-id",
			Username: string(role) + "-user",
			Role:     role,
		}))
	}
	return req
}

type sniCatalogRefreshResponse struct {
	Status        string    `json:"status"`
	Error         string    `json:"error"`
	Detail        string    `json:"detail"`
	Country       string    `json:"country"`
	Snapshot      string    `json:"snapshot"`
	SourceURL     string    `json:"source_url"`
	ImportedAt    time.Time `json:"imported_at"`
	Imported      int       `json:"imported"`
	Skipped       int       `json:"skipped"`
	ReferenceOnly bool      `json:"reference_only"`
	Attribution   string    `json:"attribution"`
	BucketNote    string    `json:"bucket_note"`
	CountryNote   string    `json:"country_note"`
}

type sniCatalogSearchResponse struct {
	Status        string                   `json:"status"`
	Error         string                   `json:"error"`
	Detail        string                   `json:"detail"`
	Entries       []models.SNICatalogEntry `json:"entries"`
	Count         int                      `json:"count"`
	Total         int                      `json:"total"`
	Limit         int                      `json:"limit"`
	ReferenceOnly bool                     `json:"reference_only"`
	Attribution   string                   `json:"attribution"`
	BucketNote    string                   `json:"bucket_note"`
	CountryNote   string                   `json:"country_note"`
	Catalog       []struct {
		Country    string    `json:"country"`
		Snapshot   string    `json:"snapshot"`
		SourceURL  string    `json:"source_url"`
		ImportedAt time.Time `json:"imported_at"`
		EntryCount int       `json:"entry_count"`
		Stale      bool      `json:"stale"`
	} `json:"catalog"`
}

func performSNICatalogRefresh(t *testing.T, h *Handlers, body string) (*httptest.ResponseRecorder, sniCatalogRefreshResponse) {
	t.Helper()
	req := sniCatalogRequest(http.MethodPost, "/api/admin/sni-catalog/refresh", body, models.RoleAdmin)
	w := httptest.NewRecorder()
	h.SNICatalogRefreshHandler(w, req)
	var resp sniCatalogRefreshResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode refresh response %q: %v", w.Body.String(), err)
	}
	return w, resp
}

func performSNICatalogSearch(t *testing.T, h *Handlers, target string) (*httptest.ResponseRecorder, sniCatalogSearchResponse) {
	t.Helper()
	req := sniCatalogRequest(http.MethodGet, target, "", models.RoleAdmin)
	w := httptest.NewRecorder()
	h.SNICatalogSearchHandler(w, req)
	var resp sniCatalogSearchResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode search response %q: %v", w.Body.String(), err)
	}
	return w, resp
}

func TestSNICatalogRefreshAndSearchPreserveProvenance(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru":               sniCatalogListing(t, "202610.csv.gz", "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://www.google.com,1000\nhttps://mail.ru,1000\nhttps://yandex.ru,10000\n"),
		"/data/country/ru/202610.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://older.example.com,1000\n"),
	})
	h, _ := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	w, refresh := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", w.Code, w.Body.String())
	}
	wantSource := fixture.server.URL + "/data/country/ru/202611.csv.gz"
	if refresh.Country != "ru" || refresh.Snapshot != "202611" || refresh.Imported != 3 ||
		refresh.SourceURL != wantSource || !refresh.ImportedAt.Equal(sniCatalogHandlerNow) {
		t.Fatalf("refresh response = %+v", refresh)
	}
	if !refresh.ReferenceOnly || refresh.Attribution == "" || refresh.BucketNote == "" || refresh.CountryNote == "" {
		t.Fatalf("refresh attribution fields = %+v", refresh)
	}
	if !strings.Contains(refresh.BucketNote, "not an exact rank") {
		t.Fatalf("bucket_note = %q", refresh.BucketNote)
	}
	if !strings.Contains(refresh.CountryNote, "not the origin's hosting location") {
		t.Fatalf("country_note = %q", refresh.CountryNote)
	}

	w, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?q=google&country=ru")
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d, body = %s", w.Code, w.Body.String())
	}
	if search.Count != 1 || search.Total != 1 || len(search.Entries) != 1 {
		t.Fatalf("search counts = count %d total %d entries %d", search.Count, search.Total, len(search.Entries))
	}
	entry := search.Entries[0]
	if entry.Origin != "https://www.google.com" || entry.Hostname != "www.google.com" ||
		entry.Country != "ru" || entry.PopularityBucket != 1000 || entry.Snapshot != "202611" ||
		entry.SourceURL != wantSource || !entry.ImportedAt.Equal(sniCatalogHandlerNow) {
		t.Fatalf("entry = %+v", entry)
	}
	if !search.ReferenceOnly || search.Attribution == "" || search.BucketNote == "" || search.CountryNote == "" {
		t.Fatalf("search attribution fields = %+v", search)
	}
	if len(search.Catalog) != 1 {
		t.Fatalf("catalog metadata = %+v", search.Catalog)
	}
	meta := search.Catalog[0]
	if meta.Country != "ru" || meta.Snapshot != "202611" || meta.EntryCount != 3 || meta.Stale ||
		!meta.ImportedAt.Equal(sniCatalogHandlerNow) || meta.SourceURL != wantSource {
		t.Fatalf("catalog meta = %+v", meta)
	}

	// Without a query the full imported set is ordered by country, bucket and
	// hostname, proving the bucket is preserved as a bucket.
	_, all := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=10")
	if all.Count != 3 || all.Total != 3 {
		t.Fatalf("all entries counts = %d/%d", all.Count, all.Total)
	}
	wantHosts := []string{"mail.ru", "www.google.com", "yandex.ru"}
	for i, want := range wantHosts {
		if all.Entries[i].Hostname != want {
			t.Fatalf("entry %d hostname = %q, want %q", i, all.Entries[i].Hostname, want)
		}
	}
	if all.Entries[2].PopularityBucket != 10000 {
		t.Fatalf("yandex bucket = %d, want 10000", all.Entries[2].PopularityBucket)
	}

	// A country with no imported catalog is an empty, explicit result, not an error.
	emptyBody := func() *httptest.ResponseRecorder {
		req := sniCatalogRequest(http.MethodGet, "/api/admin/sni-catalog/search?country=de", "", models.RoleAdmin)
		w := httptest.NewRecorder()
		h.SNICatalogSearchHandler(w, req)
		return w
	}()
	if emptyBody.Code != http.StatusOK {
		t.Fatalf("empty country search status = %d", emptyBody.Code)
	}
	if strings.Contains(emptyBody.Body.String(), `"entries":null`) || strings.Contains(emptyBody.Body.String(), `"catalog":null`) {
		t.Fatalf("empty search encoded null slices: %s", emptyBody.Body.String())
	}
}

func TestSNICatalogRefreshFailureKeepsLastGoodSnapshot(t *testing.T) {
	goodCSV := "origin,rank\nhttps://www.google.com,1000\nhttps://mail.ru,1000\nhttps://yandex.ru,10000\n"
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru":               sniCatalogListing(t, "202610.csv.gz", "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, goodCSV),
	})
	h, _ := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	if w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`); w.Code != http.StatusOK {
		t.Fatalf("initial refresh status = %d, body = %s", w.Code, w.Body.String())
	}

	assertRetained := func(t *testing.T, label string) {
		t.Helper()
		_, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=10")
		if search.Total != 3 || len(search.Entries) != 3 {
			t.Fatalf("%s: catalog lost last known good entries: total=%d entries=%d", label, search.Total, len(search.Entries))
		}
		if len(search.Catalog) != 1 || search.Catalog[0].Snapshot != "202611" ||
			search.Catalog[0].EntryCount != 3 || !search.Catalog[0].ImportedAt.Equal(sniCatalogHandlerNow) {
			t.Fatalf("%s: catalog lost last known good provenance: %+v", label, search.Catalog)
		}
		hosts := map[string]bool{}
		for _, entry := range search.Entries {
			hosts[entry.Hostname] = true
		}
		for _, want := range []string{"www.google.com", "mail.ru", "yandex.ru"} {
			if !hosts[want] {
				t.Fatalf("%s: last known good host %q missing; got %v", label, want, hosts)
			}
		}
	}

	t.Run("malformed HTTP-success payload", func(t *testing.T) {
		fixture.setFile("/data/country/ru/202611.csv.gz", sniCatalogGzipCSV(t,
			"origin,rank\nhttps://dup.example.com,1000\nhttps://dup.example.com,10000\n"))
		w, resp := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusBadGateway || resp.Error != "sni_catalog_refresh_failed" {
			t.Fatalf("status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
		}
		assertRetained(t, "malformed payload")
	})

	t.Run("explicit empty payload", func(t *testing.T) {
		fixture.setFile("/data/country/ru/202611.csv.gz", sniCatalogGzipCSV(t, "origin,rank\n"))
		w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
		}
		assertRetained(t, "empty payload")
	})

	t.Run("malformed directory listing", func(t *testing.T) {
		fixture.setFile("/data/country/ru", []byte("null"))
		w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
		}
		assertRetained(t, "malformed directory")
	})

	t.Run("oversized input", func(t *testing.T) {
		fixture.setFile("/data/country/ru", sniCatalogListing(t, "202610.csv.gz", "202611.csv.gz"))
		fixture.setFile("/data/country/ru/202611.csv.gz", sniCatalogGzipCSV(t, goodCSV))
		previous := h.sniCatalogImporter.MaxDownloadBytes
		h.sniCatalogImporter.MaxDownloadBytes = 16
		defer func() { h.sniCatalogImporter.MaxDownloadBytes = previous }()
		w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
		}
		assertRetained(t, "oversized input")
	})

	t.Run("source outage", func(t *testing.T) {
		fixture.setStatus("/data/country/ru/202611.csv.gz", http.StatusServiceUnavailable)
		defer func() { fixture.setStatus("/data/country/ru/202611.csv.gz", 0) }()
		w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
		}
		assertRetained(t, "source outage")
	})

	t.Run("stale snapshot", func(t *testing.T) {
		w, resp := performSNICatalogRefresh(t, h, `{"country":"ru","snapshot":"202609"}`)
		if w.Code != http.StatusConflict || resp.Error != "stale_snapshot" {
			t.Fatalf("status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
		}
		assertRetained(t, "stale snapshot")
	})

	t.Run("older snapshot cannot replace newer", func(t *testing.T) {
		fixture.setFile("/data/country/ru/202610.csv.gz", sniCatalogGzipCSV(t, "origin,rank\nhttps://older.example.com,1000\n"))
		w, resp := performSNICatalogRefresh(t, h, `{"country":"ru","snapshot":"202610"}`)
		if w.Code != http.StatusConflict || resp.Error != "stale_snapshot" {
			t.Fatalf("status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
		}
		assertRetained(t, "regression")
	})

	t.Run("recovery replaces the retained snapshot", func(t *testing.T) {
		fixture.setFile("/data/country/ru/202611.csv.gz", sniCatalogGzipCSV(t,
			"origin,rank\nhttps://recovered.example.com,100000\nhttps://second.example.com,1000000\n"))
		recoveredAt := sniCatalogHandlerNow.Add(time.Hour)
		h.sniCatalogImporter.Now = func() time.Time { return recoveredAt }
		w, resp := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
		if w.Code != http.StatusOK || resp.Imported != 2 {
			t.Fatalf("recovery status = %d imported = %d body = %s", w.Code, resp.Imported, w.Body.String())
		}
		_, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=10")
		if search.Total != 2 || search.Count != 2 {
			t.Fatalf("recovered search total=%d count=%d, want 2,2", search.Total, search.Count)
		}
		if search.Entries[0].Hostname != "recovered.example.com" || search.Entries[1].Hostname != "second.example.com" {
			t.Fatalf("recovered entries = %+v", search.Entries)
		}
		if search.Entries[0].Snapshot != "202611" || !search.Entries[0].ImportedAt.Equal(recoveredAt) {
			t.Fatalf("recovered provenance = %+v", search.Entries[0])
		}
		if len(search.Catalog) != 1 || search.Catalog[0].EntryCount != 2 {
			t.Fatalf("recovered catalog meta = %+v", search.Catalog)
		}
	})
}

func TestSNICatalogHandlersValidateInputsAndRoles(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{})
	h, db := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	roles := []models.UserRole{"", models.RoleUser, models.RoleSupport}
	for _, role := range roles {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			target := "/api/admin/sni-catalog/search"
			body := ""
			if method == http.MethodPost {
				target = "/api/admin/sni-catalog/refresh"
				body = `{"country":"ru"}`
			}
			req := sniCatalogRequest(method, target, body, role)
			w := httptest.NewRecorder()
			if method == http.MethodPost {
				h.SNICatalogRefreshHandler(w, req)
			} else {
				h.SNICatalogSearchHandler(w, req)
			}
			if w.Code != http.StatusForbidden {
				t.Fatalf("role %q %s status = %d, want 403", role, method, w.Code)
			}
		}
	}

	badRefreshes := []string{
		`{}`,
		`{"country":""}`,
		`{"country":"RU"}`,
		`{"country":"rus"}`,
		`{"country":"ru","snapshot":"2026-11"}`,
		`{"country":"ru","snapshot":"202613"}`,
		`not json`,
	}
	for _, body := range badRefreshes {
		w, resp := performSNICatalogRefresh(t, h, body)
		if w.Code != http.StatusBadRequest || resp.Error != "invalid_parameter" {
			t.Fatalf("refresh body %q: status = %d error = %q", body, w.Code, resp.Error)
		}
	}

	badSearches := []string{
		"/api/admin/sni-catalog/search?country=RU",
		"/api/admin/sni-catalog/search?limit=0",
		"/api/admin/sni-catalog/search?limit=201",
		"/api/admin/sni-catalog/search?limit=abc",
		"/api/admin/sni-catalog/search?q=" + strings.Repeat("a", sniCatalogMaxQueryLen+1),
	}
	for _, target := range badSearches {
		req := sniCatalogRequest(http.MethodGet, target, "", models.RoleAdmin)
		w := httptest.NewRecorder()
		h.SNICatalogSearchHandler(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("search %q status = %d, want 400", target, w.Code)
		}
	}

	// A valid request whose upstream does not exist fails as an upstream error
	// and writes nothing to the catalog.
	fixture.setStatus("/data/country/zz", http.StatusNotFound)
	w, resp := performSNICatalogRefresh(t, h, `{"country":"zz"}`)
	if w.Code != http.StatusBadGateway || resp.Error != "sni_catalog_refresh_failed" {
		t.Fatalf("unknown country refresh: status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
	}
	snapshots, err := db.GetSNICatalogSnapshots(t.Context())
	if err != nil {
		t.Fatalf("snapshots after failed refresh: %v", err)
	}
	if len(snapshots) != 0 {
		t.Fatalf("failed refresh wrote snapshots: %+v", snapshots)
	}
	entries, total, err := db.SearchSNICatalog(t.Context(), "", "", 50)
	if err != nil {
		t.Fatalf("search after failed refresh: %v", err)
	}
	if len(entries) != 0 || total != 0 {
		t.Fatalf("failed refresh wrote entries: len=%d total=%d", len(entries), total)
	}
}
