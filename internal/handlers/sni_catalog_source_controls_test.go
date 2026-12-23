package handlers

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// TestSNICatalogRefreshMixedSourceSkipsUnsupportedRows proves that a
// structurally valid country file containing ordinary http origins still
// refreshes: only the eligible https origin is stored and searchable, every
// unsupported row is skipped and counted, and an eligible row is never
// rewritten to https from an http row.
func TestSNICatalogRefreshMixedSourceSkipsUnsupportedRows(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru": sniCatalogListing(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t,
			"origin,rank\n"+
				"http://plain.example,1000\n"+
				"https://eligible.example,1000\n"+
				"http://plain.example,10000\n"+
				"http://only-http.example,100000\n"),
	})
	h, db := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	w, refresh := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("mixed-source refresh status = %d, body = %s", w.Code, w.Body.String())
	}
	if refresh.Country != "ru" || refresh.Snapshot != "202611" || refresh.Imported != 1 || refresh.Skipped != 3 {
		t.Fatalf("mixed-source refresh response = %+v", refresh)
	}

	_, all := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=10")
	if all.Count != 1 || all.Total != 1 || len(all.Entries) != 1 {
		t.Fatalf("mixed-source search counts = count %d total %d entries %d", all.Count, all.Total, len(all.Entries))
	}
	entry := all.Entries[0]
	if entry.Hostname != "eligible.example" || entry.Origin != "https://eligible.example" || entry.PopularityBucket != 1000 {
		t.Fatalf("mixed-source search entry = %+v", entry)
	}
	if len(all.Catalog) != 1 || all.Catalog[0].EntryCount != 1 {
		t.Fatalf("mixed-source catalog meta = %+v", all.Catalog)
	}

	// The unsupported http origins were never stored under any spelling.
	for _, host := range []string{"plain.example", "only-http.example"} {
		_, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?q="+host)
		if search.Total != 0 || len(search.Entries) != 0 {
			t.Fatalf("unsupported origin %q is searchable: %+v", host, search.Entries)
		}
	}
	durable, total, err := db.SearchSNICatalog(t.Context(), "", "", 50)
	if err != nil {
		t.Fatalf("durable search: %v", err)
	}
	if total != 1 || len(durable) != 1 || durable[0].Hostname != "eligible.example" || durable[0].Origin != "https://eligible.example" {
		t.Fatalf("durable rows after mixed-source refresh = total %d entries %+v", total, durable)
	}

	// The existing refusal path still refuses: a file whose only rows are
	// unsupported has zero accepted origins, so the refresh fails and the last
	// known good snapshot stays searchable.
	fixture.setFile("/data/country/ru/202611.csv.gz", sniCatalogGzipCSV(t,
		"origin,rank\nhttp://plain.example,1000\nhttp://only-http.example,10000\n"))
	w, resp := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusBadGateway || resp.Error != "sni_catalog_refresh_failed" {
		t.Fatalf("only-unsupported refresh status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
	}
	_, retained := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=10")
	if retained.Total != 1 || len(retained.Entries) != 1 || retained.Entries[0].Hostname != "eligible.example" {
		t.Fatalf("retained rows after refused refresh = %+v", retained.Entries)
	}
	if len(retained.Catalog) != 1 || retained.Catalog[0].Snapshot != "202611" || retained.Catalog[0].EntryCount != 1 {
		t.Fatalf("retained catalog meta = %+v", retained.Catalog)
	}
}

// TestSNICatalogRefreshDisabledByDefault proves the source is off until the
// owner enables it: with the shipped default an Admin refresh neither fetches
// from the upstream nor writes rows, while search over retained rows still
// works. The enabled fixture proves the same path works once turned on.
func TestSNICatalogRefreshDisabledByDefault(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://gated.example,1000\n"),
	})
	h, db := setupSNICatalogHandlersWithSwitch(t, fixture, sniCatalogHandlerNow, false)

	w, resp := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusForbidden || resp.Error != "sni_catalog_disabled" {
		t.Fatalf("disabled refresh status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
	}
	if got := fixture.requests(); got != 0 {
		t.Fatalf("disabled refresh contacted the upstream %d time(s)", got)
	}
	snapshots, err := db.GetSNICatalogSnapshots(t.Context())
	if err != nil {
		t.Fatalf("snapshots after disabled refresh: %v", err)
	}
	if len(snapshots) != 0 {
		t.Fatalf("disabled refresh wrote snapshots: %+v", snapshots)
	}
	entries, total, err := db.SearchSNICatalog(t.Context(), "", "", 50)
	if err != nil {
		t.Fatalf("search after disabled refresh: %v", err)
	}
	if len(entries) != 0 || total != 0 {
		t.Fatalf("disabled refresh wrote entries: len=%d total=%d", len(entries), total)
	}
	// Search stays available while the refresh source is off.
	if w, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru"); w.Code != http.StatusOK || search.Count != 0 {
		t.Fatalf("search while refresh disabled: status = %d count = %d body = %s", w.Code, search.Count, w.Body.String())
	}

	// The enabled fixture proves the same request path works once the owner
	// turns the source on.
	enabled, enabledDB := setupSNICatalogHandlersWithSwitch(t, fixture, sniCatalogHandlerNow, true)
	w, resp = performSNICatalogRefresh(t, enabled, `{"country":"ru"}`)
	if w.Code != http.StatusOK || resp.Imported != 1 {
		t.Fatalf("enabled refresh status = %d imported = %d body = %s", w.Code, resp.Imported, w.Body.String())
	}
	if got := fixture.requests(); got != 2 {
		t.Fatalf("enabled refresh upstream requests = %d, want 2 (listing + snapshot)", got)
	}
	_, search := performSNICatalogSearch(t, enabled, "/api/admin/sni-catalog/search?q=gated")
	if search.Total != 1 || len(search.Entries) != 1 || search.Entries[0].Hostname != "gated.example" {
		t.Fatalf("enabled search = %+v", search.Entries)
	}
	enabledSnapshots, err := enabledDB.GetSNICatalogSnapshots(t.Context())
	if err != nil || len(enabledSnapshots) != 1 {
		t.Fatalf("enabled refresh snapshots = %+v, err = %v", enabledSnapshots, err)
	}
}

// TestSNICatalogRefreshPublishedBucketsRoundTripsThroughStorage proves a
// representative real-shape country file with the extra published popularity
// buckets still refreshes: every bucket from the provider vocabulary is stored
// unchanged in SQLite and returned through search, ordinary http rows are
// skipped and never promoted, and an unpublished bucket still fails closed
// while the last known good catalog stays searchable.
func TestSNICatalogRefreshPublishedBucketsRoundTripsThroughStorage(t *testing.T) {
	const path = "/data/country/ru/202611.csv.gz"
	const csv = "origin,rank\n" +
		"http://plain-a.example,5000\n" +
		"https://bin-1000.example,1000\n" +
		"http://plain-b.example,50000\n" +
		"https://bin-5000.example,5000\n" +
		"https://bin-10000.example,10000\n" +
		"https://bin-50000.example,50000\n" +
		"https://bin-100000.example,100000\n" +
		"https://bin-500000.example,500000\n" +
		"https://bin-1000000.example,1000000\n"
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru": sniCatalogListing(t, "202611.csv.gz"),
		path:               sniCatalogGzipCSV(t, csv),
	})
	h, db := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	w, refresh := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("published-bucket refresh status = %d, body = %s", w.Code, w.Body.String())
	}
	if refresh.Country != "ru" || refresh.Snapshot != "202611" || refresh.Imported != 7 || refresh.Skipped != 2 {
		t.Fatalf("published-bucket refresh response = %+v", refresh)
	}
	for _, value := range []string{"1000", "5000", "10000", "50000", "100000", "500000", "1000000"} {
		if !strings.Contains(refresh.BucketNote, value) {
			t.Fatalf("bucket_note %q does not document published bucket %s", refresh.BucketNote, value)
		}
	}
	wantSource := fixture.server.URL + path

	wantHosts := []string{
		"bin-1000.example", "bin-5000.example", "bin-10000.example", "bin-50000.example",
		"bin-100000.example", "bin-500000.example", "bin-1000000.example",
	}
	wantBuckets := []int{1000, 5000, 10000, 50000, 100000, 500000, 1000000}

	_, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=20")
	if search.Count != 7 || search.Total != 7 || len(search.Entries) != 7 {
		t.Fatalf("published-bucket search counts = count %d total %d entries %d", search.Count, search.Total, len(search.Entries))
	}
	for i, entry := range search.Entries {
		if entry.Hostname != wantHosts[i] || entry.Origin != "https://"+wantHosts[i] {
			t.Fatalf("search entry %d = %+v, want host %q", i, entry, wantHosts[i])
		}
		if entry.PopularityBucket != wantBuckets[i] {
			t.Fatalf("search entry %d bucket = %d, want exact %d", i, entry.PopularityBucket, wantBuckets[i])
		}
		if entry.Country != "ru" || entry.Snapshot != "202611" || entry.SourceURL != wantSource || !entry.ImportedAt.Equal(sniCatalogHandlerNow) {
			t.Fatalf("search entry %d provenance = %+v", i, entry)
		}
	}

	durable, total, err := db.SearchSNICatalog(t.Context(), "", "ru", 50)
	if err != nil {
		t.Fatalf("durable search: %v", err)
	}
	if total != 7 || len(durable) != 7 {
		t.Fatalf("durable rows after published-bucket refresh = total %d entries %d", total, len(durable))
	}
	for i, entry := range durable {
		if entry.Hostname != wantHosts[i] || entry.PopularityBucket != wantBuckets[i] {
			t.Fatalf("durable entry %d = %+v, want host %q bucket %d", i, entry, wantHosts[i], wantBuckets[i])
		}
	}

	for _, host := range []string{"plain-a.example", "plain-b.example"} {
		_, skippedSearch := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?q="+host)
		if skippedSearch.Total != 0 || len(skippedSearch.Entries) != 0 {
			t.Fatalf("skipped http origin %q is searchable: %+v", host, skippedSearch.Entries)
		}
	}

	// An unpublished bucket is still rejected and the previous catalog stays
	// searchable unchanged.
	fixture.setFile(path, sniCatalogGzipCSV(t, "origin,rank\nhttps://bad.example,12345\nhttps://good.example,1000\n"))
	w, resp := performSNICatalogRefresh(t, h, `{"country":"ru"}`)
	if w.Code != http.StatusBadGateway || resp.Error != "sni_catalog_refresh_failed" ||
		!strings.Contains(resp.Detail, `unsupported popularity bucket "12345"`) {
		t.Fatalf("unknown bucket refresh status = %d error = %q detail = %q", w.Code, resp.Error, resp.Detail)
	}
	_, retained := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru&limit=20")
	if retained.Total != 7 || len(retained.Entries) != 7 || retained.Entries[0].Hostname != wantHosts[0] ||
		retained.Entries[0].PopularityBucket != wantBuckets[0] {
		t.Fatalf("retained catalog after unknown bucket = total %d entries %+v", retained.Total, retained.Entries)
	}
	if len(retained.Catalog) != 1 || retained.Catalog[0].EntryCount != 7 {
		t.Fatalf("retained catalog meta after unknown bucket = %+v", retained.Catalog)
	}
}

// TestSNICatalogSearchFreshnessSharesOneControlledClock proves the seeded
// snapshot month and the freshness evaluation use the same test clock, so the
// fresh positive never expires against the wall clock, and that the stale
// boundary is deterministic.
func TestSNICatalogSearchFreshnessSharesOneControlledClock(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://fresh.example,1000\n"),
	})
	h, _ := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)
	if w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`); w.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body = %s", w.Code, w.Body.String())
	}

	cases := []struct {
		name      string
		evaluated time.Time
		wantStale bool
	}{
		{"fresh at the fixture clock", sniCatalogHandlerNow, false},
		{"fresh before the boundary", time.Date(2027, 1, 14, 23, 59, 59, 0, time.UTC), false},
		{"stale at the boundary", time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.sniCatalogNow = func() time.Time { return tc.evaluated }
			_, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?country=ru")
			if len(search.Catalog) != 1 {
				t.Fatalf("catalog meta = %+v", search.Catalog)
			}
			meta := search.Catalog[0]
			if meta.Snapshot != "202611" || meta.Stale != tc.wantStale {
				t.Fatalf("at %s: snapshot = %q stale = %v, want stale %v", tc.evaluated, meta.Snapshot, meta.Stale, tc.wantStale)
			}
		})
	}
}

// TestSNICatalogConfiguredUpstreamBaseDrivesTheDownloadPath proves the
// SNI_CATALOG_UPSTREAM_BASE_URL seam the hosted Lifecycle E2E uses to exercise
// the real download path without third-party network access: with the base set,
// the handler's default importer lists and downloads only from that base and
// stores its provenance, while an empty value keeps the pinned public upstream.
// The fixture serves the current UTC month because the fallback importer keeps
// the production wall clock, so a fixed month would expire at its freshness
// boundary and fail this required regression.
func TestSNICatalogConfiguredUpstreamBaseDrivesTheDownloadPath(t *testing.T) {
	month := time.Now().UTC().Format("200601")
	snapshotPath := "/data/country/us/" + month + ".csv.gz"
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/us": sniCatalogListing(t, month+".csv.gz"),
		snapshotPath: sniCatalogGzipCSV(t,
			"origin,rank\n"+
				"https://fixture-refresh.example,5000\n"+
				"http://plain.example,1000\n"),
	})
	h, db, cfg := setupTestHandlers(t)
	cfg.SNICatalogRefreshEnabled = true
	cfg.SNICatalogUpstreamBaseURL = fixture.server.URL
	// Leave the handler's own importer unset so the refresh takes the
	// configured-default path under test.
	h.sniCatalogImporter = nil
	h.sniCatalogNow = func() time.Time { return sniCatalogHandlerNow }

	// The importer NewHandlers wires keeps the public upstream when the
	// override is absent, and adopts the override when it is set.
	if got := newSNICatalogImporter(&config.Config{}); got.RawBaseURL != snicatalog.DefaultRawBaseURL || got.ContentsBaseURL != snicatalog.DefaultContentsBaseURL {
		t.Fatalf("default importer bases = %q / %q, want the pinned public upstream", got.RawBaseURL, got.ContentsBaseURL)
	}
	wired := NewHandlers(Dependencies{Config: cfg, DB: db})
	if wired.sniCatalogImporter == nil ||
		wired.sniCatalogImporter.RawBaseURL != fixture.server.URL ||
		wired.sniCatalogImporter.ContentsBaseURL != fixture.server.URL {
		t.Fatalf("NewHandlers importer did not adopt the configured base: %+v", wired.sniCatalogImporter)
	}

	w, refresh := performSNICatalogRefresh(t, h, `{"country":"us"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", w.Code, w.Body.String())
	}
	wantSource := fixture.server.URL + snapshotPath
	if refresh.SourceURL != wantSource || refresh.Snapshot != month ||
		refresh.Imported != 1 || refresh.Skipped != 1 || !refresh.ReferenceOnly {
		t.Fatalf("refresh response = %+v, want source %q, snapshot %s, one imported, one skipped, reference only", refresh, wantSource, month)
	}
	if got := fixture.requests(); got != 2 {
		t.Fatalf("configured upstream received %d requests, want the directory listing and the snapshot file (2)", got)
	}
	entries, total, err := db.SearchSNICatalog(t.Context(), "fixture-refresh.example", "", 10)
	if err != nil || total != 1 || len(entries) != 1 ||
		entries[0].Country != "us" || entries[0].Snapshot != month || entries[0].PopularityBucket != 5000 {
		t.Fatalf("stored refresh entries = %+v total=%d err=%v", entries, total, err)
	}
	snapshots, err := db.GetSNICatalogSnapshots(t.Context())
	if err != nil || len(snapshots) != 1 || snapshots[0].Snapshot != month || snapshots[0].SourceURL != wantSource {
		t.Fatalf("stored snapshots = %+v err=%v", snapshots, err)
	}
}

// TestSNICatalogConfiguredFallbackHonorsImporterFreshnessBoundary proves the
// configured upstream path keeps the real stale-snapshot guard instead of
// ignoring freshness: the importer the handler fallback constructs accepts the
// November 2026 fixture one second before 2027-01-15T00:00:00Z and refuses it
// at that boundary, the same constructor's default wall clock accepts the
// current UTC month at the current date, and a configured handler whose only
// listed snapshot is stale answers 409 stale_snapshot before downloading or
// storing anything.
func TestSNICatalogConfiguredFallbackHonorsImporterFreshnessBoundary(t *testing.T) {
	const fixedMonth = "202611"
	month := time.Now().UTC().Format("200601")
	files := map[string][]byte{
		"/data/country/us":                           sniCatalogListing(t, fixedMonth+".csv.gz"),
		"/data/country/us/" + fixedMonth + ".csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://boundary.example,5000\n"),
	}
	if month != fixedMonth {
		files["/data/country/us/"+month+".csv.gz"] = sniCatalogGzipCSV(t, "origin,rank\nhttps://boundary.example,5000\n")
	}
	fixture := newSNICatalogFixtureServer(t, files)
	cfg := &config.Config{SNICatalogUpstreamBaseURL: fixture.server.URL}

	cases := []struct {
		name    string
		now     time.Time
		wantErr error
	}{
		{"fresh before the boundary", time.Date(2027, 1, 14, 23, 59, 59, 0, time.UTC), nil},
		{"refused at the boundary", time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), snicatalog.ErrStaleSnapshot},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imp := newSNICatalogImporter(cfg)
			imp.Now = func() time.Time { return tc.now }
			result, err := imp.Refresh(t.Context(), "us", fixedMonth)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || result != nil {
					t.Fatalf("Refresh at %s = result %+v err %v, want %v", tc.now, result, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Refresh at %s error = %v", tc.now, err)
			}
			if result.Snapshot.Snapshot != fixedMonth || len(result.Entries) != 1 || result.Entries[0].Hostname != "boundary.example" {
				t.Fatalf("Refresh at %s result = %+v", tc.now, result)
			}
		})
	}

	// The same constructor with its default wall clock accepts the current UTC
	// month at the current date.
	current := newSNICatalogImporter(cfg)
	if current.Now == nil {
		t.Fatal("configured fallback importer has no default clock")
	}
	result, err := current.Refresh(t.Context(), "us", month)
	if err != nil {
		t.Fatalf("current-month refresh %s error = %v", month, err)
	}
	if result.Snapshot.Snapshot != month || len(result.Entries) != 1 || result.Entries[0].Hostname != "boundary.example" {
		t.Fatalf("current-month refresh = %+v", result)
	}

	// A configured handler whose fallback sees only a snapshot that is stale
	// at every date after 2020-03-15 refuses before the gzip download and
	// stores nothing.
	staleFixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/us":               sniCatalogListing(t, "202001.csv.gz"),
		"/data/country/us/202001.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://stale.example,5000\n"),
	})
	h, db, staleCfg := setupTestHandlers(t)
	staleCfg.SNICatalogRefreshEnabled = true
	staleCfg.SNICatalogUpstreamBaseURL = staleFixture.server.URL
	h.sniCatalogImporter = nil
	h.sniCatalogNow = func() time.Time { return sniCatalogHandlerNow }
	w, resp := performSNICatalogRefresh(t, h, `{"country":"us"}`)
	if w.Code != http.StatusConflict || resp.Error != "stale_snapshot" {
		t.Fatalf("stale fallback refresh status = %d error = %q body = %s", w.Code, resp.Error, w.Body.String())
	}
	if got := staleFixture.requests(); got != 1 {
		t.Fatalf("stale fallback refresh requests = %d, want only the directory listing", got)
	}
	entries, total, err := db.SearchSNICatalog(t.Context(), "", "", 50)
	if err != nil || total != 0 || len(entries) != 0 {
		t.Fatalf("stale fallback refresh stored entries = %+v total=%d err=%v", entries, total, err)
	}
	if snapshots, err := db.GetSNICatalogSnapshots(t.Context()); err != nil || len(snapshots) != 0 {
		t.Fatalf("stale fallback refresh stored snapshots = %+v err=%v", snapshots, err)
	}
}
