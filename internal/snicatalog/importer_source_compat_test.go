package snicatalog

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseSnapshotCSVSkipsIneligibleOrigins proves each out-of-scope origin
// shape is skipped without failing the snapshot or being rewritten: the
// eligible https rows around it are still returned and only those are stored.
func TestParseSnapshotCSVSkipsIneligibleOrigins(t *testing.T) {
	cases := []struct {
		name string
		row  string
	}{
		{"http scheme", "http://example.com,1000"},
		{"ftp scheme", "ftp://example.org,1000"},
		{"credentials", "https://user:secret@example.com,1000"},
		{"explicit port", "https://example.com:8443,1000"},
		{"https port", "https://example.com:443,1000"},
		{"path", "https://example.com/news,1000"},
		{"trailing slash", "https://example.com/,1000"},
		{"query", "https://example.com?x=1,1000"},
		{"fragment", "https://example.com#top,1000"},
		{"ipv4 literal", "https://192.0.2.10,1000"},
		{"single label", "https://localhost,1000"},
		{"leading hyphen label", "https://-bad.example.com,1000"},
		{"trailing hyphen label", "https://bad-.example.com,1000"},
		{"underscore label", "https://bad_host.example.com,1000"},
		{"double dot", "https://bad..example.com,1000"},
		{"trailing dot", "https://example.com.,1000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csvContent := "origin,rank\nhttps://kept.example,1000\n" + tc.row + "\nhttps://second.example,10000\n"
			entries, skipped, err := parseSnapshotCSV(strings.NewReader(csvContent), "ru", "202611",
				"https://example.invalid/snapshot.csv.gz", catalogFixedNow, 100)
			if err != nil {
				t.Fatalf("parse snapshot with skipped row: %v", err)
			}
			if skipped != 1 || len(entries) != 2 {
				t.Fatalf("entries = %d, skipped = %d, want 2 and 1", len(entries), skipped)
			}
			if entries[0].Hostname != "kept.example" || entries[1].Hostname != "second.example" {
				t.Fatalf("entries = %+v", entries)
			}
			if entries[0].Origin != "https://kept.example" || entries[1].Origin != "https://second.example" {
				t.Fatalf("origins were rewritten: %+v", entries)
			}
		})
	}
}

// TestParseSnapshotCSVUnsupportedRowDoesNotPoisonEligibleOrigin proves an
// http row for a host that also has an eligible https row is skipped without
// creating a duplicate or changing the stored https bucket.
func TestParseSnapshotCSVUnsupportedRowDoesNotPoisonEligibleOrigin(t *testing.T) {
	csvContent := "origin,rank\nhttp://shared.example,1000\nhttps://shared.example,10000\nhttp://shared.example,100000\n"
	entries, skipped, err := parseSnapshotCSV(strings.NewReader(csvContent), "ru", "202611",
		"https://example.invalid/snapshot.csv.gz", catalogFixedNow, 100)
	if err != nil {
		t.Fatalf("parse snapshot: %v", err)
	}
	if skipped != 2 || len(entries) != 1 {
		t.Fatalf("entries = %d, skipped = %d, want 1 and 2", len(entries), skipped)
	}
	if entries[0].Hostname != "shared.example" || entries[0].Origin != "https://shared.example" || entries[0].PopularityBucket != 10000 {
		t.Fatalf("entry = %+v", entries[0])
	}
}

// TestImporterRefreshMixedFeedSkipsUnsupportedRows proves the refresh path
// consumes a real-shape mixed country file: the eligible https row is
// returned, http rows are counted as skipped and never become entries.
func TestImporterRefreshMixedFeedSkipsUnsupportedRows(t *testing.T) {
	fixture := newCatalogFixture(t, map[string][]byte{
		"/data/country/ru":               listingJSON(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": gzipCSV(t, "origin,rank\nhttp://plain.example,1000\nhttps://eligible.example,10000\nhttp://plain.example,100000\n"),
	})
	result, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "")
	if err != nil {
		t.Fatalf("mixed-feed refresh: %v", err)
	}
	if result.Snapshot.EntryCount != 1 || result.Skipped != 2 || len(result.Entries) != 1 {
		t.Fatalf("mixed-feed result = entries %d skipped %d snapshot %+v", len(result.Entries), result.Skipped, result.Snapshot)
	}
	if result.Entries[0].Hostname != "eligible.example" || result.Entries[0].Origin != "https://eligible.example" || result.Entries[0].PopularityBucket != 10000 {
		t.Fatalf("mixed-feed entry = %+v", result.Entries[0])
	}
}

// TestImporterRefreshRowCapCountsSkippedRows proves the row cap still bounds
// the input even when the rows are skipped rather than accepted.
func TestImporterRefreshRowCapCountsSkippedRows(t *testing.T) {
	fixture := newCatalogFixture(t, map[string][]byte{
		"/data/country/ru/202611.csv.gz": gzipCSV(t, "origin,rank\nhttp://a.example,1000\nhttp://b.example,1000\nhttps://kept.example,1000\n"),
	})
	imp := catalogImporter(fixture, catalogFixedNow)
	imp.MaxRows = 2
	_, err := imp.Refresh(t.Context(), "ru", "202611")
	if !errors.Is(err, ErrMalformedSnapshot) || !strings.Contains(err.Error(), "row limit 2") {
		t.Fatalf("error = %v, want row limit refusal", err)
	}
}

// TestImporterRefreshRefusesRedirects proves an upstream redirect is refused
// before the destination is fetched, for both the directory listing and the
// snapshot download, so provenance cannot silently change source.
func TestImporterRefreshRefusesRedirects(t *testing.T) {
	var targetHits int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&targetHits, 1)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(gzipCSV(t, "origin,rank\nhttps://redirected.example,1000\n"))
	}))
	defer target.Close()

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()

	cases := []struct {
		name     string
		snapshot string
	}{
		{"snapshot download", "202611"},
		{"directory listing", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imp := NewImporter()
			imp.RawBaseURL = redirect.URL
			imp.ContentsBaseURL = redirect.URL
			imp.Now = func() time.Time { return catalogFixedNow }
			_, err := imp.Refresh(t.Context(), "ru", tc.snapshot)
			if err == nil || !errors.Is(err, errRedirectRefused) {
				t.Fatalf("error = %v, want redirect refusal", err)
			}
			if got := atomic.LoadInt64(&targetHits); got != 0 {
				t.Fatalf("redirect destination was fetched %d time(s)", got)
			}
		})
	}
}

// TestImporterRefreshRefusesRedirectsWithCallerClient proves a caller-supplied
// http.Client without its own CheckRedirect still refuses redirects.
func TestImporterRefreshRefusesRedirectsWithCallerClient(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gzipCSV(t, "origin,rank\nhttps://redirected.example,1000\n"))
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()

	imp := NewImporter()
	imp.Client = &http.Client{Timeout: 5 * time.Second}
	imp.RawBaseURL = redirect.URL
	imp.ContentsBaseURL = redirect.URL
	imp.Now = func() time.Time { return catalogFixedNow }
	_, err := imp.Refresh(t.Context(), "ru", "202611")
	if err == nil || !errors.Is(err, errRedirectRefused) {
		t.Fatalf("error = %v, want redirect refusal", err)
	}
}
