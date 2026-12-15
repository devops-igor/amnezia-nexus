package snicatalog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var catalogFixedNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type fixtureRequest struct {
	path  string
	query string
}

type catalogFixture struct {
	mu       sync.Mutex
	files    map[string][]byte
	status   map[string]int
	requests []fixtureRequest
	server   *httptest.Server
}

func newCatalogFixture(t *testing.T, files map[string][]byte) *catalogFixture {
	t.Helper()
	f := &catalogFixture{files: files, status: map[string]int{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *catalogFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, fixtureRequest{path: r.URL.Path, query: r.URL.RawQuery})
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
}

func (f *catalogFixture) requestsCopy() []fixtureRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fixtureRequest(nil), f.requests...)
}

func catalogImporter(f *catalogFixture, now time.Time) *Importer {
	imp := NewImporter()
	imp.RawBaseURL = f.server.URL
	imp.ContentsBaseURL = f.server.URL
	imp.Now = func() time.Time { return now }
	return imp
}

func gzipCSV(t *testing.T, content string) []byte {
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

func listingJSON(t *testing.T, names ...string) []byte {
	t.Helper()
	type entry struct {
		Name string `json:"name"`
		Size int    `json:"size"`
	}
	entries := make([]entry, 0, len(names))
	for _, name := range names {
		entries = append(entries, entry{Name: name, Size: 1024})
	}
	body, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal listing: %v", err)
	}
	return body
}

func TestImporterRefreshPreservesProvenanceAndBuckets(t *testing.T) {
	csvContent := "origin,rank\n" +
		"https://www.Example.COM,1000\n" +
		"https://ameblo.jp,5000\n" +
		"https://ten-thousand.example,10000\n" +
		"https://cdn.example.org,50000\n" +
		"https://fifty-thousand.example,100000\n" +
		"https://five-hundred-thousand.example,500000\n" +
		"https://deep.sub.example.net,1000000\n"
	fixture := newCatalogFixture(t, map[string][]byte{
		"/data/country/ru":               listingJSON(t, "202609.csv.gz", "202610.csv.gz", "202611.csv.gz", "README.txt"),
		"/data/country/ru/202611.csv.gz": gzipCSV(t, csvContent),
		"/data/country/ru/202610.csv.gz": gzipCSV(t, "origin,rank\nhttps://old.example.com,1000\n"),
		"/data/country/ru/202609.csv.gz": gzipCSV(t, "origin,rank\nhttps://older.example.com,1000\n"),
	})

	result, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "")
	if err != nil {
		t.Fatalf("refresh latest snapshot: %v", err)
	}
	if result.Snapshot.Country != "ru" || result.Snapshot.Snapshot != "202611" || result.Snapshot.EntryCount != 7 {
		t.Fatalf("snapshot provenance = %+v", result.Snapshot)
	}
	if !result.Snapshot.ImportedAt.Equal(catalogFixedNow) {
		t.Fatalf("imported_at = %s, want %s", result.Snapshot.ImportedAt, catalogFixedNow)
	}
	wantSource := fixture.server.URL + "/data/country/ru/202611.csv.gz"
	if result.Snapshot.SourceURL != wantSource {
		t.Fatalf("source_url = %q, want %q", result.Snapshot.SourceURL, wantSource)
	}

	wantHosts := []string{"www.example.com", "ameblo.jp", "ten-thousand.example", "cdn.example.org", "fifty-thousand.example", "five-hundred-thousand.example", "deep.sub.example.net"}
	wantBuckets := []int{1000, 5000, 10000, 50000, 100000, 500000, 1000000}
	if len(result.Entries) != len(wantHosts) {
		t.Fatalf("entries = %d, want %d", len(result.Entries), len(wantHosts))
	}
	for i, entry := range result.Entries {
		if entry.Hostname != wantHosts[i] {
			t.Fatalf("entry %d hostname = %q, want %q", i, entry.Hostname, wantHosts[i])
		}
		if entry.Origin != "https://"+wantHosts[i] {
			t.Fatalf("entry %d origin = %q", i, entry.Origin)
		}
		if entry.PopularityBucket != wantBuckets[i] {
			t.Fatalf("entry %d bucket = %d, want %d", i, entry.PopularityBucket, wantBuckets[i])
		}
		if entry.Country != "ru" || entry.Snapshot != "202611" || entry.SourceURL != wantSource || !entry.ImportedAt.Equal(catalogFixedNow) {
			t.Fatalf("entry %d provenance = %+v", i, entry)
		}
	}

	requests := fixture.requestsCopy()
	if len(requests) != 2 {
		t.Fatalf("requests = %+v, want directory listing plus one snapshot", requests)
	}
	if requests[0].path != "/data/country/ru" || requests[0].query != "ref=main" {
		t.Fatalf("first request = %+v, want country directory listing", requests[0])
	}
	if requests[1].path != "/data/country/ru/202611.csv.gz" {
		t.Fatalf("second request = %+v, want latest snapshot file", requests[1])
	}
}

func TestImporterRefreshExplicitSnapshotSkipsDirectoryListing(t *testing.T) {
	fixture := newCatalogFixture(t, map[string][]byte{
		"/data/country/ru/202610.csv.gz": gzipCSV(t, "origin,rank\nhttps://explicit.example.com,10000\n"),
	})
	result, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "202610")
	if err != nil {
		t.Fatalf("refresh explicit snapshot: %v", err)
	}
	if result.Snapshot.Snapshot != "202610" || len(result.Entries) != 1 || result.Entries[0].Hostname != "explicit.example.com" {
		t.Fatalf("result = %+v", result)
	}
	requests := fixture.requestsCopy()
	if len(requests) != 1 || requests[0].path != "/data/country/ru/202610.csv.gz" {
		t.Fatalf("requests = %+v, want only the explicit snapshot file", requests)
	}
}

func TestImporterRefreshRejectsInvalidAndStaleArgumentsBeforeNetwork(t *testing.T) {
	fixture := newCatalogFixture(t, map[string][]byte{})
	imp := catalogImporter(fixture, catalogFixedNow)

	cases := []struct {
		name     string
		country  string
		snapshot string
		want     error
	}{
		{"uppercase country", "RU", "202611", ErrInvalidCountry},
		{"long country", "rus", "202611", ErrInvalidCountry},
		{"empty country", "", "202611", ErrInvalidCountry},
		{"bad snapshot format", "ru", "2026-11", ErrInvalidSnapshot},
		{"bad snapshot month", "ru", "202613", ErrInvalidSnapshot},
		{"future snapshot", "ru", "202612", ErrInvalidSnapshot},
		{"stale snapshot", "ru", "202609", ErrStaleSnapshot},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := imp.Refresh(t.Context(), tc.country, tc.snapshot)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
	if reqs := fixture.requestsCopy(); len(reqs) != 0 {
		t.Fatalf("invalid arguments reached the network: %+v", reqs)
	}
}

func TestParseSnapshotCSVRejectsMalformedSnapshots(t *testing.T) {
	cases := []struct {
		name string
		csv  string
	}{
		{"missing header", ""},
		{"wrong header", "host,position\nhttps://example.com,1000\n"},
		{"header only", "origin,rank\n"},
		{"too many columns", "origin,rank\nhttps://example.com,1000,extra\n"},
		{"too few columns", "origin,rank\nhttps://example.com\n"},
		{"empty origin", "origin,rank\n,1000\n"},
		{"origin without scheme", "origin,rank\nexample.com,1000\n"},
		{"unsupported bucket", "origin,rank\nhttps://example.com,12345\n"},
		{"non-numeric bucket", "origin,rank\nhttps://example.com,top\n"},
		{"empty bucket", "origin,rank\nhttps://example.com,\n"},
		{"unsupported bucket on an ineligible row", "origin,rank\nhttps://example.com,1000\nhttp://other.example,12345\n"},
		{"only unsupported origins", "origin,rank\nhttp://example.com,1000\nftp://example.org,10000\n"},
		{"exact duplicate", "origin,rank\nhttps://example.com,1000\nhttps://example.com,10000\n"},
		{"normalized duplicate", "origin,rank\nhttps://Example.COM,1000\n https://example.com ,10000\n"},
		{"duplicate with an ineligible row between", "origin,rank\nhttps://example.com,1000\nhttp://other.example,1000\nhttps://example.com,10000\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseSnapshotCSV(strings.NewReader(tc.csv), "ru", "202611", "https://example.invalid/snapshot.csv.gz", catalogFixedNow, 100)
			if !errors.Is(err, ErrMalformedSnapshot) {
				t.Fatalf("error = %v, want ErrMalformedSnapshot", err)
			}
		})
	}
}

func TestParseSnapshotCSVAcceptsBOMHeader(t *testing.T) {
	csvContent := "\ufefforigin,rank\nhttps://www.example.com,1000\n"
	entries, skipped, err := parseSnapshotCSV(strings.NewReader(csvContent), "ru", "202611", "https://example.invalid/snapshot.csv.gz", catalogFixedNow, 100)
	if err != nil {
		t.Fatalf("parse BOM snapshot: %v", err)
	}
	if len(entries) != 1 || entries[0].Hostname != "www.example.com" || entries[0].PopularityBucket != 1000 || skipped != 0 {
		t.Fatalf("entries = %+v, skipped = %d", entries, skipped)
	}
}

func TestImporterRefreshHandlesMalformedSnapshotThroughFetch(t *testing.T) {
	fixture := newCatalogFixture(t, map[string][]byte{
		"/data/country/ru/202611.csv.gz": gzipCSV(t, "origin,rank\nhttps://good.example.com,1000\nhttps://good.example.com,10000\n"),
	})
	_, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "202611")
	if !errors.Is(err, ErrMalformedSnapshot) {
		t.Fatalf("error = %v, want ErrMalformedSnapshot", err)
	}
	if !strings.Contains(err.Error(), "duplicate origin") {
		t.Fatalf("error = %v, want duplicate origin detail", err)
	}
}

func TestImporterRefreshEnforcesSizeAndRowCaps(t *testing.T) {
	csvContent := "origin,rank\nhttps://one.example.com,1000\nhttps://two.example.com,10000\nhttps://three.example.com,100000\n"

	t.Run("compressed download cap", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{
			"/data/country/ru/202611.csv.gz": gzipCSV(t, csvContent),
		})
		imp := catalogImporter(fixture, catalogFixedNow)
		imp.MaxDownloadBytes = 16
		_, err := imp.Refresh(t.Context(), "ru", "202611")
		if !errors.Is(err, ErrMalformedSnapshot) || !strings.Contains(err.Error(), "size cap") {
			t.Fatalf("error = %v, want size cap refusal", err)
		}
	})

	t.Run("decompressed cap", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{
			"/data/country/ru/202611.csv.gz": gzipCSV(t, csvContent),
		})
		imp := catalogImporter(fixture, catalogFixedNow)
		imp.MaxUncompressedBytes = 32
		_, err := imp.Refresh(t.Context(), "ru", "202611")
		if !errors.Is(err, ErrMalformedSnapshot) || !strings.Contains(err.Error(), "size cap") {
			t.Fatalf("error = %v, want decompressed size cap refusal", err)
		}
	})

	t.Run("row cap", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{
			"/data/country/ru/202611.csv.gz": gzipCSV(t, csvContent),
		})
		imp := catalogImporter(fixture, catalogFixedNow)
		imp.MaxRows = 2
		_, err := imp.Refresh(t.Context(), "ru", "202611")
		if !errors.Is(err, ErrMalformedSnapshot) || !strings.Contains(err.Error(), "row limit 2") {
			t.Fatalf("error = %v, want row limit refusal", err)
		}
	})

	t.Run("directory cap", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{
			"/data/country/ru": listingJSON(t, "202611.csv.gz"),
		})
		imp := catalogImporter(fixture, catalogFixedNow)
		imp.MaxDirectoryBytes = 8
		_, err := imp.Refresh(t.Context(), "ru", "")
		if !errors.Is(err, ErrMalformedSnapshot) || !strings.Contains(err.Error(), "size cap") {
			t.Fatalf("error = %v, want directory size cap refusal", err)
		}
	})
}

func TestImporterRefreshRejectsMalformedDirectoryListing(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"null listing", []byte("null")},
		{"object instead of list", []byte(`{"name":"202611.csv.gz"}`)},
		{"empty list", []byte(`[]`)},
		{"not json", []byte("not json")},
		{"entry without name", []byte(`[{"size":1024}]`)},
		{"unexpected snapshot filename", []byte(`[{"name":"latest.csv.gz"}]`)},
		{"invalid snapshot month", []byte(`[{"name":"202613.csv.gz"}]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCatalogFixture(t, map[string][]byte{"/data/country/ru": tc.body})
			_, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "")
			if !errors.Is(err, ErrMalformedSnapshot) {
				t.Fatalf("error = %v, want ErrMalformedSnapshot", err)
			}
		})
	}
}

func TestImporterRefreshSourceOutageAndTimeoutAreErrors(t *testing.T) {
	t.Run("snapshot not found", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{})
		_, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "202611")
		if err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("error = %v, want HTTP 404 failure", err)
		}
	})

	t.Run("directory upstream failure", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{})
		fixture.status["/data/country/ru"] = http.StatusServiceUnavailable
		_, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "")
		if err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("error = %v, want HTTP 503 failure", err)
		}
	})

	t.Run("not gzip", func(t *testing.T) {
		fixture := newCatalogFixture(t, map[string][]byte{
			"/data/country/ru/202611.csv.gz": []byte("origin,rank\nhttps://example.com,1000\n"),
		})
		_, err := catalogImporter(fixture, catalogFixedNow).Refresh(t.Context(), "ru", "202611")
		if !errors.Is(err, ErrMalformedSnapshot) {
			t.Fatalf("error = %v, want ErrMalformedSnapshot for non-gzip body", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer slow.Close()
		defer close(release)

		imp := NewImporter()
		imp.RawBaseURL = slow.URL
		imp.ContentsBaseURL = slow.URL
		imp.Now = func() time.Time { return catalogFixedNow }
		imp.Client = &http.Client{Timeout: 50 * time.Millisecond}

		start := time.Now()
		_, err := imp.Refresh(t.Context(), "ru", "202611")
		if err == nil {
			t.Fatal("timeout refresh succeeded, want error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("timeout took %s, want bounded failure", elapsed)
		}
	})
}

func TestSnapshotStaleBoundaries(t *testing.T) {
	cases := []struct {
		name     string
		snapshot string
		now      time.Time
		want     bool
	}{
		{"latest snapshot in release month", "202611", time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), false},
		{"latest snapshot before stale boundary", "202611", time.Date(2027, 1, 14, 23, 59, 59, 0, time.UTC), false},
		{"latest snapshot at stale boundary", "202611", time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), true},
		{"december snapshot boundary", "202612", time.Date(2027, 2, 14, 12, 0, 0, 0, time.UTC), false},
		{"december snapshot stale", "202612", time.Date(2027, 2, 15, 0, 0, 0, 0, time.UTC), true},
		{"invalid snapshot is stale", "not-a-month", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SnapshotStale(tc.snapshot, tc.now); got != tc.want {
				t.Fatalf("SnapshotStale(%q, %s) = %v, want %v", tc.snapshot, tc.now, got, tc.want)
			}
		})
	}
}

// TestPopularityBucketVocabularyMatchesBucketNote proves the admitted bucket
// set is exactly the seven values published in the supported November 2026
// CrUX country files and that BucketNote renders that same set from one
// definition, so the documented and admitted values cannot drift apart.
func TestPopularityBucketVocabularyMatchesBucketNote(t *testing.T) {
	want := []int{1000, 5000, 10000, 50000, 100000, 500000, 1000000}
	if len(popularityBuckets) != len(want) {
		t.Fatalf("popularityBuckets = %v, want %v", popularityBuckets, want)
	}
	for i, bucket := range want {
		if popularityBuckets[i] != bucket {
			t.Fatalf("popularityBuckets[%d] = %d, want %d", i, popularityBuckets[i], bucket)
		}
		got, err := parsePopularityBucket(strconv.Itoa(bucket))
		if err != nil || got != bucket {
			t.Fatalf("parsePopularityBucket(%d) = %d, %v; want exact bucket", bucket, got, err)
		}
	}
	wantNote := "popularity_bucket is a CrUX popularity bucket (1000, 5000, 10000, 50000, 100000, 500000, 1000000), not an exact rank."
	if BucketNote != wantNote {
		t.Fatalf("BucketNote = %q, want %q", BucketNote, wantNote)
	}
	for _, raw := range []string{"0", "-1000", "500", "12345", "2000000", "top", ""} {
		if _, err := parsePopularityBucket(raw); err == nil {
			t.Fatalf("parsePopularityBucket(%q) accepted an unpublished value", raw)
		}
	}
}
