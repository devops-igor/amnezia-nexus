package handlers

import (
	"net/http"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

func TestSNICatalogImportedEntriesAreReferenceOnly(t *testing.T) {
	fixture := newSNICatalogFixtureServer(t, map[string][]byte{
		"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
		"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://catalog-only.invalid,1000\n"),
	})
	h, db := setupSNICatalogHandlers(t, fixture, sniCatalogHandlerNow)

	if w, _ := performSNICatalogRefresh(t, h, `{"country":"ru"}`); w.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body = %s", w.Code, w.Body.String())
	}
	// Importing performed exactly the directory listing and the snapshot read:
	// no request was made to the imported origin and no other host was contacted.
	if got := fixture.requests(); got != 2 {
		t.Fatalf("upstream requests during import = %d, want 2 (listing + snapshot)", got)
	}
	w, search := performSNICatalogSearch(t, h, "/api/admin/sni-catalog/search?q=catalog-only")
	if w.Code != http.StatusOK || search.Count != 1 || !search.ReferenceOnly {
		t.Fatalf("reference search status=%d count=%d reference_only=%v", w.Code, search.Count, search.ReferenceOnly)
	}

	// The import created no server row, so it cannot become a deployment target.
	servers, err := db.GetAllServers(t.Context())
	if err != nil {
		t.Fatalf("list servers: %v", err)
	}
	if len(servers) != 0 {
		t.Fatalf("import created server rows: %+v", servers)
	}
	// The existing manual scan catalog is unchanged: the imported host is not
	// part of the built-in candidate defaults, and the defaults are still there.
	if len(scanner.DefaultCandidateDomains) == 0 {
		t.Fatal("built-in scan candidates are empty; the non-membership check would be vacuous")
	}
	for _, domain := range scanner.DefaultCandidateDomains {
		if domain == "catalog-only.invalid" {
			t.Fatalf("imported origin leaked into built-in scan candidates")
		}
	}
}
