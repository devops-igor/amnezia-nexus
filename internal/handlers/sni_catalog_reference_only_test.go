package handlers

import (
	"errors"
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
	// The import grants no scan eligibility: scan targets come only from the
	// operator-configured REALITY_SCAN_DOMAINS list, which the import neither
	// populated nor bypassed. Requesting the imported host as a target is
	// refused by the same authorization seam the scan endpoint uses.
	authorized := scanConfigList(h.cfg.RealityScanDomains)
	if len(authorized) != 0 {
		t.Fatalf("import changed operator-authorized scan domains: %v", authorized)
	}
	if _, err := scanner.AdmitTargets(authorized, []string{"catalog-only.invalid"}); !errors.Is(err, scanner.ErrUnauthorizedTarget) {
		t.Fatalf("imported origin admission error = %v, want %v", err, scanner.ErrUnauthorizedTarget)
	}
	// Control: the seam admits the same host when the operator authorizes it,
	// so the refusal above is authorization, not an invalid hostname.
	if _, err := scanner.AdmitTargets([]string{"catalog-only.invalid"}, []string{"catalog-only.invalid"}); err != nil {
		t.Fatalf("authorized control was refused: %v", err)
	}
}
