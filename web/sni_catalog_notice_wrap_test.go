package web

// Deterministic regression coverage for the catalog page's notice wrapping:
// the confirmed disabled-now refusal notice appends the refresh detail, whose
// unbreakable SNI_CATALOG_REFRESH_ENABLED token overflowed the shared notice
// box at 320px under overflow-wrap: normal. The fix is a page-scoped rule on
// the catalog card's notices; this test renders the shipped template and
// checks the computed wrapping rule and its scope. JSDOM has no layout engine,
// so rendered fit at narrow and wide viewports is measured by the controlled
// loopback browser check, not here.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSNICatalogNoticeWrapAppliesOnlyInsideTheCard(t *testing.T) {
	markupJSON, _ := json.Marshal(sniOutcomeMarkup(t, true, sniOutcomeDict(t, "en")))
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const markup = %s;
const dom = new JSDOM(
  '<!DOCTYPE html><html lang="en"><head><meta name="csrf-token" content="csrf-test"></head><body>' + markup +
  '<p id="outsideNotice" class="settings-notice">outside SNI_CATALOG_REFRESH_ENABLED</p></body></html>',
  { runScripts: 'outside-only', url: 'https://nexus.invalid/sni-catalog' }
);
const w = dom.window;
const d = w.document;
const wrapOf = (id) => {
  const cs = w.getComputedStyle(d.getElementById(id));
  return cs.overflowWrap || cs.overflow-wrap || '';
};
for (const id of ['sniCatalogRefreshError', 'sniCatalogRefreshStatus', 'sniCatalogSearchError', 'sniCatalogReferenceNotice']) {
  assert.equal(wrapOf(id), 'anywhere', id + ' notice must wrap anywhere inside #sniCatalogCard (got ' + wrapOf(id) + ')');
}
assert.equal(wrapOf('outsideNotice'), 'normal', 'the notice wrap rule must stay scoped to #sniCatalogCard');
console.log('SNI_CATALOG_NOTICE_WRAP_OK');
dom.window.close();
`, string(markupJSON))
	node := requireJSDOM(t)
	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "SNI_CATALOG_NOTICE_WRAP_OK") {
		t.Fatalf("catalog notice wrap scenario failed: %v\n%s", err, out)
	}
}
