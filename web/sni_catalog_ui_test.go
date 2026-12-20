package web

// Deterministic JSDOM coverage for the admin CrUX reference catalog controller
// (#1134): templates/sni_catalog.html rendered through its shipped Go template,
// static/js/api.js and static/js/sni_catalog.js read from StaticFS and evaluated
// in the order the page loads them. Requests go through the shipped API client to
// a scripted fetch, so the states asserted here are produced by the real code.
//
// The contract is stateful and network-strict: zero requests on load, only the two
// catalog endpoints ever called, explicit search/refresh submits only, results
// never auto-reloaded after refresh, no row selection or navigation, and every
// server/API string inserted as text.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"testing"
)

// sniCatalogMarkupForTest renders the shipped page content as an administrator.
// The controller script tag is part of the markup; JSDOM runs with
// runScripts=outside-only so the harness evaluates the same API and controller
// modules explicitly after installing the fetch double.
func sniCatalogMarkupForTest(t *testing.T, refreshEnabled bool) string {
	t.Helper()
	funcs := withAssetURL(template.FuncMap{
		"_":        func(key string) string { return key },
		"is_admin": func(any) bool { return true },
		"replace": func(s, old, new any) string {
			return strings.ReplaceAll(fmt.Sprint(s), fmt.Sprint(old), fmt.Sprint(new))
		},
		"safe_html": func(s any) template.HTML { return template.HTML(fmt.Sprint(s)) },
	})
	tmpl, err := template.New("sni_catalog.html").Funcs(funcs).ParseFS(TemplatesFS, "templates/sni_catalog.html")
	if err != nil {
		t.Fatalf("parse sni_catalog.html: %v", err)
	}
	var buf bytes.Buffer
	data := map[string]any{
		"current_user":                map[string]any{"ID": "1", "Username": "admin", "Role": "admin"},
		"sni_catalog_refresh_enabled": refreshEnabled,
	}
	if err := tmpl.ExecuteTemplate(&buf, "content", data); err != nil {
		t.Fatalf("execute sni_catalog content: %v", err)
	}
	if !strings.Contains(buf.String(), `id="sniCatalogCard"`) {
		t.Fatal("rendered catalog page has no #sniCatalogCard; the fixture is wrong")
	}
	return buf.String()
}

func sniCatalogHarness(t *testing.T, refreshEnabled bool, scenario string) string {
	t.Helper()
	apiJS, err := StaticFS.ReadFile("static/js/api.js")
	if err != nil {
		t.Fatalf("read api.js: %v", err)
	}
	controllerJS, err := StaticFS.ReadFile("static/js/sni_catalog.js")
	if err != nil {
		t.Fatalf("read sni_catalog.js: %v", err)
	}
	markupJSON, _ := json.Marshal(sniCatalogMarkupForTest(t, refreshEnabled))
	apiJSON, _ := json.Marshal(string(apiJS))
	controllerJSON, _ := json.Marshal(string(controllerJS))

	return jsdomBootstrapSnippet + fmt.Sprintf(`
const markup = %s;
const dom = new JSDOM('<!DOCTYPE html><html lang="en"><head><meta name="csrf-token" content="csrf-test"></head><body>' + markup + '</body></html>', {
  runScripts: 'outside-only',
  url: 'https://nexus.invalid/sni-catalog',
  pretendToBeVisual: true
});
const w = dom.window;
const d = w.document;
const $ = id => d.getElementById(id);

const formatted = {
  sni_catalog_summary: 'SUMMARY {count}/{total}/{limit}',
  sni_catalog_truncated_hint: 'TRUNC {limit}',
  sni_catalog_empty_no_snapshot_desc_country: 'NOSNAP {country}',
  sni_catalog_imported_fmt: 'IMPORTED {value}',
  sni_catalog_refresh_busy: 'BUSY {country}',
  sni_catalog_refresh_success: 'OK {country}/{snapshot}/{imported}/{skipped}'
};
w._ = function(key) {
  return Object.prototype.hasOwnProperty.call(formatted, key) ? formatted[key] : key;
};

const fetchCalls = [];
let responder = function(entry) {
  return Promise.reject(new TypeError('no response configured for ' + entry.url));
};
function jsonResponse(status, payload) {
  const text = JSON.stringify(payload);
  return Promise.resolve({
    status: status,
    ok: status >= 200 && status < 300,
    statusText: '',
    headers: {
      get: function(name) {
        return String(name).toLowerCase() === 'content-type' ? 'application/json' : '';
      }
    },
    clone: function() { return this; },
    json: function() { return Promise.resolve(payload); },
    text: function() { return Promise.resolve(text); }
  });
}
function rawResponse(status, headers, text) {
  return Promise.resolve({ status: status, ok: status >= 200 && status < 300, statusText: '',
    clone: function() { return this; }, headers: { get: function(name) { return headers[String(name).toLowerCase()] || ''; } },
    json: function() { return Promise.reject(new SyntaxError('unreadable body')); }, text: function() { return Promise.resolve(text); } });
}
function deferred() {
  let res, rej;
  const promise = new Promise(function(resolve, reject) { res = resolve; rej = reject; });
  return { promise: promise, resolve: res, reject: rej };
}
w.fetch = function(url, options) {
  const opts = options || {};
  const entry = {
    url: String(url),
    method: String(opts.method || 'GET').toUpperCase(),
    body: opts.body,
    headers: opts.headers || {},
    options: opts
  };
  fetchCalls.push(entry);
  return responder(entry);
};

async function settle() {
  for (let i = 0; i < 8; i += 1) {
    await Promise.resolve();
  }
  await new Promise(function(resolve) { setTimeout(resolve, 0); });
}
function submit(formId) {
  $(formId).dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
}
function assertCatalogTarget(entry) {
  const u = new URL(entry.url, 'https://nexus.invalid');
  assert.ok(
    u.pathname === '/api/admin/sni-catalog/search' || u.pathname === '/api/admin/sni-catalog/refresh',
    'unexpected fetch target ' + entry.url
  );
}
function assertAllTargetsCatalog() {
  fetchCalls.forEach(assertCatalogTarget);
}
function searchPayload(entries, total, opts) {
  const options = opts || {};
  return {
    entries: entries,
    count: typeof options.count === 'number' ? options.count : entries.length,
    total: typeof total === 'number' ? total : entries.length,
    limit: typeof options.limit === 'number' ? options.limit : 50,
    catalog: Array.isArray(options.catalog) ? options.catalog : [],
    reference_only: true,
    attribution: options.attribution === undefined ? 'Attribution fixture' : options.attribution,
    bucket_note: options.bucket_note === undefined ? 'Bucket note fixture' : options.bucket_note,
    country_note: options.country_note === undefined ? 'Country note fixture' : options.country_note
  };
}
function freshEntry() {
  return {
    country: 'ru',
    origin: 'https://fresh.example',
    hostname: 'fresh.example',
    popularity_bucket: 1000,
    snapshot: '202611',
    source_url: 'https://cache.invalid/ru/202611.csv.gz',
    imported_at: '2026-11-20T12:00:00Z'
  };
}
function freshCatalog(stale) {
  return [{
    country: 'ru', snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz',
    imported_at: '2026-11-20T12:00:00Z', entry_count: 1, stale: stale === true
  }];
}
function staleEntryPayload() {
  return searchPayload([{ country: 'ru', origin: 'https://old.example', hostname: 'old.example', popularity_bucket: 5000, snapshot: '202610', source_url: 'https://cache.invalid/ru/202610.csv.gz', imported_at: '2026-10-20T12:00:00Z' }], 1, {
    catalog: [{ country: 'ru', snapshot: '202610', source_url: 'https://cache.invalid/ru/202610.csv.gz', imported_at: '2026-10-20T12:00:00Z', entry_count: 1, stale: true }],
    attribution: 'Prior attribution', bucket_note: 'Prior bucket note', country_note: 'Prior country note' });
}
function preservedResultsSignature() {
  return JSON.stringify({
    summary: $('sniCatalogSummary').textContent,
    count: $('sniCatalogSummary').getAttribute('data-count'),
    total: $('sniCatalogSummary').getAttribute('data-total'),
    limit: $('sniCatalogSummary').getAttribute('data-limit'),
    stale: $('sniCatalogStaleNotice').textContent,
    notesHidden: $('sniCatalogDataNotes').hidden,
    attribution: $('sniCatalogAttribution').textContent,
    bucket: $('sniCatalogBucketNote').textContent,
    country: $('sniCatalogCountryNote').textContent,
    tableHidden: $('sniCatalogTableWrap').hidden,
    rows: Array.from($('sniCatalogRows').children).map(function(row) { return row.outerHTML; }),
    truncatedHidden: $('sniCatalogTruncatedHint').hidden,
    truncated: $('sniCatalogTruncatedHint').textContent,
    emptyHidden: $('sniCatalogEmpty').hidden,
    emptyKind: $('sniCatalogEmpty').getAttribute('data-empty-kind'),
    emptyTitle: $('sniCatalogEmptyTitle').textContent,
    emptyDesc: $('sniCatalogEmptyDesc').textContent
  });
}
function searchCoreSignature() {
  return JSON.stringify({
    state: $('sniCatalogResults').getAttribute('data-state'),
    prior: $('sniCatalogResults').getAttribute('data-prior-results'),
    busy: $('sniCatalogResults').getAttribute('aria-busy'),
    summary: $('sniCatalogSummary').textContent,
    count: $('sniCatalogSummary').getAttribute('data-count'),
    total: $('sniCatalogSummary').getAttribute('data-total'),
    limit: $('sniCatalogSummary').getAttribute('data-limit'),
    stale: $('sniCatalogStaleNotice').textContent,
    tableHidden: $('sniCatalogTableWrap').hidden,
    rows: Array.from($('sniCatalogRows').children).map(function(row) { return row.outerHTML; }),
    truncatedHidden: $('sniCatalogTruncatedHint').hidden,
    truncated: $('sniCatalogTruncatedHint').textContent,
    emptyHidden: $('sniCatalogEmpty').hidden,
    emptyKind: $('sniCatalogEmpty').getAttribute('data-empty-kind'),
    emptyTitle: $('sniCatalogEmptyTitle').textContent,
    emptyDesc: $('sniCatalogEmptyDesc').textContent,
    query: $('sniCatalogQuery').value,
    countryInput: $('sniCatalogCountry').value
  });
}
function searchSignature() {
  return JSON.stringify({
    state: $('sniCatalogResults').getAttribute('data-state'),
    prior: $('sniCatalogResults').getAttribute('data-prior-results'),
    busy: $('sniCatalogResults').getAttribute('aria-busy'),
    summary: $('sniCatalogSummary').textContent,
    count: $('sniCatalogSummary').getAttribute('data-count'),
    total: $('sniCatalogSummary').getAttribute('data-total'),
    limit: $('sniCatalogSummary').getAttribute('data-limit'),
    stale: $('sniCatalogStaleNotice').textContent,
    notesHidden: $('sniCatalogDataNotes').hidden,
    attribution: $('sniCatalogAttribution').textContent,
    bucket: $('sniCatalogBucketNote').textContent,
    country: $('sniCatalogCountryNote').textContent,
    tableHidden: $('sniCatalogTableWrap').hidden,
    rows: Array.from($('sniCatalogRows').children).map(function(row) { return row.outerHTML; }),
    truncatedHidden: $('sniCatalogTruncatedHint').hidden,
    truncated: $('sniCatalogTruncatedHint').textContent,
    emptyHidden: $('sniCatalogEmpty').hidden,
    emptyKind: $('sniCatalogEmpty').getAttribute('data-empty-kind'),
    emptyTitle: $('sniCatalogEmptyTitle').textContent,
    emptyDesc: $('sniCatalogEmptyDesc').textContent,
    query: $('sniCatalogQuery').value,
    countryInput: $('sniCatalogCountry').value
  });
}

w.eval(%s);
w.eval(%s);
w.initSNICatalog();
assert.equal(fetchCalls.length, 0, 'the controller must make zero requests on load');

(async function() {
%s
assertAllTargetsCatalog();
console.log('SNI_CATALOG_SCENARIO_OK');
dom.window.close();
})().catch(function(err) {
  console.error(err && err.stack || err);
  process.exit(1);
});
`, string(markupJSON), string(apiJSON), string(controllerJSON), scenario)
}

func runSNICatalogScenario(t *testing.T, refreshEnabled bool, scenario string) {
	t.Helper()
	node := requireJSDOM(t)
	out, err := execNodeScript(node, sniCatalogHarness(t, refreshEnabled, scenario))
	if err != nil || !strings.Contains(string(out), "SNI_CATALOG_SCENARIO_OK") {
		t.Fatalf("catalog JSDOM scenario failed: %v\n%s", err, out)
	}
}

func TestSNICatalogPageLoadStatesAndRefreshDisabled(t *testing.T) {
	t.Run("disabled refresh sends zero requests even programmatically", func(t *testing.T) {
		runSNICatalogScenario(t, false, `
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'false');
assert.equal($('sniCatalogCard').getAttribute('data-reference-only'), 'true');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
assert.equal($('sniCatalogRefreshCountry').disabled, true);
assert.equal($('sniCatalogRefreshSnapshot').disabled, true);
assert.equal($('sniCatalogRefreshBtn').disabled, true);
assert.equal($('sniCatalogRefreshDisabledHint').hidden, false);
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'idle');
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'false');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'false');
assert.equal($('sniCatalogSummary').textContent, 'sni_catalog_idle_hint');
assert.equal($('sniCatalogTableWrap').hidden, true);
assert.equal($('sniCatalogEmpty').hidden, true);
assert.equal($('sniCatalogTruncatedHint').hidden, true);
assert.equal($('sniCatalogDataNotes').hidden, true);
assert.equal($('sniCatalogSearchError').textContent, '');
assert.equal($('sniCatalogRefreshStatus').textContent, '');
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal($('sniCatalogSearchSpinner').classList.contains('hidden'), true);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);

$('sniCatalogRefreshForm').dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
await settle();
assert.equal(fetchCalls.length, 0, 'disabled refresh must send zero requests on a programmatic submit');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
assert.equal(d.activeElement, $('sniCatalogTitle'), 'a disabled refresh submit must not leave focus on body');

responder = function(entry) {
  return jsonResponse(200, searchPayload([], 0, { catalog: [], attribution: 'A', bucket_note: 'B', country_note: 'C' }));
};
$('sniCatalogQuery').value = 'example';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 1, 'search stays usable while refresh is off');
assert.equal(fetchCalls[0].method, 'GET');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'no-snapshot');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
`)
	})

	t.Run("enabled refresh renders idle controls and no load request", func(t *testing.T) {
		runSNICatalogScenario(t, true, `
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'idle');
assert.equal($('sniCatalogRefreshCountry').disabled, false);
assert.equal($('sniCatalogRefreshSnapshot').disabled, false);
assert.equal($('sniCatalogRefreshBtn').disabled, false);
assert.equal($('sniCatalogRefreshDisabledHint').hidden, true);
assert.equal(fetchCalls.length, 0);
`)
	})
}

func TestSNICatalogSearchRequestLoadingAndResults(t *testing.T) {
	runSNICatalogScenario(t, false, `
let pending = deferred();
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return pending.promise;
};
$('sniCatalogQuery').value = '  Google  ';
$('sniCatalogCountry').value = ' RU ';
$('sniCatalogSearchBtn').focus();
submit('sniCatalogSearchForm');
submit('sniCatalogSearchForm');
assert.equal(fetchCalls.length, 1, 'a duplicate submit while loading must send only one GET');
const searchURL = new URL(fetchCalls[0].url, 'https://nexus.invalid');
assert.equal(searchURL.pathname, '/api/admin/sni-catalog/search');
assert.equal(searchURL.searchParams.get('q'), 'Google');
assert.equal(searchURL.searchParams.get('country'), 'ru');
assert.equal(searchURL.searchParams.has('limit'), false, 'the UI must not send any limit');
assert.equal($('sniCatalogCountry').value, 'ru', 'country is normalized and written back');
assert.equal($('sniCatalogQuery').value, '  Google  ', 'query keeps its typed value while trimmed for the request');
assert.equal($('sniCatalogSearchForm').getAttribute('data-state'), 'loading');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'loading');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'true');
assert.equal($('sniCatalogSummary').textContent, 'sni_catalog_searching');
assert.equal($('sniCatalogSearchBtn').disabled, true);
assert.equal($('sniCatalogSearchBtn').getAttribute('aria-busy'), 'true');
assert.equal($('sniCatalogSearchSpinner').classList.contains('hidden'), false);

const payload = searchPayload([
  { country: 'ru', origin: 'https://www.google.com', hostname: 'www.google.com', popularity_bucket: 1000,
    snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz', imported_at: '2026-11-20T12:00:00Z' },
  { country: 'ru', origin: 'https://yandex.ru', hostname: 'yandex.ru', popularity_bucket: 10000,
    snapshot: '202610', source_url: 'https://cache.invalid/ru/202610.csv.gz', imported_at: '2026-10-20T12:00:00Z' },
  { country: 'ru', origin: 'https://mail.ru', hostname: 'mail.ru', popularity_bucket: 1000,
    snapshot: '202609', source_url: 'https://cache.invalid/ru/202609.csv.gz', imported_at: '2026-09-20T12:00:00Z' }
], 5, {
  catalog: [
    { country: 'ru', snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz',
      imported_at: '2026-11-20T12:00:00Z', entry_count: 3, stale: false },
    { country: 'ru', snapshot: '202610', source_url: 'https://cache.invalid/ru/202610.csv.gz',
      imported_at: '2026-10-20T12:00:00Z', entry_count: 1, stale: true }
  ],
  attribution: 'Attribution verbatim', bucket_note: 'Bucket note verbatim', country_note: 'Country note verbatim'
});
pending.resolve(jsonResponse(200, payload));
await settle();

assert.equal(fetchCalls.length, 1, 'search success must not trigger any follow-up request');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'results');
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'false');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'false');
assert.equal($('sniCatalogSearchForm').getAttribute('data-state'), 'idle');
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 3/5/50');
assert.equal($('sniCatalogSummary').getAttribute('data-count'), '3');
assert.equal($('sniCatalogSummary').getAttribute('data-total'), '5');
assert.equal($('sniCatalogSummary').getAttribute('data-limit'), '50');
assert.equal($('sniCatalogTruncatedHint').hidden, false);
assert.equal($('sniCatalogTruncatedHint').textContent, 'TRUNC 50');
assert.equal($('sniCatalogTableWrap').hidden, false);
assert.equal($('sniCatalogEmpty').hidden, true);
assert.equal($('sniCatalogStaleNotice').textContent, 'sni_catalog_stale_notice');
assert.equal($('sniCatalogDataNotes').hidden, false);
assert.equal($('sniCatalogAttribution').textContent, 'Attribution verbatim');
assert.equal($('sniCatalogBucketNote').textContent, 'Bucket note verbatim');
assert.equal($('sniCatalogCountryNote').textContent, 'Country note verbatim');
assert.equal($('sniCatalogSearchBtn').disabled, false);
assert.equal($('sniCatalogSearchBtn').hasAttribute('aria-busy'), false);
assert.equal($('sniCatalogSearchSpinner').classList.contains('hidden'), true);
assert.equal(d.activeElement, $('sniCatalogSearchBtn'), 'focus returns to the search button after loading');

const rows = Array.from($('sniCatalogRows').children);
assert.equal(rows.length, 3, 'one row per returned entry');
const expectedHosts = ['www.google.com', 'yandex.ru', 'mail.ru'];
const expectedFreshness = ['current', 'stale', 'unknown'];
const expectedBadge = ['badge-success', 'badge-warn', 'badge-secondary'];
rows.forEach(function(row, index) {
  assert.ok(row.classList.contains('sni-catalog-row'));
  assert.equal(row.getAttribute('data-hostname'), expectedHosts[index]);
  assert.equal(row.getAttribute('data-freshness'), expectedFreshness[index]);
  assert.equal(row.getAttribute('data-country'), 'ru');
  assert.equal(row.querySelectorAll('a,button,input,select,textarea,label,[tabindex],[role],[aria-selected],[data-select],[data-scan],[data-action],[onclick]').length, 0,
    'catalog rows must have no selection, link, action or focus affordance');
  assert.equal(row.hasAttribute('tabindex'), false);
  assert.equal(row.querySelector('.sni-catalog-freshness').getAttribute('data-freshness'), expectedFreshness[index]);
  assert.ok(row.querySelector('.sni-catalog-freshness').classList.contains('badge'));
  assert.ok(row.querySelector('.sni-catalog-freshness').classList.contains(expectedBadge[index]));
  assert.equal(row.querySelector('.sni-catalog-freshness').textContent, 'sni_catalog_freshness_' + expectedFreshness[index]);
  assert.equal(row.querySelector('.sni-catalog-country').textContent, 'ru');
  assert.equal(row.querySelector('.sni-catalog-origin').textContent, 'https://' + expectedHosts[index]);
  assert.equal(row.querySelector('.sni-catalog-source').textContent.indexOf('https://cache.invalid/ru/'), 0);
  const imported = row.querySelector('time.sni-catalog-imported');
  assert.ok(imported, 'each row renders the imported timestamp under its content class');
  assert.ok(imported.textContent.indexOf('IMPORTED ') === 0 && imported.textContent.length > 'IMPORTED '.length,
    'the imported text carries the localized prefix and a value');
  assert.ok(imported.getAttribute('datetime'), 'the time element carries a datetime attribute');
});
assert.equal(rows[0].getAttribute('data-bucket'), '1000');
assert.equal(rows[0].querySelector('.sni-catalog-bucket').textContent, '1000');
assert.equal(rows[0].querySelector('.sni-catalog-snapshot').textContent, '202611');
assert.equal(rows[1].querySelector('.sni-catalog-snapshot').textContent, '202610');
assert.equal(rows[2].getAttribute('data-freshness'), 'unknown');
assert.equal(rows[0].querySelector('.sni-catalog-hostname').textContent, 'www.google.com');
assert.equal(rows[0].getAttribute('data-origin'), 'https://www.google.com');
assert.equal(rows[0].getAttribute('data-imported-at'), '2026-11-20T12:00:00Z');
assert.equal(d.querySelectorAll('#sniCatalogCard a').length, 0, 'no origin or source URL is a link');
`)
}

func TestSNICatalogSearchEmptyStatesAndFreshnessClearing(t *testing.T) {
	runSNICatalogScenario(t, false, `
responder = function(entry) {
  return jsonResponse(200, searchPayload([], 0, {
    catalog: [], attribution: 'A', bucket_note: 'B', country_note: 'C'
  }));
};
$('sniCatalogQuery').value = '';
$('sniCatalogCountry').value = '';
submit('sniCatalogSearchForm');
await settle();
let u = new URL(fetchCalls[0].url, 'https://nexus.invalid');
assert.equal(u.searchParams.get('q'), '', 'an empty query is still sent');
assert.equal(u.searchParams.has('country'), false, 'an empty country is omitted');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'no-snapshot');
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'false');
assert.equal($('sniCatalogEmpty').hidden, false);
assert.equal($('sniCatalogEmpty').getAttribute('data-empty-kind'), 'no-snapshot');
assert.equal($('sniCatalogEmptyTitle').textContent, 'sni_catalog_empty_no_snapshot_title');
assert.equal($('sniCatalogEmptyDesc').textContent, 'sni_catalog_empty_no_snapshot_desc_all');
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 0/0/50');
assert.equal($('sniCatalogSummary').getAttribute('data-total'), '0');
assert.equal($('sniCatalogTableWrap').hidden, true);
assert.equal($('sniCatalogRows').children.length, 0);
assert.equal($('sniCatalogStaleNotice').textContent, '');
assert.equal($('sniCatalogTruncatedHint').hidden, true);
assert.equal($('sniCatalogDataNotes').hidden, false, 'response data notes are still shown for an empty state');

$('sniCatalogCountry').value = 'DE';
submit('sniCatalogSearchForm');
await settle();
assert.equal(new URL(fetchCalls[1].url, 'https://nexus.invalid').searchParams.get('country'), 'de');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'no-snapshot');
assert.equal($('sniCatalogEmptyDesc').textContent, 'NOSNAP {country}'.replace('{country}', 'de'));

responder = function(entry) {
  return jsonResponse(200, searchPayload([], 0, {
    catalog: [{ country: 'ru', snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz',
                imported_at: '2026-11-20T12:00:00Z', entry_count: 0, stale: true }]
  }));
};
$('sniCatalogQuery').value = 'missing';
$('sniCatalogCountry').value = '';
submit('sniCatalogSearchForm');
await settle();
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'empty');
assert.equal($('sniCatalogEmpty').hidden, false);
assert.equal($('sniCatalogEmpty').getAttribute('data-empty-kind'), 'no-match');
assert.equal($('sniCatalogEmptyTitle').textContent, 'sni_catalog_empty_no_match_title');
assert.equal($('sniCatalogEmptyDesc').textContent, 'sni_catalog_empty_no_match_desc');
assert.equal($('sniCatalogStaleNotice').textContent, 'sni_catalog_stale_notice');
assert.equal($('sniCatalogTableWrap').hidden, true);
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 0/0/50');
assert.equal($('sniCatalogDataNotes').hidden, false);

responder = function(entry) {
  return jsonResponse(200, searchPayload([freshEntry()], 1, { catalog: freshCatalog(false) }));
};
$('sniCatalogQuery').value = 'fresh';
submit('sniCatalogSearchForm');
await settle();
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'results');
assert.equal($('sniCatalogEmpty').hidden, true);
assert.equal($('sniCatalogStaleNotice').textContent, '', 'a fresh response clears the previous stale notice');
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 1/1/50');
assert.equal($('sniCatalogTruncatedHint').hidden, true);
assert.equal($('sniCatalogRows').children.length, 1);
assert.equal($('sniCatalogRows').children[0].getAttribute('data-freshness'), 'current');
`)
}

func TestSNICatalogSearchValidationAndErrors(t *testing.T) {
	runSNICatalogScenario(t, false, `
responder = function(entry) {
  return Promise.reject(new TypeError('no request expected'));
};
$('sniCatalogQuery').value = 'a'.repeat(129);
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 0, 'an overlong query must not send a request');
assert.equal($('sniCatalogQuery').getAttribute('aria-invalid'), 'true');
assert.equal(d.activeElement, $('sniCatalogQuery'));
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_invalid_query');
assert.equal($('sniCatalogSearchForm').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'idle');

$('sniCatalogQuery').value = '';
$('sniCatalogCountry').value = 'R1';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 0, 'an invalid country must not send a request');
assert.equal($('sniCatalogCountry').value, 'r1');
assert.equal($('sniCatalogCountry').getAttribute('aria-invalid'), 'true');
assert.equal(d.activeElement, $('sniCatalogCountry'));
assert.equal($('sniCatalogQuery').hasAttribute('aria-invalid'), false);
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_invalid_country');

responder = function(entry) {
  return jsonResponse(500, { error: 'database_error', detail: 'Failed to read SNI catalog' });
};
$('sniCatalogCountry').value = 'RU';
$('sniCatalogQuery').value = 'broken';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 1);
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_search_failed: Failed to read SNI catalog');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'false');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'false');
assert.equal($('sniCatalogSummary').textContent, 'sni_catalog_idle_hint');
assert.equal($('sniCatalogSummary').hasAttribute('data-count'), false);
assert.equal($('sniCatalogTableWrap').hidden, true);
assert.equal($('sniCatalogSearchBtn').disabled, false);
assert.equal($('sniCatalogSearchSpinner').classList.contains('hidden'), true);

responder = function(entry) {
  return jsonResponse(200, { entries: 'not-an-array', count: 0, total: 0, limit: 50 });
};
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 2);
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_search_failed');

responder = function(entry) {
  return Promise.reject(new TypeError('Failed to fetch'));
};
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 3);
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_search_failed: Failed to fetch');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'error');

// Prior results preserved: while the next search loads, the prior row stays
// visible; when the response fails the prior summary/stale/notes/rows survive.
responder = function(entry) {
  return jsonResponse(200, searchPayload([freshEntry()], 2, { catalog: freshCatalog(true) }));
};
$('sniCatalogQuery').value = 'fresh';
$('sniCatalogCountry').value = 'ru';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 4);
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'results');
const before = searchSignature();
const beforePreserved = preservedResultsSignature();

let held = deferred();
responder = function(entry) {
  return held.promise;
};
$('sniCatalogQuery').value = 'broken';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 5);
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'loading');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'true');
assert.equal($('sniCatalogSummary').textContent, 'sni_catalog_searching');
assert.equal($('sniCatalogTableWrap').hidden, false, 'prior rows remain visible while the next search is in flight');
assert.equal($('sniCatalogRows').children.length, 1);
assert.equal($('sniCatalogSearchBtn').disabled, true);
assert.equal($('sniCatalogQuery').disabled, false, 'search inputs stay editable while loading');
held.resolve(jsonResponse(400, { error: 'invalid_parameter', detail: 'q is too long' }));
await settle();
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'true');
assert.equal($('sniCatalogResults').getAttribute('aria-busy'), 'false');
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_search_failed_kept: q is too long');
assert.equal(preservedResultsSignature(), beforePreserved, 'prior results must stay intact on failure');
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 1/2/50');
assert.equal($('sniCatalogStaleNotice').textContent, 'sni_catalog_stale_notice');
assert.equal($('sniCatalogRows').children.length, 1);
assert.equal($('sniCatalogTableWrap').hidden, false);
assert.equal($('sniCatalogDataNotes').hidden, false);
assert.equal($('sniCatalogQuery').value, 'broken');
assert.equal($('sniCatalogCountry').value, 'ru');

responder = function(entry) {
  return jsonResponse(200, { entries: null, count: 0, total: 0, limit: 50 });
};
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 6);
assert.equal($('sniCatalogResults').getAttribute('data-prior-results'), 'true');
assert.equal($('sniCatalogSearchError').textContent, 'sni_catalog_search_failed_kept');
assert.equal($('sniCatalogRows').children.length, 1);
assert.equal($('sniCatalogSummary').textContent, 'SUMMARY 1/2/50');
`)
}

func TestSNICatalogRefreshSuccessAndValidation(t *testing.T) {
	runSNICatalogScenario(t, true, `
responder = function(entry) {
  return jsonResponse(200, searchPayload([freshEntry()], 1, { catalog: freshCatalog(false) }));
};
$('sniCatalogQuery').value = 'fresh';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 1);
const coreBefore = searchCoreSignature();

let refreshPending = deferred();
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  assert.equal(new URL(entry.url, 'https://nexus.invalid').pathname, '/api/admin/sni-catalog/refresh');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'ru');
  assert.equal(body.snapshot, '202611');
  assert.equal(entry.headers['X-CSRF-Token'], 'csrf-test', 'the shared API client sends the CSRF header');
  return refreshPending.promise;
};
$('sniCatalogRefreshCountry').value = ' RU ';
$('sniCatalogRefreshSnapshot').value = ' 202611 ';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
assert.equal(fetchCalls.length, 2);
assert.equal($('sniCatalogRefreshCountry').value, 'ru');
assert.equal($('sniCatalogRefreshSnapshot').value, '202611');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'loading');
assert.equal($('sniCatalogRefreshForm').getAttribute('aria-busy'), 'true');
assert.equal($('sniCatalogRefreshCountry').disabled, true);
assert.equal($('sniCatalogRefreshSnapshot').disabled, true);
assert.equal($('sniCatalogRefreshBtn').disabled, true);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), false);
assert.equal($('sniCatalogRefreshStatus').textContent, 'BUSY ru');
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal(searchCoreSignature(), coreBefore, 'refresh loading must leave the search surface untouched');

refreshPending.resolve(jsonResponse(200, {
  country: 'ru', snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz',
  imported_at: '2026-11-20T12:00:00Z', imported: 3, skipped: 2, reference_only: true,
  attribution: 'Refreshed attribution', bucket_note: 'Refreshed bucket note', country_note: 'Refreshed country note'
}));
await settle();
assert.equal(fetchCalls.length, 2, 'a successful refresh must not auto-run the search or issue a GET');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false);
assert.equal($('sniCatalogRefreshCountry').disabled, false);
assert.equal($('sniCatalogRefreshSnapshot').disabled, false);
assert.equal($('sniCatalogRefreshBtn').disabled, false);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
assert.equal($('sniCatalogRefreshStatus').textContent, 'OK ru/202611/3/2');
assert.ok($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'));
assert.equal($('sniCatalogRefreshSearchHint').hidden, false);
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal($('sniCatalogAttribution').textContent, 'Refreshed attribution');
assert.equal($('sniCatalogBucketNote').textContent, 'Refreshed bucket note');
assert.equal($('sniCatalogCountryNote').textContent, 'Refreshed country note');
assert.equal($('sniCatalogDataNotes').hidden, false);
assert.equal($('sniCatalogRefreshCountry').value, 'ru');
assert.equal($('sniCatalogRefreshSnapshot').value, '202611');
assert.equal(searchCoreSignature(), coreBefore, 'a successful refresh leaves the prior search results exactly as they were');
assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), 'focus returns to the refresh button after loading');

responder = function(entry) {
  const body = JSON.parse(entry.body);
  assert.equal(Object.prototype.hasOwnProperty.call(body, 'snapshot'), false, 'an empty snapshot is omitted from the payload');
  assert.equal(body.country, 'ru');
  return jsonResponse(200, {
    country: 'ru', snapshot: '202611', source_url: 'https://cache.invalid/ru/202611.csv.gz',
    imported_at: '2026-11-20T12:00:00Z', imported: 1, skipped: 0, reference_only: true,
    attribution: 'A2', bucket_note: 'B2', country_note: 'C2'
  });
};
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '';
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, 3);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, 'OK ru/202611/1/0');
assert.equal(searchCoreSignature(), coreBefore);

$('sniCatalogRefreshCountry').focus();
$('sniCatalogRefreshCountry').value = 'R1';
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, 3, 'an invalid refresh country sends no request');
assert.equal($('sniCatalogRefreshCountry').getAttribute('aria-invalid'), 'true');
assert.equal(d.activeElement, $('sniCatalogRefreshCountry'));
assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_invalid_country');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogRefreshStatus').textContent, '');
assert.equal(searchCoreSignature(), coreBefore);

$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').focus();
$('sniCatalogRefreshSnapshot').value = '202613';
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, 3, 'an invalid refresh snapshot month sends no request');
assert.equal($('sniCatalogRefreshSnapshot').getAttribute('aria-invalid'), 'true');
assert.equal(d.activeElement, $('sniCatalogRefreshSnapshot'));
assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_invalid_snapshot');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');

$('sniCatalogRefreshSnapshot').value = '2026-1';
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, 3, 'a malformed refresh snapshot sends no request');
assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_invalid_snapshot');
`)
}

func TestSNICatalogRefreshFailuresPreserveResultsAndDisableFlip(t *testing.T) {
	runSNICatalogScenario(t, true, `
responder = function(entry) {
  return jsonResponse(200, searchPayload([freshEntry()], 2, { catalog: freshCatalog(true) }));
};
$('sniCatalogQuery').value = 'fresh';
submit('sniCatalogSearchForm');
await settle();
const before = searchSignature();
const baselineFetches = fetchCalls.length;

async function attemptRefresh(label, responseFactory, wantError, expectDisabled) {
  responder = responseFactory;
  $('sniCatalogRefreshCountry').value = 'ru';
  $('sniCatalogRefreshSnapshot').value = '202610';
  if (expectDisabled) {
    $('sniCatalogRefreshBtn').focus();
  }
  submit('sniCatalogRefreshForm');
  await settle();
  assert.equal($('sniCatalogRefreshError').textContent, wantError, label + ': error copy');
  assert.equal($('sniCatalogRefreshStatus').textContent, '', label + ': status is cleared on failure');
  assert.equal($('sniCatalogRefreshSearchHint').hidden, true, label + ': search-again hint only follows success');
  assert.equal(searchSignature(), before, label + ': search results must remain untouched');
  if (expectDisabled) {
    assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'false');
    assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
    assert.equal($('sniCatalogRefreshCountry').disabled, true);
    assert.equal($('sniCatalogRefreshSnapshot').disabled, true);
    assert.equal($('sniCatalogRefreshBtn').disabled, true);
    assert.equal($('sniCatalogRefreshDisabledHint').hidden, false);
    assert.notEqual(d.activeElement, d.body, label + ': disabled flip must not leave focus on body');
  } else {
    assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
    assert.equal($('sniCatalogRefreshCountry').disabled, false);
    assert.equal($('sniCatalogRefreshSnapshot').disabled, false);
    assert.equal($('sniCatalogRefreshBtn').disabled, false);
  }
  assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
}

await attemptRefresh('stale snapshot', function() {
  return jsonResponse(409, { error: 'stale_snapshot', detail: 'offered snapshot is older' });
}, 'sni_catalog_refresh_stale: offered snapshot is older', false);
assert.equal(fetchCalls.length, baselineFetches + 1);
assert.equal(fetchCalls[fetchCalls.length - 1].method, 'POST');

await attemptRefresh('upstream failure', function() {
  return jsonResponse(502, { error: 'sni_catalog_refresh_failed', detail: 'upstream unavailable' });
}, 'sni_catalog_refresh_failed: upstream unavailable', false);
assert.equal(fetchCalls.length, baselineFetches + 2);

await attemptRefresh('admin forbidden refusal', function() {
  return jsonResponse(403, { error: 'forbidden', detail: 'Admin privileges required' });
}, 'sni_catalog_refresh_failed: Admin privileges required', false);
assert.equal(fetchCalls.length, baselineFetches + 3);

await attemptRefresh('malformed success', function() {
  return jsonResponse(200, { country: 'ru' });
}, 'sni_catalog_refresh_unconfirmed', false);
assert.equal(fetchCalls.length, baselineFetches + 4);

await attemptRefresh('network failure', function() {
  return Promise.reject(new TypeError('Failed to fetch'));
}, 'sni_catalog_refresh_unconfirmed', false);
assert.equal(fetchCalls.length, baselineFetches + 5);

await attemptRefresh('invalid parameter', function() {
  return jsonResponse(400, { error: 'invalid_parameter', detail: 'snapshot must be a YYYYMM month' });
}, 'sni_catalog_refresh_invalid: snapshot must be a YYYYMM month', false);
assert.equal(fetchCalls.length, baselineFetches + 6);

await attemptRefresh('disabled flip', function() {
  return jsonResponse(403, { error: 'sni_catalog_disabled', detail: 'disabled; set SNI_CATALOG_REFRESH_ENABLED' });
}, 'sni_catalog_refresh_disabled_now: disabled; set SNI_CATALOG_REFRESH_ENABLED', true);
assert.equal(fetchCalls.length, baselineFetches + 7);

// Once the flip happened no later programmatic submit can POST again.
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, baselineFetches + 7, 'disabled refresh must not send another POST');
assert.notEqual(d.activeElement, d.body);
`)
}

const sniCatalogCommittedRefreshScenario = `
function storedPayload() {
  if (stored === '202611') {
    return searchPayload([freshEntry()], 1, { catalog: freshCatalog(false) });
  }
  return staleEntryPayload();
}
let stored = '202610';
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return jsonResponse(200, storedPayload());
};
$('sniCatalogQuery').value = 'example';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 1);
assert.equal($('sniCatalogRows').children.length, 1);
assert.equal($('sniCatalogStaleNotice').textContent, 'sni_catalog_stale_notice'); assert.equal($('sniCatalogDataNotes').hidden, false);
const before = preservedResultsSignature();
const baseline = fetchCalls.length;
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  assert.equal(new URL(entry.url, 'https://nexus.invalid').pathname, '/api/admin/sni-catalog/refresh');
  stored = '202611'; // the server committed before the acknowledgement was lost
  __POST_RESPONDER__
};
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, baseline + 1, 'exactly one POST after an unconfirmed outcome');
assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_refresh_unconfirmed');
assert.equal($('sniCatalogRefreshStatus').textContent, '');
assert.equal($('sniCatalogRefreshSearchHint').hidden, true);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
assert.deepEqual(['sniCatalogRefreshCountry', 'sniCatalogRefreshSnapshot', 'sniCatalogRefreshBtn'].map(function(id) { return $(id).disabled; }), [false, false, false], 'refresh controls are restored');
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), 'focus returns to the refresh button');
assert.equal(preservedResultsSignature(), before, 'prior rows, summary, stale notice and notes stay unchanged');
await settle();
assert.equal(fetchCalls.length, baseline + 1, 'no automatic GET or retry after an unconfirmed outcome');
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return jsonResponse(200, storedPayload());
};
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, baseline + 2, 'only an explicit Search reads storage');
assert.equal(fetchCalls[fetchCalls.length - 1].method, 'GET');
assert.equal($('sniCatalogResults').getAttribute('data-state'), 'results');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-hostname'), 'fresh.example');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_refresh_unconfirmed', 'the explicit Search does not rewrite the refresh outcome');
`

func TestSNICatalogRefreshCommitThenUnconfirmedAck(t *testing.T) {
	cases := []struct{ name, postResponder string }{
		{"fetch rejects", "return Promise.reject(new TypeError('Failed to fetch'));"},
		{"unreadable 200 body", "return rawResponse(200, { 'content-type': 'application/json' }, '');"},
		{"malformed 200 body", "return jsonResponse(200, { country: 'ru' });"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runSNICatalogScenario(t, true, strings.Replace(sniCatalogCommittedRefreshScenario, "__POST_RESPONDER__", tc.postResponder, 1))
		})
	}
}

func TestSNICatalogRefreshUnknownAcknowledgementsAreUnconfirmed(t *testing.T) {
	runSNICatalogScenario(t, true, `
responder = function(entry) {
  return jsonResponse(200, staleEntryPayload());
};
$('sniCatalogQuery').value = 'example';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 1);
const before = preservedResultsSignature();
async function attemptUnconfirmed(label, factory) {
  const count = fetchCalls.length;
  responder = factory;
  $('sniCatalogRefreshCountry').value = 'ru';
  $('sniCatalogRefreshSnapshot').value = '202610';
  submit('sniCatalogRefreshForm');
  await settle();
  assert.equal(fetchCalls.length, count + 1, label + ': exactly one POST');
  assert.equal(fetchCalls[fetchCalls.length - 1].method, 'POST');
  assert.equal($('sniCatalogRefreshError').textContent, 'sni_catalog_refresh_unconfirmed', label + ': unconfirmed copy');
  assert.equal($('sniCatalogRefreshStatus').textContent, '', label + ': status cleared');
  assert.equal($('sniCatalogRefreshSearchHint').hidden, true, label + ': no success search hint');
  assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error', label + ': form state');
  assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false, label + ': idle');
  ['sniCatalogRefreshCountry', 'sniCatalogRefreshSnapshot', 'sniCatalogRefreshBtn'].forEach(function(id) {
    assert.equal($(id).disabled, false, label + ': ' + id + ' enabled');
  });
  assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true, label + ': spinner hidden');
  assert.equal(preservedResultsSignature(), before, label + ': prior DOM preserved');
  await settle();
  assert.equal(fetchCalls.length, count + 1, label + ': no automatic GET or retry');
}
const arms = [
  ['database_error 500', function() { return jsonResponse(500, { error: 'database_error', detail: 'Failed to store SNI catalog snapshot' }); }],
  ['500 with refresh_failed code', function() { return jsonResponse(500, { error: 'sni_catalog_refresh_failed', detail: 'status/code mismatch' }); }],
  ['502 HTML proxy page', function() { return rawResponse(502, { 'content-type': 'text/html' }, '<html><head><title>502 Bad Gateway</title></head></html>'); }],
  ['502 unreadable JSON body', function() { return rawResponse(502, { 'content-type': 'application/json' }, ''); }],
  ['timeout abort', function() { return Promise.reject(Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' })); }]
];
for (const arm of arms) {
  await attemptUnconfirmed(arm[0], arm[1]);
}
`)
}

func TestSNICatalogServerStringsAreInsertedAsText(t *testing.T) {
	runSNICatalogScenario(t, false, `
const maliciousHost = 'evil.example<img src=x onerror="window.__xss=1">';
const maliciousOrigin = 'https://evil.example/<script>window.__xss=1</script>';
const maliciousSource = 'https://cache.invalid/ru/<b onmouseover="window.__xss=1">source</b>';
const maliciousAttribution = 'Attr <i>html</i>';
const maliciousBucket = 'Bucket <svg onload="window.__xss=1">';
const maliciousCountry = 'Country <a href="javascript:alert(1)">link</a>';
responder = function(entry) {
  return jsonResponse(200, searchPayload([
    { country: 'ru', origin: maliciousOrigin, hostname: maliciousHost, popularity_bucket: 1000,
      snapshot: '202611', source_url: maliciousSource, imported_at: '2026-11-20T12:00:00Z' }
  ], 1, {
    catalog: freshCatalog(false),
    attribution: maliciousAttribution, bucket_note: maliciousBucket, country_note: maliciousCountry
  }));
};
submit('sniCatalogSearchForm');
await settle();
const row = $('sniCatalogRows').children[0];
assert.equal(row.querySelector('.sni-catalog-hostname').textContent, maliciousHost);
assert.equal(row.querySelector('.sni-catalog-origin').textContent, maliciousOrigin);
assert.equal(row.querySelector('.sni-catalog-source').textContent, maliciousSource);
assert.equal(row.querySelector('.sni-catalog-hostname').children.length, 0);
assert.equal(row.querySelector('.sni-catalog-origin').children.length, 0);
assert.equal(row.querySelector('.sni-catalog-source').children.length, 0);
assert.equal($('sniCatalogAttribution').textContent, maliciousAttribution);
assert.equal($('sniCatalogAttribution').children.length, 0);
assert.equal($('sniCatalogBucketNote').textContent, maliciousBucket);
assert.equal($('sniCatalogBucketNote').children.length, 0);
assert.equal($('sniCatalogCountryNote').textContent, maliciousCountry);
assert.equal($('sniCatalogCountryNote').children.length, 0);
assert.equal($('sniCatalogRows').querySelectorAll('img,script,svg,b,i,a').length, 0);
assert.equal($('sniCatalogDataNotes').querySelectorAll('img,script,svg,b,i,a').length, 0);
assert.equal(w.__xss, undefined);

responder = function(entry) {
  return jsonResponse(500, { error: 'database_error', detail: 'bad <img src=x onerror="window.__xss=1">' });
};
submit('sniCatalogSearchForm');
await settle();
assert.equal($('sniCatalogSearchError').textContent,
  'sni_catalog_search_failed_kept: bad <img src=x onerror="window.__xss=1">');
assert.equal($('sniCatalogSearchError').children.length, 0);
assert.equal(w.__xss, undefined);
`)
}
