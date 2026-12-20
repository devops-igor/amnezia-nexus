package web

// Focused refresh-outcome coverage (#1134, PR #1136): approved localized help
// and the original lost-acknowledgement alert, one form across sequential
// attempts (attempt-scoped success guidance), refusal provenance through the
// shared API client, and the default opt-out client compatibility contract.
// The production template, shipped dictionaries, embedded api.js and
// sni_catalog.js run against scripted fetch/response/storage boundaries only.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

var sniCatalogApprovedRefreshCopy = map[string]struct{ hint, disabledNow string }{
	"en": {
		hint:        "Refresh attempts to replace one country’s retained entries with a snapshot from the CrUX cache. Nothing refreshes automatically.",
		disabledNow: "The panel refused this request because catalog refresh is disabled. This request did not change the stored catalog or the results shown above.",
	},
	"ru": {
		hint:        "Обновление пытается заменить сохранённые записи одной страны снимком из кэша CrUX. Автоматически ничего не обновляется.",
		disabledNow: "Панель отклонила этот запрос, поскольку обновление каталога отключено. Этот запрос не изменил сохранённый каталог или показанные выше результаты.",
	},
	"fr": {
		hint:        "L'actualisation tente de remplacer les entrées conservées d'un pays par un instantané du cache CrUX. Rien ne s'actualise automatiquement.",
		disabledNow: "Le panneau a refusé cette requête car l'actualisation du catalogue est désactivée. Cette requête n'a pas modifié le catalogue stocké ni les résultats affichés ci-dessus.",
	},
	"zh": {
		hint:        "刷新会尝试用 CrUX 缓存中的一个国家/地区快照替换该国家/地区保留的条目。不会自动刷新任何内容。",
		disabledNow: "此面板已拒绝此请求，因为目录刷新已禁用。此请求未更改已存储的目录或上方显示的结果。",
	},
	"fa": {
		hint:        "بازآوری تلاش می‌کند ورودی‌های نگهداری‌شدهٔ یک کشور را با یک عکس‌فوری از حافظه نهان CrUX جایگزین کند. هیچ چیز به‌طور خودکار بازآوری نمی‌شود.",
		disabledNow: "این پنل این درخواست را رد کرد زیرا بازآوری کاتالوگ غیرفعال است. این درخواست کاتالوگ ذخیره‌شده یا نتایج نمایش‌داده‌شده در بالا را تغییر نداد.",
	},
}

func sniOutcomeDict(t *testing.T, lang string) map[string]string {
	t.Helper()
	raw, err := TranslationsFS.ReadFile("translations/" + lang + ".json")
	if err != nil {
		t.Fatalf("read %s translations: %v", lang, err)
	}
	var dict map[string]string
	if err := json.Unmarshal(raw, &dict); err != nil {
		t.Fatalf("decode %s translations: %v", lang, err)
	}
	return dict
}

func sniOutcomeMarkup(t *testing.T, refreshEnabled bool, dict map[string]string) string {
	t.Helper()
	funcs := withAssetURL(template.FuncMap{
		"_": func(key string) string {
			if value, ok := dict[key]; ok {
				return value
			}
			return key
		},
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

func sniOutcomeAttr(n *xhtml.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func sniOutcomeNodeByID(n *xhtml.Node, id string) *xhtml.Node {
	if n.Type == xhtml.ElementNode && sniOutcomeAttr(n, "id") == id {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := sniOutcomeNodeByID(c, id); found != nil {
			return found
		}
	}
	return nil
}

func sniOutcomeText(n *xhtml.Node) string {
	var sb strings.Builder
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.TextNode {
			sb.WriteString(node.Data)
		}
		for c := node.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return sb.String()
}

func sniOutcomeHasField(list, field string) bool {
	for _, item := range strings.Fields(list) {
		if item == field {
			return true
		}
	}
	return false
}

const sniOutcomeBootstrap = `
const markup = %s;
const translations = %s;
const lang = %q;
const dom = new JSDOM('<!DOCTYPE html><html lang="' + lang + '"><head><meta name="csrf-token" content="csrf-test"></head><body>' + markup + '</body></html>', {
  runScripts: 'outside-only',
  url: 'https://nexus.invalid/sni-catalog',
  pretendToBeVisual: true
});
const w = dom.window;
const d = w.document;
const $ = id => d.getElementById(id);
w._ = function(key) {
  return Object.prototype.hasOwnProperty.call(translations, key) ? translations[key] : key;
};
function tr(key, vars) {
  let text = Object.prototype.hasOwnProperty.call(translations, key) ? translations[key] : key;
  Object.keys(vars || {}).forEach(function(name) {
    text = text.split('{' + name + '}').join(String(vars[name]));
  });
  return text;
}
const fetchCalls = [];
let responder = function(entry) {
  return Promise.reject(new TypeError('no response configured for ' + entry.url));
};
function typedResponse(status, contentType, payload) {
  const text = JSON.stringify(payload);
  return Promise.resolve({
    status: status,
    ok: status >= 200 && status < 300,
    statusText: '',
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? contentType : ''; } },
    clone: function() { return this; },
    json: function() { return Promise.resolve(payload); },
    text: function() { return Promise.resolve(text); }
  });
}
function jsonResponse(status, payload) { return typedResponse(status, 'application/json', payload); }
function rawResponse(status, contentType, text) {
  return Promise.resolve({
    status: status,
    ok: status >= 200 && status < 300,
    statusText: '',
    clone: function() { return this; },
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? contentType : ''; } },
    json: function() { return Promise.reject(new SyntaxError('unreadable body')); },
    text: function() { return Promise.resolve(text); }
  });
}
function readFailureResponse(status, contentType) {
  return Promise.resolve({
    status: status,
    ok: status >= 200 && status < 300,
    statusText: '',
    clone: function() { return this; },
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? contentType : ''; } },
    json: function() { return Promise.reject(new SyntaxError('unreadable body')); },
    text: function() { return Promise.reject(new Error('body read failed')); }
  });
}
function deferred() {
  let res, rej;
  const promise = new Promise(function(resolve, reject) { res = resolve; rej = reject; });
  return { promise: promise, resolve: res, reject: rej };
}
w.fetch = function(url, options) {
  const opts = options || {};
  const entry = { url: String(url), method: String(opts.method || 'GET').toUpperCase(), body: opts.body, headers: opts.headers || {}, options: opts };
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
function entryFor(country, snapshot) {
  return { country: country, origin: 'https://' + country + '.example', hostname: country + '.example',
    popularity_bucket: 1000, snapshot: snapshot,
    source_url: 'https://cache.invalid/' + country + '/' + snapshot + '.csv.gz',
    imported_at: '2026-11-20T12:00:00Z' };
}
function catalogFor(country, snapshot, stale) {
  return [{ country: country, snapshot: snapshot,
    source_url: 'https://cache.invalid/' + country + '/' + snapshot + '.csv.gz',
    imported_at: '2026-11-20T12:00:00Z', entry_count: 1, stale: stale === true }];
}
function searchPayload(entries, options) {
  const opts = options || {};
  return {
    entries: entries, count: entries.length,
    total: typeof opts.total === 'number' ? opts.total : entries.length, limit: 50,
    catalog: Array.isArray(opts.catalog) ? opts.catalog : [], reference_only: true,
    attribution: opts.attribution === undefined ? 'Attribution fixture' : opts.attribution,
    bucket_note: opts.bucket_note === undefined ? 'Bucket note fixture' : opts.bucket_note,
    country_note: opts.country_note === undefined ? 'Country note fixture' : opts.country_note
  };
}
function staleEntryPayload() {
  return searchPayload([{ country: 'ru', origin: 'https://old.example', hostname: 'old.example',
    popularity_bucket: 5000, snapshot: '202610', source_url: 'https://cache.invalid/ru/202610.csv.gz',
    imported_at: '2026-10-20T12:00:00Z' }], {
    catalog: catalogFor('ru', '202610', true), attribution: 'Prior attribution',
    bucket_note: 'Prior bucket note', country_note: 'Prior country note' });
}
function freshRuPayload() {
  return searchPayload([entryFor('ru', '202611')], {
    catalog: catalogFor('ru', '202611', false), attribution: 'Fresh attribution',
    bucket_note: 'Fresh bucket note', country_note: 'Fresh country note' });
}
function successPayload(country, snapshot, imported, skipped) {
  return { country: country, snapshot: snapshot,
    source_url: 'https://cache.invalid/' + country + '/' + snapshot + '.csv.gz',
    imported_at: '2026-11-20T12:00:00Z', imported: imported, skipped: skipped, reference_only: true,
    attribution: 'Refreshed attribution', bucket_note: 'Refreshed bucket note', country_note: 'Refreshed country note' };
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
function trace() { return fetchCalls.map(function(call) { return call.method; }); }
function coreResultsSignature() {
  return JSON.stringify({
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
    emptyDesc: $('sniCatalogEmptyDesc').textContent
  });
}
let priorSignature = null;
async function startStaleResults() {
  responder = function(entry) {
    assert.equal(entry.method, 'GET');
    return jsonResponse(200, staleEntryPayload());
  };
  $('sniCatalogQuery').value = 'example';
  $('sniCatalogCountry').value = 'ru';
  submit('sniCatalogSearchForm');
  await settle();
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].method, 'GET');
  assert.equal($('sniCatalogResults').getAttribute('data-state'), 'results');
  assert.equal($('sniCatalogRows').children.length, 1);
  priorSignature = preservedResultsSignature();
}
function refreshControlDisabled() {
  return ['sniCatalogRefreshCountry', 'sniCatalogRefreshSnapshot', 'sniCatalogRefreshBtn'].map(function(id) {
    return $(id).disabled;
  });
}
async function submitRefreshOnce(country, snapshot, factory) {
  const count = fetchCalls.length;
  responder = factory;
  $('sniCatalogRefreshCountry').value = country;
  $('sniCatalogRefreshSnapshot').value = snapshot;
  $('sniCatalogRefreshBtn').focus();
  submit('sniCatalogRefreshForm');
  await settle();
  assert.equal(fetchCalls.length, count + 1, 'exactly one POST');
  assert.equal(fetchCalls[fetchCalls.length - 1].method, 'POST');
  assert.equal(preservedResultsSignature(), priorSignature, 'prior results stay unchanged');
  await settle();
  assert.equal(fetchCalls.length, count + 1, 'no automatic GET or retry');
}
async function expectConfirmed(label, country, snapshot, factory, wantError) {
  await submitRefreshOnce(country, snapshot, factory);
  assert.equal($('sniCatalogRefreshError').textContent, wantError, label + ': confirmed copy');
  assert.equal($('sniCatalogRefreshStatus').textContent, '', label + ': no success status');
  assert.equal($('sniCatalogRefreshSearchHint').hidden, true, label + ': no success hint');
  assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error', label + ': form state');
  assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false, label + ': idle');
  assert.deepEqual(refreshControlDisabled(), [false, false, false], label + ': controls stay enabled');
  assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true, label + ': spinner hidden');
  assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true', label + ': refresh stays enabled');
  assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), label + ': focus restored');
}
async function expectUnconfirmed(label, country, snapshot, factory) {
  await submitRefreshOnce(country, snapshot, factory);
  assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed'], label + ': unconfirmed copy');
  assert.equal($('sniCatalogRefreshStatus').textContent, '', label + ': no success status');
  assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), false, label + ': no success class');
  assert.equal($('sniCatalogRefreshSearchHint').hidden, true, label + ': no success hint');
  assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true', label + ': refresh stays enabled');
  assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error', label + ': form state');
  assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false, label + ': idle');
  assert.deepEqual(refreshControlDisabled(), [false, false, false], label + ': controls stay enabled');
  assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true, label + ': spinner hidden');
  assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), label + ': focus restored');
}
w.eval(%s);
w.eval(%s);
w.initSNICatalog();
assert.equal(fetchCalls.length, 0, 'controller must make zero requests on load');
(async function() {
%s
assert.deepEqual(trace().filter(function(method) {
  return method !== 'GET' && method !== 'POST';
}), []);
fetchCalls.forEach(function(entry) {
  const path = new URL(entry.url, 'https://nexus.invalid').pathname;
  assert.ok(path === '/api/admin/sni-catalog/search' || path === '/api/admin/sni-catalog/refresh', 'unexpected fetch target ' + entry.url);
});
console.log('SNI_CATALOG_OUTCOME_OK');
dom.window.close();
})().catch(function(err) {
  console.error(err && err.stack || err);
  process.exit(1);
});
`

func sniOutcomeRun(t *testing.T, nodePath string, refreshEnabled bool, lang, scenario string) {
	t.Helper()
	dict := sniOutcomeDict(t, lang)
	apiJS, err := StaticFS.ReadFile("static/js/api.js")
	if err != nil {
		t.Fatalf("read api.js: %v", err)
	}
	controllerJS, err := StaticFS.ReadFile("static/js/sni_catalog.js")
	if err != nil {
		t.Fatalf("read sni_catalog.js: %v", err)
	}
	markupJSON, _ := json.Marshal(sniOutcomeMarkup(t, refreshEnabled, dict))
	dictJSON, _ := json.Marshal(dict)
	apiJSON, _ := json.Marshal(string(apiJS))
	controllerJSON, _ := json.Marshal(string(controllerJS))
	script := jsdomBootstrapSnippet + fmt.Sprintf(sniOutcomeBootstrap, string(markupJSON), string(dictJSON), lang,
		string(apiJSON), string(controllerJSON), scenario)
	out, err := execNodeScript(nodePath, script)
	if err != nil || !strings.Contains(string(out), "SNI_CATALOG_OUTCOME_OK") {
		t.Fatalf("catalog outcome scenario failed: %v\n%s", err, out)
	}
}

func TestSNICatalogRefreshOutcomePersistentHelpAndLostAck(t *testing.T) {
	nodePath := requireJSDOM(t)
	langs := []string{"en", "fa", "fr", "ru", "zh"}

	t.Run("approved copy in the visible help node of all five locales", func(t *testing.T) {
		for _, lang := range langs {
			dict := sniOutcomeDict(t, lang)
			approved := sniCatalogApprovedRefreshCopy[lang]
			if got := dict["sni_catalog_refresh_hint"]; got != approved.hint {
				t.Errorf("%s sni_catalog_refresh_hint = %q, want approved %q", lang, got, approved.hint)
			}
			if got := dict["sni_catalog_refresh_disabled_now"]; got != approved.disabledNow {
				t.Errorf("%s sni_catalog_refresh_disabled_now = %q, want approved %q", lang, got, approved.disabledNow)
			}
			doc, err := xhtml.Parse(strings.NewReader(sniOutcomeMarkup(t, true, dict)))
			if err != nil {
				t.Fatalf("%s: parse rendered page: %v", lang, err)
			}
			hint := sniOutcomeNodeByID(doc, "sniCatalogRefreshHint")
			if hint == nil {
				t.Fatalf("%s: rendered page has no #sniCatalogRefreshHint", lang)
			}
			if got := sniOutcomeText(hint); got != approved.hint {
				t.Errorf("%s visible #sniCatalogRefreshHint = %q, want approved %q", lang, got, approved.hint)
			}
			for _, a := range hint.Attr {
				if a.Key == "hidden" {
					t.Errorf("%s #sniCatalogRefreshHint is hidden", lang)
				}
			}
			for _, inputID := range []string{"sniCatalogRefreshCountry", "sniCatalogRefreshSnapshot"} {
				input := sniOutcomeNodeByID(doc, inputID)
				if input == nil {
					t.Fatalf("%s: rendered page has no #%s", lang, inputID)
				}
				if !sniOutcomeHasField(sniOutcomeAttr(input, "aria-describedby"), "sniCatalogRefreshHint") {
					t.Errorf("%s #%s aria-describedby does not describe sniCatalogRefreshHint", lang, inputID)
				}
			}
		}
	})

	arms := []struct{ name, responder string }{
		{"fetch rejects", "return Promise.reject(new TypeError('Failed to fetch'));"},
		{"unreadable 200 body", "return rawResponse(200, 'application/json', '');"},
		{"malformed 200 body", "return jsonResponse(200, { country: 'ru' });"},
	}
	for _, lang := range langs {
		lang := lang
		approved := sniCatalogApprovedRefreshCopy[lang]
		for _, arm := range arms {
			arm := arm
			t.Run(lang+"/"+arm.name, func(t *testing.T) {
				scenario := strings.Replace(sniOutcomeLostAckScenario, "__APPROVED_HINT__", strconv.Quote(approved.hint), -1)
				scenario = strings.Replace(scenario, "__POST_RESPONDER__", arm.responder, 1)
				sniOutcomeRun(t, nodePath, true, lang, scenario)
			})
		}
	}
}

const sniOutcomeLostAckScenario = `
await startStaleResults();
assert.equal($('sniCatalogRefreshHint').hidden, false);
assert.equal($('sniCatalogRefreshHint').textContent, __APPROVED_HINT__);
['sniCatalogRefreshCountry', 'sniCatalogRefreshSnapshot'].forEach(function(id) {
  assert.ok(($(id).getAttribute('aria-describedby') || '').split(' ').indexOf('sniCatalogRefreshHint') >= 0, id + ' describes the refresh help');
});
assert.equal($('sniCatalogRefreshError').getAttribute('role'), 'alert');
let stored = '202610';
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  assert.equal(new URL(entry.url, 'https://nexus.invalid').pathname, '/api/admin/sni-catalog/refresh');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'ru');
  assert.equal(body.snapshot, '202611');
  stored = '202611';
  __POST_RESPONDER__
};
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, 2, 'exactly one POST after an unconfirmed outcome');
assert.equal(fetchCalls[1].method, 'POST');
assert.equal(stored, '202611', 'scripted storage advanced before the acknowledgement was lost');
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed']);
assert.equal($('sniCatalogRefreshHint').hidden, false, 'persistent help stays visible');
assert.equal($('sniCatalogRefreshHint').textContent, __APPROVED_HINT__, 'persistent help stays coherent with the unconfirmed outcome');
assert.equal($('sniCatalogRefreshStatus').textContent, '');
assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), false);
assert.equal($('sniCatalogRefreshSearchHint').hidden, true, 'no success cue on an unconfirmed outcome');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false);
assert.deepEqual(refreshControlDisabled(), [false, false, false], 'refresh controls are restored');
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), 'focus returns to the refresh button');
assert.equal(preservedResultsSignature(), priorSignature, 'prior rows, summary, stale notice and notes stay byte-identical');
await settle();
assert.equal(fetchCalls.length, 2, 'no automatic GET or retry after an unconfirmed outcome');
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return jsonResponse(200, freshRuPayload());
};
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 3, 'only an explicit Search reads storage');
assert.equal(fetchCalls[2].method, 'GET');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-hostname'), 'ru.example');
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed'], 'Search does not rewrite the refresh outcome');
`

func TestSNICatalogRefreshOutcomeOneFormAcrossAttempts(t *testing.T) {
	nodePath := requireJSDOM(t)
	sniOutcomeRun(t, nodePath, true, "en", sniOutcomeOneFormScenario)
}

const sniOutcomeOneFormScenario = `
await startStaleResults();
const initialCore = coreResultsSignature();
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202610');
const stored = { ru: '202610', de: '202610', fr: '202610' };

responder = function(entry) {
  assert.equal(entry.method, 'POST');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'ru');
  assert.equal(body.snapshot, '202611');
  stored.ru = '202611';
  return jsonResponse(200, successPayload('ru', '202611', 3, 2));
};
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST']);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 2 }));
assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), true);
assert.equal($('sniCatalogRefreshSearchHint').hidden, false, 'acknowledged success shows the success-only hint');
assert.equal($('sniCatalogRefreshHint').hidden, false);
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal(coreResultsSignature(), initialCore, 'successful refresh leaves prior displayed results as they were');

responder = function(entry) { assert.equal(entry.method, 'GET'); return jsonResponse(200, freshRuPayload()); };
submit('sniCatalogSearchForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET']);
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
const ruResults = preservedResultsSignature();
const ruCore = coreResultsSignature();

const held = deferred();
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'de');
  assert.equal(body.snapshot, '202612');
  return held.promise;
};
$('sniCatalogRefreshCountry').value = 'de';
$('sniCatalogRefreshSnapshot').value = '202612';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST']);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'loading');
assert.equal($('sniCatalogRefreshForm').getAttribute('aria-busy'), 'true');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_busy', { country: 'de' }));
assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), false, 'loading drops the previous success class');
assert.equal($('sniCatalogRefreshSearchHint').hidden, true, 'admitting a new attempt hides the previous success-only hint');
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.deepEqual(refreshControlDisabled(), [true, true, true]);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), false);
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST'], 'a duplicate submit while the POST is in flight sends no request');
assert.equal(stored.de, '202610', 'scripted DE storage was not replaced');

held.reject(new TypeError('Failed to fetch'));
await settle();
assert.equal(stored.de, '202610');
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST']);
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed']);
assert.equal($('sniCatalogRefreshStatus').textContent, '', 'no success text after an unconfirmed DE attempt');
assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), false);
assert.equal($('sniCatalogRefreshSearchHint').hidden, true, 'no success hint after an unconfirmed DE attempt');
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true', 'unconfirmed outcome does not disable refresh');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogRefreshForm').hasAttribute('aria-busy'), false);
assert.deepEqual(refreshControlDisabled(), [false, false, false]);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
assert.equal(d.activeElement, $('sniCatalogRefreshBtn'), 'focus returns to the refresh button');
assert.equal(preservedResultsSignature(), ruResults, 'prior RU results stay unchanged on an unconfirmed DE attempt');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST']);

responder = function(entry) {
  assert.equal(entry.method, 'POST');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'fr');
  assert.equal(body.snapshot, '202610');
  stored.fr = '202610';
  return jsonResponse(200, successPayload('fr', '202610', 1, 0));
};
$('sniCatalogRefreshCountry').value = 'fr';
$('sniCatalogRefreshSnapshot').value = '202610';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST', 'POST']);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_success', { country: 'fr', snapshot: '202610', imported: 1, skipped: 0 }));
assert.equal($('sniCatalogRefreshSearchHint').hidden, false, 'a later acknowledged success shows its own hint');
assert.equal(coreResultsSignature(), ruCore, 'the second success leaves prior results untouched');

$('sniCatalogRefreshCountry').value = 'R1';
$('sniCatalogRefreshCountry').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST', 'POST'], 'an invalid submit sends no POST');
assert.equal($('sniCatalogRefreshSearchHint').hidden, true, 'an invalid submit hides the previous success hint');
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_invalid_country']);
assert.equal($('sniCatalogRefreshStatus').textContent, '');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'error');
assert.equal($('sniCatalogRefreshCountry').getAttribute('aria-invalid'), 'true');
assert.equal(d.activeElement, $('sniCatalogRefreshCountry'), 'the invalid field takes focus');
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true', 'validation failure does not disable refresh');

responder = function() {
  return typedResponse(403, 'application/json; charset=utf-8', { error: 'sni_catalog_disabled', detail: 'disabled; set SNI_CATALOG_REFRESH_ENABLED' });
};
$('sniCatalogRefreshCountry').value = 'de';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST', 'POST', 'POST']);
assert.equal($('sniCatalogRefreshError').textContent, tr('sni_catalog_refresh_disabled_now') + ': disabled; set SNI_CATALOG_REFRESH_ENABLED');
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'false');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
assert.deepEqual(refreshControlDisabled(), [true, true, true]);
assert.equal($('sniCatalogRefreshSearchHint').hidden, true);
submit('sniCatalogRefreshForm');
await settle();
assert.deepEqual(trace(), ['GET', 'POST', 'GET', 'POST', 'POST', 'POST'], 'a disabled refusal prevents a later POST');
assert.equal(coreResultsSignature(), ruCore);
`

func TestSNICatalogRefreshOutcomeRefusalProvenance(t *testing.T) {
	nodePath := requireJSDOM(t)
	t.Run("confirmed positives and genuine disabled refusal", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", `
await startStaleResults();
await expectConfirmed('400 invalid_parameter', 'de', '202612', function() {
  return typedResponse(400, 'application/json; charset=utf-8', { error: 'invalid_parameter', detail: 'snapshot must be a YYYYMM month' });
}, tr('sni_catalog_refresh_invalid') + ': snapshot must be a YYYYMM month');
await expectConfirmed('403 forbidden', 'de', '202612', function() {
  return typedResponse(403, 'application/json; charset=utf-8', { error: 'forbidden', detail: 'Admin privileges required' });
}, tr('sni_catalog_refresh_failed') + ': Admin privileges required');
await expectConfirmed('409 stale_snapshot', 'de', '202612', function() {
  return typedResponse(409, 'application/json; charset=utf-8', { error: 'stale_snapshot', detail: 'offered snapshot is older' });
}, tr('sni_catalog_refresh_stale') + ': offered snapshot is older');
await expectConfirmed('502 sni_catalog_refresh_failed', 'de', '202612', function() {
  return typedResponse(502, 'application/json', { error: 'sni_catalog_refresh_failed', detail: 'upstream unavailable' });
}, tr('sni_catalog_refresh_failed') + ': upstream unavailable');
await submitRefreshOnce('de', '202612', function() {
  return typedResponse(403, 'application/json; charset=utf-8', { error: 'sni_catalog_disabled', detail: 'disabled; set SNI_CATALOG_REFRESH_ENABLED' });
});
assert.equal($('sniCatalogRefreshError').textContent, tr('sni_catalog_refresh_disabled_now') + ': disabled; set SNI_CATALOG_REFRESH_ENABLED');
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'false');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'disabled');
assert.deepEqual(refreshControlDisabled(), [true, true, true]);
assert.equal($('sniCatalogRefreshDisabledHint').hidden, false);
assert.equal($('sniCatalogRefreshSearchHint').hidden, true);
assert.equal($('sniCatalogRefreshSpinner').classList.contains('hidden'), true);
assert.equal(d.activeElement, $('sniCatalogTitle'), 'focus falls back to the heading');
const blocked = fetchCalls.length;
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, blocked, 'disabled refresh sends no later POST');
responder = function(entry) { assert.equal(entry.method, 'GET'); return jsonResponse(200, freshRuPayload()); };
$('sniCatalogQuery').value = 'fresh';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, blocked + 1, 'Search stays available after the disabled flip');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
`)
	})

	t.Run("format lookalikes stay unconfirmed", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", `
await startStaleResults();
await expectUnconfirmed('403 text/plain forbidden', 'de', '202612', function() { return rawResponse(403, 'text/plain', 'forbidden'); });
await expectUnconfirmed('403 html title forbidden', 'de', '202612', function() { return rawResponse(403, 'text/html', '<html><head><title>forbidden</title></head></html>'); });
await expectUnconfirmed('403 missing media type forbidden', 'de', '202612', function() { return rawResponse(403, '', 'forbidden'); });
await expectUnconfirmed('403 text/plain exact JSON body', 'de', '202612', function() { return rawResponse(403, 'text/plain', JSON.stringify({ error: 'forbidden', detail: 'Admin privileges required' })); });
await expectUnconfirmed('403 text/application/json parseable body', 'de', '202612', function() { return typedResponse(403, 'text/application/json', { error: 'forbidden', detail: 'Admin privileges required' }); });
`)
	})

	t.Run("envelope and raw disabled lookalikes stay unconfirmed", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", `
await startStaleResults();
await expectUnconfirmed('403 json missing detail', 'de', '202612', function() { return typedResponse(403, 'application/json', { error: 'forbidden' }); });
await expectUnconfirmed('403 json wrong-typed detail', 'de', '202612', function() { return typedResponse(403, 'application/json', { error: 'forbidden', detail: 42 }); });
await expectUnconfirmed('403 json non-object body', 'de', '202612', function() { return typedResponse(403, 'application/json', ['forbidden']); });
await expectUnconfirmed('403 raw disabled text', 'de', '202612', function() { return rawResponse(403, 'text/plain', 'sni_catalog_disabled'); });
await expectUnconfirmed('403 raw disabled html title', 'de', '202612', function() { return rawResponse(403, 'text/html', '<html><head><title>sni_catalog_disabled</title></head></html>'); });
await expectUnconfirmed('403 text/plain exact disabled JSON', 'de', '202612', function() { return rawResponse(403, 'text/plain', JSON.stringify({ error: 'sni_catalog_disabled', detail: 'disabled; set SNI_CATALOG_REFRESH_ENABLED' })); });
`)
	})

	t.Run("unknown unreadable abort controls stay unconfirmed", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", `
await startStaleResults();
await expectUnconfirmed('500 database_error', 'de', '202612', function() { return typedResponse(500, 'application/json', { error: 'database_error', detail: 'Failed to store SNI catalog snapshot' }); });
await expectUnconfirmed('500 mismatched refresh_failed', 'de', '202612', function() { return typedResponse(500, 'application/json', { error: 'sni_catalog_refresh_failed', detail: 'status/code mismatch' }); });
await expectUnconfirmed('502 unreadable JSON body', 'de', '202612', function() { return rawResponse(502, 'application/json', ''); });
await expectUnconfirmed('502 html proxy page', 'de', '202612', function() { return rawResponse(502, 'text/html', '<html><head><title>502 Bad Gateway</title></head></html>'); });
await expectUnconfirmed('204 empty unusable response', 'de', '202612', function() { return typedResponse(204, 'application/json', {}); });
await expectUnconfirmed('transport abort', 'de', '202612', function() { return Promise.reject(Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' })); });
await expectUnconfirmed('body read failure', 'de', '202612', function() { return readFailureResponse(502, 'text/plain'); });
`)
	})
}

func TestAPIClientStructuredErrorProvenanceCompatibility(t *testing.T) {
	nodePath := requireJSDOM(t)
	apiJS, err := StaticFS.ReadFile("static/js/api.js")
	if err != nil {
		t.Fatalf("read api.js: %v", err)
	}
	apiJSON, _ := json.Marshal(string(apiJS))
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const apiCode = %s;
const dom = new JSDOM('<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf-test"></head><body></body></html>', {
  url: 'https://nexus.invalid/settings',
  runScripts: 'outside-only'
});
const w = dom.window;
const sym = Object.getOwnPropertySymbols(w.location)[0];
const locationImpl = w.location[sym];
let navTarget = null;
locationImpl._locationObjectSetterNavigate = function(url) { navTarget = url; };
const toasts = [];
w.UI = { toast: function(message, kind) { toasts.push({ message: message, kind: kind }); } };
w.eval(apiCode);
const API = w.API;
assert.ok(API && typeof API.post === 'function');

const observedFetch = [];
let currentResponse = null;
w.fetch = async function(target, opts) {
  observedFetch.push({ url: target, options: opts || {} });
  if (typeof currentResponse === 'function') {
    return currentResponse();
  }
  return currentResponse;
};
function response(status, contentType, jsonFn, textFn) {
  return {
    status: status,
    ok: status >= 200 && status < 300,
    statusText: '',
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? contentType : ''; } },
    clone: function() { return { json: jsonFn }; },
    json: jsonFn,
    text: textFn
  };
}
function jsonPayload(payload) { return function() { return Promise.resolve(payload); }; }
function textPayload(text) { return function() { return Promise.resolve(text); }; }
const payload = { error: 'forbidden', detail: 'Admin privileges required' };
async function call(apiOptions, makeResponse) {
  currentResponse = makeResponse;
  toasts.length = 0;
  navTarget = null;
  try {
    const value = await API.post('/api/admin/sni-catalog/refresh', { country: 'ru' }, apiOptions);
    return { resolved: value };
  } catch (err) {
    return { err: err };
  }
}
function summarized(result) {
  assert.ok(result.err, 'expected rejection');
  const err = result.err;
  return {
    status: err.status,
    message: err.message,
    data: err.data,
    keys: Object.keys(err).sort(),
    hasProvenance: Object.prototype.hasOwnProperty.call(err, 'structuredErrorProvenance'),
    provenanceValue: err.structuredErrorProvenance
  };
}
const optIn = { structuredErrorProvenance: true };
const jsonError = function() { return response(403, 'application/json', jsonPayload(payload), textPayload(JSON.stringify(payload))); };
const jsonCharsetError = function() { return response(403, 'application/json; charset=utf-8', jsonPayload(payload), textPayload(JSON.stringify(payload))); };
const plainError = function() { return response(403, 'text/plain', jsonPayload(undefined), textPayload('forbidden')); };
const htmlError = function() { return response(403, 'text/html', jsonPayload(undefined), textPayload('<html><head><title>forbidden</title></head></html>')); };
const mislabeledJson = function() { return response(403, 'text/plain', jsonPayload(undefined), textPayload(JSON.stringify(payload))); };

(async function() {
// Opt-out default: generic JSON, plain, HTML and mislabeled parseable JSON stay unchanged.
const optOutJson = summarized(await call(undefined, jsonError));
assert.equal(optOutJson.status, 403);
assert.equal(optOutJson.message, 'Admin privileges required');
assert.deepEqual(optOutJson.data, payload);
assert.deepEqual(optOutJson.keys, ['data', 'status']);
assert.equal(optOutJson.hasProvenance, false, 'opt-out JSON error carries no provenance');
assert.deepEqual(toasts, [{ message: 'Admin privileges required', kind: 'error' }]);

const optOutPlain = summarized(await call(undefined, plainError));
assert.equal(optOutPlain.status, 403);
assert.equal(optOutPlain.message, 'forbidden');
assert.deepEqual(optOutPlain.data, { error: 'forbidden' });
assert.equal(optOutPlain.hasProvenance, false);
assert.deepEqual(toasts, [{ message: 'forbidden', kind: 'error' }]);

const optOutHtml = summarized(await call(undefined, htmlError));
assert.equal(optOutHtml.status, 403);
assert.equal(optOutHtml.message, 'forbidden');
assert.deepEqual(optOutHtml.data, { error: 'forbidden' });
assert.equal(optOutHtml.hasProvenance, false);

const optOutMislabeled = summarized(await call(undefined, mislabeledJson));
assert.equal(optOutMislabeled.status, 403);
assert.equal(optOutMislabeled.message, 'Admin privileges required');
assert.deepEqual(optOutMislabeled.data, payload);
assert.equal(optOutMislabeled.hasProvenance, false, 'JSON.parse fallback never carries provenance');
assert.deepEqual(toasts, [{ message: 'Admin privileges required', kind: 'error' }]);

// Opt-in changes only the positive provenance property on a normal JSON error.
const optInJson = summarized(await call(optIn, jsonError));
assert.equal(optInJson.status, optOutJson.status);
assert.equal(optInJson.message, optOutJson.message);
assert.deepEqual(optInJson.data, optOutJson.data);
assert.deepEqual(optInJson.keys, ['data', 'status', 'structuredErrorProvenance']);
assert.equal(optInJson.hasProvenance, true);
assert.equal(optInJson.provenanceValue, true);
assert.deepEqual(toasts, [{ message: 'Admin privileges required', kind: 'error' }]);

const optInCharset = summarized(await call(optIn, jsonCharsetError));
assert.equal(optInCharset.hasProvenance, true, 'media-type parameters are allowed');
assert.equal(optInCharset.provenanceValue, true);
assert.equal(optInCharset.status, 403);
assert.equal(optInCharset.message, 'Admin privileges required');
assert.deepEqual(optInCharset.data, payload);

const optInPlain = summarized(await call(optIn, plainError));
assert.equal(optInPlain.hasProvenance, false, 'plain fallback never carries provenance');
assert.equal(optInPlain.status, 403);
assert.equal(optInPlain.message, 'forbidden');
assert.deepEqual(optInPlain.data, { error: 'forbidden' });

const optInHtml = summarized(await call(optIn, htmlError));
assert.equal(optInHtml.hasProvenance, false);
assert.equal(optInHtml.status, optOutHtml.status);
assert.equal(optInHtml.message, optOutHtml.message);
assert.deepEqual(optInHtml.data, optOutHtml.data);

const optInMislabeled = summarized(await call(optIn, mislabeledJson));
assert.equal(optInMislabeled.hasProvenance, false, 'legacy JSON.parse(text) success never carries provenance');
assert.equal(optInMislabeled.status, optOutMislabeled.status);
assert.equal(optInMislabeled.message, optOutMislabeled.message);
assert.deepEqual(optInMislabeled.data, optOutMislabeled.data);

const optInSubstringToken = summarized(await call(optIn, function() {
  return response(403, 'text/application/json', jsonPayload(payload), textPayload(JSON.stringify(payload)));
}));
assert.equal(optInSubstringToken.hasProvenance, false, 'substring match is not the exact declared media-type token');
assert.equal(optInSubstringToken.status, 403);
assert.equal(optInSubstringToken.message, 'Admin privileges required');
assert.deepEqual(optInSubstringToken.data, payload);

const optInMissingType = summarized(await call(optIn, function() {
  return response(403, '', jsonPayload(undefined), textPayload(JSON.stringify(payload)));
}));
assert.equal(optInMissingType.hasProvenance, false, 'missing media type carries no provenance');
assert.deepEqual(optInMissingType.data, payload);

const optInDecodeFailure = summarized(await call(optIn, function() {
  return response(502, 'application/json', function() { return Promise.reject(new SyntaxError('unreadable body')); }, textPayload(''));
}));
assert.equal(optInDecodeFailure.status, 502);
assert.equal(optInDecodeFailure.message, 'Failed to parse server response');
assert.equal(optInDecodeFailure.hasProvenance, false, 'decode failure carries no provenance');
assert.deepEqual(toasts, [{ message: 'Failed to parse server response', kind: 'error' }]);

const transportResult = await call(optIn, function() { throw new TypeError('Failed to fetch'); });
assert.ok(transportResult.err, 'transport rejection must reject');
assert.equal(transportResult.err.message, 'Failed to fetch');
assert.equal(Object.prototype.hasOwnProperty.call(transportResult.err, 'structuredErrorProvenance'), false, 'transport rejection carries no provenance');
assert.equal(toasts.length, 0);

const authResult = await call(optIn, function() {
  return response(401, 'application/json', jsonPayload({ error: 'unauthorized' }), textPayload(''));
});
assert.ok(authResult.err);
assert.equal(authResult.err.message, 'Session expired');
assert.equal(authResult.err.status, 401);
assert.equal(Object.prototype.hasOwnProperty.call(authResult.err, 'structuredErrorProvenance'), false, 'early 401 handling carries no provenance');
assert.ok(navTarget, '401 still redirects to /login');

const forcedResult = await call(optIn, function() {
  return response(403, 'application/json', jsonPayload({ password_change_required: true }), textPayload(''));
});
assert.ok(forcedResult.err);
assert.equal(forcedResult.err.message, 'Password change required');
assert.equal(forcedResult.err.status, 403);
assert.equal(Object.prototype.hasOwnProperty.call(forcedResult.err, 'structuredErrorProvenance'), false, 'early forced-password handling carries no provenance');
assert.ok(navTarget, 'forced password still redirects');

const optOutSuccess = await call(undefined, function() {
  return response(200, 'application/json', jsonPayload({ ok: true }), textPayload(''));
});
assert.equal(optOutSuccess.err, undefined);
assert.deepEqual(optOutSuccess.resolved, { ok: true });
const optInSuccess = await call(optIn, function() {
  return response(200, 'application/json; charset=utf-8', jsonPayload({ ok: true }), textPayload(''));
});
assert.equal(optInSuccess.err, undefined);
assert.deepEqual(optInSuccess.resolved, { ok: true });

observedFetch.forEach(function(observed, index) {
  assert.equal(Object.prototype.hasOwnProperty.call(observed.options, 'structuredErrorProvenance'), false, 'option leak to fetch at ' + index);
  assert.deepEqual(Object.keys(observed.options.headers || {}).sort(), ['Content-Type', 'X-CSRF-Token'], 'unexpected fetch headers at ' + index);
  assert.equal(observed.options.headers['Content-Type'].indexOf('structuredErrorProvenance'), -1, 'header value leak at ' + index);
  assert.equal(observed.options.headers['X-CSRF-Token'].indexOf('structuredErrorProvenance'), -1, 'token value leak at ' + index);
  assert.equal(typeof observed.options.body, 'string', 'body must stay a JSON string at ' + index);
  assert.equal(observed.options.body, JSON.stringify({ country: 'ru' }), 'body must not carry the option at ' + index);
  assert.deepEqual(Object.keys(observed.options).sort(), ['body', 'headers', 'method'], 'fetch options carry only transport fields at ' + index);
});

console.log('API_PROVENANCE_COMPAT_OK');
dom.window.close();
})().catch(function(err) {
  console.error(err && err.stack || err);
  process.exit(1);
});
`, string(apiJSON))
	out, err := execNodeScript(nodePath, script)
	if err != nil || !strings.Contains(string(out), "API_PROVENANCE_COMPAT_OK") {
		t.Fatalf("API provenance compatibility scenario failed: %v\n%s", err, out)
	}
}
