package web

// Focused coverage for refresh success validation (#1137 owner review P2):
// only a trusted application/json 2xx acknowledgement from the existing
// refresh endpoint, matching the normalized request and the handler contract,
// may show success. Every other 2xx acknowledgement follows the existing
// unconfirmed-outcome path without touching prior results or issuing a GET.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func sniSuccessJSString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

const sniSuccessAcceptedScenario = `
await startStaleResults();
const coreBefore = coreResultsSignature();
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  assert.equal(new URL(entry.url, 'https://nexus.invalid').pathname, '/api/admin/sni-catalog/refresh');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'ru');
  assert.equal(body.snapshot, '202611');
  return typedResponse(200, 'application/json; charset=utf-8', successPayload('ru', '202611', 3, 2));
};
const baseline = fetchCalls.length;
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, baseline + 1, 'exactly one POST');
assert.equal(fetchCalls[fetchCalls.length - 1].method, 'POST');
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 2 }));
assert.equal($('sniCatalogRefreshStatus').classList.contains('settings-notice-success'), true);
assert.equal($('sniCatalogRefreshSearchHint').hidden, false, 'validated success shows the attempt-scoped search hint');
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal($('sniCatalogAttribution').textContent, 'Refreshed attribution');
assert.equal($('sniCatalogBucketNote').textContent, 'Refreshed bucket note');
assert.equal($('sniCatalogCountryNote').textContent, 'Refreshed country note');
assert.equal(coreResultsSignature(), coreBefore, 'validated success leaves prior displayed results unchanged');
assert.deepEqual(refreshControlDisabled(), [false, false, false]);
assert.equal(d.activeElement, $('sniCatalogRefreshBtn'));
await settle();
assert.equal(fetchCalls.length, baseline + 1, 'a validated success issues no automatic GET or retry');
`

const sniSuccessBlankSnapshotScenario = `
await startStaleResults();
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  const body = JSON.parse(entry.body);
  assert.equal(body.country, 'ru');
  assert.equal(Object.prototype.hasOwnProperty.call(body, 'snapshot'), false, 'an empty snapshot stays omitted from the request');
  return typedResponse(200, 'application/json; charset=utf-8', successPayload('ru', '202611', 1, 0));
};
const baseline = fetchCalls.length;
$('sniCatalogRefreshCountry').value = ' RU ';
$('sniCatalogRefreshSnapshot').value = '';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.equal(fetchCalls.length, baseline + 1);
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 1, skipped: 0 }));
assert.equal($('sniCatalogRefreshSearchHint').hidden, false);
assert.equal($('sniCatalogRefreshError').textContent, '');
assert.equal($('sniCatalogCard').getAttribute('data-refresh-enabled'), 'true');
await settle();
assert.equal(fetchCalls.length, baseline + 1, 'blank-snapshot success issues no automatic GET');
`

func TestSNICatalogRefreshSuccessValidationAcceptsTrustedJSON(t *testing.T) {
	nodePath := requireJSDOM(t)
	t.Run("requested country and snapshot with application/json charset", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", sniSuccessAcceptedScenario)
	})
	t.Run("blank snapshot request accepts returned valid snapshot", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", sniSuccessBlankSnapshotScenario)
	})
}

const sniSuccessRejectedScenario = `
await startStaleResults();
async function rejected(label, country, snapshot, factory) {
  await expectUnconfirmed(label, country, snapshot, factory);
  assert.equal($('sniCatalogSearchBtn').disabled, false, label + ': Search stays available');
  assert.equal($('sniCatalogQuery').disabled, false, label + ': Search input stays editable');
  assert.equal($('sniCatalogSearchError').textContent, '', label + ': Search surface stays clean');
  assert.equal($('sniCatalogRefreshError').getAttribute('role'), 'alert', label + ': failure uses the alert region');
}
await rejected(%s, %s, %s, function() {
%s
});
const remaining = fetchCalls.length;
await settle();
assert.equal(fetchCalls.length, remaining, 'no retry after a rejected success acknowledgement');
`

func TestSNICatalogRefreshSuccessValidationRejectsUntrustedOrInvalid(t *testing.T) {
	nodePath := requireJSDOM(t)
	base := "successPayload('ru', '202611', 3, 2)"
	arms := []struct {
		name, country, snapshot, factory string
	}{
		{"country mismatch", "ru", "202611", "return typedResponse(200, 'application/json', successPayload('de', '202611', 3, 2));"},
		{"uppercase response country", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { country: 'RU' }));"},
		{"invalid response country", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { country: 'r1' }));"},
		{"invalid snapshot month", "ru", "", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { snapshot: '202613' }));"},
		{"invalid snapshot shape", "ru", "", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { snapshot: '2026-1' }));"},
		{"snapshot mismatch", "ru", "202611", "return typedResponse(200, 'application/json', successPayload('ru', '202610', 3, 2));"},
		{"negative imported", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { imported: -1 }));"},
		{"float imported", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { imported: 1.5 }));"},
		{"NaN imported", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { imported: NaN }));"},
		{"non-number imported", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { imported: '3' }));"},
		{"missing imported", "ru", "202611", "const p = " + base + "; delete p.imported; return typedResponse(200, 'application/json', p);"},
		{"negative skipped", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { skipped: -1 }));"},
		{"float skipped", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { skipped: 1.5 }));"},
		{"NaN skipped", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { skipped: NaN }));"},
		{"non-number skipped", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { skipped: '2' }));"},
		{"missing skipped", "ru", "202611", "const p = " + base + "; delete p.skipped; return typedResponse(200, 'application/json', p);"},
		{"missing reference_only", "ru", "202611", "const p = " + base + "; delete p.reference_only; return typedResponse(200, 'application/json', p);"},
		{"false reference_only", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { reference_only: false }));"},
		{"non-boolean reference_only", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { reference_only: 'true' }));"},
		{"missing source_url", "ru", "202611", "const p = " + base + "; delete p.source_url; return typedResponse(200, 'application/json', p);"},
		{"wrong-typed source_url", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { source_url: 42 }));"},
		{"missing imported_at", "ru", "202611", "const p = " + base + "; delete p.imported_at; return typedResponse(200, 'application/json', p);"},
		{"wrong-typed imported_at", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { imported_at: null }));"},
		{"missing attribution", "ru", "202611", "const p = " + base + "; delete p.attribution; return typedResponse(200, 'application/json', p);"},
		{"wrong-typed attribution", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { attribution: 7 }));"},
		{"missing bucket_note", "ru", "202611", "const p = " + base + "; delete p.bucket_note; return typedResponse(200, 'application/json', p);"},
		{"wrong-typed bucket_note", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { bucket_note: ['x'] }));"},
		{"missing country_note", "ru", "202611", "const p = " + base + "; delete p.country_note; return typedResponse(200, 'application/json', p);"},
		{"wrong-typed country_note", "ru", "202611", "return typedResponse(200, 'application/json', Object.assign({}, " + base + ", { country_note: { note: 'x' } }));"},
		{"array body", "ru", "202611", "return typedResponse(200, 'application/json', [" + base + "]);"},
		{"null body", "ru", "202611", "return typedResponse(200, 'application/json', null);"},
		{"string body", "ru", "202611", "return typedResponse(200, 'application/json', 'ok');"},
		{"number body", "ru", "202611", "return typedResponse(200, 'application/json', 7);"},
		{"undefined parsed body", "ru", "202611", "return typedResponse(200, 'application/json', undefined);"},
		{"204 JSON-looking body", "ru", "202611", "return typedResponse(204, 'application/json', " + base + ");"},
		{"text/plain fallback JSON success", "ru", "202611", "return rawResponse(200, 'text/plain', JSON.stringify(" + base + "));"},
		{"HTML fallback JSON success", "ru", "202611", "return rawResponse(200, 'text/html', JSON.stringify(" + base + "));"},
		{"missing media type fallback JSON success", "ru", "202611", "return rawResponse(200, '', JSON.stringify(" + base + "));"},
		{"text/application/json success", "ru", "202611", "return typedResponse(200, 'text/application/json', " + base + ");"},
		{"application/json-patch+json success", "ru", "202611", "return typedResponse(200, 'application/json-patch+json', " + base + ");"},
		{"unreadable application/json body with valid text", "ru", "202611", "return rawResponse(200, 'application/json', JSON.stringify(" + base + "));"},
		{"malformed application/json body", "ru", "202611", "return rawResponse(200, 'application/json', '{\"country\":\"ru\"');"},
		{"empty application/json body", "ru", "202611", "return rawResponse(200, 'application/json', '');"},
		{"body read failure", "ru", "202611", "return readFailureResponse(200, 'application/json');"},
	}
	for _, arm := range arms {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			scenario := fmt.Sprintf(sniSuccessRejectedScenario,
				sniSuccessJSString(arm.name), sniSuccessJSString(arm.country), sniSuccessJSString(arm.snapshot), arm.factory)
			sniOutcomeRun(t, nodePath, true, "en", scenario)
		})
	}
}

const sniSuccessSearchAvailableScenario = `
await startStaleResults();
await expectUnconfirmed('text/plain acknowledgement followed by explicit Search', 'ru', '202611', function() {
  return rawResponse(200, 'text/plain', JSON.stringify(successPayload('ru', '202611', 3, 2)));
});
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return jsonResponse(200, freshRuPayload());
};
$('sniCatalogQuery').value = 'fresh';
submit('sniCatalogSearchForm');
await settle();
assert.equal(fetchCalls.length, 3, 'only the explicit Search reads storage');
assert.equal(fetchCalls[2].method, 'GET');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
assert.equal($('sniCatalogRows').children[0].getAttribute('data-hostname'), 'ru.example');
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed'], 'explicit Search does not rewrite the refresh outcome');
`

const sniSuccessCommitThenRejectedScenario = `
await startStaleResults();
let stored = '202610';
await expectUnconfirmed('untrusted acknowledgement after commit', 'ru', '202611', function() {
  stored = '202611';
  return rawResponse(200, 'text/plain', JSON.stringify(successPayload('ru', '202611', 3, 2)));
});
assert.equal(stored, '202611', 'upstream storage advanced before the acknowledgement was rejected');
responder = function(entry) {
  assert.equal(entry.method, 'GET');
  return jsonResponse(200, freshRuPayload());
};
submit('sniCatalogSearchForm');
await settle();
assert.equal($('sniCatalogRows').children[0].getAttribute('data-snapshot'), '202611');
assert.equal($('sniCatalogRefreshError').textContent, translations['sni_catalog_refresh_unconfirmed'], 'the explicit Search reports the stored data without rewriting the rejected acknowledgement');
`

func TestSNICatalogRejectedSuccessLeavesExplicitSearchAvailable(t *testing.T) {
	nodePath := requireJSDOM(t)
	t.Run("explicit Search works after rejection", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", sniSuccessSearchAvailableScenario)
	})
	t.Run("rejected acknowledgement may follow a committed refresh", func(t *testing.T) {
		sniOutcomeRun(t, nodePath, true, "en", sniSuccessCommitThenRejectedScenario)
	})
}

const sniSuccessClearsPriorSuccessScenario = `
await startStaleResults();
responder = function(entry) {
  assert.equal(entry.method, 'POST');
  return typedResponse(200, 'application/json; charset=utf-8', successPayload('ru', '202611', 3, 2));
};
$('sniCatalogRefreshCountry').value = 'ru';
$('sniCatalogRefreshSnapshot').value = '202611';
$('sniCatalogRefreshBtn').focus();
submit('sniCatalogRefreshForm');
await settle();
assert.equal($('sniCatalogRefreshForm').getAttribute('data-state'), 'success');
assert.equal($('sniCatalogRefreshStatus').textContent, tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 2 }));
assert.equal($('sniCatalogRefreshSearchHint').hidden, false);
assert.equal($('sniCatalogAttribution').textContent, 'Refreshed attribution');
priorSignature = preservedResultsSignature();
await expectUnconfirmed('invalid acknowledgement after a validated success', 'de', '202612', function() {
  return rawResponse(200, 'text/plain', JSON.stringify(Object.assign({}, successPayload('de', '202612', 5, 1), {
    attribution: 'Invalid attribution', bucket_note: 'Invalid bucket', country_note: 'Invalid country'
  })));
});
assert.equal($('sniCatalogRefreshStatus').textContent, '', 'prior success status is cleared');
assert.equal($('sniCatalogRefreshSearchHint').hidden, true, 'prior success hint is cleared');
assert.equal($('sniCatalogAttribution').textContent, 'Refreshed attribution', 'prior notes are preserved');
assert.equal($('sniCatalogBucketNote').textContent, 'Refreshed bucket note');
assert.equal($('sniCatalogCountryNote').textContent, 'Refreshed country note');
assert.deepEqual(trace(), ['GET', 'POST', 'POST'], 'only explicit attempts made requests');
`

func TestSNICatalogRejectedSuccessClearsPriorSuccessSurface(t *testing.T) {
	nodePath := requireJSDOM(t)
	sniOutcomeRun(t, nodePath, true, "en", sniSuccessClearsPriorSuccessScenario)
}

func TestAPIClientStructuredSuccessProvenanceCompatibility(t *testing.T) {
	nodePath := requireJSDOM(t)
	apiJS, err := StaticFS.ReadFile("static/js/api.js")
	if err != nil {
		t.Fatalf("read api.js: %v", err)
	}
	apiJSON, _ := json.Marshal(string(apiJS))
	scenario := jsdomBootstrapSnippet + fmt.Sprintf(`const apiCode = %s;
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
const observed = [];
let currentResponse = null;
w.fetch = async function(target, opts) {
  observed.push({ url: target, options: opts || {} });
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
const payload = { country: 'ru', ok: true };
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
function jsonOk(status, contentType, value) {
  return function() { return response(status, contentType, jsonPayload(value), textPayload(JSON.stringify(value))); };
}
const optIn = { structuredSuccessProvenance: true };
(async function() {
const defaultJson = await call(undefined, jsonOk(200, 'application/json', payload));
assert.equal(defaultJson.err, undefined);
assert.deepEqual(defaultJson.resolved, payload, 'default caller still receives the bare parsed body');
assert.equal(Object.prototype.hasOwnProperty.call(defaultJson.resolved, 'structuredSuccessProvenance'), false);

const defaultFallback = await call(undefined, function() {
  return response(200, 'text/plain', jsonPayload(undefined), textPayload(JSON.stringify(payload)));
});
assert.equal(defaultFallback.err, undefined);
assert.deepEqual(defaultFallback.resolved, payload, 'default caller keeps text fallback parsing');

const defaultError = await call(undefined, function() {
  return response(403, 'application/json', jsonPayload({ error: 'forbidden', detail: 'Admin privileges required' }), textPayload(''));
});
assert.ok(defaultError.err);
assert.equal(defaultError.err.status, 403);
assert.equal(defaultError.err.message, 'Admin privileges required');
assert.deepEqual(Object.keys(defaultError.err).sort(), ['data', 'status'], 'default error shape is unchanged');

const optJson = await call(optIn, jsonOk(200, 'application/json', payload));
assert.equal(optJson.err, undefined);
assert.deepEqual(Object.keys(optJson.resolved).sort(), ['data', 'structuredSuccessProvenance']);
assert.equal(optJson.resolved.structuredSuccessProvenance, true);
assert.deepEqual(optJson.resolved.data, payload);

const optCharset = await call(optIn, jsonOk(200, 'application/json; charset=utf-8', payload));
assert.equal(optCharset.resolved.structuredSuccessProvenance, true, 'media-type parameters are allowed');
assert.deepEqual(optCharset.resolved.data, payload);

const optText = await call(optIn, function() {
  return response(200, 'text/plain', jsonPayload(undefined), textPayload(JSON.stringify(payload)));
});
assert.equal(optText.resolved.structuredSuccessProvenance, false, 'text fallback never carries success provenance');
assert.deepEqual(optText.resolved.data, payload);

const optHtml = await call(optIn, function() {
  return response(200, 'text/html', jsonPayload(undefined), textPayload(JSON.stringify(payload)));
});
assert.equal(optHtml.resolved.structuredSuccessProvenance, false, 'HTML fallback never carries success provenance');
assert.deepEqual(optHtml.resolved.data, payload);

const optMissingType = await call(optIn, function() {
  return response(200, '', jsonPayload(undefined), textPayload(JSON.stringify(payload)));
});
assert.equal(optMissingType.resolved.structuredSuccessProvenance, false, 'missing media type never carries success provenance');

const optWrongToken = await call(optIn, jsonOk(200, 'text/application/json', payload));
assert.equal(optWrongToken.resolved.structuredSuccessProvenance, false, 'substring media type is not the application/json token');

const optJsonPatch = await call(optIn, jsonOk(200, 'application/json-patch+json', payload));
assert.equal(optJsonPatch.resolved.structuredSuccessProvenance, false, 'application/json-patch+json is not the application/json token');

const optUnreadable = await call(optIn, function() {
  return response(200, 'application/json', function() { return Promise.reject(new SyntaxError('unreadable body')); }, textPayload(JSON.stringify(payload)));
});
assert.equal(optUnreadable.err, undefined);
assert.equal(optUnreadable.resolved.structuredSuccessProvenance, false, 'read failure carries no success provenance');
assert.deepEqual(optUnreadable.resolved.data, { error: 'Failed to parse server response' });

const opt204 = await call(optIn, jsonOk(204, 'application/json', payload));
assert.equal(opt204.err, undefined);
assert.equal(opt204.resolved.structuredSuccessProvenance, false, '204 shortcut carries no success provenance');
assert.deepEqual(opt204.resolved.data, {});

const transport = await call(optIn, function() { throw new TypeError('Failed to fetch'); });
assert.ok(transport.err);
assert.equal(transport.err.message, 'Failed to fetch');
assert.equal(Object.prototype.hasOwnProperty.call(transport.err, 'structuredSuccessProvenance'), false);

const unauthorized = await call(optIn, function() {
  return response(401, 'application/json', jsonPayload({ error: 'unauthorized' }), textPayload(''));
});
assert.ok(unauthorized.err);
assert.equal(unauthorized.err.status, 401);
assert.equal(unauthorized.err.message, 'Session expired');
assert.ok(navTarget, '401 redirect still fires with success provenance enabled');

observed.forEach(function(entry, index) {
  assert.equal(Object.prototype.hasOwnProperty.call(entry.options, 'structuredSuccessProvenance'), false, 'option must not leak to fetch at ' + index);
  assert.deepEqual(Object.keys(entry.options).sort(), ['body', 'headers', 'method'], 'fetch options unchanged at ' + index);
  assert.equal(entry.options.headers['X-CSRF-Token'], 'csrf-test', 'CSRF header preserved at ' + index);
  assert.equal(entry.options.headers['Content-Type'], 'application/json', 'JSON content type preserved at ' + index);
  assert.equal(entry.options.body, JSON.stringify({ country: 'ru' }), 'request body unchanged at ' + index);
});

console.log('API_SUCCESS_PROVENANCE_COMPAT_OK');
dom.window.close();
})().catch(function(err) {
  console.error(err && err.stack || err);
  process.exit(1);
});
`, string(apiJSON))
	out, err := execNodeScript(nodePath, scenario)
	if err != nil || !strings.Contains(string(out), "API_SUCCESS_PROVENANCE_COMPAT_OK") {
		t.Fatalf("API success provenance compatibility scenario failed: %v\n%s", err, out)
	}
}
