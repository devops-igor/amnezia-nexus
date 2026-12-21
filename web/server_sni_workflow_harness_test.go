package web

// Shared JSDOM harness prelude for the country-aware Find Best SNIs workflow
// panel tests. The Node scenario bodies live in server_sni_workflow_test.go;
// this const is kept apart so each Go test file stays below the size ceiling.

import "regexp"

// The server page's classic bootstrap script binds the selected server ID as a
// lexical constant; tests load that same rendered script after the controllers.
var serverSniBootstrapScriptRe = regexp.MustCompile(`(?s)<script>\s*(const SERVER_ID\s*=\s*\d+\s*;\s*initServerTelemetry\(\);)\s*</script>`)

var serverSniBootstrapServerIDRe = regexp.MustCompile(`const SERVER_ID\s*=\s*42\s*;`)

const sniWorkflowHarnessPrelude = `
const markup = markupRaw;
const enDict = enDictRaw;
function tr(key, vars) {
  let text = Object.prototype.hasOwnProperty.call(enDict, key) ? enDict[key] : 'MISSING:' + key;
  if (vars) {
    Object.keys(vars).forEach(function(name) {
      text = text.split('{' + name + '}').join(String(vars[name]));
    });
  }
  return text;
}
const fetchCalls = [];
let responder = function(entry) {
  return Promise.reject(new Error('no response configured for ' + entry.method + ' ' + entry.url));
};
const confirmCalls = [];
let confirmResult = true;
const toasts = [];
const docHtml = '<!DOCTYPE html><html lang="en"><head><meta name="csrf-token" content="csrf-test"></head><body>' + markup +
  '<script>' + apiJs + '</script>' +
  '<script>' + vlessJs + '</script>' +
  '<script>' + actionsJs + '</script>' +
  '<script>' + workflowJs + '</script>' +
  '<script>' + bootstrapJs + '</script></body></html>';
const dom = new JSDOM(docHtml, {
  runScripts: 'dangerously',
  pretendToBeVisual: true,
  url: 'https://nexus.invalid/server/42',
  beforeParse(w) {
    w.initServerTelemetry = function() {};
    w._ = function(k) { return Object.prototype.hasOwnProperty.call(enDict, k) ? enDict[k] : 'MISSING:' + k; };
    w.UI = {
      toast: function(message, type) { toasts.push({ message: message, type: type }); },
      confirm: function(options) { confirmCalls.push(options); return Promise.resolve(confirmResult); },
      copy: async function() { return true; },
      downloadFile: function() {},
      downloadQRCode: function() {},
      formatBytes: function(b) { return String(b) + 'B'; },
      escapeHtml: function(s) { return String(s); },
      escapeJs: function(s) { return String(s); },
    };
    w.openModal = function() {};
    w.closeModal = function() {};
    w.fetch = function(url, options) {
      const opts = options || {};
      const entry = {
        url: String(url),
        method: String(opts.method || 'GET').toUpperCase(),
        body: opts.body === undefined || opts.body === null ? null : String(opts.body),
        headers: opts.headers || {},
        options: opts
      };
      fetchCalls.push(entry);
      return responder(entry);
    };
  }
});
const w = dom.window;
const d = w.document;
const $ = function(id) { return d.getElementById(id); };
w.initSniWorkflow();
if (typeof w.initVlessSniScan === 'function') w.initVlessSniScan();

function jsonResponse(status, payload) {
  const text = JSON.stringify(payload);
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status: status,
    statusText: '',
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? 'application/json' : ''; } },
    clone: function() { return this; },
    json: function() { return Promise.resolve(payload); },
    text: function() { return Promise.resolve(text); }
  });
}
function rawResponse(status, contentType, body) {
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status: status,
    statusText: '',
    headers: { get: function(name) { return String(name).toLowerCase() === 'content-type' ? contentType : ''; } },
    clone: function() { return this; },
    json: function() { return Promise.reject(new SyntaxError('unreadable body')); },
    text: function() { return Promise.resolve(body); }
  });
}
function settle() {
  let chain = Promise.resolve();
  for (let i = 0; i < 16; i += 1) chain = chain.then(function() { return Promise.resolve(); });
  return chain.then(function() { return new Promise(function(resolve) { setTimeout(resolve, 0); }); });
}
function until(predicate, label) {
  return new Promise(function(resolve, reject) {
    const started = Date.now();
    (function poll() {
      if (predicate()) { resolve(); return; }
      if (Date.now() - started > 3000) { reject(new Error('timed out waiting for ' + label)); return; }
      setTimeout(poll, 5);
    })();
  });
}
function resetPanel() {
  d.dispatchEvent(new w.CustomEvent('modal:open', { bubbles: true, detail: { modalId: 'installModal' } }));
}
function baseSnapshot(overrides) {
  return Object.assign({
    month: '202611', stale: false, freshness_known: true,
    source_url: 'https://example.invalid/data/country/ru/202611.csv.gz',
    imported_at: '2026-11-05T00:00:00Z', attribution: 'Chrome UX Report'
  }, overrides || {});
}
function baseCandidate(hostname, overrides) {
  return Object.assign({
    hostname: hostname, origin: 'https://' + hostname, popularity_bucket: 1000,
    snapshot: '202611', authorized: false, global_authorized: false
  }, overrides || {});
}
function authRecord(domain, country, snapshot) {
  return { server_id: 42, domain: domain, country: country || 'ru', snapshot: snapshot || '202611',
    authorized_at: '2026-11-05T00:00:00Z' };
}
function baseState(overrides) {
  return Object.assign({
    server_name: 'srv-alpha', server_host: '10.0.0.10', host_fingerprint: 'SHA256:alpha',
    country: 'ru', snapshot: baseSnapshot(), refresh_enabled: false,
    candidates: [], count: 0, total: 0, limit: 50, authorized: [],
    global_authorized_count: 0, scan_eligible: false
  }, overrides || {});
}
function workflowEntry(entry) {
  return entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow';
}
function refreshBody(country) {
  return {
    country: country || 'ru', snapshot: '202611', imported: 3, skipped: 1,
    reference_only: true, source_url: 'https://example.invalid/data/country/ru/202611.csv.gz',
    imported_at: '2026-11-05T00:00:00Z', attribution: 'Chrome UX Report',
    bucket_note: 'Bucket note', country_note: 'Country note'
  };
}
`
