package web

// Shared JSDOM harness prelude for the automatic Find Best SNIs workflow panel
// tests. The Node scenario bodies live in server_sni_workflow_test.go; this
// const is kept apart so each Go test file stays below the size ceiling.

import "regexp"

// The server page's classic bootstrap script binds the selected server ID as a
// lexical constant; tests load that same rendered script after the controllers.
var serverSniBootstrapScriptRe = regexp.MustCompile(`(?s)<script>\s*(const SERVER_ID\s*=\s*\d+\s*;\s*initServerTelemetry\(\);)\s*</script>`)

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
const toasts = [];
const docHtml = '<!DOCTYPE html><html lang="' + docLangRaw + '"' + (docDirRaw ? ' dir="' + docDirRaw + '"' : '') + '><head><meta name="csrf-token" content="csrf-test"></head><body>' + markup +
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
      confirm: function(options) { confirmCalls.push(options); return Promise.resolve(true); },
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
        body: opts.body === undefined || opts.body === null ? null : JSON.parse(String(opts.body)),
        signal: opts.signal || null,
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
function settle() {
  let chain = Promise.resolve();
  for (let i = 0; i < 24; i += 1) chain = chain.then(function() { return Promise.resolve(); });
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
function workflowState(overrides) {
  return Object.assign({
    server_name: 'srv-alpha', country: 'ru', snapshot: baseSnapshot(),
    refresh_enabled: true, candidates: [], count: 0, total: 0, limit: 50,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  }, overrides || {});
}
function okResult(domain, overrides) {
  return Object.assign({
    domain: domain, status: 'ok', compatibility: 'compatible', recommended: true,
    resolved_ips: ['11.0.0.1'], country: 'ru', asn: 64512, rtt_ms: 5,
    tls13: true, curve: 'X25519', x25519: true, alpn: 'h2', alpn_h2: true,
    negotiation_measured: true, cert_chain_bytes: 1200,
    observation_count: 3, success_count: 3, success_rate: 1, median_ms: 5,
    min_ms: 4, max_ms: 6, measured_at: '2026-12-01T10:00:00Z',
    engine_profile: 'legacy', sample_count: 3
  }, overrides || {});
}
function failedResult(domain, status, overrides) {
  return Object.assign({
    domain: domain, status: status, recommended: false, engine_profile: 'legacy',
    sample_count: 1, reason: 'fixture reason'
  }, overrides || {});
}
function baseBatch(overrides) {
  return Object.assign({
    server_name: 'srv-alpha', run_id: 'run-1', country: 'ru', snapshot: baseSnapshot(),
    snapshot_refreshed: false, blocked: false, blocked_reason: '',
    batch: [], attempted: [], batch_size: 10, max_batches: 10, max_candidates: 100,
    remaining: 0, exhausted: false, recommended: [], failures: []
  }, overrides || {});
}
function scannedAt() {
  return new Date().toISOString();
}
function batchWith(hosts, results, failures, recommended, overrides) {
  const payload = baseBatch(Object.assign({
    batch: hosts,
    attempted: hosts.slice().sort(),
    remaining: 0,
    recommended: recommended || [],
    failures: failures || [],
    report: {
      outcome: 'partial', scope: 'deployment_host_native', engine_profile: 'legacy',
      scanned_at: scannedAt(), server_ip: '127.0.0.1', server_country: 'RU', server_asn: 100,
      results: results
    }
  }, overrides || {}));
  return payload;
}
`
