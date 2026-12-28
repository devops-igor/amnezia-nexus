package web

// A failed server-stats refresh must render an explicit unavailable state
// instead of leaving the previous measurement on screen as if it were current.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestServerTelemetry_FailedRefreshRendersUnavailableState(t *testing.T) {
	module, err := StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatalf("read the telemetry module: %v", err)
	}
	encoded, _ := json.Marshal(string(module))

	node := requireJSDOM(t)
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM('<div id="serverStats" style="display:none"><span class="stat-pill">CPU: 12%%</span><span class="stat-pill">RAM: 25%%</span></div>', {runScripts:'outside-only'});
const w = dom.window;
w._ = key => (key === 'vpn_diag_peer_sync_unavailable' ? 'UNAVAILABLE_LABEL' : key);
w.UI = {formatBytes: bytes => String(bytes), escapeHtml: value => String(value)};
w.SERVER_ID = 7;
let mode = 'payload';
let payload = null;
w.API = {post: async () => {
  if (mode === 'reject') {
    const err = new Error('Failed to collect server statistics');
    err.status = 502;
    err.data = {error: 'stats_failed', detail: 'Failed to collect server statistics', status: 'unavailable', checked_at: '2026-12-23T12:00:00Z'};
    throw err;
  }
  return payload;
}};

w.eval(%s);

(async () => {
  const el = w.document.getElementById('serverStats');
  const sample = {
    cpu: 12, ram_used: 1024, ram_total: 4096, ram_percent: 25,
    disk_used: 10, disk_total: 40, disk_percent: 25,
    net_rx: 100, net_tx: 200, uptime: 'up 1 day',
    status: 'fresh', stale: false, measured_at: '2026-12-23T12:00:00Z',
    age_seconds: 0, ttl_seconds: 30
  };

  // 1. A fresh answer renders the measurement with no unavailable marker.
  payload = sample;
  await w.loadServerStats();
  if (!/CPU: 12/.test(el.textContent) || /UNAVAILABLE_LABEL/.test(el.textContent)) {
    console.error('FAIL: fresh answer rendered wrong state: ' + el.innerHTML);
    process.exit(1);
  }

  // 2. A refresh that fails (the API layer rejects on the 502 unavailable
  //    envelope) must show the explicit unavailable state with no stale numbers.
  mode = 'reject';
  let rejected = false;
  try {
    await w.loadServerStats();
  } catch (err) {
    rejected = true;
  }
  if (!rejected) {
    console.error('FAIL: failed refresh did not reject');
    process.exit(1);
  }
  if (!/UNAVAILABLE_LABEL/.test(el.textContent)) {
    console.error('FAIL: failed refresh did not render the unavailable label: ' + el.innerHTML);
    process.exit(1);
  }
  if (/CPU:|RAM:|Disk:/.test(el.textContent)) {
    console.error('FAIL: failed refresh left previous measurements on screen: ' + el.textContent);
    process.exit(1);
  }
  if (!el.innerHTML.includes('#icon-alert-triangle')) {
    console.error('FAIL: unavailable state lacks the alert icon: ' + el.innerHTML);
    process.exit(1);
  }
  if (el.style.display !== '') {
    console.error('FAIL: unavailable state is hidden: ' + el.style.display);
    process.exit(1);
  }

  // 3. An unavailable payload resolved without a transport rejection is also
  //    rendered as unavailable, never as a zeroed sample.
  mode = 'payload';
  payload = {status: 'unavailable', checked_at: '2026-12-23T12:00:00Z'};
  rejected = false;
  try {
    await w.loadServerStats();
  } catch (err) {
    rejected = true;
  }
  if (!rejected) {
    console.error('FAIL: unavailable payload did not reject');
    process.exit(1);
  }
  if (!/UNAVAILABLE_LABEL/.test(el.textContent) || /CPU:/.test(el.textContent)) {
    console.error('FAIL: unavailable payload rendered wrong state: ' + el.innerHTML);
    process.exit(1);
  }

  // 4. Recovery: a later fresh answer replaces the unavailable state.
  payload = Object.assign({}, sample, {cpu: 77});
  await w.loadServerStats();
  if (!/CPU: 77/.test(el.textContent) || /UNAVAILABLE_LABEL/.test(el.textContent)) {
    console.error('FAIL: recovery did not replace the unavailable state: ' + el.innerHTML);
    process.exit(1);
  }
  console.log('PASS');
})();
`, encoded)

	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("server telemetry unavailable render: %v\n%s", err, string(out))
	}
}

func TestServerStatsUnavailableTranslationPresentInAllLocales(t *testing.T) {
	// The explicit unavailable state reuses an existing translated word so no
	// locale bundle grows past its size ceiling. The key must exist in every
	// locale and stay distinct from the stale and not-checked states.
	const key = "vpn_diag_peer_sync_unavailable"
	locales := []string{"en", "fa", "fr", "ru", "zh"}
	for _, locale := range locales {
		raw, err := TranslationsFS.ReadFile("translations/" + locale + ".json")
		if err != nil {
			t.Fatalf("read %s translations: %v", locale, err)
		}
		var entries map[string]string
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatalf("decode %s translations: %v", locale, err)
		}
		label := strings.TrimSpace(entries[key])
		if label == "" {
			t.Errorf("%s missing or empty translation for %q", locale, key)
			continue
		}
		for _, other := range []string{"sni_catalog_freshness_stale", "gigahost_status_not_checked"} {
			if strings.TrimSpace(entries[other]) == label {
				t.Errorf("%s translation for %q equals %q (%q); unavailable must be distinct", locale, key, other, label)
			}
		}
	}
}
