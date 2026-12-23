package web

// The server stats endpoint serves a retained sample as stale when a refresh
// fails. The page must label that answer explicitly so an old measurement is
// never presented as a fresh one, and must keep rendering a genuinely fresh
// answer without the stale marker.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestServerTelemetry_StaleStatsAreLabeledAndFreshAreNot(t *testing.T) {
	module, err := StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatalf("read the telemetry module: %v", err)
	}
	encoded, _ := json.Marshal(string(module))

	node := requireJSDOM(t)
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM('<div id="serverStats"></div>', {runScripts:'outside-only'});
const w = dom.window;
w._ = key => (key === 'sni_catalog_freshness_stale' ? 'STALE_LABEL' : key);
w.UI = {formatBytes: bytes => String(bytes), escapeHtml: value => String(value)};
w.SERVER_ID = 7;
let nextPayload = null;
w.API = {post: async () => nextPayload};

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

  nextPayload = sample;
  await w.loadServerStats();
  if (/STALE_LABEL/.test(el.textContent)) {
    console.error('FAIL: a fresh answer rendered the stale label: ' + el.textContent);
    process.exit(1);
  }
  if (!/CPU: 12/.test(el.textContent)) {
    console.error('FAIL: a fresh answer did not render CPU: ' + el.textContent);
    process.exit(1);
  }

  nextPayload = Object.assign({}, sample, {
    status: 'stale', stale: true, age_seconds: 31,
    measured_at: '2026-12-23T11:59:00Z'
  });
  await w.loadServerStats();
  if (!/STALE_LABEL/.test(el.textContent)) {
    console.error('FAIL: a stale answer did not render the stale label: ' + el.textContent);
    process.exit(1);
  }
  if (!/CPU: 12/.test(el.textContent)) {
    console.error('FAIL: a stale answer dropped the retained sample: ' + el.textContent);
    process.exit(1);
  }
  if (!el.innerHTML.includes('title="2026-12-23T11:59:00Z"')) {
    console.error('FAIL: a stale answer did not carry its original measured_at: ' + el.innerHTML);
    process.exit(1);
  }
  console.log('PASS');
})();
`, encoded)

	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("server telemetry stale render: %v\n%s", err, string(out))
	}
}

func TestServerStatsStaleTranslationPresentInAllLocales(t *testing.T) {
	// The stale server-stats label reuses the generic freshness word already
	// carried in every locale rather than growing the five translation files
	// beyond their size ceiling. Assert that exact key is non-empty in all five
	// and is distinct from the not-checked state.
	const key = "sni_catalog_freshness_stale"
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
		if label == strings.TrimSpace(entries["gigahost_status_not_checked"]) {
			t.Errorf("%s translation for %q equals the not-checked label (%q); stale must be distinct", locale, key, label)
		}
	}
}
