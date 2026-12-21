package web

// Browser coverage for the deployment dialog's REALITY SNI scan evidence and
// explicit target selection.
//
// The helper below renders the shipped install dialog markup (server.html), the
// shipped API client (api.js), the SNI controller (server_vless_sni.js) and the
// server actions (server_actions.js) into one JSDOM document. Requests go
// through the real API client to a scripted fetch, so the states an operator
// sees are produced by the shipped code rather than a reimplementation.
//
// States covered: loading, cancel, retry, empty, unavailable (SSH fallback,
// provider absent and unknown origin), partial, all rejected and stale.
// Selection is explicit: scanning never writes the input, a click on a
// compatible candidate does, a manually typed target is preserved.

import (
	"encoding/json"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// installModalMarkup returns the shipped install dialog block from server.html.
func installModalMarkup(t *testing.T, serverHTML string) string {
	t.Helper()
	const start = `<!-- ===== Install Protocol Modal ===== -->`
	from := strings.Index(serverHTML, start)
	if from < 0 {
		t.Fatalf("server.html must contain the install protocol modal block")
	}
	rest := serverHTML[from+len(start):]
	end := strings.Index(rest, "<!--")
	if end < 0 {
		t.Fatalf("install protocol modal block must be followed by another template section")
	}
	block := rest[:end]
	if !strings.Contains(block, `id="installVlessSni"`) || !strings.Contains(block, `id="vlessScanRegion"`) {
		t.Fatalf("install modal block must hold the SNI input and its evidence region")
	}
	return block
}

const vlessSniHarnessPrelude = `
const modalHtml = modalRaw
    .replace(/\{\{\s*_\s+"([^"]+)"\s*\}\}/g, 'T:$1')
    .replace(/\{\{[^}]*\}\}/g, '');
assert(!modalHtml.includes('{{'), 'every template directive in the install dialog must be resolved');
assert(modalHtml.includes('id="installVlessSni"'), 'the fixture must drive the shipped SNI input');
assert(modalHtml.includes('id="vlessScanRegion"'), 'the fixture must drive the shipped scan evidence region');
assert(modalHtml.includes('id="vlessScanStatus" class="sni-scan-status" role="status" aria-live="polite"'), 'the status message must be a live region');
assert(modalHtml.includes('T:sni_target_hint'), 'the dialog must state the explicit-selection rule beside the target it protects');
assert(modalHtml.includes('id="vlessScanResults" class="sni-scan-results" aria-live="polite"'), 'the candidate list must be a live region so arrival of candidates is announced');
assert(!modalHtml.includes('role="status" aria-live="polite" hidden'), 'the live region must not be populated while hidden');

const docHtml = '<!DOCTYPE html><html><body>' + modalHtml +
    '<script>' + apiJs + '</script>' +
    '<script>' + vlessJs + '</script>' +
    '<script>' + actionsJs + '</script></body></html>';

let pendingImpl = function() { throw new Error('no response configured'); };
const fetchCalls = [];
const toasts = [];

const dom = new JSDOM(docHtml, {
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    url: 'https://nexus.invalid/servers/42',
    beforeParse(w) {
        w.SERVER_ID = 42;
        w._ = function(k) {
            return Object.prototype.hasOwnProperty.call(enDict, k) ? enDict[k] : 'MISSING:' + k;
        };
        w.UI = {
            toast: function(message, type) { toasts.push({ message: message, type: type }); },
            confirm: async function() { return true; },
            copy: async function() { return true; },
            downloadFile: function() {},
        };
        w.openModal = function() {};
        w.closeModal = function() {};
        w.fetch = function(url, options) {
            fetchCalls.push({ url: url, options: options || {} });
            return pendingImpl(url, options || {});
        };
    },
});

const w = dom.window;
const d = w.document;
const input = d.getElementById('installVlessSni');
const region = d.getElementById('vlessScanRegion');
const statusEl = d.getElementById('vlessScanStatus');
const metaEl = d.getElementById('vlessScanMeta');
const actionsEl = d.getElementById('vlessScanActions');
const resultsEl = d.getElementById('vlessScanResults');
const scanBtn = d.getElementById('vlessScanRunBtn');

// Records the order of the unhide and the first content write, so a fixture
// that populated the live regions while the region was hidden would fail.
const mutationLog = [];
new w.MutationObserver(function(records) {
    records.forEach(function(rec) {
        if (rec.type === 'attributes' && rec.attributeName === 'hidden') {
            mutationLog.push('hidden:' + String(region.hidden));
        } else if (rec.type === 'childList' || rec.type === 'characterData') {
            mutationLog.push('content');
        }
    });
}).observe(region, {
    attributes: true,
    attributeFilter: ['hidden'],
    attributeOldValue: true,
    childList: true,
    subtree: true,
    characterData: true,
});

function jsonResponse(status, body) {
    return {
        ok: status >= 200 && status < 300,
        status: status,
        statusText: '',
        headers: { get: function(n) { return String(n).toLowerCase() === 'content-type' ? 'application/json' : ''; } },
        clone: function() { return jsonResponse(status, body); },
        json: async function() { return body; },
        text: async function() { return JSON.stringify(body); },
    };
}

function useButtons() {
    return Array.from(resultsEl.querySelectorAll('button[data-sni-select]'));
}

function rows() {
    return Array.from(resultsEl.querySelectorAll('li.sni-scan-item'));
}

function rowFor(domain) {
    return rows().find(function(li) { return li.dataset.domain === domain; });
}

function freshAt(offsetMs) {
    return new Date(Date.now() + (offsetMs || 0)).toISOString();
}

function sshReport(results) {
    return {
        scope: 'deployment_host_native',
        scanned_at: freshAt(0),
        server_ip: '198.51.100.1',
        server_country: 'US',
        server_asn: 714,
        results: results,
    };
}

function okResult(domain, extra) {
    return Object.assign({
        domain: domain,
        resolved_ips: ['198.51.100.10'],
        status: 'ok',
        rtt_ms: 14,
        country: 'US',
        asn: 714,
        negotiation_measured: true,
        tls13: true,
        x25519: true,
        alpn: 'h2',
        alpn_h2: true,
        passed_geo_filter: true,
        sample_count: 1,
        reason: 'country match (US)',
    }, extra || {});
}

function resetScan() {
    if (typeof w.resetVlessSniScanEvidence === 'function') {
        w.resetVlessSniScanEvidence();
    }
    input.value = 'gateway.icloud.com';
}

function until(predicate, label) {
    return new Promise(function(resolve, reject) {
        const started = Date.now();
        (function poll() {
            if (predicate()) {
                resolve();
                return;
            }
            if (Date.now() - started > 2000) {
                reject(new Error('timed out waiting for ' + label));
                return;
            }
            setTimeout(poll, 5);
        })();
    });
}
`

func runVlessSniScript(t *testing.T, body, marker string) {
	t.Helper()
	nodePath := requireJSDOMForEditorRoundTrip(t)

	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS failed: %v", err)
	}
	serverBytes, err := fs.ReadFile(templatesFS, "server.html")
	if err != nil {
		t.Fatalf("read server.html: %v", err)
	}
	modalJSON, err := json.Marshal(installModalMarkup(t, string(serverBytes)))
	if err != nil {
		t.Fatalf("marshal install modal: %v", err)
	}

	staticFS, err := GetStaticSubFS()
	if err != nil {
		t.Fatalf("GetStaticSubFS failed: %v", err)
	}
	readStatic := func(name string) string {
		raw, readErr := fs.ReadFile(staticFS, name)
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		return string(raw)
	}
	encode := func(name string, value string) string {
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatalf("marshal %s: %v", name, marshalErr)
		}
		return string(encoded)
	}

	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS failed: %v", err)
	}
	enRaw, err := fs.ReadFile(transFS, "en.json")
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var enDict map[string]string
	if err := json.Unmarshal(enRaw, &enDict); err != nil {
		t.Fatalf("parse en.json: %v", err)
	}
	enJSON, err := json.Marshal(enDict)
	if err != nil {
		t.Fatalf("marshal en dictionary: %v", err)
	}

	var sb strings.Builder
	sb.WriteString(jsdomBootstrapSnippet)
	sb.WriteString("\nconst modalRaw = " + string(modalJSON) + ";\n")
	sb.WriteString("const apiJs = " + encode("api.js", readStatic("js/api.js")) + ";\n")
	sb.WriteString("const vlessJs = " + encode("server_vless_sni.js", readStatic("js/server_vless_sni.js")) + ";\n")
	sb.WriteString("const actionsJs = " + encode("server_actions.js", readStatic("js/server_actions.js")) + ";\n")
	sb.WriteString("const enDict = " + string(enJSON) + ";\n")
	sb.WriteString(vlessSniHarnessPrelude)
	sb.WriteString(body)

	out, err := execNodeScript(nodePath, sb.String())
	if err != nil {
		t.Fatalf("JSDOM execution failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), marker) {
		t.Fatalf("script did not report %s. Output:\n%s", marker, string(out))
	}
}

func TestVlessSniScanDialogLoadingCancelAndRetry(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    // Loading: the request is in flight and the operator can cancel it.
    resetScan();
    input.value = 'typed.example.com';
    let release;
    let capturedSignal = null;
    pendingImpl = function(url, options) {
        capturedSignal = options.signal || null;
        return new Promise(function(resolve) {
            release = function() { resolve(jsonResponse(200, sshReport([okResult('ok.example.net')]))); };
        });
    };
    const first = w.scanRealitySNI();
    await Promise.resolve();
    assert.strictEqual(region.hidden, false, 'loading must reveal the evidence region before writing to it');
    assert.strictEqual(region.dataset.state, 'loading', 'the region must report the loading state');
    assert.strictEqual(statusEl.getAttribute('role'), 'status', 'the state message must be the status live region');
    assert.strictEqual(resultsEl.getAttribute('aria-live'), 'polite', 'the candidate list must announce arrivals');
    assert(mutationLog.length >= 2 && mutationLog[0] === 'hidden:false' && mutationLog.indexOf('content') > 0,
        'the live region must be revealed before its content is written, got ' + JSON.stringify(mutationLog));
    assert.strictEqual(statusEl.textContent, 'Loading…', 'loading must say the scan is in progress');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every loading message key must resolve');
    assert.strictEqual(scanBtn.disabled, true, 'the scan button is disabled while loading');
    assert(d.getElementById('vlessScanCancelBtn'), 'loading must offer a cancel control');
    assert(!d.getElementById('vlessScanRetryBtn'), 'loading must not offer a retry control');
    assert(d.getElementById('vlessScanCancelBtn').textContent === 'Cancel', 'the cancel control must be labelled');
    assert.strictEqual(input.value, 'typed.example.com', 'loading must not write the SNI input');
    assert(fetchCalls.length === 1 && fetchCalls[0].url === '/api/servers/42/reality/scan-sni', 'the scan must post to the existing endpoint');
    assert.strictEqual(fetchCalls[0].options.method, 'POST', 'the scan request keeps the existing method');
    assert(capturedSignal, 'the scan request must carry an abort signal for cancellation');
    release();
    await first;
    assert.strictEqual(region.dataset.state, 'complete', 'a fresh compatible candidate is the complete state');
    assert.strictEqual(scanBtn.disabled, false, 'the scan button is usable again after completion');
    assert.strictEqual(input.value, 'typed.example.com', 'completing a scan must not write the SNI input');

    // Cancel: aborting leaves the target unchanged and offers a retry.
    resetScan();
    input.value = 'typed.example.com';
    let abortRejected = false;
    pendingImpl = function(url, options) {
        return new Promise(function(resolve, reject) {
            options.signal.addEventListener('abort', function() {
                abortRejected = true;
                const err = new Error('The operation was aborted');
                err.name = 'AbortError';
                reject(err);
            });
        });
    };
    const second = w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'loading', 'the second scan starts loading');
    d.getElementById('vlessScanCancelBtn').click();
    await second;
    assert.strictEqual(abortRejected, true, 'cancelling must abort the in-flight request');
    assert.strictEqual(region.dataset.state, 'cancelled', 'the region must report the cancelled state');
    assert.strictEqual(statusEl.textContent, 'Cancelled', 'cancelled must say what happened; the hint states the target is never written by a scan');
    assert(d.getElementById('vlessScanRetryBtn'), 'cancelled must offer a retry');
    assert(!d.getElementById('vlessScanCancelBtn'), 'cancelled must not offer a second cancel');
    assert.strictEqual(input.value, 'typed.example.com', 'cancelling must preserve the SNI input');
    assert.strictEqual(resultsEl.querySelectorAll('li.sni-scan-item').length, 0, 'cancelled must not show a previous scan result');
    assert.strictEqual(scanBtn.disabled, false, 'the scan button is usable after cancellation');

    // Retry: the offered retry runs a fresh scan.
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('retry-ok.example.net')]))); };
    d.getElementById('vlessScanRetryBtn').click();
    await until(function() { return region.dataset.state === 'complete'; }, 'retry to complete');
    assert.strictEqual(rows().length, 1, 'the retry result must render its candidate');
    assert.strictEqual(input.value, 'typed.example.com', 'the retry result must not write the SNI input');

    console.log('VLESS_SNI_LOADING_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_LOADING_PASS")
}

func TestVlessSniScanDialogSelectionIsExplicitAndPreservesManualTarget(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    input.value = 'gateway.icloud.com';
    const results = [
        okResult('ok-one.example.net'),
        okResult('ok-two.example.net', { rtt_ms: 26, country: 'DE', asn: 15169 }),
        {
            domain: 'bad-tls.example.net',
            status: 'tls_failed',
            rtt_ms: 22,
            country: 'US',
            asn: 714,
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            alpn: 'http/1.1',
            alpn_h2: false,
            sample_count: 1,
            reason: 'requires ALPN h2 negotiation',
        },
        {
            // A pre-probe destination refusal is still produced by the scanner:
            // a rejection established without a measured negotiation, which
            // keeps the lighter severity badge.
            domain: 'destination-rejected.example.net',
            status: 'rejected_destination',
            reason: 'destination address is not permitted',
        },
    ];
    const report = sshReport(results);
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'some compatible and some rejected candidates is the partial state');
    assert.strictEqual(input.value, 'gateway.icloud.com', 'a completed scan must not overwrite the prefilled target');
    assert(statusEl.textContent.indexOf('2 compatible, 2 rejected, 0 inconclusive') !== -1, 'partial must say how many candidates were compatible, rejected and inconclusive');
    assert(statusEl.textContent.indexOf('nothing is applied automatically') !== -1, 'partial must say the target is not changed without a choice');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every partial message key must resolve');

    // Compact evidence metadata.
    assert(metaEl.textContent.indexOf('Measured natively on the deployment host') !== -1, 'the measurement origin must be shown');
    assert(metaEl.textContent.indexOf('connect and TLS durations are observed there') !== -1, 'a native observation must state its duration scope');
    const timeEl = metaEl.querySelector('time');
    assert(timeEl, 'the measurement time must be rendered as a time element');
    assert.strictEqual(timeEl.getAttribute('datetime'), report.scanned_at, 'the time element must carry the measured timestamp');
    assert(timeEl.textContent.trim().length > 0, 'the measurement time must be readable');
    assert(metaEl.textContent.indexOf('Sampled at') !== -1, 'the measurement time must be labelled');
    assert.strictEqual(metaEl.textContent.indexOf('Probe attempts'), -1,
        'the report meta must not present a probe-attempt aggregate as a per-candidate count');
    assert(metaEl.textContent.indexOf('Samples:') === -1, 'no aggregate sample count may be presented as a per-candidate count');
    assert(metaEl.textContent.indexOf('Address: 198.51.100.1') !== -1, 'the scanned server endpoint must be shown');
    assert(metaEl.textContent.indexOf('Country and ASN are descriptive metadata') !== -1, 'geo metadata must be labelled descriptive');

    // Every candidate is listed, including rejected ones with their reason.
    assert.strictEqual(rows().length, 4, 'every tested candidate, including rejected ones, must be listed');
    const badRow = rowFor('bad-tls.example.net');
    assert(badRow.textContent.indexOf('Rejected') !== -1, 'a tls_failed candidate must be labelled rejected');
    assert(badRow.textContent.indexOf('requires ALPN h2 negotiation') !== -1, 'a rejected candidate must show its rejection reason');
    assert(badRow.textContent.indexOf('Duration: 22 ms') !== -1, 'a probed candidate must show its observed duration');
    assert(badRow.textContent.indexOf('Probe attempts: 1') !== -1, 'a probed candidate must show its own probe-attempt count');
    assert(badRow.textContent.indexOf('TLS 1.3') !== -1, 'the compatibility diagnostics must be shown');
    const geoRow = rowFor('destination-rejected.example.net');
    assert(geoRow.textContent.indexOf('Rejected') !== -1, 'a destination rejection must be labelled rejected');
    assert(geoRow.textContent.indexOf('destination address is not permitted') !== -1, 'a destination rejection must show its rejection reason');
    assert(geoRow.textContent.indexOf('Duration: Not measured') !== -1, 'a candidate rejected before probing must say the duration was not measured');
    assert(geoRow.textContent.indexOf('Probe attempts: Not measured') !== -1, 'a candidate rejected before probing must say its probe count was not measured');
    assert.strictEqual(geoRow.querySelector('button[data-sni-select]'), null, 'a rejected candidate must not be selectable');

    const buttons = useButtons();
    assert.strictEqual(buttons.length, 2, 'only compatible candidates may be offered for explicit selection');
    assert.strictEqual(buttons[0].dataset.sniSelect, 'ok-one.example.net', 'the first compatible candidate must be offered');
    assert.strictEqual(buttons[1].dataset.sniSelect, 'ok-two.example.net', 'the second compatible candidate must be offered');
    assert.strictEqual(buttons[0].getAttribute('aria-pressed'), 'false', 'an offered candidate starts unselected');

    // Explicit selection updates the input and marks the row.
    buttons[1].click();
    assert.strictEqual(input.value, 'ok-two.example.net', 'an explicit click must replace the target');
    assert.strictEqual(rowFor('ok-two.example.net').dataset.selected, 'true', 'the selected row must be marked');
    assert.strictEqual(rowFor('ok-one.example.net').dataset.selected, 'false', 'another row stays unselected');
    assert.strictEqual(rowFor('ok-two.example.net').querySelector('button[data-sni-select]').getAttribute('aria-pressed'), 'true', 'the selected control must announce its pressed state');
    assert(statusEl.textContent.indexOf('Selected ok-two.example.net as the target.') !== -1, 'the live region must announce the selection');

    // Manual typing clears the chosen marker and is preserved.
    input.value = 'manual.example.com';
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    assert.strictEqual(rowFor('ok-two.example.net').dataset.selected, 'false', 'a manual edit must clear the chosen marker');
    assert.strictEqual(input.value, 'manual.example.com', 'a manual edit must stay in the field');
    assert.strictEqual(useButtons().length, 2, 'a manual edit must keep the offered candidates available');

    // A rescan neither rewrites the typed target nor silently re-applies a choice.
    pendingImpl = function() {
        return Promise.resolve(jsonResponse(200, sshReport([
            okResult('ok-three.example.net'),
            okResult('ok-two.example.net'),
        ])));
    };
    await w.scanRealitySNI();
    assert.strictEqual(input.value, 'manual.example.com', 'a new scan must not replace a manually typed target');
    assert.strictEqual(rowFor('ok-two.example.net').dataset.selected, 'false', 'a previously chosen target must not be re-applied silently');
    assert.strictEqual(region.dataset.state, 'complete', 'both compatible candidates is the complete state');
    assert(statusEl.textContent.indexOf('2 compatible, 0 rejected, 0 inconclusive') !== -1, 'complete must say every candidate is compatible');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every complete message key must resolve');

    // Selecting another candidate from the new scan is still explicit.
    rowFor('ok-three.example.net').querySelector('button[data-sni-select]').click();
    assert.strictEqual(input.value, 'ok-three.example.net', 'a deliberate click on the new candidate replaces the target');

    console.log('VLESS_SNI_SELECTION_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_SELECTION_PASS")
}

func TestVlessSniScanDialogEmptyAndAllRejectedStates(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    // Empty: the scan ran but tested nothing.
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, sshReport([]))); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'empty', 'zero tested candidates is the empty state');
    assert(statusEl.textContent.indexOf('tested no candidates') !== -1, 'empty must say nothing was tested');
    assert(statusEl.textContent.indexOf('there is nothing to select') !== -1, 'empty must say there is nothing to select');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every empty message key must resolve');
    assert.strictEqual(rows().length, 0, 'empty must render no candidate rows');
    assert.strictEqual(useButtons().length, 0, 'empty must offer no candidate');
    assert(d.getElementById('vlessScanRetryBtn'), 'empty must offer a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'empty must preserve the SNI input');

    // All rejected: candidates were tested and every one is rejected.
    resetScan();
    input.value = 'typed.example.com';
    const rejected = [
        {
            // A pre-probe destination refusal: rejected without a measured
            // negotiation. Geography is never a rejection.
            domain: 'destination-rejected.example.net',
            status: 'rejected_destination',
            reason: 'destination address is not permitted',
        },
        {
            domain: 'tls-failed.example.net',
            status: 'tls_failed',
            rtt_ms: 31,
            negotiation_measured: true,
            tls13: true,
            x25519: false,
            alpn: 'h2',
            alpn_h2: true,
            sample_count: 1,
            reason: 'requires X25519 key exchange',
        },
    ];
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, sshReport(rejected))); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'all_rejected', 'no compatible candidate is the all rejected state');
    assert(statusEl.textContent.indexOf('0 compatible, 2 rejected, 0 inconclusive') !== -1, 'all rejected must say nothing is compatible, rejected or inconclusive');
    assert(statusEl.textContent.indexOf('nothing is applied automatically') !== -1, 'all rejected must say the target is unchanged without a choice');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every all-rejected message key must resolve');
    assert.strictEqual(rows().length, 2, 'all rejected must still list every tested candidate');
    assert(rowFor('destination-rejected.example.net').textContent.indexOf('destination address is not permitted') !== -1, 'a destination rejection must carry its reason');
    assert.strictEqual(rowFor('destination-rejected.example.net').querySelector('.badge').textContent, 'Rejected', 'a destination rejection must be labelled rejected');
    assert(rowFor('tls-failed.example.net').textContent.indexOf('requires X25519 key exchange') !== -1, 'a TLS rejection must carry its reason');
    assert.strictEqual(rowFor('tls-failed.example.net').querySelector('.badge').textContent, 'Rejected', 'a measured TLS rejection must be labelled rejected');
    assert.strictEqual(useButtons().length, 0, 'all rejected must offer no selectable candidate');
    assert(d.getElementById('vlessScanRetryBtn'), 'all rejected must offer a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'all rejected must preserve the SNI input');

    console.log('VLESS_SNI_EMPTY_REJECTED_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_EMPTY_REJECTED_PASS")
}

func TestVlessSniScanDialogUnavailableStates(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    // SSH failure: the API fell back to panel-side probing and says so.
    resetScan();
    input.value = 'typed.example.com';
    const fallbackReport = {
        scope: 'panel_side_proximity',
        fallback_to_panel: true,
        warning: 'SSH tunnel unavailable; probe conducted from panel host',
        scanned_at: freshAt(0),
        server_ip: '198.51.100.1',
        results: [okResult('panel-ok.example.net')],
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, fallbackReport)); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'unavailable', 'panel-side fallback is the unavailable state');
    assert(statusEl.textContent.indexOf('No measurement from the deployment environment is available') !== -1, 'unavailable must say what it means');
    assert(statusEl.textContent.indexOf('cannot be selected') !== -1, 'unavailable must say the results cannot be selected');
    assert(metaEl.textContent.indexOf('Measured from the panel host, not the deployment host') !== -1, 'unavailable must name the panel origin and its duration scope');
    assert(metaEl.textContent.indexOf('connect and TLS durations are observed there') === -1, 'panel-side evidence must not claim a native deployment-host observation');
    assert(metaEl.textContent.indexOf('SSH tunnel unavailable; probe conducted from panel host') !== -1, 'the server diagnostic warning must be shown');
    assert(metaEl.textContent.indexOf('Warning: ') !== -1, 'the diagnostic warning must be labelled with the existing warning label');
    assert.strictEqual(rows().length, 1, 'panel-side observations remain visible as evidence');
    assert.strictEqual(useButtons().length, 0, 'panel-side evidence must not be selectable');
    assert(d.getElementById('vlessScanRetryBtn'), 'unavailable must offer a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'unavailable must preserve the SNI input');

    // Provider absent: no measurement was made.
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() {
        return Promise.resolve(jsonResponse(200, { status: 'provider_absent', not_measured: true, provider_absent: true }));
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'unavailable', 'a provider-absent response is the unavailable state');
    assert(statusEl.textContent.indexOf('No measurement from the deployment environment is available') !== -1, 'provider absent must say no measurement is available');
    assert.strictEqual(metaEl.textContent.trim(), '', 'a report with no measurement and no timestamp carries no measurement metadata');
    assert.strictEqual(rows().length, 0, 'provider absent must render no candidate rows');
    assert.strictEqual(useButtons().length, 0, 'provider absent offers no candidate');
    assert(d.getElementById('vlessScanRetryBtn'), 'provider absent must offer a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'provider absent must preserve the SNI input');

    // Unknown origin: evidence whose origin cannot be established is not selectable.
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() {
        return Promise.resolve(jsonResponse(200, {
            scanned_at: freshAt(0),
            server_ip: '198.51.100.1',
            results: [okResult('mystery.example.net')],
        }));
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'unavailable', 'unknown measurement origin is the unavailable state');
    assert(metaEl.textContent.indexOf('Measurement origin unknown') !== -1, 'unknown origin must be stated');
    assert.strictEqual(useButtons().length, 0, 'evidence of unknown origin must not be selectable');
    assert.strictEqual(input.value, 'typed.example.com', 'unknown origin must preserve the SNI input');

    console.log('VLESS_SNI_UNAVAILABLE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_UNAVAILABLE_PASS")
}

func TestVlessSniScanDialogStaleEvidenceCannotBeSelected(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    // A report whose timestamp is outside the freshness window is stale.
    resetScan();
    input.value = 'typed.example.com';
    const oldReport = sshReport([okResult('old-ok.example.net'), { domain: 'old-bad.example.net', status: 'tls_failed', rtt_ms: 20, sample_count: 1, reason: 'requires TLS 1.3' }]);
    oldReport.scanned_at = new Date(Date.now() - 11 * 60 * 1000).toISOString();
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, oldReport)); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'stale', 'evidence older than ten minutes is stale');
    assert(statusEl.textContent.indexOf('stale or its measurement time cannot be verified') !== -1, 'stale must say why it cannot be used');
    assert(statusEl.textContent.indexOf('Run the scan again') !== -1, 'stale must say what the operator can do');
    assert.strictEqual(rows().length, 2, 'stale evidence stays visible for inspection');
    assert(rowFor('old-bad.example.net').textContent.indexOf('requires TLS 1.3') !== -1, 'stale evidence keeps its rejection reasons');
    assert.strictEqual(useButtons().length, 0, 'stale evidence must not offer selection');
    assert(d.getElementById('vlessScanRetryBtn'), 'stale evidence must offer a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'stale evidence must preserve the SNI input');

    // Evidence that was fresh when rendered must not be selectable after it ages.
    resetScan();
    input.value = 'gateway.icloud.com';
    const fixedNow = Date.now();
    const realNow = w.Date.now;
    w.Date.now = function() { return fixedNow; };
    const agedReport = sshReport([okResult('first.example.net'), okResult('second.example.net')]);
    agedReport.scanned_at = new Date(fixedNow).toISOString();
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, agedReport)); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'complete', 'the report is initially fresh');
    assert.strictEqual(useButtons().length, 2, 'both compatible candidates are offered while fresh');
    useButtons()[0].click();
    assert.strictEqual(input.value, 'first.example.net', 'a fresh explicit selection writes the input');
    const secondButton = useButtons()[1];
    w.Date.now = function() { return fixedNow + 11 * 60 * 1000; };
    secondButton.click();
    assert.strictEqual(region.dataset.state, 'stale', 'selection re-checks freshness and reports stale');
    assert.strictEqual(input.value, 'first.example.net', 'an aged selection must not replace the target');
    assert.strictEqual(useButtons().length, 0, 'after aging no candidate remains selectable');
    w.Date.now = realNow;

    console.log('VLESS_SNI_STALE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_STALE_PASS")
}

func TestVlessSniScanDialogRequestFailureOffersRetry(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() {
        return Promise.resolve(jsonResponse(500, { error: 'scan_failed', detail: 'scan_failed: SSH connection refused' }));
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'error', 'a failed request is the error state');
    assert(statusEl.textContent.indexOf('Error: ') === 0, 'error must say the request failed with the existing error label');
    assert(statusEl.textContent.indexOf('SSH connection refused') !== -1, 'error must show the server detail');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every error message key must resolve');
    assert.strictEqual(rows().length, 0, 'a failed request renders no candidate');
    assert.strictEqual(useButtons().length, 0, 'a failed request offers no candidate');
    assert(d.getElementById('vlessScanRetryBtn'), 'error must offer a retry');
    assert.strictEqual(scanBtn.disabled, false, 'the scan button is usable again after an error');
    assert.strictEqual(input.value, 'typed.example.com', 'a failed request must preserve the SNI input');

    // Retry after the failure succeeds and still does not write the input.
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('recovered.example.net')]))); };
    d.getElementById('vlessScanRetryBtn').click();
    await until(function() { return region.dataset.state === 'complete'; }, 'retry after error');
    assert.strictEqual(fetchCalls.length, 2, 'the retry must issue a second scan request');
    assert.strictEqual(input.value, 'typed.example.com', 'the retried scan must not write the SNI input');
    assert.strictEqual(useButtons().length, 1, 'the retried scan offers its compatible candidate');

    // A network failure is also reported as an error with the operator action.
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() { return Promise.reject(new Error('network down')); };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'error', 'a rejected fetch is the error state');
    assert(statusEl.textContent.indexOf('network down') !== -1, 'a network failure must show its detail');
    assert(d.getElementById('vlessScanRetryBtn'), 'a network failure must offer a retry');

    console.log('VLESS_SNI_ERROR_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_ERROR_PASS")
}

// vlessSniLocaleKeys names every string this delivery added. The repository
// parity test compares locales to each other, so a key copied into all five with
// the same wrong word passes it forever; this list instead proves each key is
// referenced by shipped source and carries distinct text in every locale.
var vlessSniLocaleKeys = []string{
	"sni_target_hint",
	"sni_scan_use_button",
	"sni_scan_status_compatible",
	"sni_scan_status_rejected",
	"sni_scan_status_inconclusive",
	"sni_scan_origin_tunnel",
	"sni_scan_origin_panel",
	"sni_scan_origin_unknown",
	"sni_scan_probes_row",
	"sni_scan_geo_note",
	"sni_scan_state_empty",
	"sni_scan_state_inconclusive",
	"sni_scan_state_results",
	"sni_scan_state_stale",
	"sni_scan_state_unavailable",
	"sni_scan_state_authorization_changed",
	"sni_scan_selected_announcement",
	// Compatibility class labels and the descriptive attributes the scan
	// evidence records for a candidate.
	"sni_scan_class_label",
	"sni_scan_class_protocol_incompatible",
	"sni_scan_class_certificate_failure",
	"sni_scan_class_transport_failure",
	"sni_scan_class_unknown_capability",
	"sni_scan_cert_kind_hostname",
	"sni_scan_cert_kind_untrusted",
	"sni_scan_cert_kind_expired",
	"sni_scan_profile_label",
	"sni_scan_pq_capable",
	"sni_scan_pq_not_capable",
	"sni_scan_cert_chain",
	"recommended",
	// Country-aware Find Best SNIs workflow panel (#1141) template and reused
	// catalog keys rendered inside the panel.
	"sni_find_btn",
	"sni_server_country_label",
	"sni_server_country_unknown",
	"sni_server_no_candidates",
	"sni_server_refresh_btn",
	"sni_server_refresh_disabled",
	"sni_auth_section_heading",
	"sni_scan_authorized_btn",
	"sni_scan_scope_hint",
	"sni_scan_state_authorization_changed",
	"sni_catalog_reference_notice",
	"sni_catalog_stale_notice",
	"sni_catalog_col_snapshot",
	"sni_catalog_col_provenance",
	"sni_catalog_attribution_label",
	"sni_catalog_table_label",
	"sni_catalog_empty_no_snapshot_title",
}

// vlessSniReusedKeys names the existing labels the dialog reuses instead of
// adding a scan-specific one. Each must exist in every locale and be
// referenced by the shipped module, so the reuse list cannot drift from it.
var vlessSniReusedKeys = []string{
	"cancel",
	"deploy_retry_btn",
	"gigahost_status_stage_cancelled",
	"policy_panel_loading",
	"error",
	"policy_no_error_detail",
	"policy_client_field_evaluated",
	"container_status_unknown",
	"gigahost_status_address",
	"vpn_diag_duration",
	"vpn_unit_ms",
	"vpn_diag_not_measured",
	"vpn_fwd_warning",
}

func TestVlessSniEvidenceStringsExistInEveryLocale(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)

	// Every declared key is referenced by the shipped module or template, so a
	// leftover label cannot outlive the surface that named it.
	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS failed: %v", err)
	}
	serverBytes, err := fs.ReadFile(templatesFS, "server.html")
	if err != nil {
		t.Fatalf("read server.html: %v", err)
	}
	staticFS, err := GetStaticSubFS()
	if err != nil {
		t.Fatalf("GetStaticSubFS failed: %v", err)
	}
	moduleBytes, err := fs.ReadFile(staticFS, "js/server_vless_sni.js")
	if err != nil {
		t.Fatalf("read server_vless_sni.js: %v", err)
	}
	actionsBytes, err := fs.ReadFile(staticFS, "js/server_actions.js")
	if err != nil {
		t.Fatalf("read server_actions.js: %v", err)
	}
	source := string(serverBytes) + "\n" + string(moduleBytes) + "\n" + string(actionsBytes)

	// All sni_ keys the source mentions must be in the declared list, so a new
	// label added to code without locale coverage is caught here. A word
	// boundary keeps identifiers that merely contain the prefix (an asset path
	// such as server_sni_workflow.js) from being read as a label key.
	sourceKeyRe := regexp.MustCompile(`\b(sni_[a-z0-9_]+)\b`)
	declared := map[string]bool{}
	for _, key := range vlessSniLocaleKeys {
		declared[key] = true
	}
	var undeclared []string
	for _, match := range sourceKeyRe.FindAllStringSubmatch(source, -1) {
		if !declared[match[1]] {
			undeclared = append(undeclared, match[1])
		}
	}
	sort.Strings(undeclared)
	if len(undeclared) != 0 {
		t.Errorf("source references keys absent from the declared locale list: %v", undeclared)
	}

	// State messages must be distinct from one another so a copied label cannot
	// make two states read the same. Loading, cancelled and error reuse the
	// existing labels whose meaning is that state.
	stateKeys := []string{
		"policy_panel_loading",
		"gigahost_status_stage_cancelled",
		"error",
		"sni_scan_state_unavailable",
		"sni_scan_state_empty",
		"sni_scan_state_inconclusive",
		"sni_scan_state_results",
		"sni_scan_state_stale",
		"sni_scan_state_authorization_changed",
	}
	statusKeys := []string{
		"sni_scan_status_compatible",
		"sni_scan_status_rejected",
		"sni_scan_status_inconclusive",
		"gigahost_status_stage_cancelled",
		// Each compatibility class and certificate failure kind is its own
		// label, so a copied translation cannot make two classes read alike.
		"sni_scan_class_protocol_incompatible",
		"sni_scan_class_certificate_failure",
		"sni_scan_class_transport_failure",
		"sni_scan_class_unknown_capability",
		"sni_scan_cert_kind_hostname",
		"sni_scan_cert_kind_untrusted",
		"sni_scan_cert_kind_expired",
	}

	for _, key := range vlessSniLocaleKeys {
		if !strings.Contains(source, key) {
			t.Errorf("%q is declared but no shipped source references it (orphaned label)", key)
		}
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok {
				t.Errorf("%s.json is missing %q", locale, key)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s.json has an empty value for %q", locale, key)
			}
		}
	}
	for _, key := range vlessSniReusedKeys {
		if !strings.Contains(source, "'"+key+"'") {
			t.Errorf("reused label %q is not referenced literally by the shipped module", key)
		}
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok {
				t.Errorf("%s.json is missing the reused label %q", locale, key)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s.json has an empty value for the reused label %q", locale, key)
			}
		}
	}

	seenStates := map[string]string{}
	seenStatus := map[string]string{}
	for _, locale := range requiredLocales {
		for _, key := range stateKeys {
			value := dictionaries[locale][key]
			if other, dup := seenStates[locale+"|"+value]; dup && value != "" {
				t.Errorf("%s.json renders %q identically to %q (%q)", locale, key, other, value)
			}
			seenStates[locale+"|"+value] = key
		}
		for _, key := range statusKeys {
			value := dictionaries[locale][key]
			if other, dup := seenStatus[locale+"|"+value]; dup && value != "" {
				t.Errorf("%s.json renders %q identically to %q (%q)", locale, key, other, value)
			}
			seenStatus[locale+"|"+value] = key
		}
	}

	// Placeholder parity with the English text: a translation that drops or
	// renames a placeholder renders a sentence with an unfilled token.
	placeholders := map[string][]string{
		"sni_scan_state_results":         {"{compatible}", "{rejected}", "{inconclusive}"},
		"sni_scan_state_inconclusive":    {"{compatible}", "{rejected}", "{inconclusive}"},
		"sni_scan_selected_announcement": {"{domain}"},
		"sni_scan_probes_row":            {"{count}"},
		"sni_scan_class_label":           {"{value}"},
		"sni_scan_profile_label":         {"{value}"},
		"sni_scan_cert_chain":            {"{bytes}"},
	}
	for key, tokens := range placeholders {
		for _, locale := range requiredLocales {
			value := dictionaries[locale][key]
			for _, token := range tokens {
				if !strings.Contains(value, token) {
					t.Errorf("%s.json %q = %q, want placeholder %s", locale, key, value, token)
				}
			}
		}
	}
}
