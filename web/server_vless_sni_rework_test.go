package web

// Regression coverage for the SNI dialog's evidence guarantees: explicit SNI
// choice before Install, truthful probe-attempt counts, and explicit
// measurement presence in the scanner wire rendered by the dialog.
//
// These tests reuse the shipped-markup harness in
// server_vless_sni_evidence_test.go (runVlessSniScript) and drive the real
// scanner wire into the shipped renderer.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// TestVlessSniInstallRefusesUntouchedPrefill proves the install control itself
// gates on an explicit SNI choice: after a scan, an untouched prefill posts no
// install request and starts no progress; a clicked candidate and a deliberate
// manual entry each post exactly one request with that exact target.
func TestVlessSniInstallRefusesUntouchedPrefill(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    assert.strictEqual(input.value, 'gateway.icloud.com', 'the dialog starts with the shipped prefill');

    const installCalls = [];
    let scanCalls = 0;
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            scanCalls++;
            return Promise.resolve(jsonResponse(200, sshReport([okResult('ok-one.example.net')])));
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok', log: ['VLESS installed'] }));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();
    assert.strictEqual(scanCalls, 1, 'the scan must issue its own request');
    assert.strictEqual(region.dataset.state, 'complete', 'the scan completes with a compatible candidate');
    assert.strictEqual(input.value, 'gateway.icloud.com', 'a scan leaves the prefilled target untouched');

    const requestsAfterScan = fetchCalls.length;
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'an untouched prefill after a scan must post no install request');
    assert.strictEqual(fetchCalls.length, requestsAfterScan, 'refusing the submit must not issue any request');
    assert(toasts.length > 0 && toasts[toasts.length - 1].message.indexOf('choose a candidate explicitly') !== -1,
        'the refusal must tell the operator to choose a candidate explicitly');
    assert.strictEqual(toasts[toasts.length - 1].type, 'warning',
        'the refusal must be a warning toast');
    assert.strictEqual(d.getElementById('installForm').classList.contains('hidden'), false,
        'a refused submit must leave the installation form visible');
    assert.strictEqual(d.getElementById('installProgress').classList.contains('hidden'), true,
        'a refused submit must not start the progress view');
    assert.strictEqual(d.getElementById('installBtn').disabled, false,
        'a refused submit must leave the Install control usable');

    // Positive control: an explicitly clicked candidate installs with that exact target.
    useButtons()[0].click();
    assert.strictEqual(input.value, 'ok-one.example.net', 'clicking a candidate sets the exact target');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'a chosen candidate must post one install request');
    assert.strictEqual(installCalls[0].protocol, 'vless', 'the install keeps the VLESS protocol contract');
    assert.strictEqual(installCalls[0].vless_options.server_name, 'ok-one.example.net',
        'the install must send the exact chosen candidate');
    assert.strictEqual(String(installCalls[0].vless_options.port), '443', 'the install payload keeps the port');
    assert.strictEqual(installCalls[0].vless_options.flow, 'xtls-rprx-vision', 'the install payload keeps the flow');

    // Reopening the dialog clears the earlier session's choice: the value left
    // in the field is not an explicit choice for the new install attempt.
    w.openInstallModal('vless');
    await w.scanRealitySNI();
    assert.strictEqual(scanCalls, 2, 'the second scan issues a request');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'a leftover field value after reopening must not install');

    // Positive control: a deliberate manual entry installs with that exact target.
    input.value = 'manual.example.com';
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 2, 'a deliberate manual entry must post one install request');
    assert.strictEqual(installCalls[1].vless_options.server_name, 'manual.example.com',
        'the install must send the exact manual target');

    // Other protocols keep their unchanged submit path with no SNI choice.
    w.openInstallModal('awg');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 3, 'a non-VLESS protocol still installs without an SNI choice');
    assert.strictEqual(installCalls[2].protocol, 'awg', 'the non-VLESS payload stays unchanged');

    console.log('VLESS_SNI_INSTALL_GATE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_INSTALL_GATE_PASS")
}

// TestVlessSniScanDialogProbeCountsArePerRow proves each row shows its own
// probe-attempt count (or explicit unavailable) and that the report meta never
// presents an aggregate count as if it were per-candidate.
func TestVlessSniScanDialogProbeCountsArePerRow(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = sshReport([
        okResult('retried.example.net', { sample_count: 2 }),
        okResult('single.example.net', { sample_count: 1 }),
        {
            // A pre-probe destination refusal; geography is descriptive
            // metadata and never rejects a candidate.
            domain: 'destination-rejected.example.net',
            status: 'rejected_destination',
            reason: 'destination address is not permitted',
        },
    ]);
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'the fixture is the partial state');
    assert.strictEqual(metaEl.textContent.indexOf('Probe attempts'), -1,
        'the report meta must not present a probe-attempt aggregate as a per-candidate count');
    assert.strictEqual(metaEl.textContent.indexOf('Samples:'), -1,
        'a report-level maximum must not be presented as a per-candidate sample count');

    const retried = rowFor('retried.example.net');
    const single = rowFor('single.example.net');
    const geo = rowFor('destination-rejected.example.net');
    assert(retried.textContent.indexOf('Probe attempts: 2') !== -1,
        'a retried candidate must show its own two probe attempts');
    assert.strictEqual(retried.textContent.indexOf('Probe attempts: 1'), -1,
        'a retried candidate must not show another row count');
    assert(single.textContent.indexOf('Probe attempts: 1') !== -1,
        'a single-attempt candidate must show its own one probe attempt');
    assert.strictEqual(single.textContent.indexOf('Probe attempts: 2'), -1,
        'a single-attempt row must not inherit the report maximum');
    assert(geo.textContent.indexOf('Probe attempts: Not measured') !== -1,
        'a never-probed candidate must show an explicit unavailable count instead of a sibling count');

    console.log('VLESS_SNI_PROBE_COUNTS_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_PROBE_COUNTS_PASS")
}

func webScanInventory(t *testing.T) scanner.TargetInventory {
	t.Helper()
	inventory, err := scanner.AdmitTargets([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inventory
}

var webScanAddress = netip.MustParseAddr("2600::1")

func vlessSniWebGeoDB() *geodb.GeoDB {
	return geodb.NewGeoDBFromRanges(nil)
}

// webScanDeployment is a controlled deployment-host probe: resolution and
// measurement answers are supplied by the fixture and no network is contacted.
type webScanDeployment struct {
	addresses []netip.Addr
	measure   func(address netip.Addr) (scanner.AddressMeasurement, error)
}

func (d *webScanDeployment) Resolve(context.Context, string) (scanner.ResolveObservation, error) {
	observation := scanner.ResolveObservation{
		Addresses:  append([]netip.Addr(nil), d.addresses...),
		IPv4Status: scanner.FamilyStatusNoData,
		IPv6Status: scanner.FamilyStatusNoData,
	}
	for _, address := range d.addresses {
		if address.Unmap().Is4() {
			observation.IPv4Status = scanner.FamilyStatusAnswers
		} else {
			observation.IPv6Status = scanner.FamilyStatusAnswers
		}
	}
	return observation, nil
}

func (d *webScanDeployment) Measure(_ context.Context, _ string, address netip.Addr, _ time.Duration, _ string) (scanner.AddressMeasurement, error) {
	return d.measure(address)
}

func webScanResult(t *testing.T, deployment scanner.DeploymentProbe) *scanner.ScanReport {
	t.Helper()
	report, err := scanner.ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), scanner.ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   webScanInventory(t),
		GeoDB:       vlessSniWebGeoDB(),
		Deployment:  deployment,
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	return report
}

func webScanMeasurement(address netip.Addr, status string, connectMS, tlsMS *int64) scanner.AddressMeasurement {
	family := "ipv4"
	if address.Is6() {
		family = "ipv6"
	}
	return scanner.AddressMeasurement{
		Address:    address.String(),
		Family:     family,
		Origin:     scanner.OriginDeploymentHost,
		MeasuredAt: time.Now().UTC(),
		Status:     status,
		ConnectMS:  connectMS,
		TLSMS:      tlsMS,
		Attempts:   1,
	}
}

func scannerWireJSON(t *testing.T, report *scanner.ScanReport) string {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal scanner report: %v", err)
	}
	return string(raw)
}

// TestVlessSniScanEvidenceWirePresenceToRenderer feeds a real native scanner
// connect failure through the scanner's JSON into the shipped renderer: the
// negotiation checks were not performed and must render as Not measured, never
// as measured TLS/X25519/ALPN negatives, while the failure reason stays visible.
func TestVlessSniScanEvidenceWirePresenceToRenderer(t *testing.T) {
	deployment := &webScanDeployment{
		addresses: []netip.Addr{webScanAddress},
		measure: func(address netip.Addr) (scanner.AddressMeasurement, error) {
			observation := webScanMeasurement(address, "connect_failed", nil, nil)
			observation.Reason = "tcp dial failed"
			return observation, nil
		},
	}
	report := webScanResult(t, deployment)
	wire := scannerWireJSON(t, report)
	runVlessSniScript(t, fmt.Sprintf(`
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const wire = %s;
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, wire)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'inconclusive', 'a failed connect leaves the scan without conclusive evidence');
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 1 inconclusive') !== -1,
        'the summary must count the failed candidate as inconclusive: ' + statusEl.textContent);
    const row = rowFor('example.com');
    assert(row, 'the failed candidate must be listed');
    assert(row.textContent.indexOf('tcp dial failed') !== -1, 'the failure reason must stay visible');
    assert.strictEqual(row.dataset.resultClass, 'inconclusive', 'a failed connect candidate is inconclusive');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Inconclusive',
        'a failed candidate carries the inconclusive badge, not a rejection badge');
    assert.strictEqual(row.textContent.indexOf('Rejected'), -1,
        'a failed candidate must not be labelled rejected');
    assert(row.textContent.indexOf('TLS 1.3 Not measured') !== -1, 'an unperformed TLS 1.3 check must say Not measured');
    assert(row.textContent.indexOf('X25519 Not measured') !== -1, 'an unperformed X25519 check must say Not measured');
    assert(row.textContent.indexOf('ALPN Not measured') !== -1, 'an unperformed ALPN check must say Not measured');
    assert.strictEqual(row.textContent.indexOf('TLS 1.3 ✗'), -1, 'a connect failure must not claim measured TLS 1.3 failure');
    assert.strictEqual(row.textContent.indexOf('X25519 ✗'), -1, 'a connect failure must not claim measured X25519 failure');
    assert.strictEqual(row.textContent.indexOf('ALPN — ✗'), -1, 'a connect failure must not claim measured ALPN failure');
    assert(row.textContent.indexOf('Duration: Not measured') !== -1, 'no handshake duration was measured');
    assert(row.textContent.indexOf('Probe attempts: 3') !== -1, 'the attempt that ran is counted for the bounded observations');
    assert.strictEqual(metaEl.textContent.indexOf('Probe attempts'), -1,
        'the report meta must not present a probe-attempt aggregate as a per-candidate count');
    assert.strictEqual(useButtons().length, 0, 'an inconclusive candidate offers no selection');

    console.log('VLESS_SNI_WIRE_PRESENCE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, wire), "VLESS_SNI_WIRE_PRESENCE_PASS")
}

// TestVlessSniScanEvidenceObservedFalseAndZeroDurationToRenderer distinguishes
// a completed handshake's observed false (X25519 ✗) and observed 0 ms duration
// from an unmeasured check and an absent duration, and renders both native
// retry outcomes truthfully: a generic peer alert leaves the scan failed with
// its inconclusive reason, while a completed X25519 handshake rejected for ALPN
// is a measured rejection carrying the ALPN reason.
func TestVlessSniScanEvidenceObservedFalseAndZeroDurationToRenderer(t *testing.T) {
	four, six, zero := int64(4), int64(6), int64(0)
	observedDeployment := &webScanDeployment{
		addresses: []netip.Addr{webScanAddress},
		measure: func(address netip.Addr) (scanner.AddressMeasurement, error) {
			observation := webScanMeasurement(address, "tls_failed", &four, &six)
			observation.Attempts = 2
			observation.NegotiationMeasured = true
			observation.TLS13 = true
			observation.X25519 = false
			observation.ALPN = "h2"
			observation.ALPNH2 = true
			observation.CertValid = true
			observation.CurveInconclusive = true
			observation.Reason = "X25519 retry inconclusive: tls handshake failed"
			return observation, nil
		},
	}
	observedWire := scannerWireJSON(t, webScanResult(t, observedDeployment))
	runVlessSniScript(t, fmt.Sprintf(`
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const wire = %s;
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, wire)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'inconclusive', 'a generic peer alert on the retry is an inconclusive scan failure');
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 1 inconclusive') !== -1,
        'the summary must count the inconclusive retry as inconclusive: ' + statusEl.textContent);
    const row = rowFor('example.com');
    assert(row, 'the completed-handshake candidate must be listed');
    assert.strictEqual(row.dataset.resultClass, 'inconclusive',
        'an inconclusive retry measures no confirmed incompatibility');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Inconclusive',
        'an inconclusive retry carries the inconclusive badge');
    assert.strictEqual(row.textContent.indexOf('Rejected'), -1,
        'an inconclusive retry must not be labelled rejected');
    assert(row.textContent.indexOf('TLS 1.3 ✓') !== -1, 'a completed TLS 1.3 handshake is shown as observed true');
    assert(row.textContent.indexOf('X25519 ✗') !== -1, 'an unconfirmed X25519 negotiation is shown as observed false');
    assert(row.textContent.indexOf('ALPN h2 ✓') !== -1, 'the observed ALPN stays visible');
    assert.strictEqual(row.textContent.indexOf('TLS 1.3 Not measured'), -1,
        'observed TLS 1.3 must not be rendered as Not measured');
    assert.strictEqual(row.textContent.indexOf('X25519 Not measured'), -1,
        'observed X25519 must not be rendered as Not measured');
    assert.strictEqual(row.textContent.indexOf('ALPN Not measured'), -1,
        'observed ALPN must not be rendered as Not measured');
    assert(/Duration: \d+ ms/.test(row.textContent), 'a completed handshake carries a numeric duration, including 0 ms');
    assert(row.textContent.indexOf('Probe attempts: 6') !== -1, 'the retry attempts are counted truthfully across the bounded observations');
    assert(row.textContent.indexOf('X25519 retry inconclusive') !== -1,
        'the row keeps the safe inconclusive retry reason');
    assert.strictEqual(row.textContent.indexOf('without X25519 support'), -1,
        'a generic peer alert must not be shown as missing X25519 support');
    assert.strictEqual(useButtons().length, 0, 'an inconclusive scan row offers no selection');

    console.log('VLESS_SNI_OBSERVED_FALSE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, observedWire), "VLESS_SNI_OBSERVED_FALSE_PASS")

	// A completed X25519 handshake with only http/1.1 ALPN: the measured ALPN
	// rejection is its own result and the row shows X25519 and the ALPN reason,
	// never a missing-X25519 claim.
	wrongALPNDeployment := &webScanDeployment{
		addresses: []netip.Addr{webScanAddress},
		measure: func(address netip.Addr) (scanner.AddressMeasurement, error) {
			observation := webScanMeasurement(address, "tls_failed", &four, &six)
			observation.NegotiationMeasured = true
			observation.TLS13 = true
			observation.X25519 = true
			observation.Curve = "X25519"
			observation.ALPN = "http/1.1"
			observation.ALPNH2 = false
			observation.CertValid = true
			observation.Reason = `negotiated ALPN "http/1.1" instead of h2`
			return observation, nil
		},
	}
	wrongALPNWire := scannerWireJSON(t, webScanResult(t, wrongALPNDeployment))
	runVlessSniScript(t, fmt.Sprintf(`
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const wire = %s;
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, wire)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'all_rejected', 'a measured ALPN rejection is a definitive incompatible scan');
    assert(statusEl.textContent.indexOf('0 compatible, 1 rejected, 0 inconclusive') !== -1,
        'the measured rejection must be counted as rejected, not inconclusive: ' + statusEl.textContent);
    const row = rowFor('example.com');
    assert(row, 'the completed-X25519 candidate must be listed');
    assert.strictEqual(row.dataset.resultClass, 'rejected', 'a measured ALPN rejection is rejected');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Rejected',
        'a measured ALPN rejection carries the rejected badge');
    assert(row.textContent.indexOf('X25519 ✓') !== -1, 'the completed X25519 handshake is shown as observed true');
    assert(row.textContent.indexOf('ALPN http/1.1 ✗') !== -1, 'the measured ALPN rejection stays visible');
    assert(row.textContent.indexOf('negotiated ALPN "http/1.1" instead of h2') !== -1,
        'the row reason is the measured ALPN rejection');
    assert.strictEqual(row.textContent.indexOf('without X25519 support'), -1,
        'a measured ALPN rejection must not be shown as missing X25519 support');
    assert(row.textContent.indexOf('Probe attempts: 3') !== -1, 'the X25519 handshake attempts are counted truthfully across the bounded observations');
    assert.strictEqual(useButtons().length, 0, 'a measured rejection row offers no selection');

    console.log('VLESS_SNI_ALPN_RETRY_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, wrongALPNWire), "VLESS_SNI_ALPN_RETRY_PASS")

	// A scanner-shaped report whose completed handshake rounded to 0 ms: the
	// observed zero stays distinct from an absent duration.
	zeroReport := scanner.ScanReport{
		Scope:     scanner.ScopeDeploymentHost,
		ScannedAt: time.Now().UTC(),
		ServerIP:  "198.51.100.1",
		Results: []scanner.ScanResult{{
			Domain:              "zero.example.net",
			Status:              "ok",
			Country:             "US",
			ASN:                 714,
			RTTMS:               &zero,
			TLS13:               true,
			Curve:               "X25519",
			X25519:              true,
			ALPN:                "h2",
			ALPNH2:              true,
			NegotiationMeasured: true,
			SampleCount:         1,
			Reason:              "country match (US)",
		}},
	}
	zeroWire := scannerWireJSON(t, &zeroReport)
	runVlessSniScript(t, fmt.Sprintf(`
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const wire = %s;
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, wire)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'complete', 'the zero-duration candidate is compatible');
    assert(statusEl.textContent.indexOf('1 compatible, 0 rejected, 0 inconclusive') !== -1,
        'the zero-duration compatible candidate must be counted as compatible');
    const row = rowFor('zero.example.net');
    assert(row, 'the zero-duration candidate must be listed');
    assert.strictEqual(row.dataset.resultClass, 'compatible', 'the zero-duration candidate is compatible');
    assert(row.textContent.indexOf('Duration: 0 ms') !== -1, 'an observed duration rounded to zero renders as 0 ms');
    assert.strictEqual(row.textContent.indexOf('Duration: Not measured'), -1,
        'an observed zero duration must not be rendered as not measured');
    assert(row.textContent.indexOf('TLS 1.3 ✓') !== -1, 'the handshake checks are observed');
    assert(row.textContent.indexOf('X25519 ✓') !== -1, 'the observed X25519 is shown');
    assert(row.textContent.indexOf('ALPN h2 ✓') !== -1, 'the observed ALPN is shown');

    console.log('VLESS_SNI_ZERO_DURATION_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, zeroWire), "VLESS_SNI_ZERO_DURATION_PASS")
}

// TestVlessSniInstallPayloadCarriesSelectedScanEvidence proves the install
// payload carries the scan evidence for the chosen candidate with the exact
// field names the server decodes, and omits it for a manual target or when the
// selection no longer belongs to the current report.
func TestVlessSniInstallPayloadCarriesSelectedScanEvidence(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const installCalls = [];
    let scanReport = sshReport([okResult('ok-one.example.net', {
        resolved_ips: ['198.51.100.10', '198.51.100.11'],
    })]);
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, scanReport));
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok' }));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();
    useButtons()[0].click();
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'the chosen candidate installs once');
    const evidence = installCalls[0].vless_options.scan_evidence;
    assert(evidence, 'a scan-chosen target must carry its scan evidence');
    assert.strictEqual(evidence.domain, 'ok-one.example.net', 'the evidence names the chosen domain');
    assert.strictEqual(JSON.stringify(evidence.resolved_ips), JSON.stringify(['198.51.100.10', '198.51.100.11']),
        'the scanned resolved address set travels with the install');
    assert.strictEqual(evidence.scanned_at, scanReport.scanned_at, 'the measurement timestamp travels with the install');
    assert.strictEqual(evidence.scope, 'deployment_host_native', 'the measurement origin travels with the install');
    assert.strictEqual(evidence.status, 'ok', 'the compatible status travels with the install');
    assert.strictEqual(evidence.tls13, true, 'the TLS 1.3 profile flag travels with the install');
    assert.strictEqual(evidence.x25519, true, 'the X25519 profile flag travels with the install');
    assert.strictEqual(evidence.alpn_h2, true, 'the ALPN h2 profile flag travels with the install');
    assert.strictEqual(evidence.negotiation_measured, true, 'the measurement presence travels with the install');

    // A manual entry carries no scan evidence: the server revalidates it freshly.
    w.openInstallModal('vless');
    input.value = 'manual.example.com';
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 2, 'the manual entry installs once');
    assert(!('scan_evidence' in installCalls[1].vless_options), 'a manual target must not carry scan evidence');

    // Editing the chosen target away from the selected candidate drops the evidence.
    w.openInstallModal('vless');
    await w.scanRealitySNI();
    useButtons()[0].click();
    input.value = 'typed-other.example.com';
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 3, 'the edited target installs once');
    assert(!('scan_evidence' in installCalls[2].vless_options),
        'evidence for the previous selection must not describe the edited target');

    // A new scan discards the evidence the earlier choice was made from, so the
    // old scan choice no longer counts as confirmed: Install is refused before
    // any POST instead of falling through to an evidence-less manual install.
    w.openInstallModal('vless');
    await w.scanRealitySNI();
    useButtons()[0].click();
    scanReport = sshReport([okResult('ok-one.example.net', { resolved_ips: ['198.51.100.12'] })]);
    const installsBeforeRescan = installCalls.length;
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'complete', 'the fresh report offers its compatible candidate');
    assert.strictEqual(input.value, 'ok-one.example.net', 'a rescan leaves the field value in place');
    const fetchesBeforeRefusal = fetchCalls.length;
    await w.installProtocol();
    assert.strictEqual(installCalls.length, installsBeforeRescan,
        'a scan choice whose evidence was discarded must not install without evidence');
    assert.strictEqual(fetchCalls.length, fetchesBeforeRefusal,
        'refusing an evidence-less rescan target must not issue any request');
    assert(toasts.length > 0 && toasts[toasts.length - 1].message.indexOf('choose a candidate explicitly') !== -1,
        'the refusal must tell the operator to choose a candidate explicitly');
    assert.strictEqual(toasts[toasts.length - 1].type, 'warning',
        'the refusal must be a warning toast');

    // Re-selecting the candidate from the fresh report is explicit and carries
    // the fresh observation, not the superseded one.
    useButtons()[0].click();
    await w.installProtocol();
    assert.strictEqual(installCalls.length, installsBeforeRescan + 1, 'reselection after a rescan installs once');
    const reselectedEvidence = installCalls[installsBeforeRescan].vless_options.scan_evidence;
    assert(reselectedEvidence, 'a reselected candidate must carry the fresh report evidence');
    assert.strictEqual(reselectedEvidence.domain, 'ok-one.example.net', 'the fresh evidence names the target');
    assert.strictEqual(JSON.stringify(reselectedEvidence.resolved_ips), JSON.stringify(['198.51.100.12']),
        'the fresh observation, not the superseded scan, must travel with the reselection');

    console.log('VLESS_SNI_EVIDENCE_PAYLOAD_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_EVIDENCE_PAYLOAD_PASS")
}

// TestVlessSniRescanAndCancelDiscardScanConsent proves the two ways a rescan
// drops the selected observation (completion and cancellation) both refuse an
// Install until a fresh explicit selection or deliberate manual edit, while
// keeping those distinct from an untouched prefill and from a manual entry.
func TestVlessSniRescanAndCancelDiscardScanConsent(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const installCalls = [];
    let scanQueue = [];
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            if (scanQueue.length === 0) throw new Error('unexpected scan request');
            return scanQueue.shift()();
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok' }));
        }
        throw new Error('unexpected request ' + url);
    };

    // Cancelling a rescan while the earlier selection's report is still the
    // only evidence must not leave the target confirmed without evidence.
    scanQueue = [function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('candidate.example.net')]))); }];
    await w.scanRealitySNI();
    useButtons()[0].click();
    assert.strictEqual(input.value, 'candidate.example.net', 'the candidate click sets the target');

    let releaseSecondScan;
    scanQueue = [function() { return new Promise(function(resolve) { releaseSecondScan = resolve; }); }];
    const inflight = w.scanRealitySNI();
    await Promise.resolve();
    assert.strictEqual(region.dataset.state, 'loading', 'the rescan is in flight');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'Install during a rescan must not post with the discarded evidence');
    w.cancelVlessSniScan();
    releaseSecondScan(jsonResponse(200, sshReport([okResult('candidate.example.net')])));
    await inflight;
    assert.strictEqual(region.dataset.state, 'cancelled', 'the cancelled rescan reports its state');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'a cancelled rescan must require a fresh choice before Install');
    assert.strictEqual(toasts[toasts.length - 1].type, 'warning', 'the refusal after cancel is a warning');

    // A completed rescan returning changed DNS for the same hostname must not
    // reuse the previous choice's confirmation either.
    scanQueue = [
        function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('candidate.example.net', { resolved_ips: ['192.0.2.9'] })]))); },
        function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('candidate.example.net', { resolved_ips: ['192.0.2.10'] })]))); },
    ];
    await w.scanRealitySNI();
    useButtons()[0].click();
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'complete', 'the changed-DNS report is rendered');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'a changed answer after rescan must not install without reselecting');
    assert.strictEqual(toasts[toasts.length - 1].type, 'warning', 'the post-rescan refusal is a warning');

    // Reselection from the fresh report posts the fresh evidence.
    useButtons()[0].click();
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'reselection after the changed-DNS rescan installs once');
    const evidence = installCalls[0].vless_options.scan_evidence;
    assert(evidence, 'reselection must carry the fresh scan evidence');
    assert.strictEqual(JSON.stringify(evidence.resolved_ips), JSON.stringify(['192.0.2.10']),
        'the changed answer must be carried by the new selection');

    // A deliberate manual edit after a rescan is a choice of its own and posts
    // without scan evidence; it is not inferred from the lost observation.
    w.openInstallModal('vless');
    scanQueue = [function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('candidate.example.net')]))); }];
    await w.scanRealitySNI();
    useButtons()[0].click();
    scanQueue = [function() { return Promise.resolve(jsonResponse(200, sshReport([okResult('candidate.example.net')]))); }];
    await w.scanRealitySNI();
    const installsBeforeManual = installCalls.length;
    input.value = 'manual-after-rescan.example.com';
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    await w.installProtocol();
    assert.strictEqual(installCalls.length, installsBeforeManual + 1, 'a deliberate manual edit after a rescan installs once');
    assert.strictEqual(installCalls[installsBeforeManual].vless_options.server_name, 'manual-after-rescan.example.com',
        'the install sends the exact manually entered target');
    assert(!('scan_evidence' in installCalls[installsBeforeManual].vless_options),
        'a deliberate manual edit must not carry the discarded scan evidence');

    console.log('VLESS_SNI_RESCAN_CANCEL_CONSENT_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_RESCAN_CANCEL_CONSENT_PASS")
}
