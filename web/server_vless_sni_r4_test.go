package web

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

type r4NativeSampleDeployment struct {
	addresses []netip.Addr
	measured  []netip.Addr
}

func (d *r4NativeSampleDeployment) Resolve(context.Context, string) (scanner.ResolveObservation, error) {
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

func (d *r4NativeSampleDeployment) Measure(_ context.Context, _ string, address netip.Addr, _ time.Duration, _ string) (scanner.AddressMeasurement, error) {
	d.measured = append(d.measured, address)
	connectMS, tlsMS := int64(2), int64(3)
	chainBytes := 1200
	return scanner.AddressMeasurement{
		Address:             address.String(),
		Family:              addressFamilyForTest(address),
		Origin:              scanner.OriginDeploymentHost,
		MeasuredAt:          time.Now().UTC(),
		Status:              "ok",
		ConnectMS:           &connectMS,
		TLSMS:               &tlsMS,
		TLS13:               true,
		Curve:               "X25519",
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
		NegotiationMeasured: true,
		CertValid:           true,
		CertChainBytes:      &chainBytes,
		Attempts:            1,
	}, nil
}

func addressFamilyForTest(address netip.Addr) string {
	if address.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func r4NativeScanReport(t *testing.T, rawAddresses []string) (*scanner.ScanReport, []netip.Addr) {
	t.Helper()
	addresses := make([]netip.Addr, 0, len(rawAddresses))
	for _, raw := range rawAddresses {
		addresses = append(addresses, netip.MustParseAddr(raw))
	}
	inventory, err := scanner.AdmitTargets([]string{"sampled.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	deployment := &r4NativeSampleDeployment{addresses: addresses}
	report, err := scanner.ScanSNI(t.Context(), netip.MustParseAddr("192.0.2.200"), scanner.ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   inventory,
		GeoDB:       geodb.NewGeoDBFromRanges(nil),
		Deployment:  deployment,
	})
	if err != nil {
		t.Fatalf("native ScanSNI: %v", err)
	}
	return report, deployment.measured
}

// The actual native producer's five-answer/four-sample report feeds the
// shipped selection controller: it is partial evidence, visible but not
// selectable, and a refused direct selection changes neither the input nor
// the explicit-choice consent nor the install payload. The complete compatible
// control produces a selectable row and full-set evidence.
func TestVlessSniNativeSampledEvidenceSelectionAndPreflight(t *testing.T) {
	t.Run("sampled five-answer discovery is partial evidence with no selection or install", func(t *testing.T) {
		report, measured := r4NativeScanReport(t, []string{"11.0.0.1", "11.0.0.2", "11.0.0.3", "11.0.0.4", "11.0.0.5"})
		if len(measured) != 4*3 || len(report.Results) != 1 || report.Outcome != scanner.OutcomePartial {
			t.Fatalf("producer report=%+v measured=%v, want four measured addresses (three bounded samples each) and partial outcome", report, measured)
		}
		row := report.Results[0]
		if row.Status != "partial_evidence" || len(row.ResolvedIPs) != 5 || len(row.Addresses) != 4 ||
			row.Reason == "" || !row.NegotiationMeasured {
			t.Fatalf("producer row=%+v, want partial_evidence with diagnostic reason and retained per-address data", row)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("marshal producer report: %v", err)
		}
		script := fmt.Sprintf(`
(async () => {
    const producerReport = %s;
    resetScan();
    w.openInstallModal('vless');
    const inputBefore = input.value;
    const installCalls = [];
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, producerReport));
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok', log: [] }));
        }
        throw new Error('unexpected request ' + url);
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'partial', 'a sole partial_evidence row must produce a partial report');
    const row = rowFor('sampled.example.test');
    assert(row, 'the partial row must remain visible');
    assert.strictEqual(row.dataset.resultClass, 'inconclusive', 'partial_evidence must not classify as compatible or rejected even with a completed negotiation');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Inconclusive', 'partial row badge must be inconclusive');
    assert.strictEqual(row.querySelector('.badge').className.indexOf('badge-danger'), -1, 'partial row must not carry the rejection badge');
    assert.strictEqual(row.children.length, 1, 'the flat row holds only its head line');
    assert.strictEqual(row.textContent.indexOf('incomplete destination evidence'), -1,
        'the per-candidate diagnostic reason is no longer rendered: ' + row.textContent);
    assert.strictEqual(row.querySelectorAll('.sni-scan-item-meta').length, 0, 'no evidence line is rendered');
    assert.strictEqual(row.querySelector('button[data-sni-select]'), null, 'a partial row must offer no scan-derived choice');
    assert.strictEqual(useButtons().length, 0, 'no selection button may be offered for the partial row');
    const direct = w.selectVlessSniCandidate('sampled.example.test');
    assert.strictEqual(direct, false, 'direct selection of a partial row must be refused');
    assert.strictEqual(input.value, inputBefore, 'a refused partial selection must not change the input');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'a refused click must not become implicit manual consent');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'a partial row must supply no scan evidence');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'a refused partial selection must not issue an install POST');
    console.log('VLESS_SNI_R4_PARTIAL_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, string(raw))
		runVlessSniScript(t, script, "VLESS_SNI_R4_PARTIAL_PASS")
	})

	t.Run("complete compatible four-answer discovery selects and installs full-set evidence", func(t *testing.T) {
		report, measured := r4NativeScanReport(t, []string{"11.0.0.1", "11.0.0.2", "11.0.0.3", "11.0.0.4"})
		if len(measured) != 4*3 || len(report.Results) != 1 || report.Outcome != scanner.OutcomeMeasured ||
			report.Results[0].Status != "ok" || len(report.Results[0].ResolvedIPs) != 4 {
			t.Fatalf("complete producer report=%+v measured=%v", report, measured)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("marshal producer report: %v", err)
		}
		script := fmt.Sprintf(`
(async () => {
    const producerReport = %s;
    resetScan();
    w.openInstallModal('vless');
    const installCalls = [];
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, producerReport));
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok', log: [] }));
        }
        throw new Error('unexpected request ' + url);
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'complete', 'four complete compatible answers are measured/complete');
    assert.strictEqual(useButtons().length, 1, 'the compatible row must offer explicit selection');
    useButtons()[0].click();
    assert.strictEqual(input.value, 'sampled.example.test', 'the click selects the compatible candidate');
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence, 'the selected compatible row must supply scan evidence');
    assert.deepStrictEqual(evidence.resolved_ips, ['11.0.0.1', '11.0.0.2', '11.0.0.3', '11.0.0.4'], 'the evidence carries the entire resolved set');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'the selected compatible target installs once');
    const sent = installCalls[0].vless_options.scan_evidence;
    assert(sent, 'the install request carries the scan evidence');
    assert.deepStrictEqual(sent.resolved_ips, ['11.0.0.1', '11.0.0.2', '11.0.0.3', '11.0.0.4'], 'install evidence carries the exact full set');
    assert.strictEqual(sent.status, 'ok', 'only a complete compatible observation supplies install evidence');
    console.log('VLESS_SNI_R4_COMPLETE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, string(raw))
		runVlessSniScript(t, script, "VLESS_SNI_R4_COMPLETE_PASS")
	})
}
