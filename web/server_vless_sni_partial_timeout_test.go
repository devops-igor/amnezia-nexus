package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// The actual native producer's positive-sample plus timeout report feeds the
// shipped selection controller: the sole row is partial evidence, visible only
// as diagnostic evidence, and offers no Select, implicit consent or install
// payload. The complete compatible control remains selectable.
func TestVlessSniTimeoutPartialEvidenceSelectionAndPreflight(t *testing.T) {
	probe := scanner.NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		if strings.HasPrefix(command, "python3 - resolve ") {
			return `{"status":"ok","families":{"ipv4":"answers","ipv6":"no_data"},"answers":[{"address":"11.0.0.3","family":"ipv4"},{"address":"11.0.0.4","family":"ipv4"}]}`, "", 0, nil
		}
		if !strings.HasPrefix(command, "python3 - measure ") {
			return "", "", 2, nil
		}
		body := `"status":"tls_failed","attempts":1,"connect_ms":2,"failure":"tls_timeout"`
		if strings.Contains(command, "'11.0.0.3'") {
			body = `"status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"cert_valid":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_chain_bytes":1200`
		}
		return fmt.Sprintf(`{"family":"ipv4","measured_at":"%s",%s}`, time.Now().UTC().Format(time.RFC3339Nano), body), "", 0, nil
	})
	inventory, err := scanner.AdmitTargets([]string{"partial.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := scanner.ScanSNI(t.Context(), netip.MustParseAddr("192.0.2.200"), scanner.ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   inventory,
		GeoDB:       geodb.NewGeoDBFromRanges(nil),
		Deployment:  probe,
	})
	if err != nil {
		t.Fatalf("native ScanSNI: %v", err)
	}
	if len(report.Results) != 1 || report.Outcome != scanner.OutcomePartial {
		t.Fatalf("producer report=%+v, want one partial_evidence row in a partial report", report)
	}
	row := report.Results[0]
	if row.Status != "partial_evidence" || len(row.ResolvedIPs) != 2 || len(row.Addresses) != 2 ||
		row.RTTMS == nil || *row.RTTMS != 5 || !row.NegotiationMeasured {
		t.Fatalf("producer row=%+v, want partial_evidence retaining both addresses and the positive 5 ms timing", row)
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
    const row = rowFor('partial.example.test');
    assert(row, 'the partial row must remain visible');
    assert.strictEqual(row.dataset.resultClass, 'inconclusive', 'partial_evidence must not classify as compatible or rejected even with a completed negotiation');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Inconclusive', 'partial row badge must be inconclusive');
    assert.strictEqual(row.querySelector('.badge').className.indexOf('badge-danger'), -1, 'partial row must not carry the rejection badge');
    assert.strictEqual(row.children.length, 1, 'the flat row holds only its head line');
    for (const removed of ['incomplete destination evidence', '11.0.0.3', '11.0.0.4',
                           'tls handshake timed out', '5 ms', 'Duration']) {
        assert.strictEqual(row.textContent.indexOf(removed), -1,
            'the row must not render the removed evidence ' + JSON.stringify(removed));
    }
    assert.strictEqual(row.querySelectorAll('.sni-scan-item-meta').length, 0, 'no evidence line is rendered');
    assert.strictEqual(row.querySelector('button[data-sni-select]'), null, 'a partial row must offer no scan-derived choice');
    assert.strictEqual(useButtons().length, 0, 'no selection button may be offered for the partial row');
    const direct = w.selectVlessSniCandidate('partial.example.test');
    assert.strictEqual(direct, false, 'direct selection of a partial row must be refused');
    assert.strictEqual(input.value, inputBefore, 'a refused partial selection must not change the input');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'a refused click must not become implicit manual consent');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'a partial row must supply no install evidence');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'a refused partial selection must not issue an install POST');
    console.log('VLESS_SNI_PARTIAL_TIMEOUT_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, string(raw))
	runVlessSniScript(t, script, "VLESS_SNI_PARTIAL_TIMEOUT_PASS")
}
