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

// The native producer's positive address plus an affirmative certificate
// verification rejection reaches the shipped selection controller as a failed
// row carrying the certificate_failure class and the certificate reason, never
// as incomplete partial coverage. The rejection offers no Select, implicit
// consent or install payload.
func TestVlessSniCertificateRejectionPresentationAndPreflight(t *testing.T) {
	probe := scanner.NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		if strings.HasPrefix(command, "python3 - resolve ") {
			return `{"status":"ok","families":{"ipv4":"answers","ipv6":"no_data"},"answers":[{"address":"11.0.0.3","family":"ipv4"},{"address":"11.0.0.4","family":"ipv4"}]}`, "", 0, nil
		}
		if !strings.HasPrefix(command, "python3 - measure ") {
			return "", "", 2, nil
		}
		body := `"status":"tls_failed","attempts":1,"connect_ms":2,"failure":"cert_verification_failed"`
		if strings.Contains(command, "'11.0.0.3'") {
			body = `"status":"ok","attempts":1,"connect_ms":2,"tls_ms":3,"negotiation_measured":true,"tls13":true,"cert_valid":true,"curve":"X25519","x25519":true,"alpn":"h2","alpn_h2":true,"cert_chain_bytes":1200`
		}
		return fmt.Sprintf(`{"family":"ipv4","measured_at":"%s",%s}`, time.Now().UTC().Format(time.RFC3339Nano), body), "", 0, nil
	})
	inventory, err := scanner.AdmitTargets([]string{"certificate.example.test"}, nil)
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
	if len(report.Results) != 1 || report.Outcome != scanner.OutcomeNoCompatibleTarget {
		t.Fatalf("producer report=%+v, want one conclusively rejected row for the certificate rejection", report)
	}
	row := report.Results[0]
	if row.Status != "tls_failed" || row.Reason != "tls handshake failed: certificate verification failed" ||
		row.NegotiationMeasured || row.RTTMS != nil || len(row.Addresses) != 2 ||
		row.Compatibility != scanner.CompatibilityCertificateFailure {
		t.Fatalf("producer row=%+v, want tls_failed with the certificate_failure class and no fabricated negotiation", row)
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
    assert.notStrictEqual(region.dataset.state, 'partial', 'a certificate rejection must not present as partial coverage');
    assert.notStrictEqual(region.dataset.state, 'complete', 'a certificate rejection must not present as complete coverage');
    const row = rowFor('certificate.example.test');
    assert(row, 'the rejected row must remain visible');
    assert.strictEqual(row.dataset.status, 'tls_failed', 'the row keeps the failed tls status');
    assert.strictEqual(row.dataset.resultClass, 'rejected', 'the affirmative certificate rejection is a conclusive rejection class');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Rejected', 'the rejected row carries the rejected badge');
    assert.strictEqual(row.textContent.indexOf('Certificate failure'), -1,
        'the removed certificate class line is no longer rendered');
    assert.strictEqual(row.textContent.indexOf('certificate verification failed'), -1, 'the certificate reason is no longer displayed');
    assert.strictEqual(row.textContent.indexOf('incomplete destination evidence') === -1, true,
        'the certificate rejection must not be described as incomplete coverage');
    assert.strictEqual(row.querySelectorAll('.sni-scan-item-meta').length, 0, 'no per-address evidence line is rendered');
    assert.strictEqual(row.textContent.indexOf('11.0.0.3'), -1, 'resolved addresses are no longer displayed as row evidence');
    assert.strictEqual(row.children.length, 1, 'the flat row holds only its head line');
    assert.strictEqual(row.querySelector('button[data-sni-select]'), null, 'a rejected row must offer no scan-derived choice');
    assert.strictEqual(useButtons().length, 0, 'no selection button may be offered for the rejected row');
    const direct = w.selectVlessSniCandidate('certificate.example.test');
    assert.strictEqual(direct, false, 'direct selection of a rejected row must be refused');
    assert.strictEqual(input.value, inputBefore, 'a refused selection must not change the input');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'a refused click must not become implicit manual consent');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'a rejected row must supply no install evidence');
    await w.installProtocol();
    assert.strictEqual(installCalls.length, 0, 'a refused selection must not issue an install POST');
    console.log('VLESS_SNI_CERTIFICATE_REJECTION_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, string(raw))
	runVlessSniScript(t, script, "VLESS_SNI_CERTIFICATE_REJECTION_PASS")
}
