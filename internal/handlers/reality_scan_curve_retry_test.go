package handlers

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// The handler-owned SSH helper publishes the new native retry outcome
// unchanged: a generic peer alert on the X25519-only offer is an inconclusive
// failed row, not a definitive curve rejection, and a later scan with the same
// peer still completes X25519/h2.
func TestScanRealitySNITransientPeerAlertReport(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	var measureCalls atomic.Int32
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			address := scanAddressFromMeasureCommand(command)
			if measureCalls.Add(1) == 1 {
				return scanExecReply{stdout: scanMeasureJSON(t, address, map[string]any{
					"status": "tls_failed", "failure": "x25519_retry_inconclusive",
					"attempts": 2, "connect_ms": 1, "tls_ms": 2,
					"negotiation_measured": true, "tls13": true, "x25519": false,
					"alpn": "h2", "alpn_h2": true, "cert_valid": true, "curve_inconclusive": true,
				})}
			}
			return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	scan := func() *scanner.ScanReport {
		t.Helper()
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, GeoDB: geodb.NewGeoDBFromRanges(nil), Timeout: 2 * time.Second,
		})
		if scanErr != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("handler report=%+v err=%v", report, scanErr)
		}
		return report
	}

	first := scan()
	row := first.Results[0]
	if first.Outcome != scanner.OutcomeFailed || row.Status != "tls_failed" || !row.NegotiationMeasured ||
		!row.TLS13 || row.X25519 || row.Curve != "" || row.CurveIncompatible || !row.CurveInconclusive ||
		row.SampleCount != 2 || row.RTTMS == nil || *row.RTTMS != 3 {
		t.Fatalf("transient peer alert report = outcome=%s row=%+v", first.Outcome, row)
	}
	if !strings.Contains(row.Reason, "X25519 retry inconclusive") || strings.Contains(row.Reason, "without X25519 support") {
		t.Fatalf("row reason = %q, want inconclusive retry reason without a curve-support claim", row.Reason)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Status != "tls_failed" ||
		row.Addresses[0].Origin != scanner.OriginDeploymentHost || !row.Addresses[0].CurveInconclusive {
		t.Fatalf("address observation = %+v", row.Addresses)
	}

	control := scan()
	controlRow := control.Results[0]
	if control.Outcome != scanner.OutcomeMeasured || controlRow.Status != "ok" || !controlRow.X25519 ||
		controlRow.Curve != "X25519" || controlRow.ALPN != "h2" || controlRow.SampleCount != 1 ||
		controlRow.CurveInconclusive || controlRow.CurveIncompatible {
		t.Fatalf("same-peer recovery control failed: outcome=%s row=%+v", control.Outcome, controlRow)
	}
	if fixture.countMode("measure") != 2 {
		t.Fatalf("measure commands = %d, want one per scan", fixture.countMode("measure"))
	}
}
