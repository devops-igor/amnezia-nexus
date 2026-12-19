package scanner

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A candidate whose deployment-host measurement does not complete within the
// candidate timeout must return promptly with an explicit unavailable
// duration, leaving the result inconclusive rather than measured.
func TestDeploymentScanHonorsCandidateTimeout(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(ctx context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			<-ctx.Done()
			return AddressMeasurement{}, ctx.Err()
		},
	}
	start := time.Now()
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency:        1,
		Timeout:            100 * time.Millisecond,
		Inventory:          testInventory(t, scanFixtureDomain),
		GeoDB:              scanFixtureGeoDB(),
		Deployment:         deployment,
		ObservationSamples: 1,
	})
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("timeout report=%+v err=%v", report, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("scan took %s with a 100ms candidate timeout", elapsed)
	}
	row := report.Results[0]
	if row.Status == "ok" || row.NegotiationMeasured || row.RTTMS != nil {
		t.Fatalf("timed-out candidate = %+v, want an unmeasured row", row)
	}
	if !strings.Contains(row.Reason, "timed out") {
		t.Fatalf("reason = %q, want an explicit timeout", row.Reason)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Status != "unavailable" ||
		row.Addresses[0].ConnectMS != nil || row.Addresses[0].TLSMS != nil {
		t.Fatalf("timed-out address observation = %+v, want explicit unavailable without durations", row.Addresses)
	}
}
