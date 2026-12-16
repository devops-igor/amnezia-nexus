package scanner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

func TestScanSNI_RefusalIsNotFailedTLSMeasurement(t *testing.T) {
	var measures int
	deployment := &stubDeployment{
		resolve: func(_ context.Context, _ string) (ResolveObservation, error) {
			return ResolveObservation{}, ssh.ErrProviderAbsent
		},
		measure: func(_ context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			measures++
			return AddressMeasurement{}, ssh.ErrProviderAbsent
		},
	}
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if measures != 0 || !errors.Is(err, ssh.ErrProviderAbsent) || report != nil {
		t.Fatalf("refusal became measured report: measures=%d report=%+v err=%v", measures, report, err)
	}
	// An ordinary failed measurement is a reported row, not a scan error.
	ordinary := &stubDeployment{
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentConnectFailed(address, "tcp dial failed"), nil
		},
	}
	report, err = ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, ordinary, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 || report.Results[0].Status != "tls_failed" {
		t.Fatalf("ordinary failed TLS measurement changed: report=%+v err=%v", report, err)
	}
}
