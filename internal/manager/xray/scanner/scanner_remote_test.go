package scanner

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
)

// The scan's only measurement origin is the deployment host. A resolution
// answer different from any panel-side fixture is the one measured, and the
// report names the native deployment scope rather than a tunneled total.
func TestScanSNIDeploymentHostScope(t *testing.T) {
	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			if domain != scanFixtureDomain {
				t.Errorf("unexpected resolve domain %q", domain)
			}
			return ResolveObservation{Addresses: []netip.Addr{netip.MustParseAddr("2600::9")}}, nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			if address != netip.MustParseAddr("2600::9") {
				t.Errorf("measure address = %s, want the deployment answer 2600::9", address)
			}
			return deploymentOK(address, 5, 7), nil
		},
	}
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, scanFixtureDomain),
		GeoDB:       geodb.NewGeoDBFromRanges(nil),
		Deployment:  deployment,
	})
	if err != nil {
		t.Fatalf("ScanSNI: %v", err)
	}
	if report.Scope != ScopeDeploymentHost {
		t.Fatalf("scope = %q, want %q", report.Scope, ScopeDeploymentHost)
	}
	if report.Outcome != OutcomeMeasured || len(report.Results) != 1 || report.Results[0].Status != "ok" {
		t.Fatalf("results = %+v, want one successful probe", report.Results)
	}
	got := deployment.measuredAddresses()
	if len(got) != 1 || got[0] != netip.MustParseAddr("2600::9") {
		t.Fatalf("measured addresses = %v, want only the deployment resolver answer", got)
	}
	if got[0] == scanFixtureAddress {
		t.Fatal("the old panel-side fixture address was measured instead of the deployment resolver answer")
	}
	if report.Results[0].Addresses[0].Origin != OriginDeploymentHost {
		t.Fatalf("observation origin = %q, want %q", report.Results[0].Addresses[0].Origin, OriginDeploymentHost)
	}
}

func TestDeploymentCommandEscapesAndPinsArguments(t *testing.T) {
	command := deploymentCommand("measure", "measured.example.test", "2600::9", "443", "2500")
	want := "python3 - measure 'measured.example.test' '2600::9' '443' '2500'"
	if command != want {
		t.Fatalf("deploymentCommand = %q, want %q", command, want)
	}
	hostile := deploymentCommand("resolve", "bad'; rm -rf /")
	if strings.Contains(hostile, " rm -rf") && !strings.Contains(hostile, `'\''`) {
		t.Fatalf("hostile argument was not shell-escaped: %q", hostile)
	}
	if !strings.Contains(hostile, `'bad'\''; rm -rf /'`) {
		t.Fatalf("hostile argument escaping = %q", hostile)
	}
}
