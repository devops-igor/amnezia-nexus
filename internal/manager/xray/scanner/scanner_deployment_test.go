package scanner

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
)

func TestScanSNIMultipleAddressesCarryNativeObservations(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("2600::9"),
		netip.MustParseAddr("11.0.0.1"),
		netip.MustParseAddr("2600::a"),
	}
	var measured []netip.Addr
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation(addresses), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			measured = append(measured, address)
			switch address.String() {
			case "2600::9":
				return deploymentOK(address, 5, 7), nil
			case "11.0.0.1":
				return deploymentOK(address, 2, 3), nil
			default:
				return deploymentOK(address, 8, 1), nil
			}
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.GeoDB = geodb.NewGeoDBFromRanges(nil)
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("multiple-answer report=%+v err=%v", report, err)
	}
	if report.Outcome != OutcomeMeasured || report.Scope != ScopeDeploymentHost {
		t.Fatalf("outcome=%s scope=%s", report.Outcome, report.Scope)
	}
	row := report.Results[0]
	if row.Status != "ok" || len(row.Addresses) != 3 || len(measured) != 3 || row.SampleCount != 3 {
		t.Fatalf("row=%+v measured=%v", row, measured)
	}
	for index, want := range addresses {
		if measured[index] != want {
			t.Fatalf("measure call %d = %s, want %s", index, measured[index], want)
		}
	}
	if row.RTTMS == nil || *row.RTTMS != 5 {
		t.Fatalf("rtt_ms = %v, want the fastest native total 5", row.RTTMS)
	}
	wantDurations := []struct{ connect, tls int64 }{{5, 7}, {2, 3}, {8, 1}}
	for index, observation := range row.Addresses {
		if observation.Address != addresses[index].String() || observation.Origin != OriginDeploymentHost ||
			observation.MeasuredAt.IsZero() || observation.ConnectMS == nil || observation.TLSMS == nil ||
			*observation.ConnectMS != wantDurations[index].connect || *observation.TLSMS != wantDurations[index].tls {
			t.Fatalf("address observation %d = %+v, want native connect/tls %+v", index, observation, wantDurations[index])
		}
		if observation.Family != addressFamilyLabel(addresses[index]) {
			t.Fatalf("address %d family = %q", index, observation.Family)
		}
	}
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, fragment := range []string{
		`"connect_ms":5`, `"tls_ms":7`, `"connect_ms":2`, `"tls_ms":3`,
		`"origin":"deployment_host"`, `"address":"2600::9"`, `"address":"11.0.0.1"`,
	} {
		if !strings.Contains(string(wire), fragment) {
			t.Fatalf("wire report missing %s: %s", fragment, wire)
		}
	}
}

func TestScanSNIBoundsTestedAnswers(t *testing.T) {
	addresses := make([]netip.Addr, 0, maxMeasuredAddresses+1)
	for i := 1; i <= maxMeasuredAddresses+1; i++ {
		addresses = append(addresses, netip.AddrFrom4([4]byte{11, 0, 0, byte(i)}))
	}
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation(addresses), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("bounded report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "partial_evidence" || deployment.measuredCount() != maxMeasuredAddresses || len(row.Addresses) != maxMeasuredAddresses {
		t.Fatalf("row=%+v measured=%d, want %d tested addresses with partial destination evidence", row, deployment.measuredCount(), maxMeasuredAddresses)
	}
	if row.SampleCount != maxMeasuredAddresses {
		t.Fatalf("sample_count = %d, want %d", row.SampleCount, maxMeasuredAddresses)
	}

	// An unsafe answer anywhere in the resolved set refuses the candidate
	// before any per-address measurement request.
	unsafe := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress, netip.MustParseAddr("3001::9")}), nil
		},
		measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
			t.Fatal("unsafe answer reached measurement")
			return AddressMeasurement{}, nil
		},
	}
	params := stubScanOptions(t, unsafe, scanFixtureDomain)
	report, err = ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), params)
	if err != nil || report == nil || report.Results[0].Status != "rejected_destination" || unsafe.measuredCount() != 0 {
		t.Fatalf("unsafe multiple answer report=%+v measured=%d err=%v", report, unsafe.measuredCount(), err)
	}
}

func TestScanSNIMixedFamilyUnsupportedIsNotAFailure(t *testing.T) {
	ipv6 := netip.MustParseAddr("2600::9")
	ipv4 := netip.MustParseAddr("11.0.0.1")
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{ipv6, ipv4}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			if address == ipv6 {
				return deploymentFamilyUnsupported(address), nil
			}
			return deploymentOK(address, 2, 3), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.GeoDB = geodb.NewGeoDBFromRanges(nil)
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("mixed family report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if report.Outcome != OutcomePartial || row.Status != "partial_evidence" || row.RTTMS == nil || *row.RTTMS != 5 {
		t.Fatalf("mixed family row=%+v outcome=%s, want the IPv4 observation retained as partial evidence rather than rejected", row, report.Outcome)
	}
	if len(row.Addresses) != 2 || row.Addresses[0].Status != "family_unsupported" ||
		row.Addresses[0].Reason != "IPv6 is not available on the deployment host" || row.Addresses[0].ConnectMS != nil ||
		row.Addresses[0].TLSMS != nil || row.Addresses[1].Status != "ok" {
		t.Fatalf("mixed family addresses = %+v", row.Addresses)
	}
	if len(row.UnsupportedFamilies) != 1 || row.UnsupportedFamilies[0] != "ipv6" {
		t.Fatalf("unsupported families = %v, want [ipv6]", row.UnsupportedFamilies)
	}
	if row.SampleCount != 1 {
		t.Fatalf("sample_count = %d, want only the IPv4 measurement attempt", row.SampleCount)
	}
}

func TestScanSNIIPv6OnlyUnsupportedFamilyIsExplicit(t *testing.T) {
	ipv6 := netip.MustParseAddr("2600::9")
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{ipv6}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentFamilyUnsupported(address), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.GeoDB = geodb.NewGeoDBFromRanges(nil)
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("IPv6-only report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "family_unsupported" || row.Status == "tls_failed" || row.Status == "dns_failed" {
		t.Fatalf("IPv6-only status = %q, want explicit family_unsupported", row.Status)
	}
	if !strings.Contains(row.Reason, "IPv6 is not available") {
		t.Fatalf("IPv6-only reason = %q", row.Reason)
	}
	if row.NegotiationMeasured || row.RTTMS != nil || row.SampleCount != 0 {
		t.Fatalf("IPv6-only row fabricated a measurement: %+v", row)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Status != "family_unsupported" ||
		row.Addresses[0].ConnectMS != nil || row.Addresses[0].TLSMS != nil {
		t.Fatalf("IPv6-only address record = %+v", row.Addresses)
	}
	if len(row.UnsupportedFamilies) != 1 || row.UnsupportedFamilies[0] != "ipv6" {
		t.Fatalf("IPv6-only unsupported families = %v", row.UnsupportedFamilies)
	}
}

func TestScanSNIResolverUnsupportedFamilyIsRecorded(t *testing.T) {
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}, "ipv6"), nil
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("resolver-family report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if report.Outcome != OutcomePartial || row.Status != "partial_evidence" ||
		!strings.Contains(row.Reason, "DNS coverage unverified") || len(row.Addresses) != 1 ||
		row.Addresses[0].Address != scanFixtureAddress.String() || row.Addresses[0].Status != "ok" {
		t.Fatalf("resolver-family report = %+v, want a successful IPv4 observation without claiming full DNS coverage", report)
	}
	if len(row.UnsupportedFamilies) != 1 || row.UnsupportedFamilies[0] != "ipv6" {
		t.Fatalf("unsupported families = %v, want [ipv6]", row.UnsupportedFamilies)
	}
	// When the resolver reports no supported family at all, no measurement is
	// requested and the row says family_unsupported explicitly.
	none := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return ResolveObservation{IPv4Status: FamilyStatusUnsupported, IPv6Status: FamilyStatusUnsupported}, nil
		},
		measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
			t.Fatal("unsupported families reached measurement")
			return AddressMeasurement{}, nil
		},
	}
	report, err = ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, none, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("no-family report=%+v err=%v", report, err)
	}
	row = report.Results[0]
	if row.Status != "family_unsupported" || !strings.Contains(row.Reason, "IPv4 and IPv6") || row.SampleCount != 0 {
		t.Fatalf("no-family row = %+v", row)
	}
}

func TestScanSNIFailedAddressDurationsAreExplicitlyUnavailable(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return deploymentConnectFailed(address, "tcp dial timed out"), nil
		},
	}
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("failed-duration report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "tls_failed" || row.Reason != "tcp dial timed out" || row.RTTMS != nil || row.SampleCount != 1 {
		t.Fatalf("failed row = %+v", row)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Status != "connect_failed" ||
		row.Addresses[0].ConnectMS != nil || row.Addresses[0].TLSMS != nil ||
		row.Addresses[0].Reason != "tcp dial timed out" || row.Addresses[0].MeasuredAt.IsZero() {
		t.Fatalf("failed address = %+v", row.Addresses)
	}
	wire, err := json.Marshal(row)
	if err != nil {
		t.Fatalf("marshal row: %v", err)
	}
	if strings.Contains(string(wire), `"rtt_ms"`) || strings.Contains(string(wire), `"connect_ms"`) || strings.Contains(string(wire), `"tls_ms"`) {
		t.Fatalf("failed row fabricated durations: %s", wire)
	}
}
