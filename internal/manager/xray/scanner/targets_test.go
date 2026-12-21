package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
)

const (
	scanFixtureDomain   = "measured.example.test"
	scanFixtureRejected = "rejected.example.test"
	// scanFixtureUnresolved fails resolution: it is never probed, which is the
	// deployment-path outcome for a candidate no measurement covers.
	scanFixtureUnresolved = "unresolved.example.test"
)

// Synthetic addresses exercise the real gate but never go to a real dialer.
var scanFixtureAddress = netip.AddrFrom4([4]byte{11, 0, 0, 1})

func scanFixtureGeoDB() *geodb.GeoDB {
	return geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x0B000001, EndIP: 0x0B000001, ASN: 13335, Country: [2]byte{'U', 'S'}},
		{StartIP: 0x7F000001, EndIP: 0x7F000001, ASN: 13335, Country: [2]byte{'U', 'S'}},
	})
}

func testInventory(t *testing.T, domains ...string) TargetInventory {
	t.Helper()
	inventory, err := AdmitTargets(domains, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inventory
}

func scanFixtureLookup(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch host {
	case scanFixtureDomain + ".":
		return []netip.Addr{scanFixtureAddress}, nil
	case scanFixtureRejected + ".":
		return []netip.Addr{scanFixtureAddress.Next()}, nil
	default:
		return nil, errors.New("fixture DNS returned no records")
	}
}

func TestAdmitTargets(t *testing.T) {
	allowed := []string{"One.Example.Test.", "two.example.test"}
	for _, tc := range []struct {
		name string
		req  []string
		want []string
		err  error
	}{
		{name: "configured default", want: []string{"one.example.test", "two.example.test"}},
		{name: "authorized subset with canonicalization", req: []string{"ONE.EXAMPLE.TEST.", "one.example.test"}, want: []string{"one.example.test"}},
		{name: "empty means no work", req: []string{}},
		{name: "unapproved name", req: []string{"one.example.test", "other.example.test"}, err: ErrUnauthorizedTarget},
		{name: "arbitrary port", req: []string{"one.example.test:443"}, err: ErrInvalidInventory},
		{name: "literal", req: []string{"192.0.2.1"}, err: ErrInvalidInventory},
		{name: "URI", req: []string{"https://one.example.test"}, err: ErrInvalidInventory},
		{name: "single label", req: []string{"localhost"}, err: ErrInvalidInventory},
		{name: "invalid label", req: []string{"-bad.example.test"}, err: ErrInvalidInventory},
		{name: "too many", req: slices.Repeat([]string{"one.example.test"}, MaxCandidates+1), err: ErrInvalidInventory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := AdmitTargets(allowed, tc.req)
			if !errors.Is(err, tc.err) || !slices.Equal(result.domains, tc.want) {
				t.Fatalf("inventory=%v error=%v; want %v, %v", result.domains, err, tc.want, tc.err)
			}
		})
	}
	if result, err := AdmitTargets([]string{"*.example.test"}, nil); !result.Empty() || !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("invalid operator inventory did not fail closed: %v %v", result, err)
	}
}

func TestTargetInventoryExcluding(t *testing.T) {
	inventory := testInventory(t, "first.example.test", "second.example.test", "third.example.test")
	if got := inventory.Excluding(nil); !slices.Equal(got.domains, inventory.domains) {
		t.Fatalf("excluding nothing changed inventory: %v", got.domains)
	}
	if got := inventory.Excluding([]string{"second.example.test", "absent.example.test"}); !slices.Equal(got.domains, []string{"first.example.test", "third.example.test"}) {
		t.Fatalf("excluding a member/absent name = %v", got.domains)
	}
	if got := inventory.Excluding(inventory.domains); !got.Empty() {
		t.Fatalf("excluding every member left %v", got.domains)
	}
	if !inventory.Excluding([]string{"first.example.test"}).Excluding([]string{"second.example.test", "third.example.test"}).Empty() {
		t.Fatal("excluding a partitioned membership did not empty the inventory")
	}
}

func TestDestinationAllowed(t *testing.T) {
	excluded := []netip.Prefix{netip.PrefixFrom(scanFixtureAddress, 32), netip.MustParsePrefix("2601:2::/48")}
	for _, address := range []string{
		"127.0.0.1", "::1", "10.0.0.1", "fc00::1", "169.254.1.1", "fe80::1",
		"100.64.0.1", "198.18.0.1", "240.0.0.1", "192.0.2.1", "2001:db8::1",
		"2002::1", "64:ff9b::1", "ff02::1", "::ffff:127.0.0.1", "3000::9%zone", "3fff::1",
		scanFixtureAddress.String(), "2601:2::1",
		// IANA-reserved blocks inside the 2000::/3 allocatable envelope.
		"2000::1", "2004::1", "2420::1", "2d00::1", "2e00::1",
		"3000::9", "3001::1", "3800::1", "3c00::1", "3e00::1", "3f00::1",
		"3f80::1", "3fc0::1", "3fe0::1", "3ff0::1", "3ff8::1", "3ffc::1", "3ffe::1",
	} {
		t.Run(address, func(t *testing.T) {
			if DestinationAllowed(netip.MustParseAddr(address), excluded) {
				t.Fatal("nonpublic or managed address was admitted")
			}
		})
	}
	for _, address := range []string{
		scanFixtureAddress.Next().String(), "2600::1", "2606:4700:4700::1111",
		"2003::1", "2404:6800::1", "2001:4860:4860::8888",
		"2630::1", "2a00:1450:4001:800::1", "2c0f:fb50::1",
		// The controlled SNI fixture's locally bound placeholders (issue #1135):
		// one /24 above the documentation range specialUse refuses.
		"203.0.114.10", "203.0.114.11", "203.0.114.12",
	} {
		t.Run(address, func(t *testing.T) {
			if !DestinationAllowed(netip.MustParseAddr(address), excluded) {
				t.Fatal("allocated public-class fixture was rejected")
			}
		})
	}
}

func TestScanSNIAdmissionBeforeDial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ips      []netip.Addr
		excluded []netip.Prefix
		status   string
		outcome  Outcome
	}{
		{"mixed answer", []netip.Addr{scanFixtureAddress, netip.IPv6Loopback()}, nil, "rejected_destination", OutcomeNoCompatibleTarget},
		{"managed answer", []netip.Addr{scanFixtureAddress}, []netip.Prefix{netip.PrefixFrom(scanFixtureAddress, 32)}, "rejected_destination", OutcomeNoCompatibleTarget},
		{"reserved IPv6 answer", []netip.Addr{netip.MustParseAddr("3001::9")}, nil, "rejected_destination", OutcomeNoCompatibleTarget},
		{"allocated plus reserved IPv6 answer", []netip.Addr{netip.MustParseAddr("2600::9"), netip.MustParseAddr("3001::9")}, nil, "rejected_destination", OutcomeNoCompatibleTarget},
		{"too many answers", slices.Repeat([]netip.Addr{scanFixtureAddress}, maxDNSAnswers+1), nil, "dns_failed", OutcomeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deployment := &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation(tc.ips), nil
				},
				measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
					t.Fatal("unsafe or over-bound answer reached a measurement request")
					return AddressMeasurement{}, nil
				},
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.Excluded = tc.excluded
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || deployment.measuredCount() != 0 || report.Outcome != tc.outcome || len(report.Results) != 1 ||
				report.Results[0].Status != tc.status || report.Results[0].SampleCount != 0 {
				t.Fatalf("report=%+v error=%v measurement calls=%d", report, err, deployment.measuredCount())
			}
		})
	}
}

func TestScanSNIAllocatedIPv6AdmitsExactNumericAddress(t *testing.T) {
	allocated := netip.MustParseAddr("2600::9")
	var received []netip.Addr
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{allocated}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			received = append(received, address)
			return deploymentConnectFailed(address, "tcp dial failed"), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.GeoDB = geodb.NewGeoDBFromRanges(nil)
	report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || report.Outcome != OutcomeFailed || len(report.Results) != 1 {
		t.Fatalf("allocated IPv6 report=%+v error=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "tls_failed" || row.SampleCount != 1 || row.NegotiationMeasured || !slices.Equal(received, []netip.Addr{allocated}) {
		t.Fatalf("allocated IPv6 row=%+v measured=%v", row, received)
	}
	if len(row.Addresses) != 1 || row.Addresses[0].Address != allocated.String() || row.Addresses[0].ConnectMS != nil || row.Addresses[0].TLSMS != nil {
		t.Fatalf("allocated IPv6 address observation = %+v, want literal address without fabricated durations", row.Addresses)
	}
}

func TestScanSNICancellationAndWorkerLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{}, MaxCandidates)
	var active atomic.Int32
	var domains []string
	for i := range MaxCandidates {
		domains = append(domains, fmt.Sprintf("target-%d.example.test", i))
	}
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(ctx context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			active.Add(1)
			defer active.Add(-1)
			started <- struct{}{}
			<-ctx.Done()
			return AddressMeasurement{}, ctx.Err()
		},
	}
	options := ScannerOptions{
		Concurrency: 2, Inventory: testInventory(t, domains...), GeoDB: scanFixtureGeoDB(), Deployment: deployment, ObservationSamples: 1,
	}
	type scanResult struct {
		report *ScanReport
		err    error
	}
	done := make(chan scanResult, 1)
	go func() {
		report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
		done <- scanResult{report: report, err: err}
	}()
	for range options.Concurrency {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for the bounded workers to enter their measurement")
		}
	}
	cancel()
	select {
	case result := <-done:
		if active.Load() != 0 || len(started) != 0 || result.err != nil || result.report.Outcome != OutcomeFailed || len(result.report.Results) != MaxCandidates {
			t.Fatalf("workers did not stop within limits: active=%d extra=%d result=%+v", active.Load(), len(started), result)
		}
		for _, row := range result.report.Results {
			if row.Status == "ok" || strings.TrimSpace(row.Reason) == "" {
				t.Fatalf("untruthful result after cancellation: %+v", row)
			}
			for _, address := range row.Addresses {
				if address.Status == "ok" || address.ConnectMS != nil || address.TLSMS != nil {
					t.Fatalf("canceled address record fabricated observation: %+v", address)
				}
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not join its workers after cancellation")
	}
}
