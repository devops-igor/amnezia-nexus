package scanner

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// stubDeployment is a controlled DeploymentProbe for scanner unit tests. It
// records every resolve and measurement request so safety and bound assertions
// can count actual calls without contacting any network.
type stubDeployment struct {
	mu       sync.Mutex
	resolve  func(ctx context.Context, domain string) (ResolveObservation, error)
	measure  func(ctx context.Context, domain string, address netip.Addr, timeout time.Duration) (AddressMeasurement, error)
	resolved []string
	measured []netip.Addr
}

func (d *stubDeployment) Resolve(ctx context.Context, domain string) (ResolveObservation, error) {
	d.mu.Lock()
	d.resolved = append(d.resolved, domain)
	d.mu.Unlock()
	if d.resolve != nil {
		return d.resolve(ctx, domain)
	}
	switch domain {
	case scanFixtureDomain:
		return ResolveObservation{Addresses: []netip.Addr{scanFixtureAddress}}, nil
	case scanFixtureRejected:
		return ResolveObservation{Addresses: []netip.Addr{scanFixtureAddress.Next()}}, nil
	default:
		return ResolveObservation{}, errCandidateDNS
	}
}

func (d *stubDeployment) Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration) (AddressMeasurement, error) {
	d.mu.Lock()
	d.measured = append(d.measured, address)
	d.mu.Unlock()
	if d.measure != nil {
		return d.measure(ctx, domain, address, timeout)
	}
	return deploymentOK(address, 2, 3), nil
}

func (d *stubDeployment) measuredAddresses() []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]netip.Addr(nil), d.measured...)
}

func (d *stubDeployment) measuredCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.measured)
}

func observationTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

func baseMeasurement(address netip.Addr, status string) AddressMeasurement {
	return AddressMeasurement{
		Address:    address.String(),
		Family:     addressFamilyLabel(address),
		Origin:     OriginDeploymentHost,
		MeasuredAt: observationTime(),
		Status:     status,
	}
}

func deploymentOK(address netip.Addr, connectMS, tlsMS int64) AddressMeasurement {
	measurement := baseMeasurement(address, "ok")
	measurement.ConnectMS = &connectMS
	measurement.TLSMS = &tlsMS
	measurement.TLS13 = true
	measurement.Curve = "X25519"
	measurement.X25519 = true
	measurement.ALPN = "h2"
	measurement.ALPNH2 = true
	measurement.NegotiationMeasured = true
	measurement.CertValid = true
	measurement.Attempts = 1
	return measurement
}

func deploymentConnectFailed(address netip.Addr, reason string) AddressMeasurement {
	measurement := baseMeasurement(address, "connect_failed")
	measurement.Attempts = 1
	measurement.Reason = reason
	return measurement
}

func deploymentTLSFailed(address netip.Addr, reason string, attempts int, negotiationMeasured, x25519, curveInconclusive bool) AddressMeasurement {
	connectMS, tlsMS := int64(4), int64(6)
	measurement := baseMeasurement(address, "tls_failed")
	measurement.ConnectMS = &connectMS
	measurement.Attempts = attempts
	measurement.NegotiationMeasured = negotiationMeasured
	measurement.X25519 = x25519
	measurement.CurveInconclusive = curveInconclusive
	measurement.Reason = reason
	if negotiationMeasured {
		measurement.TLSMS = &tlsMS
		measurement.TLS13 = true
		measurement.ALPN = "h2"
		measurement.ALPNH2 = true
		measurement.CertValid = true
	}
	return measurement
}

func deploymentFamilyUnsupported(address netip.Addr) AddressMeasurement {
	measurement := baseMeasurement(address, "family_unsupported")
	measurement.Reason = familyUnsupportedReason(addressFamilyLabel(address))
	return measurement
}

func stubScanOptions(t *testing.T, deployment DeploymentProbe, domains ...string) ScannerOptions {
	t.Helper()
	return ScannerOptions{
		Concurrency: 1,
		Timeout:     2 * time.Second,
		Inventory:   testInventory(t, domains...),
		GeoDB:       scanFixtureGeoDB(),
		Deployment:  deployment,
	}
}
