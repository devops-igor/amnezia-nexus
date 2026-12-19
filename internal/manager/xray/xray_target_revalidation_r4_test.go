package xray

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type r4PreflightDeployment struct {
	addresses []netip.Addr
	measured  []netip.Addr
}

func (d *r4PreflightDeployment) Resolve(context.Context, string) (scanner.ResolveObservation, error) {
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

func (d *r4PreflightDeployment) Measure(_ context.Context, _ string, address netip.Addr, _ time.Duration, _ string) (scanner.AddressMeasurement, error) {
	d.measured = append(d.measured, address)
	connectMS, tlsMS := int64(2), int64(3)
	chainBytes := 1200
	return scanner.AddressMeasurement{
		Address:             address.String(),
		Family:              "ipv4",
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

func r4PreflightNativeReport(t *testing.T, rawAddresses []string) (*scanner.ScanReport, []netip.Addr) {
	t.Helper()
	addresses := make([]netip.Addr, 0, len(rawAddresses))
	for _, raw := range rawAddresses {
		addresses = append(addresses, netip.MustParseAddr(raw))
	}
	inventory, err := scanner.AdmitTargets([]string{"sampled.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	deployment := &r4PreflightDeployment{addresses: addresses}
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

// The native five-answer fixture samples four addresses and emits partial
// evidence. Unchanged #1110 preflight still proves the full manual destination
// (and refuses a fifth incompatible endpoint before any configuration write),
// while the same capped discovery cannot produce a complete compatible row.
func TestRevalidateSelectedTarget_NativeSampleVsFullDestination(t *testing.T) {
	const domain = "sampled.example.test"
	const serverHost = "192.0.2.200"
	all := []string{"11.0.0.1", "11.0.0.2", "11.0.0.3", "11.0.0.4", "11.0.0.5"}
	ips := make([]net.IP, 0, len(all))
	for _, raw := range all {
		ips = append(ips, net.ParseIP(raw))
	}
	cert, roots := revalidationTestCertificate(t, domain)
	good := startRevalidationTLSServer(t, cert, []string{"h2", "http/1.1"})
	wrongALPN := startRevalidationTLSServer(t, cert, []string{"http/1.1"})

	preflightEnv := func(endpointFor func(addr string) string, dialed *[]string) targetRevalidationEnv {
		return targetRevalidationEnv{
			resolveHost: func(context.Context, string) ([]net.IP, error) {
				return ips, nil
			},
			dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				*dialed = append(*dialed, addr)
				return (&net.Dialer{}).DialContext(ctx, network, endpointFor(addr))
			},
			rootCAs: roots,
		}
	}

	report, measured := r4PreflightNativeReport(t, all)
	if len(measured) != 4*3 || len(report.Results) != 1 || report.Outcome != scanner.OutcomePartial {
		t.Fatalf("producer report=%+v measured=%v, want four measured addresses (three bounded samples each) and partial outcome", report, measured)
	}
	row := report.Results[0]
	if row.Status != "partial_evidence" || len(row.ResolvedIPs) != 5 || row.Reason == "" {
		t.Fatalf("producer row=%+v, want partial evidence over five resolved addresses", row)
	}

	// The fifth endpoint negotiates only HTTP/1.1: unchanged preflight probes
	// every exact resolved IP and refuses at 11.0.0.5 before configuration.
	var dialed []string
	err := revalidateSelectedTarget(t.Context(), serverHost, targetScope(domain), nil, preflightEnv(func(addr string) string {
		if strings.HasPrefix(addr, "11.0.0.5:") {
			return wrongALPN
		}
		return good
	}, &dialed))
	if !errors.Is(err, ErrTargetRevalidation) || !strings.Contains(err.Error(), "11.0.0.5") ||
		!strings.Contains(err.Error(), "h2") || len(dialed) != 5 {
		t.Fatalf("preflight dials=%v err=%v, want all five exact IPs and a fifth-endpoint refusal", dialed, err)
	}

	// All-five-h2 control: fresh manual preflight can prove the full manual set
	// even though the capped native discovery still reports partial evidence.
	dialed = nil
	allH2Env := preflightEnv(func(string) string { return good }, &dialed)
	if err := revalidateSelectedTarget(t.Context(), serverHost, targetScope(domain), nil, allH2Env); err != nil {
		t.Fatalf("all-five-h2 manual preflight failed: %v", err)
	}
	if len(dialed) != 5 {
		t.Fatalf("all-five-h2 preflight dials=%v, want five exact IPs", dialed)
	}
	if report.Outcome == scanner.OutcomeMeasured || row.Status == "ok" {
		t.Fatalf("capped native discovery claimed full compatibility: outcome=%s row=%+v", report.Outcome, row)
	}

	// A synthetic partial-evidence payload cannot stand in for install
	// evidence either: preflight refuses it before dialing.
	partialEvidence := &models.VLESSTargetScanEvidence{
		Domain: row.Domain, ResolvedIPs: row.ResolvedIPs, ScannedAt: report.ScannedAt.Format(time.RFC3339),
		Scope: report.Scope, Status: row.Status, TLS13: row.TLS13, X25519: row.X25519,
		ALPNH2: row.ALPNH2, NegotiationMeasured: row.NegotiationMeasured,
	}
	dialed = nil
	rejectEnv := preflightEnv(func(string) string { return good }, &dialed)
	if err := revalidateSelectedTarget(t.Context(), serverHost, targetScope(domain), partialEvidence, rejectEnv); !errors.Is(err, ErrTargetRevalidation) {
		t.Fatalf("partial evidence was accepted by preflight: %v", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("partial evidence caused dials=%v, want refusal before probing", dialed)
	}

	// Complete compatible four-answer native control: the produced full-set
	// evidence is accepted by the unchanged preflight.
	completeReport, completeMeasured := r4PreflightNativeReport(t, all[:4])
	if len(completeMeasured) != 4*3 || completeReport.Outcome != scanner.OutcomeMeasured ||
		completeReport.Results[0].Status != "ok" || len(completeReport.Results[0].ResolvedIPs) != 4 {
		t.Fatalf("complete producer report=%+v measured=%v", completeReport, completeMeasured)
	}
	completeRow := completeReport.Results[0]
	completeEvidence := &models.VLESSTargetScanEvidence{
		Domain: completeRow.Domain, ResolvedIPs: completeRow.ResolvedIPs, ScannedAt: completeReport.ScannedAt.Format(time.RFC3339),
		Scope: completeReport.Scope, Status: completeRow.Status, TLS13: completeRow.TLS13, X25519: completeRow.X25519,
		ALPNH2: completeRow.ALPNH2, NegotiationMeasured: completeRow.NegotiationMeasured,
	}
	fourIPs := make([]net.IP, 0, 4)
	for _, raw := range all[:4] {
		fourIPs = append(fourIPs, net.ParseIP(raw))
	}
	dialed = nil
	completeEnv := targetRevalidationEnv{
		resolveHost: func(context.Context, string) ([]net.IP, error) { return fourIPs, nil },
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return (&net.Dialer{}).DialContext(ctx, network, good)
		},
		rootCAs: roots,
	}
	if err := revalidateSelectedTarget(t.Context(), serverHost, targetScope(domain), completeEvidence, completeEnv); err != nil {
		t.Fatalf("complete compatible evidence was refused by preflight: %v", err)
	}
	if len(dialed) != 4 {
		t.Fatalf("complete evidence preflight dials=%v, want four exact IPs", dialed)
	}
}
