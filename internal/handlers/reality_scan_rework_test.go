package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestScanRealitySNIManagedHostnameDeploymentViewExclusions(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	var panelLookups atomic.Int32
	h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip" || host != "managed.example.test" {
			return nil, fmt.Errorf("unexpected panel lookup %s %s", family, host)
		}
		panelLookups.Add(1)
		return []netip.Addr{netip.MustParseAddr("11.0.0.1")}, nil
	}
	var managedMeasures, controlMeasures atomic.Int32
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			switch scanExecArg(command, 3) {
			case "managed.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			case "managed-alias.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			case "eligible.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.3")}
			}
		case "measure":
			address := scanAddressFromMeasureCommand(command)
			switch address {
			case "11.0.0.2":
				managedMeasures.Add(1)
			case "11.0.0.3":
				controlMeasures.Add(1)
			}
			return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	if _, err := db.CreateServer(t.Context(), &models.Server{
		Name: "managed-alias", Host: "managed.example.test", SSHPort: 22, SSHUser: "fixture", SSHPass: "fixture-credential",
	}); err != nil {
		t.Fatalf("create managed infrastructure row: %v", err)
	}
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"managed-alias.example.test", "eligible.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 2, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || len(report.Results) != 2 {
		t.Fatalf("report=%+v err=%v", report, scanErr)
	}
	managed := scanResultForDomain(t, report, "managed-alias.example.test")
	if managed.Status != "rejected_destination" || managed.SampleCount != 0 || len(managed.Addresses) != 0 {
		t.Fatalf("managed deployment-view alias = %+v, want rejection before measurement", managed)
	}
	eligible := scanResultForDomain(t, report, "eligible.example.test")
	if eligible.Status != "ok" || eligible.RTTMS == nil || *eligible.RTTMS != 5 {
		t.Fatalf("unmanaged control = %+v, want measured result", eligible)
	}
	if managedMeasures.Load() != 0 || controlMeasures.Load() != 1 {
		t.Fatalf("measure calls managed=%d control=%d, want 0 and 1", managedMeasures.Load(), controlMeasures.Load())
	}
	if panelLookups.Load() != 1 {
		t.Fatalf("panel lookups = %d, want one managed hostame lookup", panelLookups.Load())
	}
	if fixture.countMode("resolve") != 3 || fixture.countMode("measure") != 1 {
		t.Fatalf("helper commands = %v, want managed exclusions, candidate resolves and one control measure", fixture.commandsSnapshot())
	}
}

type scanDeploymentStub struct {
	calls   int
	resolve func(context.Context, string) (scanner.ResolveObservation, error)
}

func (s *scanDeploymentStub) Resolve(ctx context.Context, domain string) (scanner.ResolveObservation, error) {
	s.calls++
	if s.resolve != nil {
		return s.resolve(ctx, domain)
	}
	return scanner.ResolveObservation{}, errors.New("unexpected resolve")
}

func (s *scanDeploymentStub) Measure(context.Context, string, netip.Addr, time.Duration, string) (scanner.AddressMeasurement, error) {
	return scanner.AddressMeasurement{}, scanner.ErrDeploymentProbeUnavailable
}

func TestResolveDeploymentScanInfrastructureFailsClosed(t *testing.T) {
	ctx := t.Context()
	if _, _, err := resolveDeploymentScanInfrastructure(ctx, []string{"managed.example.test"}, nil, nil); err == nil {
		t.Fatal("nil deployment resolver must fail closed")
	}
	literal := &scanDeploymentStub{}
	excluded, unsupported, err := resolveDeploymentScanInfrastructure(ctx, []string{"[2601:3::1]:443"}, nil, literal)
	if err != nil || len(excluded) != 0 || len(unsupported) != 0 || literal.calls != 0 {
		t.Fatalf("literal managed endpoint excluded=%v unsupported=%v err=%v calls=%d, want no resolver call", excluded, unsupported, err, literal.calls)
	}
	valid := &scanDeploymentStub{resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
		return scanner.ResolveObservation{Addresses: []netip.Addr{netip.MustParseAddr("11.0.0.2")}, IPv4Status: scanner.FamilyStatusAnswers, IPv6Status: scanner.FamilyStatusNoData}, nil
	}}
	excluded, _, err = resolveDeploymentScanInfrastructure(ctx, []string{"managed.example.test:22"}, nil, valid)
	if err != nil || len(excluded) != 1 || !scanner.DestinationAllowed(netip.MustParseAddr("11.0.0.3"), excluded) ||
		scanner.DestinationAllowed(netip.MustParseAddr("11.0.0.2"), excluded) {
		t.Fatalf("deployment-view exclusion=%v err=%v, want 11.0.0.2 excluded only", excluded, err)
	}
	// The helper reports a family it cannot open as unsupported alongside the
	// complete answers of the families it can use. Such a family is not
	// eligible for measurement on that host, so the complete IPv4 answer is
	// enough and the managed IPv4 address stays excluded.
	ipv4Only := &scanDeploymentStub{resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
		return scanner.ResolveObservation{
			Addresses:  []netip.Addr{netip.MustParseAddr("11.0.0.2")},
			IPv4Status: scanner.FamilyStatusAnswers,
			IPv6Status: scanner.FamilyStatusUnsupported,
		}, nil
	}}
	excluded, unsupported, err = resolveDeploymentScanInfrastructure(ctx, []string{"managed.example.test"}, nil, ipv4Only)
	if err != nil || len(excluded) != 1 || len(unsupported) != 1 || unsupported[0] != "ipv6" ||
		scanner.DestinationAllowed(netip.MustParseAddr("11.0.0.2"), excluded) ||
		!scanner.DestinationAllowed(netip.MustParseAddr("11.0.0.3"), excluded) {
		t.Fatalf("IPv4-only host exclusion=%v unsupported=%v err=%v, want the complete IPv4 answer excluded", excluded, unsupported, err)
	}
	tooMany := make([]netip.Addr, maxManagedScanAnswers+1)
	for i := range tooMany {
		tooMany[i] = netip.MustParseAddr("2601:2::1")
	}
	refusals := map[string]*scanDeploymentStub{
		"resolve error": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{}, errors.New("offline fixture")
		}},
		"missing family status": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{}, nil
		}},
		"unknown measurable family": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{IPv4Status: scanner.FamilyStatusUnknown, IPv6Status: scanner.FamilyStatusUnsupported}, nil
		}},
		"error measurable family": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{IPv4Status: scanner.FamilyStatusError, IPv6Status: scanner.FamilyStatusUnsupported}, nil
		}},
		"contradictory address for unsupported family": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{
				Addresses:  []netip.Addr{netip.MustParseAddr("2601:2::1")},
				IPv4Status: scanner.FamilyStatusNoData,
				IPv6Status: scanner.FamilyStatusUnsupported,
			}, nil
		}},
		"too many answers": {resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
			return scanner.ResolveObservation{Addresses: tooMany, IPv4Status: scanner.FamilyStatusAnswers, IPv6Status: scanner.FamilyStatusNoData}, nil
		}},
	}
	for name, deployment := range refusals {
		t.Run(name, func(t *testing.T) {
			if _, _, err := resolveDeploymentScanInfrastructure(ctx, []string{"managed.example.test"}, nil, deployment); err == nil {
				t.Fatal("incomplete deployment-view managed inventory must fail closed")
			}
		})
	}
	completeObs := scanner.ResolveObservation{
		Addresses: []netip.Addr{netip.MustParseAddr("11.0.0.2")}, IPv4Status: scanner.FamilyStatusAnswers, IPv6Status: scanner.FamilyStatusNoData,
	}
	unsupportedObs := scanner.ResolveObservation{IPv4Status: scanner.FamilyStatusUnsupported, IPv6Status: scanner.FamilyStatusNoData}
	for _, tc := range []struct {
		name   string
		first  scanner.ResolveObservation
		second scanner.ResolveObservation
	}{
		{"complete then unsupported family", completeObs, unsupportedObs},
		{"unsupported then complete family", unsupportedObs, completeObs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			crossHost := &scanDeploymentStub{resolve: func(context.Context, string) (scanner.ResolveObservation, error) {
				calls++
				if calls == 1 {
					return tc.first, nil
				}
				return tc.second, nil
			}}
			if _, _, err := resolveDeploymentScanInfrastructure(ctx, []string{"first.example.test", "second.example.test"}, nil, crossHost); err == nil {
				t.Fatal("contradictory socket-family evidence across managed names must fail closed")
			}
		})
	}
}

func TestScanRealitySNISessionCapHeldBatchKeepsValidCandidates(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	release := make(chan struct{})
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			domain := scanExecArg(command, 3)
			if domain == "slow.example.test" {
				<-release
			}
			switch domain {
			case "slow.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "next.example.test":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			default:
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.3")}
			}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	fixture.setSessionCap(1)
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"slow.example.test", "next.example.test", "third.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		report *scanner.ScanReport
		err    error
	}
	done := make(chan result, 1)
	go func() {
		report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 3, Timeout: 3 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		done <- result{report: report, err: scanErr}
	}()
	fixture.waitForCommand(t, "resolve 'slow.example.test'")
	if active, maxActive, refused := fixture.sessionStats(); active != 1 || maxActive != 1 || refused != 0 {
		t.Fatalf("held batch stats active=%d max=%d refused=%d, want one live session", active, maxActive, refused)
	}
	time.Sleep(100 * time.Millisecond)
	if active, maxActive, refused := fixture.sessionStats(); active != 1 || maxActive != 1 || refused != 0 {
		t.Fatalf("queued batch stats active=%d max=%d refused=%d, want no second session before release", active, maxActive, refused)
	}
	close(release)
	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not finish after releasing the held session")
	}
	if res.err != nil || res.report == nil || res.report.Outcome != scanner.OutcomeMeasured || len(res.report.Results) != 3 {
		t.Fatalf("report=%+v err=%v, want all three candidates measured", res.report, res.err)
	}
	for _, row := range res.report.Results {
		if row.Status != "ok" || row.RTTMS == nil || *row.RTTMS != 5 {
			t.Fatalf("candidate row = %+v, want measured ok", row)
		}
	}
	if active, maxActive, refused := fixture.sessionStats(); active != 0 || maxActive != 1 || refused != 0 {
		t.Fatalf("final session stats active=%d max=%d refused=%d", active, maxActive, refused)
	}
	if fixture.countMode("resolve") != 3 || fixture.countMode("measure") != 3 {
		t.Fatalf("helper commands=%v, want three resolves and three measures", fixture.commandsSnapshot())
	}
}

func TestScanRealitySNITransientSessionRefusalRecovers(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if strings.Contains(command, "one.example.test") {
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			}
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	fixture.setSessionCap(1)
	// OPEN 1 is the scan-start capability observation; refuse one candidate
	// admission attempt so the transient refusal is recovered on admission.
	fixture.refuseSessionOpens(func(connID, open int) bool {
		return connID == 1 && open == 2
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"one.example.test", "two.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, scanErr := h.measureRealityScan(t.Context(), server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 2, Timeout: 3 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 2 {
		t.Fatalf("report=%+v err=%v, want healthy results after a transient refusal", report, scanErr)
	}
	for _, row := range report.Results {
		if row.Status != "ok" || row.RTTMS == nil || *row.RTTMS != 5 {
			t.Fatalf("candidate row = %+v, want working result preserved", row)
		}
	}
	active, maxActive, refused := fixture.sessionStats()
	if active != 0 || refused != 1 || maxActive > 1 {
		t.Fatalf("session stats active=%d max=%d refused=%d, want one refused and bounded live sessions", active, maxActive, refused)
	}
	if fixture.countMode("resolve") != 2 || fixture.countMode("measure") != 2 {
		t.Fatalf("helper commands=%v, want two resolves and two measures after retry", fixture.commandsSnapshot())
	}
}
