package handlers

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

func TestScanRealitySNICommandSessionRefusalRetriesInsideCandidate(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	var fixture *scanSSHExecFixture
	var refusedOnce atomic.Bool
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) == "retry.example.test" {
				if refusedOnce.CompareAndSwap(false, true) {
					fixture.refuseNextSession()
				}
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.7")}
			}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	fixture.setSessionCap(1)
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"retry.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Concurrency: 1, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if scanErr != nil || report == nil || report.Outcome != scanner.OutcomeMeasured {
		t.Fatalf("report=%+v err=%v, want compatible result after a bounded command session retry", report, scanErr)
	}
	row := scanResultForDomain(t, report, "retry.example.test")
	if row.Status != "ok" || row.SampleCount != 1 || fixture.countMode("measure") != 1 {
		t.Fatalf("row=%+v commands=%v, want one successful measure after refusal recovery", row, fixture.commandsSnapshot())
	}
	if _, _, refused := fixture.sessionStats(); refused != 1 {
		t.Fatalf("refused session attempts=%d, want one transient refusal recovered by the command retry", refused)
	}
}

func TestScanRealitySNILaneRecoveryIsNotRepeated(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	held := make(chan struct{})
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
		case "measure":
			if scanExecArg(command, 3) != "c.example.test" {
				<-held
			}
			return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.4", scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	t.Cleanup(func() { close(held) })
	fixture.setSessionCap(1)
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test", "c.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
		Inventory: inventory, Timeout: 600 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
	})
	if !errors.Is(scanErr, scanner.ErrDeploymentProbeUnavailable) || report != nil || ctx.Err() != nil {
		t.Fatalf("report=%+v err=%v overall=%v, want unavailable after the sole replacement was retired", report, scanErr, ctx.Err())
	}
	if fixture.connectionCount() != 2 || fixture.countMode("resolve") != 2 || fixture.countMode("measure") != 2 {
		t.Fatalf("connections=%d commands=%v, want only A and B, once each", fixture.connectionCount(), fixture.commandsSnapshot())
	}
	fixture.waitConnectionClosed(t, 2)
}

func TestDeploymentSessionRetryWaitHonorsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := deploymentSessionRetryWait(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled retry wait error=%v, want context.Canceled", err)
	}
}

// A capacity-one scan that cannot verify peer retirement within the bounded
// grace permanently retires and closes that transport, performs one guarded
// replacement, rebuilds exclusions and admits the next candidate only after
// its first session succeeds. Short peer cleanup keeps the original
// connection; cancellation during retirement admits nothing; a genuine peer
// refusal with no locally owned session stays candidate-local.
func TestScanRealitySNILaneRetirementAndAdmission(t *testing.T) {
	t.Run("held peer close past grace replaces generation and admits queued candidate", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		barrier := make(chan struct{})
		var stalledMeasures atomic.Int32
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				switch scanExecArg(command, 3) {
				case "a.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
				case "b.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
				}
			case "measure":
				if scanAddressFromMeasureCommand(command) == "11.0.0.4" {
					stalledMeasures.Add(1)
					<-barrier
				}
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		t.Cleanup(func() { close(barrier) })
		fixture.setSessionCap(1)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		started := time.Now()
		report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 2, Timeout: 700 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		elapsed := time.Since(started)
		if scanErr != nil || report == nil || len(report.Results) != 2 || ctx.Err() != nil {
			t.Fatalf("report=%+v err=%v outer=%v elapsed=%s", report, scanErr, ctx.Err(), elapsed)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("scan took %s while peer close was held; replacement did not interrupt retirement", elapsed)
		}
		stalled := scanResultForDomain(t, report, "a.example.test")
		if stalled.Status != "measurement_unavailable" || stalled.SampleCount != 1 ||
			len(stalled.Addresses) != 1 || stalled.Addresses[0].Status != "unavailable" {
			t.Fatalf("stalled candidate = %+v, want explicit timeout with no replay", stalled)
		}
		healthy := scanResultForDomain(t, report, "b.example.test")
		if healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 || healthy.SampleCount != 1 ||
			len(healthy.ResolvedIPs) != 1 || healthy.ResolvedIPs[0] != "11.0.0.5" {
			t.Fatalf("queued healthy candidate = %+v, want fresh-budget compatible sample (report=%+v conns=%d cmds=%v off=%v)",
				healthy, report, fixture.connectionCount(), fixture.commandsSnapshot(), ctx.Err())
		}
		if fixture.connectionCount() != 2 {
			t.Fatalf("connections = %d, want one initial and one guarded replacement", fixture.connectionCount())
		}
		first := fixture.commandsForConnection(1)
		if len(first) != 2 || scanExecMode(first[0]) != "resolve" || scanExecArg(first[0], 3) != "a.example.test" ||
			scanExecMode(first[1]) != "measure" || scanAddressFromMeasureCommand(first[1]) != "11.0.0.4" {
			t.Fatalf("retired generation commands = %v, want only A's resolve and one measure, never replayed or carrying B", fixture.commandsSnapshot())
		}
		second := fixture.commandsForConnection(2)
		if len(second) != 2 || scanExecMode(second[0]) != "resolve" || scanExecArg(second[0], 3) != "b.example.test" ||
			scanExecMode(second[1]) != "measure" || scanAddressFromMeasureCommand(second[1]) != "11.0.0.5" {
			t.Fatalf("replacement generation commands = %v, want only B resolve and measure", fixture.commandsSnapshot())
		}
		if stalledMeasures.Load() != 1 {
			t.Fatalf("stalled measure requests = %d, want exactly one (no replay)", stalledMeasures.Load())
		}
		fixture.waitConnectionClosed(t, 1)
	})

	t.Run("short peer cleanup continues on the original transport", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				switch scanExecArg(command, 3) {
				case "a.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
				case "b.example.test":
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
				}
			case "measure":
				if scanAddressFromMeasureCommand(command) == "11.0.0.4" {
					time.Sleep(400 * time.Millisecond)
				}
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		fixture.setSessionCap(1)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 2, Timeout: 200 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 2 || ctx.Err() != nil {
			t.Fatalf("report=%+v err=%v outer=%v", report, scanErr, ctx.Err())
		}
		if healthy := scanResultForDomain(t, report, "b.example.test"); healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 {
			t.Fatalf("healthy continuation = %+v, want compatible on original transport", healthy)
		}
		if fixture.connectionCount() != 1 {
			t.Fatalf("connections = %d, want the original connection after confirmed short cleanup", fixture.connectionCount())
		}
		if commands := fixture.commandsForConnection(1); len(commands) != 4 {
			t.Fatalf("original connection commands = %v, want A and B resolve/measure without replacement", commands)
		}
		active, maxActive, refused := fixture.sessionStats()
		if active != 0 || maxActive != 1 || refused != 0 {
			t.Fatalf("session stats active=%d max=%d refused=%d, want one live session and no refusals", active, maxActive, refused)
		}
	})

	t.Run("cancel during retirement admits nothing on a replacement", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t,
			func(command string) bool {
				return scanExecMode(command) == "measure" && scanAddressFromMeasureCommand(command) == "11.0.0.4"
			},
			func(command, _ string) scanExecReply {
				switch scanExecMode(command) {
				case "resolve":
					if scanExecArg(command, 3) == "a.example.test" {
						return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
					}
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
				case "measure":
					return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
				}
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			})
		fixture.setSessionCap(1)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		parent, cancel := context.WithCancel(t.Context())
		defer cancel()
		type scanResult struct {
			report *scanner.ScanReport
			err    error
		}
		done := make(chan scanResult, 1)
		go func() {
			report, scanErr := h.measureRealityScan(parent, server, scanner.ScannerOptions{ObservationSamples: 1,
				Inventory: inventory, Concurrency: 2, Timeout: 300 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
			})
			done <- scanResult{report: report, err: scanErr}
		}()
		fixture.waitForCommand(t, "measure 'a.example.test'")
		time.Sleep(450 * time.Millisecond)
		canceledAt := time.Now()
		cancel()
		select {
		case res := <-done:
			if elapsed := time.Since(canceledAt); elapsed > 2*time.Second {
				t.Fatalf("canceled scan took %s to return", elapsed)
			}
			if res.report == nil {
				t.Fatalf("canceled scan report=%+v err=%v", res.report, res.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("canceled scan did not return promptly")
		}
		if fixture.connectionCount() != 1 {
			t.Fatalf("connections = %d, want no replacement dial after cancellation", fixture.connectionCount())
		}
		for _, command := range fixture.commandsForConnection(1) {
			if scanExecMode(command) == "resolve" && scanExecArg(command, 3) == "b.example.test" {
				t.Fatalf("retired generation received late B resolve: %v", fixture.commandsSnapshot())
			}
			if scanExecMode(command) == "measure" && scanAddressFromMeasureCommand(command) == "11.0.0.5" {
				t.Fatalf("retired generation received late B measure: %v", fixture.commandsSnapshot())
			}
		}
		deadline := time.Now().Add(time.Second)
		for {
			if active, _, _ := fixture.sessionStats(); active == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("canceled scan leaked an active peer session: %+v", fixture.commandsSnapshot())
			}
			time.Sleep(10 * time.Millisecond)
		}
		fixture.waitConnectionClosed(t, 1)
	})

	t.Run("genuine peer capacity refusal stays candidate-local without reconnecting", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				if scanExecArg(command, 3) == "a.example.test" {
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
				}
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		fixture.setSessionCap(1)
		// The scan-start capability observation is session OPEN 1; candidate A's
		// admission attempts are OPENs 2..4 and exhaust the bounded retry window.
		fixture.refuseSessionOpens(func(connID, open int) bool {
			return connID == 1 && open >= 2 && open <= 1+deploymentSessionAttempts
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 2, Timeout: 2 * time.Second, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 2 {
			t.Fatalf("report=%+v err=%v", report, scanErr)
		}
		refusedRun := scanResultForDomain(t, report, "a.example.test")
		if refusedRun.Status != "measurement_unavailable" || refusedRun.SampleCount != 0 ||
			!strings.Contains(refusedRun.Reason, "session capacity") {
			t.Fatalf("refused candidate = %+v, want explicit candidate-local capacity result with no measurement clock", refusedRun)
		}
		if healthy := scanResultForDomain(t, report, "b.example.test"); healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 {
			t.Fatalf("next candidate = %+v, want healthy measurement after the refusal window", healthy)
		}
		if fixture.connectionCount() != 1 {
			t.Fatalf("connections = %d, want no reconnect for a genuine peer refusal", fixture.connectionCount())
		}
		if commands := fixture.commandsForConnection(1); len(commands) != 2 ||
			scanExecArg(commands[0], 3) != "b.example.test" || scanExecMode(commands[1]) != "measure" {
			t.Fatalf("commands = %v, want only B resolve/measure and zero A execution", fixture.commandsSnapshot())
		}
		if _, _, refused := fixture.sessionStats(); refused != deploymentSessionAttempts {
			t.Fatalf("session refusals = %d, want the bounded admission attempts only", refused)
		}
	})

	t.Run("canceled OPEN whose reply is lost closes the generation and measures the next candidate once", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				if scanExecArg(command, 3) == "a.example.test" {
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
				}
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		fixture.setSessionCap(1)
		// Connection 1's OPENs 1..3 are the capability observation, A's resolve
		// and A's measurement: leave the measurement OPEN unanswered past A's
		// candidate budget, then drop the transport.
		fixture.loseOpenReply(func(connID, open int) (time.Duration, bool) {
			return 900 * time.Millisecond, connID == 1 && open == 3
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		inventory, err := scanner.AdmitTargets([]string{"a.example.test", "b.example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{ObservationSamples: 1,
			Inventory: inventory, Concurrency: 1, Timeout: 550 * time.Millisecond, GeoDB: geodb.NewGeoDBFromRanges(nil),
		})
		if scanErr != nil || report == nil || len(report.Results) != 2 || ctx.Err() != nil {
			t.Fatalf("lost OPEN reply report=%+v err=%v overall=%v connections=%d commands=%v; want healthy B on one replacement",
				report, scanErr, ctx.Err(), fixture.connectionCount(), fixture.commandsSnapshot())
		}
		stalled := scanResultForDomain(t, report, "a.example.test")
		if stalled.Status != "measurement_unavailable" || stalled.SampleCount != 1 || len(stalled.Addresses) != 1 ||
			stalled.Addresses[0].Address != "11.0.0.4" || stalled.Addresses[0].Status != "unavailable" {
			t.Fatalf("stalled candidate = %+v, want the timed-out observation with no replay", stalled)
		}
		healthy := scanResultForDomain(t, report, "b.example.test")
		if healthy.Status != "ok" || healthy.RTTMS == nil || *healthy.RTTMS != 5 || healthy.SampleCount != 1 ||
			len(healthy.ResolvedIPs) != 1 || healthy.ResolvedIPs[0] != "11.0.0.5" {
			t.Fatalf("healthy candidate on replacement = %+v, want one compatible sample with fresh budget", healthy)
		}
		if fixture.connectionCount() != 2 {
			t.Fatalf("connections = %d, want the initial connection and one guarded replacement", fixture.connectionCount())
		}
		first := fixture.commandsForConnection(1)
		if len(first) != 1 || scanExecMode(first[0]) != "resolve" || scanExecArg(first[0], 3) != "a.example.test" {
			t.Fatalf("retired generation commands = %v, want only A's resolve and never a replay or B", fixture.commandsSnapshot())
		}
		second := fixture.commandsForConnection(2)
		if len(second) != 2 || scanExecMode(second[0]) != "resolve" || scanExecArg(second[0], 3) != "b.example.test" ||
			scanExecMode(second[1]) != "measure" || scanAddressFromMeasureCommand(second[1]) != "11.0.0.5" {
			t.Fatalf("replacement generation commands = %v, want only B resolve and measure", fixture.commandsSnapshot())
		}
		if budget, err := strconv.Atoi(scanExecArg(second[1], 7)); err != nil || budget < 500 || budget > 550 {
			t.Fatalf("healthy B measure budget = %q ms (%v), want a fresh candidate budget near 550 ms", scanExecArg(second[1], 7), err)
		}
		fixture.waitConnectionClosed(t, 1)
	})
}
