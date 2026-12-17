package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func rawMeasureReply(t *testing.T, address string, fields map[string]any) []byte {
	t.Helper()
	family := "ipv4"
	if netip.MustParseAddr(address).Is6() {
		family = "ipv6"
	}
	payload := map[string]any{"family": family, "measured_at": "2026-01-02T03:04:05.000Z"}
	for key, value := range fields {
		payload[key] = value
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal measure reply: %v", err)
	}
	return raw
}

func TestDeploymentMeasureReplyFailureVariants(t *testing.T) {
	address := netip.MustParseAddr("11.0.0.1")
	for _, tc := range []struct {
		name   string
		fields map[string]any
		status string
		reason string
	}{
		{"connect timeout", map[string]any{"status": "connect_failed", "attempts": 1, "failure": "connect_timeout"}, "connect_failed", "tcp dial timed out"},
		{"connect failure", map[string]any{"status": "connect_failed", "attempts": 1, "failure": "connect_failed"}, "connect_failed", "tcp dial failed"},
		{"retry connect timeout", map[string]any{"status": "connect_failed", "attempts": 2, "failure": "retry_connect_timeout"}, "connect_failed", "retry inconclusive: tcp dial timed out"},
		{"retry connect failure", map[string]any{"status": "connect_failed", "attempts": 2, "failure": "retry_connect_failed"}, "connect_failed", "retry inconclusive: tcp dial failed"},
		{"tls timeout", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "failure": "tls_timeout"}, "tls_failed", "tls handshake timed out"},
		{"tls handshake failure", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "failure": "tls_handshake_failed"}, "tls_failed", "tls handshake failed"},
		{"certificate failure", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "failure": "cert_verification_failed"}, "tls_failed", "tls handshake failed: certificate verification failed"},
		{"tls unavailable", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "failure": "tls_unavailable"}, "tls_failed", "deployment host cannot perform the required TLS observation"},
		{"tls version", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "tls_ms": 2, "failure": "tls_version", "negotiation_measured": true, "tls13": false, "alpn": "h2", "alpn_h2": true, "x25519": true, "curve": "X25519", "cert_valid": true}, "tls_failed", "unsupported TLS version (requires TLS 1.3)"},
		{"alpn mismatch", map[string]any{"status": "tls_failed", "attempts": 1, "connect_ms": 3, "tls_ms": 2, "failure": "alpn_mismatch", "negotiation_measured": true, "tls13": true, "alpn": "http/1.1", "alpn_h2": false, "x25519": true, "curve": "X25519", "cert_valid": true}, "tls_failed", `negotiated ALPN "http/1.1" instead of h2`},
		{"x25519 retry inconclusive", map[string]any{"status": "tls_failed", "attempts": 2, "connect_ms": 3, "tls_ms": 2, "failure": "x25519_retry_inconclusive", "negotiation_measured": true, "tls13": true, "alpn": "h2", "alpn_h2": true, "x25519": false, "cert_valid": true, "curve_inconclusive": true}, "tls_failed", "X25519 retry inconclusive: tls handshake failed"},
		{"retry connect timeout", map[string]any{"status": "tls_failed", "attempts": 2, "failure": "retry_connect_timeout"}, "tls_failed", "retry inconclusive: tcp dial timed out"},
		{"retry connect failed", map[string]any{"status": "tls_failed", "attempts": 2, "failure": "retry_connect_failed"}, "tls_failed", "retry inconclusive: tcp dial failed"},
		{"retry tls timeout", map[string]any{"status": "tls_failed", "attempts": 2, "connect_ms": 3, "failure": "retry_tls_timeout"}, "tls_failed", "retry inconclusive: tls handshake timed out"},
		{"unsupported family", map[string]any{"status": "family_unsupported", "failure": "family_unsupported"}, "family_unsupported", "IPv4 is not available on the deployment host"},
		{"unsupported family after connect attempt", map[string]any{"status": "family_unsupported", "attempts": 1, "failure": "family_unsupported"}, "family_unsupported", "IPv4 is not available on the deployment host"},
		{"helper lifespan timeout", map[string]any{"status": "unavailable", "attempts": 1}, "unavailable", "deployment-host measurement timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			measurement, err := parseMeasureReply(rawMeasureReply(t, address.String(), tc.fields), address)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if measurement.Status != tc.status || measurement.Reason != tc.reason || measurement.Origin != OriginDeploymentHost {
				t.Fatalf("measurement = %+v, want status %q reason %q", measurement, tc.status, tc.reason)
			}
		})
	}
}

func TestDeploymentMeasureReplyRejectsInconsistentFields(t *testing.T) {
	address := netip.MustParseAddr("11.0.0.1")
	for name, fields := range map[string]map[string]any{
		"connect failed with duration":                {"status": "connect_failed", "attempts": 1, "connect_ms": 2, "failure": "connect_failed"},
		"connect failed unknown token":                {"status": "connect_failed", "attempts": 1, "failure": "tls_timeout"},
		"tls failed unknown token":                    {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "failure": "mystery"},
		"tls failed negotiation mismatch":             {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "tls_timeout"},
		"x25519 inconclusive without flag":            {"status": "tls_failed", "attempts": 2, "connect_ms": 2, "tls_ms": 3, "failure": "x25519_retry_inconclusive", "negotiation_measured": true, "x25519": false},
		"alpn mismatch with h2":                       {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "alpn_mismatch", "negotiation_measured": true, "alpn": "h2", "alpn_h2": true},
		"known curve contradiction":                   {"status": "tls_failed", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "failure": "tls_timeout", "negotiation_measured": true, "x25519": true, "curve": "CurveP256"},
		"ok with wrong alpn":                          {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "http/1.1", "alpn_h2": false, "cert_valid": true},
		"ok with failure":                             {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2", "alpn_h2": true, "cert_valid": true, "failure": "tls_timeout"},
		"invalid alpn":                                {"status": "ok", "attempts": 1, "connect_ms": 2, "tls_ms": 3, "negotiation_measured": true, "tls13": true, "curve": "X25519", "x25519": true, "alpn": "h2\x01", "alpn_h2": true, "cert_valid": true},
		"family unsupported with two attempts":        {"status": "family_unsupported", "attempts": 2, "failure": "family_unsupported"},
		"retry connect timeout with connect duration": {"status": "tls_failed", "attempts": 2, "connect_ms": 3, "failure": "retry_connect_timeout"},
		"connect failed retry with connect duration":  {"status": "connect_failed", "attempts": 2, "connect_ms": 3, "failure": "retry_connect_failed"},
		"connect failed retry with curve claim":       {"status": "connect_failed", "attempts": 2, "failure": "retry_connect_failed", "x25519": true, "curve": "X25519"},
		"unavailable with duration":                   {"status": "unavailable", "attempts": 1, "connect_ms": 2},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseMeasureReply(rawMeasureReply(t, address.String(), fields), address); !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("inconsistent reply accepted: %v", err)
			}
		})
	}
}

func encodeResolveReply(t *testing.T, answers []map[string]string, families map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"status": "ok", "answers": answers, "families": families})
	if err != nil {
		t.Fatalf("marshal resolve reply: %v", err)
	}
	return string(raw)
}

func TestDeploymentResolveReplyVariants(t *testing.T) {
	valid := encodeResolveReply(t,
		[]map[string]string{{"address": "11.0.0.1", "family": "ipv4"}, {"address": "2600::9", "family": "ipv6"}},
		map[string]string{"ipv4": "answers", "ipv6": "answers"})
	observation, err := parseResolveReply([]byte(valid))
	if err != nil || len(observation.Addresses) != 2 ||
		observation.IPv4Status != FamilyStatusAnswers || observation.IPv6Status != FamilyStatusAnswers {
		t.Fatalf("observation=%+v err=%v", observation, err)
	}
	empty := encodeResolveReply(t, []map[string]string{}, map[string]string{"ipv4": "no_data", "ipv6": "unsupported"})
	observation, err = parseResolveReply([]byte(empty))
	if err != nil || len(observation.Addresses) != 0 ||
		observation.IPv4Status != FamilyStatusNoData || observation.IPv6Status != FamilyStatusUnsupported ||
		len(observation.UnsupportedFamilies()) != 1 || observation.UnsupportedFamilies()[0] != "ipv6" {
		t.Fatalf("empty observation=%+v err=%v", observation, err)
	}
	answered := encodeResolveReply(t,
		[]map[string]string{{"address": "11.0.0.1", "family": "ipv4"}},
		map[string]string{"ipv4": "answers", "ipv6": "unsupported"})
	observation, err = parseResolveReply([]byte(answered))
	if err != nil || len(observation.Addresses) != 1 || len(observation.UnsupportedFamilies()) != 1 {
		t.Fatalf("answers+unsupported observation=%+v err=%v", observation, err)
	}
	overCap := make([]map[string]string, 0, maxDNSAnswers+1)
	for i := 0; i <= maxDNSAnswers; i++ {
		overCap = append(overCap, map[string]string{"address": fmt.Sprintf("11.0.1.%d", i), "family": "ipv4"})
	}
	malformed := map[string]string{
		"family unsupported envelope":     `{"status":"family_unsupported","unsupported_families":["ipv6"]}`,
		"family unsupported with answers": `{"status":"family_unsupported","answers":[{"address":"11.0.0.1","family":"ipv4"}],"unsupported_families":["ipv6"]}`,
		"missing families":                `{"status":"ok","answers":[]}`,
		"missing answers":                 `{"status":"ok","families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"null answers":                    `{"status":"ok","answers":null,"families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"null families":                   `{"status":"ok","answers":[],"families":null}`,
		"missing ipv4 status":             `{"status":"ok","answers":[],"families":{"ipv6":"no_data"}}`,
		"missing ipv6 status":             `{"status":"ok","answers":[],"families":{"ipv4":"no_data"}}`,
		"null ipv4 status":                `{"status":"ok","answers":[],"families":{"ipv4":null,"ipv6":"no_data"}}`,
		"unexpected family status":        `{"status":"ok","answers":[],"families":{"ipv4":"no_data","ipv6":"no_data","ipv4x":"no_data"}}`,
		"case alias without ipv4":         `{"status":"ok","answers":[],"families":{"IPv4":"no_data","ipv6":"no_data"}}`,
		"case alias replacing ipv4":       `{"status":"ok","answers":[],"families":{"ipv4":"unknown","IPv4":"no_data","ipv6":"no_data"}}`,
		"null fields on dns_failed":       `{"status":"dns_failed","answers":null,"families":null}`,
		"unexpected top-level field":      `{"status":"ok","answers":[],"families":{"ipv4":"no_data","ipv6":"no_data"},"unsupported_families":["ipv6"]}`,
		"duplicate top-level field":       `{"status":"ok","status":"ok","answers":[],"families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"duplicate families field":        `{"status":"ok","answers":[],"families":{"ipv4":"no_data","ipv6":"no_data"},"families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"duplicate family status field":   `{"status":"ok","answers":[],"families":{"ipv4":"no_data","ipv4":"answers","ipv6":"no_data"}}`,
		"unknown status value":            `{"status":"ok","answers":[],"families":{"ipv4":"maybe","ipv6":"no_data"}}`,
		"answers family without address":  `{"status":"ok","answers":[],"families":{"ipv4":"answers","ipv6":"no_data"}}`,
		"no_data family with address":     `{"status":"ok","answers":[{"address":"11.0.0.1","family":"ipv4"}],"families":{"ipv4":"no_data","ipv6":"no_data"}}`,
		"unsupported family with address": `{"status":"ok","answers":[{"address":"2600::9","family":"ipv6"}],"families":{"ipv4":"answers","ipv6":"unsupported"}}`,
		"bad answer address":              `{"status":"ok","answers":[{"address":"not-an-ip","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"no_data"}}`,
		"mismatched answer family":        `{"status":"ok","answers":[{"address":"11.0.0.1","family":"ipv6"}],"families":{"ipv4":"answers","ipv6":"no_data"}}`,
		"noncanonical answer":             `{"status":"ok","answers":[{"address":"2606:4700:4700:0:0:0:0:1111","family":"ipv6"}],"families":{"ipv4":"no_data","ipv6":"answers"}}`,
		"duplicate answer address":        `{"status":"ok","answers":[{"address":"11.0.0.1","family":"ipv4"},{"address":"11.0.0.1","family":"ipv4"}],"families":{"ipv4":"answers","ipv6":"no_data"}}`,
		"unknown envelope status":         `{"status":"error"}`,
		"too many answers":                encodeResolveReply(t, overCap, map[string]string{"ipv4": "answers", "ipv6": "no_data"}),
	}
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			if _, err := parseResolveReply([]byte(raw)); !errors.Is(err, ErrDeploymentProbeUnavailable) {
				t.Fatalf("malformed resolve reply accepted: %v", err)
			}
		})
	}
}

func TestDeploymentProbeRunEdgeCases(t *testing.T) {
	address := netip.MustParseAddr("11.0.0.1")
	var nilProbe *SSHDeploymentProbe
	if _, err := nilProbe.Resolve(context.Background(), scanFixtureDomain); !errors.Is(err, ErrDeploymentProbeUnavailable) {
		t.Fatalf("nil probe error = %v", err)
	}
	if _, err := NewSSHDeploymentProbe(nil).Resolve(context.Background(), scanFixtureDomain); !errors.Is(err, ErrDeploymentProbeUnavailable) {
		t.Fatalf("nil exec error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
		t.Fatal("canceled context must not execute the helper")
		return "", "", 0, nil
	})
	if _, err := probe.Resolve(canceled, scanFixtureDomain); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolve error = %v", err)
	}
	for _, execErr := range []error{context.Canceled, context.DeadlineExceeded} {
		failing := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return "", "", -1, execErr
		})
		if _, err := failing.Resolve(context.Background(), scanFixtureDomain); !errors.Is(err, execErr) {
			t.Fatalf("exec error %v returned %v", execErr, err)
		}
	}
	var timeoutArgs []string
	timeoutProbe := NewSSHDeploymentProbe(func(_ context.Context, command, _ string) (string, string, int, error) {
		fields := strings.Fields(command)
		timeoutArgs = append(timeoutArgs, strings.Trim(fields[len(fields)-1], "'"))
		return `{"status":"family_unsupported","family":"ipv4","measured_at":"2026-01-02T03:04:05Z","failure":"family_unsupported"}`, "", 0, nil
	})
	if _, err := timeoutProbe.Measure(context.Background(), scanFixtureDomain, address, 0, EngineProfileLegacy); err != nil {
		t.Fatalf("default timeout measure: %v", err)
	}
	if _, err := timeoutProbe.Measure(context.Background(), scanFixtureDomain, address, 500*time.Microsecond, EngineProfileLegacy); err != nil {
		t.Fatalf("sub-millisecond timeout measure: %v", err)
	}
	if len(timeoutArgs) != 2 || timeoutArgs[0] != "5000" || timeoutArgs[1] != "1" {
		t.Fatalf("measure timeout arguments = %v, want [5000 1]", timeoutArgs)
	}
}

func TestPrepareScannerOptionsDefaultsAndLimits(t *testing.T) {
	options := ScannerOptions{}
	if err := prepareScannerOptions(&options); err != nil {
		t.Fatalf("prepare defaults: %v", err)
	}
	if options.Concurrency != 5 || options.Timeout != 5*time.Second || options.GeoDB == nil {
		t.Fatalf("defaults = concurrency %d timeout %s geodb %v", options.Concurrency, options.Timeout, options.GeoDB)
	}
	for name, options := range map[string]ScannerOptions{
		"negative concurrency": {Concurrency: -1},
		"too many workers":     {Concurrency: MaxConcurrency + 1},
		"negative timeout":     {Timeout: -time.Second},
		"too long timeout":     {Timeout: MaxTimeoutSec*time.Second + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if err := prepareScannerOptions(&options); err == nil {
				t.Fatal("invalid scan resource limits were accepted")
			}
		})
	}
}

func TestScanSNIUnavailableWithoutDeploymentOrInventory(t *testing.T) {
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, nil, scanFixtureDomain))
	if err != nil || report == nil || report.Outcome != OutcomeUnavailable || len(report.Results) != 0 {
		t.Fatalf("nil deployment report=%+v err=%v", report, err)
	}
	emptyInventory := ScannerOptions{Deployment: &stubDeployment{}}
	report, err = ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), emptyInventory)
	if err != nil || report == nil || report.Outcome != OutcomeUnavailable || len(report.Results) != 0 {
		t.Fatalf("empty inventory report=%+v err=%v", report, err)
	}
}

func TestScanSNIResolutionFailureClassification(t *testing.T) {
	t.Run("candidate DNS failure", func(t *testing.T) {
		deployment := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return ResolveObservation{}, errCandidateDNS
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil || report == nil || len(report.Results) != 1 || report.Results[0].Status != "dns_failed" {
			t.Fatalf("report=%+v err=%v", report, err)
		}
	})
	t.Run("generic resolver failure", func(t *testing.T) {
		deployment := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return ResolveObservation{}, errors.New("unexpected resolver failure")
			},
		}
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
		if err != nil || report == nil || len(report.Results) != 1 || report.Results[0].Status != "dns_failed" {
			t.Fatalf("report=%+v err=%v", report, err)
		}
	})
	t.Run("candidate resolution timeout", func(t *testing.T) {
		deployment := &stubDeployment{
			resolve: func(ctx context.Context, _ string) (ResolveObservation, error) {
				<-ctx.Done()
				return ResolveObservation{}, ctx.Err()
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.Timeout = 50 * time.Millisecond
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 || report.Results[0].Status != "dns_failed" {
			t.Fatalf("report=%+v err=%v", report, err)
		}
	})
	t.Run("parent cancellation during resolution", func(t *testing.T) {
		started := make(chan struct{})
		deployment := &stubDeployment{
			resolve: func(ctx context.Context, _ string) (ResolveObservation, error) {
				close(started)
				<-ctx.Done()
				return ResolveObservation{}, ctx.Err()
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct {
			report *ScanReport
			err    error
		}, 1)
		go func() {
			report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), stubScanOptions(t, deployment, scanFixtureDomain))
			done <- struct {
				report *ScanReport
				err    error
			}{report: report, err: err}
		}()
		<-started
		cancel()
		result := <-done
		if result.err != nil || result.report == nil || len(result.report.Results) != 1 || result.report.Results[0].Status != "canceled" {
			t.Fatalf("report=%+v err=%v", result.report, result.err)
		}
	})
}
