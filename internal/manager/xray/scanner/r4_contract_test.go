package scanner

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

func TestCompleteDestinationObservationUsesIdentitiesNotCounts(t *testing.T) {
	a := netip.MustParseAddr("11.0.0.1")
	b := netip.MustParseAddr("11.0.0.2")
	c := netip.MustParseAddr("11.0.0.3")
	okObservation := func(address netip.Addr) AddressMeasurement {
		measurement := deploymentOK(address, 2, 3)
		return measurement
	}
	if completeDestinationObservation([]AddressMeasurement{okObservation(a), okObservation(b)}, []netip.Addr{b, a}) != true {
		t.Fatal("complete identity set was not accepted regardless of order")
	}
	if completeDestinationObservation([]AddressMeasurement{okObservation(a)}, []netip.Addr{a, b}) {
		t.Fatal("a single positive observation was accepted for a larger resolved set")
	}
	// Two positive observations with the right count but one wrong identity
	// must not pass.
	if completeDestinationObservation([]AddressMeasurement{okObservation(a), okObservation(c)}, []netip.Addr{a, b}) {
		t.Fatal("count-equivalent observations with a wrong identity were accepted")
	}
	unsupported := deploymentFamilyUnsupported(b)
	if completeDestinationObservation([]AddressMeasurement{okObservation(a), unsupported}, []netip.Addr{a, b}) {
		t.Fatal("an unsupported observation supplied positive coverage")
	}
	if completeDestinationObservation(nil, []netip.Addr{a}) {
		t.Fatal("no observations were accepted for a nonempty resolved set")
	}
}

func TestScanOutcomeCountsPartialEvidenceRowAsPartial(t *testing.T) {
	partialRow := ScanResult{Domain: "sampled.example.test", Status: "partial_evidence", NegotiationMeasured: true}
	if got := scanOutcome([]ScanResult{partialRow}); got != OutcomePartial {
		t.Fatalf("sole partial_evidence row outcome = %s, want partial", got)
	}
	okRow := ScanResult{Domain: "ok.example.test", Status: "ok", NegotiationMeasured: true}
	if got := scanOutcome([]ScanResult{partialRow, okRow}); got != OutcomePartial {
		t.Fatalf("partial plus compatible outcome = %s, want partial", got)
	}
}

func TestSSHDeploymentProbeConfirmsUnknownFamilyTerminalNegative(t *testing.T) {
	reply := func(ipv4, ipv6 string) string {
		return `{"status":"ok","answers":[],"families":{"ipv4":"` + ipv4 + `","ipv6":"` + ipv6 + `"}}`
	}
	hostProof := verboseReply("example.com", addressFamilyV4, "NOERROR", "qr rd ra", nil, []string{dnsSOA("example.com")})
	unproven := verboseReply("example.com", addressFamilyV4, "NOERROR", "qr rd ra", nil, nil)
	hostAnswer := verboseReply("example.com", addressFamilyV4, "NOERROR", "qr rd ra", []string{dnsRecord("example.com", "A", "11.0.0.1")}, nil)

	t.Run("terminal negative proof turns unknown into no_data", func(t *testing.T) {
		var lookupCalls int
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			if strings.Contains(command, "command -v") {
				return "/usr/bin/host\n", "", 0, nil
			}
			lookupCalls++
			return hostProof, "", 0, nil
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusNoData || observation.IPv6Status != FamilyStatusUnsupported || lookupCalls != 1 {
			t.Fatalf("observation=%+v lookupCalls=%d err=%v, want ipv4=no_data ipv6=unsupported", observation, lookupCalls, err)
		}
	})
	t.Run("unproven negative stays unknown", func(t *testing.T) {
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			if strings.Contains(command, "command -v") {
				return "/usr/bin/host\n", "", 0, nil
			}
			return unproven, "", 0, nil
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusUnknown {
			t.Fatalf("observation=%+v err=%v, want unproven family left unknown", observation, err)
		}
	})
	t.Run("contradictory positive host answer leaves unknown", func(t *testing.T) {
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			if strings.Contains(command, "command -v") {
				return "/usr/bin/host\n", "", 0, nil
			}
			return hostAnswer, "", 0, nil
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusUnknown || len(observation.Addresses) != 0 {
			t.Fatalf("observation=%+v err=%v, want contradictory host answer left unknown", observation, err)
		}
	})
	t.Run("missing host resolver utility leaves unknown", func(t *testing.T) {
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(context.Context, string) (string, string, int, error) {
			return "none\n", "", 0, nil
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusUnknown {
			t.Fatalf("observation=%+v err=%v, want unknown when no resolver utility exists", observation, err)
		}
	})
	t.Run("lookup command failure leaves unknown", func(t *testing.T) {
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(_ context.Context, command string) (string, string, int, error) {
			if strings.Contains(command, "command -v") {
				return "/usr/bin/host\n", "", 0, nil
			}
			return "", "", 2, errors.New("lookup failed")
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusUnknown {
			t.Fatalf("observation=%+v err=%v, want unknown when host lookup fails", observation, err)
		}
	})
	t.Run("cancellation during confirmation propagates", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			cancel()
			return reply("unknown", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(context.Context, string) (string, string, int, error) {
			return hostProof, "", 0, nil
		})
		if _, err := probe.Resolve(ctx, "example.com"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Resolve error=%v, want context.Canceled", err)
		}
	})
	t.Run("error status is never confirmed as absence", func(t *testing.T) {
		var hostCalls int
		probe := NewSSHDeploymentProbe(func(context.Context, string, string) (string, string, int, error) {
			return reply("error", "unsupported"), "", 0, nil
		}).WithHostCommandRunner(func(context.Context, string) (string, string, int, error) {
			hostCalls++
			return hostProof, "", 0, nil
		})
		observation, err := probe.Resolve(t.Context(), "example.com")
		if err != nil || observation.IPv4Status != FamilyStatusError || hostCalls != 0 {
			t.Fatalf("observation=%+v hostCalls=%d err=%v, want error preserved without host confirmation", observation, hostCalls, err)
		}
	})
}

func TestScanSNIAdmissionHookFailureClassification(t *testing.T) {
	t.Run("capacity refusal is candidate-local before the budget starts", func(t *testing.T) {
		var resolved int
		deployment := &stubDeployment{resolve: func(context.Context, string) (ResolveObservation, error) {
			resolved++
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		}}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{}, ssh.ErrSessionUnavailable
		}
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 || resolved != 0 {
			t.Fatalf("report=%+v err=%v resolved=%d", report, err, resolved)
		}
		row := report.Results[0]
		if row.Status != "measurement_unavailable" || row.SampleCount != 0 || !strings.Contains(row.Reason, "session capacity") {
			t.Fatalf("row=%+v, want candidate-local capacity result with no measurement", row)
		}
	})
	t.Run("admission abort errors preserve their cause", func(t *testing.T) {
		for _, cause := range []error{ErrDeploymentProbeUnavailable, ssh.ErrSessionUnavailable} {
			options := stubScanOptions(t, &stubDeployment{}, scanFixtureDomain)
			options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
				return CandidateAdmission{}, cause
			}
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
			if cause == ErrDeploymentProbeUnavailable {
				if !errors.Is(err, ErrDeploymentProbeUnavailable) || report != nil {
					t.Fatalf("cause=%v report=%+v err=%v", cause, report, err)
				}
				continue
			}
			if err != nil || report == nil || report.Results[0].Status != "measurement_unavailable" {
				t.Fatalf("unexpected capacity control report=%+v err=%v", report, err)
			}
		}
	})
	t.Run("canceled and unknown admission failures stay explicit", func(t *testing.T) {
		options := stubScanOptions(t, &stubDeployment{}, scanFixtureDomain)
		options.AdmitCandidate = func(ctx context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{}, ctx.Err()
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || report.Results[0].Status != "canceled" {
			t.Fatalf("canceled admission report=%+v err=%v", report, err)
		}
		options = stubScanOptions(t, &stubDeployment{}, scanFixtureDomain)
		options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{}, context.DeadlineExceeded
		}
		report, err = ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || report.Results[0].Status != "canceled" {
			t.Fatalf("deadline admission report=%+v err=%v", report, err)
		}
		options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{}, errors.New("unexpected admission failure")
		}
		if report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options); !errors.Is(err, ErrDeploymentProbeUnavailable) || report != nil {
			t.Fatalf("unknown admission report=%+v err=%v, want unavailable abort", report, err)
		}
	})
	t.Run("admission exclusions and unsupported families apply per candidate", func(t *testing.T) {
		released := 0
		deployment := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return answerObservation([]netip.Addr{netip.MustParseAddr("11.0.0.2")}), nil
			},
			measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
				t.Fatal("excluded candidate reached measurement")
				return AddressMeasurement{}, nil
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{
				Release:  func() { released++ },
				Excluded: []netip.Prefix{netip.MustParsePrefix("11.0.0.2/32")},
			}, nil
		}
		report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || report.Results[0].Status != "rejected_destination" || released != 1 {
			t.Fatalf("report=%+v err=%v released=%d", report, err, released)
		}
		// A family reported unsupported during managed inventory that later
		// resolves is refused before admission to measurement.
		ipv6 := netip.MustParseAddr("2600::9")
		contradiction := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return answerObservation([]netip.Addr{ipv6}), nil
			},
		}
		options = stubScanOptions(t, contradiction, scanFixtureDomain)
		options.AdmitCandidate = func(context.Context) (CandidateAdmission, error) {
			return CandidateAdmission{UnsupportedFamilies: []string{"ipv6"}}, nil
		}
		report, err = ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || report.Results[0].Status != "rejected_destination" || contradiction.measuredCount() != 0 {
			t.Fatalf("contradiction report=%+v err=%v measured=%d", report, err, contradiction.measuredCount())
		}
	})
}
