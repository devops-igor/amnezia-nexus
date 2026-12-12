package handlers

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/dns"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
)

// containerStateProbe reports whether cmd is a privileged container-state probe
// (the `docker ps` query a protocol manager uses to decide whether its container
// is up) rather than the `docker ps -a` inventory other paths use.
func containerStateProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps --filter name=") && !strings.Contains(cmd, "docker ps -a")
}

// containerInventoryProbe reports whether cmd is the all-container inventory
// query a protocol manager uses to tell a stopped container from a removed one.
func containerInventoryProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps -a --filter name=")
}

// containerStatusFormatProbe reports whether cmd asks docker for the container's
// status text rather than its name. The DNS manager reads running state this way
// while the protocol managers use a name filter, so the fixture has to answer
// both shapes from the same per-container state.
func containerStatusFormatProbe(cmd string) bool {
	return strings.Contains(cmd, "{{.Status}}")
}

// containerFixtureState is the host state a fixture reports for one protocol's
// container.
type containerFixtureState string

const (
	probeRunning containerFixtureState = "running"
	probeStopped containerFixtureState = "stopped"
	probeAbsent  containerFixtureState = "absent"
	probeFailed  containerFixtureState = "failed"
)

// protocolProbeFixture answers the docker probes of the real Xray and Naive
// managers from a mutable per-container state, so one server page can be
// checked repeatedly through a failure, a recovery, a stop and a removal the
// way an operator rechecks it.
type protocolProbeFixture struct {
	mu     sync.Mutex
	states map[string]containerFixtureState
}

func newProtocolProbeFixture(states map[string]containerFixtureState) *protocolProbeFixture {
	copied := make(map[string]containerFixtureState, len(states))
	for name, state := range states {
		copied[name] = state
	}
	return &protocolProbeFixture{states: copied}
}

func (f *protocolProbeFixture) set(name string, state containerFixtureState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[name] = state
}

func (f *protocolProbeFixture) setAll(state containerFixtureState) {
	f.set(xray.XrayContainerName, state)
	f.set(naive.NaiveContainerName, state)
	f.set(dns.DNSContainerName, state)
}

func (f *protocolProbeFixture) cmd(_ context.Context, cmd string) (string, string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if strings.Contains(cmd, "docker --version") {
		return "Docker version 25.0.3", "", 0, nil
	}
	var name string
	switch {
	case strings.Contains(cmd, xray.XrayContainerName):
		name = xray.XrayContainerName
	case strings.Contains(cmd, naive.NaiveContainerName):
		name = naive.NaiveContainerName
	case strings.Contains(cmd, dns.DNSContainerName):
		name = dns.DNSContainerName
	default:
		return "", "", 0, nil
	}
	state := f.states[name]

	switch {
	case containerInventoryProbe(cmd):
		switch state {
		case probeRunning, probeStopped:
			return name + "\n", "", 0, nil
		case probeFailed:
			return "", "", -1, errors.New("ssh: i/o timeout")
		default:
			return "", "", 0, nil
		}
	case containerStatusFormatProbe(cmd):
		switch state {
		case probeRunning:
			return "Up 2 hours\n", "", 0, nil
		case probeFailed:
			return "", "", -1, errors.New("ssh: i/o timeout")
		default:
			return "", "", 0, nil
		}
	case containerStateProbe(cmd):
		switch state {
		case probeRunning:
			return name + "\n", "", 0, nil
		case probeFailed:
			// The classic lost-session shape: the privileged command never
			// produced a verdict about the container.
			return "", "", -1, errors.New("ssh: connection reset by peer")
		default:
			return "", "", 0, nil
		}
	}
	return "", "", 0, nil
}

// serverCheckWithProtocolManagers wires the real Xray and Naive managers into the
// handler fixture so a server check exercises the production status path instead
// of a mock status.
func serverCheckWithProtocolManagers(t *testing.T, cmdFunc func(ctx context.Context, cmd string) (string, string, int, error)) (*Handlers, int64) {
	t.Helper()
	h, serverID := newDockerProbeServer(t, cmdFunc)
	h.xrayMgr = xray.NewXrayManager(h.sshPool)
	h.naiveMgr = naive.NewNaiveManager(h.sshPool)
	return h, serverID
}

// pageCheckState is one check response the server page receives, together with
// the protocol the operator had selected when it arrived.
type pageCheckState struct {
	State     string         `json:"state"`
	Preselect string         `json:"preselect"`
	Body      map[string]any `json:"body"`
}

// serverCheckSequence drives the real handler through the states an operator
// reaches from one page: healthy, a failed recheck, recovery, a failed protocol
// beside an answering sibling, a stopped installation and a removed one.
//
// The stopped and absent steps each get their own manager instance: Xray retains
// a negative observation for its cache TTL, and a host whose container was
// removed during that window is deliberately reported from the retained
// observation rather than re-probed. Reusing one manager here would measure the
// cache, not the state the page has to render.
func serverCheckSequence(t *testing.T) []pageCheckState {
	t.Helper()

	var probes int
	newHost := func(states map[string]containerFixtureState) (*Handlers, int64, *protocolProbeFixture) {
		fixture := newProtocolProbeFixture(states)
		h, serverID := serverCheckWithProtocolManagers(t, func(ctx context.Context, cmd string) (string, string, int, error) {
			out, errOut, code, err := fixture.cmd(ctx, cmd)
			if containerStateProbe(cmd) {
				probes++
			}
			return out, errOut, code, err
		})
		return h, serverID, fixture
	}
	allIn := func(state containerFixtureState) map[string]containerFixtureState {
		return map[string]containerFixtureState{
			xray.XrayContainerName:   state,
			naive.NaiveContainerName: state,
			dns.DNSContainerName:     state,
		}
	}

	var sequence []pageCheckState
	record := func(state, preselect string, h *Handlers, serverID int64) {
		sequence = append(sequence, pageCheckState{
			State:     state,
			Preselect: preselect,
			Body:      postServerCheck(t, h, serverID),
		})
	}

	// One host, rechecked: healthy, then a failed probe, then healthy again. The
	// same managers are kept so the recovery proves a failed probe was not
	// cached as a state the next read repeats.
	h, serverID, fixture := newHost(allIn(probeRunning))
	record("running", "", h, serverID)
	fixture.setAll(probeFailed)
	record("unknown", "", h, serverID)
	fixture.setAll(probeRunning)
	record("recovered", "", h, serverID)

	h, serverID, _ = newHost(map[string]containerFixtureState{
		xray.XrayContainerName:   probeFailed,
		naive.NaiveContainerName: probeRunning,
	})
	record("siblingUnknown", "vless", h, serverID)

	h, serverID, _ = newHost(allIn(probeStopped))
	record("stopped", "", h, serverID)

	// The operator starts the stopped container and rechecks the same page.
	h, serverID, _ = newHost(allIn(probeRunning))
	record("resumed", "", h, serverID)

	h, serverID, _ = newHost(allIn(probeAbsent))
	record("absent", "", h, serverID)

	// A measurement that did not answer on a protocol the selector does not
	// offer. DNS is a service, not a connection target, so its failure can only
	// reach the operator through its own card and through the check's
	// completion claim; the VPN protocols answer normally.
	h, serverID, _ = newHost(map[string]containerFixtureState{
		xray.XrayContainerName:   probeRunning,
		naive.NaiveContainerName: probeRunning,
		dns.DNSContainerName:     probeFailed,
	})
	record("dnsOnlyUnknown", "", h, serverID)

	// The answered control: DNS reports a genuine absence. That is a completed
	// measurement - the panel knows the service is not installed - so the check
	// still completed.
	h, serverID, _ = newHost(map[string]containerFixtureState{
		xray.XrayContainerName:   probeRunning,
		naive.NaiveContainerName: probeRunning,
		dns.DNSContainerName:     probeAbsent,
	})
	record("dnsAnsweredAbsent", "", h, serverID)

	if probes == 0 {
		t.Fatalf("the protocol managers never probed the host: the sequence would be vacuous")
	}
	return sequence
}

// protocolStatus returns one protocol's entry from a check response.
func protocolStatus(t *testing.T, body map[string]any, proto string) map[string]any {
	t.Helper()
	protocols, ok := body["protocols"].(map[string]any)
	if !ok {
		t.Fatalf("check response has no protocols map: %v", body)
	}
	status, ok := protocols[proto].(map[string]any)
	if !ok {
		t.Fatalf("%s is missing from the check response: %v", proto, protocols)
	}
	return status
}

// TestServerCheckHandler_PerProtocolStatusContract proves what one check
// response says about a protocol whose container-state probe could not answer,
// and that an observed stop is not reported as an absent installation.
//
// The page repaints only the protocols a response names, so a failed read must
// arrive as an unknown outcome for that protocol - never as an omission (the
// previous card would stay on screen as current) and never as
// `container_running: false` (the page would offer Install, and reconciliation
// would treat the protocol as deletable). A running-list miss proves only "not
// running", so the existence the page needs comes from the all-container
// inventory and is reported as container_state.
func TestServerCheckHandler_PerProtocolStatusContract(t *testing.T) {
	sequence := serverCheckSequence(t)
	byState := make(map[string]map[string]any, len(sequence))
	for _, step := range sequence {
		byState[step.State] = step.Body
	}

	t.Run("FailedProbeIsUnknownForThatProtocol", func(t *testing.T) {
		for _, proto := range []string{"vless", "naive"} {
			status := protocolStatus(t, byState["unknown"], proto)
			if unknown, _ := status["status_unknown"].(bool); !unknown {
				t.Fatalf("%s on a failed probe = %v, want %s: the page would keep its previous card on screen", proto, status, "status_unknown")
			}
			for _, forbidden := range []string{"container_running", "container_state", "container_exists", "error"} {
				if _, present := status[forbidden]; present {
					t.Errorf("%s on a failed probe carries %q: an unmeasured protocol must claim nothing about the host (%v)", proto, forbidden, status)
				}
			}
		}
	})

	t.Run("AnsweringSiblingIsPreserved", func(t *testing.T) {
		sibling := protocolStatus(t, byState["siblingUnknown"], "naive")
		if running, _ := sibling["container_running"].(bool); !running {
			t.Fatalf("the answering sibling = %v, want container_running true: one failed probe must not blank a live protocol", sibling)
		}
		if state, _ := sibling["container_state"].(string); state != "running" {
			t.Errorf("the answering sibling's container_state = %q, want %q", state, "running")
		}
		failed := protocolStatus(t, byState["siblingUnknown"], "vless")
		if unknown, _ := failed["status_unknown"].(bool); !unknown {
			t.Errorf("the failed protocol beside an answering sibling = %v, want %s", failed, "status_unknown")
		}
	})

	t.Run("StoppedContainerIsPresentNotAbsent", func(t *testing.T) {
		for _, proto := range []string{"vless", "naive"} {
			status := protocolStatus(t, byState["stopped"], proto)
			if running, _ := status["container_running"].(bool); running {
				t.Errorf("%s stopped container reports container_running=true: %v", proto, status)
			}
			if state, _ := status["container_state"].(string); state != "stopped" {
				t.Errorf("%s stopped container_state = %q, want %q", proto, state, "stopped")
			}
			// Reconciliation deletes a protocol on an explicit existence=false.
			// This status read is not authorised to arm that deletion, so the
			// presentation fact must not reuse the destructive key.
			if _, present := status["container_exists"]; present {
				t.Errorf("%s status carries container_exists: phase 2 would now act on it (%v)", proto, status)
			}
			if unknown, _ := status["status_unknown"].(bool); unknown {
				t.Errorf("%s stopped container was reported as unmeasured: %v", proto, status)
			}
		}
	})

	t.Run("GenuineAbsenceIsReportedAbsent", func(t *testing.T) {
		for _, proto := range []string{"vless", "naive"} {
			status := protocolStatus(t, byState["absent"], proto)
			if state, _ := status["container_state"].(string); state != "absent" {
				t.Errorf("%s absent container_state = %q, want %q", proto, state, "absent")
			}
			if _, present := status["container_exists"]; present {
				t.Errorf("%s status carries container_exists: phase 2 would now act on it (%v)", proto, status)
			}
		}
	})

	t.Run("RetryAfterFailedProbeRecovers", func(t *testing.T) {
		for _, proto := range []string{"vless", "naive"} {
			status := protocolStatus(t, byState["recovered"], proto)
			if running, _ := status["container_running"].(bool); !running {
				t.Fatalf("%s after a failed recheck = %v, want the real running state again", proto, status)
			}
			if state, _ := status["container_state"].(string); state != "running" {
				t.Errorf("%s after recovery container_state = %q, want %q", proto, state, "running")
			}
			if _, present := status["status_unknown"]; present {
				t.Errorf("%s still carries the unknown marker after recovery: %v", proto, status)
			}
		}
	})

	t.Run("AnsweringProbeStillReportsTheRealState", func(t *testing.T) {
		for _, proto := range []string{"vless", "naive"} {
			status := protocolStatus(t, byState["running"], proto)
			if running, _ := status["container_running"].(bool); !running {
				t.Errorf("%s on a healthy host = %v, want container_running true", proto, status)
			}
		}
	})
}
