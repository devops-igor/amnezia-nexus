package mtproxyl

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// publicWebProcess is the managed frontend process name that owns the public
// WEB listener in every supported layout (WEB-only, combined shared and
// combined split); non-nginx frontends are unsupported and reported unknown.
const publicWebProcess = "nginx"

// publicWebUnit is the dedicated systemd unit MTProxyL installs to own its WEB
// frontend (SELFMASK_PQ_SERVICE in upstream lib/selfmask.sh). The process name
// "nginx" is shared by every nginx on the host, and the upstream unit may run
// either the bundled /opt/mtproxyl-nginx/sbin/nginx or a distro nginx qualified
// for PQ, so unit cgroup membership is the identity that attributes a socket to
// the managed frontend.
const publicWebUnit = "mtproxyl-pq-nginx.service"

// effectiveWebPublicPort is the public WEB port the model assigns for the
// managed layout: WEB-only and split listen on WEB_PUBLIC_PORT, while combined
// shared puts WEB and FakeTLS behind PROXY_PORT with SNI split.
func (s intendedSettings) effectiveWebPublicPort() int {
	if s.mode != "web" && s.layout == "shared" {
		return s.proxyPort
	}
	return s.webPublicPort
}

func (s intendedSettings) publicListenerExpectation(port int) listenerExpectation {
	return listenerExpectation{
		label:   "WEB public listener",
		address: s.proxyBindIP,
		port:    port,
		process: publicWebProcess,
		unit:    publicWebUnit,
	}
}

func (s intendedSettings) webListenerExpectations() []listenerExpectation {
	return []listenerExpectation{
		s.publicListenerExpectation(s.webPublicPort),
		{label: "WEB engine listener", address: s.webListenAddr, port: s.webListenPort, process: s.engineProcess},
	}
}

func (s intendedSettings) combinedListenerExpectations() []listenerExpectation {
	mtprotoPort := s.proxyPort
	mtprotoAddress := s.proxyBindIP
	if s.layout == "shared" {
		mtprotoPort = s.webMtproxyPort
		mtprotoAddress = s.webListenAddr
	} else if mtprotoAddress == "" {
		// Split keeps the MTProto engine listener public; upstream renders the
		// default wildcard literally instead of the legacy dual-stack fields.
		mtprotoAddress = "0.0.0.0"
	}
	return []listenerExpectation{
		{label: "MTProto listener", address: mtprotoAddress, port: mtprotoPort, process: s.engineProcess},
		s.publicListenerExpectation(s.effectiveWebPublicPort()),
		{label: "WEB engine listener", address: s.webListenAddr, port: s.webListenPort, process: s.engineProcess},
	}
}

// evaluateAttributedListener checks a public WEB listener whose process name
// is shared across the host: the expected comm must own the endpoint AND one of
// those pids must belong to the managed frontend unit. A different process name
// is a definite contradiction; the expected name without unit attribution is
// unknown because another same-name instance cannot be positively excluded.
func evaluateAttributedListener(expectation listenerExpectation, onEndpoint []socketListener, attribute func(int) (bool, string)) (definite, unknown string) {
	named := listenerProcessesNamed(onEndpoint, expectation.process)
	if len(named) == 0 {
		if listenerProcessUnknown(onEndpoint) {
			return "", fmt.Sprintf("listener on intended %s %s does not expose its process, so process %q in the managed frontend unit %s cannot be confirmed", expectation.label, expectation.endpoint(), expectation.process, expectation.unit)
		}
		return fmt.Sprintf("intended %s %s is held by %s, not the intended process %q", expectation.label, expectation.endpoint(), strings.Join(observedProcessNames(onEndpoint), ", "), expectation.process), ""
	}
	var readProblem string
	for _, process := range named {
		attributed, problem := attribute(process.pid)
		if attributed {
			return "", ""
		}
		if problem != "" && readProblem == "" {
			readProblem = problem
		}
	}
	if readProblem != "" {
		return "", fmt.Sprintf("listener on intended %s %s could not be attributed to the managed frontend unit %s: %s", expectation.label, expectation.endpoint(), expectation.unit, readProblem)
	}
	return "", fmt.Sprintf("listener on intended %s %s is served by %s, which could not be attributed to the managed frontend unit %s; the rest is unknown", expectation.label, expectation.endpoint(), describeProcesses(named), expectation.unit)
}

// attributePIDToUnit reads the cgroup of pid and reports whether it belongs to
// the unit. Upstream installs the managed frontend as a dedicated systemd unit,
// so membership is the identity evidence; the read failure is a verification
// gap, not a contradiction.
func attributePIDToUnit(ctx context.Context, client ssh.SSHClient, pid int, unit string) (bool, string) {
	output, _, code, err := client.RunSudoCommand(ctx, fmt.Sprintf("cat /proc/%d/cgroup", pid))
	step := fmt.Sprintf("the cgroup of pid %d", pid)
	if err != nil || code != 0 {
		return false, commandReadReason(step, code, err)
	}
	attributed, readable := cgroupUnitMembership(output, unit)
	if !readable {
		return false, "reading " + step + " returned no controller path"
	}
	return attributed, ""
}

// cgroupUnitMembership reports whether one cgroup line names the unit, and
// whether the output carried any cgroup line at all (readable view).
func cgroupUnitMembership(output, unit string) (attributed, readable bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		readable = true
		path := strings.TrimSpace(parts[2])
		if path == "/"+unit || strings.HasSuffix(path, "/"+unit) {
			return true, true
		}
	}
	return false, readable
}

// listenerProcessesNamed returns the distinct pids owning the listeners under
// the given process name.
func listenerProcessesNamed(listeners []socketListener, process string) []socketProcess {
	seen := make(map[int]struct{})
	var matched []socketProcess
	for _, listener := range listeners {
		for _, owner := range listener.processes {
			if owner.name != process {
				continue
			}
			if _, ok := seen[owner.pid]; ok {
				continue
			}
			seen[owner.pid] = struct{}{}
			matched = append(matched, owner)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].pid < matched[j].pid })
	return matched
}

// describeProcesses renders named pids for an operator reason.
func describeProcesses(processes []socketProcess) string {
	parts := make([]string, 0, len(processes))
	for _, owner := range processes {
		parts = append(parts, fmt.Sprintf("%s (pid %d)", owner.name, owner.pid))
	}
	return strings.Join(parts, ", ")
}
