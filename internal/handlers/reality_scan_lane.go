package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// scanSSHLane owns the single serial scan connection generation and its
// capacity accounting. A generation is reusable only after any prior session's
// peer-confirmed teardown; when that proof cannot be obtained within the
// bounded grace the transport is closed and replaced once, with managed
// exclusions rebuilt for the replacement before another candidate is admitted.
type scanSSHLane struct {
	h      *Handlers
	server *models.Server
	// capability is the one scan-start observation, performed before the
	// Python-dependent exclusion resolution so a deployment host without a
	// usable Python helper still produces the diagnostic on every response.
	capability *scanner.HostCapabilityTracker

	mu      sync.Mutex
	closed  bool
	current *scanSSHGeneration
	active  *scanActiveCandidate
}

type scanSSHGeneration struct {
	id          int
	client      *ssh.Client
	raw         *gossh.Client
	gate        *ssh.SessionGate
	endpoint    netip.AddrPort
	excluded    []netip.Prefix
	unsupported []string
	closeOnce   sync.Once
}

func (g *scanSSHGeneration) close() {
	g.closeOnce.Do(func() {
		if g.client != nil {
			_ = g.client.Close()
		} else if g.raw != nil {
			_ = g.raw.Close()
		}
	})
}

type scanActiveCandidate struct {
	gen      *scanSSHGeneration
	prepared *ssh.PreparedSession
}

func newScanSSHLane(
	ctx context.Context,
	h *Handlers,
	server *models.Server,
	configuredProfile string,
	timeout time.Duration,
) (*scanSSHLane, *scanner.ScanReport, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	client, err := ssh.DialFromServer(dialCtx, server, h.db)
	cancel()
	if errors.Is(err, ssh.ErrProviderAbsent) {
		return nil, nil, err
	}
	if err != nil {
		return nil, scanReport(scanner.OutcomeUnavailable, "ssh_unavailable"), nil
	}
	raw := client.GetUnderlyingClient()
	if raw == nil {
		_ = client.Close()
		return nil, scanReport(scanner.OutcomeUnavailable, "ssh_unavailable"), nil
	}
	endpoint, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	gen := &scanSSHGeneration{id: 1, client: client, raw: raw, gate: ssh.NewSessionGate(1), endpoint: endpoint}
	lane := &scanSSHLane{h: h, server: server, current: gen}
	report, err := lane.establishScanStart(ctx, configuredProfile, timeout)
	if report != nil || err != nil {
		return nil, report, err
	}
	return lane, nil, nil
}

// establishScanStart performs the one bounded capability observation and
// resolves complete managed exclusions before any candidate is admitted. When
// an inconclusive preflight retires the initial transport generation, the
// permitted same-endpoint replacement rebuilds those exclusions once.
func (l *scanSSHLane) establishScanStart(
	ctx context.Context,
	configuredProfile string,
	timeout time.Duration,
) (*scanner.ScanReport, error) {
	gen := l.current
	probe, _ := l.deploymentProbe().(scanner.HostCapabilityProbe)
	l.capability = scanner.BeginHostCapabilityObservation(ctx, configuredProfile, timeout, probe)
	if err := l.resolveGenerationExclusions(ctx, gen); err != nil {
		if !gen.gate.Retired() || ctx.Err() != nil {
			gen.close()
			return l.managedInventoryFailureReport(), nil
		}
		if _, recoverErr := l.recoverGeneration(ctx, gen); recoverErr != nil {
			if errors.Is(recoverErr, ssh.ErrProviderAbsent) {
				return nil, recoverErr
			}
			return l.managedInventoryFailureReport(), nil
		}
	}
	return nil, nil
}

func (l *scanSSHLane) managedInventoryFailureReport() *scanner.ScanReport {
	report := scanReport(scanner.OutcomeFailed, "managed_inventory_unavailable")
	report.HostCapability = l.capability.Snapshot()
	return report
}

// resolveGenerationExclusions resolves the complete managed inventory view on
// one transport generation and records it before any candidate is admitted.
func (l *scanSSHLane) resolveGenerationExclusions(ctx context.Context, gen *scanSSHGeneration) error {
	excluded, unsupported, err := l.h.scanExclusions(ctx, gen.endpoint.Addr(), l.generationProbe(gen))
	if err != nil {
		return err
	}
	gen.excluded = excluded
	gen.unsupported = unsupported
	return nil
}

func (l *scanSSHLane) deploymentProbe() scanner.DeploymentProbe {
	probe := scanner.NewSSHDeploymentProbe(func(ctx context.Context, command, script string) (string, string, int, error) {
		return l.execCurrent(ctx, command, script)
	}).WithHostCommandRunner(func(ctx context.Context, command string) (string, string, int, error) {
		return l.runShellCurrent(ctx, command)
	})
	return scanLaneDeploymentProbe{probe: probe, lane: l}
}

// scanLaneDeploymentProbe binds the capability observation to the session
// generation the scan started on while keeping every probe call on the same
// lane exec path, login and PATH the measurement helper uses.
type scanLaneDeploymentProbe struct {
	probe *scanner.SSHDeploymentProbe
	lane  *scanSSHLane
}

func (p scanLaneDeploymentProbe) Resolve(ctx context.Context, domain string) (scanner.ResolveObservation, error) {
	return p.probe.Resolve(ctx, domain)
}

func (p scanLaneDeploymentProbe) Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration, profile string) (scanner.AddressMeasurement, error) {
	return p.probe.Measure(ctx, domain, address, timeout, profile)
}

func (p scanLaneDeploymentProbe) ObserveCapabilities(ctx context.Context) (scanner.HostCapabilityObservation, error) {
	observation, err := p.probe.ObserveCapabilities(ctx)
	observation.TransportGeneration = p.lane.currentGenerationLabel()
	return observation, err
}

func (l *scanSSHLane) currentGenerationLabel() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current == nil {
		return ""
	}
	return fmt.Sprint(l.current.id)
}

func (l *scanSSHLane) generationProbe(gen *scanSSHGeneration) scanner.DeploymentProbe {
	return scanner.NewSSHDeploymentProbe(func(ctx context.Context, command, script string) (string, string, int, error) {
		return l.runHelperOn(ctx, gen, command, script)
	}).WithHostCommandRunner(func(ctx context.Context, command string) (string, string, int, error) {
		return l.runShellOn(ctx, gen, command)
	})
}

func (l *scanSSHLane) runHelperOn(ctx context.Context, gen *scanSSHGeneration, command, script string) (string, string, int, error) {
	for attempt := 1; ; attempt++ {
		stdout, stderr, code, err := gen.gate.Run(ctx, gen.raw, command, strings.NewReader(script))
		if !shouldRetryDeploymentSession(err, attempt, ctx) {
			return stdout, stderr, code, err
		}
		if waitErr := deploymentSessionRetryWait(ctx, attempt); waitErr != nil {
			return "", "", -1, waitErr
		}
	}
}

func shouldRetryDeploymentSession(err error, attempt int, ctx context.Context) bool {
	return errors.Is(err, ssh.ErrSessionUnavailable) && attempt < deploymentSessionAttempts && ctx.Err() == nil
}

func deploymentSessionRetryWait(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(attempt) * deploymentSessionRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (l *scanSSHLane) runShellOn(ctx context.Context, gen *scanSSHGeneration, command string) (string, string, int, error) {
	if gen == nil {
		return "", "", -1, scanner.ErrDeploymentProbeUnavailable
	}
	return gen.gate.Run(ctx, gen.raw, command, nil)
}

func (l *scanSSHLane) execCurrent(ctx context.Context, command, script string) (string, string, int, error) {
	l.mu.Lock()
	active := l.active
	var (
		gen      *scanSSHGeneration
		prepared *ssh.PreparedSession
	)
	if active != nil {
		gen = active.gen
		if active.prepared != nil {
			prepared = active.prepared
			active.prepared = nil
		}
	} else {
		gen = l.current
	}
	l.mu.Unlock()
	if gen == nil {
		return "", "", -1, scanner.ErrDeploymentProbeUnavailable
	}
	var (
		stdout, stderr string
		code           int
		err            error
	)
	if prepared != nil {
		stdout, stderr, code, err = prepared.Run(ctx, command, strings.NewReader(script))
	} else {
		stdout, stderr, code, err = l.runHelperOn(ctx, gen, command, script)
	}
	if errors.Is(err, ssh.ErrSessionGateRetired) {
		if active != nil {
			return "", "", -1, ssh.ErrSessionUnavailable
		}
		return "", "", -1, fmt.Errorf("%w: deployment session transport retired", scanner.ErrDeploymentProbeUnavailable)
	}
	return stdout, stderr, code, err
}

func (l *scanSSHLane) runShellCurrent(ctx context.Context, command string) (string, string, int, error) {
	l.mu.Lock()
	active := l.active
	var gen *scanSSHGeneration
	if active != nil {
		gen = active.gen
	} else {
		gen = l.current
	}
	l.mu.Unlock()
	if gen == nil {
		return "", "", -1, scanner.ErrDeploymentProbeUnavailable
	}
	return l.runShellOn(ctx, gen, command)
}

func (l *scanSSHLane) admitCandidate(ctx context.Context) (scanner.CandidateAdmission, error) {
	gen, err := l.admittableGeneration(ctx)
	if err != nil {
		return scanner.CandidateAdmission{}, err
	}
	prepared, err := l.openAdmissionWithRetry(ctx, gen)
	if err == nil {
		return l.installAdmission(ctx, gen, prepared)
	}
	if !errors.Is(err, ssh.ErrSessionGateRetired) {
		return scanner.CandidateAdmission{}, classifyAdmissionOpenFailure(ctx, err)
	}
	replacement, recoverErr := l.recoverGeneration(ctx, gen)
	if recoverErr != nil {
		return scanner.CandidateAdmission{}, recoverErr
	}
	prepared, err = l.openAdmissionWithRetry(ctx, replacement)
	if err == nil {
		return l.installAdmission(ctx, replacement, prepared)
	}
	if errors.Is(err, ssh.ErrSessionGateRetired) {
		return scanner.CandidateAdmission{}, scanner.ErrDeploymentProbeUnavailable
	}
	return scanner.CandidateAdmission{}, classifyAdmissionOpenFailure(ctx, err)
}

func (l *scanSSHLane) admittableGeneration(ctx context.Context) (*scanSSHGeneration, error) {
	l.mu.Lock()
	gen := l.current
	closed := l.closed
	l.mu.Unlock()
	if closed || gen == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, scanner.ErrDeploymentProbeUnavailable
	}
	return gen, nil
}

func (l *scanSSHLane) installAdmission(ctx context.Context, gen *scanSSHGeneration, prepared *ssh.PreparedSession) (scanner.CandidateAdmission, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		prepared.CloseUnused()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return scanner.CandidateAdmission{}, ctxErr
		}
		return scanner.CandidateAdmission{}, scanner.ErrDeploymentProbeUnavailable
	}
	l.active = &scanActiveCandidate{gen: gen, prepared: prepared}
	excluded := append([]netip.Prefix(nil), gen.excluded...)
	unsupported := append([]string(nil), gen.unsupported...)
	l.mu.Unlock()
	release := func() { l.releaseCandidate(gen) }
	return scanner.CandidateAdmission{
		Release:             release,
		Excluded:            excluded,
		UnsupportedFamilies: unsupported,
		TransportGeneration: fmt.Sprint(gen.id),
	}, nil
}

func classifyAdmissionOpenFailure(ctx context.Context, err error) error {
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: deployment host session admission failed", scanner.ErrDeploymentProbeUnavailable)
}

func (l *scanSSHLane) openAdmissionWithRetry(ctx context.Context, gen *scanSSHGeneration) (*ssh.PreparedSession, error) {
	for attempt := 1; ; attempt++ {
		prepared, err := gen.gate.Open(ctx, gen.raw)
		if err == nil || !errors.Is(err, ssh.ErrSessionUnavailable) || attempt >= deploymentSessionAttempts || ctx.Err() != nil {
			return prepared, err
		}
		timer := time.NewTimer(time.Duration(attempt) * deploymentSessionRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (l *scanSSHLane) releaseCandidate(gen *scanSSHGeneration) {
	l.mu.Lock()
	active := l.active
	var unused *ssh.PreparedSession
	if active != nil && active.gen == gen {
		unused = active.prepared
		l.active = nil
	}
	l.mu.Unlock()
	if unused != nil {
		unused.CloseUnused()
	}
}

func (l *scanSSHLane) recoverGeneration(ctx context.Context, old *scanSSHGeneration) (*scanSSHGeneration, error) {
	// Permanently retire and close the uncertain transport first; closing it
	// also interrupts any blocked open/start/wait/retirement write.
	old.gate.Retire()
	old.close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := l.requireProviderPresent(ctx); err != nil {
		return nil, err
	}
	if old.id > 1 {
		return nil, scanner.ErrDeploymentProbeUnavailable
	}
	replacement, err := l.dialReplacement(ctx, old)
	if err != nil {
		return nil, err
	}
	if err := l.applyReplacementExclusions(ctx, replacement); err != nil {
		replacement.close()
		return nil, err
	}
	return l.installReplacement(ctx, replacement)
}

func (l *scanSSHLane) requireProviderPresent(ctx context.Context) error {
	absent, err := l.h.db.IsServerProviderAbsent(ctx, l.server.ID)
	if err != nil {
		return fmt.Errorf("%w: provider observation unavailable", scanner.ErrDeploymentProbeUnavailable)
	}
	if absent {
		return ssh.ErrProviderAbsent
	}
	return nil
}

func (l *scanSSHLane) dialReplacement(ctx context.Context, old *scanSSHGeneration) (*scanSSHGeneration, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	client, err := ssh.DialFromServer(dialCtx, l.server, l.h.db)
	cancel()
	if err != nil {
		if errors.Is(err, ssh.ErrProviderAbsent) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: recovery connection failed", scanner.ErrDeploymentProbeUnavailable)
	}
	replacement, err := l.replacementTransport(ctx, client, old)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return replacement, nil
}

func (l *scanSSHLane) replacementTransport(ctx context.Context, client *ssh.Client, old *scanSSHGeneration) (*scanSSHGeneration, error) {
	raw := client.GetUnderlyingClient()
	if raw == nil {
		_ = client.Close()
		if absent, _ := l.h.db.IsServerProviderAbsent(ctx, l.server.ID); absent {
			return nil, ssh.ErrProviderAbsent
		}
		return nil, fmt.Errorf("%w: recovery transport unavailable", scanner.ErrDeploymentProbeUnavailable)
	}
	endpoint, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil {
		return nil, fmt.Errorf("%w: recovery endpoint invalid", scanner.ErrDeploymentProbeUnavailable)
	}
	if endpoint != old.endpoint {
		return nil, fmt.Errorf("%w: recovery endpoint identity changed", scanner.ErrDeploymentProbeUnavailable)
	}
	return &scanSSHGeneration{
		id: old.id + 1, client: client, raw: raw, gate: ssh.NewSessionGate(1), endpoint: endpoint,
	}, nil
}

func (l *scanSSHLane) applyReplacementExclusions(ctx context.Context, replacement *scanSSHGeneration) error {
	if err := l.resolveGenerationExclusions(ctx, replacement); err != nil {
		if errors.Is(err, ssh.ErrProviderAbsent) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: recovery managed inventory unavailable", scanner.ErrDeploymentProbeUnavailable)
	}
	return nil
}

func (l *scanSSHLane) installReplacement(ctx context.Context, replacement *scanSSHGeneration) (*scanSSHGeneration, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		replacement.close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, scanner.ErrDeploymentProbeUnavailable
	}
	l.current = replacement
	l.mu.Unlock()
	l.capability.FenceTransportGeneration(fmt.Sprint(replacement.id))
	return replacement, nil
}

func (l *scanSSHLane) close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	gen := l.current
	l.mu.Unlock()
	if gen != nil {
		gen.close()
	}
}
