package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

const (
	// ScopeDeploymentHost is the measurement origin of a scan whose DNS and
	// TLS observations were made inside the deployment environment.
	ScopeDeploymentHost = "deployment_host_native"
	// OriginDeploymentHost labels each per-address observation as native
	// server-side evidence, never a tunneled panel total.
	OriginDeploymentHost = "deployment_host"
	// maxMeasuredAddresses bounds how many resolved addresses one candidate
	// tests. Every resolved address is validated before any measurement starts.
	maxMeasuredAddresses     = 4
	maxDeploymentOutputBytes = 64 * 1024
	defaultMeasureTimeoutMS  = 5000
)

// ErrDeploymentProbeUnavailable reports that the bounded server-side
// validation path could not produce an observation. Callers must report this
// explicitly instead of substituting a panel-side measurement.
var ErrDeploymentProbeUnavailable = errors.New("deployment-host measurement unavailable")

// ResolveObservation is the deployment host's resolver answer for one
// candidate, including families the host reports it cannot handle.
type ResolveObservation struct {
	Addresses           []netip.Addr
	UnsupportedFamilies []string
}

// AddressMeasurement is one native server-side observation for an address.
// ConnectMS and TLSMS are separate observations and are absent when that step
// did not complete. MeasuredAt is the deployment host's own observation time.
type AddressMeasurement struct {
	Address             string    `json:"address"`
	Family              string    `json:"family"`
	Origin              string    `json:"origin"`
	MeasuredAt          time.Time `json:"measured_at,omitzero"`
	Status              string    `json:"status"`
	ConnectMS           *int64    `json:"connect_ms,omitempty"`
	TLSMS               *int64    `json:"tls_ms,omitempty"`
	TLS13               bool      `json:"tls13"`
	Curve               string    `json:"curve,omitempty"`
	X25519              bool      `json:"x25519"`
	ALPN                string    `json:"alpn,omitempty"`
	ALPNH2              bool      `json:"alpn_h2"`
	NegotiationMeasured bool      `json:"negotiation_measured"`
	CertValid           bool      `json:"cert_valid"`
	CurveInconclusive   bool      `json:"curve_inconclusive,omitempty"`
	Attempts            int       `json:"attempts,omitempty"`
	Reason              string    `json:"reason,omitempty"`
}

// DeploymentProbe performs bounded DNS and TLS observations inside the
// deployment environment over the existing trusted SSH execution path.
type DeploymentProbe interface {
	Resolve(ctx context.Context, domain string) (ResolveObservation, error)
	Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration) (AddressMeasurement, error)
}

// DeploymentExecFunc runs one bounded helper command on the deployment host
// with the helper source delivered on standard input.
type DeploymentExecFunc func(ctx context.Context, command, script string) (stdout, stderr string, exitCode int, err error)

// SSHDeploymentProbe runs the bounded deployment-host helper through SSH exec.
type SSHDeploymentProbe struct {
	exec DeploymentExecFunc
}

// NewSSHDeploymentProbe builds the one bounded server-side measurement path.
func NewSSHDeploymentProbe(exec DeploymentExecFunc) *SSHDeploymentProbe {
	return &SSHDeploymentProbe{exec: exec}
}

// deploymentCommand builds the fixed helper invocation. Every argument is
// escaped as one shell argument; the helper source itself arrives on stdin.
func deploymentCommand(mode string, args ...string) string {
	parts := make([]string, 0, 3+len(args))
	parts = append(parts, "python3", "-", mode)
	for _, arg := range args {
		parts = append(parts, ssh.EscapeShellArg(arg))
	}
	return strings.Join(parts, " ")
}

func classifyDeploymentExecFailure(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ssh.ErrSessionUnavailable) {
		return err
	}
	return fmt.Errorf("%w: deployment host execution failed", ErrDeploymentProbeUnavailable)
}

func validateDeploymentOutput(stdout string, code int) ([]byte, error) {
	if code != 0 {
		return nil, fmt.Errorf("%w: deployment helper exited %d", ErrDeploymentProbeUnavailable, code)
	}
	if len(stdout) == 0 || len(stdout) > maxDeploymentOutputBytes {
		return nil, fmt.Errorf("%w: deployment helper output out of bounds", ErrDeploymentProbeUnavailable)
	}
	return []byte(stdout), nil
}

func (p *SSHDeploymentProbe) run(ctx context.Context, mode string, args ...string) ([]byte, error) {
	if p == nil || p.exec == nil {
		return nil, fmt.Errorf("%w: no deployment host execution path", ErrDeploymentProbeUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stdout, _, code, err := p.exec(ctx, deploymentCommand(mode, args...), deploymentProbeSource)
	if err != nil {
		return nil, classifyDeploymentExecFailure(ctx, err)
	}
	return validateDeploymentOutput(stdout, code)
}

// Resolve asks the deployment host's resolver for the candidate's addresses.
func (p *SSHDeploymentProbe) Resolve(ctx context.Context, domain string) (ResolveObservation, error) {
	raw, err := p.run(ctx, "resolve", domain, strconv.FormatInt(resolveTimeoutMS(ctx), 10))
	if err != nil {
		return ResolveObservation{}, err
	}
	return parseResolveReply(raw)
}

func resolveTimeoutMS(ctx context.Context) int64 {
	timeoutMS := int64(defaultMeasureTimeoutMS)
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline).Milliseconds(); remaining < timeoutMS {
			timeoutMS = remaining
		}
	}
	if timeoutMS > MaxTimeoutSec*1000 {
		timeoutMS = MaxTimeoutSec * 1000
	}
	if timeoutMS < 1 {
		timeoutMS = 1
	}
	return timeoutMS
}

// Measure asks the deployment host to connect and handshake with one already
// validated numeric address. The address is never passed as a hostname, so a
// DNS change between resolution and connect cannot redirect the probe.
func (p *SSHDeploymentProbe) Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration) (AddressMeasurement, error) {
	if !address.IsValid() || address.Zone() != "" {
		return AddressMeasurement{}, fmt.Errorf("%w: measurement requires a zone-free numeric address", ErrDeploymentProbeUnavailable)
	}
	timeoutMS := timeout.Milliseconds()
	if timeout > 0 && timeoutMS < 1 {
		timeoutMS = 1
	}
	if timeoutMS <= 0 {
		timeoutMS = defaultMeasureTimeoutMS
	}
	if timeoutMS > MaxTimeoutSec*1000 {
		timeoutMS = MaxTimeoutSec * 1000
	}
	raw, err := p.run(ctx, "measure", domain, address.String(), "443", strconv.FormatInt(timeoutMS, 10))
	if err != nil {
		return AddressMeasurement{}, err
	}
	return parseMeasureReply(raw, address)
}
