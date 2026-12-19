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

// FamilyStatus is the deployment resolver's classification for one address
// family of a completed resolve observation.
type FamilyStatus string

const (
	// FamilyStatusAnswers is a complete, valid, nonempty address set for the
	// family. Every address of that family is present in Addresses.
	FamilyStatusAnswers FamilyStatus = "answers"
	// FamilyStatusNoData is a terminal negative answer for this exact absolute
	// hostname and family in the deployment resolver view.
	FamilyStatusNoData FamilyStatus = "no_data"
	// FamilyStatusUnsupported names an explicit socket-family incapability.
	// It makes no DNS claim and admits no candidate dial of that family.
	FamilyStatusUnsupported FamilyStatus = "unsupported"
	// FamilyStatusUnknown is an empty or ambiguous resolver result with no
	// terminal proof. It is never accepted as absence.
	FamilyStatusUnknown FamilyStatus = "unknown"
	// FamilyStatusError is a failed query or unrelated socket error. It is
	// never accepted as absence or incapability.
	FamilyStatusError FamilyStatus = "error"
)

// Valid reports whether status is one of the five defined family statuses.
func (s FamilyStatus) Valid() bool {
	switch s {
	case FamilyStatusAnswers, FamilyStatusNoData, FamilyStatusUnsupported, FamilyStatusUnknown, FamilyStatusError:
		return true
	default:
		return false
	}
}

// ResolveObservation is the deployment host's resolver answer for one
// candidate. Both family statuses are mandatory in a wire observation; only
// answers carries addresses, and each family's addresses belong to a family
// whose status is answers.
type ResolveObservation struct {
	Addresses  []netip.Addr
	IPv4Status FamilyStatus
	IPv6Status FamilyStatus
}

// StatusFor returns the status recorded for one address family.
func (o ResolveObservation) StatusFor(family string) FamilyStatus {
	if family == "ipv4" {
		return o.IPv4Status
	}
	if family == "ipv6" {
		return o.IPv6Status
	}
	return ""
}

// UnsupportedFamilies derives the presentation list from the per-family
// statuses; it is never a second wire claim.
func (o ResolveObservation) UnsupportedFamilies() []string {
	var families []string
	if o.IPv4Status == FamilyStatusUnsupported {
		families = append(families, "ipv4")
	}
	if o.IPv6Status == FamilyStatusUnsupported {
		families = append(families, "ipv6")
	}
	return families
}

// UnresolvedFamilies names families whose lookup produced no terminal answer
// and therefore could widen the resolved destination.
func (o ResolveObservation) UnresolvedFamilies() []string {
	var families []string
	for _, entry := range []struct {
		name   string
		status FamilyStatus
	}{{"ipv4", o.IPv4Status}, {"ipv6", o.IPv6Status}} {
		if entry.status == FamilyStatusUnknown || entry.status == FamilyStatusError || !entry.status.Valid() {
			families = append(families, entry.name)
		}
	}
	return families
}

// Validate enforces the observation invariants shared by the wire decoder and
// programmatic callers: both statuses are defined, addresses are canonical,
// unique and capped, and only a family whose status is answers carries any.
func (o ResolveObservation) Validate() error {
	if err := o.validateStatuses(); err != nil {
		return err
	}
	counts, err := o.addressCounts()
	if err != nil {
		return err
	}
	return o.validateAnswerPresence(counts)
}

func (o ResolveObservation) validateStatuses() error {
	if !o.IPv4Status.Valid() || !o.IPv6Status.Valid() {
		return errors.New("deployment resolve observation has missing or unknown family status")
	}
	return nil
}

func (o ResolveObservation) addressCounts() (map[string]int, error) {
	if len(o.Addresses) > maxDNSAnswers {
		return nil, errors.New("deployment resolve observation exceeds answer cap")
	}
	seen := make(map[netip.Addr]struct{}, len(o.Addresses))
	counts := map[string]int{}
	for _, address := range o.Addresses {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
			return nil, errors.New("deployment resolve observation has invalid address")
		}
		if _, duplicate := seen[address]; duplicate {
			return nil, errors.New("deployment resolve observation repeats an address")
		}
		seen[address] = struct{}{}
		family := addressFamilyLabel(address)
		if o.StatusFor(family) != FamilyStatusAnswers {
			return nil, errors.New("deployment resolve observation carries addresses for a non-answers family")
		}
		counts[family]++
	}
	return counts, nil
}

func (o ResolveObservation) validateAnswerPresence(counts map[string]int) error {
	for _, entry := range []struct {
		name   string
		status FamilyStatus
	}{{"ipv4", o.IPv4Status}, {"ipv6", o.IPv6Status}} {
		if entry.status == FamilyStatusAnswers && counts[entry.name] == 0 {
			return errors.New("deployment resolve observation answers family carries no address")
		}
	}
	return nil
}

// AddressMeasurement is one native server-side observation for an address.
// ConnectMS and TLSMS are separate observations and are absent when that step
// did not complete. MeasuredAt is the deployment host's own observation time.
// Failure is the helper's validated failure token for this observation (for
// example cert_verification_failed), absent when measurement succeeded, so an
// affirmative rejection survives aggregation as data.
type AddressMeasurement struct {
	Address             string    `json:"address"`
	Family              string    `json:"family"`
	Origin              string    `json:"origin"`
	MeasuredAt          time.Time `json:"measured_at,omitzero"`
	Status              string    `json:"status"`
	Failure             string    `json:"failure,omitempty"`
	ConnectMS           *int64    `json:"connect_ms,omitempty"`
	TLSMS               *int64    `json:"tls_ms,omitempty"`
	TLS13               bool      `json:"tls13"`
	Curve               string    `json:"curve,omitempty"`
	X25519              bool      `json:"x25519"`
	ALPN                string    `json:"alpn,omitempty"`
	ALPNH2              bool      `json:"alpn_h2"`
	NegotiationMeasured bool      `json:"negotiation_measured"`
	CertValid           bool      `json:"cert_valid"`
	// CertFailureKind splits an affirmative certificate rejection into the
	// verifier's hostname, untrusted-chain or expired reason where the host
	// stack reports one; absent when it reported no recognizable kind.
	CertFailureKind string `json:"cert_failure_kind,omitempty"`
	// CertChainBytes is the presented certificate chain's DER length (what
	// the peer sent), absent when the stack could not measure it. It is a
	// lower-bound proxy for the profile's mirrored handshake budget, never a
	// measurement of the full flight.
	CertChainBytes *int  `json:"cert_chain_bytes,omitempty"`
	PQCapable      *bool `json:"pq_capable,omitempty"`
	// GroupUnobserved records a completed negotiation whose accepted group
	// the measuring stack could not name; it is not a negative X25519 claim.
	GroupUnobserved   bool   `json:"group_unobserved,omitempty"`
	CurveInconclusive bool   `json:"curve_inconclusive,omitempty"`
	Attempts          int    `json:"attempts,omitempty"`
	Reason            string `json:"reason,omitempty"`
	// UnissuedInterruption marks an interruption marker appended before any
	// Measure call was issued (pre-measure cancellation or deadline). Such a
	// marker is carried only for the partial diagnostic row: it never enters
	// the observed reliability denominator or the probe-attempt counter.
	UnissuedInterruption bool `json:"-"`
}

// DeploymentProbe performs bounded DNS and TLS observations inside the
// deployment environment over the existing trusted SSH execution path.
type DeploymentProbe interface {
	Resolve(ctx context.Context, domain string) (ResolveObservation, error)
	// Measure handshakes with one admitted address under the named engine
	// profile. The profile decides the probe's hello shape and is recorded in
	// the resulting evidence; an empty profile means the default profile, and
	// an unknown profile is refused rather than approximated.
	Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration, profile string) (AddressMeasurement, error)
}

// DeploymentExecFunc runs one bounded helper command on the deployment host
// with the helper source delivered on standard input.
type DeploymentExecFunc func(ctx context.Context, command, script string) (stdout, stderr string, exitCode int, err error)

// DeploymentCommandFunc runs one bounded shell command on the deployment host
// over the same scan-owned transport. It is used only to confirm a terminal
// per-family negative answer with the deployment host's own DNS utility.
type DeploymentCommandFunc func(ctx context.Context, command string) (stdout, stderr string, exitCode int, err error)

// SSHDeploymentProbe runs the bounded deployment-host helper through SSH exec.
type SSHDeploymentProbe struct {
	exec    DeploymentExecFunc
	runHost DeploymentCommandFunc
}

// NewSSHDeploymentProbe builds the one bounded server-side measurement path.
func NewSSHDeploymentProbe(exec DeploymentExecFunc) *SSHDeploymentProbe {
	return &SSHDeploymentProbe{exec: exec}
}

// WithHostCommandRunner supplies the bounded command runner used to confirm a
// per-family terminal negative answer with the deployment resolver view.
func (p *SSHDeploymentProbe) WithHostCommandRunner(run DeploymentCommandFunc) *SSHDeploymentProbe {
	if p != nil {
		p.runHost = run
	}
	return p
}

type deploymentHostRunner struct {
	run DeploymentCommandFunc
}

func (r deploymentHostRunner) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return r.run(ctx, cmd)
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
	observation, err := parseResolveReply(raw)
	if err != nil {
		return ResolveObservation{}, err
	}
	if err := p.confirmUnknownFamilies(ctx, domain, &observation); err != nil {
		return ResolveObservation{}, err
	}
	return observation, nil
}

// confirmUnknownFamilies proves a terminal negative answer for a family the
// helper could not classify by querying the same deployment host resolver
// view with the existing per-family parser. A family that stays unproven
// remains unknown so callers refuse it rather than treating it as empty.
func (p *SSHDeploymentProbe) confirmUnknownFamilies(ctx context.Context, domain string, observation *ResolveObservation) error {
	if p.runHost == nil {
		return nil
	}
	runner := deploymentHostRunner{run: p.runHost}
	for _, entry := range []struct {
		label  addressFamily
		status *FamilyStatus
	}{{addressFamilyV4, &observation.IPv4Status}, {addressFamilyV6, &observation.IPv6Status}} {
		if *entry.status != FamilyStatusUnknown {
			continue
		}
		if err := p.confirmFamilyTerminalNegative(ctx, runner, domain, entry.label, entry.status); err != nil {
			return err
		}
	}
	return nil
}

func (p *SSHDeploymentProbe) confirmFamilyTerminalNegative(ctx context.Context, runner hostCommandRunner, domain string, label addressFamily, status *FamilyStatus) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tool, err := detectHostResolverTool(ctx, runner)
	if err != nil {
		return confirmationContextError(ctx)
	}
	ips, err := lookupAddressFamilyOnHost(ctx, runner, tool, domain, label)
	if err != nil {
		return confirmationContextError(ctx)
	}
	if len(ips) == 0 {
		*status = FamilyStatusNoData
	}
	return nil
}

func confirmationContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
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
// DNS change between resolution and connect cannot redirect the probe. The
// engine profile selects the probe's hello shape and is refused when unknown.
func (p *SSHDeploymentProbe) Measure(ctx context.Context, domain string, address netip.Addr, timeout time.Duration, profile string) (AddressMeasurement, error) {
	if !address.IsValid() || address.Zone() != "" {
		return AddressMeasurement{}, fmt.Errorf("%w: measurement requires a zone-free numeric address", ErrDeploymentProbeUnavailable)
	}
	resolvedProfile, ok := normalizeEngineProfile(profile)
	if !ok {
		return AddressMeasurement{}, fmt.Errorf("%w: unsupported engine profile", ErrDeploymentProbeUnavailable)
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
	raw, err := p.run(ctx, "measure", domain, address.String(), "443", resolvedProfile, strconv.FormatInt(timeoutMS, 10))
	if err != nil {
		return AddressMeasurement{}, err
	}
	return parseMeasureReply(raw, address)
}
