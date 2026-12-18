package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// hybridOfferCurves is the profile-shaped modern_pq hello: the hybrid group
// first with the classical X25519 fallback. A target that only speaks X25519
// still completes the handshake through the fallback, so a classical result
// stays compatible even when the hybrid offer was sent.
func hybridOfferCurves() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
}

// hostHybridOfferSupported reports whether this host TLS stack can actually
// put the hybrid group on the wire. CurvePreferences silently drops a group
// the stack does not implement, so a "hybrid" attempt would then be an
// ordinary classical hello and proves nothing about the profile shape. The
// value is a variable so a test can simulate a host stack without the group.
var hostHybridOfferSupported = sync.OnceValue(detectHybridOfferSupport)

// detectHybridOfferSupport asks the real TLS client stack which groups it puts
// in a ClientHello for the hybrid offer, through an in-memory pipe with no
// network and no certificate exchange.
func detectHybridOfferSupport() bool {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	seen := make(chan []tls.CurveID, 1)
	server := tls.Server(serverConn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seen <- hello.SupportedCurves
			return nil, errors.New("hybrid offer probe complete")
		},
	})
	client := tls.Client(clientConn, &tls.Config{
		ServerName:       "hybrid-offer-probe.invalid",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: hybridOfferCurves(),
	})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = server.Handshake()
	}()
	_ = client.Handshake()
	<-serverDone
	select {
	case curves := <-seen:
		for _, curve := range curves {
			if curve == tls.X25519MLKEM768 {
				return true
			}
		}
	default:
	}
	return false
}

// ProbeOptions configures the TLS probe behavior.
type ProbeOptions struct {
	Timeout     time.Duration
	RootCAs     *x509.CertPool
	Dialer      *net.Dialer
	TargetIP    net.IP
	Port        int
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// EngineProfile selects the key-exchange groups and hello shape the probe
	// offers: the classical X25519 gate for both profiles, plus one bounded
	// hybrid-offering hello for modern_pq. An empty profile means the default
	// (legacy) profile; an unknown profile is refused.
	EngineProfile string
}

// ProbeResult contains TLS handshake, curve, and ALPN verification details.
//
// Attempts counts the TCP dial/TLS handshake attempts actually performed for
// this probe, including the bounded attribution attempts after a failed
// handshake. Negotiated records whether a TLS handshake completed: only then
// are TLS13, X25519, ALPN and the handshake duration observations rather than
// zero values. Failure uses the same closed vocabulary a deployment-host
// measurement reports, and is absent on a compatible observation.
type ProbeResult struct {
	Domain     string        `json:"domain"`
	RTT        time.Duration `json:"rtt"`
	RTTMS      int64         `json:"rtt_ms"`
	TLS13      bool          `json:"tls13"`
	Curve      string        `json:"curve,omitempty"`
	X25519     bool          `json:"x25519"`
	ALPN       string        `json:"alpn"`
	CertValid  bool          `json:"cert_valid"`
	Issuer     string        `json:"issuer,omitempty"`
	Error      string        `json:"error,omitempty"`
	Attempts   int           `json:"attempts,omitempty"`
	Negotiated bool          `json:"negotiated,omitempty"`
	Failure    string        `json:"failure,omitempty"`
	// CertFailureKind splits an affirmative certificate rejection where the
	// verifier reported a reason this package classifies.
	CertFailureKind string `json:"cert_failure_kind,omitempty"`
	// CertChainBytes is the presented certificate chain's DER length, absent
	// when the handshake presented no certificate.
	CertChainBytes *int `json:"cert_chain_bytes,omitempty"`
	// PQCapable records whether a hybrid-offering probe negotiated the
	// post-quantum group; it is descriptive evidence, never a gate. It is
	// absent when the probe never offered the hybrid group.
	PQCapable *bool `json:"pq_capable,omitempty"`
	// CurveIncompatible is a conclusive rejection measured by a completed
	// negotiation: the peer selected a group the profile cannot mirror,
	// including when an X25519-only offer failed and a P-256-restricted
	// attribution handshake completed. A peer alert alone never proves curve
	// incompatibility because its meaning is generic; those outcomes are
	// reported as CurveInconclusive instead.
	CurveIncompatible bool `json:"curve_incompatible,omitempty"`
	// CurveInconclusive means a completed negotiation observed that X25519 was
	// not negotiated but the bounded attribution could not decide the cause.
	// Negotiated remains true for the completed observation.
	CurveInconclusive bool `json:"curve_inconclusive,omitempty"`
	cause             error
	handshakeErr      error
}

// probeAttempt is one dial-and-handshake attempt's raw observation.
type probeAttempt struct {
	negotiated   bool
	rtt          time.Duration
	state        tls.ConnectionState
	dialErr      error
	handshakeErr error
}

// probeExchange is the endpoint and dial configuration one probe uses.
type probeExchange struct {
	targetAddr string
	serverName string
	timeout    time.Duration
	dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	rootCAs    *x509.CertPool
}

func newProbeExchange(domain string, opts ProbeOptions) probeExchange {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: timeout}
	}
	portStr := "443"
	if opts.Port > 0 {
		portStr = strconv.Itoa(opts.Port)
	}
	targetAddr := net.JoinHostPort(domain, portStr)
	serverName := domain
	if len(opts.TargetIP) > 0 {
		targetAddr = net.JoinHostPort(opts.TargetIP.String(), portStr)
		if h, _, err := net.SplitHostPort(domain); err == nil {
			serverName = h
		}
	} else if h, p, err := net.SplitHostPort(domain); err == nil {
		targetAddr = net.JoinHostPort(h, p)
		serverName = h
	}
	dial := dialer.DialContext
	if opts.DialContext != nil {
		dial = opts.DialContext
	}
	return probeExchange{targetAddr: targetAddr, serverName: serverName, timeout: timeout, dial: dial, rootCAs: opts.RootCAs}
}

func (e probeExchange) attempt(ctx context.Context, prefs []tls.CurveID, minVersion uint16) probeAttempt {
	start := time.Now()
	rawConn, err := e.dial(ctx, "tcp", e.targetAddr)
	if err != nil {
		return probeAttempt{dialErr: err}
	}
	defer func() {
		_ = rawConn.Close()
	}()
	// #nosec G402 -- MinVersion is the probe's gate minimum (TLS 1.3) or the
	// single bounded TLS 1.2 attribution attempt that runs only after a TLS 1.3
	// handshake failed.
	tlsCfg := &tls.Config{
		ServerName:       e.serverName,
		MinVersion:       minVersion,
		CurvePreferences: prefs,
		NextProtos:       []string{"h2", "http/1.1"},
		RootCAs:          e.rootCAs,
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return probeAttempt{handshakeErr: err, rtt: time.Since(start)}
	}
	return probeAttempt{negotiated: true, rtt: time.Since(start), state: tlsConn.ConnectionState()}
}

// ProbeTLSH2 performs a TLS handshake with profile-aware key-exchange
// inspection asserting TLS 1.3 and ALPN "h2" negotiation.
//
// When opts.TargetIP is specified, the probe connects directly to
// net.JoinHostPort(candIP.String(), "443") while setting tls.Config.ServerName
// to domain, so the handshake probes the exact admitted address rather than
// re-resolving the name.
//
// The gate offers the classical X25519 group both profiles accept. For
// modern_pq the deciding handshake is a second, profile-shaped hello offering
// the hybrid group with the X25519 fallback; only when the host stack can
// actually send that group does the attempt prove the profile shape. A generic
// peer alert is never attributed on its own: one bounded TLS 1.2-allowed
// attempt distinguishes a target that negotiates TLS 1.2, and one bounded
// P-256-restricted attempt distinguishes a P-256-only target.
func ProbeTLSH2(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
	profile, ok := normalizeEngineProfile(opts.EngineProfile)
	if !ok {
		return ProbeResult{Domain: domain, Error: "unsupported engine profile", Failure: "tls_unavailable", Attempts: 1}
	}
	exchange := newProbeExchange(domain, opts)
	candCtx, cancel := context.WithTimeout(ctx, exchange.timeout)
	defer cancel()

	attempts := 1
	gate := exchange.attempt(candCtx, []tls.CurveID{tls.X25519}, tls.VersionTLS13)
	if gate.dialErr != nil {
		return probeDialFailure(domain, gate, attempts)
	}
	if !gate.negotiated {
		return probeUnattributedFailure(candCtx, domain, exchange, profile, gate, attempts)
	}
	return probeWithProfileHello(candCtx, domain, exchange, profile, gate, attempts)
}

// probeWithProfileHello classifies a completed classical gate handshake. The
// legacy profile is decided by that gate. modern_pq is decided by the
// profile-shaped hybrid-offer handshake that follows it: the gate is only a
// precondition, so the deciding attempt's TLS version, curve, ALPN and chain
// are the recorded evidence. A completed gate's ALPN selection is never the
// modern verdict, because a peer may select ALPN per ClientHello. A completed
// TLS 1.2 or curve rejection is still settled by the classical offer itself.
func probeWithProfileHello(ctx context.Context, domain string, exchange probeExchange, profile string, gate probeAttempt, attempts int) ProbeResult {
	result := probeNegotiatedResult(domain, profile, gate, attempts)
	if profile != EngineProfileModernPQ {
		return result
	}
	if result.Failure != "" && result.Failure != "alpn_mismatch" {
		return result
	}
	return probeModernProfileHello(ctx, domain, exchange, attempts)
}

// probeModernProfileHello performs the bounded deciding handshake for
// modern_pq. An alert, reset or timeout on this attempt is transport
// evidence, never a protocol rejection: its meaning is generic. A certificate
// verification error is classified by the verifier, and a completed
// negotiation is judged on its own ALPN, version, curve and chain.
func probeModernProfileHello(ctx context.Context, domain string, exchange probeExchange, attempts int) ProbeResult {
	if !hostHybridOfferSupported() {
		// Without the hybrid group on the wire the profile-shaped offer was
		// never established: the result is unknown capability, not a
		// compatible observation. Only the descriptive PQ bit may be absent.
		return ProbeResult{
			Domain:   domain,
			Error:    "host TLS stack cannot offer the hybrid key-exchange group required by modern_pq",
			Failure:  "tls_unavailable",
			Attempts: attempts,
		}
	}
	attempts++
	hybrid := exchange.attempt(ctx, hybridOfferCurves(), tls.VersionTLS13)
	if hybrid.dialErr != nil {
		return probeDialFailure(domain, hybrid, attempts)
	}
	if !hybrid.negotiated {
		return probeHandshakeFailure(ctx, domain, hybrid, attempts)
	}
	result := probeNegotiatedResult(domain, EngineProfileModernPQ, hybrid, attempts)
	pqCapable := hybrid.state.CurveID == tls.X25519MLKEM768
	result.PQCapable = &pqCapable
	return result
}

// probeDialFailure reports an observation that never reached a handshake.
func probeDialFailure(domain string, attempt probeAttempt, attempts int) ProbeResult {
	failure := "connect_failed"
	if errors.Is(attempt.dialErr, context.DeadlineExceeded) {
		failure = "connect_timeout"
	}
	return ProbeResult{
		Domain:   domain,
		Error:    fmt.Sprintf("tcp dial failed: %v", attempt.dialErr),
		Failure:  failure,
		cause:    attempt.dialErr,
		Attempts: attempts,
	}
}

// probeHandshakeFailure maps a handshake that did not complete to the shared
// failure vocabulary: an affirmative certificate rejection, a handshake
// timeout, or an unattributed generic failure. A deadline this probe enforces
// by closing the connection makes the socket error unreliable, so the timeout
// is classified from the probe context and the underlying error stays detail.
func probeHandshakeFailure(ctx context.Context, domain string, attempt probeAttempt, attempts int) ProbeResult {
	failure := "tls_handshake_failed"
	kind := ""
	if classified, ok := classifyCertificateFailure(attempt.handshakeErr); ok {
		failure = "cert_verification_failed"
		kind = classified
	} else if errors.Is(attempt.handshakeErr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		failure = "tls_timeout"
	}
	return ProbeResult{
		Domain:          domain,
		RTT:             attempt.rtt,
		RTTMS:           attempt.rtt.Milliseconds(),
		Error:           fmt.Sprintf("tls handshake failed: %v", attempt.handshakeErr),
		Attempts:        attempts,
		Failure:         failure,
		CertFailureKind: kind,
		handshakeErr:    attempt.handshakeErr,
	}
}

// probeUnattributedFailure handles a first handshake that exchanged nothing. A
// certificate rejection or a timeout is reported as observed; a generic alert
// is attributed by one bounded TLS 1.2-allowed attempt (a TLS 1.2-max target)
// and then one bounded P-256-restricted attempt (a P-256-only target).
// Whatever neither attempt attributes stays an unattributed transport
// failure, never a rejection.
func probeUnattributedFailure(ctx context.Context, domain string, exchange probeExchange, profile string, first probeAttempt, attempts int) ProbeResult {
	firstFailure := probeHandshakeFailure(ctx, domain, first, attempts)
	if firstFailure.Failure != "tls_handshake_failed" {
		return firstFailure
	}
	relaxedAttempts := attempts + 1
	relaxed := exchange.attempt(ctx, []tls.CurveID{tls.X25519}, tls.VersionTLS12)
	if relaxed.dialErr != nil {
		return probeDialFailure(domain, relaxed, relaxedAttempts)
	}
	if relaxed.negotiated {
		return probeWithProfileHello(ctx, domain, exchange, profile, relaxed, relaxedAttempts)
	}
	relaxedFailure := probeHandshakeFailure(ctx, domain, relaxed, relaxedAttempts)
	if relaxedFailure.Failure != "tls_handshake_failed" {
		return relaxedFailure
	}
	p256Attempts := relaxedAttempts + 1
	p256 := exchange.attempt(ctx, []tls.CurveID{tls.CurveP256}, tls.VersionTLS13)
	if p256.dialErr != nil {
		return probeDialFailure(domain, p256, p256Attempts)
	}
	if p256.negotiated {
		return probeNegotiatedResult(domain, profile, p256, p256Attempts)
	}
	return probeHandshakeFailure(ctx, domain, p256, p256Attempts)
}

// probeNegotiatedResult classifies a completed handshake: TLS version first,
// then the key-exchange group the profile can mirror, then ALPN "h2".
func probeNegotiatedResult(domain, profile string, attempt probeAttempt, attempts int) ProbeResult {
	cs := attempt.state
	group := cs.CurveID
	result := ProbeResult{
		Domain:         domain,
		RTT:            attempt.rtt,
		RTTMS:          attempt.rtt.Milliseconds(),
		TLS13:          cs.Version == tls.VersionTLS13,
		Curve:          curveName(group),
		X25519:         group == tls.X25519,
		ALPN:           cs.NegotiatedProtocol,
		Attempts:       attempts,
		Negotiated:     true,
		CertChainBytes: certificateChainBytes(cs.PeerCertificates),
	}
	if cs.Version != tls.VersionTLS13 {
		result.Failure = "tls_version"
		result.Error = fmt.Sprintf("unsupported TLS version 0x%04x (requires TLS 1.3)", cs.Version)
		return result
	}
	if !profileAcceptsCurve(profile, group) {
		result.Failure = "curve_incompatible"
		result.CurveIncompatible = true
		result.Error = fmt.Sprintf("negotiated unsupported curve %v (requires X25519)", group)
		if group == tls.CurveP256 {
			result.Error = "negotiated NIST CurveP256 without X25519 support"
		}
		return result
	}
	if cs.NegotiatedProtocol != "h2" {
		result.Failure = "alpn_mismatch"
		result.Error = fmt.Sprintf("negotiated ALPN %q instead of h2", cs.NegotiatedProtocol)
		return result
	}
	result.CertValid = len(cs.VerifiedChains) > 0
	if result.CertValid && len(cs.PeerCertificates) > 0 {
		result.Issuer = cs.PeerCertificates[0].Issuer.CommonName
	}
	return result
}

// profileAcceptsCurve reports whether the profile's REALITY mirror can
// complete a handshake with the negotiated group: both profiles accept
// classical X25519, and modern_pq also accepts the hybrid group.
func profileAcceptsCurve(profile string, id tls.CurveID) bool {
	switch id {
	case tls.X25519:
		return true
	case tls.X25519MLKEM768:
		return profile == EngineProfileModernPQ
	default:
		return false
	}
}

// curveName is the wire name of a negotiated key-exchange group.
func curveName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519:
		return "X25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.CurveP256:
		return "P-256"
	default:
		return id.String()
	}
}

// classifyCertificateFailure splits an affirmative certificate rejection into
// the verifier's hostname, untrusted-chain or expired reason. The second
// return reports that the failure is a certificate rejection even when no
// reason was classified.
func classifyCertificateFailure(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return certFailureHostname, true
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) {
		if invalidErr.Reason == x509.Expired {
			return certFailureExpired, true
		}
		return certFailureUntrusted, true
	}
	var authorityErr x509.UnknownAuthorityError
	if errors.As(err, &authorityErr) {
		return certFailureUntrusted, true
	}
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) {
		return "", true
	}
	return "", false
}

// certificateChainBytes is the presented chain's DER length; absent only when
// no certificate was presented. A measured chain above the profile budget is
// preserved as positive over-limit evidence, never collapsed into "missing".
func certificateChainBytes(certs []*x509.Certificate) *int {
	if len(certs) == 0 {
		return nil
	}
	total := 0
	for _, cert := range certs {
		total += len(cert.Raw)
	}
	return &total
}
