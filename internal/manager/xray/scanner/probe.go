package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// ProbeOptions configures the TLS probe behavior.
type ProbeOptions struct {
	Timeout          time.Duration
	RootCAs          *x509.CertPool
	Dialer           *net.Dialer
	TargetIP         net.IP
	Port             int
	CurvePreferences []tls.CurveID
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProbeResult contains TLS handshake, curve, and ALPN verification details.
//
// Attempts counts the TCP dial/TLS handshake attempts actually performed for
// this probe, including the X25519-only retry after a non-X25519 negotiation.
// Negotiated records whether a TLS handshake completed: only then are TLS13,
// X25519, ALPN and the handshake duration observations rather than zero values.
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
	// CurveIncompatible is a conclusive X25519 rejection measured by a
	// completed negotiation: the peer selected another curve, including when
	// an X25519-only retry completed without X25519. A peer alert or transport
	// failure never proves curve incompatibility because its meaning is
	// generic; those outcomes are reported as CurveInconclusive instead.
	CurveIncompatible bool `json:"curve_incompatible,omitempty"`
	// CurveInconclusive means the first handshake was observed but the retry
	// did not complete a negotiation, so X25519 support is unknown. Negotiated
	// remains true for the first-handshake observation.
	CurveInconclusive bool `json:"curve_inconclusive,omitempty"`
	cause             error
	handshakeErr      error
}

// ProbeTLSH2 performs a TLS 1.3 handshake with curve inspection asserting X25519 key exchange
// and ALPN "h2" negotiation.
// When opts.TargetIP is specified, the probe connects directly to net.JoinHostPort(candIP.String(), "443")
// while setting tls.Config.ServerName to domain. This ensures that the TLS handshake probes the exact IP
// that passed geo proximity checks rather than re-resolving the domain.
func ProbeTLSH2(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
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

	candCtx, candCancel := context.WithTimeout(ctx, timeout)
	defer candCancel()

	start := time.Now()
	dialContext := dialer.DialContext
	if opts.DialContext != nil {
		dialContext = opts.DialContext
	}
	rawConn, err := dialContext(candCtx, "tcp", targetAddr)
	if err != nil {
		return ProbeResult{
			Domain:   domain,
			Error:    fmt.Sprintf("tcp dial failed: %v", err),
			cause:    err,
			Attempts: 1,
		}
	}
	defer func() {
		_ = rawConn.Close()
	}()

	curvePrefs := opts.CurvePreferences
	if len(curvePrefs) == 0 {
		curvePrefs = []tls.CurveID{tls.X25519, tls.CurveP256}
	}

	tlsCfg := &tls.Config{
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curvePrefs,
		NextProtos:       []string{"h2", "http/1.1"},
		RootCAs:          opts.RootCAs,
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(candCtx); err != nil {
		return ProbeResult{
			Domain:       domain,
			Error:        fmt.Sprintf("tls handshake failed: %v", err),
			Attempts:     1,
			handshakeErr: err,
		}
	}

	rtt := time.Since(start)
	cs := tlsConn.ConnectionState()
	curveName := cs.CurveID.String()
	isX25519 := cs.CurveID == tls.X25519

	if cs.Version != tls.VersionTLS13 {
		return ProbeResult{
			Domain:     domain,
			RTT:        rtt,
			RTTMS:      rtt.Milliseconds(),
			TLS13:      false,
			Curve:      curveName,
			X25519:     isX25519,
			ALPN:       cs.NegotiatedProtocol,
			Error:      fmt.Sprintf("unsupported TLS version 0x%04x (requires TLS 1.3)", cs.Version),
			Attempts:   1,
			Negotiated: true,
		}
	}

	// Curve inspection: REALITY strictly requires X25519 key exchange support.
	// Reject candidates that negotiate NIST CurveP256 or any other non-X25519 curve.
	if !isX25519 {
		attempts := 1
		inconclusive := false
		retryFailure := ""
		// If the server selected a non-X25519 curve (e.g. CurveP256 due to server curve preference),
		// verify whether it actually supports X25519 when offered exclusively.
		if len(opts.CurvePreferences) == 0 {
			// Release the first stream before the retry so each scan worker
			// holds at most one channel at a time.
			_ = rawConn.Close()
			retryOpts := opts
			retryOpts.CurvePreferences = []tls.CurveID{tls.X25519}
			retryRes := ProbeTLSH2(candCtx, domain, retryOpts)
			attempts += retryRes.Attempts
			if errors.Is(retryRes.cause, ssh.ErrProviderAbsent) {
				retryRes.Attempts = attempts
				return retryRes
			}
			if retryRes.Negotiated {
				// The X25519-only retry completed a handshake, so its own
				// measured result is the evidence, including a measured ALPN
				// rejection. A completed negotiation is never replaced by a
				// curve claim from the first handshake.
				retryRes.Attempts = attempts
				return retryRes
			}
			// Without a completed negotiation the retry decided nothing about
			// X25519 support: peer alerts with generic meaning (remote error,
			// internal_error, handshake failure) and transport failures cannot
			// be attributed to curve rejection.
			inconclusive = true
			retryFailure = safeRetryFailure(retryRes)
		}

		errMsg := fmt.Sprintf("negotiated unsupported curve %v (requires X25519)", cs.CurveID)
		if cs.CurveID == tls.CurveP256 {
			errMsg = "negotiated NIST CurveP256 without X25519 support"
		}
		if inconclusive {
			errMsg = fmt.Sprintf("negotiated %s; X25519 retry inconclusive: %s", curveName, retryFailure)
			if cs.CurveID == tls.CurveP256 {
				errMsg = fmt.Sprintf("negotiated NIST CurveP256; X25519 retry inconclusive: %s", retryFailure)
			}
		}
		return ProbeResult{
			Domain:            domain,
			RTT:               rtt,
			RTTMS:             rtt.Milliseconds(),
			TLS13:             true,
			Curve:             curveName,
			X25519:            false,
			ALPN:              cs.NegotiatedProtocol,
			Error:             errMsg,
			Attempts:          attempts,
			Negotiated:        true,
			CurveIncompatible: !inconclusive,
			CurveInconclusive: inconclusive,
		}
	}

	// Enforce ALPN h2 negotiation
	if cs.NegotiatedProtocol != "h2" {
		return ProbeResult{
			Domain:     domain,
			RTT:        rtt,
			RTTMS:      rtt.Milliseconds(),
			TLS13:      true,
			Curve:      curveName,
			X25519:     true,
			ALPN:       cs.NegotiatedProtocol,
			Error:      fmt.Sprintf("negotiated ALPN %q instead of h2", cs.NegotiatedProtocol),
			Attempts:   1,
			Negotiated: true,
		}
	}

	certValid := len(cs.VerifiedChains) > 0
	issuer := ""
	if certValid && len(cs.PeerCertificates) > 0 {
		issuer = cs.PeerCertificates[0].Issuer.CommonName
	}

	return ProbeResult{
		Domain:     domain,
		RTT:        rtt,
		RTTMS:      rtt.Milliseconds(),
		TLS13:      true,
		Curve:      curveName,
		X25519:     true,
		ALPN:       cs.NegotiatedProtocol,
		CertValid:  certValid,
		Issuer:     issuer,
		Attempts:   1,
		Negotiated: true,
	}
}

// safeRetryFailure names the retry's failure without exposing peer addresses
// or raw transport errors.
func safeRetryFailure(retry ProbeResult) string {
	switch {
	case errors.Is(retry.cause, context.DeadlineExceeded):
		return "tcp dial timed out"
	case retry.cause != nil:
		return "tcp dial failed"
	case errors.Is(retry.handshakeErr, context.DeadlineExceeded):
		return "tls handshake timed out"
	case retry.handshakeErr != nil:
		return "tls handshake failed"
	default:
		return "no X25519 negotiation"
	}
}
