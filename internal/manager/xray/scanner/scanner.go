package scanner

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// DefaultCandidateDomains contains well-known high-reputation TLS 1.3 / H2 endpoints.
var DefaultCandidateDomains = []string{
	"gateway.icloud.com",
	"www.microsoft.com",
	"www.apple.com",
	"aws.amazon.com",
	"www.cloudflare.com",
	"fonts.googleapis.com",
	"www.cisco.com",
	"www.oracle.com",
	"www.samsung.com",
	"cdn.apple-mapkit.com",
}

// ScanResult contains diagnostic and compatibility information for a candidate domain.
//
// Presence is explicit: NegotiationMeasured says whether a TLS handshake
// completed, and only then are TLS13/X25519/ALPN/ALPNH2 observations (including
// an observed false). RTTMS is a pointer so an observed 0 ms stays distinct from
// a duration that was not measured. SampleCount is the number of probe attempts
// actually performed for this candidate (a TCP dial and handshake each, plus the
// X25519-only retry when one happened); it is absent when the candidate was
// never probed.
type ScanResult struct {
	cause  error
	Domain string `json:"domain"`
	// ResolvedIPs is the sorted set of IPv4 addresses the candidate resolved to
	// in the environment that resolved it (the deployment host when the caller
	// resolves there). It is the address set the deployed configuration depends
	// on, and is absent when resolution failed.
	ResolvedIPs         []string `json:"resolved_ips,omitempty"`
	Country             string   `json:"country,omitempty"`
	ASN                 uint32   `json:"asn,omitempty"`
	RTTMS               *int64   `json:"rtt_ms,omitempty"`
	TLS13               bool     `json:"tls13"`
	Curve               string   `json:"curve,omitempty"`
	X25519              bool     `json:"x25519"`
	ALPN                string   `json:"alpn,omitempty"`
	ALPNH2              bool     `json:"alpn_h2"`
	NegotiationMeasured bool     `json:"negotiation_measured"`
	PassedGeoFilter     bool     `json:"passed_geo_filter"`
	ProximityScore      int      `json:"proximity_score,omitempty"`
	SampleCount         int      `json:"sample_count,omitempty"`
	Status              string   `json:"status"` // "ok", "rejected_geo_mismatch", "tls_failed", "dns_failed", "canceled"
	Reason              string   `json:"reason,omitempty"`
}

// ScanReport encapsulates scan results against a target server.
//
// Scope is "panel_side_proximity" when probes dial directly from the panel host, or
// "ssh_tunneled_proximity" when TCP is tunneled over SSH direct-tcpip while the TLS
// handshake still runs on the panel: RTTMS then includes panel<->SSH transport overhead
// and is not an isolated remote-server RTT. FallbackToPanel/Warning are set by callers
// that wanted the SSH tunnel but had to probe from the panel.
type ScanReport struct {
	Scope           string       `json:"scope,omitempty"`
	ScannedAt       time.Time    `json:"scanned_at"`
	FallbackToPanel bool         `json:"fallback_to_panel,omitempty"`
	Warning         string       `json:"warning,omitempty"`
	ServerIP        string       `json:"server_ip"`
	ServerCountry   string       `json:"server_country,omitempty"`
	ServerASN       uint32       `json:"server_asn,omitempty"`
	Results         []ScanResult `json:"results"`
}

// ScannerOptions configures the worker pool and candidate selection.
//
//nolint:revive
type ScannerOptions struct {
	Concurrency int
	Timeout     time.Duration
	Domains     []string
	GeoDB       *geodb.GeoDB
	RootCAs     *x509.CertPool
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// ResolveDomain resolves a candidate domain to IPv4 addresses. Nil uses the
	// panel resolver. Callers measuring from a deployment host set this so the
	// reported addresses are the ones that host resolves.
	ResolveDomain func(ctx context.Context, domain string) ([]net.IP, error)
}

// calculateProximityScore ranks candidate domains by locality, treating Anycast CDNs as graceful fallback.
func calculateProximityScore(serverCountry string, serverASN uint32, candCountry string, candASN uint32) int {
	isCDN := geodb.IsMultiRegionCDNASN(candASN)
	sameASN := serverASN > 0 && candASN > 0 && serverASN == candASN
	sameCountry := serverCountry != "" && candCountry != "" && serverCountry == candCountry

	switch {
	case sameASN && sameCountry:
		return 100 // Same-ASN and same-country: optimal proximity
	case sameASN:
		return 90 // Same-ASN
	case sameCountry && !isCDN:
		return 80 // Same country local domain (non-CDN)
	case sameCountry && isCDN:
		return 60 // Same country CDN edge
	case isCDN:
		return 40 // Multi-region Anycast CDN fallback
	default:
		return 20 // Other allowed fallback
	}
}

// ScanSNI executes concurrent probing, compatibility filtering (TLS 1.3, X25519, H2),
// and geo/ASN-aligned ranking for candidate domains.
func ScanSNI(ctx context.Context, serverHost string, opts ScannerOptions) (*ScanReport, error) {
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 5
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	domains := opts.Domains
	if len(domains) == 0 {
		domains = DefaultCandidateDomains
	}

	geoDB := opts.GeoDB
	if geoDB == nil {
		var err error
		geoDB, err = geodb.DefaultGeoDB()
		if err != nil {
			return nil, fmt.Errorf("load default geodb: %w", err)
		}
	}

	// Resolve server IP
	var serverIP net.IP
	cleanHost := strings.TrimSpace(serverHost)
	if h, _, err := net.SplitHostPort(cleanHost); err == nil {
		cleanHost = h
	}
	serverIP = net.ParseIP(cleanHost)
	if serverIP == nil {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", cleanHost)
		if err != nil || len(ips) == 0 {
			// Fallback: dummy IP or report error
			return nil, fmt.Errorf("failed to resolve target server host %q: %w", cleanHost, err)
		}
		serverIP = ips[0]
	}

	serverASN, serverCountry, _ := geoDB.Lookup(serverIP)

	resultsChan := make(chan ScanResult, len(domains))
	jobsChan := make(chan string, len(domains))

	for _, d := range domains {
		jobsChan <- d
	}
	close(jobsChan)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobsChan {
				select {
				case <-ctx.Done():
					resultsChan <- ScanResult{
						Domain: domain,
						Status: "canceled",
						Reason: ctx.Err().Error(),
					}
					continue
				default:
				}

				res := scanCandidateDomain(ctx, domain, serverIP, serverCountry, serverASN, geoDB, timeout, opts.RootCAs, opts.DialContext, opts.ResolveDomain)
				resultsChan <- res
			}
		}()
	}

	wg.Wait()
	close(resultsChan)

	results := make([]ScanResult, 0, len(domains))
	for res := range resultsChan {
		if errors.Is(res.cause, ssh.ErrProviderAbsent) {
			return nil, ssh.ErrProviderAbsent
		}
		results = append(results, res)
	}

	// Rank results: "ok" first by proximity score descending, then latency ascending
	RankScanResults(results)

	scope := "panel_side_proximity"
	if opts.DialContext != nil {
		scope = "ssh_tunneled_proximity"
	}
	return &ScanReport{
		Scope:         scope,
		ScannedAt:     time.Now().UTC(),
		ServerIP:      serverIP.String(),
		ServerCountry: serverCountry,
		ServerASN:     serverASN,
		Results:       results,
	}, nil
}

// scanResultRTTMS reads the observed duration for ranking; an absent duration
// sorts first, matching the zero value the ranking used before presence existed.
func scanResultRTTMS(r ScanResult) int64 {
	if r.RTTMS == nil {
		return 0
	}
	return *r.RTTMS
}

// RankScanResults sorts scan results in-place per production ranking rules:
// "ok" status candidates appear first, ordered by ProximityScore descending,
// then RTTMS ascending. Non-"ok" results follow, ordered alphabetically by domain.
func RankScanResults(results []ScanResult) {
	sort.Slice(results, func(i, j int) bool {
		iOk := results[i].Status == "ok"
		jOk := results[j].Status == "ok"
		if iOk && jOk {
			if results[i].ProximityScore != results[j].ProximityScore {
				return results[i].ProximityScore > results[j].ProximityScore
			}
			return scanResultRTTMS(results[i]) < scanResultRTTMS(results[j])
		}
		if iOk && !jOk {
			return true
		}
		if !iOk && jOk {
			return false
		}
		return results[i].Domain < results[j].Domain
	})
}

// probeDuration returns the observed handshake duration only when a TLS
// handshake completed; a dial or handshake failure has no measurement.
func probeDuration(p ProbeResult) *int64 {
	if !p.Negotiated {
		return nil
	}
	ms := p.RTTMS
	return &ms
}

func scanCandidateDomain(
	ctx context.Context,
	domain string,
	serverIP net.IP,
	serverCountry string,
	serverASN uint32,
	geoDB *geodb.GeoDB,
	timeout time.Duration,
	rootCAs *x509.CertPool,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	resolveDomain func(ctx context.Context, domain string) ([]net.IP, error),
) ScanResult {
	// 1. Resolve domain A record
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := resolveCandidateIPv4(resolveCtx, domain, resolveDomain)
	if err != nil {
		return ScanResult{
			Domain: domain,
			Status: "dns_failed",
			Reason: fmt.Sprintf("DNS resolution failed: %v", err),
		}
	}
	resolvedIPs := ipv4Strings(ips)
	candIP := ips[0]

	// 2. Validate Geo / ASN proximity
	passed, _, candCountry, _, candASN, geoReason := geoDB.ValidateGeoProximity(serverIP, candIP)
	if !passed {
		return ScanResult{
			Domain:          domain,
			ResolvedIPs:     resolvedIPs,
			Country:         candCountry,
			ASN:             candASN,
			PassedGeoFilter: false,
			Status:          "rejected_geo_mismatch",
			Reason:          geoReason,
		}
	}

	// 3. TLS 1.3 / X25519 / H2 Probe
	probeOpts := ProbeOptions{
		Timeout:     timeout,
		RootCAs:     rootCAs,
		TargetIP:    candIP,
		DialContext: dialContext,
	}
	probeRes := ProbeTLSH2(ctx, domain, probeOpts)
	if errors.Is(probeRes.cause, ssh.ErrProviderAbsent) {
		return ScanResult{Domain: domain, cause: probeRes.cause}
	}
	// Only a completed handshake produced negotiation and timing observations;
	// a dial or handshake failure did not measure any of them.
	rttMS := probeDuration(probeRes)
	if probeRes.Error != "" || !probeRes.TLS13 || !probeRes.X25519 || probeRes.ALPN != "h2" {
		failReason := probeRes.Error
		if failReason == "" {
			switch {
			case !probeRes.TLS13:
				failReason = "requires TLS 1.3"
			case !probeRes.X25519:
				failReason = "requires X25519 key exchange"
			case probeRes.ALPN != "h2":
				failReason = "requires ALPN h2 negotiation"
			default:
				failReason = "incompatible TLS configuration"
			}
		}
		return ScanResult{
			Domain:              domain,
			ResolvedIPs:         resolvedIPs,
			Country:             candCountry,
			ASN:                 candASN,
			RTTMS:               rttMS,
			TLS13:               probeRes.TLS13,
			Curve:               probeRes.Curve,
			X25519:              probeRes.X25519,
			ALPN:                probeRes.ALPN,
			ALPNH2:              probeRes.ALPN == "h2",
			NegotiationMeasured: probeRes.Negotiated,
			PassedGeoFilter:     true,
			SampleCount:         probeRes.Attempts,
			Status:              "tls_failed",
			Reason:              failReason,
		}
	}

	score := calculateProximityScore(serverCountry, serverASN, candCountry, candASN)

	return ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             candCountry,
		ASN:                 candASN,
		RTTMS:               rttMS,
		TLS13:               true,
		Curve:               probeRes.Curve,
		X25519:              true,
		ALPN:                probeRes.ALPN,
		ALPNH2:              true,
		NegotiationMeasured: probeRes.Negotiated,
		PassedGeoFilter:     true,
		ProximityScore:      score,
		SampleCount:         probeRes.Attempts,
		Status:              "ok",
		Reason:              geoReason,
	}
}

// resolveCandidateIPv4 resolves a candidate domain with the caller's resolver
// when one is set, otherwise with the panel resolver, and returns the sorted
// IPv4 address set.
func resolveCandidateIPv4(ctx context.Context, domain string, resolve func(context.Context, string) ([]net.IP, error)) ([]net.IP, error) {
	var ips []net.IP
	var err error
	if resolve != nil {
		ips, err = resolve(ctx, domain)
	} else {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	}
	if err != nil {
		return nil, err
	}
	v4s := canonicalIPv4s(ips)
	if len(v4s) == 0 {
		return nil, errors.New("no IPv4 address")
	}
	return v4s, nil
}

func canonicalIPv4s(ips []net.IP) []net.IP {
	seen := make(map[string]struct{}, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		key := v4.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v4)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

func ipv4Strings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// ResolveOnHost returns a candidate resolver that resolves IPv4 addresses on the
// deployment host over SSH, so scan evidence and its revalidation describe the
// addresses the deployment host resolves rather than the panel's view. Remote
// command output is parsed locally and remote stderr is never carried into an
// error.
func ResolveOnHost(client ssh.SSHClient) func(ctx context.Context, host string) ([]net.IP, error) {
	return func(ctx context.Context, host string) ([]net.IP, error) {
		if client == nil {
			return nil, errors.New("no SSH client for deployment host resolution")
		}
		cmd := fmt.Sprintf("getent ahostsv4 %s", ssh.EscapeShellArg(host))
		out, _, code, err := client.RunCommand(ctx, cmd)
		if err != nil {
			return nil, fmt.Errorf("resolve %s on deployment host: %w", host, err)
		}
		if code != 0 {
			return nil, fmt.Errorf("resolve %s on deployment host: resolver exited %d", host, code)
		}
		ips := parseGetentIPv4(out)
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %s on deployment host: no IPv4 address", host)
		}
		return ips, nil
	}
}

func parseGetentIPv4(out string) []net.IP {
	var ips []net.IP
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.To4() == nil {
			continue
		}
		ips = append(ips, ip)
	}
	return canonicalIPv4s(ips)
}
