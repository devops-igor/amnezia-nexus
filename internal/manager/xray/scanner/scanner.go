package scanner

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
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
	// ResolvedIPs is the sorted IPv4 and IPv6 address set the candidate
	// resolved to in the environment that resolved it (the deployment host when
	// the caller resolves there). Every address in this set is probed; it is
	// the destination surface the deployed hostname can use, and is absent when
	// resolution failed.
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
	// ResolveDomain resolves a candidate domain to addresses. Nil uses the
	// panel resolver. Callers measuring from a deployment host set this so the
	// reported addresses are the ones that host resolves.
	ResolveDomain func(ctx context.Context, domain string) ([]net.IP, error)
	// SkipGeoFilter disables the discovery-only geographic proximity veto.
	// Discovery leaves it false; target revalidation sets it true so a
	// compatible target is measured by deployment DNS and TLS instead of being
	// vetoed by a finder heuristic.
	SkipGeoFilter bool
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

				res := scanCandidateDomain(ctx, domain, serverIP, serverCountry, serverASN, geoDB, timeout, opts)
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
	opts ScannerOptions,
) ScanResult {
	// 1. Resolve every address the candidate uses in this environment.
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := resolveCandidateIPs(resolveCtx, domain, opts.ResolveDomain)
	if err != nil {
		return ScanResult{
			Domain: domain,
			Status: "dns_failed",
			Reason: fmt.Sprintf("DNS resolution failed: %v", err),
		}
	}
	resolvedIPs := ipStrings(ips)
	candIP := ips[0]

	// 2. Validate Geo / ASN proximity (discovery only; revalidation skips it).
	candCountry, candASN, geoReason, passed := evaluateCandidateGeo(serverIP, candIP, geoDB, opts.SkipGeoFilter)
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

	// 3. Probe every resolved address: the hostname stays in the config, and
	// any address the deployment host resolves must serve the REALITY profile.
	outcome := probeResolvedAddresses(ctx, domain, ips, timeout, opts.RootCAs, opts.DialContext)
	if outcome.providerAbsent {
		return ScanResult{Domain: domain, cause: ssh.ErrProviderAbsent}
	}
	if outcome.failed {
		return tlsFailedScanResult(domain, resolvedIPs, candCountry, candASN, outcome)
	}
	return compatibleScanResult(domain, resolvedIPs, candCountry, candASN, geoReason, serverCountry, serverASN, outcome)
}

// evaluateCandidateGeo returns the candidate's descriptive geo metadata and
// whether it passes the discovery-only geographic filter. Skipping the filter
// still records the metadata for display; it never vetoes the target.
func evaluateCandidateGeo(serverIP, candIP net.IP, geoDB *geodb.GeoDB, skip bool) (country string, asn uint32, reason string, passed bool) {
	if skip {
		asn, country, _ = geoDB.Lookup(candIP)
		return country, asn, "", true
	}
	passed, _, country, _, asn, reason = geoDB.ValidateGeoProximity(serverIP, candIP)
	return country, asn, reason, passed
}

// addressProbeOutcome aggregates the probes of one candidate's resolved
// addresses. probe is the first failing probe (with failedIP) or the first
// address's probe when every address is compatible; attempts and rttMS cover
// all probes actually performed.
type addressProbeOutcome struct {
	probe          ProbeResult
	failedIP       net.IP
	failed         bool
	providerAbsent bool
	attempts       int
	rttMS          *int64
}

func probeResolvedAddresses(
	ctx context.Context,
	domain string,
	ips []net.IP,
	timeout time.Duration,
	rootCAs *x509.CertPool,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) addressProbeOutcome {
	var (
		first     ProbeResult
		haveFirst bool
		attempts  int
		rttMS     *int64
	)
	for _, ip := range ips {
		probeRes := ProbeTLSH2(ctx, domain, ProbeOptions{
			Timeout:     timeout,
			RootCAs:     rootCAs,
			TargetIP:    ip,
			DialContext: dialContext,
		})
		if errors.Is(probeRes.cause, ssh.ErrProviderAbsent) {
			return addressProbeOutcome{providerAbsent: true}
		}
		attempts += probeRes.Attempts
		rttMS = maxMeasuredRTT(rttMS, probeDuration(probeRes))
		if !haveFirst {
			first, haveFirst = probeRes, true
		}
		if probeIncompatible(probeRes) {
			return addressProbeOutcome{probe: probeRes, failedIP: ip, failed: true, attempts: attempts, rttMS: rttMS}
		}
	}
	return addressProbeOutcome{probe: first, attempts: attempts, rttMS: rttMS}
}

func probeIncompatible(p ProbeResult) bool {
	return p.Error != "" || !p.TLS13 || !p.X25519 || p.ALPN != "h2"
}

func maxMeasuredRTT(current, observed *int64) *int64 {
	if observed == nil {
		return current
	}
	if current == nil || *observed > *current {
		return observed
	}
	return current
}

func probeFailureReason(p ProbeResult) string {
	if p.Error != "" {
		return p.Error
	}
	switch {
	case !p.TLS13:
		return "requires TLS 1.3"
	case !p.X25519:
		return "requires X25519 key exchange"
	case p.ALPN != "h2":
		return "requires ALPN h2 negotiation"
	default:
		return "incompatible TLS configuration"
	}
}

func tlsFailedScanResult(domain string, resolvedIPs []string, candCountry string, candASN uint32, outcome addressProbeOutcome) ScanResult {
	reason := probeFailureReason(outcome.probe)
	if len(resolvedIPs) > 1 && outcome.failedIP != nil {
		reason = fmt.Sprintf("address %s: %s", outcome.failedIP.String(), reason)
	}
	return ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             candCountry,
		ASN:                 candASN,
		RTTMS:               outcome.rttMS,
		TLS13:               outcome.probe.TLS13,
		Curve:               outcome.probe.Curve,
		X25519:              outcome.probe.X25519,
		ALPN:                outcome.probe.ALPN,
		ALPNH2:              outcome.probe.ALPN == "h2",
		NegotiationMeasured: outcome.probe.Negotiated,
		PassedGeoFilter:     true,
		SampleCount:         outcome.attempts,
		Status:              "tls_failed",
		Reason:              reason,
	}
}

func compatibleScanResult(domain string, resolvedIPs []string, candCountry string, candASN uint32, geoReason, serverCountry string, serverASN uint32, outcome addressProbeOutcome) ScanResult {
	return ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             candCountry,
		ASN:                 candASN,
		RTTMS:               outcome.rttMS,
		TLS13:               true,
		Curve:               outcome.probe.Curve,
		X25519:              true,
		ALPN:                outcome.probe.ALPN,
		ALPNH2:              true,
		NegotiationMeasured: outcome.probe.Negotiated,
		PassedGeoFilter:     true,
		ProximityScore:      calculateProximityScore(serverCountry, serverASN, candCountry, candASN),
		SampleCount:         outcome.attempts,
		Status:              "ok",
		Reason:              geoReason,
	}
}

// resolveCandidateIPs resolves a candidate domain with the caller's resolver
// when one is set, otherwise with the panel resolver, and returns the sorted,
// deduplicated IPv4 and IPv6 address set.
func resolveCandidateIPs(ctx context.Context, domain string, resolve func(context.Context, string) ([]net.IP, error)) ([]net.IP, error) {
	var ips []net.IP
	var err error
	if resolve != nil {
		ips, err = resolve(ctx, domain)
	} else {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", domain)
	}
	if err != nil {
		return nil, err
	}
	canonical := canonicalIPs(ips)
	if len(canonical) == 0 {
		return nil, errors.New("no address")
	}
	return canonical, nil
}

func canonicalIPs(ips []net.IP) []net.IP {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr)
		}
	}
	set := canonicalAddrSet(addrs)
	out := make([]net.IP, 0, len(set))
	for _, addr := range set {
		out = append(out, net.IP(addr.AsSlice()))
	}
	return out
}

// canonicalAddrSet normalizes, deduplicates and sorts an address set. IPv4
// sorts before IPv6 and ordering never depends on resolver answer order.
func canonicalAddrSet(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

// CanonicalIPStrings returns the sorted, deduplicated address set as canonical
// strings (IPv4 before IPv6), ignoring entries that are not IP addresses. It is
// the single normalization used for scan results and evidence comparison, so
// the two cannot drift apart.
func CanonicalIPStrings(raw []string) []string {
	addrs := make([]netip.Addr, 0, len(raw))
	for _, entry := range raw {
		if addr, err := netip.ParseAddr(strings.TrimSpace(entry)); err == nil {
			addrs = append(addrs, addr)
		}
	}
	set := canonicalAddrSet(addrs)
	out := make([]string, 0, len(set))
	for _, addr := range set {
		out = append(out, addr.String())
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap().String())
		}
	}
	return out
}

// addressFamily names one DNS address family observed on the deployment host.
// Its value is the DNS record type, which is also the host(1) and dig(1) query
// type.
type addressFamily string

const (
	addressFamilyV4 addressFamily = "A"
	addressFamilyV6 addressFamily = "AAAA"
)

func (f addressFamily) description() string {
	if f == addressFamilyV6 {
		return "IPv6 (AAAA)"
	}
	return "IPv4 (A)"
}

func familyOfIP(ip net.IP) addressFamily {
	if ip.To4() != nil {
		return addressFamilyV4
	}
	return addressFamilyV6
}

// hostResolverTool is the deployment-host DNS utility used for per-family
// observation. Both report the resolver's own status for one address family,
// which an aggregate lookup cannot: glibc's `getent ahosts` exits 0 when one
// family fails, and `getent`'s per-family queries exit 2 for both "no records"
// and "lookup failed".
type hostResolverTool string

const (
	hostResolverToolHost hostResolverTool = "host"
	hostResolverToolDig  hostResolverTool = "dig"
)

// hostResolverProbeCommand reports which status-capable DNS utility the
// deployment host has, without querying any name.
const hostResolverProbeCommand = "command -v host 2>/dev/null || command -v dig 2>/dev/null || echo none"

// ResolveOnHost returns a candidate resolver that observes each DNS address
// family separately on the deployment host over SSH. A family that resolves
// contributes every address it returned; a family the resolver authoritatively
// reports as empty contributes none; a family whose lookup could not be
// classified (resolver failure, unexpected output, no status-capable DNS
// utility on the host) is an error, so the observation refuses rather than
// treating unknown coverage as complete. Scan evidence and revalidation use
// one resolver so both describe what the deployment host resolves. Remote
// stderr is never carried into an error.
func ResolveOnHost(client ssh.SSHClient) func(ctx context.Context, host string) ([]net.IP, error) {
	var (
		once    sync.Once
		tool    hostResolverTool
		toolErr error
	)
	return func(ctx context.Context, host string) ([]net.IP, error) {
		if client == nil {
			return nil, errors.New("no SSH client for deployment host resolution")
		}
		once.Do(func() { tool, toolErr = detectHostResolverTool(ctx, client) })
		if toolErr != nil {
			return nil, fmt.Errorf("resolve %s on deployment host: %w", host, toolErr)
		}
		var ips []net.IP
		for _, family := range []addressFamily{addressFamilyV4, addressFamilyV6} {
			familyIPs, err := lookupAddressFamilyOnHost(ctx, client, tool, host, family)
			if err != nil {
				return nil, err
			}
			ips = append(ips, familyIPs...)
		}
		canonical := canonicalIPs(ips)
		if len(canonical) == 0 {
			return nil, fmt.Errorf("resolve %s on deployment host: no address", host)
		}
		return canonical, nil
	}
}

// detectHostResolverTool selects the deployment-host DNS utility that can
// report one address family's resolver status. A host with neither utility
// cannot distinguish an empty family from a failed lookup, so it refuses.
func detectHostResolverTool(ctx context.Context, client ssh.SSHClient) (hostResolverTool, error) {
	out, _, code, err := client.RunCommand(ctx, hostResolverProbeCommand)
	if err != nil {
		return "", fmt.Errorf("probe deployment host resolver utilities: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("probe deployment host resolver utilities: command exited %d", code)
	}
	first := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	name := hostResolverTool(path.Base(first))
	switch name {
	case hostResolverToolHost, hostResolverToolDig:
		return name, nil
	default:
		return "", errors.New("deployment host has no DNS utility that reports per-family status (need host or dig)")
	}
}

// hostFamilyLookupCommand builds the single-family query for the chosen
// utility. Both forms print the complete resolver reply — header status, flags
// and the answer and authority sections — because a terminal negative answer is
// proven by the SOA record in the authority section, which the short `host`
// form and an authority-less `dig` invocation hide. LC_ALL=C keeps host(1)
// messages predictable; dig(1) reports its DNS status word untranslated. dig
// applies the resolver search list like the system resolver does.
func hostFamilyLookupCommand(tool hostResolverTool, host string, family addressFamily) string {
	target := ssh.EscapeShellArg(host)
	if tool == hostResolverToolDig {
		return fmt.Sprintf("LC_ALL=C dig +noall +comments +answer +authority +search -t %s %s", family, target)
	}
	return fmt.Sprintf("LC_ALL=C host -v -t %s %s", family, target)
}

// lookupAddressFamilyOnHost runs one family-specific lookup on the deployment
// host. A nil error with no addresses means the resolver proved a terminal
// negative answer for this family; every other outcome is an error, so an
// empty family is never inferred from a lookup that did not finish.
func lookupAddressFamilyOnHost(
	ctx context.Context,
	client ssh.SSHClient,
	tool hostResolverTool,
	host string,
	family addressFamily,
) ([]net.IP, error) {
	cmd := hostFamilyLookupCommand(tool, host, family)
	out, _, code, err := client.RunCommand(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("resolve %s on deployment host: %s lookup failed: %w", host, family.description(), err)
	}
	ips, parseErr := parseFamilyObservation(family, out, code)
	if parseErr != nil {
		return nil, fmt.Errorf("resolve %s on deployment host: %s lookup could not be classified: %v", host, family.description(), parseErr)
	}
	return ips, nil
}

// dnsResponseBlock is one resolver reply printed in the verbose section format
// that both dig(1) and host(1) -v emit: the header status, the truncation flag
// and the raw answer and authority section lines.
type dnsResponseBlock struct {
	status    string
	truncated bool
	answer    []string
	authority []string
}

// Verbose resolver output section names this package reads.
const (
	dnsSectionAnswer    = "answer"
	dnsSectionAuthority = "authority"
)

// parseFamilyObservation classifies one family-specific DNS reply. A nil error
// with no addresses is a terminal negative answer for this family: NOERROR with
// an SOA in the authority section and no delegation. Any reply that does not
// prove a terminal positive or negative answer is an error, so an unfinished
// lookup can never read as an empty family.
func parseFamilyObservation(family addressFamily, stdout string, exitCode int) ([]net.IP, error) {
	if exitCode != 0 {
		return nil, fmt.Errorf("resolver exited %d", exitCode)
	}
	block, err := finalDNSResponseBlock(stdout)
	if err != nil {
		return nil, err
	}
	if err := checkDNSResponseHeader(block); err != nil {
		return nil, err
	}
	ips, aliased, err := parseFamilyAnswerSection(family, block.answer)
	if err != nil {
		return nil, err
	}
	if len(ips) > 0 {
		return ips, nil
	}
	if err := requireTerminalNegativeAnswer(block.authority, aliased); err != nil {
		return nil, err
	}
	return nil, nil
}

// finalDNSResponseBlock returns the last reply block printed by the resolver
// utility; a retried or search-list query prints earlier blocks that were not
// the answer the utility settled on.
func finalDNSResponseBlock(stdout string) (dnsResponseBlock, error) {
	blocks, err := parseDNSResponseBlocks(stdout)
	if err != nil {
		return dnsResponseBlock{}, err
	}
	return blocks[len(blocks)-1], nil
}

// parseDNSResponseBlocks splits verbose resolver output into reply blocks.
func parseDNSResponseBlocks(stdout string) ([]dnsResponseBlock, error) {
	var (
		blocks  []dnsResponseBlock
		section string
	)
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "->>HEADER<<-") {
			status, ok := dnsHeaderStatus(line)
			if !ok {
				return nil, errors.New("resolver output carries no DNS status")
			}
			blocks = append(blocks, dnsResponseBlock{status: status})
			section = ""
			continue
		}
		if len(blocks) == 0 {
			continue
		}
		section = applyDNSResponseLine(&blocks[len(blocks)-1], line, section)
	}
	if len(blocks) == 0 {
		return nil, errors.New("resolver output carries no DNS response")
	}
	return blocks, nil
}

// applyDNSResponseLine adds one non-header reply line to its block and returns
// the section that subsequent record lines belong to. A blank line ends the
// current section, as it does in the verbose output itself.
func applyDNSResponseLine(block *dnsResponseBlock, line, section string) string {
	switch {
	case line == "":
		return ""
	case strings.HasPrefix(line, ";; flags:"):
		block.truncated = dnsFlagsTruncated(line)
	case strings.HasSuffix(line, "SECTION:"):
		return dnsSectionName(line)
	case strings.HasPrefix(line, ";"):
		// Comments carry no records.
	case section == dnsSectionAnswer:
		block.answer = append(block.answer, line)
	case section == dnsSectionAuthority:
		block.authority = append(block.authority, line)
	}
	return section
}

// dnsSectionName maps a verbose section marker to the section its following
// record lines belong to; sections this package does not read map to "".
func dnsSectionName(marker string) string {
	switch {
	case strings.Contains(marker, "ANSWER SECTION"):
		return dnsSectionAnswer
	case strings.Contains(marker, "AUTHORITY SECTION"):
		return dnsSectionAuthority
	default:
		return ""
	}
}

// dnsHeaderStatus extracts the DNS status word from a verbose header line.
func dnsHeaderStatus(header string) (string, bool) {
	_, after, found := strings.Cut(header, "status:")
	if !found {
		return "", false
	}
	status := strings.TrimSpace(strings.SplitN(after, ",", 2)[0])
	if status == "" {
		return "", false
	}
	return status, true
}

// dnsFlagsTruncated reports whether the reply carried the TC (truncated) flag;
// a truncated reply may hold only part of the family's address set.
func dnsFlagsTruncated(line string) bool {
	_, after, _ := strings.Cut(line, ";; flags:")
	flags, _, _ := strings.Cut(after, ";")
	for _, flag := range strings.Fields(flags) {
		if strings.EqualFold(flag, "tc") {
			return true
		}
	}
	return false
}

// checkDNSResponseHeader refuses a reply that cannot be a complete terminal
// answer: a truncated response omits records, and any status other than
// NOERROR is a failed lookup.
func checkDNSResponseHeader(block dnsResponseBlock) error {
	if block.truncated {
		return errors.New("resolver reply is truncated; the answer may be incomplete")
	}
	if block.status != "NOERROR" {
		return fmt.Errorf("resolver returned status %s", block.status)
	}
	return nil
}

// requireTerminalNegativeAnswer refuses an empty family that the reply does
// not prove to be a terminal negative answer. RFC 2308 section 2.2: a negative
// answer is NOERROR with no record of the queried type and an SOA record for
// the final name of any CNAME chain in the authority section; a delegation
// instead carries NS records and no SOA, so it is not a negative answer.
func requireTerminalNegativeAnswer(authority []string, aliased bool) error {
	soa, delegation, err := classifyAuthoritySection(authority)
	if err != nil {
		return err
	}
	if delegation {
		return errors.New("resolver authority section carries a delegation (NS), not a terminal negative answer")
	}
	if !soa {
		return missingAuthorityProofError(aliased)
	}
	return nil
}

// missingAuthorityProofError names the shape that lacked a terminal proof.
func missingAuthorityProofError(aliased bool) error {
	if aliased {
		return errors.New("alias chain has no terminal answer: authority section carries no SOA")
	}
	return errors.New("empty answer has no terminal negative answer: authority section carries no SOA")
}

// classifyAuthoritySection reports whether the authority section carries the
// SOA that proves a negative answer and whether it carries delegation NS
// records. A record it cannot parse is an error rather than a proof.
func classifyAuthoritySection(lines []string) (soa, delegation bool, err error) {
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "IN" {
			return false, false, fmt.Errorf("unrecognized authority record %q", line)
		}
		switch fields[3] {
		case "SOA":
			soa = true
		case "NS":
			delegation = true
		}
	}
	return soa, delegation, nil
}

// parseFamilyAnswerSection extracts the queried family's addresses and whether
// a CNAME alias chain appears in the answer section.
func parseFamilyAnswerSection(family addressFamily, lines []string) ([]net.IP, bool, error) {
	var (
		ips     []net.IP
		aliased bool
	)
	for _, line := range lines {
		ip, isAlias, err := parseFamilyAnswerLine(line, family)
		if err != nil {
			return nil, false, err
		}
		if isAlias {
			aliased = true
		}
		if ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips, aliased, nil
}

// parseFamilyAnswerLine classifies one answer record: an address of the queried
// family, a CNAME alias in the chain, or an error for any other record.
func parseFamilyAnswerLine(line string, family addressFamily) (net.IP, bool, error) {
	recordType := string(family)
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[2] != "IN" {
		return nil, false, fmt.Errorf("unrecognized answer record %q", line)
	}
	if fields[3] == "CNAME" {
		return nil, true, nil
	}
	if fields[3] != recordType {
		return nil, false, fmt.Errorf("unexpected %s record in a %s answer: %q", fields[3], recordType, line)
	}
	ip := net.ParseIP(fields[4])
	if ip == nil || familyOfIP(ip) != family {
		return nil, false, fmt.Errorf("unrecognized %s answer %q", recordType, line)
	}
	return ip, false, nil
}
