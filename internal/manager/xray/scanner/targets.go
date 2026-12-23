package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	MaxCandidates  = 32
	MaxConcurrency = 20
	MaxTimeoutSec  = 30
	maxDNSAnswers  = 64
)

// CandidateTooManyAddressesReason is the scan result reason recorded when DNS
// resolution returned more addresses than one candidate may admit. The
// deployment helper reports it explicitly, so a batch report can name the
// refusal instead of folding it into a generic DNS failure.
const CandidateTooManyAddressesReason = "DNS resolution returned too many addresses"

var (
	ErrInvalidConfiguration      = errors.New("invalid authorized scan inventory")
	ErrInvalidInventory          = errors.New("invalid scan inventory")
	ErrUnauthorizedTarget        = errors.New("scan target is not authorized")
	errUnsafeDestination         = errors.New("destination address is not permitted")
	errCandidateDNS              = errors.New("DNS resolution failed")
	errCandidateTooManyAddresses = errors.New(CandidateTooManyAddressesReason)
	dnsNamePattern               = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// IANA IPv6 Global Unicast Address Space allocations inside the
	// assignable 2000::/3 envelope (registry last updated 2025-10-10).
	// Any block in 2000::/3 not listed as allocated is reserved for future
	// allocation, so envelope membership alone does not prove allocation.
	ipv6Allocated = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"), // partially special-purpose; specialUse excludes it below
		netip.MustParsePrefix("2001:200::/23"),
		netip.MustParsePrefix("2001:400::/23"),
		netip.MustParsePrefix("2001:600::/23"),
		netip.MustParsePrefix("2001:800::/22"),
		netip.MustParsePrefix("2001:c00::/23"),
		netip.MustParsePrefix("2001:e00::/23"),
		netip.MustParsePrefix("2001:1200::/23"),
		netip.MustParsePrefix("2001:1400::/22"),
		netip.MustParsePrefix("2001:1800::/23"),
		netip.MustParsePrefix("2001:1a00::/23"),
		netip.MustParsePrefix("2001:1c00::/22"),
		netip.MustParsePrefix("2001:2000::/19"),
		netip.MustParsePrefix("2001:4000::/23"),
		netip.MustParsePrefix("2001:4200::/23"),
		netip.MustParsePrefix("2001:4400::/23"),
		netip.MustParsePrefix("2001:4600::/23"),
		netip.MustParsePrefix("2001:4800::/23"),
		netip.MustParsePrefix("2001:4a00::/23"),
		netip.MustParsePrefix("2001:4c00::/23"),
		netip.MustParsePrefix("2001:5000::/20"),
		netip.MustParsePrefix("2001:8000::/19"),
		netip.MustParsePrefix("2001:a000::/20"),
		netip.MustParsePrefix("2001:b000::/20"),
		netip.MustParsePrefix("2002::/16"), // 6to4; specialUse excludes it below
		netip.MustParsePrefix("2003::/18"),
		netip.MustParsePrefix("2400::/12"),
		netip.MustParsePrefix("2410::/12"),
		netip.MustParsePrefix("2600::/12"),
		netip.MustParsePrefix("2610::/23"),
		netip.MustParsePrefix("2620::/23"),
		netip.MustParsePrefix("2630::/12"),
		netip.MustParsePrefix("2800::/12"),
		netip.MustParsePrefix("2a00::/12"),
		netip.MustParsePrefix("2a10::/12"),
		netip.MustParsePrefix("2c00::/12"),
	}
	// Special-purpose ranges not all covered by netip's address predicates.
	specialUse = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.31.196.0/24"),
		netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("2620:4f:8000::/48"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

// TargetInventory is the intersection of operator configuration and the request.
// Its zero value authorizes no probes. Request nil means the configured set;
// an explicit empty slice means no targets.
type TargetInventory struct{ domains []string }

// AdmitTargets validates the entire inventory before any candidate DNS or TCP.
func AdmitTargets(authorized, requested []string) (TargetInventory, error) {
	allowed, err := normalizeTargets(authorized)
	if err != nil {
		return TargetInventory{}, ErrInvalidConfiguration
	}
	if requested == nil {
		return TargetInventory{domains: allowed}, nil
	}
	domains, err := normalizeTargets(requested)
	if err != nil {
		return TargetInventory{}, err
	}
	for _, domain := range domains {
		if !slices.Contains(allowed, domain) {
			return TargetInventory{}, ErrUnauthorizedTarget
		}
	}
	return TargetInventory{domains: domains}, nil
}

// NormalizedAuthorizedTargets returns the configured authorized scan domain
// set normalized by the same rules AdmitTargets applies, sorted for a stable
// scope digest. An invalid configured set is refused rather than approximated.
func NormalizedAuthorizedTargets(configured []string) ([]string, error) {
	names, err := normalizeTargets(configured)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func normalizeTargets(domains []string) ([]string, error) {
	if len(domains) > MaxCandidates {
		return nil, ErrInvalidInventory
	}
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		name := strings.TrimSuffix(domain, ".")
		if len(name) > 253 || !dnsNamePattern.MatchString(name) {
			return nil, ErrInvalidInventory
		}
		name = strings.ToLower(name)
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// Empty reports whether the admitted scan has any targets.
func (i TargetInventory) Empty() bool { return len(i.domains) == 0 }

// Excluding returns the inventory without any named domain, preserving the
// order of the remaining targets. A name that is not a member is ignored.
func (i TargetInventory) Excluding(excluded []string) TargetInventory {
	if len(i.domains) == 0 || len(excluded) == 0 {
		return i
	}
	kept := make([]string, 0, len(i.domains))
	for _, domain := range i.domains {
		if !slices.Contains(excluded, domain) {
			kept = append(kept, domain)
		}
	}
	return TargetInventory{domains: kept}
}

type dialContextFunc func(context.Context, string, string) (net.Conn, error)
type lookupIPFunc func(context.Context, string, string) ([]netip.Addr, error)

// DestinationAllowed is independent of GeoDB, DNS names and the request. It
// applies equally to the resolution snapshot and the literal dial destination.
func DestinationAllowed(ip netip.Addr, excluded []netip.Prefix) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !matchesPrefix(ip, ipv6Allocated)) {
		return false
	}
	return !matchesPrefix(ip, specialUse) && !matchesPrefix(ip, excluded)
}

func matchesPrefix(ip netip.Addr, prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// candidateLookupFailure classifies a resolver answer by its size: an empty
// answer is a generic DNS failure and an answer over the bound keeps its own
// too-many-addresses refusal token. A usable answer returns nil.
func candidateLookupFailure(count int) error {
	if count == 0 {
		return errCandidateDNS
	}
	if count > maxDNSAnswers {
		return errCandidateTooManyAddresses
	}
	return nil
}

func resolveCandidate(ctx context.Context, lookup lookupIPFunc, domain string, excluded []netip.Prefix) ([]netip.Addr, error) {
	// An absolute DNS name prevents resolver search suffixes from changing the admitted name.
	ips, err := lookup(ctx, "ip", domain+".")
	if err != nil {
		return nil, errCandidateDNS
	}
	if reason := candidateLookupFailure(len(ips)); reason != nil {
		return nil, reason
	}
	for _, ip := range ips {
		if !DestinationAllowed(ip, excluded) {
			return nil, errUnsafeDestination
		}
	}
	// Return the canonical set (IPv4 before IPv6, sorted, deduplicated) so every
	// resolved address is probed in an order independent of the resolver reply.
	return canonicalAddrSet(ips), nil
}

func guardedDial(dial dialContextFunc, selected netip.Addr, excluded []netip.Prefix) dialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target, err := netip.ParseAddrPort(address)
		if err != nil || network != "tcp" || target.Port() != 443 || target.Addr() != selected || !DestinationAllowed(target.Addr(), excluded) {
			return nil, errUnsafeDestination
		}
		return dial(ctx, network, address)
	}
}
