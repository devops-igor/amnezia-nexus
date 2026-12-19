package handlers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

const (
	maxManagedScanHosts   = 512
	maxManagedScanAnswers = 64
)

var errNonLiteralScanHost = errors.New("scan admission host requires resolution")

// scanExclusionMaterial is the raw panel-visible admission material read once
// to build one generation's effective exclusions or to rebuild the current
// evidence-cache scope locally.
type scanExclusionMaterial struct {
	configured   []string
	interfaceIPs []string
	deployment   netip.Addr
	hosts        []string
}

func (m scanExclusionMaterial) fixedAddresses() []string {
	addresses := make([]string, 0, len(m.configured)+len(m.interfaceIPs)+1)
	addresses = append(addresses, m.configured...)
	addresses = append(addresses, m.interfaceIPs...)
	if m.deployment.IsValid() {
		addresses = append(addresses, m.deployment.String())
	}
	return addresses
}

// scanExclusions returns the effective admission exclusions for a generation,
// its unsupported address families and whether the exclusion set was built
// from literal inputs only. A literal-only set comes from one pure assembly
// that the read-time scope proof also uses, so a captured scope cannot drift
// from the rebuilt one.
func (h *Handlers) scanExclusions(ctx context.Context, serverIP netip.Addr, deployment scanner.DeploymentProbe) ([]netip.Prefix, []string, bool, error) {
	material, err := h.readScanExclusionMaterial(ctx, serverIP)
	if err != nil {
		return nil, nil, false, err
	}
	literalExcluded, literal, err := assembleLiteralScanExclusions(material)
	if err != nil {
		return nil, nil, false, err
	}
	if literal {
		return literalExcluded, nil, true, nil
	}
	// A managed or panel hostname still resolves live, as before; only reuse
	// is withheld because the set is not locally provable.
	excluded, err := parseScanExclusions(material.fixedAddresses())
	if err != nil {
		return nil, nil, false, err
	}
	lookup := net.DefaultResolver.LookupNetIP
	if h.scanPanelLookup != nil {
		lookup = h.scanPanelLookup
	}
	excluded, err = resolveScanInfrastructure(ctx, material.hosts, excluded, lookup)
	if err != nil {
		return nil, nil, false, err
	}
	excluded, unsupported, err := resolveDeploymentScanInfrastructure(ctx, material.hosts, excluded, deployment)
	if err != nil {
		return nil, nil, false, err
	}
	return excluded, unsupported, false, nil
}

// readScanExclusionMaterial performs the reads both effective exclusion
// assembly and the read-time scope proof share, so neither approximates the
// other's inputs.
func (h *Handlers) readScanExclusionMaterial(ctx context.Context, deployment netip.Addr) (scanExclusionMaterial, error) {
	hosts, err := h.managedScanHosts(ctx)
	if err != nil {
		return scanExclusionMaterial{}, err
	}
	var configured []string
	if h.cfg != nil {
		configured = scanConfigList(h.cfg.RealityScanExcluded)
	}
	if len(configured) > maxManagedScanHosts {
		return scanExclusionMaterial{}, errors.New("scan infrastructure exceeds configured exclusion limit")
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return scanExclusionMaterial{}, err
	}
	interfaceIPs := make([]string, 0, len(interfaces))
	for _, addr := range interfaces {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return scanExclusionMaterial{}, errors.New("invalid panel interface address")
		}
		interfaceIPs = append(interfaceIPs, prefix.Addr().String())
	}
	return scanExclusionMaterial{
		configured:   configured,
		interfaceIPs: interfaceIPs,
		deployment:   deployment,
		hosts:        hosts,
	}, nil
}

func appendLiteralHostExclusions(excluded []netip.Prefix, hosts []string) ([]netip.Prefix, error) {
	for _, endpoint := range hosts {
		host := scanEndpointHost(endpoint)
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, errNonLiteralScanHost
		}
		excluded = append(excluded, scanHostPrefix(ip))
	}
	return excluded, nil
}

// assembleLiteralScanExclusions is the one pure literal-input exclusion
// assembly used both to record a generation's effective prefixes when every
// input is literal and to rebuild the current scope proof. It performs no
// panel or remote DNS, SSH or TLS: an entry or managed host that needs
// resolution marks the literal set unverified while keeping the literal subset
// deterministic for the caller's refusal.
func assembleLiteralScanExclusions(material scanExclusionMaterial) ([]netip.Prefix, bool, error) {
	excluded, err := parseScanExclusions(material.fixedAddresses())
	if err != nil {
		return nil, false, err
	}
	verified := material.deployment.IsValid()
	literalExcluded, literalErr := appendLiteralHostExclusions(excluded, material.hosts)
	if literalErr == nil {
		return literalExcluded, verified, nil
	}
	if !errors.Is(literalErr, errNonLiteralScanHost) {
		return nil, false, literalErr
	}
	for _, endpoint := range material.hosts {
		host := scanEndpointHost(endpoint)
		if ip, err := netip.ParseAddr(host); err == nil {
			literalExcluded = append(literalExcluded, scanHostPrefix(ip))
		}
	}
	return literalExcluded, false, nil
}

// currentScanExclusionPrefixStrings rebuilds the canonical exclusion prefix
// set from current literal inputs only using the same pure assembly. Any input
// needing resolution or failing validation marks the scope unverified, so it
// can only refuse reuse.
func currentScanExclusionPrefixStrings(material scanExclusionMaterial) ([]string, bool) {
	prefixes, literal, err := assembleLiteralScanExclusions(material)
	if err != nil {
		return []string{}, false
	}
	return canonicalPrefixStrings(prefixes), literal
}

func canonicalPrefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		out = append(out, prefix.Masked().String())
	}
	return sortedUniqueStrings(out)
}

func (h *Handlers) managedScanHosts(ctx context.Context) ([]string, error) {
	hosts, err := h.db.ReadScanInfrastructure(ctx, maxManagedScanHosts+1)
	if err != nil {
		return nil, err
	}
	if len(hosts) > maxManagedScanHosts {
		return nil, errors.New("scan infrastructure exceeds host limit")
	}
	panelHosts, err := h.scanPanelHosts(ctx)
	if err != nil {
		return nil, err
	}
	return append(hosts, panelHosts...), nil
}

func (h *Handlers) scanPanelHosts(ctx context.Context) ([]string, error) {
	var hosts []string
	if h.cfg != nil && h.cfg.Host != "" {
		hosts = append(hosts, h.cfg.Host)
	}
	vpnConfig, err := h.db.GetVPNConfig(ctx)
	if err != nil {
		return nil, err
	}
	if endpoint := strings.TrimSpace(vpnConfig.PublicEndpoint); endpoint != "" {
		hosts = append(hosts, endpoint)
	}
	for _, key := range []string{"VPN_PUBLIC_ENDPOINT", "PUBLIC_ENDPOINT", "PUBLIC_IP"} {
		if endpoint := strings.TrimSpace(os.Getenv(key)); endpoint != "" {
			hosts = append(hosts, endpoint)
		}
	}
	return hosts, nil
}

func parseScanExclusions(addresses []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		if ip, err := netip.ParseAddr(address); err == nil {
			out = append(out, scanHostPrefix(ip))
			continue
		}
		p, err := netip.ParsePrefix(address)
		if err != nil || p.Addr().Is4In6() {
			return nil, errors.New("invalid managed scan exclusion")
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func scanHostPrefix(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	return netip.PrefixFrom(ip, ip.BitLen())
}

func resolveScanInfrastructure(ctx context.Context, hosts []string, excluded []netip.Prefix, lookup func(context.Context, string, string) ([]netip.Addr, error)) ([]netip.Prefix, error) {
	for _, endpoint := range hosts {
		host := scanEndpointHost(endpoint)
		if ip, err := netip.ParseAddr(host); err == nil {
			excluded = append(excluded, scanHostPrefix(ip))
			continue
		}
		ips, err := lookup(ctx, "ip", host)
		if err != nil || len(ips) == 0 || len(ips) > maxManagedScanAnswers {
			return nil, errors.New("could not resolve managed scan infrastructure")
		}
		for _, ip := range ips {
			excluded = append(excluded, scanHostPrefix(ip))
		}
	}
	return excluded, nil
}

// resolveDeploymentScanInfrastructure adds the addresses managed hostnames
// resolve to in the deployment resolver view, which is the view candidate
// admission uses. Every family the deployment host can measure must be
// resolved completely here: an answers family contributes every address, a
// terminal no_data family contributes none, an explicitly unsupported family
// is recorded for candidate admission, and unknown or error for a measurable
// family refuses. Answers or no_data for a family another managed name
// reported unsupported is contradictory socket capability evidence and also
// refuses.
func resolveDeploymentScanInfrastructure(ctx context.Context, hosts []string, excluded []netip.Prefix, deployment scanner.DeploymentProbe) ([]netip.Prefix, []string, error) {
	if deployment == nil {
		return nil, nil, errors.New("deployment resolver unavailable for managed scan infrastructure")
	}
	var families familyCompleteness
	for _, endpoint := range hosts {
		host := scanEndpointHost(endpoint)
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		observation, err := resolveManagedDeploymentObservation(ctx, deployment, host)
		if err != nil {
			return nil, nil, err
		}
		if err := families.recordObservation(observation); err != nil {
			return nil, nil, err
		}
		excluded = append(excluded, observationPrefixes(observation.Addresses)...)
	}
	return excluded, families.unsupportedFamilies(), nil
}

func resolveManagedDeploymentObservation(ctx context.Context, deployment scanner.DeploymentProbe, host string) (scanner.ResolveObservation, error) {
	observation, err := deployment.Resolve(ctx, host)
	if err != nil || len(observation.Addresses) > maxManagedScanAnswers || observation.Validate() != nil {
		return scanner.ResolveObservation{}, errors.New("could not resolve managed scan infrastructure in deployment view")
	}
	return observation, nil
}

func observationPrefixes(addresses []netip.Addr) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, ip := range addresses {
		prefixes = append(prefixes, scanHostPrefix(ip))
	}
	return prefixes
}

// familyCompleteness folds every managed hostname into per-family inventory
// completeness, refusing contradictory socket-family evidence across names.
type familyCompleteness struct {
	unsupported map[string]bool
	complete    map[string]bool
}

var managedScanFamilies = []string{"ipv4", "ipv6"}

func (c *familyCompleteness) recordObservation(observation scanner.ResolveObservation) error {
	if c.unsupported == nil {
		c.unsupported = map[string]bool{}
		c.complete = map[string]bool{}
	}
	for _, family := range managedScanFamilies {
		if err := c.recordStatus(family, observation.StatusFor(family)); err != nil {
			return err
		}
	}
	return nil
}

func (c *familyCompleteness) recordStatus(family string, status scanner.FamilyStatus) error {
	switch status {
	case scanner.FamilyStatusAnswers, scanner.FamilyStatusNoData:
		return c.markComplete(family)
	case scanner.FamilyStatusUnsupported:
		return c.markUnsupported(family)
	default:
		return errors.New("managed scan infrastructure address family was not established")
	}
}

func (c *familyCompleteness) markComplete(family string) error {
	if c.unsupported[family] {
		return errors.New("managed scan infrastructure family status conflicts with its earlier unsupported report")
	}
	c.complete[family] = true
	return nil
}

func (c *familyCompleteness) markUnsupported(family string) error {
	if c.complete[family] {
		return errors.New("managed scan infrastructure family status conflicts with its earlier complete report")
	}
	c.unsupported[family] = true
	return nil
}

func (c *familyCompleteness) unsupportedFamilies() []string {
	var families []string
	for _, family := range managedScanFamilies {
		if c.unsupported[family] {
			families = append(families, family)
		}
	}
	return families
}

func scanEndpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return strings.Trim(endpoint, "[]")
}
