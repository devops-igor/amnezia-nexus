package handlers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

const (
	maxManagedScanHosts   = 512
	maxManagedScanAnswers = 64
)

func (h *Handlers) scanExclusions(ctx context.Context, serverIP netip.Addr, deployment scanner.DeploymentProbe) ([]netip.Prefix, error) {
	hosts, err := h.managedScanHosts(ctx)
	if err != nil {
		return nil, err
	}
	excluded, err := h.fixedScanExclusions(serverIP)
	if err != nil {
		return nil, err
	}
	return h.resolveManagedScanHosts(ctx, hosts, excluded, deployment)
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

func (h *Handlers) fixedScanExclusions(serverIP netip.Addr) ([]netip.Prefix, error) {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	addresses := scanConfigList(h.cfg.RealityScanExcluded)
	if len(addresses) > maxManagedScanHosts {
		return nil, errors.New("scan infrastructure exceeds configured exclusion limit")
	}
	for _, addr := range interfaces {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return nil, errors.New("invalid panel interface address")
		}
		addresses = append(addresses, prefix.Addr().String())
	}
	addresses = append(addresses, serverIP.String())
	return parseScanExclusions(addresses)
}

func (h *Handlers) resolveManagedScanHosts(ctx context.Context, managed []string, excluded []netip.Prefix, deployment scanner.DeploymentProbe) ([]netip.Prefix, error) {
	lookup := net.DefaultResolver.LookupNetIP
	if h.scanPanelLookup != nil {
		lookup = h.scanPanelLookup
	}
	excluded, err := resolveScanInfrastructure(ctx, managed, excluded, lookup)
	if err != nil {
		return nil, err
	}
	return resolveDeploymentScanInfrastructure(ctx, managed, excluded, deployment)
}

func (h *Handlers) scanPanelHosts(ctx context.Context) ([]string, error) {
	var hosts []string
	if h.cfg.Host != "" {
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
// resolved completely here. A family the host reports it cannot use is not
// eligible for measurement on that host either, so no measurement can reach
// an address of that family and no exclusion is owed for it. An answer of a
// family the host also reports unavailable, uncertain DNS, an error, an empty
// answer and an over-cap answer all still fail closed.
func resolveDeploymentScanInfrastructure(ctx context.Context, hosts []string, excluded []netip.Prefix, deployment scanner.DeploymentProbe) ([]netip.Prefix, error) {
	if deployment == nil {
		return nil, errors.New("deployment resolver unavailable for managed scan infrastructure")
	}
	for _, endpoint := range hosts {
		host := scanEndpointHost(endpoint)
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		observation, err := deployment.Resolve(ctx, host)
		if err != nil || len(observation.Addresses) == 0 || len(observation.Addresses) > maxManagedScanAnswers ||
			contradictsUnavailableFamilies(observation) {
			return nil, errors.New("could not resolve managed scan infrastructure in deployment view")
		}
		for _, ip := range observation.Addresses {
			excluded = append(excluded, scanHostPrefix(ip))
		}
	}
	return excluded, nil
}

// contradictsUnavailableFamilies reports a deployment-view answer that carries
// an address of a family the host also reports it cannot use. Such a reply
// cannot describe a complete exclusion set, so it is refused rather than
// trusted.
func contradictsUnavailableFamilies(observation scanner.ResolveObservation) bool {
	for _, ip := range observation.Addresses {
		family := "ipv6"
		if ip.Unmap().Is4() {
			family = "ipv4"
		}
		if slices.Contains(observation.UnsupportedFamilies, family) {
			return true
		}
	}
	return false
}

func scanEndpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return strings.Trim(endpoint, "[]")
}
