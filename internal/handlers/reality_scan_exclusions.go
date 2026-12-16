package handlers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
)

const maxManagedScanHosts = 512

func (h *Handlers) scanExclusions(ctx context.Context, serverIP netip.Addr) ([]netip.Prefix, error) {
	hosts, err := h.db.ReadScanInfrastructure(ctx, maxManagedScanHosts+1)
	if err != nil {
		return nil, err
	}
	if len(hosts) > maxManagedScanHosts {
		return nil, errors.New("scan infrastructure exceeds host limit")
	}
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
	excluded, err := parseScanExclusions(addresses)
	if err != nil {
		return nil, err
	}
	panelHosts, err := h.scanPanelHosts(ctx)
	if err != nil {
		return nil, err
	}
	return resolveScanInfrastructure(ctx, append(hosts, panelHosts...), excluded, net.DefaultResolver.LookupNetIP)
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
		if err != nil || len(ips) == 0 || len(ips) > 64 {
			return nil, errors.New("could not resolve managed scan infrastructure")
		}
		for _, ip := range ips {
			excluded = append(excluded, scanHostPrefix(ip))
		}
	}
	return excluded, nil
}

func scanEndpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return strings.Trim(endpoint, "[]")
}
