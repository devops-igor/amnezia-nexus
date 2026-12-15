package xray

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// installEndpoint is the REALITY endpoint the configuration that install
// applies actually uses: the SNI clients present and the destination host:port
// the runtime dials. Config preparation and target revalidation both derive it
// from resolveInstallEndpoint, so the endpoint that is checked cannot drift
// from the endpoint that is written.
type installEndpoint struct {
	serverName string
	dest       string
}

// resolveInstallEndpoint returns the effective REALITY endpoint of the
// configuration install will apply. A fresh config and an SNI change both
// write dest = serverName:443; otherwise the destination retained in the
// existing config is preserved exactly as written. The retained config is the
// one the runtime reads, so its destination is the endpoint that must be
// measured.
func resolveInstallEndpoint(existingParsed *XrayConfig, server *models.Server, requestedSNI string, hasServerName bool) installEndpoint {
	sni := requestedSNI
	dest := netJoinHostPort(sni, "443")
	if existingParsed == nil || len(existingParsed.Inbounds) == 0 {
		return installEndpoint{serverName: sni, dest: dest}
	}
	reality := existingParsed.Inbounds[0].StreamSettings.RealitySettings
	if !hasServerName {
		sni = resolveExistingServerName(reality, server, requestedSNI)
	}
	sniChanged := hasServerName && (len(reality.ServerNames) == 0 || reality.ServerNames[0] != sni)
	if !sniChanged {
		dest = reality.Dest
	}
	return installEndpoint{serverName: sni, dest: dest}
}

// validateInstallEndpoint refuses when the applied configuration would dial an
// endpoint that the deployment-host revalidation does not measure. Revalidation
// resolves the effective SNI on the deployment host and probes every resolved
// address on port 443 with that SNI, so the applied destination must be exactly
// that hostname on port 443. A retained destination that names a different
// host, a different port, an IP literal or no dialable host:port cannot be
// covered and is refused before any configuration change rather than rewritten.
func validateInstallEndpoint(endpoint installEndpoint, existingParsed *XrayConfig, hasServerName bool) error {
	target := strings.TrimSuffix(strings.TrimSpace(endpoint.serverName), ".")
	if target == "" {
		return fmt.Errorf("%w: no target hostname was selected", ErrTargetRevalidation)
	}
	if err := validateRetainedServerName(existingParsed, hasServerName); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint.dest))
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: destination %q is not a dialable host:port", ErrTargetRevalidation, endpoint.dest)
	}
	if !strings.EqualFold(strings.TrimSuffix(host, "."), target) {
		return fmt.Errorf("%w: destination %q is not the revalidated target %q; the endpoint the runtime dials cannot be verified",
			ErrTargetRevalidation, endpoint.dest, target)
	}
	if portNumber, err := strconv.Atoi(port); err != nil || portNumber != 443 {
		return fmt.Errorf("%w: destination %q uses port %s; only the measured port 443 can be verified",
			ErrTargetRevalidation, endpoint.dest, port)
	}
	return nil
}

// validateRetainedServerName refuses when the retained configuration is kept
// without a requested SNI and names no server_name, because the SNI the
// runtime presents then cannot be established from the config that is applied.
func validateRetainedServerName(existingParsed *XrayConfig, hasServerName bool) error {
	if existingParsed == nil || hasServerName || len(existingParsed.Inbounds) == 0 {
		return nil
	}
	serverNames := existingParsed.Inbounds[0].StreamSettings.RealitySettings.ServerNames
	if len(serverNames) == 0 || strings.TrimSpace(serverNames[0]) == "" {
		return fmt.Errorf("%w: the retained configuration names no server_name, so the presented SNI cannot be verified", ErrTargetRevalidation)
	}
	return nil
}
