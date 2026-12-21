package handlers

import (
	"context"
	"slices"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// scanAuthorizationSet is the immutable admission snapshot issued before any
// probe. The epoch prevents a retired scope from reappearing if the same
// domains are authorized again. Zero means no per-server edit has occurred.
// Global targets stay independent of the per-server SSH host binding; local
// grants are carried with the host identity they were recorded against so a
// scan can verify them against the SSH peer it actually authenticated.
type scanAuthorizationSet struct {
	domains    []string
	generation int64
	global     []string
	local      []models.SNIServerAuthorization
	// localAdmitted is the subset of local-only grants whose recorded host
	// and verified fingerprint matched the generation the scan authenticated.
	localAdmitted []string
}

func (h *Handlers) scanAuthorization(ctx context.Context, serverID int64) (scanAuthorizationSet, error) {
	global, err := h.globalScanDomains()
	if err != nil {
		return scanAuthorizationSet{}, err
	}
	local, generation, err := h.db.SNIServerAuthorizations(ctx, serverID)
	if err != nil {
		return scanAuthorizationSet{}, err
	}
	domains, err := effectiveScanDomains(global, local)
	return scanAuthorizationSet{domains: domains, generation: generation, global: global, local: local}, err
}

// localGrantMatchesAuthenticatedHost reports whether one per-server grant is
// bound to the SSH host identity a scan generation authenticated. The stored
// fingerprint must be a canonical SHA-256 fingerprint equal to the presented
// key's fingerprint; an empty, malformed or different fingerprint is unknown
// or mismatched local scope and matches nothing.
func localGrantMatchesAuthenticatedHost(record models.SNIServerAuthorization, serverHost, authenticatedFingerprint string) bool {
	if !record.PermissionConfirmed {
		return false
	}
	recordHost := normalizeEvidenceDeploymentHost(record.ServerHost)
	if recordHost == "" || recordHost != normalizeEvidenceDeploymentHost(serverHost) {
		return false
	}
	stored, storedOK := canonicalSSHHostFingerprint(record.HostFingerprint)
	actual, actualOK := canonicalSSHHostFingerprint(authenticatedFingerprint)
	return storedOK && actualOK && stored == actual
}

// effectiveDomainsForHost returns the domains this authenticated generation may
// use: the independently configured global targets plus only the local grants
// bound to that host identity. Unknown or mismatched local scope fails closed.
func (a scanAuthorizationSet) effectiveDomainsForHost(serverHost, authenticatedFingerprint string) []string {
	domains := slices.Clone(a.global)
	for _, record := range a.local {
		if !localGrantMatchesAuthenticatedHost(record, serverHost, authenticatedFingerprint) {
			continue
		}
		if !slices.Contains(domains, record.Domain) {
			domains = append(domains, record.Domain)
		}
	}
	return domains
}

// ineligibleLocalDomains lists local-only grant domains that this authenticated
// generation may not exercise. A domain also configured globally stays
// admitted through that independent authorization.
func (a scanAuthorizationSet) ineligibleLocalDomains(serverHost, authenticatedFingerprint string) []string {
	var excluded []string
	for _, record := range a.local {
		if slices.Contains(a.global, record.Domain) {
			continue
		}
		if localGrantMatchesAuthenticatedHost(record, serverHost, authenticatedFingerprint) {
			continue
		}
		if !slices.Contains(excluded, record.Domain) {
			excluded = append(excluded, record.Domain)
		}
	}
	return excluded
}

// bindToAuthenticatedHost records the authorization one scan may exercise on
// the generation it authenticated. The evidence scope and later replacement
// generation checks derive from this verified snapshot.
func (a scanAuthorizationSet) bindToAuthenticatedHost(serverHost, authenticatedFingerprint string) scanAuthorizationSet {
	bound := a
	bound.domains = a.effectiveDomainsForHost(serverHost, authenticatedFingerprint)
	bound.localAdmitted = nil
	for _, record := range a.local {
		if slices.Contains(a.global, record.Domain) || !localGrantMatchesAuthenticatedHost(record, serverHost, authenticatedFingerprint) {
			continue
		}
		if !slices.Contains(bound.localAdmitted, record.Domain) {
			bound.localAdmitted = append(bound.localAdmitted, record.Domain)
		}
	}
	return bound
}

// admitsLocalGrantsForHost reports whether every local-only grant this scan
// admitted is still bound to the host identity of the supplied generation.
// A replacement SSH generation with a different identity must fail closed.
func (a scanAuthorizationSet) admitsLocalGrantsForHost(serverHost, authenticatedFingerprint string) bool {
	if len(a.localAdmitted) == 0 {
		return true
	}
	matched := a.effectiveDomainsForHost(serverHost, authenticatedFingerprint)
	for _, domain := range a.localAdmitted {
		if !slices.Contains(matched, domain) {
			return false
		}
	}
	return true
}

// globalScanDomains keeps the legacy validator (including the raw list size
// limit) and the original configured measurement order.
func (h *Handlers) globalScanDomains() ([]string, error) {
	var raw []string
	if h.cfg != nil {
		raw = scanConfigList(h.cfg.RealityScanDomains)
	}
	if _, err := scanner.NormalizedAuthorizedTargets(raw); err != nil {
		return nil, scanner.ErrInvalidConfiguration
	}
	ordered := make([]string, 0, len(raw))
	for _, domain := range raw {
		name := strings.ToLower(strings.TrimSuffix(domain, "."))
		if !slices.Contains(ordered, name) {
			ordered = append(ordered, name)
		}
	}
	return ordered, nil
}

func effectiveScanDomains(global []string, local []models.SNIServerAuthorization) ([]string, error) {
	domains := slices.Clone(global)
	for _, record := range local {
		if !slices.Contains(domains, record.Domain) {
			domains = append(domains, record.Domain)
		}
	}
	if _, err := scanner.NormalizedAuthorizedTargets(domains); err != nil {
		return nil, scanner.ErrInvalidConfiguration
	}
	return domains, nil
}
