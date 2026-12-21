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
type scanAuthorizationSet struct {
	domains    []string
	generation int64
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
	return scanAuthorizationSet{domains: domains, generation: generation}, err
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
