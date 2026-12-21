package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// The server-scoped SNI workflow endpoints read retained catalog reference
// data and manage explicit per-server scan authorizations. None of them
// probes an origin, starts a scan, imports a catalog snapshot, changes a
// server's SNI target or enables the catalog refresh switch. Imported catalog
// rows stay reference-only until an administrator explicitly authorizes one
// named hostname for one server through these endpoints.

const (
	sniWorkflowReadTimeout  = 10 * time.Second
	sniWorkflowWriteTimeout = 10 * time.Second
	sniWorkflowMaxBody      = 4 * 1024
)

type sniWorkflowSnapshot struct {
	Month          string    `json:"month"`
	Stale          bool      `json:"stale"`
	FreshnessKnown bool      `json:"freshness_known"`
	SourceURL      string    `json:"source_url"`
	ImportedAt     time.Time `json:"imported_at"`
	Attribution    string    `json:"attribution"`
}

type sniWorkflowCandidate struct {
	Hostname         string `json:"hostname"`
	Origin           string `json:"origin"`
	PopularityBucket int    `json:"popularity_bucket"`
	Snapshot         string `json:"snapshot"`
	Authorized       bool   `json:"authorized"`
	GlobalAuthorized bool   `json:"global_authorized"`
}

type sniWorkflowState struct {
	ServerName            string                          `json:"server_name"`
	Country               string                          `json:"country"`
	Snapshot              *sniWorkflowSnapshot            `json:"snapshot"`
	RefreshEnabled        bool                            `json:"refresh_enabled"`
	Candidates            []sniWorkflowCandidate          `json:"candidates"`
	Count                 int                             `json:"count"`
	Total                 int                             `json:"total"`
	Limit                 int                             `json:"limit"`
	Authorized            []models.SNIServerAuthorization `json:"authorized"`
	GlobalAuthorizedCount int                             `json:"global_authorized_count"`
	ScanEligible          bool                            `json:"scan_eligible"`
}

type sniAuthorizationRequest struct {
	Domain string `json:"domain"`
}

// RealitySNIWorkflowHandler handles GET /api/servers/{server_id}/reality/sni-workflow.
//
// It answers from retained state only: the server row, the server's literal
// IP looked up in the existing GeoDB table, retained catalog snapshots and
// entries, and persisted per-server authorizations. It performs no probe, no
// scan, no authorization write and no catalog fetch.
func (h *Handlers) RealitySNIWorkflowHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	limit, err := parseSNICatalogLimit(r.URL.Query().Get("limit"))
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return
	}
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniWorkflowReadTimeout)
	defer cancel()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	state, err := h.sniWorkflowState(ctx, server, limit)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI workflow state")
		return
	}
	h.JSON(w, http.StatusOK, state)
}

// AuthorizeRealitySNIDomainHandler handles
// POST /api/servers/{server_id}/reality/sni-authorizations {domain}.
//
// It persists exactly one explicit authorization for the named candidate of
// the server's retained country snapshot, with that snapshot's provenance.
// It does not probe, scan, authorize any other domain, change the server's
// SNI target or enable catalog refresh. An already authorized domain is
// idempotent and keeps its original record. The response is the authoritative
// updated workflow state.
func (h *Handlers) AuthorizeRealitySNIDomainHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}
	domain, ok := h.decodeSniAuthorizationDomain(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniWorkflowWriteTimeout)
	defer cancel()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	country := h.sniWorkflowServerCountry(server)
	if country == "" {
		h.JSONError(w, http.StatusNotFound, "sni_candidate_not_found", "Server country is unknown; no retained catalog candidate can be authorized")
		return
	}
	entry, found, err := h.db.LookupSNICatalogEntry(ctx, country, domain)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog entry")
		return
	}
	if !found {
		h.JSONError(w, http.StatusNotFound, "sni_candidate_not_found", "Domain is not a candidate in the retained country snapshot")
		return
	}
	record, created, err := h.db.AuthorizeSNIServerDomain(ctx, server.ID, domain, entry.Country, entry.Snapshot, h.sniCatalogEvaluatedAt())
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to store scan authorization")
		return
	}
	h.audit(r, "server.reality_sni_authorize", map[string]any{
		"server_id": server.ID,
		"domain":    record.Domain,
		"country":   record.Country,
		"snapshot":  record.Snapshot,
		"created":   created,
	})
	state, err := h.sniWorkflowState(ctx, server, sniCatalogDefaultLimit)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI workflow state")
		return
	}
	h.JSON(w, http.StatusOK, state)
}

// RevokeRealitySNIDomainHandler handles
// POST /api/servers/{server_id}/reality/sni-authorizations/revoke {domain}.
//
// It removes one server's explicit authorization for the named domain.
// Revocation is idempotent for that server and changes the effective scan
// admission and evidence scope for future scans. It does not probe, scan,
// change the server's SNI target or delete unrelated evidence.
func (h *Handlers) RevokeRealitySNIDomainHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}
	domain, ok := h.decodeSniAuthorizationDomain(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniWorkflowWriteTimeout)
	defer cancel()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	removed, err := h.db.RevokeSNIServerDomain(ctx, server.ID, domain)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to revoke scan authorization")
		return
	}
	h.audit(r, "server.reality_sni_revoke", map[string]any{
		"server_id": server.ID,
		"domain":    domain,
		"removed":   removed,
	})
	state, err := h.sniWorkflowState(ctx, server, sniCatalogDefaultLimit)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI workflow state")
		return
	}
	h.JSON(w, http.StatusOK, state)
}

func (h *Handlers) decodeSniAuthorizationDomain(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sniWorkflowMaxBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		h.JSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return "", false
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return "", false
	}
	var req sniAuthorizationRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return "", false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return "", false
	}
	domain, err := snicatalog.NormalizeHostname(req.Domain)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "domain must be a valid DNS hostname (no IP literal, URL, port or credentials)")
		return "", false
	}
	return domain, true
}

// sniWorkflowState assembles the server-scoped workflow read model from
// retained state. authorized lists every persisted per-server record even when
// the server's country or the retained snapshot changed, while candidates are
// bounded to the current retained country snapshot in the existing catalog
// order.
func (h *Handlers) sniWorkflowState(ctx context.Context, server *models.Server, limit int) (sniWorkflowState, error) {
	state := sniWorkflowState{
		ServerName:     server.Name,
		Country:        h.sniWorkflowServerCountry(server),
		RefreshEnabled: h.sniCatalogRefreshEnabled(),
		Candidates:     []sniWorkflowCandidate{},
		Limit:          limit,
	}
	authorized, err := h.db.ListSNIServerAuthorizations(ctx, server.ID)
	if err != nil {
		return sniWorkflowState{}, err
	}
	state.Authorized = authorized
	localSet := make(map[string]struct{}, len(authorized))
	for _, record := range authorized {
		localSet[record.Domain] = struct{}{}
	}

	globalDomains, globalOK := h.configuredAuthorizedScanDomains()
	if !globalOK {
		globalDomains = nil
	}
	globalSet := make(map[string]struct{}, len(globalDomains))
	for _, domain := range globalDomains {
		globalSet[domain] = struct{}{}
	}
	state.GlobalAuthorizedCount = len(globalDomains)
	state.ScanEligible = len(authorized) > 0 || len(globalDomains) > 0

	if state.Country == "" {
		return state, nil
	}
	snapshots, err := h.db.GetSNICatalogSnapshots(ctx)
	if err != nil {
		return sniWorkflowState{}, err
	}
	var retained *models.SNICatalogSnapshot
	for i := range snapshots {
		if snapshots[i].Country == state.Country {
			retained = &snapshots[i]
			break
		}
	}
	if retained == nil {
		return state, nil
	}
	state.Snapshot = &sniWorkflowSnapshot{
		Month:          retained.Snapshot,
		Stale:          snicatalog.SnapshotStale(retained.Snapshot, h.sniCatalogEvaluatedAt()),
		FreshnessKnown: snicatalog.ValidSnapshot(retained.Snapshot),
		SourceURL:      retained.SourceURL,
		ImportedAt:     retained.ImportedAt,
		Attribution:    snicatalog.Attribution,
	}
	entries, total, err := h.db.SearchSNICatalog(ctx, "", state.Country, limit)
	if err != nil {
		return sniWorkflowState{}, err
	}
	state.Total = total
	for _, entry := range entries {
		_, local := localSet[entry.Hostname]
		_, global := globalSet[entry.Hostname]
		state.Candidates = append(state.Candidates, sniWorkflowCandidate{
			Hostname:         entry.Hostname,
			Origin:           entry.Origin,
			PopularityBucket: entry.PopularityBucket,
			Snapshot:         entry.Snapshot,
			Authorized:       local,
			GlobalAuthorized: global,
		})
	}
	state.Count = len(state.Candidates)
	return state, nil
}

// sniWorkflowServerCountry resolves the server's country from the existing
// GeoDB path using its literal configured deployment IP. A hostname, an
// unresolvable address or a non-IPv4 literal is explicitly unknown (empty
// string); no external geolocation or manual override exists.
func (h *Handlers) sniWorkflowServerCountry(server *models.Server) string {
	if server == nil {
		return ""
	}
	ip, _, literal := scanDeploymentHost(server.Host)
	if !literal {
		return ""
	}
	geo := h.sniGeoDB
	if geo == nil {
		loaded, err := geodb.DefaultGeoDB()
		if err != nil {
			return ""
		}
		geo = loaded
	}
	_, country, found := geo.Lookup(net.IP(ip.AsSlice()))
	if !found {
		return ""
	}
	country = strings.ToLower(country)
	if !snicatalog.ValidCountry(country) {
		return ""
	}
	return country
}

// serverAuthorizedScanDomains returns this server's explicit persisted
// authorization domains in deterministic order. They join the global
// REALITY_SCAN_DOMAINS list at scan admission and in the evidence-cache scope.
func (h *Handlers) serverAuthorizedScanDomains(ctx context.Context, serverID int64) ([]string, error) {
	if h == nil || h.db == nil {
		return nil, errors.New("scan authorization store unavailable")
	}
	records, err := h.db.ListSNIServerAuthorizations(ctx, serverID)
	if err != nil {
		return nil, err
	}
	domains := make([]string, 0, len(records))
	for _, record := range records {
		domains = append(domains, record.Domain)
	}
	return domains, nil
}

// effectiveAuthorizedScanDomains is the normalized union of the global
// REALITY_SCAN_DOMAINS list and this server's explicit authorizations, which
// is the effective admission set and evidence-scope identity.
func (h *Handlers) effectiveAuthorizedScanDomains(ctx context.Context, server *models.Server) ([]string, bool) {
	if server == nil {
		return nil, false
	}
	global, ok := h.configuredAuthorizedScanDomains()
	if !ok {
		return nil, false
	}
	local, err := h.serverAuthorizedScanDomains(ctx, server.ID)
	if err != nil {
		return nil, false
	}
	combined := make([]string, 0, len(global)+len(local))
	combined = append(combined, global...)
	combined = append(combined, local...)
	names, err := scanner.NormalizedAuthorizedTargets(combined)
	if err != nil {
		return nil, false
	}
	return names, true
}
