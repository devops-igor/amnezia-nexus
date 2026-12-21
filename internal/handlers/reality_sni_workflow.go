package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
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
	ServerName string `json:"server_name"`
	// ServerHost and HostFingerprint are the current host identity a
	// confirmation is bound to. The panel echoes them back with an
	// authorization so a stale view cannot attest a replacement host.
	ServerHost            string                          `json:"server_host"`
	HostFingerprint       string                          `json:"host_fingerprint"`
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
	Domain              string `json:"domain"`
	PermissionConfirmed bool   `json:"permission_confirmed"`
	// ServerHost and HostFingerprint are the host identity the operator's view
	// presented for the confirmation. Authorization requires them and the
	// store compares them with the current identity at commit.
	ServerHost      string `json:"server_host"`
	HostFingerprint string `json:"host_fingerprint"`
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
// POST /api/servers/{server_id}/reality/sni-authorizations
// {domain, permission_confirmed}.
//
// It requires the operator's explicit permission attestation: a missing or
// false permission_confirmed, or a missing presented host identity, is refused
// with a typed 400 error and persists nothing. The attestation is bound to the
// host identity the panel presented (host and verified SSH host fingerprint)
// and the store compares it with the current identity inside the committing
// transaction, so a stale view of a replacement host is refused with 409 and
// must be refreshed and confirmed again. It persists exactly one explicit
// authorization for the named candidate of the server's retained country
// snapshot, with that snapshot's provenance, the presented host identity and
// the attestation marker. It does not probe, scan, authorize any other domain,
// change the server's SNI target or enable catalog refresh. An already active
// grant is idempotent and keeps its original record; a stale grant (legacy
// unattested row or one bound to a previous host/fingerprint) is replaced and
// advances the generation. The response is the authoritative updated workflow
// state.
func (h *Handlers) AuthorizeRealitySNIDomainHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniWorkflowWriteTimeout)
	defer cancel()
	server, req, ok := h.sniWorkflowRequestServer(w, r, ctx, true)
	if !ok {
		return
	}
	grant, ok := h.sniWorkflowGrantRequest(w, ctx, server, req)
	if !ok {
		return
	}
	record, created, err := h.db.AuthorizeSNIServerDomain(ctx, grant)
	if err != nil {
		h.writeSNIGrantError(w, err)
		return
	}
	h.audit(r, "server.reality_sni_authorize", map[string]any{
		"server_id":            server.ID,
		"domain":               record.Domain,
		"country":              record.Country,
		"snapshot":             record.Snapshot,
		"server_host":          record.ServerHost,
		"host_fingerprint":     record.HostFingerprint,
		"permission_confirmed": record.PermissionConfirmed,
		"authorized_at":        record.AuthorizedAt.UTC().Format(time.RFC3339),
		"created":              created,
	})
	h.writeSNIWorkflowState(w, ctx, server)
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
	ctx, cancel := context.WithTimeout(r.Context(), sniWorkflowWriteTimeout)
	defer cancel()
	server, req, ok := h.sniWorkflowRequestServer(w, r, ctx, false)
	if !ok {
		return
	}
	removed, err := h.db.RevokeSNIServerDomain(ctx, server.ID, req.Domain)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to revoke scan authorization")
		return
	}
	h.audit(r, "server.reality_sni_revoke", map[string]any{
		"server_id": server.ID,
		"domain":    req.Domain,
		"removed":   removed,
	})
	h.writeSNIWorkflowState(w, ctx, server)
}

// sniWorkflowRequestServer parses the server id, validates the named domain
// and permission attestation from the request body and loads the server row.
// requireAttestation is true only for authorization: a missing or false
// permission_confirmed, or an attestation without the host identity the
// operator saw, is refused with a typed 400 error before any write. It writes
// the error response itself and reports false when any step fails.
func (h *Handlers) sniWorkflowRequestServer(w http.ResponseWriter, r *http.Request, ctx context.Context, requireAttestation bool) (*models.Server, sniAuthorizationRequest, bool) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return nil, sniAuthorizationRequest{}, false
	}
	req, ok := h.decodeSniAuthorizationRequest(w, r)
	if !ok {
		return nil, sniAuthorizationRequest{}, false
	}
	if requireAttestation && !req.PermissionConfirmed {
		h.JSONError(w, http.StatusBadRequest, "permission_attestation_required", "Confirm that you have permission from the domain owner before authorizing a scan target")
		return nil, sniAuthorizationRequest{}, false
	}
	if requireAttestation && req.ServerHost == "" {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "The confirmed host identity is required to bind the permission attestation")
		return nil, sniAuthorizationRequest{}, false
	}
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return nil, sniAuthorizationRequest{}, false
	}
	return server, req, true
}

// sniWorkflowGrantRequest checks the client-facing preconditions. The
// operator's confirmation is bound to the host identity the panel presented;
// a host or verified SSH fingerprint change between that view and this write
// is refused so the operator must confirm the replacement host explicitly.
// The store rechecks the same submitted identity inside the committing
// transaction, so a change after this read is refused too.
func (h *Handlers) sniWorkflowGrantRequest(w http.ResponseWriter, ctx context.Context, server *models.Server, req sniAuthorizationRequest) (database.SNIServerAuthorizationRequest, bool) {
	domain := req.Domain
	if _, err := scanner.NormalizedAuthorizedTargets([]string{domain}); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Domain is not a supported scan hostname")
		return database.SNIServerAuthorizationRequest{}, false
	}
	fingerprint, err := h.db.GetKnownHostFingerprint(ctx, server.ID)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read server host fingerprint")
		return database.SNIServerAuthorizationRequest{}, false
	}
	if req.ServerHost != server.Host || req.HostFingerprint != fingerprint {
		h.JSONError(w, http.StatusConflict, "sni_candidate_changed", "The server host, verified SSH fingerprint or catalog candidate changed; reload SNI workflow state")
		return database.SNIServerAuthorizationRequest{}, false
	}
	entry, ok := h.sniWorkflowCatalogCandidate(w, ctx, server, domain)
	if !ok {
		return database.SNIServerAuthorizationRequest{}, false
	}
	global, err := h.globalScanDomains()
	if err != nil {
		h.JSONError(w, http.StatusConflict, "invalid_authorized_inventory", "The configured global scan inventory is invalid")
		return database.SNIServerAuthorizationRequest{}, false
	}
	return database.SNIServerAuthorizationRequest{
		ServerID: server.ID, ServerHost: req.ServerHost, HostFingerprint: req.HostFingerprint,
		Domain: domain, Country: entry.Country, Snapshot: entry.Snapshot,
		GlobalDomains: global, MaxTargets: scanner.MaxCandidates, AuthorizedAt: h.sniCatalogEvaluatedAt(),
		PermissionConfirmed: true,
	}, true
}

func (h *Handlers) writeSNIGrantError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, database.ErrSNIServerCandidateChanged):
		h.JSONError(w, http.StatusConflict, "sni_candidate_changed", "The server host, verified SSH fingerprint or catalog candidate changed; reload SNI workflow state")
	case errors.Is(err, database.ErrSNIServerAuthorizationLimit):
		h.JSONError(w, http.StatusConflict, "sni_authorization_limit", "The authorized scan inventory is full")
	default:
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to store scan authorization")
	}
}

// sniWorkflowCatalogCandidate resolves the named domain against the server's
// retained country snapshot, refusing an unknown country or a domain that is
// not an exact candidate of that snapshot.
func (h *Handlers) sniWorkflowCatalogCandidate(w http.ResponseWriter, ctx context.Context, server *models.Server, domain string) (models.SNICatalogEntry, bool) {
	country := h.sniWorkflowServerCountry(server)
	if country == "" {
		h.JSONError(w, http.StatusNotFound, "sni_candidate_not_found", "Server country is unknown; no retained catalog candidate can be authorized")
		return models.SNICatalogEntry{}, false
	}
	entry, found, err := h.db.LookupSNICatalogEntry(ctx, country, domain)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog entry")
		return models.SNICatalogEntry{}, false
	}
	if !found {
		h.JSONError(w, http.StatusNotFound, "sni_candidate_not_found", "Domain is not a candidate in the retained country snapshot")
		return models.SNICatalogEntry{}, false
	}
	return entry, true
}

func (h *Handlers) writeSNIWorkflowState(w http.ResponseWriter, ctx context.Context, server *models.Server) {
	state, err := h.sniWorkflowState(ctx, server, sniCatalogDefaultLimit)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI workflow state")
		return
	}
	h.JSON(w, http.StatusOK, state)
}

func (h *Handlers) decodeSniAuthorizationRequest(w http.ResponseWriter, r *http.Request) (sniAuthorizationRequest, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAuthorizationRequest{}, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sniWorkflowMaxBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		h.JSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return sniAuthorizationRequest{}, false
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAuthorizationRequest{}, false
	}
	var req sniAuthorizationRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAuthorizationRequest{}, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAuthorizationRequest{}, false
	}
	domain, err := snicatalog.NormalizeHostname(req.Domain)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "domain must be a valid DNS hostname (no IP literal, URL, port or credentials)")
		return sniAuthorizationRequest{}, false
	}
	req.Domain = domain
	return req, true
}

// sniWorkflowState assembles the server-scoped workflow read model from
// retained state. authorized lists only the active per-server records (stored
// host and verified fingerprint match the current server and the permission
// attestation is present); stale grants are hidden until explicit
// re-authorization replaces them. Candidates are bounded to the current
// retained country snapshot in the existing catalog order.
func (h *Handlers) sniWorkflowState(ctx context.Context, server *models.Server, limit int) (sniWorkflowState, error) {
	authorized, err := h.db.ListSNIServerAuthorizations(ctx, server.ID)
	if err != nil {
		return sniWorkflowState{}, err
	}
	fingerprint, err := h.db.GetKnownHostFingerprint(ctx, server.ID)
	if err != nil {
		return sniWorkflowState{}, err
	}
	globalDomains, globalErr := h.globalScanDomains()
	effective, admissionErr := effectiveScanDomains(globalDomains, authorized)

	state := sniWorkflowState{
		ServerName:            server.Name,
		ServerHost:            server.Host,
		HostFingerprint:       fingerprint,
		Country:               h.sniWorkflowServerCountry(server),
		RefreshEnabled:        h.sniCatalogRefreshEnabled(),
		Candidates:            []sniWorkflowCandidate{},
		Limit:                 limit,
		Authorized:            authorized,
		GlobalAuthorizedCount: len(globalDomains),
		ScanEligible:          globalErr == nil && admissionErr == nil && len(effective) > 0,
	}
	if state.Country == "" {
		return state, nil
	}
	retained, entries, total, err := h.db.ReadSNICountryCatalog(ctx, state.Country, limit)
	if err != nil {
		return sniWorkflowState{}, err
	}
	if retained == nil {
		return state, nil
	}
	state.Snapshot = h.sniWorkflowSnapshotView(*retained)
	state.Total = total
	state.Candidates = sniWorkflowCandidates(entries, authorized, globalDomains)
	state.Count = len(state.Candidates)
	return state, nil
}

func (h *Handlers) sniWorkflowSnapshotView(retained models.SNICatalogSnapshot) *sniWorkflowSnapshot {
	return &sniWorkflowSnapshot{
		Month:          retained.Snapshot,
		Stale:          snicatalog.SnapshotStale(retained.Snapshot, h.sniCatalogEvaluatedAt()),
		FreshnessKnown: snicatalog.ValidSnapshot(retained.Snapshot),
		SourceURL:      retained.SourceURL,
		ImportedAt:     retained.ImportedAt,
		Attribution:    snicatalog.Attribution,
	}
}

func sniWorkflowCandidates(entries []models.SNICatalogEntry, local []models.SNIServerAuthorization, global []string) []sniWorkflowCandidate {
	candidates := make([]sniWorkflowCandidate, 0, len(entries))
	for _, entry := range entries {
		authorized := slices.ContainsFunc(local, func(record models.SNIServerAuthorization) bool {
			return record.Domain == entry.Hostname
		})
		candidates = append(candidates, sniWorkflowCandidate{
			Hostname:         entry.Hostname,
			Origin:           entry.Origin,
			PopularityBucket: entry.PopularityBucket,
			Snapshot:         entry.Snapshot,
			Authorized:       authorized,
			GlobalAuthorized: slices.Contains(global, entry.Hostname),
		})
	}
	return candidates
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
