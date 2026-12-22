package handlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// The imported CrUX catalog is searchable reference data, not target
// eligibility. These endpoints import, store and search the catalog; no path
// here authorizes a deployment target or starts a network probe.

const (
	sniCatalogRefreshTimeout = 90 * time.Second
	sniCatalogWriteTimeout   = 3 * time.Minute
	sniCatalogSearchTimeout  = 10 * time.Second
	sniCatalogDefaultLimit   = 50
	sniCatalogMaxLimit       = 200
	sniCatalogMaxQueryLen    = 128
)

// sniCatalogRefreshDisabledDetail is the exact gate message for a disabled
// refresh source, shared by the admin refresh endpoint and the automatic
// finder so both name the same switch and licensing reason.
const sniCatalogRefreshDisabledDetail = "The CrUX catalog refresh source is disabled; the upstream cache declares no license, so the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used"

// sniCatalogStoreError marks a snapshot storage failure so callers keep the
// distinct status mapping for it while a fetch or validation refusal stays a
// catalog refresh error.
type sniCatalogStoreError struct{ err error }

// newSNICatalogImporter builds the catalog importer for one configuration. An
// explicit SNI_CATALOG_UPSTREAM_BASE_URL replaces both pinned public upstream
// bases (raw files and the directory listing) with that one base, which the
// hosted Lifecycle E2E points at its local fixture server; empty keeps the
// pinned public upstream.
func newSNICatalogImporter(cfg *config.Config) *snicatalog.Importer {
	imp := snicatalog.NewImporter()
	if cfg != nil && cfg.SNICatalogUpstreamBaseURL != "" {
		imp.RawBaseURL = cfg.SNICatalogUpstreamBaseURL
		imp.ContentsBaseURL = cfg.SNICatalogUpstreamBaseURL
	}
	return imp
}

func (e sniCatalogStoreError) Error() string { return e.err.Error() }
func (e sniCatalogStoreError) Unwrap() error { return e.err }

type sniCatalogRefreshRequest struct {
	Country  string `json:"country"`
	Snapshot string `json:"snapshot,omitempty"`
}

type sniCatalogSnapshotResponse struct {
	models.SNICatalogSnapshot
	Stale bool `json:"stale"`
}

// SNICatalogRefreshHandler handles POST /api/admin/sni-catalog/refresh.
//
// It downloads, validates and stores one country snapshot on demand. The
// source is enabled by default and an explicit false disables it via
// SNI_CATALOG_REFRESH_ENABLED: when disabled, a refresh is refused before any
// fetch or write. A failed refresh writes nothing, so the previous snapshot and
// entries stay intact; there is no background refresher for this source.
func (h *Handlers) SNICatalogRefreshHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	if !h.sniCatalogRefreshEnabled() {
		h.JSONError(w, http.StatusForbidden, "sni_catalog_disabled", sniCatalogRefreshDisabledDetail)
		return
	}
	country, snapshot, ok := h.decodeSNICatalogRefreshRequest(w, r)
	if !ok {
		return
	}
	result, err := h.refreshSNICountryCatalog(r.Context(), country, snapshot)
	if err != nil {
		h.writeSNICatalogRefreshError(w, err)
		return
	}

	h.audit(r, "sni_catalog.refresh", map[string]any{
		"country":  result.Snapshot.Country,
		"snapshot": result.Snapshot.Snapshot,
		"imported": len(result.Entries),
		"skipped":  result.Skipped,
	})
	h.JSONOK(w, map[string]any{
		"country":        result.Snapshot.Country,
		"snapshot":       result.Snapshot.Snapshot,
		"source_url":     result.Snapshot.SourceURL,
		"imported_at":    result.Snapshot.ImportedAt,
		"imported":       len(result.Entries),
		"skipped":        result.Skipped,
		"reference_only": true,
		"attribution":    snicatalog.Attribution,
		"bucket_note":    snicatalog.BucketNote,
		"country_note":   snicatalog.CountryNote,
	})
}

// sniCatalogRefreshEnabled reports whether the owner has allowed the CrUX
// refresh source. It is enabled by default and an explicit false disables it;
// a disabled source refuses even an Admin refresh before any request or write,
// while search over retained rows stays available.
func (h *Handlers) sniCatalogRefreshEnabled() bool {
	return h != nil && h.cfg != nil && h.cfg.SNICatalogRefreshEnabled
}

func (h *Handlers) decodeSNICatalogRefreshRequest(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	var req sniCatalogRefreshRequest
	if err := h.DecodeJSON(r, &req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return "", "", false
	}
	country := strings.TrimSpace(req.Country)
	snapshot := strings.TrimSpace(req.Snapshot)
	if !snicatalog.ValidCountry(country) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "country must be a lowercase two-letter code")
		return "", "", false
	}
	if snapshot != "" && !snicatalog.ValidSnapshot(snapshot) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "snapshot must be a YYYYMM month")
		return "", "", false
	}
	return country, snapshot, true
}

// refreshSNICountryCatalog runs the licensed catalog refresh path shared by
// the admin refresh endpoint and the automatic finder: the caller has already
// checked the SNI_CATALOG_REFRESH_ENABLED gate, the importer downloads and
// validates one country snapshot, and the database atomically replaces it. A
// failed download or write leaves the stored snapshot and entries intact.
func (h *Handlers) refreshSNICountryCatalog(ctx context.Context, country, snapshot string) (*snicatalog.Result, error) {
	importer := h.sniCatalogImporter
	if importer == nil {
		importer = newSNICatalogImporter(h.cfg)
	}
	fetchCtx, cancelFetch := context.WithTimeout(ctx, sniCatalogRefreshTimeout)
	defer cancelFetch()
	result, err := importer.Refresh(fetchCtx, country, snapshot)
	if err != nil {
		return nil, err
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, sniCatalogWriteTimeout)
	defer cancelWrite()
	if err := h.db.ReplaceSNICatalogSnapshot(writeCtx, result.Snapshot, result.Entries); err != nil {
		return nil, sniCatalogStoreError{err: err}
	}
	return result, nil
}

func (h *Handlers) writeSNICatalogRefreshError(w http.ResponseWriter, err error) {
	var storeErr sniCatalogStoreError
	switch {
	case errors.As(err, &storeErr):
		if errors.Is(storeErr.err, database.ErrSNICatalogSnapshotRegression) {
			h.JSONError(w, http.StatusConflict, "stale_snapshot", storeErr.err.Error())
			return
		}
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to store SNI catalog snapshot")
	case errors.Is(err, snicatalog.ErrInvalidCountry), errors.Is(err, snicatalog.ErrInvalidSnapshot):
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
	case errors.Is(err, snicatalog.ErrStaleSnapshot):
		h.JSONError(w, http.StatusConflict, "stale_snapshot", err.Error())
	default:
		h.JSONError(w, http.StatusBadGateway, "sni_catalog_refresh_failed", err.Error())
	}
}

// SNICatalogSearchHandler handles GET /api/admin/sni-catalog/search.
//
// It returns searchable reference entries with their provenance and each
// matched country's snapshot freshness. Freshness is derived from one
// evaluation time captured after the reads. The response marks every entry as
// reference only; nothing here makes an origin an authorized target.
func (h *Handlers) SNICatalogSearchHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}

	params := r.URL.Query()
	query := strings.ToLower(strings.TrimSpace(params.Get("q")))
	if len(query) > sniCatalogMaxQueryLen {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "q is too long")
		return
	}
	country := strings.TrimSpace(params.Get("country"))
	if country != "" && !snicatalog.ValidCountry(country) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "country must be a lowercase two-letter code")
		return
	}
	limit, err := parseSNICatalogLimit(params.Get("limit"))
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), sniCatalogSearchTimeout)
	defer cancel()
	entries, total, err := h.db.SearchSNICatalog(ctx, query, country, limit)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog")
		return
	}
	snapshots, err := h.db.GetSNICatalogSnapshots(ctx)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog snapshots")
		return
	}

	// One evaluation time for every freshness flag in this response. Tests
	// inject it so the seeded snapshot month and the freshness check share one
	// controlled clock instead of expiring against the wall clock.
	catalog := sniCatalogMeta(snapshots, country, h.sniCatalogEvaluatedAt())

	h.JSONOK(w, map[string]any{
		"entries":        entries,
		"count":          len(entries),
		"total":          total,
		"limit":          limit,
		"catalog":        catalog,
		"reference_only": true,
		"attribution":    snicatalog.Attribution,
		"bucket_note":    snicatalog.BucketNote,
		"country_note":   snicatalog.CountryNote,
	})
}

// sniCatalogEvaluatedAt returns the instant catalog freshness is evaluated at.
// Production uses the wall clock; tests inject one controlled clock so the
// seeded snapshot month and the freshness check can never disagree.
func (h *Handlers) sniCatalogEvaluatedAt() time.Time {
	if h != nil && h.sniCatalogNow != nil {
		return h.sniCatalogNow().UTC()
	}
	return time.Now().UTC()
}

func parseSNICatalogLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return sniCatalogDefaultLimit, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 1 || parsed > sniCatalogMaxLimit {
		return 0, errors.New("limit must be between 1 and 200")
	}
	return parsed, nil
}

func sniCatalogMeta(snapshots []models.SNICatalogSnapshot, country string, evaluatedAt time.Time) []sniCatalogSnapshotResponse {
	catalog := make([]sniCatalogSnapshotResponse, 0, len(snapshots))
	for _, snapshot := range snapshots {
		if country != "" && snapshot.Country != country {
			continue
		}
		catalog = append(catalog, sniCatalogSnapshotResponse{
			SNICatalogSnapshot: snapshot,
			Stale:              snicatalog.SnapshotStale(snapshot.Snapshot, evaluatedAt),
		})
	}
	return catalog
}

func (h *Handlers) requireSNICatalogAdmin(w http.ResponseWriter, r *http.Request) bool {
	sess := middleware.GetSession(r.Context())
	if sess == nil || sess.Role != models.RoleAdmin {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return false
	}
	return true
}
