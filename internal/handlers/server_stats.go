package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// serverStatsCommand is the remote shell pipeline that collects one telemetry
// sample. It is the same command the endpoint used before passive coalescing;
// only the number of times it runs per host during the refresh window changes.
const serverStatsCommand = "echo '===CPU==='; " +
	"top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | cut -d'%' -f1 2>/dev/null || " +
	"awk '{u=$2+$4; t=$2+$4+$5; if(NR==1){pu=u;pt=t} else printf \"%.1f\", (u-pu)/(t-pt)*100}' <(grep 'cpu ' /proc/stat) <(sleep 0.5 && grep 'cpu ' /proc/stat) 2>/dev/null; " +
	"echo ''; " +
	"echo '===RAM==='; " +
	"free -b | awk 'NR==2{printf \"%d %d\", $3, $2}'; " +
	"echo ''; " +
	"echo '===DISK==='; " +
	"df -B1 / | awk 'NR==2{printf \"%d %d\", $3, $2}'; " +
	"echo ''; " +
	"echo '===NET==='; " +
	"DEV=$(ip route | awk '/default/ {print $5}' | head -1); " +
	"cat /proc/net/dev | awk -v dev=\"$DEV:\" '$1==dev{printf \"%d %d\", $2, $10}'; " +
	"echo ''; " +
	"echo '===UPTIME==='; " +
	"uptime -p 2>/dev/null || uptime"

// serverStatsExplicitRefresh reports whether this request asked for a live
// measurement. Explicit refresh mirrors the upstream endpoint's query contract
// and is separate from passive coalescing.
func serverStatsExplicitRefresh(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	for _, key := range []string{"refresh", "force"} {
		switch strings.ToLower(strings.TrimSpace(q.Get(key))) {
		case "true", "1":
			return true
		}
	}
	return false
}

// fetchServerStats performs one live remote measurement, preserving the
// provider-absence, host-key and failure distinctions the handler exposes.
func (h *Handlers) fetchServerStats(ctx context.Context, server *models.Server) (models.ServerStatsResponse, error) {
	client, err := h.GetSSHClient(ctx, server)
	if err != nil {
		if errors.Is(err, ssh.ErrProviderAbsent) {
			return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureProviderAbsent, err: err}
		}
		var mismatch *ssh.ErrHostKeyMismatch
		if errors.As(err, &mismatch) {
			return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureHostKey, err: err}
		}
		return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureConnect, err: err}
	}

	out, _, code, err := client.RunCommand(ctx, serverStatsCommand)
	if errors.Is(err, ssh.ErrProviderAbsent) {
		return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureProviderAbsent, err: err}
	}
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("stats command exited with code %d", code)
		}
		return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureCollect, err: err}
	}

	stats, err := parseCombinedStats(out)
	if err != nil {
		return models.ServerStatsResponse{}, &serverStatsFetchError{kind: serverStatsFailureMalformed, err: err}
	}
	return stats, nil
}

// ServerStatsHandler collects telemetry and resource utilization from the remote host.
// Passive polls share one per-host sample for the configured refresh window; an
// explicit ?refresh=true (or ?force=true) request measures live without reading or
// updating that cache. Provider absence, host-key and error responses are unchanged.
func (h *Handlers) ServerStatsHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}

	ctx := r.Context()
	cache := h.statsCache()
	// Record the cache generation before reading the server row. Identity
	// adoption and retirement based on this row are only honored while the
	// scope is still in this generation; a delayed request cannot invalidate or
	// replace a newer host measurement.
	observed := cache.observe(serverID)
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}

	// A server the provider's inventory no longer lists is not measured: no SSH
	// session is opened, and the answer says so instead of reporting zeros that
	// would read as a real sample of a healthy or a dead host. Retire any sample
	// retained before that observation so it cannot reappear when the mark clears.
	if server.ProviderAbsent() {
		if !cache.observationCurrent(serverID, observed) {
			h.writeServerStatsError(w, serverID, observed, errServerStatsInvalidated)
			return
		}
		h.retireServerStatsIfGeneration(serverID, observed)
		h.serverNotMeasured(w)
		return
	}

	identity := serverStatsHostIdentity{host: server.Host, port: server.SSHPort, user: server.SSHUser}
	fetch := func(ctx context.Context) (models.ServerStatsResponse, error) {
		return h.fetchServerStats(ctx, server)
	}
	if serverStatsExplicitRefresh(r) {
		_, _, epoch, err := cache.lookup(serverID, identity, observed, cache.now())
		var live serverStatsLive
		if err == nil {
			live, err = cache.live(ctx, serverID, identity, epoch, fetch)
		}
		if serverStatsTestHook != nil {
			serverStatsTestHook("response", serverID)
		}
		if err == nil && cache.responseCurrent(serverID, observed, live.retirement) {
			h.writeServerStatsLive(w, live)
			return
		}
		if err == nil {
			err = errServerStatsInvalidated
		}
		h.writeServerStatsError(w, serverID, observed, err)
		return
	}
	read, err := cache.read(ctx, serverID, identity, observed, fetch)
	if serverStatsTestHook != nil {
		serverStatsTestHook("response", serverID)
	}
	if err != nil {
		h.writeServerStatsError(w, serverID, observed, err)
		return
	}
	if !cache.responseCurrent(serverID, observed, read.retirement) {
		h.writeServerStatsUnavailable(w, http.StatusBadGateway, "stats_failed", "Failed to collect server statistics")
		return
	}
	h.writeServerStatsRead(w, read)
}

func (h *Handlers) writeServerStatsRead(w http.ResponseWriter, read serverStatsRead) {
	resp := read.sample
	resp.Status = models.ServerStatsStatusFresh
	if read.stale {
		resp.Status = models.ServerStatsStatusStale
	}
	resp.Stale = read.stale
	resp.MeasuredAt = read.capturedAt.UTC().Format(time.RFC3339)
	resp.AgeSeconds = int64(read.age / time.Second)
	resp.TTLSeconds = int64(read.ttl / time.Second)
	h.JSON(w, http.StatusOK, resp)
}

func (h *Handlers) writeServerStatsLive(w http.ResponseWriter, live serverStatsLive) {
	resp := live.sample
	resp.Status = models.ServerStatsStatusFresh
	resp.Stale = false
	resp.MeasuredAt = live.capturedAt.UTC().Format(time.RFC3339)
	resp.AgeSeconds = 0
	// An explicit live refresh is not retained, so it has no cache window.
	resp.TTLSeconds = 0
	h.JSON(w, http.StatusOK, resp)
}

func (h *Handlers) writeServerStatsError(w http.ResponseWriter, serverID int64, observed serverStatsObservation, err error) {
	if !errors.Is(err, errServerStatsInvalidated) && !h.statsCache().observationCurrent(serverID, observed) {
		h.writeServerStatsUnavailable(w, http.StatusBadGateway, "stats_failed", "Failed to collect server statistics")
		return
	}
	var fetchErr *serverStatsFetchError
	if errors.As(err, &fetchErr) {
		switch fetchErr.kind {
		case serverStatsFailureProviderAbsent:
			h.retireServerStatsIfGeneration(serverID, observed)
			h.serverNotMeasured(w)
			return
		case serverStatsFailureHostKey:
			// The shared passive worker already retired the retained sample of
			// its own generation, so this is idempotent for a passive refusal;
			// it stays the trigger only for an explicit live measurement, which
			// no shared worker owns. A host identity mismatch must never leave a
			// predecessor sample available as stale for the new identity.
			h.retireServerStatsIfGeneration(serverID, observed)
			h.writeServerStatsUnavailable(w, http.StatusBadRequest, "connection_failed", "SSH connection failed")
			return
		case serverStatsFailureConnect:
			h.writeServerStatsUnavailable(w, http.StatusBadRequest, "connection_failed", "SSH connection failed")
			return
		case serverStatsFailureMalformed:
			h.writeServerStatsUnavailable(w, http.StatusBadGateway, "stats_failed", "Malformed server statistics output")
			return
		case serverStatsFailureCollect:
			h.writeServerStatsUnavailable(w, http.StatusBadGateway, "stats_failed", "Failed to collect server statistics")
			return
		}
	}
	if errors.Is(err, ssh.ErrProviderAbsent) {
		h.retireServerStatsIfGeneration(serverID, observed)
		h.serverNotMeasured(w)
		return
	}
	h.writeServerStatsUnavailable(w, http.StatusBadGateway, "stats_failed", "Failed to collect server statistics")
}

// writeServerStatsUnavailable keeps the endpoint's existing error envelope and
// HTTP status while naming the unavailable state explicitly, so a client can
// distinguish it from a stale sample or a provider-absent not-measured answer.
func (h *Handlers) writeServerStatsUnavailable(w http.ResponseWriter, statusCode int, errCode, detail string) {
	h.JSON(w, statusCode, map[string]any{
		"error":      errCode,
		"detail":     detail,
		"status":     models.ServerStatsStatusUnavailable,
		"checked_at": h.statsCache().now().UTC().Format(time.RFC3339),
	})
}
