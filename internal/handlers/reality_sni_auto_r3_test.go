package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// sniAutoRouteUpstream is a controlled local CrUX upstream for the routed
// automatic finder fixtures: it serves one country directory listing and one
// snapshot, optionally delaying each response, and counts the requests plus
// cancellations it observed.
type sniAutoRouteUpstream struct {
	mu        sync.Mutex
	listing   []byte
	download  []byte
	delays    map[string]time.Duration
	requests  []string
	cancelled int
	server    *httptest.Server
}

func newSNIAutoRouteUpstream(t *testing.T, listing, download []byte, delays map[string]time.Duration) *sniAutoRouteUpstream {
	t.Helper()
	u := &sniAutoRouteUpstream{listing: listing, download: download, delays: delays}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/data/country/ru":
			body = u.listing
		case "/data/country/ru/202701.csv.gz":
			body = u.download
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		u.mu.Lock()
		u.requests = append(u.requests, r.URL.Path)
		delay := u.delays[r.URL.Path]
		u.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				u.mu.Lock()
				u.cancelled++
				u.mu.Unlock()
				return
			}
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func (u *sniAutoRouteUpstream) requestCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func (u *sniAutoRouteUpstream) cancelledCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.cancelled
}

// waitCancelled waits a bounded time for the fixture to observe the aborted
// upstream request instead of assuming the cancellation landed before the
// handler wrote its response.
func (u *sniAutoRouteUpstream) waitCancelled(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if u.cancelledCount() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("upstream never observed the canceled acquisition request")
}

func setupSNIAutoRoutedHandlers(t *testing.T, upstream *sniAutoRouteUpstream, now time.Time) (*Handlers, *database.DB) {
	t.Helper()
	h, db, cfg := setupTestHandlers(t)
	cfg.SNICatalogRefreshEnabled = true
	h.sniGeoDB = sniAutoTestGeoDB()
	h.sniCatalogNow = func() time.Time { return now }
	im := snicatalog.NewImporter()
	im.Now = h.sniCatalogNow
	im.ContentsBaseURL = upstream.server.URL
	im.RawBaseURL = upstream.server.URL
	h.sniCatalogImporter = im
	seedSNIAutoCatalog(t, db, "retained.example")
	return h, db
}

// registerSNIAutoRecommendableServer registers a loopback deployment server
// whose scan fixture resolves one non-CDN address and measures a compatible
// sample, so any accepted batch produces a recommendation.
func registerSNIAutoRecommendableServer(t *testing.T, db *database.DB) (*models.Server, *scanSSHExecFixture) {
	t.Helper()
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	return registerScanSSHServer(t, db, sshAddr, signer), fixture
}

// serveSNIAutoRoute dispatches one automatic batch through the production
// OperationTimeout middleware at the shipped route path. standardBudget is the
// middleware's standard-route budget (0 uses the production default); a
// controlled short budget lets a routed fixture cross a real standard route
// budget without spending a minute of wall time. A non-zero caller deadline is
// attached on top of the admin session, like a client that stops waiting before
// the route budget expires. observe, when non-nil, receives the route context
// deadline remaining as it reaches the handler.
func serveSNIAutoRoute(t *testing.T, h *Handlers, serverID int64, body string, standardBudget, callerDeadline time.Duration, observe func(time.Duration)) *httptest.ResponseRecorder {
	t.Helper()
	if standardBudget <= 0 {
		standardBudget = middleware.DefaultRequestTimeout
	}
	r := chi.NewRouter()
	r.Use(middleware.OperationTimeout(standardBudget))
	if observe != nil {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deadline, ok := r.Context().Deadline(); ok {
					observe(time.Until(deadline))
				}
				next.ServeHTTP(w, r)
			})
		})
	}
	r.Post("/api/servers/{server_id}/reality/auto-scan", h.AutoScanRealitySNIBatchHandler)
	url := fmt.Sprintf("/api/servers/%d/reality/auto-scan", serverID)
	req := sniCatalogRequest(http.MethodPost, url, body, models.RoleAdmin)
	if callerDeadline > 0 {
		ctx, cancel := context.WithTimeout(req.Context(), callerDeadline)
		t.Cleanup(cancel)
		req = req.WithContext(ctx)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func sniAutoRoutedSlowFixture(t *testing.T, slow time.Duration) (*sniAutoRouteUpstream, time.Time) {
	t.Helper()
	listing := sniCatalogListing(t, "202701.csv.gz")
	download := sniCatalogGzipCSV(t, "origin,rank\nhttps://replacement.example,1000\n")
	upstream := newSNIAutoRouteUpstream(t, listing, download, map[string]time.Duration{
		"/data/country/ru":               slow,
		"/data/country/ru/202701.csv.gz": slow,
	})
	return upstream, time.Date(2027, 2, 20, 0, 0, 0, 0, time.UTC)
}

// The composed route lifetime must cover the automatic finder's own bounded
// acquisition-plus-scan budget. A valid refresh makes two sequential upstream
// requests; each can finish inside the per-operation fetch budget while the
// pair still outlives the middleware's standard route budget. The fixture lowers
// only that standard budget to two seconds and delays each request by 1.5
// seconds, so the acquisition crosses a real standard route budget in three
// seconds while the production auto-scan budget remains four minutes. With the
// production middleware in front of the shipped path, that acquisition must
// still replace the stale retained snapshot and start one bounded scan. The
// controls prove the acquisition stays bounded above the standard budget and
// that an expired or refused acquisition keeps the retained data without
// probing.
func TestSNIAutoScanRouteCoversAcquisitionBudget(t *testing.T) {
	t.Run("valid slow acquisition crossing the standard route budget completes and scans", func(t *testing.T) {
		// Two 1.5-second responses: each stays inside the importer's per-request
		// limit, while the pair crosses the controlled two-second standard route
		// budget and stays inside the 90-second refresh budget. The production
		// standard budget pin below keeps the cross-budget relationship honest.
		const standardBudget = 2 * time.Second
		upstream, now := sniAutoRoutedSlowFixture(t, 1500*time.Millisecond)
		h, db := setupSNIAutoRoutedHandlers(t, upstream, now)
		server, scanFixture := registerSNIAutoRecommendableServer(t, db)

		started := time.Now()
		w := serveSNIAutoRoute(t, h, server.ID, `{}`, standardBudget, 0, nil)
		elapsed := time.Since(started)
		if elapsed <= standardBudget {
			t.Fatalf("acquisition took %s, not past the standard %s route budget; the fixture no longer crosses the composed boundary", elapsed, standardBudget)
		}
		resp := decodeSNIAutoResponse(t, w)
		if resp.Blocked || !resp.SnapshotRefreshed || resp.Snapshot == nil || resp.Snapshot.Month != "202701" {
			t.Fatalf("slow valid acquisition response = %+v, want fresh 202701 and one batch", resp)
		}
		if len(resp.Batch) != 1 || resp.Batch[0] != "replacement.example" ||
			len(resp.Recommended) != 1 || resp.Recommended[0] != "replacement.example" {
			t.Fatalf("batch after slow acquisition = %+v, want replacement.example recommended", resp)
		}
		if scanFixture.countMode("resolve") != 1 || scanFixture.countMode("measure") != 3 {
			t.Fatalf("scan commands after slow acquisition = %v, want one resolve and three bounded measures", scanFixture.commandsSnapshot())
		}
		if upstream.requestCount() != 2 {
			t.Fatalf("upstream requests = %d, want listing plus snapshot", upstream.requestCount())
		}
		retained, entries, _, err := db.ReadSNICountryCatalog(t.Context(), "ru", 50)
		if err != nil || retained == nil || retained.Snapshot != "202701" ||
			len(entries) != 1 || entries[0].Hostname != "replacement.example" {
			t.Fatalf("retained catalog after slow acquisition = %+v entries=%+v err=%v", retained, entries, err)
		}
		t.Logf("slow valid acquisition elapsed=%s", elapsed.Round(time.Millisecond))
	})

	t.Run("route context reaching the handler covers its work budget and stays bounded", func(t *testing.T) {
		const standardBudget = 2 * time.Second
		upstream, now := sniAutoRoutedSlowFixture(t, 0)
		h, db := setupSNIAutoRoutedHandlers(t, upstream, now)
		server, _ := registerSNIAutoRecommendableServer(t, db)

		var routeDeadline time.Duration
		var observed bool
		resp := decodeSNIAutoResponse(t, serveSNIAutoRoute(t, h, server.ID, `{}`, standardBudget, 0, func(remaining time.Duration) {
			routeDeadline = remaining
			observed = true
		}))
		if resp.Snapshot == nil || resp.Snapshot.Month != "202701" {
			t.Fatalf("fast control response = %+v, want fresh 202701", resp)
		}
		if !observed {
			t.Fatal("route context carried no deadline to the handler")
		}
		if routeDeadline <= standardBudget {
			t.Fatalf("route context deadline %s is still capped at the standard %s budget", routeDeadline, standardBudget)
		}
		if routeDeadline <= sniAutoTimeout {
			t.Fatalf("route context deadline %s does not cover the handler work budget %s", routeDeadline, sniAutoTimeout)
		}
		if routeDeadline > middleware.SNIAutoScanRequestTimeout+2*time.Second {
			t.Fatalf("route context deadline %s exceeds the bounded route budget %s", routeDeadline, middleware.SNIAutoScanRequestTimeout)
		}
		if got := upstream.requestCount(); got != 2 {
			t.Fatalf("upstream requests = %d, want listing plus snapshot", got)
		}
	})

	t.Run("expired acquisition is refused with the retained snapshot and no probes", func(t *testing.T) {
		listing := sniCatalogListing(t, "202701.csv.gz")
		download := sniCatalogGzipCSV(t, "origin,rank\nhttps://replacement.example,1000\n")
		upstream := newSNIAutoRouteUpstream(t, listing, download, map[string]time.Duration{
			"/data/country/ru": 10 * time.Second,
		})
		h, db := setupSNIAutoRoutedHandlers(t, upstream, time.Date(2027, 2, 20, 0, 0, 0, 0, time.UTC))
		server, scanFixture := registerSNIAutoRecommendableServer(t, db)

		w := serveSNIAutoRoute(t, h, server.ID, `{}`, 0, 400*time.Millisecond, nil)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"sni_catalog_refresh_failed"`) {
			t.Fatalf("expired acquisition status = %d body = %s", w.Code, w.Body.String())
		}
		upstream.waitCancelled(t, 3*time.Second)
		if scanFixture.countMode("resolve") != 0 || scanFixture.countMode("measure") != 0 {
			t.Fatalf("expired acquisition ran scan commands: %v", scanFixture.commandsSnapshot())
		}
		retained, entries, _, err := db.ReadSNICountryCatalog(t.Context(), "ru", 50)
		if err != nil || retained == nil || retained.Snapshot != "202611" ||
			len(entries) != 1 || entries[0].Hostname != "retained.example" {
			t.Fatalf("retained catalog after expired acquisition = %+v entries=%+v err=%v", retained, entries, err)
		}
	})

	t.Run("refused acquisition keeps the retained snapshot and runs no probes", func(t *testing.T) {
		listing := sniCatalogListing(t, "202701.csv.gz")
		download := sniCatalogGzipCSV(t, "origin,rank\nhttp://ineligible.example,1000\n")
		upstream := newSNIAutoRouteUpstream(t, listing, download, nil)
		h, db := setupSNIAutoRoutedHandlers(t, upstream, time.Date(2027, 2, 20, 0, 0, 0, 0, time.UTC))
		server, scanFixture := registerSNIAutoRecommendableServer(t, db)

		w := serveSNIAutoRoute(t, h, server.ID, `{}`, 0, 0, nil)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"sni_catalog_refresh_failed"`) {
			t.Fatalf("refused acquisition status = %d body = %s", w.Code, w.Body.String())
		}
		if scanFixture.countMode("resolve") != 0 || scanFixture.countMode("measure") != 0 {
			t.Fatalf("refused acquisition ran scan commands: %v", scanFixture.commandsSnapshot())
		}
		retained, entries, _, err := db.ReadSNICountryCatalog(t.Context(), "ru", 50)
		if err != nil || retained == nil || retained.Snapshot != "202611" ||
			len(entries) != 1 || entries[0].Hostname != "retained.example" {
			t.Fatalf("retained catalog after refused acquisition = %+v entries=%+v err=%v", retained, entries, err)
		}
	})

	// The declared budgets stay pinned together: the route budget is the
	// handler's own work budget plus a margin, and the handler applies the
	// same work budget definition.
	if got := middleware.RequestTimeout("/api/servers/7/reality/auto-scan", middleware.DefaultRequestTimeout); got != middleware.SNIAutoScanRequestTimeout {
		t.Fatalf("automatic route budget = %s, want %s", got, middleware.SNIAutoScanRequestTimeout)
	}
	if middleware.SNIAutoScanRequestTimeout <= middleware.DefaultRequestTimeout {
		t.Fatalf("automatic route budget %s does not exceed the standard %s route budget", middleware.SNIAutoScanRequestTimeout, middleware.DefaultRequestTimeout)
	}
	if sniAutoTimeout != middleware.SNIAutoScanWorkTimeout || middleware.SNIAutoScanRequestTimeout <= sniAutoTimeout {
		t.Fatalf("handler work budget %s and route budget %s must keep the route above the handler", sniAutoTimeout, middleware.SNIAutoScanRequestTimeout)
	}
}

// A blocked continuation that carries the caller's earlier attempted set must
// audit the checks this request actually ran. The first batch completes with
// ten unsuitable names and keeps the API continuation echo; once SSH is gone the
// continuation reports blocked with batch=0 and checked=0, while the cumulative
// caller-carried set is named separately.
func TestSNIAutoScanBlockedContinuationAuditsRequestLocalChecks(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	hosts := make([]string, 0, sniAutoBatchSize+2)
	for i := 0; i < sniAutoBatchSize+2; i++ {
		hosts = append(hosts, fmt.Sprintf("cont%02d.example", i))
	}
	seedSNIAutoCatalog(t, db, hosts...)
	capture := captureAudit(t)

	var first sniAutoScanResponse
	var serverID int64
	var firstFixture *scanSSHExecFixture
	if !t.Run("first batch completes with ten unsuitable names", func(t *testing.T) {
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			if scanExecMode(command) == "resolve" {
				return scanExecReply{stdout: `{"status":"dns_failed"}`}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		firstFixture = fixture
		server := registerScanSSHServer(t, db, sshAddr, signer)
		serverID = server.ID
		first = decodeSNIAutoResponse(t, callSNIAutoScan(t, h, serverID, `{}`, models.RoleAdmin))
		if first.Blocked || first.Exhausted || len(first.Batch) != sniAutoBatchSize ||
			len(first.Attempted) != sniAutoBatchSize || len(first.Recommended) != 0 || len(first.Failures) != sniAutoBatchSize {
			t.Fatalf("first batch = %+v, want ten checked unsuitable names and a continuation", first)
		}
	}) {
		t.FailNow()
	}
	// The subtest cleanup closed the owned SSH listener, so the next request to
	// the same server cannot start a batch.
	payload, err := json.Marshal(sniAutoScanRequest{Attempted: first.Attempted})
	if err != nil {
		t.Fatal(err)
	}
	continuation := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, serverID, string(payload), models.RoleAdmin))
	if !continuation.Blocked || continuation.BlockedReason != sniAutoBlockedSSHUnavailable ||
		len(continuation.Batch) != 0 || len(continuation.Failures) != 0 || len(continuation.Recommended) != 0 ||
		continuation.Report != nil || continuation.Exhausted {
		t.Fatalf("blocked continuation = %+v, want ssh_unavailable with no newly checked names", continuation)
	}
	if len(continuation.Attempted) != len(first.Attempted) {
		t.Fatalf("continuation echoed attempted = %v, want the earlier %v", continuation.Attempted, first.Attempted)
	}
	for i, name := range first.Attempted {
		if continuation.Attempted[i] != name {
			t.Fatalf("continuation echoed attempted = %v, want the earlier %v", continuation.Attempted, first.Attempted)
		}
	}
	if firstFixture.countMode("resolve") != sniAutoBatchSize || firstFixture.countMode("measure") != 0 {
		t.Fatalf("continuation ran new probes: %v", firstFixture.commandsSnapshot())
	}
	events := autoScanAuditEvents(capture)
	if len(events) != 2 {
		t.Fatalf("auto-scan audit events = %d, want one per request: %+v", len(events), events)
	}
	firstEvent := events[0]
	if firstEvent["blocked"] != false || firstEvent["blocked_reason"] != "" ||
		firstEvent["batch"] != int64(sniAutoBatchSize) || firstEvent["checked"] != int64(sniAutoBatchSize) ||
		firstEvent["attempted"] != int64(sniAutoBatchSize) ||
		firstEvent["failures"] != int64(sniAutoBatchSize) || firstEvent["recommended"] != int64(0) ||
		firstEvent["exhausted"] != false {
		t.Fatalf("successful first-batch audit = %+v", firstEvent)
	}
	blockedEvent := events[1]
	if blockedEvent["blocked"] != true || blockedEvent["blocked_reason"] != sniAutoBlockedSSHUnavailable ||
		blockedEvent["batch"] != int64(0) || blockedEvent["checked"] != int64(0) ||
		blockedEvent["attempted"] != int64(sniAutoBatchSize) ||
		blockedEvent["failures"] != int64(0) || blockedEvent["recommended"] != int64(0) {
		t.Fatalf("blocked continuation audit = %+v, want request-local checked=0 and batch=0", blockedEvent)
	}
}
