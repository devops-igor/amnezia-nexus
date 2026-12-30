package handlers

// Offered-load controls for passive server-stats coalescing (#1057).
//
// These tests use only the handler boundary and a fake SSH pool, so the same
// file also runs against the pre-coalescing base: on that base every viewer
// issues its own remote stats command, which is the negative control for the
// coalesced tree and the "before" side of the command-count and p95 metrics.
//
// The fake host serializes commands per server, modelling one host whose stats
// pipelines contend; this makes the p95 comparison an honest fixture result
// rather than a real staging measurement.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func loadStatsPayload(cpu float64) string {
	return fmt.Sprintf("===CPU===\n%.1f\n===RAM===\n2097152 8388608\n===DISK===\n10485760 52428800\n===NET===\n100 200\n===UPTIME===\nup 1 day\n", cpu)
}

type loadStatsHTTPResult struct {
	code int
	body map[string]any
	raw  string
}

func loadStatsRequest(h *Handlers, serverID int64, ctx context.Context) loadStatsHTTPResult {
	if ctx == nil {
		ctx = context.Background()
	}
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/stats", serverID), nil).WithContext(ctx)
	route := chi.NewRouteContext()
	route.URLParams.Add("server_id", strconv.FormatInt(serverID, 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, route))
	rec := httptest.NewRecorder()
	h.ServerStatsHandler(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return loadStatsHTTPResult{code: rec.Code, body: body, raw: rec.Body.String()}
}

type statsLoadPool struct {
	mu      sync.Mutex
	clients map[int64]ssh.SSHClient
}

func (p *statsLoadPool) Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	client, ok := p.clients[server.ID]
	if !ok {
		return nil, fmt.Errorf("no fixture client for server %d", server.ID)
	}
	return client, nil
}

func (p *statsLoadPool) Remove(int64) {}

// TestServerStatsCoalescingNegativeControl_DisablingCoalescingIncreasesCommands
// is the negative control: on a tree without passive coalescing, the same
// gated load invokes one SSH stats command per viewer and this test fails.
func TestServerStatsCoalescingNegativeControl_DisablingCoalescingIncreasesCommands(t *testing.T) {
	mock := &testMockSSHClient{}
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)
	id, err := db.CreateServer(context.Background(), &models.Server{
		Name: "negative-control", Host: "192.0.2.111", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
	})
	if err != nil {
		t.Fatalf("create negative-control server: %v", err)
	}

	release := make(chan struct{})
	arrived := make(chan struct{}, 1)
	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if calls.Add(1) == 1 {
			arrived <- struct{}{}
		}
		select {
		case <-release:
			return loadStatsPayload(15), "", 0, nil
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		}
	}

	const viewers = 6
	var wg sync.WaitGroup
	results := make(chan loadStatsHTTPResult, viewers)
	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- loadStatsRequest(h, id, nil)
		}()
	}
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no remote stats command arrived")
	}
	time.Sleep(150 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	for res := range results {
		if res.code != http.StatusOK {
			t.Fatalf("viewer response = %d %s, want 200", res.code, res.raw)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("negative control: coalescing disabled/absent, concurrent same-host viewers invoked SSH %d times; passive coalescing must reduce this to 1", got)
	}
}

func percentile95(samples []time.Duration) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// TestServerStatsCoalescingOfferedLoadMetrics logs remote command counts and
// response p95 for the same offered load with viewers on one host and viewers
// spread across multiple hosts. It asserts only that every response succeeded;
// the figures are emitted for before/after comparison.
func TestServerStatsCoalescingOfferedLoadMetrics(t *testing.T) {
	const (
		perHostCommandDelay = 20 * time.Millisecond
		viewersSameHost     = 32
		hostsMultiple       = 8
		viewersPerHost      = 4
	)

	// Same host: N viewers request the same server concurrently.
	{
		mock := &testMockSSHClient{}
		h, db, _ := setupTestHandlersWithMockSSH(t, mock)
		id, err := db.CreateServer(context.Background(), &models.Server{
			Name: "metrics-same-host", Host: "192.0.2.120", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
		})
		if err != nil {
			t.Fatalf("create same-host server: %v", err)
		}
		var calls atomic.Int32
		var hostMu sync.Mutex
		mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
			calls.Add(1)
			hostMu.Lock()
			defer hostMu.Unlock()
			select {
			case <-time.After(perHostCommandDelay):
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
			return loadStatsPayload(15), "", 0, nil
		}
		h.sshPool = &testMockSSHPool{client: mock}

		start := make(chan struct{})
		latencies := make([]time.Duration, viewersSameHost)
		codes := make(chan int, viewersSameHost)
		var wg sync.WaitGroup
		for i := 0; i < viewersSameHost; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				started := time.Now()
				res := loadStatsRequest(h, id, nil)
				latencies[idx] = time.Since(started)
				codes <- res.code
			}(i)
		}
		close(start)
		wg.Wait()
		close(codes)
		for code := range codes {
			if code != http.StatusOK {
				t.Fatalf("same-host metrics response = %d, want 200", code)
			}
		}
		p95 := percentile95(latencies)
		fmt.Printf("METRIC scenario=same_host viewers=%d hosts=1 ssh_commands=%d p95_ms=%.2f\n",
			viewersSameHost, calls.Load(), float64(p95.Microseconds())/1000.0)
	}

	// Multiple hosts: the same total offered viewer load spread across hosts.
	{
		mockBase := &testMockSSHClient{}
		h, db, _ := setupTestHandlersWithMockSSH(t, mockBase)
		clients := make(map[int64]ssh.SSHClient, hostsMultiple)
		var calls atomic.Int32
		for i := 0; i < hostsMultiple; i++ {
			id, err := db.CreateServer(context.Background(), &models.Server{
				Name: fmt.Sprintf("metrics-host-%d", i), Host: fmt.Sprintf("192.0.2.%d", 130+i), SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
			})
			if err != nil {
				t.Fatalf("create metrics host %d: %v", i, err)
			}
			var hostMu sync.Mutex
			client := &testMockSSHClient{}
			client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				calls.Add(1)
				hostMu.Lock()
				defer hostMu.Unlock()
				select {
				case <-time.After(perHostCommandDelay):
				case <-ctx.Done():
					return "", "", -1, ctx.Err()
				}
				return loadStatsPayload(15 + float64(i)), "", 0, nil
			}
			clients[id] = client
		}
		h.sshPool = &statsLoadPool{clients: clients}

		start := make(chan struct{})
		const totalViewers = hostsMultiple * viewersPerHost
		latencies := make([]time.Duration, 0, totalViewers)
		var latMu sync.Mutex
		codes := make(chan int, totalViewers)
		var wg sync.WaitGroup
		for id := range clients {
			for j := 0; j < viewersPerHost; j++ {
				wg.Add(1)
				go func(serverID int64) {
					defer wg.Done()
					<-start
					started := time.Now()
					res := loadStatsRequest(h, serverID, nil)
					latMu.Lock()
					latencies = append(latencies, time.Since(started))
					latMu.Unlock()
					codes <- res.code
				}(id)
			}
		}
		close(start)
		wg.Wait()
		close(codes)
		for code := range codes {
			if code != http.StatusOK {
				t.Fatalf("multiple-host metrics response = %d, want 200", code)
			}
		}
		p95 := percentile95(latencies)
		fmt.Printf("METRIC scenario=multiple_hosts viewers=%d hosts=%d ssh_commands=%d p95_ms=%.2f\n",
			totalViewers, hostsMultiple, calls.Load(), float64(p95.Microseconds())/1000.0)
	}
}
