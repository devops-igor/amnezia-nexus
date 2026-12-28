package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

func benchmarkViewerService(b *testing.B, sessions int) (*Service, context.Context) {
	b.Helper()
	db := setupTestDB(b)
	svc, _, _, uID, _ := setupTestVPNService(b, db)
	ctx := context.Background()
	if sessions > 0 {
		tun := lbTunnel(b, svc, db, 980, "awg980", "pub980", "priv980", "10.9.9.180:51820")
		for i := 0; i < sessions; i++ {
			peer := fmt.Sprintf("bench-viewer-peer-%04d", i)
			ip := fmt.Sprintf("10.202.%d.%d", i/254, i%254+1)
			if _, err := svc.sessionMgr.CreateSession(ctx, uID, peer, ip, tun.ID, "bench-conn"); err != nil {
				b.Fatalf("CreateSession %d: %v", i, err)
			}
		}
	}
	fixed := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            func() time.Time { return fixed },
		Window:         time.Hour,
		RequestTimeout: 5 * time.Second,
	})
	return svc, ctx
}

func BenchmarkViewerSampleStatusShared(b *testing.B) {
	svc, ctx := benchmarkViewerService(b, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := svc.SharedStatus(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	builds, _ := svc.ViewerSampleBuildCountsForTest()
	b.ReportMetric(float64(builds)/float64(b.N), "builds/op")
}

func BenchmarkViewerSampleStatusDirect(b *testing.B) {
	svc, ctx := benchmarkViewerService(b, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.GetStatus(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(1, "builds/op")
}

func BenchmarkViewerSampleSessionsShared(b *testing.B) {
	for _, sessions := range []int{32, 256} {
		b.Run(fmt.Sprintf("%d_rows", sessions), func(b *testing.B) {
			benchmarkViewerSessionsShared(b, sessions)
		})
	}
}

func benchmarkViewerSessionsShared(b *testing.B, sessions int) {
	svc, ctx := benchmarkViewerService(b, sessions)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, _, err := svc.SharedSessions(ctx)
		if err != nil {
			b.Fatal(err)
		}
		if len(rows) != sessions {
			b.Fatalf("rows = %d, want %d", len(rows), sessions)
		}
	}
	b.StopTimer()
	_, builds := svc.ViewerSampleBuildCountsForTest()
	b.ReportMetric(float64(builds)/float64(b.N), "builds/op")
}

func BenchmarkViewerSampleSessionsDirect(b *testing.B) {
	for _, sessions := range []int{32, 256} {
		b.Run(fmt.Sprintf("%d_rows", sessions), func(b *testing.B) {
			benchmarkViewerSessionsDirect(b, sessions)
		})
	}
}

func benchmarkViewerSessionsDirect(b *testing.B, sessions int) {
	svc, ctx := benchmarkViewerService(b, sessions)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := svc.SessionsLive(ctx)
		if err != nil {
			b.Fatal(err)
		}
		if len(rows) != sessions {
			b.Fatalf("rows = %d, want %d", len(rows), sessions)
		}
	}
	b.StopTimer()
	b.ReportMetric(1, "builds/op")
}

func runViewerP95Benchmark(b *testing.B, workers int, op func(context.Context) error) {
	b.Helper()
	if workers <= 0 {
		workers = 8
	}
	durations := make([]int64, b.N)
	var next atomic.Int64
	var wg sync.WaitGroup
	ctx := context.Background()
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				idx := next.Add(1) - 1
				if idx >= int64(b.N) {
					return
				}
				start := time.Now()
				if err := op(ctx); err != nil {
					b.Errorf("viewer benchmark op failed: %v", err)
					return
				}
				durations[idx] = time.Since(start).Nanoseconds()
			}
		}()
	}
	b.ResetTimer()
	wg.Wait()
	b.StopTimer()
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[int(float64(len(durations)-1)*0.95)]
	b.ReportMetric(float64(p95), "p95-ns/op")
}

func BenchmarkViewerSampleStatusP95Shared(b *testing.B) {
	svc, _ := benchmarkViewerService(b, 0)
	b.ReportAllocs()
	before, _ := svc.ViewerSampleBuildCountsForTest()
	runViewerP95Benchmark(b, 8, func(ctx context.Context) error {
		_, _, _, err := svc.SharedStatus(ctx)
		return err
	})
	after, _ := svc.ViewerSampleBuildCountsForTest()
	b.ReportMetric(float64(after-before)/float64(b.N), "builds/op")
}

func BenchmarkViewerSampleStatusP95Direct(b *testing.B) {
	svc, _ := benchmarkViewerService(b, 0)
	b.ReportAllocs()
	runViewerP95Benchmark(b, 8, func(ctx context.Context) error {
		_, err := svc.GetStatus(ctx)
		return err
	})
	b.ReportMetric(1, "builds/op")
}

func BenchmarkViewerSampleSessionsP95Shared(b *testing.B) {
	for _, sessions := range []int{32, 256} {
		b.Run(fmt.Sprintf("%d_rows", sessions), func(b *testing.B) {
			benchmarkViewerSessionsP95Shared(b, sessions)
		})
	}
}

func benchmarkViewerSessionsP95Shared(b *testing.B, sessions int) {
	svc, _ := benchmarkViewerService(b, sessions)
	b.ReportAllocs()
	_, before := svc.ViewerSampleBuildCountsForTest()
	runViewerP95Benchmark(b, 8, func(ctx context.Context) error {
		rows, _, err := svc.SharedSessions(ctx)
		if err == nil && len(rows) != sessions {
			return fmt.Errorf("rows = %d, want %d", len(rows), sessions)
		}
		return err
	})
	_, after := svc.ViewerSampleBuildCountsForTest()
	b.ReportMetric(float64(after-before)/float64(b.N), "builds/op")
}

func BenchmarkViewerSampleSessionsP95Direct(b *testing.B) {
	for _, sessions := range []int{32, 256} {
		b.Run(fmt.Sprintf("%d_rows", sessions), func(b *testing.B) {
			benchmarkViewerSessionsP95Direct(b, sessions)
		})
	}
}

func benchmarkViewerSessionsP95Direct(b *testing.B, sessions int) {
	svc, _ := benchmarkViewerService(b, sessions)
	b.ReportAllocs()
	runViewerP95Benchmark(b, 8, func(ctx context.Context) error {
		rows, err := svc.SessionsLive(ctx)
		if err == nil && len(rows) != sessions {
			return fmt.Errorf("rows = %d, want %d", len(rows), sessions)
		}
		return err
	})
	b.ReportMetric(1, "builds/op")
}

func TestOverviewStatusSummaryOmitsHeavyDetailAndPreservesDefaultContract(t *testing.T) {
	orig := &Status{
		SchemaVersion:      VPNStatusSchemaVersion,
		ConfiguredEngine:   ClientAWGEngineUpstream,
		ForwarderAvailable: true,
		ConnectedSessions:  3,
		ActiveTunnels:      2,
		ForwarderRouteQueues: map[string]forwarder.RouteQueueStats{
			"fingerprint": {Occupancy: 1, Capacity: 2},
		},
		ProblemRoutes: []ProblemRouteItem{{PeerKey: "problem-peer", HasPressure: true}},
		AllRoutes:     []ProblemRouteItem{{PeerKey: "all-peer", HasPressure: true}},
		HistoricalSeries: HistoricalSeries{
			Window1m: []HistoryPoint{{Timestamp: 100, ActiveRoutes: 1}},
		},
	}
	defaultBody := mustJSON(t, orig)
	for _, key := range []string{`"forwarder_route_queues"`, `"all_routes"`, `"historical_series"`, `"problem_routes"`} {
		if !containsString(defaultBody, key) {
			t.Fatalf("default status lost contract key %s: %s", key, defaultBody)
		}
	}

	summary := OverviewStatusSummary(orig)
	if summary == orig {
		t.Fatal("summary must be a copy, not the shared sample pointer")
	}
	summaryBody := mustJSON(t, summary)
	for _, key := range []string{`"forwarder_route_queues"`, `"all_routes"`} {
		if containsString(summaryBody, key) {
			t.Fatalf("summary retained heavy key %s: %s", key, summaryBody)
		}
	}
	for _, key := range []string{`"problem_routes"`, `"connected_sessions"`, `"status_schema_version"`, `"forwarder_available"`, `"historical_series"`} {
		if !containsString(summaryBody, key) {
			t.Fatalf("summary dropped contract key %s: %s", key, summaryBody)
		}
	}
	if summary.HistoricalSeries.Window1m == nil || len(summary.HistoricalSeries.Window1m) != 0 {
		t.Fatalf("summary historical series must be empty arrays, got %+v", summary.HistoricalSeries)
	}
	if orig.ForwarderRouteQueues == nil || len(orig.AllRoutes) != 1 || len(orig.HistoricalSeries.Window1m) != 1 {
		t.Fatal("summary mutated the shared status sample")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

func containsString(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
