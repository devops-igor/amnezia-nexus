package ingress

// Publication cost measurement (issue #408 F408-08).
//
// A fenced publication takes the EXCLUSIVE admission fence on every address the
// resolver currently publishes, not only on the candidates, and the fenced
// region also contains the durable re-read the reconciler performs before the
// swap. Two different questions follow from that, and they are measured
// separately here instead of being argued from one number:
//
//   - publication LATENCY: how long the window is, and how it scales with the
//     number of published addresses (the fence set, not the candidate count),
//     plus how much of that window the durable read occupies.
//   - FENCE CONTENTION: what happens to admissions on addresses that are not
//     part of the change while the window is open — they wait on their
//     address fences for the duration of the window, which is bounded work,
//     not lost work.
//
// This is NOT a packet-queue measurement. The number below is how long
// unrelated ADMISSIONS wait on the resolver's address fence; it says nothing
// about the portal's bounded VirtualTUN packet queue. That queue's backlog
// observables are OutboundDepth / OutboundPeak and the queue-full drop
// counter, which this fixture does not drive. Earlier wording called this
// "queue growth" and was wrong; it is fence contention (issue #408 F408-08).
//
// Nothing here changes production behaviour: these are measurements, and the
// assertions are the structural ones (every admission is served, none is
// served inside the window, no ownership or incarnation changes for them).

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// fleetOwners mints n published ownership records on distinct addresses.
func fleetOwners(n int) []PeerOwnership {
	owners := make([]PeerOwnership, 0, n)
	for i := 0; i < n; i++ {
		ip := netip.AddrFrom4([4]byte{10, 100, byte(i / 250), byte(i%250 + 2)})
		owners = append(owners, PeerOwnership{
			PeerPublicKey: fmt.Sprintf("fleet-key-%04d", i),
			ConnectionID:  fmt.Sprintf("fleet-conn-%04d", i),
			UserID:        fmt.Sprintf("fleet-user-%04d", i),
			IP:            ip,
		})
	}
	return owners
}

// preloadResolver installs every owner, so the publication below fences a
// fleet-sized address set.
func preloadResolver(tb testing.TB, owners []PeerOwnership) *Resolver {
	tb.Helper()
	resolver := NewResolver()
	for _, owner := range owners {
		if err := resolver.Update(owner); err != nil {
			tb.Fatalf("preload %s: %v", owner.IP, err)
		}
	}
	return resolver
}

// selectedAll is the publication decision a reconciler commits when every
// candidate it prepared is still authorized.
func selectedAll(n int) []int {
	selected := make([]int, 0, n)
	for i := 0; i < n; i++ {
		selected = append(selected, i)
	}
	return selected
}

// changedCandidate returns the fleet with one record's ownership moved to a new
// connection, which is the case the incarnation check exists for.
func changedCandidate(tb testing.TB, owners []PeerOwnership) []PeerOwnership {
	tb.Helper()
	next := make([]PeerOwnership, len(owners))
	copy(next, owners)
	next[0].ConnectionID = next[0].ConnectionID + "-moved"
	return next
}

// BenchmarkReplaceFencedPublicationLatency measures the publication window for
// a ONE-candidate change at several fleet sizes. The candidate count is
// constant, so the growth is the fence set the publication drains.
func BenchmarkReplaceFencedPublicationLatency(b *testing.B) {
	for _, fleet := range []int{16, 256, 1024} {
		b.Run(fmt.Sprintf("published=%d", fleet), func(b *testing.B) {
			owners := fleetOwners(fleet)
			resolver := preloadResolver(b, owners)
			next := changedCandidate(b, owners)
			selected := selectedAll(len(next))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				err := resolver.ReplaceFenced(next, func(commit func(Publication) error) error {
					return commit(Publication{Selected: selected})
				})
				if err != nil {
					b.Fatalf("publication: %v", err)
				}
			}
		})
	}
}

// BenchmarkReplaceFencedPublicationWithDurableRead measures the same window
// with the durable intent read the reconciler performs inside it, so the
// publication latency can be split into the durable read and the fence/swap
// halves rather than reported as one opaque figure.
func BenchmarkReplaceFencedPublicationWithDurableRead(b *testing.B) {
	const fleet = 256
	const durableRows = 256
	owners := fleetOwners(fleet)
	resolver := preloadResolver(b, owners)
	next := changedCandidate(b, owners)
	selected := selectedAll(len(next))
	ctx := b.Context()

	db := openBenchmarkDB(b)
	seedDurableRows(b, ctx, db, durableRows)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := resolver.ReplaceFenced(next, func(commit func(Publication) error) error {
			if _, err := db.GetAllUsers(ctx); err != nil {
				return err
			}
			if _, err := db.GetAllConnections(ctx); err != nil {
				return err
			}
			return commit(Publication{Selected: selected})
		})
		if err != nil {
			b.Fatalf("publication: %v", err)
		}
	}
}

// openBenchmarkDB opens a disposable database for the durability half of the
// measurement.
func openBenchmarkDB(tb testing.TB) *database.DB {
	tb.Helper()
	db, err := database.Open(filepath.Join(tb.TempDir(), "publication_measure.db"), "test-secret-key-1234567890123456")
	if err != nil {
		tb.Fatalf("open benchmark db: %v", err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	return db
}

// seedDurableRows creates the durable rows the reconciler's read walks.
func seedDurableRows(tb testing.TB, ctx context.Context, db *database.DB, rows int) {
	tb.Helper()
	for i := 0; i < rows; i++ {
		userID, err := db.CreateUser(ctx, &models.User{Username: fmt.Sprintf("measure-%04d", i), Enabled: true})
		if err != nil {
			tb.Fatalf("create user %d: %v", i, err)
		}
		if _, err := db.CreateConnection(ctx, &models.UserConnection{
			UserID:   userID,
			ServerID: 0,
			Protocol: "awg",
			ClientID: fmt.Sprintf("measure-key-%04d", i),
		}); err != nil {
			tb.Fatalf("create connection %d: %v", i, err)
		}
	}
}

// TestPublicationWindowBlocksUnrelatedAdmissions measures the two effects
// separately: how long a real publication window lasts (timed end to end, no
// artificial hold), and how long unrelated ADMISSIONS contend on their address
// fences while the window is held open. It is a fence-contention measurement,
// not packet-queue growth: no VirtualTUN writer, receive loop, queue depth or
// queue-full drop counter is observed here (issue #408 F408-08).
func TestPublicationWindowBlocksUnrelatedAdmissions(t *testing.T) {
	const fleet = 256
	const admissions = 64
	const timedPublications = 50
	owners := fleetOwners(fleet)
	resolver := preloadResolver(t, owners)
	next := changedCandidate(t, owners)
	selected := selectedAll(len(next))
	_, tokenBefore, ok := resolver.Authorize(owners[admissions-1].IP)
	if !ok {
		t.Fatal("fixture owner is not authorized")
	}

	// Part 1: publication latency with nothing held open.
	samples := make([]time.Duration, 0, timedPublications)
	for i := 0; i < timedPublications; i++ {
		start := time.Now()
		if err := resolver.ReplaceFenced(next, func(commit func(Publication) error) error {
			return commit(Publication{Selected: selected})
		}); err != nil {
			t.Fatalf("publication: %v", err)
		}
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	t.Logf("publication latency: median %s, p95 %s for one changed candidate with %d published addresses",
		samples[len(samples)/2], samples[len(samples)*95/100], fleet)

	// Part 2: how long unrelated ADMISSIONS contend on their address fences
	// while the window is held open. The hold exists only so the blocking is
	// observable; its duration is the quantity admissions wait for. This is
	// fence contention, NOT packet-queue backlog.
	windowOpened := make(chan struct{})
	windowRelease := make(chan struct{})
	windowErr := make(chan error, 1)
	windowStart := time.Now()
	go func() {
		windowErr <- resolver.ReplaceFenced(next, func(commit func(Publication) error) error {
			close(windowOpened)
			<-windowRelease
			return commit(Publication{Selected: selected})
		})
	}()
	<-windowOpened

	// Admissions on addresses that are NOT part of the change.
	var served atomic.Int64
	waits := make([]time.Duration, admissions)
	var wg sync.WaitGroup
	for i := 0; i < admissions; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := time.Now()
			owner, token, release, tracked := resolver.EnterAuthorization(owners[i].IP)
			if tracked {
				release()
			}
			waits[i] = time.Since(start)
			if !tracked || owner.PeerPublicKey != owners[i].PeerPublicKey {
				t.Errorf("admission on %s observed %+v (tracked=%v)", owners[i].IP, owner, tracked)
			}
			if i == admissions-1 && token != tokenBefore {
				t.Errorf("an unrelated admission's incarnation changed across the publication: %d, want %d", token, tokenBefore)
			}
			served.Add(1)
		}(i)
	}

	// Bounded settle: give the admissions a chance to reach their fences before
	// the window closes. Nothing asserts on this duration; it only makes the
	// measured wait meaningful.
	time.Sleep(100 * time.Millisecond)
	if got := served.Load(); got != 0 {
		t.Fatalf("%d admissions completed INSIDE the publication window", got)
	}
	close(windowRelease)
	wg.Wait()
	if err := <-windowErr; err != nil {
		t.Fatalf("publication: %v", err)
	}
	held := time.Since(windowStart)
	if got := served.Load(); got != admissions {
		t.Fatalf("%d of %d admissions were served", got, admissions)
	}

	var total, max time.Duration
	for _, wait := range waits {
		total += wait
		if wait > max {
			max = wait
		}
	}
	t.Logf("fence contention: %d admissions on UNRELATED addresses waited behind a held publication window of %s; mean wait %s, max wait %s (bounded by the window; every one served, none lost). This is address-fence admission contention, not packet-queue depth, backlog growth or queue-full loss.",
		admissions, held, total/time.Duration(admissions), max)
}
