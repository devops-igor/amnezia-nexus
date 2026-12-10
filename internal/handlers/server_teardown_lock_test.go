package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// teardownLockResourcePattern extracts the lock resource name from the acquisition
// and release commands the panel's remote lock protocol issues. The path is always
// /tmp/amnezia_awg_<resource>.lock, so the first match is the resource under test.
var teardownLockResourcePattern = regexp.MustCompile(`amnezia_awg_([^/'"]+)\.lock`)

// teardownLockHost models the part of the target host that decides the property under
// test: its two remote lock resources are independent and exclusive, so a second
// acquisition of a resource that is already held has to wait, and reports its expired
// budget with the exit status and message the real acquisition command uses.
//
// It also models an AWG writer that is inside its critical section: the first
// non-lock command issued after armWriter parks until the test lets it continue, so
// the writer provably owns the interface resource while the teardown runs. Later
// commands are never parked, so a teardown that wrongly proceeds is recorded rather
// than blocked.
type teardownLockHost struct {
	*testMockSSHClient

	mu       sync.Mutex
	held     map[string]bool
	cmds     []string
	attempts []string
	acquired []string
	released []string

	refuseResource string

	writerActive  bool
	writerParked  bool
	writerInside  chan struct{}
	releaseWriter chan struct{}
	releaseOnce   sync.Once
}

func newTeardownLockHost() *teardownLockHost {
	return &teardownLockHost{
		testMockSSHClient: &testMockSSHClient{},
		held:              make(map[string]bool),
		writerInside:      make(chan struct{}),
		releaseWriter:     make(chan struct{}),
	}
}

func isTeardownLockAcquireCommand(cmd string) bool {
	return strings.Contains(cmd, "flock_path=") && strings.Contains(cmd, "while true")
}

func isTeardownLockReleaseCommand(cmd string) bool {
	return strings.Contains(cmd, "flock_path=") && strings.Contains(cmd, "flock -u 9") && !strings.Contains(cmd, "while true")
}

func teardownLockResource(cmd string) string {
	match := teardownLockResourcePattern.FindStringSubmatch(cmd)
	if len(match) < 2 {
		return ""
	}
	return match[1]
}

// armWriter makes the next non-lock command wait until releaseWriter is closed.
func (h *teardownLockHost) armWriter() {
	h.mu.Lock()
	h.writerActive = true
	h.mu.Unlock()
}

func (h *teardownLockHost) releaseAll() {
	h.releaseOnce.Do(func() { close(h.releaseWriter) })
}

func (h *teardownLockHost) acquire(ctx context.Context, cmd string) (string, string, int, error) {
	resource := teardownLockResource(cmd)
	h.mu.Lock()
	h.attempts = append(h.attempts, resource)
	refuse := h.refuseResource != "" && h.refuseResource == resource
	h.mu.Unlock()
	if refuse {
		// The dedicated status the acquisition command uses when the target cannot
		// establish the kernel file lock, so the caller takes its production path.
		return "", "capability probe failed; refusing to acquire remote lock on " + resource, 4, nil
	}
	for {
		h.mu.Lock()
		if !h.held[resource] {
			h.held[resource] = true
			h.acquired = append(h.acquired, resource)
			h.mu.Unlock()
			return "", "", 0, nil
		}
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			// Same answer the real command gives when its acquisition budget expires.
			return "", "timed out waiting for remote lock on " + resource, 1, nil
		case <-time.After(time.Millisecond):
		}
	}
}

func (h *teardownLockHost) release(cmd string) {
	resource := teardownLockResource(cmd)
	h.mu.Lock()
	delete(h.held, resource)
	h.released = append(h.released, resource)
	h.mu.Unlock()
}

func (h *teardownLockHost) parkWriter(ctx context.Context) error {
	h.mu.Lock()
	park := h.writerActive && !h.writerParked
	if park {
		h.writerParked = true
	}
	h.mu.Unlock()
	if !park {
		return nil
	}
	close(h.writerInside)
	select {
	case <-h.releaseWriter:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *teardownLockHost) handle(ctx context.Context, cmd string) (string, string, int, error) {
	h.record(cmd)
	switch {
	case isTeardownLockAcquireCommand(cmd):
		return h.acquire(ctx, cmd)
	case isTeardownLockReleaseCommand(cmd):
		h.release(cmd)
		return "", "", 0, nil
	case strings.Contains(cmd, "touch -m -c"):
		return "", "", 0, nil
	}
	if err := h.parkWriter(ctx); err != nil {
		return "", "", 1, err
	}
	return h.testMockSSHClient.RunCommand(ctx, cmd)
}

func (h *teardownLockHost) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return h.handle(ctx, cmd)
}

func (h *teardownLockHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return h.handle(ctx, cmd)
}

func (h *teardownLockHost) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	return h.handle(ctx, script)
}

func (h *teardownLockHost) holds(resource string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.held[resource]
}

func (h *teardownLockHost) acquireAttempts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.attempts...)
}

func (h *teardownLockHost) acquiredResources() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.acquired...)
}

func (h *teardownLockHost) releasedResources() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.released...)
}

func newTeardownLockHandlers(t *testing.T, host *teardownLockHost) (*Handlers, *models.Server) {
	t.Helper()
	h, db, _ := setupTestHandlers(t)
	h.sshPool = &capabilityBoundaryPool{client: host}
	h.awgMgr = awg.NewAWGManager(h.sshPool)
	ctx := context.Background()
	sid, err := db.CreateServer(ctx, &models.Server{
		Name:    "teardown-lock",
		Host:    "192.0.2.79",
		SSHPort: 22,
		Protocols: map[string]any{
			"awg": map[string]any{"installed": true},
		},
	})
	if err != nil {
		t.Fatalf("failed to create test server: %v", err)
	}
	stored, err := db.GetServer(ctx, sid)
	if err != nil || stored == nil {
		t.Fatalf("failed to read back test server: %v", err)
	}
	return h, stored
}

// clearServerRequest builds the administrative clear request with a bounded context of
// its own, derived from the request context so the session and route parameters survive.
func clearServerRequest(t *testing.T, serverID int64, timeout time.Duration) (*http.Request, context.CancelFunc) {
	t.Helper()
	req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(serverID), "")
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	return req.WithContext(ctx), cancel
}

// A host-wide teardown must not remove an AWG installation while an AWG writer owns
// the interface lock. The writer here is a real peer operation, so it takes the same
// per-server, manager and interface locks a configuration save takes, and the test
// parks it inside its critical section before the teardown starts.
//
// The teardown takes the per-server resource, then refuses because the interface
// resource is held: it issues no container stop, no container removal and no
// directory deletion, keeps the server's protocol records, and releases the
// per-server resource before answering.
func TestClearServer_RefusesWhileAWGWriterHoldsInterface(t *testing.T) {
	host := newTeardownLockHost()
	h, server := newTeardownLockHandlers(t, host)

	ifaceResource := h.awgMgr.ResolveLockResource(context.Background(), host, server.ID)
	serverResource := serverMutationLockResource(server.ID)

	host.armWriter()
	t.Cleanup(host.releaseAll)

	writerCtx, cancelWriter := context.WithTimeout(context.Background(), time.Minute)
	defer cancelWriter()
	writerDone := make(chan error, 1)
	go func() { writerDone <- h.awgMgr.RemoveClient(writerCtx, server, "client-1") }()

	select {
	case <-host.writerInside:
	case <-time.After(15 * time.Second):
		t.Fatal("the AWG writer never reached its remote work while holding the interface lock")
	}
	if !host.holds(ifaceResource) {
		t.Fatalf("the AWG writer does not hold %q: %v", ifaceResource, host.acquiredResources())
	}

	// Everything the writer issued so far is its own; the teardown starts below. It
	// is parked, so any further command is the teardown's.
	commandsBefore := len(host.snapshotCommands())

	reqCtx, cancelReq := clearServerRequest(t, server.ID, 300*time.Millisecond)
	defer cancelReq()
	req := reqCtx
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		h.ClearServerHandler(w, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("teardown did not return within 10s while the interface lock was held: the wait is not bounded")
	}
	// The subject of the defect: the destructive steps must not run at all.
	for _, forbidden := range []string{"docker stop", "docker rm", "rm -rf /opt/amnezia", "docker network rm"} {
		for _, cmd := range host.snapshotCommands()[commandsBefore:] {
			if strings.Contains(cmd, forbidden) {
				t.Errorf("refused teardown issued %q: %s", forbidden, cmd)
			}
		}
	}
	if w.Code == http.StatusOK {
		t.Fatalf("teardown of a host with a live AWG writer reported success: %s", w.Body.String())
	}

	// Both resources were attempted, per-server first, and the refused one is the
	// interface resource the writer owns.
	attempts := host.acquireAttempts()
	wantAttempts := []string{ifaceResource, serverResource, ifaceResource}
	if !reflect.DeepEqual(attempts, wantAttempts) {
		t.Fatalf("acquisition attempts = %v, want %v", attempts, wantAttempts)
	}
	if host.holds(serverResource) {
		t.Errorf("refusal left the per-server lock held: %v", host.acquiredResources())
	}
	if !host.holds(ifaceResource) {
		t.Errorf("the teardown took the interface lock the writer still owns")
	}

	stored, err := h.db.GetServer(context.Background(), server.ID)
	if err != nil || stored == nil {
		t.Fatalf("failed to re-read server: %v", err)
	}
	if _, ok := stored.Protocols["awg"]; !ok {
		t.Fatalf("refused teardown destroyed the AWG installation records: %v", stored.Protocols)
	}

	host.releaseAll()
	select {
	case <-writerDone:
	case <-time.After(15 * time.Second):
		t.Fatal("the AWG writer did not return after the teardown was refused")
	}
}

// The uncontended control: with no writer, the same teardown takes both resources in
// the documented order, tears the host down, and releases both.
func TestClearServer_TakesBothResourcesInOrder(t *testing.T) {
	host := newTeardownLockHost()
	h, server := newTeardownLockHandlers(t, host)

	ifaceResource := h.awgMgr.ResolveLockResource(context.Background(), host, server.ID)
	serverResource := serverMutationLockResource(server.ID)

	req, cancelReq := clearServerRequest(t, server.ID, 30*time.Second)
	defer cancelReq()
	w := httptest.NewRecorder()
	h.ClearServerHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("uncontended clear returned %d: %s", w.Code, w.Body.String())
	}
	if got, want := host.acquiredResources(), []string{serverResource, ifaceResource}; !reflect.DeepEqual(got, want) {
		t.Fatalf("acquisition order = %v, want %v", got, want)
	}
	if got, want := host.releasedResources(), []string{ifaceResource, serverResource}; !reflect.DeepEqual(got, want) {
		t.Fatalf("release order = %v, want %v", got, want)
	}
	if host.holds(serverResource) || host.holds(ifaceResource) {
		t.Fatalf("teardown left a remote lock held: %v", host.acquiredResources())
	}
	if !host.issued("docker stop 'amnezia-awg'") {
		t.Errorf("clear did not stop the AWG container: %v", host.snapshotCommands())
	}
	if !host.issued("rm -rf /opt/amnezia") {
		t.Errorf("clear did not remove the server directory: %v", host.snapshotCommands())
	}
}

// The second acquisition can fail on its own. A capability refusal there must still
// release the per-server resource the teardown already holds, must answer with the
// typed refusal, and must not reach any destructive step.
func TestClearServer_InterfaceRefusalReleasesServerLock(t *testing.T) {
	host := newTeardownLockHost()
	h, server := newTeardownLockHandlers(t, host)

	ifaceResource := h.awgMgr.ResolveLockResource(context.Background(), host, server.ID)
	serverResource := serverMutationLockResource(server.ID)
	host.refuseResource = ifaceResource

	req, cancelReq := clearServerRequest(t, server.ID, 30*time.Second)
	defer cancelReq()
	w := httptest.NewRecorder()
	h.ClearServerHandler(w, req)

	if w.Code != http.StatusConflict {
		t.Fatalf("interface refusal returned %d, want %d: %s", w.Code, http.StatusConflict, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "remote_lock_unsupported") {
		t.Fatalf("interface refusal did not carry the capability instruction: %s", w.Body.String())
	}
	if got, want := host.acquireAttempts(), []string{serverResource, ifaceResource}; !reflect.DeepEqual(got, want) {
		t.Fatalf("acquisition attempts = %v, want %v", got, want)
	}
	if host.holds(serverResource) {
		t.Errorf("failed second acquisition left the per-server lock held: %v", host.acquiredResources())
	}
	for _, forbidden := range []string{"docker stop", "docker rm", "rm -rf /opt/amnezia"} {
		if host.issued(forbidden) {
			t.Errorf("refused teardown issued %q: %v", forbidden, host.snapshotCommands())
		}
	}
	stored, err := h.db.GetServer(context.Background(), server.ID)
	if err != nil || stored == nil {
		t.Fatalf("failed to re-read server: %v", err)
	}
	if _, ok := stored.Protocols["awg"]; !ok {
		t.Fatalf("refused teardown changed the server records: %v", stored.Protocols)
	}
}

// issued reports whether any recorded command contains marker.
func (h *teardownLockHost) issued(marker string) bool {
	for _, cmd := range h.snapshotCommands() {
		if strings.Contains(cmd, marker) {
			return true
		}
	}
	return false
}

func (h *teardownLockHost) snapshotCommands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.cmds...)
}

func (h *teardownLockHost) record(cmd string) {
	h.mu.Lock()
	h.cmds = append(h.cmds, cmd)
	h.mu.Unlock()
}
