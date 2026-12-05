package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

// capabilityBoundarySSH records every remote command a handler issues and models
// a target whose exclusive kernel file lock cannot be established. The release
// command carries the same probe text as the acquisition, so only the acquisition
// (which has the retry loop) is refused.
type capabilityBoundarySSH struct {
	*testMockSSHClient
	mu            sync.Mutex
	cmds          []string
	refuseLock    bool
	dockerMissing bool
}

func (c *capabilityBoundarySSH) handle(cmd string) (string, string, int, error) {
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd)
	c.mu.Unlock()
	if c.refuseLock && strings.Contains(cmd, "cap_probe=") && strings.Contains(cmd, "while true") {
		return "", "capability probe failed with status 11; refusing to acquire remote lock", 4, nil
	}
	if c.dockerMissing && cmd == "docker --version" {
		return "", "docker: command not found", 127, nil
	}
	return "OK", "", 0, nil
}

func (c *capabilityBoundarySSH) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return c.handle(cmd)
}

func (c *capabilityBoundarySSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return c.handle(cmd)
}

func (c *capabilityBoundarySSH) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	return c.handle(script)
}

func (c *capabilityBoundarySSH) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.cmds...)
}

func (c *capabilityBoundarySSH) issued(marker string) bool {
	for _, cmd := range c.snapshot() {
		if strings.Contains(cmd, marker) {
			return true
		}
	}
	return false
}

// capabilityBoundaryPool hands the recording client to whatever provider the
// handler and manager need, so the test observes the real command path.
type capabilityBoundaryPool struct {
	client ssh.SSHClient
}

func (p *capabilityBoundaryPool) Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	return p.client, nil
}

func (p *capabilityBoundaryPool) Remove(serverID int64) {}

func newCapabilityBoundaryHandlers(t *testing.T, client *capabilityBoundarySSH) (*Handlers, *models.Server) {
	t.Helper()
	h, db, _ := setupTestHandlers(t)
	pool := &capabilityBoundaryPool{client: client}
	h.sshPool = pool
	h.awgMgr = awg.NewAWGManager(pool)
	// The fixture registry returns a no-op protocol manager, which would hide the
	// refusal this test asserts. Register the real manager instead.
	h.registry = manager.NewRegistry()
	h.registry.Register(h.awgMgr)
	ctx := context.Background()
	sid, err := db.CreateServer(ctx, &models.Server{
		Name:    "capability-boundary",
		Host:    "192.0.2.70",
		SSHPort: 22,
		Protocols: map[string]any{
			"awg":   map[string]any{"installed": true},
			"vless": map[string]any{"installed": true},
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

func capabilityBoundaryRequest(t *testing.T, method, path, serverID string, body string) *http.Request {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rc := chi.NewRouteContext()
	rc.URLParams.Add("server_id", serverID)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rc))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{Role: models.RoleAdmin}))
	return req
}

// A refused container toggle must answer with the fixed capability instruction and
// must not reach a docker start/stop/restart. The paired supported control keeps
// the toggle working.
func TestToggleContainer_CapabilityBoundaryPrecedesDocker(t *testing.T) {
	const dockerCommand = "docker restart 'amnezia-awg'"

	t.Run("unsupported_capability_refuses_with_no_effects", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, refuseLock: true}
		h, server := newCapabilityBoundaryHandlers(t, client)

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"awg","action":"restart"}`)
		w := httptest.NewRecorder()
		h.ToggleContainerHandler(w, req)

		if w.Code != http.StatusConflict {
			t.Fatalf("refused toggle returned %d, want %d: %s", w.Code, http.StatusConflict, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "remote_lock_unsupported") || !strings.Contains(w.Body.String(), remoteLockCapabilityDetail) {
			t.Fatalf("refused toggle did not carry the capability instruction: %s", w.Body.String())
		}
		for _, forbidden := range []string{"docker start", "docker stop", "docker restart"} {
			if client.issued(forbidden) {
				t.Errorf("refused toggle issued %q: %v", forbidden, client.snapshot())
			}
		}
	})

	t.Run("supported_capability_still_toggles", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}}
		h, server := newCapabilityBoundaryHandlers(t, client)

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"awg","action":"restart"}`)
		w := httptest.NewRecorder()
		h.ToggleContainerHandler(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("supported toggle returned %d: %s", w.Code, w.Body.String())
		}
		if !client.issued(dockerCommand) {
			t.Errorf("supported toggle did not issue %q: %v", dockerCommand, client.snapshot())
		}
	})

	// A protocol without an interface-scoped manager uses the per-server resource;
	// the boundary must cover it too, not only AWG.
	t.Run("non_awg_protocol_uses_the_shared_server_resource", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, refuseLock: true}
		h, server := newCapabilityBoundaryHandlers(t, client)

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"telemt","action":"start"}`)
		w := httptest.NewRecorder()
		h.ToggleContainerHandler(w, req)

		if w.Code != http.StatusConflict {
			t.Fatalf("refused telemt toggle returned %d, want %d: %s", w.Code, http.StatusConflict, w.Body.String())
		}
		if !client.issued("amnezia_awg_server_") {
			t.Fatalf("telemt toggle did not take the per-server lock resource: %v", client.snapshot())
		}
		if client.issued("docker start") {
			t.Errorf("refused telemt toggle started the container: %v", client.snapshot())
		}
	})
}

// A refused protocol uninstall must answer with the fixed capability instruction
// and must leave both the protocol record and its connections in place. The paired
// supported control still removes them.
func TestUninstallProtocol_CapabilityBoundaryKeepsRecords(t *testing.T) {
	ctx := context.Background()

	t.Run("unsupported_capability_refuses_and_keeps_records", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, refuseLock: true}
		h, server := newCapabilityBoundaryHandlers(t, client)
		if _, err := h.db.CreateUser(ctx, &models.User{
			ID:       "capability-user",
			Username: "capabilityuser",
			Role:     models.RoleUser,
			Enabled:  true,
		}); err != nil {
			t.Fatalf("failed to create user: %v", err)
		}
		if _, err := h.db.CreateConnection(ctx, &models.UserConnection{
			ServerID: server.ID,
			UserID:   "capability-user",
			Protocol: "awg",
			ClientID: "capability-client",
		}); err != nil {
			t.Fatalf("failed to create connection: %v", err)
		}

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"awg"}`)
		w := httptest.NewRecorder()
		h.UninstallProtocolHandler(w, req)

		if w.Code != http.StatusConflict {
			t.Fatalf("refused uninstall returned %d, want %d: %s", w.Code, http.StatusConflict, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "remote_lock_unsupported") {
			t.Fatalf("refused uninstall did not carry the capability instruction: %s", w.Body.String())
		}
		stored, err := h.db.GetServer(ctx, server.ID)
		if err != nil || stored == nil {
			t.Fatalf("failed to re-read server: %v", err)
		}
		if _, ok := stored.Protocols["awg"]; !ok {
			t.Fatalf("refused uninstall deleted the AWG protocol record: %v", stored.Protocols)
		}
		conns, err := h.db.GetConnectionsByServerID(ctx, server.ID)
		if err != nil {
			t.Fatalf("failed to read connections: %v", err)
		}
		if len(conns) == 0 {
			t.Fatal("refused uninstall deleted the server connections")
		}
	})

	t.Run("supported_capability_still_removes_records", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}}
		h, server := newCapabilityBoundaryHandlers(t, client)

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"awg"}`)
		w := httptest.NewRecorder()
		h.UninstallProtocolHandler(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("supported uninstall returned %d: %s", w.Code, w.Body.String())
		}
		stored, err := h.db.GetServer(ctx, server.ID)
		if err != nil || stored == nil {
			t.Fatalf("failed to re-read server: %v", err)
		}
		if _, ok := stored.Protocols["awg"]; ok {
			t.Fatalf("supported uninstall kept the AWG protocol record: %v", stored.Protocols)
		}
	})
}

// A refused administrative clear must answer with the fixed capability instruction
// and must not stop or remove a container, delete a directory or change a record.
// The paired supported control still tears the server down.
func TestClearServer_CapabilityBoundaryPrecedesTeardown(t *testing.T) {
	t.Run("unsupported_capability_refuses_with_no_effects", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, refuseLock: true}
		h, server := newCapabilityBoundaryHandlers(t, client)

		before := len(server.Protocols)
		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), "")
		w := httptest.NewRecorder()
		h.ClearServerHandler(w, req)

		if w.Code != http.StatusConflict {
			t.Fatalf("refused clear returned %d, want %d: %s", w.Code, http.StatusConflict, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "remote_lock_unsupported") || !strings.Contains(w.Body.String(), remoteLockCapabilityDetail) {
			t.Fatalf("refused clear did not carry the capability instruction: %s", w.Body.String())
		}
		for _, forbidden := range []string{"docker stop", "docker rm", "rm -rf /opt/amnezia"} {
			if client.issued(forbidden) {
				t.Errorf("refused clear issued %q: %v", forbidden, client.snapshot())
			}
		}
		stored, err := h.db.GetServer(context.Background(), server.ID)
		if err != nil || stored == nil {
			t.Fatalf("failed to re-read server: %v", err)
		}
		if len(stored.Protocols) != before {
			t.Fatalf("refused clear changed protocols: %v", stored.Protocols)
		}
	})

	t.Run("supported_capability_still_tears_down", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}}
		h, server := newCapabilityBoundaryHandlers(t, client)

		req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), "")
		w := httptest.NewRecorder()
		h.ClearServerHandler(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("supported clear returned %d: %s", w.Code, w.Body.String())
		}
		if !client.issued("rm -rf /opt/amnezia") {
			t.Errorf("supported clear did not remove the server directory: %v", client.snapshot())
		}
		stored, err := h.db.GetServer(context.Background(), server.ID)
		if err != nil || stored == nil {
			t.Fatalf("failed to re-read server: %v", err)
		}
		if len(stored.Protocols) != 0 {
			t.Fatalf("supported clear left protocols behind: %v", stored.Protocols)
		}
	})
}

// A host bootstrap that installs Docker must be preceded by the checked lock: an
// unsupported target is refused before the package script runs, while the paired
// control still bootstraps.
func TestEnsureHostDockerPrerequisite_CapabilityBoundaryPrecedesBootstrap(t *testing.T) {
	const bootstrapMarker = "enable --now docker"

	t.Run("unsupported_capability_refuses_before_bootstrap", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, refuseLock: true, dockerMissing: true}
		h, server := newCapabilityBoundaryHandlers(t, client)

		err := h.ensureHostDockerPrerequisite(context.Background(), server, models.ProtocolVLESS)
		if !errors.Is(err, awg.ErrRemoteLockCapabilityUnsupported) {
			t.Fatalf("ensureHostDockerPrerequisite error = %v, want the capability refusal", err)
		}
		if client.issued(bootstrapMarker) {
			t.Errorf("refused bootstrap ran the package script: %v", client.snapshot())
		}
		if client.issued("apt-get") || client.issued("dnf") || client.issued("yum") {
			t.Errorf("refused bootstrap ran a package manager: %v", client.snapshot())
		}
	})

	t.Run("supported_capability_still_bootstraps", func(t *testing.T) {
		client := &capabilityBoundarySSH{testMockSSHClient: &testMockSSHClient{}, dockerMissing: true}
		h, server := newCapabilityBoundaryHandlers(t, client)

		if err := h.ensureHostDockerPrerequisite(context.Background(), server, models.ProtocolVLESS); err != nil {
			t.Fatalf("supported bootstrap failed: %v", err)
		}
		if !client.issued(bootstrapMarker) {
			t.Errorf("supported bootstrap did not run the package script: %v", client.snapshot())
		}
		acquireAt, bootstrapAt := -1, -1
		for i, cmd := range client.snapshot() {
			if acquireAt < 0 && strings.Contains(cmd, "cap_probe=") && strings.Contains(cmd, "while true") {
				acquireAt = i
			}
			if bootstrapAt < 0 && strings.Contains(cmd, bootstrapMarker) {
				bootstrapAt = i
			}
		}
		if acquireAt < 0 || bootstrapAt < 0 || acquireAt > bootstrapAt {
			t.Fatalf("expected the checked acquisition before the bootstrap (acquire=%d bootstrap=%d)", acquireAt, bootstrapAt)
		}
	})
}
