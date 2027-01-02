package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

// telemtInstallNodeOutcome scripts the node-side answers of one telemt install
// request. The upstream installer exits zero unless installerCode says
// otherwise; the port step always accepts the prewritten value; the start
// result and the status JSON decide whether the node is ready.
type telemtInstallNodeOutcome struct {
	installerCode   int
	installerStderr string
	startCode       int
	startStderr     string
	statusJSON      string
}

// newTelemtInstallFixture installs the real MTProxyL manager behind the panel
// handler against a fresh-node SSH double, so the request exercises the real
// manager -> handler -> database path.
func newTelemtInstallFixture(t *testing.T, outcome telemtInstallNodeOutcome) (*Handlers, *database.DB, int64) {
	t.Helper()
	h, db, _ := setupTestHandlers(t)

	probe := strings.Join([]string{
		mtproxyl.DefaultCLIPath + "=absent",
		"/opt/mtproxyl/mtproxyl.sh=absent",
		mtproxyl.DefaultSettingsPath + "=absent",
		mtproxyl.DefaultSecretsPath + "=absent",
	}, "\n") + "\n"

	client := &testMockSSHClient{
		sudoCmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
			if strings.HasPrefix(cmd, "for p in ") {
				return probe, "", 0, nil
			}
			if strings.HasPrefix(cmd, "bash /tmp/mtproxyl-install.sh") && outcome.installerCode != 0 {
				return "", outcome.installerStderr, outcome.installerCode, nil
			}
			return "", "", 0, nil
		},
		cmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
			switch {
			case strings.Contains(cmd, "bunkerweb"):
				return "", "", 0, nil
			case strings.HasPrefix(cmd, mtproxyl.DefaultCLIPath+" port "):
				return "OK", "", 0, nil
			case cmd == mtproxyl.DefaultCLIPath+" start":
				if outcome.startCode != 0 {
					return "", outcome.startStderr, outcome.startCode, nil
				}
				return "OK", "", 0, nil
			case cmd == mtproxyl.DefaultCLIPath+" status --json":
				return outcome.statusJSON, "", 0, nil
			}
			return "OK", "", 0, nil
		},
	}
	mockPool := &testMockSSHPool{client: client}
	h.mtproxylMgr = mtproxyl.NewMTProxyLManager(mockPool)
	h.registry = manager.NewRegistry()
	h.registry.Register(h.mtproxylMgr)

	server := &models.Server{
		Name:      "telemt-boundary",
		Host:      "198.51.100.20",
		SSHPort:   22,
		Protocols: map[string]any{},
	}
	serverID, err := db.CreateServer(context.Background(), server)
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return h, db, serverID
}

func postTelemtInstall(h *Handlers, serverID int64, port string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(models.InstallProtocolRequest{Protocol: "telemt", Port: port})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", fmt.Sprintf("%d", serverID))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	session := &models.SessionData{UserID: "admin-1", Username: "admin", Role: models.RoleAdmin}
	req = req.WithContext(middleware.WithSession(req.Context(), session))
	w := httptest.NewRecorder()
	h.InstallProtocolHandler(w, req)
	return w
}

func telemtInstalledRecord(t *testing.T, db *database.DB, serverID int64) map[string]any {
	t.Helper()
	srv, err := db.GetServer(context.Background(), serverID)
	if err != nil || srv == nil {
		t.Fatalf("GetServer: srv=%v err=%v", srv, err)
	}
	rec, _ := srv.Protocols["telemt"].(map[string]any)
	return rec
}

// TestInstallProtocolHandler_TelemtPublishesOnlyRunningEffectivePort proves the
// panel publishes installed=true and answers 200 only after the manager
// observes the service running on the requested port. A zero installer exit
// and a prewritten matching port are not enough: a failed start, a not-running
// service or a different reported port must leave the record unpublished.
func TestInstallProtocolHandler_TelemtPublishesOnlyRunningEffectivePort(t *testing.T) {
	const port = "8443"
	const running = `{"status":"running","port":8443}`

	t.Run("free port start reaches running and is published", func(t *testing.T) {
		h, db, serverID := newTelemtInstallFixture(t, telemtInstallNodeOutcome{statusJSON: running})
		w := postTelemtInstall(h, serverID, port)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for a ready install, got %d (body: %s)", w.Code, w.Body.String())
		}
		rec := telemtInstalledRecord(t, db, serverID)
		if installed, _ := rec["installed"].(bool); !installed {
			t.Errorf("installed record missing after a ready install: %+v", rec)
		}
	})

	t.Run("failed bind start is not published", func(t *testing.T) {
		h, db, serverID := newTelemtInstallFixture(t, telemtInstallNodeOutcome{
			startCode:   1,
			startStderr: "bind: address already in use marker-remote-start",
			statusJSON:  running,
		})
		w := postTelemtInstall(h, serverID, port)
		if w.Code == http.StatusOK {
			t.Fatalf("failed bind answered 200: %s", w.Body.String())
		}
		if strings.Contains(w.Body.String(), "marker-remote-start") {
			t.Errorf("API response echoed remote start output: %s", w.Body.String())
		}
		if installed, _ := telemtInstalledRecord(t, db, serverID)["installed"].(bool); installed {
			t.Errorf("failed bind persisted installed=true")
		}
	})

	t.Run("not running after zero exit start is not published", func(t *testing.T) {
		h, db, serverID := newTelemtInstallFixture(t, telemtInstallNodeOutcome{
			statusJSON: `{"status":"stopped","port":8443}`,
		})
		w := postTelemtInstall(h, serverID, port)
		if w.Code == http.StatusOK {
			t.Fatalf("not-running service answered 200: %s", w.Body.String())
		}
		if installed, _ := telemtInstalledRecord(t, db, serverID)["installed"].(bool); installed {
			t.Errorf("not-running service persisted installed=true")
		}
	})

	t.Run("running on another port is not published", func(t *testing.T) {
		h, db, serverID := newTelemtInstallFixture(t, telemtInstallNodeOutcome{
			statusJSON: `{"status":"running","port":443}`,
		})
		w := postTelemtInstall(h, serverID, port)
		if w.Code == http.StatusOK {
			t.Fatalf("wrong-port readiness answered 200: %s", w.Body.String())
		}
		if installed, _ := telemtInstalledRecord(t, db, serverID)["installed"].(bool); installed {
			t.Errorf("wrong-port readiness persisted installed=true")
		}
	})

	t.Run("nonzero installer exit is not published", func(t *testing.T) {
		h, db, serverID := newTelemtInstallFixture(t, telemtInstallNodeOutcome{
			installerCode:   1,
			installerStderr: "installer: upstream download failed",
			statusJSON:      running,
		})
		w := postTelemtInstall(h, serverID, port)
		if w.Code == http.StatusOK {
			t.Fatalf("nonzero installer exit answered 200: %s", w.Body.String())
		}
		if installed, _ := telemtInstalledRecord(t, db, serverID)["installed"].(bool); installed {
			t.Errorf("nonzero installer exit persisted installed=true")
		}
	})
}
