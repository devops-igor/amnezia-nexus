package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
)

// Pause only the Naive reply. By then the real Xray manager has already
// returned its validated status to the handler; its cache is not the subject.
type lateNaiveReplyHost struct {
	*freshnessHost
	entered chan struct{}
	release chan struct{}
}

func (h *lateNaiveReplyHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, runningListPrefix) && strings.Contains(cmd, naive.NaiveContainerName) {
		select {
		case h.entered <- struct{}{}:
		default:
		}
		select {
		case <-h.release:
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		}
	}
	return h.freshnessHost.RunSudoCommand(ctx, cmd)
}

func TestServerCheckPublicationAcrossClear(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("node is required to verify the retired controls: %v", err)
	}
	for _, tc := range []struct {
		name  string
		clear bool
	}{{name: "no_mutation"}, {name: "clear_completed", clear: true}} {
		t.Run(tc.name, func(t *testing.T) { testServerCheckPublication(t, tc.clear) })
	}
}

func testServerCheckPublication(t *testing.T, withClear bool) {
	t.Helper()
	h, server, base := newFreshnessHandlers(t)
	base.state = probeRunning
	host := &lateNaiveReplyHost{freshnessHost: base, entered: make(chan struct{}, 1), release: make(chan struct{})}
	pool := &capabilityBoundaryPool{client: host}
	h.sshPool = pool
	h.xrayMgr = xray.NewXrayManager(pool)
	h.naiveMgr = naive.NewNaiveManager(pool)
	assertStoredVLESS(t, h, server.ID, true)

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	w := httptest.NewRecorder()
	url := fmt.Sprintf("/api/servers/%d/check", server.ID)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	router := setupFullServerRouter(h)
	done := make(chan struct{})
	go func() {
		defer close(done)
		router.ServeHTTP(w, req)
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-host.entered:
	case <-ctx.Done():
		t.Fatal("later Naive probe did not reach the reply barrier")
	}
	if host.count(runningListPrefix) != 1 {
		t.Fatalf("expected completed Xray running-list query before Naive, got %v", host.dockerCommands())
	}
	if withClear {
		clear := httptest.NewRecorder()
		clearReq := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), "")
		clearCtx, cancelClear := context.WithTimeout(clearReq.Context(), 4*time.Second)
		defer cancelClear()
		h.ClearServerHandler(clear, clearReq.WithContext(clearCtx))
		base.mu.Lock()
		state := base.state
		base.mu.Unlock()
		if clear.Code != http.StatusOK || state != probeAbsent || host.count("docker rm -f ") != 1 {
			t.Fatalf("Clear did not finish: HTTP %d %s; state=%s commands=%v",
				clear.Code, clear.Body, state, host.dockerCommands())
		}
		assertStoredVLESS(t, h, server.ID, false)
	}

	close(host.release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("old check did not finish after its reply was released")
	}
	var old map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &old); err != nil || w.Code != http.StatusOK {
		t.Fatalf("check HTTP %d decode=%v: %s", w.Code, err, w.Body)
	}
	if !withClear {
		status := protocolStatus(t, old, "vless")
		card := renderPageAndActOnContainerControl(t, old, "vless", false).View.card("vless")
		if status["container_running"] != true || !card.Healthy || !card.Stop || !card.Connections {
			t.Errorf("ordinary Running control: status=%v; card=%+v", status, card)
		}
		assertStoredVLESS(t, h, server.ID, true)
		return
	}

	assertCheckRendersUnknown(t, old)
	if sibling := protocolStatus(t, old, "naive"); len(sibling) != 1 || sibling["status_unknown"] != true {
		t.Errorf("host-wide Clear must also retire the Naive result: %v", sibling)
	}
	assertStoredVLESS(t, h, server.ID, false)
	fresh := protocolStatus(t, postServerCheck(t, h, server.ID), "vless")
	if fresh["container_state"] != "absent" || fresh["container_running"] != false {
		t.Errorf("fresh check should see actual absence, got %v", fresh)
	}
	assertStoredVLESS(t, h, server.ID, false)
}
