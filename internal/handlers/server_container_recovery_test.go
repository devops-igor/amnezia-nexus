package handlers

// The recovery path a stopped container's card offers has two requirements that
// only hold together.
//
// The control must name the transition it performs: the toggle endpoint's
// omitted action is a restart, which interrupts a container that is already
// running, so an action labelled Start must send "start" rather than inherit
// that default. And the recheck the page schedules after an acknowledged
// mutation must report the state the operator just caused - not an observation
// cached before the action, which would leave the Stopped card and its Start
// button on screen for a container that is now running.
//
// Both are asserted through the shipped modules and the real handler, with one
// manager instance kept across the action: a fresh manager per step would
// measure the cache instead of the recovery.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// recoveryHost is one VLESS container on a managed host whose state changes when
// the panel acts on it. Probes are answered from that state, so the recheck
// measures the host instead of replaying an assumption about it.
type recoveryHost struct {
	*testMockSSHClient
	mu    sync.Mutex
	state containerFixtureState
	cmds  []string
}

func (h *recoveryHost) run(cmd string) (string, string, int, error) {
	h.mu.Lock()
	h.cmds = append(h.cmds, cmd)
	state := h.state
	switch {
	case strings.HasPrefix(cmd, "docker start "), strings.HasPrefix(cmd, "docker restart "):
		state = probeRunning
	case strings.HasPrefix(cmd, "docker stop "):
		state = probeStopped
	}
	h.state = state
	h.mu.Unlock()
	// Probe shapes are shared with the status fixtures, so a started or stopped
	// host is described exactly the way a real one would be.
	probe := &protocolProbeFixture{states: map[string]containerFixtureState{
		xray.XrayContainerName: state,
	}}
	return probe.cmd(context.Background(), cmd)
}

func (h *recoveryHost) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return h.run(cmd)
}

func (h *recoveryHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return h.run(cmd)
}

func (h *recoveryHost) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	return h.run(script)
}

// commands returns the remote commands the fixture has seen, in order.
func (h *recoveryHost) commands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.cmds...)
}

// dockerCommands returns only the docker invocations, so a failure reads as the
// container operations the panel performed instead of the whole lock preamble.
func (h *recoveryHost) dockerCommands() []string {
	var docker []string
	for _, cmd := range h.commands() {
		if strings.HasPrefix(cmd, "docker ") {
			docker = append(docker, cmd)
		}
	}
	return docker
}

// count returns how many commands begin with prefix.
func (h *recoveryHost) count(prefix string) int {
	n := 0
	for _, cmd := range h.commands() {
		if strings.HasPrefix(cmd, prefix) {
			n++
		}
	}
	return n
}

// newRecoveryHandlers wires the real Xray manager into a handler fixture whose
// one server holds a stopped VLESS installation.
func newRecoveryHandlers(t *testing.T) (*Handlers, *models.Server, *recoveryHost) {
	t.Helper()
	host := &recoveryHost{testMockSSHClient: &testMockSSHClient{}, state: probeStopped}
	pool := &capabilityBoundaryPool{client: host}
	h, db, _ := setupTestHandlers(t)
	h.sshPool = pool
	h.xrayMgr = xray.NewXrayManager(pool)

	ctx := context.Background()
	sid, err := db.CreateServer(ctx, &models.Server{
		Name:      "recovery-host",
		Host:      "192.0.2.71",
		SSHPort:   22,
		SSHUser:   "ubuntu",
		SSHPass:   "pass123",
		Protocols: map[string]any{"vless": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("create the recovery server: %v", err)
	}
	stored, err := db.GetServer(ctx, sid)
	if err != nil || stored == nil {
		t.Fatalf("read back the recovery server: %v", err)
	}
	return h, stored, host
}

// capturedToggleRequest is one container-control request the shipped listener
// posted, exactly as the handler would receive it.
type capturedToggleRequest struct {
	URL  string         `json:"url"`
	Body map[string]any `json:"body"`
}

// pageControlProbe is what one rendered check response showed, and the control
// the shipped listener acted on in it.
type pageControlProbe struct {
	View   serverCheckView         `json:"view"`
	Bodies []capturedToggleRequest `json:"bodies"`
	Found  bool                    `json:"found"`
}

// renderPageAndActOnContainerControl renders one check response through the
// shipped telemetry module, then invokes the named container control through the
// shipped actions module and reports the requests it posted.
func renderPageAndActOnContainerControl(t *testing.T, body map[string]any, proto string, isRunning bool) pageControlProbe {
	t.Helper()
	dict := englishTranslations(t)
	telemetry, err := web.StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatalf("read the shipped telemetry module: %v", err)
	}
	actions, err := web.StaticFS.ReadFile("static/js/server_actions.js")
	if err != nil {
		t.Fatalf("read the shipped actions module: %v", err)
	}
	encoded := func(value any, what string) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("encode %s: %v", what, err)
		}
		return string(raw)
	}
	// The exact on-click expression the card renders for that control.
	control := fmt.Sprintf("toggleContainer('%s', %t)", proto, isRunning)

	script := gigahostOrderStatusJSDOMBootstrap + fmt.Sprintf(`
const checkBody = %s;
const locale = %s;
const telemetrySource = %s;
const actionsSource = %s;
const controlExpression = %s;
const dom = new JSDOM(
  '<div id="serverStatus" class="hidden"></div><div id="statusBadges"></div>' +
  '<button id="checkBtn"></button><span id="checkBtnText"></span>' +
  '<span id="checkSpinner" class="hidden"></span><span id="checkIcon"></span>' +
  '<span id="protocols-count"></span><span id="services-count"></span>' +
  '<section id="connectionsSection"><select id="connProtoSelect"></select></section>' +
  ['vless'].map(p => '<div id="' + p + '-status"></div>' +
    '<div id="' + p + '-info" class="hidden"></div><div id="' + p + '-info-grid"></div>' +
    '<div id="' + p + '-actions"></div><div id="' + p + '-ctrl"></div>').join(''),
  {runScripts: 'outside-only'});
const w = dom.window;
%s
const toasts = [];
const bodies = [];
w._ = key => (typeof locale[key] === 'string' ? locale[key] : key);
w.SERVER_ID = 1;
w.UI = {
  toast: (message, kind) => toasts.push([message, kind]),
  confirm: async () => true,
  escapeHtml: value => String(value),
  formatBytes: value => String(value),
};
w.API = {
  post: async (url, payload) => {
    if (String(url).endsWith('/check')) return checkBody;
    bodies.push({url: String(url), body: payload === undefined ? null : payload});
    // What the real handler echoes for the action it performed.
    return {status: 'ok', state: payload && payload.action === 'stop' ? 'stop' : 'start'};
  },
  get: async url => (String(url).includes('/connections?') ? {clients: []} : {}),
};
w.eval(telemetrySource);
w.eval(actionsSource);
// The page schedules its own recheck after a successful toggle; this fixture
// drives that recheck from Go after the real handler has run, so no timer may
// fire here.
w.setTimeout = () => 0;
(async () => {
  await w.checkServer();
  await new Promise(resolve => setImmediate(resolve));
  const buttons = Array.from(byID('vless-ctrl').querySelectorAll('button'));
  const target = buttons.find(b => (b.getAttribute('onclick') || '') === controlExpression);
  const found = Boolean(target);
  if (target) await w.eval(target.getAttribute('onclick'));
  const view = {
    state: 'probe',
    cards: ['vless'].map(card),
    count: byID('protocols-count').textContent,
    choices: Array.from(byID('connProtoSelect').options, o => ({value: o.value, disabled: Boolean(o.disabled)})),
    selected: byID('connProtoSelect').value,
    section: byID('connectionsSection').style.display,
    toasts: toasts.slice(),
  };
  process.stdout.write('PAGE_CONTROL=' + JSON.stringify({view: view, bodies: bodies, found: found}) + '\n');
  w.close();
})().catch(err => { console.error(err && err.stack || err); process.exit(1); });
`, encoded(body, "the check response"), encoded(dict, "the dictionary"),
		encoded(string(telemetry), "the telemetry module"),
		encoded(string(actions), "the actions module"),
		encoded(control, "the control expression"),
		serverCardCaptureJS)

	node := gigahostOrderStatusNode(t)
	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		// A regression whose whole job is to fail must not inherit a shared
		// fixture's optional skip: a skipped guard prints the same green line as
		// a passing one.
		t.Fatalf("jsdom is required for this regression and was not available: %s", out)
	}
	if err != nil {
		t.Fatalf("the server page renderer failed: %v\n%s", err, out)
	}
	const marker = "PAGE_CONTROL="
	index := strings.Index(string(out), marker)
	if index < 0 {
		t.Fatalf("the server page renderer produced no result marker:\n%s", out)
	}
	line := string(out)[index+len(marker):]
	if stop := strings.IndexByte(line, '\n'); stop >= 0 {
		line = line[:stop]
	}
	var probe pageControlProbe
	if err := json.Unmarshal([]byte(line), &probe); err != nil {
		t.Fatalf("decode the rendered page probe: %v\n%s", err, line)
	}
	return probe
}

// toggleThroughHandler replays one captured request into the real handler and
// returns its response body.
func toggleThroughHandler(t *testing.T, h *Handlers, serverID int64, captured capturedToggleRequest) map[string]any {
	t.Helper()
	raw, err := json.Marshal(captured.Body)
	if err != nil {
		t.Fatalf("encode the captured request body: %v", err)
	}
	req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(serverID), string(raw))
	w := httptest.NewRecorder()
	h.ToggleContainerHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("the container toggle returned %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode the toggle response: %v", err)
	}
	return body
}

// TestContainerToggle_StartAfterRecoveryDoesNotRestart is the F1045-S2-02R
// regression.
//
// A stopped VLESS container offers Start. The shipped Start control must request
// the start transition, the acknowledged mutation must leave the panel able to
// observe the container it just started, and the recheck on the same manager
// must therefore render Running and withdraw Start. Without that, the card keeps
// offering Start for a running container and a second activation restarts a
// live VPN endpoint.
func TestContainerToggle_StartAfterRecoveryDoesNotRestart(t *testing.T) {
	h, server, host := newRecoveryHandlers(t)

	stopped := postServerCheck(t, h, server.ID)
	if running, _ := protocolStatus(t, stopped, "vless")["container_running"].(bool); running {
		t.Fatalf("the fixture host is running, so there is no recovery to prove: %v", stopped["protocols"])
	}

	// What the page shows for a stopped container, and what its Start control
	// actually posts.
	stoppedPage := renderPageAndActOnContainerControl(t, stopped, "vless", false)
	if !stoppedPage.Found {
		t.Fatalf("a stopped container did not render a Start control: %+v", stoppedPage.View.card("vless"))
	}
	if !stoppedPage.View.card("vless").Start {
		t.Errorf("the stopped card does not offer Start: %+v", stoppedPage.View.card("vless"))
	}
	if len(stoppedPage.Bodies) != 1 {
		t.Fatalf("the Start control posted %d requests, want 1: %+v", len(stoppedPage.Bodies), stoppedPage.Bodies)
	}
	startRequest := stoppedPage.Bodies[0]
	if startRequest.URL != fmt.Sprintf("/api/servers/%d/container/toggle", server.ID) {
		t.Errorf("the Start control posted to %q", startRequest.URL)
	}
	if got := startRequest.Body["protocol"]; got != "vless" {
		t.Errorf("the Start control named protocol %v, want vless", got)
	}
	// The transition is named, not inherited: the endpoint's omitted action is a
	// restart, which is not what a control labelled Start performs.
	if got := startRequest.Body["action"]; got != "start" {
		t.Errorf("the Start control requested action %v, want start: an omitted action is interpreted as restart", got)
	}

	toggled := toggleThroughHandler(t, h, server.ID, startRequest)
	if got := toggled["state"]; got != "start" {
		t.Errorf("the handler performed %v, want start (the panel would report success for the wrong command)", got)
	}
	if host.count("docker start ") != 1 {
		t.Errorf("a start request issued %d docker start commands, want 1: %v", host.count("docker start "), host.dockerCommands())
	}
	if restarts := host.count("docker restart "); restarts != 0 {
		t.Errorf("a start request issued %d docker restart commands, want 0: %v", restarts, host.dockerCommands())
	}

	// The recheck the page schedules runs on the same manager and the same server
	// identity; it must observe the container the panel just started.
	recovered := postServerCheck(t, h, server.ID)
	recoveredStatus := protocolStatus(t, recovered, "vless")
	if running, _ := recoveredStatus["container_running"].(bool); !running {
		t.Fatalf("the recheck after a successful start reported %v: the operator is shown a stopped container that is running", recoveredStatus)
	}
	if state, _ := recoveredStatus["container_state"].(string); state != "running" {
		t.Errorf("the recheck after a successful start reported container_state %q, want running", state)
	}

	// Rendered, that response must withdraw Start.
	recoveredPage := renderPageAndActOnContainerControl(t, recovered, "vless", true)
	card := recoveredPage.View.card("vless")
	if !card.Healthy || card.Start {
		t.Errorf("the card after recovery = %+v, want Running without Start: a stale Start restarts the live container", card)
	}
	if !recoveredPage.Found {
		t.Fatalf("the running card did not render its Stop control: %+v", card)
	}
	if !card.Stop {
		t.Errorf("the running card lost its Stop control: %+v", card)
	}

	// The paired direction of the same client-side contract: the other control
	// names the transition it performs too.
	if len(recoveredPage.Bodies) != 1 {
		t.Fatalf("the Stop control posted %d requests, want 1: %+v", len(recoveredPage.Bodies), recoveredPage.Bodies)
	}
	if got := recoveredPage.Bodies[0].Body["action"]; got != "stop" {
		t.Errorf("the Stop control requested action %v, want stop", got)
	}

	// A second Start - an operator clicking the control that was on screen
	// before the recheck repainted it - must not restart the running container.
	toggleThroughHandler(t, h, server.ID, startRequest)
	if restarts := host.count("docker restart "); restarts != 0 {
		t.Errorf("a repeated start restarted the running container %d time(s): %v", restarts, host.dockerCommands())
	}
	if host.count("docker start ") != 2 {
		t.Errorf("the repeated start did not issue a start command: %v", host.dockerCommands())
	}

	after := protocolStatus(t, postServerCheck(t, h, server.ID), "vless")
	if running, _ := after["container_running"].(bool); !running {
		t.Errorf("the container is not running after a repeated start: %v", after)
	}
}
