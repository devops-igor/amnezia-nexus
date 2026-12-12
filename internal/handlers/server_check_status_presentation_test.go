package handlers

// What the server page does with a check response whose per-protocol
// measurement failed, and with a stopped-but-present container.
//
// The check handler and both protocol managers are real; the replies the page
// receives come from it, not from a hand-written formatter input. One
// continuous JSDOM lifecycle drives the shipped module through the states an
// operator reaches from a single page - healthy, a failed recheck, recovery, a
// failed protocol beside an answering sibling, a stop and a removal - so the
// assertions are on the rendered DOM the operator reads.

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/web"
)

// serverCardView is one protocol card as the page rendered it.
type serverCardView struct {
	Title        string `json:"title"`
	Healthy      bool   `json:"healthy"`
	Stop         bool   `json:"stop"`
	Start        bool   `json:"start"`
	Install      bool   `json:"install"`
	InstallLabel string `json:"installLabel"`
	Uninstall    bool   `json:"uninstall"`
	Connections  bool   `json:"connections"`
}

type serverChoiceView struct {
	Value    string `json:"value"`
	Disabled bool   `json:"disabled"`
}

// serverCheckView is what one check response left on screen.
type serverCheckView struct {
	State     string             `json:"state"`
	Preselect string             `json:"preselect"`
	Cards     []serverCardView   `json:"cards"`
	Count     string             `json:"count"`
	Choices   []serverChoiceView `json:"choices"`
	Selected  string             `json:"selected"`
	Section   string             `json:"section"`
	Toasts    [][]string         `json:"toasts"`
}

// presentationProtocols is the card order the renderer mounts for this fixture.
// DNS is included because it is a measurement the check returns although the
// connection selector cannot offer it.
var presentationProtocols = []string{"vless", "naive", "dns"}

// serverCardCaptureJS reads one rendered protocol card out of the page. Both
// renderer regressions use it, so the controls they assert on cannot drift into
// two slightly different readers.
const serverCardCaptureJS = `
const byID = id => w.document.getElementById(id);
const onClicks = el => Array.from(el.querySelectorAll('button'), b => b.getAttribute('onclick') || '');
const card = proto => {
  const status = byID(proto + '-status');
  const actions = byID(proto + '-actions');
  const ctrl = byID(proto + '-ctrl');
  const stopOn = onClicks(ctrl);
  const actionOn = onClicks(actions);
  const installButton = Array.from(actions.querySelectorAll('button'))
    .find(b => (b.getAttribute('onclick') || '').includes('openInstallModal'));
  return {
    title: status.textContent.trim(),
    healthy: Boolean(status.querySelector('.badge-success')),
    stop: stopOn.some(v => v.includes("toggleContainer('" + proto + "', true)")),
    start: stopOn.some(v => v.includes("toggleContainer('" + proto + "', false)")),
    install: Boolean(installButton),
    installLabel: installButton ? installButton.textContent.replace(/\s+/g, ' ').trim() : '',
    uninstall: actionOn.some(v => v.includes('uninstallProtocol')),
    connections: actionOn.some(v => v.includes('selectProtocolForConns')),
  };
};
`

func (v serverCheckView) card(proto string) serverCardView {
	for i, name := range presentationProtocols {
		if name == proto && i < len(v.Cards) {
			return v.Cards[i]
		}
	}
	return serverCardView{}
}

// renderServerCheckSequence runs the shipped telemetry module over the real
// handler responses and returns what the page showed after each one.
func renderServerCheckSequence(t *testing.T, sequence []pageCheckState) map[string]serverCheckView {
	t.Helper()
	dict := englishTranslations(t)
	module, err := web.StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatalf("read the shipped telemetry module: %v", err)
	}
	seqJSON, err := json.Marshal(sequence)
	if err != nil {
		t.Fatalf("encode the check sequence: %v", err)
	}
	dictJSON, err := json.Marshal(dict)
	if err != nil {
		t.Fatalf("encode the dictionary: %v", err)
	}
	moduleJSON, err := json.Marshal(string(module))
	if err != nil {
		t.Fatalf("encode the telemetry module: %v", err)
	}

	script := gigahostOrderStatusJSDOMBootstrap + fmt.Sprintf(`
const sequence = %s;
const locale = %s;
const moduleSource = %s;
const dom = new JSDOM(
  '<div id="serverStatus" class="hidden"></div><div id="statusBadges"></div>' +
  '<button id="checkBtn"></button><span id="checkBtnText"></span>' +
  '<span id="checkSpinner" class="hidden"></span><span id="checkIcon"></span>' +
  '<span id="protocols-count"></span><span id="services-count"></span>' +
  '<section id="connectionsSection"><select id="connProtoSelect"></select></section>' +
  ['vless', 'naive', 'dns'].map(p => '<div id="' + p + '-status"></div>' +
    '<div id="' + p + '-info" class="hidden"></div><div id="' + p + '-info-grid"></div>' +
    '<div id="' + p + '-actions"></div><div id="' + p + '-ctrl"></div>').join(''),
  {runScripts: 'outside-only'});
const w = dom.window;
const toasts = [];
let nextBody = null;
w._ = key => (typeof locale[key] === 'string' ? locale[key] : key);
w.SERVER_ID = 1;
w.UI = {
  toast: (message, kind) => toasts.push([message, kind]),
  escapeHtml: value => String(value),
  formatBytes: value => String(value),
};
w.getProtoTitle = proto => proto;
w.API = {
  post: async url => { assert.strictEqual(url, '/api/servers/1/check'); return nextBody; },
  get: async url => (String(url).includes('/connections?') ? {clients: []} : {}),
};
w.eval(moduleSource);
%[4]s
(async () => {
  const views = [];
  for (const step of sequence) {
    nextBody = step.body;
    if (step.preselect) byID('connProtoSelect').value = step.preselect;
    toasts.length = 0;
    await w.checkServer();
    // Let the shipped fire-and-forget reachability read settle.
    await new Promise(resolve => setImmediate(resolve));
    views.push({
      state: step.state,
      preselect: step.preselect || '',
      cards: ['vless', 'naive', 'dns'].map(card),
      count: byID('protocols-count').textContent,
      choices: Array.from(byID('connProtoSelect').options, o => ({value: o.value, disabled: Boolean(o.disabled)})),
      selected: byID('connProtoSelect').value,
      section: byID('connectionsSection').style.display,
      toasts: toasts.slice(),
    });
  }
  process.stdout.write('CHECK_VIEWS=' + JSON.stringify(views) + '\n');
  w.close();
})().catch(err => { console.error(err && err.stack || err); process.exit(1); });
`, string(seqJSON), string(dictJSON), string(moduleJSON), serverCardCaptureJS)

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
		t.Fatalf("the server check renderer failed: %v\n%s", err, out)
	}
	const marker = "CHECK_VIEWS="
	index := strings.Index(string(out), marker)
	if index < 0 {
		t.Fatalf("the server check renderer produced no result marker:\n%s", out)
	}
	line := string(out)[index+len(marker):]
	if stop := strings.IndexByte(line, '\n'); stop >= 0 {
		line = line[:stop]
	}
	var views []serverCheckView
	if err := json.Unmarshal([]byte(line), &views); err != nil {
		t.Fatalf("decode the rendered check views: %v\n%s", err, line)
	}
	byState := make(map[string]serverCheckView, len(views))
	for _, view := range views {
		byState[view.State] = view
	}
	return byState
}

// TestServerCheckHandler_StatusPresentationOnTheServerPage proves the operator
// sees the state the check actually measured.
func TestServerCheckHandler_StatusPresentationOnTheServerPage(t *testing.T) {
	dict := englishTranslations(t)
	views := renderServerCheckSequence(t, serverCheckSequence(t))

	toastOf := func(view serverCheckView) string {
		if len(view.Toasts) == 0 {
			return ""
		}
		return view.Toasts[0][0]
	}
	hasNoProtocolsOption := func(view serverCheckView) bool {
		for _, choice := range view.Choices {
			if choice.Disabled && choice.Value == dict["no_protocols"] {
				return true
			}
		}
		return false
	}

	t.Run("HealthyRecheckKeepsTheRunningCards", func(t *testing.T) {
		view := views["running"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if !card.Healthy || !card.Stop || card.Start || card.Install {
				t.Errorf("%s card on a healthy host = %+v, want Running with its Stop control", proto, card)
			}
		}
		if len(view.Choices) < 2 || view.Section != "block" {
			t.Errorf("a healthy host must offer both protocols for connections, got choices %+v section %q", view.Choices, view.Section)
		}
		if got := toastOf(view); got != dict["check_done"] {
			t.Errorf("a healthy recheck toasted %q, want %q", got, dict["check_done"])
		}
	})

	t.Run("FailedRecheckShowsUnknownForThatProtocol", func(t *testing.T) {
		view := views["unknown"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if card.Healthy || card.Stop {
				t.Errorf("%s after a failed recheck still claims a current running state: %+v", proto, card)
			}
			if card.Start || card.Install || card.Uninstall {
				t.Errorf("%s offers an action that acts on a state nobody measured: %+v", proto, card)
			}
			if card.Title != dict["container_status_unknown"] {
				t.Errorf("%s failed recheck is labelled %q, want %q", proto, card.Title, dict["container_status_unknown"])
			}
		}
		// The page must not announce "no protocols" when the protocols simply
		// were not measured, and it must not report a successful check.
		if hasNoProtocolsOption(view) {
			t.Errorf("a failed measurement was announced as the genuine empty state: %+v", view.Choices)
		}
		if got := toastOf(view); got == dict["check_done"] || got != dict["check_partial_unknown"] {
			t.Errorf("a failed recheck toasted %q, want %q and not a success", got, dict["check_partial_unknown"])
		}
		if view.Count == "2/4" {
			t.Errorf("unmeasured protocols were counted as running (%q)", view.Count)
		}
	})

	t.Run("RecoveryRestoresTheRunningCards", func(t *testing.T) {
		view := views["recovered"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if !card.Healthy || !card.Stop || card.Start || card.Install {
				t.Errorf("%s after recovery = %+v, want the running card back", proto, card)
			}
			if card.Title != dict["run"] {
				t.Errorf("%s after recovery is labelled %q, want %q", proto, card.Title, dict["run"])
			}
		}
		if len(view.Choices) < 2 || view.Section != "block" {
			t.Errorf("recovery must restore the connection choices, got %+v section %q", view.Choices, view.Section)
		}
	})

	t.Run("FailedSelectionIsNotSilentlyMovedToTheSibling", func(t *testing.T) {
		view := views["siblingUnknown"]
		if view.Preselect != "vless" {
			t.Fatalf("fixture did not preselect vless, got %q", view.Preselect)
		}
		failed := view.card("vless")
		if failed.Healthy || failed.Stop || failed.Start || failed.Install {
			t.Errorf("the failed protocol's card = %+v, want the unknown presentation", failed)
		}
		if failed.Title != dict["container_status_unknown"] {
			t.Errorf("the failed protocol is labelled %q, want %q", failed.Title, dict["container_status_unknown"])
		}
		sibling := view.card("naive")
		if !sibling.Healthy || !sibling.Stop {
			t.Errorf("the answering sibling = %+v, want its running card preserved", sibling)
		}
		// The operator's selection belonged to the protocol that failed; sliding
		// it onto the sibling would present another protocol's connections as
		// the same context.
		if view.Selected != "" {
			t.Errorf("the selection moved to %q, want no selection while the chosen protocol is unmeasured", view.Selected)
		}
		if view.Section != "none" {
			t.Errorf("the connections section stayed visible (%q) for an unmeasured selection", view.Section)
		}
		var naiveOption *serverChoiceView
		for i := range view.Choices {
			if view.Choices[i].Value == "naive" {
				naiveOption = &view.Choices[i]
			}
		}
		if naiveOption == nil || naiveOption.Disabled {
			t.Errorf("the answering sibling is not selectable: %+v", view.Choices)
		}
		if !sibling.Connections {
			t.Errorf("the sibling lost its Connections action: %+v", sibling)
		}
	})

	t.Run("StoppedContainerOffersStartNotInstall", func(t *testing.T) {
		view := views["stopped"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if !card.Start || card.Stop || card.Healthy {
				t.Errorf("%s stopped container = %+v, want the Stopped presentation with Start", proto, card)
			}
			if card.Title != dict["stop"] {
				t.Errorf("%s stopped container is labelled %q, want %q", proto, card.Title, dict["stop"])
			}
			// The stopped branch offers its own recovery affordances (Reinstall and
			// Uninstall) for an installation that still exists; the finding is that
			// an ordinary stop must not be presented as a fresh install.
			if card.InstallLabel == dict["install"] {
				t.Errorf("%s stopped container is offered a fresh Install (%+v)", proto, card)
			}
			if !card.Uninstall {
				t.Errorf("%s stopped container lost its uninstall action: %+v", proto, card)
			}
		}
	})

	t.Run("ResumingAStoppedContainerShowsRunning", func(t *testing.T) {
		view := views["resumed"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if !card.Healthy || !card.Stop || card.Start || card.Install {
				t.Errorf("%s after the stopped container was started = %+v, want the running card back", proto, card)
			}
		}
		if len(view.Choices) < 2 || view.Section != "block" {
			t.Errorf("recovery from a stop must restore the connection choices, got %+v section %q", view.Choices, view.Section)
		}
	})

	t.Run("DNSOnlyUnknownWithholdsTheCompletionClaim", func(t *testing.T) {
		view := views["dnsOnlyUnknown"]
		card := view.card("dns")
		if card.Healthy || card.Stop || card.Start || card.Install || card.Uninstall {
			t.Errorf("the unmeasured DNS service offers an action on a state nobody measured: %+v", card)
		}
		if card.Title != dict["container_status_unknown"] {
			t.Errorf("the unmeasured DNS service is labelled %q, want %q", card.Title, dict["container_status_unknown"])
		}
		// The answering protocols are unaffected: the failure belongs to one
		// measurement, and the selector keeps offering the ones that answered.
		for _, proto := range []string{"vless", "naive"} {
			sibling := view.card(proto)
			if !sibling.Healthy || !sibling.Stop {
				t.Errorf("%s beside an unmeasured DNS service = %+v, want its running card preserved", proto, sibling)
			}
		}
		if len(view.Choices) != 2 || view.Section != "block" {
			t.Errorf("an unmeasured DNS service changed the connection choices: %+v section %q", view.Choices, view.Section)
		}
		// The whole-check completion claim covers every measurement the response
		// carries, not only the selectable ones: this check could not measure DNS,
		// so it did not complete.
		if got := toastOf(view); got != dict["check_partial_unknown"] {
			t.Errorf("a check that could not measure DNS toasted %q, want %q", got, dict["check_partial_unknown"])
		}
	})

	t.Run("DNSAnsweredAbsenceStillCompletes", func(t *testing.T) {
		view := views["dnsAnsweredAbsent"]
		card := view.card("dns")
		if card.Title != dict["not_installed"] || !card.Install || card.Start || card.Stop {
			t.Errorf("an answered DNS absence = %+v, want the ordinary Not installed presentation", card)
		}
		if got := toastOf(view); got != dict["check_done"] {
			t.Errorf("a check that measured every protocol toasted %q, want %q", got, dict["check_done"])
		}
	})

	t.Run("GenuineAbsenceOffersInstall", func(t *testing.T) {
		view := views["absent"]
		for _, proto := range []string{"vless", "naive"} {
			card := view.card(proto)
			if !card.Install || card.Start || card.Stop || card.Healthy || card.Uninstall {
				t.Errorf("%s absent container = %+v, want the Not installed presentation with Install", proto, card)
			}
			if card.Title != dict["not_installed"] {
				t.Errorf("%s absent container is labelled %q, want %q", proto, card.Title, dict["not_installed"])
			}
			if card.InstallLabel != dict["install"] {
				t.Errorf("%s absent container's action reads %q, want %q", proto, card.InstallLabel, dict["install"])
			}
		}
		// An answered zero is the ordinary empty state, unlike a failed read.
		if !hasNoProtocolsOption(view) {
			t.Errorf("a genuinely empty host did not render the ordinary no-protocols state: %+v", view.Choices)
		}
		if got := toastOf(view); got != dict["check_done"] {
			t.Errorf("a genuinely empty host toasted %q, want the ordinary completion %q", got, dict["check_done"])
		}
		// The two states are the whole finding: a stop must not be rendered as a
		// fresh provisioning target.
		if reflect.DeepEqual(views["stopped"].Cards, views["absent"].Cards) {
			t.Errorf("stopped-present and absent render identically: %+v", views["stopped"].Cards)
		}
	})
}
