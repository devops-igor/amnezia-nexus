package web

// The Servers grid and Recent Deployments disagree no longer.
//
// The grid is rendered from the database when the page is served; Recent Deployments
// refreshes afterwards, and a successful orders refresh can record that the provider no
// longer lists an order. Before this change the grid card kept offering Setup while the
// neighbouring list already said DELETED - the server-side guard still refused the
// action, but the page contradicted itself, and the operator was offered a control that
// could not work.
//
// The markup here is the SHIPPED template's card, cut out of index.html at test time and
// executed with the real deployment row, so the ids this module addresses are the ones
// the page actually emits. A hand-written card would prove only that the script can edit
// a div.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"text/template"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// gigahostGridCardTemplate cuts the deployment card out of the shipped Servers page.
//
// The card is one `range` block inside index.html. Slicing the shipped source (rather
// than copying it here) is what makes this guard fail when the card's markup changes:
// the ids it addresses are read from the same bytes the page renders.
func gigahostGridCardTemplate(t *testing.T) string {
	t.Helper()
	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS: %v", err)
	}
	body, err := fs.ReadFile(templatesFS, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	source := string(body)
	const open = `{{ range $deployment := .deployments }}`
	start := strings.Index(source, open)
	if start < 0 {
		t.Fatalf("index.html no longer renders the deployment cards with the expected range")
	}
	// Walk the template actions to the matching `end`, counting nested `range`/`if`
	// opens so a nested block cannot cut the card short.
	depth := 0
	for rest := source[start:]; ; {
		action := strings.Index(rest, "{{")
		if action < 0 {
			t.Fatalf("index.html deployment range is unterminated")
		}
		rest = rest[action:]
		close := strings.Index(rest, "}}")
		if close < 0 {
			t.Fatalf("index.html has an unterminated template action")
		}
		words := strings.Fields(strings.Trim(rest[2:close], "{}/* \t\n"))
		rest = rest[close+2:]
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "range", "if", "with":
			depth++
		case "end":
			depth--
			if depth == 0 {
				return source[start : len(source)-len(rest)]
			}
		}
	}
}

// gigahostGridCardRow is the card row the Servers page builds for one ledger row.
//
// It mirrors gigahostDeploymentsForServers for a single order, which lives in the
// handlers package. The fields are the ones the template reads; a template that starts
// reading another field fails to render here rather than silently skipping the guard.
//
// There is no `Deleted` field because a listed card is never a finished order: the
// section does not render one. What the refresh does with an order that has ended SINCE
// the page was served is remove its card, which is what the scenarios below assert.
type gigahostGridCardRow struct {
	OrderID          string
	Name             string
	Status           string
	Address          string
	Stage            string
	StageKey         string
	OwnershipUnknown bool
	Action           string
}

func (r gigahostGridCardRow) IsFailed() bool    { return r.Stage == "failed" }
func (r gigahostGridCardRow) IsDeploying() bool { return r.Stage == "deploying" }

// gigahostGridCardStage is the presentation rule the page applies: a live order is the
// state its recorded status names. An order whose life has ended is not listed at all, so
// there is no terminal stage for this surface to render.
func gigahostGridCardStage(order models.GigahostOrder) string {
	if status := strings.ToLower(strings.TrimSpace(order.Status)); status == "ready" || status == "active" {
		return "ready"
	}
	return "deploying"
}

// gigahostGridCardMarkup renders one deployment card exactly as the Servers page emits it.
// Only a live order is rendered: that is the population the section lists.
func gigahostGridCardMarkup(t *testing.T, order models.GigahostOrder) string {
	t.Helper()
	if order.Retired() {
		t.Fatalf("%q has ended, so the Servers section renders no card for it", order.OrderID)
	}
	stage := gigahostGridCardStage(order)
	status := strings.TrimSpace(order.Status)
	if status == "" {
		status = "unknown"
	}
	action := "setup"
	if stage == "failed" {
		action = "retry"
	}
	rows := []gigahostGridCardRow{{
		OrderID:  order.OrderID,
		Name:     "Gigahost-" + order.OrderID,
		Status:   status,
		Address:  strings.TrimSpace(order.AssignedIP),
		Stage:    stage,
		StageKey: "gigahost_status_stage_" + stage,
		Action:   action,
	}}
	tmpl, err := template.New("card").Funcs(template.FuncMap{
		"_":        func(key string, args ...any) string { return key },
		"is_admin": func(u any) bool { return true },
	}).Parse(gigahostGridCardTemplate(t))
	if err != nil {
		t.Fatalf("parse the deployment card: %v", err)
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, map[string]any{
		"deployments":  rows,
		"current_user": map[string]any{"Username": "admin", "Role": "admin"},
	}); err != nil {
		t.Fatalf("render the deployment card: %v", err)
	}
	return out.String()
}

// TestGridCardLeavesTheSectionWhenTheOrdersRefreshRecordsAbsence is the reported defect.
func TestGridCardLeavesTheSectionWhenTheOrdersRefreshRecordsAbsence(t *testing.T) {
	card := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID:    "ord_grid_gone",
		Status:     "ready",
		AssignedIP: "198.51.100.77",
		PlanID:     1,
		RegionID:   1,
	})

	// The page as served: a live deployment with no recorded absence, offering Setup. If
	// this precondition did not hold, the assertion below would prove nothing - a card that
	// was never there cannot have been removed.
	if !strings.Contains(card, `data-stage="ready"`) {
		t.Fatalf("the fixture card must be rendered live, got:\n%s", card)
	}
	if !strings.Contains(card, "triggerGigahostSetup('ord_grid_gone')") {
		t.Fatalf("the fixture card must offer Setup, got:\n%s", card)
	}

	runGigahostOrderStatusCardScenario(t, card, "GIGAHOST_GRID_RETIRE_OK", `
 // The successful orders refresh: the provider's complete, attributed listing omits the
 // order, and the panel records that absence.
 orders = [{order_id:'ord_grid_gone', status:'ready', assigned_ip:'198.51.100.77', panel_server:'none', setup_action:'offered'}];
 absenceByOrder = {'ord_grid_gone': true};
 deployByOrder = {'ord_grid_gone': {status:'ready', assigned_ip:'198.51.100.77'}};
 observationByOrder = {};
 intents = []; backends = [];

 await w.loadRecentOrders();

 // The card is GONE from the section: a finished deployment is not a server this panel
 // can work with, and leaving it - even repainted as DELETED with no control - left the
 // administrator a row they could not remove.
 assert.equal(document.querySelector('#deployment-ord_grid_gone'), null,
   'the ended deployment must leave the Servers section entirely');
 assert.equal(document.querySelector('#gigahost-card-state-ord_grid_gone'), null,
   'no part of the removed card may remain addressable');
 assert.equal(document.querySelector('#gigahost-card-actions-ord_grid_gone'), null,
   'the action block must leave with the card');
 // And its record is not lost: the neighbouring history list renders it as DELETED. That
 // is the surface that keeps the order, and it is asserted here so "removed from the grid"
 // cannot be confused with "removed from the page".
 const history = document.querySelector('#recentOrdersContainer .gigahost-order-status');
 assert.ok(history, 'the history must still name the order the grid no longer lists');
 assert.equal(history.getAttribute('data-stage'), 'deleted',
   'the history must present the ended order as the deletion it is, got ' +
   history.getAttribute('data-stage'));
 assert.equal(history.getAttribute('data-order-id'), 'ord_grid_gone');
`)
}

// TestGridCardKeepsItsActionWhenTheRefreshConfirmsTheDeployment is the control: the same
// card, the same refresh, no recorded absence. Nothing about it may change, or the
// assertion above would be about a script that removes every card it sees.
func TestGridCardKeepsItsActionWhenTheRefreshConfirmsTheDeployment(t *testing.T) {
	card := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID:    "ord_grid_live",
		Status:     "ready",
		AssignedIP: "198.51.100.78",
		PlanID:     1,
		RegionID:   1,
	})

	runGigahostOrderStatusCardScenario(t, card, "GIGAHOST_GRID_LIVE_OK", `
 orders = [{order_id:'ord_grid_live', status:'ready', assigned_ip:'198.51.100.78', panel_server:'none', setup_action:'offered'}];
 // The provider still lists the deployment: the refresh confirms it and records nothing.
 absenceByOrder = {};
 deployByOrder = {'ord_grid_live': {status:'ready', assigned_ip:'198.51.100.78'}};
 observationByOrder = {'ord_grid_live': {outcome:'confirmed', status:'ready'}};
 intents = []; backends = [];

 await w.loadRecentOrders();

 assert.ok(document.querySelector('#deployment-ord_grid_live'),
   'a live deployment must stay in the Servers section');
 const badge = document.querySelector('#gigahost-card-state-ord_grid_live .badge');
 assert.equal(badge.getAttribute('data-stage'), 'ready',
   'a live deployment must keep the state the page rendered, got ' + badge.getAttribute('data-stage'));
 const actions = document.querySelector('#gigahost-card-actions-ord_grid_live');
 assert.ok(actions.innerHTML.indexOf('triggerGigahostSetup') !== -1,
   'a live deployment must keep the control the page rendered, got ' + actions.innerHTML);
 assert.equal(actions.getAttribute('data-deployment-actions'), 'setup',
   'a live deployment keeps the action it was rendered with');
`)
}

// TestGridCardRetirementOnlyTouchesTheRetiredCard pins the scope: an unrelated card on
// the same page, and an order with no card at all, are left exactly as they were.
func TestGridCardRetirementOnlyTouchesTheRetiredCard(t *testing.T) {
	gone := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID: "ord_grid_gone", Status: "ready", AssignedIP: "198.51.100.79", PlanID: 1, RegionID: 1,
	})
	other := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID: "ord_grid_other", Status: "deploying", AssignedIP: "198.51.100.80", PlanID: 1, RegionID: 1,
	})

	runGigahostOrderStatusCardScenario(t, gone+other, "GIGAHOST_GRID_SCOPE_OK", `
 orders = [
   {order_id:'ord_grid_gone', status:'ready', assigned_ip:'198.51.100.79', panel_server:'none', setup_action:'offered'},
   {order_id:'ord_grid_other', status:'deploying', assigned_ip:'198.51.100.80', panel_server:'none', setup_action:'offered'},
   // An order with no deployment card: it registered a panel server, so the grid shows
   // the server card instead. The refresh must not invent markup for it.
   {order_id:'ord_grid_nocard', status:'ready', assigned_ip:'198.51.100.81', panel_server:'registered', setup_action:'withheld'}
 ];
 absenceByOrder = {'ord_grid_gone': true};
 deployByOrder = {};
 observationByOrder = {};
 intents = []; backends = [];

 const before = document.querySelector('#deployment-ord_grid_other').outerHTML;

 await w.loadRecentOrders();

 assert.equal(document.querySelector('#deployment-ord_grid_gone'), null,
   'the recorded deletion must remove its own card');
 assert.equal(
   document.querySelector('#gigahost-card-state-ord_grid_other .badge').getAttribute('data-stage'),
   'deploying', 'an unrelated card must not be touched');
 assert.equal(document.querySelector('#gigahost-card-state-ord_grid_nocard'), null,
   'an order with no card must not gain one');
 assert.equal(document.querySelector('#deployment-ord_grid_other').outerHTML, before,
   'an unrelated card must be byte-identical after the refresh');
`)
}

// TestGridCardOfARecordedFailureLeavesTheSectionWithItsRetryInTheHistory is the #1024
// client half, run over the card the SHIPPED template emits.
//
// A recorded failure is refused by gigahostDeploymentsForServers, so a card for one can
// only be on the page when the page was served from a row that has since failed - which is
// what a refresh observes. The card is built from a live order and then refreshed against
// the failure, because a page served today never renders this card in the first place; the
// point is that the client applies the same rule the server does, not a narrower one that
// only knows about deletions.
//
// The retry is asserted where it must arrive: the history row, which is the surface the
// operator can still act from.
func TestGridCardOfARecordedFailureLeavesTheSectionWithItsRetryInTheHistory(t *testing.T) {
	card := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID: "ord_grid_failed", Status: "ready", AssignedIP: "198.51.100.91",
		PlanID: 1, RegionID: 1,
	})

	runGigahostOrderStatusCardScenario(t, card, "GIGAHOST_GRID_FAILED_RETRY_OK", `
 orders = [{order_id:'ord_grid_failed', status:'failed', assigned_ip:'198.51.100.91', step:'ssh_verifying', panel_server:'none', setup_action:'offered'}];
 absenceByOrder = {};
 // The VPS is still there - the install is what failed - so the provider confirms it and
 // the row is a recoverable failure rather than a provider-final ending.
 deployByOrder = {'ord_grid_failed': {status:'ready', step:'ssh_verifying', assigned_ip:'198.51.100.91'}};
 observationByOrder = {'ord_grid_failed': {outcome:'confirmed', status:'ready'}};
 intents = []; backends = [];

 await w.loadRecentOrders();

 // The card left the section: a section about servers that can carry traffic has no place
 // for an install that failed, and the control it offered is not the only one any more.
 assert.equal(document.querySelector('#deployment-ord_grid_failed'), null,
   'a recorded failure must leave the Servers section, journal or not');
 assert.equal(document.querySelector('#gigahost-card-actions-ord_grid_failed'), null,
   'the action block must leave with the card');

 // The retry arrived where the record still renders.
 const history = document.querySelector('#recentOrdersContainer .gigahost-order-row');
 assert.ok(history, 'the history must still list the failed deployment');
 const actions = Array.from(history.querySelectorAll('button:not(.gigahost-order-status-toggle)'))
   .map(b => b.textContent.trim());
 assert.ok(actions.indexOf('deploy_retry_btn') !== -1,
   'the failed deployment must keep its Retry in the history, got ' + JSON.stringify(actions));
`)

}

// TestGridCardOfALiveDeploymentIsUntouchedByTheFailureRule is the paired control: the same
// card, the same refresh, a confirmed live order. Nothing about it may change, or the
// assertion above would be about a script that removes every card it sees.
func TestGridCardOfALiveDeploymentIsUntouchedByTheFailureRule(t *testing.T) {
	card := gigahostGridCardMarkup(t, models.GigahostOrder{
		OrderID: "ord_grid_still_live", Status: "ready", AssignedIP: "198.51.100.92",
		PlanID: 1, RegionID: 1,
	})

	runGigahostOrderStatusCardScenario(t, card, "GIGAHOST_GRID_LIVE_AFTER_1024_OK", `
 orders = [{order_id:'ord_grid_still_live', status:'ready', assigned_ip:'198.51.100.92', panel_server:'none', setup_action:'offered'}];
 absenceByOrder = {};
 deployByOrder = {'ord_grid_still_live': {status:'ready', assigned_ip:'198.51.100.92'}};
 observationByOrder = {'ord_grid_still_live': {outcome:'confirmed', status:'ready'}};
 intents = []; backends = [];

 const before = document.querySelector('#deployment-ord_grid_still_live').outerHTML;

 await w.loadRecentOrders();

 assert.equal(document.querySelector('#deployment-ord_grid_still_live').outerHTML, before,
   'a live deployment must be byte-identical after the refresh');
 assert.equal(
   document.querySelector('#gigahost-card-actions-ord_grid_still_live')
     .getAttribute('data-deployment-actions'), 'setup',
   'a live deployment keeps the setup control the page rendered');
`)

}

// runGigahostOrderStatusCardScenario runs one scenario over a page whose initial content
// is the supplied deployment markup, so the shipped module addresses the shipped card.
func runGigahostOrderStatusCardScenario(t *testing.T, cardMarkup, marker, scenario string) {
	t.Helper()
	encodedCard, err := json.Marshal(cardMarkup)
	if err != nil {
		t.Fatalf("encode the card markup: %v", err)
	}
	script := gigahostOrderStatusPageHarness(t, string(encodedCard), scenario+`
 console.log('`+marker+`');dom.window.close();`)
	node := requireJSDOM(t)
	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), marker) {
		t.Fatalf("grid retirement scenario failed: %v\n%s", err, out)
	}
}

var _ = fmt.Sprintf
