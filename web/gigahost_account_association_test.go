package web

// Behavioural DOM test for the one-time provider account association, run against
// the SHIPPED controller and the SHIPPED settings markup.
//
// The section is extracted from web/templates/settings/gigahost.html rather than
// rebuilt here, so the ids, the hidden defaults and the live region this test drives
// are the ones the page delivers. The controller is read from StaticFS. What the
// assertions describe is therefore the real pairing, not a copy of it.
//
// The controls that must be proved, not assumed:
//
//   - a count the panel reported is the count rendered, and the confirmation is
//     offered only when that count is non-zero;
//   - the choice about servers the account no longer lists appears only when such a
//     server exists, and changing it re-renders from the same preview instead of
//     re-reading the provider;
//   - the confirmation posts the administrator's own choice, including an explicit
//     false when the choice was not made;
//   - a second click while a request is open issues no second request, because a
//     repeated association is a statement nobody made;
//   - a refused request is reported as a failure and never as an outcome, and it
//     does not leave the confirmation offered.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// associationSection extracts the association section from the shipped settings
// card by matching nested divs, so the harness loads the markup the page emits.
func associationSection(t *testing.T) string {
	t.Helper()
	card, err := TemplatesFS.ReadFile("templates/servers_hosting.html")
	if err != nil {
		t.Fatalf("read the gigahost settings card: %v", err)
	}
	start := strings.Index(string(card), `<div id="gigahostAssociationSection"`)
	if start < 0 {
		t.Fatal("the gigahost settings card carries no association section")
	}
	depth := 0
	for i := start; i < len(card); i++ {
		switch {
		case strings.HasPrefix(string(card[i:]), "<div"):
			depth++
		case strings.HasPrefix(string(card[i:]), "</div>"):
			depth--
			if depth == 0 {
				return string(card[start : i+len("</div>")])
			}
		}
	}
	t.Fatal("the association section is not closed")
	return ""
}

// tagCarryingID returns the shipped tag that carries the given id.
func tagCarryingID(t *testing.T, markup, id string) string {
	t.Helper()
	re := regexp.MustCompile(`<[^>]*\bid="` + regexp.QuoteMeta(id) + `"[^>]*>`)
	tag := re.FindString(markup)
	if tag == "" {
		t.Fatalf("no shipped element carries id %q", id)
	}
	return tag
}

// hasClassToken reports whether a shipped tag's class attribute carries one token,
// so "hidden" as a class is distinguished from "hidden" appearing in prose.
func hasClassToken(tag, token string) bool {
	re := regexp.MustCompile(`\bclass="([^"]*)"`)
	match := re.FindStringSubmatch(tag)
	if match == nil {
		return false
	}
	for _, field := range strings.Fields(match[1]) {
		if field == token {
			return true
		}
	}
	return false
}

func TestGigahostAccountAssociationTemplateWiring(t *testing.T) {
	controls := []string{
		`id="gigahostAssociationSection"`,
		`id="btnGigahostAssociationPreview"`,
		`id="btnGigahostAssociationConfirm"`,
		`id="gigahostAssociationOutcome"`,
		`id="gigahostAssociationIncludeUnlisted"`,
		`id="gigahostAssociationUnlistedChoice"`,
		`id="gigahostAssociationIncludeUnstated"`,
		`id="gigahostAssociationUnstatedChoice"`,
		// The per-order choice: a bare count cannot distinguish the orders that are this
		// account's from the ones beside them.
		`id="gigahostAssociationOrders"`,
		`id="gigahostAssociationOrdersChoice"`,
		`role="status"`,
		`data-dirty-ignore`,
	}
	section := associationSection(t)
	for _, control := range controls {
		if !strings.Contains(section, control) {
			t.Fatalf("the association section is missing %s:\n%s", control, section)
		}
	}

	// The controls that must not be offered before a check carry the shared .hidden
	// class in the shipped markup. The class, not the bare attribute, is what hides
	// them: the switch and the button each carry their own display rule, which the
	// user-agent [hidden] rule loses to.
	for _, id := range []string{
		"gigahostAssociationUnlistedChoice",
		"gigahostAssociationUnstatedChoice",
		"gigahostAssociationOrdersChoice",
		"gigahostAssociationOutcome",
		"btnGigahostAssociationConfirm",
	} {
		if tag := tagCarryingID(t, section, id); !hasClassToken(tag, "hidden") {
			t.Fatalf("the control %q is offered before any check; its shipped tag is %s", id, tag)
		}
	}
	if tag := tagCarryingID(t, section, "btnGigahostAssociationPreview"); hasClassToken(tag, "hidden") {
		t.Fatalf("the check button is hidden in the shipped markup: %s", tag)
	}
	if !strings.Contains(section, `id="gigahostAssociationIncludeUnlisted" type="checkbox"`) &&
		!strings.Contains(section, `type="checkbox" id="gigahostAssociationIncludeUnlisted"`) {
		t.Fatal("the unlisted choice is not a checkbox, so it cannot be an explicit consent")
	}

	templates := serversHostingTemplateText(t)
	if !strings.Contains(templates, versionedTemplateAsset("/static/js/gigahost_account_association.js")) {
		t.Fatal("settings.html does not load the account association controller")
	}
}

func TestGigahostAccountAssociationController(t *testing.T) {
	node := requireNode(t)
	requireJSDOM(t)

	source, err := StaticFS.ReadFile("static/js/gigahost_account_association.js")
	if err != nil {
		t.Fatalf("read the association controller: %v", err)
	}
	encodedModule, _ := json.Marshal(string(source))
	encodedSection, _ := json.Marshal(associationSection(t))

	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM('<div id="associationRoot">' + %s + '</div>', {runScripts:'outside-only'});
const w = dom.window;
const translations = {
  gigahost_association_nothing: 'nothing-to-associate',
  gigahost_association_preview: '%%d of %%d can be associated',
  gigahost_association_preview_unlisted: '%%d are no longer listed',
  gigahost_association_preview_unattributed: '%%d unattributed: %%s',
  gigahost_association_done: '%%d associated',
  gigahost_association_done_unlisted: '%%d will be marked deleted next',
  gigahost_association_done_none: 'nothing-further',
  gigahost_association_failed: 'failed: %%s',
  gigahost_association_reason_provider_refused: 'refused',
  gigahost_association_reason_provider_unanswered: 'did-not-answer',
  gigahost_association_reason_provider_unnamed: 'unnamed',
  gigahost_association_reason_write_failed: 'not-recorded',
  gigahost_association_reason_unlisted_not_confirmed: 'deletion-not-confirmed',
  gigahost_association_reason_order_not_listed: 'orders-not-listed',
  gigahost_association_preview_unstated: '%%d legacy orders need their account named',
  gigahost_association_preview_account: 'the account that answered is %%s',
  gigahost_association_orders_title: 'legacy orders',
  gigahost_association_order_choice: 'order %%s',
  gigahost_association_done_stated: '%%d legacy orders recorded',
  gigahost_association_stated_title: 'statements-on-file',
  gigahost_association_stated_none: 'no-statements',
  gigahost_association_stated_row: '%%s belongs to %%s, stated by %%s on %%s',
  gigahost_association_stated_retired: 'already-deleted',
  gigahost_association_stated_live: 'still-live',
  gigahost_association_withdraw: 'withdraw',
  gigahost_association_withdrawn: '%%s withdrawn: %%s'
};
w._ = key => translations[key] || key;

const calls = [];
let failNext = null;
let holdNext = null;
let statedOrders = {stated_orders: [
  {order_id: 'ord-stated', provider_account: 'acct-north', stated_by: 'admin', stated_at: '2026-11-29T10:00:00Z',
   provider_absent: true, retired: true}
]};
w.API = {
  get: async url => {
    calls.push({method:'GET', url});
    if (holdNext) { const release = holdNext; holdNext = null; await release; }
    if (failNext) { const e = new Error(failNext); failNext = null; throw e; }
    // The reversal list is the panel's own record, not a provider read: answering it
    // here is what lets the harness tell the two apart.
    if (url === '/api/admin/hosting/gigahost/stated-orders') return statedOrders;
    return {preview_id: 'preview-1', account: 'acct-north', candidates: 3, attributable: 1, unlisted: 1, unattributed: 1,
            already_bound: 4, unstated_orders: ['ord-legacy'], reasons: [{reason:'provider_refused', count:1}]};
  },
  post: async (url, body) => {
    calls.push({method:'POST', url, body});
    if (holdNext) { const release = holdNext; holdNext = null; await release; }
    if (failNext) { const e = new Error(failNext); failNext = null; throw e; }
    return {associated: 2, unlisted: 1, order_statements: 1, already_bound: 4, unattributed: 1,
            reasons: [{reason:'provider_unnamed', count:1}]};
  },
  delete: async (url, body) => {
    calls.push({method:'DELETE', url, body});
    if (failNext) { const e = new Error(failNext); failNext = null; throw e; }
    return {order_id: 'ord-stated', provider_account: '', retired: true, withdrawn_by: 'admin'};
  }
};

w.eval(%s);

const byMethod = m => calls.filter(c => c.method === m);
// A provider read is a call to the association endpoint. The reversal list is a read of the
// panel's own records, so the rule "nothing is read before a check" is asserted on the
// provider read, which is the one that could cost a provider call.
const providerReads = () => byMethod('GET').filter(c => c.url === '/api/admin/hosting/gigahost/account-association');
const statedReads = () => byMethod('GET').filter(c => c.url === '/api/admin/hosting/gigahost/stated-orders');
const text = id => w.document.getElementById(id).textContent;
const hidden = id => w.document.getElementById(id).classList.contains('hidden');
const flush = () => new Promise(res => setTimeout(res, 0));
const click = id => w.document.getElementById(id).click();

(async()=>{
  // 1. The pure text rules, before any DOM state is involved.
  assert.equal(w.gigahostAssociationFormat('%%d of %%d', [2, 3]), '2 of 3');
  assert.equal(w.gigahostAssociationFormat('no placeholders', ['x']), 'no placeholders');
  assert.equal(w.gigahostAssociationWanted({attributable: 2, unlisted: 1}, false), 2);
  assert.equal(w.gigahostAssociationWanted({attributable: 2, unlisted: 1}, true), 3);
  assert.equal(w.gigahostAssociationWanted(null, true), 0);
  // The ledger half counts the rows the administrator actually selected, not the rows
  // the check offered: an order beside them that belongs to another account must not be
  // counted as associated.
  assert.equal(w.gigahostAssociationWanted({attributable: 1, unlisted: 0}, false, ['a']), 2);
  assert.equal(w.gigahostAssociationWanted({attributable: 1, unlisted: 0}, false, []), 1);
  assert.deepEqual(w.gigahostAssociationRequest('preview-1', true),
    {preview_id:'preview-1', include_unlisted: true, include_unstated_orders: false, order_ids: []});
  assert.deepEqual(w.gigahostAssociationRequest('preview-1', false, ['ord-legacy']),
    {preview_id:'preview-1', include_unlisted: false, include_unstated_orders: true, order_ids: ['ord-legacy']});
  assert.deepEqual(w.gigahostAssociationRequest('preview-1', 'yes', 'yes'),
    {preview_id:'preview-1', include_unlisted: false, include_unstated_orders: false, order_ids: []});
  assert.deepEqual(w.gigahostAssociationRequest(), {preview_id:'', include_unlisted: false, include_unstated_orders: false, order_ids: []});
  // The two consents are independent: one being true must not imply the other, because a
  // wire contract that merged them would let either decision authorise both writes.
  assert.equal(w.gigahostAssociationRequest('p', true, ['a']).include_unlisted, true);
  assert.deepEqual(w.gigahostAssociationRequest('p', true, ['a']).order_ids, ['a']);
  // A selection is narrowed to what the preview offered, in the preview's order, so an id
  // carried over from another screen can never be posted.
  assert.deepEqual(
    w.gigahostAssociationSelected({unstated_orders:['a','b']}, ['b','invented','a']),
    ['a','b']);
  assert.deepEqual(w.gigahostAssociationSelected({unstated_orders:['a']}, ['invented']), []);
  assert.deepEqual(w.gigahostAssociationSelected(null, ['a']), []);
  assert.deepEqual(w.gigahostAssociationOffered({unstated_orders:['a',' ','b']}), ['a','b']);
  assert.deepEqual(w.gigahostAssociationOffered({unstated_orders:[]}), []);
  assert.deepEqual(w.gigahostAssociationOffered({}), []);
  assert.deepEqual(w.gigahostAssociationOffered(null), []);
  // The ledger half's count comes from the list the panel sent, never from a number this
  // script computed.
  assert.equal(w.gigahostAssociationUnstated({unstated_orders:['a','b']}), 2);
  assert.equal(w.gigahostAssociationUnstated({unstated_orders:[]}), 0);
  assert.equal(w.gigahostAssociationUnstated({}), 0);
  assert.equal(w.gigahostAssociationUnstated(null), 0);
  assert.equal(w.gigahostAssociationWanted({attributable:1, unlisted:1, unstated_orders:['a']}, false, ['a']), 2);
  assert.equal(
    w.gigahostAssociationPreviewText({candidates:0, attributable:0, unlisted:0, unattributed:0}, false),
    'nothing-to-associate');
  assert.equal(
    w.gigahostAssociationPreviewText(
      {candidates:3, attributable:2, unlisted:1, unstated_orders:['a'], unattributed:0}, true, []),
    '3 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named');
  // The same screen with the offered order selected counts it: the selection, not the
  // offered list, is what the confirmation would associate.
  assert.equal(
    w.gigahostAssociationPreviewText(
      {candidates:3, attributable:2, unlisted:1, unstated_orders:['a'], unattributed:0}, true, ['a']),
    '4 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named');
  // The account the preview answered as is disclosed, and it is the provider's own id.
  assert.equal(w.gigahostAssociationAccountText({account:'acct-north'}),
    'the account that answered is acct-north');
  assert.equal(w.gigahostAssociationAccountText({account:'  '}), '');
  assert.equal(w.gigahostAssociationAccountText(null), '');
  assert.equal(
    w.gigahostAssociationPreviewText(
      {account:'acct-north', candidates:3, attributable:2, unlisted:0, unattributed:0}, false),
    'the account that answered is acct-north 2 of 3 can be associated');
  assert.equal(
    w.gigahostAssociationPreviewText(
      {candidates:3, attributable:2, unlisted:0, unattributed:1,
       reasons:[{reason:'provider_refused', count:1}]}, false),
    '2 of 3 can be associated 1 unattributed: refused');
  assert.equal(w.gigahostAssociationOutcomeText({associated:0}), 'nothing-further');
  assert.equal(w.gigahostAssociationOutcomeText(null), 'nothing-further');
  assert.equal(w.gigahostAssociationOutcomeText({associated:0, unattributed:0, reasons:[]}), 'nothing-further');
  // A zero-write result that still has rows to reconcile must not read as completion.
  assert.equal(
    w.gigahostAssociationOutcomeText({associated:0, unattributed:2,
      reasons:[{reason:'write_failed', count:2}]}),
    '2 unattributed: not-recorded');
  assert.equal(
    w.gigahostAssociationOutcomeText({associated:0, unattributed:1,
      reasons:[{reason:'provider_unanswered', count:1}]}),
    '1 unattributed: did-not-answer');
  // A row excluded by the unlisted consent is still a row that needs an answer.
  assert.equal(
    w.gigahostAssociationOutcomeText({associated:0, unattributed:1,
      reasons:[{reason:'unlisted_not_confirmed', count:1}]}),
    '1 unattributed: deletion-not-confirmed');
  assert.notEqual(
    w.gigahostAssociationOutcomeText({associated:0, unattributed:1,
      reasons:[{reason:'provider_unanswered', count:1}]}),
    'nothing-further');
  assert.equal(w.gigahostAssociationOutcomeText({associated:2, unlisted:1}), '2 associated 1 will be marked deleted next');
  assert.equal(
    w.gigahostAssociationOutcomeText({associated:2, unlisted:0, unattributed:1,
      reasons:[{reason:'provider_unanswered', count:1}]}),
    '2 associated 1 unattributed: did-not-answer');

  // 2. The controller binds the shipped markup: nothing is offered before a check.
  const state = w.initGigahostAssociation();
  assert.ok(state, 'the controller returned no state for the shipped markup');
  assert.ok(hidden('btnGigahostAssociationConfirm'), 'the confirmation is offered before any check');
  assert.ok(hidden('gigahostAssociationUnlistedChoice'), 'the unlisted choice is offered before any check');
  assert.ok(hidden('gigahostAssociationUnstatedChoice'), 'the ledger consent is offered before any check');
  assert.equal(providerReads().length, 0, 'the section read the provider before any check');

  // 3. The check renders the panel's own counts and offers the controls it can act on.
  click('btnGigahostAssociationPreview');
  await flush();
  assert.equal(providerReads().length, 1);
  assert.equal(providerReads()[0].url, '/api/admin/hosting/gigahost/account-association');
  assert.equal(text('gigahostAssociationOutcome'),
    'the account that answered is acct-north 1 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named 1 unattributed: refused');
  assert.ok(!hidden('btnGigahostAssociationConfirm'), 'the confirmation stayed hidden with rows to associate');
  assert.ok(!hidden('gigahostAssociationUnlistedChoice'), 'the unlisted choice stayed hidden with an unlisted row');
  // The ledger consent appears only when the check offered an order to settle, and it is
  // its own control: an administrator who settles servers must not silently settle orders.
  assert.ok(!hidden('gigahostAssociationUnstatedChoice'), 'the ledger consent stayed hidden with a legacy order offered');

  // 3b. The exact orders the check offered are rendered as rows, each its own choice,
  //     and the account that answered is named. A bare count would take consent for rows
  //     the administrator never read.
  assert.ok(!hidden('gigahostAssociationOrdersChoice'), 'the per-order list stayed hidden with an order offered');
  const orderRows = w.document.querySelectorAll('#gigahostAssociationOrders [data-order-choice]');
  assert.equal(orderRows.length, 1, 'the per-order list did not render the offered order');
  assert.equal(orderRows[0].getAttribute('data-order-choice'), 'ord-legacy');
  assert.ok(orderRows[0].textContent.includes('order ord-legacy'),
    'the offered row does not name its order id: ' + orderRows[0].textContent);
  const orderBox = orderRows[0].querySelector('input.gigahost-association-order');
  assert.ok(orderBox, 'the offered order has no checkbox of its own');
  assert.strictEqual(orderBox.checked, false,
    'a fresh check preselected the order rather than leaving the choice to the administrator');

  // 4. Choosing the unlisted rows re-renders the same preview, with no second read.
  const checkbox = w.document.getElementById('gigahostAssociationIncludeUnlisted');
  checkbox.checked = true;
  checkbox.dispatchEvent(new w.Event('change'));
  assert.equal(providerReads().length, 1, 'changing the choice re-read the provider');
  // The same rule for the ledger consent: its count comes from the preview on screen, so
  // toggling it never issues a second provider read either.
  const unstatedBox = w.document.getElementById('gigahostAssociationIncludeUnstated');
  unstatedBox.checked = true;
  unstatedBox.dispatchEvent(new w.Event('change'));
  assert.equal(providerReads().length, 1, 'changing the ledger consent re-read the provider');
  // The bulk switch is a convenience over the rows: it ticks every offered order, so the
  // count and the checkboxes agree.
  assert.strictEqual(
    w.document.querySelector('#gigahostAssociationOrders input.gigahost-association-order').checked,
    true, 'the bulk consent did not tick the offered order');
  assert.equal(text('gigahostAssociationOutcome'),
    'the account that answered is acct-north 3 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named 1 unattributed: refused');
  unstatedBox.checked = false;
  unstatedBox.dispatchEvent(new w.Event('change'));
  assert.strictEqual(
    w.document.querySelector('#gigahostAssociationOrders input.gigahost-association-order').checked,
    false, 'clearing the bulk consent left the offered order ticked');
  assert.equal(text('gigahostAssociationOutcome'),
    'the account that answered is acct-north 2 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named 1 unattributed: refused');

  // 4b. Selecting one order on its own is enough to offer the confirmation: the bulk
  //     switch is not the only path, which is what lets an order belonging to another
  //     account be left unticked.
  const single = w.document.querySelector('#gigahostAssociationOrders input.gigahost-association-order');
  single.checked = true;
  single.dispatchEvent(new w.Event('change'));
  assert.ok(!hidden('btnGigahostAssociationConfirm'),
    'selecting one order by hand offered no confirmation');
  assert.equal(text('gigahostAssociationOutcome'),
    'the account that answered is acct-north 3 of 3 can be associated 1 are no longer listed 1 legacy orders need their account named 1 unattributed: refused');

  // 5. The confirmation posts exactly the choice the administrator made.
  click('btnGigahostAssociationConfirm');
  await flush();
  assert.equal(byMethod('POST').length, 1);
  assert.equal(byMethod('POST')[0].url, '/api/admin/hosting/gigahost/account-association');
  assert.deepEqual(byMethod('POST')[0].body,
    {preview_id: 'preview-1', include_unlisted: true, include_unstated_orders: true,
     order_ids: ['ord-legacy']});
  assert.equal(text('gigahostAssociationOutcome'),
    '2 associated 1 will be marked deleted next 1 legacy orders recorded 1 unattributed: unnamed');
  assert.ok(hidden('btnGigahostAssociationConfirm'), 'the confirmation is still offered after the action ran');
  assert.ok(hidden('gigahostAssociationUnlistedChoice'), 'the choice is still offered after the action ran');
  assert.ok(hidden('gigahostAssociationOrdersChoice'),
    'the per-order list is still offered after the action ran');
  assert.strictEqual(checkbox.checked, false, 'the spent unlisted consent is left checked');

  // 5b. A fresh preview never inherits the previous opt-in: that consent was given
  //     for counts the new screen has replaced, and carrying it forward would
  //     re-authorise the absent-marking consequence without a fresh answer.
  click('btnGigahostAssociationPreview');
  await flush();
  checkbox.checked = true;
  checkbox.dispatchEvent(new w.Event('change'));
  assert.strictEqual(checkbox.checked, true, 'the operator opt-in did not stick to its own preview');
  click('btnGigahostAssociationPreview');
  await flush();
  assert.strictEqual(checkbox.checked, false, 'a fresh preview kept the previous opt-in');
  assert.strictEqual(
    w.document.querySelector('#gigahostAssociationOrders input.gigahost-association-order').checked,
    false, 'a fresh preview kept the previous order selection');
  assert.ok(!hidden('gigahostAssociationUnlistedChoice'), 'the fresh preview hid the choice it should offer');
  const postsBeforeSecondConfirm = byMethod('POST').length;
  // With nothing selected the confirmation is still offered - the provider-named row is
  // something to associate on its own - and it posts an empty selection rather than the
  // order the previous screen had ticked.
  click('btnGigahostAssociationConfirm');
  await flush();
  assert.equal(byMethod('POST').length, postsBeforeSecondConfirm + 1, 'the fresh preview offered no confirmation');
  assert.deepEqual(byMethod('POST').slice(-1)[0].body,
    {preview_id: 'preview-1', include_unlisted: false, include_unstated_orders: false, order_ids: []},
    'a fresh preview posted the previous opt-in');

  // 5c. The statements already on file are rendered from the panel's own read, with the
  //     consequence withdrawing them would and would not have stated on the row. The list
  //     is loaded by the controller itself, so the assertion that it holds the row comes
  //     from a render and not from a fixture this test populated.
  await flush();
  const statedRows = w.document.querySelectorAll('#gigahostStatedOrders [data-stated-order]');
  assert.equal(statedRows.length, 1, 'the reversal list did not render the statement on file');
  assert.equal(statedRows[0].getAttribute('data-stated-order'), 'ord-stated');
  assert.ok(statedRows[0].textContent.includes('already-deleted'),
    'a statement over a retired order does not say the reversal will not bring it back: ' + statedRows[0].textContent);
  const withdrawBtn = [...statedRows[0].querySelectorAll('button')]
    .find(b => b.textContent === 'withdraw');
  assert.ok(withdrawBtn, 'no control withdraws the statement');
  assert.strictEqual(statedRows.length, statedReads().length > 0 ? 1 : 0,
    'the list rendered without the panel read that supplies it');

  // 5d. Withdrawing posts the account it takes back, which is what stops a stale screen
  //     from withdrawing a later decision, and the list is re-read afterwards so the row it
  //     just changed is not left described as it was.
  const readsBeforeWithdrawal = statedReads().length;
  withdrawBtn.click();
  await flush();
  const deletes = byMethod('DELETE');
  assert.equal(deletes.length, 1, 'the withdrawal issued no request');
  assert.equal(deletes[0].url, '/api/admin/hosting/gigahost/orders/ord-stated/account-statement');
  assert.deepEqual(deletes[0].body, {account_id: 'acct-north'},
    'the withdrawal did not name the account it takes back');
  assert.ok(statedReads().length > readsBeforeWithdrawal, 'the list was not re-read after the withdrawal');
  assert.ok(text('gigahostAssociationOutcome').includes('ord-stated'),
    'the withdrawal outcome does not name the order: ' + text('gigahostAssociationOutcome'));

  // 6. Two requests must not overlap. The guard is asserted through the controller
  //    entry point itself, because the button also carries a disabled state that
  //    would hide a missing guard from a click-only test.
  let release;
  const beforeGuard = byMethod('GET').length;
  holdNext = new Promise(res => { release = res; });
  w.runGigahostAssociationPreview(state);
  w.runGigahostAssociationPreview(state);
  await flush();
  assert.equal(byMethod('GET').length, beforeGuard + 1, 'the in-flight guard issued a second request');
  release();
  await flush();
  assert.equal(byMethod('GET').length, beforeGuard + 1);

  // 6b. The same protection at the control: a second click while the request is open
  //     issues nothing.
  holdNext = new Promise(res => { release = res; });
  const beforeClick = byMethod('GET').length;
  click('btnGigahostAssociationPreview');
  click('btnGigahostAssociationPreview');
  await flush();
  assert.equal(byMethod('GET').length, beforeClick + 1, 'a second click during an open request issued another request');
  release();
  await flush();

  // 7. A refused request is reported as a failure, and no confirmation is offered.
  failNext = 'provider unavailable';
  click('btnGigahostAssociationPreview');
  await flush();
  assert.equal(text('gigahostAssociationOutcome'), 'failed: provider unavailable');
  assert.ok(hidden('btnGigahostAssociationConfirm'), 'a failed check offered the confirmation');

  // 8. A refused action is reported as a failure too, and is never rendered as an
  //    outcome count.
  w.document.getElementById('gigahostAssociationIncludeUnlisted').checked = false;
  click('btnGigahostAssociationPreview');
  await flush();
  failNext = 'write refused';
  click('btnGigahostAssociationConfirm');
  await flush();
  assert.equal(text('gigahostAssociationOutcome'), 'failed: write refused');
  assert.deepEqual(byMethod('POST').slice(-1)[0].body,
    {preview_id: 'preview-1', include_unlisted: false, include_unstated_orders: false, order_ids: []});

  // 9. An empty plan offers nothing to confirm and says so.
  w.API.get = async url => {
    calls.push({method:'GET', url});
    return {candidates: 0, attributable: 0, unlisted: 0, unattributed: 0, already_bound: 5, reasons: []};
  };
  click('btnGigahostAssociationPreview');
  await flush();
  assert.equal(text('gigahostAssociationOutcome'), 'nothing-to-associate');
  assert.ok(hidden('btnGigahostAssociationConfirm'), 'an empty plan offered the confirmation');

  // 10. Initialising twice does not bind the controls twice: one click, one request.
  const before = byMethod('GET').length;
  w.initGigahostAssociation();
  click('btnGigahostAssociationPreview');
  await flush();
  assert.equal(byMethod('GET').length, before + 1);

  console.log('ASSOCIATION_CONTROLLER_OK');
  dom.window.close();
})().catch(err => { console.log('ASSOCIATION_CONTROLLER_FAILED: ' + err.message); process.exit(1); });
`, string(encodedSection), string(encodedModule))

	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "ASSOCIATION_CONTROLLER_OK") {
		t.Fatalf("association controller check failed: %v\n%s", err, out)
	}
}
