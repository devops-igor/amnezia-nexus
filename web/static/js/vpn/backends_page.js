// VPN Backends section controller.
//
// This section owns the backend inventory: the table, its row actions and the
// add-backend dialog. It reads /api/vpn/backends on each tick and /api/servers
// once for the display-name enrichment the rows already had (the add dialog
// refreshes that list itself when it opens, as before). It reads no status,
// config or session data, so a failure in another section cannot blank it.
//
// The page boot (page.js) starts the tick and reads the server list, because on
// the merged page the inventory must not start before the reader is near it.

let vpnCachedServers = [];
let vpnCurrentBackends = [];
let vpnTableInstance = null;

// vpnRenderBackendsError renders the existing error row. It is the read's own
// failure state: a failed read is never reported as "this backend is gone".
function vpnRenderBackendsError(message) {
    const tbody = document.getElementById('vpn-backends-tbody');
    if (!tbody) return;
    tbody.textContent = '';
    const tr = document.createElement('tr');
    tr.className = 'table-empty-state';
    const td = document.createElement('td');
    td.colSpan = 6;
    td.style.textAlign = 'center';
    td.style.color = 'var(--text-muted)';
    td.textContent = message;
    tr.appendChild(td);
    tbody.appendChild(tr);
    if (vpnTableInstance) vpnTableInstance.refresh();
}

// vpnRenderBackendsEmpty renders the empty inventory with its Add action, which
// is the same delegated action as the persistent button.
function vpnRenderBackendsEmpty() {
    const tbody = document.getElementById('vpn-backends-tbody');
    if (!tbody) return;
    tbody.textContent = '';
    const tr = document.createElement('tr');
    tr.className = 'table-empty-state';
    const td = document.createElement('td');
    td.colSpan = 6;
    td.style.padding = 'var(--space-2xl) var(--space-md)';
    td.style.textAlign = 'center';
    td.innerHTML = `
        <div class="empty-state" style="padding: 0;">
            <div class="empty-icon" style="margin-bottom: var(--space-sm);">
                <svg class="icon text-muted" style="width: 48px; height: 48px;"><use href="#icon-server"></use></svg>
            </div>
            <div class="empty-title" style="font-size: 1.1rem; font-weight: 600; margin-bottom: var(--space-xs); color: var(--text-primary);">${UI.escapeHtml(_('vpn_no_backends'))}</div>
            <div class="empty-desc" style="font-size: 0.875rem; color: var(--text-muted); max-width: 420px; margin: 0 auto var(--space-md);">${UI.escapeHtml(_('vpn_no_backends_desc'))}</div>
            <button type="button" class="btn btn-primary btn-sm" data-action="vpn-open-add-backend">
                <svg class="icon"><use href="#icon-plus"></use></svg>
                <span>${UI.escapeHtml(_('vpn_add_backend'))}</span>
            </button>
        </div>
    `;
    tr.appendChild(td);
    tbody.appendChild(tr);
    if (vpnTableInstance) vpnTableInstance.refresh();
}

// vpnEnsureBackendsTable creates the table engine once, after the first render
// produced rows it can index.
function vpnEnsureBackendsTable() {
    if (vpnTableInstance || typeof NexusTable !== 'function') return;
    vpnTableInstance = new NexusTable('#vpnBackendsTable', {
        searchable: true,
        sortable: true,
        paginate: true,
        pageSize: 10,
        statusFilters: ['all', 'active', 'degraded', 'disabled'],
        statusAttribute: 'data-status',
        searchPlaceholder: _('vpn_search_backends') || _('search_placeholder') || 'Search backends...',
        emptyMessage: _('vpn_no_backends') || 'No backends configured'
    });
}

// vpnRenderBackendsStaleRow states that the last refresh failed without discarding
// the rows it could not replace: a silent failure would leave a populated table
// looking current, and clearing it would lose the last known inventory.
function vpnRenderBackendsStaleRow() {
    const tbody = document.getElementById('vpn-backends-tbody');
    if (!tbody) return;
    const message = _('vpn_backends_stale') || 'Backend list unavailable - showing last known values';
    let stale = document.getElementById('vpnBackendsStaleBanner');
    if (!stale) {
        stale = document.createElement('tr');
        stale.id = 'vpnBackendsStaleBanner';
        stale.className = 'table-empty-state';
        const cell = document.createElement('td');
        cell.colSpan = 6;
        cell.style.textAlign = 'center';
        stale.appendChild(cell);
    }
    stale.querySelector('td').textContent = message;
    tbody.insertBefore(stale, tbody.firstChild);
    vpnAnnounceBackends(message);
}

// vpnModalFocusFallbackFor answers where focus goes when the control that opened a
// dialog no longer exists: the permanent Add control for the add dialog (the
// empty-state CTA that may have opened it is replaced by the next render), and the
// inventory's own heading for anything else this section does not own.
//
// The page has one window-level handler (page.js), because both dialogs now live in
// the same document: two modules assigning window.vpnModalFocusFallback would leave
// whichever loaded last answering for the other section's dialog.
function vpnModalFocusFallbackFor(modalId) {
    if (modalId === 'addBackendModal') {
        return document.getElementById('vpn-add-backend-btn') || document.getElementById('backends');
    }
    return null;
}

if (typeof window !== 'undefined') {
    window.vpnModalFocusFallbackFor = vpnModalFocusFallbackFor;
}

// Resolve a replaced row control by its action and server identity, never by
// row position. A focused row cell is restored to the SAME entity's cell in the
// freshly rendered rows: a refresh replaces the node, not the reader's place. A
// removed or filtered-out row falls back to the stable heading.
function vpnReplacementBackendFocus(focused, tbody) {
    if (focused.dataset.action === 'vpn-open-add-backend') {
        return document.getElementById('vpn-add-backend-btn');
    }
    const equivalent = Array.from(tbody.querySelectorAll('[data-action]')).find(function (candidate) {
        return candidate.dataset.action === focused.dataset.action && candidate.dataset.serverId === focused.dataset.serverId;
    });
    if (equivalent && equivalent.closest('tr').style.display !== 'none') return equivalent;
    const focusedRow = focused.closest ? focused.closest('tr[data-tunnel-id]') : null;
    if (focusedRow) {
        const sameRow = vpnFindBackendRowByTunnelId(tbody, focusedRow.getAttribute('data-tunnel-id'));
        const sameCell = sameRow ? vpnBackendFocusCell(sameRow) : null;
        if (sameCell && sameRow.style.display !== 'none') return sameCell;
    }
    return document.getElementById('backends');
}

// ---- The arrival's Inspect request and the inventory read -------------------
//
// vpnHeldInspect is the ONE bounded record this owner holds for an Inspect arrival:
// the tunnel id asked for, the arrival that carried it and - when a problem press
// originated it - that press's identity and ORIGINAL deadline. It is claimed either
// at the Inspect ingress (page.js, before this deferred module loads) or, on a cold
// document, at the first read. It is never revived once cancelled, and its one
// terminal outcome can only be produced by a validated inventory paint.
let vpnLiveArrival = 0;
let vpnHeldInspect = null;
let vpnInventoryInFlight = null;
let vpnInventoryReadSeq = 0;
let vpnInventoryPaintedSeq = 0;
// vpnInventoryCompletedSeq is the newest read that has FINISHED - painted, refused,
// unusable or malformed. Any older completion is fenced by it, so a newer failed
// refresh retires the usable paint and an older in-flight success cannot reinstate it.
let vpnInventoryCompletedSeq = 0;
let vpnInventoryUsablePaint = null;

// vpnInventoryLiveArrivalId reads the page boot's live arrival generation when this
// document has one, so a deferred module can never act on a stale local copy.
function vpnInventoryLiveArrivalId() {
    if (typeof window !== 'undefined' && typeof window.vpnCurrentArrival === 'function') return window.vpnCurrentArrival();
    return vpnLiveArrival;
}

// vpnInventoryArrivalBegan tells this owner that a new arrival owns the page: the
// previous arrival's Inspect request belongs to a navigation the reader has left.
function vpnInventoryArrivalBegan(arrivalId) {
    vpnLiveArrival = arrivalId;
    if (vpnHeldInspect && vpnHeldInspect.arrival !== arrivalId) vpnHeldInspect = null;
    if (vpnInventoryUsablePaint && vpnInventoryUsablePaint.arrival !== arrivalId) vpnInventoryUsablePaint = null;
}

// vpnInventoryHoldInspect adopts a legacy Inspect request claimed while the fragment
// still named it, together with any press context.
function vpnInventoryHoldInspect(arrivalId, tunnelId, press) {
    if (vpnHeldInspect || !tunnelId) return;
    vpnHeldInspect = {
        tunnelId: String(tunnelId),
        arrival: arrivalId || vpnInventoryLiveArrivalId(),
        problemKey: press && press.key ? press.key : '',
        pressSeq: press && press.seq ? press.seq : 0,
        deadline: press && press.deadline ? press.deadline : 0,
        originHref: press && press.originHref ? press.originHref : ''
    };
}

// vpnInventoryAdoptProblemGrant accepts a typed same-document grant from the page
// boot: memory only, bound to the press that issued it and the live arrival.
function vpnInventoryAdoptProblemGrant(grant, arrivalId) {
    if (!grant || !grant.tunnelId) return false;
    const live = vpnInventoryLiveArrivalId();
    if (grant.arrival && live && grant.arrival !== live) return false;
    vpnInventoryUsablePaint = null;
    vpnHeldInspect = {
        tunnelId: String(grant.tunnelId),
        arrival: live || arrivalId || 0,
        problemKey: grant.problemKey || '',
        pressSeq: grant.pressSeq || 0,
        deadline: grant.deadline || 0,
        originHref: grant.originHref || ''
    };
    return true;
}

// vpnInventoryReadForInspect makes an eligible read start under the live arrival, or
// joins a truly equivalent read already in flight for that arrival.
function vpnInventoryReadForInspect() {
    if (!vpnHeldInspect) return false;
    const live = vpnInventoryLiveArrivalId();
    if (vpnInventoryInFlight && vpnInventoryInFlight.arrival === live) return false;
    vpnLoadBackends();
    return true;
}

// vpnInventoryCancelInspect ends this document's Inspect request for good: the
// operator moved on (another arrival, another accepted press) or left the page.
function vpnInventoryCancelInspect() {
    vpnHeldInspect = null;
    vpnInventoryUsablePaint = null;
}

// vpnHoldInspectRequest is the cold/legacy claim for an Inspect fragment: a document
// that did not come through the page's grant takes the one-shot request off durable
// storage here, through the SAME helper common.js already owns. An ordinary read
// never touches that slot.
function vpnHoldInspectRequest(arrivalId) {
    if (vpnHeldInspect) return;
    const hash = (typeof window !== 'undefined' && window.location) ? String(window.location.hash || '') : '';
    const inspect = typeof vpnIsInspectFragment === 'function' ? vpnIsInspectFragment(hash) : /^#vpn-inspect-[a-f0-9]{32}$/.test(hash);
    let stale = false;
    try { stale = !!(typeof window !== 'undefined' && window.sessionStorage && window.sessionStorage.getItem('vpn.backend-inspect.tunnel') !== null); } catch (_) {}
    if (!inspect && !stale) return;
    const tunnelId = (typeof vpnConsumeBackendHandoff === 'function') ? vpnConsumeBackendHandoff() : null;
    if (tunnelId) vpnInventoryHoldInspect(arrivalId, tunnelId, null);
}

// vpnLoadBackends refreshes the inventory only.
//
// Loading data never navigates. It may fill the table, and it may FINISH a landing
// this arrival already began - a one-shot Inspect whose request arrived before the
// rows existed can be answered only by a completed read - but it never derives a
// destination of its own from the fragment.
//
// That distinction is the whole point: ordinary navigation (a jump, a cold fragment,
// Back/Forward) belongs to page.js, which owns the resolver and the reader's
// position. A read that also landed would reposition the document the moment its
// response arrived, pulling the reader out of whichever section page.js had landed
// them in, and a slow inventory was enough to trigger it.
function vpnLoadBackends() {
    const live = vpnInventoryLiveArrivalId();
    vpnHoldInspectRequest(live);
    let read = { seq: ++vpnInventoryReadSeq, arrival: live };
    read.promise = vpnRunInventoryRead(read).then(function (value) {
        if (vpnInventoryInFlight === read) vpnInventoryInFlight = null;
        return value;
    }, function (err) {
        if (vpnInventoryInFlight === read) vpnInventoryInFlight = null;
        throw err;
    });
    vpnInventoryInFlight = read;
    return read.promise;
}

async function vpnRunInventoryRead(read) {
    let backendData;
    try {
        backendData = await API.get('/api/vpn/backends');
    } catch (err) {
        // A newer completed read already decided this inventory (painted it or
        // failed): this older refusal cannot mark its outcome stale.
        if (read.seq < vpnInventoryCompletedSeq) return null;
        // The newest completed read refused: any earlier usable paint is no longer
        // current, and the fence stops an older in-flight success from reinstating one.
        vpnInventoryCompletedSeq = read.seq;
        vpnInventoryUsablePaint = null;
        // A cold page has nothing to keep, so it states the failure in place of the
        // inventory. A populated one keeps its rows and says the refresh failed
        // instead of looking current, which is what the sessions table does too.
        if (Array.isArray(vpnCurrentBackends) && vpnCurrentBackends.length) {
            vpnRenderBackendsStaleRow();
        } else {
            vpnRenderBackendsError(_('error'));
        }
        // A refusal keeps the request for this arrival's retry; it is not absence.
        return null;
    }

    const backends = backendData && (Array.isArray(backendData.backends) ? backendData.backends
        : (Array.isArray(backendData.tunnels) ? backendData.tunnels : null));
    if (!backends) {
        // An unusable response is UNKNOWN, not an empty inventory: it proves nothing.
        if (read.seq < vpnInventoryCompletedSeq) return null;
        vpnInventoryCompletedSeq = read.seq;
        vpnInventoryUsablePaint = null;
        if (Array.isArray(vpnCurrentBackends) && vpnCurrentBackends.length) vpnRenderBackendsStaleRow();
        else vpnRenderBackendsError(_('error'));
        return null;
    }
    // A newer read already completed (painted the inventory or failed): this
    // older answer must not overwrite the accepted paint, reset its focus or
    // reopen its filter state, or reinstate the usable paint a newer refusal
    // or unusable response retired.
    if (read.seq < vpnInventoryCompletedSeq) return backends;
    vpnInventoryCompletedSeq = read.seq;
    vpnInventoryPaintedSeq = read.seq;

    vpnCurrentBackends = backends;
    const staleBanner = document.getElementById('vpnBackendsStaleBanner');
    if (staleBanner) staleBanner.remove();

    const focused = document.activeElement;
    const tbodyBefore = document.getElementById('vpn-backends-tbody');
    const replacingFocus = tbodyBefore && tbodyBefore.contains(focused);
    if (!backends.length) {
        vpnRenderBackendsEmpty();
    } else {
        const tbody = document.getElementById('vpn-backends-tbody');
        tbody.textContent = '';
        for (const b of backends) {
            tbody.appendChild(vpnRenderBackendRow(b));
        }
        vpnEnsureBackendsTable();
        if (vpnTableInstance) vpnTableInstance.refresh();
    }

    if (replacingFocus) vpnFocusIfFocusable(vpnReplacementBackendFocus(focused, tbodyBefore));

    // This validated paint is the arrival's current usable inventory: a later
    // status commit may settle the held Inspect from it without another read.
    vpnInventoryUsablePaint = { seq: read.seq, arrival: read.arrival };
    // The entity outcome belongs to THIS read's arrival and to a validated paint.
    vpnFinishHeldInspect(read);
    return backends;
}

// ---- Anchors and the cross-document Inspect handoff ----

function vpnFindBackendRowByTunnelId(tbody, tunnelId) {
    const rows = (tbody && tbody.children) ? tbody.children : [];
    const wanted = String(tunnelId);
    for (let i = 0; i < rows.length; i++) {
        const candidate = rows[i];
        if (!candidate || typeof candidate.getAttribute !== 'function') continue;
        if (candidate.getAttribute('data-tunnel-id') === wanted) return candidate;
    }
    return null;
}

// vpnBackendFocusCell returns the row's focusable name cell. Row cells are
// matched by the attribute that grants focus, never by `typeof focus`, which
// every element satisfies.
function vpnBackendFocusCell(row) {
    const cells = row.children || [];
    for (let i = 0; i < cells.length; i++) {
        const cell = cells[i];
        if (cell && cell.getAttribute && cell.getAttribute('tabindex') !== null) return cell;
    }
    return null;
}

// vpnRevealBackendRow makes one row visible through the table's own reveal, which
// clears a search or status filter and pages to it. A revealed row stays
// revealed: restoring the filter would hide it the moment focus landed.
function vpnRevealBackendRow(tr) {
    if (!tr) return null;
    if (vpnTableInstance && typeof vpnTableInstance.revealRow === 'function') {
        return vpnTableInstance.revealRow(tr) ? tr : null;
    }
    return tr.style.display === 'none' ? null : tr;
}

function vpnAnnounceBackends(message) {
    const region = document.getElementById('vpn-backends-announcement');
    if (region) vpnAssignText(region, message || '');
}

// vpnFocusBackendsHeading lands on the inventory heading, which is focusable and
// never destroyed by a re-render.
function vpnFocusBackendsHeading() {
    const heading = document.getElementById('backends');
    if (heading) {
        vpnScrollToTarget(heading);
        vpnFocusIfFocusable(heading);
    }
}

// vpnBackendFocusLanded verifies a focus attempt instead of trusting the call: the
// cell is connected, painted and the document's activeElement. The same three facts
// are checked by the diagnostics delivery seam; they are stated here as well because
// this controller also runs on an inventory-only document that does not load it.
function vpnBackendFocusLanded(el) {
    if (!el || el.isConnected !== true || typeof document === 'undefined') return false;
    if (document.activeElement !== el) return false;
    let node = el;
    while (node && node.nodeType === 1) {
        if (node.hidden === true) return false;
        if (typeof getComputedStyle === 'function') {
            const cs = getComputedStyle(node);
            if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse')) return false;
        }
        node = node.parentElement;
    }
    return true;
}

// vpnCompleteHeldInspect retires the held request and its page grant together.
function vpnCompleteHeldInspect(hold) {
    if (vpnHeldInspect === hold) vpnHeldInspect = null;
    vpnInventoryUsablePaint = null;
    if (typeof window !== 'undefined' && typeof window.vpnProblemInspectGrantConsumed === 'function') {
        window.vpnProblemInspectGrantConsumed((hold && hold.pressSeq) || 0);
    }
}

// vpnFinishHeldInspect gives the held Inspect request its ONE terminal outcome, and
// only while that request, its arrival and the committed status are still the live
// ones. A row that is present but could not be revealed or focused is NOT absent:
// nothing is announced, the request stays pending, and only a validated inventory
// that really lacks the row is the missing-entity outcome.
function vpnFinishHeldInspect(read) {
    const hold = vpnHeldInspect;
    if (!hold) return null;
    const live = vpnInventoryLiveArrivalId();
    if (read.arrival !== live || hold.arrival !== live) return null;
    if (hold.problemKey) {
        if (typeof vpnProblemPressEligibility !== 'function') return null;
        const state = vpnProblemPressEligibility(hold.pressSeq, hold.problemKey, hold.deadline, hold.arrival, hold.originHref);
        if (state === 'hold') return null;
        if (state === 'cancelled') { vpnCompleteHeldInspect(hold); return null; }
    } else if (hold.deadline && Date.now() > hold.deadline) {
        vpnHeldInspect = null;
        return null;
    }
    const row = vpnFindBackendRowByTunnelId(document.getElementById('vpn-backends-tbody'), hold.tunnelId);
    if (!row) {
        const heading = document.getElementById('backends');
        if (!heading) return null;
        vpnFocusBackendsHeading();
        if (!vpnBackendFocusLanded(heading)) return null;
        vpnAnnounceBackends(_('vpn_issue_entity_missing_backend'));
        vpnCompleteHeldInspect(hold);
        if (typeof window !== 'undefined' && typeof window.vpnPublishBackendsHash === 'function') window.vpnPublishBackendsHash();
        return 'inspect-missing';
    }
    const tr = vpnRevealBackendRow(row);
    const nameCell = tr ? vpnBackendFocusCell(tr) : null;
    if (!tr || !nameCell) return null;
    vpnScrollToTarget(nameCell);
    vpnFocusIfFocusable(nameCell);
    if (!vpnBackendFocusLanded(nameCell)) return null;
    vpnCompleteHeldInspect(hold);
    if (typeof window !== 'undefined' && typeof window.vpnPublishBackendsHash === 'function') window.vpnPublishBackendsHash();
    return 'inspect';
}

// vpnInventoryOnStatusCommit is the status owner's reverse notification: a matching
// committed sample can settle a held Inspect whose usable inventory paint already ran
// while that status was still staged. It answers only from this arrival's current
// usable paint; it never fetches, waits for a read or moves status.
function vpnInventoryOnStatusCommit() {
    const paint = vpnInventoryUsablePaint;
    if (!vpnHeldInspect || !paint) return null;
    if (paint.arrival !== vpnInventoryLiveArrivalId() || paint.seq !== vpnInventoryPaintedSeq || paint.seq !== vpnInventoryCompletedSeq) return null;
    return vpnFinishHeldInspect(paint);
}

// vpnApplyBackendsLanding positions the reader for a landing page.js ASKED for.
//
// Its caller is page.js, when it resolves a fragment, a rail jump or Back/Forward to
// this section, and it passes the canonical target it decided on. It positions that
// target (or the dialog opener it canonicalises to) and nothing else: an entity
// outcome belongs to the inventory read that can actually answer it, so an ordinary
// navigation never takes a pending Inspect, never replays one and never announces a
// missing entity. Called with no target it reads the fragment this document owns,
// which is what the section's own document does; a fragment that resolves to no
// element lands nowhere at all.
function vpnApplyBackendsLanding(landingTarget) {
    const id = (typeof landingTarget === 'string' && landingTarget)
        ? landingTarget
        : vpnOwnedAnchorId();
    if (!id) return null;
    const el = document.getElementById(id);
    if (!el) return null;
    // Dialog contents are never a landing target while the dialog is inactive.
    // Resolve by ownership so every named child, including conditional controls,
    // converges with legacy links on the permanent opener without opening it.
    const modal = document.getElementById('addBackendModal');
    const target = modal && modal.contains(el) ? document.getElementById('vpn-add-backend-btn') : el;
    const focusTarget = vpnIsFocusable(target) ? target : vpnNearestHeading(target, 'backends');
    vpnScrollToTarget(focusTarget);
    vpnFocusIfFocusable(focusTarget);
    return target.id;
}

// ---- Delegation ----

const VPN_BACKENDS_ACTIONS = {
    'vpn-open-add-backend': function () {
        if (typeof vpnOpenAddBackendModal === 'function') vpnOpenAddBackendModal();
    },
    'vpn-trigger-quick-check': function () {
        if (typeof vpnTriggerQuickCheck === 'function') vpnTriggerQuickCheck();
    },
    'vpn-toggle-backend': function (btn) {
        const srvId = btn.dataset ? btn.dataset.serverId : (btn.getAttribute ? btn.getAttribute('data-server-id') : null);
        const action = btn.dataset ? btn.dataset.backendAction : (btn.getAttribute ? btn.getAttribute('data-backend-action') : null);
        if (typeof vpnToggleBackend === 'function') vpnToggleBackend(srvId, action);
    },
    'vpn-delete-backend': function (btn) {
        const srvId = btn.dataset ? btn.dataset.serverId : (btn.getAttribute ? btn.getAttribute('data-server-id') : null);
        if (typeof vpnDeleteBackend === 'function') vpnDeleteBackend(srvId);
    }
};

function initVpnBackendsListeners() {
    if (typeof document === 'undefined') return;
    const root = (typeof document.querySelector === 'function' && (document.querySelector('#vpn-app') || document.querySelector('main'))) || document.body;
    if (!root || root._vpnBackendsBound || typeof root.addEventListener !== 'function') return;
    root._vpnBackendsBound = true;

    root.addEventListener('click', function (e) {
        const btn = e.target && e.target.closest ? e.target.closest('[data-action]') : null;
        if (!btn) return;
        const action = btn.dataset ? btn.dataset.action : (btn.getAttribute ? btn.getAttribute('data-action') : null);
        if (!action || !Object.prototype.hasOwnProperty.call(VPN_BACKENDS_ACTIONS, action)) return;
        if (e && typeof e.preventDefault === 'function') e.preventDefault();
        VPN_BACKENDS_ACTIONS[action](btn);
    });

    root.addEventListener('submit', function (e) {
        if (!e.target) return;
        const targetId = e.target.id || (e.target.closest ? (e.target.closest('form') || {}).id : null);
        if (targetId !== 'addBackendForm') return;
        if (e && typeof e.preventDefault === 'function') e.preventDefault();
        if (typeof vpnSubmitAddBackend === 'function') vpnSubmitAddBackend();
    });

    root.addEventListener('change', function (e) {
        if (e && e.target && e.target.id === 'vpnServerSelect') {
            if (typeof vpnOnServerSelected === 'function') vpnOnServerSelected();
        }
    });
}

if (typeof document !== 'undefined') {
    initVpnBackendsListeners();
}

// The tick and the one-off server read are the page boot's (page.js), which starts
// them when this section approaches the viewport or is targeted. A module that
// also polled here would double every inventory request on the merged page.

if (typeof window !== 'undefined') {
    window.vpnLoadBackends = vpnLoadBackends;
    window.vpnFindBackendRowByTunnelId = vpnFindBackendRowByTunnelId;
    window.vpnBackendFocusCell = vpnBackendFocusCell;
    window.vpnRevealBackendRow = vpnRevealBackendRow;
    window.vpnApplyBackendsLanding = vpnApplyBackendsLanding;
    window.vpnAnnounceBackends = vpnAnnounceBackends;
    window.vpnInventoryArrivalBegan = vpnInventoryArrivalBegan;
    window.vpnInventoryHoldInspect = vpnInventoryHoldInspect;
    window.vpnInventoryAdoptProblemGrant = vpnInventoryAdoptProblemGrant;
    window.vpnInventoryReadForInspect = vpnInventoryReadForInspect;
    window.vpnInventoryCancelInspect = vpnInventoryCancelInspect;
    window.vpnInventorySupersedeInspect = vpnInventoryCancelInspect;
    window.vpnInventoryOnStatusCommit = vpnInventoryOnStatusCommit;
    window.initVpnBackendsListeners = initVpnBackendsListeners;
}

// This file has been evaluated: the page boot asks this registry before it
// requests a module, so the answer is recorded by the module itself rather than
// by the loader that hopes it arrived.
if (typeof vpnMarkModule === 'function') vpnMarkModule('backends_page');
