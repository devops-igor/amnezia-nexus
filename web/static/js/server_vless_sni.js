/* ===== Amnezia Nexus — VLESS SNI scan evidence & explicit target selection ===== */
//
// Presents the scan evidence inside the existing deployment dialog and lets the
// administrator choose a candidate explicitly: a scan never writes the SNI
// input, and only a click on an offered candidate replaces it. Evidence that is
// stale, not measured from the deployment host, or of unknown origin is shown
// but cannot be selected.

// Evidence older than this is stale and cannot be selected. The symmetric
// window tolerates ordinary clock skew between the panel and the browser.
const VLESS_SNI_FRESHNESS_MS = 10 * 60 * 1000;

// Candidate compatibility classes as data. One classification decides each
// row's badge label, the summary counts and whether the candidate can be
// selected; it mirrors the scanner's single compatibility vocabulary, so a
// class the scanner never derives cannot be invented here.
const VLESS_SNI_RESULT_CLASSES = {
    compatible: { labelKey: 'sni_scan_status_compatible', badge: 'badge-success' },
    rejected: { labelKey: 'sni_scan_status_rejected', badge: 'badge-danger' },
    inconclusive: { labelKey: 'sni_scan_status_inconclusive', badge: 'badge-warn' },
};
// Compatibility classes as data: each class names the outcome bucket it
// belongs to (badge and counts), mirroring the scanner's single compatibility
// vocabulary.
const VLESS_SNI_COMPATIBILITY_CLASSES = {
    compatible: { resultClass: 'compatible' },
    protocol_incompatible: { resultClass: 'rejected' },
    certificate_failure: { resultClass: 'rejected' },
    transport_failure: { resultClass: 'inconclusive' },
    unknown_capability: { resultClass: 'inconclusive' },
};
// Statuses whose rejection is established without a measured TLS negotiation.
// Geography is descriptive metadata, never a rejection, so no geo status is
// listed here.
const VLESS_SNI_REJECTED_STATUSES = ['rejected_destination'];
// Rejections confirmed before probing keep their existing lighter severity.
const VLESS_SNI_REJECTED_STATUS_BADGES = {
    rejected_destination: 'badge-warn',
};

// Compatibility class wins over a representative sample: a cut-short series
// (partial) must never render as a fully validated compatible row or inflate
// the compatible count, even when a retained sample negotiated successfully.
function vlessSniResultClass(result) {
    const compatibility = (result && typeof result.compatibility === 'string') ? result.compatibility : '';
    if (compatibility !== '' && Object.prototype.hasOwnProperty.call(VLESS_SNI_COMPATIBILITY_CLASSES, compatibility)) {
        if (compatibility === 'compatible' && result && result.partial === true) return 'inconclusive';
        return VLESS_SNI_COMPATIBILITY_CLASSES[compatibility].resultClass;
    }
    const status = (result && typeof result.status === 'string') ? result.status : '';
    if (status === 'ok') return (result && result.partial === true) ? 'inconclusive' : 'compatible';
    // A partial observation retained good per-IP samples but did not establish
    // the full resolved destination. It is visible diagnostic evidence only:
    // never a compatible choice and never a conclusive rejection, even when
    // its representative sample completed a negotiation.
    if (status === 'partial_evidence') return 'inconclusive';
    if (VLESS_SNI_REJECTED_STATUSES.indexOf(status) !== -1) return 'rejected';
    // A completed negotiation is conclusive evidence unless the X25519 retry
    // was inconclusive; a dial, DNS, cancelled or unknown failure measured no
    // incompatibility and stays inconclusive.
    if (result && result.negotiation_measured === true && result.curve_inconclusive !== true) {
        return 'rejected';
    }
    return 'inconclusive';
}

// A compatible row is usable only when the evidence is fresh (not marked
// stale) and the bounded observation series is complete (not partial). A
// cached stale or partial row stays visible as evidence but cannot be selected.
function vlessSniResultUsable(result) {
    if (!result || result.stale === true || result.partial === true) return false;
    return vlessSniResultClass(result) === 'compatible';
}

// Dialog states as data: each names the label that says what it means, and
// only the states a compatible candidate can be chosen from offer selection.
// A state that reuses an existing label reuses the one whose meaning is that
// state, so a state added later still lands in the gate and the message once.
const VLESS_SNI_STATES = {
    idle: { messageKey: '', selectable: false },
    loading: { messageKey: 'policy_panel_loading', selectable: false },
    cancelled: { messageKey: 'gigahost_status_stage_cancelled', selectable: false },
    error: { messageKey: 'error', selectable: false },
    unavailable: { messageKey: 'sni_scan_state_unavailable', selectable: false },
    empty: { messageKey: 'sni_scan_state_empty', selectable: false },
    all_rejected: { messageKey: 'sni_scan_state_results', selectable: false },
    inconclusive: { messageKey: 'sni_scan_state_inconclusive', selectable: false },
    stale: { messageKey: 'sni_scan_state_stale', selectable: false },
    authorization_changed: { messageKey: 'sni_scan_state_authorization_changed', selectable: false },
    partial: { messageKey: 'sni_scan_state_results', selectable: true },
    complete: { messageKey: 'sni_scan_state_results', selectable: true },
};
// States whose message states the compatible, rejected and inconclusive counts.
const VLESS_SNI_COUNT_STATES = ['partial', 'complete', 'all_rejected', 'inconclusive'];

let vlessSniState = 'idle';
let vlessSniReport = null;
let vlessSniSelected = '';
// The target the operator explicitly chose in this dialog session: a clicked
// candidate or a deliberate manual edit. The prefilled field value on its own
// is not a choice; the installer asks vlessSniTargetConfirmed() before posting.
let vlessSniTargetChosen = '';
let vlessSniRequestSeq = 0;
let vlessSniAbort = null;

/** Resolve a translation key with {placeholder} substitution. */
function vlessSniLabel(key, values) {
    let text = (typeof _ === 'function') ? _(key) : key;
    if (text === undefined || text === null) {
        text = key;
    }
    if (values) {
        Object.keys(values).forEach(function(name) {
            text = text.replace('{' + name + '}', String(values[name]));
        });
    }
    return text;
}

function vlessSniEl(id) {
    return document.getElementById(id);
}

function vlessSniResults(report) {
    return (report && Array.isArray(report.results)) ? report.results : [];
}

function vlessSniResultCounts(report) {
    const counts = { total: 0, compatible: 0, rejected: 0, inconclusive: 0 };
    vlessSniResults(report).forEach(function(result) {
        counts.total++;
        counts[vlessSniResultClass(result)]++;
    });
    return counts;
}

// Only a measurement taken from the deployment environment is selectable;
// panel-side, unmeasured and unknown origins are not. The native scope is the
// current server-side observation path; the older tunneled scope is kept for
// reports produced before native measurement existed. Presentation and origin
// labels are per scope: legacy tunneled evidence is never described as native.
function vlessSniOrigin(report) {
    if (!report || report.provider_absent || report.not_measured) {
        return { key: 'provider_absent', scope: 'absent', selectable: false };
    }
    if (report.fallback_to_panel || report.scope === 'panel_side_proximity') {
        return { key: 'panel', scope: 'panel', selectable: false };
    }
    if (report.scope === 'deployment_host_native') {
        return { key: 'deployment_host', scope: 'native', selectable: true };
    }
    if (report.scope === 'ssh_tunneled_proximity') {
        return { key: 'legacy_tunnel', scope: 'legacy', selectable: true };
    }
    return { key: 'unknown', scope: 'unknown', selectable: false };
}

function vlessSniIsFresh(report, nowMs) {
    if (!report || typeof report.scanned_at !== 'string' || report.scanned_at === '') {
        return false;
    }
    const measured = Date.parse(report.scanned_at);
    return Number.isFinite(measured) && Math.abs(nowMs - measured) <= VLESS_SNI_FRESHNESS_MS;
}

// One classification decides the rendered state, the selection gate and the
// message, so the list and the offered actions cannot disagree about a report.
function vlessSniClassify(report, nowMs) {
    if (report && report.outcome === 'failed') {
        // A failed scan that still lists candidates measured no conclusive
        // evidence; without candidates it failed before probing anything.
        return vlessSniResults(report).length > 0 ? 'inconclusive' : 'error';
    }
    if (report && report.outcome === 'unavailable') {
        return report.reason === 'no_authorized_targets' ? 'empty' : 'unavailable';
    }
    if (!vlessSniOrigin(report).selectable) return 'unavailable';
    if (report && report.stale === true) return 'stale';
    if (!vlessSniIsFresh(report, nowMs)) return 'stale';
    if (report.outcome === 'no-compatible-target') return 'all_rejected';
    if (report.outcome === 'partial') return 'partial';
    if (report.outcome === 'measured') return 'complete';
    if (report.outcome) return 'unavailable';
    // Older panels omit the outcome field; derive the state from the same
    // candidate classes the scanner counts.
    const counts = vlessSniResultCounts(report);
    if (counts.total === 0) return 'empty';
    if (counts.compatible === counts.total) return 'complete';
    if (counts.compatible === 0 && counts.rejected === counts.total) return 'all_rejected';
    if (counts.compatible === 0 && counts.inconclusive === counts.total) return 'inconclusive';
    return 'partial';
}

// One state table decides both the row selection gate and whether the
// automatic workflow may show its positive outcome line for a derived report.
function vlessSniStateSelectable(state) {
    const def = VLESS_SNI_STATES[state] ? VLESS_SNI_STATES[state] : VLESS_SNI_STATES.idle;
    return def.selectable === true;
}

function vlessSniMessage(state, report, detail) {
    const def = VLESS_SNI_STATES[state] ? VLESS_SNI_STATES[state] : VLESS_SNI_STATES.idle;
    if (!def.messageKey) return '';
    // The complete result's single outcome line carries the explicit-choice
    // rule; repeating the counts sentence here would duplicate it.
    if (state === 'complete') return '';
    if (VLESS_SNI_COUNT_STATES.indexOf(state) !== -1) {
        const counts = vlessSniResultCounts(report);
        const summary = vlessSniLabel(def.messageKey, {
            compatible: counts.compatible,
            rejected: counts.rejected,
            inconclusive: counts.inconclusive,
        });
        return state === 'partial' ? vlessSniLabel('vpn_fwd_warning') + ': ' + summary : summary;
    }
    const message = vlessSniLabel(def.messageKey);
    return (state === 'error' && detail) ? message + ': ' + detail : message;
}

function vlessSniResultRow(result, selectable) {
    const domain = String((result && result.domain) || '');
    const status = String((result && result.status) || '');
    const resultClass = vlessSniResultClass(result);
    const classMeta = VLESS_SNI_RESULT_CLASSES[resultClass];
    const badgeClass = (resultClass === 'rejected'
        && Object.prototype.hasOwnProperty.call(VLESS_SNI_REJECTED_STATUS_BADGES, status))
        ? VLESS_SNI_REJECTED_STATUS_BADGES[status]
        : classMeta.badge;

    const li = document.createElement('li');
    li.className = 'sni-scan-item';
    li.dataset.domain = domain;
    li.dataset.status = status;
    li.dataset.resultClass = resultClass;
    li.dataset.selected = (vlessSniSelected && vlessSniSelected === domain) ? 'true' : 'false';
    li.dataset.recommended = (result && result.recommended === true) ? 'true' : 'false';
    if (result && result.cached === true) li.dataset.cached = 'true';
    if (result && result.stale === true) li.dataset.stale = 'true';
    if (result && result.partial === true) li.dataset.partial = 'true';
    if (result && typeof result.observation_count === 'number' && Number.isFinite(result.observation_count)) {
        li.dataset.observationCount = String(result.observation_count);
    }
    if (result && typeof result.success_count === 'number' && Number.isFinite(result.success_count)) {
        li.dataset.successCount = String(result.success_count);
    }
    if (result && typeof result.success_rate === 'number' && Number.isFinite(result.success_rate)) {
        li.dataset.successRate = String(result.success_rate);
    }

    const head = document.createElement('div');
    head.className = 'sni-scan-item-head';
    const name = document.createElement('strong');
    name.textContent = domain;
    head.appendChild(name);

    const badge = document.createElement('span');
    badge.className = 'badge ' + badgeClass;
    badge.textContent = vlessSniLabel(classMeta.labelKey);
    head.appendChild(badge);

    const usable = vlessSniResultUsable(result);
    if (selectable && usable) {
        const useBtn = document.createElement('button');
        useBtn.type = 'button';
        useBtn.className = 'btn btn-secondary btn-sm sni-scan-use';
        useBtn.dataset.sniSelect = domain;
        useBtn.setAttribute('aria-pressed', (vlessSniSelected === domain) ? 'true' : 'false');
        useBtn.textContent = vlessSniLabel('sni_scan_use_button');
        useBtn.addEventListener('click', function() { selectVlessSniCandidate(domain); });
        head.appendChild(useBtn);
    }
    // The flat row carries the hostname, compatibility badge and explicit
    // action only; the panel's single Details holds the summary lines.
    li.appendChild(head);
    return li;
}

function vlessSniRenderActions(actionsEl, state) {
    actionsEl.textContent = '';
    if (state === 'authorization_changed' && typeof vlessSniWorkflowAllowsScan === 'function' && !vlessSniWorkflowAllowsScan()) {
        // Authorization changed and nothing is eligible to scan: the primary
        // scan control is already disabled by the workflow panel, so a retry
        // here would be an action that cannot run.
        return;
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary btn-sm';
    if (state === 'loading') {
        btn.id = 'vlessScanCancelBtn';
        btn.textContent = vlessSniLabel('cancel');
        btn.addEventListener('click', cancelVlessSniScan);
    } else {
        btn.id = 'vlessScanRetryBtn';
        btn.textContent = vlessSniLabel('deploy_retry_btn');
        // The automatic Find Best SNIs controller supplies the retry action
        // for its own report; the manual scan stays the fallback.
        const retry = (typeof window !== 'undefined' && typeof window.vlessSniRetryAction === 'function')
            ? window.vlessSniRetryAction
            : startVlessSniScan;
        btn.addEventListener('click', retry);
    }
    actionsEl.appendChild(btn);
}

function vlessSniRender(state, options) {
    const opts = options || {};
    const def = VLESS_SNI_STATES[state] ? VLESS_SNI_STATES[state] : VLESS_SNI_STATES.idle;
    vlessSniState = state;
    // A report reclassified into a state that cannot offer selection must not
    // leave the automatic controller's positive outcome line inviting a choice.
    if (opts.report && def.selectable !== true) vlessSniRetireAutoOutcome();

    const region = vlessSniEl('vlessScanRegion');
    if (!region) return;
    const statusEl = vlessSniEl('vlessScanStatus');
    const actionsEl = vlessSniEl('vlessScanActions');
    const resultsEl = vlessSniEl('vlessScanResults');
    const scanBtn = vlessSniEl('vlessScanRunBtn');
    if (scanBtn) {
        scanBtn.disabled = (state === 'loading') ||
            (typeof vlessSniWorkflowAllowsScan === 'function' && !vlessSniWorkflowAllowsScan());
    }

    if (state === 'idle') {
        region.hidden = true;
        delete region.dataset.state;
        if (statusEl) statusEl.textContent = '';
        if (actionsEl) actionsEl.textContent = '';
        if (resultsEl) resultsEl.textContent = '';
        return;
    }

    // Reveal the region before writing its live content, so the state message
    // and the candidates that arrived with it are announced, not only painted.
    region.hidden = false;
    region.dataset.state = state;

    const report = opts.report || null;
    if (statusEl) statusEl.textContent = vlessSniStatusMessage(state, report, opts.detail, opts.announcement);
    if (actionsEl) vlessSniRenderActions(actionsEl, state);
    if (resultsEl) {
        resultsEl.textContent = '';
        vlessSniResults(report).forEach(function(result) {
            resultsEl.appendChild(vlessSniResultRow(result, def.selectable));
        });
    }
    // A selection that could not be applied in place (for example because the
    // evidence aged out and the state changed) keeps focus on the chosen
    // control when present, otherwise on the panel title rather than nowhere.
    if (opts.focusSelected) {
        const selectedBtn = resultsEl
            ? resultsEl.querySelector('button[data-sni-select][aria-pressed="true"]')
            : null;
        if (selectedBtn) {
            selectedBtn.focus();
        } else {
            const title = vlessSniEl('vlessSniPanelTitle');
            if (title && typeof title.focus === 'function') title.focus();
        }
    }
}

// The result status message plus an optional selection announcement, so the
// rendered status and an in-place selection announcement come from one source.
function vlessSniStatusMessage(state, report, detail, announcement) {
    let message = vlessSniMessage(state, report, detail);
    if (announcement) message = message ? message + ' ' + announcement : announcement;
    return message;
}

// Update the existing rows and buttons without replacing them: selection must
// not close the panel's expanded Details control or move focus away from the
// clicked target. Returns false when no result row is mounted to update.
function vlessSniUpdateRowSelection() {
    const resultsEl = vlessSniEl('vlessScanResults');
    if (!resultsEl) return false;
    const rowEls = resultsEl.querySelectorAll('li.sni-scan-item');
    if (!rowEls.length) return false;
    Array.prototype.forEach.call(rowEls, function(li) {
        const selected = vlessSniSelected !== '' && li.dataset.domain === vlessSniSelected;
        li.dataset.selected = selected ? 'true' : 'false';
        const btn = li.querySelector('button[data-sni-select]');
        if (btn) btn.setAttribute('aria-pressed', selected ? 'true' : 'false');
    });
    return true;
}

function vlessSniSetStatus(state, report, detail, announcement) {
    const statusEl = vlessSniEl('vlessScanStatus');
    if (statusEl) statusEl.textContent = vlessSniStatusMessage(state, report, detail, announcement);
}

/**
 * Select a compatible candidate after an explicit click. Re-derives the state
 * at the moment of use, so evidence that aged out while the dialog was open is
 * shown as stale instead of being applied. The input is only written here.
 */
function selectVlessSniCandidate(domain) {
    if (!domain || !vlessSniReport) return false;
    const freshState = vlessSniClassify(vlessSniReport, Date.now());
    const def = VLESS_SNI_STATES[freshState];
    if (!def || !def.selectable) {
        vlessSniRender(freshState, { report: vlessSniReport, focusSelected: true });
        return false;
    }
    const target = vlessSniResults(vlessSniReport).find(function(r) {
        return r && r.domain === domain && vlessSniResultUsable(r);
    });
    if (!target) return false;
    const input = vlessSniEl('installVlessSni');
    if (input) input.value = domain;
    vlessSniSelected = domain;
    vlessSniTargetChosen = domain;
    const announcement = vlessSniLabel('sni_scan_selected_announcement', { domain: domain });
    // Prefer updating the rendered rows in place so the panel's open Details
    // control stays open and the clicked button keeps focus.
    if (freshState === vlessSniState && vlessSniUpdateRowSelection()) {
        vlessSniSetStatus(freshState, vlessSniReport, '', announcement);
        return true;
    }
    vlessSniRender(freshState, {
        report: vlessSniReport,
        announcement: announcement,
        focusSelected: true,
    });
    return true;
}

function onVlessSniInputChanged() {
    const input = vlessSniEl('installVlessSni');
    if (!input) return;
    const value = String(input.value || '').trim();
    // Typing is a deliberate manual entry; clearing the field is not a choice.
    vlessSniTargetChosen = value;
    if (vlessSniSelected && value !== vlessSniSelected) {
        vlessSniSelected = '';
        if (vlessSniReport) {
            if (vlessSniUpdateRowSelection()) {
                vlessSniSetStatus(vlessSniState, vlessSniReport, '', '');
            } else {
                vlessSniRender(vlessSniState, { report: vlessSniReport });
            }
        }
    }
}

/**
 * True while a grant mutation's outcome is unconfirmed, so the report this
 * choice and its evidence were measured under may already be invalid. The
 * report, selection and input text are kept rather than erased: a winning
 * unchanged-grant read lifts the block and restores report consent, while the
 * existing retirement paths discard the report on changed grants, a terminal
 * read error or collapse. A manual entry does not depend on the report.
 */
function vlessSniReportConsentBlocked() {
    return typeof vlessSniWorkflowReportConsentBlocked === 'function' &&
        vlessSniWorkflowReportConsentBlocked() === true;
}

/**
 * True only when the target currently in the field was explicitly chosen by the
 * operator in this dialog session: a clicked compatible candidate, or a
 * deliberate manual edit (an input event). The untouched prefill is not a
 * choice. The installer must ask this before starting progress or posting.
 * A candidate chosen from a scan report is not a usable choice while the grant
 * outcome is unconfirmed; a deliberate manual entry still is.
 */
function vlessSniTargetConfirmed() {
    const input = vlessSniEl('installVlessSni');
    if (!input) return false;
    const value = String(input.value || '').trim();
    if (value === '' || vlessSniTargetChosen !== value) return false;
    if (vlessSniSelected === value && vlessSniReportConsentBlocked()) return false;
    return true;
}

/**
 * Scan evidence for the target currently chosen from a scan, or null when the
 * target is a manual entry. The install request carries it so the server can
 * refuse a target whose resolved address set or compatible TLS profile changed
 * since the scan; a manual target carries none and is revalidated freshly from
 * the deployment environment instead.
 */
function vlessSniSelectedEvidence() {
    if (!vlessSniSelected || !vlessSniReport) return null;
    if (vlessSniReportConsentBlocked()) return null;
    const input = vlessSniEl('installVlessSni');
    if (!input || String(input.value || '').trim() !== vlessSniSelected) return null;
    const result = vlessSniResults(vlessSniReport).find(function(r) {
        return r && r.domain === vlessSniSelected && vlessSniResultUsable(r);
    });
    if (!result) return null;
    const reportProfile = (typeof vlessSniReport.engine_profile === 'string') ? vlessSniReport.engine_profile : '';
    const evidence = {
        domain: result.domain,
        resolved_ips: Array.isArray(result.resolved_ips) ? result.resolved_ips.slice() : [],
        scanned_at: vlessSniReport.scanned_at || '',
        scope: vlessSniReport.scope || '',
        status: result.status,
        tls13: result.tls13 === true,
        x25519: result.x25519 === true,
        alpn_h2: result.alpn_h2 === true,
        negotiation_measured: result.negotiation_measured === true,
        compatibility: (typeof result.compatibility === 'string') ? result.compatibility : '',
        engine_profile: (typeof result.engine_profile === 'string' && result.engine_profile !== '')
            ? result.engine_profile : reportProfile,
    };
    if (typeof result.measured_at === 'string' && result.measured_at !== '') {
        evidence.measured_at = result.measured_at;
    }
    if (typeof result.expires_at === 'string' && result.expires_at !== '') {
        evidence.expires_at = result.expires_at;
    }
    if (typeof result.observation_count === 'number' && Number.isFinite(result.observation_count)) {
        evidence.observation_count = result.observation_count;
    }
    if (typeof result.success_count === 'number' && Number.isFinite(result.success_count)) {
        evidence.success_count = result.success_count;
    }
    if (typeof result.success_rate === 'number' && Number.isFinite(result.success_rate)) {
        evidence.success_rate = result.success_rate;
    }
    ['median_ms', 'min_ms', 'max_ms'].forEach(function(field) {
        if (typeof result[field] === 'number' && Number.isFinite(result[field])) {
            evidence[field] = result[field];
        }
    });
    if (result.partial === true) {
        evidence.partial = true;
    }
    if (typeof result.cert_chain_bytes === 'number' && Number.isFinite(result.cert_chain_bytes) && result.cert_chain_bytes > 0) {
        evidence.cert_chain_bytes = result.cert_chain_bytes;
    }
    if (result.pq_capable === true || result.pq_capable === false) {
        evidence.pq_capable = result.pq_capable;
    }
    if (result.group_unobserved === true) {
        evidence.group_unobserved = true;
    }
    return evidence;
}

// Retire any in-flight scan: advancing the sequence makes its answer inert and
// aborting the request releases it. Shared by cancel, reset and the start of a
// new scan.
function vlessSniRetireRequest() {
    const controller = vlessSniAbort;
    vlessSniAbort = null;
    vlessSniRequestSeq++;
    if (!controller) return;
    try {
        controller.abort();
    } catch (err) {
        // Already superseded by the sequence check.
    }
}

// Retire the automatic controller's positive outcome line, if it is shown, when
// the report it describes is dropped or becomes non-selectable. The controller
// owns that line, so it decides whether there is an outcome to clear.
function vlessSniRetireAutoOutcome() {
    if (typeof window !== 'undefined' && typeof window.retireVlessSniAutoOutcome === 'function') {
        window.retireVlessSniAutoOutcome();
    }
}

// Discard the scan report together with any choice made from it. A target
// picked from a scan stops counting as chosen once that evidence is gone, so
// Install cannot turn a lost observation into an implied manual entry; a
// deliberate manual edit stays a choice of its own.
function vlessSniDiscardReport() {
    if (vlessSniSelected && vlessSniTargetChosen === vlessSniSelected) {
        vlessSniTargetChosen = '';
    }
    vlessSniSelected = '';
    vlessSniReport = null;
    vlessSniRetireAutoOutcome();
}

// Authorization changes invalidate the probe scope a report was measured under.
// Clear the report and any choice made from it, keeping a deliberate manual
// target, and show the authorization_changed state when evidence was visible.
function vlessSniAuthorizationChanged() {
    const region = vlessSniEl('vlessScanRegion');
    const visible = region && !region.hidden && vlessSniState !== 'idle';
    vlessSniRetireRequest();
    vlessSniDiscardReport();
    if (visible) {
        vlessSniRender('authorization_changed', {});
    }
}

function cancelVlessSniScan() {
    if (vlessSniState !== 'loading') return;
    vlessSniRetireRequest();
    vlessSniDiscardReport();
    vlessSniRender('cancelled', {});
}

// Clear the evidence when the deployment dialog opens. The SNI input is left as
// the administrator left it, so the prefilled value is not an explicit choice
// for this dialog session; only a candidate click or manual edit counts. Any
// in-flight scan is retired.
function resetVlessSniScanEvidence() {
    vlessSniRetireRequest();
    vlessSniDiscardReport();
    vlessSniTargetChosen = '';
    vlessSniRender('idle', {});
}

async function startVlessSniScan() {
    if (typeof vlessSniWorkflowAllowsScan === 'function' && !vlessSniWorkflowAllowsScan()) {
        return;
    }
    vlessSniRetireRequest();
    const seq = vlessSniRequestSeq;
    const controller = (typeof AbortController === 'function') ? new AbortController() : null;
    vlessSniAbort = controller;
    vlessSniDiscardReport();
    vlessSniRender('loading', {});

    let res;
    try {
        const options = controller ? { signal: controller.signal } : {};
        res = await API.post(`/api/servers/${SERVER_ID}/reality/scan-sni`, {}, options);
    } catch (err) {
        if (seq !== vlessSniRequestSeq) return;
        vlessSniAbort = null;
        if (err && (err.name === 'AbortError' || err.code === 20)) {
            vlessSniRender('cancelled', {});
            return;
        }
        vlessSniRender('error', { detail: String((err && err.message) || err || '') });
        return;
    }
    if (seq !== vlessSniRequestSeq) return;
    vlessSniAbort = null;
    if (!res || typeof res !== 'object') {
        vlessSniRender('error', { detail: vlessSniLabel('policy_no_error_detail') });
        return;
    }
    vlessSniReport = res;
    vlessSniRender(vlessSniClassify(res, Date.now()), { report: res });
}

// Publish a report produced by the automatic Find Best SNIs controller and
// render it through the same classification, selection gate and evidence row
// renderer as a manual scan, so one report shape and one selection path serve
// both entry points. Returns the derived dialog state.
function presentVlessSniReport(report) {
    vlessSniReport = report;
    const state = vlessSniClassify(report, Date.now());
    vlessSniRender(state, { report: report });
    return state;
}

// Clear the evidence region and any report-derived target choice when an
// automatic run starts. A deliberate manual target is left untouched.
function resetVlessSniRunEvidence() {
    vlessSniRetireRequest();
    vlessSniDiscardReport();
    vlessSniRender('idle', {});
}

function initVlessSniScan() {
    const input = vlessSniEl('installVlessSni');
    if (input && input.dataset.vlessSniBound !== 'true') {
        input.dataset.vlessSniBound = 'true';
        input.addEventListener('input', onVlessSniInputChanged);
    }
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initVlessSniScan);
    } else {
        initVlessSniScan();
    }
}
