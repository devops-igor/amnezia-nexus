// VPN Overview controller: the four essential signals and the
// listener/public-endpoint configuration.
//
// This section owns exactly two reads — /api/vpn/status and /api/vpn/config —
// plus the endpoint write they feed, and loads none of the diagnostics, chart,
// session or backend-table data. The status sample it returns is also what paints
// the VPN Health headline, so the two surfaces are one measurement rather than two
// reads that can disagree. The formatters and label helpers it shares with the
// other sections come from common.js.

// vpnConfiguredPublicEndpoint holds the configured value (never the detected
// fallback), so the endpoint dialog starts from what the operator saved.
let vpnConfiguredPublicEndpoint = '';

// vpnSetSignalValue writes a measured value plus its unit, or the not-measured
// text. A measured zero renders as a number with its unit; an unmeasured value
// never becomes "0".
function vpnSetSignalValue(id, value, unit) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = '';
    // A null/undefined value is an ABSENT measurement, never a numeric zero.
    if (value === null || typeof value === 'undefined') {
        el.classList.add('vpn-not-measured');
        el.textContent = _('vpn_diag_not_measured');
        return;
    }
    el.classList.remove('vpn-not-measured');
    const valueSpan = document.createElement('span');
    valueSpan.className = 'font-mono';
    valueSpan.textContent = String(value);
    el.appendChild(valueSpan);
    if (unit) {
        const unitSpan = document.createElement('span');
        unitSpan.className = 'vpn-signal-unit';
        unitSpan.textContent = unit;
        const separator = document.createTextNode(' ');
        el.appendChild(separator);
        el.appendChild(unitSpan);
    }
}

function vpnSetSignalSub(id, text, isProblem) {
    const el = document.getElementById(id);
    if (!el) return;
    vpnAssignText(el, text || '');
    if (isProblem) {
        el.classList.add('vpn-signal-mismatch');
    } else {
        el.classList.remove('vpn-signal-mismatch');
    }
}

// vpnRenderSignals renders the four essential signals. Configured peers,
// synchronized peers and live sessions are separate facts: only the reported
// active-session count feeds the Sessions signal, and a route mismatch appears
// only when routing_consistency actually reports one.
function vpnRenderSignals(status) {
    // An unavailable forwarder response is not a set of measurements: it arrives as
    // forwarder_available:false with zeroed counters, and rendering those as 0 would
    // report a value nobody read as a measured one. The single long document passed
    // null for exactly this response, so the signals render not-measured instead.
    const s = (status && typeof status === 'object' && status.forwarder_available !== false) ? status : null;

    // Backends: disabled inventory is never counted as failed, and when
    // eligibility is unknown the enabled denominator is not invented.
    const be = (s && s.backends) || {};
    if (vpnSignalMeasured(be.healthy_count) && be.eligibility_known === true && vpnSignalMeasured(be.enabled_count)) {
        vpnSetSignalValue('vpn-signal-backends-value', be.healthy_count, '/ ' + be.enabled_count);
        vpnSetSignalSub('vpn-signal-backends-sub', _('vpn_signal_backends_enabled'), false);
    } else if (vpnSignalMeasured(be.healthy_count) && vpnSignalMeasured(be.total_count)) {
        vpnSetSignalValue('vpn-signal-backends-value', be.healthy_count, '/ ' + be.total_count);
        vpnSetSignalSub('vpn-signal-backends-sub', _('vpn_signal_backends_total'), false);
    } else {
        vpnSetSignalValue('vpn-signal-backends-value', null);
        vpnSetSignalSub('vpn-signal-backends-sub', _('vpn_diag_not_measured'), false);
    }

    // Sessions: the LIVE count only. connected_sessions is the reported live
    // session count; routing_consistency.active_sessions_count is the routing
    // view's count and is used only as a fallback when the live field is absent.
    // Configured peers and synchronized peers are never substituted here.
    const rcCounts = (s && s.routing_consistency) || {};
    const sessions = (s && vpnSignalMeasured(s.connected_sessions)) ? s.connected_sessions
        : (vpnSignalMeasured(rcCounts.active_sessions_count) ? rcCounts.active_sessions_count : null);
    const sessionsEl = document.getElementById('vpn-sessions');
    if (sessionsEl) {
        vpnAssignText(sessionsEl, sessions === null ? _('vpn_diag_not_measured') : String(sessions));
        if (sessions === null) {
            sessionsEl.classList.add('vpn-not-measured');
        } else {
            sessionsEl.classList.remove('vpn-not-measured');
        }
    }
    // A route mismatch is shown only when the payload reports one, never inferred
    // from count equality.
    const rc = (s && s.routing_consistency) || {};
    const withoutRoute = Array.isArray(rc.sessions_without_route) ? rc.sessions_without_route.length : 0;
    const mismatchEl = document.getElementById('vpn-session-mismatch');
    if (mismatchEl) {
        if (withoutRoute > 0) {
            mismatchEl.hidden = false;
            mismatchEl.textContent = vpnDiagText('vpn_signal_sessions_mismatch', { count: withoutRoute });
        } else {
            mismatchEl.hidden = true;
            mismatchEl.textContent = '';
        }
    }

    // Throughput: current rate, only when the rate payload says it is available.
    const rates = (s && s.rates) || {};
    const throughputTotalBps = (Number(rates.rx_bps) || 0) + (Number(rates.tx_bps) || 0);
    const throughputValue = (rates.available === true) ? vpnFormatHealthBps(throughputTotalBps) : null;
    const throughputEl = document.getElementById('vpn-signal-throughput-value');
    if (throughputEl) {
        throughputEl.textContent = '';
        if (throughputValue === null) {
            throughputEl.classList.add('vpn-not-measured');
            throughputEl.textContent = _('vpn_diag_not_measured');
        } else {
            throughputEl.classList.remove('vpn-not-measured');
            const parts = throughputValue.split(' ');
            const num = document.createElement('span');
            num.className = 'font-mono';
            num.textContent = parts[0];
            const unit = document.createElement('span');
            unit.className = 'vpn-signal-unit';
            unit.textContent = parts.slice(1).join(' ');
            throughputEl.appendChild(num);
            throughputEl.appendChild(document.createTextNode(' '));
            throughputEl.appendChild(unit);
        }
    }
    // The value cell already reads "Not measured" when the rate payload has no
    // sample, so the supporting line only states the horizon when there IS one.
    vpnSetSignalSub('vpn-signal-throughput-sub',
        throughputValue === null ? '' : _('vpn_signal_throughput_horizon'), false);

    // Transferred: the cumulative both-direction total the forwarder has carried
    // since it started or was reset. It sums the same rx_bytes/tx_bytes counters
    // Advanced Diagnostics reports as the cumulative totals, and formats the sum
    // with the shared byte formatter. A sample missing either direction is not a
    // two-way total, and an unavailable forwarder is not a zero, so both render
    // the explicit not-measured state instead of a fabricated number.
    const rxBytes = (s && vpnSignalMeasured(s.rx_bytes)) ? s.rx_bytes : null;
    const txBytes = (s && vpnSignalMeasured(s.tx_bytes)) ? s.tx_bytes : null;
    if (rxBytes === null || txBytes === null) {
        vpnSetSignalValue('vpn-signal-transferred-value', null);
    } else {
        const transferredTotal = rxBytes + txBytes;
        const transferredText = (typeof Telemetry !== 'undefined' && Telemetry && typeof Telemetry.formatBytes === 'function')
            ? Telemetry.formatBytes(transferredTotal)
            : String(transferredTotal);
        const parts = transferredText.split(' ');
        vpnSetSignalValue('vpn-signal-transferred-value', parts[0], parts.slice(1).join(' '));
    }
}

// vpnRenderConfiguration writes the listener badge, port, subnet and endpoint.
// The endpoint shows the CONFIGURED value when there is one; otherwise the
// auto-detected address is labelled as such, and a missing detection says so
// instead of rendering an empty line.
function vpnRenderConfiguration(status, cfg) {
    const config = (cfg && typeof cfg === 'object') ? cfg : {};
    vpnSetListenerBadge(!!(status && status.listener_running));

    vpnConfiguredPublicEndpoint = config.public_endpoint ? String(config.public_endpoint).trim() : '';
    const epElem = document.getElementById('vpn-public-endpoint');
    if (epElem) {
        if (vpnConfiguredPublicEndpoint) {
            epElem.textContent = vpnConfiguredPublicEndpoint;
        } else if (status && status.public_endpoint) {
            const tpl = _('vpn_unset_auto_detected') || 'Auto: %s';
            epElem.textContent = tpl.replace('%s', status.public_endpoint);
        } else {
            epElem.textContent = _('vpn_unset_auto') || 'Auto-detect';
        }
    }
    const portEl = document.getElementById('vpn-listen-port');
    if (portEl) portEl.textContent = String(config.listen_port || '-');
    const subnetEl = document.getElementById('vpn-subnet');
    if (subnetEl) subnetEl.textContent = config.subnet_cidr || '-';
}

// Every status read carries a monotonic token. One page runs one status stream, and
// a newer read supersedes an older one: a response that arrives after a newer
// outcome was already observed belongs to a sample nobody is looking at any more,
// so it neither paints, nor reports authority, nor overwrites newer values.
let vpnOverviewReadSeq = 0;
let vpnOverviewObservedSeq = 0;

// vpnLoadOverview refreshes the overview only. A status failure renders the
// unavailable state; a config failure leaves the configuration rows at their
// last written values instead of blanking the page or failing the signals.
//
// ticket is the caller's read record. `onStatusOutcome(seq, status)` runs at the
// OUTCOME of the status read and BEFORE the independent configuration request: a
// refused or unavailable sample has to revoke health authority now, and must
// neither wait for nor be granted by a config answer that says nothing about
// health. `ticket.superseded` reports that a newer read took the page while this
// one was waiting.
async function vpnLoadOverview(ticket) {
    const read = (ticket && typeof ticket === 'object') ? ticket : {};
    const seq = ++vpnOverviewReadSeq;
    read.seq = seq;
    let status = null;
    try {
        status = await API.get('/api/vpn/status');
    } catch (_) {
        status = null;
    }
    if (seq <= vpnOverviewObservedSeq) {
        read.superseded = true;
        return null;
    }
    vpnOverviewObservedSeq = seq;
    if (typeof read.onStatusOutcome === 'function') read.onStatusOutcome(seq, status);
    let cfg = {};
    try {
        cfg = (await API.get('/api/vpn/config')) || {};
    } catch (_) {
        cfg = {};
    }
    // An older delayed config completion cannot republish an older health sample or
    // clobber the values a newer read already wrote.
    if (seq !== vpnOverviewObservedSeq) {
        read.superseded = true;
        return null;
    }
    vpnRenderConfiguration(status, cfg);
    vpnRenderSignals(status);
    return status;
}

// ---- Endpoint dialog (this page owns it) ----

function vpnOpenEditEndpointModal() {
    const input = document.getElementById('vpnPublicEndpointInput');
    input.value = vpnConfiguredPublicEndpoint || '';
    const errBox = document.getElementById('vpnEndpointModalError');
    if (errBox) {
        errBox.style.display = 'none';
        errBox.textContent = '';
    }
    openModal('editEndpointModal');
}

async function vpnSubmitEditEndpoint() {
    const input = document.getElementById('vpnPublicEndpointInput');
    const newEndpoint = input.value.trim();
    const errBox = document.getElementById('vpnEndpointModalError');
    if (errBox) {
        errBox.style.display = 'none';
        errBox.textContent = '';
    }
    const submitBtn = document.getElementById('vpnEditEndpointSubmitBtn');
    submitBtn.disabled = true;

    try {
        await API.request('/api/vpn/config', {
            method: 'PUT',
            body: { public_endpoint: newEndpoint }
        });
        UI.toast(_('vpn_endpoint_updated_success'), 'success');
        closeModal('editEndpointModal');
        // The post-save refresh goes through the page's own status tick where there
        // is one: a second read path would paint without the page's authority fence
        // and could race the poll that is already in flight. A host without the boot
        // (the overview section on its own) keeps the plain overview load.
        if (typeof window !== 'undefined' && typeof window.vpnTickOnce === 'function') {
            await window.vpnTickOnce();
        } else {
            await vpnLoadOverview();
        }
    } catch (err) {
        const errMsg = vpnFormatApiError(err);
        if (errBox) {
            errBox.textContent = errMsg;
            errBox.style.display = 'block';
        }
        UI.toast(errMsg, 'error');
    } finally {
        submitBtn.disabled = false;
    }
}

// vpnModalFocusFallback answers where focus goes when the control that opened the
// endpoint dialog no longer exists. The dialog's opener is permanent, so this is the
// same control; the configuration region is revealed so it is visible.
function vpnModalFocusFallback() {
    const config = document.getElementById('vpn-configuration');
    if (config) config.open = true;
    return document.getElementById('vpn-edit-endpoint-btn');
}

if (typeof window !== 'undefined') {
    window.vpnModalFocusFallback = vpnModalFocusFallback;
}

// ---- Delegation ----

const VPN_OVERVIEW_ACTIONS = {
    'vpn-open-edit-endpoint': function () {
        vpnOpenEditEndpointModal();
    }
};

// The dialog close control is NOT in this map: on the merged page both dialogs are
// in the same document, so common.js owns one listener for it. Two sections
// handling the same action would close the same dialog twice.

function initVpnOverviewListeners() {
    if (typeof document === 'undefined') return;
    const root = (typeof document.querySelector === 'function' && (document.querySelector('#vpn-app') || document.querySelector('main'))) || document.body;
    if (!root || root._vpnOverviewBound || typeof root.addEventListener !== 'function') return;
    root._vpnOverviewBound = true;

    root.addEventListener('click', function (e) {
        const btn = e.target && e.target.closest ? e.target.closest('[data-action]') : null;
        if (!btn) return;
        const action = btn.dataset ? btn.dataset.action : (btn.getAttribute ? btn.getAttribute('data-action') : null);
        if (!action || !Object.prototype.hasOwnProperty.call(VPN_OVERVIEW_ACTIONS, action)) return;
        if (e && typeof e.preventDefault === 'function') e.preventDefault();
        VPN_OVERVIEW_ACTIONS[action](btn);
    });

    root.addEventListener('submit', function (e) {
        if (!e.target) return;
        const targetId = e.target.id || (e.target.closest ? (e.target.closest('form') || {}).id : null);
        if (targetId !== 'editEndpointForm') return;
        if (e && typeof e.preventDefault === 'function') e.preventDefault();
        vpnSubmitEditEndpoint();
    });
}

// ---- Anchor landing ----

// vpnLandOverviewAnchor reveals and focuses a fragment this page owns. It runs
// once after the first render: a later poll must not move focus under the
// operator. Configuration is revealed when the target is one of its fields, and
// a target that cannot take focus lands on its summary or the page heading.
//
// landingTarget is the id the page's resolver decided on. The resolver owns the
// legacy-id mapping, so a bookmark naming a dialog field still lands on the control
// that opens it even though this function never sees the raw fragment.
function vpnLandOverviewAnchor(landingTarget) {
    const rawId = (typeof landingTarget === 'string' && landingTarget) ? landingTarget : vpnOwnedAnchorId();
    if (!rawId) return null;
    // An id inside the endpoint dialog canonicalises to the control that opens it:
    // a fragment never opens a dialog by itself.
    const id = (typeof vpnCanonicalAnchorId === 'function') ? vpnCanonicalAnchorId(rawId) : rawId;
    const el = document.getElementById(id);
    if (!el) return null;
    const config = document.getElementById('vpn-configuration');
    if (config && config !== el && typeof config.contains === 'function' && config.contains(el)) {
        config.open = true;
    }
    // The opener lives in the configuration region, so revealing it is part of the
    // landing when the fragment named something inside the dialog it opens.
    if (id === 'vpn-edit-endpoint-btn' && config) {
        config.open = true;
    }
    const focusTarget = vpnIsFocusable(el) ? el : vpnNearestHeading(el, null);
    vpnScrollToTarget(el);
    vpnFocusIfFocusable(focusTarget);
    return id;
}

if (typeof document !== 'undefined') {
    initVpnOverviewListeners();
}

// The poll is started by the page boot (page.js), not here: Overview and the VPN
// Health headline read the SAME status sample on one tick, so the stream cannot be
// opened twice. Landing is the page boot's too - a jump, a cold fragment and a
// browser Back all reach vpnLandOverviewAnchor through it, and a poll tick never
// moves focus.

if (typeof window !== 'undefined') {
    window.vpnLoadOverview = vpnLoadOverview;
    window.vpnRenderSignals = vpnRenderSignals;
    window.vpnRenderConfiguration = vpnRenderConfiguration;
    window.vpnSetSignalValue = vpnSetSignalValue;
    window.vpnSetSignalSub = vpnSetSignalSub;
    window.vpnOpenEditEndpointModal = vpnOpenEditEndpointModal;
    window.vpnSubmitEditEndpoint = vpnSubmitEditEndpoint;
    window.initVpnOverviewListeners = initVpnOverviewListeners;
    window.vpnLandOverviewAnchor = vpnLandOverviewAnchor;
    // Kept for callers that still name the whole-surface refresh. On this document
    // that refresh IS the overview.
    window.vpnLoadData = vpnLoadOverview;
}
