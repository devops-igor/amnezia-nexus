/* ===== Amnezia Nexus — VLESS SNI scan evidence & explicit target selection ===== */
//
// Presents the scan evidence inside the existing deployment dialog and lets the
// administrator choose a candidate explicitly: a scan never writes the SNI
// input, and only a click on an offered candidate replaces it. Evidence that is
// stale, of unknown origin, or measured from the panel host instead of the
// deployment environment is shown but cannot be selected.

// Evidence older than this is stale and cannot be selected. The symmetric
// window tolerates ordinary clock skew between the panel and the browser.
const VLESS_SNI_FRESHNESS_MS = 10 * 60 * 1000;

// Result status vocabulary as data. An unknown status falls through to the
// rejected entry, so a status this build does not know is never offered.
const VLESS_SNI_RESULT_STATUS = {
    ok: { labelKey: 'sni_scan_status_compatible', badge: 'badge-success' },
    tls_failed: { labelKey: 'sni_scan_status_incompatible', badge: 'badge-danger' },
    rejected_geo_mismatch: { labelKey: 'sni_scan_status_rejected', badge: 'badge-warn' },
    dns_failed: { labelKey: 'sni_scan_status_rejected', badge: 'badge-warn' },
    canceled: { labelKey: 'sni_scan_status_cancelled', badge: 'badge-warn' },
};
const VLESS_SNI_UNKNOWN_RESULT_STATUS = { labelKey: 'sni_scan_status_rejected', badge: 'badge-warn' };

// Dialog states as data: each names the message that says what it means and
// what the operator can do. Only these states offer candidate selection.
const VLESS_SNI_STATES = {
    idle: { messageKey: '', selectable: false },
    loading: { messageKey: 'sni_scan_state_loading', selectable: false },
    cancelled: { messageKey: 'sni_scan_state_cancelled', selectable: false },
    error: { messageKey: 'sni_scan_state_error', selectable: false },
    unavailable: { messageKey: 'sni_scan_state_unavailable', selectable: false },
    empty: { messageKey: 'sni_scan_state_empty', selectable: false },
    all_rejected: { messageKey: 'sni_scan_state_all_rejected', selectable: false },
    stale: { messageKey: 'sni_scan_state_stale', selectable: false },
    partial: { messageKey: 'sni_scan_state_partial', selectable: true },
    complete: { messageKey: 'sni_scan_state_complete', selectable: true },
};

let vlessSniState = 'idle';
let vlessSniReport = null;
let vlessSniSelected = '';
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

// Only a measurement taken from the deployment environment (through the SSH
// tunnel) is selectable; panel-side and unknown origins are unavailable.
function vlessSniOrigin(report) {
    if (!report || report.provider_absent || report.not_measured) {
        return { key: 'provider_absent', selectable: false, detailKey: 'sni_scan_unavailable_provider_absent' };
    }
    if (report.fallback_to_panel || report.scope === 'panel_side_proximity') {
        return {
            key: 'panel',
            selectable: false,
            detailKey: report.fallback_to_panel ? 'sni_scan_unavailable_panel_fallback' : 'sni_scan_unavailable_panel',
        };
    }
    if (report.scope === 'ssh_tunneled_proximity') {
        return { key: 'ssh_tunnel', selectable: true, detailKey: '' };
    }
    return { key: 'unknown', selectable: false, detailKey: 'sni_scan_unavailable_unknown_origin' };
}

function vlessSniOriginLabel(origin) {
    if (origin.key === 'ssh_tunnel') return vlessSniLabel('sni_scan_origin_ssh_tunnel');
    if (origin.key === 'panel') return vlessSniLabel('sni_scan_origin_panel');
    return vlessSniLabel('sni_scan_origin_unknown');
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
    if (!vlessSniOrigin(report).selectable) return 'unavailable';
    if (!vlessSniIsFresh(report, nowMs)) return 'stale';
    const results = vlessSniResults(report);
    if (results.length === 0) return 'empty';
    const compatible = results.filter(function(r) { return r && r.status === 'ok'; }).length;
    if (compatible === 0) return 'all_rejected';
    if (compatible < results.length) return 'partial';
    return 'complete';
}

function vlessSniMessage(state, report, detail) {
    const results = vlessSniResults(report);
    const compatible = results.filter(function(r) { return r && r.status === 'ok'; }).length;
    if (state === 'partial') {
        return vlessSniLabel('sni_scan_state_partial', {
            compatible: compatible,
            rejected: results.length - compatible,
        });
    }
    if (state === 'complete') {
        return vlessSniLabel('sni_scan_state_complete', { compatible: compatible });
    }
    if (state === 'error') {
        return vlessSniLabel('sni_scan_state_error', { detail: detail || '' });
    }
    return VLESS_SNI_STATES[state] ? vlessSniLabel(VLESS_SNI_STATES[state].messageKey) : '';
}

function vlessSniCompatDetails(result) {
    if (!result || (result.status !== 'ok' && result.status !== 'tls_failed')) return '';
    const parts = [
        'TLS 1.3 ' + (result.tls13 ? '✓' : '✗'),
        'X25519 ' + (result.x25519 ? '✓' : '✗'),
        'ALPN ' + (result.alpn ? result.alpn : '—') + (result.alpn_h2 ? ' ✓' : ' ✗'),
    ];
    if (result.curve) parts.push('curve ' + result.curve);
    return parts.join(' · ');
}

function vlessSniResultRow(result, selectable) {
    const domain = String((result && result.domain) || '');
    const status = String((result && result.status) || '');
    const statusMeta = Object.prototype.hasOwnProperty.call(VLESS_SNI_RESULT_STATUS, status)
        ? VLESS_SNI_RESULT_STATUS[status]
        : VLESS_SNI_UNKNOWN_RESULT_STATUS;
    const compatible = status === 'ok';

    const li = document.createElement('li');
    li.className = 'sni-scan-item';
    li.dataset.domain = domain;
    li.dataset.status = status;
    li.dataset.selected = (vlessSniSelected && vlessSniSelected === domain) ? 'true' : 'false';

    const head = document.createElement('div');
    head.className = 'sni-scan-item-head';
    const name = document.createElement('strong');
    name.textContent = domain;
    head.appendChild(name);

    const badge = document.createElement('span');
    badge.className = 'badge ' + statusMeta.badge;
    badge.textContent = vlessSniLabel(statusMeta.labelKey);
    head.appendChild(badge);

    if (selectable && compatible) {
        const useBtn = document.createElement('button');
        useBtn.type = 'button';
        useBtn.className = 'btn btn-secondary btn-sm sni-scan-use';
        useBtn.dataset.sniSelect = domain;
        useBtn.setAttribute('aria-pressed', (vlessSniSelected === domain) ? 'true' : 'false');
        useBtn.textContent = vlessSniLabel('sni_scan_use_button');
        useBtn.addEventListener('click', function() { selectVlessSniCandidate(domain); });
        head.appendChild(useBtn);
    }
    li.appendChild(head);

    const metaParts = [];
    if (typeof result.rtt_ms === 'number' && Number.isFinite(result.rtt_ms)) {
        metaParts.push(vlessSniLabel('sni_scan_row_duration', { ms: result.rtt_ms }));
    } else {
        metaParts.push(vlessSniLabel('sni_scan_row_duration_unavailable'));
    }
    if (typeof result.sample_count === 'number' && Number.isFinite(result.sample_count) && result.sample_count > 0) {
        metaParts.push(vlessSniLabel('sni_scan_row_samples', { count: result.sample_count }));
    } else {
        metaParts.push(vlessSniLabel('sni_scan_row_not_probed'));
    }
    if (result.country || result.asn) {
        metaParts.push([result.country || '', result.asn ? 'AS' + result.asn : ''].filter(Boolean).join(' · '));
    }
    const meta = document.createElement('div');
    meta.className = 'sni-scan-item-meta';
    meta.textContent = metaParts.join(' · ');
    li.appendChild(meta);

    const compat = vlessSniCompatDetails(result);
    if (compat) {
        const compatEl = document.createElement('div');
        compatEl.className = 'sni-scan-item-meta';
        compatEl.textContent = vlessSniLabel('sni_scan_row_compatibility', { details: compat });
        li.appendChild(compatEl);
    }

    const reason = (typeof result.reason === 'string') ? result.reason : '';
    if (!compatible) {
        const reasonEl = document.createElement('div');
        reasonEl.className = 'sni-scan-item-reason';
        reasonEl.textContent = vlessSniLabel('sni_scan_rejection_reason', {
            reason: reason || vlessSniLabel(statusMeta.labelKey),
        });
        li.appendChild(reasonEl);
    } else if (reason) {
        const noteEl = document.createElement('div');
        noteEl.className = 'sni-scan-item-reason';
        noteEl.textContent = vlessSniLabel('sni_scan_row_note', { note: reason });
        li.appendChild(noteEl);
    }
    return li;
}

function vlessSniAppendMeta(metaEl, text) {
    const item = document.createElement('div');
    item.className = 'sni-scan-meta-item';
    item.textContent = text;
    metaEl.appendChild(item);
}

function vlessSniRenderMeta(metaEl, state, report) {
    metaEl.textContent = '';
    if (!report) return;
    const origin = vlessSniOrigin(report);
    vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_origin_value', {
        origin: vlessSniOriginLabel(origin),
    }));

    const timeItem = document.createElement('div');
    timeItem.className = 'sni-scan-meta-item';
    timeItem.appendChild(document.createTextNode(vlessSniLabel('sni_scan_measured_at_label') + ': '));
    const timeEl = document.createElement('time');
    if (typeof report.scanned_at === 'string' && report.scanned_at !== '') {
        timeEl.setAttribute('datetime', report.scanned_at);
        const parsed = new Date(report.scanned_at);
        timeEl.textContent = Number.isFinite(parsed.getTime())
            ? parsed.toLocaleString()
            : vlessSniLabel('sni_scan_measured_at_unknown');
    } else {
        timeEl.textContent = vlessSniLabel('sni_scan_measured_at_unknown');
    }
    timeItem.appendChild(timeEl);
    metaEl.appendChild(timeItem);

    const results = vlessSniResults(report);
    let maxSamples = 0;
    results.forEach(function(r) {
        if (r && typeof r.sample_count === 'number' && Number.isFinite(r.sample_count) && r.sample_count > maxSamples) {
            maxSamples = r.sample_count;
        }
    });
    vlessSniAppendMeta(metaEl, maxSamples > 0
        ? vlessSniLabel('sni_scan_samples', { count: maxSamples })
        : vlessSniLabel('sni_scan_samples_none'));

    if (origin.key === 'ssh_tunnel') {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_duration_scope_tunnel'));
    } else if (origin.key === 'panel') {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_duration_scope_panel'));
    } else if (results.length > 0) {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_duration_scope_unknown'));
    }

    if (report.server_ip) {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_server_endpoint', { ip: report.server_ip }));
    }
    if (report.server_country || report.server_asn) {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_geo_note'));
    }
    if (state === 'unavailable' && origin.detailKey) {
        vlessSniAppendMeta(metaEl, vlessSniLabel(origin.detailKey));
    }
    if (report.warning) {
        vlessSniAppendMeta(metaEl, vlessSniLabel('sni_scan_diagnostic_warning', { warning: report.warning }));
    }
}

function vlessSniRenderActions(actionsEl, state) {
    actionsEl.textContent = '';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary btn-sm';
    if (state === 'loading') {
        btn.id = 'vlessScanCancelBtn';
        btn.textContent = vlessSniLabel('sni_scan_cancel_button');
        btn.addEventListener('click', cancelVlessSniScan);
    } else {
        btn.id = 'vlessScanRetryBtn';
        btn.textContent = vlessSniLabel('sni_scan_retry_button');
        btn.addEventListener('click', startVlessSniScan);
    }
    actionsEl.appendChild(btn);
}

function vlessSniRender(state, options) {
    const opts = options || {};
    const def = VLESS_SNI_STATES[state] ? VLESS_SNI_STATES[state] : VLESS_SNI_STATES.idle;
    vlessSniState = state;

    const region = vlessSniEl('vlessScanRegion');
    if (!region) return;
    const statusEl = vlessSniEl('vlessScanStatus');
    const metaEl = vlessSniEl('vlessScanMeta');
    const actionsEl = vlessSniEl('vlessScanActions');
    const resultsEl = vlessSniEl('vlessScanResults');
    const scanBtn = vlessSniEl('vlessScanBtn');
    if (scanBtn) scanBtn.disabled = (state === 'loading');

    if (state === 'idle') {
        region.hidden = true;
        delete region.dataset.state;
        if (statusEl) statusEl.textContent = '';
        if (metaEl) metaEl.textContent = '';
        if (actionsEl) actionsEl.textContent = '';
        if (resultsEl) resultsEl.textContent = '';
        return;
    }

    // Reveal the region before writing its live content, so the state message
    // and the candidates that arrived with it are announced, not only painted.
    region.hidden = false;
    region.dataset.state = state;

    const report = opts.report || null;
    if (statusEl) {
        let message = vlessSniMessage(state, report, opts.detail);
        if (opts.announcement) message = message ? message + ' ' + opts.announcement : opts.announcement;
        statusEl.textContent = message;
    }
    if (metaEl) vlessSniRenderMeta(metaEl, state, report);
    if (actionsEl) vlessSniRenderActions(actionsEl, state);
    if (resultsEl) {
        resultsEl.textContent = '';
        vlessSniResults(report).forEach(function(result) {
            resultsEl.appendChild(vlessSniResultRow(result, def.selectable));
        });
    }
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
        vlessSniRender(freshState, { report: vlessSniReport });
        return false;
    }
    const target = vlessSniResults(vlessSniReport).find(function(r) {
        return r && r.domain === domain && r.status === 'ok';
    });
    if (!target) return false;
    const input = vlessSniEl('installVlessSni');
    if (input) input.value = domain;
    vlessSniSelected = domain;
    vlessSniRender(freshState, {
        report: vlessSniReport,
        announcement: vlessSniLabel('sni_scan_selected_announcement', { domain: domain }),
    });
    return true;
}

function onVlessSniInputChanged() {
    const input = vlessSniEl('installVlessSni');
    if (!input) return;
    const value = String(input.value || '').trim();
    if (vlessSniSelected && value !== vlessSniSelected) {
        vlessSniSelected = '';
        if (vlessSniReport) vlessSniRender(vlessSniState, { report: vlessSniReport });
    }
}

function cancelVlessSniScan() {
    if (vlessSniState !== 'loading') return;
    if (vlessSniAbort) {
        const controller = vlessSniAbort;
        vlessSniAbort = null;
        vlessSniRequestSeq++;
        try {
            controller.abort();
        } catch (err) {
            // Already superseded by the sequence check.
        }
    } else {
        vlessSniRequestSeq++;
    }
    vlessSniReport = null;
    vlessSniSelected = '';
    vlessSniRender('cancelled', {});
}

// Clear the evidence when the deployment dialog opens. The SNI input is left as
// the administrator left it; only the previous session's evidence and any
// in-flight scan are retired.
function resetVlessSniScanEvidence() {
    if (vlessSniAbort) {
        const controller = vlessSniAbort;
        vlessSniAbort = null;
        vlessSniRequestSeq++;
        try {
            controller.abort();
        } catch (err) {
            // Already superseded by the sequence check.
        }
    } else {
        vlessSniRequestSeq++;
    }
    vlessSniReport = null;
    vlessSniSelected = '';
    vlessSniRender('idle', {});
}

async function startVlessSniScan() {
    const seq = ++vlessSniRequestSeq;
    if (vlessSniAbort) {
        try {
            vlessSniAbort.abort();
        } catch (err) {
            // Superseded by this new scan.
        }
    }
    const controller = (typeof AbortController === 'function') ? new AbortController() : null;
    vlessSniAbort = controller;
    vlessSniReport = null;
    vlessSniSelected = '';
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
        vlessSniRender('error', { detail: vlessSniLabel('sni_scan_empty_response') });
        return;
    }
    vlessSniReport = res;
    vlessSniRender(vlessSniClassify(res, Date.now()), { report: res });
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
