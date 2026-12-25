/* ===== Amnezia Nexus — automatic Find Best SNIs workflow panel ===== */
/*
 * Page-local controller for the admin VLESS install dialog's Find Best SNIs
 * panel. One click on the opener starts the automatic run: the panel reads the
 * server's country, lets the server ensure the retained CrUX snapshot through
 * the existing licensed refresh path, and loops over bounded random batches
 * named by the server-issued run_id until the server reports suitable non-CDN
 * compatible recommendations or the run budget is exhausted. The server owns
 * the run's attempted set and 10-batch / 100-candidate budget; the panel never
 * sends candidate history. Each batch is scanned and classified by the existing
 * deployment-host scanner; the panel only renders the reported failure reasons
 * and hands the recommended rows to the existing evidence renderer. Nothing is
 * applied automatically: the operator still chooses an explicit "Use this
 * target" and confirms Install.
 */
(function (root) {
    'use strict';

    var WORKFLOW_SUFFIX = 'sni-workflow';
    var AUTO_SCAN_SUFFIX = 'auto-scan';
    var REFRESH_SWITCH_LITERAL = 'SNI_CATALOG_REFRESH_ENABLED';
    var DEFAULT_MAX_BATCHES = 10;

    // Batch failure reasons as data, mirroring the server's vocabulary. A
    // reason this build does not name still renders with the fallback label,
    // so a newly added server reason never disappears from the failure summary.
    var REASON_KEYS = {
        dns: 'sni_auto_reason_dns',
        too_many_addresses: 'sni_auto_reason_too_many_addresses',
        cdn: 'sni_auto_reason_cdn',
        unreachable: 'sni_auto_reason_unreachable',
        incompatible: 'sni_auto_reason_incompatible',
        partial: 'sni_auto_reason_partial',
        unknown: 'sni_auto_reason_unknown',
        disallowed: 'sni_auto_reason_disallowed',
        canceled: 'sni_auto_reason_canceled'
    };
    var REASON_ORDER = ['dns', 'too_many_addresses', 'cdn', 'unreachable', 'incompatible', 'partial', 'unknown', 'disallowed', 'canceled'];

    var bound = false;
    var runSeq = 0;
    var runAbort = null;
    var running = false;
    var runState = null;
    // True only while the panel status carries the automatic positive outcome
    // line, so a later report reclassification can retire exactly that line
    // without touching loading/progress/error statuses.
    var autoOutcomeVisible = false;

    function doc() { return root.document; }
    function byId(id) { return doc().getElementById(id); }

    function translate(key, vars) {
        var text = key;
        if (typeof root._ === 'function') {
            var resolved = root._(key);
            if (resolved !== null && resolved !== undefined) text = String(resolved);
        }
        if (vars) {
            Object.keys(vars).forEach(function (name) {
                text = text.split('{' + name + '}').join(String(vars[name]));
            });
        }
        return text;
    }

    function setText(node, value) {
        if (node) node.textContent = value === null || value === undefined ? '' : String(value);
    }

    function setHidden(node, hidden) {
        if (!node) return;
        if (hidden) node.setAttribute('hidden', '');
        else node.removeAttribute('hidden');
    }

    function clearChildren(node) {
        while (node && node.firstChild) node.removeChild(node.firstChild);
    }

    // The panel-level Details stays hidden while loading and is shown closed on
    // settle only when it holds real content, so no dead disclosure exists.
    function resetPanelDetails() {
        var details = byId('vlessSniDetails');
        if (!details) return;
        details.open = false;
        setHidden(details, true);
    }

    function panelDetailsHasContent() {
        var batch = byId('vlessSniBatchSection');
        if (batch && !batch.hidden) return true;
        var snapshot = byId('vlessSniSnapshotSection');
        if (snapshot && !snapshot.hidden) return true;
        var notice = byId('vlessSniReferenceNotice');
        if (notice && !notice.hidden) return true;
        var meta = byId('vlessScanMeta');
        return !!(meta && meta.childNodes.length > 0);
    }

    function syncPanelDetails(state) {
        var details = byId('vlessSniDetails');
        if (!details) return;
        if (state === 'loading' || state === 'closed') {
            details.open = false;
            setHidden(details, true);
            return;
        }
        if (panelDetailsHasContent()) {
            setHidden(details, false);
        } else {
            details.open = false;
            setHidden(details, true);
        }
    }

    function focusPanelTitle() {
        var title = byId('vlessSniPanelTitle');
        if (title && typeof title.focus === 'function') title.focus();
    }

    function isHiddenOrDetached(node) {
        if (!node || node === doc().body) return false;
        if (typeof doc().contains === 'function' && !doc().contains(node)) return true;
        for (var el = node; el && el.nodeType === 1; el = el.parentNode) {
            if (el.hasAttribute && el.hasAttribute('hidden')) return true;
        }
        return false;
    }

    function detailOf(err) {
        if (!err) return '';
        if (err.data && typeof err.data === 'object' && typeof err.data.detail === 'string' && err.data.detail) return err.data.detail;
        if (typeof err.message === 'string' && err.message) return err.message;
        return '';
    }

    function errorCodeOf(err) {
        if (!err || !err.data || typeof err.data !== 'object') return '';
        return typeof err.data.error === 'string' ? err.data.error : '';
    }

    function composeFailure(base, detail) { return detail ? base + ': ' + detail : base; }

    function malformedError() {
        var err = new Error('malformed automatic SNI response');
        err.malformed = true;
        return err;
    }

    // The shipped server page binds SERVER_ID as a top-level lexical constant in
    // its classic bootstrap script, so read the shared binding.
    function apiPath(suffix) {
        return '/api/servers/' + String(SERVER_ID) + '/reality/' + suffix;
    }

    function isCount(value) {
        return typeof value === 'number' && isFinite(value) && Math.floor(value) === value && value >= 0;
    }

    function isHostname(value) {
        return typeof value === 'string' && value.length > 0;
    }

    function isHostnameList(value) {
        return Array.isArray(value) && value.every(isHostname);
    }

    function validSnapshot(snapshot) {
        return !!snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot) &&
            typeof snapshot.month === 'string' &&
            typeof snapshot.stale === 'boolean' &&
            typeof snapshot.freshness_known === 'boolean' &&
            typeof snapshot.source_url === 'string' &&
            typeof snapshot.imported_at === 'string' &&
            typeof snapshot.attribution === 'string';
    }

    function validFailure(failure) {
        return !!failure && typeof failure === 'object' && !Array.isArray(failure) &&
            isHostname(failure.hostname) && typeof failure.reason === 'string' && failure.reason !== '' &&
            (failure.detail === undefined || typeof failure.detail === 'string');
    }

    function validWorkflowState(payload) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
        if (typeof payload.server_name !== 'string' || typeof payload.country !== 'string') return false;
        if (payload.country !== '' && !/^[a-z]{2}$/.test(payload.country)) return false;
        if (payload.snapshot !== null && !validSnapshot(payload.snapshot)) return false;
        return typeof payload.refresh_enabled === 'boolean';
    }

    // The automatic batch response is validated against the invariants the
    // renderer and selection path rely on: every recommended hostname and every
    // failure names a candidate of the reported batch, the report carries one
    // result per batch candidate, and only suitable candidates are marked
    // recommended. A response that contradicts itself is refused whole rather
    // than rendered as a partial truth.
    function validAutoBatch(payload, expectedRunId) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
        if (typeof payload.server_name !== 'string') return false;
        if (typeof payload.run_id !== 'string') return false;
        if (expectedRunId) {
            // A continuation may only report state for the run it named.
            if (payload.run_id !== expectedRunId) return false;
        } else if (!payload.blocked && payload.run_id === '') {
            return false;
        }
        if (typeof payload.country !== 'string' || (payload.country !== '' && !/^[a-z]{2}$/.test(payload.country))) return false;
        if (payload.snapshot !== null && payload.snapshot !== undefined && !validSnapshot(payload.snapshot)) return false;
        if (typeof payload.snapshot_refreshed !== 'boolean' || typeof payload.blocked !== 'boolean' || typeof payload.exhausted !== 'boolean') return false;
        if (payload.blocked_reason !== undefined && typeof payload.blocked_reason !== 'string') return false;
        if (!isCount(payload.batch_size) || !isCount(payload.max_batches) || !isCount(payload.max_candidates) || !isCount(payload.remaining)) return false;
        if (!isHostnameList(payload.batch) || !isHostnameList(payload.attempted) || !isHostnameList(payload.recommended)) return false;
        if (!Array.isArray(payload.failures) || !payload.failures.every(validFailure)) return false;
        if (payload.blocked) {
            return payload.batch.length === 0 && payload.failures.length === 0 && payload.recommended.length === 0 &&
                (payload.report === undefined || payload.report === null);
        }
        if (payload.batch.length === 0) {
            return payload.failures.length === 0 && payload.recommended.length === 0 && payload.exhausted === true &&
                payload.attempted.length <= payload.max_candidates;
        }
        // The server's cumulative attempted set must include every candidate
        // this batch reports as checked.
        var attemptedSet = {};
        payload.attempted.forEach(function (host) { attemptedSet[host] = true; });
        for (var b = 0; b < payload.batch.length; b += 1) {
            if (attemptedSet[payload.batch[b]] !== true) return false;
        }
        var report = payload.report;
        if (!report || typeof report !== 'object' || Array.isArray(report)) return false;
        if (typeof report.scanned_at !== 'string' || report.scanned_at === '') return false;
        if (typeof report.scope !== 'string' || report.scope === '') return false;
        if (!Array.isArray(report.results) || report.results.length !== payload.batch.length) return false;
        var batchSet = {};
        payload.batch.forEach(function (hostname) { batchSet[hostname] = true; });
        var resultFields = {};
        var flagged = [];
        for (var i = 0; i < report.results.length; i += 1) {
            var row = report.results[i];
            if (!row || typeof row !== 'object' || Array.isArray(row)) return false;
            if (!isHostname(row.domain) || !batchSet[row.domain] || resultFields[row.domain] === true) return false;
            resultFields[row.domain] = true;
            if (row.recommended === true) flagged.push(row.domain);
        }
        if (flagged.length !== payload.recommended.length) return false;
        for (var r = 0; r < payload.recommended.length; r += 1) {
            if (flagged.indexOf(payload.recommended[r]) === -1 || resultFields[payload.recommended[r]] !== true) return false;
        }
        var failureFields = {};
        for (var f = 0; f < payload.failures.length; f += 1) {
            var host = payload.failures[f].hostname;
            if (!batchSet[host] || failureFields[host] === true) return false;
            if (payload.recommended.indexOf(host) !== -1) return false;
            failureFields[host] = true;
        }
        // Every candidate of the batch is either recommended or a reported
        // failure: a row that vanished from both lists would be silently lost.
        return flagged.length + payload.failures.length === payload.batch.length;
    }

    function formatImported(raw) {
        var date = new Date(raw);
        if (isNaN(date.getTime())) return raw === null || raw === undefined ? '' : String(raw);
        var lang = (doc().documentElement && doc().documentElement.getAttribute('lang')) || 'en';
        try { return date.toLocaleString(lang); } catch (_) { return date.toLocaleString(); }
    }

    function freshnessOf(snapshot) {
        if (!snapshot || snapshot.freshness_known !== true) return 'unknown';
        return snapshot.stale === true ? 'stale' : 'current';
    }

    function freshnessClass(freshness) {
        return freshness === 'stale' ? 'badge-warn' : (freshness === 'current' ? 'badge-success' : 'badge-secondary');
    }

    function freshnessText(freshness) {
        if (freshness === 'stale') return translate('sni_catalog_freshness_stale');
        if (freshness === 'current') return translate('sni_catalog_freshness_current');
        return translate('sni_catalog_freshness_unknown');
    }

    function renderCountry(country) {
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        var known = typeof country === 'string' && country !== '';
        panel.dataset.countryState = known ? 'known' : 'unknown';
        setHidden(byId('vlessSniContext'), false);
        setText(byId('vlessSniCountryValue'), known ? country : '');
        setHidden(byId('vlessSniCountryValue'), !known);
        setHidden(byId('vlessSniCountryUnknown'), known);
        setHidden(byId('vlessSniReferenceNotice'), !known);
    }

    function renderSnapshot(snapshot) {
        var panel = byId('vlessSniPanel');
        if (!panel || !validSnapshot(snapshot)) return;
        panel.dataset.snapshotState = 'present';
        setHidden(byId('vlessSniSnapshotSection'), false);
        setHidden(byId('vlessSniSnapshotCompact'), false);
        setText(byId('vlessSniSnapshotMonth'), snapshot.month);
        var freshness = freshnessOf(snapshot);
        var badge = byId('vlessSniSnapshotFreshness');
        if (badge) {
            badge.className = 'badge ' + freshnessClass(freshness);
            badge.dataset.freshness = freshness;
            setText(badge, freshnessText(freshness));
        }
        setText(byId('vlessSniSnapshotSource'), snapshot.source_url);
        var importedEl = byId('vlessSniSnapshotImported');
        if (importedEl) {
            importedEl.setAttribute('datetime', snapshot.imported_at);
            setText(importedEl, translate('sni_catalog_imported_fmt', { value: formatImported(snapshot.imported_at) }));
        }
        setText(byId('vlessSniAttribution'), snapshot.attribution);
        setHidden(byId('vlessSniStaleNotice'), snapshot.stale !== true);
    }

    function setStatus(text) {
        autoOutcomeVisible = false;
        setText(byId('vlessSniPanelStatus'), text);
    }

    // Once the automatic result is no longer selectable, its positive outcome
    // line must stop inviting a choice. The renderer calls this when it
    // reclassifies or drops the report, leaving the state warning as the
    // single status.
    function retireAutoOutcome() {
        if (!autoOutcomeVisible) return;
        setStatus('');
    }

    function setError(text) {
        var node = byId('vlessSniError');
        if (!node) return;
        if (text) {
            node.removeAttribute('hidden');
            setText(node, text);
        } else {
            setText(node, '');
            node.setAttribute('hidden', '');
        }
    }

    // Only the FIRST occurrence of the literal becomes a <code> node. The gate
    // message and the server detail both name the switch, and two <code>
    // elements inside one error region make a locator ambiguous while telling
    // the operator nothing extra; later mentions stay plain text.
    function appendWithLiterals(node, text, literal) {
        String(text).split(literal).forEach(function (part, index) {
            if (index > 0) {
                if (index === 1) {
                    var code = doc().createElement('code');
                    code.setAttribute('dir', 'ltr');
                    code.textContent = literal;
                    node.appendChild(code);
                } else {
                    node.appendChild(doc().createTextNode(literal));
                }
            }
            if (part) node.appendChild(doc().createTextNode(part));
        });
    }

    // The disabled-refresh gate names the exact switch inside one <code> node
    // so the operator sees the literal identifier that has to change.
    function setLiteralError(text, detail) {
        var node = byId('vlessSniError');
        if (!node) return;
        clearChildren(node);
        node.removeAttribute('hidden');
        appendWithLiterals(node, composeFailure(text, detail), REFRESH_SWITCH_LITERAL);
    }

    function setRetryVisible(visible) { setHidden(byId('vlessSniActions'), !visible); }

    function settle(state) {
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        panel.dataset.state = state;
        panel.setAttribute('aria-busy', 'false');
        syncPanelDetails(state);
    }

    function hideResultSections() {
        setHidden(byId('vlessSniBatchSection'), true);
        setHidden(byId('vlessSniScanBlock'), true);
        clearChildren(byId('vlessSniBatchLog'));
        setText(byId('vlessSniFailureSummary'), '');
    }

    function hideAllSections() {
        setHidden(byId('vlessSniContext'), true);
        setHidden(byId('vlessSniSnapshotSection'), true);
        setHidden(byId('vlessSniSnapshotCompact'), true);
        setHidden(byId('vlessSniReferenceNotice'), true);
        hideResultSections();
        setText(byId('vlessSniSnapshotMonth'), '');
        setText(byId('vlessSniSnapshotSource'), '');
        setText(byId('vlessSniSnapshotImported'), '');
        setText(byId('vlessSniAttribution'), '');
        setHidden(byId('vlessSniStaleNotice'), true);
    }

    function reasonLabel(reason) {
        var key = REASON_KEYS[reason];
        return key ? translate(key) : translate('sni_auto_reason_unknown');
    }

    // breakdownText renders "label: count" parts in the fixed vocabulary order;
    // a reason the server adds later still appears at the end with the fallback
    // label instead of being dropped from the summary.
    function breakdownText(counts) {
        var parts = [];
        var seen = {};
        REASON_ORDER.forEach(function (reason) {
            var count = counts[reason] || 0;
            seen[reason] = true;
            if (count > 0) parts.push(reasonLabel(reason) + ': ' + count);
        });
        Object.keys(counts).forEach(function (reason) {
            if (!seen[reason] && counts[reason] > 0) parts.push(reasonLabel(reason) + ': ' + counts[reason]);
        });
        return parts.join(' · ');
    }

    function renderFailureSummary() {
        var summary = byId('vlessSniFailureSummary');
        if (!summary) return;
        var breakdown = breakdownText(runState.counts);
        setText(summary, translate('sni_auto_checked_counts', {
            checked: runState.checked,
            reasons: breakdown === '' ? translate('sni_auto_no_failures') : breakdown
        }));
    }

    // appendBatch renders one checked batch: a group per batch with each
    // candidate's failure reason, plus the cumulative failure summary. Live
    // region content is written only after the section is unhidden.
    function appendBatch(res, batchNo) {
        var section = byId('vlessSniBatchSection');
        var log = byId('vlessSniBatchLog');
        if (!section || !log) return;
        setHidden(section, false);
        var group = doc().createElement('li');
        group.className = 'sni-scan-item sni-auto-batch';
        group.dataset.batch = String(batchNo);
        var head = doc().createElement('div');
        head.className = 'sni-scan-item-head';
        var title = doc().createElement('strong');
        title.textContent = translate('sni_auto_batch_head', { batch: batchNo, count: res.batch.length });
        head.appendChild(title);
        group.appendChild(head);
        if (res.failures.length > 0) {
            var list = doc().createElement('ul');
            list.className = 'sni-auto-batch-list';
            res.failures.forEach(function (failure) {
                var item = doc().createElement('li');
                item.className = 'sni-auto-failure';
                item.dataset.domain = failure.hostname;
                item.dataset.reason = failure.reason;
                var name = doc().createElement('strong');
                name.setAttribute('dir', 'ltr');
                name.textContent = failure.hostname;
                item.appendChild(name);
                var badge = doc().createElement('span');
                badge.className = 'badge badge-warn';
                badge.textContent = reasonLabel(failure.reason);
                item.appendChild(badge);
                if (typeof failure.detail === 'string' && failure.detail !== '') {
                    var detail = doc().createElement('span');
                    detail.className = 'sni-scan-item-reason';
                    detail.textContent = failure.detail;
                    item.appendChild(detail);
                }
                list.appendChild(item);
            });
            group.appendChild(list);
        }
        log.appendChild(group);
        res.failures.forEach(function (failure) {
            runState.counts[failure.reason] = (runState.counts[failure.reason] || 0) + 1;
        });
        renderFailureSummary();
    }

    function setRunning(value) { running = value === true; }

    function handleBlocked(res) {
        var reason = res.blocked_reason || '';
        setStatus('');
        if (reason === 'country_unknown') {
            setError(translate('sni_auto_country_unknown'));
            setRetryVisible(false);
        } else if (reason === 'scan_busy' || reason === 'run_busy') {
            setError(translate('sni_auto_scan_busy'));
            setRetryVisible(true);
        } else if (reason === 'measurement_unavailable') {
            setError(translate('sni_scan_state_unavailable'));
            setRetryVisible(true);
        } else if (reason === 'ssh_unavailable' || reason === 'managed_inventory_unavailable') {
            setError(composeFailure(translate('sni_scan_state_unavailable'), reason));
            setRetryVisible(true);
        } else {
            setError(translate('sni_auto_scan_failed'));
            setRetryVisible(true);
        }
        setHidden(byId('vlessSniScanBlock'), true);
        settle('blocked');
    }

    function showRunError(message, detail, retryable) {
        setStatus('');
        setError(composeFailure(message, detail));
        setRetryVisible(retryable !== false);
        setHidden(byId('vlessSniScanBlock'), true);
        settle('error');
    }

    function handleRunFailure(err, isLoad) {
        var code = errorCodeOf(err);
        var detail = detailOf(err);
        if (code === 'sni_catalog_disabled') {
            // The owner's refresh switch blocks the automatic snapshot
            // download; name the exact switch and do not offer a blind retry.
            setStatus('');
            setLiteralError(translate('sni_server_refresh_disabled'), detail);
            setRetryVisible(false);
            setHidden(byId('vlessSniScanBlock'), true);
            settle('blocked');
            return;
        }
        if (code === 'sni_catalog_refresh_failed' || code === 'stale_snapshot') {
            showRunError(translate('sni_auto_snapshot_failed'), detail, true);
            return;
        }
        if (code === 'sni_auto_run_limit') {
            // Five retained runs still protect unexpired leases; Retry is
            // offered and starts a fresh run once one finishes or expires.
            showRunError(translate('sni_auto_run_limit'), detail, true);
            return;
        }
        showRunError(translate(isLoad ? 'sni_server_panel_load_failed' : 'sni_auto_scan_failed'), detail, true);
    }

    function finishFound(res) {
        var report = res.report;
        var rows = [];
        report.results.forEach(function (row) {
            if (res.recommended.indexOf(row.domain) !== -1) rows.push(row);
        });
        if (rows.length !== res.recommended.length || rows.length === 0) {
            showRunError(translate('sni_auto_scan_failed'), '', true);
            return;
        }
        var composed = {
            outcome: 'measured',
            scope: report.scope,
            engine_profile: typeof report.engine_profile === 'string' ? report.engine_profile : '',
            scanned_at: report.scanned_at,
            results: rows
        };
        if (typeof report.server_ip === 'string') composed.server_ip = report.server_ip;
        if (typeof report.server_country === 'string') composed.server_country = report.server_country;
        if (typeof report.server_asn === 'number') composed.server_asn = report.server_asn;
        if (typeof report.warning === 'string' && report.warning !== '') composed.warning = report.warning;
        setError('');
        setRetryVisible(false);
        setHidden(byId('vlessSniScanBlock'), false);
        // The renderer derives the dialog state from the composed report.
        // Only a selectable state keeps the positive outcome line; for a
        // non-selectable report (stale, unavailable, inconclusive, ...) the
        // derived state message in #vlessScanStatus is the single status.
        var derivedState = typeof root.presentVlessSniReport === 'function'
            ? root.presentVlessSniReport(composed)
            : 'unavailable';
        var selectable = typeof root.vlessSniStateSelectable === 'function'
            ? root.vlessSniStateSelectable(derivedState)
            : false;
        if (selectable) {
            setStatus(translate('sni_auto_found', { count: res.recommended.length, checked: runState.checked }));
            autoOutcomeVisible = true;
        } else {
            setStatus('');
        }
        settle('ready');
    }

    function finishExhausted() {
        setError('');
        if (runState.batches === 0 && runState.checked === 0) {
            setStatus(translate('sni_server_no_candidates'));
        } else {
            setStatus(translate('sni_auto_exhausted', { checked: runState.checked, batches: runState.batches }));
        }
        setRetryVisible(true);
        setHidden(byId('vlessSniScanBlock'), true);
        settle('exhausted');
    }

    function fetchWorkflowState(signal) {
        if (!root.API || typeof root.API.request !== 'function') return Promise.reject(new Error('API client unavailable'));
        var opts = { method: 'GET', silent: true };
        if (signal) opts.signal = signal;
        return root.API.request(apiPath(WORKFLOW_SUFFIX), opts).then(function (payload) {
            if (!validWorkflowState(payload)) throw malformedError();
            return payload;
        });
    }

    function postAutoBatch(body, signal) {
        if (!root.API || typeof root.API.post !== 'function') return Promise.reject(new Error('API client unavailable'));
        var opts = { silent: true };
        if (signal) opts.signal = signal;
        return root.API.post(apiPath(AUTO_SCAN_SUFFIX), body, opts);
    }

    async function runBatches(seq, signal, country) {
        var batchNo = 0;
        while (batchNo < runState.batchMax) {
            batchNo += 1;
            setStatus(translate('sni_auto_progress', {
                country: country,
                batch: batchNo,
                max_batches: runState.batchMax,
                checked: runState.checked,
                max_candidates: runState.maxCandidates
            }));
            var requestBody = runState.runId === '' ? { new_run: true } : { run_id: runState.runId };
            var payload;
            try {
                payload = await postAutoBatch(requestBody, signal);
            } catch (err) {
                if (seq !== runSeq) return;
                if (err && err.name === 'AbortError') return;
                if (err && err.malformed) { showRunError(translate('sni_auto_scan_failed'), '', true); return; }
                handleRunFailure(err, false);
                return;
            }
            if (seq !== runSeq) return;
            if (!validAutoBatch(payload, runState.runId)) { showRunError(translate('sni_auto_scan_failed'), '', true); return; }
            runState.runId = payload.run_id;
            if (payload.max_batches > 0) runState.batchMax = payload.max_batches;
            if (payload.max_candidates > 0) runState.maxCandidates = payload.max_candidates;
            if (payload.snapshot) renderSnapshot(payload.snapshot);
            if (payload.blocked) { handleBlocked(payload); return; }
            runState.attempted = payload.attempted.slice();
            runState.checked = payload.attempted.length;
            if (payload.batch.length > 0) {
                runState.batches = batchNo;
                appendBatch(payload, batchNo);
            }
            if (payload.recommended.length > 0) { finishFound(payload); return; }
            if (payload.exhausted || payload.batch.length === 0) { finishExhausted(); return; }
        }
        finishExhausted();
    }

    async function runAutomatic(seq, signal) {
        var state;
        try {
            state = await fetchWorkflowState(signal);
        } catch (err) {
            if (seq !== runSeq) return;
            if (err && err.name === 'AbortError') return;
            if (err && err.malformed) { showRunError(translate('sni_server_panel_load_failed'), '', true); return; }
            handleRunFailure(err, true);
            return;
        }
        if (seq !== runSeq) return;
        renderCountry(state.country);
        if (state.country === '') {
            setStatus('');
            setError(translate('sni_auto_country_unknown'));
            setRetryVisible(false);
            settle('blocked');
            return;
        }
        if (state.snapshot) renderSnapshot(state.snapshot);
        runState.country = state.country;
        await runBatches(seq, signal, state.country);
    }

    async function startAutomaticRun() {
        var panel = byId('vlessSniPanel');
        var opener = byId('vlessScanBtn');
        if (!panel || running) return;
        var activeBefore = doc().activeElement;
        runSeq += 1;
        var seq = runSeq;
        if (runAbort) {
            try { runAbort.abort(); } catch (_) {}
        }
        var controller = typeof root.AbortController === 'function' ? new root.AbortController() : null;
        runAbort = controller;
        setRunning(true);
        panel.hidden = false;
        if (opener) opener.setAttribute('aria-expanded', 'true');
        panel.dataset.state = 'loading';
        panel.setAttribute('aria-busy', 'true');
        panel.dataset.countryState = 'unknown';
        panel.dataset.snapshotState = 'none';
        setRetryVisible(false);
        setError('');
        hideAllSections();
        resetPanelDetails();
        setStatus(translate('policy_panel_loading'));
        runState = { runId: '', attempted: [], batchMax: DEFAULT_MAX_BATCHES, maxCandidates: 0, checked: 0, batches: 0, counts: {}, country: '' };
        if (typeof root.resetVlessSniRunEvidence === 'function') root.resetVlessSniRunEvidence();
        // A Retry trigger hidden by the reset must not drop focus to the body:
        // move it to the panel title while the live status announces progress.
        if (isHiddenOrDetached(activeBefore)) focusPanelTitle();
        var signal = controller ? controller.signal : null;
        try {
            await runAutomatic(seq, signal);
        } catch (err) {
            if (seq !== runSeq) return;
            if (err && err.name === 'AbortError') return;
            if (err && err.malformed) { showRunError(translate('sni_auto_scan_failed'), '', true); return; }
            handleRunFailure(err, false);
        } finally {
            if (seq === runSeq) {
                setRunning(false);
                runAbort = null;
            }
        }
    }

    function cancelRun() {
        runSeq += 1;
        if (runAbort) {
            try { runAbort.abort(); } catch (_) {}
            runAbort = null;
        }
        setRunning(false);
    }

    function resetPanelView() {
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        panel.hidden = true;
        panel.dataset.state = 'closed';
        panel.dataset.countryState = 'unknown';
        panel.dataset.snapshotState = 'none';
        panel.setAttribute('aria-busy', 'false');
        hideAllSections();
        resetPanelDetails();
        setStatus('');
        setError('');
        setRetryVisible(false);
        setText(byId('vlessSniCountryValue'), '');
        setHidden(byId('vlessSniCountryValue'), true);
        setHidden(byId('vlessSniCountryUnknown'), false);
        setHidden(byId('vlessSniReferenceNotice'), true);
    }

    function resetWorkflow() {
        cancelRun();
        resetPanelView();
        var opener = byId('vlessScanBtn');
        if (opener) opener.setAttribute('aria-expanded', 'false');
        if (typeof root.resetVlessSniRunEvidence === 'function') root.resetVlessSniRunEvidence();
    }

    function closePanel() {
        cancelRun();
        resetPanelView();
        var opener = byId('vlessScanBtn');
        if (opener) opener.setAttribute('aria-expanded', 'false');
    }

    function onOpenerClick() {
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        if (panel.hidden) {
            startAutomaticRun();
        } else {
            closePanel();
        }
    }

    function onModalEvent(event) {
        if (!event || !event.detail || event.detail.modalId !== 'installModal') return;
        resetWorkflow();
    }

    function initSniWorkflow() {
        if (bound) return false;
        var opener = byId('vlessScanBtn');
        var panel = byId('vlessSniPanel');
        if (!opener || !panel) return false;
        bound = true;
        opener.addEventListener('click', onOpenerClick);
        var retryBtn = byId('vlessSniRetryBtn');
        if (retryBtn) retryBtn.addEventListener('click', startAutomaticRun);
        doc().addEventListener('modal:open', onModalEvent);
        doc().addEventListener('modal:close', onModalEvent);
        return true;
    }

    // The evidence region's own Retry control restarts the automatic run, so
    // both retry controls mean the same thing.
    root.vlessSniRetryAction = startAutomaticRun;
    root.retireVlessSniAutoOutcome = retireAutoOutcome;
    root.initSniWorkflow = initSniWorkflow;
    if (root.document) {
        if (root.document.readyState === 'loading') {
            root.document.addEventListener('DOMContentLoaded', initSniWorkflow);
        } else {
            initSniWorkflow();
        }
    }
})(typeof self !== 'undefined' ? self : this);
