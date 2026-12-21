/* ===== Amnezia Nexus — country-aware Find Best SNIs workflow panel ===== */
/*
 * Page-local controller for the admin VLESS install dialog's integrated SNI
 * workflow panel. Opening the disclosure issues one read-only workflow GET;
 * explicit Authorize/Revoke confirmations persist per-server scan permissions;
 * an explicit refresh of a missing retained snapshot stays behind the existing
 * catalog refresh switch; and the existing scan controller is only invoked by
 * its own explicit scan control. Panel reads and actions never write the SNI
 * target input, probe an origin or change authorization on load.
 */
(function (root) {
    'use strict';

    var WORKFLOW_PREFIX = '/api/servers/';
    var REFRESH_ENDPOINT = '/api/admin/sni-catalog/refresh';
    var SCAN_DOMAINS_LITERAL = 'REALITY_SCAN_DOMAINS';

    // Structured refresh refusals returned before any catalog write commits.
    // Any other failure stays unconfirmed so a lost or unreadable answer is
    // never reported as proof that storage is unchanged.
    var REFRESH_REFUSALS = {
        invalid_parameter: { status: 400, key: 'sni_catalog_refresh_invalid' },
        forbidden: { status: 403, key: 'sni_catalog_refresh_failed' },
        sni_catalog_disabled: { status: 403, key: 'sni_catalog_refresh_disabled_now' },
        stale_snapshot: { status: 409, key: 'sni_catalog_refresh_stale' },
        sni_catalog_refresh_failed: { status: 502, key: 'sni_catalog_refresh_failed' }
    };

    var AUTH_ACTIONS = {
        authorize: { path: 'authorize', title: 'sni_auth_confirm_title', body: 'sni_auth_confirm_body', confirm: 'sni_auth_authorize_btn', variant: 'primary' },
        revoke: { path: 'revoke', title: 'sni_revoke_confirm_title', body: 'sni_revoke_confirm_body', confirm: 'sni_auth_revoke_btn', variant: 'danger' }
    };

    var bound = false;
    var state = null;
    var sessionSeq = 0;
    var loadSeq = 0;
    var loadAbort = null;
    var authInFlight = false;
    var refreshInFlight = false;
    // Authorization key of the grant view the panel last published, or null
    // before the current dialog session published one. Any read that replaces
    // the visible grant view compares against it, so a settled grant change
    // retires report-derived evidence even when another read superseded the
    // mutation's own reconciliation.
    var publishedAuthKey = null;
    // True after a grant mutation ended without an authoritative grant view
    // (unusable reply, lost acknowledgement or a failed read-back) and until a
    // read publishes one. A terminal read failure while this is pending cannot
    // confirm the grant view, so report-derived evidence and consent must be
    // retired before an operator can install with the old report.
    var authorizationUnconfirmed = false;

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

    function detailOf(err) {
        if (!err) return '';
        if (err.data && typeof err.data === 'object' && typeof err.data.detail === 'string' && err.data.detail) return err.data.detail;
        if (typeof err.message === 'string' && err.message) return err.message;
        return '';
    }

    function composeFailure(base, detail) { return detail ? base + ': ' + detail : base; }

    function malformedError() {
        var err = new Error('malformed workflow response');
        err.malformed = true;
        return err;
    }

    // The shipped server page binds SERVER_ID as a top-level lexical constant in
    // its classic bootstrap script. That binding is the page identity every
    // server-page controller consumes, and it is not a property on the global
    // object, so read the shared binding rather than a synthetic window field.
    function apiPath(suffix) {
        return WORKFLOW_PREFIX + String(SERVER_ID) + '/reality/' + suffix;
    }

    function notifyAuthorizationChanged() {
        if (typeof root.vlessSniAuthorizationChanged === 'function') root.vlessSniAuthorizationChanged();
    }

    function isCount(value) {
        return typeof value === 'number' && isFinite(value) && Math.floor(value) === value && value >= 0;
    }

    function validSnapshotMonth(value) {
        return value !== null && value !== undefined && /^\d{6}$/.test(String(value));
    }

    function formatImported(raw) {
        var date = new Date(raw);
        if (isNaN(date.getTime())) return raw === null || raw === undefined ? '' : String(raw);
        var lang = (doc().documentElement && doc().documentElement.getAttribute('lang')) || 'en';
        try { return date.toLocaleString(lang); } catch (_) { return date.toLocaleString(); }
    }

    function validSnapshotMeta(snapshot) {
        return !!snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot) &&
            typeof snapshot.month === 'string' &&
            typeof snapshot.stale === 'boolean' &&
            typeof snapshot.freshness_known === 'boolean' &&
            typeof snapshot.source_url === 'string' &&
            typeof snapshot.imported_at === 'string' &&
            typeof snapshot.attribution === 'string';
    }

    function validCandidate(candidate) {
        return !!candidate && typeof candidate === 'object' && !Array.isArray(candidate) &&
            typeof candidate.hostname === 'string' &&
            typeof candidate.origin === 'string' &&
            typeof candidate.popularity_bucket === 'number' && isFinite(candidate.popularity_bucket) &&
            typeof candidate.snapshot === 'string' &&
            typeof candidate.authorized === 'boolean' &&
            typeof candidate.global_authorized === 'boolean';
    }

    function validAuthorization(record) {
        return !!record && typeof record === 'object' && !Array.isArray(record) &&
            typeof record.domain === 'string' &&
            typeof record.country === 'string' &&
            typeof record.snapshot === 'string' &&
            typeof record.authorized_at === 'string';
    }

    function parseWorkflowState(payload) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
        if (typeof payload.server_name !== 'string' || typeof payload.country !== 'string') return null;
        if (typeof payload.server_host !== 'string' || typeof payload.host_fingerprint !== 'string') return null;
        if (payload.country !== '' && !/^[a-z]{2}$/.test(payload.country)) return null;
        if (payload.snapshot !== null && !validSnapshotMeta(payload.snapshot)) return null;
        if (typeof payload.refresh_enabled !== 'boolean') return null;
        if (!Array.isArray(payload.candidates) || !payload.candidates.every(validCandidate)) return null;
        if (!Array.isArray(payload.authorized) || !payload.authorized.every(validAuthorization)) return null;
        if (!isCount(payload.count) || !isCount(payload.total) ||
            !isCount(payload.limit) || !isCount(payload.global_authorized_count)) return null;
        if (typeof payload.scan_eligible !== 'boolean') return null;
        return payload;
    }

    function authorizationKey(data) {
        return data.authorized.map(function (record) { return record.domain; }).sort().join('\n');
    }

    function appendWithLiterals(node, text, literal) {
        String(text).split(literal).forEach(function (part, index) {
            if (index > 0) {
                var code = doc().createElement('code');
                code.setAttribute('dir', 'ltr');
                code.textContent = literal;
                node.appendChild(code);
            }
            if (part) node.appendChild(doc().createTextNode(part));
        });
    }

    function setAuthStatus(text) { setText(byId('vlessSniAuthStatus'), text); }

    function setRegionError(node, text) {
        if (!node) return;
        if (text) {
            node.removeAttribute('hidden');
            setText(node, text);
        } else {
            setText(node, '');
            node.setAttribute('hidden', '');
        }
    }

    function setAuthError(text) { setRegionError(byId('vlessSniAuthError'), text); }
    function setRefreshStatus(text) { setText(byId('vlessSniRefreshStatus'), text); }
    function setRefreshError(text) { setRegionError(byId('vlessSniRefreshError'), text); }

    function focusEl(node) {
        if (!node || node.disabled === true || typeof node.focus !== 'function') return false;
        try { node.focus(); return true; } catch (_) { return false; }
    }

    function focusPanelTitle() { focusEl(byId('vlessSniPanelTitle')); }

    // True when the active element cannot carry focus any more: nothing,
    // <body>, a detached row control or a control the busy transition just
    // disabled. The panel heading also counts as parked, because the busy
    // refresh transition moves focus there while its control is disabled.
    function focusNeedsRestore() {
        var active = doc().activeElement;
        if (!active || active === doc().body || active === doc().documentElement) return true;
        if (typeof doc().contains === 'function' && !doc().contains(active)) return true;
        if (active === byId('vlessSniPanelTitle')) return true;
        return active.disabled === true;
    }

    // Focus target after a refusal rebuilt every row: the rebuilt control for
    // the same domain in whatever state the server reports, then the authorized
    // heading, then the panel heading.
    function focusAuthControl(domain) {
        var actions = ['authorize', 'revoke'];
        for (var i = 0; i < actions.length; i += 1) {
            if (focusEl(findAuthControl(actions[i], domain))) return true;
        }
        if (focusEl(byId('vlessSniAuthHeading'))) return true;
        return focusEl(byId('vlessSniPanelTitle'));
    }

    // Return focus once a refresh settles. A control that stays usable takes it
    // back; a refusal that removes the control leaves it on the panel heading.
    function restoreRefreshFocus() {
        if (!focusNeedsRestore()) return;
        var refreshBtn = byId('vlessSniRefreshBtn');
        if (refreshBtn && refreshBtn.hidden !== true && refreshBtn.disabled !== true && focusEl(refreshBtn)) return;
        focusPanelTitle();
    }

    function hidePanelSections() {
        setHidden(byId('vlessSniContext'), true);
        setHidden(byId('vlessSniSnapshotSection'), true);
        setHidden(byId('vlessSniNoSnapshot'), true);
        setHidden(byId('vlessSniAuthorizedSection'), true);
        setHidden(byId('vlessSniScanBlock'), true);
        clearChildren(byId('vlessSniCandidates'));
        clearChildren(byId('vlessSniAuthorized'));
        clearChildren(byId('vlessSniAuthEmpty'));
        setText(byId('vlessSniSummary'), '');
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

    function findAuthorization(records, domain) {
        return records.find(function (record) { return record.domain === domain; }) || null;
    }

    function makeAuthButton(action, domain, describedId) {
        var btn = doc().createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-secondary btn-sm';
        btn.dataset.sniAuthAction = action;
        btn.dataset.domain = domain;
        btn.setAttribute('aria-describedby', describedId);
        btn.textContent = translate(action === 'authorize' ? 'sni_auth_authorize_btn' : 'sni_auth_revoke_btn');
        btn.addEventListener('click', function () { requestAuthorizationChange(action, domain); });
        return btn;
    }

    function renderCandidates(data) {
        var list = byId('vlessSniCandidates');
        if (!list) return;
        clearChildren(list);
        var hasCandidates = data.candidates.length > 0;
        setHidden(list, !hasCandidates);
        setHidden(byId('vlessSniNoCandidates'), hasCandidates);
        data.candidates.forEach(function (candidate, index) {
            var li = doc().createElement('li');
            li.className = 'sni-scan-item';
            li.dataset.hostname = candidate.hostname;
            li.dataset.authorized = candidate.authorized ? 'true' : 'false';
            li.dataset.globalAuthorized = candidate.global_authorized ? 'true' : 'false';
            var head = doc().createElement('div');
            head.className = 'sni-scan-item-head';
            var nameId = 'vlessSniCandidateName-' + index;
            var nameEl = doc().createElement('strong');
            nameEl.id = nameId;
            nameEl.setAttribute('dir', 'ltr');
            nameEl.textContent = candidate.hostname;
            head.appendChild(nameEl);
            var badge = doc().createElement('span');
            if (candidate.authorized) {
                badge.className = 'badge badge-success';
                badge.textContent = translate('sni_auth_badge');
                head.appendChild(badge);
                head.appendChild(makeAuthButton('revoke', candidate.hostname, nameId));
            } else if (candidate.global_authorized) {
                badge.className = 'badge badge-info';
                appendWithLiterals(badge, translate('sni_auth_global_badge'), SCAN_DOMAINS_LITERAL);
                head.appendChild(badge);
            } else {
                badge.className = 'badge badge-info';
                badge.textContent = translate('sni_catalog_reference_badge');
                head.appendChild(badge);
                head.appendChild(makeAuthButton('authorize', candidate.hostname, nameId));
            }
            li.appendChild(head);
            var meta = doc().createElement('div');
            meta.className = 'sni-scan-item-meta';
            var origin = doc().createElement('span');
            origin.className = 'sni-workflow-mono';
            origin.setAttribute('dir', 'ltr');
            origin.textContent = candidate.origin;
            meta.appendChild(origin);
            meta.appendChild(doc().createTextNode(' · ' + translate('sni_catalog_col_bucket') + ': ' + String(candidate.popularity_bucket)));
            if (candidate.authorized) {
                var record = findAuthorization(data.authorized, candidate.hostname);
                if (record) {
                    meta.appendChild(doc().createTextNode(' · ' + translate('sni_auth_provenance', {
                        country: record.country, snapshot: record.snapshot
                    })));
                }
            }
            li.appendChild(meta);
            list.appendChild(li);
        });
    }

    function renderSnapshotState(data) {
        var panel = byId('vlessSniPanel');
        var snapshotSection = byId('vlessSniSnapshotSection');
        var noSnapshot = byId('vlessSniNoSnapshot');
        if (data.country === '') {
            panel.dataset.snapshotState = 'none';
            setHidden(snapshotSection, true);
            setHidden(noSnapshot, true);
            setHidden(byId('vlessSniRefreshDisabled'), true);
            return;
        }
        var snapshot = data.snapshot;
        if (snapshot) {
            panel.dataset.snapshotState = 'present';
            setHidden(noSnapshot, true);
            setHidden(byId('vlessSniRefreshDisabled'), true);
            setHidden(snapshotSection, false);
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
            setText(byId('vlessSniSummary'), translate('sni_catalog_summary', {
                count: data.count, total: data.total, limit: data.limit
            }));
            renderCandidates(data);
            return;
        }
        panel.dataset.snapshotState = 'missing';
        setHidden(snapshotSection, true);
        setHidden(noSnapshot, false);
        setHidden(byId('vlessSniRefreshDisabled'), data.refresh_enabled === true);
        setText(byId('vlessSniNoSnapshotDesc'), translate('sni_server_no_snapshot_desc', { country: data.country }));
    }

    function renderAuthorized(data) {
        setHidden(byId('vlessSniAuthorizedSection'), false);
        var list = byId('vlessSniAuthorized');
        var empty = byId('vlessSniAuthEmpty');
        if (!list) return;
        clearChildren(list);
        clearChildren(empty);
        if (data.authorized.length === 0) {
            setHidden(list, true);
            var key = data.global_authorized_count === 0 ? 'sni_auth_no_any' : 'sni_auth_no_local';
            empty.removeAttribute('hidden');
            appendWithLiterals(empty, translate(key), SCAN_DOMAINS_LITERAL);
            return;
        }
        setHidden(empty, true);
        setHidden(list, false);
        data.authorized.forEach(function (record, index) {
            var li = doc().createElement('li');
            li.className = 'sni-scan-item sni-workflow-auth-item';
            li.dataset.domain = record.domain;
            var head = doc().createElement('div');
            head.className = 'sni-scan-item-head';
            var nameId = 'vlessSniAuthorizedName-' + index;
            var nameEl = doc().createElement('strong');
            nameEl.id = nameId;
            nameEl.setAttribute('dir', 'ltr');
            nameEl.textContent = record.domain;
            head.appendChild(nameEl);
            var badge = doc().createElement('span');
            badge.className = 'badge badge-success';
            badge.textContent = translate('sni_auth_badge');
            head.appendChild(badge);
            head.appendChild(makeAuthButton('revoke', record.domain, nameId));
            li.appendChild(head);
            var meta = doc().createElement('div');
            meta.className = 'sni-scan-item-meta';
            meta.textContent = translate('sni_auth_provenance', {
                country: record.country, snapshot: record.snapshot
            });
            li.appendChild(meta);
            list.appendChild(li);
        });
    }

    function syncActions() {
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        var authButtons = panel.querySelectorAll('button[data-sni-auth-action]');
        for (var i = 0; i < authButtons.length; i += 1) authButtons[i].disabled = authInFlight;
        var refreshBtn = byId('vlessSniRefreshBtn');
        if (refreshBtn) {
            var applicable = !!state && state.country !== '' && state.snapshot === null && state.refresh_enabled === true;
            if (applicable) setText(byId('vlessSniRefreshBtnText'), translate('sni_server_refresh_btn', { country: state.country }));
            refreshBtn.hidden = !applicable;
            refreshBtn.disabled = !applicable || authInFlight || refreshInFlight;
            // The spinner lives inside the button so it takes the shared
            // .btn .spinner dimensions and animation; only an in-flight refresh
            // shows it.
            var spinner = byId('vlessSniRefreshSpinner');
            if (spinner) {
                if (refreshInFlight) spinner.classList.remove('hidden');
                else spinner.classList.add('hidden');
            }
        }
        var scanBtn = byId('vlessScanRunBtn');
        if (scanBtn) {
            var eligible = !!state && state.scan_eligible === true;
            var region = byId('vlessScanRegion');
            scanBtn.disabled = !eligible || authInFlight || (!!region && region.dataset.state === 'loading');
            var zeroAny = !!state && state.authorized.length === 0 && state.global_authorized_count === 0;
            scanBtn.setAttribute('aria-describedby', zeroAny ? 'vlessSniAuthEmpty' : 'vlessScanScopeHint');
        }
    }

    function panelIsOpen() {
        var panel = byId('vlessSniPanel');
        return !!panel && !panel.hidden && panel.dataset.state !== 'closed';
    }

    // Single publication fence for every workflow read. Each read takes a
    // ticket carrying the current generation and disclosure session; a new
    // read, a grant settlement or a disclosure reset advances the generation
    // and aborts the outstanding request, so a response captured before a
    // later settlement can no longer publish over it.
    function invalidatePanelLoad() {
        loadSeq += 1;
        if (loadAbort) {
            try { loadAbort.abort(); } catch (_) {}
            loadAbort = null;
        }
    }

    function beginWorkflowRead() {
        invalidatePanelLoad();
        var controller = typeof root.AbortController === 'function' ? new root.AbortController() : null;
        loadAbort = controller;
        return { seq: loadSeq, session: sessionSeq, controller: controller };
    }

    function readIsCurrent(ticket) {
        return !!ticket && ticket.seq === loadSeq && ticket.session === sessionSeq;
    }

    function applyLoadedState(data, options) {
        var opts = options || {};
        state = data;
        publishedAuthKey = authorizationKey(data);
        authorizationUnconfirmed = false;
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        panel.dataset.state = 'ready';
        panel.setAttribute('aria-busy', 'false');
        setText(byId('vlessSniPanelStatus'), '');
        setHidden(byId('vlessSniLoadActions'), true);
        panel.dataset.refreshEnabled = data.refresh_enabled ? 'true' : 'false';
        panel.dataset.scanEligible = data.scan_eligible ? 'true' : 'false';
        var known = data.country !== '';
        panel.dataset.countryState = known ? 'known' : 'unknown';
        setHidden(byId('vlessSniContext'), false);
        setText(byId('vlessSniCountryValue'), known ? data.country : '');
        setHidden(byId('vlessSniCountryValue'), !known);
        setHidden(byId('vlessSniCountryUnknown'), known);
        setHidden(byId('vlessSniReferenceNotice'), !known);
        renderSnapshotState(data);
        renderAuthorized(data);
        setHidden(byId('vlessSniScanBlock'), false);
        syncActions();
        if (opts.focusTitle) focusPanelTitle();
    }

    // Publish a read's authoritative state. A current read that replaces the
    // grant view the panel last published settles report retirement when the
    // grant set actually changed, so the read that survives a superseded
    // mutation reconciliation still retires stale report-derived evidence.
    function publishLoadedState(data, options) {
        var previousKey = publishedAuthKey;
        applyLoadedState(data, options);
        if (previousKey !== null && previousKey !== publishedAuthKey) notifyAuthorizationChanged();
    }

    function showLoadError(detail) {
        state = null;
        var panel = byId('vlessSniPanel');
        if (!panel) return;
        panel.dataset.state = 'error';
        panel.setAttribute('aria-busy', 'false');
        panel.dataset.countryState = 'unknown';
        panel.dataset.snapshotState = 'none';
        panel.dataset.scanEligible = 'false';
        setText(byId('vlessSniPanelStatus'), composeFailure(translate('sni_server_panel_load_failed'), detail));
        setHidden(byId('vlessSniLoadActions'), false);
        hidePanelSections();
        if (authorizationUnconfirmed) notifyAuthorizationChanged();
        setAuthStatus('');
        setAuthError('');
        setRefreshStatus('');
        setRefreshError('');
        var scanRun = byId('vlessScanRunBtn');
        if (scanRun) scanRun.disabled = true;
        if (focusNeedsRestore()) focusEl(byId('vlessSniLoadRetryBtn'));
    }

    function fetchWorkflowState(signal) {
        if (!root.API || typeof root.API.request !== 'function') return Promise.reject(new Error('API client unavailable'));
        var opts = { method: 'GET', silent: true };
        if (signal) opts.signal = signal;
        return root.API.request(apiPath('sni-workflow'), opts).then(function (payload) {
            var parsed = parseWorkflowState(payload);
            if (!parsed) throw malformedError();
            return parsed;
        });
    }

    function loadWorkflow(options) {
        var opts = options || {};
        var panel = byId('vlessSniPanel');
        if (!panel) return Promise.resolve();
        var ticket = beginWorkflowRead();
        state = null;
        panel.dataset.state = 'loading';
        panel.dataset.scanEligible = 'false';
        panel.setAttribute('aria-busy', 'true');
        setText(byId('vlessSniPanelStatus'), translate('policy_panel_loading'));
        setHidden(byId('vlessSniLoadActions'), true);
        hidePanelSections();
        if (opts.clearMessages !== false) {
            setAuthStatus('');
            setAuthError('');
            setRefreshStatus('');
            setRefreshError('');
        }
        var requestOpts = { method: 'GET', silent: true };
        if (ticket.controller) requestOpts.signal = ticket.controller.signal;
        var request;
        if (!root.API || typeof root.API.request !== 'function') request = Promise.reject(new Error('API client unavailable'));
        else request = root.API.request(apiPath('sni-workflow'), requestOpts);
        return request.then(function (payload) {
            if (!readIsCurrent(ticket)) return;
            loadAbort = null;
            // A pending grant mutation owns the authorization view: a read
            // taken before it settled is not current and must not render as
            // though the panel were idle.
            if (authInFlight) return;
            var parsed = parseWorkflowState(payload);
            if (!parsed) { showLoadError(detailOf(malformedError())); return; }
            publishLoadedState(parsed, {});
        }).catch(function (err) {
            if (!readIsCurrent(ticket)) return;
            loadAbort = null;
            if (err && err.name === 'AbortError') return;
            if (authInFlight) return;
            showLoadError(detailOf(err));
        });
    }

    function findAuthControl(action, domain) {
        var buttons = doc().querySelectorAll('#vlessSniPanel button[data-sni-auth-action]');
        for (var i = 0; i < buttons.length; i += 1) {
            if (buttons[i].dataset.sniAuthAction === action && buttons[i].dataset.domain === domain) return buttons[i];
        }
        return null;
    }

    async function reconcileAfterAuthFailure(err, domain) {
        var detail = detailOf(err);
        setAuthStatus('');
        setAuthError(composeFailure(translate('sni_auth_failed'), detail));
        if (!panelIsOpen()) {
            state = null;
            return;
        }
        syncActions();
        var ticket = beginWorkflowRead();
        try {
            var fresh = await fetchWorkflowState(ticket.controller ? ticket.controller.signal : null);
            if (!readIsCurrent(ticket) || !panelIsOpen()) return;
            loadAbort = null;
            publishLoadedState(fresh, {});
            setAuthStatus('');
            setAuthError(composeFailure(translate('sni_auth_failed'), detail));
            syncActions();
            // The refusal rebuilt every row, so the control the operator
            // activated no longer exists. Restore focus on the rebuilt control
            // for the same domain, or the authorized/panel heading.
            if (focusNeedsRestore()) focusAuthControl(domain);
        } catch (reconcileErr) {
            if (!readIsCurrent(ticket) || !panelIsOpen()) return;
            loadAbort = null;
            if (reconcileErr && reconcileErr.name === 'AbortError') return;
            showLoadError(detailOf(reconcileErr));
        }
    }

    function commitAuthorizationState(parsed, action, domain) {
        // A settled grant mutation owns the authorization view: advance the
        // read generation and abort any outstanding read so a response taken
        // before this settlement cannot publish over it.
        invalidatePanelLoad();
        applyLoadedState(parsed, {});
        notifyAuthorizationChanged();
        setAuthError('');
        if (action === 'authorize') {
            setAuthStatus(translate('sni_auth_authorized', { domain: domain }));
            if (!focusEl(findAuthControl('revoke', domain))) {
                if (!focusEl(byId('vlessSniAuthHeading'))) focusPanelTitle();
            }
        } else {
            setAuthStatus(translate('sni_auth_revoked', { domain: domain }));
            if (!focusEl(findAuthControl('authorize', domain))) focusPanelTitle();
        }
        syncActions();
    }

    async function requestAuthorizationChange(action, domain) {
        var def = AUTH_ACTIONS[action];
        if (!state || authInFlight || !domain || !def) return;
        var session = sessionSeq;
        var serverName = state.server_name;
        // Bind the confirmation to the host identity this view presents. The
        // prompt names the same captured address and SSH host key fingerprint
        // the request carries, including an explicit unknown state, so a
        // replacement is identifiable before it can be confirmed.
        var hostIdentity = {
            server_host: state.server_host,
            host_fingerprint: state.host_fingerprint,
            host: state.server_host || translate('sni_auth_host_unknown'),
            fingerprint: state.host_fingerprint || translate('sni_auth_fingerprint_unknown')
        };
        var confirmed = false;
        if (root.UI && typeof root.UI.confirm === 'function') {
            confirmed = await root.UI.confirm({
                title: translate(def.title),
                message: translate(def.body, {
                    domain: domain, server: serverName,
                    host: hostIdentity.host, fingerprint: hostIdentity.fingerprint
                }),
                confirmText: translate(def.confirm),
                confirmVariant: def.variant
            });
        }
        if (!confirmed || session !== sessionSeq || !state || authInFlight) return;
        authInFlight = true;
        // Starting a grant mutation also fences reads already in flight: they
        // were taken before this settlement and must not publish over it.
        invalidatePanelLoad();
        setAuthError('');
        setAuthStatus('');
        syncActions();
        var endpoint = def.path === 'revoke' ? 'sni-authorizations/revoke' : 'sni-authorizations';
        var body = { domain: domain };
        // The operator's confirmation dialog is the explicit permission
        // attestation: only the confirmed authorize path sends it, never a
        // default, a load or an automatic action. The host identity shown by
        // the view travels with it so a stale confirmation cannot attest a
        // replacement host.
        if (action === 'authorize') {
            body.permission_confirmed = true;
            body.server_host = hostIdentity.server_host;
            body.host_fingerprint = hostIdentity.host_fingerprint;
        }
        var payload;
        try {
            payload = await root.API.post(apiPath(endpoint), body, { silent: true });
        } catch (err) {
            authInFlight = false;
            authorizationUnconfirmed = true;
            if (session !== sessionSeq) {
                // The answer arrived after the panel session ended; its failure
                // does not prove the grant is unchanged, so retire prior
                // report-derived evidence instead of leaving old consent live.
                notifyAuthorizationChanged();
            }
            if (!panelIsOpen()) return;
            await reconcileAfterAuthFailure(err, domain);
            return;
        }
        authInFlight = false;
        var parsed = parseWorkflowState(payload);
        if (!parsed) authorizationUnconfirmed = true;
        if (session !== sessionSeq) {
            // A resolved mutation committed in this install session even though
            // its panel session was closed; retire report-derived evidence and
            // choices, then reconcile any disclosure reopened while pending.
            notifyAuthorizationChanged();
            if (!panelIsOpen()) return;
            if (!parsed) {
                await reconcileAfterAuthFailure(malformedError(), domain);
                return;
            }
            commitAuthorizationState(parsed, action, domain);
            return;
        }
        if (!parsed) {
            await reconcileAfterAuthFailure(malformedError(), domain);
            return;
        }
        commitAuthorizationState(parsed, action, domain);
    }

    function isRefreshCount(value) {
        return typeof value === 'number' && isFinite(value) && Math.floor(value) === value &&
            value >= 0 && value <= 9007199254740991;
    }

    function assertRefreshBody(payload, country) {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw malformedError();
        if (typeof payload.country !== 'string' || payload.country !== country) throw malformedError();
        if (typeof payload.snapshot !== 'string' || !validSnapshotMonth(payload.snapshot)) throw malformedError();
        if (!isRefreshCount(payload.imported) || !isRefreshCount(payload.skipped)) throw malformedError();
        if (payload.reference_only !== true) throw malformedError();
        var strings = ['source_url', 'imported_at', 'attribution', 'bucket_note', 'country_note'];
        for (var i = 0; i < strings.length; i += 1) {
            if (typeof payload[strings[i]] !== 'string') throw malformedError();
        }
    }

    function refreshRefusalOf(err) {
        if (!err || err.malformed || typeof err.status !== 'number') return null;
        if (err.structuredErrorProvenance !== true) return null;
        var data = err.data;
        if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
        if (typeof data.error !== 'string' || typeof data.detail !== 'string') return null;
        if (!Object.prototype.hasOwnProperty.call(REFRESH_REFUSALS, data.error)) return null;
        var refusal = REFRESH_REFUSALS[data.error];
        return refusal.status === err.status ? refusal : null;
    }

    function handleRefreshFailure(err) {
        setRefreshStatus('');
        var refusal = refreshRefusalOf(err);
        if (!refusal) {
            setRefreshError(translate('sni_catalog_refresh_unconfirmed'));
            return;
        }
        setRefreshError(composeFailure(translate(refusal.key), detailOf(err)));
        if (err.data.error === 'sni_catalog_disabled') {
            if (state) state.refresh_enabled = false;
            var panel = byId('vlessSniPanel');
            if (panel) panel.dataset.refreshEnabled = 'false';
            setHidden(byId('vlessSniRefreshDisabled'), false);
        }
    }

    async function reloadAfterRefresh() {
        var ticket = beginWorkflowRead();
        try {
            var fresh = await fetchWorkflowState(ticket.controller ? ticket.controller.signal : null);
            if (!readIsCurrent(ticket)) return;
            loadAbort = null;
            if (authInFlight) return;
            publishLoadedState(fresh, {});
            syncActions();
            focusPanelTitle();
        } catch (err) {
            if (!readIsCurrent(ticket)) return;
            loadAbort = null;
            if (err && err.name === 'AbortError') return;
            if (authInFlight) return;
            showLoadError(detailOf(err));
        }
    }

    async function requestRefresh() {
        if (!state || refreshInFlight || authInFlight) return;
        if (state.country === '' || state.snapshot !== null || state.refresh_enabled !== true) return;
        var session = sessionSeq;
        var country = state.country;
        var refreshBtn = byId('vlessSniRefreshBtn');
        var hadRefreshFocus = !!refreshBtn && doc().activeElement === refreshBtn;
        refreshInFlight = true;
        setRefreshError('');
        setRefreshStatus(translate('sni_catalog_refresh_busy', { country: country }));
        // The control is disabled while the request is in flight, which would
        // drop keyboard focus to <body>. Park it on the panel heading; success,
        // removal and failure each decide where it belongs next.
        if (hadRefreshFocus) focusPanelTitle();
        syncActions();
        var request;
        if (!root.API || typeof root.API.post !== 'function') request = Promise.reject(new Error('API client unavailable'));
        else request = root.API.post(REFRESH_ENDPOINT, { country: country }, {
            silent: true, structuredErrorProvenance: true, structuredSuccessProvenance: true
        });
        try {
            var ack = await request;
            if (session !== sessionSeq) return;
            if (!ack || typeof ack !== 'object' || ack.structuredSuccessProvenance !== true) throw malformedError();
            assertRefreshBody(ack.data, country);
            refreshInFlight = false;
            setRefreshStatus(translate('sni_catalog_refresh_success', {
                country: ack.data.country, snapshot: ack.data.snapshot,
                imported: ack.data.imported, skipped: ack.data.skipped
            }));
            setRefreshError('');
            syncActions();
            await reloadAfterRefresh();
        } catch (err) {
            if (session !== sessionSeq) return;
            refreshInFlight = false;
            handleRefreshFailure(err);
            syncActions();
            restoreRefreshFocus();
        }
    }

    function closePanel() {
        // A pending grant mutation in this install session may still commit
        // after the disclosure collapses; an unconfirmed mutation whose
        // reconciliation read this collapse abandons is likewise not known to
        // have left the grants intact. Retire prior report-derived evidence and
        // choices in both cases, preserving manually entered targets. Keep the
        // unconfirmed marker across the toggle so reopening cannot present the
        // pre-settlement read as current. Clearing the published state first
        // keeps the retired report from offering a scan action while closed.
        state = null;
        if (authInFlight || authorizationUnconfirmed) notifyAuthorizationChanged();
        sessionSeq += 1;
        invalidatePanelLoad();
        refreshInFlight = false;
        var panel = byId('vlessSniPanel');
        var opener = byId('vlessScanBtn');
        if (panel) {
            panel.hidden = true;
            panel.dataset.state = 'closed';
            panel.dataset.scanEligible = 'false';
        }
        if (opener) opener.setAttribute('aria-expanded', 'false');
        var scanRun = byId('vlessScanRunBtn');
        if (scanRun) scanRun.disabled = true;
        var refreshBtn = byId('vlessSniRefreshBtn');
        if (refreshBtn) {
            refreshBtn.hidden = true;
            refreshBtn.disabled = true;
        }
    }

    function onOpenerClick() {
        var panel = byId('vlessSniPanel');
        var opener = byId('vlessScanBtn');
        if (!panel || !opener) return;
        if (panel.hidden) {
            panel.hidden = false;
            opener.setAttribute('aria-expanded', 'true');
            sessionSeq += 1;
            loadWorkflow({ clearMessages: true });
        } else {
            closePanel();
        }
    }

    function onScanRunClick() {
        if (!state || authInFlight || state.scan_eligible !== true) return;
        if (typeof root.startVlessSniScan === 'function') root.startVlessSniScan();
    }

    function resetWorkflow() {
        sessionSeq += 1;
        invalidatePanelLoad();
        refreshInFlight = false;
        state = null;
        publishedAuthKey = null;
        authorizationUnconfirmed = false;
        var panel = byId('vlessSniPanel');
        var opener = byId('vlessScanBtn');
        if (opener) opener.setAttribute('aria-expanded', 'false');
        if (!panel) return;
        panel.hidden = true;
        panel.dataset.state = 'closed';
        panel.dataset.countryState = 'unknown';
        panel.dataset.snapshotState = 'none';
        panel.dataset.refreshEnabled = 'false';
        panel.dataset.scanEligible = 'false';
        panel.removeAttribute('aria-busy');
        setText(byId('vlessSniPanelStatus'), '');
        setHidden(byId('vlessSniLoadActions'), true);
        hidePanelSections();
        setText(byId('vlessSniCountryValue'), '');
        setHidden(byId('vlessSniCountryValue'), true);
        setHidden(byId('vlessSniCountryUnknown'), false);
        setHidden(byId('vlessSniReferenceNotice'), true);
        setHidden(byId('vlessSniRefreshDisabled'), true);
        setRefreshStatus('');
        setRefreshError('');
        setAuthStatus('');
        setAuthError('');
        var refreshBtn = byId('vlessSniRefreshBtn');
        if (refreshBtn) {
            refreshBtn.hidden = true;
            refreshBtn.disabled = true;
        }
        var spinner = byId('vlessSniRefreshSpinner');
        if (spinner) spinner.classList.add('hidden');
        var scanRun = byId('vlessScanRunBtn');
        if (scanRun) scanRun.disabled = true;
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
        var retryBtn = byId('vlessSniLoadRetryBtn');
        if (retryBtn) retryBtn.addEventListener('click', function () { loadWorkflow({ clearMessages: true }); });
        var refreshBtn = byId('vlessSniRefreshBtn');
        if (refreshBtn) refreshBtn.addEventListener('click', requestRefresh);
        var scanRun = byId('vlessScanRunBtn');
        if (scanRun) scanRun.addEventListener('click', onScanRunClick);
        doc().addEventListener('modal:open', onModalEvent);
        doc().addEventListener('modal:close', onModalEvent);
        return true;
    }

    // The scan controller asks this before starting a scan, so the panel's
    // authoritative eligibility also fences the evidence region's retry button.
    function workflowAllowsScan() {
        return !authInFlight && !!state && state.scan_eligible === true;
    }

    // True while a grant mutation is dispatched or ended without an
    // authoritative grant view. A report and a choice made from it were
    // measured under the grant view the panel last published, so from the
    // confirmed POST dispatch through settlement that consent is temporarily
    // unusable for Install instead of being erased: a winning read that proves
    // the grants unchanged restores it, while a changed grant, terminal read
    // failure or collapse still retires the report. A deliberate manual target
    // does not depend on the published grant view.
    function reportConsentBlocked() {
        return authInFlight || authorizationUnconfirmed;
    }

    root.initSniWorkflow = initSniWorkflow;
    root.vlessSniWorkflowAllowsScan = workflowAllowsScan;
    root.vlessSniWorkflowReportConsentBlocked = reportConsentBlocked;
    if (root.document) {
        if (root.document.readyState === 'loading') {
            root.document.addEventListener('DOMContentLoaded', initSniWorkflow);
        } else {
            initSniWorkflow();
        }
    }
})(typeof self !== 'undefined' ? self : this);
