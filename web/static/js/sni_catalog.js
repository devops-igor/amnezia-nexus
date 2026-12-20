/* Admin controller for the retained CrUX reference catalog page (#1134).
 *
 * The catalog is reference data only. This controller binds the two forms and
 * renders the stored entries the search API returns; it never contacts an
 * origin, never reads or writes authorized scan targets and never offers a row
 * as a selection, link or action. Every server value is inserted as text.
 *
 * Network contract: on load the controller performs zero requests and starts
 * no timer or polling. The only endpoints it may call are the catalog search
 * GET and, only when the server-rendered card says refresh is enabled, the
 * catalog refresh POST. A successful refresh never triggers another request:
 * the operator searches again explicitly. Only a structured panel JSON refusal
 * that precedes the store commit is reported as leaving the stored catalog
 * unchanged; a lost, unreadable or non-envelope acknowledgement is reported as
 * unconfirmed, and the success-only Search hint belongs to the acknowledged
 * attempt only.
 */
(function (root) {
    'use strict';

    var SEARCH_ENDPOINT = '/api/admin/sni-catalog/search';
    var REFRESH_ENDPOINT = '/api/admin/sni-catalog/refresh';

    // Structured refresh refusals that the handler and store return before any
    // write can commit. The HTTP status is paired with each code so an
    // unreadable body, a proxy page or an unexpected status is never treated
    // as proof that the stored catalog is unchanged.
    var REFRESH_REFUSALS = {
        invalid_parameter: { status: 400, key: 'sni_catalog_refresh_invalid' },
        forbidden: { status: 403, key: 'sni_catalog_refresh_failed' },
        sni_catalog_disabled: { status: 403, key: 'sni_catalog_refresh_disabled_now' },
        stale_snapshot: { status: 409, key: 'sni_catalog_refresh_stale' },
        sni_catalog_refresh_failed: { status: 502, key: 'sni_catalog_refresh_failed' }
    };

    var searchSequence = 0;
    var searchInFlight = false;
    var refreshInFlight = false;
    var bound = false;

    function doc() {
        return root.document;
    }

    function byId(id) {
        return doc().getElementById(id);
    }

    function translate(key, vars) {
        var text = '';
        if (typeof root._ === 'function') {
            var resolved = root._(key);
            text = resolved === null || resolved === undefined ? key : String(resolved);
        } else {
            text = key;
        }
        if (vars) {
            Object.keys(vars).forEach(function (name) {
                text = text.split('{' + name + '}').join(String(vars[name]));
            });
        }
        return text;
    }

    function setText(node, value) {
        if (!node) {
            return;
        }
        node.textContent = value === null || value === undefined ? '' : String(value);
    }

    function setHidden(node, hidden) {
        if (!node) {
            return;
        }
        if (hidden) {
            node.setAttribute('hidden', '');
        } else {
            node.removeAttribute('hidden');
        }
    }

    function setClass(node, name, present) {
        if (!node) {
            return;
        }
        if (present) {
            node.classList.add(name);
        } else {
            node.classList.remove(name);
        }
    }

    function malformedError() {
        var err = new Error('malformed catalog response');
        err.malformed = true;
        return err;
    }

    function detailOf(err) {
        if (!err || err.malformed) {
            return '';
        }
        if (err.data && typeof err.data === 'object') {
            if (typeof err.data.detail === 'string' && err.data.detail) {
                return err.data.detail;
            }
        }
        if (typeof err.message === 'string' && err.message) {
            return err.message;
        }
        return '';
    }

    function composeFailure(base, detail) {
        return detail ? base + ': ' + detail : base;
    }

    function formatImported(raw) {
        var date = new Date(raw);
        if (isNaN(date.getTime())) {
            return raw === null || raw === undefined ? '' : String(raw);
        }
        var lang = (doc().documentElement && doc().documentElement.getAttribute('lang')) || 'en';
        try {
            return date.toLocaleString(lang);
        } catch (_) {
            return date.toLocaleString();
        }
    }

    function makeElement(tag, className, text) {
        var node = doc().createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined) {
            node.textContent = text === null || text === undefined ? '' : String(text);
        }
        return node;
    }

    function ensureFocusNotBody(target) {
        var active = doc().activeElement;
        if (!active || active === doc().body || active === doc().documentElement || active.disabled === true) {
            if (target && typeof target.focus === 'function' && target.disabled !== true) {
                target.focus();
            }
        }
    }

    function initSNICatalog() {
        if (bound) {
            return false;
        }
        var card = byId('sniCatalogCard');
        if (!card) {
            return false;
        }
        bound = true;

        var titleHeading = byId('sniCatalogTitle');
        var searchForm = byId('sniCatalogSearchForm');
        var queryInput = byId('sniCatalogQuery');
        var countryInput = byId('sniCatalogCountry');
        var searchBtn = byId('sniCatalogSearchBtn');
        var searchSpinner = byId('sniCatalogSearchSpinner');
        var summary = byId('sniCatalogSummary');
        var searchError = byId('sniCatalogSearchError');
        var results = byId('sniCatalogResults');
        var staleNotice = byId('sniCatalogStaleNotice');
        var truncatedHint = byId('sniCatalogTruncatedHint');
        var tableWrap = byId('sniCatalogTableWrap');
        var tableBody = byId('sniCatalogRows');
        var emptyBlock = byId('sniCatalogEmpty');
        var emptyTitle = byId('sniCatalogEmptyTitle');
        var emptyDesc = byId('sniCatalogEmptyDesc');
        var dataNotes = byId('sniCatalogDataNotes');

        var refreshForm = byId('sniCatalogRefreshForm');
        var refreshCountry = byId('sniCatalogRefreshCountry');
        var refreshSnapshot = byId('sniCatalogRefreshSnapshot');
        var refreshBtn = byId('sniCatalogRefreshBtn');
        var refreshSpinner = byId('sniCatalogRefreshSpinner');
        var refreshDisabledHint = byId('sniCatalogRefreshDisabledHint');
        var refreshStatus = byId('sniCatalogRefreshStatus');
        var refreshError = byId('sniCatalogRefreshError');
        var refreshSearchHint = byId('sniCatalogRefreshSearchHint');

        if (!searchForm || !refreshForm) {
            return false;
        }

        function refreshEnabled() {
            return card.getAttribute('data-refresh-enabled') === 'true';
        }

        function clearSearchError() {
            setText(searchError, '');
        }

        function showSearchFailure(message) {
            searchForm.setAttribute('data-state', 'error');
            setText(searchError, message);
        }

        function clearRows() {
            while (tableBody.firstChild) {
                tableBody.removeChild(tableBody.firstChild);
            }
        }

        function restoreSummary(snapshot) {
            setText(summary, snapshot.text);
            ['count', 'total', 'limit'].forEach(function (attr) {
                var previous = snapshot[attr];
                if (previous === null || previous === undefined) {
                    summary.removeAttribute('data-' + attr);
                } else {
                    summary.setAttribute('data-' + attr, previous);
                }
            });
        }

        function setSummary(count, total, limit) {
            setText(summary, translate('sni_catalog_summary', {
                count: count,
                total: total,
                limit: limit
            }));
            summary.setAttribute('data-count', String(count));
            summary.setAttribute('data-total', String(total));
            summary.setAttribute('data-limit', String(limit));
        }

        function idleSummary() {
            setText(summary, translate('sni_catalog_idle_hint'));
            summary.removeAttribute('data-count');
            summary.removeAttribute('data-total');
            summary.removeAttribute('data-limit');
        }

        function applyNotes(payload, clearMissing) {
            if (!payload || typeof payload !== 'object') {
                return;
            }
            var fields = [
                ['attribution', 'sniCatalogAttribution'],
                ['bucket_note', 'sniCatalogBucketNote'],
                ['country_note', 'sniCatalogCountryNote']
            ];
            var updated = false;
            fields.forEach(function (pair) {
                var value = payload[pair[0]];
                if (typeof value === 'string') {
                    setText(byId(pair[1]), value);
                    updated = true;
                } else if (clearMissing) {
                    setText(byId(pair[1]), '');
                    updated = true;
                }
            });
            if (!updated) {
                return;
            }
            var any = fields.some(function (pair) {
                var node = byId(pair[1]);
                return node && node.textContent !== '';
            });
            setHidden(dataNotes, !any);
        }

        function validEntry(entry) {
            if (!entry || typeof entry !== 'object') {
                return false;
            }
            var textFields = ['hostname', 'origin', 'country', 'snapshot', 'source_url', 'imported_at'];
            for (var i = 0; i < textFields.length; i += 1) {
                if (typeof entry[textFields[i]] !== 'string') {
                    return false;
                }
            }
            return typeof entry.popularity_bucket === 'number' && isFinite(entry.popularity_bucket);
        }

        function assertSearchBody(payload) {
            if (!payload || typeof payload !== 'object' || !Array.isArray(payload.entries)) {
                throw malformedError();
            }
            if (payload.catalog !== undefined && payload.catalog !== null && !Array.isArray(payload.catalog)) {
                throw malformedError();
            }
            for (var i = 0; i < payload.entries.length; i += 1) {
                if (!validEntry(payload.entries[i])) {
                    throw malformedError();
                }
            }
        }

        function freshnessOf(entry, metaByKey) {
            var key = String(entry.country) + '\n' + String(entry.snapshot);
            var meta = Object.prototype.hasOwnProperty.call(metaByKey, key) ? metaByKey[key] : null;
            if (meta && meta.stale === true) {
                return 'stale';
            }
            if (meta && meta.stale === false) {
                return 'current';
            }
            return 'unknown';
        }

        function freshnessClass(freshness) {
            if (freshness === 'stale') {
                return 'badge-warn';
            }
            if (freshness === 'current') {
                return 'badge-success';
            }
            return 'badge-secondary';
        }

        function freshnessText(freshness) {
            if (freshness === 'stale') {
                return translate('sni_catalog_freshness_stale');
            }
            if (freshness === 'current') {
                return translate('sni_catalog_freshness_current');
            }
            return translate('sni_catalog_freshness_unknown');
        }

        function metaIndex(catalog) {
            var index = {};
            if (!Array.isArray(catalog)) {
                return index;
            }
            catalog.forEach(function (meta) {
                if (!meta || typeof meta !== 'object') {
                    return;
                }
                index[String(meta.country) + '\n' + String(meta.snapshot)] = meta;
            });
            return index;
        }

        function buildRow(entry, metaByKey) {
            var freshness = freshnessOf(entry, metaByKey);
            var row = doc().createElement('tr');
            row.className = 'sni-catalog-row';
            row.setAttribute('data-hostname', entry.hostname);
            row.setAttribute('data-origin', entry.origin);
            row.setAttribute('data-country', entry.country);
            row.setAttribute('data-bucket', String(entry.popularity_bucket));
            row.setAttribute('data-snapshot', entry.snapshot);
            row.setAttribute('data-freshness', freshness);
            row.setAttribute('data-imported-at', entry.imported_at);

            var originCell = doc().createElement('td');
            var hostname = makeElement('strong', 'sni-catalog-hostname', entry.hostname);
            hostname.setAttribute('dir', 'ltr');
            var origin = makeElement('span', 'sni-catalog-origin font-mono', entry.origin);
            origin.setAttribute('dir', 'ltr');
            originCell.appendChild(hostname);
            originCell.appendChild(origin);
            row.appendChild(originCell);

            var countryCell = makeElement('td', 'sni-catalog-country', entry.country);
            countryCell.setAttribute('dir', 'ltr');
            row.appendChild(countryCell);

            var bucketCell = makeElement('td', 'sni-catalog-bucket', String(entry.popularity_bucket));
            bucketCell.setAttribute('data-bucket', String(entry.popularity_bucket));
            row.appendChild(bucketCell);

            var snapshotCell = doc().createElement('td');
            var snapshot = makeElement('span', 'sni-catalog-snapshot', entry.snapshot);
            snapshot.setAttribute('dir', 'ltr');
            var freshnessBadge = makeElement(
                'span',
                'sni-catalog-freshness badge ' + freshnessClass(freshness),
                freshnessText(freshness)
            );
            freshnessBadge.setAttribute('data-freshness', freshness);
            snapshotCell.appendChild(snapshot);
            snapshotCell.appendChild(freshnessBadge);
            row.appendChild(snapshotCell);

            var provenanceCell = makeElement('td', 'sni-catalog-provenance');
            var source = makeElement('span', 'sni-catalog-source font-mono', entry.source_url);
            source.setAttribute('dir', 'ltr');
            var imported = makeElement(
                'time',
                'sni-catalog-imported',
                translate('sni_catalog_imported_fmt', { value: formatImported(entry.imported_at) })
            );
            imported.setAttribute('datetime', entry.imported_at);
            imported.setAttribute('dir', 'ltr');
            provenanceCell.appendChild(source);
            provenanceCell.appendChild(imported);
            row.appendChild(provenanceCell);

            return row;
        }

        function showEmpty(kind, submittedCountry) {
            emptyBlock.setAttribute('data-empty-kind', kind);
            if (kind === 'no-snapshot') {
                setText(emptyTitle, translate('sni_catalog_empty_no_snapshot_title'));
                setText(
                    emptyDesc,
                    submittedCountry
                        ? translate('sni_catalog_empty_no_snapshot_desc_country', { country: submittedCountry })
                        : translate('sni_catalog_empty_no_snapshot_desc_all')
                );
            } else {
                setText(emptyTitle, translate('sni_catalog_empty_no_match_title'));
                setText(emptyDesc, translate('sni_catalog_empty_no_match_desc'));
            }
            setHidden(emptyBlock, false);
        }

        function renderSearchSuccess(payload, submittedCountry) {
            var entries = payload.entries;
            var catalog = Array.isArray(payload.catalog) ? payload.catalog : [];
            var count = typeof payload.count === 'number' && isFinite(payload.count) ? payload.count : entries.length;
            var total = typeof payload.total === 'number' && isFinite(payload.total) ? payload.total : entries.length;
            var limit = typeof payload.limit === 'number' && isFinite(payload.limit) ? payload.limit : 50;
            var anyStale = catalog.some(function (meta) {
                return meta && meta.stale === true;
            });

            setText(searchError, '');
            setText(staleNotice, anyStale ? translate('sni_catalog_stale_notice') : '');
            setSummary(count, total, limit);
            applyNotes(payload, true);

            if (entries.length === 0) {
                clearRows();
                setHidden(tableWrap, true);
                setHidden(truncatedHint, true);
                var kind = catalog.length === 0 ? 'no-snapshot' : 'no-match';
                showEmpty(kind, submittedCountry);
                results.setAttribute('data-state', kind === 'no-snapshot' ? 'no-snapshot' : 'empty');
                results.setAttribute('data-prior-results', 'false');
                results.setAttribute('aria-busy', 'false');
                searchForm.setAttribute('data-state', 'idle');
                return;
            }

            var metaByKey = metaIndex(catalog);
            clearRows();
            entries.forEach(function (entry) {
                tableBody.appendChild(buildRow(entry, metaByKey));
            });
            setHidden(emptyBlock, true);
            emptyBlock.removeAttribute('data-empty-kind');
            setHidden(tableWrap, false);
            if (total > count) {
                setText(truncatedHint, translate('sni_catalog_truncated_hint', { limit: limit }));
                setHidden(truncatedHint, false);
            } else {
                setText(truncatedHint, '');
                setHidden(truncatedHint, true);
            }
            results.setAttribute('data-state', 'results');
            results.setAttribute('data-prior-results', 'false');
            results.setAttribute('aria-busy', 'false');
            searchForm.setAttribute('data-state', 'idle');
        }

        function renderSearchFailure(err, priorSummary) {
            var hasPrior = tableBody.children.length > 0 && !tableWrap.hidden;
            results.setAttribute('data-state', 'error');
            results.setAttribute('data-prior-results', hasPrior ? 'true' : 'false');
            results.setAttribute('aria-busy', 'false');
            if (hasPrior) {
                restoreSummary(priorSummary);
            } else {
                clearRows();
                setHidden(tableWrap, true);
                setHidden(emptyBlock, true);
                emptyBlock.removeAttribute('data-empty-kind');
                setText(emptyTitle, '');
                setText(emptyDesc, '');
                setText(staleNotice, '');
                setText(truncatedHint, '');
                setHidden(truncatedHint, true);
                setHidden(dataNotes, true);
                idleSummary();
            }
            var key = hasPrior ? 'sni_catalog_search_failed_kept' : 'sni_catalog_search_failed';
            showSearchFailure(composeFailure(translate(key), detailOf(err)));
        }

        function validateSearch() {
            queryInput.removeAttribute('aria-invalid');
            countryInput.removeAttribute('aria-invalid');

            var query = (queryInput.value === null || queryInput.value === undefined ? '' : String(queryInput.value)).trim();
            if (query.length > 128) {
                queryInput.setAttribute('aria-invalid', 'true');
                queryInput.focus();
                showSearchFailure(translate('sni_catalog_invalid_query'));
                return null;
            }
            var country = (countryInput.value === null || countryInput.value === undefined ? '' : String(countryInput.value)).trim().toLowerCase();
            countryInput.value = country;
            if (country !== '' && !/^[a-z]{2}$/.test(country)) {
                countryInput.setAttribute('aria-invalid', 'true');
                countryInput.focus();
                showSearchFailure(translate('sni_catalog_invalid_country'));
                return null;
            }
            return { query: query, country: country };
        }

        function searchWith(params) {
            var queryString = new URLSearchParams();
            queryString.set('q', params.query);
            if (params.country) {
                queryString.set('country', params.country);
            }
            var url = SEARCH_ENDPOINT + '?' + queryString.toString();
            if (!root.API || typeof root.API.request !== 'function') {
                return Promise.reject(new Error('API client unavailable'));
            }
            return root.API.request(url, { method: 'GET', silent: true });
        }

        function submitSearch(event) {
            event.preventDefault();
            if (searchInFlight) {
                return;
            }
            clearSearchError();
            var params = validateSearch();
            if (!params) {
                return;
            }

            var sequence = ++searchSequence;
            searchInFlight = true;
            var restoreFocus = doc().activeElement === searchBtn;
            var priorSummary = {
                text: summary.textContent,
                count: summary.getAttribute('data-count'),
                total: summary.getAttribute('data-total'),
                limit: summary.getAttribute('data-limit')
            };

            var hadRows = tableBody.children.length > 0 && !tableWrap.hidden;
            searchForm.setAttribute('data-state', 'loading');
            searchBtn.disabled = true;
            searchBtn.setAttribute('aria-busy', 'true');
            searchSpinner.classList.remove('hidden');
            results.setAttribute('data-state', 'loading');
            results.setAttribute('aria-busy', 'true');
            setText(summary, translate('sni_catalog_searching'));
            if (hadRows) {
                // The prior rows stay visible while the new search is in flight.
                setHidden(tableWrap, false);
            } else {
                setHidden(emptyBlock, true);
            }

            searchWith(params).then(function (payload) {
                if (sequence !== searchSequence) {
                    return;
                }
                assertSearchBody(payload);
                renderSearchSuccess(payload, params.country);
            }).catch(function (err) {
                if (sequence !== searchSequence) {
                    return;
                }
                if (err && err.malformed) {
                    renderSearchFailure(err, priorSummary);
                    return;
                }
                renderSearchFailure(err, priorSummary);
            }).then(function () {
                if (sequence !== searchSequence) {
                    return;
                }
                searchInFlight = false;
                searchBtn.disabled = false;
                searchBtn.removeAttribute('aria-busy');
                searchSpinner.classList.add('hidden');
                if (restoreFocus && doc().activeElement === doc().body) {
                    searchBtn.focus();
                }
            });
        }

        function setRefreshError(message) {
            setText(refreshStatus, '');
            setClass(refreshStatus, 'settings-notice-success', false);
            setText(refreshError, message);
        }

        function refreshDisabledState() {
            card.setAttribute('data-refresh-enabled', 'false');
            refreshForm.setAttribute('data-state', 'disabled');
            refreshForm.removeAttribute('aria-busy');
            refreshCountry.disabled = true;
            refreshSnapshot.disabled = true;
            refreshBtn.disabled = true;
            refreshSpinner.classList.add('hidden');
            setHidden(refreshDisabledHint, false);
        }

        function validSnapshot(value) {
            if (!/^\d{6}$/.test(value)) {
                return false;
            }
            var month = parseInt(value.slice(4, 6), 10);
            return month >= 1 && month <= 12;
        }

        function validateRefresh() {
            refreshCountry.removeAttribute('aria-invalid');
            refreshSnapshot.removeAttribute('aria-invalid');

            var country = (refreshCountry.value === null || refreshCountry.value === undefined ? '' : String(refreshCountry.value)).trim().toLowerCase();
            refreshCountry.value = country;
            if (!/^[a-z]{2}$/.test(country)) {
                refreshCountry.setAttribute('aria-invalid', 'true');
                refreshCountry.focus();
                refreshForm.setAttribute('data-state', 'error');
                setRefreshError(translate('sni_catalog_invalid_country'));
                return null;
            }
            var snapshot = (refreshSnapshot.value === null || refreshSnapshot.value === undefined ? '' : String(refreshSnapshot.value)).trim();
            refreshSnapshot.value = snapshot;
            if (snapshot !== '' && !validSnapshot(snapshot)) {
                refreshSnapshot.setAttribute('aria-invalid', 'true');
                refreshSnapshot.focus();
                refreshForm.setAttribute('data-state', 'error');
                setRefreshError(translate('sni_catalog_invalid_snapshot'));
                return null;
            }
            return { country: country, snapshot: snapshot };
        }

        function isRefreshCount(value) {
            return typeof value === 'number' && isFinite(value) &&
                Math.floor(value) === value && value >= 0 && value <= 9007199254740991;
        }

        function assertRefreshBody(payload, request) {
            if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
                throw malformedError();
            }
            if (typeof payload.country !== 'string' || !/^[a-z]{2}$/.test(payload.country) ||
                payload.country !== request.country) {
                throw malformedError();
            }
            if (typeof payload.snapshot !== 'string' || !validSnapshot(payload.snapshot)) {
                throw malformedError();
            }
            if (request.snapshot && payload.snapshot !== request.snapshot) {
                throw malformedError();
            }
            if (!isRefreshCount(payload.imported) || !isRefreshCount(payload.skipped)) {
                throw malformedError();
            }
            if (payload.reference_only !== true) {
                throw malformedError();
            }
            var requiredStrings = ['source_url', 'imported_at', 'attribution', 'bucket_note', 'country_note'];
            for (var i = 0; i < requiredStrings.length; i += 1) {
                if (typeof payload[requiredStrings[i]] !== 'string') {
                    throw malformedError();
                }
            }
        }

        function isPanelErrorEnvelope(data) {
            if (!data || typeof data !== 'object' || Array.isArray(data)) {
                return false;
            }
            return Object.prototype.hasOwnProperty.call(data, 'error') &&
                typeof data.error === 'string' &&
                Object.prototype.hasOwnProperty.call(data, 'detail') &&
                typeof data.detail === 'string';
        }

        function refreshRefusalOf(err) {
            if (!err || err.malformed || typeof err.status !== 'number') {
                return null;
            }
            if (err.structuredErrorProvenance !== true) {
                return null;
            }
            if (!isPanelErrorEnvelope(err.data)) {
                return null;
            }
            if (!Object.prototype.hasOwnProperty.call(REFRESH_REFUSALS, err.data.error)) {
                return null;
            }
            var refusal = REFRESH_REFUSALS[err.data.error];
            return refusal.status === err.status ? refusal : null;
        }

        function handleRefreshFailure(err) {
            refreshForm.setAttribute('data-state', 'error');
            var refusal = refreshRefusalOf(err);
            if (!refusal) {
                // Transport failure, unreadable or malformed response, or an
                // acknowledgement this client cannot prove preceded the write:
                // the snapshot may already be stored, so report the outcome as
                // unconfirmed and leave checking storage to an explicit Search.
                setRefreshError(translate('sni_catalog_refresh_unconfirmed'));
                return;
            }
            setRefreshError(composeFailure(translate(refusal.key), detailOf(err)));
            if (err.data.error === 'sni_catalog_disabled') {
                refreshDisabledState();
            }
        }

        function submitRefresh(event) {
            event.preventDefault();
            if (!refreshEnabled()) {
                // The source is disabled server-side: do not validate into a
                // request and do not let a programmatic submit move focus off
                // the page onto body.
                ensureFocusNotBody(titleHeading);
                return;
            }
            if (refreshInFlight) {
                return;
            }
            // A new admitted attempt owns the outcome surface: clear the
            // previous attempt's success-only guidance before validation and
            // the POST. Only a validated acknowledged success shows it again.
            setHidden(refreshSearchHint, true);
            var params = validateRefresh();
            if (!params) {
                return;
            }

            refreshInFlight = true;
            var activeBefore = doc().activeElement;
            var refreshFocusTarget = null;
            if (activeBefore === refreshBtn || activeBefore === refreshCountry || activeBefore === refreshSnapshot) {
                refreshFocusTarget = activeBefore;
            }
            var payload = { country: params.country };
            if (params.snapshot) {
                payload.snapshot = params.snapshot;
            }

            refreshForm.setAttribute('data-state', 'loading');
            refreshForm.setAttribute('aria-busy', 'true');
            refreshCountry.disabled = true;
            refreshSnapshot.disabled = true;
            refreshBtn.disabled = true;
            refreshSpinner.classList.remove('hidden');
            setText(refreshError, '');
            setClass(refreshStatus, 'settings-notice-success', false);
            setText(refreshStatus, translate('sni_catalog_refresh_busy', { country: params.country }));

            var request;
            if (!root.API || typeof root.API.post !== 'function') {
                request = Promise.reject(new Error('API client unavailable'));
            } else {
                request = root.API.post(REFRESH_ENDPOINT, payload, {
                    silent: true,
                    structuredErrorProvenance: true,
                    structuredSuccessProvenance: true
                });
            }

            request.then(function (acknowledgement) {
                if (!acknowledgement || typeof acknowledgement !== 'object' || Array.isArray(acknowledgement) ||
                    acknowledgement.structuredSuccessProvenance !== true) {
                    throw malformedError();
                }
                var body = acknowledgement.data;
                assertRefreshBody(body, params);
                refreshForm.setAttribute('data-state', 'success');
                setText(refreshError, '');
                setClass(refreshStatus, 'settings-notice-success', true);
                setText(refreshStatus, translate('sni_catalog_refresh_success', {
                    country: body.country,
                    snapshot: body.snapshot,
                    imported: body.imported,
                    skipped: body.skipped
                }));
                setHidden(refreshSearchHint, false);
                applyNotes(body, false);
                // Deliberately no search request here: the refreshed entries
                // load when the operator submits the search form again.
            }).catch(function (err) {
                handleRefreshFailure(err);
            }).then(function () {
                refreshInFlight = false;
                refreshForm.removeAttribute('aria-busy');
                refreshSpinner.classList.add('hidden');
                if (refreshEnabled()) {
                    refreshCountry.disabled = false;
                    refreshSnapshot.disabled = false;
                    refreshBtn.disabled = false;
                } else {
                    refreshCountry.disabled = true;
                    refreshSnapshot.disabled = true;
                    refreshBtn.disabled = true;
                    setHidden(refreshDisabledHint, false);
                }
                var active = doc().activeElement;
                var lostFocus = !active || active === doc().body || active === doc().documentElement || active.disabled === true;
                if (lostFocus) {
                    if (refreshFocusTarget && refreshFocusTarget.disabled !== true) {
                        refreshFocusTarget.focus();
                    } else if (!refreshEnabled()) {
                        ensureFocusNotBody(titleHeading);
                    } else if (refreshFocusTarget) {
                        refreshFocusTarget.focus();
                    }
                }
            });
        }

        searchForm.addEventListener('submit', submitSearch);
        refreshForm.addEventListener('submit', submitRefresh);

        // Refresh state is server-rendered. The controller only reflects the
        // surface it was given; it makes no request to discover it.
        if (!refreshEnabled()) {
            setHidden(refreshDisabledHint, false);
            refreshCountry.disabled = true;
            refreshSnapshot.disabled = true;
            refreshBtn.disabled = true;
        }
        return true;
    }

    root.initSNICatalog = initSNICatalog;
    if (root.document) {
        if (root.document.readyState === 'loading') {
            root.document.addEventListener('DOMContentLoaded', initSNICatalog);
        } else {
            initSNICatalog();
        }
    }
})(typeof self !== 'undefined' ? self : this);
