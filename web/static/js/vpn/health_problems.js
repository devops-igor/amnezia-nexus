// VPN Forwarder Health Problems, Normalization, Disclosures & Diagnostic Cards (extracted from web/templates/vpn.html per #496, Epic #475 Phase 3).

let vpnLastActiveProblemKeys = null;
let vpnLastActiveProblemCount = 0;

function vpnFormatTime(val) {
    if (!val) return '';
    try {
        const d = new Date(val);
        if (!isNaN(d.getTime())) {
            const y = d.getUTCFullYear();
            const m = String(d.getUTCMonth() + 1).padStart(2, '0');
            const day = String(d.getUTCDate()).padStart(2, '0');
            const h = String(d.getUTCHours()).padStart(2, '0');
            const min = String(d.getUTCMinutes()).padStart(2, '0');
            const sec = String(d.getUTCSeconds()).padStart(2, '0');
            return y + '-' + m + '-' + day + ' ' + h + ':' + min + ':' + sec + ' UTC';
        }
        return String(val);
    } catch (_) {
        return String(val);
    }
}

function vpnFormatPeerKey(key) {
    if (!key) return '-';
    if (typeof key !== 'string') return String(key);
    if (key.length <= 12) return key;
    return key.slice(0, 8) + '...' + key.slice(-4);
}

function vpnLossReasonLabels() {
    return {
        backend_device_unattributed: 'vpn_diag_loss_backend_device_unattributed',
        client_backend_device_external: 'vpn_diag_loss_client_backend_device_external',
        client_backend_device_oversized: 'vpn_diag_loss_client_backend_device_oversized',
        client_backend_device_queue_full: 'vpn_diag_loss_client_backend_device_queue_full',
        client_backend_device_shutdown: 'vpn_diag_loss_client_backend_device_shutdown',
        client_backend_queue_full: 'vpn_diag_loss_client_backend_queue_full',
        client_malformed: 'vpn_diag_loss_client_malformed',
        client_mismatch: 'vpn_diag_loss_client_mismatch',
        client_no_healthy_backend: 'vpn_diag_loss_client_no_healthy_backend',
        client_rate_limited: 'vpn_diag_loss_client_rate_limited',
        client_rejected: 'vpn_diag_loss_client_rejected',
        client_unmapped_source: 'vpn_diag_loss_client_unmapped_source',
        client_virtualtun_drops: 'vpn_diag_loss_client_virtualtun_drops',
        return_backend_device_queue_full: 'vpn_diag_loss_return_backend_device_queue_full',
        return_backend_device_shutdown: 'vpn_diag_loss_return_backend_device_shutdown',
        return_injection_errors: 'vpn_diag_loss_return_injection_errors',
        return_malformed: 'vpn_diag_loss_return_malformed',
        return_mismatch: 'vpn_diag_loss_return_mismatch',
        return_packet_too_large: 'vpn_diag_loss_return_packet_too_large',
        return_queue_full: 'vpn_diag_loss_return_queue_full',
        return_unmapped: 'vpn_diag_loss_return_unmapped',
        return_virtualtun_drops: 'vpn_diag_loss_return_virtualtun_drops'
    };
}

function createSeverityBadge(sev) {
    const sevBadge = document.createElement('span'); sevBadge.style.fontSize = '0.7rem';
    sevBadge.style.padding = '1px 6px';
    sevBadge.style.borderRadius = 'var(--radius-sm, 4px)';
    sevBadge.style.fontWeight = '600';
    const upperSev = String(sev || '').toUpperCase();
    if (upperSev === 'CRITICAL' || upperSev === 'DOWN') {
        sevBadge.className = 'badge badge-danger';
    } else if (upperSev === 'DEGRADED') {
        sevBadge.className = 'badge badge-warn';
    } else {
        sevBadge.className = 'badge badge-info';
    }
    sevBadge.textContent = upperSev === 'CRITICAL' ? _('vpn_forwarder_critical') :
        upperSev === 'DOWN' ? (_('vpn_forwarder_down') || 'Down') :
        upperSev === 'DEGRADED' ? _('vpn_forwarder_degraded') :
        upperSev === 'HEALTHY' ? _('vpn_forwarder_healthy') :
        (!upperSev || upperSev === 'WARN' || upperSev === 'WARNING') ? _('vpn_forwarder_warning') : upperSev;
    return { badge: sevBadge, upperSev: upperSev };
}

function deriveStableConditionCode(msg) {
    return parseConditionMessage(msg).normalizedCode;
}

function parseConditionMessage(msg) {
    if (!msg || typeof msg !== 'string') return { normalizedCode: '', ips: [] };

    // 1. Identify complete IP spans: match full/mixed IPv6 FIRST, then isolated IPv4
    const preservedIps = [];
    const ips = [];

    const mixedIPv6 = '(?:[0-9a-fA-F]{1,4}:){1,6}(?:\\d{1,3}\\.){3}\\d{1,3}|::(?:[0-9a-fA-F]{1,4}:)*(?:\\d{1,3}\\.){3}\\d{1,3}|(?:[0-9a-fA-F]{1,4}:)+:(?:[0-9a-fA-F]{1,4}:)*(?:\\d{1,3}\\.){3}\\d{1,3}';
    const pureIPv6 = '(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:)+(?::[0-9a-fA-F]{1,4})+|(?:[0-9a-fA-F]{1,4}:)+:|::(?:[0-9a-fA-F]{1,4})(?::[0-9a-fA-F]{1,4})*|::';
    const ipv6Pattern = mixedIPv6 + '|' + pureIPv6;
    const ipv6Regex = new RegExp('(?:^|(?<=[^0-9a-fA-F:]))(?:' + ipv6Pattern + ')(?:$|(?=[^0-9a-fA-F:.]|\\.(?!\\d)))', 'g');

    let s = msg.replace(ipv6Regex, function(m) {
        preservedIps.push(m);
        if (!ips.includes(m)) ips.push(m);
        return '__PRESERVED_IP_' + (preservedIps.length - 1) + '__';
    });

    s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, function(m) {
        preservedIps.push(m);
        if (!ips.includes(m)) ips.push(m);
        return '__PRESERVED_IP_' + (preservedIps.length - 1) + '__';
    });

    // 2. Strip volatile cumulative telemetry and incident metadata BEFORE count protection.
    s = s.replace(/\(\s*[^)]*cumulative\s*\)/gi, '');
    s = s.replace(/;\s*[^;)]*cumulative\s*/gi, '');
    s = s.replace(/\b\d+\s+sync,\s+\d+\s+enqueue\s+cumulative\b/gi, '');

    // For unresolved peer sync failures the incident identity is the error message itself: volatile telemetry must not alter it.
    if (/\bUnresolved peer sync failure:/i.test(s)) {
        s = s.replace(/(\bUnresolved peer sync failure:\s*[\s\S]*?)(?:\s*\(\s*(?:last successful reconcile|recent activity)[^)]*\))\s*$/gi, '$1');
        s = s.replace(/;\s*(?:recent activity|last successful reconcile)[^;)]*/gi, '');
        s = s.replace(/\brecent activity:\s*\d+\s+sync,\s*\d+\s+enqueue(?:failures)?(?:\s+in\s+the\s+last\s+[^;)]+)?/gi, '');
        s = s.replace(/\blast successful reconcile\s+[^;)]+/gi, '');
    }

    // Strip duration windows ("in the last 30.0s", "for 10s") as volatile data
    s = s.replace(/\b(?:in the last|in last)\s+\d+(?:\.\d+)?\s*(?:hours?|hour|h|minutes?|minute|min|m|seconds?|second|sec|s|milliseconds?|millisecond|ms|microseconds?|microsecond|µs|us|nanoseconds?|nanosecond|ns|d|days?)\b/gi, '');
    s = s.replace(/\bfor\s+\d+(?:\.\d+)?\s*(?:hours?|hour|h|minutes?|minute|min|m|seconds?|second|sec|s|milliseconds?|millisecond|ms|microseconds?|microsecond|µs|us|nanoseconds?|nanosecond|ns|d|days?)\b/gi, '');

    // Protect ratio patterns representing incident scale/identity (e.g. \b\d+\s+of\s+\d+\b)
    const preservedRatios = [];
    s = s.replace(/\b\d+\s+of\s+\d+\b/gi, function(m) {
        preservedRatios.push(m.replace(/\s+/g, ' '));
        return '__PRESERVED_RATIO_' + (preservedRatios.length - 1) + '__';
    });

    // Protect affected entity/population count phrases representing incident scale
    const preservedCounts = [];
    function preserveCountPhrase(m) {
        preservedCounts.push(m.replace(/\s+/g, ' '));
        return '__PRESERVED_COUNT_' + (preservedCounts.length - 1) + '__';
    }

    s = s.replace(/\b\d+\s+desired\s+vs\s+\d+\s+actual(?:\s+peers?)?\b/gi, preserveCountPhrase);
    if (!/\bUnresolved peer sync failure:/i.test(s)) {
        s = s.replace(/\b\d+\s+sync,\s+\d+\s+enqueue(?:\s+failures)?\b/gi, preserveCountPhrase);
    }
    s = s.replace(/\b\d+\s+(?:active\s+)?(?:live\s+)?sessions?(?:\(s\))?(?!\w)/gi, preserveCountPhrase);
    s = s.replace(/\b\d+\s+(?:invalid\s+)?(?:durable\s+)?(?:peer\s+)?rows?(?:\(s\))?(?!\w)/gi, preserveCountPhrase);
    s = s.replace(/\b\d+\s+(?:peers?|sessions?|users?|backends?|configs?|nodes?|rows?|interfaces?)(?:\(s\))?(?!\w)/gi, preserveCountPhrase);

    // 3. Strip volatile timestamps, time clocks, and telemetry metrics ONLY outside protected IP spans
    s = s
        .replace(/\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/gi, '')
        .replace(/(?<!:)\b(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?\b(?!:)/g, '')
        .replace(/\b\d+(?:\.\d+)?\s*(?:drops\/sec|drops\/s|drops\/window|errors\/sec|stalls\/sec|stalls|pps|bps|Kbps|Mbps|Gbps|B\/s|KB\/s|MB\/s)\b/gi, '')
        .replace(/\b(?:\d+(?:\.\d+)?\s*(?:hours?|hour|h|minutes?|minute|min|m|seconds?|second|sec|s|milliseconds?|millisecond|ms|microseconds?|microsecond|µs|us|nanoseconds?|nanosecond|ns|d|days?))+\b/gi, '')
        .replace(/\b\d+(?:\.\d+)?\s*%/g, '')
        .replace(/\(\s*>?\s*\d+(?:\.\d+)?\s*(?:recent|drops|errors|stalls|samples|events|packets)?\s*\)/gi, '')
        .replace(/\b\d+(?:\.\d+)?\s*(?:recent|drops|errors|stalls|events|samples|packets)\b/gi, '')
        .replace(/\b\d+(?:\.\d+)?\b/g, '')
        .replace(/\(\s*>?\s*\)/g, '')
        .replace(/\(\s*\)/g, '')
        .replace(/\s+/g, ' ')
        .trim();

    // 4. Restore protected placeholders for normalized stable condition code
    let normalizedCode = s.replace(/__PRESERVED_IP_(\d+)__/g, function(_, idx) {
        return preservedIps[Number(idx)] || '';
    });
    normalizedCode = normalizedCode.replace(/__PRESERVED_RATIO_(\d+)__/g, function(_, idx) {
        return preservedRatios[Number(idx)] || '';
    });
    normalizedCode = normalizedCode.replace(/__PRESERVED_COUNT_(\d+)__/g, function(_, idx) {
        return preservedCounts[Number(idx)] || '';
    });

    return { normalizedCode: normalizedCode, ips: ips };
}

function extractConditionEntities(item) {
    if (!item) return '';
    const direct = item.assigned_ip || item.peer_key || item.entity_id || item.connection_id || item.session_id || item.user_id || '';
    const parsed = parseConditionMessage(item.message);
    const parts = [];
    if (direct) {
        parts.push(direct);
    }
    const ips = parsed.ips.slice().sort();
    for (let i = 0; i < ips.length; i++) {
        if (ips[i] !== direct && !parts.includes(ips[i])) {
            parts.push(ips[i]);
        }
    }
    return parts.join(';');
}

// vpnConditionKind names WHAT a rendered condition measures, never how it is presented: a producer message_key is the stable raw name, and the rest are the producer's own anchored phrases, because distinct measures share one category and even one diagnostic section - so a category or heading cannot stand in for a measure.
function vpnConditionKind(category, message, messageKey) {
    const c = String(category || '').toLowerCase(), m = String(message || '');
    if (messageKey) return c + ':' + messageKey;
    if (c === 'drops') {
        if (/^Active queue drops:/.test(m) && /due to full return queues/.test(m)) return 'drops:return_queue_full';
        if (/^Active client queue drops:/.test(m) && /due to full backend queues/.test(m)) return 'drops:client_backend_queue_full';
        if (/^Return-path injection failures/.test(m)) return 'drops:injection';
        if (/^Elevated routine drop rate|^Active routine packet drops/.test(m)) return 'drops:routine';
        if (/^Backend device drops are active/.test(m)) return 'drops:backend_device';
    }
    if (c === 'latency') {
        if (/\bp95\b/.test(m)) return 'latency:p95';
        if (/write stall|in-flight write|slow in-flight write/i.test(m)) return 'latency:write_stall';
        if (/write errors/i.test(m)) return 'latency:write_errors';
    }
    if (c === 'routing') {
        if (/duplicate IP/i.test(m)) return 'routing:duplicate_ip';
        if (/lack a forwarder route/i.test(m)) return 'routing:missing_route';
        if (/no corresponding active session/i.test(m)) return 'routing:orphan_route';
        if (/lack an assigned return owner/i.test(m)) return 'routing:missing_return';
        if (/ownership mismatch/i.test(m)) {
            const client = /client-direction/.test(m), ret = /return-direction/.test(m);
            if (client || ret) return 'routing:ownership_mismatch_' + (client && ret ? 'both' : client ? 'client' : 'return');
            return /observed historically/.test(m) ? 'routing:ownership_mismatch_historical' : 'routing:ownership_mismatch';
        }
    }
    if (c === 'peer_sync') {
        if (/portal configuration changed/i.test(m)) return 'peer_sync:portal_restart';
        if (/invalid durable peer row/i.test(m)) return 'peer_sync:invalid_rows';
        if (/unresolved peer sync failure/i.test(m)) return 'peer_sync:unresolved';
        if (/peer sync failures/i.test(m)) return 'peer_sync:failures';
        if (/divergence/i.test(m)) return 'peer_sync:divergence';
    }
    if (c === 'backend') {
        if (/^No backends configured/i.test(m)) return 'backend:no_configured_fleet';
        if (/administratively disabled/i.test(m)) return 'backend:all_disabled';
        if (/No healthy backends available|enabled backends are degraded/i.test(m)) return 'backend:fleet_degraded';
    }
    if (c === 'engine') return 'engine:dataplane';
    if (c === 'queue_pressure') return 'queue_pressure:occupancy';
    if (c === 'virtual_tun') return 'virtual_tun:occupancy';
    if (c === 'dataplane') return 'dataplane:dataplane';
    // An unknown template keeps its destination by its exact raw fingerprint: a category carryover would hand a brand new measure an old accepted press.
    return c + ':other:' + (deriveStableConditionCode(m) || 'unclassified');
}

// vpnResolveConnectionSession resolves a connection-only row to the session that owns it, only when the cached sessions make that resolution unique.
function vpnResolveConnectionSession(connectionId) {
    if (!connectionId) return '';
    const list = (typeof vpnLastSessions !== 'undefined' && vpnLastSessions && Array.isArray(vpnLastSessions.sessions)) ? vpnLastSessions.sessions : [];
    let found = '';
    for (const s of list) {
        if (!s || String(s.connection_id || '') !== String(connectionId)) continue;
        const id = String(s.session_id || s.id || '');
        if (!id) continue;
        if (found && found !== id) return '';
        found = id;
    }
    return found;
}

// vpnIssueRows normalises problems/conditions into one ordered, deduplicated list (critical -> degraded -> warning); key is presentation, conditionKind/scope semantic.
function vpnIssueRows(status) {
    const ha = (status && status.health_assessment) || {};
    const assessment = ha.status ? String(ha.status).toUpperCase() : '';
    const actionableProblems = Array.isArray(ha.actionable_problems) ? ha.actionable_problems : [];
    const rawConditions = Array.isArray(ha.conditions) ? ha.conditions : [];

    const rows = [];
    const seen = new Set();

    function severityRank(sev) {
        const s = String(sev || '').toUpperCase();
        if (s === 'CRITICAL' || s === 'DOWN') return 0;
        if (s === 'DEGRADED') return 1;
        if (s === 'WARNING' || s === 'WARN') return 2;
        return 3;
    }

    function push(row) {
        if (seen.has(row.key)) return;
        seen.add(row.key);
        rows.push(row);
    }

    // One row shape for both producers, so identity, rendered row and destination never disagree about the same condition.
    function issueRow(src, prefix, stableMessage, entity, observedRate) {
        return {
            key: prefix + (src.category || '') + ':' + stableMessage + ':' + entity +
                (src.backend_id ? ':' + src.backend_id : '') + ':' + (src.severity || ''),
            conditionKind: vpnConditionKind(src.category, src.message, src.message_key), scope: entity,
            severity: src.severity,
            title: src.message_key && _(src.message_key) !== src.message_key ? _(src.message_key) : (src.message || ''),
            category: src.category || '', user: src.username || src.user_id || '',
            connectionName: src.connection_name || '', assignedIP: src.assigned_ip || '',
            sessionId: src.session_id || '',
            sessionTarget: src.session_id || vpnResolveConnectionSession(src.connection_id),
            connectionId: src.connection_id || '',
            backendId: (src.backend_id !== undefined && src.backend_id !== null && src.backend_id !== '') ? String(src.backend_id) : '',
            observedRate: observedRate, firstObserved: src.first_observed || ''
        };
    }

    for (let i = 0; i < actionableProblems.length; i++) {
        const p = actionableProblems[i];
        if (!p) continue;
        const stableMessage = p.message_key || deriveStableConditionCode(p.message);
        const entityId = p.connection_id || p.session_id || p.user_id || p.assigned_ip || p.peer_key || p.entity_id || extractConditionEntities(p) || '';
        push(issueRow(p, 'act:', stableMessage, entityId, p.observed_rate || ''));
    }

    const isDuplicateOfActionable = function(c) {
        return actionableProblems.some(function(p) {
            if (p.message && c.message && String(p.message).trim() === String(c.message).trim()) return true;
            if (p.message_key && c.message_key && p.message_key === c.message_key) return true;
            return false;
        });
    };

    for (let i = 0; i < rawConditions.length; i++) {
        const c = rawConditions[i];
        if (!c) continue;
        const sev = c.severity ? String(c.severity).toUpperCase() : '';
        if (!(sev === 'DEGRADED' || sev === 'CRITICAL' || sev === 'WARNING' || sev === 'WARN')) continue;
        if (isDuplicateOfActionable(c)) continue;
        const stableMessage = c.message_key || deriveStableConditionCode(c.message);
        const entities = extractConditionEntities(c);
        push(issueRow(c, 'cond:', stableMessage, entities, ''));
    }

    // An assessment with no explicit row still needs one honest row: a degraded, down or critical verdict is itself the problem.
    if (rows.length === 0 && (assessment === 'DEGRADED' || assessment === 'DOWN' || assessment === 'CRITICAL')) {
        push({
            key: 'status:' + assessment,
            severity: assessment,
            title: (ha && ha.summary) ? ha.summary
                : (assessment === 'DOWN' ? (_('vpn_forwarder_down') || 'Down')
                    : assessment === 'CRITICAL' ? _('vpn_forwarder_critical') : _('vpn_forwarder_degraded')),
            conditionKind: 'status:overall', scope: '',
            category: '', user: '', connectionName: '', assignedIP: '', sessionId: '',
            connectionId: '', backendId: '', observedRate: '', firstObserved: ''
        });
    }

    rows.sort(function(a, b) { return severityRank(a.severity) - severityRank(b.severity); });
    return rows;
}

// vpnIssueEntityLabel renders the known affected entity for one row, isolating identifiers/addresses with <bdi> so mixed-direction values cannot reorder text.
function vpnIssueEntityLabel(row) {
    const parts = [];
    if (row.user) parts.push(_('vpn_fwd_user_prefix') + row.user);
    if (row.connectionName) parts.push(_('vpn_fwd_config_prefix') + row.connectionName);
    if (row.assignedIP) parts.push(_('vpn_fwd_ip_prefix') + row.assignedIP);
    if (row.backendId) parts.push(_('vpn_fwd_backend_prefix') + row.backendId);
    if (row.sessionId && !row.connectionName) parts.push(vpnDiagText('vpn_issue_session_id', {id:row.sessionId}));
    if (row.observedRate) parts.push(row.observedRate);
    return parts.join(' \u00b7 ');
}

// vpnIssueSeverityLabel returns the localized severity word for one row.
function vpnIssueSeverityLabel(upperSev) {
    return (upperSev === 'CRITICAL' || upperSev === 'DOWN') ? _('vpn_forwarder_critical')
        : upperSev === 'DEGRADED' ? _('vpn_forwarder_degraded')
        : _('vpn_forwarder_warning');
}

// vpnAnnounceProblems publishes severity, title and known entity per row to the polite live region; vpnAssignText keeps an unchanged poll silent.
function vpnAnnounceProblems(rows) {
    const sink = document.getElementById('vpn-fwd-problem-announcement');
    if (!sink) return;
    if (!rows || rows.length === 0) { vpnAssignText(sink, ''); return; }
    const parts = rows.map(function(row) {
        const severity = vpnIssueSeverityLabel(String(row.severity || '').toUpperCase());
        const entity = vpnIssueEntityLabel(row);
        return entity ? severity + ': ' + row.title + ' (' + entity + ')' : severity + ': ' + row.title;
    });
    vpnAssignText(sink, parts.join(' \u00b7 '));
}

// vpnProblemState classifies the problem set ONCE: a refused status read and an empty one are different facts, and every surface must agree on the answer.
function vpnProblemState(status) {
    if (!status || status.forwarder_available !== true) return 'unavailable';
    return vpnIssueRows(status).length > 0 ? 'present' : 'none';
}

// vpnRenderProblemState writes every surface driven by that classification: the empty/unavailable line and the headline jump.
function vpnRenderProblemState(state) {
    const emptyElem = document.getElementById('vpn-fwd-problems-empty'); if (emptyElem) {
        if (state === 'unavailable' || state === 'none') {
            vpnAssignText(emptyElem, state === 'unavailable' ? _('vpn_problems_unavailable') : _('vpn_no_active_problems'));
            emptyElem.hidden = false;
        } else {
            emptyElem.hidden = true;
        }
    }
    const jumpElem = document.getElementById('vpn-view-problems-link');
    if (jumpElem) jumpElem.hidden = state !== 'present';
}

// ---- Active problem activation owner ----
// One accepted press, one terminal outcome: one current operation and the latest authoritative status rows under a monotonic token; delivery waits for that token's WHOLE fresh health paint.
// A refused read is UNKNOWN, not removal; a usable read stages its exact rows at its outcome and revokes a proven-absent intent there.
const VPN_PROBLEM_INTENT_LIFETIME_MS = 60000;
let vpnProblemPending = null;
let vpnProblemDelivering = null;
let vpnProblemRenderedRows = new Map();
let vpnProblemLocalPaintSeq = 0, vpnProblemPressSeq = 0, vpnProblemPressRevoked = 0, vpnProblemLastPress = null;
let vpnProblemAuthority = {
    state: 'unknown', // unknown | awaiting-paint | committed
    stagedSeq: 0, stagedSample: null, stagedRows: null, stagedMap: null, committedSeq: 0, committedSample: null, committedMap: null
};

// vpnRowActivationKey is the namespaced identity of one rendered row: measurement | scope kind | scope id. An entity id alone is not an identity; the namespace comes only from the row's EXPLICIT problem ids, never from the delivery-time session lookup (sessionTarget), so a sessions paint cannot re-key an unchanged problem.
function vpnRowActivationKey(row) {
    if (row.sessionId) return (row.conditionKind || '') + '|session|' + row.sessionId;
    if (row.connectionId) return (row.conditionKind || '') + '|connection|' + row.connectionId;
    if (row.backendId) return (row.conditionKind || '') + '|tunnel|' + row.backendId;
    return (row.conditionKind || '') + '|global|' + (row.scope || '');
}

function vpnProblemIntentFor(row) {
    const kind = row.sessionId ? 'session' : row.connectionId ? 'connection' : row.backendId ? 'backend' : 'condition';
    const id = row.sessionId ? String(row.sessionId) : row.connectionId ? String(row.connectionId) : row.backendId ? String(row.backendId) : '';
    const acceptedAt = Date.now();
    const originHref = (typeof window !== 'undefined' && window.location && window.location.href) ? window.location.href : '';
    return { kind, id, semantic: vpnRowActivationKey(row), acceptedAt, pressSeq: ++vpnProblemPressSeq, expiresAt: acceptedAt + VPN_PROBLEM_INTENT_LIFETIME_MS, state: 'accepted', originHref, arrival: 0 };
}

function vpnProblemDestinationReady(intent, row) {
    if (typeof vpnFocusIssueTarget !== 'function') return false;
    if (intent.kind !== 'session' && intent.kind !== 'connection') return typeof vpnIssueConditionLandingReady !== 'function' || vpnIssueConditionLandingReady(intent, row);
    if (typeof vpnModuleRegistered === 'function' && !vpnModuleRegistered('sessions')) return false;
    // Only a CURRENT successful painted sessions read answers for the table; a pending, refused or unusable read leaves a display cache, not authority.
    return typeof vpnSessionsPaintedCurrent === 'function' && vpnSessionsPaintedCurrent();
}
function vpnProblemCancelIntent(intent, state) {
    intent.state = state;
    if (vpnProblemPending === intent) vpnProblemPending = null;
    return false;
}

// vpnProblemArrivalBegan ends a held intent when the page boot begins a newer arrival: the reader navigated, so the press may not land afterwards.
function vpnProblemArrivalBegan() { if (vpnProblemPending) vpnProblemCancelIntent(vpnProblemPending, 'superseded'); }
// vpnProblemStageStatusSample takes one status read's outcome, BEFORE the independent configuration request: a refusal revokes authority and cancels nothing, a usable sample stages its exact rows for that token and revokes an intent the row set proves absent.
function vpnProblemStageStatusSample(seq, status) {
    const a = vpnProblemAuthority;
    if (!status || typeof status !== 'object' || status.forwarder_available !== true) {
        a.state = 'unknown'; a.stagedSeq = 0; a.stagedSample = null; a.stagedRows = null; a.stagedMap = null;
        return;
    }
    const rows = vpnIssueRows(status);
    const map = new Map();
    for (let i = 0; i < rows.length; i++) map.set(vpnRowActivationKey(rows[i]), rows[i]);
    a.state = 'awaiting-paint'; a.stagedSeq = seq; a.stagedSample = status; a.stagedRows = rows; a.stagedMap = map;
    if (vpnProblemLastPress && !map.has(vpnProblemLastPress.semantic)) vpnProblemPressRevoked = vpnProblemLastPress.seq;
    if (vpnProblemPending && !map.has(vpnProblemPending.semantic)) vpnProblemCancelIntent(vpnProblemPending, 'absent');
}

// vpnProblemCommitStatusPaint promotes the staged sample after the whole fresh paint of THAT sample. An unavailable paint grants nothing.
function vpnProblemCommitStatusPaint(seq, status) {
    const a = vpnProblemAuthority;
    if (!seq || seq !== a.stagedSeq || a.state !== 'awaiting-paint' || a.stagedSample !== status) return false;
    a.state = 'committed'; a.committedSeq = seq; a.committedSample = status; a.committedMap = a.stagedMap;
    const settled = vpnProblemActivationSettle();
    if (typeof window !== 'undefined' && typeof window.vpnInventoryOnStatusCommit === 'function') window.vpnInventoryOnStatusCommit();
    return settled;
}

// vpnProblemPressEligibility is the ONE authority a held or transferred press asks before it may act: current unrevoked press, original deadline, live arrival and address, and a COMMITTED painted sample carrying its condition. Unknown/unpainted holds; removal, replacement, expiry, newer press or arrival cancels.
function vpnProblemPressEligibility(seq, key, deadline, arrival, originHref) {
    if (!seq || seq !== vpnProblemPressSeq || seq <= vpnProblemPressRevoked) return 'cancelled';
    if (deadline && Date.now() > deadline) return 'cancelled';
    if (arrival && typeof window !== 'undefined' && typeof window.vpnCurrentArrival === 'function' && window.vpnCurrentArrival() !== arrival) return 'cancelled';
    if (originHref && typeof window !== 'undefined' && window.location && window.location.href !== originHref) return 'cancelled';
    if (vpnProblemAuthority.state !== 'committed' || !vpnProblemAuthority.committedMap) return 'hold';
    return vpnProblemAuthority.committedMap.has(key) ? 'eligible' : 'cancelled';
}

function vpnProblemActivationSettle() {
    const intent = vpnProblemPending;
    if (!intent || intent.state !== 'accepted') return false;
    if (Date.now() > intent.expiresAt) return vpnProblemCancelIntent(intent, 'expired');
    const a = vpnProblemAuthority;
    // Unknown status, or a sample whose paint has not run yet: hold, deliver nothing.
    if (a.state !== 'committed' || !a.committedMap) return false;
    const row = a.committedMap.get(intent.semantic);
    if (!row) return vpnProblemCancelIntent(intent, 'absent');
    const eligible = vpnProblemPressEligibility(intent.pressSeq, intent.semantic, intent.expiresAt, intent.arrival, intent.originHref);
    if (eligible !== 'eligible') return eligible === 'cancelled' ? vpnProblemCancelIntent(intent, 'superseded') : false;
    if (!vpnProblemDestinationReady(intent, row)) {
        if (typeof vpnIssueConditionLandingRequest === 'function') vpnIssueConditionLandingRequest(intent, row);
        return false;
    }
    // Claim the attempt before delivering: a duplicate or re-entrant notification cannot start a second one, and only a real landed focus (or a completed handoff) is terminal - a present row whose focus did not land keeps the intent.
    intent.state = 'claimed';
    vpnProblemPending = null;
    vpnProblemDelivering = intent;
    const outcome = vpnFocusIssueTarget(row);
    vpnProblemDelivering = null;
    if (outcome === 'transferred') { intent.state = 'transferred'; return false; }
    if (outcome === 'landed' || outcome === 'handed-off' || outcome === true) {
        intent.state = outcome === 'handed-off' ? 'handed-off' : 'delivered';
        return true;
    }
    intent.state = 'accepted';
    vpnProblemPending = intent;
    return false;
}

function vpnProblemActivateRow(row) {
    if (!row) return false;
    const semantic = vpnRowActivationKey(row);
    // Only a control in the CURRENT row set may be activated: a detached row is not evidence its condition is still listed.
    if (!vpnProblemRenderedRows || vpnProblemRenderedRows.get(semantic) !== row) return false;
    // A usable outcome that already proves this condition absent refuses intake, even on a control still on screen before that paint lands.
    const observed = vpnProblemAuthority.state === 'awaiting-paint' ? vpnProblemAuthority.stagedMap : (vpnProblemAuthority.state === 'committed' ? vpnProblemAuthority.committedMap : null);
    if (observed && !observed.has(semantic)) return false;
    const intent = vpnProblemIntentFor(row);
    if (typeof window !== 'undefined' && typeof window.vpnBeginProblemPressArrival === 'function') intent.arrival = window.vpnBeginProblemPressArrival();
    vpnProblemLastPress = { seq: intent.pressSeq, semantic: semantic };
    vpnProblemPending = intent;
    if (!vpnProblemDestinationReady(intent, row)) {
        // Without the page boot's loader nothing arrives later and an evaluated controller is not fetched again: refuse the press instead.
        if (typeof vpnMountSection !== 'function') return vpnProblemCancelIntent(intent, 'refused');
        if (typeof vpnModuleRegistered === 'function' && vpnModuleRegistered('diagnostics_page') &&
            typeof vpnFocusIssueTarget !== 'function') return vpnProblemCancelIntent(intent, 'refused');
        if (typeof vpnIssueConditionLandingRequest === 'function') vpnIssueConditionLandingRequest(intent, row); else vpnMountSection('diagnostics');
        return true;
    }
    vpnProblemActivationSettle();
    return true;
}

// vpnProblemPublishPaint records the rows this render painted - the only controls a press may activate - and, in a host WITHOUT the page's status tick, treats this render as the whole paint of its sample. A staged sample waits for the tick's commit; a repaint of the committed sample publishes no authority.
function vpnProblemPublishPaint(status, rows, rowsKnown) {
    const rendered = new Map();
    for (const row of rows) rendered.set(vpnRowActivationKey(row), row);
    vpnProblemRenderedRows = rendered;
    const a = vpnProblemAuthority;
    if ((a.stagedSeq && status === a.stagedSample) || (a.committedSeq && status === a.committedSample)) return;
    const seq = ++vpnProblemLocalPaintSeq;
    vpnProblemStageStatusSample(seq, rowsKnown ? status : null);
    vpnProblemCommitStatusPaint(seq, rowsKnown ? status : null);
}

// vpnRenderActiveProblemsCards renders the problem rows and returns their count. It never changes the Advanced Diagnostics open state.
function vpnRenderActiveProblemsCards(status, context) {
    const ctx = context || {};
    const problemListElem = document.getElementById('vpn-fwd-problem-list');
    const rowsKnown = !!status && status.forwarder_available === true;
    const rows = rowsKnown ? vpnIssueRows(status) : [];

    vpnRenderProblemState(vpnProblemState(status));
    vpnProblemPublishPaint(status, rows, rowsKnown);

    if (!problemListElem) return rows.length;

    if (rows.length === 0) {
        problemListElem.textContent = '';
        problemListElem.hidden = true;
        vpnLastActiveProblemKeys = new Set();
        if (typeof window !== 'undefined') window.vpnLastActiveProblemKeys = vpnLastActiveProblemKeys;
        vpnAnnounceProblems([]);
        return 0;
    }

    problemListElem.textContent = '';
    problemListElem.hidden = false;

    for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        const upperSev = String(row.severity || '').toUpperCase();
        const severity = (upperSev === 'CRITICAL' || upperSev === 'DOWN') ? 'critical' : upperSev === 'DEGRADED' ? 'degraded' : 'warning';

        const li = document.createElement('li'); li.className = 'vpn-issue';
        li.setAttribute('data-severity', severity);
        li.setAttribute('data-issue-key', row.key);

        const copy = document.createElement('div'); copy.className = 'vpn-issue-copy';

        const severityEl = document.createElement('span'); severityEl.className = 'vpn-issue-severity';
        const severityIcon = document.createElement('span'); severityIcon.setAttribute('aria-hidden', 'true');
        severityIcon.textContent = severity === 'critical' ? '\u2297' : '\u26a0';
        severityEl.appendChild(severityIcon);
        const severityLabel = document.createElement('span'); severityLabel.textContent = vpnIssueSeverityLabel(upperSev);
        severityEl.appendChild(severityLabel);
        copy.appendChild(severityEl);

        const title = document.createElement('h3'); title.className = 'vpn-issue-title';
        title.textContent = row.title;
        copy.appendChild(title);

        const entityText = vpnIssueEntityLabel(row);
        if (entityText) {
            const entity = document.createElement('p'); entity.className = 'vpn-issue-entity';
            const bdi = document.createElement('bdi'); bdi.textContent = entityText;
            entity.appendChild(bdi);
            copy.appendChild(entity);
        }

        // The onset is its own line so the explanation and the entity stay readable apart; vpn_fwd_onset is printf-style.
        if (row.firstObserved) {
            const onset = document.createElement('p'); onset.className = 'vpn-issue-entity';
            const onsetFmt = _('vpn_fwd_onset') || 'Onset: %s';
            onset.textContent = onsetFmt.replace('%s', vpnFormatTime(row.firstObserved));
            copy.appendChild(onset);
        }
        li.appendChild(copy);

        const action = document.createElement('button'); action.type = 'button';
        action.className = 'btn btn-secondary btn-sm vpn-issue-action';
        action.textContent = (row.sessionId || row.connectionId) ? _('vpn_issue_inspect_session') : _('vpn_issue_inspect');
        action.setAttribute('data-action', 'vpn-issue-inspect');
        action.setAttribute('data-issue-key', row.key);
        // Stored on the node too, so a harness without an event dispatcher runs the same code a click runs. The press goes to the one activation owner, which records it by stable identity and delivers once the destination is ready; only an accepted key is cancelled.
        const activateIssueAction = function(event) {
            const isKey = !!event && event.type === 'keydown';
            if (isKey && event.key !== 'Enter' && event.key !== ' ' && event.key !== 'Spacebar') return;
            const accepted = vpnProblemActivateRow(row);
            if (accepted && isKey && typeof event.preventDefault === 'function') event.preventDefault();
        };
        action._vpnIssueAction = activateIssueAction;
        action.addEventListener('click', activateIssueAction);
        action.addEventListener('keydown', activateIssueAction);
        li.appendChild(action);

        problemListElem.appendChild(li);
    }

    const keys = new Set(rows.map(function(r) { return r.key; }));
    vpnLastActiveProblemKeys = keys;
    vpnLastActiveProblemCount = rows.length;
    if (typeof window !== 'undefined') {
        window.vpnLastActiveProblemKeys = keys;
        window.vpnLastActiveProblemCount = rows.length;
    }
    vpnAnnounceProblems(rows);
    return rows.length;
}

// vpnRenderEngineStatusRow writes the Advanced Diagnostics engine row from the
// listener classification and the virtual-TUN evidence. The listener half comes
// from listener_state alone (vpnListenerState), independent of the forwarder
// availability gate, so a failed or unavailable sample still reports the
// observed listener state instead of a generic dash.
function vpnRenderEngineStatusRow(status) {
    const dEngine = document.getElementById('vpn-diag-engine-status'); if (!dEngine) return;
    const s = (status && typeof status === 'object') ? status : {}, listenerState = vpnListenerState(status);
    const awgState = listenerState === 'running' ? (_('vpn_diag_state_active') || 'active')
        : listenerState === 'stopped' ? (_('vpn_diag_state_stopped') || 'stopped')
            : (_('vpn_diag_peer_sync_unavailable') || 'Unavailable');
    const vt = s.virtual_tun || {}, vtUp = vt.upstream_to_nexus || {}, vtNexus = vt.nexus_to_upstream || {};
    const dc = s.drop_categories || {}, rates = dc.reason_rates || {};
    const vtDropRate = (dc.rates_available === true) ? (Number(rates['client_virtualtun_drops'] || 0) + Number(rates['return_virtualtun_drops'] || 0)) : 0;
    const upCap = Number(vtUp.capacity || 0), nexusCap = Number(vtNexus.capacity || 0);
    const upOcc = Number(vtUp.occupancy || 0), nexusOcc = Number(vtNexus.occupancy || 0);
    const upUtil = upCap > 0 ? upOcc / upCap : 0, nexusUtil = nexusCap > 0 ? nexusOcc / nexusCap : 0;
    let vtStatus = _('vpn_fwd_healthy') || 'Healthy', isVtDegraded = false, isVtWarning = false;
    if (vt.available === false || (upCap === 0 && nexusCap === 0 && upOcc === 0 && nexusOcc === 0)) vtStatus = _('vpn_diag_loss_unavailable') || 'Unavailable';
    else if (upUtil >= 0.8 || nexusUtil >= 0.8 || vtDropRate >= 10.0) { isVtDegraded = true; vtStatus = _('vpn_fwd_degraded') || 'Degraded'; }
    else if (upUtil >= 0.5 || nexusUtil >= 0.5 || vtDropRate > 0) { isVtWarning = true; vtStatus = _('vpn_fwd_warning') || 'Warning'; }

    dEngine.textContent = 'amneziawg-go (' + awgState + ') \u2022 VirtualTUN: ' + vtStatus;
    if (listenerState === 'stopped' || isVtDegraded) {
        dEngine.style.color = 'var(--danger)';
    } else if (isVtWarning) {
        dEngine.style.color = 'var(--warning)';
    } else if (listenerState === 'unavailable' || vt.available === false || vtStatus === (_('vpn_diag_loss_unavailable') || 'Unavailable')) {
        dEngine.style.color = 'var(--text-muted)';
    } else {
        dEngine.style.color = 'var(--success)';
    }
}

function vpnRenderTechDiagnosticCards(status, context) {
    const ctx = context || {};
    const cap = Number(ctx.cap || 0);
    const occ = Number(ctx.occ || 0);
    const peak = Number(ctx.peak || 0);
    const dropsQueueFull = Number(ctx.dropsQueueFull || 0);
    const dropsNoRoute = Number(ctx.dropsNoRoute || 0);
    const dropsOversize = Number(ctx.dropsOversize || 0);
    const fmtBps = typeof ctx.fmtBps === 'function' ? ctx.fmtBps : function(b) { return String(b || 0) + ' bps'; };
    const notMeasured = _('vpn_diag_not_measured');

    const r = status.rates || {};
    const dThroughput = document.getElementById('vpn-diag-throughput'); if (dThroughput) {
        dThroughput.textContent = r.available !== true ? _('vpn_diag_traffic_unavailable') :
            'Rx: ' + fmtBps(r.rx_bps || 0) + ' | Tx: ' + fmtBps(r.tx_bps || 0);
    }
    [['vpn-diag-ewma5m', 'rx_bps_avg_5m', 'tx_bps_avg_5m'],
        ['vpn-diag-ewma1h', 'rx_bps_avg_1h', 'tx_bps_avg_1h']].forEach(function(f) {
        const el = document.getElementById(f[0]);
        if (el) el.textContent = r.available !== true ? _('vpn_diag_traffic_unavailable') :
            'Rx: ' + fmtBps(r[f[1]] || 0) + ' | Tx: ' + fmtBps(r[f[2]] || 0);
    });

    // Recent forward-write p95. The gate is the SAMPLE COUNT plus a finite value: p95_health_samples == 0 means nothing was written, so the percentile is NOT MEASURED (never a numeric zero); write_total increments before completion and the historical reservoir has no provable sample.
    const dLatPct = document.getElementById('vpn-diag-lat-percentiles'); if (dLatPct) {
        const fl = status.forward_latency || {};
        const samples = Number(fl.p95_health_samples || 0);
        const p95 = Number(fl.p95_health_ms);
        if (samples > 0 && Number.isFinite(p95)) {
            const windowSec = Number(fl.p95_health_window_sec || 0);
            dLatPct.textContent = windowSec > 0
                ? vpnDiagText('vpn_diag_forward_p95_window', {value:p95.toFixed(1), window:vpnFormatHealthWindow(windowSec)})
                : vpnDiagText('vpn_diag_forward_p95_value', {value:p95.toFixed(1)});
            dLatPct.classList.remove('vpn-not-measured');
        } else {
            dLatPct.textContent = notMeasured;
            dLatPct.classList.add('vpn-not-measured');
        }
    }

    const dQueueOcc = document.getElementById('vpn-diag-queue-occ'); if (dQueueOcc) {
        const qp = status.queue_pressure || {};
        const uPct = qp.utilization_pct !== undefined ? qp.utilization_pct.toFixed(1) : (cap > 0 ? (occ / cap * 100).toFixed(1) : '0.0');
        dQueueOcc.textContent = occ + ' / ' + cap + ' (' + uPct + '%)';
        dQueueOcc.style.color = (qp.utilization_pct >= 80 || (cap > 0 && occ >= cap * 0.8)) ? 'var(--danger)' : '';
    }
    const dQueuePeak = document.getElementById('vpn-diag-queue-peak'); if (dQueuePeak) {
        const qp = status.queue_pressure || {};
        const hwPct = qp.high_water_pct !== undefined ? qp.high_water_pct.toFixed(1) : (cap > 0 ? (peak / cap * 100).toFixed(1) : '0.0');
        dQueuePeak.textContent = peak + ' (' + hwPct + '%)';
    }

    const liveHorizon = _('vpn_fwd_horizon_current') || 'Current / Live';
    const resetHorizon = _('vpn_fwd_horizon_since_reset') || 'Since Startup / Reset';
    const dc = status.drop_categories || {};
    const defaultTotal = dropsQueueFull + dropsNoRoute + dropsOversize;
    [['vpn-diag-drops-client', 'client_drop_rate_pps', 'client_total_drops'],
        ['vpn-diag-drops-return', 'return_drop_rate_pps', 'return_total_drops'],
        ['vpn-diag-drops-total', 'total_drop_rate_pps', 'total_drops']].forEach(function(f) {
        const el = document.getElementById(f[0]);
        if (!el) return;
        const rawRate = dc[f[1]] || 0;
        const total = f[2] === 'total_drops'
            ? (dc.total_drops !== undefined ? dc.total_drops : defaultTotal)
            : (dc[f[2]] || 0);
        const rateText = dc.rates_available !== true ? _('vpn_diag_loss_unavailable') : rawRate.toFixed(2) + ' pps';
        el.textContent = vpnDiagText('vpn_diag_with_cumulative', {value:rateText, count:total});
        el.title = liveHorizon + ': ' + rateText + ' | ' + resetHorizon + ': ' + total;
        el.style.color = dc.rates_available === true && Number(rawRate) > 0 ? 'var(--danger)' : '';
    });

    const reasonTable = document.getElementById('vpn-diag-drop-reasons'); if (reasonTable) {
        reasonTable.textContent = '';
        const dc = status.drop_categories || {};
        const labels = vpnLossReasonLabels();
        const rates = dc.reason_rates || {};
        const reasons = Object.keys(labels).sort((a, b) =>
            (dc.rates_available === true ? Number(rates[b] || 0) - Number(rates[a] || 0) : 0) ||
            Number(dc[b] || 0) - Number(dc[a] || 0) || a.localeCompare(b));
        let renderedCount = 0;
        for (const reason of reasons) {
            const count = Number(dc[reason] || 0);
            const rateVal = (dc.rates_available === true && Number.isFinite(rates[reason])) ? Number(rates[reason]) : 0;
            if (count <= 0 && rateVal <= 0) {
                continue;
            }
            renderedCount++;
            const row = document.createElement('div');
            const rate = dc.rates_available === true && Number.isFinite(rates[reason]) ?
                Number(rates[reason]).toFixed(2) + ' pps' : _('vpn_diag_loss_unavailable');
            row.textContent = _(labels[reason]) + ': ' +
                vpnDiagText('vpn_diag_with_cumulative', {value:rate, count:count});
            row.style.color = dc.rates_available === true && rateVal > 0 ? 'var(--danger)' : '';
            reasonTable.appendChild(row);
        }
        if (renderedCount === 0) {
            const emptyRow = document.createElement('div'); emptyRow.className = 'text-muted';
            emptyRow.textContent = dc.rates_available === false ?
                _('vpn_diag_loss_unavailable') :
                (_('vpn_diag_no_active_drops') || 'No active drops');
            reasonTable.appendChild(emptyRow);
        }
    }

    // Engine & Route Integrity
    vpnRenderEngineStatusRow(status);
    const peerSyncUnavailable = _('vpn_diag_peer_sync_unavailable');
    const ps = status.peer_sync;
    const psAvailable = !!ps && typeof ps === 'object';
    const dPeers = document.getElementById('vpn-diag-peers-status'); if (dPeers) {
        if (psAvailable) {
            dPeers.textContent = (ps.desired_peers || 0) + ' / ' + (ps.actual_peers || 0);
            dPeers.style.color = (ps.desired_peers || 0) === (ps.actual_peers || 0) ? '' : 'var(--warning)';
        } else {
            dPeers.textContent = peerSyncUnavailable;
            dPeers.style.color = 'var(--text-muted)';
        }
    }
    const dHsFresh = document.getElementById('vpn-diag-hs-freshness'); if (dHsFresh) {
        const hsf = status.handshake_freshness || {};
        dHsFresh.textContent = '<2m: ' + (hsf.under_2m_count || 0) + ' | 2-5m: ' + (hsf.between_2m_5m_count || 0) + ' | >5m: ' + (hsf.over_5m_count || 0) + ' | ' + _('vpn_diag_peer_sync_never') + ': ' + (hsf.never_count || 0);
    }

    // Aggregate recent write stalls: stalls_recent counts over stalls_window_sec, and the horizon is printed with it so the number cannot be read as a since-reset total. A window of 0 means no horizon was reported, so the count is not measured rather than silently timeless.
    const dStallsRecent = document.getElementById('vpn-diag-write-stalls-recent'); if (dStallsRecent) {
        const fl = status.forward_latency || {};
        const recentStalls = fl.stalls_recent;
        const windowSec = Number(fl.stalls_window_sec || 0);
        if (typeof recentStalls === 'number' && Number.isFinite(recentStalls) && windowSec > 0) {
            dStallsRecent.textContent = vpnDiagText('vpn_diag_write_stalls_window', {
                count: recentStalls,
                window: vpnFormatHealthWindow(windowSec)
            });
            dStallsRecent.classList.remove('vpn-not-measured');
        } else {
            dStallsRecent.textContent = _('vpn_diag_not_measured');
            dStallsRecent.classList.add('vpn-not-measured');
        }
    }
    const dRoutBadge = document.getElementById('vpn-diag-routing-badge');
    const dRoutCounts = document.getElementById('vpn-diag-routing-counts');
    const dRoutAlerts = document.getElementById('vpn-diag-routing-alerts');
    if (dRoutBadge || dRoutCounts) {
        const rc = status.routing_consistency || {};
        const isConsistent = rc.is_consistent !== undefined ? rc.is_consistent : true;
        let routBadgeClass = 'badge-danger';
        let routAlertColor = 'var(--danger)';
        if (isConsistent) {
            routBadgeClass = 'badge-success';
        } else {
            const rawConds = Array.isArray(status.conditions)
                ? status.conditions
                : ((status.health_assessment && Array.isArray(status.health_assessment.conditions))
                    ? status.health_assessment.conditions
                    : []);
            const routingConds = rawConds.filter(function(c) { return c && c.category === 'routing'; });
            const hasCritOrDegraded = routingConds.some(function(c) {
                return c && (c.severity === 'CRITICAL' || c.severity === 'DEGRADED');
            });
            const isOnlyWarning = routingConds.length > 0 && !hasCritOrDegraded && routingConds.every(function(c) {
                return c && c.severity === 'WARNING';
            });
            if (isOnlyWarning) {
                routBadgeClass = 'badge-warning';
                routAlertColor = 'var(--warning)';
            }
        }
        if (dRoutBadge) {
            dRoutBadge.className = 'badge ' + routBadgeClass;
            dRoutBadge.textContent = isConsistent ? _('vpn_fwd_consistent') : _('vpn_fwd_inconsistent');
        }
        if (dRoutCounts) {
            const sLabel = _('vpn_diag_sessions') || 'sessions';
            const rLabel = _('vpn_diag_routes') || 'routes';
            const retLabel = _('vpn_diag_returns') || 'returns';
            dRoutCounts.textContent = (rc.active_sessions_count || 0) + ' ' + sLabel + ' \u2022 ' + (rc.active_routes_count || 0) + ' ' + rLabel + ' \u2022 ' + (rc.return_owners_count || 0) + ' ' + retLabel + ' (' + vpnDiagText('vpn_diag_mismatch_drops', {count:rc.ownership_mismatch_drops || 0}) + ')';
        }
        if (dRoutAlerts) {
            if (Array.isArray(rc.inconsistency_details) && rc.inconsistency_details.length > 0) {
                dRoutAlerts.textContent = rc.inconsistency_details.join('; ');
                dRoutAlerts.hidden = false;
                dRoutAlerts.style.color = routAlertColor;
            } else {
                dRoutAlerts.textContent = '';
                dRoutAlerts.hidden = true;
            }
        }
    }

    const dResCpu = document.getElementById('vpn-diag-res-cpu'); if (dResCpu) {
        const rr = status.runtime_resources || {};
        dResCpu.textContent = (rr.cpu_percent || 0).toFixed(1) + '%';
    }
    const dResMem = document.getElementById('vpn-diag-res-mem'); if (dResMem) {
        const rr = status.runtime_resources || {};
        const allocMB = ((rr.memory_alloc_bytes || 0) / 1048576).toFixed(1);
        const limitMB = ((rr.memory_limit_bytes || 0) / 1048576).toFixed(1);
        const pct = (rr.memory_usage_pct || 0).toFixed(1);
        dResMem.textContent = vpnDiagText('vpn_diag_heap_memory', {value:allocMB}) + ' / ' +
            (rr.memory_limit_available === true ? limitMB + ' MiB (' + pct + '%)' : _('vpn_diag_memory_limit_unavailable'));
    }
    const dResFd = document.getElementById('vpn-diag-res-fd'); if (dResFd) {
        const rr = status.runtime_resources || {};
        dResFd.textContent = (rr.open_file_desc || 0) + ' / ' + (rr.max_file_desc || 0);
    }

    const backendTraffic = document.getElementById('vpn-diag-be-traffic'); if (backendTraffic) {
        backendTraffic.textContent = '';
        const beList = (status.backends && status.backends.backends) || [];
        const activeBackends = beList.filter(b => b.enabled !== false && b.routable !== false);
        if (activeBackends.length > 0) {
            const measuredBackends = activeBackends.filter(b => b.traffic_available !== false);
            const totalTraffic = measuredBackends.reduce((sum, b) => {
                const rx = Number(b.rx_bytes_per_sec || 0);
                const tx = Number(b.tx_bytes_per_sec || 0);
                return sum + rx + tx;
            }, 0);
            const parts = activeBackends.map(b => {
                const name = b.server_name || ('Backend ' + (b.id !== undefined ? b.id : ''));
                if (b.traffic_available === false) {
                    return name + ' (' + _('vpn_diag_loss_unavailable') + ')';
                }
                const traffic = Number(b.rx_bytes_per_sec || 0) + Number(b.tx_bytes_per_sec || 0);
                const pct = totalTraffic > 0 ? Math.round((traffic / totalTraffic) * 100) : 0;
                return name + ' (' + pct + '%)';
            });
            const row = document.createElement('div'); row.textContent = parts.join(' \u2022 ');
            backendTraffic.appendChild(row);
        }
    }
}

// vpnFormatHealthWindow renders a diagnostic window length for the sample horizon.
function vpnFormatHealthWindow(sec) {
    const s = Math.max(0, Number(sec) || 0);
    if (s >= 3600 && s % 3600 === 0) return (s / 3600) + 'h';
    if (s >= 60) return Math.floor(s / 60) + 'm';
    return s + 's';
}

function vpnResetHealthProblems() {
    const problemListElem = document.getElementById('vpn-fwd-problem-list'); if (problemListElem) {
        problemListElem.textContent = '';
        problemListElem.hidden = true;
    }
    // The announcement sink belongs to the live region, so a failed poll clears it together with the rows it described.
    vpnAnnounceProblems([]);
    // The Advanced Diagnostics open state belongs to the operator: not reset here, so a failed poll never closes a panel the operator opened.
    vpnLastActiveProblemKeys = null;
    vpnLastActiveProblemCount = 0;
    if (typeof window !== 'undefined') {
        window.vpnLastActiveProblemKeys = null;
        window.vpnLastActiveProblemCount = 0;
    }
}

function vpnResetTechDiagnosticCards() {
    // The engine row is deliberately absent from this reset list: its listener
    // half derives from listener_state independently of forwarder availability
    // and is rendered by vpnRenderEngineStatusRow on the unavailable path too.
    const diagIds = [
        'vpn-diag-throughput', 'vpn-diag-ewma5m', 'vpn-diag-ewma1h',
        'vpn-diag-lat-percentiles',
        'vpn-diag-queue-occ', 'vpn-diag-queue-peak',
        'vpn-diag-drops-client', 'vpn-diag-drops-return', 'vpn-diag-drops-total', 'vpn-diag-drop-reasons',
        'vpn-diag-peers-status', 'vpn-diag-hs-freshness', 'vpn-diag-routing-counts',
        'vpn-diag-write-stalls-recent',
        'vpn-diag-res-cpu', 'vpn-diag-res-mem', 'vpn-diag-res-fd',
        'vpn-fwd-counters-since'
    ];
    for (let i = 0; i < diagIds.length; i++) {
        const el = document.getElementById(diagIds[i]); if (el) {
            el.textContent = '-';
            el.style.color = '';
        }
    }
    // Rows with no sample after a failed poll read Not measured, never zero.
    ['vpn-diag-lat-percentiles', 'vpn-diag-write-stalls-recent'].forEach(function(id) {
        const el = document.getElementById(id); if (el) {
            el.textContent = _('vpn_diag_not_measured');
            el.classList.add('vpn-not-measured');
        }
    });
    const dRoutBadge = document.getElementById('vpn-diag-routing-badge'); if (dRoutBadge) {
        dRoutBadge.className = 'badge';
        dRoutBadge.textContent = '-';
    }
    const dRoutAlerts = document.getElementById('vpn-diag-routing-alerts'); if (dRoutAlerts) {
        dRoutAlerts.textContent = '';
        dRoutAlerts.hidden = true;
    }
    const beTraffic = document.getElementById('vpn-diag-be-traffic'); if (beTraffic) {
        beTraffic.textContent = '';
        beTraffic.innerHTML = '';
    }
}

if (typeof window !== 'undefined') {
    window.vpnProblemState = vpnProblemState;
    window.vpnRenderProblemState = vpnRenderProblemState;
    window.vpnLastActiveProblemKeys = vpnLastActiveProblemKeys;
    window.vpnLastActiveProblemCount = vpnLastActiveProblemCount;
    window.vpnFormatTime = vpnFormatTime;
    window.vpnFormatPeerKey = vpnFormatPeerKey;
    window.vpnLossReasonLabels = vpnLossReasonLabels;
    window.parseConditionMessage = parseConditionMessage;
    window.deriveStableConditionCode = deriveStableConditionCode;
    window.extractConditionEntities = extractConditionEntities;
    window.vpnRenderActiveProblemsCards = vpnRenderActiveProblemsCards;
    window.vpnRenderTechDiagnosticCards = vpnRenderTechDiagnosticCards;
    window.vpnIssueRows = vpnIssueRows;
    window.vpnRowActivationKey = vpnRowActivationKey;
    window.vpnProblemStageStatusSample = vpnProblemStageStatusSample;
    window.vpnProblemCommitStatusPaint = vpnProblemCommitStatusPaint;
    window.vpnProblemPressEligibility = vpnProblemPressEligibility;
    window.vpnProblemDeliveringIntent = function () { return vpnProblemDelivering; };
    window.vpnProblemArrivalBegan = vpnProblemArrivalBegan;
    window.vpnProblemCancelAll = function () { vpnProblemPressRevoked = vpnProblemPressSeq; if (vpnProblemPending) vpnProblemCancelIntent(vpnProblemPending, 'left'); };
    window.vpnIssueSeverityLabel = vpnIssueSeverityLabel;
    window.vpnAnnounceProblems = vpnAnnounceProblems;
    window.vpnFormatHealthWindow = vpnFormatHealthWindow;
    window.vpnResetHealthProblems = vpnResetHealthProblems;
    window.vpnResetTechDiagnosticCards = vpnResetTechDiagnosticCards;
    window.vpnRenderEngineStatusRow = vpnRenderEngineStatusRow;
}

// This file has been evaluated: the page boot asks this registry before it requests a module, so the module itself records the answer.
if (typeof vpnMarkModule === 'function') vpnMarkModule('health_problems');
