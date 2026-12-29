// VPN Forwarder Health Problems, Normalization, Disclosures & Diagnostic Cards
// Extracted from web/templates/vpn.html per #496 (Epic #475 Phase 3).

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
    const sevBadge = document.createElement('span');
    sevBadge.style.fontSize = '0.7rem';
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

    // For unresolved peer sync failures, the incident identity is the error message
    // itself; volatile telemetry (reconcile duration/timestamp, recent activity and
    // cumulative totals) must not alter the stable condition signature.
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

// vpnConditionKind names WHAT a rendered condition measures, never how it is
// presented. Severity rewording changes the message text, so only the measure or
// a stable message key identifies the condition for activation.
function vpnConditionKind(category, message, messageKey) {
    const c = String(category || '').toLowerCase(), m = String(message || '');
    if (messageKey) return c + ':' + messageKey;
    const byCategory = { engine: 'engine:dataplane', backend: 'backend:fleet',
        queue_pressure: 'queue_pressure:queue', virtual_tun: 'virtual_tun:queue' };
    if (byCategory[c]) return byCategory[c];
    const rules = [
        ['latency', /\bp95\b/i, 'latency:p95'], ['latency', /\bstall\b|in-flight write/i, 'latency:write_stall'],
        ['latency', /write errors/i, 'latency:write_errors'], ['drops', /injection failures/i, 'drops:injection'],
        ['drops', /routine (?:drop rate|packet drops)/i, 'drops:routine'], ['drops', /queue drops/i, 'drops:queue'],
        ['drops', /backend device drops/i, 'drops:backend_device'], ['routing', /lack a forwarder route/i, 'routing:missing_route'],
        ['routing', /no corresponding active session/i, 'routing:orphan_route'], ['routing', /lack an assigned return owner/i, 'routing:missing_return'],
        ['routing', /duplicate IP/i, 'routing:duplicate_ip'], ['routing', /ownership mismatch/i, 'routing:ownership_mismatch'],
        ['peer_sync', /divergence/i, 'peer_sync:divergence'], ['peer_sync', /portal configuration changed/i, 'peer_sync:portal_restart'],
        ['peer_sync', /invalid durable peer row/i, 'peer_sync:invalid_rows'], ['peer_sync', /unresolved peer sync failure/i, 'peer_sync:unresolved'],
        ['peer_sync', /peer sync failures/i, 'peer_sync:failures']
    ];
    for (let i = 0; i < rules.length; i++) {
        if (rules[i][0] === c && rules[i][1].test(m)) return rules[i][2];
    }
    return c + ':other';
}

// vpnIssueRows normalises problems/conditions into one ordered, deduplicated list
// (critical -> degraded -> warning); key is presentation, conditionKind/scope semantic.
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

    for (let i = 0; i < actionableProblems.length; i++) {
        const p = actionableProblems[i];
        if (!p) continue;
        const stableMessage = p.message_key || deriveStableConditionCode(p.message);
        const entityId = p.connection_id || p.session_id || p.user_id || p.assigned_ip || p.peer_key || p.entity_id || extractConditionEntities(p) || '';
        const backendId = p.backend_id ? (':' + p.backend_id) : '';
        push({
            key: 'act:' + (p.category || '') + ':' + stableMessage + ':' + entityId + backendId + ':' + (p.severity || ''),
            conditionKind: vpnConditionKind(p.category, p.message, p.message_key), scope: entityId,
            severity: p.severity,
            title: p.message_key && _(p.message_key) !== p.message_key ? _(p.message_key) : (p.message || ''),
            category: p.category || '',
            user: p.username || p.user_id || '',
            connectionName: p.connection_name || '',
            assignedIP: p.assigned_ip || '',
            sessionId: p.session_id || '',
            connectionId: p.connection_id || '',
            backendId: (p.backend_id !== undefined && p.backend_id !== null && p.backend_id !== '') ? String(p.backend_id) : '',
            observedRate: p.observed_rate || '',
            firstObserved: p.first_observed || ''
        });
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
        push({
            key: 'cond:' + (c.category || '') + ':' + stableMessage + ':' + entities + ':' + (c.severity || ''),
            conditionKind: vpnConditionKind(c.category, c.message, c.message_key), scope: entities,
            severity: c.severity,
            title: c.message_key && _(c.message_key) !== c.message_key ? _(c.message_key) : (c.message || ''),
            category: c.category || '',
            user: c.username || c.user_id || '',
            connectionName: c.connection_name || '',
            assignedIP: c.assigned_ip || '',
            sessionId: c.session_id || '',
            connectionId: c.connection_id || '',
            backendId: (c.backend_id !== undefined && c.backend_id !== null && c.backend_id !== '') ? String(c.backend_id) : '',
            observedRate: '',
            firstObserved: c.first_observed || ''
        });
    }

    // An assessment with no explicit row still needs one honest row: a degraded,
    // down or critical verdict is itself the problem.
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

// vpnIssueEntityLabel renders the known affected entity for one row, isolating
// identifiers/addresses with <bdi> so mixed-direction values cannot reorder text.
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

// vpnAnnounceProblems publishes the problem set into the polite live region:
// severity, title and known entity for every row. vpnAssignText suppresses
// identical text, so an unchanged poll stays silent while a new entity is read.
function vpnAnnounceProblems(rows) {
    const sink = document.getElementById('vpn-fwd-problem-announcement');
    if (!sink) return;
    if (!rows || rows.length === 0) {
        vpnAssignText(sink, '');
        return;
    }
    const parts = rows.map(function(row) {
        const severity = vpnIssueSeverityLabel(String(row.severity || '').toUpperCase());
        const entity = vpnIssueEntityLabel(row);
        return entity ? severity + ': ' + row.title + ' (' + entity + ')' : severity + ': ' + row.title;
    });
    vpnAssignText(sink, parts.join(' \u00b7 '));
}

// vpnProblemState classifies the problem set ONCE: a refused status read and a
// successful read with no problems are different facts, and the list, the
// "no active problems" line and the headline jump must all agree on the answer.
function vpnProblemState(status) {
    if (!status || status.forwarder_available !== true) return 'unavailable';
    return vpnIssueRows(status).length > 0 ? 'present' : 'none';
}

// vpnRenderProblemState writes every surface driven by that classification: the
// empty/unavailable line and the headline jump; unavailable never means no issues.
function vpnRenderProblemState(state) {
    const emptyElem = document.getElementById('vpn-fwd-problems-empty');
    if (emptyElem) {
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
//
// One owner carries the accepted press from the problem row to the detail that
// answers it, recorded by SEMANTIC identity (entity, or condition kind plus
// scope) rather than the pressed node or presentation key. Delivery waits for
// the destination's real prerequisites then settles ONCE through the existing
// reveal function. A failed status read is UNKNOWN, not removal: it holds the
// intent (no delivery) until an authoritative sample; an intent also expires
// after a bounded lifetime.
const VPN_PROBLEM_INTENT_LIFETIME_MS = 60000;
let vpnProblemActivationRows = new Map();
let vpnProblemActivationPending = null;
let vpnProblemActivationDataKnown = false;

// vpnRowActivationKey is the semantic identity of one rendered row: its entity
// (session/connection/backend) or its condition kind plus entity/scope.
function vpnRowActivationKey(row) {
    if (row.sessionId) return 'session:' + row.sessionId;
    if (row.connectionId) return 'connection:' + row.connectionId;
    if (row.backendId) return 'backend:' + row.backendId;
    return 'condition:' + (row.conditionKind || '') + (row.scope ? ':' + row.scope : '');
}

function vpnProblemIntentFor(row) {
    const kind = row.sessionId ? 'session' : row.connectionId ? 'connection'
        : row.backendId ? 'backend' : 'condition';
    const id = kind === 'session' ? String(row.sessionId)
        : kind === 'connection' ? String(row.connectionId)
        : kind === 'backend' ? String(row.backendId) : '';
    return { kind: kind, id: id, semantic: vpnRowActivationKey(row),
        acceptedAt: Date.now(), state: 'accepted' };
}

function vpnProblemDestinationReady(intent) {
    if (typeof vpnFocusIssueTarget !== 'function') return false;
    if (intent.kind !== 'session' && intent.kind !== 'connection') return true;
    if (typeof vpnModuleRegistered === 'function' && !vpnModuleRegistered('sessions')) return false;
    if (typeof vpnSessionsReadState === 'undefined') return false;
    if (vpnSessionsReadState === 'ok') return true;
    // 'idle' is a controller-only host that runs no sessions stream; on the page
    // boot a read is on its way, and a pending or refused read is not an answer.
    return vpnSessionsReadState === 'idle' && typeof vpnMountSection !== 'function';
}

function vpnProblemDropIntent(intent, state) {
    intent.state = state;
    vpnProblemActivationPending = null;
    return false;
}

function vpnProblemActivationSettle() {
    const intent = vpnProblemActivationPending;
    if (!intent) return false;
    if (Date.now() - intent.acceptedAt > VPN_PROBLEM_INTENT_LIFETIME_MS) {
        return vpnProblemDropIntent(intent, 'expired');
    }
    // An unavailable status read leaves the rows unknown: hold the intent and
    // deliver nothing until an authoritative sample resolves it.
    if (!vpnProblemActivationDataKnown) return false;
    const row = vpnProblemActivationRows.get(intent.semantic);
    if (!row) return vpnProblemDropIntent(intent, 'dropped');
    if (!vpnProblemDestinationReady(intent)) return false;
    intent.state = 'settled';
    vpnProblemActivationPending = null;
    vpnFocusIssueTarget(row);
    return true;
}

function vpnProblemActivationRowsChanged(rows) {
    const next = new Map();
    for (let i = 0; i < rows.length; i++) {
        next.set(vpnRowActivationKey(rows[i]), rows[i]);
    }
    vpnProblemActivationRows = next;
    vpnProblemActivationDataKnown = true;
    vpnProblemActivationSettle();
}

// A refused or unavailable status read is not proof the condition ended.
function vpnProblemActivationDataUnknown() {
    vpnProblemActivationDataKnown = false;
}

function vpnProblemActivateRow(row) {
    if (!row) return false;
    const intent = vpnProblemIntentFor(row);
    vpnProblemActivationRows.set(intent.semantic, row);
    if (!vpnProblemDestinationReady(intent)) {
        // Without the page boot's loader nothing will arrive later, and an
        // already evaluated controller is not fetched again: refuse the press
        // rather than hold an intent nothing can deliver.
        if (typeof vpnMountSection !== 'function') return false;
        if (typeof vpnModuleRegistered === 'function' && vpnModuleRegistered('diagnostics_page') &&
            typeof vpnFocusIssueTarget !== 'function') return false;
        vpnProblemActivationPending = intent;
        vpnMountSection('diagnostics');
        return true;
    }
    vpnProblemActivationPending = intent;
    return vpnProblemActivationSettle();
}

// vpnRenderActiveProblemsCards renders the problem rows and returns their count.
// It never changes the Advanced Diagnostics open state.
function vpnRenderActiveProblemsCards(status, context) {
    const ctx = context || {};
    const problemListElem = document.getElementById('vpn-fwd-problem-list');
    const rowsKnown = !!status && status.forwarder_available === true;
    const rows = rowsKnown ? vpnIssueRows(status) : [];

    vpnRenderProblemState(vpnProblemState(status));

    if (!problemListElem) {
        if (rowsKnown) vpnProblemActivationRowsChanged(rows);
        else vpnProblemActivationDataUnknown();
        return rows.length;
    }

    if (rows.length === 0) {
        problemListElem.textContent = '';
        problemListElem.hidden = true;
        vpnLastActiveProblemKeys = new Set();
        if (typeof window !== 'undefined') window.vpnLastActiveProblemKeys = vpnLastActiveProblemKeys;
        vpnAnnounceProblems([]);
        if (rowsKnown) vpnProblemActivationRowsChanged([]);
        else vpnProblemActivationDataUnknown();
        return 0;
    }

    problemListElem.textContent = '';
    problemListElem.hidden = false;

    for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        const upperSev = String(row.severity || '').toUpperCase();
        const severity = (upperSev === 'CRITICAL' || upperSev === 'DOWN') ? 'critical'
            : upperSev === 'DEGRADED' ? 'degraded' : 'warning';

        const li = document.createElement('li');
        li.className = 'vpn-issue';
        li.setAttribute('data-severity', severity);
        li.setAttribute('data-issue-key', row.key);

        const copy = document.createElement('div');
        copy.className = 'vpn-issue-copy';

        const severityEl = document.createElement('span');
        severityEl.className = 'vpn-issue-severity';
        const severityIcon = document.createElement('span');
        severityIcon.setAttribute('aria-hidden', 'true');
        severityIcon.textContent = severity === 'critical' ? '\u2297' : '\u26a0';
        severityEl.appendChild(severityIcon);
        const severityLabel = document.createElement('span');
        severityLabel.textContent = vpnIssueSeverityLabel(upperSev);
        severityEl.appendChild(severityLabel);
        copy.appendChild(severityEl);

        const title = document.createElement('h3');
        title.className = 'vpn-issue-title';
        title.textContent = row.title;
        copy.appendChild(title);

        const entityText = vpnIssueEntityLabel(row);
        if (entityText) {
            const entity = document.createElement('p');
            entity.className = 'vpn-issue-entity';
            const bdi = document.createElement('bdi');
            bdi.textContent = entityText;
            entity.appendChild(bdi);
            copy.appendChild(entity);
        }

        // The onset is a separate line so the explanation and the known entity stay
        // readable on their own. vpn_fwd_onset is printf-style, so format it directly.
        if (row.firstObserved) {
            const onset = document.createElement('p');
            onset.className = 'vpn-issue-entity';
            const onsetFmt = _('vpn_fwd_onset') || 'Onset: %s';
            onset.textContent = onsetFmt.replace('%s', vpnFormatTime(row.firstObserved));
            copy.appendChild(onset);
        }
        li.appendChild(copy);

        const action = document.createElement('button');
        action.type = 'button';
        action.className = 'btn btn-secondary btn-sm vpn-issue-action';
        action.textContent = (row.sessionId || row.connectionId) ? _('vpn_issue_inspect_session') : _('vpn_issue_inspect');
        action.setAttribute('data-action', 'vpn-issue-inspect');
        action.setAttribute('data-issue-key', row.key);
        // The handler is also stored on the node so a test harness without a real
        // event dispatcher can invoke exactly the code a click runs.
        //
        // The detail this action reveals belongs to the deferred diagnostics
        // controller, and the row can paint - and be replaced by an ordinary
        // status refresh - before that module arrives. The press is therefore
        // handed to the one activation owner, which records it by the row's
        // stable identity and delivers it once the destination is ready. Only an
        // accepted key is cancelled; Enter and Space are handled here because
        // not every host (JSDOM) turns a native button key into a click.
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
    vpnProblemActivationRowsChanged(rows);
    return rows.length;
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

    // Data Plane Performance
    const r = status.rates || {};
    const dThroughput = document.getElementById('vpn-diag-throughput');
    if (dThroughput) {
        dThroughput.textContent = r.available !== true ? _('vpn_diag_traffic_unavailable') :
            'Rx: ' + fmtBps(r.rx_bps || 0) + ' | Tx: ' + fmtBps(r.tx_bps || 0);
    }
    [['vpn-diag-ewma5m', 'rx_bps_avg_5m', 'tx_bps_avg_5m'],
        ['vpn-diag-ewma1h', 'rx_bps_avg_1h', 'tx_bps_avg_1h']].forEach(function(f) {
        const el = document.getElementById(f[0]);
        if (el) el.textContent = r.available !== true ? _('vpn_diag_traffic_unavailable') :
            'Rx: ' + fmtBps(r[f[1]] || 0) + ' | Tx: ' + fmtBps(r[f[2]] || 0);
    });

    // Recent forward-write p95. The gate is the SAMPLE COUNT plus a finite value:
    // p95_health_samples == 0 means nothing was written in the window, so the
    // percentile is NOT MEASURED (never a numeric zero); write_total increments
    // before completion and the historical reservoir has no provable sample.
    const dLatPct = document.getElementById('vpn-diag-lat-percentiles');
    if (dLatPct) {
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

    const dQueueOcc = document.getElementById('vpn-diag-queue-occ');
    if (dQueueOcc) {
        const qp = status.queue_pressure || {};
        const uPct = qp.utilization_pct !== undefined ? qp.utilization_pct.toFixed(1) : (cap > 0 ? (occ / cap * 100).toFixed(1) : '0.0');
        dQueueOcc.textContent = occ + ' / ' + cap + ' (' + uPct + '%)';
        dQueueOcc.style.color = (qp.utilization_pct >= 80 || (cap > 0 && occ >= cap * 0.8)) ? 'var(--danger)' : '';
    }
    const dQueuePeak = document.getElementById('vpn-diag-queue-peak');
    if (dQueuePeak) {
        const qp = status.queue_pressure || {};
        const hwPct = qp.high_water_pct !== undefined ? qp.high_water_pct.toFixed(1) : (cap > 0 ? (peak / cap * 100).toFixed(1) : '0.0');
        dQueuePeak.textContent = peak + ' (' + hwPct + '%)';
    }

    // Traffic Drops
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

    const reasonTable = document.getElementById('vpn-diag-drop-reasons');
    if (reasonTable) {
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
            const emptyRow = document.createElement('div');
            emptyRow.className = 'text-muted';
            emptyRow.textContent = dc.rates_available === false ?
                _('vpn_diag_loss_unavailable') :
                (_('vpn_diag_no_active_drops') || 'No active drops');
            reasonTable.appendChild(emptyRow);
        }
    }

    // Engine & Route Integrity
    const dEngine = document.getElementById('vpn-diag-engine-status');
    if (dEngine) {
        const awgState = status.listener_running ? (_('vpn_diag_state_active') || 'active') : (_('vpn_diag_state_stopped') || 'stopped');
        const vt = status.virtual_tun || {};
        const vtUp = vt.upstream_to_nexus || {};
        const vtNexus = vt.nexus_to_upstream || {};
        const dc = status.drop_categories || {};
        const rates = dc.reason_rates || {};
        const vtDropRate = (dc.rates_available === true) ? (Number(rates['client_virtualtun_drops'] || 0) + Number(rates['return_virtualtun_drops'] || 0)) : 0;
        const upCap = Number(vtUp.capacity || 0);
        const nexusCap = Number(vtNexus.capacity || 0);
        const upOcc = Number(vtUp.occupancy || 0);
        const nexusOcc = Number(vtNexus.occupancy || 0);
        const upUtil = upCap > 0 ? upOcc / upCap : 0;
        const nexusUtil = nexusCap > 0 ? nexusOcc / nexusCap : 0;

        let vtStatus = _('vpn_fwd_healthy') || 'Healthy';
        let isVtDegraded = false;
        let isVtWarning = false;

        if (vt.available === false || (upCap === 0 && nexusCap === 0 && upOcc === 0 && nexusOcc === 0)) {
            vtStatus = _('vpn_diag_loss_unavailable') || 'Unavailable';
        } else if (upUtil >= 0.8 || nexusUtil >= 0.8 || vtDropRate >= 10.0) {
            isVtDegraded = true;
            vtStatus = _('vpn_fwd_degraded') || 'Degraded';
        } else if (upUtil >= 0.5 || nexusUtil >= 0.5 || vtDropRate > 0) {
            isVtWarning = true;
            vtStatus = _('vpn_fwd_warning') || 'Warning';
        }

        dEngine.textContent = 'amneziawg-go (' + awgState + ') \u2022 VirtualTUN: ' + vtStatus;
        if (!status.listener_running || isVtDegraded) {
            dEngine.style.color = 'var(--danger)';
        } else if (isVtWarning) {
            dEngine.style.color = 'var(--warning)';
        } else if (vt.available === false || vtStatus === (_('vpn_diag_loss_unavailable') || 'Unavailable')) {
            dEngine.style.color = 'var(--text-muted)';
        } else {
            dEngine.style.color = 'var(--success)';
        }
    }
    const peerSyncUnavailable = _('vpn_diag_peer_sync_unavailable');
    const ps = status.peer_sync;
    const psAvailable = !!ps && typeof ps === 'object';
    const dPeers = document.getElementById('vpn-diag-peers-status');
    if (dPeers) {
        if (psAvailable) {
            dPeers.textContent = (ps.desired_peers || 0) + ' / ' + (ps.actual_peers || 0);
            dPeers.style.color = (ps.desired_peers || 0) === (ps.actual_peers || 0) ? '' : 'var(--warning)';
        } else {
            dPeers.textContent = peerSyncUnavailable;
            dPeers.style.color = 'var(--text-muted)';
        }
    }
    const dHsFresh = document.getElementById('vpn-diag-hs-freshness');
    if (dHsFresh) {
        const hsf = status.handshake_freshness || {};
        dHsFresh.textContent = '<2m: ' + (hsf.under_2m_count || 0) + ' | 2-5m: ' + (hsf.between_2m_5m_count || 0) + ' | >5m: ' + (hsf.over_5m_count || 0) + ' | ' + _('vpn_diag_peer_sync_never') + ': ' + (hsf.never_count || 0);
    }

    // Aggregate recent write stalls. Issue #955 retires the slow-write summary tile
    // but requires its raw value to stay reachable here. stalls_recent is the count
    // over stalls_window_sec; the horizon is printed with it so the number cannot be
    // read as a since-reset total. A window of 0 means the producer reported no
    // horizon, so the count is not measured rather than silently timeless.
    const dStallsRecent = document.getElementById('vpn-diag-write-stalls-recent');
    if (dStallsRecent) {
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

    // System & Fleet Resources
    const dResCpu = document.getElementById('vpn-diag-res-cpu');
    if (dResCpu) {
        const rr = status.runtime_resources || {};
        dResCpu.textContent = (rr.cpu_percent || 0).toFixed(1) + '%';
    }
    const dResMem = document.getElementById('vpn-diag-res-mem');
    if (dResMem) {
        const rr = status.runtime_resources || {};
        const allocMB = ((rr.memory_alloc_bytes || 0) / 1048576).toFixed(1);
        const limitMB = ((rr.memory_limit_bytes || 0) / 1048576).toFixed(1);
        const pct = (rr.memory_usage_pct || 0).toFixed(1);
        dResMem.textContent = vpnDiagText('vpn_diag_heap_memory', {value:allocMB}) + ' / ' +
            (rr.memory_limit_available === true ? limitMB + ' MiB (' + pct + '%)' : _('vpn_diag_memory_limit_unavailable'));
    }
    const dResFd = document.getElementById('vpn-diag-res-fd');
    if (dResFd) {
        const rr = status.runtime_resources || {};
        dResFd.textContent = (rr.open_file_desc || 0) + ' / ' + (rr.max_file_desc || 0);
    }

    const backendTraffic = document.getElementById('vpn-diag-be-traffic');
    if (backendTraffic) {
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
            const row = document.createElement('div');
            row.textContent = parts.join(' \u2022 ');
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
    const problemListElem = document.getElementById('vpn-fwd-problem-list');
    if (problemListElem) {
        problemListElem.textContent = '';
        problemListElem.hidden = true;
    }
    // The announcement sink belongs to the live region, so a failed poll clears it
    // together with the rows it described.
    vpnAnnounceProblems([]);
    // The Advanced Diagnostics open state belongs to the operator: not reset here,
    // so a failed poll never closes a panel the operator opened.
    vpnLastActiveProblemKeys = null;
    vpnLastActiveProblemCount = 0;
    if (typeof window !== 'undefined') {
        window.vpnLastActiveProblemKeys = null;
        window.vpnLastActiveProblemCount = 0;
    }
}

function vpnResetTechDiagnosticCards() {
    const diagIds = [
        'vpn-diag-throughput', 'vpn-diag-ewma5m', 'vpn-diag-ewma1h',
        'vpn-diag-lat-percentiles',
        'vpn-diag-queue-occ', 'vpn-diag-queue-peak',
        'vpn-diag-drops-client', 'vpn-diag-drops-return', 'vpn-diag-drops-total', 'vpn-diag-drop-reasons',
        'vpn-diag-engine-status', 'vpn-diag-peers-status', 'vpn-diag-hs-freshness', 'vpn-diag-routing-counts',
        'vpn-diag-write-stalls-recent',
        'vpn-diag-res-cpu', 'vpn-diag-res-mem', 'vpn-diag-res-fd',
        'vpn-fwd-counters-since'
    ];
    for (let i = 0; i < diagIds.length; i++) {
        const el = document.getElementById(diagIds[i]);
        if (el) {
            el.textContent = '-';
            el.style.color = '';
        }
    }
    // Rows with no sample after a failed poll read Not measured, never zero.
    ['vpn-diag-lat-percentiles', 'vpn-diag-write-stalls-recent'].forEach(function(id) {
        const el = document.getElementById(id);
        if (el) {
            el.textContent = _('vpn_diag_not_measured');
            el.classList.add('vpn-not-measured');
        }
    });
    const dRoutBadge = document.getElementById('vpn-diag-routing-badge');
    if (dRoutBadge) {
        dRoutBadge.className = 'badge';
        dRoutBadge.textContent = '-';
    }
    const dRoutAlerts = document.getElementById('vpn-diag-routing-alerts');
    if (dRoutAlerts) {
        dRoutAlerts.textContent = '';
        dRoutAlerts.hidden = true;
    }
    const beTraffic = document.getElementById('vpn-diag-be-traffic');
    if (beTraffic) {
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
    window.vpnIssueSeverityLabel = vpnIssueSeverityLabel;
    window.vpnAnnounceProblems = vpnAnnounceProblems;
    window.vpnFormatHealthWindow = vpnFormatHealthWindow;
    window.vpnResetHealthProblems = vpnResetHealthProblems;
    window.vpnResetTechDiagnosticCards = vpnResetTechDiagnosticCards;
}

// This file has been evaluated: the page boot asks this registry before it
// requests a module, so the module itself records the answer.
if (typeof vpnMarkModule === 'function') vpnMarkModule('health_problems');
