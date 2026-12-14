/* ===== Amnezia Nexus — Server Page Actions & Modals Controller ===== */
// Extracted from web/templates/server.html per Issue #501 (Epic #475 Phase 3).

let currentInstallProto = 'awg';
let currentConfig = '';
let currentVpnLink = '';
let currentConfigName = 'connection';
let serverConfigFilename = 'server.conf';
// The last byte-faithful config read, kept as the server sent it. An HTML
// textarea cannot represent CR: its value getter rewrites CRLF and lone CR as
// LF, so what the control hands back is not the document that was read. An
// unchanged editor must still submit the bytes the file holds, not that LF copy.
// Null whenever the open document is not one read byte-for-byte.
let serverConfigSource = null;
let isEditingConn = false;
let editingClientId = null;
let renameServerId = null;
let editHostServerId = null;

function switchCategory(cat) {
    const grids = ['protocols-grid', 'management-grid'];
    const tabs = ['tab-protocols', 'tab-management'];

    grids.forEach(g => {
        const el = document.getElementById(g);
        if (el) el.classList.add('hidden');
    });
    tabs.forEach(t => {
        const el = document.getElementById(t);
        if (el) el.classList.remove('active');
    });

    const activeGrid = document.getElementById(cat + '-grid');
    const activeTab = document.getElementById('tab-' + cat);

    if (activeGrid) activeGrid.classList.remove('hidden');
    if (activeTab) {
        activeTab.classList.add('active');
        // The current tab is named as well as painted: .active carries the
        // styling, and aria-current exposes the same button to assistive
        // technology. The page renders the first tab marked, so this keeps the
        // attribute in step with the class instead of adding a second state.
        tabs.forEach(t => {
            const el = document.getElementById(t);
            if (!el) return;
            if (el === activeTab) el.setAttribute('aria-current', 'true');
            else el.removeAttribute('aria-current');
        });
    }
}

function getProtoTitle(proto) {
    switch (proto) {
        case 'awg': return 'AmneziaWG';
        case 'telemt': return 'MTProxyL';
        case 'vless': return 'Xray (VLESS+REALITY)';
        case 'naive': return 'NaiveProxy';
        default: return proto;
    }
}

// Toggle Docker container start/stop
//
// The intended transition is always named in the request. The endpoint's
// omitted-action default is `restart`, which would restart a container the
// operator is starting; a control labelled Start must therefore send `start`
// rather than inherit that default, and Stop sends `stop`.
async function toggleContainer(proto, isRunning) {
    const name = getProtoTitle(proto);
    const action = isRunning ? _('stopping') : _('starting');
    const confirmed = await UI.confirm({
        title: isRunning ? (_('stop_btn') || 'Stop') : (_('start_btn') || 'Start'),
        message: `${isRunning ? _('stop_container_confirm') : _('start_container_confirm')}`.replace('{}', name),
        confirmVariant: isRunning ? 'danger' : 'primary'
    });
    if (!confirmed) return;

    try {
        UI.toast(`${action} ${name}...`, 'info');
        const res = await API.post(`/api/servers/${SERVER_ID}/container/toggle`, {
            protocol: proto,
            action: isRunning ? 'stop' : 'start',
        });
        UI.toast(`${name} ${res.state === 'stop' ? _('stopped') : _('started')}`, 'success');
        setTimeout(() => checkServer(), 1500);
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

// View server-side config
async function showServerConfig(proto) {
    const name = getProtoTitle(proto);
    serverConfigSource = null;
    try {
        UI.toast(_('loading'), 'info');
        const res = await API.post(`/api/servers/${SERVER_ID}/server_config`, { protocol: proto });
        const config = res.config || '';
        document.getElementById('serverConfigModalTitle').textContent = `${_('server_config')} — ${name}`;
        document.getElementById('serverConfigProto').value = proto;
        document.getElementById('serverConfigText').value = config;
        // Telemt's read returns the stored bytes, so remember them beside the
        // form the control will hand back for them. The save path submits the
        // remembered bytes while the text is unchanged.
        if (proto === 'telemt') {
            serverConfigSource = { raw: config, editable: asEditableText(config) };
        }
        serverConfigFilename = `server_${proto}.conf`;
        openModal('serverConfigModal');
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

// Save server config changes
async function saveServerConfig() {
    const proto = document.getElementById('serverConfigProto').value;
    const newConfig = document.getElementById('serverConfigText').value;
    const config = configTextToSave(newConfig);
    const btn = document.getElementById('saveServerConfigBtn');
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = _('saving');

    try {
        const res = await API.post(`/api/servers/${SERVER_ID}/server_config/save`, {
            protocol: proto,
            config: config
        });
        // A resolved request only proves the panel accepted the write. The save
        // answer carries either whether the serving process matched the saved
        // settings (Telemt) or, for a raw save whose acknowledgement was never
        // read, an unknown status. Only an explicit "applied" outcome may be
        // presented as a successful save; unknown and not_applied keep the
        // editor open with the draft and carry the server detail, which states
        // what was verified and what to do next. The editor reuses existing
        // severity labels instead of save-specific locale keys.
        const outcome = res && res.outcome;
        const serverStatus = res && res.status;
        const detailValue = res && (res.reason || res.message || res.error);
        const detailText = detailValue ? ': ' + detailValue : '';
        if (outcome === 'not_applied') {
            UI.toast(_('error') + detailText, 'error');
            return;
        }
        if (serverStatus === 'unknown' || outcome === 'unknown') {
            const unknownDetail = detailText || (outcome === 'unknown' ? ': the serving state could not be verified; check the MTProxyL service on the server, then save again to confirm' : '');
            UI.toast(_('vpn_fwd_warning') + unknownDetail, 'warning');
            return;
        }
        if (outcome === 'applied') {
            UI.toast(_('success') + detailText, 'success');
            closeModal('serverConfigModal');
            return;
        }
        if (proto === 'telemt') {
            // An unread 2xx reply leaves the outcome unverified: never present
            // it as a confirmed save or close the editor.
            const unread = detailValue || 'the save reply could not be read';
            UI.toast(_('vpn_fwd_warning') + ': ' + unread + '; the serving state is unverified, so read the configuration back and check the MTProxyL service before saving again', 'warning');
            return;
        }
        UI.toast(_('success'), 'success');
        closeModal('serverConfigModal');
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    } finally {
        btn.disabled = false;
        btn.textContent = oldText;
    }
}

/**
 * The form a textarea hands back for a document: the control normalises CRLF
 * and lone CR to LF in its value, so this is what an unmodified editor returns
 * for that document.
 *
 * @param {string} text
 * @returns {string}
 */
function asEditableText(text) {
    return String(text).replace(/\r\n?/g, '\n');
}

/**
 * The config string to submit for the editor text `editable`.
 *
 * A textarea cannot hold CR, so submitting what it returns rewrites every CRLF
 * and lone CR in a document the operator never changed. While the editor still
 * holds the document that was read, the read bytes are submitted instead. Once
 * the text differs, the operator's edit is the submitted value.
 *
 * Only a byte-faithful read sets serverConfigSource, so other protocols keep
 * submitting exactly what the control holds.
 *
 * @param {string} editable
 * @returns {string}
 */
function configTextToSave(editable) {
    if (serverConfigSource !== null && editable === serverConfigSource.editable) {
        return serverConfigSource.raw;
    }
    return editable;
}

// ========== Protocol Installation ==========
function openInstallModal(proto) {
    currentInstallProto = proto;
    const name = getProtoTitle(proto);
    document.getElementById('installModalTitle').textContent = `${_('install')} ${name}`;

    const portInput = document.getElementById('installPort');
    const portLabel = document.getElementById('installPortLabel');
    const portHint = document.getElementById('installPortHint');
    const telemtOpts = document.getElementById('telemtOptions');
    const awgOpts = document.getElementById('awgOptions');
    const vlessOpts = document.getElementById('vlessOptions');
    const naiveOpts = document.getElementById('naiveOptions');

    if (telemtOpts) telemtOpts.style.display = 'none';
    if (awgOpts) awgOpts.style.display = 'none';
    if (vlessOpts) vlessOpts.style.display = 'none';
    if (naiveOpts) naiveOpts.style.display = 'none';

    if (proto === 'telemt') {
        portLabel.textContent = _('port') + ' (TCP)';
        portInput.value = '443';
        portInput.disabled = false;
        portHint.textContent = _('port_telemt_hint');
        if (telemtOpts) telemtOpts.style.display = 'block';
    } else if (proto === 'vless') {
        portLabel.textContent = _('port') + ' (TCP)';
        portInput.value = '443';
        portInput.disabled = false;
        portHint.textContent = 'Port 443 TCP (REALITY) + 54321 (Vision)';
        if (vlessOpts) vlessOpts.style.display = 'block';
    } else if (proto === 'naive') {
        portLabel.textContent = _('port') + ' (TCP)';
        portInput.value = '443';
        portInput.disabled = false;
        portHint.textContent = 'Port 443 TCP/UDP (HTTP/3)';
        if (naiveOpts) naiveOpts.style.display = 'block';
    } else {
        portLabel.textContent = _('port') + ' (UDP)';
        portInput.value = '55424';
        portInput.disabled = false;
        portHint.textContent = _('port_default_hint');
        if (awgOpts) awgOpts.style.display = 'block';
    }

    document.getElementById('installForm').classList.remove('hidden');
    document.getElementById('installProgress').classList.add('hidden');
    document.getElementById('installDone').style.display = 'none';
    openModal('installModal');
}

/**
 * Append one line to the install log as text.
 *
 * The log carries text the panel did not author: a refusal can describe what the
 * managed server reported, and the response body is not trusted. Every line is
 * therefore built as a DOM node whose content is set with textContent, never
 * assembled into an HTML string, so markup in such text is displayed literally
 * instead of being parsed into the privileged panel origin.
 *
 * @param {HTMLElement} logEl
 * @param {'info'|'success'|'error'} kind
 * @param {*} text
 */
function appendInstallLogLine(logEl, kind, text) {
    const line = document.createElement('div');
    line.className = 'log-line ' + kind;
    line.textContent = String(text);
    logEl.appendChild(line);
}

async function installProtocol() {
    const port = document.getElementById('installPort').value;
    const btn = document.getElementById('installBtn');
    const text = document.getElementById('installBtnText');
    const spinner = document.getElementById('installSpinner');
    btn.disabled = true;
    text.textContent = _('installing');
    spinner.classList.remove('hidden');
    document.getElementById('installForm').classList.add('hidden');
    const progressDiv = document.getElementById('installProgress');
    progressDiv.classList.remove('hidden');
    const logEl = document.getElementById('installLog');
    const fillEl = document.getElementById('installProgressFill');
    logEl.textContent = '';
    appendInstallLogLine(logEl, 'info', _('start_install'));
    fillEl.style.width = '10%';
    fillEl.style.background = '';
    let progressInterval = null;
    try {
        const progressSteps = [
            { pct: 20, msg: _('check_docker') },
            { pct: 40, msg: _('prepare_host') },
            { pct: 50, msg: _('build_container') },
        ];
        let stepIdx = 0;
        progressInterval = setInterval(() => {
            if (stepIdx < progressSteps.length) {
                fillEl.style.width = progressSteps[stepIdx].pct + '%';
                appendInstallLogLine(logEl, 'info', progressSteps[stepIdx].msg);
                logEl.scrollTop = logEl.scrollHeight;
                stepIdx++;
            }
        }, 2000);
        const params = {
            protocol: currentInstallProto, port: port,
        };
        if (currentInstallProto === 'telemt') {
            params.tls_emulation = document.getElementById('installTelemtTls').checked;
            params.tls_domain = document.getElementById('installTelemtDomain').value;
            params.max_connections = parseInt(document.getElementById('installTelemtMaxConns').value) || 0;
        }
        if (currentInstallProto === 'vless') {
            const vlessSniEl = document.getElementById('installVlessSni');
            const vlessFlowEl = document.getElementById('installVlessFlow');
            params.vless_options = {
                port: port,
                server_name: vlessSniEl ? vlessSniEl.value.trim() : 'gateway.icloud.com',
                flow: vlessFlowEl ? vlessFlowEl.value : 'xtls-rprx-vision'
            };
        }
        if (currentInstallProto === 'naive') {
            const naiveDomainEl = document.getElementById('installNaiveDomain');
            const naiveDecoyEl = document.getElementById('installNaiveDecoy');
            params.naive_options = {
                port: port,
                domain: naiveDomainEl ? naiveDomainEl.value.trim() : '',
                decoy_template: naiveDecoyEl ? naiveDecoyEl.value : 'minecraft'
            };
        }
        if (['awg'].includes(currentInstallProto)) {
            const profileSelect = document.getElementById('installAwgProfile');
            if (profileSelect && profileSelect.value) {
                params.awg_profile = profileSelect.value;
            }
            const cpsSelect = document.getElementById('installAwgCpsProtocol');
            if (cpsSelect && cpsSelect.value) {
                params.awg_cps_protocol = cpsSelect.value;
            }
        }
        const result = await API.post(`/api/servers/${SERVER_ID}/install`, params);
        fillEl.style.width = '100%';
        if (result.log) {
            result.log.forEach(line => {
                appendInstallLogLine(logEl, 'success', '✓ ' + line);
            });
        }
        logEl.scrollTop = logEl.scrollHeight;
        UI.toast(_('install_success'), 'success');
        document.getElementById('installDone').style.display = '';
    } catch (err) {
        fillEl.style.width = '100%';
        fillEl.style.background = 'linear-gradient(135deg, #ef4444, #dc2626)';
        const failureText = String((err && err.message) || err);
        appendInstallLogLine(logEl, 'error', '✕ ' + _('error') + ': ' + failureText);
        logEl.scrollTop = logEl.scrollHeight;
        UI.toast(_('install_error') + failureText, 'error');
        document.getElementById('installDone').style.display = '';
    } finally {
        if (progressInterval) {
            clearInterval(progressInterval);
            progressInterval = null;
        }
    }
}

async function scanRealitySNI() {
    const scanBtn = document.getElementById('vlessScanBtn');
    const sniInput = document.getElementById('installVlessSni');
    const sniSelect = document.getElementById('installVlessSniSelect');
    if (scanBtn) scanBtn.disabled = true;

    try {
        UI.toast('Scanning optimal REALITY camouflage domains...', 'info');
        const res = await API.post(`/api/servers/${SERVER_ID}/reality/scan-sni`, {});
        if (res && res.results && res.results.length > 0) {
            if (sniSelect) {
                sniSelect.innerHTML = '<option value="">-- Select optimal SNI candidate --</option>';
                res.results.forEach(r => {
                    if (r.status === 'ok') {
                        const opt = document.createElement('option');
                        opt.value = r.domain;
                        opt.textContent = `${r.domain} (${r.rtt_ms}ms, ${r.country || ''} AS${r.asn || ''})`;
                        sniSelect.appendChild(opt);
                    }
                });
                sniSelect.style.display = 'block';
                sniSelect.onchange = () => {
                    if (sniSelect.value && sniInput) {
                        sniInput.value = sniSelect.value;
                    }
                };
            }
            const best = res.results.find(r => r.status === 'ok');
            if (best && sniInput) {
                sniInput.value = best.domain;
            }
            UI.toast('Camouflage SNI candidates ranked successfully', 'success');
        } else {
            UI.toast('No candidate domains passed active probing', 'warning');
        }
    } catch (err) {
        UI.toast('SNI scan failed: ' + (err.message || String(err)), 'error');
    } finally {
        if (scanBtn) scanBtn.disabled = false;
    }
}

async function uninstallProtocol(proto) {
    const name = getProtoTitle(proto);
    const confirmed = await UI.confirm({
        title: _('uninstall') || 'Uninstall Protocol',
        message: _('uninstall_confirm').replace('{}', name),
        confirmVariant: 'danger'
    });
    if (!confirmed) return;
    try {
        await API.post(`/api/servers/${SERVER_ID}/uninstall`, { protocol: proto });
        UI.toast(`${name} ${_('stopped')}`, 'success');
        setTimeout(() => window.location.reload(), 800);
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

// ========== Connection Management Actions ==========
async function copyConnectionConfig(clientId, connName, btnEl) {
    const proto = document.getElementById('connProtoSelect').value;
    try {
        UI.toast(_('loading'), 'info');
        const result = await API.post(`/api/servers/${SERVER_ID}/connections/config`, {
            protocol: proto,
            client_id: clientId,
        });
        if (result && result.config) {
            await UI.copy(result.config, btnEl);
        } else {
            UI.toast(_('config_unavailable') || 'Config unavailable', 'warning');
        }
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

async function rotateClientMimicry(clientId) {
    try {
        UI.toast(_('loading'), 'info');
        const res = await API.post(`/api/servers/${SERVER_ID}/connections/${clientId}/rotate-mimicry`);
        UI.toast(`Rotated to ${(res.rotation && res.rotation.awg_mimicry ? res.rotation.awg_mimicry : 'next').toUpperCase()}`, 'success');
        loadConnections();
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

async function addConnection() {
    const proto = document.getElementById('connProtoSelect').value;
    const connName = document.getElementById('connectionName').value.trim();
    const userId = document.getElementById('connectionUserId').value || null;
    const btn = document.getElementById('addConnBtn');
    const text = document.getElementById('addConnBtnText');
    const spinner = document.getElementById('addConnSpinner');
    btn.disabled = true;
    text.textContent = isEditingConn ? _('saving') : _('creating');
    spinner.classList.remove('hidden');
    try {
        const params = {
            protocol: proto, user_id: userId,
        };
        if (isEditingConn) {
            params.client_id = editingClientId;
            if (connName) {
                params.name = connName;
            }
        } else {
            params.name = connName || 'Connection';
        }
        if (proto === 'awg') {
            const mimicrySelect = document.getElementById('awgMimicryProfile');
            if (mimicrySelect && mimicrySelect.value) {
                params.awg_mimicry = mimicrySelect.value;
            }
        }
        if (proto === 'telemt' && isEditingConn) {
            params.telemt_quota = document.getElementById('telemtQuota').value || null;
            params.telemt_max_ips = parseInt(document.getElementById('telemtMaxIps').value) || null;
            params.telemt_expiry = document.getElementById('telemtExpiry').value || null;
        }
        const result = await API.post(isEditingConn ? `/api/servers/${SERVER_ID}/connections/edit` : `/api/servers/${SERVER_ID}/connections/add`, params);
        if (isEditingConn) {
            UI.toast(_('connection_updated'), 'success');
            closeModal('addConnectionModal');
        } else {
            UI.toast(_('connection_created').replace('{}', connName || 'Connection'), 'success');
            closeModal('addConnectionModal');
            document.getElementById('connectionName').value = '';
            if (result.config) {
                currentConfig = result.config;
                currentVpnLink = result.vpn_link || '';
                currentConfigName = (connName || 'Connection').replace(/\s+/g, '_');
                document.getElementById('configModalTitle').textContent = `${_('config')} — ${connName || 'Connection'}`;
                document.getElementById('configText').textContent = result.config;
                document.getElementById('vpnLinkText').textContent = currentVpnLink;
                const isNoVpnKey = (proto === 'telemt' || proto === 'naive');
                const vpnTab = document.getElementById('configTabVpn') || document.querySelectorAll('.config-tab')[1];
                const panelVpn = document.getElementById('panel-vpn');
                if (vpnTab) vpnTab.style.display = isNoVpnKey ? 'none' : '';
                if (panelVpn) panelVpn.style.display = isNoVpnKey ? 'none' : '';
                document.getElementById('qrHint').textContent = (proto === 'telemt') ? _('qr_hint_telemt') : _('qr_hint');
                switchConfigTab('conf');
                openModal('configModal');
                generateQR(result.config);
            }
        }
        loadConnections();
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    } finally {
        btn.disabled = false;
        text.textContent = isEditingConn ? _('save') : _('create');
        spinner.classList.add('hidden');
    }
}

function openAddConnectionModal(isEdit = false, clientData = null) {
    isEditingConn = isEdit;
    const proto = document.getElementById('connProtoSelect').value;
    const telemtOpts = document.getElementById('telemtConnOptions');
    const awgMimicryOpts = document.getElementById('awgMimicryOptions');

    document.getElementById('addConnectionModalTitle').textContent = isEdit ? _('edit_connection') : _('add_connection');
    document.getElementById('addConnBtnText').textContent = isEdit ? _('save') : _('create');
    document.getElementById('connectionNameGroup').style.display = 'block';
    document.getElementById('connectionName').value = (isEdit && clientData && (clientData.name || clientData.clientName)) ? (clientData.name || clientData.clientName) : '';
    document.getElementById('connectionUserId').value = (isEdit && clientData && clientData.assigned_user_id) ? clientData.assigned_user_id : '';

    if (proto === 'awg') {
        if (awgMimicryOpts) awgMimicryOpts.style.display = isEdit ? 'none' : 'block';
        if (!isEdit) {
            if (document.getElementById('awgMimicryProfile')) document.getElementById('awgMimicryProfile').value = 'auto';
        }
    } else {
        if (awgMimicryOpts) awgMimicryOpts.style.display = 'none';
    }

    if (isEdit && clientData) {
        editingClientId = (clientData && (clientData.clientId || clientData.clientName)) || null;
    } else {
        editingClientId = null;
    }

    if (proto === 'telemt' && isEdit) {
        telemtOpts.style.display = 'block';
        if (isEdit && clientData) {
            document.getElementById('telemtQuota').value = clientData.quota || '';
            document.getElementById('telemtMaxIps').value = clientData.active_ips || '';
            document.getElementById('telemtExpiry').value = clientData.expiry || '';
        } else {
            document.getElementById('telemtQuota').value = '';
            document.getElementById('telemtMaxIps').value = '';
            document.getElementById('telemtExpiry').value = '';
        }
    } else {
        telemtOpts.style.display = 'none';
    }
    openModal('addConnectionModal', '#connectionName');
}

function editConnection(clientId) {
    const userData = window.connectionsStore[clientId];
    if (userData) {
        userData.clientId = clientId;
        openAddConnectionModal(true, userData);
    }
}

async function removeConnection(clientId) {
    const confirmed = await UI.confirm({
        title: _('delete') || 'Delete Connection',
        message: _('delete_connection_confirm') || 'Are you sure you want to delete this connection?',
        confirmVariant: 'danger'
    });
    if (!confirmed) return;

    const proto = document.getElementById('connProtoSelect').value;
    try {
        await API.post(`/api/servers/${SERVER_ID}/connections/remove`, {
            protocol: proto, client_id: clientId,
        });
        UI.toast(_('connection_deleted'), 'success');
        loadConnections();
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

async function showConnectionConfig(clientId, connName, hasKey) {
    const proto = document.getElementById('connProtoSelect').value;

    const isNoVpnKey = (proto === 'telemt' || proto === 'naive');
    const vpnTab = document.getElementById('configTabVpn') || document.querySelectorAll('.config-tab')[1];
    const panelVpn = document.getElementById('panel-vpn');
    if (vpnTab) vpnTab.style.display = isNoVpnKey ? 'none' : '';
    if (panelVpn) panelVpn.style.display = isNoVpnKey ? 'none' : '';
    document.getElementById('panel-qr').style.display = '';
    document.querySelectorAll('.config-tab')[2].style.display = '';

    document.getElementById('qrHint').textContent = (proto === 'telemt') ? _('qr_hint_telemt') : _('qr_hint');

    if (!hasKey) {
        document.getElementById('configModalTitle').textContent = `${_('config')} — ${connName}`;
        currentConfig = '';
        currentVpnLink = '';
        currentConfigName = connName.replace(/\s+/g, '_');
        document.getElementById('configText').innerHTML = `<div style="padding:var(--space-md);background:var(--bg-primary);border-radius:var(--radius-md);border:1px solid var(--border-color);"><div style="font-size:1.4rem;margin-bottom:var(--space-sm);">⚠️</div><div style="font-weight:600;margin-bottom:var(--space-sm);">${_('config_unavailable')}</div><div style="font-size:0.85rem;color:var(--text-muted);line-height:1.6;">${_('config_unavailable_desc').replace(/\\n/g, '<br>')}<br><br><strong>${_('client_public_key')}</strong><br><code style="word-break:break-all;font-size:0.78rem;">${UI.escapeHtml(clientId)}</code></div></div>`;
        document.getElementById('vpnLinkText').textContent = '';
        document.getElementById('panel-vpn').style.display = 'none';
        document.getElementById('panel-qr').style.display = 'none';
        document.querySelectorAll('.config-tab')[1].style.display = 'none';
        document.querySelectorAll('.config-tab')[2].style.display = 'none';
        switchConfigTab('conf');
        openModal('configModal');
        return;
    }

    try {
        UI.toast(_('loading'), 'info');
        const result = await API.post(`/api/servers/${SERVER_ID}/connections/config`, {
            protocol: proto, client_id: clientId,
        });
        if (result.config) {
            currentConfig = result.config;
            currentVpnLink = result.vpn_link || '';
            currentConfigName = connName.replace(/\s+/g, '_');
            document.getElementById('configModalTitle').textContent = `${_('config')} — ${connName}`;
            document.getElementById('configText').textContent = result.config;
            document.getElementById('vpnLinkText').textContent = currentVpnLink;
            switchConfigTab('conf');
            openModal('configModal');
            generateQR(result.config);
        }
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

async function toggleConnection(clientId, enable) {
    const proto = document.getElementById('connProtoSelect').value;
    if (proto === 'vless' || proto === 'naive') {
        UI.toast('Client disable is not supported for this protocol; use remove instead', 'error');
        return;
    }
    try {
        UI.toast(_('connection_enabled_disabled').replace('{status}', enable ? _('enabling') : _('disabling')) + '...', 'info');
        await API.post(`/api/servers/${SERVER_ID}/connections/toggle`, {
            protocol: proto, client_id: clientId, enable: enable,
        });
        UI.toast(_('connection_enabled_disabled').replace('{status}', enable ? _('enabled') : _('disabled')), 'success');
        loadConnections();
    } catch (err) {
        UI.toast(_('error') + ': ' + err.message, 'error');
    }
}

function switchConfigTab(tab) {
    const protoSelect = document.getElementById('connProtoSelect');
    const proto = protoSelect ? protoSelect.value : '';
    if (tab === 'vpn' && (proto === 'naive' || proto === 'telemt')) {
        tab = 'conf';
    }
    document.querySelectorAll('.config-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.config-panel').forEach(p => p.classList.remove('active'));
    const tabs = document.querySelectorAll('.config-tab');
    const panels = { conf: 'panel-conf', vpn: 'panel-vpn', qr: 'panel-qr' };
    const tabIdx = { conf: 0, vpn: 1, qr: 2 };
    if (tabs[tabIdx[tab]]) tabs[tabIdx[tab]].classList.add('active');
    if (document.getElementById(panels[tab])) document.getElementById(panels[tab]).classList.add('active');
}

function generateQR(text) {
    const container = document.getElementById('qrCode');
    container.innerHTML = '';
    try {
        new QRCode(container, {
            text: text, width: 280, height: 280,
            colorDark: '#000000', colorLight: '#ffffff',
            correctLevel: QRCode.CorrectLevel.L
        });
    } catch (e) {
        console.error('QR lib error:', e);
        container.innerHTML = `<div style="color:var(--text-muted);font-size:0.85rem;">${_('qr_error')}</div>`;
    }
}

function copyServerConfig(btnEl) {
    const el = document.getElementById('serverConfigText');
    const val = el ? el.value : '';
    UI.copy(val, btnEl);
}

function downloadServerConfig() {
    const el = document.getElementById('serverConfigText');
    const val = el ? el.value : '';
    UI.downloadFile(val, serverConfigFilename);
}

function reloadServerPage() {
    if (typeof UI !== 'undefined' && typeof UI.reload === 'function') {
        UI.reload();
    } else if (typeof window.reloadPage === 'function') {
        window.reloadPage();
    } else {
        window.location.reload();
    }
}

function finishProtocolInstall() {
    closeModal('installModal');
    reloadServerPage();
}

// ========== Server Management Modals ==========
async function rebootServer() {
    const confirmed = await UI.confirm({
        title: _('reboot_server') || 'Reboot Server',
        message: 'Are you sure you want to reboot the server? Disconnections will occur.',
        confirmText: 'Reboot',
        confirmVariant: 'warning'
    });
    if (!confirmed) return;

    try {
        UI.toast('Rebooting server...', 'info');
        const res = await API.post(`/api/servers/${SERVER_ID}/reboot`);
        // 202 with an unknown status means the command was sent but no answer
        // was read; the server may or may not be rebooting. Reuse the existing
        // warning label and carry the server's reachability instruction in the
        // detail text so no reboot-specific locale key is needed.
        if (res && res.status === 'unknown') {
            const detail = res.message || res.reason;
            UI.toast(_('vpn_fwd_warning') + (detail ? ': ' + detail : ''), 'warning');
        } else {
            UI.toast('Server is rebooting', 'success');
        }
    } catch (err) {
        UI.toast('Error: ' + err.message, 'error');
    }
}

async function clearServer() {
    const confirmed = await UI.confirm({
        title: _('clear_server') || 'Clear Server',
        message: '⚠️ WARNING: This will completely delete all Amnezia configurations, containers, and data from /opt/amnezia on the server! Are you absolutely sure?',
        confirmText: 'Clear Server Data',
        confirmVariant: 'danger'
    });
    if (!confirmed) return;

    try {
        UI.toast('Clearing server from Amnezia software...', 'info');
        await API.post(`/api/servers/${SERVER_ID}/clear`);
        UI.toast('Server cleared successfully!', 'success');
        setTimeout(() => location.reload(), 1500);
    } catch (err) {
        UI.toast('Error: ' + err.message, 'error');
    }
}

async function removeServer() {
    const confirmed = await UI.confirm({
        title: _('remove_server') || 'Remove Server',
        message: _('remove_server_confirm') || 'Are you sure you want to remove this server from the panel?',
        confirmText: 'Remove',
        confirmVariant: 'danger'
    });
    if (!confirmed) return;

    try {
        await API.post(`/api/servers/${SERVER_ID}/delete`);
        window.location.href = '/';
    } catch (err) {
        if (err.status === 409 || (err.data && err.data.error === 'server_unreachable')) {
            const forceConfirmed = await UI.confirm({
                title: _('server_unreachable') || 'Server Unreachable',
                message: _('server_unreachable_confirm') || 'Remote server is unreachable. Would you like to force remove this server from the panel database?',
                confirmText: _('force_remove') || 'Force Remove',
                confirmVariant: 'danger'
            });
            if (forceConfirmed) {
                try {
                    await API.post(`/api/servers/${SERVER_ID}/delete?force=true`);
                    window.location.href = '/';
                } catch (forceErr) {
                    UI.toast('Error: ' + forceErr.message, 'error');
                }
            }
            return;
        }
        UI.toast('Error: ' + err.message, 'error');
    }
}

function openRenameServerModal(serverId, currentName) {
    renameServerId = serverId;
    const titleEl = document.getElementById('serverNameTitle');
    const name = titleEl ? titleEl.textContent.trim() : (currentName || '');
    const input = document.getElementById('renameServerInput');
    if (input) {
        input.value = name;
    }
    openModal('renameServerModal', '#renameServerInput');
}

function closeRenameServerModal() {
    closeModal('renameServerModal');
    renameServerId = null;
}

async function submitRenameServer() {
    if (!renameServerId) return;
    const input = document.getElementById('renameServerInput');
    const newName = input ? input.value.trim() : '';
    if (!newName) {
        UI.toast(_('validation_failed') || 'Name cannot be empty', 'error');
        return;
    }
    try {
        await API.post(`/api/servers/${renameServerId}/rename`, { name: newName });
        UI.toast(_('server_renamed') || 'Server renamed', 'success');
        closeRenameServerModal();
        const titleEl = document.getElementById('serverNameTitle');
        if (titleEl) {
            titleEl.textContent = newName;
        }
        document.title = document.title.replace(/— .*$/, `— ${newName}`);
    } catch (err) {
        UI.toast(err.message, 'error');
    }
}

function isValidHost(host) {
    if (typeof host !== 'string') return false;
    host = host.trim();
    if (!host) return false;
    if (/\s/.test(host)) return false;
    if (host.includes('://')) return false;

    // IPv4 validation: 4 octets, 0-255
    const ipv4Regex = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;
    if (ipv4Regex.test(host)) {
        return true;
    }

    // If string consists only of digits and dots, it is an invalid IPv4
    if (/^[\d.]+$/.test(host)) {
        return false;
    }

    // IPv6 validation: hex segments, colons, bracketed or unbracketed
    let ipv6Candidate = host;
    if (ipv6Candidate.startsWith('[') && ipv6Candidate.endsWith(']')) {
        ipv6Candidate = ipv6Candidate.slice(1, -1);
    }
    if (ipv6Candidate.includes(':')) {
        const ipv6Regex = /^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
        return ipv6Regex.test(ipv6Candidate);
    }

    // Hostname / FQDN validation: valid domain labels, a-z, 0-9, hyphens, dots, no leading/trailing hyphen
    if (host.length > 253) return false;
    const hostnameRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
    return hostnameRegex.test(host);
}

function openEditHostModal(serverId, currentHost) {
    editHostServerId = serverId;
    const hostEl = document.getElementById('serverHostDisplay');
    const host = hostEl ? hostEl.textContent.trim() : (currentHost || '');
    const input = document.getElementById('editHostInput');
    if (input) {
        input.value = host;
    }
    openModal('editHostModal', '#editHostInput');
}

function closeEditHostModal() {
    closeModal('editHostModal');
    editHostServerId = null;
}

async function submitEditHost() {
    if (!editHostServerId) return;
    const serverId = editHostServerId;
    const input = document.getElementById('editHostInput');
    const newHost = input ? input.value.trim() : '';
    if (!isValidHost(newHost)) {
        UI.toast(_('validation_failed') || 'Invalid IP address or hostname', 'error');
        return;
    }
    try {
        await API.post('/api/servers/' + serverId + '/host', { host: newHost });
        UI.toast(_('server_host_updated') || 'Server IP updated', 'success');
        closeEditHostModal();
        const hostEl = document.getElementById('serverHostDisplay');
        if (hostEl) {
            hostEl.textContent = newHost;
        }
    } catch (err) {
        UI.toast(err.message, 'error');
    }
}

function initServerActions() {
    const awgProfileEl = document.getElementById('installAwgProfile');
    if (awgProfileEl) {
        awgProfileEl.addEventListener('change', function() {
            const cpsGroup = document.getElementById('awgCpsProtocolGroup');
            if (cpsGroup) {
                cpsGroup.style.display = (this.value === 'pro') ? 'block' : 'none';
            }
        });
    }

    const telemtTlsEl = document.getElementById('installTelemtTls');
    if (telemtTlsEl) {
        telemtTlsEl.addEventListener('change', function() {
            const domainGroup = document.getElementById('telemtDomainGroup');
            if (domainGroup) {
                domainGroup.style.display = this.checked ? 'block' : 'none';
            }
        });
    }

    const renameInput = document.getElementById('renameServerInput');
    if (renameInput) {
        renameInput.addEventListener('keydown', function(event) {
            if (event.key === 'Enter') {
                event.preventDefault();
                submitRenameServer();
            }
        });
    }

    const editHostInput = document.getElementById('editHostInput');
    if (editHostInput) {
        editHostInput.addEventListener('keydown', function(event) {
            if (event.key === 'Enter') {
                event.preventDefault();
                submitEditHost();
            }
        });
    }
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initServerActions);
} else {
    initServerActions();
}

