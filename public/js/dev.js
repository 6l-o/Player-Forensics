'use strict';

// Master-admin-only developer tools.
async function loadDevPanel(container) {
    if (!State.user?.isMasterAdmin) {
        container.innerHTML = '<div class="empty-state"><i class="fas fa-lock"></i><p>Master admin access required.</p></div>';
        return;
    }

    container.innerHTML = `
        <div class="vs-admin-tabs">
            <button class="vs-tab-btn active" type="button" data-dev-tab="cache">
                <i class="fas fa-database"></i> dashboard_stats_cache
            </button>
            <button class="vs-tab-btn" type="button" data-dev-tab="evidence">
                <i class="fas fa-file-shield"></i> Evidence
            </button>
            <button class="vs-tab-btn" type="button" data-dev-tab="security">
                <i class="fas fa-shield-halved"></i> Security Log
            </button>
        </div>
        <div id="dev-cache-content" class="mt-16">
            <div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>
        </div>
        <div id="dev-evidence-content" class="mt-16 hidden"></div>
        <div id="dev-security-content" class="mt-16 hidden"></div>`;

    container.querySelectorAll('[data-dev-tab]').forEach(tab => tab.addEventListener('click', () => {
        const selected = tab.dataset.devTab;
        container.querySelectorAll('[data-dev-tab]').forEach(item => item.classList.toggle('active', item === tab));
        document.getElementById('dev-cache-content').classList.toggle('hidden', selected !== 'cache');
        document.getElementById('dev-evidence-content').classList.toggle('hidden', selected !== 'evidence');
        document.getElementById('dev-security-content').classList.toggle('hidden', selected !== 'security');
    }));

    await refreshDevCache();
    await refreshDevEvidence();
    await refreshDevSecurity();

    async function refreshDevCache() {
        const content = document.getElementById('dev-cache-content');
        const cache = await api.get('/api/dev/dashboard-stats-cache');
        if (!cache) return;

        content.innerHTML = `
            <div class="vs-card" style="margin-bottom:16px">
                <div class="vs-card-head">
                    <div>
                        <h3>Cache overview</h3>
                        <div class="text-muted text-sm">Updated ${escapeHtml(cache.updated_at || '—')}</div>
                    </div>
                </div>
                <div class="vs-stat-grid" style="margin-top:12px">
                    ${devStat('Total logs', cache.total_logs)}
                    ${devStat('Unique players', cache.unique_players)}
                    ${devStat('Total servers', cache.total_servers)}
                    ${devStat('Today logs', cache.today_logs)}
                </div>
            </div>

            <div class="vs-card">
                <div class="vs-card-head">
                    <div>
                        <h3>logs_by_server</h3>
                        <div class="text-muted text-sm">Create, edit, or delete cached server statistics.${cache.dev_logs_by_server_override ? ' Manual override is active.' : ''}</div>
                    </div>
                    <div style="display:flex;gap:8px">
                        ${cache.dev_logs_by_server_override ? '<button id="dev-reset-cache" class="btn btn-ghost btn-sm" type="button">Reset to live stats</button>' : ''}
                        <button id="dev-reset-form" class="btn btn-ghost btn-sm" type="button">New entry</button>
                    </div>
                </div>

                <form id="dev-server-form" class="vs-form-grid" style="margin-top:16px">
                    <input type="hidden" id="dev-edit-id">
                    <label>Server ID<input id="dev-server-id" class="form-input" maxlength="200" required></label>
                    <label>Server name<input id="dev-server-name" class="form-input" maxlength="200"></label>
                    <label>Total<input id="dev-total" class="form-input" type="number" min="0" step="1" value="0" required></label>
                    <label>Last log<input id="dev-last-log" class="form-input" maxlength="100" placeholder="2026-08-20 12:00:00"></label>
                    <div style="grid-column:1/-1;display:flex;gap:8px">
                        <button class="btn btn-primary" type="submit"><i class="fas fa-save"></i> Save entry</button>
                        <button id="dev-cancel-edit" class="btn btn-ghost" type="button">Cancel</button>
                    </div>
                </form>

                <div id="dev-server-table" style="margin-top:20px">
                    ${renderDevRows(cache.logs_by_server || [])}
                </div>
            </div>`;

        wireDevEvents(cache.logs_by_server || []);
    }

    async function refreshDevEvidence() {
        let rows;
        try { rows = await api.get('/api/dev/evidence'); } catch (_) { return; }
        const content = document.getElementById('dev-evidence-content');
        if (!content) return;
        const grouped = new Map();
        rows.forEach(row => { if (!grouped.has(row.discord_id)) grouped.set(row.discord_id, []); grouped.get(row.discord_id).push(row); });
        const html = `<div id="dev-evidence-card" class="vs-card" style="margin-top:16px">
            <div class="vs-card-head"><div><h3>Evidence</h3><div class="text-muted text-sm">Master-admin CRUD for uploaded evidence.</div></div><button id="dev-add-evidence" class="btn btn-primary btn-sm" type="button"><i class="fas fa-plus"></i> Add evidence</button></div>
            <div style="overflow:auto;margin-top:14px">${rows.length ? `<table class="vs-audit-table" style="width:100%"><thead><tr><th>Discord ID</th><th>Evidence sets</th><th>Images</th><th>Latest upload</th><th></th></tr></thead><tbody>${[...grouped.entries()].map(([discordId, userRows]) => `<tr><td><code>${escapeHtml(discordId)}</code></td><td>${userRows.length}</td><td>${userRows.reduce((total, item) => total + Number(item.image_count || 0), 0)}</td><td>${escapeHtml(fmtDate(userRows[0].created_at))}</td><td><div class="dev-evidence-group-actions"><button class="btn btn-ghost btn-sm" data-evidence-view-user="${escapeHtml(discordId)}" type="button"><i class="fas fa-eye"></i> View</button><button class="btn btn-primary btn-sm" data-evidence-edit-user="${escapeHtml(discordId)}" type="button"><i class="fas fa-pen"></i> Edit</button></div></td></tr>`).join('')}</tbody></table>` : '<div class="vs-empty"><i class="fas fa-file-shield"></i><p>No evidence uploaded.</p></div>'}</div>
        </div>`;
        content.innerHTML = html;
        document.getElementById('dev-add-evidence').onclick = () => openEvidenceModal();
        content.querySelectorAll('[data-evidence-view-user], [data-evidence-edit-user]').forEach(button => button.onclick = () => {
            const userRows = grouped.get(button.dataset.evidenceViewUser || button.dataset.evidenceEditUser) || [];
            openDevEvidenceUserModal(userRows[0]?.discord_id, userRows, refreshDevEvidence);
        });
        content.querySelectorAll('[data-evidence-view]').forEach(button => button.onclick = () => {
            openEvidenceViewer(button.dataset.evidenceView, button.dataset.evidenceName);
        });
    }

    async function refreshDevSecurity() {
        const content = document.getElementById('dev-security-content');
        const severity = content.dataset.severity || '';
        const event = content.dataset.event || '';
        const search = content.dataset.search || '';
        const offset = Number(content.dataset.offset || 0);
        const params = new URLSearchParams({ limit: '100', offset: String(offset) });
        if (severity) params.set('severity', severity);
        if (event) params.set('event', event);
        if (search) params.set('search', search);

        let data;
        let ipBlockData;
        try {
            [data, ipBlockData] = await Promise.all([
                api.get(`/api/dev/security-log?${params}`),
                api.get('/api/dev/security-ip-blocks?limit=100')
            ]);
        } catch (_) { return; }
        if (!data) return;

        const rows = Array.isArray(data.rows) ? data.rows : [];
        const ipBlocks = Array.isArray(ipBlockData?.rows) ? ipBlockData.rows : [];
        const counts = rows.reduce((result, row) => {
            result[row.severity] = (result[row.severity] || 0) + 1;
            return result;
        }, { info: 0, warning: 0, critical: 0 });
        const eventOptions = (data.events || []).map(value =>
            `<option value="${escapeHtml(value)}" ${value === event ? 'selected' : ''}>${escapeHtml(value)}</option>`
        ).join('');

        content.innerHTML = `
            <section class="security-log-hero">
                <div class="security-log-hero-icon"><i class="fas fa-shield-halved"></i></div>
                <div><div class="security-log-kicker">Master-admin security console</div><h3>Security event ledger</h3><p>Denied access, API probes, request abuse, temporary suspensions, and account blocks are recorded here.</p></div>
                <button class="btn btn-ghost btn-sm security-log-refresh" data-security-refresh type="button"><i class="fas fa-rotate"></i> Refresh</button>
            </section>
            <div class="security-stat-grid">
                ${securityStat('Visible events', data.total || 0, 'fa-list-check', 'neutral')}
                ${securityStat('Warnings', counts.warning, 'fa-triangle-exclamation', 'warning')}
                ${securityStat('Critical', counts.critical, 'fa-octagon-exclamation', 'critical')}
                ${securityStat('Info', counts.info, 'fa-circle-info', 'info')}
            </div>
            <section class="vs-card security-log-card" style="margin-bottom:16px">
                <div class="vs-card-head"><div><h3>Blocked IP addresses</h3><div class="text-muted text-sm">Unauthenticated attempts to access protected API routes are blocked here until a master admin removes the block.</div></div><span class="badge badge-banned">${ipBlocks.length} blocked</span></div>
                <div class="security-log-table-wrap" style="margin-top:14px">
                    ${ipBlocks.length ? `<table class="security-log-table"><thead><tr><th>IP address</th><th>Reason</th><th>Source</th><th>Blocked</th><th>Last blocked attempt</th><th></th></tr></thead><tbody>${ipBlocks.map(block => `<tr><td><code>${escapeHtml(block.ip_addr)}</code></td><td>${escapeHtml(block.reason)}</td><td><code>${escapeHtml(block.source_event || '—')}</code></td><td>${escapeHtml(fmtDate(block.created_at))}</td><td>${escapeHtml(fmtDate(block.last_seen_at))}</td><td><button class="btn btn-danger btn-sm" data-security-ip-unblock="${escapeHtml(block.ip_addr)}" type="button">Unblock</button></td></tr>`).join('')}</tbody></table>` : '<div class="vs-empty security-empty"><i class="fas fa-shield-heart"></i><p>No IP addresses are currently blocked.</p></div>'}
                </div>
            </section>
            <section class="vs-card security-log-card">
                <div class="security-log-controls">
                    <label>Severity<select class="form-select" data-security-severity><option value="">All severities</option><option value="critical" ${severity === 'critical' ? 'selected' : ''}>Critical</option><option value="warning" ${severity === 'warning' ? 'selected' : ''}>Warning</option><option value="info" ${severity === 'info' ? 'selected' : ''}>Info</option></select></label>
                    <label>Event<select class="form-select" data-security-event><option value="">All events</option>${eventOptions}</select></label>
                    <label class="security-search-field">Search user, IP, route<input class="form-input" data-security-search value="${escapeHtml(search)}" maxlength="160" placeholder="Username, Discord ID, IP, endpoint…"></label>
                    <button class="btn btn-primary btn-sm" data-security-apply type="button"><i class="fas fa-filter"></i> Apply</button>
                </div>
                <div class="security-log-table-wrap">
                    ${rows.length ? `<table class="security-log-table"><thead><tr><th>Severity</th><th>Event</th><th>Actor</th><th>Request</th><th>IP</th><th>Time</th><th></th></tr></thead><tbody>${rows.map(row => `<tr><td><span class="security-severity security-severity-${escapeHtml(row.severity)}"><i class="fas ${securitySeverityIcon(row.severity)}"></i>${escapeHtml(row.severity)}</span></td><td><code>${escapeHtml(row.event)}</code></td><td><div class="security-actor"><strong>${escapeHtml(row.username)}</strong><small>${escapeHtml(row.discord_id || 'No linked account')}</small></div></td><td><code>${escapeHtml([row.method, row.path].filter(Boolean).join(' ') || '—')}</code></td><td><code>${escapeHtml(row.ip_addr || '—')}</code></td><td>${escapeHtml(fmtDate(row.created_at))}</td><td><div class="dev-evidence-group-actions"><button class="btn btn-ghost btn-sm" data-security-details="${escapeHtml(row.id)}" type="button">Details</button>${row.user_id != null ? `<button class="btn btn-primary btn-sm" data-security-manage="${escapeHtml(row.user_id)}" type="button">Manage</button>` : ''}</div></td></tr>`).join('')}</tbody></table>` : '<div class="vs-empty security-empty"><i class="fas fa-shield-heart"></i><p>No security events match this filter.</p></div>'}
                </div>
                <div class="security-log-pagination">
                    <span>${escapeHtml(Math.min(offset + 1, data.total || 0))}–${escapeHtml(Math.min(offset + rows.length, data.total || 0))} of ${escapeHtml(data.total || 0)}</span>
                    <div><button class="btn btn-ghost btn-sm" data-security-page="prev" ${offset <= 0 ? 'disabled' : ''} type="button">Previous</button><button class="btn btn-ghost btn-sm" data-security-page="next" ${offset + rows.length >= data.total ? 'disabled' : ''} type="button">Next</button></div>
                </div>
            </section>`;

        const apply = () => {
            content.dataset.severity = content.querySelector('[data-security-severity]').value;
            content.dataset.event = content.querySelector('[data-security-event]').value;
            content.dataset.search = content.querySelector('[data-security-search]').value.trim();
            content.dataset.offset = '0';
            refreshDevSecurity();
        };
        content.querySelector('[data-security-refresh]').onclick = () => refreshDevSecurity();
        content.querySelector('[data-security-apply]').onclick = apply;
        content.querySelector('[data-security-search]').addEventListener('keydown', event => {
            if (event.key === 'Enter') apply();
        });
        content.querySelectorAll('[data-security-details]').forEach(button => button.onclick = () => {
            const row = rows.find(item => String(item.id) === String(button.dataset.securityDetails));
            if (!row) return;
            let details = row.details || 'No additional details recorded.';
            try { details = JSON.stringify(JSON.parse(details), null, 2); } catch (_) {}
            showModal('Security event details', `<div class="security-detail-grid"><div><span>Event</span><code>${escapeHtml(row.event)}</code></div><div><span>Severity</span><strong>${escapeHtml(row.severity)}</strong></div><div><span>Actor</span><strong>${escapeHtml(row.username)}</strong></div><div><span>Request</span><code>${escapeHtml([row.method, row.path].filter(Boolean).join(' ') || '—')}</code></div><div><span>IP address</span><code>${escapeHtml(row.ip_addr || '—')}</code></div><div><span>Time</span><strong>${escapeHtml(fmtDate(row.created_at))}</strong></div></div><pre class="security-details-pre">${escapeHtml(details)}</pre>`, [{ label: 'Close', type: 'ghost', action: closeModal }]);
        });
        content.querySelectorAll('[data-security-manage]').forEach(button => button.onclick = async () => {
            try {
                const data = await api.get(`/api/dev/security-users/${encodeURIComponent(button.dataset.securityManage)}`);
                if (data?.user) openSecurityUserModal(data.user);
            } catch (err) {
                toast(err.message || 'Unable to load the security state.', 'error');
            }
        });
        content.querySelectorAll('[data-security-ip-unblock]').forEach(button => button.onclick = async () => {
            const ip = button.dataset.securityIpUnblock;
            if (!confirm(`Remove the IP block for ${ip}?`)) return;
            try {
                await api.post('/api/dev/security-ip-blocks/unblock', { ip_addr: ip });
                toast(`IP block removed for ${ip}.`, 'success');
                await refreshDevSecurity();
            } catch (err) {
                toast(err.message || 'Unable to remove the IP block.', 'error');
            }
        });
        content.querySelectorAll('[data-security-page]').forEach(button => button.onclick = () => {
            content.dataset.offset = String(button.dataset.securityPage === 'next' ? offset + data.limit : Math.max(0, offset - data.limit));
            refreshDevSecurity();
        });
    }

    function openSecurityUserModal(user) {
        const strikes = Number(user.security_strike_count || 0);
        const restricted = user.suspended_until && new Date(user.suspended_until).getTime() > Date.now();
        const state = user.security_blocked_at
            ? 'Blocked by security guard'
            : restricted
                ? 'Restricted until ' + fmtDate(user.suspended_until)
                : 'No active restriction';
        const stateRows = `<div class="security-detail-grid"><div><span>Account</span><strong>${escapeHtml(user.username || 'Unknown user')}</strong></div><div><span>Discord ID</span><code>${escapeHtml(user.discord_id || '—')}</code></div><div><span>Status</span><strong>${escapeHtml(user.status || '—')}</strong></div><div><span>Current state</span><strong>${escapeHtml(state)}</strong></div><div><span>Warnings / strikes</span><strong>${escapeHtml(strikes)}</strong></div><div><span>Daily window began</span><strong>${escapeHtml(fmtDate(user.security_window_started_at))}</strong></div></div>`;
        const runAction = async (action, label) => {
            try {
                await api.post(`/api/dev/security-users/${encodeURIComponent(user.id)}/resolve`, { action });
                toast(`${label} completed.`, 'success');
                closeModal();
                await refreshDevSecurity();
            } catch (err) {
                toast(err.message || 'Security recovery failed.', 'error');
            }
        };
        const buttons = [
            { label: 'Close', type: 'ghost', action: closeModal },
            { label: 'Clear warnings', type: 'primary', action: () => runAction('clear_warnings', 'Warnings cleared') },
            ...(restricted ? [{ label: 'Unlock restriction', type: 'primary', action: () => runAction('unlock_restriction', 'Restriction unlocked') }] : []),
            ...(user.security_blocked_at ? [{ label: 'Unban account', type: 'danger', action: () => runAction('unban', 'Account unbanned') }] : []),
            { label: 'Clear all guard actions', type: 'danger', action: () => runAction('clear_all', 'Guard actions cleared') }
        ];
        showModal(`Security controls · ${user.username || user.id}`, `${stateRows}<p class="text-muted text-sm" style="margin-top:16px">Recovery changes are recorded in both the audit log and security log. “Clear all” does not remove a manual ban that was not created by the security guard.</p>`, buttons);
    }

    function openDevEvidenceUserModal(discordId, rows, onChanged) {
        showModal(`Evidence · ${discordId}`, `<div class="dev-evidence-modal"><div class="text-muted text-sm" style="margin-bottom:12px">${rows.length} evidence set${rows.length === 1 ? '' : 's'} attached to this Discord ID.</div><div class="dev-evidence-modal-grid">${rows.map(row => `<div class="dev-evidence-modal-card dev-evidence-set-card"><div class="dev-evidence-set-head"><strong>${row.image_count} image${row.image_count === 1 ? '' : 's'}</strong><span>${escapeHtml(fmtDate(row.created_at))}</span></div><div class="dev-evidence-set-images">${(row.images || []).map(image => `<button class="dev-evidence-image" data-evidence-view="${escapeHtml(image.url)}" data-evidence-name="${escapeHtml(image.original_name)}" type="button"><img src="${escapeHtml(image.url)}" alt=""><span><i class="fas fa-expand"></i> View image</span></button>`).join('')}</div><div class="dev-evidence-modal-reason">${escapeHtml(row.reason)}</div><div class="text-muted text-sm">Added by ${escapeHtml(row.uploaded_by_name || 'Unknown uploader')}</div><div class="dev-evidence-modal-actions"><button class="btn btn-ghost btn-sm" data-dev-edit-one="${escapeHtml(row.id)}" type="button">Edit reason</button><button class="btn btn-danger btn-sm" data-dev-delete-one="${escapeHtml(row.id)}" type="button">Delete set</button></div></div>`).join('')}</div></div>`, [{ label: 'Close', type: 'ghost', action: closeModal }]);
        document.querySelectorAll('[data-dev-edit-one]').forEach(button => button.onclick = async () => {
            const row = rows.find(item => String(item.id) === button.dataset.devEditOne);
            if (!row) return;
            showModal('Edit evidence reason', `<div class="evidence-field"><label class="form-label">Reason</label><textarea id="dev-evidence-reason" class="form-input evidence-reason" maxlength="2000" rows="5">${escapeHtml(row.reason)}</textarea></div>`, [{ label: 'Cancel', type: 'ghost', action: closeModal }, { label: 'Save changes', type: 'primary', action: async () => { const reason = document.getElementById('dev-evidence-reason').value.trim(); if (!reason) return toast('Reason is required.', 'error'); try { await api.patch(`/api/dev/evidence/${row.id}`, { reason }); toast('Evidence updated.', 'success'); closeModal(); await onChanged(); } catch (err) { toast(err.message, 'error'); } } }]);
        });
        document.querySelectorAll('[data-dev-delete-one]').forEach(button => button.onclick = async () => {
            const row = rows.find(item => String(item.id) === String(button.dataset.devDeleteOne));
            if (!row) return;
            const details = `Delete this evidence set?\n\nDiscord ID: ${discordId}\nAdded by: ${row.uploaded_by_name || 'Unknown uploader'}\nAdded at: ${fmtDate(row.created_at)}\nImages: ${row.image_count}\n\nReason:\n${row.reason}`;
            if (!confirm(details)) return;
            try { await api.delete(`/api/dev/evidence/${button.dataset.devDeleteOne}`); toast('Evidence deleted.', 'success'); closeModal(); await onChanged(); } catch (err) { toast(err.message, 'error'); }
        });
    }

    function wireDevEvents(rows) {
        const form = document.getElementById('dev-server-form');
        const reset = () => {
            form.reset();
            document.getElementById('dev-edit-id').value = '';
            document.getElementById('dev-total').value = '0';
        };

        document.getElementById('dev-reset-form').addEventListener('click', reset);
        document.getElementById('dev-cancel-edit').addEventListener('click', reset);

        document.getElementById('dev-reset-cache')?.addEventListener('click', async () => {
            await api.post('/api/dev/dashboard-stats-cache/logs-by-server/reset');
            toast('Cache restored to live dashboard statistics.', 'success');
            await refreshDevCache();
        });

        document.getElementById('dev-server-table').addEventListener('click', async event => {
            const button = event.target.closest('[data-dev-action]');
            if (!button) return;

            const id = button.dataset.id;
            const row = rows.find(item => String(item.server_id) === id);
            if (!row) return;

            if (button.dataset.devAction === 'edit') {
                document.getElementById('dev-edit-id').value = row.server_id;
                document.getElementById('dev-server-id').value = row.server_id || '';
                document.getElementById('dev-server-name').value = row.server_name || '';
                document.getElementById('dev-total').value = row.total ?? 0;
                document.getElementById('dev-last-log').value = row.last_log || '';
                document.getElementById('dev-server-id').focus();
                return;
            }

            if (button.dataset.devAction === 'delete' && confirm(`Delete cached entry for ${row.server_name || row.server_id}?`)) {
                await api.delete(`/api/dev/dashboard-stats-cache/logs-by-server/${encodeURIComponent(id)}`);
                toast('Cached server entry deleted.', 'success');
                await refreshDevCache();
            }
        });

        form.addEventListener('submit', async event => {
            event.preventDefault();
            const editingId = document.getElementById('dev-edit-id').value;
            const body = {
                server_id: document.getElementById('dev-server-id').value.trim(),
                server_name: document.getElementById('dev-server-name').value.trim() || null,
                total: Number(document.getElementById('dev-total').value),
                last_log: document.getElementById('dev-last-log').value.trim() || null
            };

            if (!body.server_id || !Number.isSafeInteger(body.total) || body.total < 0) {
                toast('Enter a valid server ID and non-negative total.', 'danger');
                return;
            }

            if (editingId) {
                await api.patch(`/api/dev/dashboard-stats-cache/logs-by-server/${encodeURIComponent(editingId)}`, body);
                toast('Cached server entry updated.', 'success');
            } else {
                await api.post('/api/dev/dashboard-stats-cache/logs-by-server', body);
                toast('Cached server entry created.', 'success');
            }

            await refreshDevCache();
        });
    }
}

function securityStat(label, value, icon, tone) {
    return `<div class="security-stat security-stat-${tone}"><i class="fas ${icon}"></i><div><span>${escapeHtml(label)}</span><strong>${escapeHtml(Number(value || 0).toLocaleString())}</strong></div></div>`;
}

function securitySeverityIcon(severity) {
    return severity === 'critical'
        ? 'fa-octagon-exclamation'
        : severity === 'warning'
            ? 'fa-triangle-exclamation'
            : 'fa-circle-info';
}

function devStat(label, value) {
    return `<div class="vs-card" style="padding:12px"><div class="text-muted text-sm">${escapeHtml(label)}</div><div style="font-size:22px;font-weight:700">${escapeHtml(Number(value || 0).toLocaleString())}</div></div>`;
}

function renderDevRows(rows) {
    if (!rows.length) return '<div class="vs-empty"><i class="fas fa-database"></i><p>No cached server entries.</p></div>';

    return `<div style="overflow:auto"><table class="vs-audit-table" style="width:100%">
        <thead><tr><th>Server ID</th><th>Server name</th><th>Total</th><th>Last log</th><th></th></tr></thead>
        <tbody>${rows.map(row => `
            <tr>
                <td><code>${escapeHtml(row.server_id || '—')}</code></td>
                <td>${escapeHtml(row.server_name || '—')}</td>
                <td>${escapeHtml(Number(row.total || 0).toLocaleString())}</td>
                <td>${escapeHtml(row.last_log || '—')}</td>
                <td style="white-space:nowrap;text-align:right">
                    <button class="btn btn-ghost btn-sm" type="button" data-dev-action="edit" data-id="${escapeHtml(row.server_id)}">Edit</button>
                    <button class="btn btn-danger btn-sm" type="button" data-dev-action="delete" data-id="${escapeHtml(row.server_id)}">Delete</button>
                </td>
            </tr>`).join('')}</tbody>
    </table></div>`;
}

window.loadDevPanel = loadDevPanel;
