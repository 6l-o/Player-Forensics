'use strict';

async function loadDashboard(container) {
    container.innerHTML = `<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>`;
    const data = await api.get('/api/stats');
    if (!data) return;

    const servers = Array.isArray(data.logsByServer) ? data.logsByServer : [];
    const recentLogs = Array.isArray(data.recentLogs) ? data.recentLogs : [];
    const logTypes = Array.isArray(data.logsByType) ? data.logsByType : [];
    const days = riyadhDayKeys(7);
    const activity = dailySeries(data.activityByDay, days, ['total']);
    const security = dailySeries(data.securityByDay, days, ['warnings', 'restrictions', 'account_blocks', 'ip_blocks']);
    const maxSrv = Math.max(...servers.map(row => Number(row.total) || 0), 1);
    const isMaster = !!State.user?.isMasterAdmin;

    container.innerHTML = `
        <section class="dash-hero">
            <div><div class="dash-kicker"><i class="fas fa-chart-line"></i> Live overview</div><h2>Operations dashboard</h2><p>Statistics refresh at <strong>23:59 Riyadh</strong>. Last refresh: <strong>${escapeHtml(fmtDate(data.cacheUpdatedAt))}</strong>.</p></div>
            <div class="dash-hero-status"><i class="fas fa-clock"></i><span>Daily refresh<br><strong>23:59 Riyadh</strong></span></div>
        </section>
        <div class="vs-stats-grid dash-stats-grid">
            ${dashboardStat('fa-scroll', 'Total logs', data.totalLogs, 'accent')}
            ${dashboardStat('fa-users', 'Unique players', data.uniquePlayers, 'success')}
            ${dashboardStat('fa-server', 'Tracked servers', data.totalServers, 'info')}
            ${dashboardStat('fa-calendar-day', 'Today', data.todayLogs, 'warning')}
        </div>
        <div class="dash-chart-grid">
            <section class="vs-card dash-chart-card"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-chart-area"></i> Player-log activity</div><span class="dash-card-subtitle">Last 7 Riyadh days</span></div><div class="dash-chart-body">${renderActivityChart(activity)}</div></section>
            ${isMaster ? `<section class="vs-card dash-chart-card dash-security-card"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-shield-halved"></i> Security enforcement</div><span class="dash-card-subtitle">Master admin only</span></div><div class="dash-chart-body">${renderSecurityChart(security)}</div></section>` : ''}
        </div>
        <div class="vs-dash-grid dash-main-grid">
            <section class="vs-card"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-server"></i> Server activity</div><span class="dash-card-subtitle">Top ${servers.length}</span></div><div class="vs-card-body">${servers.length ? servers.map(row => renderServerRow(row, maxSrv)).join('') : `<div class="vs-empty"><i class="fas fa-database"></i><p>No server activity has been cached yet.</p></div>`}</div></section>
            <section class="vs-card"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-clock-rotate-left"></i> Recent connections</div><span class="dash-card-subtitle">Newest records</span></div>${recentLogs.length ? `<div class="vs-player-list">${recentLogs.map(renderRecentLog).join('')}</div>` : `<div class="vs-empty"><i class="fas fa-inbox"></i><p>No recent logs.</p></div>`}</section>
        </div>
        <section class="vs-card dash-log-types-card"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-layer-group"></i> Log format distribution</div></div><div class="vs-card-body dash-type-list">${logTypes.length ? logTypes.map(row => `<div class="vs-type-pill">${logTypeBadge(row.log_type)}<span class="vs-type-count">${formatNumber(row.total)}</span></div>`).join('') : '<span class="text-muted text-sm">No log types available.</span>'}</div></section>`;
}

function dashboardStat(icon, label, value, tone) {
    return `<div class="vs-stat-card dash-stat-card dash-stat-${tone}"><div class="vs-stat-icon"><i class="fas ${icon}"></i></div><div class="vs-stat-body"><div class="vs-stat-val">${formatNumber(value)}</div><div class="vs-stat-label">${escapeHtml(label)}</div></div></div>`;
}

function renderServerRow(row, max) {
    const total = Number(row.total) || 0;
    const percent = Math.max(0, Math.min(100, Math.round(total / max * 100)));
    return `<div class="vs-srv-row"><div class="vs-srv-meta"><span class="vs-srv-name">${escapeHtml(row.server_name || row.server_id || '—')}</span><span class="vs-srv-date">Last log: ${escapeHtml(fmtDate(row.last_log))}</span></div><div class="vs-prog-wrap"><div class="vs-prog"><div class="vs-prog-fill" style="width:${percent}%"></div></div><span class="vs-prog-num">${formatNumber(total)}</span></div></div>`;
}

function renderRecentLog(row) {
    const name = row.player_name || 'Unknown';
    return `<div class="vs-player-row"><div class="vs-player-avatar">${escapeHtml(name.charAt(0).toUpperCase())}</div><div class="vs-player-info"><div class="vs-player-name">${escapeHtml(name)}</div>${row.discord_id ? `<div class="vs-player-did">${escapeHtml(row.discord_id)}</div>` : ''}</div><div class="vs-player-right">${logTypeBadge(row.log_type)}<div class="vs-player-srv">${escapeHtml(row.server_name || '—')}</div><div class="vs-player-time">${escapeHtml(fmtDate(row.logged_at))}</div></div></div>`;
}

function riyadhDayKeys(count) {
    const formatter = new Intl.DateTimeFormat('en-US', { timeZone: 'Asia/Riyadh', year: 'numeric', month: '2-digit', day: '2-digit' });
    return Array.from({ length: count }, (_, index) => {
        const parts = Object.fromEntries(formatter.formatToParts(new Date(Date.now() - (count - 1 - index) * 86400000)).filter(part => part.type !== 'literal').map(part => [part.type, part.value]));
        return `${parts.year}-${parts.month}-${parts.day}`;
    });
}

function dailySeries(rows, days, fields) {
    const byDay = new Map((Array.isArray(rows) ? rows : []).map(row => [String(row.day), row]));
    return days.map(day => {
        const row = byDay.get(day) || {};
        return { day, ...Object.fromEntries(fields.map(field => [field, Number(row[field]) || 0])) };
    });
}

function dayLabel(day) {
    const [, month, date] = String(day).split('-');
    return `${month}/${date}`;
}

function renderActivityChart(series) {
    const width = 560, height = 180, left = 40, top = 18, bottom = 32, right = 12;
    const max = Math.max(...series.map(point => point.total), 1);
    const usableWidth = width - left - right, usableHeight = height - top - bottom;
    const points = series.map((point, index) => ({ ...point, x: left + usableWidth * (series.length === 1 ? .5 : index / (series.length - 1)), y: top + usableHeight - point.total / max * usableHeight }));
    const line = points.map(point => `${point.x.toFixed(1)},${point.y.toFixed(1)}`).join(' ');
    const area = `${left},${top + usableHeight} ${line} ${left + usableWidth},${top + usableHeight}`;
    return `<div class="dash-chart-summary"><strong>${formatNumber(series.reduce((sum, point) => sum + point.total, 0))}</strong><span>logs in the last seven days</span></div><svg class="dash-svg-chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Player log activity"><line class="dash-grid-line" x1="${left}" y1="${top + usableHeight}" x2="${width - right}" y2="${top + usableHeight}"/><line class="dash-grid-line" x1="${left}" y1="${top + usableHeight / 2}" x2="${width - right}" y2="${top + usableHeight / 2}"/><text class="dash-axis-label" x="4" y="${top + 5}">${formatNumber(max)}</text><text class="dash-axis-label" x="4" y="${top + usableHeight + 4}">0</text><polygon class="dash-area" points="${area}"/><polyline class="dash-line" points="${line}"/>${points.map(point => `<circle class="dash-point" cx="${point.x}" cy="${point.y}" r="3.5"><title>${dayLabel(point.day)}: ${formatNumber(point.total)} logs</title></circle><text class="dash-axis-label" text-anchor="middle" x="${point.x}" y="${height - 8}">${dayLabel(point.day)}</text>`).join('')}</svg>`;
}

function renderSecurityChart(series) {
    const width = 560, height = 180, left = 28, top = 18, bottom = 32, right = 12;
    const keys = [['warnings', 'dash-bar-warning'], ['restrictions', 'dash-bar-restriction'], ['account_blocks', 'dash-bar-account-block'], ['ip_blocks', 'dash-bar-ip-block']];
    const max = Math.max(...series.map(point => keys.reduce((sum, [key]) => sum + point[key], 0)), 1);
    const groupWidth = (width - left - right) / series.length, barWidth = Math.max(4, Math.min(12, groupWidth / 5)), chartHeight = height - top - bottom;
    return `<div class="dash-security-legend"><span><b class="dash-legend-warning"></b>Warnings</span><span><b class="dash-legend-restriction"></b>Restrictions</span><span><b class="dash-legend-account-block"></b>Account blocks</span><span><b class="dash-legend-ip-block"></b>IP blocks</span></div><svg class="dash-svg-chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Security enforcement actions"><line class="dash-grid-line" x1="${left}" y1="${top + chartHeight}" x2="${width - right}" y2="${top + chartHeight}"/>${series.map((point, index) => { const start = left + index * groupWidth + (groupWidth - keys.length * barWidth - (keys.length - 1) * 3) / 2; return keys.map(([key, style], keyIndex) => { const value = point[key], barHeight = value / max * chartHeight; return `<rect class="${style}" x="${start + keyIndex * (barWidth + 3)}" y="${top + chartHeight - barHeight}" width="${barWidth}" height="${barHeight}" rx="2"><title>${dayLabel(point.day)}: ${value}</title></rect>`; }).join('') + `<text class="dash-axis-label" text-anchor="middle" x="${left + index * groupWidth + groupWidth / 2}" y="${height - 8}">${dayLabel(point.day)}</text>`; }).join('')}</svg>`;
}

function formatNumber(value) {
    return Number(value || 0).toLocaleString();
}

window.loadDashboard = loadDashboard;
