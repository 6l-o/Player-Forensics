'use strict';

// Shared Identifier Scanner page.
// The renderer deliberately keeps each information block bounded so long
// identifiers never push outside their card or the results area.

const SI_TYPE_LABELS = {
    steam: 'Steam ID',
    license: 'License',
    license2: 'License2',
    xbl: 'Xbox Live (XBL)',
    live_id: 'Microsoft / Live ID',
    ip: 'IP Address',
    player_name: 'Player Name'
};

const SI_RISK_META = {
    high: { label: 'High risk', icon: 'fa-circle-exclamation' },
    medium: { label: 'Suspicious', icon: 'fa-triangle-exclamation' },
    low: { label: 'Monitor', icon: 'fa-circle-dot' }
};

const SI_DISPLAY_ORDER = [
    'steam', 'license', 'license2', 'xbl', 'live_id', 'ip', 'player_name'
];

function siNumber(value) {
    return Number.isFinite(Number(value)) ? Number(value) : 0;
}

function siRisk(group) {
    const count = Object.keys(group.alsoShared || {}).length;
    return count >= 2 ? 'high' : count === 1 ? 'medium' : 'low';
}

async function loadSharedIntel(container) {
    container.innerHTML = `
        <div class="si-page">
            <section class="si-hero card">
                <div class="si-hero-copy">
                    <div class="si-eyebrow"><i class="fas fa-crosshairs"></i> Network intelligence</div>
                    <h2><i class="fas fa-people-arrows"></i> Shared Intel</h2>
                    <p>Find accounts connected through the same identifier and review the strongest signals first.</p>
                </div>
                <div class="si-hero-mark" aria-hidden="true">
                    <i class="fas fa-diagram-project"></i>
                </div>
            </section>

            <section class="si-scan-card card">
                <div class="si-scan-head">
                    <div>
                        <div class="si-section-kicker">Scan configuration</div>
                        <h3>Choose a signal to compare</h3>
                    </div>
                    <span class="si-scope-note"><i class="fas fa-lock"></i> Your permitted server scope</span>
                </div>

                <div class="si-controls">
                    <div class="si-control-field si-control-signal">
                        <label for="si-type">Shared identifier</label>
                        <select id="si-type" class="form-select">
                            <option value="ip">IP Address</option>
                            <option value="steam">Steam ID</option>
                            <option value="license">License</option>
                            <option value="xbl">Xbox Live (XBL)</option>
                            <option value="live_id">Microsoft / Live ID</option>
                        </select>
                    </div>
                    <div class="si-control-field si-control-limit">
                        <label for="si-limit">Result groups</label>
                        <select id="si-limit" class="form-select">
                            <option value="20">Top 20</option>
                            <option value="50" selected>Top 50</option>
                            <option value="100">Top 100</option>
                            <option value="500">Top 500</option>
                            <option value="1000">Top 1,000</option>
                            <option value="5000">Top 5,000</option>
                        </select>
                    </div>
                    <button id="si-run" class="btn btn-primary si-run-button">
                        <i class="fas fa-magnifying-glass"></i><span>Run scan</span>
                    </button>
                </div>

                <div class="si-signal-guide">
                    <span class="si-guide-icon"><i class="fas fa-shield-halved"></i></span>
                    <div>
                        <strong>How to read the result</strong>
                        <span>Shared Steam or license values are stronger account links. Shared IP values can also represent a household, VPN, or shared network.</span>
                    </div>
                </div>
            </section>

            <div id="si-results" class="si-results"></div>
        </div>
    `;

    const runBtn = document.getElementById('si-run');
    const results = document.getElementById('si-results');

    async function runScan() {
        const type = document.getElementById('si-type').value;
        const limit = document.getElementById('si-limit').value;

        runBtn.disabled = true;
        runBtn.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i><span>Scanning…</span>';
        results.innerHTML = `
            <div class="si-loading card">
                <i class="fas fa-circle-notch fa-spin"></i>
                <strong>Scanning accessible server data</strong>
                <span>This may take a moment for large result limits.</span>
            </div>`;

        try {
            const data = await api.get(
                `/api/shared-intel?type=${encodeURIComponent(type)}&limit=${encodeURIComponent(limit)}`
            );
            if (data) renderSIResults(results, data);
        } catch (err) {
            results.innerHTML = `
                <div class="si-state card si-state-error">
                    <i class="fas fa-triangle-exclamation"></i>
                    <div><strong>Scan failed</strong><span>${escapeHtml(err.message || 'Unable to load shared intel.')}</span></div>
                </div>`;
        } finally {
            runBtn.disabled = false;
            runBtn.innerHTML = '<i class="fas fa-magnifying-glass"></i><span>Run scan</span>';
        }
    }

    runBtn.addEventListener('click', runScan);
}

function renderSIResults(container, data) {
    if (!data || data.total === 0) {
        container.innerHTML = `
            <div class="si-state card si-state-empty">
                <span class="si-state-icon"><i class="fas fa-shield-halved"></i></span>
                <div>
                    <strong>No shared ${escapeHtml(SI_TYPE_LABELS[data?.type] || data?.type || 'identifier')} values found</strong>
                    <span>Every visible player has a unique value for this identifier in your permitted servers.</span>
                </div>
            </div>`;
        return;
    }

    const groups = Array.isArray(data.groups) ? data.groups : [];
    const accountIds = new Set();
    let highRisk = 0;
    let totalConnections = 0;

    groups.forEach(group => {
        (group.players || []).forEach(player => accountIds.add(player.discord_id));
        totalConnections += siNumber(group.playerCount);
        if (siRisk(group) === 'high') highRisk += 1;
    });

    const typeLabel = SI_TYPE_LABELS[data.type] || data.type;
    container.innerHTML = `
        <section class="si-results-overview card">
            <div class="si-overview-title">
                <span class="si-overview-icon"><i class="fas fa-chart-line"></i></span>
                <div>
                    <div class="si-section-kicker">Scan results</div>
                    <h3>${escapeHtml(typeLabel)} connections</h3>
                    <p>Groups are ordered by the number of accounts sharing the same value.</p>
                </div>
            </div>
            <div class="si-overview-stats">
                <div class="si-overview-stat"><strong>${siNumber(data.total).toLocaleString()}</strong><span>Groups</span></div>
                <div class="si-overview-stat"><strong>${accountIds.size.toLocaleString()}</strong><span>Accounts</span></div>
                <div class="si-overview-stat"><strong>${totalConnections.toLocaleString()}</strong><span>Connections</span></div>
                <div class="si-overview-stat si-stat-risk"><strong>${highRisk.toLocaleString()}</strong><span>High risk</span></div>
            </div>
        </section>
        <div class="si-results-toolbar">
            <span><i class="fas fa-layer-group"></i> ${groups.length.toLocaleString()} groups to review</span>
            <div class="si-risk-legend">
                <span><i class="si-legend-dot si-dot-high"></i> High risk</span>
                <span><i class="si-legend-dot si-dot-medium"></i> Suspicious</span>
                <span><i class="si-legend-dot si-dot-low"></i> Monitor</span>
            </div>
        </div>
        <div class="si-group-list">
            ${groups.map(group => renderSIGroup(group, data.type)).join('')}
        </div>`;

    container.querySelectorAll('.si-group-toggle').forEach(button => {
        button.addEventListener('click', () => {
            const body = button.parentElement.nextElementSibling;
            const isOpen = !body.hidden;
            body.hidden = isOpen;
            button.setAttribute('aria-expanded', String(!isOpen));
            button.querySelector('.si-chevron').className = `fas fa-chevron-${isOpen ? 'down' : 'up'} si-chevron`;
            button.closest('.si-group')?.classList.toggle('is-open', !isOpen);
        });
    });
}

function renderSIGroup(group, type) {
    const sharedKeys = Object.keys(group.alsoShared || {});
    const risk = siRisk(group);
    const riskMeta = SI_RISK_META[risk];
    const players = Array.isArray(group.players) ? group.players : [];
    const playerCount = siNumber(group.playerCount || players.length);
    const sharedValue = escapeHtml(group.sharedValue || 'Unknown value');

    const sharedSignals = sharedKeys.length
        ? sharedKeys.map(key => `
            <div class="si-signal-row">
                <span class="si-signal-label"><i class="fas fa-link"></i>${escapeHtml(SI_TYPE_LABELS[key] || key)}</span>
                <div class="si-chip-list">
                    ${(Array.isArray(group.alsoShared[key]) ? group.alsoShared[key] : []).map(value => `<code class="si-chip si-chip-warning">${escapeHtml(value)}</code>`).join('')}
                </div>
            </div>`).join('')
        : `<div class="si-no-signal"><i class="fas fa-circle-info"></i> No additional identifier is shared by every account in this group.</div>`;

    return `
        <article class="si-group card">
            <div class="si-group-header">
                <div class="si-group-identity">
                    <span class="si-risk-badge si-risk-${risk}"><i class="fas ${riskMeta.icon}"></i>${riskMeta.label}</span>
                    <span class="si-group-type">Shared ${escapeHtml(SI_TYPE_LABELS[type] || type)}</span>
                    <code class="si-shared-value" title="${sharedValue}">${sharedValue}</code>
                </div>
                <div class="si-group-summary">
                    <strong>${playerCount.toLocaleString()}</strong>
                    <span>account${playerCount === 1 ? '' : 's'} connected</span>
                </div>
                <button class="si-group-toggle" type="button" aria-expanded="false" aria-label="Expand group">
                    <span>Review group</span><i class="fas fa-chevron-down si-chevron"></i>
                </button>
            </div>

            <div class="si-group-body" hidden>
                <section class="si-signals-panel">
                    <div class="si-panel-heading"><span><i class="fas fa-link"></i> Shared signals</span><small>${sharedKeys.length ? `${sharedKeys.length} additional match${sharedKeys.length === 1 ? '' : 'es'}` : 'Primary signal only'}</small></div>
                    <div class="si-signals-list">${sharedSignals}</div>
                </section>
                <section class="si-players-panel">
                    <div class="si-panel-heading"><span><i class="fas fa-users"></i> Accounts in this group</span><small>${playerCount.toLocaleString()} record${playerCount === 1 ? '' : 's'}</small></div>
                    <div class="si-players-grid">${players.map(player => renderSIPlayerCard(player, group)).join('')}</div>
                </section>
            </div>
        </article>`;
}

function renderSIPlayerCard(player, group) {
    const sharedKeys = new Set(Object.keys(group.alsoShared || {}));
    const name = player.player_name || 'Unknown Player';
    const initials = name.substring(0, 2).toUpperCase();
    const servers = Array.isArray(player.servers) ? player.servers : [];
    const identifiers = SI_DISPLAY_ORDER.map(type => {
        const values = Array.isArray(player.identifiers?.[type]) ? player.identifiers[type] : [];
        if (!values.length) return '';
        const isShared = sharedKeys.has(type);
        return `
            <div class="si-ident-row ${isShared ? 'is-shared' : ''}">
                <span class="si-ident-label"><i class="fas ${isShared ? 'fa-link' : 'fa-circle'}"></i>${escapeHtml(SI_TYPE_LABELS[type] || type)}</span>
                <div class="si-chip-list">
                    ${values.map(value => `<code class="si-chip ${isShared ? 'si-chip-warning' : ''}" title="${escapeHtml(value)}">${escapeHtml(value)}</code>`).join('')}
                    ${values.length > 1 ? `<span class="si-multi-count"><i class="fas fa-layer-group"></i>${values.length}</span>` : ''}
                </div>
            </div>`;
    }).filter(Boolean).join('');

    return `
        <article class="si-player-card">
            <div class="si-player-top">
                <span class="si-player-avatar">${escapeHtml(initials)}</span>
                <div class="si-player-name-wrap">
                    <strong class="si-player-name" title="${escapeHtml(name)}">${escapeHtml(name)}</strong>
                    <code class="si-player-discord" title="${escapeHtml(player.discord_id || '')}">${escapeHtml(player.discord_id || 'No Discord ID')}</code>
                </div>
                <div class="si-player-activity">
                    <strong>${siNumber(player.log_count).toLocaleString()}</strong>
                    <span>logs</span>
                </div>
            </div>
            <div class="si-player-meta">
                <span><i class="fas fa-clock"></i>${escapeHtml(fmtDate(player.last_seen))}</span>
                <span><i class="fas fa-server"></i>${servers.length.toLocaleString()} server${servers.length === 1 ? '' : 's'}</span>
            </div>
            ${servers.length ? `<div class="si-server-list">${servers.map(server => `<span class="si-server-chip"><i class="fas fa-server"></i>${escapeHtml(server)}</span>`).join('')}</div>` : ''}
            <div class="si-identifiers">
                ${identifiers || '<span class="si-no-signal">No identifiers recorded</span>'}
            </div>
        </article>`;
}

window.loadSharedIntel = loadSharedIntel;
