'use strict';

// ─── Search panel — viceshow style ────────────────────────────────────────
async function loadSearch(container) {
    const serverOptions = State.servers.map(s =>
        `<option value="${escapeHtml(s.server_id)}">${escapeHtml(s.server_name)}</option>`
    ).join('');

    container.innerHTML = `
        <div class="vs-search-panel">
            <div class="vs-card vs-search-card">
                <div class="vs-card-head">
                    <div class="vs-card-title"><i class="fas fa-magnifying-glass"></i> Search Logs</div>
                </div>
                <div class="vs-card-body">
                    <div class="vs-search-form">
                        <div class="vs-sf-main">
                            <div class="vs-sf-field flex-1">
                                <label class="form-label">Search Value</label>
                                <input id="sq" class="form-input vs-search-input" placeholder="Discord ID, Steam, License…" autocomplete="off">
                            </div>
                            <div class="vs-sf-field">
                                <label class="form-label">Search By</label>
                                <select id="stype" class="form-select">
                                    <option value="discord_id">Discord ID</option>
                                    <option value="steam">Steam</option>
                                    <option value="license">License</option>
                                    <option value="license2">License2</option>
                                    <option value="xbl">Xbox Live (XBL)</option>
                                    <option value="live_id">Microsoft / Live ID</option>
                                    <option value="ip">IP Address</option>
                                    <option value="player_name">Player Name</option>
                                </select>
                            </div>
                            <div class="vs-sf-field">
                                <label class="form-label">Server</label>
                                <select id="sserver" class="form-select">
                                    <option value="all">All Servers</option>
                                    ${serverOptions}
                                </select>
                            </div>
                        </div>
                        <div class="vs-sf-actions">
                            <button id="do-search" class="btn btn-primary vs-search-btn">
                                <i class="fas fa-magnifying-glass"></i> Search
                            </button>
                        </div>
                    </div>
                </div>
            </div>
            <div id="search-results"></div>
        </div>
    `;

    const inp     = document.getElementById('sq');
    const doBtn   = document.getElementById('do-search');
    const results = document.getElementById('search-results');

    async function runSearch() {
        const q      = inp.value.trim();
        const type   = document.getElementById('stype').value;
        const server = document.getElementById('sserver').value;
        if (!q) { inp.focus(); return; }

        doBtn.disabled = true;
        doBtn.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i> Searching…';
        results.innerHTML = '<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>';

        try {
            const params = new URLSearchParams({ q, type, server });
            const data   = await api.get(`/api/search?${params}`);
            if (!data) return;
            renderResults(results, data, q, type);
        } catch (err) {
            results.innerHTML = `<div class="vs-empty"><i class="fas fa-triangle-exclamation" style="color:var(--danger)"></i><p>${escapeHtml(err.message)}</p></div>`;
        } finally {
            doBtn.disabled = false;
            doBtn.innerHTML = '<i class="fas fa-magnifying-glass"></i> Search';
        }
    }

    doBtn.addEventListener('click', runSearch);
    inp.addEventListener('keydown', e => { if (e.key === 'Enter') runSearch(); });
}

// ─── renderResults ─────────────────────────────────────────────────────────
function renderResults(container, data, q, type) {
    const hasLinked = Array.isArray(data.linkedAccounts) && data.linkedAccounts.length > 0;
    const evidence = Array.isArray(data.evidence) ? data.evidence : [];
    const isDiscordSearch = type === 'discord_id';
    const discordLookup = isDiscordSearch ? (data.discordLookup || null) : null;
    window.__searchEvidenceItems = evidence;
    const originalGroups = Array.isArray(data.groups) ? data.groups : [];
    const originalLinked = hasLinked ? data.linkedAccounts : [];

    if (!originalGroups.length && !hasLinked && !evidence.length && !isDiscordSearch) {
        container.innerHTML = `
            <div class="vs-empty" style="margin-top:24px">
                <i class="fas fa-magnifying-glass-minus"></i>
                <p>No results for <strong>${escapeHtml(q)}</strong></p>
                <p class="text-sm" style="color:var(--tx-3);margin-top:4px">Try a different value or search type</p>
            </div>`;
        return;
    }

    if (!originalGroups.length && !hasLinked && !evidence.length && isDiscordSearch) {
        container.innerHTML = `
            <div class="vs-empty" style="margin-top:24px">
                <i class="fas fa-magnifying-glass-minus"></i>
                <p>No player-log results for <strong>${escapeHtml(q)}</strong></p>
            </div>
            ${renderDiscordLookup(discordLookup, q)}`;
        return;
    }

    container.innerHTML = `
        <div class="vs-card" style="margin-top:16px;padding:14px 16px">
            <div class="vs-card-head" style="margin-bottom:10px">
                <div class="vs-card-title"><i class="fas fa-filter"></i> Filter current results</div>
                <button id="clear-result-filter" class="btn btn-ghost btn-sm" type="button">Clear</button>
            </div>
            <div class="vs-search-form">
                <div class="vs-sf-main">
                    <div class="vs-sf-field flex-1">
                        <label class="form-label">Search in results</label>
                        <input id="result-filter-text" class="form-input" placeholder="Player, server, identifier…" autocomplete="off">
                    </div>
                    <div class="vs-sf-field">
                        <label class="form-label">From date</label>
                        <input id="result-filter-from" class="form-input" type="date">
                    </div>
                    <div class="vs-sf-field">
                        <label class="form-label">To date</label>
                        <input id="result-filter-to" class="form-input" type="date">
                    </div>
                </div>
            </div>
            <div id="result-filter-count" class="text-muted text-sm" style="margin-top:8px"></div>
        </div>
        <div id="filtered-result-list" style="margin-top:12px"></div>
        ${window.renderEvidenceCards ? window.renderEvidenceCards(evidence, 'Evidence for this Discord ID') : ''}
        ${isDiscordSearch ? renderDiscordLookup(discordLookup, q) : ''}`;

    const textInput = document.getElementById('result-filter-text');
    const fromInput = document.getElementById('result-filter-from');
    const toInput = document.getElementById('result-filter-to');
    const list = document.getElementById('filtered-result-list');
    const count = document.getElementById('result-filter-count');

    function matchesDate(entry, from, to) {
        const date = String(entry.logged_at || '').slice(0, 10);
        if (!date) return !from && !to;
        return (!from || date >= from) && (!to || date <= to);
    }

    function getFiltered() {
        const text = textInput.value.trim().toLowerCase();
        const from = fromInput.value;
        const to = toInput.value;

        const groups = originalGroups.map(group => {
            const groupTextHit = text && JSON.stringify(group).toLowerCase().includes(text);
            const entries = (group.entries || []).filter(entry => {
                if (!matchesDate(entry, from, to)) return false;
                return !text || groupTextHit || JSON.stringify(entry).toLowerCase().includes(text);
            });

            return entries.length ? { ...group, entries, entryCount: entries.length } : null;
        }).filter(Boolean);

        const linked = originalLinked.filter(account => {
            const textHit = !text || JSON.stringify(account).toLowerCase().includes(text);
            const date = String(account.last_seen || '').slice(0, 10);
            const dateHit = (!from || (date && date >= from)) && (!to || (date && date <= to));
            return textHit && dateHit;
        });

        return { groups, linked };
    }

    function wireGroupToggles() {
        list.querySelectorAll('.vs-rg-head').forEach(head => {
            head.addEventListener('click', e => {
                if (e.target.closest('button')) return;
                const body = head.nextElementSibling;
                const icon = head.querySelector('.vs-rg-toggle i');
                const isOpen = body.style.display !== 'none';
                body.style.display = isOpen ? 'none' : '';
                if (icon) icon.className = `fas fa-chevron-${isOpen ? 'down' : 'up'}`;
            });
        });
    }

    function redraw() {
        const filtered = getFiltered();
        count.textContent = `Showing ${filtered.groups.length} of ${originalGroups.length} groups` +
            (hasLinked ? ` and ${filtered.linked.length} linked accounts` : '');

        if (!filtered.groups.length && !filtered.linked.length) {
            list.innerHTML = '<div class="vs-empty"><i class="fas fa-filter-circle-xmark"></i><p>No current results match these filters.</p></div>';
            return;
        }

        list.innerHTML = filtered.groups.map((group, i) => renderGroup(group, i)).join('');
        wireGroupToggles();

        if (filtered.linked.length) {
            const wrap = document.createElement('div');
            wrap.innerHTML = renderLinkedAccounts(filtered.linked, q);
            list.appendChild(wrap.firstElementChild);
        }
    }

    [textInput, fromInput, toInput].forEach(input => input.addEventListener('input', redraw));
    document.getElementById('clear-result-filter').addEventListener('click', () => {
        textInput.value = '';
        fromInput.value = '';
        toInput.value = '';
        redraw();
    });

    redraw();
}

function lookupDate(value) {
    const timestamp = Number(value);
    if (!Number.isFinite(timestamp) || timestamp <= 0) return '—';
    return fmtDate(new Date(timestamp).toISOString());
}

function renderDiscordLookup(lookup, discordId) {
    const status = lookup?.lookup_status || 'pending';
    const statusText = status === 'found'
        ? 'Data found'
        : status === 'not_found'
            ? 'No data found'
            : status === 'error'
                ? 'Lookup error'
                : 'Not checked';

    if (status !== 'found') {
        const message = status === 'not_found'
            ? 'Detect returned no result for this Discord ID.'
            : status === 'error'
                ? (lookup.last_error || 'The latest Detect lookup did not complete. It will be retried later.')
                : 'No Detect lookup is cached yet. Run checkdetectlookup.js to scan this ID.';
        return `
            <section class="detect-lookup-section">
                <div class="detect-lookup-head">
                    <div><h3><i class="fas fa-fingerprint"></i> Discord Lookup</h3><p>Detect cache for <code>${escapeHtml(discordId)}</code></p></div>
                    <span class="detect-status detect-status-${escapeHtml(status)}">${escapeHtml(statusText)}</span>
                </div>
                <div class="detect-lookup-empty"><i class="fas ${status === 'error' ? 'fa-triangle-exclamation' : 'fa-database'}"></i><div><strong>${escapeHtml(message)}</strong>${lookup?.checked_at ? `<small>Last checked ${escapeHtml(fmtDate(lookup.checked_at))}</small>` : ''}</div></div>
            </section>`;
    }

    const servers = Array.isArray(lookup.servers) ? lookup.servers : [];
    const cheatFound = Array.isArray(lookup.cheatFound) ? lookup.cheatFound : [];
    const cheatDetails = Array.isArray(lookup.cheatDetails) ? lookup.cheatDetails : [];
    const tickets = Array.isArray(lookup.tickets) ? lookup.tickets : [];

    const serverCards = servers.length ? servers.map(server => {
        const initial = String(server.server_name || '?').charAt(0).toUpperCase();
        const icon = server.icon_url
            ? `<img src="${escapeHtml(server.icon_url)}" alt="" loading="lazy" referrerpolicy="no-referrer" onerror="this.remove()">`
            : `<span>${escapeHtml(initial)}</span>`;
        const roles = (server.roles || []).map(role =>
            `<span class="detect-role-pill">${escapeHtml(role.role_name || role.role_id)}</span>`
        ).join('');
        return `
            <article class="detect-server-card">
                <div class="detect-server-top">
                    <div class="detect-server-icon">${icon}</div>
                    <div><strong>${escapeHtml(server.server_name || 'Unknown server')}</strong><small>${escapeHtml(server.server_id || '—')} · last seen ${escapeHtml(lookupDate(server.last_seen_at_ms))}</small></div>
                </div>
                ${roles ? `<div class="detect-role-list">${roles}</div>` : ''}
            </article>`;
    }).join('') : '<div class="detect-inline-empty">No server data was returned.</div>';

    const cheatRecords = cheatFound.length
        ? cheatFound.map(record => `<span class="detect-cheat-pill">${escapeHtml(record)}</span>`).join('')
        : '<span class="detect-inline-empty">No cheat records returned.</span>';
    const cheatDetailRows = cheatDetails.length ? cheatDetails.map(detail => `
        <article class="detect-detail-row">
            <strong>${escapeHtml(detail.reason || 'Cheat record')}</strong>
            <span>${escapeHtml(detail.detail_type || 'record')} · ${escapeHtml(detail.found || detail.server_id || 'No source supplied')} · ${escapeHtml(lookupDate(detail.occurred_at_ms))}</span>
        </article>`).join('') : '';
    const ticketRows = tickets.length ? tickets.map(ticket => {
        const channels = (ticket.channel_names || []).map(escapeHtml).join(', ') || 'No channel names returned';
        return `
            <article class="detect-ticket-row">
                <strong>${escapeHtml(ticket.guild_name || 'Unknown server')}</strong>
                <span>${channels} · ${escapeHtml(lookupDate(ticket.occurred_at_ms))}</span>
            </article>`;
    }).join('') : '<div class="detect-inline-empty">No support tickets returned.</div>';

    return `
        <section class="detect-lookup-section">
            <div class="detect-lookup-head">
                <div><h3><i class="fas fa-fingerprint"></i> Discord Lookup</h3><p>Detect cache for <code>${escapeHtml(lookup.discord_id || discordId)}</code>${lookup.checked_at ? ` · checked ${escapeHtml(fmtDate(lookup.checked_at))}` : ''}</p></div>
                <span class="detect-status detect-status-found">${escapeHtml(statusText)}</span>
            </div>
            <div class="detect-lookup-body">
                <div class="detect-section-block">
                    <div class="detect-section-title"><span>Cheat record</span><b>${cheatFound.length}</b></div>
                    <div class="detect-cheat-list">${cheatRecords}</div>
                    ${cheatDetailRows ? `<div class="detect-detail-list">${cheatDetailRows}</div>` : ''}
                </div>
                <div class="detect-section-block">
                    <div class="detect-section-title"><span>Flagged servers</span><b>${servers.length}</b></div>
                    <div class="detect-server-grid">${serverCards}</div>
                </div>
                <div class="detect-section-block">
                    <div class="detect-section-title"><span>Support tickets</span><b>${tickets.length}</b></div>
                    <div class="detect-ticket-list">${ticketRows}</div>
                </div>
            </div>
        </section>`;
}

// ─── Linked account card popup menu (delegated, setup once) ───────────────
const linkedMenu = document.createElement('div');
linkedMenu.id = 'linked-card-menu';
linkedMenu.className = 'linked-card-menu';
linkedMenu.innerHTML = `
    <button type="button" data-action="goto"><i class="fas fa-arrow-right"></i> Go to this ID</button>
    <button type="button" data-action="copy"><i class="fas fa-copy"></i> Copy Discord ID</button>
`;
document.body.appendChild(linkedMenu);

let activeMenuDid = null;

function closeLinkedMenu() {
    linkedMenu.classList.remove('open');
    activeMenuDid = null;
}

function openLinkedMenu(did, x, y) {
    activeMenuDid = did;
    linkedMenu.style.left = `${x}px`;
    linkedMenu.style.top = `${y}px`;
    linkedMenu.classList.add('open');

    requestAnimationFrame(() => {
        const rect = linkedMenu.getBoundingClientRect();
        if (rect.right > window.innerWidth) linkedMenu.style.left = `${x - rect.width}px`;
        if (rect.bottom > window.innerHeight) linkedMenu.style.top = `${y - rect.height}px`;
    });
}

// Delegate: catches clicks on ANY .linked-card, present now or added later
document.addEventListener('click', (e) => {
    const card = e.target.closest('.linked-card');
    if (card) {
        const did = card.dataset.did;
        if (!did) return;
        openLinkedMenu(did, e.clientX, e.clientY);
        return;
    }

    const btn = e.target.closest('#linked-card-menu button[data-action]');
    if (btn && activeMenuDid) {
        if (btn.dataset.action === 'goto') {
            document.getElementById('sq').value = activeMenuDid;
            document.getElementById('stype').value = 'discord_id';
            window.scrollTo({ top: 0, behavior: 'smooth' });
            document.getElementById('do-search').click();
        } else if (btn.dataset.action === 'copy') {
            navigator.clipboard.writeText(activeMenuDid).then(() => {
                btn.innerHTML = `<i class="fas fa-check"></i> Copied!`;
                setTimeout(() => {
                    btn.innerHTML = `<i class="fas fa-copy"></i> Copy Discord ID`;
                }, 1200);
            }).catch(() => {
                const ta = document.createElement('textarea');
                ta.value = activeMenuDid;
                ta.style.position = 'fixed';
                ta.style.opacity = '0';
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
            });
        }
        closeLinkedMenu();
        return;
    }

    // click was outside a card and outside the menu
    if (linkedMenu.classList.contains('open')) closeLinkedMenu();
});

document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeLinkedMenu();
});
window.addEventListener('scroll', closeLinkedMenu, true);

// ─── renderGroup ────────────────────────────────────────────────────────────
function renderGroup(g, idx) {
    const name     = g.playerNames[0] || 'Unknown Player';
    const initials = name.charAt(0).toUpperCase();
    const startOpen = (g.entries || []).length <= 3;

    const idents = [
        { key: 'Discord',  vals: g.discord_id ? [g.discord_id] : [] },
        { key: 'Steam',    vals: g.steams    || [] },
        { key: 'License',  vals: g.licenses  || [] },
        { key: 'License2', vals: g.licenses2 || [] },
        { key: 'XBL',      vals: g.xbls      || [] },
        { key: 'Live ID',  vals: g.liveIds   || [] },
        { key: 'IP',       vals: g.ips       || [] },
    ].filter(r => r.vals.length > 0);

    const identHtml = idents.map(r => {
        const warn = r.vals.length > 1;
        const tags = r.vals.map(v =>
            `<span class="vs-tag${warn ? ' vs-tag-warn' : ''}">${escapeHtml(v)}</span>`
        ).join('');
        return `
            <div class="vs-ident-row">
                <div class="vs-ident-key">${escapeHtml(r.key)}${warn ? ` <span class="vs-multi-warn"><i class="fas fa-triangle-exclamation"></i>${r.vals.length}</span>` : ''}</div>
                <div class="vs-ident-vals">${tags}</div>
            </div>`;
    }).join('');

    const typePills = (g.logTypes || []).map(t => logTypeBadge(t)).join('');

    const serverTags = (g.servers || []).map(s =>
        `<span class="vs-srv-tag">${escapeHtml(s)}</span>`
    ).join('');

    const entriesHtml = (g.entries || []).map(e => `
        <div class="vs-entry-row">
            <div class="vs-entry-left">
                <div class="vs-entry-srv">${escapeHtml(e.server_name || '?')}</div>
                <div class="vs-entry-time">${fmtDate(e.logged_at)}</div>
            </div>
            <div class="vs-entry-right">
                ${logTypeBadge(e.log_type)}
                <div class="vs-entry-fields">
                    ${e.discord_id ? `<span class="vs-ef-key">Discord</span><span class="vs-ef-val">${escapeHtml(e.discord_id)}</span>` : ''}
                    ${e.steam      ? `<span class="vs-ef-key">Steam</span><span class="vs-ef-val">${escapeHtml(e.steam)}</span>` : ''}
                    ${e.license    ? `<span class="vs-ef-key">License</span><span class="vs-ef-val">${escapeHtml(e.license)}</span>` : ''}
                    ${e.license2   ? `<span class="vs-ef-key">License2</span><span class="vs-ef-val">${escapeHtml(e.license2)}</span>` : ''}
                    ${e.xbl        ? `<span class="vs-ef-key">XBL</span><span class="vs-ef-val">${escapeHtml(e.xbl)}</span>` : ''}
                    ${e.live_id    ? `<span class="vs-ef-key">Live/MS</span><span class="vs-ef-val">${escapeHtml(e.live_id)}</span>` : ''}
                    ${e.ip         ? `<span class="vs-ef-key">IP</span><span class="vs-ef-val">${escapeHtml(e.ip)}</span>` : ''}
                </div>
            </div>
        </div>`).join('');

    return `
        <div class="vs-card vs-result-group">
            <div class="vs-rg-head">
                <div class="vs-rg-avatar">${initials}</div>
                <div class="vs-rg-main">
                    <div class="vs-rg-name">${escapeHtml(name)}</div>
                    ${g.discord_id ? `<div class="vs-rg-did">discord:${escapeHtml(g.discord_id)}</div>` : ''}
                    <div class="vs-rg-badges">${typePills}</div>
                </div>
                <div class="vs-rg-right">
                    <div class="vs-rg-servers">${serverTags}</div>
                    <div class="vs-rg-toggle">
                        <span>${g.entryCount} entr${g.entryCount !== 1 ? 'ies' : 'y'}</span>
                        <i class="fas fa-chevron-${startOpen ? 'up' : 'down'}"></i>
                    </div>
                </div>
            </div>
            <div class="vs-rg-body" style="display:${startOpen ? '' : 'none'}">
                <div class="vs-ident-grid">${identHtml}</div>
                ${(g.servers||[]).length > 1 ? `<div class="vs-multi-srv"><i class="fas fa-server"></i> Seen across <strong>${g.servers.length} servers</strong></div>` : ''}
                <div class="vs-sep"></div>
                <div class="vs-entries-list">${entriesHtml}</div>
            </div>
        </div>`;
}

// ─── renderLinkedAccounts ───────────────────────────────────────────────────
function renderLinkedAccounts(accounts, targetDid) {
    const FIELD_LABELS = {
        steam: 'Steam', license: 'License', license2: 'License2',
        xbl: 'XBL', live_id: 'Live ID', ip: 'IP',
    };

    const cards = accounts.map(a => {
        const name   = escapeHtml(a.player_name || 'Unknown Player');
        const did    = escapeHtml(a.discord_id);
        const initials = (a.player_name || '?').charAt(0).toUpperCase();
        const fields = (a.sharedFields || []).map(f =>
            `<span class="linked-field-badge lf-${f}">${FIELD_LABELS[f] || f}</span>`
        ).join('');
        const time = a.last_seen
            ? `<div class="linked-time"><i class="fas fa-clock"></i>${fmtDate(a.last_seen)}</div>`
            : '';
        return `
            <div class="linked-card" data-did="${did}">
                <div class="linked-card-top">
                    <div class="vs-player-avatar linked-avatar">${initials}</div>
                    <div class="linked-card-info">
                        <div class="linked-name">${name}</div>
                        <div class="linked-did">discord:${did}</div>
                    </div>
                </div>
                <div class="linked-fields">${fields}</div>
                ${time}
            </div>`;
    }).join('');

    return `
        <div class="linked-section">
            <div class="linked-header">
                <h3><i class="fas fa-link"></i> Linked Accounts</h3>
                <span class="linked-count-badge">${accounts.length}</span>
                <span class="linked-desc">Share identifiers with discord:${escapeHtml(targetDid)}</span>
            </div>
            <div class="linked-grid">${cards}</div>
        </div>`;
}

window.loadSearch = loadSearch;
