/* ───────────────────────────────────────────────────────────────────────────
   LogTeam SPA — Core Framework
   Router · API client · Toast · Modal · Shared utilities
   ─────────────────────────────────────────────────────────────────────────── */
'use strict';

// ── Global state ───────────────────────────────────────────────────────────
const State = { user: null, servers: [], currentPage: null };

// ── API client ─────────────────────────────────────────────────────────────
const api = {
    async _req(method, url, body) {
        const opts = {
            method,
            credentials: 'same-origin',
            headers: { Accept: 'application/json' },
        };
        if (body !== undefined) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const r = await fetch(url, opts);
        const data = await r.json().catch(() => ({ error: r.statusText }));
        if (data.security) {
            showSecurityGuardModal(data.security);
            if (data.security.action === 'restricted' || data.security.action === 'blocked') {
                setTimeout(() => { window.location.href = '/'; }, 2500);
            }
        }
        if (r.status === 401) {
            if (!data.security) window.location.href = '/';
            if (!r.ok) throw new Error(data.error || 'Authentication required');
            return null;
        }
        if (r.status === 403 && !url.startsWith('/api/admin') && !data.security) {
            window.location.href = '/';
            return null;
        }
        if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
        return data;
    },
    get:    (url)       => api._req('GET',    url),
    post:   (url, body) => api._req('POST',   url, body),
    patch:  (url, body) => api._req('PATCH',  url, body),
    put:    (url, body) => api._req('PUT',    url, body),
    delete: (url)       => api._req('DELETE', url),
};

// ── Router ─────────────────────────────────────────────────────────────────
const PAGES = { '/dashboard': 'dashboard', '/search': 'search', '/shared-intel': 'shared-intel', '/evidence': 'evidence', '/admin': 'admin', '/dev': 'dev' };

function currentPage() {
    return PAGES[window.location.pathname] || 'dashboard';
}

function navigate(page) {
    if (State.currentPage === page) return;
    history.pushState({}, '', '/' + page);
    loadPage(page);
}
window.navigate = navigate;

async function loadPage(page) {
    if (!State.user) return;

    // Permission checks
    if (page === 'admin') {
        const canAdmin = State.user.isMasterAdmin || State.user.permissions.includes('view_admin');
        if (!canAdmin) { navigate('dashboard'); return; }
    }
    if (page === 'shared-intel') {
        const canSI = State.user.isMasterAdmin || State.user.permissions.includes('shared_intel');
        if (!canSI) { navigate('dashboard'); return; }
    }
    if (page === 'evidence') {
        const canEvidence = State.user.isMasterAdmin || State.user.permissions.includes('view_evidence');
        if (!canEvidence) { navigate('dashboard'); return; }
    }
    if (page === 'dev' && !State.user.isMasterAdmin) {
        navigate('dashboard'); return;
    }

    const content = document.getElementById('page-content');
    content.innerHTML = '<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>';

    // Active nav
    document.querySelectorAll('.nav-item').forEach(a =>
        a.classList.toggle('active', a.dataset.page === page));

    // Page title
    const titles = { dashboard: 'Dashboard', search: 'Search', 'shared-intel': 'Shared Intel', evidence: 'Evidence', admin: 'Admin Panel', dev: 'Dev Panel' };
    document.getElementById('page-title').textContent = titles[page] || 'LogTeam';

    State.currentPage = page;
    document.title = `LogTeam — ${titles[page] || page}`;

    try {
        switch (page) {
            case 'dashboard':    await window.loadDashboard(content);    break;
            case 'search':       await window.loadSearch(content);       break;
            case 'shared-intel': await window.loadSharedIntel(content);  break;
            case 'evidence':      await window.loadEvidence(content);     break;
            case 'admin':        await window.loadAdmin(content);        break;
            case 'dev':          await window.loadDevPanel(content);     break;
            default:             await window.loadDashboard(content);
        }
    } catch (err) {
        content.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-triangle-exclamation" style="color:var(--danger)"></i>
                <p>Failed to load page: ${escapeHtml(err.message)}</p>
                <button class="btn btn-ghost btn-sm mt-16" onclick="loadPage('${page}')">Retry</button>
            </div>`;
    }
}

// ── Toast notifications ────────────────────────────────────────────────────
function toast(message, type = 'info') {
    const icons = { success: 'fa-check-circle', error: 'fa-exclamation-circle', warning: 'fa-exclamation-triangle', info: 'fa-info-circle' };
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.innerHTML = `<i class="fas ${icons[type] || icons.info}"></i><span>${escapeHtml(message)}</span>`;
    document.getElementById('toasts').appendChild(el);
    requestAnimationFrame(() => el.classList.add('show'));
    setTimeout(() => {
        el.classList.remove('show');
        setTimeout(() => el.remove(), 350);
    }, 3500);
}
window.toast = toast;

// ── Modal ──────────────────────────────────────────────────────────────────
function showModal(title, bodyHtml, buttons = []) {
    document.getElementById('modal-title').textContent = title;
    document.getElementById('modal-body').innerHTML = bodyHtml;
    const foot = document.getElementById('modal-foot');
    foot.innerHTML = '';
    for (const b of buttons) {
        const el = document.createElement('button');
        el.className = `btn btn-${b.type || 'primary'}`;
        el.textContent = b.label;
        el.onclick = b.action;
        if (b.id) el.id = b.id;
        foot.appendChild(el);
    }
    document.getElementById('modal-overlay').classList.remove('hidden');
}
function closeModal() { document.getElementById('modal-overlay').classList.add('hidden'); }
window.showModal  = showModal;
window.closeModal = closeModal;

// The server, not the browser, decides when a user is warned/restricted/blocked.
// This card explains the state returned by the protected endpoint and keeps the
// escalation visible instead of looking like a generic network failure.
function showSecurityGuardModal(security) {
    const action = security?.action || 'warning';
    const meta = {
        warning: { title: 'Security warning issued', icon: 'fa-shield-exclamation', tone: 'warning' },
        restricted: { title: 'Account temporarily restricted', icon: 'fa-user-lock', tone: 'critical' },
        blocked: { title: 'Account blocked', icon: 'fa-ban', tone: 'critical' },
    }[action] || { title: 'Security notice', icon: 'fa-shield-halved', tone: 'warning' };
    const feature = security.feature === 'shared_intel' ? 'Shared Intel' : 'Search';
    const timing = action === 'warning'
        ? `<div class="security-client-countdown"><i class="fas fa-clock"></i> Wait ${escapeHtml(security.retryAfter || 0)} seconds before trying ${feature} again.</div>`
        : action === 'restricted'
            ? `<div class="security-client-countdown"><i class="fas fa-clock"></i> Restriction ends: ${escapeHtml(fmtDate(security.suspendedUntil))}</div>`
            : '<div class="security-client-countdown"><i class="fas fa-lock"></i> Your session will now be closed.</div>';
    showModal(meta.title, `<div class="security-client-alert security-client-alert-${meta.tone}"><div class="security-client-alert-icon"><i class="fas ${meta.icon}"></i></div><div><strong>${escapeHtml(security.message || 'A security control stopped this request.')}</strong><p>Protected endpoint: ${escapeHtml(feature)}. This event has been recorded in the security log.</p>${timing}</div></div>`, [{ label: 'I understand', type: action === 'warning' ? 'primary' : 'danger', action: closeModal }]);
}

// ── Helpers ────────────────────────────────────────────────────────────────
function escapeHtml(str) {
    return String(str)
        .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
        .replace(/"/g,'&quot;').replace(/'/g,'&#x27;');
}
window.escapeHtml = escapeHtml;

function fmtDate(iso) {
    if (!iso) return '—';
    try {
        const value = String(iso);
        // SQLite datetime('now') is UTC but has no timezone suffix.
        const utcValue = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
            ? `${value.replace(' ', 'T')}Z`
            : value;
        return new Date(utcValue).toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', dateStyle: 'medium', timeStyle: 'short' });
    } catch { return iso; }
}
window.fmtDate = fmtDate;

function statusBadge(status) {
    const map = { approved: 'badge-approved', pending: 'badge-pending', banned: 'badge-banned' };
    return `<span class="badge ${map[status] || ''}">${escapeHtml(status)}</span>`;
}
window.statusBadge = statusBadge;

function logTypeBadge(type) {
    return type === 'qbx'
        ? `<span class="badge badge-qbx">Outlaw v3</span>`
        : type === 'shotfire'
            ? `<span class="badge badge-shotfire">Shotfire</span>`
            : type === 'triggers'
                ? `<span class="badge badge-triggers">Triggers</span>`
                : type === 'outlawv2'
                    ? `<span class="badge badge-outlawv2">Outlaw v2</span>`
                    : type === 'outlawv1'
                        ? `<span class="badge badge-outlawv1">Outlaw v1</span>`
                    : `<span class="badge">${escapeHtml(type || '?')}</span>`;
}
window.logTypeBadge = logTypeBadge;

// ── Logout ─────────────────────────────────────────────────────────────────
async function doLogout() {
    try { await api.post('/auth/logout'); } catch (_) {}
    window.location.href = '/';
}

// ── Init ───────────────────────────────────────────────────────────────────
async function init() {
    try {
        State.user = await api.get('/api/me');
        if (!State.user) return;

        // Sidebar user widget
        const su = document.getElementById('sidebar-user');
        su.innerHTML = `
            <img src="${escapeHtml(State.user.avatar || '')}" alt="" onerror="this.src='data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 width=%2234%22 height=%2234%22 viewBox=%220 0 34 34%22><rect width=%2234%22 height=%2234%22 rx=%2217%22 fill=%22%237c3aed%22/><text x=%2217%22 y=%2222%22 text-anchor=%22middle%22 fill=%22white%22 font-size=%2214%22 font-family=%22sans-serif%22>${escapeHtml(State.user.username.charAt(0).toUpperCase())}<%2Ftext><%2Fsvg>'">
            <div>
                <div class="su-name">${escapeHtml(State.user.username)}</div>
                <div class="su-role">${State.user.isMasterAdmin ? '⭐ Master Admin' : escapeHtml(State.user.role?.name || 'No role')}</div>
            </div>
        `;

        // Show admin link if allowed
        const canAdmin = State.user.isMasterAdmin || State.user.permissions.includes('view_admin');
        if (canAdmin) document.querySelector('.nav-admin')?.classList.remove('hidden');

        const canSI = State.user.isMasterAdmin || State.user.permissions.includes('shared_intel');
        if (canSI) document.querySelector('.nav-shared-intel')?.classList.remove('hidden');

        const canEvidence = State.user.isMasterAdmin || State.user.permissions.includes('view_evidence');
        if (canEvidence) document.querySelector('.nav-evidence')?.classList.remove('hidden');

        if (State.user.isMasterAdmin) document.querySelector('.nav-dev')?.classList.remove('hidden');

        // Load servers list
        State.servers = await api.get('/api/servers') || [];

        // Nav links
        document.getElementById('sidebar-nav').addEventListener('click', e => {
            const item = e.target.closest('[data-page]');
            if (!item) return;
            e.preventDefault();
            navigate(item.dataset.page);
            // Close mobile sidebar
            document.getElementById('sidebar').classList.remove('open');
            document.getElementById('sb-overlay').classList.remove('visible');
        });

        // Mobile sidebar
        document.getElementById('sb-toggle').addEventListener('click', () => {
            document.getElementById('sidebar').classList.toggle('open');
            document.getElementById('sb-overlay').classList.toggle('visible');
        });
        document.getElementById('sb-overlay').addEventListener('click', () => {
            document.getElementById('sidebar').classList.remove('open');
            document.getElementById('sb-overlay').classList.remove('visible');
        });

        // Logout button
        document.getElementById('logout-btn').addEventListener('click', doLogout);

        // Modal close
        document.getElementById('modal-close').addEventListener('click', closeModal);
        document.getElementById('modal-overlay').addEventListener('click', e => {
            if (e.target === document.getElementById('modal-overlay')) closeModal();
        });
        document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

        // Browser back/forward
        window.addEventListener('popstate', () => loadPage(currentPage()));

        // Load initial page
        loadPage(currentPage());

    } catch (err) {
        console.error('Init failed:', err);
        document.getElementById('page-content').innerHTML = `
            <div class="empty-state">
                <i class="fas fa-circle-exclamation" style="color:var(--danger)"></i>
                <p>Failed to initialize. Please refresh the page.</p>
            </div>`;
    }
}

document.addEventListener('DOMContentLoaded', init);
