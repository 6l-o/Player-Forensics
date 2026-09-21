'use strict';

// ── Environment ───────────────────────────────────────────────────────────────
const path = require('path');
try { require('dotenv').config({ path: path.join(__dirname, '.env'), override: false }); } catch (_) {}

const express = require('express');
const session = require('express-session');
const crypto  = require('crypto');

const { setupWebDatabase, startPlayerLogMigration } = require('./webdb');
const {
    requireAuth,
    requireApproved,
    requirePermission,
    requireMasterAdmin,
} = require('./middleware/auth');
const {
    securityHeaders,
    originCheck,
    authLimiter,
    searchLimiter,
    apiLimiter,
    securityLog,
    blockIp,
    ipBlockGuard,
    unauthenticatedApiProbeGuard,
} = require('./middleware/security');
const authRoutes = require('./routes/auth');
const apiRoutes  = require('./routes/api');

// ── Config ────────────────────────────────────────────────────────────────────
const PORT           = parseInt(process.env.WEB_PORT, 10) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');
const IS_PROD        = process.env.NODE_ENV === 'production';
const DB_PATH        = path.join(__dirname, '..', 'logweb.db');

// ── Database ──────────────────────────────────────────────────────────────────
const db = setupWebDatabase(DB_PATH);
startPlayerLogMigration(db);
apiRoutes.startDashboardStatsCache(db);
console.log('[LogTeam] SQLite database initialized');

// ── App ───────────────────────────────────────────────────────────────────────
const app = express();
// Node listens only on loopback; trust forwarding headers exclusively from the
// local Nginx reverse proxy, never from a direct internet client.
app.set('trust proxy', 'loopback');

// ── Security headers (replaces Helmet) ────────────────────────────────────────
app.use(securityHeaders);

// ── Body parsers ──────────────────────────────────────────────────────────────
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

// ── Sessions (in-memory — replaces connect-sqlite3) ───────────────────────────
app.use(session({
    secret:            SESSION_SECRET,
    resave:            false,
    saveUninitialized: false,
    name:              'lt.sid',
    cookie: {
        httpOnly: true,
        // 'auto' = secure only when the connection is actually HTTPS
        // (respects X-Forwarded-Proto from nginx). Prevents broken sessions
        // on a plain-HTTP VPS even when NODE_ENV=production.
        secure:   IS_PROD ? 'auto' : false,
        sameSite: 'lax',
        maxAge:   24 * 60 * 60 * 1000,
    },
}));

// ── Inject db into every request ─────────────────────────────────────────────
app.use((req, _res, next) => { req.db = db; next(); });

// Persistent IP blocks are checked before rate limiting and route handling so
// a blocked scanner cannot consume application resources.
app.use(ipBlockGuard);

// ── Block malformed URIs (path traversal / double-encode bots) ───────────────
app.use((req, res, next) => {
    try   { decodeURIComponent(req.path); next(); }
    catch {
        console.warn(`[logteam] Blocked malformed URI: ${req.originalUrl}`);
        securityLog(req, {
            event: 'malformed_uri_blocked',
            severity: 'warning',
            details: { reason: 'invalid_url_encoding' }
        });
        res.status(400).send('Bad Request');
    }
});

// ── Rate limiting ─────────────────────────────────────────────────────────────
app.use('/auth',         authLimiter);
app.use('/api/search',   searchLimiter);
app.use('/api',          apiLimiter);
app.use('/api',          unauthenticatedApiProbeGuard);

// ── CSRF-like origin check for every state-changing request ──────────────────
// OAuth routes are GET callbacks; logout is a POST and must be origin-checked.
app.use(originCheck());

// ── Static assets ─────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public'), {
    maxAge: IS_PROD ? '1d' : 0,
    etag:   true,
}));

// ── Auth routes (/auth/discord, /auth/callback, /auth/logout) ───────────────
app.use('/auth', authRoutes);

// ── Protected pages ───────────────────────────────────────────────────────────
app.get('/pending', requireAuth, (req, res) => {
    if (req.user.status === 'approved' || req.user.is_master_admin) return res.redirect('/dashboard');
    res.sendFile(path.join(__dirname, 'public', 'pending.html'));
});

function sendProtectedApp(_req, res) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.sendFile(path.join(__dirname, 'public', 'app.html'));
}

// Pages are protected server-side as well as hidden in the SPA navigation.
// Direct URLs must never be treated as authorization.
app.get('/dashboard', requireAuth, requireApproved, requirePermission('view_dashboard'), sendProtectedApp);
app.get('/search', requireAuth, requireApproved, requirePermission('search_players'), sendProtectedApp);
app.get('/shared-intel', requireAuth, requireApproved, requirePermission('shared_intel'), sendProtectedApp);
app.get('/evidence', requireAuth, requireApproved, requirePermission('view_evidence'), sendProtectedApp);
app.get('/admin', requireAuth, requireApproved, requirePermission('view_admin'), sendProtectedApp);
app.get('/dev', requireAuth, requireApproved, requireMasterAdmin, sendProtectedApp);

// ── API ───────────────────────────────────────────────────────────────────────
app.use('/api', apiRoutes);

// ── 404 handler ───────────────────────────────────────────────────────────────
// Use app.use so unknown API routes are guarded for every HTTP method, not only
// GET (for example a scanner sending POST /api/dev or DELETE /api/anything).
app.use((req, res) => {
    if (req.originalUrl.startsWith('/api')) {
        const blockedIp = blockIp(req, {
            event: 'unknown_api_route_blocked',
            reason: 'Request to an unknown protected API route'
        });
        if (blockedIp) return res.status(403).json({ error: 'Access denied.' });
        securityLog(req, {
            event: 'api_not_found',
            severity: 'info',
            details: { reason: 'unknown_api_path' }
        });
        return res.status(404).json({ error: 'Not found' });
    }
    if (req.method === 'GET' || req.method === 'HEAD') {
        return res.sendFile(path.join(__dirname, 'public', 'index.html'));
    }
    res.status(404).send('Not found');
});

// ── Error handler ─────────────────────────────────────────────────────────────
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, _next) => {
    console.error('[logteam] Unhandled error:', err);
    securityLog(req, {
        event: 'application_error',
        severity: 'critical',
        details: { name: err?.name || 'Error', code: err?.code || null }
    });
    if (res.headersSent) return;
    if (req.originalUrl.startsWith('/api')) return res.status(500).json({ error: 'Internal server error' });
    res.redirect('/');
});


// Bind to localhost only — this app is meant to sit behind an Nginx (or similar)
// reverse proxy on the VPS. Set HOST=0.0.0.0 in .env only if you really need to
// expose the port directly (not recommended in production).
const HOST = process.env.HOST || '127.0.0.1';

const server = app.listen(PORT, HOST, () => {
    console.log(`[LogTeam] LogTeam Web running on http://${HOST}:${PORT}`);
});


server.on('error', err => {
    if (err.code === 'EACCES') {
        console.error(`\n❌  Permission denied on port ${PORT}.`);
        console.error('   Use WEB_PORT=3000 in .env and put nginx on port 80.');
    } else if (err.code === 'EADDRINUSE') {
        console.error(`\n❌  Port ${PORT} is already in use. Change WEB_PORT in .env.`);
    } else {
        console.error('Server error:', err);
    }
    process.exit(1);
});

module.exports = app;
