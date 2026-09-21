'use strict';
const {
    securityLog,
    featureAbuseGuard,
    normalizeIpAddress,
    blockIp,
    ipBlockGuard,
    unauthenticatedApiProbeGuard,
} = require('./security-events');
const { SEARCH_COOLDOWN_BYPASS_PERMISSION } = require('../webdb');
/**
 * Security Middleware — LogTeam Web
 * ──────────────────────────────────────────────────────────────────
 * Zero external dependencies — mirrors the viceshow security layer.
 *  • Security headers (replaces Helmet)
 *  • In-memory rate limiter (replaces express-rate-limit)
 *  • CSRF-like origin / referer check for mutating requests
 */

/* ══════════════════════════════════════════
   1. Security Headers
   ══════════════════════════════════════════ */
function securityHeaders(req, res, next) {
    res.removeHeader('X-Powered-By');
    res.setHeader('X-Content-Type-Options',  'nosniff');
    res.setHeader('X-Frame-Options',         'DENY');
    res.setHeader('X-XSS-Protection',        '1; mode=block');
    res.setHeader('Referrer-Policy',         'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy',      'camera=(), microphone=(), geolocation=(), payment=()');

    // CSP — allows CDN fonts/icons, works on plain HTTP VPS (no upgrade-insecure-requests)
    res.setHeader('Content-Security-Policy', [
        "default-src 'self'",
        "script-src  'self' 'unsafe-inline' cdnjs.cloudflare.com cdn.jsdelivr.net",
        "style-src   'self' 'unsafe-inline' cdnjs.cloudflare.com cdn.jsdelivr.net fonts.googleapis.com",
        "font-src    'self' fonts.gstatic.com cdnjs.cloudflare.com cdn.jsdelivr.net",
        "img-src     'self' data: blob: cdn.discordapp.com",
        "connect-src 'self'",
    ].join('; '));

    // No-cache API responses
    if (req.path.startsWith('/api')) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.setHeader('Pragma',        'no-cache');
    }
    next();
}

/* ══════════════════════════════════════════
   2. In-memory sliding-window rate limiter
   ══════════════════════════════════════════ */
function rateLimit({ windowMs = 60_000, max = 60, message = 'Too many requests, please try again later.' } = {}) {
    const hits = new Map();

    // Periodic cleanup every 5 min
    const timer = setInterval(() => {
        const cutoff = Date.now() - windowMs;
        for (const [k, ts] of hits) {
            const filtered = ts.filter(t => t > cutoff);
            filtered.length === 0 ? hits.delete(k) : hits.set(k, filtered);
        }
    }, 5 * 60_000);
    timer.unref?.();

    return (req, res, next) => {
        // Rate limiting is automatic abuse enforcement. A master admin can
        // bypass it, while authentication/origin checks remain enforced.
        if (req.db && req.session?.userId) {
            try {
                const user = req.db.prepare('SELECT is_master_admin FROM web_users WHERE id = ?').get(req.session.userId);
                if (user?.is_master_admin) return next();
            } catch (_) {
                // Fall through to the limiter if the user lookup fails.
            }
        }
        const key    = req.ip || 'unknown';
        const now    = Date.now();
        const cutoff = now - windowMs;
        const ts     = (hits.get(key) || []).filter(t => t > cutoff);

        if (ts.length >= max) {
            res.setHeader('Retry-After', Math.ceil(windowMs / 1000));
            securityLog(req, {
                event: 'rate_limit_blocked',
                severity: 'warning',
                details: { limit: max, windowSeconds: Math.ceil(windowMs / 1000) }
            });
            return res.status(429).json({ error: message });
        }
        ts.push(now);
        hits.set(key, ts);
        next();
    };
}

/* ══════════════════════════════════════════
   3. CSRF-like origin check
   ══════════════════════════════════════════ */
function originCheck({ skipPaths = [] } = {}) {
    return (req, res, next) => {
        if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
        if (skipPaths.some(p => req.path.startsWith(p))) return next();

        // Behind Nginx/Cloudflare, the Node process may see an internal Host
        // while the browser Origin contains the public hostname. Prefer the
        // trusted reverse-proxy host when it is supplied, and only use the
        // first value if a proxy chain was configured.
        const hostHeader = req.get('X-Forwarded-Host') || req.get('Host') || '';
        const host = hostHeader.split(',')[0].trim().toLowerCase().replace(/\.$/, '');
        const origin  = req.get('Origin')  || '';
        const referer = req.get('Referer') || '';

        if (origin) {
            try {
                const originHost = new URL(origin).host.toLowerCase().replace(/\.$/, '');
                if (originHost === host) return next();
            } catch { /* invalid */ }
            securityLog(req, {
                event: 'origin_check_failed',
                severity: 'warning',
                details: { reason: 'origin_mismatch' }
            });
            return res.status(403).json({ error: 'Forbidden — origin mismatch' });
        }
        if (referer) {
            try {
                const refererHost = new URL(referer).host.toLowerCase().replace(/\.$/, '');
                if (refererHost === host) return next();
            } catch { /* invalid */ }
            securityLog(req, {
                event: 'origin_check_failed',
                severity: 'warning',
                details: { reason: 'referer_mismatch' }
            });
            return res.status(403).json({ error: 'Forbidden — origin mismatch' });
        }
        if (req.path.startsWith('/api')) {
            securityLog(req, {
                event: 'origin_check_failed',
                severity: 'warning',
                details: { reason: 'missing_origin' }
            });
            return res.status(403).json({ error: 'Forbidden — missing origin' });
        }
        next();
    };
}

/* ══════════════════════════════════════════
   4. Pre-built instances
   ══════════════════════════════════════════ */
const authLimiter   = rateLimit({ windowMs: 60_000,      max: 5,   message: 'Too many login attempts. Please wait a moment.' });
const searchLimiter = rateLimit({ windowMs: 60_000,      max: 30,  message: 'Search rate limit exceeded. Slow down.' });
const apiLimiter    = rateLimit({ windowMs: 60_000,      max: 120, message: 'Too many requests. Please slow down.' });
const mutLimiter    = rateLimit({ windowMs: 15 * 60_000, max: 300, message: 'Too many write requests. Please slow down.' });
const searchAbuseGuard = featureAbuseGuard({
    feature: 'search',
    cooldownMs: 15_000,
    bypassPermission: SEARCH_COOLDOWN_BYPASS_PERMISSION
});
const sharedIntelAbuseGuard = featureAbuseGuard({ feature: 'shared_intel', cooldownMs: 20_000 });

module.exports = {
    securityHeaders,
    rateLimit,
    originCheck,
    authLimiter,
    searchLimiter,
    apiLimiter,
    mutLimiter,
    searchAbuseGuard,
    sharedIntelAbuseGuard,
    securityLog,
    normalizeIpAddress,
    blockIp,
    ipBlockGuard,
    unauthenticatedApiProbeGuard,
};
