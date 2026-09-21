'use strict';
const net = require('net');

// Persistent security events and account-abuse escalation. This module is
// deliberately independent of the router so auth, rate limits, and endpoints
// can record the same evidence without creating circular imports.

const STRIKE_WINDOW_MS = 24 * 60 * 60 * 1000;
const SUSPENSION_MS = 5 * 60 * 1000;
const SECURITY_LOG_DEDUP_MS = 10_000;
const recentEvents = new Map();

const eventCleanup = setInterval(() => {
    const cutoff = Date.now() - SECURITY_LOG_DEDUP_MS;
    for (const [key, timestamp] of recentEvents) {
        if (timestamp < cutoff) recentEvents.delete(key);
    }
}, 60_000);
eventCleanup.unref?.();

function asUtcDate(value) {
    if (!value) return null;
    const text = String(value);
    const date = new Date(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)
        ? `${text.replace(' ', 'T')}Z`
        : text);
    return Number.isNaN(date.getTime()) ? null : date;
}

function normalizeIpAddress(value) {
    if (value == null) return null;
    let ip = String(value).trim().toLowerCase();
    if (ip.startsWith('::ffff:')) ip = ip.slice(7);
    return net.isIP(ip) ? ip : null;
}

function requestIp(req) {
    return normalizeIpAddress(req?.ip);
}

function isMasterRequest(req) {
    if (req?.user?.is_master_admin) return true;
    if (!req?.db || !req?.session?.userId) return false;
    try {
        return !!req.db.prepare('SELECT is_master_admin FROM web_users WHERE id = ?')
            .get(req.session.userId)?.is_master_admin;
    } catch (_) {
        return false;
    }
}

function requestPath(req) {
    // Do not put search terms, Discord IDs, or other identifiers from a query
    // string into the security log.
    return String(req.baseUrl || '') + String(req.path || '');
}

function hasCookie(req, cookieName) {
    const cookieHeader = String(req?.headers?.cookie || '');
    const escapedName = String(cookieName || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return escapedName ? new RegExp(`(?:^|;\\s*)${escapedName}=`).test(cookieHeader) : false;
}

function safeDetails(details) {
    if (details == null) return null;
    try {
        const value = typeof details === 'string' ? details : JSON.stringify(details);
        return value.slice(0, 4000);
    } catch (_) {
        return '{"note":"details serialization failed"}';
    }
}

function securityLog(req, { event, severity = 'info', details = null, userId = null } = {}) {
    if (!req?.db || !event) return;

    try {
        let actorId = userId ?? req.user?.id ?? req.session?.userId ?? null;
        // A stale session may reference a deleted user. Keep the security
        // event as anonymous instead of losing it to the foreign-key check.
        if (actorId != null) {
            const exists = req.db.prepare('SELECT 1 FROM web_users WHERE id = ?').get(actorId);
            if (!exists) actorId = null;
        }
        const now = Date.now();
        const dedupeKey = [event, actorId ?? 'anonymous', req.ip || '', requestPath(req)].join('|');
        // Do not let a repeated probe fill SQLite with identical warning/info
        // rows. Critical transitions are always retained as evidence.
        if (severity !== 'critical' && now - (recentEvents.get(dedupeKey) || 0) < SECURITY_LOG_DEDUP_MS) return;
        recentEvents.set(dedupeKey, now);
        req.db.prepare(`
            INSERT INTO security_log
                (user_id, event, severity, method, path, ip_addr, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(
            actorId,
            String(event).slice(0, 100),
            ['info', 'warning', 'critical'].includes(severity) ? severity : 'warning',
            String(req.method || '').slice(0, 12),
            requestPath(req).slice(0, 500),
            String(req.ip || '').slice(0, 128) || null,
            safeDetails(details)
        );
    } catch (_) {
        // Security logging is evidence collection and must never take down a
        // protected route when SQLite is temporarily locked.
    }
}

function blockIp(req, { reason, event = 'ip_blocked_for_api_probe' } = {}) {
    if (!req?.db || isMasterRequest(req)) return null;
    const ip = requestIp(req);
    // Never store/break local reverse-proxy addresses. A missing or malformed
    // client address is logged but cannot become a broad accidental block.
    if (!ip || ip === '127.0.0.1' || ip === '::1' || ip === '0.0.0.0' || ip === '::') {
        securityLog(req, {
            event: 'ip_block_skipped_invalid_client_ip',
            severity: 'critical',
            details: { attemptedEvent: event }
        });
        return null;
    }
    try {
        req.db.prepare(`
            INSERT INTO security_ip_blocks (ip_addr, reason, source_event, last_seen_at)
            VALUES (?, ?, ?, datetime('now'))
            ON CONFLICT(ip_addr) DO UPDATE SET
                reason = excluded.reason,
                source_event = excluded.source_event,
                last_seen_at = datetime('now')
        `).run(ip, String(reason || 'Security policy violation').slice(0, 500), String(event).slice(0, 100));
        securityLog(req, {
            event,
            severity: 'critical',
            details: { ip, reason: String(reason || 'Security policy violation').slice(0, 500) }
        });
        return ip;
    } catch (_) {
        return null;
    }
}

// Runs before normal routing. An IP block applies to every endpoint, but a
// signed-in master administrator retains the explicit security bypass.
function ipBlockGuard(req, res, next) {
    if (!req?.db || isMasterRequest(req)) return next();
    const ip = requestIp(req);
    if (!ip) return next();
    try {
        const block = req.db.prepare('SELECT ip_addr FROM security_ip_blocks WHERE ip_addr = ?').get(ip);
        if (!block) return next();
        req.db.prepare(`UPDATE security_ip_blocks SET last_seen_at = datetime('now') WHERE ip_addr = ?`).run(ip);
        securityLog(req, {
            event: 'blocked_ip_access_attempt',
            severity: 'critical',
            details: { ip }
        });
        if (String(req.originalUrl || '').startsWith('/api')) {
            return res.status(403).json({ error: 'Access denied.' });
        }
        return res.status(403).send('Access denied.');
    } catch (_) {
        // A logging/database failure must not turn into an availability issue.
        return next();
    }
}

// A request with a prior authentication marker but no live server session is
// a normal session-expiry case. Only requests with no marker are treated as
// unauthenticated API probes and persisted as IP blocks.
function unauthenticatedApiProbeGuard(req, res, next) {
    if (req?.session?.userId || isMasterRequest(req)) return next();

    if (hasCookie(req, 'lt.sid') || hasCookie(req, 'lt.authenticated')) {
        securityLog(req, {
            event: 'session_expired_request',
            severity: 'info',
            details: { reason: 'The browser presented an old authentication cookie without a live server session' }
        });
        req.session?.destroy?.(() => {});
        const cookieOptions = {
            httpOnly: true,
            sameSite: 'lax',
            secure: !!req.secure
        };
        res.clearCookie('lt.sid', cookieOptions);
        res.clearCookie('lt.authenticated', cookieOptions);
        return res.status(401).json({
            error: 'Your session expired. Please sign in again.',
            code: 'SESSION_EXPIRED',
            sessionExpired: true,
            reauthenticate: true
        });
    }

    blockIp(req, {
        event: 'unauthenticated_api_probe_blocked',
        reason: 'Unauthenticated request to a protected API endpoint'
    });
    return res.status(403).json({ error: 'Access denied.' });
}

function hasActiveSuspension(user, now = Date.now()) {
    const until = asUtcDate(user?.suspended_until);
    return !!until && until.getTime() > now;
}

function respondSecurityAction(req, res, status, payload) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    if (payload.retryAfter) res.setHeader('Retry-After', String(payload.retryAfter));
    return res.status(status).json(payload);
}

/**
 * Per-account guard for expensive read endpoints.
 *
 * A request inside the feature cooldown is a strike. Within 24 hours:
 * 1st strike = warning 1, 2nd = warning 2, 3rd = five-minute restriction,
 * 4th (or a protected-route attempt while restricted) = warning 3/account
 * block. Master admins are exempt from this automatic enforcement, and a
 * configured backend-only bypass permission can exempt its feature only.
 * The cooldown itself remains in memory for speed; strikes live in SQLite so
 * restarting the Node process cannot erase a user's enforcement history.
 */
function featureAbuseGuard({ feature, cooldownMs, bypassPermission = null }) {
    const lastRequests = new Map();

    const cleanup = setInterval(() => {
        const cutoff = Date.now() - Math.max(cooldownMs * 4, 60_000);
        for (const [key, timestamp] of lastRequests) {
            if (timestamp < cutoff) lastRequests.delete(key);
        }
    }, 5 * 60_000);
    cleanup.unref?.();

    return (req, res, next) => {
        const userId = req.user?.id;
        if (!userId) {
            securityLog(req, {
                event: 'feature_guard_unauthenticated',
                severity: 'warning',
                details: { feature }
            });
            return respondSecurityAction(req, res, 401, { error: 'Authentication required' });
        }

        if (req.user.is_master_admin) return next();

        // A bypass permission only skips this feature's cooldown/strike guard.
        // Authentication, route permissions, origin checks, and the global API
        // rate limiter still run. Resolve it from the server-side role tables;
        // never trust a client-supplied permission list.
        if (bypassPermission && req.db) {
            try {
                const granted = req.db.prepare(`
                    SELECT 1
                    FROM web_users u
                    JOIN role_permissions rp
                        ON rp.role_id = u.role_id
                    JOIN permissions p
                        ON p.id = rp.permission_id
                    WHERE u.id = ?
                      AND p.name = ?
                    LIMIT 1
                `).get(userId, bypassPermission);

                if (granted) return next();
            } catch (_) {
                // Fail closed: if the permission cannot be verified, apply the
                // normal cooldown and abuse enforcement below.
            }
        }

        const now = Date.now();
        const last = lastRequests.get(`${feature}:${userId}`) || 0;
        const remainingMs = cooldownMs - (now - last);

        if (remainingMs <= 0) {
            lastRequests.set(`${feature}:${userId}`, now);
            return next();
        }

        const user = req.db.prepare(`
            SELECT id, status, security_strike_count, security_window_started_at
            FROM web_users
            WHERE id = ?
        `).get(userId);

        if (!user) {
            securityLog(req, {
                event: 'feature_guard_missing_user',
                severity: 'warning',
                details: { feature }
            });
            return respondSecurityAction(req, res, 401, { error: 'Authentication required' });
        }

        const windowStarted = asUtcDate(user.security_window_started_at);
        const resetStrikes = !windowStarted || now - windowStarted.getTime() > STRIKE_WINDOW_MS;
        const strikes = (resetStrikes ? 0 : Number(user.security_strike_count || 0)) + 1;
        const retryAfter = Math.max(1, Math.ceil(remainingMs / 1000));
        const baseDetails = { feature, strikes, cooldownSeconds: retryAfter };

        if (strikes >= 4) {
            req.db.prepare(`
                UPDATE web_users
                SET status = 'banned',
                    security_blocked_at = ?,
                    security_strike_count = ?,
                    security_window_started_at = ?,
                    suspended_until = NULL
                WHERE id = ?
            `).run(new Date(now).toISOString(), strikes, resetStrikes ? new Date(now).toISOString() : user.security_window_started_at, userId);

            securityLog(req, {
                event: 'account_blocked_for_abuse',
                severity: 'critical',
                details: baseDetails,
                userId
            });
            req.session?.destroy(() => {});
            return respondSecurityAction(req, res, 403, {
                error: 'Account blocked for repeated security violations.',
                security: {
                    action: 'blocked',
                    feature,
                    strikes,
                    warningNumber: 3,
                    message: 'Warning 3 issued. Your account has been blocked after repeated abuse attempts.'
                }
            });
        }

        if (strikes === 3) {
            const suspendedUntil = new Date(now + SUSPENSION_MS).toISOString();
            req.db.prepare(`
                UPDATE web_users
                SET security_strike_count = ?,
                    security_window_started_at = ?,
                    suspended_until = ?
                WHERE id = ?
            `).run(strikes, resetStrikes ? new Date(now).toISOString() : user.security_window_started_at, suspendedUntil, userId);

            securityLog(req, {
                event: 'account_restricted_for_abuse',
                severity: 'critical',
                details: { ...baseDetails, suspendedUntil },
                userId
            });
            return respondSecurityAction(req, res, 403, {
                error: 'Account temporarily restricted for repeated rapid requests.',
                security: {
                    action: 'restricted',
                    feature,
                    strikes,
                    suspendedUntil,
                    message: 'Your account is restricted for 5 minutes. Another attempt after this restriction is Warning 3 and blocks the account.'
                }
            });
        }

        req.db.prepare(`
            UPDATE web_users
            SET security_strike_count = ?,
                security_window_started_at = ?
            WHERE id = ?
        `).run(strikes, resetStrikes ? new Date(now).toISOString() : user.security_window_started_at, userId);

        securityLog(req, {
            event: `abuse_warning_${strikes}_issued`,
            severity: 'warning',
            details: { ...baseDetails, warningNumber: strikes },
            userId
        });
        return respondSecurityAction(req, res, 429, {
            error: 'Security warning: rapid repeated requests detected.',
            retryAfter,
            security: {
                action: 'warning',
                feature,
                strikes,
                warningNumber: strikes,
                retryAfter,
                message: strikes === 1
                    ? 'Warning 1 issued. One further rapid request will issue Warning 2.'
                    : 'Warning 2 issued. One further rapid request will restrict your account for 5 minutes.'
            }
        });
    };
}

module.exports = {
    securityLog,
    hasActiveSuspension,
    featureAbuseGuard,
    normalizeIpAddress,
    hasCookie,
    blockIp,
    ipBlockGuard,
    unauthenticatedApiProbeGuard,
};
