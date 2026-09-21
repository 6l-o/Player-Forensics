'use strict';
const { getUserPermissions } = require('../webdb');
const { securityLog, hasActiveSuspension } = require('./security-events');

// ── Load user from session → req.user ────────────────────────────────────
function requireAuth(req, res, next) {
    if (!req.session?.userId) {
        securityLog(req, {
            event: 'access_denied_unauthenticated',
            severity: 'warning',
            details: { reason: 'missing_session' }
        });
        return _send(req, res, 401, 'Not authenticated', '/');
    }

    const user = req.db.prepare(
        'SELECT id, discord_id, username, avatar, status, is_master_admin, role_id FROM web_users WHERE id=?'
    ).get(req.session.userId);

    if (!user) {
        securityLog(req, {
            event: 'access_denied_unauthenticated',
            severity: 'warning',
            details: { reason: 'session_user_missing' }
        });
        req.session.destroy(() => {});
        return _send(req, res, 401, 'Not authenticated', '/');
    }

    req.user = user;
    next();
}

// ── Require approved (run after requireAuth) ──────────────────────────────
function requireApproved(req, res, next) {
    if (!req.user) return requireAuth(req, res, err => { if (!err) requireApproved(req, res, next); });

    // Always reload the full user record before authorization, including
    // security-state fields that can change between requests.
    const user = req.db.prepare('SELECT * FROM web_users WHERE id=?').get(req.user.id);
    if (!user) {
        securityLog(req, {
            event: 'access_denied_unauthenticated',
            severity: 'warning',
            details: { reason: 'user_removed_during_request' }
        });
        req.session.destroy(() => {});
        return _send(req, res, 401, 'Not authenticated', '/');
    }
    req.user = user;

    // Master administrators remain subject to authentication and request
    // integrity checks, but automatic guard state never restricts their work.
    if (req.user.is_master_admin) return next();

    if (req.user.status === 'banned' || req.user.security_blocked_at) {
        securityLog(req, {
            event: 'blocked_account_access_attempt',
            severity: 'critical',
            details: { reason: 'account_blocked' }
        });
        req.session.destroy(() => {});
        return _send(req, res, 403, 'Account has been banned.', '/?error=banned');
    }
    if (hasActiveSuspension(req.user)) {
        // The user ignored an active global restriction by probing another
        // protected route. This is warning 3 and the final escalation.
        req.db.prepare(`
            UPDATE web_users
            SET status = 'banned',
                security_blocked_at = ?,
                suspended_until = NULL
            WHERE id = ?
        `).run(new Date().toISOString(), req.user.id);
        securityLog(req, {
            event: 'account_blocked_after_restriction_repeat',
            severity: 'critical',
            details: { warningNumber: 3, restrictedUntil: req.user.suspended_until }
        });
        req.session.destroy(() => {});
        const message = 'Warning 3: account blocked after ignoring an active restriction.';
        if (_isApi(req)) {
            return res.status(403).json({
                error: message,
                security: {
                    action: 'blocked',
                    warningNumber: 3,
                    message: 'Warning 3 issued. Your account is now blocked for ignoring an active restriction.'
                }
            });
        }
        return res.redirect('/?error=banned');
    }
    if (req.user.status !== 'approved') {
        securityLog(req, {
            event: 'access_denied_unapproved',
            severity: 'warning',
            details: { status: req.user.status }
        });
        return _send(req, res, 403, 'Account pending approval.', '/pending');
    }
    next();
}

// ── Require a named permission ─────────────────────────────────────────────
function requirePermission(permName) {
    return (req, res, next) => {
        if (!req.user) {
            securityLog(req, {
                event: 'access_denied_unauthenticated',
                severity: 'warning',
                details: { permission: permName }
            });
            return _send(req, res, 401, 'Not authenticated', '/');
        }
        if (req.user.is_master_admin) return next();
        if (getUserPermissions(req.db, req.user.id).includes(permName)) return next();
        securityLog(req, {
            event: 'permission_denied',
            severity: 'warning',
            details: { permission: permName }
        });
        return _send(req, res, 403, 'Insufficient permissions', '/dashboard');
    };
}

// ── Master admin only ─────────────────────────────────────────────────────
function requireMasterAdmin(req, res, next) {
    if (!req.user?.is_master_admin) {
        securityLog(req, {
            event: 'master_admin_denied',
            severity: 'warning',
            details: { required: 'master_admin' }
        });
        return _send(req, res, 403, 'Master admin required', '/dashboard');
    }
    next();
}

// ── Helpers ───────────────────────────────────────────────────────────────
function _isApi(req) {
    return req.originalUrl.startsWith('/api') ||
        (req.headers.accept || '').includes('application/json') ||
        !!req.xhr;
}
function _send(req, res, status, message, redirect) {
    if (_isApi(req)) return res.status(status).json({ error: message });
    return res.redirect(redirect);
}

module.exports = { requireAuth, requireApproved, requirePermission, requireMasterAdmin };
