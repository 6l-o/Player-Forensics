'use strict';
const express = require('express');
const crypto  = require('crypto');
const { getOAuthURL, exchangeCode, fetchDiscordUser } = require('../auth/discord');
const { upsertWebUser, auditLog } = require('../webdb');

const router = express.Router();

// GET /auth/discord  →  redirect to Discord OAuth
router.get('/discord', (req, res) => {
    if (!process.env.DISCORD_CLIENT_ID || !process.env.DISCORD_CLIENT_SECRET) {
        return res.status(503).send(
            '<h2 style="font-family:sans-serif;color:#ef4444">Discord OAuth not configured.</h2>' +
            '<p>Copy <code>.env.example</code> to <code>.env</code> and fill in ' +
            '<code>DISCORD_CLIENT_ID</code> and <code>DISCORD_CLIENT_SECRET</code>.</p>'
        );
    }
    const state = crypto.randomBytes(16).toString('hex');
    req.session.oauthState = state;
    // Force session save before redirecting so the state cookie reaches the browser
    // before Discord sends the callback. Without this, saveUninitialized:false may
    // not persist the session in time.
    req.session.save(err => {
        if (err) {
            console.error('[auth] Failed to save session before OAuth redirect:', err);
            return res.redirect('/?error=session_error');
        }
        res.redirect(getOAuthURL(state));
    });
});

// GET /auth/callback  →  Discord redirects here
router.get('/callback', async (req, res) => {
    const { code, state, error } = req.query;
    if (error)  return res.redirect(`/?error=${encodeURIComponent(String(error))}`);
    if (!code)  return res.redirect('/?error=no_code');

    // State mismatch — most common cause: session cookie not sent back
    // (happens when secure:true on plain HTTP, or browser blocks 3rd-party cookies)
    if (!state || state !== req.session.oauthState) {
        console.warn('[auth] State mismatch — expected:', req.session.oauthState, '  got:', state);
        return res.redirect('/?error=invalid_state');
    }

    delete req.session.oauthState;

    try {
        const tokens     = await exchangeCode(String(code));
        const discordUser = await fetchDiscordUser(tokens.access_token);
        const user       = upsertWebUser(req.db, discordUser);

        // Regenerate session to prevent fixation
        req.session.regenerate(err => {
            if (err) return res.redirect('/?error=session_error');
            req.session.userId = user.id;
            req.session.save(() => {
                auditLog(req.db, user.id, 'login', null, null, req.ip);
                // This marker is not an authorization credential. It only
                // lets the API distinguish a stale session from a first-time
                // unauthenticated probe, so expiry can request re-login
                // without incorrectly blocking the user's IP.
                res.cookie('lt.authenticated', '1', {
                    httpOnly: true,
                    secure: !!req.secure,
                    sameSite: 'lax',
                    maxAge: 30 * 24 * 60 * 60 * 1000
                });
                res.redirect(user.status === 'pending' ? '/pending' : '/dashboard');
            });
        });
    } catch (err) {
        console.error('OAuth callback error:', err.message);
        res.redirect('/?error=auth_failed');
    }
});

// POST /auth/logout
router.post('/logout', (req, res) => {
    if (req.session.userId) auditLog(req.db, req.session.userId, 'logout', null, null, req.ip);
    req.session.destroy(() => {
        res.clearCookie('lt.sid', { httpOnly: true, secure: !!req.secure, sameSite: 'lax' });
        res.clearCookie('lt.authenticated', { httpOnly: true, secure: !!req.secure, sameSite: 'lax' });
        res.json({ ok: true });
    });
});

// GET /auth/logout  (browser direct link)
router.get('/logout', (req, res) => {
    if (req.session.userId) auditLog(req.db, req.session.userId, 'logout', null, null, req.ip);
    req.session.destroy(() => {
        res.clearCookie('lt.sid', { httpOnly: true, secure: !!req.secure, sameSite: 'lax' });
        res.clearCookie('lt.authenticated', { httpOnly: true, secure: !!req.secure, sameSite: 'lax' });
        res.redirect('/');
    });
});

module.exports = router;
