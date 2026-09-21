'use strict';
const https = require('https');

const CLIENT_ID     = () => process.env.DISCORD_CLIENT_ID     || '';
const CLIENT_SECRET = () => process.env.DISCORD_CLIENT_SECRET || '';
const REDIRECT_URI  = () => process.env.DISCORD_REDIRECT_URI  || 'http://localhost:3000/auth/callback';

// Build the OAuth2 authorization URL
function getOAuthURL(state) {
    const params = new URLSearchParams({
        client_id:     CLIENT_ID(),
        redirect_uri:  REDIRECT_URI(),
        response_type: 'code',
        scope:         'identify email',
        state,
        prompt:        'none',
    });
    return `https://discord.com/api/oauth2/authorize?${params}`;
}

// Exchange the authorization code for an access token
async function exchangeCode(code) {
    const body = new URLSearchParams({
        client_id:     CLIENT_ID(),
        client_secret: CLIENT_SECRET(),
        grant_type:    'authorization_code',
        code,
        redirect_uri:  REDIRECT_URI(),
    }).toString();

    const data = await httpsPost('discord.com', '/api/oauth2/token',
        { 'Content-Type': 'application/x-www-form-urlencoded' }, body);

    if (data.error) throw new Error(data.error_description || data.error);
    return data; // { access_token, token_type, expires_in, ... }
}

// Fetch the authenticated Discord user's profile
async function fetchDiscordUser(accessToken) {
    const user = await httpsGet('discord.com', '/api/users/@me', {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'LogTeam (https://github.com/logteam, 1.0)',
    });

    if (!user.id) throw new Error('Invalid Discord user response');

    // Build avatar URL; fall back to default Discord avatar
    const avatar = user.avatar
        ? `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png?size=128`
        : `https://cdn.discordapp.com/embed/avatars/${(BigInt(user.id) >> 22n) % 6n}.png`;

    return {
        discord_id:    user.id,
        username:      user.global_name || user.username,
        discriminator: user.discriminator || '0',
        avatar,
        email:         user.email || null,
    };
}

// ─────────────────────────────────────────────────────────────────────────────
// Low-level HTTPS helpers
// ─────────────────────────────────────────────────────────────────────────────
function httpsPost(hostname, path, extraHeaders, body) {
    return new Promise((resolve, reject) => {
        const buf = Buffer.from(body, 'utf8');
        const req = https.request({
            hostname, path, method: 'POST',
            headers: { ...extraHeaders, 'Content-Length': buf.length },
        }, res => {
            let d = '';
            res.on('data', c => d += c);
            res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
        });
        req.on('error', reject);
        req.write(buf);
        req.end();
    });
}

function httpsGet(hostname, path, headers) {
    return new Promise((resolve, reject) => {
        https.get({ hostname, path, headers }, res => {
            let d = '';
            res.on('data', c => d += c);
            res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
        }).on('error', reject);
    });
}

module.exports = { getOAuthURL, exchangeCode, fetchDiscordUser };
