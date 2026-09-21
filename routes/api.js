'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const { normalizeIp } = require('../../database');
const {
    requireAuth,
    requireApproved,
    requirePermission,
    requireMasterAdmin
} = require('../auth/middleware');

const {
    getUserPermissions,
    getPublicUserPermissions,
    isBackendOnlyPermission,
    getUserServerAccess,
    auditLog,
    getLogShardManager
} = require('../webdb');
const {
    searchAbuseGuard,
    sharedIntelAbuseGuard,
    securityLog,
    normalizeIpAddress,
} = require('../middleware/security');

const router = express.Router();

const EVIDENCE_ROOT = path.join(__dirname, '..', 'evidence');
const EVIDENCE_MAX_BYTES = 8 * 1024 * 1024;
const evidenceUpload = multer({
    dest: path.join(EVIDENCE_ROOT, '.tmp'),
    limits: {
        files: 10,
        fileSize: EVIDENCE_MAX_BYTES,
        fieldSize: 20 * 1024,
        fields: 4
    },
    fileFilter: (_req, file, cb) => {
        if (file.mimetype === 'image/png' || file.mimetype === 'image/jpeg') return cb(null, true);
        cb(new Error('Only PNG and JPEG images are allowed.'));
    }
});
fs.mkdirSync(path.join(EVIDENCE_ROOT, '.tmp'), { recursive: true });

function safeEvidenceId(value) {
    const id = String(value || '').trim();
    return /^\d{2,32}$/.test(id) ? id : null;
}

function inspectImageHeader(filePath) {
    const fd = fs.openSync(filePath, 'r');
    try {
        const header = Buffer.alloc(12);
        const length = fs.readSync(fd, header, 0, header.length, 0);
        const png = length >= 8 && header.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
        const jpeg = length >= 3 && header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff;
        return png ? 'image/png' : jpeg ? 'image/jpeg' : null;
    } finally {
        fs.closeSync(fd);
    }
}

function evidenceImageView(row) {
    return {
        id: row.id,
        original_name: row.original_name,
        mime_type: row.mime_type,
        size_bytes: row.size_bytes,
        url: `/api/evidence/${row.id}/file`
    };
}

function evidenceGroups(rows) {
    const groups = new Map();
    for (const row of rows) {
        const key = row.evidence_id || `legacy-${row.id}`;
        let group = groups.get(key);
        if (!group) {
            group = {
                id: key,
                evidence_id: key,
                discord_id: row.discord_id,
                reason: row.reason,
                uploaded_by: row.uploaded_by,
                uploaded_by_name: row.uploaded_by_name || null,
                created_at: row.created_at,
                updated_at: row.updated_at,
                images: []
            };
            groups.set(key, group);
        }
        group.images.push(evidenceImageView(row));
        if (String(row.created_at) < String(group.created_at)) group.created_at = row.created_at;
    }
    return [...groups.values()].map(group => ({
        ...group,
        image_count: group.images.length
    }));
}

function evidenceRowsQuery(db, where = '', params = [], limit = 2000) {
    // `where` is an internal fragment, never request data. Keep an explicit
    // allowlist because SQL parameters cannot bind a WHERE fragment.
    if (!['', 'WHERE e.discord_id = ?', 'WHERE e.evidence_id = ?'].includes(where)) {
        throw new Error('Invalid evidence query filter');
    }

    return db.prepare(`
        SELECT e.*, u.username AS uploaded_by_name
        FROM evidence e
        LEFT JOIN web_users u ON u.id = e.uploaded_by
        ${where}
        ORDER BY e.created_at DESC
        LIMIT ?
    `).all(...params, limit);
}

function discordLookupView(db, discordId) {
    // Discord snowflakes are the only lookup keys accepted by the importer.
    // Returning nothing for any other search value prevents unrelated search
    // types from exposing a cached third-party lookup.
    if (!/^\d{15,22}$/.test(String(discordId || ''))) return null;

    const lookup = db.prepare(`
        SELECT discord_id, lookup_status, checked_at, last_error
        FROM discord_lookup
        WHERE discord_id = ?
    `).get(discordId);

    if (!lookup) return null;

    const servers = db.prepare(`
        SELECT server_id, server_name, icon_url, last_seen_at_ms
        FROM discord_lookup_servers
        WHERE discord_id = ?
        ORDER BY server_name COLLATE NOCASE, server_id
    `).all(discordId).map(row => ({ ...row, roles: [] }));

    const serverMap = new Map(servers.map(server => [server.server_id, server]));
    const roleRows = db.prepare(`
        SELECT server_id, role_id, role_name, assigned_at_ms
        FROM discord_lookup_server_roles
        WHERE discord_id = ?
        ORDER BY server_id, role_name COLLATE NOCASE, role_id
    `).all(discordId);
    for (const role of roleRows) {
        const server = serverMap.get(role.server_id);
        if (server) server.roles.push(role);
    }

    const cheatFound = db.prepare(`
        SELECT label
        FROM discord_lookup_cheat_found
        WHERE discord_id = ?
        ORDER BY label COLLATE NOCASE
    `).all(discordId).map(row => row.label);

    const cheatDetails = db.prepare(`
        SELECT reason, occurred_at_ms, found, server_id, detail_type
        FROM discord_lookup_cheat_details
        WHERE discord_id = ?
        ORDER BY occurred_at_ms DESC, id DESC
    `).all(discordId);

    const ticketRows = db.prepare(`
        SELECT id, guild_id, guild_name, channel_id, occurred_at_ms
        FROM discord_lookup_tickets
        WHERE discord_id = ?
        ORDER BY occurred_at_ms DESC, id DESC
    `).all(discordId);
    const tickets = ticketRows.map(row => ({ ...row, channel_names: [] }));
    const ticketMap = new Map(tickets.map(ticket => [ticket.id, ticket]));
    if (tickets.length) {
        const placeholders = tickets.map(() => '?').join(',');
        const channelRows = db.prepare(`
            SELECT ticket_id, channel_name
            FROM discord_lookup_ticket_channels
            WHERE ticket_id IN (${placeholders})
            ORDER BY ticket_id, position
        `).all(...tickets.map(ticket => ticket.id));
        for (const channel of channelRows) {
            const ticket = ticketMap.get(channel.ticket_id);
            if (ticket) ticket.channel_names.push(channel.channel_name);
        }
    }

    return {
        ...lookup,
        servers,
        cheatFound,
        cheatDetails,
        tickets
    };
}

function removeUploadedFiles(files = []) {
    for (const file of files) {
        try { fs.rmSync(file.path, { force: true }); } catch (_) {}
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// All /api/* routes require auth + approved
// ─────────────────────────────────────────────────────────────────────────────
router.use(requireAuth, requireApproved);

// ─────────────────────────────────────────────────────────────────────────────
// Small per-request DB context
//
// Avoids repeatedly calculating permissions/server access during one request.
// This is NOT a global cache, so permission changes take effect immediately
// on the next request.
// ─────────────────────────────────────────────────────────────────────────────

function getRequestContext(req) {
    if (req._dbContext) return req._dbContext;

    const db = req.db;
    

    const permissions = getUserPermissions(db, req.user.id);
    const permissionSet = new Set(permissions);

    const serverAccess = getUserServerAccess(db, req.user.id);

    req._dbContext = {
        db,
        permissions,
        permissionSet,
        serverAccess
    };

    return req._dbContext;
}

// A non-master admin must not be able to use role management to grant
// capabilities or server visibility that the admin does not already have.
// Otherwise manage_users/manage_roles becomes an indirect privilege-escalation
// path through another user's role.
function validateRoleGrant(req, roleId) {
    if (req.user?.is_master_admin || roleId === null || roleId === undefined) return null;

    const { db, permissions, serverAccess } = getRequestContext(req);
    const rolePermissions = db.prepare(`
        SELECT p.name
        FROM permissions p
        JOIN role_permissions rp ON rp.permission_id = p.id
        WHERE rp.role_id = ?
    `).all(roleId).map(row => row.name);

    const backendOnlyPermission = rolePermissions.find(isBackendOnlyPermission);
    if (backendOnlyPermission) {
        return 'Cannot grant a role with a backend-only permission';
    }

    const actorPermissions = new Set(permissions);
    const forbiddenPermission = rolePermissions.find(name => !actorPermissions.has(name));
    if (forbiddenPermission) {
        return `Cannot grant role permission: ${forbiddenPermission}`;
    }

    if (serverAccess !== null) {
        const allowedServers = new Set(serverAccess);
        const roleServers = db.prepare(`
            SELECT server_id
            FROM role_server_access
            WHERE role_id = ?
        `).all(roleId).map(row => row.server_id);
        if (roleServers.some(serverId => !allowedServers.has(serverId))) {
            return 'Cannot grant a role with server access outside your own scope';
        }
    }

    return null;
}

function validateRolePermissionsUpdate(req, permissionNames) {
    if (req.user?.is_master_admin) return null;
    const backendOnlyPermission = permissionNames.find(isBackendOnlyPermission);
    if (backendOnlyPermission) {
        return 'Only a master admin can grant backend-only permissions';
    }
    const { permissions } = getRequestContext(req);
    const actorPermissions = new Set(permissions);
    const forbiddenPermission = permissionNames.find(name => !actorPermissions.has(name));
    return forbiddenPermission
        ? `Cannot grant role permission: ${forbiddenPermission}`
        : null;
}

function validateRoleServersUpdate(req, serverIds) {
    if (req.user?.is_master_admin) return null;
    const { serverAccess } = getRequestContext(req);
    if (serverAccess === null) return null;
    const allowedServers = new Set(serverAccess);
    return serverIds.some(serverId => !allowedServers.has(serverId))
        ? 'Cannot grant server access outside your own scope'
        : null;
}

// ─────────────────────────────────────────────────────────────────────────────
// Server WHERE helper
//
// Returns:
//   sql    → SQL fragment
//   params → parameters
//
// Example:
//
//   buildServerFilter(['server1', 'server2'])
//
// becomes:
//
//   {
//      sql: 'server_id IN (?, ?)',
//      params: ['server1', 'server2']
//   }
// ─────────────────────────────────────────────────────────────────────────────

function buildServerFilter(access, column = 'server_id') {
    // SQL parameters cannot represent identifiers. Keep this helper closed to
    // known internal column names so a future caller cannot inject a column or
    // SQL expression through the identifier position.
    if (!['server_id'].includes(column)) {
        throw new Error('Invalid server filter column');
    }

    if (access === null) {
        return {
            sql: '',
            params: []
        };
    }

    if (!access.length) {
        return {
            sql: '1 = 0',
            params: []
        };
    }

    return {
        sql: `${column} IN (${access.map(() => '?').join(',')})`,
        params: access
    };
}

// ─────────────────────────────────────────────────────────────────────────────
// Identifier helpers
// ─────────────────────────────────────────────────────────────────────────────

const SEARCH_FIELDS = [
    'discord_id',
    'steam',
    'license',
    'license2',
    'xbl',
    'live_id',
    'ip',
    'player_name'
];

const IDENTIFIER_FIELDS = [
    'discord_id',
    'steam',
    'license',
    'license2',
    'xbl',
    'live_id',
    'ip'
];

const SI_FIELDS = [
    'steam',
    'license',
    'xbl',
    'live_id',
    'ip'
];

const SI_IDENTS = [
    'steam',
    'license',
    'license2',
    'xbl',
    'live_id',
    'ip'
];

const SI_ALL = [
    'steam',
    'license',
    'license2',
    'xbl',
    'live_id',
    'ip',
    'player_name'
];

function normalizeQ(type, value) {
    if (type === 'ip') {
        return normalizeIp(value) || value;
    }

    const prefixes = {
        steam: 'steam:',
        license: 'license:',
        license2: 'license2:',
        ip: 'ip:'
    };

    const pfx = prefixes[type];

    if (pfx && !value.toLowerCase().startsWith(pfx)) {
        return pfx + value;
    }

    return value;
}

function isValidIdentifier(value) {
    if (!value) return false;

    const s = String(value).trim().toLowerCase();

    if (!s || s === 'n/a' || s === 'none' || s === 'null') {
        return false;
    }

    if (/^[a-z0-9_]+:(n\/a|none|null)$/.test(s)) {
        return false;
    }

    return true;
}

function uniq(arr, field) {
    return [
        ...new Set(
            arr
                .map(e => e[field])
                .filter(Boolean)
        )
    ];
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/me
// ─────────────────────────────────────────────────────────────────────────────

router.get('/me', (req, res) => {
    const { db } = getRequestContext(req);
    const u = req.user;

    const role = u.role_id
        ? db.prepare(`
            SELECT id, name, color
            FROM roles
            WHERE id = ?
        `).get(u.role_id)
        : null;

    const perms = getPublicUserPermissions(db, u.id);

    res.json({
        id: u.id,
        discordId: u.discord_id,
        username: u.username,
        avatar: u.avatar,
        status: u.status,
        isMasterAdmin: !!u.is_master_admin,
        role,
        permissions: perms
    });
});

// ─────────────────────────────────────────────────────────────────────────────
// Evidence
// ─────────────────────────────────────────────────────────────────────────────

function evidenceUploadMiddleware(req, res, next) {
    evidenceUpload.array('evidence', 10)(req, res, err => {
        if (!err) return next();
        removeUploadedFiles(req.files || []);
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
            return res.status(413).json({ error: 'Each image must be 8 MB or smaller.' });
        }
        return res.status(400).json({ error: err.message || 'Invalid evidence upload.' });
    });
}

router.get('/evidence', requirePermission('view_evidence'), (req, res) => {
    const { db } = getRequestContext(req);
    const discordId = safeEvidenceId(req.query.discord_id);
    if (!discordId && !req.user.is_master_admin) {
        return res.status(400).json({ error: 'A valid Discord ID is required.' });
    }

    const rows = discordId
        ? evidenceRowsQuery(db, 'WHERE e.discord_id = ?', [discordId], 2000)
        : evidenceRowsQuery(db, '', [], 5000);
    res.json(evidenceGroups(rows));
});

router.get('/evidence/:id/file', requirePermission('view_evidence'), (req, res) => {
    const { db } = getRequestContext(req);
    const id = Number.parseInt(req.params.id, 10);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid evidence id.' });
    const row = db.prepare(`SELECT stored_name, mime_type FROM evidence WHERE id = ?`).get(id);
    if (!row) return res.status(404).json({ error: 'Evidence not found.' });

    const filePath = path.join(EVIDENCE_ROOT, row.stored_name);
    if (!filePath.startsWith(`${EVIDENCE_ROOT}${path.sep}`) || !fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'Evidence file not found.' });
    }
    res.set({
        'Content-Type': row.mime_type,
        'Content-Disposition': 'inline',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'private, no-store'
    });
    res.sendFile(filePath);
});

router.post('/evidence', requirePermission('view_evidence'), evidenceUploadMiddleware, (req, res) => {
    const { db } = getRequestContext(req);
    const discordId = safeEvidenceId(req.body.discord_id);
    const reason = String(req.body.reason || '').trim();
    const files = Array.isArray(req.files) ? req.files : [];
    if (!discordId || !reason || reason.length > 2000) {
        removeUploadedFiles(files);
        return res.status(400).json({ error: 'Discord ID and a reason are required. Reason must be 2,000 characters or fewer.' });
    }

    const moved = [];
    try {
        fs.mkdirSync(EVIDENCE_ROOT, { recursive: true });
        const evidenceId = crypto.randomBytes(16).toString('hex');
        const evidenceDirectory = path.join(EVIDENCE_ROOT, discordId, evidenceId, 'images');
        fs.mkdirSync(evidenceDirectory, { recursive: true });
        const insert = db.prepare(`
            INSERT INTO evidence
                (evidence_id, discord_id, reason, original_name, stored_name, mime_type, size_bytes, uploaded_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `);
        const transaction = db.transaction(() => {
            for (const file of files) {
                const mime = inspectImageHeader(file.path);
                if (!mime || mime !== file.mimetype || file.size > EVIDENCE_MAX_BYTES) {
                    throw new Error('Every upload must be a real PNG or JPEG image no larger than 8 MB.');
                }
                const extension = mime === 'image/png' ? '.png' : '.jpg';
                const storedName = path.join(discordId, evidenceId, 'images', `${crypto.randomBytes(24).toString('hex')}${extension}`);
                const finalPath = path.join(EVIDENCE_ROOT, storedName);
                fs.renameSync(file.path, finalPath);
                moved.push(finalPath);
                insert.run(
                    evidenceId,
                    discordId,
                    reason,
                    path.basename(String(file.originalname || 'image').slice(0, 255)),
                    storedName,
                    mime,
                    file.size,
                    req.user.id
                );
            }
        });
        transaction();
        auditLog(db, req.user.id, 'create_evidence', `evidence:${evidenceId}`, { discord_id: discordId, count: files.length, reason }, req.ip);
        const rows = evidenceRowsQuery(db, 'WHERE e.evidence_id = ?', [evidenceId], 20);
        res.status(201).json(evidenceGroups(rows)[0] || null);
    } catch (err) {
        removeUploadedFiles(files);
        removeUploadedFiles(moved.map(filePath => ({ path: filePath })));
        console.error('[Evidence] upload failed:', err);
        return res.status(400).json({ error: err.message || 'Evidence upload failed.' });
    }
});

router.patch('/dev/evidence/:id', requireMasterAdmin, (req, res) => {
    const { db } = getRequestContext(req);
    const evidenceId = String(req.params.id || '').trim();
    const reason = String(req.body.reason || '').trim();
    if (!/^[a-zA-Z0-9-]{4,64}$/.test(evidenceId) || !reason || reason.length > 2000) {
        return res.status(400).json({ error: 'Valid evidence id and reason are required.' });
    }
    const result = db.prepare(`UPDATE evidence SET reason = ?, updated_at = datetime('now') WHERE evidence_id = ?`).run(reason, evidenceId);
    if (!result.changes) return res.status(404).json({ error: 'Evidence not found.' });
    auditLog(db, req.user.id, 'update_evidence', `evidence:${evidenceId}`, { reason }, req.ip);
    res.json(evidenceGroups(evidenceRowsQuery(db, 'WHERE e.evidence_id = ?', [evidenceId], 20))[0]);
});

router.delete('/dev/evidence/:id', requireMasterAdmin, (req, res) => {
    const { db } = getRequestContext(req);
    const evidenceId = String(req.params.id || '').trim();
    if (!/^[a-zA-Z0-9-]{4,64}$/.test(evidenceId)) return res.status(400).json({ error: 'Invalid evidence id.' });
    const rows = evidenceRowsQuery(db, 'WHERE e.evidence_id = ?', [evidenceId], 20);
    if (!rows.length) return res.status(404).json({ error: 'Evidence not found.' });
    db.prepare(`DELETE FROM evidence WHERE evidence_id = ?`).run(evidenceId);
    for (const row of rows) {
        const filePath = path.join(EVIDENCE_ROOT, row.stored_name);
        if (filePath.startsWith(`${EVIDENCE_ROOT}${path.sep}`)) {
            try { fs.rmSync(filePath, { force: true }); } catch (_) {}
        }
    }
    auditLog(db, req.user.id, 'delete_evidence', `evidence:${evidenceId}`, {
        discord_id: rows[0].discord_id,
        reason: rows[0].reason,
        uploaded_by: rows[0].uploaded_by,
        created_at: rows[0].created_at
    }, req.ip);
    res.json({ ok: true });
});

router.get('/dev/evidence', requireMasterAdmin, (req, res) => {
    const { db } = getRequestContext(req);
    const rows = evidenceRowsQuery(db, '', [], 5000);
    res.json(evidenceGroups(rows));
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/servers
// ─────────────────────────────────────────────────────────────────────────────

router.get('/servers', (req, res) => {
    const { db, serverAccess: access } = getRequestContext(req);

    if (access !== null && access.length === 0) {
        return res.json([]);
    }

    let rows;

    if (access === null) {
        rows = db.prepare(`
            SELECT
                server_id,
                server_name,
                channel_join_id
            FROM servers
            ORDER BY server_name
        `).all();
    } else {
        rows = db.prepare(`
            SELECT
                server_id,
                server_name,
                channel_join_id
            FROM servers
            WHERE server_id IN (${access.map(() => '?').join(',')})
            ORDER BY server_name
        `).all(...access);
    }

    res.json(rows);
});


// ══════════════════════════════════════════════════════════════════════════════
// DASHBOARD STATS CACHE
// ══════════════════════════════════════════════════════════════════════════════
//
// The player_logs table can contain millions of rows.
// Never calculate expensive dashboard statistics for every HTTP request.
//
// Instead:
//   - Calculate in background
//   - Save result to dashboard_stats_cache
//   - /api/stats reads the cached result
//
// Cache refresh schedule: once at first initialization, then 23:59 Riyadh time
// ══════════════════════════════════════════════════════════════════════════════

let dashboardStatsRefreshing = false;

function getDashboardServers(mainDb, access = null) {
    return (access === null
        ? mainDb.prepare(`SELECT server_id, server_name FROM servers WHERE server_id IS NOT NULL`).all()
        : mainDb.prepare(`SELECT server_id, server_name FROM servers WHERE server_id IN (${access.map(() => '?').join(',')})`).all(...access)
    ).map(row => ({ server_id: String(row.server_id), server_name: row.server_name || null }));
}

// Dashboard data lives in one SQLite database per server. Do not read the old
// central player_logs table here: after the shard migration it is intentionally
// empty, which previously made the dashboard show zero despite populated logs.
function collectShardDashboardStats(mainDb, access = null) {
    const servers = getDashboardServers(mainDb, access);

    const manager = getLogShardManager(mainDb);
    const typeTotals = new Map();
    const activityTotals = new Map();
    const recentLogs = [];
    let totalLogs = 0;
    let uniquePlayers = 0;
    let todayLogs = 0;
    const logsByServer = [];

    for (const server of servers) {
        try {
            const shard = manager.getServerLogDb(server.server_id);
            const counts = shard.prepare(`
                SELECT
                    COUNT(*) AS total,
                    ${access === null ? '0' : "COUNT(DISTINCT NULLIF(discord_id, ''))"} AS unique_players,
                    SUM(CASE
                        WHEN saved_at >= datetime('now', '+3 hours', 'start of day', '-3 hours')
                         AND saved_at < datetime('now', '+3 hours', 'start of day', '+21 hours')
                        THEN 1 ELSE 0
                    END) AS today_logs,
                    MAX(logged_at) AS last_log,
                    MAX(server_name) AS embedded_server_name
                FROM player_logs
            `).get();
            const total = Number(counts?.total) || 0;
            totalLogs += total;
            // This is summed per shard. A player who appears on two servers
            // can be counted twice, but it avoids loading millions of Discord
            // IDs into Node during the scheduled refresh.
            uniquePlayers += Number(counts?.unique_players) || 0;
            todayLogs += Number(counts?.today_logs) || 0;
            if (total) logsByServer.push({
                server_id: server.server_id,
                server_name: server.server_name || counts.embedded_server_name || server.server_id,
                total,
                last_log: counts.last_log || null
            });

            for (const row of shard.prepare(`
                SELECT COALESCE(log_type, 'unknown') AS log_type, COUNT(*) AS total
                FROM player_logs
                GROUP BY COALESCE(log_type, 'unknown')
            `).all()) {
                typeTotals.set(row.log_type, (typeTotals.get(row.log_type) || 0) + (Number(row.total) || 0));
            }
            for (const row of shard.prepare(`
                SELECT date(saved_at, '+3 hours') AS day, COUNT(*) AS total
                FROM player_logs
                WHERE saved_at >= datetime('now', '-7 days')
                GROUP BY date(saved_at, '+3 hours')
            `).all()) {
                if (row.day) activityTotals.set(row.day, (activityTotals.get(row.day) || 0) + (Number(row.total) || 0));
            }
            recentLogs.push(...shard.prepare(`
                SELECT server_name, player_name, discord_id, steam, ip, log_type, logged_at, saved_at, id
                FROM player_logs
                ORDER BY id DESC
                LIMIT 10
            `).all().map(row => ({ ...row, server_name: row.server_name || server.server_name || server.server_id })));
        } catch (err) {
            console.error(`[Stats] Shard ${server.server_id} could not be read:`, err.message);
        }
    }

    // The canonical players table is maintained outside the per-server logs
    // and provides an exact global unique-player count without a costly
    // DISTINCT scan of every shard during the nightly refresh.
    if (access === null) {
        try {
            uniquePlayers = Number(mainDb.prepare(`SELECT COUNT(*) AS c FROM players`).get()?.c) || 0;
        } catch (_) {
            // Older deployments without the canonical table retain the safe
            // shard-derived value instead of failing the entire refresh.
        }
    }

    return {
        totalLogs,
        uniquePlayers,
        totalServers: servers.length,
        todayLogs,
        logsByServer: logsByServer.sort((a, b) => b.total - a.total).slice(0, 20),
        logsByType: [...typeTotals.entries()].map(([log_type, total]) => ({ log_type, total })).sort((a, b) => b.total - a.total),
        activityByDay: [...activityTotals.entries()].map(([day, total]) => ({ day, total })).sort((a, b) => String(a.day).localeCompare(String(b.day))),
        recentLogs: recentLogs.sort((a, b) => String(b.saved_at || b.logged_at || '').localeCompare(String(a.saved_at || a.logged_at || '')) || Number(b.id || 0) - Number(a.id || 0)).slice(0, 10)
    };
}

function collectShardRecentLogs(mainDb, access = null) {
    const manager = getLogShardManager(mainDb);
    const rows = [];
    for (const server of getDashboardServers(mainDb, access)) {
        try {
            const shard = manager.getServerLogDb(server.server_id);
            rows.push(...shard.prepare(`
                SELECT server_name, player_name, discord_id, steam, ip, log_type, logged_at, saved_at, id
                FROM player_logs
                ORDER BY id DESC
                LIMIT 10
            `).all().map(row => ({ ...row, server_name: row.server_name || server.server_name || server.server_id })));
        } catch (err) {
            console.error(`[Stats] Shard ${server.server_id} recent-log read failed:`, err.message);
        }
    }
    return rows.sort((a, b) => String(b.saved_at || b.logged_at || '').localeCompare(String(a.saved_at || a.logged_at || '')) || Number(b.id || 0) - Number(a.id || 0)).slice(0, 10);
}

function refreshDashboardStats(db) {
    if (dashboardStatsRefreshing) {
        return;
    }

    dashboardStatsRefreshing = true;

    try {
        console.log('[Stats] Refreshing dashboard statistics...');
        // Existing installations can have the table but no singleton row
        // (for example after a manual cache cleanup). Recreate it before the
        // shard scan so the first refresh always has somewhere to write.
        db.prepare(`INSERT OR IGNORE INTO dashboard_stats_cache (id) VALUES (1)`).run();

        const shardStats = collectShardDashboardStats(db);
        const {
            totalLogs,
            uniquePlayers,
            totalServers,
            todayLogs,
            logsByServer,
            logsByType,
            activityByDay
        } = shardStats;

        const securityByDay = db.prepare(`
            SELECT
                date(created_at, '+3 hours') AS day,
                SUM(CASE WHEN event IN ('abuse_warning_1_issued', 'abuse_warning_2_issued') THEN 1 ELSE 0 END) AS warnings,
                SUM(CASE WHEN event = 'account_restricted_for_abuse' THEN 1 ELSE 0 END) AS restrictions,
                SUM(CASE WHEN event IN ('account_blocked_for_abuse', 'account_blocked_after_restriction_repeat') THEN 1 ELSE 0 END) AS account_blocks,
                SUM(CASE WHEN event IN (
                    'ip_blocked_for_api_probe',
                    'unauthenticated_api_probe_blocked',
                    'unauthorized_api_permission_probe_blocked',
                    'unauthorized_master_api_probe_blocked',
                    'unknown_api_route_blocked'
                ) THEN 1 ELSE 0 END) AS ip_blocks
            FROM security_log
            WHERE created_at >= datetime('now', '-7 days')
            GROUP BY date(created_at, '+3 hours')
            ORDER BY day ASC
        `).all();


        // ── Save cache ───────────────────────────────────────────────────────

        const hasDevOverride = db.prepare(`
            SELECT dev_logs_by_server_override
            FROM dashboard_stats_cache
            WHERE id = 1
        `).get()?.dev_logs_by_server_override;

        if (hasDevOverride) {
            db.prepare(`
                UPDATE dashboard_stats_cache
                SET
                    total_logs = ?,
                    unique_players = ?,
                    total_servers = ?,
                    today_logs = ?,
                    logs_by_type = ?,
                    activity_by_day = ?,
                    security_by_day = ?,
                    updated_at = datetime('now'),
                    initialized_at = COALESCE(initialized_at, datetime('now'))
                WHERE id = 1
            `).run(
                totalLogs,
                uniquePlayers,
                totalServers,
                todayLogs,
                JSON.stringify(logsByType),
                JSON.stringify(activityByDay),
                JSON.stringify(securityByDay)
            );
        } else {
            db.prepare(`
                UPDATE dashboard_stats_cache
                SET
                    total_logs = ?,
                    unique_players = ?,
                    total_servers = ?,
                    today_logs = ?,
                    logs_by_server = ?,
                    logs_by_type = ?,
                    activity_by_day = ?,
                    security_by_day = ?,
                    updated_at = datetime('now'),
                    initialized_at = COALESCE(initialized_at, datetime('now'))
                WHERE id = 1
            `).run(
                totalLogs,
                uniquePlayers,
                totalServers,
                todayLogs,
                JSON.stringify(logsByServer),
                JSON.stringify(logsByType),
                JSON.stringify(activityByDay),
                JSON.stringify(securityByDay)
            );
        }


        console.log(
            `[Stats] Cache refreshed: ${totalLogs.toLocaleString()} logs`
        );

    } catch (err) {

        console.error(
            '[Stats] Failed to refresh dashboard statistics:',
            err
        );

    } finally {
        dashboardStatsRefreshing = false;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/stats
// ─────────────────────────────────────────────────────────────────────────────
//
// Optimized for the 4.2M+ player_logs table.
//
// Important:
//   - No SELECT *
//   - Recent logs use id DESC
//   - Server filters are parameterized
//   - Aggregations remain in SQLite
//   - Result sets are deliberately small
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/stats',
    requirePermission('view_dashboard'),
    (req, res) => {

        const { db, serverAccess: access } =
            getRequestContext(req);

        // ─────────────────────────────────────────────────────────────────────
        // No server access
        // ─────────────────────────────────────────────────────────────────────

        if (
            access !== null &&
            access.length === 0
        ) {
            return res.json({
                totalLogs: 0,
                uniquePlayers: 0,
                totalServers: 0,
                todayLogs: 0,
                logsByServer: [],
                recentLogs: [],
                logsByType: [],
                activityByDay: [],
                securityByDay: [],
                cacheUpdatedAt: null
            });
        }


        // ─────────────────────────────────────────────────────────────────────
        // Read tiny cache row
        // ─────────────────────────────────────────────────────────────────────

        const cache = db.prepare(`
            SELECT
                total_logs,
                unique_players,
                total_servers,
                today_logs,
                logs_by_server,
                logs_by_type,
                activity_by_day,
                security_by_day,
                updated_at
            FROM dashboard_stats_cache
            WHERE id = 1
        `).get();


        if (!cache) {
            return res.json({
                totalLogs: 0,
                uniquePlayers: 0,
                totalServers: 0,
                todayLogs: 0,
                logsByServer: [],
                recentLogs: [],
                logsByType: [],
                activityByDay: [],
                securityByDay: [],
                cacheUpdatedAt: null
            });
        }


        // Recent records and any restricted-server view come directly from the
        // server shards. The central player_logs table is migration-only.
        const shardStats = access === null ? null : collectShardDashboardStats(db, access);
        const recentLogs = collectShardRecentLogs(db, access);

        let logsByServer =
            JSON.parse(cache.logs_by_server || '[]');

        let logsByType =
            JSON.parse(cache.logs_by_type || '[]');

        let activityByDay = JSON.parse(cache.activity_by_day || '[]');
        const securityByDay = req.user.is_master_admin
            ? JSON.parse(cache.security_by_day || '[]')
            : [];


        // ─────────────────────────────────────────────────────────────────────
        // IMPORTANT:
        //
        // Master admins / users with all-server access can use global cache.
        //
        // Restricted users need filtered statistics.
        // For those users, calculate only their allowed servers.
        // ─────────────────────────────────────────────────────────────────────

        let totalLogs =
            cache.total_logs;

        let uniquePlayers =
            cache.unique_players;

        let totalServers =
            cache.total_servers;

        let todayLogs =
            cache.today_logs;


        if (access !== null) {
            totalLogs = shardStats.totalLogs;
            uniquePlayers = shardStats.uniquePlayers;
            totalServers = shardStats.totalServers;
            todayLogs = shardStats.todayLogs;
            logsByServer = shardStats.logsByServer;
            logsByType = shardStats.logsByType;
            activityByDay = shardStats.activityByDay;
        }


        // ─────────────────────────────────────────────────────────────────────
        // Response
        // ─────────────────────────────────────────────────────────────────────

        res.json({
            totalLogs,
            uniquePlayers,
            totalServers,
            todayLogs,
            logsByServer,
            recentLogs,
            logsByType,
            activityByDay,
            securityByDay,
            cacheUpdatedAt: cache.updated_at
        });
    }
);


let dashboardStatsTimer = null;

function millisecondsUntilRiyadhRefresh(now = new Date()) {
    // Riyadh is UTC+3 year-round, so this cannot drift at daylight-saving
    // transitions. Schedule exactly for 23:59 local website time.
    const riyadhOffsetMs = 3 * 60 * 60 * 1000;
    const riyadh = new Date(now.getTime() + riyadhOffsetMs);
    let targetUtcMs = Date.UTC(
        riyadh.getUTCFullYear(),
        riyadh.getUTCMonth(),
        riyadh.getUTCDate(),
        23, 59, 0
    ) - riyadhOffsetMs;
    if (targetUtcMs <= now.getTime()) targetUtcMs += 24 * 60 * 60 * 1000;
    return targetUtcMs - now.getTime();
}

function scheduleDashboardStatsRefresh(db) {
    dashboardStatsTimer = setTimeout(() => {
        refreshDashboardStats(db);
        scheduleDashboardStatsRefresh(db);
    }, Math.max(1_000, millisecondsUntilRiyadhRefresh()));
    dashboardStatsTimer.unref?.();
}

function startDashboardStatsCache(db) {
    if (dashboardStatsTimer) {
        return;
    }

    const cache = db.prepare(`SELECT initialized_at, total_logs FROM dashboard_stats_cache WHERE id = 1`).get();
    // An uninitialized cache is populated once after startup. It is then only
    // recalculated at 23:59 Riyadh, avoiding repeated heavy scans. A prior
    // version read the retired central table and could have cached zero, so
    // recover that one stale state when populated shards are detected.
    const hasShardLogs = Number(cache?.total_logs || 0) === 0 && collectShardRecentLogs(db).length > 0;
    if (!cache?.initialized_at || hasShardLogs) setImmediate(() => refreshDashboardStats(db));
    scheduleDashboardStatsRefresh(db);

    console.log(
        '[Stats] Dashboard statistics cache scheduled for 23:59 Asia/Riyadh'
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// DEV PANEL — dashboard_stats_cache / logs_by_server
// Master-admin only. This is intentionally separate from normal admin roles.
// ─────────────────────────────────────────────────────────────────────────────

function readLogsByServerCache(db) {
    const row = db.prepare(`
        SELECT
            id,
            total_logs,
            unique_players,
            total_servers,
            today_logs,
            logs_by_server,
            logs_by_type,
            dev_logs_by_server_override,
            updated_at
        FROM dashboard_stats_cache
        WHERE id = 1
    `).get();

    if (!row) return null;

    let logsByServer;
    let logsByType;

    try {
        logsByServer = JSON.parse(row.logs_by_server || '[]');
        logsByType = JSON.parse(row.logs_by_type || '[]');
    } catch (_) {
        throw new Error('dashboard_stats_cache contains invalid JSON');
    }

    if (!Array.isArray(logsByServer) || !Array.isArray(logsByType)) {
        throw new Error('dashboard_stats_cache JSON fields must be arrays');
    }

    return {
        ...row,
        logs_by_server: logsByServer,
        logs_by_type: logsByType,
        dev_logs_by_server_override: !!row.dev_logs_by_server_override
    };
}

function normalizeDevServerEntry(body, existing = {}) {
    const serverId = String(
        body.server_id ?? existing.server_id ?? ''
    ).trim();

    if (!serverId || serverId.length > 200) {
        throw new Error('server_id is required and must be <= 200 characters');
    }

    const serverNameValue = body.server_name ?? existing.server_name ?? null;
    const serverName = serverNameValue === null
        ? null
        : String(serverNameValue).trim();

    if (serverName && serverName.length > 200) {
        throw new Error('server_name must be <= 200 characters');
    }

    const totalValue = body.total ?? existing.total ?? 0;
    const total = Number(totalValue);

    if (!Number.isSafeInteger(total) || total < 0) {
        throw new Error('total must be a non-negative integer');
    }

    const lastLogValue = body.last_log ?? existing.last_log ?? null;
    const lastLog = lastLogValue === null
        ? null
        : String(lastLogValue).trim();

    if (lastLog && lastLog.length > 100) {
        throw new Error('last_log must be <= 100 characters');
    }

    return {
        server_id: serverId,
        server_name: serverName || null,
        total,
        last_log: lastLog || null
    };
}

function updateLogsByServerCache(db, updater) {
    const transaction = db.transaction(() => {
        const cache = readLogsByServerCache(db);
        if (!cache) throw new Error('dashboard_stats_cache row not found');

        const next = updater(cache.logs_by_server);

        db.prepare(`
            UPDATE dashboard_stats_cache
            SET
                logs_by_server = ?,
                dev_logs_by_server_override = 1,
                updated_at = datetime('now')
            WHERE id = 1
        `).run(JSON.stringify(next));

        return next;
    });

    return transaction();
}

router.get(
    '/dev/dashboard-stats-cache',
    requireMasterAdmin,
    (req, res) => {
        res.json(readLogsByServerCache(req.db));
    }
);

router.post(
    '/dev/dashboard-stats-cache/logs-by-server/reset',
    requireMasterAdmin,
    (req, res) => {
        req.db.prepare(`
            UPDATE dashboard_stats_cache
            SET
                dev_logs_by_server_override = 0,
                updated_at = datetime('now')
            WHERE id = 1
        `).run();

        auditLog(req.db, req.user.id, 'dev_reset_logs_by_server', 'dashboard_stats_cache', null, req.ip);
        res.json({ ok: true });
    }
);

router.post(
    '/dev/dashboard-stats-cache/logs-by-server',
    requireMasterAdmin,
    (req, res) => {
        try {
            const entry = normalizeDevServerEntry(req.body || {});
            updateLogsByServerCache(req.db, rows => {
                if (rows.some(row => String(row.server_id) === entry.server_id)) {
                    throw new Error('server_id already exists');
                }
                return [...rows, entry];
            });

            auditLog(req.db, req.user.id, 'dev_create_logs_by_server', `server:${entry.server_id}`, entry, req.ip);
            res.status(201).json(entry);
        } catch (err) {
            const status = /already exists|required|must be|non-negative|not found|invalid JSON/i.test(err.message)
                ? 400
                : 500;
            res.status(status).json({ error: err.message });
        }
    }
);

router.patch(
    '/dev/dashboard-stats-cache/logs-by-server/:serverId',
    requireMasterAdmin,
    (req, res) => {
        try {
            const targetId = String(req.params.serverId);
            let updated;

            updateLogsByServerCache(req.db, rows => {
                const index = rows.findIndex(row => String(row.server_id) === targetId);
                if (index < 0) throw new Error('server entry not found');

                updated = normalizeDevServerEntry(req.body || {}, rows[index]);

                if (updated.server_id !== targetId && rows.some((row, i) => i !== index && String(row.server_id) === updated.server_id)) {
                    throw new Error('server_id already exists');
                }

                const next = [...rows];
                next[index] = updated;
                return next;
            });

            auditLog(req.db, req.user.id, 'dev_update_logs_by_server', `server:${targetId}`, updated, req.ip);
            res.json(updated);
        } catch (err) {
            const status = /already exists|not found|required|must be|non-negative|invalid JSON/i.test(err.message)
                ? 400
                : 500;
            res.status(status).json({ error: err.message });
        }
    }
);

router.delete(
    '/dev/dashboard-stats-cache/logs-by-server/:serverId',
    requireMasterAdmin,
    (req, res) => {
        try {
            const targetId = String(req.params.serverId);
            let removed;

            updateLogsByServerCache(req.db, rows => {
                removed = rows.find(row => String(row.server_id) === targetId);
                if (!removed) throw new Error('server entry not found');
                return rows.filter(row => String(row.server_id) !== targetId);
            });

            auditLog(req.db, req.user.id, 'dev_delete_logs_by_server', `server:${targetId}`, removed, req.ip);
            res.json({ ok: true });
        } catch (err) {
            const status = /not found|invalid JSON/i.test(err.message) ? 400 : 500;
            res.status(status).json({ error: err.message });
        }
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// MASTER ADMIN — Audit log
//
// Audit logs contain administrative/security activity and are intentionally
// restricted to master admins only. Normal role permissions never grant access.
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/audit-log',
    requireMasterAdmin,
    (req, res) => {
        const { db } = getRequestContext(req);

        const limit = Math.min(
            Math.max(
                Number.parseInt(
                    req.query.limit,
                    10
                ) || 50,
                1
            ),
            200
        );

        const offset = Math.max(
            Number.parseInt(
                req.query.offset,
                10
            ) || 0,
            0
        );

        const action =
            String(
                req.query.action || ''
            ).trim();

        const userId =
            String(
                req.query.user_id || ''
            ).trim();

        const search =
            String(
                req.query.search || ''
            ).trim();

        const from =
            String(
                req.query.from || ''
            ).trim();

        const to =
            String(
                req.query.to || ''
            ).trim();

        const where = [];
        const params = [];

        // ── Action filter ────────────────────────────────────────────────────
        if (action) {
            where.push(
                'a.action = ?'
            );

            params.push(action);
        }

        // ── User ID filter ───────────────────────────────────────────────────
        if (
            userId &&
            /^\d+$/.test(userId)
        ) {
            where.push(
                'a.user_id = ?'
            );

            params.push(
                Number(userId)
            );
        }

        // ── General search ───────────────────────────────────────────────────
        //
        // Searches:
        //   action
        //   target
        //   details
        //   IP
        //   username
        //   Discord ID
        //
        if (search) {
            where.push(`
                (
                    a.action LIKE ?
                    OR COALESCE(a.target, '') LIKE ?
                    OR COALESCE(a.details, '') LIKE ?
                    OR COALESCE(a.ip_addr, '') LIKE ?
                    OR COALESCE(u.username, '') LIKE ?
                    OR COALESCE(u.discord_id, '') LIKE ?
                )
            `);

            const q =
                `%${search}%`;

            params.push(
                q,
                q,
                q,
                q,
                q,
                q
            );
        }

        // ── From date ────────────────────────────────────────────────────────
        if (
            /^\d{4}-\d{2}-\d{2}$/.test(
                from
            )
        ) {
            where.push(
                'a.created_at >= ?'
            );

            params.push(
                `${from} 00:00:00`
            );
        }

        // ── To date ──────────────────────────────────────────────────────────
        if (
            /^\d{4}-\d{2}-\d{2}$/.test(
                to
            )
        ) {
            where.push(
                'a.created_at <= ?'
            );

            params.push(
                `${to} 23:59:59`
            );
        }

        const whereSql =
            where.length
                ? `WHERE ${where.join(
                    ' AND '
                )}`
                : '';

        // ── Total count ─────────────────────────────────────────────────────
        const total =
            db.prepare(`
                SELECT COUNT(*) AS count
                FROM audit_log a
                LEFT JOIN web_users u
                    ON u.id = a.user_id
                ${whereSql}
            `)
            .get(
                ...params
            )
            .count;

        // ── Audit entries ────────────────────────────────────────────────────
        const rows =
            db.prepare(`
                SELECT
                    a.id,
                    a.user_id,

                    COALESCE(
                        u.username,
                        'Deleted User'
                    ) AS username,

                    u.discord_id,
                    u.avatar,

                    a.action,
                    a.target,
                    a.details,
                    a.ip_addr,
                    a.created_at

                FROM audit_log a

                LEFT JOIN web_users u
                    ON u.id = a.user_id

                ${whereSql}

                ORDER BY a.id DESC

                LIMIT ?
                OFFSET ?
            `)
            .all(
                ...params,
                limit,
                offset
            );

        // ── Available action filters ─────────────────────────────────────────
        const actions =
            db.prepare(`
                SELECT DISTINCT action
                FROM audit_log
                WHERE
                    action IS NOT NULL
                    AND action != ''
                ORDER BY action
            `)
            .all()
            .map(
                row => row.action
            );

        res.json({
            rows,
            total,
            limit,
            offset,
            actions
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// MASTER ADMIN — Security log
// ─────────────────────────────────────────────────────────────────────────────
function getSecurityUserView(db, userId) {
    return db.prepare(`
        SELECT
            id, username, discord_id, avatar, status, is_master_admin,
            security_strike_count, security_window_started_at,
            suspended_until, security_blocked_at
        FROM web_users
        WHERE id = ?
    `).get(userId);
}

router.get('/dev/security-log', requireMasterAdmin, (req, res) => {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 250);
    const offset = Math.max(Number.parseInt(req.query.offset, 10) || 0, 0);
    const severity = String(req.query.severity || '').trim();
    const event = String(req.query.event || '').trim();
    const search = String(req.query.search || '').trim().slice(0, 160);
    const allowedSeverities = new Set(['info', 'warning', 'critical']);

    const where = [];
    const params = [];
    if (allowedSeverities.has(severity)) {
        where.push('s.severity = ?');
        params.push(severity);
    }
    if (event) {
        where.push('s.event = ?');
        params.push(event);
    }
    if (search) {
        where.push(`(
            s.event LIKE ?
            OR COALESCE(s.path, '') LIKE ?
            OR COALESCE(s.ip_addr, '') LIKE ?
            OR COALESCE(u.username, '') LIKE ?
            OR COALESCE(u.discord_id, '') LIKE ?
        )`);
        const pattern = `%${search}%`;
        params.push(pattern, pattern, pattern, pattern, pattern);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const total = req.db.prepare(`
        SELECT COUNT(*) AS count
        FROM security_log s
        LEFT JOIN web_users u ON u.id = s.user_id
        ${whereSql}
    `).get(...params).count;

    const rows = req.db.prepare(`
        SELECT
            s.id,
            s.user_id,
            COALESCE(u.username, 'Anonymous or deleted user') AS username,
            u.discord_id,
            u.avatar,
            s.event,
            s.severity,
            s.method,
            s.path,
            s.ip_addr,
            s.details,
            s.created_at
        FROM security_log s
        LEFT JOIN web_users u ON u.id = s.user_id
        ${whereSql}
        ORDER BY s.id DESC
        LIMIT ? OFFSET ?
    `).all(...params, limit, offset);

    const events = req.db.prepare(`
        SELECT DISTINCT event
        FROM security_log
        WHERE event IS NOT NULL AND event != ''
        ORDER BY event
    `).all().map(row => row.event);

    res.json({ rows, total, limit, offset, events });
});

router.get('/dev/security-users/:userId', requireMasterAdmin, (req, res) => {
    const userId = Number(req.params.userId);
    if (!Number.isSafeInteger(userId) || userId < 1) {
        return res.status(400).json({ error: 'Invalid user id.' });
    }

    const user = getSecurityUserView(req.db, userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    res.json({ user });
});

router.post('/dev/security-users/:userId/resolve', requireMasterAdmin, (req, res) => {
    const userId = Number(req.params.userId);
    const action = String(req.body?.action || '').trim();
    const allowedActions = new Set(['clear_warnings', 'unlock_restriction', 'unban', 'clear_all']);
    if (!Number.isSafeInteger(userId) || userId < 1) {
        return res.status(400).json({ error: 'Invalid user id.' });
    }
    if (!allowedActions.has(action)) {
        return res.status(400).json({ error: 'Invalid security recovery action.' });
    }

    const before = getSecurityUserView(req.db, userId);
    if (!before) return res.status(404).json({ error: 'User not found.' });

    const now = new Date().toISOString();
    if (action === 'clear_warnings') {
        req.db.prepare(`
            UPDATE web_users
            SET security_strike_count = 0,
                security_window_started_at = NULL
            WHERE id = ?
        `).run(userId);
    } else if (action === 'unlock_restriction') {
        req.db.prepare(`
            UPDATE web_users
            SET suspended_until = NULL,
                security_strike_count = CASE
                    WHEN COALESCE(security_strike_count, 0) > 2 THEN 2
                    ELSE COALESCE(security_strike_count, 0)
                END
            WHERE id = ?
        `).run(userId);
    } else if (action === 'unban') {
        if (!before.security_blocked_at) {
            return res.status(400).json({ error: 'This account was not blocked by the security guard.' });
        }
        req.db.prepare(`
            UPDATE web_users
            SET status = 'approved',
                security_blocked_at = NULL,
                suspended_until = NULL,
                security_strike_count = 2,
                security_window_started_at = ?
            WHERE id = ?
        `).run(now, userId);
    } else {
        // Keep manual bans intact: only a ban carrying security_blocked_at is
        // owned by this guard and may be cleared through this recovery action.
        req.db.prepare(`
            UPDATE web_users
            SET status = CASE
                    WHEN security_blocked_at IS NOT NULL THEN 'approved'
                    ELSE status
                END,
                security_strike_count = 0,
                security_window_started_at = NULL,
                suspended_until = NULL,
                security_blocked_at = NULL
            WHERE id = ?
        `).run(userId);
    }

    const user = getSecurityUserView(req.db, userId);
    auditLog(req.db, req.user.id, 'dev_security_state_resolved', `user:${userId}`, {
        action,
        before: {
            status: before.status,
            strikes: before.security_strike_count,
            suspended_until: before.suspended_until,
            security_blocked_at: before.security_blocked_at
        }
    }, req.ip);
    securityLog(req, {
        event: 'security_state_resolved_by_master',
        severity: 'info',
        details: { targetUserId: userId, action }
    });
    res.json({ ok: true, user });
});

router.get('/dev/security-ip-blocks', requireMasterAdmin, (req, res) => {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 250);
    const rows = req.db.prepare(`
        SELECT ip_addr, reason, source_event, created_at, last_seen_at
        FROM security_ip_blocks
        ORDER BY created_at DESC
        LIMIT ?
    `).all(limit);
    res.json({ rows, limit });
});

router.post('/dev/security-ip-blocks/unblock', requireMasterAdmin, (req, res) => {
    const ip = normalizeIpAddress(req.body?.ip_addr);
    if (!ip) return res.status(400).json({ error: 'Invalid IP address.' });

    const block = req.db.prepare(`
        SELECT ip_addr, reason, source_event, created_at
        FROM security_ip_blocks
        WHERE ip_addr = ?
    `).get(ip);
    if (!block) return res.status(404).json({ error: 'IP block not found.' });

    req.db.prepare('DELETE FROM security_ip_blocks WHERE ip_addr = ?').run(ip);
    auditLog(req.db, req.user.id, 'dev_security_ip_unblocked', `ip:${ip}`, block, req.ip);
    securityLog(req, {
        event: 'ip_block_removed_by_master',
        severity: 'info',
        details: { ip }
    });
    res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/search?q=&type=&server=
// ─────────────────────────────────────────────────────────────────────────────
//
// Exact identifier searches are index-friendly.
//
// player_name uses an indexed prefix search:
//     name%
//
// Arbitrary substring searching (%name%) is intentionally rejected here
// because it scans every shard and blocks the synchronous SQLite event loop.
// ─────────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/search?q=&type=&server=
//
// Player search + audit logging.
//
// Every valid search is recorded in audit_log, including searches that return
// zero results.
//
// Audit information:
//   action  -> search_players
//   target  -> search:<type>
//   details -> query, type, server, result count
//   ip_addr -> requester IP
// ─────────────────────────────────────────────────────────────────────────────

// ══════════════════════════════════════════════════════════════════════════════
// GET /api/search?q=&type=&server=
//
// Player search using per-server log databases.
//
// Storage:
//
//   /log/
//      ├── SERVER_A/
//      │    └── player_logs.db
//      ├── SERVER_B/
//      │    └── player_logs.db
//      └── ...
//
// IMPORTANT:
//
// The original central player_logs table is NOT deleted.
//
// During migration, getLogShardManager().query() automatically searches:
//   1. The server shard
//   2. The original central player_logs table when that shard is incomplete
//
// This means search remains complete while migration is running.
//
// Audit:
//
//   action -> search_players
//   target -> search:<type>
//
// details contains:
//   query
//   normalizedQuery
//   type
//   server
//   resultGroups
//   resultRows
//   linkedAccounts
//
// ip_addr -> requester IP
// ══════════════════════════════════════════════════════════════════════════════

router.get(
    '/search',
    requirePermission('search_players'),
    searchAbuseGuard,
    (req, res) => {
        const {
            db,
            serverAccess: access,
            permissionSet
        } = getRequestContext(req);

        const shardManager = getLogShardManager(db);

        let {
            q,
            type,
            server
        } = req.query;


        // ─────────────────────────────────────────────────────────────────────
        // Validate parameters
        // ─────────────────────────────────────────────────────────────────────

        if (!q || !type) {
            return res.status(400).json({
                error: 'q and type are required'
            });
        }


        if (!SEARCH_FIELDS.includes(type)) {
            return res.status(400).json({
                error: 'Invalid type'
            });
        }


        const originalQuery =
            String(q).trim();


        if (originalQuery.length < 2) {
            return res.status(400).json({
                error: 'Query too short (min 2 chars)'
            });
        }

        if (type === 'player_name' && originalQuery.length < 3) {
            return res.status(400).json({
                error: 'Player-name query too short (min 3 chars)'
            });
        }


        if (originalQuery.length > 250) {
            return res.status(400).json({
                error: 'Query too long'
            });
        }


        // ─────────────────────────────────────────────────────────────────────
        // Normalize query
        // ─────────────────────────────────────────────────────────────────────

        q = normalizeQ(
            type,
            originalQuery
        );

        const canViewEvidence = req.user.is_master_admin || permissionSet.has('view_evidence');
        const searchEvidence = type === 'discord_id' && canViewEvidence
            ? evidenceGroups(evidenceRowsQuery(db, 'WHERE e.discord_id = ?', [q], 2000))
            : [];
        const discordLookup = type === 'discord_id'
            ? discordLookupView(db, q)
            : null;


        // ─────────────────────────────────────────────────────────────────────
        // Determine server scope
        // ─────────────────────────────────────────────────────────────────────
        //
        // access === null
        //     → user can access all servers
        //
        // access === []
        //     → user has no servers
        //
        // access === ['A', 'B']
        //     → user can access A and B
        //
        // Explicit ?server=A:
        //     → only search A
        //
        // ─────────────────────────────────────────────────────────────────────

        let searchAccess;

        if (
            server &&
            server !== 'all'
        ) {
            // User explicitly selected one server.

            if (
                access !== null &&
                !access.includes(server)
            ) {
                securityLog(req, {
                    event: 'server_scope_denied',
                    severity: 'warning',
                    details: { requestedServer: String(server) }
                });
                return res.status(403).json({
                    error: 'No access to this server'
                });
            }

            searchAccess = [
                String(server)
            ];

        } else {
            // Search all servers the user is allowed to access.

            searchAccess = access;
        }


        // ─────────────────────────────────────────────────────────────────────
        // No server access
        // ─────────────────────────────────────────────────────────────────────

        if (
            searchAccess !== null &&
            searchAccess.length === 0
        ) {

            auditLog(
                db,
                req.user.id,
                'search_players',
                `search:${type}`,
                {
                    query: originalQuery,
                    normalizedQuery: q,
                    type,
                    server: server || 'all',
                    resultGroups: 0,
                    resultRows: 0,
                    linkedAccounts: 0,
                    noServerAccess: true
                },
                req.ip
            );

            return res.json({
                total: 0,
                groups: [],
                linkedAccounts: [],
                evidence: searchEvidence,
                discordLookup
            });
        }


        // ─────────────────────────────────────────────────────────────────────
        // Build search condition
        // ─────────────────────────────────────────────────────────────────────

        let searchSql;
        let searchParams;


        if (type === 'player_name') {

            // Use an indexed prefix search. A leading-wildcard contains search
            // ("%name%") scans every row in every shard and blocks Node because
            // better-sqlite3 is synchronous. GLOB is intentionally case-sensitive
            // because SQLite can use the existing player_name B-tree index.
            const escaped = q
                .replace(/\*/g, '[*]')
                .replace(/\?/g, '[?]')
                .replace(/\[/g, '[[]');

            searchSql = `
                player_name GLOB ?
            `;

            searchParams = [
                `${escaped}*`
            ];

        } else {

            searchSql = `
                ${type} = ?
            `;

            searchParams = [
                q
            ];
        }


        // ─────────────────────────────────────────────────────────────────────
        // Search shard databases
        // ─────────────────────────────────────────────────────────────────────
        //
        // IMPORTANT:
        //
        // We intentionally DO NOT put server_id in this SQL.
        //
        // shardManager.query() already knows which server databases need to be
        // searched and automatically adds the server restriction when needed.
        //
        // During migration it also checks the original player_logs table.
        //
        // ─────────────────────────────────────────────────────────────────────

        let rows;

        try {

            rows = shardManager.query(
                `
                SELECT
                    id,
                    server_name,
                    server_id,
                    message_id,
                    log_type,
                    logged_at,
                    player_name,
                    discord_id,
                    steam,
                    license,
                    license2,
                    xbl,
                    live_id,
                    ip
                FROM player_logs
                WHERE ${searchSql}
                ORDER BY logged_at DESC
                LIMIT 500
                `,
                searchParams,
                searchAccess
            );

        } catch (err) {

            console.error(
                '[Search] Shard search failed:',
                err
            );

            return res.status(500).json({
                error: 'Search failed'
            });
        }


        // ─────────────────────────────────────────────────────────────────────
        // Sort globally
        // ─────────────────────────────────────────────────────────────────────

        rows.sort(
            (a, b) =>
                String(b.logged_at || '')
                    .localeCompare(
                        String(a.logged_at || '')
                    )
        );


        // ─────────────────────────────────────────────────────────────────────
        // Safety limit
        // ─────────────────────────────────────────────────────────────────────

        rows = rows.slice(
            0,
            9999
        );


        // ─────────────────────────────────────────────────────────────────────
        // No results
        // ─────────────────────────────────────────────────────────────────────

        if (!rows.length) {

            auditLog(
                db,
                req.user.id,
                'search_players',
                `search:${type}`,
                {
                    query: originalQuery,
                    normalizedQuery: q,
                    type,
                    server: server || 'all',
                    resultGroups: 0,
                    resultRows: 0,
                    linkedAccounts: 0
                },
                req.ip
            );

            return res.json({
                total: 0,
                groups: [],
                linkedAccounts: [],
                evidence: searchEvidence,
                discordLookup
            });
        }


        // ═════════════════════════════════════════════════════════════════════
        // GROUP RESULTS
        // ═════════════════════════════════════════════════════════════════════

        const groupMap =
            new Map();


        for (const row of rows) {

            const key =
                row.discord_id ||
                row.steam ||
                row.license ||
                row.license2 ||
                row.xbl ||
                row.live_id ||
                row.ip ||
                `r${row.server_id}:${row.id}`;


            let group =
                groupMap.get(key);


            if (!group) {

                group = {
                    groupKey: key,

                    discord_id:
                        row.discord_id,

                    entries: []
                };

                groupMap.set(
                    key,
                    group
                );
            }


            group.entries.push(
                row
            );
        }


        // ─────────────────────────────────────────────────────────────────────
        // Convert groups
        // ─────────────────────────────────────────────────────────────────────

        const groups =
            [...groupMap.values()]
                .map(group => {

                    const entries =
                        group.entries;


                    return {
                        groupKey:
                            group.groupKey,

                        discord_id:
                            group.discord_id,

                        playerNames:
                            uniq(
                                entries,
                                'player_name'
                            ),

                        servers:
                            uniq(
                                entries,
                                'server_name'
                            ),

                        steams:
                            uniq(
                                entries,
                                'steam'
                            ),

                        licenses:
                            uniq(
                                entries,
                                'license'
                            ),

                        licenses2:
                            uniq(
                                entries,
                                'license2'
                            ),

                        xbls:
                            uniq(
                                entries,
                                'xbl'
                            ),

                        liveIds:
                            uniq(
                                entries,
                                'live_id'
                            ),

                        ips:
                            uniq(
                                entries,
                                'ip'
                            ),

                        logTypes:
                            uniq(
                                entries,
                                'log_type'
                            ),

                        lastSeen:
                            entries[0]?.logged_at ||
                            null,

                        entryCount:
                            entries.length,

                        entries
                    };
                });


    // ═════════════════════════════════════════════════════════════════════════
    // LINKED ACCOUNTS
    // ═════════════════════════════════════════════════════════════════════════
    //
    // Only Discord searches perform this additional lookup.
    //
    // Example:
    //
    // Discord A
    //   ↓
    // steam:xxxx
    // license:xxxx
    //
    // Find other Discord accounts using those identifiers.
    //
    // ═════════════════════════════════════════════════════════════════════════

        let linkedAccounts = [];


        if (type === 'discord_id') {

            const targetDid =
                q;


            const identFields = [
                'steam',
                'license',
                'license2',
                'xbl'
            ];


            const linkedMap =
                new Map();


            for (const field of identFields) {

                const values = [
                    ...new Set(
                        rows
                            .map(
                                row =>
                                    row[field]
                            )
                            .filter(
                                isValidIdentifier
                            )
                    )
                ];


                if (!values.length) {
                    continue;
                }


                const placeholders =
                    values
                        .map(() => '?')
                        .join(',');


                let linkedRows;


                try {

                    linkedRows =
                        shardManager.query(
                            `
                            SELECT
                                discord_id,
                                player_name,
                                MAX(logged_at) AS last_seen
                            FROM player_logs
                            WHERE ${field}
                                IN (${placeholders})
                              AND discord_id IS NOT NULL
                              AND discord_id != ?
                            GROUP BY
                                discord_id,
                                player_name
                            ORDER BY
                                last_seen DESC
                            LIMIT 5000
                            `,
                            [
                                ...values,
                                targetDid
                            ],
                            searchAccess
                        );

                } catch (err) {

                    console.error(
                        `[Search] Linked account lookup failed for ${field}:`,
                        err
                    );

                    continue;
                }


                // Global sort after merging shards.

                linkedRows.sort(
                    (a, b) =>
                        String(
                            b.last_seen || ''
                        ).localeCompare(
                            String(
                                a.last_seen || ''
                            )
                        )
                );


                linkedRows =
                    linkedRows.slice(
                        0,
                        1000
                    );


                for (
                    const linked
                    of linkedRows
                ) {

                    if (
                        !linked.discord_id
                    ) {
                        continue;
                    }


                    let entry =
                        linkedMap.get(
                            linked.discord_id
                        );


                    if (!entry) {

                        entry = {
                            discord_id:
                                linked.discord_id,

                            player_name:
                                linked.player_name ||
                                null,

                            last_seen:
                                linked.last_seen ||
                                null,

                            sharedFields:
                                new Set()
                        };


                        linkedMap.set(
                            linked.discord_id,
                            entry
                        );
                    }


                    entry.sharedFields.add(
                        field
                    );


                    if (
                        !entry.player_name &&
                        linked.player_name
                    ) {

                        entry.player_name =
                            linked.player_name;
                    }


                    if (
                        linked.last_seen &&
                        (
                            !entry.last_seen ||
                            linked.last_seen >
                                entry.last_seen
                        )
                    ) {

                        entry.last_seen =
                            linked.last_seen;
                    }
                }
            }


            linkedAccounts =
                [...linkedMap.values()]
                    .map(entry => ({
                        discord_id:
                            entry.discord_id,

                        player_name:
                            entry.player_name,

                        last_seen:
                            entry.last_seen,

                        sharedFields:
                            [...entry.sharedFields]
                    }))
                    .sort(
                        (a, b) =>
                            b.sharedFields.length -
                            a.sharedFields.length
                    );
        }


        // ═════════════════════════════════════════════════════════════════════
        // AUDIT LOG
        // ═════════════════════════════════════════════════════════════════════
        //
        // The original query is stored exactly as entered by the user.
        //
        // Example:
        //
        // {
        //   query: "281802393446776833",
        //   normalizedQuery: "281802393446776833",
        //   type: "discord_id",
        //   server: "all",
        //   resultGroups: 1,
        //   resultRows: 1739,
        //   linkedAccounts: 9
        // }
        //
        // ═════════════════════════════════════════════════════════════════════

        try {

            auditLog(
                db,
                req.user.id,
                'search_players',
                `search:${type}`,
                {
                    query:
                        originalQuery,

                    normalizedQuery:
                        q,

                    type,

                    server:
                        server || 'all',

                    resultGroups:
                        groups.length,

                    resultRows:
                        rows.length,

                    linkedAccounts:
                        linkedAccounts.length
                },
                req.ip
            );

        } catch (err) {

            // Search succeeded, so don't fail the user's search just because
            // the audit write had a problem.

            console.error(
                '[Audit] Failed to save search audit:',
                err
            );
        }


        // ═════════════════════════════════════════════════════════════════════
        // RESPONSE
        // ═════════════════════════════════════════════════════════════════════

        return res.json({
            total:
                groups.length,

            groups,

            linkedAccounts,
            evidence: searchEvidence,
            discordLookup
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/shared-intel?type=<field>&limit=<n>
// ─────────────────────────────────────────────────────────────────────────────
//
// IMPORTANT:
//
// This endpoint can be expensive on a multi-million-row database.
//
// The implementation below keeps the "one query per value" problem eliminated,
// but also prevents accidentally pulling an unlimited amount of data.
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/shared-intel',
    requirePermission('shared_intel'),
    sharedIntelAbuseGuard,
    (req, res) => {
        const { db, serverAccess: access } = getRequestContext(req);

        const { type } = req.query;

        let limitN = parseInt(req.query.limit, 10);

        if (!Number.isFinite(limitN)) {
            limitN = 50;
        }

        limitN = Math.max(
            1,
            Math.min(limitN, 5000)
        );

        if (!type || !SI_FIELDS.includes(type)) {
            return res.status(400).json({
                error: `type must be one of: ${SI_FIELDS.join(', ')}`
            });
        }

        if (
            access !== null &&
            access.length === 0
        ) {
            return res.json({
                total: 0,
                type,
                groups: []
            });
        }

        const shardManager = getLogShardManager(db);
        const useCanonicalIndex = access === null;

        // ── Step 1: find shared identifiers ─────────────────────────────────
        // For restricted users, query each allowed shard and merge the
        // identifier → Discord ID sets here. For all-server users, use the
        // canonical players index so the request never opens every shard.
        // GROUP_CONCAT keeps restricted aggregation to one row per value/shard.
        let sharedRows;

        if (useCanonicalIndex) {
            // player_identifiers is the historical, indexed identity index.
            // It includes IP values without scanning every log shard.
            sharedRows = db.prepare(`
                SELECT
                    value AS val,
                    COUNT(*) AS cnt
                FROM player_identifiers
                WHERE type = ?
                  AND value IS NOT NULL
                  AND discord_id IS NOT NULL
                GROUP BY value
                HAVING COUNT(*) >= 2
                ORDER BY cnt DESC
                LIMIT ?
            `).all(type, limitN);
        } else {
            sharedRows = shardManager.query(`
                SELECT
                    ${type} AS val,
                    GROUP_CONCAT(DISTINCT discord_id) AS discord_ids
                FROM player_logs
                WHERE ${type} IS NOT NULL
                  AND discord_id IS NOT NULL
                GROUP BY ${type}
            `, [], access);
        }

        const sharedIds = new Map();

        if (useCanonicalIndex) {
            const values = sharedRows
                .map(row => row.val)
                .filter(isValidIdentifier);

            if (values.length) {
                const valuePh = values.map(() => '?').join(',');
                db.prepare(`
                    SELECT value AS val, discord_id
                    FROM player_identifiers
                    WHERE type = ?
                      AND value IN (${valuePh})
                `).all(type, ...values).forEach(row => {
                    if (!sharedIds.has(row.val)) sharedIds.set(row.val, new Set());
                    sharedIds.get(row.val).add(row.discord_id);
                });
            }
        } else {
            for (const row of sharedRows) {
                if (!isValidIdentifier(row.val)) continue;

                if (!sharedIds.has(row.val)) {
                    sharedIds.set(row.val, new Set());
                }

                for (const discordId of String(row.discord_ids || '').split(',')) {
                    if (discordId) sharedIds.get(row.val).add(discordId);
                }
            }
        }

        const shared = useCanonicalIndex
            ? sharedRows.map(row => ({ val: row.val, cnt: Number(row.cnt) }))
            : [...sharedIds.entries()]
                .map(([val, ids]) => ({ val, cnt: ids.size }))
                .filter(row => row.cnt >= 2)
                .sort((a, b) => b.cnt - a.cnt)
                .slice(0, limitN);

        if (!shared.length) {
            return res.json({
                total: 0,
                type,
                groups: []
            });
        }

        // ── Step 2: map identifier → Discord IDs ─────────────────────────────
        const values = shared
            .map(s => s.val)
            .filter(isValidIdentifier);

        if (!values.length) {
            return res.json({
                total: 0,
                type,
                groups: []
            });
        }

        const valueToIds = new Map(
            values.map(v => [v, sharedIds.get(v) || new Set()])
        );

        const allIds = [
            ...new Set(
                [...valueToIds.values()]
                    .flatMap(set => [...set])
            )
        ];

        if (!allIds.length) {
            return res.json({
                total: 0,
                type,
                groups: []
            });
        }

        // Safety cap.
        //
        // Prevent a pathological identifier from causing a huge IN query.
        const MAX_PLAYERS = 5000;

        if (allIds.length > MAX_PLAYERS) {
            allIds.length = MAX_PLAYERS;
        }

        const idPh = allIds
            .map(() => '?')
            .join(',');

        // ── Step 3: pull needed rows in ONE query ────────────────────────────
        //
        // Only fields needed by shared-intel are selected.
        //
        const allRows = useCanonicalIndex
            // The central player_logs table is empty after migration, so do not
            // fall back to opening every shard for optional server/log counts.
            // Canonical identifiers and last_seen below are sufficient for the
            // global shared-intel result and keep the request bounded.
            ? []
            : shardManager.query(`
                SELECT
                    discord_id,
                    player_name,
                    server_name,
                    logged_at,
                    steam,
                    license,
                    license2,
                    xbl,
                    live_id,
                    ip
                FROM player_logs
                WHERE discord_id IN (${idPh})
            `, allIds, access);

        // ── Step 4: canonical player records ─────────────────────────────────
        const canonicalRows = db.prepare(`
            SELECT
                discord_id,
                player_name,
                last_seen,
                steam,
                license,
                license2,
                xbl,
                live_id
            FROM players
            WHERE discord_id IN (${idPh})
        `).all(...allIds);

        const canonical = new Map(
            canonicalRows.map(p => [
                p.discord_id,
                p
            ])
        );

        // ── Step 5: build profiles in memory ─────────────────────────────────
        const byId = new Map(
            allIds.map(id => [
                id,
                {
                    rows: [],
                    identifiers: {},
                    servers: new Set(),
                    lastSeen: null,
                    logCount: 0
                }
            ])
        );

        if (useCanonicalIndex) {
            const identifierRows = db.prepare(`
                SELECT discord_id, type, value
                FROM player_identifiers
                WHERE discord_id IN (${idPh})
            `).all(...allIds);

            for (const row of identifierRows) {
                const profile = byId.get(row.discord_id);
                if (!profile || !SI_ALL.includes(row.type) || !row.value) continue;
                (profile.identifiers[row.type] ??= new Set()).add(row.value);
            }
        }

        // Seed identifiers from the canonical table for the global fast path.
        for (const row of canonicalRows) {
            const profile = byId.get(row.discord_id);
            if (!profile) continue;

            for (const field of SI_ALL) {
                if (!row[field]) continue;
                (profile.identifiers[field] ??= new Set()).add(row[field]);
            }

            profile.lastSeen = row.last_seen || null;
        }

        for (const row of allRows) {
            const profile = byId.get(row.discord_id);

            if (!profile) {
                continue;
            }

            profile.rows.push(row);
            profile.logCount += Number(row.log_count || 1);

            if (row.server_name) {
                profile.servers.add(
                    row.server_name
                );
            }

            for (const field of SI_ALL) {
                if (!row[field]) {
                    continue;
                }

                (
                    profile.identifiers[field] ??=
                    new Set()
                ).add(row[field]);
            }

            if (
                row.logged_at &&
                (
                    !profile.lastSeen ||
                    row.logged_at > profile.lastSeen
                )
            ) {
                profile.lastSeen = row.logged_at;
            }
        }

        const profiles = new Map();

        for (const [id, profile] of byId) {
            const canonicalPlayer =
                canonical.get(id);

            profiles.set(id, {
                discord_id: id,

                player_name:
                    canonicalPlayer?.player_name ||
                    profile.rows.find(
                        r => r.player_name
                    )?.player_name ||
                    null,

                last_seen:
                    canonicalPlayer?.last_seen ||
                    profile.lastSeen ||
                    null,

                servers: [
                    ...profile.servers
                ],

                log_count:
                    profile.logCount,

                identifiers:
                    Object.fromEntries(
                        Object.entries(
                            profile.identifiers
                        ).map(
                            ([key, values]) => [
                                key,
                                [...values]
                            ]
                        )
                    )
            });
        }

        // ── Step 6: assemble groups without additional queries ───────────────
        const groups = shared
            .filter(s => valueToIds.has(s.val))
            .map(({ val, cnt }) => {
                const players = [
                    ...valueToIds.get(val)
                ]
                    .map(id => profiles.get(id))
                    .filter(Boolean);

                const alsoShared = {};

                for (const field of SI_IDENTS) {
                    if (field === type) {
                        continue;
                    }

                    if (!players.length) {
                        continue;
                    }

                    const sets = players.map(
                        p =>
                            new Set(
                                p.identifiers[field] || []
                            )
                    );

                    let intersection = [
                        ...(sets[0] || new Set())
                    ];

                    for (
                        let i = 1;
                        i < sets.length &&
                        intersection.length;
                        i++
                    ) {
                        intersection =
                            intersection.filter(
                                value =>
                                    sets[i].has(value)
                            );
                    }

                    if (intersection.length) {
                        alsoShared[field] =
                            intersection;
                    }
                }

                return {
                    sharedValue: val,
                    playerCount: cnt,
                    players,
                    alsoShared
                };
            });

        res.json({
            total: groups.length,
            type,
            groups
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Users
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/users',
    requirePermission('manage_users'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rows = db.prepare(`
            SELECT
                u.id,
                u.discord_id,
                u.username,
                u.avatar,
                u.status,
                u.is_master_admin,
                u.created_at,
                u.last_login,
                u.approved_at,
                r.id AS role_id,
                r.name AS role_name,
                r.color AS role_color
            FROM web_users u
            LEFT JOIN roles r
                ON r.id = u.role_id
            ORDER BY u.created_at DESC
        `).all();

        res.json(rows);
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Update user
// ─────────────────────────────────────────────────────────────────────────────

router.patch(
    '/admin/users/:id',
    requirePermission('manage_users'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const tid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(tid)) {
            return res.status(400).json({
                error: 'Invalid user id'
            });
        }

        const target = db.prepare(`
            SELECT *
            FROM web_users
            WHERE id = ?
        `).get(tid);

        if (!target) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        if (
            target.is_master_admin &&
            !req.user.is_master_admin
        ) {
            securityLog(req, {
                event: 'protected_user_modification_denied',
                severity: 'warning',
                details: { targetUserId: tid }
            });
            return res.status(403).json({
                error: 'Cannot modify a master admin'
            });
        }

        if (tid === req.user.id) {
            return res.status(400).json({
                error: 'Cannot modify yourself here'
            });
        }

        const updates = {};

        if ('status' in req.body) {
            updates.status = req.body.status;
        }

        if ('role_id' in req.body) {
            updates.role_id =
                req.body.role_id === null ||
                req.body.role_id === undefined
                    ? null
                    : Number.parseInt(
                        req.body.role_id,
                        10
                    );
        }

        if (!Object.keys(updates).length) {
            return res.status(400).json({
                error: 'Nothing to update'
            });
        }

        if (
            updates.status &&
            ![
                'pending',
                'approved',
                'banned'
            ].includes(updates.status)
        ) {
            return res.status(400).json({
                error: 'Invalid status'
            });
        }

        if (
            'role_id' in updates &&
            updates.role_id !== null
        ) {
            if (
                !Number.isInteger(
                    updates.role_id
                )
            ) {
                return res.status(400).json({
                    error: 'Invalid role_id'
                });
            }

            const roleExists = db.prepare(`
                SELECT id
                FROM roles
                WHERE id = ?
            `).get(updates.role_id);

            if (!roleExists) {
                return res.status(400).json({
                    error: 'Invalid role_id'
                });
            }

            const roleGrantError = validateRoleGrant(req, updates.role_id);
            if (roleGrantError) {
                securityLog(req, {
                    event: 'role_escalation_denied',
                    severity: 'warning',
                    details: { targetUserId: tid }
                });
                return res.status(403).json({ error: roleGrantError });
            }
        }

        const fields = [];
        const values = [];

        if ('status' in updates) {
            fields.push('status = ?');
            values.push(updates.status);

            if (
                updates.status === 'approved'
            ) {
                fields.push(
                    "approved_at = datetime('now')"
                );

                fields.push(
                    'approved_by_id = ?'
                );

                values.push(req.user.id);
            }
        }

        if ('role_id' in updates) {
            fields.push('role_id = ?');
            values.push(updates.role_id);
        }

        values.push(tid);

        db.prepare(`
            UPDATE web_users
            SET ${fields.join(', ')}
            WHERE id = ?
        `).run(...values);

        auditLog(
            db,
            req.user.id,
            'update_user',
            `user:${tid}`,
            updates,
            req.ip
        );

        res.json({
            ok: true
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Delete user
// ─────────────────────────────────────────────────────────────────────────────

router.delete(
    '/admin/users/:id',
    requirePermission('manage_users'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const tid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(tid)) {
            return res.status(400).json({
                error: 'Invalid user id'
            });
        }

        const target = db.prepare(`
            SELECT
                id,
                username,
                is_master_admin
            FROM web_users
            WHERE id = ?
        `).get(tid);

        if (!target) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        if (target.is_master_admin) {
            securityLog(req, {
                event: 'protected_user_deletion_denied',
                severity: 'warning',
                details: { targetUserId: tid }
            });
            return res.status(403).json({
                error: 'Cannot delete master admin'
            });
        }

        if (tid === req.user.id) {
            return res.status(400).json({
                error: 'Cannot delete yourself'
            });
        }

        const transaction = db.transaction(() => {
            db.prepare(`
                DELETE FROM web_users
                WHERE id = ?
            `).run(tid);

            auditLog(
                db,
                req.user.id,
                'delete_user',
                `user:${tid}`,
                {
                    username: target.username
                },
                req.ip
            );
        });

        transaction();

        res.json({
            ok: true
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Roles
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/roles',
    requirePermission('view_admin'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rows = db.prepare(`
            SELECT
                r.*,
                COUNT(u.id) AS user_count
            FROM roles r
            LEFT JOIN web_users u
                ON u.role_id = r.id
            GROUP BY r.id
            ORDER BY r.name
        `).all();

        res.json(rows);
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Create role
// ─────────────────────────────────────────────────────────────────────────────

router.post(
    '/admin/roles',
    requirePermission('manage_roles'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const name =
            String(req.body.name || '')
                .trim();

        const desc =
            req.body.description
                ? String(
                    req.body.description
                ).trim()
                : null;

        const color =
            req.body.color
                ? String(
                    req.body.color
                ).trim()
                : '#5865f2';

        if (name.length < 2) {
            return res.status(400).json({
                error:
                    'Role name must be at least 2 characters'
            });
        }

        if (name.length > 100) {
            return res.status(400).json({
                error:
                    'Role name is too long'
            });
        }

        try {
            const info = db.prepare(`
                INSERT INTO roles (
                    name,
                    description,
                    color
                )
                VALUES (?, ?, ?)
            `).run(
                name,
                desc,
                color
            );

            const role = db.prepare(`
                SELECT *
                FROM roles
                WHERE id = ?
            `).get(info.lastInsertRowid);

            auditLog(
                db,
                req.user.id,
                'create_role',
                `role:${role.id}`,
                { name },
                req.ip
            );

            res.status(201).json(role);
        } catch (err) {
            if (
                String(err.message)
                    .includes('UNIQUE')
            ) {
                return res.status(409).json({
                    error:
                        'Role name already exists'
                });
            }

            throw err;
        }
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Get role
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/roles/:id',
    requirePermission('view_admin'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(rid)) {
            return res.status(400).json({
                error: 'Invalid role id'
            });
        }

        const role = db.prepare(`
            SELECT *
            FROM roles
            WHERE id = ?
        `).get(rid);

        if (!role) {
            return res.status(404).json({
                error: 'Role not found'
            });
        }

        const permissions = db.prepare(`
            SELECT p.name
            FROM permissions p
            JOIN role_permissions rp
                ON rp.permission_id = p.id
            WHERE rp.role_id = ?
            ORDER BY p.name
        `).all(rid).map(
            r => r.name
        ).filter(permission => !isBackendOnlyPermission(permission));

        const serverAccess = db.prepare(`
            SELECT server_id
            FROM role_server_access
            WHERE role_id = ?
            ORDER BY server_id
        `).all(rid).map(
            r => r.server_id
        );

        res.json({
            ...role,
            permissions,
            serverAccess
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Update role
// ─────────────────────────────────────────────────────────────────────────────

router.patch(
    '/admin/roles/:id',
    requirePermission('manage_roles'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(rid)) {
            return res.status(400).json({
                error: 'Invalid role id'
            });
        }

        const exists = db.prepare(`
            SELECT id
            FROM roles
            WHERE id = ?
        `).get(rid);

        if (!exists) {
            return res.status(404).json({
                error: 'Role not found'
            });
        }

        const updates = {};

        if (
            req.body.name !== undefined
        ) {
            updates.name =
                String(
                    req.body.name
                ).trim();
        }

        if (
            req.body.description !== undefined
        ) {
            updates.description =
                req.body.description
                    ? String(
                        req.body.description
                    ).trim()
                    : null;
        }

        if (
            req.body.color !== undefined
        ) {
            updates.color =
                String(
                    req.body.color
                ).trim();
        }

        if (
            !Object.keys(updates).length
        ) {
            return res.status(400).json({
                error: 'Nothing to update'
            });
        }

        if (
            updates.name !== undefined &&
            updates.name.length < 2
        ) {
            return res.status(400).json({
                error:
                    'Role name must be at least 2 characters'
            });
        }

        try {
            const allowedFields = new Set(['name', 'description', 'color']);
            if (Object.keys(updates).some(field => !allowedFields.has(field))) {
                return res.status(400).json({ error: 'Invalid role field' });
            }

            const fields =
                Object.keys(updates)
                    .map(k => `${k} = ?`)
                    .join(', ');

            db.prepare(`
                UPDATE roles
                SET ${fields}
                WHERE id = ?
            `).run(
                ...Object.values(updates),
                rid
            );

            auditLog(
                db,
                req.user.id,
                'update_role',
                `role:${rid}`,
                updates,
                req.ip
            );

            res.json({
                ok: true
            });
        } catch (err) {
            if (
                String(err.message)
                    .includes('UNIQUE')
            ) {
                return res.status(409).json({
                    error:
                        'Role name already exists'
                });
            }

            throw err;
        }
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Delete role
// ─────────────────────────────────────────────────────────────────────────────

router.delete(
    '/admin/roles/:id',
    requirePermission('manage_roles'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(rid)) {
            return res.status(400).json({
                error: 'Invalid role id'
            });
        }

        const role = db.prepare(`
            SELECT
                id,
                name
            FROM roles
            WHERE id = ?
        `).get(rid);

        if (!role) {
            return res.status(404).json({
                error: 'Role not found'
            });
        }

        const transaction = db.transaction(() => {
            // Explicitly clear user role first.
            db.prepare(`
                UPDATE web_users
                SET role_id = NULL
                WHERE role_id = ?
            `).run(rid);

            // Foreign-key CASCADE handles:
            // role_permissions
            // role_server_access
            db.prepare(`
                DELETE FROM roles
                WHERE id = ?
            `).run(rid);

            auditLog(
                db,
                req.user.id,
                'delete_role',
                `role:${rid}`,
                {
                    name: role.name
                },
                req.ip
            );
        });

        transaction();

        res.json({
            ok: true
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Permissions
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/permissions',
    requirePermission('view_admin'),
    (req, res) => {
        const { db } = getRequestContext(req);

        res.json(
            db.prepare(`
                SELECT *
                FROM permissions
                ORDER BY category, label
            `).all().filter(permission => !isBackendOnlyPermission(permission))
        );
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Set role permissions
// ─────────────────────────────────────────────────────────────────────────────

router.put(
    '/admin/roles/:id/permissions',
    requirePermission('manage_roles'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(rid)) {
            return res.status(400).json({
                error: 'Invalid role id'
            });
        }

        const roleExists = db.prepare(`
            SELECT id
            FROM roles
            WHERE id = ?
        `).get(rid);

        if (!roleExists) {
            return res.status(404).json({
                error: 'Role not found'
            });
        }

        const names =
            Array.isArray(
                req.body.permissions
            )
                ? req.body.permissions
                : [];

        // Convert to strings and remove duplicates.
        const requestedNames = [
            ...new Set(
                names
                    .map(String)
                    .map(s => s.trim())
                    .filter(Boolean)
            )
        ];

        const allPerms = db.prepare(`
            SELECT id, name
            FROM permissions
        `).all();

        const permMap = new Map(
            allPerms.map(
                p => [p.name, p.id]
            )
        );

        const valid = requestedNames
            .filter(name =>
                permMap.has(name)
            );

        // The browser never receives backend-only permissions, so preserve an
        // existing one when a normal role-editor save submits only the public
        // permission list. A master admin can still grant it by submitting its
        // exact backend permission name to this protected endpoint.
        const existingBackendOnly = db.prepare(`
            SELECT p.name
            FROM permissions p
            JOIN role_permissions rp
                ON rp.permission_id = p.id
            WHERE rp.role_id = ?
        `).all(rid)
            .map(row => row.name)
            .filter(isBackendOnlyPermission);

        const effectivePermissions = [
            ...new Set([...valid, ...existingBackendOnly])
        ];

        const permissionUpdateError = validateRolePermissionsUpdate(req, valid);
        if (permissionUpdateError) {
            securityLog(req, {
                event: 'role_permission_escalation_denied',
                severity: 'warning',
                details: { roleId: rid }
            });
            return res.status(403).json({ error: permissionUpdateError });
        }

        const transaction = db.transaction(() => {
            db.prepare(`
                DELETE FROM role_permissions
                WHERE role_id = ?
            `).run(rid);

            const insert = db.prepare(`
                INSERT INTO role_permissions (
                    role_id,
                    permission_id
                )
                VALUES (?, ?)
            `);

            for (const name of effectivePermissions) {
                insert.run(
                    rid,
                    permMap.get(name)
                );
            }
        });

        transaction();

        auditLog(
            db,
            req.user.id,
            'set_role_permissions',
            `role:${rid}`,
            {
                permissions: effectivePermissions.filter(
                    permission => !isBackendOnlyPermission(permission)
                )
            },
            req.ip
        );

        res.json({
            ok: true,
            // Keep the backend-only capability out of browser responses.
            permissions: effectivePermissions.filter(
                permission => !isBackendOnlyPermission(permission)
            )
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN — Set role servers
// ─────────────────────────────────────────────────────────────────────────────

router.put(
    '/admin/roles/:id/servers',
    requirePermission('manage_roles'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const rid = Number.parseInt(
            req.params.id,
            10
        );

        if (!Number.isInteger(rid)) {
            return res.status(400).json({
                error: 'Invalid role id'
            });
        }

        const roleExists = db.prepare(`
            SELECT id
            FROM roles
            WHERE id = ?
        `).get(rid);

        if (!roleExists) {
            return res.status(404).json({
                error: 'Role not found'
            });
        }

        const ids =
            Array.isArray(
                req.body.servers
            )
                ? req.body.servers
                : [];

        const requestedIds = [
            ...new Set(
                ids
                    .map(String)
                    .map(s => s.trim())
                    .filter(Boolean)
            )
        ];

        // Using Set instead of Array.includes()
        // makes validation O(n).
        const allServers = new Set(
            db.prepare(`
                SELECT server_id
                FROM servers
            `).all().map(
                s => s.server_id
            )
        );

        const valid = requestedIds
            .filter(id =>
                allServers.has(id)
            );

        const serverUpdateError = validateRoleServersUpdate(req, valid);
        if (serverUpdateError) {
            securityLog(req, {
                event: 'role_server_scope_escalation_denied',
                severity: 'warning',
                details: { roleId: rid }
            });
            return res.status(403).json({ error: serverUpdateError });
        }

        const transaction = db.transaction(() => {
            db.prepare(`
                DELETE FROM role_server_access
                WHERE role_id = ?
            `).run(rid);

            const insert = db.prepare(`
                INSERT INTO role_server_access (
                    role_id,
                    server_id
                )
                VALUES (?, ?)
            `);

            for (const serverId of valid) {
                insert.run(
                    rid,
                    serverId
                );
            }
        });

        transaction();

        auditLog(
            db,
            req.user.id,
            'set_role_servers',
            `role:${rid}`,
            {
                servers: valid
            },
            req.ip
        );

        res.json({
            ok: true,
            servers: valid
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// Database health/debug endpoint
//
// Useful while optimizing the 4.2M-row database.
//
// Does NOT expose raw database information to normal users.
// ─────────────────────────────────────────────────────────────────────────────

router.get(
    '/admin/db-health',
    requirePermission('view_admin'),
    (req, res) => {
        const { db } = getRequestContext(req);

        const playerLogs = db.prepare(`
            SELECT COUNT(*) AS count
            FROM player_logs
        `).get().count;

        const players = db.prepare(`
            SELECT COUNT(*) AS count
            FROM players
        `).get().count;

        const servers = db.prepare(`
            SELECT COUNT(*) AS count
            FROM servers
        `).get().count;

        const indexes = db.prepare(`
            SELECT
                name,
                tbl_name
            FROM sqlite_master
            WHERE type = 'index'
              AND (
                    tbl_name = 'player_logs'
                    OR tbl_name = 'players'
                    OR tbl_name = 'servers'
                  )
            ORDER BY tbl_name, name
        `).all();

        res.json({
            playerLogs,
            players,
            servers,
            indexes
        });
    }
);

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

router.startDashboardStatsCache = startDashboardStatsCache;
router.refreshDashboardStats = refreshDashboardStats;
module.exports = router;
