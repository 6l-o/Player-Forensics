'use strict';

const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');
const { normalizeIp } = require('../database');

// These permissions are stored in the database so a master admin can grant
// them to a role, but they must never be advertised to the browser. They are
// intentionally kept separate from the normal UI permission catalogue.
const SEARCH_COOLDOWN_BYPASS_PERMISSION = 'bypass_search_cooldown';
const BACKEND_ONLY_PERMISSION_NAMES = new Set([
    SEARCH_COOLDOWN_BYPASS_PERMISSION
]);

const LOG_DB_DIR =
    process.env.LOG_DB_DIR ||
    // Keep shard storage beside the web application. Using process.cwd()
    // made selfsearch write to whichever directory launched Node (for
    // example /logteam/log) instead of logweb/web/log.
    path.join(__dirname, 'log');

fs.mkdirSync(LOG_DB_DIR, { recursive: true });

// ─────────────────────────────────────────────────────────────────────────────
// Setup – opens the shared logweb.db and creates all web-specific tables
// ─────────────────────────────────────────────────────────────────────────────
function setupWebDatabase(dbPath) {
    const db = new Database(dbPath);

    // ── SQLite performance / safety settings ─────────────────────────────────
    db.pragma('journal_mode = WAL');
    db.pragma('foreign_keys = ON');

    // More memory available to SQLite for sorting/index operations.
    // Negative value means KiB.
    db.pragma('cache_size = -65536'); // 64 MB

    // Wait up to 5 seconds if another connection is temporarily writing.
    db.pragma('busy_timeout = 5000');

    // ─────────────────────────────────────────────────────────────────────────
    // Web users authenticated via Discord OAuth
    // ─────────────────────────────────────────────────────────────────────────
    db.exec(`
        CREATE TABLE IF NOT EXISTS web_users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id      TEXT UNIQUE NOT NULL,
            username        TEXT NOT NULL,
            discriminator   TEXT,
            avatar          TEXT,
            email           TEXT,
            status          TEXT NOT NULL DEFAULT 'pending'
                                CHECK(status IN ('pending','approved','banned')),
            is_master_admin INTEGER NOT NULL DEFAULT 0,
            role_id         INTEGER REFERENCES roles(id) ON DELETE SET NULL,
            created_at      TEXT NOT NULL DEFAULT (datetime('now')),
            last_login      TEXT,
            approved_at     TEXT,
            approved_by_id  INTEGER REFERENCES web_users(id) ON DELETE SET NULL,
            ignore_cooldown INTEGER NOT NULL DEFAULT 0,
            security_strike_count INTEGER NOT NULL DEFAULT 0,
            security_window_started_at TEXT,
            suspended_until TEXT,
            security_blocked_at TEXT
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Named groups of permissions
        -- ─────────────────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS roles (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT UNIQUE NOT NULL,
            description TEXT,
            color       TEXT NOT NULL DEFAULT '#5865f2',
            created_at  TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Available permissions
        -- ─────────────────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS permissions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT UNIQUE NOT NULL,
            label       TEXT NOT NULL,
            description TEXT,
            category    TEXT NOT NULL DEFAULT 'general'
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Role → permission mapping
        -- ─────────────────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS role_permissions (
            role_id       INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
            PRIMARY KEY (role_id, permission_id)
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Which servers each role is allowed to view
        -- ─────────────────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS role_server_access (
            role_id   INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            server_id TEXT NOT NULL,
            PRIMARY KEY (role_id, server_id)
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Admin audit trail
        -- ─────────────────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER REFERENCES web_users(id) ON DELETE SET NULL,
            action     TEXT NOT NULL,
            target     TEXT,
            details    TEXT,
            ip_addr    TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Security evidence is intentionally separate from the admin audit
        -- trail. It records denied access, origin/rate-limit blocks, and the
        -- escalation path for search and Shared Intel abuse.
        CREATE TABLE IF NOT EXISTS security_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER REFERENCES web_users(id) ON DELETE SET NULL,
            event      TEXT NOT NULL,
            severity   TEXT NOT NULL DEFAULT 'info'
                           CHECK(severity IN ('info', 'warning', 'critical')),
            method     TEXT,
            path       TEXT,
            ip_addr    TEXT,
            details    TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Persistent IP blocks for unauthenticated API probing. These are
        -- separate from account bans because the request may not have a user.
        CREATE TABLE IF NOT EXISTS security_ip_blocks (
            ip_addr           TEXT PRIMARY KEY,
            reason            TEXT NOT NULL,
            source_event      TEXT,
            created_at        TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen_at      TEXT NOT NULL DEFAULT (datetime('now')),
            blocked_by_user_id INTEGER REFERENCES web_users(id) ON DELETE SET NULL
        );

        -- ─────────────────────────────────────────────────────────────────────
        -- Web-specific indexes
        -- ─────────────────────────────────────────────────────────────────────
        CREATE INDEX IF NOT EXISTS idx_wu_discord_id
            ON web_users (discord_id);

        CREATE INDEX IF NOT EXISTS idx_wu_status
            ON web_users (status);

        CREATE INDEX IF NOT EXISTS idx_audit_created
            ON audit_log (created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_security_log_created
            ON security_log (id DESC);

        CREATE INDEX IF NOT EXISTS idx_security_log_user
            ON security_log (user_id, id DESC);

        CREATE INDEX IF NOT EXISTS idx_security_log_event
            ON security_log (event, id DESC);

        CREATE INDEX IF NOT EXISTS idx_security_ip_blocks_created
            ON security_ip_blocks (created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_role_permissions_role
            ON role_permissions (role_id);

        CREATE INDEX IF NOT EXISTS idx_role_permissions_permission
            ON role_permissions (permission_id);

        CREATE INDEX IF NOT EXISTS idx_role_server_access_role
            ON role_server_access (role_id);

        CREATE INDEX IF NOT EXISTS idx_role_server_access_server
            ON role_server_access (server_id);

        CREATE TABLE IF NOT EXISTS dashboard_stats_cache (
        id INTEGER PRIMARY KEY CHECK (id = 1),

        total_logs INTEGER NOT NULL DEFAULT 0,
        unique_players INTEGER NOT NULL DEFAULT 0,
        total_servers INTEGER NOT NULL DEFAULT 0,
        today_logs INTEGER NOT NULL DEFAULT 0,

        logs_by_server TEXT NOT NULL DEFAULT '[]',
        logs_by_type TEXT NOT NULL DEFAULT '[]',
        activity_by_day TEXT NOT NULL DEFAULT '[]',
        security_by_day TEXT NOT NULL DEFAULT '[]',

        dev_logs_by_server_override INTEGER NOT NULL DEFAULT 0,

        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        initialized_at TEXT
        );

        INSERT OR IGNORE INTO dashboard_stats_cache (
        id
        )
        VALUES (1);

        CREATE TABLE IF NOT EXISTS evidence (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id   TEXT,
            discord_id    TEXT NOT NULL,
            reason        TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_name   TEXT NOT NULL UNIQUE,
            mime_type     TEXT NOT NULL CHECK (mime_type IN ('image/png','image/jpeg')),
            size_bytes    INTEGER NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 8388608),
            uploaded_by   INTEGER REFERENCES web_users(id) ON DELETE SET NULL,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_evidence_discord_id
            ON evidence (discord_id, created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_evidence_created
            ON evidence (created_at DESC);

        -- Cached results from Detect's authenticated Discord lookup. The
        -- parent row records a successful, missing, or failed lookup; the
        -- four requested response sections are stored as normalized rows.
        CREATE TABLE IF NOT EXISTS discord_lookup (
            discord_id    TEXT PRIMARY KEY,
            lookup_status TEXT NOT NULL DEFAULT 'pending'
                           CHECK (lookup_status IN ('pending', 'found', 'not_found', 'error')),
            checked_at    TEXT,
            last_error    TEXT
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_servers (
            discord_id     TEXT NOT NULL REFERENCES discord_lookup(discord_id) ON DELETE CASCADE,
            server_id      TEXT NOT NULL,
            server_name    TEXT,
            icon_url       TEXT,
            last_seen_at_ms INTEGER,
            PRIMARY KEY (discord_id, server_id)
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_server_roles (
            discord_id     TEXT NOT NULL,
            server_id      TEXT NOT NULL,
            role_id        TEXT NOT NULL,
            role_name      TEXT,
            assigned_at_ms INTEGER,
            PRIMARY KEY (discord_id, server_id, role_id),
            FOREIGN KEY (discord_id, server_id)
                REFERENCES discord_lookup_servers(discord_id, server_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_cheat_found (
            discord_id TEXT NOT NULL REFERENCES discord_lookup(discord_id) ON DELETE CASCADE,
            label      TEXT NOT NULL,
            PRIMARY KEY (discord_id, label)
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_cheat_details (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id     TEXT NOT NULL REFERENCES discord_lookup(discord_id) ON DELETE CASCADE,
            reason         TEXT,
            occurred_at_ms INTEGER,
            found          TEXT,
            server_id      TEXT,
            detail_type     TEXT
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_tickets (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id     TEXT NOT NULL REFERENCES discord_lookup(discord_id) ON DELETE CASCADE,
            guild_id       TEXT,
            guild_name     TEXT,
            channel_id     TEXT,
            occurred_at_ms INTEGER,
            UNIQUE (discord_id, guild_id, channel_id, occurred_at_ms)
        );

        CREATE TABLE IF NOT EXISTS discord_lookup_ticket_channels (
            ticket_id   INTEGER NOT NULL REFERENCES discord_lookup_tickets(id) ON DELETE CASCADE,
            position    INTEGER NOT NULL,
            channel_name TEXT NOT NULL,
            PRIMARY KEY (ticket_id, position)
        );

        CREATE INDEX IF NOT EXISTS idx_discord_lookup_checked
            ON discord_lookup (checked_at DESC);

        CREATE INDEX IF NOT EXISTS idx_discord_lookup_servers_discord
            ON discord_lookup_servers (discord_id);

        CREATE INDEX IF NOT EXISTS idx_discord_lookup_cheat_details_discord
            ON discord_lookup_cheat_details (discord_id, occurred_at_ms DESC);

        CREATE INDEX IF NOT EXISTS idx_discord_lookup_tickets_discord
            ON discord_lookup_tickets (discord_id, occurred_at_ms DESC);
    `);

    // Migrate existing deployments without rebuilding web_users. The guard
    // uses dedicated columns so a temporary suspension does not alter the
    // existing approved/pending/banned status constraint.
    const webUserColumns = db.prepare('PRAGMA table_info(web_users)').all().map(column => column.name);
    const securityColumns = [
        ['security_strike_count', 'INTEGER NOT NULL DEFAULT 0'],
        ['security_window_started_at', 'TEXT'],
        ['suspended_until', 'TEXT'],
        ['security_blocked_at', 'TEXT'],
    ];
    for (const [name, definition] of securityColumns) {
        if (!webUserColumns.includes(name)) {
            db.exec(`ALTER TABLE web_users ADD COLUMN ${name} ${definition}`);
        }
    }

    const evidenceColumns = db.prepare('PRAGMA table_info(evidence)').all().map(column => column.name);
    if (!evidenceColumns.includes('evidence_id')) {
        db.exec('ALTER TABLE evidence ADD COLUMN evidence_id TEXT');
    }
    db.prepare(`
        UPDATE evidence
        SET evidence_id = 'legacy-' || (
            SELECT MIN(other.id)
            FROM evidence other
            WHERE other.discord_id = evidence.discord_id
              AND other.reason = evidence.reason
              AND other.created_at = evidence.created_at
              AND COALESCE(other.uploaded_by, 0) = COALESCE(evidence.uploaded_by, 0)
        )
        WHERE evidence_id IS NULL OR evidence_id = '' OR evidence_id LIKE 'legacy-%'
    `).run();
    db.exec(`CREATE INDEX IF NOT EXISTS idx_evidence_group ON evidence (discord_id, evidence_id, created_at DESC)`);

    // Move older flat evidence files into the protected per-user/per-evidence
    // layout without changing their database identity.
    const evidenceRoot = path.join(__dirname, 'evidence');
    if (fs.existsSync(evidenceRoot)) {
        const evidenceRows = db.prepare(`SELECT id, evidence_id, discord_id, stored_name FROM evidence`).all();
        for (const row of evidenceRows) {
            if (!row.stored_name || path.dirname(row.stored_name) !== '.') continue;
            const oldPath = path.join(evidenceRoot, row.stored_name);
            const newRelative = path.join(String(row.discord_id), String(row.evidence_id), 'images', path.basename(row.stored_name));
            const newPath = path.join(evidenceRoot, newRelative);
            if (!oldPath.startsWith(`${evidenceRoot}${path.sep}`) || !fs.existsSync(oldPath)) continue;
            fs.mkdirSync(path.dirname(newPath), { recursive: true });
            if (!fs.existsSync(newPath)) fs.renameSync(oldPath, newPath);
            db.prepare(`UPDATE evidence SET stored_name = ? WHERE id = ?`).run(newRelative, row.id);
        }
    }

    const cacheColumns = db.prepare(`
        PRAGMA table_info(dashboard_stats_cache)
    `).all().map(column => column.name);

    const cacheColumnMigrations = [
        ['dev_logs_by_server_override', "INTEGER NOT NULL DEFAULT 0"],
        ['activity_by_day', "TEXT NOT NULL DEFAULT '[]'"],
        ['security_by_day', "TEXT NOT NULL DEFAULT '[]'"],
        ['initialized_at', 'TEXT'],
    ];
    for (const [name, definition] of cacheColumnMigrations) {
        if (!cacheColumns.includes(name)) {
            db.exec(`ALTER TABLE dashboard_stats_cache ADD COLUMN ${name} ${definition}`);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // PLAYER LOG SEARCH INDEXES
    //
    // player_logs contains millions of records.
    //
    // These indexes are specifically designed for:
    //
    //   WHERE discord_id = ?
    //   WHERE steam = ?
    //   WHERE license = ?
    //   WHERE license2 = ?
    //   WHERE xbl = ?
    //   WHERE live_id = ?
    //   WHERE ip = ?
    //
    // and:
    //
    //   ORDER BY logged_at DESC
    //
    // The server_id index is also used when the web user is restricted
    // to specific servers.
    // ─────────────────────────────────────────────────────────────────────────
    function setupPlayerLogIndexes() {
        // Check that player_logs already exists.
        //
        // This prevents the web database setup from crashing if the
        // player_logs table is created by another part of the application
        // after this module initializes.
        const tableExists = db.prepare(`
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'player_logs'
            LIMIT 1
        `).get();

        if (!tableExists) {
            console.warn(
                '[WebDB] player_logs table does not exist yet; ' +
                'player search indexes were not created.'
            );
            return;
        }
        

        db.exec(`
            -- Discord search
            CREATE INDEX IF NOT EXISTS idx_pl_discord_logged
                ON player_logs (discord_id, logged_at DESC);

            -- Steam search
            CREATE INDEX IF NOT EXISTS idx_pl_steam_logged
                ON player_logs (steam, logged_at DESC);

            -- License search
            CREATE INDEX IF NOT EXISTS idx_pl_license_logged
                ON player_logs (license, logged_at DESC);

            -- License2 search
            CREATE INDEX IF NOT EXISTS idx_pl_license2_logged
                ON player_logs (license2, logged_at DESC);

            -- XBL search
            CREATE INDEX IF NOT EXISTS idx_pl_xbl_logged
                ON player_logs (xbl, logged_at DESC);

            -- Live ID search
            CREATE INDEX IF NOT EXISTS idx_pl_live_logged
                ON player_logs (live_id, logged_at DESC);

            -- IP search
            CREATE INDEX IF NOT EXISTS idx_pl_ip_logged
                ON player_logs (ip, logged_at DESC);

            -- Server filtering / newest records
            CREATE INDEX IF NOT EXISTS idx_pl_server_logged
                ON player_logs (server_id, logged_at DESC);

            -- Player-name support.
            --
            -- This helps prefix searches such as:
            --   player_name LIKE 'abdullah%'
            --
            -- It does NOT make '%abdullah%' fast.
            CREATE INDEX IF NOT EXISTS idx_pl_player_name
                ON player_logs (player_name);

            CREATE INDEX IF NOT EXISTS idx_pl_saved_server
                ON player_logs (saved_at, server_id);
                        
            -- Fast server aggregation.
            CREATE INDEX IF NOT EXISTS idx_pl_server
                ON player_logs (server_id);

            -- Helps DISTINCT Discord calculations.
            CREATE INDEX IF NOT EXISTS idx_pl_discord
                ON player_logs (discord_id);

            -- Fast latest records.
            CREATE INDEX IF NOT EXISTS idx_pl_id
                ON player_logs (id DESC);
        `);

        console.log('[WebDB] player_logs search indexes ready.');
    }

    setupPlayerLogIndexes();

    // ─────────────────────────────────────────────────────────────────────────
    // Seed permissions
    // ─────────────────────────────────────────────────────────────────────────
    const perms = [
        {
            name: 'view_dashboard',
            label: 'View Dashboard',
            description: 'Access the main dashboard',
            category: 'general'
        },
        {
            name: 'search_players',
            label: 'Search Players',
            description: 'Search the player log database',
            category: 'general'
        },
        {
            name: 'shared_intel',
            label: 'Shared Intel',
            description: 'Scan for players sharing the same identifier (alt-account detection)',
            category: 'general'
        },
        {
            name: 'view_evidence',
            label: 'Evidence',
            description: 'View and upload evidence linked to Discord IDs',
            category: 'general'
        },
        {
            name: 'view_all_servers',
            label: 'View All Servers',
            description: 'Bypass server restrictions — see all',
            category: 'general'
        },
        {
            name: 'view_admin',
            label: 'View Admin Panel',
            description: 'Access the admin panel',
            category: 'admin'
        },
        {
            name: 'manage_users',
            label: 'Manage Users',
            description: 'Approve, ban, assign roles, delete',
            category: 'admin'
        },
        {
            name: 'manage_roles',
            label: 'Manage Roles',
            description: 'Create, edit, and delete roles',
            category: 'admin'
        },
        {
            name: SEARCH_COOLDOWN_BYPASS_PERMISSION,
            label: 'Search Cooldown Bypass',
            description: 'Backend-only permission for trusted search automation',
            category: 'internal'
        },
    ];

    const ins = db.prepare(`
        INSERT OR IGNORE INTO permissions
            (name, label, description, category)
        VALUES
            (@name, @label, @description, @category)
    `);

    db.transaction(ps => {
        ps.forEach(p => ins.run(p));
    })(perms);

    return db;
}

// ─────────────────────────────────────────────────────────────────────────────
// User helpers
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Create or update a web user from Discord OAuth data.
 * Master admins (from MASTER_ADMIN_IDS env) are auto-approved.
 */
function upsertWebUser(
    db,
    {
        discord_id,
        username,
        discriminator,
        avatar,
        email
    }
) {
    const masterIds = (process.env.MASTER_ADMIN_IDS || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);

    const isMaster = masterIds.includes(String(discord_id)) ? 1 : 0;

    const existing = db.prepare(`
        SELECT id, is_master_admin
        FROM web_users
        WHERE discord_id = ?
    `).get(discord_id);

    if (existing) {
        const shouldPromote =
            isMaster && !existing.is_master_admin;

        db.prepare(`
            UPDATE web_users
            SET
                username = ?,
                discriminator = ?,
                avatar = ?,
                email = ?,
                last_login = datetime('now'),
                is_master_admin = ?
                ${shouldPromote
                    ? ", status = 'approved', approved_at = datetime('now')"
                    : ''}
            WHERE discord_id = ?
        `).run(
            username,
            discriminator,
            avatar,
            email,
            isMaster || existing.is_master_admin,
            discord_id
        );
    } else {
        const status = isMaster
            ? 'approved'
            : 'pending';

        db.prepare(`
            INSERT INTO web_users (
                discord_id,
                username,
                discriminator,
                avatar,
                email,
                status,
                is_master_admin,
                last_login
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, datetime('now')
            )
        `).run(
            discord_id,
            username,
            discriminator,
            avatar,
            email,
            status,
            isMaster
        );
    }

    return db.prepare(`
        SELECT *
        FROM web_users
        WHERE discord_id = ?
    `).get(discord_id);
}

// ─────────────────────────────────────────────────────────────────────────────
// Permission helpers
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Returns array of permission name strings.
 *
 * Master admins get all permissions.
 */
function getUserPermissions(db, userId) {
    const u = db.prepare(`
        SELECT is_master_admin, role_id
        FROM web_users
        WHERE id = ?
    `).get(userId);

    if (!u) return [];

    if (u.is_master_admin) {
        return db.prepare(`
            SELECT name
            FROM permissions
        `).all().map(p => p.name);
    }

    if (!u.role_id) return [];

    return db.prepare(`
        SELECT p.name
        FROM permissions p
        JOIN role_permissions rp
            ON rp.permission_id = p.id
        WHERE rp.role_id = ?
    `).all(u.role_id).map(p => p.name);
}

function isBackendOnlyPermission(name) {
    return BACKEND_ONLY_PERMISSION_NAMES.has(String(name));
}

/**
 * Permissions safe to return to the browser. Keep getUserPermissions()
 * unchanged for server-side authorization checks.
 */
function getPublicUserPermissions(db, userId) {
    return getUserPermissions(db, userId)
        .filter(permission => !isBackendOnlyPermission(permission));
}

// ─────────────────────────────────────────────────────────────────────────────
// Server access helper
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Returns:
 *
 *   null
 *       → all servers accessible
 *         (master admin or view_all_servers)
 *
 *   []
 *       → no servers accessible
 *
 *   ['id1', ...]
 *       → those server IDs only
 */
function getUserServerAccess(db, userId) {
    const perms = getUserPermissions(db, userId);

    if (perms.includes('view_all_servers')) {
        return null;
    }

    const u = db.prepare(`
        SELECT role_id
        FROM web_users
        WHERE id = ?
    `).get(userId);

    if (!u || !u.role_id) {
        return [];
    }

    return db.prepare(`
        SELECT server_id
        FROM role_server_access
        WHERE role_id = ?
    `).all(u.role_id).map(r => r.server_id);
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit logging
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Write to audit_log — non-critical, never throws.
 */
function auditLog(
    db,
    userId,
    action,
    target,
    details,
    ip
) {
    try {
        db.prepare(`
            INSERT INTO audit_log (
                user_id,
                action,
                target,
                details,
                ip_addr
            )
            VALUES (?, ?, ?, ?, ?)
        `).run(
            userId ?? null,
            action,
            target ?? null,
            details
                ? (
                    typeof details === 'string'
                        ? details
                        : JSON.stringify(details)
                )
                : null,
            ip ?? null
        );
    } catch (_) {
        // Audit logging must never break the main request.
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// PER-SERVER LOG DATABASE MANAGER
// ══════════════════════════════════════════════════════════════════════════════
//
// Original player_logs is NEVER deleted.
//
// Existing data is migrated:
//
//   logweb.db
//      └── player_logs
//
//              ↓
//
//   /log/
//      ├── server-id-1/
//      │    └── player_logs.db
//      ├── server-id-2/
//      │    └── player_logs.db
//      └── ...
//
// ══════════════════════════════════════════════════════════════════════════════

const shardConnections = new Map();

function safeServerId(serverId) {
    return String(serverId)
        .replace(/[^a-zA-Z0-9_-]/g, '_')
        .slice(0, 150);
}

function getServerLogDb(serverId) {
    if (!serverId) {
        throw new Error('serverId is required');
    }

    const key = String(serverId);

    if (shardConnections.has(key)) {
        return shardConnections.get(key);
    }

    const dir = path.join(LOG_DB_DIR, safeServerId(key));

    fs.mkdirSync(dir, {
        recursive: true
    });

    const dbPath = path.join(
        dir,
        'player_logs.db'
    );

    const db = new Database(dbPath);

    db.pragma('journal_mode = WAL');
    db.pragma('synchronous = NORMAL');
    db.pragma('foreign_keys = ON');
    db.pragma('busy_timeout = 10000');
    db.pragma('cache_size = -65536');

    db.exec(`
        CREATE TABLE IF NOT EXISTS player_logs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id       TEXT NOT NULL,
            server_name     TEXT,
            message_id      TEXT,
            player_name     TEXT,
            discord_id      TEXT,
            steam           TEXT,
            license         TEXT,
            license2        TEXT,
            xbl             TEXT,
            live_id         TEXT,
            ip              TEXT,
            log_type        TEXT,
            log_data        TEXT,
            logged_at       TEXT,
            saved_at        TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_shard_discord
            ON player_logs(discord_id, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_steam
            ON player_logs(steam, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_license
            ON player_logs(license, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_license2
            ON player_logs(license2, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_xbl
            ON player_logs(xbl, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_live_id
            ON player_logs(live_id, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_ip
            ON player_logs(ip, logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_player_name
            ON player_logs(player_name);

        CREATE INDEX IF NOT EXISTS idx_shard_logged_at
            ON player_logs(logged_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_saved_at
            ON player_logs(saved_at DESC);

        CREATE INDEX IF NOT EXISTS idx_shard_server
            ON player_logs(server_id);
    `);

    const shardColumns = db.prepare('PRAGMA table_info(player_logs)').all().map(column => column.name);
    if (!shardColumns.includes('message_id')) {
        db.exec('ALTER TABLE player_logs ADD COLUMN message_id TEXT');
    }
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_shard_message_id ON player_logs(message_id) WHERE message_id IS NOT NULL');

    shardConnections.set(key, db);

    return db;
}


// ─────────────────────────────────────────────────────────────────────────────
// Insert one log into the server database
// ─────────────────────────────────────────────────────────────────────────────

function insertLogIntoShard(log) {
    if (!log || !log.server_id) {
        return false;
    }

    const db = getServerLogDb(log.server_id);

    const stmt = db.prepare(`
        INSERT OR IGNORE INTO player_logs (
            id,
            server_id,
            server_name,
            message_id,
            player_name,
            discord_id,
            steam,
            license,
            license2,
            xbl,
            live_id,
            ip,
            log_type,
            log_data,
            logged_at,
            saved_at
        )
        VALUES (
            @id,
            @server_id,
            @server_name,
            @message_id,
            @player_name,
            @discord_id,
            @steam,
            @license,
            @license2,
            @xbl,
            @live_id,
            @ip,
            @log_type,
            @log_data,
            @logged_at,
            @saved_at
        )
    `);

    const result = stmt.run({
        id: log.id ?? null,
        server_id: log.server_id,
        server_name: log.server_name ?? null,
        message_id: log.message_id ?? null,
        player_name: log.player_name ?? null,
        discord_id: log.discord_id ?? null,
        steam: log.steam ?? null,
        license: log.license ?? null,
        license2: log.license2 ?? null,
        xbl: log.xbl ?? null,
        live_id: log.live_id ?? null,
        ip: normalizeIp(log.ip),
        log_type: log.log_type ?? null,
        log_data: log.log_data ?? null,
        logged_at: log.logged_at ?? null,
        saved_at: log.saved_at ?? null
    });

    return result.changes > 0;
}


// ─────────────────────────────────────────────────────────────────────────────
// Insert multiple logs
// ─────────────────────────────────────────────────────────────────────────────

function insertLogsIntoShard(logs) {
    if (!Array.isArray(logs) || !logs.length) {
        return 0;
    }

    const grouped = new Map();

    for (const log of logs) {
        if (!log?.server_id) continue;

        const key = String(log.server_id);

        if (!grouped.has(key)) {
            grouped.set(key, []);
        }

        grouped.get(key).push(log);
    }

    let inserted = 0;

    for (const [serverId, serverLogs] of grouped) {
        const db = getServerLogDb(serverId);

        const stmt = db.prepare(`
            INSERT OR IGNORE INTO player_logs (
                id,
                server_id,
                server_name,
                message_id,
                player_name,
                discord_id,
                steam,
                license,
                license2,
                xbl,
                live_id,
                ip,
                log_type,
                log_data,
                logged_at,
                saved_at
            )
            VALUES (
                @id,
                @server_id,
                @server_name,
                @message_id,
                @player_name,
                @discord_id,
                @steam,
                @license,
                @license2,
                @xbl,
                @live_id,
                @ip,
                @log_type,
                @log_data,
                @logged_at,
                @saved_at
            )
        `);

        const transaction = db.transaction(items => {
            for (const log of items) {
                const result = stmt.run({
                    id: log.id ?? null,
                    server_id: log.server_id,
                    server_name: log.server_name ?? null,
                    message_id: log.message_id ?? null,
                    player_name: log.player_name ?? null,
                    discord_id: log.discord_id ?? null,
                    steam: log.steam ?? null,
                    license: log.license ?? null,
                    license2: log.license2 ?? null,
                    xbl: log.xbl ?? null,
                    live_id: log.live_id ?? null,
                    ip: normalizeIp(log.ip),
                    log_type: log.log_type ?? null,
                    log_data: log.log_data ?? null,
                    logged_at: log.logged_at ?? null,
                    saved_at: log.saved_at ?? null
                });

                inserted += result.changes;
            }
        });

        transaction(serverLogs);
    }

    return inserted;
}


// ─────────────────────────────────────────────────────────────────────────────
// Get shard
// ─────────────────────────────────────────────────────────────────────────────

function getLogShardManager(mainDb) {
    /**
     * Run the same SELECT query against the allowed server shard databases.
     *
     * access:
     *   null            = all servers
     *   ['server1']     = specific servers
     *
     * During migration we also query the original central player_logs table
     * so records that have not migrated yet are still searchable.
     */
    function query(sql, params = [], access = null) {
        if (!mainDb) {
            throw new Error(
                'getLogShardManager(mainDb) requires the main database connection'
            );
        }

        // This manager is used by API search/read paths. Do not allow a caller
        // to turn it into a write channel or inject a second statement. Values
        // still must be supplied through `params`; callers may only provide a
        // single SELECT statement.
        const readSql = String(sql).trim();
        if (!/^SELECT\b/i.test(readSql) || /;|--|\/\*/.test(readSql)) {
            throw new Error('Log shard manager accepts one SELECT statement only');
        }

        let serverIds = [];

        // ─────────────────────────────────────────────────────────────────────
        // Determine which servers should be searched
        // ─────────────────────────────────────────────────────────────────────

        if (access === null) {
            serverIds = mainDb.prepare(`
                SELECT server_id
                FROM servers
                WHERE server_id IS NOT NULL
            `).all().map(row =>
                String(row.server_id)
            );
        } else {
            serverIds = [
                ...new Set(
                    access
                        .map(String)
                        .map(v => v.trim())
                        .filter(Boolean)
                )
            ];
        }

        if (!serverIds.length) {
            return [];
        }

        const results = [];

        // ─────────────────────────────────────────────────────────────────────
        // Search every allowed shard
        // ─────────────────────────────────────────────────────────────────────

        for (const serverId of serverIds) {
            try {
                const shardDb =
                    getServerLogDb(serverId);

                const rows =
                    shardDb
                        .prepare(sql)
                        .all(...params);

                for (const row of rows) {
                    results.push(row);
                }

            } catch (err) {
                console.error(
                    `[LogShard] Query failed for server ${serverId}:`,
                    err.message
                );
            }
        }

        // ─────────────────────────────────────────────────────────────────────
        // Migration fallback
        //
        // Search the OLD central player_logs too while migration is incomplete.
        //
        // This prevents missing data while 9.3M rows are still being migrated.
        // ─────────────────────────────────────────────────────────────────────

        try {
            const migration = mainDb.prepare(`
                SELECT
                    status,
                    last_id
                FROM player_logs_migration
                WHERE id = 1
            `).get();

            const migrationCompleted =
                migration?.status === 'completed';

            if (!migrationCompleted) {
                const serverPlaceholders =
                    serverIds
                        .map(() => '?')
                        .join(',');

                let centralSql = String(sql).trim();

                // Remove final semicolon if present.
                centralSql =
                    centralSql.replace(/;\s*$/, '');

                /*
                 * We wrap the original query rather than trying to rebuild it.
                 *
                 * We only filter server_id here because the old central table
                 * contains every server.
                 */
                const fallbackSql = `
                    SELECT *
                    FROM (
                        ${centralSql}
                    ) AS shard_fallback
                    WHERE server_id IN (${serverPlaceholders})
                `;

                try {
                    const oldRows =
                        mainDb
                            .prepare(fallbackSql)
                            .all(
                                ...params,
                                ...serverIds
                            );

                    results.push(...oldRows);

                } catch (err) {
                    /*
                     * Aggregate queries such as linked-account queries may not
                     * return server_id. In that case use another approach below.
                     */
                    const aggregateSql =
                        addCentralServerFilter(
                            centralSql,
                            serverIds.length
                        );

                    if (aggregateSql) {
                        const oldRows =
                            mainDb
                                .prepare(aggregateSql)
                                .all(
                                    ...params,
                                    ...serverIds
                                );

                        results.push(...oldRows);
                    }
                }
            }

        } catch (err) {
            console.error(
                '[LogShard] Central migration fallback failed:',
                err.message
            );
        }

        // ─────────────────────────────────────────────────────────────────────
        // Deduplicate normal player-log rows
        //
        // The same row can exist in:
        //
        //   shard DB
        //   +
        //   original player_logs
        //
        // while migration is running.
        // ─────────────────────────────────────────────────────────────────────

        const deduped = [];
        const seen = new Set();

        for (const row of results) {
            /*
             * Normal player_logs queries contain id + server_id.
             *
             * Aggregate queries don't, so they are allowed through and the API
             * performs its own grouping/deduplication.
             */
            if (
                row &&
                row.server_id !== undefined
            ) {
                // A row can exist in both the shard and the old central table
                // during migration. SQLite ids differ between those copies,
                // so prefer the source message id when it is available.
                const messageId =
                    row.message_id === null || row.message_id === undefined
                        ? ''
                        : String(row.message_id).trim();
                const key = messageId
                    ? `${row.server_id}:message:${messageId}`
                    : row.id !== undefined
                        ? `${row.server_id}:row:${row.id}`
                        : null;

                if (key && seen.has(key)) {
                    continue;
                }

                if (key) seen.add(key);
            }

            deduped.push(row);
        }

        return deduped;
    }


    // ─────────────────────────────────────────────────────────────────────────
    // Adds server restriction to central-table aggregate queries
    // ─────────────────────────────────────────────────────────────────────────

    function addCentralServerFilter(
        sql,
        serverCount
    ) {
        if (!serverCount) {
            return null;
        }

        const placeholders =
            new Array(serverCount)
                .fill('?')
                .join(',');

        let source =
            String(sql).trim();

        source =
            source.replace(/;\s*$/, '');

        /*
         * Your search queries all contain FROM player_logs.
         *
         * If there is already a WHERE clause:
         *
         *     WHERE discord_id ...
         *
         * it becomes:
         *
         *     WHERE server_id IN (...) AND discord_id ...
         */
        if (/\bWHERE\b/i.test(source)) {
            return source.replace(
                /\bWHERE\b/i,
                `WHERE server_id IN (${placeholders}) AND`
            );
        }

        /*
         * If there isn't a WHERE clause, insert one before:
         *
         * GROUP BY
         * ORDER BY
         * LIMIT
         */
        const match =
            source.match(
                /\b(GROUP\s+BY|ORDER\s+BY|LIMIT)\b/i
            );

        if (match) {
            const index =
                match.index;

            return (
                source.slice(0, index) +
                ` WHERE server_id IN (${placeholders}) ` +
                source.slice(index)
            );
        }

        return (
            source +
            ` WHERE server_id IN (${placeholders})`
        );
    }

    return {
        getServerLogDb,
        insertLogIntoShard,
        insertLogsIntoShard,
        query,
        getLogDbDir:() => LOG_DB_DIR
    };
}

// ══════════════════════════════════════════════════════════════════════════════
// PLAYER LOG MIGRATION
// ══════════════════════════════════════════════════════════════════════════════

function setupMigrationTable(db) {
    db.exec(`
        CREATE TABLE IF NOT EXISTS player_logs_migration (
            id INTEGER PRIMARY KEY CHECK(id = 1),

            last_id INTEGER NOT NULL DEFAULT 0,

            migrated_rows INTEGER NOT NULL DEFAULT 0,

            started_at TEXT,

            updated_at TEXT,

            completed_at TEXT,

            status TEXT NOT NULL DEFAULT 'pending'
        );

        INSERT OR IGNORE INTO player_logs_migration (
            id,
            status
        )
        VALUES (
            1,
            'pending'
        );
    `);
}


function getMigrationStatus(db) {
    setupMigrationTable(db);

    const state = db.prepare(`
        SELECT
            last_id,
            migrated_rows,
            started_at,
            updated_at,
            completed_at,
            status
        FROM player_logs_migration
        WHERE id = 1
    `).get();

    const total = db.prepare(`
        SELECT COUNT(*) AS c
        FROM player_logs
    `).get().c;

    return {
        ...state,
        total_rows: total,
        percentage: total > 0
            ? Number(
                ((state.migrated_rows / total) * 100)
                    .toFixed(2)
              )
            : 100
    };
}


let migrationRunning = false;


function migratePlayerLogs(db, options = {}) {
    if (migrationRunning) {
        return;
    }

    migrationRunning = true;

    setupMigrationTable(db);

    const batchSize =
        Number(options.batchSize) || 5000;

    try {
        const state = db.prepare(`
            SELECT *
            FROM player_logs_migration
            WHERE id = 1
        `).get();

        if (state.status === 'completed') {
            migrationRunning = false;
            return;
        }

        if (!state.started_at) {
            db.prepare(`
                UPDATE player_logs_migration
                SET
                    started_at = datetime('now'),
                    updated_at = datetime('now'),
                    status = 'running'
                WHERE id = 1
            `).run();
        } else {
            db.prepare(`
                UPDATE player_logs_migration
                SET
                    status = 'running',
                    updated_at = datetime('now')
                WHERE id = 1
            `).run();
        }

        const rows = db.prepare(`
            SELECT *
            FROM player_logs
            WHERE id > ?
            ORDER BY id ASC
            LIMIT ?
        `).all(
            state.last_id,
            batchSize
        );

        if (!rows.length) {
            db.prepare(`
                UPDATE player_logs_migration
                SET
                    status = 'completed',
                    completed_at = datetime('now'),
                    updated_at = datetime('now')
                WHERE id = 1
            `).run();

            console.log(
                '[LogMigration] Migration completed.'
            );

            migrationRunning = false;
            return;
        }

        const manager = getLogShardManager();

        const inserted =
            manager.insertLogsIntoShard(rows);

        const lastId =
            rows[rows.length - 1].id;

        db.prepare(`
            UPDATE player_logs_migration
            SET
                last_id = ?,
                migrated_rows = migrated_rows + ?,
                updated_at = datetime('now'),
                status = 'running'
            WHERE id = 1
        `).run(
            lastId,
            inserted
        );

        console.log(
            `[LogMigration] Migrated ${inserted} rows. Last ID: ${lastId}`
        );

    } catch (err) {

        console.error(
            '[LogMigration] Error:',
            err
        );

    } finally {
        migrationRunning = false;
    }
}


function startPlayerLogMigration(db) {
    setupMigrationTable(db);

    const state = db.prepare(`
        SELECT status
        FROM player_logs_migration
        WHERE id = 1
    `).get();

    if (state?.status === 'completed') {
        console.log(
            '[LogMigration] Already completed.'
        );

        return;
    }

    console.log(
        '[LogMigration] Background migration started.'
    );

    const run = () => {
        migratePlayerLogs(db, {
            batchSize: 5000
        });

        const status = getMigrationStatus(db);

        if (status.status !== 'completed') {
            setTimeout(run, 100);
        }
    };

    setTimeout(run, 100);
}

module.exports = {
    setupWebDatabase,
    upsertWebUser,
    getUserPermissions,
    getPublicUserPermissions,
    isBackendOnlyPermission,
    SEARCH_COOLDOWN_BYPASS_PERMISSION,
    getUserServerAccess,
    auditLog,
    getLogShardManager,
    migratePlayerLogs,
    startPlayerLogMigration,
    getMigrationStatus
};
