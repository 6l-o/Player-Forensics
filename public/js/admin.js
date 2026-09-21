'use strict';

// ─── Admin panel — viceshow style ──────────────────────────────────────────────
async function loadAdmin(container) {
    const me             = State.user;
    const canManageUsers = me.isMasterAdmin || me.permissions.includes('manage_users');
    const canManageRoles = me.isMasterAdmin || me.permissions.includes('manage_roles');

    container.innerHTML = `
        <div class="vs-admin-tabs">
            <button class="vs-tab-btn active" data-tab="users">
                <i class="fas fa-users"></i> Users
            </button>
            <button class="vs-tab-btn" data-tab="roles">
                <i class="fas fa-shield-halved"></i> Roles
            </button>
            ${me.isMasterAdmin ? `
            <button class="vs-tab-btn" data-tab="audit">
                <i class="fas fa-clock-rotate-left"></i> Audit Log
            </button>` : ''}
        </div>
        <div id="adm-body"></div>
    `;

    const body = document.getElementById('adm-body');

    container.querySelectorAll('.vs-tab-btn').forEach(btn =>
        btn.addEventListener('click', () => {
            container.querySelectorAll('.vs-tab-btn').forEach(b =>
                b.classList.toggle('active', b === btn)
            );

            if (btn.dataset.tab === 'users') {
                renderUsersTab(body, canManageUsers, me);
            } else if (btn.dataset.tab === 'roles') {
                renderRolesTab(body, canManageRoles);
            } else if (btn.dataset.tab === 'audit' && me.isMasterAdmin) {
                renderAuditLogTab(body);
            }
        })
    );

    await renderUsersTab(body, canManageUsers, me);
}

// ══════════════════════════════════════════════════════════════════════════════
// USERS TAB — card grid
// ══════════════════════════════════════════════════════════════════════════════
async function renderUsersTab(container, canManage, me) {
    container.innerHTML =
        '<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>';

    const [users, roles] = await Promise.all([
        api.get('/api/admin/users'),
        api.get('/api/admin/roles'),
    ]);

    if (!users || !roles) return;

    const roleOpts = roles.map(r =>
        `<option value="${r.id}">${escapeHtml(r.name)}</option>`
    ).join('');

    let filterStatus = 'all';
    let searchQ = '';

    function filteredUsers() {
        return users.filter(u => {
            if (
                filterStatus !== 'all' &&
                u.status !== filterStatus
            ) {
                return false;
            }

            if (
                searchQ &&
                !u.username.toLowerCase().includes(searchQ) &&
                !u.discord_id.includes(searchQ)
            ) {
                return false;
            }

            return true;
        });
    }

    function render() {
        const list = filteredUsers();

        document.getElementById('adm-users-grid').innerHTML =
            list.length === 0
                ? `
                    <div class="vs-empty" style="grid-column:1/-1">
                        <i class="fas fa-users-slash"></i>
                        <p>No users found</p>
                    </div>
                  `
                : list
                    .map(u =>
                        renderUserCard(
                            u,
                            canManage,
                            me,
                            roleOpts
                        )
                    )
                    .join('');

        bindUserCardEvents();
    }

    container.innerHTML = `
        <div class="vs-tab-toolbar">
            <div class="vs-search-box">
                <i class="fas fa-magnifying-glass"></i>
                <input
                    id="adm-user-search"
                    class="form-input"
                    placeholder="Search users…"
                    autocomplete="off"
                >
            </div>

            <div class="vs-filter-pills">
                ${['all', 'approved', 'pending', 'banned']
                    .map(s =>
                        `<button
                            class="vs-filter-pill${filterStatus === s ? ' active' : ''}"
                            data-status="${s}"
                        >
                            ${
                                s === 'all'
                                    ? 'All'
                                    : s.charAt(0).toUpperCase() + s.slice(1)
                            }
                        </button>`
                    )
                    .join('')}
            </div>
        </div>

        <div id="adm-users-grid" class="vs-users-grid"></div>
    `;

    render();

    document
        .getElementById('adm-user-search')
        .addEventListener('input', e => {
            searchQ = e.target.value
                .trim()
                .toLowerCase();

            render();
        });

    container
        .querySelectorAll('.vs-filter-pill')
        .forEach(pill =>
            pill.addEventListener('click', () => {
                filterStatus = pill.dataset.status;

                container
                    .querySelectorAll('.vs-filter-pill')
                    .forEach(p =>
                        p.classList.toggle(
                            'active',
                            p === pill
                        )
                    );

                render();
            })
        );

    function bindUserCardEvents() {
        document
            .getElementById('adm-users-grid')
            .querySelectorAll('[data-action]')
            .forEach(btn => {
                btn.addEventListener('click', async e => {
                    e.stopPropagation();

                    const {
                        action,
                        uid
                    } = btn.dataset;

                    const user = users.find(
                        u =>
                            String(u.id) ===
                            String(uid)
                    );

                    if (!user) return;

                    if (action === 'view') {
                        showUserPopup(
                            user,
                            roles,
                            canManage,
                            me,
                            refreshTab
                        );
                        return;
                    }

                    if (action === 'approve') {
                        await doUpdateUser(
                            uid,
                            {
                                status: 'approved'
                            },
                            'Approved'
                        );
                    } else if (action === 'ban') {
                        await confirmThen(
                            `Ban ${user.username}?`,
                            'They will lose access immediately.',
                            'Ban',
                            'danger',
                            () =>
                                doUpdateUser(
                                    uid,
                                    {
                                        status: 'banned'
                                    },
                                    'Banned'
                                )
                        );
                    } else if (action === 'delete') {
                        await confirmThen(
                            `Delete ${user.username}?`,
                            'This cannot be undone.',
                            'Delete',
                            'danger',
                            async () => {
                                await api.delete(
                                    `/api/admin/users/${uid}`
                                );

                                toast(
                                    'Deleted',
                                    'success'
                                );

                                await refreshTab();
                            }
                        );
                    }
                });
            });

        document
            .getElementById('adm-users-grid')
            .querySelectorAll('.vs-user-card')
            .forEach(card => {
                card.addEventListener('click', e => {
                    if (
                        e.target.closest(
                            '[data-action]'
                        )
                    ) {
                        return;
                    }

                    const uid =
                        card.dataset.uid;

                    const user = users.find(
                        u =>
                            String(u.id) === uid
                    );

                    if (user) {
                        showUserPopup(
                            user,
                            roles,
                            canManage,
                            me,
                            refreshTab
                        );
                    }
                });
            });
    }

    async function doUpdateUser(
        uid,
        body,
        label
    ) {
        try {
            await api.patch(
                `/api/admin/users/${uid}`,
                body
            );

            toast(
                `${label} successfully`,
                'success'
            );

            await refreshTab();
        } catch (err) {
            toast(
                err.message,
                'error'
            );
        }
    }

    async function refreshTab() {
        const fresh =
            await api.get(
                '/api/admin/users'
            );

        if (fresh) {
            fresh.forEach(u => {
                const i =
                    users.findIndex(
                        x => x.id === u.id
                    );

                if (i >= 0) {
                    users[i] = u;
                } else {
                    users.push(u);
                }
            });

            render();
        }
    }
}

function renderUserCard(
    u,
    canManage,
    me,
    roleOpts
) {
    const isSelf =
        u.id === me.id;

    const isMaster =
        !!u.is_master_admin;

    const initials =
        (u.username || '?')
            .charAt(0)
            .toUpperCase();

    const statusColor =
        u.status === 'approved'
            ? 'var(--success)'
            : u.status === 'banned'
                ? 'var(--danger)'
                : 'var(--warning)';

    return `
        <div class="vs-user-card" data-uid="${u.id}">
            <div
                class="vs-uc-glow"
                style="background:${statusColor}22"
            ></div>

            <div class="vs-uc-top">
                <div
                    class="vs-uc-avatar"
                    style="background:linear-gradient(
                        135deg,
                        rgba(214,207,194,.1),
                        rgba(214,207,194,.05)
                    )"
                >
                    ${
                        u.avatar
                            ? `
                                <img
                                    src="${escapeHtml(u.avatar)}"
                                    alt=""
                                    onerror="this.style.display='none'"
                                >
                              `
                            : `<span>${initials}</span>`
                    }
                </div>

                <div
                    class="vs-uc-status-dot"
                    style="background:${statusColor}"
                ></div>
            </div>

            <div class="vs-uc-body">
                <div class="vs-uc-name">
                    ${escapeHtml(u.username)}

                    ${
                        isMaster
                            ? `
                                <i
                                    class="fas fa-crown"
                                    style="
                                        color:var(--warning);
                                        font-size:11px;
                                        margin-left:4px
                                    "
                                    title="Master Admin"
                                ></i>
                              `
                            : ''
                    }
                </div>

                <div class="vs-uc-did">
                    ${escapeHtml(u.discord_id)}
                </div>

                <div class="vs-uc-meta">
                    ${
                        u.role_name
                            ? `
                                <span
                                    class="vs-uc-role"
                                    style="
                                        color:${u.role_color};
                                        border-color:${u.role_color}44;
                                        background:${u.role_color}16
                                    "
                                >
                                    ${escapeHtml(u.role_name)}
                                </span>
                              `
                            : `
                                <span class="vs-uc-norole">
                                    No Role
                                </span>
                              `
                    }

                    <span
                        class="badge ${
                            u.status === 'approved'
                                ? 'badge-approved'
                                : u.status === 'banned'
                                    ? 'badge-banned'
                                    : 'badge-pending'
                        }"
                    >
                        ${u.status}
                    </span>
                </div>
            </div>

            ${
                canManage &&
                !isSelf &&
                !isMaster
                    ? `
                        <div class="vs-uc-actions">
                            ${
                                u.status !== 'approved'
                                    ? `
                                        <button
                                            class="vs-uc-btn success"
                                            data-action="approve"
                                            data-uid="${u.id}"
                                            title="Approve"
                                        >
                                            <i class="fas fa-check"></i>
                                        </button>
                                      `
                                    : ''
                            }

                            ${
                                u.status !== 'banned'
                                    ? `
                                        <button
                                            class="vs-uc-btn danger"
                                            data-action="ban"
                                            data-uid="${u.id}"
                                            title="Ban"
                                        >
                                            <i class="fas fa-ban"></i>
                                        </button>
                                      `
                                    : ''
                            }

                            <button
                                class="vs-uc-btn"
                                data-action="view"
                                data-uid="${u.id}"
                                title="View / Edit"
                            >
                                <i class="fas fa-arrow-up-right-from-square"></i>
                            </button>
                        </div>
                      `
                    : `
                        <div class="vs-uc-actions">
                            <button
                                class="vs-uc-btn"
                                data-action="view"
                                data-uid="${u.id}"
                                title="View"
                            >
                                <i class="fas fa-eye"></i>
                            </button>
                        </div>
                      `
            }
        </div>
    `;
}

function showUserPopup(
    user,
    roles,
    canManage,
    me,
    onSave
) {
    const isSelf =
        user.id === me.id;

    const isMaster =
        !!user.is_master_admin;

    const statusColor =
        user.status === 'approved'
            ? 'var(--success)'
            : user.status === 'banned'
                ? 'var(--danger)'
                : 'var(--warning)';

    const roleOpts =
        roles.map(r =>
            `<option
                value="${r.id}"
                ${user.role_id === r.id ? 'selected' : ''}
            >
                ${escapeHtml(r.name)}
            </option>`
        ).join('');

    showModal(
        user.username,

        `
            <div class="vs-popup-user">
                <div
                    class="vs-pu-banner"
                    style="
                        background:
                        linear-gradient(
                            135deg,
                            ${statusColor}18,
                            transparent
                        )
                    "
                ></div>

                <div class="vs-pu-head">
                    <div class="vs-pu-avatar">
                        ${
                            user.avatar
                                ? `
                                    <img
                                        src="${escapeHtml(user.avatar)}"
                                        alt=""
                                    >
                                  `
                                : `
                                    <span>
                                        ${(user.username || '?')
                                            .charAt(0)
                                            .toUpperCase()}
                                    </span>
                                  `
                        }
                    </div>

                    <div class="vs-pu-info">
                        <div class="vs-pu-name">
                            ${escapeHtml(user.username)}

                            ${
                                isMaster
                                    ? `
                                        &nbsp;
                                        <i
                                            class="fas fa-crown"
                                            style="color:var(--warning)"
                                        ></i>
                                      `
                                    : ''
                            }

                            ${
                                isSelf
                                    ? `
                                        &nbsp;
                                        <span
                                            style="
                                                font-size:11px;
                                                color:var(--tx-3)
                                            "
                                        >
                                            (you)
                                        </span>
                                      `
                                    : ''
                            }
                        </div>

                        <div class="vs-pu-did">
                            ${escapeHtml(user.discord_id)}
                        </div>

                        <div
                            style="
                                margin-top:6px;
                                display:flex;
                                gap:6px;
                                flex-wrap:wrap
                            "
                        >
                            <span
                                class="badge ${
                                    user.status === 'approved'
                                        ? 'badge-approved'
                                        : user.status === 'banned'
                                            ? 'badge-banned'
                                            : 'badge-pending'
                                }"
                            >
                                ${user.status}
                            </span>

                            ${
                                user.role_name
                                    ? `
                                        <span
                                            class="badge"
                                            style="
                                                background:${user.role_color}22;
                                                color:${user.role_color};
                                                border:
                                                    1px solid
                                                    ${user.role_color}44
                                            "
                                        >
                                            ${escapeHtml(user.role_name)}
                                        </span>
                                      `
                                    : ''
                            }
                        </div>
                    </div>
                </div>

                <div class="vs-pu-dates">
                    <div class="vs-pu-date-item">
                        <span class="vs-pu-date-label">
                            Joined
                        </span>
                        <span>
                            ${fmtDate(user.created_at)}
                        </span>
                    </div>

                    <div class="vs-pu-date-item">
                        <span class="vs-pu-date-label">
                            Last Login
                        </span>
                        <span>
                            ${fmtDate(user.last_login)}
                        </span>
                    </div>

                    ${
                        user.approved_at
                            ? `
                                <div class="vs-pu-date-item">
                                    <span class="vs-pu-date-label">
                                        Approved
                                    </span>
                                    <span>
                                        ${fmtDate(user.approved_at)}
                                    </span>
                                </div>
                              `
                            : ''
                    }
                </div>

                ${
                    canManage &&
                    !isSelf &&
                    !isMaster
                        ? `
                            <div class="vs-pu-edit">
                                <div class="form-row">
                                    <label class="form-label">
                                        Status
                                    </label>

                                    <select
                                        id="pu-status"
                                        class="form-select"
                                    >
                                        <option
                                            value="pending"
                                            ${user.status === 'pending' ? 'selected' : ''}
                                        >
                                            Pending
                                        </option>

                                        <option
                                            value="approved"
                                            ${user.status === 'approved' ? 'selected' : ''}
                                        >
                                            Approved
                                        </option>

                                        <option
                                            value="banned"
                                            ${user.status === 'banned' ? 'selected' : ''}
                                        >
                                            Banned
                                        </option>
                                    </select>
                                </div>

                                <div class="form-row">
                                    <label class="form-label">
                                        Role
                                    </label>

                                    <select
                                        id="pu-role"
                                        class="form-select"
                                    >
                                        <option value="">
                                            — No Role —
                                        </option>

                                        ${roleOpts}
                                    </select>
                                </div>
                            </div>
                          `
                        : ''
                }
            </div>
        `,

        canManage &&
        !isSelf &&
        !isMaster
            ? [
                {
                    label: 'Delete',
                    type: 'danger',
                    action: async () => {
                        closeModal();

                        confirmThen(
                            `Delete ${user.username}?`,
                            'Cannot be undone.',
                            'Delete',
                            'danger',
                            async () => {
                                await api.delete(
                                    `/api/admin/users/${user.id}`
                                );

                                toast(
                                    'Deleted',
                                    'success'
                                );

                                await onSave();
                            }
                        );
                    }
                },

                {
                    label: 'Save',
                    type: 'primary',
                    action: async () => {
                        const status =
                            document.getElementById(
                                'pu-status'
                            ).value;

                        const role_id =
                            document.getElementById(
                                'pu-role'
                            ).value;

                        try {
                            await api.patch(
                                `/api/admin/users/${user.id}`,
                                {
                                    status,
                                    role_id:
                                        role_id
                                            ? parseInt(
                                                role_id,
                                                10
                                            )
                                            : null
                                }
                            );

                            toast(
                                'Saved',
                                'success'
                            );

                            closeModal();

                            await onSave();
                        } catch (err) {
                            toast(
                                err.message,
                                'error'
                            );
                        }
                    }
                }
            ]
            : [
                {
                    label: 'Close',
                    type: 'ghost',
                    action: closeModal
                }
            ]
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// ROLES TAB — card grid
// ══════════════════════════════════════════════════════════════════════════════
let _selectedRoleId = null;

async function renderRolesTab(
    container,
    canManage
) {
    container.innerHTML =
        '<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>';

    const [
        roles,
        allPerms,
        allServers
    ] = await Promise.all([
        api.get('/api/admin/roles'),
        api.get('/api/admin/permissions'),
        api.get('/api/servers'),
    ]);

    if (!roles || !allPerms) return;

    container.innerHTML = `
        <div class="vs-roles-layout">
            <div class="vs-roles-sidebar">
                <div class="vs-roles-sidebar-head">
                    <span>
                        Roles
                        <span class="vs-roles-count">
                            ${roles.length}
                        </span>
                    </span>

                    ${
                        canManage
                            ? `
                                <button
                                    id="new-role-btn"
                                    class="btn btn-primary btn-sm"
                                >
                                    <i class="fas fa-plus"></i>
                                    New
                                </button>
                              `
                            : ''
                    }
                </div>

                <div
                    id="vs-role-list"
                    class="vs-role-list"
                >
                    ${
                        roles.length === 0
                            ? `
                                <div
                                    class="vs-empty"
                                    style="padding:24px"
                                >
                                    <i class="fas fa-tag"></i>
                                    <p>No roles yet</p>
                                </div>
                              `
                            : roles
                                .map(r => `
                                    <div
                                        class="vs-role-item${
                                            _selectedRoleId === r.id
                                                ? ' active'
                                                : ''
                                        }"
                                        data-rid="${r.id}"
                                    >
                                        <div
                                            class="vs-role-dot"
                                            style="
                                                background:
                                                ${escapeHtml(r.color)}
                                            "
                                        ></div>

                                        <div
                                            class="vs-role-item-body"
                                        >
                                            <div
                                                class="vs-role-item-name"
                                            >
                                                ${escapeHtml(r.name)}
                                            </div>

                                            <div
                                                class="vs-role-item-count"
                                            >
                                                ${r.user_count}
                                                user${
                                                    r.user_count !== 1
                                                        ? 's'
                                                        : ''
                                                }
                                            </div>
                                        </div>

                                        <div
                                            class="vs-role-item-arrow"
                                        >
                                            <i
                                                class="fas fa-chevron-right"
                                            ></i>
                                        </div>
                                    </div>
                                `)
                                .join('')
                    }
                </div>
            </div>

            <div
                id="vs-role-editor"
                class="vs-role-editor"
            >
                <div class="vs-role-editor-empty">
                    <i class="fas fa-shield-halved"></i>
                    <p>Select a role to edit</p>
                </div>
            </div>
        </div>
    `;

    if (canManage) {
        document
            .getElementById('new-role-btn')
            ?.addEventListener(
                'click',
                () =>
                    showCreateRoleModal(
                        () =>
                            renderRolesTab(
                                container,
                                canManage
                            )
                    )
            );
    }

    document
        .getElementById('vs-role-list')
        .addEventListener(
            'click',
            async e => {
                const item =
                    e.target.closest(
                        '[data-rid]'
                    );

                if (!item) return;

                _selectedRoleId =
                    parseInt(
                        item.dataset.rid,
                        10
                    );

                document
                    .querySelectorAll(
                        '.vs-role-item'
                    )
                    .forEach(i =>
                        i.classList.toggle(
                            'active',
                            parseInt(
                                i.dataset.rid,
                                10
                            ) ===
                                _selectedRoleId
                        )
                    );

                await renderRoleEditor(
                    document.getElementById(
                        'vs-role-editor'
                    ),
                    _selectedRoleId,
                    allPerms,
                    allServers || [],
                    canManage,
                    container
                );
            }
        );

    if (
        _selectedRoleId &&
        roles.find(
            r => r.id === _selectedRoleId
        )
    ) {
        document
            .querySelector(
                `[data-rid="${_selectedRoleId}"]`
            )
            ?.classList.add('active');

        await renderRoleEditor(
            document.getElementById(
                'vs-role-editor'
            ),
            _selectedRoleId,
            allPerms,
            allServers || [],
            canManage,
            container
        );
    }
}

async function renderRoleEditor(
    editor,
    roleId,
    allPerms,
    allServers,
    canManage,
    container
) {
    editor.innerHTML =
        '<div class="loading-row"><i class="fas fa-circle-notch fa-spin"></i></div>';

    const role =
        await api.get(
            `/api/admin/roles/${roleId}`
        );

    if (!role) return;

    const byCategory = {};

    for (const p of allPerms) {
        (
            byCategory[p.category] ??=
            []
        ).push(p);
    }

    const permHTML =
        Object.entries(byCategory)
            .map(
                ([cat, perms]) => `
                    <div class="vs-perm-section">
                        <div class="vs-perm-cat">
                            ${escapeHtml(cat)}
                        </div>

                        <div class="vs-perm-grid">
                            ${
                                perms
                                    .map(
                                        p => `
                                            <label
                                                class="vs-check-row${
                                                    role.permissions.includes(
                                                        p.name
                                                    )
                                                        ? ' checked'
                                                        : ''
                                                }"
                                            >
                                                <input
                                                    type="checkbox"
                                                    name="perm"
                                                    value="${escapeHtml(p.name)}"
                                                    ${
                                                        role.permissions.includes(
                                                            p.name
                                                        )
                                                            ? 'checked'
                                                            : ''
                                                    }
                                                    ${
                                                        !canManage
                                                            ? 'disabled'
                                                            : ''
                                                    }
                                                >

                                                <div>
                                                    <div
                                                        class="vs-check-label"
                                                    >
                                                        ${escapeHtml(
                                                            p.label
                                                        )}
                                                    </div>

                                                    <div
                                                        class="vs-check-desc"
                                                    >
                                                        ${escapeHtml(
                                                            p.description ||
                                                                ''
                                                        )}
                                                    </div>
                                                </div>
                                            </label>
                                        `
                                    )
                                    .join('')
                            }
                        </div>
                    </div>
                `
            )
            .join('');

    const srvHTML =
        allServers.length > 0
            ? `
                <div class="vs-perm-section">
                    <div class="vs-perm-cat">
                        Server Access
                    </div>

                    <p
                        class="text-sm text-muted"
                        style="margin-bottom:12px"
                    >
                        Leave all unchecked + grant
                        “View All Servers” to allow all.
                    </p>

                    <div class="vs-perm-grid">
                        ${
                            allServers
                                .map(
                                    s => `
                                        <label
                                            class="vs-check-row${
                                                role.serverAccess.includes(
                                                    s.server_id
                                                )
                                                    ? ' checked'
                                                    : ''
                                            }"
                                        >
                                            <input
                                                type="checkbox"
                                                name="srv"
                                                value="${escapeHtml(
                                                    s.server_id
                                                )}"
                                                ${
                                                    role.serverAccess.includes(
                                                        s.server_id
                                                    )
                                                        ? 'checked'
                                                        : ''
                                                }
                                                ${
                                                    !canManage
                                                        ? 'disabled'
                                                        : ''
                                                }
                                            >

                                            <span
                                                class="vs-check-label"
                                            >
                                                ${escapeHtml(
                                                    s.server_name
                                                )}
                                            </span>
                                        </label>
                                    `
                                )
                                .join('')
                        }
                    </div>
                </div>
              `
            : '';

    editor.innerHTML = `
        <div class="vs-re-header">
            <div class="vs-re-title">
                <div
                    class="vs-role-dot"
                    style="
                        background:${escapeHtml(role.color)};
                        width:14px;
                        height:14px
                    "
                ></div>

                <h3>
                    ${escapeHtml(role.name)}
                </h3>

                <span class="text-muted text-sm">
                    ${role.user_count ?? '?'} users
                </span>
            </div>

            ${
                canManage
                    ? `
                        <div
                            style="
                                display:flex;
                                gap:8px
                            "
                        >
                            <button
                                id="re-edit-btn"
                                class="btn btn-ghost btn-sm"
                            >
                                <i class="fas fa-pen"></i>
                                Edit
                            </button>

                            <button
                                id="re-del-btn"
                                class="btn btn-danger btn-sm"
                            >
                                <i class="fas fa-trash"></i>
                                Delete
                            </button>
                        </div>
                      `
                    : ''
            }
        </div>

        ${
            role.description
                ? `
                    <p
                        class="text-muted text-sm"
                        style="margin-bottom:16px"
                    >
                        ${escapeHtml(
                            role.description
                        )}
                    </p>
                  `
                : ''
        }

        <form id="re-form">
            ${permHTML}
            ${srvHTML}

            ${
                canManage
                    ? `
                        <div style="margin-top:20px">
                            <button
                                type="submit"
                                class="btn btn-primary"
                            >
                                <i class="fas fa-save"></i>
                                Save
                            </button>
                        </div>
                      `
                    : ''
            }
        </form>
    `;

    if (!canManage) return;

    document
        .getElementById('re-edit-btn')
        ?.addEventListener(
            'click',
            () =>
                showEditRoleModal(
                    role,
                    editor,
                    allPerms,
                    allServers,
                    canManage,
                    container
                )
        );

    document
        .getElementById('re-del-btn')
        ?.addEventListener(
            'click',
            () =>
                confirmThen(
                    `Delete role “${role.name}”?`,
                    'Users will lose this role.',
                    'Delete',
                    'danger',
                    async () => {
                        await api.delete(
                            `/api/admin/roles/${roleId}`
                        );

                        toast(
                            'Role deleted',
                            'success'
                        );

                        _selectedRoleId = null;

                        closeModal();

                        await renderRolesTab(
                            container,
                            canManage
                        );
                    }
                )
        );

    document
        .getElementById('re-form')
        .addEventListener(
            'submit',
            async e => {
                e.preventDefault();

                const perms =
                    [
                        ...document.querySelectorAll(
                            'input[name=perm]:checked'
                        )
                    ].map(
                        i => i.value
                    );

                const servers =
                    [
                        ...document.querySelectorAll(
                            'input[name=srv]:checked'
                        )
                    ].map(
                        i => i.value
                    );

                try {
                    await Promise.all([
                        api.put(
                            `/api/admin/roles/${roleId}/permissions`,
                            {
                                permissions: perms
                            }
                        ),

                        api.put(
                            `/api/admin/roles/${roleId}/servers`,
                            {
                                servers
                            }
                        )
                    ]);

                    toast(
                        'Role saved',
                        'success'
                    );
                } catch (err) {
                    toast(
                        err.message,
                        'error'
                    );
                }
            }
        );
}

function showCreateRoleModal(
    onDone
) {
    showModal(
        'Create Role',

        `
            <div class="form-row">
                <label class="form-label">
                    Name
                    <span
                        style="color:var(--danger)"
                    >
                        *
                    </span>
                </label>

                <input
                    id="nr-name"
                    class="form-input"
                    placeholder="Role name…"
                    maxlength="64"
                >
            </div>

            <div class="form-row">
                <label class="form-label">
                    Description
                </label>

                <input
                    id="nr-desc"
                    class="form-input"
                    placeholder="Optional…"
                    maxlength="200"
                >
            </div>

            <div class="form-row">
                <label class="form-label">
                    Color
                </label>

                <div class="color-wrap">
                    <input
                        type="color"
                        id="nr-color"
                        value="#d6cfc2"
                    >

                    <input
                        class="form-input"
                        id="nr-hex"
                        value="#d6cfc2"
                        style="max-width:120px"
                    >
                </div>
            </div>
        `,

        [
            {
                label: 'Cancel',
                type: 'ghost',
                action: closeModal
            },

            {
                label: 'Create',
                type: 'primary',
                action: async () => {
                    const name =
                        document
                            .getElementById(
                                'nr-name'
                            )
                            .value
                            .trim();

                    const desc =
                        document
                            .getElementById(
                                'nr-desc'
                            )
                            .value
                            .trim();

                    const color =
                        document
                            .getElementById(
                                'nr-hex'
                            )
                            .value
                            .trim() ||
                        '#d6cfc2';

                    if (!name) {
                        toast(
                            'Name required',
                            'error'
                        );
                        return;
                    }

                    try {
                        await api.post(
                            '/api/admin/roles',
                            {
                                name,
                                description:
                                    desc ||
                                    null,
                                color
                            }
                        );

                        toast(
                            `Role “${name}” created`,
                            'success'
                        );

                        closeModal();

                        await onDone();
                    } catch (err) {
                        toast(
                            err.message,
                            'error'
                        );
                    }
                }
            }
        ]
    );

    syncColor(
        'nr-color',
        'nr-hex'
    );
}

function showEditRoleModal(
    role,
    editor,
    allPerms,
    allServers,
    canManage,
    container
) {
    showModal(
        `Edit: ${escapeHtml(role.name)}`,

        `
            <div class="form-row">
                <label class="form-label">
                    Name
                </label>

                <input
                    id="er-name"
                    class="form-input"
                    value="${escapeHtml(role.name)}"
                    maxlength="64"
                >
            </div>

            <div class="form-row">
                <label class="form-label">
                    Description
                </label>

                <input
                    id="er-desc"
                    class="form-input"
                    value="${escapeHtml(
                        role.description || ''
                    )}"
                    maxlength="200"
                >
            </div>

            <div class="form-row">
                <label class="form-label">
                    Color
                </label>

                <div class="color-wrap">
                    <input
                        type="color"
                        id="er-color"
                        value="${escapeHtml(role.color)}"
                    >

                    <input
                        class="form-input"
                        id="er-hex"
                        value="${escapeHtml(role.color)}"
                        style="max-width:120px"
                    >
                </div>
            </div>
        `,

        [
            {
                label: 'Cancel',
                type: 'ghost',
                action: closeModal
            },

            {
                label: 'Save',
                type: 'primary',
                action: async () => {
                    try {
                        await api.patch(
                            `/api/admin/roles/${role.id}`,
                            {
                                name:
                                    document
                                        .getElementById(
                                            'er-name'
                                        )
                                        .value
                                        .trim(),

                                description:
                                    document
                                        .getElementById(
                                            'er-desc'
                                        )
                                        .value
                                        .trim() ||
                                    null,

                                color:
                                    document
                                        .getElementById(
                                            'er-hex'
                                        )
                                        .value
                                        .trim() ||
                                    role.color
                            }
                        );

                        toast(
                            'Role updated',
                            'success'
                        );

                        closeModal();

                        await renderRolesTab(
                            container,
                            canManage
                        );
                    } catch (err) {
                        toast(
                            err.message,
                            'error'
                        );
                    }
                }
            }
        ]
    );

    syncColor(
        'er-color',
        'er-hex'
    );
}

function syncColor(
    pickerId,
    hexId
) {
    document
        .getElementById(pickerId)
        ?.addEventListener(
            'input',
            e => {
                document.getElementById(
                    hexId
                ).value =
                    e.target.value;
            }
        );

    document
        .getElementById(hexId)
        ?.addEventListener(
            'input',
            e => {
                if (
                    /^#[0-9a-f]{6}$/i.test(
                        e.target.value
                    )
                ) {
                    document.getElementById(
                        pickerId
                    ).value =
                        e.target.value;
                }
            }
        );
}

window.loadAdmin = loadAdmin;

// ══════════════════════════════════════════════════════════════════════════════
// AUDIT LOG TAB — MASTER ADMIN ONLY
// ══════════════════════════════════════════════════════════════════════════════

async function renderAuditLogTab(container) {
    const me = State.user;

    // Frontend protection.
    // Backend also independently enforces master-admin access.
    if (!me || !me.isMasterAdmin) {
        container.innerHTML = `
            <div class="vs-empty">
                <i class="fas fa-lock"></i>
                <p>Master Admin access required</p>
            </div>
        `;
        return;
    }

    let page = 0;
    const limit = 50;

    let filters = {
        search: '',
        action: '',
        user_id: '',
        from: '',
        to: ''
    };

    let actions = [];

    container.innerHTML = `
        <div class="vs-audit">

            <div class="vs-tab-toolbar">

                <div class="vs-search-box">
                    <i class="fas fa-magnifying-glass"></i>
                    <input
                        id="audit-search"
                        class="form-input"
                        placeholder="Search audit logs..."
                        autocomplete="off">
                </div>

                <select id="audit-action" class="form-select" style="max-width:220px">
                    <option value="">All actions</option>
                </select>

                <input
                    id="audit-from"
                    class="form-input"
                    type="date"
                    title="From date">

                <input
                    id="audit-to"
                    class="form-input"
                    type="date"
                    title="To date">

                <button
                    id="audit-refresh"
                    class="btn btn-ghost btn-sm"
                    title="Refresh">
                    <i class="fas fa-rotate"></i>
                </button>

            </div>

            <div
                id="audit-summary"
                class="text-muted text-sm"
                style="margin:10px 0 14px">
                Loading...
            </div>

            <div
                id="audit-table-wrap"
                style="overflow-x:auto">
            </div>

            <div
                id="audit-pagination"
                style="
                    display:flex;
                    align-items:center;
                    justify-content:space-between;
                    gap:10px;
                    margin-top:14px">
            </div>

        </div>
    `;

    const searchInput = document.getElementById('audit-search');
    const actionSelect = document.getElementById('audit-action');
    const fromInput = document.getElementById('audit-from');
    const toInput = document.getElementById('audit-to');
    const refreshBtn = document.getElementById('audit-refresh');

    async function load() {
        const params = new URLSearchParams();

        params.set('limit', String(limit));
        params.set('offset', String(page * limit));

        if (filters.search) {
            params.set('search', filters.search);
        }

        if (filters.action) {
            params.set('action', filters.action);
        }

        if (filters.user_id) {
            params.set('user_id', filters.user_id);
        }

        if (filters.from) {
            params.set('from', filters.from);
        }

        if (filters.to) {
            params.set('to', filters.to);
        }

        const tableWrap =
            document.getElementById('audit-table-wrap');

        tableWrap.innerHTML = `
            <div class="loading-row">
                <i class="fas fa-circle-notch fa-spin"></i>
                Loading audit logs...
            </div>
        `;

        try {
            const data = await api.get(
                `/api/admin/audit-log?${params.toString()}`
            );

            if (!data) return;

            actions = Array.isArray(data.actions)
                ? data.actions
                : [];

            updateActionOptions();

            renderRows(data.rows || []);
            renderPagination(data.total || 0);

            document.getElementById('audit-summary').textContent =
                `${Number(data.total || 0).toLocaleString()} audit event${data.total === 1 ? '' : 's'}`;

        } catch (err) {
            tableWrap.innerHTML = `
                <div class="vs-empty">
                    <i class="fas fa-triangle-exclamation"></i>
                    <p>${escapeHtml(err.message || 'Failed to load audit logs')}</p>
                </div>
            `;

            document.getElementById('audit-summary').textContent =
                'Failed to load audit logs';
        }
    }

    function updateActionOptions() {
        const current = filters.action;

        actionSelect.innerHTML = `
            <option value="">All actions</option>
            ${actions.map(action => `
                <option
                    value="${escapeHtml(action)}"
                    ${action === current ? 'selected' : ''}>
                    ${escapeHtml(formatAuditAction(action))}
                </option>
            `).join('')}
        `;
    }

    function renderRows(rows) {
        const tableWrap =
            document.getElementById('audit-table-wrap');

        if (!rows.length) {
            tableWrap.innerHTML = `
                <div class="vs-empty">
                    <i class="fas fa-clock-rotate-left"></i>
                    <p>No audit events found</p>
                </div>
            `;
            return;
        }

        tableWrap.innerHTML = `
            <table class="vs-audit-table" style="
                width:100%;
                border-collapse:collapse;
                min-width:1000px">

                <thead>
                    <tr>
                        <th style="text-align:left;padding:10px">Time</th>
                        <th style="text-align:left;padding:10px">User</th>
                        <th style="text-align:left;padding:10px">Action</th>
                        <th style="text-align:left;padding:10px">Target</th>
                        <th style="text-align:left;padding:10px">Details</th>
                        <th style="text-align:left;padding:10px">IP</th>
                    </tr>
                </thead>

                <tbody>
                    ${rows.map(renderAuditRow).join('')}
                </tbody>

            </table>
        `;

tableWrap
    .querySelectorAll('.audit-details-btn')
    .forEach(btn => {
        btn.addEventListener('click', () => {

            const rowId = btn.dataset.auditId;

            const row = rows.find(
                r => String(r.id) === String(rowId)
            );

            if (!row) {
                toast('Audit record not found', 'error');
                return;
            }

            showAuditDetails(row.details);
        });
    });
    }

    function renderAuditRow(row) {
        const actionClass =
            getAuditActionClass(row.action);

        let detailsText = row.details || '';

        try {
            const parsed = JSON.parse(row.details);

            if (parsed && typeof parsed === 'object') {
                detailsText =
                    Object.entries(parsed)
                        .map(([key, value]) =>
                            `${key}: ${typeof value === 'object'
                                ? JSON.stringify(value)
                                : String(value)}`
                        )
                        .join(' • ');
            }
        } catch (_) {}

        const detailsEncoded =
            encodeURIComponent(row.details || '');

        return `
            <tr>

                <td style="
                    padding:10px;
                    white-space:nowrap;
                    color:var(--tx-2)">
                    ${escapeHtml(fmtDate(row.created_at))}
                </td>

                <td style="padding:10px">
                    <div style="
                        display:flex;
                        align-items:center;
                        gap:8px">

                        <div style="
                            width:30px;
                            height:30px;
                            border-radius:50%;
                            overflow:hidden;
                            display:flex;
                            align-items:center;
                            justify-content:center;
                            background:rgba(214,207,194,.08)">

                            ${row.avatar
                                ? `<img
                                    src="${escapeHtml(row.avatar)}"
                                    style="width:100%;height:100%;object-fit:cover"
                                    onerror="this.style.display='none'">`
                                : `<span>
                                    ${escapeHtml(
                                        (row.username || '?')
                                            .charAt(0)
                                            .toUpperCase()
                                    )}
                                </span>`
                            }

                        </div>

                        <div>
                            <div style="font-weight:600">
                                ${escapeHtml(row.username || 'Deleted User')}
                            </div>

                            ${row.discord_id
                                ? `<div class="text-muted text-sm">
                                    ${escapeHtml(row.discord_id)}
                                </div>`
                                : ''
                            }
                        </div>

                    </div>
                </td>

                <td style="padding:10px">
                    <span class="badge ${actionClass}">
                        ${escapeHtml(
                            formatAuditAction(row.action)
                        )}
                    </span>
                </td>

                <td style="padding:10px">
                    <code>${escapeHtml(row.target || '—')}</code>
                </td>

<td style="padding:10px;max-width:420px">

    ${row.details
        ? `
            <button
                type="button"
                class="btn btn-ghost btn-sm audit-details-btn"
                data-audit-id="${escapeHtml(String(row.id))}"
                style="max-width:100%">
                <i class="fas fa-eye"></i>
                View
            </button>

            
          `
        : '<span class="text-muted">—</span>'
    }

</td>

                <td style="padding:10px">
                    <code>${escapeHtml(row.ip_addr || '—')}</code>
                </td>

            </tr>
        `;
    }

    function renderPagination(total) {
        const pagination =
            document.getElementById('audit-pagination');

        const totalPages =
            Math.max(1, Math.ceil(total / limit));

        const currentPage = page + 1;

        pagination.innerHTML = `
            <div class="text-muted text-sm">
                Page ${currentPage} of ${totalPages}
            </div>

            <div style="display:flex;gap:6px">

                <button
                    id="audit-prev"
                    class="btn btn-ghost btn-sm"
                    ${page <= 0 ? 'disabled' : ''}>
                    <i class="fas fa-chevron-left"></i>
                    Previous
                </button>

                <button
                    id="audit-next"
                    class="btn btn-ghost btn-sm"
                    ${page >= totalPages - 1 ? 'disabled' : ''}>
                    Next
                    <i class="fas fa-chevron-right"></i>
                </button>

            </div>
        `;

        document
            .getElementById('audit-prev')
            ?.addEventListener('click', async () => {
                if (page <= 0) return;

                page--;
                await load();
            });

        document
            .getElementById('audit-next')
            ?.addEventListener('click', async () => {
                if (page >= totalPages - 1) return;

                page++;
                await load();
            });
    }

    searchInput.addEventListener('input', debounceAudit(async () => {
        filters.search =
            searchInput.value.trim();

        page = 0;

        await load();
    }, 350));

    actionSelect.addEventListener('change', async () => {
        filters.action =
            actionSelect.value;

        page = 0;

        await load();
    });

    fromInput.addEventListener('change', async () => {
        filters.from =
            fromInput.value;

        page = 0;

        await load();
    });

    toInput.addEventListener('change', async () => {
        filters.to =
            toInput.value;

        page = 0;

        await load();
    });

    refreshBtn.addEventListener('click', async () => {
        await load();
    });

    await load();
}


// ─────────────────────────────────────────────────────────────────────────────
// Audit helpers
// ─────────────────────────────────────────────────────────────────────────────

function formatAuditAction(action) {
    if (!action) return 'Unknown';

    return String(action)
        .replace(/_/g, ' ')
        .replace(/\b\w/g, c => c.toUpperCase());
}

function getAuditActionClass(action) {
    const a = String(action || '').toLowerCase();

    if (
        a.includes('delete') ||
        a.includes('ban')
    ) {
        return 'badge-banned';
    }

    if (
        a.includes('search') ||
        a.includes('view')
    ) {
        return 'badge-approved';
    }

    return 'badge-pending';
}

function debounceAudit(fn, delay) {
    let timer = null;

    return (...args) => {
        clearTimeout(timer);

        timer = setTimeout(
            () => fn(...args),
            delay
        );
    };
}

function showAuditDetails(details) {
    let parsed = details;

    // SQLite returns details as TEXT, so convert JSON text
    // back into an object before displaying it.
    if (typeof parsed === 'string') {
        try {
            parsed = JSON.parse(parsed);
        } catch (_) {
            // Keep as normal text if it isn't JSON.
        }
    }

    let html = '';

    if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed)
    ) {
        html = `
            <div class="audit-details-list">
                ${Object.entries(parsed)
                    .map(([key, value]) => {

                        let displayValue;

                        if (
                            value !== null &&
                            typeof value === 'object'
                        ) {
                            displayValue =
                                JSON.stringify(value, null, 2);
                        } else {
                            displayValue =
                                String(value ?? '—');
                        }

                        return `
                            <div class="audit-detail-row">

                                <div class="audit-detail-key">
                                    ${escapeHtml(
                                        formatAuditDetailKey(key)
                                    )}
                                </div>

                                <div class="audit-detail-value">
                                    ${escapeHtml(displayValue)}
                                </div>

                            </div>
                        `;
                    })
                    .join('')}
            </div>
        `;
    } else {
        html = `
            <div class="audit-detail-raw">
                <pre>${escapeHtml(
                    String(parsed ?? '')
                )}</pre>
            </div>
        `;
    }

    showModal(
        'Audit Details',
        html,
        [
            {
                label: 'Close',
                type: 'ghost',
                action: closeModal
            }
        ]
    );
}


function formatAuditDetailKey(key) {
    return String(key)
        .replace(/([A-Z])/g, ' $1')
        .replace(/[_-]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .replace(/\b\w/g, c => c.toUpperCase());
}

function confirmThen(
    title,
    msg,
    label,
    type,
    fn
) {
    showModal(
        title,

        `<p class="text-muted">${escapeHtml(msg)}</p>`,

        [
            {
                label: 'Cancel',
                type: 'ghost',
                action: closeModal
            },

            {
                label,
                type,
                action: fn
            }
        ]
    );
}

window.loadAdmin =
    loadAdmin;