// Identities: cIAM directory interface for Users, Groups & Roles, and Agent Grants.
// - Bundled Ory: full lifecycle management (create, edit, reset password, revoke
//   sessions, delete, custom groups & membership) with server-side last-admin guards.
// - BYO IdPs (Keycloak, external Ory): strictly read-only hydration on startup,
//   periodically, and on demand, with a categorized group/role import picker.

import { html, raw, put, list, count, day, clock, host, fromName } from '../lib/html.js';
import { get, post, put as putJSON, del, plain } from '../lib/api.js';
import { page, loading, loadFailed, mark, problem, announce, narrow, keepFocus } from '../lib/ui.js';
import { href } from '../lib/router.js';

/**
 * @typedef {{ id: string, identityId?: string, status?: string, localProfile?: boolean, email?: string, phone?: string,
 *   relationship?: string, notes?: string, username?: string, firstName?: string, lastName?: string,
 *   displayName: string, groups: string[], disabled?: boolean, enrolled: boolean, voiceEnrolledAt?: string,
 *   faceEnrolledAt?: string, firstSeenAt?: string, lastSeenAt?: string, lastZone?: string, sightingCount?: number,
 *   snapshotRef?: string, snapshotCount?: number, createdAt?: string, issuer?: string, delegationCount: number, aliasCount: number }} DirUser
 * @typedef {{ name: string, kind: 'system'|'realm_role'|'group'|'custom', description?: string, memberCount: number,
 *   permissions: string[], permissionCount: number, selected: boolean, ignored: boolean, isNew: boolean, isSystem: boolean, isCustom: boolean }} DirGroup
 * @typedef {{ keycloakBaseUrl?: string, keycloakRealm?: string, keycloakAdminRealm?: string, clientId?: string,
 *   clientSecretConfigured: boolean, secretsKeyReady: boolean, syncAllGroups: boolean, selectedGroups: string[], ignoredGroups: string[] }} DirConfig
 * @typedef {{ mode: 'bundled'|'readonly'|'oidc-only', source: string, writable: boolean, configured: boolean, adminRole: string,
 *   lastSyncedAt?: string, lastError?: string, newGroupsCount: number, newGroups?: any[], config: DirConfig, users: DirUser[], groups: DirGroup[] }} Directory
 * @typedef {{ id: string, identityId: string, agent: string, permissions: string[], grantedBy: string, grantedAt: string, revokedAt?: string, expiresAt?: string, zones?: string[], ceiling?: string }} Delegation
 */

const SOURCE_LABELS = {
  'bundled-ory': 'Built-in Ory',
  ory: 'External Ory',
  keycloak: 'Keycloak',
  oidc: 'OIDC provider',
  none: 'Not connected',
};

const PICKER_CATEGORIES = [
  { key: 'system', label: 'System access roles', desc: 'Control who can manage attest, submit sensor evidence, or ask for decisions.' },
  { key: 'realm_role', label: 'Realm roles', desc: 'Roles defined in your Keycloak realm that can be bound in Policy.' },
  { key: 'group', label: 'Groups', desc: 'User groups hydrated from your directory (e.g. resident, kids, ops-engineer).' },
];

const st = {
  /** @type {Directory|null} */ dir: null,
  /** @type {Delegation[]} */ delegations: [],
  /** @type {any[]} */ integrations: [],
  /** @type {any} */ policy: null,
  publicUrl: '',
  tab: 'users',
  q: '',
  error: '',
  actionErr: '',
  actionMsg: '',
  syncing: false,
  /** @type {HTMLElement|null} */ main: null,
  /** @type {string|null} */ sel: null,
  /** @type {string|null} */ selUnk: null,
  /** @type {string|null} */ selGroup: null,
  /** @type {Record<string, any[]>} */ galleryCache: {},
  /** @type {string} */ galleryLoading: '',
  pushed: false,
  pollTimer: /** @type {any} */ (null),
  /** @type {string|null} */ groupEditUser: null,
  /** @type {Set<string>} */ draftUserGroups: new Set(),
  /** @type {string|null} */ memberEditGroup: null,
  /** @type {Set<string>} */ draftGroupMembers: new Set(),
  grantOpen: false,
  /** @type {{ type: string, busy: boolean, error: string, data: any }} */
  modal: { type: '', busy: false, error: '', data: null },
};

const userName = (/** @type {DirUser} */ u) => u.displayName || u.email || u.username || u.id;
const sourceLabel = (/** @type {string} */ s) => SOURCE_LABELS[/** @type {keyof SOURCE_LABELS} */ (s)] || s;
const voiceSvg = raw('<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M6 2v8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>');
const noVoiceSvg = raw('<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M6 2v8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" opacity=".4"/></svg>');

/** @type {import('../lib/shell.js').Screen} */
export const identities = {
  id: 'identities',
  show(main, route) {
    const fresh = main.dataset.shown !== 'identities';
    st.main = main;
    main.dataset.shown = 'identities';
    st.pushed = !!route.id;
    if (route.query?.get('tab') === 'groups') st.tab = 'groups';
    else if (route.query?.get('tab') === 'unrecognized') st.tab = 'unrecognized';
    else if (route.query?.get('tab') === 'users' || route.query?.get('tab') === 'people') st.tab = 'users';
    if (route.id && st.tab === 'groups') st.selGroup = route.id;
    else if (route.id && st.tab === 'unrecognized') st.selUnk = route.id;
    else if (route.id) st.sel = route.id;
    startPolling();
    if (fresh || !st.dir) load();
    else draw();
    if (route.id && narrow()) {
      /** @type {HTMLElement|null} */ (main.querySelector('.detail'))?.focus({ preventScroll: true });
      scrollTo(0, 0);
    }
  },
  items: () => (st.dir?.users || []).map((u) => ({ label: userName(u), href: href('identities', u.id), group: u.status === 'unrecognized' ? 'Unrecognized' : 'Identities' })),
  attention: () => {
    const n = (st.dir?.users || []).filter((u) => u.status === 'unrecognized').length;
    return n ? `${n} unrecognized` : '';
  },
};

function startPolling() {
  if (st.pollTimer) return;
  st.pollTimer = setInterval(async () => {
    if (!st.main || st.main.dataset.shown !== 'identities') {
      clearInterval(st.pollTimer);
      st.pollTimer = null;
      return;
    }
    if (st.modal.type || st.grantOpen) return;
    const active = document.activeElement;
    if (active && (active.tagName === 'INPUT' || active.tagName === 'SELECT' || active.tagName === 'TEXTAREA')) return;
    try {
      const [dir, delegations] = await Promise.all([get('/v1/directory'), get('/v1/delegations')]);
      st.dir = dir;
      st.delegations = delegations || [];
      draw();
    } catch { /* silent background poll */ }
  }, 5000);
}

async function load() {
  st.error = '';
  st.actionErr = '';
  draw();
  try {
    const [dir, delegations, policy, pub] = await Promise.all([
      get('/v1/directory'),
      get('/v1/delegations'),
      get('/v1/settings/policy'),
      get('/v1/settings/public-url'),
    ]);
    st.dir = dir;
    st.delegations = delegations || [];
    st.policy = policy || {};
    st.publicUrl = pub?.publicUrl || '';
    try { st.integrations = await get('/v1/integrations') || []; } catch { st.integrations = []; }
    st.groupEditUser = null;
    st.memberEditGroup = null;
  } catch (e) {
    st.error = plain(e);
  }
  draw();
}

/** @param {string|undefined} identityId */
function liveDelegations(identityId) {
  if (!identityId) return [];
  const now = Date.now();
  return st.delegations.filter((d) => d.identityId === identityId && !d.revokedAt && !(d.expiresAt && Date.parse(d.expiresAt) <= now));
}

function draw() {
  if (!st.main || st.main.dataset.shown !== 'identities') return;
  keepFocus(() => put(/** @type {HTMLElement} */ (st.main), view()));
  wire(/** @type {HTMLElement} */ (st.main));
}

function view() {
  const lede = 'Manage users, groups, roles, and agent grants. Built-in Ory is managed right here; external identity providers stay strictly read-only.';
  const back = { href: href('identities'), label: 'Identities' };
  if (st.error) return page({ title: 'Identities', lede, master: loadFailed(`Couldn’t load directory. ${st.error}`), detail: '', pushed: false, back });
  if (!st.dir) return page({ title: 'Identities', lede, master: loading(), detail: '', pushed: false, back });

  const dir = st.dir;
  const allUsers = dir.users || [];
  const people = allUsers.filter((u) => u.status !== 'unrecognized');
  const unknowns = allUsers.filter((u) => u.status === 'unrecognized')
    .sort((a, b) => Date.parse(b.lastSeenAt || b.createdAt || '') - Date.parse(a.lastSeenAt || a.createdAt || ''));
  const groups = dir.groups || [];
  const tabs = html`<div class="subtabs" role="tablist">
    <button type="button" class="subtab" role="tab" data-tab="users" aria-selected="${st.tab === 'users'}">People <span class="mono small dim">${people.length}</span></button>
    <button type="button" class="subtab" role="tab" data-tab="unrecognized" aria-selected="${st.tab === 'unrecognized'}">Unrecognized ${unknowns.length ? html`<span class="pill warn">${unknowns.length}</span>` : html`<span class="mono small dim">0</span>`}</button>
    <button type="button" class="subtab" role="tab" data-tab="groups" aria-selected="${st.tab === 'groups'}">Groups &amp; Roles <span class="mono small dim">${groups.length}</span></button>
  </div>`;

  const action = st.tab === 'groups'
    ? html`<button type="button" class="btn primary" data-open-create-group>${dir.writable ? '+ Create group' : '+ Create local group'}</button>`
    : st.tab === 'unrecognized'
      ? html`<button type="button" class="btn" data-dir-refresh>Refresh</button>`
      : html`<span class="chip-list">
          <button type="button" class="btn ${dir.writable ? '' : 'primary'}" data-open-add-profile>+ Add person</button>
          ${dir.writable ? html`<button type="button" class="btn primary" data-open-add-user>+ Add login account</button>` : (dir.source === 'keycloak' && !dir.configured
            ? html`<button type="button" class="btn" data-open-dir-connect>Connect directory</button>`
            : (dir.configured ? html`<button type="button" class="btn" data-dir-sync ${st.syncing ? raw('aria-busy="true" disabled') : ''}>${st.syncing ? 'Syncing…' : 'Sync now'}</button>` : ''))}
        </span>`;

  const extra = html`${tabs}${dirStatusBanner(dir)}`;

  let master, detail, pushed = false;
  if (st.tab === 'groups') {
    if (!st.selGroup && !narrow() && groups.length) st.selGroup = groups[0].name;
    const g = groups.find((x) => x.name === st.selGroup) || null;
    master = groupsMaster(dir, groups);
    detail = g ? groupDetail(dir, g) : html`<p class="empty-detail">${groups.length ? 'Select a group or role to inspect members and permissions.' : ''}</p>`;
    pushed = st.pushed && !!g;
  } else if (st.tab === 'unrecognized') {
    if (!st.selUnk && !narrow() && unknowns.length) st.selUnk = unknowns[0].identityId || unknowns[0].id;
    const u = unknowns.find((x) => (x.identityId || x.id) === st.selUnk) || null;
    if (u && u.identityId && st.galleryCache[u.identityId] === undefined && st.galleryLoading !== u.identityId) {
      loadGallery(u.identityId);
    }
    master = unknownsMaster(unknowns);
    detail = u ? unknownDetail(dir, u, people) : html`<p class="empty-detail">${unknowns.length ? 'Select an unrecognized sighting to identify, promote, or remove.' : 'All caught up — no unrecognized people waiting for triage.'}</p>`;
    pushed = st.pushed && !!u;
  } else {
    if (!st.sel && !narrow() && people.length) st.sel = people[0].id;
    const u = people.find((x) => x.id === st.sel || x.identityId === st.sel) || null;
    if (u && st.sel !== u.id) st.sel = u.id;
    master = usersMaster(dir, people);
    detail = u ? userDetail(dir, u) : html`<p class="empty-detail">${people.length ? 'Select someone to manage their roles, profile, and agent grants.' : ''}</p>`;
    pushed = st.pushed && !!u;
  }

  return page({ title: 'Identities', lede, action, extra, master, detail, pushed, back });
}

/** @param {Directory} dir */
function dirStatusBanner(dir) {
  const parts = [];
  if (dir.writable) {
    parts.push(html`<div class="dir-bar">
      <div class="chip-list">
        <span class="pill ok">${sourceLabel(dir.source)} · Managed here</span>
        ${dir.lastSyncedAt ? html`<span class="small dim">Synced ${clock(dir.lastSyncedAt)}</span>` : ''}
      </div>
      <div class="chip-list">
        <button type="button" class="linkbtn small" data-dir-refresh>Refresh</button>
      </div>
    </div>`);
  } else if (dir.mode === 'readonly' && dir.configured) {
    parts.push(html`<div class="dir-bar">
      <div class="chip-list">
        <span class="pill">Synced from ${sourceLabel(dir.source)} · read-only</span>
        ${dir.lastSyncedAt ? html`<span class="small dim">Last sync ${clock(dir.lastSyncedAt)}</span>` : ''}
      </div>
      <div class="chip-list">
        <button type="button" class="linkbtn small" data-open-dir-picker>Filter groups…</button>
        ${dir.source === 'keycloak' ? html`<button type="button" class="linkbtn small" data-open-dir-connect>Credentials…</button>` : ''}
      </div>
    </div>`);
  } else if (dir.source === 'keycloak' && !dir.configured) {
    parts.push(html`<div class="dir-bar">
      <div>
        <b class="small">Read-only Keycloak sync not connected yet.</b>
        <span class="small dim"> Create a dedicated read-only service client with <code>view-users</code>, <code>view-realm</code>, and <code>query-groups</code> — attest never writes to Keycloak.</span>
      </div>
      <button type="button" class="btn sm" data-open-dir-connect>Connect…</button>
    </div>`);
  } else if (dir.mode === 'oidc-only') {
    parts.push(html`<div class="dir-bar">
      <span class="small dim">Enrollment-time hydration active — users appear after signing in at <code>/enroll</code>.</span>
    </div>`);
  }
  if (dir.newGroupsCount > 0) {
    parts.push(html`<div class="dir-bar new-banner">
      <span class="small"><span class="pill new">+${dir.newGroupsCount} new</span> <b>${count(dir.newGroupsCount, 'group', 'groups')} discovered</b> in ${sourceLabel(dir.source)}. Review which ones to import into Policy.</span>
      <button type="button" class="btn sm primary" data-open-dir-picker>Review new groups</button>
    </div>`);
  }
  if (dir.lastError) parts.push(html`<div class="dir-bar">${problem(`Directory sync error: ${dir.lastError}`)}</div>`);
  if (st.actionErr) parts.push(html`<div class="dir-bar">${problem(st.actionErr)}</div>`);
  if (st.actionMsg) parts.push(html`<div class="dir-bar"><span class="small">${mark('ok')} ${st.actionMsg}</span></div>`);
  return parts.length ? html`${parts}` : '';
}

/** @param {Directory} dir @param {DirUser[]} users */
function usersMaster(dir, users) {
  const q = st.q.trim().toLowerCase();
  const filtered = users.filter((u) => {
    if (!q) return true;
    return `${userName(u)} ${u.email || ''} ${u.username || ''} ${(u.groups || []).join(' ')}`.toLowerCase().includes(q);
  });
  const enroll = st.publicUrl ? `${host(st.publicUrl)}/enroll` : '/enroll';

  const row = (/** @type {DirUser} */ u) => {
    const n = liveDelegations(u.identityId).length;
    const bioBadges = [
      u.voiceEnrolledAt ? 'Voice' : '',
      u.faceEnrolledAt ? 'Face' : '',
    ].filter(Boolean);
    const statusMarkup = u.disabled
      ? html`<span class="pill warn">Disabled</span>`
      : bioBadges.length
        ? html`<span class="mod">${voiceSvg}${bioBadges.join(' + ')}</span>`
        : u.localProfile
          ? html`<span class="pill">Local profile</span>`
          : u.identityId
            ? html`<span class="mod off">${noVoiceSvg}Linked</span>`
            : html`<span class="small dim">Not enrolled</span>`;
    const groupsMarkup = u.groups?.length
      ? html`<span class="chip-list">${u.groups.slice(0, 3).map((g) => html`<span class="pill ${g === dir.adminRole ? 'ok' : ''}">${g}</span>`)}${u.groups.length > 3 ? html`<span class="small dim">+${u.groups.length - 3}</span>` : ''}</span>`
      : html`<span class="dim small">No group</span>`;
    const subLine = u.relationship || (u.email && u.email !== userName(u) ? u.email : '') || (u.localProfile ? 'No login required' : '');
    return html`<a class="row r-id" href="${href('identities', u.id)}" data-sel-user="${u.id}" ${st.sel === u.id ? raw('aria-current="true"') : ''}>
      <span class="person-cell">
        ${u.snapshotRef && u.identityId ? html`<img class="avatar-sm" src="/v1/identities/${encodeURIComponent(u.identityId)}/snapshot?ref=${encodeURIComponent(u.snapshotRef)}" alt="${userName(u)}" loading="lazy">` : ''}
        <span class="ellipsis"><span class="name block-sub">${userName(u)}</span>${subLine ? html`<span class="small dim block-sub">${subLine}</span>` : ''}</span>
      </span>
      <span class="hide-sm">${groupsMarkup}</span>
      <span>${statusMarkup}</span>
      <span class="sub end small hide-sm">${n ? `${count(n, 'grant', 'grants')}` : html`<span class="dim">None</span>`}</span>
    </a>`;
  };

  const searchBar = html`<div class="filters"><input type="search" id="dir-q" placeholder="Filter users, email, or group…" value="${st.q}"><span class="count">${filtered.length}/${users.length}</span></div>`;
  if (!users.length) {
    return html`${searchBar}<p class="note lead">${dir.writable
      ? 'No users yet. Click + Add user to create an account in built-in Ory.'
      : html`No users hydrated yet. Send people to <a class="x" href="/enroll" data-full>${enroll}</a> or sync your directory.`}</p>`;
  }
  return html`${searchBar}
    <div class="colhead r-id" aria-hidden="true"><span>Person</span><span class="hide-sm">Groups &amp; roles</span><span>Status</span><span class="end hide-sm">Grants</span></div>
    ${filtered.length ? filtered.map(row) : html`<p class="note">No users match your filter.</p>`}
    <p class="note">${dir.writable
      ? html`Enrollment link: <a class="x" href="/enroll" data-full>${enroll}</a>. Users added here can sign in right away.`
      : html`Manage accounts and passwords in ${sourceLabel(dir.source)}. People enroll their voice and choose assistant grants at <a class="x" href="/enroll" data-full>${enroll}</a>.`}</p>`;
}

/** @param {Directory} dir @param {DirUser} u */
function userDetail(dir, u) {
  const ds = liveDelegations(u.identityId);
  const enrollUrl = st.publicUrl ? `${st.publicUrl.replace(/\/+$/, '')}/enroll` : `${location.origin}/enroll`;
  const what = (/** @type {Delegation} */ d) => d.permissions.includes('*') ? 'anything they may do' : list(d.permissions.map((p) => (st.policy?.labels?.[p] || fromName(p)).toLowerCase()), 'nothing');
  const limits = (/** @type {Delegation} */ d) => [
    d.zones?.length ? `only in ${list(d.zones.map(fromName))}` : '',
    d.ceiling ? `up to ${d.ceiling}` : '',
    d.expiresAt ? `until ${day(d.expiresAt)}` : '',
  ].filter(Boolean).join(', ');
  const aliases = u.identityId
    ? st.integrations.flatMap((ig) => (ig.aliases || []).filter((/** @type {any} */ a) => a.identityId === u.identityId).map((/** @type {any} */ a) => ({ source: ig.name, sourceId: ig.id, label: a.sourceLabel })))
    : [];

  if (st.groupEditUser !== u.id) {
    st.groupEditUser = u.id;
    st.draftUserGroups = new Set(u.groups || []);
  }
  const allGroups = dir.groups || [];
  const canEditGroups = dir.writable || !!u.localProfile;
  const dirtyGroups = canEditGroups && (
    st.draftUserGroups.size !== (u.groups || []).length ||
    (u.groups || []).some((g) => !st.draftUserGroups.has(g))
  );

  const policyPerms = [...new Set([...Object.keys(st.policy?.permissions || {}), ...(st.policy?.floor || [])])].sort();
  const policyAgents = Object.keys(st.policy?.agents || {}).sort();

  return html`<div class="dh">
      <div class="dh-id">
        ${u.snapshotRef && u.identityId ? html`<img class="avatar-lg" src="/v1/identities/${encodeURIComponent(u.identityId)}/snapshot?ref=${encodeURIComponent(u.snapshotRef)}" alt="${userName(u)}">` : ''}
        <div>
          <div class="kicker">${u.localProfile ? 'Local profile (no login required)' : 'User'}${u.disabled ? ' · Disabled' : ''}</div>
          <h2>${userName(u)}</h2>
          ${u.relationship ? html`<div class="small">${u.relationship}</div>` : ''}
          ${u.email ? html`<div class="small dim">${u.email}</div>` : ''}
          ${u.phone ? html`<div class="small dim">${u.phone}</div>` : ''}
        </div>
      </div>
      <div class="chip-list">
        ${u.disabled ? html`<span class="pill warn">Disabled</span>` : (u.voiceEnrolledAt || u.faceEnrolledAt) ? html`<span class="oc">${mark('ok')}${[u.faceEnrolledAt ? 'Face' : '', u.voiceEnrolledAt ? 'Voice' : ''].filter(Boolean).join(' + ')} enrolled</span>` : u.localProfile ? html`<span class="pill">Passwordless</span>` : u.identityId ? html`<span class="oc">${mark('skip')}Linked</span>` : html`<span class="pill">Not enrolled</span>`}
        ${!u.localProfile ? html`<button type="button" class="btn sm" data-copy-enroll="${enrollUrl}">Copy /enroll link</button>` : ''}
      </div>
    </div>
    ${u.notes ? html`<p class="small dim mt-8">${u.notes}</p>` : ''}

    <div class="sec first">
      <h3>Groups &amp; roles</h3>
      ${canEditGroups ? html`
        <div class="chip-list">
          ${allGroups.filter((g) => g.name !== 'unknown' || st.draftUserGroups.has('unknown')).map((g) => {
            const on = st.draftUserGroups.has(g.name);
            return html`<label class="role-opt${on ? ' on' : ''}">
              <input type="checkbox" data-ug-check="${g.name}" ${on ? raw('checked') : ''}>
              <span class="mono small">${g.name}</span>
              ${g.isSystem ? html`<span class="small dim">system</span>` : ''}
            </label>`;
          })}
        </div>
        <div class="acts mt-8">
          <button type="button" class="btn sm primary" ${u.localProfile ? raw(`data-save-local-groups="${u.identityId}"`) : raw(`data-save-user-groups="${u.id}"`)} ${dirtyGroups ? '' : raw('disabled')}>Save groups</button>
          ${dirtyGroups ? html`<button type="button" class="btn quiet sm" data-reset-user-groups>Reset</button>` : ''}
        </div>
      ` : html`
        <div class="chip-list">${u.groups?.length ? u.groups.map((g) => html`<span class="pill ${g === dir.adminRole ? 'ok' : ''}">${g}</span>`) : html`<span class="small dim">No groups assigned.</span>`}</div>
        <p class="small dim mt-8">Managed in ${sourceLabel(dir.source)} (read-only).</p>
      `}
    </div>

    <div class="sec">
      <h3>${u.localProfile ? 'Profile actions' : 'Account actions'}</h3>
      <div class="acts">
        ${u.identityId ? html`<button type="button" class="btn sm" data-open-edit-profile="${u.identityId}">Edit profile details</button>` : ''}
        ${dir.writable && !u.localProfile ? html`
          <button type="button" class="btn sm" data-open-edit-user="${u.id}">Edit account</button>
          <button type="button" class="btn sm" data-open-reset-pw="${u.id}">Reset password</button>
          <button type="button" class="btn sm" data-revoke-sessions="${u.id}">Revoke sessions</button>
          <button type="button" class="btn sm txt-no" data-open-del-user="${u.id}">Delete user</button>
        ` : ''}
        ${u.localProfile && u.identityId ? html`<button type="button" class="btn sm txt-no" data-del-ident="${u.identityId}">Delete person</button>` : ''}
      </div>
    </div>

    <div class="sec">
      <h3>External source aliases (glue)</h3>
      ${aliases.length
        ? html`<ul class="lines">${aliases.map((a) => html`<li><span><code class="strong">${a.label}</code> <span class="dim small">from ${a.source}</span></span><span class="rt"><a class="x" href="${href('sensors', a.sourceId)}">Manage</a></span></li>`)}</ul>`
        : html`<p class="note">No camera face labels aligned yet. Map one in <a class="x" href="${href('sensors')}">Sensors &amp; Integrations</a>.</p>`}
    </div>

    <div class="sec">
      <div class="ghead"><h3>Agent grants &amp; delegations (${ds.length})</h3>${u.identityId ? html`<button type="button" class="linkbtn small" data-toggle-grant>${st.grantOpen ? 'Cancel' : '+ Grant agent access'}</button>` : ''}</div>
      ${st.grantOpen && u.identityId ? html`<form id="grant-form" class="addform mt-8">
        <div class="fields-2">
          <label class="field">Agent client ID<input class="mono-in" name="agent" list="agent-choices" placeholder="${policyAgents[0] || 'assistant-agent'}" required></label>
          <label class="field">Zone limit (optional csv)<input class="mono-in" name="zones" placeholder="kitchen,living-room"></label>
        </div>
        <datalist id="agent-choices">${policyAgents.map((a) => html`<option value="${a}"></option>`)}</datalist>
        <div class="small dim mt-8">Permissions</div>
        <div class="chip-list mt-8">
          <label class="role-opt"><input type="checkbox" name="perm" value="*"><span class="mono small">* (all allowed)</span></label>
          ${policyPerms.map((p) => html`<label class="role-opt"><input type="checkbox" name="perm" value="${p}"><span class="mono small">${p}</span></label>`)}
        </div>
        <div class="fields-2 mt-8">
          <label class="field">Assurance ceiling (optional)<input class="mono-in" name="ceiling" placeholder="confident"></label>
          <label class="field">Expires on (optional)<input name="expires" type="date"></label>
        </div>
        <div class="acts mt-8"><button type="submit" class="btn primary sm">Grant access</button></div>
      </form>` : ''}
      ${ds.length ? html`<ul class="lines">${ds.map((d) => html`<li class="block">
        <div class="grp-row">
          <span><b class="strong">${d.agent}</b> may ${what(d)}${limits(d) ? html` <span class="dim small">(${limits(d)})</span>` : ''}</span>
          <button type="button" class="linkbtn small txt-no" data-revoke-deleg="${d.id}">Revoke</button>
        </div>
      </li>`)}</ul>`
        : html`<p class="note">${u.identityId ? 'No active grants yet. Use + Grant agent access or let them choose at /enroll.' : 'This user will receive grants once linked by a directory sync or /enroll sign-in.'}</p>`}
    </div>

    <details class="more"><summary>Show the details</summary><dl class="kv">
      <dt>Directory ID</dt><dd><code>${u.id}</code></dd>
      ${u.identityId ? html`<dt>attest ID</dt><dd><code>${u.identityId}</code></dd>` : ''}
      ${u.issuer ? html`<dt>Account issuer</dt><dd><code>${u.issuer}</code></dd>` : ''}
      ${u.createdAt ? html`<dt>Since</dt><dd>${day(u.createdAt)}</dd>` : ''}
    </dl></details>`;
}

/** @param {DirUser[]} unknowns */
function unknownsMaster(unknowns) {
  if (!unknowns.length) {
    return html`<p class="note lead">No unrecognized people detected right now. New faces spotted by your cameras appear here automatically and persist until you promote, merge, or delete them.</p>`;
  }
  const row = (/** @type {DirUser} */ u) => {
    const uid = u.identityId || u.id;
    const active = st.selUnk === uid;
    return html`<a class="row r-id row-warn" href="${href('identities', uid)}?tab=unrecognized" data-sel-unk="${uid}" ${active ? raw('aria-current="true"') : ''}>
      <span class="person-cell">
        ${u.snapshotRef ? html`<img class="avatar-sm" src="/v1/identities/${encodeURIComponent(uid)}/snapshot?ref=${encodeURIComponent(u.snapshotRef)}" alt="${userName(u)}" loading="lazy">` : ''}
        <span class="ellipsis"><span class="name name-wrap">${mark('warn')}${userName(u)}</span><span class="small dim block-sub">${u.lastZone || 'unknown zone'} · ${u.lastSeenAt ? clock(u.lastSeenAt) : '—'}</span></span>
      </span>
      <span class="hide-sm"><span class="pill warn">unknown</span></span>
      <span class="small mono">${count(u.sightingCount || 1, 'sighting', 'sightings')}</span>
      <span class="sub end small hide-sm">${u.snapshotCount ? count(u.snapshotCount, 'crop', 'crops') : '—'}</span>
    </a>`;
  };
  return html`
    <p class="note lead">Every unique unrecognized person stays here durably in the deny-by-default <code>unknown</code> group — no automatic expiry. Identify them once and attest recognizes them from then on.</p>
    <div class="colhead r-id" aria-hidden="true"><span>Person</span><span class="hide-sm">Default group</span><span>Sightings</span><span class="end hide-sm">Saved views</span></div>
    ${unknowns.map(row)}`;
}

/** @param {Directory} dir @param {DirUser} u @param {DirUser[]} people */
function unknownDetail(dir, u, people) {
  const uid = u.identityId || u.id;
  const refs = st.galleryCache[uid] || [];
  const mergeTargets = people.filter((p) => p.identityId && p.identityId !== uid);
  const selectableGroups = (dir.groups || []).filter((g) => g.name !== 'unknown' && !g.isSystem);
  return html`
    <div class="dh">
      <div class="dh-id">
        ${u.snapshotRef ? html`<img class="avatar-lg" src="/v1/identities/${encodeURIComponent(uid)}/snapshot?ref=${encodeURIComponent(u.snapshotRef)}" alt="${userName(u)}">` : ''}
        <div>
          <div class="kicker">Unrecognized · Durable until triaged</div>
          <h2>${userName(u)}</h2>
          <div class="small dim">${count(u.sightingCount || 1, 'sighting', 'sightings')} · last seen ${u.lastZone ? `in ${u.lastZone}` : ''} ${u.lastSeenAt ? `at ${clock(u.lastSeenAt)}` : ''}</div>
        </div>
      </div>
      <span class="pill warn">${mark('warn')}unknown group (deny-by-default)</span>
    </div>

    <div class="sec first">
      <h3>Reference views (${refs.length || u.snapshotCount || 0})</h3>
      ${refs.length ? html`<div class="crop-gallery">${refs.map((r) => html`<div class="crop-tile">
        <img src="/v1/identities/${encodeURIComponent(uid)}/snapshot?ref=${encodeURIComponent(r.refId)}" alt="Sighting in ${r.zone || 'camera'}">
        <span title="${r.zone || ''}">${r.zone || 'sighting'} · ${Math.round(r.facePx || 0)}px</span>
      </div>`)}</div>` : html`<p class="small dim">${st.galleryLoading === uid ? 'Loading saved views…' : 'No saved reference crops yet.'}</p>`}
    </div>

    <div class="sec">
      <h3>Who is this?</h3>
      <div class="triage-grid">
        ${mergeTargets.length ? html`<form class="triage-card" id="unk-merge-form" data-unk-id="${uid}">
          <h4>That’s an existing person</h4>
          <p class="small dim">Combines this person’s sightings and face references into an existing profile, flips live Presence immediately, and removes <code>${userName(u)}</code>.</p>
          <div class="inline-row mt-8">
            <select name="targetId" class="inline-sel" required>
              ${mergeTargets.map((p) => html`<option value="${p.identityId}">${userName(p)}${p.relationship ? ` (${p.relationship})` : ''}</option>`)}
            </select>
            <button type="submit" class="btn primary sm">Merge into person</button>
          </div>
        </form>` : ''}

        <form class="triage-card" id="unk-promote-form" data-unk-id="${uid}">
          <h4>Promote to new person (no password required)</h4>
          <div class="fields-2 mt-8">
            <label class="field">Name<input name="displayName" placeholder="e.g. Maria" required></label>
            <label class="field">Relationship (optional)<input name="relationship" placeholder="Housekeeper, Contractor, Guest…"></label>
          </div>
          <div class="fields-2">
            <label class="field">Email (optional)<input name="email" type="email" placeholder="Optional"></label>
            <label class="field">Phone (optional)<input name="phone" placeholder="Optional"></label>
          </div>
          <label class="field">Notes (optional)<input name="notes" placeholder="e.g. Tuesdays and Thursdays"></label>
          <div class="small dim mt-8">Assign groups (replaces <code>unknown</code>)</div>
          <div class="chip-list mt-8">
            ${selectableGroups.map((g) => html`<label class="role-opt"><input type="checkbox" name="group" value="${g.name}"><span class="mono small">${g.name}</span></label>`)}
          </div>
          <div class="inline-row mt-8">
            <input name="newGroup" class="mono-in" placeholder="+ Add new group (e.g. housekeeper)">
            <button type="submit" class="btn primary sm">Promote person</button>
          </div>
        </form>

        <div class="triage-card">
          <h4>Remove / Forget</h4>
          <p class="small dim">Deletes this unrecognized identity, its face embedding, and all stored reference crops.</p>
          <button type="button" class="btn sm txt-no mt-8" data-del-ident="${uid}">Delete ${userName(u)}</button>
        </div>
      </div>
    </div>

    <details class="more"><summary>Show the details</summary><dl class="kv">
      <dt>attest ID</dt><dd><code>${uid}</code></dd>
      ${u.firstSeenAt ? html`<dt>First seen</dt><dd>${day(u.firstSeenAt)} · ${clock(u.firstSeenAt)}</dd>` : ''}
      ${u.lastSeenAt ? html`<dt>Last seen</dt><dd>${day(u.lastSeenAt)} · ${clock(u.lastSeenAt)}</dd>` : ''}
      <dt>Sightings</dt><dd>${u.sightingCount || 1}</dd>
    </dl></details>`;
}

/** @param {string} id */
async function loadGallery(id) {
  st.galleryLoading = id;
  try {
    const res = await get(`/v1/identities/${encodeURIComponent(id)}/snapshots`);
    st.galleryCache[id] = res?.refs || [];
  } catch {
    st.galleryCache[id] = [];
  }
  st.galleryLoading = '';
  draw();
}

/** @param {Directory} dir @param {DirGroup[]} groups */
function groupsMaster(dir, groups) {
  const sys = groups.filter((g) => g.isSystem);
  const custom = groups.filter((g) => !g.isSystem);
  const renderRow = (/** @type {DirGroup} */ g) => html`<a class="row r-grp" href="${href('identities', g.name)}?tab=groups" data-sel-group="${g.name}" ${st.selGroup === g.name ? raw('aria-current="true"') : ''}>
    <span class="ellipsis"><span class="name mono">${g.name}</span>${g.isNew ? html` <span class="pill new">NEW</span>` : ''}</span>
    <span class="hide-sm"><span class="pill ${g.isSystem ? 'ok' : ''}">${g.kind.replace('_', ' ')}</span></span>
    <span class="sub end small">${count(g.memberCount, 'member', 'members')}</span>
    <span class="sub end small hide-sm">${g.permissionCount ? count(g.permissionCount, 'rule', 'rules') : html`<span class="dim">0 rules</span>`}</span>
  </a>`;

  return html`
    <div class="group">
      <div class="ghead"><h2>System access roles</h2><span class="meta">${sys.length}</span></div>
      ${sys.map(renderRow)}
    </div>
    <div class="group mt-24">
      <div class="ghead"><h2>Policy roles &amp; groups</h2><span class="meta">${custom.length}</span></div>
      ${custom.length ? custom.map(renderRow) : html`<p class="note">${dir.writable
        ? 'No custom groups yet. Create one like resident or kids to bind permissions in Policy.'
        : 'No policy groups imported yet. Click Filter groups… to pick groups from your directory.'}</p>`}
    </div>
    <p class="note">Tip: keep system access roles strictly for attest access (<code>attest-admin</code>, sensors, assistants), and bind human groups like <code>resident</code> or <code>kids</code> to rooms and devices in <a class="x" href="${href('policy')}">Policy</a>.</p>`;
}

/** @param {Directory} dir @param {DirGroup} g */
function groupDetail(dir, g) {
  const users = dir.users || [];
  const members = users.filter((u) => (u.groups || []).includes(g.name));
  if (st.memberEditGroup !== g.name) {
    st.memberEditGroup = g.name;
    st.draftGroupMembers = new Set(members.map((u) => u.id));
  }
  const origSet = new Set(members.map((u) => u.id));
  const dirtyMembers = dir.writable && (
    st.draftGroupMembers.size !== origSet.size ||
    [...origSet].some((id) => !st.draftGroupMembers.has(id))
  );

  return html`<div class="dh">
      <div>
        <div class="kicker">${g.isSystem ? 'System access role' : 'Policy group / role'}</div>
        <h2 class="mono">${g.name}</h2>
      </div>
      <div class="chip-list">
        <span class="pill ${g.isSystem ? 'ok' : ''}">${g.kind.replace('_', ' ')}</span>
        ${g.isNew ? html`<span class="pill new">NEW</span>` : ''}
      </div>
    </div>
    ${g.description ? html`<p class="sub">${g.description}</p>` : ''}

    <div class="sec first">
      <div class="ghead"><h3>Policy permissions (${g.permissionCount})</h3><a class="linkbtn small" href="${href('policy')}">Manage permissions in Policy →</a></div>
      ${g.permissions?.length
        ? html`<div class="chip-list">${g.permissions.map((p) => html`<a class="pill" href="${href('policy', p)}?edit=1">${p}</a>`)}</div>`
        : html`<p class="note">No permissions bound yet. Open <a class="x" href="${href('policy')}">Policy</a> to assign this group to actions and rooms.</p>`}
    </div>

    <div class="sec">
      <h3>Members (${members.length})</h3>
      ${dir.writable ? html`
        ${users.length ? html`<div class="chip-list">
          ${users.map((u) => {
            const on = st.draftGroupMembers.has(u.id);
            return html`<label class="role-opt${on ? ' on' : ''}">
              <input type="checkbox" data-gm-check="${u.id}" ${on ? raw('checked') : ''}>
              <span class="small">${userName(u)}</span>
            </label>`;
          })}
        </div>
        <div class="acts mt-8">
          <button type="button" class="btn sm primary" data-save-group-members="${g.name}" ${dirtyMembers ? '' : raw('disabled')}>Save members</button>
          ${dirtyMembers ? html`<button type="button" class="btn quiet sm" data-reset-group-members>Reset</button>` : ''}
        </div>` : html`<p class="note">No users in directory yet.</p>`}
      ` : html`
        ${members.length
          ? html`<ul class="lines">${members.map((u) => html`<li><span>${userName(u)}${u.email && u.email !== userName(u) ? html` <span class="small dim">${u.email}</span>` : ''}</span><a class="linkbtn small" href="${href('identities', u.id)}">View</a></li>`)}</ul>`
          : html`<p class="note">No synced members in this group.</p>`}
        <p class="small dim mt-8">Synced from ${sourceLabel(dir.source)} (read-only).</p>
      `}
    </div>

    ${dir.writable && !g.isSystem ? html`<div class="sec">
      <h3>Danger zone</h3>
      <button type="button" class="btn sm txt-no" data-del-group="${g.name}">Delete group</button>
      <p class="small dim mt-8">Removes <code>${g.name}</code> from all users and from Policy role bindings.</p>
    </div>` : ''}`;
}

/* ---------- Wire Main View ---------- */

/** @param {HTMLElement} main */
function wire(main) {
  main.querySelectorAll('[data-retry]').forEach((b) => b.addEventListener('click', () => load()));
  main.querySelectorAll('[data-dir-refresh]').forEach((b) => b.addEventListener('click', () => syncNow()));
  main.querySelectorAll('[data-dir-sync]').forEach((b) => b.addEventListener('click', () => syncNow()));
  main.querySelectorAll('[data-tab]').forEach((b) => b.addEventListener('click', () => {
    st.tab = b.getAttribute('data-tab') || 'users';
    st.grantOpen = false;
    draw();
  }));
  const qIn = /** @type {HTMLInputElement|null} */ (main.querySelector('#dir-q'));
  if (qIn) qIn.addEventListener('input', () => { st.q = qIn.value; draw(); });

  main.querySelectorAll('[data-sel-user]').forEach((a) => a.addEventListener('click', (e) => {
    if (narrow()) return;
    e.preventDefault();
    st.sel = a.getAttribute('data-sel-user');
    st.grantOpen = false;
    st.actionErr = '';
    st.actionMsg = '';
    draw();
  }));
  main.querySelectorAll('[data-sel-group]').forEach((a) => a.addEventListener('click', (e) => {
    if (narrow()) return;
    e.preventDefault();
    st.selGroup = a.getAttribute('data-sel-group');
    st.actionErr = '';
    st.actionMsg = '';
    draw();
  }));
  main.querySelectorAll('[data-sel-unk]').forEach((a) => a.addEventListener('click', (e) => {
    if (narrow()) return;
    e.preventDefault();
    st.selUnk = a.getAttribute('data-sel-unk');
    st.actionErr = '';
    st.actionMsg = '';
    draw();
  }));

  main.querySelectorAll('[data-open-add-profile]').forEach((b) => b.addEventListener('click', () => openAddProfile()));
  main.querySelectorAll('[data-open-edit-profile]').forEach((b) => b.addEventListener('click', () => openEditProfile(b.getAttribute('data-open-edit-profile') || '')));
  main.querySelector('[data-save-local-groups]')?.addEventListener('click', async (e) => {
    const id = /** @type {Element} */ (e.currentTarget).getAttribute('data-save-local-groups') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      await putJSON(`/v1/identities/${encodeURIComponent(id)}/profile`, { groups: [...st.draftUserGroups] });
      st.dir = await get('/v1/directory');
      st.groupEditUser = null;
      st.actionMsg = 'Updated local profile groups.';
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });
  main.querySelectorAll('[data-del-ident]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.getAttribute('data-del-ident') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      await del(`/v1/identities/${encodeURIComponent(id)}`);
      delete st.galleryCache[id];
      st.dir = await get('/v1/directory');
      if (st.selUnk === id) st.selUnk = null;
      if (st.sel === id) st.sel = null;
      st.actionMsg = 'Deleted identity and its stored crops.';
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  }));
  const mergeForm = /** @type {HTMLFormElement|null} */ (main.querySelector('#unk-merge-form'));
  if (mergeForm) mergeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const uid = mergeForm.getAttribute('data-unk-id') || '';
    const fd = new FormData(mergeForm);
    const targetId = String(fd.get('targetId') || '').trim();
    st.actionErr = ''; st.actionMsg = '';
    try {
      const merged = await post(`/v1/identities/${encodeURIComponent(uid)}/merge`, { targetId });
      delete st.galleryCache[uid];
      delete st.galleryCache[targetId];
      st.dir = await get('/v1/directory');
      st.selUnk = null;
      st.actionMsg = `Merged into ${merged.displayName}.`;
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });
  const promoteForm = /** @type {HTMLFormElement|null} */ (main.querySelector('#unk-promote-form'));
  if (promoteForm) promoteForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const uid = promoteForm.getAttribute('data-unk-id') || '';
    const fd = new FormData(promoteForm);
    const groups = fd.getAll('group').map(String);
    const extraGroup = String(fd.get('newGroup') || '').trim();
    if (extraGroup) groups.push(extraGroup);
    st.actionErr = ''; st.actionMsg = '';
    try {
      const promoted = await post(`/v1/identities/${encodeURIComponent(uid)}/promote`, {
        displayName: String(fd.get('displayName') || '').trim(),
        relationship: String(fd.get('relationship') || '').trim(),
        email: String(fd.get('email') || '').trim(),
        phone: String(fd.get('phone') || '').trim(),
        notes: String(fd.get('notes') || '').trim(),
        groups,
      });
      st.dir = await get('/v1/directory');
      st.selUnk = null;
      st.tab = 'users';
      st.sel = promoted.id;
      st.actionMsg = `Promoted ${promoted.displayName}.`;
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });

  main.querySelectorAll('[data-copy-enroll]').forEach((b) => b.addEventListener('click', async () => {
    const val = b.getAttribute('data-copy-enroll') || '';
    try { await navigator.clipboard.writeText(val); b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy /enroll link'; }, 1500); }
    catch { announce(val); }
  }));

  // Bundled Ory user group editing
  main.querySelectorAll('[data-ug-check]').forEach((cb) => cb.addEventListener('change', () => {
    const name = cb.getAttribute('data-ug-check') || '';
    if (/** @type {HTMLInputElement} */ (cb).checked) st.draftUserGroups.add(name);
    else st.draftUserGroups.delete(name);
    draw();
  }));
  main.querySelector('[data-reset-user-groups]')?.addEventListener('click', () => { st.groupEditUser = null; draw(); });
  main.querySelector('[data-save-user-groups]')?.addEventListener('click', async (e) => {
    const id = /** @type {Element} */ (e.currentTarget).getAttribute('data-save-user-groups') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      const res = await putJSON(`/v1/directory/users/${encodeURIComponent(id)}/groups`, { groups: [...st.draftUserGroups] });
      st.dir = res.directory;
      st.groupEditUser = null;
      st.actionMsg = 'Updated user groups.';
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });

  // Bundled Ory group member editing
  main.querySelectorAll('[data-gm-check]').forEach((cb) => cb.addEventListener('change', () => {
    const id = cb.getAttribute('data-gm-check') || '';
    if (/** @type {HTMLInputElement} */ (cb).checked) st.draftGroupMembers.add(id);
    else st.draftGroupMembers.delete(id);
    draw();
  }));
  main.querySelector('[data-reset-group-members]')?.addEventListener('click', () => { st.memberEditGroup = null; draw(); });
  main.querySelector('[data-save-group-members]')?.addEventListener('click', async (e) => {
    const name = /** @type {Element} */ (e.currentTarget).getAttribute('data-save-group-members') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      const res = await putJSON(`/v1/directory/groups/${encodeURIComponent(name)}/members`, { memberIds: [...st.draftGroupMembers] });
      st.dir = res.directory;
      st.memberEditGroup = null;
      st.actionMsg = `Updated members of ${name}.`;
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });

  // Bundled Ory modals & actions
  main.querySelectorAll('[data-open-add-user]').forEach((b) => b.addEventListener('click', () => openAddUser()));
  main.querySelectorAll('[data-open-create-group]').forEach((b) => b.addEventListener('click', () => openCreateGroup()));
  main.querySelectorAll('[data-open-edit-user]').forEach((b) => b.addEventListener('click', () => openEditUser(b.getAttribute('data-open-edit-user') || '')));
  main.querySelectorAll('[data-open-reset-pw]').forEach((b) => b.addEventListener('click', () => openResetPw(b.getAttribute('data-open-reset-pw') || '')));
  main.querySelectorAll('[data-open-del-user]').forEach((b) => b.addEventListener('click', () => openDelUser(b.getAttribute('data-open-del-user') || '')));
  main.querySelectorAll('[data-revoke-sessions]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.getAttribute('data-revoke-sessions') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      await post(`/v1/directory/users/${encodeURIComponent(id)}/revoke-sessions`);
      st.actionMsg = 'Sessions revoked.';
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  }));
  main.querySelectorAll('[data-del-group]').forEach((b) => b.addEventListener('click', async () => {
    const name = b.getAttribute('data-del-group') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      const res = await del(`/v1/directory/groups/${encodeURIComponent(name)}`);
      st.dir = res.directory;
      st.selGroup = null;
      st.memberEditGroup = null;
      st.actionMsg = `Deleted group ${name}.`;
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  }));

  // Agent grant / delegation
  main.querySelector('[data-toggle-grant]')?.addEventListener('click', () => { st.grantOpen = !st.grantOpen; draw(); });
  main.querySelectorAll('[data-revoke-deleg]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.getAttribute('data-revoke-deleg') || '';
    st.actionErr = ''; st.actionMsg = '';
    try {
      await del(`/v1/delegations/${encodeURIComponent(id)}`);
      st.delegations = await get('/v1/delegations') || [];
      st.actionMsg = 'Grant revoked.';
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  }));
  const grantForm = /** @type {HTMLFormElement|null} */ (main.querySelector('#grant-form'));
  if (grantForm) grantForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const u = st.dir?.users.find((x) => x.id === st.sel);
    if (!u?.identityId) return;
    const fd = new FormData(grantForm);
    const agent = String(fd.get('agent') || '').trim();
    const perms = fd.getAll('perm').map(String).filter(Boolean);
    const zones = String(fd.get('zones') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const ceiling = String(fd.get('ceiling') || '').trim();
    const expires = String(fd.get('expires') || '').trim();
    if (!agent || !perms.length) { st.actionErr = 'Pick an agent and at least one permission.'; draw(); return; }
    /** @type {any} */
    const body = { identityId: u.identityId, agent, permissions: perms, grantedBy: 'admin' };
    if (zones.length) body.zones = zones;
    if (ceiling) body.ceiling = ceiling;
    if (expires) body.expiresAt = new Date(`${expires}T23:59:59Z`).toISOString();
    st.actionErr = ''; st.actionMsg = '';
    try {
      await post('/v1/delegations', body);
      st.delegations = await get('/v1/delegations') || [];
      st.grantOpen = false;
      st.actionMsg = `Granted ${agent} access for ${userName(u)}.`;
      announce(st.actionMsg);
    } catch (err) { st.actionErr = plain(err); }
    draw();
  });

  // BYO directory actions
  main.querySelectorAll('[data-open-dir-connect]').forEach((b) => b.addEventListener('click', () => openDirConnect()));
  main.querySelectorAll('[data-open-dir-picker]').forEach((b) => b.addEventListener('click', () => openDirPicker()));
}

async function syncNow() {
  if (st.syncing) return;
  st.syncing = true;
  st.actionErr = ''; st.actionMsg = '';
  draw();
  try {
    const res = await post('/v1/directory/sync');
    st.dir = res.directory;
    st.actionMsg = `Synced ${res.stats.synced} ${res.stats.synced === 1 ? 'user' : 'users'} (${res.stats.linked} linked, ${res.stats.rolesUpdated} role updates).`;
    announce(st.actionMsg);
  } catch (err) {
    st.actionErr = plain(err);
  }
  st.syncing = false;
  draw();
}

/* ---------- Modal Framework ---------- */

function closeModal() {
  st.modal = { type: '', busy: false, error: '', data: null };
  document.getElementById('dir-modal')?.remove();
  document.getElementById('scrim')?.setAttribute('hidden', '');
}

/** @param {string} label @param {boolean} wide @param {unknown} body */
function showModal(label, wide, body) {
  document.getElementById('dir-modal')?.remove();
  document.getElementById('scrim')?.removeAttribute('hidden');
  const el = document.createElement('div');
  el.id = 'dir-modal';
  el.className = wide ? 'modal wide' : 'modal';
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-modal', 'true');
  el.setAttribute('aria-label', label);
  put(el, html`<div class="modal-head"><h2>${label}</h2><button type="button" class="btn quiet sm" data-m-close>Close</button></div><div class="modal-body">${body}</div>`);
  document.body.appendChild(el);
  el.querySelectorAll('[data-m-close]').forEach((b) => b.addEventListener('click', closeModal));
  return el;
}

function openAddUser() {
  st.modal = { type: 'add-user', busy: false, error: '', data: { email: '', firstName: '', lastName: '', password: '', confirm: '', groups: new Set() } };
  renderAddUser();
}

function renderAddUser() {
  const d = st.modal.data;
  const groups = st.dir?.groups || [];
  const el = showModal('Add user', false, html`<form id="m-add-user" novalidate>
    <label class="field">Email<input name="email" type="email" value="${d.email}" placeholder="maya@example.com" required autocomplete="off"></label>
    <div class="fields-2">
      <label class="field">First name<input name="firstName" value="${d.firstName}" placeholder="Maya"></label>
      <label class="field">Last name<input name="lastName" value="${d.lastName}" placeholder="Lin"></label>
    </div>
    <div class="fields-2">
      <label class="field">Password<input name="password" type="password" value="${d.password}" placeholder="At least 12 characters" required autocomplete="new-password"></label>
      <label class="field">Confirm password<input name="confirm" type="password" value="${d.confirm}" placeholder="Repeat password" required autocomplete="new-password"></label>
    </div>
    <div class="small dim mt-8">Initial groups &amp; roles</div>
    <div class="chip-list mt-8">${groups.map((g) => html`<label class="role-opt${d.groups.has(g.name) ? ' on' : ''}">
      <input type="checkbox" name="group" value="${g.name}" ${d.groups.has(g.name) ? raw('checked') : ''}>
      <span class="mono small">${g.name}</span>
    </label>`)}</div>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Creating…' : 'Create user'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-add-user'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.email = String(fd.get('email') || '').trim();
    d.firstName = String(fd.get('firstName') || '').trim();
    d.lastName = String(fd.get('lastName') || '').trim();
    d.password = String(fd.get('password') || '');
    d.confirm = String(fd.get('confirm') || '');
    d.groups = new Set(fd.getAll('group').map(String));
    if (d.password.length < 12) { st.modal.error = 'Password must be at least 12 characters.'; renderAddUser(); return; }
    if (d.password !== d.confirm) { st.modal.error = 'Passwords do not match.'; renderAddUser(); return; }
    st.modal.busy = true; st.modal.error = ''; renderAddUser();
    try {
      const res = await post('/v1/directory/users', { email: d.email, firstName: d.firstName, lastName: d.lastName, password: d.password, groups: [...d.groups] });
      st.dir = res.directory;
      st.sel = res.user.id;
      st.groupEditUser = null;
      st.actionMsg = `Created ${d.email}.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderAddUser();
    }
  });
}

/** @param {string} id */
function openEditUser(id) {
  const u = st.dir?.users.find((x) => x.id === id);
  if (!u) return;
  st.modal = { type: 'edit-user', busy: false, error: '', data: { id: u.id, email: u.email || '', firstName: u.firstName || '', lastName: u.lastName || '', disabled: !!u.disabled } };
  renderEditUser();
}

function renderEditUser() {
  const d = st.modal.data;
  const el = showModal('Edit profile', false, html`<form id="m-edit-user" novalidate>
    <label class="field">Email<input name="email" type="email" value="${d.email}" required></label>
    <div class="fields-2">
      <label class="field">First name<input name="firstName" value="${d.firstName}"></label>
      <label class="field">Last name<input name="lastName" value="${d.lastName}"></label>
    </div>
    <label class="wiz-check mt-8"><input type="checkbox" name="disabled" ${d.disabled ? raw('checked') : ''}><span>Disable account (blocks sign-in and revokes active sessions)</span></label>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Saving…' : 'Save profile'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-edit-user'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.email = String(fd.get('email') || '').trim();
    d.firstName = String(fd.get('firstName') || '').trim();
    d.lastName = String(fd.get('lastName') || '').trim();
    d.disabled = fd.get('disabled') === 'on';
    st.modal.busy = true; st.modal.error = ''; renderEditUser();
    try {
      const res = await putJSON(`/v1/directory/users/${encodeURIComponent(d.id)}`, { email: d.email, firstName: d.firstName, lastName: d.lastName, disabled: d.disabled });
      st.dir = res.directory;
      st.actionMsg = 'Updated profile.';
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderEditUser();
    }
  });
}

/** @param {string} id */
function openResetPw(id) {
  st.modal = { type: 'reset-pw', busy: false, error: '', data: { id, password: '', confirm: '', revokeSessions: true } };
  renderResetPw();
}

function renderResetPw() {
  const d = st.modal.data;
  const el = showModal('Reset password', false, html`<form id="m-reset-pw" novalidate>
    <div class="fields-2">
      <label class="field">New password<input name="password" type="password" value="${d.password}" placeholder="At least 12 characters" required autocomplete="new-password"></label>
      <label class="field">Confirm password<input name="confirm" type="password" value="${d.confirm}" placeholder="Repeat password" required autocomplete="new-password"></label>
    </div>
    <label class="wiz-check mt-8"><input type="checkbox" name="revoke" ${d.revokeSessions ? raw('checked') : ''}><span>Revoke active sessions immediately</span></label>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Updating…' : 'Set new password'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-reset-pw'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.password = String(fd.get('password') || '');
    d.confirm = String(fd.get('confirm') || '');
    d.revokeSessions = fd.get('revoke') === 'on';
    if (d.password.length < 12) { st.modal.error = 'Password must be at least 12 characters.'; renderResetPw(); return; }
    if (d.password !== d.confirm) { st.modal.error = 'Passwords do not match.'; renderResetPw(); return; }
    st.modal.busy = true; st.modal.error = ''; renderResetPw();
    try {
      await post(`/v1/directory/users/${encodeURIComponent(d.id)}/reset-password`, { password: d.password, revokeSessions: d.revokeSessions });
      st.actionMsg = d.revokeSessions ? 'Password updated and sessions revoked.' : 'Password updated.';
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderResetPw();
    }
  });
}

/** @param {string} id */
function openDelUser(id) {
  const u = st.dir?.users.find((x) => x.id === id);
  if (!u) return;
  st.modal = { type: 'del-user', busy: false, error: '', data: u };
  renderDelUser();
}

function renderDelUser() {
  const u = st.modal.data;
  const el = showModal('Delete user', false, html`
    <p>Delete <b>${userName(u)}</b> (${u.email || u.id}) from built-in Ory? This also revokes their active sessions and agent grants.</p>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="button" class="btn primary" data-confirm-del-user ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Deleting…' : 'Confirm delete'}</button>
    </div>`);
  el.querySelector('[data-confirm-del-user]')?.addEventListener('click', async () => {
    st.modal.busy = true; st.modal.error = ''; renderDelUser();
    try {
      const res = await del(`/v1/directory/users/${encodeURIComponent(u.id)}`);
      st.dir = res.directory;
      st.sel = null;
      st.groupEditUser = null;
      st.delegations = await get('/v1/delegations') || [];
      st.actionMsg = `Deleted ${userName(u)}.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderDelUser();
    }
  });
}

function openAddProfile() {
  st.modal = { type: 'add-profile', busy: false, error: '', data: { displayName: '', relationship: '', email: '', phone: '', notes: '', groups: new Set(), newGroup: '' } };
  renderAddProfile();
}

function renderAddProfile() {
  const d = st.modal.data;
  const groups = (st.dir?.groups || []).filter((g) => g.name !== 'unknown' && !g.isSystem);
  const el = showModal('Add person (no login required)', false, html`<form id="m-add-profile" novalidate>
    <p class="consequence plain">Creates a local profile without a password or email. Assign them to groups so attest can recognize and scope permissions for them.</p>
    <div class="fields-2 mt-8">
      <label class="field">Name<input name="displayName" value="${d.displayName}" placeholder="Maria" required></label>
      <label class="field">Relationship (optional)<input name="relationship" value="${d.relationship}" placeholder="Housekeeper, Family, Guest"></label>
    </div>
    <div class="fields-2">
      <label class="field">Email (optional)<input name="email" type="email" value="${d.email}" placeholder="Optional"></label>
      <label class="field">Phone (optional)<input name="phone" value="${d.phone}" placeholder="Optional"></label>
    </div>
    <label class="field">Notes (optional)<input name="notes" value="${d.notes}" placeholder="Optional notes"></label>
    <div class="small dim mt-8">Groups</div>
    <div class="chip-list mt-8">${groups.map((g) => html`<label class="role-opt${d.groups.has(g.name) ? ' on' : ''}">
      <input type="checkbox" name="group" value="${g.name}" ${d.groups.has(g.name) ? raw('checked') : ''}>
      <span class="mono small">${g.name}</span>
    </label>`)}</div>
    <label class="field mt-8">Create new group (optional)<input class="mono-in" name="newGroup" value="${d.newGroup}" placeholder="e.g. housekeeper"></label>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Creating…' : 'Create person'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-add-profile'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.displayName = String(fd.get('displayName') || '').trim();
    d.relationship = String(fd.get('relationship') || '').trim();
    d.email = String(fd.get('email') || '').trim();
    d.phone = String(fd.get('phone') || '').trim();
    d.notes = String(fd.get('notes') || '').trim();
    d.newGroup = String(fd.get('newGroup') || '').trim();
    d.groups = new Set(fd.getAll('group').map(String));
    const listGroups = [...d.groups];
    if (d.newGroup) listGroups.push(d.newGroup);
    st.modal.busy = true; st.modal.error = ''; renderAddProfile();
    try {
      const created = await post('/v1/identities/profiles', {
        displayName: d.displayName, relationship: d.relationship, email: d.email, phone: d.phone, notes: d.notes, groups: listGroups,
      });
      st.dir = await get('/v1/directory');
      st.tab = 'users';
      st.sel = created.id;
      st.actionMsg = `Created ${created.displayName}.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderAddProfile();
    }
  });
}

/** @param {string} identId */
function openEditProfile(identId) {
  const u = (st.dir?.users || []).find((x) => x.identityId === identId);
  if (!u) return;
  st.modal = {
    type: 'edit-profile', busy: false, error: '',
    data: { identityId: identId, displayName: u.displayName || '', relationship: u.relationship || '', email: u.email || '', phone: u.phone || '', notes: u.notes || '' },
  };
  renderEditProfile();
}

function renderEditProfile() {
  const d = st.modal.data;
  const el = showModal('Edit profile details', false, html`<form id="m-edit-profile" novalidate>
    <div class="fields-2">
      <label class="field">Name<input name="displayName" value="${d.displayName}" required></label>
      <label class="field">Relationship<input name="relationship" value="${d.relationship}" placeholder="Family, Housekeeper, Guest…"></label>
    </div>
    <div class="fields-2">
      <label class="field">Email<input name="email" type="email" value="${d.email}"></label>
      <label class="field">Phone<input name="phone" value="${d.phone}"></label>
    </div>
    <label class="field">Notes<input name="notes" value="${d.notes}"></label>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Saving…' : 'Save profile'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-edit-profile'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.displayName = String(fd.get('displayName') || '').trim();
    d.relationship = String(fd.get('relationship') || '').trim();
    d.email = String(fd.get('email') || '').trim();
    d.phone = String(fd.get('phone') || '').trim();
    d.notes = String(fd.get('notes') || '').trim();
    st.modal.busy = true; st.modal.error = ''; renderEditProfile();
    try {
      await putJSON(`/v1/identities/${encodeURIComponent(d.identityId)}/profile`, {
        displayName: d.displayName, relationship: d.relationship, email: d.email, phone: d.phone, notes: d.notes,
      });
      st.dir = await get('/v1/directory');
      st.actionMsg = `Updated profile for ${d.displayName}.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderEditProfile();
    }
  });
}

function openCreateGroup() {
  st.modal = { type: 'create-group', busy: false, error: '', data: { name: '', memberIds: new Set() } };
  renderCreateGroup();
}

function renderCreateGroup() {
  const d = st.modal.data;
  const users = st.dir?.users || [];
  const el = showModal(st.dir?.writable ? 'Create group' : 'Create local group', false, html`<form id="m-create-group" novalidate>
    <label class="field">Group / role name<input class="mono-in" name="name" value="${d.name}" placeholder="resident" required><span class="hint">Appears immediately in Policy so you can bind room and device permissions.</span></label>
    ${st.dir?.writable && users.length ? html`<div class="small dim mt-8">Initial members (optional)</div>
    <div class="chip-list mt-8">${users.map((u) => html`<label class="role-opt${d.memberIds.has(u.id) ? ' on' : ''}">
      <input type="checkbox" name="member" value="${u.id}" ${d.memberIds.has(u.id) ? raw('checked') : ''}>
      <span class="small">${userName(u)}</span>
    </label>`)}</div>` : ''}
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Creating…' : 'Create group'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-create-group'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.name = String(fd.get('name') || '').trim();
    d.memberIds = new Set(fd.getAll('member').map(String));
    st.modal.busy = true; st.modal.error = ''; renderCreateGroup();
    try {
      let createdName = d.name;
      if (st.dir?.writable) {
        const res = await post('/v1/directory/groups', { name: d.name, memberIds: [...d.memberIds] });
        st.dir = res.directory;
        createdName = res.name;
      } else {
        const res = await post('/v1/identities/local-groups', { name: d.name });
        st.dir = await get('/v1/directory');
        createdName = res.name;
      }
      st.tab = 'groups';
      st.selGroup = createdName;
      st.memberEditGroup = null;
      st.actionMsg = `Created group ${createdName}.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderCreateGroup();
    }
  });
}

/* ---------- BYO Directory Connect & Categorized Group Picker ---------- */

function openDirConnect() {
  const cfg = st.dir?.config || { keycloakBaseUrl: '', keycloakRealm: '', keycloakAdminRealm: '', clientId: '' };
  st.modal = {
    type: 'dir-connect', busy: false, error: '',
    data: {
      keycloakBaseUrl: cfg.keycloakBaseUrl || '',
      keycloakRealm: cfg.keycloakRealm || '',
      keycloakAdminRealm: cfg.keycloakAdminRealm || '',
      clientId: cfg.clientId || 'attest-directory',
      clientSecret: '',
    },
  };
  renderDirConnect();
}

function renderDirConnect() {
  const d = st.modal.data;
  const hasSaved = !!st.dir?.config?.clientSecretConfigured;
  const el = showModal('Connect read-only directory', false, html`<form id="m-dir-connect" novalidate>
    <p class="consequence plain">Best practice: create a dedicated read-only service client in Keycloak with <code>view-users</code>, <code>view-realm</code>, and <code>query-groups</code> roles. attest never writes back to Keycloak.</p>
    <div class="fields-2 mt-8">
      <label class="field">Keycloak base URL<input class="mono-in" name="keycloakBaseUrl" value="${d.keycloakBaseUrl}" placeholder="https://idp.example.com" required></label>
      <label class="field">Realm<input class="mono-in" name="keycloakRealm" value="${d.keycloakRealm}" placeholder="home" required></label>
    </div>
    <div class="fields-2">
      <label class="field">Read-only Client ID<input class="mono-in" name="clientId" value="${d.clientId}" placeholder="attest-directory" required></label>
      <label class="field">Admin realm (optional)<input class="mono-in" name="keycloakAdminRealm" value="${d.keycloakAdminRealm}" placeholder="Same as realm"></label>
    </div>
    <label class="field">Client secret<input class="mono-in" name="clientSecret" type="password" autocomplete="off" value="${d.clientSecret}" placeholder="${hasSaved ? 'Saved encrypted — leave blank to keep' : 'Paste service-client secret'}"><span class="hint">Stored encrypted server-side with AES-256-GCM (write-only; never returned to browsers).</span></label>
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="submit" class="btn primary" ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Testing…' : 'Test &amp; discover groups'}</button>
    </div>
  </form>`);
  const form = /** @type {HTMLFormElement} */ (el.querySelector('#m-dir-connect'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    d.keycloakBaseUrl = String(fd.get('keycloakBaseUrl') || '').trim();
    d.keycloakRealm = String(fd.get('keycloakRealm') || '').trim();
    d.keycloakAdminRealm = String(fd.get('keycloakAdminRealm') || '').trim();
    d.clientId = String(fd.get('clientId') || '').trim();
    d.clientSecret = String(fd.get('clientSecret') || '');
    st.modal.busy = true; st.modal.error = ''; renderDirConnect();
    try {
      const probe = await post('/v1/directory/probe', d);
      openDirPickerWithProbe(probe, d);
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderDirConnect();
    }
  });
}

async function openDirPicker() {
  if (!st.dir) return;
  try {
    const probe = await post('/v1/directory/probe', {});
    openDirPickerWithProbe(probe, null);
  } catch (err) {
    st.actionErr = plain(err);
    draw();
  }
}

/** @param {any} probe @param {any} creds */
function openDirPickerWithProbe(probe, creds) {
  const existingSel = new Set(probe.selectedGroups || []);
  const newNames = new Set((st.dir?.newGroups || []).map((g) => g.name));
  const groups = (probe.groups || []).map((/** @type {any} */ g) => ({
    ...g,
    isNew: newNames.has(g.name),
  }));
  /** @type {Set<string>} */
  const selected = new Set();
  for (const g of groups) {
    if (g.kind === 'system' || probe.syncAllGroups || existingSel.has(g.name) || (existingSel.size === 0 && !probe.ignoredGroups?.includes(g.name))) {
      selected.add(g.name);
    }
  }
  st.modal = { type: 'dir-picker', busy: false, error: '', data: { probe, creds, groups, selected } };
  renderDirPicker();
}

function renderDirPicker() {
  const d = st.modal.data;
  const selectable = d.groups.filter((/** @type {any} */ g) => g.kind !== 'system');
  const selectedCount = d.groups.filter((/** @type {any} */ g) => d.selected.has(g.name)).length;
  const byCat = (/** @type {string} */ key) => d.groups.filter((/** @type {any} */ g) => (key === 'group' ? (g.kind === 'group' || g.kind === 'custom') : g.kind === key));

  const el = showModal('Select groups and roles to import', true, html`
    <div class="picker-status">
      <span class="small"><b>${count(d.groups.length, 'group/role', 'groups & roles')} found</b> · ${count(d.probe.userCount || 0, 'user', 'users')} in directory</span>
      <span class="small mono">${selectedCount} selected</span>
    </div>
    <p class="small dim mt-8">Tip: import only the human groups you want to bind to room and device rules in Policy (for example <code>resident</code> or <code>kids</code>). Unchecked groups stay ignored until you review them.</p>
    <div class="picker-bar">
      <div class="chip-list">
        <button type="button" class="btn sm" data-pk-all>Sync all</button>
        <button type="button" class="btn sm" data-pk-none>Clear all</button>
      </div>
    </div>
    ${PICKER_CATEGORIES.map((cat) => {
      const items = byCat(cat.key);
      if (!items.length) return '';
      return html`<section class="dev-cat" data-cat="${cat.key}">
        <div class="dev-cat-head">
          <div><h3>${cat.label} (${items.length})</h3><p class="small dim">${cat.desc}</p></div>
          ${cat.key !== 'system' ? html`<div class="chip-list">
            <button type="button" class="linkbtn small" data-cat-all="${cat.key}">Select all</button>
            <button type="button" class="linkbtn small" data-cat-none="${cat.key}">Deselect all</button>
          </div>` : ''}
        </div>
        <div class="dev-list">
          ${items.map((/** @type {any} */ g) => {
            const locked = g.kind === 'system';
            const checked = locked || d.selected.has(g.name);
            return html`<div class="dev-row grp-pick${checked ? ' on' : ''}">
              <label class="dev-main">
                <input type="checkbox" data-pk-grp="${g.name}" ${checked ? raw('checked') : ''} ${locked ? raw('disabled') : ''}>
                <span class="dev-info">
                  <span class="mono small strong">${g.name}${g.isNew ? html` <span class="pill new">NEW</span>` : ''}</span>
                  ${g.description ? html`<span class="small dim">${g.description}</span>` : ''}
                </span>
              </label>
              <span class="small dim end">${locked ? 'Always synced' : `${count(g.memberCount || 0, 'member', 'members')}`}</span>
            </div>`;
          })}
        </div>
      </section>`;
    })}
    ${st.modal.error ? problem(st.modal.error) : ''}
    <div class="wiz-foot">
      <button type="button" class="btn" data-m-close>Cancel</button>
      <button type="button" class="btn primary" data-pk-save ${st.modal.busy ? raw('aria-busy="true" disabled') : ''}>${st.modal.busy ? 'Saving…' : 'Save &amp; sync selected'}</button>
    </div>`);

  el.querySelector('[data-pk-all]')?.addEventListener('click', () => {
    for (const g of d.groups) d.selected.add(g.name);
    renderDirPicker();
  });
  el.querySelector('[data-pk-none]')?.addEventListener('click', () => {
    d.selected.clear();
    for (const g of d.groups) if (g.kind === 'system') d.selected.add(g.name);
    renderDirPicker();
  });
  el.querySelectorAll('[data-cat-all]').forEach((b) => b.addEventListener('click', () => {
    for (const g of byCat(b.getAttribute('data-cat-all') || '')) d.selected.add(g.name);
    renderDirPicker();
  }));
  el.querySelectorAll('[data-cat-none]').forEach((b) => b.addEventListener('click', () => {
    for (const g of byCat(b.getAttribute('data-cat-none') || '')) if (g.kind !== 'system') d.selected.delete(g.name);
    renderDirPicker();
  }));
  el.querySelectorAll('[data-pk-grp]').forEach((cb) => cb.addEventListener('change', () => {
    const name = cb.getAttribute('data-pk-grp') || '';
    if (/** @type {HTMLInputElement} */ (cb).checked) d.selected.add(name);
    else d.selected.delete(name);
    renderDirPicker();
  }));
  el.querySelector('[data-pk-save]')?.addEventListener('click', async () => {
    const selectedGroups = selectable.filter((/** @type {any} */ g) => d.selected.has(g.name)).map((/** @type {any} */ g) => g.name);
    const ignoredGroups = selectable.filter((/** @type {any} */ g) => !d.selected.has(g.name)).map((/** @type {any} */ g) => g.name);
    /** @type {any} */
    const body = { syncAllGroups: false, selectedGroups, ignoredGroups };
    if (d.creds) {
      body.keycloakBaseUrl = d.creds.keycloakBaseUrl;
      body.keycloakRealm = d.creds.keycloakRealm;
      body.keycloakAdminRealm = d.creds.keycloakAdminRealm;
      body.clientId = d.creds.clientId;
      if (d.creds.clientSecret) body.clientSecret = d.creds.clientSecret;
    }
    st.modal.busy = true; st.modal.error = ''; renderDirPicker();
    try {
      const res = await putJSON('/v1/directory/config', body);
      st.dir = res.directory;
      st.actionMsg = res.syncError ? `Saved group selection (sync warning: ${res.syncError}).` : `Imported ${count(selectedGroups.length, 'group', 'groups')} and synced directory.`;
      closeModal();
      announce(st.actionMsg);
      draw();
    } catch (err) {
      st.modal.busy = false;
      st.modal.error = plain(err);
      renderDirPicker();
    }
  });
}
