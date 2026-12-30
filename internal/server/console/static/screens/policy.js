// Policy: scalable permissions table + dedicated RBAC / FGA rule editor
// page + interactive Decision Simulator backed by POST /v1/decisions/simulate.
// Edits are staged with live blast-radius impact before applying via PUT.

import { html, raw, put, list, fromName } from '../lib/html.js';
import { get, post, put as putJSON, del, plain } from '../lib/api.js';
import { page, loading, loadFailed, mark, problem, announce, narrow, keepFocus } from '../lib/ui.js';
import { levels, level, tag, ANYONE } from '../lib/level.js';
import { href, navigate } from '../lib/router.js';
import { nav } from '../lib/shell.js';

/**
 * @typedef {{ requiredAnchor?: string, allowVoiceOnly?: boolean, originScope?: string, allowedOrigins?: string[],
 *   deviceOverrides?: Record<string, { allowedOrigins?: string[], roles?: string[] }>,
 *   fga?: { enabled?: boolean, engine?: string, store?: string, endpoint?: string, objectType?: string, relation?: string, resourceTpl?: string, pushdown?: boolean } }} PermissionRule
 * @typedef {{ bands: import('../lib/level.js').Band[], permissions: Record<string,string>, floor?: string[],
 *   agents: Record<string,string[]>, roles?: Record<string,string[]>, labels?: Record<string,string>,
 *   rules?: Record<string, PermissionRule> }} Policy
 * @typedef {{ id: string, displayName: string, roles: string[] }} Person
 * @typedef {{ id?: string, identityId: string, agent: string, permissions: string[], zones?: string[], ceiling?: string, grantedBy?: string, revokedAt?: string, expiresAt?: string }} Delegation
 * @typedef {{ name: string, label: string, level: string, roles: string[], agents: string[], rule: PermissionRule }} Action
 * @typedef {{ warn: boolean, text: import('../lib/html.js').Markup }} Change
 */

const DRAFT_KEY = 'attest.policy.draft';
const DEFAULT_ZONES = ['vault-door', 'rack-a', 'lab-bench', 'ops-desk', 'kitchen', 'living-room', 'hallway'];

const st = {
  /** @type {Policy|null} */ base: null,
  /** @type {Policy|null} */ draft: null,
  /** @type {Person[]} */ people: [],
  /** @type {Delegation[]} */ delegations: [],
  /** @type {string[]} */ zones: DEFAULT_ZONES.slice(),
  error: '',
  applyError: '',
  applied: '',
  busy: false,
  /** @type {HTMLElement|null} */ main: null,
  /** @type {string|null} */ sel: null,
  /** @type {string|null} */ editId: null,
  filterMode: 'all',
  filterQ: '',
  roleSearch: '',
  grOpen: false,
  devOpen: false,
  addOpen: false,
  addType: 'action',
  addError: '',
  /** @type {{ open: boolean, agent: string, subject: string, permission: string, resource: string, targetZone: string, result: any, error: string, busy: boolean }} */
  sim: { open: false, agent: '', subject: '', permission: '', resource: '', targetZone: '', result: null, error: '', busy: false },
};

/** @type {import('../lib/shell.js').Screen & { openSimulator: (opts?: { agent?: string, subject?: string, permission?: string, resource?: string, targetZone?: string }) => void }} */
export const policy = {
  id: 'policy',
  show(main, route) {
    const fresh = main.dataset.shown !== 'policy';
    st.main = main;
    main.dataset.shown = 'policy';
    if (route.id && route.query.has('edit')) {
      st.editId = route.id;
      st.sel = route.id;
    } else {
      st.editId = null;
      st.sel = route.id;
    }
    if (fresh || !st.base) load();
    else draw();
    if (route.id && !st.editId && narrow()) {
      /** @type {HTMLElement|null} */ (main.querySelector('.detail'))?.focus({ preventScroll: true });
    }
  },
  items() {
    return st.base ? actions(cur()).map((a) => ({ label: `Policy: ${a.name}`, href: href('policy', a.name) + '?edit=1', group: 'Policy' })) : [];
  },
  pending: () => changes().length > 0,
  openSimulator,
};

const cur = () => /** @type {Policy} */ (st.draft || st.base);

/** @param {unknown} v @returns {string} */
function stable(v) {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).filter((k) => /** @type {any} */ (v)[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${stable(/** @type {any} */ (v)[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

/** @param {Policy} p @returns {Policy} */
function clean(p) {
  /** @type {Policy} */
  const out = {
    bands: p.bands || [],
    permissions: p.permissions || {},
    floor: p.floor || [],
    agents: p.agents || {},
    roles: p.roles || {},
    labels: p.labels || {},
  };
  if (p.rules && Object.keys(p.rules).length) out.rules = p.rules;
  return out;
}

const clone = (/** @type {Policy} */ p) => /** @type {Policy} */ (JSON.parse(JSON.stringify(clean(p))));

async function load() {
  st.error = '';
  draw();
  try {
    const [p, people, delegations] = await Promise.all([
      get('/v1/settings/policy'),
      get('/v1/identities'),
      get('/v1/delegations'),
    ]);
    st.base = clean(p);
    st.people = people || [];
    st.delegations = delegations || [];
    restoreDraft();
    try {
      const cov = await get('/v1/integrations/coverage');
      if (Array.isArray(cov) && cov.length) {
        st.zones = [...new Set([...cov.map((c) => c.zone), ...DEFAULT_ZONES])];
      }
    } catch { /* integrations optional */ }
  } catch (e) {
    st.error = plain(e);
  }
  draw();
  nav();
}

function saveDraft() {
  try {
    if (st.draft && st.base && changes().length) {
      sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ base: stable(st.base), draft: st.draft }));
    } else {
      sessionStorage.removeItem(DRAFT_KEY);
    }
  } catch { /* private mode */ }
}

function restoreDraft() {
  if (st.draft) return;
  try {
    const saved = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null');
    if (saved && saved.base === stable(st.base)) st.draft = saved.draft;
  } catch { /* nothing saved */ }
}

/** @param {Policy} p @returns {Action[]} */
function actions(p) {
  const names = new Set([...Object.keys(p.permissions || {}), ...(p.floor || [])]);
  const lv = levels(p.bands);
  return [...names].map((name) => ({
    name,
    label: (p.labels || {})[name] || fromName(name),
    level: (p.floor || []).includes(name) ? ANYONE : p.permissions[name],
    roles: Object.keys(p.roles || {}).filter((r) => (p.roles || {})[r].includes(name)).sort(),
    agents: Object.keys(p.agents || {}).filter((a) => p.agents[a].includes(name) || p.agents[a].includes('*')).sort(),
    rule: (p.rules || {})[name] || {},
  })).sort((a, b) => level(lv, b.level).rank - level(lv, a.level).rank || a.name.localeCompare(b.name));
}

const roleNames = (/** @type {Policy} */ p) => Object.keys(p.roles || {}).sort((a, b) => a.localeCompare(b));
const agentNames = (/** @type {Policy} */ p) => Object.keys(p.agents || {}).sort((a, b) => a.localeCompare(b));
const personName = (/** @type {Person} */ x) => x.displayName || x.id;
const holds = (/** @type {Policy} */ p, /** @type {Person} */ x, /** @type {string} */ name) =>
  x.roles.some((r) => ((p.roles || {})[r] || []).includes(name));

/** @param {(p: Policy) => void} fn */
function edit(fn) {
  if (!st.base) return;
  if (!st.draft) st.draft = clone(st.base);
  fn(st.draft);
  st.draft.floor ||= [];
  st.draft.roles ||= {};
  st.draft.labels ||= {};
  st.draft.rules ||= {};
  st.applied = '';
  st.applyError = '';
  if (!changes().length) st.draft = null;
  saveDraft();
  nav();
}

/** @returns {Change[]} */
function changes() {
  if (!st.draft || !st.base) return [];
  const b = st.base, d = st.draft;
  /** @type {Change[]} */
  const out = [];
  for (const r of roleNames(d)) if (!(r in (b.roles || {}))) out.push({ warn: false, text: html`New role <code>${r}</code>` });
  for (const r of roleNames(b)) if (!(r in (d.roles || {}))) out.push({ warn: true, text: html`Remove role <code>${r}</code>` });
  for (const ag of agentNames(d)) if (!(ag in b.agents)) out.push({ warn: false, text: html`New agent <code>${ag}</code>` });
  for (const ag of agentNames(b)) if (!(ag in d.agents)) out.push({ warn: true, text: html`Remove agent <code>${ag}</code>` });

  const bMap = new Map(actions(b).map((a) => [a.name, a]));
  const dMap = new Map(actions(d).map((a) => [a.name, a]));
  for (const [name, a] of dMap) {
    const o = bMap.get(name);
    if (!o) { out.push({ warn: false, text: html`Add permission <code>${name}</code> (${a.level || 'floor'})` }); continue; }
    if (o.level !== a.level) out.push({ warn: a.level === ANYONE, text: html`<code>${name}</code> band: ${o.level || 'floor'} → ${a.level || 'floor'}` });
    if (stable(o.roles) !== stable(a.roles)) out.push({ warn: a.roles.length < o.roles.length, text: html`<code>${name}</code> roles updated (${a.roles.length})` });
    if (stable(o.agents) !== stable(a.agents)) out.push({ warn: false, text: html`<code>${name}</code> agents updated (${a.agents.length})` });
    if (stable(o.rule) !== stable(a.rule)) out.push({ warn: !!a.rule.allowVoiceOnly && !o.rule.allowVoiceOnly, text: html`<code>${name}</code> rule/FGA/zone updated` });
  }
  for (const name of bMap.keys()) if (!dMap.has(name)) out.push({ warn: true, text: html`Remove permission <code>${name}</code>` });
  return out;
}

function impactBar() {
  const ch = changes();
  if (!ch.length && !st.applyError && !st.applied) return '';
  if (st.applied && !ch.length) {
    return html`<div class="impact-bar"><span>${mark('ok')} ${st.applied}</span></div>`;
  }
  return html`<div class="impact-bar">
    <div>
      ${st.applyError ? problem(st.applyError) : ''}
      ${ch.map((c) => html`<div class="small">${c.warn ? mark('warn') : raw('<span class="dotlive"></span>')} ${c.text}</div>`)}
    </div>
    <div class="btns">
      <button type="button" class="btn sm" data-discard ${st.busy ? raw('disabled') : ''}>Discard</button>
      <button type="button" class="btn live sm" data-apply ${st.busy ? raw('disabled aria-busy="true"') : ''}>Apply ${ch.length} change${ch.length === 1 ? '' : 's'}</button>
    </div>
  </div>`;
}

/** @param {Action} a */
function authBadges(a) {
  if (a.level === ANYONE) return html`<span class="pill">floor · anyone</span>`;
  const rTxt = a.roles.length === 1 ? '1 role' : `${a.roles.length} roles`;
  const fga = a.rule.fga;
  if (fga?.enabled) {
    return html`<span class="chip-list"><span class="pill">RBAC · ${rTxt}</span><span class="pill live">${fga.engine || 'openfga'} · ${fga.relation || 'check'}@${fga.objectType || 'obj'}</span></span>`;
  }
  return html`<span class="pill">RBAC · ${rTxt}</span>`;
}

function draw() {
  if (!st.main || st.main.dataset.shown !== 'policy') return;
  keepFocus(() => put(/** @type {HTMLElement} */ (st.main), view()));
  wire(/** @type {HTMLElement} */ (st.main));
}

function view() {
  const back = { href: href('policy'), label: 'Policy' };
  if (st.error) return page({ title: 'Policy', lede: 'RBAC, FGA, assurance bands, and spatial rules.', master: loadFailed(st.error), detail: '', pushed: false, back });
  if (!st.base) return page({ title: 'Policy', lede: 'RBAC, FGA, assurance bands, and spatial rules.', master: loading(), detail: '', pushed: false, back });
  if (st.editId) return ruleEditorView(st.editId);

  const p = cur();
  const lv = levels(p.bands);
  const all = actions(p);
  const filtered = all.filter((a) => {
    if (st.filterMode === 'fga' && !a.rule.fga?.enabled) return false;
    if (st.filterMode === 'rbac' && (a.level === ANYONE || a.rule.fga?.enabled)) return false;
    if (st.filterMode === 'floor' && a.level !== ANYONE) return false;
    const q = st.filterQ.trim().toLowerCase();
    if (q && !`${a.name} ${a.label} ${a.roles.join(' ')} ${a.rule.fga?.relation || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!st.sel && !narrow() && filtered.length) st.sel = filtered[0].name;

  const filters = html`<div class="filters">
    <label>Model <select id="pf-mode">
      <option value="all" ${st.filterMode === 'all' ? raw('selected') : ''}>all permissions</option>
      <option value="rbac" ${st.filterMode === 'rbac' ? raw('selected') : ''}>RBAC only</option>
      <option value="fga" ${st.filterMode === 'fga' ? raw('selected') : ''}>FGA enabled</option>
      <option value="floor" ${st.filterMode === 'floor' ? raw('selected') : ''}>floor</option>
    </select></label>
    <input type="search" id="pf-q" placeholder="Filter permission, role, relation…" value="${st.filterQ}">
    <button type="button" class="btn sm" data-toggle-add>+ Add</button>
    <span class="count">${filtered.length}/${all.length}</span>
  </div>`;

  const addPanel = st.addOpen ? html`<form class="addform" id="pol-add-form">
    <div class="fields-2">
      <label class="field">Kind<select id="add-type">
        <option value="action" ${st.addType === 'action' ? raw('selected') : ''}>Permission</option>
        <option value="role" ${st.addType === 'role' ? raw('selected') : ''}>Role / Group</option>
        <option value="agent" ${st.addType === 'agent' ? raw('selected') : ''}>Agent (client ID)</option>
      </select></label>
      <label class="field">Identifier<input class="mono-in" id="add-name" placeholder="${st.addType === 'action' ? 'vault.unlock' : st.addType === 'role' ? 'ops-engineer' : 'mcp-ops-gateway'}" required></label>
    </div>
    ${st.addError ? problem(st.addError) : ''}
    <div class="acts"><button type="submit" class="btn primary sm">Stage add</button><button type="button" class="btn quiet sm" data-toggle-add>Cancel</button></div>
  </form>` : '';

  const row = (/** @type {Action} */ a) => {
    const l = level(lv, a.level);
    const active = st.sel === a.name;
    return html`<div class="row r-pol" data-sel="${a.name}" ${active ? raw('aria-current="true"') : ''}>
      <a class="ellipsis" href="${href('policy', a.name)}">
        <span class="name">${a.label}</span>
        <span class="dim mono small block-sub">${a.name}</span>
      </a>
      <span>${tag(l)}</span>
      <span class="hide-sm">${authBadges(a)}</span>
      <span class="mono small dim hide-sm">${a.agents.length} agent${a.agents.length === 1 ? '' : 's'}</span>
      <a class="linkbtn small" href="${href('policy', a.name)}?edit=1" aria-label="Edit ${a.name}">›</a>
    </div>`;
  };

  const master = html`${filters}${addPanel}
    <div class="colhead r-pol"><span>Permission</span><span>Min Band</span><span class="hide-sm">Authorization</span><span class="hide-sm">Agents</span><span></span></div>
    ${filtered.length ? filtered.map(row) : html`<p class="note lead">No permissions match filters.</p>`}
    <div class="group mt-24">
      <div class="ghead"><h2>Admin delegation guardrails</h2><span class="meta">${st.delegations.filter((d) => !d.revokedAt).length} active</span></div>
      ${st.delegations.filter((d) => !d.revokedAt && (d.zones?.length || d.ceiling || d.expiresAt)).map((d) => html`
        <div class="row r-two">
          <span><code class="strong">${d.identityId}</code> · <code>${d.agent}</code> → <code>${(d.permissions || []).join(', ')}</code>
            <span class="small dim"> ${d.zones?.length ? `in ${d.zones.join(', ')}` : ''}${d.ceiling ? ` cap:${d.ceiling}` : ''}${d.expiresAt ? ` until ${d.expiresAt.slice(0, 10)}` : ''}</span></span>
          <button type="button" class="linkbtn small txt-no" data-del-deleg="${d.id || ''}">Remove</button>
        </div>`)}
    </div>`;

  const sel = all.find((a) => a.name === st.sel) || filtered[0];
  const detail = sel ? detailSummary(p, lv, sel) : html`<p class="empty-detail">Select a permission to inspect its RBAC, FGA, and assurance rules.</p>`;

  return page({
    title: 'Policy',
    lede: 'Click any permission to open its dedicated RBAC, FGA, modality-anchor, and cross-zone rule editor.',
    action: html`<button type="button" class="btn primary" data-open-sim>Simulate decision</button>`,
    extra: impactBar(),
    master,
    detail,
    pushed: !!st.sel && !!sel,
    back,
  });
}

/** @param {Policy} p @param {import('../lib/level.js').Level[]} lv @param {Action} a */
function detailSummary(p, lv, a) {
  const l = level(lv, a.level);
  const r = a.rule || {};
  const holders = a.level === ANYONE ? st.people : st.people.filter((x) => holds(p, x, a.name));
  return html`
    <div class="dh">
      <div><div class="kicker mono">${a.name}</div><h2>${a.label}</h2></div>
      ${tag(l)}
    </div>
    <div class="acts mb-12">
      <a class="btn primary" href="${href('policy', a.name)}?edit=1">Edit RBAC / FGA rules →</a>
      <button type="button" class="btn" data-open-sim="${a.name}">Simulate</button>
    </div>
    <div class="sec">
      <h3>Assurance band</h3>
      <div class="mono small">${l.spec || l.desc}</div>
      ${r.allowVoiceOnly ? html`<p class="consequence mt-8">Voice-only allowed — acoustic bleed across zones possible.</p>` : ''}
      ${r.requiredAnchor ? html`<p class="small dim mt-8">Spatial anchor: <code>${r.requiredAnchor}</code></p>` : ''}
    </div>
    <div class="sec">
      <h3>Origin scope (cross-zone)</h3>
      <p class="mono small">${r.originScope || 'same-zone'}${r.allowedOrigins?.length ? ` · from: ${r.allowedOrigins.join(', ')}` : ''}</p>
    </div>
    <div class="sec">
      <h3>RBAC roles (${a.roles.length})</h3>
      ${a.level === ANYONE ? html`<p class="small dim">Floor permission — open to anyone.</p>` : html`<div class="chip-list">${a.roles.length ? a.roles.map((rn) => html`<span class="pill">${rn}</span>`) : html`<span class="small dim">None assigned</span>`}</div>`}
    </div>
    <div class="sec">
      <h3>Fine-grained authorization (FGA)</h3>
      ${r.fga?.enabled ? html`<dl class="kv">
        <dt>engine</dt><dd class="mono">${r.fga.engine || 'openfga'} (${r.fga.store || 'default'})</dd>
        <dt>relation</dt><dd class="mono">${r.fga.relation || ''}@${r.fga.objectType || ''}</dd>
        <dt>resource</dt><dd class="mono">${r.fga.resourceTpl || ''}</dd>
        <dt>pushdown</dt><dd class="mono">${r.fga.pushdown ? 'assurance_band + zone' : 'off'}</dd>
      </dl>` : html`<p class="small dim">Disabled. Open the rule editor to attach an OpenFGA / SpiceDB relation check.</p>`}
    </div>
    <div class="sec">
      <h3>Eligible principals (${holders.length})</h3>
      <ul class="lines">${holders.length ? holders.map((x) => html`<li><span>${personName(x)}</span><span class="rt mono">${x.roles.join(', ')}</span></li>`) : html`<li class="dim">None yet</li>`}</ul>
    </div>`;
}

/** @param {string} permName */
function ruleEditorView(permName) {
  const p = cur();
  const lv = levels(p.bands);
  const a = actions(p).find((x) => x.name === permName);
  if (!a) {
    return html`<div class="rule-page"><a class="crumb" href="${href('policy')}">← Policy</a><p class="note">Permission <code>${permName}</code> not found.</p></div>`;
  }
  const r = a.rule || {};
  const fga = r.fga || { enabled: false, engine: 'openfga', store: '', endpoint: '', objectType: permName.split('.')[0], relation: 'operator', resourceTpl: `${permName.split('.')[0]}:{zone}`, pushdown: true };
  const fgaObj = (fga.resourceTpl || `${fga.objectType || 'resource'}:{zone}`).replace('{zone}', 'kitchen');
  const isKeto = fga.engine === 'ory-keto';
  const ketoNs = fga.objectType || fga.store || 'resource';
  const ketoObj = fgaObj.startsWith(`${ketoNs}:`) ? fgaObj.slice(ketoNs.length + 1) : fgaObj;
  const fgaPreview = !fga.enabled
    ? '// FGA disabled — evaluated using IdP RBAC roles only.'
    : isKeto
      ? `POST /relation-tuples/check\n{\n  "namespace": "${ketoNs}",\n  "object": "${ketoObj}",\n  "relation": "${fga.relation || 'operator'}",\n  "subject_id": "user:maya"\n}`
      : `Check(\n  user: "user:maya",\n  relation: "${fga.relation || 'operator'}",\n  object: "${fgaObj}"${fga.pushdown ? `,\n  context: { assurance_band: "${a.level || 'floor'}", zone: "kitchen" }` : ''}\n)`;
  const rq = st.roleSearch.trim().toLowerCase();
  const rList = roleNames(p).filter((rn) => !rq || rn.toLowerCase().includes(rq));
  const originScope = r.originScope || 'same-zone';
  const permDeleg = st.delegations.filter((d) => !d.revokedAt && (d.permissions || []).includes(permName));
  const devEntries = Object.entries(r.deviceOverrides || {});

  return html`<header class="ph">
      <div>
        <a class="crumb" href="${href('policy', permName)}">← Policy</a>
        <h1 tabindex="-1" id="h1">${a.label} <span class="mono dim small">${a.name}</span></h1>
        <p class="lede">Configure assurance band, spatial modality anchor, RBAC groups, cross-zone origin rules, and FGA checks.</p>
      </div>
      <div class="ph-act"><button type="button" class="btn primary" data-open-sim="${a.name}">Simulate ${a.name}</button></div>
    </header>
    ${impactBar()}
    <div class="rule-page">
      <div class="rule-grid">
        <div>
          <section class="rule-sec">
            <h3><span>Assurance band</span><span class="mono small dim">${level(lv, a.level).spec || 'anyone'}</span></h3>
            <div class="band-cards">
              ${lv.map((l) => html`<button type="button" class="band-card" data-set-band="${l.key}" aria-pressed="${a.level === l.key}">
                ${tag(l)}<span class="small mono dim">${l.spec || 'anyone'}</span>
              </button>`)}
            </div>
          </section>

          <section class="rule-sec">
            <h3><span>Modality anchor (physical safety)</span></h3>
            <label class="toggle-row">
              <span><b class="small block-sub">Require spatial anchor (face)</b><span class="small dim">Prevents acoustic bleed across adjacent rooms</span></span>
              <input type="checkbox" id="rule-anchor-face" ${(r.requiredAnchor || '') === 'face' ? raw('checked') : ''}>
            </label>
            <label class="toggle-row mt-8">
              <span><b class="small block-sub">Allow voice-only fallback</b><span class="small dim">Permit voice without line-of-sight camera</span></span>
              <input type="checkbox" id="rule-voice-only" ${r.allowVoiceOnly ? raw('checked') : ''}>
            </label>
            ${r.allowVoiceOnly ? html`<p class="consequence mt-8">Acoustic bleed risk: speech in a hallway or adjacent room can trigger this microphone.</p>` : ''}
          </section>

          <section class="rule-sec">
            <h3><span>RBAC · IdP roles &amp; groups</span><span class="mono small dim">${a.roles.length}/${roleNames(p).length} assigned</span></h3>
            ${a.level === ANYONE ? html`<p class="small dim">Floor permissions bypass role checks.</p>` : html`
              <input type="search" id="pol-role-search" placeholder="Filter roles or groups…" value="${st.roleSearch}">
              <div class="role-grid">
                ${rList.length ? rList.map((rn) => {
                  const on = a.roles.includes(rn);
                  const cnt = st.people.filter((x) => x.roles.includes(rn)).length;
                  return html`<label class="role-opt${on ? ' on' : ''}">
                    <input type="checkbox" data-rule-role="${rn}" ${on ? raw('checked') : ''}>
                    <span class="mono small strong">${rn}</span>
                    <span class="r-meta">${cnt} user${cnt === 1 ? '' : 's'}</span>
                  </label>`;
                }) : html`<p class="small dim">No matching roles.</p>`}
              </div>`}
          </section>

          <section class="rule-sec">
            <h3><span>Allowed agents</span></h3>
            <div class="chip-list">
              ${agentNames(p).map((ag) => {
                const on = a.agents.includes(ag);
                return html`<label class="role-opt${on ? ' on' : ''}">
                  <input type="checkbox" data-rule-agent="${ag}" ${on ? raw('checked') : ''}>
                  <span class="mono small">${ag}</span>
                </label>`;
              })}
            </div>
          </section>
        </div>

        <div>
          <section class="rule-sec">
            <h3><span>Origin → Target (cross-zone posture)</span><span class="pill">${originScope}</span></h3>
            <label class="field">Origin scope<select id="rule-origin-scope">
              <option value="same-zone" ${originScope === 'same-zone' ? raw('selected') : ''}>Same zone as target (kindly deny-by-default)</option>
              <option value="selected" ${originScope === 'selected' ? raw('selected') : ''}>Selected origin zones</option>
              <option value="any" ${originScope === 'any' ? raw('selected') : ''}>Any zone (non-spatial personal action)</option>
            </select></label>
            ${originScope === 'selected' ? html`<div class="chip-list mt-8">
              ${st.zones.map((z) => {
                const on = (r.allowedOrigins || []).includes(z);
                return html`<label class="role-opt${on ? ' on' : ''}">
                  <input type="checkbox" data-origin-zone="${z}" ${on ? raw('checked') : ''}>
                  <span class="mono small">${z}</span>
                </label>`;
              })}
            </div>` : ''}
            <div class="mt-12">
              <div class="ghead"><h2>Device overrides</h2><button type="button" class="linkbtn small" data-toggle-dev>${st.devOpen ? 'Cancel' : '+ Add override'}</button></div>
              ${st.devOpen ? html`<form id="dev-override-form" class="mt-8">
                <div class="fields-2">
                  <label class="field">Device resource<input class="mono-in" name="device" placeholder="kitchen/dishwasher" required></label>
                  <label class="field">Allowed origins (csv)<input class="mono-in" name="origins" placeholder="living-room,kitchen" required></label>
                </div>
                <label class="field">Restrict to roles (optional csv)<input class="mono-in" name="roles" placeholder="parent,sre-admin"></label>
                <div class="acts"><button type="submit" class="btn primary sm">Stage override</button></div>
              </form>` : ''}
              <ul class="lines">${devEntries.length ? devEntries.map(([dev, ov]) => html`<li>
                <span><code class="strong">${dev}</code> ← <span class="mono small">${(ov.allowedOrigins || []).join(', ')}</span>${ov.roles?.length ? html` <span class="pill">${ov.roles.join(', ')}</span>` : ''}</span>
                <span class="rt"><button type="button" class="linkbtn small txt-no" data-del-dev="${dev}">Remove</button></span>
              </li>`) : html`<li class="dim">No device-specific cross-zone overrides.</li>`}</ul>
            </div>
          </section>

          <section class="rule-sec">
            <h3><span>Fine-Grained Authorization (FGA / ReBAC)</span>${fga.enabled ? html`<span class="pill live">${fga.engine || 'openfga'}</span>` : html`<span class="pill">off</span>`}</h3>
            <label class="toggle-row">
              <span><b class="small block-sub">Require relationship check</b><span class="small dim">Evaluate tuple policy via decision.Authorizer</span></span>
              <input type="checkbox" id="fga-toggle" ${fga.enabled ? raw('checked') : ''}>
            </label>
            ${fga.enabled ? html`
              <div class="fields-2">
                <label class="field">Engine<select id="fga-engine">
                  <option value="openfga" ${(fga.engine || 'openfga') === 'openfga' ? raw('selected') : ''}>OpenFGA</option>
                  <option value="ory-keto" ${fga.engine === 'ory-keto' ? raw('selected') : ''}>Ory Keto</option>
                  <option value="spicedb" ${fga.engine === 'spicedb' ? raw('selected') : ''} disabled>SpiceDB (coming soon)</option>
                </select></label>
                <label class="field">${isKeto ? 'Namespace (optional if Object type set)' : 'Store ID'}<input class="mono-in" id="fga-store" value="${fga.store || ''}"></label>
              </div>
              <label class="field">FGA API Endpoint<input class="mono-in" id="fga-endpoint" value="${fga.endpoint || ''}" placeholder="${isKeto ? 'http://ory-keto-read:4466' : 'http://openfga:8080'}" required></label>
              <div class="fields-2">
                <label class="field">${isKeto ? 'Namespace / object type' : 'Object type'}<input class="mono-in" id="fga-type" value="${fga.objectType || ''}"></label>
                <label class="field">Relation<input class="mono-in" id="fga-rel" value="${fga.relation || ''}"></label>
              </div>
              <label class="field">Resource template<input class="mono-in" id="fga-tpl" value="${fga.resourceTpl || ''}" placeholder="${isKeto ? '{zone}' : 'vault:{zone}'}"></label>
              ${isKeto ? '' : html`<label class="toggle-row mt-8">
                <span><b class="small block-sub">Context pushdown</b><span class="small dim">Pass assurance_band &amp; zone to engine</span></span>
                <input type="checkbox" id="fga-pushdown" ${fga.pushdown ? raw('checked') : ''}>
              </label>`}` : ''}
            <pre class="fga-preview">${fgaPreview}</pre>
          </section>

          <section class="rule-sec">
            <h3><span>Admin delegation guardrails</span><button type="button" class="linkbtn small" data-toggle-gr>${st.grOpen ? 'Cancel' : '+ Add'}</button></h3>
            ${st.grOpen ? html`<form id="gr-form" class="mb-12">
              <div class="fields-2">
                <label class="field">Identity<select name="identityId">${st.people.map((x) => html`<option value="${x.id}">${personName(x)}</option>`)}</select></label>
                <label class="field">Agent<select name="agent">${agentNames(p).map((ag) => html`<option value="${ag}">${ag}</option>`)}</select></label>
              </div>
              <div class="fields-2">
                <label class="field">Zones (csv)<input class="mono-in" name="zones" placeholder="vault-door"></label>
                <label class="field">Expires<input type="date" name="expires"></label>
              </div>
              <div class="acts"><button type="submit" class="btn primary sm">Save guardrail</button></div>
            </form>` : ''}
            <ul class="lines">${permDeleg.length ? permDeleg.map((d) => html`<li>
              <span><code class="strong">${d.identityId}</code> · <code>${d.agent}</code> ${d.zones?.length ? `in ${d.zones.join(', ')}` : ''}</span>
              <span class="rt"><button type="button" class="linkbtn small txt-no" data-del-deleg="${d.id || ''}">Remove</button></span>
            </li>`) : html`<li class="dim">No guardrails for ${permName}.</li>`}</ul>
          </section>

          <section class="rule-sec">
            <button type="button" class="btn danger sm" data-remove-perm="${permName}">Remove permission ${permName}</button>
          </section>
        </div>
      </div>
    </div>`;
}

/** @param {HTMLElement} root */
function wire(root) {
  root.querySelector('[data-discard]')?.addEventListener('click', () => { st.draft = null; st.applyError = ''; saveDraft(); nav(); draw(); });
  root.querySelector('[data-apply]')?.addEventListener('click', applyChanges);
  root.querySelectorAll('[data-open-sim]').forEach((el) => el.addEventListener('click', () => {
    const perm = el.getAttribute('data-open-sim') || st.editId || st.sel || '';
    openSimulator({ permission: perm });
  }));
  root.querySelector('#pf-mode')?.addEventListener('change', (e) => { st.filterMode = /** @type {HTMLSelectElement} */ (e.target).value; draw(); });
  root.querySelector('#pf-q')?.addEventListener('input', (e) => { st.filterQ = /** @type {HTMLInputElement} */ (e.target).value; draw(); });
  root.querySelectorAll('[data-toggle-add]').forEach((el) => el.addEventListener('click', () => { st.addOpen = !st.addOpen; st.addError = ''; draw(); }));
  root.querySelector('#add-type')?.addEventListener('change', (e) => { st.addType = /** @type {HTMLSelectElement} */ (e.target).value; draw(); });
  root.querySelector('#pol-add-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const name = /** @type {HTMLInputElement} */ (root.querySelector('#add-name')).value.trim();
    if (!name) return;
    edit((p) => {
      if (st.addType === 'action') {
        const firstBand = p.bands[0]?.name || '';
        if (firstBand) p.permissions[name] = firstBand;
        else (p.floor ||= []).push(name);
      } else if (st.addType === 'role') {
        (p.roles ||= {})[name] ||= [];
      } else {
        p.agents[name] ||= [];
      }
    });
    st.addOpen = false;
    draw();
  });
  root.querySelectorAll('[data-sel]').forEach((el) => el.addEventListener('click', (e) => {
    if (/** @type {Element} */ (e.target).closest('a')) return;
    const name = el.getAttribute('data-sel');
    if (name) navigate(href('policy', name));
  }));
  root.querySelectorAll('[data-del-deleg]').forEach((el) => el.addEventListener('click', async () => {
    const id = el.getAttribute('data-del-deleg');
    if (!id) return;
    try {
      await del(`/v1/delegations/${encodeURIComponent(id)}`);
      st.delegations = await get('/v1/delegations');
      announce('Guardrail removed');
      draw();
    } catch (err) { st.applyError = plain(err); draw(); }
  }));

  if (!st.editId) return;
  const pn = st.editId;
  /** @param {(r: PermissionRule) => void} fn */
  const editRule = (fn) => edit((p) => {
    p.rules ||= {};
    p.rules[pn] ||= {};
    fn(p.rules[pn]);
  });

  root.querySelectorAll('[data-set-band]').forEach((btn) => btn.addEventListener('click', () => {
    const key = btn.getAttribute('data-set-band') || ANYONE;
    edit((p) => {
      p.floor = (p.floor || []).filter((x) => x !== pn);
      delete p.permissions[pn];
      if (key === ANYONE) p.floor.push(pn);
      else p.permissions[pn] = key;
    });
    draw();
  }));
  root.querySelector('#rule-anchor-face')?.addEventListener('change', (e) => {
    const on = /** @type {HTMLInputElement} */ (e.target).checked;
    editRule((r) => { r.requiredAnchor = on ? 'face' : ''; });
    draw();
  });
  root.querySelector('#rule-voice-only')?.addEventListener('change', (e) => {
    const on = /** @type {HTMLInputElement} */ (e.target).checked;
    editRule((r) => { r.allowVoiceOnly = on; });
    draw();
  });
  root.querySelector('#pol-role-search')?.addEventListener('input', (e) => { st.roleSearch = /** @type {HTMLInputElement} */ (e.target).value; draw(); });
  root.querySelectorAll('[data-rule-role]').forEach((chk) => chk.addEventListener('change', () => {
    const rn = chk.getAttribute('data-rule-role') || '';
    edit((p) => {
      const l = (p.roles ||= {})[rn] || [];
      p.roles[rn] = l.includes(pn) ? l.filter((x) => x !== pn) : [...l, pn];
    });
    draw();
  }));
  root.querySelectorAll('[data-rule-agent]').forEach((chk) => chk.addEventListener('change', () => {
    const ag = chk.getAttribute('data-rule-agent') || '';
    edit((p) => {
      let l = p.agents[ag] || [];
      if (l.includes('*')) l = actions(p).map((x) => x.name).filter((x) => x !== pn);
      else l = l.includes(pn) ? l.filter((x) => x !== pn) : [...l, pn];
      p.agents[ag] = l;
    });
    draw();
  }));
  root.querySelector('#rule-origin-scope')?.addEventListener('change', (e) => {
    const val = /** @type {HTMLSelectElement} */ (e.target).value;
    editRule((r) => { r.originScope = val; });
    draw();
  });
  root.querySelectorAll('[data-origin-zone]').forEach((chk) => chk.addEventListener('change', () => {
    const z = chk.getAttribute('data-origin-zone') || '';
    editRule((r) => {
      const l = r.allowedOrigins || [];
      r.allowedOrigins = l.includes(z) ? l.filter((x) => x !== z) : [...l, z];
    });
    draw();
  }));
  root.querySelector('[data-toggle-dev]')?.addEventListener('click', () => { st.devOpen = !st.devOpen; draw(); });
  root.querySelector('#dev-override-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    const dev = String(fd.get('device') || '').trim();
    const origins = String(fd.get('origins') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const roles = String(fd.get('roles') || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!dev || !origins.length) return;
    editRule((r) => { (r.deviceOverrides ||= {})[dev] = { allowedOrigins: origins, roles }; });
    st.devOpen = false;
    draw();
  });
  root.querySelectorAll('[data-del-dev]').forEach((el) => el.addEventListener('click', () => {
    const dev = el.getAttribute('data-del-dev') || '';
    editRule((r) => { if (r.deviceOverrides) delete r.deviceOverrides[dev]; });
    draw();
  }));
  root.querySelector('#fga-toggle')?.addEventListener('change', (e) => {
    const on = /** @type {HTMLInputElement} */ (e.target).checked;
    editRule((r) => {
      r.fga = { ...(r.fga || { engine: 'openfga', store: '', endpoint: '', objectType: pn.split('.')[0], relation: 'operator', resourceTpl: `${pn.split('.')[0]}:{zone}`, pushdown: true }), enabled: on };
    });
    draw();
  });
  [['#fga-engine', 'engine'], ['#fga-store', 'store'], ['#fga-endpoint', 'endpoint'], ['#fga-type', 'objectType'], ['#fga-rel', 'relation'], ['#fga-tpl', 'resourceTpl']].forEach(([sel, key]) => {
    root.querySelector(sel)?.addEventListener('change', (e) => {
      const val = /** @type {HTMLInputElement|HTMLSelectElement} */ (e.target).value;
      editRule((r) => {
        r.fga = { ...(r.fga || { enabled: true }), [key]: val };
      });
      draw();
    });
  });
  root.querySelector('#fga-pushdown')?.addEventListener('change', (e) => {
    const on = /** @type {HTMLInputElement} */ (e.target).checked;
    editRule((r) => { r.fga = { ...(r.fga || { enabled: true }), pushdown: on }; });
    draw();
  });
  root.querySelector('[data-toggle-gr]')?.addEventListener('click', () => { st.grOpen = !st.grOpen; draw(); });
  root.querySelector('#gr-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    const zonesRaw = String(fd.get('zones') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const expRaw = String(fd.get('expires') || '').trim();
    /** @type {any} */
    const body = { identityId: fd.get('identityId'), agent: fd.get('agent'), permissions: [pn], grantedBy: 'admin' };
    if (zonesRaw.length) body.zones = zonesRaw;
    if (expRaw) body.expiresAt = new Date(expRaw + 'T23:59:59Z').toISOString();
    try {
      await post('/v1/delegations', body);
      st.delegations = await get('/v1/delegations');
      st.grOpen = false;
      draw();
    } catch (err) { st.applyError = plain(err); draw(); }
  });
  root.querySelector('[data-remove-perm]')?.addEventListener('click', () => {
    edit((p) => {
      delete p.permissions[pn];
      p.floor = (p.floor || []).filter((x) => x !== pn);
      if (p.labels) delete p.labels[pn];
      if (p.rules) delete p.rules[pn];
      for (const rn of Object.keys(p.roles || {})) /** @type {any} */ (p.roles)[rn] = /** @type {any} */ (p.roles)[rn].filter((/** @type {string} */ x) => x !== pn);
    });
    navigate(href('policy'));
  });
}

async function applyChanges() {
  if (!st.draft || st.busy) return;
  st.busy = true;
  st.applyError = '';
  draw();
  try {
    await putJSON('/v1/settings/policy', clean(st.draft));
    st.base = clone(st.draft);
    st.draft = null;
    st.applied = 'Policy applied';
    saveDraft();
    announce('Policy applied');
  } catch (e) {
    st.applyError = plain(e);
  }
  st.busy = false;
  nav();
  draw();
}

/* ---------- Decision Simulator Modal ---------- */

/** @param {{ agent?: string, subject?: string, permission?: string, resource?: string, targetZone?: string }} [opts] */
export function openSimulator(opts = {}) {
  const p = st.base ? cur() : { agents: {}, permissions: {}, floor: [] };
  const agList = Object.keys(p.agents || {});
  const permList = [...new Set([...Object.keys(p.permissions || {}), ...(p.floor || [])])].sort();
  st.sim = {
    open: true,
    agent: opts.agent || agList[0] || '',
    subject: opts.subject || '',
    permission: opts.permission || permList[0] || '',
    resource: opts.resource || '',
    targetZone: opts.targetZone || '',
    result: null,
    error: '',
    busy: false,
  };
  drawSimulator();
}

function closeSimulator() {
  st.sim.open = false;
  document.getElementById('sim-modal')?.remove();
  document.getElementById('scrim')?.setAttribute('hidden', '');
}

function drawSimulator() {
  document.getElementById('sim-modal')?.remove();
  if (!st.sim.open) return;
  const p = st.base ? cur() : { agents: {}, permissions: {}, floor: [] };
  const agList = Object.keys(p.agents || {});
  const permList = [...new Set([...Object.keys(p.permissions || {}), ...(p.floor || [])])].sort();
  const scrim = document.getElementById('scrim');
  scrim?.removeAttribute('hidden');
  const host = document.createElement('div');
  host.id = 'sim-modal';
  host.className = 'modal';
  host.setAttribute('role', 'dialog');
  host.setAttribute('aria-modal', 'true');
  host.setAttribute('aria-label', 'Decision simulator');
  const res = st.sim.result;
  put(host, html`
    <div class="modal-head"><h2>Decision Simulator</h2><button type="button" class="btn quiet sm" data-sim-close>Close</button></div>
    <div class="modal-body">
      <p class="small dim">Dry-run attest’s evaluator against live beliefs, delegations, and policy. Nothing is written to the ledger.</p>
      <form id="sim-form">
        <div class="fields-2">
          <label class="field">Agent<input class="mono-in" name="agent" list="sim-agents" value="${st.sim.agent}" placeholder="agent-client-id" required></label>
          <label class="field">Permission<input class="mono-in" name="permission" list="sim-perms" value="${st.sim.permission}" placeholder="vault.unlock" required></label>
        </div>
        <div class="fields-2">
          <label class="field">Subject key<input class="mono-in" name="subject" value="${st.sim.subject}" placeholder="track-1"></label>
          <label class="field">Target zone / resource<input class="mono-in" name="resource" value="${st.sim.resource}" placeholder="kitchen/dishwasher"></label>
        </div>
        <datalist id="sim-agents">${agList.map((a) => html`<option value="${a}"></option>`)}</datalist>
        <datalist id="sim-perms">${permList.map((x) => html`<option value="${x}"></option>`)}</datalist>
        <div class="acts"><button type="submit" class="btn primary sm" ${st.sim.busy ? raw('disabled') : ''}>Evaluate</button></div>
      </form>
      ${st.sim.error ? problem(st.sim.error) : ''}
      ${res ? html`<div class="sec mt-16">
        <div class="dh">
          <div><span class="pill ${res.granted ? 'ok' : 'no'}">${res.granted ? 'ALLOW' : 'DENY'}</span>${res.band ? html` <span class="mono small dim">band: ${res.band}</span>` : ''}</div>
          ${res.identityId ? html`<code class="small">${res.identityId}</code>` : html`<span class="small dim">unrecognized</span>`}
        </div>
        <ul class="reasons">${(res.reasons || []).map((/** @type {string} */ ln) => html`<li class="${/not|no |below|unavailable|denied|<|absent|outside|bleed|mismatch/.test(ln) ? 'f' : ''}">${ln}</li>`)}</ul>
      </div>` : ''}
    </div>`);
  document.body.appendChild(host);
  host.querySelector('[data-sim-close]')?.addEventListener('click', closeSimulator);
  host.querySelector('#sim-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    st.sim.agent = String(fd.get('agent') || '').trim();
    st.sim.permission = String(fd.get('permission') || '').trim();
    st.sim.subject = String(fd.get('subject') || '').trim();
    st.sim.resource = String(fd.get('resource') || '').trim();
    st.sim.busy = true;
    st.sim.error = '';
    try {
      st.sim.result = await post('/v1/decisions/simulate', {
        agent: st.sim.agent,
        permission: st.sim.permission,
        subject: st.sim.subject,
        resource: st.sim.resource,
      });
    } catch (err) {
      st.sim.error = plain(err);
    }
    st.sim.busy = false;
    drawSimulator();
  });
}
