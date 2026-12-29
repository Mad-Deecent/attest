// Decisions: audit ledger of real POST /v1/decisions calls, filterable by
// outcome, agent, zone, and query, with causal chain, copy JSON/curl, and Replay.

import { html, put, raw } from '../lib/html.js';
import { get, plain } from '../lib/api.js';
import { page, loading, loadFailed, mark, announce, narrow, keepFocus } from '../lib/ui.js';
import { href } from '../lib/router.js';
import { policy } from './policy.js';

/**
 * @typedef {{ id: string, recordedAt: string, subject?: string, zone?: string, beliefState?: string, confidence?: number, modalities?: string[],
 *   decision: { granted: boolean, agent: string, permission: string, resource?: string, identityId?: string|null, band?: string, reasons?: string[], validUntil?: string } }} LedgerEntry
 */

const st = {
  /** @type {LedgerEntry[]|null} */ entries: null,
  error: '',
  outcome: '',
  agent: '',
  zone: '',
  q: '',
  /** @type {string|null} */ sel: null,
  /** @type {HTMLElement|null} */ main: null,
};

/** @type {import('../lib/shell.js').Screen} */
export const decisions = {
  id: 'decisions',
  show(main, route) {
    const fresh = main.dataset.shown !== 'decisions';
    st.main = main;
    main.dataset.shown = 'decisions';
    st.sel = route.id;
    if (fresh || !st.entries) load();
    else draw();
  },
  items: () => (st.entries || []).slice(0, 10).map((e) => ({
    label: `${e.id} · ${e.decision.permission}`,
    href: href('decisions', e.id),
    group: 'Decisions',
  })),
};

async function load() {
  st.error = '';
  draw();
  const qs = new URLSearchParams();
  if (st.outcome) qs.set('outcome', st.outcome);
  if (st.agent) qs.set('agent', st.agent);
  if (st.zone) qs.set('zone', st.zone);
  if (st.q) qs.set('q', st.q);
  try {
    st.entries = await get(`/v1/decisions${qs.toString() ? '?' + qs.toString() : ''}`) || [];
  } catch (e) {
    st.error = plain(e);
  }
  draw();
}

function draw() {
  if (!st.main || st.main.dataset.shown !== 'decisions') return;
  keepFocus(() => put(/** @type {HTMLElement} */ (st.main), view()));
  wire(/** @type {HTMLElement} */ (st.main));
}

function fmtHM(iso) {
  if (!iso) return '—';
  return new Date(iso).toISOString().slice(11, 19) + 'Z';
}

function view() {
  const back = { href: href('decisions'), label: 'Decisions' };
  const lede = 'Audit ledger of every live agent authorization decision, with causal reasons and replay.';
  if (st.error) return page({ title: 'Decisions', lede, master: loadFailed(st.error), detail: '', pushed: false, back });
  if (!st.entries) return page({ title: 'Decisions', lede, master: loading(), detail: '', pushed: false, back });

  const list = st.entries;
  if (!st.sel && !narrow() && list.length) st.sel = list[0].id;

  const filters = html`<div class="filters">
    <label>Outcome <select id="dec-out">
      <option value="" ${!st.outcome ? raw('selected') : ''}>all</option>
      <option value="allow" ${st.outcome === 'allow' ? raw('selected') : ''}>allow</option>
      <option value="deny" ${st.outcome === 'deny' ? raw('selected') : ''}>deny</option>
    </select></label>
    <input type="search" id="dec-q" placeholder="Filter id, perm, agent, zone…" value="${st.q}">
    <button type="button" class="btn sm" data-dec-refresh>Refresh</button>
    <span class="count">${list.length} record${list.length === 1 ? '' : 's'}</span>
  </div>`;

  const row = (/** @type {LedgerEntry} */ e) => {
    const ok = e.decision.granted;
    return html`<a class="row r-dec" href="${href('decisions', e.id)}" ${st.sel === e.id ? raw('aria-current="true"') : ''}>
      <time class="small mono dim">${fmtHM(e.recordedAt)}</time>
      <span class="pill ${ok ? 'ok' : 'no'}">${ok ? 'ALLOW' : 'DENY'}</span>
      <span class="ellipsis"><span class="mono strong">${e.decision.permission}</span> <span class="small dim">via ${e.decision.agent}</span><span class="small dim mono block-sub">${e.decision.identityId || 'unrecognized'} · ${e.subject || 'no subject'}</span></span>
      <span class="small mono dim hide-sm">${e.decision.band || 'floor'}</span>
      <span class="small mono dim end hide-sm">${e.zone || '—'}</span>
    </a>`;
  };

  const master = html`${filters}
    <div class="colhead r-dec"><span>Time</span><span>Outcome</span><span>Action · Subject</span><span class="hide-sm">Band</span><span class="end hide-sm">Zone</span></div>
    ${list.length ? list.map(row) : html`<p class="note lead">No recorded decisions yet. Calls to <code>POST /v1/decisions</code> appear here automatically.</p>`}`;

  const sel = list.find((e) => e.id === st.sel);
  const detail = sel ? detailView(sel) : html`<p class="empty-detail">Select a decision record to inspect its reasons.</p>`;

  return page({
    title: 'Decisions',
    lede,
    action: html`<button type="button" class="btn primary" data-open-sim>Simulate decision</button>`,
    master,
    detail,
    pushed: !!st.sel && !!sel,
    back,
  });
}

/** @param {LedgerEntry} e */
function detailView(e) {
  const d = e.decision;
  const reasons = d.reasons || [];
  const crossZoneDeny = reasons.some((r) => /cross-zone|origin zone/i.test(r));
  const payload = JSON.stringify({ subject: e.subject || undefined, permission: d.permission, resource: d.resource || undefined });
  const curl = `curl -s -X POST ${location.origin}/v1/decisions -H "Authorization: Bearer $AGENT_TOKEN" -d '${payload}'`;

  return html`
    <div class="dh">
      <div><div class="kicker mono">${e.id} · ${fmtHM(e.recordedAt)}${e.zone ? ` · ${e.zone}` : ''}</div><h2><span class="pill ${d.granted ? 'ok' : 'no'}">${d.granted ? 'ALLOW' : 'DENY'}</span></h2></div>
      <span class="pill mono">${d.agent}</span>
    </div>
    <p class="verdict-sentence">${d.agent} ${d.granted ? 'allowed' : 'denied'} <code>${d.permission}</code>${d.identityId ? ` for ${d.identityId}` : ' (no resolved identity)'}.</p>
    ${d.validUntil ? html`<p class="small mono dim">validUntil ${d.validUntil}</p>` : ''}
    ${crossZoneDeny ? html`<p class="consequence mt-12">Cross-zone denied by default. <a class="x" href="${href('policy', d.permission)}?edit=1">Allow cross-zone in Policy →</a></p>` : ''}
    <div class="sec mt-16">
      <h3>Decision reasons</h3>
      <ul class="reasons">${reasons.map((r) => html`<li class="${/not|no |below|unavailable|denied|<|absent|outside|mismatch|cross-zone/.test(r) ? 'f' : ''}">${r}</li>`)}</ul>
    </div>
    <div class="acts">
      <button type="button" class="btn sm" data-copy-json>Copy JSON</button>
      <button type="button" class="btn sm" data-copy-curl>Copy curl</button>
      <button type="button" class="btn primary sm" data-replay>Replay in Simulator</button>
    </div>
    <div class="codebox"><div class="codebox-head"><span>replay request</span></div><pre>${curl}</pre></div>`;
}

/** @param {HTMLElement} root */
function wire(root) {
  root.querySelector('#dec-out')?.addEventListener('change', (e) => { st.outcome = /** @type {HTMLSelectElement} */ (e.target).value; load(); });
  root.querySelector('#dec-q')?.addEventListener('input', (e) => { st.q = /** @type {HTMLInputElement} */ (e.target).value; load(); });
  root.querySelector('[data-dec-refresh]')?.addEventListener('click', () => load());
  root.querySelector('[data-open-sim]')?.addEventListener('click', () => policy.openSimulator({}));
  const sel = (st.entries || []).find((e) => e.id === st.sel);
  if (!sel) return;
  root.querySelector('[data-copy-json]')?.addEventListener('click', () => {
    navigator.clipboard?.writeText(JSON.stringify(sel, null, 2));
    announce('Decision JSON copied');
  });
  root.querySelector('[data-copy-curl]')?.addEventListener('click', () => {
    const payload = JSON.stringify({ subject: sel.subject || undefined, permission: sel.decision.permission, resource: sel.decision.resource || undefined });
    navigator.clipboard?.writeText(`curl -s -X POST ${location.origin}/v1/decisions -H "Authorization: Bearer $AGENT_TOKEN" -d '${payload}'`);
    announce('curl command copied');
  });
  root.querySelector('[data-replay]')?.addEventListener('click', () => {
    policy.openSimulator({ agent: sel.decision.agent, subject: sel.subject || '', permission: sel.decision.permission, resource: sel.decision.resource || '' });
  });
}
