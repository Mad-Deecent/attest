// Presence: live subjects believed present per zone, highlighting ambiguous,
// unknown, conflicted, and low-confidence beliefs with warning marks.

import { html, put, raw } from '../lib/html.js';
import { get, plain } from '../lib/api.js';
import { page, loading, loadFailed, mark, narrow, keepFocus } from '../lib/ui.js';
import { href } from '../lib/router.js';
import { policy } from './policy.js';

/**
 * @typedef {{ subject: { key: string, zone?: string }, state: string, leading?: string|null, displayName?: string,
 *   confidence: number, unknown: number, modalities: string[], candidates: { identityId: string, probability: number, modalities: string[] }[],
 *   band: string, validUntilByBand?: Record<string, string>, freshestAt: string, expiresAt: string, lowConfidence: boolean, diagnostic?: string }} PresenceEntry
 */

const st = {
  /** @type {PresenceEntry[]|null} */ entries: null,
  error: '',
  zone: 'all',
  /** @type {string|null} */ sel: null,
  /** @type {HTMLElement|null} */ main: null,
  /** @type {number|null} */ timer: null,
};

/** @type {import('../lib/shell.js').Screen} */
export const presence = {
  id: 'presence',
  show(main, route) {
    const fresh = main.dataset.shown !== 'presence';
    st.main = main;
    main.dataset.shown = 'presence';
    st.sel = route.id;
    if (fresh || !st.entries) load();
    else draw();
    if (!st.timer) {
      st.timer = window.setInterval(() => {
        if (st.main?.dataset.shown === 'presence') load(true);
      }, 4000);
    }
  },
  items: () => (st.entries || []).map((e) => ({
    label: e.displayName || `${e.state}: ${e.subject.key}`,
    href: href('presence', e.subject.key),
    group: 'Presence',
  })),
};

async function load(silent = false) {
  if (!silent) { st.error = ''; draw(); }
  try {
    st.entries = await get('/v1/presence') || [];
  } catch (e) {
    if (!silent) st.error = plain(e);
  }
  draw();
}

function fmtAge(iso) {
  if (!iso) return '—';
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  return `${m}m ago`;
}

function fmtTTL(iso) {
  if (!iso) return '—';
  const s = Math.max(0, Math.round((Date.parse(iso) - Date.now()) / 1000));
  if (s <= 0) return 'expired';
  if (s < 60) return `ttl ${s}s`;
  return `ttl ${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
}

function draw() {
  if (!st.main || st.main.dataset.shown !== 'presence') return;
  keepFocus(() => put(/** @type {HTMLElement} */ (st.main), view()));
  wire(/** @type {HTMLElement} */ (st.main));
}

function view() {
  const back = { href: href('presence'), label: 'Presence' };
  const lede = 'Live subjects believed present across zones. Ambiguous, unknown, and low-confidence beliefs are flagged for review.';
  if (st.error) return page({ title: 'Presence', lede, master: loadFailed(st.error), detail: '', pushed: false, back });
  if (!st.entries) return page({ title: 'Presence', lede, master: loading(), detail: '', pushed: false, back });

  const all = st.entries;
  const zones = [...new Set(all.map((e) => e.subject.zone || 'unassigned'))].sort();
  const visible = st.zone === 'all' ? all : all.filter((e) => (e.subject.zone || 'unassigned') === st.zone);
  if (!st.sel && !narrow() && visible.length) st.sel = visible[0].subject.key;

  const filters = html`<div class="filters">
    <label>Zone <select id="pres-zone">
      <option value="all" ${st.zone === 'all' ? raw('selected') : ''}>all zones</option>
      ${zones.map((z) => html`<option value="${z}" ${st.zone === z ? raw('selected') : ''}>${z}</option>`)}
    </select></label>
    <button type="button" class="btn sm" data-refresh>Refresh</button>
    <span class="count">${visible.length} track${visible.length === 1 ? '' : 's'}</span>
  </div>`;

  const row = (/** @type {PresenceEntry} */ e) => {
    const unresolved = e.state !== 'resolved';
    const warn = unresolved || e.lowConfidence;
    const title = unresolved ? (e.state === 'ambiguous' ? 'Ambiguous speaker' : e.state === 'conflicted' ? 'Conflicted subject' : 'Unknown subject') : (e.displayName || e.leading || e.subject.key);
    const active = st.sel === e.subject.key;
    return html`<a class="row r-pres${unresolved ? ' row-warn' : ''}" href="${href('presence', e.subject.key)}" ${active ? raw('aria-current="true"') : ''}>
      <span><span class="name name-wrap">${warn ? mark('warn') : ''}${title}</span><span class="small dim mono block-sub">${e.subject.key}</span></span>
      <span>${unresolved ? html`<span class="pill warn">${e.state}</span>` : html`<span class="pill${e.lowConfidence ? ' warn' : ' ok'}">${e.band}</span>`}</span>
      <span class="small mono hide-sm${warn ? ' txt-warn' : ' dim'}">${e.diagnostic || (e.modalities || []).join(' + ') || '—'}</span>
      <span class="small mono hide-sm dim">${(e.confidence * 100).toFixed(1)}% · ${e.subject.zone || '—'}</span>
      <span class="small mono end${warn ? ' txt-warn' : ''}">${e.expiresAt && !unresolved ? fmtTTL(e.expiresAt) : fmtAge(e.freshestAt)}</span>
    </a>`;
  };

  const master = html`${filters}
    <div class="colhead r-pres"><span>Subject</span><span>State / Band</span><span class="hide-sm">Signal / Diagnostic</span><span class="hide-sm">Confidence</span><span class="end">TTL / Age</span></div>
    ${visible.length ? visible.map(row) : html`<p class="note lead">No active perception tracks right now. Evidence posted to <code>POST /v1/evidence</code> or connected integrations appears here automatically.</p>`}`;

  const sel = visible.find((e) => e.subject.key === st.sel);
  const detail = sel ? detailView(sel) : html`<p class="empty-detail">Select a track to inspect candidate posteriors and expiry horizons.</p>`;

  return page({
    title: 'Presence',
    lede,
    action: html`<button type="button" class="btn primary" data-open-sim>Simulate decision</button>`,
    master,
    detail,
    pushed: !!st.sel && !!sel,
    back,
  });
}

/** @param {PresenceEntry} e */
function detailView(e) {
  const unresolved = e.state !== 'resolved';
  const title = unresolved ? (e.state === 'ambiguous' ? 'Ambiguous speaker' : e.state === 'conflicted' ? 'Conflicted subject' : 'Unknown subject') : (e.displayName || e.leading || e.subject.key);
  const byBand = e.validUntilByBand || {};
  return html`
    <div class="dh">
      <div><div class="kicker mono">${e.subject.zone || 'unassigned'} · ${e.subject.key}</div><h2>${title}</h2></div>
      <span class="pill ${unresolved || e.lowConfidence ? 'warn' : 'ok'}">${unresolved ? html`${mark('warn')}${e.state} · floor only` : e.band}</span>
    </div>
    ${e.diagnostic ? html`<p class="consequence mb-12">${e.diagnostic}</p>` : ''}
    <div class="ttl-grid">
      <div class="ttl-item"><div class="b">presumed</div><div class="v${byBand.presumed ? '' : ' off'}">${byBand.presumed ? fmtTTL(byBand.presumed) : 'lapsed'}</div></div>
      <div class="ttl-item"><div class="b">confident</div><div class="v${byBand.confident ? '' : ' off'}">${byBand.confident ? fmtTTL(byBand.confident) : 'lapsed'}</div></div>
      <div class="ttl-item"><div class="b">corroborated</div><div class="v${byBand.corroborated ? '' : ' off'}">${byBand.corroborated ? fmtTTL(byBand.corroborated) : 'unavailable'}</div></div>
    </div>
    <div class="sec mt-16">
      <h3>Candidates (unknown mass: ${(e.unknown * 100).toFixed(1)}%)</h3>
      ${e.candidates?.length ? html`<table class="raw">
        <thead><tr><th>Identity</th><th>Posterior</th><th>Modalities</th></tr></thead>
        <tbody>${e.candidates.map((c) => html`<tr><td>${c.identityId}</td><td>${(c.probability * 100).toFixed(1)}%</td><td>${(c.modalities || []).join(', ') || '—'}</td></tr>`)}</tbody>
      </table>` : html`<p class="small dim">No candidate matches.</p>`}
    </div>
    <div class="acts">
      <button type="button" class="btn primary sm" data-sim-subject="${e.subject.key}">Simulate decision →</button>
      ${e.leading ? html`<a class="btn sm" href="${href('identities', e.leading)}">Open identity</a>` : ''}
    </div>`;
}

/** @param {HTMLElement} root */
function wire(root) {
  root.querySelector('#pres-zone')?.addEventListener('change', (e) => { st.zone = /** @type {HTMLSelectElement} */ (e.target).value; draw(); });
  root.querySelector('[data-refresh]')?.addEventListener('click', () => load());
  root.querySelector('[data-open-sim]')?.addEventListener('click', () => policy.openSimulator({}));
  root.querySelector('[data-sim-subject]')?.addEventListener('click', (e) => {
    const subj = /** @type {HTMLElement} */ (e.target).getAttribute('data-sim-subject') || '';
    policy.openSimulator({ subject: subj });
  });
}
