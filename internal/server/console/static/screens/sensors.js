// Sensors & Integrations: native glue connectors (UniFi Protect, Frigate NVR,
// attest-voice bolt-on), zone coverage matrix (active only), transport protocols,
// shadow-mode promotion, identity alignment, and + Connect integration wizard.

import { html, put, raw } from '../lib/html.js';
import { get, post, put as putJSON, del, plain } from '../lib/api.js';
import { page, loading, loadFailed, mark, problem, announce, narrow, keepFocus } from '../lib/ui.js';
import { href } from '../lib/router.js';

/**
 * @typedef {{ id: string, name: string, zone: string, faceRec: boolean, voiceBolton: boolean, audioStream?: string }} Camera
 * @typedef {{ sourceLabel: string, identityId?: string, lastSeenAt?: string, lastScore?: number }} SourceAlias
 * @typedef {{ id: string, name: string, kind: string, host?: string, protocol?: string, endpoint?: string, calibration?: string,
 *   mode: string, enrollUrl?: string, erasureHook?: string, cameras?: Camera[], aliases?: SourceAlias[] }} Integration
 * @typedef {{ zone: string, faceSources: string[], voiceSources: string[], maxBand: string, hasAnchor: boolean }} Coverage
 * @typedef {{ id: string, displayName: string, roles: string[] }} Person
 */

const st = {
  /** @type {Integration[]|null} */ integrations: null,
  /** @type {Coverage[]} */ coverage: [],
  /** @type {Person[]} */ people: [],
  /** @type {any[]} */ shadowEvents: [],
  tab: 'integrations',
  error: '',
  actionErr: '',
  /** @type {string|null} */ sel: null,
  /** @type {HTMLElement|null} */ main: null,
  wiz: { open: false, step: 1, kind: 'unifi-protect', id: '', name: '', host: '', protocol: 'ws+webhook', calibration: 'protect-face-v1', secret: '', zone: 'living-room', error: '' },
};

const TRANSPORTS = [
  { id: 'http-oidc', name: 'Native HTTP Push', protocol: 'HTTP/2 + OIDC', endpoint: '/v1/evidence', desc: 'Primary push transport for calibrated producers using OIDC JWT (role attest-producer). Supports POST /v1/associations.' },
  { id: 'mqtt-bridge', name: 'MQTT Broker Bridge', protocol: 'MQTTS (QoS 1)', endpoint: 'frigate/events · attest/evidence/+/+', desc: 'Consumes Frigate MQTT sub_label matches and vendor camera topics, converting scores via versioned calibration profiles.' },
  { id: 'signed-webhooks', name: 'Signed Webhooks', protocol: 'HTTPS HMAC-SHA256', endpoint: '/v1/ingest/webhooks/{id}', desc: 'Accepts Protect Alarm Manager triggers and custom producer webhooks with X-Attest-Signature and timestamp skew checks.' },
  { id: 'grpc-stream', name: 'gRPC Evidence Stream', protocol: 'gRPC / mTLS', endpoint: 'attest.v1.Ingest/StreamEvidence', desc: 'Low-latency stream interface for continuous diarization and per-frame trackers.' },
];

/** @type {import('../lib/shell.js').Screen} */
export const sensors = {
  id: 'sensors',
  show(main, route) {
    const fresh = main.dataset.shown !== 'sensors';
    st.main = main;
    main.dataset.shown = 'sensors';
    st.sel = route.id;
    if (fresh || !st.integrations) load();
    else draw();
  },
  items: () => (st.integrations || []).map((ig) => ({ label: ig.name, href: href('sensors', ig.id), group: 'Integrations' })),
};

async function load() {
  st.error = '';
  st.actionErr = '';
  draw();
  try {
    const [igs, cov, ppl] = await Promise.all([
      get('/v1/integrations'),
      get('/v1/integrations/coverage'),
      get('/v1/identities'),
    ]);
    st.integrations = igs || [];
    st.coverage = cov || [];
    st.people = ppl || [];
    const selIg = st.integrations.find((x) => x.id === st.sel) || st.integrations[0];
    if (selIg && selIg.mode === 'shadow') {
      try { st.shadowEvents = await get(`/v1/integrations/${encodeURIComponent(selIg.id)}/shadow-events`) || []; } catch { st.shadowEvents = []; }
    } else {
      st.shadowEvents = [];
    }
  } catch (e) {
    st.error = plain(e);
  }
  draw();
}

function draw() {
  if (!st.main || st.main.dataset.shown !== 'sensors') return;
  keepFocus(() => put(/** @type {HTMLElement} */ (st.main), view()));
  wire(/** @type {HTMLElement} */ (st.main));
}

function view() {
  const back = { href: href('sensors'), label: 'Sensors & Integrations' };
  const lede = 'Glue external NVRs and face recognition (UniFi Protect, Frigate) to Keycloak/Ory principals, with optional RTSPS/go2rtc voice bolt-on.';
  if (st.error) return page({ title: 'Sensors & Integrations', lede, master: loadFailed(st.error), detail: '', pushed: false, back });
  if (!st.integrations) return page({ title: 'Sensors & Integrations', lede, master: loading(), detail: '', pushed: false, back });

  const tabs = html`<div class="subtabs" role="tablist">
    <button type="button" class="subtab" role="tab" data-tab="integrations" aria-selected="${st.tab === 'integrations'}">Native Integrations <span class="mono small dim">${st.integrations.length}</span></button>
    <button type="button" class="subtab" role="tab" data-tab="coverage" aria-selected="${st.tab === 'coverage'}">Coverage <span class="mono small dim">${st.coverage.length}</span></button>
    <button type="button" class="subtab" role="tab" data-tab="transports" aria-selected="${st.tab === 'transports'}">Transports <span class="mono small dim">${TRANSPORTS.length}</span></button>
  </div>`;

  let master;
  let detail;

  if (st.tab === 'transports') {
    if (!st.sel && !narrow()) st.sel = TRANSPORTS[0].id;
    master = html`${tabs}
      <div class="colhead r-trn mt-8"><span>Transport</span><span>Protocol</span><span class="hide-sm">Endpoint</span><span class="end">Mode</span></div>
      ${TRANSPORTS.map((t) => html`<a class="row r-trn" href="${href('sensors', t.id)}" ${st.sel === t.id ? raw('aria-current="true"') : ''}>
        <span class="name">${t.name}</span>
        <span class="mono small dim">${t.protocol}</span>
        <span class="mono small dim hide-sm ellipsis">${t.endpoint}</span>
        <span class="end"><span class="pill ok">ready</span></span>
      </a>`)}`;
    const sel = TRANSPORTS.find((t) => t.id === st.sel) || TRANSPORTS[0];
    detail = html`<div class="dh"><div><div class="kicker mono">${sel.protocol}</div><h2>${sel.name}</h2></div><span class="pill ok">ready</span></div>
      <p class="small sub">${sel.desc}</p>
      <div class="sec mt-16"><dl class="kv"><dt>endpoint</dt><dd class="mono">${sel.endpoint}</dd></dl></div>`;
  } else if (st.tab === 'coverage') {
    master = html`${tabs}
      <div class="group mt-16">
        <div class="ghead"><h2>Zone coverage matrix</h2><span class="meta">active integrations only</span></div>
        ${st.coverage.length ? html`<table class="cov">
          <thead><tr><th>Zone</th><th>Face (anchor)</th><th>Voice (bolt-on)</th><th>Max Band</th></tr></thead>
          <tbody>${st.coverage.map((c) => html`<tr>
            <td class="mono strong">${c.zone}</td>
            <td>${c.faceSources.length ? html`<span class="seg ok"></span><span class="mono small">${c.faceSources.join(', ')}</span>` : html`<span class="seg gap"></span><span class="small dim">none</span>`}</td>
            <td>${c.voiceSources.length ? html`<span class="seg ok"></span><span class="mono small">${c.voiceSources.join(', ')}</span>` : html`<span class="seg gap"></span><span class="small dim">recommended</span>`}</td>
            <td><span class="pill ${c.maxBand === 'corroborated' ? 'ok' : c.hasAnchor ? '' : 'warn'}">${c.maxBand}</span></td>
          </tr>`)}</tbody>
        </table>` : html`<p class="note lead">No active zone coverage yet. Promote a shadow-mode integration once cameras and source aliases are verified.</p>`}
      </div>`;
    detail = html`<div class="sec"><p class="small sub">Shadow-mode integrations never elevate a zone’s reachable assurance band. Face acts as the spatial anchor; Voice bolt-on adds speaker attribution and enables <code>corroborated</code>.</p></div>`;
  } else {
    const igs = st.integrations;
    if (!st.sel && !narrow() && igs.length) st.sel = igs[0].id;
    master = html`${tabs}
      ${st.actionErr ? problem(st.actionErr) : ''}
      <div class="colhead r-int mt-8"><span>Integration</span><span>Protocol</span><span class="hide-sm">Alignment</span><span class="end">Mode</span></div>
      ${igs.length ? igs.map((ig) => {
        const unaligned = (ig.aliases || []).filter((a) => !a.identityId).length;
        return html`<a class="row r-int" href="${href('sensors', ig.id)}" ${st.sel === ig.id ? raw('aria-current="true"') : ''}>
          <span><span class="name">${ig.name}</span><span class="small dim mono block-sub">${ig.host || ig.id}</span></span>
          <span class="mono small dim ellipsis">${ig.protocol || ig.kind}</span>
          <span class="hide-sm">${unaligned ? html`<span class="pill warn">${unaligned} unaligned</span>` : html`<span class="mono small dim">${(ig.aliases || []).length} linked</span>`}</span>
          <span class="end"><span class="pill ${ig.mode === 'active' ? 'ok' : 'live'}">${ig.mode}</span></span>
        </a>`;
      }) : html`<p class="note lead">No integrations connected yet. Connect UniFi Protect, Frigate NVR, or a custom producer to start feeding calibrated evidence.</p>`}`;

    const sel = igs.find((x) => x.id === st.sel);
    detail = sel ? integrationDetail(sel) : html`<p class="empty-detail">Select an integration to manage cameras, voice bolt-on streams, and identity alignment.</p>`;
  }

  return page({
    title: 'Sensors & Integrations',
    lede,
    action: html`<button type="button" class="btn primary" data-open-wiz>+ Connect integration</button>`,
    master,
    detail,
    pushed: !!st.sel,
    back,
  });
}

/** @param {Integration} ig */
function integrationDetail(ig) {
  const cams = ig.cameras || [];
  const aliases = ig.aliases || [];
  const hookURL = `${location.origin}/v1/ingest/webhooks/${ig.id}`;
  return html`
    <div class="dh">
      <div><div class="kicker mono">${ig.kind} · ${ig.calibration || 'generic-v1'}</div><h2>${ig.name}</h2></div>
      <span class="pill ${ig.mode === 'active' ? 'ok' : 'live'}">${ig.mode}</span>
    </div>
    <dl class="kv">
      <dt>webhook url</dt><dd class="mono">${hookURL}</dd>
      ${ig.host ? html`<dt>host</dt><dd class="mono">${ig.host}</dd>` : ''}
      ${ig.protocol ? html`<dt>protocol</dt><dd class="mono">${ig.protocol}</dd>` : ''}
      ${ig.enrollUrl ? html`<dt>enroll url</dt><dd class="mono">${ig.enrollUrl}</dd>` : ''}
      ${ig.erasureHook ? html`<dt>erasure hook</dt><dd class="mono">${ig.erasureHook}</dd>` : ''}
    </dl>
    ${ig.mode === 'shadow' ? html`<p class="consequence mt-12">Shadow mode: incoming events are validated and logged (${st.shadowEvents.length} recorded) without affecting live beliefs or zone coverage.</p>` : ''}
    <div class="acts">
      ${ig.mode !== 'active'
        ? html`<button type="button" class="btn primary sm" data-promote="${ig.id}">Promote to active</button>`
        : html`<button type="button" class="btn sm" data-shadow="${ig.id}">Move to shadow</button>`}
      <button type="button" class="btn danger sm" data-delete-ig="${ig.id}">Delete</button>
    </div>

    <div class="sec mt-16">
      <h3>Cameras &amp; voice bolt-on (${cams.length})</h3>
      ${cams.length ? html`<table class="glue-table">
        <thead><tr><th>Camera</th><th>Zone</th><th>Voice bolt-on</th></tr></thead>
        <tbody>${cams.map((c, i) => html`<tr>
          <td><span class="small strong">${c.name || c.id}</span><span class="small dim mono block-sub">${c.id}</span></td>
          <td><input class="inline-sel" data-cam-zone="${i}" value="${c.zone}"></td>
          <td><label class="glue-chk"><input type="checkbox" data-cam-voice="${i}" ${c.voiceBolton ? raw('checked') : ''}><span>${c.voiceBolton ? 'on' : 'off'}</span></label></td>
        </tr>`)}</tbody>
      </table>` : html`<p class="small dim">No cameras added yet.</p>`}
      <form id="add-cam-form" class="mt-8">
        <div class="fields-2">
          <label class="field">Camera ID<input class="mono-in" name="id" placeholder="cam-g4-ops" required></label>
          <label class="field">Zone<input class="mono-in" name="zone" placeholder="living-room" required></label>
        </div>
        <div class="acts"><button type="submit" class="btn sm">+ Add camera</button></div>
      </form>
    </div>

    <div class="sec">
      <h3>Source aliases → Identity UUID (${aliases.length})</h3>
      ${aliases.length ? html`<table class="glue-table">
        <thead><tr><th>Source label</th><th>Aligned identity</th></tr></thead>
        <tbody>${aliases.map((a, i) => html`<tr>
          <td class="mono small strong">${a.sourceLabel}</td>
          <td><select class="inline-sel${a.identityId ? '' : ' warn'}" data-alias-id="${i}">
            <option value="">Unaligned</option>
            ${st.people.map((p) => html`<option value="${p.id}" ${a.identityId === p.id ? raw('selected') : ''}>${p.displayName || p.id}</option>`)}
          </select></td>
        </tr>`)}</tbody>
      </table>` : html`<p class="small dim">No external face labels mapped yet.</p>`}
      <form id="add-alias-form" class="mt-8">
        <div class="fields-2">
          <label class="field">Source label<input class="mono-in" name="sourceLabel" placeholder="Natalie" required></label>
          <label class="field">Identity<select name="identityId">
            <option value="">Unaligned</option>
            ${st.people.map((p) => html`<option value="${p.id}">${p.displayName || p.id}</option>`)}
          </select></label>
        </div>
        <div class="acts"><button type="submit" class="btn sm">+ Add alias</button></div>
      </form>
    </div>`;
}

/** @param {HTMLElement} root */
function wire(root) {
  root.querySelectorAll('[data-tab]').forEach((el) => el.addEventListener('click', () => {
    st.tab = el.getAttribute('data-tab') || 'integrations';
    st.sel = null;
    draw();
  }));
  root.querySelector('[data-open-wiz]')?.addEventListener('click', openWizard);
  const sel = (st.integrations || []).find((x) => x.id === st.sel);
  if (!sel) return;

  root.querySelector('[data-promote]')?.addEventListener('click', async () => {
    try { await post(`/v1/integrations/${encodeURIComponent(sel.id)}/promote`); announce(`${sel.name} promoted to active`); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  });
  root.querySelector('[data-shadow]')?.addEventListener('click', async () => {
    try { await post(`/v1/integrations/${encodeURIComponent(sel.id)}/shadow`); announce(`${sel.name} moved to shadow`); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  });
  root.querySelector('[data-delete-ig]')?.addEventListener('click', async () => {
    try { await del(`/v1/integrations/${encodeURIComponent(sel.id)}`); st.sel = null; await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  });
  root.querySelectorAll('[data-cam-voice]').forEach((chk) => chk.addEventListener('change', async () => {
    const idx = Number(chk.getAttribute('data-cam-voice'));
    const next = JSON.parse(JSON.stringify(sel.cameras || []));
    next[idx].voiceBolton = /** @type {HTMLInputElement} */ (chk).checked;
    try { await putJSON(`/v1/integrations/${encodeURIComponent(sel.id)}/cameras`, { cameras: next }); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  }));
  root.querySelectorAll('[data-cam-zone]').forEach((inp) => inp.addEventListener('change', async () => {
    const idx = Number(inp.getAttribute('data-cam-zone'));
    const next = JSON.parse(JSON.stringify(sel.cameras || []));
    next[idx].zone = /** @type {HTMLInputElement} */ (inp).value.trim();
    try { await putJSON(`/v1/integrations/${encodeURIComponent(sel.id)}/cameras`, { cameras: next }); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  }));
  root.querySelector('#add-cam-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    const id = String(fd.get('id') || '').trim();
    const zone = String(fd.get('zone') || '').trim();
    const next = [...(sel.cameras || []), { id, name: id, zone, faceRec: true, voiceBolton: false }];
    try { await putJSON(`/v1/integrations/${encodeURIComponent(sel.id)}/cameras`, { cameras: next }); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  });
  root.querySelectorAll('[data-alias-id]').forEach((sEl) => sEl.addEventListener('change', async () => {
    const idx = Number(sEl.getAttribute('data-alias-id'));
    const next = JSON.parse(JSON.stringify(sel.aliases || []));
    next[idx].identityId = /** @type {HTMLSelectElement} */ (sEl).value;
    try { await putJSON(`/v1/integrations/${encodeURIComponent(sel.id)}/aliases`, { aliases: next }); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  }));
  root.querySelector('#add-alias-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    const sourceLabel = String(fd.get('sourceLabel') || '').trim();
    const identityId = String(fd.get('identityId') || '');
    const next = [...(sel.aliases || []), { sourceLabel, identityId }];
    try { await putJSON(`/v1/integrations/${encodeURIComponent(sel.id)}/aliases`, { aliases: next }); await load(); }
    catch (err) { st.actionErr = plain(err); draw(); }
  });
}

function openWizard() {
  st.wiz = { open: true, step: 1, kind: 'unifi-protect', id: 'unifi-protect', name: 'UniFi Protect', host: '', protocol: 'ws+webhook', calibration: 'protect-face-v1', secret: '', zone: 'living-room', error: '' };
  drawWizard();
}

function closeWizard() {
  st.wiz.open = false;
  document.getElementById('int-wiz')?.remove();
  document.getElementById('scrim')?.setAttribute('hidden', '');
}

function drawWizard() {
  document.getElementById('int-wiz')?.remove();
  if (!st.wiz.open) return;
  const w = st.wiz;
  document.getElementById('scrim')?.removeAttribute('hidden');
  const el = document.createElement('div');
  el.id = 'int-wiz';
  el.className = 'modal';
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-modal', 'true');
  el.setAttribute('aria-label', 'Connect integration');
  put(el, html`
    <div class="modal-head"><h2>Connect Integration</h2><button type="button" class="btn quiet sm" data-wiz-close>Close</button></div>
    <div class="modal-body">
      <div class="proto-cards three">
        <button type="button" class="proto-card" data-wiz-kind="unifi-protect" aria-pressed="${w.kind === 'unifi-protect'}"><span class="small strong">UniFi Protect</span><span class="small mono dim">WS + Alarm + RTSPS</span></button>
        <button type="button" class="proto-card" data-wiz-kind="frigate" aria-pressed="${w.kind === 'frigate'}"><span class="small strong">Frigate NVR</span><span class="small mono dim">MQTT + go2rtc</span></button>
        <button type="button" class="proto-card" data-wiz-kind="custom" aria-pressed="${w.kind === 'custom'}"><span class="small strong">Custom Producer</span><span class="small mono dim">Webhook / HTTP</span></button>
      </div>
      <form id="wiz-form">
        <div class="fields-2">
          <label class="field">Integration ID<input class="mono-in" name="id" value="${w.id}" required></label>
          <label class="field">Display name<input name="name" value="${w.name}" required></label>
        </div>
        <div class="fields-2">
          <label class="field">Host / Broker<input class="mono-in" name="host" value="${w.host}" placeholder="nvr.example.local"></label>
          <label class="field">Calibration profile<input class="mono-in" name="calibration" value="${w.calibration}"></label>
        </div>
        <label class="field">Webhook HMAC secret (required for /v1/ingest/webhooks/{id})<input class="mono-in" name="secret" value="${w.secret}" placeholder="generate-strong-secret"></label>
        <p class="consequence mt-12">Starts in <strong>Shadow Mode</strong>: incoming events are validated and logged without affecting live beliefs or zone coverage until promoted.</p>
        ${w.error ? problem(w.error) : ''}
        <div class="wiz-foot">
          <button type="button" class="btn" data-wiz-close>Cancel</button>
          <button type="submit" class="btn primary">Create in Shadow Mode</button>
        </div>
      </form>
    </div>`);
  document.body.appendChild(el);
  el.querySelectorAll('[data-wiz-close]').forEach((b) => b.addEventListener('click', closeWizard));
  el.querySelectorAll('[data-wiz-kind]').forEach((b) => b.addEventListener('click', () => {
    const k = b.getAttribute('data-wiz-kind') || 'custom';
    w.kind = k;
    w.id = k;
    w.name = k === 'unifi-protect' ? 'UniFi Protect' : k === 'frigate' ? 'Frigate NVR' : 'Custom Producer';
    w.protocol = k === 'unifi-protect' ? 'ws+webhook' : k === 'frigate' ? 'mqtt+go2rtc' : 'webhook';
    w.calibration = k === 'unifi-protect' ? 'protect-face-v1' : k === 'frigate' ? 'frigate-arcface-v1' : 'generic-v1';
    drawWizard();
  }));
  el.querySelector('#wiz-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    try {
      const created = await post('/v1/integrations', {
        id: String(fd.get('id') || '').trim(),
        name: String(fd.get('name') || '').trim(),
        kind: w.kind,
        host: String(fd.get('host') || '').trim(),
        protocol: w.protocol,
        calibration: String(fd.get('calibration') || '').trim(),
        webhookSecret: String(fd.get('secret') || '').trim(),
      });
      st.sel = created.id;
      st.tab = 'integrations';
      closeWizard();
      await load();
    } catch (err) {
      w.error = plain(err);
      drawWizard();
    }
  });
}
