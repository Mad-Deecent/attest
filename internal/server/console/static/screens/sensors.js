// Sensors & Integrations: pluggable connector setup (UniFi Protect, Frigate NVR,
// custom producers), encrypted API keys, categorized device-picker modal,
// background auto-discovery badges, zone coverage matrix, and identity alignment.

import { html, put, raw, clock } from '../lib/html.js';
import { get, post, put as putJSON, del, plain } from '../lib/api.js';
import { page, loading, loadFailed, problem, announce, narrow, keepFocus } from '../lib/ui.js';
import { href } from '../lib/router.js';

/**
 * @typedef {{ faceRec?: boolean, hasMic?: boolean, motion?: boolean, contact?: boolean }} DeviceCapabilities
 * @typedef {{ id: string, name: string, category: string, model?: string, state?: string, zone: string,
 *   capabilities?: DeviceCapabilities, voiceBolton?: boolean, audioStream?: string, syncStatus?: string }} Device
 * @typedef {{ id: string, name: string, zone: string, faceRec: boolean, voiceBolton: boolean, audioStream?: string }} Camera
 * @typedef {{ sourceLabel: string, identityId?: string, lastSeenAt?: string, lastScore?: number }} SourceAlias
 * @typedef {{ lastCheckedAt?: string, lastError?: string, controller?: string, version?: string,
 *   newDevicesCount: number, newDevices?: Device[] }} DiscoveryStatus
 * @typedef {{ supported: boolean, state: string, connectedAt?: string, lastEventAt?: string, lastError?: string,
 *   eventsReceived: number, shadowEvents: number, activeEvents: number, reconnectCount: number }} StreamStatus
 * @typedef {{ id: string, name: string, kind: string, host?: string, protocol?: string, endpoint?: string,
 *   allowSelfSignedTls?: boolean, apiKeyConfigured?: boolean, webhookSecretConfigured?: boolean,
 *   secretsKeyReady?: boolean, calibration?: string, mode: string, enrollUrl?: string, erasureHook?: string,
 *   devices?: Device[], ignoredDeviceIds?: string[], cameras?: Camera[], aliases?: SourceAlias[],
 *   discovery?: DiscoveryStatus, stream?: StreamStatus, streamResolveSupported?: boolean }} Integration
 * @typedef {{ zone: string, faceSources: string[], voiceSources: string[], maxBand: string, hasAnchor: boolean }} Coverage
 * @typedef {{ id: string, displayName: string, roles: string[] }} Person
 */

const CATEGORY_ORDER = [
  { key: 'camera', label: 'Cameras', desc: 'Line-of-sight devices; cameras with face enabled act as Modality Anchors.' },
  { key: 'motion_sensor', label: 'Motion Sensors', desc: 'Anonymous zone activity signals (never used as identity anchors).' },
  { key: 'entry_sensor', label: 'Entry Sensors', desc: 'Door and window contact sensors (never used as identity anchors).' },
  { key: 'other', label: 'Other Devices', desc: 'Additional devices reported by the connector.' },
];

const TRANSPORTS = [
  { id: 'http-oidc', name: 'Native HTTP Push', protocol: 'HTTP/2 + OIDC', endpoint: '/v1/evidence', desc: 'Primary push transport for calibrated producers using OIDC JWT (role attest-producer). Supports POST /v1/associations.' },
  { id: 'mqtt-bridge', name: 'MQTT Broker Bridge', protocol: 'MQTTS (QoS 1)', endpoint: 'frigate/events · attest/evidence/+/+', desc: 'Consumes Frigate MQTT sub_label matches and vendor camera topics, converting scores via versioned calibration profiles.' },
  { id: 'signed-webhooks', name: 'Signed Webhooks', protocol: 'HTTPS HMAC-SHA256', endpoint: '/v1/ingest/webhooks/{id}', desc: 'Accepts Protect Alarm Manager triggers and custom producer webhooks with X-Attest-Signature and timestamp skew checks.' },
  { id: 'grpc-stream', name: 'gRPC Evidence Stream', protocol: 'gRPC / mTLS', endpoint: 'attest.v1.Ingest/StreamEvidence', desc: 'Low-latency stream interface for continuous diarization and per-frame trackers.' },
];

/** @type {{ integrations: Integration[]|null, coverage: Coverage[], people: Person[], shadowEvents: any[],
 *   tab: string, error: string, actionErr: string, sel: string|null, main: HTMLElement|null, pollTimer: any,
 *   wiz: any, picker: any }} */
const st = {
  integrations: null,
  coverage: [],
  people: [],
  shadowEvents: [],
  tab: 'integrations',
  error: '',
  actionErr: '',
  sel: null,
  main: null,
  pollTimer: null,
  wiz: {
    open: false, kind: 'unifi-protect', id: 'unifi-protect', name: 'UniFi Protect',
    host: '', apiKey: '', allowSelfSignedTls: false, protocol: 'ws+webhook',
    calibration: 'protect-face-v1', secret: '', busy: false, error: '',
  },
  picker: {
    open: false, mode: 'create', integrationId: '', probe: null, devices: [],
    selected: new Set(), busy: false, error: '',
  },
};

/** @type {import('../lib/shell.js').Screen} */
export const sensors = {
  id: 'sensors',
  show(main, route) {
    const fresh = main.dataset.shown !== 'sensors';
    st.main = main;
    main.dataset.shown = 'sensors';
    st.sel = route.id;
    startPolling();
    if (fresh || !st.integrations) load();
    else draw();
  },
  items: () => (st.integrations || []).map((ig) => ({ label: ig.name, href: href('sensors', ig.id), group: 'Integrations' })),
};

function startPolling() {
  if (st.pollTimer) return;
  st.pollTimer = setInterval(async () => {
    if (!st.main || st.main.dataset.shown !== 'sensors') {
      clearInterval(st.pollTimer);
      st.pollTimer = null;
      return;
    }
    if (st.wiz.open || st.picker.open) return;
    const active = document.activeElement;
    if (active && (active.tagName === 'INPUT' || active.tagName === 'SELECT' || active.tagName === 'TEXTAREA')) return;
    try {
      const [igs, cov] = await Promise.all([get('/v1/integrations'), get('/v1/integrations/coverage')]);
      st.integrations = igs || [];
      st.coverage = cov || [];
      const selIg = st.integrations.find((x) => x.id === st.sel) || st.integrations[0];
      if (selIg && selIg.mode === 'shadow') {
        try { st.shadowEvents = await get(`/v1/integrations/${encodeURIComponent(selIg.id)}/shadow-events`) || []; } catch { /* ignore */ }
      } else {
        st.shadowEvents = [];
      }
      draw();
    } catch { /* silent background poll */ }
  }, 5000);
}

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
  const lede = 'Glue external NVRs and face recognition (UniFi Protect, Frigate) to Keycloak/Ory principals, with encrypted API keys and automatic device discovery.';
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
    detail = html`<div class="sec"><p class="small sub">Shadow-mode integrations never elevate a zone’s reachable assurance band. Face acts as the spatial anchor; Voice bolt-on adds speaker attribution and enables <code>corroborated</code>. Motion and entry sensors never act as identity anchors.</p></div>`;
  } else {
    const igs = st.integrations;
    if (!st.sel && !narrow() && igs.length) st.sel = igs[0].id;
    master = html`${tabs}
      ${st.actionErr ? problem(st.actionErr) : ''}
      <div class="colhead r-int mt-8"><span>Integration</span><span>Protocol</span><span class="hide-sm">Devices</span><span class="end">Mode</span></div>
      ${igs.length ? igs.map((ig) => {
        const newCount = ig.discovery?.newDevicesCount || 0;
        const devCount = (ig.devices && ig.devices.length) || (ig.cameras && ig.cameras.length) || 0;
        const unaligned = (ig.aliases || []).filter((a) => !a.identityId).length;
        const sState = ig.stream?.state;
        return html`<a class="row r-int" href="${href('sensors', ig.id)}" ${st.sel === ig.id ? raw('aria-current="true"') : ''}>
          <span><span class="name">${ig.name}</span><span class="small dim mono block-sub">${ig.host || ig.id}</span></span>
          <span class="mono small dim ellipsis">${ig.protocol || ig.kind}</span>
          <span class="hide-sm chip-list">${sState === 'connected' ? html`<span class="pill ok">streaming</span>` : (sState === 'reconnecting' || sState === 'error') ? html`<span class="pill warn">${sState}</span>` : ''}${newCount ? html`<span class="pill new">+${newCount} new</span>` : unaligned ? html`<span class="pill warn">${unaligned} unaligned</span>` : !sState || sState === 'stopped' ? html`<span class="mono small dim">${devCount} synced</span>` : ''}</span>
          <span class="end"><span class="pill ${ig.mode === 'active' ? 'ok' : 'live'}">${ig.mode}</span></span>
        </a>`;
      }) : html`<p class="note lead">No integrations connected yet. Connect UniFi Protect, Frigate NVR, or a custom producer to start discovering devices and feeding calibrated evidence.</p>`}`;

    const sel = igs.find((x) => x.id === st.sel);
    detail = sel ? integrationDetail(sel) : html`<p class="empty-detail">Select an integration to manage synced cameras, sensors, voice bolt-on streams, and identity alignment.</p>`;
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
function streamStatusRow(ig) {
  const s = ig.stream;
  if (!s || !s.supported) return '';
  const labels = {
    connected: { cls: 'ok', txt: 'Streaming' },
    connecting: { cls: 'live', txt: 'Connecting…' },
    reconnecting: { cls: 'warn', txt: 'Reconnecting' },
    error: { cls: 'warn', txt: 'Error' },
    stopped: { cls: '', txt: 'Stopped' },
  };
  const info = labels[/** @type {keyof labels} */ (s.state)] || labels.stopped;
  return html`<dt>event stream</dt><dd>
    <span class="pill ${info.cls}">${info.txt}</span>
    <span class="mono small dim"> ${s.eventsReceived || 0} events · ${s.shadowEvents || 0} shadow / ${s.activeEvents || 0} active</span>
    ${s.lastEventAt ? html`<span class="small dim"> · last ${clock(s.lastEventAt)}</span>` : ''}
    ${s.lastError ? html`<div class="small dim mt-4">${s.lastError}</div>` : ''}
  </dd>`;
}

/** @param {Integration} ig */
function integrationDetail(ig) {
  const cams = ig.cameras || [];
  const sensorsList = (ig.devices || []).filter((d) => d.category !== 'camera');
  const aliases = ig.aliases || [];
  const hookURL = `${location.origin}/v1/ingest/webhooks/${ig.id}`;
  const newCount = ig.discovery?.newDevicesCount || 0;
  const canSync = ig.kind === 'unifi-protect' && ig.apiKeyConfigured;
  return html`
    <div class="dh">
      <div><div class="kicker mono">${ig.kind} · ${ig.calibration || 'generic-v1'}</div><h2>${ig.name}</h2></div>
      <span class="pill ${ig.mode === 'active' ? 'ok' : 'live'}">${ig.mode}</span>
    </div>
    ${newCount > 0 ? html`<div class="consequence new-banner mt-12">
      <span><strong>+${newCount} new ${newCount === 1 ? 'device' : 'devices'} discovered</strong> on ${ig.name}. New hardware is not tracked until you review it.</span>
      <button type="button" class="btn primary sm" data-sync-ig="${ig.id}">Review new devices</button>
    </div>` : ''}
    <dl class="kv">
      ${streamStatusRow(ig)}
      <dt>webhook url</dt><dd><span class="copy-chip"><code>${hookURL}</code><button type="button" class="copy-btn" data-copy-hook="${hookURL}">Copy</button></span></dd>
      ${ig.host ? html`<dt>host</dt><dd class="mono">${ig.host}</dd>` : ''}
      ${ig.protocol ? html`<dt>protocol</dt><dd class="mono">${ig.protocol}</dd>` : ''}
      ${ig.apiKeyConfigured ? html`<dt>api key</dt><dd><span class="pill ok">encrypted (AES-256-GCM)</span>${ig.allowSelfSignedTls ? html` <span class="pill">self-signed TLS</span>` : ''}</dd>` : ''}
      ${ig.discovery?.version ? html`<dt>controller</dt><dd class="mono">${ig.discovery.controller || ig.kind} ${ig.discovery.version}</dd>` : ''}
      ${ig.discovery?.lastError ? html`<dt>discovery</dt><dd><span class="pill warn">error</span> <span class="small">${ig.discovery.lastError}</span></dd>` : ''}
    </dl>
    ${ig.kind === 'unifi-protect' ? html`<details class="more mt-8"><summary>Protect Alarm Manager webhook setup</summary>
      <p class="small dim mt-8">Protect’s WebSocket streams live <code>motion</code>, <code>entry</code>, <code>person</code>, and unnamed <code>face</code> events automatically. To receive matched face names natively at 0% extra CPU, point an Alarm Manager POST webhook at the URL above with header <code>Authorization: Bearer &lt;webhook-secret&gt;</code> or <code>X-Attest-Token: &lt;webhook-secret&gt;</code>. Unseen personal names appear automatically under Source Aliases below.</p>
    </details>` : ''}
    ${ig.mode === 'shadow' ? html`<p class="consequence mt-12">Shadow mode: incoming events are validated and logged (${st.shadowEvents.length} recorded) without affecting live beliefs or zone coverage.</p>` : ''}
    <div class="acts">
      ${canSync ? html`<button type="button" class="btn sm" data-sync-ig="${ig.id}">Sync devices</button>` : ''}
      ${ig.mode !== 'active'
        ? html`<button type="button" class="btn primary sm" data-promote="${ig.id}">Promote to active</button>`
        : html`<button type="button" class="btn sm" data-shadow="${ig.id}">Move to shadow</button>`}
      <button type="button" class="btn danger sm" data-delete-ig="${ig.id}">Delete</button>
    </div>

    ${ig.mode === 'shadow' ? html`<div class="sec mt-16">
      <h3>Recent shadow events (${st.shadowEvents.length})</h3>
      ${st.shadowEvents.length ? html`<table class="glue-table">
        <thead><tr><th>Time</th><th>Source</th><th>Device / Zone</th><th>Kind</th><th>Label</th></tr></thead>
        <tbody>${st.shadowEvents.slice(0, 12).map((ev) => html`<tr>
          <td class="mono small dim">${clock(ev.receivedAt)}</td>
          <td class="mono small">${ev.transport || 'webhook'}</td>
          <td class="mono small">${ev.zone || ev.cameraId || '—'}</td>
          <td><span class="pill">${ev.eventKind || ev.modality || 'event'}</span></td>
          <td class="mono small">${ev.sourceLabel ? (ev.aligned ? html`${ev.sourceLabel} <span class="pill ok">aligned</span>` : html`${ev.sourceLabel} <span class="pill warn">unaligned</span>`) : html`<span class="dim">anonymous</span>`}</td>
        </tr>`)}</tbody>
      </table>` : html`<p class="small dim">Waiting for live events from the WebSocket stream or signed webhook…</p>`}
    </div>` : ''}

    <div class="sec mt-16">
      <h3>Cameras &amp; voice bolt-on (${cams.length})</h3>
      ${cams.length ? html`<table class="glue-table">
        <thead><tr><th>Camera</th><th>Zone</th><th>Capabilities</th><th>Voice bolt-on</th><th>Audio stream</th></tr></thead>
        <tbody>${cams.map((c, i) => html`<tr>
          <td><span class="small strong">${c.name || c.id}</span><span class="small dim mono block-sub">${c.id}</span></td>
          <td><input class="inline-sel" data-cam-zone="${i}" value="${c.zone}"></td>
          <td>${c.faceRec ? html`<span class="pill ok">face</span>` : html`<span class="pill">no face</span>`}</td>
          <td><label class="glue-chk"><input type="checkbox" data-cam-voice="${i}" ${c.voiceBolton ? raw('checked') : ''}><span>${c.voiceBolton ? 'on' : 'off'}</span></label></td>
          <td><input class="inline-sel mono-in" data-cam-stream="${i}" value="${c.audioStream || ''}" placeholder="${ig.streamResolveSupported ? 'auto (Protect RTSPS)' : 'rtsp://go2rtc:8554/...'}" aria-label="Audio stream relay URL for ${c.name || c.id}"></td>
        </tr>`)}</tbody>
      </table>` : html`<p class="small dim">No cameras synced yet.</p>`}
      <form id="add-cam-form" class="mt-8">
        <div class="fields-2">
          <label class="field">Camera ID<input class="mono-in" name="id" placeholder="cam-g4-ops" required></label>
          <label class="field">Zone<input class="mono-in" name="zone" placeholder="living-room" required></label>
        </div>
        <div class="acts"><button type="submit" class="btn sm">+ Add camera</button></div>
      </form>
    </div>

    ${sensorsList.length ? html`<div class="sec">
      <h3>Motion &amp; entry sensors (${sensorsList.length})</h3>
      <p class="small dim">Anonymous occupancy/contact sensors never act as identity anchors.</p>
      <table class="glue-table mt-8">
        <thead><tr><th>Sensor</th><th>Category</th><th>Zone</th><th>Capabilities</th></tr></thead>
        <tbody>${sensorsList.map((d) => html`<tr>
          <td><span class="small strong">${d.name || d.id}</span><span class="small dim mono block-sub">${d.model || d.id}</span></td>
          <td class="mono small dim">${d.category.replace('_', ' ')}</td>
          <td class="mono small">${d.zone}</td>
          <td class="dev-caps">${d.capabilities?.motion ? html`<span class="pill">motion</span>` : ''}${d.capabilities?.contact ? html`<span class="pill">entry</span>` : ''}</td>
        </tr>`)}</tbody>
      </table>
    </div>` : ''}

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

  root.querySelectorAll('[data-copy-hook]').forEach((b) => b.addEventListener('click', async () => {
    const val = b.getAttribute('data-copy-hook') || '';
    try { await navigator.clipboard.writeText(val); b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1500); }
    catch { announce(val); }
  }));

  root.querySelectorAll('[data-sync-ig]').forEach((b) => b.addEventListener('click', async () => {
    st.actionErr = '';
    try {
      const res = await post(`/v1/integrations/${encodeURIComponent(sel.id)}/discover`);
      openDevicePicker({
        mode: 'sync',
        integrationId: sel.id,
        probe: res.probe,
        devices: res.devices || [],
      });
    } catch (err) {
      st.actionErr = plain(err);
      draw();
    }
  }));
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
  root.querySelectorAll('[data-cam-stream]').forEach((inp) => inp.addEventListener('change', async () => {
    const idx = Number(inp.getAttribute('data-cam-stream'));
    const next = JSON.parse(JSON.stringify(sel.cameras || []));
    next[idx].audioStream = /** @type {HTMLInputElement} */ (inp).value.trim();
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
  st.wiz = {
    open: true, kind: 'unifi-protect', id: 'unifi-protect', name: 'UniFi Protect',
    host: '', apiKey: '', allowSelfSignedTls: false, protocol: 'ws+webhook',
    calibration: 'protect-face-v1', secret: '', busy: false, error: '',
  };
  drawWizard();
}

function closeWizard() {
  st.wiz.open = false;
  document.getElementById('int-wiz')?.remove();
  if (!st.picker.open) document.getElementById('scrim')?.setAttribute('hidden', '');
}

function drawWizard() {
  document.getElementById('int-wiz')?.remove();
  if (!st.wiz.open) return;
  const w = st.wiz;
  const isProtect = w.kind === 'unifi-protect';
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
        <button type="button" class="proto-card" data-wiz-kind="unifi-protect" aria-pressed="${w.kind === 'unifi-protect'}"><span class="small strong">UniFi Protect</span><span class="small mono dim">API + WS + RTSPS</span></button>
        <button type="button" class="proto-card" data-wiz-kind="frigate" aria-pressed="${w.kind === 'frigate'}"><span class="small strong">Frigate NVR</span><span class="small mono dim">MQTT + go2rtc</span></button>
        <button type="button" class="proto-card" data-wiz-kind="custom" aria-pressed="${w.kind === 'custom'}"><span class="small strong">Custom Producer</span><span class="small mono dim">Webhook / HTTP</span></button>
      </div>
      <form id="wiz-form">
        <div class="fields-2">
          <label class="field">Integration ID<input class="mono-in" name="id" value="${w.id}" required></label>
          <label class="field">Display name<input name="name" value="${w.name}" required></label>
        </div>
        ${isProtect ? html`
          <label class="field">Controller host<input class="mono-in" name="host" value="${w.host}" placeholder="https://192.0.2.10" required></label>
          <label class="field">Protect API key<input class="mono-in" name="apiKey" type="password" autocomplete="off" value="${w.apiKey}" placeholder="Paste Integration API key" required><span class="hint">Stored encrypted server-side with AES-256-GCM (write-only; never returned to browsers).</span></label>
          <label class="wiz-check mt-8"><input type="checkbox" name="allowSelfSignedTls" ${w.allowSelfSignedTls ? raw('checked') : ''}><span>Disable TLS certificate verification (self-signed local controller)</span></label>
          <details class="more mt-8"><summary>Advanced &amp; webhook options</summary>
            <div class="fields-2 mt-8">
              <label class="field">Calibration profile<input class="mono-in" name="calibration" value="${w.calibration}"></label>
              <label class="field">Webhook HMAC secret (optional)<input class="mono-in" name="secret" type="password" autocomplete="off" value="${w.secret}" placeholder="For Alarm Manager webhooks"></label>
            </div>
          </details>
        ` : html`
          <div class="fields-2">
            <label class="field">Host / Broker<input class="mono-in" name="host" value="${w.host}" placeholder="nvr.example.local"></label>
            <label class="field">Calibration profile<input class="mono-in" name="calibration" value="${w.calibration}"></label>
          </div>
          <label class="field">Webhook HMAC secret (required for /v1/ingest/webhooks/{id})<input class="mono-in" name="secret" value="${w.secret}" placeholder="generate-strong-secret"></label>
        `}
        <p class="consequence mt-12">Starts in <strong>Shadow Mode</strong>: incoming events are validated and logged without affecting live beliefs or zone coverage until promoted.</p>
        ${w.error ? problem(w.error) : ''}
        <div class="wiz-foot">
          <button type="button" class="btn" data-wiz-close>Cancel</button>
          <button type="submit" class="btn primary" ${w.busy ? raw('aria-busy="true" disabled') : ''}>${isProtect ? (w.busy ? 'Testing…' : 'Test connection & discover devices') : 'Create in Shadow Mode'}</button>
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
    w.error = '';
    drawWizard();
  }));
  el.querySelector('#wiz-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(/** @type {HTMLFormElement} */ (e.target));
    w.id = String(fd.get('id') || '').trim();
    w.name = String(fd.get('name') || '').trim();
    w.host = String(fd.get('host') || '').trim();
    w.calibration = String(fd.get('calibration') || w.calibration).trim();
    w.secret = String(fd.get('secret') || '').trim();
    if (isProtect) {
      w.apiKey = String(fd.get('apiKey') || '').trim();
      w.allowSelfSignedTls = fd.get('allowSelfSignedTls') === 'on';
      w.error = '';
      w.busy = true;
      drawWizard();
      try {
        const res = await post('/v1/integrations/probe', {
          kind: w.kind,
          host: w.host,
          apiKey: w.apiKey,
          allowSelfSignedTls: w.allowSelfSignedTls,
        });
        w.busy = false;
        closeWizard();
        openDevicePicker({
          mode: 'create',
          integrationId: w.id,
          probe: res.probe,
          devices: res.devices || [],
        });
      } catch (err) {
        w.busy = false;
        w.error = plain(err);
        drawWizard();
      }
      return;
    }
    try {
      const created = await post('/v1/integrations', {
        id: w.id, name: w.name, kind: w.kind, host: w.host,
        protocol: w.protocol, calibration: w.calibration, webhookSecret: w.secret,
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

/** @param {{ mode: 'create'|'sync', integrationId: string, probe: any, devices: Device[] }} opts */
function openDevicePicker(opts) {
  const devices = (opts.devices || []).map((d) => ({ ...d, capabilities: { ...(d.capabilities || {}) } }));
  const selected = new Set();
  for (const d of devices) {
    if (opts.mode === 'sync') {
      if (d.syncStatus === 'synced' || (d.syncStatus === 'new' && d.state !== 'offline')) {
        selected.add(d.id);
      }
    } else if (d.state !== 'offline') {
      selected.add(d.id);
    }
  }
  st.picker = {
    open: true,
    mode: opts.mode,
    integrationId: opts.integrationId,
    probe: opts.probe,
    devices,
    selected,
    busy: false,
    error: '',
  };
  drawDevicePicker();
}

function closeDevicePicker() {
  st.picker.open = false;
  document.getElementById('dev-picker')?.remove();
  if (!st.wiz.open) document.getElementById('scrim')?.setAttribute('hidden', '');
}

function drawDevicePicker() {
  document.getElementById('dev-picker')?.remove();
  if (!st.picker.open) return;
  const p = st.picker;
  document.getElementById('scrim')?.removeAttribute('hidden');
  const el = document.createElement('div');
  el.id = 'dev-picker';
  el.className = 'modal wide';
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-modal', 'true');
  el.setAttribute('aria-label', 'Select devices to sync');

  const knownKeys = new Set(CATEGORY_ORDER.map((c) => c.key));
  const groups = CATEGORY_ORDER.map((cat) => ({
    ...cat,
    items: p.devices.filter((/** @type {Device} */ d) => (knownKeys.has(d.category) ? d.category : 'other') === cat.key),
  })).filter((g) => g.items.length > 0);

  const probeTitle = p.probe ? `${p.probe.controller || 'Controller'}${p.probe.version ? ' ' + p.probe.version : ''}` : 'Controller';

  put(el, html`
    <div class="modal-head">
      <div><h2>${p.mode === 'create' ? 'Choose devices to sync' : 'Sync & review discovered devices'}</h2></div>
      <button type="button" class="btn quiet sm" data-pk-close>Close</button>
    </div>
    <div class="modal-body">
      <div class="consequence ok picker-status">
        <span>Connected to <strong>${probeTitle}</strong> · ${p.devices.length} ${p.devices.length === 1 ? 'device' : 'devices'} found</span>
        <span class="mono small">${p.selected.size} selected</span>
      </div>
      <div class="picker-bar">
        <div class="btns">
          <button type="button" class="btn sm" data-pk-all>Sync all</button>
          <button type="button" class="btn quiet sm" data-pk-none>Clear all</button>
        </div>
        <span class="small dim">Unchecked devices are ignored until you re-enable them here.</span>
      </div>
      ${groups.map((g) => {
        const allCatOn = g.items.every((/** @type {Device} */ d) => p.selected.has(d.id));
        return html`<section class="dev-cat" data-cat="${g.key}">
          <div class="dev-cat-head">
            <div><h3>${g.label} <span class="mono small dim">(${g.items.length})</span></h3><p class="small dim">${g.desc}</p></div>
            <button type="button" class="btn quiet sm" data-pk-cat="${g.key}" data-pk-cat-set="${allCatOn ? 'none' : 'all'}">${allCatOn ? 'Deselect all' : 'Select all'}</button>
          </div>
          <div class="dev-list">
            ${g.items.map((/** @type {Device} */ d) => {
              const checked = p.selected.has(d.id);
              const caps = d.capabilities || {};
              return html`<div class="dev-row ${checked ? 'on' : ''}">
                <label class="dev-main">
                  <input type="checkbox" data-pk-dev="${d.id}" ${checked ? raw('checked') : ''}>
                  <span class="dev-info">
                    <span class="small strong">${d.name} ${d.syncStatus === 'new' && p.mode === 'sync' ? html`<span class="pill new">NEW</span>` : ''}</span>
                    <span class="small dim mono">${d.model || d.id} · ${d.state || 'unknown'}</span>
                  </span>
                </label>
                <div class="dev-caps">
                  ${d.state === 'offline' ? html`<span class="pill warn">offline</span>` : ''}
                  ${caps.faceRec ? html`<span class="pill ok">face</span>` : ''}
                  ${caps.hasMic ? html`<span class="pill">mic</span>` : ''}
                  ${caps.motion ? html`<span class="pill">motion</span>` : ''}
                  ${caps.contact ? html`<span class="pill">entry</span>` : ''}
                </div>
                <input class="inline-sel dev-zone" data-pk-zone="${d.id}" value="${d.zone}" aria-label="Zone for ${d.name}" placeholder="zone-slug">
                ${d.category === 'camera' && caps.hasMic ? html`<label class="glue-chk dev-voice" title="Enable voice bolt-on"><input type="checkbox" data-pk-voice="${d.id}" ${d.voiceBolton ? raw('checked') : ''}><span>voice</span></label>` : html`<span class="dev-voice"></span>`}
              </div>`;
            })}
          </div>
        </section>`;
      })}
      ${p.error ? problem(p.error) : ''}
      <div class="wiz-foot">
        <button type="button" class="btn" data-pk-back>${p.mode === 'create' ? 'Back' : 'Cancel'}</button>
        <button type="button" class="btn primary" data-pk-save ${p.busy ? raw('aria-busy="true" disabled') : ''}>${p.busy ? 'Saving…' : 'Save & sync selected'}</button>
      </div>
    </div>`);

  document.body.appendChild(el);
  el.querySelectorAll('[data-pk-close]').forEach((b) => b.addEventListener('click', closeDevicePicker));
  el.querySelector('[data-pk-back]')?.addEventListener('click', () => {
    const wasCreate = p.mode === 'create';
    closeDevicePicker();
    if (wasCreate) {
      st.wiz.open = true;
      drawWizard();
    }
  });
  el.querySelector('[data-pk-all]')?.addEventListener('click', () => {
    for (const d of p.devices) p.selected.add(d.id);
    drawDevicePicker();
  });
  el.querySelector('[data-pk-none]')?.addEventListener('click', () => {
    p.selected.clear();
    drawDevicePicker();
  });
  el.querySelectorAll('[data-pk-cat]').forEach((b) => b.addEventListener('click', () => {
    const catKey = b.getAttribute('data-pk-cat') || '';
    const mode = b.getAttribute('data-pk-cat-set');
    for (const d of p.devices) {
      const k = knownKeys.has(d.category) ? d.category : 'other';
      if (k !== catKey) continue;
      if (mode === 'all') p.selected.add(d.id);
      else p.selected.delete(d.id);
    }
    drawDevicePicker();
  }));
  el.querySelectorAll('[data-pk-dev]').forEach((chk) => chk.addEventListener('change', () => {
    const id = chk.getAttribute('data-pk-dev') || '';
    if (/** @type {HTMLInputElement} */ (chk).checked) p.selected.add(id);
    else p.selected.delete(id);
    drawDevicePicker();
  }));
  el.querySelectorAll('[data-pk-zone]').forEach((inp) => inp.addEventListener('input', () => {
    const id = inp.getAttribute('data-pk-zone') || '';
    const d = p.devices.find((/** @type {Device} */ x) => x.id === id);
    if (d) d.zone = /** @type {HTMLInputElement} */ (inp).value.trim();
  }));
  el.querySelectorAll('[data-pk-voice]').forEach((chk) => chk.addEventListener('change', () => {
    const id = chk.getAttribute('data-pk-voice') || '';
    const d = p.devices.find((/** @type {Device} */ x) => x.id === id);
    if (d) d.voiceBolton = /** @type {HTMLInputElement} */ (chk).checked;
  }));
  el.querySelector('[data-pk-save]')?.addEventListener('click', async () => {
    const chosen = p.devices.filter((/** @type {Device} */ d) => p.selected.has(d.id));
    const ignored = p.devices.filter((/** @type {Device} */ d) => !p.selected.has(d.id)).map((/** @type {Device} */ d) => d.id);
    p.error = '';
    p.busy = true;
    drawDevicePicker();
    try {
      if (p.mode === 'create') {
        const w = st.wiz;
        const created = await post('/v1/integrations', {
          id: w.id,
          name: w.name,
          kind: w.kind,
          host: w.host,
          protocol: w.protocol,
          calibration: w.calibration,
          webhookSecret: w.secret,
          apiKey: w.apiKey,
          allowSelfSignedTls: w.allowSelfSignedTls,
          devices: chosen,
          ignoredDeviceIds: ignored,
        });
        st.sel = created.id;
        st.tab = 'integrations';
        st.wiz.apiKey = '';
      } else {
        await putJSON(`/v1/integrations/${encodeURIComponent(p.integrationId)}/devices`, {
          devices: chosen,
          ignoredDeviceIds: ignored,
        });
      }
      closeDevicePicker();
      announce(`Synced ${chosen.length} devices.`);
      await load();
    } catch (err) {
      p.busy = false;
      p.error = plain(err);
      drawDevicePicker();
    }
  });
}
