// Connecting an identity provider over OIDC: shared by first-run setup and
// Connections. Walks the operator step-by-step through configuring Keycloak
// or Ory (Hydra + Kratos) based on the chosen OIDC connection mode (zero
// username/password auth).

import { html, raw, host } from '../lib/html.js';
import { post, plain, sentence, ApiError } from '../lib/api.js';
import { mark, problem } from '../lib/ui.js';

/**
 * @typedef {{ object: string, name: string, action: string, note?: string }} Change
 * @typedef {{ hydraPublicUrl: string, hydraAdminUrl: string, kratosPublicUrl?: string, kratosAdminUrl?: string }} BundledOry
 * @typedef {{ kind: 'keycloak'|'ory'|'oidc', oryMode: 'bundled'|'existing', url: string, realm: string, auth: 'oidc'|'service',
 *   clientId: string, clientSecret: string, adminRealm: string, enrollClient: string,
 *   hydraAdminUrl: string, oryAdminToken: string, kratosAdminUrl: string, kratosPublicUrl: string, rolesClaim: string,
 *   issuer: string, oidcClient: string,
 *   checkedSteps: Record<string, boolean>, busy: boolean, error: string, changes: Change[], adminRole: string, done: boolean }} FormState
 */

/** @param {any} current @param {BundledOry|null} [bundledOry] @returns {FormState} */
export function blank(current, bundledOry = null) {
  const st = /** @type {FormState} */ ({
    kind: 'ory', oryMode: 'bundled', url: '', realm: '', auth: 'service', clientId: '', clientSecret: '',
    adminRealm: '', enrollClient: '',
    hydraAdminUrl: '', oryAdminToken: '', kratosAdminUrl: '', kratosPublicUrl: '', rolesClaim: '',
    issuer: '', oidcClient: '',
    checkedSteps: {}, busy: false, error: '', changes: [], adminRole: 'attest-admin', done: false,
  });
  const norm = (/** @type {string|undefined} */ s) => (s || '').trim().replace(/\/+$/, '');
  const applyBundled = () => {
    if (!bundledOry) return;
    st.url = norm(bundledOry.hydraPublicUrl);
    st.hydraAdminUrl = norm(bundledOry.hydraAdminUrl);
    st.kratosPublicUrl = norm(bundledOry.kratosPublicUrl);
    st.kratosAdminUrl = norm(bundledOry.kratosAdminUrl);
  };
  if (current) {
    st.adminRole = current.roles?.admin || st.adminRole;
    if (current.kind === 'keycloak') {
      st.kind = 'keycloak';
      st.auth = 'oidc';
      const m = /^(.*)\/realms\/([^/]+)\/?$/.exec(current.issuer || '');
      if (m) { st.url = m[1]; st.realm = decodeURIComponent(m[2]); }
      st.enrollClient = current.clientId && current.clientId !== 'attest-enroll' ? current.clientId : '';
    } else if (current.kind === 'ory') {
      st.kind = 'ory';
      st.url = norm(current.issuer);
      st.enrollClient = current.clientId && current.clientId !== 'attest-enroll' ? current.clientId : '';
      st.auth = current.hydraAdminUrl ? 'service' : 'oidc';
      st.hydraAdminUrl = norm(current.hydraAdminUrl);
      st.kratosAdminUrl = norm(current.kratosAdminUrl);
      st.kratosPublicUrl = norm(current.kratosPublicUrl);
      st.rolesClaim = current.rolesClaim && current.rolesClaim !== 'groups' ? current.rolesClaim : '';
      st.oryMode = bundledOry && norm(current.issuer) === norm(bundledOry.hydraPublicUrl) && norm(current.hydraAdminUrl) === norm(bundledOry.hydraAdminUrl)
        ? 'bundled'
        : 'existing';
    } else if (current.kind === 'oidc' || current.kind === 'config') {
      st.kind = 'oidc';
      st.auth = 'oidc';
      st.issuer = current.issuer || '';
      st.oidcClient = current.clientId || '';
    }
  } else {
    applyBundled();
  }
  return st;
}

/** Label for the submit button matching the active mode. @param {FormState} st @param {BundledOry|null} [bundledOry] */
export function submitLabel(st, bundledOry = null) {
  if (st.busy) return (st.kind === 'keycloak' || st.kind === 'ory') && st.auth === 'service' ? 'Connecting…' : 'Verifying…';
  if (st.kind === 'oidc') return 'Verify OIDC & Connect';
  if (st.kind === 'ory') {
    if (st.oryMode === 'bundled') return 'Connect Bundled Ory';
    return st.auth === 'service' ? 'Connect Ory' : 'Verify OIDC & Connect';
  }
  return st.auth === 'service' ? 'Provision & Connect Keycloak' : 'Verify OIDC & Connect';
}

const field = (/** @type {string} */ label, /** @type {string} */ key, /** @type {string} */ value, /** @type {Record<string,string>} */ a = {}) =>
  html`<label class="field">${label}<input data-f="${key}" value="${value}" ${raw(Object.entries(a).map(([k, v]) => `${k}="${v}"`).join(' '))}>${a['data-hint'] ? html`<span class="hint">${a['data-hint']}</span>` : ''}</label>`;

/** @param {string} value @param {string} [liveKey] */
function copyChip(value, liveKey = '') {
  return html`<span class="copy-chip"><code ${liveKey ? raw(`data-live="${liveKey}"`) : ''}>${value}</code><button type="button" class="copy-btn" data-copy="${value}" aria-label="Copy ${value}">Copy</button></span>`;
}

/** @param {string} label @param {boolean} on */
const flagPill = (label, on) =>
  html`<span class="pill ${on ? 'ok' : ''}">${label}: ${on ? 'ON' : 'OFF'}</span>`;

/**
 * @param {FormState} st
 * @param {string} id
 * @param {number} num
 * @param {string} title
 * @param {unknown} body
 */
function wizStep(st, id, num, title, body) {
  const done = !!st.checkedSteps[id];
  return html`<li class="wiz-step ${done ? 'done' : ''}">
    <div class="wiz-step-head">
      <label class="wiz-check">
        <input type="checkbox" data-wiz-step="${id}" ${done ? raw('checked') : ''}>
        <span class="wiz-num">${num}</span>
        <span class="wiz-title">${title}</span>
      </label>
    </div>
    <div class="wiz-step-body">${body}</div>
  </li>`;
}

/** @param {string} rawUrl */
function originOf(rawUrl) {
  const fallback = 'https://attest.example.com';
  const s = (rawUrl || fallback).trim().replace(/\/+$/, '');
  try {
    const u = new URL(s);
    return `${u.protocol}//${u.host}`;
  } catch {
    return fallback;
  }
}

/**
 * @param {FormState} st
 * @param {{ publicUrl: string, bundledOry?: BundledOry|null }} ctx
 */
export function form(st, ctx) {
  const option = (/** @type {string} */ value, /** @type {string} */ name, /** @type {string} */ sub, on = true, badge = '') => html`<li><label class="${on ? '' : 'off'}"><input type="radio" name="idp-kind" data-kind="${value}" value="${value}" ${st.kind === value ? raw('checked') : ''} ${on ? '' : raw('disabled aria-describedby="na-' + value + '"')}>${name}${badge ? html` <span class="pill ok">${badge}</span>` : ''}<span class="sub" ${on ? '' : raw('id="na-' + value + '"')}>${sub}</span></label></li>`;
  const bundled = ctx.bundledOry || null;
  const origin = originOf(ctx.publicUrl);
  const redirectUri = `${origin}/enroll/callback`;
  const enrollClient = st.enrollClient.trim() || 'attest-enroll';
  const issuer = issuerOf(st);

  const kcGuidedSteps = html`<ol class="wiz-list">
    ${wizStep(st, 'kc-oidc-1', 1, 'Create the public OIDC client in Keycloak', html`
      <p class="wiz-note">In realm <code data-live="realm">${st.realm.trim() || '<your-realm>'}</code>, open <b>Clients → Create client</b> and set Type to <code>OpenID Connect</code>.</p>
      <div class="wiz-kv">
        <span>Client ID</span>
        <div>${field('', 'enrollClient', st.enrollClient, { placeholder: 'attest-enroll', autocomplete: 'off', spellcheck: 'false' })}</div>
      </div>
      <div class="wiz-kv"><span>Client ID value</span>${copyChip(enrollClient, 'client')}</div>
      <div class="wiz-flags" aria-label="Capability config">
        ${flagPill('Client authentication', false)}
        ${flagPill('Standard flow', true)}
        ${flagPill('Direct access grants', false)}
        ${flagPill('Implicit flow', false)}
      </div>
    `)}
    ${wizStep(st, 'kc-oidc-2', 2, 'Add redirect URI and web origin', html`
      <p class="wiz-note">Under <b>Access settings</b>, copy these exact values so sign-in returns here cleanly.</p>
      <div class="wiz-kv"><span>Valid redirect URIs</span>${copyChip(redirectUri)}</div>
      <div class="wiz-kv"><span>Web origins</span>${copyChip(origin)}</div>
    `)}
    ${wizStep(st, 'kc-oidc-3', 3, 'Enforce PKCE (S256)', html`
      <p class="wiz-note"><b>Keycloak 26.3+:</b> Open <b>Settings → Capability config</b>, enable <b>Require PKCE</b> if present, set <b>PKCE Method</b> to <code>S256</code>, and click <b>Save</b>.</p>
      <p class="wiz-note"><b>Keycloak 26.2 and earlier:</b> Open <b>Advanced → Advanced settings</b>, set <b>Proof Key for Code Exchange Code Challenge Method</b> to <code>S256</code>, and click <b>Save</b>.</p>
      <p class="wiz-note">Leave <b>Authorization Signed Response Algorithm</b> (and other signing algorithms like <code>RS256</code> / <code>HS256</code>) blank/default — setting <code>HS256</code> on a public client breaks sign-in redirects.</p>
    `)}
    ${wizStep(st, 'kc-oidc-4', 4, 'Create roles and assign yourself admin', html`
      <p class="wiz-note">Under <b>Realm roles → Create role</b>, add these three roles, then assign <code>${st.adminRole}</code> to your own account under <b>Users → Role mapping</b>.</p>
      <div class="wiz-kv"><span>Admin role</span>${copyChip(st.adminRole)}</div>
      <div class="wiz-kv"><span>Sensor role</span>${copyChip('attest-producer')}</div>
      <div class="wiz-kv"><span>Assistant role</span>${copyChip('attest-agent')}</div>
    `)}
  </ol>`;

  const kcServiceSteps = html`<ol class="wiz-list">
    ${wizStep(st, 'kc-svc-1', 1, 'Create a one-time OAuth2 service client', html`
      <p class="wiz-note">In Keycloak, open <b>Clients → Create client</b> (Type: <code>OpenID Connect</code>) for temporary provisioning over <code>client_credentials</code>.</p>
      <div class="wiz-kv"><span>Suggested Client ID</span>${copyChip('attest-provisioner')}</div>
      <div class="wiz-flags" aria-label="Capability config">
        ${flagPill('Client authentication', true)}
        ${flagPill('Service accounts roles', true)}
        ${flagPill('Standard flow', false)}
        ${flagPill('Direct access grants', false)}
      </div>
    `)}
    ${wizStep(st, 'kc-svc-2', 2, 'Grant realm-admin to its service account', html`
      <p class="wiz-note">Open the new client’s <b>Service accounts roles → Assign role → Filter by clients</b> and assign <code>realm-management</code> → <code>realm-admin</code>.</p>
    `)}
    ${wizStep(st, 'kc-svc-3', 3, 'Paste service client credentials (used once)', html`
      <p class="wiz-note">From the client’s <b>Credentials</b> tab. attest exchanges this once over OAuth2 <code>client_credentials</code> to create the PKCE client (${copyChip(enrollClient, 'client')}) and three roles, then discards the secret immediately.</p>
      <div class="fields-2">${field('Service client ID', 'clientId', st.clientId, { placeholder: 'attest-provisioner', autocomplete: 'off', spellcheck: 'false' })}${field('Client secret', 'clientSecret', st.clientSecret, { type: 'password', autocomplete: 'off' })}</div>
      <details class="more"><summary>More options</summary>
        <div class="fields-2">${field('Provisioner realm', 'adminRealm', st.adminRealm, { placeholder: 'Same as above', autocomplete: 'off', spellcheck: 'false', 'data-hint': 'If the service client lives in another realm' })}
        ${field('Sign-in client ID', 'enrollClient', st.enrollClient, { placeholder: 'attest-enroll', autocomplete: 'off', spellcheck: 'false', 'data-hint': 'Created with PKCE S256 if missing' })}</div>
      </details>
    `)}
    ${wizStep(st, 'kc-svc-4', 4, 'Assign yourself admin after connecting', html`
      <p class="wiz-note">After attest finishes, grant ${copyChip(st.adminRole)} to your own user in Keycloak. You can disable or delete the temporary provisioner client once connected.</p>
    `)}
  </ol>`;

  const kc = html`
    <div class="fields-2">${field('Keycloak address', 'url', st.url, { type: 'url', placeholder: 'https://keycloak.example.com', autocomplete: 'off', spellcheck: 'false', required: '' })}
    ${field('Realm', 'realm', st.realm, { placeholder: 'The realm your people are in', autocomplete: 'off', spellcheck: 'false', required: '' })}</div>
    <div class="wiz-issuer" aria-live="polite"><span class="kicker">OIDC discovery</span><code data-live="issuer">${issuer ? `${issuer}/.well-known/openid-configuration` : 'Enter Keycloak address and realm above'}</code></div>
    <ul class="choice tight" aria-label="Keycloak connection mode">
      <li><label><input type="radio" name="idp-auth" data-auth="oidc" ${st.auth === 'oidc' ? raw('checked') : ''}>Guided OIDC client · PKCE <span class="pill ok">Recommended</span><span class="sub">Walk through creating the public client in Keycloak — zero admin secrets shared</span></label></li>
      <li><label><input type="radio" name="idp-auth" data-auth="service" ${st.auth === 'service' ? raw('checked') : ''}>Automated OAuth2 service client<span class="sub">Use a one-time client_credentials client to create the PKCE client and roles</span></label></li>
    </ul>
    <div class="wiz">
      <div class="wiz-head">
        <h3>${st.auth === 'oidc' ? 'Keycloak PKCE client walkthrough' : 'OAuth2 service client walkthrough'}</h3>
        <span class="pill live">OIDC only</span>
      </div>
      ${st.auth === 'oidc' ? html`<p class="wiz-note mt-8">Guided mode verifies Keycloak’s OIDC discovery endpoint only — attest can’t inspect your client before first sign-in. Complete all 4 steps below before signing in.</p>${kcGuidedSteps}` : kcServiceSteps}
    </div>`;

  const hydraAdmin = st.hydraAdminUrl.trim().replace(/\/+$/, '') || 'http://ory-hydra-admin:4445';
  const hydraCmd = `hydra create oauth2-client --endpoint ${hydraAdmin} --id ${enrollClient} --name "attest enrollment" --token-endpoint-auth-method none --grant-type authorization_code --response-type code --scope "openid profile email" --redirect-uri ${redirectUri} --allowed-cors-origin ${origin}`;

  const oryGuidedSteps = html`<ol class="wiz-list">
    ${wizStep(st, 'ory-oidc-1', 1, 'Create the public OAuth2 client in Ory Hydra', html`
      <p class="wiz-note">Create a public Authorization Code client with PKCE (no client secret) using the Hydra CLI or Admin API.</p>
      <div class="wiz-kv">
        <span>Client ID</span>
        <div>${field('', 'enrollClient', st.enrollClient, { placeholder: 'attest-enroll', autocomplete: 'off', spellcheck: 'false' })}</div>
      </div>
      <div class="wiz-kv"><span>Client ID value</span>${copyChip(enrollClient, 'client')}</div>
      <div class="wiz-kv"><span>Redirect URI</span>${copyChip(redirectUri)}</div>
      <div class="wiz-kv"><span>CORS origin</span>${copyChip(origin)}</div>
      <div class="wiz-kv"><span>CLI snippet</span><span class="copy-chip"><code data-live="hydra-cmd" data-origin="${origin}">${hydraCmd}</code><button type="button" class="copy-btn" data-copy="${hydraCmd}" aria-label="Copy ${hydraCmd}">Copy</button></span></div>
    `)}
    ${wizStep(st, 'ory-oidc-2', 2, 'Grant admin group via Kratos metadata_public.groups', html`
      <p class="wiz-note">Assign <code>${st.adminRole}</code> (and optionally <code>attest-producer</code>, <code>attest-agent</code>) inside each identity’s admin-managed <code>metadata_public.groups</code> array in Ory Kratos — never in self-editable <code>traits</code>.</p>
      <div class="wiz-kv"><span>Admin group</span>${copyChip(st.adminRole)}</div>
    `)}
  </ol>`;

  const oryBundledPanel = bundled
    ? html`<div class="wiz">
      <div class="wiz-head"><h3>Bundled Ory detected</h3><span class="pill ok">Ready</span></div>
      <p class="wiz-note mt-8">attest manages OIDC client provisioning, sign-in, consent, and your first administrator account automatically — zero manual setup required.</p>
      <dl class="kv">
        <dt>Hydra issuer</dt><dd><code>${bundled.hydraPublicUrl}</code></dd>
        <dt>Hydra Admin</dt><dd><code>${bundled.hydraAdminUrl}</code></dd>
        ${bundled.kratosPublicUrl ? html`<dt>Kratos /auth UI</dt><dd><code>${bundled.kratosPublicUrl}</code></dd>` : ''}
        ${bundled.kratosAdminUrl ? html`<dt>Kratos Admin</dt><dd><code>${bundled.kratosAdminUrl}</code></dd>` : ''}
      </dl>
    </div>`
    : html`<div class="wiz">
      <div class="wiz-head"><h3>Bundled Ory is not enabled on this server</h3><span class="pill">Sidecars off</span></div>
      <p class="wiz-note mt-8">Deploy attest with <code>ory.bundled.enabled=true</code> to run Ory automatically inside this pod, or point to an existing Ory Hydra + Kratos instance now.</p>
      <div class="acts"><button class="btn primary" type="button" data-ory-switch-existing>Use existing Ory instance</button></div>
    </div>`;

  const oryExistingPanel = html`
    ${st.auth === 'service'
      ? html`<p class="wiz-note">attest provisions the public PKCE client (<code>${enrollClient}</code>) and enables the built-in <code>/auth</code> sign-in UI automatically over the Admin APIs.</p>
        <div class="fields-2">${field('Hydra public URL (issuer)', 'url', st.url, { type: 'url', placeholder: 'https://hydra.example.com', autocomplete: 'off', spellcheck: 'false', required: '' })}
        ${field('Hydra Admin API URL', 'hydraAdminUrl', st.hydraAdminUrl, { type: 'url', placeholder: 'http://ory-hydra-admin:4445', autocomplete: 'off', spellcheck: 'false', required: '' })}</div>
        <div class="fields-2">${field('Kratos Admin API URL', 'kratosAdminUrl', st.kratosAdminUrl, { type: 'url', placeholder: 'http://ory-kratos-admin:80', autocomplete: 'off', spellcheck: 'false', 'data-hint': 'Enables admin-group sync & first-admin setup' })}
        ${field('Kratos public URL', 'kratosPublicUrl', st.kratosPublicUrl, { type: 'url', placeholder: `${origin}/kratos`, autocomplete: 'off', spellcheck: 'false', 'data-hint': 'Enables built-in /auth UI; use same-origin /kratos for host-only cookies' })}</div>`
      : html`<div class="fields-2">${field('Hydra public URL (issuer)', 'url', st.url, { type: 'url', placeholder: 'https://hydra.example.com', autocomplete: 'off', spellcheck: 'false', required: '' })}
        ${field('Kratos Admin API URL (optional)', 'kratosAdminUrl', st.kratosAdminUrl, { type: 'url', placeholder: 'http://ory-kratos-admin:80', autocomplete: 'off', spellcheck: 'false' })}</div>`}
    <div class="wiz-issuer" aria-live="polite"><span class="kicker">OIDC discovery</span><code data-live="issuer">${issuer ? `${issuer}/.well-known/openid-configuration` : 'Enter Hydra public URL above'}</code></div>
    ${st.auth === 'oidc' ? html`<div class="wiz"><div class="wiz-head"><h3>Manual Ory Hydra PKCE client</h3><span class="pill live">OIDC only</span></div><p class="wiz-note mt-8">Manual mode verifies Hydra’s OIDC discovery endpoint only. Complete these steps before signing in.</p>${oryGuidedSteps}</div>` : ''}
    <details class="more"><summary>Advanced options</summary>
      <div class="fields-2">${field('Sign-in client ID', 'enrollClient', st.enrollClient, { placeholder: 'attest-enroll', autocomplete: 'off', spellcheck: 'false' })}
      ${field('Roles claim path', 'rolesClaim', st.rolesClaim, { placeholder: 'groups', autocomplete: 'off', spellcheck: 'false', 'data-hint': 'Defaults to groups; falls back to Kratos metadata_public.groups' })}</div>
      ${st.auth === 'service' ? field('One-time Hydra Admin bearer token (optional)', 'oryAdminToken', st.oryAdminToken, { type: 'password', autocomplete: 'off', 'data-hint': 'Only needed if Hydra Admin requires Bearer auth; discarded immediately' }) : ''}
      <label class="wiz-check mt-8"><input type="checkbox" data-ory-manual ${st.auth === 'oidc' ? raw('checked') : ''}><span>Manual Hydra client setup (skip Hydra Admin API)</span></label>
    </details>`;

  const ory = html`
    <ul class="choice tight" aria-label="Ory deployment mode">
      <li><label><input type="radio" name="ory-mode" data-ory-mode="bundled" ${st.oryMode === 'bundled' ? raw('checked') : ''}>Bundled Ory <span class="pill ok">Recommended</span><span class="sub">Zero-config Hydra + Kratos managed by attest</span></label></li>
      <li><label><input type="radio" name="ory-mode" data-ory-mode="existing" ${st.oryMode === 'existing' ? raw('checked') : ''}>Existing Ory instance<span class="sub">Connect your own Hydra + Kratos — OIDC is provisioned automatically</span></label></li>
    </ul>
    ${st.oryMode === 'bundled' ? oryBundledPanel : oryExistingPanel}`;

  const manual = html`
    <div class="wiz">
      <div class="wiz-head"><h3>Generic OIDC setup checklist</h3><span class="pill live">OIDC only</span></div>
      <ol class="wiz-list">
        ${wizStep(st, 'oidc-1', 1, 'Create a public PKCE (S256) client', html`
          <p class="wiz-note">Disable client secrets and implicit/password grants; enable Authorization Code flow with PKCE <code>S256</code>.</p>
          <div class="wiz-kv"><span>Redirect URI</span>${copyChip(redirectUri)}</div>
          <div class="wiz-kv"><span>Web origin</span>${copyChip(origin)}</div>
        `)}
        ${wizStep(st, 'oidc-2', 2, 'Assign the admin role to your account', html`
          <p class="wiz-note">Create these roles in your provider and grant <code>${st.adminRole}</code> to yourself.</p>
          <div class="wiz-kv"><span>Admin role</span>${copyChip(st.adminRole)}</div>
        `)}
      </ol>
    </div>
    <div class="fields-2 mt-12">
      ${field('Issuer address', 'issuer', st.issuer, { type: 'url', placeholder: 'https://idp.example.com/issuer', autocomplete: 'off', spellcheck: 'false' })}
      ${field('Sign-in client ID', 'oidcClient', st.oidcClient, { placeholder: 'attest-enroll', autocomplete: 'off', spellcheck: 'false' })}
    </div>`;

  return html`<fieldset class="bare" ${st.busy ? raw('disabled') : ''}>
    <legend class="sr">Identity provider</legend>
    <ul class="choice">
      ${option('ory', 'Ory', st.kind === 'ory' && st.url ? host(st.url) : 'Bundled or existing Hydra + Kratos', true, 'Recommended')}
      ${option('keycloak', 'Keycloak', st.kind === 'keycloak' && st.url ? host(st.url) : 'Step-by-step OIDC wizard')}
      ${option('oidc', 'Another OIDC provider', 'Manual issuer & PKCE client')}
      ${option('auth0', 'Auth0', 'Not yet available', false)}
    </ul>
    ${st.kind === 'keycloak' ? kc : st.kind === 'ory' ? ory : manual}
  </fieldset>
  ${st.error ? problem(st.error) : ''}
  ${st.changes.length ? changesView(st.changes, st.adminRole, st.error ? 'Done before it stopped' : 'What attest did') : ''}`;
}

/**
 * Handles wizard copy buttons and step checkboxes.
 * Returns true if the form needs to redraw.
 * @param {FormState} st @param {Event} e
 */
export function click(st, e) {
  const t = /** @type {Element} */ (e.target);
  const copyBtn = /** @type {HTMLButtonElement|null} */ (t.closest('[data-copy]'));
  if (copyBtn) {
    const val = copyBtn.dataset.copy || '';
    const prev = copyBtn.textContent;
    const flash = (/** @type {string} */ label, /** @type {string} */ cls) => {
      copyBtn.textContent = label;
      copyBtn.classList.add(cls);
      setTimeout(() => { copyBtn.textContent = prev; copyBtn.classList.remove(cls); }, 1600);
    };
    const fallbackSelect = () => {
      const code = copyBtn.closest('.copy-chip')?.querySelector('code');
      if (code && window.getSelection) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const sel = window.getSelection();
        sel?.removeAllRanges();
        sel?.addRange(range);
      }
      flash('Press ⌘/Ctrl+C', 'copied-warn');
    };
    if (!navigator.clipboard?.writeText) {
      fallbackSelect();
      return false;
    }
    navigator.clipboard.writeText(val).then(() => flash('Copied', 'copied'), fallbackSelect);
    return false;
  }
  if (t.closest('[data-ory-switch-existing]')) {
    st.oryMode = 'existing';
    st.auth = 'service';
    st.error = '';
    return true;
  }
  const chk = /** @type {HTMLInputElement|null} */ (t.closest('[data-wiz-step]'));
  if (chk && chk.dataset.wizStep) {
    st.checkedSteps[chk.dataset.wizStep] = chk.checked;
    chk.closest('.wiz-step')?.classList.toggle('done', chk.checked);
    return false;
  }
  return false;
}

/**
 * Reads one input into the form state and refreshes live preview tokens without
 * stealing focus. Returns true when the form must redraw (mode switch).
 * @param {FormState} st @param {Event} e @param {BundledOry|null} [bundledOry]
 */
export function input(st, e, bundledOry = null) {
  const t = /** @type {HTMLInputElement} */ (e.target);
  if (t.dataset.kind) {
    st.kind = /** @type {any} */ (t.dataset.kind);
    if (st.kind === 'ory') st.auth = st.oryMode === 'bundled' ? 'service' : st.auth;
    if (st.kind === 'keycloak' && st.auth !== 'oidc' && !st.clientId) st.auth = 'oidc';
    if (st.kind !== 'keycloak') st.clientSecret = '';
    if (st.kind !== 'ory') st.oryAdminToken = '';
    st.error = '';
    return true;
  }
  if (t.dataset.oryMode) {
    st.oryMode = /** @type {any} */ (t.dataset.oryMode);
    st.auth = 'service';
    st.oryAdminToken = '';
    if (st.oryMode === 'bundled' && bundledOry) {
      const norm = (/** @type {string|undefined} */ s) => (s || '').trim().replace(/\/+$/, '');
      st.url = norm(bundledOry.hydraPublicUrl);
      st.hydraAdminUrl = norm(bundledOry.hydraAdminUrl);
      st.kratosPublicUrl = norm(bundledOry.kratosPublicUrl);
      st.kratosAdminUrl = norm(bundledOry.kratosAdminUrl);
    }
    st.error = '';
    return true;
  }
  if ('oryManual' in t.dataset) {
    st.auth = t.checked ? 'oidc' : 'service';
    if (st.auth !== 'service') st.oryAdminToken = '';
    st.error = '';
    return true;
  }
  if (t.dataset.auth) {
    st.auth = /** @type {any} */ (t.dataset.auth);
    if (st.auth !== 'service') { st.clientSecret = ''; st.oryAdminToken = ''; }
    st.error = '';
    return true;
  }
  const key = t.dataset.f;
  if (key && key in st) { /** @type {any} */ (st)[key] = t.value; }

  const scope = t.closest('form') || document;
  const issuerEl = scope.querySelector('[data-live="issuer"]');
  if (issuerEl) {
    const iss = issuerOf(st);
    issuerEl.textContent = iss
      ? `${iss}/.well-known/openid-configuration`
      : st.kind === 'ory' ? 'Enter Hydra public URL above' : 'Enter Keycloak address and realm above';
  }
  const realmEl = scope.querySelector('[data-live="realm"]');
  if (realmEl) realmEl.textContent = st.realm.trim() || '<your-realm>';
  if (key === 'enrollClient') {
    const val = st.enrollClient.trim() || 'attest-enroll';
    const clientEl = scope.querySelector('[data-live="client"]');
    if (clientEl) {
      clientEl.textContent = val;
      const btn = clientEl.closest('.copy-chip')?.querySelector('[data-copy]');
      if (btn) {
        btn.setAttribute('data-copy', val);
        btn.setAttribute('aria-label', `Copy ${val}`);
      }
    }
  }
  if (st.kind === 'ory' && (key === 'enrollClient' || key === 'hydraAdminUrl')) {
    const cmdEl = scope.querySelector('[data-live="hydra-cmd"]');
    if (cmdEl) {
      const origin = originOf(cmdEl.getAttribute('data-origin') || scope.ownerDocument?.location?.origin || '');
      const val = st.enrollClient.trim() || 'attest-enroll';
      const ep = st.hydraAdminUrl.trim().replace(/\/+$/, '') || 'http://ory-hydra-admin:4445';
      const cmd = `hydra create oauth2-client --endpoint ${ep} --id ${val} --name "attest enrollment" --token-endpoint-auth-method none --grant-type authorization_code --response-type code --scope "openid profile email" --redirect-uri ${origin}/enroll/callback --allowed-cors-origin ${origin}`;
      cmdEl.textContent = cmd;
      const btn = cmdEl.closest('.copy-chip')?.querySelector('[data-copy]');
      if (btn) {
        btn.setAttribute('data-copy', cmd);
        btn.setAttribute('aria-label', `Copy ${cmd}`);
      }
    }
  }
  return false;
}

/** The issuer this form would connect, where it can tell. @param {FormState} st */
export function issuerOf(st) {
  if (st.kind === 'oidc') return st.issuer.trim().replace(/\/+$/, '');
  if (st.kind === 'ory') return st.url.trim().replace(/\/+$/, '');
  if (!st.url.trim() || !st.realm.trim()) return '';
  return `${st.url.trim().replace(/\/+$/, '')}/realms/${encodeURIComponent(st.realm.trim())}`;
}

/** What is missing before connecting, in words. @param {FormState} st @param {BundledOry|null} [bundledOry] */
export function missing(st, bundledOry = null) {
  if (st.kind === 'oidc') {
    if (!/^https?:\/\/[^/]/.test(st.issuer.trim())) return 'Enter the issuer address, starting with https://.';
    return '';
  }
  if (st.kind === 'ory') {
    if (st.oryMode === 'bundled' && !bundledOry) {
      return 'Bundled Ory is not enabled on this deployment. Switch to “Existing Ory instance” to enter your Hydra and Kratos URLs.';
    }
    if (!/^https?:\/\/[^/]/.test(st.url.trim())) return 'Enter Ory Hydra’s public URL, starting with https://.';
    if (st.kratosAdminUrl.trim() && !/^https?:\/\/[^/]/.test(st.kratosAdminUrl.trim())) return 'Kratos Admin API URL must start with http:// or https://.';
    if (st.auth === 'service' && st.kratosPublicUrl.trim() && !/^https?:\/\/[^/]/.test(st.kratosPublicUrl.trim())) return 'Kratos public URL must start with http:// or https://.';
    if (st.auth === 'service' && !/^https?:\/\/[^/]/.test(st.hydraAdminUrl.trim())) return 'Enter the Hydra Admin API URL, or enable manual setup under Advanced options.';
    return '';
  }
  if (!/^https?:\/\/[^/]/.test(st.url.trim())) return 'Enter Keycloak’s address, starting with https://.';
  if (!st.realm.trim()) return 'Enter the realm your people are in.';
  if (st.auth === 'service' && (!st.clientId.trim() || !st.clientSecret)) {
    return 'Enter the OAuth2 service client’s ID and secret, or switch to Guided OIDC client.';
  }
  return '';
}

/**
 * Connects over OIDC. In automated mode, one-time credentials are cleared
 * from memory immediately after the provisioning call.
 * @param {FormState} st
 * @returns {Promise<any>} the connected provider view
 */
export async function connect(st) {
  const body = st.kind === 'oidc'
    ? { kind: 'oidc', issuer: st.issuer.trim(), clientId: st.oidcClient.trim() || undefined }
    : st.kind === 'ory'
      ? {
        kind: 'ory',
        url: st.url.trim().replace(/\/+$/, ''),
        clientId: st.enrollClient.trim() || undefined,
        adminUrl: st.auth === 'service' ? st.hydraAdminUrl.trim().replace(/\/+$/, '') || undefined : undefined,
        kratosAdminUrl: st.kratosAdminUrl.trim().replace(/\/+$/, '') || undefined,
        kratosPublicUrl: st.auth === 'service' ? st.kratosPublicUrl.trim().replace(/\/+$/, '') || undefined : undefined,
        rolesClaim: st.rolesClaim.trim() || undefined,
        credential: st.auth === 'service' && st.oryAdminToken ? { token: st.oryAdminToken } : {},
      }
      : st.auth === 'oidc'
        ? {
          kind: 'keycloak',
          url: st.url.trim().replace(/\/+$/, ''),
          realm: st.realm.trim(),
          clientId: st.enrollClient.trim() || undefined,
        }
        : {
          kind: 'keycloak',
          url: st.url.trim().replace(/\/+$/, ''),
          realm: st.realm.trim(),
          adminRealm: st.adminRealm.trim() || undefined,
          clientId: st.enrollClient.trim() || undefined,
          credential: { clientId: st.clientId.trim(), clientSecret: st.clientSecret },
        };
  st.busy = true; st.error = ''; st.changes = [];
  try {
    const res = await post('/v1/settings/provider', body);
    st.changes = res.changes || [];
    st.adminRole = res.provider?.roles?.admin || st.adminRole;
    st.done = true;
    return res.provider;
  } catch (e) {
    st.error = connectError(e, st);
    st.changes = (e instanceof ApiError && e.body?.changes) || [];
    throw e;
  } finally {
    // Discard one-time credentials whether provisioning succeeded or failed.
    st.clientSecret = '';
    st.oryAdminToken = '';
    st.busy = false;
  }
}

/** @param {unknown} e @param {FormState} st */
function connectError(e, st) {
  if (!(e instanceof ApiError) || !e.body?.error) return plain(e);
  const msg = String(e.body.error).replace(/^invalid request: /, '');
  const where = (st.kind === 'keycloak' || st.kind === 'ory') ? host(st.url) : host(st.issuer);
  if (e.status === 501) return 'attest can’t connect this provider automatically yet. Choose “Another OIDC provider” and follow the checklist.';
  if (/username\/password grants are not supported/.test(msg)) return 'Password sign-in is disabled. Use Guided OIDC client (recommended) or an automated admin connection.';
  if (/ory hydra admin refused/.test(msg)) {
    const why = /\(\d+: (.*)\)/.exec(msg)?.[1];
    return `Ory Hydra Admin refused the request${why ? ` (${why})` : ''}. Check the Admin API URL and bearer token.`;
  }
  if (/ory kratos admin/.test(msg)) {
    return sentence(msg.replace(/ory kratos admin/i, 'Ory Kratos Admin API'));
  }
  if (/refused the admin credential/.test(msg)) {
    const why = /\(\d+: (.*)\)/.exec(msg)?.[1];
    return `Keycloak didn’t accept that service client ID and secret${why ? ` (${why})` : ''}. Verify client_credentials is enabled and the client is in the right realm.`;
  }
  if (/^discovery at .*: (status 404|not an OIDC)/.test(msg)) {
    const what = st.kind === 'keycloak' ? 'a Keycloak realm' : st.kind === 'ory' ? 'an Ory Hydra issuer' : 'an identity provider';
    return `${where} answered, but not as ${what}. Check the address${st.kind === 'keycloak' ? ' and the realm name' : ''}.`;
  }
  if (/^discovery at |unreachable/.test(msg)) return `attest couldn’t reach ${where}. Check the address, and that attest’s server can reach it.`;
  if (/may not .* realm-admin/.test(msg)) return 'That service client may not change this realm. Assign realm-management → realm-admin under Service accounts roles.';
  if (/answered with a redirect/.test(msg)) return `${where} answered with a redirect, which attest doesn’t follow. Check the address (usually https://).`;
  if (/public URL must be set/.test(msg)) return 'Set attest’s public address first.';
  if (/already exists and is confidential/.test(msg)) return 'A client with that name already exists and is confidential. Choose another Sign-in client ID (or make it a public client).';
  return sentence(msg);
}

/**
 * What connecting did at the provider, one line each.
 * @param {Change[]} changes @param {string} adminRole @param {string} title
 */
export function changesView(changes, adminRole, title) {
  const line = (/** @type {Change} */ c) => {
    /** @type {[import('../lib/ui.js').Kind, string]} */
    let out;
    if (c.object === 'role') out = ['ok', c.action === 'created' ? `Created the role ${c.name}` : `The role ${c.name} was already there`];
    else if (c.object === 'client') {
      out = ['ok', c.action === 'created' ? `Created the sign-in client ${c.name}`
        : c.action === 'updated' ? `Updated the sign-in client ${c.name}: ${(c.note || '').replace(/redirect URI/g, 'return address')}`
          : `The sign-in client ${c.name} was already set up`];
    } else if (c.object === 'directory') {
      out = ['ok', `Verified Ory Kratos Admin API at ${c.name}${c.note ? ` (${c.note.replace(/^verified Ory Kratos Admin API\s*/, '')})` : ''}`];
    } else if (c.object === 'auth-ui') {
      out = ['ok', `Enabled built-in /auth sign-in UI backed by ${c.name}`];
    } else if (c.object === 'role grant') {
      out = c.action === 'created' ? ['ok', `Gave ${c.name} to your account`]
        : c.action === 'found' ? ['ok', `Your account already has ${c.name}`]
          : ['warn', grantSkipped(c, adminRole)];
    } else out = ['ok', `${c.object} ${c.name}: ${c.action}`];
    return html`<li>${mark(out[0])}<span>${out[1]}</span></li>`;
  };
  return html`<div class="sec first"><h3>${title}</h3><ul class="lines">${changes.map(line)}</ul></div>`;
}

/** @param {Change} c @param {string} role */
function grantSkipped(c, role) {
  const note = c.note || '';
  if (/^ory:/i.test(note)) return `Next step: add ${role} to your own identity’s metadata_public.groups in Ory Kratos (or your Hydra consent groups claim).`;
  if (/service client/.test(note)) return `Next step: assign ${role} to your own account in Keycloak (service clients have no user account).`;
  return `Assign ${role} to your own account in your identity provider.`;
}

/** Whether connecting automatically assigned an administrator. @param {Change[]} changes */
export function adminGranted(changes) {
  return changes.some((c) => c.object === 'role grant' && (c.action === 'created' || c.action === 'found'));
}
