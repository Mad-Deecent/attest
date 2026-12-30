// First run: the setup code from the log, the public address, the identity
// provider, finish. One page that only fetches until the end, so a change of
// address mid-way never strands the setup session on another host.

import { html, raw, put, host } from '../lib/html.js';
import { get, post, put as putJSON, setCSRF, plain, ApiError } from '../lib/api.js';
import { problem, announce } from '../lib/ui.js';
import * as pf from './provider-form.js';

const KEY_CSRF = 'attest.setup.csrf';
const KEY_CHANGES = 'attest.setup.changes';

/**
 * @typedef {{ step: number, code: string, address: string, busy: boolean, error: string, settings: any,
 *   form: pf.FormState, reconnect: boolean, finished: boolean,
 *   adminStatus: any, adminLoading: boolean, adminCheckedFor: string, adminStatusFor: string, adminSeq: number,
 *   adminForm: { email: string, firstName: string, lastName: string, password: string, confirm: string, busy: boolean, error: string, createdEmail: string } }} SetupState
 */

const blankAdminForm = () => ({ email: '', firstName: '', lastName: '', password: '', confirm: '', busy: false, error: '', createdEmail: '' });

const store = {
  get: (/** @type {string} */ k) => { try { return sessionStorage.getItem(k) || ''; } catch { return ''; } },
  set: (/** @type {string} */ k, /** @type {string} */ v) => { try { sessionStorage.setItem(k, v); } catch { /* private mode */ } },
  clear: () => { try { sessionStorage.removeItem(KEY_CSRF); sessionStorage.removeItem(KEY_CHANGES); } catch { /* private mode */ } },
};

/** @param {HTMLElement} app */
export async function setupFlow(app) {
  /** @type {SetupState} */
  const s = {
    step: 1, code: '', address: '', busy: false, error: '', settings: null,
    form: pf.blank(null), reconnect: false, finished: false,
    adminStatus: null, adminLoading: false, adminCheckedFor: '', adminStatusFor: '', adminSeq: 0,
    adminForm: blankAdminForm(),
  };
  document.title = 'Set up · attest';

  // A reload keeps the session: the cookie survives and the token is kept
  // for this tab only.
  const csrf = store.get(KEY_CSRF);
  if (csrf) {
    setCSRF(csrf);
    try {
      await load(s);
      s.form = pf.blank(null, s.settings?.bundledOry || null);
      s.step = !s.settings.publicUrl ? 2 : !s.settings.provider ? 3 : 4;
      try { s.form.changes = JSON.parse(store.get(KEY_CHANGES) || '[]'); } catch { s.form.changes = []; }
    } catch {
      store.clear();
      setCSRF('');
    }
  }

  const draw = (focus = true) => {
    put(app, view(s));
    if (s.step === 3 || s.step === 4) maybeLoadAdminStatus(s, () => draw(false));
    if (focus) /** @type {HTMLElement|null} */ (app.querySelector('h1'))?.focus({ preventScroll: true });
    if (focus && s.step === 1) /** @type {HTMLElement|null} */ (app.querySelector('[data-f="code"]'))?.focus();
  };

  app.oninput = (e) => {
    const t = /** @type {HTMLInputElement} */ (e.target);
    if (t.dataset.f === 'code') { s.code = t.value; return; }
    if (t.dataset.f === 'address') {
      s.address = t.value;
      const out = app.querySelector('#address-effects');
      if (out) put(out, addressEffects(s.address));
      return;
    }
    if (t.dataset.af && t.dataset.af in s.adminForm) {
      /** @type {any} */ (s.adminForm)[t.dataset.af] = t.value;
      return;
    }
    if (pf.input(s.form, e, s.settings?.bundledOry || null)) {
      if (t.dataset.oryMode || t.dataset.kind) { resetAdminStatus(s); s.error = ''; }
      draw(false);
      const sel = t.dataset.kind ? `[data-kind="${t.dataset.kind}"]`
        : t.dataset.oryMode ? `[data-ory-mode="${t.dataset.oryMode}"]`
          : 'oryManual' in t.dataset ? '[data-ory-manual]'
            : `[data-auth="${t.dataset.auth}"]`;
      /** @type {HTMLElement|null} */ (app.querySelector(sel))?.focus();
    }
  };
  app.onchange = app.oninput;

  app.onclick = async (e) => {
    const t = /** @type {Element} */ (e.target);
    if (pf.click(s.form, e)) { draw(false); return; }
    if (t.closest('[data-back]')) { s.error = ''; s.step = Math.max(2, s.step - 1); draw(); return; }
    if (t.closest('[data-reconnect]')) { s.reconnect = true; s.form = pf.blank(s.settings.provider, s.settings?.bundledOry || null); draw(false); app.querySelector('input')?.focus(); return; }
    if (t.closest('[data-next]')) { s.error = ''; s.step += 1; s.reconnect = false; resetAdminStatus(s); draw(); return; }
    if (t.closest('[data-create-admin]')) { await createFirstAdmin(s, draw); return; }
    if (t.closest('[data-retry-admin-status]')) { resetAdminStatus(s); draw(false); return; }
  };

  app.onsubmit = async (e) => {
    e.preventDefault();
    if (s.busy || s.form.busy) return;
    const step = Number(/** @type {HTMLFormElement} */ (e.target).dataset.step);
    s.error = '';
    try {
      if (step === 1) await openSession(s);
      else if (step === 2) await saveAddress(s);
      else if (step === 3) {
        if (isBundledReady(s)) {
          if (await finishBundled(s, draw)) return;
        } else {
          await connect(s, draw);
        }
      }
      else if (step === 4) await finish(s);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && step > 1) {
        // The 30-minute session lapsed. Asking for status makes attest
        // print a fresh code.
        store.clear(); setCSRF('');
        try { await get('/v1/setup/status'); } catch { /* shown below either way */ }
        s.step = 1;
        s.error = 'Your setup session ended after 30 minutes. attest has printed a new code in its log: enter it to carry on where you left off.';
      } else if (err instanceof ApiError && err.status === 410) {
        location.assign('/console/');
        return;
      } else if (step !== 3) {
        s.error = step === 1 && err instanceof ApiError && err.status === 401
          ? 'That code didn’t work. Use the most recent code in attest’s log, exactly as printed. Each code works once.'
          : plain(err);
      }
    }
    s.busy = false;
    draw(step !== 3 || s.step !== 3 || s.error !== '');
    if (s.step === 3 && !s.error) announce(s.form.error || 'Connected.');
  };
  draw();
}

/** @param {SetupState} s */
async function load(s) {
  s.settings = await get('/v1/settings');
  s.address = s.settings.publicUrl || location.origin;
}

/** @param {SetupState} s */
async function openSession(s) {
  if (!s.code.trim()) { s.error = 'Enter the setup code from attest’s log.'; return; }
  s.busy = true;
  const res = await post('/v1/setup/session', { code: s.code.trim() });
  setCSRF(res.csrf);
  store.set(KEY_CSRF, res.csrf);
  await load(s);
  s.form = pf.blank(null, s.settings?.bundledOry || null);
  s.step = 2;
}

/** @param {SetupState} s */
async function saveAddress(s) {
  s.busy = true;
  try {
    const res = await putJSON('/v1/settings/public-url', { publicUrl: s.address.trim() });
    s.settings.publicUrl = res.publicUrl;
    s.step = 3;
  } catch (e) {
    if (e instanceof ApiError && e.status === 400) {
      s.error = 'That isn’t an address attest can use. It looks like https://attest.example.com: no path, no query.';
      return;
    }
    throw e;
  }
}

const normURL = (/** @type {string|undefined} */ u) => (u || '').trim().replace(/\/+$/, '');

/** @param {SetupState} s */
function isBundledReady(s) {
  return s.form.kind === 'ory' && s.form.oryMode === 'bundled' && !!s.settings?.bundledOry;
}

/** @param {SetupState} s */
function providerIsBundled(s) {
  const p = s.settings?.provider;
  const b = s.settings?.bundledOry;
  return !!(p && b && p.kind === 'ory' &&
    normURL(p.issuer) === normURL(b.hydraPublicUrl) &&
    normURL(p.hydraAdminUrl) === normURL(b.hydraAdminUrl) &&
    normURL(p.kratosAdminUrl) === normURL(b.kratosAdminUrl) &&
    normURL(p.kratosPublicUrl) === normURL(b.kratosPublicUrl));
}

/** @param {SetupState} s */
function resetAdminStatus(s) {
  s.adminSeq += 1;
  s.adminLoading = false;
  s.adminCheckedFor = '';
  s.adminStatusFor = '';
  s.adminStatus = null;
}

/** @param {SetupState} s */
function adminStatusTarget(s) {
  const bundled = isBundledReady(s);
  const kratosURL = bundled
    ? s.settings?.bundledOry?.kratosAdminUrl || ''
    : s.settings?.provider?.kind === 'ory' && s.settings?.provider?.kratosAdminUrl
      ? s.settings.provider.kratosAdminUrl
      : '';
  if (!kratosURL) return null;
  const src = bundled ? 'bundled' : 'provider';
  return { bundled, kratosURL, key: `${src}|${kratosURL}` };
}

/** @param {SetupState} s */
function matchingAdminStatus(s) {
  const tgt = adminStatusTarget(s);
  if (!tgt || s.adminLoading || s.adminStatusFor !== tgt.key) return null;
  return s.adminStatus;
}

/** @param {SetupState} s @param {() => void} redraw */
async function maybeLoadAdminStatus(s, redraw) {
  const tgt = adminStatusTarget(s);
  if (!tgt || s.adminLoading || s.adminCheckedFor === tgt.key) return;
  const seq = ++s.adminSeq;
  s.adminCheckedFor = tgt.key;
  s.adminStatusFor = '';
  s.adminStatus = null;
  s.adminLoading = true;
  let result;
  try {
    result = await get(tgt.bundled ? '/v1/settings/ory/admin-status?source=bundled' : '/v1/settings/ory/admin-status');
  } catch (e) {
    result = { supported: false, error: plain(e) };
  }
  if (seq !== s.adminSeq) return;
  s.adminStatus = result;
  s.adminStatusFor = tgt.key;
  s.adminLoading = false;
  redraw();
}

/** @param {SetupState} s @param {(focus?: boolean) => void} draw */
async function finishBundled(s, draw) {
  const st = matchingAdminStatus(s);
  if (!st?.supported) {
    s.error = st?.error || 'Built-in administrator status could not be verified yet. Please retry in a moment.';
    return false;
  }
  const af = s.adminForm;
  const needsAdmin = st.adminCount === 0;
  if (needsAdmin) {
    const email = af.email.trim();
    if (!email || !email.includes('@')) { s.error = 'Enter a valid email address for your administrator account.'; return false; }
    if (af.password.length < 12 || af.password.length > 128) { s.error = 'Password must be between 12 and 128 characters.'; return false; }
    if (af.password !== af.confirm) { s.error = 'Passwords do not match.'; return false; }
  }
  s.busy = true;
  s.form.busy = true;
  draw(false);
  try {
    if (!providerIsBundled(s)) {
      s.settings.provider = await pf.connect(s.form);
      store.set(KEY_CHANGES, JSON.stringify(s.form.changes));
    }
    if (needsAdmin) {
      await post('/v1/settings/ory/bootstrap-admin', {
        email: af.email.trim(),
        password: af.password,
        firstName: af.firstName.trim() || undefined,
        lastName: af.lastName.trim() || undefined,
      });
      s.adminStatus = { ...s.adminStatus, adminCount: 1 };
    }
    await post('/v1/setup/complete');
    store.clear();
    setCSRF('');
    location.assign('/console/login?return=%2Fconsole%2Fpolicy');
    return true;
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 410)) throw e;
    s.error = s.form.error || plain(e);
    s.form.error = '';
    return false;
  } finally {
    af.password = '';
    af.confirm = '';
    s.form.busy = false;
    s.busy = false;
  }
}

/** @param {SetupState} s @param {(focus?: boolean) => void} draw */
async function createFirstAdmin(s, draw) {
  const af = s.adminForm;
  if (af.busy) return;
  af.error = '';
  const email = af.email.trim();
  if (!email || !email.includes('@')) { af.error = 'Enter a valid email address.'; draw(false); return; }
  if (af.password.length < 12 || af.password.length > 128) { af.error = 'Password must be between 12 and 128 characters.'; draw(false); return; }
  if (af.password !== af.confirm) { af.error = 'Passwords do not match.'; draw(false); return; }
  af.busy = true;
  draw(false);
  try {
    const res = await post('/v1/settings/ory/bootstrap-admin', {
      email,
      password: af.password,
      firstName: af.firstName.trim() || undefined,
      lastName: af.lastName.trim() || undefined,
    });
    af.createdEmail = res.email || email;
    af.email = '';
    af.firstName = '';
    af.lastName = '';
    s.adminStatus = await get('/v1/settings/ory/admin-status');
    const tgt = adminStatusTarget(s);
    s.adminStatusFor = tgt ? tgt.key : '';
    s.adminCheckedFor = tgt ? tgt.key : '';
    announce('Administrator account created.');
  } catch (e) {
    af.error = plain(e);
  } finally {
    af.password = '';
    af.confirm = '';
    af.busy = false;
  }
  draw(false);
}

/** @param {SetupState} s @param {(focus?: boolean) => void} draw */
async function connect(s, draw) {
  const missing = pf.missing(s.form, s.settings?.bundledOry || null);
  if (missing) { s.form.error = missing; return; }
  s.form.busy = true;
  draw(false);
  try {
    s.settings.provider = await pf.connect(s.form);
    s.reconnect = false;
    resetAdminStatus(s);
    store.set(KEY_CHANGES, JSON.stringify(s.form.changes));
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 410)) throw e;
  }
}

/** @param {SetupState} s */
async function finish(s) {
  s.busy = true;
  try {
    await post('/v1/setup/complete');
  } catch (e) {
    if (e instanceof ApiError && e.status === 503) {
      s.error = 'Your identity provider isn’t answering, so attest can’t finish yet. Check that it’s running and that attest can reach it, then try again.';
      return;
    }
    if (e instanceof ApiError && e.status === 409) {
      s.error = 'Set the address and connect an identity provider first.';
      return;
    }
    throw e;
  }
  store.clear();
  setCSRF('');
  s.finished = true;
}

/** @param {string} raw */
function addressEffects(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { return html``; }
  if (!/^https?:$/.test(u.protocol)) return html``;
  const lines = [];
  if (u.host !== location.host) {
    lines.push(html`<p class="consequence plain">You’re using attest at ${location.host} right now. Once setup is finished, sign-in and this console move to ${u.host}.</p>`);
  }
  if (u.protocol === 'http:' && !/^(localhost|127\.|\[::1\])/.test(u.hostname)) {
    lines.push(html`<p class="consequence">Without https, anyone on your network can read sign-in cookies on their way to attest. Use https if people reach attest over a network you don’t fully trust.</p>`);
  }
  return html`${lines}`;
}

/** @param {SetupState} s */
function view(s) {
  if (s.finished) {
    const role = s.form.adminRole;
    return html`<div class="flow"><div class="flow-in">
      <div class="brand"><b>attest</b><span>Set up</span></div><div class="flow-head"></div>
      <h1 tabindex="-1">Ready for sign-in</h1>
      <p class="lede">First-run setup is locked and the one-time setup code has been retired. Sign in through your identity provider using an account with the <code>${role}</code> role.</p>
      <div class="flow-foot"><span></span><a class="btn primary" href="/console/login?return=%2Fconsole%2Fpolicy" data-full>Sign in to console</a></div>
      <p class="after">People enroll at <a class="x" href="${(s.settings?.publicUrl || '') + '/enroll'}" data-full>${host(s.settings?.publicUrl || location.origin)}/enroll</a>.</p>
    </div></div>`;
  }
  const steps = html`<ol class="steps" aria-label="Step ${s.step} of 4">${[1, 2, 3, 4].map((i) => html`<li class="${i <= s.step ? 'on' : ''}"></li>`)}</ol>`;
  const head = html`<div class="brand"><b>attest</b><span>Set up · ${s.step} of 4</span></div>${steps}`;
  const err = s.error ? problem(s.error) : '';
  const foot = (/** @type {string} */ label, back = true, enabled = true) => html`<div class="flow-foot">${back ? html`<button class="btn quiet" type="button" data-back>Back</button>` : html`<span></span>`}<button class="btn primary" type="submit" ${s.busy ? raw('aria-busy="true"') : ''} ${enabled ? '' : raw('disabled')}>${label}</button></div>`;

  let body;
  if (s.step === 1) {
    body = html`<form data-step="1" novalidate>
      <h1 tabindex="-1">Enter your setup code</h1>
      <p class="lede">When attest started, it printed a one-time setup code in its log. Entering it here proves you run this server.</p>
      <label class="field">Setup code<input class="code" data-f="code" value="${s.code}" placeholder="ABCD-EFGH-JKMN-PQRS" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" ${s.error ? raw('aria-invalid="true"') : ''}><span class="hint">In the log, look for “One-time setup code”.</span></label>
      ${err}${foot('Continue', false)}</form>`;
  } else if (s.step === 2) {
    body = html`<form data-step="2" novalidate>
      <h1 tabindex="-1">Where will people reach attest?</h1>
      <p class="lede">People enroll at this address, and your identity provider sends them back to it after they sign in. Use the address they will type.</p>
      <label class="field">Public address<input data-f="address" type="url" value="${s.address}" autocomplete="off" spellcheck="false" ${s.error ? raw('aria-invalid="true"') : ''}></label>
      <div id="address-effects" aria-live="polite">${addressEffects(s.address)}</div>
      ${err}${foot('Continue')}</form>`;
  } else if (s.step === 3) {
    const p = s.settings.provider;
    const bundledReady = isBundledReady(s);
    const connected = p && !s.reconnect && !bundledReady;
    let extra = html``;
    let btnLabel = pf.submitLabel(s.form, s.settings.bundledOry || null);
    let disableSubmit = s.form.kind === 'ory' && s.form.oryMode === 'bundled' && !s.settings.bundledOry;
    if (bundledReady) {
      const bStatus = matchingAdminStatus(s);
      if (bStatus?.supported && bStatus.adminCount === 0) {
        const af = s.adminForm;
        const role = s.settings.provider?.roles?.admin || s.form.adminRole;
        extra = html`<div class="wiz mt-12">
          <div class="wiz-head"><h3>Create your administrator account</h3><span class="pill ok">First admin</span></div>
          <p class="wiz-note mt-8">You’ll use this account to sign in to the attest console with the <code>${role}</code> role. Passwords are stored directly by the built-in identity service.</p>
          <div class="fields-2 mt-8">
            <label class="field">Email<input data-af="email" type="email" value="${af.email}" placeholder="you@example.com" autocomplete="username" spellcheck="false" required></label>
            <label class="field">First name (optional)<input data-af="firstName" value="${af.firstName}" autocomplete="given-name"></label>
          </div>
          <div class="fields-2">
            <label class="field">Last name (optional)<input data-af="lastName" value="${af.lastName}" autocomplete="family-name"></label>
            <span></span>
          </div>
          <div class="fields-2">
            <label class="field">Password<input data-af="password" type="password" value="${af.password}" minlength="12" autocomplete="new-password" placeholder="At least 12 characters" required></label>
            <label class="field">Confirm password<input data-af="confirm" type="password" value="${af.confirm}" minlength="12" autocomplete="new-password" required></label>
          </div>
        </div>`;
        btnLabel = s.busy ? 'Finishing…' : 'Create admin & sign in';
      } else if (bStatus?.supported && bStatus.adminCount >= 1) {
        extra = html`<p class="consequence ok">Administrator account ready — sign in on the next screen.</p>`;
        btnLabel = s.busy ? 'Finishing…' : 'Finish setup & sign in';
      } else if (bStatus) {
        extra = html`<div class="consequence">${problem(bStatus.error || 'Built-in administrator status is unavailable right now.')}<div class="acts"><button class="btn" type="button" data-retry-admin-status>Retry check</button></div></div>`;
        btnLabel = 'Finish setup & sign in';
        disableSubmit = true;
      } else {
        extra = html`<p class="note">Checking built-in identity status…</p>`;
        btnLabel = 'Checking…';
        disableSubmit = true;
      }
    }
    body = html`<form data-step="3" novalidate>
      <h1 tabindex="-1">Connect your identity provider</h1>
      <p class="lede">Choose how people sign in to attest.</p>
      ${connected
        ? html`<dl class="kv"><dt>Connected to</dt><dd>${providerLabel(p)} at ${host(p.issuer)}</dd><dt>Sign-in client</dt><dd>${p.clientId ? html`<code>${p.clientId}</code>` : 'None'}</dd>${p.kratosAdminUrl ? html`<dt>Directory</dt><dd><code>${p.kratosAdminUrl}</code></dd>` : ''}</dl>
          ${s.form.changes.length ? pf.changesView(s.form.changes, s.form.adminRole, 'What attest did') : ''}
          <div class="flow-foot"><button class="btn quiet" type="button" data-back>Back</button><span class="btns"><button class="btn quiet" type="button" data-reconnect>Connect again</button><button class="btn primary" type="button" data-next>Continue</button></span></div>`
        : html`${pf.form(s.form, { publicUrl: s.settings.publicUrl, bundledOry: s.settings.bundledOry || null })}${extra}${err}
          <div class="flow-foot"><button class="btn quiet" type="button" data-back>Back</button><button class="btn primary" type="submit" ${(s.form.busy || s.busy) ? raw('aria-busy="true"') : ''} ${disableSubmit ? raw('disabled') : ''}>${btnLabel}</button></div>`}
      </form>`;
  } else {
    const p = s.settings.provider || {};
    const role = p.roles?.admin || s.form.adminRole;
    const realm = realmOf(p);
    const known = s.form.changes.length > 0;
    const granted = pf.adminGranted(s.form.changes);
    const oryAdmin = p.kind === 'ory' && p.kratosAdminUrl ? s.adminStatus : null;
    let who;
    let bootstrapPanel = html``;
    if (oryAdmin?.supported) {
      if (oryAdmin.adminCount >= 1) {
        who = html`<p class="consequence ok">Found ${oryAdmin.adminCount} administrator ${oryAdmin.adminCount === 1 ? 'account' : 'accounts'} with <code>${role}</code> in Ory Kratos${s.adminForm.createdEmail ? html` (including <b>${s.adminForm.createdEmail}</b>)` : ''} — ready to sign in.</p>`;
      } else {
        const af = s.adminForm;
        who = html`<p class="consequence"><b>No administrator exists in Ory Kratos yet.</b> Create your first <code>${role}</code> account below before activating SSO.</p>`;
        bootstrapPanel = html`<div class="wiz mt-12">
          <div class="wiz-head"><h3>Create your first administrator</h3><span class="pill ok">Ory Kratos</span></div>
          <p class="wiz-note mt-8">Created directly in Kratos with <code>${role}</code> in admin-managed <code>metadata_public.groups</code>. Passwords go straight to Kratos and are never stored by attest.</p>
          <div class="fields-2 mt-8">
            <label class="field">Email<input data-af="email" type="email" value="${af.email}" placeholder="you@example.com" autocomplete="username" spellcheck="false"></label>
            <label class="field">First name (optional)<input data-af="firstName" value="${af.firstName}" autocomplete="given-name"></label>
          </div>
          <div class="fields-2">
            <label class="field">Last name (optional)<input data-af="lastName" value="${af.lastName}" autocomplete="family-name"></label>
            <span></span>
          </div>
          <div class="fields-2">
            <label class="field">Password<input data-af="password" type="password" value="${af.password}" minlength="12" autocomplete="new-password" placeholder="At least 12 characters"></label>
            <label class="field">Confirm password<input data-af="confirm" type="password" value="${af.confirm}" minlength="12" autocomplete="new-password"></label>
          </div>
          ${af.error ? problem(af.error) : ''}
          <div class="acts"><button class="btn primary" type="button" data-create-admin ${af.busy ? raw('aria-busy="true" disabled') : ''}>${af.busy ? 'Creating…' : 'Create admin account'}</button></div>
        </div>`;
      }
    } else if (known && granted) {
      who = html`<p class="consequence ok">Your account already has <code>${role}</code> assigned and is ready to sign in.</p>`;
    } else if (known) {
      who = html`<p class="consequence"><b>Nobody can sign in to this console yet.</b> In ${providerLabel(p)}, assign <code>${role}</code> to your own account${realm ? html` in realm <b>${realm}</b>` : p.kind === 'ory' ? html` via <code>metadata_public.groups</code>` : ''} before activating SSO.</p>`;
    } else {
      who = html`<p class="consequence plain">Before continuing, confirm your own account${realm ? html` in realm <b>${realm}</b>` : p.kind === 'ory' ? html` in Ory Kratos <code>metadata_public.groups</code>` : ''} has the <code>${role}</code> role assigned so you can sign in on the next screen.</p>`;
    }
    body = html`${bootstrapPanel}<form data-step="4" novalidate>
      <h1 tabindex="-1">Review &amp; activate</h1>
      <p class="lede">Confirm your settings below. Activating SSO invalidates the one-time setup code printed in your logs and switches this console to sign-in through your identity provider.</p>
      <dl class="kv"><dt>Public address</dt><dd>${s.settings.publicUrl}</dd>
        <dt>Identity provider</dt><dd>${providerLabel(p)} at ${host(p.issuer || '')}${realm ? html`, realm ${realm}` : ''}</dd>
        ${p.kratosAdminUrl ? html`<dt>Directory</dt><dd><code>${p.kratosAdminUrl}</code></dd>` : ''}
        ${p.authUiEnabled ? html`<dt>Built-in login UI</dt><dd><code>${p.kratosPublicUrl}</code></dd>` : ''}
        <dt>Sign-in client</dt><dd>${p.clientId ? html`<code>${p.clientId}</code>` : 'None'}</dd>
        <dt>Admin role required</dt><dd><code>${role}</code></dd></dl>
      ${who}
      <p class="note">Recovery: if you ever lose admin access or need to reconfigure your provider, start attest once with <code>-reset-setup</code> to reopen this wizard with a fresh one-time code.</p>
      ${err}${foot('Activate SSO & finish')}</form>`;
  }
  return html`<div class="flow"><div class="flow-in">${head}${body}</div></div>`;
}

/** @param {any} p */
function providerLabel(p) {
  if (p?.kind === 'keycloak') return 'Keycloak';
  if (p?.kind === 'ory') return 'Ory';
  return 'Identity provider';
}

/** The realm a Keycloak issuer names. @param {any} p */
function realmOf(p) {
  if (p?.kind !== 'keycloak') return '';
  const m = /\/realms\/([^/]+)\/?$/.exec(p.issuer || '');
  return m ? decodeURIComponent(m[1]) : '';
}

