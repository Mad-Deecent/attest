import https from 'node:https';
import { test, expect } from '@playwright/test';

function postSelfSignedControl(urlStr) {
  return new Promise((resolve, reject) => {
    const req = https.request(urlStr, { method: 'POST', rejectUnauthorized: false }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode || 0));
    });
    req.on('error', reject);
    req.end();
  });
}

const SETUP_CODE = process.env.ATTEST_SETUP_CODE || '';
const BASE_URL = process.env.ATTEST_UAT_URL || 'http://127.0.0.1:18420';
const PROTECT_HOST = process.env.PROTECT_UAT_HOST || '';
const PROTECT_KEY = process.env.PROTECT_UAT_KEY || '';
const ADMIN_EMAIL = 'admin@example.com';
const ADMIN_PASSWORD = 'correct-horse-battery-staple-99';

test('bundled Ory one-click setup, first sign-in, sign-out, and repeat sign-in without consent or CSP errors', async ({ page }) => {
  if (!SETUP_CODE) {
    throw new Error('ATTEST_SETUP_CODE must be set (run via ./e2e/run-bundled-ory-uat.sh)');
  }

  /** @type {Array<{blockedURI: string, violatedDirective: string, effectiveDirective: string, sourceFile: string, documentURI: string}>} */
  const cspViolations = [];
  await page.exposeFunction('__recordCspViolation', (v) => cspViolations.push(v));
  await page.addInitScript(() => {
    window.addEventListener('securitypolicyviolation', (e) => {
      // @ts-ignore
      window.__recordCspViolation({
        blockedURI: e.blockedURI,
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        sourceFile: e.sourceFile,
        documentURI: e.documentURI,
      });
    });
  });

  /** @type {string[]} */
  const pageErrors = [];
  /** @type {string[]} */
  const consoleErrors = [];
  /** @type {string[]} */
  const consentScreens = [];

  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('response', (res) => {
    const url = res.url();
    if (url.includes('/auth/consent') && res.status() === 200) {
      consentScreens.push(`${res.status()} ${url}`);
    }
  });

  // 1. First run lands on setup wizard.
  await page.goto('/');
  await expect(page).toHaveURL(/\/console\/setup$/);
  await expect(page.getByRole('heading', { name: 'Enter your setup code' })).toBeVisible();

  await page.locator('[data-f="code"]').fill(SETUP_CODE);
  await page.getByRole('button', { name: 'Continue' }).click();

  // 2. Confirm public address.
  await expect(page.getByRole('heading', { name: 'Where will people reach attest?' })).toBeVisible();
  await page.locator('[data-f="address"]').fill(BASE_URL);
  await page.getByRole('button', { name: 'Continue' }).click();

  // 3. Bundled Ory is selected by default with clean UX (no raw loopback/metadata copy).
  await expect(page.getByRole('heading', { name: 'Connect your identity provider' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Built-in identity ready' })).toBeVisible();
  const bodyText = await page.locator('body').innerText();
  expect(bodyText).not.toContain('127.0.0.1:4434');
  expect(bodyText).not.toContain('metadata_public.groups');

  await expect(page.getByRole('heading', { name: 'Create your administrator account' })).toBeVisible();
  await page.locator('[data-af="email"]').fill(ADMIN_EMAIL);
  await page.locator('[data-af="firstName"]').fill('Admin');
  await page.locator('[data-af="lastName"]').fill('Operator');
  await page.locator('[data-af="password"]').fill(ADMIN_PASSWORD);
  await page.locator('[data-af="confirm"]').fill(ADMIN_PASSWORD);

  // 4. One-click submit bootstraps admin, completes setup, and redirects to /auth/login.
  await page.getByRole('button', { name: 'Create admin & sign in' }).click();

  await expect(page).toHaveURL(/\/auth\/login\?flow=/);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();

  // 5. Sign in directly through Kratos; must land in Admin Console with zero consent prompt.
  await page.locator('input[name="identifier"]').fill(ADMIN_EMAIL);
  await page.locator('input[name="password"]').fill(ADMIN_PASSWORD);
  await page.locator('button[type="submit"]').click();

  await expect(page).toHaveURL(/\/console\/policy/);
  await expect(page.getByRole('heading', { name: 'Policy' })).toBeVisible();

  const sessionRes = await page.evaluate(async () => {
    const r = await fetch('/v1/console/session');
    return { status: r.status, body: await r.json() };
  });
  expect(sessionRes.status).toBe(200);
  expect(sessionRes.body.signedIn).toBe(true);

  expect(consentScreens, `Unexpected consent screens rendered: ${consentScreens.join(', ')}`).toEqual([]);
  expect(cspViolations, `CSP violations detected: ${JSON.stringify(cspViolations)}`).toEqual([]);
  expect(pageErrors, `Page errors detected: ${pageErrors.join(' | ')}`).toEqual([]);
  expect(consoleErrors, `Console errors detected: ${consoleErrors.join(' | ')}`).toEqual([]);

  // 6. Sign out, confirm session ended, and repeat sign-in from the front door.
  await page.getByRole('button', { name: 'Sign out' }).first().click();
  await page.waitForURL((u) => u.pathname === '/' || u.pathname === '/console/sign-in');

  const signedOutSession = await page.evaluate(async () => {
    const r = await fetch('/v1/console/session');
    return { status: r.status, body: await r.json() };
  });
  expect(signedOutSession.status).toBe(200);
  expect(signedOutSession.body.signedIn).toBe(false);

  await page.goto('/');
  await expect(page.getByRole('link', { name: /Continue with your account/i })).toBeVisible();
  await page.getByRole('link', { name: /Continue with your account/i }).click();

  // Wait specifically for either the Kratos login form or the authenticated console home
  // heading ("Presence" — app.js routes /console/ to /console/presence).
  const loginInput = page.locator('input[name="identifier"]');
  const presenceHeading = page.getByRole('heading', { name: 'Presence' });
  await expect(loginInput.or(presenceHeading)).toBeVisible();
  if (await loginInput.isVisible()) {
    await loginInput.fill(ADMIN_EMAIL);
    await page.locator('input[name="password"]').fill(ADMIN_PASSWORD);
    await page.locator('button[type="submit"]').click();
  }

  await expect(presenceHeading).toBeVisible();
  await expect(page).toHaveURL(/\/console\/presence$/);
  const sessionRes2 = await page.evaluate(async () => {
    const r = await fetch('/v1/console/session');
    return { status: r.status, body: await r.json() };
  });
  expect(sessionRes2.status).toBe(200);
  expect(sessionRes2.body.signedIn).toBe(true);
  expect(sessionRes2.body.name).toBe(sessionRes.body.name);

  expect(consentScreens, `Unexpected consent screens rendered on re-login: ${consentScreens.join(', ')}`).toEqual([]);
  expect(cspViolations, `CSP violations detected on re-login: ${JSON.stringify(cspViolations)}`).toEqual([]);
  expect(pageErrors, `Page errors detected on re-login: ${pageErrors.join(' | ')}`).toEqual([]);
  expect(consoleErrors, `Console errors detected on re-login: ${consoleErrors.join(' | ')}`).toEqual([]);

  // 7. UniFi Protect connector: Test -> categorized picker modal -> encrypted key -> auto-discovery.
  if (!PROTECT_HOST || !PROTECT_KEY) {
    throw new Error('PROTECT_UAT_HOST and PROTECT_UAT_KEY must be set (run via ./e2e/run-bundled-ory-uat.sh)');
  }
  await page.getByRole('link', { name: 'Sensors & Integrations' }).click();
  await expect(page.getByRole('heading', { name: 'Sensors & Integrations' })).toBeVisible();

  await page.getByRole('button', { name: '+ Connect integration' }).click();
  const wiz = page.getByRole('dialog', { name: 'Connect integration' });
  await expect(wiz).toBeVisible();

  await wiz.locator('input[name="host"]').fill(PROTECT_HOST);
  await wiz.locator('input[name="apiKey"]').fill(PROTECT_KEY);
  await wiz.locator('input[name="allowSelfSignedTls"]').check();
  await wiz.getByRole('button', { name: 'Test connection & discover devices' }).click();

  const picker = page.getByRole('dialog', { name: 'Select devices to sync' });
  await expect(picker).toBeVisible();
  await expect(picker).toContainText('Connected to UniFi Protect 7.4.119');
  await expect(picker).toContainText('5 devices found');

  // Online devices pre-selected (4), offline camera unchecked (1).
  await expect(picker).toContainText('4 selected');

  // Exercise Sync all, Clear all, and per-category Deselect all / Select all.
  await picker.getByRole('button', { name: 'Sync all' }).click();
  await expect(picker).toContainText('5 selected');

  const camSection = picker.locator('section[data-cat="camera"]');
  await camSection.getByRole('button', { name: 'Deselect all' }).click();
  await expect(picker).toContainText('2 selected');
  await camSection.getByRole('button', { name: 'Select all' }).click();
  await expect(picker).toContainText('5 selected');

  // Deselect the offline camera and edit a camera zone inline.
  await picker.locator('input[data-pk-dev="cam-garage"]').uncheck();
  await picker.locator('input[data-pk-zone="cam-living"]').fill('great-room');
  await expect(picker).toContainText('4 selected');

  await picker.getByRole('button', { name: 'Save & sync selected' }).click();
  await expect(picker).toBeHidden();

  // Verify encrypted key flag and zero plaintext leakage in API response.
  const igsAfterCreate = await page.evaluate(async () => {
    const r = await fetch('/v1/integrations');
    return { status: r.status, text: await r.text() };
  });
  expect(igsAfterCreate.status).toBe(200);
  expect(igsAfterCreate.text).not.toContain(PROTECT_KEY);
  expect(igsAfterCreate.text).not.toContain('enc:v1:');
  expect(igsAfterCreate.text).not.toContain('mock-med-secret');
  expect(igsAfterCreate.text).not.toContain('mock-high-secret');
  const parsedIgs = JSON.parse(igsAfterCreate.text);
  expect(parsedIgs[0].apiKeyConfigured).toBe(true);
  expect(parsedIgs[0].streamResolveSupported).toBe(true);
  expect(parsedIgs[0].mode).toBe('shadow');
  expect(parsedIgs[0].cameras.find((c) => c.id === 'cam-living').zone).toBe('great-room');

  // Toggle Voice Bolt-on on Living Room camera (locate by camera ID, not sorted index)
  // and confirm auto-resolve placeholder and persistence across reload.
  const livingRow = page.locator('.detail table.glue-table tbody tr', { hasText: 'cam-living' });
  const livingStreamInput = livingRow.locator('input[data-cam-stream]');
  const livingVoiceCheck = livingRow.locator('input[data-cam-voice]');
  await expect(livingStreamInput).toHaveAttribute('placeholder', 'auto (Protect RTSPS)');
  await livingVoiceCheck.check();
  await expect.poll(async () => {
    const igs = await page.evaluate(async () => (await fetch('/v1/integrations')).json());
    return Boolean(igs[0]?.cameras?.find((c) => c.id === 'cam-living')?.voiceBolton);
  }, { timeout: 5_000 }).toBe(true);
  await page.reload();
  await expect(page.locator('.detail table.glue-table tbody tr', { hasText: 'cam-living' }).locator('input[data-cam-voice]')).toBeChecked();
  const igsAfterVoice = await page.evaluate(async () => (await fetch('/v1/integrations')).text());
  expect(igsAfterVoice).not.toContain('mock-med-secret');
  expect(igsAfterVoice).not.toContain('mock-high-secret');

  // Simulate adding 1 new camera + 1 new motion sensor mid-run and wait for background auto-discovery.
  const addStatus = await postSelfSignedControl(`${PROTECT_HOST}/__control/add-devices`);
  expect(addStatus).toBe(200);

  await expect(page.getByText('+2 new devices discovered')).toBeVisible({ timeout: 15_000 });
  await page.getByRole('button', { name: 'Review new devices' }).click();
  await expect(picker).toBeVisible();
  await expect(picker).toContainText('NEW');

  // Accept Office New, leave Laundry New unchecked (ignored).
  await picker.locator('input[data-pk-dev="sen-laundry"]').uncheck();
  await picker.getByRole('button', { name: 'Save & sync selected' }).click();
  await expect(picker).toBeHidden();
  await expect(page.getByText('+2 new devices discovered')).toBeHidden();

  // Verify synced count grew by 1 (cam-office) and ignored sen-laundry stays suppressed.
  const igsAfterSync = await page.evaluate(async () => {
    const r = await fetch('/v1/integrations');
    return r.json();
  });
  expect(igsAfterSync[0].discovery.newDevicesCount).toBe(0);
  expect(igsAfterSync[0].devices.some((d) => d.id === 'cam-office')).toBe(true);
  expect(igsAfterSync[0].ignoredDeviceIds).toContain('sen-laundry');

  // Verify live WSS event stream connects, records in Shadow Mode, and feeds Presence once promoted.
  await expect(page.locator('.detail', { hasText: 'Streaming' })).toBeVisible({ timeout: 10_000 });
  const emitShadow = await postSelfSignedControl(`${PROTECT_HOST}/__control/emit-event`);
  expect(emitShadow).toBe(200);
  await expect(page.locator('.detail', { hasText: 'Recent shadow events' })).toBeVisible();
  const shadowRow = page.locator('.detail .sec', { hasText: 'Recent shadow events' }).locator('tbody tr');
  await expect(shadowRow).toHaveCount(1, { timeout: 10_000 });
  await expect(shadowRow).toContainText('stream');
  await expect(shadowRow).toContainText('great-room');
  await expect(shadowRow).toContainText('face');

  const presDuringShadow = await page.evaluate(async () => (await fetch('/v1/presence')).json());
  expect(presDuringShadow).toEqual([]);

  await page.getByRole('button', { name: 'Promote to active' }).click();
  await expect(page.locator('.detail .pill.ok', { hasText: 'active' })).toBeVisible();
  const emitActive = await postSelfSignedControl(`${PROTECT_HOST}/__control/emit-event`);
  expect(emitActive).toBe(200);

  await expect.poll(async () => {
    const pres = await page.evaluate(async () => (await fetch('/v1/presence')).json());
    return Array.isArray(pres) && pres.some((p) => p.subject?.zone === 'great-room' && String(p.subject?.key || '').startsWith('unifi-protect/cam-living/'));
  }, { timeout: 10_000 }).toBe(true);

  await page.getByRole('link', { name: 'Presence' }).click();
  await expect(page.getByRole('heading', { name: 'Presence' })).toBeVisible();
  await expect(page.locator('#main', { hasText: 'great-room' })).toBeVisible();

  // Demote back to shadow and verify retired source evidence disappears from Presence.
  await page.getByRole('link', { name: 'Sensors & Integrations' }).click();
  await page.getByRole('button', { name: 'Move to shadow' }).click();
  await expect(page.locator('.detail .pill.live', { hasText: 'shadow' })).toBeVisible();
  await expect.poll(async () => {
    const pres = await page.evaluate(async () => (await fetch('/v1/presence')).json());
    return Array.isArray(pres) ? pres.length : -1;
  }, { timeout: 10_000 }).toBe(0);

  expect(cspViolations, `CSP violations detected in Protect flow: ${JSON.stringify(cspViolations)}`).toEqual([]);
  expect(pageErrors, `Page errors detected in Protect flow: ${pageErrors.join(' | ')}`).toEqual([]);
  expect(consoleErrors, `Console errors detected in Protect flow: ${consoleErrors.join(' | ')}`).toEqual([]);

  // 8. Bundled Ory cIAM directory UI: Users, Groups & Roles, Last-Admin Guard, Agent Grants.
  await page.getByRole('link', { name: 'Identities' }).click();
  await expect(page.getByRole('heading', { name: 'Identities' })).toBeVisible();
  await expect(page.getByText('Built-in Ory · Managed here')).toBeVisible();
  await expect(page.getByText(ADMIN_EMAIL).first()).toBeVisible();

  // Create custom group "resident" -> immediately available in Policy.
  await page.getByRole('tab', { name: /Groups & Roles/ }).click();
  await page.getByRole('button', { name: '+ Create group' }).click();
  const grpDlg = page.getByRole('dialog', { name: 'Create group' });
  await grpDlg.locator('input[name="name"]').fill('resident');
  await grpDlg.getByRole('button', { name: 'Create group' }).click();
  await expect(grpDlg).toBeHidden();
  await expect(page.locator('.detail h2', { hasText: 'resident' })).toBeVisible();

  const polAfterGroup = await page.evaluate(async () => (await fetch('/v1/settings/policy')).json());
  expect(Object.keys(polAfterGroup.roles || {})).toContain('resident');

  // Switch to People tab and create Maya Lin with "resident".
  await page.getByRole('tab', { name: /People/ }).click();
  await page.getByRole('button', { name: '+ Add login account' }).click();
  const addDlg = page.getByRole('dialog', { name: 'Add user' });
  await addDlg.locator('input[name="email"]').fill('maya@example.com');
  await addDlg.locator('input[name="firstName"]').fill('Maya');
  await addDlg.locator('input[name="lastName"]').fill('Lin');
  await addDlg.locator('input[name="password"]').fill('maya-strong-password-99');
  await addDlg.locator('input[name="confirm"]').fill('maya-strong-password-99');
  await addDlg.locator('input[name="group"][value="resident"]').check();
  await addDlg.getByRole('button', { name: 'Create user' }).click();
  await expect(addDlg).toBeHidden();
  await expect(page.locator('.detail h2', { hasText: 'Maya Lin' })).toBeVisible();

  // Last-admin lockout guard: attempting to remove attest-admin from sole admin fails cleanly.
  await page.locator('[data-sel-user]', { hasText: ADMIN_EMAIL }).click();
  await expect(page.locator('.detail', { hasText: ADMIN_EMAIL })).toBeVisible();
  await page.locator('input[data-ug-check="attest-admin"]').uncheck();
  await page.getByRole('button', { name: 'Save groups' }).click();
  await expect(page.getByText(/last active administrator/i)).toBeVisible();
  // Chromium logs the intentional 409 Conflict from the last-admin guard as a console resource error.
  expect(consoleErrors).toEqual(['Failed to load resource: the server responded with a status of 409 (Conflict)']);
  consoleErrors.length = 0;

  // Select Maya Lin -> add agent grant -> revoke it -> reset password -> revoke sessions -> delete user.
  await page.locator('[data-sel-user]', { hasText: 'Maya Lin' }).click();
  await page.getByRole('button', { name: '+ Grant agent access' }).click();
  await page.locator('#grant-form input[name="agent"]').fill('assistant-agent');
  await page.locator('#grant-form input[name="perm"][value="*"]').check();
  await page.locator('#grant-form').getByRole('button', { name: 'Grant access' }).click();
  await expect(page.locator('.detail', { hasText: 'assistant-agent' })).toBeVisible();
  await page.locator('.detail').getByRole('button', { name: 'Revoke', exact: true }).click();
  await expect(page.locator('#main').getByText('Grant revoked.', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Reset password' }).click();
  const pwDlg = page.getByRole('dialog', { name: 'Reset password' });
  await pwDlg.locator('input[name="password"]').fill('maya-updated-password-88');
  await pwDlg.locator('input[name="confirm"]').fill('maya-updated-password-88');
  await pwDlg.getByRole('button', { name: 'Set new password' }).click();
  await expect(pwDlg).toBeHidden();

  await page.getByRole('button', { name: 'Revoke sessions' }).click();
  await expect(page.locator('#main').getByText('Sessions revoked.', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Delete user' }).click();
  const delDlg = page.getByRole('dialog', { name: 'Delete user' });
  await delDlg.getByRole('button', { name: 'Confirm delete' }).click();
  await expect(delDlg).toBeHidden();
  await expect(page.locator('[data-sel-user]', { hasText: 'Maya Lin' })).toHaveCount(0);

  // Create a passwordless local person (no email, no password) with a new local group.
  await page.getByRole('button', { name: '+ Add person' }).click();
  const profDlg = page.getByRole('dialog', { name: 'Add person (no login required)' });
  await profDlg.locator('input[name="displayName"]').fill('Maria');
  await profDlg.locator('input[name="relationship"]').fill('Housekeeper');
  await profDlg.locator('input[name="newGroup"]').fill('housekeeper');
  await profDlg.getByRole('button', { name: 'Create person' }).click();
  await expect(profDlg).toBeHidden();
  await expect(page.locator('.detail h2', { hasText: 'Maria' })).toBeVisible();
  await expect(page.locator('.detail', { hasText: 'housekeeper' })).toBeVisible();

  // Delete the local profile and check the Unrecognized triage tab renders cleanly.
  await page.locator('.detail').getByRole('button', { name: 'Delete person' }).click();
  await expect(page.locator('[data-sel-user]', { hasText: 'Maria' })).toHaveCount(0);
  await page.getByRole('tab', { name: /Unrecognized/ }).click();
  await expect(page.getByText(/No unrecognized people detected right now/i)).toBeVisible();

  expect(cspViolations, `CSP violations detected in Identities flow: ${JSON.stringify(cspViolations)}`).toEqual([]);
  expect(pageErrors, `Page errors detected in Identities flow: ${pageErrors.join(' | ')}`).toEqual([]);
  expect(consoleErrors, `Console errors detected in Identities flow: ${consoleErrors.join(' | ')}`).toEqual([]);
});
