import { test, expect } from '@playwright/test';

const SETUP_CODE = process.env.ATTEST_SETUP_CODE || '';
const BASE_URL = process.env.ATTEST_UAT_URL || 'http://127.0.0.1:18420';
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

  // Wait specifically for either the Kratos login form or the authenticated Policy heading
  // (never startsWith('/console/'), which would also match '/console/sign-in').
  const loginInput = page.locator('input[name="identifier"]');
  const policyHeading = page.getByRole('heading', { name: 'Policy' });
  await expect(loginInput.or(policyHeading)).toBeVisible();
  if (await loginInput.isVisible()) {
    await loginInput.fill(ADMIN_EMAIL);
    await page.locator('input[name="password"]').fill(ADMIN_PASSWORD);
    await page.locator('button[type="submit"]').click();
  }

  await expect(policyHeading).toBeVisible();
  await expect(page).toHaveURL(/\/console\/(policy|$)/);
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
});
