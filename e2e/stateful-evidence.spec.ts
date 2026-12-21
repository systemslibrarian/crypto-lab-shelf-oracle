import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the stateful readback announces only independently checked results', async ({ page }) => {
  test.setTimeout(45_000);
  await page.addInitScript(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let next: 'mismatch' | 'unavailable' | undefined;
    window.addEventListener('mismatch-decode-check', () => { next = 'mismatch'; });
    window.addEventListener('stop-decode-check', () => { next = 'unavailable'; });
    crypto.subtle.digest = (...args) => {
      const action = next;
      next = undefined;
      if (action === 'mismatch') return Promise.resolve(new Uint8Array(32).buffer);
      if (action === 'unavailable') return Promise.reject(new Error('Classroom digest unavailable'));
      return digest(...args);
    };
  });
  await page.setViewportSize({ width: 380, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  await page.getByRole('tab', { name: /Stateful PIR/ }).click();
  const panel = page.locator('#panel-stateful');
  const query = panel.locator('[data-role="stateful-query"]');
  const readback = panel.locator('[data-role="stateful-result"]');
  const status = panel.getByRole('status');
  await panel.locator('[data-role="stateful-setup"]').click();
  await expect(query).toBeEnabled();

  await page.evaluate(() => window.dispatchEvent(new Event('mismatch-decode-check')));
  await query.click();
  await expect(readback).toContainText('the public decode tag does not match');
  await expect(readback).toContainText('Record readback did not verify');
  await expect(readback).not.toContainText('was recovered from the actual parity response');
  await expect(status).toHaveText(/readback did not verify/i);
  await expect(panel.locator('[data-role="stateful-server-indices"]')).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('[data-role="stateful-result"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.evaluate(() => window.dispatchEvent(new Event('stop-decode-check')));
  await query.click();
  await expect(status).toContainText('stopped before a trustworthy result');
  await expect(readback).toHaveCount(0);
  await expect(panel.locator('[data-role="stateful-transcript-empty"]')).toBeVisible();
});

test('a pending stateful operation hides the previous result and preserves the cost ledger', async ({ page }) => {
  test.setTimeout(45_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  await page.getByRole('tab', { name: /Stateful PIR/ }).click();
  const panel = page.locator('#panel-stateful');
  const query = panel.locator('[data-role="stateful-query"]');
  const setup = panel.locator('[data-role="stateful-setup"]');
  const result = panel.locator('[data-role="stateful-result"]');
  const transcript = panel.locator('[data-role="stateful-server-transcript"]');
  const pending = panel.locator('[data-role="stateful-transcript-pending"]');

  await setup.press('Enter');
  await expect(query).toBeEnabled();
  await query.press('Enter');
  await expect(result).toContainText('Application bytes match the current database');
  await expect(query).toBeFocused();

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    const hold = new Promise<void>((resolve) => {
      window.addEventListener('finish-review-digest', () => resolve(), { once: true });
    });
    crypto.subtle.digest = (...args) => {
      crypto.subtle.digest = digest;
      return hold.then(() => digest(...args));
    };
  });
  await query.press('Enter');
  await expect(panel.getByRole('status')).toContainText('Sending one fixed-shape request');
  await expect(pending).toBeVisible();
  await expect(transcript).toHaveCount(0);
  await expect(result).toHaveCount(0);
  await expect(panel.getByRole('heading', { name: 'Protocol cost ledger from executed actions' }))
    .toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event('finish-review-digest')));
  await expect(result).toContainText('Application bytes match the current database');
  await expect(query).toBeFocused();
  await expect(pending).toHaveCount(0);

  const metric = (label: string) => panel.locator('dt')
    .filter({ has: page.getByText(label, { exact: true }) }).locator('xpath=following-sibling::dd[1]');
  const cost = (label: string) => panel.getByRole('row')
    .filter({ has: page.getByText(label, { exact: true }) }).locator('td').last();
  await expect(metric('Requests committed')).toHaveText('2');
  await expect(metric('Window slots used')).toHaveText('2 of 33');
  await expect(cost('Online upload bytes')).toHaveText('16 B');
  await expect(cost('Online download bytes')).toHaveText('1024 B (1.0 KiB)');
  await setup.press('Enter');
  await expect(query).toBeEnabled();
  await expect(metric('Requests committed')).toHaveText('0');
  await expect(metric('Window slots used')).toHaveText('0 of 33');
  await expect(cost('Online requests sent')).toHaveText('2');
  await expect(result).toHaveCount(0);

  const scan = await new AxeBuilder({ page }).include('#panel-stateful')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
