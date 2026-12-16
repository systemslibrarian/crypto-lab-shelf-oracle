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
