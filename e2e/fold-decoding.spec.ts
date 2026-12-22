import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the fold reports a checksum interruption and can be restarted from the keyboard', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const expectedRecord = await page.locator('#panel-shelf .code').first().innerText();
  await page.getByRole('tab', { name: /Homomorphic Selection/ }).press('Enter');
  const panel = page.locator('#panel-fold');
  const fold = panel.getByRole('button', { name: 'Fold the rest' });
  const reset = panel.getByRole('button', { name: 'Start over' });
  const meter = panel.getByRole('meter', { name: 'Remaining noise budget in bits' });
  await expect(panel).toContainText('Fold a record to measure the rounding margin.');
  await expect(meter).toHaveCount(0);
  await expect(panel.getByText('Open the decryption identity for one coefficient')).toHaveCount(0);

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      const calls = Number(document.body.dataset.foldDigests ?? 0) + 1;
      document.body.dataset.foldDigests = String(calls);
      if (calls === 1) {
        await new Promise<void>(resolve => {
          document.addEventListener('finish-fold-digest', () => resolve(), { once: true });
        });
        throw new Error('The classroom checksum did not finish');
      }
      return digest(...args);
    };
  });

  await fold.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-fold-digests', '1');
  await expect(panel.getByText('Decoding…', { exact: true })).toBeVisible();
  await expect(panel.locator('[role="status"]')).toContainText('Checking the decoded record');
  await expect(panel.getByRole('heading', { name: 'Rounded bytes before the response checks' })).toBeVisible();
  await expect(panel.locator('[data-role="final"] .verdict-pass')).toHaveCount(0);
  await expect(meter).toBeVisible();
  await expect(panel.getByText('Open the decryption identity for one coefficient')).toBeVisible();
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-fold-digests', '1');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-fold-digest')));
  await expect(panel.locator('[role="status"]')).toContainText('checksum could not be completed');
  await expect(panel.getByText('Decoding…', { exact: true })).toHaveCount(0);
  await expect(panel.getByRole('heading', { name: 'Rounded bytes before the response checks' })).toBeVisible();
  await expect(panel.locator('[data-role="final"] .verdict-pass')).toHaveCount(0);
  await expect(fold).toBeFocused();
  await expect(fold).toBeDisabled();

  await reset.press('Enter');
  await expect(reset).toBeFocused();
  await expect(fold).toBeEnabled();
  await expect(meter).toHaveCount(0);
  await fold.press('Enter');
  await expect(panel.locator('[data-role="final"] .verdict-pass')).toContainText('Record checksum matches');
  await expect(panel.locator('[data-role="final"] .code')).toHaveText(expectedRecord);
  await expect(panel.getByRole('heading', { name: 'Rounded bytes before the response checks' })).toHaveCount(0);
  await expect(panel.getByRole('heading', { name: /mid-computation/ })).toHaveCount(0);
  await expect(fold).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-fold-digests', '2');
  const scan = await new AxeBuilder({ page }).include('#panel-fold')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
