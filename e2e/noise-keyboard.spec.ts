import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('consecutive setting changes preserve the completed retrieval retirement message', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: 'Noise Exhaustion' }).press('Enter');
  const panel = page.locator('#panel-noise');
  const output = panel.locator('[data-role="out"]');
  const retrieve = panel.getByRole('button', { name: 'Retrieve at these settings' });

  await retrieve.press('Enter');
  await expect(output.locator('.verdict-pass')).toContainText('record checksum matches');
  await panel.getByLabel('Record size').selectOption('256');
  await expect(output).toContainText('the previous verdict was discarded');

  const shelfLength = panel.getByLabel('Shelf length N');
  await shelfLength.focus();
  await shelfLength.selectOption('32');
  await expect(shelfLength).toBeFocused();
  await expect(output).toContainText('the shelf length changed to 32 records');
  await expect(output).toContainText('the previous verdict was discarded');
  await expect(output.locator('.verdict-pass')).toHaveCount(0);

  const report = await new AxeBuilder({ page }).include('#panel-noise')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
  await retrieve.press('Enter');
  await expect(output.locator('.verdict-pass')).toContainText('record checksum matches');
  await expect(retrieve).toBeFocused();
});

test('noise retrieval retains keyboard focus through checksum interruption and retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: /Noise Exhaustion/ }).press('Enter');
  const panel = page.locator('#panel-noise');
  const retrieve = panel.locator('[data-role="run"]');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      const count = Number(document.body.dataset.noiseDigests ?? 0) + 1;
      document.body.dataset.noiseDigests = String(count);
      if (count === 1) {
        await new Promise<void>(resolve =>
          document.addEventListener('finish-noise', () => resolve(), { once: true })
        );
        throw new Error('Classroom checksum did not finish');
      }
      return digest(...args);
    };
  });
  await retrieve.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-noise-digests', '1');
  await expect(retrieve).toBeFocused();
  await expect(retrieve).toHaveAccessibleName('Retrieve at these settings');
  await expect(retrieve).toHaveAttribute('aria-busy', 'true');
  await expect(retrieve).toBeDisabled();
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-noise-digests', '1');
  await expect(panel.locator('[data-role="out"]')).toContainText('Encrypting, folding, decoding');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-noise')));
  await expect(panel.locator('[data-role="out"]')).toContainText('Classroom checksum did not finish');
  await expect(retrieve).toBeFocused();
  await expect(retrieve).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(panel.locator('[data-role="out"] .verdict-pass')).toContainText('record checksum matches');
  await expect(retrieve).toBeFocused();
  const report = await new AxeBuilder({ page }).include('#panel-noise')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});
