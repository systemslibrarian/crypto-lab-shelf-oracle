import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('compressed-query verdict distinguishes byte agreement from failed checks', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.fill('#run-seed', 'claims-compressed-query');
  await page.getByRole('button', { name: 'Pin this seed' }).click();
  await expect(page.locator('#panel-shelf [data-role="seed-status"]')).toContainText('claims-compressed-query');
  await page.locator('#panel-shelf .shelf-item').nth(41).click();
  await page.getByRole('tab', { name: /Compressed Query/ }).press('Enter');

  // Checksum failure alone: keep the catalog's 64 checksums and the compressed
  // route's checksum intact. Flip one digest bit only on the two named checks.
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let calls = 0;
    crypto.subtle.digest = async (...args) => {
      const result = await digest(...args);
      calls += 1;
      if (calls === 65 || calls === 67) new Uint8Array(result)[0] ^= 1;
      return result;
    };
  });

  const panel = page.locator('#panel-expand');
  await panel.getByRole('button', { name: 'Run direct and compressed queries' }).press('Enter');
  const result = panel.locator('[data-role="expansion-out"]');
  await expect(result.locator('.verdict-fail')).toContainText('The decoded byte arrays match.');
  await expect(result.locator('.verdict-fail')).toContainText('Direct route: failed. Compressed route: passed.');
  await expect(panel.getByRole('status')).toContainText('comparison completed with a correctness failure');
  await expect(result.locator('.verdict-pass')).toHaveCount(0);
  const trial = result.locator('.verdict-alarm');
  await expect(trial).toContainText('checksum: mismatch');
  await expect(trial).toContainText('Out-of-range coefficients: 0');
  const margin = /Measured noise budget: (-?[\d.]+) bits/.exec(await trial.innerText());
  expect(Number(margin?.[1])).toBeGreaterThan(0);

  const scan = await new AxeBuilder({ page }).include('#panel-expand')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
