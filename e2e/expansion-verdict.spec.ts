import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('compressed-query upload crossover states when setup is reused', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.fill('#run-seed', 'claims-compressed-query');
  await page.getByRole('button', { name: 'Pin this seed' }).click();
  await page.locator('#shelf-item-41').click();
  await page.getByRole('tab', { name: 'Compressed Query' }).press('Enter');

  const panel = page.locator('#panel-expand');
  const run = panel.getByRole('button', { name: 'Run direct and compressed queries', exact: true });
  await expect(panel.getByRole('status')).toContainText('has not run yet');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => window.addEventListener('finish-classroom-checksum', () => resolve(), { once: true }));
      return digest(...args);
    };
  });
  await run.press('Enter');
  await expect(run).toHaveAttribute('aria-busy', 'true');
  await expect(run).toBeFocused();
  await expect(panel.getByRole('status')).toContainText('Building the fixed sixty-four-record');
  await expect(panel.locator('.verdict-pass')).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event('finish-classroom-checksum')));

  await expect(panel.locator('.verdict-pass')).toContainText('position 41, byte for byte');
  await expect(run).toBeFocused();
  const value = (label: string) => panel.getByText(label, { exact: true }).locator('xpath=following-sibling::dd[1]');
  await expect(value('Client-only selection')).toContainText('Block index 2 (0–3 across 4 blocks); index 9 within that block');
  await expect(panel).toContainText('This panel generates a fresh key and setup on every Run');
  const crossover = value('Amortized upload crossover');
  await expect(crossover).toContainText('With the same evaluation keys sent once');
  const query = Number(/query (\d+)/.exec(await crossover.innerText())?.[1]);
  const cell = (label: string, column: number) =>
    panel.getByRole('row', { name: new RegExp(label) }).getByRole('cell').nth(column);
  const bytes = async (label: string, column: number) =>
    Number((/^[\d,]+/.exec(await cell(label, column).innerText())?.[0] ?? '').replaceAll(',', ''));
  const setup = await bytes('Reusable setup sent once', 1);
  const direct = await bytes('Per-query upload', 0);
  const compressed = await bytes('Per-query upload', 1);
  expect(setup).toBeGreaterThan(0);
  expect(compressed).toBeLessThan(direct);
  expect(setup + (query - 1) * compressed).toBeGreaterThanOrEqual((query - 1) * direct);
  expect(setup + query * compressed).toBeLessThan(query * direct);

  const scan = await new AxeBuilder({ page }).include('#panel-expand')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.getByRole('tab', { name: 'The Shelf', exact: true }).press('Enter');
  await page.locator('#shelf-item-16').click();
  await page.getByRole('tab', { name: 'Compressed Query' }).press('Enter');
  await expect(panel.getByRole('status')).toContainText('retired');
  await expect(panel.locator('.verdict-pass')).toHaveCount(0);
});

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
