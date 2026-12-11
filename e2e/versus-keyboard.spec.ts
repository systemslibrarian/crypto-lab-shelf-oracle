import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the introduction scopes protocol privacy and reproducible classroom draws', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const intro = page.getByRole('complementary', { name: 'Why it matters' });
  await expect(intro).toContainText('uniform random masks and two non-colluding servers');
  await expect(intro).toContainText('the same query distribution for every selected record');
  await expect(intro).toContainText('seeded classroom draws that a published seed can reproduce');
  await expect(page.locator('.intro')).toContainText("under the protocol's stated assumptions");
  const scan = await new AxeBuilder({ page }).include('.cl-hero-why').include('.intro')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('Run both keeps keyboard focus through a failed comparison and retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: /One Server vs Two/ }).press('Enter');
  const panel = page.locator('#panel-versus');
  const run = panel.locator('[data-role="run"]');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      const calls = Number(document.body.dataset.comparisonDigests ?? 0) + 1;
      document.body.dataset.comparisonDigests = String(calls);
      if (calls === 1) {
        await new Promise<void>(resolve => {
          document.addEventListener('finish-comparison', () => resolve(), { once: true });
        });
        throw new Error('Classroom checksum did not finish');
      }
      return digest(...args);
    };
  });

  await run.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-comparison-digests', '1');
  await expect(run).toBeFocused();
  await expect(run).toHaveAccessibleName('Run both');
  await expect(run).toHaveAttribute('aria-busy', 'true');
  await expect(run).toBeDisabled();
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-comparison-digests', '1');
  await expect(panel.locator('table.data')).toHaveCount(0);

  await page.evaluate(() => document.dispatchEvent(new Event('finish-comparison')));
  await expect(panel.locator('[role="status"]')).toContainText('comparison stopped');
  await expect(run).toBeEnabled();
  await expect(run).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(panel.locator('[role="status"]')).toContainText('Both protocols retrieved the record');
  await expect(panel.locator('tr', { hasText: 'Record returned correctly' }).locator('td')).toHaveText(['yes', 'yes']);
  await expect(run).toBeFocused();
  await expect(panel.locator('tr', { hasText: 'Privacy' })).toContainText('uniform masks and non-colluding servers');
  await expect(panel.getByText('This browser uses a seeded ChaCha20 stream', { exact: false })).toBeVisible();
  await expect(page.locator('body')).toHaveAttribute('data-comparison-digests', '2');
  const scan = await new AxeBuilder({ page }).include('#panel-versus')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
