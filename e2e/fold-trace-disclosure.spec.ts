import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an open coefficient trace follows the current ordinary fold', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#panel-shelf .shelf-item').nth(2).click();
  const record = (await page.locator('#panel-shelf .code').first().innerText()).trim();
  const expectedNibble = new TextEncoder().encode(record)[0] & 15;
  expect(expectedNibble).not.toBe(0);
  await page.getByRole('tab', { name: /Homomorphic Selection/ }).press('Enter');
  const panel = page.locator('#panel-fold');
  const progress = panel.locator('[data-role="progress"]');
  const step = panel.getByRole('button', { name: 'Fold one record' });
  const trace = panel.locator('details').filter({ hasText: 'Open the decryption identity for one coefficient' });
  const summary = trace.locator('summary');
  const coefficient = trace.getByText('m (coefficient 0 of the true partial sum)', { exact: true })
    .locator('xpath=following-sibling::dd[1]');

  await step.press('Enter');
  await expect(progress).toContainText('1 of 64');
  await expect(trace).toHaveJSProperty('open', false);
  await summary.press('Enter');
  await expect(coefficient).toBeVisible();
  await expect(coefficient).toHaveText('0');

  await step.press('Enter');
  await expect(progress).toContainText('2 of 64');
  await expect(step).toBeFocused();
  await expect(coefficient).toBeVisible();
  await expect(coefficient).toHaveText('0');

  await step.press('Enter');
  await expect(progress).toContainText('3 of 64');
  await expect(coefficient).toBeVisible();
  await expect(coefficient).toHaveText(String(expectedNibble));
  const scan = await new AxeBuilder({ page }).include('#panel-fold')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await summary.press('Enter');
  await step.press('Enter');
  await expect(progress).toContainText('4 of 64');
  await expect(trace).toHaveJSProperty('open', false);
});
