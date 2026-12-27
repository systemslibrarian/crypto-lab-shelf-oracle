import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test.use({ viewport: { width: 380, height: 800 }, reducedMotion: 'reduce' });

test('keyboard activation keeps the selected tab visible and leads to its panel', async ({ page }) => {
  await page.goto('./');
  const tab = page.getByRole('tab', { name: 'Compressed Query' });
  const panel = page.getByRole('tabpanel', { name: 'Compressed Query' });

  for (const key of ['Enter', 'Space']) {
    await tab.press(key);
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await expect(tab).toBeFocused();
    await expect(tab).toBeInViewport();
    await page.keyboard.press('Tab');
    await expect(panel).toBeFocused();

    const shelf = page.getByRole('tab', { name: 'The Shelf', exact: true });
    await shelf.press('Enter');
    await expect(shelf).toHaveAttribute('aria-selected', 'true');
  }

  await tab.press('Enter');
  const scan = await new AxeBuilder({ page }).include('#exhibit-tabs').include('#panel-expand')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('pointer activation still brings the selected panel to the top', async ({ page }) => {
  await page.goto('./');
  const tab = page.getByRole('tab', { name: 'Compressed Query' });
  const panel = page.getByRole('tabpanel', { name: 'Compressed Query' });
  await tab.click();
  await expect(tab).toHaveAttribute('aria-selected', 'true');
  await expect(panel).toBeInViewport();
  await expect.poll(async () => (await panel.boundingBox())?.y ?? Infinity).toBeLessThan(150);
});
