import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('observer distinguishes the current direct shelf from the fixed 64-record exercises', async ({ page }) => {
  await page.goto('.');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const scope = page.locator('#panel-scope');
  const rows = scope.locator('[data-role="log"] tbody tr');
  const query = scope.getByRole('button', { name: /Query position/ });

  await expect(shelf.locator('.shelf-item')).toHaveCount(64);
  await page.getByRole('tab', { name: /What It Does Not Hide/ }).click();
  await query.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('416.0 KiB');
  await expect(rows.first()).toContainText('6.5 KiB');

  await page.getByRole('tab', { name: 'The Shelf' }).click();
  await shelf.getByLabel('Shelf length').selectOption('32');
  await expect(shelf.locator('.shelf-item')).toHaveCount(32);
  await page.getByRole('tab', { name: /What It Does Not Hide/ }).click();
  await expect(rows).toHaveCount(0);
  await expect(scope.getByRole('status')).toContainText('Observer log retired');
  await expect(scope.getByRole('status')).toContainText('shelf length changed to 32 records');
  await expect(scope).toContainText('The direct BFV route scans all 32 records on the current shelf.');
  await expect(scope).toContainText('The compressed route always scans its fixed 64-record catalog.');
  await expect(scope.getByRole('rowheader', { name: 'Query validity and authorization' }).locator('..')).toContainText(
    'The BFV lessons do not prove the encrypted selection is one-hot or authorize a client.'
  );

  await query.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('208.0 KiB');
  await expect(rows.first()).toContainText('6.5 KiB');
  await expect(scope.getByRole('status')).toContainText('has seen 1 query');
  await expect(query).toBeFocused();

  const scan = await new AxeBuilder({ page }).include('#panel-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
