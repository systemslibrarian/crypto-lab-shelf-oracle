import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a failed shelf rebuild restores committed controls and allows a keyboard retry', async ({ page }) => {
  await page.goto('.');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const size = shelf.getByLabel('Record size');
  const length = shelf.getByLabel('Shelf length');
  const status = shelf.locator('#shelf-config-error');
  await expect(size).toHaveValue('512');
  await expect(length).toHaveValue('64');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = () => {
      crypto.subtle.digest = digest;
      return Promise.reject(new DOMException('Classroom checksum unavailable', 'OperationError'));
    };
  });

  await size.focus();
  await size.selectOption('128');
  await expect(status).toContainText('The previous shelf is still active: 64 records of 512 bytes.');
  await expect(size).toHaveValue('512');
  await expect(length).toHaveValue('64');
  await expect(shelf).toContainText('512 bytes (496 payload + 16-byte SHA-256 checksum)');
  await expect(size).toBeFocused();
  const { violations } = await new AxeBuilder({ page }).include('#panel-shelf')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);

  await size.selectOption('128');
  await expect(shelf).toContainText('128 bytes (112 payload + 16-byte SHA-256 checksum)');
  await expect(status).toBeEmpty();
});

test('an old checksum failure cannot replace evidence from a newer shelf', async ({ page }) => {
  await page.goto('.');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const size = shelf.getByLabel('Record size');
  await expect(size).toHaveValue('512');
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = () => {
      crypto.subtle.digest = digest;
      return new Promise((_resolve, reject) => {
        window.addEventListener('retire-shelf-checksum', () => reject(new Error('Earlier checksum interrupted')), { once: true });
      });
    };
  });
  await size.selectOption('128');
  await size.selectOption('512');
  await expect(size).toHaveValue('512');
  await page.evaluate(() => window.dispatchEvent(new Event('retire-shelf-checksum')));
  // The rejection and the promise-chain handlers run before the next animation frame.
  await page.evaluate(() => new Promise(requestAnimationFrame));
  await expect(shelf.locator('#shelf-config-error')).toBeEmpty();
  await expect(shelf).toContainText('512 bytes (496 payload + 16-byte SHA-256 checksum)');
  expect(errors).toEqual([]);
});
