import { createHash } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('blank pin attempts preserve the active classroom seed', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const input = shelf.getByRole('textbox', { name: 'Run seed' });
  const pin = shelf.getByRole('button', { name: 'Pin this seed' });
  const unpin = shelf.getByRole('button', { name: 'Back to platform entropy' });
  const status = shelf.locator('[data-role="seed-status"]');
  await input.fill('library-classroom');
  await pin.press('Enter');
  await expect(status).toContainText('Pinned to "library-classroom"');
  await input.fill('   ');
  await pin.press('Enter');
  await expect(input).toBeFocused();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await expect(input).toHaveAccessibleDescription(/Enter a classroom seed to pin/);
  await expect(status).toContainText('Pinned to "library-classroom"');
  const scan = await new AxeBuilder({ page }).include('#run-seed').include('#shelf-seed-error')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await input.fill('another-classroom-seed');
  await expect(input).not.toHaveAttribute('aria-invalid');
  await pin.press('Enter');
  await expect(status).toContainText('Pinned to "another-classroom-seed"');
  await unpin.press('Enter');
  await expect(status).toContainText('Seeded from platform entropy');
});

test('packed slots and nonzero coefficients describe the selected record', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 860 });
  await page.goto('./');
  const shelf = page.locator('#panel-shelf');
  const summary = shelf.locator('[data-role="packing-summary"]');
  const disclosure = shelf.getByText('How a record becomes a polynomial');
  for (const size of [512, 256]) {
    await shelf.getByLabel('Record size', { exact: true }).selectOption(String(size));
    await expect(shelf.getByText(new RegExp(`^${size} bytes \\(`))).toBeVisible();
    const payload = Buffer.from((await shelf.locator('code.code').first().innerText()).trim(), 'utf8');
    const body = Buffer.alloc(size - 16, 0x20);
    payload.copy(body);
    const hex = (await shelf.getByText('Record checksum', { exact: true })
      .locator('xpath=following-sibling::dd[1]').innerText()).replace(/\s/g, '');
    const expected = createHash('sha256').update(body).digest('hex').slice(0, 32);
    expect(hex.toLowerCase()).toBe(expected);
    const nonzero = Buffer.concat([body, Buffer.from(hex, 'hex')]).toString('hex').replace(/0/g, '').length;
    await disclosure.click();
    await expect(summary).toContainText(`${2 * size} coefficient slots (two per byte), of which ${nonzero} are nonzero`);
    expect(nonzero).toBeLessThan(2 * size);
    await disclosure.click();
  }
  await disclosure.click();
  const scan = await new AxeBuilder({ page }).include('#panel-shelf')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('pinning the classroom seed scopes its effect to BFV and the two-server lesson', async ({ page }) => {
  await page.goto('./');
  const shelf = page.locator('#panel-shelf');
  await expect(shelf).toContainText('always uses fresh Web Crypto randomness');
  await shelf.getByLabel('Run seed').fill('library-classroom-example');
  await shelf.getByRole('button', { name: 'Pin this seed' }).click();
  await expect(shelf.locator('[data-role="seed-status"]')).toContainText('including the BFV secret key');
});

test('failed return to platform entropy keeps the classroom seed effective', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 860 });
  await page.goto('./');
  const shelf = page.locator('#panel-shelf');
  const seed = shelf.getByLabel('Run seed');
  const unpin = shelf.getByRole('button', { name: 'Back to platform entropy' });
  const current = shelf.locator('[data-role="seed-status"]');
  await seed.fill('classroom-review');
  await shelf.getByRole('button', { name: 'Pin this seed' }).press('Enter');
  await expect(current).toContainText('Pinned to "classroom-review"');
  await page.evaluate(() => {
    const original = Crypto.prototype.getRandomValues;
    Crypto.prototype.getRandomValues = function () {
      Crypto.prototype.getRandomValues = original;
      throw new Error('Classroom entropy unavailable');
    };
  });

  await unpin.press('Enter');
  await expect(shelf.locator('#shelf-seed-error')).toContainText('The previous seed and key are still active.');
  await expect(unpin).toBeFocused();
  await shelf.locator('.shelf-item').nth(1).press('Enter');
  await expect(current).toContainText('Pinned to "classroom-review"');
  await expect(seed).toHaveValue('classroom-review');

  await unpin.press('Enter');
  await expect(current).toContainText('Seeded from platform entropy.');
  await expect(unpin).toBeDisabled();
  await expect(seed).toHaveValue('');
  await expect(seed).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#panel-shelf')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a slower shelf rebuild cannot replace the records for a newer setting', async ({ page }) => {
  await page.goto('./');
  const shelf = page.locator('#panel-shelf');
  const sizes = shelf.getByLabel('Record size', { exact: true });
  await expect(sizes).toHaveValue('512');

  const releaseFirst = await page.evaluateHandle(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let release!: () => void;
    let completed!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const finished = new Promise<void>((resolve) => { completed = resolve; });
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      await pending;
      try {
        return await digest(...args);
      } finally {
        completed();
      }
    };
    return async () => { release(); await finished; };
  });

  await sizes.selectOption('128');
  const status = shelf.locator('#shelf-config-error');
  await expect(status).toHaveText('Preparing 64 records of 128 bytes. The displayed shelf still has 64 records of 512 bytes.');
  await expect(shelf.getByText(/^512 bytes \(/)).toBeVisible();
  await shelf.getByRole('button', { name: /^position 1 / }).press('Enter');
  await expect(sizes).toHaveValue('128');
  await expect(status).toContainText('The displayed shelf still has 64 records of 512 bytes.');
  await shelf.getByLabel('Shelf length', { exact: true }).selectOption('32');
  await sizes.selectOption('256');
  const checksum = shelf.getByText('Record checksum', { exact: true })
    .locator('xpath=following-sibling::dd[1]');
  await expect(shelf.getByText(/^256 bytes \(/)).toBeVisible();
  const payload = Buffer.from((await shelf.locator('code.code').first().innerText()).trim(), 'utf8');
  const body = Buffer.alloc(256 - 16, 0x20);
  payload.copy(body);
  const expected = createHash('sha256').update(body).digest('hex').slice(0, 32);
  await expect(checksum).toHaveText(expected);

  await releaseFirst.evaluate(async (release) => {
    await release();
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await releaseFirst.dispose();
  await expect(sizes).toHaveValue('256');
  await expect(status).toBeEmpty();
  await expect(shelf.locator('.shelf-item')).toHaveCount(32);
  await expect(checksum).toHaveText(expected);
});

test('the shelf table identifies both UTF-8 bytes of an accented character', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 860 });
  await page.goto('./');
  const shelf = page.locator('#panel-shelf');
  const disclosure = shelf.getByText('How a record becomes a polynomial', { exact: true });
  const rows = shelf.getByRole('group', { name: 'Byte-to-coefficient packing table' }).locator('tbody tr');
  await shelf.getByRole('button', { name: /position 49 Les Misérables/ }).press('Enter');
  await expect(shelf.locator('code.code').first()).toContainText('Les Misérables');
  await expect(shelf).toContainText('The returned bytes also include the payload padding and trailing checksum.');
  await disclosure.click();
  expect(Buffer.from('é', 'utf8').toString('hex')).toBe('c3a9');
  await expect(rows.nth(7).locator('td')).toHaveText(['7', '0xc3', 'UTF-8 lead byte', '3', '12', '14, 15']);
  await expect(rows.nth(8).locator('td')).toHaveText(['8', '0xa9', 'UTF-8 continuation byte', '9', '10', '16, 17']);

  const firstBook = shelf.getByRole('button', { name: /position 0 Pride and Prejudice/ });
  await firstBook.press('Enter');
  await expect(firstBook).toBeFocused();
  await expect(shelf.locator('code.code').first()).toContainText('Pride and Prejudice');
  await expect(shelf.locator('#shelf-packing')).toHaveJSProperty('open', true);
  await expect(rows.first().locator('td')).toHaveText(['0', '0x50', '"P"', '0', '5', '0, 1']);
});

test('direct-query work scales with the number of shelf positions', async ({ page }) => {
  await page.goto('./');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  for (const size of [16, 32, 128]) {
    await shelf.getByLabel('Shelf length', { exact: true }).selectOption(String(size));
    await expect(shelf.getByText(
      `For each direct query, the client sends ${size} selector ciphertexts and the server ` +
      `performs ${size} plaintext-by-ciphertext multiplications, one of each per shelf position.`
    )).toBeVisible();
  }
  await expect(shelf.getByText(/Past 64 the catalog is tiled/)).toBeVisible();
});

test('a seed draft survives shelf redraws until the student pins it', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const input = shelf.getByRole('textbox', { name: 'Run seed' });
  const pin = shelf.getByRole('button', { name: 'Pin this seed' });
  const status = shelf.locator('[data-role="seed-status"]');

  await input.fill('  catalog-classroom  ');
  const book = shelf.getByRole('button', { name: /^position 1 / });
  await book.press('Enter');
  await expect(book).toHaveAttribute('aria-pressed', 'true');
  await expect(book).toBeFocused();
  await expect(input).toHaveValue('  catalog-classroom  ');
  await expect(status).toContainText('Seeded from platform entropy.');

  await shelf.getByLabel('Record size', { exact: true }).selectOption('256');
  await expect(shelf.getByText(/^256 bytes \(/)).toBeVisible();
  await expect(input).toHaveValue('  catalog-classroom  ');
  await pin.press('Enter');
  await expect(status).toContainText('Pinned to "catalog-classroom"');
  await expect(input).toHaveValue('catalog-classroom');

  await input.fill('uncommitted-next-seed');
  await shelf.getByRole('button', { name: 'Back to platform entropy' }).press('Enter');
  await expect(status).toContainText('Seeded from platform entropy.');
  await expect(input).toHaveValue('');
  await expect(input).toBeFocused();
});

test('a rejected seed draft keeps its field error when the reader changes books', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const shelf = page.getByRole('tabpanel', { name: 'The Shelf' });
  const input = shelf.getByRole('textbox', { name: 'Run seed' });
  const pin = shelf.getByRole('button', { name: 'Pin this seed' });
  const warning = shelf.locator('#shelf-seed-error');

  await input.fill('   ');
  await pin.press('Enter');
  await expect(input).toBeFocused();
  await expect(input).toHaveAttribute('aria-invalid', 'true');

  const book = shelf.getByRole('button', { name: /^position 1 / });
  await book.press('Enter');
  await expect(book).toBeFocused();
  await expect(book).toHaveAttribute('aria-pressed', 'true');
  await expect(input).toHaveValue('   ');
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await expect(input).toHaveAccessibleDescription(/Enter a classroom seed to pin/);
  await expect(warning).toContainText('Enter a classroom seed to pin');
  await expect(shelf.locator('[data-role="seed-status"]')).toContainText('Seeded from platform entropy');
  const scan = await new AxeBuilder({ page }).include('#run-seed').include('#shelf-seed-error')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await input.fill('  classroom-example  ');
  await expect(input).not.toHaveAttribute('aria-invalid');
  await expect(warning).toBeEmpty();
  await pin.press('Enter');
  await expect(shelf.locator('[data-role="seed-status"]')).toContainText('Pinned to "classroom-example"');
  await expect(input).toHaveValue('classroom-example');
});
