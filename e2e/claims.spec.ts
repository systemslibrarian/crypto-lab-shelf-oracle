import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { createHash } from 'node:crypto';

test('an interrupted shelf startup offers a focused retry before enabling the exhibits', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const getRandomValues = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = () => {
      crypto.getRandomValues = getRandomValues;
      throw new DOMException('Classroom startup interruption', 'OperationError');
    };
  });
  await page.goto('.');
  const retry = page.getByRole('button', { name: 'Retry opening the shelf' });
  const shelfTab = page.getByRole('tab', { name: 'The Shelf' });
  await expect(page.locator('#shelf-startup-status')).toContainText('Could not prepare the shelf');
  await expect(shelfTab).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#shelf-startup')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await retry.press('Enter');
  await expect(shelfTab).toBeFocused();
  await expect(retry).toBeHidden();
  const shelf = page.locator('#panel-shelf');
  const size = shelf.locator('dt', { hasText: 'Record size' }).locator('xpath=following-sibling::dd[1]');
  await expect(size).toHaveText(/512 bytes/);
  await shelf.locator('#shelf-item-1').press('Enter');
  const text = await shelf.locator('.code').first().textContent();
  const payload = Buffer.alloc(496, 0x20);
  Buffer.from(text!, 'utf8').copy(payload);
  const checksum = createHash('sha256').update(payload).digest('hex').slice(0, 32);
  await expect(shelf.locator('dt', { hasText: 'Record checksum' }).locator('xpath=following-sibling::dd[1]'))
    .toHaveText(checksum);
});

/**
 * The claims suite: does the page tell the truth?
 *
 * This is a different question from "is the cryptography correct", which
 * `src/pir/*.test.ts` answers. A page can run a flawless protocol and still
 * print a number it did not measure, keep a verdict beside settings it was not
 * measured under, or claim a property it does not have.
 *
 * THE RULE THAT MAKES THESE TESTS WORTH ANYTHING: compare two values the PAGE
 * ITSELF printed, rather than asserting against a hardcoded string. A test that
 * re-derives the same expression the source uses will happily agree with a bug.
 *
 * BUT INTERNAL CONSISTENCY IS NOT ENOUGH — a page can be consistently wrong. So
 * this suite mixes three kinds of check, and says which is which at each site:
 *
 *   - CROSS-CHECK: two surfaces that must agree (the shelf's record text against
 *     the record the homomorphic fold returned; the query size in the Server's
 *     View against the same figure in the head-to-head table).
 *   - INDEPENDENT RE-DERIVATION: recompute a claim from the page's own printed
 *     inputs by a DIFFERENT route than the source takes (the ciphertext size
 *     from the printed ring parameters, where the source measures a serialized
 *     buffer; the budget ceiling from q and t, where the source calls
 *     `maxBudgetBits`).
 *   - PARTS-SUM-TO-WHOLE: the whole query is exactly N ciphertexts; the record
 *     is payload plus tag.
 *
 * Every navigation here is a real click on a real control, and every wait is on
 * a completion signal the page renders — never a fixed timeout. A single click
 * on this page can be sixty-four RLWE encryptions.
 */

const RE_BYTES = /([\d.]+)\s*(B|KiB|MiB)/;

/** Parse a byte figure the page printed back into a number of bytes. */
function parseBytes(text: string): number {
  const m = RE_BYTES.exec(text);
  if (!m) throw new Error(`no byte figure in: ${text}`);
  const value = parseFloat(m[1]);
  return m[2] === 'B' ? value : m[2] === 'KiB' ? value * 1024 : value * 1024 * 1024;
}

async function boot(page: Page): Promise<void> {
  page.setDefaultTimeout(60_000);
  await page.goto('.');
  await expect(page.locator('#panel-shelf .shelf-item')).toHaveCount(64);
}

async function openTab(page: Page, name: RegExp, panel: string): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.locator(panel)).toBeVisible();
  await expect(page.locator(panel)).not.toBeEmpty();
}

test.describe('the page tells the truth about what it retrieved', () => {
  test('CROSS-CHECK: the record the fold returns is the record the shelf shows', async ({ page }) => {
    await boot(page);
    await expect.soft(page.locator('.cl-hero-desc')).toContainText('classroom residual diagnostic', { timeout: 900 });
    await expect.soft(page.locator('.cl-hero-desc')).not.toContainText('measured invariant-noise budget', { timeout: 900 });
    // Two surfaces, produced by routes with nothing in common: the shelf reads
    // its own array, and the fold panel performs 64 plaintext-ciphertext
    // multiplications, 63 homomorphic additions and one decryption.
    await page.locator('#panel-shelf .shelf-item').nth(23).click();
    const shelfText = (await page.locator('#panel-shelf .code').first().innerText()).trim();
    expect(shelfText.length).toBeGreaterThan(60);

    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    await page.getByRole('button', { name: 'Fold one record' }).click();
    await expect(page.locator('#panel-fold [data-role="progress"]')).toContainText('1 of 64');
    const fold = page.locator('#panel-fold');
    await expect(fold).toContainText('The intended partial plaintext is zero', { timeout: 3000 });
    await expect(fold).toContainText('The currently decoded record bytes are all zero');
    await expect(fold).toContainText('The direct fold visits every record');
    await expect(fold).toContainText('the privacy argument relies on decision Ring-LWE');
    await expect(fold).not.toContainText('valid encryption of nothing');
    const identity = fold.locator('details').filter({ hasText: 'Open the decryption identity for one coefficient' });
    await identity.locator('summary').click();
    await expect(identity).toContainText('scales the phase by t / q');
    await expect(identity).toContainText('signed residual can grow or shrink');
    await expect(identity).toContainText('Scaled rounding residual modulo t');
    await expect(identity).toContainText('Strict bound on its magnitude');
    await identity.locator('summary').click();
    const selection = fold.locator('details').filter({ hasText: 'Why the sum selects, in three lines' });
    await selection.locator('summary').click();
    await expect(selection).toContainText('Signed errors can offset each other');
    await expect(page.locator('#panel-fold')).toContainText('8.49 bits (six-sigma estimate)');
    await expect(page.locator('#panel-fold')).toContainText('independent products and uniform record nibbles');
    await expect.soft(page.locator('#panel-fold')).toContainText('SEAL computes its invariant budget without that expected plaintext', { timeout: 900 });
    await page.getByRole('button', { name: 'Fold the rest' }).click();
    await expect(page.locator('#panel-fold')).toContainText('5.49 bits (six-sigma estimate)');
    await expect(page.locator('#panel-fold [data-role="final"] .verdict')).toBeVisible();
    const retrieved = (
      await page.locator('#panel-fold [data-role="final"] .code').innerText()
    ).trim();

    expect(retrieved).toBe(shelfText);
    await expect(page.locator('#panel-fold [data-role="final"] .verdict-pass')).toContainText(
      'Record checksum matches'
    );
    await expect(page.locator('#panel-fold [data-role="final"]')).toContainText(
      'Answer authenticity would need separate evidence.'
    );
    const accessibility = await new AxeBuilder({ page })
      .include('#panel-fold')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(accessibility.violations).toEqual([]);
  });

  test('CROSS-CHECK: the fold and the exhaustion panel agree on the budget ceiling', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    const foldCeiling = await page
      .locator('#panel-fold dt', { hasText: 'Ceiling for this modulus' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();

    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    const noiseCeiling = await page
      .locator('#panel-noise dt', { hasText: 'Budget display cap for this modulus' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();

    expect(parseFloat(foldCeiling)).toBeCloseTo(parseFloat(noiseCeiling), 2);
  });

  test('INDEPENDENT RE-DERIVATION: the ceiling is log2(floor(q/t)) from the printed ring', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /The Server's View/, '#panel-server');
    // The page prints its ring parameters. Recompute the ceiling from those,
    // by the definition, rather than by calling anything the source calls.
    const ring = await page
      .locator('#panel-server dt', { hasText: 'Ring' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    const n = Number(/n = (\d+)/.exec(ring)?.[1]);
    const q = Number(/q = (\d+)/.exec(ring)?.[1]);
    const t = Number(/t = (\d+)/.exec(ring)?.[1]);
    expect(n).toBe(1024);
    expect(q).toBeGreaterThan(0);
    expect(t).toBe(17);

    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    const printed = parseFloat(
      await page
        .locator('#panel-fold dt', { hasText: 'Ceiling for this modulus' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );
    expect(printed).toBeCloseTo(Math.log2(Math.floor(q / t)), 2);
  });

  test('INDEPENDENT RE-DERIVATION + PARTS-SUM-TO-WHOLE: the query is N ciphertexts', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /The Server's View/, '#panel-server');
    const ring = await page
      .locator('#panel-server dt', { hasText: 'Ring' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    const n = Number(/n = (\d+)/.exec(ring)?.[1]);
    const q = Number(/q = (\d+)/.exec(ring)?.[1]);

    const one = parseBytes(
      await page
        .locator('#panel-server dt', { hasText: 'One ciphertext' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );
    const whole = parseBytes(
      await page
        .locator('#panel-server dt', { hasText: 'Whole query' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );

    // Re-derivation: two components of n coefficients, each ceil(log2 q) bits.
    // The source measures a serialized buffer's `.length`; this recomputes the
    // size from the parameters the page printed, which is a different route.
    const derived = Math.ceil((2 * n * Math.ceil(Math.log2(q))) / 8);
    expect(one).toBeCloseTo(derived, -1);

    // Parts sum to whole: 64 shelf positions, 64 ciphertexts, nothing else.
    const tiles = await page.locator('#panel-server .ct-tile').count();
    expect(tiles).toBe(64);
    expect(whole / one).toBeCloseTo(tiles, 0);

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.getByLabel('Shelf length').selectOption('16');
    await openTab(page, /The Server's View/, '#panel-server');
    await expect(page.locator('#panel-server .ct-tile')).toHaveCount(16);
    const smallerQuery = parseBytes(
      await page
        .locator('#panel-server dt', { hasText: 'Whole query' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );
    expect(smallerQuery / one).toBeCloseTo(16, 0);
  });

  test('CROSS-CHECK: the head-to-head upload matches the Server’s View query size', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /The Server's View/, '#panel-server');
    const fromServerView = parseBytes(
      await page
        .locator('#panel-server dt', { hasText: 'Whole query' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );

    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.getByRole('button', { name: 'Run both' }).click();
    await expect(page.locator('#panel-versus table.data')).toBeVisible();
    const row = page.locator('#panel-versus tr', { hasText: 'Upload per query' });
    const lattice = parseBytes(await row.locator('td').nth(0).innerText());
    const xor = parseBytes(await row.locator('td').nth(1).innerText());

    // Same quantity, two panels, measured on two separate runs of the same
    // serializer. They are allowed to be the same size, not the same object.
    expect(lattice).toBeCloseTo(fromServerView, -1);

    // Independent re-derivation of the two-server upload: two masks of one bit
    // per shelf position.
    expect(xor).toBe(2 * Math.ceil(64 / 8));
  });

  test('seeded upload estimate is separate from the measured shelf query', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 910 });
    await boot(page);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    const note = page.locator('#panel-versus p').filter({ hasText: 'How seeded ciphertexts could reduce upload' });
    await expect(note).toContainText('210.0 KiB');
    await expect(note).toContainText('416.0 KiB');
    await expect(note).toContainText('The encryption error still needs private randomness.');
    await expect(note).toContainText('The reproducible lab seed also controls the key');
    const scan = await new AxeBuilder({ page }).include('#panel-versus').withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(scan.violations).toEqual([]);

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-size', '32');
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(note).toContainText('105.0 KiB');
    await expect(note).toContainText('208.0 KiB');
  });

  test('the XOR traffic explanation includes both servers and excludes network timing', async ({ page }) => {
    await boot(page);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    const panel = page.locator('#panel-versus');
    const explanation = panel.locator('details').filter({ hasText: 'Why the two-server' });
    await explanation.locator('summary').click();
    await expect(explanation).toContainText('Each XOR server receives one mask');
    await expect(explanation).toContainText('16 B of query payload');
    await expect(explanation).toContainText('1.0 KiB of reply payload');
    await expect(panel.locator('p').filter({ hasText: 'And the timings are browser timings' }))
      .toContainText('Network transfer and parallel-server latency are outside the measurement');

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-size', '32');
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(explanation).toContainText('8 B of query payload');
    await expect(explanation).toContainText('1.0 KiB of reply payload');
  });

  test('the collusion attack names the position that was actually selected', async ({ page }) => {
    await boot(page);
    await page.locator('#panel-shelf .shelf-item').nth(41).click();
    await expect(page.locator('#panel-shelf .verdict-info')).toContainText('Position 41');

    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.getByRole('button', { name: 'Run both' }).click();
    await expect(page.locator('#panel-versus table.data')).toBeVisible();
    await page.getByRole('button', { name: /Let the two servers compare notes/ }).click();
    await expect(page.locator('#panel-versus .verdict-alarm')).toContainText('position 41');
  });
});

test.describe('compressed-query expansion is executed and costed from this implementation', () => {
  async function runBoundedExpansion(page: Page, index = 41): Promise<void> {
    await boot(page);
    await page.fill('#run-seed', 'claims-compressed-query');
    await page.getByRole('button', { name: 'Pin this seed' }).click();
    await expect(
      page.locator('#panel-shelf [data-role="seed-status"] .verdict-alarm')
    ).toContainText('claims-compressed-query');
    await page.locator('#panel-shelf .shelf-item').nth(index).click();
    await openTab(page, /Compressed Query/, '#panel-expand');
    const run = page.getByRole('button', { name: 'Run direct and compressed queries' });
    await run.click();
    await expect(page.locator('#panel-expand [data-role="expansion-out"] .verdict-pass')).toContainText(
      'byte for byte'
    );
    await expect(page.getByRole('button', { name: 'Run direct and compressed queries' })).toBeFocused();
  }

  test('CROSS-CHECK: direct, expanded and shelf routes return the same selected record', async ({
    page,
  }) => {
    await boot(page);
    await page.fill('#run-seed', 'claims-compressed-record');
    await page.getByRole('button', { name: 'Pin this seed' }).click();
    await expect(
      page.locator('#panel-shelf [data-role="seed-status"] .verdict-alarm')
    ).toContainText('claims-compressed-record');
    await page.locator('#panel-shelf .shelf-item').nth(41).click();
    const shelfText = (await page.locator('#panel-shelf .code').first().innerText()).trim();

    await openTab(page, /Compressed Query/, '#panel-expand');
    await page.getByRole('button', { name: 'Run direct and compressed queries' }).click();
    await expect(page.locator('#panel-expand [data-role="expansion-out"] .verdict-pass')).toContainText(
      'byte for byte'
    );
    await expect(page.locator('#panel-expand .verdict-pass')).toContainText('unkeyed SHA-256 checksum matches on both paths');
    const expandedText = (
      await page.locator('#panel-expand [data-role="expanded-record"]').innerText()
    ).trim();
    expect(expandedText).toBe(shelfText);

    const budgetCaption = page.locator('#panel-expand caption', {
      hasText: 'Teaching noise-budget measurements',
    });
    await expect(budgetCaption).toContainText('client’s decryption key and the independently known expected plaintext');
    await expect(budgetCaption).toContainText('decryptor key without that reference plaintext');
    const accessibility = await new AxeBuilder({ page })
      .include('#panel-expand')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
      .analyze();
    expect(accessibility.violations).toEqual([]);

    const checks = page.locator('#panel-expand details', {
      hasText: 'Independent correctness checks',
    });
    await checks.locator('summary').click();
    await expect(checks).toContainText(`Plain record: ${shelfText}`);
    await expect(checks).toContainText(`Direct route: ${shelfText}`);
    await expect(checks).toContainText(`Compressed route, selected response: ${shelfText}`);
    await expect(page.locator('#panel-expand')).toContainText(
      'Block index 2 (0–3 across 4 blocks); index 9 within that block. Neither value is serialized as a plaintext field.'
    );
  });

  test('INDEPENDENT RE-DERIVATION: wire bytes, substitutions, operations and noise match the run', async ({
    page,
  }) => {
    await runBoundedExpansion(page);

    const ring = await page
      .locator('#panel-expand dt', { hasText: 'Ring' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    const n = Number(/n = (\d+)/.exec(ring)?.[1]);
    const q = Number(/q = (\d+)/.exec(ring)?.[1]);
    const digitText = await page
      .locator('#panel-expand dt', { hasText: 'Binary gadget' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    const digits = Number(/(\d+) digits/.exec(digitText)?.[1]);
    const ciphertextBytes = Math.ceil((2 * n * Math.ceil(Math.log2(q))) / 8);

    const costTable = page.locator('#panel-expand table', { hasText: 'Reusable setup sent once' });
    const exactBytes = async (label: string, cell: number): Promise<number> => {
      const text = await costTable.locator('tr', { hasText: label }).locator('td').nth(cell).innerText();
      return Number(/^(\d+) B/.exec(text)?.[1]);
    };
    const directUpload = await exactBytes('Per-query upload', 0);
    const compressedUpload = await exactBytes('Per-query upload', 1);
    const evaluationKeys = await exactBytes('Reusable setup sent once', 1);
    const firstCompressed = await exactBytes('First upload including setup', 1);
    const directResponse = await exactBytes('Response', 0);
    const compressedResponse = await exactBytes('Response', 1);

    expect(compressedUpload).toBe(4 * ciphertextBytes);
    expect(directUpload).toBe(64 * ciphertextBytes);
    expect(directResponse).toBe(ciphertextBytes);
    expect(compressedResponse).toBe(4 * ciphertextBytes);

    const traceRows = page.locator('#panel-expand table', { hasText: 'X → X^g' }).locator('tbody tr');
    await expect(traceRows).toHaveCount(4);
    // Header (16 B), then one uint16 Galois element and `digits` ciphertexts
    // for each of the four keys. This is a separate derivation from measuring
    // the serialized buffer in the implementation.
    expect(evaluationKeys).toBe(16 + 4 * (2 + digits * ciphertextBytes));
    expect(firstCompressed).toBe(evaluationKeys + compressedUpload);

    let totalSwitches = 0;
    let totalConvolutions = 0;
    for (let i = 0; i < 4; i += 1) {
      const cells = traceRows.nth(i).locator('td');
      const g = Number(await cells.nth(0).innerText());
      const shape = await cells.nth(1).innerText();
      const switches = Number(await cells.nth(2).innerText());
      const convolutions = Number(await cells.nth(3).innerText());
      const inputs = 2 ** i;
      expect(g).toBe(n / inputs + 1);
      expect(shape).toBe(`${inputs} → ${inputs * 2}`);
      expect(switches).toBe(inputs);
      expect(convolutions).toBe(inputs * digits * 2);
      const [adds, shifts] = (await cells.nth(4).innerText()).split(' / ').map(Number);
      expect(adds).toBe(2 * inputs);
      expect(shifts).toBe(2 * inputs);
      totalSwitches += switches;
      totalConvolutions += convolutions;
    }
    expect(totalSwitches).toBe(15);
    expect(totalConvolutions).toBe(15 * digits * 2);
    const costCell = async (label: string, cell: number): Promise<string> =>
      costTable.locator('tr', { hasText: label }).locator('td').nth(cell).innerText();
    expect(await costCell('Client query encryptions', 0)).toBe('64');
    expect(await costCell('Client query encryptions', 1)).toBe('4');
    expect(await costCell('Server record products', 0)).toBe('64');
    expect(await costCell('Server record products', 1)).toBe('64');
    expect(Number(await costCell('Server expansion key switches', 1))).toBe(4 * totalSwitches);
    expect(Number(await costCell('Exact key-switch convolutions', 1))).toBe(
      4 * totalConvolutions
    );

    const crossoverText = await page
      .locator('#panel-expand dt', { hasText: 'Amortized upload crossover' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    const crossover = Number(/query (\d+)/.exec(crossoverText)?.[1]);
    expect(crossover).toBe(Math.floor(evaluationKeys / (directUpload - compressedUpload)) + 1);

    const noiseTable = page.locator('#panel-expand table', {
      hasText: 'Selected compressed response',
    });
    const budget = async (label: string): Promise<number> =>
      parseFloat(
        await noiseTable.locator('tr', { hasText: label }).locator('td').innerText()
      );
    const directBudget = await budget('Direct answer');
    const compressedBudget = await budget('Selected compressed response');
    expect(compressedBudget).toBeGreaterThan(0);
    expect(compressedBudget).toBeLessThan(directBudget);

    await expect(page.locator('#panel-expand')).toContainText('does not claim sublinear server work');
    await expect(page.locator('#panel-expand')).toContainText(
      'Adding the four block folds has an inadequate, sample-dependent noise margin'
    );
    await expect(page.locator('#panel-expand')).toContainText('Discarded one-response trial');
    await expect(page.locator('#panel-expand')).toContainText(
      'requires an additional circular-security assumption'
    );
    await expect(
      page.locator('#panel-expand a[href="https://eprint.iacr.org/2024/1587"]')
    ).toContainText('Geelen and Vercauteren');
  });
});

test.describe('stateful preprocessing PIR executes the claims it prints', () => {
  const exactText = (value: string): RegExp =>
    new RegExp(`^${value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);

  const valueLocator = (page: Page, panel: string, label: string) =>
    page
      .locator(`${panel} dt`)
      .filter({ hasText: exactText(label) })
      .locator('xpath=following-sibling::dd[1]');

  const valueAfter = async (page: Page, panel: string, label: string): Promise<string> =>
    valueLocator(page, panel, label).innerText();

  const tableValueLocator = (page: Page, table: string, label: string) =>
    page
      .locator(`${table} th`)
      .filter({ hasText: exactText(label) })
      .locator('xpath=following-sibling::td[1]');

  const headBytes = (text: string): number[] =>
    [...text.matchAll(/\b[0-9a-f]{2}\b/g)].map((match) => Number.parseInt(match[0], 16));

  test('INDEPENDENT RE-DERIVATION: the fixed wire and both displayed equations match the run', async ({
    page,
  }) => {
    await boot(page);
    await page.locator('#panel-shelf .shelf-item').nth(23).click();
    await openTab(page, /Stateful PIR/, '#panel-stateful');
    await page.locator('#panel-stateful [data-role="stateful-setup"]').click();
    await page.locator('#panel-stateful [data-role="stateful-query"]').click();

    const indices = (await page
      .locator('#panel-stateful [data-role="stateful-server-indices"]')
      .innerText())
      .split(/\s*·\s*/)
      .map(Number);
    expect(indices).toHaveLength(8);
    indices.forEach((index, chunk) => {
      expect(Number.isInteger(index)).toBe(true);
      expect(Math.floor(index / 8)).toBe(chunk);
    });
    await expect(
      tableValueLocator(
        page,
        '#panel-stateful [data-role="stateful-server-transcript"]',
        'Canonical query'
      )
    ).toHaveText('8 B');
    await expect(
      tableValueLocator(
        page,
        '#panel-stateful [data-role="stateful-server-transcript"]',
        'Response'
      )
    ).toHaveText('512 B');

    const recovery = headBytes(
      await page.locator('#panel-stateful [data-role="stateful-recovery-equation"]').innerText()
    );
    expect(recovery).toHaveLength(32);
    for (let i = 0; i < 8; i += 1) {
      expect(recovery[i] ^ recovery[8 + i] ^ recovery[16 + i]).toBe(recovery[24 + i]);
    }
    const refresh = headBytes(
      await page.locator('#panel-stateful [data-role="stateful-refresh-equation"]').innerText()
    );
    expect(refresh).toHaveLength(24);
    for (let i = 0; i < 8; i += 1) {
      expect(refresh[i] ^ refresh[8 + i]).toBe(refresh[16 + i]);
    }
    await expect(page.locator('#panel-stateful [data-role="stateful-equations"]')).toContainText(
      'Recovery equation across all 512 bytes: yes'
    );
    await expect(page.locator('#panel-stateful [data-role="stateful-equations"]')).toContainText(
      'matches the retained hint'
    );
    await expect(page.locator('#panel-stateful [data-role="stateful-result"]')).toContainText(
      'Application bytes match the current database'
    );
    await expect(page.locator('#panel-stateful [data-role="stateful-query"]')).toBeFocused();
  });

  test('CROSS-CHECK: a cached repeat spends a distinct target and survives unrelated panel renders', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /Stateful PIR/, '#panel-stateful');
    await page.locator('#panel-stateful [data-role="stateful-setup"]').click();
    await page.locator('#panel-stateful [data-role="stateful-query"]').click();
    const firstEffective = Number(
      await valueAfter(page, '#panel-stateful', 'Effective target')
    );

    await page.locator('#panel-stateful [data-role="stateful-repeat"]').click();
    // The busy render deliberately keeps the preceding transcript visible.
    // Wait on the committed-request ledger, not on a value that can still be
    // the first exchange while the cover query is in flight.
    await expect(
      valueLocator(page, '#panel-stateful', 'Requests committed')
    ).toHaveText('2');
    await expect(
      valueLocator(page, '#panel-stateful', 'Local route')
    ).toHaveText('cached-cover');
    const coverEffective = Number(
      await valueAfter(page, '#panel-stateful', 'Effective target')
    );
    expect(coverEffective).not.toBe(firstEffective);
    expect(await valueAfter(page, '#panel-stateful', 'Requests committed')).toBe('2');
    expect(await valueAfter(page, '#panel-stateful', 'Unique effective targets spent')).toBe('2');
    await expect(page.locator('#panel-stateful [data-role="stateful-repeat"]')).toBeFocused();

    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    await openTab(page, /Stateful PIR/, '#panel-stateful');
    expect(await valueAfter(page, '#panel-stateful', 'Requests committed')).toBe('2');
    expect(await valueAfter(page, '#panel-stateful', 'Local route')).toBe('cached-cover');
  });

  test('stateful request-window diagnostics count parsed replies without another retrieval', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 910 });
    await boot(page);
    await openTab(page, /Stateful PIR/, '#panel-stateful');
    const panel = '#panel-stateful';
    await page.locator('#panel-stateful [data-role="stateful-setup"]').click();
    const query = page.locator('#panel-stateful [data-role="stateful-query"]');
    for (let attempt = 1; attempt <= 34; attempt += 1) {
      await query.click();
      await expect(valueLocator(page, panel, 'Requests committed')).toHaveText(String(attempt));
    }
    await expect(valueLocator(page, panel, 'Window slots used')).toHaveText('33 of 33');
    await expect(valueLocator(page, panel, 'Post-window diagnostic requests')).toHaveText('1');
    await expect(valueLocator(page, panel, 'Responses parsed')).toHaveText('34');
    await expect(valueLocator(page, panel, 'Unique effective targets spent')).toHaveText('33');
    await expect(page.locator('#panel-stateful [data-role="stateful-result"]')).toContainText('WINDOW_EXHAUSTED');
    await expect(page.locator('#panel-stateful')).toContainText('no record was returned');
    const accessibility = await new AxeBuilder({ page })
      .include('#panel-stateful [data-role="stateful-state-metrics"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(accessibility.violations).toEqual([]);
  });

  test('FAILURE EVIDENCE: a retained non-target update corrupts stale recovery before detection, then rebuilds', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /Stateful PIR/, '#panel-stateful');
    await page.locator('#panel-stateful [data-role="stateful-setup"]').click();
    await page.locator('#panel-stateful [data-role="stateful-update"]').click();

    const evidence = page.locator('#panel-stateful [data-role="stateful-update-evidence"]');
    await expect(evidence).toContainText(
      'This is not an ordinary application query and is not evidence for the independent-target privacy or availability claim',
    );
    for (const [label, value] of [
      ['Old record was retained as a replacement', 'yes'],
      ['New record actually differs', 'yes'],
      ['Old record still has a valid public tag', 'yes'],
      ['New record has a valid public tag', 'yes'],
      ['Stale recovery matches current diagnostic record', 'no'],
      ['Stale recovery public tag matches', 'no'],
      ['Snapshot digest detected the known update', 'yes'],
    ]) {
      await expect(
        valueLocator(
          page,
          '#panel-stateful [data-role="stateful-update-evidence"]',
          label
        )
      ).toHaveText(value);
    }
    await expect(page.locator('#panel-stateful [data-role="stateful-equations"] .verdict-pass')).toHaveCount(2);
    await expect(page.locator('#panel-stateful [data-role="stateful-result"]')).toContainText(
      'Application bytes do not match the current database'
    );
    await expect(page.locator('#panel-stateful [data-role="stateful-result"]')).toContainText(
      'public decode tag does not match'
    );
    await expect(page.locator('#panel-stateful .fail-code')).toHaveText('DATABASE_UPDATED:');
    await expect(
      page.locator('#panel-stateful [data-role="stateful-recover-update"]')
    ).toBeFocused();

    const executed = page.locator('#panel-stateful [data-role="stateful-executed-costs"]');
    await expect(executed.locator('tr', { hasText: 'Online requests sent' }).locator('td')).toHaveText('1');
    await expect(executed.locator('tr', { hasText: 'Online upload bytes' }).locator('td')).toHaveText('8 B');
    await expect(executed.locator('tr', { hasText: 'Online download bytes' }).locator('td')).toHaveText('512 B');
    await expect(executed.locator('tr', { hasText: 'Known-update digest bytes' }).locator('td')).toContainText('32768 B');

    await page.locator('#panel-stateful [data-role="stateful-recover-update"]').click();
    await expect(
      valueLocator(
        page,
        '#panel-stateful [data-role="stateful-update-evidence"]',
        'Recovered current bytes after full rebuild'
      )
    ).toHaveText('yes', { timeout: 30_000 });
    await expect(page.locator('#panel-stateful [data-role="stateful-result"]')).toContainText(
      'Application bytes match the current database'
    );
    await expect(page.locator('#panel-stateful [data-role="stateful-query"]')).toBeFocused();
  });

  test('INDEPENDENT RE-DERIVATION: the finite bound, crossover, codec and source limits are exact', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /Stateful PIR/, '#panel-stateful');

    const bound = await page.locator('#panel-stateful [data-role="stateful-bound"]').innerText();
    const match = /(\d+) × \(7\/8\)\^(\d+) = ([\d.e+-]+) ≈ 2\^(-?\d+(?:\.\d+)?)/i.exec(bound);
    expect(match).not.toBeNull();
    const queries = Number(match?.[1]);
    const hints = Number(match?.[2]);
    const printed = Number(match?.[3]);
    const printedLog2 = Number(match?.[4]);
    const independentlyDerived = queries * (7 / 8) ** hints;
    expect(printed).toBeCloseTo(independentlyDerived, 18);
    expect(printedLog2).toBeCloseTo(Math.log2(independentlyDerived), 2);
    expect(bound).toContain('selected independently of the secret PRF coordinates');

    const rows = page.locator('#panel-stateful [data-role="stateful-cost-table"] tbody tr');
    await expect(page.locator('#panel-stateful [data-role="stateful-cost-table"]'))
      .toContainText('In-window requests');
    await expect(page.locator('#panel-stateful'))
      .toContainText('1512.97 bytes per committed in-window request');
    await expect(page.locator('#panel-stateful'))
      .toContainText('does not tell you the cost per successful retrieval');

    await expect(rows).toHaveCount(3);
    for (const [rowIndex, queryCount] of [1, 2, 33].entries()) {
      const cells = rows.nth(rowIndex).locator('td');
      const exact = async (cell: number): Promise<number> =>
        Number(/^(\d+) B/.exec(await cells.nth(cell).innerText())?.[1]);
      const setup = await exact(0);
      const online = await exact(1);
      const total = await exact(2);
      const fullDatabase = await exact(4);
      expect(setup).toBe(64 * 512);
      expect(online).toBe(queryCount * (8 + 512));
      expect(total).toBe(setup + online);
      expect(fullDatabase).toBe(queryCount * 64 * 512);
    }
    await expect(page.locator('#panel-stateful')).toContainText(
      'retain this static public database after one download would need no PIR queries at all'
    );

    const adapted = page.locator('#panel-stateful details', {
      hasText: 'What is adapted, and what does not transfer',
    });
    await adapted.locator('summary').click();
    await expect(adapted).toContainText('uint64/protobuf');
    await expect(adapted).toContainText('O(N^ε) preprocessing-update time');
    await expect(adapted).toContainText(
      'optimal for its stated trade-off between server online time and client storage'
    );
    await expect(adapted.locator('a[href="https://eprint.iacr.org/2023/452"]')).toHaveCount(1);
    await expect(
      adapted.locator(
        'a[href="https://github.com/wuwuz/Piano-PIR-new/tree/f7107cfadc15a0ac3df20f0bc64f126bf359b702"]'
      )
    ).toHaveCount(1);
    await expect(adapted.locator('a[href="https://eprint.iacr.org/2022/1703"]')).toHaveCount(1);
    await expect(adapted.locator('a[href="https://eprint.iacr.org/2022/081"]')).toHaveCount(1);
  });
});

test.describe('the failure paths fire, and the page names the actual cause', () => {
  test('query length, validity and authorization describe separate checks', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    const summary = page.getByText('Which query rules does the server check?', { exact: true });
    await expect(summary).toBeVisible({ timeout: 2000 });
    await summary.press('Enter');
    const explanation = page.locator('details').filter({ has: summary });
    await expect(explanation).toContainText('checks the query length');
    await expect(explanation).toContainText('does not check that the encrypted vector selects exactly one record');
    await expect(explanation).toContainText('the server returns an encrypted sum');
    await expect(explanation).toContainText('the client decrypts it');
    await expect(explanation).toContainText('does not establish either query validity or authorization');
    const result = await new AxeBuilder({ page }).include('#panel-noise')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(result.violations).toEqual([]);
  });

  test('NOISE_BUDGET_EXHAUSTED is real: the same click succeeds at 2^26 and fails at 2^18', async ({
    page,
  }) => {
    await boot(page);
    await page.locator('#panel-shelf .shelf-item').nth(12).click();
    const truth = (await page.locator('#panel-shelf .code').first().innerText()).trim();

    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toBeVisible();
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toContainText('the record checksum matches');
    const good = (await page.locator('#panel-noise [data-role="out"] .code').innerText()).trim();
    expect(good).toBe(truth);

    // Only the modulus changes. Same shelf, same book, same button.
    await page.selectOption('#noise-modulus', '18');
    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"] .fail-code')).toHaveText(
      'NOISE_BUDGET_EXHAUSTED'
    );
    const bad = (await page.locator('#panel-noise [data-role="out"] .code').innerText()).trim();
    expect(bad).not.toBe(truth);

    // And the page names the cause it actually detected, not a generic message.
    const verdictText = await page.locator('#panel-noise [data-role="out"] .verdict-fail').innerText();
    expect(verdictText).toMatch(/record checksum does not match/);
    expect(verdictText).toContain('the teaching decoder flagged this response');
    await expect(page.locator('#panel-noise')).toContainText('an unused coefficient can be wrong even when the record bytes match');
    await expect(
      page.locator('#panel-noise dt', { hasText: 'Record checksum' }).locator('xpath=following-sibling::dd[1]')
    ).toHaveText('does not match');

    // The out-of-range count is asserted to be a NUMBER, not to be positive —
    // and that is the point. Just past the ceiling the failure is subtle: most
    // coefficients still decode correctly and the few that drift land on other
    // legal nibbles, so this count is often ZERO while the record is already
    // wrong. It is a weaker detector than the tag, and a test that demanded it
    // fire would be asserting a coincidence.
    const outOfRange = await page
      .locator('#panel-noise dt', { hasText: 'Coefficients out of range' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    expect(Number.isFinite(Number(outOfRange.split(' ')[0]))).toBe(true);
    expect(Number(outOfRange.split(' ')[0])).toBeGreaterThanOrEqual(0);
    const scan = await new AxeBuilder({ page }).include('#panel-noise [data-role="out"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('DIM_MISMATCH names both lengths, and they match the shelf on screen', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Trip DIM_MISMATCH' }).click();
    const text = await page.locator('#panel-noise [data-role="trip-out"]').innerText();
    expect(text).toContain('DIM_MISMATCH');
    // The two numbers in the message must be the half-shelf the button builds
    // and the real shelf length — checked against the shelf control's own value,
    // not against a constant.
    const shelfValue = Number(await page.locator('#noise-shelf').inputValue());
    const carried = Number(/carries (\d+) ciphertexts/.exec(text)?.[1]);
    const holds = Number(/holds (\d+) records/.exec(text)?.[1]);
    expect(holds).toBe(shelfValue);
    expect(carried).toBe(Math.floor(shelfValue / 2));
  });

  test('INDEX_OUT_OF_RANGE names the range the shelf actually has', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Trip INDEX_OUT_OF_RANGE' }).click();
    const text = await page.locator('#panel-noise [data-role="trip-out"]').innerText();
    expect(text).toContain('INDEX_OUT_OF_RANGE');
    const shelfValue = Number(await page.locator('#noise-shelf').inputValue());
    expect(text).toContain(`shelf position ${shelfValue} is outside 0 .. ${shelfValue - 1}`);
  });

  test('the reference advisory is distinct from the arithmetic refusal', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');

    await page.selectOption('#noise-modulus', '30');
    const advisory = page.locator('#panel-noise .verdict-info', { hasText: 'Above the comparison ceiling' });
    await expect(advisory).toBeVisible();
    const ceiling = await page
      .locator('#panel-noise dt', { hasText: '128-bit ceiling' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    await expect(advisory).toContainText(`log2 q = ${ceiling}`);
    await expect(advisory).toContainText('does not prove');
    const logQ = await page
      .locator('#panel-noise dt', { hasText: 'log2 q' })
      .locator('xpath=following-sibling::dd[1]')
      .innerText();
    expect(Number(logQ)).toBeGreaterThan(Number(ceiling));

    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    const outcome = page.locator('#panel-noise [data-role="out"] .verdict-pass');
    await expect(outcome).toContainText('the record checksum matches');
    const status = page.locator('#panel-noise').getByRole('status');
    await expect(status).toContainText('Reference comparison');
    await expect(status).toContainText('Retrieved position');
    await expect(status).not.toContainText('PARAM_UNSAFE');

    await page.getByRole('button', { name: 'Trip PARAM_UNSAFE' }).click();
    const text = await page.locator('#panel-noise [data-role="trip-out"]').innerText();
    expect(text).toContain('PARAM_UNSAFE');
    expect(text).toContain('2^53');
    await expect(outcome).toContainText('the record checksum matches');
    const scan = await new AxeBuilder({ page }).include('#panel-noise')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('the parameter verdict flips both ways with the modulus', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await expect(page.locator('#panel-noise .verdict-pass').first()).toContainText(
      'At or below the comparison ceiling'
    );
    await page.selectOption('#noise-modulus', '30');
    await expect(page.locator('#panel-noise .verdict-info', { hasText: 'Above the comparison ceiling' })).toBeVisible();
    await page.selectOption('#noise-modulus', '26');
    await expect(page.locator('#panel-noise .verdict-pass').first()).toContainText(
      'At or below the comparison ceiling'
    );
  });

  test('the six-sigma estimate is below the measured budget in this example', async ({
    page,
  }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toBeVisible();
    const measured = parseFloat(
      await page
        .locator('#panel-noise dt', { hasText: 'Measured budget' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );
    const predicted = parseFloat(
      await page
        .locator('#panel-noise dt', { hasText: 'Six-sigma estimate' })
        .locator('xpath=following-sibling::dd[1]')
        .innerText()
    );
    expect(predicted).toBeLessThan(measured);
    expect(measured - predicted).toBeLessThan(6);
  });
});

test.describe('the indistinguishability claim, measured', () => {
  test('the fixed experiment reports both observed counts and percentages', async ({
    page,
  }) => {
    test.setTimeout(300_000);
    await boot(page);
    await openTab(page, /The Server's View/, '#panel-server');
    await page.getByRole('button', { name: /Run 40 trials/ }).click();
    const observations = page.locator('#panel-server [data-role="trial-out"] .verdict-info');
    await expect(observations).toHaveCount(2);
    const fresh = await observations.filter({ hasText: 'Fresh randomness:' }).innerText();
    const reused = await observations.filter({ hasText: 'Reused randomness:' }).innerText();

    const freshHits = Number(/(\d+)\/(\d+) correct/.exec(fresh)?.[1]);
    const trials = Number(/(\d+)\/(\d+) correct/.exec(fresh)?.[2]);
    const reusedHits = Number(/(\d+)\/(\d+) correct/.exec(reused)?.[1]);
    expect(trials).toBe(40);

    // Reused randomness: exact, every time. Anything less means the broken mode
    // is not actually broken and the lesson is a lie.
    expect(reusedHits).toBe(trials);

    // Fresh randomness: 1 in 16 per trial. Ten or more of forty has probability
    // under 1 in 1000, so this is a real bound rather than a loose one.
    expect(freshHits).toBeLessThan(10);

    // CROSS-CHECK: the percentage the page prints must be the count it prints.
    const freshPct = parseFloat(/\(([\d.]+)%\)/.exec(fresh)?.[1] ?? 'NaN');
    expect(freshPct).toBeCloseTo((freshHits / trials) * 100, 1);
    const reusedPct = parseFloat(/\(([\d.]+)%\)/.exec(reused)?.[1] ?? 'NaN');
    expect(reusedPct).toBeCloseTo((reusedHits / trials) * 100, 1);
  });
});

test.describe('the negative claim, shown', () => {
  test('every observed query is the same size, and their times differ', async ({ page }) => {
    await boot(page);
    await page.getByLabel('Run seed').fill('observer-size-classroom-fixture');
    await page.getByRole('button', { name: 'Pin this seed' }).click();
    await expect(page.locator('[data-role="seed-status"]')).toContainText('observer-size-classroom-fixture');
    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    const log = page.locator('#panel-scope [data-role="log"]');
    for (let i = 0; i < 2; i += 1) {
      await page.getByRole('button', { name: /Query position/ }).press('Enter');
      await expect(page.locator('#panel-scope [data-role="log"] tbody tr')).toHaveCount(i + 1);
      await expect(log).toContainText('One shelf position observed');
      await expect(log.locator('.verdict-pass')).toHaveCount(0);
    }
    await page.getByRole('button', { name: 'Query a random book' }).press('Enter');
    await expect(log.locator('tbody tr')).toHaveCount(3);

    const rows = page.locator('#panel-scope [data-role="log"] tbody tr');
    const uploads: string[] = [];
    const downloads: string[] = [];
    const times: number[] = [];
    for (let i = 0; i < 3; i += 1) {
      const cells = rows.nth(i).locator('td');
      times.push(Number(await cells.nth(1).innerText()));
      uploads.push(await cells.nth(2).innerText());
      downloads.push(await cells.nth(3).innerText());
    }

    // The property the construction genuinely provides: fixed sizes.
    expect(new Set(uploads).size).toBe(1);
    expect(new Set(downloads).size).toBe(1);
    expect(parseBytes(uploads[0])).toBe(425_984);
    expect(parseBytes(downloads[0])).toBe(6_656);
    expect(times[0]).toBe(0);
    await expect(page.locator('#panel-scope')).toContainText('No packets are sent.');

    await expect(page.locator('#panel-scope [data-role="log"] .verdict-pass')).toContainText(
      'matching payload lengths across 2 different positions'
    );

    // The property it does NOT provide: occurrence and timing.
    expect(times[2]).toBeGreaterThan(times[0]);
    await expect(page.locator('#panel-scope [data-role="log"] .verdict-alarm')).toContainText(
      '3 queries happened'
    );
    const { violations } = await new AxeBuilder({ page }).include('#panel-scope [data-role="log"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(violations).toEqual([]);
  });

  test('observer query keeps keyboard focus and suppresses a duplicate while pending', async ({ page }) => {
    await boot(page);
    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    const panel = page.locator('#panel-scope');
    const query = panel.getByRole('button', { name: /Query position/ });
    const random = panel.getByRole('button', { name: 'Query a random book' });
    const rows = panel.locator('[data-role="log"] tbody tr');

    for (const [button, count] of [[query, 1], [random, 2]] as const) {
      await page.evaluate(() => {
        const request = window.requestAnimationFrame;
        window.requestAnimationFrame = (callback) => {
          window.requestAnimationFrame = request;
          window.addEventListener('resume-observer-query', () => request(callback), { once: true });
          return 0;
        };
      });
      await button.press('Enter');
      await expect(panel.getByRole('status')).toHaveText('Running a query.');
      await expect(button).toBeFocused();
      await expect(button).toHaveAttribute('aria-disabled', 'true');
      await page.keyboard.press('Enter');
      await expect(button).toBeFocused();
      await page.evaluate(() => window.dispatchEvent(new Event('resume-observer-query')));
      await expect(rows).toHaveCount(count);
      await expect(button).toBeFocused();
      await expect(button).toBeEnabled();
    }

    const scan = await new AxeBuilder({ page }).include('#panel-scope')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('clearing the observer log retires a query waiting to start', async ({ page }) => {
    await boot(page);
    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    const panel = page.locator('#panel-scope');
    await page.evaluate(() => {
      const request = window.requestAnimationFrame;
      window.requestAnimationFrame = (callback) => {
        window.requestAnimationFrame = request;
        window.addEventListener('resume-observer-query', () => request(callback), { once: true });
        return 0;
      };
    });

    const query = panel.getByRole('button', { name: /Query position/ });
    await query.press('Enter');
    await expect(panel.getByRole('status')).toHaveText('Running a query.');
    await panel.getByRole('button', { name: 'Clear the log' }).press('Enter');
    await page.evaluate(() => new Promise<void>((resolve) => {
      window.dispatchEvent(new Event('resume-observer-query'));
      window.requestAnimationFrame(() => window.requestAnimationFrame(() => resolve()));
    }));
    await expect(panel.getByRole('status')).toHaveText('The observer has seen no queries yet.');
    await expect(panel.locator('[data-role="log"] tbody tr')).toHaveCount(0);
    await expect(query).toBeEnabled();
    await query.press('Enter');
    await expect(panel.locator('[data-role="log"] tbody tr')).toHaveCount(1);
  });

  test('the claim table marks occurrence and timing as not hidden', async ({ page }) => {
    await boot(page);
    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    const table = page.locator('#panel-scope table.data').first();
    for (const property of ['That a query happened', 'When it happened', 'Who is asking']) {
      await expect(table.locator('tr', { hasText: property }).locator('.pill-bad')).toContainText(
        'NOT hidden'
      );
    }
    for (const property of ['Which record was requested', 'Sequence of requested indices']) {
      await expect(table.locator('tr', { hasText: property }).locator('.pill-ok')).toContainText(
        'Hidden by the protocol'
      );
    }

    // Direct query length reveals shelf size. The fixed comparison routes use
    // a public catalog size and have their own fixed query shapes.
    await expect(
      table.locator('tr', { hasText: 'The size of the database' }).locator('.pill-bad')
    ).toContainText('NOT hidden');
    await expect(table.locator('caption')).toContainText('but constant across indices');
    await expect(table.locator('caption')).toContainText('scales with shelf size');
    await expect(table.locator('caption')).toContainText('fixed, public 64-record catalog');
    const queryLength = table.getByRole('row').filter({ hasText: 'Query length' });
    await expect(queryLength).toContainText('one ciphertext per position on the current shelf');
    await expect(queryLength).toContainText('the compressed route sends four ciphertexts');
    await expect(queryLength).toContainText('the stateful route sends eight one-byte positions');
    const responseLength = table.getByRole('row').filter({ hasText: 'Response length' });
    await expect(responseLength).toContainText('496-byte padded payload and a 16-byte checksum');
    await expect(responseLength).toContainText('Lengths stay constant across indices at fixed parameters');
    for (const row of [queryLength, responseLength]) {
      await expect(row).toContainText('Visible, fixed across indices');
    }
    await expect(table.getByRole('row', { name: /Sequence of requested indices/ }))
      .toContainText('A pinned classroom seed reproduces these draws and the key.');
    await expect(table.getByRole('row', { name: /Query validity and authorization/ }))
      .toContainText('Not verified');

    const authenticity = table.getByRole('row').filter({ hasText: 'Answer authenticity' });
    await expect(authenticity).toContainText('Not verified');
    await expect(authenticity).toContainText('The unkeyed checksum checks decoding.');
    await expect(authenticity).toContainText('This lesson does not authenticate the server’s answer.');
    const { violations } = await new AxeBuilder({ page }).include('#panel-scope table.data')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(violations).toEqual([]);
  });
});

test.describe('verdict retirement', () => {
  test('changing a parameter retires the measurement AND says it was retired', async ({ page }) => {
    await boot(page);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.getByRole('button', { name: 'Run both' }).click();
    await expect(page.locator('#panel-versus table.data')).toBeVisible();

    // Change an input on another tab. The stale table must be GONE, and the
    // panel must say why — a result that vanishes silently is indistinguishable
    // from one that was never produced.
    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-record-size', '256');

    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(page.locator('#panel-versus table.data')).toHaveCount(0);
    await expect(page.locator('#panel-versus [data-role="out"]')).toContainText(
      'Measurements retired'
    );
    await expect(page.locator('#panel-versus [data-role="out"]')).toContainText(
      'the record size changed to 256 bytes'
    );
  });

  test('a retired comparison cannot report old bytes under a new shelf size', async ({ page }) => {
    await boot(page);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.evaluate(() => {
      const subtle = crypto.subtle;
      const digest = subtle.digest.bind(subtle);
      let release!: () => void;
      let started!: () => void;
      let completed!: () => void;
      const gate = new Promise<void>((resolve) => { release = resolve; });
      const firstStarted = new Promise<void>((resolve) => { started = resolve; });
      const firstCompleted = new Promise<void>((resolve) => { completed = resolve; });
      let pendingFirstDigest = true;
      Object.defineProperty(subtle, 'digest', {
        configurable: true,
        value: async (...args: Parameters<SubtleCrypto['digest']>) => {
          if (!pendingFirstDigest) return digest(...args);
          pendingFirstDigest = false;
          started();
          await gate;
          try {
            return await digest(...args);
          } finally {
            completed();
          }
        },
      });
      Object.assign(window, {
        comparisonDigestStarted: () => firstStarted,
        finishComparisonDigest: async () => { release(); await firstCompleted; },
      });
    });
    await page.getByRole('button', { name: 'Run both' }).click();
    await page.evaluate(() => (window as typeof window & {
      comparisonDigestStarted: () => Promise<void>;
    }).comparisonDigestStarted());
    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-size', '32');
    await expect(page.locator('#panel-shelf .shelf-item')).toHaveCount(32);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.evaluate(async () => {
      await (window as typeof window & {
        finishComparisonDigest: () => Promise<void>;
      }).finishComparisonDigest();
      await new Promise(requestAnimationFrame);
      await new Promise(requestAnimationFrame);
    });

    const panel = page.locator('#panel-versus');
    await expect(panel.locator('table.data')).toHaveCount(0);
    await expect(panel.locator('[data-role="out"]')).toContainText('the shelf length changed to 32 records');

    await panel.getByRole('button', { name: 'Run both' }).click();
    const upload = panel.locator('tr', { hasText: 'Upload per query' }).locator('td');
    await expect(upload.nth(0)).toContainText('208.0 KiB');
    await expect(upload.nth(1)).toContainText('8 B');
  });

  test('the comparison announces a failed direct retrieval separately from XOR', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.selectOption('#noise-modulus', '18');
    await openTab(page, /One Server vs Two/, '#panel-versus');
    const panel = page.locator('#panel-versus');
    await panel.getByRole('button', { name: 'Run both' }).click();
    const cells = panel.locator('tr', { hasText: 'Record returned correctly' }).locator('td');
    await expect(cells.nth(0)).toHaveText('no');
    await expect(cells.nth(1)).toHaveText('yes');
    await expect(panel.locator('[role="status"]')).toContainText('Direct RLWE PIR did not recover the record');
    await expect(panel.locator('[role="status"]')).toContainText('Two-server XOR PIR recovered it');
    const scan = await new AxeBuilder({ page }).include('#panel-versus')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('the exhaustion verdict is retired when the modulus moves under it', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toBeVisible();
    await page.selectOption('#noise-modulus', '24');
    await expect(page.locator('#panel-noise [data-role="out"]')).toContainText('Result retired');
    await expect(page.locator('#panel-noise [data-role="out"]')).toContainText(
      'the ciphertext modulus changed to 2^24'
    );
  });

  test('a retired retrieval cannot mix old bytes with a newly selected title', async ({ page }) => {
    // The companion of the fold test below, for the panel the finding was
    // actually observed in. `runOutput` pairs the decoded bytes it holds with
    // `s.entries[s.selectedIndex]` read live, so a completion that lands after
    // the selection moved used to print "Retrieved position <new>: <new title>"
    // and "tag intact" above the OLD record's text. Every guard in `run` was
    // removable with the whole suite still green before this.
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');

    // Hold the FIRST digest after this point — the integrity tag of the run
    // started next — until the selection has already moved underneath it.
    await page.evaluate(() => {
      const subtle = crypto.subtle;
      const original = subtle.digest.bind(subtle);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let delayed = false;
      Object.defineProperty(subtle, 'digest', {
        configurable: true,
        value: async (...args: Parameters<SubtleCrypto['digest']>) => {
          if (!delayed) {
            delayed = true;
            await gate;
          }
          return original(...args);
        },
      });
      (window as typeof window & { releaseOldDigest?: () => void }).releaseOldDigest = release;
    });

    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"]')).toContainText('Encrypting, folding, decoding');

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.locator('#panel-shelf .shelf-item').nth(5).click();
    await page.evaluate(() => {
      (window as typeof window & { releaseOldDigest?: () => void }).releaseOldDigest?.();
    });

    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    const out = page.locator('#panel-noise [data-role="out"]');
    await expect(out).toContainText('Result retired');
    await expect(out).toContainText('the selected shelf position changed to 5');
    // And it says a RUN was discarded, not a verdict: there was never a verdict.
    await expect(out).toContainText('the retrieval already running was discarded');
    // No pass verdict, and no decoded record body, because neither belongs to
    // the selection now on screen.
    await expect(out.locator('.verdict-pass')).toHaveCount(0);
    await expect(out.locator('.code')).toHaveCount(0);
  });

  test('a retired fold completion cannot mix old bytes with a newly selected title', async ({ page }) => {
    await boot(page);
    await page.evaluate(() => {
      const subtle = crypto.subtle;
      const original = subtle.digest.bind(subtle);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let delayed = false;
      Object.defineProperty(subtle, 'digest', {
        configurable: true,
        value: async (...args: Parameters<SubtleCrypto['digest']>) => {
          if (!delayed) {
            delayed = true;
            await gate;
          }
          return original(...args);
        },
      });
      (window as typeof window & { releaseOldDigest?: () => void }).releaseOldDigest = release;
    });

    const oldTitle = await page.locator('#panel-shelf .shelf-item').first().innerText();
    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    await page.getByRole('button', { name: 'Fold the rest' }).click();
    await expect(page.locator('#panel-fold').getByText('Decoding…', { exact: true })).toBeVisible();

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.locator('#panel-shelf .shelf-item').nth(1).click();
    const newTitle = await page.locator('#panel-shelf .shelf-item').nth(1).innerText();
    expect(newTitle).not.toBe(oldTitle);
    await page.evaluate(() => {
      (window as typeof window & { releaseOldDigest?: () => void }).releaseOldDigest?.();
    });

    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    await expect(page.locator('#panel-fold [data-role="final"]')).toHaveCount(0);
    await expect(page.locator('#panel-fold')).toContainText('selected shelf position changed to 1');
  });

  test('NO-OP GUARD: re-selecting the same book does NOT retire a fresh measurement', async ({
    page,
  }) => {
    await boot(page);
    await page.locator('#panel-shelf .shelf-item').nth(7).click();
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.getByRole('button', { name: 'Run both' }).click();
    await expect(page.locator('#panel-versus table.data')).toBeVisible();

    // Click the SAME shelf position again. Nothing has changed, so nothing may
    // be retired — otherwise a reader learns that results here are arbitrary
    // rather than parameter-dependent.
    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.locator('#panel-shelf .shelf-item').nth(7).click();
    await expect(page.locator('#panel-shelf .shelf-item').nth(7)).toHaveAttribute(
      'aria-pressed',
      'true'
    );

    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(page.locator('#panel-versus table.data')).toBeVisible();
    await expect(page.locator('#panel-versus [data-role="out"]')).not.toContainText(
      'Measurements retired'
    );

    // And selecting a DIFFERENT one does retire it, so the guard above is not
    // simply a broken listener.
    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.locator('#panel-shelf .shelf-item').nth(8).click();
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(page.locator('#panel-versus [data-role="out"]')).toContainText(
      'Measurements retired'
    );
  });
});

test.describe('the page is what it says it is', () => {
  /**
   * The `[hidden]` probe from §4.1.
   *
   * A class rule that sets `display` outranks the UA's `[hidden]` rule, so an
   * element can carry the attribute, be believed hidden by the code, and paint
   * anyway. This lab hit exactly that: `.panel { display: grid }` kept six
   * `[hidden]` tabpanels in the layout as zero-height grids, still in the tab
   * order. `#app [hidden] { display: none }` closes it, and this asserts the
   * OUTCOME rather than the rule.
   */
  test('every hidden panel is genuinely not displayed', async ({ page }) => {
    await boot(page);
    const states = await page.evaluate(() =>
      Array.from(document.querySelectorAll('[hidden]')).map((el) => ({
        id: el.id,
        display: getComputedStyle(el).display,
        rect: el.getBoundingClientRect().height,
      }))
    );
    expect(states.length).toBeGreaterThan(0);
    for (const s of states) {
      expect(s.display, `#${s.id} carries [hidden] but computes display: ${s.display}`).toBe('none');
      expect(s.rect).toBe(0);
    }
  });

  test('the honest-scope claims are on the page, not only in the README', async ({ page }) => {
    await boot(page);
    await expect(page.locator('.scope-note')).toContainText('Not production cryptography');
    await expect(page.locator('.scope-note')).toContainText('no network is involved');

    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    await expect(page.locator('#panel-scope')).toContainText('What this page does not prove');
    await expect(page.locator('#panel-scope')).toContainText('Schoolbook');
    await expect(page.locator('#panel-scope')).toContainText('No constant-time discipline');
  });

  test('pinning a seed warns that the secret key becomes reproducible', async ({ page }) => {
    await boot(page);
    await expect(page.locator('#panel-shelf [data-role="seed-status"] .verdict-pass')).toContainText(
      'platform entropy'
    );
    await page.fill('#run-seed', 'shelf-oracle');
    await page.getByRole('button', { name: 'Pin this seed' }).click();
    const warn = page.locator('#panel-shelf [data-role="seed-status"] .verdict-alarm');
    await expect(warn).toContainText('shelf-oracle');
    await expect(warn).toContainText('including the BFV secret key');
    await page.getByRole('button', { name: 'Back to platform entropy' }).click();
    await expect(page.locator('#panel-shelf [data-role="seed-status"] .verdict-pass')).toContainText(
      'platform entropy'
    );
  });

  test('a pinned seed makes the run reproducible, byte for byte', async ({ page }) => {
    // The claim the seed control makes, checked: the same seed must produce the
    // same ciphertexts. Two loads, one seed, one comparison of the bytes the
    // page itself printed.
    const headsFor = async (): Promise<string[]> => {
      await boot(page);
      await page.fill('#run-seed', 'reproducible-run');
      await page.getByRole('button', { name: 'Pin this seed' }).click();
      await openTab(page, /The Server's View/, '#panel-server');
      const tiles = page.locator('#panel-server .ct-tile');
      const out: string[] = [];
      for (let i = 0; i < 6; i += 1) out.push(await tiles.nth(i).innerText());
      return out;
    };
    const first = await headsFor();
    const second = await headsFor();
    expect(second).toEqual(first);
    // And the heads must not all be identical to each other, which would mean
    // the encryption stopped randomising rather than that the seed worked.
    expect(new Set(first).size).toBe(first.length);
  });
});

test.describe('the page does not fight the reader', () => {
  test('the eight-tab roving keyboard order includes Stateful PIR', async ({ page }) => {
    await boot(page);
    const shelf = page.getByRole('tab', { name: /The Shelf/ });
    await shelf.focus();

    for (const name of [
      /The Server's View/,
      /Homomorphic Selection/,
      /Compressed Query/,
      /Stateful PIR/,
    ]) {
      await page.keyboard.press('ArrowRight');
      const tab = page.getByRole('tab', { name });
      await expect(tab).toBeFocused();
      await expect(tab).toHaveAttribute('aria-selected', 'true');
    }
    await expect(page.locator('#panel-stateful')).toBeVisible();

    await page.keyboard.press('ArrowLeft');
    await expect(page.getByRole('tab', { name: /Compressed Query/ })).toBeFocused();
    await page.keyboard.press('End');
    await expect(page.getByRole('tab', { name: /What It Does Not Hide/ })).toBeFocused();
    await page.keyboard.press('Home');
    await expect(shelf).toBeFocused();
    await expect(page.locator('#panel-shelf')).toBeVisible();
  });

  test('activating a control keeps focus on it across the re-render', async ({ page }) => {
    // Every panel rebuilds its whole subtree on interaction, which destroys the
    // element the reader was standing on. Without focus restoration, pressing
    // Enter on a shelf item dropped focus to <body> and a keyboard reader had to
    // tab back through the entire document to reach the next book.
    await boot(page);
    const item = page.locator('#panel-shelf .shelf-item').nth(11);
    await item.focus();
    await page.keyboard.press('Enter');
    await expect(item).toHaveAttribute('aria-pressed', 'true');
    await expect(item).toBeFocused();

    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    const fold = page.getByRole('button', { name: 'Fold one record' });
    await fold.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#panel-fold [data-role="progress"]')).toContainText('1 of 64');
    await expect(fold).toBeFocused();
  });

  test('the live region is ONE node that survives every render', async ({ page }) => {
    // A role="status" built fresh on each render, with its text already inside
    // it, announces nothing: a screen reader reports changes to a region that was
    // already there. This asserts the node identity, not just its presence.
    await boot(page);
    const region = page.locator('#panel-shelf .live-status');
    await expect(region).toHaveCount(1);
    await page.evaluate(() => {
      const el = document.querySelector('#panel-shelf .live-status') as HTMLElement;
      el.dataset.witness = 'original';
    });
    const before = await region.innerText();

    await page.locator('#panel-shelf .shelf-item').nth(30).click();
    await expect(region).toHaveAttribute('data-witness', 'original');
    expect(await region.innerText()).not.toBe(before);
    expect(await region.innerText()).toContain('Position 30');

    // And exactly one per panel, never nested inside another live region.
    await openTab(page, /What It Does Not Hide/, '#panel-scope');
    await expect(page.locator('#panel-scope .live-status')).toHaveCount(1);
    expect(
      await page.evaluate(
        () => document.querySelectorAll('[role="status"] [role="status"]').length
      )
    ).toBe(0);
  });

  test('a demonstration failure code does not overwrite a real retrieval verdict', async ({
    page,
  }) => {
    // The two used one field, so pressing a Trip button replaced the retrieval
    // result at the top of the panel with a red failure retrieval never produced.
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.getByRole('button', { name: 'Retrieve at these settings' }).click();
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toContainText(
      'Retrieved position'
    );

    await page.getByRole('button', { name: 'Trip DIM_MISMATCH' }).click();
    await expect(page.locator('#panel-noise [data-role="trip-out"] .fail-code')).toHaveText(
      'DIM_MISMATCH'
    );
    // The retrieval verdict is still there and still says what it said.
    await expect(page.locator('#panel-noise [data-role="out"] .verdict-pass')).toContainText(
      'Retrieved position'
    );
    await expect(page.locator('#panel-noise [data-role="out"] .fail-code')).toHaveCount(0);
  });

  test('a small-modulus diagnostic can decode and reports a distinct result', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 850 });
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.selectOption('#noise-record', '128');
    await page.selectOption('#noise-shelf', '16');
    // Make this single classroom diagnostic run reproducible.
    await page.evaluate(() => {
      const original = crypto.getRandomValues.bind(crypto);
      crypto.getRandomValues = (array) => {
        crypto.getRandomValues = original;
        if (array === null) throw new TypeError('Expected a buffer');
        new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(0x2a);
        return array;
      };
    });
    const panel = page.locator('#panel-noise');
    const diagnostic = panel.getByRole('button', { name: 'Test smallest modulus' });
    const output = panel.locator('[data-role="trip-out"]');
    await diagnostic.press('Enter');
    await expect(output.locator('.verdict-pass')).toContainText('Decoded at the smallest modulus');
    await expect(output.locator('.verdict-pass')).toContainText('The record checksum matched');
    await expect(output.locator('.fail-code')).toHaveCount(0);
    await expect(panel.getByRole('status')).toContainText('Diagnostic: Decoded at the smallest modulus');
    await expect(panel.locator('[data-role="out"]')).toContainText('Not run yet');
    await expect(diagnostic).toBeFocused();
    const scan = await new AxeBuilder({ page }).include('#panel-noise')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('clear retires a small-modulus diagnostic that has not finished', async ({ page }) => {
    await boot(page);
    await openTab(page, /Noise Exhaustion/, '#panel-noise');
    await page.evaluate(() => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      let release!: () => void;
      let completed!: () => void;
      const gate = new Promise<void>((resolve) => { release = resolve; });
      const done = new Promise<void>((resolve) => { completed = resolve; });
      Object.defineProperty(crypto.subtle, 'digest', {
        configurable: true,
        value: async (...args: Parameters<SubtleCrypto['digest']>) => {
          await gate;
          try {
            return await digest(...args);
          } finally {
            completed();
          }
        },
      });
      Object.assign(window, { finishShelfDiagnostic: async () => { release(); await done; } });
    });

    const panel = page.locator('#panel-noise');
    const output = panel.locator('[data-role="trip-out"]');
    await panel.getByRole('button', { name: 'Test smallest modulus' }).click();
    await panel.getByRole('button', { name: 'Clear', exact: true }).click();
    await page.evaluate(async () => {
      const finish = (window as Window & { finishShelfDiagnostic?: () => Promise<void> }).finishShelfDiagnostic;
      if (!finish) throw new Error('Diagnostic gate was not initialized');
      await finish();
      await new Promise(requestAnimationFrame);
    });
    await expect(output).toContainText('No diagnostic result');
    await expect(output.locator('.fail-code')).toHaveCount(0);
  });

  test('a second parameter change updates the retirement reason, not just the first', async ({
    page,
  }) => {
    // The reason was latched on the first retirement, so after a second change the
    // panel named the wrong cause — worse than naming none.
    await boot(page);
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await page.getByRole('button', { name: 'Run both' }).click();
    await expect(page.locator('#panel-versus table.data')).toBeVisible();

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-record-size', '256');
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(page.locator('#panel-versus [data-role="out"]')).toContainText(
      'the record size changed to 256 bytes'
    );

    await openTab(page, /The Shelf/, '#panel-shelf');
    await page.selectOption('#shelf-size', '32');
    await openTab(page, /One Server vs Two/, '#panel-versus');
    await expect(page.locator('#panel-versus [data-role="out"]')).toContainText(
      'the shelf length changed to 32 records'
    );
    await expect(page.locator('#panel-versus [data-role="out"]')).not.toContainText(
      'the record size changed'
    );
  });

  test('the fold panel\'s progress tiles are inert and dressed as inert', async ({ page }) => {
    // They report the server's progress; there is nothing to click. A pointer
    // cursor and a hover repaint would promise otherwise.
    await boot(page);
    await openTab(page, /Homomorphic Selection/, '#panel-fold');
    const tiles = page.locator('#panel-fold .ct-tile');
    await expect(tiles).toHaveCount(64);
    expect(
      await page.evaluate(() =>
        Array.from(document.querySelectorAll('#panel-fold .ct-tile')).filter(
          (el) =>
            getComputedStyle(el).cursor === 'pointer' ||
            el.tagName === 'BUTTON' ||
            el.hasAttribute('tabindex') ||
            el.hasAttribute('title')
        ).length
      )
    ).toBe(0);
    // The interactive tiles on the other panel DO look interactive, so the check
    // above is not simply matching nothing.
    await openTab(page, /The Server's View/, '#panel-server');
    expect(
      await page.evaluate(
        () =>
          getComputedStyle(document.querySelector('#panel-server .ct-tile') as Element).cursor
      )
    ).toBe('pointer');
  });
});

test('the server view separates finite observations from its privacy assumption', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await boot(page);
  await openTab(page, /The Server's View/, '#panel-server');
  const panel = page.locator('#panel-server');
  await expect(panel).toContainText('No trials run yet. Baseline for a 16-position shelf is 6.3 percent.');
  await expect(panel.getByRole('button', { name: 'Run 40 trials against both' })).toBeVisible();
  await panel.locator('button[data-index="0"]').click();
  await expect(panel).toContainText('A uniformly random guess would hit 1 in 64 times on this shelf.');
  await expect(panel).toContainText('The separate experiment measures one method over 40 trials on a 16-position shelf.');
  await expect(panel).toContainText('No trials run yet.');
  const hit = panel.locator('.verdict-info').filter({ hasText: 'You guessed 0, and that is the one.' });
  await expect(hit).toBeVisible();
  await panel.locator('button[data-index="1"]').press('Enter');
  const miss = panel.locator('.verdict-info').filter({ hasText: 'You guessed 1. The 1 was at 0.' });
  await expect(miss).toBeVisible();
  await expect(miss).toContainText('A uniformly random guess would hit 1 in 64 times on this shelf.');
  await expect(panel).toContainText('No trials run yet.');
  await panel.getByText('Why independent randomness matters', { exact: true }).click();
  await expect(panel.getByText(/relies on decision Ring-LWE for the chosen parameters/)).toBeVisible();
  await expect(panel.getByText(/they do not establish a general detection rate/)).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('#panel-server')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
