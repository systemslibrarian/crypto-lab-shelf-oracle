import { append, card, clear, disclose, el, kv, panelStatus, scroller, verdict } from './dom';
import type { Lab, LabSnapshot } from './state';
import { RECORD_SIZES, SHELF_SIZES } from '../pir/params';
import { bytesToCoefficients, recordText, TAG_BYTES, toHex } from '../pir/records';
import { CATALOG_SIZE } from '../data/catalog';

const BLANK_SEED_ERROR = 'Enter a classroom seed to pin. Use Back to platform entropy to unpin.';

/**
 * Act one: the shelf.
 *
 * Everything downstream is about hiding WHICH of these the reader wants, so the
 * first thing to establish is that a record is a record — 512 bytes of catalog
 * text, not an availability bit. The nibble packing is shown from the actual
 * selected record rather than described, because "four bits per coefficient" is
 * a sentence and the numbers are a fact.
 */
export function renderShelf(root: HTMLElement, lab: Lab): void {
  const previousSeedInput = root.querySelector<HTMLInputElement>('#run-seed');
  const packingOpen = root.querySelector<HTMLDetailsElement>('#shelf-packing')?.open ?? false;
  clear(root);
  const s = lab.snapshot();
  const entry = s.entries[s.selectedIndex];
  const record = s.records[s.selectedIndex];

  append(
    root,
    card('Pick a book', [
      el(
        'p',
        { class: 'lede' },
        `${s.shelfSize} shelf positions of public-domain works. Choose the position to retrieve. ` +
          `Each method aims to hide that choice from the server under its own assumptions. The ` +
          `records are public, and the client still keeps cryptographic material private.`
      ),
      shelfControls(lab),
      el(
        'div',
        { class: 'shelf-grid', role: 'list', 'aria-label': 'Catalog shelf' },
        s.entries.map((item, index) =>
          el(
            'div',
            { role: 'listitem' },
            el(
              'button',
              {
                id: `shelf-item-${index}`,
                class: 'shelf-item',
                type: 'button',
                'aria-pressed': index === s.selectedIndex ? 'true' : 'false',
                'data-index': index,
              },
              [
                el('span', { class: 'shelf-pos' }, `position ${index}`),
                el('span', { class: 'shelf-title' }, item.title),
                el('span', { class: 'shelf-author' }, `${item.author} · ${item.year} · ${item.lcClass}`),
              ]
            )
          )
        )
      ),
    ])
  );

  append(
    root,
    card('The selected record', [
      el(
        'p',
        { class: 'lede' },
        `A successful query returns a fixed-size record. The preview shows its decoded catalog text. ` +
          `The returned bytes also include the payload padding and trailing checksum.`
      ),
      verdict('info', [
        el('strong', {}, `Position ${s.selectedIndex}: `),
        entry.title,
        ' / ',
        entry.author,
      ]),
      el('code', { class: 'code' }, recordText(record)),
      kv([
        ['Record size', `${s.recordBytes} bytes (${s.recordBytes - TAG_BYTES} payload + ${TAG_BYTES}-byte SHA-256 checksum)`],
        ['Plaintext coefficients', `${s.params.coeffsUsed} of ${s.params.n} (4 bits each)`],
        ['Record checksum', toHex(record.subarray(record.length - TAG_BYTES))],
        ['First 32 bytes', toHex(record, 32)],
      ]),
      el('p', { class: 'inline-note' }, 'The unkeyed checksum is the first 16 bytes of SHA-256 over the padded payload. It checks decoding and cannot authenticate a server response.'),
      packingDisclosure(record, s.params.coeffsUsed, packingOpen),
    ])
  );

  append(root, card('This run', runControls(lab)));

  // Preserve edits during a shelf redraw. A different active seed supersedes the draft.
  const seedInput = root.querySelector<HTMLInputElement>('#run-seed')!;
  if (previousSeedInput?.defaultValue === seedInput.defaultValue) {
    seedInput.value = previousSeedInput.value;
    if (previousSeedInput.getAttribute('aria-invalid') === 'true') {
      seedInput.setAttribute('aria-invalid', 'true');
      root.querySelector<HTMLElement>('#shelf-seed-error')!.textContent = BLANK_SEED_ERROR;
    }
  }

  announce(
    root,
    `Position ${s.selectedIndex} selected: ${entry.title} by ${entry.author}. ` +
      `Shelf of ${s.shelfSize}, ${s.recordBytes}-byte records. ` +
      (s.seed === null
        ? 'Randomness from platform entropy.'
        : `Run seed pinned to "${s.seed}" — the secret key is reproducible.`)
  );

  bind(root, lab);
}

function shelfControls(lab: Lab): HTMLElement {
  const s = lab.snapshot();
  const requested = s.pendingShelf ?? s;
  const recordSelect = el(
    'select',
    { id: 'shelf-record-size', 'data-role': 'record-size' },
    RECORD_SIZES.map((size) =>
      el('option', { value: size, selected: size === requested.recordBytes }, `${size} bytes`)
    )
  );
  const shelfSelect = el(
    'select',
    { id: 'shelf-size', 'data-role': 'shelf-size' },
    SHELF_SIZES.map((size) =>
      el('option', { value: size, selected: size === requested.shelfSize }, `${size} records`)
    )
  );

  return el('div', { class: 'controls' }, [
    el('div', { class: 'field' }, [
      el('label', { for: 'shelf-record-size' }, 'Record size'),
      recordSelect,
    ]),
    el('div', { class: 'field' }, [el('label', { for: 'shelf-size' }, 'Shelf length'), shelfSelect]),
    el('p', { id: 'shelf-config-error', class: 'inline-note', role: 'status' }, shelfRebuildStatus(s)),
    el(
      'p',
      { class: 'inline-note' },
      `For each direct query, the client sends ${s.shelfSize} selector ciphertexts and the server ` +
        `performs ${s.shelfSize} plaintext-by-ciphertext multiplications, one of each per shelf position.`
    ),
    s.shelfSize > CATALOG_SIZE
      ? el(
          'p',
          { class: 'inline-note' },
          `Past ${CATALOG_SIZE} the catalog is tiled: positions ${CATALOG_SIZE} and up repeat earlier ` +
            `titles. Measured error also depends on the record coefficients and the sampled encryption errors.`
        )
      : null,
  ]);
}

function shelfRebuildStatus(s: LabSnapshot): string {
  const pending = s.pendingShelf;
  if (!pending) return '';
  return `Preparing ${pending.shelfSize} records of ${pending.recordBytes} bytes. ` +
    `The displayed shelf still has ${s.shelfSize} records of ${s.recordBytes} bytes.`;
}

/**
 * The run's randomness, and the honest warning that goes with pinning it.
 *
 * The BFV and two-server exhibits use the lab's ChaCha20 stream. It is seeded
 * from `crypto.getRandomValues` by default. A pinned seed replays those draws.
 * The separate stateful exhibit takes its randomness from Web Crypto.
 *
 * It also makes the SECRET KEY reproducible, which is exactly why the warning
 * is not a footnote.
 */
function runControls(lab: Lab): HTMLElement[] {
  const s = lab.snapshot();
  return [
    el(
      'p',
      { class: 'lede' },
      `The BFV and two-server exhibits draw from a ChaCha20 stream checked against RFC 8439 ` +
        `test vectors. The separate Stateful Preprocessing exhibit always uses fresh Web Crypto ` +
        `randomness, even when the run seed is pinned.`
    ),
    el('div', { class: 'controls' }, [
      el('div', { class: 'field' }, [
        el('label', { for: 'run-seed' }, 'Run seed'),
        el('input', {
          type: 'text',
          id: 'run-seed',
          'data-role': 'seed',
          value: s.seed ?? '',
          placeholder: 'e.g. shelf-oracle',
          maxlength: '40',
          'aria-describedby': 'shelf-seed-error',
        }),
      ]),
      el('button', { class: 'btn', type: 'button', 'data-role': 'pin-seed' }, 'Pin this seed'),
      el(
        'button',
        { class: 'btn', type: 'button', 'data-role': 'unpin-seed', disabled: s.seed === null },
        'Back to platform entropy'
      ),
      el('button', { class: 'btn', type: 'button', 'data-role': 'new-key' }, 'Draw a new secret key'),
    ]),
    el('p', { id: 'shelf-seed-error', class: 'inline-note', role: 'status' }),
    el(
      'div',
      { 'data-role': 'seed-status' },
      s.seed === null
        ? verdict('pass', [
            el('strong', {}, 'Seeded from platform entropy. '),
            'The sampler draws the secret key from a ChaCha20 stream seeded by crypto.getRandomValues. ' +
              'There is no pinned classroom seed to replay this run.',
          ])
        : verdict('alarm', [
            el('strong', {}, `Pinned to "${s.seed}". `),
            'Anyone who knows this string can reproduce the BFV and two-server draws, including ' +
              'the BFV secret key. Use fictional data. Never use a public classroom seed for real keys.',
          ])
    ),
  ];
}

function packingDisclosure(record: Uint8Array, coeffsUsed: number, open: boolean): HTMLElement {
  const nonzero = bytesToCoefficients(record, coeffsUsed).reduce(
    (count, coefficient) => count + Number(coefficient !== 0),
    0
  );
  const rows = el('table', { class: 'data' }, [
    el('caption', {}, 'How the first sixteen UTF-8 bytes of this record map to polynomial coefficients.'),
    el(
      'thead',
      {},
      el('tr', {}, [
        el('th', {}, 'Byte'),
        el('th', { class: 'num' }, 'Value'),
        el('th', {}, 'ASCII character or UTF-8 byte role'),
        el('th', { class: 'num' }, 'Low nibble'),
        el('th', { class: 'num' }, 'High nibble'),
        el('th', {}, 'Coefficients'),
      ])
    ),
    el(
      'tbody',
      {},
      Array.from(record.subarray(0, 16), (byte, i) => {
        // The record is encoded UTF-8. An ASCII byte represents a character
        // directly. The bytes of a multibyte character supply parts of its encoding.
        const interpretation = byte < 0x80
          ? JSON.stringify(String.fromCharCode(byte))
          : (byte & 0xc0) === 0x80 ? 'UTF-8 continuation byte' : 'UTF-8 lead byte';
        return el('tr', {}, [
          el('td', { class: 'num' }, String(i)),
          el('td', { class: 'num' }, `0x${byte.toString(16).padStart(2, '0')}`),
          el('td', {}, interpretation),
          el('td', { class: 'num' }, String(byte & 0x0f)),
          el('td', { class: 'num' }, String(byte >> 4)),
          el('td', { class: 'num' }, `${2 * i}, ${2 * i + 1}`),
        ]);
      })
    ),
  ]);

  const details = disclose('How a record becomes a polynomial', [
    el(
      'p',
      {},
      `The plaintext modulus is t = 17, so one coefficient holds any value from 0 to 16. Records ` +
        `are packed four bits at a time and use only 0 to 15 — the seventeenth value is left ` +
        `unused on purpose, because a coefficient that comes back as 16 could not have been ` +
        `written by the encoder and is therefore proof that the answer decoded wrong. ` +
        `Non-ASCII characters occupy multiple UTF-8 bytes. Each byte gives two coefficients, low nibble first.`
    ),
    el(
      'p',
      { 'data-role': 'packing-summary' },
      `The record uses ${coeffsUsed} coefficient slots (two per byte), of which ${nonzero} are ` +
        `nonzero. The multiplication loop skips zero coefficients. Work depends on the actual ` +
        `nonzero coefficients, and the noise after multiplication also depends on their values ` +
        `and how the noise terms combine. Compare the measured margin in Noise Exhaustion.`
    ),
    scroller('Byte-to-coefficient packing table', rows),
  ], open);
  details.id = 'shelf-packing';
  return details;
}

function bind(root: HTMLElement, lab: Lab): void {
  root.querySelectorAll<HTMLButtonElement>('.shelf-item').forEach((button) => {
    button.addEventListener('click', () => {
      lab.setSelectedIndex(Number(button.dataset.index));
    });
  });
  async function updateShelf(change: () => Promise<void>): Promise<void> {
    const status = () => root.querySelector<HTMLElement>('#shelf-config-error');
    const currentStatus = status();
    try {
      const rebuilding = change();
      if (currentStatus) currentStatus.textContent = shelfRebuildStatus(lab.snapshot());
      await rebuilding;
    } catch {
      const { recordBytes, shelfSize } = lab.snapshot();
      const recordSize = root.querySelector<HTMLSelectElement>('#shelf-record-size');
      const shelfLength = root.querySelector<HTMLSelectElement>('#shelf-size');
      if (recordSize) recordSize.value = String(recordBytes);
      if (shelfLength) shelfLength.value = String(shelfSize);
      const error = status();
      if (error) {
        error.textContent =
          `Shelf rebuild did not finish. The previous shelf is still active: ${shelfSize} records of ${recordBytes} bytes. Choose a size again to retry.`;
      }
    }
  }

  const recordSelect = root.querySelector<HTMLSelectElement>('[data-role="record-size"]');
  recordSelect?.addEventListener('change', () => {
    void updateShelf(() => lab.setRecordBytes(Number(recordSelect.value)));
  });
  const shelfSelect = root.querySelector<HTMLSelectElement>('[data-role="shelf-size"]');
  shelfSelect?.addEventListener('change', () => {
    void updateShelf(() => lab.setShelfSize(Number(shelfSelect.value)));
  });

  const seedInput = root.querySelector<HTMLInputElement>('[data-role="seed"]')!;
  const seedError = root.querySelector<HTMLElement>('#shelf-seed-error')!;
  const unpin = root.querySelector<HTMLButtonElement>('[data-role="unpin-seed"]');
  async function changeSeed(seed: string | null): Promise<void> {
    const returnFocus = seed === null && document.activeElement === unpin;
    const previousKey = lab.snapshot().sk;
    seedInput.removeAttribute('aria-invalid');
    seedError.textContent = '';
    try {
      await lab.setSeed(seed);
    } catch {
      const currentStatus = root.querySelector<HTMLElement>('#shelf-seed-error')!;
      currentStatus.textContent = lab.snapshot().sk === previousKey
        ? 'Seed change did not finish. The previous seed and key are still active. Try again.'
        : 'Seed change did not finish. Check the active seed before trying again.';
      return;
    }
    const activeInput = root.querySelector<HTMLInputElement>('#run-seed')!;
    activeInput.value = activeInput.defaultValue;
    if (returnFocus && document.activeElement === document.body) {
      activeInput.focus({ preventScroll: true });
    }
  }
  seedInput.addEventListener('input', () => {
    if (seedInput.value.trim()) {
      seedInput.removeAttribute('aria-invalid');
      seedError.textContent = '';
    }
  });
  root.querySelector<HTMLButtonElement>('[data-role="pin-seed"]')?.addEventListener('click', () => {
    const value = seedInput.value.trim();
    if (!value) {
      seedInput.setAttribute('aria-invalid', 'true');
      seedError.textContent = BLANK_SEED_ERROR;
      seedInput.focus();
      return;
    }
    void changeSeed(value);
  });
  unpin?.addEventListener('click', () => {
    void changeSeed(null);
  });
  root.querySelector<HTMLButtonElement>('[data-role="new-key"]')?.addEventListener('click', () => {
    lab.regenerateKey();
  });
}

/**
 * Announce the panel's headline through the ONE live region `main.ts` created
 * before any render ran. `root` is the panel body; the region is its sibling.
 */
function announce(root: HTMLElement, text: string): void {
  if (root.parentElement) panelStatus(root.parentElement, text);
}
