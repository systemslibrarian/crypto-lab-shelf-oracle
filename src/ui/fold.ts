import { append, card, clear, disclose, el, kv, nextFrame, panelStatus, verdict, withFocusRestored } from './dom';
import type { Lab } from './state';
import {
  beginAnswer,
  buildQuery,
  decodeAnswer,
  finishAnswer,
  foldRecord,
  partialMessage,
  type AnswerState,
  type PirQuery,
} from '../pir/pir';
import {
  maxBudgetBits,
  noiseBudgetBits,
  predictedBudgetBits,
  traceCoefficient,
  decrypt,
  type Ciphertext,
} from '../pir/bfv';
import { coefficientsToBytes, recordText, toHex } from '../pir/records';
import { serializeCiphertext } from '../pir/serialize';

/**
 * Act three, and the one mechanism this lab exists to show.
 *
 * sum over i of  R_i * Enc(b_i)  =  Enc(R_index)
 *
 * The reader steps it. Every record on the shelf lights up as the server
 * multiplies it in — ALL of them, which is the cost of the privacy and the
 * reason PIR is linear in the database size. The accumulator's bytes churn and
 * stay unreadable. The measured noise budget can change at each step. And
 * until the chosen record is folded in, the running ciphertext decrypts to
 * literal zero, which is the most direct way to see that the sum is doing the
 * selecting.
 *
 * At the end, one decryption produces a record the server never identified.
 */

const DECODE_INTERRUPTED = 'The record checksum could not be completed. Choose Start over to try again.';

interface PanelState {
  query: PirQuery | null;
  answer: AnswerState | null;
  history: number[];
  finished: boolean;
  decoded: Awaited<ReturnType<typeof decodeAnswer>> | null;
  decodeInterrupted: boolean;
  busy: boolean;
  retired: string | null;
  /** Monotonic identity for the exact shelf/selection run allowed to finish. */
  generation: number;
}

const state: PanelState = {
  query: null,
  answer: null,
  history: [],
  finished: false,
  decoded: null,
  decodeInterrupted: false,
  busy: false,
  retired: null,
  generation: 0,
};

/**
 * Throw away the fold in progress, and REMEMBER WHY.
 *
 * A half-folded accumulator is a ciphertext under one key over one shelf. If the
 * shelf or the modulus moves under it, continuing would be arithmetic nonsense —
 * so the run restarts, and the panel says which parameter caused it rather than
 * silently snapping back to step 0.
 */
export function resetFold(reason?: string): void {
  state.generation += 1;
  // Cleared here too: `advance` returns early while `busy`, so a throw during a
  // fold would otherwise leave every control dead with no reachable way out.
  state.busy = false;
  // `|| state.retired` so a second change updates the reason, not just the first.
  if ((state.answer && state.answer.folded > 0) || state.retired) state.retired = reason ?? null;
  state.query = null;
  state.answer = null;
  state.history = [];
  state.finished = false;
  state.decoded = null;
  state.decodeInterrupted = false;
}

export function renderFold(root: HTMLElement, lab: Lab): void {
  const s = lab.snapshot();
  if (!state.query || state.query.ciphertexts.length !== s.shelfSize) {
    startRun(lab);
  }
  const query = state.query as PirQuery;
  const answer = state.answer as AnswerState;
  const current = finishAnswer(s.params, answer);
  const expected = partialMessage(s.params, s.plaintexts, query.plainSelection, answer.folded);
  const measured = answer.folded === 0 ? null : noiseBudgetBits(s.params, s.sk, current, expected);
  const ceiling = maxBudgetBits(s.params);
  const traceOpen = root.querySelector<HTMLDetailsElement>('[data-coefficient-trace]')?.open ?? false;

  clear(root);

  append(
    root,
    card('The homomorphic inner product', [
      el(
        'p',
        { class: 'lede' },
        `In this direct route the server scans all ${s.shelfSize} records, multiplying each one ` +
          `by its encrypted selector and adding the results. The client decrypts the sum. ` +
          `Index privacy relies on the encrypted selectors and the stated security model. ` +
          `See What It Does Not Hide for traffic the server and observers can still see.`
      ),
      el('div', { class: 'controls' }, [
        el(
          'button',
          {
            class: 'btn btn-primary',
            type: 'button',
            'data-role': 'step',
            'aria-disabled': state.finished || state.busy ? 'true' : undefined,
          },
          'Fold one record'
        ),
        el(
          'button',
          {
            class: 'btn',
            type: 'button',
            'data-role': 'step8',
            'aria-disabled': state.finished || state.busy ? 'true' : undefined,
          },
          'Fold eight'
        ),
        el(
          'button',
          {
            class: 'btn',
            type: 'button',
            'data-role': 'all',
            'aria-disabled': state.finished || state.busy ? 'true' : undefined,
          },
          'Fold the rest'
        ),
        el('button', { class: 'btn', type: 'button', 'data-role': 'reset' }, 'Start over'),
      ]),
      state.retired && answer.folded === 0
        ? verdict('info', [
            el('strong', {}, 'Fold restarted: '),
            `${state.retired}. A partly-folded accumulator belongs to one shelf under one key, so ` +
              `it was discarded rather than continued against different parameters.`,
          ])
        : null,
      el(
        'p',
        { class: 'status-line', 'data-role': 'progress' },
        `Records folded: ${answer.folded} of ${s.shelfSize}. ` +
          (answer.folded === 0
            ? 'The accumulator is empty.'
            : answer.folded < s.shelfSize
              ? 'The server is still reading the shelf.'
              : 'Every record has been multiplied in. The answer is one ciphertext.')
      ),
      el(
        'div',
        { class: 'ct-grid', role: 'list', 'aria-label': 'Records folded into the answer so far' },
        s.entries.map((_entry, i) =>
          el(
            'div',
            { role: 'listitem' },
            // Inert BY DESIGN and dressed to look it. These tiles report the
            // server's progress; there is nothing to click. `.ct-tile-static`
            // drops the pointer cursor and the hover repaint that the
            // interactive tiles on the Server's View carry, so a reader is not
            // invited to press something that does nothing.
            //
            // No `aria-label` either: `aria-label` is prohibited on an element
            // with no role, and axe reports that only in its `incomplete`
            // bucket, which is exactly why this gate asserts that bucket. And no
            // `title`, which would have put the book's name where only a mouse
            // could find it. Position and state are visible text, so the
            // accessible name and the rendering are the same thing.
            el(
              'div',
              {
                class: 'ct-tile ct-tile-static',
                'data-mark': i < answer.folded ? 'folded' : undefined,
              },
              [
                el('span', { class: 'ct-tile-idx' }, `#${i}`),
                i < answer.folded ? 'read' : 'waiting',
              ]
            )
          )
        )
      ),
    ])
  );

  append(
    root,
    card('The noise budget, measured', [
      measured === null
        ? el('p', { class: 'inline-note' }, 'The accumulator is empty. Fold a record to measure the rounding margin.')
        : budgetMeter(measured, ceiling),
      kv([
        ['Measured budget', measured === null ? 'Not measured yet' : `${measured.toFixed(2)} bits`],
        ['Ceiling for this modulus', `${ceiling.toFixed(2)} bits (log2 of Delta)`],
        [
          'Heuristic prediction',
          answer.folded === 0
            ? '—'
            : `${predictedBudgetBits(s.params, answer.folded).toFixed(2)} bits (six-sigma estimate)`,
        ],
        ['Budget history', state.history.length ? state.history.map((b) => b.toFixed(1)).join(' → ') : '—'],
      ]),
      el(
        'p',
        { class: 'inline-note' },
        `The classroom measurement compares the running ciphertext's residual under the secret key ` +
          `with an independently known plaintext. In a real retrieval the client does not already have ` +
          `that record. Microsoft SEAL computes its invariant budget without that expected plaintext. ` +
          `The six-sigma estimate uses the parameters and fold count, with independent ` +
          `products and uniform record nibbles as modeling assumptions. Check the decoded record and ` +
          `its checksum for the result of this run.`
      ),
      measured === null ? null : traceTable(lab, current, expected, traceOpen),
    ])
  );

  append(root, card('The running answer', [
    el(
      'p',
      { class: 'lede' },
      answer.folded === 0
        ? 'Nothing has been folded in yet.'
        : answer.folded <= indexOfOne(query)
          ? `The intended partial plaintext is zero. Each included selector encrypts zero, and each ` +
            `product can still contribute error. The readout below shows what rounding actually decoded.`
          : `The intended partial plaintext is the chosen record. All other included selectors ` +
            `encrypt zero. The readout below shows what rounding actually decoded.`
    ),
    measured === null ? null : el('code', { class: 'code code-dim' }, toHex(serializeCiphertext(s.params, current), 48) + ' …'),
    measured === null || state.decoded ? null : partialDecryption(lab, current, state.finished),
    answer.folded === s.shelfSize ? finalOutput(lab) : null,
  ]));

  append(
    root,
    card('What the server sees', [
      verdict('info', [
        el('strong', {}, 'The direct fold visits every record. '),
        `The server receives ${s.shelfSize} ciphertexts and multiplies each by the corresponding ` +
          `public record. This reports the work performed and the shape of the transcript.`,
      ]),
      el(
        'p',
        { class: 'callout callout-caveat' },
        `For fresh encryption randomness, the privacy argument relies on decision Ring-LWE in the ` +
          `stated model. Timing and request frequency are still visible. The two-server comparison ` +
          `uses a different assumption: the two servers must stay separate and never collude.`
      ),
      mechanismDisclosure(),
    ])
  );

  announce(
    root,
    measured === null
      ? 'No records folded. Rounding margin has not been measured.'
      : state.decodeInterrupted
      ? DECODE_INTERRUPTED
      : state.decoded
      ? state.decoded.failure
        ? `${state.decoded.failure.code}. The teaching decoder flagged the response.`
        : `Retrieved position ${s.selectedIndex}: ${s.entries[s.selectedIndex].title}. ` +
          `${measured.toFixed(2)} bits of noise budget left.`
      : state.finished
      ? `${answer.folded} of ${s.shelfSize} records folded in. Checking the decoded record.`
      : `${answer.folded} of ${s.shelfSize} records folded in. ` +
        `${measured.toFixed(2)} bits of noise budget remaining.`
  );

  bind(root, lab);
}

function indexOfOne(query: PirQuery): number {
  return Array.from(query.plainSelection).findIndex((b) => b === 1);
}

function budgetMeter(measured: number, ceiling: number): HTMLElement {
  const pct = Math.max(0, Math.min(100, (measured / ceiling) * 100));
  const health = measured <= 0 ? 'critical' : measured < 3 ? 'warning' : 'healthy';
  const label =
    health === 'healthy'
      ? 'Healthy'
      : health === 'warning'
        ? 'Warning — little rounding margin remains'
        : 'Exhausted — the strict rounding guarantee is lost';
  return el('div', { class: 'meter-row' }, [
    el(
      'div',
      {
        class: 'meter',
        'data-health': health,
        role: 'meter',
        'aria-valuenow': measured.toFixed(2),
        'aria-valuemin': '0',
        'aria-valuemax': ceiling.toFixed(2),
        'aria-label': 'Remaining noise budget in bits',
        'aria-valuetext': `${measured.toFixed(2)} of ${ceiling.toFixed(2)} bits — ${label}`,
      },
      el('span', { class: 'meter-fill', style: `width:${pct.toFixed(1)}%` })
    ),
    el('p', { class: 'meter-legend' }, [
      el('span', {}, [el('strong', {}, `${measured.toFixed(2)} bits`), ' remaining']),
      el('span', {}, label),
    ]),
  ]);
}

function traceTable(lab: Lab, current: Ciphertext, expected: Int32Array, open: boolean): HTMLElement {
  const s = lab.snapshot();
  const t = traceCoefficient(s.params, s.sk, current, expected, 0);
  const trace = disclose('Open the decryption identity for one coefficient', [
    el(
      'p',
      {},
      `Decryption computes c0 + c1·s, which equals Delta·m + e modulo q. The signal is a multiple ` +
        `of Delta. The residual is the signed difference from that signal. The actual decoder ` +
        `scales the phase by t / q and rounds to the nearest integer modulo t. It recovers m ` +
        `when the scaled phase is strictly within half a step of m modulo t.`
    ),
    kv([
      ['Delta = floor(q / t)', String(t.delta)],
      ['m (coefficient 0 of the true partial sum)', String(t.message)],
      ['Delta · m — the signal', String(t.signal)],
      ['c0 + c1·s — what decryption sees', String(t.recovered)],
      ['Signed difference from the encoded signal', String(t.error)],
      ['Scaled rounding residual modulo t', Number(t.roundingResidual.toPrecision(12)).toString()],
      ['Strict bound on its magnitude', 'less than 0.5'],
      [
        'decodes to',
        `${t.decoded} ${t.decoded === t.message ? '(correct)' : '(WRONG — the noise won)'}`,
      ],
    ]),
    el(
      'p',
      { class: 'inline-note' },
      `Every one of those numbers comes from the ciphertext currently on screen. Fold more records ` +
        `and see how the signed residual can grow or shrink while the encoded spacing stays fixed.`
    ),
  ], open);
  trace.setAttribute('data-coefficient-trace', '');
  trace.querySelector('summary')?.setAttribute('data-role', 'coefficient-trace-summary');
  return trace;
}

function partialDecryption(lab: Lab, current: Ciphertext, checkingFullResponse: boolean): HTMLElement {
  const s = lab.snapshot();
  const coefficients = decrypt(s.params, s.sk, current);
  const { bytes, outOfRange } = coefficientsToBytes(coefficients, s.recordBytes);
  const allZero = bytes.every((b) => b === 0);
  return el('div', {}, [
    el('h4', {}, checkingFullResponse
      ? 'Rounded bytes before the response checks'
      : 'Decrypted right now, mid-computation'),
    allZero
      ? verdict('info', 'The currently decoded record bytes are all zero.')
      : el('code', { class: 'code' }, recordText(bytes) || '(no printable text yet)'),
    outOfRange
      ? verdict('fail', `${outOfRange} decoded coefficient(s) are outside the record's nibble range.`)
      : null,
  ]);
}

function finalOutput(lab: Lab): HTMLElement {
  const s = lab.snapshot();
  const decoded = state.decoded;
  if (state.decodeInterrupted) {
    return el('div', { 'data-role': 'final' }, [
      el('h4', {}, 'The answer, decrypted'),
      verdict('fail', DECODE_INTERRUPTED),
    ]);
  }
  if (!decoded) {
    return el('p', { class: 'status-line' }, 'Decoding…');
  }
  const entry = s.entries[s.selectedIndex];
  return el('div', { 'data-role': 'final' }, [
    el('h4', {}, 'The answer, decrypted'),
    decoded.failure
      ? verdict('fail', [
          el('span', { class: 'fail-code' }, decoded.failure.code),
          ' — ',
          decoded.failure.detail,
        ])
      : verdict('pass', [
          el('strong', {}, 'Retrieved: '),
          `${entry.title} / ${entry.author}. Record checksum matches, every coefficient inside the ` +
            `encodable range, ${decoded.budgetBits.toFixed(2)} bits of budget to spare.`,
        ]),
    el('code', { class: 'code' }, recordText(decoded.bytes) || '(unreadable)'),
    el(
      'p',
      { class: 'inline-note' },
      `One ciphertext came back — the same size whichever record you asked for. That fixed ` +
        `response length is independent of the selected index. The unkeyed checksum checks the ` +
        `decoded record format. Answer authenticity would need separate evidence.`
    ),
  ]);
}

function mechanismDisclosure(): HTMLElement {
  return disclose('Why the sum selects, in three lines', [
    el(
      'p',
      {},
      `Write the query as b = (b_0, …, b_{N-1}) with b_index = 1 and every other entry 0. The ` +
        `server computes sum_i R_i · Enc(b_i). BFV is homomorphic for plaintext multiplication and ` +
        `for addition, so that ciphertext decrypts to sum_i R_i · b_i.`
    ),
    el(
      'p',
      {},
      `Each encrypted term decrypts to R_i · b_i: zero for b_i = 0 and R_index for the single ` +
        `b_i = 1. The server's sum remains a ciphertext; the client decrypts that encrypted result ` +
        `to recover the record within the valid noise margin. The server uses the same arithmetic ` +
        `for every encrypted selector.`
    ),
    el(
      'p',
      {},
      `Each term contributes R_i · e_i, where e_i is that ciphertext's own encryption error. ` +
        `Terms selected by encrypted zero can contribute error before the chosen record is reached. ` +
        `Signed errors can offset each other, so the measured margin can rise or fall even as the ` +
        `six-sigma model predicts higher typical noise for a longer fold.`
    ),
  ]);
}

function startRun(lab: Lab): void {
  const s = lab.snapshot();
  state.query = buildQuery(s.params, s.sk, s.selectedIndex, s.shelfSize, lab.random);
  state.answer = beginAnswer(s.params, s.shelfSize, state.query.ciphertexts.length);
  state.history = [];
  state.finished = false;
  state.decoded = null;
}

function bind(root: HTMLElement, lab: Lab): void {
  const step = (count: number): void => {
    void advance(root, lab, count);
  };
  root.querySelector<HTMLButtonElement>('[data-role="step"]')?.addEventListener('click', () => step(1));
  root.querySelector<HTMLButtonElement>('[data-role="step8"]')?.addEventListener('click', () => step(8));
  root.querySelector<HTMLButtonElement>('[data-role="all"]')?.addEventListener('click', () => {
    step(Number.MAX_SAFE_INTEGER);
  });
  root.querySelector<HTMLButtonElement>('[data-role="reset"]')?.addEventListener('click', () => {
    resetFold();
    state.retired = null;
    redraw(root, lab);
  });
}

async function advance(root: HTMLElement, lab: Lab, count: number): Promise<void> {
  if (state.busy || state.finished) return;
  const generation = state.generation;
  const s = lab.snapshot();
  const query = state.query as PirQuery;
  const answer = state.answer as AnswerState;
  state.busy = true;

  state.retired = null;
  let current: Ciphertext;
  let expected: Int32Array;
  try {
    const target = Math.min(s.shelfSize, answer.folded + count);
    while (answer.folded < target) {
      foldRecord(s.params, answer, s.plaintexts[answer.folded], query.ciphertexts[answer.folded]);
    }
    current = finishAnswer(s.params, answer);
    expected = partialMessage(s.params, s.plaintexts, query.plainSelection, answer.folded);
    state.history.push(noiseBudgetBits(s.params, s.sk, current, expected));
    if (state.history.length > 6) state.history.splice(0, state.history.length - 6);
    if (answer.folded === s.shelfSize) state.finished = true;
  } finally {
    // Always, even on a throw: `advance` refuses to run while `busy`, so leaving
    // it set would kill every control in the panel with no way back.
    state.busy = false;
  }

  if (state.finished) {
    redraw(root, lab);
    await nextFrame();
    try {
      const decoded = await decodeAnswer(s.params, s.sk, current, s.recordBytes, expected);
      // Never attach evidence from a retired run to the newer live snapshot.
      if (generation !== state.generation) return;
      state.decoded = decoded;
    } catch {
      if (generation !== state.generation) return;
      state.decodeInterrupted = true;
    }
  }
  redraw(root, lab);
}

/**
 * Announce the panel's headline through the ONE live region `main.ts` created
 * before any render ran. `root` is the panel body; the region is its sibling.
 */
function announce(root: HTMLElement, text: string): void {
  if (root.parentElement) panelStatus(root.parentElement, text);
}

/**
 * Re-render from an event handler WITHOUT throwing the keyboard reader away.
 *
 * A panel rebuilds its whole subtree, which destroys the control the reader is
 * standing on. `main.ts` wraps the renders IT drives; these are the ones the
 * panel drives itself — pressing a button, opening a disclosure, running a
 * measurement — and they are the majority.
 */
function redraw(root: HTMLElement, lab: Lab): void {
  withFocusRestored(root, () => renderFold(root, lab));
}
