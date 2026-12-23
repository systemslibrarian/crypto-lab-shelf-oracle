import {
  append,
  card,
  clear,
  disclose,
  el,
  kv,
  nextFrame,
  panelStatus,
  withFocusRestored,
  scroller,
  verdict,
} from './dom';
import type { Lab } from './state';
import { buildQuery, decodeAnswer, serverAnswer, type DecodedAnswer } from '../pir/pir';
import { maxBudgetBits, predictedBudgetBits, keyGen } from '../pir/bfv';
import { bytesToCoefficients, recordText } from '../pir/records';
import {
  assertExactArithmetic,
  makeParams,
  MODULI,
  RECORD_SIZES,
  SHELF_SIZES,
} from '../pir/params';
import { assessSecurity } from '../pir/security';
import { FAILURE_CODES, isPirError, PirError } from '../pir/errors';
import { Rng } from '../pir/rng';
import { shelfToPlaintexts } from '../pir/records';

/**
 * Act six: push it until it breaks, then read the failure codes.
 *
 * Three knobs, all of which move real arithmetic — the ciphertext modulus, the
 * record size and the shelf length. Two of them buy payload and cost budget; the
 * third buys budget and, past a point, crosses the only published modulus-bit
 * ceiling this lab compares against.
 *
 * The diagnostic performs a real classroom retrieval. At the smallest modulus
 * some workloads still decode. Report the measured rounding margin, checksum
 * and coefficient checks according to what happened in the run.
 */

interface Failure {
  code: string;
  detail: string;
}

interface DiagnosticResult {
  tone: 'pass' | 'fail' | 'info';
  label: string;
  detail: string;
}

interface PanelState {
  decoded: DecodedAnswer | null;
  text: string;
  running: boolean;
  /**
   * A failure raised by the RETRIEVE button, and only that button.
   *
   * Kept separate from `tripResult` because the two are different events with
   * different meanings, and one field for both meant that pressing a demo
   * failure-code button silently replaced the retrieval verdict at the top of the
   * panel with a red failure that retrieval never produced.
   */
  runFailure: Failure | null;
  /** An observed outcome from one of the four diagnostic controls. */
  tripResult: DiagnosticResult | null;
  tripRunning: boolean;
  tripGeneration: number;
  /** Why the last retrieval was thrown away, or null if none was. */
  retired: string | null;
  /** True when what was retired was a retrieval still in flight, not a result. */
  retiredInFlight: boolean;
  /** Monotonic identity for the exact settings/selection allowed to finish. */
  generation: number;
}

const state: PanelState = {
  decoded: null,
  text: '',
  running: false,
  runFailure: null,
  tripResult: null,
  tripRunning: false,
  tripGeneration: 0,
  retired: null,
  retiredInFlight: false,
  generation: 0,
};

/**
 * Discard the retrieval, and REMEMBER WHY.
 *
 * The whole point of this panel is that a budget figure belongs to one exact
 * parameter set. Carrying a verdict across a modulus change would be the single
 * most misleading thing this page could do, so it is discarded — and the reason
 * is printed, because a silently empty panel reads as "not run yet".
 */
function clearTrip(): void {
  state.tripGeneration += 1;
  state.tripResult = null;
  state.tripRunning = false;
}

export function resetNoise(reason?: string): void {
  state.generation += 1;
  // `|| state.retired` matters: after the first retirement there is no result
  // left to guard on, so without it a SECOND parameter change would leave the
  // first change's reason on screen — a retirement notice naming the wrong cause
  // is worse than none.
  // `state.running` is in here for the same reason the rest are: a reader who
  // pressed Retrieve and watched "Encrypting, folding, decoding…" then changed
  // the selection used to be left with "Not run yet", which is the one reading
  // this panel is built to prevent. The run was discarded, and that is worth a
  // sentence even though it never produced a verdict to discard.
  if (state.decoded || state.runFailure || state.retired || state.running) {
    state.retired = reason ?? null;
    if (state.decoded || state.runFailure || state.running) {
      state.retiredInFlight = state.running;
    }
  }
  state.decoded = null;
  state.text = '';
  state.runFailure = null;
  clearTrip();
  state.running = false;
}

export function renderNoise(root: HTMLElement, lab: Lab): void {
  const s = lab.snapshot();
  const assessment = assessSecurity(s.params);
  clear(root);

  append(
    root,
    card('Push it until it breaks', [
      el(
        'p',
        { class: 'lede' },
        `Each folded record can contribute noise, including a record multiplied by an encrypted zero. ` +
          `A longer shelf, larger records, or a smaller modulus can shrink the decoding margin. ` +
          `At zero the diagnostic no longer guarantees correct rounding throughout the ring. The decoded ` +
          `record must still be checked: an unused coefficient can be wrong even when the record bytes match.`
      ),
      el('div', { class: 'controls' }, [
        el('div', { class: 'field' }, [
          el('label', { for: 'noise-modulus' }, 'Ciphertext modulus q'),
          el(
            'select',
            { id: 'noise-modulus', 'data-role': 'modulus' },
            MODULI.map((option) =>
              el(
                'option',
                { value: option.logQ, selected: option.logQ === s.modulus.logQ },
                `${option.label} (${option.q})`
              )
            )
          ),
        ]),
        el('div', { class: 'field' }, [
          el('label', { for: 'noise-record' }, 'Record size'),
          el(
            'select',
            { id: 'noise-record', 'data-role': 'record' },
            RECORD_SIZES.map((size) =>
              el('option', { value: size, selected: size === s.recordBytes }, `${size} bytes`)
            )
          ),
        ]),
        el('div', { class: 'field' }, [
          el('label', { for: 'noise-shelf' }, 'Shelf length N'),
          el(
            'select',
            { id: 'noise-shelf', 'data-role': 'shelf' },
            SHELF_SIZES.map((size) =>
              el('option', { value: size, selected: size === s.shelfSize }, `${size} records`)
            )
          ),
        ]),
        el(
          'button',
          {
            class: 'btn btn-primary',
            type: 'button',
            'data-role': 'run',
            'aria-busy': state.running ? 'true' : undefined,
            'aria-disabled': state.running ? 'true' : undefined,
          },
          'Retrieve at these settings'
        ),
      ]),
      el('div', { 'data-role': 'out' }, runOutput(lab)),
    ])
  );

  append(
    root,
    card('Parameter bit sizes compared with a published table', [
      assessment.atOrBelow128BitCeiling
        ? verdict('pass', [el('strong', {}, 'At or below the comparison ceiling. '), assessment.summary])
        : verdict('info', [
            el('strong', {}, 'Above the comparison ceiling. '),
            assessment.summary,
            ' Classroom retrieval is still available at this setting.',
          ]),
      kv([
        ['Ring degree n', String(s.params.n)],
        ['log2 q (ceiled)', String(assessment.logQ)],
        ['128-bit ceiling for this n', assessment.ceiling128 === null ? 'not tabulated' : String(assessment.ceiling128)],
        ['Secret distribution', 'uniform ternary'],
        ['Error distribution', `centred binomial, eta = ${s.params.eta}, sigma = ${Math.sqrt(s.params.eta / 2).toFixed(3)}`],
        ['Budget display cap for this modulus', `${maxBudgetBits(s.params).toFixed(2)} bits`],
      ]),
      el(
        'p',
        { class: 'callout callout-caveat' },
        [
          el('strong', {}, 'What this comparison is worth. '),
          `The Homomorphic Encryption Security Standard (HomomorphicEncryption.org, November 2018) ` +
            `tabulates, for each ring degree, the largest modulus at which the underlying RLWE ` +
            `problem was estimated to reach a given security level using discrete-Gaussian error. ` +
            `This lab uses a centered-binomial law, so matching only n and the modulus bit length does ` +
            `not transfer that estimate. A row is from 2018, not a proof or a current estimate. It ` +
            `also says nothing about this implementation: the ` +
            `arithmetic here is not constant time, the secret key sits in ordinary browser memory, ` +
            `and none of it has been audited. This is a reference bit-size comparison only. It does ` +
            `not mean this page is secure, and it is not.`,
        ]
      ),
      budgetTable(lab),
    ])
  );

  append(root, card('The failure codes', failureLab()));

  const retrievalHeadline = noiseHeadline(s.selectedIndex, assessment.atOrBelow128BitCeiling);
  const diagnosticHeadline = state.tripRunning
    ? ' Diagnostic: checking retrieval at the smallest modulus.'
    : state.tripResult
      ? ` Diagnostic: ${state.tripResult.label}. ${state.tripResult.detail}`
      : '';
  announce(root, retrievalHeadline + diagnosticHeadline);

  bind(root, lab);
}

function noiseHeadline(index: number, atOrBelowCeiling: boolean): string {
  if (state.runFailure) return `${state.runFailure.code}: the retrieval was refused.`;
  const params = atOrBelowCeiling
    ? 'Modulus size at or below the published comparison ceiling.'
    : 'Reference comparison: modulus size above the published ceiling.';
  if (state.running) return `${params} Running a retrieval.`;
  if (state.decoded) {
    return state.decoded.failure
      ? `${params} ${state.decoded.failure.code}: the teaching decoder flagged this response.`
      : `${params} Retrieved position ${index} with ` +
        `${state.decoded.budgetBits.toFixed(2)} bits of budget left.`;
  }
  if (state.retired) return `${params} Previous result retired: ${state.retired}.`;
  return `${params} No retrieval run yet.`;
}

function runOutput(lab: Lab): HTMLElement {
  if (state.running) return el('p', { class: 'status-line' }, 'Encrypting, folding, decoding…');
  if (state.runFailure) {
    return verdict('fail', [
      el('span', { class: 'fail-code' }, state.runFailure.code),
      ' — ',
      state.runFailure.detail,
    ]);
  }
  if (!state.decoded) {
    return state.retired
      ? verdict('info', [
          el('strong', {}, 'Result retired: '),
          `${state.retired}. A noise budget belongs to one exact parameter set, so ` +
            (state.retiredInFlight
              ? `the retrieval already running was discarded rather than reported against settings ` +
                `it was not measured under.`
              : `the previous verdict was discarded rather than left beside settings it was not ` +
                `measured under.`),
        ])
      : el(
          'p',
          { class: 'status-line' },
          'Not run yet. Change a setting and retrieve, or retrieve at the defaults first for a baseline.'
        );
  }
  const s = lab.snapshot();
  const d = state.decoded;
  const entry = s.entries[s.selectedIndex];
  return el('div', {}, [
    d.failure
      ? verdict('fail', [
          el('span', { class: 'fail-code' }, d.failure.code),
          ' — the teaching decoder flagged this response. ',
          `Budget ${d.budgetBits.toFixed(2)} bits, ${d.outOfRange} coefficient(s) outside the ` +
            `encodable range, record checksum ${d.tagOk ? 'matches' : 'does not match'}.`,
        ])
      : verdict('pass', [
          el('strong', {}, `Retrieved position ${s.selectedIndex}: ${entry.title}. `),
          `Budget ${d.budgetBits.toFixed(2)} bits remaining; the record checksum matches.`,
        ]),
    el('h4', {}, 'What the client actually decoded'),
    el('code', { class: 'code' }, state.text || '(no printable text)'),
    kv([
      ['Measured budget', `${d.budgetBits.toFixed(2)} bits`],
      ['Six-sigma estimate', `${predictedBudgetBits(s.params, s.shelfSize).toFixed(2)} bits`],
      ['Coefficients out of range', `${d.outOfRange} of ${s.params.coeffsUsed}`],
      ['Record checksum', d.tagOk ? 'matches' : 'does not match'],
    ]),
    el(
      'p',
      { class: 'inline-note' },
      `The out-of-range count and the checksum check are things a real client could do for itself; this ` +
        `ground-truth budget diagnostic is not, because it needs the client's secret key AND the ` +
        `independently known teaching record. A real PIR client owns its decryption key but does ` +
        `not already have the requested record. Note how unequal the two client-side ` +
        `checks are: a coefficient can drift to another legal nibble, so the out-of-range count ` +
        `can be zero even when a changed payload fails the checksum check. The unkeyed checksum checks the ` +
        `decoded bytes for accidental corruption. A deployment chooses parameters for its expected ` +
        `workload and needs separate evidence to authenticate answers from an untrusted server.`
    ),
  ]);
}

/**
 * The predicted budget across every shelf length at the current settings.
 *
 * Prediction, clearly labelled: it is computed from N, the record size, t and
 * eta with no ciphertext involved. It is drawn so the shape — one bit of budget
 * per four-fold growth in the shelf — is visible before the reader spends a
 * click finding out.
 */
function budgetTable(lab: Lab): HTMLElement {
  const s = lab.snapshot();
  const table = el('table', { class: 'data' }, [
    el(
      'caption',
      {},
      `Modeled remaining margin at ${s.modulus.label}, ${s.recordBytes}-byte records. Six-sigma ` +
        `estimate from the parameters — no ciphertext involved. Actual success or failure is ` +
        `established only by decoding the response.`
    ),
    el(
      'thead',
      {},
      el('tr', {}, [
        el('th', { class: 'num' }, 'Shelf length'),
        el('th', { class: 'num' }, 'Modeled margin'),
        el('th', {}, 'Predicted risk'),
      ])
    ),
    el(
      'tbody',
      {},
      SHELF_SIZES.map((size) => {
        const bits = predictedBudgetBits(s.params, size);
        return el('tr', {}, [
          el('td', { class: 'num' }, String(size)),
          el('td', { class: 'num' }, `${bits.toFixed(2)} bits`),
          el(
            'td',
            {},
            bits <= 0
              ? el('span', { class: 'pill pill-bad' }, ['✕ high risk'])
              : bits < 3
                ? el('span', { class: 'pill pill-warn' }, ['⚠ thin'])
                : el('span', { class: 'pill pill-ok' }, ['✓ modeled margin'])
          ),
        ]);
      })
    ),
  ]);
  return scroller('Predicted budget by shelf length', table);
}

function failureLab(): HTMLElement {
  return el('div', {}, [
    el(
      'p',
      { class: 'lede' },
      `Three controls demonstrate REFUSALS: the protocol stops before it can produce an answer at all. ` +
        `The small-modulus control runs a retrieval at the current record size and shelf length. It reports ` +
        `what happened in that run. ` +
        `NOISE_BUDGET_EXHAUSTED is a REPORT after decoding. It flags a nonpositive measured margin, ` +
        `an out-of-range decoded coefficient in the record, or a record checksum mismatch. These checks answer ` +
        `different questions. This example does not authenticate the answer or establish database freshness.`
    ),
    el(
      'ul',
      { class: 'stack-list', role: 'list' },
      FAILURE_CODES.map((code) =>
        el('li', { role: 'listitem' }, [
          el('span', { class: 'fail-code' }, code),
          ' — ',
          FAILURE_BLURB[code],
        ])
      )
    ),
    el('div', { class: 'controls' }, [
      el(
        'button',
        { class: 'btn', type: 'button', 'data-role': 'trip-dim' },
        'Trip DIM_MISMATCH'
      ),
      el(
        'button',
        { class: 'btn', type: 'button', 'data-role': 'trip-index' },
        'Trip INDEX_OUT_OF_RANGE'
      ),
      el(
        'button',
        { class: 'btn', type: 'button', 'data-role': 'trip-param' },
        'Trip PARAM_UNSAFE'
      ),
      el(
        'button',
        { class: 'btn', type: 'button', 'data-role': 'trip-noise' },
        'Test smallest modulus'
      ),
      el('button', { class: 'btn', type: 'button', 'data-role': 'trip-clear' }, 'Clear'),
    ]),
    el(
      'div',
      { 'data-role': 'trip-out' },
      state.tripRunning
        ? el('p', { class: 'status-line' }, 'Running the small-modulus diagnostic…')
        : state.tripResult
        ? verdict(state.tripResult.tone, [
            el(state.tripResult.tone === 'fail' ? 'span' : 'strong',
              { class: state.tripResult.tone === 'fail' ? 'fail-code' : undefined },
              state.tripResult.label),
            ' — ',
            state.tripResult.detail,
          ])
        : el('p', { class: 'status-line' }, 'No diagnostic result. Choose a check above.')
    ),
    disclose('Which query rules does the server check?', [
      el(
        'p',
        {},
        `The direct path checks the query length. It does not check that the encrypted vector ` +
          `selects exactly one record. For a valid-length query the server returns an encrypted ` +
          `sum. Within the noise margin, the client decrypts it to the corresponding linear ` +
          `combination modulo 17.`
      ),
      el(
        'p',
        {},
        `Query privacy hides the selection from the server under the stated assumptions. A separate ` +
          `zero-knowledge proof could establish that a query meets a rule without revealing the ` +
          `selection. Authorization determines what a client may retrieve. A rate limit controls ` +
          `request frequency and does not establish either query validity or authorization.`
      ),
    ]),
  ]);
}

const FAILURE_BLURB: Record<string, string> = {
  NOISE_BUDGET_EXHAUSTED:
    'the decoded response failed a classroom check or the whole-ring rounding margin reached zero.',
  DIM_MISMATCH:
    'the query is not the same length as the shelf, so it would answer over a prefix or read past ' +
    'the end. Refused before any homomorphic work.',
  PARAM_UNSAFE:
    'the arithmetic guard refused settings whose intermediate values could exceed the range ' +
    'where JavaScript integers are exact.',
  INDEX_OUT_OF_RANGE: 'the requested shelf position does not exist.',
};

function bind(root: HTMLElement, lab: Lab): void {
  const modulus = root.querySelector<HTMLSelectElement>('[data-role="modulus"]');
  modulus?.addEventListener('change', () => {
    const chosen = MODULI.find((m) => m.logQ === Number(modulus.value));
    if (chosen) void lab.setModulus(chosen);
  });
  const record = root.querySelector<HTMLSelectElement>('[data-role="record"]');
  record?.addEventListener('change', () => void lab.setRecordBytes(Number(record.value)));
  const shelf = root.querySelector<HTMLSelectElement>('[data-role="shelf"]');
  shelf?.addEventListener('change', () => void lab.setShelfSize(Number(shelf.value)));

  root.querySelector<HTMLButtonElement>('[data-role="run"]')?.addEventListener('click', () => {
    void run(root, lab);
  });

  root.querySelector<HTMLButtonElement>('[data-role="trip-clear"]')?.addEventListener('click', () => {
    clearTrip();
    redraw(root, lab);
  });
  root.querySelector<HTMLButtonElement>('[data-role="trip-dim"]')?.addEventListener('click', () => {
    trip(root, lab, () => {
      const s = lab.snapshot();
      const half = Math.max(1, Math.floor(s.shelfSize / 2));
      const query = buildQuery(s.params, s.sk, 0, half, lab.random);
      serverAnswer(s.params, s.plaintexts, query.ciphertexts);
    });
  });
  root.querySelector<HTMLButtonElement>('[data-role="trip-index"]')?.addEventListener('click', () => {
    trip(root, lab, () => {
      const s = lab.snapshot();
      buildQuery(s.params, s.sk, s.shelfSize, s.shelfSize, lab.random);
    });
  });
  root.querySelector<HTMLButtonElement>('[data-role="trip-param"]')?.addEventListener('click', () => {
    trip(root, lab, () => {
      const s = lab.snapshot();
      // A modulus far past anything selectable, to reach the exactness guard.
      assertExactArithmetic({ ...s.params, q: 2 ** 44 });
    });
  });
  root.querySelector<HTMLButtonElement>('[data-role="trip-noise"]')?.addEventListener('click', () => {
    void tripNoise(root, lab);
  });
}

function trip(root: HTMLElement, lab: Lab, fn: () => void): void {
  clearTrip();
  try {
    fn();
    state.tripResult = {
      tone: 'info',
      label: 'Input accepted',
      detail: 'This check did not raise a refusal.',
    };
  } catch (e) {
    state.tripResult = isPirError(e)
      ? { tone: 'fail', label: e.code, detail: e.detail }
      : { tone: 'fail', label: 'UNEXPECTED', detail: String(e) };
  }
  redraw(root, lab);
}

/**
 * Run a real retrieval at the smallest modulus with a separate classroom
 * key and the current workload. Keep its outcome separate from the main result.
 */
async function tripNoise(root: HTMLElement, lab: Lab): Promise<void> {
  clearTrip();
  const generation = state.tripGeneration;
  const s = lab.snapshot();
  state.tripRunning = true;
  redraw(root, lab);
  let result: DiagnosticResult;
  try {
    const tiny = makeParams(MODULI[0].q, s.recordBytes);
    const rng = Rng.fromEntropy();
    const sk = keyGen(tiny, rng);
    const plaintexts = shelfToPlaintexts(s.records as Uint8Array[], tiny);
    const query = buildQuery(tiny, sk, s.selectedIndex, s.shelfSize, rng);
    const answer = serverAnswer(tiny, plaintexts, query.ciphertexts);
    const decoded = await decodeAnswer(
      tiny,
      sk,
      answer,
      s.recordBytes,
      bytesToCoefficients(s.records[s.selectedIndex], tiny.n)
    );
    result = decoded.failure
      ? { tone: 'fail', label: decoded.failure.code, detail: decoded.failure.detail }
      : {
          tone: 'pass',
          label: 'Decoded at the smallest modulus',
          detail: `${s.shelfSize} records at ${MODULI[0].label} with ${decoded.budgetBits.toFixed(2)} bits of measured margin. ` +
            'The record checksum matched and its coefficients were in range.',
        };
  } catch (e) {
    result = isPirError(e)
      ? { tone: 'fail', label: e.code, detail: e.detail }
      : { tone: 'fail', label: 'UNEXPECTED', detail: String(e) };
  }
  if (generation !== state.tripGeneration) return;
  state.tripRunning = false;
  state.tripResult = result;
  redraw(root, lab);
}

async function run(root: HTMLElement, lab: Lab): Promise<void> {
  if (state.running) return;
  const generation = state.generation;
  state.running = true;
  state.decoded = null;
  state.text = '';
  state.runFailure = null;
  state.retired = null;
  state.retiredInFlight = false;
  redraw(root, lab);
  await nextFrame();
  if (generation !== state.generation) return;

  const s = lab.snapshot();
  try {
    const query = buildQuery(s.params, s.sk, s.selectedIndex, s.shelfSize, lab.random);
    const answer = serverAnswer(s.params, s.plaintexts, query.ciphertexts);
    const decoded = await decodeAnswer(
      s.params,
      s.sk,
      answer,
      s.recordBytes,
      bytesToCoefficients(s.records[s.selectedIndex], s.params.n)
    );
    if (generation !== state.generation) return;
    state.decoded = decoded;
    state.text = recordText(decoded.bytes);
  } catch (e) {
    if (generation !== state.generation) return;
    state.decoded = null;
    state.text = '';
    state.runFailure =
      e instanceof PirError
        ? { code: e.code, detail: e.detail }
        : { code: 'UNEXPECTED', detail: String(e) };
  }
  if (generation !== state.generation) return;
  state.running = false;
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
  withFocusRestored(root, () => renderNoise(root, lab));
}
