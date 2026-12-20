import {
  append,
  card,
  clear,
  disclose,
  el,
  formatBytes,
  nextFrame,
  panelStatus,
  withFocusRestored,
  scroller,
  verdict,
} from './dom';
import type { Lab } from './state';
import { buildQuery, serverAnswer } from '../pir/pir';
import { serializeCiphertext, serializeQuery } from '../pir/serialize';

/**
 * Act seven: the negative claim, shown rather than asserted.
 *
 * PIR hides the index under its security model. It does not hide that a query
 * happened, when it happened, or how often. Saying that in a paragraph is the
 * "tell, not show" failure this fleet keeps finding, so instead the reader runs
 * several real queries for different books and watches an observer's log fill
 * up with rows that differ in TIME and are identical in SIZE — which is the
 * precise shape of what leaks and what does not.
 *
 * The fixed response length is genuinely a property of the construction here,
 * and it is separated from the properties that come from a deployment, because
 * conflating the two is how a demo ends up overclaiming.
 */

interface Observation {
  index: number;
  title: string;
  atMs: number;
  uploadBytes: number;
  downloadBytes: number;
}

interface PanelState {
  log: Observation[];
  pendingQuery: symbol | null;
  startedAt: number | null;
  retired: string | null;
}

const state: PanelState = { log: [], pendingQuery: null, startedAt: null, retired: null };

/**
 * Clear the observer log, and REMEMBER WHY.
 *
 * The log's whole claim is that every row is the same size. Mixing rows recorded
 * at different shelf lengths or record sizes would break that — the sizes would
 * differ for a reason that has nothing to do with the index — so a parameter
 * change clears it and says so.
 */
export function resetScope(reason?: string): void {
  // `|| state.retired` so a second change updates the reason, not just the first.
  if (state.log.length || state.pendingQuery || state.retired) state.retired = reason ?? null;
  state.pendingQuery = null;
  state.log = [];
  state.startedAt = null;
}

export function renderScope(root: HTMLElement, lab: Lab): void {
  clear(root);
  const s = lab.snapshot();

  append(
    root,
    card('What a network observer sees', [
      el(
        'p',
        { class: 'lede' },
        `Run local queries to model what a passive observer could see: request times and message ` +
          `sizes. No packets are sent. The table counts serialized protocol bytes, without network ` +
          `framing. The book column shows the client’s selection for comparison.`
      ),
      el('div', { class: 'controls' }, [
        el(
          'button',
          { class: 'btn btn-primary', type: 'button', 'data-role': 'query-random', 'aria-disabled': state.pendingQuery ? 'true' : undefined },
          'Query a random book'
        ),
        el(
          'button',
          { class: 'btn', type: 'button', 'data-role': 'query-selected', 'aria-disabled': state.pendingQuery ? 'true' : undefined },
          `Query position ${s.selectedIndex} again`
        ),
        el('button', { class: 'btn', type: 'button', 'data-role': 'clear-log' }, 'Clear the log'),
      ]),
      el('div', { 'data-role': 'log' }, logOutput()),
    ])
  );

  append(root, card('What is hidden, and by what', [claimTable(), forwardLinks(s.shelfSize)]));

  append(
    root,
    card('Honest scope', [
      el(
        'p',
        { class: 'callout callout-caveat' },
        [
          el('strong', {}, 'What this page does not prove. '),
          `It does not prove that RLWE is hard, that a PRF is secure, that these bounded parameters ` +
            `inherit a paper's theorem, or that a deployment built this way would be private. It ` +
            `demonstrates that three correctly formed single-server PIR routes return the requested ` +
            `record under their stated models, and it executes the distinct costs and state changes ` +
            `that make those claims possible.`,
        ]
      ),
      el(
        'p',
        { class: 'callout' },
        [
          el('strong', {}, 'What is real here. '),
          `The BFV key generation, encryption, decryption, plaintext-ciphertext multiplication and ` +
            `homomorphic addition; the bounded Galois substitutions, noisy key switching and exact ` +
            `NTT/CRT products; the negacyclic ring arithmetic; the ChaCha20 sampler and its RFC 8439 ` +
            `vectors; the Piano-style setup parities, eight-index online request, recovery and hint ` +
            `refresh; the noise measurement; the two-server XOR protocol; every displayed ` +
            `cryptographic-buffer byte count (taken by serializing) and browser timing. Modeled ` +
            `stateful-PIR operation counts are kept separate from measured browser timings. ` +
            `Transport framing and low-level instruction counts are not included.`,
        ]
      ),
      el(
        'p',
        { class: 'callout callout-danger' },
        [
          el('strong', {}, 'What is not production. '),
          `Schoolbook O(n²) record products remain; only dense expansion-key products use the ` +
            `new exact NTT/CRT. No constant-time discipline anywhere — and the direct server loop ` +
            `skips zero plaintext coefficients, so its running time depends on its own data. Ring ` +
            `degree 1024. Each query ciphertext expands to sixteen selectors, and four fixed blocks ` +
            `cover the 64-record catalog; there is no multi-dimensional indexing, modulus switching ` +
            `or seeded ciphertext compression. The 2018 HES table uses Gaussian error while this ` +
            `lab uses centred-binomial error, so the page makes only a modulus-bit comparison. The ` +
            `BFV secret key and stateful PIR hints live in ordinary browser memory. The bounded ` +
            `stateful construction is a static-public-database, honest-but-curious teaching ` +
            `adaptation: it does not provide answer integrity, freshness, rollback protection, ` +
            `traffic hiding or crash-safe state. Nothing has been audited. Every "server" is an ` +
            `object in this page.`,
        ]
      ),
      el('div', { id: 'decryption-feedback-research', class: 'callout callout-caveat' }, [
        el('strong', {}, 'Research update — 20 October 2026: decryption feedback'),
        el('p', {}, 'Ordinary encryption security (IND-CPA), correct decryption, and security when an adversary learns computation results (IND-CPA-D) are different guarantees. Choe, Kang and Stehlé report attacks on particular BFV/BGV configurations using heuristic correctness assumptions, with experiments in OpenFHE and HElib. Crafted operations can exceed heuristic noise bounds; two attacks recover keys, while a third breaks indistinguishability. Parameter tables and noise estimates alone do not establish security in this feedback model. This browser lab does not reproduce those attacks or establish that its implementation is vulnerable.'),
        el('p', {}, 'This PIR model assumes an honest-but-curious server. Both parties run locally; the displayed noise measurements and failure verdicts are teaching diagnostics, not messages to a remote server. A real deployment must analyze any disclosure of decrypted results or errors to an adversary.'),
        el('p', {}, [
          el('a', { href: 'https://eprint.iacr.org/2026/2546' }, 'New IND-CPA-D Attacks on BFV and BGV'),
          ' — received 19 October; revised 20 October 2026; accepted to ACM CCS 2026. Demonstrated results under specific attack-model conditions.',
        ]),
      ]),
      disclose('The construction, and where it comes from', [
        el(
          'p',
          {},
          `The direct protocol is SealPIR (Sebastian Angel, Hao Chen, Kim Laine and Srinath Setty, ` +
            `"PIR with Compressed Queries and Amortized Query Processing", IEEE Symposium on ` +
            `Security and Privacy, 2018) reduced to its direct one-hot form: the client encrypts a ` +
            `selection vector, the server takes a homomorphic inner product against its records, ` +
            `and one ciphertext comes back. The separate Compressed Query panel uses Microsoft ` +
            `SealPIR's client pre-scaling, algebraically equivalent to the paper's server-side ` +
            `inverse scale. It sends four fixed blocks, expands each over sixteen positions, uses ` +
            `that same inner product across all 64 records and returns four fixed responses.`
        ),
        el(
          'p',
          {},
          `The Stateful PIR panel is a bounded adaptation of Zhou, Park, Shi and Zheng's Piano ` +
            `(IEEE Symposium on Security and Privacy 2024; IACR ePrint 2023/452). A client-specific ` +
            `setup streams the static public database and retains secret parity hints. The server ` +
            `has no transformed ProcessDB artifact: online it receives eight compact indices, ` +
            `XORs eight records and returns one parity. The page does not transfer Piano's ` +
            `asymptotic, storage or malicious-server results to this 64-record adapter, and it does ` +
            `not implement the paper's separate hierarchical dynamic extension.`
        ),
        el(
          'p',
          {},
          `The encryption is BFV (Junfeng Fan and Frederik Vercauteren, "Somewhat Practical Fully ` +
            `Homomorphic Encryption", IACR ePrint 2012/144). The displayed measured budget is this ` +
            `lesson's ground-truth residual: it uses the client's secret key and the independently ` +
            `known teaching record. Microsoft SEAL's invariant-noise-budget routine instead derives ` +
            `its value from the ciphertext and decryptor key without needing a known record.`
        ),
        el(
          'p',
          {},
          `The two-server comparison implements Benny Chor, Oded Goldreich, Eyal Kushilevitz and ` +
            `Madhu Sudan, "Private Information Retrieval", FOCS 1995 — the basic XOR construction, ` +
            `run here over this lab's own records so the comparison is like for like. Oblivious ` +
            `Shelf and Patron Shield teach that scheme properly.`
        ),
        el(
          'p',
          {},
          `Modulus-bit ceilings are quoted from the Homomorphic Encryption Security Standard ` +
            `(HomomorphicEncryption.org, November 2018), uniform ternary secret, classical column. ` +
            `Its Gaussian error model differs from this lab's centred-binomial error, so its ` +
            `security estimates are not transferred here.`
        ),
      ]),
    ])
  );

  announce(
    root,
    state.pendingQuery
      ? 'Running a query.'
      : state.retired
        ? `Observer log retired: ${state.retired}.`
        : state.log.length === 0
          ? 'The observer has seen no queries yet.'
          : `The observer has seen ${state.log.length} quer${state.log.length === 1 ? 'y' : 'ies'}, ` +
          `with request times and serialized sizes in the log.`
  );

  bind(root, lab);
}

function logOutput(): HTMLElement {
  if (state.pendingQuery) return el('p', { class: 'status-line' }, 'Running a query…');
  if (state.log.length === 0) {
    return state.retired
      ? verdict('info', [
          el('strong', {}, 'Observer log retired: '),
          `${state.retired}. Every row in this log has to be recorded under the same parameters ` +
            `for the identical-size claim to mean anything, so the previous rows were discarded.`,
        ])
      : el(
          'p',
          { class: 'status-line' },
          'The observer has seen nothing yet. Run a few queries — try different books.'
        );
  }
  const sizes = new Set(state.log.map((o) => `${o.uploadBytes}/${o.downloadBytes}`));
  const distinctPositions = new Set(state.log.map((o) => o.index)).size;
  const table = el('table', { class: 'data' }, [
    el(
      'caption',
      {},
      'The observer’s log. The "book" column is what YOU know; the observer never had it.'
    ),
    el(
      'thead',
      {},
      el('tr', {}, [
        el('th', { class: 'num' }, '#'),
        el('th', { class: 'num' }, 'Local request time (ms)'),
        el('th', { class: 'num' }, 'Uploaded'),
        el('th', { class: 'num' }, 'Downloaded'),
        el('th', {}, 'Book (not observable)'),
      ])
    ),
    el(
      'tbody',
      {},
      state.log.map((o, i) =>
        el('tr', {}, [
          el('td', { class: 'num' }, String(i + 1)),
          el('td', { class: 'num' }, o.atMs.toFixed(0)),
          el('td', { class: 'num' }, formatBytes(o.uploadBytes)),
          el('td', { class: 'num' }, formatBytes(o.downloadBytes)),
          el('td', { class: 'code-dim' }, `${o.index} — ${o.title}`),
        ])
      )
    ),
  ]);

  return el('div', {}, [
    scroller('Observer log', table),
    verdict(
      sizes.size > 1 ? 'alarm' : distinctPositions > 1 ? 'pass' : 'info',
      sizes.size > 1
        ? [
            el('strong', {}, 'The sizes differ across rows. '),
            'Check that the rows use the same protocol and settings before comparing them.',
          ]
        : distinctPositions === 1
          ? [
              el('strong', {}, 'One shelf position observed. '),
              'Query a different position to compare the measured payload lengths across selections.',
            ]
          : [
              el('strong', {}, `Every row is the same size: ${[...sizes][0]} bytes. `),
              `This direct query sends one ciphertext per shelf position and the answer is one ciphertext. ` +
                `The log measured matching payload lengths across ${distinctPositions} different positions at these settings.`,
            ]
    ),
    verdict('alarm', [
      el('strong', {}, `The observer knows ${state.log.length} quer${state.log.length === 1 ? 'y' : 'ies'} happened, and when. `),
      `Occurrence, timing, count and rate are all in the log above, and no amount of encryption ` +
        `removes them. Hiding them takes a different mechanism: cover traffic, batching, fixed ` +
        `schedules, a mix network. PIR does not claim to.`,
    ]),
  ]);
}

function claimTable(): HTMLElement {
  const rows: Array<[string, string, string]> = [
    ['Which record was requested', 'Hidden by the protocol', 'The direct path relies on decision RLWE; the compressed path additionally publishes key-dependent evaluation material and relies on the stated circular-security assumption. The bounded stateful path relies on secret PRF-defined hints, one-time refresh state and its stated distinct-target model.'],
    [
      'Response length',
      'Visible, fixed across indices',
      'Direct: one ciphertext. Compressed: four ciphertexts. Stateful: one 512-byte parity over fixed-size records, each containing a 496-byte padded payload and a 16-byte checksum. Lengths stay constant across indices at fixed parameters.',
    ],
    [
      'Query length',
      'Visible, fixed across indices',
      'The observer exercise uses one ciphertext per position on the current shelf. For their fixed 64-record catalog, the compressed route sends four ciphertexts and the stateful route sends eight one-byte positions, one per chunk. Changing the index at fixed settings leaves each query length unchanged.',
    ],
    ['That a query happened', 'NOT hidden', 'The request is visible to anyone on the path.'],
    ['When it happened', 'NOT hidden', 'Timing is a deployment concern: batching or a fixed schedule, not PIR.'],
    ['How often, and how many', 'NOT hidden', 'Rate and count leak. Cover traffic is a separate mechanism.'],
    ['Who is asking', 'NOT hidden', 'Client identity and network address are outside the protocol entirely.'],
    ['The size of the database', 'NOT hidden', 'The shelf is public, and the stateful client streams the entire fixed database during setup.'],
    ['Which records exist at all', 'NOT hidden', 'The server owns the shelf and can enumerate it.'],
    ['Query validity and authorization', 'Not verified', 'Privacy limits what the server learns. Validity checks the query’s form, and authorization determines what a client may retrieve. The BFV lessons do not prove the encrypted selection is one-hot or authorize a client.'],
    ['Answer authenticity', 'Not verified', 'The unkeyed checksum checks decoding. This lesson does not authenticate the server’s answer.'],
    [
      'Sequence of requested indices',
      'Hidden by the protocol',
      'The full-scan routes assume fresh private BFV randomness. A pinned classroom seed reproduces these draws and the key. The bounded stateful route consumes unique effective targets and sends a fresh cover for a cached repeat; lost or rolled-back state can reuse one-time structure and violate that model. Query occurrence, timing and count remain visible.',
    ],
  ];
  const table = el('table', { class: 'data' }, [
    el(
      'caption',
      {},
      'What each single-server PIR exercise hides. At fixed settings, a length that is visible ' +
        'but constant across indices does not identify the requested record. The direct query length ' +
        'scales with shelf size. The compressed and stateful exercises use a fixed, public 64-record catalog.'
    ),
    el(
      'thead',
      {},
      el('tr', {}, [el('th', {}, 'Property'), el('th', {}, 'Status'), el('th', {}, 'Where that comes from')])
    ),
    el(
      'tbody',
      {},
      rows.map(([property, status, source]) =>
        el('tr', {}, [
          el('th', { scope: 'row' }, property),
          el(
            'td',
            {},
            status.startsWith('Hidden')
              ? el('span', { class: 'pill pill-ok' }, ['✓ ', status])
              : status.startsWith('Visible')
                ? el('span', { class: 'pill pill-warn' }, status)
                : el('span', { class: 'pill pill-bad' }, ['✕ ', status])
          ),
          el('td', {}, source),
        ])
      )
    ),
  ]);
  return scroller('What PIR hides and does not hide', table);
}

function forwardLinks(shelfSize: number): HTMLElement {
  return el('div', {}, [
    el('h4', {}, 'Where the rest of this goes'),
    el('ul', { class: 'stack-list', role: 'list' }, [
      el('li', { role: 'listitem' }, [
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-search-vault/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          'Search Vault'
        ),
        ' — searchable encryption deliberately leaks the access pattern, then inverts it with the ' +
          'count attack (Cash et al., CCS 2015) and the IKK attack (Islam et al., NDSS 2012). ' +
          'That is what happens when the leakage this page refuses to produce is produced.',
      ]),
      el('li', { role: 'listitem' }, [
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-oram-vault/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          'ORAM Vault'
        ),
        ' — Path ORAM (Stefanov et al., CCS 2013) hides a logical access sequence from a server ' +
          'that observes data-dependent physical storage locations. ' +
          `The direct BFV route scans all ${shelfSize} records on the current shelf. ` +
          'The compressed route always scans its fixed 64-record catalog. The stateful route touches eight records ' +
          'online only after a full setup stream and with private consumable hint state. None of these routes is ' +
          'an ORAM position map or stash, and visible timing and count remain traffic metadata.',
      ]),
      el('li', { role: 'listitem' }, [
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-oblivious-shelf/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          'Oblivious Shelf'
        ),
        ' and ',
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-patron-shield/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          'Patron Shield'
        ),
        ' — the two-server, information-theoretic side of the trade this lab is one half of.',
      ]),
      el('li', { role: 'listitem' }, [
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-fhe-arena/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          'FHE Arena'
        ),
        ' — BGV and BFV with ciphertext-by-ciphertext multiplication, relinearization and the ' +
          'noise budget this lab borrows and puts to work.',
      ]),
    ]),
  ]);
}

function bind(root: HTMLElement, lab: Lab): void {
  root.querySelector<HTMLButtonElement>('[data-role="query-random"]')?.addEventListener('click', () => {
    void runQuery(root, lab, 'random');
  });
  root.querySelector<HTMLButtonElement>('[data-role="query-selected"]')?.addEventListener('click', () => {
    void runQuery(root, lab, 'selected');
  });
  root.querySelector<HTMLButtonElement>('[data-role="clear-log"]')?.addEventListener('click', () => {
    resetScope();
    redraw(root, lab);
  });
}

async function runQuery(root: HTMLElement, lab: Lab, selection: 'random' | 'selected'): Promise<void> {
  if (state.pendingQuery) return;
  const { selectedIndex, shelfSize } = lab.snapshot();
  const index = selection === 'random' ? lab.random.uniformBelow(shelfSize) : selectedIndex;
  const pendingQuery = Symbol();
  state.pendingQuery = pendingQuery;
  state.retired = null;
  redraw(root, lab);
  await nextFrame();
  if (state.pendingQuery !== pendingQuery) return;

  const s = lab.snapshot();
  const query = buildQuery(s.params, s.sk, index, s.shelfSize, lab.random);
  const requestTime = performance.now();
  const answer = serverAnswer(s.params, s.plaintexts, query.ciphertexts);
  state.startedAt ??= requestTime;

  state.log.push({
    index,
    title: s.entries[index].title,
    atMs: requestTime - state.startedAt,
    uploadBytes: serializeQuery(s.params, query.ciphertexts).length,
    downloadBytes: serializeCiphertext(s.params, answer).length,
  });
  state.pendingQuery = null;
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
  withFocusRestored(root, () => renderScope(root, lab));
}

