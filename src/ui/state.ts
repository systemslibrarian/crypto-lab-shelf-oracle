import { keyGen, type SecretKey } from '../pir/bfv';
import {
  DEFAULT_MODULUS,
  DEFAULT_RECORD_BYTES,
  DEFAULT_SHELF_SIZE,
  makeParams,
  type ModulusOption,
  type PirParams,
} from '../pir/params';
import { buildRecord, shelfToPlaintexts } from '../pir/records';
import { Rng } from '../pir/rng';
import { entryText, shelfEntries, type ShelfEntry } from '../data/catalog';

/**
 * The lab's shared state, and the one place the shelf is built.
 *
 * Rebuilding is asynchronous because every record carries a SHA-256 tag and
 * WebCrypto's digest is a promise. Everything else — key generation, encryption,
 * the homomorphic fold — is synchronous, which is what lets the step-through
 * exhibit advance one record per click without an await in the middle of a
 * polynomial.
 */
export interface LabSnapshot {
  readonly modulus: ModulusOption;
  readonly recordBytes: number;
  readonly shelfSize: number;
  readonly selectedIndex: number;
  readonly seed: string | null;
  readonly params: PirParams;
  readonly sk: SecretKey;
  readonly entries: readonly ShelfEntry[];
  readonly records: readonly Uint8Array[];
  readonly plaintexts: readonly Int32Array[];
  readonly pendingShelf: Readonly<{ recordBytes: number; shelfSize: number }> | null;
}

/**
 * What changed, in words, so a panel can say WHY it threw a measurement away.
 *
 * A measurement taken at one modulus is meaningless at another, so every panel
 * discards its cached query, timing and verdict when a parameter moves. Doing
 * that silently is the failure mode: a reader who changes the shelf length and
 * sees an empty panel cannot tell a retired result from one that never ran.
 */
type Listener = (change: string) => void;

export class Lab {
  private modulus: ModulusOption = DEFAULT_MODULUS;
  private recordBytes: number = DEFAULT_RECORD_BYTES;
  private shelfSize: number = DEFAULT_SHELF_SIZE;
  private selectedIndex = 0;
  private seed: string | null = null;
  private rng: Rng = Rng.fromEntropy();
  private params: PirParams = makeParams(DEFAULT_MODULUS.q, DEFAULT_RECORD_BYTES);
  private sk: SecretKey;
  private entries: ShelfEntry[] = [];
  private records: Uint8Array[] = [];
  private plaintexts: Int32Array[] = [];
  private pendingShelf: { recordBytes: number; shelfSize: number } | null = null;
  private listeners = new Set<Listener>();
  private version = 0;

  private constructor(sk: SecretKey) {
    this.sk = sk;
  }

  /** Build the lab and its shelf. */
  static async create(): Promise<Lab> {
    const lab = new Lab({ s: new Int8Array(0) });
    lab.sk = keyGen(lab.params, lab.rng);
    await lab.rebuildShelf(lab.recordBytes, lab.shelfSize);
    return lab;
  }

  snapshot(): LabSnapshot {
    return {
      modulus: this.modulus,
      recordBytes: this.recordBytes,
      shelfSize: this.shelfSize,
      selectedIndex: this.selectedIndex,
      seed: this.seed,
      params: this.params,
      sk: this.sk,
      entries: this.entries,
      records: this.records,
      plaintexts: this.plaintexts,
      pendingShelf: this.pendingShelf,
    };
  }

  /** The live randomness source. Every draw advances it. */
  get random(): Rng {
    return this.rng;
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(change: string): void {
    this.version += 1;
    for (const listener of this.listeners) listener(change);
  }

  /**
   * Bumped on every parameter change.
   *
   * Read by anything that computes for longer than one frame: the distinguishing
   * experiment runs 1,280 real RLWE encryptions and yields between them, so a
   * reader can change the modulus halfway through. Comparing this before and
   * after is how that result gets thrown away instead of printed beside
   * parameters it was not measured under.
   */
  get parameterVersion(): number {
    return this.version;
  }

  private async rebuildShelf(recordBytes: number, shelfSize: number, change?: string): Promise<void> {
    const request = { recordBytes, shelfSize };
    this.pendingShelf = request;
    try {
      const entries = shelfEntries(shelfSize);
      const records = await Promise.all(entries.map((entry) => buildRecord(entryText(entry), recordBytes)));
      if (this.pendingShelf !== request) return;

      // Publish only a complete shelf. The modulus can change while checksums
      // are pending, so use the active modulus with the requested record size.
      const params = makeParams(this.modulus.q, recordBytes);
      const plaintexts = shelfToPlaintexts(records, params);
      this.recordBytes = recordBytes;
      this.shelfSize = shelfSize;
      this.selectedIndex = Math.min(this.selectedIndex, shelfSize - 1);
      this.params = params;
      this.entries = entries;
      this.records = records;
      this.plaintexts = plaintexts;
    } catch (error) {
      if (this.pendingShelf !== request) return;
      throw error;
    } finally {
      if (this.pendingShelf === request) this.pendingShelf = null;
    }
    if (change) this.emit(change);
  }

  /**
   * Change the ciphertext modulus.
   *
   * The secret key is REGENERATED, because a key is a ring element modulo q and
   * carrying one across a modulus change would be meaningless. Everything
   * downstream — queries, answers, measurements — is discarded by the panels
   * that hold it, which is why every exhibit re-renders on this event.
   */
  async setModulus(option: ModulusOption): Promise<void> {
    this.modulus = option;
    this.params = makeParams(option.q, this.recordBytes);
    this.sk = keyGen(this.params, this.rng);
    this.emit(`the ciphertext modulus changed to ${option.label}`);
  }

  async setRecordBytes(bytes: number): Promise<void> {
    if (bytes === (this.pendingShelf?.recordBytes ?? this.recordBytes)) return;
    const shelfSize = this.pendingShelf?.shelfSize ?? this.shelfSize;
    await this.rebuildShelf(bytes, shelfSize, `the record size changed to ${bytes} bytes`);
  }

  async setShelfSize(size: number): Promise<void> {
    if (size === (this.pendingShelf?.shelfSize ?? this.shelfSize)) return;
    const recordBytes = this.pendingShelf?.recordBytes ?? this.recordBytes;
    await this.rebuildShelf(recordBytes, size, `the shelf length changed to ${size} records`);
  }

  /**
   * Choose a shelf position.
   *
   * Re-selecting the SAME position returns early and emits nothing. That is not
   * an optimisation: without it, clicking the already-selected book would retire
   * every measurement on the page for no reason, and a reader would learn that
   * results here are arbitrary rather than parameter-dependent.
   */
  setSelectedIndex(index: number): void {
    if (index === this.selectedIndex) return;
    this.selectedIndex = index;
    this.emit(`the selected shelf position changed to ${index}`);
  }

  /**
   * Pin the run to a seed, or return to platform entropy.
   *
   * A pinned seed makes the whole run reproducible INCLUDING THE SECRET KEY.
   * That is the point — two people can compare identical ciphertexts — and it is
   * why the control says so in as many words wherever it appears.
   */
  async setSeed(seed: string | null): Promise<void> {
    const rng = seed === null ? Rng.fromEntropy() : Rng.fromSeed(seed);
    const sk = keyGen(this.params, rng);
    this.seed = seed;
    this.rng = rng;
    this.sk = sk;
    this.emit(seed === null ? 'the run returned to platform entropy' : `the run seed was pinned to "${seed}"`);
  }

  /** Draw a completely fresh key from the current source. */
  regenerateKey(): void {
    this.sk = keyGen(this.params, this.rng);
    this.emit('a fresh secret key was drawn');
  }
}
