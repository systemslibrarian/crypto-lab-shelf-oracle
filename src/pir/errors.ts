/**
 * The four failure codes this lab can raise.
 *
 * Every one is reachable from the page by doing something a real client or
 * server could do. They divide into REFUSALS and REPORTS, and the difference is
 * not cosmetic — it is whether stopping is even possible.
 *
 * REFUSALS throw `PirError` and no answer is produced: `DIM_MISMATCH`,
 * `INDEX_OUT_OF_RANGE`, and `PARAM_UNSAFE` from the exact-integer
 * guard in `assertExactArithmetic`. Each of those is a condition the code can
 * detect before it computes anything wrong.
 *
 * REPORTS describe a response after the calculation.
 * `NOISE_BUDGET_EXHAUSTED` flags a zero whole-ring margin, an invalid decoded
 * record coefficient, or a failed unkeyed tag. The modulus-bit comparison is
 * a separate advisory and leaves classroom retrieval available.
 *
 * These diagnostics provide evidence about decoding and the chosen parameters.
 * Authenticating the server's answer is a separate requirement.
 */
export type FailureCode =
  /** The measured rounding margin reached zero or a decoded-record check failed. */
  | 'NOISE_BUDGET_EXHAUSTED'
  /** The encrypted selection vector is not the same length as the database the
   *  server holds. Refused before any homomorphic work, because a shorter query
   *  silently answers over a prefix of the shelf and a longer one reads past it. */
  | 'DIM_MISMATCH'
  /** The settings could push intermediate values beyond JavaScript's safe-integer range. */
  | 'PARAM_UNSAFE'
  /** The requested shelf position does not exist in the catalog. */
  | 'INDEX_OUT_OF_RANGE';

/** Every failure code, in the order the page lists them. */
export const FAILURE_CODES: readonly FailureCode[] = [
  'NOISE_BUDGET_EXHAUSTED',
  'DIM_MISMATCH',
  'PARAM_UNSAFE',
  'INDEX_OUT_OF_RANGE',
];

/**
 * A refusal, not a return value.
 *
 * `detail` is the human sentence the page prints beside the code; `code` is what
 * tests assert on, so the wording can change without a test agreeing with a bug.
 */
export class PirError extends Error {
  readonly code: FailureCode;
  readonly detail: string;

  constructor(code: FailureCode, detail: string) {
    super(`${code}: ${detail}`);
    this.name = 'PirError';
    this.code = code;
    this.detail = detail;
  }
}

/** Narrow an unknown thrown value to a PirError. */
export function isPirError(e: unknown): e is PirError {
  return e instanceof PirError;
}
