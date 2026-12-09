/** MEM-01 stage 1: exact change counters for owner-memory-ledger providers.
 * Contract: the value increases on every change to the set of buffers a provider yields (add, remove, replace and
 * swap); it never decreases; it is a safe integer; it is never derived from a length. A provider that can yield a
 * resizable buffer must stay unversioned (OwnerMemoryLedger.audit refuses one). */
/** MEM-01 Stage 2C: one process-wide change epoch. Every counter in this file, every pre-existing structure counter
 * that a ledger reader is built from, and every swap of a backing object moves it. A ledger skips the reads of its
 * counted readers only while the epoch (and its reset generation) is what it was at the end of its last completed
 * capture. Shared by all ledgers: a change in another ledger costs a read, never a missed change. At 2^53 - 1 the
 * epoch resets to 0 and the generation moves, so no skip can follow a reset without a full read in between. */
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
let changeEpoch = 0, epochGeneration = 0;
export function moveBackingEpoch(): void { if (changeEpoch >= Number.MAX_SAFE_INTEGER) { changeEpoch = 0; epochGeneration++; } else changeEpoch++; }
export function backingEpoch(): number { return changeEpoch; }
export function backingEpochGeneration(): number { return epochGeneration; }
/** Tests only: place the epoch next to its limit. Module-private; handed to the live test seams below, never exported. */
function setBackingEpochForTests(value: number): void { if (!Number.isSafeInteger(value) || value < 0) throw Error('BACKING_EPOCH_TEST'); changeEpoch = value; }
// Registered only with the live test seams (tests run with --conditions=irontrellis-test); published, nothing registers.
ownSeam(TEST_HOOKS, "register")?.("setBackingEpochForTests", setBackingEpochForTests);
export class BackingVersion {
  #value: number;
  /** start: test seam only (T-LED-10a); product code always starts at 0. */
  constructor(start = 0) { if (!Number.isSafeInteger(start) || start < 0) throw Error('OWNER_LEDGER_VERSION'); this.#value = start; }
  get value(): number { return this.#value; }
  bump(): void { if (this.#value >= Number.MAX_SAFE_INTEGER) throw Error('OWNER_LEDGER_VERSION'); this.#value++; moveBackingEpoch(); }
}
/** Change counter over parts that are themselves exact: identities and their own versions. It changes whenever any
 * part differs from the previous read (an identity swap, a version step, or a part added or removed). Parts are
 * compared with Object.is, so a swap back to an earlier identity at an earlier version is seen as a change only
 * when it differs from the last read, which is exactly when the yielded buffer set can differ from the ledger's. */
/** Counter for a provider over an optional, swappable owner of buffers (absent, present, or replaced). */
export function optionalBackingVersion(counter: CompositeBackingVersion, part: { readonly memoryBackingVersion: number } | undefined): number {
  return counter.read([part, part?.memoryBackingVersion]);
}
/** 3A (implementation note 01, question 2): a composite keeps a local value and does not move the change epoch. It is
 * read inside captures, and a reader must be pure (C11): moving the epoch there stopped the capture from completing and
 * cost the rest of it its skip. Every change it can see already moved the epoch where it happened (contract C7: each
 * part's own counter and every swap of a part). */
export class CompositeBackingVersion {
  #value = 0;
  #last: readonly unknown[] | undefined;
  read(parts: readonly unknown[]): number {
    const last = this.#last;
    let same = last !== undefined && last.length === parts.length;
    if (same) for (let i = 0; i < parts.length; i++) if (!Object.is(last![i], parts[i])) { same = false; break; }
    if (!same) { if (this.#value >= Number.MAX_SAFE_INTEGER) throw Error('OWNER_LEDGER_VERSION'); this.#value++; this.#last = parts.slice(); }
    return this.#value;
  }
}
