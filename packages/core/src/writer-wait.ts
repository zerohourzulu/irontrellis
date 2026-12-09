// The writer-lock waits (Coordinator rulings 20261127T004846Z and 20261127T012942Z, r14's findings 3, 5, 6 and 8).
// STORE_BUSY is the only error any of them waits on.
//
// - The owner's writes (owner.ts whenWriterFree) keep their own rule: only this handle's own witness session's locked
//   sections are waited for, by their settle signal, at most `maxSettles` times and with no time bound (a section may be
//   signing with a person's signer). A free lock returns the write's value as it is, with no added microtask.
// - The coordinator's entries on the gateway path (coordinators.ts, execution.ts): enterWriter() makes one entry and reports a
//   lock refused at entry (the callback never started); waitForWriterTurn() then waits within the run's one budget, at the
//   entry's named await, and the caller restarts from its prepare step. A holder in this process is waited for by its
//   release, found by the history's lock path (any handle's tenure); another process's holder gets a short backoff. The
//   deadline is on the monotonic clock (performance.now()) and is checked after every wake and every test hook.
// - r14b (Coordinator 20261127T024134Z, A): each public run(), invoke() and reconcile() starts its own budget; only that
//   operation's own calls into another public boundary share it (handOverWriterBudget). Once a run has waited, its deadline
//   is checked again synchronously immediately before each effect (an adapter call, an append, a cleanup):
//   writerBudgetSpent(). Spending the operation's one witness renewal marks only the entry made again after it (the rerun):
//   that rerun's own effects are checked against the deadline, the operation's later entries are not (unless it waited).
import { AsyncLocalStorage } from "node:async_hooks";
import { EngineError } from "./errors.ts";
import { h2BeforeAwait } from "./h2-trace.ts";

/** The bound on waiting for another writer's lock: the store's witness sections, and a run's coordinator entries. */
export const WRITER_LOCK_WAIT_MS = 5_000;

const isBusy = (error: unknown): boolean => error instanceof EngineError && error.code === "STORE_BUSY";

// ---------------------------------------------------------------- the owner's writes (unchanged rule)

type LockedSections = (store: object) => Promise<void> | undefined;
let lockedSectionsOf: LockedSections = () => undefined;
/** store.ts sets this once: the settle signal of a store's own witness session's locked sections, if any is queued. */
export function setLockedSectionsLookup(lookup: LockedSections): void { lockedSectionsOf = lookup; }

/** The owner's write under the writer lock; see the module comment. */
export function ownerWriteWhenFree<T>(store: object, write: () => T, maxSettles: number): T | Promise<T> {
  try { return write(); }
  catch (error) {
    const settled = isBusy(error) && maxSettles > 0 ? lockedSectionsOf(store) : undefined;
    if (settled === undefined) throw error;
    return ownerWait(store, write, maxSettles, settled);
  }
}
async function ownerWait<T>(store: object, write: () => T, maxSettles: number, settled: Promise<void>): Promise<T> {
  for (let settles = 1; ; settles += 1) {
    await settled;
    try { return write(); }
    catch (error) {
      const next = isBusy(error) && settles < maxSettles ? lockedSectionsOf(store) : undefined;
      if (next === undefined) throw error;
      settled = next;
    }
  }
}

// ---------------------------------------------------------------- the coordinator's entries

/** This process's writer tenures by history lock path: set by store.ts while a handle holds the lock, cleared at release. */
const tenures = new Map<string, Promise<void>>();
const lockPaths = new WeakMap<object, string>();
/** store.ts: the writer-lock path of a store handle (every handle on one history has the same one). */
export function registerWriterLockPath(store: object, lockPath: string): void { lockPaths.set(store, lockPath); }
/** store.ts, once a handle holds the writer lock: returns the call that ends the tenure at release. */
export function enterWriterTenure(lockPath: string): () => void {
  let leave!: () => void;
  const released = new Promise<void>((resolve) => { leave = resolve; });
  tenures.set(lockPath, released);
  return () => { if (tenures.get(lockPath) === released) tenures.delete(lockPath); leave(); };
}

/**
 * A run's bound: its deadline; whether any of its entries has waited for the lock (contended: from then on every effect is
 * checked against the deadline); and whether the operation's one witness renewal is spent (witnessRetried). Spending the
 * renewal does not mark the operation contended: only its rerun is checked (writerBudgetSpent's `rerun`, rerunWithinBudget).
 */
export type WriterBudget = { readonly deadline: number; contended: boolean; witnessRetried?: boolean };
const budgets = new AsyncLocalStorage<WriterBudget>();
const newBudget = (): WriterBudget => ({ deadline: performance.now() + WRITER_LOCK_WAIT_MS, contended: false });
let handedOver: WriterBudget | undefined;
/**
 * A public run(), invoke() or reconcile() boundary: one bound for the whole operation (admission, resume, dispatch, record,
 * stop, reconcile). It is a new budget, unless this call is the calling operation's own (handOverWriterBudget): an
 * independent operation started from inside another (a host callback) never inherits that operation's budget.
 */
export function withWriterBudget<T>(work: () => T): T {
  const budget = handedOver ?? newBudget();
  handedOver = undefined;
  return budgets.run(budget, work);
}
/** An operation's own call into a public boundary: `call` must reach withWriterBudget() synchronously, and shares this budget. */
export function handOverWriterBudget<T>(call: () => T): T {
  handedOver = budgets.getStore();
  try { return call(); } finally { handedOver = undefined; }
}
/**
 * MR-415 (the open entry): hand `budget` to the public boundary `call` reaches synchronously, so the operation keeps the one
 * witness renewal its open already spent (renewOnceAfterEntryExpiry). Used on that retry's path only.
 */
export function handOverThisWriterBudget<T>(budget: WriterBudget, call: () => T): T {
  handedOver = budget;
  try { return call(); } finally { handedOver = undefined; }
}
/** The operation's budget, or a fresh one for an entry made outside any. */
export function writerBudget(): WriterBudget { return budgets.getStore() ?? newBudget(); }
/** Whether this call runs inside an operation's budget (false: an entry made outside any, such as a recovery command's). */
export function inWriterBudget(): boolean { return budgets.getStore() !== undefined; }
/** The rerun made after the operation's one witness renewal: the operation's budget and the refusal the rerun was made for. */
export type WriterRerun = Readonly<{ budget: WriterBudget; refusal: unknown }>;
const reruns = new AsyncLocalStorage<WriterRerun>();
/**
 * Runs `work`, the entry made again after the operation's one witness renewal, inside `budget` (the same budget when it is
 * already the ambient one: a rerun after a renewal taken outside any operation then shares that budget, so nothing it reaches
 * can renew a second time) and marked as that rerun until `work` ends: its appends are checked against the deadline
 * immediately before each (session-writes, currentRerun). `refusal` is the refusal the rerun was made for: the answer when
 * the deadline has passed. Never on a success path.
 */
export function rerunWithinBudget<T>(budget: WriterBudget, refusal: unknown, work: () => T): T {
  const rerun: WriterRerun = Object.freeze({ budget, refusal });
  return budgets.getStore() === budget ? reruns.run(rerun, work) : budgets.run(budget, () => reruns.run(rerun, work));
}
/** The calling operation's rerun when this call runs inside it; never another operation's (that one has its own budget). */
export function currentRerun(): WriterRerun | undefined {
  const rerun = reruns.getStore();
  return rerun !== undefined && rerun.budget === budgets.getStore() ? rerun : undefined;
}
/**
 * After the operation has waited for the lock, or inside the rerun after its one witness renewal (`rerun`, which the caller
 * passes for that rerun's own entries only): true once its deadline has passed. Checked synchronously immediately before each
 * effect.
 */
export function writerBudgetSpent(budget: WriterBudget, rerun = false): boolean { return (budget.contended || rerun) && performance.now() >= budget.deadline; }

/** The adapter wrapper's projection read was refused at entry (execution.ts): the coordinator waits and queries again. */
export class WriterLockRefused extends Error {
  readonly refused: unknown;
  constructor(refused: unknown) { super("The writer lock was refused at entry."); this.refused = refused; }
}

/** The adapter wrapper's projection read was refused because the witness read expired (WITNESS_UNAVAILABLE, NOT_CHECKED)
 * BEFORE the adapter was asked: no adapter effect can have happened, so the coordinator may renew once and query again. An
 * error from the adapter itself is never wrapped in this. */
export class ProjectionWitnessExpired extends Error {
  readonly expired: unknown;
  constructor(expired: unknown) { super("The witness read expired before the adapter projection was read."); this.expired = expired; }
}
// Only the adapter wrapper's own refusals are retried: each is branded by a factory that is handed out exactly once
// (execution.ts claims it at module load), so an error of this class made anywhere else is not taken for one.
// MR-299: the wrapper's lock refusal (WriterLockRefused) is branded the same way: an adapter that throws either class after
// its effect is never retried.
// MR-464: the wrapper's own deadline refusal (after a spent renewal, immediately before the adapter call) is branded too, so the
// coordinator names it as the deadline; it is never retried, and an unbranded instance stays the adapter's own error.
const wrapperExpired = new WeakSet<object>(), wrapperLockRefused = new WeakSet<object>(), wrapperDeadline = new WeakSet<object>();
let brandClaimed = false;
export type WrapperBrands = Readonly<{ expired: (expired: unknown) => ProjectionWitnessExpired; lockRefused: (refused: unknown) => WriterLockRefused; deadlinePassed: () => ProjectionWitnessExpired }>;
export function claimWrapperBrands(): WrapperBrands {
  // Fail closed: a second claimant gets factories whose errors are never branded (never retried).
  if (brandClaimed) return Object.freeze({ expired: (expired: unknown) => new ProjectionWitnessExpired(expired), lockRefused: (refused: unknown) => new WriterLockRefused(refused), deadlinePassed: () => new ProjectionWitnessExpired(undefined) });
  brandClaimed = true;
  return Object.freeze({
    expired: (expired: unknown) => { const e = new ProjectionWitnessExpired(expired); wrapperExpired.add(e); return e; },
    lockRefused: (refused: unknown) => { const e = new WriterLockRefused(refused); wrapperLockRefused.add(e); return e; },
    deadlinePassed: () => { const e = new ProjectionWitnessExpired(undefined); wrapperDeadline.add(e); return e; },
  });
}
export const isWrapperProjectionWitnessExpired = (error: unknown): boolean => error !== null && typeof error === "object" && wrapperExpired.has(error);
export const isWrapperLockRefused = (error: unknown): boolean => error !== null && typeof error === "object" && wrapperLockRefused.has(error);
export const isWrapperDeadlinePassed = (error: unknown): boolean => error !== null && typeof error === "object" && wrapperDeadline.has(error);
/** The operation's deadline has passed, whether or not it has waited for the lock yet. */
export const writerDeadlinePassed = (budget: WriterBudget): boolean => performance.now() >= budget.deadline;
export const isWitnessNotChecked = (error: unknown): boolean => {
  const e = error as { code?: unknown; detail?: { reason?: unknown } } | null;
  return e !== null && typeof e === "object" && e.code === "WITNESS_UNAVAILABLE" && e.detail?.reason === "NOT_CHECKED";
};
// The errors the store itself raised: marked where the store is called (an entry refused before its callback started, or a
// read of the store), in that call's catch, never on a success path. A signer, host or adapter callback is never inside such a
// call, so an error of the same shape that one of them throws is never marked, and is never renewed for.
const storeRaised = new WeakSet<object>();
/** Marks `error` as raised by the store when `raised` (called in the catch of a store entry or read) and returns it unchanged. */
export function raisedByStore<T>(error: T, raised = true): T {
  if (raised && error !== null && typeof error === "object") storeRaised.add(error);
  return error;
}
/** The store's own refusal because the witness read expired (WITNESS_UNAVAILABLE, NOT_CHECKED), matched by its origin. */
export const isStoreWitnessNotChecked = (error: unknown): boolean =>
  error !== null && typeof error === "object" && storeRaised.has(error) && isWitnessNotChecked(error);

/**
 * MR-411 #7, MR-413: the one renewal after a store entry was refused because the witness read expired between the caller's
 * renewal and the entry (WITNESS_UNAVAILABLE, NOT_CHECKED). The renewal found the view fresh; the entry's synchronous prefix
 * check and reload read the clocks again (witness-session #processCovers) and the window had ended in between, so the reload
 * re-armed the requireOnOpen gate and the entry's first read refused. That gate is armed only by a full reload or a binding
 * change, never inside a writer tenure once its first read passed, so the refusal comes before any write of that entry.
 *
 * Called only in the catch of such an entry, never on the success path. One renewal per operation (the budget's
 * witnessRetried, shared by all of the operation's entries and by #reconcile's MR-298 renewal), within the operation's
 * deadline. Only the store's own refusal counts (isStoreWitnessNotChecked: marked where the store raised it); the same shape
 * thrown by a signer, host or adapter callback is not renewed for, so such a callback is never asked again. Spending the
 * renewal does not mark the operation contended: the caller checks its rerun's own effects (a signature's append, a cleanup,
 * an adapter call, the state lent to the host) against the deadline immediately before each, as after a lock wait
 * (writerBudgetSpent with `rerun`, rerunWithinBudget, or the caller's own check); the operation's later entries are checked
 * only if it waits for the lock. true: the read was renewed in time and the caller makes the entry again (each caller argues
 * that nothing was done before the refusal, or that its restart is the moved-head restart). false: the caller gives today's refusal, the original error unchanged: not the store's NOT_CHECKED,
 * already retried, the deadline passed, or the renewal failed or did not finish within the deadline (its late outcome is
 * dropped).
 */
export async function renewOnceAfterEntryExpiry(budget: WriterBudget, error: unknown, renew: () => Promise<void> | undefined): Promise<boolean> {
  if (budget.witnessRetried === true || !isStoreWitnessNotChecked(error) || writerDeadlinePassed(budget)) return false;
  budget.witnessRetried = true;
  let renewal: Promise<void> | undefined;
  try { renewal = renew(); } catch { return false; }
  if (renewal === undefined) return !writerDeadlinePassed(budget);
  const left = budget.deadline - performance.now();
  if (left <= 0) { void renewal.catch(() => {}); return false; }
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<"timeout">((resolve) => { timer = setTimeout(() => resolve("timeout"), Math.ceil(left)); });
  try {
    const first = await Promise.race([renewal.then(() => "renewed" as const, () => "failed" as const), timedOut]);
    if (first === "timeout") { void renewal.catch(() => {}); return false; }
    return first === "renewed" && !writerDeadlinePassed(budget);
  } finally { clearTimeout(timer); }
}

export type WriterEntry<T> = Readonly<{ value: T }> | Readonly<{ refused: unknown }>;
/** One writer-lock entry: its value, or the STORE_BUSY refusal when the lock was refused before the callback started. */
export function enterWriter<T>(enter: (started: () => void) => T): WriterEntry<T> {
  let started = false;
  try { return { value: enter(() => { started = true; }) }; }
  catch (error) {
    if (started) throw error;
    if (isBusy(error)) return { refused: error };
    // Refused before the callback started: only the store ran.
    throw raisedByStore(error);
  }
}

/**
 * After a refused entry: wait for the writer lock of `store`'s history within `budget`, at the named await. true: try
 * again (checked after the wake); false: the budget is spent, and the caller answers with the last refusal unchanged.
 */
export async function waitForWriterTurn(budget: WriterBudget, store: object, name: string, waits: number): Promise<boolean> {
  budget.contended = true;
  if (performance.now() >= budget.deadline) return false;
  { const hook = h2BeforeAwait(name); if (hook !== undefined) await hook; }
  const left = budget.deadline - performance.now();
  if (left <= 0) return false;
  const lockPath = lockPaths.get(store), holder = lockPath === undefined ? undefined : tenures.get(lockPath);
  const ms = Math.max(1, Math.ceil(holder === undefined ? Math.min(2 * 2 ** Math.min(waits, 5), 50, left) : left));
  // MR-474: the answer comes from which side ended the pause. A pause to the budget's end (ms >= left) ended by its timer is the
  // budget spent, whatever performance.now() reads just after (a timer and performance.now() are separate clocks).
  const toDeadline = ms >= left;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const pause = new Promise<"timer">((resolve) => { timer = setTimeout(() => resolve("timer"), ms); });
  let woke: "timer" | "holder";
  try { woke = await (holder === undefined ? pause : Promise.race([holder.then(() => "holder" as const), pause])); }
  finally { clearTimeout(timer); }
  if (woke === "timer" && toDeadline) return false;
  return performance.now() < budget.deadline;
}
