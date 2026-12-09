// SPDX-License-Identifier: Apache-2.0
/**
 * PCQ-200-01 structural correction (Coordinator 111359Z / 121321Z; Astra-Sec 111902Z and Astra-Review 115107Z lists): pack at
 * close's one deadline mechanism. While a close budget is active, every scale-dependent unit on the close path starts with
 * `closeBudgetCheckpoint(id)` at its own entry (helper entry or loop unit), not only at its caller. Past the deadline the
 * checkpoint throws `CloseBudgetExpired`, which the pack units turn into the close's ordinary deferral.
 *
 * A unit that must finish once started (a recovery commit, a legacy conversion's link/unlink passes, an admitted batch
 * publication from its first write through its commit, and the unsuccessful-publication cleanup) runs inside `mandatory`:
 * its checkpoints are still observed, but never throw. Outside an active budget (standalone `pack`, gateway open, snapshot,
 * inspect) a checkpoint does nothing but report to the test seam.
 *
 * Everything on the close path is synchronous (`withPackState`'s work), so one module-level budget is never shared between
 * two runs; `withCloseBudget` restores the previous value on every exit.
 */
import { CLOSE_BUDGET } from "#test-seams";

function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(seams, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as T[K]) : undefined;
}

/** Thrown by a checkpoint past the deadline. `at` is the checkpoint id. Never a refusal: the pack units map it to a deferral. */
export class CloseBudgetExpired extends Error {
  readonly at: string;
  constructor(at: string) { super(`close budget expired at ${at}`); this.at = at; this.name = "CloseBudgetExpired"; }
}

let active: { deadline: number } | undefined;
let suspended = 0;

/** Whether a close budget is active (pack at close). */
export const closeBudgetActive = (): boolean => active !== undefined;

/**
 * The deadline decision at the entry of one unit. Reports `id` to the test seam (`observe(id, mandatory)`; a `true` return
 * forces expiry, for the successive-observation sweep), then throws past the deadline unless inside `mandatory`.
 */
export function closeBudgetCheckpoint(id: string): void {
  const forced = ownSeam(CLOSE_BUDGET, "observe")?.(id, suspended > 0) === true;
  if (active === undefined || suspended > 0) return;
  if (forced || performance.now() >= active.deadline) throw new CloseBudgetExpired(id);
}

/** Run `fn` with the close deadline `deadline` (performance.now() ms) active; the previous budget is restored after. */
export function withCloseBudget<T>(deadline: number, fn: () => T): T {
  const previous = active, previousSuspended = suspended;
  active = { deadline }; suspended = 0;
  try { return fn(); } finally { active = previous; suspended = previousSuspended; }
}

/** Run `fn` as a unit that finishes once started: its checkpoints are observed and never throw. */
export function mandatory<T>(fn: () => T): T {
  suspended += 1;
  try { return fn(); } finally { suspended -= 1; }
}

/** For a `catch` that turns any failure into a verdict: the budget's own signal is never such a failure. */
export function rethrowCloseBudget(error: unknown): void {
  if (error instanceof CloseBudgetExpired) throw error;
}
