/** Conditional, metadata-only observation of the real relay host boundary. */
import { types } from "node:util";
import { HISTORY_READS } from "#test-seams";

type Outcome = "returned" | "threw" | "fulfilled" | "rejected";
const nativeThen = Promise.prototype.then;

function own<T extends object, K extends keyof T>(object: T, name: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(object, name);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? descriptor.value as T[K] : undefined;
}

/** The inert branch does no Promise inspection and delegates exactly once.
 * Live hooks are guarded metadata recorders. Missing/failed marks leave an
 * incomplete ledger, which the strict control must reject. */
export function observeRelayHost<T>(name: string, intentId: string, historyPath: string, work: () => T): T {
  const enter = own(HISTORY_READS, "enterHost"), leave = own(HISTORY_READS, "leaveHostContext");
  const settle = own(HISTORY_READS, "settleHost");
  if (typeof enter !== "function" || typeof leave !== "function" || typeof settle !== "function") return work();
  let token: unknown;
  try { token = enter(name, intentId, historyPath); } catch { /* absent entry makes qualification fail */ }
  const mark = (outcome: Outcome): void => {
    try { settle(token, outcome); } catch { /* absent exit makes qualification fail */ }
  };
  let observed: { ok: true; value: T } | { ok: false; error: unknown };
  try { observed = { ok: true, value: work() }; }
  catch (error) { observed = { ok: false, error }; }
  finally { try { leave(token); } catch { /* the live recorder retains its failure */ } }
  if (!observed.ok) { mark("threw"); throw observed.error; }
  const result = observed.value;
  if (types.isPromise(result)) {
    // Live-only: this observes rejection and therefore changes Node's handled
    // bookkeeping. The published empty namespace attaches no handlers at all.
    // A species/observer failure leaves the span pending; never replace result.
    try { void nativeThen.call(result, () => mark("fulfilled"), () => mark("rejected")); } catch { /* incomplete span */ }
  } else mark("returned");
  return result;
}
