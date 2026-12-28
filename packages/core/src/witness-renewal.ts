import { canonicalEncode } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { h2Await } from "./h2-trace.ts";
import type { HistoryStore } from "./store.ts";
import { checkDecisionOf, type WitnessSession } from "./witness-session.ts";

// Only failures from this owned-store gate cross signer/adapter error guards.
// An application callback cannot supply an object with matching fields instead.
const failures = new WeakSet<object>();
const priorOutcomes = new WeakMap<object, Readonly<{ head: Readonly<{ hash: string; position: number }> }>>();
/** Only call with the coordinator's completed result, not adapter JSON. */
export function retainWitnessOutcome(error: unknown, result: unknown): void {
  if (!isWitnessRenewalFailure(error) || result === null || typeof result !== "object") return;
  const r = result as { recorded?: unknown; head?: { hash?: unknown; position?: unknown }; invocation?: unknown };
  if (r.invocation !== undefined) { retainWitnessOutcome(error, r.invocation); return; }
  if (r.recorded !== true || typeof r.head?.hash !== "string" || !/^0x[0-9a-f]{64}$/.test(r.head.hash) ||
      !Number.isSafeInteger(r.head.position) || (r.head.position as number) < 0) return;
  priorOutcomes.set(error as object, Object.freeze({ head: Object.freeze({ hash: r.head.hash, position: r.head.position as number }) }));
}
export const priorWitnessOutcome = (error: unknown) => error !== null && typeof error === "object" ? priorOutcomes.get(error) : undefined;

export const isWitnessRenewalFailure = (error: unknown): boolean =>
  error !== null && typeof error === "object" && failures.has(error);

const bindingOf = (status: NonNullable<ReturnType<HistoryStore["witnessStatus"]>>): string => canonicalEncode({
  bound: status.bound, policy: status.policy,
  witnesses: status.witnesses.map(({ url, verifierKey }) => ({ url, verifierKey })),
});

/** For a wait that looks at the history again and again. undefined while the witness's answer has enough time left or none is required;
 * the hash of the history's head when the answer has run out or has little time left (less than half, at most a second).
 * `time`: witness-session.ts answerTime of this store. */
export function headOnceWitnessExpires(store: HistoryStore, time: ReturnType<WitnessSession["answerTime"]>): string | undefined {
  if (time === undefined || time.since !== undefined && time.left >= Math.min(time.counts / 2, 1000)) return undefined;
  try {
    const status = store.witnessStatus();
    // An answer in the side file, sealed by the owner, may cover the reads too: then nothing has run out.
    return status === undefined || time.since === undefined && !status.checkRequired ? undefined : status.head?.hash;
  } catch { return undefined; } // the full check judges a history that cannot be read
}

/** Internal owned-store boundary, called outside the writer lock. No lease or
 * cache extension: a current answer needs no await; an expired gate renews once,
 * with at most one restart if the binding changes during the network check.
 * MR-195 (f23): an owned check's answer is decided by the check itself as it ends
 * (monotonic receipt-to-decision age, witness-session.ts check()); the renewal
 * takes that decision and the binding the check ended on, with no second status
 * read and no wall clock. A store whose check gives no decision is judged, as
 * before, by its status read after the check. */
export function renewWitnessRead(store: HistoryStore): Promise<void> | undefined {
  let initial: ReturnType<HistoryStore["witnessStatus"]>;
  try { initial = store.witnessStatus(); }
  catch (error) {
    // This status read is preparatory, not a new canonical validation gate.
    // Keep local integrity failures for the existing complete V1/V2/QUERY or
    // auxiliary boundary to judge and shape; it still must refuse the bytes.
    if (error instanceof EngineError && ["INVALID_HISTORY", "ROLLBACK_DETECTED", "ANCHOR_LOG_UNREADABLE"].includes(error.code)) return undefined;
    if (error !== null && typeof error === "object") failures.add(error);
    return Promise.reject(error);
  }
  if (initial === undefined || !initial.checkRequired) return undefined;
  return (async () => {
    let status = initial;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const binding = bindingOf(status);
      let failure: unknown, view: unknown;
      try { view = await h2Await("witness/renew-read", () => store.checkWitnesses({ force: true })); }
      catch (error) { failure = error; }
      const decision = failure === undefined ? checkDecisionOf(view) : undefined;
      const current = decision !== undefined ? decision.status : store.witnessStatus();
      if (current !== undefined && bindingOf(current) !== binding) {
        if (attempt === 0) { status = current; continue; }
        throw new EngineError("WITNESS_UNAVAILABLE", "The witness binding kept changing during renewal.", { reason: "NOT_CHECKED" });
      }
      if (failure !== undefined) throw failure;
      if (decision !== undefined ? !decision.established : current?.checkRequired === true) throw new EngineError("WITNESS_UNAVAILABLE", "A current witness view was not established by renewal.", { reason: "NOT_CHECKED" });
      return;
    }
  })().catch((error: unknown) => {
    if (error !== null && typeof error === "object") failures.add(error);
    throw error;
  });
}
