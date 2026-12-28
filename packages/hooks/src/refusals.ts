/**
 * A-38 for the hook (format-2 histories): a DENY the grants decided is recorded as a `REQUEST_REFUSED` (source CORE,
 * signed by the agent's own session key, which the hook holds for it), bounded by `recordBudgetMs` (default 250 ms,
 * A-38.1): past it the input is spooled beside the history (`SPOOLED`, or `RECORD_DEADLINE` when the spool cannot be
 * written) and the verdict is unchanged. Every such recording first drains this agent's spool (A-38.2, re-derived at the
 * drain time; the attempt time goes to the side log, A-68). The hook's own connector session (`hooks:<host>`, admitted
 * by init, docs/API.md §2) signs CONNECTOR refusals only: a rule rendering tool input (A-42), and a refused call of an
 * agent whose session is not current (A-38.4). Without that session nothing is recorded for those. Format 1 and legacy
 * histories have no refusal records: nothing is recorded, as with format 1 before.
 *
 * The write bound across hook processes (the Coordinator's ruling 20261122T092627Z item 6; Astra-Sec 20261122T085224Z
 * section 4). A hook runs one process per tool call, so a bucket of its own process would start full every time: both
 * handles here are opened with `refusalLimiter: "history"`, and A-23's rate limit takes its tokens from the history's
 * bucket file (Core refusal-counts.ts: checked before signing, the token taken in the refusal's own locked append,
 * `takeRefusalTokenLocked`): however many hook processes an actor
 * starts in a minute, at most `maxPerMinute` of its refusals are recorded (coalescing, 60 s on the same key, as before).
 * A refused decision (RATE_LIMITED) writes neither the history nor the bucket file. Its count is signed (one
 * REFUSALS_RATE_LIMITED, by the session or the connector that recorded) only beside a refusal recorded in the same
 * process, in what is left of the budget; after any other answer the count is only made durable in the pending file
 * (Core's flush with deadline 0: one batch line, no claim, no signature), so N refused processes never sign N count events.
 * A rate-limited hook process makes one durable append to the pending-count file, bounded in size; this is not a general
 * write-rate bound (the Coordinator's ruling 20261122T170927Z G3). A refusal append that loses to a head move
 * (HISTORY_CONFLICT: another process appended first) re-snapshots and retries within what is left of the same
 * recordBudgetMs, its token taken under the lock each time (G5); a call still conflicting when the budget is spent is
 * lost: incomplete refusal evidence, neither recorded nor counted as rate-limited. A-42: the rendered request goes to the side log only for a refusal that was recorded, through
 * Core's custody helper (`appendSideLogLine`, the gateway's). The verdict and its reason never depend on any of this.
 */
import {
  boundedRefusal, codePointLength, derivedId, hashCanonical, drainRefusalSpool, keyPairFromPrivateKey, openHistoryStore, openLocalRuntime, pendingRotationPathFor, REFUSAL_POLICY_DEFAULTS,
  countIfRateLimited, rateCountsWaiting, REFUSAL_SPOOL_VERSION, refusalSpoolPathFor, signHashWith, type AuthorizationDomain, type LocalOwner, type RefusalResult, type SignatureScheme,
} from "@ramex-labs/irontrellis";
import { existsSync, statSync } from "node:fs";
import { appendSideLogLine } from "@ramex-labs/irontrellis/platform";
import { accountRefusalOperation, takeRenderedRefusal } from "@ramex-labs/irontrellis/internal-operator";
import type { HookConfig } from "./config.ts";
import { SESSION_KEY_VERSION, sessionKeyFile, type SigningCapture } from "./hook.ts";
import { CONNECTOR_KEY_VERSION, connectorKeyFile, historyNames, readPrivateJson } from "./paths.ts";
import { stopRequested } from "./handover.ts";
import { trackRuntime, trackWork } from "./recording.ts";

export type ToolRefusal = Readonly<{
  action: string; resource: string; code?: string; template?: string; rendersToolInput?: boolean;
  /** A-38.4: the agent has no current session (fenced, expired, released): recorded through the connector session. */
  withoutSession?: boolean;
}>;

/** The hook's own connector runtime, when init admitted one and its key file is here; else `undefined` (nothing to sign with). */
function connectorRuntime(config: HookConfig, domain: AuthorizationDomain, now: () => number, budgetMs: number) {
  if (config.connector === undefined) return undefined;
  const key = readPrivateJson(connectorKeyFile(config.history)) as Record<string, unknown> | null;
  if (key === null || typeof key !== "object" || key.version !== CONNECTOR_KEY_VERSION || key.agentId !== config.connector.agentId || typeof key.privateKey !== "string" || typeof key.sessionId !== "string") return undefined;
  const pair = keyPairFromPrivateKey(key.scheme as SignatureScheme, key.keyId as string, key.privateKey);
  const runtime = trackRuntime(openLocalRuntime({
    historyFile: config.history, domain, owner: config.owner, controller: config.controller, now,
    session: key.sessionId, signHash: signHashWith(pair), refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: budgetMs }, witness: false,
    refusalLimiter: "history",
  }));
  return { runtime, connectorId: config.connector.agentId };
}
/** The store's refusal of a witness-off append while a prepared rotation is outstanding (checked under the writer lock). */
const rotationPendingRefusal = (error: unknown): boolean =>
  typeof error === "object" && error !== null && (error as { code?: unknown }).code === "WITNESS_UNAVAILABLE" && ((error as { detail?: { reason?: unknown } }).detail?.reason === "ROTATION_PENDING");
const notRecordedWhilePending = (error: unknown): RefusalResult => {
  if (rotationPendingRefusal(error)) return Object.freeze({ recorded: false as const, reason: "ROTATION_PENDING" });
  throw error;
};
/**
 * Flushes `actorId`'s rate-limit counts through `runtime` (never throws: what is not written stays pending). With
 * no budget left the running batch is only made durable, so this short-lived process leaves no claim behind. Callers
 * pass a budget only beside a refusal recorded in this process (the count events stay bounded by the recorded refusals).
 * A rate-limited hook process makes one durable append to the pending-count file, bounded in size; this is not a general
 * write-rate bound.
 */
async function flushCounts(history: string, actorId: string, runtime: Readonly<{ flushRateCounts: (actorId: string, options?: Readonly<{ deadlineMs?: number }>) => Promise<unknown> }>, deadlineMs: number): Promise<void> {
  if (!rateCountsWaiting(history, actorId)) return;
  try { await runtime.flushRateCounts(actorId, { deadlineMs }); } catch { /* kept pending */ }
}
/** G5: the store refused the append because the history moved after this writer's snapshot (another process appended first). */
const historyConflict = (error: unknown): boolean => typeof error === "object" && error !== null && (error as { code?: unknown }).code === "HISTORY_CONFLICT";
/**
 * G5 (the Coordinator's ruling 20261122T170927Z): `write` again, from a fresh snapshot, while it loses to another writer
 * (HISTORY_CONFLICT: the head moved after this writer's snapshot, or another writer held the history's writer lock at the
 * append) and `left()` still has time; each attempt takes its token under the append's lock, as the first. Between
 * attempts it waits a little (2, 4, 8, 16, then 32 ms, plus up to 3 ms of jitter, never past what is left), so processes
 * started at once take turns instead of colliding again. Once the budget is gone (before a wait or after it) no further
 * write is started and the HISTORY_CONFLICT stands (the call is lost: incomplete refusal evidence, never counted as
 * rate-limited). `sleep` is the wait (a timer; a test passes its own clock: packages/hooks/test/write-bound.test.mjs).
 * Exported for that test only; the package exports recordToolRefusal (index.ts).
 */
export async function retryingConflicts(write: () => Promise<RefusalResult>, left: () => number,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms))): Promise<RefusalResult> {
  for (let delay = 2; ; delay = Math.min(delay * 2, 32)) {
    try { return await write(); } catch (error) {
      if (!historyConflict(error) || left() <= 0) throw error;
      // Not unref'd (the default timer): the process stays for the retry (bounded by the budget), as it does for a write
      // still running.
      const rest = left(), wait = Math.min(rest, delay + Math.floor(Math.random() * 4));
      await sleep(wait);
      // The wait used up what was left: no write is started with no time left (Astra-Sec 20261122T212820Z, G5). MR-474: decided
      // by the wait itself (it was planned to the end of the budget), not only by a clock read after it (a timer can fire
      // before the clock reaches its time).
      if (wait >= rest || left() <= 0) throw error;
    }
  }
}
const withinBudget = (attempt: Promise<RefusalResult>, budgetMs: number): Promise<RefusalResult> => {
  attempt.catch(() => undefined);
  return Promise.race([attempt, new Promise<RefusalResult>((resolve) => setTimeout(() => resolve(Object.freeze({ recorded: false as const, reason: "RECORD_DEADLINE" })), budgetMs).unref())]);
};
/**
 * A-42: a rule whose resource template renders tool input is recorded as a CONNECTOR refusal through the hook's own
 * session: `request.resource` is the template as configured (unrendered, ≤ 128 characters: code points, A-89.2), `connector.refusalCode` the
 * code derived on the rendered request, `connector.detailDigest` the sha256 of the canonical rendered request, which goes
 * only to the local side log (`<history>.refusals.rendered.log`, deletable), never into the history, and only once the
 * refusal is recorded (a COALESCED, RATE_LIMITED or failed answer appends nothing; a record landing after the budget still
 * gets its line while the process lives), only to a private file (Core's `appendSideLogLine`; refused, the refusal stays
 * recorded by its digest with no local line, and the hook's answer is the same).
 *
 * @param decisionFormat Supply only the format read from the verified owner of this same `config.history` for
 * this decision. Otherwise omit it to inspect the history here. With a configured domain, the format gate uses
 * the decision-time value even if the format changes before recording. A signer still opens the current history
 * before writing. If no signer is available, this can return `undefined` without reporting history damage
 * that a fresh inspection would have thrown on. A connector can likewise return `ROTATION_PENDING` before
 * opening the history. Both outcomes intentionally leave the denial in force without a history record.
 */
export async function recordToolRefusal(config: HookConfig, hostSessionId: string, request: ToolRefusal, now: () => number,
  budgetMs: number = REFUSAL_POLICY_DEFAULTS.recordBudgetMs, toolUseId: string | undefined = undefined,
  /** f25 P3: filled in with the refusal id this call records or spools, for the operator-record line of a refusal the history did not record. */
  ids: { refusalId?: string } = {},
  /** STEP-1-DESIGN-05-r3 L16: the signing capability kept from the decision's own read of the key file (worker memory only). */
  capture?: SigningCapture, decisionFormat?: LocalOwner["format"]): Promise<RefusalResult | undefined> {
  // A configured domain and the decision's format answer both questions of the first inspection.
  // The signer still opens independently and a drain still reads the recorded ids afresh.
  if (decisionFormat !== undefined && decisionFormat !== "irontrellis-event/2") return undefined;
  let domain = config.domain;
  if (decisionFormat === undefined || domain === undefined) {
    const store = openHistoryStore(config.history, { inspect: true, witness: false });
    try {
      if (store.format !== "irontrellis-event/2") return undefined;
      domain ??= store.state().genesis.domain;
    } finally { store.close(); }
  }
  // These handles write with the witnesses off (they sign with session keys), so they skip the ROTATION_PENDING
  // guard. While a prepared owner key rotation is outstanding (docs/reference/witness-operations.md §7.1), a bound witness may already hold its
  // head, and an append on top of its previous head would fork that witness: nothing is appended until an owner process
  // resolves it. A session refusal is spooled (recorded, decided again, by a later drain); a CONNECTOR refusal, which is
  // never spooled, is not recorded.
  // MR-477: only ENOENT (and ENOTDIR: a component of the path is not a folder, so no record can be there) means no
  // prepared rotation; a record that cannot be examined (EPERM, EACCES, a raw UNKNOWN) is taken as pending, so nothing is
  // appended (ROTATION_PENDING, as for a record that is there): it is never read as "none".
  // A configured history that is a link: the owner's commands keep the record beside the real file, so both names are looked at,
  // and a name that cannot be resolved is taken as pending.
  const { names, unresolved } = historyNames(config.history);
  const rotationPending = unresolved || names.some((name) => { const path = pendingRotationPathFor(name);
    try { statSync(path); return true; } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      return code !== "ENOENT" && code !== "ENOTDIR";
    }
  });
  // One record per denied call: with the host's tool-call id the refusal id is derived from it, so a second copy of the guard
  // deciding the same call (the plugin and the settings hook, or the hook installed twice) finds it recorded (idempotent by id).
  const operation = toolUseId === undefined ? undefined :
    accountRefusalOperation(hostSessionId, toolUseId) ?? `tool:${hostSessionId}:${toolUseId}`;
  const refusalIdOf = (actor: string): string => derivedId("refusal", actor, operation);
  if (request.withoutSession === true || request.rendersToolInput === true) {
    // CONNECTOR refusals are attested, not re-derived by replay: recorded directly (bounded), never spooled for re-derivation.
    if (rotationPending) return Object.freeze({ recorded: false as const, reason: "ROTATION_PENDING" });
    const own = connectorRuntime(config, domain, now, budgetMs);
    if (own === undefined || request.code === undefined) return undefined;
    const attemptedAt = now(), refusalId = refusalIdOf(own.connectorId);
    ids.refusalId = refusalId;
    const rendered = { actorId: config.agentId, action: request.action, resource: request.resource, claimedAt: attemptedAt };
    const detailDigest = hashCanonical(rendered, "sha256");
    let resource = request.resource;
    if (request.rendersToolInput === true) {
      if (request.template === undefined || codePointLength(request.template, 128) > 128) return undefined;
      resource = request.template;
    }
    const started = performance.now(), left = (): number => Math.max(0, budgetMs - (performance.now() - started));
    const refusalCode = request.code;
    const write = trackWork(retryingConflicts(() => own.runtime.recordRefusal({ refusalId, request: { actorId: config.agentId, action: request.action, resource, claimedAt: attemptedAt },
      connector: { connectorId: own.connectorId, refusalCode, detailDigest } }), left).catch(notRecordedWhilePending));
    // A-42: the side line ONLY once the refusal is recorded (the gateway's rule, records.ts connectorRefusal), off the
    // answer's path: a record that lands after the budget still gets its line while this process lives.
    const side = request.rendersToolInput === true
      ? trackWork(write.then((r) => ("eventId" in r && takeRenderedRefusal(refusalId)
        ? appendSideLogLine(`${config.history}.refusals.rendered.log`, { refusalId, detailDigest, rendered }) : undefined)).then(() => undefined, () => undefined))
      : undefined;
    const result = await withinBudget(write, budgetMs);
    // MR-474: when the side line's wait ran out (its timer won), nothing of the budget is left for the counts, whatever a later
    // clock read says: they are only made durable (deadline 0).
    const sideLate = side !== undefined && "eventId" in result
      ? await Promise.race([side.then(() => false), new Promise<boolean>((resolve) => setTimeout(() => resolve(true), left()).unref())])
      : false;
    // The actor's rate-limit count, signed by the connector (signedBy CONNECTOR) only beside this recorded refusal, in what
    // is left of the budget; else only made durable (deadline 0).
    await flushCounts(config.history, config.agentId, own.runtime, "eventId" in result && !sideLate ? left() : 0);
    return result;
  }
  // STEP-1-DESIGN-05-r3 L16 (Q3). Today's read of the key file. While it still finds the very session the decision checked, with
  // its key, the pass is today's (the capability is dropped unused). A later session at the same path never signs the old
  // refusal. Only when that read shows a VERIFIED release of the same session (its tombstone) does the capability captured from
  // the decision's own read sign this decision's one refusal, and nothing else: no drain, no signed count. A read that cannot be
  // judged, or that names another session, widens nothing: nothing is recorded, as today.
  const raw = readPrivateJson(sessionKeyFile(config, hostSessionId)) as Record<string, unknown> | null;
  let key: { scheme: unknown; keyId: unknown; privateKey: string; sessionId: string };
  let bridged = false;
  if (raw !== null && typeof raw === "object" && typeof raw.privateKey === "string" && typeof raw.sessionId === "string" && raw.agentId === config.agentId) {
    if (capture !== undefined && raw.sessionId !== capture.sessionId) return undefined;
    key = { scheme: raw.scheme, keyId: raw.keyId, privateKey: raw.privateKey, sessionId: raw.sessionId };
  } else if (capture !== undefined && verifiedReleaseOf(raw, capture, config.agentId)) {
    key = { scheme: capture.scheme, keyId: capture.keyId, privateKey: capture.privateKey, sessionId: capture.sessionId };
    bridged = true;
  } else return undefined;
  const pair = keyPairFromPrivateKey(key.scheme as SignatureScheme, key.keyId as string, key.privateKey);
  const runtime = trackRuntime(openLocalRuntime({
    historyFile: config.history, domain, owner: config.owner, controller: config.controller, now,
    session: key.sessionId, signHash: signHashWith(pair), refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: budgetMs }, witness: false,
    refusalLimiter: "history",
  }));
  const refusalId = refusalIdOf(config.agentId);
  ids.refusalId = refusalId;
  const attemptedAt = now();
  const body = { actorId: config.agentId, action: request.action, resource: request.resource };
  const entry = Object.freeze({ version: REFUSAL_SPOOL_VERSION, refusalId, attemptedAt, request: body });
  // A budget of 0 with an attempt that never settles: straight to the spool, nothing appended.
  if (rotationPending) return boundedRefusal(config.history, new Promise<RefusalResult>(() => undefined), entry, 0);
  // Item 17 L6: a worker asked to stop begins no further unit (a drain or an append is a unit; one under way is finished).
  if (stopRequested()) return undefined;
  // One read of the recorded refusals per drain, not one store open per waiting entry. A bridged pass drains nothing (STEP-1-DESIGN-05-r3 rule L16).
  const recorded = !bridged && existsSync(refusalSpoolPathFor(config.history)) ? openHistoryStore(config.history, { inspect: true, witness: false }).state().refusals : undefined;
  // A-38.1: the drain and this refusal share one recordBudgetMs from here; what the drain did not reach stays spooled. The
  // refusal gets what the drain left, and no further wait when the drain reached its deadline: it is spooled at once, though
  // its write may still start alongside a drain write still running. About one budget, not a hard bound (see drainRefusalSpool).
  const recording = performance.now();
  const drained = { deadlineReached: false, writeStillRunning: false }; // filled in by the drain (its DrainReport)
  const left = (): number => drained.deadlineReached ? 0 : Math.max(0, budgetMs - (performance.now() - recording));
  if (stopRequested()) return undefined;
  const drainedRecorded = recorded === undefined ? false
    : (await drainRefusalSpool(config.history, runtime, config.agentId, now, (id: string) => recorded.has(id), { deadlineMs: left(), report: drained })).some((o) => o.outcome === "RECORDED");
  // The early check above is a fast path; the store's check under the writer lock is the one that decides (a rotation
  // prepared after it): its refusal sends the entry to the spool. The drain keeps an entry it cannot write.
  // This refusal may still be spooled, so it is counted only when the write wins its budget (below).
  const attempt = trackWork(retryingConflicts(() => runtime.recordRefusal({ refusalId, request: { ...body, claimedAt: attemptedAt } }, { countRateLimited: false }), left)
    .catch((error: unknown) => rotationPendingRefusal(error) ? boundedRefusal(config.history, new Promise<RefusalResult>(() => undefined), entry, 0) : Promise.reject(error)));
  const bound = { deadlineReached: false }; // MR-474: set by boundedRefusal when its own timer decided (the budget is spent)
  const result = await boundedRefusal(config.history, attempt, entry, left(), bound);
  countIfRateLimited(config.history, config.agentId, attemptedAt, result);
  // The rate-limit count of this actor (the drain's and this refusal's), signed by its session in what is left, only
  // beside a refusal recorded here (this one or one the drain recorded); else only made durable (deadline 0).
  // A bridged pass signs no count (STEP-1-DESIGN-05-r3 rule L16): the counts are only made durable (deadline 0).
  await flushCounts(config.history, config.agentId, runtime, !bridged && ("eventId" in result || drainedRecorded) && !bound.deadlineReached ? left() : 0);
  return result;
}
/** A verified release of the very session a capability was captured for: its tombstone (no key, a release time) naming that session and agent. */
function verifiedReleaseOf(raw: Record<string, unknown> | null, capture: SigningCapture, agentId: string): boolean {
  return raw !== null && typeof raw === "object" && raw.version === SESSION_KEY_VERSION && raw.agentId === agentId && capture.agentId === agentId &&
    raw.sessionId === capture.sessionId && raw.privateKey === undefined && typeof raw.releasedAt === "number";
}
