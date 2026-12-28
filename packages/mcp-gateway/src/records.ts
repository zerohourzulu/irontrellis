import { h2Await } from "./h2-trace.ts";
/**
 * What the gateway records beside its decisions on a format-2 history (SPEC §10, §11; docs/API.md §2):
 *
 * - a CORE or BUDGET refusal for every DENY / INDETERMINATE the history decided, signed by the agent's own session (the
 *   session the gateway acts for), re-derived by the writer before it signs and bounded by `recordBudgetMs` (A-38: past
 *   it the input is spooled beside the history and the next call drains it);
 * - a CONNECTOR refusal, signed by the gateway's own connector session, when the resource template renders tool
 *   arguments (A-42: the template and a digest of the rendered request, never the arguments; the rendered request only in
 *   the private local side log, once recorded: appendSideLogLine, connectorRefusal) or when an upstream refuses a
 *   forwarded call;
 * - an EFFECT_RECORDED measured by the gateway (CONNECTOR) when an upstream reports a measurement for a recorded call;
 * - a COUNTERPARTY_RECEIPT_RECORDED when an upstream returns a receipt envelope its counterparty signed;
 * - a CONNECTOR refusal, signed by the gateway's own connector session, for a call refused because the agent the gateway
 *   acts for has no current session (A-38.4: `withoutSession`, in the hook's shape, with the code Core derives as the hook
 *   does, within one recordBudgetMs, its rate-limit counts kept in the process between recorded refusals).
 *
 * The decision is always returned first and unchanged: recording never turns a decision into an error (A-11). Nothing
 * is recorded on a legacy or format-1 history, or without the connector session where one is needed.
 */
import {
  boundedRefusal, countIfRateLimited, derivedId, drainRefusalSpool, rateCountsWaiting, runningRateCount, openHistoryStore, openLocalRuntime, refusalSpoolPathFor, REFUSAL_POLICY_DEFAULTS, REFUSAL_SPOOL_VERSION,
  type ContentHash, type LocalExecutionOptions, type RefusalInput, type RefusalResult, type SignHash,
} from "@ramex-labs/irontrellis";
import { existsSync } from "node:fs";
import { appendSideLogLine as appendPrivateSideLogLine, SIDE_LOG_NOT_PRIVATE } from "@ramex-labs/irontrellis/platform";
import { GatewayError, codeOf, defineField, describeError, hash, type Json } from "./data.ts";
import { operatorLine } from "./operator-output.ts";

/** A-42: the local side log of rendered requests, the hook's file (packages/hooks/src/refusals.ts): beside the history, deletable. */
export const renderedRequestLogPathFor = (historyFile: string): string => `${historyFile}.refusals.rendered.log`;
/**
 * A-42 side-log custody (Astra-Sec 20261122T085224Z finding 3, Astra-Review 20261122T085604Z finding 4; the Coordinator's
 * ruling 20261122T092627Z item 5): Core's helper, `appendSideLogLine` in @ramex-labs/irontrellis/platform, moved there from
 * this file so the hooks append through the same one (ruling item 6). A line is appended only to a private file, checked
 * on the descriptor that is written (no symbolic link, a regular file, one link, this user's, no group or other permission;
 * created 0600); refused: nothing is written. Here its refusal is raised as the gateway's own GatewayError
 * (SIDE_LOG_NOT_PRIVATE, the reason in `detail`), as before the move. Windows: the directory's ACL stands for the link and
 * mode checks (docs/PLATFORMS.md §3).
 */
export async function appendSideLogLine(path: string, value: unknown): Promise<void> {
  try { await appendPrivateSideLogLine(path, value); } catch (error) {
    if (codeOf(error) === SIDE_LOG_NOT_PRIVATE) throw new GatewayError(SIDE_LOG_NOT_PRIVATE, false, (error as { detail?: string }).detail);
    throw error;
  }
}
/**
 * A-38.4 write bound (Astra-Sec 20261122T085224Z finding 1; the Coordinator's ruling 20261122T092627Z item 4): how long the
 * rate-limit counts of a CONNECTOR refusal path stay only in this process when no refusal is recorded beside which to
 * flush them. They are kept in Core's in-process running batch (refusal-counts.ts, one aggregate per actor), signed beside
 * the actor's next recorded refusal, else made durable in the pending file this long after the first count not yet saved
 * (a timer, off any caller's path), and when the gateway closes. A crash before one of those saves loses the counts held
 * since the last one (at most this long of RATE_LIMITED answers): the signed and pending counts are then a lower bound
 * (docs/reference/operator-monitoring-incidents.md).
 */
export const RATE_COUNT_SAVE_MS = 60_000;

/** The gateway's own owner-admitted session (agent `gateway` in the demo case). */
export type ConnectorIdentity = Readonly<{ session: string; signHash: SignHash }>;
/** How a recording went, as the gateway reports it beside the decision. */
export type Recorded = Readonly<{ recorded: true; eventId: string }> | Readonly<{ recorded: false; reason: string }>;
/** What an upstream may report in `structuredContent.irontrellis` for a job or tool configured with `records`. */
export type UpstreamReport = Readonly<{
  refusal?: Readonly<{ code: string }>;
  effect?: Readonly<{ metric: string; unit: string; amount: string }>;
  counterpartyReceipt?: Json;
}>;
export const RECORD_KINDS = ["refusal", "effect", "receipt"] as const;
export type RecordKind = (typeof RECORD_KINDS)[number];

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9:._@/+-]{0,127}$/;
const AMOUNT = /^(0|[1-9][0-9]{0,77})$/;
const outcomeOf = (result: RefusalResult | { eventId: string }): Recorded =>
  "eventId" in result ? { recorded: true, eventId: result.eventId } : { recorded: false, reason: result.reason };
// A-179.4: a record past the session time horizon is not signed; its not-recorded reason is SESSION_TIME_HORIZON.
const failed = (error: unknown): Recorded => ({ recorded: false, reason: (error as { detail?: { reason?: unknown } } | null)?.detail?.reason === "SESSION_TIME_HORIZON" ? "SESSION_TIME_HORIZON" : codeOf(error) ?? "WRITE_UNCONFIRMED" });

/** An own member of a reply object, or undefined: nothing inherited from Object.prototype is ever read (Astra 20261111T065649Z). */
const own = (value: unknown, key: string): unknown => (value !== null && typeof value === "object" && Object.hasOwn(value, key) ? (value as Record<string, unknown>)[key] : undefined);
/**
 * The `structuredContent.irontrellis` block of an upstream reply, kept only when well formed. Own members only, and a frozen
 * null-prototype result written with defineField: a member planted on Object.prototype can neither supply a report the
 * upstream never sent nor refuse or take a field (a getter without a setter, or a setter, under assignment).
 */
export function upstreamReport(structured: unknown): UpstreamReport {
  const out: Record<string, unknown> = Object.create(null);
  const b = own(structured, "irontrellis");
  if (b === null || typeof b !== "object" || Array.isArray(b)) return Object.freeze(out);
  const refusal = own(b, "refusal"), code = own(refusal, "code");
  if (typeof code === "string" && IDENTIFIER.test(code)) defineField(out, "refusal", nullRecord({ code }));
  const effect = own(b, "effect"), metric = own(effect, "metric"), unit = own(effect, "unit"), given = own(effect, "amount");
  const amount = typeof given === "number" && Number.isSafeInteger(given) && given >= 0 ? String(given) : given;
  if (typeof metric === "string" && IDENTIFIER.test(metric) && typeof unit === "string" && IDENTIFIER.test(unit) && typeof amount === "string" && AMOUNT.test(amount)) {
    defineField(out, "effect", nullRecord({ metric, unit, amount }));
  }
  const receipt = own(b, "counterpartyReceipt");
  if (receipt !== null && typeof receipt === "object" && !Array.isArray(receipt)) defineField(out, "counterpartyReceipt", receipt as Json);
  return Object.freeze(out) as UpstreamReport;
}
const nullRecord = <T extends object>(fields: T): T => Object.freeze(Object.assign(Object.create(null) as T, fields));

/** Borrowed Core-owned session operations; no store or close capability. */
export type RecorderBackend = Readonly<{
  format: string;
  actor: Pick<ReturnType<typeof openLocalRuntime>, "recordRefusal" | "flushRateCounts">;
  connector?: Pick<ReturnType<typeof openLocalRuntime>, "recordRefusal" | "recordEffect" | "recordCounterpartyReceipt" | "flushRateCounts">;
  connectorAgentId?: string;
  hasRefusal(refusalId: string): boolean;
  /** A-38.4: Core's code for a call of the agent whose session is not current (undefined when it is current). */
  nonCurrentSessionCode?(request: Readonly<{ action: string; resource: string }>): string | undefined;
}>;
/**
 * The Coordinator's ruling 20261122T160143Z item 2: the grants' decision for the agent's current session, read without a
 * role tenure (what the hook decides on): their DENY code, else undefined. The gateway supplies it from its shared core.
 */
export type CurrentGrantsDeny = (request: Readonly<{ action: string; resource: string }>) => string | undefined;
export function createRecorder(local: LocalExecutionOptions, connector: ConnectorIdentity | undefined, borrowed?: RecorderBackend, currentGrantsDeny?: CurrentGrantsDeny) {
  const historyFile = local.historyFile;
  const format2 = (): boolean => borrowed !== undefined ? borrowed.format === "irontrellis-event/2" : openHistoryStore(historyFile, { inspect: true, witness: false }).format === "irontrellis-event/2";
  const budgetMs = local.refusalPolicy?.recordBudgetMs ?? REFUSAL_POLICY_DEFAULTS.recordBudgetMs;
  const actor = () => borrowed !== undefined ? borrowed.actor : openLocalRuntime({ ...local, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, ...local.refusalPolicy } });
  const ownSession = () => borrowed !== undefined ? borrowed.connector : connector === undefined ? undefined : openLocalRuntime({ ...local, session: connector.session, signHash: connector.signHash, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, ...local.refusalPolicy } });
  const connectorId = (): string | undefined => {
    if (borrowed !== undefined) return borrowed.connectorAgentId;
    if (connector === undefined) return undefined;
    return openHistoryStore(historyFile, { inspect: true, witness: false }).state().runtimeSessions.get(connector.session)?.agentId;
  };
  /** A CONNECTOR write, bounded like a refusal (A-38.1): a late write keeps running and names the same id. */
  /**
   * Flushes `actorId`'s rate-limit counts through `writes`; never throws (what is not written stays pending). With
   * `deadlineMs` 0 nothing is claimed or written to the history: the running batch is only made durable in the pending file.
   */
  const flushCounts = async (writes: Readonly<{ flushRateCounts: (actorId: string, options?: Readonly<{ deadlineMs?: number }>) => Promise<unknown> }>, actorId: string, deadlineMs: number = budgetMs): Promise<void> => {
    if (!rateCountsWaiting(historyFile, actorId)) return;
    try { await h2Await("records/await-001", () => (writes.flushRateCounts(actorId, { deadlineMs }))); } catch { /* kept pending */ }
  };
  /** Waits for `work` at most `ms` (`late` past it); the work keeps running. */
  const within = async <T>(work: Promise<T>, ms: number, late: T): Promise<T> => {
    work.catch(() => undefined);
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<T>((resolve) => { timer = setTimeout(() => resolve(late), Math.max(0, ms)); timer.unref(); });
    try { return await Promise.race([work, deadline]); } finally { if (timer !== undefined) clearTimeout(timer); }
  };
  const bounded = async (write: Promise<RefusalResult | { eventId: string }>, ms: number = budgetMs): Promise<Recorded> =>
    h2Await("records/await-002", () => within(write.then(outcomeOf, failed), ms, { recorded: false as const, reason: "RECORD_DEADLINE" }));
  /** What is left of one recordBudgetMs started at `started` (performance.now()), in whole milliseconds; never negative. */
  const remaining = (started: number): number => Math.max(0, Math.floor(budgetMs - (performance.now() - started)));
  // Side-log appends still running (a record that landed late); the gateway's close waits for them (drain).
  const sideLines = new Set<Promise<void>>();
  // Per actor whose counts this recorder handled: the timer of the next save of counts held only in this process
  // (RATE_COUNT_SAVE_MS), while one is pending.
  const saveTimers = new Map<string, NodeJS.Timeout | undefined>();
  /**
   * After a CONNECTOR refusal (A-38.4, A-42): `actorId`'s rate-limit counts. Beside a recorded refusal they are flushed
   * (signed by the connector) in what is left of the budget. After any other answer nothing is written: a RATE_LIMITED
   * answer was counted in Core's in-process running batch (one aggregate per actor), and a save of it to the pending file
   * is scheduled RATE_COUNT_SAVE_MS later, off the caller's path, unless a recorded refusal flushes it first. So a flood
   * of refused calls writes no pending-file batch per answer: at most one save per actor per RATE_COUNT_SAVE_MS, one flush
   * per recorded refusal (A-23: maxPerMinute) and one save at close. Never throws.
   */
  const countsAfter = async (writes: Parameters<typeof flushCounts>[0], actorId: string, recorded: Recorded, started: number, spent = false): Promise<void> => {
    if (recorded.recorded) {
      clearTimeout(saveTimers.get(actorId)); saveTimers.set(actorId, undefined);
      // MR-474: `spent` (an earlier wait's own timer used up the budget): nothing is left, whatever a later clock read says.
      const left = spent ? 0 : remaining(started);
      await h2Await("records/await-013", () => (within(flushCounts(writes, actorId, left), left, undefined)));
      return;
    }
    if (!saveTimers.has(actorId)) saveTimers.set(actorId, undefined); // drain saves this actor's counts at close
    if (saveTimers.get(actorId) !== undefined || runningRateCount(historyFile, actorId) === 0) return;
    const timer = setTimeout(() => { saveTimers.set(actorId, undefined); void flushCounts(writes, actorId, 0); }, RATE_COUNT_SAVE_MS);
    timer.unref();
    saveTimers.set(actorId, timer);
  };
  /**
   * One CONNECTOR refusal through the connector's session `writes` (agent `id`), within ONE recordBudgetMs from `started`
   * (the caller's entry): the record gets what the prelude left, the side line and the counts what the record left. All
   * asynchronous waits share one recordBudgetMs; this is not a hard wall-clock bound, because synchronous filesystem and
   * CPU work and scheduler delay cannot be preempted (a late write keeps running and names the same id). A-42: with
   * `template`, `request.resource` is the template and the rendered request goes to the local side log, ONLY once the refusal is
   * recorded (a COALESCED or RATE_LIMITED answer appends nothing; a record that lands after the deadline still gets its
   * line), and only to a private file (appendSideLogLine). A side line that cannot be written leaves the record with a digest
   * no local line explains: one stderr line says so (docs/reference/operator-monitoring-incidents.md).
   */
  const connectorRefusal = async (writes: NonNullable<ReturnType<typeof ownSession>>, id: string, request: Readonly<{ actorId: string; action: string; resource: string }>,
    code: string, template: string | undefined, started: number): Promise<Recorded> => {
    if (remaining(started) === 0) return { recorded: false, reason: "RECORD_DEADLINE" };
    const claimedAt = local.now(), refusalId = derivedId("refusal", id);
    const rendered = { actorId: request.actorId, action: request.action, resource: request.resource, claimedAt };
    const detailDigest = hash(rendered) as ContentHash;
    const write = writes.recordRefusal({ refusalId, request: { ...rendered, resource: template ?? request.resource }, connector: { connectorId: id, refusalCode: code, detailDigest } });
    write.catch(() => undefined);
    let side: Promise<void> | undefined;
    if (template !== undefined) {
      const log = renderedRequestLogPathFor(historyFile);
      side = write.then((result) => ("eventId" in result ? h2Await("records/await-014", () => appendSideLogLine(log, { refusalId, detailDigest, rendered })).then(() => undefined, (error: unknown) => {
        // The record stands with its digest; the operator is told why no local line explains it (bounded by A-23 with the records).
        operatorLine(`irontrellis-mcp: refusal ${refusalId} is recorded by its digest only: its rendered request was not written to the side log: ${describeError(error)}\n`);
      }) : undefined)).then(() => undefined, () => undefined);
      const tracked = side;
      sideLines.add(tracked); void tracked.then(() => sideLines.delete(tracked));
    }
    const recorded = await h2Await("records/await-012", () => (bounded(write, remaining(started))));
    // MR-474: the side line's wait carries its timer's result: when the timer won, the counts get no budget (only made durable).
    const sideLate = side !== undefined && recorded.recorded ? await within(side.then(() => false), remaining(started), true) : false;
    await countsAfter(writes, request.actorId, recorded, started, sideLate);
    return recorded;
  };
  /**
   * The history-decided DENY path (A-38): a CORE or BUDGET refusal of the agent's own session, re-derived by Core before it
   * signs, A-23's coalescing and rate limit applied by the same writer; this agent's spool drained first; past the budget
   * the input is spooled; then the actor's counts flushed, signed by its session. `started` absent (the ordinary DENY):
   * the drain unbounded, the record bounded by recordBudgetMs, the flush with its own (the gateway lives on). `started`
   * given (the closed-tenure DENY, ruling 20261122T160143Z item 2): ONE recordBudgetMs from it for the drain, the record
   * and the flush. All asynchronous waits share one recordBudgetMs; this is not a hard wall-clock bound, because
   * synchronous filesystem and CPU work and scheduler delay cannot be preempted.
   */
  const historyRefusal = async (request: Readonly<Omit<RefusalInput["request"], "claimedAt">>, started?: number): Promise<Recorded> => {
    const claimedAt = local.now();
    const writes = actor();
    // A-38.2: this agent's spooled refusals first, re-derived at the drain time (the attempt time goes to the side log).
    // MR-474: the drain's own deadline (its timer, DrainReport) and the refusal's bound (boundedRefusal's report) decide that the
    // budget is spent; a later clock read never gives the refusal or the counts more.
    const drained = { deadlineReached: false, writeStillRunning: false }, bound = { deadlineReached: false };
    const left = (): number => drained.deadlineReached || bound.deadlineReached ? 0 : remaining(started!);
    if (existsSync(refusalSpoolPathFor(historyFile))) {
      const known = (refusalId: string): boolean => borrowed !== undefined ? borrowed.hasRefusal(refusalId) : openHistoryStore(historyFile, { inspect: true, witness: false }).state().refusals.has(refusalId);
      await h2Await("records/await-005", () => (drainRefusalSpool(historyFile, writes, request.actorId, local.now, known, started === undefined ? {} : { deadlineMs: remaining(started), report: drained })));
    }
    const refusalId = derivedId("refusal", request.actorId);
    // This refusal may still be spooled, so it is counted only when the write wins its budget; then this actor's
    // rate-limit counts (the drain's and this one) are flushed, signed by its session.
    const result = await h2Await("records/await-006", () => (boundedRefusal(historyFile, writes.recordRefusal({ refusalId, request: { ...request, claimedAt } }, { countRateLimited: false }),
      Object.freeze({ version: REFUSAL_SPOOL_VERSION, refusalId, attemptedAt: claimedAt, request }), started === undefined ? budgetMs : left(), bound)));
    countIfRateLimited(historyFile, request.actorId, claimedAt, result);
    await h2Await("records/await-007", () => (started === undefined ? flushCounts(writes, request.actorId) : within(flushCounts(writes, request.actorId, left()), left(), undefined)));
    return outcomeOf(result);
  };
  return {
    /**
     * A DENY or INDETERMINATE decision of the history on `request` (actor = the agent the gateway acts for). `template`
     * set: the resource was rendered from tool arguments, so a CONNECTOR refusal carries the template and a digest (A-42).
     */
    async decision(request: Readonly<Omit<RefusalInput["request"], "claimedAt">>, options: Readonly<{ template?: string; code?: string }> = {}): Promise<Recorded | undefined> {
      const started = performance.now();
      try {
        if (!format2()) return undefined;
        if (options.template !== undefined) {
          const id = connectorId(), writes = ownSession();
          if (id === undefined || writes === undefined || options.code === undefined) return undefined;
          // A-42, the one shared path (connectorRefusal, as withoutSession): the template and the digest in the history, the
          // rendered request only in the private side log once recorded, one recordBudgetMs, the counts kept in the process
          // between recorded refusals. A CONNECTOR refusal is never spooled; the writer counts a RATE_LIMITED answer itself.
          return await h2Await("records/await-003", () => (connectorRefusal(writes, id, { actorId: request.actorId, action: request.action, resource: request.resource }, options.code!, options.template, started)));
        }
        return await historyRefusal(request);
      } catch (error) {
        return failed(error);
      }
    },
    /**
     * An upstream refused a forwarded call: a CONNECTOR refusal (attested, not re-derived) with the upstream's code, within
     * ONE recordBudgetMs from entry (SPEC r5.2 :908, A-38.1; the Coordinator's ruling 20261122T123317Z (b), as item 3 for
     * the other CONNECTOR paths): the synchronous prelude counts against it, the record gets what is left (it is started
     * even when nothing is: a late record keeps running and lands before close), and the actor's rate-limit counts what the
     * record left (countsAfter: signed beside a recorded refusal, else kept in the process and saved on the minute timer or
     * at close). All asynchronous waits share one recordBudgetMs; this is not a hard wall-clock bound, because synchronous
     * filesystem and CPU work and scheduler delay cannot be preempted.
     */
    async upstreamRefusal(request: Readonly<{ actorId: string; action: string; resource: string }>, code: string, reply: unknown): Promise<Recorded | undefined> {
      const started = performance.now();
      try {
        const id = connectorId(), writes = ownSession();
        if (!format2() || id === undefined || writes === undefined) return undefined;
        // The record is always started (a late one keeps running, owned until close, and names the same id); the caller
        // waits for it only what is left of the budget.
        const recorded = await h2Await("records/await-008", () => (bounded(writes.recordRefusal({ refusalId: derivedId("refusal", id), request: { ...request, claimedAt: local.now() }, connector: { connectorId: id, refusalCode: code, detailDigest: hash(reply) as ContentHash } }), remaining(started))));
        await h2Await("records/await-009", () => (countsAfter(writes, request.actorId, recorded, started)));
        return recorded;
      } catch (error) {
        return failed(error);
      }
    },
    /**
     * A-38.4 (SPEC r5.2 §10.1.1 item 9(d)): a call refused because the agent the gateway acts for has no current session
     * (fenced, terminated or expired: RUNTIME_NOT_CURRENT; a never-admitted session is refused when the gateway opens, so
     * no call of it reaches here). Its own session cannot sign, so the gateway records a CONNECTOR refusal through its own
     * owner-admitted session, in the hook's shape (packages/hooks/src/refusals.ts, `withoutSession`):
     * `connector.connectorId` = the connector's agent, `request.actorId` = the agent, `connector.detailDigest` = sha256 of
     * the canonical rendered request {actorId, action, resource, claimedAt}, and `connector.refusalCode` = the code Core
     * derives as the hook does (SharedRecording.nonCurrentSessionCode on the request as rendered: the grants' DENY code, else
     * SESSION_FENCED or SESSION_EXPIRED). The session being current after all (the call was refused for a role tenure, not
     * the session) is not A-38.4: the gateway then records what the hook records in that state (the Coordinator's ruling
     * 20261122T160143Z item 2; the hook decides without a tenure): if the agent's grants deny the request
     * (`currentGrantsDeny`), their DENY through the history-decided DENY path (historyRefusal: a CORE or BUDGET refusal of
     * the agent's own session; with `template`, the A-42 CONNECTOR refusal by template and digest, as `decision` records
     * it), under the same limiter and the one recordBudgetMs from entry; if they allow it, nothing (the hook allows the
     * call). The answer stays RUNTIME_NOT_CURRENT either way. A-42: with `template` (the resource was rendered from tool
     * arguments) `request.resource` is the template as configured and the rendered request goes only to the local side log
     * (renderedRequestLogPathFor, the hook's file and line), once the refusal is recorded, never into the history.
     * Bounded by ONE recordBudgetMs from entry (SPEC :908, A-38.1; the Coordinator's ruling 20261122T092627Z item 3): the
     * synchronous prelude (format, connector, the Core projection) counts against it, then the record, the side line and the
     * counts share what is left (connectorRefusal). All asynchronous waits share one recordBudgetMs; this is not a hard
     * wall-clock bound, because synchronous filesystem and CPU work and scheduler delay cannot be preempted. A-23's
     * coalescing against the history
     * (`refusalPolicy.coalesceMs`, default 60,000 ms) and per-actor rate limit (`refusalPolicy.maxPerMinute`, default 6)
     * apply through the same Core writer; RATE_LIMITED answers are counted in Core's in-process running batch and signed by
     * the connector (REFUSALS_RATE_LIMITED) beside the next recorded refusal, saved to the pending file at most once per
     * RATE_COUNT_SAVE_MS otherwise (countsAfter) and at close (drain). A fenced agent's calls therefore write at most
     * maxPerMinute refusals and as many count events per minute, and at most one pending-file save per minute besides,
     * however many it makes. Without the connector session nothing is recorded (A-38.4: "If the hook itself has no session,
     * nothing is recorded"); nothing on a legacy or format-1 history. Never throws: the answer does not depend on it.
     */
    async withoutSession(request: Readonly<{ actorId: string; action: string; resource: string }>, options: Readonly<{ template?: string }> = {}): Promise<Recorded | undefined> {
      const started = performance.now();
      try {
        if (!format2()) return undefined;
        const derive = borrowed?.nonCurrentSessionCode;
        if (derive === undefined) return undefined;
        const code = derive({ action: request.action, resource: request.resource });
        if (code === undefined) {
          // The session is current: refused for a closed role tenure (ruling 20261122T160143Z item 2, above).
          const denied = currentGrantsDeny?.({ action: request.action, resource: request.resource });
          if (denied === undefined) return undefined;
          if (options.template === undefined) return await historyRefusal(request, started);
          const tid = connectorId(), twrites = ownSession();
          if (tid === undefined || twrites === undefined) return undefined;
          return await h2Await("records/await-003", () => (connectorRefusal(twrites, tid, request, denied, options.template, started)));
        }
        const id = connectorId(), writes = ownSession();
        if (id === undefined || writes === undefined) return undefined;
        return await connectorRefusal(writes, id, request, code, options.template, started);
      } catch (error) {
        return failed(error);
      }
    },
    /**
     * Before the gateway closes its borrowed Core owner: waits for side-log lines of records that landed late, then makes
     * every count still held only in this process durable in the pending file (RATE_COUNT_SAVE_MS). Never throws.
     */
    async drain(): Promise<void> {
      try {
        await Promise.allSettled([...sideLines]);
        const writes = ownSession();
        if (writes === undefined) return;
        for (const [actorId, timer] of [...saveTimers]) { clearTimeout(timer); saveTimers.set(actorId, undefined); if (runningRateCount(historyFile, actorId) > 0) await flushCounts(writes, actorId, 0); }
      } catch { /* kept in memory; lost with the process (RATE_COUNT_SAVE_MS) */ }
    },
    /** A measurement the upstream reported for an admitted intent, recorded as measured by the gateway (CONNECTOR, SPEC §10.2). */
    async effect(intentId: string, effect: NonNullable<UpstreamReport["effect"]>, reply: unknown): Promise<Recorded | undefined> {
      try {
        const id = connectorId(), writes = ownSession();
        if (!format2() || id === undefined || writes === undefined) return undefined;
        return await h2Await("records/await-010", () => (bounded(writes.recordEffect({ intentId, operationId: intentId, measurer: { kind: "CONNECTOR", id }, metric: effect.metric, unit: effect.unit, amount: effect.amount, observedAt: local.now(), detailDigest: hash(reply) as ContentHash }))));
      } catch (error) {
        return failed(error);
      }
    },
    /** A receipt envelope the upstream's counterparty signed, wrapped by the connector session (SPEC §11.2). */
    async receipt(intentId: string, envelope: Json): Promise<Recorded | undefined> {
      try {
        const writes = ownSession();
        if (!format2() || writes === undefined) return undefined;
        return await h2Await("records/await-011", () => (bounded(writes.recordCounterpartyReceipt({ intentId, envelope: envelope as never }))));
      } catch (error) {
        return failed(error);
      }
    },
  };
}
export type Recorder = ReturnType<typeof createRecorder>;
