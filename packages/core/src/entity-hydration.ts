/**
 * Isolated Stage2 extraction from 44bad state-rebuild.ts (not enabled product code).
 * Input records and cited events must already be authenticated by the record/event reader.
 * A result supplies one logical member and its real join position, never a population,
 * map size, actor-wide reservation map, or a cache/pinning policy.
 */
import { parseAmountString } from "./canonical.ts";
import { deriveAdapterIdentityForAcceptedAdmission } from "./authority.ts";
import { EngineError } from "./errors.ts";
import type { MutableReplayState } from "./state.ts";
import type { CanonicalEvent, ContentHash, HistoryHead, IntentOutcomeState, OutcomeRecord, TransactionIntent, U53 } from "./types.ts";

export type EntityRecord = Readonly<Record<string, unknown>>;
type Value<M> = M extends ReadonlyMap<string, infer V> ? V : never;
export type PositionedEntry<V> = Readonly<{ key: string; value: V; position: number }>;
export type UnorderedEntry<V> = Readonly<{ key: string; value: V; order: "ITERATION_UNSUPPORTED" }>;
export type IntentDeclaration = Value<MutableReplayState["intentDeclarations"]>;
export type IntentAdmission = Value<MutableReplayState["intentAdmissions"]>;
export type IntentContext = Readonly<{
  /** Reader returns the canonical event after matching its authenticated event record. */
  eventAt(position: number, what: string): CanonicalEvent;
  headAt(position: number): HistoryHead;
  /** The original event outside a migrated prefix; exact inverted source form inside it. */
  admissionSourceEvent(position: number): CanonicalEvent;
  algorithmAt(position: number): Parameters<typeof deriveAdapterIdentityForAcceptedAdmission>[3];
}>;
const invalid = (reason: string): EngineError => new EngineError("INVALID_INPUT", `rebuildReplayState: ${reason}`);
const num = (value: unknown, what: string): number => { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw invalid(`${what} must be a U53`); return value; };
const amountField = (value: unknown, what: string): bigint => { const parsed = parseAmountString(value); if (parsed === undefined) throw invalid(`${what} must be an Amount string`); return parsed; };
const engineAmount = (value: unknown): bigint | undefined => (typeof value === "string" ? parseAmountString(value) : typeof value === "bigint" ? value : undefined);
const positioned = <V>(key: string, value: V, position: number): PositionedEntry<V> => Object.freeze({ key, value, position });

/** state-rebuild.ts:267-275; declaration membership is unconditional for an intent record. */
export function deriveIntentDeclaration(r: EntityRecord, context: Pick<IntentContext,"eventAt">): PositionedEntry<IntentDeclaration> {
  const id = r.intentId as string, position = num(r.declarationPosition, "intent.declarationPosition");
  const event = context.eventAt(position, `intent ${id}`);
  const fields: Record<string, unknown> = { ...event.data };
  delete fields.declarationAuthorization;
  const amount = engineAmount(fields.amount);
  const data = Object.freeze({ ...fields, ...(amount === undefined ? {} : { amount }) }) as unknown as TransactionIntent;
  return positioned(id, Object.freeze({ data, declarationDigest: (r.declarationDigest as ContentHash | null) ?? null }), position);
}
/** state-rebuild.ts:276-291; absent admission remains absent, including declared-only intents. */
export function deriveIntentAdmission(r: EntityRecord, declaration: IntentDeclaration, context: IntentContext): PositionedEntry<IntentAdmission> | undefined {
  if (r.admissionPosition === null) return undefined;
  const id = r.intentId as string, position = num(r.admissionPosition, "intent.admissionPosition");
  const event = context.eventAt(position, `admission of ${id}`);
  const proof = event.data.authorizationProof as EntityRecord & { request: EntityRecord & { actorId: string }; controllingAuthorityIds: readonly string[] };
  const head = context.headAt(position);
  return positioned(id, Object.freeze({
    intentId: id, actorId: proof.request.actorId, nonce: proof.nonce as string, admissionEventId: event.id, admissionEventPosition: position, admissionHead: head,
    runtimeSessionId: proof.runtimeSessionId as string, credentialKeyId: proof.credentialKeyId as string, controlEpoch: proof.controlEpoch as U53, roleId: proof.roleId as string, roleTenureId: proof.roleTenureId as string,
    adapterIdentity: deriveAdapterIdentityForAcceptedAdmission(context.admissionSourceEvent(position), head, declaration.data.adapterProfile, context.algorithmAt(position)),
  }), position);
}
/** One member of the actor's nested view; no actor-wide Map allocation. */
export function deriveNonceReservation(admission: IntentAdmission): Readonly<{ actorId: string; nonce: string; value: Readonly<{ intentId: string; admissionEventId: string; admissionEventPosition: number; admissionHead: HistoryHead }> }> {
  return Object.freeze({ actorId: admission.actorId, nonce: admission.nonce, value: Object.freeze({ intentId: admission.intentId, admissionEventId: admission.admissionEventId, admissionEventPosition: admission.admissionEventPosition, admissionHead: admission.admissionHead }) });
}
/** state-rebuild.ts:307-316; each map keeps its own order position. */
export function deriveIntentConsumption(r: EntityRecord, context: Pick<IntentContext,"eventAt"|"headAt">): PositionedEntry<Value<MutableReplayState["intentConsumptions"]>> | undefined {
  if (r.consumptionPosition === null) return undefined;
  const id = r.intentId as string, position = num(r.consumptionPosition, "intent.consumptionPosition");
  const event = context.eventAt(position, `consumption of ${id}`);
  const d = event.data as { adapterId: string; idempotencyKey: ContentHash; submissionFingerprint: ContentHash; transactionReference: string; acknowledgment: EntityRecord; evidenceReference: EntityRecord };
  return positioned(id, Object.freeze({ intentId: id, eventId: event.id, eventPosition: position, head: context.headAt(position), adapterId: d.adapterId, idempotencyKey: d.idempotencyKey, submissionFingerprint: d.submissionFingerprint,
    transactionReference: d.transactionReference, acknowledgment: d.acknowledgment, evidenceReference: d.evidenceReference }), position);
}
/** state-rebuild.ts:317-332; latest and first terminal remain distinct values. */
export function deriveIntentOutcomes(r: EntityRecord, context: Pick<IntentContext,"eventAt"|"headAt">): Readonly<{ entry: PositionedEntry<IntentOutcomeState>; refs: EntityRecord }> | undefined {
  const outcomes = r.outcomes as readonly EntityRecord[];
  if (outcomes.length === 0) return undefined;
  const id = r.intentId as string, list: OutcomeRecord[] = [];
  let terminal: OutcomeRecord | undefined;
  for (const o of outcomes) {
    const position = num(o.position, "intent.outcomes[].position");
    const event = context.eventAt(position, `outcome of ${id}`);
    const d = event.data as { status: string; attesterId: string; evidenceReference: EntityRecord; noEffect?: EntityRecord };
    const record: OutcomeRecord = Object.freeze({ intentId: id, eventId: event.id, eventPosition: position, head: context.headAt(position), status: d.status, attesterId: d.attesterId, evidenceReference: d.evidenceReference as never, ...(d.noEffect === undefined ? {} : { noEffect: d.noEffect }) });
    list.push(record);
    terminal ??= d.status === "CONFIRMED" || d.status === "FAILED" || d.status === "NOT_DISPATCHED_AUTHORITY_LAPSED" ? record : undefined;
  }
  return Object.freeze({ entry: positioned(id, Object.freeze({ latest: list.at(-1)!, ...(terminal === undefined ? {} : { terminal }) }), num(outcomes[0]!.position, "intent.outcomes[].position")), refs: Object.freeze({ outcomes: Object.freeze(list) }) });
}
/** state-rebuild.ts:333-343; only the record-owned list is materialized. */
export function deriveIntentObservations(r: EntityRecord, context: Pick<IntentContext,"eventAt">): PositionedEntry<Value<MutableReplayState["outcomeObservations"]>> | undefined {
  const observations = r.observations as readonly EntityRecord[];
  if (observations.length === 0) return undefined;
  const id = r.intentId as string;
  const value = Object.freeze(observations.map((o) => {
    const position = num(o.position, "intent.observations[].position");
    const event = context.eventAt(position, `observation of ${id}`);
    const d = event.data as { sourceAdmissionEventId: string; acknowledgment: EntityRecord; actorId: string };
    return Object.freeze({ intentId: id, sourceAdmissionEventId: d.sourceAdmissionEventId, acknowledgment: d.acknowledgment, actorId: d.actorId, eventId: event.id, eventPosition: position, observedAt: event.timestamp });
  }));
  return positioned(id, value, num(observations[0]!.position, "intent.observations[].position"));
}
/** Sparse entity wrapper suitable for an external event-pinned frame; no membership counters. */
export function hydrateIntent(r: EntityRecord, context: IntentContext) {
  const declaration = deriveIntentDeclaration(r, context);
  const admission = deriveIntentAdmission(r, declaration.value, context);
  const consumption = deriveIntentConsumption(r, context);
  const outcomes = deriveIntentOutcomes(r, context);
  const observations = deriveIntentObservations(r, context);
  return Object.freeze({ declaration, ...(admission === undefined ? {} : { admission, nonceReservation: deriveNonceReservation(admission.value) }),
    ...(consumption === undefined ? {} : { consumption }), ...(outcomes === undefined ? {} : { outcomes }), ...(observations === undefined ? {} : { observations }) });
}
/** state-rebuild.ts:263: usage record has no position. Never synthesize one for iteration. */
export function deriveUsage(key: string, r: EntityRecord): UnorderedEntry<Value<MutableReplayState["usageCounters"]>> {
  return Object.freeze({ key, value: Object.freeze({ authorityId: r.authorityId as string, admittedTransactionCount: num(r.admittedTransactionCount, "usage.admittedTransactionCount"), admittedCumulativeAmount: amountField(r.admittedCumulativeAmount, "usage.admittedCumulativeAmount") }), order: "ITERATION_UNSUPPORTED" });
}
/** state-rebuild.ts:451: the actual declaration position exists for resident budgets. */
export function deriveBudget(r: EntityRecord): PositionedEntry<Value<MutableReplayState["budgets"]>> {
  return positioned(r.budgetId as string, r, num(r.declaredAtPosition, "budget.declaredAtPosition"));
}
/** state-rebuild.ts:452: whole rebuild's key sort is not a source position or a bounded iteration API. */
export function deriveBudgetUsage(key: string, r: EntityRecord): UnorderedEntry<Value<MutableReplayState["budgetUsage"]>> {
  return Object.freeze({ key, value: r, order: "ITERATION_UNSUPPORTED" });
}
