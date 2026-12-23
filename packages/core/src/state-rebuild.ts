import { inheritReplayGeneration } from "./replay-generation.ts";
import {capacityQuotaValues} from "./capacity-record-values.ts";
import {derivePrincipal,deriveAgent,deriveRole,deriveTenure,deriveSession,deriveDuty,deriveObligation,deriveReceipt,deriveSuccession} from "./entity-hydration-extended.ts";
import {deriveNonce} from "./entity-hydration-extended.ts";
import {deriveIntentAdmission,deriveNonceReservation,deriveIntentDeclaration,deriveIntentConsumption,deriveIntentOutcomes,deriveIntentObservations,deriveUsage,deriveBudgetUsage} from "./entity-hydration.ts";
/**
 * Rebuild of the replay state from a §7.2 record set (SPEC-IRONTRELLIS-CORE-v2 §7.1, the normative invariant; §7.5 step 4).
 *
 * `rebuildReplayState(records, events)` reconstructs every field of the replay state at the position the `event`
 * records cover from (the record set, the events the records reference by position) without re-validating the
 * prefix: no signature is checked and no transition runs. The derivation table in `state-records.ts` is this module's
 * inverse direction; every format-1 record and index is rebuilt in event order (each record's `position`), so the rebuilt
 * state answers every operation as a full replay does (builder test T2).
 *
 * What the records do not carry and is read from the events (allowed by §7.1: "a record may refer to an event by
 * `position` and the referenced event's data is then read from the history file"): the grant in event order, the
 * declaration's `adapterProfile`/fields, the admission proof's runtime fields and domain, consumption and outcome
 * payloads, observation acknowledgments, duty assignment/review payloads, receipt payloads, the appointment's
 * `successionRuleId`, the termination's lock, witness binding payloads (url, name, registration) and, for a migrated
 * history, the prefix events (inverted to the source's form to recompute the `shadow` hashes). Per-position roots and
 * projection heads before the rebuilt position are not kept (`stateRoots[q]`, `projectionHeads[q]` for q < p are
 * unfilled): nothing reads them through the state — checkpoints verify `rootAt(p−1)` of the live position only,
 * attestations and the export view compute an earlier root by a prefix replay when it is missing; the `event` records
 * carry every per-position hash. The projection head at `p` is either given (a resume takes it from the owner-signed
 * attestation or checkpoint that vouched for the root) or recomputed over the event records' `eventHash`es (T2).
 * The capacity ledger is rebuilt from the intent, duty and obligation records; `canonicalBytes` is Σ of the canonical
 * store lines of the events unless the caller supplies the canonical prefix size.
 */
import { canonicalEncode, captureValue, compareProtocolStrings, parseAmountString } from "./canonical.ts";
import { admittedBudgetFacts, declaredBudgetRecord, type BudgetRecord } from "./budgets.ts";
import { formatTwoLineBytes, DUTY_CONTEST_QUOTA, DUTY_DISPOSITION_QUOTA } from "./capacity.ts";
import { EngineError } from "./errors.ts";
import { controlEffect, hashAlgorithmOf, MAX_EVENT_DATA_BYTES, sessionCredential, TRELLIS2_FORMAT } from "./events.ts";
import { RecordChain } from "./hash.ts";
import { checkpointIdKey, createOrdinaryReplayState as createReplayState, indexDispatchEffect, indexDispatchMatch, indexLatestRefusal, indexObservation, indexOverrideCoverage, recordCounterpartyEnvelope, rememberAdmissionBudgetFacts, setAdmissionFactsRebuilder, reopenShadow, rebuildRelayIndexes, type MutableReplayState } from "./state.ts";
import { envelopeDigest } from "./session-auth.ts";
import { snapshotCompareEnabled } from "./snapshot-compare.ts";
import { leafOf, snapshotLeafOf, projectionHeadAfter, projectionRow, reconciliationCursorKey, recordKey, STATE_RECORD_KINDS, type StateRecordKind } from "./state-records.ts";
import { RecordTree, rootOfHashStream } from "./state-roots.ts";
import { OrderedRecordKeys } from "./ordered-record-keys.ts";
import { CONTROL_EVENT_TYPES } from "./types.ts";
import { invertTranscription } from "./transcription.ts";
import type {
  AuthorityGrant, AuthorityRecord, BoundWitness, CanonicalEvent, ContentHash, EventType, HistoryHead, IntentOutcomeState, NonceReservation, OutcomeRecord, OwnerPolicy,
  RelayPolicyRecord, RelayStateRecord, RoleRecord, RoleTenureRecord, TransactionIntent, U53,
} from "./types.ts";

type Rec = Readonly<Record<string, unknown>>;
export type RecordInput = Readonly<{ kind: string; key: string; record: Rec }>;
export type RebuildOptions = Readonly<{
  /** `projectionHead(p)` when known from an owner-signed source (SPEC §7.5 step 3); recomputed over the event records otherwise. */
  projectionHead?: ContentHash | null;
  /** The bytes of the canonical store lines 0…p when the caller knows them (a store's own file); computed otherwise. */
  canonicalBytes?: number;
  /** The §7.1 leaves the caller already computed for these records (`recomputeRoot`), keyed `kind\u0000key`; computed otherwise. */
  leaves?: ReadonlyMap<string, Uint8Array>;
  /**
   * The aligned-subtree cache `recomputeRootTree` built over exactly these leaves (A-67): adopted as the state's head
   * cache when its leaves are the very ones the rebuild uses, in the same order, so the root is not hashed twice and the
   * tail replay updates it incrementally; a fresh tree otherwise.
   */
  tree?: RecordTree;
}>;
type InternalRebuildOptions = RebuildOptions & Readonly<{ exportView?: boolean }>;

const invalid = (reason: string): EngineError => new EngineError("INVALID_INPUT", `rebuildReplayState: ${reason}`);
const num = (value: unknown, what: string): number => { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw invalid(`${what} must be a U53`); return value; };
const str = (value: unknown, what: string): string => { if (typeof value !== "string") throw invalid(`${what} must be a string`); return value; };
const amountField = (value: unknown, what: string): bigint => { const parsed = parseAmountString(value); if (parsed === undefined) throw invalid(`${what} must be an Amount string`); return parsed; };
const byPosition = <T extends Rec>(entries: Iterable<T>, field = "position"): T[] => [...entries].sort((a, b) => (a[field] as number) - (b[field] as number));
const LIFECYCLE_OF_INTENT = 11; // the lifecycle record types a declared job reserves (capacity.ts LIFECYCLE)
const KINDS: ReadonlySet<string> = new Set(STATE_RECORD_KINDS);

/**
 * SPEC §7.1: the full replay state at the position the `event` records cover, from the records and the events they
 * reference. Throws `INVALID_INPUT` when the records are not a consistent format-2 record set or an event they
 * reference is missing or differs from its `event` record (id, type, timestamp).
 */
function rebuildReplayStateInner(records: Iterable<RecordInput>, events: ArrayLike<CanonicalEvent>, options: InternalRebuildOptions = {}): MutableReplayState {
  // ---- index the records by kind
  const byKind = new Map<StateRecordKind, Map<string, Rec>>();
  for (const kind of STATE_RECORD_KINDS) byKind.set(kind, new Map());
  let count = 0;
  for (const entry of records) {
    if (entry === null || typeof entry !== "object" || !KINDS.has(entry.kind) || typeof entry.key !== "string" || entry.record === null || typeof entry.record !== "object") throw invalid("every record must be {kind, key, record} with a §7.2 kind");
    const map = byKind.get(entry.kind as StateRecordKind)!;
    if (map.has(entry.key)) throw invalid(`duplicate record (${entry.kind}, ${entry.key})`);
    map.set(entry.key, entry.record);
    count += 1;
  }
  const of = (kind: StateRecordKind): Map<string, Rec> => byKind.get(kind)!;
  // ---- events: positions 0…p, contiguous, each matching its record
  const eventRecords = [...of("event").values()].sort((a, b) => (a.position as number) - (b.position as number));
  if (eventRecords.length === 0) throw invalid("no event records");
  const p = eventRecords.length - 1;
  if (events.length < p + 1) throw invalid(`the records reference positions through ${p} but only ${events.length} events were given`);
  const eventHashes: ContentHash[] = [], recordHashes: ContentHash[] = [];
  for (let q = 0; q <= p; q += 1) {
    const r = eventRecords[q]!;
    if (r.position !== q) throw invalid(`event records are not contiguous at ${q}`);
    eventHashes.push(str(r.eventHash, "event.eventHash") as ContentHash);
    recordHashes.push(str(r.recordHash, "event.recordHash") as ContentHash);
  }
  // Events are read only where a record references them (a resuming store hands a lazily verified array: touching an
  // element parses and verifies that line, SPEC §7.5 step 2); each one read must match its `event` record.
  const captured = new Map<number, CanonicalEvent>();
  const eventAt = (position: number, what: string): CanonicalEvent => {
    const known = captured.get(position);
    if (known !== undefined) return known;
    const event = position <= p ? events[position] : undefined;
    const r = eventRecords[position];
    if (event === undefined || r === undefined) throw invalid(`${what} references position ${position} beyond the records`);
    if (event.id !== r.eventId || event.type !== r.type || event.timestamp !== r.timestamp) throw invalid(`event ${position} does not match its record`);
    // As replay holds it: a frozen canonical copy (keys in canonical order), so the records and answers built from it are byte-equal to a replay's.
    let data: unknown;
    try { data = captureValue(event.data, { maxTotalBytes: MAX_EVENT_DATA_BYTES, maxDepth: 29 }); } catch { throw invalid(`event ${position} is not canonical`); }
    const copy: CanonicalEvent = Object.freeze({ id: event.id, type: event.type, timestamp: event.timestamp, data: data as CanonicalEvent["data"] });
    captured.set(position, copy);
    return copy;
  };
  const genesisEvent = eventAt(0, "genesis");
  if (genesisEvent.type !== "DEPLOYMENT_INITIALIZED" || (genesisEvent.data.versions as Rec | undefined)?.eventSchemaVersion !== TRELLIS2_FORMAT) throw invalid("the genesis is not a format-2 genesis");

  const s = inheritReplayGeneration(events, createReplayState(TRELLIS2_FORMAT));
  s.genesis = genesisEvent.data as unknown as MutableReplayState["genesis"];
  s.signatureScheme = s.genesis.versions.signatureScheme as MutableReplayState["signatureScheme"];
  s.events = events.length === p + 1 ? (events as CanonicalEvent[]) : Array.prototype.slice.call(events, 0, p + 1) as CanonicalEvent[];
  s.eventHistoryHashes = recordHashes;
  for (let q = 0; q <= p; q += 1) s.eventPositionsById.set(eventRecords[q]!.eventId as string, q);
  const timestampAt = (q: number): number => eventRecords[q]!.timestamp as number;
  s.lastTimestamp = timestampAt(p);
  // A-179.2: the ownerTime index, from the `event` records (type, timestamp), as replay derives it.
  s.ownerTime = timestampAt(0);
  for (let q = 1; q <= p; q += 1) if (CONTROL_EVENT_TYPES.has(eventRecords[q]!.type as EventType) && timestampAt(q) > timestampAt(q - 1)) s.ownerTime = timestampAt(q);
  s.head = Object.freeze({ hash: recordHashes[p]!, position: p, canonicalTime: timestampAt(p) });
  s.hasher = RecordChain.resume(recordHashes[p]!, p + 1, eventHashes[p]!);

  // ---- owner key epochs
  const epochs = [...of("ownerKeyEpoch").entries()].map(([key, r]) => ({ epoch: Number(key), r })).sort((a, b) => a.epoch - b.epoch);
  epochs.forEach(({ epoch, r }, index) => {
    if (epoch !== index) throw invalid("owner key epochs are not contiguous");
    const next = r.nextKeyDigests;
    if (r.policy !== undefined && (r.policy === null || typeof r.policy !== "object" || Array.isArray(r.policy))) throw invalid("ownerKeyEpoch.policy is not a record (A-91.3)");
    s.ownerKeyEpochs.push(Object.freeze({
      fromPosition: num(r.fromPosition, "ownerKeyEpoch.fromPosition"), keys: Object.freeze((r.keys as readonly Rec[]).map((k) => Object.freeze({ keyId: k.keyId as string, scheme: k.scheme as never, credential: k.credential as string }))),
      ...(next === null || next === undefined ? {} : { nextKeyDigests: Object.freeze((next as readonly ContentHash[]).slice()) }),
      ...(r.policy === undefined ? {} : { policy: r.policy as unknown as OwnerPolicy }),
    }));
  });
  if (s.ownerKeyEpochs.length === 0) throw invalid("ownerKeyEpoch 0 is missing");

  // ---- migrated prefix: the shadow context from the inverted prefix events (SPEC §16.2 step 3)
  const migrated = s.genesis.migratedFrom;
  const inPrefix = (position: number): boolean => migrated !== undefined && position <= migrated.position;
  if (migrated !== undefined) {
    const inverted: CanonicalEvent[] = [genesisEvent];
    for (let q = 1; q <= Math.min(p, migrated.position); q += 1) inverted.push(invertTranscription(eventAt(q, "migrated prefix"), migrated.format));
    try { reopenShadow(s, migrated, inverted, p); } catch (error) { throw invalid(error instanceof Error ? error.message : "shadow"); }
    const shadowRecord = of("shadow").get("0");
    const hashes = s.shadowHashes ?? [];
    if (shadowRecord === undefined || shadowRecord.count !== hashes.length || shadowRecord.root !== rootOfHashStream(hashes)) throw invalid("the shadow record does not match the recomputed source hashes");
  } else if (of("shadow").size > 0) throw invalid("a shadow record without migratedFrom");
  /** The head including `position` as the runtime-signed records of that position bound it (the source's head inside a migrated prefix). */
  const headAt = (position: number): HistoryHead => Object.freeze({
    hash: inPrefix(position) ? s.shadowHashes![position]! : recordHashes[position]!, position, canonicalTime: timestampAt(position),
  });
  const algorithmAt = (position: number) => (inPrefix(position) && migrated !== undefined ? hashAlgorithmOf(migrated.format) : s.hashAlgorithm);
  const digestFree = (data: Rec, ...keys: string[]): Rec => { const copy: Record<string, unknown> = { ...data }; for (const key of keys) delete copy[key]; return copy; };
  const engineAmount = (value: unknown): bigint | undefined => (typeof value === "string" ? parseAmountString(value) : typeof value === "bigint" ? value : undefined);

  // ---- principals, agents, roles, succession rules, tenures (in event order)
  for (const r of byPosition(of("principal").values())) {
    const h=derivePrincipal(r);s.principals.set(h.key,h.value);
  }
  for (const r of byPosition(of("agent").values())) {
    const h=deriveAgent(r);s.agents.set(h.entry.key,h.entry.value);
    s.recordRefs.set(recordKey("agent",h.entry.key),h.refs);
  }
  const tenureRecords = byPosition(of("tenure").values());
  const latestTenureNumber = new Map<string, number>();
  for (const t of tenureRecords) latestTenureNumber.set(t.roleId as string, Math.max(latestTenureNumber.get(t.roleId as string) ?? 0, num(t.tenureNumber, "tenure.tenureNumber")));
  for (const r of byPosition(of("role").values())) {
    const h=deriveRole(r,latestTenureNumber.get(r.roleId as string)??0);s.roles.set(h.entry.key,h.entry.value);
    s.recordRefs.set(recordKey("role",h.entry.key),h.refs);
  }
  for (const r of byPosition(of("succession").values())) {
    const h=deriveSuccession(r);
    s.successionRules.set(h.entry.key,h.entry.value);
    s.recordRefs.set(recordKey("succession",h.entry.key),h.refs);
    const reserved=s.reservedAgentIds.get(h.reserved.agentId)??new Set<string>();
    reserved.add(h.reserved.ruleId);s.reservedAgentIds.set(h.reserved.agentId,reserved);
  }
  const entityContext={eventAt,headAt,algorithmAt,timestampAt,formatAt:(position:number)=>inPrefix(position)&&migrated!==undefined?migrated.format:s.format,admissionSourceEvent:(position:number)=>inPrefix(position)&&migrated!==undefined?invertTranscription(eventAt(position,"admission"),migrated.format):eventAt(position,"admission")};
  for (const t of tenureRecords) {
    const h=deriveTenure(t,s.roles.get(t.roleId as string),s.recordRefs.get(recordKey("agent",t.agentId as string)),entityContext);
    s.tenures.set(h.entry.key,h.entry.value);s.recordRefs.set(recordKey("tenure",h.entry.key),h.refs);
    if(h.current!==undefined){const current=s.currentTenureIdsByAgent.get(h.current.agentId)??new Set<string>();current.add(h.current.tenureId);s.currentTenureIdsByAgent.set(h.current.agentId,current);}
  }
  // ---- sessions
  for (const r of byPosition(of("session").values())) {
    const h=deriveSession(r,entityContext);s.runtimeSessions.set(h.entry.key,h.entry.value);s.credentialKeyIds.add(h.credentialKeyId);
    const keys=s.credentialAddressKeysByAgent.get(h.agentCredential.agentId)??new Set<string>();keys.add(h.agentCredential.key);s.credentialAddressKeysByAgent.set(h.agentCredential.agentId,keys);
    const ids=s.runtimeSessionIdsByAgent.get(h.agentSession.agentId)??[];ids.push(h.agentSession.sessionId);s.runtimeSessionIdsByAgent.set(h.agentSession.agentId,ids);
  }

  // ---- authorities, recognized roots, capped usage (grant order)
  for (const r of byPosition(of("authority").values())) {
    const position = num(r.position, "authority.position");
    const written = eventAt(position, "authority").data.grant as AuthorityGrant & { constraints: Rec };
    const constraints: Record<string, unknown> = { ...written.constraints };
    for (const key of ["maxAmount", "maxCumulativeAmount"] as const) if (typeof constraints[key] === "string") constraints[key] = parseAmountString(constraints[key] as string);
    const grant = Object.freeze({ ...written, constraints: Object.freeze(constraints) }) as AuthorityGrant;
    const record: AuthorityRecord = Object.freeze({
      grant, grantEventId: r.eventId as string, grantEventPosition: position,
      ...(r.revoked === true ? { revocationEventId: r.revocationEventId as string, revocationEventPosition: num(r.revocationPosition, "authority.revocationPosition"), revokerId: r.revokerId as string } : {}),
    });
    s.authorities.set(grant.authorityId, record);
    if (grant.kind === "PERMISSION") {
      if (grant.parentAuthorityId === undefined && grant.authorityId === grant.rootAuthorityId) {
        const principal = s.principals.get(grant.grantorId);
        if (principal !== undefined) s.recognizedRoots.set(grant.rootAuthorityId, Object.freeze({ rootAuthorityId: grant.rootAuthorityId, principalId: principal.id, principalRecognitionEventId: principal.creationEventId, rootGrantEventId: record.grantEventId }));
      }
      if (grant.constraints.maxTransactions !== undefined || grant.constraints.maxCumulativeAmount !== undefined) {
        s.authorityUsage.set(grant.authorityId, Object.freeze({ authorityId: grant.authorityId, admittedTransactionCount: 0, admittedCumulativeAmount: 0n }));
      }
    }
  }
  // AT-M09: the whole-state rebuild derives each record through the same function the bounded hydration uses.
  for (const [key, r] of of("usage")) {const entry=deriveUsage(key,r);s.usageCounters.set(entry.key,entry.value);}
  for (const [key, r] of of("nonce")) {const entry=deriveNonce(key,r);s.nonceRecords.set(entry.key,entry.value);}

  // ---- intents: declarations, admissions, consumptions, outcomes, observations (each in its own event order)
  const intents = byPosition(of("intent").values(), "declarationPosition");
  for (const r of intents) {
    const entry=deriveIntentDeclaration(r,{eventAt});
    s.intentDeclarations.set(entry.key,entry.value);
    s.declarationPositions.set(entry.key,entry.position);
  }
  const admitted = intents.filter((r) => r.admissionPosition !== null).sort((a, b) => (a.admissionPosition as number) - (b.admissionPosition as number));
  for (const r of admitted) {
    const id = r.intentId as string, position = num(r.admissionPosition, "intent.admissionPosition");
    const event = eventAt(position, `admission of ${id}`);
    const proof = event.data.authorizationProof as Rec & { request: Rec & { actorId: string; amount?: unknown }; controllingAuthorityIds: readonly string[] };
    const declaration = s.intentDeclarations.get(id);
    if (declaration === undefined) throw invalid(`admitted intent ${id} has no declaration`);
    const admission=deriveIntentAdmission(r,declaration,entityContext)!.value;
    s.intentAdmissions.set(id,admission);
    const reservation=deriveNonceReservation(admission);
    const reservations=s.nonceReservationsByActor.get(reservation.actorId)??new Map<string,NonceReservation>();
    reservations.set(reservation.nonce,reservation.value);s.nonceReservationsByActor.set(reservation.actorId,reservations);
    // The format-1 capped usage: per controlling authority, only the dimension it caps (authority.ts validateIntentAdmissionTransition).
    const amount = engineAmount(proof.request.amount);
    for (const authorityId of proof.controllingAuthorityIds) {
      const current = s.authorityUsage.get(authorityId), constraints = s.authorities.get(authorityId)?.grant.constraints;
      if (current === undefined || constraints === undefined) continue;
      s.authorityUsage.set(authorityId, Object.freeze({
        authorityId, admittedTransactionCount: current.admittedTransactionCount + (constraints.maxTransactions === undefined ? 0 : 1),
        admittedCumulativeAmount: current.admittedCumulativeAmount + (constraints.maxCumulativeAmount === undefined || amount === undefined ? 0n : amount),
      }));
    }
  }
  for (const r of intents.filter((r) => r.consumptionPosition !== null).sort((a, b) => (a.consumptionPosition as number) - (b.consumptionPosition as number))) {
    const entry=deriveIntentConsumption(r,{eventAt,headAt})!;
    s.intentConsumptions.set(entry.key,entry.value);
  }
  const outcomeLists = intents.map((r) => ({ id: r.intentId as string, outcomes: (r.outcomes as readonly Rec[]) })).filter((x) => x.outcomes.length > 0).sort((a, b) => (a.outcomes[0]!.position as number) - (b.outcomes[0]!.position as number));
  for (const { id, outcomes } of outcomeLists) {
    const hydrated=deriveIntentOutcomes({intentId:id,outcomes},{eventAt,headAt})!;
    s.intentOutcomeStates.set(hydrated.entry.key,hydrated.entry.value);
    s.recordRefs.set(recordKey("intentOutcomes",id),hydrated.refs);
  }
  const observationLists = intents.map((r) => ({ id: r.intentId as string, observations: (r.observations as readonly Rec[]) })).filter((x) => x.observations.length > 0).sort((a, b) => (a.observations[0]!.position as number) - (b.observations[0]!.position as number));
  for (const { id, observations } of observationLists) {
    const entry=deriveIntentObservations({intentId:id,observations},{eventAt})!;
    s.outcomeObservations.set(entry.key,entry.value);
  }

  // ---- receipts, obligations, duties
  for (const r of byPosition(of("receipt").values())) {
    const h=deriveReceipt(r,{eventAt,headAt});
    s.receiptCommitments.set(h.entry.key,h.entry.value);
    // A-51.5: the per-intent receipt count (state.ts `receiptCountOf`).
    const countKey = recordKey("intentReceipts", r.intentId as string);
    s.recordRefs.set(countKey, Object.freeze({ count: (((s.recordRefs.get(countKey) as Rec | undefined)?.count as number | undefined) ?? 0) + 1 }));
  }
  // A-46.3: the accepted checkpoint ids, from the type-35 bodies.
  for (const r of eventRecords) {
    if (r.type !== "STATE_CHECKPOINT") continue;
    const id = (eventAt(r.position as number, "checkpoint").data as { checkpointId: string }).checkpointId;
    s.recordRefs.set(checkpointIdKey(id), Object.freeze({ position: r.position }));
  }
  // A-36.1: the counterparty envelope index (bookkeeping, no state record), from the accepted type-40 bodies in order.
  for (const r of eventRecords) {
    if (r.type !== "COUNTERPARTY_RECEIPT_RECORDED") continue;
    const event = eventAt(r.position as number, "counterparty receipt");
    const d = event.data as { intentId: string; envelope: Rec & { counterpartyId: string; amount: string } };
    recordCounterpartyEnvelope(s, d.intentId, d.envelope.counterpartyId, envelopeDigest(d.envelope), d.envelope.amount, event.id);
  }
  for (const r of byPosition(of("obligation").values())) {
    const h=deriveObligation(r,{headAt});
    s.obligations.set(h.entry.key,h.entry.value);
    s.obligationIdsBySourceIntent.set(h.sourceIntent.intentId,h.sourceIntent.obligationId);
    if(h.refs!==undefined)s.recordRefs.set(recordKey("obligation",h.entry.key),h.refs);
  }
  const dutyRecords = byPosition(of("duty").values());
  for (const r of dutyRecords) {
    const h=deriveDuty(r,{eventAt,headAt,timestampAt});
    s.attemptDuties.set(h.entry.key,h.entry.value);
    s.attemptDutyIdsBySourceIntent.set(h.sourceIntent.intentId,h.sourceIntent.dutyId);
    if(h.reviews!==undefined)s.attemptDutyReviews.set(h.reviews.key,h.reviews.value);
    if(h.policy!==undefined)s.attemptDutyPolicies.set(h.policy.key,h.policy.value);
    if(h.dispositions!==undefined)s.attemptDutyDispositions.set(h.dispositions.key,h.dispositions.value);
  }

  // ---- anchors, witnesses
  for (const r of byPosition(of("anchor").values())) {
    const head = r.head as HistoryHead;
    s.anchors.push(Object.freeze({ head: Object.freeze({ hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }), anchor: r.anchor as string, eventId: r.eventId as string, eventPosition: num(r.position, "anchor.position") }));
  }
  const bound: BoundWitness[] = [];
  for (const r of byPosition(of("witnessBinding").values(), "boundAtPosition")) {
    const position = num(r.boundAtPosition, "witnessBinding.boundAtPosition");
    const event = eventAt(position, "witness binding");
    const named = (controlEffect(event.data).witnesses as readonly Rec[]).find((w) => w.verifierKey === r.verifierKey);
    if (named === undefined) throw invalid(`witness binding ${r.verifierKey as string} is not in the event at ${position}`);
    const registration = named.registration as (Rec & { index: number }) | undefined;
    bound.push(Object.freeze({
      url: named.url as string, verifierKey: r.verifierKey as string, ...(named.name === undefined ? {} : { name: named.name as string }), ...(named.allowInsecureHttp === true ? { allowInsecureHttp: true as const } : {}),
      ...(registration === undefined ? {} : { registration: Object.freeze({ receipt: registration as never, index: registration.index }) }), eventId: event.id, eventPosition: position,
    }));
  }
  s.boundWitnesses = Object.freeze(bound);
  const policy = of("witnessPolicy").get("0");
  if (policy !== undefined) {
    const value = policy.policy as Rec;
    s.boundPolicy = Object.freeze({ quorum: value.quorum as number, requireOnOpen: value.requireOnOpen as boolean, maxUnwitnessedEvents: value.maxUnwitnessedEvents as number });
    s.boundPolicyPosition = num(policy.position, "witnessPolicy.position");
  }

  // ---- format-2 maps kept as their §7.2 records
  for (const r of byPosition(of("budget").values(), "declaredAtPosition")) s.budgets.set(r.budgetId as string, r);
  for (const key of [...of("budgetUsage").keys()].sort(compareProtocolStrings)) {const entry=deriveBudgetUsage(key,of("budgetUsage").get(key)!);s.budgetUsage.set(entry.key,entry.value);}
  for (const r of byPosition(of("counterparty").values())) s.counterparties.set(r.counterpartyId as string, r);
  for (const r of byPosition(of("refusal").values())) { s.refusals.set(r.refusalId as string, r); indexLatestRefusal(s, r.actorId as string, r.refusalId as string); }
  for (const r of byPosition(of("rateCountBatch").values())) s.rateCountBatches.set(r.batchId as string, r);
  { const level = of("historyVersion").get("level"); if (level !== undefined) s.historyVersion = level as unknown as MutableReplayState["historyVersion"]; }
  for (const r of byPosition(of("overrideDisposition").values())) { s.overrideDispositions.set(r.intentId as string, r); indexOverrideCoverage(s, r.path as string, r.coveredEventIds as readonly string[]); }
  for (const r of byPosition(of("admissionLapse").values())) s.admissionLapses.set(r.intentId as string, r);
  // Version set 2.4: the storage generation, slot and retention-policy records, keyed as replay keys them.
  for (const r of byPosition(of("storageGeneration").values())) s.storageGenerations.set(r.storageId as string, r);
  for (const r of byPosition(of("storageSlot").values())) s.storageSlots.set(r.slot as string, r);
  for (const r of byPosition(of("recordRetention").values())) s.recordRetentions.set(`${r.storageId as string}@${r.effectivePosition as number}`, r);
  s.relayPolicy = of("relayPolicy").get("level") as RelayPolicyRecord | undefined;
  for (const [key, r] of of("relay")) s.relays.set(key, r as RelayStateRecord);
  rebuildRelayIndexes(s);
  for (const r of byPosition(of("effect").values())) { s.effects.set(r.effectId as string, r); indexDispatchEffect(s, r.intentId as string); }
  // A-71.4: observations and cursors as their records (each cursor where replay creates it: at its pair's first observation);
  // the (streamId, eventRef) index from the observations in position order.
  const cursors = of("reconciliation-cursor");
  for (const r of byPosition(of("observation").values())) {
    s.reconciliationObservations.set(r.observationId as string, r);
    indexDispatchMatch(s, r.match as { result?: unknown; position?: unknown });
    const source = r.source as Readonly<{ streamId: string; eventRef: string; eventDigest: string }>;
    indexObservation(s, source.streamId, source.eventRef, source.eventDigest, num(r.position, "observation.position"));
    const key = reconciliationCursorKey(str(r.reconcilerAgentId, "observation.reconcilerAgentId"), source.streamId);
    const cursor = cursors.get(key);
    if (cursor === undefined) throw invalid(`an observation without its reconciliation-cursor ${key}`);
    if (!s.reconciliationCursors.has(key)) s.reconciliationCursors.set(key, cursor);
  }
  if (s.reconciliationCursors.size !== cursors.size) throw invalid("a reconciliation-cursor without an observation");

  // ---- capacity ledger (capacity.ts): declared jobs and the lifecycle record types they produced, duties and obligations by job, duty quotas
  const produced = new Map<string, Set<EventType>>();
  for (const r of intents) produced.set(r.intentId as string, new Set());
  const mark = (intentId: string | undefined, type: EventType): void => { if (intentId !== undefined) produced.get(intentId)?.add(type); };
  for (const r of intents) {
    const id = r.intentId as string;
    if (r.admissionPosition !== null) mark(id, "TRANSACTION_INTENT_ADMITTED");
    if (r.consumptionPosition !== null) mark(id, "TRANSACTION_INTENT_CONSUMED");
    if ((r.outcomes as readonly unknown[]).length > 0 || s.admissionLapses.has(id)) mark(id, "TRANSACTION_OUTCOME_RECORDED");
    if ((r.observations as readonly unknown[]).length > 0) mark(id, "OUTCOME_OBSERVATION_RECORDED");
  }
  for (const r of of("receipt").values()) mark(r.intentId as string, "RECEIPT_RECORDED");
  for (const r of dutyRecords) {
    const record = r.record as { dutyId: string; sourceIntentId: string };
    s.capacityDuties.set(record.dutyId, record.sourceIntentId);
    mark(record.sourceIntentId, "ATTEMPT_DUTY_CREATED");
    if ((r.assignments as readonly unknown[]).length > 0) mark(record.sourceIntentId, "ATTEMPT_DUTY_ASSIGNED");
    if ((r.reviews as readonly unknown[]).length > 0) mark(record.sourceIntentId, "ATTEMPT_DUTY_REVIEW_CLOSED");
    const dutyPolicy = r.policy as Rec | null;
    if (dutyPolicy !== null && dutyPolicy !== undefined) {
      const {dispositions,contests}=capacityQuotaValues(num(dutyPolicy.dispositionCount,"duty.policy.dispositionCount"),num(dutyPolicy.contestCount,"duty.policy.contestCount"));
      s.capacityDutyQuota.set(record.dutyId, Object.freeze({ dispositions, contests }));
      s.dutyReserved += DUTY_DISPOSITION_QUOTA + DUTY_CONTEST_QUOTA - dispositions - contests;
    }
  }
  for (const r of of("obligation").values()) {
    const record = r.record as { obligationId: string; sourceIntentId: string };
    s.capacityObligations.set(record.obligationId, record.sourceIntentId);
    mark(record.sourceIntentId, "OBLIGATION_CREATED");
    if (r.assignmentEventId !== null) mark(record.sourceIntentId, "OBLIGATION_PERFORMANCE_ASSIGNED");
    if (r.statusEventId !== null) mark(record.sourceIntentId, "OBLIGATION_STATUS_RECORDED");
  }
  for (const [id, types] of produced) { s.capacityIntents.set(id, types); s.lifecycleReserved += LIFECYCLE_OF_INTENT - types.size; }
  s.canonicalBytes = options.canonicalBytes ?? (() => { let bytes = 0; for (let q = 0; q <= p; q += 1) bytes += formatTwoLineBytes(q, Buffer.byteLength(canonicalEncode(eventAt(q, "canonical bytes")))); return bytes; })();

  // ---- the leaf map, the root at p and the projection head at p
  const keys: string[] = [];
  for (const [kind, map] of byKind) for (const [key, record] of map) { const k = recordKey(kind, key); keys.push(k); s.stateRecords.set(k, Object.freeze({ kind, key, record, leaf: options.leaves?.get(k) ?? leafOf(kind, key, record) })); }
  keys.sort(compareProtocolStrings);
  s.sortedRecordKeys = OrderedRecordKeys.fromSorted(keys);
  if (keys.length !== count) throw invalid("record count mismatch");
  const leaves = keys.map((k) => s.stateRecords.get(k)!.leaf);
  const given = options.tree;
  const tree = given !== undefined && given.leaves.length === leaves.length && given.leaves.every((leaf, index) => leaf === leaves[index]) ? given : new RecordTree(leaves);
  s.rootLog.tree = tree;
  s.stateRoots[p] = tree.root();
  if (s.genesis.projection !== null) {
    if (options.projectionHead !== undefined && options.projectionHead !== null) s.projectionHeads[p] = options.projectionHead;
    else {
      let previous: ContentHash | null = null;
      for (let q = 0; q <= p; q += 1) previous = projectionHeadAfter(previous, projectionRow(eventAt(q, "projection"), q, eventHashes[q]!));
      s.projectionHeads[p] = previous!;
    }
  }
  // Reconstruct historical facts only when a later transition actually needs them. Export
  // stand-ins then reveal only bodies consumed by a relevant validation, as required by A-53.
  const rebuiltFacts = new Map<string, import("./budgets.ts").AdmittedBudgetFacts>();
  const starts = new Map<number, Rec[]>(), ends = new Map<number, Rec[]>();
  const addDelta = (map: Map<number, Rec[]>, at: number, record: Rec) => {
    const list = map.get(at); if (list === undefined) map.set(at, [record]); else list.push(record);
  };
  for (const t of tenureRecords) {
    addDelta(starts, num(t.position, "tenure.position"), t);
    if (t.endedPosition !== null) addDelta(ends, num(t.endedPosition, "tenure.endedPosition"), t);
  }
  const historicalBudgets = new Map<string, BudgetRecord>();
  const historicalTenures = new Map<string, RoleTenureRecord>();
  const historicalCurrent = new Map<string, Set<string>>();
  const historical = { budgets: historicalBudgets, tenures: historicalTenures, currentTenureIdsByAgent: historicalCurrent } as unknown as import("./types.ts").ReplayState;
  let sweptThrough = -1;
  const rebuildFacts = (intentId: string): ReadonlyMap<string, import("./budgets.ts").AdmittedBudgetFacts> => {
    const target = s.intentAdmissions.get(intentId)?.admissionEventPosition;
    if (target === undefined || target > p || target <= sweptThrough) return rebuiltFacts;
    try {
      for (let q = sweptThrough + 1; q <= target; q += 1) {
        for (const t of starts.get(q) ?? []) {
          const id = t.roleTenureId as string, agentId = t.agentId as string;
          historicalTenures.set(id, { id, agentId, roleId: t.roleId as string, principalId: "", tenureNumber: 0, closed: false });
          const held = historicalCurrent.get(agentId) ?? new Set<string>(); held.add(id); historicalCurrent.set(agentId, held);
        }
        for (const t of ends.get(q) ?? []) {
          const id = t.roleTenureId as string, agentId = t.agentId as string;
          historicalTenures.delete(id); const held = historicalCurrent.get(agentId); held?.delete(id); if (held?.size === 0) historicalCurrent.delete(agentId);
        }
        const type = eventRecords[q]!.type;
        if (type !== "BUDGET_DECLARED" && type !== "BUDGET_UPDATED" && type !== "BUDGET_CLOSED" && type !== "TRANSACTION_INTENT_ADMITTED") continue;
        const e = eventAt(q, "admission budget facts");
        if (e.type === "BUDGET_DECLARED") {
          const d = controlEffect(e.data); historicalBudgets.set(d.budgetId as string, declaredBudgetRecord(d, q, e.timestamp));
        } else if (e.type === "BUDGET_UPDATED") {
          const d = controlEffect(e.data), old = historicalBudgets.get(d.budgetId as string);
          if (old === undefined) throw invalid("budget update without historical declaration");
          historicalBudgets.set(old.budgetId, Object.freeze({ ...old, subjects: d.subjects, amountCap: d.amountCap, countCap: d.countCap,
            perOperationCap: d.perOperationCap, expiresAt: d.expiresAt }) as BudgetRecord);
        } else if (e.type === "BUDGET_CLOSED") {
          const d = controlEffect(e.data), old = historicalBudgets.get(d.budgetId as string);
          if (old === undefined) throw invalid("budget close without historical declaration");
          historicalBudgets.set(old.budgetId, Object.freeze({ ...old, status: "CLOSED" }));
        } else if (e.type === "TRANSACTION_INTENT_ADMITTED") {
          const d = e.data as Rec & { intentId: string; authorizationProof: { request: Rec } };
          rebuiltFacts.set(d.intentId, admittedBudgetFacts(historical, d.authorizationProof.request as unknown as import("./types.ts").ActionRequest, e.timestamp));
        }
      }
      sweptThrough = target;
    } catch (error) {
      // A failed lazy read cannot leave a partially built historical view for a later retry.
      historicalBudgets.clear(); historicalTenures.clear(); historicalCurrent.clear(); rebuiltFacts.clear(); sweptThrough = -1;
      throw error;
    }
    return rebuiltFacts;
  };
  if (options.exportView === true) setAdmissionFactsRebuilder(s, rebuildFacts);
  else {
    // Normal rebuilds preserve the same derived recordRefs as ordinary replay.
    let last: string | undefined, lastPosition = -1;
    for (const [id, admission] of s.intentAdmissions) if (admission.admissionEventPosition > lastPosition) { last = id; lastPosition = admission.admissionEventPosition; }
    if (last !== undefined) for (const [id, facts] of rebuildFacts(last)) rememberAdmissionBudgetFacts(s, id, facts);
  }
  return s;
}

/** Public rebuild retains the normal complete derived-state behavior. */
export const rebuildReplayState = (records: Iterable<RecordInput>, events: ArrayLike<CanonicalEvent>, options: RebuildOptions = {}): MutableReplayState =>
  rebuildReplayStateInner(records, events, options);
/** Internal to export-view: missing historical bodies are read only when used. */
export const rebuildReplayStateForExport = (records: Iterable<RecordInput>, events: ArrayLike<CanonicalEvent>, options: RebuildOptions = {}): MutableReplayState =>
  rebuildReplayStateInner(records, events, { ...options, exportView: true });

/** The §7.1 root and leaf count of a record set (SPEC §7.5 step 3: always recomputed, never read from a stored field); `leaves` lets a rebuild reuse the work. */
export function recomputeRoot(records: Iterable<RecordInput>): Readonly<{ root: ContentHash; count: number; leaves: ReadonlyMap<string, Uint8Array> }> {
  const { root, count, leaves } = recomputeRootTree(records, false);
  return Object.freeze({ root, count, leaves });
}
/** `recomputeRoot` plus the aligned-subtree cache it hashed (the resume hands it to `rebuildReplayState`, `tree`). */
export function recomputeRootTree(records: Iterable<RecordInput>, compare = snapshotCompareEnabled()): Readonly<{ root: ContentHash; count: number; leaves: ReadonlyMap<string, Uint8Array>; tree: RecordTree; specializedLeaves?: number }> {
  const work = compare ? Buffer.alloc(256) : undefined;
  let specializedLeaves = 0;
  const entries = [...records].map((entry) => {
    const k = recordKey(entry.kind, entry.key);
    const fast = work === undefined ? undefined : snapshotLeafOf(entry.kind, k, entry.record, work);
    if (fast !== undefined) specializedLeaves++;
    return { k, leaf: fast ?? leafOf(entry.kind, entry.key, entry.record) };
  });
  entries.sort((a, b) => compareProtocolStrings(a.k, b.k));
  const tree = new RecordTree(entries.map((entry) => entry.leaf));
  const result = { root: tree.root(), count: entries.length, leaves: new Map(entries.map((entry) => [entry.k, entry.leaf])), tree };
  return Object.freeze(compare ? { ...result, specializedLeaves } : result);
}
