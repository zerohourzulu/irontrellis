import {hashCanonical} from './hash.ts';
import {EVENT_TYPE_CODES} from './types.ts';
import {entityRuntime} from './entity-runtime-registry.ts';
/**
 * Result shaping for the authority engine: evidence references, their exact
 * ordering, failure sorting and the bounded result envelopes (spec 02 §6).
 *
 * Every evidence list is "events matching a predicate, plus the head event,
 * sorted by event id (byte order) and de-duplicated" — the head therefore
 * appears even when its type is outside the predicate. The ordering is by id
 * string, not by position, because that is what the legacy engine emits.
 *
 * The format-dependent lists are the decision evidence of candidate-path,
 * NO_AUTHORITY and global PROHIBITED denials, and the INTENT_REQUIRED denial:
 * legacy states cite every authority event (`decisionEvidence`, spec 02 §6.2)
 * and every intent of the actor, byte-for-byte parity; format-1 states cite
 * only the events relevant to the request (`narrowedDecisionEvidence`), under
 * the same ordering rule and output budget.
 */
import type {
  AuthorizationResult, CanonicalEvent, ContentHash, DenialCode, DenialEvidence, EvidenceReference, IndeterminateCode, ReplayState, ScopeAssurance
} from "./types.ts";
import { compareProtocolStrings } from "./canonical.ts";
import { readonlySet } from "./readonly-collections.ts";
import { forkArray } from "./fork-array.ts";

export const MAX_RESULT_EVIDENCE = 4096;

/**
 * UTF-8 byte order equals code-point order, which equals UTF-16 code-unit order
 * except when a surrogate (D800–DFFF) meets a unit in E000–FFFF. The fast path
 * compares code units and only defers to the canonical comparator on that edge.
 */
export function compareIds(left: string, right: string): number {
  if (left === right) return 0;
  const shared = left.length < right.length ? left.length : right.length;
  for (let i = 0; i < shared; i += 1) {
    const a = left.charCodeAt(i);
    const b = right.charCodeAt(i);
    if (a === b) continue;
    if (a < 0xd800 && b < 0xd800) return a - b;
    if ((a >= 0xd800 && a < 0xe000) || (b >= 0xd800 && b < 0xe000)) return compareProtocolStrings(left, right);
    return a - b;
  }
  return left.length - right.length;
}

export function compareIdSequences(left: readonly string[], right: readonly string[]): number {
  const shared = left.length < right.length ? left.length : right.length;
  for (let i = 0; i < shared; i += 1) {
    const c = compareIds(left[i] as string, right[i] as string);
    if (c !== 0) return c;
  }
  return left.length - right.length;
}

const compareOptionalId = (left: string | undefined, right: string | undefined): number =>
  left === undefined ? (right === undefined ? 0 : -1) : right === undefined ? 1 : compareIds(left, right);

export function compareEvidenceReferences(left: EvidenceReference, right: EvidenceReference): number {
  let c = compareIds(left.eventId, right.eventId);
  if (c !== 0) return c;
  c = compareIds(left.eventType, right.eventType);
  if (c !== 0) return c;
  if (left.position !== right.position) return left.position - right.position;
  return compareIds(left.historyHash, right.historyHash);
}

const compareEvidenceSequences = (left: readonly EvidenceReference[], right: readonly EvidenceReference[]): number => {
  const shared = left.length < right.length ? left.length : right.length;
  for (let i = 0; i < shared; i += 1) {
    const c = compareEvidenceReferences(left[i] as EvidenceReference, right[i] as EvidenceReference);
    if (c !== 0) return c;
  }
  return left.length - right.length;
};

/** Rank of the candidate-path failure codes; every other denial code ranks −1 (spec 02 §6.1). */
export const FAILURE_RANK: Readonly<Record<string, number>> = Object.freeze({
  PROHIBITED: 0,
  REVOKED: 1,
  NOT_YET_VALID: 2,
  EXPIRED: 3,
  MISSING_INTERSECTION: 4,
  ACTION_NOT_ALLOWED: 5,
  RESOURCE_NOT_ALLOWED: 6,
  AMOUNT_REQUIRED: 7,
  AMOUNT_EXCEEDED: 8,
  CUMULATIVE_AMOUNT_EXCEEDED: 9,
  AMOUNT_OVERFLOW: 10, // G6.5 A-135.1: a candidate failure set since G6.5
  TRANSACTION_COUNT_EXCEEDED: 11,
  NO_AUTHORITY: 12,
});

export function compareDenialEvidence(left: DenialEvidence, right: DenialEvidence): number {
  const lr = FAILURE_RANK[left.code] ?? -1;
  const rr = FAILURE_RANK[right.code] ?? -1;
  if (lr !== rr) return lr - rr;
  let c = compareOptionalId(left.rootAuthorityId, right.rootAuthorityId);
  if (c !== 0) return c;
  c = compareOptionalId(left.terminalAuthorityId, right.terminalAuthorityId);
  if (c !== 0) return c;
  c = compareOptionalId(left.failingAuthorityId, right.failingAuthorityId);
  if (c !== 0) return c;
  c = compareIdSequences(left.authorityPathIds, right.authorityPathIds);
  if (c !== 0) return c;
  c = compareOptionalId(left.subjectId, right.subjectId);
  return c !== 0 ? c : compareEvidenceSequences(left.evidence, right.evidence);
}

// ---------------------------------------------------------------- replay evidence

export type EvidenceContext = {
  readonly state: ReplayState;
  readonly refs: (EvidenceReference | undefined)[];
  /** Positions of the events `authorityDecisionEvidence` selects; appended as the state grows. */
  readonly decisionPositions: number[];
  /** The sorted decision evidence (legacy variant), memoised until the state grows. */
  decision: readonly EvidenceReference[] | undefined;
  /**
   * Formats 1 and 2: the decision evidence is narrowed to the request (see
   * `narrowedDecisionEvidence`), so instead of one memoised list the context
   * keeps a per-actor index of lifecycle event positions, grown with the state.
   */
  readonly narrowed: boolean;
  readonly lifecycleByAgent: PositionIndex;
  /** Positions used by consequential binding evidence, indexed by the selector that can match them. */
  readonly bindingPositions: PositionIndex;
  bindingReady: boolean;
};

export const DECISION_TYPES: ReadonlySet<string> = readonlySet([
  "DEPLOYMENT_INITIALIZED",
  "PRINCIPAL_CREATED",
  "AGENT_CREATED",
  "AGENT_TERMINATED",
  "AUTHORITY_GRANTED",
  "AUTHORITY_REVOKED",
  "TRANSACTION_INTENT_ADMITTED",
]);
const TENURE_TYPES: ReadonlySet<string> = new Set(["ROLE_CREATED", "AGENT_APPOINTED", "AGENT_UNAPPOINTED", "ROLE_TRANSFERRED"]);

const exportViewStates = new WeakSet<object>();
/** Export reconstruction uses stand-ins whose bodies must be touched only by actual evidence queries. */
export const markExportEvidenceState = (state: ReplayState): void => { exportViewStates.add(state); CONTEXTS.delete(state); CONTEXT_PARENTS.delete(state); };
/** Preserve export policy and record a lazy, engine-created successor link.
 * Forking itself must not inspect history elements or force any index build. */
export const inheritExportEvidenceState = (source: ReplayState, fork: ReplayState): void => {
  if (exportViewStates.has(source)) exportViewStates.add(fork);
  if (source.events.length === 0) return;
  CONTEXT_PARENTS.set(fork, { state: source, position: source.head.position, hash: source.head.hash });
};
/** A synchronous replay fork has the same unchanged-base lifetime as forkArray.
 * Values are copied on first access as append overlays; even an evidence query
 * on a sibling cannot mutate its parent's position lists. */
type PositionIndex = { get(key: string): number[] | undefined; set(key: string, value: number[]): unknown; clear(): void };
class ForkPositionIndex implements PositionIndex {
  readonly #base: PositionIndex;
  readonly #own = new Map<string, number[]>();
  #cleared = false;
  constructor(base: PositionIndex) { this.#base = base; }
  get(key: string): number[] | undefined {
    const own = this.#own.get(key);
    if (own !== undefined || this.#cleared) return own;
    const base = this.#base.get(key);
    if (base === undefined) return undefined;
    const list = forkArray(base);
    this.#own.set(key, list);
    return list;
  }
  set(key: string, value: number[]): this { this.#own.set(key, value); return this; }
  clear(): void { this.#cleared = true; this.#own.clear(); }
}
type ContextMemo = { ctx: EvidenceContext; position: number; hash: ContentHash };
const BOUNDED_CONTEXTS = new WeakSet<EvidenceContext>();
const CONTEXTS = new WeakMap<ReplayState, ContextMemo>();
const CONTEXT_PARENTS = new WeakMap<ReplayState, Readonly<{ state: ReplayState; position: number; hash: ContentHash }>>();
const forkEvidenceContext = (parent: EvidenceContext, state: ReplayState): EvidenceContext => { const ctx:EvidenceContext = ({
  state, refs: [], decisionPositions: forkArray(parent.decisionPositions), decision: parent.decision,
  narrowed: parent.narrowed,
  lifecycleByAgent: new ForkPositionIndex(parent.lifecycleByAgent),
  bindingPositions: new ForkPositionIndex(parent.bindingPositions), bindingReady: parent.bindingReady,
});if(BOUNDED_CONTEXTS.has(parent)){BOUNDED_CONTEXTS.add(ctx);const backing=BOUNDED_EVENT_BACKINGS.get(parent);if(backing)BOUNDED_EVENT_BACKINGS.set(ctx,backing);}return ctx;};
/** The evidence cache is independent of the authority-validation cache. Every
 * request still validates its corpus normally. Only an unchanged committed
 * prefix is extended; replacement, truncation or disagreement rebuilds it. */
export function evidenceContextFor(state: ReplayState): EvidenceContext {
  let memo = CONTEXTS.get(state);
  const head = state.head;
  if (memo === undefined) {
    const parent = CONTEXT_PARENTS.get(state);
    if (parent !== undefined) {
      // The existing replay-fork contract requires the source to stay fixed.
      // If it moved before the first query, rebuild rather than inherit a
      // newer index into an older successor. No arbitrary-head cache lookup.
      if (parent.state.head.position === parent.position && parent.state.head.hash === parent.hash &&
          state.eventHistoryHashes[parent.position] === parent.hash) {
        const ctx = forkEvidenceContext(evidenceContextFor(parent.state), state);
        memo = { ctx, position: parent.position, hash: parent.hash };
        CONTEXTS.set(state, memo);
      }
      CONTEXT_PARENTS.delete(state);
    }
  }
  if (memo !== undefined && memo.position <= head.position &&
      state.eventHistoryHashes.length === state.events.length &&
      state.eventHistoryHashes[memo.position] === memo.hash &&
      state.eventHistoryHashes[head.position] === head.hash) {
    try {
      for (let p = memo.position + 1; p <= head.position; p += 1) noteEvidenceEvent(memo.ctx, p);
    } catch (error) {
      CONTEXTS.delete(state); // A failed body read must not leave a partially extended index.
      throw error;
    }
    memo.position = head.position;
    memo.hash = head.hash;
    return memo.ctx;
  }
  const ctx = buildEvidenceContext(state);
  CONTEXTS.set(state, { ctx, position: head.position, hash: head.hash });
  return ctx;
}

export function createEvidenceContext(state: ReplayState): EvidenceContext {
  const memo=CONTEXTS.get(state);
  return entityRuntime(state)!==undefined||CONTEXT_PARENTS.has(state)||(memo!==undefined&&BOUNDED_CONTEXTS.has(memo.ctx))?evidenceContextFor(state):buildEvidenceContext(state);
}
function buildEvidenceContext(state: ReplayState): EvidenceContext {
  const hashes = state.eventHistoryHashes;
  if (hashes.length !== state.events.length || hashes[hashes.length - 1] !== state.head.hash) {
    throw new TypeError("Replay evidence prefix commitments disagree with the authoritative state head.");
  }
  const positionBacking=entityRuntime(state)?.createEvidencePositionBacking();
  const ctx: EvidenceContext = {
    state,
    refs: [],
    decisionPositions: positionBacking?.list("decision")??[],
    decision: undefined,
    // Formats 1 and 2 narrow; format 2 keeps the format-1 decision semantics (BUILD §4: answers equal to the format-1 twin).
    narrowed: state.format === "irontrellis-event/1" || state.format === "irontrellis-event/2",
    lifecycleByAgent: positionBacking?.index("lifecycle")??new Map(),
    bindingPositions: positionBacking?.index("binding")??new Map(),
    bindingReady: !exportViewStates.has(state),
  };
  const runtime=entityRuntime(state);if(runtime!==undefined){BOUNDED_CONTEXTS.add(ctx);BOUNDED_EVENT_BACKINGS.set(ctx,runtime.eventPayloads);}
  for (let i = 0; i < state.events.length; i += 1) noteEvidenceEvent(ctx, i);
  return ctx;
}

/** Actor lifecycle for the narrowed decision evidence: creation, termination and control-epoch advances. */
const ACTOR_LIFECYCLE_TYPES: ReadonlySet<string> = new Set(["AGENT_CREATED", "AGENT_TERMINATED", "CONTROL_EPOCH_ADVANCED"]);

/** Registers one appended event (incremental growth). The head is always part of the decision evidence, so it is always stale. */
export function noteEvidenceEvent(ctx: EvidenceContext, position: number): void {
  const event = ctx.state.events[position] as CanonicalEvent;
  if (DECISION_TYPES.has(event.type)) ctx.decisionPositions.push(position);
  if (ctx.narrowed && ACTOR_LIFECYCLE_TYPES.has(event.type) && typeof event.data.agentId === "string") {
    const list = ctx.lifecycleByAgent.get(event.data.agentId);
    if (list === undefined) ctx.lifecycleByAgent.set(event.data.agentId, [position]);
    else list.push(position);
  }
  if (ctx.narrowed && ctx.bindingReady && !(BOUNDED_CONTEXTS.has(ctx) && isIntentEvent(event.type))) indexBindingEvent(ctx.bindingPositions, event, position);
  ctx.decision = undefined;
}

const ensureBindingIndex = (ctx: EvidenceContext): void => {
  if (ctx.bindingReady) return;
  ctx.bindingPositions.clear(); // A failed read must not leave a partially built index on retry.
  for (let i = 0; i < ctx.state.events.length; i += 1) { const event=ctx.state.events[i] as CanonicalEvent; if (!(BOUNDED_CONTEXTS.has(ctx) && isIntentEvent(event.type))) indexBindingEvent(ctx.bindingPositions, event, i); }
  ctx.bindingReady = true;
};
const selector = (kind: string, ...values: string[]): string => JSON.stringify([kind, ...values]);
const BOUNDED_EVENT_BACKINGS=new WeakMap<EvidenceContext,NonNullable<ReturnType<typeof entityRuntime>>['eventPayloads']>();
const isIntentEvent=(type:string)=>type==='TRANSACTION_INTENT_DECLARED'||type==='TRANSACTION_INTENT_ADMITTED';
/** Bounded selectors derive positions from authenticated records, never retained intent lists. */
function* bindingCandidates(ctx:EvidenceContext,key:string):IterableIterator<number>{
  if(!BOUNDED_CONTEXTS.has(ctx)){yield*ctx.bindingPositions.get(key)??[];return;}
  const [kind,a,b]=JSON.parse(key) as string[];
  if(kind!=='intent'&&kind!=='intent-nonce'&&kind!=='intent-actor'){yield*ctx.bindingPositions.get(key)??[];return;}
  const backing=BOUNDED_EVENT_BACKINGS.get(ctx);
  if(backing===undefined)throw new Error('EVIDENCE_POSITION_BACKING_REQUIRED');
  const committed=Math.min(backing.table.length,ctx.state.events.length);
  if(kind==='intent-actor'){
    const declaration=EVENT_TYPE_CODES.get('TRANSACTION_INTENT_DECLARED'),admission=EVENT_TYPE_CODES.get('TRANSACTION_INTENT_ADMITTED');
    for(let p=0;p<committed;p++){const type=backing.table.typeCodeAt(p);if(type===declaration||type===admission)yield p;}
  }else{
    const id=kind==='intent'?a:ctx.state.nonceRecords.get(hashCanonical([a,b],'sha256'))?.intentId;
    if(id!==undefined){const record=ctx.state.stateRecords.get('intent\0'+id)?.record;
      if(record!==undefined)for(const value of [record.declarationPosition,record.admissionPosition])if(typeof value==='number'&&Number.isSafeInteger(value)&&value>=0&&value<ctx.state.events.length)yield value;
    }
  }
  // A fork/provisional suffix can precede its canonical record update. Its own
  // events remain candidates and the unchanged predicate decides membership.
  for(let p=committed;p<ctx.state.events.length;p++)if(isIntentEvent(ctx.state.events[p]!.type))yield p;
}

function indexBindingEvent(index: PositionIndex, event: CanonicalEvent, position: number): void {
  const keys = new Set<string>();
  const add = (kind: string, value: unknown): void => { if (typeof value === "string") keys.add(selector(kind, value)); };
  if (!ACTOR_LIFECYCLE_TYPES.has(event.type) && event.type !== "RUNTIME_SESSION_ADMITTED" && !TENURE_TYPES.has(event.type) && event.type !== "TRANSACTION_INTENT_DECLARED" && event.type !== "TRANSACTION_INTENT_ADMITTED") return;
  const data = event.data;
  if (event.type === "AGENT_CREATED" || event.type === "AGENT_TERMINATED") add("agent-lifecycle", data.agentId);
  if (ACTOR_LIFECYCLE_TYPES.has(event.type) || event.type === "RUNTIME_SESSION_ADMITTED") add("session-agent", data.agentId);
  if (event.type === "RUNTIME_SESSION_ADMITTED" || event.type === "CONTROL_EPOCH_ADVANCED") add("session-id", data.sessionId);
  if (TENURE_TYPES.has(event.type)) {
    add("role", data.roleId);
    for (const value of [data.roleTenureId, data.fromRoleTenureId, data.toRoleTenureId]) add("tenure", value);
  }
  if (event.type === "TRANSACTION_INTENT_DECLARED" || event.type === "TRANSACTION_INTENT_ADMITTED") {
    const values = intentValues(event);
    add("intent", values.intentId);
    add("intent-actor", values.actorId);
    if (typeof values.actorId === "string" && typeof values.nonce === "string") keys.add(selector("intent-nonce", values.actorId, values.nonce));
  }
  for (const key of keys) { const list = index.get(key); if (list === undefined) index.set(key, [position]); else list.push(position); }
}

export function eventReference(ctx: EvidenceContext, position: number): EvidenceReference {
  const cached = ctx.refs[position];
  if (cached !== undefined) return cached;
  const event = ctx.state.events[position] as CanonicalEvent;
  const historyHash = ctx.state.eventHistoryHashes[position] as ContentHash;
  const ref: EvidenceReference = Object.freeze({ kind: "EVENT", eventId: event.id, eventType: event.type, position, historyHash });
  // Bounded owners reconstruct references on demand; no population-sized object cache.
  if(!BOUNDED_CONTEXTS.has(ctx))ctx.refs[position] = ref;
  return ref;
}

const sameReference = (a: EvidenceReference, b: EvidenceReference): boolean =>
  a.eventId === b.eventId && a.eventType === b.eventType && a.position === b.position && a.historyHash === b.historyHash;

export function sortedDistinctReferences(refs: EvidenceReference[]): readonly EvidenceReference[] {
  refs.sort(compareEvidenceReferences);
  const out: EvidenceReference[] = [];
  for (const ref of refs) {
    if (out.length === 0 || !sameReference(out[out.length - 1] as EvidenceReference, ref)) out.push(ref);
  }
  return Object.freeze(out);
}

export function evidenceWhere(ctx: EvidenceContext, predicate: (event: CanonicalEvent) => boolean): readonly EvidenceReference[] {
  const events = ctx.state.events;
  const refs: EvidenceReference[] = [];
  for (let i = 0; i < events.length; i += 1) {
    if (predicate(events[i] as CanonicalEvent)) refs.push(eventReference(ctx, i));
  }
  refs.push(eventReference(ctx, events.length - 1));
  return sortedDistinctReferences(refs);
}

export function decisionEvidence(ctx: EvidenceContext): readonly EvidenceReference[] {
  if (ctx.decision === undefined) {
    const refs = ctx.decisionPositions.map((p) => eventReference(ctx, p));
    refs.push(eventReference(ctx, ctx.state.events.length - 1));
    const result=sortedDistinctReferences(refs);
    if(BOUNDED_CONTEXTS.has(ctx))return result;
    ctx.decision = result;
  }
  return ctx.decision;
}

/** Length of `decisionEvidence` without building it: the decision events plus the head unless it is one. */
export const decisionEvidenceLength = (ctx: EvidenceContext): number =>
  ctx.decisionPositions.length + (DECISION_TYPES.has((ctx.state.events[ctx.state.events.length - 1] as CanonicalEvent).type) ? 0 : 1);

const isAgentLifecycle = (e: CanonicalEvent, actorId: string): boolean =>
  (e.type === "AGENT_CREATED" || e.type === "AGENT_TERMINATED") && e.data.agentId === actorId;

/** Select candidates from the append-maintained index, then apply the original predicate and ordering. */
function indexedEvidence(ctx: EvidenceContext, keys: readonly string[], predicate: (event: CanonicalEvent) => boolean, limit?: number): readonly EvidenceReference[] {
  if (!ctx.narrowed) return evidenceWhere(ctx, predicate);
  ensureBindingIndex(ctx);
  const positions = new Set<number>();
  const refs: EvidenceReference[] = [];
  for (const key of keys) for (const position of bindingCandidates(ctx,key)) {
    if (positions.has(position)) continue;
    positions.add(position);
    if (predicate(ctx.state.events[position] as CanonicalEvent)) {
      refs.push(eventReference(ctx, position));
      // Only callers that immediately apply boundedResult pass a limit. More than the limit always collapses.
      if (limit !== undefined && refs.length > limit) return Object.freeze(refs);
    }
  }
  const head = ctx.state.events.length - 1;
  refs.push(eventReference(ctx, head));
  return sortedDistinctReferences(refs);
}

export const agentLifecycleEvidence = (ctx: EvidenceContext, actorId: string, limit?: number): readonly EvidenceReference[] =>
  indexedEvidence(ctx, [selector("agent-lifecycle", actorId)], (e) => isAgentLifecycle(e, actorId), limit);

type EventPredicate = (event: CanonicalEvent) => boolean;

const sessionLifecyclePredicate = (actorId: string, sessionId: string): EventPredicate => (e) =>
  isAgentLifecycle(e, actorId) ||
  ((e.type === "RUNTIME_SESSION_ADMITTED" || e.type === "CONTROL_EPOCH_ADVANCED") && (e.data.agentId === actorId || e.data.sessionId === sessionId));

const tenureLifecyclePredicate = (roleId: string, tenureId: string): EventPredicate => (e) =>
  TENURE_TYPES.has(e.type) &&
  (e.data.roleId === roleId || e.data.roleTenureId === tenureId || e.data.fromRoleTenureId === tenureId || e.data.toRoleTenureId === tenureId);

export const sessionLifecycleEvidence = (ctx: EvidenceContext, actorId: string, sessionId: string, limit?: number): readonly EvidenceReference[] =>
  indexedEvidence(ctx, [selector("session-agent", actorId), selector("session-id", sessionId)], sessionLifecyclePredicate(actorId, sessionId), limit);

export const tenureLifecycleEvidence = (ctx: EvidenceContext, roleId: string, tenureId: string, limit?: number): readonly EvidenceReference[] =>
  indexedEvidence(ctx, [selector("role", roleId), selector("tenure", tenureId)], tenureLifecyclePredicate(roleId, tenureId), limit);

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === "object" && !Array.isArray(v);

/** `{intentId, actorId, nonce}` as recorded by a declaration or an admission (spec 02 §6.2). */
const intentValues = (e: CanonicalEvent): { intentId?: unknown; actorId?: unknown; nonce?: unknown } => {
  if (e.type === "TRANSACTION_INTENT_DECLARED") return { intentId: e.data.intentId, actorId: e.data.actorId, nonce: e.data.nonce };
  const proof = isRecord(e.data.authorizationProof) ? e.data.authorizationProof : undefined;
  const request = proof !== undefined && isRecord(proof.request) ? proof.request : undefined;
  return { intentId: e.data.intentId, actorId: request?.actorId, nonce: proof?.nonce };
};

const intentDecisionPredicate = (actorId: string, intentId?: string, nonce?: string): EventPredicate => (e) => {
  if (e.type !== "TRANSACTION_INTENT_DECLARED" && e.type !== "TRANSACTION_INTENT_ADMITTED") return false;
  const v = intentValues(e);
  const selected = intentId === undefined ? v.actorId === actorId : v.intentId === intentId;
  return selected || (nonce !== undefined && v.actorId === actorId && v.nonce === nonce);
};

export const intentDecisionEvidence = (
  ctx: EvidenceContext,
  actorId: string,
  intentId?: string,
  nonce?: string,
  limit?: number,
): readonly EvidenceReference[] => indexedEvidence(ctx, [intentId === undefined ? selector("intent-actor", actorId) : selector("intent", intentId),
  ...(nonce === undefined ? [] : [selector("intent-nonce", actorId, nonce)])], intentDecisionPredicate(actorId, intentId, nonce), limit);

/** The consequential control tuple whose session, tenure and intent evidence a narrowed decision cites. */
export type EvidenceBinding = Readonly<{ runtimeSessionId: string; roleId: string; roleTenureId: string; intentId?: string; nonce?: string }>;

/**
 * Format-1 and format-2 decision evidence (replaces `authorityDecisionEvidence`, which cites
 * every authority event of the history): the genesis, the head, the actor's
 * lifecycle (AGENT_CREATED, AGENT_TERMINATED, CONTROL_EPOCH_ADVANCED), the
 * caller-selected authority event positions (grants and revocations of the
 * candidate paths, their intersection partners and the prohibitions
 * considered) and, with a binding, the session/tenure/intent evidence the
 * binding-specific denials cite. Same ordering rule: sorted by event id, deduplicated.
 */
export function narrowedDecisionEvidence(
  ctx: EvidenceContext,
  actorId: string,
  authorityPositions: readonly number[],
  binding?: EvidenceBinding,
  limit?: number,
): readonly EvidenceReference[] {
  const refs: EvidenceReference[] = [];
  const seen = new Set<number>();
  const add = (p: number): boolean => {
    if (seen.has(p)) return false;
    seen.add(p); refs.push(eventReference(ctx, p));
    return limit !== undefined && refs.length > limit;
  };
  if (add(0)) return Object.freeze(refs);
  for (const p of ctx.lifecycleByAgent.get(actorId) ?? []) if (add(p)) return Object.freeze(refs);
  for (const p of authorityPositions) if (add(p)) return Object.freeze(refs);
  if (binding !== undefined) {
    if (ctx.narrowed) ensureBindingIndex(ctx);
    const session = sessionLifecyclePredicate(actorId, binding.runtimeSessionId);
    const tenure = tenureLifecyclePredicate(binding.roleId, binding.roleTenureId);
    const intent = intentDecisionPredicate(actorId, binding.intentId, binding.nonce);
    const keys = [selector("session-agent", actorId), selector("session-id", binding.runtimeSessionId), selector("role", binding.roleId), selector("tenure", binding.roleTenureId),
      binding.intentId === undefined ? selector("intent-actor", actorId) : selector("intent", binding.intentId),
      ...(binding.nonce === undefined ? [] : [selector("intent-nonce", actorId, binding.nonce)])];
    const events = ctx.state.events;
    const consider = (i: number): boolean => {
      if (seen.has(i)) return false;
      const e = events[i] as CanonicalEvent;
      return (session(e) || tenure(e) || intent(e)) && add(i);
    };
    if (ctx.narrowed) {
      const considered = new Set<number>();
      for (const key of keys) for (const i of bindingCandidates(ctx,key)) {
        if (considered.has(i)) continue;
        considered.add(i);
        if (consider(i)) return Object.freeze(refs);
      }
    } else {
      // Legacy callers have no selector index; retain the original full scan.
      for (let i = 0; i < events.length; i += 1) if (consider(i)) return Object.freeze(refs);
    }
  }
  add(ctx.state.events.length - 1);
  return sortedDistinctReferences(refs);
}

/** The first event with `eventId` plus the head (admission-id collisions). */
export function collidingEventEvidence(ctx: EvidenceContext, eventId: string): readonly EvidenceReference[] {
  const refs: EvidenceReference[] = [];
  const index = ctx.state.events.findIndex((e) => e.id === eventId);
  if (index >= 0) refs.push(eventReference(ctx, index));
  refs.push(eventReference(ctx, ctx.state.events.length - 1));
  return sortedDistinctReferences(refs);
}

// ---------------------------------------------------------------- result envelopes

const NO_EVIDENCE: readonly EvidenceReference[] = Object.freeze([]);
const NO_IDS: readonly string[] = Object.freeze([]);

export function indeterminate(
  operationVersion: string,
  code: IndeterminateCode,
  assurance: ScopeAssurance = "SUPPLIED_SCOPE",
  evidence: readonly EvidenceReference[] = NO_EVIDENCE,
  subjectId?: string,
): AuthorizationResult {
  return Object.freeze({
    operationVersion,
    decision: "INDETERMINATE",
    scopeAssurance: assurance,
    consequential: false,
    code,
    failures: Object.freeze([Object.freeze({ code, ...(subjectId === undefined ? {} : { subjectId }), evidence })]),
  });
}

/** Sorts the failures (spec 02 §6.1); the headline code is the first failure's code. */
export function denialResult(operationVersion: string, assurance: ScopeAssurance, failures: DenialEvidence[]): AuthorizationResult {
  failures.sort(compareDenialEvidence);
  return Object.freeze({
    code: (failures[0] as DenialEvidence).code,
    consequential: false,
    decision: "DENY",
    failures: Object.freeze(failures),
    operationVersion,
    scopeAssurance: assurance,
  });
}

export const simpleDenial = (
  operationVersion: string,
  assurance: ScopeAssurance,
  code: DenialCode,
  evidence: readonly EvidenceReference[] = NO_EVIDENCE,
  subjectId?: string,
): AuthorizationResult =>
  denialResult(operationVersion, assurance, [
    Object.freeze({ authorityPathIds: NO_IDS, code, evidence, ...(subjectId === undefined ? {} : { subjectId }) }),
  ]);

/** A DENY/INDETERMINATE whose evidence references exceed the output budget collapses to OUTPUT_LIMIT_EXCEEDED. */
export function boundedResult(result: AuthorizationResult, operationVersion: string, assurance: ScopeAssurance): AuthorizationResult {
  if (result.decision === "ALLOW") return result;
  let count = 0;
  for (const failure of result.failures) {
    count += failure.evidence.length;
    if (count > MAX_RESULT_EVIDENCE) return indeterminate(operationVersion, "OUTPUT_LIMIT_EXCEEDED", assurance);
  }
  return result;
}
