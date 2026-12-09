/**
 * B3 §5.1 (B3-015): one verifier for a call's files, whether they are loose files in the record directory or the members of
 * a packed item. It reads bytes through a small source interface, so the same checks decide both, and it reads facts from
 * verified replay only. Writes nothing.
 *
 * `verifyFamily` is the check the packer makes before it packs a call; `verifyItem` is the same over a packed item's files,
 * plus: the whole of `item.history` equals the record packing would write now (§5.1 items 8 to 10).
 *
 * A failure of the admission, the final reference or item 8 means the history does not hold the event the item was packed
 * against: FINAL_REFERENCE_NOT_IN_HISTORY (callers report RECORDS_AHEAD_OF_HISTORY). Any other failure is EVIDENCE_INVALID.
 *
 * The three history functions (slot storage ids, slot generations, the retention binding at a position) live here so that
 * the packer and the reader share them.
 */
import { types } from "node:util";
import type { ContentHash, ExecutionDispatchContext, HistoryHead, ReplayState } from "@ramex-labs/irontrellis";
import type { PackedItemRequest, RecordReadFacts, SharedOperationFacts } from "@ramex-labs/irontrellis/adapter";
import { algorithmFor, check, defineField, hash, same, type HashAlgorithm, type Json } from "./data.ts";
import { checkBarrierChain, checkDispatchRequest } from "./dispatch-files.ts";
import { finalReference } from "./eligibility.ts";
import { sameHistory, type DecodedItem, type FinalReference, type ItemHistory } from "./pack-format.ts";
import { checkRecoveryPermit } from "./recovery-permit.ts";
import { checkStopRecord } from "./stopping-files.ts";
import { parseStrictJson } from "./strict-json.ts";

type Rec = Readonly<Record<string, unknown>>;
/** A call's files by member name (`<stem>.<rest>` or `barriers/<stem>/barrier-<n>.json`): a live directory or a decoded item. */
export type FileSource = Readonly<{ names(): readonly string[]; bytes(name: string): Uint8Array }>;
export type FamilyVerdict =
  | Readonly<{ ok: true; final: FinalReference; reportDigest: ContentHash | null }>
  | Readonly<{ ok: false; reason: string }>;
export type ItemVerdict = Readonly<{ ok: true }> | Readonly<{ ok: false; kind: "FINAL_REFERENCE_NOT_IN_HISTORY" | "EVIDENCE_INVALID"; reason: string }>;

const no = (reason: string): FamilyVerdict => Object.freeze({ ok: false, reason });
const stemOf = (operationId: string): string => operationId.slice(operationId.indexOf(":") + 1);
/** Member files are parsed as the live readers parse them (readPrivate's limits). */
const parse = (bytes: Uint8Array): unknown => parseStrictJson(bytes, { maxBytes: 131072, maxDepth: 24, maxNodes: 8192 });

// ---------------------------------------------------------------- what the history binds (shared with pack.ts)
/** Storage ids ever bound to this slot (a segment from any of them stays readable across a rebind). */
export function slotStorageIds(state: ReplayState, slot: string): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const e of state.events) if (e.type === "STORAGE_GENERATION_ADVANCED" && (e.data as Rec).slot === slot) ids.add((e.data as Rec).storageId as string);
  return ids;
}
/** Generation ids recorded for this slot (a used permit's `generation` must be one of them). */
export function slotGenerations(state: ReplayState, slot: string): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const e of state.events) if (e.type === "STORAGE_GENERATION_ADVANCED" && (e.data as Rec).slot === slot) ids.add((e.data as Rec).generationId as string);
  return ids;
}
/** The storage id in force for the slot at position r, and the retention policy governing it then. */
export function retentionAt(state: ReplayState, slot: string, r: number): ItemHistory["retention"] {
  let storageId: string | undefined;
  for (let i = 0; i <= r && i < state.events.length; i += 1) {
    const e = state.events[i]!;
    if (e.type === "STORAGE_GENERATION_ADVANCED" && (e.data as Rec).slot === slot) storageId = (e.data as Rec).storageId as string;
  }
  check(storageId !== undefined, "PACK_INVALID", "no storage id was bound to this slot at the final event");
  let policy: { eventId: string; position: number } | "default" = "default";
  for (const p of state.recordRetentions.values()) {
    const rec = p as Rec;
    if (rec.storageId === storageId && typeof rec.position === "number" && rec.position <= r && (policy === "default" || rec.position > policy.position)) {
      policy = { eventId: rec.eventId as string, position: rec.position };
    }
  }
  return Object.freeze({ storageId: storageId as ContentHash, policy });
}

// ---------------------------------------------------------------- the history facts the verifier reads
/**
 * Everything §5.1 reads from the history, for one call. Two backings give the same answers (the parity tests): the full
 * replay state (legacy runtime, the packer, ops tools that open the history), and a format-2 gateway's per-call facts plus
 * Core's one-item packedItemFacts. The facts backing answers only for the exact request Core answered: a final position or
 * permit tuple other than the captured one refuses (REQUEST_MISMATCH), so a changed item can never borrow another item's facts.
 */
export type HistoryView = Readonly<{
  algorithm: HashAlgorithm;
  admission(operationId: string): Readonly<{ admissionEventId: string; admissionEventPosition: number; admissionHead: HistoryHead; adapterIdentity: unknown }> | undefined;
  termsCommitment(operationId: string): ContentHash | undefined;
  final(operationId: string): FinalReference | undefined;
  /** The consumption's report digest record (acknowledgment.result), for a CONSUMPTION final. */
  consumptionResult(operationId: string): Rec | undefined;
  retentionAt(position: number): ItemHistory["retention"] | null;
  permitPoint(approvedPosition: number, generationId: string): Readonly<{ head: Readonly<{ hash: string; canonicalTime: number }> | null; generationRecorded: boolean }>;
  /** Whether a storage id was ever bound to the fixed slot (a segment of any of them stays readable across a rebind). */
  storageBound(storageId: string): boolean;
  /** The permit tuple a facts backing was asked for; undefined for the full state (any tuple may be asked). */
  requestedPermit?: () => Readonly<{ approvedPosition: number; generationId: string }> | undefined;
}>;
export class RequestMismatch extends Error { constructor() { super("REQUEST_MISMATCH"); } }
/** The full replay state as a HistoryView. */
export function stateView(state: ReplayState, slot: string): HistoryView {
  return Object.freeze({
    algorithm: algorithmFor(state.genesis.domain),
    admission: (op: string) => state.intentAdmissions.get(op),
    termsCommitment: (op: string) => (state.intentDeclarations.get(op)?.data as Rec | undefined)?.termsCommitment as ContentHash | undefined,
    final: (op: string) => finalReference(state, op),
    consumptionResult: (op: string) => (state.intentConsumptions.get(op)?.acknowledgment as Rec | undefined)?.result as Rec | undefined,
    retentionAt: (r: number) => { try { return retentionAt(state, slot, r); } catch { return null; } },
    storageBound: (id: string) => slotStorageIds(state, slot).has(id),
    permitPoint: (p: number, generationId: string) => {
      const event = state.events[p], hashAt = state.eventHistoryHashes[p];
      return { head: event === undefined || hashAt === undefined ? null : { hash: hashAt, canonicalTime: event.timestamp }, generationRecorded: slotGenerations(state, slot).has(generationId) };
    },
  });
}
/**
 * A format-2 call's facts as a HistoryView, bound to the exact request Core answered. `request` is the frozen request the
 * gateway sent; the facts must echo it exactly, and every retention or permit lookup must name that tuple.
 */
export function factsView(facts: SharedOperationFacts | RecordReadFacts, request: PackedItemRequest | undefined, algorithm: HashAlgorithm): HistoryView {
  // Everything read below comes from own-data, null-prototype copies made here once (Astra-Sec 20261111T060904Z): Core's
  // captured facts are ordinary objects, so an absent optional member must never resolve through Object.prototype.
  const f = ownCopy(facts) as Rec | undefined;
  const asked = request === undefined ? undefined : ownCopy(request) as Rec | undefined;
  const view = f === undefined ? undefined : ownOf(f, "packedItemFacts") as Rec | undefined;
  // With no request the view answers the call's own facts only; with one, Core's echo must be exactly that request.
  if (request === undefined ? view !== undefined : view === undefined || asked === undefined || !same(ownOf(view, "request") as Json, asked as Json)) throw new RequestMismatch();
  const intentId = f === undefined ? undefined : ownOf(f, "intentId");
  const field = (key: string): Rec | undefined => (f === undefined ? undefined : ownOf(f, key) as Rec | undefined);
  const admission = field("admission"), declaration = field("declaration"), consumption = field("consumption"), lapse = field("lapse"), storage = field("storageGeneration");
  const askedPermit = asked === undefined ? undefined : ownOf(asked, "permit") as Rec | undefined;
  const viewPermit = view === undefined ? undefined : ownOf(view, "permit") as Rec | undefined;
  return Object.freeze({
    algorithm,
    admission: (op: string): ReturnType<HistoryView["admission"]> => (op === intentId ? admission as unknown as ReturnType<HistoryView["admission"]> : undefined),
    termsCommitment: (op: string): ContentHash | undefined => {
      if (op !== intentId || declaration === undefined) return undefined;
      const data = ownOf(declaration, "data") as Rec | undefined, terms = data === undefined ? undefined : ownOf(data, "termsCommitment");
      return typeof terms === "string" ? terms as ContentHash : undefined;
    },
    final: (op: string): FinalReference | undefined => {
      if (op !== intentId || (consumption !== undefined && lapse !== undefined)) return undefined;
      // Core stores a consumption only for a SUBMITTED event (its schema requires the status), and a lapse only for a closure.
      if (consumption !== undefined) {
        const eventId = ownOf(consumption, "eventId"), position = ownOf(consumption, "eventPosition");
        return typeof eventId === "string" && Number.isSafeInteger(position) ? Object.freeze({ kind: "CONSUMPTION", eventId, position: position as number, status: "SUBMITTED" }) : undefined;
      }
      if (lapse !== undefined) {
        const eventId = ownOf(lapse, "eventId"), position = ownOf(lapse, "position");
        return typeof eventId === "string" && Number.isSafeInteger(position) ? Object.freeze({ kind: "ADMISSION_LAPSE", eventId, position: position as number }) : undefined;
      }
      return undefined;
    },
    consumptionResult: (op: string): Rec | undefined => {
      if (op !== intentId || consumption === undefined) return undefined;
      const ack = ownOf(consumption, "acknowledgment") as Rec | undefined;
      return ack === undefined ? undefined : ownOf(ack, "result") as Rec | undefined;
    },
    retentionAt: (r: number): ItemHistory["retention"] | null => {
      if (asked === undefined || view === undefined || r !== ownOf(asked, "finalPosition")) throw new RequestMismatch();
      const retention = ownOf(view, "retention") as Rec | null | undefined;
      if (retention === null || retention === undefined) return null;
      const storageId = ownOf(retention, "storageId"), policy = ownOf(retention, "policy") as Rec | "default" | undefined;
      if (typeof storageId !== "string" || policy === undefined) throw new RequestMismatch();
      if (policy === "default") return { storageId: storageId as ContentHash, policy: "default" };
      const eventId = ownOf(policy, "eventId"), position = ownOf(policy, "position");
      if (typeof eventId !== "string" || !Number.isSafeInteger(position)) throw new RequestMismatch();
      return { storageId: storageId as ContentHash, policy: { eventId, position: position as number } };
    },
    permitPoint: (p: number, generationId: string): ReturnType<HistoryView["permitPoint"]> => {
      if (askedPermit === undefined || viewPermit === undefined || p !== ownOf(askedPermit, "approvedPosition") || generationId !== ownOf(askedPermit, "generationId") ||
          ownOf(viewPermit, "approvedPosition") !== p) throw new RequestMismatch();
      const head = ownOf(viewPermit, "head") as Rec | null | undefined, recorded = ownOf(viewPermit, "generationRecordedForSlot");
      if (head === undefined || typeof recorded !== "boolean") throw new RequestMismatch();
      if (head === null) return { head: null, generationRecorded: recorded };
      const hashAt = ownOf(head, "hash"), canonicalTime = ownOf(head, "canonicalTime");
      if (typeof hashAt !== "string" || !Number.isSafeInteger(canonicalTime)) throw new RequestMismatch();
      return { head: { hash: hashAt, canonicalTime: canonicalTime as number }, generationRecorded: recorded };
    },
    // The slot's current id and every id it retired: every id ever bound to the fixed slot (Core's storage view, <= 64).
    storageBound: (id: string): boolean => {
      if (storage === undefined) return false;
      const retired = ownOf(storage, "retiredInSlot");
      return ownOf(storage, "slotStorageId") === id || (Array.isArray(retired) && retired.some((r) => r !== null && typeof r === "object" && ownOf(r as Rec, "storageId") === id));
    },
    requestedPermit: (): PackedItemRequest["permit"] => askedPermit === undefined ? undefined
      : Object.freeze({ approvedPosition: ownOf(askedPermit, "approvedPosition") as number, generationId: ownOf(askedPermit, "generationId") as string }),
  });
}
/** An own member only; an absent key is undefined whatever Object.prototype holds. */
export const ownOf = (value: Rec, key: string): unknown => (Object.hasOwn(value, key) ? value[key] : undefined);
/**
 * A deep copy of plain data into frozen null-prototype records, reading own data properties only: no getter runs, nothing
 * inherited is copied, a Proxy is refused unread. Arrays are copied element by element.
 */
export function ownCopy(value: unknown, depth = 0): unknown {
  check(depth <= 24, "INVALID_INPUT");
  if (value === null || typeof value !== "object") return value;
  check(!types.isProxy(value), "INVALID_INPUT");
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const d = Object.getOwnPropertyDescriptor(value, String(i));
      check(d !== undefined && Object.hasOwn(d, "value"), "INVALID_INPUT");
      defineField(out, i, ownCopy(d.value, depth + 1));
    }
    return Object.freeze(out);
  }
  const out: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(value)) {
    const d = Object.getOwnPropertyDescriptor(value, key);
    check(d !== undefined && Object.hasOwn(d, "value"), "INVALID_INPUT");
    defineField(out, key, ownCopy(d.value, depth + 1));
  }
  return Object.freeze(out);
}

// ---------------------------------------------------------------- the family (§5.1 items 1 to 7)
/** Checks 1 to 7 of §5.1 on the source's bytes only. */
export function verifyFamily(history: HistoryView, historyId: string, operationId: string, source: FileSource): FamilyVerdict {
  // 1. Admitted, with a terms commitment.
  const admission = history.admission(operationId);
  if (admission === undefined) return no("NOT_ADMITTED");
  const terms = history.termsCommitment(operationId);
  if (typeof terms !== "string") return no("NO_TERMS_COMMITMENT");
  // 2. Final for B2.
  const final = history.final(operationId);
  if (final === undefined) return no("NOT_FINAL");
  const stem = stemOf(operationId), alg = history.algorithm;
  // 3. Every name is a member name of this stem; none is unknown.
  const barrierPrefix = `barriers/${stem}/`, members = new Map<string, string>(), barrierEntries: string[] = [];
  for (const name of source.names()) {
    if (name.startsWith(barrierPrefix)) { barrierEntries.push(name.slice(barrierPrefix.length)); continue; }
    if (!name.startsWith(`${stem}.`) || name.includes("/")) return no("UNKNOWN_MEMBER");
    const rest = name.slice(stem.length + 1);
    if (rest === "attempt.json" || rest === "report.json" || rest === "stopping.json" || rest === "recovery-used.json") members.set(rest, name);
    else if (rest === "recovery-permit.json") return no("PERMIT_UNUSED");
    else if (rest === `request-${terms.slice(2)}.json`) members.set("request", name);
    else return no(`UNKNOWN_MEMBER ${rest.slice(0, 60)}`);
  }
  const value = (rest: string): unknown => parse(source.bytes(members.get(rest)!));
  // 6. The barrier chain, barrier-0 … barrier-n, validated record by record; the request exactly when required.
  let barriers = 0;
  try {
    const context = { operationId, admissionHead: admission.admissionHead } as unknown as ExecutionDispatchContext;
    barriers = checkBarrierChain(barrierEntries, (entry) => parse(source.bytes(barrierPrefix + entry)), context).length;
  } catch { return no("BARRIER_CHAIN_INVALID"); }
  if (members.has("request")) {
    try { checkDispatchRequest(value("request"), operationId, terms, alg); } catch { return no("REQUEST_INVALID"); }
  } else if (barriers > 0) return no("REQUEST_MISSING");
  // 7. A used permit validates and binds to this history, admission and slot. A facts backing answers only the permit
  //    tuple it was asked for: a used permit it was not asked about, or a request naming a permit the source lacks, refuses.
  const requested = history.requestedPermit?.();
  if (members.has("recovery-used.json")) {
    let permit;
    try { permit = checkRecoveryPermit(value("recovery-used.json"), operationId); } catch { return no("PERMIT_INVALID"); }
    const approved = permit.approvedHead;
    if (permit.historyId !== historyId || permit.admissionEventId !== admission.admissionEventId || !same(permit.admissionHead, admission.admissionHead) ||
        approved.position < admission.admissionHead.position) return no("PERMIT_BINDING_MISMATCH");
    const point = history.permitPoint(approved.position, permit.generation);
    if (point.head === null || point.head.hash !== approved.hash || point.head.canonicalTime !== approved.canonicalTime || !point.generationRecorded) return no("PERMIT_BINDING_MISMATCH");
  } else if (requested !== undefined) throw new RequestMismatch();
  if (final.kind === "CONSUMPTION") {
    // 4. Attempt and report present and consistent with the admission and the consumption; no stop marker.
    if (members.has("stopping.json")) return no("MARKER_WITH_CONSUMPTION");
    const result = history.consumptionResult(operationId), digest = result?.reportDigest as Rec | undefined;
    if (result?.kind !== "REMOTE_SERVICE_REPORTED" || digest?.algorithm !== "sha256" || typeof digest.value !== "string") return no("NOT_A_REPORTED_CALL");
    if (!members.has("attempt.json") || !members.has("report.json")) return no("FILES_MISSING");
    let attempt: Rec, report: Rec;
    try { attempt = value("attempt.json") as Rec; report = value("report.json") as Rec; } catch { return no("FILES_UNREADABLE"); }
    if (attempt === null || typeof attempt !== "object" || report === null || typeof report !== "object") return no("FILES_UNREADABLE");
    const identity = attempt.identity as Rec | undefined, adapter = admission.adapterIdentity as Rec;
    if (attempt.version !== "irontrellis-mcp-attempt/1" || hash(attempt.terms, alg) !== terms || identity === undefined || identity === null ||
        identity.idempotencyKey !== adapter.idempotencyKey || identity.submissionFingerprint !== adapter.submissionFingerprint) return no("ATTEMPT_MISMATCH");
    if (report.version !== "irontrellis-mcp-response/1") return no("REPORT_INVALID");
    if (hash(report) !== digest.value) return no("REPORT_DIGEST_MISMATCH");
    if (report.attemptDigest !== hash(attempt) || !same(report.identity, attempt.identity)) return no("ATTEMPT_MISMATCH");
    return Object.freeze({ ok: true, final, reportDigest: digest.value as ContentHash });
  }
  // 5. ADMISSION_LAPSE: nothing was sent; a stop marker, if present, names this history and admission.
  if (members.has("attempt.json") || members.has("report.json")) return no("LAPSE_WITH_ATTEMPT");
  if (members.has("stopping.json")) {
    let marker;
    try { marker = checkStopRecord(value("stopping.json"), operationId); } catch { return no("MARKER_INVALID"); }
    if (marker.historyId !== historyId || marker.admissionEventId !== admission.admissionEventId || !same(marker.admissionHead, admission.admissionHead)) return no("MARKER_MISMATCH");
  }
  return Object.freeze({ ok: true, final, reportDigest: null });
}

// ---------------------------------------------------------------- a packed item (§5.1 items 8 to 10)
/** A decoded item's members as a file source. */
export function itemSource(item: Pick<DecodedItem, "files">): FileSource {
  const byName = new Map(item.files.map((f) => [f.name, f.bytes] as const));
  return Object.freeze({
    names: () => [...byName.keys()],
    bytes: (name: string) => { const b = byName.get(name); check(b !== undefined, "PACK_INVALID"); return b; },
  });
}
const NOT_IN_HISTORY = new Set(["NOT_ADMITTED", "NO_TERMS_COMMITMENT", "NOT_FINAL"]);
/** verifyFamily over the item's files, then: the whole of `item.history` equals what packing would write now. */
export function verifyItem(history: HistoryView, historyId: string, item: DecodedItem): ItemVerdict {
  let verdict: FamilyVerdict;
  try { verdict = verifyFamily(history, historyId, item.operationId, itemSource(item)); }
  catch (error) { if (error instanceof RequestMismatch) return Object.freeze({ ok: false, kind: "EVIDENCE_INVALID", reason: "REQUEST_MISMATCH" }); throw error; }
  if (!verdict.ok) return Object.freeze({ ok: false, kind: NOT_IN_HISTORY.has(verdict.reason) ? "FINAL_REFERENCE_NOT_IN_HISTORY" : "EVIDENCE_INVALID", reason: verdict.reason });
  // 8. The final reference replay derives now is the item's (tag, event id, position, status).
  if (!same(verdict.final as unknown as Json, item.history.final as unknown as Json)) return Object.freeze({ ok: false, kind: "FINAL_REFERENCE_NOT_IN_HISTORY", reason: "FINAL_REFERENCE_CHANGED" });
  // 9 and 10. Every other history field, the retention binding included.
  const admission = history.admission(item.operationId)!;
  const terms = history.termsCommitment(item.operationId)!;
  let retention: ItemHistory["retention"] | null;
  try { retention = history.retentionAt(verdict.final.position); } catch (error) { if (error instanceof RequestMismatch) return Object.freeze({ ok: false, kind: "EVIDENCE_INVALID", reason: "REQUEST_MISMATCH" }); throw error; }
  if (retention === null) return Object.freeze({ ok: false, kind: "EVIDENCE_INVALID", reason: "RETENTION_UNBOUND" });
  const now: ItemHistory = { admissionEventId: admission.admissionEventId, admissionPosition: admission.admissionEventPosition, final: verdict.final,
    termsCommitment: terms, reportDigest: verdict.reportDigest, retention };
  if (!sameHistory(item.history, now)) return Object.freeze({ ok: false, kind: "EVIDENCE_INVALID", reason: "HISTORY_CHANGED" });
  return Object.freeze({ ok: true });
}
