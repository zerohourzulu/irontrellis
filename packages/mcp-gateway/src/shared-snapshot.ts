/** Trusted read-only inspector for the opaque Core owner's writer-locked view.
 * No history or side-file writes, upstream calls or nested Core queries. */
import type { ExecutionDispatchContext } from "@ramex-labs/irontrellis";
import type { PackedItemRequest, SharedInspectionFacts } from "@ramex-labs/irontrellis/adapter";
import { GatewayError, captureData, check, codeOf, data, exact, privateDirectory, type HashAlgorithm, type Json } from "./data.ts";
import { checkBarrierChain, type BarrierProfile, type BarrierRecord } from "./dispatch-files.ts";
import { checkStopRecord, type StoppingRecord, type AmbiguousStop } from "./stopping-files.ts";
import { checkRecoveryPermit, type RecoveryPermit } from "./recovery-permit.ts";
import { operatorLine } from "./operator-output.ts";
import { openRecordLookup, type Evidence, type Member, type RecordLookup } from "./record-lookup.ts";
import { RequestMismatch, factsView, ownOf } from "./verify-family.ts";
import { parseStrictJson } from "./strict-json.ts";
import { DEFAULT_STORAGE_SLOT, STORAGE_REMEDIES, inspectStorageGenerationView, type StorageGeneration, type StorageRefusalReason } from "./storage-generation.ts";
import { computedCode } from "./gateway-codes.ts";

type ReadFailure = "STORAGE_UNAVAILABLE" | "ADMISSION_MISMATCH" | "DISPATCH_STARTED";
type Available<T> = Readonly<{ status: "AVAILABLE"; value: T }>;
type Unavailable = Readonly<{ status: "UNAVAILABLE"; reason: ReadFailure; storageReason?: StorageRefusalReason }>;
/** PRESENT with unreadable contents still blocks dispatch; it is never ABSENT. */
export type SnapshotEntry<T> = Readonly<{ status: "ABSENT" }> | Readonly<{ status: "PRESENT"; contents: Available<T> | Unavailable }> | Unavailable;
/** B3 §9: where the call's record was found. LIVE and PACKED fill the entries below; the others are their own answer. */
export type EvidenceSummary = Readonly<{ source: Evidence["kind"]; seq?: number; reason?: string; findings: readonly string[] }>;
export type GatewayStorageSnapshot = Readonly<{
  facts: SharedInspectionFacts;
  storage: Readonly<{ status: "NOT_CONFIGURED" | "PERMISSION_DENIED" }> | Unavailable
    // The call was packed while this query ran: ask again naming exactly this item (B3 AT-067), never answered from a guess.
    | Readonly<{ status: "RETRY"; request: PackedItemRequest }>
    | Readonly<{
    status: "AVAILABLE"; generation: StorageGeneration | null; evidence: EvidenceSummary;
    attempt: SnapshotEntry<Json>; report: SnapshotEntry<Json>;
    stop: SnapshotEntry<StoppingRecord | AmbiguousStop>; permit: SnapshotEntry<RecoveryPermit>;
    barrier: Readonly<{ status: "NOT_CONFIGURED" | "NO_ADMISSION" }> | Available<readonly BarrierRecord[]> | Unavailable;
  }>;
}>;
type InspectorOptions = Readonly<{ historyFile: string; storage?: string; storageId?: string; storageSlot?: string; anchored?: boolean; algorithm?: HashAlgorithm }>;
const failure = (error: unknown): Unavailable => {
  const code = codeOf(error);
  return { status: "UNAVAILABLE", reason: code === "ADMISSION_MISMATCH" || code === "DISPATCH_STARTED" ? code : "STORAGE_UNAVAILABLE",
    ...(error instanceof GatewayError && error.code === "STORAGE_UNAVAILABLE" && error.reason !== undefined &&
      error.reason !== "STORAGE_GENERATION_REQUIRED" && Object.hasOwn(STORAGE_REMEDIES, error.reason) ? { storageReason: error.reason as StorageRefusalReason } : {}),
  };
};
/** Member files are parsed exactly as the live readers parse them (readPrivate's limits). */
const parse = (bytes: Uint8Array): unknown => parseStrictJson(bytes, { maxBytes: 131072, maxDepth: 24, maxNodes: 8192 });
/** One member as a snapshot entry: ABSENT, PRESENT with contents, or PRESENT but unreadable (which still blocks dispatch). */
function entryOf<T>(member: Member | undefined, read: (bytes: Uint8Array) => T): SnapshotEntry<T> {
  if (member === undefined || member.status === "ABSENT") return { status: "ABSENT" };
  if (member.status === "UNREADABLE") return { status: "PRESENT", contents: { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE" } };
  try { return { status: "PRESENT", contents: { status: "AVAILABLE", value: read(member.bytes) } }; }
  catch (error) { return { status: "PRESENT", contents: failure(error) }; }
}
type Entries = Pick<Extract<GatewayStorageSnapshot["storage"], { status: "AVAILABLE" }>, "attempt" | "report" | "stop" | "permit" | "barrier" | "evidence">;
const unavailableRecord: Unavailable = { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE" };
/**
 * B3 §9.3/§9.4: the snapshot's member entries from the resolver's evidence. LIVE reads the loose files read before the
 * listing; PACKED reads the verified item's members (the same answers as before removal, B3-035). Any other evidence
 * leaves the attempt PRESENT and unreadable, so every dispatch path still refuses, and names itself in `evidence`.
 */
export function evidenceEntries(evidence: Evidence, operationId: string, admission: ExecutionDispatchContext["admissionHead"] | undefined, profile: BarrierProfile | undefined): Entries {
  const stem = operationId.slice(operationId.indexOf(":") + 1);
  const summary: EvidenceSummary = { source: evidence.kind, findings: [...evidence.findings],
    ...("seq" in evidence ? { seq: evidence.seq } : {}), ...(evidence.kind === "INVALID" ? { reason: evidence.reason } : {}) };
  if (evidence.kind !== "LIVE" && evidence.kind !== "PACKED") {
    return { evidence: summary, attempt: { status: "PRESENT", contents: unavailableRecord }, report: { status: "PRESENT", contents: unavailableRecord },
      stop: { status: "ABSENT" }, permit: { status: "ABSENT" }, barrier: profile === undefined ? { status: "NOT_CONFIGURED" } : unavailableRecord };
  }
  // Members by name: the live family's, or the item's (every packed member is PRESENT with its bytes).
  const members = new Map<string, Member>();
  let barrierNames: string[] | undefined, barrierUnavailable: Unavailable | undefined;
  if (evidence.kind === "LIVE") {
    for (const [name, m] of evidence.family.members) members.set(name, m);
    if (evidence.family.legacyRefused) barrierUnavailable = { status: "UNAVAILABLE", reason: "ADMISSION_MISMATCH" };
    else if (!(evidence.family.barrier instanceof Map)) barrierUnavailable = failure(new GatewayError(computedCode((evidence.family.barrier as Readonly<{ code: string }>).code)));
    else { barrierNames = []; for (const [name, m] of evidence.family.barrier) { members.set(name, m); barrierNames.push(name.slice(`barriers/${stem}/`.length)); } }
  } else {
    barrierNames = [];
    for (const f of evidence.item.files) {
      members.set(f.name, Object.freeze({ status: "PRESENT", bytes: f.bytes }));
      if (f.name.startsWith(`barriers/${stem}/`)) barrierNames.push(f.name.slice(`barriers/${stem}/`.length));
    }
  }
  const name = (rest: string) => `${stem}.${rest}`;
  const attempt = entryOf(members.get(name("attempt.json")), (b) => data<Json>(parse(b)));
  const report = entryOf(members.get(name("report.json")), (b) => data<Json>(parse(b)));
  const stop = entryOf(members.get(name("stopping.json")), (b) => checkStopRecord(parse(b), operationId));
  // A permit is present when either name is; a used one makes the permit unreadable as DISPATCH_STARTED, as always.
  const unused = members.get(name("recovery-permit.json")), used = members.get(name("recovery-used.json"));
  const usedPresent = used !== undefined && used.status !== "ABSENT";
  const permit: SnapshotEntry<RecoveryPermit> = usedPresent ? { status: "PRESENT", contents: { status: "UNAVAILABLE", reason: "DISPATCH_STARTED" } }
    : entryOf(unused, (b) => checkRecoveryPermit(parse(b), operationId));
  let barrier: Entries["barrier"] = { status: "NOT_CONFIGURED" };
  if (profile !== undefined) {
    if (admission === undefined) barrier = { status: "NO_ADMISSION" };
    else if (barrierUnavailable !== undefined) barrier = barrierUnavailable;
    else try {
      const load = (entry: string): unknown => {
        const m = members.get(`barriers/${stem}/${entry}`);
        if (m === undefined || m.status !== "PRESENT") throw new GatewayError("STORAGE_UNAVAILABLE");
        return parse(m.bytes);
      };
      barrier = { status: "AVAILABLE", value: checkBarrierChain(barrierNames ?? [], load, { operationId, admissionHead: admission } as ExecutionDispatchContext, profile) };
    } catch (error) { barrier = failure(error); }
  }
  return { evidence: summary, attempt, report, stop, permit, barrier };
}
/** Keep these callbacks and all resulting storage data private to the gateway
 * host; snapshots are not tool responses. A live profile
 * may be bound once after anchor opening; it cannot be replaced while running. */
export function createGatewayStorageInspector(input: InspectorOptions) {
  const options = exact(data<InspectorOptions>(input), ["historyFile"], ["storage", "storageId", "storageSlot", "anchored", "algorithm"]) as InspectorOptions;
  check(typeof options.historyFile === "string" && options.historyFile.length > 0);
  check(options.storage === undefined || typeof options.storage === "string");
  check(options.anchored === undefined || typeof options.anchored === "boolean");
  check(options.anchored !== true || options.storage !== undefined);
  check(options.storageId === undefined || typeof options.storageId === "string" && /^0x[0-9a-f]{64}$/.test(options.storageId));
  const binding = Object.freeze({ id: options.storageId, slot: options.storageSlot ?? DEFAULT_STORAGE_SLOT });
  check(typeof binding.slot === "string" && binding.slot.length > 0 && binding.slot.length <= 128);
  const storage = options.storage === undefined ? undefined : privateDirectory(options.storage);
  let profile: BarrierProfile | undefined, bound = options.anchored !== true;
  const algorithm: HashAlgorithm = options.algorithm ?? "sha256";
  // One record lookup for this inspector, opened at the first inspection (the history id comes with the facts). Its
  // listing allowance is the admission count Core returned with packedItemFacts in the current query, else 0 (refuse).
  let records: RecordLookup | undefined, allowance = 0, disposed = false;
  return Object.freeze({
    /**
     * H2-STAGE1-01: release this inspector's hold on the record registry. Called by the gateway after its shared core has
     * drained and closed, and on any construction failure. Idempotent; after it, an inspection answers STORAGE_UNAVAILABLE
     * and never opens the registry again.
     */
    dispose(): void { disposed = true; const held = records; records = undefined; held?.release(); },
    bindBarrierProfile(input: BarrierProfile): void {
      check(!bound, "INVALID_INPUT");
      const selected = exact(data<BarrierProfile>(input), ["profileId", "chainId", "mode"]) as BarrierProfile;
      check(typeof selected.profileId === "string" && selected.profileId.length > 0 && typeof selected.chainId === "string" && selected.chainId.length > 0 &&
        (selected.mode === "CONSENSUS_VERIFIED" || selected.mode === "TRUSTED_NODE"));
      profile = selected; bound = true;
    },
    inspect(facts: SharedInspectionFacts): GatewayStorageSnapshot {
      check(bound, "STORAGE_UNAVAILABLE");
      let snapshot: GatewayStorageSnapshot["storage"];
      if (facts.permissions.some((permission) => permission.decision !== "ALLOW")) snapshot = { status: "PERMISSION_DENIED" };
      else if (storage === undefined) snapshot = { status: "NOT_CONFIGURED" };
      else {
        try {
          check(!disposed, "STORAGE_UNAVAILABLE");
          const view = facts.storageGeneration;
          check(view !== undefined && view.historyId === facts.historyId, "STORAGE_UNAVAILABLE");
          const publication = facts.storagePublication;
          const proof = publication === undefined ? undefined : (position: number) => {
            check(position === publication.eventPosition, "STORAGE_UNAVAILABLE"); return publication.admittedSince;
          };
          const generation = inspectStorageGenerationView(options.historyFile, storage, binding, view, proof) ?? null;
          // B3 §9: every member comes from the resolver. The facts are Core's for the request the gateway named (or none);
          // the resolver may ask only for exactly that request, else this inspection answers RETRY with the one it needs.
          // B3-W0-BOUND-01: the allowance is the admission count of this very query's state (Core gives it whenever a storage
          // binding is configured), not only when a packed item was named: a first pack that lands after the gateway's own
          // look is then listed, and its item asked for by RETRY, instead of refusing the listing.
          const packed = ownOf(facts as unknown as Readonly<Record<string, unknown>>, "packedItemFacts") as Readonly<Record<string, unknown>> | undefined;
          const counted = ownOf(facts as unknown as Readonly<Record<string, unknown>>, "storageAdmissions") ?? (packed === undefined ? undefined : ownOf(packed, "admissions"));
          allowance = Number.isSafeInteger(counted) ? counted as number : 0;
          records ??= openRecordLookup({ storage, historyId: facts.historyId, lease: false, allowance: () => allowance, tell: operatorLine });
          const { packedItemFacts: _sent, ...own } = facts;
          let asked: PackedItemRequest | undefined;
          const query = (request: PackedItemRequest | undefined) => {
            asked = request;
            return request === undefined ? factsView(own as typeof facts, undefined, algorithm) : factsView(facts, request, algorithm);
          };
          let evidence: Evidence | undefined;
          try { evidence = records.resolve(facts.intentId, query); }
          catch (error) { if (!(error instanceof RequestMismatch) || asked === undefined) throw error; }
          if (evidence === undefined) snapshot = { status: "RETRY", request: asked! };
          else {
            // Own reads only: Core's captured facts are ordinary objects (Astra-Sec 20261111T060904Z).
            const admission = ownOf(facts as unknown as Readonly<Record<string, unknown>>, "admission") as Readonly<Record<string, unknown>> | undefined;
            const head = admission === undefined ? undefined : ownOf(admission, "admissionHead") as ExecutionDispatchContext["admissionHead"] | undefined;
            const entries = evidenceEntries(evidence, facts.intentId, head, profile);
            snapshot = { status: "AVAILABLE", generation, ...entries };
          }
        } catch (error) { snapshot = failure(error); }
      }
      // Detach before leaving the lock, even for direct internal callers.
      // Core applies its own independent output bounds to this same result.
      return captureData({ facts, storage: snapshot }, 1_048_576, 65_536, 24,
        facts.permissions.length ? "permission" : undefined) as GatewayStorageSnapshot;
    },
  });
}
