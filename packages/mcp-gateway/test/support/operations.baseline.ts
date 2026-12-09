// Retained ordinary comparator for tests/review; excluded from the product build.
/**
 * Operator tools around one case (a history file plus a private record
 * directory): the host lease, dead-host recovery, content-free diagnostics,
 * offline snapshots with verification, and authority revocation.
 */
import { closeSync, existsSync, fstatSync, fsyncSync, lstatSync, mkdirSync, readdirSync, realpathSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { HISTORY_FILE_LIMITS, canonicalPath, capacityOf, inspectDutyPolicyState, inspectAdmittedIntentState, currentAdmittedDenial, visibleAdmissionLapses, hasAdmissionDispatchEvidence, openHistoryStore, openLocalOwner, DurableAdmissionCoordinator, approvedAdapterProfileForPolicy, REMOTE_SERVICE_REPORT_ADAPTER_ID, keyPairFromPrivateKey, signHashWith, type StorageGenerationView, type ContentHash, type TransactionAdapter, type AuthorizationDomain, type CapacityReport, type HistoryHead, type HistoryStore, type ReplayState } from "@ramex-labs/irontrellis";
import { GatewayError, algorithmFor, captureData, check, codeOf, describeError, durableCreate, exact, explained, id, isPrivateMode, pathField, privateDirectory, privateFileBytes, privateFileCheck, readPrivate, same, syncDirectory, type Json } from "../../src/data.ts";
import { clearRecordedStopping, clearAmbiguousStop, ensureBoundStopping, readAnyStop, stoppingExists, type StoppingRecord } from "../../src/stopping-files.ts";
import { openBarrierIndex } from "../../src/dispatch-files.ts";
import { openRecordLookup } from "../../src/record-lookup.ts";
import { afterPlan, betweenPasses, children, closeHeld, confirmFile, createChildDirectory, createChildFile, heldPath, holdAncestry, openChildFile, readHeldFile, streamHeldFile, syncHeld, walkMode, writeAllHeld, type HeldDirectory, type OpenedFile } from "../../src/anchored-walk.ts";
import { SNAPSHOT2_MANIFEST, boundSlot, closeSnapshotRoot, copyHeld, copyRecords, openManifest, openSnapshotRoot, planSnapshot, releasePlan, slotFromConfigBytes, snapshotBound, snapshotSlot, verifyManifest2, verifyPacked2, type SnapshotPlan } from "../../src/snapshot2.ts";
import { PACKED, packStorage, provePackedPairs, type PackReport } from "../../src/pack.ts";
import { StrictJsonError } from "../../src/strict-json.ts";
import { createRecoveryPermit, readRecoveryPermit, recoveryPermitPresent, clearClosedRecoveryPermit } from "../../src/recovery-permit.ts";
import { ensureStorageBinding, readGatewayConfig, readRelayMetadataConfig, loadGatewayConfig, readKeyFile, storageBindingOf, type GatewayConfigFile } from "../../src/config.ts";
import { ATTEMPT_PRESENT_NOTICE, operationIdentity } from "../../src/gateway.ts";
import { STORAGE_REMEDIES, assertStoragePublicationEnvironment, checkStorageGeneration, predatesStorageRecovery, publishStorageGeneration, requireStorageGeneration, requireVersionSet, type StorageBinding } from "../../src/storage-generation.ts";
import { RECONCILE_STORAGE, RECOVER_STORAGE } from "#test-seams";
import { types } from "node:util";
import { buildRelayQueue, type RelayQueueResult } from "../../src/relay-queue.ts";
import { relayHistoryHalt } from "../../src/relay-history-halt.ts";
import { relayDispatchNotStarted, retainedRelayRequest, type RelayHostFacts, type RelayHost } from "../../src/outbox-relay.ts";
import { beginRecordReadOperation, openCompletedHistoryRequestReader, openRetainedRequestReader, type RetainedRequestReader } from "../../src/retained-request.ts";
import type { RecordReadSelector } from "@ramex-labs/irontrellis/adapter";
import { identifier, relayLogDataOf, relayQueueRow, relayApplyRowEffect, relayCodeMessage, classifyRelayWrite, relayCommittedReceiptOf, openRelayOperator,
  type RelayLogData, type RelayLogQuery, type RelayRecord, type RelayAdmissionData, type RelayQueueRow, type RelayOperator } from "@ramex-labs/irontrellis/adapter";
import { relayCommandRowId } from "@ramex-labs/irontrellis";
import { observeRelayHost } from "../../src/history-read-observation.ts";
import { CloseBudgetExpired, withCloseBudget } from "../../src/close-budget.ts";
/**
 * TEST-SEAMS-01 (Astra-Sec 20261109T131736Z, finding 1): a seam is read from the seams object's OWN data property only,
 * never through its prototype chain, so a polluted `Object.prototype` can never supply a hook, a counter, a connector or a
 * replacement check. The inert seams are also null-prototype objects; this read holds even for one that is not.
 */
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(seams, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as T[K]) : undefined;
}

export const LOCK_FILE = "gateway-host.lock.json";
const RECORD_LIMIT = 131072, RECORD_ENTRIES = 4096;
/** The history may be as large as the core store allows (1 GiB for formats 2 and 1, 64 MiB legacy); the operator tools must not stop earlier than the writer. */
const MAX_HISTORY_BYTES = Math.max(...Object.values(HISTORY_FILE_LIMITS));
const historyLimit = (format: string | undefined): number =>
  format !== undefined && Object.hasOwn(HISTORY_FILE_LIMITS, format) ? HISTORY_FILE_LIMITS[format as keyof typeof HISTORY_FILE_LIMITS] : MAX_HISTORY_BYTES;
/**
 * Companion files a snapshot copies next to the history when they exist: the pinned head, the local anchor log and
 * the remote witness side file (`<history>.witness.json`: the witness policy, which the history does not record —
 * quorum, mode, requireOnOpen, witnesses configured but not bound —, the checkpoints remembered for split-view
 * detection, and head statements the rotated-out owner key signed that no key file in the snapshot could sign again).
 * They carry integrity evidence and policy. The side file's policy may also hold a secret: a witness's registration
 * `token`; the snapshot's copy of the side file has every `token` removed (`withoutTokens`), since secrets never belong
 * in a snapshot. Never key files.
 */
const HISTORY_COMPANIONS = [".head", ".anchors", ".witness.json"] as const;
const PIN_LIMIT = 131072, ANCHORS_LIMIT = 64 * 1024 * 1024, WITNESS_STATE_LIMIT = 1024 * 1024, CONFIG_LIMIT = 131072;
const companionLimit = (suffix: (typeof HISTORY_COMPANIONS)[number]): number => (suffix === ".head" ? PIN_LIMIT : suffix === ".anchors" ? ANCHORS_LIMIT : WITNESS_STATE_LIMIT);
/**
 * The side file as a snapshot keeps it: every registration `token` in its policy removed (a restored case registers with
 * a witness again only when the operator gives the token again). Anything else is copied as it is.
 */
function withoutTokens(bytes: Uint8Array): Uint8Array {
  let doc: unknown;
  try { doc = JSON.parse(Buffer.from(bytes).toString("utf8")); } catch { throw new GatewayError("WITNESS_STATE_INVALID", false, "the remote witness side file is not JSON"); }
  const policy = (doc as { policy?: { witnesses?: unknown } } | null)?.policy;
  if (policy === undefined || !Array.isArray(policy.witnesses) || !policy.witnesses.some((w) => w !== null && typeof w === "object" && "token" in w)) return bytes;
  const witnesses = policy.witnesses.map((w) => {
    if (w === null || typeof w !== "object") return w;
    const { token: _secret, ...rest } = w as Record<string, unknown>;
    return rest;
  });
  return Buffer.from(`${JSON.stringify({ ...(doc as object), policy: { ...policy, witnesses } })}\n`, "utf8");
}
/** Open the case history after checking it is a private file within the store's limit for its format (PRIVATE_FILE_TOO_LARGE names size and limit). */
function openCaseHistory(historyFile: string): HistoryStore {
  privateFileCheck(historyFile, MAX_HISTORY_BYTES);
  const store = openHistoryStore(historyFile);
  privateFileCheck(historyFile, historyLimit(store.format));
  return store;
}
/**
 * `requireOnOpen`'s gate (WITNESS_UNAVAILABLE, reason NOT_CHECKED). The core store raises it only after its read guard
 * found no rollback or split-view evidence (this process's alarm, the side file's remembered witness head or recorded
 * split view): those are thrown first and still refuse the operator tools.
 */
const awaitingWitnessCheck = (error: unknown): boolean => {
  const info = error as { detail?: { reason?: unknown }; context?: { reason?: unknown } } | null;
  return codeOf(error) === "WITNESS_UNAVAILABLE" && (info?.detail?.reason === "NOT_CHECKED" || info?.context?.reason === "NOT_CHECKED");
};
/**
 * The case history's state for the offline operator tools (inspect, snapshot). They never ask the remote witnesses,
 * so they never establish currentness: a policy with `requireOnOpen` (readers must ask the witnesses first) does not
 * gate them, the history is then read without its witness session and `remoteWitnessCheck: "SKIPPED"` says so.
 * Evidence of a rollback or a split view still refuses (the store's guard raises it before the gate).
 */
function readCaseHistory(historyFile: string): { store: HistoryStore; state: ReplayState; remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" } {
  const store = openCaseHistory(historyFile);
  try {
    return { store, state: store.state(), remoteWitnessCheck: "NOT_REQUIRED" };
  } catch (error) {
    if (!awaitingWitnessCheck(error)) throw error;
    store.close();
    const offline = openHistoryStore(historyFile, { witness: false });
    return { store: offline, state: offline.state(), remoteWitnessCheck: "SKIPPED" };
  }
}
const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
type LockRecord = Readonly<{ version: "irontrellis-gateway-host/1"; host: string; pid: number; nonce: string }>;
function lockRecord(path: string): LockRecord {
  const value = exact(readPrivate(path), ["version", "host", "pid", "nonce"]);
  check(value.version === "irontrellis-gateway-host/1" && typeof value.host === "string" && Number.isSafeInteger(value.pid) && (value.pid as number) > 0 && typeof value.nonce === "string", "HOST_LOCK_INVALID");
  return value as LockRecord;
}
export type HostLease = Readonly<{ assertOwned(): void; release(): void; /** The canonical record directory this lease was taken for. */ directory: string }>;

/**
 * B3-S1-PACKCLOSE-01, HOST_ALREADY_OWNED's operator surface (Astra-Sec 132044Z). Fixed literals, chosen by provenance only,
 * never built from paths, record text or exception text; the command carries a literal placeholder. Startup knows only that
 * the record exists, so the refusal never claims the holder is alive or dead: recover-dead-host proves that before it removes
 * anything. `holder` members are shown one by one, each only if it passes its public bound; the nonce is never shown.
 */
export const HOST_OWNED_MESSAGE = "Another gateway or pack-at-close operation holds this storage directory.";
export const HOST_OWNED_NEXT_STEP_SAME_HOST = "Wait for the recorded holder to finish. If it is on this host and that process is no longer running, run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory>`, then start the gateway again.";
export const HOST_OWNED_NEXT_STEP_OTHER_HOST = "Wait for the recorded holder to finish. It is recorded on another host: check that process on that host, and recover from that host if it is no longer running. A recovery run on this host cannot remove it.";
export const HOST_OWNED_MESSAGE_UNVERIFIABLE = "Another gateway or pack-at-close operation holds this storage directory, and its lease record cannot be verified.";
export const HOST_OWNED_NEXT_STEP_UNVERIFIABLE = "Stop every gateway and operator command for this storage directory, then have its owner check the directory before starting again. Nothing was removed.";
export type HostOwnedProjection = Readonly<{ message: string; nextStep: string; holder?: Readonly<{ host?: string; pid?: number }> }>;
const publicHost = (host: string): string | undefined => (/^[A-Za-z0-9._-]{1,255}$/.test(host) ? host : undefined);
function hostAlreadyOwned(path: string): GatewayError {
  let projection: HostOwnedProjection;
  try {
    const holder = lockRecord(path), host = publicHost(holder.host), pid = Number.isSafeInteger(holder.pid) && holder.pid > 0 ? holder.pid : undefined;
    const shown = { ...(host === undefined ? {} : { host }), ...(pid === undefined ? {} : { pid }) };
    projection = { message: HOST_OWNED_MESSAGE, nextStep: holder.host === hostname() ? HOST_OWNED_NEXT_STEP_SAME_HOST : HOST_OWNED_NEXT_STEP_OTHER_HOST, ...(Object.keys(shown).length === 0 ? {} : { holder: shown }) };
  } catch { projection = { message: HOST_OWNED_MESSAGE_UNVERIFIABLE, nextStep: HOST_OWNED_NEXT_STEP_UNVERIFIABLE }; }
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection) });
}
/** The bounded operator projection a HOST_ALREADY_OWNED refusal carries (undefined for any other error). */
export function hostOwnedProjection(error: unknown): HostOwnedProjection | undefined {
  if (codeOf(error) !== "HOST_ALREADY_OWNED") return undefined;
  const p = (error as { hostOwned?: unknown } | null)?.hostOwned;
  return p !== null && typeof p === "object" ? (p as HostOwnedProjection) : undefined;
}

/** A process ownership guard for one record directory; it is not core authority or a distributed lock. */
export function acquireHostLease(storage: string): HostLease {
  const directory = privateDirectory(storage), path = join(directory, LOCK_FILE);
  if (existsSync(path)) throw hostAlreadyOwned(path);
  const value: LockRecord = { version: "irontrellis-gateway-host/1", host: hostname(), pid: process.pid, nonce: randomUUID() };
  try { durableCreate(path, value); } catch (error) { if (codeOf(error) === "EEXIST") throw hostAlreadyOwned(path); throw error; }
  const identity = lstatSync(path);
  let closed = false;
  const assertOwned = (): void => {
    check(!closed, "HOST_NOT_OWNED");
    const named = lstatSync(path);
    check(named.ino === identity.ino && named.dev === identity.dev && lockRecord(path).nonce === value.nonce, "HOST_NOT_OWNED");
  };
  return Object.freeze({
    assertOwned, directory,
    release() { if (closed) return; assertOwned(); unlinkSync(path); syncDirectory(directory); closed = true; },
  });
}

/** Explicit operator action: remove only a same-host lease whose PID provably no longer exists. */
export function recoverDeadHost(storage: string) {
  const directory = privateDirectory(storage), path = join(directory, LOCK_FILE), value = lockRecord(path), identity = lstatSync(path);
  check(value.host === hostname(), "HOST_RECOVERY_UNVERIFIED");
  let absent = false;
  try { process.kill(value.pid, 0); } catch (error) { check(codeOf(error) === "ESRCH", "HOST_RECOVERY_UNVERIFIED"); absent = true; }
  check(absent, "HOST_STILL_RUNNING");
  const current = lstatSync(path);
  check(current.ino === identity.ino && current.dev === identity.dev && lockRecord(path).nonce === value.nonce, "HOST_RECOVERY_UNVERIFIED");
  unlinkSync(path);
  syncDirectory(directory);
  return { status: "DEAD_HOST_LEASE_REMOVED" as const, historyChanged: false as const, authorityChanged: false as const };
}

function recordNames(storage: string): string[] {
  const names = readdirSync(storage);
  check(names.length <= RECORD_ENTRIES, "RECORD_CAPACITY");
  for (const n of names) check(n.length <= 200 && !n.includes("/") && !n.startsWith("."), "RECORD_NAME_INVALID");
  // packed/ is read only through the record lookup's one loader (spec r3 §15.3, AT-061), never as record files.
  return names.filter((n) => n !== LOCK_FILE && n !== BARRIER_FOLDER && n !== PACKED).sort();
}
/**
 * B2-PACKING-04 §7.1: barrier chains started after B2 live in barriers/<stem>/barrier-<n>.json. Every entry there must
 * have that shape and be a private directory or file; anything else refuses. Returns "barriers/<stem>/<name>" paths.
 */
const BARRIER_FOLDER = "barriers";
function barrierFiles(storage: string): string[] {
  const parent = join(storage, BARRIER_FOLDER);
  try { lstatSync(parent); } catch (error) { if (codeOf(error) === "ENOENT") return []; throw error; }
  privateDirectory(parent);
  const paths: string[] = [];
  for (const operation of readdirSync(parent).sort()) {
    check(/^[0-9a-f]{64}$/.test(operation), "RECORD_NAME_INVALID");
    const folder = privateDirectory(join(parent, operation)), entries = readdirSync(folder).sort();
    check(entries.length <= 1024, "RECORD_CAPACITY");
    for (const name of entries) {
      check(/^barrier-(0|[1-9][0-9]*)\.json$/.test(name), "RECORD_NAME_INVALID");
      paths.push(`${BARRIER_FOLDER}/${operation}/${name}`);
    }
  }
  return paths;
}
function historyState(historyFile: string): { state: ReplayState; verification: ReturnType<HistoryStore["verify"]>; remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" } {
  const { store, state, remoteWitnessCheck } = readCaseHistory(historyFile);
  return { state, verification: store.verify(), remoteWitnessCheck };
}

export type CaseLocation = Readonly<{ historyFile: string; storage: string }>;
export type CaseDiagnostic = Readonly<{
  profile: string; format: string; eventCount: number; maxEvents: number | null; mode: CapacityReport["mode"]; canDeclareJob: boolean; declaredJobs: number;
  remainingCoreEvents: number | null; capacity: CapacityReport; observedHeadHash: string; chain: string; pinnedHeadStatus: string; rollback: boolean;
  recordFiles: number; recordBytes: number; stoppingFiles: number; stoppingNotice?: string; leasePresent: boolean; warnings: readonly string[]; limits: Readonly<{ recordEntries: number; recordBytes: number; historyBytes: number }>;
  /** Spec r3 §15.3 (stage 1 part): final indexes and packed calls in packed/, and the history's admissions that bound them. */
  packed: Readonly<{ indexes: number; operations: number; admissions: number }>;
  /** docs/API.md §2, SPEC §13.3: attempt duties by their current view (`OPEN`, `COMPLETED_UNDER_POLICY`, `NEEDS_REVIEW`, `CONTESTED`, …; `NO_POLICY` without one). Counts only. */
  duties: Readonly<{ total: number; withPolicy: number; outstanding: number; byView: Readonly<Record<string, number>> }>;
  pointInTimeOnly: true; restoreAuthorization: false;
}>;
/** Counts of the case's attempt duties by their duty view (no ids, no content). */
function dutySummary(state: ReplayState): CaseDiagnostic["duties"] {
  const byView: Record<string, number> = {};
  let withPolicy = 0, outstanding = 0;
  for (const dutyId of state.attemptDuties.keys()) {
    const view = inspectDutyPolicyState(state, dutyId);
    const key = view === null ? "NO_POLICY" : String(view.dutyDisposition);
    byView[key] = (byView[key] ?? 0) + 1;
    if (view !== null) withPolicy += 1;
    if (view === null ? String(state.attemptDuties.get(dutyId)!.record.status) === "OPEN" : view.outstanding) outstanding += 1;
  }
  return Object.freeze({ total: state.attemptDuties.size, withPolicy, outstanding, byView: Object.freeze(byView) });
}
/** Counts only: no identities, arguments, reports, paths or credentials in the returned summary. */
export function inspectCase({ historyFile, storage }: CaseLocation): CaseDiagnostic {
  const directory = privateDirectory(storage);
  const { state, verification, remoteWitnessCheck } = historyState(historyFile), names = [...recordNames(directory), ...barrierFiles(directory)];
  let recordBytes = 0, counted = 0;
  for (const name of names) {
    let s;
    // §15.3: a name gone between the listing and its stat (a gateway packing or clearing at that moment) is skipped.
    try { s = lstatSync(join(directory, name)); } catch (error) { if (codeOf(error) === "ENOENT") continue; throw error; }
    check(s.isFile() && !s.isSymbolicLink() && s.nlink === 1 && isPrivateMode(s.mode) && s.size <= RECORD_LIMIT, "PRIVATE_FILE_INVALID");
    recordBytes += s.size;
    counted += 1;
  }
  const admissions = state.intentAdmissions.size, lookup = openRecordLookup({ storage: directory, historyId: state.eventHistoryHashes[0] as ContentHash, lease: false, allowance: () => admissions, state: () => state });
  let packed;
  try { packed = Object.freeze({ ...lookup.counts(), admissions }); } finally { lookup.release(); }
  // This counts local filenames, not validated history or provider evidence.
  const stoppingFiles = names.filter((name) => /^[0-9a-f]{64}\.stopping\.json$/.test(name)).length;
  const capacity = capacityOf(state), rollback = verification.pinnedHeadStatus === "ROLLBACK";
  return Object.freeze({
    profile: capacity.profile, format: state.format, eventCount: capacity.eventCount, maxEvents: capacity.maxEvents, mode: capacity.mode, canDeclareJob: capacity.canDeclareJob,
    declaredJobs: capacity.declaredJobs, remainingCoreEvents: capacity.remainingPhysicalEvents, capacity, observedHeadHash: state.head.hash,
    chain: verification.chain, pinnedHeadStatus: verification.pinnedHeadStatus, rollback,
    recordFiles: counted, recordBytes, stoppingFiles, packed, leasePresent: existsSync(join(directory, LOCK_FILE)),
    warnings: [...(capacity.mode === "CONTROL_ONLY" ? ["CAPACITY_CONTROL_ONLY"] : []), ...(rollback ? ["ROLLBACK_DETECTED"] : []), ...(remoteWitnessCheck === "SKIPPED" ? ["REMOTE_WITNESS_NOT_CHECKED"] : []), ...(stoppingFiles > 0 ? ["LOCAL_STOPPING_FILES_PRESENT"] : [])],
    ...(stoppingFiles > 0 ? { stoppingNotice: "Local stop files need owner review; an external outcome is not established. Run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id> for the affected operation." } : {}),
    limits: { recordEntries: RECORD_ENTRIES, recordBytes: RECORD_LIMIT, historyBytes: historyLimit(state.format) },
    duties: dutySummary(state), pointInTimeOnly: true, restoreAuthorization: false,
  });
}

/** Top-level files a snapshot may hold besides `records/` and `snapshot.json`. */
const SNAPSHOT_TOP_FILES: Readonly<Record<string, number>> = {
  "history.jsonl": MAX_HISTORY_BYTES, "history.jsonl.head": PIN_LIMIT, "history.jsonl.anchors": ANCHORS_LIMIT, "history.jsonl.witness.json": WITNESS_STATE_LIMIT,
  "gateway.json": CONFIG_LIMIT,
};
const snapshotLimit = (path: string): number => SNAPSHOT_TOP_FILES[path] ?? RECORD_LIMIT;
/**
 * Offline private copy of a case, snapshot /2 (B2-PACKING-06 §7.2; spec r3 §15.4; SNAPSHOT2-CHOICES-02 to -05): the history,
 * its pinned head (`<history>.head`), local anchor log (`<history>.anchors`) and remote witness side file
 * (`<history>.witness.json`, its registration tokens removed) when present, the gateway configuration file when `configFile`
 * is given, and the record directory's whole tree under records/ (live orphans included, packed/ through the one loader).
 * Key files and witness tokens are never copied. The caller must stop every history writer, including owner administration.
 * Every refusal comes from the pre-pass, before the target exists.
 */
export function snapshotCase({ historyFile, storage, directory, configFile }: CaseLocation & Readonly<{ directory: string; configFile?: string }>) {
  const source = privateDirectory(storage), target = resolve(directory);
  explained("the snapshot's parent directory:", () => privateDirectory(dirname(target)));
  // path.relative, not a "/" prefix: Windows separates with "\\" and compares names without case.
  const within = relative(source, target);
  check(within !== "" && (within === ".." || within.startsWith(`..${sep}`) || isAbsolute(within)), "SNAPSHOT_TARGET_INVALID", "the snapshot directory must not be inside the case's storage directory");
  check(!existsSync(target), "SNAPSHOT_TARGET_INVALID", `${target} already exists; a snapshot is written to a new directory`);
  // 05 D3 step 1: the ancestry of every root used (the target's parent, the history's, gateway.json's; the storage's in the plan).
  const ancestries = [holdAncestry(target), holdAncestry(historyFile), ...(configFile === undefined ? [] : [holdAncestry(configFile)])];
  const lease = acquireHostLease(source);
  let plan: SnapshotPlan | undefined, historyHeld: OpenedFile | undefined, targetHeld: HeldDirectory | undefined, recordsHeld: HeldDirectory | undefined;
  const parentHeld = (chain: readonly HeldDirectory[]): HeldDirectory => chain[chain.length - 1]!;
  try {
    // 04aa0cb+1 (Astra-Review IMPL-02): the history, its companions and gateway.json are read through their held directories,
    // and the target is created relative to its held parent. The history is opened and bound to its name before the replay
    // (which Core opens by that name); the copy streams from the held descriptor (bounded memory, B3-S8-MEM-01 item 2), and
    // confirmFile binds the descriptor to the name again after the copy, so a file replaced or changed in place between the
    // open and the end of the copy is WALK_CHANGED. A swap restored in between is the residual CHOICES-05 accepts; verify then
    // replays the copied bytes themselves and refuses SNAPSHOT_MISMATCH unless their head is the manifest's.
    const historyParent = parentHeld(ancestries[1]!), historyName = basename(historyFile);
    historyHeld = openChildFile(historyParent, historyName, MAX_HISTORY_BYTES);
    // 69e3565+1 (Astra-Sec 170951Z): the replay and the companion membership go through the held history parent too, so the
    // plan and the copy see one view of the history directory.
    const { store, state, remoteWitnessCheck } = readCaseHistory(join(heldPath(historyParent), historyName)), limit = historyLimit(store.format), head = state.head;
    check(historyHeld.size <= limit, "PRIVATE_FILE_TOO_LARGE", `the history is ${historyHeld.size} bytes; its format's limit is ${limit}`);
    // Presence is probed by name; every byte is then read through the held directory.
    const present = new Set([...children(historyParent)].filter((c) => c.kind === "file").map((c) => c.name));
    const companions = HISTORY_COMPANIONS.flatMap((suffix) => (present.has(historyName + suffix) ? [suffix] : []));
    const companionBytes = companions.map((suffix) => readHeldFile(historyParent, historyName + suffix, companionLimit(suffix)));
    const config = configFile === undefined ? undefined : readHeldFile(parentHeld(ancestries[2]!), basename(configFile), CONFIG_LIMIT);
    // 04 D4: the slot only from a gateway.json whose storage binding is valid at this head; never from the manifest.
    const slot = config === undefined ? boundSlot(undefined, state) : slotFromConfigBytes(config, state, () => new GatewayError("INVALID_INPUT", false, "gateway.json does not parse as a gateway configuration"));
    plan = planSnapshot(source, state, slot, 1 + companions.length + (config === undefined ? 0 : 1));
    afterPlan(target); // a test's hook between the plan and the copy (published: inert)
    targetHeld = createChildDirectory(parentHeld(ancestries[0]!), basename(target));
    recordsHeld = createChildDirectory(targetHeld, "records");
    const into = targetHeld;
    const manifest = openManifest(into, { head, admissions: plan.admissions, allowance: plan.allowance, bound: plan.bound, slot: plan.slot });
    const put = (name: string, bytes: Uint8Array): void => {
      const fd = createChildFile(into, name);
      try { writeAllHeld(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
      manifest.file(name, bytes.length, digest(bytes));
    };
    const h = copyHeld(historyHeld, into, "history.jsonl");
    manifest.file("history.jsonl", h.bytes, h.sha256);
    companions.forEach((suffix, i) => put("history.jsonl" + suffix, suffix === ".witness.json" ? withoutTokens(companionBytes[i]!) : companionBytes[i]!));
    if (config !== undefined) put("gateway.json", config);
    copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned());
    companions.forEach((suffix, i) => check(digest(readHeldFile(historyParent, historyName + suffix, companionLimit(suffix))) === digest(companionBytes[i]!), "HISTORY_CHANGED_DURING_SNAPSHOT"));
    const entries = manifest.finish();
    syncHeld(recordsHeld);
    syncHeld(targetHeld);
    return {
      status: "PRIVATE_SNAPSHOT_CREATED" as const, format: 2 as const, files: entries, walk: walkMode(), pinnedHead: companions.includes(".head"), anchors: companions.includes(".anchors"),
      witnessState: companions.includes(".witness.json"), configuration: config !== undefined, packedFiles: plan.packed.length, liveOrphans: plan.census.orphans,
      keysIncluded: false as const, restoreAuthorized: false as const,
      // An offline copy: the remote witnesses are not asked ("SKIPPED": the policy has requireOnOpen and the gate was not
      // waited for), so the snapshot proves integrity of what was copied, never that it is the witnessed latest.
      remoteWitnessCheck, currentnessEstablished: false as const,
    };
  } finally {
    // The target and records directories are closed by descriptor only (their chains are the held ancestry, closed below).
    for (const d of [recordsHeld, targetHeld]) if (d !== undefined) { try { closeSync(d.fd); } catch { /* closed */ } }
    if (historyHeld !== undefined) { try { closeSync(historyHeld.fd); } catch { /* closed */ } }
    if (plan !== undefined) releasePlan(plan);
    for (const chain of ancestries) for (const d of chain) closeHeld(d);
    lease.release();
  }
}
/** Verify a private snapshot: /2 (snapshot.jsonl) or /1 (snapshot.json). Offline: currentness is never established. */
export function verifySnapshot(directory: string) {
  let v2 = false;
  try { lstatSync(join(directory, SNAPSHOT2_MANIFEST)); v2 = true; } catch (error) { if (codeOf(error) !== "ENOENT") throw error; }
  return v2 ? verifySnapshotV2(directory) : verifySnapshotV1(directory);
}
function verifySnapshotV2(directory: string) {
  const root = openSnapshotRoot(directory);
  let v: ReturnType<typeof verifyManifest2> | undefined;
  try {
    v = verifyManifest2(root, SNAPSHOT_TOP_FILES);
    const h = v.header, expectedHistory = v.expected.get("history.jsonl");
    check(expectedHistory !== undefined, "SNAPSHOT_INVALID", "the snapshot has no history.jsonl");
    // Astra-Sec 143004Z control point: between the manifest pass and the semantic pass (published: inert).
    betweenPasses(directory);
    // 04aa0cb+1 (IMPL-01): the semantic pass reads exactly the bytes the manifest pass hashed, through the held tree. The history
    // is held, its bytes checked against its manifest line (streamed), replayed through the held root, and confirmed after.
    // e2a26df+1 (Astra-Sec 161453Z finding 1): Core reads the pin (.head) and the anchor log (.anchors) by name, beside the
    // history. Before Core opens the store, the history.jsonl family in the held root must be exactly the manifest's, and
    // each listed companion is held open and checked against its manifest line; after Core has judged (state() and verify()),
    // each held file is confirmed again (descriptor and name still the same file, unchanged) and the family is listed again.
    // So the pin and anchor bytes Core judged are the listed bytes, up to the swap-and-restore residual CHOICES-05 accepts.
    const companions = HISTORY_COMPANIONS.filter((suffix) => v!.expected.has(`history.jsonl${suffix}`));
    const family = (): string => [...children(root)].map((c) => c.name).filter((n) => n.startsWith("history.jsonl.")).sort().join("|");
    const listedFamily = companions.map((suffix) => `history.jsonl${suffix}`).sort().join("|");
    check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files are not the ones the manifest lists", "COMPANION_SET_MISMATCH");
    const history = openChildFile(root, "history.jsonl", MAX_HISTORY_BYTES), held: OpenedFile[] = [];
    let store: HistoryStore, state: ReplayState, pinnedHeadStatus: ReturnType<HistoryStore["verify"]>["pinnedHeadStatus"];
    try {
      const got = streamHeldFile(history, () => {});
      check(got.bytes === expectedHistory!.bytes && got.sha256 === expectedHistory!.sha256, "SNAPSHOT_MISMATCH", "history.jsonl does not match its manifest line");
      for (const suffix of companions) {
        const name = `history.jsonl${suffix}`, file = openChildFile(root, name, companionLimit(suffix));
        held.push(file);
        const bytes = streamHeldFile(file, () => {}), want = v.expected.get(name)!;
        check(bytes.bytes === want.bytes && bytes.sha256 === want.sha256, "SNAPSHOT_MISMATCH", `${name} does not match its manifest line`);
      }
      // Offline: the remote witnesses are not asked, so the copied side file's policy (requireOnOpen) must not gate the read.
      store = openHistoryStore(join(heldPath(root), "history.jsonl"), { witness: false });
      state = store.state();
      pinnedHeadStatus = store.verify().pinnedHeadStatus;
      confirmFile(history);
      for (const file of held) confirmFile(file);
      check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files changed while Core judged them", "COMPANION_SET_MISMATCH");
    } finally { closeSync(history.fd); for (const file of held) { try { closeSync(file.fd); } catch { /* closed */ } } }
    check(state.head.hash === h.head.hash && state.head.position === h.head.position && state.head.canonicalTime === h.head.canonicalTime, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
    check(state.intentAdmissions.size === h.admissions, "SNAPSHOT_INVALID", "the manifest's admissions are not the history's", "HEADER_INVALID");
    const slot = snapshotSlot(root, v.expected, state);
    check(h.slot === slot, "SNAPSHOT_INVALID", "the manifest's slot is not the one the snapshot's gateway.json binds at its head", "SLOT_MISMATCH");
    const packed = verifyPacked2(v.directories.has("records/packed") ? v.dirAt("records/packed") : undefined, v.expected, state, slot);
    check(h.allowance === packed.allowance && h.bound === snapshotBound(h.admissions, packed.allowance), "SNAPSHOT_INVALID", "the manifest's allowance or bound is not the one this history and its packed records give", "HEADER_INVALID");
    check(v.entries + 1 <= h.bound, "SNAPSHOT_INVALID", `lists ${v.entries} entries; the bound is ${h.bound}`, "BOUND_EXCEEDED");
    return {
      status: "PRIVATE_SNAPSHOT_VERIFIED" as const, format: 2 as const, files: v.entries, walk: walkMode(), eventCount: state.events.length, pinnedHeadStatus,
      anchors: v.files.has("history.jsonl.anchors"), witnessState: v.files.has("history.jsonl.witness.json"), configuration: v.files.has("gateway.json"),
      packedIndexes: packed.indexes, packedOperations: packed.operations, currentnessEstablished: false as const, restoreAuthorized: false as const,
    };
  } finally {
    v?.release();
    closeHeld(root);
  }
}
function verifySnapshotV1(directory: string) {
  const root = privateDirectory(directory), recordDirectory = privateDirectory(join(root, "records"));
  const manifest = exact(readPrivate(join(root, "snapshot.json")), ["version", "head", "files", "restoreAuthorized"]);
  const topFiles = Object.keys(SNAPSHOT_TOP_FILES);
  check(manifest.version === "irontrellis-private-snapshot/1" && manifest.restoreAuthorized === false && Array.isArray(manifest.files) && manifest.files.length <= RECORD_ENTRIES + topFiles.length, "SNAPSHOT_INVALID");
  const seen = new Set<string>();
  for (const raw of manifest.files as unknown[]) {
    const row = exact(raw, ["path", "bytes", "sha256"]) as Readonly<{ path: string; bytes: number; sha256: string }>;
    check(topFiles.includes(row.path) || /^records\/[A-Za-z0-9:_.-]+$/.test(row.path), "SNAPSHOT_INVALID", `lists an unexpected file "${String(row.path).slice(0, 64)}"`);
    check(!seen.has(row.path), "SNAPSHOT_INVALID", "lists a file twice");
    seen.add(row.path);
    const bytes = privateFileBytes(join(root, row.path), snapshotLimit(row.path));
    check(bytes.length === row.bytes && digest(bytes) === row.sha256, "SNAPSHOT_MISMATCH", `${row.path} does not match its checksum`);
  }
  const expectedRoot = ["records", "snapshot.json", ...[...seen].filter((p) => !p.startsWith("records/"))].sort().join("|");
  check(seen.has("history.jsonl") && readdirSync(root).sort().join("|") === expectedRoot, "SNAPSHOT_INVALID", "the snapshot directory holds files its manifest does not list");
  check(readdirSync(recordDirectory).every((n) => n !== LOCK_FILE && seen.has("records/" + n)), "SNAPSHOT_INVALID", "records/ holds files the manifest does not list");
  // Offline: the remote witnesses are not asked (currentness is not established here), so the copied side file's policy
  // (requireOnOpen) must not gate the read either.
  const store = openHistoryStore(join(root, "history.jsonl"), { witness: false }), state = store.state();
  check(state.head.hash === (manifest.head as HistoryHead).hash, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
  return {
    status: "PRIVATE_SNAPSHOT_VERIFIED" as const, files: seen.size, eventCount: state.events.length, pinnedHeadStatus: store.verify().pinnedHeadStatus,
    anchors: seen.has("history.jsonl.anchors"), witnessState: seen.has("history.jsonl.witness.json"), configuration: seen.has("gateway.json"), currentnessEstablished: false as const, restoreAuthorized: false as const,
  };
}

export type RevocationRequest = Readonly<{
  historyFile: string; authority: string;
  /** Owner profile; derived from the history when absent (genesis domain, PRINCIPAL_CREATED, the recorded controller). */
  domain?: AuthorizationDomain; owner?: string; controller?: string;
  now?: () => number;
}>;
export type RevocationResult = Readonly<{
  status: "AUTHORITY_REVOKED" | "ALREADY_REVOKED"; authorityId: string; eventId?: string; head: HistoryHead; historyChanged: boolean; authorityChanged: boolean;
  /** Whether a grant of this id still decides any current permission: never, once revoked. */
  followsRestart: false;
}>;
/** Revoke one recorded authority (grant, delegation or prohibition) as the owner. Control writes are always admitted, whatever the capacity. */
export async function revokeAuthority(request: RevocationRequest): Promise<RevocationResult> {
  const r = exact(request, ["historyFile", "authority"], ["domain", "owner", "controller", "now"]) as RevocationRequest;
  check(typeof r.historyFile === "string" && typeof r.authority === "string" && r.authority.length > 0);
  const reader = openHistoryStore(r.historyFile);
  // A witness policy with requireOnOpen: the history is confirmed with the remote witnesses before it is read (the owner write asks them anyway).
  if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
  const state = reader.state();
  const principal = state.events[1];
  check(principal?.type === "PRINCIPAL_CREATED", "PROFILE_MISMATCH");
  const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
  const owner = openLocalOwner({
    historyFile: r.historyFile, domain: r.domain ?? state.genesis.domain, owner: r.owner ?? (principal.data.principalId as string),
    controller: r.controller ?? (typeof recordedController === "string" ? recordedController : (principal.data.principalId as string)), now: r.now ?? Date.now,
    // The file's own format is named (the core opens older formats read only without it, SPEC §16.1).
    format: state.format,
  });
  const authority = state.authorities.get(r.authority);
  check(authority !== undefined, "UNKNOWN_AUTHORITY");
  if (authority.revocationEventId !== undefined) {
    return Object.freeze({ status: "ALREADY_REVOKED", authorityId: r.authority, eventId: authority.revocationEventId, head: state.head, historyChanged: false, authorityChanged: false, followsRestart: false });
  }
  const written = await owner.revoke(r.authority);
  // The revocation is durable once revoke() returns. A short-lived operator process then settles what the write still owes,
  // as the irontrellis CLI's write() does: flush() reports the pin attestation of an asynchronous signer (ssh-agent, a
  // command, a KMS) and submits the head statement to the remote witnesses (best effort; rollback or split-view evidence is an
  // error). A failed attestation (SIGNER_FAILED, KEY_UNAVAILABLE) leaves the revocation in the unattested tail, where a copy
  // cut back to the last attested head still verifies (SECURITY.md §3), so the operator is told WRITTEN_UNATTESTED
  // (irontrellis-mcp-ops exits 4, the CLI's code), never AUTHORITY_REVOKED (KNOWN-ISSUES 94).
  try { await owner.flush(); } catch (error) {
    const code = codeOf(error);
    if (code === "SIGNER_FAILED" || code === "KEY_UNAVAILABLE") {
      throw new GatewayError("WRITTEN_UNATTESTED", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}), but its pin attestation failed (${code}${error instanceof Error && error.message !== code ? `: ${error.message}` : ""}); the pin keeps its earlier head until \`irontrellis repin\` succeeds`);
    }
    if (code === "ROLLBACK_DETECTED" || code === "WITNESS_SPLIT_VIEW") throw error;
  }
  return Object.freeze({ status: "AUTHORITY_REVOKED", authorityId: r.authority, eventId: written.eventId, head: written.head, historyChanged: true, authorityChanged: true, followsRestart: false });
}

/**
 * Owner action after setting up or restoring the configured attempt directory (version set 2.4, design 02 §2.5).
 * 1. The storage id and slot are made durable in gateway.json first, if absent (acceptance condition 1).
 * 2. With no flag and a generation already recorded for the configured id: republish exactly that generation's pair
 *    from the history, under the writer lock, with no new event (the fix for GENERATION_UNPUBLISHED and a torn pair).
 * 3. Otherwise (the first recovery, or `--new`): sign STORAGE_GENERATION_ADVANCED outside the lock; under the lock with
 *    no await, revalidate the head, check the configuration and publication environment, append, and publish the pair.
 *    A publication failure after the append is COMMITTED with GENERATION_UNPUBLISHED, never a clean refusal.
 * `rebind` (owner choice) moves the slot from its active id to the configured one; that old id never returns.
 */
export async function recoverAttemptStorage(configFile: string, options: Readonly<{ new?: boolean; rebind?: boolean }> = {}) {
  const flags = exact(options, [], ["new", "rebind"]) as Readonly<{ new?: boolean; rebind?: boolean }>;
  check((flags.new === undefined || typeof flags.new === "boolean") && (flags.rebind === undefined || typeof flags.rebind === "boolean"));
  const first = readGatewayConfig(configFile);
  check(typeof first.storage === "string" && typeof first.historyId === "string", "PROFILE_MISMATCH");
  // Astra-Sec 20261110T061611Z: the host lease first, before the history is read or gateway.json is touched, so two
  // recoveries never decide from the same state; everything below, including the no-flag / --new decision, runs under it.
  const storage = privateDirectory(first.storage), lease = acquireHostLease(storage);
  try {
    const reader = openCaseHistory(first.historyFile);
    try {
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    lease.assertOwned();
    // Identity and version set before anything is written: a refused recovery leaves gateway.json as it was.
    const checked = reader.state(), principal = checked.events[1];
    check(principal?.type === "PRINCIPAL_CREATED" && checked.eventHistoryHashes[0] === first.historyId && same(checked.genesis.domain, first.domain), "PROFILE_MISMATCH");
    requireVersionSet(checked);
    const binding = ensureStorageBinding(configFile), storageId = binding.id!;
    const config = readGatewayConfig(configFile), historyId = config.historyId!;
    check(config.historyFile === first.historyFile && config.storage === first.storage && historyId === first.historyId, "PROFILE_MISMATCH", "gateway.json changed its history or storage during the recovery");
    // The state the decision rests on, read under the lease after the binding is durable.
    const state = reader.state();
    const latest = state.storageGenerations.get(storageId) as Readonly<{ slot: string; generationId: string; eventPosition: number; recoveryHeadPosition: number; retired: boolean }> | undefined;
    const active = (state.storageSlots.get(binding.slot) as Readonly<{ storageId: string }> | undefined)?.storageId;
    const decidedHead = state.head;
    { const seam = ownSeam(RECOVER_STORAGE, "afterRead"); if (seam !== undefined) await seam(); }
    lease.assertOwned();
      if (latest !== undefined && flags.new !== true) {
        check(flags.rebind !== true, "INVALID_INPUT", "--rebind records a new generation: use it with --new");
        return reader.withExclusiveWriter(() => {
          lease.assertOwned();
          const now = reader.state(), record = now.storageGenerations.get(storageId) as typeof latest;
          check(record !== undefined && record.slot === binding.slot && !record.retired &&
            (now.storageSlots.get(binding.slot) as Readonly<{ storageId: string }> | undefined)?.storageId === storageId,
          "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
          // Republish only a generation that was never published (GENERATION_UNPUBLISHED). Lost or replaced storage after
          // publication (GENERATION_MISMATCH) needs a new boundary: `--new`, so earlier admissions stay unknown.
          let current: ReturnType<typeof requireStorageGeneration> | undefined;
          try { current = requireStorageGeneration(config.historyFile, storage, binding, now); }
          catch (error) { if ((error as GatewayError | null)?.reason !== "GENERATION_UNPUBLISHED") throw error; }
          if (current !== undefined) {
            return Object.freeze({ status: "STORAGE_CURRENT", storageId, generationId: current.generationId, eventPosition: current.eventPosition,
              recoveryHeadPosition: current.recoveryHeadPosition, historyChanged: false, notice: "The attempt directory already shows the generation the history records; nothing was written." });
          }
          publishStorageGeneration(config.historyFile, storage, historyId, { storageId, slot: binding.slot, generationId: record.generationId, eventPosition: record.eventPosition });
          const generation = requireStorageGeneration(config.historyFile, storage, binding, now);
          return Object.freeze({ status: "STORAGE_REPUBLISHED", storageId, generationId: generation.generationId, eventPosition: generation.eventPosition,
            recoveryHeadPosition: generation.recoveryHeadPosition, historyChanged: false,
            notice: "The attempt directory again shows the generation the history records; no event was written." });
        });
      }
      // A slot bound to another id moves only by an explicit owner rebind; an id the slot has left never comes back.
      if (active !== undefined && active !== storageId) check(flags.rebind === true, "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
      else check(flags.rebind !== true, "INVALID_INPUT", "--rebind needs the slot to be bound to another storage id");
      const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
      const owner = openLocalOwner({ historyFile: config.historyFile, domain: state.genesis.domain, owner: principal.data.principalId as string,
        controller: typeof recordedController === "string" ? recordedController : principal.data.principalId as string, now: Date.now, format: state.format });
      try {
        const generationId = `0x${randomBytes(32).toString("hex")}`;
        let preconditionFailure: GatewayError | undefined;
        const written = await owner.advanceStorageGeneration({ slot: binding.slot, storageId, generationId, reason: "storage-recovery",
          ...(active !== undefined && active !== storageId ? { rebind: { previousStorageId: active } } : {}) }, {
          expectedHead: decidedHead,
          lockedPrecondition() {
            try {
              lease.assertOwned();
              const now = readGatewayConfig(configFile);
              check(now.storageId === storageId && (now.storageSlot ?? "attempts") === binding.slot && now.historyId === historyId,
                "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
              assertStoragePublicationEnvironment(config.historyFile);
            } catch (error) {
              // The owner wraps host refusals; retain our own precise pre-append cause for the operator.
              if (error instanceof GatewayError) preconditionFailure = error;
              throw error;
            }
          },
          lockedAfterAppend(head) {
            publishStorageGeneration(config.historyFile, storage, historyId, { storageId, slot: binding.slot, generationId, eventPosition: head.position });
          },
        }).catch((error: unknown) => { throw preconditionFailure ?? error; });
        const findings = { ...(written.attestation === undefined ? {} : { attestation: written.attestation }), ...(written.witness === undefined ? {} : { witness: written.witness }),
          ...(written.checkpoint === undefined ? {} : { checkpoint: written.checkpoint }) };
        if (written.afterAppend !== undefined) {
          return Object.freeze({ status: "COMMITTED", reason: "GENERATION_UNPUBLISHED", committed: true, eventId: written.eventId, storageId, generationId,
            eventPosition: written.head.position, notice: STORAGE_REMEDIES.GENERATION_UNPUBLISHED, ...findings });
        }
        return Object.freeze({ status: "STORAGE_RECOVERED", eventId: written.eventId, storageId, generationId, eventPosition: written.head.position,
          recoveryHeadPosition: written.head.position - 1, historyChanged: true, ...findings,
          notice: "Previously admitted operations have unknown outcomes and require reconciliation; they will not be dispatched again." });
      } finally { owner.close(); }
    } finally { reader.close(); }
  } finally { lease.release(); }
}

/**
 * B2 packing, step 3 (B2-PACKING-06 §4; Astra-Sec 20261110T180224Z boundary, ruling 20261110T205237Z (b)): pack the
 * finished operations of this gateway's attempt directory into segments. Non-destructive: no original file is unlinked
 * and no committed pair is removed (deletion is B3's). Under the host lease first (serial with gateway runs and
 * recover-storage), then the case history's exclusive writer lock, with no await inside it. The storage check comes first
 * (STORAGE_UNAVAILABLE before any operation is looked at), and the history id is the one from that same verified replay.
 */
export async function packCase(configFile: string): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  const config = readGatewayConfig(configFile);
  check((config.mode ?? "exactly-once") === "exactly-once" && typeof config.storage === "string" && typeof config.historyId === "string", "PROFILE_MISMATCH");
  const lease = acquireHostLease(privateDirectory(config.storage!));
  try { return await packCaseWithLease(configFile, lease); } finally { lease.release(); }
}
/**
 * `pack` under a host lease the caller already holds: the gateway's pack at close (B2-PACKING-06 §5, "it also runs at gateway
 * close, under the gateway's lease"; B3 §15.5). The caller releases the lease; the same checks and units as `pack`.
 */
export async function packCaseWithLease(configFile: string, lease: HostLease): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  const { config, storage } = packTarget(configFile, lease);
  {
    const reader = openCaseHistory(config.historyFile);
    try {
      if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
      lease.assertOwned();
      // Standalone pack opens the history its one captured config names; the store's own canonical path is the binding.
      return reader.withExclusiveWriter(() => packChecked(config, storage, lease, reader.state(), undefined, reader.path));
    } finally { reader.close(); }
  }
}
/** The gateway.json and the record directory a pack under `lease` may touch (the same checks for both entry points). */
function packTarget(configFile: string, lease: HostLease): { config: ReturnType<typeof readGatewayConfig>; storage: string } {
  const config = readGatewayConfig(configFile);
  check((config.mode ?? "exactly-once") === "exactly-once" && typeof config.storage === "string" && typeof config.historyId === "string", "PROFILE_MISMATCH");
  const storage = privateDirectory(config.storage!);
  // H2-STAGE1-02: the borrowed lease covers exactly one record directory. A gateway.json that now names another one (it was
  // edited while the gateway ran) is refused here: that directory's own lease is not held, so nothing there is touched.
  check(storage === lease.directory, "HOST_NOT_OWNED", `gateway.json now names the storage directory ${storage}; the lease held covers ${lease.directory}. Nothing was packed.`);
  lease.assertOwned();
  return { config, storage };
}
/**
 * PCQ-88E-04 (Astra-Review 222050Z, Astra-Sec 221826Z): the state lent to a pack belongs to the open store whose canonical
 * path is `historyPath` (captured by that store when it opened). The freshly read gateway.json must still name that same
 * history: canonicalised once by Core's rule, an alias of the same file passes; another file refuses, whatever its bytes,
 * history id, domain, binding or anchors. Checked before any proof, recovery, namespace work or publication. The message names
 * no path. Everything after this uses `historyPath`, never the raw configured path.
 */
function bindOwnedHistory(config: ReturnType<typeof readGatewayConfig>, historyPath: string): void {
  check(canonicalPath(config.historyFile) === historyPath, "PROFILE_MISMATCH", "gateway.json now names a different history from the one this gateway has open. Nothing was packed.");
}
/** The pack units on a state read under the history's exclusive writer (the caller holds it): identity, version set, storage
 * generation, the barrier index, then packStorage. `deadline` (performance.now() ms) only for the gateway's pack at close. */
function packChecked(config: ReturnType<typeof readGatewayConfig>, storage: string, lease: HostLease, state: ReplayState, budget: Readonly<{ deadline: number; budgetMs: number }> | undefined, historyPath: string): PackReport & Readonly<{ historyChanged: false }> {
  if (budget === undefined) return packUnitsChecked(config, storage, lease, state, undefined, historyPath);
  // PCQ-200-01 structural (Coordinator 111359Z / 121321Z): the close budget is active for every unit from here on; each
  // scale-dependent unit checks it at its own entry (close-budget.ts). A stop before packStorage's own units (the storage
  // generation proof, the barrier index) defers before recovery: nothing is selected, published or converted.
  return withCloseBudget(budget.deadline, () => {
    try { return packUnitsChecked(config, storage, lease, state, budget, historyPath); } catch (error) {
      if (!(error instanceof CloseBudgetExpired)) throw error;
      return Object.freeze({ recovered: [], committed: [], ineligible: [], missingEvidence: [], originalsDeleted: 0 as const, historyChanged: false as const,
        deferred: Object.freeze({ reason: "CLOSE_BUDGET" as const, stage: "BEFORE_RECOVERY" as const, budgetMs: budget.budgetMs, itemsKnown: false }) });
    }
  });
}
function packUnitsChecked(config: ReturnType<typeof readGatewayConfig>, storage: string, lease: HostLease, state: ReplayState, budget: Readonly<{ deadline: number; budgetMs: number }> | undefined, historyPath: string): PackReport & Readonly<{ historyChanged: false }> {
  lease.assertOwned();
  bindOwnedHistory(config, historyPath);
  const historyId = state.eventHistoryHashes[0] as ContentHash;
  check(historyId === config.historyId && same(state.genesis.domain, config.domain), "PROFILE_MISMATCH");
  requireVersionSet(state);
  const binding = storageBindingOf(config);
  requireStorageGeneration(historyPath, storage, binding, state, historyId);
  // One root listing for this run; legacy barrier chains move into their folders (2.4 is required above). Under the close
  // budget the helper checks the deadline at its own entry and between its passes (PCQ-200-01 structural).
  const release = openBarrierIndex(storage, { convert: true });
  try {
    const report = packStorage({ storage, state, historyId, slot: binding.slot, storageId: binding.id as ContentHash, assertLease: () => lease.assertOwned(), registry: lease, ...(budget === undefined ? {} : { deadline: budget.deadline, budgetMs: budget.budgetMs }) });
    return Object.freeze({ ...report, historyChanged: false as const });
  } finally { release(); }
}
/**
 * B3-E-03 ruling 3: at the gateway's open, prove its committed pairs once for its lease (writing nothing), on its own store's
 * writer-locked state, so its pack at close reuses them by exact file identity instead of decoding every segment again.
 */
export async function provePackedAtOpen(configFile: string, lease: HostLease, withPackState: (work: (state: ReplayState, historyPath: string) => Readonly<{ proven: number }>) => Promise<Readonly<{ proven: number }>>): Promise<Readonly<{ proven: number }>> {
  const { config, storage } = packTarget(configFile, lease);
  return withPackState((state, historyPath) => {
    lease.assertOwned();
    bindOwnedHistory(config, historyPath);
    const historyId = state.eventHistoryHashes[0] as ContentHash;
    check(historyId === config.historyId && same(state.genesis.domain, config.domain), "PROFILE_MISMATCH");
    requireVersionSet(state);
    const binding = storageBindingOf(config);
    requireStorageGeneration(historyPath, storage, binding, state, historyId);
    return provePackedPairs({ storage, state, historyId, slot: binding.slot, storageId: binding.id as ContentHash, assertLease: () => lease.assertOwned(), registry: lease });
  });
}
/** Pack at close's admission budget (B3-E-03 ruling 2): well below the pinned MCP client's 2 s SIGTERM, leaving room for the
 * gateway's own close, one publication unit that is already under way, and the lease release. */
export const PACK_AT_CLOSE_BUDGET_MS = 1200;
/**
 * The gateway's pack at close (B3-S1-PACKCLOSE-01, Astra-Review 131430Z rulings 1 and 2): the same pack units as `pack`, on
 * the gateway's OWN open store (`withPackState`: witness renewal first, then its exclusive writer with the state read under
 * it; no second replay of the history), under the gateway's lease, with a work-admission budget checked only at safe
 * boundaries. What the budget leaves is reported as deferred and waits for the next close or for `pack`, which has none.
 */
export async function packAtCloseWithLease(configFile: string, lease: HostLease, withPackState: (work: (state: ReplayState, historyPath: string) => PackReport & Readonly<{ historyChanged: false }>) => Promise<PackReport & Readonly<{ historyChanged: false }>>, budgetMs = PACK_AT_CLOSE_BUDGET_MS): Promise<PackReport & Readonly<{ historyChanged: false }>> {
  check(Number.isSafeInteger(budgetMs) && budgetMs >= 0, "INVALID_INPUT");
  const { config, storage } = packTarget(configFile, lease);
  // RULING B3-E-06 (Coordinator 131349Z): the budget clock starts at the entry of the host callback. Core's witness renewal,
  // lock wait, sync and validation before it are not budget units (Core is unchanged); the close start to lease release on
  // the 557 MiB fixture, with the full budget used, is measured under the client's 2 s SIGTERM.
  return withPackState((state, historyPath) => packChecked(config, storage, lease, state, { deadline: performance.now() + budgetMs, budgetMs }, historyPath));
}

/** Owner-only host action. The history lock also protects each local dispatch-start check. */
/**
 * The attempt-storage binding in reconcileFencedAdmission is checked at two sites before a recovery permit can be written
 * (and the storage's renewal temps swept): "early", before any lock or write, and "permit", under the history lock right
 * before the permit. A test may replace the check at one site, through the live `#test-seams` RECONCILE_STORAGE, to show
 * the other still refuses on its own. TEST-SEAMS-01: published, the seams are inert (frozen, empty) and nothing can replace it.
 */
const boundStorageGeneration = (site: "early" | "permit", historyFile: string, storage: string, binding: StorageBinding, state: ReplayState, historyId?: string) =>
  (ownSeam(RECONCILE_STORAGE, "storageGeneration") ?? ((_site, ...args) => requireStorageGeneration(...args)))(site, historyFile, storage, binding, state, historyId);

export async function reconcileFencedAdmission(request: Readonly<{ configFile: string; operationId: string }>) {
  const input = exact(request, ["configFile", "operationId"]) as Readonly<{ configFile: string; operationId: string }>;
  check(typeof input.configFile === "string" && typeof input.operationId === "string");
  const config = readGatewayConfig(input.configFile);
  check((config.mode ?? "exactly-once") === "exactly-once" && typeof config.storage === "string" &&
    typeof config.historyId === "string" && config.operations?.some((job) => operationIdentity(config.domain, job.businessKey) === input.operationId), "PROFILE_MISMATCH");
  const r = { historyFile: config.historyFile, storage: config.storage, operationId: input.operationId, binding: storageBindingOf(config) };
  privateDirectory(r.storage);
  const reader = openCaseHistory(r.historyFile);
  // B3 §9.4: every "attempt present" check here also counts a packed entry; the listing is bounded by this history.
  // Opened at its first use, after the history and profile checks below (a mismatched configuration refuses as itself).
  let opened: ReturnType<typeof openRecordLookup> | undefined;
  const lookup = { attemptPresent: (op: string) => records().attemptPresent(op), hasEntry: (op: string) => records().hasEntry(op), release: () => opened?.release() };
  const records = () => (opened ??= openRecordLookup({ storage: r.storage, historyId: config.historyId!, lease: false, allowance: () => reader.state().intentAdmissions.size, state: () => reader.state(), slot: storageBindingOf(config).slot }));
  const present = (operationId: string): boolean => lookup.attemptPresent(operationId);
  try {
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    const state = reader.state(), principal = state.events[1];
    check(principal?.type === "PRINCIPAL_CREATED" && state.eventHistoryHashes[0] === config.historyId && same(state.genesis.domain, config.domain), "PROFILE_MISMATCH");
    boundStorageGeneration("early", r.historyFile, r.storage, r.binding, state, config.historyId!);
    const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
    const owner = openLocalOwner({ historyFile: r.historyFile, domain: state.genesis.domain, owner: principal.data.principalId as string,
      controller: typeof recordedController === "string" ? recordedController : principal.data.principalId as string, now: Date.now, format: state.format });
    try {
      const cleanup = (): "REMOVED" | "ABSENT" | "PENDING" => {
        try {
          return reader.withExclusiveWriter(() => {
            const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId), closure = latest.admissionLapses.get(r.operationId);
            check(admission !== undefined && closure !== undefined, "ADMISSION_MISMATCH");
            // A packed call's marker and permit are members of its record: nothing loose is cleaned (B3 AT-063).
            if (lookup.hasEntry(r.operationId)) return "ABSENT" as const;
            const permitRemoved = clearClosedRecoveryPermit(r.storage, r.operationId, latest.eventHistoryHashes[0]!, admission.admissionEventId, admission.admissionHead, present);
            if (!stoppingExists(r.storage, r.operationId)) return permitRemoved ? "REMOVED" as const : "ABSENT" as const;
            const marker = readAnyStop(r.storage, r.operationId);
            check(marker.historyId === latest.eventHistoryHashes[0] && marker.admissionEventId === admission.admissionEventId &&
              marker.admissionHead.hash === admission.admissionHead.hash && marker.admissionHead.position === admission.admissionHead.position &&
              marker.admissionHead.canonicalTime === admission.admissionHead.canonicalTime, "ADMISSION_MISMATCH");
            if (marker.version === "irontrellis-mcp-ambiguous/1") clearAmbiguousStop(r.storage, marker, present);
            else clearRecordedStopping(r.storage, marker, present);
            return "REMOVED" as const;
          });
        } catch { return "PENDING"; }
      };
      const existing = state.admissionLapses.get(r.operationId);
      if (existing !== undefined) {
        try { await owner.flush(); } catch (error) {
          throw new GatewayError("WRITTEN_PENDING", true, `A closure is recorded as ${existing.eventId}, but settlement failed (${codeOf(error) ?? "UNAVAILABLE"}); retain the stop and inspect the history.`);
        }
        return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: existing.eventId,
          head: reader.state().head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup() });
      }
      // An attempt may already have reached the provider: never newly close it as undispatched.
      reader.withExclusiveWriter(() => check(!present(r.operationId), "DISPATCH_STARTED", ATTEMPT_PRESENT_NOTICE));
      // Recovery is serialized with dispatch. An indeterminate check retains the
      // marker; only an established ALLOW can remove it without a closure.
      const ambiguity = reader.withExclusiveWriter(() => {
        const hasStop = stoppingExists(r.storage, r.operationId);
        let marker;
        if (hasStop) {
          marker = readAnyStop(r.storage, r.operationId);
          if (marker.version !== "irontrellis-mcp-ambiguous/1") return "NONE" as const;
        } else {
          if (!recoveryPermitPresent(r.storage, r.operationId)) return "NONE" as const;
          try { marker = readRecoveryPermit(r.storage, r.operationId); } catch { return "PERMIT_UNKNOWN" as const; }
        }
        const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId);
        check(admission !== undefined && marker.historyId === latest.eventHistoryHashes[0] && marker.admissionEventId === admission.admissionEventId &&
          same(marker.admissionHead, admission.admissionHead), "ADMISSION_MISMATCH");
        const generation = boundStorageGeneration("permit", r.historyFile, r.storage, r.binding, latest, marker.historyId);
        check(!predatesStorageRecovery(generation, marker.admissionHead.position), "OUTCOME_UNKNOWN");
        if (marker.version === "irontrellis-mcp-recovery-permit/1") check(marker.generation === generation.generationId, "OUTCOME_UNKNOWN");
        check(!present(r.operationId), "DISPATCH_STARTED", ATTEMPT_PRESENT_NOTICE);
        check(!hasAdmissionDispatchEvidence(latest, r.operationId), "DISPATCH_STARTED");
        let allowed = false, checkedAt = 0;
        try {
          const now = Date.now(), current = inspectAdmittedIntentState(latest, r.operationId, now);
          checkedAt = now;
          const lapses = visibleAdmissionLapses(latest, r.operationId, now);
          if (lapses !== undefined && lapses.length > 0) return "LAPSE" as const;
          allowed = current.status === "ADMITTED" && current.currentControl && lapses !== undefined && currentAdmittedDenial(latest, r.operationId, now) === null;
        } catch { return "UNCERTAIN" as const; }
        if (!allowed) return "UNCERTAIN" as const;
        // Durable permit first: a crash at either step leaves the stop in
        // place or a permit whose binding can be checked before dispatch.
        createRecoveryPermit(r.storage, { version: "irontrellis-mcp-recovery-permit/1", operationId: r.operationId,
          historyId: marker.historyId, admissionEventId: marker.admissionEventId, admissionHead: marker.admissionHead,
          approvedHead: latest.head, generation: generation.generationId, expiresAt: checkedAt + 15 * 60 * 1000 }, checkedAt, present);
        if (marker.version === "irontrellis-mcp-ambiguous/1") { clearAmbiguousStop(r.storage, marker, present); return "CLEARED" as const; }
        return "RENEWED" as const;
      });
      if (ambiguity === "CLEARED") return Object.freeze({ status: "AMBIGUOUS_STOP_CLEARED", operationId: r.operationId,
        dispatchPerformed: false, notice: "Current authority and accounting allow the admission; it may be dispatched normally." });
      if (ambiguity === "UNCERTAIN") return Object.freeze({ status: "AMBIGUOUS_STOP_RETAINED", operationId: r.operationId,
        dispatchPerformed: false, notice: "Current authority or accounting is not established as allowed; the admission remains open and no dispatch was started." });
      if (ambiguity === "RENEWED") return Object.freeze({ status: "RECOVERY_PERMIT_RENEWED", operationId: r.operationId,
        dispatchPerformed: false, notice: "Current authority and accounting allow the admission; its existing unused permit was rechecked." });
      if (ambiguity === "PERMIT_UNKNOWN") return Object.freeze({ status: "OUTCOME_UNKNOWN", operationId: r.operationId,
        externalOutcome: "NOT_PROVEN", notice: "The recovery permit is used or unreadable; review the local attempt and external outcome before further action." });
      if (ambiguity === "LAPSE") {
        // Prefer the original session's lifecycle signature when it remains
        // available. The adapter is deliberately incapable of dispatch.
        try {
          const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId), session = latest.runtimeSessions.get(config.session);
          check(admission !== undefined && session !== undefined && admission.runtimeSessionId === config.session, "PROFILE_MISMATCH");
          const loaded = loadGatewayConfig(input.configFile), signer = loaded.options.local.signHash;
          const adapter: TransactionAdapter = { adapterProfile: approvedAdapterProfileForPolicy(latest.genesis.adapterPolicyHash, REMOTE_SERVICE_REPORT_ADAPTER_ID),
            async submit() { throw new Error("reconciliation cannot dispatch"); }, reconcile() { throw new Error("reconciliation cannot dispatch"); } };
          const coordinator = new DurableAdmissionCoordinator(reader, adapter, { authoritativeNow: Date.now,
            recordSigner: { binding: { runtimeSessionId: config.session, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch }, signHash: signer },
            durableStopCleanup: true,
            recordVisibleStop(record) {
              const generation = requireStorageGeneration(r.historyFile, r.storage, r.binding, reader.state(), record.historyId);
              check(!predatesStorageRecovery(generation, record.admissionHead.position), "OUTCOME_UNKNOWN");
              ensureBoundStopping(r.storage, { version: "irontrellis-mcp-stopping/2", operationId: r.operationId,
                historyId: record.historyId, admissionEventId: record.admissionEventId, admissionHead: record.admissionHead, lapses: record.lapses }, present);
            },
            clearRecordedStop(record) {
              const marker = readAnyStop(r.storage, r.operationId);
              check(marker.historyId === record.historyId && marker.admissionEventId === record.admissionEventId && same(marker.admissionHead, record.admissionHead), "ADMISSION_MISMATCH");
              if (marker.version === "irontrellis-mcp-ambiguous/1") clearAmbiguousStop(r.storage, marker, present); else clearRecordedStopping(r.storage, marker, present);
            } });
          await coordinator.stopIfVisibleLapse(r.operationId, admission.admissionEventId, admission.admissionHead);
          const closure = reader.state().admissionLapses.get(r.operationId);
          if (closure !== undefined) {
            try { await reader.flush(); } catch (error) { throw new GatewayError("WRITTEN_PENDING", true, `A session closure was recorded as ${closure.eventId}, but settlement failed (${codeOf(error) ?? "UNAVAILABLE"}).`); }
            return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: closure.eventId,
              head: reader.state().head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup() });
          }
        } catch (error) {
          if ((error as { mayHaveCommitted?: unknown } | null)?.mayHaveCommitted === true) throw error;
          // The owner path below still enforces credential absence and all
          // original no-dispatch checks if the session cannot close it.
        }
      }
      let result: Awaited<ReturnType<typeof owner.reconcileFencedAdmission>>;
      try {
        const guard = ({ historyId, admissionHead, candidate }: Parameters<Parameters<typeof owner.reconcileFencedAdmission>[1]>[0]) => {
          // A restored empty directory cannot establish that the old dispatch
          // never started. Do not record a no-dispatch closure on that basis.
          const generation = requireStorageGeneration(r.historyFile, r.storage, r.binding, reader.state(), historyId);
          check(!predatesStorageRecovery(generation, admissionHead.position), "OUTCOME_UNKNOWN",
            "Attempt storage was recovered after this admission; reconcile its external outcome without asserting no dispatch.");
          const reference = candidate.evidenceReference as { eventId?: unknown } | undefined;
          check(typeof reference?.eventId === "string" && Array.isArray(candidate.lapses), "ADMISSION_MISMATCH");
          ensureBoundStopping(r.storage, { version: "irontrellis-mcp-stopping/2", operationId: r.operationId, historyId,
            admissionEventId: reference.eventId, admissionHead, lapses: candidate.lapses as StoppingRecord["lapses"] }, present);
        };
        try { result = await owner.reconcileFencedAdmission(r.operationId, guard); }
        catch (error) {
          if (codeOf(error) !== "TRANSITION_REJECTED" || (error as { detail?: { reason?: unknown } }).detail?.reason !== "OWNER_RECONCILE_INELIGIBLE") throw error;
          const lease = acquireHostLease(r.storage);
          try {
            result = await owner.reconcileFencedAdmission(r.operationId, (binding) => {
              lease.assertOwned();
              const admission = reader.state().intentAdmissions.get(r.operationId);
              check(admission !== undefined && admission.runtimeSessionId === config.session, "PROFILE_MISMATCH");
              const keyPath = resolve(config.keyFile), parent = dirname(keyPath);
              check(realpathSync(parent) === parent, "KEY_UNAVAILABLE");
              let missing = false;
              try { lstatSync(keyPath); } catch (keyError) { if (codeOf(keyError) === "ENOENT") missing = true; else throw keyError; }
              check(missing, "KEY_UNAVAILABLE");
              guard(binding);
            }, "CREDENTIAL_ABSENT");
          } finally { lease.release(); }
        }
      } catch (error) {
        // An append may have succeeded before its acknowledgment or post-write work failed.
        let closure: Readonly<Record<string, unknown>> | undefined;
        try { closure = reader.state().admissionLapses.get(r.operationId); }
        catch { throw new GatewayError("WRITE_UNCONFIRMED", true, "The history could not be inspected after reconciliation failed; retain the stop and determine whether a closure was recorded."); }
        if (closure !== undefined) throw new GatewayError("WRITTEN_PENDING", true, `A closure is recorded as ${closure.eventId}; inspect its history and settle its pin or witnesses before another action.`);
        if ((error as { mayHaveCommitted?: unknown } | null)?.mayHaveCommitted === true)
          throw new GatewayError("WRITE_UNCONFIRMED", true, "The closure append may have reached storage; retain the stop and inspect the history before retrying.");
        throw error;
      }
      try { await owner.flush(); } catch (error) {
        throw new GatewayError("WRITTEN_PENDING", true, `The closure was appended as ${result.eventId}, but post-write attestation or witness settlement failed (${codeOf(error) ?? "UNAVAILABLE"}); retain the stop and inspect the history.`);
      }
      return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: result.eventId,
        head: result.head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup() });
    } finally { owner.close(); }
  } finally { lookup.release(); reader.close(); }
}
export type { Json };

/** Relay CLI functions own their operator handle. They do not borrow the gateway or its signing keys. */
export type RelayOperatorInput = Readonly<{
  configFile: string; operationId: string; commandId: string; operatorSession: string; operatorKey: string; now?: () => number;
}>;
export type RelayQueueLocation = Readonly<{ historyFile: string }> | Readonly<{ configFile: string }>;
export type RelayQueueQuery = Readonly<{ operation?: string; after?: string; recovered?: boolean; now?: number }>;
type RelayStorageState = RelayQueueRow["storageState"];
type RelayContext = RelayHost & Readonly<{ config: GatewayConfigFile }>;
export type { RelayQueueResult };
type RelayOperatorKind = "CANCELLED" | "RESCHEDULED" | "HELD" | "RELEASED";

function relayIdentifier(value: unknown, code: string): string {
  try {
    const result = identifier(value);
    // These command operands use the short alphabet advertised by the r4 command messages.
    check(/^[A-Za-z0-9:._@/+\-]{1,128}$/.test(result), code);
    return result;
  } catch { throw new GatewayError(code, false); }
}
function relayTime(value: unknown): number {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0), "INVALID_INPUT", "the relay clock must be non-negative integer milliseconds");
  return value;
}
function relayCoreBinding(binding: StorageBinding): Readonly<{ slot: string; id?: string }> {
  return Object.freeze({ slot: binding.slot, ...(binding.id === undefined ? {} : { id: binding.id }) });
}
function relayContentHash(value: unknown): value is ContentHash {
  return typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value);
}
function relayContext(configFile: string): RelayContext {
  let config: GatewayConfigFile;
  try { config = readRelayMetadataConfig(pathField(configFile)); }
  catch (error) {
    // Preserve schema/strict-JSON refusals. Native metadata-read failures occur
    // before a writer is opened and use the existing bounded operator refusal.
    if (error instanceof GatewayError || error instanceof StrictJsonError) throw error;
    throw new GatewayError("OPERATION_UNAVAILABLE", false);
  }
  check(typeof config.storage === "string", "PROFILE_MISMATCH", "relay commands need a configuration with attempt storage");
  return Object.freeze({ config, historyFile: config.historyFile, storage: config.storage, binding: storageBindingOf(config), algorithm: algorithmFor(config.domain) });
}
/** Keep clocks as captured host functions; all other request fields must be plain captured data. */
function relayRequest(input: unknown, required: readonly string[], optional: readonly string[] = []): Readonly<{ values: Json; clock: () => number }> {
  check(input !== null && typeof input === "object" && !types.isProxy(input));
  const proto = Object.getPrototypeOf(input);
  check(proto === Object.prototype || proto === null);
  const values: Record<string, unknown> = {};
  let clock: () => number = Date.now;
  for (const key of Reflect.ownKeys(input)) {
    check(typeof key === "string");
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    check(descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, "value"));
    const value: unknown = descriptor.value;
    if (key === "now") { check(typeof value === "function"); clock = () => relayTime(value()); }
    else Object.defineProperty(values, key, { value, enumerable: true });
  }
  return Object.freeze({ values: exact(captureData(values), required, optional), clock });
}
function relayStorageNextStep(error: unknown, use: "queue" | "command"): string {
  const reason = error instanceof GatewayError ? error.reason : undefined;
  return reason !== undefined && Object.hasOwn(STORAGE_REMEDIES, reason)
    ? STORAGE_REMEDIES[reason as keyof typeof STORAGE_REMEDIES] : relayCodeMessage(use, "STORAGE_UNAVAILABLE").nextStep;
}
function relayRequestPresent(context: RelayContext, intentId: string, termsCommitment: ContentHash | null): void {
  const state = retainedRelayRequest(context, intentId, termsCommitment);
  check(state !== "UNVERIFIED", "STORAGE_UNAVAILABLE", "The retained request could not be read as a private file.");
  check(state === "CURRENT", "RELAY_STORAGE_MISMATCH");
}
function relayFolderCurrent(context: RelayContext, storage: StorageGenerationView | null): void {
  check(storage !== null, "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.GENERATION_UNRECORDED);
  checkStorageGeneration(context.historyFile, context.storage, context.binding, storage);
}
/** Side files only; Core supplies the signed generation and declaration facts under its writer lock. */
function relayHostCheck(context: RelayContext, intentId: string, facts: RelayHostFacts): boolean {
  return observeRelayHost("relayHostCheck", intentId, context.historyFile,
    () => relayDispatchNotStarted(context, intentId, facts));
}
function relayStorage(context: RelayContext | undefined, view: Pick<RelayLogData, "storage">): RelayQueueResult["storage"] {
  if (context === undefined) return Object.freeze({ state: "NONE", storageId: null });
  try { relayFolderCurrent(context, view.storage); return Object.freeze({ state: "CURRENT", storageId: context.binding.id ?? null }); }
  catch (error) { return Object.freeze({ state: "UNVERIFIED", storageId: context.binding.id ?? null, code: codeOf(error) ?? "STORAGE_UNAVAILABLE",
    message: "The attempt folder could not be matched to the signed history.", nextStep: relayStorageNextStep(error, "queue") }); }
}
function relayRowStorage(context: RelayContext | undefined, storage: RelayQueueResult["storage"], record: RelayRecord | undefined,
  admission: RelayAdmissionData | undefined): Readonly<{ storageState: RelayStorageState; attemptPresent: boolean | null }> {
  if (record?.storageRecovered === true) return { storageState: "RECOVERED", attemptPresent: null };
  if (context === undefined) return { storageState: "UNKNOWN", attemptPresent: null };
  if (record !== undefined && record.storageId !== context.binding.id) return { storageState: "OTHER", attemptPresent: null };
  if (storage.state !== "CURRENT") return { storageState: "UNVERIFIED", attemptPresent: null };
  const intentId = record?.intentId ?? admission?.intentId;
  if (intentId === undefined) return { storageState: "OTHER", attemptPresent: null };
  try {
    relayRequestPresent(context, intentId, record?.termsCommitment ?? admission?.termsCommitment ?? null);
  } catch (error) { return { storageState: codeOf(error) === "STORAGE_UNAVAILABLE" ? "UNVERIFIED" : "OTHER", attemptPresent: null }; }
  try {
    check(context.readRecord !== undefined, "STORAGE_UNAVAILABLE");
    const read = context.readRecord(intentId).read();
    return read.state.request === "CURRENT" ? { storageState: "CURRENT", attemptPresent: read.state.attemptPresent }
      : { storageState: "OTHER", attemptPresent: null };
  } catch { return { storageState: "UNVERIFIED", attemptPresent: null }; }
}
function relayRow(context: RelayContext | undefined, view: Pick<RelayLogData, "policy">, storage: RelayQueueResult["storage"], now: number,
  record?: RelayRecord, admission?: RelayAdmissionData): RelayQueueRow | undefined {
  return relayQueueRow({ ...(record === undefined ? {} : { relay: record }), ...(admission === undefined ? {} : { admission }), policy: view.policy, now,
    ...relayRowStorage(context, storage, record, admission), liveReason: null, liveReasonAt: null });
}

/** Read-only metadata projection. No actor, connector or operator private key is needed to inspect a queue. */
export async function relayQueue(location: RelayQueueLocation, query: RelayQueueQuery = {}): Promise<RelayQueueResult> {
  const loc = exact(captureData(location), [], ["historyFile", "configFile"]);
  check((loc.historyFile === undefined) !== (loc.configFile === undefined), "INVALID_INPUT", "give exactly one history or configuration");
  const q = exact(captureData(query), [], ["operation", "after", "recovered", "now"]);
  const now = relayTime(q.now ?? Date.now());
  const operation = q.operation === undefined ? undefined : identifier(q.operation);
  check(q.after === undefined || typeof q.after === "string");
  check(q.recovered === undefined || typeof q.recovered === "boolean");
  const context = loc.configFile === undefined ? undefined : relayContext(pathField(loc.configFile));
  const historyFile = context?.historyFile ?? pathField(loc.historyFile);
  const configured = context?.config.mode === "per-call" ? [] : context?.config.operations ?? [];
  const operations = configured.map((job) => { check(job !== null && typeof job === "object"); return operationIdentity(context!.config.domain, id(job.businessKey)); });
  let reader: HistoryStore;
  try {
    reader = openCaseHistory(historyFile);
    try { if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses(); }
    catch (error) { reader.close(); throw error; }
  } catch (error) {
    const code = codeOf(error) ?? "INVALID_HISTORY";
    return Object.freeze({ now, health: "HALTED", halt: Object.freeze({ code, ...relayHistoryHalt(error, code) }),
      storage: Object.freeze({ state: context === undefined ? "NONE" : "UNVERIFIED", storageId: context?.binding.id ?? null }),
      counts: Object.freeze({ open: 0, overdue: 0, unregistered: null, storageRecovered: 0 }), recoveredNote: null, rows: Object.freeze([]), truncated: false, next: null });
  }
  let records: ReturnType<typeof openCompletedHistoryRequestReader> | undefined;
  let completedState: ReplayState | undefined;
  try {
    const binding = context === undefined ? undefined : relayCoreBinding(context.binding);
    const read = (input: RelayLogQuery): RelayLogData => reader.withExclusiveWriter(() => {
      const state = reader.state();
      if (context?.config.historyId !== undefined) check(state.eventHistoryHashes[0] === context.config.historyId, "HISTORY_IDENTITY_MISMATCH");
      const view = relayLogDataOf(state, input, binding);
      completedState = state; // private to this normally validated offline owner, used only after this read boundary returns
      return view;
    });
    const observeRecord = context === undefined ? undefined : (operationId: string) => {
      check(completedState !== undefined, "STORAGE_UNAVAILABLE");
      const historyId = completedState.eventHistoryHashes[0]; check(historyId !== undefined, "INVALID_HISTORY");
      records ??= openCompletedHistoryRequestReader({ ...context, historyId });
      return records.read(operationId, completedState);
    };
    return buildRelayQueue({ read, now: () => now, operations, ...(context === undefined ? {} : { host: context }),
      ...(observeRecord === undefined ? {} : { observeRecord }) },
      { ...(operation === undefined ? {} : { operation }), ...(q.after === undefined ? {} : { after: q.after }), ...(q.recovered === undefined ? {} : { recovered: q.recovered }) });
  } finally { completedState = undefined; try { records?.close(); } finally { reader.close(); } }
}

type RelayCommand = Readonly<{
  configFile: string; operationId: string; commandId: string; operatorSession: string; operatorKey: string;
  clock: () => number;
}> & (Readonly<{ kind: "RESCHEDULED"; reason: "operator"; expiresAt: number }> |
  Readonly<{ kind: "CANCELLED" | "HELD" | "RELEASED"; reason: string; expiresAt?: never }>);
type RelayCommandBase = Readonly<{ operationId: string; commandId: string; relay: RelayQueueRow | null }>;
type RelayRecordedOutput = RelayCommandBase & Readonly<{ status: "RECORDED"; kind: RelayOperatorKind; eventId: string; written: true }>;
type RelayCommandProgress = { attempted: boolean; relay: RelayQueueRow | null; eventId: string; known?: Readonly<{ eventId: string; relay: RelayQueueRow | null }> };
export type RelayCommandResult = Readonly<(
  RelayRecordedOutput |
  (RelayCommandBase & Readonly<{ status: "ALREADY_RECORDED"; kind: RelayOperatorKind; eventId: string; written: false;
    recorded: Readonly<{ position: number; seq: number; at: number }>; rowsSince: number; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "UNCHANGED"; kind: "RESCHEDULED"; written: false; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "REFUSED"; reason: string; written: false; message: string; nextStep: string }>) |
  Readonly<{ status: "HALTED"; reason: string; detail: string; written: false; message: string; nextStep: string }> |
  (RelayCommandBase & Readonly<{ status: "COMMITTED_WITH_FINDING"; eventId: string; finding: string; written: true; message: string; nextStep: string }>) |
  (RelayCommandBase & Readonly<{ status: "WRITE_UNCONFIRMED"; eventId: string; written: "UNKNOWN"; message: string; nextStep: string }>)
) & { closeFinding?: string }>;

function relayCommand(kind: RelayOperatorKind, input: RelayOperatorInput & Readonly<{ reason?: string; expiresAt?: number }>): RelayCommand {
  const required = ["configFile", "operationId", "commandId", "operatorSession", "operatorKey", kind === "RESCHEDULED" ? "expiresAt" : "reason"];
  const { values, clock } = relayRequest(input, required);
  const common = { configFile: pathField(values.configFile), operationId: identifier(values.operationId), commandId: relayIdentifier(values.commandId, "RELAY_COMMAND_ID_INVALID"),
    operatorSession: identifier(values.operatorSession), operatorKey: pathField(values.operatorKey), clock };
  return kind === "RESCHEDULED" ? Object.freeze({ ...common, kind, reason: "operator", expiresAt: relayTime(values.expiresAt) })
    : Object.freeze({ ...common, kind, reason: relayIdentifier(values.reason, "RELAY_REASON_INVALID") });
}
class RelayHistoryFailure extends Error {
  readonly failure: unknown;
  constructor(failure: unknown) { super("relay history unavailable"); this.failure = failure; }
}
/** Capture only public credential metadata; close this read-only handle before opening the owned producer. */
async function relayOperatorSigner(context: RelayContext, command: RelayCommand) {
  const privateKey = readKeyFile(command.operatorKey);
  const credential = await (async () => {
    let reader: HistoryStore | undefined;
    try {
    reader = openCaseHistory(context.historyFile);
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    const selected = reader;
    return selected.withExclusiveWriter(() => {
      const state = selected.state();
      if (context.config.historyId !== undefined) check(state.eventHistoryHashes[0] === context.config.historyId, "HISTORY_IDENTITY_MISMATCH");
      const session = state.runtimeSessions.get(command.operatorSession);
      check(session !== undefined && session.controllerId === context.config.controller, "RUNTIME_NOT_CURRENT");
      return Object.freeze({ scheme: session.credentialScheme, keyId: session.credentialKeyId, address: session.credentialAddressKey });
    });
    } catch (error) {
      if (codeOf(error) === "RUNTIME_NOT_CURRENT") throw error;
      throw new RelayHistoryFailure(error);
    } finally { reader?.close(); }
  })();
  const pair = (() => { try { return keyPairFromPrivateKey(credential.scheme, credential.keyId, privateKey); }
    catch { throw new GatewayError("KEY_MISMATCH", false); } })();
  check(pair.credential.toLowerCase() === credential.address.toLowerCase(), "KEY_MISMATCH");
  return Object.freeze({ signHash: signHashWith(pair), credential: credential.address });
}
function relayRefused(command: RelayCommand, relay: RelayQueueRow | null, code: string, error?: unknown): RelayCommandResult {
  const explanation = relayCodeMessage("command", code);
  return Object.freeze({ status: "REFUSED", reason: code, operationId: command.operationId, commandId: command.commandId, written: false, relay,
    ...explanation, ...(code === "STORAGE_UNAVAILABLE" && error !== undefined ? { nextStep: relayStorageNextStep(error, "command") } : {}) });
}
function relayHalted(error: unknown): RelayCommandResult {
  const reason = codeOf(error) ?? "INVALID_HISTORY";
  const { reason: detail, ...text } = relayHistoryHalt(error, reason);
  return Object.freeze({ status: "HALTED", reason, detail, written: false, ...text });
}
function relayStateRefusal(command: RelayCommand, record: RelayRecord, now: number): string | undefined {
  if (command.kind === "RESCHEDULED" && record.status !== "PENDING") return "RELAY_NOT_PENDING";
  if ((command.kind === "HELD" && record.held) || (command.kind === "RELEASED" && !record.held)) return "RELAY_HOLD_STATE";
  if (command.kind === "RESCHEDULED") {
    const deadline = command.expiresAt;
    if (deadline === undefined || deadline < now + 1_000 || deadline > now + 2_592_000_000) return "RELAY_DEADLINE_INVALID";
    if (deadline === record.expiresAt) return undefined;
  }
  if (command.kind !== "CANCELLED" && record.seq >= 250) return "RELAY_CHAIN_FULL";
  return undefined;
}
type RelayEventAnswer = RelayLogData["events"][number];
type RelayKnownEvent = RelayEventAnswer & Readonly<{ position: number; row: NonNullable<RelayEventAnswer["row"]> }>;
function relaySameCommand(command: RelayCommand, event: RelayEventAnswer | undefined): event is RelayKnownEvent {
  const row = event?.row;
  return event !== undefined && event.position !== null && row !== null && row !== undefined && row.type === "RELAY_COMPENSATION_RECORDED" &&
    row.intentId === command.operationId && row.commandId === command.commandId && row.kind === command.kind && row.reason === command.reason && row.expiresAt === command.expiresAt;
}
function relayAlreadyRecorded(command: RelayCommand, event: RelayKnownEvent, record: RelayRecord | undefined, relay: RelayQueueRow | null): RelayCommandResult {
  return Object.freeze({ status: "ALREADY_RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
    eventId: event.eventId, written: false, recorded: Object.freeze({ position: event.position, seq: event.row.seq, at: event.row.timestamp }),
    rowsSince: Math.max(0, (record?.seq ?? event.row.seq) - event.row.seq), relay, ...relayCodeMessage("command", "ALREADY_RECORDED") });
}
type RelayWriteDecision = Readonly<{ kind: "WRITE"; now: number; view: RelayLogData; record: RelayRecord; relay: RelayQueueRow; selector: RecordReadSelector }>;
type RelayCommandDecision = RelayWriteDecision | Readonly<{ kind: "RETURN"; result: RelayCommandResult }>;
function relayOperatorDecision(context: RelayContext, command: RelayCommand, handle: RelayOperator): RelayCommandDecision {
  const now = relayTime(command.clock());
  let view: RelayLogData;
  try { view = handle.view({ intents: [command.operationId], eventIds: [relayCommandRowId(command.operationId, command.commandId)], now }); }
  catch (error) { throw new RelayHistoryFailure(error); }
  const record = view.relays.find((row) => row.intentId === command.operationId);
  const admission = view.admissions.find((row) => row.intentId === command.operationId);
  const event = view.events.find((row) => row.eventId === relayCommandRowId(command.operationId, command.commandId));
  if (event !== undefined && event.position !== null) {
    if (!relaySameCommand(command, event)) return { kind: "RETURN", result: relayRefused(command, null, "RELAY_COMMAND_ID_REUSED") };
    const storage = relayStorage(context, view);
    const repeated = record === undefined && admission === undefined ? null : relayRow(context, view, storage, now, record, admission) ?? null;
    return { kind: "RETURN", result: relayAlreadyRecorded(command, event, record, repeated) };
  }
  const storage = relayStorage(context, view);
  const relay = record === undefined && admission === undefined ? null : relayRow(context, view, storage, now, record, admission) ?? null;
  const refused = (code: string, error?: unknown): RelayCommandDecision => ({ kind: "RETURN", result: relayRefused(command, relay, code, error) });
  if (view.policy?.operatorSessionId === null || view.policy === null) return refused("RELAY_OPERATOR_SIGNER_REQUIRED");
  if (view.policy.operatorSessionId !== command.operatorSession) return refused("RELAY_SIGNER");
  if (record?.dispatchEvidence === true || admission?.dispatchEvidence === true) return refused("DISPATCH_STARTED");
  if (record === undefined) return refused("RELAY_UNKNOWN_INTENT");
  if (record.status === "EXPIRED" || record.status === "CANCELLED") return refused("RELAY_CLOSED");
  if (record.storageRecovered) return refused("STORAGE_RECOVERED");
  if (record.storageId !== context.binding.id) return refused("RELAY_STORAGE_MISMATCH");
  try { relayFolderCurrent(context, view.storage); relayRequestPresent(context, command.operationId, record.termsCommitment); }
  catch (error) { return refused(codeOf(error) ?? "STORAGE_UNAVAILABLE", error); }
  let selector: RecordReadSelector;
  try {
    check(context.readRecord !== undefined, "STORAGE_UNAVAILABLE");
    const retained = context.readRecord(command.operationId).read();
    if (retained.state.request !== "CURRENT" || retained.facts.declaration?.data.termsCommitment !== record.termsCommitment)
      return refused("RELAY_STORAGE_MISMATCH");
    if (retained.state.attemptPresent) return refused("DISPATCH_STARTED");
    selector = retained.selector;
  } catch (error) { return refused("STORAGE_UNAVAILABLE", error); }
  const state = relayStateRefusal(command, record, now);
  if (state !== undefined) return refused(state);
  if (command.kind === "RESCHEDULED" && command.expiresAt === record.expiresAt)
    return { kind: "RETURN", result: Object.freeze({ status: "UNCHANGED", kind: "RESCHEDULED", operationId: command.operationId,
      commandId: command.commandId, written: false, relay, ...relayCodeMessage("command", "UNCHANGED") }) };
  check(relay !== null, "INVALID_INPUT", "an existing relay chain must have a queue row");
  return { kind: "WRITE", now, view, record, relay, selector };
}
function relayRecordedRow(decision: RelayWriteDecision, event: RelayKnownEvent): RelayQueueRow {
  const record = relayApplyRowEffect(decision.record, event.row, { eventId: event.eventId, position: event.position });
  const row = relayQueueRow({ relay: record, policy: decision.view.policy, now: decision.now,
    storageState: decision.relay.storageState, attemptPresent: decision.relay.attemptPresent, liveReason: null, liveReasonAt: null });
  check(row !== undefined, "INVALID_INPUT");
  return row;
}
type RelayOperatorWriteResult = Awaited<ReturnType<RelayOperator["record"]>>;
type RelayOperatorReceipt = RelayOperatorWriteResult["receipt"];
function relayReceiptEvent(receipt: RelayOperatorReceipt): RelayKnownEvent {
  return { eventId: receipt.row.eventId, position: receipt.position, row: receipt.row };
}
function relayRecordedReceipt(command: RelayCommand, decision: RelayWriteDecision, receipt: RelayOperatorReceipt, progress: RelayCommandProgress): RelayQueueRow {
  const event = relayReceiptEvent(receipt);
  check(relaySameCommand(command, event), "INVALID_HISTORY", "the writer returned another command's receipt");
  progress.known = { eventId: event.eventId, relay: decision.relay };
  const relay = relayQueueRow({ relay: receipt.relay, policy: receipt.view.policy, now: decision.now,
    storageState: decision.relay.storageState, attemptPresent: decision.relay.attemptPresent, liveReason: null, liveReasonAt: null });
  check(relay !== undefined, "INVALID_HISTORY");
  progress.known = { eventId: event.eventId, relay };
  return relay;
}
function relaySuccessfulWrite(context: RelayContext, command: RelayCommand, decision: RelayWriteDecision,
  written: RelayOperatorWriteResult, progress: RelayCommandProgress): RelayCommandResult {
  const event = relayReceiptEvent(written.receipt);
  check(relaySameCommand(command, event), "INVALID_HISTORY", "the writer returned another command's receipt");
  if (written.alreadyRecorded === true) {
    // No new append took place. The receipt carries the actual current snapshot, including intervening decisions.
    progress.attempted = false;
    const relay = relayRecordedReceipt(command, decision, written.receipt, progress);
    return relayAlreadyRecorded(command, event, written.receipt.relay, relay);
  }
  const relay = relayRecordedReceipt(command, decision, written.receipt, progress);
  return Object.freeze({ status: "RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
    eventId: event.eventId, written: true, relay });
}
function relayUnconfirmed(command: RelayCommand, relay: RelayQueueRow | null): RelayCommandResult {
  return Object.freeze({ status: "WRITE_UNCONFIRMED", operationId: command.operationId, commandId: command.commandId,
    eventId: relayCommandRowId(command.operationId, command.commandId), written: "UNKNOWN", relay, ...relayCodeMessage("command", "WRITE_UNCONFIRMED") });
}
async function executeRelayOperatorCommand(context: RelayContext, command: RelayCommand, handle: RelayOperator, progress: RelayCommandProgress): Promise<RelayCommandResult> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const decision = relayOperatorDecision(context, command, handle);
    if (decision.kind === "RETURN") return decision.result;
    const common = { intentId: command.operationId, commandId: command.commandId, reason: command.reason };
    const input: Parameters<RelayOperator["record"]>[0] = command.kind === "RESCHEDULED"
      ? { ...common, kind: command.kind, expiresAt: command.expiresAt } : { ...common, kind: command.kind };
    progress.attempted = true; progress.relay = decision.relay;
    let written: RelayOperatorWriteResult;
    try { written = await handle.record(input, decision.selector); }
    catch (error) {
      const classified = classifyRelayWrite(error);
      if (classified.kind === "MOVED") {
        progress.attempted = false;
        if (attempt === 2) return relayRefused(command, decision.relay, "RELAY_STATE_CHANGED");
        continue;
      }
      if (classified.kind === "REFUSED") {
        progress.attempted = false;
        return relayRefused(command, decision.relay, classified.code);
      }
      if (classified.kind === "COMMITTED") {
        // Only the producer's authentic receipt is used; arbitrary detail objects cannot supply a row.
        const receipt = relayCommittedReceiptOf(error);
        if (receipt === undefined) return relayUnconfirmed(command, decision.relay);
        const relay = relayRecordedReceipt(command, decision, receipt, progress);
        return Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
          eventId: receipt.row.eventId, finding: classified.finding, written: true, relay, ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
      }
      // UNKNOWN always looks for this command's own derived ID, never for a convenient row or a peer's candidate.
      let reread: RelayLogData;
      try { reread = handle.view({ eventIds: [progress.eventId], now: decision.now }); }
      catch { return relayUnconfirmed(command, decision.relay); }
      const event = reread.events.find((candidate) => candidate.eventId === progress.eventId);
      if (event === undefined || event.position === null) return relayUnconfirmed(command, decision.relay);
      if (!relaySameCommand(command, event)) {
        progress.attempted = false;
        return relayRefused(command, decision.relay, "RELAY_COMMAND_ID_REUSED");
      }
      progress.known = { eventId: event.eventId, relay: decision.relay };
      const relay = relayRecordedRow(decision, event);
      progress.known = { eventId: event.eventId, relay };
      // R4-N1: this establishes the logical command after our attempt, without attributing the physical append.
      return Object.freeze({ status: "RECORDED", kind: command.kind, operationId: command.operationId, commandId: command.commandId,
        eventId: event.eventId, written: true, relay });
    }
    return relaySuccessfulWrite(context, command, decision, written, progress);
  }
  return relayRefused(command, progress.relay, "RELAY_STATE_CHANGED");
}

async function runRelayOperatorCommand(command: RelayCommand): Promise<RelayCommandResult> {
  let handle: RelayOperator | undefined;
  let records: RetainedRequestReader | undefined;
  let result = relayRefused(command, null, "OPERATION_UNAVAILABLE");
  const progress: RelayCommandProgress = { attempted: false, relay: null, eventId: relayCommandRowId(command.operationId, command.commandId) };
  try {
    const baseContext = relayContext(command.configFile);
    let context = baseContext;
    const storageId = context.binding.id;
    check(relayContentHash(storageId), "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.GENERATION_UNRECORDED);
    const historyId = context.config.historyId;
    check(historyId === undefined || relayContentHash(historyId), "HISTORY_IDENTITY_MISMATCH");
    const signer = await relayOperatorSigner(context, command);
    try {
      handle = await openRelayOperator({ historyFile: context.historyFile, domain: context.config.domain, owner: context.config.owner,
        controller: context.config.controller, session: command.operatorSession, ...signer, now: command.clock, storageBinding: { slot: context.binding.slot, id: storageId },
        ...(historyId === undefined ? {} : { historyId }) },
      { dispatchNotStarted: (intentId: string, facts: RelayHostFacts) => {
        check(records !== undefined, "STORAGE_UNAVAILABLE");
        return relayHostCheck({ ...context, records }, intentId, facts);
      } });
    } catch (error) {
      if (codeOf(error) === "RUNTIME_NOT_CURRENT" || codeOf(error) === "KEY_MISMATCH") throw error;
      throw new RelayHistoryFailure(error);
    }
    // Lazily own this reader only after command-id classification. Missing storage may affect repeat display, not erase
    // an authenticated ALREADY_RECORDED answer. Once created, the operation's discovery budget survives all retries.
    let recordOperation: ReturnType<typeof beginRecordReadOperation> | undefined;
    context = Object.freeze({ ...baseContext, readRecord: (operationId: string) => {
      check(operationId === command.operationId, "STORAGE_UNAVAILABLE");
      if (recordOperation === undefined) {
        const first = handle!.recordReadFacts({ operationId, packedItem: null });
        records = openRetainedRequestReader({ ...baseContext, historyId: first.historyId });
        recordOperation = beginRecordReadOperation(records, operationId, selector => handle!.recordReadFacts(selector));
      }
      return recordOperation;
    } });
    result = await executeRelayOperatorCommand(context, command, handle, progress);
  } catch (error) {
    if (progress.known !== undefined) result = Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
      eventId: progress.known.eventId, written: true, relay: progress.known.relay, finding: codeOf(error) ?? "OPERATION_UNAVAILABLE", ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
    else if (progress.attempted) result = Object.freeze({ status: "WRITE_UNCONFIRMED", operationId: command.operationId, commandId: command.commandId,
      eventId: progress.eventId, written: "UNKNOWN", relay: progress.relay, ...relayCodeMessage("command", "WRITE_UNCONFIRMED") });
    else result = error instanceof RelayHistoryFailure ? relayHalted(error.failure) : relayRefused(command, null, codeOf(error) ?? "OPERATION_UNAVAILABLE", error);
  } finally {
    if (handle !== undefined) try { await handle.close(); }
    catch (error) {
      const finding = codeOf(error) ?? "READ_UNAVAILABLE";
      if (result.status === "RECORDED" || result.status === "COMMITTED_WITH_FINDING") {
        result = Object.freeze({ status: "COMMITTED_WITH_FINDING", operationId: command.operationId, commandId: command.commandId,
          eventId: result.eventId, written: true, relay: result.relay, finding, ...relayCodeMessage("command", "COMMITTED_WITH_FINDING") });
      } else result = Object.freeze({ ...result, closeFinding: finding });
    } finally { records?.close(); }
  }
  return result;
}
export const relayCancel = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("CANCELLED", input));
export const relayHold = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("HELD", input));
export const relayRelease = (input: RelayOperatorInput & Readonly<{ reason: string }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("RELEASED", input));
export const relayReschedule = (input: RelayOperatorInput & Readonly<{ expiresAt: number }>): Promise<RelayCommandResult> =>
  runRelayOperatorCommand(relayCommand("RESCHEDULED", input));
