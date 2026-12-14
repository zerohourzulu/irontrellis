import {captureCommandMemoryCoverage} from './command-memory-coverage.ts';
import {finishCommandMemoryReport} from './command-memory-report.ts';
import {captureOfflineStorageBindingOption} from './offline-storage-binding.ts';
import {withCommandBufferAccounting,recordSnapshotCensusTable,borrowCommandBuffers,borrowCommandText} from './command-buffer-accounting.ts';
import {captureCensusTableBytes} from './storage-census.ts';
import {rememberCompletedCommandRss} from './command-memory-report.ts';
import { assembleExperimentalOrdinaryCommandMemory, type ExperimentalOrdinaryMemoryReport } from "@ramex-labs/irontrellis/internal-memory/gateway";
import {takeExperimentalOrdinaryStoreMemoryReport,dedicatedBuffer,dedicatedRead,stagingBuffer} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {rememberExperimentalInspectMemory} from './experimental-inspect-memory.ts';
import {oldGenerationGrowth,youngGenerationBound} from './young-generation.ts';
import { heapRefusal } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { openNewFileAtName, windowsInoExact, windowsPowerShell, WINDOWS_O_EXLOCK } from "@ramex-labs/irontrellis/platform";
/**
 * Operator tools around one case (a history file plus a private record
 * directory): the host lease, dead-host recovery, content-free diagnostics,
 * offline snapshots with verification, and authority revocation.
 */
import { closeSync, constants as fsConstants, existsSync, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readSync, type BigIntStats, opendirSync, readFileSync, readdirSync, readlinkSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { HISTORY_FILE_LIMITS, canonicalPath, capacityOf, inspectDutyPolicyState, inspectAdmittedIntentState, currentAdmittedDenial, visibleAdmissionLapses, hasAdmissionDispatchEvidence, openHistoryStore, openLocalOwner, DurableAdmissionCoordinator, approvedAdapterProfileForPolicy, REMOTE_SERVICE_REPORT_ADAPTER_ID, keyPairFromPrivateKey, signHashWith, type StorageGenerationView, type ContentHash, type TransactionAdapter, type AuthorizationDomain, type CapacityReport, type HistoryHead, type HistoryStore, type ReplayState } from "@ramex-labs/irontrellis";
import { checkAt, withFields } from "./data.ts";
import { GatewayError, historySizeError, algorithmFor, captureData, check, codeOf, describeError, durableCreate, exact, explained, id, isPrivateMode, pathField, privateDirectory, privateFileBytes, privateFileCheck, readPrivate, same, syncDirectory, type Json } from "./data.ts";
import { clearRecordedStopping, clearAmbiguousStop, ensureBoundStopping, readAnyStop, stoppingExists, type StoppingRecord } from "./stopping-files.ts";
import { openBarrierIndex } from "./dispatch-files.ts";
import { openRecordLookup } from "./record-lookup.ts";
import { judgedMismatch } from "./snapshot-judged.ts";
import { assertHeldDirectory, openRoot, afterPlan, betweenPasses, children, closeHeld, closeHeldChecked, confirmFile, confirmSnapshotHistory, heldChunks, createChildDirectory, createChildFile, heldPath, holdAncestry, openChildFile, readHeldFile, streamHeldFile, syncHeld, walkMode, writeAllHeld, type HeldDirectory, type OpenedFile } from "./anchored-walk.ts";
import { captureSnapshotPlanListEntries, captureSnapshotCopyListPeak, captureSnapshotPlanningListPeak, captureVerifiedManifestListEntries, capturePackedVerificationListPeak, SNAPSHOT2_MANIFEST, boundSlot, closeSnapshotRoot, copyHeld, copyRecords, openManifest, openSnapshotRoot, planSnapshot, planSnapshotFacts, releasePlan, slotFromConfigBytes, snapshotBound, snapshotSlot, verifyManifest2, verifyPacked2, verifyPackedFacts2, readListed, type SnapshotPlan } from "./snapshot2.ts";
import { PACKED, packStorage, provePackedPairs, type PackReport } from "./pack.ts";
import { parseStrictJson, StrictJsonError } from "./strict-json.ts";
import { createRecoveryPermit, readRecoveryPermit, recoveryPermitPresent, clearClosedRecoveryPermit } from "./recovery-permit.ts";
import { ensureStorageBinding, parseGatewayConfig, readGatewayConfig, readRelayMetadataConfig, loadGatewayConfig, readKeyFile, storageBindingOf, type GatewayConfigFile } from "./config.ts";
import { ATTEMPT_PRESENT_NOTICE, operationIdentity } from "./gateway.ts";
import { inspectStorageGeneration, STORAGE_REMEDIES, assertStoragePublicationEnvironment, checkStorageGeneration, predatesStorageRecovery, publishStorageGeneration, refuseVersionSetEarly, requireStorageGeneration, requireVersionSet, type StorageBinding } from "./storage-generation.ts";
import { HOST_LEASE, MEMORY_PHASE, RECONCILE_STORAGE, RECOVER_STORAGE } from "#test-seams";
import { types } from "node:util";
import { buildRelayQueue, type RelayQueueResult } from "./relay-queue.ts";
import { relayHistoryHalt } from "./relay-history-halt.ts";
import { relayDispatchNotStarted, retainedRelayRequest, type RelayHostFacts, type RelayHost } from "./outbox-relay.ts";
import { beginRecordReadOperation, openCompletedHistoryRequestReader, openRetainedRequestReader, type RetainedRequestReader } from "./retained-request.ts";
import type { RecordReadSelector } from "@ramex-labs/irontrellis/adapter";
import { identifier, relayLogDataOf, relayQueueRow, relayApplyRowEffect, relayCodeMessage, classifyRelayWrite, relayCommittedReceiptOf, openRelayOperator,
  type RelayLogData, type RelayLogQuery, type RelayRecord, type RelayAdmissionData, type RelayQueueRow, type RelayOperator } from "@ramex-labs/irontrellis/adapter";
import { relayCommandRowId } from "@ramex-labs/irontrellis";
import { observeRelayHost } from "./history-read-observation.ts";
import { CloseBudgetExpired, withCloseBudget } from "./close-budget.ts";
import { inspectHeldRecordDirectory } from "./inspect-record-directory.ts";
import { captureInspectMemoryInputs, openCommonInspectHistoryFacts, openInspectHistoryFacts, withInspectReplayState } from "./inspect-history-facts.ts";
import { openInspectScratch } from "./inspect-owned.ts";
import { withOwnedSnapshotHistory, withOwnedSnapshotFacts, verifiedOrdinaryMemory, withVerificationCleanup } from "./snapshot-verification-owner.ts";
import { throwWithCleanup } from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import { snapshotFailureDiagnostic, type SnapshotFailurePhase } from "./snapshot-public-error.ts";
import type { GatewayCodeArg } from "./gateway-codes.ts";
/** MR-267: identity-bearing stats are bigint (a Windows file id exceeds 2^53 and a double would round it). */
const IDENTITY = { bigint: true } as const;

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
 const release=borrowCommandBuffers([bytes]);try{return withoutTokensScoped(bytes);}finally{release();}
}
function withoutTokensScoped(bytes:Uint8Array):Uint8Array {
  let doc: unknown;
  try {const copy=stagingBuffer(bytes),releaseCopy=borrowCommandBuffers([copy]);
    try {const text=copy.toString('utf8'),releaseText=borrowCommandText(text);try {doc=JSON.parse(text);}finally{releaseText();}}
    finally {releaseCopy();}
  } catch { throw new GatewayError("WITNESS_STATE_INVALID", false, "the remote witness side file is not JSON"); }
  const policy = (doc as { policy?: { witnesses?: unknown } } | null)?.policy;
  if (policy === undefined || !Array.isArray(policy.witnesses) || !policy.witnesses.some((w) => w !== null && typeof w === "object" && "token" in w)) return bytes;
  const witnesses = policy.witnesses.map((w) => {
    if (w === null || typeof w !== "object") return w;
    const { token: _secret, ...rest } = w as Record<string, unknown>;
    return rest;
  });
  const text=`${JSON.stringify({ ...(doc as object), policy: { ...policy, witnesses } })}\n`,releaseText=borrowCommandText(text);
  try {const result=stagingBuffer(text),releaseResult=borrowCommandBuffers([result]);try{return result;}finally{releaseResult();}}finally{releaseText();}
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
/**
 * The lease record. Version 2 (MR-217(1)(a)) added the holder's identity: its start time and account, shown in a refusal, and
 * on Linux the exact process identity (the boot id and the process's start tick), which tells a reused pid from the holder.
 * MR-221 H1 adds where the holder ran (`place`): its platform, machine id, boot id, PID namespace and time namespace. A pid
 * means something only inside the process table it was recorded in, so a lease is taken over only when all of these are the
 * starter's own. Every lease written now has a place; a version-1 record, or a version-2 record without a place (from the
 * gateways before MR-221), is still read, and never taken over.
 */
const LEASE_V1 = "irontrellis-gateway-host/1", LEASE_V2 = "irontrellis-gateway-host/2";
const PLACE_KEYS = ["platform", "machine", "boot", "pidNamespace", "timeNamespace"] as const;
type Place = Readonly<Record<(typeof PLACE_KEYS)[number], string>>;
type LockRecord = Readonly<{ version: typeof LEASE_V1 | typeof LEASE_V2; host: string; pid: number; nonce: string; started?: string; account?: string; identity?: string; place?: Place }>;
/** lockRecord's checks on an already parsed value (batch 15: classifyLease parses on its own descriptor). */
function lockRecordOf(raw: unknown): LockRecord {
  const version = raw !== null && typeof raw === "object" ? (raw as { version?: unknown }).version : undefined;
  const value = version === LEASE_V2 ? exact(raw, ["version", "host", "pid", "nonce", "started", "account"], ["identity", "place"]) : exact(raw, ["version", "host", "pid", "nonce"]);
  const place = (value as { place?: unknown }).place;
  check((value.version === LEASE_V1 || value.version === LEASE_V2) && typeof value.host === "string" && Number.isSafeInteger(value.pid) && (value.pid as number) > 0 && typeof value.nonce === "string" &&
    (value.version === LEASE_V1 || (typeof value.started === "string" && typeof value.account === "string" && (value.identity === undefined || typeof value.identity === "string"))) &&
    (place === undefined || (place !== null && typeof place === "object" && !Array.isArray(place) && Object.keys(place).length === PLACE_KEYS.length && PLACE_KEYS.every((k) => typeof (place as Record<string, unknown>)[k] === "string"))), "HOST_LOCK_INVALID");
  return value as LockRecord;
}
function lockRecord(path: string): LockRecord {
  return lockRecordOf(readPrivate(path));
}
/**
 * MR-221 H1: where this process runs, read without starting a program. Linux: /etc/machine-id (or /var/lib/dbus/machine-id),
 * the kernel's boot id, and the links /proc/self/ns/pid and /proc/self/ns/time. Windows: the serial number of the volume that
 * holds the Windows folder stands for the machine. macOS: the platform only. "none" marks a field this platform does not have
 * (Windows: boot and namespaces; macOS: all but the platform; Linux: the time namespace on a kernel without it);
 * MR-224 N5: "unreadable" marks one that it has but that could not be read, or a Linux /proc that is not this process's own.
 */
const NONE = "none", UNREADABLE = "unreadable";
function hostPlace(): Place {
  const forced = ownSeam(HOST_LEASE, "place");
  if (forced !== undefined) return forced;
  const read = (fn: () => string, shape: RegExp): string => { try { const v = fn().trim(); return shape.test(v) ? v : UNREADABLE; } catch { return UNREADABLE; } };
  if (process.platform === "linux") {
    const own = procIsOwn();
    const proc = (fn: () => string, shape: RegExp): string => (own ? read(fn, shape) : UNREADABLE);
    let timeNamespace: string;
    try { timeNamespace = own ? readlinkSync("/proc/self/ns/time") : UNREADABLE; if (timeNamespace !== UNREADABLE && !/^time:\[\d+\]$/.test(timeNamespace)) timeNamespace = UNREADABLE; }
    catch (error) { timeNamespace = codeOf(error) === "ENOENT" ? NONE : UNREADABLE; }
    return Object.freeze({
      platform: "linux",
      machine: read(() => { try { return readFileSync("/etc/machine-id", "utf8"); } catch { return readFileSync("/var/lib/dbus/machine-id", "utf8"); } }, /^[0-9a-f]{32}$/),
      boot: bootId() ?? UNREADABLE,
      pidNamespace: proc(() => readlinkSync("/proc/self/ns/pid"), /^pid:\[\d+\]$/),
      timeNamespace,
    });
  }
  if (process.platform === "win32") return Object.freeze({ platform: "win32", machine: read(() => `volume:${statSync(process.env.SystemRoot ?? "C:\\Windows", IDENTITY).dev}`, /^volume:[1-9]\d*$/), boot: NONE, pidNamespace: NONE, timeNamespace: NONE });
  return Object.freeze({ platform: process.platform, machine: NONE, boot: NONE, pidNamespace: NONE, timeNamespace: NONE });
}
/**
 * MR-221 H1, MR-224 N5: the recorded place is the starter's own, field by field. An unreadable field never matches, not even
 * another unreadable one; "none" matches only where this platform has no such field.
 */
const PLATFORM_NONE: Readonly<Record<string, readonly string[]>> = Object.freeze({ linux: ["timeNamespace"], win32: ["boot", "pidNamespace", "timeNamespace"] });
function placeMatches(recorded: Place | undefined, own: Place): boolean {
  if (recorded === undefined || !PLACE_KEYS.every((k) => recorded[k] === own[k])) return false;
  const mayBeNone = PLATFORM_NONE[own.platform] ?? PLACE_KEYS.filter((k) => k !== "platform");
  return PLACE_KEYS.every((k) => own[k] !== UNREADABLE && (own[k] !== NONE || mayBeNone.includes(k)));
}
// Tests only, through the live #test-seams (never published: the inert seam has no such member): the shared place vectors
// (packages/core/test/fixtures/place-vectors.json) run this very function.
ownSeam(HOST_LEASE, "exposePlaceMatches")?.(placeMatches);
/**
 * MR-217(1)(a): a process's exact identity on this host where the system gives it without starting a program: on Linux, the
 * kernel's boot id and the process's start time in clock ticks since boot (/proc/<pid>/stat field 22). Undefined elsewhere,
 * and when it cannot be read (the process is gone, or /proc is not mounted).
 */
/**
 * MR-224 N5: /proc describes this process's PID namespace only when /proc/self names this process; under `unshare --pid`
 * without a fresh /proc it names another one, and then no /proc value is used (each reads as unreadable).
 */
function procIsOwn(): boolean {
  try { return readlinkSync("/proc/self") === String(process.pid); } catch { return false; }
}
/** The kernel's boot id (Linux), read once per call site; undefined when unreadable. */
function bootId(): string | undefined {
  try { const boot = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(); return /^[0-9a-f-]{36}$/.test(boot) ? boot : undefined; } catch { return undefined; }
}
function processIdentity(pid: number): string | undefined {
  if (process.platform !== "linux" || !procIsOwn()) return undefined;
  try {
    const boot = bootId(), stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const start = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
    return boot !== undefined && /^\d+$/.test(start ?? "") ? `linux:${boot}:${start}` : undefined;
  } catch { return undefined; }
}
const accountName = (): string => { try { return userInfo().username; } catch { return ""; } };
/**
 * MR-217(1)(a): whether the recorded holder has provably ended. ENDED: it was recorded on this host, and no process has its
 * pid (ESRCH), or the process that has it now is another one (its exact identity differs from the recorded one; a reused
 * pid). LIVE: its pid runs and nothing proves it is another process (no exact identity on this platform, or the same one), or
 * a process of another account has it (EPERM), or it is recorded on another host. On Windows a version-2 holder keeps its lease
 * open while it runs, so there "LIVE" with no proof is decided by replacing the lease, which Windows refuses while it is open.
 */
/**
 * MR-221 L1: what this start can say about the recorded holder, for the decision and for the refusal's next step. ENDED: a
 * version-2 lease of this host name and place whose pid is absent, or now another process (holderState). RUNNING: that
 * process is the holder (the same exact identity on Linux; on Windows a holder of this machine whose pid runs and whose lease
 * Windows refused to replace). OTHER_PLACE (MR-224 N1): version 1, no place, another place, or a place this machine cannot
 * read: neither a start nor recover-dead-host can judge its pid. UNPROVEN_PRESENT: same place, and a process has the pid here
 * that nothing proves is another one (no exact identity, another account's process): recover-dead-host refuses it too.
 * OTHER_HOST: recorded under another host name.
 */
type HolderVerdict = "ENDED" | "RUNNING" | "OTHER_PLACE" | "UNPROVEN_PRESENT" | "OTHER_HOST";
function holderVerdict(record: LockRecord): HolderVerdict {
  if (record.host !== hostname()) return "OTHER_HOST";
  let present = true, ours = true;
  try { process.kill(record.pid, 0); } catch (error) { if (codeOf(error) === "ESRCH") present = false; else ours = false; }
  // MR-221 H1: only a version-2 record of this host name, platform, machine, boot, PID namespace and time namespace can be
  // judged here; a version-1 record, a record without a place, or any other place, is never taken over.
  // MR-224 N1: a record of another place (or none, or a place this machine cannot read) is judged neither here nor by
  // recover-dead-host: its own next step says how to clear it.
  if (record.version !== LEASE_V2 || !placeMatches(record.place, hostPlace())) return "OTHER_PLACE";
  if (!present) return "ENDED";
  if (!ours) return "UNPROVEN_PRESENT";
  if (process.platform === "win32") return "RUNNING";
  const now = record.identity === undefined ? undefined : processIdentity(record.pid);
  if (now === undefined) return "UNPROVEN_PRESENT";
  return now !== record.identity ? "ENDED" : "RUNNING";
}
function holderState(record: LockRecord): "ENDED" | "LIVE" {
  return holderVerdict(record) === "ENDED" ? "ENDED" : "LIVE";
}
const SHARING_REFUSED = new Set(["EPERM", "EACCES", "EBUSY"]);
/**
 * Write a lease record to a fresh name beside the lease and keep it open (Windows: the open lease is the holder's proof of life;
 * renamed into place, it stays protected). `failed`: only the takeover's candidate (acquireHostLease, T19) passes it.
 */
function writeHeldLease(path: string, value: LockRecord, failed?: (temporary: string, fd: number) => CandidateOutcome): { fd: number; temporary: string } {
  const temporary = `${path}.new-${randomUUID()}`, bytes = Buffer.from(JSON.stringify(value));
  const fd = openNewFileAtName(temporary, 0o600, "wx+"); // batch 15: read-write exclusive create, the opened file checked to be the file at the name
  // Batch 15 (design-03 section 3c): on a write or fsync failure the temporary is KEPT (no handle proves the name still points at
  // this file; Node cannot delete through a descriptor) and the original error is thrown; the leftover rule judges it later.
  // T19 (1.0.0-rc.3.2, Astra 20261213T232641Z; the narrow section 3c exception): the takeover's candidate is the one exception. Its
  // `failed` removes it only on GW4's full proof (removeFailedCandidate) and closes the descriptor; the original error is
  // still the one thrown, carrying only what happened to the candidate. The replace proof's and the exclusion probe's
  // temporaries, the canonical lease and the guard keep the rule above unchanged.
  try { writeFileSync(fd, bytes); fsyncSync(fd); } catch (error) {
    if (failed === undefined) { try { closeSync(fd); } catch { /* secondary: the write's error stands */ } throw error; }
    throw withCandidateOutcome(error, failed(temporary, fd));
  }
  return { fd, temporary };
}
/**
 * T19 (1.0.0-rc.3.2, NEXT-RELEASE 26; Astra 20261213T232641Z): what a start whose write or fsync of its own candidate failed did
 * with that candidate. Never a public code: the start's refusal keeps the write's or sync's own failure category, and only
 * these fixed words are added to its detail (start-refusal-output.ts). "Removed" only after a successful removal; a kept
 * file is never claimed to still be there.
 */
type CandidateOutcome = "REMOVED" | "REMOVED_UNCONFIRMED" | "NOT_REMOVED";
export const CANDIDATE_REMOVED = "The temporary lease file this start created was removed.";
export const CANDIDATE_REMOVED_UNCONFIRMED = "The temporary lease file this start created was removed, but the removal could not be confirmed on disk.";
export const CANDIDATE_NOT_REMOVED = "This start did not remove its temporary lease file. If a later start or recovery refuses because of that file, see leftover.";
const CANDIDATE_WORDS: Readonly<Record<CandidateOutcome, string>> = Object.freeze({ REMOVED: CANDIDATE_REMOVED, REMOVED_UNCONFIRMED: CANDIDATE_REMOVED_UNCONFIRMED, NOT_REMOVED: CANDIDATE_NOT_REMOVED });
/** Module-private: only writeHeldLease (and withCandidateOutcomeOf, copying it to a wrapper) sets it. */
const CANDIDATE_OUTCOME = Symbol("candidateOutcome");
/** The same error, with the candidate's outcome as a non-enumerable own value; an error that cannot take it is thrown as it is. */
function withCandidateOutcome<E>(error: E, outcome: CandidateOutcome | undefined): E {
  if (outcome === undefined || error === null || typeof error !== "object" || types.isProxy(error) || !Object.isExtensible(error)) return error;
  try { Object.defineProperty(error, CANDIDATE_OUTCOME, { value: outcome, enumerable: false, configurable: false, writable: false }); } catch { /* the error stands as it is */ }
  return error;
}
function candidateOutcomeOf(error: unknown): CandidateOutcome | undefined {
  if (error === null || typeof error !== "object" || types.isProxy(error)) return undefined;
  const own = Object.getOwnPropertyDescriptor(error, CANDIDATE_OUTCOME);
  const value: unknown = own !== undefined && "value" in own ? own.value : undefined;
  return value === "REMOVED" || value === "REMOVED_UNCONFIRMED" || value === "NOT_REMOVED" ? value : undefined;
}
/** T19: the fixed words for what a failed start did with its own candidate, or undefined (any other error). */
export function candidateOutcomeWords(error: unknown): string | undefined {
  const outcome = candidateOutcomeOf(error);
  return outcome === undefined ? undefined : CANDIDATE_WORDS[outcome];
}
/** T19: `wrapper` (the start's explained form of `error`) keeps `error`'s candidate outcome. */
export function withCandidateOutcomeOf<E>(wrapper: E, error: unknown): E {
  return withCandidateOutcome(wrapper, candidateOutcomeOf(error));
}
/**
 * Batch 15, GW4 (Astra 20261213T044201Z): after its candidate-to-lease rename failed, a Windows start removes the candidate it
 * created, and nothing else. While its descriptor is still open, the name must hold that exact file (the descriptor's dev and
 * ino, judged exact, one link) with this start's own nonce in its record; the descriptor is then closed and the name looked at
 * again (the same exact file, the same nonce) just before the unlink. A look that fails, another file at the name, or another
 * record in the file keeps the name for the leftover rule, as before: never removed by name alone. Never throws: the rename's
 * error stands (a failed close, unlink or folder sync is secondary to it).
 */
function removeOwnCandidate(directory: string, temporary: string, fd: number, nonce: string): void {
  const created = ownCandidateOpen(temporary, fd, nonce);
  try { closeSync(fd); } catch { /* secondary: the rename's error stands */ }
  if (created === undefined) return;
  try {
    if (!ownCandidateClosed(temporary, created, nonce)) return;
    unlinkSync(temporary);
    syncDirectory(directory);
  } catch { /* kept, or removed without a confirmed folder sync: the leftover rule judges what is at the name */ }
}
/**
 * GW4's proof, its first look (T19 shares it): while the descriptor is still open, the name holds the descriptor's exact file
 * (fstat vs lstat, dev and ino judged exact), with one link, and a complete readable valid lease record with this attempt's own
 * nonce. Undefined when any part does not hold or a look fails (empty, partial, unreadable, another file or record).
 */
function ownCandidateOpen(temporary: string, fd: number, nonce: string): ExactId | undefined {
  try {
    const opened = fstatSync(fd, IDENTITY), named = lstatSync(temporary, IDENTITY);
    if (opened.isFile() && named.isFile() && named.nlink === 1n && sameExact(named, opened) && lockRecord(temporary).nonce === nonce) return { ino: opened.ino, dev: opened.dev };
  } catch { /* not proven */ }
  return undefined;
}
/** GW4's proof, its second look, after the close and just before the unlink: the same exact file, one link, the same nonce. Throws when the look fails. */
function ownCandidateClosed(temporary: string, created: ExactId, nonce: string): boolean {
  const again = lstatSync(temporary, IDENTITY);
  return again.isFile() && again.nlink === 1n && sameExact(again, created) && lockRecord(temporary).nonce === nonce;
}
/**
 * T19 (1.0.0-rc.3.2, NEXT-RELEASE 26; Astra 20261213T232641Z (a)): the takeover's candidate whose write or fsync failed (a write error
 * may still leave a whole record). GW4's full proof: the first look on the open descriptor, then the close, then the second
 * look. A close that fails is not known to have ended: nothing more is done. Any part that does not hold keeps the name for
 * the leftover rule, unchanged (NOT_REMOVED). After a successful unlink: REMOVED once the folder sync succeeded, otherwise
 * REMOVED_UNCONFIRMED. Never throws: the write's or sync's error is the primary one.
 */
function removeFailedCandidate(directory: string, temporary: string, fd: number, nonce: string): CandidateOutcome {
  const created = ownCandidateOpen(temporary, fd, nonce);
  try { closeSync(fd); } catch { return "NOT_REMOVED"; }
  if (created === undefined) return "NOT_REMOVED";
  try {
    if (!ownCandidateClosed(temporary, created, nonce)) return "NOT_REMOVED";
    unlinkSync(temporary);
  } catch { return "NOT_REMOVED"; }
  try { syncAfterRemoval(directory); } catch { return "REMOVED_UNCONFIRMED"; }
  return "REMOVED";
}
/**
 * MR-221 M2 (Windows): prove, in this process and in the storage folder, that replacing a file another handle holds open is
 * refused. Two files are written with this start's own lease record (a crash leaves them to the leftover rule, which removes
 * them once this process has ended); the first is held open and the second renamed over it. Cached per folder for the life
 * of the process. A test seam can force the answer.
 */
const replaceProofs = new Map<string, boolean>();
function replaceOfOpenFileRefused(directory: string, value: LockRecord): boolean {
  const forced = ownSeam(HOST_LEASE, "replaceRefused");
  if (typeof forced === "boolean") return forced;
  const known = replaceProofs.get(directory);
  if (known !== undefined) return known;
  const path = join(directory, LOCK_FILE);
  // MR-224 N4: the control first: replacing the same kind of file while it is closed must succeed, so a refusal for another
  // reason (a scanner holding a fresh file, a folder permission) is never taken for the proof.
  const replaceWhile = (open: boolean): "replaced" | "sharing" | "other" => {
    const target = writeHeldLease(path, value);
    if (!open) closeSync(target.fd);
    try {
      const source = writeHeldLease(path, value);
      closeSync(source.fd);
      try { renameSync(source.temporary, target.temporary); return "replaced"; }
      catch (error) { try { unlinkSync(source.temporary); } catch { /* gone */ } return SHARING_REFUSED.has(codeOf(error) ?? "") ? "sharing" : "other"; }
    } finally { if (open) closeSync(target.fd); try { unlinkSync(target.temporary); } catch { /* gone */ } }
  };
  let refused = false;
  try { refused = replaceWhile(false) === "replaced" && replaceWhile(true) === "sharing"; } catch { refused = false; }
  replaceProofs.set(directory, refused);
  return refused;
}
/**
 * MR-217(1)(a), POSIX: remove the ended holder's lease, the one judged (same file, same nonce), and nothing else. It is renamed
 * aside first and checked there; a lease another start put in its place meanwhile is linked back (store.ts #reclaimLock does
 * the same with its writer lock). Resolves whether the judged lease is gone; a fresh create then decides who holds the name.
 */
function removeEndedLease(directory: string, path: string, judged: Readonly<{ ino: bigint; dev: bigint; nonce: string }>, point: "aside" | "guard-aside" = "aside"): boolean {
  // MR-229: the same for the lease and for the takeover guard; the aside is always a lease-named leftover (`.ended-`), so a
  // crash here leaves it to the leftover rule whichever file it was.
  const aside = `${join(directory, LOCK_FILE)}.ended-${randomUUID()}`;
  try { renameSync(path, aside); } catch (error) { if (codeOf(error) === "ENOENT") return true; throw error; }
  ownSeam(HOST_LEASE, "at")?.(point);
  let same: boolean, seen: ExactId | undefined;
  try { const s = lstatSync(aside, IDENTITY); seen = { ino: s.ino, dev: s.dev }; same = s.ino === judged.ino && s.dev === judged.dev && windowsInoExact(s.dev, s.ino) && lockRecord(aside).nonce === judged.nonce; } catch { same = false; }
  if (!same) {
    // MR-221 M1, MR-224 N3: the lease set aside is not the one judged: another start took the ended lease over meanwhile, and
    // its holder is alive. Batch 15 (design-03 section 2, S3): it is put back WITHOUT replacing anything (linkBack); a successor
    // at the name keeps it. An aside already removed (by another start's leftover rule, which removes only an ended holder's)
    // leaves nothing to put back. Either way this start refuses.
    linkBack(directory, path, aside, seen);
    return false;
  }
  // MR-219(3): a start that judged this aside a leftover of an ended holder may have removed it meanwhile.
  try { unlinkSync(aside); } catch (error) { if (codeOf(error) !== "ENOENT") throw error; return false; }
  syncDirectory(directory);
  return true;
}
/**
 * Batch 15 (EMPTY-LEASE-DESIGN-03.md section 2; Astra round 2 point 2, S3): put a set-aside file back at `path` without ever
 * replacing what is there, for both callers of removeEndedLease (the lease takeover, an ended guard in the sweep).
 * 1. link(aside, path): it fails EEXIST onto an existing name, so a successor keeps the name.
 * 2. The name holds the aside's exact identity, with two links. 3. The aside still has that identity; only then is it unlinked
 *    (only the matching aside, never by name alone). 4. The name: the same identity, one link. 5. The folder is synced.
 * Disposition A: the link fails (EEXIST, or no hard links: EPERM, ENOTSUP, EXDEV...): the aside is kept, the name is not
 *   touched, and the refusal names the aside (W6). The holder of the set-aside file is no longer at its name: its next ownership
 *   check refuses; it cannot resume.
 * Disposition B: both names remain (step 2 or 3 found otherwise): nothing is removed; the refusal names the extra name: W7 when
 *   both are verified as one exact regular file with two links, otherwise neutral words that keep both. A stop between steps 1
 *   and 3 leaves the same state; every reader then refuses (single-link check), and the sweep says the same.
 * Steps 4 and 5 failing after the aside's removal: HOST_ROLLBACK_INCOMPLETE (Astra round 3 point 2).
 */
function linkBack(directory: string, path: string, aside: string, seen: ExactId | undefined): void {
  const canonical = basename(path) === GUARD_FILE ? "guard" : "lease";
  // Astra round 3 point 3: only a confirmed ENOENT means a name is gone; a failed look is not.
  const gone = (name: string): boolean => { try { lstatSync(name); return false; } catch (error) { return codeOf(error) === "ENOENT"; } };
  if (seen === undefined) {
    // The aside could not be examined: confirmed gone (another start's leftover rule removed an ended holder's), or not
    // examinable. Not examinable: its identity was never established, so it is not W6 (Astra's implementation review point 3):
    // it is kept, with words that keep it for inspection and give no deletion advice.
    if (gone(aside)) { syncDirectory(directory); return; }
    throw undeterminedRefusal(aside);
  }
  try { linkSync(aside, path); } catch (error) {
    if (codeOf(error) === "ENOENT") {
      if (gone(aside)) { syncDirectory(directory); return; } // removed meanwhile: nothing to put back
      throw undeterminedRefusal(aside); // ENOENT, yet the aside is not confirmed gone: what it is now is not established
    }
    throw asideRefusal(aside); // disposition A (W6): a successor at the name, or no hard links (the aside's identity is known)
  }
  // Steps 2 and 3: both names verified as one exact regular file with exactly two links; otherwise stop with both (neutral words).
  let named: BigIntStats, again: BigIntStats;
  try { named = lstatSync(path, IDENTITY); again = lstatSync(aside, IDENTITY); } catch { throw pairRefusal(canonical, aside, false); }
  if (!(named.isFile() && again.isFile() && sameExact(named, seen) && sameExact(again, seen) && named.nlink === 2n && again.nlink === 2n)) throw pairRefusal(canonical, aside, false);
  try { unlinkSync(aside); } catch {
    // Astra's implementation review point 3: the pair is checked again before W7's step is given; otherwise neutral words.
    let verified = false;
    try { const a = lstatSync(path, IDENTITY), b = lstatSync(aside, IDENTITY); verified = a.isFile() && b.isFile() && sameExact(a, seen) && sameExact(b, seen) && a.nlink === 2n && b.nlink === 2n; } catch { verified = false; }
    throw pairRefusal(canonical, aside, verified);
  }
  // Step 4 (Astra round 3 point 2): the name must hold the same exact file with one link. If it is missing, changed or
  // unreadable, STOP: the name is left as it is, the folder sync is still attempted, and the refusal says the aside was removed
  // and the restoration could not be verified (no W6, no W7, no leftover, no deletion advice, no ownership claim).
  // What this step observes is the name's exact identity (dev, ino) and its link count AT THAT MOMENT, as recorded from the aside.
  // A different file that the file system gave the same identity (an inode number just freed and reused, which some file systems
  // do) cannot be told apart by it: the step then passes, and the caller refuses from what is at the name, as any start does.
  // Size and timestamps are not taken as proof that the original file, or its ownership, was restored (Astra, 12 Dec 2026).
  let failure: string | undefined;
  try { const back = lstatSync(path, IDENTITY); if (!(back.isFile() && sameExact(back, seen) && back.nlink === 1n)) failure = "NAME_CHANGED"; }
  catch (error) { failure = closedCause(error); }
  // Step 5: the folder sync; a failure here is the same disposition.
  try { syncAfterRemoval(directory); } catch (error) { failure ??= closedCause(error); }
  if (failure !== undefined) {
    ownSeam(HOST_LEASE, "at")?.("link-back-incomplete");
    // mayHaveCommitted: the aside's unlink succeeded before this refusal (its effect is "possible", as its row says).
    throw Object.assign(new GatewayError("HOST_ROLLBACK_INCOMPLETE", true, ROLLBACK_INCOMPLETE_DETAIL), { inspectionCause: failure });
  }
  ownSeam(HOST_LEASE, "at")?.("linked-back");
}
/** W6: a set-aside file that could not be put back (disposition A). */
export const LEFTOVER_MESSAGE_ASIDE_KEPT = "A lease file that was set aside could not be put back, because another lease file is now at its name or this file system cannot do it.";
export const LEFTOVER_NEXT_STEP_ASIDE_KEPT = "Nothing was removed. The file named in leftover is kept. Wait for every gateway and operator command for this storage directory to finish; if the file named in leftover is still there, delete it, then start again.";
/** W7 for a pair verified as one exact regular file with exactly two links, naming the actual canonical file (Astra round 3 point 3). */
export const LEFTOVER_MESSAGE_TWO_NAMES = "gateway-host.lock.json and the file named in leftover are two names for one file: a takeover or recovery stopped while putting it back.";
export const LEFTOVER_NEXT_STEP_TWO_NAMES = "Nothing was removed. Stop every gateway and operator command for this storage directory. Check again that gateway-host.lock.json and the file named in leftover are still one file with two names; only then delete the file named in leftover (not gateway-host.lock.json), and start again.";
export const LEFTOVER_MESSAGE_TWO_NAMES_GUARD = "gateway-host.lock.json.guard and the file named in leftover are two names for one file: a takeover or recovery stopped while putting it back.";
export const LEFTOVER_NEXT_STEP_TWO_NAMES_GUARD = "Nothing was removed. Stop every gateway and operator command for this storage directory. Check again that gateway-host.lock.json.guard and the file named in leftover are still one file with two names; only then delete the file named in leftover (not gateway-host.lock.json.guard), and start again.";
/** A pair that could not be verified (a failed look, an unexpected link count, an inexact or different identity): keep both. */
export const LEFTOVER_MESSAGE_PAIR_UNVERIFIED = "gateway-host.lock.json and the file named in leftover could not be verified as two names for one file.";
export const LEFTOVER_MESSAGE_PAIR_UNVERIFIED_GUARD = "gateway-host.lock.json.guard and the file named in leftover could not be verified as two names for one file.";
export const LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED = "Stop every gateway and operator command for this storage directory. How these two entries are related could not be verified, so keep both as they are for inspection by the owner of the storage directory.";
/** Astra's implementation review point 3: a leftover whose relation to the lease and the guard could not be determined (its own
 * look, or a look at a canonical name, failed; or a set-aside whose identity was never established): kept, no deletion advice. */
export const LEFTOVER_MESSAGE_UNDETERMINED = "A temporary lease file from an earlier start or stop is in this storage directory, and what it is, or how it relates to gateway-host.lock.json and gateway-host.lock.json.guard, could not be determined.";
// T19 (1.0.0-rc.3.2, Astra 20261213T232641Z (b)): the leftover refusals' next steps end with the fixed sentence "--confirm-all-stopped
// does not override this leftover check." (recover-dead-host's flag adds authority only for an empty canonical lease).
export const LEFTOVER_NEXT_STEP_UNDETERMINED = "Stop every gateway and operator command for this storage directory and keep the file named in leftover as it is for inspection by the owner of the storage directory. --confirm-all-stopped does not override this leftover check.";
/** The link-back's step 4 or 5 failed after its aside was removed (HOST_ROLLBACK_INCOMPLETE; refusal-rows.ts gives its next step). */
export const ROLLBACK_INCOMPLETE_DETAIL = "A set-aside lease file was linked back to its name. The temporary name was removed, but the original name could not be verified.";
function asideRefusal(aside: string): GatewayError {
  const projection: HostOwnedProjection = { message: LEFTOVER_MESSAGE_ASIDE_KEPT, nextStep: LEFTOVER_NEXT_STEP_ASIDE_KEPT, leftover: basename(aside) };
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection) });
}
function undeterminedRefusal(leftover: string): GatewayError {
  const projection: HostOwnedProjection = { message: LEFTOVER_MESSAGE_UNDETERMINED, nextStep: LEFTOVER_NEXT_STEP_UNDETERMINED, leftover: basename(leftover) };
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection) });
}
function pairRefusal(canonical: "lease" | "guard", aside: string, verified: boolean): GatewayError {
  const message = verified ? (canonical === "guard" ? LEFTOVER_MESSAGE_TWO_NAMES_GUARD : LEFTOVER_MESSAGE_TWO_NAMES) : (canonical === "guard" ? LEFTOVER_MESSAGE_PAIR_UNVERIFIED_GUARD : LEFTOVER_MESSAGE_PAIR_UNVERIFIED);
  const nextStep = verified ? (canonical === "guard" ? LEFTOVER_NEXT_STEP_TWO_NAMES_GUARD : LEFTOVER_NEXT_STEP_TWO_NAMES) : LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED;
  const projection: HostOwnedProjection = { message, nextStep, leftover: basename(aside) };
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection) });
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
/** MR-221 L1: the holder runs on this machine (proven). */
export const HOST_OWNED_NEXT_STEP_RUNNING = "Wait for the recorded holder to finish: its process is running on this machine. Stop that gateway or command first if another one must use this storage directory.";
/** MR-221 L1: a process has the recorded pid here and nothing proves it is another one, so recover-dead-host refuses too. */
export const HOST_OWNED_NEXT_STEP_UNPROVEN = "Wait for the recorded holder to finish. A process on this machine has its process id, and this start cannot prove it is another process (an older lease format, another account's process, or another container, boot or PID namespace), so irontrellis-mcp-ops recover-dead-host refuses it too. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
/** MR-224 N1: the record is of another place (container, boot, PID or time namespace, platform), of an older format, or this machine cannot read its own place: no start or recovery here can judge its pid. */
export const HOST_OWNED_NEXT_STEP_OTHER_PLACE = "Wait for the recorded holder to finish. Its lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id, so neither this start nor irontrellis-mcp-ops recover-dead-host can judge it. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
export const HOST_OWNED_NEXT_STEP_OTHER_HOST = "Wait for the recorded holder to finish. It is recorded on another host: check that process on that host, and recover from that host if it is no longer running. A recovery run on this host cannot remove it.";
export const HOST_OWNED_MESSAGE_UNVERIFIABLE = "Another gateway or pack-at-close operation holds this storage directory, and its lease record cannot be verified.";
export const HOST_OWNED_NEXT_STEP_UNVERIFIABLE = "Stop every gateway and operator command for this storage directory, then have its owner check the directory before starting again. Nothing was removed.";
export type HostOwnedProjection = Readonly<{ message: string; nextStep: string; holder?: Readonly<{ host?: string; pid?: number; started?: string; account?: string }>; leftover?: string }>;
/**
 * MR-219(3): a temporary lease file left in the storage directory by a start or a stop that did not finish (the process ended
 * between two steps). Its name is shown (`leftover`); the writer's record in it, when it can be read, as `holder`.
 */
// MR-221 L2: the record in an `.ended-` file is the earlier holder's, not its writer's: "the process recorded in it".
export const HOST_OWNED_MESSAGE_LEFTOVER = "A temporary lease file from an earlier start or stop is in this storage directory, and the process recorded in it may still be running.";
export const HOST_OWNED_NEXT_STEP_LEFTOVER = "Wait for that process to finish, then start again. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.";
/** The temporary lease names (operations.ts): a takeover's new lease (Windows), an ended lease set aside (POSIX), a released lease (Windows). */
export const LEFTOVER_LEASE = /^gateway-host\.lock\.json\.(?:(?:new|ended|released)-[0-9a-f-]{36}|guard)$/;
/**
 * MR-229 (FABLE-CHECK-MR221-01 N2): the takeover guard. A start that finds a lease takes this file first (exclusive create,
 * holding its own lease record), and only then judges the lease and sets it aside; it removes the guard when it is done.
 * recover-dead-host takes it too (MR-231 G2, G3). So no two takers judge and rename at once. A guard is judged by the same
 * proof rule as the lease: its process provably ended, it is set aside, checked and removed (removeEnded, as the lease);
 * otherwise the start refuses, naming it. Not closed (known issue 117, MR-231 G1): because the guard's name is reused, an
 * ended guard is itself set aside and checked, and with four starts racing after a crash left a guard, two hosts can serve
 * until one's next ownership check; the planned fix is a uuid-named guard.
 */
export const GUARD_FILE = "gateway-host.lock.json.guard";
const publicHost = (host: string): string | undefined => (/^[A-Za-z0-9._-]{1,255}$/.test(host) ? host : undefined);
// MR-217(1)(a): the holder's start time and account, each shown only within its public bound (a version-2 record).
const publicStarted = (value: string | undefined): string | undefined => (value !== undefined && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/.test(value) ? value : undefined);
const publicAccount = (value: string | undefined): string | undefined => (value !== undefined && /^[A-Za-z0-9._@$-][A-Za-z0-9._@$ -]{0,63}$/.test(value) ? value : undefined);
function shownHolder(holder: LockRecord): NonNullable<HostOwnedProjection["holder"]> {
  const host = publicHost(holder.host), pid = Number.isSafeInteger(holder.pid) && holder.pid > 0 ? holder.pid : undefined;
  const started = publicStarted(holder.started), account = publicAccount(holder.account);
  return { ...(host === undefined ? {} : { host }), ...(pid === undefined ? {} : { pid }), ...(started === undefined ? {} : { started }), ...(account === undefined ? {} : { account }) };
}
/**
 * MR-219(3): the same proof rule as for the lease (holderState). Each temporary lease file holds a lease record: the writer's
 * own (a takeover's new lease, a released lease) or the ended holder's that a takeover set aside. When that record's process
 * has provably ended, the file is removed; otherwise, or when the file cannot be read as a record (a start that ended before
 * writing it), the start refuses, naming the file and the record's holder. Removing an aside that a running takeover still
 * uses only makes that takeover refuse (removeEndedLease); a lease is never removed by this rule.
 */
function clearLeftoverLeaseFiles(directory: string): void {
  // Streamed, one name at a time: a record directory can hold thousands of names, and this runs at every lease.
  const found: string[] = [];
  const dir = opendirSync(directory);
  try { for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) if (LEFTOVER_LEASE.test(entry.name)) found.push(entry.name); }
  finally { dir.closeSync(); }
  if (found.length === 0) return;
  // Batch 15: the guard last, so a set-aside second name of the guard is met (and named) before the guard itself.
  found.sort((a, b) => Number(a === GUARD_FILE) - Number(b === GUARD_FILE));
  for (const name of found) {
    const leftover = join(directory, name);
    let record: LockRecord | undefined, ino = 0n, dev = 0n;
    // Astra's implementation review point 3: a failed look is not a confirmed absence. A leftover gone since the listing is
    // skipped; one whose own look fails is kept with words that give no deletion advice.
    try { ({ ino, dev } = lstatSync(leftover, IDENTITY)); } catch (error) { if (codeOf(error) === "ENOENT") continue; throw undeterminedRefusal(leftover); }
    try { record = lockRecord(leftover); } catch { record = undefined; }
    if (record !== undefined && holderState(record) === "ENDED") {
      if (name === GUARD_FILE) {
        // MR-229: the guard's name is reused by every takeover, so an ended one is removed as an ended lease is: set aside,
        // checked, and put back if it was not the one judged.
        ownSeam(HOST_LEASE, "at")?.("guard-judged");
        if (!removeEndedLease(directory, leftover, { ino, dev, nonce: record.nonce }, "guard-aside")) throw leftoverRefusal(name, record);
        continue;
      }
      try { unlinkSync(leftover); } catch (error) { if (codeOf(error) !== "ENOENT") throw error; }
      continue;
    }
    // Batch 15 (design-03 section 2, disposition B): an unreadable leftover that is a second name of the lease (or of the guard)
    // is the two-name state a stopped link-back leaves: named with W7; neither name is removed.
    // Astra round 3 point 3: it names the ACTUAL canonical file (the lease or the guard); W7's step only for a verified pair.
    // W13's ordinary step (delete it) is kept for a leftover established to be independent of both canonical names: each is
    // confirmed absent (ENOENT) or holds another file (a different dev or ino). A failed look at either keeps it, neutrally.
    if (record === undefined) for (const other of [LOCK_FILE, GUARD_FILE]) {
      if (other === name) continue;
      const canonicalPath = join(directory, other);
      let pair: BigIntStats, mine: BigIntStats;
      try { pair = lstatSync(canonicalPath, IDENTITY); } catch (error) { if (codeOf(error) === "ENOENT") continue; throw undeterminedRefusal(leftover); }
      if (pair.ino !== ino || pair.dev !== dev) continue;
      try { mine = lstatSync(leftover, IDENTITY); } catch { throw pairRefusal(other === GUARD_FILE ? "guard" : "lease", leftover, false); }
      const verified = pair.isFile() && mine.isFile() && sameExact(pair, mine) && sameExact(mine, { ino, dev }) && pair.nlink === 2n && mine.nlink === 2n;
      throw pairRefusal(other === GUARD_FILE ? "guard" : "lease", leftover, verified);
    }
    throw leftoverRefusal(name, record);
  }
  syncDirectory(directory);
}
/** The refusal for a temporary lease file (or the takeover guard) whose process has not provably ended, or that cannot be read. */
function leftoverRefusal(name: string, record: LockRecord | undefined): GatewayError {
  const shown = record === undefined ? {} : shownHolder(record);
  // Batch 15 (design-03 section 4): a leftover whose record cannot be read gets W13 ("it cannot be read"), never "the process
  // recorded in it may still be running".
  const projection: HostOwnedProjection = record === undefined ? { message: LEFTOVER_MESSAGE_UNREADABLE, nextStep: LEFTOVER_NEXT_STEP_UNREADABLE, leftover: name }
    : { message: HOST_OWNED_MESSAGE_LEFTOVER, nextStep: HOST_OWNED_NEXT_STEP_LEFTOVER, ...(Object.keys(shown).length === 0 ? {} : { holder: shown }), leftover: name };
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection) });
}
/**
 * MR-229: take the takeover guard (exclusive create, this start's own lease record with its own nonce). A guard already there
 * was created after this start's leftover sweep, by a start that is taking a lease over now: this start refuses, naming it.
 * Resolves the release, which removes the guard only while it is still this start's (same file, same nonce).
 */
function takeGuard(directory: string, value: LockRecord): () => void {
  const path = join(directory, GUARD_FILE), record: LockRecord = { ...value, nonce: randomUUID() };
  try { durableCreate(path, record); } catch (error) {
    // Batch 15: a name whose ownership cannot be established right after the create (Core's ELOOP, UNEXAMINED) is the guard's
    // own stable refusal; another file confirmed at the name (MISMATCH) is a name conflict, as EEXIST; a link at the name, and
    // any other error, are left as they are.
    if (ownershipNotEstablished(error)) throw notEstablishedRefusal(true, error);
    if (codeOf(error) !== "EEXIST" && !nameMismatch(error)) throw error;
    let holder: LockRecord | undefined;
    try { holder = lockRecord(path); } catch { holder = undefined; }
    throw leftoverRefusal(GUARD_FILE, holder);
  }
  let ino: bigint, dev: bigint;
  try { ({ ino, dev } = lstatSync(path, IDENTITY)); } catch { throw leftoverRefusal(GUARD_FILE, undefined); }
  // Batch 15 (design-02 S4, kept by design-03): the guard at the name holds THIS command's own record (its nonce), so another
  // command's guard put there after the create is never adopted. It refuses, naming the guard and the holder read from it.
  let holder: LockRecord | undefined;
  try { holder = lockRecord(path); } catch { holder = undefined; }
  if (holder?.nonce !== record.nonce) throw leftoverRefusal(GUARD_FILE, holder);
  return () => {
    try { const named = lstatSync(path, IDENTITY); if (named.ino === ino && named.dev === dev && windowsInoExact(named.dev, named.ino) && lockRecord(path).nonce === record.nonce) { unlinkSync(path); syncDirectory(directory); } }
    catch { /* gone, or not this start's: nothing of this start's to remove */ }
  };
}
function hostAlreadyOwned(path: string): GatewayError {
  // Batch 15 (design-03 section 4): the words follow the class of what is at the name. Only a supported record (class A) names
  // a holder; every other class has its own fixed words, which claim no holder (HOST_OWNED_MESSAGE_UNVERIFIABLE is no longer used).
  const judged = classifyLease(path);
  let projection: HostOwnedProjection;
  if (judged.kind === "RECORD") {
    const holder = judged.record;
    const shown = shownHolder(holder);
    // MR-221 L1: the next step follows what this start can say about the holder.
    const verdict = holderVerdict(holder);
    const nextStep = verdict === "OTHER_HOST" ? HOST_OWNED_NEXT_STEP_OTHER_HOST : verdict === "RUNNING" ? HOST_OWNED_NEXT_STEP_RUNNING : verdict === "UNPROVEN_PRESENT" ? HOST_OWNED_NEXT_STEP_UNPROVEN : verdict === "OTHER_PLACE" ? HOST_OWNED_NEXT_STEP_OTHER_PLACE : HOST_OWNED_NEXT_STEP_SAME_HOST;
    projection = { message: HOST_OWNED_MESSAGE, nextStep, ...(Object.keys(shown).length === 0 ? {} : { holder: shown }) };
  } else projection = classProjection(judged);
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection), ...(judged.kind === "NOT_EXAMINED" ? { inspectionCause: judged.causeCode } : {}) });
}
/**
 * Batch 15 (Astra 20261211T210100Z point 5, 20261211T213015Z point 3): Core's openNewFileAtName refuses with ELOOP when, right
 * after the exclusive create, the name (examined without following) is not the file it created, and says which (nameState,
 * packages/core/src/platform.ts notTheNewFile):
 * - "LINK": a symbolic link is at the name, with `strayTarget` when its target can be read. Left as it is: the link refusal.
 * - "MISMATCH": the name was examined and holds another file. A confirmed name conflict, refused as EEXIST is: the refusal
 *   reads the record at the name and names its holder when it can (nameMismatch).
 * - "UNEXAMINED": the look at the name failed (Core keeps its error as `cause` and its code as the closed token `causeCode`).
 *   This command could not establish that it owns the file it created; nothing was written to it. No holder is claimed; the
 *   code travels as the refusal's closed field `inspectionCause` (ownershipNotEstablished). An ELOOP without strayTarget and
 *   without a nameState (an older Core) is read the same way.
 * Neither refusal grants anything: no file is removed or taken over. Every other error is left as it is.
 */
const nameStateOf = (error: unknown): unknown => (codeOf(error) === "ELOOP" ? (error as { nameState?: unknown }).nameState : undefined);
/** A confirmed conflicting object at the name (Core's MISMATCH): refused as EEXIST is. The decision is on nameState only. */
function nameMismatch(error: unknown): boolean {
  return nameStateOf(error) === "MISMATCH";
}
/**
 * Core's UNEXAMINED, or an untagged ELOOP from an older Core (no nameState, no syscall, no strayTarget): ownership could not be
 * established. LINK (with or without a target), MISMATCH, an untagged ELOOP of the system's own open (it has a syscall), and an
 * older Core's untagged link refusal (it names strayTarget) are not (design-03 section 1).
 */
function ownershipNotEstablished(error: unknown): boolean {
  if (codeOf(error) !== "ELOOP") return false;
  const state = nameStateOf(error);
  if (state !== undefined) return state === "UNEXAMINED";
  const untagged = error as { syscall?: unknown; strayTarget?: unknown };
  return untagged.syscall === undefined && untagged.strayTarget === undefined;
}
/** Batch 15: the lease's create could not establish that this start owns the file it created (ownershipNotEstablished). */
export const HOST_OWNED_MESSAGE_NOT_ESTABLISHED = "This start could not establish that it owns this storage directory's lease file, gateway-host.lock.json: right after creating it, the name held another file or could not be examined. Nothing was written to it.";
export const HOST_OWNED_NEXT_STEP_NOT_ESTABLISHED = "Nothing was removed. Wait for any other gateway or operator command for this storage directory to finish, then start again. If this refusal repeats while none is running, have the owner of the storage directory check gateway-host.lock.json before anything is removed.";
/** Batch 15: the takeover guard's create (a takeover, or recover-dead-host) could not establish that this command holds it. */
export const GUARD_MESSAGE_NOT_ESTABLISHED = "This command could not establish that it holds this storage directory's takeover guard, the file named in leftover: right after creating it, the name held another file or could not be examined. Nothing was written to it.";
export const GUARD_NEXT_STEP_NOT_ESTABLISHED = "Nothing was removed. Wait for any other gateway or operator command for this storage directory to finish, then run this command again. If this refusal repeats while none is running, have the owner of the storage directory check the file named in leftover before anything is removed.";
/** The stable refusal for ownershipNotEstablished: HOST_ALREADY_OWNED with fixed words; the guard's names its file (leftover).
 * The failed look's code (Core's closed causeCode token, e.g. "EACCES") travels as the closed field `inspectionCause`; it is
 * never part of the words, and the error object itself is not carried (refusal-scan MR-193). */
function notEstablishedRefusal(guard: boolean, error: unknown): GatewayError {
  const projection: HostOwnedProjection = guard ? { message: GUARD_MESSAGE_NOT_ESTABLISHED, nextStep: GUARD_NEXT_STEP_NOT_ESTABLISHED, leftover: GUARD_FILE } : { message: HOST_OWNED_MESSAGE_NOT_ESTABLISHED, nextStep: HOST_OWNED_NEXT_STEP_NOT_ESTABLISHED };
  // Astra's implementation review point 4: always present, from the fixed vocabulary, "UNKNOWN" when Core gave none or another.
  const inspectionCause = closedToken((error as { causeCode?: unknown }).causeCode);
  return Object.assign(new GatewayError("HOST_ALREADY_OWNED", false, projection.message), { hostOwned: Object.freeze(projection), inspectionCause });
}
/** The bounded operator projection a HOST_ALREADY_OWNED refusal carries (undefined for any other error). */
export function hostOwnedProjection(error: unknown): HostOwnedProjection | undefined {
  if (codeOf(error) !== "HOST_ALREADY_OWNED") return undefined;
  const p = (error as { hostOwned?: unknown } | null)?.hostOwned;
  return p !== null && typeof p === "object" ? (p as HostOwnedProjection) : undefined;
}

/**
 * Batch 15 (EMPTY-LEASE-DESIGN-03.md section 4; Astra round 3, 20261211T222945Z): what is at a lease's name, judged on the
 * opened object (opened without following a link, non-blocking). One class each, one refusal each:
 *   RECORD (A): a supported lease record (lockRecord's checks): today's verdicts, unchanged.
 *   INVALID_SCHEMA (B): strict JSON that lockRecord rejects ("{}", another version, a bad pid, an extra field).
 *   EMPTY (C): 0 bytes, a private single-link regular file owned by this account (POSIX), read 0 bytes, the name the same file.
 *   UNREADABLE (D): not empty and not strict JSON, the parser's structural limits included (depth, nodes, a duplicate key, UTF-8).
 *   PROPERTY (E): not a private single-link regular file, or over the size limit (checked before any parse).
 *   NOT_EXAMINED (F): the open, fstat, read or look failed for another reason; its code is kept as a closed token.
 *   CHANGED (G): the file changed while it was read, or the name stopped holding it.
 *   ABSENT: nothing at the name (ENOENT at the open; recover-dead-host keeps its earlier error for it).
 */
type ExactId = Readonly<{ ino: bigint; dev: bigint }>;
type LeaseClass =
  | Readonly<{ kind: "RECORD"; record: LockRecord; identity: ExactId }>
  | Readonly<{ kind: "INVALID_SCHEMA" }>
  | Readonly<{ kind: "EMPTY"; identity: ExactId; mtimeNs: bigint }>
  | Readonly<{ kind: "UNREADABLE" }>
  | Readonly<{ kind: "PROPERTY"; detail: string }>
  | Readonly<{ kind: "NOT_EXAMINED"; causeCode: string }>
  | Readonly<{ kind: "CHANGED" }>
  | Readonly<{ kind: "ABSENT"; error: unknown }>;
const LEASE_LIMIT = 131072;
const NO_FOLLOW = (fsConstants.O_NOFOLLOW as number | undefined) ?? 0, NON_BLOCKING = (fsConstants.O_NONBLOCK as number | undefined) ?? 0;
/**
 * The closed vocabulary of inspectionCause (Astra's implementation review point 4): the system's own error codes a look or a
 * create can give, and this file's own findings. Anything else, or nothing, is the fixed fallback "UNKNOWN". Never a message.
 */
const CAUSE_TOKENS: ReadonlySet<string> = new Set(["EACCES", "EPERM", "EBUSY", "EIO", "ENOENT", "ENOTDIR", "ELOOP", "EMLINK", "EMFILE", "ENFILE", "ENOSPC", "EROFS", "EINVAL", "EAGAIN", "EINTR", "ENOTSUP", "EXDEV", "ENAMETOOLONG", "ETIMEDOUT", "EBADF",
  "NAME_CHANGED", "NAME_STILL_PRESENT", "IDENTITY_NOT_EXACT", "CLOSE_FAILED"]);
const closedToken = (value: unknown): string => (typeof value === "string" && CAUSE_TOKENS.has(value) ? value : "UNKNOWN");
const closedCause = (error: unknown): string => closedToken(codeOf(error));
/** Whether two exact (bigint) identities are one file: equal dev and ino, and on Windows the id judged exact (MR-267). */
export function sameExactIdentity(s: ExactId, id: ExactId): boolean { return s.ino === id.ino && s.dev === id.dev && windowsInoExact(s.dev, s.ino); }
const sameExact = sameExactIdentity;
/** Class E's property, in privateFileProblem's fixed words (data.ts); undefined when there is none. */
function leaseFileProblem(s: BigIntStats): string | undefined {
  if (!s.isFile()) return "is not a regular file";
  if (s.nlink !== 1n) return `has ${s.nlink} hard links; it must have exactly one`;
  if (!isPrivateMode(Number(s.mode))) return `has mode 0${(Number(s.mode) & 0o777).toString(8).padStart(3, "0")}; it must be owner-only (0600)`;
  if (s.size > BigInt(LEASE_LIMIT)) return `is ${s.size} bytes; the limit is ${LEASE_LIMIT} bytes`;
  return undefined;
}
function classifyLease(path: string): LeaseClass {
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW | NON_BLOCKING); } catch (error) {
    const code = codeOf(error);
    if (code === "ENOENT") return { kind: "ABSENT", error };
    if (code === "ELOOP" || code === "EMLINK") return { kind: "PROPERTY", detail: "is a symbolic link" };
    return { kind: "NOT_EXAMINED", causeCode: closedCause(error) };
  }
  try {
    let held: BigIntStats;
    try { held = fstatSync(fd, IDENTITY); } catch (error) { return { kind: "NOT_EXAMINED", causeCode: closedCause(error) }; }
    const problem = leaseFileProblem(held);
    if (problem !== undefined) return { kind: "PROPERTY", detail: problem };
    let bytes: Buffer, after: BigIntStats, named: BigIntStats;
    // The bytes go to the borrowing parser, so they are read into dedicated storage (R05, staging-buffer.ts), as readPrivate does.
    try { bytes = dedicatedRead(readFileSync(fd)); after = fstatSync(fd, IDENTITY); } catch (error) { return { kind: "NOT_EXAMINED", causeCode: closedCause(error) }; }
    try { named = lstatSync(path, IDENTITY); } catch (error) { return codeOf(error) === "ENOENT" ? { kind: "CHANGED" } : { kind: "NOT_EXAMINED", causeCode: closedCause(error) }; }
    // Windows: the open follows a link at the name; the look does not.
    if (named.isSymbolicLink()) return { kind: "PROPERTY", detail: "is a symbolic link" };
    if (BigInt(bytes.length) !== held.size || after.size !== held.size || after.mtimeNs !== held.mtimeNs || after.ctimeNs !== held.ctimeNs || named.ino !== held.ino || named.dev !== held.dev) return { kind: "CHANGED" };
    if (!windowsInoExact(held.dev, held.ino)) return { kind: "NOT_EXAMINED", causeCode: "IDENTITY_NOT_EXACT" };
    const identity: ExactId = { ino: held.ino, dev: held.dev };
    if (bytes.length === 0) {
      // Design-02 section 2: an EMPTY lease is also this account's own file (POSIX). Only the empty case checks the owner, so a
      // supported record's verdict stays as before (Astra round 3).
      const uid = process.getuid?.();
      if (process.platform !== "win32" && uid !== undefined && held.uid !== BigInt(uid)) return { kind: "PROPERTY", detail: "is owned by another account" };
      return { kind: "EMPTY", identity, mtimeNs: held.mtimeNs };
    }
    let raw: unknown;
    try { raw = parseStrictJson(bytes, { maxBytes: LEASE_LIMIT, maxDepth: 24, maxNodes: 8192 }); } catch { return { kind: "UNREADABLE" }; }
    try { return { kind: "RECORD", record: lockRecordOf(raw), identity }; } catch { return { kind: "INVALID_SCHEMA" }; }
  } finally { closeSync(fd); }
}
// Design-03 section 6, the operator's words for a lease that is not a supported record (W1, W8 to W13), and this change's own.
export const HOST_OWNED_MESSAGE_EMPTY = "This storage directory's lease file, gateway-host.lock.json, is empty. A gateway that is starting leaves it empty for a moment; this start cannot tell whether one is.";
export const HOST_OWNED_NEXT_STEP_EMPTY = "Nothing was removed. Wait a few seconds and start again. If it is still refused, stop every gateway and operator command for this storage directory, run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory> --confirm-all-stopped`, then start again.";
export const HOST_OWNED_MESSAGE_RECORD_INVALID = "This storage directory's lease file, gateway-host.lock.json, holds JSON that is not a lease record this gateway can read (it may be from another version of the gateway).";
export const HOST_OWNED_NEXT_STEP_RECORD_INVALID = "Nothing was removed. If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again.";
export const HOST_OWNED_MESSAGE_UNREADABLE = "This storage directory's lease file, gateway-host.lock.json, is not empty and cannot be read as a lease.";
export const HOST_OWNED_NEXT_STEP_UNREADABLE = "Nothing was removed. Stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again.";
export const HOST_OWNED_NEXT_STEP_PROPERTY = "Nothing was removed. Stop every gateway and operator command for this storage directory and have its owner check gateway-host.lock.json; delete or repair it, then start again.";
export const HOST_OWNED_MESSAGE_NOT_EXAMINED = "This storage directory's lease file, gateway-host.lock.json, could not be examined.";
export const HOST_OWNED_NEXT_STEP_NOT_EXAMINED = "Nothing was removed. Check that this account can read the storage directory and that no other program holds the file, then try again.";
export const HOST_OWNED_MESSAGE_CHANGED = "This storage directory's lease file, gateway-host.lock.json, changed while it was being checked.";
export const HOST_OWNED_NEXT_STEP_CHANGED = "Nothing was removed. Something is still using this storage directory: wait for it to finish or stop it, then try again.";
export const LEFTOVER_MESSAGE_UNREADABLE = "A temporary lease file from an earlier start or stop is in this storage directory, and it cannot be read.";
export const LEFTOVER_NEXT_STEP_UNREADABLE = "Nothing was removed. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.";
/** W1r: recover-dead-host and an EMPTY lease without --confirm-all-stopped (the row's next step; refusal-rows.ts holds the same text). */
export const LEASE_UNFINISHED_NEXT_STEP = "Nothing was removed. gateway-host.lock.json is empty, and a gateway that is starting leaves it empty for a moment, so it is removed only when you confirm that nothing is running. Stop every gateway and operator command for this storage directory, then run recover-dead-host again with --confirm-all-stopped.";
/** W4 (Windows): the exclusive claim was refused; no holder is known. */
export const EXCLUSIVE_ACCESS_DETAIL = "Exclusive access to gateway-host.lock.json could not be established.";
export const EXCLUSIVE_ACCESS_NEXT_STEP = "Nothing was removed. Exclusive access to gateway-host.lock.json could not be established: another program may have it open, or access was refused. Close any program that may use this storage directory (a gateway, an operator command, a backup or virus scanner), then run the command again.";
/** W3 (Windows), amended (Astra round 3): it never advises deleting a lease whose contents could not be established. */
export const EXCLUSION_UNPROVEN_MESSAGE = "This storage directory is not on a local fixed NTFS volume, or this computer did not show there that exclusive access to a file can be established, so recover-dead-host does not remove the lease here.";
export const EXCLUSION_UNPROVEN_NEXT_STEP = "Nothing was removed. Stop every gateway and operator command for this storage directory, then have the owner of the storage directory check gateway-host.lock.json before anything else is done with it.";
/** W5: the removal happened and could not be confirmed on disk. */
export const RECOVERY_INCOMPLETE_DETAIL = "The empty lease file was removed, but the removal could not be confirmed on disk. Run the command again: if gateway-host.lock.json is no longer there, start the gateway.";
/** The class's words at a start (HOST_ALREADY_OWNED's projection) for any class but RECORD. */
function classProjection(judged: Exclude<LeaseClass, { kind: "RECORD" }>): HostOwnedProjection {
  switch (judged.kind) {
    case "EMPTY": return { message: HOST_OWNED_MESSAGE_EMPTY, nextStep: HOST_OWNED_NEXT_STEP_EMPTY };
    case "INVALID_SCHEMA": return { message: HOST_OWNED_MESSAGE_RECORD_INVALID, nextStep: HOST_OWNED_NEXT_STEP_RECORD_INVALID };
    case "UNREADABLE": return { message: HOST_OWNED_MESSAGE_UNREADABLE, nextStep: HOST_OWNED_NEXT_STEP_UNREADABLE };
    case "PROPERTY": return { message: `This storage directory's lease file, gateway-host.lock.json, is not a private regular file (${judged.detail}).`, nextStep: HOST_OWNED_NEXT_STEP_PROPERTY };
    case "NOT_EXAMINED": return { message: HOST_OWNED_MESSAGE_NOT_EXAMINED, nextStep: HOST_OWNED_NEXT_STEP_NOT_EXAMINED };
    default: return { message: HOST_OWNED_MESSAGE_CHANGED, nextStep: HOST_OWNED_NEXT_STEP_CHANGED };
  }
}
/** recover-dead-host's refusal for a lease it does not remove: HOST_RECOVERY_UNVERIFIED with the class's reason and words. */
function recoveryRefusal(reason: string, detail: string, inspectionCause?: string): GatewayError {
  return Object.assign(new GatewayError("HOST_RECOVERY_UNVERIFIED", false, detail, reason), inspectionCause === undefined ? {} : { inspectionCause });
}
// mayHaveCommitted: an unlink succeeded before this refusal (its effect is "possible", as its row says).
const recoveryIncomplete = (failure: string): GatewayError => Object.assign(new GatewayError("HOST_RECOVERY_INCOMPLETE", true, RECOVERY_INCOMPLETE_DETAIL), { inspectionCause: failure });
/** The folder sync after a removal (a lease's, or a link-back's aside). A test seam runs first and may throw (a failed sync, T22). */
function syncAfterRemoval(directory: string): void {
  ownSeam(HOST_LEASE, "beforeSync")?.(directory);
  syncDirectory(directory);
}

/** A process ownership guard for one record directory; it is not core authority or a distributed lock. */
/**
 * MR-217(1)(a): a lease whose recorded holder on this host has provably ended (holderState) is taken over; any other lease
 * refuses HOST_ALREADY_OWNED naming its holder (host, pid, start time, account) and the next step. On Windows the holder keeps
 * its lease open while it runs (the system closes it when the process ends, however it ends), and the lease is created and
 * taken over only by replacing its name with an open file, which Windows refuses while another process has the lease open: so
 * there a running holder is never replaced, even when its pid alone proves nothing.
 */
/** This process's own lease record, with a fresh nonce (a lease, or the takeover guard). */
function ownLeaseRecord(): LockRecord {
  const own = processIdentity(process.pid);
  return { version: LEASE_V2, host: hostname(), pid: process.pid, nonce: randomUUID(), started: new Date(Date.now() - Math.round(process.uptime() * 1000)).toISOString(), account: accountName(), ...(own === undefined ? {} : { identity: own }), place: hostPlace() };
}
export function acquireHostLease(storage: string): HostLease {
  const directory = privateDirectory(storage), path = join(directory, LOCK_FILE);
  clearLeftoverLeaseFiles(directory);
  ownSeam(HOST_LEASE, "at")?.("swept");
  const value = ownLeaseRecord();
  let held: number | undefined;
  if (process.platform === "win32") {
    let existing: LockRecord | undefined;
    if (existsSync(path)) {
      try { existing = lockRecord(path); } catch { throw hostAlreadyOwned(path); }
      // MR-221 H1: only a version-2 lease of this host name, platform and machine is ever taken over (holderState checks the
      // same before the pid). MR-221 M2: a running holder keeps its lease open, and replacing it is refused while it is open;
      // that is how Windows and today's Node behave, not a promise, so this start first proves it in its own folder.
      // MR-224 N4: without the proof it never takes a lease over: nothing would tie its replace to the lease it judged.
      if (existing.host !== hostname() || existing.version !== LEASE_V2 || !placeMatches(existing.place, hostPlace())) throw hostAlreadyOwned(path);
      if (!replaceOfOpenFileRefused(directory, value)) throw hostAlreadyOwned(path);
      ownSeam(HOST_LEASE, "at")?.("judged");
    }
    if (existing === undefined) {
      // Created open: the name appears with the holder's handle already on it (a name linked to an open file is not protected).
      let fd: number;
      try { fd = openNewFileAtName(path, 0o600, "wx+"); } // batch 15
      catch (error) { if (codeOf(error) === "EEXIST" || nameMismatch(error)) throw hostAlreadyOwned(path); if (ownershipNotEstablished(error)) throw notEstablishedRefusal(false, error); throw error; }
      // Batch 15 (design-03 section 3c): a write or fsync failure keeps the path (never unlinked by name) and throws the original
      // error; the next start then judges what is preserved (an EMPTY lease: W1; recovery with --confirm-all-stopped).
      try { writeFileSync(fd, Buffer.from(JSON.stringify(value))); fsyncSync(fd); } catch (error) { try { closeSync(fd); } catch { /* secondary: the write's error stands */ } throw error; }
      held = fd;
    } else {
      // T19 (1.0.0-rc.3.2): a write or fsync failure of this candidate removes it only on GW4's full proof (removeFailedCandidate);
      // the original error is thrown, with what happened to the candidate (the start's refusal says it in fixed words).
      const { fd, temporary } = writeHeldLease(path, value, (failed, opened) => removeFailedCandidate(directory, failed, opened, value.nonce));
      try { renameSync(temporary, path); } catch (error) {
        // Batch 15, GW4 (Astra 20261213T044201Z): the contender accounts for its own failed attempt. The candidate it created
        // holds its own live record, which the leftover rule would refuse at its next start or recovery, even after the holder
        // has gone; it removes that file only, proven by identity, and keeps a name it cannot prove (removeOwnCandidate).
        removeOwnCandidate(directory, temporary, fd, value.nonce);
        if (SHARING_REFUSED.has(codeOf(error) ?? "")) throw hostAlreadyOwned(path);
        throw error;
      }
      held = fd;
    }
  } else if (existsSync(path)) {
    // MR-229: judge, set aside and replace under the takeover guard (POSIX; on Windows the takeover is one replace of a file
    // no running holder has open, with nothing set aside).
    const releaseGuard = takeGuard(directory, value);
    try {
      ownSeam(HOST_LEASE, "at")?.("guarded");
      let judged: LockRecord, ino: bigint, dev: bigint;
      try { ({ ino, dev } = lstatSync(path, IDENTITY)); judged = lockRecord(path); } catch { throw hostAlreadyOwned(path); }
      if (holderState(judged) !== "ENDED") throw hostAlreadyOwned(path);
      ownSeam(HOST_LEASE, "at")?.("judged");
      if (!removeEndedLease(directory, path, { ino, dev, nonce: judged.nonce })) throw hostAlreadyOwned(path);
      try { durableCreate(path, value); } catch (error) { if (codeOf(error) === "EEXIST" || nameMismatch(error)) throw hostAlreadyOwned(path); if (ownershipNotEstablished(error)) throw notEstablishedRefusal(false, error); throw error; }
    } finally { releaseGuard(); }
  } else {
    try { durableCreate(path, value); } catch (error) { if (codeOf(error) === "EEXIST" || nameMismatch(error)) throw hostAlreadyOwned(path); if (ownershipNotEstablished(error)) throw notEstablishedRefusal(false, error); throw error; }
  }
  ownSeam(HOST_LEASE, "at")?.("created");
  // MR-224 N3: the name may already hold another lease here (a takeover put an older live holder's back): a refusal, never a
  // raw file error, and the held handle is closed.
  let identity: Readonly<{ ino: bigint; dev: bigint }>;
  try { identity = lstatSync(path, IDENTITY); } catch { if (held !== undefined) closeSync(held); throw hostAlreadyOwned(path); }
  let closed = false;
  const assertOwned = (): void => {
    check(!closed, "HOST_NOT_OWNED");
    // MR-221 M1: a lease that is missing, being moved, or unreadable at this moment is not owned (never a raw file error).
    let owned = false;
    try { const named = lstatSync(path, IDENTITY); owned = named.ino === identity.ino && named.dev === identity.dev && windowsInoExact(named.dev, named.ino) && lockRecord(path).nonce === value.nonce; } catch { owned = false; }
    check(owned, "HOST_NOT_OWNED");
  };
  // MR-221 M1: every acquire ends by checking that the name still holds this lease (a concurrent takeover may have put an older
  // live holder's lease back over it); if not, the start refuses and leaves the name alone.
  try { assertOwned(); } catch { if (held !== undefined) closeSync(held); throw hostAlreadyOwned(path); }
  return Object.freeze({
    assertOwned, directory,
    release() {
      if (closed) return;
      assertOwned();
      if (held === undefined) unlinkSync(path);
      else {
        // The name goes first, while the lease is still open, so no start can replace it in between; then it is closed.
        const aside = `${path}.released-${randomUUID()}`;
        renameSync(path, aside); closeSync(held); unlinkSync(aside);
      }
      syncDirectory(directory); closed = true;
    },
  });
}

/**
 * Explicit operator action: remove only a same-host lease whose PID provably no longer exists, or (batch 15, design-03) an EMPTY
 * lease when the operator states with --confirm-all-stopped that every gateway, operator command and maintenance tool for this
 * storage directory is stopped (W2). Every other lease that is not a supported record is refused with its class's reason.
 */
export type RecoverDeadHostOptions = Readonly<{ confirmAllStopped?: boolean }>;
export function recoverDeadHost(storage: string, options: RecoverDeadHostOptions = {}) {
  const directory = privateDirectory(storage);
  // MR-231 G2, G3: recovery removes a lease under the takeover guard, as a takeover replaces one: no start judges, sets
  // aside or replaces the lease while it checks and removes it, and it never removes a lease a start has just put there.
  // Leftovers (an ended guard included) are handled by the same rule as a start's first.
  clearLeftoverLeaseFiles(directory);
  const own = ownLeaseRecord();
  const releaseGuard = takeGuard(directory, own);
  try {
    ownSeam(HOST_LEASE, "at")?.("recovering");
    return recoverUnderGuard(directory, options.confirmAllStopped === true, own);
  } finally { releaseGuard(); }
}
function recoverUnderGuard(directory: string, confirmed: boolean, own: LockRecord) {
  const path = join(directory, LOCK_FILE);
  // Batch 15 (design-03 section 4): the class of what is at the name, judged on the opened object. Only class C (EMPTY) is new
  // behaviour; a supported record goes the earlier way below, unchanged (Astra round 3).
  const judged = classifyLease(path);
  if (judged.kind === "ABSENT") throw judged.error;
  // Class E keeps its earlier refusal (design-03 section 4: "as today"): the record read gives it (a link at the name: the open's
  // ELOOP; otherwise STORAGE_UNAVAILABLE with privateFileProblem's detail). A file that has become a record meanwhile takes the
  // record path below, as before.
  if (judged.kind === "PROPERTY") lockRecord(path);
  if (judged.kind === "INVALID_SCHEMA") throw recoveryRefusal("LEASE_RECORD_INVALID", HOST_OWNED_MESSAGE_RECORD_INVALID);
  if (judged.kind === "UNREADABLE") throw recoveryRefusal("LEASE_UNREADABLE", HOST_OWNED_MESSAGE_UNREADABLE);
  if (judged.kind === "NOT_EXAMINED") throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, judged.causeCode);
  if (judged.kind === "CHANGED") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
  if (judged.kind === "EMPTY") {
    if (!confirmed) throw recoveryRefusal("LEASE_UNFINISHED", HOST_OWNED_MESSAGE_EMPTY);
    return process.platform === "win32" ? removeEmptyLeaseWindows(directory, path, judged, own) : removeEmptyLeasePosix(directory, path, judged);
  }
  const value = lockRecord(path), identity = lstatSync(path, IDENTITY);
  check(value.host === hostname(), "HOST_RECOVERY_UNVERIFIED");
  // MR-224 N1: the same place check as a start's: a process id is checked only in the process table it was recorded in.
  check(value.version === LEASE_V2 && placeMatches(value.place, hostPlace()), "HOST_RECOVERY_UNVERIFIED", "the lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id: its process id cannot be checked here", "PLACE_UNPROVEN");
  let absent = false;
  try { process.kill(value.pid, 0); } catch (error) { check(codeOf(error) === "ESRCH", "HOST_RECOVERY_UNVERIFIED"); absent = true; }
  check(absent, "HOST_STILL_RUNNING");
  const current = lstatSync(path, IDENTITY);
  check(current.ino === identity.ino && current.dev === identity.dev && windowsInoExact(current.dev, current.ino) && lockRecord(path).nonce === value.nonce, "HOST_RECOVERY_UNVERIFIED");
  unlinkSync(path);
  syncDirectory(directory);
  return { status: "DEAD_HOST_LEASE_REMOVED" as const, historyChanged: false as const, authorityChanged: false as const };
}
type EmptyLease = Extract<LeaseClass, { kind: "EMPTY" }>;
const UNFINISHED_LEASE_REMOVED = (): { status: "UNFINISHED_LEASE_REMOVED"; historyChanged: false; authorityChanged: false } => ({ status: "UNFINISHED_LEASE_REMOVED", historyChanged: false, authorityChanged: false });
/**
 * Batch 15, POSIX (design-02 section 3 steps 4 to 7; design-03 sections 2 and 4): the operator's statement plus the guard is the
 * exclusion. The checks read through one descriptor held across the set-aside. The lease is renamed aside (no writer can publish
 * that file any more: publication needs the name), checked there (the same file, still empty, unchanged mtime, 0 bytes read),
 * and only then unlinked. A failed check links it back without replacing anything (linkBack) and refuses LEASE_CHANGED. The
 * removal is reported only after the folder sync and a look that finds the aside's name gone (ENOENT); a failure after the
 * unlink is HOST_RECOVERY_INCOMPLETE (W5), never "Nothing was removed".
 */
function removeEmptyLeasePosix(directory: string, path: string, judged: EmptyLease) {
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW | NON_BLOCKING); } catch (error) {
    if (codeOf(error) === "ENOENT") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
    throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, closedCause(error));
  }
  try {
    // Astra's implementation review point 1: the FULL EMPTY predicate (owner and private mode included) established on the
    // reopened object, and checked again on the same held descriptor at the aside.
    const first = emptyOnDescriptor(fd, judged);
    if (first !== "EMPTY") throw first === "CHANGED" ? recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED) : recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, first.notExamined);
    const aside = `${path}.ended-${randomUUID()}`;
    try { renameSync(path, aside); } catch (error) { if (codeOf(error) === "ENOENT") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED); throw error; }
    ownSeam(HOST_LEASE, "at")?.("recover-aside");
    let seen: ExactId | undefined, verdict: EmptyCheck;
    try {
      const s = lstatSync(aside, IDENTITY);
      seen = { ino: s.ino, dev: s.dev };
      verdict = s.isFile() && s.nlink === 1n && sameExact(s, judged.identity) ? emptyOnDescriptor(fd, judged) : "CHANGED";
    } catch (error) { verdict = { notExamined: closedCause(error) }; }
    ownSeam(HOST_LEASE, "at")?.("recover-verified");
    if (verdict !== "EMPTY") {
      linkBack(directory, path, aside, seen);
      throw verdict === "CHANGED" ? recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED) : recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, verdict.notExamined);
    }
    try { unlinkSync(aside); } catch (error) { linkBack(directory, path, aside, seen); throw error; }
    ownSeam(HOST_LEASE, "at")?.("recover-removed");
    let failure: string | undefined;
    try { syncAfterRemoval(directory); } catch (error) { failure = closedCause(error); }
    if (failure === undefined) { try { lstatSync(aside); failure = "NAME_STILL_PRESENT"; } catch (error) { if (codeOf(error) !== "ENOENT") failure = closedCause(error); } }
    if (failure !== undefined) throw recoveryIncomplete(failure);
    return UNFINISHED_LEASE_REMOVED();
  } finally { try { closeSync(fd); } catch { /* secondary: the outcome above stands */ } }
}
/** The EMPTY predicate on an open descriptor: CHANGED when it does not hold, notExamined (a closed cause) when a look failed. */
type EmptyCheck = "EMPTY" | "CHANGED" | Readonly<{ notExamined: string }>;
/**
 * Design-02 section 2 on a held descriptor (Astra's implementation review point 1): a private single-link regular file (owner-only
 * mode, this account's own on POSIX) of size 0, with the judged exact identity and mtime, from which a bounded ONE-byte read
 * returns nothing. A failed look is never reported as a change.
 */
function emptyOnDescriptor(fd: number, judged: EmptyLease): EmptyCheck {
  let s: BigIntStats;
  try { s = fstatSync(fd, IDENTITY); } catch (error) { return { notExamined: closedCause(error) }; }
  const uid = process.getuid?.();
  const ownedHere = process.platform === "win32" || uid === undefined || s.uid === BigInt(uid);
  if (leaseFileProblem(s) !== undefined || !ownedHere || s.size !== 0n || !sameExact(s, judged.identity) || s.mtimeNs !== judged.mtimeNs) return "CHANGED";
  let got: number;
  try { got = readSync(fd, Buffer.alloc(1), 0, 1, 0); } catch (error) { return { notExamined: closedCause(error) }; }
  return got === 0 ? "EMPTY" : "CHANGED";
}
/**
 * Batch 15, Windows (design-03 section 3a): only on a qualified volume (3b), and the exclusion is the claim: the lease opened with
 * no sharing (WINDOWS_O_EXLOCK), which Windows refuses while any other handle is open (a gateway writer holds its lease open from
 * its create on). The EMPTY predicate and the exact identity are checked again ON the claim (a bounded one-byte read); the
 * classification's own descriptor was closed before it. The claim ends at its close: between the close and the unlink, safety
 * rests on the operator's statement and on the final identity look (W2 says so). A refused claim keeps the file and says exclusive
 * access could not be established (W4); a volume that does not qualify keeps it too (EXCLUSION_UNPROVEN, W3). A look that FAILS
 * is LEASE_NOT_EXAMINED with its cause, never LEASE_CHANGED (Astra's implementation review point 1).
 */
function removeEmptyLeaseWindows(directory: string, path: string, judged: EmptyLease, own: LockRecord) {
  if (!exclusionProven(directory, own)) throw recoveryRefusal("EXCLUSION_UNPROVEN", EXCLUSION_UNPROVEN_MESSAGE);
  let claim: number;
  try { claim = openSync(path, fsConstants.O_RDONLY | WINDOWS_O_EXLOCK); } catch (error) {
    const code = codeOf(error) ?? "";
    if (SHARING_REFUSED.has(code)) throw recoveryRefusal("EXCLUSIVE_ACCESS_NOT_ESTABLISHED", EXCLUSIVE_ACCESS_DETAIL, closedCause(error));
    if (code === "ENOENT") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
    throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, closedCause(error));
  }
  let verdict: EmptyCheck, closeFailed: string | undefined;
  try {
    ownSeam(HOST_LEASE, "at")?.("recover-claimed");
    verdict = emptyOnDescriptor(claim, judged);
    if (verdict === "EMPTY") {
      try { const named = lstatSync(path, IDENTITY); if (named.isSymbolicLink() || !sameExact(named, judged.identity)) verdict = "CHANGED"; }
      catch (error) { verdict = codeOf(error) === "ENOENT" ? "CHANGED" : { notExamined: closedCause(error) }; }
    }
  } finally { try { closeSync(claim); } catch (error) { closeFailed = closedCause(error); } }
  if (verdict === "CHANGED") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
  if (verdict !== "EMPTY") throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, verdict.notExamined);
  // A claim that could not be closed is not known to have ended: nothing is removed.
  if (closeFailed !== undefined) throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, "CLOSE_FAILED");
  ownSeam(HOST_LEASE, "at")?.("recover-claim-closed");
  let again: BigIntStats;
  try { again = lstatSync(path, IDENTITY); } catch (error) {
    if (codeOf(error) === "ENOENT") throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
    throw recoveryRefusal("LEASE_NOT_EXAMINED", HOST_OWNED_MESSAGE_NOT_EXAMINED, closedCause(error));
  }
  if (!(again.isFile() && again.size === 0n && again.nlink === 1n && sameExact(again, judged.identity))) throw recoveryRefusal("LEASE_CHANGED", HOST_OWNED_MESSAGE_CHANGED);
  unlinkSync(path);
  ownSeam(HOST_LEASE, "at")?.("recover-removed");
  // Windows has no folder sync (data.ts syncDirectory); the removal is reported once the name is seen gone.
  let failure: string | undefined;
  try { lstatSync(path); failure = "NAME_STILL_PRESENT"; } catch (error) { if (codeOf(error) !== "ENOENT") failure = closedCause(error); }
  if (failure !== undefined) throw recoveryIncomplete(failure);
  return UNFINISHED_LEASE_REMOVED();
}
/**
 * Design-03 section 3b: whether this storage directory qualifies for the Windows removal, checked once per process: a local
 * drive-letter path; its drive Fixed and NTFS (GetVolumeInformation, through Windows PowerShell); the folder on that drive's own
 * volume (statSync dev); and the per-folder check (with an ordinary handle open on a scratch file the claim is refused, and
 * with none it succeeds). The scratch file is a `.new-` file holding this command's own record, so the leftover rule clears it
 * if this process stops in between. A test seam can force each part (the host-lease seam's volume member, T9).
 */
const exclusionProofs = new Map<string, boolean>();
function exclusionProven(directory: string, own: LockRecord): boolean {
  const forced = ownSeam(HOST_LEASE, "volume");
  if (forced === undefined) { const known = exclusionProofs.get(directory); if (known !== undefined) return known; }
  let proven = false;
  try {
    const local = /^[A-Za-z]:\\/.test(directory), root = directory.slice(0, 3);
    const drive = forced?.driveType !== undefined || forced?.driveFormat !== undefined || !local ? undefined : windowsDrive(root);
    const type = forced?.driveType ?? drive?.type, format = forced?.driveFormat ?? drive?.format;
    const sameDev = forced?.sameDev ?? (local && statSync(directory, IDENTITY).dev === statSync(root, IDENTITY).dev);
    proven = local && type === "Fixed" && format === "NTFS" && sameDev && (forced?.folderProof ?? exclusiveClaimDetectsHandles(directory, own));
  } catch { proven = false; }
  if (forced === undefined) exclusionProofs.set(directory, proven);
  return proven;
}
/** The drive's type and file system name (System.IO.DriveInfo), or undefined when Windows PowerShell does not say. */
function windowsDrive(root: string): Readonly<{ type: string; format: string }> | undefined {
  let program: Readonly<{ file: string; root: string; cwd: string }>;
  try { program = windowsPowerShell(); } catch { return undefined; }
  const text = "$ErrorActionPreference='Stop'; $d=[IO.DriveInfo]::new($env:IRX_ROOT); [Console]::Out.Write([string]$d.DriveType+'|'+[string]$d.DriveFormat)";
  const run = spawnSync(program.file, ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", text], { shell: false, windowsHide: true, timeout: 15000, cwd: program.cwd, env: { SystemRoot: program.root, IRX_ROOT: root }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  const match = run.status === 0 ? /^([A-Za-z]+)\|([A-Za-z0-9]+)$/.exec(String(run.stdout).trim()) : null;
  return match === null ? undefined : { type: match[1]!, format: match[2]! };
}
/**
 * Design-03 section 3b(4), the per-folder control, across processes (Astra's implementation review point 2): in this storage
 * directory, a scratch file (a .new- file holding this command's own record, so the leftover rule clears it after a crash) is
 *   1. claimed with no other handle open: the exclusive open must succeed (and its close too);
 *   2. opened ordinarily by ANOTHER process (a child of this Node, which then marks a file in the temporary folder), and claimed
 *      again: the exclusive open must be refused with a sharing code;
 *   3. claimed once more after that process has ended: it must succeed again.
 * An exclusive open that succeeded but whose close failed is not a refusal: the control then fails (CLOSE_FAILED).
 * Any step that does not end as stated, within its time, fails the control: the lease is preserved (EXCLUSION_UNPROVEN).
 */
// Astra's round-2 review: the holder never outlives its purpose. It ends when its standard input reaches its end, which happens
// when this process closes the pipe or ends in any way (killed or crashed included), and in any case after its own lifetime
// (a stopped parent included). Its listeners are in place before it marks the file held.
const HOLDER_SCRIPT = 'const fs = require("node:fs"); const fd = fs.openSync(process.argv[1], "r"); const end = () => process.exit(0); process.stdin.on("end", end); process.stdin.on("close", end); process.stdin.on("error", end); process.stdin.resume(); setTimeout(() => { fs.closeSync(fd); end(); }, Number(process.argv[3])); fs.writeFileSync(process.argv[2], String(process.pid));';
/** The holder's own lifetime: far above what the control needs once it has marked the file held, far below "unbounded". */
export const CLAIM_HOLDER_LIFETIME_MS = 20000;
/** The holder's environment: on Windows only SystemRoot (found in any spelling, as Windows does); nothing else, so no Node option
 * variable in any spelling (NODE_OPTIONS, node_options, ...) and no NODE_PATH reaches it. Exported for its tests. */
export function claimHolderEnvironment(source: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(source)) if (value !== undefined && key.toLowerCase() === "systemroot") { env.SystemRoot = value; break; }
  return env;
}
/**
 * Launch the control's holder: process.execPath (no shell, no window, no execArgv, the environment above), its standard input a
 * pipe this process holds and never writes. A launch that fails gives no pid: undefined at once. The child's asynchronous
 * "error" event (a launch or a kill that failed) always has a listener, so it never becomes an uncaught process error.
 * `options` are the host-lease seam's holder member. Exported for its tests.
 */
export function startClaimHolder(file: string, ready: string, options: Readonly<{ program?: string; lifetimeMs?: number }> = {}): ChildProcess | undefined {
  const child = spawn(options.program ?? process.execPath, ["-e", HOLDER_SCRIPT, file, ready, String(options.lifetimeMs ?? CLAIM_HOLDER_LIFETIME_MS)], { stdio: ["pipe", "ignore", "ignore"], windowsHide: true, env: claimHolderEnvironment() });
  child.on("error", () => { /* the control fails on what it observes; never an uncaught error */ });
  child.stdin?.on("error", () => { /* the holder ended first */ });
  if (child.pid === undefined) { try { child.stdin?.destroy(); } catch { /* none */ } return undefined; }
  return child;
}
/** End the holder: close its pipe (it ends by itself on that), then kill it. Never throws. */
function endClaimHolder(holder: ChildProcess): void {
  try { holder.stdin?.destroy(); } catch { /* closed */ }
  if (holder.exitCode === null && holder.signalCode === null) { try { holder.kill(); } catch { /* ended */ } }
}
const pause = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
export function exclusiveClaimDetectsHandles(directory: string, own: LockRecord): boolean {
  const probe = writeHeldLease(join(directory, LOCK_FILE), own);
  try { closeSync(probe.fd); } catch { return false; }
  const claimOnce = (): "CLAIMED" | "REFUSED" | "CLOSE_FAILED" | "OTHER" => {
    let fd: number;
    try { fd = openSync(probe.temporary, fsConstants.O_RDONLY | WINDOWS_O_EXLOCK); } catch (error) { return SHARING_REFUSED.has(codeOf(error) ?? "") ? "REFUSED" : "OTHER"; }
    try { closeSync(fd); } catch { return "CLOSE_FAILED"; }
    return "CLAIMED";
  };
  const ready = join(tmpdir(), `irontrellis-claim-control-${randomUUID()}`);
  let holder: ChildProcess | undefined;
  try {
    if (claimOnce() !== "CLAIMED") return false;
    holder = startClaimHolder(probe.temporary, ready, ownSeam(HOST_LEASE, "holder") ?? {});
    if (holder === undefined) return false;
    let until = Date.now() + 15000;
    while (!existsSync(ready) && Date.now() < until) pause(10);
    if (!existsSync(ready) || holder.pid === undefined) return false;
    ownSeam(HOST_LEASE, "at")?.("proof-held", { pid: holder.pid });
    if (claimOnce() !== "REFUSED") return false;
    endClaimHolder(holder);
    until = Date.now() + 15000;
    let after = claimOnce();
    while (after === "REFUSED" && Date.now() < until) { pause(20); after = claimOnce(); }
    return after === "CLAIMED";
  } finally {
    if (holder !== undefined) endClaimHolder(holder);
    try { unlinkSync(ready); } catch { /* none */ }
    try { unlinkSync(probe.temporary); } catch { /* kept: the leftover rule judges it */ }
  }
}

function historyState(historyFile: string): { state: ReplayState; verification: ReturnType<HistoryStore["verify"]>; remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" } {
  const { store, state, remoteWitnessCheck } = readCaseHistory(historyFile);
  return { state, verification: store.verify(), remoteWitnessCheck };
}

export type CaseLocation = Readonly<{ historyFile: string; storage: string }>;
export type CaseDiagnostic = Readonly<{
  memory?: import("@ramex-labs/irontrellis/internal-memory/gateway").CommandMemoryReport;
  profile: string; format: string; eventCount: number; maxEvents: number | null; mode: CapacityReport["mode"]; canDeclareJob: boolean; declaredJobs: number;
  remainingCoreEvents: number | null; capacity: CapacityReport; observedHeadHash: string; chain: string; pinnedHeadStatus: string; rollback: boolean;
  recordFiles: number; recordBytes: number; stoppingFiles: number; stoppingNotice?: string; leasePresent: boolean; warnings: readonly string[]; limits: Readonly<{ recordEntries: null; recordBytes: number; historyBytes: number }>;
  /** Spec r3 §15.3 (stage 1 part): final indexes and packed calls in packed/, and the history's admissions that bound them. */
  packed: Readonly<{ indexes: number; operations: number; admissions: number }>;
  /** docs/API.md §2, SPEC §13.3: attempt duties by their current view (`OPEN`, `COMPLETED_UNDER_POLICY`, `NEEDS_REVIEW`, `CONTESTED`, …; `NO_POLICY` without one). Counts only. */
  duties: Readonly<{ total: number; withPolicy: number; outstanding: number; byView: Readonly<Record<string, number>> }>;
  inspectionScope: "GLOBAL" | "SLOT";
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
export function inspectCase(location:CaseLocation & Readonly<{ configFile?: string }>): CaseDiagnostic {
  return executeInspectCase(location,false);
}
/** Private actual ordinary CLI handoff; native legacy API remains unchanged. */
export function inspectCaseWithExperimentalMemory(location:CaseLocation & Readonly<{ configFile?: string }>): CaseDiagnostic {
  return executeInspectCase(location,true);
}
function executeInspectCase({ historyFile, storage, configFile }: CaseLocation & Readonly<{ configFile?: string }>,collectMemory:boolean): CaseDiagnostic {
  const directory = privateDirectory(storage), root = openRoot(directory);
  let outerFailed=false,outerFailure:unknown;
  try {
    const config = configFile === undefined ? undefined : explained("gateway.json:", () => readGatewayConfig(configFile));
    if (config !== undefined) {
      check(resolve(config.historyFile) === resolve(historyFile) && typeof config.storage === "string" && resolve(config.storage) === directory,
        "INVALID_INPUT", "inspect --config must name the same history and storage as the inspected case");
    }
    // Temporary ORDINARY Core backing: genuine full replay, never a manufactured completed-facts object.
    const opened = readCaseHistory(historyFile);
    let failed=false,failure:unknown;
    try {
      const { state, remoteWitnessCheck } = opened, verification = opened.store.verify();
      if (config?.historyId !== undefined) check(config.historyId === state.eventHistoryHashes[0], "PROFILE_MISMATCH", "the configuration names another history");
      const binding = config === undefined ? undefined : storageBindingOf(config);
      if (binding !== undefined) inspectStorageGeneration(historyFile, directory, binding, state);
      const walked = inspectHeldRecordDirectory(root), stoppingFiles = walked.stoppingFiles;
      const admissions = state.intentAdmissions.size, lookup = openRecordLookup({ storage: directory,
        historyId: state.eventHistoryHashes[0] as ContentHash, lease: false, allowance: () => admissions, state: () => state,
        ...(binding === undefined ? {} : { slot: binding.slot }) });
      let packed;
      try { packed = Object.freeze({ ...lookup.counts(), admissions }); } finally { lookup.release(); }
      assertHeldDirectory(root);
      const capacity = capacityOf(state), rollback = verification.pinnedHeadStatus === "ROLLBACK";
      const result:CaseDiagnostic=Object.freeze({
        profile: capacity.profile, format: state.format, eventCount: capacity.eventCount, maxEvents: capacity.maxEvents, mode: capacity.mode, canDeclareJob: capacity.canDeclareJob,
        declaredJobs: capacity.declaredJobs, remainingCoreEvents: capacity.remainingPhysicalEvents, capacity, observedHeadHash: state.head.hash,
        chain: verification.chain, pinnedHeadStatus: verification.pinnedHeadStatus, rollback,
        recordFiles: walked.recordFiles, recordBytes: walked.recordBytes, stoppingFiles, packed, leasePresent: existsSync(join(directory, LOCK_FILE)),
        warnings: [...(capacity.mode === "CONTROL_ONLY" ? ["CAPACITY_CONTROL_ONLY"] : []), ...(rollback ? ["ROLLBACK_DETECTED"] : []), ...(remoteWitnessCheck === "SKIPPED" ? ["REMOTE_WITNESS_NOT_CHECKED"] : []), ...(stoppingFiles > 0 ? ["LOCAL_STOPPING_FILES_PRESENT"] : [])],
        ...(stoppingFiles > 0 ? { stoppingNotice: "Local stop files need owner review; an external outcome is not established. Run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id> for the affected operation." } : {}),
        limits: { recordEntries: null, recordBytes: RECORD_LIMIT, historyBytes: historyLimit(state.format) },
        duties: dutySummary(state), inspectionScope: config === undefined ? "GLOBAL" : "SLOT", pointInTimeOnly: true, restoreAuthorization: false,
      });
      if(collectMemory&&(state.format==='continuity-event/0.2'||state.format==='irontrellis-event/1'))
        rememberExperimentalInspectMemory(result,takeExperimentalOrdinaryStoreMemoryReport(opened.store,state.head));
      return result;
    }catch(error){failed=true;failure=error;throw error;}
    finally{
      try{opened.store.close();}catch(cleanup){
        if(collectMemory&&failed)throwWithCleanup(failure,[cleanup],'EXPERIMENTAL_INSPECT_AND_STORE_CLOSE_FAILED');
        throw cleanup;
      }
    }
  }catch(error){outerFailed=true;outerFailure=error;throw error;}
  finally{
    try{closeHeld(root);}catch(cleanup){
      if(collectMemory&&outerFailed)throwWithCleanup(outerFailure,[cleanup],'EXPERIMENTAL_INSPECT_AND_ROOT_CLOSE_FAILED');
      throw cleanup;
    }
  }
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
type SnapshotLocation = CaseLocation & Readonly<{ directory: string; configFile?: string }>;
// Detached scalar DATA only; no Store, State, descriptor or post-close capability.
const experimentalSnapshotReports = new WeakMap<object, ExperimentalOrdinaryMemoryReport>();
const snapshotReplayInputs=new WeakMap<object,ReturnType<typeof captureInspectMemoryInputs>>();
const snapshotCommandTableBytes=new WeakMap<object,number>();
/** Snapshot's specified census command table, not a complete byte ledger. */
export function captureSnapshotCommandTableBytes(result:unknown):number{
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot command table measurement unavailable');
 const bytes=snapshotCommandTableBytes.get(result);if(bytes===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot command table measurement unavailable');return bytes;
}
/** Detached bounded replay counters captured before source cleanup; still incomplete. */
export function captureSnapshotReplayInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot replay input unavailable');
 const inputs=snapshotReplayInputs.get(result);if(inputs===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot replay input unavailable');return inputs;
}
const commandCollectionInputs=new WeakMap<object,Readonly<{complete:false;command:'snapshot'|'verify';retainedEntries:number;workingEntries:number;combinedEntries:number}>>();
/** Registered collection subtotal only; not the complete memory/1 command count. */
export function captureCommandCollectionInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'command collection input unavailable');
 const inputs=commandCollectionInputs.get(result);if(inputs===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'command collection input unavailable');return inputs;
}
const rememberCommandCollections=(result:object,command:'snapshot'|'verify',retainedEntries:number,workingEntries:number):void=>{
 const combinedEntries=retainedEntries+workingEntries;
 if(![retainedEntries,workingEntries,combinedEntries].every(n=>Number.isSafeInteger(n)&&n>=0))throw new GatewayError('READ_UNAVAILABLE',false,'command collection count invalid');
 commandCollectionInputs.set(result,Object.freeze({complete:false,command,retainedEntries,workingEntries,combinedEntries}));
};
/** Existing native API retains the original thrown primary and cleanup chain. */
function finishSnapshotMemory<T extends object>(result:T) {
 rememberCompletedCommandRss(result);
 const ordinary=experimentalSnapshotReports.get(result);experimentalSnapshotReports.delete(result);
 const memory=ordinary===undefined?boundedCommandMemory('snapshot',result):assembleExperimentalOrdinaryCommandMemory(ordinary);
 // 3A item 10 (Coordinator ruling): the bound in effect, always present, next to memory (memory/1 is unchanged); then the
 // old-generation growth in effect (Coordinator ruling on RSS-GAP-02), always present.
 return Object.freeze(Object.assign(result,{memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()}));
}
function boundedCommandMemory(command:'snapshot'|'verify',result:object){
 const coverage=captureCommandMemoryCoverage(command,result);
 if(coverage.missing.length||coverage.unclassifiedBytes!==0)throw new GatewayError('READ_UNAVAILABLE',false,`${command} memory accounting unavailable`);
 const {maxRss:priorRss,...values}=coverage.values;
 return finishCommandMemoryReport(command,'BOUNDED',values);
}
export function snapshotCase(location: SnapshotLocation) {
 return finishSnapshotMemory(withCommandBufferAccounting(()=>serialSnapshot(executeSnapshotCase(location,{phase:'BEFORE_TARGET'},true))));
}
/** Private CLI/native diagnostic outcome: own error field is present even when
 * its original value is undefined. The caller cannot supply a phase marker.
 */
export function attemptSnapshotCase(location: SnapshotLocation) {
  const invocation: { phase: SnapshotFailurePhase } = { phase: 'BEFORE_TARGET' };
  try {
    // execute returns only after every mandatory close/release in its finally.
    const value = withCommandBufferAccounting(()=>serialSnapshot(executeSnapshotCase(location, invocation, true)));
    const completed=finishSnapshotMemory(value);
    return Object.freeze({ ok: true as const, value: completed });
  }
  catch (error) { return Object.freeze({ ok: false as const, error, diagnostic: snapshotFailureDiagnostic(error, invocation.phase) }); }
}
/** Record syncs the ops CLI's snapshot keeps in flight. */
const RECORD_SYNC_WINDOW = 16;
/**
 * attemptSnapshotCase for the ops CLI, awaited, with up to `window` record syncs in flight (snapshot2's windowed copy).
 * The snapshot runs as synchronous steps; between two steps it waits for a record sync. Its command buffer accounting scope
 * is entered for each step and left between them, so another command in the same process, overlapping it, is never charged
 * to it or it to that one. Everything else (the plan, the history and companion copies, the checks, the trailer and the
 * closing syncs, every close) is the serial snapshot's, in the same order.
 */
export async function attemptSnapshotCaseAwaited(location: SnapshotLocation, window: number = RECORD_SYNC_WINDOW) {
  const invocation: { phase: SnapshotFailurePhase } = { phase: 'BEFORE_TARGET' };
  try {
    const value = await withCommandBufferAccounting(()=>executeSnapshotCase(location, invocation, true, window), 'awaited');
    const completed=finishSnapshotMemory(value);
    return Object.freeze({ ok: true as const, value: completed });
  }
  catch (error) { return Object.freeze({ ok: false as const, error, diagnostic: snapshotFailureDiagnostic(error, invocation.phase) }); }
}
/** A snapshot given no window copies serially and never waits, so it completes in its first step. */
function serialSnapshot<T>(steps: Generator<Promise<void>, T, void>): T {
  const step = steps.next();
  if (step.done !== true) throw new Error('a serial snapshot waited for a record sync');
  return step.value;
}
/** The snapshot command. Without a window it never yields; with one it yields while record syncs are in flight, and the
 * caller resumes it once each yielded promise settles (none rejects). */
function* executeSnapshotCase({ historyFile, storage, directory, configFile }: SnapshotLocation, invocation: { phase: SnapshotFailurePhase }, collectMemory = false, window?: number) {
  const source = privateDirectory(storage), target = resolve(directory);
  explained("the snapshot's parent directory:", () => privateDirectory(dirname(target)));
  // path.relative, not a "/" prefix: Windows separates with "\\" and compares names without case.
  const within = relative(source, target);
  check(within !== "" && (within === ".." || within.startsWith(`..${sep}`) || isAbsolute(within)), "SNAPSHOT_TARGET_INVALID", "the snapshot directory must not be inside the case's storage directory");
  // MR-185: the path is a named field, not part of the detail.
  if (existsSync(target)) throw withFields(new GatewayError("SNAPSHOT_TARGET_INVALID", false, "the target already exists; a snapshot is written to a new directory"), { target });
  // 05 D3 step 1: the ancestry of every root used (the target's parent, the history's, gateway.json's; the storage's in the plan).
  const ancestries = [holdAncestry(target), holdAncestry(historyFile), ...(configFile === undefined ? [] : [holdAncestry(configFile)])];
  const lease = acquireHostLease(source);
  let plan: SnapshotPlan | undefined, historyHeld: OpenedFile | undefined, targetHeld: HeldDirectory | undefined, recordsHeld: HeldDirectory | undefined;
  let replayFacts: ReturnType<typeof openCommonInspectHistoryFacts> | undefined;
  let replayScratch: ReturnType<typeof openInspectScratch> | undefined, ordinaryStore: HistoryStore | undefined;
  let failed = false, primary: unknown;
  let closeIncompleteManifest: (() => void) | undefined;
  const retainedBufferReleases:Array<()=>void>=[];
  let ordinaryMemory: ExperimentalOrdinaryMemoryReport | undefined;
  // S11(a) owns these closes before any trailer; S12 drains them on earlier
  // failure. Detach first so even a thrown undefined is never retried.
  const closeSource = (): unknown[] => {
    const facts = replayFacts, store = ordinaryStore, scratch = replayScratch;
    replayFacts = undefined; ordinaryStore = undefined; replayScratch = undefined;
    const errors: unknown[] = [];
    for (const close of [() => facts?.close(), () => store?.close(), () => scratch?.close()])
      try { close(); } catch (error) { errors.push(error); }
    return errors;
  };
  const parentHeld = (chain: readonly HeldDirectory[]): HeldDirectory => chain[chain.length - 1]!;
  try {
    // 04aa0cb+1 (Astra-Review IMPL-02): the history, its companions and gateway.json are read through their held directories,
    // and the target is created relative to its held parent. The history is opened and bound to its name before the replay
    // (which Core opens by that name); the copy streams from the held descriptor (bounded memory, B3-S8-MEM-01 item 2), and
    // confirmFile binds the descriptor to the name again after the copy, so a file replaced or changed in place between the
    // open and the end of the copy is WALK_CHANGED. A swap restored in between is the residual CHOICES-05 accepts; verify then
    // replays the copied bytes themselves and refuses SNAPSHOT_MISMATCH unless their head is the manifest's.
    const historyParent = parentHeld(ancestries[1]!), historyName = basename(historyFile);
    historyHeld = openChildFile(historyParent, historyName, Number.MAX_SAFE_INTEGER);
    // 69e3565+1 (Astra-Sec 170951Z): the replay and the companion membership go through the held history parent too, so the
    // plan and the copy see one view of the history directory.
    // Reuse the genuine guarded owner. Ordinary formats remain their real store
    // path; no source bytes/Loaded metadata or witness:false verification changes.
    const historyPath = join(heldPath(historyParent), historyName);
    replayScratch = openInspectScratch();
    // Capture configuration once. Parse failures are reported after history replay,
    // preserving the history-before-configuration validation order.
    let config:Buffer|undefined,configReadFailed=false,configReadError:unknown;
    try{config=configFile===undefined?undefined:readHeldFile(parentHeld(ancestries[2]!),basename(configFile),CONFIG_LIMIT);}catch(error){configReadFailed=true;configReadError=error;}
    if(config!==undefined)retainedBufferReleases.push(borrowCommandBuffers([config]));
    let parsedConfig: GatewayConfigFile | undefined, configFailed=false;
    if(config!==undefined)try { parsedConfig=parseGatewayConfig(parseStrictJson(config,{maxBytes:CONFIG_LIMIT,maxDepth:24,maxNodes:8192})); } catch { configFailed=true; }
    const storageBinding=parsedConfig===undefined?undefined:captureOfflineStorageBindingOption({storageBinding:storageBindingOf(parsedConfig)});
    const opened = openCommonInspectHistoryFacts(historyFile, { workParent: replayScratch.path, ...(parsedConfig?.historyId===undefined?{}:{historyId:parsedConfig.historyId}), ...(storageBinding===undefined?{}:{storageBinding}) }, historyParent, historyHeld);
    replayFacts=opened;
    const prepare = () => {
      const limit = historyLimit(opened.identity.format), head = Object.freeze({ ...opened.identity.head });
      if (historyHeld!.size > limit) throw historySizeError(historyHeld!.size, limit);
      const present = new Set<string>();
      for(const entry of children(historyParent))if(entry.kind==='file'&&HISTORY_COMPANIONS.some(suffix=>entry.name===historyName+suffix))present.add(entry.name);
      const companions = HISTORY_COMPANIONS.flatMap((suffix) => (present.has(historyName + suffix) ? [suffix] : []));
      // Anchor logs are streamed: retain only their initial digest, never the full log.
      let anchorIdentity:Readonly<{bytes:number;sha256:string}>|undefined;
      const companionBytes = companions.map((suffix) => {
        const file=opened.companionFile(suffix);
        check(file!==undefined,'HISTORY_CHANGED_DURING_SNAPSHOT');
        if(suffix==='.anchors'){anchorIdentity=streamHeldFile(file!,()=>{});return undefined;}
        const bytes=dedicatedBuffer(file!.size);retainedBufferReleases.push(borrowCommandBuffers([bytes]));
        let offset=0;for(const chunk of heldChunks(file!)){bytes.set(chunk,offset);offset+=chunk.length;}
        return bytes;
      });
      if(configReadFailed)throw configReadError;
      if(configFailed)throw new GatewayError("INVALID_INPUT",false,"gateway.json does not parse as a gateway configuration");
      const view=opened.boundStorage();
      const slot=storageBinding?.id!==undefined&&view?.slotStorageId===storageBinding.id?storageBinding.slot:null;
      const planned = planSnapshotFacts(source, opened, slot, 1 + companions.length + (config === undefined ? 0 : 1));
      plan = planned; // Own held descriptors before the enclosing read commit may fail.
      // Owned plan handles, names/counts and detached header/companion bytes leave this read; State does not.
      return { head, companions, companionBytes, anchorIdentity, config, planned, planningCompanionEntries:present.size };
    };
    const prepared=prepare(),remoteWitnessCheck=opened.remoteWitnessCheck;
    const { head, companions, companionBytes, anchorIdentity } = prepared; plan = prepared.planned;
    ownSeam(MEMORY_PHASE,'lists')?.('snapshot',plan.census.entries,
      captureSnapshotPlanListEntries(plan).entries+companions.length+companionBytes.length);
    afterPlan(target); // a test's hook between the plan and the copy (published: inert)
    invocation.phase = 'CREATING_TARGET';
    targetHeld = createChildDirectory(parentHeld(ancestries[0]!), basename(target));
    invocation.phase = 'INCOMPLETE';
    recordsHeld = createChildDirectory(targetHeld, "records");
    const into = targetHeld;
    const manifest = openManifest(into, { head, admissions: plan.admissions, allowance: plan.allowance, bound: plan.bound, slot: plan.slot });
    closeIncompleteManifest = () => manifest.closeIncomplete();
    const put = (name: string, bytes: Uint8Array): void => {
      const release=borrowCommandBuffers([bytes]);
      try {const fd = createChildFile(into, name);
        try { writeAllHeld(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
        manifest.file(name, bytes.length, digest(bytes));
      }finally {release();}
    };
    const h = copyHeld(historyHeld, into, "history.jsonl");
    // D26 (3B-R12; PSEUDOCODE-06 B6; IMP-5): the copied history must be the history the replay judged. copyHeld hashes the
    // bytes as it writes them; opened.identity is the completed replay's length and SHA-256, on the held format-2 route and
    // the ordinary route alike. A difference refuses before the history line, so no manifest line names the copy and no
    // trailer is written (phase INCOMPLETE). A head comparison would miss bytes that replay to the same head.
    check(h.bytes === opened.identity.bytes && h.sha256 === opened.identity.sha256, "HISTORY_CHANGED_DURING_SNAPSHOT",
      "the history copied into the snapshot is not the history that was replayed (its length or SHA-256 differs); something changed the history while the snapshot ran");
    manifest.file("history.jsonl", h.bytes, h.sha256);
    companions.forEach((suffix,i)=>{
      if(suffix!=='.anchors'){put('history.jsonl'+suffix,suffix==='.witness.json'?withoutTokens(companionBytes[i]!):companionBytes[i]!);return;}
      const file=opened.companionFile(suffix)!;
      {const copied=copyHeld(file,into,'history.jsonl'+suffix);
        check(copied.bytes===anchorIdentity!.bytes&&copied.sha256===anchorIdentity!.sha256,'HISTORY_CHANGED_DURING_SNAPSHOT');
        manifest.file('history.jsonl'+suffix,copied.bytes,copied.sha256);
      }
    });
    if (config !== undefined) put("gateway.json", config);
    if (window === undefined) copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned());
    else yield* copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned(), window);
    const copyCollectionEntries=Math.max(captureSnapshotCopyListPeak(plan),captureSnapshotPlanningListPeak(plan)+prepared.planningCompanionEntries);
    confirmSnapshotHistory(historyHeld, opened.identity.sha256);
    companions.forEach((suffix,i)=>{
      if(suffix!=='.anchors'){const current=readHeldFile(historyParent,historyName+suffix,companionLimit(suffix)),release=borrowCommandBuffers([current]);try{check(digest(current)===digest(companionBytes[i]!),"HISTORY_CHANGED_DURING_SNAPSHOT");}finally{release();}return;}
      const file=opened.companionFile(suffix)!;
      const current=streamHeldFile(file,()=>{});check(current.bytes===anchorIdentity!.bytes&&current.sha256===anchorIdentity!.sha256,'HISTORY_CHANGED_DURING_SNAPSHOT');
    });
    // S11(a) precedes S11(b): failed owner/work-file disposal leaves no
    // completion trailer, even after every source file has already copied.
    if (collectMemory && replayFacts?.memoryMode === 'ORDINARY') {
      const report=replayFacts.memory();
      ordinaryMemory=Object.freeze({version:report.version,mode:'ORDINARY' as const,events:report.events,admissions:report.admissions,historyBytes:report.historyBytes,maxRss:report.maxRss});
    }
    const replayMemoryInputs=replayFacts?.memoryMode==='FORMAT2'?captureInspectMemoryInputs(replayFacts):undefined;
    const sourceErrors = closeSource();
    if (sourceErrors.length !== 0) throwWithCleanup(sourceErrors[0], sourceErrors.slice(1), 'SNAPSHOT_CLOSE_FAILED');
    invocation.phase = 'TRAILER';
    const entries = manifest.finish();
    invocation.phase = 'COMPLETE';
    syncHeld(recordsHeld);
    syncHeld(targetHeld);
    const result = {
      status: "PRIVATE_SNAPSHOT_CREATED" as const, format: 2 as const, files: entries, walk: walkMode(), pinnedHead: companions.includes(".head"), anchors: companions.includes(".anchors"),
      witnessState: companions.includes(".witness.json"), configuration: config !== undefined, packedFiles: plan.packed.length, liveOrphans: plan.census.orphans,
      keysIncluded: false as const, restoreAuthorized: false as const,
      // An offline copy: the remote witnesses are not asked ("SKIPPED": the policy has requireOnOpen and the gate was not
      // waited for), so the snapshot proves integrity of what was copied, never that it is the witnessed latest.
      remoteWitnessCheck, currentnessEstablished: false as const,
    };
    if(replayMemoryInputs!==undefined)snapshotReplayInputs.set(result,replayMemoryInputs);
    const censusBytes=captureCensusTableBytes(plan.census);
    snapshotCommandTableBytes.set(result,censusBytes);recordSnapshotCensusTable(censusBytes);
    rememberCommandCollections(result,'snapshot',companions.length+companionBytes.length,copyCollectionEntries);
    if (ordinaryMemory !== undefined) experimentalSnapshotReports.set(result, ordinaryMemory);
    return result;
  } catch (error) { failed = true; primary = error; throw error; }
  finally {
    const errors = closeSource();
    for(const release of retainedBufferReleases)try{release();}catch(error){errors.push(error);}
    // Close an unfinished manifest without manufacturing its trailer. finish()
    // already takes terminal ownership of its own close, so never retry it.
    try { closeIncompleteManifest?.(); } catch (error) { errors.push(error); }
    // No frame is held while copying; no recursive target removal or retry.
    // Keep the existing descriptor-only handling for copied target/history handles.
    for (const d of [recordsHeld, targetHeld]) if (d !== undefined) { try { closeSync(d.fd); } catch { /* closed */ } }
    if (historyHeld !== undefined) { try { closeSync(historyHeld.fd); } catch { /* closed */ } }
    if (plan !== undefined) {
      // Acquired plan directories are distinct held opens. Attempt each exactly
      // once, including all root ancestors; retain close failures, never retry.
      for (const directory of plan.held.values())
        try { closeHeldChecked(directory); } catch (error) { errors.push(error); }
      try { closeHeldChecked(plan.root); } catch (error) { errors.push(error); }
    }
    for (const chain of ancestries) for (const d of chain) try { closeHeld(d); } catch (error) { errors.push(error); }
    try { lease.release(); } catch (error) { errors.push(error); }
    if (errors.length !== 0) {
      if (failed) throwWithCleanup(primary, errors, 'SNAPSHOT_AND_CLOSE_FAILED');
      throwWithCleanup(errors[0], errors.slice(1), 'SNAPSHOT_CLOSE_FAILED');
    }
  }
}
/** Verify a private snapshot: /2 (snapshot.jsonl) or /1 (snapshot.json). Offline: currentness is never established. */
export function verifySnapshot(directory: string) {
 const result=withCommandBufferAccounting(()=>executeVerifySnapshot(directory));
 const ordinary=verifiedOrdinaryMemory(result);
 const memory=ordinary===undefined?boundedCommandMemory('verify',result):assembleExperimentalOrdinaryCommandMemory(ordinary);
 return Object.freeze(Object.assign(result,{memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()})); // 3A item 10; RSS-GAP-02 ruling
}
function executeVerifySnapshot(directory: string) {
  let v2 = false;
  try { lstatSync(join(directory, SNAPSHOT2_MANIFEST)); v2 = true; } catch (error) { if (codeOf(error) !== "ENOENT") throw error; }
  const result=v2 ? verifySnapshotV2(directory) : verifySnapshotV1(directory);
  rememberCompletedCommandRss(result);return result;
}
function verifySnapshotV2(directory: string) {
  const root = openSnapshotRoot(directory);
  let v: ReturnType<typeof verifyManifest2> | undefined;
  return withVerificationCleanup(() => {
    v = verifyManifest2(root, SNAPSHOT_TOP_FILES);
    const verified = v;
    const h = verified.header, expectedHistory = verified.expected.get("history.jsonl");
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
    const companions = HISTORY_COMPANIONS.filter((suffix) => verified.expected.has(`history.jsonl${suffix}`));
    const family = (): string => {
      const names:string[]=[];let unknown=false;
      // Exhaust the held walk, but retain only the fixed protocol companion names.
      for(const entry of children(root))if(entry.name.startsWith('history.jsonl.')){
        if(HISTORY_COMPANIONS.some(suffix=>entry.name==='history.jsonl'+suffix))names.push(entry.name);else unknown=true;
      }
      return unknown?'UNLISTED_COMPANION':names.sort().join('|');
    };
    const listedFamily = companions.map((suffix) => `history.jsonl${suffix}`).sort().join("|");
    check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files are not the ones the manifest lists", "COMPANION_SET_MISMATCH");
    const history = openChildFile(root, "history.jsonl", MAX_HISTORY_BYTES, "history"), held: OpenedFile[] = [];
    let semanticFilesPending = true;
    const closeSemanticFiles = (): void => {
      if (!semanticFilesPending) return;
      semanticFilesPending = false; // never retry a failed close or a reused fd
      withVerificationCleanup(() => undefined, [() => closeSync(history.fd), ...held.map(file => () => closeSync(file.fd))]);
    };
    return withVerificationCleanup(() => {
      const got = streamHeldFile(history, () => {});
      check(got.bytes === expectedHistory!.bytes && got.sha256 === expectedHistory!.sha256, "SNAPSHOT_MISMATCH", "history.jsonl does not match its manifest line", "HISTORY_MANIFEST_MISMATCH");
      for (const suffix of companions) {
        const name = `history.jsonl${suffix}`, file = openChildFile(root, name, companionLimit(suffix));
        held.push(file);
        const bytes = streamHeldFile(file, () => {}), want = verified.expected.get(name)!;
        check(bytes.bytes === want.bytes && bytes.sha256 === want.sha256, "SNAPSHOT_MISMATCH", `${name} does not match its manifest line`);
      }
      // Capture the manifest-checked configuration for the same offline facts pass.
      let binding:ReturnType<typeof captureOfflineStorageBindingOption>,configFailed=false;
      if(verified.expected.has('gateway.json')){
        const bytes=readListed(root,'gateway.json',CONFIG_LIMIT,verified.expected.get('gateway.json')),release=borrowCommandBuffers([bytes]);
        try {binding=captureOfflineStorageBindingOption({storageBinding:storageBindingOf(parseGatewayConfig(parseStrictJson(bytes,{maxBytes:CONFIG_LIMIT,maxDepth:24,maxNodes:8192})))});}catch {configFailed=true;}finally{release();}
      }
      return withOwnedSnapshotFacts(join(root.path, "history.jsonl"), facts => {
        const identity=facts.fullIdentity(),pinnedHeadStatus=identity.pinnedHeadStatus;
        confirmFile(history);for(const file of held)confirmFile(file);
        check(family()===listedFamily,'SNAPSHOT_MISMATCH',"the history's companion files changed while Core judged them",'COMPANION_SET_MISMATCH');
        check(identity.head.hash === h.head.hash && identity.head.position === h.head.position && identity.head.canonicalTime === h.head.canonicalTime, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
        const judgedOff = judgedMismatch(identity, (name) => verified.expected.get(name));
        if (judgedOff?.reason === "HISTORY_MANIFEST_MISMATCH") throw new GatewayError("SNAPSHOT_MISMATCH", false, "history.jsonl as Core judged it is not the file the manifest lists", "HISTORY_MANIFEST_MISMATCH");
        if (judgedOff !== undefined) throw new GatewayError("SNAPSHOT_MISMATCH", false, `${judgedOff.name} as Core judged it is not the file the manifest lists`);
        check(identity.admissions === h.admissions, "SNAPSHOT_INVALID", "the manifest's admissions are not the history's", "HEADER_INVALID");
        if(configFailed)throw new GatewayError('SNAPSHOT_INVALID',false,"the snapshot's gateway.json does not parse",'CONFIGURATION_INVALID');
        const storage=facts.boundStorage(),slot=binding?.id!==undefined&&storage?.slotStorageId===binding.id?binding.slot:null;
        check(h.slot === slot, "SNAPSHOT_INVALID", "the manifest's slot is not the one the snapshot's gateway.json binds at its head", "SLOT_MISMATCH");
        ownSeam(MEMORY_PHASE,'lists')?.('verify',verified.entries,
          captureVerifiedManifestListEntries(verified).entries+companions.length+held.length);
        const packed = verifyPackedFacts2(verified.directories.has("records/packed") ? verified.dirAt("records/packed") : undefined, verified.expected, facts, slot);
        check(h.allowance === packed.allowance && h.bound === snapshotBound(h.admissions, packed.allowance), "SNAPSHOT_INVALID", "the manifest's allowance or bound is not the one this history and its packed records give", "HEADER_INVALID");
        check(verified.entries + 1 <= h.bound, "SNAPSHOT_INVALID", `lists ${verified.entries} entries; the bound is ${h.bound}`, "BOUND_EXCEEDED");
        const result = {
          status: "PRIVATE_SNAPSHOT_VERIFIED" as const, format: 2 as const, files: verified.entries, walk: walkMode(), eventCount: identity.events, pinnedHeadStatus,
          anchors: verified.files.has("history.jsonl.anchors"), witnessState: verified.files.has("history.jsonl.witness.json"), configuration: verified.files.has("gateway.json"),
          packedIndexes: packed.indexes, packedOperations: packed.operations, currentnessEstablished: false as const, restoreAuthorized: false as const,
        };
        rememberCommandCollections(result,'verify',captureVerifiedManifestListEntries(verified).entries+companions.length+held.length,capturePackedVerificationListPeak(packed));
        return result;
     },binding===undefined?{}:{storageBinding:binding},root,history,new Map(held.map(file=>[file.name.slice('history.jsonl'.length),file])));
    }, [closeSemanticFiles]);
  }, [() => v?.release(), () => closeHeld(root)]);
}
function verifySnapshotV1(directory: string) {
  const heldRoot = openRoot(privateDirectory(directory));
  // Astra M40 review (HIGH): the semantic pass holds the history and each listed companion, checks them against the manifest and lends
  // exactly those descriptors to replay (as edition 2 does), so Core never reopens them by name between the passes.
  let history: OpenedFile | undefined;
  const held: OpenedFile[] = [];
  return withVerificationCleanup(() => {
    const root = heldRoot.path, recordDirectory = privateDirectory(join(root, "records"));
    const rows = new Map<string, Readonly<{ bytes: number; sha256: string }>>();
    const manifest = exact(readPrivate(join(root, "snapshot.json")), ["version", "head", "files", "restoreAuthorized"]);
    const topFiles = Object.keys(SNAPSHOT_TOP_FILES);
    check(manifest.version === "irontrellis-private-snapshot/1" && manifest.restoreAuthorized === false && Array.isArray(manifest.files) && manifest.files.length <= RECORD_ENTRIES + topFiles.length, "SNAPSHOT_INVALID");
    const seen = new Set<string>();
    for (const raw of manifest.files as unknown[]) {
      const row = exact(raw, ["path", "bytes", "sha256"]) as Readonly<{ path: string; bytes: number; sha256: string }>;
      if (!(topFiles.includes(row.path) || /^records\/[A-Za-z0-9:_.-]+$/.test(row.path))) throw withFields(new GatewayError("SNAPSHOT_INVALID", false, "lists an unexpected file"), { path: String(row.path).slice(0, 64) });
      check(!seen.has(row.path), "SNAPSHOT_INVALID", "lists a file twice");
      seen.add(row.path);
      // Hash listed files as a stream: /1 histories must not become a whole-file Buffer.
      const filePath=join(root,row.path),parent=row.path.startsWith("records/") ? openRoot(dirname(filePath)) : heldRoot;let file:OpenedFile|undefined;
      withVerificationCleanup(()=>{
        file=openChildFile(parent,basename(filePath),snapshotLimit(row.path), row.path === "history.jsonl" ? "history" : undefined);
        const got=streamHeldFile(file,()=>{});
        checkAt(got.bytes===row.bytes&&got.sha256===row.sha256,'SNAPSHOT_MISMATCH',{ path: String(row.path) },'a listed file does not match its checksum');
      },[()=>{if(file)closeSync(file.fd);},()=>{if(parent!==heldRoot)closeHeldChecked(parent); }]);
      if (row.path === "history.jsonl" || row.path.startsWith("history.jsonl.")) rows.set(row.path, row);
    }
    const topSeen:string[]=[];for(const name of seen)if(!name.startsWith('records/'))topSeen.push(name);
    const retainedCollections=manifest.files.length+seen.size+topFiles.length+topSeen.length;
    let collectionPeak=retainedCollections+topSeen.length+2;
    const expectedRoot = ["records", "snapshot.json", ...topSeen].sort().join("|");
    const rootNames=readdirSync(root);collectionPeak=Math.max(collectionPeak,retainedCollections+rootNames.length);
    const recordNames=readdirSync(recordDirectory);collectionPeak=Math.max(collectionPeak,retainedCollections+rootNames.length+recordNames.length);
    check(seen.has("history.jsonl") && rootNames.sort().join("|") === expectedRoot, "SNAPSHOT_INVALID", "the snapshot directory holds files its manifest does not list");
    check(recordNames.every((n) => n !== LOCK_FILE && seen.has("records/" + n)), "SNAPSHOT_INVALID", "records/ holds files the manifest does not list");
    betweenPasses(directory);
    const companions = HISTORY_COMPANIONS.filter((suffix) => seen.has(`history.jsonl${suffix}`));
    const family = (): string => {
      const names: string[] = []; let unknown = false;
      for (const entry of children(heldRoot)) if (entry.name.startsWith('history.jsonl.')) {
        if (HISTORY_COMPANIONS.some(suffix => entry.name === 'history.jsonl' + suffix)) names.push(entry.name); else unknown = true;
      }
      return unknown ? 'UNLISTED_COMPANION' : names.sort().join('|');
    };
    const listedFamily = companions.map((suffix) => `history.jsonl${suffix}`).sort().join("|");
    check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files are not the ones the manifest lists", "COMPANION_SET_MISMATCH");
    history = openChildFile(heldRoot, "history.jsonl", snapshotLimit("history.jsonl"), "history");
    const want = rows.get("history.jsonl")!, got = streamHeldFile(history, () => {});
    check(got.bytes === want.bytes && got.sha256 === want.sha256, "SNAPSHOT_MISMATCH", "history.jsonl does not match its checksum");
    for (const suffix of companions) {
      const name = `history.jsonl${suffix}`, file = openChildFile(heldRoot, name, companionLimit(suffix));
      held.push(file);
      const bytes = streamHeldFile(file, () => {}), row = rows.get(name)!;
      check(bytes.bytes === row.bytes && bytes.sha256 === row.sha256, "SNAPSHOT_MISMATCH", `${name} does not match its checksum`);
    }
    const lentHistory = history;
    return withOwnedSnapshotFacts(join(root, "history.jsonl"), facts => {
      const identity=facts.fullIdentity();
      confirmFile(lentHistory); for (const file of held) confirmFile(file);
      check(family() === listedFamily, 'SNAPSHOT_MISMATCH', "the history's companion files changed while Core judged them", 'COMPANION_SET_MISMATCH');
      check(identity.head.hash === (manifest.head as HistoryHead).hash, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
      const judgedOff = judgedMismatch(identity, (name) => rows.get(name));
      if (judgedOff?.reason === "HISTORY_MANIFEST_MISMATCH") throw new GatewayError("SNAPSHOT_MISMATCH", false, "history.jsonl as Core judged it is not the file the manifest lists", "HISTORY_MANIFEST_MISMATCH");
        if (judgedOff !== undefined) throw new GatewayError("SNAPSHOT_MISMATCH", false, `${judgedOff.name} as Core judged it is not the file the manifest lists`);
      const result = {
        status: "PRIVATE_SNAPSHOT_VERIFIED" as const, files: seen.size, eventCount:identity.events, pinnedHeadStatus:identity.pinnedHeadStatus,
        anchors: seen.has("history.jsonl.anchors"), witnessState: seen.has("history.jsonl.witness.json"), configuration: seen.has("gateway.json"), currentnessEstablished: false as const, restoreAuthorized: false as const,
      };
      rememberCommandCollections(result,'verify',seen.size,collectionPeak-seen.size);
      return result;
    }, {}, heldRoot, lentHistory, new Map(held.map(file => [file.name.slice('history.jsonl'.length), file])));
  }, [
    () => { if (history !== undefined) closeSync(history.fd); },
    ...[0, 1, 2].map((i) => () => { const file = held[i]; if (file !== undefined) closeSync(file.fd); }),
    () => closeHeldChecked(heldRoot),
  ]);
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
/** SPEC-HEAP-SELF-RAISE-05 (A, table 2.1 rows 4 to 6): the early refusal before an ops write's first whole-history open and
 * before anything is written or locked, with core's one message, word for word; printed as {"status":"REFUSED","reason":
 * "OWNER_WRITE_HEAP_TOO_SMALL","detail":...} on stderr, exit 2 (ops-main.ts). */
const refuseOpsHeap = (historyFile: string, route: string): void => {
  const refusal = heapRefusal(historyFile, route);
  if (refusal !== undefined) throw new GatewayError(refusal.code, false, refusal.message, refusal.code);
};
export async function revokeAuthority(request: RevocationRequest): Promise<RevocationResult> {
  const r = exact(request, ["historyFile", "authority"], ["domain", "owner", "controller", "now"]) as RevocationRequest;
  check(typeof r.historyFile === "string" && typeof r.authority === "string" && r.authority.length > 0);
  refuseOpsHeap(r.historyFile, "irontrellis-mcp-ops revoke");
  const reader = openHistoryStore(r.historyFile);
  // A witness policy with requireOnOpen: the history is confirmed with the remote witnesses before it is read (the owner write asks them anyway).
  if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
  const state = reader.state();
  const principal = state.events[1];
  check(principal?.type === "PRINCIPAL_CREATED", "PROFILE_MISMATCH");
  // RSO-3: both answers below come from the state the first open holds; neither needs the owner open that follows.
  const authority = state.authorities.get(r.authority);
  check(authority !== undefined, "UNKNOWN_AUTHORITY");
  if (authority.revocationEventId !== undefined) {
    return Object.freeze({ status: "ALREADY_REVOKED", authorityId: r.authority, eventId: authority.revocationEventId, head: state.head, historyChanged: false, authorityChanged: false, followsRestart: false });
  }
  const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
  const owner = openLocalOwner({
    historyFile: r.historyFile, domain: r.domain ?? state.genesis.domain, owner: r.owner ?? (principal.data.principalId as string),
    controller: r.controller ?? (typeof recordedController === "string" ? recordedController : (principal.data.principalId as string)), now: r.now ?? Date.now,
    // The file's own format is named (the core opens older formats read only without it, SPEC §16.1).
    format: state.format,
  });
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
      throw new GatewayError("WRITTEN_UNATTESTED", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}), but its pin attestation failed (${code}); the pin keeps its earlier head until \`irontrellis repin\` succeeds`);
    }
    // H3 (FABLE-REVIEW-01, MR-212): rollback or split-view evidence found by the flush comes AFTER the durable revocation, so
    // it is the recorded form with the finding as its reason (COMMITTED_WITH_FINDING, exit 4, as the help text promises), as
    // the attestation failure above is: never a refusal, whose effect would read "Nothing was revoked.".
    if (code === "ROLLBACK_DETECTED") throw new GatewayError("COMMITTED_WITH_FINDING", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}); a check after it found rollback evidence (ROLLBACK_DETECTED): do not revoke again, run \`irontrellis verify\` and treat it as a security event`, "ROLLBACK_DETECTED");
    if (code === "WITNESS_SPLIT_VIEW") throw new GatewayError("COMMITTED_WITH_FINDING", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}); a check after it found a witness split view (WITNESS_SPLIT_VIEW): do not revoke again, run \`irontrellis witness status\` and treat it as a security event`, "WITNESS_SPLIT_VIEW");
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
  // RECOVER-STORAGE-ORDER (RSO-1): the version set first, the cheap way, before the heap check, the lease and the open.
  refuseVersionSetEarly(first.historyFile);
  refuseOpsHeap(first.historyFile, "irontrellis-mcp-ops recover-storage");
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
  if (storage !== lease.directory) throw withFields(new GatewayError("HOST_NOT_OWNED", false, "gateway.json now names another storage directory than the one the lease held covers. Nothing was packed."), { storageDirectory: storage, leaseDirectory: lease.directory });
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
  // RSO-2: the version set first, the cheap way, before the heap check and the open (the refusal of boundStorageGeneration).
  refuseVersionSetEarly(r.historyFile);
  refuseOpsHeap(r.historyFile, "irontrellis-mcp-ops reconcile-fenced");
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

function relayIdentifier(value: unknown, code: GatewayCodeArg): string {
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
