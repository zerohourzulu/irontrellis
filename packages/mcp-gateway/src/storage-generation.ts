/**
 * Durable, fail-closed identity for an attempt directory (version set 2.4, design 02 §2.4). The history records each
 * storage recovery as an owner-signed STORAGE_GENERATION_ADVANCED; the attempt directory holds a marker and the history
 * side holds an anchor, both naming that generation. Nothing here trusts the pair to name the storage id: the id comes from
 * the trusted gateway configuration (`storageId`, `storageSlot`), and the configuration, the history's latest generation for
 * that id and the pair must all agree. A missing marker is unknown, not proof that no dispatch occurred. The recovery
 * writer and every dispatch start use the same history writer lock.
 */
import { randomUUID } from "node:crypto";
import { closeSync, lstatSync, openSync, opendirSync, readSync, unlinkSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { admittedSince, isFormat2_4Versions, readGenesisLine, storageGenerationView, TRELLIS2_FORMAT, versionSetAtLeast, type ReplayState, type StorageGenerationRecordView, type StorageGenerationView } from "@ramex-labs/irontrellis";
import { replaceFileSync } from "@ramex-labs/irontrellis/platform";
import { GatewayError, check, durableCreate, hash, privateDirectory, readPrivate, same, syncDirectory, withOperatorStep } from "./data.ts";
import { closeBudgetCheckpoint } from "./close-budget.ts";

export const STORAGE_PAIR_VERSION = "irontrellis-storage-generation/2";
/** The storage slot a configuration uses when it names none. */
export const DEFAULT_STORAGE_SLOT = "attempts";

/** The trusted configuration's binding: the storage id (absent until the first recovery writes it) and the slot. */
export type StorageBinding = Readonly<{ id: string | undefined; slot: string }>;

/** The marker and the anchor (both identical). */
export type StoragePair = Readonly<{
  version: typeof STORAGE_PAIR_VERSION;
  historyId: string;
  slot: string;
  storageId: string;
  storage: string;
  directoryDevice: string;
  directoryInode: string;
  generationId: string;
  eventPosition: number;
}>;

/** An accepted generation: the pair, and the recovery boundary read from the history only. */
export type StorageGeneration = StoragePair & Readonly<{ recoveryHeadPosition: number }>;

/** The history's record for one storage id, as core's detached view carries it. */
type GenerationRecord = StorageGenerationRecordView;
/**
 * The history's proof that a generation was published (an admission at or after the position). Asked only on the refusal
 * path, never on an accepted check. Absent, the check fails closed: nothing is ever "unpublished".
 */
export type PublicationProof = (eventPosition: number) => boolean;

const HEX64 = /^0x[0-9a-f]{64}$/;
const PAIR_KEYS = ["directoryDevice", "directoryInode", "eventPosition", "generationId", "historyId", "slot", "storage", "storageId", "version"].sort().join(",");
/** Bound the history-directory walk and private anchor reads without weakening publication uniqueness. */
const MAX_PUBLICATION_DIRECTORY_ENTRIES = 4096;
const MAX_PUBLICATION_ANCHOR_CANDIDATES = 64;

export const STORAGE_REMEDIES = Object.freeze({
  STORAGE_GENERATION_REQUIRED: "upgrade to 2.4 (irontrellis upgrade --to 2.4), then irontrellis-mcp-ops recover-storage",
  GENERATION_UNRECORDED: "No storage recovery is recorded for this configuration's storage: an owner must check the attempt directory and run `irontrellis-mcp-ops recover-storage --config <gateway.json>`.",
  GENERATION_UNPUBLISHED: "The history records a storage generation that the attempt directory does not show yet: run `irontrellis-mcp-ops recover-storage --config <gateway.json>` (no flag) to publish it.",
  GENERATION_PUBLISHED_ELSEWHERE: "This storage generation is already published to another attempt directory. Use that directory if it is there. Stop every gateway and check the directory and its mount (irontrellis-mcp-ops inspect --config <gateway.json>). Only if it is the right one, and with no undo: irontrellis-mcp-ops recover-storage --config <gateway.json> --new. Earlier calls can then become outcome unknown; keep the records. Guide: OPERATIONS.md, \"Recover attempt storage\".",
  GENERATION_SCAN_LIMIT: `Storage publication scan exceeds ${MAX_PUBLICATION_DIRECTORY_ENTRIES} total directory entries or ${MAX_PUBLICATION_ANCHOR_CANDIDATES} exact anchor-family candidates. Keep all files; have an owner review and correct the history directory layout, then retry the same command. Repeating \`--new\` cannot resolve this scan limit.`,
  GENERATION_ANCHOR_INVALID: "A storage-publication anchor is unreadable, malformed or inconsistent. Keep it; have the owner inspect and restore the named anchor before retrying. Do not delete anchors or repeat `--new`.",
  GENERATION_MISMATCH: "The attempt directory's storage generation does not match the history. Stop every gateway and check the directory and its mount (irontrellis-mcp-ops inspect --config <gateway.json>). Only if it is the right one, and with no undo: irontrellis-mcp-ops recover-storage --config <gateway.json> --new. Without --new that command signs nothing in this case and says, where it can, which part of the directory's record differs. Earlier calls can then become outcome unknown; keep the records. Guide: OPERATIONS.md, \"Recover attempt storage\".",
  STORAGE_ID_MISMATCH: "The configuration, the history and the attempt directory name different storage ids: an owner must check which storage this configuration is meant to use.",
  ANCHOR_REPORTS_FULL: "The gateway holds too many anchor reports, and nothing was sent. Ask the operator to archive finished anchor reports, then ask for the same call again.",
  // B3 §13 (spec r3), the fixed sentences.
  RECORDS_AHEAD_OF_HISTORY: "The record directory has acted on a later history than this file holds. Nothing was deleted and no call is sent. Put the newer history file back. If the older history is the one to keep, the owner accepts that with `irontrellis verify --accept-rollback`, then runs `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`; calls admitted before then stay reconcile-only.",
  PACK_TAMPERED: "A file in packed/ does not match the record it belongs to. Nothing was deleted and no call is sent. Compare packed/ with your last snapshot; restore the missing or changed file.",
  // SNAPSHOT2-CHOICES-03: a format-2 gateway cannot check receipts, the marker or the high-water record without the full
  // history state; inspect can.
  RECORDS_UNVERIFIABLE: "packed/ holds receipts, a retention marker or a high-water record, which this gateway cannot check against the history it reads. Nothing was deleted and no call is sent. Run `irontrellis-mcp-ops inspect --config <gateway.json>`: it checks them against the full history and names what it finds.",
});
export type StorageRefusalReason = Exclude<keyof typeof STORAGE_REMEDIES, "STORAGE_GENERATION_REQUIRED">;

const refuse = (reason: StorageRefusalReason): never => { throw new GatewayError("STORAGE_UNAVAILABLE", false, STORAGE_REMEDIES[reason], reason); };

/** Everything else agrees, so the directory is the recorded one, or a restore or clone of its whole disk: only the owner can tell. */
const DEVICE_ONLY_STEP = "A restart of the machine, or attaching the disk again, can change the device number. A disk that was restored or cloned looks the same here. Make sure that it was a restart: see when the machine was last started, and look in the backup program, the virtual machine's host or the cloud console for a restore, a snapshot that was taken back or a clone of this disk or of the history since the gateway last ran. Then an owner runs `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`. Its cost: jobs admitted before it can only be reconciled; they are never sent again.";
/** GENERATION_MISMATCH that names, without their values, the parts of the directory's record that are no longer true. */
function refuseDirectory(recorded: StoragePair, dir: string, identity: ReturnType<typeof directoryIdentity> | undefined, generationAgrees: boolean): never {
  const parts = [...(recorded.storage === dir ? [] : ["path"]), ...(identity === undefined || identity.directoryDevice === recorded.directoryDevice ? [] : ["device number"]),
    ...(identity === undefined || identity.directoryInode === recorded.directoryInode ? [] : ["file number"])];
  if (parts.length === 0) return refuse("GENERATION_MISMATCH");
  const error = new GatewayError("STORAGE_UNAVAILABLE", false, `The attempt directory is not as its record says. What differs: ${parts.join(", ")}.`, "GENERATION_MISMATCH");
  throw generationAgrees && parts.join() === "device number" ? withOperatorStep(error, DEVICE_ONLY_STEP) : error;
}

function paths(historyFile: string, storage: string) {
  const dir = privateDirectory(storage);
  const anchor = `${resolve(historyFile)}.attempt-storage-${hash({ storage: dir }).slice(2)}.json`;
  return { dir, anchor, marker: join(dir, "irontrellis-storage-generation.json") };
}
function directoryIdentity(dir: string) {
  const stat = lstatSync(dir, { bigint: true });
  check(stat.isDirectory(), "STORAGE_UNAVAILABLE");
  return { directoryDevice: stat.dev.toString(), directoryInode: stat.ino.toString() };
}
function validPair(value: unknown): value is StoragePair {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  return Object.keys(r).sort().join(",") === PAIR_KEYS && r.version === STORAGE_PAIR_VERSION &&
    typeof r.historyId === "string" && HEX64.test(r.historyId) && typeof r.storageId === "string" && HEX64.test(r.storageId) &&
    typeof r.generationId === "string" && HEX64.test(r.generationId) && typeof r.slot === "string" && r.slot.length > 0 && r.slot.length <= 128 &&
    typeof r.storage === "string" && typeof r.directoryDevice === "string" && /^\d+$/.test(r.directoryDevice) &&
    typeof r.directoryInode === "string" && /^\d+$/.test(r.directoryInode) && Number.isSafeInteger(r.eventPosition) && (r.eventPosition as number) >= 0;
}
/** Absent (no file), a valid pair file, or "INVALID" (present but unreadable, linked, partial or of another shape). */
function readPairFile(path: string): StoragePair | "ABSENT" | "INVALID" {
  try { lstatSync(path); } catch (error) { return (error as { code?: unknown }).code === "ENOENT" ? "ABSENT" : "INVALID"; }
  try { const value = readPrivate<unknown>(path); return validPair(value) ? value : "INVALID"; } catch { return "INVALID"; }
}

/** Below version set 2.4 the effect paths refuse (design 02 §2.6); inspection reports instead (see `inspectStorageGeneration`). */
export function requireVersionSet(state: ReplayState | StorageGenerationView): void {
  const at24 = "atVersionSet24" in state ? state.atVersionSet24 : versionSetAtLeast(state, "2.4");
  if (!at24) throw new GatewayError("FORMAT_READ_ONLY", false, STORAGE_REMEDIES.STORAGE_GENERATION_REQUIRED, "STORAGE_GENERATION_REQUIRED");
}
/** The literal the version-set pre-check looks for, and the two bytes of a JSON \u escape, through which a writer other than
 * this one could spell it differently. */
const UPGRADE_TOKEN = Buffer.from("HISTORY_VERSION_UPGRADED", "latin1"), ESCAPE = Buffer.from("\\u", "latin1");
/** Whether the file holds either needle, read in bounded chunks (1 MiB, plus an overlap of the longer needle's length). */
function historyMayHoldUpgrade(historyFile: string): boolean {
  const fd = openSync(historyFile, "r");
  try {
    const keep = UPGRADE_TOKEN.length - 1, chunk = Buffer.allocUnsafe(1 << 20), window = Buffer.allocUnsafe(keep + chunk.length);
    let carried = 0;
    for (let position = 0; ;) {
      const read = readSync(fd, chunk, 0, chunk.length, position);
      if (read === 0) return false;
      chunk.copy(window, carried, 0, read);
      const view = window.subarray(0, carried + read);
      if (view.includes(UPGRADE_TOKEN) || view.includes(ESCAPE)) return true;
      carried = Math.min(keep, view.length);
      view.copy(window, 0, view.length - carried);
      position += read;
    }
  } finally { closeSync(fd); }
}
/**
 * RECOVER-STORAGE-ORDER and RSO-1/RSO-2 (the Coordinator's rulings 20261125T165728Z and 20261125T170033Z): the version-set
 * refusal of requireVersionSet, decided before the lease and the whole-history open where it surely applies. The genesis line
 * alone (readGenesisLine) gives the set the history was created at, and only HISTORY_VERSION_UPGRADED raises it. A format-2
 * history whose genesis is below 2.4 and whose bytes hold neither the literal upgrade type nor any \u escape cannot have been
 * upgraded, so the refusal is today's, early: same code, reason and message. In every other case (a 2.4 genesis, either
 * needle anywhere, another format, a first line that cannot be read) this returns and today's order decides after the open:
 * never more permissive than today.
 */
export function refuseVersionSetEarly(historyFile: string): void {
  let genesis: ReturnType<typeof readGenesisLine>;
  try { genesis = readGenesisLine(historyFile); } catch { return; }
  if (genesis === undefined || genesis.format !== TRELLIS2_FORMAT) return;
  const versions = (genesis.event as { data?: { versions?: unknown } } | null)?.data?.versions;
  if (versions === undefined || isFormat2_4Versions(versions)) return;
  let mayHold: boolean;
  try { mayHold = historyMayHoldUpgrade(historyFile); } catch { return; }
  if (!mayHold) requireVersionSet({ atVersionSet24: false } as StorageGenerationView);
}
/** The history's latest generation for the configured binding, after the configuration ↔ history checks. */
function recordedGeneration(binding: StorageBinding, view: StorageGenerationView): GenerationRecord {
  if (binding.id === undefined) return view.slotStorageId === null ? refuse("GENERATION_UNRECORDED") : refuse("STORAGE_ID_MISMATCH");
  check(HEX64.test(binding.id), "STORAGE_UNAVAILABLE");
  const record = view.record;
  if (record === null || record.storageId !== binding.id) return view.slotStorageId === null ? refuse("GENERATION_UNRECORDED") : refuse("STORAGE_ID_MISMATCH");
  // One slot per id for life; a rebound slot's old id never becomes active again.
  if (record.slot !== binding.slot || record.retired || view.slotStorageId !== binding.id) return refuse("STORAGE_ID_MISMATCH");
  return record;
}

/**
 * Read only. Accepts only when the configuration names the slot's active id in the history, the marker equals the anchor,
 * and both name that id's latest recorded generation (id, generation, event position, history, slot) for this exact
 * directory. Every value is compared exactly.
 */
export function requireStorageGeneration(historyFile: string, storage: string, binding: StorageBinding, state: ReplayState, historyId?: string): StorageGeneration {
  // PCQ-200-01 (Astra-Review G1, Astra-Sec A3/A4): under pack at close's budget, the check and its publication proof (a scan of
  // the admissions, asked only on the refusal path) each start only before the deadline; elsewhere the checkpoints do nothing.
  // Past it the close defers: which refusal applies is decided by the next close or `pack`, never guessed without the proof.
  closeBudgetCheckpoint("storage-generation");
  return checkStorageGeneration(historyFile, storage, binding, storageGenerationView(state, binding), (position) => { closeBudgetCheckpoint("storage-generation.proof"); return admittedSince(state, position); }, historyId);
}

/**
 * The check itself, on core's detached view (`storageGenerationView`, built under the writer lock where the caller holds
 * it) and an optional publication proof. This is what a caller without live state (the H2 composite) uses.
 */
export function checkStorageGeneration(historyFile: string, storage: string, binding: StorageBinding, view: StorageGenerationView, proof?: PublicationProof, historyId: string = view.historyId): StorageGeneration {
  requireVersionSet(view);
  check(view.slot === binding.slot, "INVALID_INPUT", "the view was built for another slot");
  check(historyId === view.historyId, "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
  const record = recordedGeneration(binding, view);
  let p: ReturnType<typeof paths>;
  try { p = paths(historyFile, storage); } catch { return refuse("GENERATION_MISMATCH"); }
  const marker = readPairFile(p.marker), anchor = readPairFile(p.anchor);
  const files = [marker, anchor];
  const exact = (f: StoragePair | "ABSENT" | "INVALID"): f is StoragePair => f !== "ABSENT" && f !== "INVALID" &&
    f.historyId === historyId && f.slot === binding.slot && f.storageId === record.storageId && f.storage === p.dir &&
    f.generationId === record.generationId && f.eventPosition === record.eventPosition;
  if (exact(marker) && exact(anchor) && same(marker, anchor)) {
    let identity;
    try { identity = directoryIdentity(p.dir); } catch { return refuse("GENERATION_MISMATCH"); }
    if (!same(identity, { directoryDevice: marker.directoryDevice, directoryInode: marker.directoryInode })) return refuseDirectory(marker, p.dir, identity, true);
    return Object.freeze({ ...marker, recoveryHeadPosition: record.recoveryHeadPosition });
  }
  // GENERATION_UNPUBLISHED only when the latest generation was never published, so no operation can have run under it: the
  // anchor (beside the history; replaced by atomic rename, so a crash leaves the earlier one) does not name it yet. It is
  // absent (this id's first generation), names this id's previous generation, or, for a rebind's first generation, the
  // slot's retired id at that id's last generation. The marker is absent or names the previous or the latest generation.
  // A present file must name this history, slot and directory, and this directory's identity. Anything else, notably an
  // anchor that already names the latest generation with the marker gone or the directory replaced (storage lost after
  // publication), is GENERATION_MISMATCH: only `recover-storage --new` (a new boundary) may follow it, never a republish.
  let identity: ReturnType<typeof directoryIdentity> | undefined;
  try { identity = directoryIdentity(p.dir); } catch { identity = undefined; }
  const here = (f: StoragePair) => identity !== undefined && f.historyId === historyId && f.slot === binding.slot && f.storage === p.dir &&
    f.directoryDevice === identity.directoryDevice && f.directoryInode === identity.directoryInode;
  const previous = (f: StoragePair) => f.storageId === record.storageId && record.previousGenerationId !== null && f.generationId === record.previousGenerationId;
  const retiredLast = (f: StoragePair) => {
    if (record.previousGenerationId !== null || f.storageId === record.storageId) return false;
    return view.retiredInSlot.some((old) => old.storageId === f.storageId && old.retired && old.slot === binding.slot && old.generationId === f.generationId && old.eventPosition === f.eventPosition);
  };
  const anchorBehind = anchor === "ABSENT" ? record.previousGenerationId === null : anchor !== "INVALID" && here(anchor) && (previous(anchor) || retiredLast(anchor));
  const markerBehind = marker === "ABSENT" || (marker !== "INVALID" && here(marker) && (exact(marker) || previous(marker) || retiredLast(marker)));
  // The history's own proof of publication: an admission after the latest recovery event was made under that generation,
  // so the generation was published, whatever the side files now say (a deleted anchor cannot reopen the republish path).
  // Asked only here, on the refusal path; without a proof the answer is "published" (fail closed: no republish offered).
  if (anchorBehind && markerBehind && proof !== undefined && !proof(record.eventPosition)) return refuse("GENERATION_UNPUBLISHED");
  // A file naming another id that is not this slot's retired predecessor: the three sources disagree.
  if (files.some((f) => f !== "ABSENT" && f !== "INVALID" && f.storageId !== record.storageId && !retiredLast(f))) return refuse("STORAGE_ID_MISMATCH");
  const recorded = files.find((f): f is StoragePair => f !== "ABSENT" && f !== "INVALID");
  return recorded === undefined ? refuse("GENERATION_MISMATCH") : refuseDirectory(recorded, p.dir, identity, false);
}

/**
 * Inspection and snapshots keep working below 2.4 (design 02 §2.6): `undefined` there (no recorded recovery to bound
 * admissions by); at 2.4 the same checks as `requireStorageGeneration`.
 */
export function inspectStorageGeneration(historyFile: string, storage: string, binding: StorageBinding, state: ReplayState): StorageGeneration | undefined {
  return versionSetAtLeast(state, "2.4") ? requireStorageGeneration(historyFile, storage, binding, state) : undefined;
}
/** The same, on core's detached view (callers without live state). */
export function inspectStorageGenerationView(historyFile: string, storage: string, binding: StorageBinding, view: StorageGenerationView, proof?: PublicationProof): StorageGeneration | undefined {
  return view.atVersionSet24 ? checkStorageGeneration(historyFile, storage, binding, view, proof) : undefined;
}

/** The bounded environmental checks shared by pre-append recovery and locked publication. */
function scanPublicationAnchors(historyFile: string, inspect: (pair: StoragePair) => void): void {
  const parent = dirname(resolve(historyFile)), prefix = `${basename(historyFile)}.attempt-storage-`;
  let entries = 0, anchors = 0;
  try {
    const directory = opendirSync(parent, { bufferSize: 1 });
    try {
      for (let entry = directory.readSync(); entry !== null; entry = directory.readSync()) {
        if (++entries > MAX_PUBLICATION_DIRECTORY_ENTRIES) return refuse("GENERATION_SCAN_LIMIT");
        if (!entry.name.startsWith(prefix) || !/^[0-9a-f]{64}\.json$/.test(entry.name.slice(prefix.length))) continue;
        if (++anchors > MAX_PUBLICATION_ANCHOR_CANDIDATES) return refuse("GENERATION_SCAN_LIMIT");
        const name = entry.name, found = readPairFile(join(parent, name));
        const invalid = (): never => { throw new GatewayError("STORAGE_UNAVAILABLE", false,
          `Anchor ${JSON.stringify(name)} is unreadable, malformed or inconsistent. Keep it; have the owner inspect and restore it before retrying. Do not delete anchors or repeat \`--new\`.`,
          "GENERATION_ANCHOR_INVALID"); };
        // Includes disappearing/changing files, links, non-regular files and oversized private reads.
        if (found === "ABSENT" || found === "INVALID") return invalid();
        if (resolve(found.storage) !== found.storage || entry.name !== `${prefix}${hash({ storage: found.storage }).slice(2)}.json`) return invalid();
        inspect(found);
      }
    } finally { directory.closeSync(); }
  } catch (error) {
    if (error instanceof GatewayError) throw error;
    return refuse("GENERATION_MISMATCH");
  }
}

/** Caller holds the history writer lock; a known bad environment must refuse before a recovery event is appended. */
export function assertStoragePublicationEnvironment(historyFile: string): void {
  scanPublicationAnchors(historyFile, () => {});
}

/** Under the history writer lock, one generation can be published to only one directory. */
function assertSinglePublication(historyFile: string, pair: StoragePair): void {
  scanPublicationAnchors(historyFile, (found) => {
    if (found.historyId === pair.historyId && found.slot === pair.slot && found.storageId === pair.storageId &&
        found.generationId === pair.generationId && found.eventPosition === pair.eventPosition &&
        (found.storage !== pair.storage || found.directoryDevice !== pair.directoryDevice || found.directoryInode !== pair.directoryInode))
      return refuse("GENERATION_PUBLISHED_ELSEWHERE");
  });
}

/**
 * Writes the pair for `record` (the history's latest generation for the binding), synchronously: the marker, then the
 * anchor, each by temp file, fsync, rename and directory fsync (design 02 §2.5). The caller holds the history writer lock.
 * An interruption between the two leaves them disagreeing, which refuses every operation until it is republished.
 */
export function publishStorageGeneration(historyFile: string, storage: string, historyId: string, record: Readonly<{ storageId: string; slot: string; generationId: string; eventPosition: number }>): void {
  const p = paths(historyFile, storage);
  check(HEX64.test(historyId) && HEX64.test(record.storageId) && HEX64.test(record.generationId) && Number.isSafeInteger(record.eventPosition) && record.eventPosition >= 0, "INVALID_INPUT");
  const pair: StoragePair = Object.freeze({ version: STORAGE_PAIR_VERSION, historyId, slot: record.slot, storageId: record.storageId, storage: p.dir,
    ...directoryIdentity(p.dir), generationId: record.generationId, eventPosition: record.eventPosition });
  assertSinglePublication(historyFile, pair);
  const nonce = randomUUID(), markerTemp = `${p.marker}.${nonce}.tmp`, anchorTemp = `${p.anchor}.${nonce}.tmp`;
  try {
    durableCreate(markerTemp, pair);
    replaceFileSync(markerTemp, p.marker); syncDirectory(p.dir);
    durableCreate(anchorTemp, pair);
    replaceFileSync(anchorTemp, p.anchor); syncDirectory(dirname(p.anchor));
  } finally {
    for (const tmp of [markerTemp, anchorTemp]) { try { unlinkSync(tmp); } catch { /* Not present or best-effort cleanup. */ } }
  }
}

/** Admissions at or before a recovery boundary must be reconciled, never resent. The boundary comes from the history. */
export function predatesStorageRecovery(generation: StorageGeneration | undefined, admissionPosition: number): boolean {
  check(Number.isSafeInteger(admissionPosition) && admissionPosition >= 0, "INVALID_INPUT");
  return generation !== undefined && admissionPosition <= generation.recoveryHeadPosition;
}
