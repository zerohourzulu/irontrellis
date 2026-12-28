import { historyReadMark } from "./history-read-observation.ts";
/**
 * Migration to format 2 (SPEC-IRONTRELLIS-CORE-v2 §16.2, the eight steps; addendum A-17) from a legacy
 * (`continuity-event/0.2`) or a format-1 (`irontrellis-event/1`) source. The target history's genesis carries
 * `migratedFrom` (the source's final head in its own algorithm, its last store-line `recordHash`, its genesis and
 * `versions` as written) and its events 1..n transcribe the source events 1..n (same ids, types, timestamps; step 2:
 * Amount markers → strings on the exhaustive path list, new `/2` control signatures with a format-1 source's `/1`
 * authorization kept as `sourceControlAuthorization`, `declarationAuthorization: null` on prefix declarations, legacy
 * sessions gain `credentialScheme`, everything runtime-signed verbatim), so target positions equal source positions.
 * Replay validates the prefix against the source's shadow (step 3, `state.ts openShadow`; the reader inverts the
 * transcription with `transcription.ts invertTranscription`). The source file is never modified: it stays the archive
 * (and a ZK-provable file); after a completed migration it is fenced by `<source>.migrated` (step 6) and every later
 * open of it is read only (`FORMAT_READ_ONLY {reason: "MIGRATED", target}`).
 *
 * Idempotent resume (step 7): the plan `<target>.migration-plan.json` (`irontrellis-migration-plan/1`, atomic) is
 * written first; a re-run with the same plan verifies the outputs that exist (target file, pin, snapshot, fence) and
 * resumes at the first missing one; `migrationStatus(plan)` reports the phase from the actual files. The control
 * signatures are deterministic (Ed25519; RFC 6979 for secp256k1), so a re-run transcribes byte-identical events and a
 * partial or corrupt target is simply rewritten. Capacity: the whole target is dry-run on a private format-2 state
 * before a byte is written, so a source whose transcription would hit the format-2 reserve or a cap is refused up front
 * (`MIGRATION_UNSUPPORTED {reason: "CAPACITY"}`). Plan-time refusals of a source that stays read only: a rotation or witness
 * binding (`SOURCE_KEY_ROTATED`, `SOURCE_WITNESS_BOUND`, A-63.1) and a key failing the §3.3 declaration test (`SOURCE_KEY_INVALID`, A-79.1).
 *
 * Pre-rotation and key custody are as the format-1 migration: by default the target genesis commits the new owner key
 * to a next key (`<target>.owner-next-key.json`, a `nextSigner`, a `nextKeyReference` or a `nextPublicKey`);
 * `nextKey: false` migrates without one.
 */
import { lstatSync, existsSync, statSync, unlinkSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { FORMAT2_1_VERSIONS, FORMAT2_2_VERSIONS, FORMAT2_3_VERSIONS, FORMAT2_4_VERSIONS, FORMAT2_VERSIONS, LEGACY_FORMAT, PROJECTION_VERSION, TRELLIS2_FORMAT, TRELLIS_FORMAT } from "./events.ts";
import { adapterPolicyAllowedForVersionSet } from "./adapter-editions.ts";
import { applyEvent, createReplayState } from "./replay.ts";
import {
  createNextOwnerKeyFile, createOwnerKeyFile, loadNextOwnerKeyFile, loadOwnerKeyFile, nextOwnerKeyPathFor, ownerKeyPathFor, readKeyReferenceFile, signControlEvent, writeKeyReferenceFile,
  type Signer,
} from "./signer.ts";
import { OWNER_KEY_REF_VERSION, OWNER_NEXT_KEY_REF_VERSION, parseKeyReference, parsePublicKey, publicKeySigner, referenceSigner, withReferenceVersion, type OwnerKeyReference } from "./custody/reference.ts";
import { ownerKeyDigest, verifyHeadAttestationFacts } from "./owner-keys.ts";
import { suiteFor } from "./crypto/suites.ts";
import { ed25519KeyCheck } from "./crypto/ed25519-point.ts";
import { EngineError } from "./errors.ts";
import { formatLabelMessage } from "./format-releases.ts";
import { canonicalPath, createHistoryStore, encodedHistoryBytes, markerTargetOf, parseReadOnlyRecord, markerTargetPath, migratedMarkerPathFor, MIGRATED_MARKER_VERSION, openHistoryStore, readMigratedMarker, type HistoryStore, type MigratedMarker, type PinnedHead } from "./store.ts";
import { readSnapshotBase } from "./snapshot.ts";
import { parseStrictJson } from "./strict-json.ts";
import { rootAt, stateRecordsOf } from "./state-records.ts";
import { canonicalEncode } from "./canonical.ts";
import { IronTrellisError, requireCondition, time } from "./input.ts";
import { capturedReference, captureWrittenBy, DEFAULT_FORMAT2_VERSION_SET, FORMAT2_VERSION_SET_NAMES, IRONTRELLIS_WRITTEN_BY, nextFreeOwnerKeyId, POLICY_VERSIONS, sameAppendRecordData, signerFailure, translate, type Format2VersionSet, type SameAppendDisposition } from "./owner.ts";
import type { WrittenBy } from "./types.ts";
import { transcribeData } from "./transcription.ts";
import { openNewFileAtName, isNotRegularFileError, readRegularFileSync, replaceFileSync, syncDirectorySync, writeAllSync } from "./platform.ts";
import { closeSync, openSync, fsyncSync } from "node:fs";
import { dirname } from "node:path";
import { intentSameAppend, readDispositionLog, type LogView } from "./dispositions.ts";
import { CONTROL_EVENT_TYPES, type CanonicalEvent, type ContentHash, type HistoryFormat, type HistoryHead, type ReplayState } from "./types.ts";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

// Only migrateHistory can mark the exact batch produced by transcribe.
// The reader returns the last verified source position, never a caller flag.
const verifiedTranscriptions = new WeakMap<readonly CanonicalEvent[], number>();
export function transcribedPrefixEnd(batch: readonly CanonicalEvent[]): number | undefined {
  return verifiedTranscriptions.get(batch);
}

export const MIGRATION_PLAN_VERSION = "irontrellis-migration-plan/1";
/** TEST ONLY (builder test T4): a hook called at `plan-written`, `target-written` and `before-fence`; a test's worker process kills itself there. */
let cutHook: ((name: string) => void) | undefined;
const setMigrationCutHookForTests = (hook: ((name: string) => void) | undefined): void => { cutHook = hook; };
const cut = (name: string): void => { cutHook?.(name); };
export const migrationPlanPathFor = (target: string): string => `${target}.migration-plan.json`;

export type MigrationOptions = Readonly<{
  /** The legacy (`continuity-event/0.2`) or format-1 (`irontrellis-event/1`) history file. */
  source: string;
  /** The format-2 history file to create. */
  target: string;
  /** The plan file; default `<target>.migration-plan.json`. */
  plan?: string;
  /** Owner key for the target's control events; default: a fresh `<target>.owner-key.json`. */
  signer?: Signer;
  /** The target's owner key is held by the signer this reference names (written to `<target>.owner-key.json`, no secret). Excludes `signer`. */
  ownerKeyReference?: OwnerKeyReference;
  now: () => number;
  /**
   * Migrate a source whose pinned head is missing or does not match the file (SPEC §16.2 step 1, the format-1 rule): a legacy
   * file is unsigned and most Continuity-written histories have no pin; a format-1 file normally has one. The caller
   * opts in explicitly, having checked the source by other means.
   */
  acceptUnpinnedSource?: boolean;
  /** Adopt an owner key file already at `<target>.owner-key.json` (and a next-key file) instead of refusing with KEY_EXISTS. */
  reuseExistingKey?: boolean;
  /** Pre-rotation (default true): the target genesis commits the owner key to a next key. */
  nextKey?: boolean;
  nextSigner?: Signer;
  nextKeyReference?: OwnerKeyReference;
  nextPublicKey?: string;
  /** Addendum A-17.2: genesis fields the migration options may add (absent otherwise). */
  capacity?: Readonly<{ maxEvents: number | null; maxStateRecords?: number | null }>;
  checkpointPolicy?: Readonly<{ everyEvents: number | null }>;
  projection?: typeof PROJECTION_VERSION | null;
  /** A-179.1: the target genesis's session time horizon (≥ 1, or `null`); sessions surviving the prefix cannot write until the first time-advancing owner event after it. */
  sessionTimeHorizonMs?: number | null;
  /**
   * SPEC §5.1.1 and founder ruling 4d: the target's format-2 version set. Default: `DEFAULT_FORMAT2_VERSION_SET` ("2.4"),
   * except for a source that selects E4–E6: its remote-report admissions name the original acknowledgment literal and a
   * 2.1 genesis may not select E4–E6, so it keeps 2.0. Naming "2.1" for such a source is MIGRATION_UNSUPPORTED.
   */
  versionSet?: Format2VersionSet;
  /** SPEC §5.1.1: the 2.1 target genesis's `writtenBy` (default: the migrating release, `IRONTRELLIS_WRITTEN_BY`). */
  writtenBy?: WrittenBy;
  /**
   * A-40.3: the migration id (`0x` + 64 hex) to write into a NEW plan; default 32 fresh random bytes. For reproducible
   * test twins only (the regenerated suite pins migration roots, G2.5); a re-run always takes the id from the plan.
   */
  migrationId?: ContentHash;
  /**
   * Version set 2.3: the dispositions of the overrides this migration uses (`migrate --reuse-existing-key`,
   * `--no-next-key`, `--accept-unpinned-source`; each only with its option). They are written into the NEW plan with
   * their event ids and times, and appended after the transcribed events, covering the genesis. A re-run takes them from
   * the plan, so the target is rewritten byte for byte; a re-run naming other dispositions is PLAN_MISMATCH.
   * 4ge R7 (Astra-Sec HIGH 1): each must be the intent line of `dispositionLog` exactly (the plan keeps only its id and
   * the line's sha256; a re-run rebuilds the disposition from the log, never from the plan file).
   */
  dispositions?: readonly SameAppendDisposition[];
  /**
   * Version set 2.3: the disposition log holding the intents of `dispositions`. 4ge R8 (Astra's G3 R7 point 1): a re-run
   * that names it (the CLI always does when the migration uses an override) binds the plan's dispositions to what the log
   * says independently: for each override of this run, the newest intent for that path naming this target. The plan must
   * hold exactly those, so a removed, emptied or swapped list is PLAN_MISMATCH. Without it, a re-run reads the plan's log.
   */
  dispositionLog?: string;
}>;
/**
 * 4ge R7 (Astra-Sec HIGH 1): a disposition as the plan holds it: the intent's id and the sha256 of its line in the
 * hash-chained disposition log, nothing more. The record's id is `event:disposition:<intentId>` and its time the
 * intent's, so nothing the plan file supplies is signed.
 */
export type PlannedDisposition = Readonly<{ intentId: string; intentLineSha256: string }>;
type RebuiltDisposition = Readonly<{ eventId: string; timestamp: number; disposition: SameAppendDisposition }>;
export type MigrationResult = Readonly<{
  sourceHead: HistoryHead; targetHead: HistoryHead; eventCount: number; ownerKeyId: string;
  /** A-41.3: the target's `historyId` (`recordHash(0)`), to pin readers to it (hook and gateway configs). */
  historyId: ContentHash;
  /** SPEC §7.1: `rootAt(targetHead.position)`. */
  stateRoot: ContentHash;
  phase: "FENCED"; target: string; plan: string;
  /** A-52.2: the transcribed sessions without `expiresAt` — valid for the prefix only; post-prefix signing needs a fresh finite-expiry session. */
  sessionsWithoutExpiry: readonly string[];
  nextKeyDigests?: readonly ContentHash[]; nextKeyId?: string; nextKeyFile?: string;
}>;
export type MigrationPlan = Readonly<{
  version: typeof MIGRATION_PLAN_VERSION; source: string; sourceFormat: HistoryFormat; sourceHead: HistoryHead; target: string;
  ownerKey: Readonly<{ keyId: string; scheme: string; credential: string }>; createdAt: number;
  /** A-40.3: 32 random bytes (`0x` + 64 hex) drawn at plan time and carried in the target's `migratedFrom.migrationId`. */
  migrationId: ContentHash;
  /** Version set 2.3: the override dispositions, drawn at plan time (absent when there are none). */
  dispositions?: readonly PlannedDisposition[];
  /** Version set 2.3: the disposition log their intent lines are in (present with `dispositions`). */
  dispositionLog?: string;
  /**
   * 4ge R8 (Astra-Sec's R7 delta, finding 1): the owner key's signature, made at plan time, over a commitment to this
   * migration's dispositions: the migration id, target, source head, owner key, overrides, each intent's id and line
   * sha256, the log's path and the sha256 of its first line (present with `dispositions`). A resume verifies it against
   * the key it runs with before anything is used, so a plan and a log replaced together are refused.
   */
  dispositionsCommitment?: Readonly<{ hash: ContentHash; signature: string }>;
  /**
   * 4ge (Astra's G3 R2): the migrate override paths the plan was made with, sorted (written by every new plan, [] for
   * none). A re-run with other overrides is PLAN_MISMATCH: an override is never applied without its notice and intent.
   * A plan from 1.0.0-rc.2.3 or earlier has no list and is resumed only without overrides.
   */
  overrides?: readonly string[];
  /**
   * 4ge (Astra's G3 R4, the Coordinator's ruling): the next-key commitment the plan was made with ([] for none). A resume
   * with a different next key is PLAN_MISMATCH: a deliberate change is a new migration, not a resume.
   */
  nextKeyDigests?: readonly string[];
}>;
export type MigrationPhase = "PLANNED" | "WRITTEN" | "PINNED" | "FENCED";
export type MigrationStatus = Readonly<{
  phase: MigrationPhase;
  /** Whether every output present verifies (the target replays with the plan's `migratedFrom`, the pin is attested by the plan's owner key, the fence names the source and target heads). */
  verified: boolean;
  plan: string; source: string; target: string; sourceHead: HistoryHead;
  /** Which outputs exist. */
  outputs: Readonly<{ target: boolean; pin: boolean; snapshot: boolean; fence: boolean }>;
  /** What failed verification, when `verified` is false. */
  problems: readonly string[];
}>;

const unsupported = (reason: string, detail?: Readonly<Record<string, unknown>>): IronTrellisError => new IronTrellisError("MIGRATION_UNSUPPORTED", false, reason, detail);
const isSigner = (value: unknown): value is Signer => value !== null && typeof value === "object" && typeof (value as Signer).keyId === "string" &&
  typeof (value as Signer).credential === "string" && typeof (value as Signer).scheme === "string" && typeof (value as Signer).signHash === "function";

/**
 * The record hash of the source's last line, read from the file itself (the source store's own chain field; SPEC §16.2 step 4, A-17.4).
 * F1C: a legacy or format-1 line is read as the store reads it (parseReadOnlyRecord: no duplicate member, the writer's exact bytes).
 */
const lastRecordHash = (path: string, format: HistoryFormat): ContentHash => {
  historyReadMark("read", "history", path, "migrate/lastRecordHash/entry");
  const lines = readRegularFileSync(path, "utf8").split("\n").filter((line) => line.length > 0);
  const lastLine = lines[lines.length - 1] ?? "null";
  const last: unknown = format === TRELLIS2_FORMAT ? parseStrictJson(lastLine) : parseReadOnlyRecord(lastLine, format);
  const hash = (last as { recordHash?: unknown } | null)?.recordHash;
  // MR-346: the source was read and verified whole before this second read (its last record hash among the checked
  // facts), so a last line without a record hash means the file changed in between.
  requireCondition(typeof hash === "string" && /^0x[0-9a-f]{64}$/.test(hash), "INVALID_HISTORY", { reason: "CHANGED_DURING_READ" });
  return hash as ContentHash;
};

/** Write-to-temp + rename + directory sync (the plan and the fence are written atomically, SPEC §16.2 steps 1 and 6). */
const writeAtomically = (path: string, text: string): void => {
  const temporary = `${path}.tmp-${process.pid}-${Date.now()}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: never through a link at the name (Windows CREATE_NEW)
  try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  try { replaceFileSync(temporary, path); } catch (error) { try { unlinkSync(temporary); } catch { /* best effort */ } throw error; }
  syncDirectorySync(dirname(path));
};
const sameHead = (a: HistoryHead, b: HistoryHead): boolean => a.hash === b.hash && a.position === b.position && a.canonicalTime === b.canonicalTime;

/**
 * SPEC §16.2 step 4 and A-17.2: the target genesis. Rewritten: `domain` (version "2"), `versions`, `policyVersion`
 * (the source format's local-owner literal → `irontrellis-local-owner/2`; another literal is carried verbatim),
 * `ownerKeys`, `migratedFrom`; options-only: `nextKeyDigests`, `capacity`, `checkpointPolicy`, `projection`, `sessionTimeHorizonMs`; copied as
 * written: `adapterPolicyHash`, `canonicalLineageId`, `rootRecognitionPolicy`, `globalPolicySourceId`, `timeSource`,
 * `finality`. The source genesis stays as written in `migratedFrom.genesis`.
 */
/**
 * SPEC §5.1.1 / ruling 4d: the target's version set. A source selecting E4–E6 (a 2.1 genesis may not) keeps 2.0; any
 * other source gets the default, 2.1, unless the caller names a set.
 */
export const migrationVersionSet = (sourceAdapterPolicyHash: unknown, requested: Format2VersionSet | undefined): Format2VersionSet => {
  const remoteReportEdition = !adapterPolicyAllowedForVersionSet(sourceAdapterPolicyHash, true);
  if ((requested === "2.1" || requested === "2.2" || requested === "2.3" || requested === "2.4") && remoteReportEdition) {
    throw unsupported(`version set ${requested}: the source selects adapter edition E4–E6 (remote-service reports under the original acknowledgment literal), which a 2.1 or later genesis may not select; migrate to 2.0`, { reason: "VERSION_SET" });
  }
  return requested ?? (remoteReportEdition ? "2.0" : DEFAULT_FORMAT2_VERSION_SET);
};
const migratedGenesis = (source: ReplayState, signer: Signer, recordHash: ContentHash, next: Signer | undefined, options: MigrationOptions, provenance: Provenance): CanonicalEvent => {
  const g = source.genesis, original = source.events[0]!;
  const set = migrationVersionSet(g.adapterPolicyHash, options.versionSet), renamed = set === "2.1" || set === "2.2" || set === "2.3" || set === "2.4";
  // SPEC §5.1.1: a migration to 2.1 writes the migrating release (its target genesis is new), not the source's writer.
  const writtenBy = options.writtenBy === undefined ? IRONTRELLIS_WRITTEN_BY : captureWrittenBy(options.writtenBy);
  return Object.freeze({
    id: original.id, type: "DEPLOYMENT_INITIALIZED", timestamp: original.timestamp,
    data: {
      domain: { protocol: "irontrellis", version: "2", deploymentId: (g.domain as { deploymentId: string }).deploymentId },
      adapterPolicyHash: g.adapterPolicyHash, canonicalLineageId: g.canonicalLineageId,
      versions: { ...(set === "2.4" ? FORMAT2_4_VERSIONS : set === "2.3" ? FORMAT2_3_VERSIONS : set === "2.2" ? FORMAT2_2_VERSIONS : renamed ? FORMAT2_1_VERSIONS : FORMAT2_VERSIONS), signatureScheme: source.signatureScheme },
      // A-52.4 / A-17.2 (g25 X-6 reading (i)): the policy literal is always rewritten to the format-2 local owner's.
      policyVersion: POLICY_VERSIONS[TRELLIS2_FORMAT],
      rootRecognitionPolicy: g.rootRecognitionPolicy, globalPolicySourceId: g.globalPolicySourceId, timeSource: g.timeSource, finality: g.finality,
      ownerKeys: [{ keyId: signer.keyId, scheme: signer.scheme, credential: signer.credential }],
      ...(next === undefined ? {} : { nextKeyDigests: [ownerKeyDigest(next)] }),
      ...(options.capacity === undefined ? {} : { capacity: { maxEvents: options.capacity.maxEvents, ...(options.capacity.maxStateRecords === undefined ? {} : { maxStateRecords: options.capacity.maxStateRecords }) } }),
      ...(options.checkpointPolicy === undefined ? {} : { checkpointPolicy: { everyEvents: options.checkpointPolicy.everyEvents } }),
      ...(options.projection === undefined ? {} : { projection: options.projection }),
      ...(options.sessionTimeHorizonMs === undefined ? {} : { sessionTimeHorizonMs: options.sessionTimeHorizonMs }),
      ...(renamed ? { writtenBy: { implementation: writtenBy.implementation, release: writtenBy.release } } : {}),
      migratedFrom: {
        format: source.format, historyHash: source.head.hash, position: source.head.position, recordHash,
        genesis: g, genesisEventId: original.id, genesisTimestamp: original.timestamp, versions: g.versions,
        // A-40.2–3: the source pin's attestation of the migrated head (format 1; null for legacy or an unpinned source) and the plan's random id.
        sourceAttestation: provenance.sourceAttestation, migrationId: provenance.migrationId,
      },
    },
  });
};

/** A-40.2–3: the provenance fields of `migratedFrom`. */
type Provenance = Readonly<{ sourceAttestation: Readonly<Record<string, unknown>> | null; migrationId: ContentHash }>;
/** Step 2: the whole target, dry-run on a private format-2 state (capacity included) before a byte is written; deterministic for a given owner key and plan. */
async function transcribe(source: ReplayState, signer: Signer, recordHash: ContentHash, next: Signer | undefined, options: MigrationOptions, provenance: Provenance,
  dispositions: readonly RebuiltDisposition[] = []): Promise<CanonicalEvent[]> {
  const trial = createReplayState(TRELLIS2_FORMAT);
  const events: CanonicalEvent[] = [migratedGenesis(source, signer, recordHash, next, options, provenance)];
  const applied = applyEvent(trial, events[0]!);
  if (!applied.ok) throw unsupported(`genesis: ${applied.code}: ${applied.reason}`, { reason: "GENESIS", code: applied.code });
  for (let position = 1; position < source.events.length; position += 1) {
    const original = source.events[position]!;
    let data: Readonly<Record<string, unknown>>;
    try { data = transcribeData(original, source.format, source.signatureScheme); } catch (error) {
      if (error instanceof EngineError && error.code === "MIGRATION_UNSUPPORTED") throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `event ${position} (${original.type}): ${error.message}`, { ...(error.detail as object), position });
      throw error;
    }
    let event: CanonicalEvent = Object.freeze({ id: original.id, type: original.type, timestamp: original.timestamp, data: Object.freeze(data) });
    if (CONTROL_EVENT_TYPES.has(event.type)) {
      try { event = await signControlEvent(signer, event, trial.genesis.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
    }
    const result = applyEvent(trial, event);
    if (!result.ok) {
      const capacity = result.code === "CAPACITY_EXCEEDED" || result.code === "CAPACITY_RESERVED" || result.code === "CAPACITY_CONTROL_ONLY";
      throw unsupported(`event ${position} (${original.type}) cannot be re-recorded under format 2: ${result.code}: ${result.reason}`, { reason: capacity ? "CAPACITY" : "TRANSITION", code: result.code, position });
    }
    events.push(event);
  }
  // Version set 2.3: the migration's override dispositions, after the transcribed prefix, each covering the genesis (the
  // whole target is one append). Id and time follow from the intent (4ge R7), so a re-run signs the same bytes.
  for (const planned of dispositions) {
    let record: CanonicalEvent = Object.freeze({ id: planned.eventId, type: "OVERRIDE_DISPOSITION_RECORDED", timestamp: Math.max(planned.timestamp, trial.head.canonicalTime),
      data: sameAppendRecordData(planned.disposition, [events[0]!.id]) });
    try { record = await signControlEvent(signer, record, trial.genesis.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
    const result = applyEvent(trial, record);
    if (!result.ok) throw new IronTrellisError("TRANSITION_REJECTED", false, `the migration's disposition for ${planned.disposition.path} was refused: ${result.code}: ${result.reason}`, { code: result.code });
    events.push(record);
  }
  // A-52.3: every source-derived state record must satisfy the §3.1 canonical limits (4,096 list members, 256 keys, 16 MiB);
  // a record that cannot is refused before the target is published — never truncated.
  // (The replay's fast record encoder does not check the limits; the validating encoder does.)
  assertSourceStateLimits(stateRecordsOf(trial));
  return events;
}
/** A-52.3: `MIGRATION_UNSUPPORTED {reason: SOURCE_STATE_LIMIT, kind, key}` for the first record over the §3.1 limits (exported for the unit test). */
export function assertSourceStateLimits(records: Iterable<Readonly<{ kind: string; key: string; record: unknown }>>): void {
  for (const entry of records) {
    try { canonicalEncode(entry.record); } catch (error) {
      throw unsupported(`the source-derived state record (${entry.kind}, ${entry.key}) exceeds the §3.1 canonical limits: ${error instanceof Error ? error.message : String(error)}`, { reason: "SOURCE_STATE_LIMIT", kind: entry.kind, key: entry.key });
    }
  }
}

/**
 * MR-477: whether something is at `path` (links followed, as existsSync). Only ENOENT means absent (and ENOTDIR: a
 * component of the path is not a folder, so nothing can be at the name); any other error (EPERM, EACCES, a raw UNKNOWN)
 * refuses, named, before anything is created, replaced or removed: a name that cannot be examined is not "absent".
 */
function presentOrRefuse(path: string): boolean {
  try { statSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      // MR-485: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides; a dangling link is
      // something at the name and refuses, named, before anything is created, replaced or removed.
      let named: ReturnType<typeof lstatSync>;
      try { named = lstatSync(path); } catch (inner) {
        const again = (inner as { code?: unknown } | null)?.code;
        if (again === "ENOENT" || again === "ENOTDIR") return false;
        throw new IronTrellisError("READ_UNAVAILABLE", false, `${path} cannot be examined (${String(again ?? "unknown")}); nothing was created, replaced or removed`, { path, cause: again });
      }
      if (!named.isSymbolicLink()) return true;
      throw new IronTrellisError("READ_UNAVAILABLE", false, `${path} is a symbolic link whose target is missing; nothing was created, replaced or removed`, { path, cause: "DANGLING_LINK" });
    }
    throw new IronTrellisError("READ_UNAVAILABLE", false, `${path} cannot be examined (${String(code ?? "unknown")}); nothing was created, replaced or removed`, { path, cause: code });
  }
}

const readPlan = (path: string): MigrationPlan | undefined => {
  if (!presentOrRefuse(path)) return undefined;
  let parsed: unknown;
  try { parsed = JSON.parse(readRegularFileSync(path, "utf8")); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, isNotRegularFileError(error) ? `the migration plan ${path} is not a regular file` : `the migration plan ${path} is not JSON`); }
  const p = parsed as Partial<MigrationPlan> | null;
  const commitmentOk = (c: unknown): boolean => c !== null && typeof c === "object" && Object.keys(c).length === 2 &&
    typeof (c as { hash?: unknown }).hash === "string" && /^0x[0-9a-f]{64}$/.test((c as { hash: string }).hash) &&
    typeof (c as { signature?: unknown }).signature === "string" && /^0x[0-9a-f]+$/.test((c as { signature: string }).signature);
  const plannedOk = (d: unknown): boolean => d !== null && typeof d === "object" && Object.keys(d).length === 2 &&
    typeof (d as PlannedDisposition).intentId === "string" && /^[0-9a-f]{32}$/.test((d as PlannedDisposition).intentId) &&
    typeof (d as PlannedDisposition).intentLineSha256 === "string" && /^0x[0-9a-f]{64}$/.test((d as PlannedDisposition).intentLineSha256);
  if (p === null || typeof p !== "object" || p.version !== MIGRATION_PLAN_VERSION || typeof p.source !== "string" || typeof p.target !== "string" || typeof p.sourceFormat !== "string" ||
      p.sourceHead === undefined || p.ownerKey === undefined || typeof p.createdAt !== "number" || typeof p.migrationId !== "string" || !/^0x[0-9a-f]{64}$/.test(p.migrationId) ||
      // 4ge R9 (S1): absence is the only way to say "no dispositions"; an explicit empty list is not a plan record.
      (p.dispositions !== undefined && (!Array.isArray(p.dispositions) || p.dispositions.length === 0 || !p.dispositions.every(plannedOk) || typeof p.dispositionLog !== "string" || !commitmentOk(p.dispositionsCommitment))) ||
      (p.dispositions === undefined && (p.dispositionsCommitment !== undefined || p.dispositionLog !== undefined)) ||
      (p.overrides !== undefined && (!Array.isArray(p.overrides) || !p.overrides.every((x) => typeof x === "string"))) ||
      (p.nextKeyDigests !== undefined && (!Array.isArray(p.nextKeyDigests) || !p.nextKeyDigests.every((x) => typeof x === "string")))) {
    const sentence = p !== null && typeof p === "object" ? formatLabelMessage(p.version, MIGRATION_PLAN_VERSION, "plan") : undefined;
    throw new IronTrellisError("INVALID_INPUT", false, `the migration plan ${path} is not an ${MIGRATION_PLAN_VERSION} record${sentence === undefined ? "" : `: ${sentence}`}`);
  }
  // A plan names its source and target relative to the plan's own directory, so a copy moved together still names its
  // own files; a plan written by 1.0.0-rc.2.3 or earlier names them by absolute path, read as it is.
  const here = dirname(path);
  return { ...(p as MigrationPlan), source: canonicalPath(resolve(here, p.source)), target: canonicalPath(resolve(here, p.target)) };
};
/** The plan as written: source and target relative to the plan's directory (absolute when no relative path exists). */
const planOnDisk = (planPath: string, plan: MigrationPlan): MigrationPlan => {
  const here = dirname(canonicalPath(planPath));
  const near = (p: string): string => { const r = relative(here, p); return r === "" || isAbsolute(r) ? p : r; };
  return { ...plan, source: near(plan.source), target: near(plan.target) };
};
const samePlan = (a: MigrationPlan, b: Omit<MigrationPlan, "createdAt" | "migrationId">): boolean =>
  a.source === b.source && a.target === b.target && a.sourceFormat === b.sourceFormat && sameHead(a.sourceHead, b.sourceHead) &&
  a.ownerKey.keyId === b.ownerKey.keyId && a.ownerKey.scheme === b.ownerKey.scheme && a.ownerKey.credential.toLowerCase() === b.ownerKey.credential.toLowerCase();

/** Opens the source read only (full replay; a fenced source still reads) and checks it is a migratable format (step 1). */
/** A-63.1 for a source whose witness gate refuses the read: inspect it; a witness binding → SOURCE_WITNESS_BOUND, otherwise returns. */
function witnessBoundRefusal(path: string): void {
  let events: readonly CanonicalEvent[];
  try { events = openHistoryStore(path, { trust: "FULL_REPLAY", allowUnpinned: true, inspect: true }).state().events; } catch { return; }
  const bound = events.findIndex((e) => e.type === "WITNESSES_BOUND" || e.type === "WITNESSES_UNBOUND");
  if (bound >= 0) throw unsupported(`the source ${path} bound or unbound witnesses (position ${bound}); format-1 sources with a witness binding cannot be migrated in this format (A-63) — it stays readable and verifiable read only`, { reason: "SOURCE_WITNESS_BOUND", position: bound });
}
function openSource(path: string): HistoryStore {
  let store: HistoryStore;
  // `allowUnpinned`: a missing or unattested pin is judged below (`acceptUnpinnedSource`, the format-1 rule); a file behind its pin still fails the open.
  try { store = openHistoryStore(path, { trust: "FULL_REPLAY", allowUnpinned: true }); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  requireCondition(store.format !== undefined, "READ_UNAVAILABLE");
  if (store.format === TRELLIS2_FORMAT) throw unsupported(`the source ${path} is already a format-2 history`, { reason: "SOURCE_FORMAT_2" });
  return store;
}

/**
 * A-79.1: every owner, session and counterparty Ed25519 key of the source passes the §3.3 declaration test (A-32.2), so a
 * migrated prefix never carries a key the format-2 replay refuses. Otherwise the source stays readable read only, where
 * `verify` reports the key (A-32.3).
 */
function sourceKeyRefusal(path: string, source: ReplayState): void {
  const test = (role: string, id: string, credential: string, position: number): void => {
    const check = ed25519KeyCheck(Buffer.from(credential.replace(/^0x/, ""), "hex"));
    if (check !== "OK") throw unsupported(`the source ${path} declares ${role} key ${id} (position ${position}), which fails the format-2 key declaration test (${check}; A-32.2); such a source cannot be migrated (A-79) — it stays readable and verifiable read only`, { reason: "SOURCE_KEY_INVALID", role, id, position, check });
  };
  for (const epoch of source.ownerKeyEpochs ?? []) for (const key of epoch.keys) if (key.scheme === "ed25519") test("owner", key.keyId, key.credential, epoch.fromPosition);
  for (const session of source.runtimeSessions.values()) if (session.credentialScheme === "ed25519") test("session", session.id, session.credentialAddressKey, session.admissionEventPosition);
  for (const counterparty of source.counterparties.values()) {
    for (const key of counterparty.keys as readonly Readonly<{ keyId: string; credential: string }>[]) test("counterparty", `${String(counterparty.counterpartyId)}/${key.keyId}`, key.credential, counterparty.position as number);
  }
}

export async function migrateHistory(options: MigrationOptions): Promise<MigrationResult> {
  requireCondition(options !== null && typeof options === "object" && typeof options.source === "string" && typeof options.target === "string" && typeof options.now === "function");
  time(options.now());
  for (const flag of ["acceptUnpinnedSource", "reuseExistingKey", "nextKey"] as const) requireCondition(options[flag] === undefined || typeof options[flag] === "boolean");
  requireCondition(options.plan === undefined || (typeof options.plan === "string" && options.plan.length > 0));
  requireCondition(options.nextSigner === undefined || isSigner(options.nextSigner));
  requireCondition(options.projection === undefined || options.projection === null || options.projection === PROJECTION_VERSION);
  if (options.capacity !== undefined) {
    requireCondition(options.capacity !== null && typeof options.capacity === "object" && (options.capacity.maxEvents === null || time(options.capacity.maxEvents) > 0));
    requireCondition(options.capacity.maxStateRecords === undefined || options.capacity.maxStateRecords === null || time(options.capacity.maxStateRecords) > 0);
  }
  if (options.checkpointPolicy !== undefined) requireCondition(options.checkpointPolicy !== null && typeof options.checkpointPolicy === "object" && (options.checkpointPolicy.everyEvents === null || time(options.checkpointPolicy.everyEvents) >= 1));
  requireCondition(options.sessionTimeHorizonMs === undefined || options.sessionTimeHorizonMs === null || time(options.sessionTimeHorizonMs) >= 1);
  requireCondition(options.versionSet === undefined || (FORMAT2_VERSION_SET_NAMES as readonly unknown[]).includes(options.versionSet));
  if (options.writtenBy !== undefined) {
    captureWrittenBy(options.writtenBy);
    if (options.versionSet === "2.0") throw new IronTrellisError("INVALID_INPUT", false, "writtenBy goes with version set 2.1 (SPEC §5.1.1)");
  }
  // A-184.1: the target is canonicalised once (symlinks resolved), so the plan, HISTORY_EXISTS, SOURCE_FENCED and a re-run
  // naming it by another path compare the same string; the plan keeps absolute paths.
  const target = canonicalPath(options.target), planPath = resolve(options.plan ?? migrationPlanPathFor(target));
  const existingPlan = readPlan(planPath);
  // 4ge (Astra's G3 R2/R3): the plan binds its overrides, checked first, before any key file or the plan is written.
  const overrides = Object.freeze(Object.keys(MIGRATE_DISPOSITION_PATHS).filter((path) => MIGRATE_DISPOSITION_PATHS[path]!(options)).sort());
  if (existingPlan !== undefined && canonicalEncode([...(existingPlan.overrides ?? [])]) !== canonicalEncode([...overrides])) {
    const named = (list: readonly string[]) => (list.length === 0 ? "no overrides" : list.join(", "));
    throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} was made with ${named(existingPlan.overrides ?? [])}${existingPlan.overrides === undefined ? " (a plan from an older release records none)" : ""}; this run uses ${named(overrides)}. Re-run with exactly the plan's override options, or keep the plan and migrate to another target; nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, planOverrides: existingPlan.overrides ?? [], overrides });
  }
  // 1.0.0-rc.3 (G3 R14): a resume uses the plan's migration id; a different one asked for is another migration.
  if (existingPlan !== undefined && options.migrationId !== undefined && options.migrationId !== existingPlan.migrationId) {
    throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} has migration id ${existingPlan.migrationId}; this run asks for ${options.migrationId}. A resume keeps the plan's id; for another id start a new migration (keep this plan and use another target); nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, planMigrationId: existingPlan.migrationId, migrationId: options.migrationId });
  }
  // ---- step 1: the source, its pin, the owner key, the plan
  const sourceStore = openSource(options.source);
  const sourcePath = sourceStore.path;
  let source: ReplayState;
  try { source = sourceStore.state(); } catch (error) {
    // A-63.1: a witness-bound format-1 source cannot be read before a witness check; it is refused at plan time anyway,
    // so the refusal is decided on an inspect-mode read (no witness gate, nothing written) instead of a witness error.
    if (error instanceof EngineError && error.code === "WITNESS_UNAVAILABLE") witnessBoundRefusal(sourcePath);
    translate(error, "READ_UNAVAILABLE");
  }
  // Version set 2.3: the override dispositions, checked before anything (a key file, the plan) is written. Whether they
  // are needed depends on the set this migration WRITES (4ge R9): a source on adapter edition E4–E6 gets 2.0 unless a set
  // is named, so it records none (and naming 2.3 for it is refused here, VERSION_SET).
  const writesSet = migrationVersionSet(source.genesis.adapterPolicyHash, options.versionSet);
  const { planned: plannedList, rebuilt: dispositions, log: dispositionLog, logFirstLineSha256 } = plannedDispositions(options, existingPlan, planPath, overrides, target, writesSet);
  if (source.format === TRELLIS_FORMAT && source.genesis.migratedFrom !== undefined) {
    throw unsupported(`the source ${sourcePath} was itself migrated from a legacy history (migratedFrom); a second shadow level is not supported — it stays readable and verifiable read only (DECISIONS call 13)`, { reason: "SOURCE_ALREADY_MIGRATED" });
  }
  // A-63.1: a format-1 source with an owner-key rotation or a witness binding is not migratable in this format (plan time).
  if (source.format === TRELLIS_FORMAT) {
    const rotated = source.events.findIndex((e) => e.type === "OWNER_KEYS_ROTATED");
    if (rotated >= 0) throw unsupported(`the source ${sourcePath} rotated its owner keys (position ${rotated}); format-1 sources with a rotation cannot be migrated in this format (A-63) — it stays readable and verifiable read only`, { reason: "SOURCE_KEY_ROTATED", position: rotated });
    const bound = source.events.findIndex((e) => e.type === "WITNESSES_BOUND" || e.type === "WITNESSES_UNBOUND");
    if (bound >= 0) throw unsupported(`the source ${sourcePath} bound or unbound witnesses (position ${bound}); format-1 sources with a witness binding cannot be migrated in this format (A-63) — it stays readable and verifiable read only`, { reason: "SOURCE_WITNESS_BOUND", position: bound });
  }
  sourceKeyRefusal(sourcePath, source);
  const fence = readMigratedMarker(sourcePath);
  // A-184.1: the marker's target (either form) and the requested target are compared only after canonicalising both.
  const fencedTo = fence === undefined ? undefined : markerTargetPath(sourcePath, fence.target);
  if (fencedTo !== undefined && fencedTo !== canonicalPath(target)) throw unsupported(`the source ${sourcePath} is already fenced: it was migrated to ${fencedTo}`, { reason: "SOURCE_FENCED", target: fencedTo });
  if (existingPlan === undefined && (presentOrRefuse(target) || fence !== undefined)) {
    throw new IronTrellisError("HISTORY_EXISTS", false, `the target ${target} exists without a migration plan at ${planPath}; a migration never adopts a file it did not plan`, { target, plan: planPath });
  }
  if (options.acceptUnpinnedSource !== true) {
    let pinned: string;
    try { pinned = sourceStore.verify().pinnedHeadStatus; } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    if (pinned !== "MATCHES") {
      throw unsupported(pinned === "UNPINNED" || pinned === "MISSING"
        ? `the source ${sourcePath} has no pinned head, so an edit or truncation of it cannot be ruled out, and migration would sign it under the new owner key; check the source and pass acceptUnpinnedSource to migrate it anyway`
        : `the source's pinned head does not match the file (${pinned}); pass acceptUnpinnedSource to migrate it anyway`, { reason: pinned === "UNPINNED" || pinned === "MISSING" ? "SOURCE_UNPINNED" : "SOURCE_PIN_MISMATCH", pinnedHeadStatus: pinned });
    }
  }
  const recordHash = lastRecordHash(sourcePath, source.format);
  // The owner key: as the format-1 migration (key file, reference or signer); a re-run must use the key the plan names.
  let reference: OwnerKeyReference | undefined;
  if (options.ownerKeyReference !== undefined) {
    if (options.signer !== undefined) throw new IronTrellisError("INVALID_INPUT", false, "pass the owner key once: signer or ownerKeyReference");
    try { reference = withReferenceVersion(parseKeyReference(JSON.parse(JSON.stringify(options.ownerKeyReference)), "ownerKeyReference"), OWNER_KEY_REF_VERSION); } catch (error) {
      throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error));
    }
  }
  let signer = options.signer, createdKeyFile: string | undefined;
  const keyPath = ownerKeyPathFor(target);
  let writeReference = false;
  if (signer === undefined) {
    if (presentOrRefuse(keyPath) && options.reuseExistingKey !== true && existingPlan === undefined) {
      throw new IronTrellisError("KEY_EXISTS", false, `an owner key file already exists: ${keyPath}; a leftover or planted key is never adopted silently (leave it in place and check which history uses it; for a separate new history use a fresh directory, or pass reuseExistingKey to use it)`, { keyPath });
    }
    if (presentOrRefuse(keyPath)) {
      try { signer = loadOwnerKeyFile(keyPath); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
      if (reference !== undefined) {
        let there: OwnerKeyReference | undefined;
        if (signer.custody?.holder === "reference") { try { there = readKeyReferenceFile(keyPath, "owner"); } catch { there = undefined; } }
        if (there === undefined || there.publicKey.toLowerCase() !== reference.publicKey.toLowerCase() || sortedJson(there.signer) !== sortedJson(reference.signer)) {
          const what = there === undefined ? (signer.custody?.holder === "reference" ? "an unreadable reference" : "a key file (not a reference)") : there.publicKey.toLowerCase() !== reference.publicKey.toLowerCase() ? "a reference to another key" : `a reference to the same key in another signer (${there.signer.kind})`;
          throw new IronTrellisError("KEY_EXISTS", false, `the owner key file ${keyPath} is ${what}, not a reference to the key ownerKeyReference names in the same signer; move it aside first`,
            // f22 MR-190: what is in the way, as a closed token (the message is not shown).
            { keyPath, reason: "REUSE_MISMATCH", existing: there === undefined ? (signer.custody?.holder === "reference" ? "UNREADABLE_REFERENCE" : "KEY_FILE") : there.publicKey.toLowerCase() !== reference.publicKey.toLowerCase() ? "OTHER_KEY" : "OTHER_SIGNER" });
        }
      }
    } else if (reference !== undefined) {
      try { signer = referenceSigner(reference); } catch (error) { throw signerFailure(error); }
      writeReference = true;
    } else if (existingPlan !== undefined) {
      // 4ge (Astra's G3 R3): a re-run never creates a substitute for the key its plan names.
      throw new IronTrellisError("KEY_UNAVAILABLE", false, `the migration plan at ${planPath} names owner key ${existingPlan.ownerKey.keyId} (${existingPlan.ownerKey.credential}), but its key file ${keyPath} is missing: restore that file from the first run (or pass the same key as signer or ownerKeyReference) and run the migration again; a new key is never made in its place, and nothing was written`, { reason: "PLANNED_KEY_MISSING", keyPath, plan: planPath, keyId: existingPlan.ownerKey.keyId });
    } else {
      try { signer = createOwnerKeyFile(keyPath); createdKeyFile = keyPath; } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    }
  }
  const planBody: Omit<MigrationPlan, "createdAt" | "migrationId"> = { version: MIGRATION_PLAN_VERSION, source: sourcePath, sourceFormat: source.format, sourceHead: source.head, target, ownerKey: { keyId: signer.keyId, scheme: signer.scheme, credential: signer.credential }, overrides };
  // A-40.3: the migration id is drawn once, at plan time; a re-run reads it from the plan (so the re-transcription is byte-identical).
  if (options.migrationId !== undefined && !/^0x[0-9a-f]{64}$/.test(options.migrationId)) throw new IronTrellisError("INVALID_INPUT", false, "migrationId must be 0x + 64 lowercase hex");
  const migrationId = existingPlan?.migrationId ?? options.migrationId ?? (`0x${randomBytes(32).toString("hex")}` as ContentHash);
  // A-40.2: a format-1 source's pin attestation of exactly the migrated head; null for a legacy source or without one.
  const pinned = source.format === TRELLIS_FORMAT ? sourceStore.pinnedHead() : undefined;
  const pinAttestation = pinned?.attestation as Readonly<Record<string, unknown>> | undefined;
  const attestedHead = pinAttestation?.head as HistoryHead | undefined;
  const sourceAttestation = pinAttestation !== undefined && attestedHead !== undefined && sameHead(attestedHead, source.head) ? pinAttestation : null;
  const provenance: Provenance = Object.freeze({ sourceAttestation, migrationId });
  if (existingPlan !== undefined && !samePlan(existingPlan, planBody)) {
    throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `a migration plan already exists at ${planPath} with different contents (source, head, target or owner key); keep it and migrate to another target`, { reason: "PLAN_MISMATCH", plan: planPath });
  }
  // 4ge R8 (Astra-Sec's R7 delta, finding 1): the dispositions' commitment, signed by the owner key at plan time, is
  // checked against the key this run uses (already equal to the plan's) before anything else from the resume is used.
  // The plan and the log are both unsigned files; only this signature ties them to the owner. A plan with dispositions
  // and no valid commitment is refused.
  const commitmentFor = (): ContentHash => dispositionsCommitmentHash({ migrationId, target, sourceHead: planBody.sourceHead, ownerKey: planBody.ownerKey, overrides,
    dispositions: plannedList, dispositionLog: dispositionLog!, logFirstLineSha256: logFirstLineSha256! });
  if (existingPlan !== undefined && existingPlan.dispositions !== undefined) {
    const c = existingPlan.dispositionsCommitment;
    const expected = commitmentFor();
    let valid = false;
    if (c !== undefined && c.hash === expected) { try { valid = suiteFor(signer.scheme).verify(expected, c.signature as never, signer.credential); } catch { valid = false; } }
    if (!valid) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} ${c === undefined ? "has no commitment to its dispositions" : "holds a commitment that does not match"}: the owner key ${signer.keyId} signed, at plan time, exactly which intent lines (in which log) this migration records, and the plan or the log ${dispositionLog} no longer agrees with that. The plan or the log was changed (or the plan comes from a build without this check); nothing was written. Keep the plan and the log as evidence and migrate to another target`, { reason: "PLAN_MISMATCH", plan: planPath, log: dispositionLog, commitment: c === undefined ? "MISSING" : c.hash === expected ? "SIGNATURE_INVALID" : "HASH_MISMATCH" });
    }
  }
  const nextPath = nextOwnerKeyPathFor(target);
  // 4ge (the Coordinator's ruling on Astra's G3 R5): a plan from an older release (1.0.0-rc.2 through 1.0.0-rc.2.3 write resumable plans) records
  // no next key. It resumes only with no next-key option and the next-key file its first run wrote still in place; the run
  // then commits to exactly that file's key. Anything else is refused here, before any file is touched.
  if (existingPlan !== undefined && existingPlan.nextKeyDigests === undefined) {
    const given = options.nextKey === false || [options.nextSigner, options.nextKeyReference, options.nextPublicKey].some((v) => v !== undefined);
    if (given || !presentOrRefuse(nextPath)) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `this migration plan was written by an older version and does not record its planned next key; start a new migration (keep the plan ${planPath} and use another target). ${given ? "A resume of such a plan takes no next-key option" : `Its next-key file ${nextPath} is missing`}; nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, legacyPlan: true, ...(given ? { nextKeyGiven: true } : { keyPath: nextPath }) });
    }
  }
  let next: Signer | undefined, createdNextFile: string | undefined;
  let events: CanonicalEvent[];
  try {
    if (createdKeyFile === undefined && existingPlan === undefined) await provePossession(signer);
    // The next key the genesis commits to (pre-rotation); on a re-run the committed key is the one the files hold.
    // 4ge (Astra's G3 R5): the whole resume (plan, next key, owner reference) is checked before the owner reference is
    // written, so a refused resume leaves the folder exactly as it was.
    next = await resolveNextKey(options, signer, nextPath, existingPlan !== undefined, (file) => { createdNextFile = file; });
    const nextKeyDigests = next === undefined ? [] : [ownerKeyDigest(next)];
    if (existingPlan?.nextKeyDigests !== undefined && canonicalEncode([...existingPlan.nextKeyDigests]) !== canonicalEncode(nextKeyDigests)) {
      const named = (list: readonly string[]) => (list.length === 0 ? "no next key" : `next key ${list.join(", ")}`);
      // A file this run made for the refused key (a next-key reference) is removed: a refusal leaves nothing behind.
      if (createdNextFile !== undefined) { try { unlinkSync(createdNextFile); } catch { /* already gone */ } }
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `this migration was planned with ${named(existingPlan.nextKeyDigests)}; this run gives ${named(nextKeyDigests)}. To use a different key, start a new migration (keep this plan and use another target); nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, planNextKeyDigests: existingPlan.nextKeyDigests, nextKeyDigests });
    }
    if (writeReference) { try { signer = writeKeyReferenceFile(keyPath, reference!); createdKeyFile = keyPath; } catch (error) { translate(error, "READ_UNAVAILABLE"); } }
    // Step 1: the plan, written before any output (verified equal on a re-run).
    if (existingPlan === undefined) {
      // 4ge R8: the owner key commits to the dispositions now, so a resume can tell the plan and log are the ones written here.
      let dispositionsCommitment: MigrationPlan["dispositionsCommitment"];
      if (plannedList.length > 0) {
        const hash = commitmentFor();
        let signature: string;
        try { signature = await signer.signHash(hash, { purpose: "plan-commitment" }); } catch (error) { throw signerFailure(error); }
        let valid = false;
        try { valid = suiteFor(signer.scheme).verify(hash, signature as never, signer.credential); } catch { valid = false; }
        if (!valid) throw new IronTrellisError("SIGNER_FAILED", false, `the owner key's signer returned a signature over the plan's dispositions that does not verify against its public key; nothing was written`, { reason: "PLAN_COMMITMENT_SIGNATURE_INVALID" });
        dispositionsCommitment = Object.freeze({ hash, signature });
      }
      writeAtomically(planPath, `${JSON.stringify(planOnDisk(planPath, { ...planBody, createdAt: time(options.now()), migrationId, nextKeyDigests, ...(plannedList.length === 0 ? {} : { dispositions: plannedList, dispositionLog: dispositionLog!, dispositionsCommitment: dispositionsCommitment! }) } satisfies MigrationPlan))}\n`);
    }
    cut("plan-written");
    // Step 2–4: transcription (dry-run, capacity included).
    events = await transcribe(source, signer, recordHash, next, options, provenance, dispositions);
  } catch (error) {
    // MR-477: only a target known to be absent (ENOENT) lets the files this run made go; one that cannot be examined may
    // hold a history written with them, so they are kept (the original error is reported).
    let targetAbsent: boolean;
    try { targetAbsent = !presentOrRefuse(target); } catch { targetAbsent = false; }
    if (existingPlan === undefined && targetAbsent) {
      for (const file of [createdKeyFile, createdNextFile]) if (file !== undefined) { try { unlinkSync(file); } catch { /* best effort */ } }
      try { unlinkSync(planPath); } catch { /* absent */ }
    } else if (existingPlan !== undefined) {
      // A resume that fails before its target is written removes only the key files this run made (they did not exist before it).
      for (const file of [createdKeyFile, createdNextFile]) if (file !== undefined) { try { unlinkSync(file); } catch { /* best effort */ } }
    }
    throw error;
  }
  // ---- step 5: the target file, its pin, then the snapshot — each verified when it exists, written when it does not
  // 1.0.0-rc.3 (G3 R14): a target is rewritten ONLY when it is absent or a partial write of exactly this migration. One
  // that holds this migration and later events (the history in use) is never touched; anything else is refused.
  const existingTarget = inspectTarget(target, events, planBody.ownerKey);
  if (existingTarget.state === "DIVERGED") {
    throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the target ${target} exists but is not this migration's output (${existingTarget.why}); it is never removed or rewritten. If it is not needed, move it aside deliberately (or use another target) and run the migration again; nothing was written`, { reason: "TARGET_DIVERGED", target, plan: planPath });
  }
  if (existingTarget.state === "EXTENDED") {
    // The migration finished and the history has been used since: read its head and finish only the fence.
    let state: ReplayState, head: HistoryHead | undefined;
    try { const store = openHistoryStore(target, { inspect: true, trust: "FULL_REPLAY" }); try { state = store.state(); head = store.head(); } finally { store.close(); } } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    requireCondition(head !== undefined, "READ_UNAVAILABLE");
    cut("before-fence");
    if (fence === undefined) {
      const marker: MigratedMarker = { version: MIGRATED_MARKER_VERSION, target: markerTargetOf(sourcePath, target), sourceHead: source.head, targetHead: head, migratedAt: time(options.now()) };
      writeAtomically(migratedMarkerPathFor(sourcePath), `${JSON.stringify(marker)}\n`);
    }
    sourceStore.close();
    return Object.freeze({
      sourceHead: source.head, targetHead: head, historyId: state!.eventHistoryHashes[0]!, eventCount: state!.events.length, ownerKeyId: signer.keyId, stateRoot: rootAt(state!, head.position)!, phase: "FENCED" as const, target, plan: planPath,
      sessionsWithoutExpiry: Object.freeze([...source.runtimeSessions.values()].filter((session) => session.expiresAt === undefined).map((session) => session.id).sort()),
      ...(next === undefined ? {} : { nextKeyDigests: Object.freeze([ownerKeyDigest(next)]), nextKeyId: next.keyId }),
      ...(createdNextFile === undefined ? {} : { nextKeyFile: createdNextFile }),
    });
  }
  let targetStore: HistoryStore | undefined;
  if (existingTarget.state === "COMPLETE") {
    // R14: the bytes are exactly this run's output, so a missing pin (a kill between the append and the pin) is re-pinned
    // as it is; a pin that exists is checked as always.
    const pinMissing = !presentOrRefuse(`${target}.head`);
    try { targetStore = openHistoryStore(target, { signer, trust: "FULL_REPLAY", ...(pinMissing ? { acceptRollback: true } : {}) }); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  } else {
    if (existingTarget.state === "PREFIX") removeTargetFiles(target); // a torn or partial write of exactly this migration: rewritten byte for byte
    verifiedTranscriptions.set(events, source.head.position);
    try { targetStore = createHistoryStore(target, events, { signer, reuseExistingKey: true, trust: "FULL_REPLAY" }); }
    catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
    finally { verifiedTranscriptions.delete(events); }
  }
  cut("target-written");
  const targetHead = targetStore.head();
  requireCondition(targetHead !== undefined, "WRITE_UNCONFIRMED");
  // The pin: an asynchronous signer attests after the append; a pin without the owner's attestation of the head is re-pinned.
  try { await targetStore.flush(); } catch (error) {
    const failure = signerFailure(error);
    throw new IronTrellisError(failure.code, false, `the target history was written, but its pinned head could not be attested (${failure.message}); run the migration again`, failure.detail);
  }
  if (!pinAttests(targetStore.pinnedHead(), targetHead, targetStore.state())) {
    try { targetStore.repin(); await targetStore.attestationsSettled(); } catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
  }
  const stateRoot = rootAt(targetStore.state(), targetHead.position)!;
  // A-41.3 / A-19.4: the target's identity (`historyId = recordHash(0)`) to configure in hooks and gateways.
  const historyId = targetStore.state().eventHistoryHashes[0]!;
  targetStore.close();
  // The snapshot: a resume-mode open rebuilds it when it is missing or stale (the writer's own open left one).
  if (readSnapshotBase(target) === undefined) { try { openHistoryStore(target, { trust: "CHECKPOINT_RESUME" }).close(); } catch { /* the snapshot is a cache */ } }
  // ---- step 6: the fence beside the source (atomic); the source bytes are never touched
  cut("before-fence");
  if (fence === undefined) {
    // A-184.1: `target` relative to the source's directory (the plan file keeps absolute paths).
    const marker: MigratedMarker = { version: MIGRATED_MARKER_VERSION, target: markerTargetOf(sourcePath, target), sourceHead: source.head, targetHead, migratedAt: time(options.now()) };
    writeAtomically(migratedMarkerPathFor(sourcePath), `${JSON.stringify(marker)}\n`);
  }
  sourceStore.close();
  return Object.freeze({
    sourceHead: source.head, targetHead, historyId, eventCount: events.length, ownerKeyId: signer.keyId, stateRoot, phase: "FENCED" as const, target, plan: planPath,
    sessionsWithoutExpiry: Object.freeze([...source.runtimeSessions.values()].filter((session) => session.expiresAt === undefined).map((session) => session.id).sort()),
    ...(next === undefined ? {} : { nextKeyDigests: Object.freeze([ownerKeyDigest(next)]), nextKeyId: next.keyId }),
    ...(createdNextFile === undefined ? {} : { nextKeyFile: createdNextFile }),
  });
}

/** Each migrate override path and the option that makes it apply. */
const MIGRATE_DISPOSITION_PATHS: Readonly<Record<string, (o: MigrationOptions) => boolean>> = Object.freeze({
  "migrate --reuse-existing-key": (o) => o.reuseExistingKey === true,
  "migrate --no-next-key": (o) => o.nextKey === false,
  "migrate --accept-unpinned-source": (o) => o.acceptUnpinnedSource === true,
});
/**
 * 4ge R8 (Astra's G3 R7 point 1): membership and completeness. The dispositions' paths must be exactly the overrides this
 * run uses (already checked against the plan's), one each; an intent line that names a history must name this target.
 * Which lines they are is bound by the owner key's commitment (`dispositionsCommitment`), checked by the caller.
 */
function checkMembership(view: LogView, rebuilt: readonly SameAppendDisposition[], overrides: readonly string[], target: string, log: string, planPath: string, resume: boolean): void {
  const paths = rebuilt.map((d) => d.path).sort();
  if (canonicalEncode(paths) !== canonicalEncode([...overrides]) ) {
    const msg = `this migration uses ${overrides.length === 0 ? "no overrides" : overrides.join(", ")}, but ${resume ? `the migration plan at ${planPath} holds` : "the dispositions given are"} ${paths.length === 0 ? "no dispositions" : `dispositions for ${paths.join(", ")}`}: one disposition per override is needed${resume ? " (the plan's list was removed, emptied or changed)" : ""}; nothing was written`;
    throw resume ? new IronTrellisError("MIGRATION_UNSUPPORTED", false, `${msg}`, { reason: "PLAN_MISMATCH", plan: planPath, overrides })
      : new IronTrellisError("INVALID_INPUT", false, `dispositions: ${msg}`, { reason: "DISPOSITIONS_INCOMPLETE", overrides });
  }
  for (const d of rebuilt) {
    const named = (view.lines.find((l) => l.kind === "intent" && l.intentId === d.intentId)?.history as { path?: unknown } | undefined)?.path;
    if (named !== undefined && (typeof named !== "string" || canonicalPath(named) !== target)) {
      const msg = `the intent ${d.intentId} for ${d.path} in ${log} was written for ${String(named)}, not for this migration's target ${target}; nothing was written`;
      throw resume ? new IronTrellisError("MIGRATION_UNSUPPORTED", false, msg, { reason: "PLAN_MISMATCH", plan: planPath, intentId: d.intentId })
        : new IronTrellisError("INVALID_INPUT", false, `dispositions: ${msg}`, { reason: "OTHER_TARGET", intentId: d.intentId });
    }
  }
}

/**
 * The dispositions to record. A new plan takes them from the options, each checked to be EXACTLY its intent line in the
 * disposition log, and stores only the intent ids and the lines' sha256 (4ge R7, Astra-Sec HIGH 1). A re-run rebuilds
 * each from the log, after checking the line's sha256 against the plan: a plan whose dispositions were edited, or a log
 * whose lines were, is PLAN_MISMATCH before anything is written. Only at a 2.3 target, only migrate paths, each only
 * with its option.
 * 4ge R8 (Astra's G3 R7 point 1): membership and completeness are bound to the run's overrides. A new plan's
 * dispositions must be one per override, each the newest intent for its path naming this target; a re-run that names
 * the log (or whose plan holds dispositions) must find the plan's list equal to that same set, so removing the list,
 * emptying it, or swapping an intent id together with its hash is PLAN_MISMATCH. The new-plan checks are repeated.
 */
function plannedDispositions(options: MigrationOptions, existingPlan: MigrationPlan | undefined, planPath: string, overrides: readonly string[], target: string, writesSet: Format2VersionSet):
  Readonly<{ planned: readonly PlannedDisposition[]; rebuilt: readonly RebuiltDisposition[]; log: string | undefined; logFirstLineSha256: string | undefined }> {
  const given = options.dispositions;
  requireCondition(given === undefined || Array.isArray(given));
  const rebuild = (d: SameAppendDisposition): RebuiltDisposition => Object.freeze({ eventId: `event:disposition:${d.intentId}`, timestamp: d.intentAt, disposition: d });
  const readLog = (log: string) => {
    try { return readDispositionLog(log); } catch (error) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the disposition log ${log} cannot be read (${error instanceof Error ? error.message : String(error)}); nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, log });
    }
  };
  // The checks a new plan makes, repeated on a re-run: each a migrate path, used by this run, at most once.
  const checkUse = (path: string, seen: Set<string>) => {
    const applies = Object.hasOwn(MIGRATE_DISPOSITION_PATHS, path) ? MIGRATE_DISPOSITION_PATHS[path]! : undefined;
    if (applies === undefined) throw new IronTrellisError("INVALID_INPUT", false, `dispositions: ${String(path)} is not a migrate override path`, { reason: "NOT_A_MIGRATE_PATH" });
    if (!applies(options)) throw new IronTrellisError("INVALID_INPUT", false, `dispositions: ${path} is recorded only when the migration uses that override`, { reason: "OVERRIDE_NOT_USED" });
    if (seen.has(path)) throw new IronTrellisError("INVALID_INPUT", false, `dispositions: ${path} is given more than once`, { reason: "DUPLICATE_PATH" });
    seen.add(path);
  };
  // 4ge R9 (S1): whether dispositions are needed is decided ONLY by the overrides this run uses, at a 2.3 target: never
  // by the plan's list, and the same for the core API as for the CLI. A plan that carries dispositions is always rebuilt
  // from the log, checked for exact membership, and (by the caller) verified against the owner's commitment.
  const atVersion23 = writesSet === "2.3" || writesSet === "2.4"; // 2.3 or later
  const required = atVersion23 && overrides.length > 0;
  if (existingPlan !== undefined) {
    const planned = existingPlan.dispositions;
    if (planned === undefined) {
      if (required) {
        throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `this migration uses ${overrides.join(", ")} at version set ${writesSet}, so each override needs its disposition, but the migration plan at ${planPath} holds none: the plan was changed, or was made without them; nothing was written. Keep the plan as evidence and migrate to another target with the dispositions`, { reason: "PLAN_MISMATCH", plan: planPath, overrides });
      }
      if (given !== undefined) throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} records no override dispositions; a re-run records the plan's (omit them)`, { reason: "PLAN_MISMATCH", plan: planPath });
      return Object.freeze({ planned: [], rebuilt: [], log: undefined, logFirstLineSha256: undefined });
    }
    if (!atVersion23) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} holds override dispositions, which only a version set 2.3 or later target records; this run writes version set ${writesSet}; nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath });
    }
    const log = resolve(options.dispositionLog ?? existingPlan.dispositionLog!);
    if (existingPlan.dispositionLog !== undefined && resolve(existingPlan.dispositionLog) !== log) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} names the disposition log ${existingPlan.dispositionLog}, but this run uses ${log}: the plan was changed, or another log was chosen; nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, log, planLog: existingPlan.dispositionLog });
    }
    const view = readLog(log);
    const rebuilt = planned.map((p) => {
      const found = intentSameAppend(view, p.intentId);
      if (found === undefined || found.lineSha256 !== p.intentLineSha256) {
        throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} names intent ${p.intentId} with line sha256 ${p.intentLineSha256}, but the disposition log ${log} ${found === undefined ? "has no such intent" : `holds a different line (${found.lineSha256})`}: the plan or the log was changed; nothing was written`, { reason: "PLAN_MISMATCH", plan: planPath, log, intentId: p.intentId });
      }
      return rebuild(found.disposition);
    });
    // The new-plan checks again: each a migrate path used by this run, once; one per override; written for this target.
    const seen = new Set<string>();
    for (const r of rebuilt) checkUse(r.disposition.path, seen);
    checkMembership(view, rebuilt.map((r) => r.disposition), overrides, target, log, planPath, true);
    if (given !== undefined && canonicalEncode(given.map((d) => ({ ...d }))) !== canonicalEncode(rebuilt.map((r) => ({ ...r.disposition })))) {
      throw new IronTrellisError("MIGRATION_UNSUPPORTED", false, `the migration plan at ${planPath} records other override dispositions; a re-run records the plan's (omit them, or pass the same)`, { reason: "PLAN_MISMATCH", plan: planPath });
    }
    return Object.freeze({ planned, rebuilt: Object.freeze(rebuilt), log, logFirstLineSha256: view.lineHashes[0] });
  }
  if (given === undefined || given.length === 0) {
    if (required) {
      throw new IronTrellisError("INVALID_INPUT", false, `dispositions: this migration uses ${overrides.join(", ")} at version set ${writesSet}, so each override needs its disposition (dispositions, with the dispositionLog that holds their intents); nothing was written`, { reason: "DISPOSITIONS_REQUIRED", overrides });
    }
    if (given !== undefined) throw new IronTrellisError("INVALID_INPUT", false, "dispositions: an empty list is not allowed; omit dispositions when there are none", { reason: "EMPTY_DISPOSITIONS" });
    return Object.freeze({ planned: [], rebuilt: [], log: undefined, logFirstLineSha256: undefined });
  }
  // The set this migration writes (asked for, or chosen from the source): only a 2.3 or later target records a disposition.
  if (!atVersion23) {
    throw new IronTrellisError("INVALID_INPUT", false, `dispositions: an override's disposition is recorded only in a target at version set 2.3; this migration writes ${writesSet}`, { reason: "VERSION_SET" });
  }
  if (options.dispositionLog === undefined) throw new IronTrellisError("INVALID_INPUT", false, "dispositions: give the disposition log that holds their intents (dispositionLog)", { reason: "NO_DISPOSITION_LOG" });
  const log = resolve(options.dispositionLog);
  const view = readLog(log);
  const seen = new Set<string>();
  for (const d of given) {
    checkUse(d.path, seen);
    const found = intentSameAppend(view, d.intentId);
    if (found === undefined || canonicalEncode({ ...found.disposition }) !== canonicalEncode({ ...d })) {
      throw new IronTrellisError("INVALID_INPUT", false, `dispositions: ${d.path} (intent ${d.intentId}) is not exactly its intent line in ${log}; nothing was written`, { reason: "NOT_THE_INTENT_LINE", intentId: d.intentId });
    }
  }
  // 4ge R8: one disposition per override, each written for this target when its line names one.
  checkMembership(view, given, overrides, target, log, planPath, false);
  const planned = given.map((d) => Object.freeze({ intentId: d.intentId, intentLineSha256: intentSameAppend(view, d.intentId)!.lineSha256 }));
  return Object.freeze({ planned: Object.freeze(planned), rebuilt: Object.freeze(given.map((d) => rebuild(intentSameAppend(view, d.intentId)!.disposition))), log, logFirstLineSha256: view.lineHashes[0] });
}

/** 4ge R8: the hash the owner key signs at plan time over the migration's dispositions (see `dispositionsCommitment`). */
const DISPOSITIONS_COMMITMENT_VERSION = "irontrellis-migration-dispositions-commitment/1";
function dispositionsCommitmentHash(c: Readonly<{ migrationId: string; target: string; sourceHead: HistoryHead; ownerKey: MigrationPlan["ownerKey"]; overrides: readonly string[];
  dispositions: readonly PlannedDisposition[]; dispositionLog: string; logFirstLineSha256: string }>): ContentHash {
  const body = canonicalEncode({
    version: DISPOSITIONS_COMMITMENT_VERSION, migrationId: c.migrationId, target: c.target, sourceHead: { position: c.sourceHead.position, hash: c.sourceHead.hash },
    ownerKey: { keyId: c.ownerKey.keyId, scheme: c.ownerKey.scheme, credential: c.ownerKey.credential.toLowerCase() }, overrides: [...c.overrides],
    dispositions: c.dispositions.map((d) => ({ intentId: d.intentId, intentLineSha256: d.intentLineSha256 })), dispositionLog: c.dispositionLog, logFirstLineSha256: c.logFirstLineSha256,
  });
  return `0x${createHash("sha256").update(`${DISPOSITIONS_COMMITMENT_VERSION}\0`).update(body).digest("hex")}` as ContentHash;
}

/** The next key per the options; on a re-run (`rerun`) the files written by the first run are adopted. */
async function resolveNextKey(options: MigrationOptions, signer: Signer, nextPath: string, rerun: boolean, created: (file: string) => void): Promise<Signer | undefined> {
  if (options.nextKey === false) {
    if ([options.nextSigner, options.nextKeyReference, options.nextPublicKey].some((v) => v !== undefined)) throw new IronTrellisError("INVALID_INPUT", false, "a next key (nextSigner, nextKeyReference, nextPublicKey) cannot be combined with nextKey: false");
    return undefined;
  }
  const nextReference = options.nextKeyReference === undefined ? undefined : capturedReference(options.nextKeyReference, OWNER_NEXT_KEY_REF_VERSION, "nextKeyReference");
  let nextPublicKey: string | undefined;
  if (options.nextPublicKey !== undefined) {
    try { nextPublicKey = parsePublicKey(options.nextPublicKey); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, `nextPublicKey: ${error instanceof Error ? error.message : String(error)}`); }
  }
  if ([options.nextSigner, nextReference, nextPublicKey].filter((v) => v !== undefined).length > 1) throw new IronTrellisError("INVALID_INPUT", false, "pass the next key once: nextSigner, nextKeyReference or nextPublicKey");
  const proposedId = nextFreeOwnerKeyId(new Set([signer.keyId]));
  let next: Signer;
  if (options.nextSigner !== undefined) { next = options.nextSigner; if (!rerun) await provePossession(next); }
  else if (nextPublicKey !== undefined) next = publicKeySigner(nextPublicKey, proposedId);
  else if (nextReference !== undefined) {
    if (presentOrRefuse(nextPath) && !rerun) throw new IronTrellisError("KEY_EXISTS", false, `a next-key file already exists: ${nextPath}; move it aside, then migrate again`, { keyPath: nextPath });
    if (presentOrRefuse(nextPath)) { try { next = loadNextOwnerKeyFile(nextPath); } catch (error) { translate(error, "READ_UNAVAILABLE"); } }
    else {
      try { next = referenceSigner(nextReference); } catch (error) { throw signerFailure(error); }
      await provePossession(next);
      try { next = writeKeyReferenceFile(nextPath, nextReference); created(nextPath); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    }
  } else if (presentOrRefuse(nextPath)) {
    if (options.reuseExistingKey !== true && !rerun) throw new IronTrellisError("KEY_EXISTS", false, `a next-key file already exists: ${nextPath}; a leftover or planted key is never adopted silently (leave it in place and check which history uses it; for a separate new history use a fresh directory, or pass reuseExistingKey to commit to it)`, { keyPath: nextPath });
    try { next = loadNextOwnerKeyFile(nextPath); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    if (next.custody?.holder === "reference" && !rerun) await provePossession(next);
  } else if (rerun) {
    // 4ge (Astra's G3 R3): the first run wrote this file before its plan; a re-run never makes a substitute.
    throw new IronTrellisError("KEY_UNAVAILABLE", false, `the migration plan's next key file ${nextPath} is missing: restore it from the first run and run the migration again (or keep the plan and migrate to another target to start over); a new next key is never made in its place, and nothing was written`, { reason: "PLANNED_NEXT_KEY_MISSING", keyPath: nextPath });
  } else {
    try { next = createNextOwnerKeyFile(nextPath, proposedId); created(nextPath); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  }
  if (next.scheme === signer.scheme && next.credential.toLowerCase() === signer.credential.toLowerCase()) throw new IronTrellisError("INVALID_INPUT", false, "the next key must differ from the owner key");
  return next;
}

/** The target file against the transcription: absent, a partial/torn/different write, or the complete byte-for-byte expected history. */
/**
 * 1.0.0-rc.3 (G3 R14): what the target holds, compared with this migration's events. ABSENT: no file. PREFIX: a partial
 * write of exactly these events (a readable prefix, or an unreadable file whose bytes are a prefix of exactly what this
 * run writes): safe to rewrite. COMPLETE: exactly these events. EXTENDED: these events and later ones (the migrated
 * history in use): never touched. DIVERGED: anything else (another history, another migration id or key, a changed
 * event, an unreadable file that is not a torn write of these bytes): refused, never removed.
 */
function inspectTarget(target: string, events: readonly CanonicalEvent[], ownerKey: MigrationPlan["ownerKey"]): Readonly<{ state: "ABSENT" | "PREFIX" | "COMPLETE" | "EXTENDED" | "DIVERGED"; why?: string }> {
  historyReadMark("read", "history", target, "migrate/inspectTarget/entry");
  if (!presentOrRefuse(target)) return { state: "ABSENT" };
  // Judged on the bytes against exactly what this run writes (the store's own line encoding): a decoded comparison of
  // event objects is not exact (captured values), and a wrong "not equal" here used to mean a rewrite.
  let bytes: Buffer;
  try { bytes = readRegularFileSync(target); } catch { return { state: "DIVERGED", why: "it cannot be read as a regular file" }; }
  const expected = encodedHistoryBytes(TRELLIS2_FORMAT, events);
  if (bytes.equals(expected)) return { state: "COMPLETE" };
  if (bytes.length < expected.length) {
    return expected.subarray(0, bytes.length).equals(bytes) ? { state: "PREFIX" } : { state: "DIVERGED", why: "it is not a partial write of this migration" };
  }
  if (!bytes.subarray(0, expected.length).equals(expected)) return { state: "DIVERGED", why: "it does not begin with this migration's events" };
  // Longer and beginning with exactly this migration: EXTENDED only if what follows is a history that replays (the
  // migrated history in use); the owner key is the plan's because the genesis bytes are this run's.
  try {
    const store = openHistoryStore(target, { inspect: true, trust: "FULL_REPLAY" });
    try { if (store.readAll().length <= events.length) return { state: "DIVERGED", why: "it holds bytes after this migration that are not a complete event" }; } finally { store.close(); }
  } catch { return { state: "DIVERGED", why: "it begins with this migration but does not open as a history" }; }
  void ownerKey;
  return { state: "EXTENDED" };
}
const removeTargetFiles = (target: string): void => {
  for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) { try { unlinkSync(`${target}${suffix}`); } catch { /* absent */ } }
};
/** The pin carries a valid owner attestation of exactly `head` with the right root and projection head (SPEC §7.4). */
const pinAttests = (pin: PinnedHead | undefined, head: HistoryHead, state: ReplayState): boolean => {
  if (pin === undefined || pin.position !== head.position || pin.hash !== head.hash || pin.attestation === undefined) return false;
  const facts = verifyHeadAttestationFacts(pin.attestation, state);
  return facts.valid && pin.attestation.head.position === head.position;
};

/**
 * The pin of a migrated history in use (events after the migration's last position `from`): it names an event of this history, and the
 * owner attested a head at or after `from`. A session's write moves the pin and carries the owner's last attestation forward.
 */
const pinCoversFrom = (pin: PinnedHead, from: number, state: ReplayState): boolean =>
  state.eventHistoryHashes[pin.position] === pin.hash && pin.attestation !== undefined &&
  verifyHeadAttestationFacts(pin.attestation, state).valid && pin.attestation.head.position >= from;

/**
 * SPEC §16.2 step 7: the phase from the actual files, not from a journal — PLANNED (the plan exists; no complete target),
 * WRITTEN (the target file is complete, its pin is not the owner's attestation of its head), PINNED (the pin attests the
 * head; the snapshot may or may not exist yet), FENCED (`<source>.migrated` exists and names this target). `verified`
 * says whether every output present verifies. A target that begins with the plan's events and holds later ones is the
 * migrated history in use: its phase is that of the migration, whatever was recorded since.
 */
export function migrationStatus(planPath: string): MigrationStatus {
  requireCondition(typeof planPath === "string" && planPath.length > 0);
  const plan = readPlan(resolve(planPath));
  if (plan === undefined) throw new IronTrellisError("READ_UNAVAILABLE", false, `no migration plan at ${planPath}`);
  const problems: string[] = [];
  const outputs = { target: existsSync(plan.target), pin: existsSync(`${plan.target}.head`), snapshot: existsSync(`${plan.target}.state`), fence: existsSync(migratedMarkerPathFor(plan.source)) };
  let phase: MigrationPhase = "PLANNED";
  // The migration's last position: the transcribed events, then (version set 2.3) the plan's override dispositions, one event each.
  const last = plan.sourceHead.position + (plan.dispositions?.length ?? 0);
  let used: ReplayState | undefined;
  if (outputs.target) {
    try {
      const store = openHistoryStore(plan.target, { inspect: true, trust: "FULL_REPLAY" });
      try {
        const state = store.state();
        const migrated = state.genesis.migratedFrom;
        if (state.format !== TRELLIS2_FORMAT) problems.push("the target is not a format-2 history");
        else if (migrated === undefined || migrated.historyHash !== plan.sourceHead.hash || migrated.position !== plan.sourceHead.position) problems.push("the target's migratedFrom does not name the plan's source head");
        else if (state.events.length - 1 < last) problems.push(`the target holds ${state.events.length} events, the plan's source ${plan.sourceHead.position + 1}${plan.dispositions?.length ? ` plus ${plan.dispositions.length} disposition record(s)` : ""}`);
        else if ((plan.dispositions ?? []).some((d, i) => { const e = state.events[plan.sourceHead.position + 1 + i]; return e?.type !== "OVERRIDE_DISPOSITION_RECORDED" || e.id !== `event:disposition:${d.intentId}`; })) {
          problems.push("the events after the transcribed prefix are not the plan's disposition records");
        } else {
          phase = "WRITTEN";
          used = state;
          const pin = store.pinnedHead();
          if (pin !== undefined && (state.head.position > last ? pinCoversFrom(pin, last, state) : pinAttests(pin, state.head, state))) {
            const keys = (state.genesis.ownerKeys ?? []) as readonly { credential: string }[];
            if (keys[0]?.credential.toLowerCase() === plan.ownerKey.credential.toLowerCase()) phase = "PINNED"; else problems.push("the target's genesis owner key is not the plan's");
          } else if (outputs.pin) problems.push("the pin does not carry the owner's attestation of the target head");
        }
      } finally { store.close(); }
    } catch (error) {
      problems.push(`the target does not open: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (outputs.fence) {
    try {
      const marker = readMigratedMarker(plan.source)!;
      if (markerTargetPath(plan.source, marker.target) !== canonicalPath(plan.target)) problems.push("the fence names another target");
      else if (!sameHead(marker.sourceHead, plan.sourceHead)) problems.push("the fence's source head is not the plan's");
      // The fence names the head at its writing: the migration's last event, or a later one when the fence was lost and written again.
      else if (used !== undefined && !(marker.targetHead.position >= last && used.eventHistoryHashes[marker.targetHead.position] === marker.targetHead.hash
        && used.events[marker.targetHead.position]?.timestamp === marker.targetHead.canonicalTime)) problems.push("the fence's target head is not the target's");
      else if (phase === "PINNED") phase = "FENCED";
      else problems.push("the fence exists before the target is complete and pinned");
    } catch (error) {
      problems.push(`the fence is invalid: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return Object.freeze({ phase, verified: problems.length === 0, plan: resolve(planPath), source: plan.source, target: plan.target, sourceHead: plan.sourceHead, outputs: Object.freeze(outputs), problems: Object.freeze(problems) });
}

/** Sorted-key JSON, to compare two signer descriptions regardless of key order. */
const sortedJson = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${sortedJson((value as Record<string, unknown>)[k])}`).join(",")}}`;
  return JSON.stringify(value);
};

/** The signer signs a fresh random challenge and the signature verifies against its public key; else the signer's error. */
async function provePossession(signer: Signer): Promise<void> {
  const challenge = `0x${createHash("sha256").update("irontrellis-migrate-possession/1\0").update(randomBytes(32)).digest("hex")}` as ContentHash;
  let signature: string;
  try { signature = await signer.signHash(challenge, { purpose: "signer-test" }); } catch (error) { throw signerFailure(error); }
  let valid = false;
  try { valid = suiteFor(signer.scheme).verify(challenge, signature as never, signer.credential); } catch { valid = false; }
  if (!valid) throw new IronTrellisError("SIGNER_FAILED", false, `the owner key's signer did not prove possession of its key: its signature over a challenge does not verify; nothing was written`, { reason: "POSSESSION_NOT_PROVEN" });
}

// TEST-SEAMS-01 commit 2: test-only setters are module-private; they are handed to the live `#test-seams` (tests run with
// --conditions=irontrellis-test). Published, the seams are inert: nothing is registered and nothing outside can call them.
ownSeam(TEST_HOOKS, "register")?.("setMigrationCutHookForTests", setMigrationCutHookForTests);
