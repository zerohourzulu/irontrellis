/**
 * The witness session of one history store (docs/WITNESS.md §2, §5, §7): the
 * policy in force, what this process knows of each remote witness's latest
 * head, the submission queue and worker, the sticky alarms, and the remote part
 * of verification. The store owns one session per instance (formats 1
 * and 2) and calls its guards on every read and write.
 *
 * The security argument (docs/WITNESS.md §2) rests on two rules the session enforces:
 *  - W1 is the witness's: it accepts a head statement only when its `previous`
 *    is the witness's latest head for the history;
 *  - W2 is ours: a statement for head h with `previous = p` is signed only
 *    after `p` was obtained from the witness in this process (or is a head
 *    this process got accepted) AND found to be a prefix of the local history
 *    (`eventHistoryHashes[p.position] === p.hash`). A witness latest that is
 *    not a prefix puts the session into a sticky alarm: every later read and
 *    write of the store throws ROLLBACK_DETECTED (reason WITNESS_AHEAD or
 *    WITNESS_FORK), and no statement is ever signed for that branch. A 409
 *    EQUIVOCATION answer to one of our statements (docs/reference/witness-protocol.md §9.2 rule 4:
 *    the witness holds another head at that position) is the same finding, WITNESS_FORK: this
 *    handle's file left the witness chain. The witness itself stays open, so
 *    a copy that is on its chain (a restored backup) can be written again.
 *
 * W2 is evaluated under the store's writer lock against ONE replayed state
 * (docs/WITNESS.md §2): the prefix check of `previous`, the target head and
 * the signature all come from the state read under the lock, and that state
 * must still contain the head this handle last appended or verified under the
 * lock; a file that no longer does was changed under the writer (sticky
 * ROLLBACK_DETECTED, reason FILE_CHANGED_UNDER_WRITER; nothing is signed).
 *
 * Nothing on disk can relax this. The side file (`witness-state.ts`) only adds
 * findings; witnesses bound in the history itself (owner-signed
 * `WITNESSES_BOUND` / `WITNESSES_UNBOUND` control events, validated and applied
 * by replay) stay in force whatever the side file says, and so do the witnesses of
 * an out-of-band policy file named by `IRONTRELLIS_WITNESS_POLICY` (a minimum
 * the side file cannot lower). See witness-state.ts. A bound witness is pinned:
 * its URL, verifier key and `allowInsecureHttp` come from the binding only (the
 * side file may add a registration token), and the binding carries an
 * owner-signed policy minimum (quorum, requireOnOpen, maxUnwitnessedEvents).
 * Every check needs its answers from each trusted set on its own: the bound
 * witnesses (n - q + 1 with the bound quorum), the out-of-band minimum's, and
 * the whole policy; an answer from a witness only the side file names never
 * stands in for a bound witness's. The only way to drop a
 * witness that shows a rollback is an owner-signed unbinding that accepts the
 * loss (`acceptLoss`, docs/reference/witness-operations.md §6.2): the owner key, never a file.
 *
 * Two witness states refuse owner-keyed writes without being rollback
 * evidence: a witness that refused to register the history (WITNESS_REJECTED,
 * sticky until the policy for it changes), and a witness that answers "not
 * registered" although the history binds it with a REGISTERED receipt it
 * signed (a denial of its own signature: data loss at the witness or an
 * attacker in the path; verify fails REMOTE_WITNESS_INVALID).
 *
 * Statements are signed when they are submitted, never earlier, so the
 * `previous` they carry is always a verified, current witness answer; the
 * single exception is the statement for a rotation head (docs/WITNESS.md §7), signed inside
 * `rotateOwnerKey` while the old key is still held, and kept in the side file
 * until submitted (a crash before that is recovered from the archived key file).
 */
import { WITNESS_CLOCK, WITNESS_OBSERVED } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { existsSync } from "node:fs";
import { profileFolder, profileRuleApplies } from "./custody/profile.ts";
import { canonicalEncode } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { tellOperator } from "./operator-output.ts";
import { isTrellis } from "./events.ts";
import { commandRegistration, completesRotation, type CommandRegistration } from "./owner-state.ts";
import { MAX_UNWITNESSED_EXEMPT_TYPES } from "./types.ts";
import { writerExempt } from "./owner-policy.ts";
import { nonOwnerWriteInitiates } from "./session-write-class.ts";
import { loadOwnerKeyFile, ownerKeyPathFor, retiredOwnerKeyFilesFor, type Signer } from "./signer.ts";
import { verifyWitnessReceipt, type WitnessReceipt } from "./transparency/receipt.ts";
import { ownerKeyInForce, ownerKeyRotationCounts, ownerKeyRotationKind, ownerKeysAt, recoverySignerKey, keyChangeSignatures } from "./owner-keys.ts";
import { HEAD_STATEMENT_VERSION, signHeadStatement, verifySignedHeadStatement, type SignedHeadStatement, type StatementHead } from "./transparency/statement.ts";
import type { BoundPolicy, CanonicalEvent, ContentHash, EventType, HistoryHead, OwnerKeyEpoch, ReplayState, U53 } from "./types.ts";
import {
  DEFAULT_MAX_UNWITNESSED_EVENTS, MAX_REMOTE_WITNESSES, normalizeWitnessConfig, normalizeWitnessPolicy, remoteWitness, type CheckpointTracker, type RemoteWitness,
  type RemoteWitnessConfig, type RemoteWitnessedHead, type ResolvedWitnessPolicy, type WitnessFetch, type WitnessHistoryInfo, type WitnessPolicy,
  type KeyEventPost,
} from "./witness-client.ts";
import { discardRotationPublication, assessPendingRotation, judgePendingRotation, unknownRotationBatch, pendingRotationKeysProblem, pendingRotationPathFor, pendingRotationRecordPresent, readPendingRotation, removePendingRotation, unknownRotationRecord, type PendingRotationRecord } from "./rotation-pending.ts";
import {
  cachedLatestIsSealed, EMPTY_WITNESS_STATE, minimumWitnessPolicy, readWitnessState, witnessStateReading, sealCachedLatest, sealCachedLatestAsync, storedPolicyOf, updateWitnessState, updateWitnessStateWithOutcome, updateWitnessStateWithOutcomeAsync, witnessConfigFingerprint, witnessStatePathFor, inspectWitnessReadEntries,
  inspectWitnessReadSourceHeader, consumeInspectWitnessReadSource, releaseInspectWitnessReadSource,
  type CachedLatest, type MinimumWitnessPolicy, type SealedWitness, type WitnessUpdateOutcome, type PendingItem, type PendingRotation, type PendingStatement, type StoredPolicy, type StoredWitnessConfig, type WitnessStateDoc, type SideWitness, type InspectWitnessReadSource,
  withWitnessUpdateOutcome, witnessUpdateOutcomeOf,
} from "./witness-state.ts";

/**
 * Q2: a required side-file write that failed, as an EngineError the owner API recognises (`detail.sideFileRequired`): its own code
 * (STORE_BUSY, WITNESS_STATE_CONFLICT, WITNESS_UNREADABLE), what was not written, and the outcome when known.
 */
export function requiredSideFileFailure(error: unknown, what: string): EngineError {
  // The side-file update's own codes, as a closed set (refusal-scan; MR-346: never a code that could be INVALID_HISTORY).
  const code: "STORE_BUSY" | "WITNESS_STATE_CONFLICT" | "WITNESS_UNREADABLE" =
    error instanceof EngineError && (error.code === "STORE_BUSY" || error.code === "WITNESS_STATE_CONFLICT") ? error.code : "WITNESS_UNREADABLE";
  const detail = error instanceof EngineError && error.detail !== null && typeof error.detail === "object" ? error.detail as Record<string, unknown> : {};
  const outcome = witnessUpdateOutcomeOf(error);
  // What was published is said as observed (Astra 20261213T020553Z, rotation): a record that is there is never called unwritten.
  const said = outcome?.publication === "replaced" ? `${what} was written into the witness side file, but its update did not end cleanly (${outcome.phase}${outcome.released ? "" : ", the lock not released"})`
    : outcome?.publication === "uncertain" ? `${what} may or may not be in the witness side file (its replace could not be observed)`
    : `${what} could not be written into the witness side file`;
  const cause = error instanceof EngineError ? {} : { cause: (error as { code?: unknown } | null)?.code ?? "UNKNOWN" };
  return withWitnessUpdateOutcome(new EngineError(code, `${said}: ${error instanceof Error ? error.message : String(error)}`, { ...detail, ...cause, sideFileRequired: what, ...(outcome === undefined ? {} : { sideFile: outcome }) }), outcome);
}

/** The codes of a witness round's refusals, alarms and unavailability that #noted re-makes with the side-file note. */
const NOTED_CODES = ["WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE", "WITNESS_UNAVAILABLE", "WITNESS_SPLIT_VIEW", "ROLLBACK_DETECTED", "WITNESS_UNREADABLE", "STORE_BUSY", "WITNESS_STATE_CONFLICT"] as const;
type NotedCode = (typeof NOTED_CODES)[number];
const isNotedCode = (code: string): code is NotedCode => (NOTED_CODES as readonly string[]).includes(code);

/** A side-file record this process could not leave in the side file as intended, and what is known of it (status, findings). */
export type SideFilePending = Readonly<{
  kind: "record" | "clear" | "alarm"; reason: string; code?: string; url: string; verifierKey: string;
  /** true: the record is in the side file (its update failed after the replace); "uncertain": it may be. */
  recorded: boolean | "uncertain";
  publication?: WitnessUpdateOutcome["publication"]; durability?: WitnessUpdateOutcome["durability"]; released?: boolean; phase?: WitnessUpdateOutcome["phase"];
}>;
function pendingOf(config: Readonly<{ url: string; verifierKey: string }>, kind: SideFilePending["kind"], error: unknown): SideFilePending {
  const outcome = witnessUpdateOutcomeOf(error);
  const recorded = outcome?.publication === "replaced" ? true : outcome?.publication === "uncertain" ? "uncertain" as const : false;
  const code = (error as { code?: unknown } | null)?.code;
  const reason = recorded === true ? String((error as { detail?: { reason?: unknown } } | null)?.detail?.reason ?? "NOT_FINISHED") : recorded === "uncertain" ? "UNCERTAIN" : "NOT_WRITTEN";
  return Object.freeze({ kind, reason, code: typeof code === "string" ? code : "UNKNOWN", url: config.url, verifierKey: config.verifierKey, recorded,
    ...(outcome === undefined ? {} : { publication: outcome.publication, durability: outcome.durability, released: outcome.released, phase: outcome.phase }) });
}
export const isRequiredSideFileFailure = (error: unknown): error is EngineError =>
  error instanceof EngineError && typeof (error.detail as { sideFileRequired?: unknown } | undefined)?.sideFileRequired === "string";

/** A side-file policy edit (WITNESS-STATE-FIX-DESIGN-02 section 9.2): leave it, replace it, or remove it. */
export type PolicyEdit = Readonly<{ kind: "keep" }> | Readonly<{ kind: "set"; policy: StoredPolicy }> | Readonly<{ kind: "clear" }>;
/** A split-view alarm as the caller saw it: an edit clears exactly this one. */
export type ObservedAlarm = Readonly<{ verifierKey: string; detectedAt: number; message: string }>;
/** What a policy edit did, observed under the lock: the policy before and after, the alarms cleared, the entries forgotten. */
export type PolicyChange = Readonly<{ before: StoredPolicy | undefined; after: StoredPolicy | undefined; changed: boolean; clearedAlarms: readonly ObservedAlarm[]; forgotten: readonly string[]; outcome: WitnessUpdateOutcome }>;

/** Which binding event `witnessBindingEvent` builds: `BIND` → `WITNESSES_BOUND`, `UNBIND` → `WITNESSES_UNBOUND`. */
export type WitnessBindingAction = "BIND" | "UNBIND";

/** How the store lends itself to its session. `state()` syncs with the file and throws on file problems, never on witness findings. */
export type WitnessHost = Readonly<{
  /** Private read-only descriptor ports; own data properties only, no fallback on an absent document. */
  readWitnessState?(): WitnessStateDoc;
  readInspectWitnessSource?(): InspectWitnessReadSource;
  readMinimumPolicy?(): MinimumWitnessPolicy | undefined;
  path: string;
  state(): ReplayState | undefined;
  signer(): Signer | undefined;
  /**
   * Runs `critical` holding the store's writer lock (waiting briefly while another writer holds it), with the state
   * synced from the file under that lock. Head statements are signed only in here (docs/WITNESS.md §2).
   */
  locked<T>(critical: (state: ReplayState | undefined) => T | Promise<T>): Promise<T>;
  /**
   * Appends the OUTSTANDING prepared rotation `record` (docs/reference/witness-operations.md §7.1) under the writer lock, through the normal
   * validated append and without a new owner attestation of the pinned head, when the file's head is still its
   * `previousHead`; resolves to the new head, or `undefined` when the record is no longer OUTSTANDING there.
   */
  completePending(record: PendingRotationRecord): Promise<HistoryHead | undefined>;
  /** This handle neither sends nor completes nor discards an interrupted key change (owner-state.ts leaveKeyChange). */
  leavesKeyChange?(): boolean;
  /** One of the two commands that settle an interrupted key change also without an owner key in force (owner-state.ts settleKeyChange). */
  settlesKeyChange?(): boolean;
  /** Inspect-only stores never write or submit; they guard reads only with `validateLikeWriter`. */
  inspect: boolean;
  /**
   * With `inspect`: the open and every read are judged exactly as on a writing handle (the `requireOnOpen` gate, the
   * side-file evidence, the alarms), so a read-only preview refuses what the real command refuses. No request, no write.
   */
  validateLikeWriter?: boolean;
}>;

/** One remote witness as `verify` judged it. */
export type RemoteWitnessReport = Readonly<{
  url: string;
  name: string;
  verifierKey: string;
  origin?: string;
  /** Bound in the history (an owner-signed binding), not only configured. */
  bound: boolean;
  status: "OK" | "ROLLBACK" | "SPLIT_VIEW" | "INVALID" | "UNREACHABLE" | "UNREGISTERED";
  /** `OK` because the witness's latest head is the head of the outstanding prepared rotation (docs/reference/witness-operations.md §7.1), not yet in the file. */
  rotationPending?: true;
  /** `INVALID` because the witness answered "not registered" although the history binds it with a REGISTERED receipt it signed. */
  registrationDenied?: boolean;
  latest?: StatementHead | null;
  /**
   * Conflicting owner-signed statements the witness recorded for this history
   * (EQUIVOCATION entries, docs/reference/witness-operations.md; evidence only, not a verify failure): the
   * owner key signed a head that conflicts with one the witness holds.
   */
  equivocations?: number;
  /** The newest of them: its leaf index, the position both heads claim, and when the witness received it. */
  lastEquivocation?: Readonly<{ index: number; position: number; receivedAt: number }>;
  /**
   * SUPERSEDED entries the witness recorded for this history (docs/reference/witness-operations.md §7.4): a pre-rotated rotation overrode
   * heads an owner key signed after the last good head (see `SUPERSEDE_WARNING`).
   */
  supersedes?: number;
  /** The newest of them: its leaf index, the position of the last good head it resumed from, and how many heads it overrode. */
  lastSupersede?: Readonly<{ index: number; from: number; heads: number; receivedAt: number }>;
  /** Positions of the history's `OWNER_KEYS_ROTATED` events (policy and commitment-only ones included) this witness has not recorded. */
  pendingRotationPositions?: readonly number[];
  /** The same events, each with what it changed and the key its delivery needs. */
  pendingRotationDetails?: readonly PendingWitnessRotation[];
  receiptVerified: boolean;
  consistent: boolean;
  checkpointSize?: number;
  unwitnessedTail?: number;
  error?: Readonly<{ code: string; message: string }>;
}>;
export type RemoteWitnessStatus = "OK" | "ROLLBACK" | "SPLIT_VIEW" | "INVALID" | "UNREACHABLE" | "NOT_CONSULTED";

/** What `REMOTE_WITNESS_EQUIVOCATION_RECORDED` means for the operator (the CLI prints it as a warning). */
/** f24: the Windows publication refusal of a pending rotation (windows-rotation.ts), told apart by its closed reason. */
const isPublicationBlocked = (error: unknown): error is EngineError => error instanceof EngineError && (error.detail as { reason?: unknown } | undefined)?.reason === "ROTATION_PUBLICATION_BLOCKED";
export const EQUIVOCATION_WARNING = "the owner key signed a conflicting head; if you did not restore or roll back this history, treat the owner key as compromised and rotate it";
/** What `REMOTE_WITNESS_SUPERSEDED` means for the operator (docs/reference/witness-operations.md §7.4; the CLI prints it as a warning). */
export const SUPERSEDE_WARNING = "an owner key signed heads that a later pre-rotated rotation overrode; the old key was probably compromised";
/** The recommendation `verify` and `witness status` make while the owner keys in force have no next-key commitment (docs/SECURITY.md §2.1). */
export const NO_COMMITMENT_WARNING = "the owner keys in force have no next-key commitment: a leaked current key can still rotate, and a witness that has not recorded a rotation still accepts heads signed by the retired key; commit a next key (irontrellis owner commit-next-key, a rotation that keeps the owner keys) and keep it off this host";
/**
 * An `OWNER_KEYS_ROTATED` event of the history that a witness has not recorded. `kind`: what it changed. `retired`: the owner keys it took
 * out of force (none for a policy or commitment-only rotation). `signer`: the key its delivery needs. `RETIRED`: no owner key in force can sign the statement for its head.
 */
export type PendingWitnessRotation = Readonly<{ position: number; kind: "KEY" | "POLICY" | "COMMITMENT"; retired: readonly string[]; signer: "IN_FORCE" | "RETIRED" }>;
/** What a witness that lacks these events still does ("it …"), and which owner key delivers them. */
export function pendingRotationText(pending: readonly PendingWitnessRotation[]): Readonly<{ effect: string; signer: string }> {
  const effects = [
    ...(pending.some((item) => item.retired.length > 0) ? ["still accepts heads signed by the retired key (a leaked key can still fork it)"] : []),
    ...(pending.some((item) => item.kind === "KEY" && item.retired.length === 0) ? ["does not know the new owner keys"] : []),
    ...(pending.some((item) => item.kind === "POLICY") ? ["still goes by the earlier approval policy"] : []),
    ...(pending.some((item) => item.kind === "COMMITMENT") ? ["does not know the next-key commitment"] : []),
  ];
  return Object.freeze({
    effect: effects.join(" and "),
    signer: pending.some((item) => item.signer === "RETIRED") ? "The retired key file(s) are still needed" : "An owner key in force signs the delivery; no retired key is needed for it",
  });
}
export type RemoteFindings = Readonly<{ failures: readonly string[]; notes: readonly string[]; witnesses: readonly RemoteWitnessReport[]; status: RemoteWitnessStatus }>;

/** Local knowledge of the session, without network (`witness status`). */
export type WitnessStatusReport = Readonly<{
  statePath: string;
  historyId?: ContentHash;
  policy: Omit<StoredPolicy, "witnesses"> & Readonly<{ witnesses: readonly Omit<StoredWitnessConfig, "token">[] }>;
  /** The owner-signed bindings the history carries. */
  bound: readonly StoredWitnessConfig[];
  /** The owner-signed policy minimum of the newest binding (docs/reference/witness-policy.md §5.3), when the history carries one. */
  boundPolicy?: BoundPolicy;
  alarm?: Readonly<{ code: string; message: string; reason?: string }>;
  /**
   * A witness refused to register the history (401 UNAUTHORIZED, 400 INVALID_GENESIS / UNSUPPORTED_FORMAT, …):
   * owner-keyed writes refuse with WITNESS_REJECTED until the policy for that witness changes.
   */
  rejected?: Readonly<{ url: string; code: string; message: string }>;
  /** The out-of-band minimum policy file (`IRONTRELLIS_WITNESS_POLICY`), when one is in force. */
  minimumPolicyFile?: string;
  /**
   * The history's `OWNER_KEYS_ROTATED` events by what they changed: the owner keys, only the next-key commitment, or the owner
   * approval policy. A witness records each (a ROTATED leaf). One that retired a key needs that key once per witness that lacks it.
   */
  keyRotations: number;
  commitmentRotations: number;
  policyRotations: number;
  /**
   * "Rotation incomplete" (docs/reference/witness-operations.md §7.1): a bound witness this process asked has not recorded one of these events,
   * or one is still queued for a witness. A witness that lacks a key rotation still accepts head statements signed by the
   * retired key. `false` does not say that every witness recorded them: `pendingRotations` is `null` for one that was not asked.
   */
  rotationIncomplete: boolean;
  /** A prepared two-phase rotation (`<history>.rotation.pending.json`) is outstanding: writes wait until an owner process completes or discards it. `keyFile`: a new key file of it that is gone or cannot be used now. `undecided`: witnesses that answered this handle's questions and gave no decision about the rotation when it was sent to them again. */
  rotationPending?: Readonly<{ position: number; hash: ContentHash; eventId: string; keyFile?: string; keyFileGone?: boolean; undecided?: readonly UndecidedWitness[] }>;
  /** `requireOnOpen` and not yet confirmed: reads throw WITNESS_UNAVAILABLE until `checkWitnesses()`. */
  checkRequired: boolean;
  /** This store can sign head statements (an owner key in force). */
  ownerKeyed: boolean;
  head?: HistoryHead;
  /** The highest position a quorum of witnesses is known to hold (0: registration only), `null` when unknown. */
  witnessedPosition: number | null;
  unwitnessedEvents: number;
  pending: readonly PendingItem[];
  witnesses: readonly Readonly<{
    url: string; name: string; verifierKey: string; origin?: string; bound: boolean; registered: boolean;
    latest?: StatementHead | null; source: "network" | "sealed-cache" | "unsealed-cache" | "none"; knownAt?: number;
    /** Equivocations the witness counted for this history when this process last asked it. */
    equivocations?: number;
    /**
     * `OWNER_KEYS_ROTATED` events of the history (policy and commitment-only ones included) this witness has not recorded yet,
     * as this process last learned (`null`: not asked in this process). Until it is 0 for every witness bound to the history,
     * keep the retired key files: the statement for the head of a key rotation must be signed with a key in force before it.
     */
    pendingRotations: number | null;
    /** These events, each with what it changed and the key its delivery needs (absent: none, or not asked). */
    pendingRotationDetails?: readonly PendingWitnessRotation[];
    /** SUPERSEDED entries the witness counted for this history when this process last asked it. */
    supersedes?: number;
    /** The witness refused to register the history (sticky until the policy for it changes). */
    rejected?: Readonly<{ code: string; message: string }>;
    /** The witness answered "not registered" although the history binds it with a REGISTERED receipt it signed. */
    registrationDenied?: Readonly<{ code: string; message: string }>;
    /**
     * The history binds this witness without its signed REGISTERED receipt (bound while unreachable): its "not
     * registered" answers are unsigned and count as unreachable, and there is no sealed-cache shortcut for it. Run
     * `witness add` again while it is reachable to record the receipt.
     */
    bindingWithoutReceipt?: true;
    checkpointSize?: number; splitView?: string; lastError?: Readonly<{ code: string; message: string }>;
    /** The side file holds this witness at `storedUrl`, and the signed binding does not name this address for its key: the answer was not stored. */
    answerNotStored?: Readonly<{ reason: "ADDRESS_NOT_BOUND" | "PROGRAM_BEHIND"; storedUrl: string }>;
    /** Q2: this process found a refusal or alarm (or a clear) for this witness that it could not write into the side file. */
    sideFile?: SideFilePending;
    /** An active head refusal record: this witness is excluded from every count until it answers validly at or after `position`. */
    headRefused?: Readonly<{ code: string; position: number }>;
  }>[];
}>;
export type WitnessView = Readonly<{ consulted: number; required: number; witnesses: WitnessStatusReport["witnesses"] }>;

/** `at`: wall-clock receipt time (persisted as the side file's fetchedAt and sealed). `mono`: monotonic receipt time
 * (performance.now), meaningful only in this process: every in-process freshness decision measures age with it (MR-195),
 * and with `at` as well (MR-212): see withinWindow. */
type Known = { head: StatementHead | null; at: number; mono: number; /** The address that gave the answer (W2-4): as an answer it counts for that address only. */ url?: string };
/**
 * MR-212: whether an in-process answer is within `window` ms on BOTH clocks when it is judged at (`mono`, `wall`).
 * The monotonic age bounds it in this process's time, so a backward wall-clock step cannot lengthen it (a negative
 * wall-clock age passes the wall test, and the monotonic test still holds the bound). The wall-clock age counts time the
 * monotonic clock does not, such as a machine suspend on Linux. So the wall clock can only shorten the window, never
 * lengthen it; with no wall-clock step and no suspend both ages are the same and nothing changes.
 */
/** The session's clocks (MR-212): performance.now() and Date.now(), or a test's through the live seams (WITNESS_CLOCK, MR-217). */
const monoNow = (): number => { const clock = ownSeam(WITNESS_CLOCK, "mono"); return clock === undefined ? performance.now() : clock(); };
const wallNow = (): number => { const clock = ownSeam(WITNESS_CLOCK, "wall"); return clock === undefined ? Date.now() : clock(); };
const withinWindow = (known: Known, mono: number, wall: number, window: number): boolean => mono - known.mono <= window && wall - known.at <= window;
/** MR-195 (f23): a check's own decision, kept beside the view it returned (only owned checks are in it; nothing a caller
 * constructs is). `established`: at the end of the check, a quorum of answers verified BY THIS CHECK, each received at most
 * max(cacheMs, 1000) ms earlier on the monotonic clock. `status`: the status the check ended on (its binding). */
const CHECK_DECISIONS = new WeakMap<object, Readonly<{ established: boolean; status: WitnessStatusReport }>>();
export const checkDecisionOf = (view: unknown): Readonly<{ established: boolean; status: WitnessStatusReport }> | undefined =>
  view !== null && typeof view === "object" ? CHECK_DECISIONS.get(view) : undefined;
/** A check with the `requireOnOpen` gate closed: the witnesses that hold the head of the outstanding prepared rotation, with its record. */
type WaitingRotation = Map<Runtime, PendingRotationRecord>;
/** Bound without a receipt and answered "not registered": `undefined` when only found, else counted, to be registered (with the token given). */
type UnregisteredWitnesses = Map<Runtime, Readonly<{ token?: string }> | undefined>;
const REPEAT_PAUSE_MS = 1_000;
/**
 * The refusals of a key event that a witness decides under its own write lock (docs/reference/witness-protocol.md §9.6) and that stay
 * true for the same bytes, by name. Each says that the witness did not take this rotation and won't: before the first delivery every
 * bound witness showed the head the rotation extends, so it knew the owner keys in force there. STALE_PREVIOUS says so only when its
 * signed latest head is past that head. Every other answer says nothing final, whoever gives it, while an earlier delivery may still
 * wait behind it: a bare 4xx, 404, 429, a code a witness gives before that lock (INVALID_REQUEST, UNAUTHORIZED, PAYLOAD_TOO_LARGE), and
 * a "not now" of a witness that lacks something it can still get (WITNESS_POLICY_UNKNOWN, KEY_EVENT_HEAD_UNKNOWN).
 */
const KEY_EVENT_DECISIONS: ReadonlySet<string> = new Set(["KEY_EVENT_INVALID", "INVALID_STATEMENT", "SIGNATURE_INVALID", "WITNESS_SIGNER_UNQUALIFIED"]);
/** A witness that answered questions and gave no decision about a rotation sent to it. */
type UndecidedWitness = Readonly<{ url: string; message: string }>;
/** What one witness's answer to a delivery of the prepared rotation says (`#deliver`). */
type Delivery = Readonly<{ kind: "ACCEPTED"; epochs: readonly OwnerKeyEpoch[]; latest: RemoteWitnessedHead }> | Readonly<{ kind: "REFUSED"; code: string; message: string }> | Readonly<{ kind: "UNKNOWN"; message: string; code?: string }>;
/** An active head refusal record as the guard and status read it (this process's, or another process's from the side file). */
type HeadRefusalView = Readonly<{ code: string; message: string; position: number; at: number; round: number }>;
/**
 * The head refusal record on a side-file entry that is in force for a witness configuration (W2-4). A record names the
 * configuration it was made for by a fingerprint of address, key and token. It is in force for exactly that configuration,
 * and also, as the same record with the same position and time, for this key at ANOTHER address than the entry still has:
 * the witness moved (`witness add <new address>` with the same key), and its refusal moves with it, before any count
 * (Astra 20261226T010837Z). Only ever stricter. Not in force: the same address with another token (as before).
 */
const refusalInForce = (entry: WitnessStateDoc["witnesses"][string], config: RemoteWitnessConfig): NonNullable<WitnessStateDoc["witnesses"][string]["headRefused"]> | undefined => {
  const recorded = entry.headRefused;
  if (recorded === undefined || entry.verifierKey !== config.verifierKey) return undefined;
  const fingerprint = witnessConfigFingerprint(config);
  if (recorded.config === fingerprint) return recorded;
  return entry.url !== config.url ? { ...recorded, config: fingerprint } : undefined;
};
/** Identifies one side-file head refusal record (for the round in which this process first saw it). */
const refusalKey = (verifierKey: string, recorded: Readonly<{ position: number; detectedAt: number; config: string }>): Readonly<{ slot: string; record: string }> =>
  ({ slot: `${verifierKey}|${recorded.config}`, record: `${recorded.position}|${recorded.detectedAt}` });
/** A head the witness held on its chain, with its verified HEAD receipt: the last good head (L) a supersede resumes from. */
type Held = Readonly<{ head: StatementHead; receipt: WitnessReceipt }>;
type Runtime = {
  config: RemoteWitnessConfig;
  client: RemoteWitness;
  /** Learned in this process from the witness (verified) or from our own accepted submissions. */
  known?: Known;
  epochs?: readonly OwnerKeyEpoch[];
  registered: boolean;
  /** The witness's equivocation count for this history, as last verified in this process. */
  equivocations?: number;
  /** The witness's supersede count for this history, as last verified in this process. */
  supersedes?: number;
  /** The newest head the witness was verified to hold that was a prefix of the local history (a candidate L for a supersede). */
  held?: Held;
  /** Why the last automatic supersede against this witness was not possible (named in the rollback alarm). */
  supersedeFailure?: string | undefined;
  /** Whether the witness advertises `recoverySigner` (GET /v1/witness), once asked in this process. */
  recoverySigner?: boolean | undefined;
  lastError?: EngineError | undefined;
  /** WITNESS_REJECTED: the witness refused to register the history. Sticky for this runtime (a changed config makes a new one). */
  rejected?: EngineError;
  /**
   * CHECKPOINT-OUTCOME-01 (Astra-Sec 071512Z): the witness refused, or answered invalidly, the head statement for `position`.
   * Sticky: guardWrite refuses consequential writes until a verified answer of this witness holds a head at or after it.
   */
  /**
   * A head refusal this process recorded: the error, the refused position, `at` (the wall-clock start of the round that
   * found it, kept only as the side file's detectedAt) and `round` (that round's number in this process: the ordering).
   */
  headRefused?: Readonly<{ error: EngineError; position: number; at: number; round: number }> | undefined;
  /**
   * Q2 (Astra 20261213T000307Z): a head refusal or split-view alarm this process found but could not write into the side file
   * (`record`, `alarm`: other processes may not have it), or a verified clear it could not write (`clear`: others may still
   * refuse). Cleared by the next write of that witness's record or clear; never replayed from memory.
   */
  sideFilePending?: SideFilePending | undefined;
  /** W2-4: this process's answer could not be stored in the side file: the entry there holds this witness at another address, which the signed binding does not let this process replace. */
  answerNotStored?: Readonly<{ reason: "ADDRESS_NOT_BOUND" | "PROGRAM_BEHIND"; storedUrl: string }> | undefined;
  /** QUORUM-REFUSAL-02: the number of the last round (in this process) in which this witness gave a verified answer. */
  verifiedRound?: number | undefined;
  /** QUORUM-REFUSAL-02: this witness's most recent attempt (a refresh, or a statement) failed: it is fresh for neither gate. */
  lastAttemptFailed?: boolean | undefined;
  /** The witness's last answer denied a registration the history holds its signed receipt for (cleared by an answer that knows the history). */
  denied?: EngineError | undefined;
};
/** What `acceptLoss` removed, to put back when the unbinding write fails. */
export type AcceptedLoss = Readonly<{ keys: readonly string[]; alarms: readonly (readonly [string, EngineError])[]; runtimes: readonly Runtime[] }>;
/** A witness's evidence that this copy lacks a head it holds: what an accepted loss records. */
export type LossWitness = Readonly<{ url: string; verifierKey: string; receipt: WitnessReceipt }>;
export type LossEvidence = Readonly<{ url: string; verifierKey: string; head: StatementHead; reason: "WITNESS_AHEAD" | "WITNESS_FORK" }>;

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const codeOf = (error: unknown): string => (error instanceof EngineError ? error.code : "WITNESS_UNAVAILABLE");
const errorView = (error: EngineError | undefined): Readonly<{ code: string; message: string }> | undefined =>
  error === undefined ? undefined : Object.freeze({ code: error.code, message: error.message });

const headAt = (state: ReplayState, position: number): StatementHead => Object.freeze({
  hash: state.eventHistoryHashes[position]!, position, canonicalTime: state.events[position]!.timestamp,
});
// 1.0.0-rc.3 (Astra-Sec task 4, finding 2): a witness head is a prefix only if its canonicalTime is the event's timestamp too.
const isPrefix = (head: Readonly<{ hash: string; position: number; canonicalTime?: number }>, state: ReplayState): boolean =>
  head.position <= state.head.position && state.eventHistoryHashes[head.position] === head.hash
  && (head.canonicalTime === undefined || state.events[head.position]?.timestamp === head.canonicalTime);
const sameHead = (a: Readonly<{ hash: string; position: number; canonicalTime?: number }> | null | undefined, b: Readonly<{ hash: string; position: number; canonicalTime?: number }> | null | undefined): boolean =>
  (a === null || a === undefined) ? (b === null || b === undefined)
    : (b !== null && b !== undefined && a.hash === b.hash && a.position === b.position && (a.canonicalTime === undefined || b.canonicalTime === undefined || a.canonicalTime === b.canonicalTime));
/**
 * The seal an entry already carries for exactly this answer (same head, same fetch time): kept when this process does not
 * seal it again (an asynchronous signer outside a submission round), so a reader never strips a writer's seal. A kept
 * seal is still checked by every reader against the witness it names (`cachedLatestIsSealed`).
 */
const keptSeal = (latest: CachedLatest | undefined, known: Readonly<{ head: StatementHead | null; at: number }>): Readonly<{ seal?: NonNullable<CachedLatest["seal"]> }> => {
  if (latest?.seal === undefined || latest.fetchedAt !== known.at) return {};
  const same = latest.head === null ? known.head === null : known.head !== null && sameHead(latest.head, known.head) && latest.head.canonicalTime === known.head.canonicalTime;
  return same ? { seal: latest.seal } : {};
};
const describeHead = (head: Readonly<{ position: number }> | null): string => (head === null ? "none" : `position ${head.position}`);

/**
 * The owner key rotations of a format-1 history in order (the only owner key events: a commitment-only rotation
 * included; epoch 0's commitment is part of the genesis, which every witness registers). The rotation at `r` opens the
 * epoch from `r + 1`; `rotationHead` is the head ending with it (the key-event route's `eventHead`).
 */
type LocalRotation = Readonly<{ r: number; event: CanonicalEvent; previousHead: Readonly<{ hash: ContentHash; position: U53 }>; rotationHead: Readonly<{ hash: ContentHash; position: U53 }> }>;
const localRotations = (state: ReplayState): readonly LocalRotation[] =>
  state.ownerKeyEpochs.slice(1).map((epoch) => {
    const r = epoch.fromPosition - 1;
    return Object.freeze({
      r, event: state.events[r]!, previousHead: Object.freeze({ hash: state.eventHistoryHashes[r - 1]!, position: r - 1 }),
      rotationHead: Object.freeze({ hash: state.eventHistoryHashes[r]!, position: r }),
    });
  });

/** Whether a witness with `epochs` has recorded the rotation at `r` (it knows the epoch from `r + 1`). */
const recordedBy = (epochs: readonly OwnerKeyEpoch[], rotation: LocalRotation): boolean => epochs.some((epoch) => epoch.fromPosition === rotation.r + 1);
/** The local epoch whose keys are in force at `position`. */
const epochAt = (state: ReplayState, position: number): OwnerKeyEpoch | undefined => {
  let found: OwnerKeyEpoch | undefined;
  for (const epoch of state.ownerKeyEpochs) if (epoch.fromPosition <= position) found = epoch;
  return found;
};

// ---------------------------------------------------------------- bindings recorded in the history

/** A witness as a binding names it; a BIND may carry the witness's signed REGISTERED receipt for this history. */
export type BindingWitness = StoredWitnessConfig & Readonly<{ registration?: WitnessReceipt }>;
/**
 * The policy minimum a binding records, signed by the owner with it (docs/reference/witness-policy.md §5.3): the newest binding event's
 * is in force. `quorum` applies to the bound witnesses (a check needs `bound - quorum + 1` of them); no side file, caller
 * option or out-of-band policy can lower it or make a bound witness optional.
 */
export type { BoundPolicy };

/** A binding's policy record, or `undefined` when it is not a valid one. */
const boundPolicyFrom = (value: unknown): BoundPolicy | undefined => {
  if (!isRecord(value)) return undefined;
  const { quorum, requireOnOpen, maxUnwitnessedEvents } = value;
  if (typeof quorum !== "number" || !Number.isSafeInteger(quorum) || quorum < 1 || quorum > MAX_REMOTE_WITNESSES) return undefined;
  if (typeof requireOnOpen !== "boolean") return undefined;
  if (typeof maxUnwitnessedEvents !== "number" || !Number.isSafeInteger(maxUnwitnessedEvents) || maxUnwitnessedEvents < 1) return undefined;
  return Object.freeze({ quorum, requireOnOpen, maxUnwitnessedEvents });
};

/** The policy minimum a binding records for a resolved policy: its quorum capped at the bound witnesses, its requireOnOpen and maxUnwitnessedEvents. */
export function bindingPolicyOf(policy: Readonly<{ quorum?: number; requireOnOpen?: boolean; maxUnwitnessedEvents?: number }> | undefined, boundCount: number): BoundPolicy {
  return Object.freeze({
    quorum: Math.max(1, Math.min(policy?.quorum ?? 1, Math.max(1, boundCount))),
    requireOnOpen: policy?.requireOnOpen === true,
    maxUnwitnessedEvents: policy?.maxUnwitnessedEvents ?? DEFAULT_MAX_UNWITNESSED_EVENTS,
  });
}
/** An UNBIND that accepts that the witnesses hold heads no surviving copy contains (docs/reference/witness-operations.md §6.2). */
export type AcceptedLossRecord = Readonly<{ reason: string; heads: readonly Readonly<{ verifierKey: string; head: StatementHead }>[] }>;

/**
 * The owner-signed control event that binds (`WITNESSES_BOUND`) or unbinds (`WITNESSES_UNBOUND`) remote witnesses,
 * unsigned. BIND: `{ witnesses: [{ url, verifierKey, name?, allowInsecureHttp?, registration? }], policy }`; UNBIND:
 * `{ verifierKeys, policy, acceptedLoss? }`. `policy` (`BoundPolicy`) is the owner-signed policy minimum in force after
 * the event. `registration` (BIND) is the witness's own signed receipt of the REGISTERED leaf of this history, so a later
 * "not registered" answer from it contradicts its signature; `acceptedLoss` (UNBIND) records the owner's reason and the
 * heads the removed witnesses hold that this copy lacks. Replay validates every field (a closed schema, the receipt
 * against the witness key and this genesis, the loss heads against the history, the quorum against the bound
 * witnesses), so a binding cannot be forged, edited or removed by editing files, and nothing else (an anchor receipt
 * in particular) can bind or unbind a witness.
 */
export function witnessBindingEvent(input: Readonly<{
  action: WitnessBindingAction; witnesses: readonly BindingWitness[]; policy: BoundPolicy; acceptedLoss?: AcceptedLossRecord;
}>): Readonly<{ type: EventType; data: Readonly<Record<string, unknown>> }> {
  const policy = boundPolicyFrom(input.policy);
  if (policy === undefined) throw new EngineError("INVALID_INPUT", "a binding policy is { quorum: 1..16, requireOnOpen: boolean, maxUnwitnessedEvents: >= 1 }");
  const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
  const signedPolicy = Object.freeze({ quorum: policy.quorum, requireOnOpen: policy.requireOnOpen, maxUnwitnessedEvents: policy.maxUnwitnessedEvents });
  if (input.action === "BIND") {
    if (input.acceptedLoss !== undefined) throw new EngineError("INVALID_INPUT", "only an unbinding records an accepted loss");
    return Object.freeze({
      type: "WITNESSES_BOUND" as const,
      data: Object.freeze({
        witnesses: Object.freeze(input.witnesses.map((w) => Object.freeze({
          url: w.url, verifierKey: w.verifierKey, ...(w.name === undefined ? {} : { name: w.name }), ...(w.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
          ...(w.registration === undefined ? {} : { registration: copy(w.registration) }),
        }))),
        policy: signedPolicy,
      }),
    });
  }
  return Object.freeze({
    type: "WITNESSES_UNBOUND" as const,
    data: Object.freeze({
      verifierKeys: Object.freeze(input.witnesses.map((w) => w.verifierKey)), policy: signedPolicy,
      ...(input.acceptedLoss === undefined ? {} : {
        acceptedLoss: Object.freeze({
          reason: input.acceptedLoss.reason,
          heads: Object.freeze(input.acceptedLoss.heads.map((h) => Object.freeze({ verifierKey: h.verifierKey, head: Object.freeze({ hash: h.head.hash, position: h.head.position, canonicalTime: h.head.canonicalTime }) }))),
        }),
      }),
    }),
  });
}

/** The owner-signed policy minimum in force: the policy of the newest binding event (`undefined`: the history binds none yet). */
export function boundPolicyOf(state: ReplayState): BoundPolicy | undefined {
  return state.boundPolicy;
}

/** The witnesses the history binds, in binding order (replay applies every WITNESSES_BOUND / WITNESSES_UNBOUND in turn). */
export function boundWitnessesOf(state: ReplayState): readonly StoredWitnessConfig[] {
  return Object.freeze(state.boundWitnesses.map((b) => Object.freeze({
    url: b.url, verifierKey: b.verifierKey, ...(b.name === undefined ? {} : { name: b.name }), ...(b.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
  })));
}

/**
 * The REGISTERED receipt the history holds for a witness it binds: the one in the binding in force for `verifierKey`
 * (replay verified it with that key against exactly this history's genesis). `undefined` when the witness is not
 * bound, or was bound without one (added while unreachable).
 */
export function boundRegistrationOf(state: ReplayState, verifierKey: string): Readonly<{ receipt: WitnessReceipt; index: number }> | undefined {
  if (!isTrellis(state.format)) return undefined;
  return state.boundWitnesses.find((b) => b.verifierKey === verifierKey)?.registration;
}

// ---------------------------------------------------------------- statements for a replayed history

/**
 * Signs the head statement for the current head of `state` with `previous`
 * (docs/WITNESS.md §2, §9.1), enforcing rule W2 first: `previous` is null or a
 * prefix of the history (`eventHistoryHashes[previous.position] === previous.hash`),
 * and the signer's key is an owner key in force at the head's position.
 * Throws INVALID_INPUT / KEY_UNAVAILABLE otherwise.
 */
export async function signStatement(signer: Signer, state: ReplayState, previous: Readonly<{ hash: ContentHash; position: U53 }> | null): Promise<SignedHeadStatement> {
  if (!isTrellis(state.format)) throw new EngineError("INVALID_INPUT", "head statements need a format-1 history");
  if (previous !== null && !isPrefix(previous, state)) throw new EngineError("INVALID_INPUT", `previous (position ${previous.position}) is not a prefix of this history: rule W2 forbids signing`);
  if (!ownerKeyInForce(state, state.head.position, signer)) throw new EngineError("KEY_UNAVAILABLE", `the owner signer's key is not in force at position ${state.head.position}`); // MR-493: no unrecorded key id
  return signHeadStatement(signer, Object.freeze({
    version: HEAD_STATEMENT_VERSION, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain as never, head: headAt(state, state.head.position),
    previous: previous === null ? null : Object.freeze({ hash: previous.hash, position: previous.position }),
  }));
}

/** True iff `signed` is a statement for this history, its head is a prefix of it, and it is signed by an owner key in force at the head's position. */
export function verifySignedStatement(signed: unknown, state: ReplayState): boolean {
  if (!isTrellis(state.format) || !verifySignedHeadStatement(signed, (position) => ownerKeysAt(state, position)).ok) return false;
  const statement = (signed as SignedHeadStatement).statement;
  return statement.historyId === state.eventHistoryHashes[0] && isPrefix(statement.head, state) && state.events[statement.head.position]?.timestamp === statement.head.canonicalTime;
}

// ---------------------------------------------------------------- errors

const rollback = (path: string, reason: "WITNESS_AHEAD" | "WITNESS_FORK" | "FILE_CHANGED_UNDER_WRITER", message: string, detail: Record<string, unknown>): EngineError =>
  new EngineError("ROLLBACK_DETECTED", `history ${path}: ${message}`, { reason, ...detail });

const unavailable = (message: string, detail: Record<string, unknown> = {}): EngineError => new EngineError("WITNESS_UNAVAILABLE", message, detail);
/** A witness's answer to a head statement that makes it a sticky head refusal: a refusal (not of the registration) or an invalid answer. */
const isHeadRefusal = (error: unknown): boolean => error instanceof EngineError &&
  ((error.code === "WITNESS_REJECTED" && (error.detail as { reason?: unknown } | undefined)?.reason !== "REGISTRATION_REFUSED") || error.code === "WITNESS_INVALID_RESPONSE");

// ---------------------------------------------------------------- the session

/**
 * What this process learned from the witnesses, per history (side file path +
 * history id) and witness (verifier key): shared by every store instance of the
 * process, so a handle opened later (a per-call execution handle, a second
 * owner handle) starts from verified knowledge. Memory is trusted; the side
 * file is not.
 */
const PROCESS_VIEWS = new Map<string, Map<string, Known>>();
/**
 * The histories (keys of PROCESS_VIEWS) for which this process found a rollback or a split view: a handle opened later asks
 * again. With each, per witness, the verified head this file lacked, until a verified answer that fits the file replaces it.
 */
const PROCESS_ALARMS = new Map<string, Map<string, StatementHead>>();
/** Per side file, how often a handle of this process was refused for what it remembers: the others then look at the file themselves (`guardRead`). */
const SIDE_FILE_FINDINGS = new Map<string, number>();
/** MR-212: the start of a round on both clocks; an answer counts as given "since" it only when both clocks agree. */
type AnsweredSince = Readonly<{ wall: number; mono: number }>;
const answeredSince = (known: Known, since: AnsweredSince): boolean => known.at >= since.wall && known.mono >= since.mono;
/** The start of a round, read now on both clocks. */
const answeredSinceNow = (): AnsweredSince => Object.freeze({ wall: wallNow(), mono: monoNow() });
/** The key of the FILE_CHANGED_UNDER_WRITER alarm among the per-witness alarms (never a verifier key). */
const FILE_ALARM = "\u0000file";
/** Forgets what this process learned from the witnesses (tests that simulate a fresh process; not exported from the package root). */
export function resetWitnessViews(): void {
  PROCESS_VIEWS.clear();
  PROCESS_ALARMS.clear();
}

export type SessionOptions = Readonly<{ explicit?: WitnessPolicy | false }>;
const INSPECT_READ_SCOPE = Symbol('private-inspect-read-scope');

/** Promise.all that waits for every promise to settle before it rejects with the first rejection (in input order). */
async function allOrFirstError<T>(promises: readonly Promise<T>[]): Promise<T[]> {
  const settled = await Promise.allSettled(promises);
  const failed = settled.find((s): s is PromiseRejectedResult => s.status === "rejected");
  if (failed !== undefined) throw failed.reason;
  return settled.map((s) => (s as PromiseFulfilledResult<T>).value);
}

/** A rotation signed under the writer lock, waiting to be queued in the side file (persistStagedRotations). */
type StagedRotation = Readonly<{ eventId: string; position: U53; historyId: ContentHash; rotationHead: Readonly<{ hash: ContentHash; position: number }>; statementItem: PendingStatement; rotationItem: PendingRotation }>;
/** A recovery failure's rotation: the recovered rotation's event and position (Astra 20261213T043836Z decision 2). */
const recoveredRotations = new WeakMap<object, Readonly<{ eventId: string; position: U53 }>>();
export const recoveredRotationOf = (error: unknown): Readonly<{ eventId: string; position: U53 }> | undefined =>
  error !== null && typeof error === "object" ? recoveredRotations.get(error) : undefined;

/** A side-file entry as a caller saw it (its origin and the entry), for the accepted-loss forget. */
export type ObservedSideEntry = Readonly<{ origin: string; entry: SideWitness }>;
/** Canonical JSON (sorted keys), so evidence read at different times compares by value. */
const canonicalJson = (value: unknown): string => JSON.stringify(value, (_key, v: unknown) => v !== null && typeof v === "object" && !Array.isArray(v)
  ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))) : v);
/** The same witness and the same evidence: its alarms, head refusal and registration rejection (not its cached answers). */
const sameEvidence = (a: SideWitness, b: SideWitness): boolean =>
  canonicalJson([a.url, a.verifierKey, a.splitView ?? null, a.headRefused ?? null, a.rejected ?? null]) === canonicalJson([b.url, b.verifierKey, b.splitView ?? null, b.headRefused ?? null, b.rejected ?? null]);

export class WitnessSession {
  readonly #host: WitnessHost;
  readonly #statePath: string;
  readonly #explicit: ResolvedWitnessPolicy | undefined;
  readonly #disabled: boolean;
  /** The out-of-band minimum (`IRONTRELLIS_WITNESS_POLICY`), read once at open. */
  readonly #minimum: MinimumWitnessPolicy | undefined;
  #policy: ResolvedWitnessPolicy | undefined;
  /** The policy without the out-of-band minimum: what `addWitness` / `removeWitness` edit in the side file. */
  #editable: ResolvedWitnessPolicy | undefined;
  #statusPolicy: WitnessStatusReport["policy"] | undefined;
  #runtimes: Runtime[] = [];
  #doc: WitnessStateDoc | undefined;
  /** MR-460: the profile verdict recorded with the side-file read that gave the current policy (undefined: none recorded). */
  #loadReading: Readonly<{ why: string | undefined }> | undefined;
  /** MR-460: the registration tokens, by verifier key, that the side-file read behind the current policy gave. */
  #loadSideTokens: ReadonlyMap<string, string> = new Map();
  #selectedReadDoc: WitnessStateDoc | undefined;
  readonly #inspectReadScope: boolean;
  #inspectReadSource: InspectWitnessReadSource | undefined;
  #inspectReadForeign = false;
  /**
   * Sticky, per witness (verifier key), in the order found: a verified witness showed a rollback, a fork or a split view
   * in this process. The first one is what reads and writes throw; `acceptLoss` removes only the accepted witnesses' entries.
   */
  readonly #alarms = new Map<string, EngineError>();
  /** Witnesses whose loss this handle accepted (`acceptLoss`): left out of the policy for its lifetime. */
  readonly #excluded = new Set<string>();
  /** `requireOnOpen` and not confirmed yet. */
  #pendingOpen: EngineError | undefined;
  #openChecked = false;
  /** A network view before the first owner write of this process was attempted. */
  #writeChecked = false;
  /**
   * The trusted sets a check needs answers from, each on its own (docs/reference/witness-policy.md §5.3): every witness of the policy
   * (`n - quorum + 1`), the bound witnesses (with the bound quorum) and the out-of-band minimum's witnesses (with its quorum).
   */
  #groups: readonly Readonly<{ name: "policy" | "bound" | "minimum"; keys: ReadonlySet<string>; quorum: number }>[] = [];
  /**
   * QUORUM-REFUSAL-02 (Astra-Sec 20261109T124149Z): round identity, never wall-clock equality. `#roundNo` numbers every
   * witness round of this process (a check, a submission round) in `#roundNo`; `#observed` maps each head refusal record of the side file
   * to the round in which this process first saw it, so only answers verified in or after that round count against it.
   */
  #roundNo = 0;
  /** One current observation per witness/config: the record (position|detectedAt) and the round it was first seen in. */
  readonly #observed = new Map<string, Readonly<{ record: string; round: number }>>();
  #boundPolicy: BoundPolicy | undefined;
  /** Identity of the signed binding last used to configure this handle. */
  #bindingRef: string | undefined;
  #loadedBinding = false;
  /** A changed signed binding requires answers fetched after the change. */
  #freshBindingRef: string | undefined;
  /** The head this handle last appended, or verified under the writer lock: every later locked read must still contain it (docs/WITNESS.md §2). */
  #trusted: Readonly<{ hash: ContentHash; position: number }> | undefined;
  /** One locked section of this session at a time. */
  #lockChain: Promise<void> = Promise.resolve();
  /** Locked sections queued or running (each may hold the store's writer lock across an asynchronous signature). */
  #sections = 0;
  /** Old-key signers held from a rotation in this process (docs/WITNESS.md §7), newest last. */
  #retained: Signer[] = [];
  #sealing: Promise<void> = Promise.resolve();
  #round: Promise<void> = Promise.resolve();
  #timer: ReturnType<typeof setTimeout> | undefined;
  #working = false;
  #dirty = false;
  #failures = 0;
  #lastError: EngineError | undefined;
  /** f24: a refused publication of the pending rotation, found while a witness answered (rethrown after the round). */
  #publicationBlocked: EngineError | undefined;
  /**
   * The one append the closed `requireOnOpen` gate lets through: the prepared rotation `check()` counted enough answers for
   * (#completeCounted). Taken by its own append (allowingPending) and by nothing else; `#completing` is true only inside it.
   */
  #countedRotation: PendingRotationRecord | undefined;
  #completing = false;
  /**
   * A recovered rotation's old-key statement that could not be queued (Astra 20261213T043836Z decision 2): the call whose round
   * recovered the rotation reports it (check, resolvePending, lossEvidence, a submission), never a later one. Each failure is
   * tied to the recovered rotation (recoveredRotationOf).
   */
  #recoveryFailures: EngineError[] = [];
  /** The first recovery failure, if any; all are taken (none is left for a later caller). */
  #takeRecoveryFailure(): EngineError | undefined { const all = this.#recoveryFailures.splice(0); return all[0]; }
  /** Rotations recordRotation signed under the writer lock, queued in the side file once it is released (persistStagedRotations). */
  #stagedRotations: StagedRotation[] = [];
  /** Q3: the policy of a newly created history that could not be written into the side file (the history exists). */
  #creationPolicyFailure: unknown;
  #fetch: WitnessFetch | undefined;
  #closed = false;
  /** `<history>.rotation.pending.json` (docs/reference/witness-operations.md §7.1). */
  readonly #pendingPath: string;
  /** Appends of the prepared rotation itself are in progress (its commit or its recovery): the ROTATION_PENDING guard lets them through. */
  #pendingAllowed = 0;
  /** Bound witnesses that accepted the prepared rotation in `deliverPreparedRotation`, learned once it is in the file. */
  #delivered: { runtime: Runtime; epochs: readonly OwnerKeyEpoch[]; latest: RemoteWitnessedHead }[] = [];
  /** Settles when this process's two-phase rotation has appended (or abandoned) its prepared rotation. */
  #preparing: Promise<void> | undefined;
  /** The last repeated delivery of a prepared rotation that got no decision (`#settlePending`). */
  #undecided: Readonly<{ eventId: string; at: number; witnesses: readonly UndecidedWitness[] }> | undefined;
  /** The part of a refusal, or of the status, that names them. */
  #undecidedOf(record: PendingRotationRecord): Readonly<{ undecided?: readonly UndecidedWitness[] }> {
    return this.#undecided?.eventId === record.event.id ? { undecided: this.#undecided.witnesses } : {};
  }
  /** What a refusal for an outstanding rotation adds: see `#undecidedOf`; and whether this history takes owner writes at all without the witnesses' answer. */
  undecidedAbout(record: PendingRotationRecord): Readonly<{ undecided?: readonly UndecidedWitness[]; requireOnOpen?: true }> {
    return { ...this.#undecidedOf(record), ...(this.#policy?.requireOnOpen === true ? { requireOnOpen: true as const } : {}) };
  }

  constructor(host: WitnessHost, options: SessionOptions, inspectReadScope?: typeof INSPECT_READ_SCOPE) {
    this.#inspectReadScope = inspectReadScope === INSPECT_READ_SCOPE;
    this.#host = host;
    this.#statePath = witnessStatePathFor(host.path);
    this.#pendingPath = pendingRotationPathFor(host.path);
    this.#disabled = options.explicit === false;
    let explicit: ResolvedWitnessPolicy | undefined;
    if (options.explicit !== undefined && options.explicit !== false) explicit = normalizeWitnessPolicy(options.explicit);
    this.#explicit = explicit;
    this.#fetch = explicit?.fetch;
    // `witness: false` is the caller's own choice (inspection); every other open takes the operator's minimum.
    const minimumPort = ownSeam(host, "readMinimumPolicy");
    this.#minimum = this.#disabled ? undefined : minimumPort === undefined ? minimumWitnessPolicy() : minimumPort();
    try {
      this.#load();
      if (this.#inspectReadScope) this.#selectInspectReadWitnesses();
    } catch (error) { this.#releaseInspectReadSource(); throw error; }
    this.#loadedBinding = true;
    // Astra-Sec 20261109T135819Z point 2: the observation count is a test diagnostic, handed only to the live `#test-seams`
    // (inert when published: nothing is registered and no reader exists).
    ownSeam(WITNESS_OBSERVED, "register")?.(this, () => this.#observed.size, () => this.#workerTickForTests());
  }

  /** The first alarm of this handle (what every read and write throws). */
  get #alarm(): EngineError | undefined {
    for (const alarm of this.#alarms.values()) return alarm;
    return undefined;
  }
  /** Records `error` as `runtime`'s alarm (the first one per witness stays) and returns the handle's first alarm. */
  #raise(runtime: Runtime, error: EngineError): EngineError {
    if (!this.#alarms.has(runtime.config.verifierKey)) this.#alarms.set(runtime.config.verifierKey, error);
    this.#alarmProcess();
    return this.#alarm!;
  }
  #alarmProcess(id = this.#historyId()): Map<string, StatementHead> | undefined {
    if (id === undefined) return undefined;
    const key = `${this.#statePath}\n${id}`;
    let heads = PROCESS_ALARMS.get(key);
    if (heads === undefined) { heads = new Map(); PROCESS_ALARMS.set(key, heads); }
    return heads;
  }
  /** The verified head `runtime`'s witness holds and `state` lacks, for every handle of this process (#processLacks). */
  #shareLacked(runtime: Runtime, head: StatementHead, state: ReplayState): void {
    this.#alarmProcess(state.eventHistoryHashes[0])?.set(runtime.config.verifierKey, head);
  }
  /** The state the side file was read for last (`guardRead`): the store extends it in place, and replaces it when it reads the file from the start. */
  #judged: ReplayState | undefined;
  #judgedAt = 0;
  get #findings(): number { return SIDE_FILE_FINDINGS.get(this.#statePath) ?? 0; }
  #noteFinding(): void { SIDE_FILE_FINDINGS.set(this.#statePath, this.#findings + 1); }
  /** A rollback that a verification reports: it raises no alarm (`remoteFindings`). */
  #rollbackReported = false;
  /**
   * Whether this handle found that a witness holds something else than this file (a rollback, a split view). Then no answer is
   * sealed, whichever witness gave it, so that a program opened later asks again.
   * A denied registration is not such a finding, and stays as it was: it says nothing about whether the
   * file is old. It refuses the check whatever the quorum, but the other witness's fresh answer is sealed: in effect one
   * refusal per `cacheMs`, then the next openings pass (known issue 157). `witness remove` of the denying witness needs that seal.
   */
  #alarmed(): boolean {
    if (this.#alarm !== undefined || this.#rollbackReported) return true;
    const state = this.#state();
    return state !== undefined && this.#runtimes.some((runtime) => this.#processLacks(runtime, state) !== undefined);
  }
  /** An alarm first raised before its side-file record failed, and since replaced by the same alarm with that said. */
  #alarmAliases = new Set<EngineError>();
  #isAlarm(error: unknown): boolean {
    return error instanceof EngineError && ([...this.#alarms.values()].includes(error) || this.#alarmAliases.has(error));
  }

  // ---- policy and knowledge

  /** Only the private three-method factory can select; general reload/network sessions stay full.
   * Every matching verifier-key entry is retained, including duplicate origins/refusals.
   * Selection follows complete policy/minimum/binding/runtime construction and full side-file validation.
   */
  #selectInspectReadWitnesses(): void {
    const doc = this.#doc;
    if (doc === undefined) return;
    const keys = new Set<string>(), origins = new Set<string>();
    for (const runtime of this.#runtimes) {
      keys.add(runtime.config.verifierKey);
      const origin = runtime.client.origin;
      if (origin !== undefined) origins.add(origin);
    }
    if (this.#inspectReadSource !== undefined) {
      try {
        this.#doc = this.#selectedReadDoc = this.#inspectReadForeign ? doc :
          consumeInspectWitnessReadSource(this.#inspectReadSource, keys, origins);
      } finally { this.#releaseInspectReadSource(); }
      return;
    }
    const entries = inspectWitnessReadEntries(doc);
    if (entries === undefined) return;
    const witnesses: Record<string, SideWitness> = {};
    for (const [origin, entry] of entries) if (keys.has(entry.verifierKey) || origins.has(origin)) {
      Object.defineProperty(witnesses, origin, { value: entry, writable: true, enumerable: true, configurable: true });
    }
    this.#doc = this.#selectedReadDoc = Object.freeze({ ...doc, witnesses: Object.freeze(witnesses) });
  }

  #releaseInspectReadSource(): void {
    const source = this.#inspectReadSource;
    this.#inspectReadSource = undefined;
    if (source !== undefined) releaseInspectWitnessReadSource(source);
  }

  #readEntries(doc: WitnessStateDoc | undefined): IterableIterator<readonly [string, SideWitness]> | undefined {
    if (doc !== undefined && doc === this.#selectedReadDoc) {
      const witnesses = doc.witnesses;
      return (function* () { for (const origin in witnesses) if (Object.hasOwn(witnesses, origin)) yield [origin, witnesses[origin]!] as const; })();
    }
    return inspectWitnessReadEntries(doc);
  }

  /**
   * (Re)reads the side file and the history's bindings, merges the
   * out-of-band minimum, and keeps what this process learned for witnesses
   * that stay (a witness whose config changed, e.g. a new token, starts afresh).
   */
  #load(): void {
    const previousRef = this.#bindingRef;
    const off = (): void => { this.#policy = undefined; this.#editable = undefined; this.#runtimes = []; this.#groups = []; this.#boundPolicy = undefined; this.#observed.clear(); };
    if (this.#disabled) { off(); return; }
    let state: ReplayState | undefined;
    try { state = this.#host.state(); } catch { state = undefined; }
    const position = (state as (ReplayState & { readonly boundPolicyPosition?: number }) | undefined)?.boundPolicyPosition;
    this.#bindingRef = position === undefined ? undefined : `${position}:${state!.eventHistoryHashes[position]}`;
    if (state !== undefined && !isTrellis(state.format)) { off(); this.#noteBindingChange(previousRef); return; }
    // A malformed side file fails the open (it may hide evidence); an absent one is empty.
    const sourcePort = this.#inspectReadScope ? ownSeam(this.#host, 'readInspectWitnessSource') : undefined;
    let doc: WitnessStateDoc;
    if (sourcePort === undefined) doc = this.#readWitnessState();
    else {
      this.#loadReading = undefined;
      this.#inspectReadSource = sourcePort();
      doc = inspectWitnessReadSourceHeader(this.#inspectReadSource);
    }
    // MR-460 (MR-458 (a)): how the read that gives this policy (and its tokens) was made: the profile verdict on its handle.
    if (sourcePort === undefined) this.#loadReading = witnessStateReading(doc);
    this.#loadSideTokens = new Map((this.#explicit === undefined ? doc.policy?.witnesses ?? [] : []).filter((w) => w.token !== undefined).map((w) => [w.verifierKey, w.token!] as const));
    const historyId = state?.eventHistoryHashes[0];
    this.#inspectReadForeign = historyId !== undefined && doc.historyId !== undefined && doc.historyId !== historyId;
    // A side file of another history seen here (a leftover at this path) may be taken over by this history's writes; one that
    // appears later is never replaced (#guarded).
    if (historyId !== undefined && doc.historyId !== undefined && doc.historyId !== historyId) this.#replaceableHistoryIds.add(doc.historyId);
    this.#doc = this.#inspectReadForeign
      ? Object.freeze({ ...doc, witnesses: Object.freeze({}), pending: Object.freeze([]) }) : doc;
    const base = this.#explicit ?? (doc.policy === undefined ? undefined : normalizeWitnessPolicy(doc.policy));
    const fromCaller = this.#explicit !== undefined;
    const keep = (w: Readonly<{ verifierKey: string }>): boolean => !this.#excluded.has(w.verifierKey);
    const minimum = this.#minimum;
    const boundPolicy = state === undefined ? undefined : boundPolicyOf(state);
    const { pinned, witnesses, editable } = this.#policyParts(base, fromCaller, minimum, keep, state, true);
    const transport = this.#fetch === undefined ? {} : { fetch: this.#fetch };
    // The minimum adds its witnesses (its spelling of one the policy already has wins, except a bound one: pinned) and only raises requirements.
    const merged: RemoteWitnessConfig[] = [...witnesses];
    for (const m of minimum?.witnesses ?? []) {
      const at = merged.findIndex((w) => w.verifierKey === m.verifierKey);
      if (at < 0) merged.push(m);
      else if (!pinned.has(m.verifierKey)) merged[at] = m;
    }
    this.#editable = editable;
    this.#boundPolicy = boundPolicy;
    if (merged.length === 0) { this.#policy = undefined; this.#statusPolicy = undefined; this.#runtimes = []; this.#groups = []; this.#observed.clear(); this.#noteBindingChange(previousRef); return; }
    const lowest = (...values: (number | undefined)[]): number | undefined => {
      const given = values.filter((value): value is number => value !== undefined);
      return given.length === 0 ? undefined : Math.min(...given);
    };
    // The strictest of the binding, the out-of-band minimum, the side file and the caller's options. (A larger quorum is
    // stricter about what counts as witnessed; which answers a check needs is decided per trusted set, `#groups`.)
    const policy = normalizeWitnessPolicy({
      witnesses: merged, quorum: Math.min(Math.max(editable?.quorum ?? 1, minimum?.quorum ?? 1, boundPolicy?.quorum ?? 1), merged.length),
      mode: editable?.mode === "sync" || minimum?.mode === "sync" ? "sync" : "async",
      maxUnwitnessedEvents: lowest(editable?.maxUnwitnessedEvents, minimum?.maxUnwitnessedEvents, boundPolicy?.maxUnwitnessedEvents),
      requireOnOpen: editable?.requireOnOpen === true || minimum?.requireOnOpen === true || boundPolicy?.requireOnOpen === true,
      cacheMs: lowest(editable?.cacheMs, minimum?.cacheMs), ...transport,
    });
    this.#policy = policy;
    const stored = storedPolicyOf(policy);
    this.#statusPolicy = Object.freeze({
      ...stored, witnesses: Object.freeze(stored.witnesses.map(({ token: _token, ...fields }) => Object.freeze(fields))),
    });
    const groups: { name: "policy" | "bound" | "minimum"; keys: ReadonlySet<string>; quorum: number }[] = [
      { name: "policy", keys: new Set(merged.map((w) => w.verifierKey)), quorum: policy.quorum },
    ];
    if (pinned.size > 0) groups.push({ name: "bound", keys: new Set(pinned.keys()), quorum: Math.min(boundPolicy?.quorum ?? 1, pinned.size) });
    const operatorKeys = new Set((minimum?.witnesses ?? []).map((w) => w.verifierKey).filter((key) => merged.some((w) => w.verifierKey === key)));
    if (operatorKeys.size > 0) groups.push({ name: "minimum", keys: operatorKeys, quorum: Math.min(minimum?.quorum ?? 1, operatorKeys.size) });
    this.#groups = Object.freeze(groups.map((group) => Object.freeze(group)));
    const previous = this.#runtimes;
    this.#runtimes = policy.witnesses.map((config) => {
      const kept = previous.find((runtime) => runtime.config.verifierKey === config.verifierKey && runtime.config.url === config.url && runtime.config.token === config.token &&
        runtime.config.allowInsecureHttp === config.allowInsecureHttp);
      if (kept !== undefined) return kept;
      const seen = historyId === undefined ? undefined : PROCESS_VIEWS.get(`${this.#statePath}\n${historyId}`)?.get(config.verifierKey);
      return {
        config, client: remoteWitness(config, { tracker: this.#tracker(config), ...(policy.fetch === undefined ? {} : { fetch: policy.fetch }) }), registered: false,
        // W2-4: as an ANSWER (freshness, coverage) what the process learned counts for the same address only: a witness at a
        // new address answers for itself. (As evidence that the file is too old it stays in the process's record, by key.)
        ...(seen === undefined || seen.url !== config.url ? {} : { known: { ...seen } }),
      };
    });
    this.#pruneObserved();
    this.#noteBindingChange(previousRef);
  }

  /**
   * The editable policy and the pinned bound witnesses, from a base policy (#load: the caller's options or the side file;
   * updatePolicy: the side file as locked, never the caller's options or the operator's minimum).
   * A bound witness is pinned (docs/reference/witness-policy.md §5.3): url, verifier key and allowInsecureHttp from the binding ONLY. The side
   * file may add a registration token (and a display name); the caller's own options also a timeout and a transport; the
   * operator's out-of-band minimum a token and a timeout. A binding no config can be made from is skipped (owner code never writes one).
   */
  #policyParts(base: ResolvedWitnessPolicy | undefined, fromCaller: boolean, minimum: MinimumWitnessPolicy | undefined, keep: (w: Readonly<{ verifierKey: string }>) => boolean,
    state: ReplayState | undefined, withTransport: boolean): Readonly<{ pinned: Map<string, RemoteWitnessConfig>; witnesses: RemoteWitnessConfig[]; editable: ResolvedWitnessPolicy | undefined }> {
    const pinned = new Map<string, RemoteWitnessConfig>();
    for (const b of state === undefined ? [] : boundWitnessesOf(state)) {
      if (!keep(b)) continue;
      const given = base?.witnesses.find((w) => w.verifierKey === b.verifierKey), operator = minimum?.witnesses.find((w) => w.verifierKey === b.verifierKey);
      const token = operator?.token ?? given?.token, name = b.name ?? given?.name, timeoutMs = operator?.timeoutMs ?? (fromCaller ? given?.timeoutMs : undefined);
      try {
        pinned.set(b.verifierKey, normalizeWitnessConfig({
          url: b.url, verifierKey: b.verifierKey, ...(b.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}), ...(name === undefined ? {} : { name }),
          ...(token === undefined ? {} : { token }), ...(timeoutMs === undefined ? {} : { timeoutMs }), ...(fromCaller && given?.fetch !== undefined ? { fetch: given.fetch } : {}),
        }));
      } catch { /* not a usable witness config */ }
    }
    const witnesses: RemoteWitnessConfig[] = [];
    for (const w of base?.witnesses ?? []) if (keep(w)) witnesses.push(pinned.get(w.verifierKey) ?? w);
    for (const [key, config] of pinned) if (!witnesses.some((w) => w.verifierKey === key)) witnesses.push(config);
    const transport = !withTransport || this.#fetch === undefined ? {} : { fetch: this.#fetch };
    const editable = witnesses.length === 0 ? undefined : normalizeWitnessPolicy({
      witnesses, quorum: Math.min(base?.quorum ?? 1, witnesses.length), mode: base?.mode ?? "async", maxUnwitnessedEvents: base?.maxUnwitnessedEvents,
      requireOnOpen: base?.requireOnOpen ?? false, cacheMs: base?.cacheMs, ...transport,
    });
    return { pinned, witnesses, editable };
  }

  #noteBindingChange(previousRef: string | undefined): void {
    if (!this.#loadedBinding || this.#tolerant || previousRef === this.#bindingRef) return;
    this.#openChecked = false;
    this.#freshBindingRef = this.active && this.#boundPolicy !== undefined ? this.#bindingRef : undefined;
    this.#pendingOpen = this.#freshBindingRef !== undefined ? unavailable(
      `history ${this.#host.path} has a new signed witness requirement: await checkWitnesses() before reading`,
      { reason: "NOT_CHECKED", statePath: this.#statePath }) : undefined;
  }

  /** Checkpoints persisted per origin in the side file (best effort; the client keeps the largest in memory too). */
  #tracker(config: RemoteWitnessConfig): CheckpointTracker {
    return Object.freeze({
      // MR-481: read strictly (#readDocStrict): a side file that cannot be read refuses WITNESS_UNREADABLE (witness-client.ts
      // #observe passes it on), never "no stored checkpoint": the checkpoint an earlier process saw is never silently dropped.
      get: (origin: string) => this.#readDocStrict()?.witnesses[origin]?.checkpoint,
      set: (origin: string, checkpoint: { size: number; rootB64: string; note: string }) => {
        this.#update((doc) => ({ ...doc, witnesses: { ...doc.witnesses, [origin]: { ...(doc.witnesses[origin] ?? { url: config.url, verifierKey: config.verifierKey, registered: false }), checkpoint } } }));
      },
    });
  }

  #viewKey(): string | undefined {
    const id = this.#historyId();
    return id === undefined ? undefined : `${this.#statePath}\n${id}`;
  }

  /** Records a verified answer (or our own accepted submission) for this session and the process. */
  #learn(runtime: Runtime, head: StatementHead | null): void {
    const known: Known = { head, at: wallNow(), mono: monoNow(), url: runtime.config.url };
    runtime.known = known;
    ownSeam(WITNESS_CLOCK, "learned")?.(runtime.config.url);
    const key = this.#viewKey();
    if (key === undefined) return;
    let views = PROCESS_VIEWS.get(key);
    if (views === undefined) { views = new Map(); PROCESS_VIEWS.set(key, views); }
    const previous = views.get(runtime.config.verifierKey);
    if (previous === undefined || previous.mono <= known.mono) views.set(runtime.config.verifierKey, known);
    PROCESS_ALARMS.get(key)?.delete(runtime.config.verifierKey);
  }

  #historyId(): ContentHash | undefined {
    try { return this.#host.state()?.eventHistoryHashes[0]; } catch { return undefined; }
  }

  #readWitnessState(): WitnessStateDoc {
    const port = ownSeam(this.#host, "readWitnessState");
    return port === undefined ? readWitnessState(this.#statePath) : port();
  }

  #readDoc(): WitnessStateDoc | undefined {
    try {
      const doc = this.#readWitnessState();
      const id = this.#historyId();
      return id !== undefined && doc.historyId !== undefined && doc.historyId !== id ? undefined : doc;
    } catch {
      return undefined;
    }
  }

  /**
   * MR-481: the side file read strictly, for the reads whose answer gates (head refusals another process recorded, a
   * recorded split view): only ENOENT (readWitnessState answers EMPTY) and ENOTDIR (a component of the path is not a
   * folder: nothing can be there) mean "no records"; any other failure refuses, named, with the file and the code
   * (WITNESS_UNREADABLE), never the copy this process read earlier. A side file of another history is not this one's
   * (undefined, as #readDoc).
   */
  #readDocStrict(): WitnessStateDoc | undefined {
    let doc: WitnessStateDoc;
    try { doc = this.#readWitnessState(); } catch (error) {
      if (error instanceof EngineError && (error.detail as { cause?: unknown } | undefined)?.cause === "ENOTDIR") return EMPTY_WITNESS_STATE;
      throw error;
    }
    const id = this.#historyId();
    return id !== undefined && doc.historyId !== undefined && doc.historyId !== id ? undefined : doc;
  }

  /**
   * Side-file update, best effort: only for hints (WITNESS-STATE-FIX-DESIGN-02 section 9.1). A failure is remembered (status
   * shows it), never fatal. Required updates go through #updateRequired.
   */
  #update(change: (doc: WitnessStateDoc) => WitnessStateDoc | undefined): void {
    if (this.#host.inspect) return;
    try {
      // Best effort: one attempt, never a wait (Astra 20261213T030938Z: no seconds-long synchronous wait in a witness round).
      // A miss is remembered for status; what this process verified stays in memory.
      this.#doc = updateWitnessState(this.#statePath, this.#historyId(), this.#guarded(change), { tryOnce: true });
    } catch (error) {
      this.#lastError = error instanceof EngineError ? error : unavailable(`witness state file ${this.#statePath} could not be written: ${messageOf(error)}`);
    }
  }

  /**
   * A required side-file update (Astra 20261212T230525Z point 2): its failure is thrown, never reported as success. Throws
   * STORE_BUSY (no update made), WITNESS_STATE_CONFLICT (update or lock release unconfirmed, see detail for publication),
   * WITNESS_UNREADABLE, or the change's own error. The failure is also remembered for
   * status. Inspection handles never write.
   */
  /** #updateRequired for an asynchronous path: the contended wait yields to the event loop (one bounded budget). */
  async #updateRequiredAsync(change: (doc: WitnessStateDoc, raw: Readonly<{ historyId: ContentHash | undefined }>) => WitnessStateDoc | undefined): Promise<WitnessUpdateOutcome> {
    if (this.#host.inspect) throw new EngineError("INVALID_INPUT", "an inspection handle does not write the witness side file");
    try {
      const { doc, outcome } = await updateWitnessStateWithOutcomeAsync(this.#statePath, this.#historyId(), this.#guarded(change));
      this.#doc = doc;
      return outcome;
    } catch (error) {
      if (error instanceof EngineError) this.#lastError = error;
      throw error;
    }
  }
  /** Side-file writes a round started and must see settled before it reports (their outcome is in each runtime's sideFilePending). */
  // Astra 20261213T073616Z item 2: a write stays visible to every waiter until it has settled (a waiter never takes it away from
  // another one), so overlapping calls each wait for it.
  #sideWrites = new Set<Promise<void>>();
  #trackSideWrite(write: Promise<void>): void {
    const tracked: Promise<void> = write.then(() => undefined, () => undefined).finally(() => { this.#sideWrites.delete(tracked); });
    this.#sideWrites.add(tracked);
  }
  /** For the owner's rotation, once it released the writer lock: an alarm its delivery raised is in the side file before the command ends. */
  alarmsSettled(): Promise<void> { return this.#settleSideWrites(); }
  async #settleSideWrites(): Promise<void> {
    while (this.#sideWrites.size > 0) await Promise.all([...this.#sideWrites]);
    if (this.#alarm !== undefined) this.#noteFinding(); // its record is in the side file now: the other handles look
  }

  /**
   * Under the side file's lock (Astra 20261213T073616Z item 1): the history read now, successfully, is the staged one and holds the
   * staged head at its position; the side file names no other history. Otherwise the write is refused, nothing changed.
   */
  #assertStagedHead(historyId: ContentHash, head: Readonly<{ hash: ContentHash; position: number }>, raw: Readonly<{ historyId: ContentHash | undefined }>, what: string): void {
    const refuse = (why: string, reason: "HISTORY_CHANGED" | "OTHER_HISTORY"): never => {
      throw new EngineError("WITNESS_STATE_CONFLICT", `${what} at position ${head.position} is not written into the witness side file ${this.#statePath}: ${why}`,
        { reason, phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
    };
    if (raw.historyId !== undefined && raw.historyId !== historyId) refuse(`the side file now belongs to another history (${raw.historyId})`, "OTHER_HISTORY");
    let state: ReplayState | undefined;
    try { state = this.#host.state(); } catch (error) { refuse(`the history could not be read under the lock (${messageOf(error)})`, "HISTORY_CHANGED"); }
    if (state === undefined || state.eventHistoryHashes[0] !== historyId) refuse("the history is not the one the write was staged for", "HISTORY_CHANGED");
    if (state!.head.position < head.position || headAt(state!, head.position).hash !== head.hash) refuse("the history no longer holds that head", "HISTORY_CHANGED");
  }

  /** Other histories' side files this session saw at this path before writing (see #load): its writes may take them over. */
  #replaceableHistoryIds = new Set<string>();
  /**
   * Every side-file write of this session: a side file that belongs to another history this session never saw here (published
   * after it looked, Astra 20261213T043836Z) is never replaced; the write is refused (WITNESS_STATE_CONFLICT, OTHER_HISTORY).
   */
  #guarded(change: (doc: WitnessStateDoc, raw: Readonly<{ historyId: ContentHash | undefined }>) => WitnessStateDoc | undefined): (doc: WitnessStateDoc, raw: Readonly<{ historyId: ContentHash | undefined }>) => WitnessStateDoc | undefined {
    return (doc, raw) => {
      // Astra 20261213T073616Z item 1: a history that cannot be read under the lock is uncertainty, never "no history": a side file
      // that names a history is then not replaced (the failed read used to skip this check).
      let own: ContentHash | undefined, unreadable: unknown;
      try { own = this.#host.state()?.eventHistoryHashes[0]; } catch (error) { unreadable = error ?? "unreadable"; }
      if (unreadable !== undefined && raw.historyId !== undefined) {
        throw new EngineError("WITNESS_STATE_CONFLICT", `the history could not be read under the lock of the witness side file ${this.#statePath} (${messageOf(unreadable)}): the side file is not replaced`,
          { reason: "HISTORY_CHANGED", phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
      }
      if (raw.historyId !== undefined && own !== undefined && raw.historyId !== own && !this.#replaceableHistoryIds.has(raw.historyId)) {
        throw new EngineError("WITNESS_STATE_CONFLICT", `the witness side file ${this.#statePath} now belongs to another history (${raw.historyId}), published after this process looked: it is not replaced`,
          { reason: "OTHER_HISTORY", phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
      }
      return change(doc, raw);
    };
  }

  /** #updateRequired with one attempt (a synchronous boundary: no wait); its failure is thrown like #updateRequired's. */
  #updateRequiredOnce(change: (doc: WitnessStateDoc) => WitnessStateDoc | undefined): WitnessUpdateOutcome {
    if (this.#host.inspect) throw new EngineError("INVALID_INPUT", "an inspection handle does not write the witness side file");
    try {
      const { doc, outcome } = updateWitnessStateWithOutcome(this.#statePath, this.#historyId(), this.#guarded(change), { tryOnce: true });
      this.#doc = doc;
      return outcome;
    } catch (error) {
      if (error instanceof EngineError) this.#lastError = error;
      throw error;
    }
  }

  #updateRequired(change: (doc: WitnessStateDoc) => WitnessStateDoc | undefined): WitnessUpdateOutcome {
    if (this.#host.inspect) throw new EngineError("INVALID_INPUT", "an inspection handle does not write the witness side file");
    try {
      const { doc, outcome } = updateWitnessStateWithOutcome(this.#statePath, this.#historyId(), this.#guarded(change));
      this.#doc = doc;
      return outcome;
    } catch (error) {
      if (error instanceof EngineError) this.#lastError = error;
      throw error;
    }
  }

  get active(): boolean {
    return this.#policy !== undefined && !this.#disabled;
  }
  get policy(): ResolvedWitnessPolicy | undefined {
    return this.#policy;
  }
  /** The policy the side file and the bindings make, without the out-of-band minimum (what the owner API edits). */
  get editablePolicy(): ResolvedWitnessPolicy | undefined {
    return this.#editable;
  }
  /** The out-of-band minimum policy in force (`IRONTRELLIS_WITNESS_POLICY`), if any. */
  get minimumPolicy(): MinimumWitnessPolicy | undefined {
    return this.#minimum;
  }

  /** Called once the store has adopted its file at open: the side-file findings, the persisted split views and the `requireOnOpen` gate. */
  opened(): void {
    if (!this.active || this.#tolerant) return;
    const state = this.#state();
    if (state === undefined) return;
    this.#judged = state;
    this.#judgedAt = this.#findings;
    const lacks = this.#runtimes.some((runtime) => this.#processLacks(runtime, state) !== undefined);
    if (lacks || (this.#policy!.requireOnOpen && !this.#processCovers(state) && !this.#sealedCacheCovers(state))) {
      this.#pendingOpen = unavailable(lacks
        ? `history ${this.#host.path}: a remote witness holds a later head than this copy (another handle of this process met it): await checkWitnesses() before reading`
        : `history ${this.#host.path} requires a remote witness check before it is read (requireOnOpen): await checkWitnesses() first, or use a fresh owner-sealed cache (cacheMs)`,
        { reason: "NOT_CHECKED", statePath: this.#statePath });
    } else {
      this.#openChecked = true;
    }
  }

  #state(): ReplayState | undefined {
    const state = this.#host.state();
    return state === undefined || !isTrellis(state.format) ? undefined : state;
  }

  #ownerKeyed(state: ReplayState): boolean {
    const signer = this.#host.signer();
    return signer !== undefined && ownerKeyInForce(state, state.head.position + 1, signer);
  }

  /** The runtime's origin: learned from a verified checkpoint, or the side file entry with the same verifier key. */
  #originOf(runtime: Runtime): string | undefined {
    if (runtime.client.origin !== undefined) return runtime.client.origin;
    const doc = this.#doc;
    if (doc === undefined) return undefined;
    const entries = this.#readEntries(doc);
    if (entries !== undefined) {
      for (const [origin, witness] of entries) if (witness.verifierKey === runtime.config.verifierKey) return origin;
      return undefined;
    }
    return Object.entries(doc.witnesses).find(([, w]) => w.verifierKey === runtime.config.verifierKey)?.[0];
  }

  /**
   * `requireOnOpen` is met by answers this process verified within cacheMs
   * (another handle's check included; at least the last second, so a handle a
   * host opens right after its own check does not ask again).
   */
  #processCovers(state: ReplayState): boolean {
    if (PROCESS_ALARMS.has(this.#viewKey() ?? "")) return false;
    // MR-195, MR-212: fresh only while both clocks say so (withinWindow): a backward wall-clock step cannot
    // lengthen the window, and a suspend that the monotonic clock does not count still ages the answer.
    const now = monoNow(), wall = wallNow(), cacheMs = Math.max(this.#policy!.cacheMs, 1000);
    const fresh = (runtime: Runtime): boolean => runtime.known !== undefined && withinWindow(runtime.known, now, wall, cacheMs);
    if (this.#runtimes.some((runtime) => fresh(runtime) && runtime.known!.head !== null && !isPrefix(runtime.known!.head, state))) return false;
    return this.#coverage(fresh).ok;
  }

  /**
   * For how long the answers of this process still cover reads (`left`, 0 when they don't), for how long an answer counts at all
   * (`counts`, as in #processCovers), and when the answer that ends first was received (`since`, undefined when none counts). Only
   * for the wait for an anchor report (witness-renewal.ts headOnceWitnessExpires): whether a read may go on is judged by the checks above alone.
   */
  answerTime(): Readonly<{ left: number; counts: number; since: number | undefined }> | undefined {
    if (!this.active || !this.#policy!.requireOnOpen) return undefined;
    const now = monoNow(), wall = wallNow(), counts = Math.max(this.#policy!.cacheMs, 1000);
    const left = (runtime: Runtime): number => runtime.known === undefined ? -1 : counts - Math.max(now - runtime.known.mono, wall - runtime.known.at);
    for (const runtime of [...this.#runtimes].filter((r) => left(r) >= 0).sort((a, b) => left(b) - left(a))) {
      if (this.#coverage((other) => left(other) >= left(runtime)).ok) return { left: left(runtime), counts, since: runtime.known!.mono };
    }
    return { left: 0, counts, since: undefined };
  }

  /**
   * Whether the witnesses `answered` accepts are enough for a check: from every trusted set (`#groups`: the whole policy,
   * the bound witnesses, the out-of-band minimum's) `size - quorum + 1` of its own witnesses (docs/reference/witness-policy.md §5.3), so a
   * witness only the side file names never stands in for a bound one. `required`: the policy-wide number; `short`: the set
   * that fell short.
   */
  #coverage(answered: (runtime: Runtime) => boolean): Readonly<{ ok: boolean; consulted: number; required: number; short?: string }> {
    // QUORUM-REFUSAL (Astra-Sec 20261109T112747Z): a witness with an active head refusal record is excluded from every count.
    const keys = new Set(this.#runtimes.filter((runtime) => answered(runtime) && this.#headRefusalOf(runtime) === undefined).map((runtime) => runtime.config.verifierKey));
    let required = 0, short: string | undefined;
    for (const group of this.#groups) {
      const size = group.keys.size;
      const need = size === 0 ? 0 : Math.max(1, size - Math.min(group.quorum, size) + 1);
      const got = [...group.keys].filter((key) => keys.has(key)).length;
      if (group.name === "policy") required = need;
      if (got >= need || short !== undefined) continue;
      short = group.name === "policy" ? `${got} of the ${need} witness answers the policy needs`
        : group.name === "bound" ? `${got} of the ${need} answers needed from the witnesses the history binds (quorum ${group.quorum} of ${size}; no other witness can stand in for them)`
        : `${got} of the ${need} answers needed from the witnesses of the out-of-band minimum policy (quorum ${group.quorum} of ${size})`;
    }
    return Object.freeze({ ok: short === undefined, consulted: keys.size, required, ...(short === undefined ? {} : { short }) });
  }

  /**
   * The identity an owner seal over this witness's cached answer is made for and checked against (docs/WITNESS.md §3):
   * only a witness the history binds, with its origin from the binding's verified REGISTERED receipt (never from the
   * side file; a binding without a receipt gets no sealed-cache shortcut at all), or a witness of the out-of-band
   * minimum (its URL and key come from the operator's file). A witness only the side file adds is never sealed. The
   * seal signs the origin, the verifier key and the pinned URL, so it cannot be credited to another witness.
   */
  #sealIdentity(runtime: Runtime, state: ReplayState): SealedWitness | undefined {
    const key = runtime.config.verifierKey;
    let origin: string | undefined;
    if (this.#groups.some((group) => group.name === "bound" && group.keys.has(key))) {
      const registration = boundRegistrationOf(state, key);
      if (registration === undefined) return undefined;
      origin = registration.receipt.witness.origin;
      if (runtime.client.origin !== undefined && runtime.client.origin !== origin) return undefined;
    } else if (this.#groups.some((group) => group.name === "minimum" && group.keys.has(key))) {
      origin = this.#originOf(runtime);
    }
    if (origin === undefined) return undefined;
    return Object.freeze({ historyId: state.eventHistoryHashes[0]!, origin, verifierKey: key, url: runtime.config.url });
  }

  /** The runtime's cached answer in the side file when it carries a valid owner seal made for exactly this witness. */
  #sealedCached(runtime: Runtime, state: ReplayState, doc: WitnessStateDoc | undefined = this.#doc): CachedLatest | undefined {
    const identity = this.#sealIdentity(runtime, state);
    const cached = identity === undefined ? undefined : doc?.witnesses[identity.origin]?.latest;
    return cached !== undefined && cachedLatestIsSealed(state, identity!, cached) ? cached : undefined;
  }

  /** `requireOnOpen` may skip the network when enough witnesses have a fresh, owner-sealed cached answer that is a prefix. */
  #sealedCacheCovers(state: ReplayState): boolean {
    const now = wallNow(), cacheMs = this.#policy!.cacheMs;
    const covered = new Set<Runtime>();
    for (const runtime of this.#runtimes) {
      const cached = this.#sealedCached(runtime, state);
      if (cached === undefined || cached.fetchedAt > now || now - cached.fetchedAt > cacheMs) continue;
      if (cached.head !== null && !isPrefix(cached.head, state)) return false;
      covered.add(runtime);
    }
    return this.#coverage((runtime) => covered.has(runtime)).ok;
  }

  /**
   * W2-4, called under the side-file lock: the signed binding in force in the history as it is now names exactly `url` for
   * this key, and its verified REGISTERED receipt names this origin: then that state. Anything else (no binding, another
   * address, a binding without a receipt, a history that cannot be read) is undefined.
   */
  #boundAt(verifierKey: string, url: string, origin: string, proven: boolean): ReplayState | undefined {
    let state: ReplayState | undefined;
    try { state = this.#state(); } catch { return undefined; }
    if (state === undefined) return undefined;
    // A binding written while the witness was away has no receipt (witness add --allow-offline). Then the origin is taken only
    // as `proven`: from a checkpoint this process opened with the bound key at this address (the client's pinned origin),
    // never from the side file. The address still comes from the signed binding alone. A receipt, when there is one, decides.
    const receipt = boundRegistrationOf(state, verifierKey);
    if (receipt === undefined ? !proven : receipt.receipt.witness.origin !== origin) return undefined;
    const bound = boundWitnessesOf(state).filter((b) => b.verifierKey === verifierKey);
    try { return bound.length > 0 && bound.every((b) => normalizeWitnessConfig({ url: b.url, verifierKey, ...(b.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}) }).url === url) ? state : undefined; }
    catch { return undefined; }
  }

  /** Evidence from the side file (unauthenticated): a cached latest that is not a prefix, or a recorded split view. */
  #fileProblem(state: ReplayState, doc = this.#doc): EngineError | undefined {
    for (const runtime of this.#runtimes) {
      const origin = this.#originOf(runtime);
      const entry = origin === undefined ? undefined : doc?.witnesses[origin];
      if (entry?.splitView !== undefined) {
        return new EngineError("WITNESS_SPLIT_VIEW", `witness ${runtime.config.url} was found showing inconsistent logs (split view) at ${new Date(entry.splitView.detectedAt).toISOString()}: ${entry.splitView.message}`,
          { url: runtime.config.url, origin, recorded: true });
      }
      const cached = entry?.latest;
      if (cached?.head !== null && cached?.head !== undefined && !isPrefix(cached.head, state)) {
        return this.#rollbackError(runtime, cached.head, state, "recorded");
      }
    }
    return undefined;
  }

  #rollbackError(runtime: Runtime, head: StatementHead, state: ReplayState, source: "network" | "recorded"): EngineError {
    const ahead = head.position > state.head.position;
    const supersede = source === "network" ? runtime.supersedeFailure : undefined;
    // The head of a rotation prepared here, held back by a new key file: no event was removed (see #reconcile, `lost`).
    const record = source === "network" ? this.#outstanding(state) : undefined;
    const keys = record !== undefined && sameHead(record.head, head) ? pendingRotationKeysProblem(this.#host.path, record) : undefined;
    return rollback(this.#host.path, ahead ? "WITNESS_AHEAD" : "WITNESS_FORK",
      `remote witness ${runtime.config.url} ${source === "recorded" ? "was recorded holding" : "holds"} an owner-signed head at position ${head.position} that ${ahead ? "is past the end of" : "is not a prefix of"} this history (head position ${state.head.position}): events were removed or replaced${supersede === undefined ? "" : ` (no supersede: ${supersede})`}`,
      { witness: runtime.config.url, origin: this.#originOf(runtime), witnessedHead: head, observedHead: state.head, source, ...(supersede === undefined ? {} : { supersede }), ...(keys === undefined ? {} : { keyFile: keys.path, keyFileGone: keys.gone }),
        ...(record === undefined && source === "network" && pendingRotationRecordPresent(this.#pendingPath) && readPendingRotation(this.#pendingPath) === null ? { unknownRecord: this.#pendingPath } : {}) });
  }

  /** Every head this process learned must stay a prefix (the file may be rolled back under a live process). */
  #assertKnown(state: ReplayState): void {
    for (const runtime of this.#runtimes) {
      const head = runtime.known?.head;
      if (head !== null && head !== undefined && !isPrefix(head, state)) {
        // Re-read first: another writer may have appended after our last look (it appends before it submits).
        const fresh = this.#state() ?? state;
        if (!isPrefix(head, fresh)) this.#raise(runtime, this.#rollbackError(runtime, head, fresh, "network"));
      }
    }
    if (this.#alarm !== undefined) throw this.#alarm;
  }

  /**
   * What the other handles of this process learned refuses as this handle's own knowledge does (#assertKnown), but it is no alarm
   * of this handle: it lasts as long as the finding, so the right copy put back, an accepted loss or a superseded chain ends it.
   */
  #assertProcess(state: ReplayState): void {
    for (const runtime of this.#runtimes) {
      if (this.#processLacks(runtime, state) === undefined) continue;
      const fresh = this.#state() ?? state, head = this.#processLacks(runtime, fresh); // re-read first, as in #assertKnown
      if (head !== undefined) throw this.#rollbackError(runtime, head, fresh, "network");
    }
  }

  /**
   * A verified head of this witness that `state` lacks: the newest one this process learned, or the one a handle was refused for.
   * Not the head of an outstanding prepared rotation, which an owner handle completes (docs/reference/witness-operations.md §7.1): looked
   * at now, as its record may have been unreadable before. A witness that the history itself has unbound is forgotten here.
   */
  #processLacks(runtime: Runtime, state: ReplayState): StatementHead | undefined {
    const key = `${this.#statePath}\n${state.eventHistoryHashes[0]}`, verifierKey = runtime.config.verifierKey;
    const views = PROCESS_VIEWS.get(key), alarms = PROCESS_ALARMS.get(key), learned = views?.get(verifierKey)?.head;
    const lacked = this.#rollbackReported ? undefined : alarms?.get(verifierKey); // a verification only reports what it found
    const head = learned !== null && learned !== undefined && learned !== runtime.known?.head && !isPrefix(learned, state) ? learned
      : lacked !== undefined && !isPrefix(lacked, state) ? lacked : undefined;
    if (head === undefined || (head === lacked && sameHead(this.#outstanding(state, true)?.head, head))) return undefined;
    if (this.#isBound(runtime, state) || this.#minimumRequires(runtime)) return head;
    if (!state.events.some((event) => event.type === "WITNESSES_UNBOUND" && (event.data.verifierKeys as readonly string[]).includes(verifierKey))) return head;
    views?.delete(verifierKey);
    alarms?.delete(verifierKey);
    return undefined;
  }

  /**
   * Reads: the alarm, what this process learned, the `requireOnOpen` gate, and
   * the side file's evidence (a remembered witness head the file does not
   * contain, a recorded split view). The side-file evidence refuses reads like
   * a local anchor log that holds a later head does (`ANCHOR_LOG_ROLLBACK`): it
   * can only make things stricter. Without `requireOnOpen`, a reader does not
   * ask the network, so a copy restored together with an older side file is
   * read until a writer, `checkWitnesses()` or verification asks the witnesses.
   */
  /** An inspect-only store that is not asked to judge like a writer reads past the witness evidence (verify reports it). */
  get #tolerant(): boolean {
    return this.#host.inspect && this.#host.validateLikeWriter !== true;
  }

  guardRead(state: ReplayState | undefined): void {
    if (!this.active || this.#tolerant || state === undefined || !isTrellis(state.format)) return;
    if (this.#alarm !== undefined) throw this.#alarm;
    this.#assertKnown(state);
    if (this.#pendingOpen === undefined || this.#completing) this.#assertProcess(state); // else the gate refuses below: this handle asks for itself
    const problem = this.#fileProblem(state);
    if (problem !== undefined) { this.#noteFinding(); throw problem; }
    if (this.#pendingOpen !== undefined && !this.#completing) throw this.#pendingOpen;
    if ((state === this.#judged && this.#findings === this.#judgedAt) || this.#inspectReadScope) return;
    // Another history than the one judged last (replayed from the start, not extended), or a handle of this process was refused for the
    // side file: the file may know more than the copy this handle read. It only adds a finding; the history is read again after it, so
    // an honest writer is not refused.
    const at = this.#findings, doc = this.#readDoc(), found = this.#fileProblem(state, doc) && this.#fileProblem(this.#state() ?? state, doc);
    if (found !== undefined) throw found;
    this.#judged = state;
    this.#judgedAt = at;
  }

  /**
   * Writes: everything a read checks; for owner-keyed writers also a witness
   * that refused to register the history or denies a registration it signed
   * (`#refused`), and the unwitnessed-events bound. `types`: the event types of the batch; a batch made only of
   * `MAX_UNWITNESSED_EXEMPT_TYPES` (power-reducing events and checkpoints, A-24.1 as amended by A-176.2) is not refused by
   * the bound. `events`: the batch itself; an AUTHORITY_REVOKED is exempt only by its effect (writerExempt), never without it.
   */
  guardWrite(state: ReplayState | undefined, types: readonly EventType[] = [], events: readonly CanonicalEvent[] = []): void {
    if (!this.active || this.#host.inspect || state === undefined || !isTrellis(state.format)) return;
    this.guardRead(state);
    if (this.#pendingAllowed === 0) {
      // docs/reference/witness-operations.md §7.1: a witness may already hold the prepared rotation's head; any other append on top of its
      // previous head would fork that witness. Writes wait until an owner process completes or discards it.
      const pending = this.#outstanding(state);
      if (pending !== undefined) {
        const keys = pendingRotationKeysProblem(this.#host.path, pending);
        throw unavailable(`history ${this.#host.path}: a prepared owner key rotation (position ${pending.head.position}, ${this.#pendingPath}) is outstanding: a bound witness may already hold its head, so no other event is appended on top of position ${pending.previousHead.position} until an owner process completes it (a bound witness records it) or discards it (every bound witness refuses it); run irontrellis witness sync or any owner command${keys === undefined || keys.gone ? "" : `. Now ${keys.reason}: put that file right first`}`,
          { reason: "ROTATION_PENDING", position: pending.head.position, pendingPath: this.#pendingPath, ...(keys === undefined ? {} : { keyFile: keys.path, keyFileGone: keys.gone }), ...this.undecidedAbout(pending), ...keyChangeSignatures(state), ...(this.#ownerKeyed(state) ? {} : { noOwnerKey: true }) });
      }
    }
    if (!this.#ownerKeyed(state)) {
      // SESSION-WITNESS-GATE (Astra-Sec 20261109T200931Z, option 2): a writer without the owner key (a runtime session)
      // signs no head statements, but a write of it that creates authority or can begin a new external effect is still
      // refused while a witness head refusal fails the two-gate test, from the refusal records alone (no network call).
      // The classification is explicit (session-write-class.ts) and fails closed; records of what already happened pass.
      if (nonOwnerWriteInitiates(types)) {
        const refusal = this.#headRefusedError(state);
        if (refusal !== undefined) throw refusal;
      }
      return;
    }
    const refused = this.#refused();
    if (refused !== undefined) throw refused;
    // A head statement a witness refused (or answered invalidly): consequential writes wait until it takes a later head.
    // Power-reducing events and checkpoints are not refused (as for the unwitnessed bound): withdrawing a permission always goes
    // through, lifting a prohibition waits like a grant. The state before the batch judges every member as its own preceding
    // state would: a batch that is exempt as a whole changes no prohibition and no ancestry.
    const exempt = types.length > 0 && types.every((type, i) => writerExempt(MAX_UNWITNESSED_EXEMPT_TYPES, type === "AUTHORITY_REVOKED" && events[i] !== undefined ? { type, data: events[i].data } : { type }, state));
    if (!exempt) {
      const refusal = this.#headRefusedError(state, types.includes("AUTHORITY_REVOKED"));
      if (refusal !== undefined) throw refusal;
    }
    const unwitnessed = this.#unwitnessed(state);
    if (unwitnessed >= this.#policy!.maxUnwitnessedEvents && !exempt) {
      // "Queued" only when a head statement is actually waiting; runtime events (session writes) queue none.
      const queued = (this.#doc?.pending ?? []).some((item) => item.kind === "statement");
      const until = queued ? "until the witnesses accept the queued head statements" : "until a remote witness accepts a statement for the current head (none has yet)";
      throw unavailable(`history ${this.#host.path}: ${unwitnessed} events are not yet witnessed by ${this.#policy!.quorum} remote witness(es) (maxUnwitnessedEvents ${this.#policy!.maxUnwitnessedEvents}); writes are refused ${until} (reads continue); run irontrellis witness sync when a witness is reachable`,
        { reason: "MAX_UNWITNESSED", unwitnessed, maxUnwitnessedEvents: this.#policy!.maxUnwitnessedEvents, lastError: errorView(this.#lastError) });
    }
  }

  /**
   * SESSION-WITNESS-GATE: before a step that can begin a new external effect WITHOUT appending (a dispatch start, a
   * resumed dispatch), for every writer, owner-keyed or not: refused while a witness head refusal fails the two-gate test.
   * Called under the writer lock; reads the refusal records only (no network call).
   */
  guardInitiation(state: ReplayState | undefined): void {
    if (!this.active || this.#host.inspect || state === undefined || !isTrellis(state.format)) return;
    const refusal = this.#headRefusedError(state);
    if (refusal !== undefined) throw refusal;
  }

  /**
   * The plain refusal (operator usability) when head refusal records are active and the refusal gate fails: names the
   * refusing witness(es), the gate (coverage n - q + 1, or q at the head) and group that failed, and the next step.
   * `lifts`: a revocation that gives power is refused, so the sentence on what goes through excepts it.
   */
  #headRefusedError(state: ReplayState | undefined, lifts = false): EngineError | undefined {
    const refusing = this.#runtimes.map((runtime) => ({ runtime, refusal: this.#headRefusalOf(runtime) })).filter((r): r is { runtime: Runtime; refusal: HeadRefusalView } => r.refusal !== undefined);
    if (refusing.length === 0) return undefined;
    const gate = state === undefined ? { group: "policy", kind: "coverage" as const, got: 0, need: 1, position: refusing[0]!.refusal.position } : this.#refusalGate(state, refusing.map((r) => r.refusal));
    if (gate === undefined) return undefined;
    const first = refusing[0]!;
    const names = refusing.map((r) => `${r.runtime.config.url} (position ${r.refusal.position}, ${r.refusal.code})`).join(", ");
    const failed = gate.kind === "coverage"
      ? `the ${gate.group} group has ${gate.got} fresh valid answer(s) from witnesses without a refusal since it was recorded; it needs ${gate.need} (n - q + 1)`
      : `in the ${gate.group} group ${gate.got} witness(es) without a refusal hold the head at or after position ${gate.position}; it needs ${gate.need} (the quorum)`;
    return this.#noted(new EngineError("WITNESS_REJECTED",
      `history ${this.#host.path}: writes are refused: witness(es) ${names} refused or answered invalidly for the head, and ${failed}. Next step: run irontrellis witness sync (it asks every witness again); fix the refusing witness if it keeps refusing. ${lifts ? "A revocation that gives power back (of a prohibition, or of a permission that one is delegated under) waits; other revocations" : "Revocations"} and checkpoints still go through`,
      { url: first.runtime.config.url, reason: "HEAD_REFUSED", position: first.refusal.position, code: first.refusal.code, witnessMessage: first.refusal.message,
        refusing: refusing.map((r) => r.runtime.config.url), gate: { group: gate.group, kind: gate.kind, got: gate.got, need: gate.need } }));
  }

  /**
   * QUORUM-REFUSAL (Astra-Sec 20261109T112747Z): with head refusal records active, a consequential write may proceed only
   * when the last verified round shows, for EVERY trust group (policy, bound, minimum), among the members WITHOUT a record:
   * (1) coverage: at least n - q + 1 fresh valid answers, fresh meaning verified in or after the round that found the
   * newest record (`known.at` >= its `at`), so no answer from before the refusal counts; and (2) q of those hold a head,
   * consistent with this history, at or after the highest refused position. The first group that fails is returned. Reads
   * only what verified rounds learned: no network call here (a write after a record first needs a round: witness sync).
   */
  #refusalGate(state: ReplayState, refusals: readonly Readonly<{ position: number; round: number }>[]): Readonly<{ group: string; kind: "coverage" | "head"; got: number; need: number; position: number }> | undefined {
    const since = Math.max(...refusals.map((r) => r.round)), position = Math.max(...refusals.map((r) => r.position));
    for (const group of this.#groups) {
      const members = this.#runtimes.filter((runtime) => group.keys.has(runtime.config.verifierKey));
      if (members.length === 0) continue;
      const n = members.length, q = Math.min(group.quorum, n), need = Math.max(1, n - q + 1);
      // Fresh: verified (by #refresh's result, or an accepted statement) in or after the round of the newest record, and
      // its most recent attempt did not fail (a failed refresh counts toward neither gate).
      const fresh = members.filter((runtime) => this.#headRefusalOf(runtime) === undefined && runtime.lastAttemptFailed !== true && runtime.verifiedRound !== undefined && runtime.verifiedRound >= since && this.#trustedPosition(runtime, state) !== undefined);
      if (fresh.length < need) return { group: group.name, kind: "coverage", got: fresh.length, need, position };
      const holding = fresh.filter((runtime) => (this.#trustedPosition(runtime, state) ?? -1) >= position).length;
      if (holding < q) return { group: group.name, kind: "head", got: holding, need: q, position };
    }
    return undefined;
  }

  /**
   * The head refusal recorded for this witness: this process's (sticky in memory, even if the side file entry is deleted),
   * else the side file's for this exact witness configuration (another process found it; only ever stricter).
   */
  #headRefusalOf(runtime: Runtime): HeadRefusalView | undefined {
    // QUORUM-REFUSAL-02: the NEWER of this process's record and the side file's (by refused position, then detectedAt),
    // never memory first: a later refusal another process recorded raises the threshold here too.
    const mine = runtime.headRefused;
    let view: HeadRefusalView | undefined;
    if (mine !== undefined) {
      const detail = mine.error.detail as { code?: unknown } | undefined;
      view = { code: typeof detail?.code === "string" ? detail.code : mine.error.code, message: mine.error.message, position: mine.position, at: mine.at, round: mine.round };
    }
    const entries = this.#readEntries(this.#doc);
    const values = entries === undefined ? Object.values(this.#doc?.witnesses ?? {}) :
      (function* () { for (const [, entry] of entries) yield entry; })();
    for (const entry of values) {
      const recorded = refusalInForce(entry, runtime.config);
      if (recorded === undefined) continue;
      const disk: HeadRefusalView = { code: recorded.code, message: recorded.message, position: recorded.position, at: recorded.detectedAt, round: this.#observedRound(refusalKey(entry.verifierKey, recorded), this.#roundNo + 1) };
      if (view === undefined || disk.position > view.position || (disk.position === view.position && disk.at > view.at)) view = disk;
    }
    return view;
  }

  /** The round in which this process first saw a side-file record (`first` if it is new now). */
  #observedRound(key: Readonly<{ slot: string; record: string }>, first: number): number {
    // QUORUM-REFUSAL-03 (Astra-Sec 20261109T131213Z): one current observation per witness/config. A different record in
    // the same slot is a new record, first seen now; the old observation is dropped (bounded by the witnesses).
    const seen = this.#observed.get(key.slot);
    if (seen !== undefined && seen.record === key.record) return seen.round;
    this.#observed.set(key.slot, { record: key.record, round: first });
    return first;
  }

  /** The observation slots of the current runtimes (verifier key and configuration fingerprint). */
  #currentSlots(): Set<string> {
    return new Set(this.#runtimes.map((runtime) => `${runtime.config.verifierKey}|${witnessConfigFingerprint(runtime.config)}`));
  }

  /**
   * QUORUM-REFUSAL-05 (Astra-Sec 20261109T135819Z): after any policy or configuration change, `#observed` keeps exactly the
   * current runtimes' slots. The fingerprint covers the URL, key and token, so a replaced configuration is a new slot; its old
   * observation is dropped here, and the map stays bounded by the current witnesses.
   */
  #pruneObserved(): void {
    const current = this.#currentSlots();
    for (const slot of [...this.#observed.keys()]) if (!current.has(slot)) this.#observed.delete(slot);
  }

  /** At the start of round `round`: every side-file record of a CURRENT witness configuration not seen before is observed now. */
  #observeRecords(round: number): void {
    const doc = this.#readDocStrict() ?? this.#doc; // MR-481: a side file that cannot be read refuses, never the stale copy
    if (doc !== undefined) this.#doc = doc;
    // QUORUM-REFUSAL-05: a stale side-file entry (another URL, token or key than any current runtime) is never observed.
    const current = this.#currentSlots();
    for (const entry of Object.values(doc?.witnesses ?? {})) {
      if (entry.headRefused === undefined) continue;
      const key = refusalKey(entry.verifierKey, entry.headRefused);
      if (current.has(key.slot)) this.#observedRound(key, round);
      // W2-4: a record made at the address this witness moved from is observed for the witness as it is bound now.
      else for (const runtime of this.#runtimes) { const moved = refusalInForce(entry, runtime.config); if (moved !== undefined) this.#observedRound(refusalKey(entry.verifierKey, moved), round); }
    }
  }

  /** Records (or, with `undefined`, clears) a head refusal: in this runtime and in the side file entries for this witness configuration. */
  async #recordHeadRefusal(runtime: Runtime, refusal: Readonly<{ error: EngineError; position: number; at: number; round: number }> | undefined, authorizingRound?: number): Promise<void> {
    // QUORUM-REFUSAL-02: a clear is authorized by a verified answer in round `authorizingRound`; it clears only records no
    // newer than that round (this process's by its round, the side file's by the round this process first saw them).
    if (refusal === undefined) {
      if (runtime.headRefused !== undefined && runtime.headRefused.round <= (authorizingRound ?? -1)) runtime.headRefused = undefined;
    } else if (runtime.headRefused === undefined || refusal.position > runtime.headRefused.position || (refusal.position === runtime.headRefused.position && refusal.at >= runtime.headRefused.at)) {
      runtime.headRefused = refusal;
    }
    const fingerprint = witnessConfigFingerprint(runtime.config), origin = this.#originOf(runtime);
    if (this.#host.inspect) return;
    // Q2: no origin known yet: the record stays in memory only, and that is said (other processes cannot have it).
    if (refusal !== undefined && origin === undefined) { runtime.sideFilePending = Object.freeze({ kind: "record", reason: "NO_ORIGIN", url: runtime.config.url, verifierKey: runtime.config.verifierKey, recorded: false, publication: "unchanged" }); return; }
    // Q2 (Astra 20261213T000307Z): required. A failure keeps the local finding active and is said on the finding and in status;
    // nothing is replayed from memory later: only a fresh round records or clears it again (no resurrection).
    // Required, waited for asynchronously (never a blocking wait while connections are live); the round settles it before it reports.
    try {
    await this.#updateRequiredAsync((doc) => {
      // Under the side-file lock, on the doc as it is now (not this process's possibly stale copy).
      // W2-4: a record of the address this witness moved from is this witness's record too (refusalInForce): the ordinary
      // verified clearance clears it, and a new refusal replaces it.
      const matches = Object.entries(doc.witnesses).filter(([, e]) => refusalInForce(e, runtime.config) !== undefined);
      if (refusal === undefined) {
        const clear = matches.filter(([, e]) => this.#observedRound(refusalKey(e.verifierKey, refusalInForce(e, runtime.config)!), this.#roundNo + 1) <= (authorizingRound ?? -1));
        if (clear.length === 0) return undefined;
        const witnesses = { ...doc.witnesses };
        for (const [o] of clear) { const { headRefused: _old, ...rest } = witnesses[o]!; witnesses[o] = rest; }
        return { ...doc, witnesses };
      }
      const code = (refusal.error.detail as { code?: unknown } | undefined)?.code;
      const record = { code: typeof code === "string" ? code : refusal.error.code, message: refusal.error.message.slice(0, 1024), detectedAt: refusal.at, position: refusal.position, config: fingerprint };
      // A newer record (another process's, or a later one of ours) is never replaced by an older one.
      if (matches.some(([, e]) => e.headRefused!.position > record.position || (e.headRefused!.position === record.position && e.headRefused!.detectedAt > record.detectedAt))) return undefined;
      const witnesses = { ...doc.witnesses };
      for (const [o] of matches) { const { headRefused: _old, ...rest } = witnesses[o]!; witnesses[o] = rest; }
      const entry = witnesses[origin!] ?? { url: runtime.config.url, verifierKey: runtime.config.verifierKey, registered: runtime.registered };
      witnesses[origin!] = { ...entry, headRefused: record };
      { const key = refusalKey(runtime.config.verifierKey, record); this.#observed.set(key.slot, { record: key.record, round: refusal.round }); }
      return { ...doc, witnesses };
    });
      runtime.sideFilePending = undefined;
    } catch (error) {
      runtime.sideFilePending = pendingOf(runtime.config, refusal === undefined ? "clear" : "record", error);
    }
  }

  /**
   * Q2: a refusal or alarm returned to the caller says when this process could not record it in the side file (other processes
   * of this history may then not be refused, or not see the alarm, until they meet it themselves). Unchanged otherwise.
   */
  #noted(error: EngineError, runtime?: Runtime): EngineError {
    const all = this.#runtimes.map((r) => r.sideFilePending).filter((p): p is SideFilePending => p !== undefined);
    if (all.length === 0) return error;
    // Only the witness round's own codes are re-made with the note (a closed set: refusal-scan, MR-346); any other error stands as it is.
    if (!isNotedCode(error.code)) return error;
    const code: NotedCode = error.code;
    const detail = error.detail !== null && typeof error.detail === "object" ? error.detail as Record<string, unknown> : {};
    // Attributed to the witness the error is about (its runtime, or the URL it names), never to whichever failed first.
    const about = runtime?.config.url ?? (typeof detail.url === "string" ? detail.url : undefined) ?? /witness (\S+?):? /.exec(error.message)?.[1];
    const mine = all.find((p) => p.url === about);
    const clauses: string[] = [];
    for (const p of all) {
      const who = p === mine ? "it" : `the ${p.kind === "alarm" ? "split-view alarm" : p.kind === "clear" ? "verified clear" : "refusal"} of witness ${p.url}`;
      const why = `${p.reason}${p.code === undefined || p.code === "UNKNOWN" ? "" : `: ${p.code}`}`;
      // Release and durability are said only as observed (Astra 20261213T030808Z item 4).
      const ending = p.released === false ? ", the lock not released" : p.released === undefined ? ", its release not observed" : "";
      if (p.kind === "clear") {
        if (p.recorded === true) clauses.push(`the verified clear of witness ${p.url} was written into the side file ${this.#statePath} (its refusal is gone), but that update did not end cleanly (${why}${ending})`);
        else if (p.recorded === "uncertain") clauses.push(`the verified clear of witness ${p.url} may or may not have been written into the side file ${this.#statePath} (its replace could not be observed: ${why})`);
        else clauses.push(`the verified clear of witness ${p.url} could not be written into the side file ${this.#statePath} (${why}): the side file still holds its refusal until a later round clears it`);
        continue;
      }
      if (p.recorded === true) clauses.push(`${who} is recorded in the side file ${this.#statePath}, but that update did not end cleanly (${why}${ending})`);
      else if (p.recorded === "uncertain") clauses.push(`${who} may NOT be recorded in the side file ${this.#statePath} (its replace could not be observed: ${why})`);
      else clauses.push(`${who} is NOT recorded in the side file ${this.#statePath} (${why}), so other processes of this history may not be held back by it until they meet it themselves`);
    }
    const view = (p: SideFilePending) => Object.freeze({ ...p });
    const primary = mine ?? all.find((p) => p.kind !== "clear" && p.recorded !== true) ?? all[0]!;
    return new EngineError(code, `${error.message}; ${clauses.join("; ")}`, { ...detail, sideFile: view(primary), sideFiles: Object.freeze(all.map(view)) });
  }

  /** The first witness that refused to register the history (WITNESS_REJECTED) or denies a registration it signed. */
  #refused(): EngineError | undefined {
    for (const runtime of this.#runtimes) if (runtime.rejected !== undefined) return runtime.rejected;
    for (const runtime of this.#runtimes) if (runtime.denied !== undefined) return runtime.denied;
    return undefined;
  }

  /** The position a trusted source says the witness holds: this process's knowledge, else an owner-sealed cached answer. */
  #trustedPosition(runtime: Runtime, state: ReplayState): number | undefined {
    if (runtime.known !== undefined) return runtime.known.head?.position ?? 0;
    const cached = this.#sealedCached(runtime, state);
    if (cached === undefined) return undefined;
    if (cached.head !== null && !isPrefix(cached.head, state)) return undefined;
    return cached.head?.position ?? 0;
  }

  /**
   * The highest position that counts as witnessed (0 when unknown: the genesis is covered by registration): held by
   * `quorum` witnesses of the policy AND by the bound quorum of the bound witnesses (and the minimum's quorum of its own).
   */
  #witnessedPosition(state: ReplayState): number {
    let witnessed = Number.POSITIVE_INFINITY;
    for (const group of this.#groups) {
      const members = this.#runtimes.filter((runtime) => group.keys.has(runtime.config.verifierKey));
      if (members.length === 0) continue;
      // QUORUM-REFUSAL (Astra-Sec 20261109T121433Z, (a)): an actively refused member keeps its historical contribution,
      // min(last verified position, refused position - 1), and counts for nothing at or after the refused position. (The
      // write gate excludes it entirely.)
      const positions = members.map((runtime) => {
        const trusted = this.#trustedPosition(runtime, state) ?? 0, refused = this.#headRefusalOf(runtime);
        return refused === undefined ? trusted : Math.max(0, Math.min(trusted, refused.position - 1));
      }).sort((a, b) => b - a);
      witnessed = Math.min(witnessed, positions[Math.min(group.quorum, members.length) - 1] ?? 0);
    }
    return Number.isFinite(witnessed) ? witnessed : 0;
  }

  #unwitnessed(state: ReplayState): number {
    return Math.max(0, state.head.position - this.#witnessedPosition(state));
  }

  // ---- lifecycle hooks the store calls

  /**
   * After a successful append: records the policy on creation and, for an
   * owner-keyed writer, a coalesced marker for the new head; async mode wakes
   * the worker (sync mode: the async owner API submits before it returns).
   */
  afterAppend(created: boolean): void {
    if (!this.active || this.#host.inspect) return;
    let state: ReplayState | undefined;
    try { state = this.#state(); } catch { return; }
    if (state === undefined) return;
    // Called under the writer lock right after this handle's append: its own head is what later locked reads must contain.
    this.#trusted = Object.freeze({ hash: state.head.hash, position: state.head.position });
    if (created) {
      // The history id is known now: a side file left by another history at this path loses its witness state (its policy stays: stricter).
      // Q3 (Astra 20261213T000307Z): required; a failure is kept for the owner API, which reports it as a finding of the
      // committed creation (never by failing the append, which has committed).
      // Under the history's writer lock (a synchronous boundary): one attempt, never a wait; when the side file's lock is held the
      // write is staged and settled outside the writer lock, before the creation resolves (settleCreationPolicy).
      if (this.#explicit !== undefined) {
        try { this.#updateRequiredOnce((doc) => ({ ...doc, policy: storedPolicyOf(this.#explicit!) })); }
        catch (error) {
          this.#creationPolicyFailure = error;
          // The base the deferred write is staged against: the side file's own policy as it is now (read without the lock, which
          // another process holds). Unknown when it cannot be read: then the deferred write is never made blindly.
          try {
            const doc = readWitnessState(this.#statePath);
            this.#creationPolicyBase = { known: true, policy: doc.policy, historyId: doc.historyId };
            if (doc.historyId !== undefined) this.#replaceableHistoryIds.add(doc.historyId); // seen before the deferred write
          }
          catch { this.#creationPolicyBase = { known: false }; }
        }
      }
      this.#load();
    }
    if (!this.#ownerKeyed(state)) return;
    const head = state.head;
    this.#update((doc) => ({ ...doc, pending: [...doc.pending.filter((item) => item.kind !== "statement" || item.statements !== undefined), { kind: "statement", head: Object.freeze({ hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }) }] }));
    if (this.#policy!.mode === "async") this.#schedule(0);
  }

  // ---- network view

  /**
   * Asks every witness (in parallel) for its latest head of this history,
   * verifies the answers and compares them with the file. Answers younger than
   * `cacheMs` from this process are reused unless `force`. Throws the alarm on
   * rollback / split view evidence from ANY witness, and
   * WITNESS_UNAVAILABLE when fewer than `n - quorum + 1` witnesses answered.
   * Success lifts the `requireOnOpen` gate.
   */
  async check(options: Readonly<{ force?: boolean }> = {}): Promise<WitnessView> {
    if (!this.active) return Object.freeze({ consulted: 0, required: 0, witnesses: Object.freeze([]) });
    if (this.#alarm !== undefined) throw this.#alarm;
    const state = this.#state();
    if (state === undefined) return Object.freeze({ consulted: 0, required: 0, witnesses: Object.freeze([]) });
    // MR-195, MR-212: an in-process answer is reused only while both clocks say it is younger than cacheMs.
    const now = monoNow(), wall = wallNow(), cacheMs = this.#policy!.cacheMs;
    const freshRef = this.#freshBindingRef;
    const checked = this.#runtimes.slice();
    const round = ++this.#roundNo;
    this.#observeRecords(round);
    let answersOf: (boolean | undefined)[] = [], blocked: EngineError | undefined;
    const waiting: WaitingRotation = new Map();
    const registration = commandRegistration(options), unregistered: UnregisteredWitnesses | undefined = registration === undefined ? undefined : new Map();
    const side = this.#doc; // as read at the start of this round, before anything is asked
    const cached = checked.map((runtime) => freshRef === undefined && options.force !== true && runtime.known !== undefined && now - runtime.known.mono < cacheMs && wall - runtime.known.at < cacheMs && this.#processLacks(runtime, state) === undefined);
    // Any exit of this round waits for the side writes it started (Astra 20261213T043836Z: alarm settlement).
    try {
      const answers = await Promise.all(checked.map((runtime, i) => cached[i] ? Promise.resolve(true) : this.#refresh(runtime, waiting, unregistered)));
      if (registration !== undefined && unregistered!.size > 0) await this.#registerCounted(registration, unregistered!, side, checked, answers, waiting);
      if (waiting.size > 0 && completesRotation(options) && this.#host.leavesKeyChange?.() !== true) await this.#completeCounted(waiting, checked, cached, answers);
      // The one way to answer without a known head: the publication of the prepared rotation was refused (#refresh).
      if (checked.some((runtime, i) => answers[i] === true && runtime.known === undefined)) blocked = this.#publicationBlocked;
      // QUORUM-REFUSAL-02: only an answer this check actually verified is fresh for the write gate (a cached one is not).
      checked.forEach((runtime, i) => { if (cached[i]) return; runtime.lastAttemptFailed = answers[i] !== true; if (answers[i] === true) runtime.verifiedRound = round; });
      const latest = this.#state();
      this.refreshBinding(latest);
      if (freshRef !== this.#freshBindingRef) throw unavailable("the signed witness binding changed during the witness check", { reason: "NOT_CHECKED", statePath: this.#statePath });
      answersOf = answers;
    } catch (error) {
      await this.#settleSideWrites();
      const recovered = this.#takeRecoveryFailure();
      throw recovered ?? error;
    }
    await this.#settleSideWrites();
    const answers = answersOf;
    { const recovered = this.#takeRecoveryFailure(); if (recovered !== undefined) { this.#persistKnowledge(); throw recovered; } }
    if (this.#alarm !== undefined) { this.#persistKnowledge(); throw this.#alarm; }
    this.#assertKnown(this.#state() ?? state);
    this.#assertProcess(this.#state() ?? state);
    this.#persistKnowledge();
    // A witness that denies a registration it signed (or refused one) cannot confirm anything: the check fails with that
    // finding, whatever the quorum (the `requireOnOpen` gate stays closed, owner writes refuse).
    const refused = this.#refused();
    if (refused !== undefined) throw refused;
    // Answers from this call, or from this process within cacheMs on both clocks (MR-212: withinWindow, judged at the start
    // of the call). A witness that fails now does not erase what it said a moment ago.
    const coverage = this.#coverage((runtime) => {
      const i = checked.indexOf(runtime);
      if (runtime.known === undefined) return false;
      if (i >= 0 && !cached[i] && answers[i] === true) return true;
      return (freshRef === undefined || answers[i] === true) && withinWindow(runtime.known, now, wall, cacheMs);
    });
    const { consulted, required } = coverage;
    if (!coverage.ok) {
      // f24 (Windows only in practice): the witness holds the prepared rotation and its publication was refused here. That
      // refusal is the finding, as in a submission round; the witness did answer.
      if (blocked !== undefined) throw blocked;
      const errors = this.#runtimes.map((runtime) => runtime.lastError).filter((error) => error !== undefined);
      // An answer that does not verify (a missing or wrong signed latest note: possibly a replayed older answer,
      // docs/reference/witness-protocol.md §9.8) is named as the cause before plain unavailability: owner writes refuse on it.
      const cause = errors.find((error) => error.code === "WITNESS_INVALID_RESPONSE") ?? errors[0];
      const invalid = cause?.code === "WITNESS_INVALID_RESPONSE";
      // A witness that holds the head of the prepared rotation did answer: the refusal says so while the file lacks that head.
      const file = this.#state(), pending = !invalid && file !== undefined && [...waiting.values()].some((record) => !isPrefix(record.head, file));
      const leftOut = [...waiting.keys()].filter((runtime) => this.#headRefusalOf(runtime) !== undefined).map((runtime) => runtime.config.url);
      const found = invalid ? "the remote witnesses a check needs did not give a verifiable answer (an answer that does not verify may be an older one replayed to hide a rollback)"
        : pending ? "a remote witness holds the head of a prepared owner key rotation that this history does not hold yet" : "the remote witnesses a check needs did not answer";
      throw unavailable(`${found}: ${coverage.short} (${errors.map((error) => error.message).join("; ") || "no answer"})`,
        { reason: invalid ? "INVALID_ANSWER" : pending ? "ROTATION_PENDING" : "UNREACHABLE", consulted, required, errors: errors.map(errorView), ...(cause === undefined ? {} : { cause: cause.code }),
          ...(pending && leftOut.length > 0 ? { headRefused: Object.freeze(leftOut) } : {}) });
    }
    this.#pendingOpen = undefined;
    this.#freshBindingRef = undefined;
    this.#openChecked = true;
    PROCESS_ALARMS.delete(this.#viewKey() ?? "");
    const ended = this.status();
    // MR-195 (f23): the renewal decides from this check's own answers, here, as the check ends: each counted answer was
    // verified by this check and received at most the in-process window (#processCovers) before this reading.
    // MR-212: the age is taken on both clocks here (withinWindow): a suspend between an answer and this point ages it
    // (refused), a backward wall-clock step does not make it younger. Time spent inside the check (a slow second witness,
    // the side-file write above) is counted; nothing after it is.
    const decidedAt = monoNow(), decidedWall = wallNow(), window = Math.max(this.#policy!.cacheMs, 1000), endState = this.#state();
    const current = (runtime: Runtime): boolean => {
      const i = checked.indexOf(runtime);
      return i >= 0 && !cached[i] && answers[i] === true && runtime.known !== undefined && withinWindow(runtime.known, decidedAt, decidedWall, window);
    };
    const established = (endState === undefined || !this.#runtimes.some((runtime) => current(runtime) && runtime.known!.head !== null && !isPrefix(runtime.known!.head, endState))) &&
      this.#coverage(current).ok;
    const view: WitnessView = Object.freeze({ consulted, required, witnesses: ended.witnesses });
    CHECK_DECISIONS.set(view, Object.freeze({ established, status: ended }));
    return view;
  }

  /**
   * Ask one witness; on success `known`/`epochs` are current. When the witness
   * does not know the history: a witness the history binds with its own signed
   * REGISTERED receipt is contradicting its signature (`denied`, never
   * re-registered: that would hide the loss); otherwise the genesis is
   * registered when this store can sign. `waiting`: a check collects here who holds a prepared rotation's head (#reconcile);
   * `unregistered`: an owner command's check, who is bound without a receipt and does not know the history (#registerCounted).
   */
  async #refresh(runtime: Runtime, waiting?: WaitingRotation, unregistered?: UnregisteredWitnesses): Promise<boolean> {
    const state = this.#state();
    if (state === undefined) return false;
    const historyId = state.eventHistoryHashes[0]!;
    try {
      if (runtime.rejected !== undefined) throw runtime.rejected;
      if (runtime.client.origin === undefined) await runtime.client.checkpoint();
      const info = await runtime.client.history(historyId);
      if (info === undefined) {
        if (boundRegistrationOf(state, runtime.config.verifierKey) !== undefined) {
          // A 404 is unsigned: first see whether the witness now shows a log that is not an extension of the one it showed
          // before (a split view, sticky), then take the denial as what it is.
          await runtime.client.checkpoint();
          this.#assertNotDenied(runtime, state);
        }
        const bound = this.#isBound(runtime, state), counted = bound ? unregistered?.get(runtime) : undefined;
        const ownerKeyed = this.#ownerKeyed(state) || counted !== undefined;
        if (!ownerKeyed && (bound || this.#minimumRequires(runtime))) {
          // A bound witness without a registration receipt in its binding (bound while unreachable): its 404 is unsigned
          // and cannot be told from a forged one, so for a reader it is no answer at all (the availability policy applies).
          // An owner-keyed process registers instead, and the registration's signed latest note is the answer.
          if (bound) unregistered?.set(runtime, undefined);
          throw this.#unsignedNotRegistered(runtime);
        }
        let held: Readonly<{ hash: ContentHash; position: number }> | null = null;
        if (ownerKeyed) held = await this.#registerGenesis(runtime, state, counted?.token);
        if (held !== null) {
          // The 404 is unsigned; the registration answer's signed latest note (over our nonce) names a head: ask again and
          // judge that answer (a witness that keeps denying a history it signed a head for gives no usable answer).
          const again = await runtime.client.history(historyId);
          if (again === undefined) {
            throw new EngineError("WITNESS_INVALID_RESPONSE", `witness ${runtime.config.url} answers that it does not know history ${historyId}, but its signed latest note holds a head at position ${held.position} for it`,
              { url: runtime.config.url, reason: "LATEST_NOTE_MISMATCH" });
          }
          this.#adopt(runtime, again);
          return true;
        }
        runtime.epochs = Object.freeze([Object.freeze({ fromPosition: 0, keys: ownerKeysAt(state, 0) })]);
        this.#learn(runtime, null);
        runtime.lastError = undefined;
        return true;
      }
      try { this.#adopt(runtime, await this.#reconciled(runtime, info, waiting)); } catch (error) {
        // The history or its pending rotation record could not be read just now. Who can put an older copy back can cause that too: the
        // verified head is shared, so that no other handle goes on answering without it once the files can be read again.
        if (info.latest && error instanceof EngineError && error.code === "READ_UNAVAILABLE") this.#shareLacked(runtime, info.latest.head, state);
        throw error;
      }
      return true;
    } catch (error) {
      if (isPublicationBlocked(error)) { this.#publicationBlocked ??= error; return true; }
      // MR-481: a side file that cannot be read (the stored checkpoint's lookup, witness-client.ts #observe) is not a witness
      // that did not answer: it is never weighed against the availability policy; the round refuses, named.
      if (error instanceof EngineError && error.code === "WITNESS_UNREADABLE") throw error;
      if (error instanceof EngineError && waiting?.has(runtime) === true) { runtime.lastError = error; return false; } // an answer, not a failure
      this.#failed(runtime, error);
      return false;
    }
  }

  #minimumRequires(runtime: Runtime): boolean {
    return this.#minimum?.witnesses.some(w => w.verifierKey === runtime.config.verifierKey) === true;
  }

  /** A bound witness's unsigned "not registered" answer, which a reader cannot count (docs/reference/witness-operations.md §6.1). */
  #unsignedNotRegistered(runtime: Runtime): EngineError {
    if (this.#minimumRequires(runtime)) return unavailable(
      `witness ${runtime.config.url} in the operator's minimum policy returned an unsigned answer. An owner must register the history and obtain a verified answer before this witness counts.`,
      { url: runtime.config.url, reason: "UNSIGNED_NOT_REGISTERED" });
    return unavailable(`witness ${runtime.config.url} answers "not registered" (an unsigned answer) for a history that binds it without its signed registration receipt; that cannot be told from a forged answer, so it does not count as an answer: run irontrellis witness add ${runtime.config.url} --verifier-key <key> again while the witness is reachable to record the receipt`,
      { url: runtime.config.url, reason: "UNSIGNED_NOT_REGISTERED" });
  }

  /** A verified history answer: the runtime's registration, epochs and equivocation count; its latest judged against the file, then learned. */
  #adopt(runtime: Runtime, info: WitnessHistoryInfo): void {
    runtime.denied = undefined;
    runtime.registered = true;
    this.#recordRejection(runtime, undefined);
    // Recorded equivocations are evidence about the owner key (verify notes them), not about this file: the prefix check decides.
    runtime.equivocations = info.equivocations;
    runtime.supersedes = info.supersedes;
    runtime.epochs = info.epochs;
    this.#judge(runtime, info.latest?.head ?? null);
    this.#learn(runtime, info.latest?.head ?? null);
    this.#hold(runtime, info.latest);
    runtime.lastError = undefined;
  }

  /** Remembers a verified head the witness holds that is a prefix of the file: the last good head (L) of a later supersede. */
  #hold(runtime: Runtime, witnessed: RemoteWitnessedHead | null | undefined): void {
    if (witnessed === null || witnessed === undefined) return;
    const state = this.#state();
    if (state === undefined || !isPrefix(witnessed.head, state)) return;
    if (runtime.held === undefined || runtime.held.head.position <= witnessed.head.position) runtime.held = Object.freeze({ head: witnessed.head, receipt: witnessed.receipt });
  }

  /**
   * A verified witness answer whose latest head is not a prefix of the file, before it is judged (docs/reference/witness-operations.md §7.1,
   * §7.4): when it is exactly the head of the OUTSTANDING prepared rotation, that rotation is completed (appended) instead
   * of raising a rollback alarm; when the history holds a pre-rotated rotation the witness has not recorded, the witness's
   * chain is superseded from the last good head. Either way the witness is asked again. Otherwise the answer is returned
   * as it is (and judged: the alarm).
   */
  async #reconciled(runtime: Runtime, info: WitnessHistoryInfo, waiting?: WaitingRotation): Promise<WitnessHistoryInfo> {
    const head = info.latest?.head;
    if (head === undefined) return info;
    // This process's own two-phase rotation may be about to append the head the witness already holds: wait for it.
    if (this.#preparing !== undefined && !isPrefix(head, this.#state() ?? info as never)) await this.#preparing;
    const state = this.#state();
    if (state === undefined || isPrefix(head, state)) return info;
    runtime.epochs = info.epochs;
    if (!(await this.#reconcile(runtime, head, waiting))) return info;
    return (await runtime.client.history(state.eventHistoryHashes[0]!)) ?? info;
  }

  /** See `#reconciled`: true when the file or the witness changed so that `head` should now be judged again. */
  async #reconcile(runtime: Runtime, head: StatementHead, waiting?: WaitingRotation): Promise<boolean> {
    if (this.#host.inspect) return false;
    const state = this.#state();
    if (state === undefined) return false;
    const record = this.#outstanding(state);
    if (record !== undefined && sameHead(record.head, head) && record.head.canonicalTime === head.canonicalTime) {
      // Its staged keys must still be there: a record replayed after its rotation was aborted never rotates to a lost key.
      // The store looks at them again under the writer lock, right before the append (store.ts #completePending).
      const lost = (): boolean => {
        const missing = pendingRotationKeysProblem(this.#host.path, record);
        if (missing !== undefined) runtime.supersedeFailure = `the witness holds the head of the prepared rotation ${this.#pendingPath}, but ${missing.reason}; it is not appended ${missing.gone
          ? "(a rotation to a key nobody holds). Restore the staged key files. If they are lost, keep this copy and its side files: docs/reference/witness-operations.md, 'Recovering from a detected rollback', has the steps and their conditions"
          : "until that file can be used. Nothing was removed: put the file right, then run irontrellis witness sync"}`;
        return missing !== undefined;
      };
      if (lost()) return false;
      const left = this.#host.leavesKeyChange?.() === true;
      if (left || (waiting !== undefined && this.#pendingOpen !== undefined)) {
        // The gate is closed: one witness's answer is not the policy's count. The check completes the rotation, once, when
        // enough witnesses answered it (#completeCounted); until then this witness is one that waits, not one that failed.
        // A handle that leaves the key change alone (`left`) completes nothing, whatever its gate.
        waiting?.set(runtime, record);
        const refused = this.#headRefusalOf(runtime);
        throw unavailable(`witness ${runtime.config.url} holds the head of the owner key rotation prepared at position ${record.head.position}, which this history does not hold yet; ${refused === undefined
          ? "the rotation is completed by an owner command (irontrellis witness sync) once enough witnesses answer"
          : `it refused an earlier head statement (${refused.code} at position ${refused.position}) and is left out of the count until it accepts one, so its answer completes nothing`}`,
          { url: runtime.config.url, reason: "ROTATION_PENDING", position: record.head.position });
      }
      const recorded = await this.#host.completePending(record);
      if (recorded === undefined) {
        const file = this.#state();
        if (file !== undefined && !isPrefix(record.head, file)) lost(); // refused under the lock for its staged keys: the alarm names them
        return false;
      }
      await this.#completedPending(record);
      return true;
    }
    return this.#supersede(runtime, head);
  }

  /**
   * The prepared rotation of an interrupted key change, found by a check while the `requireOnOpen` gate is closed
   * (docs/reference/witness-operations.md §7.1). `waiting`: the witnesses whose verified answer of this round names exactly the head after it.
   * Only for a check that asks for it (rotationCompletingCheck, owner-state.ts: the command line's owner commands); every other check refuses.
   * The store appends that one record when those witnesses and the ones that confirmed this copy in this round are enough by
   * the policy's own count (a remembered answer does not count here) and nothing found forbids it (an alarm, a denial, a
   * remembered head refusal of the witness). It signs nothing: the owner signed the rotation when it was prepared. The gate
   * stays closed for everything else; the witnesses that waited are asked again, and the check is judged as always.
   */
  async #completeCounted(waiting: WaitingRotation, checked: readonly Runtime[], cached: readonly boolean[], answers: boolean[]): Promise<void> {
    const state = this.#state();
    // The write guard refuses an append after an alarm, a denial or a head refusal as well (guardWrite); here nothing is even tried.
    const record = [...waiting].find(([runtime]) => this.#headRefusalOf(runtime) === undefined)?.[1];
    if (record === undefined || state === undefined || this.#alarm !== undefined || this.#refused() !== undefined) return;
    // A gate closed because the signed witness requirement changed under an open handle is not this case: nothing is completed there.
    if (this.#freshBindingRef !== undefined) return;
    const holds = (runtime: Runtime): boolean => sameHead(waiting.get(runtime)?.head, record.head);
    const confirms = (runtime: Runtime): boolean => { const i = checked.indexOf(runtime); return i >= 0 && !cached[i] && answers[i] === true && runtime.known !== undefined; };
    if (!this.#coverage((runtime) => holds(runtime) || confirms(runtime)).ok) return;
    this.#countedRotation = record;
    try {
      if (await this.#host.completePending(record) !== undefined) await this.#completedPending(record);
    } catch (error) {
      if (isPublicationBlocked(error)) throw error;
      for (const runtime of waiting.keys()) this.#failed(runtime, error);
      return;
    } finally { this.#countedRotation = undefined; }
    await Promise.all(checked.map(async (runtime, i) => { if (waiting.has(runtime)) answers[i] = await this.#refresh(runtime, new Map()); }));
  }

  /**
   * Witnesses that the signed binding names without a receipt (bound while they were away) and that say they do not know this history,
   * found by a check of the command line's owner commands (commandRegistration, owner-state.ts) on a handle without the owner key.
   * That answer is unsigned and counts for nothing; what counts is the witness's signed answer to the registration, as for an owner's
   * handle. Registered only when the command holds an owner key in force, nothing found speaks against this copy, the side file
   * does not say that this witness knew the history before, and the policy needs these witnesses and has enough with them.
   */
  async #registerCounted(registration: CommandRegistration, unregistered: UnregisteredWitnesses, side: WitnessStateDoc | undefined, checked: readonly Runtime[], answers: boolean[], waiting: WaitingRotation): Promise<void> {
    const state = this.#state();
    if (state === undefined || this.#alarm !== undefined || this.#refused() !== undefined || this.#freshBindingRef !== undefined || this.#fileProblem(state) !== undefined) return;
    const knew = (runtime: Runtime): boolean => Object.values(side?.witnesses ?? {}).some((entry) =>
      entry.verifierKey === runtime.config.verifierKey && (entry.registered || entry.latest !== undefined || entry.held !== undefined));
    const found = [...unregistered.keys()].filter((runtime) => !knew(runtime));
    const answered = (runtime: Runtime): boolean => answers[checked.indexOf(runtime)] === true;
    if (this.#coverage(answered).ok || !this.#coverage((runtime) => answered(runtime) || found.includes(runtime)).ok) return;
    const signer = registration.signer(), given = registration.given === undefined ? undefined : normalizeWitnessConfig(registration.given);
    if (signer === undefined || !ownerKeyInForce(state, state.head.position + 1, signer)) return;
    for (const runtime of found) {
      const named = given !== undefined && given.verifierKey === runtime.config.verifierKey && given.url === runtime.config.url;
      unregistered.set(runtime, named && given.token !== undefined ? { token: given.token } : {});
      answers[checked.indexOf(runtime)] = await this.#refresh(runtime, waiting, unregistered);
    }
  }

  /** The prepared rotation record when it is OUTSTANDING against `state` (docs/reference/witness-operations.md §7.1), else `undefined`. */
  #outstanding(state: ReplayState, reporting = false): PendingRotationRecord | undefined {
    if (!pendingRotationRecordPresent(this.#pendingPath)) return undefined; // MR-477: a record that cannot be examined refuses
    const record = readPendingRotation(this.#pendingPath);
    if (record === undefined || record === null) return undefined;
    const judged = reporting || this.#host.inspect ? assessPendingRotation(state, record) : judgePendingRotation(state, record);
    return judged.status === "OUTSTANDING" ? record : undefined;
  }

  /** After a recovered prepared rotation was appended: its old-key statement for head r (previous r - 1) is queued for every witness. */
  async #completedPending(record: PendingRotationRecord): Promise<void> {
    tellOperator(`irontrellis: an earlier owner key change, prepared at position ${record.head.position}, was completed first and is recorded now (event ${record.event.id})\n`);
    const statements: Record<string, SignedHeadStatement> = {};
    for (const runtime of this.#runtimes) {
      const origin = this.#originOf(runtime);
      if (origin !== undefined) statements[origin] = record.statement;
    }
    const head = Object.freeze({ hash: record.head.hash, position: record.head.position, canonicalTime: record.head.canonicalTime });
    // Q2: the recovered rotation's old-key statement is required in the side file. Astra 20261213T043836Z decisions 1 and 2: the
    // wait is asynchronous (the store released its writer lock after the append), the queue is read under the side file's lock
    // (another writer's items kept, this statement never queued twice), and a failure is reported by the call that recovered it.
    const item: PendingStatement = Object.freeze({ kind: "statement", head, ...(Object.keys(statements).length === 0 ? {} : { statements }) });
    const stagedFor = this.#historyId();
    try {
      await this.#updateRequiredAsync((doc, raw) => {
        if (stagedFor === undefined) throw new EngineError("WITNESS_STATE_CONFLICT", `the recovered rotation's old-key statement is not written into the witness side file ${this.#statePath}: the history could not be read when it was staged`,
          { reason: "HISTORY_CHANGED", phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
        this.#assertStagedHead(stagedFor, head, raw, "the recovered rotation's old-key statement");
        const kept = doc.pending.filter((p) => p.kind !== "statement" || p.statements !== undefined);
        if (kept.some((p) => p.kind === "statement" && p.statements !== undefined && sameHead(p.head, head))) return kept.length === doc.pending.length ? undefined : { ...doc, pending: kept };
        return { ...doc, pending: [...kept, item] };
      });
    } catch (error) {
      const failure = requiredSideFileFailure(error, "the recovered rotation's old-key statement");
      recoveredRotations.set(failure, Object.freeze({ eventId: record.event.id, position: record.head.position as U53 }));
      this.#recoveryFailures.push(failure);
    }
  }

  /**
   * docs/reference/witness-operations.md §7.4, the client side: the witness's latest head `head` is not a prefix of the file, and the history
   * holds a pre-rotated rotation at r the witness has not recorded. The last head L this history knows the witness held
   * on its chain (a verified receipt from this process or the side file, a prefix of the file, before r) and the
   * rotation's old-key statement for r with `previous = L` (the chain, signed under the writer lock) go to the witness,
   * which supersedes every head it holds after L. Anything short of that (no such rotation, not pre-rotated, L unknown, a
   * refusal) returns false: the caller fails closed.
   */
  async #supersede(runtime: Runtime, head: StatementHead): Promise<boolean> {
    const fail = (why: string): false => { runtime.supersedeFailure = why; return false; };
    const state = this.#state();
    if (state === undefined) return false;
    const historyId = state.eventHistoryHashes[0]!;
    const rotation = this.#pendingRotationsOf(runtime, state)[0];
    if (rotation === undefined) return fail("the history holds no owner key rotation this witness has not recorded");
    if (epochAt(state, rotation.r)?.nextKeyDigests === undefined) {
      return fail(`the rotation at position ${rotation.r} is not pre-rotated (the owner keys it replaced had no next-key commitment), so it cannot override heads the old key signed`);
    }
    const last = this.#lastGood(runtime, state, rotation.r - 1)?.head ?? await this.#askLastGood(runtime, state, rotation.r);
    if (typeof last === "string") return fail(`this history knows no head the witness held on its chain before the rotation (no verified receipt in this process or the side file), and ${last}`);
    const chain = await this.#underLock(async (locked) => {
      if (!isPrefix(last, locked) || locked.head.position < rotation.r || locked.eventHistoryHashes[rotation.r] !== rotation.rotationHead.hash) return undefined;
      const signer = this.#signerAt(locked, rotation.r);
      if (signer === undefined) return null;
      return signHeadStatement(signer, Object.freeze({
        version: HEAD_STATEMENT_VERSION, historyId, domain: locked.genesis.domain as never, head: headAt(locked, rotation.r),
        previous: Object.freeze({ hash: last.hash, position: last.position }),
      }));
    });
    if (chain === undefined) return fail("the history changed while the supersede was prepared");
    if (chain === null) return fail(`KEY_UNAVAILABLE: no owner key in force at position ${rotation.r} is available to sign the chain statement (keep the retired key file <history>.owner-key.<keyId>.retired.json beside the history)`);
    if (chain.statement.previous !== null && !ownerKeysAt(state, rotation.r).some((key) => key.keyId === chain.keyId)) {
      // A chain by a recovery signer (SCOPING-03): only from L = previousHead, and only to a witness that accepts it.
      if (last.position !== rotation.r - 1) {
        return fail(`the last head this witness is known to hold on this history (position ${last.position}) is not the head the recovery at ${rotation.r} extends; a recovery signed only by committed next keys supersedes only from there (RECOVERY_SUPERSEDE_GAP). Recover from a copy of the history at the last head the witnesses held, or with a surviving current owner key`);
      }
      try { await this.#requireRecoverySigner(runtime); } catch (error) { return fail(messageOf(error)); }
    }
    const result = await runtime.client.keyEvent(historyId, { event: rotation.event, previousHead: rotation.previousHead, eventHead: rotation.rotationHead, chain });
    if (result.kind !== "ACCEPTED") return fail(`the witness refused the supersede: ${result.kind === "REJECTED" ? `${result.code}: ${result.message}` : result.kind}`);
    runtime.epochs = result.epochs;
    runtime.supersedeFailure = undefined;
    return true;
  }

  /**
   * The last good head L for a supersede: the newest verified head the witness held that is a prefix of `state` at or before
   * `before`. A receipt for a later head (the rotation's own, which anyone may deliver) still names one: a witness records a
   * head only as the successor of the head it held, so the `previous` of the statement in that receipt was held there too.
   */
  #lastGood(runtime: Runtime, state: ReplayState, before: number): Held | undefined {
    const candidates: Held[] = [];
    if (runtime.held !== undefined) candidates.push(runtime.held);
    const stored = this.#storedHeld(runtime, state);
    if (stored !== undefined) candidates.push(stored);
    for (const { head, receipt } of [...candidates]) {
      const previous = head.position > before && receipt.entry.kind === "HEAD" ? receipt.entry.signedStatement.statement.previous : null;
      if (previous !== null && isPrefix(previous, state)) candidates.push(Object.freeze({ head: headAt(state, previous.position), receipt }));
    }
    return candidates
      .filter((candidate) => candidate.head.position <= before && isPrefix(candidate.head, state) && state.events[candidate.head.position]?.timestamp === candidate.head.canonicalTime)
      .sort((a, b) => b.head.position - a.head.position)[0];
  }

  /**
   * L when this history has no receipt that names one (a new machine, a lost side file): the witness is asked for the head it
   * holds at the rotation's position, and L is the head that head's statement extends. The answer counts only with a receipt
   * that verifies (the client's checks), for a statement an owner key in force there signed, whose `previous` is a head of
   * this history before the rotation. Anything else returns the reason, nothing is guessed, and the caller fails closed.
   */
  async #askLastGood(runtime: Runtime, state: ReplayState, r: number): Promise<StatementHead | string> {
    let held: Awaited<ReturnType<RemoteWitness["head"]>>;
    try {
      held = await runtime.client.head(state.eventHistoryHashes[0]!, r);
    } catch (error) {
      if (error instanceof EngineError && error.code === "WITNESS_SPLIT_VIEW") throw error;
      return `the witness's answer about its head at the rotation's position ${r} cannot be used: ${messageOf(error)}`;
    }
    if (held === undefined) return `the witness holds no head at the rotation's position ${r} that would name one`;
    const signed = (held.receipt.entry as unknown as { signedStatement: SignedHeadStatement }).signedStatement;
    if (!verifySignedHeadStatement(signed, (position) => ownerKeysAt(state, position)).ok) return `the statement the witness holds at the rotation's position ${r} is not signed by an owner key in force there`;
    const { previous } = signed.statement;
    if (previous === null) return `the head at the rotation's position ${r} is the first head the witness held`;
    if (previous.position >= r || !isPrefix(previous, state)) return `the head the witness held before the rotation's position ${r} (position ${previous.position}) is not a head of this history`;
    return headAt(state, previous.position);
  }

  /** The side file's HEAD receipt for this witness, when it verifies with the configured key and names a head of this history. */
  #storedHeld(runtime: Runtime, state: ReplayState): Held | undefined {
    const origin = this.#originOf(runtime);
    const receipt = origin === undefined ? undefined : (this.#readDoc() ?? this.#doc)?.witnesses[origin]?.held;
    if (receipt === undefined || !verifyWitnessReceipt(receipt, [runtime.config.verifierKey]).ok) return undefined;
    if (runtime.client.origin !== undefined && receipt.witness.origin !== runtime.client.origin) return undefined;
    const entry = receipt.entry as unknown as Record<string, unknown>;
    if (entry.kind !== "HEAD" || entry.historyId !== state.eventHistoryHashes[0]) return undefined;
    const head = (entry.signedStatement as SignedHeadStatement).statement.head;
    return Object.freeze({ head: Object.freeze({ hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }), receipt });
  }

  /** Local rotations a witness has not recorded (by what this process knows of its epochs), in history order. */
  #pendingRotationsOf(runtime: Runtime, state: ReplayState): readonly LocalRotation[] {
    const epochs = runtime.epochs ?? [];
    return localRotations(state).filter((rotation) => !recordedBy(epochs, rotation));
  }

  /** The same events for a report. A witness that holds the event's head on this history needs no statement for it any more (`#bringUp`). */
  #pendingDetailsOf(runtime: Runtime, state: ReplayState, latest: StatementHead | null | undefined): readonly PendingWitnessRotation[] {
    const has = (keys: OwnerKeyEpoch["keys"], key: OwnerKeyEpoch["keys"][number]): boolean => keys.some((other) => other.keyId === key.keyId && other.credential === key.credential);
    const held = latest !== null && latest !== undefined && isPrefix(latest, state) ? latest.position : -1;
    const now = state.ownerKeyEpochs.at(-1)!.keys;
    return Object.freeze(this.#pendingRotationsOf(runtime, state).map(({ r }) => {
      const before = epochAt(state, r)!, after = epochAt(state, r + 1)!;
      return Object.freeze({
        position: r, kind: ownerKeyRotationKind(before, after), retired: Object.freeze(before.keys.filter((key) => !has(after.keys, key)).map((key) => key.keyId)),
        signer: held >= r || before.keys.some((key) => has(now, key)) ? "IN_FORCE" as const : "RETIRED" as const,
      });
    }));
  }

  /**
   * A "not registered" answer from a witness the history binds with a REGISTERED
   * receipt signed by that witness's key contradicts signed evidence: data loss at
   * the witness (a data directory restored from before the registration, or lost)
   * or an attacker in the path answering for it. Throws the denial (kept on the
   * runtime until the witness answers with the history again).
   */
  #assertNotDenied(runtime: Runtime, state: ReplayState): void {
    const registration = boundRegistrationOf(state, runtime.config.verifierKey);
    if (registration === undefined) return;
    runtime.denied = new EngineError("WITNESS_INVALID_RESPONSE",
      `witness ${runtime.config.url} denies a registration it signed: it answers that it does not know history ${state.eventHistoryHashes[0]}, but the history binds it with its own signed REGISTERED receipt (leaf ${registration.index}). Either the witness lost data (its data directory was restored from before the registration, or lost) or an attacker in the path is answering for it; it cannot vouch for this history until that is resolved`,
      { url: runtime.config.url, reason: "REGISTRATION_DENIED", registrationIndex: registration.index });
    throw runtime.denied;
  }

  /**
   * Registers the genesis. A refusal (4xx: UNAUTHORIZED, INVALID_GENESIS,
   * UNSUPPORTED_FORMAT, …) is permanent for this configuration: kept as the
   * runtime's `rejected` state (owner-keyed writes refuse WITNESS_REJECTED until
   * the policy for the witness changes). Unavailability (5xx, including 503
   * HISTORY_LIMIT_REACHED, 408, 429, network) stays transient.
   */
  /** MR-460: why a side-file token may not be sent for `runtime` here (undefined: it may; always undefined off Windows). */
  #registrationRefusal(runtime: Runtime): string | undefined {
    if (!profileRuleApplies()) return undefined;
    // The Coordinator's rule: in-profile AND confirmed. A side file whose text a host supplied has no handle to confirm.
    return this.#loadReading !== undefined ? this.#loadReading.why : "could not be confirmed as read from inside your profile folder (its text was not read through a handle this process checked)";
  }

  async #registerGenesis(runtime: Runtime, state: ReplayState, given?: string): Promise<Readonly<{ hash: ContentHash; position: number }> | null> {
    if (runtime.rejected !== undefined) throw runtime.rejected;
    // MR-458 (a), MR-457 (Windows): the registration is the one request that carries a token (authorization: Bearer,
    // witness-client.ts #call, register). A token the side file gives (not the caller's policy, not the operator's out-of-band
    // minimum) goes to a URL the same file names, and where file modes mean nothing another account that can write the history's
    // folder could plant or edit that file. So such a token is sent only when the side file passes the profile rule (inside this
    // account's profile folder, no link, junction or network path); else the registration is refused before it is sent. Readers
    // never register, so they open as before. Off Windows: unchanged.
    // MR-460: the side-file token as the read that built this policy gave it (the document in memory may since have been
    // replaced by a later write through the side file's name).
    const sideToken = this.#loadSideTokens.get(runtime.config.verifierKey);
    if (given === undefined && runtime.config.token !== undefined && runtime.config.token === sideToken && this.#minimum?.witnesses.find((w) => w.verifierKey === runtime.config.verifierKey)?.token !== sideToken) {
      // MR-460: decided by the verdict recorded on the handle of the very read that gave this token (readWitnessState), not by
      // the side file's name now. Without such a record (a host that supplied the side file's text) it is refused.
      const why = this.#registrationRefusal(runtime);
      if (why !== undefined) {
        throw new EngineError("WITNESS_UNREADABLE", `witness state file ${this.#statePath} ${why}, and it gives the registration token for witness ${runtime.config.url}: on Windows a registration token is sent only from a side file inside your own profile folder, where no other account can change it or the witness address it goes to; the registration and its token were not sent. Next step: keep the history and its side files inside your own profile folder, ${profileFolder()}; if you did not put this side file, its token or its witness addresses there, someone who can write that folder did`,
          { reason: "OUTSIDE_PROFILE", witnessPath: this.#statePath, url: runtime.config.url });
      }
    }
    let held: Readonly<{ hash: ContentHash; position: number }> | null;
    try {
      const client = given === undefined ? runtime.client
        : remoteWitness({ ...runtime.config, token: given }, { tracker: this.#tracker(runtime.config), ...(this.#fetch === undefined ? {} : { fetch: this.#fetch }) });
      held = (await client.register(state.events[0])).latest;
    } catch (error) {
      if (error instanceof EngineError && error.code === "WITNESS_REJECTED") {
        const detail = (error.detail ?? {}) as { code?: unknown; status?: unknown };
        const rejected = new EngineError("WITNESS_REJECTED",
          `${error.message}. The witness refused to register this history, so it can never witness it; owner writes are refused until the policy for this witness changes (give its registration token: irontrellis witness add <url> --verifier-key <key> --token <token>, or remove it)`,
          { url: runtime.config.url, reason: "REGISTRATION_REFUSED", ...(typeof detail.code === "string" ? { code: detail.code } : {}), ...(typeof detail.status === "number" ? { status: detail.status } : {}) });
        runtime.rejected = rejected;
        this.#recordRejection(runtime, rejected);
        throw rejected;
      }
      throw error;
    }
    runtime.registered = true;
    this.#recordRejection(runtime, undefined);
    return held;
  }

  /** The side file's display record of a refused registration (for `witness status` in other processes); cleared by a registration. */
  #recordRejection(runtime: Runtime, rejected: EngineError | undefined): void {
    const origin = this.#originOf(runtime);
    if (origin === undefined) return;
    if (rejected === undefined && this.#doc?.witnesses[origin]?.rejected === undefined) return;
    this.#update((doc) => {
      const entry = doc.witnesses[origin] ?? { url: runtime.config.url, verifierKey: runtime.config.verifierKey, registered: runtime.registered };
      const { rejected: _old, ...rest } = entry;
      const code = (rejected?.detail as { code?: unknown } | undefined)?.code;
      return { ...doc, witnesses: { ...doc.witnesses, [origin]: rejected === undefined ? rest : {
        ...rest, rejected: { code: typeof code === "string" ? code : rejected.code, message: rejected.message, detectedAt: wallNow(), config: witnessConfigFingerprint(runtime.config) },
      } } };
    });
  }

  /** A refused registration: this process's finding, else the side file's record for exactly this witness config. */
  #rejectionOf(runtime: Runtime, entry: WitnessStateDoc["witnesses"][string] | undefined): Readonly<{ code: string; message: string }> | undefined {
    if (runtime.rejected !== undefined) return errorView(runtime.rejected);
    const recorded = entry?.rejected;
    if (recorded === undefined || recorded.config !== witnessConfigFingerprint(runtime.config)) return undefined;
    return Object.freeze({ code: "WITNESS_REJECTED", message: `recorded at ${new Date(recorded.detectedAt).toISOString()} (${recorded.code}): ${recorded.message}` });
  }

  #failed(runtime: Runtime, error: unknown): void {
    const engine = error instanceof EngineError ? error : unavailable(`witness ${runtime.config.url}: ${messageOf(error)}`);
    runtime.lastError = engine;
    this.#lastError = engine;
    if (engine.code === "WITNESS_SPLIT_VIEW") {
      // Q2: the sticky alarm is required in the side file. Written first; when it cannot be, this process still raises it, with
      // that said on it (other processes may not see it until they meet the split view themselves).
      const origin = this.#originOf(runtime);
      if (this.#host.inspect) { this.#raise(runtime, engine); return; }
      if (origin === undefined) {
        runtime.sideFilePending = Object.freeze({ kind: "alarm", reason: "NO_ORIGIN", url: runtime.config.url, verifierKey: runtime.config.verifierKey, recorded: false, publication: "unchanged" });
        const raised = this.#noted(engine, runtime);
        runtime.lastError = raised;
        this.#raise(runtime, raised);
        return;
      }
      // The alarm is active in this process at once; its record in the side file is required and waited for asynchronously (never
      // a blocking wait while connections are live); the round settles it before it reports, and a failed record is said on it.
      runtime.lastError = engine;
      this.#raise(runtime, engine);
      this.#trackSideWrite(this.#recordAlarm(runtime, origin, engine));
    }
  }

  /** The split-view alarm's required record in the side file (see #failed). */
  async #recordAlarm(runtime: Runtime, origin: string, engine: EngineError): Promise<void> {
    try {
      await this.#updateRequiredAsync((doc) => ({ ...doc, witnesses: { ...doc.witnesses, [origin]: { ...(doc.witnesses[origin] ?? { url: runtime.config.url, verifierKey: runtime.config.verifierKey, registered: runtime.registered }), splitView: { detectedAt: wallNow(), message: engine.message } } } }));
      runtime.sideFilePending = undefined;
    } catch (error) {
      runtime.sideFilePending = pendingOf(runtime.config, "alarm", error);
      const noted = this.#noted(engine, runtime);
      runtime.lastError = noted;
      this.#alarmAliases.add(engine);
      if (this.#alarms.get(runtime.config.verifierKey) === engine) this.#alarms.set(runtime.config.verifierKey, noted);
    }
  }

  /** A verified witness answer against the (re-read) file: not a prefix → the sticky alarm. */
  #judge(runtime: Runtime, head: StatementHead | null): void {
    if (head === null) return;
    let state = this.#state();
    if (state === undefined) return;
    if (!isPrefix(head, state)) {
      state = this.#state() ?? state;
      if (!isPrefix(head, state)) {
        this.#shareLacked(runtime, head, state);
        throw this.#raise(runtime, this.#rollbackError(runtime, head, state, "network"));
      }
    }
  }

  /**
   * What this process learned, into the side file (sealed by the owner key when this store holds one), and the queue pruned.
   * An asynchronous signer (ssh-agent, command, KMS) seals only when `sealAsync` (a submission round or a rotation's
   * delivery: an owner write or flush is under way): a read (`check`, a verify) never asks it for a signature, which
   * could be a person's approval or a hardware touch for every hook call.
   * After a rollback or a split view nothing is sealed (`#alarmed`), whichever way the round ends.
   */
  #persistKnowledge(options: Readonly<{ sealAsync?: boolean }> = {}): void {
    let state: ReplayState | undefined;
    try { state = this.#state(); } catch { return; }
    if (state === undefined) return;
    const signer = this.#ownerKeyed(state) && !this.#alarmed() ? this.#host.signer() : undefined;
    const entries: [string, Runtime][] = [];
    for (const runtime of this.#runtimes) {
      const origin = this.#originOf(runtime);
      // W2-4: only an answer this address gave is stored for it (never an old answer under a new address or a new time).
      if (origin !== undefined && runtime.known !== undefined && (runtime.known.url ?? runtime.config.url) === runtime.config.url) entries.push([origin, runtime]);
    }
    const minimum = this.#runtimes.every((runtime) => runtime.known !== undefined) ? Math.min(...this.#runtimes.map((runtime) => runtime.known!.head?.position ?? 0)) : -1;
    const rotated = (item: PendingItem): boolean => item.kind === "rotation" &&
      this.#runtimes.every((runtime) => runtime.epochs?.some((epoch) => epoch.fromPosition === item.rotationHead.position + 1) === true);
    // An asynchronous signer (ssh-agent, command, KMS) seals after this update: queued here, written by #sealLater.
    const later: { origin: string; identity: SealedWitness; head: StatementHead | null; at: number }[] = [];
    // Seals are signed HERE, before the side file's lock: no signing inside its critical section (Astra 20261213T001608Z
    // section 4). Each is staged for the very answer it covers; the change below only places it.
    const staged = entries.map(([origin, runtime]) => {
      const known = runtime.known!;
      // Sealed only for a bound or out-of-band-minimum witness, under the identity it is checked against (#sealIdentity).
      const identity = signer === undefined ? undefined : this.#sealIdentity(runtime, state!);
      const sealable = identity !== undefined && identity.origin === origin;
      const seal = !sealable ? undefined : signer!.signHashSync === undefined ? undefined : sealCachedLatest(signer!, identity, known.head, known.at);
      if (sealable && signer!.signHashSync === undefined && options.sealAsync === true) later.push({ origin, identity, head: known.head, at: known.at });
      // Frozen inputs (Astra 20261213T013806Z section 4): the callback below reads nothing mutable from the runtime.
      return Object.freeze({ origin, proven: runtime.client.origin === origin, url: runtime.config.url, verifierKey: runtime.config.verifierKey, fingerprint: witnessConfigFingerprint(runtime.config), registered: runtime.registered, held: runtime.held?.receipt, known: Object.freeze({ ...known }), seal });
    });
    // The last good head a witness held (docs/reference/witness-operations.md §7.4) is kept for the supersede of a later emergency rotation.
    const notStored = new Map<string, { storedUrl: string; behind: boolean }>(), stored = new Set<string>();
    this.#update((doc) => {
      const witnesses = { ...doc.witnesses };
      let skipped = false;
      notStored.clear(); stored.clear();
      for (const { origin, proven, url, verifierKey, fingerprint, registered, held, known, seal } of staged) {
        const current = witnesses[origin];
        // Rechecked under the lock: the entry at this origin must still be this witness (another identity is never overwritten),
        // and an answer fresher than the staged one (another writer's, installed while this process signed) is kept with its
        // seal and receipt; alarms and records on the entry are kept either way.
        if (current !== undefined && current.verifierKey !== verifierKey) { skipped = true; continue; }
        // W2-4: the witness moved (`witness add <new address>` with the same key). The entry's address is replaced only when
        // the binding in force, read HERE under the lock, names exactly this address for this key at this origin (#boundAt):
        // a side file or an option never chooses the address, and a process that still holds the old binding does not
        // turn it back. Otherwise skipped as before, and said in status. Before the old answer goes it is looked at: one
        // that is not a prefix of the file is evidence of a rollback (#fileProblem reads it by origin), and the entry then
        // stays exactly as it is. Else the old answer and its seal go (the seal covers the old address) and everything
        // else stays: held receipt, checkpoint, split view, a refused registration's record (made for the old address;
        // the new binding carries the new address's own registration), and a refused head, which moves with the witness:
        // the same record, position and time, now named for the new address (refusalInForce counts it before this too).
        const moved = current !== undefined && current.url !== url;
        const bound = moved ? this.#boundAt(verifierKey, url, origin, proven) : undefined;
        // Not bound here, but the binding names the entry's address: this program's binding is the older one (it opened before a move).
        if (moved && bound === undefined) { skipped = true; notStored.set(verifierKey, { storedUrl: current.url, behind: this.#boundAt(verifierKey, current.url, origin, true) !== undefined }); continue; }
        if (moved && current.latest?.head !== null && current.latest?.head !== undefined && !isPrefix(current.latest.head, bound!)) { skipped = true; continue; }
        if (!moved && current?.latest !== undefined && (current.latest.fetchedAt > known.at ||
            (current.latest.fetchedAt === known.at && JSON.stringify(current.latest.head) !== JSON.stringify(known.head)))) { skipped = true; continue; }
        witnesses[origin] = {
          ...(current ?? {}), url, verifierKey, registered: registered || current?.registered === true,
          latest: { head: known.head, fetchedAt: known.at, ...(seal !== undefined ? { seal } : moved ? {} : keptSeal(current?.latest, known)) },
          // The last good head's receipt (docs/reference/witness-operations.md §7.4): witness-signed, so the file cannot forge one, only drop or age it.
          ...(held === undefined ? {} : { held }),
          ...(moved && current.headRefused !== undefined ? { headRefused: { ...current.headRefused, config: fingerprint } } : {}),
        };
      }
      // Pruned only on evidence installed in this same update: an entry skipped above (another identity, a fresher or a different
      // answer) leaves the queue as it is.
      const pending = skipped ? doc.pending : doc.pending.filter((item) => item.kind === "statement" ? item.head.position > minimum : !rotated(item));
      for (const { verifierKey } of staged) if (!notStored.has(verifierKey)) stored.add(verifierKey);
      return { ...doc, witnesses, pending };
    });
    for (const runtime of this.#runtimes) {
      const not = notStored.get(runtime.config.verifierKey);
      if (not !== undefined) runtime.answerNotStored = Object.freeze({ reason: not.behind ? "PROGRAM_BEHIND" : "ADDRESS_NOT_BOUND", storedUrl: not.storedUrl });
      else if (stored.has(runtime.config.verifierKey)) runtime.answerNotStored = undefined;
    }
    if (later.length > 0 && signer !== undefined) this.#sealLater(signer, later);
  }

  /**
   * Seals cached answers with an asynchronous signer (docs/CUSTODY.md): each seal is signed after the side file was updated
   * and written only while the entry still holds exactly that answer unsealed (under the side-file lock). A signer that
   * fails leaves the answer unsealed (a `requireOnOpen` reader then asks the network). `sealsSettled()` waits for them;
   * the owner API does so before a write returns.
   */
  #sealLater(signer: Signer, jobs: readonly Readonly<{ origin: string; identity: SealedWitness; head: StatementHead | null; at: number }>[]): void {
    this.#sealing = this.#sealing.then(async () => {
      for (const job of jobs) {
        const seal = await sealCachedLatestAsync(signer, job.identity, job.head, job.at);
        if (seal === undefined || this.#alarmed()) continue;
        this.#update((doc) => {
          const entry = doc.witnesses[job.origin];
          const latest = entry?.latest;
          // The whole identity the seal covers (witness-state.ts sealHash: history, origin, URL, verifier key) is still this entry's,
          // and the answer and time are the ones signed (Astra 20261213T030808Z item 2).
          if (entry === undefined || latest === undefined || latest.seal !== undefined || latest.fetchedAt !== job.at ||
              entry.verifierKey !== job.identity.verifierKey || entry.url !== job.identity.url || (doc.historyId !== undefined && doc.historyId !== job.identity.historyId) ||
              (latest.head === null ? job.head !== null : job.head === null || !sameHead(latest.head, job.head) || latest.head.canonicalTime !== job.head.canonicalTime)) return undefined;
          return { ...doc, witnesses: { ...doc.witnesses, [job.origin]: { ...entry, latest: { ...latest, seal } } } };
        });
      }
    }).catch(() => undefined);
  }
  /** Resolves once the seals an asynchronous signer was asked for are written (or failed). Never rejects. */
  sealsSettled(): Promise<void> {
    return this.#sealing;
  }

  // ---- submission

  /** Serialised rounds: one at a time per session. */
  submit(): Promise<void> {
    const run = this.#round.then(() => this.#submitRound(), () => this.#submitRound());
    this.#round = run.catch(() => undefined);
    return run;
  }

  /**
   * One round: make sure enough witnesses were heard in this process, then
   * bring each of them up to the current head (rotations first, docs/WITNESS.md §7). Throws
   * the alarm, or WITNESS_UNAVAILABLE / WITNESS_REJECTED when a quorum does not
   * hold the head afterwards.
   */
  async #submitRound(): Promise<void> {
    if (!this.active || this.#host.inspect) return;
    if (this.#alarm !== undefined) throw this.#alarm;
    const state = this.#state();
    if (state === undefined || (!this.#ownerKeyed(state) && !this.#hasPresigned())) return;
    const startPosition = state.head.position;
    // Every round starts from fresh answers: another process (or a restored copy) may have moved the witness since this process
    // last looked, and a statement signed against an outdated latest could land on a head the witness already holds (docs/reference/witness-protocol.md §9.2 rule 4
    // records that as equivocation evidence). A witness that does not answer now keeps what this process last verified.
    const started = wallNow();
    // QUORUM-REFUSAL-02: this round's identity is its number and #refresh's own success vector, never a timestamp test.
    const round = ++this.#roundNo;
    this.#observeRecords(round);
    const runtimes = this.#runtimes.slice();
    const answered = await Promise.all(runtimes.map((runtime) => this.#refresh(runtime)));
    // f24 (SPEC-F24-06 R12, Windows only in practice): a refused publication of the pending rotation reaches the operator as
    // itself, never as a witness that did not answer.
    const blocked = this.#publicationBlocked;
    if (blocked !== undefined) { this.#publicationBlocked = undefined; this.#persistKnowledge({ sealAsync: true }); throw blocked; }
    const required = this.#takeRecoveryFailure();
    if (required !== undefined) { this.#persistKnowledge({ sealAsync: true }); throw required; }
    const heardSet = new Set(runtimes.filter((_, i) => answered[i] === true));
    runtimes.forEach((runtime, i) => { runtime.lastAttemptFailed = answered[i] !== true; if (answered[i] === true) runtime.verifiedRound = round; });
    await this.#settleSideWrites();
    if (this.#alarm !== undefined) { this.#persistKnowledge({ sealAsync: true }); throw this.#alarm; }
    // QUORUM-REFUSAL-02 (1): every head refusal this round finds is reported by the committing operation, even when the
    // quorum carries the head (COMMITTED_WITH_FINDING, never plain success or a pending delivery).
    const roundRefusals = this.#recordRefreshRefusals(heardSet, round, startPosition, started);
    await this.#settleSideWrites();
    const isHeard = (runtime: Runtime): boolean => heardSet.has(runtime);
    const heard = this.#runtimes.filter(isHeard);
    const coverage = this.#coverage(isHeard);
    if (!coverage.ok) {
      this.#persistKnowledge({ sealAsync: true });
      const errors = this.#runtimes.map((runtime) => runtime.lastError).filter((error) => error !== undefined);
      throw this.#noted(unavailable(`the remote witnesses needed before signing did not answer: ${coverage.short}; the head statement stays queued (${errors.map((error) => error.message).join("; ") || "no answer"})`,
        { reason: "UNREACHABLE", consulted: heard.length, required: coverage.required, errors: errors.map(errorView), ...(errors[0] === undefined ? {} : { cause: errors[0].code }) }));
    }
    this.#pendingOpen = undefined;
    this.#openChecked = true;
    await Promise.all(heard.map(async (runtime) => {
      try {
        await this.#bringUp(runtime);
        runtime.lastError = undefined;
        runtime.verifiedRound = round;
        runtime.lastAttemptFailed = false;
        // Cleared by a VERIFIED answer of this witness, in this round, holding a head at or after the refused one.
        const refused = this.#headRefusalOf(runtime);
        const held = runtime.known?.head?.position;
        if (refused !== undefined && held !== undefined && held >= refused.position) await this.#recordHeadRefusal(runtime, undefined, round);
      } catch (error) {
        if (this.#isAlarm(error)) return;
        this.#failed(runtime, error);
        runtime.lastAttemptFailed = true;
        if (isHeadRefusal(error)) { roundRefusals.push(error as EngineError); await this.#recordHeadRefusal(runtime, { error: error as EngineError, position: startPosition, at: started, round }); }
      }
    }));
    await this.#settleSideWrites();
    this.#persistKnowledge({ sealAsync: true });
    if (this.#alarm !== undefined) throw this.#alarm;
    const after = this.#state();
    if (after === undefined) return;
    // The head this round started from must be held by a quorum (later appends are the next round's).
    if ((this.#ownerKeyed(after) && this.#witnessedPosition(after) < startPosition) || this.#pendingRotations(after)) {
      const errors = this.#runtimes.map((runtime) => runtime.lastError).filter((error) => error !== undefined);
      throw errors[0] !== undefined ? this.#noted(errors[0]) : unavailable(`the head at position ${after.head.position} is not yet held by ${this.#policy!.quorum} witness(es)`, { reason: "NOT_WITNESSED" });
    }
    // The quorum carries the head, but a witness refused it or answered invalidly in this round: the committing operation
    // reports it (the record stays; the next write may append while both gates pass).
    if (roundRefusals.length > 0) throw this.#noted(roundRefusals[0]!);
    // QUORUM-REFUSAL-03 (Astra-Sec 20261109T131213Z): no refusal this round, but a refusal record is still ACTIVE (the
    // witness refused earlier and has not given a verified answer since, e.g. it is now unreachable): the committing
    // operation reports it too, so a write past an unresolved refusal is never plain success.
    for (const runtime of this.#runtimes) {
      const active = this.#headRefusalOf(runtime);
      if (active === undefined) continue;
      const code = active.code === "WITNESS_INVALID_RESPONSE" ? "WITNESS_INVALID_RESPONSE" : "WITNESS_REJECTED";
      throw this.#noted(new EngineError(code, `witness ${runtime.config.url} still holds an active head refusal (position ${active.position}, ${active.code}): it has not given a verified answer since; ${active.message}`,
        { url: runtime.config.url, reason: "HEAD_REFUSED", position: active.position, code: active.code, active: true }));
    }
  }

  /**
   * Ruling B on the refresh path (Astra-Sec 20261109T111756Z, after the Builder's probe of 9 Nov 2026): a witness whose answer
   * to this round's refresh (the GET before signing) was a head refusal (an invalid answer, or a refusal other than of the
   * registration) holds the head this round started from as refused, exactly as an invalid answer to the statement itself
   * does in the loop below. Without it, a forged refresh answer only made the witness "not heard", and the writer kept
   * appending an unverified tail, each write reporting the same finding. An unreachable or timed-out witness is no head
   * refusal and is never recorded here, so an ordinary outage keeps today's availability. Cleared by the same rule: a
   * verified answer of this witness, in a later round, holding a head at or after the refused one.
   */
  #recordRefreshRefusals(heard: ReadonlySet<Runtime>, round: number, startPosition: number, started: number): EngineError[] {
    const state = this.#state(), found: EngineError[] = [];
    for (const runtime of this.#runtimes) {
      if (!heard.has(runtime)) {
        // Its refresh failed in THIS round (#refresh's own result), so `lastError` is this round's.
        if (runtime.lastError !== undefined && isHeadRefusal(runtime.lastError)) { this.#trackSideWrite(this.#recordHeadRefusal(runtime, { error: runtime.lastError, position: startPosition, at: started, round })); found.push(runtime.lastError); }
        continue;
      }
      // QUORUM-REFUSAL (Astra-Sec 20261109T112747Z): a record clears when that same witness gives, in a round, a fresh
      // VERIFIED answer consistent with this history (its trusted position: a prefix of the file). Only its own record,
      // and only records no newer than this round. A witness that still refuses the statement is recorded again by this
      // round's bring-up. The check before a write does not clear, so the next write after a refusal is still judged by
      // the record (refused before it is appended unless the other witnesses carry every group).
      const refused = this.#headRefusalOf(runtime);
      if (refused !== undefined && state !== undefined && this.#trustedPosition(runtime, state) !== undefined) this.#trackSideWrite(this.#recordHeadRefusal(runtime, undefined, round));
    }
    return found;
  }

  #hasPresigned(): boolean {
    return (this.#doc?.pending ?? []).some((item) => item.kind === "statement" && item.statements !== undefined);
  }

  /** A local key event (an owner key rotation) some reachable witness does not know yet. */
  #pendingRotations(state: ReplayState): boolean {
    return this.#runtimes.some((runtime) => runtime.known !== undefined && this.#pendingRotationsOf(runtime, state).length > 0);
  }

  /**
   * Runs `critical` under the store's writer lock against the state read under it (docs/WITNESS.md §2), one locked
   * section of this session at a time. That state must still contain the head this handle last appended or verified
   * under the lock: a file that no longer does was changed under the writer, which is tampering (sticky
   * ROLLBACK_DETECTED, reason FILE_CHANGED_UNDER_WRITER; nothing is signed). The state becomes the new trusted head.
   */
  #underLock<T>(critical: (state: ReplayState) => T | Promise<T>): Promise<T | undefined> {
    this.#sections += 1;
    const run = this.#lockChain.then(() => this.#host.locked(async (raw) => {
      if (this.#alarm !== undefined) throw this.#alarm;
      const state = raw === undefined || !isTrellis(raw.format) ? undefined : raw;
      if (state === undefined) return undefined;
      this.#assertTrusted(state);
      this.#trusted = Object.freeze({ hash: state.head.hash, position: state.head.position });
      return critical(state);
    })).finally(() => { this.#sections -= 1; });
    this.#lockChain = run.then(() => undefined, () => undefined);
    return run;
  }

  /**
   * Settles once the locked sections this session has queued so far are done; `undefined` when none is queued or
   * running. An owner write on the same store waits for it instead of failing on the writer lock this session holds
   * while an asynchronous signer signs a head statement (the owner's own `withExclusiveWriter` callbacks never wait).
   */
  lockedSectionsSettled(): Promise<void> | undefined {
    return this.#sections === 0 ? undefined : this.#lockChain;
  }

  /** The trusted head (what this handle appended or verified under the lock) must be a prefix of `state`; else the sticky FILE_CHANGED_UNDER_WRITER alarm. */
  #assertTrusted(state: ReplayState): void {
    const trusted = this.#trusted;
    if (trusted === undefined || isPrefix(trusted, state)) return;
    const error = rollback(this.#host.path, "FILE_CHANGED_UNDER_WRITER",
      `the history file changed under this writer: it no longer contains the head at position ${trusted.position} that this handle appended or verified under the writer lock (file head position ${state.head.position}); the file was replaced or rolled back behind the writer's back, so no head statement is signed for it`,
      { expectedHead: trusted, observedHead: state.head, source: "file" });
    if (!this.#alarms.has(FILE_ALARM)) this.#alarms.set(FILE_ALARM, error);
    throw this.#alarm!;
  }

  /** Every head this process learned from a witness must be a prefix of `state` (read under the lock); else the witness's sticky alarm. */
  #assertKnownIn(state: ReplayState): void {
    for (const runtime of this.#runtimes) {
      const head = runtime.known?.head;
      if (head !== null && head !== undefined && !isPrefix(head, state)) this.#raise(runtime, this.#rollbackError(runtime, head, state, "network"));
    }
    if (this.#alarm !== undefined) throw this.#alarm;
    this.#assertProcess(state);
  }

  /**
   * Brings one witness up to the local head: statement(s), key events (owner key rotations) in order, each
   * delivered together with the statement for its head when the witness does not hold it yet (POST …/key-events,
   * docs/reference/witness-operations.md §7.3), re-signing on STALE_PREVIOUS. What to send is decided, and a statement signed, under the
   * writer lock against one state (rule W2, docs/WITNESS.md §2); the network calls happen after the lock is released.
   * A witness latest that is not a prefix of the file is first reconciled (a prepared rotation it holds is completed, a
   * pre-rotated rotation supersedes its chain), then judged.
   */
  async #bringUp(runtime: Runtime): Promise<void> {
    for (let attempt = 0; attempt < 24; attempt += 1) {
      if (this.#alarm !== undefined) throw this.#alarm;
      const latest = runtime.known?.head ?? null;
      const step = await this.#underLock(async (state) => {
        const historyId = state.eventHistoryHashes[0]!;
        // W2, on the state read under the lock: every witness head this process knows, and `previous` itself, are prefixes of it.
        this.#assertKnownIn(state);
        if (latest !== null && !isPrefix(latest, state)) throw this.#raise(runtime, this.#rollbackError(runtime, latest, state, "network"));
        const next = this.#pendingRotationsOf(runtime, state)[0];
        if (next !== undefined && latest !== null && latest.position >= next.r) {
          // Statement r is held (or the witness moved past r under a key the rotation kept): deliver the key event alone.
          return { kind: "deliver" as const, state, historyId, next, signed: undefined, keyError: undefined };
        }
        const target = next === undefined ? headAt(state, state.head.position) : headAt(state, next.r);
        if (target.position === 0 || (latest !== null && latest.position >= target.position)) return { kind: "done" as const };
        let signed: SignedHeadStatement | undefined, keyError: EngineError | undefined;
        try {
          signed = await this.#statement(runtime, state, target, latest);
        } catch (error) {
          // K1 A-1 (design 03 §1.5): the rotation's head statement cannot be signed here (no key in force at r: the old key
          // is gone). Deliver the rotation without it: a witness that holds this rotation's SUPERSEDED completes it from
          // its stored chain; any other witness refuses as before (the head unknown), and that error is what this throws.
          if (next === undefined || !(error instanceof EngineError) || error.code !== "KEY_UNAVAILABLE") throw error;
          signed = undefined;
          keyError = error;
        }
        return next === undefined ? { kind: "submit" as const, state, historyId, target, signed: signed! } : { kind: "deliver" as const, state, historyId, next, signed, keyError };
      });
      if (step === undefined || step.kind === "done") return;
      const { state, historyId } = step;
      if (step.kind === "deliver") {
        const { next, signed, keyError } = step;
        const what = "owner key rotation";
        const result = await runtime.client.keyEvent(historyId, { event: next.event, previousHead: next.previousHead, eventHead: next.rotationHead, ...(signed === undefined ? {} : { statement: signed }) });
        switch (result.kind) {
          case "ACCEPTED":
            runtime.epochs = result.epochs;
            if (result.latest !== null) {
              this.#judge(runtime, result.latest.head);
              this.#learn(runtime, result.latest.head);
              this.#hold(runtime, result.latest);
            }
            runtime.registered = true;
            continue;
          case "NOT_REGISTERED":
            await this.#register(runtime, state);
            this.#learn(runtime, null);
            continue;
          case "STALE_PREVIOUS": {
            const answer = result.latest?.head ?? null;
            if (answer !== null && !isPrefix(answer, this.#state() ?? state) && await this.#reconcile(runtime, answer)) {
              const info = await runtime.client.history(historyId);
              if (info !== undefined) this.#adopt(runtime, info);
              continue;
            }
            this.#judge(runtime, answer);
            if (sameHead(answer, latest)) throw new EngineError("WITNESS_INVALID_RESPONSE", `witness ${runtime.config.url} answered STALE_PREVIOUS but names the previous head the statement carried (${describeHead(latest)})`, { url: runtime.config.url });
            this.#learn(runtime, answer);
            continue;
          }
          case "REJECTED":
            // Delivered without a statement because no key could sign it, and the witness has nothing to complete: the
            // missing key is the cause the operator needs (as before this route existed).
            if (keyError !== undefined) throw keyError;
            throw new EngineError("WITNESS_REJECTED", `witness ${runtime.config.url} refused the ${what} at position ${next.r}: ${result.code}: ${result.message}`,
              { url: runtime.config.url, code: result.code, status: result.status, ...(result.hint === undefined ? {} : { hint: result.hint }) });
        }
      }
      if (step.kind !== "submit") continue;
      const { target, signed } = step;
      const result = await runtime.client.submit(signed);
      switch (result.kind) {
        case "ACCEPTED":
          this.#judge(runtime, result.latest.head);
          this.#learn(runtime, result.latest.head);
          this.#hold(runtime, result.latest);
          runtime.registered = true;
          continue;
        case "STALE_PREVIOUS":
        case "SUPERSEDED": {
          const answer = result.latest?.head ?? null;
          if (answer !== null && !isPrefix(answer, this.#state() ?? state) && await this.#reconcile(runtime, answer)) {
            const info = await runtime.client.history(historyId);
            if (info !== undefined) this.#adopt(runtime, info);
            continue;
          }
          this.#judge(runtime, answer);
          if (sameHead(answer, latest)) throw new EngineError("WITNESS_INVALID_RESPONSE", `witness ${runtime.config.url} answered ${result.kind} but names the previous head the statement carried (${describeHead(latest)})`, { url: runtime.config.url });
          this.#learn(runtime, answer);
          continue;
        }
        case "EQUIVOCATION": {
          // The witness holds another head at this position (docs/reference/witness-protocol.md §9.2 rule 4), so this file is not on the witness chain:
          // exactly a failed prefix check (sticky; this handle never signs again). The witness recorded evidence and stays open.
          const entry = result.receipt.entry;
          const witnessLatest = result.latest?.head ?? null;
          if (witnessLatest !== null && !isPrefix(witnessLatest, this.#state() ?? state) && await this.#reconcile(runtime, witnessLatest)) {
            const info = await runtime.client.history(historyId);
            if (info !== undefined) this.#adopt(runtime, info);
            continue;
          }
          if (result.evidence === "OTHER" || entry.kind !== "EQUIVOCATION") {
            // The per-history evidence cap was reached: the entry is about another position. The fresh, signed latest decides.
            this.#judge(runtime, witnessLatest);
            throw new EngineError("WITNESS_INVALID_RESPONSE", `witness ${runtime.config.url} answered EQUIVOCATION for position ${target.position} without evidence about it, and its latest head is a prefix of this history`, { url: runtime.config.url });
          }
          const held = entry.first.statement.head;
          this.#shareLacked(runtime, held, state);
          throw this.#raise(runtime, rollback(this.#host.path, "WITNESS_FORK",
            `remote witness ${runtime.config.url} holds a different owner-signed head at position ${target.position} than this history: the file is not on the witness chain (events were replaced; the witness recorded the conflicting statement${result.evidence === "SUBMITTED" ? "" : " signed at that position"} as evidence, leaf ${result.index})`,
            { witness: runtime.config.url, origin: runtime.client.origin, witnessedHead: held, observedHead: state.head, source: "network", equivocationIndex: result.index,
              ...(result.latest === null ? {} : { witnessLatest: result.latest.head }) }));
        }
        case "NOT_REGISTERED":
          await this.#register(runtime, state);
          this.#learn(runtime, null);
          continue;
        case "REJECTED":
          if (result.code === "SIGNATURE_INVALID" && result.hint === "ROTATION_REQUIRED") {
            const info = await runtime.client.history(historyId);
            if (info !== undefined) runtime.epochs = info.epochs;
            if (localRotations(state).some((rotation) => !(runtime.epochs ?? []).some((epoch) => epoch.fromPosition === rotation.r + 1))) continue;
          }
          throw new EngineError("WITNESS_REJECTED", `witness ${runtime.config.url} refused the head statement for position ${target.position}: ${result.code}: ${result.message}`,
            { url: runtime.config.url, code: result.code, status: result.status, ...(result.hint === undefined ? {} : { hint: result.hint }) });
      }
    }
    throw unavailable(`witness ${runtime.config.url}: no progress after repeated submissions (the latest head keeps moving)`, { url: runtime.config.url, reason: "NO_PROGRESS" });
  }

  async #register(runtime: Runtime, state: ReplayState): Promise<void> {
    this.#assertNotDenied(runtime, state);
    const held = await this.#registerGenesis(runtime, state);
    if (held !== null) {
      throw new EngineError("WITNESS_INVALID_RESPONSE", `witness ${runtime.config.url} answered "not registered", but its signed latest note holds a head at position ${held.position} for this history`,
        { url: runtime.config.url, reason: "LATEST_NOTE_MISMATCH" });
    }
    runtime.epochs = Object.freeze([Object.freeze({ fromPosition: 0, keys: ownerKeysAt(state, 0) })]);
  }

  /**
   * The signed statement for `target` with `previous = latest` (rule W2: the
   * caller judged `latest` a prefix in this process; `target` is a head of the
   * file). A statement pre-signed at rotation time is used when it matches;
   * otherwise the key in force at `target` signs: the store's signer, an
   * old-key signer held from a rotation, or the archived key file.
   */
  async #statement(runtime: Runtime, state: ReplayState, target: StatementHead, latest: StatementHead | null): Promise<SignedHeadStatement> {
    const previous = latest === null ? null : Object.freeze({ hash: latest.hash, position: latest.position });
    const keysAt = (position: number) => ownerKeysAt(state, position);
    const origin = this.#originOf(runtime);
    const doc = this.#readDoc() ?? this.#doc;
    for (const item of doc?.pending ?? []) {
      if (item.kind !== "statement" || item.statements === undefined || !sameHead(item.head, target) || origin === undefined) continue;
      const presigned = item.statements[origin];
      if (presigned !== undefined && sameHead(presigned.statement.previous, previous) && presigned.statement.head.canonicalTime === target.canonicalTime &&
        verifySignedHeadStatement(presigned, keysAt).ok) return presigned;
    }
    const signer = this.#signerAt(state, target.position);
    if (signer === undefined) {
      // W2-5: only a key that a later key change retired could sign here; the present owner key may well be there.
      const now = ownerKeysAt(state, state.head.position + 1), retired = !keysAt(target.position).some((key) => now.some((n) => n.keyId === key.keyId));
      throw new EngineError("KEY_UNAVAILABLE", `no owner key in force at position ${target.position} is available to sign its head statement (keys: ${keysAt(target.position).map((key) => key.keyId).join(", ")}); keep the retired key file, or submit from the process that rotated${retired ? `; if that retired key is gone for good, irontrellis witness remove ${runtime.config.url} lets the history go on without this witness` : ""}`,
        { position: target.position, ...(retired ? { retiredKey: true, keyIds: keysAt(target.position).map((key) => key.keyId), url: runtime.config.url } : {}) });
    }
    if (this.#isRecoverySigner(state, target.position, signer)) {
      // A recovery-signed statement extends exactly the head the recovery extends (L = previousHead, SCOPING-03).
      if (previous === null || previous.position !== target.position - 1 || previous.hash !== state.eventHistoryHashes[target.position - 1]) {
        throw new EngineError("WITNESS_REJECTED", `witness ${runtime.config.url} was last seen at ${latest === null ? "no head" : `position ${latest.position}`}, not at the head the recovery at ${target.position} extends: a recovery signed only by committed next keys reaches a witness only when it holds the head the recovery extends (RECOVERY_SUPERSEDE_GAP). Deliver the heads in between first (irontrellis witness sync) if their statements were signed before the keys were lost`,
          { reason: "RECOVERY_SUPERSEDE_GAP", url: runtime.config.url, position: target.position });
      }
      await this.#requireRecoverySigner(runtime);
    }
    return signHeadStatement(signer, Object.freeze({
      version: HEAD_STATEMENT_VERSION, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain as never, head: target, previous,
    }));
  }

  /**
   * A signer for a key in force at `position`: the store's, one held from a
   * rotation in this process, or a key file beside the history. Archived key
   * files may carry a clash suffix (`<history>.owner-key.<id>-2.retired.json`),
   * so every `<history>.owner-key.*.retired.json` is a candidate and a file is
   * used only when the key it holds matches a key in force there by key id,
   * scheme AND public key, never by its name.
   */
  #signerAt(state: ReplayState, position: number): Signer | undefined {
    const current = this.#host.signer();
    if (current !== undefined && ownerKeyInForce(state, position, current)) return current;
    for (const held of [...this.#retained].reverse()) if (ownerKeyInForce(state, position, held)) return held;
    for (const path of [...retiredOwnerKeyFilesFor(this.#host.path), ownerKeyPathFor(this.#host.path)]) {
      let loaded: Signer;
      try { loaded = loadOwnerKeyFile(path); } catch { continue; }
      if (ownerKeyInForce(state, position, loaded)) return loaded;
    }
    // The witness recovery signer: at the position of a recovery, a key that recovery reveals (no key in force there is
    // held: a pure recovery). Its statement must extend the recovery's previousHead; the callers check that.
    return this.#recoverySignerAt(state, position);
  }

  /** A held signer for a key the recovery at `position` reveals (`recoverySignerKey`), or `undefined`. */
  #recoverySignerAt(state: ReplayState, position: number): Signer | undefined {
    const event = state.events[position];
    if (event === undefined || event.type !== "OWNER_KEYS_ROTATED" || position < 1) return undefined;
    const epoch = epochAt(state, position);
    const candidates: (Signer | undefined)[] = [this.#host.signer(), ...[...this.#retained].reverse()];
    for (const path of [ownerKeyPathFor(this.#host.path), ...retiredOwnerKeyFilesFor(this.#host.path)]) {
      try { candidates.push(loadOwnerKeyFile(path)); } catch { /* not a key file */ }
    }
    for (const candidate of candidates) {
      if (candidate === undefined) continue;
      const key = recoverySignerKey(epoch, event, candidate.keyId);
      if (key !== undefined && key.scheme === candidate.scheme && key.credential.toLowerCase() === candidate.credential.toLowerCase()) return candidate;
    }
    return undefined;
  }

  /** Whether `signer` signs at `position` only as a recovery signer (not a key in force there). */
  #isRecoverySigner(state: ReplayState, position: number, signer: Signer): boolean {
    return !ownerKeyInForce(state, position, signer) && this.#recoverySignerAt(state, position)?.keyId === signer.keyId;
  }

  /**
   * A client sends a statement by a recovery signer only to a witness that advertises `recoverySigner` (SCOPING-02 §2):
   * asked once per process (GET /v1/witness). Throws WITNESS_REJECTED naming the witness otherwise.
   */
  async #requireRecoverySigner(runtime: Runtime): Promise<void> {
    if (runtime.recoverySigner === undefined) runtime.recoverySigner = (await runtime.client.info()).recoverySigner === true;
    if (!runtime.recoverySigner) {
      throw new EngineError("WITNESS_REJECTED", `witness ${runtime.config.url} does not accept a recovery's head statement signed by a key the recovery reveals (it does not advertise recoverySigner: an older witness); nothing was sent to it. Upgrade the witness, or remove it`,
        { reason: "RECOVERY_SIGNER_UNSUPPORTED", url: runtime.config.url });
    }
  }

  /**
   * The witness recovery signer's checks before a pure recovery signs anything (SCOPING-03 §2; Astra's control 1), by pure
   * reads: for every witness of the policy, the newest head it was VERIFIED to hold on this history (this process's
   * verified answer, or the side file's HEAD receipt checked with the configured verifier key: never side-file text)
   * must be exactly `state.head`, the head the recovery extends. `NONE`: no such evidence (absent, unverifiable, another
   * origin or history, or a head that is not on this history); `BEHIND`: the witness was last seen at an earlier head (the
   * last good head would not be previousHead). Both refuse, fail closed; the witnesses' own checks stay mandatory.
   */
  recoveryEvidence(state: ReplayState): readonly Readonly<{ url: string; status: "AT_HEAD" | "BEHIND" | "NONE"; position?: number }>[] {
    if (!this.active) return Object.freeze([]);
    return Object.freeze(this.#runtimes.map((runtime) => {
      const candidates = [runtime.held, this.#storedHeld(runtime, state)].filter((candidate): candidate is Held =>
        candidate !== undefined && isPrefix(candidate.head, state) && state.events[candidate.head.position]?.timestamp === candidate.head.canonicalTime);
      const best = candidates.sort((a, b) => b.head.position - a.head.position)[0];
      const url = runtime.config.url;
      if (best === undefined) return Object.freeze({ url, status: "NONE" as const });
      if (best.head.position === state.head.position) return Object.freeze({ url, status: "AT_HEAD" as const });
      return Object.freeze({ url, status: "BEHIND" as const, position: best.head.position });
    }));
  }

  /** The witnesses of the policy that do not advertise `recoverySigner`, or did not answer (asked now: a network request). */
  async recoverySignerLacking(): Promise<readonly Readonly<{ url: string; message: string }>[]> {
    if (!this.active || this.#host.inspect) return Object.freeze([]);
    const lacking: { url: string; message: string }[] = [];
    await Promise.all(this.#runtimes.map(async (runtime) => {
      try { await this.#requireRecoverySigner(runtime); } catch (error) {
        if (runtime.recoverySigner !== false) runtime.recoverySigner = undefined;
        lacking.push({ url: runtime.config.url, message: messageOf(error) });
      }
    }));
    return Object.freeze(lacking);
  }

  /**
   * The heads whose statements a witness still needs and that no available key
   * can sign: each rotation head `r` the witness has not recorded (its `epochs`
   * lack the epoch from `r + 1`) and does not hold yet (`latest` before `r`),
   * signed only by the key that rotation retired; and the current head.
   * `epochs` / `latest` `undefined`: the witness is unknown (every rotation head counts).
   */
  headsWithoutSigner(state: ReplayState, witness: Readonly<{ epochs?: readonly OwnerKeyEpoch[]; latest?: Readonly<{ position: number }> | null }> = {}): readonly number[] {
    const missing: number[] = [];
    const recorded = new Set((witness.epochs ?? []).map((epoch) => epoch.fromPosition));
    for (const rotation of localRotations(state)) {
      if (recorded.has(rotation.r + 1)) continue;
      if (witness.latest !== undefined && witness.latest !== null && witness.latest.position >= rotation.r) continue;
      if (this.#signerAt(state, rotation.r) === undefined) missing.push(rotation.r);
    }
    const head = state.head.position;
    const held = witness.latest !== undefined && witness.latest !== null && witness.latest.position >= head;
    if (head > 0 && !held && !missing.includes(head) && this.#signerAt(state, head) === undefined) missing.push(head);
    return Object.freeze(missing);
  }

  // ---- owner integration

  /**
   * Before the first owner-keyed write of this process: a network view (never
   * the side file's word). Rollback evidence throws; unreachable witnesses do
   * not (the statements queue). `undefined` when there is nothing to wait for,
   * so a write that needs no network stays synchronous up to the store lock.
   * At the unwitnessed-events bound it flushes first, as `irontrellis witness sync` does: runtime events (refusals, effects,
   * intents) count toward the bound but queue no statement, so without the flush the next owner write would be refused.
   * Rollback evidence and invalid answers throw as before; an unreachable witness falls through to guardWrite.
   */
  beforeOwnerWrite(): Promise<void> | undefined {
    if (!this.active || this.#host.inspect) return undefined;
    if (this.#alarm !== undefined) throw this.#alarm;
    const state = this.#state();
    if (state === undefined || !this.#ownerKeyed(state)) return undefined;
    // A prepared rotation left by an interrupted rotation (docs/reference/witness-operations.md §7.1) is resolved before any owner write.
    const pending = pendingRotationRecordPresent(this.#pendingPath); // MR-477: never "none" when it cannot be examined
    const atLimit = this.#unwitnessed(state) >= this.#policy!.maxUnwitnessedEvents;
    if (this.#writeChecked && this.#openChecked && !pending && !atLimit) return undefined;
    this.#writeChecked = true;
    const started = answeredSinceNow();
    const checked = this.check({ force: true }).then(async () => {
      if (pending && await this.#settlePending(started) === "DELIVERED") await this.check({ force: true });
    });
    return (atLimit ? checked.then(() => this.flush()) : checked).then(undefined, (error: unknown) => {
      // A recovered rotation's statement this check could not queue is that rotation's finding, never availability (decision 2).
      if (recoveredRotationOf(error) !== undefined) throw error;
      if (this.#isAlarm(error) || (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW"))) throw error;
      // A witness that refused the registration, or denies one it signed: the write is refused (guardWrite would refuse it too).
      if (error instanceof EngineError && error === this.#refused()) throw error;
      // Not enough verifiable answers and one of them did not verify (a missing or wrong signed latest note, a tampered
      // receipt: possibly an older answer replayed to hide a rollback, docs/reference/witness-protocol.md §9.8): that is not unavailability, the
      // write is refused (nothing is appended to a copy no witness vouched for). The next write asks again.
      if (error instanceof EngineError && error.code === "WITNESS_UNAVAILABLE" && (error.detail as { cause?: unknown } | undefined)?.cause === "WITNESS_INVALID_RESPONSE") {
        this.#writeChecked = false;
        // QUORUM-REFUSAL: with head refusal records active, the refusal is the one guardWrite gives (same plain message).
        const headRefused = this.#headRefusedError(this.#state());
        if (headRefused !== undefined) throw headRefused;
        throw unavailable(`history ${this.#host.path}: owner writes are refused: ${error.message}`, { ...(error.detail as Record<string, unknown>), reason: "INVALID_ANSWER" });
      }
      // Unreachable: the write proceeds and its statement waits for a verified view (never signed before one); at the bound,
      // guardWrite then refuses it under the lock (MAX_UNWITNESSED, naming this error).
      if (atLimit && error instanceof EngineError) this.#lastError = error;
      if (this.#pendingOpen !== undefined && this.#policy!.requireOnOpen) throw this.#pendingOpen;
    });
  }

  /**
   * SESSION-WITNESS-GATE (Astra-Sec 20261109T200931Z): before a write or dispatch of a writer WITHOUT the owner key, while
   * head refusal records are active and the two-gate test fails on what this process has verified: one read round (the
   * one before an owner write; it signs nothing), so the members without a refusal can show fresh valid answers and a
   * healthy quorum is not frozen by one refusing member. Rollback and split-view evidence throw; anything else is left to
   * the synchronous decision under the lock (guardWrite / guardInitiation), which refuses while the gate still fails.
   */
  beforeSessionWrite(): Promise<void> | undefined {
    if (!this.active || this.#host.inspect) return undefined;
    if (this.#alarm !== undefined) throw this.#alarm;
    const state = this.#state();
    if (state === undefined || !isTrellis(state.format) || this.#ownerKeyed(state)) return undefined;
    if (this.#headRefusedError(state) === undefined) return undefined;
    return this.check({ force: true }).then(() => undefined, (error: unknown) => {
      if (this.#isAlarm(error) || (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW"))) throw error;
    });
  }

  /**
   * After an owner write: sync mode submits now, and so does a change of the owner policy in async mode (`now`). Every
   * failure is recorded (guardWrite names it at the bound) and then thrown: the write has committed, and the caller's one
   * classifier (post-append.ts benignWitnessDelivery) decides whether it is a reported pending delivery (unreachable: the
   * statement stays queued) or a finding (a refusal, an invalid answer, rollback or split-view evidence, anything unknown).
   * CHECKPOINT-OUTCOME-01: this used to swallow all but rollback and split view, so a witness refusing the committed head
   * left the write looking delivered.
   */
  afterOwnerWrite(now = false): Promise<void> | undefined {
    if (!this.active || this.#host.inspect || (this.#policy!.mode !== "sync" && !now)) return undefined;
    const state = now ? this.#state() : undefined;
    // A handle that only collects the signatures signs no head statement: the change stands, and the answer says that this handle sent nothing.
    if (state !== undefined && !this.#ownerKeyed(state)) {
      throw new EngineError("KEY_UNAVAILABLE", `this handle holds no owner key in force, so it sent no head statement for position ${state.head.position}; run irontrellis witness sync with an owner key`);
    }
    return this.submit().then(() => undefined, (error: unknown) => {
      if (!this.#isAlarm(error) && !(error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW"))) {
        this.#lastError = error instanceof EngineError ? error : unavailable(messageOf(error));
      }
      // Astra-Sec 071512Z (a): a head not delivered (pending or refused) makes the next owner write ask the witnesses again.
      this.#writeChecked = false;
      throw error;
    });
  }

  // ---- two-phase rotation (docs/reference/witness-operations.md §7.1)

  /** The verifier keys of the witnesses the history binds (the ones a two-phase rotation needs). */
  #boundKeys(): ReadonlySet<string> {
    return this.#groups.find((group) => group.name === "bound")?.keys ?? new Set<string>();
  }

  /** True when the history binds remote witnesses (the two-phase rotation is the default then). */
  get hasBoundWitnesses(): boolean {
    return this.active && this.#boundKeys().size > 0;
  }

  /** The URLs of the bound witnesses this process has not verified at exactly `head` since `since` (a flush brings them there).
   * MR-212: "since" holds only when both clocks agree (answeredSince), so a backward wall-clock step cannot pass an
   * older answer off as one from this round. */
  boundNotAt(head: Readonly<{ hash: string; position: number }>, since: AnsweredSince): readonly string[] {
    const bound = this.#boundKeys();
    return Object.freeze(this.#runtimes.filter((runtime) => bound.has(runtime.config.verifierKey) &&
      !(runtime.known !== undefined && answeredSince(runtime.known, since) && sameHead(runtime.known.head, head))).map((runtime) => runtime.config.url));
  }

  /**
   * Hands the prepared rotation (with its old-key statement for head r, `previous` = r - 1) to every bound witness in one
   * `POST …/key-events` each, without the writer lock of this session (the caller, `rotateOwnerKey`, holds the store's).
   * Nothing is learned yet: `commitDelivered` does it once head r is in the file. `accepted`: witnesses that now hold head
   * r; `refused`: decided against it; `unknown`: no answer that says either (`#deliver`), with the code of the finding or failure.
   */
  async deliverPreparedRotation(record: PendingRotationRecord): Promise<Readonly<{ accepted: readonly string[]; refused: readonly Readonly<{ url: string; code: string; message: string }>[]; unknown: readonly Readonly<{ url: string; message: string; code?: string }>[] }>> {
    const bound = this.#boundKeys();
    const accepted: string[] = [], refused: { url: string; code: string; message: string }[] = [], unknown: { url: string; message: string; code?: string }[] = [];
    this.#delivered = [];
    await Promise.all(this.#runtimes.filter((runtime) => bound.has(runtime.config.verifierKey)).map(async (runtime) => {
      const url = runtime.config.url, answer = await this.#deliver(runtime, record, 2);
      if (answer.kind === "ACCEPTED") {
        this.#delivered.push({ runtime, epochs: answer.epochs, latest: answer.latest });
        accepted.push(url);
      } else if (answer.kind === "REFUSED") refused.push({ url, code: answer.code, message: answer.message });
      else unknown.push({ url, message: answer.message, ...(answer.code === undefined ? {} : { code: answer.code }) });
    }));
    return Object.freeze({ accepted: Object.freeze(accepted), refused: Object.freeze(refused), unknown: Object.freeze(unknown) });
  }

  /**
   * One witness and the prepared rotation. A lost answer is never a refusal: the witness may still record what it was sent, and
   * `GET /v1/histories/:id` answers without waiting for an append that is under way. So a GET can only confirm that the
   * rotation did happen. When it shows the old head, the same POST is sent once more: the witness takes its writes one
   * after the other and answers an event it already holds with the stored receipt, so its answer to the repeat decides.
   * `REFUSED` is only a final decision of the witness about this rotation (KEY_EVENT_DECISIONS, or STALE_PREVIOUS from past it), on
   * the first delivery as on every later one: a server in front of it can pass the POST on and still answer something else. And
   * nothing that comes after a 200 or 201 is a refusal: a proof that fails then, a 429 to its question or a split view leaves the
   * outcome open (`#failed` keeps the alarm). `posts`: how often this command sends it, 2 when it prepared the rotation, else 1.
   */
  async #deliver(runtime: Runtime, record: PendingRotationRecord, posts: 1 | 2): Promise<Delivery> {
    const at = (head: HistoryHead) => Object.freeze({ hash: head.hash, position: head.position });
    const holds = (latest: RemoteWitnessedHead | null | undefined): latest is RemoteWitnessedHead => latest !== null && latest !== undefined && sameHead(latest.head, record.head) && latest.head.canonicalTime === record.head.canonicalTime;
    let taken = false;
    for (let sent = 1; ; sent += 1) {
      const post: KeyEventPost = {};
      let open: Extract<Delivery, { kind: "UNKNOWN" }>;
      try {
        const result = await runtime.client.keyEvent(record.historyId, { event: record.event, previousHead: at(record.previousHead), eventHead: at(record.head), statement: record.statement }, post);
        if (result.kind === "ACCEPTED") return holds(result.latest) ? { kind: "ACCEPTED", epochs: result.epochs, latest: result.latest } : { kind: "UNKNOWN", message: "the witness recorded the rotation but its latest head is another one" };
        const code = result.kind === "REJECTED" ? result.code : result.kind, message = "message" in result ? result.message : "the history is not registered with this witness";
        const latest = result.kind === "STALE_PREVIOUS" ? result.latest?.head : undefined;
        const past = latest !== undefined && latest.position > record.previousHead.position && !sameHead(latest, record.head);
        // Another head at the old head's own position is a conflicting head, not a later one: it decides nothing about this rotation. (A
        // split view of the log never gets here: the client checks `latest` against the log it saw before and throws, below.)
        const conflict = latest !== undefined && latest.position === record.previousHead.position && !sameHead(latest, record.previousHead);
        if (!taken && (past || KEY_EVENT_DECISIONS.has(code))) return { kind: "REFUSED", code, message };
        open = { kind: "UNKNOWN", code, message: conflict ? `the witness shows a conflicting head at position ${latest!.position} (${latest!.hash}), where this history has ${record.previousHead.hash}` : message };
      } catch (error) {
        this.#failed(runtime, error);
        taken ||= post.status === 200 || post.status === 201;
        open = { kind: "UNKNOWN", message: messageOf(error), ...(error instanceof EngineError ? { code: error.code } : {}) };
      }
      try {
        const info = await runtime.client.history(record.historyId);
        if (info !== undefined && holds(info.latest)) return { kind: "ACCEPTED", epochs: info.epochs, latest: info.latest };
        if (sent >= posts || info === undefined || info.latest === null || !sameHead(info.latest.head, record.previousHead)) return open;
      } catch (again) {
        return { ...open, message: `${open.message}; asked again: ${messageOf(again)}` };
      }
    }
  }

  /** Once the prepared rotation is in the file: what the accepting witnesses answered (their epochs, their latest head r) is learned. */
  commitDelivered(): void {
    for (const { runtime, epochs, latest } of this.#delivered) {
      runtime.epochs = epochs;
      this.#learn(runtime, latest.head);
      this.#hold(runtime, latest);
      runtime.registered = true;
      runtime.lastError = undefined;
    }
    this.#delivered = [];
    this.#persistKnowledge({ sealAsync: true });
  }

  /**
   * Runs `append` (the prepared rotation's own append) past the ROTATION_PENDING guard; past the closed `requireOnOpen` gate
   * too when `record` is, byte for byte, the rotation the running check counted (#completeCounted), and only this once.
   * What the comparison guards: while the counted append waits for the writer lock, a submission round of the same handle can
   * come first with a record it read itself (#reconcile). Any other record than the counted one stays refused.
   */
  allowingPending<T>(append: () => T, record?: PendingRotationRecord): T {
    const counted = record !== undefined && this.#countedRotation !== undefined && canonicalEncode(record) === canonicalEncode(this.#countedRotation);
    if (counted) this.#countedRotation = undefined;
    this.#pendingAllowed += 1;
    this.#completing = counted;
    try { return append(); } finally { this.#pendingAllowed -= 1; this.#completing = false; }
  }

  /** While a two-phase rotation of this process is between delivery and its local append, a witness answer holding head r waits for it. */
  beginPreparedRotation(): () => void {
    let end!: () => void;
    const done = new Promise<void>((resolve) => { end = resolve; });
    this.#preparing = done;
    return () => { if (this.#preparing === done) this.#preparing = undefined; end(); };
  }

  /**
   * Resolves an interrupted prepared rotation (docs/reference/witness-operations.md §7.1): every witness is asked; one that holds its head
   * makes the store append it (`COMPLETED`); when every bound witness answered and none holds it, it is delivered again
   * (`#settlePending`): then completed, or removed when each refuses it (`DISCARDED`). `RECORDED` / `OBSOLETE`: the record is
   * left over (the owner removes it and settles the key files); `UNRESOLVED`: the witnesses have not decided it. Rollback evidence throws.
   */
  async resolvePending(): Promise<"NONE" | "RECORDED" | "OBSOLETE" | "COMPLETED" | "DISCARDED" | "UNRESOLVED"> {
    if (!pendingRotationRecordPresent(this.#pendingPath)) return "NONE"; // MR-477: only ENOENT is "NONE"
    const record = readPendingRotation(this.#pendingPath);
    if (record === undefined) return "NONE";
    if (record === null) throw unknownRotationRecord(this.#pendingPath);
    const state = this.#state();
    if (state === undefined) return "OBSOLETE";
    const assessment = assessPendingRotation(state, record);
    if (assessment.status === "INCOMPLETE") {
      if (this.#host.inspect || this.#disabled || this.#host.signer() === undefined) return "UNRESOLVED";
      throw new EngineError("READ_UNAVAILABLE", assessment.reason, { reason: "ROTATION_BATCH_INCOMPLETE" });
    }
    const before = assessment.status;
    if (before !== "OUTSTANDING") return before;
    if (this.#disabled || this.#host.inspect || this.#host.leavesKeyChange?.() === true) return "UNRESOLVED";
    const started = answeredSinceNow();
    const ask = async (): Promise<boolean> => {
      if (this.active) {
        await Promise.all(this.#runtimes.map((runtime) => this.#refresh(runtime)));
        this.#persistKnowledge();
        await this.#settleSideWrites();
        const recovered = this.#takeRecoveryFailure(); // reported by this call, which recovered the rotation
        if (recovered !== undefined) throw recovered;
        if (this.#alarm !== undefined) throw this.#alarm;
      }
      const after = this.#state();
      return after !== undefined && judgePendingRotation(after, record).status === "RECORDED";
    };
    if (await ask()) return "COMPLETED";
    const settled = await this.#settlePending(started);
    if (settled === "DISCARDED") return settled;
    return settled === "DELIVERED" && await ask() ? "COMPLETED" : "UNRESOLVED";
  }

  /**
   * Settles an OUTSTANDING record after every bound witness answered since `since` and none of them showed its head. That does
   * not say that none will record it (`#deliver`), so the record is not discarded for it: the rotation is delivered again.
   * `DELIVERED`: a witness holds its head now, and the caller asks the witnesses once more, whose answer completes it as always.
   * `DISCARDED`: every bound witness refused it by its own answer; or a key file it staged is certainly not there any more, so
   * that it can never be completed (then it is not sent either, and the operator is told what a late record there means).
   * `UNRESOLVED`: everything stays as it is, also when a staged key file is there and cannot be used now.
   * Only by a handle with the owner key in force, or by one of the two commands that settle a key change after the loss of the key
   * (owner-state.ts settleKeyChange); with its `requireOnOpen` gate open, and not one that leaves an interrupted key
   * change to a person (owner-state.ts leaveKeyChange: the hooks, a connector renewal, the gateway).
   * MR-212: "answered since" needs both clocks to agree (answeredSince). On the wall clock alone, a backward step made a
   * witness's older answer look newer than the start, so a silent witness counted as having answered in this round.
   */
  async #settlePending(since: AnsweredSince): Promise<"DELIVERED" | "DISCARDED" | "UNRESOLVED"> {
    const early = this.#state();
    if (early === undefined || this.#outstanding(early) === undefined) return "UNRESOLVED";
    if (this.#preparing !== undefined) await this.#preparing; // this process's own rotation is under way
    const state = this.#state();
    const record = state === undefined ? undefined : this.#outstanding(state);
    if (record === undefined || state === undefined || unknownRotationBatch(state, record)) return "UNRESOLVED";
    const bound = this.#boundKeys();
    const runtimes = this.#runtimes.filter((runtime) => bound.has(runtime.config.verifierKey));
    if (runtimes.length < bound.size || runtimes.some((runtime) => runtime.known === undefined || !answeredSince(runtime.known, since) || sameHead(runtime.known.head, record.head))) return "UNRESOLVED";
    // The record is OUTSTANDING: replay accepted the change with every signature it needs, and its seal holds. Nothing is signed here.
    if ((!this.#ownerKeyed(state) && this.#host.settlesKeyChange?.() !== true) || this.#pendingOpen !== undefined || this.#host.leavesKeyChange?.() === true) return "UNRESOLVED";
    // One owner command comes here more than once: a repeat that just got no decision is not made again by the same command.
    if (this.#undecided?.eventId === record.event.id && performance.now() - this.#undecided.at < REPEAT_PAUSE_MS) return "UNRESOLVED";
    // Both looks under the writer lock, against the file read there: another process may have delivered, completed or replaced it.
    const unchanged = (now: ReplayState | undefined): boolean => {
      const saved = now === undefined ? undefined : this.#outstanding(now);
      return saved !== undefined && canonicalEncode(saved) === canonicalEncode(record);
    };
    try {
      const found = await this.#host.locked((now) => unchanged(now) ? { keys: pendingRotationKeysProblem(this.#host.path, record) } : undefined);
      if (found === undefined || found.keys?.gone === false) return "UNRESOLVED";
      if (found.keys === undefined) {
        const answers = await Promise.all(runtimes.map((runtime) => this.#deliver(runtime, record, 1)));
        await this.#settleSideWrites();
        if (answers.some((answer) => answer.kind === "ACCEPTED")) return "DELIVERED";
        const undecided = answers.flatMap((answer, i) => answer.kind === "UNKNOWN" ? [Object.freeze({ url: runtimes[i]!.config.url, message: answer.message })] : []);
        if (undecided.length > 0) {
          this.#undecided = { eventId: record.event.id, at: performance.now(), witnesses: Object.freeze(undecided) };
          return "UNRESOLVED";
        }
      }
      const discarded = await this.#host.locked((now) => {
        if (!unchanged(now)) return false;
        if (record.publication) discardRotationPublication(this.#pendingPath, record.event.id, record.publication);
        removePendingRotation(this.#pendingPath);
        return true;
      });
      if (!discarded) return "UNRESOLVED";
      if (found.keys !== undefined) tellOperator(`irontrellis: the owner key change prepared at position ${record.head.position} was discarded: ${found.keys.reason}. A witness may still record it from an earlier delivery; a later WITNESS_AHEAD may concern this key change\n`);
      return "DISCARDED";
    } catch (error) {
      if (error instanceof EngineError && error.code === "STORE_BUSY") return "UNRESOLVED"; // another writer: a later command settles it
      throw error;
    }
  }

  /**
   * The last good head L for the key-event bundle of the rotation at `r` (docs/reference/witness-operations.md §7.3, §7.4): the newest head a
   * bound witness that has not recorded the rotation (as far as this process knows; else any bound witness) held on its
   * chain before r, from this process or the side file's receipts. `undefined` when none is known.
   */
  chainFrom(state: ReplayState, r: number): StatementHead | undefined {
    const bound = this.#boundKeys();
    const runtimes = this.#runtimes.filter((runtime) => bound.has(runtime.config.verifierKey));
    const lacking = runtimes.filter((runtime) => runtime.epochs === undefined || !runtime.epochs.some((epoch) => epoch.fromPosition === r + 1));
    for (const group of [lacking, runtimes]) {
      for (const runtime of group) {
        const last = this.#lastGood(runtime, state, r - 1);
        if (last !== undefined) return last.head;
      }
    }
    return undefined;
  }

  /**
   * After an owner key rotation (docs/WITNESS.md §7): the rotation is pushed to every witness right away, in async mode
   * too (not left to the worker): until a witness records it, that witness still accepts head statements signed by the
   * retired key. Rollback evidence throws; an unreachable witness leaves the rotation first in the queue (the worker and
   * every later submission post it before any later head) and `witness status` shows it pending.
   */
  afterRotation(): Promise<void> | undefined {
    if (!this.active || this.#host.inspect) return undefined;
    return this.submit().then(() => undefined, (error: unknown) => {
      if (this.#isAlarm(error) || (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW"))) throw error;
      this.#lastError = error instanceof EngineError ? error : unavailable(messageOf(error));
      if (this.#policy!.mode === "async") this.#schedule(1000);
    });
  }

  /**
   * docs/WITNESS.md §7 step 1, called by `rotateOwnerKey` right after the rotation was appended and
   * before the key files are swapped, while the old signer is held: signs the
   * statement for the rotation head `r` with the old key for every witness
   * whose latest this process verified, and persists it with the rotation
   * (previousHead = head r-1, rotationHead = head r) in the side file.
   */
  async recordRotation(input: Readonly<{ rotation: CanonicalEvent; previousHead: HistoryHead; rotationHead: HistoryHead; oldSigner: Signer }>): Promise<void> {
    if (!this.active || this.#host.inspect) return;
    this.#retained.push(input.oldSigner);
    const state = this.#state();
    if (state === undefined) return;
    // Runs under rotateOwnerKey's writer lock, right after this handle appended the rotation (its trusted head): sign only
    // against a file that still contains it (docs/WITNESS.md §2).
    this.#assertTrusted(state);
    this.#trusted = Object.freeze({ hash: state.head.hash, position: state.head.position });
    const target = headAt(state, input.rotationHead.position);
    const statements: Record<string, SignedHeadStatement> = {};
    if (this.#alarm === undefined && ownerKeyInForce(state, target.position, input.oldSigner)) {
      for (const runtime of this.#runtimes) {
        const origin = this.#originOf(runtime), latest = runtime.known?.head;
        if (origin === undefined || latest === undefined || (latest !== null && (!isPrefix(latest, state) || latest.position >= target.position))) continue;
        try {
          statements[origin] = await signHeadStatement(input.oldSigner, Object.freeze({
            version: HEAD_STATEMENT_VERSION, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain as never, head: target,
            previous: latest === null ? null : Object.freeze({ hash: latest.hash, position: latest.position }),
          }));
        } catch { /* the archived key file signs it later */ }
      }
    }
    const statementItem: PendingStatement = Object.freeze({ kind: "statement", head: target, ...(Object.keys(statements).length === 0 ? {} : { statements: Object.freeze(statements) }) });
    // Q2 (Astra 20261213T000307Z): the pending rotation and its old-key statement are required in the side file. Astra
    // 20261213T043836Z decision 1: staged here, immutable, under the writer lock; written by persistStagedRotations once the
    // writer lock is released (never a wait inside history exclusion).
    const rotationItem: PendingRotation = Object.freeze({
      kind: "rotation", rotation: JSON.parse(JSON.stringify(input.rotation)) as Record<string, unknown>,
      previousHead: Object.freeze({ hash: input.previousHead.hash, position: input.previousHead.position }), rotationHead: Object.freeze({ hash: input.rotationHead.hash, position: input.rotationHead.position }),
    });
    this.#stagedRotations.push(Object.freeze({ eventId: input.rotation.id, position: input.rotationHead.position as U53, historyId: state.eventHistoryHashes[0]!, rotationHead: rotationItem.rotationHead, statementItem, rotationItem }));
  }

  /**
   * The rotations recordRotation staged, into the side file, after the writer lock is released: an asynchronous, bounded wait for
   * the side file's lock. The history is read again first (the rotation head must still be in it); under the side file's lock the
   * queue is read as it is (another writer's items kept) and this rotation is never queued twice. Returns the first failure with
   * the rotation it belongs to (a finding of that committed rotation), else undefined.
   */
  async persistStagedRotations(): Promise<Readonly<{ failure: EngineError; eventId: string; position: U53 }> | undefined> {
    const staged = this.#stagedRotations.splice(0);
    let first: Readonly<{ failure: EngineError; eventId: string; position: U53 }> | undefined;
    for (const item of staged) {
      try {
        const state = this.#host.state();
        const held = state !== undefined && state.head.position >= item.rotationHead.position ? headAt(state, item.rotationHead.position) : undefined;
        if (held === undefined || held.hash !== item.rotationHead.hash) {
          throw new EngineError("WITNESS_STATE_CONFLICT", `the history no longer holds the rotation at position ${item.rotationHead.position}: it is not queued in the witness side file ${this.#statePath}`,
            { reason: "HISTORY_CHANGED", phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
        }
        await this.#updateRequiredAsync((doc, raw) => {
          this.#assertStagedHead(item.historyId, item.rotationHead, raw, "the pending rotation");
          const kept = doc.pending.filter((p) => p.kind !== "statement" || p.statements !== undefined);
          const hasRotation = kept.some((p) => p.kind === "rotation" && p.rotationHead.hash === item.rotationHead.hash && p.rotationHead.position === item.rotationHead.position);
          const hasStatement = item.statementItem.statements === undefined
            ? kept.some((p) => p.kind === "statement" && sameHead(p.head, item.statementItem.head))
            : kept.some((p) => p.kind === "statement" && p.statements !== undefined && sameHead(p.head, item.statementItem.head));
          if (hasRotation && hasStatement) return kept.length === doc.pending.length ? undefined : { ...doc, pending: kept };
          if (hasRotation) {
            // The statement goes before its rotation, as when both are queued together.
            const at = kept.findIndex((p) => p.kind === "rotation" && p.rotationHead.hash === item.rotationHead.hash);
            return { ...doc, pending: [...kept.slice(0, at), item.statementItem, ...kept.slice(at)] };
          }
          return { ...doc, pending: [...kept, ...(hasStatement ? [] : [item.statementItem]), item.rotationItem] };
        });
      } catch (error) {
        first ??= Object.freeze({ failure: requiredSideFileFailure(error, "the pending rotation and its old-key statement"), eventId: item.eventId, position: item.position });
      }
    }
    if (staged.length > 0 && this.active && this.#policy!.mode === "async") this.#schedule(0);
    return first;
  }

  /** Waits until a quorum holds the current head and every rotation was posted; rejects with the alarm or the last witness error. */
  async flush(): Promise<void> {
    if (!this.active || this.#host.inspect) return;
    if (this.#alarm !== undefined) throw this.#alarm;
    if (pendingRotationRecordPresent(this.#pendingPath)) await this.resolvePending(); // MR-477: refuses when it cannot be examined
    const state = this.#state();
    if (state === undefined || (!this.#ownerKeyed(state) && !this.#hasPresigned())) return;
    await this.submit();
  }

  /**
   * Q3: settles a creation policy write staged at the append (its one attempt found the side file's lock held): waited for
   * asynchronously, on one bounded budget, outside the history's writer lock. Returns the failure that remains, once.
   */
  async settleCreationPolicy(): Promise<unknown> {
    const staged = this.#creationPolicyFailure;
    if (staged === undefined || this.#explicit === undefined) return this.takeCreationPolicyFailure();
    // Retried only after a known busy result that took nothing and changed nothing.
    const outcome = witnessUpdateOutcomeOf(staged);
    const busy = staged instanceof EngineError && staged.code === "STORE_BUSY" && outcome?.acquired === false && outcome.publication === "unchanged";
    if (!busy) return this.takeCreationPolicyFailure();
    this.#creationPolicyFailure = undefined;
    const base = this.#creationPolicyBase;
    this.#creationPolicyBase = undefined;
    const desired = storedPolicyOf(this.#explicit);
    let changed: "edit" | "history" | "unknown" | undefined;
    try {
      // Against the side file as it is under the lock (Astra 20261213T040711Z item 1): the same policy is a no-op; the staged base
      // unchanged installs it; anything else (an edit or a clear acknowledged meanwhile, another history, an unknown base) is kept.
      await this.#updateRequiredAsync((doc, raw) => {
        changed = undefined;
        // The raw identity first, before any no-op: a side file of another history that appeared after the stage (not the old one
        // this write was staged over) is kept (Astra 20261213T043836Z).
        const own = this.#historyId();
        const staged = base !== undefined && base.known ? base.historyId : undefined;
        if (raw.historyId !== undefined && own !== undefined && raw.historyId !== own && raw.historyId !== staged) { changed = "history"; return undefined; }
        if (JSON.stringify(doc.policy ?? null) === JSON.stringify(desired)) return undefined;
        if (base === undefined || !base.known) { changed = "unknown"; return undefined; }
        const id = this.#historyId();
        // This process's own side-file writes stamp its history id; only another history's is a change of identity.
        if (doc.historyId !== undefined && id !== undefined && doc.historyId !== id) { changed = "history"; return undefined; }
        if (JSON.stringify(doc.policy ?? null) !== JSON.stringify(base.policy ?? null)) { changed = "edit"; return undefined; }
        return { ...doc, policy: desired };
      });
      this.#load();
    } catch (error) { return error; }
    if (changed === undefined) return undefined;
    return new EngineError("WITNESS_STATE_CONFLICT", changed === "edit"
      ? `the witness policy of the new history was not written into the side file ${this.#statePath}: another writer changed the side file's policy after the creation staged its write, and that change is kept`
      : changed === "history" ? `the witness policy of the new history was not written into the side file ${this.#statePath}: the side file now belongs to another history state than the one the write was staged against`
      : `the witness policy of the new history was not written into the side file ${this.#statePath}: what it held when the write was staged could not be read, so it is not replaced blindly`,
      { reason: "POLICY_CHANGED", phase: "change", publication: "unchanged", durability: "none", released: true, statePath: this.#statePath });
  }

  /** The side file's own policy when the creation's policy write was staged (see settleCreationPolicy). */
  #creationPolicyBase: Readonly<{ known: true; policy: StoredPolicy | undefined; historyId: ContentHash | undefined }> | Readonly<{ known: false }> | undefined;

  /** Q3: the creation's side-file policy failure, once (the owner API reports it as a committed finding). */
  takeCreationPolicyFailure(): unknown {
    const failure = this.#creationPolicyFailure;
    this.#creationPolicyFailure = undefined;
    return failure;
  }

  /** The split-view alarms the side file records for this verifier key now: what a later edit may clear, exactly. */
  observedSplitViews(verifierKey: string): readonly ObservedAlarm[] {
    const doc = this.#readDoc() ?? this.#doc;
    return Object.freeze(Object.values(doc?.witnesses ?? {}).filter((entry) => entry.verifierKey === verifierKey && entry.splitView !== undefined)
      .map((entry) => Object.freeze({ verifierKey, detectedAt: entry.splitView!.detectedAt, message: entry.splitView!.message })));
  }

  /**
   * Edits the side-file policy under the side file's lock, in one read/change/replace (WITNESS-STATE-FIX-DESIGN-02 section 9.2;
   * Astra 20261213T001608Z section 3). `edit` receives the editable policy computed from the LOCKED document: the persisted
   * policy, pinned and completed by the history's bindings, never this handle's explicit options or the operator's minimum. It
   * returns KEEP, SET (validated) or CLEAR. `clearSplitView` clears only the alarms the caller observed (detectedAt and message
   * equal), never one matched by key alone. `forget` drops the side file's entries of those verifier keys (an accepted loss).
   * Required: a failure is thrown and nothing is reported as applied. The result says what the policy was and became.
   */
  /** The edit of updatePolicy and updatePolicyAsync: the locked change and how its result is read. */
  #policyEditor(edit: (current: StoredPolicy | undefined, stored: StoredPolicy | undefined) => PolicyEdit, options: Readonly<{ clearSplitView?: readonly ObservedAlarm[]; forget?: readonly string[]; forgetObserved?: readonly ObservedSideEntry[]; restoreSplitView?: readonly ObservedAlarm[] }>): Readonly<{ change: (doc: WitnessStateDoc) => WitnessStateDoc | undefined; finish: (outcome: WitnessUpdateOutcome) => PolicyChange }> {
    let state: ReplayState | undefined;
    // Staged before the lock (no store call inside it). When the history's bindings cannot be read, the edit refuses: an editable
    // view computed without them would drop the bound witnesses (Astra 20261213T013806Z section 3).
    try { state = this.#host.state(); } catch (error) {
      throw new EngineError("WITNESS_UNREADABLE", `the history's witness bindings could not be read (${messageOf(error)}), so the side-file policy of ${this.#statePath} is not edited`, { reason: "WITNESS_STATE_UNREADABLE", witnessPath: this.#statePath });
    }
    let before: StoredPolicy | undefined, after: StoredPolicy | undefined, cleared: ObservedAlarm[] = [], forgot: string[] = [];
    const change = (doc: WitnessStateDoc): WitnessStateDoc | undefined => {
      const base = doc.policy === undefined ? undefined : normalizeWitnessPolicy(doc.policy);
      const editable = this.#policyParts(base, false, undefined, () => true, state, false).editable;
      before = editable === undefined ? undefined : storedPolicyOf(editable);
      // `stored`: the side file's own policy as it is under the lock (no bindings merged in), for a caller that compares it with
      // what it staged (owner.ts addWitness: the history's bindings, its own included, are not a change of the side file).
      const result = edit(before, doc.policy);
      after = result.kind === "set" ? storedPolicyOf(normalizeWitnessPolicy(result.policy)) : result.kind === "clear" ? undefined : before;
      cleared = []; forgot = [];
      const witnesses: Record<string, SideWitness> = {};
      for (const [origin, entry] of Object.entries(doc.witnesses)) {
        // The accepted-loss forget (Astra 20261213T043910Z): only the entries the caller captured before its wait, at the same origin
        // with the same evidence, whatever their dates. A replaced alarm, an addition or the same key at another origin is kept.
        const captured = options.forgetObserved === undefined || options.forgetObserved.some((o) => o.origin === origin && sameEvidence(o.entry, entry));
        if (options.forget?.includes(entry.verifierKey) && captured) { forgot.push(origin); continue; }
        const alarm = entry.splitView;
        const observed = alarm === undefined ? undefined : options.clearSplitView?.find((a) => a.verifierKey === entry.verifierKey && a.detectedAt === alarm.detectedAt && a.message === alarm.message);
        if (observed !== undefined) { const { splitView: _cleared, ...rest } = entry; witnesses[origin] = rest; cleared.push(observed); }
        else witnesses[origin] = entry;
      }
      // An undo puts back the alarms its call cleared, where the entry has none now (a newer one is never replaced).
      let restored = 0;
      for (const alarm of options.restoreSplitView ?? []) {
        const at = Object.keys(witnesses).find((origin) => witnesses[origin]!.verifierKey === alarm.verifierKey && witnesses[origin]!.splitView === undefined);
        if (at !== undefined) { witnesses[at] = { ...witnesses[at]!, splitView: { detectedAt: alarm.detectedAt, message: alarm.message } }; restored += 1; }
      }
      if (result.kind === "keep" && cleared.length === 0 && forgot.length === 0 && restored === 0) return undefined;
      const { policy: _old, ...rest } = doc;
      const policy = result.kind === "keep" ? doc.policy : after;
      return { ...rest, witnesses, ...(policy === undefined ? {} : { policy }) };
    };
    const finish = (outcome: WitnessUpdateOutcome): PolicyChange => {
    this.#load();
    // `before` and `after` are both built by storedPolicyOf (one key order), so their JSON compares them.
    return Object.freeze({ before, after, changed: JSON.stringify(before ?? null) !== JSON.stringify(after ?? null), clearedAlarms: Object.freeze(cleared), forgotten: Object.freeze(forgot), outcome });
    };
    return { change, finish };
  }

  updatePolicy(edit: (current: StoredPolicy | undefined, stored: StoredPolicy | undefined) => PolicyEdit, options: Readonly<{ clearSplitView?: readonly ObservedAlarm[]; forget?: readonly string[]; forgetObserved?: readonly ObservedSideEntry[]; restoreSplitView?: readonly ObservedAlarm[] }> = {}): PolicyChange {
    const editor = this.#policyEditor(edit, options);
    return editor.finish(this.#updateRequired(editor.change));
  }

  /**
   * updatePolicy for an asynchronous caller (the owner API): a contended side-file lock is waited for with timers on one bounded
   * budget, never a blocking wait (Astra 20261213T030938Z); the locked read, change and replace stay synchronous and short.
   */
  async updatePolicyAsync(edit: (current: StoredPolicy | undefined, stored: StoredPolicy | undefined) => PolicyEdit, options: Readonly<{ clearSplitView?: readonly ObservedAlarm[]; forget?: readonly string[]; forgetObserved?: readonly ObservedSideEntry[]; restoreSplitView?: readonly ObservedAlarm[] }> = {}): Promise<PolicyChange> {
    const editor = this.#policyEditor(edit, options);
    return editor.finish(await this.#updateRequiredAsync(editor.change));
  }

  /** Replaces the side-file policy as a whole (SET or CLEAR) under the lock; required. Prefer updatePolicy with a delta. */
  setPolicy(policy: StoredPolicy | undefined, options: Readonly<{ clearSplitView?: readonly string[] }> = {}): PolicyChange {
    const observed = (options.clearSplitView ?? []).flatMap((key) => this.observedSplitViews(key));
    return this.updatePolicy(() => (policy === undefined ? { kind: "clear" } : { kind: "set", policy }), { clearSplitView: observed });
  }

  /** Re-reads bindings and the side file (after a binding event was appended). */
  reload(): void {
    this.#load();
  }

  /** Observe a newly signed binding before this handle authorizes a read or write. */
  refreshBinding(state: ReplayState | undefined): void {
    // Tolerant inspection deliberately reads without making an enforcement claim.
    if (this.#disabled || this.#tolerant || state === undefined) return;
    const position = (state as ReplayState & { readonly boundPolicyPosition?: number }).boundPolicyPosition;
    const ref = position === undefined ? undefined : `${position}:${state.eventHistoryHashes[position]}`;
    if (ref === this.#bindingRef) return;
    this.#load();
    if (this.#bindingRef !== ref) throw unavailable(`history ${this.#host.path}: cannot load the current signed witness binding`, { reason: "NOT_CHECKED", statePath: this.#statePath });
  }

  // ---- accepting a loss (docs/reference/witness-operations.md §6.2)

  /** The history as the file holds it, without the witness guards (file problems still throw). */
  fileState(): ReplayState | undefined {
    return this.#state();
  }

  /**
   * For each witness (by verifier key): its verified, network-backed evidence
   * that this copy lacks a head it holds (the witness is asked again unless this
   * handle already holds such an alarm for it). Nothing on disk counts (a side
   * file could be forged to make an owner drop a healthy witness). Throws
   * INVALID_INPUT for a witness that is not in the policy, shows no rollback of
   * this copy (its latest is a prefix), cannot be reached, or shows a split view.
   */
  async lossEvidence(verifierKeys: readonly string[]): Promise<readonly LossEvidence[]> {
    const state = this.#state();
    if (!this.active || state === undefined) throw new EngineError("INVALID_INPUT", "this history has no remote witness");
    const evidence: LossEvidence[] = [];
    for (const key of verifierKeys) {
      const runtime = this.#runtimes.find((candidate) => candidate.config.verifierKey === key);
      if (runtime === undefined) throw new EngineError("INVALID_INPUT", `${key} is not a remote witness of this history`);
      let found = this.#lossOf(runtime);
      if (found === undefined) {
        await this.#refresh(runtime);
        await this.#settleSideWrites();
        const recovered = this.#takeRecoveryFailure(); // reported by this call, which recovered the rotation
        if (recovered !== undefined) throw recovered;
        found = this.#lossOf(runtime);
      }
      if (found === undefined) {
        const why = this.#alarms.get(key)?.code === "WITNESS_SPLIT_VIEW" ? "it shows a split view, not a head this copy lacks"
          : runtime.lastError !== undefined ? `it could not confirm one (${runtime.lastError.code}: ${runtime.lastError.message})`
          : "its latest head is a prefix of this copy";
        throw new EngineError("INVALID_INPUT", `witness ${runtime.config.url} shows no rollback of this copy to accept: ${why}. Accepting a loss needs the witness's own verified answer; remove it without accepting a loss, or restore a copy that contains its latest head`,
          { url: runtime.config.url, reason: "NO_LOSS", cause: this.#alarms.get(key)?.code === "WITNESS_SPLIT_VIEW" ? "SPLIT_VIEW" : runtime.lastError !== undefined ? "NO_ANSWER" : "NOTHING_LOST" });
      }
      evidence.push(found);
    }
    return Object.freeze(evidence);
  }

  /** Confirm the exact loss reviewed by co-signers against fresh, verified answers from the selected witnesses. */
  async confirmLossEvidence(historyId: ContentHash, selection: AcceptedLoss, evidence: readonly LossEvidence[]): Promise<readonly LossWitness[]> {
    const receipts: LossWitness[] = [];
    const minimum = minimumWitnessPolicy();
    for (const reviewed of evidence) {
      const witness = selection.runtimes.find(runtime => runtime.config.verifierKey === reviewed.verifierKey);
      if (!witness || witness.config.url !== reviewed.url || minimum?.witnesses.some(w => w.verifierKey === reviewed.verifierKey)) {
        throw new EngineError("INVALID_INPUT", "The selected witness configuration changed during approval. Review the removal again.",
          { reason: "WITNESS_LOSS_SELECTION_CHANGED", url: reviewed.url });
      }
      const info = await witness.client.history(historyId);
      const latest = info?.latest?.head;
      if (!latest || !sameHead(latest, reviewed.head) || latest.canonicalTime !== reviewed.head.canonicalTime) {
        throw new EngineError("INVALID_INPUT", "The witness no longer confirms the head reviewed for removal. Review the loss again.",
          { reason: "WITNESS_LOSS_HEAD_CHANGED", url: reviewed.url, reviewedHead: reviewed.head, latestHead: latest ?? null });
      }
      receipts.push({ url: reviewed.url, verifierKey: reviewed.verifierKey, receipt: info!.latest!.receipt });
    }
    return Object.freeze(receipts);
  }

  /** This handle's verified rollback alarm for `runtime`, as loss evidence. */
  #lossOf(runtime: Runtime): LossEvidence | undefined {
    const alarm = this.#alarms.get(runtime.config.verifierKey);
    if (alarm?.code !== "ROLLBACK_DETECTED") return undefined;
    const detail = alarm.detail as { reason?: unknown; witnessedHead?: unknown; source?: unknown } | undefined;
    const head = detail?.witnessedHead as StatementHead | undefined;
    if (detail?.source !== "network" || head === undefined || (detail.reason !== "WITNESS_AHEAD" && detail.reason !== "WITNESS_FORK")) return undefined;
    return Object.freeze({
      url: runtime.config.url, verifierKey: runtime.config.verifierKey, reason: detail.reason,
      head: Object.freeze({ hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }),
    });
  }

  /**
   * Leaves the witnesses `verifierKeys` out of this handle (their alarms and
   * runtimes; the other witnesses' alarms stay), so that the owner-signed
   * unbinding that accepts their loss can be written. The next owner write asks
   * the remaining witnesses again. Returns what `restoreLoss` puts back when
   * that write fails.
   */
  acceptLoss(verifierKeys: readonly string[]): AcceptedLoss {
    return this.setAside(verifierKeys, { dropAlarms: true });
  }

  /**
   * Leaves the witnesses `verifierKeys` out of this handle for the write that
   * removes them. With `dropAlarms` (an accepted loss) their alarms go too;
   * without it an alarm of theirs still refuses the write (a witness showing a
   * rollback is not removed by a plain removal), and only a refusal
   * (WITNESS_REJECTED, a denied registration) stops blocking.
   */
  setAside(verifierKeys: readonly string[], options: Readonly<{ dropAlarms: boolean }>): AcceptedLoss {
    const keys = [...new Set(verifierKeys)];
    const saved: AcceptedLoss = Object.freeze({
      keys: Object.freeze(keys),
      alarms: Object.freeze(keys.flatMap((key) => (this.#alarms.has(key) ? [Object.freeze([key, this.#alarms.get(key)!] as const)] : []))),
      runtimes: Object.freeze(this.#runtimes.filter((runtime) => keys.includes(runtime.config.verifierKey))),
    });
    for (const key of keys) {
      if (options.dropAlarms) this.#alarms.delete(key);
      this.#excluded.add(key);
    }
    this.#writeChecked = false;
    this.#load();
    return saved;
  }

  /** The refusal (WITNESS_REJECTED, or a denied registration) this handle holds for a witness, if any. */
  refusalOf(verifierKey: string): EngineError | undefined {
    const runtime = this.#runtimes.find((candidate) => candidate.config.verifierKey === verifierKey);
    return runtime?.rejected ?? runtime?.denied;
  }

  /** Undoes `acceptLoss` (the unbinding was not written). */
  restoreLoss(saved: AcceptedLoss): void {
    // A write check made while these witnesses were left out does not cover them: the next owner write asks again
    // (known issue 22, Astra 183700Z: a removal's restored set-aside was otherwise skipped by the next prepare).
    this.#writeChecked = false;
    for (const key of saved.keys) this.#excluded.delete(key);
    for (const [key, alarm] of saved.alarms) if (!this.#alarms.has(key)) this.#alarms.set(key, alarm);
    this.#load();
    this.#runtimes = this.#runtimes.map((runtime) => saved.runtimes.find((kept) => kept.config.verifierKey === runtime.config.verifierKey && kept.config.url === runtime.config.url) ?? runtime);
    this.#pruneObserved();
  }

  /**
   * The side file's entries of these witnesses as they are now, after this session's own pending side writes settled: what an
   * accepted loss captures before it waits, so that its forget removes only this evidence, unchanged (Astra 20261213T043910Z).
   */
  async observeSideEntries(verifierKeys: readonly string[]): Promise<readonly ObservedSideEntry[]> {
    await this.#settleSideWrites();
    const doc = readWitnessState(this.#statePath);
    return Object.freeze(Object.entries(doc.witnesses).filter(([, entry]) => verifierKeys.includes(entry.verifierKey)).map(([origin, entry]) => Object.freeze({ origin, entry })));
  }

  /** After an accepted loss was recorded: the side file forgets what it remembered of those witnesses (required). */
  forgetWitnesses(verifierKeys: readonly string[]): void {
    this.updatePolicy(() => ({ kind: "keep" }), { forget: verifierKeys });
  }

  /**
   * After witnesses were removed (removeWitness): in ONE read/change/replace, forget their entries when the loss was accepted and
   * take them out of the side-file policy (CLEAR when none is left). Required.
   */
  reconcileRemoval(verifierKeys: readonly string[], options: Readonly<{ forget: boolean; forgetObserved?: readonly ObservedSideEntry[] }>): PolicyChange {
    return this.updatePolicy(...this.#removalEdit(verifierKeys, options));
  }
  /** reconcileRemoval for an asynchronous caller: the contended wait yields to the event loop. */
  reconcileRemovalAsync(verifierKeys: readonly string[], options: Readonly<{ forget: boolean; forgetObserved?: readonly ObservedSideEntry[] }>): Promise<PolicyChange> {
    return this.updatePolicyAsync(...this.#removalEdit(verifierKeys, options));
  }
  #removalEdit(verifierKeys: readonly string[], options: Readonly<{ forget: boolean; forgetObserved?: readonly ObservedSideEntry[] }>): [(current: StoredPolicy | undefined) => PolicyEdit, Readonly<{ forget?: readonly string[]; forgetObserved?: readonly ObservedSideEntry[] }>] {
    return [(current) => {
      if (current === undefined) return { kind: "keep" };
      const remaining = current.witnesses.filter((w) => !verifierKeys.includes(w.verifierKey));
      if (remaining.length === current.witnesses.length) return { kind: "keep" };
      if (remaining.length === 0) return { kind: "clear" };
      return { kind: "set", policy: { ...current, witnesses: remaining, quorum: Math.min(current.quorum, remaining.length) } };
    }, options.forget ? { forget: verifierKeys, ...(options.forgetObserved === undefined ? {} : { forgetObserved: options.forgetObserved }) } : {}];
  }

  // ---- worker

  #schedule(delay: number): void {
    if (this.#alarm !== undefined || this.#closed) return;
    if (this.#timer !== undefined || this.#working) { this.#dirty = true; return; }
    this.#timer = setTimeout(() => { this.#timer = undefined; void this.#work(); }, delay);
    this.#timer.unref?.();
  }

  #work(): Promise<void> {
    this.#working = true;
    this.#dirty = false;
    return this.submit().then(() => { this.#failures = 0; }, () => { this.#failures += 1; }).finally(() => {
      this.#working = false;
      if (this.#alarm !== undefined) return;
      if (this.#failures > 0 && this.#failures <= 20) {
        // Exponential backoff with jitter, bounded at 30 s; gives up after 20 failures until the next write or flush.
        const base = Math.min(30_000, 250 * 2 ** Math.min(this.#failures, 7));
        this.#schedule(Math.floor(base / 2 + Math.random() * (base / 2)));
      } else if (this.#dirty) this.#schedule(0);
    });
  }

  /**
   * Tests only, through the live `#test-seams` (WITNESS_OBSERVED): one worker tick, now, exactly as the timer runs it (#work);
   * resolves once that tick has finished. Not a public method (TEST-SEAMS-01 commit 2).
   */
  #workerTickForTests(): Promise<void> {
    if (this.#timer !== undefined) { clearTimeout(this.#timer); this.#timer = undefined; }
    return this.#work();
  }

  /**
   * Stops the worker and waits for a round already in flight to end (with the side-file writes it started), so nothing of this
   * session runs after its owner has answered (Astra 20261213T030808Z item 1: an unreturned creation).
   */
  async quiesce(): Promise<void> {
    this.close();
    await this.#round;
    await this.#settleSideWrites();
  }

  /** Stops the worker (the store is closing). Queued items stay in the side file. */
  close(): void {
    this.#closed = true;
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#timer = undefined;
  }

  // ---- reports

  #isBound(runtime: Runtime, state: ReplayState | undefined): boolean {
    return state !== undefined && boundWitnessesOf(state).some((b) => b.verifierKey === runtime.config.verifierKey);
  }

  status(): WitnessStatusReport {
    const policy = this.#statusPolicy!;
    let state: ReplayState | undefined;
    try { state = this.#state(); } catch { state = undefined; }
    const doc = this.#readDoc() ?? this.#doc;
    if (doc !== undefined) this.#doc = doc;
    const witnesses = this.#runtimes.map((runtime) => {
      const origin = this.#originOf(runtime), entry = origin === undefined ? undefined : doc?.witnesses[origin];
      const cached = entry?.latest;
      const sealed = state !== undefined && cached !== undefined && this.#sealedCached(runtime, state, doc) === cached;
      const source = runtime.known !== undefined ? "network" as const : cached === undefined ? "none" as const : sealed ? "sealed-cache" as const : "unsealed-cache" as const;
      const latest = runtime.known !== undefined ? runtime.known.head : cached?.head;
      return Object.freeze({
        url: runtime.config.url, name: runtime.client.name, verifierKey: runtime.config.verifierKey, ...(origin === undefined ? {} : { origin }), bound: this.#isBound(runtime, state),
        ...(state !== undefined && this.#isBound(runtime, state) && boundRegistrationOf(state, runtime.config.verifierKey) === undefined ? { bindingWithoutReceipt: true } : {}),
        registered: runtime.registered || entry?.registered === true, ...(latest === undefined ? {} : { latest }), source,
        ...(runtime.known !== undefined ? { knownAt: runtime.known.at } : cached !== undefined ? { knownAt: cached.fetchedAt } : {}),
        ...(runtime.equivocations === undefined ? {} : { equivocations: runtime.equivocations }),
        ...(runtime.supersedes === undefined ? {} : { supersedes: runtime.supersedes }),
        pendingRotations: state === undefined || runtime.epochs === undefined ? null : this.#pendingRotationsOf(runtime, state).length,
        ...(state === undefined || runtime.epochs === undefined || this.#pendingRotationsOf(runtime, state).length === 0 ? {} : { pendingRotationDetails: this.#pendingDetailsOf(runtime, state, latest) }),
        ...(this.#rejectionOf(runtime, entry) === undefined ? {} : { rejected: this.#rejectionOf(runtime, entry)! }), ...(runtime.denied === undefined ? {} : { registrationDenied: errorView(runtime.denied)! }),
        ...(entry?.checkpoint === undefined ? {} : { checkpointSize: entry.checkpoint.size }), ...(entry?.splitView === undefined ? {} : { splitView: entry.splitView.message }),
        ...(runtime.lastError === undefined ? {} : { lastError: errorView(runtime.lastError)! }),
        ...(runtime.sideFilePending === undefined ? {} : { sideFile: Object.freeze({ ...runtime.sideFilePending }) }),
        ...(runtime.answerNotStored === undefined ? {} : { answerNotStored: runtime.answerNotStored }),
        ...(this.#headRefusalOf(runtime) === undefined ? {} : { headRefused: Object.freeze({ code: this.#headRefusalOf(runtime)!.code, position: this.#headRefusalOf(runtime)!.position }) }),
      });
    });
    const alarm = this.#alarm ?? (state === undefined ? undefined : this.#fileProblem(state));
    const rejected = witnesses.find((w) => w.rejected !== undefined);
    const pendingRecord = state === undefined ? undefined : this.#outstanding(state, true);
    const pendingKeys = pendingRecord === undefined ? undefined : pendingRotationKeysProblem(this.#host.path, pendingRecord);
    // Known to lack a rotation, or a rotation still queued (the queue drops it once every witness shows it recorded).
    const rotationIncomplete = witnesses.some((w) => w.bound && w.pendingRotations !== null && w.pendingRotations > 0) ||
      (state !== undefined && localRotations(state).length > 0 && (doc?.pending ?? []).some((item) => item.kind === "rotation"));
    return Object.freeze({
      statePath: this.#statePath, ...(state === undefined ? {} : { historyId: state.eventHistoryHashes[0]! }), policy,
      bound: state === undefined ? Object.freeze([]) : boundWitnessesOf(state), ...(this.#boundPolicy === undefined ? {} : { boundPolicy: this.#boundPolicy }),
      ...(alarm === undefined ? {} : { alarm: Object.freeze({ code: alarm.code, message: alarm.message, ...(typeof (alarm.detail as { reason?: unknown } | undefined)?.reason === "string" ? { reason: (alarm.detail as { reason: string }).reason } : {}) }) }),
      ...(rejected === undefined ? {} : { rejected: Object.freeze({ url: rejected.url, code: rejected.rejected!.code, message: rejected.rejected!.message }) }),
      ...(this.#minimum === undefined ? {} : { minimumPolicyFile: this.#minimum.path }),
      ...(state === undefined ? { keyRotations: 0, commitmentRotations: 0, policyRotations: 0 } : ownerKeyRotationCounts(state)), rotationIncomplete,
      ...(pendingRecord === undefined ? {} : { rotationPending: Object.freeze({ position: pendingRecord.head.position, hash: pendingRecord.head.hash, eventId: pendingRecord.event.id,
        ...(pendingKeys === undefined ? {} : { keyFile: pendingKeys.path, keyFileGone: pendingKeys.gone }), ...this.#undecidedOf(pendingRecord) }) }),
      checkRequired: this.#pendingOpen !== undefined || (this.#policy!.requireOnOpen && state !== undefined && !this.#processCovers(state) && !this.#sealedCacheCovers(state)), ownerKeyed: state !== undefined && this.#ownerKeyed(state), ...(state === undefined ? {} : { head: state.head }),
      witnessedPosition: state === undefined ? null : this.#witnessedPosition(state), unwitnessedEvents: state === undefined ? 0 : this.#unwitnessed(state),
      pending: Object.freeze([...(doc?.pending ?? [])]), witnesses: Object.freeze(witnesses),
    });
  }

  /** Findings for the synchronous `verify()`: this process's alarm and the side file's evidence; a note that the witnesses were not asked. */
  cachedFindings(state: ReplayState | undefined): RemoteFindings {
    if (!this.active || state === undefined || !isTrellis(state.format)) return Object.freeze({ failures: [], notes: [], witnesses: [], status: "NOT_CONSULTED" });
    const failures: string[] = [], notes: string[] = [];
    let status: RemoteWitnessStatus = "NOT_CONSULTED";
    const problem = this.#alarm ?? this.#fileProblem(state);
    if (problem !== undefined) {
      if (problem.code === "WITNESS_SPLIT_VIEW") { failures.push(`REMOTE_WITNESS_SPLIT_VIEW: ${problem.message}`); status = "SPLIT_VIEW"; }
      else { failures.push(`REMOTE_WITNESS_ROLLBACK: ${problem.message}`); status = "ROLLBACK"; }
    }
    notes.push(...this.#receiptlessNotes(state));
    notes.push(`REMOTE_WITNESS_NOT_CONSULTED: ${this.#runtimes.length} remote witness(es) are configured for this history but were not asked by this synchronous check; verify with the witnesses (irontrellis verify, verifyWithWitnesses) to rule out a restored older copy`);
    return Object.freeze({ failures, notes, witnesses: [], status });
  }

  /** Bound witnesses whose binding carries no signed REGISTERED receipt (bound while unreachable). */
  #receiptless(state: ReplayState): readonly Runtime[] {
    return this.#runtimes.filter((runtime) => this.#isBound(runtime, state) && boundRegistrationOf(state, runtime.config.verifierKey) === undefined);
  }

  #receiptlessNotes(state: ReplayState): string[] {
    return this.#receiptless(state).map((runtime) =>
      `REMOTE_WITNESS_BINDING_WITHOUT_RECEIPT: remote witness ${runtime.config.url} is bound without its signed registration receipt (it was bound while unreachable): its "not registered" answers are unsigned and count as unreachable, and readers get no sealed-cache shortcut for it; run irontrellis witness add ${runtime.config.url} --verifier-key ${runtime.config.verifierKey} again while it is reachable to record the receipt`);
  }

  /**
   * The remote part of verification: every witness is asked for its latest
   * head (receipt and checkpoint verified, checkpoint consistency checked) and
   * the answer compared with the file. Rollback, split view or an invalid
   * answer from ANY witness fails (a "not registered" answer from a witness the
   * history binds with its signed REGISTERED receipt is invalid); equivocations
   * a witness recorded for the history are a note (REMOTE_WITNESS_EQUIVOCATION_RECORDED n,
   * docs/reference/witness-operations.md); fewer than `n - quorum + 1` valid
   * answers fails as REMOTE_WITNESS_UNREACHABLE unless `allowUnreachable`.
   */
  async remoteFindings(state: ReplayState, options: Readonly<{ allowUnreachable?: boolean }> = {}): Promise<RemoteFindings> {
    if (!this.active || !isTrellis(state.format)) return Object.freeze({ failures: [], notes: [], witnesses: [], status: "NOT_CONSULTED" });
    const historyId = state.eventHistoryHashes[0]!;
    const runtimes = this.#runtimes.slice();
    // Every report waits for the side writes its round started (a split-view alarm): the finding comes after its record, or says
    // that the record failed (Astra 20261213T043836Z); a refusal thrown out of the round waits for them too.
    let reports: RemoteWitnessReport[];
    // Every witness's part ends before this call answers (allSettled): a slower sibling never registers a write after the answer.
    try { reports = await allOrFirstError(runtimes.map(async (runtime): Promise<RemoteWitnessReport> => {
      const base = { url: runtime.config.url, name: runtime.client.name, verifierKey: runtime.config.verifierKey, bound: this.#isBound(runtime, state) };
      try {
        if (runtime.client.origin === undefined) await runtime.client.checkpoint();
        const info = await runtime.client.history(historyId);
        const origin = runtime.client.origin;
        const where = { ...base, ...(origin === undefined ? {} : { origin }), receiptVerified: true, consistent: true };
        if (info === undefined) {
          // A witness the history binds with its own signed REGISTERED receipt cannot unknow the history: its denial is invalid
          // (after a look at its current checkpoint: a split view is the stronger finding).
          if (boundRegistrationOf(state, runtime.config.verifierKey) !== undefined) await runtime.client.checkpoint();
          try { this.#assertNotDenied(runtime, state); } catch (denial) {
            return Object.freeze({ ...where, status: "INVALID" as const, registrationDenied: true, receiptVerified: false, error: Object.freeze({ code: codeOf(denial), message: messageOf(denial) }) });
          }
          // A bound witness bound without its receipt: an unsigned 404 is no answer (it never counts toward the bound set).
          if (base.bound || this.#minimumRequires(runtime)) {
            const unsigned = this.#unsignedNotRegistered(runtime);
            runtime.lastError = unsigned;
            return Object.freeze({ ...where, status: "UNREACHABLE" as const, receiptVerified: false, error: Object.freeze({ code: unsigned.code, message: unsigned.message }) });
          }
          return Object.freeze({ ...where, status: "UNREGISTERED" as const, latest: null, unwitnessedTail: state.head.position });
        }
        runtime.denied = undefined;
        const latest = info.latest?.head ?? null;
        const checkpointSize = info.latest?.checkpoint.size;
        runtime.epochs = info.epochs;
        runtime.equivocations = info.equivocations;
        runtime.supersedes = info.supersedes;
        const evidence = info.lastEquivocation?.receipt.entry;
        const supersede = info.lastSupersede?.receipt.entry;
        const pendingRotationPositions = this.#pendingRotationsOf(runtime, state).map((rotation) => rotation.r);
        const found = {
          ...where, latest, ...(checkpointSize === undefined ? {} : { checkpointSize }),
          ...(info.equivocations === 0 ? {} : { equivocations: info.equivocations }),
          ...(info.lastEquivocation === undefined || evidence?.kind !== "EQUIVOCATION" ? {} : {
            lastEquivocation: Object.freeze({ index: info.lastEquivocation.index, position: evidence.second.statement.head.position, receivedAt: evidence.receivedAt }),
          }),
          ...(info.supersedes === 0 ? {} : { supersedes: info.supersedes }),
          ...(info.lastSupersede === undefined || supersede?.kind !== "SUPERSEDED" ? {} : {
            lastSupersede: Object.freeze({ index: info.lastSupersede.index, from: supersede.chain.statement.previous?.position ?? 0, heads: supersede.supersededCount, receivedAt: supersede.receivedAt }),
          }),
          ...(pendingRotationPositions.length === 0 ? {} : { pendingRotationPositions: Object.freeze(pendingRotationPositions), pendingRotationDetails: this.#pendingDetailsOf(runtime, state, latest) }),
        };
        if (latest !== null && !isPrefix(latest, state)) {
          // The head of the prepared rotation this history has not appended yet (a crash between the witness's acceptance and
          // the local append): not a rollback; the next owner command completes it (docs/reference/witness-operations.md §7.1).
          let record: PendingRotationRecord | undefined;
          try { record = this.#outstanding(state, true); } catch (error) { this.#shareLacked(runtime, latest, state); throw error; } // as in #refresh
          if (record !== undefined && sameHead(record.head, latest) && record.head.canonicalTime === latest.canonicalTime) {
            return Object.freeze({ ...found, status: "OK" as const, rotationPending: true, unwitnessedTail: 0 });
          }
          this.#shareLacked(runtime, latest, state);
          return Object.freeze({ ...found, status: "ROLLBACK" as const });
        }
        this.#learn(runtime, latest);
        return Object.freeze({ ...found, status: "OK" as const, unwitnessedTail: state.head.position - (latest?.position ?? 0) });
      } catch (error) {
        const code = codeOf(error);
        if (code === "WITNESS_UNREADABLE") throw error; // MR-481: a side file that cannot be read refuses, never "unreachable"
        this.#failed(runtime, error);
        const status = code === "WITNESS_SPLIT_VIEW" ? "SPLIT_VIEW" as const : code === "WITNESS_INVALID_RESPONSE" ? "INVALID" as const : "UNREACHABLE" as const;
        return Object.freeze({
          ...base, ...(runtime.client.origin === undefined ? {} : { origin: runtime.client.origin }), status, receiptVerified: status !== "INVALID", consistent: status !== "SPLIT_VIEW",
          error: Object.freeze({ code, message: messageOf(error) }),
        });
      }
    })); } catch (error) { await this.#settleSideWrites(); throw error; }
    await this.#settleSideWrites();
    for (const [index, report] of reports.entries()) {
      const settled = runtimes[index]?.lastError;
      if (report.status === "SPLIT_VIEW" && settled?.code === "WITNESS_SPLIT_VIEW" && report.error !== undefined && report.error.message !== settled.message)
        reports[index] = Object.freeze({ ...report, error: Object.freeze({ code: report.error.code, message: settled.message }) });
    }
    this.#rollbackReported = reports.some((report) => report.status === "ROLLBACK");
    if (this.#rollbackReported) this.#alarmProcess();
    this.#persistKnowledge();
    // A split view recorded in the side file stays a finding (the file only adds findings, like the store's read guard):
    // after one, the witness may answer consistently with the checkpoint remembered BEFORE it, so asking again proves nothing.
    // MR-481: read strictly: a side file that cannot be read refuses, never the copy read before (it may lack the record).
    const doc = this.#readDocStrict() ?? this.#doc;
    for (const [index, report] of reports.entries()) {
      const recorded = Object.values(doc?.witnesses ?? {}).find((entry) => entry.verifierKey === report.verifierKey && entry.splitView !== undefined)?.splitView;
      if (recorded === undefined || report.status === "SPLIT_VIEW") continue;
      reports[index] = Object.freeze({
        ...report, status: "SPLIT_VIEW" as const, consistent: false,
        error: Object.freeze({ code: "WITNESS_SPLIT_VIEW", message: `recorded at ${new Date(recorded.detectedAt).toISOString()}: ${recorded.message}` }),
      });
    }
    const failures: string[] = [], notes: string[] = [];
    for (const report of reports) {
      const who = `remote witness ${report.url}${report.origin === undefined ? "" : ` (${report.origin})`}`;
      switch (report.status) {
        case "ROLLBACK": {
          const head = report.latest!;
          failures.push(`REMOTE_WITNESS_ROLLBACK: ${who} holds an owner-signed head at position ${head.position} that ${head.position > state.head.position ? `is past the end of this history (head position ${state.head.position}): events were removed` : "is not a prefix of this history: the history was rewritten or replaced"}`);
          break;
        }
        case "SPLIT_VIEW": failures.push(`REMOTE_WITNESS_SPLIT_VIEW: ${who} could not prove its log consistent with the checkpoint seen earlier: ${report.error?.message ?? ""}`); break;
        case "INVALID":
          failures.push(report.registrationDenied === true
            ? `REMOTE_WITNESS_INVALID: ${who} denies a registration it signed: ${report.error?.message ?? ""}`
            : `REMOTE_WITNESS_INVALID: ${who} gave an answer that does not verify with its configured verifier key: ${report.error?.message ?? ""}`);
          break;
        case "UNREGISTERED":
          notes.push(`REMOTE_WITNESS_UNREGISTERED: ${who} does not know this history yet (nothing was submitted to it; the history holds no REGISTERED receipt from it${report.bound ? ", it was bound without one" : ", it is configured, not bound"})`);
          break;
        default: break;
      }
      if (report.rotationPending === true) {
        notes.push(`REMOTE_WITNESS_ROTATION_PENDING: ${who} holds the head of a prepared owner key rotation (${this.#pendingPath}) that this file does not hold yet: the rotation was accepted but not appended (an interrupted rotation); an owner command can finish it (irontrellis witness sync)`);
      }
      if (report.supersedes !== undefined && report.supersedes > 0) {
        const last = report.lastSupersede;
        notes.push(`REMOTE_WITNESS_SUPERSEDED ${report.supersedes}: ${who} recorded ${report.supersedes === 1 ? "1 supersede" : `${report.supersedes} supersedes`} of heads an owner key signed after the last good head${last === undefined ? "" : ` (the latest resumed from position ${last.from} and overrode ${last.heads} head(s), leaf ${last.index})`}: ${SUPERSEDE_WARNING}`);
      }
      const missing = report.pendingRotationPositions ?? [];
      if (missing.length > 0 && (report.status === "OK" || report.status === "ROLLBACK")) {
        notes.push(`REMOTE_WITNESS_ROTATION_INCOMPLETE: ${who} has not recorded the owner key event${missing.length === 1 ? "" : "s"} at position ${missing.join(", ")}: until it does, it ${pendingRotationText(report.pendingRotationDetails ?? []).effect} (irontrellis witness sync delivers it; irontrellis owner export-key-events hands it over offline)`);
      }
      if (report.equivocations !== undefined && report.equivocations > 0) {
        const last = report.lastEquivocation;
        notes.push(`REMOTE_WITNESS_EQUIVOCATION_RECORDED ${report.equivocations}: ${who} recorded ${report.equivocations === 1 ? "1 owner-signed head statement" : `${report.equivocations} owner-signed head statements`} conflicting with heads it holds${last === undefined ? "" : ` (the latest at position ${last.position}, leaf ${last.index})`}: ${EQUIVOCATION_WARNING}`);
      }
    }
    notes.push(...this.#receiptlessNotes(state));
    if (state.ownerKeyEpochs.at(-1)?.nextKeyDigests === undefined) notes.push(`NO_NEXT_KEY_COMMITMENT: ${NO_COMMITMENT_WARNING}`);
    const answeredKeys = new Set(reports.filter((report) => report.status === "OK" || report.status === "ROLLBACK" || report.status === "UNREGISTERED").map((report) => report.verifierKey));
    const coverage = this.#coverage((runtime) => answeredKeys.has(runtime.config.verifierKey));
    const answered = answeredKeys.size, required = coverage.required;
    const unreachable = reports.filter((report) => report.status === "UNREACHABLE");
    if (unreachable.length > 0 || !coverage.ok) {
      const line = `REMOTE_WITNESS_UNREACHABLE: ${unreachable.map((report) => `${report.url} (${report.error?.message ?? "no answer"})`).join("; ") || "no answer"}; ${coverage.ok ? `${answered} of the ${required} witness answers a check needs were obtained` : coverage.short}`;
      if (coverage.ok) notes.push(line);
      else if (options.allowUnreachable === true) notes.push(`${line} (accepted: allowUnreachableWitness)`);
      else failures.push(`${line}: a restored older copy cannot be ruled out`);
    }
    const positions = reports.filter((report) => report.status === "OK" || report.status === "UNREGISTERED").map((report) => report.latest?.position ?? 0).sort((a, b) => b - a);
    if (positions.length > 0) {
      const quorum = this.#policy!.quorum, current = positions.filter((position) => position >= state.head.position).length;
      const counts = `Among the usable replies, ${current} confirm${current === 1 ? "s" : ""} the current head. The configured quorum is ${quorum}.`;
      // Fewer replies than the quorum cannot say where the tail begins: a witness that did not answer may hold more.
      if (positions.length < quorum) notes.push(`UNWITNESSED_TAIL: too few usable replies to say which events a quorum holds. ${counts}`);
      else if (current < quorum) {
        const witnessed = positions[quorum - 1] ?? 0, tail = state.head.position - witnessed;
        notes.push(`UNWITNESSED_TAIL ${tail}: the last ${tail} event(s) (positions ${witnessed + 1}..${state.head.position}) are not confirmed by a quorum of the usable replies. ${counts}`);
      }
    }
    const order: RemoteWitnessStatus[] = ["SPLIT_VIEW", "ROLLBACK", "INVALID"];
    const status: RemoteWitnessStatus = order.find((s) => reports.some((report) => report.status === s))
      ?? (coverage.ok ? "OK" : "UNREACHABLE");
    return Object.freeze({ failures: Object.freeze(failures), notes: Object.freeze(notes), witnesses: Object.freeze(reports), status });
  }
}

/** Opens the session for a store (inactive when there is no policy and no binding). */
export function openWitnessSession(host: WitnessHost, explicit: WitnessPolicy | false | undefined): WitnessSession {
  return new WitnessSession(host, explicit === undefined ? {} : { explicit });
}

/** Fixed private lifecycle only: no reload, status, network, mutation or writer method escapes.
 * The actual caller pins an immutable replay/side-file snapshot for this owner's lifetime.
 * A changed source is refused by that held-descriptor host, never accepted via this scope token.
 */
export function openInspectWitnessReadSession(host: WitnessHost): Pick<WitnessSession, 'opened' | 'guardRead' | 'close'> {
  if (host.inspect !== true || host.validateLikeWriter !== true) throw new EngineError('READ_UNAVAILABLE', 'private inspect session requires read-only writer-equivalent guards', { reason: 'PROJECTION_UNSUPPORTED', field: 'inspectReadSession' });
  const session = new WitnessSession(host, {}, INSPECT_READ_SCOPE);
  return Object.freeze({ opened() { session.opened(); }, guardRead(state: ReplayState | undefined) { session.guardRead(state); }, close() { session.close(); } });
}

/** Private offline facts lifecycle. Only NOT_CHECKED may be skipped; remembered
 * rollback/split-view evidence and every other refusal still propagate. */
export function openOfflineFactsWitnessSession(host:WitnessHost){
 const session=openInspectWitnessReadSession(host);let opened=false,skipped=false;
 const notChecked=(error:unknown)=>error instanceof EngineError&&error.code==='WITNESS_UNAVAILABLE'&&(error.detail as {reason?:unknown}|undefined)?.reason==='NOT_CHECKED';
 return Object.freeze({
  opened(){session.opened();opened=true;},
  guardRead(state:ReplayState|undefined){
   if(!opened)throw new EngineError('READ_UNAVAILABLE','offline facts witness was not opened',{reason:'FACTS_UNAVAILABLE'});
   try{session.guardRead(state);}catch(error){if(!notChecked(error))throw error;skipped=true;}
  },
  remoteWitnessCheck(): 'NOT_REQUIRED'|'SKIPPED' {return skipped?'SKIPPED':'NOT_REQUIRED';},
  close(){session.close();},
 });
}
