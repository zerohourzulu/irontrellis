import { compactHookId, hookCreationId, reservedHookId, usedHookId } from "./hook-record-ids.ts";
import {captureOwnedHandleState} from "./owned-public-handle.ts";
import { EarlierKeyChangeRecorded, earlierKeyChangeOf, recordedAlone, registerOwnerState } from "./owner-state.ts";
import { tellOperator } from "./operator-output.ts";
import {withOwnedStateRead} from "./owned-state-read.ts";
/**
 * The local owner API (port of Core 0.3 `local-owner.ts` + `local-store.ts`
 * onto the incremental store), with the docs/API.md §1 additions: delegations,
 * prohibitions, terminations, unappointments, `verify`, `handover`, and
 * format 1 (signed control events, owner key file). Every write is async
 * because format-1 control signing may go through a KMS; queries stay sync.
 *
 * The exported `configuration` / `openStore` / `currentState` / `appendEvent`
 * helpers are shared with execution.ts, runtime.ts and attempts.ts; they are
 * privileged host plumbing, not an agent-facing surface.
 */
import { nonOwnerWriteInitiates } from "./session-write-class.ts";
import { AsyncLocalStorage } from "node:async_hooks";
import { currentAdmittedDenial } from "./coordinators.ts";
import { createHash, randomBytes, randomInt, randomUUID } from "node:crypto";
import { readonlySet } from "./readonly-collections.ts";
import { closeSync, existsSync, fsyncSync, lstatSync, openSync, realpathSync, statSync, unlinkSync } from "node:fs";
import { dirname, resolve as resolvePath } from "node:path";
import { canonicalEncode, isContentHash, wireAmounts } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { headroom as headroomState } from "./budgets.ts";
import { inspectDutyPolicyOf, type DutyPolicyView } from "./duty-policy.ts";
import { exportViewState, type ExportView, type ExportViewInput } from "./export-view.ts";
import { STATE_DERIVATION_VERSION, WRITTEN_BY_IMPLEMENTATION, WRITTEN_BY_RELEASE } from "./events.ts";
import { IRONTRELLIS_RELEASE } from "./format-releases.ts";
import { readReaderPins, readerPinsPathFor } from "./reader-pins.ts";
import { readerPinQualified } from "./reader-pins-cosign.ts";
import { readSnapshotFiles } from "./snapshot.ts";
import { projectionHeadAt, rootAt, stateRecordsOf, stateRootOfRecords } from "./state-records.ts";
import { acceptsOverrideDispositions, foreignCredentialMembership, overrideDispositionFailure, historyVersionSetOf, ownerAdmissionLapseCandidate, versionSetAtLeast, type MutableReplayState } from "./state.ts";
import { ADAPTER_POLICY_E5_HASH, ADAPTER_POLICY_E6_HASH, ADAPTER_POLICY_HASH, renamedAdapterPolicyHash } from "./adapter-editions.ts";
import { ADDITIONAL_CONTROL_AUTHORIZATIONS, controlAuthorizationChallenge, controlAuthorizationHash, controlEffect, signedControlEffect, controlEffectHash, FORMAT2_1_VERSIONS, FORMAT2_2_VERSIONS, FORMAT2_3_VERSIONS, FORMAT2_4_VERSIONS, FORMAT2_VERSIONS, isCommentString, isFormat2, OVERRIDE_HISTORY_PATHS, isTrellis, LEGACY_FORMAT, LEGACY_VERSIONS, PROJECTION_VERSION, ROOT_RECOGNITION_POLICY, TRELLIS2_FORMAT, TRELLIS_FORMAT, TRELLIS_VERSIONS, validateEvent, validateGenesis } from "./events.ts";
import { applyEvent, applyUnsignedPreflight, declaredOwnerDataFailure, createReplayState, forkReplayState, replayFrom, withProspectiveEvent } from "./replay.ts";
import {
  checkAdoptedKeyParents, prepareNewOwnerKey, prepareNextOwnerKey, createNextOwnerKeyFile, createOwnerKeyFile, keyIdFileFragment, loadNextOwnerKeyFile, loadOwnerKeyFile, nextOwnerKeyPathFor, ownerKeyPathFor, pendingNextOwnerKeyPathFor,
  OWNER_NEXT_KEY_VERSION, pendingOwnerKeyPathFor, promoteNextOwnerKeyFile, retiredOwnerKeyFilesFor, retiredOwnerKeyPathFor, signControlEvent, writeKeyReferenceFile, type Signer,
} from "./signer.ts";
import type { SignerClass } from "./owner-policy.ts";
import { checkpointSignedFor, controlQuorum, controlQuorumFailure, controlRuleAt, controlSignatureFailure, eligibleSigners, keyChangeSignatures, ownerKeyEpochAt, pendingRecoveryProofFailure, pinRootFailureFor, verifyHeadAttestationFacts, isRecoveryRotation, keepsEveryOwnerKey, ownerKeyDigest, ownerKeyInForce, ownerKeyRotationCounts, ownerKeyRotationFailure, ownerKeysAt, ownerPolicyAt, singleSignerTimeFailure, type ControlSigner } from "./owner-keys.ts";
import { suiteFor } from "./crypto/suites.ts";
import { controlThreshold, effectiveThreshold, isDefaultOwnerPolicy, ownerKeyClass, ownerPolicyExcess, ownerPolicyFailure, sameOwnerPolicy, signerClass, writerExempt, isAttestedPolicy, rotationThreshold } from "./owner-policy.ts";
import type { SignContext } from "./custody/registry.ts";
import {
  OWNER_KEY_REF_VERSION, OWNER_NEXT_KEY_REF_VERSION, parseKeyReference, parsePublicKey, publicKeySigner, referenceSigner, withReferenceVersion, type KeyReferenceVersion, type OwnerKeyReference,
} from "./custody/reference.ts";
import {
  assertRotationAuthorityAvailable, discardRotationPublication, directoryWitnessSet, type RotationFileIdentity, judgePendingRotation, pendingRotationBatch, pendingRotationPathFor, pendingRotationRecordPresent, pendingRotationSealHash, LEGACY_ROTATION_VERSION, PENDING_ROTATION_VERSION, PHYSICAL_ROTATION_VERSION, readPendingRotation, removePendingRotation, writePendingRotation, type PendingRotationRecord, pendingRotationKeysProblem, unknownRotationRecord,
} from "./rotation-pending.ts";
import { KEY_EVENT_BUNDLE_VERSION, keyEventBundlePathFor, type KeyEventBundle } from "./transparency/bundle.ts";
import { HEAD_STATEMENT_VERSION, signHeadStatement, type SignedHeadStatement } from "./transparency/statement.ts";
import { counterpartyStateOf, type CounterpartyState } from "./session-writes.ts";
import { EXECUTION_PREFIX_DIGEST, createHistoryStore, prepareRotationPublication, withRotationPublication, markerTargetPath, openHistoryStore, readMigratedMarker, witnessSessionOf, type HistoryStore, type PinnedHead, type RemoteVerifyOptions } from "./store.ts";
import { ownerWriteWhenFree } from "./writer-wait.ts";
import { refusedBeforeOperation } from "./before-operation.ts";
import type { AnchorTarget, VerificationReport } from "./anchor.ts";
import { registerAfterWitnessChecks, witnessDisclosureInput, witnessDisclosureSigners, verifyWitnessDisclosure, witnessDisclosureRules, witnessRegistrationJournalId, type WitnessDisclosureRequest, type WitnessDisclosureInput } from "./witness-disclosure.ts";
import { withoutWitnessContact, withSingleAttemptContact, normalizeWitnessConfig, normalizeWitnessPolicy, normalizeWitnessUrl, remoteWitness, type RemoteWitnessConfig, type WitnessMode, type WitnessPolicy } from "./witness-client.ts";
import {
  bindingPolicyOf, boundPolicyOf, boundRegistrationOf, boundWitnessesOf, witnessBindingEvent, type AcceptedLossRecord, type LossWitness, type BindingWitness, type BoundPolicy, type WitnessBindingAction,
  isRequiredSideFileFailure, recoveredRotationOf, type ObservedAlarm, type ObservedSideEntry, type PolicyChange, type WitnessStatusReport, type WitnessView,
} from "./witness-session.ts";
import { minimumWitnessPolicy, readWitnessState, storedPolicyOf, withWitnessUpdateOutcome, witnessStatePathFor, witnessUpdateOutcomeOf, type StoredPolicy, type StoredWitnessConfig } from "./witness-state.ts";
import { withArmedWitnessDisclosure, armWitnessRegistration, saveWitnessRegistration, type DispositionLine } from "./dispositions.ts";
import { verifyWitnessReceipt, type WitnessReceipt } from "./transparency/receipt.ts";
import { assertCapacityTransition, capacityOf, RESERVE_THRESHOLD_BYTES, RESERVE_THRESHOLD_RECORDS, type CapacityReport } from "./capacity.ts";
import { sameHead } from "./admission.ts";
import { hasFormat1TestTooling, withFormat1TestTooling } from "./format1-tooling.ts";
import { sessionExpiredAt } from "./session-auth.ts";
import { sessionTimeHorizonOf } from "./session-time.ts";
import { assertSessionWriteTime } from "./session-write-checks.ts";
import { IronTrellisError, type IronTrellisErrorCode, amount, captureData, contentHash, identifier, identifiers, optional, record, requireCondition, time } from "./input.ts";
import { attestationOutcome, benignAttestationFailure, benignWitnessDelivery, committedFinding, committedWithFinding, reasonOf, type PostAppendFinding, type PostAppendOutcome } from "./post-append.ts";
export { benignWitnessDelivery, committedFinding, committedWithFinding, type PostAppendFinding, type PostAppendOutcome } from "./post-append.ts";
import { observeState, type Action, type Observation, type ObservationOptions } from "./observation.ts";
import { publicQueryDisclosure, survivesState, type SurvivesQueryResult } from "./queries.ts";
import { openNewFileAtName, readRegularFileSync, replaceFileSync, syncDirectorySync, writeAllSync } from "./platform.ts";
import { windowsRotationGate, windowsRotationRules } from "./windows-rotation.ts";
import { CHECKPOINT_PLACEMENT, KEY_CHANGE, POST_APPEND, VERIFY_IDENTITY } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { expectedIdentityOf, historyIdentityOf, identityMismatches, identityReport, type ExpectedIdentity, type IdentityExpectations, type IdentityReport } from "./history-identity.ts";
import {
  CONTROL_EVENT_TYPES, POWER_REDUCING_TYPES, type AuthorityConstraints, type AuthorizationDomain, type CanonicalEvent, type ContentHash, type EventType, type HistoryFormat,
  type Format2VersionSet, type HexSignature, type HistoryHead, type LegacyDomain, type OwnerKey, type OwnerKeyEpoch, type OwnerPolicy, type ReplayState, type SignatureScheme, type TrellisDomain, type U53, type WrittenBy,
} from "./types.ts";
import { TEST_HOOKS } from "#test-seams";
import { captureSharedOptions } from "./shared-options.ts";

// ---------------------------------------------------------------- configuration

/** Genesis `policyVersion` per format. The legacy literal is the one Core 0.3 wrote, so its SDK can reopen our legacy files. */
export const POLICY_VERSIONS = Object.freeze({ [LEGACY_FORMAT]: "continuity-local-owner/0.3-preview.1", [TRELLIS_FORMAT]: "irontrellis-local-owner/1", [TRELLIS2_FORMAT]: "irontrellis-local-owner/2" });
/** @deprecated Core 0.3 name for the legacy policy literal. */
export const POLICY = POLICY_VERSIONS[LEGACY_FORMAT];

export type LocalOwnerOptions = Readonly<{
  /**
   * Version set 2.3 (4ge): the dispositions of the override paths this creation uses (`init --reuse-existing-key`,
   * `--no-next-key`, `--no-require-on-open`, `--allow-insecure-http`; `migrate`'s paths go through migrateHistory). Each
   * is written in the genesis batch as an OVERRIDE_DISPOSITION_RECORDED covering the genesis (and the witness binding,
   * for `--allow-insecure-http`), signed by the creating owner key. Refused unless the history is created at 2.3.
   */
  genesisDispositions?: readonly SameAppendDisposition[];
  historyFile: string;
  domain: AuthorizationDomain;
  owner: string;
  controller: string;
  /** Trusted host clock: Unix milliseconds as a u53 (format 2 reads every timestamp as milliseconds). */
  now: () => number;
  /**
   * ROADMAP 1.1(b), format 2: collects the other owners' signatures for every control event this handle writes, when the
   * owner policy needs more than this handle's key (it is not called when one signature is enough). Owner writes go
   * through prepare, this handle's one signature, `authorize`, the hash check and submit (known issue 22); key and policy
   * rotations and next-key commitments are prepared, co-signed and committed. Automatic checkpoints never wait for it:
   * one the handle cannot sign alone is suppressed (CHECKPOINT_SUPPRESSED {NO_SIGNER}) and `checkpointDue` reports it;
   * an explicit `checkpoint()` uses it. A per-call `authorize` (addWitness, removeWitness, succeed) wins over this one.
   */
  authorize?: ControlAuthorizer;
  /**
   * History format for `createLocalOwner`; open autodetects. Default format 2 (`irontrellis-event/2`, SPEC §19).
   * Naming format 1 or legacy explicitly asks for the format-1-era writer of that format (kept for compatibility: a history a
   * handle created that way stays writable through a handle that names the same format); without it, a legacy or
   * format-1 file opens read only and every write is `FORMAT_READ_ONLY {reason}` (SPEC §16.1) — migrate it to format 2.
   */
  format?: HistoryFormat;
  /** Owner key for control events, formats 1 and 2 (KMS/HSM path). Default: the `<historyFile>.owner-key.json` key file. */
  signer?: Signer;
  /** Formats 1 and 2: capacity budget stored in the genesis (`null`/absent = unlimited). */
  maxEvents?: number | null;
  /** Format 1 only: runtime signature scheme declared by the genesis (default `ed25519`). */
  signatureScheme?: SignatureScheme;
  /** Format 2 (SPEC §5.1): the declared cap on §7.2 state records (`null`/absent = none; the hard limit always applies). */
  maxStateRecords?: number | null;
  /** Format 2 (SPEC §7.3): automatic `STATE_CHECKPOINT`s every that many accepted events (`{everyEvents: null}`/absent = manual, plus after a handover). */
  checkpointPolicy?: Readonly<{ everyEvents: number | null }>;
  /** Format 2 (SPEC §5.1, §12): `"irontrellis-projection/2"` (default: rows computed) or `null` (projection off, `projectionHead` null everywhere). */
  projection?: "irontrellis-projection/2" | null;
  /**
   * Format 2 (A-179.1): the genesis session time horizon in ms (≥ 1): a session-signed or administrative event may carry
   * history time at most this far past the latest time-advancing owner event (rule T3). Absent or `null`: no horizon.
   */
  sessionTimeHorizonMs?: number | null;
  /**
   * Format 2 (SPEC §5.1.1): the genesis version set `createLocalOwner` writes. `"2.1"` writes the renamed protocol
   * literals (`irontrellis-query-envelope/2` in `versions`, and the E7–E9 adapter editions whose remote-report
   * acknowledgment is `irontrellis-remote-service-report-ack/1`; E4–E6 requests are mapped to E7–E9). `"2.0"` writes
   * the frozen format-2 set (`continuity-…` literals) that every earlier reader accepts. `"2.2"` is 2.1 plus
   * `refusalAccountingVersion`: such a history may carry signed `REFUSALS_RATE_LIMITED` counts, and releases 1.0.0-rc.2.3 and earlier
   * refuse its genesis. Default `DEFAULT_FORMAT2_VERSION_SET` ("2.4"). Opening ignores it: an existing history keeps the
   * set its genesis declares.
   */
  versionSet?: Format2VersionSet;
  /**
   * Format 2.1 (SPEC §5.1.1): the `writtenBy` record the genesis carries, for tools that need stable bytes (the
   * conformance generators pin `{ implementation: "irontrellis", release: "conformance" }`). Default: this release,
   * `{ implementation: "irontrellis", release: IRONTRELLIS_RELEASE }`. Informational only; refused with version set 2.0.
   */
  writtenBy?: WrittenBy;
  /**
   * Format 2 (docs/API.md §2): whether a runtime handle records a `REQUEST_REFUSED` for every DENY/INDETERMINATE it
   * decides before executing (`"record"`, the default) or not (`"off"`). Owner handles ignore it.
   */
  refusals?: "record" | "off";
  /**
   * A-23 / A-38: refusal recording limits — `coalesceMs` (default 60,000: an identical refusal of the same actor younger
   * than this is not recorded, `COALESCED`), `maxPerMinute` (default 6 per actor: `RATE_LIMITED`), `recordBudgetMs`
   * (default 250: hooks and the gateway spool a refusal they cannot record in time, `SPOOLED`).
   */
  refusalPolicy?: Readonly<{ coalesceMs?: number; maxPerMinute?: number; recordBudgetMs?: number }>;
  /**
   * Format 2 (SPEC §7.5): how the history is read on open — `CHECKPOINT_RESUME` (the default for the local API: resume
   * from the engine-private snapshot, after rollback detection and with the state root recomputed and matched against an
   * owner-signed root) or `FULL_REPLAY` (replay every event, as `verifyHistory` and `migrateHistory` always do).
   */
  trust?: "FULL_REPLAY" | "CHECKPOINT_RESUME";
  /** Addendum A-19.4: the expected history identity (`recordHash(0)`); a file whose genesis line differs is refused with `HISTORY_IDENTITY_MISMATCH`. */
  historyId?: ContentHash;
  /** Identifier generator for event, lineage and policy ids (default `randomUUID`); injectable for reproducible histories. */
  ids?: () => string;
  /**
   * Proceed when the file does not contain its pinned head, the pin is
   * malformed, or a format-1 or format-2 history has lost its pin: the file is re-pinned as
   * it is (attested with the owner key when available) and the pin records
   * `rollbackAcceptedAt` and the previous pin.
   */
  acceptRollback?: boolean;
  /** Read a format-1 or format-2 history whose pin is missing or unattested (writes still refuse a missing pin). */
  allowUnpinned?: boolean;
  /**
   * A-41.2: lets an enforcement caller (`run()`, `authorize`, the execution handles, hooks, the gateway) act on a
   * legacy or format-1 history that was never migrated (no `.migrated` marker), with a warning on every open. There is
   * no opt-in for a fenced history. Without it such a history is `FORMAT_READ_ONLY {reason: LEGACY | FORMAT_1}` for
   * enforcement (verify, inspect, queries, the export view and migrate keep reading it).
   */
  enforceFromReadOnlyHistory?: boolean;
  /**
   * `openLocalOwner` only: a read-only handle. The open runs every read and validation a writing open runs (the pin, the
   * anchor log, the witness policy from the bindings, the `witness` option, the operator's minimum and the side file, the
   * witness evidence) and refuses what it refuses. Then every write is refused, no key file is settled, nothing is re-pinned
   * and no witness is contacted (`owner recover --dry-run`, `previewOwnerRecovery`). Under a policy with `requireOnOpen`,
   * reads refuse (NOT_CHECKED) until the witnesses are asked, as on a writing handle; this handle never asks them.
   */
  inspect?: boolean;
  /**
   * `createLocalOwner`: adopt an owner key file already at `<historyFile>.owner-key.json` instead of refusing with `KEY_EXISTS`
   * (and, likewise, a next-key file already at `<historyFile>.owner-next-key.json`).
   */
  reuseExistingKey?: boolean;
  /**
   * `createLocalOwner`, format 1 (pre-rotation): the genesis commits the owner keys to a next owner key
   * (`nextKeyDigests`, part of the history id), so a leaked current key alone can never rotate them. Default true: a new
   * Ed25519 next key is written to `<historyFile>.owner-next-key.json` (mode 0600; move it off the agent host) unless
   * `nextSigner`, `nextPublicKey` or `nextKeyReference` names the key. `false` creates the history without a commitment
   * (`LocalOwner#commitNextKey` adds one later, as a rotation that keeps the owner keys). Ignored by the open.
   */
  nextKey?: boolean;
  /** `createLocalOwner`: commit to this key (e.g. an offline HSM or KMS key) instead of generating a next-key file. */
  nextSigner?: Signer;
  /**
   * `createLocalOwner`, format 2 (A-91): more owner keys for the genesis, beside the handle's own key (public keys only: each
   * is held by another person or device that signs out of band, see `prepareControlEvent`). 1..63 keys with distinct key
   * ids and credentials. Without `ownerPolicy` any one key signs alone, as today.
   */
  coOwnerKeys?: readonly OwnerKey[];
  /**
   * `createLocalOwner`, format 2 (A-91): the owner approval policy of epoch 0 (how many owner keys sign each control event).
   * The handle writes the principal (and a witness binding) alone at creation, so those types must need one signature;
   * a stricter policy is set after creation with `rotateOwnerPolicy` (or `prepareOwnerPolicyRotation`).
   */
  ownerPolicy?: OwnerPolicy;
  /**
   * `createLocalOwner`, format 1 (docs/CUSTODY.md): the owner key is held by a signer (ssh-agent, command, …) named by
   * this key reference, which is written to `<historyFile>.owner-key.json` (mode 0600, exclusive: KEY_EXISTS when a file
   * is there unless `reuseExistingKey`) instead of generating key material. Every signature is asked of that signer and
   * verified against the reference's public key. Excludes `signer`.
   */
  ownerKeyReference?: OwnerKeyReference;
  /**
   * `createLocalOwner`: commit to the key this reference names (the next key held by a signer); the reference is written
   * to `<historyFile>.owner-next-key.json` (it holds no secret). Excludes `nextSigner`, `nextPublicKey` and `nextKey: false`.
   */
  nextKeyReference?: OwnerKeyReference;
  /**
   * `createLocalOwner`: commit to this Ed25519 public key (`0x` + 64 hex, or an OpenSSH `ssh-ed25519 AAAA…` line); its
   * private half never touches this host and nothing is written for it. Excludes `nextSigner`, `nextKeyReference` and `nextKey: false`.
   */
  nextPublicKey?: string;
  /**
   * Remote witnesses (formats 1 and 2; docs/WITNESS.md §5). Default: the policy in
   * `<historyFile>.witness.json` plus the witnesses the history binds, plus the
   * out-of-band minimum named by `IRONTRELLIS_WITNESS_POLICY`.
   * `createLocalOwner` registers the genesis with each witness before the file
   * exists (a witness that refuses the registration fails the creation with
   * WITNESS_REJECTED and nothing is written; one that cannot be reached is
   * registered later), writes the policy to the side file and binds the
   * witnesses in the history's first event after the genesis and the principal,
   * written together with them (an owner-signed `WITNESSES_BOUND` event
   * carrying each witness's signed REGISTERED receipt), so no copy of the
   * history exists without them. `false` turns remote witnesses off for this
   * handle (the out-of-band minimum included).
   */
  witness?: WitnessPolicy | false;
  /**
   * Open even when a remote witness shows that this copy lacks a head it holds
   * (or a split view): every read and write of the handle still refuses, but
   * `removeWitness(…, { acceptRemoteLoss })` can record the owner's decision to
   * continue without that witness (docs/reference/witness-operations.md §6.2). Default false: such a
   * finding fails the open.
   */
  witnessRecovery?: boolean;
}>;
/** `addWitness` policy changes, applied with the new witness. */
export type WitnessPolicyUpdate = Readonly<{ quorum?: number; mode?: WitnessMode; maxUnwitnessedEvents?: number; requireOnOpen?: boolean; cacheMs?: number }>;
/** `addWitness` options. */
export type AddWitnessOptions = Readonly<{
  /**
   * When the witness cannot be reached (network, 5xx, 408, 429): bind it anyway
   * and let the queue register the genesis and submit later. Default false:
   * fail with WITNESS_UNAVAILABLE and write nothing. A witness that answers
   * with a refusal or with another key is never bound.
   */
  allowOffline?: boolean;
  /** The existing intent log for durable directory-registration evidence. */
  registrationLog?: string;
  /** Consent collected before opening the writer for an insecure directory-backed add. */
  disclosure?: Readonly<{ request: WitnessDisclosureRequest; approvals: readonly ControlAuthorizationEntry[] }>;
  /**
   * Known issue 22, under a policy that needs several owner signatures: called once per control event this method writes,
   * with a deep-frozen copy of the prepared event; returns the OTHER owners' entries over its `challengeHash`
   * (`authorizeControlEvent`). This handle signs its own entry once. The writer lock is not held while it runs: the
   * submit re-checks the head (HISTORY_CONFLICT) and the count (CONTROL_AUTHORIZATION_INVALID {required, present}).
   */
  authorize?: ControlAuthorizer;
}>;
/** `removeWitness` options. */
export type RemoveWitnessOptions = Readonly<{
  /**
   * The witness holds a head that no surviving copy of the history contains
   * (this copy lacks it: ROLLBACK_DETECTED, WITNESS_AHEAD or WITNESS_FORK, from
   * the witness's own verified answer). Record, with the owner key, that the
   * history continues on this copy without that witness: an owner-signed
   * unbinding whose data carries `reason` and the heads the witness holds. Any
   * other witness still applies.
   */
  acceptRemoteLoss?: boolean;
  /** Required with `acceptRemoteLoss`: 1..256 UTF-8 bytes, no control characters; recorded in the event. */
  reason?: string;
  /**
   * Known issue 22, under a policy that needs several owner signatures: called once per control event this method writes,
   * with a deep-frozen copy of the prepared event; returns the OTHER owners' entries over its `challengeHash`
   * (`authorizeControlEvent`). This handle signs its own entry once. The writer lock is not held while it runs: the
   * submit re-checks the head (HISTORY_CONFLICT) and the count (CONTROL_AUTHORIZATION_INVALID {required, present}).
   */
  authorize?: ControlAuthorizer;
}>;
export type WitnessChange = Readonly<{
  witness: StoredWitnessConfig; bound: boolean; eventId?: string; status: WitnessStatusReport | undefined; submitted: boolean; error?: Readonly<{ code: string; message: string }>;
  /** Suppressed automatic checkpoint after a committed witness binding, when applicable. */
  checkpoint?: CheckpointSuppression;
  /** `addWitness`: the binding carries the witness's signed REGISTERED receipt (false after `allowOffline`). */
  registered?: boolean;
  /** `removeWitness`: every witness removed (several can be removed at once). */
  removed?: readonly StoredWitnessConfig[];
  /** `removeWitness` with `acceptRemoteLoss`: what the unbinding recorded. Without `eventId`: an earlier run recorded it, and this one finished its removal. */
  acceptedLoss?: AcceptedLossRecord;
}>;
/**
 * @deprecated A-197.1 asked writers to warn while no writer existed for a recovery rotation (known issue 24). This
 * release has one (`recoverOwnerKeys`, irontrellis owner recover), so the warning is no longer emitted; the constant stays
 * exported for callers that compare against it.
 */
export const OWNER_POLICY_RECOVERY_NO_WRITER = "OWNER_POLICY_RECOVERY_NO_WRITER: retired warning (known issue 24, A-197). Use irontrellis owner recover or recoverOwnerKeys for a committed-key recovery.";
/**
 * A-197.1's writer warning (`{warning}` on writing a policy that carries `recovery`), retired with known issue 24: a
 * recovery rotation now has a writer. Kept as the one place a write result's `warning` would come from.
 */
const recoveryWarningOf = (_event: Pick<CanonicalEvent, "type" | "data"> | undefined): Readonly<{ warning?: string }> => ({});
export type WriteResult = Readonly<{
  eventId: string; head: HistoryHead; clock?: Readonly<{ code: "CLOCK_BEHIND_HEAD"; skewMs: number }>;
  /** A-46.2 / A-66.2: the automatic checkpoint after this (committed) write was not written, and why. */
  checkpoint?: CheckpointSuppression;
  /**
   * CHECKPOINT-OUTCOME-01: the owner attestation of this (committed) write's head failed; the pin keeps its earlier
   * attestation, the next write attests again, and flush() still reports it. A head past the pin's attestation is an
   * ordinary unattested extension, never a rollback.
   */
  attestation?: Readonly<{ code: "ATTESTATION_PENDING"; reason: string; message: string }>;
  /** CHECKPOINT-OUTCOME-01: the witnesses did not take this (committed) head now; it stays queued and the witness gate still applies. */
  witness?: Readonly<{ code: "WITNESS_DELIVERY_PENDING"; reason: string; message: string }>;
  /**
   * Version set 2.4 (design 02 §2.5): the host step that ran under the writer lock right after this (committed) append
   * failed. The event is written; the host must finish the step (for a storage generation: publish its pair) later.
   */
  afterAppend?: Readonly<{ code: "AFTER_APPEND_FAILED"; hostCode?: string; message: string }>;
}>;
/** A-66.2: `RESERVE` (once per open), `NO_SIGNER`, `SIGNER_FAILED`, `STORE_FAILED`, `WITNESS_CHECK_PENDING` (every occurrence); `TEST_TOOLING` only with the test-only seams (the conformance generator), never in a published build. */
export type CheckpointSuppression = Readonly<{ code: "CHECKPOINT_SUPPRESSED"; reason: "RESERVE" | "NO_SIGNER" | "SIGNER_FAILED" | "STORE_FAILED" | "WITNESS_CHECK_PENDING" | "TEST_TOOLING"; message?: string }>;
/** The power-reducing types (A-22.3, A-24.1); defined in `types.ts` beside `MAX_UNWITNESSED_EXEMPT_TYPES` (A-176.2). */
export { POWER_REDUCING_TYPES };
/** `checkpoint()`: the recorded `STATE_CHECKPOINT` and what it committed to (SPEC §7.3). */
export type CheckpointResult = WriteResult & Readonly<{ stateRoot: ContentHash; recordCount: U53; projectionHead: ContentHash | null }>;
/** The signed state position (a checkpoint at S + 1 authenticates S), specific to the current owner reader key. */
export type CheckpointRoot = Readonly<{ position: U53; kind: "STATE_CHECKPOINT" | "PIN_ATTESTATION" | "READER_PIN" }>;
/** Explicit distance-driven checkpoint: a no-op never creates an event or asks for a control signature. */
export type EnsureCheckpointResult = (CheckpointResult & Readonly<{ written: true }>) | Readonly<{ written: false; distance: number; root: CheckpointRoot }>;
/** `stateRoot()`: `rootAt(head.position)` and its leaf count (SPEC §7.1); `projectionHead` is `null` with the projection off. */
export type StateRootReport = Readonly<{ stateRoot: ContentHash; recordCount: U53; projectionHead: ContentHash | null }>;
/** SPEC §9.1 `BUDGET_DECLARED.data` without `controlAuthorization`; Amounts as decimal strings or bigints (normalized to strings). */
export type BudgetDeclaration = Readonly<{
  budgetId: string; subjects: Readonly<{ actorIds: readonly string[] | null; roleIds: readonly string[] | null; actions: readonly string[] | null; resources: readonly string[] | null }>;
  /** A-26.1: `null` matches every metric. */
  metric: string | null; period: Readonly<{ kind: "NONE" }> | Readonly<{ kind: "FIXED_WINDOW"; lengthMs: number; originMs: number; carryUnused: boolean; carryCap: string | bigint | null }>;
  amountCap: string | bigint | null; countCap: number | null; perOperationCap: string | bigint | null; notBefore: number | null; expiresAt: number | null;
}>;
/** SPEC §9.1 `BUDGET_UPDATED.data`: all six keys required, subjects restated in full. */
export type BudgetUpdate = Readonly<{ budgetId: string; subjects: BudgetDeclaration["subjects"]; amountCap: string | bigint | null; countCap: number | null; perOperationCap: string | bigint | null; expiresAt: number | null }>;
/** SPEC §11.1: a counterparty's Ed25519 keys (1..16, distinct `keyId`s; EIP-191 is not allowed for counterparties). */
export type CounterpartyKey = Readonly<{ keyId: string; scheme: "ed25519"; credential: string }>;
/** SPEC §9.7: the headroom view of a budget at a time (`at` defaults to the handle's clock). */
export type HeadroomInput = Readonly<{ budgetId: string; at?: number }>;
export type Headroom = Readonly<{ budgetId: string; active: boolean; periodIndex: U53 | null; usedAmount: string; usedCount: U53; carryIn: string; remainingAmount: string | null; remainingCount: U53 | null }>;
export type Grant = Readonly<{
  id: string;
  to: string;
  actions: readonly string[];
  resources: readonly string[];
  expiresAt: number;
  notBefore?: number;
  maxAmount?: bigint;
  maxCumulativeAmount?: bigint;
  maxTransactions?: number;
  /** maxDelegationDepth (default 0: not delegable). */
  delegable?: number;
  /** requiredIntersectionIds (default none). */
  requires?: readonly string[];
  /** Default true; `false` makes the grant an intersection partner only. */
  independent?: boolean;
  /** parentAuthorityId of a delegation. */
  parent?: string;
  /** grantorId (default the owner); required together with `parent` for a delegation. */
  from?: string;
}>;
export type Delegation = Grant & Readonly<{ parent: string; from: string }>;
export type Prohibition = Readonly<{
  id: string;
  actions: readonly string[];
  resources: readonly string[];
  subject?: string;
  /** rootAuthorityId of a ROOT-scoped prohibition (required unless `global`). */
  root?: string;
  /** parentAuthorityId of a ROOT-scoped prohibition issued by an agent (its own permission on that root). */
  anchor?: string;
  /** grantorId of a ROOT-scoped prohibition (default the owner; an agent needs `anchor`). */
  from?: string;
  /** GLOBAL scope: issued by the genesis policy source. */
  global?: boolean;
  expiresAt?: number;
  notBefore?: number;
  maxAmount?: bigint;
}>;
export type Appointment = Readonly<{ agent: string; role: string; tenure: string; number: number; succession?: string }>;
export type Unappointment = Readonly<{ agent: string; role: string; tenure: string }>;
export type Termination = Readonly<{ agent: string; succession: string; role: string; tenure: string }>;
export type RuntimeAdmission = Readonly<{
  session: string;
  agent: string;
  epoch: number;
  key: string;
  /** Legacy credential: an Ethereum address (still accepted in format 1). */
  address?: string;
  /** Format 1 credential: `0x` public key (ed25519) or address (eip191). */
  credential?: string;
  scheme?: SignatureScheme;
  expiresAt: number;
}>;
export type Succession = Readonly<{
  id: string; rule: string; fromAgent: string; fromTenure: string; toAgent: string; toTenure: string; role: string; number: number;
}>;
/** `LocalOwner.runtimeSession`: the session's admission facts and its agent's control state at the head. */
export type RuntimeSessionView = Readonly<{
  sessionId: string; agentId: string; controlEpoch: U53; expiresAt?: U53; credentialKeyId: string;
  /** The agent's current control epoch (its creation epoch, then every CONTROL_EPOCH_ADVANCED). */
  agentControlEpoch: U53;
  agentTerminated: boolean;
}>;
export type HandoverReport = Readonly<{
  agent: string;
  terminated: boolean;
  asOf: number;
  head: HistoryHead;
  tenures: readonly Readonly<{ roleId: string; tenureId: string; tenureNumber: U53; successionRuleId?: string }>[];
  sessions: readonly Readonly<{ sessionId: string; controlEpoch: U53; credentialKeyId: string; expiresAt?: U53; current: boolean }>[];
  openDuties: readonly Readonly<{
    kind: "OBLIGATION" | "ATTEMPT_DUTY"; id: string; status: string; assignee: string; description: string; deadline: U53; sourceIntentId: string; successionRuleId?: string;
  }>[];
  /** Live permissions held by the agent. None of them follows a succession: the successor needs fresh grants. */
  liveGrants: readonly Readonly<{ authorityId: string; grantorId: string; rootAuthorityId: string; delegated: boolean; actions: readonly string[]; resources: readonly string[]; expiresAt?: U53; followsSuccession: false }>[];
  /** Live delegations the agent issued to others (they stay recorded but are evaluated against the agent's own status). */
  delegationsIssued: readonly Readonly<{ authorityId: string; granteeId: string; actions: readonly string[]; resources: readonly string[]; expiresAt?: U53 }>[];
  survives: SurvivesQueryResult;
}>;
/** `rotateOwnerKey` / `prepareOwnerKeyRotation` input (format 1). */
export type OwnerKeyRotation = Readonly<{
  /**
   * The new owner key (e.g. a KMS signer) when the owner keys in force have no next-key commitment. Default: a new Ed25519
   * key file that replaces `<history>.owner-key.json`. Refused when there is a commitment: the new key must then be the
   * committed one (`nextKeyFile` or `nextSigner`).
   */
  newSigner?: Signer;
  /**
   * Pre-rotation: the next-key file holding the key the owner keys in force committed to (default
   * `<history>.owner-next-key.json` when it is there). It becomes the new owner key file. Needed, with `nextSigner` as the
   * alternative, whenever there is a commitment: without it the rotation refuses with KEY_UNAVAILABLE.
   */
  nextKeyFile?: string;
  /** Pre-rotation: the committed next key as a signer (an offline HSM or KMS key); it becomes the handle's owner signer. */
  nextSigner?: Signer;
  /**
   * The key the new owner key set commits to next (its `nextKeyDigests`). Default: a fresh Ed25519 next-key file, staged as
   * `<history>.owner-next-key.pending.json` and moved to `<history>.owner-next-key.json` once the rotation is recorded.
   */
  newNextSigner?: Signer;
  /** The new owner key set commits to this Ed25519 public key (`0x` + 64 hex or `ssh-ed25519 AAAA…`), held off this host; nothing is written. */
  newNextPublicKey?: string;
  /** The new owner key set commits to the key this reference names; it is staged and moved to `<history>.owner-next-key.json` like a generated next key. */
  newNextKeyReference?: OwnerKeyReference;
  /**
   * `false`: record no commitment for the new owner key set. Allowed only when the owner keys in force have none (a
   * rotation out of a committed set must commit again). Default true.
   */
  nextKey?: boolean;
  /**
   * Key id of the new owner key (default: the next free `owner:N`, or the id a next-key file proposes when it is free);
   * with `newSigner` / `nextSigner` it must equal that signer's `keyId` when given.
   */
  keyId?: string;
  /** Recorded in the event: 1..256 UTF-8 bytes, no control characters. */
  reason?: string;
  /**
   * Format 2 (A-91): the owner approval policy of the new owner key set. Without it the new set has the default policy
   * (`{threshold: 1}`); when the policy in force is not the default that is refused (`INVALID_INPUT {reason: POLICY_RESET}`,
   * A-96.4) unless `resetPolicy: true`.
   */
  ownerPolicy?: OwnerPolicy;
  /** A-96.4: let this rotation return a non-default policy to the default `{threshold: 1}`. */
  resetPolicy?: boolean;
  /**
   * Which keys of the current set leave it: `"all"` (default: the new set is
   * the new key alone) or a list of current key ids (the new set keeps the
   * others). The key held in `<history>.owner-key.json` must be retired when a
   * generated key file replaces it.
   */
  retire?: "all" | readonly string[];
  /**
   * Rotate locally first and deliver to the remote witnesses afterwards (through the queue and the key-event bundle), the
   * behaviour before the two-phase rotation (docs/reference/witness-operations.md §7.1). Without it, a history that binds remote witnesses
   * rotates in two phases: every bound witness must be at the current head, the prepared rotation goes to them first, and
   * the rotation is recorded only when at least one of them accepted it (WITNESS_UNAVAILABLE otherwise, nothing written).
   * Use it when a bound witness is down and the key must be replaced now (a leak): the window it leaves is closed by the
   * supersede of a pre-rotated rotation (docs/reference/witness-operations.md §7.4).
   */
  emergency?: boolean;
}>;
export type OwnerKeyRotationResult = Readonly<{
  eventId: string;
  /** The head that ends with the rotation (position r); still attested under the previous key set. */
  head: HistoryHead;
  keyId: string;
  /** The owner key set in force from `fromPosition` (= head.position + 1) on. */
  ownerKeys: readonly OwnerKey[];
  retired: readonly string[];
  fromPosition: U53;
  /** Where the new private key is (generated keys only): `<history>.owner-key.json`, or the pending path if moving it there failed (the next open completes it). */
  keyFile?: string;
  /** Where the retired key file was archived, when one was. */
  retiredKeyFile?: string;
  /**
   * ROTATED-RESUME-01: the owner-signed STATE_CHECKPOINT written right after a change of owner keys, signed by the new key
   * set, so a reader holding the new key has a seeding root it accepts (addendum A-19.3) and need not replay the whole file.
   */
  checkpointEventId?: string;
  /** Why that checkpoint was not written (the key change itself is recorded either way); \`irontrellis checkpoint create\` writes it later. */
  checkpoint?: CheckpointSuppression;
  /** The rotation satisfied the next-key commitment of the owner keys it replaced (pre-rotation). */
  preRotated: boolean;
  /** The commitment of the new owner key set, when the rotation recorded one. */
  nextKeyDigests?: readonly ContentHash[];
  /** Where the new next key is (a generated one): `<history>.owner-next-key.json`, or the pending path if moving it failed (the next open completes it). */
  nextKeyFile?: string;
  /** The key id the new next key proposes for the rotation that will reveal it (when the rotation recorded a commitment). */
  nextKeyId?: string;
  /** The rotation kept every owner key and only recorded a next-key commitment (`commitNextKey`). */
  commitmentOnly?: boolean;
  /**
   * An earlier prepared change of the owner keys that this call recorded (docs/reference/witness-operations.md §7.1). Equal to
   * `eventId`: this result is that change, and the call made no other. Else it was recorded first, and this change follows it.
   */
  earlierChangeEventId?: string;
  /**
   * Two-phase rotation (docs/reference/witness-operations.md §7.1): the bound witnesses that recorded the rotation before it was appended,
   * those that refused it and those whose answer is unknown (the queue delivers to them; `rotationIncomplete` until then).
   */
  witnesses?: Readonly<{ accepted: readonly string[]; refused: readonly Readonly<{ url: string; code: string; message: string }>[]; unknown: readonly Readonly<{ url: string; message: string; code?: string }>[] }>;
  /** A bound witness has not confirmed the rotation yet (it lacks it or was not reached; it accepts heads signed by the retired key until it records it). */
  rotationIncomplete?: boolean;
  /** Rotated with `emergency`: recorded locally first, delivered afterwards (a history without bound witnesses always rotates local-first, with `emergency: false`). */
  emergency?: boolean;
  /** The key-event bundle written for the rotation (`<history>.key-event-<r>.bundle.json`), for an offline hand-off. */
  bundle?: string;
  /** CHECKPOINT-OUTCOME-01: the bundle could not be written after the commit (see KeyEventBundleOutcome); absent when written. */
  keyEventBundle?: KeyEventBundleOutcome;
  /** CHECKPOINT-OUTCOME-01: the owner attestation of the rotation head failed after the commit (see WriteResult.attestation). */
  attestation?: PostAppendOutcome["attestation"];
  /** CHECKPOINT-OUTCOME-01: delivery to the witnesses after the commit was deferred (see WriteResult.witness). */
  witness?: PostAppendOutcome["witness"];
}>;
/**
 * CHECKPOINT-OUTCOME-01 (the Coordinator's ruling on Astra-Sec 061826Z item 4): a rotation's key-event bundle that could
 * not be written after the commit. Benign, because the bundle is derived from the history (the event, its heads and an
 * owner-signed head statement for it) and nothing reads it for trust (a witness service checks an imported bundle like a
 * network delivery); but reported, with the command that writes it again. `code` is the failure's code (KEY_UNAVAILABLE
 * when no owner key in force at that position is available to sign its statement).
 */
export type KeyEventBundleOutcome = Readonly<{ written: false; position: U53; code: string; message: string; remedy: string }>;
/** One key-event bundle `exportKeyEvents` wrote (an `OWNER_KEYS_ROTATED`, commitment-only ones included), or why it could not. */
export type KeyEventExport = Readonly<{ position: U53; kind: "ROTATED"; eventId: string; path?: string; chain?: Readonly<{ hash: ContentHash; position: U53 }>; error?: string }>;
/**
 * A rotation built and signed in memory, not yet recorded (`prepareOwnerKeyRotation`). `head` is the head the history
 * will have once `event` is appended at `previousHead`, computed with the store's history hasher;
 * `commitOwnerKeyRotation` appends exactly `event` and checks that the recorded head equals `head`. Any key files it
 * needs are staged as pending files (`files`): a prepared rotation that is never committed leaves only pending files,
 * which the next open or rotation removes (no epoch declares their keys).
 */
export type PreparedOwnerKeyRotation = Readonly<{
  event: CanonicalEvent;
  previousHead: HistoryHead;
  head: HistoryHead;
  /** The new owner key set, in force from `fromPosition` (= head.position + 1). */
  ownerKeys: readonly OwnerKey[];
  keyId: string;
  retired: readonly string[];
  fromPosition: U53;
  preRotated: boolean;
  nextKeyDigests?: readonly ContentHash[];
  /** The owner key in force that signed `event` (it also signs the statement for `head` for remote witnesses). */
  signedBy: string;
  files: Readonly<{ pendingKeyFile?: string; pendingNextKeyFile?: string; nextKeySource?: string }>;
  /**
   * Format 2 (A-92): the owner signatures the rotation needs (`M_rot` of the policy in force). With 2 or more, `head` is
   * the head without co-signatures: the other owner keys sign `challengeHash` out of band and the signatures are passed to
   * `commitOwnerKeyRotation(prepared, {additionalAuthorizations})`.
   */
  required: number;
  /** The §6.1 `/2` control challenge every co-signer signs (`challengeHash` is its hash). */
  challenge: Readonly<Record<string, unknown>>;
  challengeHash: ContentHash;
}>;
/** One owner signature over a control challenge (`controlAuthorization` or one of `additionalControlAuthorizations`). */
export type ControlAuthorizationEntry = Readonly<{ keyId: string; signature: HexSignature }>;
/**
 * Known issue 22: the `authorize` option of `addWitness`, `removeWitness`, `succeed` and `abandonSuccession`. Given a
 * deep-frozen copy of each prepared control event, it returns the other owners' entries (`authorizeControlEvent`),
 * collected by any means and for as long as needed. Nothing is written while it runs.
 */
export type ControlAuthorizer = ((prepared: PreparedControlEvent) => Promise<readonly ControlAuthorizationEntry[]>) & Readonly<{
  /** Opt into operation-bound requests with one absolute deadline, a safe integer in Unix milliseconds. */
  operationDeadline?: number;
  /** Optional finite deadline on the performance.now() clock. Fractional milliseconds are valid. */
  operationMonotonicDeadline?: number;
}>;
/**
 * A control (◆) event prepared for several owner signatures (A-92.4, format 2): `event` is fixed (id, timestamp, data
 * without signatures) at `previousHead`; every signer signs `challengeHash` (the hash of `challenge`, the SPEC §6.1 `/2`
 * challenge) by any means; `submitControlEvent` appends it once `required` counting signatures are collected. `signers`
 * lists the keys that may sign it (`adm(e)`), their class under the policy at the event's timestamp (A-107.1) and whether
 * they count for this event (A-107.2).
 */
export type PreparedControlEvent = Readonly<{
  operation?: Readonly<{
    operationId: string; requestId: string; ordinal: number; deadline: number;
    baseHead: HistoryHead; effects: readonly CanonicalEvent[]; signedPrefix: readonly CanonicalEvent[];
    anchorRecord?: import("./anchor-recording.ts").AnchorRecord;
    lossWitnesses?: readonly LossWitness[];
    witnessDisclosure?: NonNullable<AddWitnessOptions["disclosure"]>;
    initialRecovery?: CanonicalEvent;
    remoteProofs?: readonly string[];
  }>;
  event: CanonicalEvent;
  previousHead: HistoryHead;
  challenge: Readonly<Record<string, unknown>>;
  challengeHash: ContentHash;
  required: number;
  signers: readonly Readonly<{ keyId: string; scheme: SignatureScheme; credential: string; class: SignerClass; counts: boolean }>[];
  /** Reserved for a writer warning about the prepared event (A-197.1's recovery warning is retired: recovery has a writer). */
  warning?: string;
  /** Key ids that already signed `event` (a recovery signs some keys in the writer's process); they never sign again. */
  signed?: readonly string[];
  /**
   * Key ids that must sign whatever the count (a recovery: each committed next key the rotation reveals proves possession
   * with its signature over `challengeHash`, which also counts as its control authorization).
   */
  mustSign?: readonly string[];
}>;
/**
 * `recoverOwnerKeys` / `prepareOwnerRecovery` input (ROADMAP-RC3 1.1(c), known issue 24): a recovery rotation under an
 * owner policy with `recovery: "COMMITTED_NEXT_KEYS"` (format 2). Committed next keys are revealed and sign; current keys
 * may sign too. The new owner key set is exactly the revealed keys plus the current keys named in `keepOwnerKeys`: nothing
 * carries over implicitly. The new commitment is exactly the keys given: a committed next key this recovery does not reveal
 * is dropped unless it is listed again.
 */
export type OwnerRecovery = Readonly<{
  /** Committed next keys that sign in this process (a key file, a reference, ssh-agent, Vault, a command signer); each signs once. */
  revealed?: readonly Signer[];
  /** Committed next keys revealed by this recovery that sign elsewhere (`authorizeControlEvent`, `irontrellis cosign`). */
  revealedElsewhere?: readonly OwnerKey[];
  /** Current owner keys that stay in the new set (default none). */
  keepOwnerKeys?: readonly string[];
  /** The new commitment (`nextKeyDigests`): Ed25519 public keys (`0x` + 64 hex or `ssh-ed25519 AAAA…`) held off this host. */
  nextPublicKeys?: readonly string[];
  /** The new commitment, as signers (an HSM or KMS key). With `nextPublicKeys`, at least one key in all. */
  nextSigners?: readonly Signer[];
  /** The policy of the new set. Default: the policy in force, restated as written (checked against the new set). */
  ownerPolicy?: OwnerPolicy;
  /** Return to the default `{threshold: 1}` (which has no `recovery`). */
  resetPolicy?: boolean;
  /** Recorded in the event (default `owner key recovery`): 1..256 UTF-8 bytes, no control characters. */
  reason?: string;
  /** As for `rotateOwnerKey`: record it locally first and deliver it to the bound witnesses afterwards (supersede, §7.4). */
  emergency?: boolean;
  /**
   * Called with the exact plan after every check and BEFORE anything is signed (a preview for the operator); throw to
   * decline: nothing is signed or written then.
   */
  confirm?: (plan: OwnerRecoveryPlan) => Promise<void>;
}>;
/** What a recovery would record, from `previewOwnerRecovery` or the `confirm` hook: nothing is signed yet. */
export type OwnerRecoveryPlan = Readonly<{
  previousHead: HistoryHead;
  /** The new owner key set: exactly the kept current keys and the revealed committed keys. */
  ownerKeys: readonly OwnerKey[];
  revealed: readonly string[];
  kept: readonly string[];
  retired: readonly string[];
  /** The new commitment: exactly the next keys given. */
  nextKeyDigests: readonly ContentHash[];
  /** Committed next keys of the set in force that the recovery neither reveals nor commits again. */
  droppedCommitments: readonly ContentHash[];
  ownerPolicy?: OwnerPolicy;
  required: number;
  signers: PreparedControlEvent["signers"];
  /** Keys that sign in this process (this handle's key when in force, then each revealed signer given here). */
  signHere: readonly string[];
  /** Revealed keys that must sign elsewhere. */
  pendingProofs: readonly string[];
  /** Local key eligible to sign a single-signature disposition under the recovered policy. */
  dispositionSigner?: string;
  /** Approval requirements when the recovered owners use an operation-aware authorizer. */
  additionalRotationApprovals?: number;
  dispositionApprovals?: Readonly<{ required: number; local: readonly string[]; additional: number; needsHuman: boolean }>;
}>;
/**
 * A recovery rotation prepared and partly signed (`prepareOwnerRecovery`); nothing is appended. `event` carries the
 * signatures made in this process. Every key in `pendingProofs` (a revealed key that signs elsewhere) must sign
 * `challengeHash`; `commitOwnerRecovery` installs each such signature both as a control authorization and as that key's
 * proof of possession, then checks the whole event (every replay rule, the quorum included) before anything is appended.
 */
export type PreparedOwnerRecovery = Readonly<{
  event: CanonicalEvent;
  previousHead: HistoryHead;
  challenge: Readonly<Record<string, unknown>>;
  challengeHash: ContentHash;
  /** `M_rot` of the policy in force (A-92): the counting signatures the recovery needs. */
  required: number;
  /** The keys that may sign it (`adm(e)`: the keys in force and the committed keys it reveals), their class and whether they count. */
  signers: PreparedControlEvent["signers"];
  /** Key ids that signed here. */
  signed: readonly string[];
  /** Revealed key ids whose signature (and so proof of possession) is still missing. */
  pendingProofs: readonly string[];
  /** The new owner key set, in force from `previousHead.position + 2`. */
  ownerKeys: readonly OwnerKey[];
  revealed: readonly string[];
  kept: readonly string[];
  retired: readonly string[];
  /** The new commitment. */
  nextKeyDigests: readonly ContentHash[];
  /** Committed next keys of the set in force that this recovery neither reveals nor commits again. */
  droppedCommitments: readonly ContentHash[];
  /** The policy the recovery writes (`undefined`: the default `{threshold: 1}`). */
  ownerPolicy?: OwnerPolicy;
}>;
export type OwnerRecoveryResult = OwnerKeyRotationResult & Readonly<{
  recovery: Readonly<{ revealed: readonly string[]; kept: readonly string[]; droppedCommitments: readonly ContentHash[] }>;
}>;
/** `rotateOwnerPolicy` / `prepareOwnerPolicyRotation` input (A-96: keep every owner key, change the policy). */
export type OwnerPolicyRotation = Readonly<{
  /** The new policy, as written into the event; omit it with `resetPolicy: true` to return to the default `{threshold: 1}`. */
  ownerPolicy?: OwnerPolicy;
  resetPolicy?: boolean;
  /** Recorded in the event (default `owner policy rotation`): 1..256 UTF-8 bytes, no control characters. */
  reason?: string;
}>;
/** `commitNextKey` input. */
export type NextKeyCommitment = Readonly<{
  /** Commit to this key (e.g. an offline HSM or KMS key). Default: a new Ed25519 next-key file at `<history>.owner-next-key.json`. */
  nextSigner?: Signer;
  /**
   * Commit to this Ed25519 public key (`0x` + 64 hex or `ssh-ed25519 AAAA…`) whose private half never touches this host;
   * nothing is written for it. The rotation that reveals it needs its signer (`nextKeyFile` naming a key reference or a
   * next-key file, or `nextSigner`).
   */
  nextPublicKey?: string;
  /** Commit to the key this reference names; the reference is written to `<history>.owner-next-key.json` (no secret). */
  nextKeyReference?: OwnerKeyReference;
  /** Recorded in the rotation (default `next-key commitment`): 1..256 UTF-8 bytes, no control characters. */
  reason?: string;
  /** As for `rotateOwnerKey`: record it locally first and deliver it to the bound witnesses afterwards. */
  emergency?: boolean;
  /** Format 2: the policy the commitment's rotation sets; default the policy in force, restated as written (A-96.4). */
  ownerPolicy?: OwnerPolicy;
  /** A-96.4: return the policy to the default `{threshold: 1}` with this commitment. */
  resetPolicy?: boolean;
}>;
export type NextKeyCommitmentResult = Readonly<{
  /** The commitment-only `OWNER_KEYS_ROTATED` that recorded the commitment (the owner keys are unchanged). */
  eventId: string;
  head: HistoryHead;
  nextKeyDigests: readonly ContentHash[];
  /** The key id the next key proposes for the rotation that will reveal it. */
  keyId: string;
  /** Where the generated next key is: `<history>.owner-next-key.json` (or the pending path if moving it failed; the next open completes it). */
  nextKeyFile?: string;
  /** The key-event bundle written for it (`<history>.key-event-<position>.bundle.json`). */
  bundle?: string;
  /** CHECKPOINT-OUTCOME-01: the bundle could not be written after the commit (see KeyEventBundleOutcome); absent when written. */
  keyEventBundle?: KeyEventBundleOutcome;
  /** As for `rotateOwnerKey` (two-phase delivery to the bound witnesses). */
  witnesses?: OwnerKeyRotationResult["witnesses"];
  rotationIncomplete?: boolean;
  emergency?: boolean;
  /** CHECKPOINT-OUTCOME-01: as for `rotateOwnerKey` (the owner attestation of its head is pending; see WriteResult.attestation). */
  attestation?: PostAppendOutcome["attestation"];
  /** CHECKPOINT-OUTCOME-01: as for `rotateOwnerKey` (delivery to the witnesses deferred; see WriteResult.witness). */
  witness?: PostAppendOutcome["witness"];
}>;
/**
 * Where a next-key file stands against the history: `COMMITTED` (its key is the commitment of the owner keys in force),
 * `IN_FORCE` (already revealed: an owner key in force, after a recovery perhaps the only file here that holds it), `RETIRED` (a key the history retired),
 * `UNCOMMITTED` (no commitment of the keys in force names it), `UNREADABLE`.
 */
export type NextKeyFileState = "COMMITTED" | "IN_FORCE" | "RETIRED" | "UNCOMMITTED" | "UNREADABLE";
export type OwnerKeyStatus = Readonly<{
  format: HistoryFormat;
  /** ROTATED-RESUME-01: set by a handle's ownerKeyStatus() when a key change has no root signed under the new key yet (see rotationCheckpointMissing). */
  rotationCheckpointMissing?: Readonly<{ code: "ROTATION_CHECKPOINT_MISSING"; keyChangeAt: U53; message: string }>;
  /** The owner keys in force for the next event, and the first position they govern. */
  ownerKeys: readonly OwnerKey[];
  fromPosition: U53;
  /** `OWNER_KEYS_ROTATED` events that changed the owner keys. */
  keyRotations: number;
  /** `OWNER_KEYS_ROTATED` events that kept every owner key and only committed next keys (commitment-only rotations). */
  commitmentRotations: number;
  /** Format 2 (A-96.3): `OWNER_KEYS_ROTATED` events that kept every owner key and changed the owner approval policy. */
  policyRotations: number;
  /** Format 2 (A-91): the owner approval policy in force for the next event, as written; `null` for the default `{threshold: 1}`. */
  ownerPolicy: OwnerPolicy | null;
  /**
   * The next-key commitment of the owner keys in force (`null`: none, so a leaked current key could rotate), and the
   * event that opened their epoch with it: the genesis (`GENESIS`), a rotation to new keys (`ROTATION`) or a rotation that
   * kept the keys and only committed (`COMMITMENT`, `owner commit-next-key`).
   */
  commitment: Readonly<{ nextKeyDigests: readonly ContentHash[]; eventId: string; position: U53; source: "GENESIS" | "ROTATION" | "COMMITMENT" }> | null;
  /** `<history>.owner-key.json`, when present. */
  ownerKeyFile: string | null;
  /** `<history>.owner-next-key.json`, when present, and what it holds (`holder`: key material in the file, or a key reference). */
  nextKeyFile: Readonly<{ path: string; state: NextKeyFileState; keyId?: string; digest?: ContentHash; holder?: "file" | "reference"; signer?: string }> | null;
  /** The next-key file is on this host beside the history and its owner key: pre-rotation does not protect against a compromise of this host. Also true for a next-key file that was refused (`UNREADABLE`), which may hold the key. */
  nextKeyOnHost: boolean;
  /** Pending key files a crashed rotation or commitment left (settled on the next open or owner write). */
  pending: readonly string[];
  /**
   * What weakens pre-rotation, one entry each: `NO_NEXT_KEY_COMMITMENT`, `NEXT_KEY_ON_HOST` (the message ends with
   * `NEXT_KEY_ON_HOST_WARNING`), `NEXT_KEY_STALE`, `NEXT_KEY_RETIRED`, `NEXT_KEY_UNCOMMITTED`, `NEXT_KEY_UNREADABLE`,
   * `KEY_FILE_PENDING`, `NEXT_KEY_SECOND_VOTE` (a committed next key counts beside an owner key where two or more votes are needed).
   */
  warnings: readonly OwnerKeyWarning[];
  /**
   * Where each key is held (docs/CUSTODY.md): the owner keys in force, the next key and the archived retired keys, one
   * entry each, `level` OK or WARN. Read from the files alone: no signer is contacted.
   */
  custody: readonly KeyCustody[];
  /**
   * ROADMAP-RC3 1.1(c): the last recovery rotation (committed next keys signing for the keys in force), read from the
   * history: its position, the committed keys it revealed and the committed next keys it neither revealed nor committed
   * again (dropped). `null` when the history has none.
   */
  lastRecovery: Readonly<{ position: U53; eventId: string; revealed: readonly string[]; droppedCommitments: readonly ContentHash[] }> | null;
}>;
export type OwnerKeyWarning = Readonly<{ code: string; message: string; path?: string }>;
/**
 * One key's custody in `owner status`. `holder`: `file` (private key material in a file on this host), `reference` (a
 * signer holds it: `signer` names the backend kind), `public-key-only` (only its public key is known here: the history's
 * commitment), `elsewhere` (a key in force this host holds no file for: a programmatic signer), `none` (no next-key
 * commitment), `unreadable`.
 * Codes: OWNER_KEY_FILE_ON_HOST (WARN), OWNER_KEY_REFERENCE, OWNER_KEY_ELSEWHERE, NEXT_KEY_ON_HOST (WARN),
 * NEXT_KEY_REFERENCE, NEXT_KEY_SAME_SIGNER (WARN), NEXT_KEY_OFF_HOST, NO_NEXT_KEY_COMMITMENT (WARN), RETIRED_KEY_FILE (WARN),
 * RETIRED_KEY_REFERENCE, KEY_FILE_UNREADABLE (WARN), NEXT_KEY_UNREADABLE (WARN), RETIRED_KEY_UNREADABLE (WARN).
 */
export type KeyCustody = Readonly<{
  role: "current" | "next" | "retired";
  keyId?: string;
  holder: "file" | "reference" | "public-key-only" | "elsewhere" | "none" | "unreadable";
  signer?: string;
  description?: string;
  path?: string;
  level: "OK" | "WARN";
  code: string;
  message: string;
}>;
/** The `owner status` warning while the next key is on the host. */
export const NEXT_KEY_ON_HOST_WARNING = "move it offline; pre-rotation only protects you if the next key is not on this host";

/** `rollback`: the pin, an anchor log or a remote witness shows that events were removed or replaced (see `ok` / `failures` for the verdict). */
/**
 * A verification of the history file, plus `rollback` and (KNOWN-ISSUES 69, decision 4cb) `identity`: the history id and the
 * first owner keys the file states, compared with `expectHistoryId` / `expectOwnerKeys` when given. A mismatch is a failure
 * (HISTORY_ID_MISMATCH, OWNER_KEYS_MISMATCH), so `ok` changes only when an expectation is given.
 */
export type OwnerVerification = VerificationReport & Readonly<{ rollback: boolean; identity: IdentityReport }>;
const withRollback = (report: VerificationReport, state: ReplayState, expected?: ExpectedIdentity): OwnerVerification => {
  const found = historyIdentityOf(state), mismatches = expected === undefined ? [] : identityMismatches(expected, found);
  return Object.freeze({
    // The identity mismatches come first, as in verifyExportView: they say the file is not the history that was published.
    ...report, ok: report.ok && mismatches.length === 0, failures: Object.freeze([...mismatches.map((m) => m.line), ...report.failures]),
    rollback: report.pinnedHeadStatus === "ROLLBACK" || report.anchorLogStatus === "ROLLBACK" || report.remoteWitnessStatus === "ROLLBACK",
    identity: identityReport(expected, found, mismatches),
  });
};

export interface LocalOwner {
  /** This whole handle is privileged host configuration; do not give it to an agent. */
  readonly format: HistoryFormat;
  createAgent(input: Readonly<{ id: string }>): Promise<WriteResult>;
  createRole(input: Readonly<{ id: string; exclusive?: boolean }>): Promise<WriteResult>;
  /**
   * `expiresAt` and `notBefore` are milliseconds since 1970, as `Date.now()` gives them, not seconds. An `expiresAt` that is
   * already past, or was given in seconds, is recorded without a warning, and the grant then allows nothing.
   * The ID-free hook form is only for an otherwise overlong root grant.
   */
  grant(input: Grant | Readonly<Pick<Grant, "to" | "actions" | "resources" | "expiresAt"> & { hookGrantAt: number }>): Promise<WriteResult>;
  delegate(input: Delegation): Promise<WriteResult>;
  /**
   * An `expiresAt` that is already past, or was given in seconds instead of milliseconds, is recorded without a warning, and
   * the prohibition then forbids nothing. Ask `authorize` afterwards: it must answer DENY.
   */
  prohibit(input: Prohibition): Promise<WriteResult>;
  revoke(authority: string): Promise<WriteResult>;
  /** The ID-free hook form is only for an otherwise overlong appointment. */
  appoint(input: Appointment | Readonly<Pick<Appointment, "agent" | "role" | "number"> & { hookTenure: true }>): Promise<WriteResult>;
  unappoint(input: Unappointment): Promise<WriteResult>;
  terminate(input: Termination): Promise<WriteResult>;
  declareSuccession(input: Readonly<{ id: string; from: string; to: string; role: string }>): Promise<WriteResult>;
  /**
   * Records the handover (retirement, transfer) and, in format 2, seals it with a `STATE_CHECKPOINT` (SPEC §7.3) named in
   * `eventIds`. When this handle cannot sign the seal to the policy (A-174.2), the seal is not written: `checkpoint` reports
   * `CHECKPOINT_SUPPRESSED {reason: NO_SIGNER}` and `eventIds` names the handover steps only.
   */
  /**
   * The handover: the predecessor's retirement and the role's transfer (SPEC §7.3, each a control event), then the seal
   * (format 2). An interrupted handover resumes at its first missing step, by step id. With `authorize` (known issue 22)
   * each step and the seal are co-signed in turn, after an unsigned dry run of the whole remaining succession (`dryRun`:
   * CHECKED). The dry run pre-checks transitions only; signatures, the quorum and the time rules are checked at each
   * step's submit, so an earlier step can be committed when a later one is refused (a co-signer fails, the head moves):
   * the succession is then in progress (successionsInProgress) and `succeed` again resumes it by step id, or
   * abandonSuccession closes it. While it is in progress other authority-granting control events are refused
   * (SUCCESSION_IN_PROGRESS) and power-reducing ones are not.
   */
  succeed(input: Succession, options?: Readonly<{ authorize?: ControlAuthorizer }>): Promise<Readonly<{ status: "HANDOVER_RECORDED"; eventIds: readonly string[]; head: HistoryHead; checkpoint?: CheckpointSuppression; dryRun?: "CHECKED" }>>;
  /**
   * Known issue 22: closes a succession in progress (its retire step written, its transfer not) with an owner-signed
   * `STATE_CHECKPOINT` at the fixed id `handover:<id>:abandoned`, so SUCCESSION_IN_PROGRESS no longer holds other control
   * events back. The retired agent stays retired; its role is reassigned with ordinary owner events. Format 2.
   */
  abandonSuccession(input: Readonly<{ id: string }>, options?: Readonly<{ authorize?: ControlAuthorizer }>): Promise<WriteResult>;
  admitRuntime(input: RuntimeAdmission): Promise<WriteResult>;
  advanceEpoch(input: Readonly<{ agent: string; from: number; to: number }>): Promise<WriteResult>;
  /**
   * Format 1: replace the owner key set with an `OWNER_KEYS_ROTATED` event
   * signed by the current owner key.
   *
   * With bound remote witnesses (and without `emergency`) the rotation is
   * two-phase (docs/reference/witness-operations.md §7.1): flush; every bound witness must be at
   * the local head (else WITNESS_UNAVAILABLE, ROTATION_NEEDS_WITNESSES);
   * prepare, persist the sealed record `<history>.rotation.pending.json`,
   * deliver the rotation with the old-key statement for its head to every
   * bound witness, and only then append it locally. None accepted: abort
   * (ROTATION_ABORTED) or, when an answer was lost, keep the record
   * (ROTATION_OUTCOME_UNKNOWN; writes refuse with ROTATION_PENDING until an
   * owner command resolves it). Some accepted: recorded, the rest queued
   * (`rotationIncomplete`). Otherwise (`emergency: true`, no bound witness)
   * local-first: `prepareOwnerKeyRotation` then `commitOwnerKeyRotation`
   * under one writer lock, then delivered to the witnesses. Every rotation
   * writes its key-event bundle (`bundle`).
   *
   * When the owner keys in force committed to a next key (pre-rotation; the
   * default since `createLocalOwner` commits one), the new owner key must be
   * that key: from `nextKeyFile` (default `<history>.owner-next-key.json`) or
   * `nextSigner`; without it the rotation refuses with KEY_UNAVAILABLE. The
   * event carries the revealed key's proof of possession
   * (`nextKeyAuthorizations`) and commits the new set to a fresh next key
   * (`nextKeyDigests`; a new Ed25519 next-key file unless `newNextSigner`).
   * Without a commitment, a new Ed25519 key file is generated (or `newSigner`
   * is used) as before, and a fresh next key is committed unless `nextKey:
   * false`.
   *
   * Files: the new owner key file is staged as `<history>.owner-key.pending.json`
   * and the new next key as `<history>.owner-next-key.pending.json`; the event is
   * appended; then the old key file is archived as
   * `<history>.owner-key.<keyId>.retired.json`, the staged owner key replaces
   * `<history>.owner-key.json`, and the staged next key replaces
   * `<history>.owner-next-key.json` (a crash anywhere in between is completed,
   * or undone when nothing was recorded, on the next open). Later control
   * events and pins use the new key; heads up to and including the rotation
   * stay attested by the old one. See `OwnerKeyRotation`.
   */
  rotateOwnerKey(input?: OwnerKeyRotation): Promise<OwnerKeyRotationResult & Readonly<{ warning?: string }>>;
  /**
   * The first half of `rotateOwnerKey`: under the writer lock, settles leftover key files, stages the key files the
   * rotation needs as pending files, builds and signs the `OWNER_KEYS_ROTATED` event (with its `nextKeyAuthorizations`
   * and `nextKeyDigests`), checks it against the current state and computes the head it will produce, without
   * appending anything. `commitOwnerKeyRotation` records it.
   */
  prepareOwnerKeyRotation(input?: OwnerKeyRotation): Promise<PreparedOwnerKeyRotation>;
  /**
   * The second half: under the writer lock, checks that the staged key files still hold the prepared keys, appends
   * exactly `prepared.event` at `prepared.previousHead` (HISTORY_CONFLICT if the history moved), asserts that the
   * recorded head equals `prepared.head`, hands the rotation to the remote witnesses and swaps the key files. A
   * prepared rotation is committed at most once, by the handle that prepared it. With bound remote witnesses (and unless it
   * was prepared with `emergency`) the commit is two-phase, as `rotateOwnerKey` is: every bound witness must be at
   * `prepared.previousHead` and takes the rotation before it is appended locally (known issue 22: co-signed rotations too).
   */
  commitOwnerKeyRotation(prepared: PreparedOwnerKeyRotation, options?: Readonly<{ additionalAuthorizations?: readonly ControlAuthorizationEntry[] }>): Promise<OwnerKeyRotationResult>;
  /**
   * ROADMAP-RC3 1.1(c) (known issue 24): a recovery rotation, `prepareOwnerRecovery` then `commitOwnerRecovery`; the
   * signatures still needed (the quorum, and every revealed key that signs elsewhere) come from the handle's `authorize`
   * option, which is told which keys must sign (`mustSign`). Refused with CONTROL_AUTHORIZATION_INVALID
   * `{reason: NEEDS_COSIGNERS}` when more signatures are needed and the handle has no authorizer.
   */
  recoverOwnerKeys(input: OwnerRecovery): Promise<OwnerRecoveryResult>;
  /**
   * Checks a recovery (format 2, `recovery: "COMMITTED_NEXT_KEYS"` in force, every revealed key committed and not in force,
   * the kept keys in force, the new commitment and policy valid for the new set), BEFORE anything is signed or any witness
   * is asked; then signs here (this handle's key when it is in force, and each `revealed` signer once). With remote witnesses
   * (bound by the history, or configured) and no owner key in force held here, it is a pure recovery: a revealed key must
   * sign here, and every witness must accept a recovery signer and be verified at this history's head; otherwise it is
   * refused (TRANSITION_REJECTED, reason RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES or RECOVERY_SUPERSEDE_GAP) with nothing
   * signed. Nothing is appended.
   */
  prepareOwnerRecovery(input: OwnerRecovery): Promise<PreparedOwnerRecovery>;
  /**
   * Every check of `prepareOwnerRecovery` (the witness rule first), and the plan it would sign. It only inspects: no witness is
   * asked, nothing is signed or written. A prepared rotation outstanding refuses (WITNESS_UNAVAILABLE `{reason:
   * ROTATION_PENDING}`); the real recovery reconciles it first.
   */
  previewOwnerRecovery(input: OwnerRecovery, options?: Readonly<{ withDisposition?: boolean; directoryApprovals?: boolean }>): Promise<OwnerRecoveryPlan>;
  /**
   * Records a prepared recovery: each additional entry must be an eligible signer's valid signature over the challenge, at
   * most one per key and none from a key that already signed; an entry by a revealed key is also its proof of possession.
   * A revealed key without a proof, a short quorum or any other replay failure is refused before anything is appended.
   * HISTORY_CONFLICT if the history moved. With bound witnesses (and without `emergency`) it is two-phase, as
   * `commitOwnerKeyRotation` is: no local append unless a bound witness took it (one that took it keeps it even when the
   * commit then fails; the pending-rotation record settles that).
   */
  commitOwnerRecovery(prepared: PreparedOwnerRecovery, options?: Readonly<{ additionalAuthorizations?: readonly ControlAuthorizationEntry[] }>): Promise<OwnerRecoveryResult>;
  /**
   * Format 2 (A-96): an `OWNER_KEYS_ROTATED` that keeps every owner key (and the next-key commitment) and changes the owner
   * approval policy, signed by this handle's key. Refused with CONTROL_AUTHORIZATION_INVALID `{required, present}` when
   * the policy in force needs more than one signature for it: use `prepareOwnerPolicyRotation` and `submitControlEvent`.
   */
  rotateOwnerPolicy(input: OwnerPolicyRotation): Promise<WriteResult & Readonly<{ warning?: string }>>;
  /** `rotateOwnerPolicy` in two phases: the prepared rotation for the owner keys to sign (see `prepareControlEvent`). */
  prepareOwnerPolicyRotation(input: OwnerPolicyRotation): Promise<PreparedControlEvent>;
  /** Privileged host-only reconciliation. The guard must create or verify the durable stop and reject any local attempt; in CREDENTIAL_ABSENT mode it must also hold the host lease and prove that the admitted session's configured local key is absent. */
  reconcileFencedAdmission(intentId: string, guard: (binding: Readonly<{ historyId: ContentHash; admissionHead: HistoryHead; candidate: Readonly<Record<string, unknown>> }>) => void, mode?: "CREDENTIAL_ABSENT"): Promise<WriteResult>;
  /**
   * Format 2 (A-92.4): fixes a control (◆) event at the current head (id, timestamp, `data` without signatures; `data` is
   * the event's SPEC data, e.g. `{grant: …}` for AUTHORITY_GRANTED) and returns its `/2` challenge, the number of owner
   * signatures it needs and the owner keys that can sign it. Nothing is signed or written. A rotation that changes owner
   * keys goes through `prepareOwnerKeyRotation` (key files), not here.
   */
  prepareControlEvent(input: Readonly<{ type: EventType; data: Readonly<Record<string, unknown>> }>): Promise<PreparedControlEvent>;
  /**
   * The second phase: the first authorization becomes `controlAuthorization`, the others `additionalControlAuthorizations`;
   * HISTORY_CONFLICT if the history moved since `prepared` (prepare again: a consent is never re-signed onto a new head);
   * CONTROL_AUTHORIZATION_INVALID `{required, present}` before anything is appended when the signatures do not satisfy the
   * policy in force (A-92.2); then appended like any owner write (with the automatic checkpoint after it).
   */
  submitControlEvent(prepared: PreparedControlEvent, authorizations: readonly ControlAuthorizationEntry[]): Promise<WriteResult & Readonly<{ warning?: string }>>;
  /**
   * Format 1, pre-rotation for a history whose owner keys in force have no commitment (created with `nextKey: false`, or
   * rotated without one): records an `OWNER_KEYS_ROTATED` that keeps every owner key and carries `nextKeyDigests` (a
   * commitment-only rotation, signed by the owner key in force; the keys are unchanged), committing them to a next key:
   * a new Ed25519 next-key file (staged as `<history>.owner-next-key.pending.json`, moved to
   * `<history>.owner-next-key.json` once recorded), `nextSigner`, `nextPublicKey` or `nextKeyReference`. It goes through
   * the same path as `rotateOwnerKey` (two-phase with bound witnesses unless `emergency`). Refused (TRANSITION_REJECTED)
   * when the keys in force already have a commitment: only a rotation to a committed key starts a new one.
   */
  commitNextKey(input?: NextKeyCommitment): Promise<NextKeyCommitmentResult & Readonly<{ warning?: string }>>;
  /**
   * `commitNextKey` in two phases (known issue 22), for a policy that needs several owner signatures for the rotation:
   * the same checks and staged next-key file, the commitment-only `OWNER_KEYS_ROTATED` signed by this handle's key and
   * returned unrecorded. The other owner keys sign `challengeHash` (`authorizeControlEvent`), and
   * `commitOwnerKeyRotation(prepared, {additionalAuthorizations})` records it (two-phase with bound witnesses).
   */
  prepareNextKeyCommitment(input?: NextKeyCommitment): Promise<PreparedOwnerKeyRotation>;
  /**
   * Writes the key-event bundle (`<history>.key-event-<position>.bundle.json`, docs/reference/witness-operations.md §7.3) of every owner key
   * event at or after `since`: the event, the heads around it, the statement for its head (signed by the key in force
   * there, previous = the head before it) and, for a pre-rotated rotation, a `chain` from the last head the owner knew a
   * bound witness held. A witness operator imports it with `irontrellis-witness import-key-events` or `POST /v1/admin/key-events`.
   */
  exportKeyEvents(options?: Readonly<{ since?: number }>): Promise<readonly KeyEventExport[]>;
  /** The owner keys in force, their next-key commitment and where the next-key file is (no network, no writes). */
  ownerKeyStatus(): OwnerKeyStatus;
  observe(options?: ObservationOptions): Observation;
  /**
   * An answer for this handle's current head and `options.at` (default: the handle's clock), not a permission to act later; see
   * `Decision` (observation.ts). An execution handle's `run` decides again before it records.
   */
  authorize(action: Action, options?: ObservationOptions): ReturnType<Observation["authorize"]>;
  why(action: Action, options?: ObservationOptions): ReturnType<Observation["why"]>;
  responsible(action: Action, options?: ObservationOptions): ReturnType<Observation["responsible"]>;
  survives(agent: string, options?: ObservationOptions): ReturnType<Observation["survives"]>;
  handover(agent: string, options?: ObservationOptions): HandoverReport;
  /**
   * A runtime session as the history records it, beside its agent's current control epoch and termination (read-only,
   * synchronous, from the replayed state: no event scan); `null` when no session `sessionId` was admitted. What a
   * per-call session check reads (the hook's PreToolUse fencing) without exporting the history.
   */
  runtimeSession(sessionId: string): RuntimeSessionView | null;
  capacity(): CapacityReport;
  // ---- format 2 (SPEC §7.3, §9, §11, §15; docs/API.md §1). Each write is owner-signed; on a legacy or format-1 file it is FORMAT_READ_ONLY.
  /** SPEC §9.1: declares a budget (`EVENT_DATA_INVALID` → INVALID_INPUT before signing; a duplicate id or the 257th budget → TRANSITION_REJECTED). */
  /**
   * A-179.4: when the genesis sets a session time horizon H and the budget is a `FIXED_WINDOW` with `lengthMs ≤ H`, the
   * result carries `warning` (a session alone can carry time across a whole window); the budget is declared either way.
   */
  declareBudget(input: BudgetDeclaration): Promise<WriteResult & Readonly<{ warning?: string }>>;
  /** SPEC §9.1: prospective update of an ACTIVE budget (all six keys required; the rollover earned so far is frozen in `carryBase`). */
  updateBudget(input: BudgetUpdate): Promise<WriteResult>;
  /** SPEC §9.1: closes an ACTIVE budget; it never reopens. */
  closeBudget(input: Readonly<{ budgetId: string }>): Promise<WriteResult>;
  /** SPEC §11.1: registers a counterparty's keys (re-registering an ACTIVE id is refused; a RETIRED one keeps its receipt chain). */
  registerCounterparty(input: Readonly<{ counterpartyId: string; keys: readonly CounterpartyKey[]; /** A-32.3: deliberately rebind a key id or credential this RETIRED counterparty used before. */ allowKeyRebind?: boolean }>): Promise<WriteResult>;
  /** SPEC §11.1: retires an ACTIVE counterparty. */
  retireCounterparty(input: Readonly<{ counterpartyId: string }>): Promise<WriteResult>;
  /**
   * 4ge: replaces a counterparty's keys: its retirement (when active) and its new registration in ONE append, after every
   * input is checked, so a refused replacement retires nothing. Inside withDisposition the record goes in the same append.
   */
  rotateCounterparty(input: Readonly<{ counterpartyId: string; keys: readonly Readonly<{ keyId: string; scheme: string; credential: string }>[]; allowKeyRebind?: boolean }>): Promise<Readonly<{ retired?: Readonly<{ eventId: string }>; registered: WriteResult; dispositionEventIds: readonly string[] }>>;
  /**
   * The one-way upgrade of a 2.0/2.1 history to 2.2 (`HISTORY_VERSION_UPGRADED`, owner-signed under the policy in
   * force; co-signed through the handle's authorizer when it needs more). After it, releases 1.0.0-rc.2.3 and earlier can no longer
   * open the history. INVALID_INPUT {reason: ALREADY_AT_VERSION} when the history is at 2.2 already (nothing is signed).
   */
  upgradeHistoryVersion(input: Readonly<{ to: "2.2" | "2.3" | "2.4"; reason: string }>): Promise<WriteResult>;
  /**
   * Version set 2.4 (design 02 §2.5): record a new storage recovery generation for a gateway's attempt storage. The event is
   * signed outside the writer lock and appended at the head it names (`recoveryHead`); a moved head is refused. The gateway
   * publishes the marker and anchor after the append (mcp-gateway recover-storage). `generationId` defaults to 256 random bits.
   */
  /**
   * Version set 2.4 (design 02 §2.5): records a storage recovery generation. The event is signed outside the writer lock
   * (alone, or through the handle's authorizer under a co-signing policy); under the lock, with no await, the head is
   * revalidated (HISTORY_CONFLICT if it moved: prepare again), `hooks.lockedPrecondition` runs, the event is appended, and
   * `hooks.lockedAfterAppend` runs (the gateway publishes the storage pair there). Its failure is reported as
   * `afterAppend` on the committed result.
   */
  advanceStorageGeneration(input: Readonly<{ slot: string; storageId: string; generationId?: string; rebind?: Readonly<{ previousStorageId: string }>; reason: string }>,
    hooks?: Readonly<{ lockedPrecondition?: () => void; lockedAfterAppend?: (head: HistoryHead) => void; expectedHead?: HistoryHead }>): Promise<WriteResult>;
  /** Relay r4: owner-signed connector/operator policy. The runtime writer inventory stays unchanged. */
  setRelayPolicy(input: Readonly<{ connectorSession: string; operatorSession?: string | null; reason: string }>): Promise<WriteResult>;
  /** Version set 2.4: the owner's retention policy. The writer refuses policy changes until retention is supported (RETENTION_INACTIVE). */
  setRecordRetentionPolicy(input: Readonly<Record<string, unknown>>): Promise<WriteResult>;
  /**
   * Version set 2.3: runs `body` (one history-writing override, through this handle) so that the owner write of the
   * path's LAST covered event type (OVERRIDE_HISTORY_PATHS) carries OVERRIDE_DISPOSITION_RECORDED in the same append,
   * covering every event of the path's types written in the scope. `recorded` is the disposition event's id, or
   * undefined when the body wrote no such event (then nothing was recorded in the history; the caller records the
   * outcome in the disposition log). Refused before anything is written when the history is not at 2.3
   * (INVALID_INPUT {reason: VERSION_SET}) or the path writes no history event. When recovery changes the disposition
   * quorum, pass its proposed owner policy before the callback. For a local multi-owner disposition, pass the
   * recovery inputs so admission can check the available signers. The write checks the policy and signatures again.
   */
  withDisposition<T>(disposition: SameAppendDisposition | readonly SameAppendDisposition[], body: () => Promise<T>, prospective?: Readonly<{ recoveredOwnerPolicy?: OwnerPolicy; recovery?: OwnerRecovery }>): Promise<Readonly<{ result: T; recorded: string | undefined; recordedIds: readonly string[]; coveredEventIds: readonly string[] }>>;
  /**
   * Version set 2.3: writes LOG_IMPORT dispositions (the data `logImports` builds from a disposition log), one owner-signed
   * OVERRIDE_DISPOSITION_RECORDED each. Refused before 2.3 (VERSION_SET), and for anything but LOG_IMPORT data.
   */
  importDispositions(records: readonly Readonly<Record<string, unknown>>[]): Promise<readonly WriteResult[]>;
  /**
   * SPEC §7.3: records a `STATE_CHECKPOINT` committing to the head, root, record count and projection head of the state
   * before it. The root is recomputed from the records before signing and must equal the state's own (CHECKPOINT_MISMATCH:
   * a self-check that must never fire). `checkpointId` defaults to `checkpoint:<position>`.
   */
  checkpoint(input?: Readonly<{ checkpointId?: string }>): Promise<CheckpointResult>;
  /** Owner-operated CHECKPOINT-ENSURE: newest usable root for this handle's key, distance > maxDistance (default 128, 1..255). */
  ensureCheckpoint(input?: Readonly<{ maxDistance?: number }>): Promise<EnsureCheckpointResult>;
  /** SPEC §9.7 (read-only, synchronous): the headroom of a budget at `at` (default: the handle's clock), or `null` for an unknown budget. */
  headroom(input: HeadroomInput): Headroom | null;
  /** SPEC §15 (read-only, synchronous): the export view between two positions. */
  exportView(input: ExportViewInput): ExportView;
  /** A-45.4 (read-only): a counterparty's chain state, or `null` when it was never registered. */
  counterpartyState(counterpartyId: string): CounterpartyState | null;
  /** SPEC §7.1 (read-only): `rootAt(head.position)`, its leaf count and the projection head — a self-check helper (INVALID_INPUT for a non-format-2 file). */
  stateRoot(): StateRootReport;
  /** SPEC §13.3 (read-only, synchronous): the `continuity-attempt-duty-view/1` record of a duty with an active policy, else `null`. */
  inspectDutyPolicy(input: Readonly<{ dutyId: string }>): DutyPolicyView | null;
  verify(): OwnerVerification;
  /** `verify()` plus the remote witnesses (see `HistoryStore.verifyWithWitnesses`). */
  verifyWithWitnesses(options?: Readonly<{ allowUnreachableWitness?: boolean }>): Promise<OwnerVerification>;
  /** Asks the remote witnesses now (see `HistoryStore.checkWitnesses`); lifts the `requireOnOpen` gate. */
  checkWitnesses(options?: Readonly<{ force?: boolean }>): Promise<WitnessView>;
  /** Local knowledge of the remote witnesses (no network); `undefined` when none is configured. */
  witnessStatus(): WitnessStatusReport | undefined;
  /**
   * Adds a remote witness. Before anything is written: checks that it serves
   * `verifierKey` (`GET /v1/witness`), registers the genesis, checks that its
   * latest head for the history (if any) is a prefix of this copy, and that
   * every head statement it still needs can be signed (a rotation head it has
   * not recorded needs the key that rotation retired). Then writes the policy
   * (with `update`) to `<history>.witness.json`, brings the witnesses up to the
   * head, binds the witness in the history (an owner-signed `WITNESSES_BOUND`
   * event carrying its signed REGISTERED receipt: a copy of the history from
   * here on keeps it whatever the side file says) and submits the head.
   * Failures, with nothing written: WITNESS_REJECTED (a refusal, another key, an
   * invalid answer), KEY_UNAVAILABLE (a statement no available key can sign),
   * ROLLBACK_DETECTED (it holds a head this copy lacks), WITNESS_UNAVAILABLE
   * (unreachable, unless `options.allowOffline`).
   */
  addWitness(config: RemoteWitnessConfig, update?: WitnessPolicyUpdate, options?: AddWitnessOptions): Promise<WitnessChange>;
  /**
   * Removes one witness or several (by url or verifier key): an owner-signed
   * unbinding when the history binds them, then the side-file policy. It is an
   * owner write, refused while any witness shows a rollback, except with
   * `acceptRemoteLoss` for exactly the witnesses that show it (see
   * `RemoveWitnessOptions`). A witness the out-of-band minimum policy names
   * cannot be removed here.
   */
  removeWitness(witness: string | readonly string[], options?: RemoveWitnessOptions): Promise<WitnessChange>;
  exportHistory(): readonly CanonicalEvent[];
  /**
   * Resolves once every pending head attestation has been written to the
   * pinned head (`<history>.head`). A local key file attests each write
   * synchronously, so this resolves at once; an asynchronous (KMS/HSM)
   * `signer` attests after the write has returned, so **call
   * `await owner.flush()` before the process exits** or the last pinned head
   * may be left unattested. The recorded events are durable either way. A
   * failed attestation rejects once: SIGNER_FAILED (the signer threw) or
   * WRITE_UNCONFIRMED (the pinned head could not be rewritten).
   */
  flush(): Promise<void>;
  /**
   * Releases the store's cached history; every later call on this handle
   * fails with READ_UNAVAILABLE. Idempotent. It does not wait for pending
   * attestations: with a KMS (async) signer, `await owner.flush()` first.
   */
  close(): void;
}

/** The format-2 genesis version sets a writer can create (SPEC §5.1 and §5.1.1; HISTORY-FORMAT §1). */
export type { Format2VersionSet } from "./types.ts";
/** Every format-2 version set, oldest first. A new set is appended here and becomes the default in the same release. */
export const FORMAT2_VERSION_SET_NAMES: readonly Format2VersionSet[] = Object.freeze(["2.0", "2.1", "2.2", "2.3", "2.4"]);
const SET_RANK: Readonly<Record<Format2VersionSet, number>> = Object.freeze({ "2.0": 0, "2.1": 1, "2.2": 2, "2.3": 3, "2.4": 4 });
/** Writer admission only. Existing histories with a pre-2.3 recovery policy still replay. */
function recoverySetupRefusal(): IronTrellisError {
  return new IronTrellisError("INVALID_INPUT", false,
    "Key recovery needs a history at version set 2.3 or later. Use irontrellis upgrade --to 2.4 while the current owner keys can approve it, or create the history at 2.4.",
    { reason: "RECOVERY_NEEDS_VERSION_2_3" });
}

function checkRecoveryPolicyWrite(state: ReplayState, type: EventType, data: Readonly<Record<string, unknown>>): void {
  if (type === "OWNER_KEYS_ROTATED" && (data.ownerPolicy as OwnerPolicy | undefined)?.recovery === "COMMITTED_NEXT_KEYS" &&
      state.format === TRELLIS2_FORMAT && !acceptsOverrideDispositions(state)) throw recoverySetupRefusal();
}

/**
 * The set `createLocalOwner` and a migration write when none is named. Founder's standing rule (4 Nov 2026): each new
 * format version becomes the writer default in the release that introduces it, so this is always the newest entry of
 * `FORMAT2_VERSION_SET_NAMES` (a test holds it). "2.0" stays fully readable and can still be written by naming it.
 */
export const DEFAULT_FORMAT2_VERSION_SET: Format2VersionSet = "2.4";
/** What this release writes as a 2.1 genesis's `writtenBy` (SPEC §5.1.1) unless the caller pins one. */
export const IRONTRELLIS_WRITTEN_BY: WrittenBy = Object.freeze({ implementation: "irontrellis", release: IRONTRELLIS_RELEASE });
/** INVALID_INPUT unless `value` is a well-formed `writtenBy` record (SPEC §5.1.1). */
export const captureWrittenBy = (value: unknown): WrittenBy => {
  const ok = value !== null && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === 2 && typeof (value as WrittenBy).implementation === "string" && typeof (value as WrittenBy).release === "string" &&
    WRITTEN_BY_IMPLEMENTATION.test((value as WrittenBy).implementation) && WRITTEN_BY_RELEASE.test((value as WrittenBy).release);
  if (!ok) throw new IronTrellisError("INVALID_INPUT", false, "writtenBy must be exactly { implementation: [a-z][a-z0-9-]{0,31}, release: [0-9A-Za-z.+-]{1,64} }");
  return Object.freeze({ implementation: (value as WrittenBy).implementation, release: (value as WrittenBy).release });
};
export type Config = Readonly<{
  historyFile: string;
  domain: AuthorizationDomain;
  owner: string;
  controller: string;
  now: () => number;
  ids: () => string;
  format: HistoryFormat;
  /** Whether the caller named `format` (an explicit format 1 or legacy asks for the earlier writer; see `LocalOwnerOptions.format`). */
  formatGiven: boolean;
  signer: Signer | undefined;
  /** Where `signer` came from: the caller (`option`, never replaced by a key file) or `<history>.owner-key.json`. */
  signerSource?: "option" | "key-file";
  maxEvents: number | null | undefined;
  maxStateRecords: number | null | undefined;
  checkpointPolicy: Readonly<{ everyEvents: number | null }> | undefined;
  projection: "irontrellis-projection/2" | null | undefined;
  sessionTimeHorizonMs: number | null | undefined;
  versionSet: Format2VersionSet;
  /** SPEC §5.1.1: written into a 2.1 genesis. */
  writtenBy: WrittenBy;
  refusals: "record" | "off";
  /** A-23 / A-38 (defaults `REFUSAL_POLICY_DEFAULTS`). */
  refusalPolicy?: Readonly<{ coalesceMs: number; maxPerMinute: number; recordBudgetMs: number }>;
  trust: "FULL_REPLAY" | "CHECKPOINT_RESUME";
  historyId: ContentHash | undefined;
  signatureScheme: SignatureScheme;
  acceptRollback: boolean;
  allowUnpinned: boolean;
  reuseExistingKey: boolean;
  witnessRecovery?: boolean;
  /** A-41.2 opt-in (see `LocalOwnerOptions.enforceFromReadOnlyHistory`). */
  enforceFromReadOnlyHistory?: boolean;
  /** `openLocalOwner({ inspect: true })`: a read-only handle (see `LocalOwnerOptions.inspect`). */
  inspect?: boolean;
  witness?: WitnessPolicy | false;
  /** `createLocalOwner` only: commit to a next key in the first write (default true for format 1). */
  nextKey: boolean;
  nextSigner?: Signer;
  ownerKeyReference?: OwnerKeyReference;
  nextKeyReference?: OwnerKeyReference;
  /** `createLocalOwner`, format 2 (A-91): the genesis owner keys beside the handle's own, and epoch 0's policy. */
  coOwnerKeys?: readonly OwnerKey[];
  ownerPolicy?: OwnerPolicy;
  /** ROADMAP 1.1(b): the handle-level co-signature collector (see `LocalOwnerOptions.authorize`). */
  authorize?: ControlAuthorizer;
}>;

const isSigner = (value: unknown): value is Signer =>
  value !== null && typeof value === "object" && typeof (value as Signer).keyId === "string" && typeof (value as Signer).credential === "string" &&
  typeof (value as Signer).scheme === "string" && typeof (value as Signer).signHash === "function";

// ---------------------------------------------------------------- A-32.3 key roles (writer rules of the owner API, INVALID_INPUT)

/** C-35: "equal" credentials are the same scheme and the same lowercase credential string. */
export const credentialRoleKey = (scheme: string, credential: string): string => `${scheme}\u0000${credential.toLowerCase()}`;
/** Every credential the history declares, with the role it serves (owner key of an epoch, a session, a counterparty key). */
export function credentialRolesOf(state: ReplayState): Map<string, string> {
  const roles = new Map<string, string>();
  state.ownerKeyEpochs.forEach((epoch, index) => { for (const key of epoch.keys) roles.set(credentialRoleKey(key.scheme, key.credential), `owner key ${key.keyId} (epoch ${index})`); });
  for (const session of state.runtimeSessions.values()) roles.set(credentialRoleKey(session.credentialScheme, session.credentialAddressKey), `the credential of session ${session.id}`);
  for (const record of state.counterparties.values()) {
    for (const key of (record.keys as readonly Readonly<{ keyId: string; scheme: string; credential: string }>[] | undefined) ?? []) roles.set(credentialRoleKey(key.scheme, key.credential), `key ${key.keyId} of counterparty ${String(record.counterpartyId)}`);
  }
  return roles;
}
/**
 * A-32.3 for `registerCounterparty`: no key equal to an owner key, a session credential or another counterparty's key;
 * re-registering a RETIRED counterparty may not bind a keyId it used before to another credential, nor a credential it
 * retired under another keyId, unless `allowKeyRebind`.
 */
function assertCounterpartyKeys(state: ReplayState, data: { counterpartyId: string; keys: readonly Readonly<{ keyId: string; scheme: string; credential: string }>[] }, allowKeyRebind: boolean): void {
  const own = state.counterparties.get(data.counterpartyId);
  const ownKeys = new Set((((own?.keys as readonly Readonly<{ scheme: string; credential: string }>[] | undefined) ?? [])).map((k) => credentialRoleKey(k.scheme, k.credential)));
  const roles = credentialRolesOf(state);
  for (const key of data.keys) {
    const role = roles.get(credentialRoleKey(key.scheme, key.credential));
    if (role !== undefined && !ownKeys.has(credentialRoleKey(key.scheme, key.credential))) throw new IronTrellisError("INVALID_INPUT", false, `registerCounterparty: key ${key.keyId} is already in use as ${role} (A-32.3)`, { reason: "CREDENTIAL_REUSE", role });
  }
  if (own === undefined || allowKeyRebind) return;
  const bound = new Map<string, string>(), byCredential = new Map<string, string>();
  for (const event of state.events) {
    if (event.type !== "COUNTERPARTY_REGISTERED" || event.data.counterpartyId !== data.counterpartyId) continue;
    for (const k of event.data.keys as readonly Readonly<{ keyId: string; scheme: string; credential: string }>[]) { bound.set(k.keyId, credentialRoleKey(k.scheme, k.credential)); byCredential.set(credentialRoleKey(k.scheme, k.credential), k.keyId); }
  }
  for (const key of data.keys) {
    const credential = credentialRoleKey(key.scheme, key.credential);
    const before = bound.get(key.keyId), keyIdBefore = byCredential.get(credential);
    if ((before !== undefined && before !== credential) || (keyIdBefore !== undefined && keyIdBefore !== key.keyId)) {
      throw new IronTrellisError("INVALID_INPUT", false, `registerCounterparty: key ${key.keyId} rebinds a key id or credential this counterparty used before; pass allowKeyRebind: true to do so deliberately (A-32.3)`, { reason: "KEY_REBIND" });
    }
  }
}

/** Validate host configuration. Callbacks (clock, ids, signer) are pinned once and never captured as data. */
export function configuration(input: LocalOwnerOptions): Config {
  const captured = configurationSeed(input, false);
  requireCondition(captured.domain !== undefined);
  return Object.freeze({ ...captured, domain: captured.domain });
}
type OwnerConfigurationSeed = Omit<Config, "domain"> & Readonly<{ domain: AuthorizationDomain | undefined }>;
/** The history-bound adapter may defer only domain; every other setting is checked before opening. */
function configurationSeed(input: Omit<LocalOwnerOptions, "domain"> & Readonly<{ domain?: AuthorizationDomain }>, historyDomain: boolean): OwnerConfigurationSeed {
  requireCondition(input !== null && typeof input === "object");
  const clock = input.now, ids = input.ids, signer = input.signer;
  if (typeof clock !== "function") throw new IronTrellisError("INVALID_INPUT", false, "now must be a function that returns the time in milliseconds, for example Date.now");
  requireCondition((ids === undefined || typeof ids === "function") && (signer === undefined || isSigner(signer)));
  requireCondition((input.nextSigner === undefined || isSigner(input.nextSigner)) && (input.nextKey === undefined || typeof input.nextKey === "boolean"));
  requireCondition(input.authorize === undefined || typeof input.authorize === "function");
  const ownerKeyReference = input.ownerKeyReference === undefined ? undefined : capturedReference(input.ownerKeyReference, OWNER_KEY_REF_VERSION, "ownerKeyReference");
  const nextKeyReference = input.nextKeyReference === undefined ? undefined : capturedReference(input.nextKeyReference, OWNER_NEXT_KEY_REF_VERSION, "nextKeyReference");
  const publicOnly = input.nextPublicKey === undefined ? undefined : (() => {
    try { return publicKeySigner(parsePublicKey(input.nextPublicKey), "owner:next"); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, `nextPublicKey: ${error instanceof Error ? error.message : String(error)}`); }
  })();
  if (ownerKeyReference !== undefined && signer !== undefined) throw new IronTrellisError("INVALID_INPUT", false, "pass the owner key once: signer or ownerKeyReference");
  if ([input.nextSigner, nextKeyReference, publicOnly].filter((v) => v !== undefined).length > 1) throw new IronTrellisError("INVALID_INPUT", false, "pass the next key once: nextSigner, nextKeyReference or nextPublicKey");
  const nextSigner = input.nextSigner ?? publicOnly;
  requireCondition(!(input.nextKey === false && (nextSigner !== undefined || nextKeyReference !== undefined)));
  // The witness policy carries a transport callback; it is checked here and kept as given (host configuration).
  const witness = input.witness;
  if (witness !== undefined && witness !== false) {
    try { normalizeWitnessPolicy(witness); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error), error instanceof EngineError ? error.detail : undefined); }
  }
  // Optional host settings given as `undefined` count as absent (host configuration is trusted; `{ ...config, maxEvents: undefined }` is a common idiom).
  const flags = ["acceptRollback", "allowUnpinned", "reuseExistingKey", "witnessRecovery", "enforceFromReadOnlyHistory", "inspect"] as const;
  const settings = ["format", "maxEvents", "signatureScheme", "maxStateRecords", "checkpointPolicy", "projection", "sessionTimeHorizonMs", "versionSet", "writtenBy", "refusals", "refusalPolicy", "trust", "historyId"] as const;
  const given = (key: (typeof settings)[number] | (typeof flags)[number]): Record<string, unknown> => (input[key] === undefined ? {} : { [key]: input[key] });
  const data = record(
    { historyFile: input.historyFile, ...(historyDomain && input.domain === undefined ? {} : { domain: input.domain }), owner: input.owner, controller: input.controller, ...Object.assign({}, ...settings.map(given)), ...Object.assign({}, ...flags.map(given)) },
    historyDomain ? ["historyFile", "owner", "controller"] : ["historyFile", "domain", "owner", "controller"], [...settings, ...flags, ...(historyDomain ? ["domain"] : [])],
  );
  requireCondition(typeof data.historyFile === "string" && data.historyFile.length > 0 && !data.historyFile.includes("\0"));
  requireCondition(data.format === undefined || data.format === LEGACY_FORMAT || data.format === TRELLIS_FORMAT || data.format === TRELLIS2_FORMAT);
  // A-185.3 / A-194: the public API writes format 2 only; the legacy and format-1 writers are test tooling (internal-format1).
  if (data.format !== undefined && data.format !== TRELLIS2_FORMAT && !hasFormat1TestTooling(input)) {
    throw new IronTrellisError("INVALID_INPUT", false, `format ${String(data.format)}: the public API writes format 2 (irontrellis-event/2) only (SPEC §16.1); legacy and format-1 files open read only`);
  }
  requireCondition(data.maxEvents === undefined || data.maxEvents === null || (time(data.maxEvents) > 0));
  requireCondition(data.maxStateRecords === undefined || data.maxStateRecords === null || (time(data.maxStateRecords) > 0));
  if (data.checkpointPolicy !== undefined) {
    const policy = record(data.checkpointPolicy, ["everyEvents"]);
    requireCondition(policy.everyEvents === null || time(policy.everyEvents) >= 1);
  }
  requireCondition(data.projection === undefined || data.projection === null || data.projection === PROJECTION_VERSION);
  requireCondition(data.sessionTimeHorizonMs === undefined || data.sessionTimeHorizonMs === null || time(data.sessionTimeHorizonMs) >= 1);
  requireCondition(data.refusals === undefined || data.refusals === "record" || data.refusals === "off");
  requireCondition(data.versionSet === undefined || (FORMAT2_VERSION_SET_NAMES as readonly unknown[]).includes(data.versionSet));
  const writtenBy = data.writtenBy === undefined ? IRONTRELLIS_WRITTEN_BY : captureWrittenBy(data.writtenBy);
  if (data.writtenBy !== undefined && ((data.versionSet ?? DEFAULT_FORMAT2_VERSION_SET) === "2.0" || (data.format !== undefined && data.format !== TRELLIS2_FORMAT))) {
    throw new IronTrellisError("INVALID_INPUT", false, "writtenBy goes with version set 2.1 or later; version set 2.0 has no writtenBy (SPEC §5.1.1)");
  }
  const refusalPolicy = data.refusalPolicy === undefined ? undefined : (() => {
    const p = record(data.refusalPolicy, [], ["coalesceMs", "maxPerMinute", "recordBudgetMs"]);
    const coalesceMs = p.coalesceMs === undefined ? 60_000 : time(p.coalesceMs), maxPerMinute = p.maxPerMinute === undefined ? 6 : time(p.maxPerMinute), recordBudgetMs = p.recordBudgetMs === undefined ? 250 : time(p.recordBudgetMs);
    requireCondition(maxPerMinute >= 1);
    return Object.freeze({ coalesceMs, maxPerMinute, recordBudgetMs });
  })();
  requireCondition(data.trust === undefined || data.trust === "FULL_REPLAY" || data.trust === "CHECKPOINT_RESUME");
  requireCondition(data.historyId === undefined || isContentHash(data.historyId));
  requireCondition(data.signatureScheme === undefined || data.signatureScheme === "ed25519" || data.signatureScheme === "eip191-personal-sign-keccak256");
  for (const flag of flags) requireCondition(data[flag] === undefined || typeof data[flag] === "boolean");
  const readClock = (): number => {
    let value: unknown;
    try { value = clock(); } catch { throw new IronTrellisError("CLOCK_INVALID"); }
    try { return time(value); } catch { throw new IronTrellisError("CLOCK_INVALID"); }
  };
  return Object.freeze({
    historyFile: data.historyFile, domain: historyDomain && data.domain === undefined ? undefined : captureDomain(data.domain), owner: identifier(data.owner), controller: identifier(data.controller),
    now: readClock, ids: ids ?? randomUUID, format: (data.format as HistoryFormat | undefined) ?? TRELLIS2_FORMAT, formatGiven: data.format !== undefined,
    signer, ...(signer === undefined ? {} : { signerSource: "option" as const }), ...(input.authorize === undefined ? {} : { authorize: input.authorize }),
    maxEvents: data.maxEvents as number | null | undefined, signatureScheme: (data.signatureScheme as SignatureScheme | undefined) ?? "ed25519",
    maxStateRecords: data.maxStateRecords as number | null | undefined,
    checkpointPolicy: data.checkpointPolicy === undefined ? undefined : Object.freeze({ everyEvents: (data.checkpointPolicy as { everyEvents: number | null }).everyEvents }),
    projection: data.projection as "irontrellis-projection/2" | null | undefined, refusals: (data.refusals as "record" | "off" | undefined) ?? "record",
    sessionTimeHorizonMs: data.sessionTimeHorizonMs as number | null | undefined,
    versionSet: (data.versionSet as Format2VersionSet | undefined) ?? DEFAULT_FORMAT2_VERSION_SET, writtenBy,
    ...(refusalPolicy === undefined ? {} : { refusalPolicy }),
    trust: (data.trust as "FULL_REPLAY" | "CHECKPOINT_RESUME" | undefined) ?? "CHECKPOINT_RESUME", historyId: data.historyId as ContentHash | undefined,
    acceptRollback: data.acceptRollback === true, allowUnpinned: data.allowUnpinned === true, reuseExistingKey: data.reuseExistingKey === true,
    ...(data.witnessRecovery === true ? { witnessRecovery: true } : {}), ...(witness === undefined ? {} : { witness }),
    ...(data.enforceFromReadOnlyHistory === true ? { enforceFromReadOnlyHistory: true } : {}),
    ...(data.inspect === true ? { inspect: true } : {}),
    nextKey: input.nextKey !== false, ...(nextSigner === undefined ? {} : { nextSigner }),
    ...(ownerKeyReference === undefined ? {} : { ownerKeyReference }), ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
    ...(input.coOwnerKeys === undefined ? {} : { coOwnerKeys: capturedOwnerKeys(input.coOwnerKeys) }),
    ...(input.ownerPolicy === undefined ? {} : { ownerPolicy: capturedOwnerPolicy(input.ownerPolicy, "ownerPolicy") }),
  });
}
/** Caller owner keys (A-91 `coOwnerKeys`): 1..63 plain `{keyId, scheme, credential}`; the genesis schema judges them. */
function capturedOwnerKeys(value: unknown): readonly OwnerKey[] {
  requireCondition(Array.isArray(value) && value.length >= 1 && value.length <= 63);
  return Object.freeze((value as readonly unknown[]).map((key) => {
    const r = record(key, ["keyId", "scheme", "credential"]);
    requireCondition(r.scheme === "ed25519" || r.scheme === "eip191-personal-sign-keccak256");
    requireCondition(typeof r.credential === "string");
    return Object.freeze({ keyId: identifier(r.keyId), scheme: r.scheme as SignatureScheme, credential: r.credential as string });
  }));
}
/** A caller's owner approval policy, captured as plain data (no behaviour); its shape and validity are the engine's (A-91). */
function capturedOwnerPolicy(value: unknown, name: string): OwnerPolicy {
  const captured = captureData(value, 256 * 1024, 4096, 8);
  if (captured === null || typeof captured !== "object" || Array.isArray(captured)) throw new IronTrellisError("INVALID_INPUT", false, `${name}: must be an owner approval policy record`);
  return captured as unknown as OwnerPolicy;
}
/** A caller's key reference, checked and filed under `version` (an owner reference given as a next key is re-labelled, and back). */
export function capturedReference(value: unknown, version: KeyReferenceVersion, name: string): OwnerKeyReference {
  let parsed: OwnerKeyReference;
  try { parsed = parseKeyReference(JSON.parse(JSON.stringify(value)), name); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error), error instanceof EngineError ? error.detail : undefined); }
  return withReferenceVersion(parsed, version);
}
const captureDomain = (value: unknown): AuthorizationDomain => {
  const protocol = (value as { protocol?: unknown } | null)?.protocol;
  if (protocol === "irontrellis") {
    const d = record(value, ["protocol", "version", "deploymentId"]);
    requireCondition(d.version === "1" || d.version === "2");
    return Object.freeze({ protocol: "irontrellis", version: d.version, deploymentId: identifier(d.deploymentId) }) as TrellisDomain;
  }
  const d = record(value, ["protocol", "version", "deploymentId", "chainId", "verifyingContract"]);
  requireCondition(d.protocol === "continuity" && d.version === "0.2");
  return Object.freeze({
    protocol: "continuity", version: "0.2", deploymentId: identifier(d.deploymentId), chainId: identifier(d.chainId), verifyingContract: identifier(d.verifyingContract),
  }) as LegacyDomain;
};

// ---------------------------------------------------------------- store plumbing (shared with the runtime ports)

const PASS_THROUGH: ReadonlySet<string> = new Set<IronTrellisErrorCode>([
  "ROLLBACK_DETECTED", "INVALID_HISTORY", "HISTORY_EXISTS", "READ_UNAVAILABLE", "KEY_UNAVAILABLE", "CAPACITY_CONTROL_ONLY", "CAPACITY_EVENT_LIMIT", "CONTROL_AUTHORIZATION_INVALID",
  "HISTORY_FILE_LIMIT", "KEY_EXISTS", "ANCHOR_LOG_UNREADABLE", "WITNESS_UNREADABLE", "WITNESS_UNAVAILABLE", "WITNESS_SPLIT_VIEW", "SIGNER_FAILED", "WITNESS_STATE_CONFLICT",
  // Format 2 (SPEC §18): the store's fence and the replay codes the API reports as such; every other rejected transition is TRANSITION_REJECTED (with the replay code in `detail`).
  "FORMAT_READ_ONLY", "CAPACITY_EXCEEDED", "CAPACITY_RESERVED", "EFFECT_LIMIT", "COUNTERPARTY_SIGNATURE_INVALID", "REFUSAL_NOT_REPRODUCED", "INVALID_INPUT", "SESSION_FENCED", "CLOCK_AHEAD_OF_READER",
  "MIGRATION_MARKER_INVALID", "HISTORY_IDENTITY_MISMATCH", "ATTESTED_STATE_ROOT_MISMATCH", "ATTESTED_HEAD_COMMITMENT_MISMATCH", "OBSERVATION_DUPLICATE",
  "CHALLENGE_PROFILE_READ_ONLY",
]);
/**
 * Witness-client failures the owner API reports as WITNESS_UNAVAILABLE (the witness code is kept in `detail.cause`),
 * except a refused registration, which is WITNESS_REJECTED.
 */
const WITNESS_FAILURES: ReadonlySet<string> = new Set(["WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE"]);
/** Codes a witness step can raise; after a commit, any of them that is not a pending delivery (benignWitnessDelivery) is a finding. */
const WITNESS_FINDING_CODES: ReadonlySet<string> = new Set(["WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "ROLLBACK_DETECTED"]);
/** Translate engine/store failures into the owner API's stable codes. `fallback` is the code for an unrecognised failure. */
/** f22 MR-190: the closed code and reason of a failure (never its message), for a wrapper's detail. */
function causeOfFailure(error: unknown): Readonly<{ causeCode?: string; causeReason?: string }> {
  const code = (error as { code?: unknown } | null)?.code, detail = (error as { detail?: unknown } | null)?.detail;
  const reason = detail !== null && typeof detail === "object" ? (detail as { reason?: unknown }).reason : undefined;
  const token = (v: unknown): v is string => typeof v === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(v);
  return Object.freeze({ ...(token(code) ? { causeCode: code } : {}), ...(token(reason) ? { causeReason: reason } : {}) });
}
/** Keeps `primary` as the error and attaches a cleanup or reconciliation failure to it (Astra 20261213T000307Z, item 2). */
function attachCleanupFailure(primary: unknown, cleanup: unknown): void {
  if (primary === null || typeof primary !== "object" || Object.isFrozen(primary)) return;
  const code = (cleanup as { code?: unknown } | null)?.code;
  // Astra 20261213T041451Z section C: the cleanup's closed reason (UNDO_DECLINED, ...) and its observed side-file outcome too.
  const cleanupDetail = (cleanup as { detail?: unknown } | null)?.detail;
  const reason = cleanupDetail !== null && typeof cleanupDetail === "object" ? (cleanupDetail as { reason?: unknown }).reason : undefined;
  // The observed outcome: the update's own (witnessUpdateOutcomeOf), else what the cleanup's detail says (a refusal inside the change).
  const said = cleanupDetail !== null && typeof cleanupDetail === "object" ? cleanupDetail as Record<string, unknown> : {};
  const side = witnessUpdateOutcomeOf(cleanup) ?? (typeof said.publication === "string"
    ? Object.freeze({ ...(typeof said.phase === "string" ? { phase: said.phase } : {}), publication: said.publication, ...(typeof said.durability === "string" ? { durability: said.durability } : {}), ...(typeof said.released === "boolean" ? { released: said.released } : {}) })
    : undefined);
  const view = Object.freeze({ code: typeof code === "string" ? code : "UNKNOWN", ...(typeof reason === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(reason) ? { reason } : {}),
    ...(side === undefined ? {} : { sideFile: side }), message: cleanup instanceof Error ? cleanup.message : String(cleanup) });
  try { Object.defineProperty(primary, "cleanupFailure", { value: view, enumerable: false, configurable: true }); } catch { /* the primary error stands as it is */ }
  // And in the detail the renderers read (`detail.cleanup`), the primary's own detail kept; never INVALID_HISTORY's closed
  // detail (MR-346), never a detail that is not a plain record.
  // The detail itself is never replaced (MR-346: no error that could be INVALID_HISTORY gets a new detail): the cleanup is added to
  // the primary's own plain, unfrozen detail record. A frozen or absent detail keeps only the hidden property above.
  if (primary instanceof IronTrellisError && primary.code !== "INVALID_HISTORY") {
    const detail = primary.detail;
    if (detail !== null && typeof detail === "object" && !Array.isArray(detail) && !Object.isFrozen(detail)) {
      try { Object.assign(detail as Record<string, unknown>, { cleanup: view }); } catch { /* the primary error stands as it is */ }
    }
  }
}
/** A passed-through code with the side-file outcome in its detail; never INVALID_HISTORY (its detail is closed, MR-346). */
const passThroughWithSide = (code: Exclude<IronTrellisErrorCode, "INVALID_HISTORY">, message: string, detail: Readonly<Record<string, unknown>>): IronTrellisError =>
  new IronTrellisError(code, false, message, detail);
export function translate(error: unknown, fallback: "WRITE_UNCONFIRMED" | "READ_UNAVAILABLE" | "TRANSITION_REJECTED"): never {
  if (error instanceof IronTrellisError) throw error;
  // Astra 20261213T043836Z decision 2: a recovered rotation's old-key statement that could not be queued is a finding of that
  // committed rotation (its event and position), reported by the call that recovered it.
  const recovered = recoveredRotationOf(error);
  if (recovered !== undefined) throw committedWithFinding(recovered, "queueing the recovered rotation's old-key statement in the witness side file", error);
  // A side-file update's observed outcome (phase, publication, durability, release) is kept through every translation, in
  // `detail.sideFile`, and decides mayHaveCommitted when the update provably changed nothing (Astra 20261213T013806Z section 3).
  const side = witnessUpdateOutcomeOf(error);
  // INVALID_HISTORY keeps its own closed detail (MR-346): it is never re-made here.
  if (side !== undefined && !(error instanceof EngineError && error.code === "INVALID_HISTORY")) {
    const code = error instanceof EngineError ? error.code : undefined;
    const base = error instanceof EngineError && error.detail !== null && typeof error.detail === "object" ? error.detail as Record<string, unknown> : {};
    const detail = { ...base, ...(code === undefined ? { cause: (error as { code?: unknown } | null)?.code ?? "UNKNOWN" } : {}), sideFile: side };
    const message = error instanceof Error ? error.message : String(error);
    const may = side.publication !== "unchanged";
    let out: IronTrellisError;
    if (code === "STORE_BUSY") out = new IronTrellisError("HISTORY_CONFLICT", false, message, detail);
    else if (code !== undefined && code !== "INVALID_HISTORY" && PASS_THROUGH.has(code)) out = passThroughWithSide(code as Exclude<IronTrellisErrorCode, "INVALID_HISTORY">, message, detail);
    else if (code !== undefined && WITNESS_FAILURES.has(code)) out = new IronTrellisError("WITNESS_UNAVAILABLE", false, message, { ...detail, cause: code });
    else if (code === "WRITE_UNCONFIRMED" || (code === undefined && fallback === "WRITE_UNCONFIRMED")) out = may ? new IronTrellisError("WRITE_UNCONFIRMED", true, message, detail) : new IronTrellisError("TRANSITION_REJECTED", false, message, detail);
    else out = new IronTrellisError(fallback === "WRITE_UNCONFIRMED" ? "TRANSITION_REJECTED" : fallback, false, message, detail);
    throw withWitnessUpdateOutcome(out, side);
  }
  if (error instanceof EngineError) {
    // STORE_BUSY keeps its message and detail (the lock path and its holder).
    if (error.code === "STORE_BUSY") throw new IronTrellisError("HISTORY_CONFLICT", false, error.message, error.detail);
    if (error.code === "STORE_CONFLICT") throw new IronTrellisError("HISTORY_CONFLICT");
    if (error.code === "WRITE_UNCONFIRMED") throw new IronTrellisError("WRITE_UNCONFIRMED", true, error.message, error.detail);
    if (PASS_THROUGH.has(error.code)) throw new IronTrellisError(error.code as IronTrellisErrorCode, false, error.message, error.detail);
    // A witness that refused to register the history: its own state (sticky until the policy changes), not unavailability.
    // CHECKPOINT-OUTCOME-01 (Astra-Sec 071512Z): likewise a refused head statement, sticky until the witness takes a later head.
    const rejectedReason = (error.detail as { reason?: unknown } | undefined)?.reason;
    if (error.code === "WITNESS_REJECTED" && (rejectedReason === "REGISTRATION_REFUSED" || rejectedReason === "HEAD_REFUSED")) {
      throw new IronTrellisError("WITNESS_REJECTED", false, error.message, error.detail);
    }
    if (WITNESS_FAILURES.has(error.code)) throw new IronTrellisError("WITNESS_UNAVAILABLE", false, error.message, { ...(error.detail as object | undefined), cause: error.code });
    if (fallback === "WRITE_UNCONFIRMED") throw new IronTrellisError("TRANSITION_REJECTED", false, error.message, error.detail);
    throw new IronTrellisError(fallback, false, error.message, error.detail);
  }
  throw new IronTrellisError(fallback, fallback === "WRITE_UNCONFIRMED");
}

/**
 * The store options for the format the owner was configured with: format 2 → read-only older formats; a named legacy or
 * format-1 format (only accepted from options carrying the test mark) → the earlier writer, with the mark the store requires.
 */
function format1StoreOptions(config: Config): { readOnlyFormats: boolean } {
  return config.formatGiven && config.format !== TRELLIS2_FORMAT ? withFormat1TestTooling({ readOnlyFormats: false }) : { readOnlyFormats: true };
}
export function openStore(config: Config, seedExecutionDigest = false, lockTimeoutMs?: number): HistoryStore {
  let store: HistoryStore;
  try {
    store = openHistoryStore(config.historyFile, {
      [EXECUTION_PREFIX_DIGEST]: seedExecutionDigest,
      ...(lockTimeoutMs === undefined ? {} : { lockTimeoutMs }),
      acceptRollback: config.acceptRollback, allowUnpinned: config.allowUnpinned, ...(config.signer === undefined ? {} : { signer: config.signer }),
      // `inspect` (a read-only handle, e.g. owner recover --dry-run): the open validates exactly as a writing open does (the
      // pin, the anchor log, the witness policy from every source, the witness evidence; the Coordinator's ruling on the third
      // parity round), and only the writes are left out: every write refused, no re-pin, no settlement, no witness contacted.
      ...(config.inspect === true ? { inspect: true, validateLikeWriter: true } : {}),
      ...(config.witness === undefined ? {} : { witness: config.witness }),
      // SPEC §16.1: a legacy or format-1 file is read only, unless the caller named that format (the earlier writer; `LocalOwnerOptions.format`).
      // TEST-SEAMS-01: that caller's options carried the format-1 test mark (checked when they were read); the store needs it too.
      ...format1StoreOptions(config),
      // SPEC §7.5: the local API resumes from the snapshot by default (`trust`); A-19.4: the expected identity, when configured.
      trust: config.trust, ...(config.historyId === undefined ? {} : { historyId: config.historyId }),
    });
  } catch (error) {
    translate(error, "READ_UNAVAILABLE");
  }
  requireCondition(store.format !== undefined, "READ_UNAVAILABLE");
  return store;
}

/** The store's current state after the profile check: the selected domain, owner and policy must be the file's. */
export function currentState(store: HistoryStore, config: Config): ReplayState {
  let state: ReplayState;
  try { state = store.state(); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  captureOwnedHandleState(store,state);
  const genesis = state.genesis, principal = state.events[1];
  if (genesis.policyVersion !== POLICY_VERSIONS[state.format]) profileMismatch("POLICY_VERSION");
  if (canonicalEncode(genesis.domain) !== canonicalEncode(config.domain)) profileMismatch("DOMAIN");
  if (principal === undefined) profileMismatch("CREATION");
  if (principal?.type !== "PRINCIPAL_CREATED" || principal.data.principalId !== config.owner) profileMismatch("OWNER");
  return state;
}
/** PROFILE_MISMATCH's causes, one fixed sentence each (no value of the file or the configuration). `detail.mismatch` names the cause. */
const PROFILE_MISMATCHES = Object.freeze({
  POLICY_VERSION: "the history's policy version is not one this release writes to",
  DOMAIN: "the configured domain is not the one the history was created with",
  CREATION: "the history holds only the first record of its creation, so it names no owner yet: its creation was not finished, or the file was cut back to it",
  OWNER: "the configured owner is not the owner the history was created with",
  FORMAT: "the history is not in format 2, which a gateway needs",
  ADAPTER_EDITION: "the history was not created for a gateway: its adapter edition has no attempt duties",
});
export function profileMismatch(mismatch: keyof typeof PROFILE_MISMATCHES): never {
  throw new IronTrellisError("PROFILE_MISMATCH", false, PROFILE_MISMATCHES[mismatch], Object.freeze({ mismatch }));
}

export const newEvent = (config: Config, type: EventType, timestamp: number, data: Readonly<Record<string, unknown>>): CanonicalEvent =>
  Object.freeze({ id: newEventId(config), type, timestamp, data });
/** A fresh event id (`event:<ids()>`); A-54 writers draw it before signing so the challenge binds it. */
export const newEventId = (config: Config): string => `event:${config.ids()}`;

/**
 * A signer's failure as the owner API reports it: KEY_UNAVAILABLE (the signer does not hold the key: removed from the
 * ssh-agent, a public-key-only next key) and SIGNER_FAILED (unreachable, refused, timed out, a signature that does not
 * verify) keep their message and detail; anything else is a bare SIGNER_FAILED (a signer's own error text is not echoed).
 */
export function signerFailure(error: unknown): IronTrellisError {
  if (error instanceof IronTrellisError && (error.code === "KEY_UNAVAILABLE" || error.code === "SIGNER_FAILED")) return error;
  if (error instanceof EngineError && (error.code === "KEY_UNAVAILABLE" || error.code === "SIGNER_FAILED")) return new IronTrellisError(error.code, false, error.message, error.detail);
  return new IronTrellisError("SIGNER_FAILED");
}

/** The owner key for control signatures; the key file is loaded lazily so read-only openers never need it. */
function ownerSigner(config: Config): Signer {
  if (config.signer !== undefined) return config.signer;
  try { return loadOwnerKeyFile(ownerKeyPathFor(config.historyFile)); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
}
/**
 * Attach the owner's control authorization (format 1 control events only).
 * Local key material signs synchronously so a legacy or locally-keyed write
 * completes within the caller's synchronous turn (no lock is released across
 * an `await`); a KMS-style signer yields a promise.
 */
const signControl = (config: Config, state: ReplayState, event: CanonicalEvent, previousHead: HistoryHead | null, cosigned = false): CanonicalEvent | Promise<CanonicalEvent> => {
  if (!isTrellis(state.format) || !CONTROL_EVENT_TYPES.has(event.type)) return event;
  const signer = ownerSigner(config), algorithm = state.hashAlgorithm;
  // A-92.4: the writer's pre-check of one signature against the policy in force (`cosigned`: the caller collects more).
  if (!cosigned) assertSingleSigner(state, event.type, signer, event);
  const effect = controlEffect(event.data);
  const hash = controlAuthorizationHash({
    domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
    previousHead: previousHead === null ? null : { hash: previousHead.hash, position: previousHead.position },
    effectHash: controlEffectHash({ ...event, data: effect }, algorithm),
  }, algorithm);
  const attach = (signature: HexSignature): CanonicalEvent =>
    Object.freeze({ id: event.id, type: event.type, timestamp: event.timestamp, data: Object.freeze({ ...effect, controlAuthorization: Object.freeze({ keyId: signer.keyId, signature }) }) });
  const failed = (error: unknown): never => { throw signerFailure(error); };
  if (signer.signHashSync !== undefined) { try { return attach(signer.signHashSync(hash)); } catch (error) { return failed(error); } }
  // An external signer (an ssh-agent, Vault, a command: each request may be a person's approval or a hardware touch) is
  // asked only for a key in force: a key file swapped for another reference asks nobody.
  if (!ownerKeyInForce(state, state.head.position + 1, signer)) {
    throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
      // MR-493: a key not in force is one the history does not record: neither its key id nor a value from its reference is shown.
      `the owner key ${signer.custody?.path !== undefined ? `in ${signer.custody.path} ` : ""}(${signer.custody?.description ?? "a signer"}) is not an owner key in force for this history; its signer was not asked`);
  }
  return signer.signHash(hash, { purpose: "control-authorization", historyId: state.eventHistoryHashes[0]! }).then(attach, failed);
};

/**
 * A-92.4 / A-92.6 writer pre-check: refuses (CONTROL_AUTHORIZATION_INVALID with `{required, present}`) a control event of
 * `type` that one signature by `signer` cannot authorize under the policy in force for the next event: it needs two or
 * more owner signatures (`M_eff`, with power reduction by effect when `event` is given, A-106.2), or the key is AGENT (an
 * agent never signs alone). Nothing is signed or written. A history without a policy always passes.
 */
function assertSingleSigner(state: ReplayState, type: EventType, signer: Readonly<{ keyId: string; scheme: SignatureScheme; credential: string }>, event?: CanonicalEvent): void {
  if (!isFormat2(state.format)) return;
  const next = state.head.position + 1, policy = ownerPolicyAt(state, next);
  if (policy === undefined) return;
  const required = event === undefined ? effectiveThreshold(policy, type) : controlThreshold(policy, event, state);
  const agent = ownerKeyClass(policy, ownerKeysAt(state, next), signer) === "AGENT";
  if (required < 2 && !agent) return;
  const present = agent && type === "OWNER_KEYS_ROTATED" ? 0 : 1;
  // A-116.1 / A-127.3: say why a lowered byType count did not apply (the event does not reduce power in this state).
  const lowered = event !== undefined && required > effectiveThreshold(policy, type);
  const why = !lowered ? "" : type === "AGENT_TERMINATED"
    ? " (the agent is on the anchor path of a live prohibition, so terminating it is not a power reduction; fence it instead, A-127.2)"
    : " (in this state the event does not reduce power, so the lowered count does not apply, A-116.1)";
  throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
    `${type} needs ${required} owner signature(s) under the owner approval policy in force${why}${agent ? ` and ${signer.keyId} is an AGENT key, which never authorizes alone` : ""}; collect the co-signatures with prepareControlEvent and submitControlEvent`,
    { required, present });
}

/** How many times an owner write waits for this handle's witness sections before it gives up with the lock error. */
const WRITER_WAITS = 64;
/**
 * Runs a synchronous write under the store's writer lock. While this store's own witness session holds that lock (a
 * locked section signing a head statement with an asynchronous signer: ssh-agent, KMS, a command), the write waits for
 * the session's sections to finish and tries again, instead of failing with the lock this very process holds. Any other
 * failure, and a lock held by another process (the store already waited for it), is thrown as it is.
 */
async function whenWriterFree<T>(store: HistoryStore, write: () => T): Promise<T> {
  writeGuards.get(store)?.();
  // writer-wait.ts, with the owner's own rule unchanged: only this handle's witness sections, at most WRITER_WAITS settles,
  // no time bound (an asynchronous signer in a section may wait on a person), no named await. The value is returned as it
  // is, so a free lock adds no microtask (r14 finding 6).
  return ownerWriteWhenFree(store, write, WRITER_WAITS);
}

/**
 * A checkpoint this handle cannot sign to the policy, reported as `CHECKPOINT_SUPPRESSED {reason: NO_SIGNER}` and never written
 * short: A-92.3(b), the handle's keys cannot form a counting set of `M_eff(STATE_CHECKPOINT)` (KEY_UNAVAILABLE, or
 * CONTROL_AUTHORIZATION_INVALID before signing); A-119.3, the only counting set would violate rule T2 at the intended timestamp
 * (A-172.2's TRANSITION_REJECTED {reason: ATTESTATION_HORIZON}; TRANSITION_INVALID kept for a replay-coded refusal).
 */
function noSignerRefusal(error: unknown): boolean {
  const code = error instanceof IronTrellisError || error instanceof EngineError ? error.code : undefined;
  const detail = error instanceof IronTrellisError ? error.detail : undefined;
  const horizon = code === "TRANSITION_REJECTED" && detail !== null && typeof detail === "object" && (detail as { reason?: unknown }).reason === "ATTESTATION_HORIZON";
  return code === "KEY_UNAVAILABLE" || code === "CONTROL_AUTHORIZATION_INVALID" || code === "TRANSITION_INVALID" || horizon;
}
/**
 * CHECKPOINT-OUTCOME-01 (the Coordinator's ruling, 9 Nov 2026). After an append has COMMITTED, a failure in a later step
 * (the owner attestation, witness delivery, the automatic or key-change checkpoint) never reports the write as failed and
 * never undoes side files. Benign failures are on an allow-list and are reported on the result; everything else, unknown
 * failures included, is severe and raised as COMMITTED_WITH_FINDING once every post-append step has run or been attempted.
 * A benign failure of a checkpoint after a commit: its CHECKPOINT_SUPPRESSED reason, or `undefined` (severe).
 */
export function benignCheckpointReason(error: unknown): "NO_SIGNER" | "SIGNER_FAILED" | "STORE_FAILED" | "WITNESS_CHECK_PENDING" | undefined {
  if (noSignerRefusal(error)) return "NO_SIGNER";
  if (awaitingWitnessCheck(error)) return "WITNESS_CHECK_PENDING";
  const code = error instanceof IronTrellisError || error instanceof EngineError ? error.code : undefined;
  if (code === "SIGNER_FAILED") return "SIGNER_FAILED";
  // STORE_BUSY reaches the owner API as HISTORY_CONFLICT (translate): the checkpoint was not written, the write stands.
  // WRITE_UNCONFIRMED: the CHECKPOINT's own outcome is unknown (its message says so), never the committed write's.
  if (code === "STORE_BUSY" || code === "HISTORY_CONFLICT" || code === "WRITE_UNCONFIRMED" || code === "CAPACITY_RESERVED" || code === "CAPACITY_EXCEEDED" || code === "HISTORY_FILE_LIMIT") return "STORE_FAILED";
  return undefined;
}
/**
 * What an `authorize` callback threw, when it only says that a co-signer's signature did not come: its deadline passed
 * (COSIGN_TIMEOUT, the CLI's code or the owner API's reason), or it was refused (a plain error without a code, as a
 * failing authorizer is a failing signer). Any other code (an invalid entry, a rollback, a changed history) is `undefined`.
 */
function missingCosignature(error: unknown): "NO_SIGNER" | "SIGNER_FAILED" | undefined {
  const { code, detail } = (error ?? {}) as { code?: unknown; detail?: { reason?: unknown } };
  if (code === "COSIGN_TIMEOUT" || (error instanceof IronTrellisError && detail?.reason === "COSIGN_TIMEOUT")) return "NO_SIGNER";
  return error instanceof Error && code === undefined ? "SIGNER_FAILED" : undefined;
}
/** The message of a benign checkpoint failure; a WRITE_UNCONFIRMED one says that the checkpoint's own outcome is unknown. */
export function checkpointSuppressionMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  const code = error instanceof IronTrellisError || error instanceof EngineError ? error.code : undefined;
  return code === "WRITE_UNCONFIRMED" ? `the checkpoint's own outcome is unknown (the committed write is not affected): ${message}` : message;
}
/** A-172.2: rule T2 refused by the writer: TRANSITION_REJECTED {reason: ATTESTATION_HORIZON, horizon}, never TRANSITION_INVALID. */
function horizonRefusal(time: Readonly<{ reason: string; horizon: U53 }>): IronTrellisError {
  return new IronTrellisError("TRANSITION_REJECTED", false, time.reason, { reason: "ATTESTATION_HORIZON", horizon: time.horizon });
}
/**
 * A prospective control event the replay rules refuse: CONTROL_AUTHORIZATION_INVALID as such, anything else TRANSITION_REJECTED;
 * a rule-T2 refusal carries `{reason: ATTESTATION_HORIZON, horizon}` (A-172.2).
 */
function prospectiveRefusal(state: ReplayState, event: CanonicalEvent, position: U53, failure: Readonly<{ code: string; reason: string }>): IronTrellisError {
  if (failure.code === "CONTROL_AUTHORIZATION_INVALID") return new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, failure.reason);
  const time = failure.code === "TRANSITION_INVALID" && isFormat2(state.format) ? singleSignerTimeFailure(state, event, position, controlRuleAt(state, event, position)) : undefined;
  return time === undefined ? new IronTrellisError("TRANSITION_REJECTED", false, failure.reason) : horizonRefusal(time);
}
/**
 * One owner-side append: capacity → clock → control signature (format 1) →
 * conditional append at `expectedHead`. The store validates the transition
 * incrementally; a rejected event never touches the file.
 */
/** Version set 2.4: every writer path refuses retention policy changes in this release. */
const retentionInactive = (): IronTrellisError => new IronTrellisError("TRANSITION_REJECTED", false,
  "The retention policy cannot be set in this release. Removing loose files after packing and pruning retained records are planned for a later release. Nothing was signed.", { reason: "RETENTION_INACTIVE" });

const hookWrite = Symbol("Core hook write");
const generatedWrites = new WeakSet<CanonicalEvent>();
// The store sees provenance only for the signed object during this write.
// Public prepare/submit, event imports and direct appends cannot opt in.
export const isGeneratedHookWrite = (event: CanonicalEvent): boolean => generatedWrites.has(event);

/** CLOCK_INVALID with both times, so that the refusal can name the date of the last event. */
const requireNotBeforeHead = (at: number, head: HistoryHead): void => requireCondition(at >= head.canonicalTime, "CLOCK_INVALID", { headTime: head.canonicalTime, now: at });
/** What a co-signed operation needs once another event took its place: a signature is never moved to a new head (A-92.4). */
const PREPARE_AGAIN = "Pause the agent and all writers to this history, check the current state, then prepare again and collect fresh signatures.";
/** Whether a control event takes power from an agent, so that its refusal must say that the stop is not recorded. */
const recordsStop = (state: ReplayState, { type, data }: CanonicalEvent): boolean => type === "AUTHORITY_REVOKED"
  ? state.authorities.get(data.authorityId as string)?.grant.kind === "PERMISSION"
  : type === "CONTROL_EPOCH_ADVANCED" || type === "AGENT_TERMINATED" || type === "AGENT_UNAPPOINTED";
export async function appendEvent(store: HistoryStore, config: Config, state: ReplayState, event: CanonicalEvent, expectedHead: HistoryHead, presigned = false,
  lockedPrecondition?: () => void, lockedAfterAppend?: (head: HistoryHead) => void, origin?: typeof hookWrite): Promise<WriteResult> {
  assertWritable(store);
  { const before = witnessBeforeWrite(store, [event.type]); if (before !== undefined) await before; }
  try { withOwnedStateRead(state,()=>assertCapacityTransition(state, [event])); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
  requireNotBeforeHead(event.timestamp, expectedHead);
  // A-109.1 writer pre-check: under an ATTESTED owner policy a session-signed or administrative event never passes an
  // attestation's expiry. A-172.2: the API refuses with TRANSITION_REJECTED {reason: ATTESTATION_EXPIRY, expiresAt}, never the
  // replay code TRANSITION_INVALID.
  // A-179.4: a ◇ or ▲ event that would fail rule T3 is not signed. The session-signed paths that reach this function run the same
  // checks before they ask for the session's signature (session-write-checks.ts; the full list of signer call sites and their
  // checks is in the step 5 records, DEVIATIONS r2.2), so this is the last line for an already-signed event. A path that
  // signs and appends without coming here, such as the durable coordinator's consumption and outcome records, checks itself.
  withOwnedStateRead(state,()=>assertSessionWriteTime(state, event, expectedHead.position + 1));
  // `presigned`: the event already carries every owner signature (submitControlEvent).
  const signing = presigned ? event : signControl(config, state, event, expectedHead);
  const signed = signing instanceof Promise ? await signing : signing;
  // A-119.4 writer pre-check: rule T2 for a control event this handle signed alone (A-172.2: TRANSITION_REJECTED
  // {reason: ATTESTATION_HORIZON, horizon}).
  if (!presigned && isFormat2(state.format) && CONTROL_EVENT_TYPES.has(signed.type)) {
    const position = expectedHead.position + 1, time = singleSignerTimeFailure(state, signed, position, controlRuleAt(state, signed, position));
    if (time !== undefined) throw horizonRefusal(time);
  }
  let result: WriteResult;
  let after: WriteResult["afterAppend"];
  if (origin === hookWrite) generatedWrites.add(signed);
  try {
    result = Object.freeze({ eventId: signed.id, head: await whenWriterFree(store, () => lockedPrecondition === undefined && lockedAfterAppend === undefined
      ? store.appendAtExpectedHead(signed, expectedHead)
      : store.withExclusiveWriter((writer) => {
          // Host-only preconditions must be checked in the same critical section as the conditional append.
          if (!sameHead(store.state().head, expectedHead)) throw new IronTrellisError("HISTORY_CONFLICT");
          let checked: unknown;
          try { checked = lockedPrecondition?.(); }
          catch (error) {
            if (error instanceof IronTrellisError) throw error;
            // The append has not begun: do not report a host refusal as a possibly committed write.
            const hostCode = error !== null && typeof error === "object" && typeof (error as { code?: unknown }).code === "string"
              && /^[A-Z][A-Z0-9_]{0,63}$/.test((error as { code: string }).code) ? (error as { code: string }).code : undefined;
            throw new IronTrellisError("TRANSITION_REJECTED", false, "The locked host precondition refused the operation; nothing was written.",
              { reason: "HOST_PRECONDITION_REFUSED", ...(hostCode === undefined ? {} : { hostCode }) });
          }
          if (checked !== undefined) {
            if (checked instanceof Promise) void checked.catch(() => {});
            throw new IronTrellisError("INVALID_INPUT", false, "The locked host precondition must be synchronous and return no value; nothing was written.");
          }
          const head = writer.appendAtExpectedHead(signed, expectedHead);
          // Design 02 §2.5: the host step after the append runs in the same critical section, with no await. The event is
          // committed whatever it does, so its failure is reported on the result, never thrown as a refusal.
          if (lockedAfterAppend !== undefined) {
            try {
              const returned: unknown = lockedAfterAppend(head);
              if (returned !== undefined) {
                if (returned instanceof Promise) void returned.catch(() => {});
                after = Object.freeze({ code: "AFTER_APPEND_FAILED" as const, message: "The locked host step after the append must be synchronous and return no value." });
              }
            } catch (error) {
              const hostCode = error !== null && typeof error === "object" && typeof (error as { code?: unknown }).code === "string"
                && /^[A-Z][A-Z0-9_]{0,63}$/.test((error as { code: string }).code) ? (error as { code: string }).code : undefined;
              after = Object.freeze({ code: "AFTER_APPEND_FAILED" as const, ...(hostCode === undefined ? {} : { hostCode }),
                message: error instanceof Error ? error.message.slice(0, 512) : "the host step failed" });
            }
          }
          return head;
        })) });
  } catch (error) {
    translate(error, "WRITE_UNCONFIRMED");
  } finally { if (origin === hookWrite) generatedWrites.delete(signed); }
  if (after !== undefined) result = Object.freeze({ ...result, afterAppend: after });
  // CHECKPOINT-OUTCOME-01: the event is committed from here; what the rest owes never reports it as failed.
  // An owner policy change goes to the witnesses now, in async mode too, as a key change does (afterRotation): until one holds
  // it, an older copy with keys the change disarms could reach that witness first.
  const now = signed.type === "OWNER_KEYS_ROTATED";
  return withOutcome(result, await settleAfterAppend(store, { eventId: result.eventId, position: result.head.position }, () => witnessAfterWrite(store, now)));
}

/**
 * The disposition a history-writing override records in the same append as its last event (version set 2.3,
 * SAME_APPEND): what the CLI recorded as the intent (its id and time, the notice, the comment, the operator).
 */
export type SameAppendDisposition = Readonly<{
  intentId: string; path: string; noticeId: string; noticeSha256: string; reason: string; intentAt: U53;
  operator: Readonly<{ osUser: string | null; uid: number | null; host: string | null }>;
}>;

/** The data of a SAME_APPEND OVERRIDE_DISPOSITION_RECORDED. */
export const sameAppendRecordData = (d: SameAppendDisposition, covered: readonly string[]): Readonly<Record<string, unknown>> => Object.freeze({
  intentId: d.intentId, path: d.path, noticeId: d.noticeId, noticeSha256: d.noticeSha256, reason: d.reason,
  operator: { ...d.operator, verification: "UNVERIFIED" }, recordedFrom: "SAME_APPEND", coveredEventIds: [...covered], outcome: "done", intentAt: d.intentAt,
});

/**
 * For a writer that signs its own control event under the writer lock (anchor): signs `unsigned` against `head`, then
 * OVERRIDE_DISPOSITION_RECORDED (id `recordId`, covering the event) against the head after it, and checks both on a
 * fork of `state` (the state at `head`). The caller appends `[event, record]` in ONE `appendAllAtExpectedHead`.
 * Refuses (nothing signed is returned) below version set 2.3, or when either event would be refused.
 */
/** A fork of `state` to try events on; a state that cannot be forked is replayed from its events instead. */
function forkOrReplay(state: ReplayState): MutableReplayState {
  const fork = forkReplayState(state);
  if (fork !== undefined) return fork;
  const trial = createReplayState(state.format);
  const replayed = replayFrom(trial, state.events);
  requireCondition(replayed.status === "ACCEPTED", "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(replayed.status === "ACCEPTED" ? {} : { code: replayed.code }) });
  return trial;
}

function witnessForRemoval<T extends { url: string; verifierKey: string }>(witnesses: readonly T[], name: string): T | undefined {
  let url: string | undefined;
  if (/^https?:/i.test(name)) {
    try { url = normalizeWitnessUrl(name); } catch { return undefined; }
  }
  return witnesses.find(witness => witness.verifierKey === name || witness.url === url);
}

/** An accepted loss is recorded by unbinding at least one witness from the signed history. */
export function requireBoundWitnessForLoss(state: ReplayState, names: readonly string[]): void {
  const bound = boundWitnessesOf(state);
  if (!names.some(name => witnessForRemoval(bound, name))) {
    throw new IronTrellisError("INVALID_INPUT", false,
      "Accepting witness loss requires at least one witness bound by this history. Select a bound witness by its verifier key or signed URL.",
      { reason: "NO_BOUND_WITNESS_SELECTED" });
  }
}

/**
 * What an earlier run of removeWitness with acceptRemoteLoss recorded for exactly these witnesses, none of them bound since: the
 * owner-signed unbinding of this history that names each of their verifier keys with the head it lost. `undefined` otherwise.
 */
function recordedLossOf(state: ReplayState, keys: readonly string[]): AcceptedLossRecord | undefined {
  if (boundWitnessesOf(state).some((b) => keys.includes(b.verifierKey))) return undefined;
  const unbindings = state.events.filter((event) => event.type === "WITNESSES_UNBOUND").map((event) => controlEffect(event.data) as { verifierKeys: readonly string[]; acceptedLoss?: AcceptedLossRecord });
  const last = unbindings.filter((u) => keys.some((key) => u.verifierKeys.includes(key))).at(-1)?.acceptedLoss;
  if (last === undefined || !keys.every((key) => last.heads.some((h) => h.verifierKey === key))) return undefined;
  return Object.freeze({ reason: last.reason, heads: Object.freeze(last.heads.filter((h) => keys.includes(h.verifierKey))) });
}

function policyAfterUnbinding(state: ReplayState, removed: readonly string[]): BoundPolicy {
  const remaining = boundWitnessesOf(state).filter(w => !removed.includes(w.verifierKey)).length;
  return bindingPolicyOf(boundPolicyOf(state), remaining);
}

/** Independently replay a secure witness binding (including any registration receipt) and its offline override. */
export function witnessAddSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string, coSignerKeyId?: string,
  consent?: NonNullable<AddWitnessOptions["disclosure"]>): readonly number[] {
  if (consent) {
    const { request, approvals } = consent;
    verifyWitnessDisclosure(state, witnessDisclosureInput(request), request, approvals);
    const event = effects[0], witnesses = event?.data.witnesses as readonly BindingWitness[] | undefined;
    const witness = witnesses?.[0], dest = request.destination;
    if (requesterKeyId !== request.requesterKeyId || event?.type !== "WITNESSES_BOUND" || !Array.isArray(witnesses) || witnesses.length !== 1 ||
        !witness || witness.allowInsecureHttp !== true || witness.url !== dest.url || witness.verifierKey !== dest.verifierKey ||
        witness.name !== dest.name || (!witness.registration && !request.dispositions.some(d => d.path === "witness add --allow-offline")) ||
        canonicalEncode(event.data.policy) !== canonicalEncode(request.policy) || effects.length !== 1 + request.dispositions.length)
      throw new IronTrellisError("INVALID_INPUT", false, "The witness binding differs from the approved disclosure.");
    for (const [i, intent] of request.dispositions.entries()) {
      const record = effects[i + 1]!;
      if (record.type !== "OVERRIDE_DISPOSITION_RECORDED" || record.timestamp !== event.timestamp ||
          record.data.recordedFrom !== "SAME_APPEND" || record.data.outcome !== "done" ||
          canonicalEncode(record.data.coveredEventIds) !== canonicalEncode([event.id]) ||
          Object.entries(intent).some(([name, value]) => record.data[name] !== value))
        throw new IronTrellisError("INVALID_INPUT", false, "The disposition differs from the approved witness intent.");
    }
    return directorySigningRounds(state, effects, requesterKeyId, requesterKeyId, coSignerKeyId, request);
  }
  const [event, record] = effects;
  const witnesses = event?.data.witnesses as readonly BindingWitness[] | undefined;
  if (effects.length !== 2 || event?.type !== "WITNESSES_BOUND" || !Array.isArray(witnesses) || witnesses.length !== 1 ||
      record?.type !== "OVERRIDE_DISPOSITION_RECORDED" || record.data.path !== "witness add --allow-offline" ||
      record.data.recordedFrom !== "SAME_APPEND" || record.data.outcome !== "done" || record.timestamp !== event.timestamp ||
      canonicalEncode(record.data.coveredEventIds) !== canonicalEncode([event.id]) ||
      !ownerKeysAt(state, state.head.position + 1).some(key => key.keyId === requesterKeyId))
    throw new IronTrellisError("INVALID_INPUT", false, "Expected one witness binding and its offline override.");
  const witness = witnesses[0]!;
  const destination = normalizeWitnessConfig({ url: witness.url, verifierKey: witness.verifierKey });
  if (witness.allowInsecureHttp || destination.url !== witness.url)
    throw new IronTrellisError("INVALID_INPUT", false, "The offline override requires a secure or loopback witness destination.");
  return directorySigningRounds(state, effects, requesterKeyId, requesterKeyId, coSignerKeyId);
}

/** Rebuild the unbinding from the independent history and the selected witnesses' verified HEAD receipts. */
export function witnessLossSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string,
  witnesses?: readonly LossWitness[], coSignerKeyId?: string): readonly number[] {
  const invalid = () => new IronTrellisError("INVALID_INPUT", false, "The witness loss evidence, signed binding or disposition differs from the proposed removal.");
  const [event, record] = effects;
  const loss = event?.data.acceptedLoss as AcceptedLossRecord | undefined;
  if (effects.length !== 2 || event?.type !== "WITNESSES_UNBOUND" || !loss ||
      record?.type !== "OVERRIDE_DISPOSITION_RECORDED" || record.data.path !== "witness remove --accept-loss" ||
      record.data.reason !== loss.reason || record.timestamp !== event.timestamp || record.data.recordedFrom !== "SAME_APPEND" ||
      record.data.outcome !== "done" || canonicalEncode(record.data.coveredEventIds) !== canonicalEncode([event.id]) ||
      !Array.isArray(witnesses) || !witnesses.length || witnesses.length > 16 ||
      !ownerKeysAt(state, state.head.position + 1).some(key => key.keyId === requesterKeyId)) throw invalid();
  const bound = boundWitnessesOf(state);
  const seen = new Set<string>();
  const heads = [];
  for (const w of witnesses as readonly LossWitness[]) {
    if (!w || Object.keys(w).length !== 3 || typeof w.url !== "string" || normalizeWitnessUrl(w.url) !== w.url ||
        typeof w.verifierKey !== "string" || seen.has(w.verifierKey) || w.receipt?.witness?.verifierKey !== w.verifierKey || !verifyWitnessReceipt(w.receipt, [w.verifierKey]).ok) throw invalid();
    seen.add(w.verifierKey);
    const entry = w.receipt.entry;
    if (entry.kind !== "HEAD" || entry.historyId !== state.eventHistoryHashes[0] ||
        canonicalEncode(entry.signedStatement.statement.domain) !== canonicalEncode(state.genesis.domain)) throw invalid();
    const head = entry.signedStatement.statement.head;
    if (state.eventHistoryHashes[head.position] === head.hash) throw invalid();
    const binding = bound.find(b => b.verifierKey === w.verifierKey);
    if (binding) {
      const registration = boundRegistrationOf(state, binding.verifierKey);
      if (binding.url !== w.url || (registration && registration.receipt.witness.origin !== w.receipt.witness.origin)) throw invalid();
      heads.push({ verifierKey: w.verifierKey, head });
    }
  }
  const keys = heads.map(h => h.verifierKey);
  if (!keys.length || canonicalEncode(keys) !== canonicalEncode(event.data.verifierKeys) ||
      canonicalEncode(heads) !== canonicalEncode(loss.heads) ||
      canonicalEncode(policyAfterUnbinding(state, keys)) !== canonicalEncode(event.data.policy)) throw invalid();
  return directorySigningRounds(state, effects, requesterKeyId, requesterKeyId, coSignerKeyId);
}

/** Preview the directory visits for a counterparty rebind. Only the ordinals leave the unsigned trial. */
export function counterpartyRebindSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string): readonly number[] {
  if (effects.length < 2 || effects.length > 3 ||
      effects.at(-1)?.type !== "OVERRIDE_DISPOSITION_RECORDED" || effects.at(-2)?.type !== "COUNTERPARTY_REGISTERED" ||
      (effects.length === 3 && effects[0]?.type !== "COUNTERPARTY_RETIRED"))
    throw new IronTrellisError("INVALID_INPUT", false, "Expected a counterparty rebind and its disposition.");
  const registration = effects.at(-2)!.data as unknown as { counterpartyId: string; keys: readonly Readonly<{ keyId: string; scheme: string; credential: string }>[] };
  assertCounterpartyKeys(state, registration, true);
  if (effects.at(-1)!.data.path === "counterparty rotate --allow-key-rebind") {
    const existing = state.counterparties.get(registration.counterpartyId);
    if (!existing || (existing.status === "ACTIVE") !== (effects.length === 3))
      throw new IronTrellisError("INVALID_INPUT", false, "The proposed retirement and registration do not match the current counterparty.");
  }
  return directorySigningRounds(state, effects, requesterKeyId);
}

/** Independently check a commitment-only rotation against the current epoch before forecasting directory visits. */
export function nextKeyCommitmentSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string): readonly number[] {
  const epoch = ownerKeyEpochAt(state, state.head.position + 1);
  const [rotation, ...records] = effects;
  if (!epoch || epoch.nextKeyDigests !== undefined || rotation?.type !== "OWNER_KEYS_ROTATED" ||
      !Array.isArray(rotation.data.nextKeyDigests) || rotation.data.nextKeyDigests.length !== 1 ||
      canonicalEncode(rotation.data.ownerKeys) !== canonicalEncode(epoch.keys) ||
      !epoch.keys.some(key => key.keyId === requesterKeyId))
    throw new IronTrellisError("INVALID_INPUT", false, "A next-key commitment must keep the current owners and add one first commitment.");
  checkRotationRecords(rotation, records, "owner commit-next-key", epoch.policy !== undefined);
  return directorySigningRounds(state, effects, requesterKeyId);
}

/** A rotation retains an ordered subset of the current owners and introduces one new key held by the requester. */
export function ownerRotationSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string, coSignerKeyId?: string): readonly number[] {
  const epoch = ownerKeyEpochAt(state, state.head.position + 1);
  const [rotation, ...records] = effects;
  if (!epoch || rotation?.type !== "OWNER_KEYS_ROTATED" || !Array.isArray(rotation.data.ownerKeys) || rotation.data.ownerKeys.length === 0 ||
      !epoch.keys.some(key => key.keyId === requesterKeyId))
    throw new IronTrellisError("INVALID_INPUT", false, "Expected an owner rotation requested by a current owner.");
  const keys = rotation.data.ownerKeys as readonly OwnerKey[];
  const incoming = keys.at(-1)!;
  const retained = epoch.keys.filter(key => keys.some(member => member.keyId === key.keyId));
  if (canonicalEncode(keys.slice(0, -1)) !== canonicalEncode(retained))
    throw new IronTrellisError("INVALID_INPUT", false, "The retained owners must match the original epoch in order.");
  if (epoch.keys.some(key => key.keyId === incoming.keyId || sameKeyMaterial(key, incoming)))
    throw new IronTrellisError("INVALID_INPUT", false, "The incoming owner must replace the current owner set.");
  const proofs = rotation.data.nextKeyAuthorizations;
  if (epoch.nextKeyDigests === undefined ? proofs !== undefined :
      !Array.isArray(proofs) || proofs.length !== 1 || proofs[0]?.keyId !== incoming.keyId)
    throw new IronTrellisError("INVALID_INPUT", false, "The revealed key proof must match the commitment at the original head.");
  checkRotationRecords(rotation, records, "owner rotate-key", !isDefaultOwnerPolicy(epoch.policy));
  return directorySigningRounds(state, effects, requesterKeyId, incoming.keyId, coSignerKeyId);
}

/** The locally completed recovery supplies the proved keys and any retained control signers. */
export function recoveryDispositionLocalKeys(rotation: CanonicalEvent, eligible: PreparedControlEvent["signers"], required: number): readonly string[] {
  const proofs = (rotation.data.nextKeyAuthorizations ?? []) as readonly { keyId: string }[];
  return selectRecoveryDispositionKeys(eligible, [...proofs, ...recoveryControlEntries(rotation)].map(key => key.keyId), required);
}

function selectRecoveryDispositionKeys(eligible: PreparedControlEvent["signers"], heldIds: readonly string[], required: number): readonly string[] {
  const held = new Set(heldIds);
  return eligible.filter(key => held.has(key.keyId) && key.counts && (required > 1 || key.class === "HUMAN"))
    .sort((a, b) => Number(b.class === "HUMAN") - Number(a.class === "HUMAN")).slice(0, required).map(key => key.keyId);
}

/** Return the control approvals in their recorded order, with the primary approval first. */
function recoveryControlEntries(event: CanonicalEvent): readonly ControlAuthorizationEntry[] {
  const primary = event.data.controlAuthorization as ControlAuthorizationEntry | undefined;
  return [...(primary ? [primary] : []), ...((event.data.additionalControlAuthorizations ?? []) as readonly ControlAuthorizationEntry[])];
}

/** A collector with no local signature has no owner identity in the approval count. */
export function recoveryRequester(rotation: CanonicalEvent): string {
  const proofs = rotation.data.nextKeyAuthorizations as readonly { keyId: string }[] | undefined;
  return proofs?.[0]?.keyId ?? recoveryControlEntries(rotation)[0]?.keyId ?? "(unsigned collector)";
}

/** Forecast a recovery from the original epoch. Only the complete signed rotation can authorize an append. */
export function recoveryDispositionSigningRounds(state: ReplayState, effects: readonly CanonicalEvent[],
  signedRecovery: CanonicalEvent | undefined, requesterKeyId: string, initialRecovery?: CanonicalEvent, coSignerKeyId?: string, remoteProofs?: readonly string[]): readonly number[] {
  const [rotation, ...records] = effects;
  const epoch = ownerKeyEpochAt(state, state.head.position + 1);
  const localRecovery = initialRecovery ?? signedRecovery;
  if (!acceptsOverrideDispositions(state) || !rotation || !localRecovery || localRecovery.type !== "OWNER_KEYS_ROTATED" ||
      canonicalEncode({ ...localRecovery, data: controlEffect(localRecovery.data) }) !== canonicalEncode(rotation) ||
      (!remoteProofs && !isRecoveryRotation(epoch, localRecovery)))
    throw new IronTrellisError("INVALID_INPUT", false, "The recovery approvals must match the rotation at the original head.");
  const proofs = (localRecovery.data.nextKeyAuthorizations ?? []) as readonly { keyId: string; signature: HexSignature }[];
  if (remoteProofs) {
    if (!initialRecovery || !validateEvent(initialRecovery, state.format, state.head.position + 1, { commentReasons: true }).ok ||
        initialRecovery.timestamp < state.head.canonicalTime)
      throw new IronTrellisError("INVALID_INPUT", false, "Expected a recovery proof request at the original head.");
    if (effects.some(effect => state.eventPositionsById.has(effect.id)) || new Set(effects.map(effect => effect.id)).size !== effects.length)
      throw new IronTrellisError("INVALID_INPUT", false, "Each planned recovery event must have a fresh identifier.");
    const problem = declaredOwnerDataFailure(state, initialRecovery, state.head.position + 1) ?? pendingRecoveryProofFailure(state.ownerKeyEpochs, initialRecovery,
      { domain: state.genesis.domain, previousHead: state.head, algorithm: state.hashAlgorithm },
      remoteProofs, () => foreignCredentialMembership(state, ownerKeyDigest));
    if (problem) throw new IronTrellisError("INVALID_INPUT", false, problem);
    assertNoSuccessionBlock(state, initialRecovery);
    assertCapacityTransition(state, effects);
  }
  if (recoveryRequester(localRecovery) !== requesterKeyId)
    throw new IronTrellisError("INVALID_INPUT", false, "The recovery requester must match its starting signatures.");
  checkRotationRecords(rotation, records, "owner recover", true);
  const trial = forkOrReplay(state);
  const visits: number[] = [];
  if (initialRecovery) {
    const rule = controlRuleAt(state, rotation, state.head.position + 1);
    const entries = authorizationEntries(recoveryControlEntries(initialRecovery), 64);
    const eligible = eligibleSigners(rotation, rule);
    const credentials = new Set<string>();
    const challenge = controlChallenge(state, rotation, state.head);
    for (const entry of entries) {
      const key = eligible.find(key => key.keyId === entry.keyId);
      if (!key || credentials.has(ownerKeyDigest(key)) || !suiteFor(key.scheme).verify(challenge, entry.signature, key.credential))
        throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The starting recovery approvals must be distinct valid signatures at the original head.");
      credentials.add(ownerKeyDigest(key));
    }
    const local = entries.map(entry => entry.keyId);
    const counted = eligible.filter(key => key.counts);
    if (remoteProofs && rule.required === 1 && !counted.some(key => remoteProofs.includes(key.keyId) || proofs.some(proof => proof.keyId === key.keyId)))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "A single-signature recovery must be signed by a counting revealed key.");
    if (counted.length < rule.required || (!remoteProofs && (counted.filter(key => local.includes(key.keyId)).length >= rule.required ||
        !proofs.every(proof => local.includes(proof.keyId)))))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The starting approvals must include each revealed key and still require another counting owner.");
    const signedFirst = !signedRecovery || recoveryControlEntries(signedRecovery).some(entry => entry.keyId === coSignerKeyId);
    const needsCounting = counted.filter(key => local.includes(key.keyId)).length < rule.required;
    if (!coSignerKeyId || remoteProofs?.includes(coSignerKeyId) ||
        (needsCounting && signedFirst && counted.some(key => key.keyId === coSignerKeyId && !local.includes(key.keyId)))) visits.push(1);
    if (signedRecovery && !remoteProofs && canonicalEncode(recoveryControlEntries(signedRecovery).slice(0, entries.length)) !== canonicalEncode(entries))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The completed recovery differs from the starting approvals.");
    if (signedRecovery && remoteProofs && entries.some(entry => !recoveryControlEntries(signedRecovery).some(final =>
        final.keyId === entry.keyId && final.signature === entry.signature) &&
        !((signedRecovery.data.nextKeyAuthorizations ?? []) as readonly { keyId: string; signature: string }[]).some(final =>
          final.keyId === entry.keyId && final.signature === entry.signature)))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The completed recovery differs from the starting approvals.");
  }
  if (signedRecovery) {
    const effect = remoteProofs ? signedControlEffect : controlEffect;
    if (!isRecoveryRotation(epoch, signedRecovery) ||
        canonicalEncode({ ...signedRecovery, data: effect(signedRecovery.data) }) !== canonicalEncode({ ...rotation, data: effect(rotation.data) }))
      throw new IronTrellisError("INVALID_INPUT", false, "The signed recovery differs from the approved public effect.");
    if (remoteProofs) {
      const completed = (signedRecovery.data.nextKeyAuthorizations ?? []) as typeof proofs;
      const expected = (rotation.data.ownerKeys as readonly OwnerKey[]).filter(key => !epoch!.keys.some(old => old.keyId === key.keyId));
      if (canonicalEncode(completed.map(key => key.keyId)) !== canonicalEncode(expected.map(key => key.keyId)) ||
          proofs.some(proof => !completed.some(entry => canonicalEncode(entry) === canonicalEncode(proof))))
        throw new IronTrellisError("INVALID_INPUT", false, "The signed recovery must preserve its starting proofs and complete every requested proof.");
    }
  }
  const provisional = remoteProofs && !signedRecovery;
  if (!provisional) {
    const applied = applyEvent(trial, signedRecovery ?? localRecovery, undefined, { deferQuorum: !signedRecovery });
    if (!applied.ok) throw prospectiveRefusal(state, rotation, state.head.position + 1, applied);
  }
  const policy = rotation.data.ownerPolicy as OwnerPolicy | undefined;
  for (const [i, record] of records.entries()) {
    const position = provisional ? state.head.position + i + 2 : trial.head.position + 1;
    if (provisional) {
      const shape = validateEvent(record, state.format, position, { commentReasons: true });
      if (!shape.ok) throw prospectiveRefusal(state, record, position, shape);
      const refusal = overrideDispositionFailure(state, record, position, rotation);
      if (refusal) throw new IronTrellisError("TRANSITION_REJECTED", false, refusal);
    }
    const rule = provisional ? { policy, keys: rotation.data.ownerKeys as readonly OwnerKey[],
      required: effectiveThreshold(policy, record.type) } : controlRuleAt(trial, record, position);
    const eligible = eligibleSigners(record, rule).filter(key => key.counts);
    if (eligible.length < rule.required || !eligible.some(key => key.class === "HUMAN"))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The recovered policy cannot authorize its disposition.");
    const local = recoveryDispositionLocalKeys(localRecovery, eligible, rule.required);
    const needed = local.length < rule.required || !eligible.some(key => local.includes(key.keyId) && key.class === "HUMAN");
    if (needed && (!coSignerKeyId || eligible.some(key => key.keyId === coSignerKeyId && !local.includes(key.keyId) &&
        (rule.required > 1 || key.class === "HUMAN")))) visits.push(i + 2);
    if (!provisional) {
      const checked = applyUnsignedPreflight(trial, record);
      if (!checked.ok) throw prospectiveRefusal(trial, record, position, checked);
    }
  }
  return Object.freeze(visits);
}

function checkRotationRecords(rotation: CanonicalEvent, records: readonly CanonicalEvent[], command: string, resetNeedsRecord: boolean): void {
  const paths = records.map(event => event.data.path);
  const emergency = command + " --emergency", reset = command + " --reset-policy";
  const expected = [...(command === "owner recover" ? [command] : []), ...(paths.includes(emergency) ? [emergency] : []),
    ...(paths.includes(reset) ? [reset] : [])];
  if (!paths.length || canonicalEncode(paths) !== canonicalEncode(expected) ||
      (paths.includes(reset) ? rotation.data.ownerPolicy !== undefined : resetNeedsRecord && rotation.data.ownerPolicy === undefined) ||
      records.some(event => event.type !== "OVERRIDE_DISPOSITION_RECORDED" || event.timestamp !== rotation.timestamp ||
        event.data.recordedFrom !== "SAME_APPEND" || event.data.outcome !== "done" || event.data.reason !== rotation.data.reason ||
        canonicalEncode(event.data.coveredEventIds) !== canonicalEncode([rotation.id])) ||
      new Set(records.map(event => event.data.intentId)).size !== records.length)
    throw new IronTrellisError("INVALID_INPUT", false, "The rotation policy and its ordered override records disagree.");
}

/** Held keys that can contribute to a disposition after an ordinary owner rotation. */
export function rotationDispositionLocalKeys(signers: PreparedControlEvent["signers"], required: number,
  requesterKeyId: string, addedKeyId: string): readonly string[] {
  return [addedKeyId, requesterKeyId].filter(id => signers.some(key => key.keyId === id && key.counts &&
    (required > 1 || key.class === "HUMAN"))).slice(0, required);
}

function directorySigningRounds(state: ReplayState, effects: readonly CanonicalEvent[], requesterKeyId: string, incomingKeyId = requesterKeyId, coSignerKeyId?: string, disclosure?: WitnessDisclosureRequest): readonly number[] {
  const trial = forkOrReplay(state);
  const visits: number[] = [];
  for (const [i, event] of effects.entries()) {
    const position = trial.head.position + 1;
    const rule = controlRuleAt(trial, event, position);
    const localKeyId = i === 0 ? requesterKeyId : incomingKeyId;
    const candidates = disclosure ? witnessDisclosureSigners(event, rule, disclosure) : eligibleSigners(event, rule);
    const eligible = candidates.filter(key => i !== 0 || incomingKeyId === requesterKeyId ||
      ownerKeysAt(state, position).some(old => old.keyId === key.keyId));
    const witnessChange = effects[0]!.type === "WITNESSES_UNBOUND" || effects[0]!.type === "WITNESSES_BOUND";
    if (witnessChange && (eligible.filter(key => key.counts).length < rule.required || !eligible.some(key => key.counts && key.class === "HUMAN")))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The current owners cannot authorize the proposed witness change.");
    if (incomingKeyId !== requesterKeyId && (eligible.filter(key => key.counts).length < rule.required ||
        (i > 0 && !eligible.some(key => key.counts && key.class === "HUMAN"))))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The owners in this epoch cannot satisfy the proposed approval rule.");
    const local = eligible.find(key => key.keyId === localKeyId);
    const canSignAlone = local?.counts && ((!witnessChange && effects[0]!.type !== "OWNER_KEYS_ROTATED") || local.class === "HUMAN");
    const disposition = i > 0 && incomingKeyId !== requesterKeyId;
    const localIds = disposition ? rotationDispositionLocalKeys(eligible, rule.required, requesterKeyId, incomingKeyId) : [localKeyId];
    const needsDirectory = disposition ? localIds.length < rule.required ||
      !eligible.some(key => localIds.includes(key.keyId) && key.class === "HUMAN") : rule.required > 1 || !canSignAlone;
    if (needsDirectory) {
      const canCoSign = eligible.some(key => key.keyId === coSignerKeyId && !localIds.includes(key.keyId) && key.counts &&
        (rule.required > 1 || key.class === "HUMAN"));
      if (coSignerKeyId === undefined || canCoSign) visits.push(i + 1);
    }
    const result = applyUnsignedPreflight(trial, event);
    if (!result.ok) throw prospectiveRefusal(trial, event, position, result);
  }
  return Object.freeze(visits);
}

export async function signedWithSameAppendDisposition(signer: Signer, unsigned: CanonicalEvent, state: ReplayState, head: HistoryHead,
  dispositions: SameAppendDisposition | readonly SameAppendDisposition[], recordIds: string | readonly string[]): Promise<Readonly<{ event: CanonicalEvent; record: CanonicalEvent; records: readonly CanonicalEvent[] }>> {
  const list = dispositionList(dispositions), ids = typeof recordIds === "string" ? [recordIds] : [...recordIds];
  requireCondition(ids.length === list.length && new Set(ids).size === ids.length);
  if (!acceptsOverrideDispositions(state)) {
    throw new IronTrellisError("INVALID_INPUT", false, "this override needs a history at version set 2.3 or later to record its disposition (irontrellis upgrade --to 2.4); nothing was written", { reason: "VERSION_SET" });
  }
  let event: CanonicalEvent;
  try { event = await signControlEvent(signer, unsigned, state.genesis.domain, head, state.hashAlgorithm); } catch (error) { throw signerFailure(error); }
  const trial = forkOrReplay(state);
  const first = applyEvent(trial, event);
  if (!first.ok) throw prospectiveRefusal(state, event, head.position + 1, first);
  const records: CanonicalEvent[] = [];
  for (const [index, d] of list.entries()) {
    const unsignedRecord: CanonicalEvent = Object.freeze({ id: ids[index]!, type: "OVERRIDE_DISPOSITION_RECORDED", timestamp: Math.max(event.timestamp, trial.head.canonicalTime),
      data: sameAppendRecordData(d, [event.id]) });
    let record: CanonicalEvent;
    try { record = await signControlEvent(signer, unsignedRecord, trial.genesis.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
    const position = trial.head.position + 1;
    const applied = applyEvent(trial, record);
    if (!applied.ok) throw prospectiveRefusal(trial, record, position, applied);
    records.push(record);
  }
  try { assertCapacityTransition(state, [event, ...records]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
  return Object.freeze({ event, record: records[0]!, records: Object.freeze(records) });
}

/**
 * One or several SAME_APPEND dispositions for one command. Several are allowed only when their paths cover the same
 * event types (for example `owner rotate-key --emergency` and `--reset-policy`): each gets its own record, in order.
 */
function dispositionList(dispositions: SameAppendDisposition | readonly SameAppendDisposition[]): readonly SameAppendDisposition[] {
  const list: readonly SameAppendDisposition[] = Array.isArray(dispositions) ? dispositions : [dispositions as SameAppendDisposition];
  if (list.length === 0) throw new IronTrellisError("INVALID_INPUT", false, "no disposition given");
  const typesOf = (d: SameAppendDisposition): string => Object.hasOwn(OVERRIDE_HISTORY_PATHS, d.path) ? OVERRIDE_HISTORY_PATHS[d.path]!.join(",") : "";
  if (list.some((d) => typesOf(d) !== typesOf(list[0]!))) {
    throw new IronTrellisError("INVALID_INPUT", false, `these overrides cover different events and cannot share one append: ${list.map((d) => d.path).join(", ")}`, { reason: "MIXED_PATHS" });
  }
  if (new Set(list.map((d) => d.intentId)).size !== list.length || new Set(list.map((d) => d.path)).size !== list.length) {
    throw new IronTrellisError("INVALID_INPUT", false, "one disposition per path id, each with its own intent id", { reason: "DUPLICATE_DISPOSITION" });
  }
  return list;
}

/**
 * `appendEvent` for an override's last event: signs `event`, then OVERRIDE_DISPOSITION_RECORDED (covering
 * `earlierCovered` and `event`) against the head after it, checks both on a fork, and commits both in ONE conditional
 * append. Refuses (nothing written) when the history is not at version set 2.3, or the store cannot append a batch.
 */
export async function appendEventWithDisposition(store: HistoryStore, config: Config, state: ReplayState, event: CanonicalEvent, expectedHead: HistoryHead,
  dispositions: SameAppendDisposition | readonly SameAppendDisposition[], earlierCovered: readonly string[] = []): Promise<WriteResult & Readonly<{ dispositionEventId: string; dispositionEventIds: readonly string[] }>> {
  const r = await appendEventsWithDisposition(store, config, state, [event], expectedHead, dispositions, earlierCovered);
  return Object.freeze({ eventId: r.eventIds[0]!, head: r.head, dispositionEventId: r.dispositionEventIds[0]!, dispositionEventIds: r.dispositionEventIds,
    ...(r.attestation === undefined ? {} : { attestation: r.attestation }), ...(r.witness === undefined ? {} : { witness: r.witness }) });
}

/**
 * 4ge (Astra's G3 R2): several owner events, and the disposition records covering them when `dispositions` is given, in
 * ONE append. Every event is signed and applied to a trial copy first, so a refusal of any of them writes nothing.
 */
export async function appendEventsWithDisposition(store: HistoryStore, config: Config, state: ReplayState, events: readonly CanonicalEvent[], expectedHead: HistoryHead,
  dispositions: SameAppendDisposition | readonly SameAppendDisposition[] | undefined, earlierCovered: readonly string[] = [], presigned = false, beforeLockedAppend?: () => void, aroundLockedAppend?: (append: () => HistoryHead) => HistoryHead): Promise<Readonly<{ eventIds: readonly string[]; head: HistoryHead; dispositionEventIds: readonly string[] }> & PostAppendOutcome> {
  const list = dispositions === undefined ? [] : dispositionList(dispositions);
  requireCondition(events.length > 0);
  assertWritable(store);
  if (list.length > 0 && !acceptsOverrideDispositions(state)) {
    throw new IronTrellisError("INVALID_INPUT", false, "this override needs a history at version set 2.3 or later to record its disposition (irontrellis upgrade --to 2.4); nothing was written", { reason: "VERSION_SET" });
  }
  { const before = witnessBeforeWrite(store, events.map((e) => e.type)); if (before !== undefined) await before; }
  const trial = forkOrReplay(state);
  const signedAll: CanonicalEvent[] = [];
  for (const event of events) {
    requireCondition(event.timestamp >= trial.head.canonicalTime, "CLOCK_INVALID");
    const position = trial.head.position + 1;
    assertSessionWriteTime(trial, event, position);
    // `presigned`: each event already carries every owner signature (a co-signed combined append, rotateCounterparty).
    const signing = presigned ? event : signControl(config, trial, event, trial.head);
    const signed = signing instanceof Promise ? await signing : signing;
    const applied = applyEvent(trial, signed);
    if (!applied.ok) throw prospectiveRefusal(trial, signed, position, applied);
    signedAll.push(signed);
  }
  const records: CanonicalEvent[] = [];
  for (const d of list) {
    const recordEvent = newEvent(config, "OVERRIDE_DISPOSITION_RECORDED", Math.max(signedAll.at(-1)!.timestamp, trial.head.canonicalTime), sameAppendRecordData(d, [...earlierCovered, ...signedAll.map((e) => e.id)]));
    const recordSigning = signControl(config, trial, recordEvent, trial.head);
    const record = recordSigning instanceof Promise ? await recordSigning : recordSigning;
    const position = trial.head.position + 1;
    const applied = applyEvent(trial, record);
    if (!applied.ok) throw prospectiveRefusal(trial, record, position, applied);
    records.push(record);
  }
  try { assertCapacityTransition(state, [...signedAll, ...records]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
  if (typeof store.appendAllAtExpectedHead !== "function") {
    throw new IronTrellisError("INVALID_INPUT", false, "this store cannot append several events in one append; nothing was written");
  }
  let head: HistoryHead;
  try {
    const batch = [...signedAll, ...records];
    head = await whenWriterFree(store, () => beforeLockedAppend === undefined && aroundLockedAppend === undefined ? store.appendAllAtExpectedHead!(batch, expectedHead) :
      store.withExclusiveWriter(writer => {
        beforeLockedAppend?.();
        if (writer.appendAllAtExpectedHead === undefined) throw new IronTrellisError("INVALID_INPUT", false, "This writer cannot append the whole operation atomically.");
        const append = () => writer.appendAllAtExpectedHead!(batch, expectedHead);
        return aroundLockedAppend ? aroundLockedAppend(append) : append();
      }));
  } catch (error) {
    translate(error, "WRITE_UNCONFIRMED");
  }
  // CHECKPOINT-OUTCOME-01: the events (and their disposition records) are committed from here.
  const outcome = await settleAfterAppend(store, { eventId: (records.at(-1) ?? signedAll.at(-1))!.id, position: head.position });
  return withOutcome(Object.freeze({ eventIds: Object.freeze(signedAll.map((e) => e.id)), head, dispositionEventIds: Object.freeze(records.map((r) => r.id)) }), outcome);
}

/**
 * A-41: whether an enforcement caller may act on the history at `path` (format `format`). A fenced history (a
 * `.migrated` marker) is always `FORMAT_READ_ONLY {reason: MIGRATED, target}`; a legacy or format-1 history is
 * `FORMAT_READ_ONLY {reason: LEGACY | FORMAT_1}` unless `optIn` (`enforceFromReadOnlyHistory`, never-migrated files
 * only), in which case the returned warning MUST be logged on this open. Format 2: `undefined`.
 */
export function enforcementWarning(path: string, format: HistoryFormat | undefined, optIn: boolean): string | undefined {
  const marker = readMigratedMarker(path);
  if (marker !== undefined) {
    const target = markerTargetPath(path, marker.target); // A-184.1: either form, resolved against the source's directory
    throw new IronTrellisError("FORMAT_READ_ONLY", false, `history ${path} was migrated to ${target}: an enforcement caller never acts on a fenced history (A-41); point it at the target`, { reason: "MIGRATED", target, scope: "ENFORCEMENT" });
  }
  if (format === undefined || format === TRELLIS2_FORMAT) return undefined;
  const reason = format === LEGACY_FORMAT ? "LEGACY" : "FORMAT_1";
  const kind = reason === "LEGACY" ? "legacy" : "format-1";
  if (!optIn) {
    throw new IronTrellisError("FORMAT_READ_ONLY", false, `history ${path} is a ${kind} file: enforcement callers refuse it (A-41); migrate it to format 2 (irontrellis migrate), or set "enforceFromReadOnlyHistory": true in the hook or gateway config to keep enforcing from this never-migrated file`, { reason, scope: "ENFORCEMENT" });
  }
  return `IronTrellis: enforcing from the ${kind} history ${path} (enforceFromReadOnlyHistory); migrate it to format 2 (irontrellis migrate)`;
}
/** A-41 for the local handles: the earlier writer named by `format` (A-30, test and compatibility only) counts as the opt-in. */
export function assertEnforceable(store: HistoryStore, config: Config): void {
  const warning = enforcementWarning(store.path, store.format, config.enforceFromReadOnlyHistory === true || (config.formatGiven && config.format === store.format));
  if (warning !== undefined && config.enforceFromReadOnlyHistory === true) process.emitWarning(warning, { code: "IRONTRELLIS_READ_ONLY_ENFORCEMENT" });
}

/** SPEC §16.1: a read-only file refuses every write before any clock, key or witness is consulted. */
export function assertWritable(store: HistoryStore): void {
  const reason = store.readOnlyReason();
  if (reason === undefined) return;
  throw new IronTrellisError("FORMAT_READ_ONLY", false, `history ${store.path} is a ${reason === "LEGACY" ? "legacy" : "format-1"} file: it opens read only (SPEC §16.1); migrate it to format 2 to write, or open it with that format named explicitly for the earlier writer`, { reason });
}

/**
 * Waits until the pin of the write just made carries its attestation (an asynchronous signer attests after the append:
 * KMS, ssh-agent, command). Never rejects: a failed attestation is reported by `flush()` (SIGNER_FAILED), the event
 * itself is durable either way. Nothing to wait for with local key material (it attests within the append).
 */
export async function attested(store: HistoryStore): Promise<void> {
  await store.attestationsSettled();
}

/**
 * CHECKPOINT-OUTCOME-01, the one place every owner write's tail goes through: the steps a COMMITTED append still owes,
 * in order: the owner attestation of its head, the witness delivery (`deliver`: witnessAfterWrite by default, a
 * rotation's afterRotation), then the attestation again. Each step is attempted whatever the earlier ones did. Benign
 * failures come back as the outcome to put on the result. A severe one (rollback or split-view evidence, a witness
 * refusing the committed head, an invalid witness answer, any unknown failure) is raised as COMMITTED_WITH_FINDING, and
 * only after all of them have run or been attempted; every severe finding is kept (one error, `detail.findings`). The
 * witness step is classified by benignWitnessDelivery (post-append.ts, an allow-list): the witness session no longer
 * decides it. Nothing here undoes anything: the append stands. The test seams (`#test-seams` POST_APPEND, inert when published) fail a step in tests.
 */
export async function settleAfterAppend(store: HistoryStore, committed: Readonly<{ eventId: string; position: U53 }>,
  deliver: () => Promise<void> | undefined = () => witnessAfterWrite(store)): Promise<PostAppendOutcome> {
  const earlier = store.attestationFailure();
  const findings: PostAppendFinding[] = [];
  let witness: PostAppendOutcome["witness"];
  let thrownAttestation: unknown; // a benign failure the attestation step threw (reported below, never dropped)
  const attest = async (): Promise<void> => {
    try { ownSeam(POST_APPEND, "attestation")?.(committed); await attested(store); }
    catch (error) { if (benignAttestationFailure(error)) thrownAttestation ??= error; else findings.push({ step: "the owner attestation", error, phase: "pin-attestation" }); }
  };
  await attest();
  try {
    ownSeam(POST_APPEND, "witness")?.(committed);
    const delivering = deliver();
    if (delivering !== undefined) await delivering;
  } catch (error) {
    if (benignWitnessDelivery(error)) witness = Object.freeze({ code: "WITNESS_DELIVERY_PENDING" as const, reason: reasonOf(error), message: error instanceof Error ? error.message : String(error) });
    else findings.push({ step: "the witness delivery", error });
  }
  await attest();
  const { attestation, severe: attestationSevere } = attestationOutcome(store.attestationFailure(), earlier, thrownAttestation);
  if (attestationSevere !== undefined && !findings.some((f) => f.error === attestationSevere)) findings.push({ step: "the owner attestation", error: attestationSevere, phase: "pin-attestation" });
  if (findings.length > 0) throw committedWithFinding(committed, findings);
  return Object.freeze({ ...(attestation === undefined ? {} : { attestation }), ...(witness === undefined ? {} : { witness }) });
}
/**
 * CHECKPOINT-OUTCOME-01: runs the rest of an operation whose append has COMMITTED (a rotation's signer refresh, bundle and
 * delivery; a handover's seal). Whatever it throws is reported as COMMITTED_WITH_FINDING for `committed`, never as the
 * operation failing; the benign attestation and witness outcomes come from settleAfterAppend inside it.
 */
export async function afterCommit<T>(committed: Readonly<{ eventId: string; position: U53 }>, tail: () => Promise<T>): Promise<T> {
  try { return await tail(); } catch (error) {
    if (error instanceof IronTrellisError && error.code === "COMMITTED_WITH_FINDING") throw error;
    throw committedWithFinding(committed, "the steps after the commit", error);
  }
}
/**
 * CHECKPOINT-OUTCOME-01, the one helper for every checkpoint written after a commit (the automatic checkpoint, the key
 * change's checkpoint, a handover's seal): `attempt` writes it. A benign failure (benignCheckpointReason, or `classify`)
 * comes back as CHECKPOINT_SUPPRESSED {reason}. Anything else, including a checkpoint that itself committed with a finding,
 * is raised as COMMITTED_WITH_FINDING for `committed`, the write the checkpoint follows, with the failure as its cause.
 */
export async function settleCheckpoint<T>(committed: Readonly<{ eventId: string; position: U53 }>, attempt: () => Promise<T>,
  classify: (error: unknown) => CheckpointSuppression["reason"] | undefined = benignCheckpointReason): Promise<T | CheckpointSuppression> {
  try { return await attempt(); } catch (error) {
    const reason = error instanceof IronTrellisError && error.code === "COMMITTED_WITH_FINDING" ? undefined : classify(error);
    if (reason === undefined) throw committedWithFinding(committed, "the checkpoint after it", error);
    return Object.freeze({ code: "CHECKPOINT_SUPPRESSED" as const, reason, message: checkpointSuppressionMessage(error) });
  }
}
const isSuppression = (value: unknown): value is CheckpointSuppression =>
  value !== null && typeof value === "object" && (value as { code?: unknown }).code === "CHECKPOINT_SUPPRESSED";
/** `result` with the benign post-append outcomes on it (unchanged when there are none). */
export const withOutcome = <T extends object>(result: T, outcome: PostAppendOutcome): T => (Object.keys(outcome).length === 0 ? result : Object.freeze({ ...result, ...outcome }));

/**
 * Remote witnesses before a write (`witnessAfterWrite` below: after it).
 * - Owner-keyed writer: before the first write of the process, the witnesses
 *   are asked (a rollback they show refuses the write); after it, sync mode
 *   submits the head statement (rollback evidence throws; an unreachable witness
 *   leaves it queued).
 * - Writer WITHOUT the owner key in force (a runtime session; SESSION-WITNESS-GATE,
 *   Astra-Sec 20261109T200931Z and 205550Z): no statement is ever submitted, but
 *   while a witness head refusal is active and the two-gate test fails, a batch
 *   whose `types` initiate (session-write-class.ts) first gets one read round
 *   (beforeSessionWrite: signs nothing). Evidence and outcome batches, and a call
 *   without `types`, never wait on the network. The refusal itself is decided
 *   under the writer lock (guardWrite / guardInitiation).
 * No-op without remote witnesses.
 */
export function witnessBeforeWrite(store: HistoryStore, types?: readonly EventType[]): Promise<void> | undefined {
  // `undefined` when there is nothing to wait for: a write without remote witnesses stays synchronous up to the store lock.
  try { store.witnessStatus(); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  const session = witnessSessionOf(store);
  if (session?.active !== true) return undefined;
  let pending: Promise<void> | undefined;
  // SESSION-WITNESS-GATE: a writer without the owner key gets the read round instead (a no-op unless a refusal is active),
  // and only before a batch that initiates (Astra-Sec 205550Z: evidence and outcome appends never wait on the network).
  // No types given: no session round (the decision under the lock still refuses an initiating batch).
  try { pending = session.beforeOwnerWrite() ?? (types !== undefined && nonOwnerWriteInitiates(types) ? session.beforeSessionWrite() : undefined); }
  catch (error) { translate(error, "READ_UNAVAILABLE"); }
  return pending?.catch((error: unknown) => translate(error, "READ_UNAVAILABLE"));
}
/**
 * Before an operation of a handle that keeps its own store: asks the witnesses when their answer is required before the history is
 * read and has run out (`checkRequired`), as the pool's prepareWitness. undefined when there is nothing to ask. The question uses no
 * owner key and registers nothing; its refusal is marked, because nothing of the operation was done.
 */
export function witnessBeforeOperation(store: HistoryStore): Promise<void> | undefined {
  try { if (store.witnessStatus()?.checkRequired !== true) return undefined; } catch { return undefined; } // the operation's own reading gives the refusal
  return store.checkWitnesses().then(() => {}, (error: unknown) => { try { translate(error, "READ_UNAVAILABLE"); } catch (refusal) { throw refusedBeforeOperation(refusal); } });
}
/** The asynchronous methods of `handle`, each after witnessBeforeOperation; the synchronous ones and the values as they are. */
export function askingWitness<T extends object>(store: HistoryStore, handle: T, sync: readonly (keyof T)[]): T {
  return Object.freeze(Object.fromEntries(Object.entries(handle).map(([key, value]) => [key, typeof value !== "function" || sync.includes(key as keyof T) ? value : (...args: unknown[]) => {
    const asked = witnessBeforeOperation(store);
    return asked === undefined ? Reflect.apply(value, handle, args) : asked.then(() => Reflect.apply(value, handle, args));
  }]))) as T;
}
export function witnessAfterWrite(store: HistoryStore, now = false): Promise<void> | undefined {
  const session = witnessSessionOf(store);
  if (session?.active !== true) return undefined;
  let pending: Promise<void> | undefined;
  try { pending = session.afterOwnerWrite(now); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  return pending?.catch((error: unknown) => translate(error, "READ_UNAVAILABLE"));
}

// ---------------------------------------------------------------- event data builders

const constraintsOf = (r: Record<string, unknown>, extra: Partial<AuthorityConstraints> = {}): AuthorityConstraints => Object.freeze({
  actions: identifiers(r.actions), resources: identifiers(r.resources),
  quantitative: Object.hasOwn(r, "maxAmount") || Object.hasOwn(r, "maxCumulativeAmount"),
  ...optional(r, "expiresAt", time), ...optional(r, "notBefore", time), ...optional(r, "maxAmount", amount), ...optional(r, "maxCumulativeAmount", amount),
  ...optional(r, "maxTransactions", time),
  maxDelegationDepth: 0, requiredIntersectionIds: [], ...extra,
}) as AuthorityConstraints;

/** The condition of its parent grant that a refused ROOT prohibition misses, in words. The rule, and its short reason, are replay's (state.ts). */
const prohibitionMisses = (parent: AuthorityConstraints, own: AuthorityConstraints): string | undefined =>
  parent.maxDelegationDepth === 0 ? "that grant has delegable 0 (the default), and a prohibition inside a grant needs one with delegable 1 or more"
    : parent.requiredIntersectionIds.length > 0 ? "that grant requires other grants, which a prohibition can't"
      : parent.maxTransactions !== undefined || parent.maxCumulativeAmount !== undefined ? "that grant has maxTransactions or maxCumulativeAmount, which a prohibition can't have"
        : parent.maxAmount !== undefined && (own.maxAmount === undefined || own.maxAmount > parent.maxAmount) ? "that grant has a maxAmount, so the prohibition needs one that is not higher"
          : !own.actions.every((a) => parent.actions.includes(a)) || !own.resources.every((r) => parent.resources.includes(r)) ? "it names an action or a resource that the grant doesn't"
            : (parent.expiresAt !== undefined && (own.expiresAt === undefined || own.expiresAt > parent.expiresAt)) || (parent.notBefore !== undefined && (own.notBefore === undefined || own.notBefore < parent.notBefore))
              ? "its time must lie inside the grant's (expiresAt, notBefore)" : undefined;

function unusedHookName(state: ReplayState, id: string): void {
  if (usedHookId(state, id)) throw new IronTrellisError("TRANSITION_REJECTED", false,
    "The generated hook identifier already exists in this history. No record was written.");
}

function ordinaryHookName(value: unknown): string {
  const id = identifier(value);
  requireCondition(!reservedHookId(id));
  return id;
}
const permissionGrant = (r: Record<string, unknown>, owner: string, state: ReplayState) => {
  const id = identifier(r.id), parent = Object.hasOwn(r, "parent") ? identifier(r.parent) : undefined;
  const from = Object.hasOwn(r, "from") ? identifier(r.from) : owner;
  if (Object.hasOwn(r, "independent")) requireCondition(typeof r.independent === "boolean");
  // A delegation inherits its parent's root; an unknown parent is left for replay to refuse (TRANSITION_REJECTED).
  const parentGrant = parent === undefined ? undefined : state.authorities.get(parent)?.grant;
  const root = parentGrant?.kind === "PERMISSION" ? parentGrant.rootAuthorityId : id;
  return {
    kind: "PERMISSION" as const, authorityId: id, grantorId: from, granteeId: identifier(r.to), rootAuthorityId: root,
    ...(parent === undefined ? {} : { parentAuthorityId: parent }), independent: r.independent !== false,
    constraints: constraintsOf(r, {
      expiresAt: time(r.expiresAt),
      maxDelegationDepth: Object.hasOwn(r, "delegable") ? time(r.delegable) : 0,
      requiredIntersectionIds: Object.hasOwn(r, "requires") ? identifiers(r.requires) : [],
    }),
  };
};
const GRANT_REQUIRED = ["id", "to", "actions", "resources", "expiresAt"];
const GRANT_OPTIONAL = ["notBefore", "maxAmount", "maxCumulativeAmount", "maxTransactions", "delegable", "requires", "independent", "parent", "from"];

const successionSteps = (config: Config, r: Record<string, unknown>) => {
  const id = identifier(r.id), rule = identifier(r.rule), fromAgent = identifier(r.fromAgent), fromTenure = identifier(r.fromTenure);
  const toAgent = identifier(r.toAgent), toTenure = ordinaryHookName(r.toTenure), role = identifier(r.role), number = time(r.number);
  requireCondition(number > 0);
  return [
    { id: `handover:${id}:retire`, type: "AGENT_TERMINATED" as const,
      data: { agentId: fromAgent, principalId: config.owner, successionRuleId: rule, roleId: role, roleTenureId: fromTenure } },
    { id: `handover:${id}:transfer`, type: "ROLE_TRANSFERRED" as const,
      data: { roleId: role, fromAgentId: fromAgent, fromRoleTenureId: fromTenure, toAgentId: toAgent, toRoleTenureId: toTenure, toTenureNumber: number,
        principalId: config.owner, transferKind: "SUCCESSION", successionRuleId: rule } },
  ];
};

/** A succession that has begun and not finished: its retire step is in the history, its transfer step is not (known issue 22). */
export type SuccessionInProgress = Readonly<{ handoverId: string; step: 1; steps: 2; retireEventId: string }>;
// Keyed by the state object AND its head: a writer's state is updated in place on every append.
const successionMemo = new WeakMap<ReplayState, Readonly<{ hash: string; position: number; value: readonly SuccessionInProgress[] }>>();
type SuccessionRetire = Readonly<{ handoverId: string; retireEventId: string; agentId: string; roleId: string; successionRuleId: string }>;
const eventWithId = (state: ReplayState, id: string): CanonicalEvent | undefined => {
  const position = state.eventPositionsById.get(id);
  return position === undefined ? undefined : state.events[position];
};
/** A succession's retire step: `handover:<id>:retire` AND an AGENT_TERMINATED that names a succession rule (an id alone is not enough). */
const retireOf = (state: ReplayState, id: string): SuccessionRetire | undefined => {
  const m = /^handover:(.+):retire$/.exec(id);
  const event = m === null ? undefined : eventWithId(state, id);
  const d = event?.data as Readonly<Record<string, unknown>> | undefined;
  if (event === undefined || event.type !== "AGENT_TERMINATED" || typeof d?.successionRuleId !== "string" || typeof d.agentId !== "string" || typeof d.roleId !== "string") return undefined;
  return Object.freeze({ handoverId: m![1]!, retireEventId: id, agentId: d.agentId, roleId: d.roleId, successionRuleId: d.successionRuleId });
};
/** The transfer that completes `retire`: a SUCCESSION ROLE_TRANSFERRED of the same rule, role and predecessor (its id is checked by the caller). */
const completesRetire = (retire: SuccessionRetire, event: Readonly<{ type: EventType; data: Readonly<Record<string, unknown>> }> | undefined): boolean => {
  const d = event?.data;
  return event !== undefined && event.type === "ROLE_TRANSFERRED" && d?.transferKind === "SUCCESSION" && d.successionRuleId === retire.successionRuleId && d.roleId === retire.roleId && d.fromAgentId === retire.agentId;
};
/** An abandonment of `retire`: a STATE_CHECKPOINT whose checkpointId is `handover:<id>:abandoned` (an id alone is not enough). */
const abandonsRetire = (retire: SuccessionRetire, event: CanonicalEvent | undefined): boolean =>
  event !== undefined && event.type === "STATE_CHECKPOINT" && (event.data as { checkpointId?: unknown }).checkpointId === `handover:${retire.handoverId}:abandoned`;
/**
 * The successions in progress: a `handover:<id>:retire` AGENT_TERMINATED naming a succession rule, without the
 * `handover:<id>:transfer` ROLE_TRANSFERRED that completes it (same rule, role and predecessor) and not closed by the
 * `handover:<id>:abandoned` STATE_CHECKPOINT. Each step is bound to its event type and data, not to its id alone: the
 * owner API never takes a caller's event id (only succeed and abandonSuccession write `handover:` ids), but a history
 * written by another tool may carry any id. The handover seal (`:checkpoint`) is not a step. Event ids are complete in
 * every accepted state (replay refuses a duplicate id with them).
 */
export function successionsInProgress(state: ReplayState): readonly SuccessionInProgress[] {
  const known = successionMemo.get(state);
  if (known !== undefined && known.hash === state.head.hash && known.position === state.head.position) return known.value;
  const out: SuccessionInProgress[] = [];
  for (const id of state.eventPositionsById.keys()) {
    const retire = retireOf(state, id);
    if (retire === undefined) continue;
    if (completesRetire(retire, eventWithId(state, `handover:${retire.handoverId}:transfer`))) continue;
    if (abandonsRetire(retire, eventWithId(state, `handover:${retire.handoverId}:abandoned`))) continue;
    out.push(Object.freeze({ handoverId: retire.handoverId, step: 1 as const, steps: 2 as const, retireEventId: id }));
  }
  const frozen = Object.freeze(out);
  successionMemo.set(state, Object.freeze({ hash: state.head.hash, position: state.head.position, value: frozen }));
  return frozen;
}
/**
 * The control events a succession in progress never holds back (known issue 22, Coordinator's ruling): every
 * power-reducing type (revocations that reduce power by effect, `writerExempt`; epoch advances that end sessions,
 * terminations, unappointments, budget updates and closures, counterparty retirements, unbinding), checkpoints (the seal, automatic ones, an abandonment), owner key and
 * policy rotations (a lost co-signer may have to be replaced to finish), witness binding, and anchors (evidence only).
 * Every other control type grants or moves authority and waits: AGENT_CREATED, ROLE_CREATED, SUCCESSION_RULE_DECLARED,
 * AGENT_APPOINTED, ROLE_TRANSFERRED (except the succession's own transfer), RUNTIME_SESSION_ADMITTED, AUTHORITY_GRANTED,
 * BUDGET_DECLARED and COUNTERPARTY_REGISTERED. A frozen read-only view (no add or delete), used by the guard itself.
 */
export const SUCCESSION_EXEMPT_TYPES: ReadonlySet<EventType> = readonlySet<EventType>([...POWER_REDUCING_TYPES, "STATE_CHECKPOINT", "OWNER_KEYS_ROTATED", "WITNESSES_BOUND", "ANCHOR_RECORDED"]);
// The Coordinator's branch-2 ruling: HISTORY_VERSION_UPGRADED is NOT exempt. It switches on new signed event types,
// which must not happen in the middle of a handover: it waits for the succession to complete or be abandoned.
/** What `irontrellis upgrade --to <set>` would do to `state` (the dry run; nothing is written). */
export type HistoryUpgradePlan = Readonly<{
  /** The set the history is at now, and whether it is at the target (or past it) already (by its genesis, or by an earlier upgrade at `upgradedAt`). */
  current: Format2VersionSet; alreadyAt: boolean; upgradedAt: U53 | null; to: "2.2" | "2.3" | "2.4";
  /** Owner signatures the upgrade needs under the policy in force for the next event (`byType` or `threshold`). */
  requiredSignatures: number;
  /** A succession in progress blocks the upgrade (the branch-2 ruling): finish or abandon it first. */
  blockedBy: SuccessionInProgress | null;
  /** What changes, and the reader impact, in plain words. */
  changes: string; readerImpact: string;
}>;
export function historyUpgradePlan(state: ReplayState, to: "2.2" | "2.3" | "2.4" = "2.3"): HistoryUpgradePlan {
  const current = historyVersionSetOf(state), next = state.head.position + 1;
  const gains = [
    ...(SET_RANK[current] < SET_RANK["2.2"] ? ["REFUSALS_RATE_LIMITED (signed counts of rate-limited refusals)"] : []),
    ...(to === "2.3" || to === "2.4" ? ["OVERRIDE_DISPOSITION_RECORDED (owner-signed dispositions of override, accept and force paths)"] : []),
    ...(to === "2.4" ? ["STORAGE_GENERATION_ADVANCED (owner-recorded storage recoveries of a gateway's attempt storage)", "RECORD_RETENTION_POLICY_SET (the owner's signed retention policy for recorded calls; not yet activatable)"] : []),
  ];
  return Object.freeze({
    current, alreadyAt: SET_RANK[current] >= SET_RANK[to], upgradedAt: state.historyVersion?.position ?? null, to,
    requiredSignatures: effectiveThreshold(ownerPolicyAt(state, next), "HISTORY_VERSION_UPGRADED"),
    blockedBy: successionBlockFailure(state, { id: "upgrade", type: "HISTORY_VERSION_UPGRADED", data: {} }) ?? null,
    changes: `from the next position on, the history can carry ${gains.join(" and ")}; the genesis and every earlier event are unchanged`,
    readerImpact: current === "2.0"
      ? "IronTrellis releases 1.0.0-rc.2.3 and earlier can no longer open this history after the upgrade (they refuse it at the upgrade's position); keep a copy taken before it for them"
      : "IronTrellis releases 1.0.0-rc.2.3 and earlier can no longer open this history after the upgrade (they never read version set 2.1 either)",
  });
}
/**
 * The writer rule as a pure check: the succession that holds `event` back, or `undefined`. Only the succession's own
 * transfer passes by id, and only when it IS that transfer (a SUCCESSION ROLE_TRANSFERRED of the same rule, role and
 * predecessor). Replay is unchanged.
 */
export function successionBlockFailure(state: ReplayState, event: Readonly<{ id: string; type: EventType; data?: Readonly<Record<string, unknown>> }>): SuccessionInProgress | undefined {
  if (!CONTROL_EVENT_TYPES.has(event.type) || writerExempt(SUCCESSION_EXEMPT_TYPES, event, state)) return undefined;
  for (const succession of successionsInProgress(state)) {
    const retire = retireOf(state, succession.retireEventId)!;
    const ownTransfer = event.id === `handover:${succession.handoverId}:transfer` && completesRetire(retire, { type: event.type, data: event.data ?? {} });
    if (!ownTransfer) return succession;
  }
  return undefined;
}
/** The writer rule: TRANSITION_REJECTED {reason: SUCCESSION_IN_PROGRESS} for a held-back control event (replay is unchanged). */
function assertNoSuccessionBlock(state: ReplayState, event: Readonly<{ id: string; type: EventType; data?: Readonly<Record<string, unknown>> }>): void {
  const first = successionBlockFailure(state, event);
  if (first === undefined) return;
  throw new IronTrellisError("TRANSITION_REJECTED", false,
    `succession in progress: step ${first.step} of ${first.steps} (handover ${first.handoverId}); ${event.type}${event.type === "AUTHORITY_REVOKED" ? " of a prohibition, or of a permission that a prohibition is delegated under, gives" : " grants or moves"} authority and waits until it completes. Finish it with succeed (with authorize under a co-signing policy) or close it with abandonSuccession; withdrawing any other permission and other power-reducing events are never held back`,
    { reason: "SUCCESSION_IN_PROGRESS", handoverId: first.handoverId, step: first.step, steps: first.steps });
}

/**
 * ROADMAP 1.1(b): a checkpoint the genesis policy asks for (`checkpointPolicy.everyEvents`) that is due and not written
 * (no STATE_CHECKPOINT among the last `everyEvents` events), with the owner signatures it needs under the policy in force.
 * An automatic checkpoint never waits for co-signers: when the handle cannot sign it alone it is suppressed (NO_SIGNER)
 * and stays due until the owner writes it (`checkpoint()`, the CLI's `checkpoint --cosign-dir`). `undefined`: none due.
 */
export function checkpointDue(state: ReplayState): Readonly<{ everyEvents: number; eventsSinceCheckpoint: number; requiredSignatures: number }> | undefined {
  if (state.format !== TRELLIS2_FORMAT) return undefined;
  const every = state.genesis.checkpointPolicy?.everyEvents ?? null;
  if (every === null) return undefined;
  // Even with no prior checkpoint, there cannot be `every` accepted events yet.
  if (state.head.position + 1 < every) return undefined;
  let since = 0;
  for (let position = state.head.position; position >= 0 && state.events[position]!.type !== "STATE_CHECKPOINT"; position -= 1) since += 1;
  if (since < every) return undefined;
  const policy = ownerPolicyAt(state, state.head.position + 1);
  return Object.freeze({ everyEvents: every, eventsSinceCheckpoint: since, requiredSignatures: policy === undefined ? 1 : effectiveThreshold(policy, "STATE_CHECKPOINT") });
}

/** Same per-reader predicates as ROTATED-RESUME-01 and store resume; no cache base is promoted to a root. */
function newestUsableCheckpointRoot(state: ReplayState, reader: Readonly<{ keyId: string; scheme: string; credential: string }>, pin?: PinnedHead, historyPath?: string): CheckpointRoot | undefined {
  if (state.format !== TRELLIS2_FORMAT) return undefined;
  const same = (a: Readonly<{ keyId: string; scheme: string; credential: string }>, b: Readonly<{ keyId: string; scheme: string; credential: string }>): boolean =>
    a.keyId === b.keyId && a.scheme === b.scheme && a.credential.toLowerCase() === b.credential.toLowerCase();
  const epochs = state.ownerKeyEpochs, head = state.head.position;
  const key = ownerKeysAt(state, head + 1).find((key) => same(key, reader));
  if (key === undefined) return undefined; // the reading key must still be in force
  let index = epochs.length - 1;
  while (index > 0 && epochs[index - 1]!.keys.some((k) => same(k, key))) index -= 1;
  const since = epochs[index]!.fromPosition;
  let root: CheckpointRoot | undefined;
  const attestation = pin?.attestation as Readonly<{ keyId?: unknown; head?: Readonly<{ position?: unknown; canonicalTime?: unknown }> }> | null | undefined;
  if (attestation !== undefined && attestation !== null && attestation.keyId === key.keyId && typeof attestation.head?.position === "number"
      && typeof attestation.head.canonicalTime === "number" && attestation.head.position >= since && attestation.head.position <= head && verifyHeadAttestationFacts(attestation, state).valid) {
    const at = attestation.head.position, signerKey = ownerKeysAt(state, at).find((k) => same(k, key));
    if (signerKey !== undefined && pinRootFailureFor(signerKey, key, attestation.head.canonicalTime as U53, ownerKeyEpochAt(epochs, at)!, epochs.at(-1)!) === undefined)
      root = Object.freeze({ position: at as U53, kind: "PIN_ATTESTATION" as const });
  }
  // CHECKPOINT-READER-PINS: only roots this reader can actually use inside the current snapshot range.
  // The bounded cache is untrusted; reuse its existing full-replay qualification, not a second signature/policy rule.
  if (historyPath !== undefined && (root === undefined || root.position < head)) {
    // Reject absent, wrong-key and non-improving bounded-cache entries before loading a snapshot.
    const cache = readReaderPins(readerPinsPathFor(historyPath), state.eventHistoryHashes[0]!);
    const candidates = cache.entries.filter((entry) => entry.keyId === key.keyId && entry.head.position >= since && entry.head.position <= head
      && (root === undefined || entry.head.position > root.position)).sort((a, b) => b.head.position - a.head.position);
    if (candidates.length > 0) {
      const files = readSnapshotFiles(historyPath);
      if (files !== undefined) {
        const from = Math.max(since, files.base.position), to = Math.min(head, files.journal.at(-1)?.position ?? files.base.position);
        for (const entry of candidates) {
          if (entry.head.position < from || entry.head.position > to) continue;
          if (readerPinQualified(state, key, entry)) {
            root = Object.freeze({ position: entry.head.position, kind: "READER_PIN" as const });
            break;
          }
        }
      }
    }
  }
  // A qualifying recent pin bounds the backward scan; older checkpoints cannot be the newest root.
  for (let position = head; position >= Math.max(since, 1) && (root === undefined || position - 1 > root.position); position -= 1) {
    const event = state.events[position]!;
    if (event.type !== "STATE_CHECKPOINT") continue;
    if (checkpointSignedFor(event, { domain: state.genesis.domain as AuthorizationDomain,
      previousHead: { hash: state.eventHistoryHashes[position - 1]!, position: (position - 1) as U53 },
      keys: ownerKeysAt(state, position), algorithm: state.hashAlgorithm }, key)) {
      root = Object.freeze({ position: (position - 1) as U53, kind: "STATE_CHECKPOINT" as const });
      break;
    }
  }
  return root;
}

/**
 * ROTATED-RESUME-01, corrected per Astra-Sec's STOP-SHIP on rotated-resume-02 (9 Nov 2026). A resume root is specific to
 * the key that reads: an open holding owner key K seeds from a root K signed (addendum A-19.3) — a STATE_CHECKPOINT K signed
 * as the primary or as a verified additional authorization (checkpointSignedFor), or a pin attestation by K that qualifies
 * (pinRootFailureFor) — with K still in force at the head. This reports, with the same predicates resume uses, each owner key
 * in force now that came in by a key change (a rotation or a recovery) and has no such root: an open holding it replays the
 * whole history and rewrites its snapshot. Keys in force since the genesis are not reported (a history before its first
 * checkpoint replays as it always has). The remedy for a key is a checkpoint that key signs: `irontrellis checkpoint create`
 * run with it, or with it as a co-signer (`--cosign-dir`) under a policy that needs more signatures.
 * `undefined`: no such key.
 */
export function rotationCheckpointMissing(state: ReplayState, pin?: PinnedHead): Readonly<{ code: "ROTATION_CHECKPOINT_MISSING"; keyChangeAt: U53; keys: readonly string[]; message: string }> | undefined {
  if (state.format !== TRELLIS2_FORMAT) return undefined;
  const epochs = state.ownerKeyEpochs, head = state.head.position;
  const same = (a: OwnerKey, b: OwnerKey): boolean => a.keyId === b.keyId && a.scheme === b.scheme && a.credential.toLowerCase() === b.credential.toLowerCase();
  const missing: { keyId: string; since: number }[] = [];
  for (const key of ownerKeysAt(state, head + 1)) {
    // Where this key's unbroken time in force begins (an epoch that keeps it does not restart it).
    let index = epochs.length - 1;
    while (index > 0 && epochs[index - 1]!.keys.some((k) => same(k, key))) index -= 1;
    const since = epochs[index]!.fromPosition;
    if (since === 0) continue; // in force since the genesis
    const rooted = newestUsableCheckpointRoot(state, key, pin) !== undefined;
    if (!rooted) missing.push({ keyId: key.keyId, since });
  }
  if (missing.length === 0) return undefined;
  const keyChangeAt = (Math.min(...missing.map((m) => m.since)) - 1) as U53;
  const names = missing.map((m) => m.keyId);
  const which = names.length === 1 ? `owner key ${names[0]} has` : `owner keys ${names.join(", ")} have`;
  return Object.freeze({
    code: "ROTATION_CHECKPOINT_MISSING" as const, keyChangeAt, keys: Object.freeze(names),
    message: `${which} no resume root since the owner keys changed at position ${keyChangeAt}: nothing since is signed by ${names.length === 1 ? "it" : "each of them"}, so an open holding ${names.length === 1 ? "that key" : "one of them"} replays the whole history and rewrites its snapshot. Run: irontrellis checkpoint create with ${names.length === 1 ? "that key" : "each of them"} signing (as the owner key, or as a co-signer with --cosign-dir <dir> when the owner policy needs more signatures)`,
  });
}

/** Known issue 22: `authorize` (a function) taken out of an options object before the rest is checked as data (`record`). */
function withAuthorize(options: unknown, optional: readonly string[]): Readonly<{ rest: Record<string, unknown>; authorize: ControlAuthorizer | undefined }> {
  requireCondition(options !== null && typeof options === "object" && !Array.isArray(options));
  const { authorize, ...others } = options as Record<string, unknown>;
  requireCondition(authorize === undefined || typeof authorize === "function");
  return { rest: record(others, [], optional), authorize: authorize as ControlAuthorizer | undefined };
}

const OPEN_STATUSES: ReadonlySet<string> = new Set(["OPEN", "OUTCOME_UNKNOWN", "DISPUTED"]);
const live = (expiresAt: U53 | undefined, notBefore: U53 | undefined, at: number): boolean =>
  (expiresAt === undefined || at < expiresAt) && (notBefore === undefined || at >= notBefore);

/** The plain-language offboarding summary: what an agent holds when it leaves and what does not follow it. */
function handoverReport(state: ReplayState, agentId: string, at: number): HandoverReport {
  const agent = state.agents.get(agentId);
  requireCondition(agent !== undefined, "INVALID_INPUT");
  const tenures = [...(state.currentTenureIdsByAgent.get(agentId) ?? [])].map((id) => state.tenures.get(id)).filter((t) => t !== undefined)
    .map((t) => Object.freeze({ roleId: t.roleId, tenureId: t.id, tenureNumber: t.tenureNumber, ...(t.successionRuleId === undefined ? {} : { successionRuleId: t.successionRuleId }) }));
  const sessions = (state.runtimeSessionIdsByAgent.get(agentId) ?? []).map((id) => state.runtimeSessions.get(id)).filter((s) => s !== undefined)
    .map((s) => Object.freeze({ sessionId: s.id, controlEpoch: s.controlEpoch, credentialKeyId: s.credentialKeyId, ...(s.expiresAt === undefined ? {} : { expiresAt: s.expiresAt }),
      current: !agent.terminated && s.controlEpoch === agent.currentControlEpoch && !sessionExpiredAt(state, s, at) })); // A-149.0
  const openDuties = [
    ...[...state.obligations.values()].filter((o) => o.performanceAssigneeId === agentId && OPEN_STATUSES.has(o.status)).map((o) => Object.freeze({
      kind: "OBLIGATION" as const, id: o.record.obligationId, status: o.status, assignee: o.performanceAssigneeId, description: o.record.description,
      deadline: o.record.deadline, sourceIntentId: o.record.sourceIntentId, successionRuleId: o.record.successionRuleId })),
    ...[...state.attemptDuties.values()].filter((d) => d.currentAssigneeId === agentId && OPEN_STATUSES.has(String(d.record.status))).map((d) => Object.freeze({
      kind: "ATTEMPT_DUTY" as const, id: d.record.dutyId, status: String(d.record.status), assignee: d.currentAssigneeId, description: String(d.record.description),
      deadline: Number(d.record.deadline), sourceIntentId: d.record.sourceIntentId })),
  ];
  const liveGrants = [], delegationsIssued = [];
  for (const a of state.authorities.values()) {
    const g = a.grant;
    if (g.kind !== "PERMISSION" || a.revocationEventId !== undefined || !live(g.constraints.expiresAt, g.constraints.notBefore, at)) continue;
    const expiry = g.constraints.expiresAt === undefined ? {} : { expiresAt: g.constraints.expiresAt };
    if (g.granteeId === agentId) liveGrants.push(Object.freeze({ authorityId: g.authorityId, grantorId: g.grantorId, rootAuthorityId: g.rootAuthorityId,
      delegated: g.parentAuthorityId !== undefined, actions: g.constraints.actions, resources: g.constraints.resources, ...expiry, followsSuccession: false as const }));
    if (g.grantorId === agentId) delegationsIssued.push(Object.freeze({ authorityId: g.authorityId, granteeId: g.granteeId, actions: g.constraints.actions, resources: g.constraints.resources, ...expiry }));
  }
  return Object.freeze({
    agent: agentId, terminated: agent.terminated, asOf: at, head: state.head, tenures, sessions, openDuties, liveGrants, delegationsIssued,
    survives: survivesState(state, { targetAgentId: agentId, evaluationTime: at, disclosure: publicQueryDisclosure("SURVIVES", state.format) }),
  });
}

// ---------------------------------------------------------------- owner key files around a rotation

/** Best effort; skipped on Windows, which cannot fsync a directory (platform.ts). */
const fsyncDirectoryOf = (path: string): void => { syncDirectorySync(dirname(path), { bestEffort: true }); };
let archiveCounter = randomInt(2 ** 40); // random, as in store.ts: never the name a killed process with this pid left
/** Writes `text` to `path` (mode 0600, temp + fsync + rename + directory fsync). */
function writePrivateAtomically(path: string, text: string): void {
  const temporary = `${path}.tmp-${process.pid}-${(archiveCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: key bytes never through a link at the name (Windows CREATE_NEW)
  try {
    writeAllSync(fd, Buffer.from(text));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try { replaceFileSync(temporary, path); } catch (error) { try { unlinkSync(temporary); } catch { /* best effort */ } throw error; }
  fsyncDirectoryOf(path);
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
      // MR-483: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides; a dangling link is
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
/**
 * Copies the key file at `from` to `<history>.owner-key.<keyId>.retired.json`
 * (mode 0600, temp + fsync + rename); a name already holding other bytes gets a
 * `-2`, `-3`… suffix, the same bytes are not written twice. Returns the path.
 */
function archiveOwnerKeyFile(from: string, historyFile: string, keyId: string): string {
  const bytes = readRegularFileSync(from);
  let target = retiredOwnerKeyPathFor(historyFile, keyId);
  for (let n = 2; presentOrRefuse(target); n += 1) {
    if (readRegularFileSync(target).equals(bytes)) return target;
    target = `${historyFile}.owner-key.${keyIdFileFragment(keyId)}-${n}.retired.json`;
  }
  const temporary = `${target}.tmp-${process.pid}-${(archiveCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600); // MR-483: key bytes never through a link at the name (Windows CREATE_NEW)
  try {
    writeAllSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try { replaceFileSync(temporary, target); } catch (error) { try { unlinkSync(temporary); } catch { /* best effort */ } throw error; }
  fsyncDirectoryOf(target);
  return target;
}

type KeyFileSettlement = Readonly<{ completed: boolean; signer?: Signer; keyFile?: string; retiredKeyFile?: string }>;

// ---------------------------------------------------------------- the prepared-rotation record (docs/reference/witness-operations.md §7.1)

/** The prepared-rotation record when it is OUTSTANDING against `state`: its staged key files are kept, whatever settles them. */
function outstandingRotation(historyFile: string, state: ReplayState): PendingRotationRecord | undefined {
  const path = pendingRotationPathFor(historyFile);
  if (!presentOrRefuse(path)) return undefined;
  const record = readPendingRotation(path);
  if (record === undefined) return undefined;
  if (record === null) throw unknownRotationRecord(path);
  return judgePendingRotation(state, record).status === "OUTSTANDING" ? record : undefined;
}
/** A record that is no longer OUTSTANDING (the rotation was appended, or the history moved on without it) is removed; one this release cannot read is kept, and refused. */
function dropSettledRecord(historyFile: string, state: ReplayState): void {
  assertRotationAuthorityAvailable(historyFile, state);
  const path = pendingRotationPathFor(historyFile);
  if (!existsSync(path)) return;
  const record = readPendingRotation(path);
  if (record === undefined) return;
  if (record === null) throw unknownRotationRecord(path);
  if (judgePendingRotation(state, record).status === "OUTSTANDING") return;
  try { removePendingRotation(path); } catch { /* next time */ }
}

/** Test-only fault injection: the named step of a two-phase rotation "crashes" (throws `RotationFault`, and nothing is cleaned up). */
export class RotationFault extends Error {}
let rotationFault: string | undefined;
/** Not exported from the package root: tests simulate a crash at one of `after-stage`, `after-record`, `after-delivery`, `after-append`, `after-owner-key-swap`. */
function setRotationFaultForTests(point: string | undefined): void {
  rotationFault = point;
}
const faultAt = (point: string): void => {
  if (rotationFault === point) { rotationFault = undefined; throw new RotationFault(`simulated crash ${point}`); }
};
/**
 * Brings the key files next to `historyFile` in line with the owner key set in
 * force after `state`'s head (crash recovery of `rotateOwnerKey`). Call it
 * under the writer lock with a fresh state. A pending key file
 * (`<history>.owner-key.pending.json`) whose key the history declares in its
 * current set means the rotation was recorded but the files were not swapped:
 * the key file is archived when its key is no longer in force and the pending
 * file takes its place. A pending key the history never declared means the
 * rotation was never recorded: it is removed. Anything else is left alone.
 */
function settleOwnerKeyFiles(historyFile: string, state: ReplayState): KeyFileSettlement | undefined {
  const pending = pendingOwnerKeyPathFor(historyFile), keyPath = ownerKeyPathFor(historyFile);
  if (!isTrellis(state.format) || !existsSync(pending)) return undefined;
  let candidate: Signer;
  try { candidate = loadOwnerKeyFile(pending); } catch { return undefined; } // unreadable: left for the operator
  const next = state.head.position + 1;
  if (ownerKeyInForce(state, next, candidate)) {
    let retiredKeyFile: string | undefined;
    if (presentOrRefuse(keyPath)) {
      let old: Signer | undefined;
      try { old = loadOwnerKeyFile(keyPath); } catch { old = undefined; }
      if (old !== undefined && ownerKeyInForce(state, next, old)) return undefined; // both in force: not a rotation this engine made
      retiredKeyFile = archiveOwnerKeyFile(keyPath, historyFile, old?.keyId ?? "unreadable");
    }
    replaceFileSync(pending, keyPath);
    fsyncDirectoryOf(keyPath);
    return Object.freeze({ completed: true, signer: candidate, keyFile: keyPath, ...(retiredKeyFile === undefined ? {} : { retiredKeyFile }) });
  }
  const declared = state.ownerKeyEpochs.some((epoch) => epoch.keys.some((key) => key.keyId === candidate.keyId || key.credential.toLowerCase() === candidate.credential.toLowerCase()));
  if (!declared) {
    // Staged by a prepared rotation that is still outstanding (docs/reference/witness-operations.md §7.1): kept, it may yet be recorded.
    const outstanding = outstandingRotation(historyFile, state);
    if (outstanding !== undefined && sameKeyMaterial(outstanding.incoming, candidate)) return undefined;
    unlinkSync(pending);
    fsyncDirectoryOf(pending);
    return Object.freeze({ completed: false });
  }
  return undefined;
}
/** Every digest any epoch of `state` committed to. */
const everCommitted = (state: ReplayState): ReadonlySet<string> => new Set(state.ownerKeyEpochs.flatMap((epoch) => epoch.nextKeyDigests ?? []));
const sameKeyMaterial = (a: Readonly<{ scheme: string; credential: string }>, b: Readonly<{ scheme: string; credential: string }>): boolean =>
  a.scheme === b.scheme && a.credential.toLowerCase() === b.credential.toLowerCase();

type NextKeyFileSettlement = Readonly<{ completed: boolean; nextKeyFile?: string }>;
/**
 * The next-key half of the crash recovery (commitments and pre-rotated rotations; call it under the writer lock with a
 * fresh state, after `settleOwnerKeyFiles`). A pending next-key file (`<history>.owner-next-key.pending.json`) whose
 * digest the owner keys in force committed to means the event was recorded but the file was not moved: it replaces
 * `<history>.owner-next-key.json` (whose key, if it was the one the rotation revealed, is by then the owner key file).
 * A pending next key no epoch ever committed to was never recorded: it is removed. Anything else is left alone, and so
 * is a next-key file that still holds a key in force the owner key file does not hold.
 */
function settleNextKeyFiles(historyFile: string, state: ReplayState): NextKeyFileSettlement | undefined {
  const pending = pendingNextOwnerKeyPathFor(historyFile), nextPath = nextOwnerKeyPathFor(historyFile);
  if (!isTrellis(state.format) || !existsSync(pending)) return undefined;
  let candidate: Signer;
  try { candidate = loadNextOwnerKeyFile(pending); } catch { return undefined; } // unreadable: left for the operator
  const digest = ownerKeyDigest(candidate);
  const current = state.ownerKeyEpochs.at(-1);
  if (current?.nextKeyDigests?.includes(digest) === true) {
    if (presentOrRefuse(nextPath)) {
      let old: Signer;
      try { old = loadNextOwnerKeyFile(nextPath); } catch { return undefined; } // unreadable: never overwritten, left for the operator
      if (!sameKeyMaterial(old, candidate)) {
        // Only a copy of a key the history declared (the key the rotation revealed, now an owner key, or a retired one) is
        // replaced; the committed next key itself and a key the history never declared are never overwritten.
        if (current.nextKeyDigests.includes(ownerKeyDigest(old))) return undefined;
        if (!state.ownerKeyEpochs.some((epoch) => epoch.keys.some((key) => sameKeyMaterial(key, old)))) return undefined;
      }
    }
    replaceFileSync(pending, nextPath);
    fsyncDirectoryOf(nextPath);
    return Object.freeze({ completed: true, nextKeyFile: nextPath });
  }
  const declared = state.ownerKeyEpochs.some((epoch) => epoch.keys.some((key) => sameKeyMaterial(key, candidate)));
  if (!everCommitted(state).has(digest) && !declared) {
    const outstanding = outstandingRotation(historyFile, state);
    if (outstanding?.nextKeyDigests?.includes(digest) === true) return undefined;
    unlinkSync(pending);
    fsyncDirectoryOf(pending);
    return Object.freeze({ completed: false });
  }
  return undefined;
}

/** Both halves of the recovery, owner key first (the next-key file may hold the key the owner key file is waiting for). */
function settleKeyFiles(historyFile: string, state: ReplayState): Readonly<{ current?: KeyFileSettlement; next?: NextKeyFileSettlement }> {
  let current: KeyFileSettlement | undefined, next: NextKeyFileSettlement | undefined;
  dropSettledRecord(historyFile, state);
  try { current = settleOwnerKeyFiles(historyFile, state); } catch { current = undefined; }
  try { next = settleNextKeyFiles(historyFile, state); } catch { next = undefined; }
  return Object.freeze({ ...(current === undefined ? {} : { current }), ...(next === undefined ? {} : { next }) });
}

/** `settleOwnerKeyFiles` (and the next-key files) under the store's writer lock; skipped (next time) when the lock is busy or anything fails. */
function settleOwnerKeyFilesLocked(store: HistoryStore, historyFile: string): KeyFileSettlement | undefined {
  if (!existsSync(pendingOwnerKeyPathFor(historyFile)) && !existsSync(pendingNextOwnerKeyPathFor(historyFile)) && !existsSync(pendingRotationPathFor(historyFile))) return undefined;
  try { return store.withExclusiveWriter(() => settleKeyFiles(historyFile, store.state()).current); } catch { return undefined; }
}

/** The next-key half alone (handles with a caller's signer never swap owner key files), under the writer lock. */
function settleNextKeyFilesLocked(store: HistoryStore, historyFile: string): undefined {
  if (!existsSync(pendingNextOwnerKeyPathFor(historyFile)) && !existsSync(pendingRotationPathFor(historyFile))) return undefined;
  try { store.withExclusiveWriter(() => { const state = store.state(); dropSettledRecord(historyFile, state); settleNextKeyFiles(historyFile, state); }); } catch { /* next time */ }
  return undefined;
}

/** The next free `owner:N` key id not in `seen`. */
export const nextFreeOwnerKeyId = (seen: ReadonlySet<string>): string => {
  let n = 1;
  for (const id of seen) {
    const match = /^owner:([1-9][0-9]{0,8})$/.exec(id);
    if (match !== null) n = Math.max(n, Number(match[1]) + 1);
  }
  while (seen.has(`owner:${n}`)) n += 1;
  return `owner:${n}`;
};

/** The next free `owner:N` key id: one past the highest N any epoch used, skipping ids already seen. */
const nextOwnerKeyId = (state: ReplayState): string => nextFreeOwnerKeyId(new Set(state.ownerKeyEpochs.flatMap((epoch) => epoch.keys.map((key) => key.keyId))));
const utf8Bytes = (text: string): number => Buffer.byteLength(text, "utf8");

// ---------------------------------------------------------------- rotation input, challenge signing, owner key status

type RotationOptions = Readonly<{
  newSigner?: Signer; nextSigner?: Signer; newNextSigner?: Signer; nextKeyFile?: string; nextKey?: boolean; keyId?: string; reason?: string; retire?: readonly string[]; emergency?: boolean;
  newNextPublicKey?: string; newNextKeyReference?: OwnerKeyReference;
  ownerPolicy?: OwnerPolicy; resetPolicy?: boolean;
  /** `commitNextKey`: keep every owner key and only add the commitment (a commitment-only rotation). Not a public option. */
  commitOnly?: true;
}>;
/** `rotateOwnerKey` / `prepareOwnerKeyRotation` input, checked before anything is read or written. */
function rotationOptions(input: OwnerKeyRotation): RotationOptions {
  requireCondition(input !== null && typeof input === "object" && !Array.isArray(input));
  const signers = ["newSigner", "nextSigner", "newNextSigner", "newNextKeyReference"] as const;
  const allowed: readonly string[] = [...signers, "keyId", "reason", "retire", "nextKeyFile", "nextKey", "emergency", "newNextPublicKey", "ownerPolicy", "resetPolicy"];
  requireCondition(Object.keys(input).every((key) => allowed.includes(key)));
  requireCondition(input.resetPolicy === undefined || typeof input.resetPolicy === "boolean");
  if (input.ownerPolicy !== undefined && input.resetPolicy === true) throw new IronTrellisError("INVALID_INPUT", false, "pass ownerPolicy or resetPolicy, not both");
  const policy = input.ownerPolicy === undefined ? undefined : capturedOwnerPolicy(input.ownerPolicy, "ownerPolicy");
  for (const key of ["newSigner", "nextSigner", "newNextSigner"] as const) requireCondition(input[key] === undefined || isSigner(input[key]));
  const r = record(Object.fromEntries(Object.entries(input).filter(([key, value]) => !(signers as readonly string[]).includes(key) && key !== "ownerPolicy" && key !== "resetPolicy" && value !== undefined)), [], ["keyId", "reason", "retire", "nextKeyFile", "nextKey", "emergency", "newNextPublicKey"]);
  let newNextPublicKey: string | undefined;
  if (r.newNextPublicKey !== undefined) {
    try { newNextPublicKey = parsePublicKey(r.newNextPublicKey as string); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, `newNextPublicKey: ${error instanceof Error ? error.message : String(error)}`); }
  }
  const newNextKeyReference = input.newNextKeyReference === undefined ? undefined : capturedReference(input.newNextKeyReference, OWNER_NEXT_KEY_REF_VERSION, "newNextKeyReference");
  if ([input.newNextSigner, newNextPublicKey, newNextKeyReference].filter((v) => v !== undefined).length > 1) {
    throw new IronTrellisError("INVALID_INPUT", false, "pass the new next key once: newNextSigner, newNextPublicKey or newNextKeyReference");
  }
  requireCondition(r.emergency === undefined || typeof r.emergency === "boolean");
  const reason = r.reason;
  // The Identifier rule (before version set 2.3) or the comment-string rule (2.3, notice-catalog ruling 1): the write is
  // replayed before it is committed, and replay applies the rule of the history's version set.
  requireCondition(reason === undefined || (typeof reason === "string" && reason.length > 0 && utf8Bytes(reason) <= 256 && !/[\u0000-\u001f\u007f]/.test(reason)) || isCommentString(reason));
  const retire = r.retire ?? "all";
  requireCondition(retire === "all" || (Array.isArray(retire) && retire.length <= 64));
  const retireList = retire === "all" ? undefined : (retire as unknown[]).map(identifier);
  requireCondition(retireList === undefined || new Set(retireList).size === retireList.length);
  const keyId = r.keyId === undefined ? undefined : identifier(r.keyId);
  const nextKeyFile = r.nextKeyFile;
  requireCondition(nextKeyFile === undefined || (typeof nextKeyFile === "string" && nextKeyFile.length > 0 && !nextKeyFile.includes("\0")));
  requireCondition(r.nextKey === undefined || typeof r.nextKey === "boolean");
  const { newSigner, nextSigner, newNextSigner } = input;
  if (newSigner !== undefined && (nextSigner !== undefined || nextKeyFile !== undefined)) throw new IronTrellisError("INVALID_INPUT", false, "newSigner cannot be combined with nextSigner or nextKeyFile: a pre-rotated rotation's new key is the committed next key");
  if (nextSigner !== undefined && nextKeyFile !== undefined) throw new IronTrellisError("INVALID_INPUT", false, "pass the committed next key once: nextSigner or nextKeyFile");
  if (r.nextKey === false && (newNextSigner !== undefined || newNextPublicKey !== undefined || newNextKeyReference !== undefined)) {
    throw new IronTrellisError("INVALID_INPUT", false, "a new next key (newNextSigner, newNextPublicKey, newNextKeyReference) cannot be combined with nextKey: false");
  }
  const fixed = newSigner ?? nextSigner;
  if (fixed !== undefined) requireCondition(keyId === undefined || keyId === fixed.keyId);
  return Object.freeze({
    ...(newSigner === undefined ? {} : { newSigner }), ...(nextSigner === undefined ? {} : { nextSigner }), ...(newNextSigner === undefined ? {} : { newNextSigner }),
    ...(nextKeyFile === undefined ? {} : { nextKeyFile: resolvePath(nextKeyFile as string) }), ...(r.nextKey === undefined ? {} : { nextKey: r.nextKey as boolean }),
    ...(keyId === undefined ? {} : { keyId }), ...(reason === undefined ? {} : { reason: reason as string }), ...(retireList === undefined ? {} : { retire: Object.freeze(retireList) }),
    ...(r.emergency === true ? { emergency: true } : {}),
    ...(newNextPublicKey === undefined ? {} : { newNextPublicKey }), ...(newNextKeyReference === undefined ? {} : { newNextKeyReference }),
    ...(policy === undefined ? {} : { ownerPolicy: policy }), ...(input.resetPolicy === true ? { resetPolicy: true } : {}),
  });
}
/** The control-authorization challenge of a format-1 control event at `previousHead` (what the owner key and a rotation's revealed keys sign). */
const controlChallenge = (state: ReplayState, event: CanonicalEvent, previousHead: HistoryHead | null): ContentHash => controlAuthorizationHash({
  domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
  previousHead: previousHead === null ? null : { hash: previousHead.hash, position: previousHead.position }, effectHash: controlEffectHash(event, state.hashAlgorithm),
}, state.hashAlgorithm);
/** Caller owner signatures `[{keyId, signature}]` (1..max), captured; their validity is the replay's (A-92.2). */
function authorizationEntries(value: unknown, max: number): readonly ControlAuthorizationEntry[] {
  requireCondition(Array.isArray(value) && value.length <= max);
  return Object.freeze((value as readonly unknown[]).map((entry) => {
    const r = record(entry, ["keyId", "signature"]);
    requireCondition(typeof r.signature === "string" && /^0x[0-9a-f]+$/.test(r.signature));
    return Object.freeze({ keyId: identifier(r.keyId), signature: r.signature as HexSignature });
  }));
}
/**
 * One co-signer's part of a two-phase control event (A-92.4): `signer` signs the prepared `/2` challenge hash. Run it
 * wherever the key is (another process, host or person); pass the entries to `submitControlEvent` or
 * `commitOwnerKeyRotation`. The signer's custody layer sees purpose `control-authorization`.
 */
export async function authorizeControlEvent(signer: Signer, prepared: Readonly<{ challengeHash: ContentHash }>, context: Readonly<{ historyId?: ContentHash }> = {}): Promise<ControlAuthorizationEntry> {
  requireCondition(isSigner(signer) && prepared !== null && typeof prepared === "object" && isContentHash(prepared.challengeHash));
  const signature = await signWith(signer, prepared.challengeHash, { purpose: "control-authorization", ...(context.historyId === undefined ? {} : { historyId: context.historyId }) } as SignContext);
  return Object.freeze({ keyId: signer.keyId, signature });
}
/** A signature by `signer` (synchronously when it can); SIGNER_FAILED / KEY_UNAVAILABLE (`signerFailure`) when it throws. */
async function signWith(signer: Signer, hash: ContentHash, context: SignContext): Promise<HexSignature> {
  try { return signer.signHashSync !== undefined ? signer.signHashSync(hash) : await signer.signHash(hash, context); } catch (error) { throw signerFailure(error); }
}

/**
 * The owner keys in force for the next event of `state`, their next-key commitment, and the key files beside
 * `historyFile` (`LocalOwner#ownerKeyStatus`; the CLI's `owner status`). Reads files, never writes. The warnings name
 * what weakens pre-rotation: no commitment, a next-key file on this host, a stale or uncommitted next-key file.
 */
export function ownerKeyStatusOf(historyFile: string, state: ReplayState): OwnerKeyStatus {
  const keyPath = ownerKeyPathFor(historyFile), nextPath = nextOwnerKeyPathFor(historyFile);
  const pending = [pendingOwnerKeyPathFor(historyFile), pendingNextOwnerKeyPathFor(historyFile)].filter((path) => existsSync(path));
  if (!isTrellis(state.format)) {
    return Object.freeze({ format: state.format, ownerKeys: [], fromPosition: 0, keyRotations: 0, commitmentRotations: 0, policyRotations: 0, ownerPolicy: null, commitment: null, ownerKeyFile: null, nextKeyFile: null, nextKeyOnHost: false, pending: [], warnings: [], custody: [], lastRecovery: null });
  }
  const next = state.head.position + 1;
  const epoch = state.ownerKeyEpochs.at(-1)!;
  let commitment: OwnerKeyStatus["commitment"] = null;
  if (epoch.nextKeyDigests !== undefined) {
    // The event that fixed it: the genesis, or the rotation that opened the epoch (keys kept: a commitment-only rotation); a
    // policy rotation (A-96) carries the commitment over unchanged, so the search goes back past policy rotations.
    const epochs = state.ownerKeyEpochs;
    let index = epochs.length - 1;
    const carried = (a: OwnerKeyEpoch, b: OwnerKeyEpoch): boolean => keepsEveryOwnerKey(a.keys, b.keys) && a.nextKeyDigests !== undefined &&
      a.nextKeyDigests.length === b.nextKeyDigests!.length && a.nextKeyDigests.every((digest) => b.nextKeyDigests!.includes(digest)) && !sameOwnerPolicy(a.policy, b.policy);
    while (index > 0 && carried(epochs[index - 1]!, epochs[index]!)) index -= 1;
    const position = epochs[index]!.fromPosition === 0 ? 0 : epochs[index]!.fromPosition - 1;
    const previous = position === 0 ? undefined : ownerKeysAt(state, position);
    const source = position === 0 ? "GENESIS" as const : keepsEveryOwnerKey(previous!, epochs[index]!.keys) ? "COMMITMENT" as const : "ROTATION" as const;
    commitment = Object.freeze({ nextKeyDigests: epoch.nextKeyDigests, eventId: state.events[position]!.id, position, source });
  }
  let nextKeyFile: OwnerKeyStatus["nextKeyFile"] = null;
  let nextKey: Signer | undefined, nextRefused = "";
  if (existsSync(nextPath)) {
    try {
      const key = loadNextOwnerKeyFile(nextPath), digest = ownerKeyDigest(key);
      const fileState: NextKeyFileState = epoch.nextKeyDigests?.includes(digest) === true ? "COMMITTED"
        : ownerKeysAt(state, next).some((k) => sameKeyMaterial(k, key)) ? "IN_FORCE"
        : state.ownerKeyEpochs.some((e) => e.keys.some((k) => sameKeyMaterial(k, key))) ? "RETIRED" : "UNCOMMITTED";
      const holder = key.custody?.holder === "reference" ? "reference" as const : "file" as const;
      nextKeyFile = Object.freeze({ path: nextPath, state: fileState, keyId: key.keyId, digest, holder, ...(key.custody?.signer === undefined ? {} : { signer: key.custody.signer }) });
      nextKey = key;
    } catch (error) {
      nextKeyFile = Object.freeze({ path: nextPath, state: "UNREADABLE" as const });
      nextRefused = refusedKeyFile(nextPath, "the private next key", error);
    }
  }
  let ownerFileKey: Signer | undefined, ownerFileUnreadable = false, ownerFileIsNext = false;
  if (existsSync(keyPath)) {
    try { ownerFileKey = loadOwnerKeyFile(keyPath); } catch (error) {
      const found = error instanceof EngineError ? (error.detail as { version?: unknown } | undefined)?.version : undefined;
      ownerFileUnreadable = true; ownerFileIsNext = found === OWNER_NEXT_KEY_VERSION || found === OWNER_NEXT_KEY_REF_VERSION;
    }
  }
  const warnings: OwnerKeyWarning[] = [];
  const warn = (code: string, message: string, path?: string): void => { warnings.push(Object.freeze({ code, message, ...(path === undefined ? {} : { path }) })); };
  if (commitment === null) {
    warn("NO_NEXT_KEY_COMMITMENT", "the owner keys in force have no next-key commitment: whoever holds the current owner key can rotate this history to a key of their choice; commit one (irontrellis owner commit-next-key: a rotation that keeps the owner keys) and keep it offline");
  }
  const sameSigner = nextKeyFile?.state === "COMMITTED" && nextKeyFile.holder === "reference" && ownerFileKey?.custody?.identity !== undefined &&
    nextKey?.custody?.identity === ownerFileKey.custody.identity;
  if (nextKeyFile !== null) {
    if (nextKeyFile.state === "COMMITTED" && nextKeyFile.holder === "reference") {
      if (sameSigner) warn("NEXT_KEY_SAME_SIGNER", `the committed next key is held by the same signer as the current owner key (${nextKey!.custody!.description}): whoever can use that signer can rotate this history; keep the next key in another signer (another agent socket, a hardware key kept offline) — pre-rotation only protects you if the next key cannot be used where the current key can`, nextPath);
    } else if (nextKeyFile.state === "COMMITTED") warn("NEXT_KEY_ON_HOST", `the next key ${nextPath} sits beside the current owner key: ${NEXT_KEY_ON_HOST_WARNING}`, nextPath);
    else if (nextKeyFile.state === "IN_FORCE") {
      // After a recovery the next-key file can be the only one here with the key in force, so no text says to remove it.
      const current = ownerFileKey !== undefined && sameKeyMaterial(ownerFileKey, nextKey!);
      warn("NEXT_KEY_STALE", current ? `${nextPath} names an owner key in force. It may be your only way to sign. Keep both files in place. Check irontrellis owner status for this history and irontrellis signer test --key current before planning any change`
        : `it may be your only way to sign: ${nextPath} names an owner key in force, and ${keyPath} ${existsSync(keyPath) ? "does not name it" : "is missing"}. Keep every key file in place. Check irontrellis owner status for this history before planning any change`, nextPath);
    }
    else if (nextKeyFile.state === "RETIRED") warn("NEXT_KEY_RETIRED", `${nextPath} holds a retired owner key: it can never rotate this history; archive it offline with the retired keys`, nextPath);
    else if (nextKeyFile.state === "UNCOMMITTED") warn("NEXT_KEY_UNCOMMITTED", `${nextPath} holds a key the owner keys in force did not commit to: it cannot rotate this history`, nextPath);
    else warn("NEXT_KEY_UNREADABLE", nextRefused, nextPath);
  }
  const unsettled = existsSync(pendingRotationPathFor(historyFile));
  for (const path of pending) warn("KEY_FILE_PENDING", `pending key file ${path}: an interrupted rotation or commitment; ${unsettled ? "keep it: irontrellis witness sync settles the key change it belongs to" : "the next open or owner write completes it or removes it"}`, path);
  // §6.5.4: under `recovery` a revealed committed next key counts toward `M_rot`, beside an owner key in force. An ATTESTED policy counts
  // it only with a statement about it.
  const policy = epoch.policy, votes = rotationThreshold(policy), digests = epoch.nextKeyDigests ?? [];
  if (policy?.recovery === "COMMITTED_NEXT_KEYS" && votes >= 2 && digests.length > 0 &&
      (!isAttestedPolicy(policy) || policy.attestations?.some((statement) => digests.includes(ownerKeyDigest(statement.subject))) === true)) {
    const both = nextKeyFile?.state === "COMMITTED" && ownerFileKey !== undefined && ownerKeysAt(state, next).some((k) => sameKeyMaterial(k, ownerFileKey!));
    warn("NEXT_KEY_SECOND_VOTE", `with committed-key recovery, count every eligible current and next key held by the same person: each is one vote in a key change, and this history asks for ${votes}. If that person meets the threshold and the other policy conditions, they can replace the other owners alone${both ? `. This account holds a current and a next key: ${keyPath} and ${nextPath}` : ""}. Keep the next keys with other people, or raise the threshold`, both ? nextPath : undefined);
  }
  const custody = custodyOf(historyFile, state, { keyPath, ownerFileKey, ownerFileUnreadable, ownerFileIsNext, nextPath, nextKeyFile, nextKey, nextRefused, sameSigner, commitment: epoch.nextKeyDigests });
  return Object.freeze({
    format: state.format, ownerKeys: ownerKeysAt(state, next), fromPosition: epoch.fromPosition,
    ...ownerKeyRotationCounts(state), ownerPolicy: epoch.policy ?? null, commitment,
    ownerKeyFile: existsSync(keyPath) ? keyPath : null, nextKeyFile, nextKeyOnHost: nextKeyFile?.state === "UNREADABLE" || (nextKeyFile?.state === "COMMITTED" && nextKeyFile.holder !== "reference"), pending: Object.freeze(pending),
    warnings: Object.freeze(warnings), custody, lastRecovery: lastRecoveryOf(state),
  });
}

/** `OwnerKeyStatus.lastRecovery`: the last epoch opened by a recovery rotation (A-110.1 `isRecovery`, structural). */
function lastRecoveryOf(state: ReplayState): OwnerKeyStatus["lastRecovery"] {
  const epochs = state.ownerKeyEpochs;
  for (let index = epochs.length - 1; index > 0; index -= 1) {
    const before = epochs[index - 1]!, after = epochs[index]!, position = after.fromPosition - 1;
    const event = state.events[position];
    if (event === undefined || !isRecoveryRotation(before, event)) continue;
    const committed = before.nextKeyDigests ?? [];
    const revealed = after.keys.filter((key) => !before.keys.some((k) => k.keyId === key.keyId) && committed.includes(ownerKeyDigest(key)));
    const revealedDigests = revealed.map((key) => ownerKeyDigest(key));
    const droppedCommitments = committed.filter((digest) => !revealedDigests.includes(digest) && after.nextKeyDigests?.includes(digest) !== true);
    return Object.freeze({ position, eventId: event.id, revealed: Object.freeze(revealed.map((key) => key.keyId)), droppedCommitments: Object.freeze(droppedCommitments) });
  }
  return null;
}

/** A key file that is here and that the loader refused (its mode, its owner, a link, not a key file): never "not on this host". */
const refusedKeyFile = (path: string, holds: string, error: unknown): string =>
  `${path} is on this host, but it was refused: ${error instanceof Error ? error.message : String(error)}. It may hold ${holds}: repair the file as said, or move it offline`;

/** `OwnerKeyStatus.custody`: one entry per owner key in force, for the next key, and per archived retired key. Files only. */
function custodyOf(historyFile: string, state: ReplayState, seen: Readonly<{
  keyPath: string; ownerFileKey: Signer | undefined; ownerFileUnreadable: boolean; ownerFileIsNext: boolean; nextPath: string; nextKeyFile: OwnerKeyStatus["nextKeyFile"]; nextKey: Signer | undefined; nextRefused: string;
  sameSigner: boolean; commitment: readonly ContentHash[] | undefined;
}>): readonly KeyCustody[] {
  const out: KeyCustody[] = [];
  const add = (entry: KeyCustody): void => { out.push(Object.freeze(entry)); };
  const next = state.head.position + 1;
  for (const key of ownerKeysAt(state, next)) {
    const file = seen.ownerFileKey !== undefined && sameKeyMaterial(seen.ownerFileKey, key) ? seen.ownerFileKey : undefined;
    if (file?.custody?.holder === "reference") {
      add({ role: "current", keyId: key.keyId, holder: "reference", signer: file.custody.signer ?? "unknown", description: file.custody.description, path: seen.keyPath, level: "OK", code: "OWNER_KEY_REFERENCE",
        message: `held by ${file.custody.description}; ${seen.keyPath} holds only a reference (no secret)` });
    } else if (file !== undefined) {
      add({ role: "current", keyId: key.keyId, holder: "file", description: `key file ${seen.keyPath}`, path: seen.keyPath, level: "WARN", code: "OWNER_KEY_FILE_ON_HOST",
        message: `the private key is in ${seen.keyPath} on this host: any process that can read it (the agent too, when it runs as this OS user) can sign as the owner; keep it in an ssh-agent, a KMS or another OS user's files (docs/CUSTODY.md)` });
    } else {
      add({ role: "current", keyId: key.keyId, holder: seen.ownerFileUnreadable ? "unreadable" : "elsewhere", level: seen.ownerFileUnreadable ? "WARN" : "OK",
        code: seen.ownerFileUnreadable ? "KEY_FILE_UNREADABLE" : "OWNER_KEY_ELSEWHERE",
        message: seen.ownerFileIsNext ? `${seen.keyPath} is a next-key file or reference, not an owner key file, so it is not used as it stands: irontrellis signer test --key current says what to do`
          : seen.ownerFileUnreadable ? `${seen.keyPath} cannot be read as an owner key file` : "no key file here holds this key (a programmatic signer, or another host)" });
    }
  }
  const nf = seen.nextKeyFile;
  if (seen.commitment === undefined) {
    add({ role: "next", holder: "none", level: "WARN", code: "NO_NEXT_KEY_COMMITMENT", message: "no next-key commitment: whoever holds the current owner key can rotate this history (irontrellis owner commit-next-key)" });
  } else if (nf?.state === "COMMITTED" && nf.holder === "reference") {
    add({ role: "next", keyId: nf.keyId!, holder: "reference", signer: nf.signer!, description: seen.nextKey!.custody!.description, path: seen.nextPath,
      level: seen.sameSigner ? "WARN" : "OK", code: seen.sameSigner ? "NEXT_KEY_SAME_SIGNER" : "NEXT_KEY_REFERENCE",
      message: seen.sameSigner ? `held by the same signer as the current owner key (${seen.nextKey!.custody!.description})` : `held by ${seen.nextKey!.custody!.description}; ${seen.nextPath} holds only a reference` });
  } else if (nf?.state === "COMMITTED") {
    add({ role: "next", keyId: nf.keyId!, holder: "file", description: `key file ${seen.nextPath}`, path: seen.nextPath, level: "WARN", code: "NEXT_KEY_ON_HOST", message: `the private next key is in ${seen.nextPath}: ${NEXT_KEY_ON_HOST_WARNING}` });
  } else if (nf?.state === "UNREADABLE") {
    add({ role: "next", holder: "unreadable", path: seen.nextPath, level: "WARN", code: "NEXT_KEY_UNREADABLE", message: seen.nextRefused });
  } else {
    add({ role: "next", holder: "public-key-only", level: "OK", code: "NEXT_KEY_OFF_HOST", message: `only the commitment (${seen.commitment.join(", ")}) is here; bring the next key's reference or key file for the rotation that reveals it` });
  }
  for (const path of retiredOwnerKeyFilesFor(historyFile)) {
    let key: Signer;
    try { key = loadOwnerKeyFile(path); } catch (error) {
      add({ role: "retired", holder: "unreadable", path, level: "WARN", code: "RETIRED_KEY_UNREADABLE", message: refusedKeyFile(path, "a retired private key", error) });
      continue;
    }
    if (!state.ownerKeyEpochs.some((epoch) => epoch.keys.some((k) => k.keyId === key.keyId && sameKeyMaterial(k, key))) || ownerKeyInForce(state, next, key)) continue;
    if (key.custody?.holder === "reference") {
      add({ role: "retired", keyId: key.keyId, holder: "reference", signer: key.custody.signer ?? "unknown", description: key.custody.description, path, level: "OK", code: "RETIRED_KEY_REFERENCE",
        message: `retired; ${path} is a reference to ${key.custody.description} (it signs rotation-head statements for witnesses that lack the rotation)` });
    } else {
      add({ role: "retired", keyId: key.keyId, holder: "file", path, level: "WARN", code: "RETIRED_KEY_FILE",
        message: `the retired private key is in ${path}: it can still sign a copy cut back before its rotation; move it offline once every bound witness recorded the rotation` });
    }
  }
  return Object.freeze(out);
}

// ---------------------------------------------------------------- the handle

/** `requireOnOpen` gate still closed: the profile is checked on the first read after `checkWitnesses()`. */
const awaitingWitnessCheck = (error: unknown): boolean =>
  error instanceof IronTrellisError && error.code === "WITNESS_UNAVAILABLE" && (error.detail as { reason?: unknown } | undefined)?.reason === "NOT_CHECKED";

/** A remote witness's finding against this copy (what `witnessRecovery` opens despite). */
const witnessFinding = (error: unknown): boolean => {
  if (!(error instanceof IronTrellisError)) return false;
  const reason = (error.detail as { reason?: unknown } | undefined)?.reason;
  return error.code === "WITNESS_SPLIT_VIEW" || (error.code === "ROLLBACK_DETECTED" && (reason === "WITNESS_AHEAD" || reason === "WITNESS_FORK"));
};
const isPrefixOf = (head: Readonly<{ hash: string; position: number }>, state: ReplayState): boolean =>
  head.position <= state.head.position && state.eventHistoryHashes[head.position] === head.hash;

/**
 * Test seam (never set in production): `"current-first"` restores the signing order of the first recovery commit (a held
 * current key signed first), so a test can show the classification guard refuses such an event before anything is signed.
 */
let recoveryOrderForTests: "revealed-first" | "current-first" = "revealed-first";
const setRecoveryOrderForTests = (order: "revealed-first" | "current-first"): void => { recoveryOrderForTests = order; };

function attach(store: HistoryStore, config: Config): LocalOwner {
  const current = (): ReplayState => currentState(store, config);
  try { current(); } catch (error) { if (!awaitingWitnessCheck(error) && !(config.witnessRecovery === true && witnessFinding(error))) throw error; }
  /**
   * A key-file signer retired by a rotation another handle recorded is replaced
   * by the key file's current key (completing a crashed rotation first), so a
   * long-lived handle keeps signing with the key in force. Caller signers
   * (`options.signer`) are never replaced.
   */
  const refreshSigner = (state: ReplayState): void => {
    if (!isTrellis(state.format) || config.signerSource !== "key-file" || config.signer === undefined) return;
    const next = state.head.position + 1;
    if (ownerKeyInForce(state, next, config.signer)) return;
    settleOwnerKeyFilesLocked(store, config.historyFile);
    let loaded: Signer;
    try { loaded = loadOwnerKeyFile(ownerKeyPathFor(config.historyFile)); } catch { return; }
    if (!ownerKeyInForce(state, next, loaded)) return; // the write then fails with CONTROL_AUTHORIZATION_INVALID
    config = Object.freeze({ ...config, signer: loaded });
    store.setSigner(loaded);
  };
  /**
   * The remote-witness check before an owner write (witnessBeforeWrite). Writes whose event data is built from the
   * current state call it BEFORE reading that state: under `requireOnOpen` the first read of a fresh process is gated
   * (NOT_CHECKED) until the witnesses were asked, and this check is what asks them. `undefined` when there is nothing to
   * wait for, and then it is not awaited: a write without remote witnesses stays synchronous up to the store lock.
   */
  const witnessChecked = (): Promise<void> | undefined => {
    // Key files staged by a prepared-rotation record the check completes or discards (docs/reference/witness-operations.md §7.1) are settled
    // before the write: moved into place when the rotation is recorded, removed when it was discarded. Only then: files a
    // caller staged with prepareOwnerKeyRotation (no record) stay until its commitOwnerKeyRotation, as before.
    const hadRecord = existsSync(pendingRotationPathFor(config.historyFile));
    const checked = witnessBeforeWrite(store);
    const staged = existsSync(pendingOwnerKeyPathFor(config.historyFile)) || existsSync(pendingNextOwnerKeyPathFor(config.historyFile));
    if (!hadRecord || !staged) return checked;
    return (checked ?? Promise.resolve()).then(() => {
      if (config.signerSource === "option") settleNextKeyFilesLocked(store, config.historyFile);
      else settleOwnerKeyFilesLocked(store, config.historyFile);
    });
  };
  const dispositionSignatureRefusal = (why: string, recovery = false, command?: string, required?: number, condition?: string) => new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
    recovery ? `Owner recovery refused. ${why}. Add --cosign-dir <private-directory> to the original irontrellis owner recover command to collect proofs from revealed keys and approvals from eligible owners. Otherwise, if enough current owners can approve an ordinary rotation, use owner rotate-key with its committed key and a compatible policy. See OPERATOR.md section 4.3.` :
    `Override refused. ${why}. Nothing was changed in the history. Use an operation-aware SDK authorizer to collect eligible owner signatures. In the CLI, ${command ? `run ${command} --cosign-dir <private-directory> with the same history and options` : "add --cosign-dir <private-directory> to the original command"}.`,
    // f22 MR-190: the count and the scope are closed detail, so an output step can say them without this message.
    { reason: "DISPOSITION_SIGNATURE_REQUIRED", ...(required === undefined ? {} : { required }), ...(condition === undefined ? {} : { condition }), scope: recovery ? "recovery" : "override", ...(command === undefined ? {} : { command }) });
  // The open disposition scope (withDisposition): the path's covered types, the ids written so far, and the record.
  /**
   * Version set 2.3, a rotation (or recovery) inside withDisposition: one OVERRIDE_DISPOSITION_RECORDED per disposition,
   * each signed by the selected keys of the new owner set (in force after the rotation) against the
   * head after the previous one, each checked on the prospective state (a quorum the new policy needs refuses here).
   */
  const rotationDispositions = async (scope: NonNullable<typeof dispositionScope>, event: CanonicalEvent, state: ReplayState, head: HistoryHead,
    signers: readonly Signer[]): Promise<Readonly<{ records: readonly CanonicalEvent[]; heads: readonly HistoryHead[]; head: HistoryHead }>> => {
    const records: CanonicalEvent[] = [];
    const heads: HistoryHead[] = [];
    let at: { state: ReplayState; head: HistoryHead } = { state, head };
    for (const d of scope.dispositions) {
      const recordEvent = newEvent(config, "OVERRIDE_DISPOSITION_RECORDED", Math.max(event.timestamp, at.head.canonicalTime), sameAppendRecordData(d, [event.id]));  // its own append only (Astra's G3 R3)
      let record: CanonicalEvent;
      try {
        const [first, ...additional] = signers;
        if (!first) throw dispositionSignatureRefusal("No recovered owner key is available");
        record = await signControl({ ...config, signer: first }, at.state, recordEvent, at.head, additional.length > 0);
        if (additional.length) {
          const challengeHash = controlChallenge(at.state, recordEvent, at.head);
          const entries: ControlAuthorizationEntry[] = [];
          for (const signer of additional) {
            entries.push(await authorizeControlEvent(signer, { challengeHash }, { historyId: at.state.eventHistoryHashes[0]! }));
          }
          record = { ...record, data: { ...record.data, [ADDITIONAL_CONTROL_AUTHORIZATIONS]: entries } };
        }
      } catch (error) {
        if (error instanceof IronTrellisError && error.code === "CONTROL_AUTHORIZATION_INVALID") throw dispositionSignatureRefusal(error.message);
        throw error;
      }
      const quorum = controlQuorumFailure(record, controlRuleAt(at.state, record, at.head.position + 1));
      if (quorum !== undefined) throw dispositionSignatureRefusal(quorum.reason);
      const after = withProspectiveEvent(at.state, record);
      if (!after.ok && after.code === "CONTROL_AUTHORIZATION_INVALID") throw dispositionSignatureRefusal(after.reason);
      if (!after.ok) throw prospectiveRefusal(at.state, record, at.head.position + 1, after);
      records.push(record);
      heads.push(after.head);
      at = { state: after.state, head: after.head };
    }
    return Object.freeze({ records: Object.freeze(records), heads: Object.freeze(heads), head: at.head });
  };
  type DispositionScope = { recoveredPolicyEncoding?: string; ownerMethod?: "commitNextKey" | "rotateOwnerKey" | "recoverOwnerKeys" | "removeWitness" | "addWitness"; registration?: { url: string; verifierKey: string; receipt?: WitnessReceipt }; dispositions: readonly SameAppendDisposition[]; types: readonly string[]; covered: string[]; recorded?: readonly string[]; plannedIds?: readonly string[];
    /** The command only records a change sealed by an earlier run: that append can't hold this override's record. */ earlierOnly?: string };
  let dispositionScope: DispositionScope | undefined;
  const rebindScope = (dispositions: readonly SameAppendDisposition[]): boolean =>
    dispositions.length === 1 &&
    ["counterparty register --allow-key-rebind", "counterparty rotate --allow-key-rebind"].includes(dispositions[0]!.path);
  const replacementScope = (dispositions: readonly SameAppendDisposition[]): boolean =>
    dispositions.every(d => d.path === "owner rotate-key --emergency" || d.path === "owner rotate-key --reset-policy");
  const commitmentScope = (dispositions: readonly SameAppendDisposition[]): boolean =>
    dispositions.every(d => d.path === "owner commit-next-key --emergency" || d.path === "owner commit-next-key --reset-policy");
  const operationCapable = (dispositions: readonly SameAppendDisposition[]): boolean =>
    config.authorize?.operationDeadline !== undefined && rebindScope(dispositions);
  const commitmentCosignersRequired = () => new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
    "This next-key commitment needs another owner signature. Pass --cosign-dir with a private directory, or configure an operation-aware SDK authorizer.",
    { reason: "COMMITMENT_COSIGNERS_REQUIRED" });
  const rebindCosignersRequired = () => new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
    "This counterparty rebind requires another owner signature. In the CLI, pass --cosign-dir with a private directory. In the SDK, configure an operation-aware authorizer.",
    { reason: "REBIND_COSIGNERS_REQUIRED" });
  // Registering, retiring and recording a counterparty leave the owner epoch in force for the entire batch.
  const counterpartyNeedsCosigner = (state: ReplayState, event: CanonicalEvent): boolean => {
    const rule = controlRuleAt(state, event, state.head.position + 1);
    const signer = requireOwnerKey(state, "counterparty rebind");
    return rule.required > 1 || !eligibleSigners(event, rule).some(key => key.counts && key.class !== "AGENT" &&
      key.keyId === signer.keyId && key.scheme === signer.scheme && key.credential === signer.credential);
  };
  const writeOwned = async (type: EventType, data: Readonly<Record<string, unknown>>, id?: string, origin?: typeof hookWrite): Promise<WriteResult> => {
    // ROADMAP 1.1(b): a handle opened with `authorize` writes a control event through prepare, one signature, the
    // authorizer (only when more signatures are needed) and submit (known issue 22's path).
    const scopedRegistration = type === "COUNTERPARTY_REGISTERED" && dispositionScope?.dispositions[0]?.path === "counterparty register --allow-key-rebind";
    if (config.authorize !== undefined && store.format === TRELLIS2_FORMAT && CONTROL_EVENT_TYPES.has(type)) {
      if (dispositionScope !== undefined && dispositionScope.types.includes(type)) {
        if (scopedRegistration) {
          const scope = dispositionScope;
          if (scope.recorded !== undefined) throw scopeAlreadyRecorded(type);
          const prepared = await prepareControl(type, wireAmounts(data), id);
          const result = await appendCounterpartyBatch(current(), prepared.previousHead, [prepared.event], scope);
          return Object.freeze({ eventId: result.eventIds[0]!, head: result.head, ...(result.attestation === undefined ? {} : { attestation: result.attestation }), ...(result.witness === undefined ? {} : { witness: result.witness }) });
        }
        throw new IronTrellisError("INVALID_INPUT", false, "This override needs an operation-aware SDK authorizer to sign the operation and disposition together. For a supported CLI override, repeat the original command with --cosign-dir <private-directory>. Nothing was written.", { reason: "COSIGNED_DISPOSITION" });
      }
      const prepared = await prepareControl(type, wireAmounts(data), id);
      return submitControlOnly(prepared, await collectAuthorizations(prepared, config.authorize, type), origin);
    }
    { const checked = witnessChecked(); if (checked !== undefined) await checked; }
    const state = current(), head = state.head;
    refreshSigner(state);
    // The clock is read after the head is taken: a competing append during the clock call surfaces as HISTORY_CONFLICT, never a stale write.
    // Format 2 (SPEC §3.3): every Amount of an owner-written event is a decimal string on the wire (a grant's caps, a budget's amounts).
    // A-22.3: a power-reducing control event is never refused for a clock behind the head: it is written at
    // `max(now, head.canonicalTime)` and the result reports CLOCK_BEHIND_HEAD with the skew. Other writes keep the format-1 engine's CLOCK_INVALID.
    const now = config.now();
    const behind = state.format === TRELLIS2_FORMAT && now < head.canonicalTime && writerExempt(POWER_REDUCING_TYPES, { type, data }, state);
    const event = newEvent(config, type, behind ? head.canonicalTime : now, state.format === TRELLIS2_FORMAT ? wireAmounts(data) : data);
    assertNoSuccessionBlock(state, { id: id ?? event.id, type, data: event.data });
    const scope = dispositionScope;
    // 4ge (Astra's G3 R2): once the scope's record is written, a further covered write would not be covered by it.
    if (scope !== undefined && scope.recorded !== undefined && scope.types.includes(type)) throw scopeAlreadyRecorded(type);
    const finalOfScope = scope !== undefined && scope.recorded === undefined && scope.types.at(-1) === type;
    // 4ge (Astra's G3 R3): a SAME_APPEND record covers only the events of the append it is written in. A covered write
    // that would be a separate, earlier append (its record coming later) is refused before anything is written.
    if (scope !== undefined && scope.types.includes(type) && !finalOfScope) {
      throw new IronTrellisError("INVALID_INPUT", false, `${type} would be appended on its own, before this override's disposition record; a SAME_APPEND record covers only its own append, so nothing was written (write the override's events in one append, for example rotateCounterparty)`, { reason: "SEPARATE_APPEND" });
    }
    if (scopedRegistration && config.authorize === undefined && controlRuleAt(state, event, head.position + 1).required > 1)
      throw rebindCosignersRequired();
    const result = finalOfScope
      ? await appendEventWithDisposition(store, config, state, id === undefined ? event : Object.freeze({ ...event, id }), head, scope.dispositions, [])
      : await appendEvent(store, config, state, id === undefined ? event : Object.freeze({ ...event, id }), head, false, undefined, undefined, origin);
    if (scope !== undefined && scope.types.includes(type)) {
      scope.covered.push(result.eventId);
      if (finalOfScope) scope.recorded = (result as WriteResult & { dispositionEventIds: readonly string[] }).dispositionEventIds;
    }
    return behind ? Object.freeze({ ...result, clock: Object.freeze({ code: "CLOCK_BEHIND_HEAD" as const, skewMs: head.canonicalTime - now }) }) : result;
  };
  /**
   * CHECKPOINT-OUTCOME-01: the automatic checkpoint after `committed` (A-46.2 / A-66.2). It never reports the committed
   * write as failed: a benign failure is CHECKPOINT_SUPPRESSED {reason} (a check still due: WITNESS_CHECK_PENDING),
   * anything else is COMMITTED_WITH_FINDING for `committed` (settleCheckpoint).
   */
  const checkpointAfterCommitted = async (committed: Readonly<{ eventId: string; head: HistoryHead }>): Promise<CheckpointSuppression | undefined> => {
    const settled = await settleCheckpoint({ eventId: committed.eventId, position: committed.head.position }, autoCheckpoint, (error) =>
      awaitingWitnessCheck(error) ? "WITNESS_CHECK_PENDING" : benignCheckpointReason(error));
    if (!isSuppression(settled)) return settled;
    return settled.reason === "WITNESS_CHECK_PENDING"
      ? Object.freeze({ ...settled, message: "Witness confirmation is required before an automatic checkpoint; run checkWitnesses()." }) : settled;
  };
  /** An owner write, followed by the automatic checkpoint the genesis policy asks for (SPEC §7.3, format 2). */
  const write = async (type: EventType, data: Readonly<Record<string, unknown>>, id?: string, origin?: typeof hookWrite): Promise<WriteResult> => {
    const result = await writeOwned(type, data, id, origin);
    // A-46.2 / A-66.2: a failed or suppressed automatic checkpoint never obscures the committed write; it is reported on it.
    const suppressed = await checkpointAfterCommitted(result);
    return suppressed === undefined ? result : Object.freeze({ ...result, checkpoint: suppressed });
  };
  // ---------------------------------------------------------------- format 2: checkpoints, budgets, counterparties (SPEC §7.3, §9.1, §11.1)
  const requireFormat2 = (what: string): void => {
    assertWritable(store);
    if (store.format !== TRELLIS2_FORMAT) throw new IronTrellisError("INVALID_INPUT", false, `${what} needs a format-2 history; this file is ${store.format ?? "empty"} (migrate it)`);
  };
  /** The `STATE_CHECKPOINT` data committing to `state` (the state before the checkpoint event), after the root self-check. */
  const checkpointData = (state: ReplayState, checkpointId: string): Readonly<Record<string, unknown>> => {
    const kept = rootAt(state, state.head.position), recomputed = stateRootOfRecords(stateRecordsOf(state));
    if (kept === undefined || kept !== recomputed.root || recomputed.count !== state.stateRecords.size) {
      throw new IronTrellisError("CHECKPOINT_MISMATCH", false, `the state root recomputed from the ${recomputed.count} records (${recomputed.root}) differs from the engine's own (${kept}); not writing a checkpoint`, { kept, recomputed: recomputed.root });
    }
    return Object.freeze({
      checkpointId, head: { hash: state.head.hash, position: state.head.position }, stateRoot: kept, recordCount: recomputed.count, derivationVersion: STATE_DERIVATION_VERSION,
      projectionHead: projectionHeadAt(state, state.head.position) ?? null,
    });
  };
  const writeCheckpoint = async (checkpointId: string | undefined, id?: string, expectedHead?: HistoryHead): Promise<CheckpointResult> => {
    { const checked = witnessChecked(); if (checked !== undefined) await checked; }
    const state = current(), head = state.head;
    if (expectedHead !== undefined && !sameHead(head, expectedHead)) throw new IronTrellisError("HISTORY_CONFLICT");
    refreshSigner(state);
    const data = checkpointData(state, checkpointId ?? `checkpoint:${head.position + 1}`);
    const event = newEvent(config, "STATE_CHECKPOINT", config.now(), data);
    const result = await appendEvent(store, config, state, id === undefined ? event : Object.freeze({ ...event, id }), head);
    return Object.freeze({ ...result, stateRoot: data.stateRoot as ContentHash, recordCount: data.recordCount as U53, projectionHead: data.projectionHead as ContentHash | null });
  };
  /**
   * SPEC §7.3 `checkpointPolicy.everyEvents`: a checkpoint once that many events were accepted since the last one (or
   * since the genesis). Checked after every owner write of this handle (events other handles appended count too).
   */
  // A-66.1: the counter is derived from the accepted history (non-checkpoint events since the latest accepted checkpoint,
  // manual, automatic or the handover seal), so a reopen recomputes it and a failed attempt never resets it; one attempt
  // per qualifying append; an automatic checkpoint never triggers another (it is not counted). Opening never appends.
  let reserveReported = false;
  const autoCheckpoint = async (): Promise<CheckpointSuppression | undefined> => {
    if (store.format !== TRELLIS2_FORMAT) return undefined;
    const state = current();
    const every = state.genesis.checkpointPolicy?.everyEvents ?? null;
    if (every === null) return undefined;
    // A history shorter than the interval cannot yet have that many non-checkpoint events. RULING-EVERYEVENTS-01: the live
    // the `#test-seams` CHECKPOINT_PLACEMENT seam's `legacy` gives the legacy writer placement (pre-rc.3; not a current writer requirement),
    // for the frozen conformance vectors only; published, the seams are inert and the current placement always holds.
    if (state.head.position + 1 < every && ownSeam(CHECKPOINT_PLACEMENT, "legacy") !== true) return undefined;
    for (let position = state.head.position; position > state.head.position - every && position >= 0; position -= 1) {
      if (state.events[position]!.type === "STATE_CHECKPOINT") return undefined;
    }
    // A-46.2 (G2): suppressed when a one-record non-control event would be refusable under A-3 step 2 after the trigger
    // (R(p) + 1 > T_R or B(p) ≥ T_B; this covers capacity() RESERVED and FULL); reported once per open.
    if (state.stateRecords.size + 1 > RESERVE_THRESHOLD_RECORDS || state.canonicalBytes >= RESERVE_THRESHOLD_BYTES) {
      if (reserveReported) return undefined;
      reserveReported = true;
      return Object.freeze({ code: "CHECKPOINT_SUPPRESSED" as const, reason: "RESERVE" as const });
    }
    // CHECKPOINT-OUTCOME-01: failures are judged by the caller (checkpointAfterCommitted → settleCheckpoint), not here.
    await writeCheckpoint(undefined);
    return undefined;
  };
  /**
   * ROTATED-RESUME-01: after a change of owner keys (rotation, recovery), one owner-signed STATE_CHECKPOINT under the new key
   * set, so the next reader that holds the new key resumes from it (addendum A-19.3 accepts only a root that key signed; every
   * earlier root is the old key's). Never fails the key change: a checkpoint this handle may not sign alone (an approval
   * policy that needs co-signers, no signer), a witness check still due, or any other failure is reported as
   * CHECKPOINT_SUPPRESSED, and `irontrellis checkpoint create` writes it later. Like every automatic checkpoint (ROADMAP
   * 1.1(b)) it never calls the handle's authorizer: it is written only if this handle's key alone meets the policy, so a
   * co-signed key change never waits on co-signers twice; the co-signed checkpoint is `checkpoint create --cosign-dir`.
   */
  const keyChangeCheckpoint = async (committed: Readonly<{ eventId: string; position: U53 }>): Promise<Readonly<{ checkpointEventId?: string; checkpoint?: CheckpointSuppression }>> => {
    if (store.format !== TRELLIS2_FORMAT) return {};
    // TEST-SEAMS-01 commit 2 (Coordinator ruling (a), 9 Nov): the conformance generator's frozen vectors predate this
    // checkpoint; with the live KEY_CHANGE seam's `skip` it is not written and is reported as suppressed (TEST_TOOLING).
    // Published, the seams are inert: no option, no environment, nothing an operator or a caller can set skips it.
    if (ownSeam(KEY_CHANGE, "skip") === true) return { checkpoint: Object.freeze({ code: "CHECKPOINT_SUPPRESSED" as const, reason: "TEST_TOOLING" as const }) };
    // CHECKPOINT-OUTCOME-01: the one checkpoint helper; the key change itself is committed and is never reported as failed.
    const settled = await settleCheckpoint(committed, async () => {
      ownSeam(KEY_CHANGE, "beforeCheckpoint")?.();
      return writeCheckpoint(undefined);
    }, (error) => awaitingWitnessCheck(error) ? "WITNESS_CHECK_PENDING" : benignCheckpointReason(error));
    if (!isSuppression(settled)) return { checkpointEventId: settled.eventId };
    return { checkpoint: settled.reason === "WITNESS_CHECK_PENDING"
      ? Object.freeze({ ...settled, message: "Witness confirmation is required before the checkpoint after an owner key change; run checkWitnesses(), then irontrellis checkpoint create." })
      : settled };
  };
  /** The key ids in force at the head now (to tell a key change from a commitment-only or policy-only rotation). */
  // One state capture; a read or safety failure (a rollback, a gated read) propagates, never turned into "no keys".
  const keyIdsNow = (): string => { const state = current(); return ownerKeysAt(state, state.head.position + 1).map((k) => k.keyId).sort().join(","); };
  const withKeyChangeCheckpoint = async <T extends Readonly<{ eventId: string; head: HistoryHead }>>(before: string, result: T): Promise<T> => {
    // CHECKPOINT-OUTCOME-01: the key change is committed; a failure reading the keys now is a finding, never a failed change.
    const now = await afterCommit({ eventId: result.eventId, position: result.head.position }, async () => keyIdsNow());
    if (now === before) return result;
    const extra = await keyChangeCheckpoint({ eventId: result.eventId, position: result.head.position });
    return Object.keys(extra).length === 0 ? result : Object.freeze({ ...result, ...extra });
  };
  /** A format-2 control effect from caller data: captured (no behaviour), Amounts normalized to strings, checked against the closed schema before any signature. */
  const controlData = (type: EventType, input: unknown, what: string): Readonly<Record<string, unknown>> => {
    const captured = captureData(input, 1024 * 1024, 4096, 16);
    requireCondition(captured !== null && typeof captured === "object" && !Array.isArray(captured));
    const data = wireAmounts(captured as Readonly<Record<string, unknown>>);
    const validation = validateEvent({ id: "event:probe", type, timestamp: 0, data }, TRELLIS2_FORMAT, 1);
    if (!validation.ok) throw new IronTrellisError("INVALID_INPUT", false, `${what}: ${validation.reason}`, { code: validation.code });
    return validation.event.data;
  };
  /** An owner-signed witness binding (`WITNESSES_BOUND` / `WITNESSES_UNBOUND`, see witness-session.ts `witnessBindingEvent`), with the policy minimum it signs. */
  const bind = async (action: WitnessBindingAction, witnesses: readonly BindingWitness[], policy: BoundPolicy, acceptedLoss?: AcceptedLossRecord,
    cosign?: Readonly<{ authorize: ControlAuthorizer; beforeSubmit?: (prepared: PreparedControlEvent) => Promise<void>; around?: Readonly<{ suspend: () => void; resume: () => void }> }>): Promise<WriteResult> => {
    const event = witnessBindingEvent({ action, witnesses, policy, ...(acceptedLoss === undefined ? {} : { acceptedLoss }) });
    if (cosign === undefined) return write(event.type, event.data);
    // Known issue 22: prepared and co-signed first; the side state the binding needs is set only once the signatures are in.
    const prepared = await prepareControl(event.type, event.data);
    const entries = await collectAuthorizations(prepared, cosign.authorize, action === "BIND" ? "binding a witness" : "unbinding a witness", cosign.around);
    if (cosign.beforeSubmit !== undefined) await cosign.beforeSubmit(prepared);
    return submitControl(prepared, entries);
  };
  /** The owner signer, only when it holds a key in force for the next event (KEY_UNAVAILABLE otherwise); nothing is written. */
  const requireOwnerKey = (state: ReplayState, what: string): Signer => {
    let signer: Signer | undefined;
    try { signer = ownerSigner(config); } catch { signer = undefined; }
    if (signer === undefined || !ownerKeyInForce(state, state.head.position + 1, signer)) {
      throw new IronTrellisError("KEY_UNAVAILABLE", false, `${what} needs the owner key in force (${ownerKeysAt(state, state.head.position + 1).map((key) => key.keyId).join(", ")}); this handle does not hold it`);
    }
    return signer;
  };
  /**
   * After a binding: submit the current head now. A pending delivery (benignWitnessDelivery: unreachable, not yet enough
   * witnesses, no key to sign the statement now) is reported on the result (`submitted: false`, `error`). Anything else,
   * a refusal, an invalid answer, rollback or split-view evidence, or an unknown failure, is thrown: the caller runs this
   * inside afterCommit, which raises it as COMMITTED_WITH_FINDING for the binding (CHECKPOINT-OUTCOME-01).
   */
  const settleWitnessChange = async (witness: StoredWitnessConfig, bound: boolean, eventId: string | undefined): Promise<WitnessChange> => {
    let error: { code: string; message: string } | undefined;
    try { await store.flush(); } catch (failure) {
      if (!benignWitnessDelivery(failure)) {
        if (failure instanceof EngineError || failure instanceof IronTrellisError) translate(failure, "READ_UNAVAILABLE");
        throw failure;
      }
      error = { code: failure instanceof EngineError || failure instanceof IronTrellisError ? failure.code : "WITNESS_UNAVAILABLE", message: failure instanceof Error ? failure.message : String(failure) };
    }
    return Object.freeze({ witness, bound, ...(eventId === undefined ? {} : { eventId }), status: store.witnessStatus(), submitted: error === undefined, ...(error === undefined ? {} : { error: Object.freeze(error) }) });
  };
  const observe = (options: ObservationOptions = {}): Observation => {
    const o = record(options, [], ["at", "expectHead"]) as ObservationOptions;
    const state = current();
    // The host clock is the default evaluation time (docs/API.md §1), read only when the caller gives no `at`.
    return Object.hasOwn(o, "at") ? observeState(state, o) : observeState(state, o, config.now());
  };
  // ---------------------------------------------------------------- A-92.4 two-phase control events (prepare, collect signatures, submit)

  /** The prepared control event at the current head; nothing is signed (`data` is already checked against the closed schema). */
  const prepareControl = async (type: EventType, data: Readonly<Record<string, unknown>>, id?: string, checkRules = true): Promise<PreparedControlEvent> => {
    { const checked = witnessChecked(); if (checked !== undefined) await checked; }
    const state = current(), head = state.head, next = head.position + 1;
    checkRecoveryPolicyWrite(state, type, data);
    // A-22.3: a power-reducing type is fixed at max(now, head time); every other type keeps CLOCK_INVALID.
    const now = config.now(), timestamp = now < head.canonicalTime && writerExempt(POWER_REDUCING_TYPES, { type, data }, state) ? head.canonicalTime : now;
    requireNotBeforeHead(timestamp, head);
    const fresh = newEvent(config, type, timestamp, data);
    const event = id === undefined ? fresh : Object.freeze({ ...fresh, id });
    // Co-signers are never asked to sign what the writer would refuse: the unsigned event is applied to a private copy
    // first (every transition rule, no signature read), and refused here as the append would refuse it. The public prepare
    // calls ask nobody themselves: they pass `checkRules` false, and the append refuses, as before.
    assertNoSuccessionBlock(state, event);
    try { assertCapacityTransition(state, [event]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
    const applied = checkRules ? applyUnsignedPreflight(forkOrReplay(state), event) : undefined;
    if (applied?.ok === false) translate(new EngineError(applied.code, `event at position ${next} rejected: ${applied.reason}`, { position: next, code: applied.code }), "TRANSITION_REJECTED");
    const rule = controlRuleAt(state, event, next);
    const challenge = controlAuthorizationChallenge({
      domain: state.genesis.domain, eventId: event.id, eventType: type, timestamp, previousHead: { hash: head.hash, position: head.position },
      effectHash: controlEffectHash(event, state.hashAlgorithm),
    });
    return Object.freeze({ event, previousHead: head, challenge, challengeHash: controlChallenge(state, event, head), required: rule.required, signers: eligibleSigners(event, rule), ...recoveryWarningOf(event) });
  };
  /** The bytes a prepared event fixes (event, previous head, challenge hash), hashed for the check after `authorize` (known issue 22). */
  const preparedDigest = (prepared: PreparedControlEvent): string =>
    createHash("sha256").update(canonicalEncode({ event: prepared.event, previousHead: prepared.previousHead, challengeHash: prepared.challengeHash, ...(prepared.operation === undefined ? {} : { operation: prepared.operation }) })).digest("hex");
  const deepFreeze = <T>(value: T): T => {
    if (value !== null && typeof value === "object" && !Object.isFrozen(value)) Object.freeze(value);
    if (value !== null && typeof value === "object") for (const inner of Object.values(value as object)) deepFreeze(inner);
    return value;
  };
  // Known issue 22 (Astra 181152Z): one lock per handle. Every async method holds it shared; removeWitness, whose witness
  // set-aside or accepted loss is per-handle state, holds it exclusively, so that state is never seen by another call.
  // An operation steps out of it only on the co-signature path (pauseOperation): in collectAuthorizations, around this
  // handle's own signature and the authorizer, and in rotationAuthorizations, around the authorizer. Every other wait
  // holds it, including a slow own signer on a single-signature write and the witnesses' network checks, so a
  // same-handle removeWitness waits for those to end (availability, not a bypass; Astra 183700Z).
  const operationLock = new OperationLock();
  const operationHolds = new AsyncLocalStorage<OperationHold>();
  writeGuards.set(store, () => {
    const hold = operationHolds.getStore();
    if (hold !== undefined && !liveHold(hold)) {
      throw new IronTrellisError("INVALID_INPUT", false, "this write was started inside an owner operation that has ended or stepped out of the handle's lock (a call left running in the background); nothing was written: await it inside the operation, or call it on its own", { reason: "OPERATION_ENDED" });
    }
  });
  /** Known issue 22 (Astra 181152Z): steps out of the calling operation's lock for a wait, lifting its witness state. */
  const pauseOperation = async (around?: Readonly<{ suspend: () => void; resume: () => void }>): Promise<OperationHold | undefined> => {
    around?.suspend();
    // A nested call steps its whole operation out (the root hold is the one that took the lock).
    const current = operationHolds.getStore(), hold = current === undefined ? undefined : rootHold(current);
    if (hold !== undefined && hold.held) { hold.held = false; operationLock.release(hold.kind); return hold; }
    return undefined;
  };
  /** Takes the lock back (waiting for other operations' sections to end) and re-applies the operation's witness state. */
  const resumeOperation = async (hold: OperationHold | undefined, around?: Readonly<{ suspend: () => void; resume: () => void }>): Promise<void> => {
    if (hold !== undefined) { await operationLock.acquire(hold.kind); hold.held = true; }
    around?.resume();
  };
  /**
   * Known issue 22, the `authorize` option: this handle signs the prepared event once, then awaits the other owners'
   * entries from `authorize` (given a deep-frozen copy) WITHOUT the writer lock (submit re-checks the head), then checks
   * that neither the prepared event nor the copy changed. Returns every entry, this handle's first.
   */
  const collectAuthorizations = async (prepared: PreparedControlEvent, authorize: ControlAuthorizer, what: string,
    around?: Readonly<{ suspend: () => void; resume: () => void }>, dispositionSigners?: readonly Signer[]): Promise<readonly ControlAuthorizationEntry[]> => {
    const state = current();
    const signer = dispositionSigners ? undefined : requireOwnerKey(state, what);
    const digest = preparedDigest(prepared);
    const copy = deepFreeze(JSON.parse(JSON.stringify(prepared)) as PreparedControlEvent);
    // Both waits, this handle's own signature (an async signer: a hardware key, a person) and the co-signers', run with
    // the per-handle state a caller needed only to prepare (witnesses set aside, a loss accepted) lifted and the handle's
    // operation lock released, so other calls on this handle meanwhile see the full witness session and are not held up.
    // Both are restored, the lock first, whatever the outcome (Astra 181152Z); the caller's own failure path then undoes
    // its state under the lock.
    const localSigns = (what !== "next-key commitment" && what !== "owner rotation") || prepared.required > 1 ||
      prepared.signers.some(key => key.keyId === signer?.keyId && key.counts && key.class === "HUMAN");
    const own: ControlAuthorizationEntry[] = [];
    let given: unknown;
    const hold = await pauseOperation(around);
    try {
      for (const key of dispositionSigners ?? (signer && localSigns ? [signer] : [])) {
        const signature = await signWith(key, prepared.challengeHash, { purpose: "control-authorization", historyId: state.eventHistoryHashes[0]! });
        own.push(Object.freeze({ keyId: key.keyId, signature }));
      }
      const counted = prepared.signers.filter(key => key.counts && own.some(entry => entry.keyId === key.keyId));
      const enough = counted.length >= prepared.required && (!dispositionSigners || counted.some(key => key.class === "HUMAN"));
      given = enough ? [] : await authorize(copy);
    } finally {
      await resumeOperation(hold, around);
    }
    if (preparedDigest(prepared) !== digest || preparedDigest(copy) !== digest) {
      throw new IronTrellisError("INVALID_INPUT", false, `${what}: the prepared event changed while the co-signatures were collected; nothing was written`, { reason: "PREPARED_EVENT_CHANGED" });
    }
    let others: readonly ControlAuthorizationEntry[];
    const maxRemote = own.length ? 63 : 64;
    try { others = authorizationEntries(given, maxRemote); } catch {
      throw new IronTrellisError("INVALID_INPUT", false, `${what}: authorize must return an array of at most ${maxRemote} { keyId, signature } entries`, { reason: "AUTHORIZE_RESULT_INVALID" });
    }
    return Object.freeze([...own, ...others.filter(entry => !own.some(local => local.keyId === entry.keyId))]);
  };
  /** Prepare every covered event and disposition before the first signature, then replay and append the signed batch. */
  const appendCounterpartyBatch = async (state: ReplayState, head: HistoryHead, events: readonly CanonicalEvent[], scope?: DispositionScope) => {
    const authorize = config.authorize;
    const markScope = (result: Awaited<ReturnType<typeof appendEventsWithDisposition>>) => {
      if (scope !== undefined) {
        scope.covered.push(...result.eventIds);
        scope.recorded = result.dispositionEventIds;
      }
      return result;
    };
    if (authorize === undefined && scope && rebindScope(scope.dispositions) &&
        events.some(event => controlRuleAt(state, event, head.position + 1).required > 1)) throw rebindCosignersRequired();
    if (authorize === undefined || (scope !== undefined && !operationCapable(scope.dispositions) &&
        events.every(event => !counterpartyNeedsCosigner(state, event)))) return markScope(await appendEventsWithDisposition(store, config, state, events, head, scope?.dispositions));
    if (scope !== undefined && !operationCapable(scope.dispositions)) throw new IronTrellisError("INVALID_INPUT", false,
      "An operation-aware authorizer is required to collect signatures for this override and its disposition.", { reason: "COSIGNED_DISPOSITION" });

    const { covered, presigned, checkAttempt } = await signControlBatch(state, head, events, authorize, "counterparty", scope);
    const result = await appendEventsWithDisposition(store, config, state, presigned, head, undefined, [], true, scope === undefined ? undefined : checkAttempt);
    return markScope({ ...result, eventIds: Object.freeze(covered), dispositionEventIds: Object.freeze(presigned.slice(events.length).map(event => event.id)) });
  };
  const signingAttempt = (head: HistoryHead, deadline?: number, monotonicDeadline?: number) => {
    // Check the absolute time before doing arithmetic. A performance.now() deadline can be fractional.
    const localEnd = deadline === undefined || !Number.isSafeInteger(deadline) ? undefined :
      monotonicDeadline === undefined ? performance.now() + Math.max(0, deadline - Date.now()) : monotonicDeadline;
    return () => {
      if (deadline !== undefined) {
        if (localEnd === undefined || !Number.isFinite(localEnd))
          throw new IronTrellisError("INVALID_INPUT", false,
            "Use a safe integer for the co-signing deadline in Unix milliseconds and a finite number for the optional monotonic deadline.",
            { reason: "COSIGN_DEADLINE_INVALID" });
        if (Date.now() >= deadline || performance.now() >= localEnd)
          throw new IronTrellisError("INVALID_INPUT", false, "The co-signing deadline passed. Review the operation again.", { reason: "COSIGN_TIMEOUT" });
      }
      const now = current().head;
      if (!sameHead(now, head)) throw new IronTrellisError("HISTORY_CONFLICT", false, `The history moved during signature collection (prepared at ${head.position}, now at ${now.position}). ${PREPARE_AGAIN}`, { prepared: head, head: now });
    };
  };
  const signControlBatch = async (state: ReplayState, head: HistoryHead, events: readonly CanonicalEvent[], authorize: ControlAuthorizer,
    what: "counterparty" | "next-key commitment" | "owner rotation" | "owner recovery" | "witness removal" | "witness addition", scope?: DispositionScope, incoming?: Signer,
    recovery?: Readonly<{ rotation: CanonicalEvent; held: readonly Signer[]; records: readonly CanonicalEvent[]; operationId: string; localDispositionKeys?: readonly Signer[]; initialRecovery?: CanonicalEvent; remoteProofs?: readonly string[] }>,
    loss?: Readonly<{ witnesses: readonly LossWitness[]; suspend: () => void; resume: () => void }>,
    witnessDisclosure?: NonNullable<AddWitnessOptions["disclosure"]>) => {
    const covered = events.map(event => event.id);
    const records = recovery?.records ?? (scope?.dispositions ?? []).map(d =>
      newEvent(config, "OVERRIDE_DISPOSITION_RECORDED", events.at(-1)!.timestamp, sameAppendRecordData(d, covered)));
    const effects = [...events, ...records];
    const operation = scope === undefined ? undefined : { operationId: recovery?.operationId ?? witnessDisclosure?.request.attemptId ?? randomUUID(), deadline: authorize.operationDeadline!, baseHead: head, effects,
      ...(loss ? { lossWitnesses: loss.witnesses } : {}),
      ...(witnessDisclosure ? { witnessDisclosure } : {}),
      ...(recovery?.initialRecovery ? { initialRecovery: recovery.initialRecovery } : {}),
      ...(recovery?.remoteProofs ? { remoteProofs: recovery.remoteProofs } : {}) };
    const around = scope === undefined ? undefined : {
      suspend: () => { loss?.suspend(); dispositionScope = undefined; },
      resume: () => { dispositionScope = scope; loss?.resume(); },
    };
    const checkAttempt = signingAttempt(head, operation?.deadline, authorize.operationMonotonicDeadline);
    checkAttempt();
    if (incoming && state.ownerKeyEpochs.at(-1)?.nextKeyDigests !== undefined) {
      const rotation = effects[0]!;
      const hold = await pauseOperation(around);
      let signature: HexSignature;
      try { signature = await signWith(incoming, controlChallenge(state, rotation, head), { purpose: "next-key-proof", historyId: state.eventHistoryHashes[0]! }); }
      finally { await resumeOperation(hold, around); }
      checkAttempt();
      effects[0] = Object.freeze({ ...rotation, data: { ...rotation.data,
        nextKeyAuthorizations: [{ keyId: incoming.keyId, scheme: incoming.scheme, signature }] } });
    }
    if (scope !== undefined) {
      scope.plannedIds = covered;
      if (what !== "counterparty") {
        const forecast = what === "owner rotation" ? ownerRotationSigningRounds : nextKeyCommitmentSigningRounds;
        if (recovery) recoveryDispositionSigningRounds(state, effects, recovery.rotation, recoveryRequester(recovery.initialRecovery ?? recovery.rotation), recovery.initialRecovery, undefined, recovery.remoteProofs);
        else if (what === "witness addition") witnessAddSigningRounds(state, effects, requireOwnerKey(state, what).keyId, undefined, witnessDisclosure);
        else if (loss) witnessLossSigningRounds(state, effects, requireOwnerKey(state, what).keyId, loss.witnesses);
        else forecast(state, effects, requireOwnerKey(state, what).keyId);
        try { assertCapacityTransition(state, effects); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
      } else {
        const preview = forkOrReplay(state);
        for (const event of effects) {
          const result = applyUnsignedPreflight(preview, event);
          if (!result.ok) throw prospectiveRefusal(preview, event, preview.head.position + 1, result);
        }
      }
    }
    const trial = forkOrReplay(state);
    const presigned: CanonicalEvent[] = [];
    const heads: HistoryHead[] = [];
    if (recovery) {
      const checked = applyEvent(trial, recovery.rotation);
      if (!checked.ok) throw prospectiveRefusal(state, recovery.rotation, head.position + 1, checked);
      presigned.push(recovery.rotation);
      heads.push(trial.head);
    }
    for (const event of effects.slice(presigned.length)) {
      checkAttempt();
      const at = trial.head, next = at.position + 1, rule = controlRuleAt(trial, event, next);
      const outgoingOnly = what === "owner rotation" && presigned.length === 0;
      const eligible = witnessDisclosure ? witnessDisclosureSigners(event, rule, witnessDisclosure.request) : eligibleSigners(event, rule);
      const signers = outgoingOnly ? eligible.filter(key => ownerKeysAt(state, head.position + 1).some(old => old.keyId === key.keyId)) : eligible;
      const prepared: PreparedControlEvent = Object.freeze({
        event, previousHead: at, required: rule.required, signers, challengeHash: controlChallenge(trial, event, at),
        challenge: controlAuthorizationChallenge({ domain: trial.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp, previousHead: { hash: at.hash, position: at.position }, effectHash: controlEffectHash(event, trial.hashAlgorithm) }),
        ...recoveryWarningOf(event),
        ...(operation === undefined ? {} : { operation: { ...operation, requestId: randomUUID(), ordinal: presigned.length + 1, signedPrefix: presigned.slice() } }),
      });
      let dispositionSigners: Signer[] | undefined;
      if (recovery) {
        dispositionSigners = recovery.localDispositionKeys ? [...recovery.localDispositionKeys] : recoveryDispositionLocalKeys(recovery.initialRecovery ?? recovery.rotation, signers, rule.required).map(id => {
          const signer = recovery.held.find(key => key.keyId === id);
          if (!signer) throw new IronTrellisError("KEY_UNAVAILABLE", false, "A planned recovery signer is unavailable.");
          return signer;
        });
      } else if (loss || what === "witness addition") {
        const requester = requireOwnerKey(state, what);
        dispositionSigners = signers.some(key => key.keyId === requester.keyId && key.counts && (rule.required > 1 || key.class === "HUMAN")) ? [requester] : [];
      } else if (incoming && presigned.length) {
        const requester = requireOwnerKey(state, what);
        dispositionSigners = rotationDispositionLocalKeys(signers, rule.required, requester.keyId, incoming.keyId)
          .map(id => id === incoming.keyId ? incoming : requester);
      }
      const entries = await collectAuthorizations(prepared, authorize, what, around, dispositionSigners);
      if (outgoingOnly && entries.some(entry => !signers.some(signer => signer.keyId === entry.keyId)))
        throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "An ordinary rotation requires signatures from the outgoing owner set.");
      const [first, ...rest] = entries;
      if (!first) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "No eligible owner signature was returned for this round.");
      const signed: CanonicalEvent = Object.freeze({ id: event.id, type: event.type, timestamp: event.timestamp,
        data: Object.freeze({ ...controlEffect(event.data), controlAuthorization: first, ...(rest.length === 0 ? {} : { [ADDITIONAL_CONTROL_AUTHORIZATIONS]: Object.freeze(rest) }) }) });
      const failure = controlSignatureFailure(signed, rule), quorum = failure === undefined ? controlQuorumFailure(signed, rule) : undefined;
      if (failure !== undefined || quorum !== undefined) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, failure ?? quorum!.reason, { required: rule.required, present: quorum?.present ?? 0 });
      const applied = applyEvent(trial, signed);
      if (!applied.ok) throw prospectiveRefusal(trial, signed, next, applied);
      presigned.push(signed);
      heads.push(trial.head);
    }
    checkAttempt();
    return { covered, presigned, heads, checkAttempt, operation };
  };
  /** The data of a policy rotation (A-96): every owner key and the commitment in force kept, the policy changed. */
  const policyRotationData = (state: ReplayState, input: OwnerPolicyRotation): Readonly<Record<string, unknown>> => {
    const r = record(input, [], ["ownerPolicy", "resetPolicy", "reason"]);
    requireCondition(r.resetPolicy === undefined || typeof r.resetPolicy === "boolean");
    const reason = r.reason ?? "owner policy rotation";
    requireCondition(typeof reason === "string" && reason.length > 0 && utf8Bytes(reason) <= 256 && !/[\u0000-\u001f\u007f]/.test(reason));
    if ((r.ownerPolicy === undefined) === (r.resetPolicy !== true)) throw new IronTrellisError("INVALID_INPUT", false, "pass the new ownerPolicy, or resetPolicy: true to return to the default {threshold: 1}");
    const next = state.head.position + 1, epoch = state.ownerKeyEpochs.at(-1)!, keys = ownerKeysAt(state, next);
    const policy = r.ownerPolicy === undefined ? undefined : capturedOwnerPolicy(r.ownerPolicy, "ownerPolicy");
    if (sameOwnerPolicy(policy, epoch.policy)) throw new IronTrellisError("INVALID_INPUT", false, "that is already the owner approval policy in force, as written; a rotation that changes nothing is refused");
    if (policy !== undefined) {
      const invalid = ownerPolicyFailure(policy, keys);
      if (invalid !== undefined) throw new IronTrellisError("INVALID_INPUT", false, invalid, { code: "EVENT_DATA_INVALID", ...ownerPolicyExcess(policy, keys) });
    }
    return Object.freeze({
      ownerKeys: keys, reason, ...(epoch.nextKeyDigests === undefined ? {} : { nextKeyDigests: epoch.nextKeyDigests }), ...(policy === undefined ? {} : { ownerPolicy: policy }),
    });
  };
  /** A-92.4 submit: the prepared event with its signatures, checked under the writer's view of the head (HISTORY_CONFLICT, then A-92.2), then appended. */
  const submitControlChecked = async (prepared: PreparedControlEvent, authorizations: readonly ControlAuthorizationEntry[], lockedPrecondition?: () => void,
    lockedAfterAppend?: (head: HistoryHead) => void, origin?: typeof hookWrite): Promise<Readonly<{ result: WriteResult; warned: Readonly<{ warning?: string }> }>> => {
    requireCondition(prepared !== null && typeof prepared === "object" && prepared.event !== null && typeof prepared.event === "object" && prepared.previousHead !== null && typeof prepared.previousHead === "object");
    const entries = authorizationEntries(authorizations, 64);
    requireCondition(entries.length >= 1);
    const type = prepared.event.type;
    requireCondition(CONTROL_EVENT_TYPES.has(type));
    // Astra-Sec 20261110T061611Z: the retention guard on this single captured type (the event below is built from it), so
    // an accessor that answers differently to the earlier check in submitControlEvent cannot pass it.
    if (type === "RECORD_RETENTION_POLICY_SET") throw retentionInactive();
    const [first, ...rest] = entries;
    const event: CanonicalEvent = Object.freeze({
      id: prepared.event.id, type, timestamp: prepared.event.timestamp,
      data: Object.freeze({ ...controlEffect(prepared.event.data), controlAuthorization: first!, ...(rest.length === 0 ? {} : { [ADDITIONAL_CONTROL_AUTHORIZATIONS]: Object.freeze(rest) }) }),
    });
    { const checked = witnessChecked(); if (checked !== undefined) await checked; }
    const state = current(), head = state.head, next = head.position + 1;
    if (!sameHead(head, prepared.previousHead)) {
      const stop = recordsStop(state, event);
      throw new IronTrellisError("HISTORY_CONFLICT", false, `the history moved since the event was prepared (prepared at ${prepared.previousHead.position}, now at ${head.position}). ${stop ? "This submission did not record the stop. " : ""}${PREPARE_AGAIN}`, { prepared: prepared.previousHead, head, ...(stop ? { stop } : {}) });
    }
    checkRecoveryPolicyWrite(state, type, event.data);
    assertNoSuccessionBlock(state, event);
    const rule = controlRuleAt(state, event, next), required = rule.required;
    const failure = controlSignatureFailure(event, rule);
    const quorum = failure === undefined ? controlQuorumFailure(event, rule) : undefined;
    if (failure !== undefined || quorum !== undefined) {
      const { signers } = controlQuorum(event, rule);
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, failure ?? quorum!.reason, { required, present: quorum?.present ?? signers.filter((signer) => signer.counts).length });
    }
    // A-119.4 writer pre-check: rule T2 (A-172.2: TRANSITION_REJECTED {reason: ATTESTATION_HORIZON, horizon}).
    const time = singleSignerTimeFailure(state, event, next, rule);
    if (time !== undefined) throw horizonRefusal(time);
    const result = await appendEvent(store, config, state, event, head, true, lockedPrecondition, lockedAfterAppend, origin);
    return Object.freeze({ result, warned: recoveryWarningOf(event) });
  };
  /** submitControlChecked without the automatic checkpoint (writeOwned's caller, write(), runs it once). */
  const submitControlOnly = async (prepared: PreparedControlEvent, authorizations: readonly ControlAuthorizationEntry[], origin?: typeof hookWrite): Promise<WriteResult> => {
    const { result, warned } = await submitControlChecked(prepared, authorizations, undefined, undefined, origin);
    return warned.warning === undefined ? result : Object.freeze({ ...result, ...warned });
  };
  /** The existing explicit checkpoint/co-sign path, optionally bound to ensure's checked head. */
  const explicitCheckpoint = async (checkpointId: string | undefined, expectedHead?: HistoryHead): Promise<CheckpointResult> => {
    if (config.authorize === undefined) return writeCheckpoint(checkpointId, undefined, expectedHead);
    { const checked = witnessChecked(); if (checked !== undefined) await checked; }
    const state = current();
    if (expectedHead !== undefined && !sameHead(state.head, expectedHead)) throw new IronTrellisError("HISTORY_CONFLICT");
    const data = checkpointData(state, checkpointId ?? `checkpoint:${state.head.position + 1}`);
    const prepared = await prepareControl("STATE_CHECKPOINT", data);
    // prepareControl may wait for witnesses: never ask co-signers for a different head than ensure judged.
    if (expectedHead !== undefined && !sameHead(prepared.previousHead, expectedHead)) throw new IronTrellisError("HISTORY_CONFLICT");
    const result = await submitControlOnly(prepared, await collectAuthorizations(prepared, config.authorize, "checkpoint"));
    return Object.freeze({ ...result, stateRoot: data.stateRoot as ContentHash, recordCount: data.recordCount as U53, projectionHead: data.projectionHead as ContentHash | null });
  };
  const submitControl = async (prepared: PreparedControlEvent, authorizations: readonly ControlAuthorizationEntry[]): Promise<WriteResult> => {
    const { result, warned } = await submitControlChecked(prepared, authorizations);
    const suppressed = await checkpointAfterCommitted(result);
    return suppressed === undefined && warned.warning === undefined ? result : Object.freeze({ ...result, ...(suppressed === undefined ? {} : { checkpoint: suppressed }), ...warned });
  };

  // ---------------------------------------------------------------- owner key rotation (prepare, commit) and next-key commitments

  /** What the handle keeps about a prepared rotation (never exposed: the prepared record is what the caller sees). */
  type RotationInternals = Readonly<{
    incoming: Signer; oldSigner: Signer; fileKey: Signer | undefined; nextNext: Signer | undefined; consumedNextFile: string | undefined; commitOnly: boolean; emergency: boolean;
    directory?: NonNullable<PendingRotationRecord["directory"]>;
    checkBeforePublication?: () => void;
    /** A recovery: the handle's signer after the commit (a key of the new set it holds), or none (the signer is left as it was). */
    recovery?: Readonly<{ signerAfter: Signer | undefined }>;
    /** Version set 2.3: the disposition this rotation carries in the same append, signed by the incoming key (withDisposition). */
    disposition?: Readonly<{ records: readonly CanonicalEvent[]; heads: readonly HistoryHead[]; head: HistoryHead }>;
  }>;
  const rotationInternals = new WeakMap<PreparedOwnerKeyRotation, RotationInternals>();
  /**
   * A prepared rotation with its co-signatures (A-92.4), under the writer lock: HISTORY_CONFLICT if the history moved, the
   * A-92.2 pre-check (CONTROL_AUTHORIZATION_INVALID `{required, present}`), and the head recomputed with the co-signatures
   * (they are part of the event). Without co-signatures the prepared rotation is returned as it is (after the same checks).
   */
  const cosignRotation = (prepared: PreparedOwnerKeyRotation, additional: readonly ControlAuthorizationEntry[]): PreparedOwnerKeyRotation => {
    const state = current(), head = state.head, next = head.position + 1;
    // A moved history: the append at `previousHead` fails with HISTORY_CONFLICT and settles the staged files (commitRotation).
    if (!sameHead(head, prepared.previousHead)) return prepared;
    if (!isFormat2(state.format)) { requireCondition(additional.length === 0); return prepared; }
    const event: CanonicalEvent = additional.length === 0 ? prepared.event
      : Object.freeze({ ...prepared.event, data: Object.freeze({ ...prepared.event.data, [ADDITIONAL_CONTROL_AUTHORIZATIONS]: Object.freeze(additional.slice()) }) });
    const quorum = controlQuorumFailure(event, controlRuleAt(state, event, next));
    if (quorum !== undefined) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, quorum.reason, { required: quorum.required, present: quorum.present });
    if (additional.length === 0) return prepared;
    const inner = rotationInternals.get(prepared);
    if (inner === undefined) throw new IronTrellisError("INVALID_INPUT", false, "not a rotation this handle prepared, or one already committed: prepare it again with prepareOwnerKeyRotation");
    const prospective = withProspectiveEvent(state, event);
    if (!prospective.ok) throw prospectiveRefusal(state, event, next, prospective);
    const cosigned: PreparedOwnerKeyRotation = Object.freeze({ ...prepared, event, head: prospective.head, fromPosition: prospective.head.position + 1 });
    rotationInternals.set(cosigned, inner);
    rotationInternals.delete(prepared);
    return cosigned;
  };
  /** Runs `body` under the writer lock; engine failures are translated (an IronTrellisError passes through). */
  type RotationWriter = Readonly<{ appendAtExpectedHead(event: CanonicalEvent, expected: HistoryHead): HistoryHead; appendAllAtExpectedHead?(events: readonly CanonicalEvent[], expected: HistoryHead): HistoryHead }>;
  const lockedRotation = async <T>(body: (writer: RotationWriter) => Promise<T>): Promise<T> => {
    let result: T, primary: unknown, failed = false;
    try {
      result = await whenWriterFree(store, () => store.withExclusiveWriter((writer) => body(writer)));
    } catch (error) { failed = true; primary = error; }
    // Astra 20261213T043836Z decision 1: the rotation's side-file records (the pending rotation and its old-key statement),
    // staged under the writer lock, are written now that it is released: an asynchronous, bounded wait, never inside history
    // exclusion. Their failure is a finding of the committed rotation; an error the body threw stays primary.
    await witnessSessionOf(store)?.alarmsSettled();
    let staged: Awaited<ReturnType<NonNullable<ReturnType<typeof witnessSessionOf>>["persistStagedRotations"]>>;
    try { staged = await witnessSessionOf(store)?.persistStagedRotations(); } catch { staged = undefined; }
    if (failed) {
      if (staged !== undefined && primary instanceof IronTrellisError) attachCleanupFailure(primary, staged.failure);
      if (primary instanceof IronTrellisError || primary instanceof RotationFault) throw primary;
      translate(primary, "WRITE_UNCONFIRMED");
    }
    if (staged !== undefined) throw committedWithFinding({ eventId: staged.eventId, position: staged.position }, "queueing the rotation and its old-key statement in the witness side file", staged.failure);
    return result!;
  };
  /** The rotation goes to every witness now, whatever the mode (docs/WITNESS.md §7); an unreachable witness keeps it first in the queue. */
  const afterRotation = async (): Promise<void> => {
    const session = witnessSessionOf(store);
    let after: Promise<void> | undefined;
    try { after = session?.active === true ? session.afterRotation() : undefined; } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    if (after !== undefined) await after.catch((error: unknown) => translate(error, "READ_UNAVAILABLE"));
  };
  /**
   * Builds, signs and checks a rotation under the writer lock (the caller holds it), staging the key files it needs as
   * pending files; nothing is appended. On any failure the files it staged are removed again.
   */
  type ApprovedRotation = Readonly<{
    scope: DispositionScope;
    batch: Awaited<ReturnType<typeof signControlBatch>>; createOwner?: (path: string) => Signer; createNext?: (path: string) => Signer;
  }>;
  const inspectRotation = (options: RotationOptions, cosigned: boolean, state: ReplayState) => {
    const historyFile = config.historyFile, keyPath = ownerKeyPathFor(historyFile), pendingPath = pendingOwnerKeyPathFor(historyFile);
    const nextPath = nextOwnerKeyPathFor(historyFile), pendingNextPath = pendingNextOwnerKeyPathFor(historyFile);
    const head = state.head, next = head.position + 1;
    if (state.format === TRELLIS2_FORMAT && !acceptsOverrideDispositions(state) &&
        (options.commitOnly === true || options.ownerPolicy?.recovery === "COMMITTED_NEXT_KEYS")) throw recoverySetupRefusal();
    const signer = ownerSigner(config);
    if (!ownerKeyInForce(state, next, signer)) {
      throw new IronTrellisError("KEY_UNAVAILABLE", false, `the owner signer's key is not an owner key in force at position ${next}; only a current owner key can rotate the owner keys`); // MR-493: no unrecorded key id
    }
    const currentKeys = ownerKeysAt(state, next);
    const commitOnly = options.commitOnly === true;
    // Format 2 (A-91, A-96.4): the policy the rotation sets. A key rotation without `ownerPolicy` returns to the default, which
    // the writer refuses for a non-default policy unless `resetPolicy`; a next-key commitment restates the policy in force.
    const inForce = ownerPolicyAt(state, next);
    if ((options.ownerPolicy !== undefined || options.resetPolicy === true) && !isFormat2(state.format)) throw new IronTrellisError("INVALID_INPUT", false, "ownerPolicy and resetPolicy need a format-2 history (A-91)");
    if (options.ownerPolicy === undefined && options.resetPolicy !== true && !commitOnly && !isDefaultOwnerPolicy(inForce)) {
      throw new IronTrellisError("INVALID_INPUT", false, "the owner keys in force have an owner approval policy, and a rotation without ownerPolicy would return it to the default {threshold: 1}: restate the policy (ownerPolicy) or pass resetPolicy: true (A-96.4)", { reason: "POLICY_RESET", ownerPolicy: inForce });
    }
    const resulting = options.ownerPolicy ?? (commitOnly && options.resetPolicy !== true ? inForce : undefined);
    if (!cosigned) assertSingleSigner(state, "OWNER_KEYS_ROTATED", signer);
    const retired = commitOnly ? [] : options.retire ?? currentKeys.map((key) => key.keyId);
    for (const keyId of retired) {
      if (!currentKeys.some((key) => key.keyId === keyId)) throw new IronTrellisError("INVALID_INPUT", false, `cannot retire ${keyId}: it is not an owner key in force (current keys: ${currentKeys.map((key) => key.keyId).join(", ")})`);
    }
    const seen = new Set(state.ownerKeyEpochs.flatMap((epoch) => epoch.keys.map((key) => key.keyId)));
    const commitment = state.ownerKeyEpochs.at(-1)!.nextKeyDigests;
    if (commitOnly && commitment !== undefined) {
      throw new IronTrellisError("TRANSITION_REJECTED", false,
        `the owner keys in force (since position ${state.ownerKeyEpochs.at(-1)!.fromPosition}) already have a next-key commitment; it cannot be replaced: only a rotation to the committed key starts a new one`, { reason: "COMMITMENT_EXISTS", nextKeyDigests: commitment });
    }
    if (commitment === undefined && (options.nextSigner !== undefined || options.nextKeyFile !== undefined)) {
      throw new IronTrellisError("INVALID_INPUT", false, "the owner keys in force have no next-key commitment to satisfy; rotate without nextKeyFile / nextSigner (a new key is generated, or pass newSigner)");
    }
    if (commitment !== undefined && options.newSigner !== undefined) {
      throw new IronTrellisError("INVALID_INPUT", false, "the owner keys in force committed to a next key (pre-rotation): the new owner key must be that key; pass nextKeyFile or nextSigner instead of newSigner");
    }
    if (commitment !== undefined && options.nextKey === false) {
      throw new IronTrellisError("INVALID_INPUT", false, "a rotation out of owner keys that committed to a next key must commit to the next key of the new set; nextKey: false is refused");
    }
    // Pre-rotation: the committed key the rotation reveals, from its next-key file or a signer.
    let revealed: Signer | undefined, source: string | undefined;
    if (commitment !== undefined) {
      if (options.nextSigner !== undefined) revealed = options.nextSigner;
      else {
        source = options.nextKeyFile ?? (presentOrRefuse(nextPath) ? nextPath : undefined);
        if (source === undefined) {
          throw new IronTrellisError("KEY_UNAVAILABLE", false,
            `the owner keys in force committed to a next key (pre-rotation) and only that key can replace them: bring its next-key file back (irontrellis owner rotate-key --next-key <file>, or nextKeyFile) or pass nextSigner; the current key alone cannot rotate`,
            { reason: "NEXT_KEY_REQUIRED", nextKeyFile: nextPath, nextKeyDigests: commitment });
        }
        try { revealed = loadNextOwnerKeyFile(source); } catch (error) {
          if (error instanceof EngineError) throw new IronTrellisError("KEY_UNAVAILABLE", false, error.message, { ...(error.detail as object | undefined), nextKeyFile: source });
          throw error;
        }
      }
      const digest = ownerKeyDigest(revealed);
      if (!commitment.includes(digest)) {
        throw new IronTrellisError("KEY_UNAVAILABLE", false,
          `${source ?? `nextSigner ${revealed.keyId}`} does not hold the next key the owner keys in force committed to (its digest ${digest} is not among ${commitment.join(", ")})`,
          { nextKeyDigests: commitment, digest, ...(source === undefined ? {} : { nextKeyFile: source }) });
      }
    }
    // A commitment-only rotation adds no key: the owner signer stands in as the "incoming" key (nothing is staged for it).
    const fixedSigner = commitOnly ? signer : options.newSigner ?? options.nextSigner;
    const proposed = revealed !== undefined && fixedSigner === undefined && !seen.has(revealed.keyId) && /^[^\u0000-\u001f\u007f]{1,128}$/.test(revealed.keyId) ? revealed.keyId : undefined;
    const keyId = fixedSigner?.keyId ?? options.keyId ?? proposed ?? nextOwnerKeyId(state);
    if (!commitOnly && seen.has(keyId)) throw new IronTrellisError("INVALID_INPUT", false, `key id ${keyId} was already used by this history; a key id is never reused`, { keyId });
    // A key file (generated, or the promoted next key) replaces `<history>.owner-key.json` unless the new key is a caller's signer.
    const replacesKeyFile = fixedSigner === undefined;
    let fileKey: Signer | undefined;
    if (presentOrRefuse(keyPath)) { try { fileKey = loadOwnerKeyFile(keyPath); } catch { fileKey = undefined; } }
    const fileKeyStays = fileKey !== undefined && ownerKeyInForce(state, next, fileKey) && !retired.includes(fileKey.keyId);
    if (replacesKeyFile && fileKeyStays) {
      throw new IronTrellisError("INVALID_INPUT", false, `the owner key file holds ${fileKey!.keyId}, which this rotation keeps in force; retire it too, or pass ${commitment === undefined ? "newSigner" : "nextSigner"} to add a key without replacing the key file`, { keyPath });
    }
    if (replacesKeyFile && presentOrRefuse(pendingPath)) {
      throw new IronTrellisError("KEY_EXISTS", false, `a pending owner key file is in the way: ${pendingPath} (left by an earlier rotation that cannot be matched to this history); move it aside, then rotate again`, { keyPath: pendingPath });
    }
    const wantsNext = options.nextKey !== false;
    const stagesNext = wantsNext && options.newNextSigner === undefined && options.newNextPublicKey === undefined;
    if (stagesNext && presentOrRefuse(pendingNextPath)) {
      throw new IronTrellisError("KEY_EXISTS", false, `a pending next-key file is in the way: ${pendingNextPath} (left by an earlier rotation or commitment that cannot be matched to this history); move it aside, then rotate again`, { keyPath: pendingNextPath });
    }
    // The fresh next key will replace `<history>.owner-next-key.json`: only a file holding the key this rotation reveals, or a
    // copy of a key the history declared, may be there; anything else (unreadable, or a key the history never declared) is refused.
    if (stagesNext && presentOrRefuse(nextPath) && source !== nextPath) {
      let there: Signer | undefined;
      try { there = loadNextOwnerKeyFile(nextPath); } catch { there = undefined; }
      const declaredCopy = there !== undefined && state.ownerKeyEpochs.some((epoch) => epoch.keys.some((key) => sameKeyMaterial(key, there!)));
      const revealedCopy = there !== undefined && revealed !== undefined && sameKeyMaterial(there, revealed);
      if (!declaredCopy && !revealedCopy) {
        throw new IronTrellisError("KEY_EXISTS", false, `a next-key file is in the way: ${nextPath} holds ${there === undefined ? "something unreadable" : "a key this history never declared nor committed to"}, and the rotation's fresh next key would replace it; move it aside, then rotate again`, { keyPath: nextPath });
      }
    }
    if (stagesNext && commitOnly && presentOrRefuse(nextPath)) {
      throw new IronTrellisError("KEY_EXISTS", false, `a next-key file is already at ${nextPath}, and the owner keys in force did not commit to it; move it aside, then commit again`, { keyPath: nextPath });
    }
    return { pendingPath, pendingNextPath, head, inForce, signer, currentKeys, commitOnly, resulting, retired, seen, revealed, source, fixedSigner, keyId, fileKey, wantsNext };
  };
  const prepareRotation = async (options: RotationOptions, cosigned = false, approved?: ApprovedRotation): Promise<PreparedOwnerKeyRotation> => {
    let state = current();
    settleKeyFiles(config.historyFile, state);
    refreshSigner(state);
    state = current();
    const { pendingPath, pendingNextPath, head, inForce, signer, currentKeys, commitOnly, resulting, retired, seen, revealed, source, fixedSigner, keyId, fileKey, wantsNext } = inspectRotation(options, cosigned, state);
    if (approved && (!dispositionScope || dispositionScope !== approved.scope || dispositionScope.recorded))
      throw new IronTrellisError("HISTORY_CONFLICT", false, "The approved rotation no longer has its original disposition scope.");
    const staged: string[] = [];
    try {
      let incoming: Signer;
      if (fixedSigner !== undefined) incoming = fixedSigner;
      else {
        try { incoming = revealed !== undefined ? promoteNextOwnerKeyFile(source!, pendingPath, keyId) : approved?.createOwner ? approved.createOwner(pendingPath) : createOwnerKeyFile(pendingPath, keyId); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
        staged.push(pendingPath);
        fsyncDirectoryOf(pendingPath);
      }
      let nextNext: Signer | undefined;
      if (wantsNext) {
        const proposedNextId = nextFreeOwnerKeyId(new Set([...seen, keyId]));
        if (options.newNextSigner !== undefined) nextNext = options.newNextSigner;
        else if (options.newNextPublicKey !== undefined) nextNext = publicKeySigner(options.newNextPublicKey, proposedNextId);
        else {
          try {
            nextNext = options.newNextKeyReference !== undefined ? writeKeyReferenceFile(pendingNextPath, options.newNextKeyReference) : approved?.createNext ? approved.createNext(pendingNextPath) : createNextOwnerKeyFile(pendingNextPath, proposedNextId);
          } catch (error) { translate(error, "READ_UNAVAILABLE"); }
          staged.push(pendingNextPath);
        }
        if (sameKeyMaterial(nextNext, incoming) || state.ownerKeyEpochs.some((epoch) => epoch.keys.some((key) => sameKeyMaterial(key, nextNext!)))) {
          throw new IronTrellisError("INVALID_INPUT", false, "the next key must be a new key: not the new owner key, and no key this history declared");
        }
      }
      const ownerKeys: readonly OwnerKey[] = commitOnly ? currentKeys : Object.freeze([
        ...currentKeys.filter((key) => !retired.includes(key.keyId)),
        Object.freeze({ keyId: incoming.keyId, scheme: incoming.scheme, credential: incoming.credential }),
      ]);
      const nextKeyDigests = nextNext === undefined ? undefined : Object.freeze([ownerKeyDigest(nextNext)]);
      if (resulting !== undefined) {
        const invalid = ownerPolicyFailure(resulting, ownerKeys);
        if (invalid !== undefined) throw new IronTrellisError("INVALID_INPUT", false, invalid, { code: "EVENT_DATA_INVALID", ...ownerPolicyExcess(resulting, ownerKeys) });
      }
      const data = {
        ownerKeys, ...(options.reason === undefined ? {} : { reason: options.reason }), ...(nextKeyDigests === undefined ? {} : { nextKeyDigests }),
        ...(resulting === undefined ? {} : { ownerPolicy: resulting }),
      };
      const frozen = approved?.batch.presigned[0];
      if (frozen && canonicalEncode(data) !== canonicalEncode(signedControlEffect(frozen.data)))
        throw new IronTrellisError("HISTORY_CONFLICT", false, "The rotation keys or policy changed during approval.");
      const unsigned = frozen ?? newEvent(config, "OWNER_KEYS_ROTATED", config.now(), data);
      requireNotBeforeHead(unsigned.timestamp, head);
      try { assertCapacityTransition(state, [unsigned]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
      const signing = frozen ?? signControl(config, state, unsigned, head, true);
      let event = signing instanceof Promise ? await signing : signing;
      if (revealed !== undefined && !approved) {
        // Proof of possession: the revealed key signs the same control-authorization challenge (it binds the whole event but these signatures).
        const proof = await signWith(revealed, controlChallenge(state, event, head), { purpose: "next-key-proof", historyId: state.eventHistoryHashes[0]! });
        event = Object.freeze({
          id: event.id, type: event.type, timestamp: event.timestamp,
          data: Object.freeze({ ...event.data, nextKeyAuthorizations: Object.freeze([Object.freeze({ keyId: incoming.keyId, scheme: incoming.scheme, signature: proof })]) }),
        });
      }
      // The head the history will have, computed in memory with the store's history hasher (and every replay rule checked; with
      // co-signatures to collect, every rule but the quorum, which the commit checks with them: A-92.4).
      const required = isFormat2(state.format) ? effectiveThreshold(inForce, "OWNER_KEYS_ROTATED") : 1;
      const prospective = withProspectiveEvent(state, event, undefined, { deferQuorum: !approved && required > 1 });
      if (!prospective.ok) throw prospectiveRefusal(state, event, head.position + 1, prospective);
      const challenge = controlAuthorizationChallenge({
        domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
        previousHead: { hash: head.hash, position: head.position }, effectHash: controlEffectHash(event, state.hashAlgorithm),
      });
      const prepared: PreparedOwnerKeyRotation = Object.freeze({
        event, previousHead: head, head: prospective.head, ownerKeys, keyId: incoming.keyId, retired: Object.freeze(retired.slice()), fromPosition: prospective.head.position + 1,
        preRotated: revealed !== undefined, ...(nextKeyDigests === undefined ? {} : { nextKeyDigests }), signedBy: signer.keyId,
        required, challenge, challengeHash: controlChallenge(state, event, head),
        files: Object.freeze({
          ...(staged.includes(pendingPath) ? { pendingKeyFile: pendingPath } : {}), ...(staged.includes(pendingNextPath) ? { pendingNextKeyFile: pendingNextPath } : {}),
          ...(source === undefined ? {} : { nextKeySource: source }),
        }),
      });
      // Version set 2.3, inside withDisposition: the disposition rides in the same append, signed by the INCOMING key
      // (the new set governs from the rotation's position + 1) against the rotation's head.
      let disposition: Readonly<{ records: readonly CanonicalEvent[]; heads: readonly HistoryHead[]; head: HistoryHead }> | undefined;
      const scope = dispositionScope;
      if (scope !== undefined && scope.recorded !== undefined && scope.types.includes("OWNER_KEYS_ROTATED")) throw scopeAlreadyRecorded("OWNER_KEYS_ROTATED");
      if (scope !== undefined && scope.recorded === undefined && scope.types.at(-1) === "OWNER_KEYS_ROTATED") {
        if (!prospective.ok) throw new IronTrellisError("INVALID_INPUT", false, "unreachable: the rotation was not checked");
        if (approved) {
          const records = approved.batch.presigned.slice(1), heads = approved.batch.heads.slice(1);
          disposition = { records, heads, head: heads.at(-1)! };
        } else {
          if (cosigned || required > 1) throw dispositionSignatureRefusal("The rotation requires a co-signed append");
          disposition = await rotationDispositions(scope, event, prospective.state, prospective.head, [incoming]);
        }
      }
      approved?.batch.checkAttempt();
      rotationInternals.set(prepared, Object.freeze({
        ...(approved ? { checkBeforePublication: approved.batch.checkAttempt, directory: {
          operationId: approved.batch.operation!.operationId, deadline: approved.batch.operation!.deadline, witnesses: directoryWitnessSet(state),
        } } : {}), incoming, oldSigner: signer, fileKey, nextNext, consumedNextFile: source, commitOnly, emergency: options.emergency === true, ...(disposition === undefined ? {} : { disposition }) }));
      return prepared;
    } catch (error) {
      for (const file of staged) { try { unlinkSync(file); } catch { /* already gone */ } }
      if (staged.length > 0) fsyncDirectoryOf(staged[0]!);
      throw error;
    }
  };
  /** KEY_UNAVAILABLE, and the prepared rotation is spent, unless its staged key files still hold the prepared keys. */
  const requireStagedKeys = (prepared: PreparedOwnerKeyRotation, inner: RotationInternals): void => {
    const { pendingKeyFile, pendingNextKeyFile } = prepared.files;
    // The staged files must still hold the prepared keys: an open elsewhere removes pending key files no epoch declares yet.
    const stagedHolds = (path: string, load: (path: string) => Signer, key: Signer | undefined): boolean => {
      try { return key !== undefined && sameKeyMaterial(load(path), key); } catch { return false; }
    };
    if ((pendingKeyFile !== undefined && !stagedHolds(pendingKeyFile, loadOwnerKeyFile, inner.incoming)) ||
        (pendingNextKeyFile !== undefined && !stagedHolds(pendingNextKeyFile, loadNextOwnerKeyFile, inner.nextNext))) {
      rotationInternals.delete(prepared);
      throw new IronTrellisError("KEY_UNAVAILABLE", false, "a key file this rotation staged is gone or was changed (another process settled it); nothing was recorded: prepare the rotation again, and keep other programs from opening this history for writing until it is committed", { files: prepared.files });
    }
  };
  /**
   * Records a prepared rotation under the writer lock (the caller holds it): the staged key files are checked, exactly
   * `prepared.event` is appended at `prepared.previousHead`, the recorded head must equal `prepared.head`, the witness
   * hand-off is signed with the old key, then the key files are swapped (owner key first, then the next key).
   */
  const commitRotation = async (writer: RotationWriter, prepared: PreparedOwnerKeyRotation, sealed?: PendingRotationRecord): Promise<OwnerKeyRotationResult> => {
    const inner = rotationInternals.get(prepared);
    if (inner === undefined) throw new IronTrellisError("INVALID_INPUT", false, "not a rotation this handle prepared, or one already committed: prepare it again with prepareOwnerKeyRotation");
    rotationInternals.delete(prepared);
    const historyFile = config.historyFile, keyPath = ownerKeyPathFor(historyFile), nextPath = nextOwnerKeyPathFor(historyFile);
    const { pendingKeyFile, pendingNextKeyFile } = prepared.files;
    requireStagedKeys(prepared, inner);
    let rotationHead: HistoryHead;
    const session = witnessSessionOf(store);
    try {
      // Past the ROTATION_PENDING guard: this is the prepared rotation's own append (docs/reference/witness-operations.md §7.1).
      const withRecord = inner.disposition;
      const append = (): HistoryHead => {
        if (!sealed) inner.checkBeforePublication?.();
        if (withRecord === undefined) return writer.appendAtExpectedHead(prepared.event, prepared.previousHead);
        if (writer.appendAllAtExpectedHead === undefined) throw new IronTrellisError("INVALID_INPUT", false, "this store cannot append a rotation and its disposition in one append; nothing was written");
        const finalHead = writer.appendAllAtExpectedHead([prepared.event, ...withRecord.records], prepared.previousHead);
        if (finalHead.hash !== withRecord.head.hash || finalHead.position !== withRecord.head.position) {
          throw new IronTrellisError("WRITE_UNCONFIRMED", true, `the recorded head after the rotation's disposition (position ${finalHead.position}) is not the prepared one (position ${withRecord.head.position})`, { recorded: finalHead, prepared: withRecord.head });
        }
        return prepared.head;   // the rotation's own head: what the checks and the witness statement below are about
      };
      const publish = sealed ? () => withRotationPublication(store, sealed, append) : append;
      try { rotationHead = session === undefined ? publish() : session.allowingPending(publish); } catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
      if (withRecord !== undefined && dispositionScope !== undefined) {
        dispositionScope.covered.push(prepared.event.id);
        dispositionScope.recorded = withRecord.records.map((r) => r.id);
      }
    } catch (error) {
      // Not recorded (or not known to be): staged keys the history does not declare are removed, never adopted.
      try { settleKeyFiles(historyFile, current()); } catch { /* the next open settles it */ }
      throw error;
    }
    if (rotationHead.hash !== prepared.head.hash || rotationHead.position !== prepared.head.position || rotationHead.canonicalTime !== prepared.head.canonicalTime) {
      throw new IronTrellisError("WRITE_UNCONFIRMED", true, `the recorded rotation head (position ${rotationHead.position}, ${rotationHead.hash}) is not the prepared head (position ${prepared.head.position}, ${prepared.head.hash})`, { recorded: rotationHead, prepared: prepared.head });
    }
    faultAt("after-append");
    let rotationSideFile: EngineError | undefined;
    // Remote witnesses (docs/WITNESS.md §7): while the old key is still held, sign the statement for the rotation head with it
    // and persist it with the rotation in the side file, BEFORE the key files are swapped. A crash before this point is
    // recovered from the archived key file; the submission itself happens after the swap (sync mode) or in the worker.
    // The bound witnesses that already recorded it (two-phase rotation) are learned first.
    if (session?.active === true) session.commitDelivered();
    if (session?.active === true) {
      // Q2: the side-file part is required (a finding of the committed rotation, raised once the key files are settled below);
      // a failed signature alone stays recoverable from the archived key file.
      try { await session.recordRotation({ rotation: prepared.event, previousHead: prepared.previousHead, rotationHead, oldSigner: inner.oldSigner }); } catch (error) { if (isRequiredSideFileFailure(error)) rotationSideFile = error; }
    }
    const after = current();
    dropSettledRecord(historyFile, after);
    // Files: a staged owner key moves into place (the retired key file is archived first); with a caller's signer a retired key file is archived away.
    let keyFile: string | undefined, retiredKeyFile: string | undefined, nextKeyFile: string | undefined;
    if (pendingKeyFile !== undefined) {
      let settled: KeyFileSettlement | undefined;
      try { settled = settleOwnerKeyFiles(historyFile, after); } catch { settled = undefined; }
      keyFile = settled?.completed === true ? keyPath : pendingKeyFile;
      retiredKeyFile = settled?.retiredKeyFile;
      faultAt("after-owner-key-swap");
    } else if (inner.fileKey !== undefined && !ownerKeyInForce(after, rotationHead.position + 1, inner.fileKey)) {
      try {
        retiredKeyFile = archiveOwnerKeyFile(keyPath, historyFile, inner.fileKey.keyId);
        unlinkSync(keyPath);
        fsyncDirectoryOf(keyPath);
      } catch { /* left in place: a retired key cannot sign anything this history accepts */ }
    }
    if (pendingNextKeyFile !== undefined) {
      let settled: NextKeyFileSettlement | undefined;
      try { settled = settleNextKeyFiles(historyFile, after); } catch { settled = undefined; }
      nextKeyFile = settled?.completed === true ? nextPath : pendingNextKeyFile;
    } else if (inner.consumedNextFile === nextPath && existsSync(nextPath)) {
      // The revealed key's next-key file now duplicates the owner key file (no new next-key file replaced it): removed once the owner key file holds the key.
      try {
        if (sameKeyMaterial(loadNextOwnerKeyFile(nextPath), inner.incoming) && sameKeyMaterial(loadOwnerKeyFile(keyPath), inner.incoming)) { unlinkSync(nextPath); fsyncDirectoryOf(nextPath); }
      } catch { /* left: owner status reports it */ }
    }
    // Q2: the rotation is committed; the side file's failure is its finding (key files and signer are settled first).
    const sideFileFinding = rotationSideFile;
    // A commitment-only rotation keeps the signer (and where it comes from); any other rotation signs with the new key from now on.
    if (inner.recovery !== undefined) {
      // A recovery stages no key file: the handle signs on with a key of the new set it holds, if any.
      const after = inner.recovery.signerAfter;
      if (after !== undefined) { config = Object.freeze({ ...config, signer: after, signerSource: "option" as const }); store.setSigner(after); }
    } else if (!inner.commitOnly) {
      config = Object.freeze({ ...config, signer: inner.incoming, signerSource: pendingKeyFile === undefined ? "option" as const : "key-file" as const });
      store.setSigner(inner.incoming);
    }
    if (sideFileFinding !== undefined) throw committedWithFinding({ eventId: prepared.event.id, position: rotationHead.position as U53 }, "queueing the rotation and its old-key statement in the witness side file", sideFileFinding);
    return Object.freeze({
      eventId: prepared.event.id, head: rotationHead, keyId: inner.incoming.keyId, ownerKeys: prepared.ownerKeys, retired: prepared.retired, fromPosition: rotationHead.position + 1,
      ...(keyFile === undefined ? {} : { keyFile }), ...(retiredKeyFile === undefined ? {} : { retiredKeyFile }),
      preRotated: prepared.preRotated, ...(prepared.nextKeyDigests === undefined ? {} : { nextKeyDigests: prepared.nextKeyDigests }), ...(nextKeyFile === undefined ? {} : { nextKeyFile }),
      ...(inner.nextNext === undefined ? {} : { nextKeyId: inner.nextNext.keyId }), ...(inner.commitOnly ? { commitmentOnly: true } : {}),
    });
  };

  // ---------------------------------------------------------------- two-phase rotation (docs/reference/witness-operations.md §7.1) and key-event bundles (§7.3)

  /** Whether a bound witness this process asked has not recorded a rotation of the history (the "rotation incomplete" state). */
  const incompleteOf = (): Readonly<{ rotationIncomplete?: boolean }> => {
    let status: WitnessStatusReport | undefined;
    try { status = store.witnessStatus(); } catch { status = undefined; }
    // Not confirmed by a bound witness (it lacks the rotation, or was not reached) counts as incomplete.
    return status === undefined || status.bound.length === 0 ? {} : { rotationIncomplete: status.witnesses.some((w) => w.bound && w.pendingRotations !== 0) };
  };

  /**
   * Resolves a leftover prepared rotation (`<history>.rotation.pending.json`): the witnesses are asked; a witness that holds
   * its head makes the store append it (then the key files are settled); one that no bound witness holds is delivered again
   * and discarded only when each refuses it (its staged key files go with the next settle). Returns the record while it
   * stays OUTSTANDING (a bound witness has not decided it), else `undefined`.
   */
  const resolveLeftoverRotation = async (): Promise<PendingRotationRecord | undefined> => {
    const path = pendingRotationPathFor(config.historyFile);
    if (!pendingRotationRecordPresent(path)) return undefined; // MR-477: a record that cannot be examined refuses, never "none"
    const session = witnessSessionOf(store);
    let status: Awaited<ReturnType<NonNullable<typeof session>["resolvePending"]>> | "UNRESOLVED" = "UNRESOLVED";
    try { status = session === undefined ? "UNRESOLVED" : await session.resolvePending(); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    try {
      store.withExclusiveWriter(() => { settleKeyFiles(config.historyFile, current()); });
    } catch { /* the next open settles it */ }
    refreshSigner(current());
    if (status !== "UNRESOLVED") return undefined;
    return outstandingRotation(config.historyFile, current());
  };

  /** The detail of a refusal for a prepared rotation that is still outstanding: where it is, and a new key file that holds it up. */
  /** For the text of a refusal about an unfinished key change: no owner key in force is held here, so `--emergency` can't record the prepared change. */
  const withoutOwnerKey = (): Readonly<{ noOwnerKey?: true }> => {
    const state = current();
    let own: Signer | undefined;
    try { own = ownerSigner(config); } catch { own = undefined; }
    return own !== undefined && ownerKeyInForce(state, state.head.position + 1, own) ? {} : { noOwnerKey: true };
  };
  const leftoverDetail = (record: PendingRotationRecord): Readonly<Record<string, unknown>> => {
    const keys = pendingRotationKeysProblem(config.historyFile, record);
    return { reason: "ROTATION_PENDING", position: record.head.position, pendingPath: pendingRotationPathFor(config.historyFile), ...(keys === undefined ? {} : { keyFile: keys.path, keyFileGone: keys.gone }), ...witnessSessionOf(store)?.undecidedAbout(record), ...keyChangeSignatures(current()), ...withoutOwnerKey() };
  };

  /**
   * `--emergency` while a prepared rotation is outstanding and its outcome at a bound witness is unknown: that prepared
   * rotation is recorded now (it may already be at a witness, so no other rotation may take its place). Only a record
   * whose new owner key this handle holds (its staged key file, or the caller's signer) is recorded; nothing is signed
   * anew but the pinned head.
   */
  const recordOutstanding = async (record: PendingRotationRecord, options: RotationOptions): Promise<OwnerKeyRotationResult> => {
    const staged = (() => { try { return loadOwnerKeyFile(pendingOwnerKeyPathFor(config.historyFile)); } catch { return undefined; } })();
    const given = options.newSigner ?? options.nextSigner;
    // A commitment-only rotation's "incoming" key is the owner key in force, which this handle signs with.
    const keeping = keepsEveryOwnerKey(ownerKeysAt(current(), record.previousHead.position + 1), (record.event.data.ownerKeys ?? []) as readonly OwnerKey[]);
    const own = keeping ? (() => { try { return ownerSigner(config); } catch { return undefined; } })() : undefined;
    const incoming = [staged, given, own].find((signer) => signer !== undefined && sameKeyMaterial(signer, record.incoming) && signer.keyId === record.incoming.keyId);
    if (incoming === undefined) {
      throw new IronTrellisError("KEY_UNAVAILABLE", false,
        `a prepared owner key rotation (position ${record.head.position}) is outstanding, but this handle does not hold its new owner key ${record.incoming.keyId} (its staged key file is gone and no matching signer was given); resolve it when the witnesses answer, or remove ${pendingRotationPathFor(config.historyFile)} deliberately once you know no witness holds its head`,
        { position: record.head.position });
    }
    const session = witnessSessionOf(store);
    const oldSigner = ownerSigner(config);
    let outstandingSideFile: EngineError | undefined;
    const head = await lockedRotation(async (writer) => {
      const state = current();
      if (judgePendingRotation(state, record).status !== "OUTSTANDING") throw new IronTrellisError("HISTORY_CONFLICT", false, "the prepared rotation is no longer outstanding; rotate again");
      let recorded: HistoryHead;
      const events = pendingRotationBatch(state, record);
      const append = (): HistoryHead => {
        if (events.length === 1) return writer.appendAtExpectedHead(record.event, record.previousHead);
        if (writer.appendAllAtExpectedHead === undefined) throw new IronTrellisError("INVALID_INPUT", false, "This store cannot append a sealed rotation batch.");
        return writer.appendAllAtExpectedHead(events, record.previousHead);
      };
      // A batch sealed for a file of its own is recorded there (its publication), never in place: the record names that file.
      const publish = (): HistoryHead => withRotationPublication(store, record, append);
      try { recorded = session === undefined ? publish() : session.allowingPending(publish); } catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
      if (!sameHead(recorded, record.finalHead ?? record.head)) throw new IronTrellisError("WRITE_UNCONFIRMED", true, "The recorded batch head differs from the sealed head.");
      if (session?.active === true) {
        try { await session.recordRotation({ rotation: record.event, previousHead: record.previousHead, rotationHead: record.head, oldSigner }); } catch (error) { if (isRequiredSideFileFailure(error)) outstandingSideFile = error; /* else: the archived key file signs it later */ }
      }
      settleKeyFiles(config.historyFile, current());
      return record.head;
    });
    // CHECKPOINT-OUTCOME-01: the rotation is committed from here.
    const committed = { eventId: record.event.id, position: head.position as U53 };
    return afterCommit(committed, async () => {
      if (outstandingSideFile !== undefined) throw outstandingSideFile; // Q2: a finding of the committed rotation
      await attested(store).catch(() => undefined); // judged by settleAfterAppend below
      refreshSigner(current());
      if (given !== undefined && !keeping) { config = Object.freeze({ ...config, signer: given, signerSource: "option" as const }); store.setSigner(given); }
      const state = current(), ownerKeys = ownerKeysAt(state, head.position + 1);
      const retired = ownerKeysAt(state, head.position).filter((key) => !ownerKeys.some((k) => k.keyId === key.keyId)).map((key) => key.keyId);
      const bundled = await writeBundleReported(head.position, record.statement);
      const outcome = await settleAfterAppend(store, committed, () => afterRotation());
      return withOutcome(Object.freeze({
        eventId: record.event.id, head, keyId: record.incoming.keyId, ownerKeys, retired: Object.freeze(retired), fromPosition: head.position + 1,
        preRotated: record.event.data.nextKeyAuthorizations !== undefined, ...(record.nextKeyDigests === undefined ? {} : { nextKeyDigests: record.nextKeyDigests }),
        ...(keeping ? { commitmentOnly: true } : {}), emergency: true, ...bundled, ...incompleteOf(),
      }), outcome);
    });
  };

  /**
   * The two-phase rotation (docs/reference/witness-operations.md §7.1), the default when the history binds remote witnesses:
   *  1. flush, and require every bound witness's verified latest head to be the local head r - 1;
   *  2. under the writer lock: prepare the rotation in memory (key files staged), sign the old-key statement for head r,
   *     persist the prepared-rotation record;
   *  3. hand statement and rotation to every bound witness (`POST …/key-events`, still under the lock);
   *  4. none accepted: abort (nothing appended, staged files and record removed, WITNESS_UNAVAILABLE); an unknown outcome
   *     keeps the record (the next owner command resolves it); otherwise append exactly the prepared event, swap the key
   *     files, clear the record, and queue the rotation for the witnesses that did not take it ("rotation incomplete").
   * `obtain` gives the rotation under the lock in step 2: prepared now (`rotateOwnerKey`, `commitNextKey`), or prepared
   * earlier and co-signed (`commitOwnerKeyRotation`, known issue 22). A rotation prepared at a head the history has left is
   * never handed to a witness: it settles as HISTORY_CONFLICT, like the local-first commit.
   */
  /**
   * `check`: ask every witness now (a pure recovery holds no owner key in force, so the flush below asks nobody; the
   * witnesses' fresh answers must still show the current head before anything is delivered).
   */
  const twoPhaseRotation = async (obtain: () => Promise<PreparedOwnerKeyRotation>, options: Readonly<{ check?: boolean }> = {}): Promise<OwnerKeyRotationResult> => {
    const session = witnessSessionOf(store)!;
    const path = pendingRotationPathFor(config.historyFile);
    const needEvery = "rotation needs every bound witness; retry, or rotate with --emergency";
    // f24 A1 (Windows only): a rotation whose signed dispositions are published by the helper needs its approval, read once
    // here, before the attempt loop, the writer lock and any witness; the prompt, when it is on, is answered before them.
    if (windowsRotationRules() && dispositionScope !== undefined && dispositionScope.recorded === undefined && dispositionScope.types.at(-1) === "OWNER_KEYS_ROTATED") {
      try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    }
    for (let attempt = 0; ; attempt += 1) {
      // Answers count only when learned in this attempt: `startedWall` is past every answer learned before (their `at` is at most
      // the current millisecond), so an answer from the same millisecond before the attempt never passes for a fresh one.
      // MR-212: and on the monotonic clock too (read after the wait), so a backward wall-clock step cannot pass an older
      // answer off as one from this attempt (boundNotAt needs both clocks to agree).
      const startedWall = Date.now() + 1;
      while (Date.now() < startedWall) await new Promise((resolve) => setTimeout(resolve, 1));
      const started = Object.freeze({ wall: startedWall, mono: performance.now() });
      let flushError: unknown;
      try { await store.flush(); if (options.check === true) await store.checkWitnesses({ force: true }); } catch (error) {
        if (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) translate(error, "READ_UNAVAILABLE");
        flushError = error;
      }
      const lagging = session.boundNotAt(current().head, started);
      if (lagging.length > 0) {
        throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
          `${needEvery} (not confirmed at the current head: ${lagging.join(", ")}${flushError instanceof Error ? `; ${flushError.message}` : ""}); nothing was written`,
          { reason: "ROTATION_NEEDS_WITNESSES", witnesses: lagging });
      }
      const outcome = await lockedRotation(async (writer) => {
        const state = current();
        if (session.boundNotAt(state.head, started).length > 0) return "MOVED" as const;
        const prepared = await obtain();
        if (!rotationInternals.has(prepared)) throw new IronTrellisError("INVALID_INPUT", false, "not a rotation this handle prepared, or one already committed: prepare it again with prepareOwnerKeyRotation");
        if (!sameHead(current().head, prepared.previousHead)) {
          // The append at the old head fails (HISTORY_CONFLICT) and settles the staged key files; nothing reaches a witness.
          await commitRotation(writer, prepared);
          throw new IronTrellisError("HISTORY_CONFLICT", false, "the history moved since the rotation was prepared; prepare it again (a consent is never re-signed onto a new head)");
        }
        const inner = rotationInternals.get(prepared)!;
        // Before anything is sealed or delivered: a witness must never hold a rotation to a key that is gone.
        requireStagedKeys(prepared, inner);
        let publication: RotationFileIdentity | undefined;
        const abandon = (): void => {
          if (publication) discardRotationPublication(path, prepared.event.id, publication);
          rotationInternals.delete(prepared);
          for (const file of [prepared.files.pendingKeyFile, prepared.files.pendingNextKeyFile]) if (file !== undefined) { try { unlinkSync(file); } catch { /* gone */ } }
          try { removePendingRotation(path); } catch { /* the next settle drops it */ }
        };
        let record: PendingRotationRecord;
        try {
          faultAt("after-stage");
          const statement = await signHeadStatement(inner.oldSigner, Object.freeze({
            version: HEAD_STATEMENT_VERSION, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain as TrellisDomain, head: prepared.head,
            previous: Object.freeze({ hash: prepared.previousHead.hash, position: prepared.previousHead.position }),
          }));
          const physical = inner.disposition === undefined ? undefined :
            prepareRotationPublication(store, prepared.previousHead, [prepared.event, ...inner.disposition.records]);
          publication = physical?.publication;
          const unsealed = Object.freeze({
            ...(state.format === TRELLIS2_FORMAT && acceptsOverrideDispositions(state)
              ? inner.disposition === undefined
                ? { version: PENDING_ROTATION_VERSION, dispositions: [], finalHead: prepared.head }
                : { version: PHYSICAL_ROTATION_VERSION, ...physical, dispositions: inner.disposition.records,
                    dispositionHeads: inner.disposition.heads, finalHead: inner.disposition.head }
              : { version: LEGACY_ROTATION_VERSION }),
            ...(inner.directory ? { directory: inner.directory } : {}),
            historyId: state.eventHistoryHashes[0]!, event: prepared.event, previousHead: prepared.previousHead, head: prepared.head, statement,
            incoming: Object.freeze({ keyId: inner.incoming.keyId, scheme: inner.incoming.scheme, credential: inner.incoming.credential }),
            ...(prepared.nextKeyDigests === undefined ? {} : { nextKeyDigests: prepared.nextKeyDigests }),
            staged: Object.freeze({ ownerKey: prepared.files.pendingKeyFile !== undefined, nextKey: prepared.files.pendingNextKeyFile !== undefined }), createdAt: Date.now(),
          }) as Omit<PendingRotationRecord, "seal">;
          // Sealed by the old owner key (the key that signed the event): no field of the record can be edited without it.
          const seal = Object.freeze({ keyId: inner.oldSigner.keyId, scheme: inner.oldSigner.scheme, signature: await signWith(inner.oldSigner, pendingRotationSealHash(unsealed), { purpose: "rotation-seal", historyId: state.eventHistoryHashes[0]! }) });
          record = Object.freeze({ ...unsealed, seal });
          // The last look at the co-signing deadline. The record on disk is the permission to deliver this rotation, and nothing asks
          // for the deadline after it: a later command may be the first that reaches a witness.
          inner.checkBeforePublication?.();
          writePendingRotation(path, record);
        } catch (error) {
          if (!(error instanceof RotationFault)) abandon();
          throw error;
        }
        faultAt("after-record");
        // Once more with the record in place: from here on another open keeps the staged files, also when this lock was displaced.
        try { requireStagedKeys(prepared, inner); } catch (error) { abandon(); throw error; }
        const end = session.beginPreparedRotation();
        try {
          const delivery = await session.deliverPreparedRotation(record);
          faultAt("after-delivery");
          if (delivery.accepted.length === 0) {
            const refusals = delivery.refused.map((r) => `${r.url}: ${r.code}: ${r.message}`);
            if (delivery.unknown.length === 0) {
              abandon();
              throw new IronTrellisError("WITNESS_UNAVAILABLE", false, `Every bound witness address returned a refusal. Check the reason with each operator, including any proxy or sign-in gate. If the history is locked, follow known issue 171. Otherwise resolve the cause before retrying. (${refusals.join("; ") || "no bound witness recorded it"}); nothing was written`,
                { reason: "ROTATION_ABORTED", refused: delivery.refused });
            }
            rotationInternals.delete(prepared);
            throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
              `Wait for the witnesses to answer, then run irontrellis witness sync and check the result. Do not start another rotation. No bound witness confirmed the rotation, and whether ${delivery.unknown.map((u) => u.url).join(", ")} recorded it is unknown (${delivery.unknown.map((u) => u.message).join("; ")}); the prepared rotation is kept in ${path}, and the next owner command tries to settle it`,
              { reason: "ROTATION_OUTCOME_UNKNOWN", pendingPath: path, refused: delivery.refused, unknown: delivery.unknown });
          }
          const rotated = await commitRotation(writer, prepared, record);
          return { rotated, delivery, record, oldSigner: inner.oldSigner };
        } finally {
          end();
        }
      });
      if (outcome === "MOVED") {
        await attested(store);
        if (attempt < 2) continue;
        throw new IronTrellisError("HISTORY_CONFLICT", false, "the history kept moving while the rotation waited for the witnesses; rotate again");
      }
      // CHECKPOINT-OUTCOME-01: the rotation is committed from here.
      const committed = { eventId: outcome.rotated.eventId, position: outcome.rotated.head.position };
      return afterCommit(committed, async () => {
        const bundled = await writeBundleReported(outcome.rotated.head.position, outcome.record.statement, [outcome.oldSigner]);
        const settled = await settleAfterAppend(store, committed, () => afterRotation());
        return withOutcome(Object.freeze({ ...outcome.rotated, witnesses: outcome.delivery, emergency: false, ...bundled, ...incompleteOf() }), settled);
      });
    }
  };

  /** A signer for an owner key in force at `position`: the handle's, one given, the key file, or an archived retired key file. */
  const signerAt = (state: ReplayState, position: number, extra: readonly (Signer | undefined)[] = []): Signer | undefined => {
    const candidates: (Signer | undefined)[] = [...extra, config.signer];
    for (const candidate of candidates) if (candidate !== undefined && ownerKeyInForce(state, position, candidate)) return candidate;
    for (const file of [ownerKeyPathFor(config.historyFile), ...retiredOwnerKeyFilesFor(config.historyFile)]) {
      let loaded: Signer;
      try { loaded = loadOwnerKeyFile(file); } catch { continue; }
      if (ownerKeyInForce(state, position, loaded)) return loaded;
    }
    return undefined;
  };

  /**
   * The key-event bundle of the owner key event at `position` (docs/reference/witness-operations.md §7.3): the statement for its head
   * (previous = the head before it; `statement` when already signed), and for a pre-rotated rotation the chain from the
   * last head a bound witness is known to hold (docs/reference/witness-operations.md §7.4). Written to `<history>.key-event-<position>.bundle.json` (0600).
   */
  const writeBundle = async (position: number, statement?: SignedHeadStatement, extraSigners: readonly (Signer | undefined)[] = []): Promise<KeyEventExport> => {
    const state = current();
    const event = state.events[position];
    if (event === undefined || event.type !== "OWNER_KEYS_ROTATED") throw new IronTrellisError("INVALID_INPUT", false, `position ${position} holds no owner key event`);
    const kind = "ROTATED" as const;
    const historyId = state.eventHistoryHashes[0]!;
    const at = (p: number) => Object.freeze({ hash: state.eventHistoryHashes[p]!, position: p });
    const eventHead = Object.freeze({ hash: state.eventHistoryHashes[position]!, position, canonicalTime: event.timestamp });
    const signer = signerAt(state, position, extraSigners);
    const sign = async (previous: Readonly<{ hash: ContentHash; position: number }>): Promise<SignedHeadStatement> => {
      if (signer === undefined) throw new IronTrellisError("KEY_UNAVAILABLE", false, `no owner key in force at position ${position} is available to sign the head statement of the key event there (keep the retired key file beside the history)`);
      return signHeadStatement(signer, Object.freeze({ version: HEAD_STATEMENT_VERSION, historyId, domain: state.genesis.domain as TrellisDomain, head: eventHead, previous }));
    };
    const signed = statement ?? await sign(at(position - 1));
    let chain: SignedHeadStatement | undefined;
    const preRotated = (() => { let found: OwnerKeyEpoch | undefined; for (const e of state.ownerKeyEpochs) if (e.fromPosition <= position) found = e; return found?.nextKeyDigests !== undefined; })();
    const from = preRotated ? witnessSessionOf(store)?.chainFrom(state, position) : undefined;
    if (from !== undefined && from.position < position - 1) { try { chain = await sign({ hash: from.hash, position: from.position }); } catch { chain = undefined; } }
    const bundle: KeyEventBundle = Object.freeze({
      version: KEY_EVENT_BUNDLE_VERSION, historyId, event: event as unknown as Readonly<Record<string, unknown>>, previousHead: at(position - 1), eventHead: at(position), statement: signed,
      ...(chain === undefined ? {} : { chain }),
    });
    const target = keyEventBundlePathFor(config.historyFile, position);
    writePrivateAtomically(target, `${JSON.stringify(bundle, null, 2)}\n`);
    return Object.freeze({ position, kind, eventId: event.id, path: target, ...(chain === undefined ? {} : { chain: Object.freeze({ hash: chain.statement.previous!.hash, position: chain.statement.previous!.position }) }) });
  };
  /**
   * `writeBundle` after a committed key event: never fails it, never silent. Written: `{ bundle: path }`. Not written:
   * `{ keyEventBundle }` (KeyEventBundleOutcome, with the remedy). Spread onto the result.
   */
  const writeBundleReported = async (position: number, statement?: SignedHeadStatement, extraSigners: readonly (Signer | undefined)[] = []): Promise<Readonly<{ bundle?: string; keyEventBundle?: KeyEventBundleOutcome }>> => {
    try { const path = (await writeBundle(position, statement, extraSigners)).path; return Object.freeze(path === undefined ? {} : { bundle: path }); } catch (error) {
      const code = error instanceof IronTrellisError || error instanceof EngineError ? error.code : error instanceof Error ? error.name : "UNKNOWN";
      return Object.freeze({ keyEventBundle: Object.freeze({
        written: false as const, position: position as U53, code, message: (error instanceof Error ? error.message : String(error)).slice(0, 1024),
        remedy: `irontrellis owner export-key-events --since ${position}`,
      }) });
    }
  };

  /** Plan the owner rotation without creating either pending key file. */
  const prepareDirectoryRotation = async (options: RotationOptions, scope: DispositionScope, authorize: ControlAuthorizer) => {
    const state = current();
    const { keyId, seen, fixedSigner, revealed, resulting, wantsNext, currentKeys, retired } = inspectRotation(options, true, state);
    const freshOwner = !fixedSigner && !revealed ? prepareNewOwnerKey(keyId) : undefined;
    const signer = fixedSigner ?? revealed ?? freshOwner!.signer;
    const incoming = signer.keyId === keyId ? signer : Object.freeze({ ...signer, keyId });
    const keys = [...currentKeys.filter(key => !retired.includes(key.keyId)), { keyId, scheme: incoming.scheme, credential: incoming.credential }];
    const invalidSet = ownerKeyRotationFailure(state.ownerKeyEpochs, keys);
    if (invalidSet) throw new IronTrellisError("INVALID_INPUT", false, invalidSet);
    if (resulting !== undefined) {
      const invalid = ownerPolicyFailure(resulting, keys);
      if (invalid !== undefined) throw new IronTrellisError("INVALID_INPUT", false, invalid, { code: "EVENT_DATA_INVALID", ...ownerPolicyExcess(resulting, keys) });
    }
    const nextId = nextFreeOwnerKeyId(new Set([...seen, keyId]));
    const external = options.newNextSigner ?? (options.newNextPublicKey ? publicKeySigner(options.newNextPublicKey, nextId) :
      options.newNextKeyReference ? referenceSigner(options.newNextKeyReference) : undefined);
    const freshNext = wantsNext && !external ? prepareNextOwnerKey(nextId) : undefined;
    const next = external ?? freshNext?.key;
    if (next && (sameKeyMaterial(next, incoming) || state.ownerKeyEpochs.some(e => e.keys.some(key => sameKeyMaterial(key, next)))))
      throw new IronTrellisError("INVALID_INPUT", false, "The new next key must be new to the history and the incoming owner set.");
    const event = newEvent(config, "OWNER_KEYS_ROTATED", config.now(), { ownerKeys: keys,
      ...(next ? { nextKeyDigests: [ownerKeyDigest(next)] } : {}), ...(resulting ? { ownerPolicy: resulting } : {}),
      ...(options.reason === undefined ? {} : { reason: options.reason }) });
    requireNotBeforeHead(event.timestamp, state.head);
    assertNoSuccessionBlock(state, event);
    if (!keys.some(key => signerClass(resulting, keys, key, event.timestamp) === "HUMAN"))
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
        "The incoming owner set has no HUMAN signer for the override disposition. Include an eligible HUMAN owner in the proposed key set before requesting signatures.",
        { reason: "DISPOSITION_SIGNATURE_REQUIRED" });
    const rule = controlRuleAt(state, event, state.head.position + 1);
    const outgoing = ownerKeysAt(state, state.head.position + 1);
    const available = eligibleSigners(event, rule).filter(key => key.counts && outgoing.some(old => old.keyId === key.keyId));
    if (available.length < rule.required)
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The outgoing owners cannot meet the required rotation threshold.");
    const batch = await signControlBatch(state, state.head, [event], authorize, "owner rotation", scope, incoming);
    return () => {
      batch.checkAttempt();
      if (presentOrRefuse(pendingRotationPathFor(config.historyFile))) throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
        "Reconcile the outstanding rotation before staging another.", { reason: "ROTATION_PENDING", ...keyChangeSignatures(current()) });
      return prepareRotation(options, true, { batch, scope, ...(freshOwner ? { createOwner: freshOwner.write } : {}), ...(freshNext ? { createNext: freshNext.write } : {}) });
    };
  };

  /** Collect against one base. The returned factory stages the key under the final writer lock. */
  const prepareDirectoryCommitment = async (options: RotationOptions, scope: DispositionScope, authorize: ControlAuthorizer) => {
    const state = current(), head = state.head, owner = requireOwnerKey(state, "next-key commitment");
    const epoch = state.ownerKeyEpochs.at(-1)!;
    const nextId = nextFreeOwnerKeyId(new Set(state.ownerKeyEpochs.flatMap(e => e.keys.map(key => key.keyId))));
    const ref = options.newNextKeyReference;
    const external = options.newNextSigner ?? (options.newNextPublicKey ? publicKeySigner(options.newNextPublicKey, nextId) :
      ref ? referenceSigner(ref) : undefined);
    const generated = external === undefined ? prepareNextOwnerKey(nextId) : undefined;
    const key = external ?? generated!.key;
    if (state.ownerKeyEpochs.some(e => e.keys.some(k => sameKeyMaterial(k, key))))
      throw new IronTrellisError("INVALID_INPUT", false, "The committed next key must be new to this history.");
    const ownerPolicy = options.ownerPolicy ?? (options.resetPolicy ? undefined : epoch.policy);
    const nextKeyDigests = Object.freeze([ownerKeyDigest(key)]);
    const unsigned = newEvent(config, "OWNER_KEYS_ROTATED", config.now(), {
      ownerKeys: epoch.keys, nextKeyDigests, ...(ownerPolicy === undefined ? {} : { ownerPolicy }),
      ...(options.reason === undefined ? {} : { reason: options.reason }),
    });
    const pending = pendingNextOwnerKeyPathFor(config.historyFile), final = nextOwnerKeyPathFor(config.historyFile);
    const checkFiles = () => {
      if ((generated || ref) && (presentOrRefuse(pending) || presentOrRefuse(final)))
        throw new IronTrellisError("KEY_EXISTS", false, "A next-key file already exists. Inspect it before committing another key.");
      if (presentOrRefuse(pendingRotationPathFor(config.historyFile)))
        throw new IronTrellisError("WITNESS_UNAVAILABLE", false, "A prepared rotation must be reconciled first.", { reason: "ROTATION_PENDING", ...keyChangeSignatures(current()) });
    };
    checkFiles();
    const batch = await signControlBatch(state, head, [unsigned], authorize, "next-key commitment", scope);
    return async (): Promise<PreparedOwnerKeyRotation> => {
      batch.checkAttempt();
      checkFiles();
      const event = batch.presigned[0]!, rotationHead = batch.heads[0]!;
      const prepared: PreparedOwnerKeyRotation = Object.freeze({
        event, previousHead: head, head: rotationHead, ownerKeys: epoch.keys, keyId: owner.keyId, retired: [], fromPosition: rotationHead.position + 1,
        preRotated: false, nextKeyDigests, signedBy: (event.data.controlAuthorization as ControlAuthorizationEntry).keyId,
        required: controlRuleAt(state, unsigned, head.position + 1).required,
        challenge: controlAuthorizationChallenge({ domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
          previousHead: { hash: head.hash, position: head.position }, effectHash: controlEffectHash(event, state.hashAlgorithm) }),
        challengeHash: controlChallenge(state, unsigned, head), files: generated || ref ? { pendingNextKeyFile: pending } : {},
      });
      const nextNext = generated ? generated.write(pending) : ref ? writeKeyReferenceFile(pending, ref) : external!;
      rotationInternals.set(prepared, { incoming: owner, oldSigner: owner, fileKey: undefined, nextNext, consumedNextFile: undefined,
        commitOnly: true, emergency: options.emergency === true, checkBeforePublication: batch.checkAttempt,
        directory: { operationId: batch.operation!.operationId, deadline: batch.operation!.deadline, witnesses: directoryWitnessSet(state) },
        disposition: {
          records: batch.presigned.slice(1), heads: batch.heads.slice(1), head: batch.heads.at(-1)!,
        } });
      try {
        if (generated || ref) fsyncDirectoryOf(pending);
        batch.checkAttempt();
        return prepared;
      } catch (error) {
        if (generated || ref) settleNextKeyFiles(config.historyFile, current());
        throw error;
      }
    };
  };

  /**
   * `rotateOwnerKey` (and `commitNextKey`, a commitment-only rotation): a leftover prepared rotation is resolved first; with
   * bound witnesses (and without `emergency`) two-phase, otherwise prepared and committed under one writer lock, then
   * delivered to the witnesses (queue and key-event bundle).
   */
  const rotate = async (options: RotationOptions): Promise<OwnerKeyRotationResult> => {
    const earlier = outstandingRotation(config.historyFile, current())?.event.id;
    const rotated = await rotateNow(options);
    return earlier === undefined || !recordedHere(earlier) ? rotated : Object.freeze({ ...rotated, earlierChangeEventId: earlier });
  };
  const recordedHere = (eventId: string): boolean => current().events.some((event) => event.id === eventId);
  const rotateNow = async (options: RotationOptions): Promise<OwnerKeyRotationResult> => {
    /** One command, one change: asked again under the writer lock, where nothing can complete the earlier one any more. */
    const onlyOne = (): void => {
      const earlier = earlierKeyChangeOf(store);
      if (earlier !== undefined && recordedHere(earlier)) throw new EarlierKeyChangeRecorded("an earlier owner key change was completed meanwhile; nothing else was written");
    };
    { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }

    const scope = dispositionScope, authorize = config.authorize;
    const directoryCommit = options.commitOnly && scope && commitmentScope(scope.dispositions) && authorize?.operationDeadline !== undefined;
    const directoryReplacement = !options.commitOnly && scope && replacementScope(scope.dispositions) && authorize?.operationDeadline !== undefined;
    // An interrupted two-phase rotation is resolved first: completed when a witness records it, discarded when every one refuses it.
    const leftover = await resolveLeftoverRotation();
    if (leftover !== undefined) {
      if (directoryCommit || directoryReplacement) throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
        "A previous rotation has an unknown witness outcome. Reconcile its sealed batch before collecting new approvals.", { reason: "ROTATION_PENDING", ...keyChangeSignatures(current()) });
      if (options.emergency !== true) {
        const detail = leftoverDetail(leftover); // with requireOnOpen a change recorded here first can lock the history (known issue 171)
        throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
          `a prepared owner key rotation (position ${leftover.head.position}) is outstanding and a bound witness did not answer whether it holds its head: retry when the witnesses answer${detail.signaturesNeeded === undefined && detail.requireOnOpen !== true ? ", or rotate with --emergency to record that prepared rotation now" : ""}`,
          detail);
      }
      // A change that only committed a next key is not the one asked for: recorded now, then the owner key is changed too.
      const kept = keepsEveryOwnerKey(ownerKeysAt(current(), leftover.previousHead.position + 1), (leftover.event.data.ownerKeys ?? []) as readonly OwnerKey[]);
      const goesOn = kept && options.commitOnly !== true;
      if (!goesOn && scope?.dispositions.some((d) => !d.path.endsWith(" --emergency")) === true) throw new IronTrellisError("INVALID_INPUT", false,
        "An earlier owner key change is unfinished and keeps the options it was prepared with. Run the command again with --emergency alone to record it now.");
      if (!goesOn && scope !== undefined) scope.earlierOnly = leftover.event.id;
      const recorded = await recordOutstanding(leftover, options);
      tellOperator(`irontrellis: an earlier owner key change, prepared at position ${leftover.head.position}, is recorded now without a witness's confirmation (event ${leftover.event.id})\n`);
      if (!goesOn) return recorded;
    }
    onlyOne();
    const prepare = directoryCommit ? await prepareDirectoryCommitment(options, scope, authorize) :
      directoryReplacement ? await prepareDirectoryRotation(options, scope, authorize) : () => prepareRotation(options);
    const obtain = async (): Promise<PreparedOwnerKeyRotation> => { onlyOne(); return prepare(); };
    if (witnessSessionOf(store)?.hasBoundWitnesses === true && options.emergency !== true) return twoPhaseRotation(obtain);
    // Emergency (or no bound witness): prepare and commit under one writer lock, deliver afterwards (queue and bundle).
    const oldSigner = (() => { try { return ownerSigner(config); } catch { return undefined; } })();
    const rotated = await lockedRotation(async (writer) => commitRotation(writer, await obtain()));
    // CHECKPOINT-OUTCOME-01: the rotation is committed from here.
    const committed = { eventId: rotated.eventId, position: rotated.head.position };
    return afterCommit(committed, async () => {
      await attested(store).catch(() => undefined); // judged by settleAfterAppend below
      const bundled = await writeBundleReported(rotated.head.position, undefined, [oldSigner]);
      const outcome = await settleAfterAppend(store, committed, () => afterRotation());
      return withOutcome(Object.freeze({ ...rotated, emergency: options.emergency === true, ...bundled, ...incompleteOf() }), outcome);
    });
  };

  // ---------------------------------------------------------------- recovery rotations (ROADMAP-RC3 1.1(c), known issue 24)

  type RecoveryInternals = Readonly<{ revealed: readonly Signer[]; own: Signer | undefined; dispositionSigners: readonly Signer[]; directory?: Readonly<{ scope: DispositionScope; records: readonly CanonicalEvent[]; operationId: string; needsRotation: boolean }>; emergency: boolean }>;
  /** Refused before anything is signed (and again before the append) when the event would not be a recovery to replay (A-110.1). */
  const recoveryClassificationRefusal = (epoch: OwnerKeyEpoch, event: CanonicalEvent): IronTrellisError | undefined =>
    isRecoveryRotation(epoch, event) ? undefined : new IronTrellisError("TRANSITION_REJECTED", false,
      "this rotation would not be a recovery to replay (A-110.1 isRecovery: a committed key it reveals must sign it as a control authorization); nothing was signed or written. For a rotation by the current keys, use owner rotate-key",
      { reason: "RECOVERY_NOT_CLASSIFIED" });
  const recoveryInternals = new WeakMap<PreparedOwnerRecovery, RecoveryInternals>();
  /**
   * Why this handle cannot recover with remote witnesses, or `undefined` (checked before anything is signed or sent, by pure
   * reads, the same in inspect and normal mode). With a surviving current key, nothing (it signs the witness statements).
   * A pure recovery (no current key held) reaches the witnesses through the witness recovery signer (SCOPING-02/-03): a
   * statement by a key the recovery reveals, extending the owner's current head, which each witness must already hold. So it needs
   * the witness session on, a revealed key signing here, and for EVERY witness of the policy verified evidence that it
   * holds exactly this history's head (Astra's control 1; the conservative all-witness rule). The real command also asks
   * each witness whether it accepts a recovery signer (`recoverySignerLacking`), still before any signature.
   */
  const recoveryWitnessRefusal = (state: ReplayState, own: Signer | undefined, revealedHere: number): IronTrellisError | undefined => {
    // Every source is read first, whoever signs (the Coordinator's ruling: no early return may skip a validation). The open
    // has already read them unless the session is off (witness: false); these reads then decide alike in both modes.
    // The EFFECTIVE witness policy from every source, by pure reads, the same in inspect and normal mode (the Coordinator's
    // ruling on Astra's parity block): the history's bindings, an explicit policy passed to open (even with the session off),
    // the operator's minimum policy file, and the side file. An unreadable minimum policy or side file fails closed.
    const sources: string[] = [];
    if (boundWitnessesOf(state).length > 0) sources.push("bound by the history");
    if (config.witness !== undefined && config.witness !== false && config.witness.witnesses.length > 0) sources.push("the witness policy given to this handle");
    // An unreadable minimum policy or side file: its own error (WITNESS_UNREADABLE, reason WITNESS_POLICY_UNREADABLE or
    // WITNESS_STATE_UNREADABLE), exactly what a normal open reports, so the dry run and the real command agree (fail closed).
    if ((minimumWitnessPolicy()?.witnesses.length ?? 0) > 0) sources.push("the operator's minimum witness policy (IRONTRELLIS_WITNESS_POLICY)");
    if ((readWitnessState(witnessStatePathFor(config.historyFile)).policy?.witnesses.length ?? 0) > 0) sources.push("the side file <history>.witness.json");
    // A surviving current key signs the witness statements (a mixed quorum): witnesses do not refuse it.
    if (own !== undefined || sources.length === 0) return undefined;
    const bound = sources[0] === "bound by the history";
    const advice = "If statements for the heads in between were signed before the keys were lost (queued in <history>.witness.json), run irontrellis witness sync first, then recover. " +
      "Otherwise recover from a copy of the history taken at the last head every witness held, or with a surviving current owner key (a mixed quorum: it must meet the remaining quorum, and every witness must hold the head it signs). " +
      (bound ? "If neither is possible, contact the witness operators, or start a new history and keep this one as evidence. " : "Witnesses that are only configured (not bound) can be removed without an event (irontrellis witness remove; the policy you pass, or the minimum policy file, is yours to change). ") +
      "Nothing was signed and no witness was contacted";
    const refuse = (why: string, reason: string, detail: Readonly<Record<string, unknown>> = {}): IronTrellisError =>
      new IronTrellisError("TRANSITION_REJECTED", false, `remote witnesses apply to this history (${sources.join("; ")}) and no current owner key is held: ${why}. ${advice}`, { reason, bound, sources, ...detail });
    const session = witnessSessionOf(store);
    if (session === undefined || !session.active) {
      return refuse("the witnesses are off for this handle (witness: false), so the recovery's head statement could not reach them; open the history with its witnesses", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES");
    }
    if (revealedHere === 0) {
      return refuse("each witness takes the new keys only through the recovery's head statement, signed here by a key the recovery reveals or by a current owner key, and neither signs in this process", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES");
    }
    // Astra's control 1: verified evidence only (never side-file text), for every witness, before any signature or request.
    const evidence = session.recoveryEvidence(state);
    const behind = evidence.filter((e) => e.status === "BEHIND"), none = evidence.filter((e) => e.status === "NONE");
    if (behind.length > 0) {
      return refuse(`a recovery signed only by committed next keys extends this history's head, which every witness must already hold, and ${behind.map((e) => `${e.url} was last verified at position ${e.position}`).join(", ")}, before this history's head ${state.head.position} (RECOVERY_SUPERSEDE_GAP)`,
        "RECOVERY_SUPERSEDE_GAP", { evidence });
    }
    if (none.length > 0) {
      return refuse(`there is no verified evidence that ${none.map((e) => e.url).join(", ")} holds this history's head ${state.head.position} (no receipt from it that verifies with its key, for a head of this history), and a recovery signed only by committed next keys extends this history's head, which every witness must already hold; it fails closed`,
        "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES", { evidence });
    }
    return undefined;
  };
  /**
   * SR-3: the same recovery given again after it was recorded: its command was stopped before it said so, or `witness sync` finished it.
   * Asked before what the witnesses lack for a NEW recovery; an alarm of a witness still comes first (`current`, and the open).
   */
  const recordedRecovery = (state: ReplayState, revealed: readonly Readonly<{ scheme: string; credential: string }>[]): IronTrellisError | undefined => {
    const inForce = ownerKeysAt(state, state.head.position + 1), last = lastRecoveryOf(state), ids = revealed.map((k) => inForce.find((c) => sameKeyMaterial(c, k))?.keyId);
    if (last === null || last.revealed.length !== ids.length || !ids.every((id) => id !== undefined && last.revealed.includes(id))) return undefined;
    return new IronTrellisError("INVALID_INPUT", false, `this recovery is already recorded (event ${last.eventId}, position ${last.position}): ${ids.join(", ")} is in force; do not run it again`, { reason: "ALREADY_IN_FORCE", keyId: ids.join(", "), eventId: last.eventId });
  };
  /** The input of a recovery, captured and checked before anything is read or signed. */
  const recoveryOptions = (input: OwnerRecovery) => {
    requireCondition(input !== null && typeof input === "object" && !Array.isArray(input));
    const allowed = ["revealed", "revealedElsewhere", "keepOwnerKeys", "nextPublicKeys", "nextSigners", "ownerPolicy", "resetPolicy", "reason", "emergency", "confirm"];
    requireCondition(Object.keys(input).every((key) => allowed.includes(key)));
    const list = <T>(value: unknown, max: number, check: (item: unknown) => T): readonly T[] => {
      if (value === undefined) return Object.freeze([]);
      requireCondition(Array.isArray(value) && value.length <= max);
      return Object.freeze((value as unknown[]).map(check));
    };
    const revealed = list(input.revealed, 64, (s) => { requireCondition(isSigner(s)); return s as Signer; });
    const revealedElsewhere: readonly OwnerKey[] = input.revealedElsewhere === undefined ? Object.freeze([]) : capturedOwnerKeys(input.revealedElsewhere);
    const keep = list(input.keepOwnerKeys, 64, identifier);
    requireCondition(new Set(keep).size === keep.length);
    const nextSigners = list(input.nextSigners, 64, (s) => { requireCondition(isSigner(s)); return s as Signer; });
    const nextPublicKeys = list(input.nextPublicKeys, 64, (k) => {
      try { return parsePublicKey(k as string); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, `nextPublicKeys: ${error instanceof Error ? error.message : String(error)}`); }
    });
    requireCondition(input.resetPolicy === undefined || typeof input.resetPolicy === "boolean");
    requireCondition(input.emergency === undefined || typeof input.emergency === "boolean");
    if (input.ownerPolicy !== undefined && input.resetPolicy === true) throw new IronTrellisError("INVALID_INPUT", false, "pass ownerPolicy or resetPolicy, not both");
    const ownerPolicy = input.ownerPolicy === undefined ? undefined : capturedOwnerPolicy(input.ownerPolicy, "ownerPolicy");
    const reason = input.reason ?? "owner key recovery";
    requireCondition(typeof reason === "string" && reason.length > 0 && utf8Bytes(reason) <= 256 && !/[\u0000-\u001f\u007f]/.test(reason));
    if (revealed.length + revealedElsewhere.length === 0) throw new IronTrellisError("INVALID_INPUT", false, "a recovery reveals at least one committed next key (revealed, or revealedElsewhere)", { reason: "NOTHING_REVEALED" });
    if (nextSigners.length + nextPublicKeys.length === 0) {
      throw new IronTrellisError("INVALID_INPUT", false, "a recovery commits the new owner keys to new next keys: pass nextPublicKeys or nextSigners (replay requires a new commitment out of a committed set)", { reason: "NO_NEW_COMMITMENT" });
    }
    requireCondition(input.confirm === undefined || typeof input.confirm === "function");
    return Object.freeze({ revealed, revealedElsewhere, keep, nextSigners, nextPublicKeys, ownerPolicy, resetPolicy: input.resetPolicy === true, reason, emergency: input.emergency === true, confirm: input.confirm });
  };
  type RecoveryProof = Readonly<{ keyId: string; scheme: SignatureScheme; signature: HexSignature }>;
  /**
   * The recovery event with its signatures: the first entry is `controlAuthorization`; under `required` 1 it is the only
   * control entry (A-92.2 step 2: no `additionalControlAuthorizations` then), so the other revealed keys give their proof of
   * possession alone; proofs in the order of `ownerKeys`.
   */
  const recoveryEvent = (unsigned: CanonicalEvent, signed: readonly ControlAuthorizationEntry[], proofs: readonly RecoveryProof[], ownerKeys: readonly OwnerKey[], required: number, counting: PreparedControlEvent["signers"]): CanonicalEvent => {
    const ordered = ownerKeys.flatMap((key) => proofs.filter((proof) => proof.keyId === key.keyId));
    // The Coordinator's ruling on Astra's M = 1 block: the revealed committed keys' signatures come first (the first is
    // `controlAuthorization`); current keys only fill what the quorum still needs. Under M = 1 a revealed key alone signs.
    const revealedFirst = recoveryOrderForTests === "current-first" ? signed.slice() : [...signed.filter((e) => proofs.some((p) => p.keyId === e.keyId)), ...signed.filter((e) => !proofs.some((p) => p.keyId === e.keyId))];
    const [first, ...more] = revealedFirst;
    const primary = required === 1 && recoveryOrderForTests !== "current-first"
      ? revealedFirst.find(entry => counting.some(key => key.keyId === entry.keyId && key.counts) && ordered.some(proof => proof.keyId === entry.keyId)) ?? first
      : first;
    const rest = required >= 2 ? more : [];
    return Object.freeze({
      id: unsigned.id, type: unsigned.type, timestamp: unsigned.timestamp,
      data: Object.freeze({
        ...controlEffect(unsigned.data), ...(primary === undefined ? {} : { controlAuthorization: primary }), ...(rest.length === 0 ? {} : { [ADDITIONAL_CONTROL_AUTHORIZATIONS]: Object.freeze(rest.slice()) }),
        ...(ordered.length === 0 ? {} : { nextKeyAuthorizations: Object.freeze(ordered) }),
      }),
    });
  };
  /**
   * `prepareOwnerRecovery`: every check that needs no signature runs first (the witness rule included), then this handle's
   * key (when in force) and each in-process revealed signer sign the challenge once. Nothing is appended.
   */
  const prepareRecovery = async (o: ReturnType<typeof recoveryOptions>, planOnly = false, checkDisposition = dispositionScope !== undefined, directory = config.authorize?.operationDeadline !== undefined): Promise<PreparedOwnerRecovery | OwnerRecoveryPlan> => {
    let state = current();
    if (!isFormat2(state.format)) throw new IronTrellisError("INVALID_INPUT", false, "recovery needs a format-2 history with an owner approval policy (recovery: COMMITTED_NEXT_KEYS)");
    let own: Signer | undefined;
    try { own = ownerSigner(config); } catch { own = undefined; }
    if (own !== undefined && !ownerKeyInForce(state, state.head.position + 1, own)) own = undefined;
    // Astra (recovery scope review 01, condition 2): refused before any signer or witness is used.
    if (checkDisposition) {
      if (!acceptsOverrideDispositions(state)) throw new IronTrellisError("INVALID_INPUT", false, "Owner recovery needs a history at version set 2.3 or later to record its disposition. Upgrade the history first.", { reason: "VERSION_SET" });
      const incomingPolicy = o.resetPolicy ? undefined : o.ownerPolicy ?? ownerPolicyAt(state, state.head.position + 1);
      if (dispositionScope?.recoveredPolicyEncoding !== undefined && (!incomingPolicy || canonicalEncode(incomingPolicy) !== dispositionScope.recoveredPolicyEncoding))
        throw new IronTrellisError("INVALID_INPUT", false, "The recovery must use the owner policy declared for this disposition.");
    }
    const witnessRefusal = recordedRecovery(state, [...o.revealed, ...o.revealedElsewhere]) ?? recoveryWitnessRefusal(state, own, o.revealed.length);
    if (witnessRefusal !== undefined) throw witnessRefusal;
    if (planOnly) {
      // A preview only inspects (Astra's block on 874a870, the Coordinator's ruling): no reconciliation, no witness request,
      // no file written. A prepared rotation outstanding is reported, and the real recovery reconciles it.
      if (existsSync(pendingRotationPathFor(config.historyFile))) {
        throw new IronTrellisError("WITNESS_UNAVAILABLE", false,
          `a prepared owner key rotation is outstanding (${pendingRotationPathFor(config.historyFile)}); a preview does not reconcile it. Run the recovery without the preview (irontrellis owner recover without --dry-run), or another owner command, with the witnesses reachable: it completes or discards that rotation first. Nothing was read from the witnesses, signed or written`,
          { reason: "ROTATION_PENDING", pendingPath: pendingRotationPathFor(config.historyFile), ...keyChangeSignatures(state), ...withoutOwnerKey() });
      }
    } else {
      { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }
      // An interrupted two-phase rotation (a recovery's included) is resolved first: the witnesses are asked whether they hold it.
      const leftover = await resolveLeftoverRotation();
      if (leftover !== undefined) {
        throw new IronTrellisError("WITNESS_UNAVAILABLE", false, `a prepared owner key rotation (position ${leftover.head.position}) is outstanding and is not settled: run irontrellis witness sync when the witnesses answer, then retry; nothing was signed`,
          leftoverDetail(leftover));
      }
      // A pure recovery under witnesses (the witness recovery signer): judged again on what the witnesses just answered, then
      // every witness must say it accepts a recovery signer, still before any signature.
      const again = recordedRecovery(current(), [...o.revealed, ...o.revealedElsewhere]) ?? recoveryWitnessRefusal(current(), own, o.revealed.length);
      if (again !== undefined) throw again;
      const session = witnessSessionOf(store);
      if (own === undefined && session?.active === true) {
        const lacking = await session.recoverySignerLacking();
        if (lacking.length > 0) {
          throw new IronTrellisError("TRANSITION_REJECTED", false,
            `a recovery with no current owner key reaches each witness through its head statement signed by a key it reveals, and ${lacking.map((l) => `${l.url} (${l.message})`).join("; ")}: it does not accept one. Upgrade those witnesses, remove the ones only configured, or recover with a surviving current owner key; nothing was signed`,
            { reason: "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES", lacking });
        }
      }
    }
    state = current();
    const head = state.head, next = head.position + 1, epoch = state.ownerKeyEpochs.at(-1)!;
    if (epoch.policy?.recovery !== "COMMITTED_NEXT_KEYS") {
      throw new IronTrellisError("TRANSITION_REJECTED", false, "the owner policy in force does not enable recovery (recovery: COMMITTED_NEXT_KEYS); a committed next key cannot sign for the current keys", { reason: "RECOVERY_NOT_ENABLED" });
    }
    const committed = epoch.nextKeyDigests;
    if (committed === undefined) throw new IronTrellisError("TRANSITION_REJECTED", false, "the owner keys in force have no next-key commitment: nothing can be recovered with", { reason: "RECOVERY_NOT_ENABLED" });
    const currentKeys = ownerKeysAt(state, next);
    const seen = new Set(state.ownerKeyEpochs.flatMap((e) => e.keys.map((key) => key.keyId)));
    const declared = state.ownerKeyEpochs.flatMap((e) => e.keys);
    const asKey = (s: Pick<Signer, "keyId" | "scheme" | "credential">): OwnerKey => Object.freeze({ keyId: s.keyId, scheme: s.scheme, credential: s.credential });
    // SR-2: a next-key file only proposes its key's id (the commitment covers the key alone). As a rotation does, a proposal that
    // another key has taken (signer ref --next writes owner:next each time) becomes the next free owner:N. An id given for a key elsewhere is kept.
    const named: OwnerKey[] = [...declared, ...o.revealedElsewhere];
    o = Object.freeze({ ...o, revealed: Object.freeze(o.revealed.map((signer) => {
      const taken = named.some((key) => key.keyId === signer.keyId) && !named.some((key) => sameKeyMaterial(key, signer));
      const used = taken ? Object.freeze({ ...signer, keyId: nextFreeOwnerKeyId(new Set(named.map((key) => key.keyId))) }) : signer;
      named.push(asKey(used));
      return used;
    })) });
    const revealedKeys: readonly OwnerKey[] = Object.freeze([...o.revealed.map(asKey), ...o.revealedElsewhere.map(asKey)]);
    const revealedDigests = revealedKeys.map((key) => ownerKeyDigest(key));
    for (const [index, key] of revealedKeys.entries()) {
      if (revealedKeys.findIndex((other) => other.keyId === key.keyId) !== index || revealedDigests.indexOf(revealedDigests[index]!) !== index) {
        throw new IronTrellisError("INVALID_INPUT", false, `revealed key ${key.keyId} is given twice`, { reason: "DUPLICATE_KEY", keyId: key.keyId });
      }
      if (currentKeys.some((c) => sameKeyMaterial(c, key))) {
        throw new IronTrellisError("INVALID_INPUT", false, `${key.keyId} is an owner key in force: a recovery reveals committed next keys (keep a current key with keepOwnerKeys)`, { reason: "ALREADY_IN_FORCE", keyId: key.keyId });
      }
      if (!committed.includes(revealedDigests[index]!)) {
        // MR-493: the key id comes from the next-key file and is not recorded (only committed digests are): not shown.
        throw new IronTrellisError("KEY_UNAVAILABLE", false, `a revealed key is not one of the next keys the owner keys in force committed to (its digest ${revealedDigests[index]} is not among ${committed.join(", ")})`,
          { reason: "KEY_NOT_COMMITTED", digest: revealedDigests[index], nextKeyDigests: committed });
      }
      if (seen.has(key.keyId)) throw new IronTrellisError("INVALID_INPUT", false, `key id ${key.keyId} was already used by this history for another key; a key id is never reused: give this key another id`, { reason: "KEY_ID_USED", keyId: key.keyId });
    }
    for (const keyId of o.keep) {
      if (!currentKeys.some((key) => key.keyId === keyId)) throw new IronTrellisError("INVALID_INPUT", false, `cannot keep ${keyId}: it is not an owner key in force (current keys: ${currentKeys.map((key) => key.keyId).join(", ")})`, { reason: "NOT_IN_FORCE", keyId });
    }
    const ownerKeys: readonly OwnerKey[] = Object.freeze([...currentKeys.filter((key) => o.keep.includes(key.keyId)).map(asKey), ...revealedKeys]);
    const setRule = ownerKeyRotationFailure(state.ownerKeyEpochs, ownerKeys);
    if (setRule !== undefined) throw new IronTrellisError("INVALID_INPUT", false, setRule, { code: "TRANSITION_INVALID" });
    // The new commitment: exactly the keys given, each new to this history (a committed key this recovery does not reveal may be listed again to keep it).
    const nextKeys: readonly OwnerKey[] = Object.freeze([...o.nextSigners.map(asKey), ...o.nextPublicKeys.map((k, i) => asKey(publicKeySigner(k, `next-key:${i + 1}`)))]);
    const nextKeyDigests: readonly ContentHash[] = Object.freeze(nextKeys.map((key) => ownerKeyDigest(key)));
    if (new Set(nextKeyDigests).size !== nextKeyDigests.length) throw new IronTrellisError("INVALID_INPUT", false, "a new next key is given twice", { reason: "DUPLICATE_KEY" });
    for (const key of nextKeys) {
      if ([...ownerKeys, ...declared].some((k) => sameKeyMaterial(k, key))) throw new IronTrellisError("INVALID_INPUT", false, "a new next key must be a new key: not a key of the new owner set, and no key this history declared", { reason: "NEXT_KEY_NOT_NEW" });
    }
    const droppedCommitments: readonly ContentHash[] = Object.freeze(committed.filter((digest) => !revealedDigests.includes(digest) && !nextKeyDigests.includes(digest)));
    const ownerPolicy = o.ownerPolicy ?? (o.resetPolicy ? undefined : epoch.policy);
    if (ownerPolicy !== undefined) {
      const invalid = ownerPolicyFailure(ownerPolicy, ownerKeys);
      if (invalid !== undefined) {
        throw new IronTrellisError("INVALID_INPUT", false, `${invalid}${o.ownerPolicy === undefined ? " (the policy in force, restated for the new owner keys: pass ownerPolicy for the new set, or resetPolicy)" : ""}`, { code: "EVENT_DATA_INVALID", ...ownerPolicyExcess(ownerPolicy, ownerKeys) });
      }
    }
    const unsigned = newEvent(config, "OWNER_KEYS_ROTATED", config.now(), { ownerKeys, reason: o.reason, nextKeyDigests, ...(ownerPolicy === undefined ? {} : { ownerPolicy }) });
    requireNotBeforeHead(unsigned.timestamp, head);
    assertNoSuccessionBlock(state, unsigned);
    try { assertCapacityTransition(state, [unsigned]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
    const rule = controlRuleAt(state, unsigned, next);
    const signers = eligibleSigners(unsigned, rule);
    const challengeHash = controlChallenge(state, unsigned, head);
    const challenge = controlAuthorizationChallenge({
      domain: state.genesis.domain, eventId: unsigned.id, eventType: unsigned.type, timestamp: unsigned.timestamp,
      previousHead: { hash: head.hash, position: head.position }, effectHash: controlEffectHash(unsigned, state.hashAlgorithm),
    });
    const revealedIds: readonly string[] = Object.freeze(revealedKeys.map((key) => key.keyId));
    const retired: readonly string[] = Object.freeze(currentKeys.filter((key) => !o.keep.includes(key.keyId)).map((key) => key.keyId));
    const pendingProofs: readonly string[] = Object.freeze(o.revealedElsewhere.map((key) => key.keyId));
    // Who signs here (the ruling on Astra's M = 1 block): every revealed signer; a held current key only while the revealed
    // keys cannot meet the quorum (it still signs the witness head statements, as the rotation's old key).
    const revealedCounting = signers.filter((s) => revealedIds.includes(s.keyId) && s.counts).length;
    const ownSigns = own !== undefined && (recoveryOrderForTests === "current-first" || revealedCounting < rule.required);
    const signOrder: readonly Signer[] = recoveryOrderForTests === "current-first" && ownSigns ? [own!, ...o.revealed] : [...o.revealed, ...(ownSigns ? [own!] : [])];
    // Classified before anything is signed, on the control entries as they will be recorded (one under M = 1).
    const planned = recoveryOrderForTests === "current-first" ? [...signOrder.map((x) => x.keyId), ...pendingProofs] : [...revealedIds, ...(ownSigns ? [own!.keyId] : [])];
    const recorded = rule.required >= 2 ? planned : planned.slice(0, 1);
    const probe: CanonicalEvent = Object.freeze({
      ...unsigned, data: Object.freeze({
        ...unsigned.data, controlAuthorization: Object.freeze({ keyId: recorded[0] ?? "", signature: "0x" }),
        ...(recorded.length > 1 ? { [ADDITIONAL_CONTROL_AUTHORIZATIONS]: Object.freeze(recorded.slice(1).map((keyId) => Object.freeze({ keyId, signature: "0x" }))) } : {}),
      }),
    });
    const unclassified = recoveryClassificationRefusal(epoch, probe);
    if (unclassified !== undefined) throw unclassified;
    // Dispositions follow the rotation at its canonical time. A single signature must meet the
    // recovered policy's human floor, even when an AGENT key signed the rotation under the old policy.
    const localRecovered = own !== undefined && o.keep.includes(own.keyId) ? [own, ...o.revealed] : o.revealed;
    const dispositionRequired = effectiveThreshold(ownerPolicy, "OVERRIDE_DISPOSITION_RECORDED");
    const dispositionSigner = dispositionRequired === 1
      ? localRecovered.find(key => ownerKeys.some(member => member.keyId === key.keyId && sameKeyMaterial(member, key)) &&
          signerClass(ownerPolicy, ownerKeys, key, unsigned.timestamp) === "HUMAN")
      : undefined;
    const oldDispositionRequired = effectiveThreshold(epoch.policy, "OVERRIDE_DISPOSITION_RECORDED");
    const missingRotation = Math.max(0, rule.required - signOrder.filter(key => signers.some(s => s.keyId === key.keyId && s.counts)).length);
    const eligible = eligibleSigners({ ...unsigned, type: "OVERRIDE_DISPOSITION_RECORDED" },
      { keys: ownerKeys, policy: ownerPolicy, required: dispositionRequired });
    const localKeys = localRecovered.filter(key => ownerKeys.some(member => member.keyId === key.keyId && sameKeyMaterial(member, key)));
    const localIds = selectRecoveryDispositionKeys(eligible, localKeys.map(key => key.keyId), dispositionRequired);
    const localQuorum = dispositionRequired > 1 && localIds.length === dispositionRequired &&
      eligible.some(key => localIds.includes(key.keyId) && key.class === "HUMAN");
    const localBatch = localQuorum && missingRotation === 0 && pendingProofs.length === 0;
    const directoryRecovery = checkDisposition && directory && (dispositionRequired > 1 || oldDispositionRequired > 1 ||
      (missingRotation > 0 && !pendingProofs.length && o.revealed.length > 0) || (pendingProofs.length > 0 && !dispositionSigner));
    let dispositionApprovals: OwnerRecoveryPlan["dispositionApprovals"];
    if (directoryRecovery) {
      if (rule.required === 1 && !revealedCounting)
        throw dispositionSignatureRefusal("A single-signature recovery needs a counting revealed owner", true);
      if (signers.filter(key => key.counts).length < rule.required)
        throw dispositionSignatureRefusal("The eligible owners cannot meet the recovery rotation quorum", true);
      if (eligible.filter(key => key.counts).length < dispositionRequired || !eligible.some(key => key.counts && key.class === "HUMAN"))
        throw dispositionSignatureRefusal("The recovered owners cannot satisfy the disposition quorum and HUMAN requirement", true);
      const local = localBatch ? localIds : selectRecoveryDispositionKeys(eligible, signOrder.map(key => key.keyId), dispositionRequired);
      const needsHuman = !eligible.some(key => local.includes(key.keyId) && key.class === "HUMAN");
      dispositionApprovals = Object.freeze({ required: dispositionRequired, local: Object.freeze(local),
        additional: Math.max(needsHuman ? 1 : 0, dispositionRequired - local.length), needsHuman });
    }
    if (checkDisposition && !directoryRecovery && localBatch) dispositionApprovals = Object.freeze({
      required: dispositionRequired, local: Object.freeze(localIds), additional: 0, needsHuman: false,
    });
    const plan: OwnerRecoveryPlan = Object.freeze({
      previousHead: head, ownerKeys, revealed: revealedIds, kept: o.keep, retired, nextKeyDigests, droppedCommitments, ...(ownerPolicy === undefined ? {} : { ownerPolicy }),
      required: rule.required, signers, signHere: Object.freeze(signOrder.map((signer) => signer.keyId)), pendingProofs,
      ...(dispositionSigner === undefined || directoryRecovery ? {} : { dispositionSigner: dispositionSigner.keyId }),
      ...(dispositionApprovals ? { dispositionApprovals, additionalRotationApprovals: missingRotation } : {}),
    });
    if (checkDisposition && !directoryRecovery && !localBatch) {
      if (dispositionRequired > 1) throw dispositionSignatureRefusal(`The recovered owner policy needs ${dispositionRequired} signatures for the disposition`, true, undefined, dispositionRequired);
      if (dispositionSigner === undefined) {
        throw dispositionSignatureRefusal(localRecovered.length === 0 ? "No recovered owner key is available here to sign the disposition" :
          "No locally held recovered key qualifies as HUMAN under the recovered policy at the disposition timestamp", true, undefined, undefined,
          // f22 MR-190: which recovered-key condition failed, as a closed token.
          localRecovered.length === 0 ? "NO_RECOVERED_KEY_HERE" : "NO_HUMAN_RECOVERED_KEY");
      }
    }
    let directoryBatch: RecoveryInternals["directory"];
    if (directoryRecovery && !planOnly) {
      const scope = dispositionScope;
      const paths = ["owner recover", ...(o.emergency ? ["owner recover --emergency"] : []), ...(o.resetPolicy ? ["owner recover --reset-policy"] : [])];
      if (!scope || scope.recorded || canonicalEncode(scope.dispositions.map(d => d.path)) !== canonicalEncode(paths))
        throw new IronTrellisError("INVALID_INPUT", false, "The recovery override records must match the selected recovery flags.");
      const records = scope.dispositions.map(d => newEvent(config, "OVERRIDE_DISPOSITION_RECORDED", unsigned.timestamp, sameAppendRecordData(d, [unsigned.id])));
      checkRotationRecords(unsigned, records, "owner recover", true);
      try { assertCapacityTransition(state, [unsigned, ...records]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
      directoryBatch = { scope, records, operationId: randomUUID(), needsRotation: missingRotation > 0 || pendingProofs.length > 0 };
    }
    if (planOnly) return plan;
    // Astra (recovery scope review 01, condition 5): the operator sees the exact sets before anything is signed.
    const checkLocal = directoryBatch ? signingAttempt(head, config.authorize!.operationDeadline, config.authorize!.operationMonotonicDeadline) : undefined;
    const scope = directoryBatch?.scope;
    const waitForSigner = async <T>(call: () => Promise<T>): Promise<T> => {
      if (!scope) return call();
      checkLocal!();
      const around = { suspend: () => { dispositionScope = undefined; }, resume: () => { dispositionScope = scope; } };
      const hold = await pauseOperation(around);
      try { return await call(); } finally { await resumeOperation(hold, around); checkLocal!(); }
    };
    if (o.confirm !== undefined) await waitForSigner(() => o.confirm!(plan));
    // Each key signs the challenge once; a revealed key's signature is both its control authorization and its proof of possession.
    const context = { purpose: "control-authorization" as const, historyId: state.eventHistoryHashes[0]! };
    const entries: ControlAuthorizationEntry[] = [];
    const proofs: RecoveryProof[] = [];
    for (const signer of signOrder) {
      const signature = await waitForSigner(() => signWith(signer, challengeHash, context));
      const suite = suiteFor(signer.scheme);
      if (!suite.verify(challengeHash, signature, suite.normalizeCredential(signer.credential))) {
        throw new IronTrellisError("KEY_UNAVAILABLE", false, `the signer for ${signer.keyId} returned a signature that does not verify against its key; nothing was written`, { reason: "BAD_SIGNATURE", keyId: signer.keyId });
      }
      entries.push(Object.freeze({ keyId: signer.keyId, signature }));
      if (o.revealed.includes(signer)) proofs.push(Object.freeze({ keyId: signer.keyId, scheme: signer.scheme, signature }));
    }
    const event = recoveryEvent(unsigned, entries, proofs, ownerKeys, rule.required, signers);
    // When every revealed key signed here, every rule but the count is checked now (the count at the commit).
    if (pendingProofs.length === 0 && entries.length > 0) {
      const prospective = withProspectiveEvent(state, event, undefined, { deferQuorum: true });
      if (!prospective.ok) throw prospectiveRefusal(state, event, next, prospective);
    }
    const prepared: PreparedOwnerRecovery = Object.freeze({
      event, previousHead: head, challenge, challengeHash, required: rule.required, signers, signed: Object.freeze(entries.map((e) => e.keyId)), pendingProofs, ownerKeys,
      revealed: revealedIds, kept: o.keep, retired,
      nextKeyDigests, droppedCommitments, ...(ownerPolicy === undefined ? {} : { ownerPolicy }),
    });
    const dispositionSigners = localBatch ? localIds.map(id => localKeys.find(key => key.keyId === id)!)
      : dispositionSigner ? [dispositionSigner] : [];
    recoveryInternals.set(prepared, Object.freeze({ revealed: o.revealed, own, dispositionSigners,
      ...(directoryBatch ? { directory: directoryBatch } : {}), emergency: o.emergency }));
    return prepared;
  };
  /**
   * `commitOwnerRecovery`: the other signatures merged (each checked; a revealed key's entry is installed as its proof of
   * possession too), then every replay rule (the quorum included) on the current state, before anything is appended or any
   * witness is asked; then the shared rotation commit (two-phase with bound witnesses).
   */
  const commitRecovery = async (prepared: PreparedOwnerRecovery, additionalInput: unknown): Promise<OwnerRecoveryResult> => {
    const inner = recoveryInternals.get(prepared);
    if (inner === undefined) throw new IronTrellisError("INVALID_INPUT", false, "not a recovery this handle prepared, or one already committed: prepare it again with prepareOwnerRecovery");
    const additional = additionalInput === undefined ? [] : authorizationEntries(additionalInput, prepared.signed.length ? 63 : 64);
    const data = prepared.event.data as Readonly<Record<string, unknown>>;
    const proofs: RecoveryProof[] = [...((data.nextKeyAuthorizations ?? []) as readonly RecoveryProof[])];
    // Every signature made at prepare time, in signing order (a proof-only signature under M = 1 included).
    const entries: ControlAuthorizationEntry[] = ([data.controlAuthorization, ...((data[ADDITIONAL_CONTROL_AUTHORIZATIONS] ?? []) as readonly unknown[])].filter((e) => e !== undefined)) as ControlAuthorizationEntry[];
    for (const proof of proofs) if (!entries.some((e) => e.keyId === proof.keyId)) entries.push(Object.freeze({ keyId: proof.keyId, signature: proof.signature }));
    for (const entry of additional) {
      const signer = prepared.signers.find((s) => s.keyId === entry.keyId);
      if (signer === undefined) {
        throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, `${entry.keyId} may not sign this recovery (not an owner key in force, nor a committed key it reveals); nothing was written`, { reason: "NOT_ELIGIBLE", keyId: entry.keyId });
      }
      if (entries.some((e) => e.keyId === entry.keyId)) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, `${entry.keyId} signed this recovery twice; nothing was written`, { reason: "DUPLICATE_SIGNER", keyId: entry.keyId });
      const suite = suiteFor(signer.scheme);
      let valid = false;
      try { valid = suite.isSignature(entry.signature) && suite.verify(prepared.challengeHash, entry.signature, suite.normalizeCredential(signer.credential)); } catch { valid = false; }
      if (!valid) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, `the signature of ${entry.keyId} does not verify over this recovery's challenge; nothing was written`, { reason: "BAD_SIGNATURE", keyId: entry.keyId });
      entries.push(entry);
      if (prepared.revealed.includes(entry.keyId)) proofs.push(Object.freeze({ keyId: entry.keyId, scheme: signer.scheme, signature: entry.signature }));
    }
    const missing = prepared.revealed.filter((keyId) => !proofs.some((proof) => proof.keyId === keyId));
    if (missing.length > 0) {
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, `every key a recovery reveals must sign it (proof of possession); missing: ${missing.join(", ")}; nothing was written`, { reason: "PROOF_MISSING", missing });
    }
    const unsigned: CanonicalEvent = Object.freeze({ id: prepared.event.id, type: prepared.event.type, timestamp: prepared.event.timestamp, data: controlEffect(data) });
    const event = recoveryEvent(unsigned, entries, proofs, prepared.ownerKeys, prepared.required, prepared.signers);
    // Before anything is appended or sent: the event as it will be recorded must be a recovery to replay, judged on the
    // state it was prepared on (a moved history is HISTORY_CONFLICT first, as everywhere).
    {
      const now = current();
      if (!sameHead(now.head, prepared.previousHead)) {
        throw new IronTrellisError("HISTORY_CONFLICT", false, `the history moved since the recovery was prepared (prepared at ${prepared.previousHead.position}, now at ${now.head.position}). ${PREPARE_AGAIN}`, { prepared: prepared.previousHead, head: now.head });
      }
      const refusal = recoveryClassificationRefusal(now.ownerKeyEpochs.at(-1)!, event);
      if (refusal !== undefined) throw refusal;
    }
    const leftover = await resolveLeftoverRotation();
    if (leftover !== undefined) {
      throw new IronTrellisError("WITNESS_UNAVAILABLE", false, `a prepared owner key rotation (position ${leftover.head.position}) is outstanding and is not settled: run irontrellis witness sync when the witnesses answer, then retry; nothing was written`,
        leftoverDetail(leftover));
    }
    // The handle signs on with a key of the new set it holds: its own key when kept, else the first revealed signer here.
    const signerAfter = inner.own !== undefined && prepared.kept.includes(inner.own.keyId) ? inner.own : inner.revealed[0];
    const firstRevealed = prepared.ownerKeys.find((key) => key.keyId === prepared.revealed[0])!;
    const incoming: Signer = inner.revealed[0] ?? publicKeySigner(firstRevealed.credential, firstRevealed.keyId);
    let fileKey: Signer | undefined;
    if (presentOrRefuse(ownerKeyPathFor(config.historyFile))) { try { fileKey = loadOwnerKeyFile(ownerKeyPathFor(config.historyFile)); } catch { fileKey = undefined; } }
    const recoveryScope = dispositionScope;
    if (inner.directory && (inner.directory.scope !== recoveryScope || recoveryScope.recorded || !config.authorize))
      throw new IronTrellisError("INVALID_INPUT", false, "The recovery requires its original approval scope.");
    const batch = inner.directory ? await signControlBatch(current(), prepared.previousHead,
      [{ ...event, data: controlEffect(prepared.event.data) }], config.authorize!, "owner recovery", recoveryScope, undefined,
      { rotation: event, held: [...inner.revealed, ...(inner.own ? [inner.own] : [])], records: inner.directory.records, operationId: inner.directory.operationId,
        ...(inner.dispositionSigners.length > 1 ? { localDispositionKeys: inner.dispositionSigners } : {}),
        ...(inner.directory.needsRotation ? { initialRecovery: prepared.event } : {}),
        ...(prepared.pendingProofs.length ? { remoteProofs: prepared.pendingProofs } : {}) }) : undefined;
    const obtain = async (): Promise<PreparedOwnerKeyRotation> => {
      batch?.checkAttempt();
      if (batch && (dispositionScope !== recoveryScope || presentOrRefuse(pendingRotationPathFor(config.historyFile))))
        throw new IronTrellisError("HISTORY_CONFLICT", false, "Recovery scope or pending rotation changed while collecting approvals.");
      const state = current(), head = state.head;
      if (!sameHead(head, prepared.previousHead)) {
        throw new IronTrellisError("HISTORY_CONFLICT", false, `the history moved since the recovery was prepared (prepared at ${prepared.previousHead.position}, now at ${head.position}). ${PREPARE_AGAIN}`, { prepared: prepared.previousHead, head });
      }
      const rule = controlRuleAt(state, event, head.position + 1);
      const quorum = controlQuorumFailure(event, rule);
      if (quorum !== undefined) throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, quorum.reason, { required: quorum.required, present: quorum.present });
      const prospective = withProspectiveEvent(state, event);
      if (!prospective.ok) throw prospectiveRefusal(state, event, head.position + 1, prospective);
      const rotation: PreparedOwnerKeyRotation = Object.freeze({
        event, previousHead: head, head: prospective.head, ownerKeys: prepared.ownerKeys, keyId: incoming.keyId, retired: prepared.retired, fromPosition: prospective.head.position + 1,
        preRotated: true, nextKeyDigests: prepared.nextKeyDigests, signedBy: (event.data.controlAuthorization as ControlAuthorizationEntry).keyId, required: prepared.required, challenge: prepared.challenge, challengeHash: prepared.challengeHash,
        files: Object.freeze({}),
      });
      // Version set 2.3, inside withDisposition: the recovery's dispositions ride in its append, signed by a key of the
      // new set held here (the recovered set governs from the next position).
      let disposition: Readonly<{ records: readonly CanonicalEvent[]; heads: readonly HistoryHead[]; head: HistoryHead }> | undefined;
      const scope = dispositionScope;
      if (scope !== undefined && scope.recorded !== undefined && scope.types.includes("OWNER_KEYS_ROTATED")) throw scopeAlreadyRecorded("OWNER_KEYS_ROTATED");
      if (scope !== undefined && scope.recorded === undefined && scope.types.at(-1) === "OWNER_KEYS_ROTATED") {
        if (!prospective.ok) throw new IronTrellisError("INVALID_INPUT", false, "unreachable: the recovery was not checked");
        if (batch) {
          disposition = { records: batch.presigned.slice(1), heads: batch.heads.slice(1), head: batch.heads.at(-1)! };
        } else {
          disposition = await rotationDispositions(scope, event, prospective.state, prospective.head, inner.dispositionSigners);
        }
      }
      rotationInternals.set(rotation, Object.freeze({
        ...(batch ? { checkBeforePublication: batch.checkAttempt, directory: {
          operationId: batch.operation!.operationId, deadline: batch.operation!.deadline, witnesses: directoryWitnessSet(state),
        } } : {}), incoming, oldSigner: inner.own ?? incoming, fileKey, nextNext: undefined, consumedNextFile: undefined, commitOnly: false, emergency: inner.emergency, recovery: Object.freeze({ signerAfter }),
        ...(disposition === undefined ? {} : { disposition }),
      }));
      // Every check passed: committed at most once from here (a refused commit leaves the prepared recovery usable).
      recoveryInternals.delete(prepared);
      return rotation;
    };
    // The report comes from replay's classification of the recorded event (the ruling), never from this call path.
    const summary = (eventId: string): Readonly<{ recovery: OwnerRecoveryResult["recovery"] }> => {
      const last = lastRecoveryOf(current());
      if (last === null || last.eventId !== eventId) {
        throw new IronTrellisError("WRITE_UNCONFIRMED", true, `the recorded rotation ${eventId} is not classified as a recovery by replay; read owner status before acting on it`, { eventId });
      }
      return Object.freeze({ recovery: Object.freeze({ revealed: last.revealed, kept: prepared.kept, droppedCommitments: last.droppedCommitments }) });
    };
    if (witnessSessionOf(store)?.hasBoundWitnesses === true && !inner.emergency) {
      const twoPhase = await twoPhaseRotation(obtain, { check: inner.own === undefined });
      return Object.freeze({ ...twoPhase, ...summary(twoPhase.eventId) });
    }
    const rotated = await lockedRotation(async (writer) => commitRotation(writer, await obtain()));
    // CHECKPOINT-OUTCOME-01: the recovery is committed from here.
    const committed = { eventId: rotated.eventId, position: rotated.head.position };
    return afterCommit(committed, async () => {
      await attested(store).catch(() => undefined); // judged by settleAfterAppend below
      const bundled = witnessSessionOf(store)?.active === true ? await writeBundleReported(rotated.head.position, undefined, [inner.own]) : {};
      const outcome = await settleAfterAppend(store, committed, () => afterRotation());
      return withOutcome(Object.freeze({ ...rotated, emergency: inner.emergency, ...bundled, ...incompleteOf(), ...summary(rotated.eventId) }), outcome);
    });
  };
  /**
   * `recoverOwnerKeys`: prepared, then the missing signatures from the handle's authorizer (told which keys must sign), then
   * committed. The authorizer runs without the operation lock, as for every co-signed write (the commit re-checks the head).
   */
  const recover = async (o: ReturnType<typeof recoveryOptions>): Promise<OwnerRecoveryResult> => {
    const prepared = await prepareRecovery(o) as PreparedOwnerRecovery;
    const present = prepared.signed.filter((keyId) => prepared.signers.some((s) => s.keyId === keyId && s.counts)).length;
    if (present >= prepared.required && prepared.pendingProofs.length === 0) return commitRecovery(prepared, undefined);
    if (config.authorize === undefined) {
      throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
        `the recovery needs ${prepared.required} counting signature${prepared.required === 1 ? "" : "s"} (${present} made here)${prepared.pendingProofs.length === 0 ? "" : ` and the signatures of ${prepared.pendingProofs.join(", ")}, which it reveals`}: give the handle an authorizer (irontrellis: --cosign-dir), or use prepareOwnerRecovery and commitOwnerRecovery; nothing was written`,
        { reason: "NEEDS_COSIGNERS", required: prepared.required, present, pendingProofs: prepared.pendingProofs });
    }
    const directory = recoveryInternals.get(prepared)?.directory;
    const event = directory ? { ...prepared.event, data: controlEffect(prepared.event.data) } : prepared.event;
    const effects = directory ? [event, ...directory.records] : [];
    const remoteProofs = prepared.pendingProofs.length ? prepared.pendingProofs : undefined;
    if (directory) recoveryDispositionSigningRounds(current(), effects, undefined, recoveryRequester(prepared.event), prepared.event, undefined, remoteProofs);
    const view: PreparedControlEvent = Object.freeze({
      event, previousHead: prepared.previousHead, challenge: prepared.challenge, challengeHash: prepared.challengeHash, required: prepared.required, signers: prepared.signers,
      ...(directory ? { operation: { operationId: directory.operationId, requestId: randomUUID(), ordinal: 1, deadline: config.authorize.operationDeadline!,
        baseHead: prepared.previousHead, effects, signedPrefix: [], initialRecovery: prepared.event, ...(remoteProofs ? { remoteProofs } : {}) } } : { signed: prepared.signed, mustSign: prepared.pendingProofs }),
    });
    const digest = preparedDigest(view);
    const copy = deepFreeze(JSON.parse(JSON.stringify(view)) as PreparedControlEvent);
    let given: unknown;
    const around = directory ? { suspend: () => { dispositionScope = undefined; }, resume: () => { dispositionScope = directory.scope; } } : undefined;
    const check = directory ? signingAttempt(prepared.previousHead, config.authorize.operationDeadline, config.authorize.operationMonotonicDeadline) : undefined;
    check?.();
    const hold = await pauseOperation(around);
    try { given = await config.authorize(copy); } finally { await resumeOperation(hold, around); }
    check?.();
    if (preparedDigest(view) !== digest || preparedDigest(copy) !== digest) {
      throw new IronTrellisError("INVALID_INPUT", false, "owner key recovery: the prepared event changed while the co-signatures were collected; nothing was written", { reason: "PREPARED_EVENT_CHANGED" });
    }
    let others: readonly ControlAuthorizationEntry[];
    const maxRemote = prepared.signed.length ? 63 : 64;
    try { others = authorizationEntries(given, maxRemote); } catch {
      throw new IronTrellisError("INVALID_INPUT", false, `owner key recovery: authorize must return an array of at most ${maxRemote} { keyId, signature } entries`, { reason: "AUTHORIZE_RESULT_INVALID" });
    }
    return commitRecovery(prepared, others.filter((entry) => !prepared.signed.includes(entry.keyId)));
  };

  /**
   * Known issue 22: the whole remaining succession applied, unsigned, on a private fork before the first co-signed step
   * (replay's internal applyUnsignedPreflight: every transition rule, no signature read). It needs no signature, so it
   * runs for every kind of signer (Astra 174501Z, the Coordinator's ruling). A step whose TRANSITION would be refused
   * stops the handover before anything is written; signatures, the count and the time rules are checked only at each
   * step's submit, so a later step can still be refused after an earlier one is committed (Astra 181337Z). The trial
   * state never leaves this function and is marked as a preflight state.
   */
  const dryRunSuccession = async (state: ReplayState, remaining: ReturnType<typeof successionSteps>): Promise<"CHECKED"> => {
    requireOwnerKey(state, "the handover");
    const at = config.now();
    requireNotBeforeHead(at, state.head);
    let trial = forkReplayState(state);
    if (trial === undefined) {
      trial = createReplayState(state.format);
      const replayed = replayFrom(trial, state.events);
      requireCondition(replayed.status === "ACCEPTED", "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(replayed.status === "ACCEPTED" ? {} : { code: replayed.code }) });
    }
    for (const step of remaining) {
      const applied = applyUnsignedPreflight(trial, Object.freeze({ ...step, timestamp: at }));
      if (!applied.ok) throw new IronTrellisError("TRANSITION_REJECTED", false, `the handover cannot complete (dry run, ${step.type}): ${applied.reason}; nothing was written`, { reason: "SUCCESSION_DRY_RUN", code: applied.code, step: step.id });
    }
    return "CHECKED";
  };
  /**
   * ROADMAP 1.1(b): the other owners' entries for a prepared rotation through the handle's authorizer, which sees it as a
   * prepared control event (with its eligible signers); never called when the rotation needs one signature. The same
   * hash check as collectAuthorizations; this handle's own entry is already in the event (it signed when preparing).
   */
  const rotationAuthorizations = async (prepared: PreparedOwnerKeyRotation, authorize: ControlAuthorizer, what: string): Promise<readonly ControlAuthorizationEntry[]> => {
    if (prepared.required <= 1) return Object.freeze([]);
    const state = current();
    const view: PreparedControlEvent = Object.freeze({
      event: prepared.event, previousHead: prepared.previousHead, challenge: prepared.challenge, challengeHash: prepared.challengeHash, required: prepared.required,
      signers: eligibleSigners(prepared.event, controlRuleAt(state, prepared.event, prepared.previousHead.position + 1)),
    });
    const digest = preparedDigest(view);
    const copy = deepFreeze(JSON.parse(JSON.stringify(view)) as PreparedControlEvent);
    // The co-signers' wait runs outside the handle's operation lock (known issue 22, Astra 181152Z).
    let given: unknown;
    const hold = await pauseOperation();
    try { given = await authorize(copy); } finally { await resumeOperation(hold); }
    if (preparedDigest(view) !== digest || preparedDigest(copy) !== digest) {
      throw new IronTrellisError("INVALID_INPUT", false, `${what}: the prepared rotation changed while the co-signatures were collected; nothing was written`, { reason: "PREPARED_EVENT_CHANGED" });
    }
    let others: readonly ControlAuthorizationEntry[];
    try { others = authorizationEntries(given, 63); } catch {
      throw new IronTrellisError("INVALID_INPUT", false, `${what}: authorize must return an array of { keyId, signature } entries (authorizeControlEvent), at most 63`, { reason: "AUTHORIZE_RESULT_INVALID" });
    }
    return Object.freeze(others.filter((entry) => entry.keyId !== prepared.signedBy));
  };
  /** A single-signer pre-check refusal that a co-signed path can answer: nothing was signed or written. */
  const needsCosigners = (error: unknown): boolean =>
    config.authorize !== undefined && store.format === TRELLIS2_FORMAT && error instanceof IronTrellisError && error.code === "CONTROL_AUTHORIZATION_INVALID" && ((error.detail as { required?: unknown } | undefined)?.required as number) > 1;
  /** `commitNextKey` / `prepareNextKeyCommitment` input, checked before anything is read or written (a rotation's next-key checks). */
  const nextKeyCommitmentOptions = (input: NextKeyCommitment): RotationOptions => {
    requireCondition(input !== null && typeof input === "object" && !Array.isArray(input) &&
      Object.keys(input).every((key) => ["nextSigner", "nextPublicKey", "nextKeyReference", "reason", "emergency", "ownerPolicy", "resetPolicy"].includes(key)));
    requireCondition(input.nextSigner === undefined || isSigner(input.nextSigner));
    if ([input.nextSigner, input.nextPublicKey, input.nextKeyReference].filter((v) => v !== undefined).length > 1) {
      throw new IronTrellisError("INVALID_INPUT", false, "pass the next key once: nextSigner, nextPublicKey or nextKeyReference");
    }
    if (store.format === undefined || !isTrellis(store.format)) throw new IronTrellisError("INVALID_INPUT", false, "a next-key commitment needs an owner-signed history (legacy histories have no owner keys)");
    // The same input checks as a rotation's new next key (public key syntax, reference shape, reason, emergency).
    const checked = rotationOptions({
      ...(input.nextSigner === undefined ? {} : { newNextSigner: input.nextSigner }), ...(input.nextPublicKey === undefined ? {} : { newNextPublicKey: input.nextPublicKey }),
      ...(input.nextKeyReference === undefined ? {} : { newNextKeyReference: input.nextKeyReference }), reason: input.reason ?? "next-key commitment",
      ...(input.emergency === undefined ? {} : { emergency: input.emergency }),
      ...(input.ownerPolicy === undefined ? {} : { ownerPolicy: input.ownerPolicy }), ...(input.resetPolicy === undefined ? {} : { resetPolicy: input.resetPolicy }),
    });
    return checked;
  };

  const owner: LocalOwner = {
    format: store.format as HistoryFormat,
    async createAgent(input) {
      return write("AGENT_CREATED", { agentId: ordinaryHookName(record(input, ["id"]).id), principalId: config.owner, controllerId: config.controller, initialControlEpoch: 1 });
    },
    async createRole(input) {
      const r = record(input, ["id"], ["exclusive"]);
      if (Object.hasOwn(r, "exclusive")) requireCondition(typeof r.exclusive === "boolean");
      // Both event formats require `exclusive === true` (events.ts ROLE_CREATED): refuse a shared role before any clock read or write.
      if (r.exclusive === false) throw new IronTrellisError("INVALID_INPUT", false, "only exclusive roles are supported in this release");
      return write("ROLE_CREATED", { roleId: ordinaryHookName(r.id), principalId: config.owner, exclusive: true });
    },
    async grant(input) {
      const r = record(input, ["to", "actions", "resources", "expiresAt"], ["id", "hookGrantAt", ...GRANT_OPTIONAL]);
      if (Object.hasOwn(r, "hookGrantAt")) {
        requireCondition(!Object.hasOwn(r, "id") && !GRANT_OPTIONAL.some(key => Object.hasOwn(r, key)));
        const id = compactHookId("grant", identifier(r.to), time(r.hookGrantAt));
        requireCondition(id !== undefined);
        { const checked = witnessChecked(); if (checked !== undefined) await checked; }
        const state = current();
        unusedHookName(state, id);
        return write("AUTHORITY_GRANTED", { grant: permissionGrant({ ...r, id }, config.owner, state) }, hookCreationId(id), hookWrite);
      }
      ordinaryHookName(r.id);
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      return write("AUTHORITY_GRANTED", { grant: permissionGrant(r, config.owner, current()) });
    },
    async delegate(input) {
      const r = record(input, [...GRANT_REQUIRED, "parent", "from"], GRANT_OPTIONAL.filter((key) => key !== "parent" && key !== "from"));
      ordinaryHookName(r.id);
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      return write("AUTHORITY_GRANTED", { grant: permissionGrant(r, config.owner, current()) });
    },
    async prohibit(input) {
      const r = record(input, ["id", "actions", "resources"], ["subject", "root", "anchor", "from", "global", "expiresAt", "notBefore", "maxAmount"]);
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      if (Object.hasOwn(r, "global")) requireCondition(typeof r.global === "boolean");
      const common = { kind: "PROHIBITION" as const, authorityId: ordinaryHookName(r.id), ...optional(r, "subject", identifier, "subjectActorId"), constraints: constraintsOf(r) };
      if (r.global === true) {
        requireCondition(!Object.hasOwn(r, "root") && !Object.hasOwn(r, "anchor") && !Object.hasOwn(r, "from"));
        return write("AUTHORITY_GRANTED", { grant: { ...common, scope: "GLOBAL", grantorId: current().genesis.globalPolicySourceId } });
      }
      requireCondition(Object.hasOwn(r, "root"));
      const anchor = Object.hasOwn(r, "anchor") ? { parentAuthorityId: identifier(r.anchor) } : {};
      const from = Object.hasOwn(r, "from") ? identifier(r.from) : config.owner;
      const root = identifier(r.root);
      try { return await write("AUTHORITY_GRANTED", { grant: { ...common, scope: "ROOT", grantorId: from, rootAuthorityId: root, ...anchor } }); } catch (error) {
        const outside = error instanceof IronTrellisError && error.code === "TRANSITION_REJECTED" && error.message.endsWith("prohibition not attenuated");
        const parent = outside ? current().authorities.get(anchor.parentAuthorityId ?? root)?.grant.constraints : undefined;
        const why = parent === undefined ? undefined : prohibitionMisses(parent, common.constraints);
        if (!outside || why === undefined) throw error;
        throw new IronTrellisError("TRANSITION_REJECTED", false, `${error.message}: ${why}. A global prohibition with a subject bars that agent whatever its grants say`, error.detail);
      }
    },
    async revoke(authority) {
      const authorityId = identifier(authority);
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      // A global prohibition is the policy source's (prohibit), and replay lets only that source withdraw it; everything else is withdrawn as the owner.
      const state = current(), grant = state.authorities.get(authorityId)?.grant;
      const revokerId = grant?.kind === "PROHIBITION" && grant.scope === "GLOBAL" ? state.genesis.globalPolicySourceId : config.owner;
      return write("AUTHORITY_REVOKED", { authorityId, revokerId });
    },
    async appoint(input) {
      const r = record(input, ["agent", "role", "number"], ["tenure", "hookTenure", "succession"]);
      const number = time(r.number);
      requireCondition(number > 0);
      if (Object.hasOwn(r, "hookTenure")) {
        requireCondition(r.hookTenure === true && !Object.hasOwn(r, "tenure") && !Object.hasOwn(r, "succession"));
        const roleId = identifier(r.role), roleTenureId = compactHookId("tenure", roleId, number);
        requireCondition(roleTenureId !== undefined);
        unusedHookName(current(), roleTenureId);
        return write("AGENT_APPOINTED", {
          agentId: identifier(r.agent), roleId, roleTenureId, tenureNumber: number, principalId: config.owner,
        }, hookCreationId(roleTenureId), hookWrite);
      }
      ordinaryHookName(r.tenure);
      return write("AGENT_APPOINTED", {
        agentId: identifier(r.agent), roleId: identifier(r.role), roleTenureId: identifier(r.tenure), tenureNumber: number, principalId: config.owner,
        ...(Object.hasOwn(r, "succession") ? { successionRuleId: identifier(r.succession) } : {}),
      });
    },
    async unappoint(input) {
      const r = record(input, ["agent", "role", "tenure"]);
      return write("AGENT_UNAPPOINTED", { agentId: identifier(r.agent), roleId: identifier(r.role), roleTenureId: identifier(r.tenure), principalId: config.owner });
    },
    async terminate(input) {
      const r = record(input, ["agent", "succession", "role", "tenure"]);
      return write("AGENT_TERMINATED", {
        agentId: identifier(r.agent), principalId: config.owner, successionRuleId: identifier(r.succession), roleId: identifier(r.role), roleTenureId: identifier(r.tenure),
      });
    },
    async declareSuccession(input) {
      const r = record(input, ["id", "from", "to", "role"]);
      return write("SUCCESSION_RULE_DECLARED", {
        ruleId: identifier(r.id), principalId: config.owner, predecessorAgentId: identifier(r.from), successorAgentId: identifier(r.to), roleId: identifier(r.role),
        trigger: "AGENT_TERMINATED", permittedEventTypes: ["AGENT_TERMINATED", "ROLE_TRANSFERRED", "OBLIGATION_PERFORMANCE_ASSIGNED"],
      });
    },
    async succeed(input, options = {}) {
      const authorize = withAuthorize(options, []).authorize ?? config.authorize;
      const r = record(input, ["id", "rule", "fromAgent", "fromTenure", "toAgent", "toTenure", "role", "number"]);
      const steps = successionSteps(config, r), sealId = `handover:${identifier(r.id)}:checkpoint`;
      let dryRun: "CHECKED" | undefined;
      { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }
      let state = current();
      refreshSigner(state);
      // Resume an interrupted handover at its exact recorded steps; never roll retirement back.
      const remaining = steps.filter((step) => {
        const position = state.eventPositionsById.get(step.id);
        if (position === undefined) return true;
        const existing = state.events[position]!;
        requireCondition(existing.type === step.type && canonicalEncode(controlEffect(existing.data)) === canonicalEncode(step.data), "OPERATION_CONFLICT");
        return false;
      });
      // CHECKPOINT-OUTCOME-01: the last step this call committed, and the outcome of the steps the commit still owed.
      let committedStep: Readonly<{ eventId: string; position: U53 }> | undefined;
      let stepOutcome: PostAppendOutcome = {};
      if (remaining.length > 0 && authorize !== undefined) {
        // Known issue 22: step by step, each co-signed (its challenge names the head the step before it produced). The
        // whole remaining succession is dry-run first; an interrupted one resumes here by its step ids.
        requireFormat2("succeed with authorize");
        dryRun = await dryRunSuccession(state, remaining);
        const committed: string[] = steps.filter((step) => !remaining.includes(step)).map((step) => step.id);
        for (const step of remaining) {
          try {
            const prepared = await prepareControl(step.type, controlData(step.type, step.data, "succeed"), step.id);
            const entries = await collectAuthorizations(prepared, authorize, `handover ${identifier(r.id)} (${step.type})`);
            const written = await submitControl(prepared, entries);
            committed.push(step.id);
            committedStep = { eventId: step.id, position: written.head.position };
            if (written.attestation !== undefined || written.witness !== undefined) stepOutcome = { ...(written.attestation === undefined ? {} : { attestation: written.attestation }), ...(written.witness === undefined ? {} : { witness: written.witness }) };
          } catch (error) {
            // CHECKPOINT-OUTCOME-01: this step WAS written (a finding after its commit); never reported as not written.
            if (error instanceof IronTrellisError && error.code === "COMMITTED_WITH_FINDING") throw error;
            // Partial progress is reported exactly (Astra, 1.1(b) review): what is committed stays; nothing is rolled back.
            if (committed.length === 0) throw error;
            // A failing authorizer is a failing signer (it collects signatures); nothing of this step was written.
            // The authorizer's own code (a string `code` on its error, e.g. the CLI's COSIGN_TIMEOUT) is kept as `authorizerCode`.
            const own = error instanceof IronTrellisError ? undefined : (error as { code?: unknown; context?: unknown } | null);
            const e = error instanceof IronTrellisError ? error : new IronTrellisError("SIGNER_FAILED", false, error instanceof Error ? error.message : String(error),
              typeof own?.code === "string" ? { authorizerCode: own.code, ...(own.context !== null && typeof own.context === "object" ? own.context : {}) } : undefined);
            throw new IronTrellisError(e.code, e.mayHaveCommitted,
              `handover ${identifier(r.id)}: ${committed.length} of ${steps.length} steps committed (${committed.join(", ")}); ${step.id} was not written: ${e.message}. The succession is in progress: run succeed again to continue it, or abandonSuccession`,
              { ...(e.detail as object | undefined), handoverId: identifier(r.id), committedSteps: Object.freeze([...committed]), notWritten: step.id });
          }
        }
        state = committedStep === undefined ? current() : await afterCommit(committedStep, async () => current());
      } else if (remaining.length > 0) {
        const at = config.now();
        requireNotBeforeHead(at, state.head);
        // Validate the whole handover on a private copy-on-write fork of the cached state before the first durable step (both steps or
        // nothing); a replay only when the fork is unavailable (the next event would still be inside a migrated legacy prefix).
        const base = state.head;
        let trial = forkReplayState(state);
        if (trial === undefined) {
          trial = createReplayState(state.format);
          const replayed = replayFrom(trial, state.events);
          requireCondition(replayed.status === "ACCEPTED", "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(replayed.status === "ACCEPTED" ? {} : { code: replayed.code }) });
        }
        const prospective: CanonicalEvent[] = [];
        for (const step of remaining) {
          const signing = signControl(config, state, Object.freeze({ ...step, timestamp: at }), trial.head);
          const signed = signing instanceof Promise ? await signing : signing;
          const applied = applyEvent(trial, signed);
          requireCondition(applied.ok, "TRANSITION_REJECTED");
          prospective.push(signed);
        }
        // The fork reads through to the live cached state: an in-process append while a (KMS) signer ran invalidates it.
        requireCondition(sameHead(current().head, base), "HISTORY_CONFLICT");
        try { assertCapacityTransition(state, prospective); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
        for (const next of prospective) {
          const head = state.head;
          requireCondition(next.timestamp >= head.canonicalTime, "CLOCK_INVALID");
          let appended: HistoryHead;
          try { appended = await whenWriterFree(store, () => store.appendAtExpectedHead(next, head)); } catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
          committedStep = { eventId: next.id, position: appended.position };
          state = await afterCommit(committedStep, async () => current());
        }
        // CHECKPOINT-OUTCOME-01: the steps are committed from here.
        stepOutcome = await settleAfterAppend(store, committedStep!);
      }
      // SPEC §7.3: in format 2 the handover ends with a checkpoint sealing the state after the transfer (resumed like the steps: by its id).
      // A-174.2: when the handle's signers cannot form a counting set of M_eff(STATE_CHECKPOINT) (or rule T2 refuses the only
      // one, A-119.3), the seal is not written, never short: succeed() completes and reports CHECKPOINT_SUPPRESSED {NO_SIGNER}.
      const format2 = store.format === TRELLIS2_FORMAT;
      let suppressed: CheckpointSuppression | undefined;
      // The handover's last step, committed by this call or an earlier one (a resumed handover).
      const lastStep = steps.at(-1)!;
      const sealFollows = committedStep ?? { eventId: lastStep.id, position: (state.eventPositionsById.get(lastStep.id) ?? state.head.position) as U53 };
      if (format2 && !state.eventPositionsById.has(sealId)) {
        // CHECKPOINT-OUTCOME-01: the seal is a checkpoint after a commit. A seal that cannot be co-signed to the policy
        // (CONTROL_AUTHORIZATION_INVALID under `authorize`, or no signature came: missingCosignature) is reported, never
        // written short (A-174.2); running succeed again asks for it again.
        let unanswered: unknown;
        // A co-signer may be waited for a long time: before its silence counts as harmless, the whole file is verified, so
        // that a history changed meanwhile stays a finding.
        const historyStands = (): boolean => { try { return store.verify().ok; } catch { return false; } };
        const sealed = await settleCheckpoint(sealFollows, async () => {
          if (authorize === undefined) await writeCheckpoint(`handover:${identifier(r.id)}`, sealId);
          else {
            const prepared = await prepareControl("STATE_CHECKPOINT", checkpointData(current(), `handover:${identifier(r.id)}`), sealId);
            const ask: ControlAuthorizer = async (request) => { try { return await authorize(request); } catch (error) { unanswered = error; throw error; } };
            await submitControl(prepared, await collectAuthorizations(prepared, ask, `handover ${identifier(r.id)} (seal)`));
          }
        }, (error) => authorize !== undefined && error instanceof IronTrellisError && error.code === "CONTROL_AUTHORIZATION_INVALID" ? "NO_SIGNER"
          : (error === unanswered && historyStands() ? missingCosignature(error) : undefined) ?? benignCheckpointReason(error));
        if (isSuppression(sealed)) suppressed = sealed;
        state = await afterCommit(sealFollows, async () => current());
      }
      const eventIds = format2 && suppressed === undefined ? [...steps.map((step) => step.id), sealId] : steps.map((step) => step.id);
      return withOutcome(Object.freeze({ status: "HANDOVER_RECORDED" as const, eventIds: Object.freeze(eventIds), head: state.head, ...(suppressed === undefined ? {} : { checkpoint: suppressed }), ...(dryRun === undefined ? {} : { dryRun }) }), stepOutcome);
    },
    async abandonSuccession(input, options = {}) {
      requireFormat2("abandonSuccession");
      const id = identifier(record(input, ["id"]).id);
      const authorize = withAuthorize(options, []).authorize ?? config.authorize;
      const open = successionsInProgress(current()).find((s) => s.handoverId === id);
      if (open === undefined) throw new IronTrellisError("INVALID_INPUT", false, `no succession is in progress with handover id ${id}`, { reason: "NO_SUCCESSION_IN_PROGRESS", handoverId: id });
      // An owner-signed STATE_CHECKPOINT at the fixed id handover:<id>:abandoned closes it (existing event type; no format change).
      // The retire step stays: the agent remains terminated, and its role is reassigned with ordinary owner events.
      const eventId = `handover:${id}:abandoned`, checkpointId = `handover:${id}:abandoned`;
      if (authorize === undefined) return writeCheckpoint(checkpointId, eventId);
      const prepared = await prepareControl("STATE_CHECKPOINT", checkpointData(current(), checkpointId), eventId);
      return submitControl(prepared, await collectAuthorizations(prepared, authorize, `abandoning handover ${id}`));
    },
    async admitRuntime(input) {
      const r = record(input, ["session", "agent", "epoch", "key", "expiresAt"], ["address", "credential", "scheme"]);
      const epoch = time(r.epoch);
      requireCondition(epoch > 0);
      const legacy = store.format === LEGACY_FORMAT;
      const supplied = Object.hasOwn(r, "credential") ? r.credential : r.address;
      requireCondition(typeof supplied === "string" && (Object.hasOwn(r, "credential") !== Object.hasOwn(r, "address")));
      const isAddress = /^0x[0-9a-fA-F]{40}$/.test(supplied), isPublicKey = /^0x[0-9a-fA-F]{64}$/.test(supplied);
      const scheme: SignatureScheme = Object.hasOwn(r, "scheme") ? (r.scheme as SignatureScheme) : isPublicKey ? "ed25519" : "eip191-personal-sign-keccak256";
      requireCondition(scheme === "ed25519" ? isPublicKey && !legacy : scheme === "eip191-personal-sign-keccak256" && isAddress);
      // A-157: a format-2 PublicKey32 is `0x` + 64 lowercase hex; replay refuses any other case at C4, so the writer refuses
      // before signing and never lowercases the caller's key. An eip191 address keeps any case (recorded lowercase).
      if (store.format === TRELLIS2_FORMAT && scheme === "ed25519" && !/^0x[0-9a-f]{64}$/.test(supplied)) {
        throw new IronTrellisError("INVALID_INPUT", false, "admitRuntime: an ed25519 credential must be 0x + 64 lowercase hex (PublicKey32, r4 §3.3; A-157)", { reason: "PUBLIC_KEY_CASE" });
      }
      // A-32.3 (writer rule, format 2): a session credential is never an owner key, another session's or a counterparty's credential.
      if (store.format === TRELLIS2_FORMAT) {
        const role = credentialRolesOf(current()).get(credentialRoleKey(scheme, supplied));
        if (role !== undefined) throw new IronTrellisError("INVALID_INPUT", false, `admitRuntime: the credential is already in use as ${role} (A-32.3: one key, one role)`, { reason: "CREDENTIAL_REUSE", role });
      }
      return write("RUNTIME_SESSION_ADMITTED", {
        sessionId: identifier(r.session), agentId: identifier(r.agent), controllerId: config.controller, controlEpoch: epoch, credentialKeyId: identifier(r.key),
        ...(legacy ? { credentialAddress: supplied } : { credentialScheme: scheme, ...(scheme === "ed25519" ? { credentialPublicKey: supplied } : { credentialAddress: supplied }) }),
        expiresAt: time(r.expiresAt),
      });
    },
    async advanceEpoch(input) {
      const r = record(input, ["agent", "from", "to"]);
      const from = time(r.from), to = time(r.to);
      requireCondition(from > 0 && to === from + 1);
      return write("CONTROL_EPOCH_ADVANCED", { agentId: identifier(r.agent), controllerId: config.controller, fromEpoch: from, toEpoch: to });
    },
    async rotateOwnerKey(input = {}) {
      const options = rotationOptions(input);
      if (store.format === undefined || !isTrellis(store.format)) throw new IronTrellisError("INVALID_INPUT", false, "owner key rotation needs an owner-signed history (legacy histories have no owner keys)");
      if (dispositionScope && replacementScope(dispositionScope.dispositions)) {
        if (dispositionScope.recorded) throw scopeAlreadyRecorded("OWNER_KEYS_ROTATED");
        const expected = [ ...(options.emergency ? ["owner rotate-key --emergency"] : []), ...(options.resetPolicy ? ["owner rotate-key --reset-policy"] : []) ];
        if (canonicalEncode(dispositionScope.dispositions.map(d => d.path)) !== canonicalEncode(expected))
          throw new IronTrellisError("INVALID_INPUT", false, "The selected disposition paths must match the rotation flags in order.");
        const state = current();
        if (effectiveThreshold(ownerPolicyAt(state, state.head.position + 1), "OWNER_KEYS_ROTATED") > 1 && !config.authorize?.operationDeadline)
          throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "This owner rotation requires co-signers. Supply --cosign-dir with a private directory or configure an operation-aware SDK authorizer.", { reason: "ROTATION_COSIGNERS_REQUIRED" });
      }
      let rotated: OwnerKeyRotationResult;
      const keysBefore = keyIdsNow();
      try { rotated = await withKeyChangeCheckpoint(keysBefore, await rotate(options)); } catch (error) {
        // ROADMAP 1.1(b): the single-signer path stays the default (leftovers, two-phase, emergency); when the policy needs
        // more signatures and the handle has an authorizer, prepare, collect and commit (two-phase with bound witnesses).
        if (dispositionScope !== undefined || !needsCosigners(error)) throw error;
        const prepared = await owner.prepareOwnerKeyRotation(input);
        rotated = await owner.commitOwnerKeyRotation(prepared, { additionalAuthorizations: await rotationAuthorizations(prepared, config.authorize!, "owner key rotation") });
      }
      const warned = await afterCommit({ eventId: rotated.eventId, position: rotated.head.position }, async () => recoveryWarningOf(current().events[rotated.head.position]));
      return warned.warning === undefined ? rotated : Object.freeze({ ...rotated, ...warned });
    },
    async prepareOwnerKeyRotation(input = {}) {
      const options = rotationOptions(input);
      if (store.format === undefined || !isTrellis(store.format)) throw new IronTrellisError("INVALID_INPUT", false, "owner key rotation needs an owner-signed history (legacy histories have no owner keys)");
      { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }
      return lockedRotation(() => prepareRotation(options, true));
    },
    async commitOwnerKeyRotation(prepared, options = {}) {
      // Read once, before any await: a rotation another call commits meanwhile is refused below (INVALID_INPUT), never a TypeError.
      const preparedInner = rotationInternals.get(prepared);
      if (preparedInner === undefined) throw new IronTrellisError("INVALID_INPUT", false, "not a rotation this handle prepared, or one already committed: prepare it again with prepareOwnerKeyRotation");
      requireCondition(options !== null && typeof options === "object" && Object.keys(options).every((key) => key === "additionalAuthorizations"));
      const additional = options.additionalAuthorizations === undefined ? [] : authorizationEntries(options.additionalAuthorizations, 63);
      { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }
      // Known issue 22: with bound witnesses (and unless prepared with `emergency`) the commit is two-phase like rotateOwnerKey,
      // co-signed or not: every bound witness takes the rotation before it is appended locally.
      const keysBefore = keyIdsNow();
      if (witnessSessionOf(store)?.hasBoundWitnesses === true && preparedInner.emergency !== true) {
        return withKeyChangeCheckpoint(keysBefore, await twoPhaseRotation(async () => cosignRotation(prepared, additional)));
      }
      const rotated = await lockedRotation((writer) => commitRotation(writer, cosignRotation(prepared, additional)));
      // CHECKPOINT-OUTCOME-01: the rotation is committed from here.
      const committed = { eventId: rotated.eventId, position: rotated.head.position };
      const settled = await afterCommit(committed, async () => withOutcome(rotated, await settleAfterAppend(store, committed, () => afterRotation())));
      return withKeyChangeCheckpoint(keysBefore, settled);
    },
    async recoverOwnerKeys(input) { const keysBefore = keyIdsNow(); return withKeyChangeCheckpoint(keysBefore, await recover(recoveryOptions(input))); },
    async prepareOwnerRecovery(input) { return prepareRecovery(recoveryOptions(input)) as Promise<PreparedOwnerRecovery>; },
    async previewOwnerRecovery(input, options) { return prepareRecovery(recoveryOptions(input), true, options?.withDisposition === true, options?.directoryApprovals ?? (config.authorize?.operationDeadline !== undefined)) as Promise<OwnerRecoveryPlan>; },
    async commitOwnerRecovery(prepared, options = {}) {
      requireCondition(options !== null && typeof options === "object" && Object.keys(options).every((key) => key === "additionalAuthorizations"));
      const keysBefore = keyIdsNow();
      return withKeyChangeCheckpoint(keysBefore, await commitRecovery(prepared, options.additionalAuthorizations));
    },
    async commitNextKey(input = {}) {
      const checked = nextKeyCommitmentOptions(input);
      if (dispositionScope && commitmentScope(dispositionScope.dispositions)) {
        const expectedPaths = [
          ...(checked.emergency ? ["owner commit-next-key --emergency"] : []),
          ...(checked.resetPolicy ? ["owner commit-next-key --reset-policy"] : []),
        ];
        if (dispositionScope.recorded) throw scopeAlreadyRecorded("OWNER_KEYS_ROTATED");
        if (canonicalEncode(dispositionScope.dispositions.map(d => d.path)) !== canonicalEncode(expectedPaths))
          throw new IronTrellisError("INVALID_INPUT", false, "The selected disposition paths must match the commitment flags in order.");
        const state = current(), outgoing = ownerPolicyAt(state, state.head.position + 1);
        const incoming = checked.ownerPolicy ?? (checked.resetPolicy ? undefined : outgoing);
        if (config.authorize?.operationDeadline === undefined && (effectiveThreshold(outgoing, "OWNER_KEYS_ROTATED") > 1 ||
            effectiveThreshold(incoming, "OVERRIDE_DISPOSITION_RECORDED") > 1)) throw commitmentCosignersRequired();
      }
      let rotated: OwnerKeyRotationResult;
      try { rotated = await rotate(Object.freeze({ ...checked, commitOnly: true as const })); } catch (error) {
        if (dispositionScope !== undefined || !needsCosigners(error)) throw error;
        const prepared = await owner.prepareNextKeyCommitment(input);
        rotated = await owner.commitOwnerKeyRotation(prepared, { additionalAuthorizations: await rotationAuthorizations(prepared, config.authorize!, "next-key commitment") });
      }
      return Object.freeze({
        eventId: rotated.eventId, head: rotated.head, nextKeyDigests: rotated.nextKeyDigests!, keyId: rotated.nextKeyId!, ...(rotated.nextKeyFile === undefined ? {} : { nextKeyFile: rotated.nextKeyFile }),
        ...(rotated.bundle === undefined ? {} : { bundle: rotated.bundle }), ...(rotated.keyEventBundle === undefined ? {} : { keyEventBundle: rotated.keyEventBundle }),
        ...(rotated.attestation === undefined ? {} : { attestation: rotated.attestation }), ...(rotated.witness === undefined ? {} : { witness: rotated.witness }),
        ...(rotated.witnesses === undefined ? {} : { witnesses: rotated.witnesses }),
        ...(rotated.rotationIncomplete === undefined ? {} : { rotationIncomplete: rotated.rotationIncomplete }), ...(rotated.emergency === undefined ? {} : { emergency: rotated.emergency }),
        ...recoveryWarningOf(current().events[rotated.head.position]),
      });
    },
    async prepareNextKeyCommitment(input = {}) {
      const checked = nextKeyCommitmentOptions(input);
      { const before = witnessBeforeWrite(store); if (before !== undefined) await before; }
      // Signed by this handle's key; the co-signatures come with commitOwnerKeyRotation (known issue 22).
      return lockedRotation(() => prepareRotation(Object.freeze({ ...checked, commitOnly: true as const }), true));
    },
    async rotateOwnerPolicy(input) {
      requireFormat2("rotateOwnerPolicy");
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      const state = current();
      refreshSigner(state);
      const rotationData = policyRotationData(state, input);
      const prepared = await prepareControl("OWNER_KEYS_ROTATED", rotationData);
      // ROADMAP 1.1(b): co-signed through the handle's authorizer (not called when one signature is enough).
      if (config.authorize !== undefined) return submitControl(prepared, await collectAuthorizations(prepared, config.authorize, "owner policy rotation"));
      const signer = ownerSigner(config);
      assertSingleSigner(state, "OWNER_KEYS_ROTATED", signer);
      if (!ownerKeyInForce(state, state.head.position + 1, signer)) throw new IronTrellisError("KEY_UNAVAILABLE", false, "the owner signer's key is not an owner key in force"); // MR-493: no unrecorded key id
      const signature = await signWith(signer, prepared.challengeHash, { purpose: "control-authorization", historyId: state.eventHistoryHashes[0]! });
      return submitControl(prepared, [Object.freeze({ keyId: signer.keyId, signature })]); // the A-197.1 warning comes with submitControl
    },
    async prepareOwnerPolicyRotation(input) {
      requireFormat2("prepareOwnerPolicyRotation");
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      return prepareControl("OWNER_KEYS_ROTATED", policyRotationData(current(), input), undefined, false);
    },
    async reconcileFencedAdmission(input, guard, mode) {
      requireFormat2("reconcileFencedAdmission");
      const intentId = identifier(input);
      requireCondition(typeof guard === "function");
      requireCondition(mode === undefined || mode === "CREDENTIAL_ABSENT");
      const candidateAt = (state: ReplayState) => {
        const now = config.now();
        const denial = mode === "CREDENTIAL_ABSENT" ? currentAdmittedDenial(state, intentId, now) : undefined;
        return ownerAdmissionLapseCandidate(state, intentId, now, denial ?? undefined);
      };
      const checkedStop = (state: ReplayState, candidate: Readonly<Record<string, unknown>>): void => {
        const admission = state.intentAdmissions.get(intentId), historyId = state.eventHistoryHashes[0];
        requireCondition(admission !== undefined && historyId !== undefined, "HISTORY_CONFLICT");
        const result: unknown = guard(Object.freeze({ historyId, admissionHead: Object.freeze({ ...admission.admissionHead }), candidate }));
        if (result !== undefined) {
          if (result instanceof Promise) void result.catch(() => {});
          throw new IronTrellisError("INVALID_INPUT", false, "The host dispatch guard must be synchronous and return no value.");
        }
      };
      // Create or verify STOPPING under the same lock used by dispatch before any signing.
      const initial = await whenWriterFree(store, () => store.withExclusiveWriter(() => {
        const state = current(), candidate = candidateAt(state);
        if (candidate === undefined) throw new IronTrellisError("TRANSITION_REJECTED", false, "The admitted session is not eligible for owner reconciliation, or dispatch evidence already exists.", { reason: "OWNER_RECONCILE_INELIGIBLE" });
        checkedStop(state, candidate);
        return Object.freeze({ head: state.head, candidate });
      }));
      const prepared = await prepareControl("ADMISSION_LAPSE_RECORDED", initial.candidate);
      if (!sameHead(prepared.previousHead, initial.head)) throw new IronTrellisError("HISTORY_CONFLICT");
      const lockedCheck = (): void => {
        const state = current(), candidate = candidateAt(state);
        if (candidate === undefined || canonicalEncode(candidate) !== canonicalEncode(initial.candidate))
          throw new IronTrellisError("HISTORY_CONFLICT", false, "The admission or its lapse facts changed; prepare reconciliation again.");
        checkedStop(state, candidate);
      };
      let result: WriteResult;
      if (config.authorize !== undefined) {
        const signatures = await collectAuthorizations(prepared, config.authorize, "ADMISSION_LAPSE_RECORDED");
        result = (await submitControlChecked(prepared, signatures, lockedCheck)).result;
      } else {
        const state = current();
        if (!sameHead(state.head, prepared.previousHead)) throw new IronTrellisError("HISTORY_CONFLICT");
        refreshSigner(state);
        result = await appendEvent(store, config, state, prepared.event, prepared.previousHead, false, lockedCheck);
      }
      const suppressed = await checkpointAfterCommitted(result);
      return suppressed === undefined ? result : Object.freeze({ ...result, checkpoint: suppressed });
    },
    async prepareControlEvent(input) {
      requireFormat2("prepareControlEvent");
      const r = record(input, ["type", "data"]);
      if (typeof r.type !== "string" || !CONTROL_EVENT_TYPES.has(r.type as EventType)) throw new IronTrellisError("INVALID_INPUT", false, `prepareControlEvent: ${String(r.type)} is not a control (◆) event type`);
      const type = r.type as EventType;
      // Design 02 §3 / Astra-Sec 20261110T034043Z: no writer path signs a retention policy until packed record storage is reviewed.
      if (type === "RECORD_RETENTION_POLICY_SET") throw retentionInactive();
      if (type === "ADMISSION_LAPSE_RECORDED") throw new IronTrellisError("INVALID_INPUT", false,
        "For a not-dispatched closure, review the local attempt and use `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`; it checks local dispatch state under the writer lock.", { reason: "USE_ADMISSION_RECONCILE" });
      if (type === "WITNESSES_BOUND" || type === "WITNESSES_UNBOUND") {
        throw new IronTrellisError("INVALID_INPUT", false, `prepareControlEvent: ${type} goes through addWitness / removeWitness, with the authorize option under a co-signing policy: they also keep the witness side state and the registration receipt (known issue 22)`, { reason: "USE_WITNESS_METHODS" });
      }
      const given = r.data;
      if (given !== null && typeof given === "object" && ["controlAuthorization", ADDITIONAL_CONTROL_AUTHORIZATIONS, "sourceControlAuthorization", "nextKeyAuthorizations"].some((key) => Object.hasOwn(given, key))) {
        throw new IronTrellisError("INVALID_INPUT", false, "prepareControlEvent: data carries no signatures; they are collected over the returned challenge and passed to submitControlEvent");
      }
      const data = controlData(type, given, "prepareControlEvent");
      if (type === "OWNER_KEYS_ROTATED") {
        if (!keepsEveryOwnerKey(ownerKeysAt(current(), current().head.position + 1), data.ownerKeys as readonly OwnerKey[])) {
          throw new IronTrellisError("INVALID_INPUT", false, "prepareControlEvent: a rotation that changes owner keys goes through prepareOwnerKeyRotation (it stages the key files)");
        }
      }
      return prepareControl(type, data, undefined, false);
    },
    async submitControlEvent(prepared, authorizations) {
      requireFormat2("submitControlEvent");
      if (prepared?.event?.type === "RECORD_RETENTION_POLICY_SET") throw retentionInactive();
      if (prepared?.event?.type === "ADMISSION_LAPSE_RECORDED") throw new IronTrellisError("INVALID_INPUT", false,
        "For a not-dispatched closure, review the local attempt and use `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`; it checks local dispatch state under the writer lock.", { reason: "USE_ADMISSION_RECONCILE" });
      return submitControl(prepared, authorizations);
    },
    ownerKeyStatus() {
      const state = current(), status = ownerKeyStatusOf(config.historyFile, state);
      const missing = rotationCheckpointMissing(state, store.pinnedHead());
      return missing === undefined ? status : Object.freeze({ ...status, rotationCheckpointMissing: missing });
    },
    async exportKeyEvents(options = {}) {
      requireCondition(options !== null && typeof options === "object" && Object.keys(options).every((key) => key === "since"));
      const since = options.since === undefined ? 0 : time(options.since);
      if (store.format === undefined || !isTrellis(store.format)) throw new IronTrellisError("INVALID_INPUT", false, "key-event bundles need an owner-signed history");
      const state = current();
      const out: KeyEventExport[] = [];
      for (let position = Math.max(1, since); position <= state.head.position; position += 1) {
        const event = state.events[position]!;
        if (event.type !== "OWNER_KEYS_ROTATED") continue;
        try { out.push(await writeBundle(position)); } catch (error) {
          out.push(Object.freeze({ position, kind: "ROTATED" as const, eventId: event.id, error: error instanceof Error ? error.message : String(error) }));
        }
      }
      return Object.freeze(out);
    },
    observe,
    authorize(action, options) { return observe(options).authorize(action); },
    why(action, options) { return observe(options).why(action); },
    responsible(action, options) { return observe(options).responsible(action); },
    survives(agent, options) { return observe(options).survives(agent); },
    handover(agent, options) {
      const o = observe(options);
      return handoverReport(current(), identifier(agent), o.evaluationTime);
    },
    runtimeSession(sessionId) {
      const state = current(), session = state.runtimeSessions.get(identifier(sessionId));
      const agent = session === undefined ? undefined : state.agents.get(session.agentId);
      if (session === undefined || agent === undefined) return null;
      return Object.freeze({
        sessionId: session.id, agentId: session.agentId, controlEpoch: session.controlEpoch, ...(session.expiresAt === undefined ? {} : { expiresAt: session.expiresAt }),
        credentialKeyId: session.credentialKeyId, agentControlEpoch: agent.currentControlEpoch, agentTerminated: agent.terminated,
      });
    },
    capacity() { return capacityOf(current()); },
    async declareBudget(input) {
      requireFormat2("declareBudget");
      const data = controlData("BUDGET_DECLARED", input, "declareBudget");
      const result = await write("BUDGET_DECLARED", data);
      // A-179.4: warn when H ≥ a declared FIXED_WINDOW lengthMs.
      const horizon = sessionTimeHorizonOf(current()), period = (data as { period?: { kind?: unknown; lengthMs?: unknown } }).period;
      if (horizon === undefined || period?.kind !== "FIXED_WINDOW" || typeof period.lengthMs !== "number" || horizon < period.lengthMs) return result;
      return Object.freeze({ ...result, warning: `SESSION_TIME_HORIZON_COVERS_WINDOW: the session time horizon (${horizon} ms) is at least this budget's window (${period.lengthMs} ms); a session alone can carry history time across a whole window (A-179.4)` });
    },
    async updateBudget(input) {
      requireFormat2("updateBudget");
      return write("BUDGET_UPDATED", controlData("BUDGET_UPDATED", input, "updateBudget"));
    },
    async closeBudget(input) {
      requireFormat2("closeBudget");
      return write("BUDGET_CLOSED", { budgetId: identifier(record(input, ["budgetId"]).budgetId) });
    },
    async registerCounterparty(input) {
      requireFormat2("registerCounterparty");
      const { allowKeyRebind, ...rest } = (input ?? {}) as Readonly<Record<string, unknown>> & { allowKeyRebind?: unknown };
      requireCondition(allowKeyRebind === undefined || typeof allowKeyRebind === "boolean");
      const data = controlData("COUNTERPARTY_REGISTERED", rest, "registerCounterparty");
      assertCounterpartyKeys(current(), data as unknown as { counterpartyId: string; keys: readonly Readonly<{ keyId: string; scheme: string; credential: string }>[] }, allowKeyRebind === true);
      return write("COUNTERPARTY_REGISTERED", data);
    },
    async rotateCounterparty(input) {
      requireFormat2("rotateCounterparty");
      const r = record(input, ["counterpartyId", "keys"], ["allowKeyRebind"]);
      requireCondition(r.allowKeyRebind === undefined || typeof r.allowKeyRebind === "boolean");
      const counterpartyId = identifier(r.counterpartyId);
      const data = controlData("COUNTERPARTY_REGISTERED", { counterpartyId, keys: r.keys }, "rotateCounterparty");
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      const state = current(), head = state.head;
      refreshSigner(state);
      const existing = state.counterparties.get(counterpartyId);
      if (existing === undefined) throw new IronTrellisError("INVALID_INPUT", false, `the history has no counterparty ${counterpartyId}; register it first`);
      // Every input is checked before anything is signed or written: a refused replacement retires nothing.
      assertCounterpartyKeys(state, data as unknown as { counterpartyId: string; keys: readonly Readonly<{ keyId: string; scheme: string; credential: string }>[] }, r.allowKeyRebind === true);
      const now = config.now();
      const events = [
        ...(existing.status === "ACTIVE" ? [newEvent(config, "COUNTERPARTY_RETIRED", now, { counterpartyId })] : []),
        newEvent(config, "COUNTERPARTY_REGISTERED", now, data),
      ];
      for (const event of events) assertNoSuccessionBlock(state, { id: event.id, type: event.type, data: event.data });
      const scope = dispositionScope;
      if (scope !== undefined && scope.recorded !== undefined && events.some((e) => scope.types.includes(e.type))) throw scopeAlreadyRecorded("COUNTERPARTY_REGISTERED");
      if (config.authorize !== undefined && scope !== undefined && operationCapable(scope.dispositions) && scope.dispositions[0]!.path !== "counterparty rotate --allow-key-rebind") {
        throw new IronTrellisError("INVALID_INPUT", false, "The counterparty rotation does not match the selected override.");
      }
      const recording = scope !== undefined && scope.recorded === undefined && events.every((e) => scope.types.includes(e.type));
      const result = await appendCounterpartyBatch(state, head, events, recording ? scope : undefined);
      const suppressed = await checkpointAfterCommitted({ eventId: result.eventIds.at(-1)!, head: result.head });
      const retiredId = events.length === 2 ? result.eventIds[0]! : undefined;
      const registered: WriteResult = withOutcome(Object.freeze({ eventId: result.eventIds.at(-1)!, head: result.head, ...(suppressed === undefined ? {} : { checkpoint: suppressed }) }),
        { ...(result.attestation === undefined ? {} : { attestation: result.attestation }), ...(result.witness === undefined ? {} : { witness: result.witness }) });
      return Object.freeze({ ...(retiredId === undefined ? {} : { retired: Object.freeze({ eventId: retiredId }) }), registered, dispositionEventIds: result.dispositionEventIds });
    },
    async retireCounterparty(input) {
      requireFormat2("retireCounterparty");
      return write("COUNTERPARTY_RETIRED", { counterpartyId: identifier(record(input, ["counterpartyId"]).counterpartyId) });
    },
    async withDisposition(given, body, prospective) {
      if (dispositionScope !== undefined) throw new IronTrellisError("INVALID_INPUT", false, "withDisposition: a disposition scope is already open on this handle");
      const notHistory = (Array.isArray(given) ? given as readonly SameAppendDisposition[] : [given as SameAppendDisposition]).find((d) => !Object.hasOwn(OVERRIDE_HISTORY_PATHS, d.path));
      if (notHistory !== undefined) throw new IronTrellisError("INVALID_INPUT", false, `withDisposition: ${notHistory.path} writes no history event; its disposition goes in the disposition log`, { reason: "NOT_A_HISTORY_PATH" });
      const dispositions = dispositionList(given);
      const types = OVERRIDE_HISTORY_PATHS[dispositions[0]!.path]!;
      const lossScope = dispositions.length === 1 && dispositions[0]!.path === "witness remove --accept-loss";
      const offlineScope = dispositions.length === 1 && dispositions[0]!.path === "witness add --allow-offline";
      // Bookkeeping must see the file even while a recovered copy has a rollback alarm.
      const scopeState = lossScope ? () => witnessSessionOf(store)?.fileState() ?? current() : current;
      const state = scopeState();
      if (!acceptsOverrideDispositions(state)) {
        throw new IronTrellisError("INVALID_INPUT", false, "this override needs a history at version set 2.3 or later to record its disposition (irontrellis upgrade --to 2.4); nothing was written", { reason: "VERSION_SET" });
      }
      const required = effectiveThreshold(ownerPolicyAt(state, state.head.position + 1), "OVERRIDE_DISPOSITION_RECORDED");
      const recoveryScope = dispositions[0]?.path === "owner recover";
      if (prospective && !recoveryScope) throw new IronTrellisError("INVALID_INPUT", false, "A prospective recovered policy applies only to owner recovery.");
      if (recoveryScope && config.authorize?.operationDeadline === undefined) {
        const reset = dispositions.some(d => d.path === "owner recover --reset-policy");
        const recoveryRule = reset ? 1 : prospective?.recoveredOwnerPolicy ? effectiveThreshold(prospective.recoveredOwnerPolicy, "OVERRIDE_DISPOSITION_RECORDED") : required;
        if (recoveryRule > 1) {
          if (!prospective?.recovery) throw dispositionSignatureRefusal(`The recovered owner policy needs ${recoveryRule} signatures for the disposition`, true, undefined, recoveryRule);
          await prepareRecovery(recoveryOptions(prospective.recovery), true, true, false);
        }
      }
      const insecureScope = dispositions.some(d => d.path === "witness add --allow-insecure-http");
      if (insecureScope && config.authorize?.operationDeadline === undefined) {
        refreshSigner(state);
        const signer = requireOwnerKey(state, "insecure witness disclosure");
        const at = Math.max(config.now(), state.head.canonicalTime);
        const rules = witnessDisclosureRules(state, dispositions[0]!.intentId, at, at);
        if (rules.some(rule => rule.required > 1 || !rule.eligible.some(key => key.keyId === signer.keyId && key.human)))
          throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "Both witness binding and its disposition need sufficient owner approval before disclosure. Add --cosign-dir <private-directory> to the original irontrellis witness add command.", { reason: "WITNESS_DISCLOSURE_APPROVAL_REQUIRED", requirements: rules });
      }
      if (offlineScope && config.authorize?.operationDeadline === undefined &&
          (required > 1 || effectiveThreshold(ownerPolicyAt(state, state.head.position + 1), "WITNESSES_BOUND") > 1))
        throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, "The witness binding or its disposition needs additional owner signatures. Supply --cosign-dir.", { reason: "WITNESS_COSIGNERS_REQUIRED" });
      if (required > 1 && rebindScope(dispositions) && config.authorize === undefined) throw rebindCosignersRequired();
      // Key changes evaluate the disposition under the incoming policy inside the applicable owner method.
      const ownerMethod = commitmentScope(dispositions) ? "commitNextKey" : replacementScope(dispositions) ? "rotateOwnerKey" :
        config.authorize?.operationDeadline !== undefined && (offlineScope || insecureScope) ? "addWitness" :
        config.authorize?.operationDeadline !== undefined && lossScope ? "removeWitness" :
        dispositions.every(d => d.path === "owner recover" || d.path.startsWith("owner recover --")) ? "recoverOwnerKeys" : undefined;
      if (types.includes("OWNER_KEYS_ROTATED") && !ownerMethod)
        throw new IronTrellisError("INVALID_INPUT", false, "A rotation disposition scope must contain overrides for a single owner command. Use separate scopes for different commands.", { reason: "MIXED_PATHS" });
      if (required > 1 && !operationCapable(dispositions) && !ownerMethod) throw dispositionSignatureRefusal(`The owner policy needs ${required} signatures for the disposition`, recoveryScope,
        lossScope ? "irontrellis witness remove <url> --accept-loss --reason <text>" : undefined, required);
      const scope: DispositionScope = { dispositions, types, covered: [],
        ...(prospective?.recoveredOwnerPolicy ? { recoveredPolicyEncoding: canonicalEncode(prospective.recoveredOwnerPolicy) } : {}),
        ...(ownerMethod ? { ownerMethod } : {}) };
      dispositionScope = scope;
      const before = state.events.length;
      const unrecorded = (): CanonicalEvent[] => scopeState().events.slice(before).filter((event) => scope.plannedIds?.includes(event.id) ?? types.includes(event.type));
      try {
        let result: Awaited<ReturnType<typeof body>>;
        try { result = await body(); } catch (error) {
          // CHECKPOINT-OUTCOME-01 (Astra-Sec 061826Z): a covered write that committed WITH a finding raises before its result
          // sets the scope markers. Its disposition is in that same append (a covered write is either the scope's final,
          // same-append write or refused before anything is written), so the finding passes through as it is: the fallback
          // below would report the recorded disposition as not recorded and the committed write as not committed.
          // One write is neither: a change sealed by an earlier run (`earlierOnly`). Its append holds no record of this override, so
          // that is said beside the finding.
          if (error instanceof EarlierKeyChangeRecorded) throw error; // the override was not used: what is recorded is an earlier change
          if (scope.earlierOnly !== undefined && committedFinding(error)) tellOperator(`irontrellis: the earlier owner key change is recorded (event ${scope.earlierOnly}), and the record of this command's override is not. Do not run the command again: look into the finding first, then run irontrellis dispositions record --dry-run\n`);
          if (committedFinding(error) || ((lossScope || offlineScope || insecureScope) && error instanceof IronTrellisError && error.mayHaveCommitted)) throw error;
          if (scope.registration && !scope.recorded) {
            const w = scope.registration;
            const receipt = w.receipt;
            let observed: ReplayState | undefined;
            try { observed = witnessSessionOf(store)?.fileState(); } catch { /* Preserve the registration evidence if the file cannot be read. */ }
            const binding = observed && boundWitnessesOf(observed).some(b => b.url === w.url && b.verifierKey === w.verifierKey);
            const status = receipt ? "registered" : "unknown";
            const why = error instanceof Error ? error.message : "Witness addition failed.";
            const failure = error as { code?: unknown; context?: Record<string, unknown> } | null;
            const message = `${why} Witness registration at ${w.url} is ${status}. ${binding === undefined ? "The local binding could not be checked." : `The witness is ${binding ? "bound" : "unbound"} at this address.`}`;
            const authorizerCode = typeof failure?.code === "string" && failure.code.startsWith("COSIGN_") ? failure.code : undefined;
            const witnessRegistration = { ...w, status, bound: binding };
            // MR-356: one throw per kind of inner error, so an IronTrellisError passes on its own code with its own detail (and so
            // the detail's closed reason), and any other failure is SIGNER_FAILED with its context. Same fields, same order.
            if (error instanceof IronTrellisError) {
              throw new IronTrellisError(error.code, false, message, { ...(typeof error.detail === "object" && error.detail ? error.detail : {}),
                ...(authorizerCode === undefined ? {} : { authorizerCode }), witnessRegistration });
            }
            const context = failure?.context;
            throw new IronTrellisError("SIGNER_FAILED", false, message, { ...(typeof context === "object" && context ? context : {}),
              ...(authorizerCode === undefined ? {} : { authorizerCode }), witnessRegistration });
          }
          // 4ge (Astra's G3 R2): a body that fails after a covered event is durable must not read as "nothing happened".
          const durable = scope.recorded === undefined && !((scope.ownerMethod === "removeWitness" || scope.ownerMethod === "addWitness") && !scope.plannedIds) ? unrecorded() : [];
          if (durable.length > 0) {
            const why = error instanceof Error ? error.message : String(error);
            throw new IronTrellisError("DISPOSITION_NOT_RECORDED", false, `${durable.map((e) => `${e.type} ${e.id}`).join(", ")} ${durable.length === 1 ? "was" : "were"} written, then the override failed (${why}); its disposition is not recorded with ${durable.length === 1 ? "it" : "them"}: record it with irontrellis dispositions record`, { eventIds: durable.map((e) => e.id), partial: true,
              // f22 MR-190: the failure that stopped the override, as closed tokens (its message is not shown).
              ...causeOfFailure(error) });
          }
          throw error;
        }
        if (scope.recorded === undefined) {
          // A covered event written without its record would be an override with no disposition: never silent.
          const written = unrecorded();
          if (written.length > 0) {
            throw recordedAlone(new IronTrellisError("DISPOSITION_NOT_RECORDED", false, `${written.map((e) => `${e.type} ${e.id}`).join(", ")} ${written.length === 1 ? "was" : "were"} written, but the override's disposition was not recorded with ${written.length === 1 ? "it" : "them"}; record it with irontrellis dispositions record`, { eventIds: written.map((e) => e.id) }), scope.earlierOnly === undefined ? undefined : result);
          }
        }
        return Object.freeze({ result, recorded: scope.recorded?.[0], recordedIds: Object.freeze([...(scope.recorded ?? [])]), coveredEventIds: Object.freeze([...scope.covered]) });
      } finally { dispositionScope = undefined; }
    },
    async importDispositions(records) {
      requireFormat2("importDispositions");
      requireCondition(Array.isArray(records));
      if (!acceptsOverrideDispositions(current())) {
        throw new IronTrellisError("INVALID_INPUT", false, "importing dispositions needs a history at version set 2.3 or later (irontrellis upgrade --to 2.4); nothing was written", { reason: "VERSION_SET" });
      }
      for (const data of records) requireCondition(data !== null && typeof data === "object" && (data as Record<string, unknown>).recordedFrom === "LOG_IMPORT");
      const results: WriteResult[] = [];
      for (const data of records) results.push(await write("OVERRIDE_DISPOSITION_RECORDED", data));
      return Object.freeze(results);
    },
    async upgradeHistoryVersion(input) {
      requireFormat2("upgradeHistoryVersion");
      const r = record(input, ["to", "reason"]);
      requireCondition(r.to === "2.2" || r.to === "2.3" || r.to === "2.4");
      const to = r.to as "2.2" | "2.3" | "2.4";
      const reason = identifier(r.reason);
      const now = historyVersionSetOf(current());
      if (SET_RANK[now] >= SET_RANK[to]) throw new IronTrellisError("INVALID_INPUT", false, `the history is at version set ${now} already; nothing was signed`, { reason: "ALREADY_AT_VERSION" });
      return write("HISTORY_VERSION_UPGRADED", { from: now, to, reason });
    },
    async advanceStorageGeneration(input, hooks = {}) {
      requireFormat2("advanceStorageGeneration");
      const r = record(input, ["slot", "storageId", "reason"], ["generationId", "rebind"]);
      // Functions, so not through record() (captureData copies data only): own keys, a closed set, each a function or absent.
      requireCondition(hooks !== null && typeof hooks === "object" && !Array.isArray(hooks) && Reflect.ownKeys(hooks).every((key) => key === "lockedPrecondition" || key === "lockedAfterAppend" || key === "expectedHead"), "INVALID_INPUT");
      const lockedPrecondition = Object.getOwnPropertyDescriptor(hooks, "lockedPrecondition")?.value as unknown, lockedAfterAppend = Object.getOwnPropertyDescriptor(hooks, "lockedAfterAppend")?.value as unknown;
      requireCondition((lockedPrecondition === undefined || typeof lockedPrecondition === "function") && (lockedAfterAppend === undefined || typeof lockedAfterAppend === "function"), "INVALID_INPUT");
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      const state = current();
      // The caller decided on this head (recover-storage, under its host lease): if the history moved since, nothing is
      // signed. From here the in-lock head check covers the rest, up to the append.
      const expectedHead = Object.getOwnPropertyDescriptor(hooks, "expectedHead")?.value as HistoryHead | undefined;
      if (expectedHead !== undefined && !sameHead(state.head, expectedHead)) {
        throw new IronTrellisError("HISTORY_CONFLICT", false, "the history moved after the recovery was decided; nothing was signed", { prepared: expectedHead, head: state.head });
      }
      if (SET_RANK[historyVersionSetOf(state)] < SET_RANK["2.4"]) throw new IronTrellisError("FORMAT_READ_ONLY", false, "storage recovery generations need version set 2.4 (irontrellis upgrade --to 2.4); nothing was signed", { reason: "STORAGE_GENERATION_REQUIRED" });
      const hex = (value: unknown, name: string): string => {
        if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/.test(value)) throw new IronTrellisError("INVALID_INPUT", false, `${name} must be 0x and 64 lowercase hex digits`);
        return value;
      };
      const storageId = hex(r.storageId, "storageId");
      const generationId = r.generationId === undefined ? `0x${randomBytes(32).toString("hex")}` : hex(r.generationId, "generationId");
      const rebind = r.rebind === undefined ? undefined : Object.freeze({ previousStorageId: hex(record(r.rebind, ["previousStorageId"]).previousStorageId, "rebind.previousStorageId") });
      const latest = state.storageGenerations.get(storageId) as Readonly<{ generationId: string }> | undefined;
      const head = state.head;
      const data = Object.freeze({
        slot: identifier(r.slot), storageId, generationId, previousGenerationId: latest?.generationId ?? null,
        recoveryHead: Object.freeze({ hash: head.hash, position: head.position, canonicalTime: head.canonicalTime }), reason: identifier(r.reason),
        ...(rebind === undefined ? {} : { rebind }),
      });
      let result: WriteResult;
      if (config.authorize !== undefined) {
        const prepared = await prepareControl("STORAGE_GENERATION_ADVANCED", data);
        result = (await submitControlChecked(prepared, await collectAuthorizations(prepared, config.authorize, "advanceStorageGeneration"),
          lockedPrecondition as (() => void) | undefined, lockedAfterAppend as ((head: HistoryHead) => void) | undefined)).result;
      } else {
        refreshSigner(state);
        const event = newEvent(config, "STORAGE_GENERATION_ADVANCED", config.now(), data);
        assertNoSuccessionBlock(state, { id: event.id, type: event.type, data: event.data });
        result = await appendEvent(store, config, state, event, head, false, lockedPrecondition as (() => void) | undefined, lockedAfterAppend as ((head: HistoryHead) => void) | undefined);
      }
      const suppressed = await checkpointAfterCommitted(result);
      return suppressed === undefined ? result : Object.freeze({ ...result, checkpoint: suppressed });
    },
    async setRelayPolicy(input) {
      const state = current();
      if (!versionSetAtLeast(state, "2.4")) throw new IronTrellisError("FORMAT_READ_ONLY", false,
        "relay policy requires a format-2.4 history", { reason: "RELAY_VERSION_REQUIRED" });
      const r = record(input, ["connectorSession", "reason"], ["operatorSession"]);
      const connectorSessionId = identifier(r.connectorSession);
      const operatorSessionId = r.operatorSession === undefined || r.operatorSession === null ? null : identifier(r.operatorSession);
      requireCondition(operatorSessionId !== connectorSessionId, "INVALID_INPUT");
      requireCondition(state.runtimeSessions.has(connectorSessionId) &&
        (operatorSessionId === null || state.runtimeSessions.has(operatorSessionId)), "RUNTIME_NOT_CURRENT");
      return write("RELAY_POLICY_SET", { connectorSessionId, operatorSessionId, reason: identifier(r.reason) });
    },
    async setRecordRetentionPolicy() {
      // Design 02 §3.2 / Astra-Sec 20261110T034043Z: inert until packed record storage is reviewed; replay accepts the event so its format is fixed.
      throw retentionInactive();
    },
    async checkpoint(input = {}) {
      requireFormat2("checkpoint");
      const r = record(input, [], ["checkpointId"]);
      const checkpointId = Object.hasOwn(r, "checkpointId") ? identifier(r.checkpointId) : undefined;
      // Explicit only: automatic checkpoints never call the handle's authorizer.
      return explicitCheckpoint(checkpointId);
    },
    async ensureCheckpoint(input = {}) {
      requireFormat2("ensureCheckpoint");
      const r = record(input, [], ["maxDistance"]), maxDistance = r.maxDistance === undefined ? 128 : r.maxDistance;
      requireCondition(typeof maxDistance === "number" && Number.isSafeInteger(maxDistance) && maxDistance >= 1 && maxDistance <= 255);
      { const checked = witnessChecked(); if (checked !== undefined) await checked; }
      const state = current(), head = state.head;
      refreshSigner(state);
      const key = requireOwnerKey(state, "ensureCheckpoint"), root = newestUsableCheckpointRoot(state, key, store.pinnedHead(), store.path);
      if (root !== undefined) {
        const distance = head.position - root.position;
        if (distance <= maxDistance) return Object.freeze({ written: false as const, distance, root });
      }
      // The conditional append rechecks this exact head under the existing writer lock. A competitor's root causes
      // HISTORY_CONFLICT; the CLI's ordinary retry reopens and re-evaluates, while --cosign-dir never retries itself.
      const result = await explicitCheckpoint(undefined, head);
      return Object.freeze({ written: true as const, ...result });
    },
    headroom(input) {
      const r = record(input, ["budgetId"], ["at"]);
      const budgetId = identifier(r.budgetId), at = Object.hasOwn(r, "at") ? time(r.at) : config.now();
      return headroomState(current(), budgetId, at) as Headroom | null;
    },
    exportView(input) {
      // The pin's attestation is the head attestation this handle holds (`include.attestations`, addendum A-27.3).
      try { return exportViewState(current(), input, { headAttestations: [store.pinnedHead()?.attestation].filter((a) => a !== undefined) }); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    },
    inspectDutyPolicy(input) { return inspectDutyPolicyOf(current(), input); },
    counterpartyState(counterpartyId) { return counterpartyStateOf(current(), identifier(counterpartyId)); },
    stateRoot() {
      const state = current();
      const root = rootAt(state, state.head.position);
      if (root === undefined) throw new IronTrellisError("INVALID_INPUT", false, `stateRoot needs a format-2 history; this file is ${state.format}`);
      return Object.freeze({ stateRoot: root, recordCount: state.stateRecords.size, projectionHead: projectionHeadAt(state, state.head.position) ?? null });
    },
    verify() {
      current();
      let report: VerificationReport;
      try { report = store.verify(); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
      return withRollback(report, store.state());
    },
    async verifyWithWitnesses(options = {}) {
      requireCondition(options !== null && typeof options === "object" && (options.allowUnreachableWitness === undefined || typeof options.allowUnreachableWitness === "boolean"));
      let report: VerificationReport;
      try { report = await store.verifyWithWitnesses(options.allowUnreachableWitness === true ? { allowUnreachableWitness: true } : {}); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
      return withRollback(report, store.state());
    },
    async checkWitnesses(options = {}) {
      requireCondition(options !== null && typeof options === "object" && (options.force === undefined || typeof options.force === "boolean"));
      try { return await store.checkWitnesses(options.force === true ? { force: true } : {}); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    },
    witnessStatus() {
      try { return store.witnessStatus(); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    },
    async addWitness(input, update = {}, options = {}) {
      if (store.format === undefined || !isTrellis(store.format)) throw new IronTrellisError("INVALID_INPUT", false, "remote witnesses need an owner-signed history (a legacy history cannot be owner-signed); migrate it first");
      let witness: RemoteWitnessConfig;
      try { witness = normalizeWitnessConfig(input); } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error), error instanceof EngineError ? error.detail : undefined); }
      const changes = record(update, [], ["quorum", "mode", "maxUnwitnessedEvents", "requireOnOpen", "cacheMs"]);
      const { rest: o, authorize: perCall } = withAuthorize(options, ["allowOffline", "registrationLog", "disclosure"]);
      const authorize = perCall ?? config.authorize;
      requireCondition(o.allowOffline === undefined || typeof o.allowOffline === "boolean");
      const scope = dispositionScope?.ownerMethod === "addWitness" ? dispositionScope : undefined;
      const registrationLog = o.registrationLog;
      requireCondition(registrationLog === undefined || (typeof registrationLog === "string" && registrationLog.length > 0 && scope !== undefined));
      let consent: (NonNullable<AddWitnessOptions["disclosure"]> & { logPath: string }) | undefined;
      if (o.disclosure !== undefined) {
        const packet = record(o.disclosure, ["request", "approvals"]);
        requireCondition(typeof registrationLog === "string" && packet.request !== null && typeof packet.request === "object" && Array.isArray(packet.approvals));
        consent = { ...structuredClone(packet as NonNullable<AddWitnessOptions["disclosure"]>), logPath: registrationLog as string };
      }
      const insecure = scope?.dispositions.some(d => d.path === "witness add --allow-insecure-http") === true;
      if (insecure !== (consent !== undefined) || (scope && (scope.plannedIds || authorize?.operationDeadline === undefined ||
          insecure !== (witness.allowInsecureHttp === true) || (!insecure && o.allowOffline !== true))) ||
          (consent && (!registrationLog || consent.request.deadline !== authorize?.operationDeadline)))
        throw new IronTrellisError("INVALID_INPUT", false, "The witness flags, consent and directory attempt must match before transport.", { reason: "WITNESS_DISCLOSURE_APPROVAL_REQUIRED" });
      const session = witnessSessionOf(store)!;
      if (consent) session.reload();
      const sameUrl = consent ? session.policy?.witnesses.filter(w => w.url === witness.url) ?? [] : [];
      if (sameUrl.some(w => w.verifierKey !== witness.verifierKey))
        throw new IronTrellisError("INVALID_INPUT", false, "The active endpoint has a different verifier key.", { reason: "WITNESS_VERIFIER_MISMATCH" });
      let openingCheckComplete = false;
      const checkConfiguredWitnesses = async () => {
        try { await witnessChecked(); } catch (error) {
          if (!(error instanceof IronTrellisError && session.refusalOf(witness.verifierKey) !== undefined && error.message === session.refusalOf(witness.verifierKey)!.message)) throw error;
        }
        openingCheckComplete = true;
      };
      if (!sameUrl.length) {
        if (consent) await withoutWitnessContact(witness.url, checkConfiguredWitnesses);
        else await checkConfiguredWitnesses();
      }
      const state = current();
      refreshSigner(state);
      requireOwnerKey(state, "binding a witness");
      const base = session.editablePolicy === undefined ? undefined : storedPolicyOf(session.editablePolicy);
      // The fingerprint of what an authorized edit is staged against (Astra 20261213T000307Z item 3, 001608Z): this witness's own
      // side-file entry and the scalar fields this call changes, as read before the co-signers are asked.
      const fingerprintOf = (policy: StoredPolicy | undefined): string => canonicalEncode({
        entry: policy?.witnesses.find((w) => w.verifierKey === witness.verifierKey) ?? null,
        scalars: Object.fromEntries(Object.keys(changes).sort().map((k) => [k, (policy as Record<string, unknown> | undefined)?.[k] ?? null])),
      });
      // The side file's own policy (never the view with the history's bindings merged in: this call's own binding is not a change).
      const stagedFingerprint = fingerprintOf(readWitnessState(witnessStatePathFor(store.path)).policy);
      // The split-view alarms this call may clear are the ones seen now, before any wait (co-signers, a disclosure, the network):
      // an alarm raised later is never cleared by this call (Astra 20261213T013806Z section 3).
      const observedAtStaging = session.observedSplitViews(witness.verifierKey);
      // The consent path writes the side file only after the commit; so that a changed side file refuses BEFORE the binding (as the
      // co-signed path, which writes it first), the side file is compared once more just before the append. A change in the
      // instant after this look is still caught after the commit, as a finding of the committed binding.
      const stillAsStaged = (): void => {
        if (fingerprintOf(readWitnessState(witnessStatePathFor(store.path)).policy) === stagedFingerprint) return;
        throw new EngineError("WITNESS_STATE_CONFLICT", `witness ${witness.url}: the side-file policy this authorized change was staged against changed while it was being authorized (this witness's entry, or ${Object.keys(changes).join(", ") || "no field"}); nothing was written and nothing was bound. Check the side file (irontrellis witness status --no-remote --json), then authorize the change again against it`,
          { reason: "POLICY_CHANGED", phase: "check", publication: "unchanged", durability: "none", released: true });
      };
      const originalHead = state.head;
      const checkAttempt = scope && authorize ? signingAttempt(originalHead, authorize.operationDeadline, authorize.operationMonotonicDeadline) : undefined;
      checkAttempt?.();
      const historyId = state.eventHistoryHashes[0]!;
      // Everything the witness must accept is checked BEFORE anything is written, so a history is never bound to a witness
      // it cannot feed: its key (GET /v1/witness), the registration, its latest head (a prefix of this copy), and a key for
      // every head statement it still needs (a rotation head it has not recorded needs the key that rotation retired).
      const fetch = config.witness === undefined || config.witness === false ? undefined : config.witness.fetch;
      const client = remoteWitness(witness, fetch === undefined ? {} : { fetch });
      const { token, fetch: _customFetch, ...destination } = witness;
      const intent: WitnessDisclosureInput | undefined = consent && scope ? {
        attemptId: consent.request.attemptId, requestedAt: consent.request.requestedAt, deadline: consent.request.deadline,
        journalId: witnessRegistrationJournalId(store.path, consent.logPath), requesterKeyId: requireOwnerKey(state, "binding a witness").keyId,
        witness: destination, changes, registrationCredentialPresent: token !== undefined, allowOffline: o.allowOffline === true, dispositions: scope.dispositions,
      } : undefined;
      const checkConsent = () => {
        checkAttempt?.();
        if (consent && intent) verifyWitnessDisclosure(current(), intent, consent.request, consent.approvals);
      };
      let registration: WitnessReceipt | undefined, offline: EngineError | undefined;
      let missing: readonly number[] = [];
      try {
        if (consent && intent && scope) {
          registration = await registerAfterWitnessChecks(store, consent.logPath, { ...witness, ...(fetch ? { fetch } : {}) },
            intent, consent.request, consent.approvals, requireOwnerKey(state, "registering a witness"), sameUrl.length ? checkConfiguredWitnesses : undefined);
          scope.registration = { url: witness.url, verifierKey: witness.verifierKey, receipt: registration };
        } else {
          await client.info();
          let armed: DispositionLine | undefined;
          const register = () => {
            if (scope) scope.registration = { url: witness.url, verifierKey: witness.verifierKey };
            return client.register(state.events[0]);
          };
          try {
            if (registrationLog !== undefined && scope && authorize && checkAttempt) {
              const { reply } = await whenWriterFree(store, () => store.withExclusiveWriter(() => {
                checkAttempt();
                const signer = requireOwnerKey(current(), "registering a witness");
                armed = armWitnessRegistration(registrationLog, scope.dispositions[0]!, historyId, originalHead, witness, witness.token !== undefined,
                  authorize.operationDeadline!, signer.signHashSync ? { signer: { signer, role: "owner" } } : { keyUnavailable: "owner signer is asynchronous" });
                checkAttempt();
                // The POST starts under writer exclusion. The response is awaited outside it.
                return { reply: register() };
              }));
              registration = (await reply).receipt;
            } else registration = (await register()).receipt;
          } catch (error) {
            if (scope && error instanceof EngineError && error.code === "WITNESS_REJECTED" &&
                (error.detail as { registrationRefused?: boolean } | undefined)?.registrationRefused) delete scope.registration;
            throw error;
          }
          if (scope) scope.registration!.receipt = registration;
          if (armed) saveWitnessRegistration(config.historyFile, armed, state.events[0]!, registration);
        }
        let info: Awaited<ReturnType<typeof client.history>>;
        if (consent) {
          const protectedRequest = consent;
          const dispatch = await whenWriterFree(store, () => store.withExclusiveWriter(writer =>
            withArmedWitnessDisclosure(protectedRequest.logPath, protectedRequest.request, protectedRequest.approvals, () => {
              checkConsent();
              writer.guardInitiation?.();
              return { reply: withSingleAttemptContact(() => client.history(historyId)) }; // checked once: one attempt
            })));
          info = await dispatch.reply;
        } else info = await client.history(historyId);
        const latest = info?.latest?.head ?? null;
        if (latest !== null && !isPrefixOf(latest, state)) {
          const ahead = latest.position > state.head.position;
          throw new IronTrellisError("ROLLBACK_DETECTED", false,
            `witness ${witness.url} holds an owner-signed head at position ${latest.position} that ${ahead ? "is past the end of" : "is not a prefix of"} this copy of the history (head position ${state.head.position}): restore a copy that contains it before binding the witness; nothing was written`,
            { reason: ahead ? "WITNESS_AHEAD" : "WITNESS_FORK", witness: witness.url, witnessedHead: latest, observedHead: state.head, source: "network" });
        }
        missing = session.headsWithoutSigner(state, { ...(info === undefined ? {} : { epochs: info.epochs }), latest });
      } catch (error) {
        const affected = error instanceof EngineError ? (error.detail as { witnessRegistration?: { status: string; receipt?: WitnessReceipt } } | undefined)?.witnessRegistration : undefined;
        if (consent && affected && scope) {
          scope.registration = { url: witness.url, verifierKey: witness.verifierKey, ...(affected.receipt ? { receipt: affected.receipt } : {}) };
          throw new IronTrellisError("READ_UNAVAILABLE", false, error instanceof Error ? error.message : "Witness registration is unresolved.");
        }
        if (consent && error instanceof EngineError && error.code === "CONTROL_AUTHORIZATION_INVALID")
          throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false, error.message);
        if (error instanceof IronTrellisError) throw error;
        if (error instanceof EngineError && error.code.startsWith("DISPOSITION_")) {
          if (!scope?.registration) throw error;
          throw new IronTrellisError("READ_UNAVAILABLE", false, "The witness replied, but its registration evidence could not be saved.", { cause: error.code, detail: error.detail });
        }
        if (scope?.registration && error instanceof EngineError) translate(error, "READ_UNAVAILABLE");
        if (error instanceof EngineError && error.code === "WITNESS_UNAVAILABLE") offline = error;
        else if (error instanceof EngineError && error.code === "WITNESS_SPLIT_VIEW") translate(error, "READ_UNAVAILABLE");
        else {
          const code = error instanceof EngineError ? error.code : "WITNESS_UNAVAILABLE";
          throw new IronTrellisError("WITNESS_REJECTED", false, `witness ${witness.url} cannot be bound: ${error instanceof Error ? error.message : String(error)}; nothing was written`,
            { ...((error instanceof EngineError ? error.detail : undefined) as object | undefined), url: witness.url, cause: code });
        }
      }
      if (offline !== undefined) {
        if (sameUrl.length && !openingCheckComplete)
          throw new IronTrellisError("WITNESS_UNAVAILABLE", false, "The active witness opening check must complete before reconfiguration.");
        if (o.allowOffline !== true) {
          throw new IronTrellisError("WITNESS_UNAVAILABLE", false, `${offline.message}; nothing was written. Add it when it answers, or with allowOffline (--allow-offline) to bind it now and register it later`,
            { ...(offline.detail as object | undefined), cause: offline.code });
        }
        // Nothing is known of the witness: it may need every rotation head.
        missing = session.headsWithoutSigner(state);
      }
      if (missing.length > 0) {
        const now = new Set(ownerKeysAt(state, state.head.position + 1).map((key) => key.keyId)); // retiredKey: only keys that a key change retired are missing
        throw new IronTrellisError("KEY_UNAVAILABLE", false,
          `witness ${witness.url} needs head statements for position(s) ${missing.join(", ")} signed by owner keys this process does not hold (the statement for an owner key rotation head is signed by the key that rotation retired: put its <history>.owner-key.<keyId>.retired.json back beside the history); nothing was written`,
          { positions: missing, url: witness.url, ...(missing.every((at) => ownerKeysAt(state, at).every((key) => !now.has(key.keyId))) ? { retiredKey: true } : {}) });
      }
      const stored: StoredWitnessConfig = storedPolicyOf(normalizeWitnessPolicy({ witnesses: [witness] })).witnesses[0]!;
      // The input is checked against the policy as read now, before anything is written (applySide re-reads it to write).
      try {
        normalizeWitnessPolicy({ ...(base ?? {}), witnesses: [...(base?.witnesses ?? []).filter((w) => w.verifierKey !== witness.verifierKey), stored], ...changes });
      } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error), error instanceof EngineError ? error.detail : undefined); }
      const binding: BindingWitness = Object.freeze({
        url: stored.url, verifierKey: stored.verifierKey, ...(stored.name === undefined ? {} : { name: stored.name }), ...(stored.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
        ...(registration === undefined ? {} : { registration }),
      });
      // Bound already: a new binding only to record a registration receipt the earlier one lacks (it was bound offline).
      // The policy minimum the binding signs (docs/reference/witness-policy.md §5.3): the owner's explicit changes over the history's current bound
      // policy, never the side file's values (an attacker may have edited them). Its quorum counts the bound witnesses only.
      const boundNow = boundWitnessesOf(state), signed = boundPolicyOf(state);
      const quorum = (changes.quorum as number | undefined) ?? signed?.quorum, requireOnOpen = (changes.requireOnOpen as boolean | undefined) ?? signed?.requireOnOpen;
      const maxUnwitnessedEvents = (changes.maxUnwitnessedEvents as number | undefined) ?? signed?.maxUnwitnessedEvents;
      const policy = bindingPolicyOf({
        ...(quorum === undefined ? {} : { quorum }), ...(requireOnOpen === undefined ? {} : { requireOnOpen }), ...(maxUnwitnessedEvents === undefined ? {} : { maxUnwitnessedEvents }),
      }, boundNow.filter((b) => b.verifierKey !== witness.verifierKey).length + 1);
      const samePolicy = signed !== undefined && signed.quorum === policy.quorum && signed.requireOnOpen === policy.requireOnOpen && signed.maxUnwitnessedEvents === policy.maxUnwitnessedEvents;
      // A new binding also moves a bound witness to a new URL (the binding pins it), records a registration receipt an earlier
      // one lacks (bound offline), or signs a changed policy minimum.
      const bound = boundNow.some((b) => b.verifierKey === witness.verifierKey && b.url === witness.url && (b.allowInsecureHttp === true) === (witness.allowInsecureHttp === true)) &&
        (registration === undefined || boundRegistrationOf(state, witness.verifierKey) !== undefined) && samePolicy;
      // The side-file policy names the new witness; then, for a new binding, every witness (the new one included) is brought
      // up to the current head BEFORE the binding write: under the new policy the new witness holds nothing yet, so with a
      // quorum that needs it the whole history would count as unwitnessed and maxUnwitnessedEvents would refuse the binding
      // itself. Rollback evidence throws; anything else is left to the write. With `authorize` (known issue 22) this runs
      // only once the co-signatures are in, so a co-signer who never answers leaves the side file as it was.
      // The policy written is built from the side file as it is now (re-read), so a change another handle committed in the
      // meantime is kept: only this witness and this call's changes are added (Astra, KI22-SCOPING-02 review).
      let written: { before: StoredPolicy | undefined; after: StoredPolicy; added: boolean; entry: StoredWitnessConfig | undefined; prior: StoredWitnessConfig | undefined; storedBefore: StoredPolicy | undefined; storedAfter: StoredPolicy; scalarsBefore: Record<string, unknown>; cleared: readonly ObservedAlarm[] } | undefined;
      const applySide = async (prepared?: PreparedControlEvent): Promise<void> => {
        // With `authorize`: a moved history is HISTORY_CONFLICT before any side state is touched.
        if (prepared !== undefined) { const checked = witnessChecked(); if (checked !== undefined) await checked; }
        if (prepared !== undefined && !sameHead(current().head, prepared.previousHead)) {
          throw new IronTrellisError("HISTORY_CONFLICT", false, `the history moved while the co-signatures were collected (prepared at ${prepared.previousHead.position}, now at ${current().head.position}); nothing was written; add the witness again`, { prepared: prepared.previousHead, head: current().head });
        }
        // Merged under the side file's lock, against the side file as it is then (WITNESS-STATE-FIX-DESIGN-02 section 9; Astra
        // 20261213T000307Z, 001608Z): a change another writer committed meanwhile is kept, and a policy that cannot be written fails
        // this call (before any binding), never reported as added.
        const observed = observedAtStaging;
        let added = false;
        let prior: StoredWitnessConfig | undefined, storedBefore: StoredPolicy | undefined, storedAfter: StoredPolicy | undefined, scalarsBefore: Record<string, unknown> = {};
        let change: PolicyChange;
        try {
          change = await session.updatePolicyAsync((latest, sidePolicy) => {
            storedBefore = sidePolicy;
            prior = sidePolicy?.witnesses.find((w) => w.verifierKey === witness.verifierKey);
            scalarsBefore = Object.fromEntries(Object.keys(changes).map((k) => [k, (sidePolicy as Record<string, unknown> | undefined)?.[k]]));
            // An authorized edit (co-signed, or approved by a disclosure) conflicts when what it was staged against changed
            // meanwhile: the authorization is never silently merged over a newer edit of the same witness or the same fields.
            if ((prepared !== undefined || consent !== undefined) && fingerprintOf(sidePolicy) !== stagedFingerprint) {
              throw new EngineError("WITNESS_STATE_CONFLICT", `witness ${witness.url}: the side-file policy this authorized change was staged against changed while it was being authorized (this witness's entry, or ${Object.keys(changes).join(", ") || "no field"}); nothing was written. Check the side file (irontrellis witness status --no-remote --json), then authorize the change again against it`,
                { reason: "POLICY_CHANGED", phase: "change", publication: "unchanged", durability: "none", released: true });
            }
            let merged: ReturnType<typeof normalizeWitnessPolicy>;
            try {
              merged = normalizeWitnessPolicy({ ...(latest ?? {}), witnesses: [...(latest?.witnesses ?? []).filter((w) => w.verifierKey !== witness.verifierKey), stored], ...changes });
            } catch (error) { throw new IronTrellisError("INVALID_INPUT", false, error instanceof Error ? error.message : String(error), error instanceof EngineError ? error.detail : undefined); }
            added = !(latest?.witnesses ?? []).some((w) => w.verifierKey === witness.verifierKey);
            storedAfter = storedPolicyOf(merged);
            return { kind: "set", policy: storedAfter };
          }, { clearSplitView: observed });
        } catch (error) { translate(error, "WRITE_UNCONFIRMED"); }
        // Recorded only from the update's own result, once the side file is known to hold it (never before the update).
        written = { before: change.before, after: change.after!, added, entry: change.after?.witnesses.find((w) => w.verifierKey === witness.verifierKey), prior, storedBefore, storedAfter: storedAfter!, scalarsBefore, cleared: change.clearedAlarms };
        if (bound) return;
        try { await store.flush(); } catch (error) {
          if (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) translate(error, "READ_UNAVAILABLE");
        }
      };
      /**
       * After a binding that was not recorded: take back only this call's own contribution, under the side file's lock (Astra
       * 20261213T001608Z section 3). The policy goes back to what this call found only while it is still exactly what this call
       * wrote (the guarantee is limited to that equality test); otherwise only this witness's entry is taken out, and only when
       * this call added it and the entry is still exactly this call's. A later edit or an unrelated change is kept.
       */
      const undoSide = async (): Promise<void> => {
        if (written === undefined) return;
        const w = written;
        let declined: string | undefined;
        await session.updatePolicyAsync((now, stored) => {
          // Untouched since: back to the stored preimage (the side file's own policy, never the view with bindings merged in).
          if (canonicalEncode(now ?? null) === canonicalEncode(w.after)) return w.storedBefore === undefined ? { kind: "clear" } : { kind: "set", policy: w.storedBefore };
          if (stored === undefined) return { kind: "keep" };
          // Otherwise this call's exact delta only: its entry (removed if it added it, the prior entry back if it replaced one) while
          // still exactly its own, and each scalar it set while still its value. A later edit is kept.
          let witnesses = stored.witnesses, changed = false;
          // Compared in the side file's own form (what this call stored), never the view with bindings merged in.
          const mine = stored.witnesses.find((x) => x.verifierKey === witness.verifierKey);
          const ownEntry = w.storedAfter.witnesses.find((x) => x.verifierKey === witness.verifierKey);
          if (mine !== undefined && canonicalEncode(mine) === canonicalEncode(ownEntry ?? null)) {
            witnesses = w.prior === undefined ? witnesses.filter((x) => x.verifierKey !== witness.verifierKey) : witnesses.map((x) => (x.verifierKey === witness.verifierKey ? w.prior! : x));
            changed = true;
          }
          const scalars: Record<string, unknown> = {};
          for (const [k, before] of Object.entries(w.scalarsBefore)) {
            if ((stored as Record<string, unknown>)[k] === (w.storedAfter as Record<string, unknown>)[k] && before !== (stored as Record<string, unknown>)[k]) { scalars[k] = before; changed = true; }
          }
          if (!changed) return { kind: "keep" };
          if (witnesses.length === 0) return { kind: "clear" };
          // Never weaken a later edit: the quorum stays as it is now. An undo the remaining witnesses cannot meet is declined.
          if (witnesses.length < stored.quorum) {
            declined = `taking witness ${witness.url} back out would leave ${witnesses.length} witness(es) under the side file's quorum ${stored.quorum}, which another writer set meanwhile`;
            return { kind: "keep" };
          }
          const base = { ...stored, ...scalars } as Record<string, unknown>;
          for (const [k, v] of Object.entries(scalars)) if (v === undefined) delete base[k];
          try { return { kind: "set", policy: storedPolicyOf(normalizeWitnessPolicy({ ...base, witnesses } as Parameters<typeof normalizeWitnessPolicy>[0])) }; }
          catch (error) { declined = `the side file without this call's edit is not a valid policy (${error instanceof Error ? error.message : String(error)})`; return { kind: "keep" }; }
        }, { restoreSplitView: w.cleared });
        if (declined !== undefined) {
          throw new EngineError("WITNESS_STATE_CONFLICT", `the undo of this call's side-file edit was declined: ${declined}; nothing of it was taken back. Reconcile the side file (irontrellis witness status --no-remote --json) with the history's bindings`, { reason: "UNDO_DECLINED", phase: "change", publication: "unchanged", durability: "none", released: true });
        }
      };
      let recorded: WriteResult | undefined;
      try {
        if (scope && authorize) {
          // An offline rebind at the same address retains the history's verified registration.
          const existing = boundNow.find(w => w.verifierKey === binding.verifierKey && w.url === binding.url);
          const receipt = registration ?? (existing && boundRegistrationOf(state, existing.verifierKey)?.receipt);
          const event = witnessBindingEvent({ action: "BIND", witnesses: [receipt ? { ...binding, registration: receipt } : binding], policy });
          const prepared = await prepareControl(event.type, event.data);
          if (!sameHead(originalHead, prepared.previousHead)) throw new IronTrellisError("HISTORY_CONFLICT", false, "The history moved during witness registration.");
          let result: Awaited<ReturnType<typeof appendEventsWithDisposition>>;
          if (consent && intent) {
            checkConsent();
            if (canonicalEncode(policy) !== canonicalEncode(consent.request.policy) || (!receipt && !intent.allowOffline))
              throw new IronTrellisError("INVALID_INPUT", false, "Witness registration or the binding policy differs from the approved disclosure.");
            const batch = await signControlBatch(state, prepared.previousHead, [prepared.event], authorize, "witness addition", scope,
              undefined, undefined, undefined, { request: consent.request, approvals: consent.approvals });
            result = await appendEventsWithDisposition(store, config, state, batch.presigned, prepared.previousHead, undefined, [], true,
              batch.checkAttempt, append => withArmedWitnessDisclosure(consent.logPath, consent.request, consent.approvals, () => {
                checkConsent();
                stillAsStaged();
                return append();
              }));
            scope.recorded = batch.presigned.slice(1).map(event => event.id);
          } else {
            const batch = await signControlBatch(state, prepared.previousHead, [prepared.event], authorize, "witness addition", scope);
            await applySide(prepared);
            result = await appendEventsWithDisposition(store, config, state, batch.presigned, prepared.previousHead, undefined, [], true, batch.checkAttempt);
            scope.recorded = batch.presigned.slice(1).map(event => event.id);
          }
          scope.covered.push(prepared.event.id);
          const lastId = scope.recorded.at(-1)!;
          if (consent) await afterCommit({ eventId: lastId, position: result.head.position }, () => applySide());
          const checkpoint = await checkpointAfterCommitted({ eventId: lastId, head: result.head });
          recorded = { eventId: prepared.event.id, head: result.head, ...(checkpoint ? { checkpoint } : {}),
            ...(result.attestation ? { attestation: result.attestation } : {}), ...(result.witness ? { witness: result.witness } : {}) };
          registration = receipt;
        } else if (bound || authorize === undefined) {
          await applySide();
          if (!bound) recorded = await bind("BIND", [binding], policy);
        } else {
          recorded = await bind("BIND", [binding], policy, undefined, { authorize, beforeSubmit: applySide });
        }
      } catch (error) {
        // A binding that was not recorded (refused, a moved head, a failed write) takes back only this call's side-file change.
        // CHECKPOINT-OUTCOME-01: never after the binding may have committed (COMMITTED_WITH_FINDING, WRITE_UNCONFIRMED):
        // the history binds the witness, so the side file keeps it.
        // The original failure stays primary; a failed undo is attached to it, never thrown in its place.
        if ((!bound || scope) && !(error instanceof IronTrellisError && error.mayHaveCommitted) && !committedFinding(error)) {
          try { await undoSide(); } catch (cleanup) { attachCleanupFailure(error, cleanup); }
        }
        throw error;
      }
      const eventId = recorded?.eventId, checkpoint = recorded?.checkpoint;
      const settle = async (): Promise<WitnessChange> => {
        session.reload();
        const { registration: _receipt, ...shown } = binding;
        return settleWitnessChange(shown, true, eventId);
      };
      const change = recorded === undefined ? await settle() : await afterCommit({ eventId: recorded.eventId, position: recorded.head.position }, settle);
      return withOutcome(Object.freeze({ ...change, registered: registration !== undefined, ...(checkpoint === undefined ? {} : { checkpoint }) }),
        { ...(recorded?.attestation === undefined ? {} : { attestation: recorded.attestation }), ...(recorded?.witness === undefined ? {} : { witness: recorded.witness }) });
    },
    async removeWitness(which, options = {}) {
      const names = typeof which === "string" ? [which] : Array.isArray(which) ? [...which] : [];
      requireCondition(names.length > 0 && names.length <= 16 && names.every((name) => typeof name === "string" && name.length > 0 && name.length <= 4096));
      const { rest: o, authorize: perCall } = withAuthorize(options, ["acceptRemoteLoss", "reason"]);
      const authorize = perCall ?? config.authorize;
      requireCondition(o.acceptRemoteLoss === undefined || typeof o.acceptRemoteLoss === "boolean");
      // Known issue 22: with `authorize` the unbinding is co-signed. The set-aside and accepted-loss state below is in memory only.
      const cosign = authorize === undefined ? undefined : Object.freeze({ authorize });
      const acceptLoss = o.acceptRemoteLoss === true;
      const reason = o.reason;
      const scope = dispositionScope?.ownerMethod === "removeWitness" ? dispositionScope : undefined;
      if (scope && (!acceptLoss || scope.plannedIds || authorize?.operationDeadline === undefined || scope.dispositions[0]!.reason !== reason))
        throw new IronTrellisError("INVALID_INPUT", false, "A loss disposition requires one matching removal and an operation-aware authorizer.");
      let committedLoss: { eventId: string; position: U53 } | undefined;
      /** The ordinary unbinding's commit evidence, kept like committedLoss (Astra 20261213T000307Z, item 2). */
      let committedUnbind: { eventId: string; position: U53 } | undefined;
      let observedLoss: readonly ObservedSideEntry[] | undefined;
      let unbindFinding: IronTrellisError | undefined; // CHECKPOINT-OUTCOME-01: the unbinding committed, then a step after it found a problem
      if (acceptLoss) {
        // The Identifier rule, or the comment-string rule of version set 2.3 (replay applies the history's rule).
        requireCondition((typeof reason === "string" && reason.length > 0 && utf8Bytes(reason) <= 256 && !/[\u0000-\u001f\u007f]/.test(reason)) || isCommentString(reason));
      } else requireCondition(reason === undefined);
      const session = witnessSessionOf(store)!;
      const known = session.active ? session.policy!.witnesses : [];
      const matches: StoredWitnessConfig[] = [];
      for (const name of names) {
        const match = witnessForRemoval(known, name);
        if (match === undefined) throw new IronTrellisError("INVALID_INPUT", false, `${name} is not a remote witness of this history`);
        if (!matches.some((m) => m.verifierKey === match.verifierKey)) matches.push(Object.freeze({ url: match.url, verifierKey: match.verifierKey }));
      }
      const minimum = session.minimumPolicy;
      const required = matches.find((m) => minimum?.witnesses.some((w) => w.verifierKey === m.verifierKey) === true);
      if (required !== undefined) {
        throw new IronTrellisError("INVALID_INPUT", false, `witness ${required.url} is required by the out-of-band witness policy ${minimum!.path} (IRONTRELLIS_WITNESS_POLICY); remove it there first`, { url: required.url, policyPath: minimum!.path });
      }
      const keys = matches.map((m) => m.verifierKey);
      let eventId: string | undefined, acceptedLoss: AcceptedLossRecord | undefined, checkpoint: CheckpointSuppression | undefined;
      const removedState = acceptLoss && dispositionScope === undefined ? session.fileState() : undefined;
      const earlier = removedState === undefined ? undefined : recordedLossOf(removedState, keys);
      if (!acceptLoss) {
        // A witness that refused the registration (or denies one it signed) does not block its own removal; its rollback
        // evidence, or any other witness's, does.
        let aside: ReturnType<typeof session.setAside> | undefined, suspended: ReturnType<typeof session.setAside> | undefined;
        const setAsideRefused = (): boolean => {
          const refused = keys.filter((key) => session.refusalOf(key) !== undefined);
          if (refused.length === 0 || aside !== undefined) return false;
          aside = session.setAside(refused, { dropAlarms: false });
          return true;
        };
        try {
          setAsideRefused();
          try { const checked = witnessChecked(); if (checked !== undefined) await checked; } catch (error) {
            if (!setAsideRefused()) throw error;
            const checked = witnessChecked(); if (checked !== undefined) await checked;
          }
          const state = current();
          const boundKeys = new Set(boundWitnessesOf(state).map((b) => b.verifierKey));
          const unbind = matches.filter((m) => boundKeys.has(m.verifierKey));
          // The unbinding is an owner write: it is refused like any other while a witness shows a rollback.
          // With authorize: the set-aside is lifted while the co-signers are asked and put back for the submit (Astra, KI 22 review).
          const around = Object.freeze({
            suspend: () => { if (aside !== undefined) { session.restoreLoss(aside); suspended = aside; aside = undefined; } },
            resume: () => { if (suspended !== undefined) { aside = session.setAside(suspended.keys, { dropAlarms: false }); suspended = undefined; } },
          });
          if (unbind.length > 0) { const result = await bind("UNBIND", unbind, policyAfterUnbinding(state, unbind.map((m) => m.verifierKey)), undefined, cosign === undefined ? undefined : { ...cosign, around }); eventId = result.eventId; checkpoint = result.checkpoint; committedUnbind = { eventId: result.eventId, position: result.head.position }; }
        } catch (error) {
          // CHECKPOINT-OUTCOME-01: an unbinding that committed (with a finding) is not taken back; the side file follows it below.
          if (committedFinding(error)) unbindFinding = error;
          else {
            if (aside !== undefined && !(error instanceof IronTrellisError && error.mayHaveCommitted)) session.restoreLoss(aside);
            throw error;
          }
        }
      } else if (earlier !== undefined) {
        // An earlier run recorded the owner-signed unbinding and was cut off before the side file followed it. Only that is done now:
        // no witness is asked, no event is written, and every other witness's entry and finding stays. The result has no `eventId`.
        refreshSigner(removedState!);
        requireOwnerKey(removedState!, "accepting a remote witness's loss");
        try { observedLoss = await session.observeSideEntries(keys); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
        session.acceptLoss(keys);
        acceptedLoss = earlier;
      } else {
        // Accepting a loss: only the owner key can, only for witnesses whose own verified answer shows this copy lacks a head
        // they hold, and only those witnesses' findings are set aside; every other witness still applies to the write.
        const fileState = session.fileState();
        if (fileState === undefined) throw new IronTrellisError("INVALID_INPUT", false, "the history is empty");
        refreshSigner(fileState);
        requireOwnerKey(fileState, "accepting a remote witness's loss");
        requireBoundWitnessForLoss(fileState, keys);
        let evidence: Awaited<ReturnType<typeof session.lossEvidence>>;
        try { evidence = await session.lossEvidence(keys); } catch (error) {
          if (error instanceof EngineError && error.code === "INVALID_INPUT") throw new IronTrellisError("INVALID_INPUT", false, error.message, error.detail);
          translate(error, "READ_UNAVAILABLE");
        }
        // What the side file holds of these witnesses now, before any wait: the forget below removes only this, unchanged, never
        // what another process publishes meanwhile, whatever its date (Astra 20261213T043910Z).
        try { observedLoss = await session.observeSideEntries(keys); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
        // The unbinding names the witnesses the history binds (a witness only the side file names is dropped from it below).
        const boundKeys = new Set(boundWitnessesOf(fileState).map((b) => b.verifierKey));
        const unbind = matches.filter((m) => boundKeys.has(m.verifierKey));
        acceptedLoss = Object.freeze({ reason: reason as string, heads: Object.freeze(evidence.map((e) => Object.freeze({ verifierKey: e.verifierKey, head: e.head }))) });
        const signedLoss: AcceptedLossRecord = Object.freeze({ reason: acceptedLoss.reason, heads: Object.freeze(acceptedLoss.heads.filter((h) => boundKeys.has(h.verifierKey))) });
        let saved = session.acceptLoss(keys), lifted = false;
        // With authorize: the accepted loss (set-aside and dropped alarms) is lifted while the co-signers are asked.
        const around = Object.freeze({
          suspend: () => { session.restoreLoss(saved); lifted = true; },
          resume: () => { saved = session.acceptLoss(keys); lifted = false; },
        });
        const confirmLoss = async () => {
          try { return await session.confirmLossEvidence(fileState.eventHistoryHashes[0]!, saved, evidence); }
          catch (error) {
            if (error instanceof EngineError && error.code === "INVALID_INPUT") throw new IronTrellisError("INVALID_INPUT", false, error.message, error.detail);
            translate(error, "READ_UNAVAILABLE");
          }
        };
        try {
          const policy = policyAfterUnbinding(fileState, unbind.map(m => m.verifierKey));
          if (scope && authorize) {
            const witnesses = await confirmLoss();
            const event = witnessBindingEvent({ action: "UNBIND", witnesses: unbind, policy, acceptedLoss: signedLoss });
            const prepared = await prepareControl(event.type, event.data);
            if (!sameHead(fileState.head, prepared.previousHead)) throw new IronTrellisError("HISTORY_CONFLICT", false, "The history changed during loss review.");
            const batch = await signControlBatch(fileState, prepared.previousHead, [prepared.event], authorize, "witness removal", scope,
              undefined, undefined, { ...around, witnesses });
            await confirmLoss();
            const last = batch.presigned[1]!;
            const result = await appendEventsWithDisposition(store, config, fileState, batch.presigned, prepared.previousHead, undefined, [], true, batch.checkAttempt);
            eventId = prepared.event.id;
            scope.covered.push(eventId);
            scope.recorded = [last.id];
            committedLoss = { eventId: last.id, position: result.head.position };
            checkpoint = await checkpointAfterCommitted({ eventId: last.id, head: result.head });
          } else {
            const result = await bind("UNBIND", unbind, policy, signedLoss,
              cosign === undefined ? undefined : { ...cosign, around, beforeSubmit: async () => { await confirmLoss(); } });
            eventId = result.eventId;
            checkpoint = result.checkpoint;
            committedUnbind = { eventId: result.eventId, position: result.head.position };
          }
        } catch (error) {
          if (committedFinding(error)) unbindFinding = error;
          else {
            if (!lifted && !(error instanceof IronTrellisError && error.mayHaveCommitted)) session.restoreLoss(saved); // a failure during the wait finds it lifted already
            throw error;
          }
        }
      }
      // One read/change/replace under the side file's lock: forget the accepted-loss entries and take the witnesses out of the
      // side-file policy (CLEAR when none is left). Required: a failure after a committed unbinding is a committed finding.
      const reconcile = async () => {
        await session.reconcileRemovalAsync(keys, { forget: acceptLoss, forgetObserved: observedLoss ?? [] });
        session.reload();
      };
      try { await reconcile(); } catch (error) {
        if (unbindFinding) { attachCleanupFailure(unbindFinding, error); throw unbindFinding; }
        const committed = committedLoss ?? committedUnbind;
        if (committed) throw committedWithFinding(committed, "reconciling the removed witnesses", error);
        translate(error, "WRITE_UNCONFIRMED");
      }
      if (unbindFinding !== undefined) throw unbindFinding; // committed: reported, never as a failure
      return Object.freeze({
        witness: matches[0]!, bound: false, ...(eventId === undefined ? {} : { eventId }), status: store.witnessStatus(), submitted: false,
        removed: Object.freeze(matches), ...(acceptedLoss === undefined ? {} : { acceptedLoss }), ...(checkpoint === undefined ? {} : { checkpoint }),
      });
    },
    exportHistory() { return Object.freeze(current().events.slice()); },
    async flush() {
      const hadRecord = existsSync(pendingRotationPathFor(config.historyFile));
      try { await store.flush(); } catch (error) {
        // A signer that failed after the write (a pin attestation, a head statement): the events are recorded all the same.
        if ((error instanceof IronTrellisError || error instanceof EngineError) && (error.code === "SIGNER_FAILED" || error.code === "KEY_UNAVAILABLE")) {
          throw new IronTrellisError(error.code, false, `${error.message} (after the write: the recorded events are durable; the pinned head keeps its earlier attestation until irontrellis repin succeeds, and queued witness statements wait for the signer)`, error.detail);
        }
        if (error instanceof IronTrellisError || error instanceof EngineError) translate(error, "WRITE_UNCONFIRMED");
        throw new IronTrellisError("SIGNER_FAILED", false, "the owner signer failed to attest the pinned head; the recorded events are durable");
      } finally {
        // A prepared rotation the flush completed or discarded (docs/reference/witness-operations.md §7.1): its staged key files are settled now.
        if (hadRecord) {
          if (config.signerSource === "option") settleNextKeyFilesLocked(store, config.historyFile);
          else { settleOwnerKeyFilesLocked(store, config.historyFile); try { refreshSigner(current()); } catch { /* the next write refreshes it */ } }
        }
      }
    },
    close() { store.close(); },
  };
  // Known issue 22 (Astra 181152Z): every async method runs under the handle's operation lock (removeWitness exclusively).
  // Internal calls use `owner` directly and never take the lock twice.
  // 4ge: a call made from inside an operation that holds the lock (the body of withDisposition) runs under that hold:
  // waiting for the lock there would wait for its own caller (a shared withDisposition around an exclusive removeWitness
  // never settled). withDisposition is exclusive, since its scope is per-handle state; a nested call that would need more
  // than its caller holds is refused, never left waiting.
  const locked = Object.fromEntries(Object.entries(owner).map(([name, member]) => {
    if (typeof member !== "function" || member.constructor.name !== "AsyncFunction") return [name, member];
    const kind: OperationKind = EXCLUSIVE_METHODS.has(name) ? "exclusive" : "shared";
    return [name, (...args: unknown[]): Promise<unknown> => {
      const outer = operationHolds.getStore();
      // Only the body of withDisposition runs its calls under its own hold (re-entrant). A call started anywhere else
      // inside a live operation, such as a co-signer's or a confirm callback, is no part of it: it waits for the lock
      // as any other call (KI 22: serialised after the operation), and an exclusive one, which could wait for its own
      // caller, is refused instead.
      if (outer !== undefined && liveHold(outer) && outer.reentrant === true) {
        if (dispositionScope?.ownerMethod && name !== dispositionScope.ownerMethod) {
          const method = dispositionScope.ownerMethod;
          const advice = dispositionScope.types.includes("OWNER_KEYS_ROTATED")
            ? ` Call ${method} inside withDisposition to record the key change and its dispositions together. For a standalone rotation, commit its approvals outside the scope and record any eligible journal disposition separately.`
            : "";
          return Promise.reject(new IronTrellisError("INVALID_INPUT", false, `This owner scope requires ${method}.${advice}`));
        }
        // Runs under its caller's hold, as a child: when the caller's operation ends, the child's writes are refused.
        const child: OperationHold = { kind: rootHold(outer).kind, held: true, parent: outer };
        return operationHolds.run(child, () => (member as (...a: unknown[]) => Promise<unknown>).apply(owner, args)).finally(() => { child.held = false; });
      }
      if (outer !== undefined && liveHold(outer) && kind === "exclusive") {
        return Promise.reject(new IronTrellisError("INVALID_INPUT", false, `${name} cannot run inside another operation on the same handle; call it on its own`));
      }
      const hold: OperationHold = { kind, held: false, ...(name === "withDisposition" ? { reentrant: true } : {}) };
      const start = (): Promise<unknown> => {
        hold.held = true;
        return operationHolds.run(hold, () => (member as (...a: unknown[]) => Promise<unknown>).apply(owner, args)).finally(() => {
          if (hold.held) { hold.held = false; operationLock.release(kind); }
        });
      };
      // A free lock is taken synchronously: the method starts in the same turn, as it did before the lock existed.
      return operationLock.tryAcquire(kind) ? start() : operationLock.acquire(kind).then(start);
    }];
  }));
  const handle = Object.freeze(locked as unknown as LocalOwner);
  // f25 section 10: the hook's agent briefing reads this handle's hashes through the internal owner-state subpath.
  registerOwnerState(handle, current, store);
  return handle;
}

/** 4ge (Astra's G3 R2): a covered write after the disposition scope already recorded its record. */
const scopeAlreadyRecorded = (type: string): IronTrellisError =>
  new IronTrellisError("INVALID_INPUT", false, `this override's disposition is already recorded; a further ${type} in the same scope would not be covered by it, so it was not written`, { reason: "DISPOSITION_ALREADY_RECORDED" });

/** Known issue 22 (Astra 181152Z): the methods that change per-handle witness state for their own write. */
const EXCLUSIVE_METHODS: ReadonlySet<string> = readonlySet(["removeWitness", "withDisposition"]);
type OperationKind = "shared" | "exclusive";
type OperationHold = { kind: OperationKind; held: boolean; parent?: OperationHold; reentrant?: boolean };
/** The operation a (nested) hold belongs to. */
const rootHold = (hold: OperationHold): OperationHold => (hold.parent === undefined ? hold : rootHold(hold.parent));
/** A hold is live while it and every operation it was started in still hold the lock (4ge, Astra's G3 R2 addendum). */
const liveHold = (hold: OperationHold): boolean => hold.held && (hold.parent === undefined || liveHold(hold.parent));
/**
 * Per store: refuses a write whose operation has ended (a detached call started inside an operation that returned,
 * or one waiting while its operation stepped out of the lock). Set by the owner handle; checked by every append.
 */
const writeGuards = new WeakMap<HistoryStore, () => void>();
/**
 * A per-handle shared/exclusive lock over the handle's async operations (not the writer's file lock). An exclusive
 * request waits for the shared holders to step out and holds back new shared ones. An operation steps out only while it
 * waits on the co-signature path (pauseOperation) and comes back (resumeOperation); any other wait holds the lock.
 * Waiters are woken in a batch and re-check.
 */
class OperationLock {
  #shared = 0;
  #exclusive = false;
  #exclusiveWaiting = 0;
  #waiters: (() => void)[] = [];
  /** Takes the lock at once when it is free for `kind` (no waiter is passed over); false otherwise. */
  tryAcquire(kind: OperationKind): boolean {
    if (kind === "shared") {
      if (this.#exclusive || this.#exclusiveWaiting > 0) return false;
      this.#shared += 1;
      return true;
    }
    if (this.#exclusive || this.#shared > 0) return false;
    this.#exclusive = true;
    return true;
  }
  async acquire(kind: OperationKind): Promise<void> {
    if (kind === "shared") {
      while (this.#exclusive || this.#exclusiveWaiting > 0) await this.#wait();
      this.#shared += 1;
      return;
    }
    this.#exclusiveWaiting += 1;
    try { while (this.#exclusive || this.#shared > 0) await this.#wait(); } finally { this.#exclusiveWaiting -= 1; }
    this.#exclusive = true;
  }
  release(kind: OperationKind): void {
    if (kind === "shared") this.#shared -= 1; else this.#exclusive = false;
    const waiters = this.#waiters;
    this.#waiters = [];
    for (const wake of waiters) wake();
  }
  #wait(): Promise<void> { return new Promise((wake) => { this.#waiters.push(wake); }); }
}

// ---------------------------------------------------------------- creation and reopening

const genesisData = (config: Config, requestedPolicyHash: ContentHash, signer: Signer | undefined, nextSigner: Signer | undefined): Readonly<Record<string, unknown>> => {
  // SPEC §5.1.1: a format-2.1 genesis declares the renamed query-envelope literal and the matching E7–E9 edition.
  // Version sets 2.2 and 2.3 extend 2.1 (refusalAccountingVersion; then overrideDispositionVersion): the same renamed
  // literal and edition rules apply to them.
  const renamed = config.format === TRELLIS2_FORMAT && (config.versionSet === "2.1" || config.versionSet === "2.2" || config.versionSet === "2.3" || config.versionSet === "2.4");
  const adapterPolicyHash = renamed ? renamedAdapterPolicyHash(requestedPolicyHash) : requestedPolicyHash;
  const lineage = `lineage:${config.ids()}`, policySource = `policy:${config.ids()}`;
  const common = { domain: config.domain, adapterPolicyHash, canonicalLineageId: lineage, policyVersion: POLICY_VERSIONS[config.format],
    rootRecognitionPolicy: ROOT_RECOGNITION_POLICY, globalPolicySourceId: policySource, timeSource: "EVENT_TIMESTAMP", finality: "LOCAL_ONLY" };
  if (config.format === LEGACY_FORMAT) return { ...common, versions: LEGACY_VERSIONS };
  requireCondition(signer !== undefined, "KEY_UNAVAILABLE");
  const format2 = config.format === TRELLIS2_FORMAT;
  // SPEC §5.1 (format 2): `capacity` carries `maxStateRecords` beside `maxEvents`; `checkpointPolicy` and `projection` are written only when given (absent keys stay absent in the `genesis` record, SPEC §7.2).
  const capacity = config.maxEvents === undefined && (!format2 || config.maxStateRecords === undefined) ? {}
    : { capacity: { maxEvents: config.maxEvents ?? null, ...(format2 && config.maxStateRecords !== undefined ? { maxStateRecords: config.maxStateRecords } : {}) } };
  return {
    ...common, versions: { ...(config.format === TRELLIS2_FORMAT && config.versionSet === "2.4" ? FORMAT2_4_VERSIONS : config.format === TRELLIS2_FORMAT && config.versionSet === "2.3" ? FORMAT2_3_VERSIONS : config.format === TRELLIS2_FORMAT && config.versionSet === "2.2" ? FORMAT2_2_VERSIONS : renamed ? FORMAT2_1_VERSIONS : format2 ? FORMAT2_VERSIONS : TRELLIS_VERSIONS), signatureScheme: config.signatureScheme },
    ownerKeys: [{ keyId: signer.keyId, scheme: signer.scheme, credential: signer.credential }, ...(format2 ? config.coOwnerKeys ?? [] : [])],
    // Pre-rotation from the start: the genesis commits the owner keys to their next key (part of the history id).
    ...(nextSigner === undefined ? {} : { nextKeyDigests: [ownerKeyDigest(nextSigner)] }),
    ...capacity,
    ...(format2 && config.checkpointPolicy !== undefined ? { checkpointPolicy: { everyEvents: config.checkpointPolicy.everyEvents } } : {}),
    ...(format2 && config.projection !== undefined ? { projection: config.projection } : {}),
    ...(format2 && config.ownerPolicy !== undefined ? { ownerPolicy: config.ownerPolicy } : {}),
    // A-179.1: written only when given (absent stays absent; `null` is the explicit default).
    ...(format2 && config.sessionTimeHorizonMs !== undefined ? { sessionTimeHorizonMs: config.sessionTimeHorizonMs } : {}),
    // SPEC §5.1.1: every 2.1 genesis this writer makes says which release made it (informational; never read back).
    ...(renamed ? { writtenBy: { implementation: config.writtenBy.implementation, release: config.writtenBy.release } } : {}),
  };
};

/**
 * The format-1 owner key: the caller's signer, or a fresh key file. A key file
 * already there (planted, or left by an interrupted creation) is adopted only
 * with `reuseExistingKey`; otherwise KEY_EXISTS. `created` names a key file
 * made here, removed again if the history cannot be created.
 */
function creationSigner(config: Config): { signer: Signer | undefined; created: string | undefined } {
  if (config.format === LEGACY_FORMAT) return { signer: undefined, created: undefined };
  if (config.signer !== undefined) return { signer: config.signer, created: undefined };
  const path = ownerKeyPathFor(config.historyFile);
  if (existsSync(path) && !config.reuseExistingKey) {
    throw new IronTrellisError("KEY_EXISTS", false, `an owner key file already exists: ${path}; a leftover or planted key is never adopted silently (leave it in place and check which history uses it; for a separate new history use a fresh directory, or pass reuseExistingKey to use it)`, { keyPath: path });
  }
  if (existsSync(path) && config.ownerKeyReference !== undefined) {
    // Reused only when it names the same key: a reference is never silently replaced by another key.
    let there: Signer;
    try { checkAdoptedKeyParents(path); there = loadOwnerKeyFile(path); } catch (error) { translate(error, "READ_UNAVAILABLE"); }
    if (!sameKeyMaterial(there, { scheme: "ed25519", credential: config.ownerKeyReference.publicKey })) {
      throw new IronTrellisError("KEY_EXISTS", false, `the owner key file ${path} holds another key than ownerKeyReference; move it aside first`, { keyPath: path });
    }
    return { signer: there, created: undefined };
  }
  try {
    if (existsSync(path)) { checkAdoptedKeyParents(path); return { signer: loadOwnerKeyFile(path), created: undefined }; }
    if (config.ownerKeyReference !== undefined) return { signer: writeKeyReferenceFile(path, config.ownerKeyReference), created: path };
    return { signer: createOwnerKeyFile(path), created: path };
  } catch (error) { translate(error, "READ_UNAVAILABLE"); }
}

/**
 * The pre-committed next key of a new format-1 history (pre-rotation): the caller's `nextSigner`, or a fresh next-key
 * file at `<history>.owner-next-key.json`. A next-key file already there is adopted only with `reuseExistingKey`;
 * otherwise KEY_EXISTS. `created` names a file made here, removed again if the history cannot be created.
 */
function creationNextKey(config: Config, signer: Signer | undefined): { nextSigner: Signer | undefined; created: string | undefined } {
  if (config.format === LEGACY_FORMAT || !config.nextKey) return { nextSigner: undefined, created: undefined };
  if (config.nextSigner !== undefined) {
    // A public-key-only next key proposes the next free key id (the commitment covers the key, not its id).
    const nextSigner = config.nextSigner.custody?.holder === "public-key-only" && signer !== undefined
      ? publicKeySigner(config.nextSigner.credential, nextFreeOwnerKeyId(new Set([signer.keyId]))) : config.nextSigner;
    return { nextSigner, created: undefined };
  }
  const path = nextOwnerKeyPathFor(config.historyFile);
  if (config.nextKeyReference !== undefined) {
    if (existsSync(path)) throw new IronTrellisError("KEY_EXISTS", false, `a next-key file already exists: ${path}; move it aside, then create the history again`, { keyPath: path });
    try { return { nextSigner: writeKeyReferenceFile(path, config.nextKeyReference), created: path }; } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  }
  if (existsSync(path) && !config.reuseExistingKey) {
    throw new IronTrellisError("KEY_EXISTS", false, `a next-key file already exists: ${path}; a leftover or planted key is never adopted silently (leave it in place and check which history uses it; for a separate new history use a fresh directory, or pass reuseExistingKey to commit to it)`, { keyPath: path });
  }
  try {
    if (existsSync(path)) { checkAdoptedKeyParents(path); return { nextSigner: loadNextOwnerKeyFile(path), created: undefined }; }
    return { nextSigner: createNextOwnerKeyFile(path, nextFreeOwnerKeyId(new Set(signer === undefined ? [] : [signer.keyId]))), created: path };
  } catch (error) { translate(error, "READ_UNAVAILABLE"); }
}

async function createLocalOwnerWithPolicy(options: LocalOwnerOptions, adapterPolicyHash: ContentHash): Promise<LocalOwner> {
  const config = configuration(options);
  if (config.inspect === true) throw new IronTrellisError("INVALID_INPUT", false, "inspect is a setting of openLocalOwner: a creation writes a history, so it has no read-only form");
  requireCondition(!reservedHookId(config.owner) && !reservedHookId(config.controller));
  requireCondition(config.domain.protocol === (isTrellis(config.format) ? "irontrellis" : "continuity"));
  requireCondition(config.format === LEGACY_FORMAT || config.domain.version === (config.format === TRELLIS2_FORMAT ? "2" : "1"));
  requireCondition(!presentOrRefuse(config.historyFile), "HISTORY_EXISTS");
  if (config.format === TRELLIS2_FORMAT && SET_RANK[config.versionSet] < SET_RANK["2.3"] &&
      config.ownerPolicy?.recovery === "COMMITTED_NEXT_KEYS") throw recoverySetupRefusal();
  const timestamp = config.now();
  const { signer, created } = creationSigner(config);
  // Key files made here go again when no history was written with them (a history on disk must keep its keys).
  let createdNext: string | undefined;
  const discardKeys = (): void => {
    // MR-477: a history that cannot be examined may hold these keys: they are kept (only ENOENT means none was written).
    try { if (presentOrRefuse(config.historyFile)) return; } catch { return; }
    for (const path of [created, createdNext]) if (path !== undefined) { try { unlinkSync(path); } catch { /* best effort */ } }
  };
  try {
    const next = creationNextKey(config, signer);
    createdNext = next.created;
    return await createWithSigner(config, adapterPolicyHash, timestamp, signer, created !== undefined, next.nextSigner, genesisDispositionsOf(options, config));
  } catch (error) {
    discardKeys();
    throw error;
  }
}

/**
 * Registers the genesis with every witness of a creation policy before the
 * history file exists: returns each witness with its signed REGISTERED receipt
 * (none when it could not be reached: the queue registers it later). A witness
 * that refuses the registration, serves another key or gives an invalid answer
 * fails the creation with WITNESS_REJECTED; nothing is written then.
 */
async function registerAtCreation(witnesses: readonly RemoteWitnessConfig[], genesis: CanonicalEvent, fetch: WitnessPolicy["fetch"]): Promise<readonly BindingWitness[]> {
  return Promise.all(witnesses.map(async (witness): Promise<BindingWitness> => {
    const stored = storedPolicyOf(normalizeWitnessPolicy({ witnesses: [witness] })).witnesses[0]!;
    const shown: BindingWitness = Object.freeze({
      url: stored.url, verifierKey: stored.verifierKey, ...(stored.name === undefined ? {} : { name: stored.name }), ...(stored.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
    });
    const client = remoteWitness(witness, fetch === undefined ? {} : { fetch });
    try {
      await client.info();
      const registered = await client.register(genesis);
      return Object.freeze({ ...shown, registration: registered.receipt });
    } catch (error) {
      if (error instanceof EngineError && error.code === "WITNESS_UNAVAILABLE") return shown;
      const code = error instanceof EngineError ? error.code : "WITNESS_UNAVAILABLE";
      throw new IronTrellisError("WITNESS_REJECTED", false,
        `witness ${witness.url} cannot witness the new history: ${error instanceof Error ? error.message : String(error)}; the history was not created (fix the witness policy: its URL, verifier key or registration token)`,
        { ...((error instanceof EngineError ? error.detail : undefined) as object | undefined), url: witness.url, cause: code });
    }
  }));
}

/** The checked `genesisDispositions` option: only at version set 2.3, only paths whose table entry covers the genesis. */
function genesisDispositionsOf(options: LocalOwnerOptions, config: Config): readonly SameAppendDisposition[] {
  const list = options.genesisDispositions ?? [];
  if (list.length === 0) return [];
  if (config.format !== TRELLIS2_FORMAT || SET_RANK[config.versionSet as Format2VersionSet] < SET_RANK["2.3"]) {
    throw new IronTrellisError("INVALID_INPUT", false, "genesisDispositions: an override's disposition is recorded only in a history created at version set 2.3", { reason: "VERSION_SET" });
  }
  for (const d of list) {
    const types = Object.hasOwn(OVERRIDE_HISTORY_PATHS, d.path) ? OVERRIDE_HISTORY_PATHS[d.path]! : [];
    if (!types.includes("DEPLOYMENT_INITIALIZED")) throw new IronTrellisError("INVALID_INPUT", false, `genesisDispositions: ${d.path} does not write the genesis`, { reason: "NOT_A_GENESIS_PATH" });
  }
  return list;
}
async function createWithSigner(config: Config, adapterPolicyHash: ContentHash, timestamp: number, signer: Signer | undefined, keyCreatedHere: boolean, nextSigner: Signer | undefined, genesisDispositions: readonly SameAppendDisposition[] = []): Promise<LocalOwner> {
  if (nextSigner !== undefined && signer !== undefined && sameKeyMaterial(nextSigner, signer)) throw new IronTrellisError("INVALID_INPUT", false, "the next key must differ from the owner key");
  if ((config.coOwnerKeys !== undefined || config.ownerPolicy !== undefined) && config.format !== TRELLIS2_FORMAT) {
    throw new IronTrellisError("INVALID_INPUT", false, "coOwnerKeys and ownerPolicy need a format-2 history (A-91)");
  }
  const genesis = newEvent(config, "DEPLOYMENT_INITIALIZED", timestamp, genesisData(config, adapterPolicyHash, signer, nextSigner));
  const principal = newEvent(config, "PRINCIPAL_CREATED", timestamp, { principalId: config.owner });
  // Refuse an invalid setup before creating a file (an invalid ownerPolicy or coOwnerKeys: INVALID_INPUT with the engine's reason).
  const checkedGenesis = validateGenesis(genesis.data, config.format, genesis.timestamp);
  if (!checkedGenesis.ok && (config.coOwnerKeys !== undefined || config.ownerPolicy !== undefined)) throw new IronTrellisError("INVALID_INPUT", false, checkedGenesis.reason);
  // MR-346: the creation's first events do not validate, so the new history would not replay (HISTORY_REJECTED; the
  // principal's rejection code when it is the one refused; the genesis check gives no code).
  const checkedPrincipal = checkedGenesis.ok ? validateEvent(principal, config.format, 1) : undefined;
  requireCondition(checkedGenesis.ok && checkedPrincipal?.ok === true, "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(checkedPrincipal === undefined || checkedPrincipal.ok ? {} : { code: checkedPrincipal.code }) });
  // A-92: the creation's own control events are signed by the handle's key alone.
  if (config.ownerPolicy !== undefined && signer !== undefined) {
    const keys = genesis.data.ownerKeys as readonly OwnerKey[];
    for (const type of ["PRINCIPAL_CREATED", "WITNESSES_BOUND"] as const) {
      const required = effectiveThreshold(config.ownerPolicy, type);
      if (required > 1 || ownerKeyClass(config.ownerPolicy, keys, signer) === "AGENT") {
        throw new IronTrellisError("INVALID_INPUT", false, `ownerPolicy: the creation writes ${type} signed by ${signer.keyId} alone, but the policy needs ${required} owner signature(s)${required > 1 ? "" : " and that key is AGENT"}; create with a policy under which this key signs it alone (threshold 1${required > 1 ? "" : ", the key not AGENT"}) and raise it afterwards with rotateOwnerPolicy`, { reason: "POLICY_UNSATISFIABLE_AT_CREATION", type, required });
      }
    }
  }
  const initial = [genesis, principal];
  // Remote witnesses given at creation (and the out-of-band minimum): registered before the file exists, and bound in the
  // event right after the principal, written together with the genesis and the principal. No copy of the history (and no
  // pinned head) ever exists without the binding, so a copy cut back "to before the witness" does not exist.
  const creationPolicy = !isTrellis(config.format) || config.witness === false ? undefined : (() => {
    const minimum = (() => { try { return minimumWitnessPolicy(); } catch (error) { translate(error, "READ_UNAVAILABLE"); } })();
    const given = config.witness === undefined ? [] : normalizeWitnessPolicy(config.witness).witnesses;
    const all = [...given];
    for (const m of minimum?.witnesses ?? []) if (!all.some((w) => w.verifierKey === m.verifierKey)) all.push(m);
    return all.length === 0 ? undefined : all;
  })();
  if (isTrellis(config.format)) {
    const trial = createReplayState(config.format);
    const appliedGenesis = applyEvent(trial, genesis);
    requireCondition(appliedGenesis.ok, "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(appliedGenesis.ok ? {} : { code: appliedGenesis.code }) });
    requireCondition(signer !== undefined, "KEY_UNAVAILABLE");
    try { initial[1] = await signControlEvent(signer, principal, config.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
    if (creationPolicy !== undefined) {
      const witnesses = await registerAtCreation(creationPolicy, genesis, config.witness === undefined || config.witness === false ? undefined : config.witness.fetch);
      const appliedPrincipal = applyEvent(trial, initial[1]!);
      requireCondition(appliedPrincipal.ok, "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(appliedPrincipal.ok ? {} : { code: appliedPrincipal.code }) });
      // The caller's policy minimum is signed with the binding (docs/reference/witness-policy.md §5.3): no side file can lower it later.
      const given = config.witness === undefined || config.witness === false ? undefined : normalizeWitnessPolicy(config.witness);
      const bound = witnessBindingEvent({ action: "BIND", witnesses, policy: bindingPolicyOf(given, witnesses.length) });
      const binding = newEvent(config, bound.type, timestamp, bound.data);
      try { assertCapacityTransition(trial, [binding]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
      let signed: CanonicalEvent;
      try { signed = await signControlEvent(signer, binding, config.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
      const appliedBinding = applyEvent(trial, signed);
      requireCondition(appliedBinding.ok, "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(appliedBinding.ok ? {} : { code: appliedBinding.code }) });
      initial.push(signed);
    }
    // Version set 2.3: the creation's override dispositions, in the same (first) append, after what they cover.
    if (genesisDispositions.length > 0) {
      if (creationPolicy === undefined) {
        const appliedPrincipal = applyEvent(trial, initial[1]!);
        requireCondition(appliedPrincipal.ok, "INVALID_HISTORY", { reason: "HISTORY_REJECTED", ...(appliedPrincipal.ok ? {} : { code: appliedPrincipal.code }) });
      }
      const binding = initial.find((e) => e.type === "WITNESSES_BOUND");
      for (const d of genesisDispositions) {
        const types = OVERRIDE_HISTORY_PATHS[d.path]!;
        const covered = [genesis.id, ...(types.includes("WITNESSES_BOUND") && binding !== undefined ? [binding.id] : [])];
        const record = newEvent(config, "OVERRIDE_DISPOSITION_RECORDED", timestamp, sameAppendRecordData(d, covered));
        try { assertCapacityTransition(trial, [record]); } catch (error) { translate(error, "TRANSITION_REJECTED"); }
        let signed: CanonicalEvent;
        try { signed = await signControlEvent(signer, record, config.domain, trial.head, trial.hashAlgorithm); } catch (error) { throw signerFailure(error); }
        const applied = applyEvent(trial, signed);
        if (!applied.ok) throw new IronTrellisError("TRANSITION_REJECTED", false, `the creation's disposition for ${d.path} was refused: ${applied.reason}`);
        initial.push(signed);
      }
    }
  }
  let store: HistoryStore;
  try {
    store = createHistoryStore(config.historyFile, initial, {
      reuseExistingKey: keyCreatedHere || config.reuseExistingKey, ...(signer === undefined ? {} : { signer }), ...(config.witness === undefined ? {} : { witness: config.witness }),
      // A caller that names format 1 or legacy asks for the earlier writer of that format (see `LocalOwnerOptions.format`).
      ...format1StoreOptions(config), trust: config.trust,
    });
  } catch (error) {
    translate(error, "WRITE_UNCONFIRMED");
  }
  // The creation's own receipt, from what was appended (Astra 20261213T020553Z Q3): every finding after this point is reported
  // against it, never against a later read (which can fail) or a placeholder.
  const receipt = Object.freeze({ eventId: initial.at(-1)!.id, position: (initial.length - 1) as U53 });
  // Independent findings of the steps after the creation, reported together against the receipt.
  const findings: PostAppendFinding[] = [];
  // An asynchronous (KMS) signer attests the first pin after the fact: wait for it, so the new history is never left
  // with events after genesis and a pin no reader accepts (PIN_UNATTESTED).
  if (isTrellis(config.format) && signer?.signHashSync === undefined) {
    try { await store.flush(); } catch (error) {
      // flush() also submits to remote witnesses (after the attestation was written). A pending delivery (benignWitnessDelivery)
      // does not fail the creation: the head stays queued. A witness finding (a refusal, an invalid answer, rollback or split
      // view) is COMMITTED_WITH_FINDING: the history exists (CHECKPOINT-OUTCOME-01; this used to ignore refusals too).
      if (benignWitnessDelivery(error)) { /* queued */ }
      else if ((error instanceof EngineError || error instanceof IronTrellisError) && WITNESS_FINDING_CODES.has(error.code)) {
        findings.push({ step: "the witness delivery after creating the history", error });
      }
      // The history exists (the append committed): an attestation failure is a finding of the creation, against its receipt,
      // never a refusal that would look safe to retry (Astra 20261213T030808Z item 1).
      else findings.push({ step: "attesting the new history's pinned head (the history exists: do not create it again; attest it with irontrellis repin)",
        error: error instanceof IronTrellisError || error instanceof EngineError ? error : new IronTrellisError("SIGNER_FAILED", false, "the owner signer failed to attest the new history's pinned head; the history was created, attest it with repin"), phase: "pin-attestation" });
    }
  }
  const owner = attach(store, config);
  // Sync mode: the head (binding included) is submitted before the creation returns; an unreachable witness leaves it queued.
  // The next-key commitment is part of the genesis, so every witness that registers the history knows it.
  if (creationPolicy !== undefined) {
    // CHECKPOINT-OUTCOME-01: the history exists from here. An unreachable witness leaves the head queued (witness status shows
    // it); a finding (rollback or split-view evidence, a witness refusing the head) is raised as COMMITTED_WITH_FINDING.
    if (findings.length === 0) {
      try { const synced = witnessAfterWrite(store); if (synced !== undefined) await synced; } catch (error) {
        if (!benignWitnessDelivery(error)) findings.push({ step: "the witness delivery after creating the history", error });
      }
    }
  }
  // Q3 (Astra 20261213T000307Z): the witness policy of the new history could not be written into the side file. The history
  // exists (its event and position are kept): a finding of the committed creation, never an invitation to create it again.
  const policyFailure = await witnessSessionOf(store)?.settleCreationPolicy();
  if (policyFailure !== undefined) {
    // What was published is in the finding (detail.sideFile); the advice depends on it, never on a guess about the queue.
    findings.push({ step: "writing the witness policy into the side file <history>.witness.json (the history exists: do not create it again; check irontrellis witness status --no-remote --json, and irontrellis witness recover-lock if the side file's update did not end cleanly)", error: policyFailure });
  }
  if (findings.length > 0) {
    // No handle is returned, so none of its work may go on: the session's scheduled submissions end with it.
    // ... and a round already in flight ends before the finding is returned (no request after it).
    const session = witnessSessionOf(store);
    try { owner.close(); } catch { /* the findings stand */ }
    try { await session?.quiesce(); } catch { /* the findings stand */ }
    // The follow-on is said as it is (Astra 20261213T020553Z Q3): delivery stopped with the unreturned handle; the witnesses may
    // already have been contacted (registration, a first submission), so nothing here claims zero contact or a queue state.
    throw committedWithFinding(receipt, findings, undefined, { delivery: Object.freeze({ stopped: true, followOnSubmit: "not run", note: "the creation's witness delivery stopped with it; the witnesses may already have been contacted. Check irontrellis witness status, then irontrellis witness sync" }) });
  }
  return owner;
}

/** Create a new, operator-owned local policy history (format 2 by default). No runtime keys or effects. */
export function createLocalOwner(options: LocalOwnerOptions): Promise<LocalOwner> {
  return createLocalOwnerWithPolicy(options, ADAPTER_POLICY_HASH);
}
/** Explicit E5 attempt-record history; existing histories are not migrated. */
export function createLocalAttemptOwner(options: LocalOwnerOptions): Promise<LocalOwner> {
  return createLocalOwnerWithPolicy(options, ADAPTER_POLICY_E5_HASH);
}
/** Explicit E6 opt-in for a new history; does not migrate or reinterpret E5 histories. */
export function createLocalReviewOwner(options: LocalOwnerOptions): Promise<LocalOwner> {
  return createLocalOwnerWithPolicy(options, ADAPTER_POLICY_E6_HASH);
}
/** Reopen only the explicitly selected local profile (format autodetected). Does not prove global freshness. */
/**
 * The methods an `inspect` handle keeps: they only read the history and the files beside it (no witness request, no file
 * written). Every other method refuses at once, before it reads, signs, settles or sends anything.
 */
const READ_ONLY_METHODS: ReadonlySet<string> = new Set([
  "previewOwnerRecovery", "ownerKeyStatus", "observe", "authorize", "why", "responsible", "survives", "handover", "runtimeSession", "capacity", "headroom", "exportView",
  "counterpartyState", "stateRoot", "inspectDutyPolicy", "verify", "witnessStatus", "exportHistory", "close",
]);
const readOnlyHandle = (owner: LocalOwner): LocalOwner => Object.freeze(Object.fromEntries(Object.entries(owner as unknown as Record<string, unknown>).map(([name, value]) => [
  name, typeof value !== "function" || READ_ONLY_METHODS.has(name) ? value
    : (): Promise<never> => Promise.reject(new IronTrellisError("INVALID_INPUT", false, `${name}: this handle was opened read only (inspect); nothing was read from a witness, signed or written`, { reason: "INSPECT_ONLY", method: name })),
]))) as unknown as LocalOwner;

export function openLocalOwner(options: LocalOwnerOptions): LocalOwner {
  const requested = configuration(options);
  // Load the signer from the same canonical history that the store will open.  The store may need the signer while
  // opening (for example to accept a rollback), so resolving only after open would be too late.
  let historyFile = requested.historyFile;
  try { historyFile = realpathSync(historyFile); } catch { /* openStore reports an unavailable history as before. */ }
  const config: Config = Object.freeze({ ...requested, historyFile });
  const keyPath = ownerKeyPathFor(config.historyFile);
  let signer = config.signer;
  // A missing or unreadable key file leaves the handle read-only for control events (KEY_UNAVAILABLE on write), never fails the open.
  if (signer === undefined && existsSync(keyPath)) { try { signer = loadOwnerKeyFile(keyPath); } catch { signer = undefined; } }
  const withKey: Config = Object.freeze({ ...config, signer, ...(signer === undefined || config.signer !== undefined ? {} : { signerSource: "key-file" as const }) });
  const store = openStore(withKey);
  // Refuse if the path changed during opening; never use a signer for one path with another history's sidecars.
  if (store.path !== historyFile) {
    store.close();
    throw new IronTrellisError("HISTORY_IDENTITY_MISMATCH", false, "the history path changed while it was being opened");
  }
  const canonical: Config = Object.freeze({ ...withKey, historyFile: store.path });
  // A read-only handle settles nothing (Astra, the dry-run open path): the next writing open completes a crashed rotation.
  if (config.inspect === true) return readOnlyHandle(attach(store, canonical));
  // A rotation that crashed between recording its event and swapping the key files is completed here (see rotateOwnerKey).
  const settled = config.signer === undefined ? settleOwnerKeyFilesLocked(store, config.historyFile) : settleNextKeyFilesLocked(store, config.historyFile);
  if (settled?.signer !== undefined) {
    store.setSigner(settled.signer);
    return attach(store, Object.freeze({ ...canonical, signer: settled.signer, signerSource: "key-file" as const }));
  }
  return attach(store, canonical);
}

/** Only the settings the ordinary Hooks host needs; no format/writer/rollback override. */
export type HistoryBoundLocalOwnerOptions = Readonly<{
  historyFile: string;
  owner: string;
  controller: string;
  now: () => number;
  domain?: AuthorizationDomain;
  historyId?: ContentHash;
  purpose: "enforce" | "admin";
  enforceFromReadOnlyHistory: boolean;
  onWarning: (warning: string) => void;
  /** STEP-1-DESIGN-05-r4 L17 (MR-529): handed to the store (StoreOptions.promptBusyOnLiveIncompleteTail); only true turns it on. */
  promptBusyOnLiveIncompleteTail?: boolean;
}>;
/**
 * Trusted-host adapter: obtain an omitted domain from ONE validated ordinary
 * store, then attach that same store. A line-0 hint never decides this open.
 * The returned handle has the usual synchronous LocalOwner contract, including
 * its intentional requireOnOpen deferral until the host checks witnesses.
 */
export function openHistoryBoundLocalOwner(input: HistoryBoundLocalOwnerOptions): LocalOwner {
  const options = captureSharedOptions(input);
  requireCondition(options !== null && typeof options === "object" && !Array.isArray(options));
  const keys = ["historyFile", "owner", "controller", "now", "domain", "historyId", "purpose", "enforceFromReadOnlyHistory", "onWarning", "promptBusyOnLiveIncompleteTail"];
  requireCondition(Object.keys(options).every(key => keys.includes(key)) &&
    (options.purpose === "enforce" || options.purpose === "admin") && typeof options.enforceFromReadOnlyHistory === "boolean" && typeof options.onWarning === "function" &&
    (options.promptBusyOnLiveIncompleteTail === undefined || typeof options.promptBusyOnLiveIncompleteTail === "boolean"));
  const requested = configurationSeed({
    historyFile: options.historyFile, owner: options.owner, controller: options.controller, now: options.now,
    ...(options.domain === undefined ? {} : { domain: options.domain }),
    ...(options.historyId === undefined ? {} : { historyId: options.historyId }),
    enforceFromReadOnlyHistory: options.enforceFromReadOnlyHistory,
  }, true);
  let historyFile = requested.historyFile;
  try { historyFile = realpathSync(historyFile); } catch { /* the store supplies the authoritative read error */ }
  let signer = requested.signer;
  const keyPath = ownerKeyPathFor(historyFile);
  if (signer === undefined && existsSync(keyPath)) { try { signer = loadOwnerKeyFile(keyPath); } catch { signer = undefined; } }
  const opened: { metadata?: Readonly<{ format: HistoryFormat; domain: AuthorizationDomain }> } = {};
  let store: HistoryStore | undefined;
  try {
    // Direct open avoids generic openStore's format-before-cached-error check.
    // Keep the ordinary CHECKPOINT_RESUME default; no second store/replay.
    store = openHistoryStore(historyFile, {
      trust: requested.trust, readOnlyFormats: true,
      // STEP-1-DESIGN-05-r4 L17: local to this open (every read of this store); only a deliberate true.
      ...(options.promptBusyOnLiveIncompleteTail === true ? { promptBusyOnLiveIncompleteTail: true } : {}),
      ...(requested.historyId === undefined ? {} : { historyId: requested.historyId }),
      ...(signer === undefined ? {} : { signer }),
      expectIdentity(state: ReplayState | undefined) {
        if (state !== undefined && opened.metadata === undefined) opened.metadata = Object.freeze({
          format: state.format, domain: captureDomain(state.genesis.domain),
        });
        return undefined;
      },
    });
    // No accepted metadata: surface the ordinary cached fault/HISTORY_EMPTY.
    if (opened.metadata === undefined) store.state();
    const metadata = opened.metadata;
    requireCondition(metadata !== undefined, "INVALID_HISTORY", { reason: "STORE_INVARIANT" });
    if (store.path !== historyFile) throw new IronTrellisError("HISTORY_IDENTITY_MISMATCH", false, "the history path changed while it was being opened");
    const config: Config = Object.freeze({ ...requested, historyFile: store.path,
      domain: requested.domain ?? metadata.domain, signer,
      ...(signer === undefined ? {} : { signerSource: "key-file" as const }),
    });
    // Match attach's canonical current/profile check before a format policy can
    // hide its refusal, retaining the same deliberate witness-read deferral.
    // Final attachment validates afresh after policy and key-file settlement.
    try { currentState(store, config); } catch (error) { if (!awaitingWitnessCheck(error)) throw error; }
    // Local integrity judgments completed before policy. As before, an older
    // enforcement refusal/warning precedes key-file settlement. Admin skips it.
    if (options.purpose === "enforce") {
      const warning = enforcementWarning(store.path, metadata.format, options.enforceFromReadOnlyHistory);
      if (warning !== undefined) options.onWarning(warning);
    }
    const settled = settleOwnerKeyFilesLocked(store, store.path);
    if (settled?.signer !== undefined) {
      store.setSigner(settled.signer);
      return attach(store, Object.freeze({ ...config, signer: settled.signer, signerSource: "key-file" as const }));
    }
    return attach(store, config);
  } catch (error) {
    // No new history append is admitted here. Keep LocalOwner's synchronous
    // close contract; do not claim cache/witness side work is absent or drained.
    try { store?.close(); } catch { /* preserve the original open/policy failure */ }
    throw error;
  }
}

/** Fresh local namespace (format 2 by default, like `createLocalOwner`). Owner-signed formats carry no chain fields; legacy domains keep the chain/address placeholders. */
export function createLocalDomain(options: Readonly<{ format?: HistoryFormat; ids?: () => string }> = {}): AuthorizationDomain {
  const r = record({ ...(options.format === undefined ? {} : { format: options.format }) }, [], ["format"]);
  requireCondition(r.format === undefined || r.format === LEGACY_FORMAT || r.format === TRELLIS_FORMAT || r.format === TRELLIS2_FORMAT);
  const id = (options.ids ?? randomUUID)();
  if (r.format === LEGACY_FORMAT) {
    return Object.freeze({ protocol: "continuity", version: "0.2", deploymentId: `local:${id}`, chainId: "31337", verifyingContract: "0x0000000000000000000000000000000000000000" });
  }
  return Object.freeze({ protocol: "irontrellis", version: r.format === TRELLIS_FORMAT ? "1" : "2", deploymentId: `local:${id}` });
}

export type { PinnedHead, Signer };

/** `expectHistoryId` / `expectOwnerKeys` (KNOWN-ISSUES 69): the identity the history's owner published; see `OwnerVerification.identity`. */
export type VerifyHistoryOptions = IdentityExpectations & Readonly<{
  /** Re-pin a history whose pin is behind, malformed or missing (a write: the pin records `rollbackAcceptedAt` and the previous pin). */
  acceptRollback?: boolean;
  /** A missing or unattested pin on a format-1 or format-2 history is a note instead of a failure. */
  allowUnpinned?: boolean;
  /** Anchor logs to consult besides `<history>.anchors` (each must implement `entries()`), e.g. `localAnchorLog(customLog)`. */
  anchorLogs?: readonly AnchorTarget[];
  /** Attests the re-pin of `acceptRollback` (formats 1 and 2). */
  signer?: Signer;
}>;

/**
 * Integrity check of any history file (chain, pinned head and its attestation,
 * anchors, witnesses, control signatures); needs no owner key or profile. Pin
 * and witness problems are reported (`ok: false`, `failures`), not thrown; a
 * file that is not a valid history throws INVALID_HISTORY. Read-only unless
 * `acceptRollback` is given.
 */
export function verifyHistory(historyFile: string, options: VerifyHistoryOptions = {}): OwnerVerification {
  const expected = expectationsOf(options);
  const mismatched = identityMismatchReadOnly(historyFile, options, expected);
  if (mismatched !== undefined) return mismatched;
  const opened = openForVerifyChecked(historyFile, options, expected);
  if (!("store" in opened)) return opened.report;
  try { return reportOf(opened.store, options, expected); } finally { closeQuietly(opened.store); }
}

/**
 * `verifyHistory` for an asynchronous signer (ssh-agent, command, KMS): with `acceptRollback`, the re-pin is attested
 * after the synchronous open, so the report is taken once that attestation was written (or failed: the report then
 * shows the pin without it). Same result as `verifyHistory` otherwise.
 */
export async function verifyHistoryAsync(historyFile: string, options: VerifyHistoryOptions = {}): Promise<OwnerVerification> {
  const expected = expectationsOf(options);
  const mismatched = identityMismatchReadOnly(historyFile, options, expected);
  if (mismatched !== undefined) return mismatched;
  const opened = openForVerifyChecked(historyFile, options, expected);
  if (!("store" in opened)) return opened.report;
  try {
    await opened.store.attestationsSettled();
    return reportOf(opened.store, options, expected);
  } finally { closeQuietly(opened.store); }
}
/**
 * KNOWN-ISSUES 98: the open that may re-pin (`acceptRollback`) judges the expected identity itself, on the exact state it
 * adopted, and again under the writer lock in the one locked re-pin path (the same as repin({ acceptRollback: true })),
 * before anything is written or removed; an empty file is a mismatch. A file replaced after the read-only identity check
 * above is refused there, with nothing written. The mismatch is then reported as the read-only check reports it (the
 * file as it is now) when that file can be read.
 */
function openForVerifyChecked(historyFile: string, options: VerifyHistoryOptions, expected: ExpectedIdentity | undefined): { store: HistoryStore } | { report: OwnerVerification } {
  ownSeam(VERIFY_IDENTITY, "afterIdentityCheck")?.();
  try {
    return { store: openForVerify(historyFile, options, expected) };
  } catch (error) {
    if (!(error instanceof IronTrellisError && error.code === "HISTORY_IDENTITY_MISMATCH" && expected !== undefined)) throw error;
    // The file as it is now, reported read-only; a file that can't be reported (empty, unreadable) keeps the refusal.
    let report: OwnerVerification | undefined;
    try { report = identityMismatchReadOnly(historyFile, options, expected); } catch { throw error; }
    if (report !== undefined) return { report };
    throw error; // replaced and then put back: refused, never reported as the expected history
  }
}
/**
 * Test-only hooks (not exported from the package root): `afterIdentityCheck` runs between the verify functions' first
 * identity check and the open that re-pins (`acceptRollback`) or the read the witnesses are asked about (KNOWN-ISSUES 98).
 */
/**
 * Test-only hook (not exported from the package root): `beforeCheckpoint` runs right before the checkpoint that follows an
 * owner key change (ROTATED-RESUME-01); a throw there leaves the key change recorded without its checkpoint, as a crash
 * between the two would.
 */

const closeQuietly = (store: HistoryStore | undefined): void => { try { store?.close(); } catch { /* closed */ } };
/** The identity expectations of verify options (INVALID_INPUT when malformed), read before anything is opened. */
const expectationsOf = (options: VerifyHistoryOptions): ExpectedIdentity | undefined => {
  requireCondition(options !== null && typeof options === "object");
  return expectedIdentityOf({ ...(options.expectHistoryId === undefined ? {} : { expectHistoryId: options.expectHistoryId }), ...(options.expectOwnerKeys === undefined ? {} : { expectOwnerKeys: options.expectOwnerKeys }) });
};
/**
 * With `acceptRollback` and an expected identity, the identity is compared on a read-only open first (KNOWN-ISSUES 69;
 * Astra's review of the port, 093224Z): a file that is not the published history is reported (`ok: false`, the mismatch
 * first) from that read-only open, and nothing is re-pinned or written, side files included. `undefined` when there is
 * nothing to compare, the call is read-only anyway, or the identity matches (the caller then opens as asked).
 */
function identityMismatchReadOnly(historyFile: string, options: VerifyHistoryOptions, expected: ExpectedIdentity | undefined): OwnerVerification | undefined {
  if (expected === undefined || options.acceptRollback !== true) return undefined;
  const readOnly: VerifyHistoryOptions = { ...options, acceptRollback: false };
  const opened = openForVerify(historyFile, readOnly);
  try {
    if (identityMismatches(expected, historyIdentityOf(opened.state())).length === 0) return undefined;
    return reportOf(opened, readOnly, expected);
  } finally { closeQuietly(opened); }
}
function openForVerify(historyFile: string, options: VerifyHistoryOptions, expected?: ExpectedIdentity): HistoryStore {
  requireCondition(typeof historyFile === "string" && historyFile.length > 0 && !historyFile.includes("\0"));
  requireCondition(options !== null && typeof options === "object" && (options.signer === undefined || isSigner(options.signer)));
  // Every witness must be able to list the heads it holds (a local log can; an http or rekor witness cannot).
  requireCondition(options.anchorLogs === undefined || (Array.isArray(options.anchorLogs) && options.anchorLogs.every((w) => w !== null && typeof w === "object" && typeof w.entries === "function")));
  const acceptRollback = options.acceptRollback === true, allowUnpinned = options.allowUnpinned === true;
  try {
    // acceptRollback re-pins on open; allowUnpinned there only keeps an unreadable anchor log from failing the open (verify() reports it).
    // KNOWN-ISSUES 98: with acceptRollback, the expected identity is judged inside the open, before its re-pin.
    const expectIdentity = acceptRollback && expected !== undefined
      ? (state: ReplayState | undefined): EngineError | undefined => {
        // An empty file is not the expected history: accepting it as it is would delete the pin.
        if (state === undefined) return new EngineError("HISTORY_IDENTITY_MISMATCH", `history ${historyFile} is not the expected history (it is empty now; it changed after its identity was checked); nothing was re-pinned or removed`);
        const mismatches = identityMismatches(expected, historyIdentityOf(state));
        return mismatches.length === 0 ? undefined
          : new EngineError("HISTORY_IDENTITY_MISMATCH", `history ${historyFile} is not the expected history (it changed after its identity was checked); nothing was re-pinned: ${mismatches.map((m) => m.code).join(", ")}`);
      }
      : undefined;
    return openHistoryStore(historyFile, acceptRollback
      ? { acceptRollback, allowUnpinned: true, ...(options.signer === undefined ? {} : { signer: options.signer }), ...(expectIdentity === undefined ? {} : { expectIdentity }) }
      : { inspect: true, allowUnpinned });
  } catch (error) { translate(error, "READ_UNAVAILABLE"); }
}
function reportOf(store: HistoryStore, options: VerifyHistoryOptions, expected: ExpectedIdentity | undefined): OwnerVerification {
  let report: VerificationReport;
  try {
    report = store.verify({ allowUnpinned: options.allowUnpinned === true, ...(options.anchorLogs === undefined ? {} : { anchorLogs: options.anchorLogs }) });
  } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  return withRollback(report, store.state(), expected);
}

export type VerifyHistoryWithWitnessesOptions = Omit<VerifyHistoryOptions, "acceptRollback" | "signer"> & Readonly<{
  /** Remote witnesses to consult: default the history's (side file policy plus bindings); `false` skips them. */
  witness?: WitnessPolicy | false;
  /** A witness that cannot be reached is a note instead of a failure. */
  allowUnreachableWitness?: boolean;
}>;

/**
 * `verifyHistory` plus the remote witnesses (docs/WITNESS.md §5, §6.1): each
 * configured or bound witness is asked for its latest head of this history;
 * the receipt, the checkpoint signature and the checkpoint's consistency with
 * the one remembered in `<history>.witness.json` are verified, and the head
 * must be a prefix of the file. Failures: REMOTE_WITNESS_ROLLBACK,
 * REMOTE_WITNESS_SPLIT_VIEW, REMOTE_WITNESS_INVALID,
 * REMOTE_WITNESS_UNREACHABLE (unless `allowUnreachableWitness`); notes:
 * UNWITNESSED_TAIL n, REMOTE_WITNESS_UNREGISTERED,
 * REMOTE_WITNESS_EQUIVOCATION_RECORDED n (the owner key signed a head that
 * conflicts with one a witness holds; see `EQUIVOCATION_WARNING`). Read-only: nothing is
 * written, the side file included.
 */
export async function verifyHistoryWithWitnesses(historyFile: string, options: VerifyHistoryWithWitnessesOptions = {}): Promise<OwnerVerification> {
  requireCondition(typeof historyFile === "string" && historyFile.length > 0 && !historyFile.includes("\0"));
  requireCondition(options !== null && typeof options === "object");
  requireCondition(options.anchorLogs === undefined || (Array.isArray(options.anchorLogs) && options.anchorLogs.every((w) => w !== null && typeof w === "object" && typeof w.entries === "function")));
  const allowUnpinned = options.allowUnpinned === true, expected = expectationsOf(options);
  let report: VerificationReport, state: ReplayState;
  try {
    const store = openHistoryStore(historyFile, { inspect: true, allowUnpinned, ...(options.witness === undefined ? {} : { witness: options.witness }) });
    try {
      // KNOWN-ISSUES 69 (Astra's trace 094033Z): a file that is not the published history is reported from this read-only
      // open with the local checks only, and no witness is asked, as the CLI does.
      if (expected !== undefined && identityMismatches(expected, historyIdentityOf(store.state())).length > 0) {
        report = store.verify({ allowUnpinned, ...(options.anchorLogs === undefined ? {} : { anchorLogs: options.anchorLogs }) });
        state = store.state();
        return withRollback(report, state, expected);
      }
      // KNOWN-ISSUES 98: the file the witnesses would be asked about is judged again, on the exact state read for them;
      // a file replaced after the check above is reported from that state, and no witness is asked.
      ownSeam(VERIFY_IDENTITY, "afterIdentityCheck")?.();
      let replaced: ReplayState | undefined;
      const identity = expected === undefined ? undefined : (read: ReplayState): boolean => {
        if (identityMismatches(expected, historyIdentityOf(read)).length === 0) return true;
        replaced = read;
        return false;
      };
      report = await store.verifyWithWitnesses({
        allowUnpinned, ...(options.anchorLogs === undefined ? {} : { anchorLogs: options.anchorLogs }), ...(options.allowUnreachableWitness === true ? { allowUnreachableWitness: true } : {}),
        ...(options.witness === false ? { remote: false } : {}), ...(identity === undefined ? {} : { identity }),
      });
      state = replaced ?? store.state();
    } finally {
      store.close();
    }
  } catch (error) { translate(error, "READ_UNAVAILABLE"); }
  return withRollback(report, state, expected);
}

// TEST-SEAMS-01 commit 2: test-only setters are module-private; they are handed to the live `#test-seams` (tests run with
// --conditions=irontrellis-test). Published, the seams are inert: nothing is registered and nothing outside can call them.
ownSeam(TEST_HOOKS, "register")?.("setRotationFaultForTests", setRotationFaultForTests);
ownSeam(TEST_HOOKS, "register")?.("setRecoveryOrderForTests", setRecoveryOrderForTests);
