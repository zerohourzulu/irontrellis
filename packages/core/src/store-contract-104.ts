/** Explicit store boundary contract transcribed from the qualified Task104 types.
 * The predecessor was a copied generated declaration, not recovered authored
 * implementation. This source intentionally retains its shared type contracts.
 * Runtime functions and constants are implemented/exported by store.ts. This
 * module deliberately contains only the shared options, handle and receipt types;
 * it is not an ambient duplicate of the store implementation's generated API.
 * Keep the digest key tied to the real store symbol through a type-only import.
 */
import type { EXECUTION_PREFIX_DIGEST } from "./store.js";
import type { ReplayHooks } from "./replay.js";
import type { EngineError } from "./errors.js";
import type { EventStore, EventStoreWriter } from "./coordinators.js";
import type { Signer } from "./signer.js";
import type { AnchorTarget, VerificationReport, VerifyOptions } from "./anchor.js";
import type { WitnessPolicy } from "./witness-client.js";
import type { WitnessStatusReport, WitnessView } from "./witness-session.js";
import type { CanonicalEvent, ContentHash, HexSignature, HistoryFormat, HistoryHead, ReplayState, SignatureScheme, TrellisDomain, U53 } from "./types.js";
export type StoreFormat = HistoryFormat;
/** A format-1 head attestation (HF1 §9) or a format-2 one (SPEC §7.4: the body also names the domain, the state root and the projection head). */
export type HeadAttestation = Readonly<{
    version: "irontrellis-head-attestation/1";
    head: HistoryHead;
    keyId: string;
    scheme: SignatureScheme;
    signature: HexSignature;
}> | Readonly<{
    version: "irontrellis-head-attestation/2";
    domain: TrellisDomain;
    head: HistoryHead;
    stateRoot: ContentHash;
    projectionHead: ContentHash | null;
    keyId: string;
    scheme: SignatureScheme;
    signature: HexSignature;
}>;
export type PinnedHead = Readonly<{
    hash: ContentHash;
    position: U53;
    canonicalTime: U53;
    recordHash: ContentHash;
    pinnedAt: U53;
    attestation?: HeadAttestation;
    /** Set when `acceptRollback` re-pinned over an older pin. */
    rollbackAcceptedAt?: U53;
    previousPin?: PinnedHead;
}>;
/** Internal opt-in for retaining a digest for protected execution stores. */


export type StoreOptions = Readonly<{
    [EXECUTION_PREFIX_DIGEST]?: boolean;
    /**
     * When the file does not contain its pinned head (`BEHIND_PIN`), the pin is
     * malformed (`PIN_MALFORMED`), a format-1 or format-2 history with events after genesis
     * has no pin (`PIN_MISSING`), its pin has no valid owner attestation of a
     * prefix of the file (`PIN_UNATTESTED`, `PIN_ATTESTATION_INVALID`,
     * `PIN_ATTESTED_NOT_PREFIX`), or the local anchor log holds a head the file
     * no longer contains (`ANCHOR_LOG_ROLLBACK`): re-pin the file as it is (attested
     * when a signer is configured), recording `rollbackAcceptedAt` and the
     * previous pin, instead of failing with `ROLLBACK_DETECTED`. An anchor log
     * that cannot be read is not accepted (`ANCHOR_LOG_UNREADABLE`).
     */
    acceptRollback?: boolean;
    /**
     * Read (and verify) a format-1 or format-2 history whose pin is missing, whose pin has no
     * valid owner attestation of a prefix of the file, or whose local anchor log
     * holds a later head or cannot be read, instead of failing. Reads only: every
     * write to such a history fails with the problem found (use `acceptRollback`
     * to re-pin deliberately). A file behind its pin or a malformed pin still
     * fails the open.
     */
    allowUnpinned?: boolean;
    /**
     * Open for verification only: a pin problem (rollback, missing, malformed, no
     * valid owner attestation) and the witnesses are left for `verify()` to report
     * instead of thrown, and every write, including `acceptRollback`'s re-pin, is
     * refused.
     */
    inspect?: boolean;
    /**
     * With `inspect`: the open runs every validation a writing open runs, and throws what it would throw: the pin, its
     * attestation, the local anchor log, the witness policy from every source (the `witness` option, the operator's minimum,
     * the side file, the bindings) and the witness evidence a read checks. Only writes are left out: no cache maintenance, no
     * re-pin (`acceptRollback` is not applied), no witness request. The owner API's read-only handle (`openLocalOwner({ inspect: true })`).
     */
    validateLikeWriter?: boolean;
    /** `createHistoryStore` only: use an owner key file already present at `<path>.owner-key.json` instead of refusing with `KEY_EXISTS`. */
    reuseExistingKey?: boolean;
    /** Wait up to this long for another writer's lock before `STORE_BUSY` (default 0: fail at once). */
    lockTimeoutMs?: number;
    /** Attests every pinned head (formats 1 and 2). */
    signer?: Signer;
    hooks?: ReplayHooks;
    /** fsync file, directory and pin after each write (default true). */
    fsync?: boolean;
    /** Host clock for `pinnedAt` and lock timestamps. */
    now?: () => U53;
    /** Re-reads when the pin is ahead of the file (a writer between its append and its pin write); default 3 attempts, 10 ms apart. */
    retry?: Readonly<{
        attempts?: number;
        delayMs?: number;
    }>;
    /**
     * Remote witnesses (format 1; docs/WITNESS.md §5). Default: the policy in
     * `<history>.witness.json`, plus every witness the history binds with an
     * owner-signed binding event (those stay in force whatever the side file
     * says). A policy given here replaces the side file's (the bindings still
     * apply); on `createHistoryStore` it is also written to the side file.
     * `false` turns remote witnesses off for this handle (the caller's own choice;
     * nothing on disk can do that).
     */
    witness?: WitnessPolicy | false;
    /**
     * SPEC §16.1: legacy and format-1 histories open read only; every write to them is `FORMAT_READ_ONLY`
     * (`{reason: "LEGACY" | "FORMAT_1"}`). Default `FORMAT_READ_ONLY_DEFAULT` (on). The local owner API passes `false`
     * only for a handle whose caller named format 1 or legacy explicitly (the earlier writer, kept for compatibility and
     * for the format-1 test suites); a migration tool opens the source read only as well.
     */
    readOnlyFormats?: boolean;
    /**
     * STEP-1-DESIGN-05-r4 L17 (MR-529): off unless set to `true`. When a read of this store finds the last record unfinished and
     * Core's own test names a live writer, it gives `STORE_BUSY {reason: INCOMPLETE_TAIL_LIVE_WRITER}` at once (no sleep and no
     * further read), instead of reading again for up to `READER_SETTLE_MS`. Everything else of the reader race stays: a
     * complete record is read as always, the one fresh read for a write that has just completed and the second look at the
     * lock stay, and an unfinished record with no live writer is a torn line at once. Set only for the final end of a Codex
     * session where the hook itself opens the history; every other caller keeps the wait.
     */
    promptBusyOnLiveIncompleteTail?: boolean;
    /**
     * SPEC §7.5: how a format-2 history is read on open. `FULL_REPLAY` (the default here; `verify`, `migrate` and the
     * conformance adapter) replays every event. `CHECKPOINT_RESUME` (the local owner/runtime API's default) resumes from
     * the engine-private snapshot `<history>.state` (+ `.state.journal`) after rollback detection, recomputes the §7.1
     * root from the snapshot's records and requires it to equal an owner-signed root at exactly that position (the pin's
     * attestation or a `STATE_CHECKPOINT`), verifies the file's lines against the trusted `event` records (eagerly for the
     * genesis, every owner key rotation and the signed-root line; lazily, as a line is first read, for the rest), rebuilds
     * the state and replays the tail with full validation. Anything else (absent, torn, stale, unsigned or mismatched
     * snapshot) falls back to a full replay, is reported as `SNAPSHOT_STALE` in `verify()` and rebuilds the snapshot.
     */
    trust?: TrustMode;
    /**
     * Addendum A-19.4: the history this handle expects, `recordHash(0)` of its genesis line (format 2). A file whose line 0
     * hashes to anything else is refused on open with `HISTORY_IDENTITY_MISMATCH`, in every trust mode.
     */
    historyId?: ContentHash;
    /**
     * KNOWN-ISSUES 98: the identity the caller expects, judged on the exact state this open adopted (`undefined` for an
     * empty file), right after the `historyId` check and before anything is re-pinned (`acceptRollback`) or written, and
     * again under the writer lock on the state the accept writes for: a file replaced after the caller's own identity check
     * is refused (the returned error, normally `HISTORY_IDENTITY_MISMATCH`). Returning `undefined` accepts.
     */
    expectIdentity?: (state: ReplayState | undefined) => EngineError | undefined;
}>;
export type TrustMode = "FULL_REPLAY" | "CHECKPOINT_RESUME";
export type MigratedMarker = Readonly<{
    version: "irontrellis-migrated/1";
    target: string;
    sourceHead: HistoryHead;
    targetHead: HistoryHead;
    migratedAt: U53;
}>;
/** Remote witness verification options shared with HistoryStore. */
export type RemoteVerifyOptions = VerifyOptions & Readonly<{
    /** Ask the remote witnesses (default true). */
    remote?: boolean;
    /** A witness that cannot be reached is a note instead of a failure (REMOTE_WITNESS_UNREACHABLE). */
    allowUnreachableWitness?: boolean;
    /**
     * KNOWN-ISSUES 98: judged on the exact state this call read, before any witness is asked; `false` means the file is not
     * the expected history, so no witness is asked and the local report of that state is returned (the callback sees the state).
     */
    identity?: (state: ReplayState) => boolean;
}>;
export type RepinOptions = Readonly<{
    /** Re-pin even when the pin or an anchor log shows a rollback (recorded as `rollbackAcceptedAt` with the previous pin). */
    acceptRollback?: boolean;
    /** Anchor logs to consult besides `<history>.anchors` (each must implement `entries()`). */
    anchorLogs?: readonly AnchorTarget[];
}>;
export interface HistoryStore extends EventStore {
    readonly path: string;
    readonly format: HistoryFormat | undefined;
    /** SPEC §16.1/§16.2: why this file refuses writes (`FORMAT_READ_ONLY {reason}`), or `undefined` when it is writable. */
    readOnlyReason(): "LEGACY" | "FORMAT_1" | "MIGRATED" | undefined;
    /** SPEC §7.5: how the current state was obtained: a full replay, or a resume from the snapshot (`CHECKPOINT_RESUME`). */
    loadedBy(): "FULL_REPLAY" | "CHECKPOINT_RESUME";
    state(): ReplayState;
    head(): HistoryHead | undefined;
    readAll(): readonly CanonicalEvent[];
    append(event: CanonicalEvent): HistoryHead;
    appendAtExpectedHead(event: CanonicalEvent, expected: HistoryHead): HistoryHead;
    /**
     * Several events in ONE append, only if the head is still `expected` (else StoreConflictError, nothing written). Each
     * event is validated against the state the ones before it produce. Used for an override and the
     * OVERRIDE_DISPOSITION_RECORDED that records it (version set 2.3, SAME_APPEND).
     */
    appendAllAtExpectedHead(events: readonly CanonicalEvent[], expected: HistoryHead): HistoryHead;
    appendAll(events: readonly CanonicalEvent[]): HistoryHead;
    withExclusiveWriter<T>(callback: (writer: EventStoreWriter) => T): T;
    /** Chain, pin, pin attestation, recorded anchors and witnesses; see `VerificationReport.ok` / `failures`. */
    verify(options?: VerifyOptions): VerificationReport;
    pinnedHead(): PinnedHead | undefined;
    /**
     * Re-pins the current head under the writer lock, attested by the configured
     * signer (format 1 needs one: `KEY_UNAVAILABLE` otherwise). Use it to bring the
     * owner's attestation up to the head after writers without the owner key
     * (`PIN_ATTESTED_EARLIER`), or after an asynchronous signer failed. It refuses
     * with `REPIN_REFUSED` (`detail.reason` names the finding) when the current
     * pin cannot vouch for the file (`BEHIND_PIN`, `PIN_MALFORMED`, `PIN_MISSING`,
     * `PIN_UNATTESTED`, `PIN_ATTESTATION_INVALID`, `PIN_ATTESTED_NOT_PREFIX`) or a
     * anchor log (`<history>.anchors` and `options.anchorLogs`) holds a head that is
     * not a prefix of the file (`ANCHOR_LOG_ROLLBACK`) or cannot be read
     * (`ANCHOR_LOG_UNREADABLE`): attesting such a head would launder a truncation.
     * With `acceptRollback` (default: the store's option) it re-pins anyway and
     * records `rollbackAcceptedAt` and the previous pin. A pin that already
     * attests the current head is returned as it is.
     */
    repin(options?: RepinOptions): PinnedHead;
    /**
     * Replaces the signer that attests later pins (after an owner key rotation).
     * Pending asynchronous attestations keep the signer they started with. A
     * signer whose key is not in force at a head never attests it (the pin
     * carries the last valid attestation instead).
     */
    setSigner(signer: Signer | undefined): void;
    /**
     * Resolves once asynchronous head attestations (KMS signers) have been
     * written and, with remote witnesses, once a quorum of them holds the current
     * head (owner-keyed stores: the queued head statements and rotations are
     * submitted now). Rejects with ROLLBACK_DETECTED / WITNESS_SPLIT_VIEW on
     * witness evidence, or with the last witness error (WITNESS_UNAVAILABLE,
     * WITNESS_REJECTED, …) when the witnesses do not hold the head yet.
     */
    flush(): Promise<void>;
    /**
     * Resolves once every head attestation started so far (an asynchronous signer: KMS, ssh-agent, command) has been
     * written to the pin or has failed, and so have the witness-cache seals such a signer was asked for. Never rejects: a
     * failed attestation stays for `flush()` to report. No network.
     */
    attestationsSettled(): Promise<void>;
    /** CHECKPOINT-OUTCOME-01: the attestation failure flush() would report, read without clearing it (`undefined`: none). */
    attestationFailure(): unknown;
    /**
     * Asks the remote witnesses for their latest heads now (answers younger than
     * `cacheMs` from this process are reused unless `force`), verifies receipts
     * and checkpoint consistency, and compares them with the file. Throws
     * ROLLBACK_DETECTED (reason WITNESS_AHEAD or WITNESS_FORK; sticky: every
     * later read and write of this handle throws it too), WITNESS_SPLIT_VIEW, or WITNESS_UNAVAILABLE when fewer than
     * `n - quorum + 1` witnesses answered. Lifts the `requireOnOpen` gate.
     * Resolves at once when no remote witness is configured.
     */
    checkWitnesses(options?: Readonly<{
        force?: boolean;
    }>): Promise<WitnessView>;
    /** What this handle knows about its remote witnesses, without network; `undefined` when none is configured. */
    witnessStatus(): WitnessStatusReport | undefined;
    /**
     * `verify()` plus the remote witnesses: REMOTE_WITNESS_ROLLBACK,
     * REMOTE_WITNESS_SPLIT_VIEW, REMOTE_WITNESS_INVALID and
     * REMOTE_WITNESS_UNREACHABLE (fails closed unless `allowUnreachableWitness`)
     * failures; UNWITNESSED_TAIL and REMOTE_WITNESS_EQUIVOCATION_RECORDED notes.
     */
    verifyWithWitnesses(options?: RemoteVerifyOptions): Promise<VerificationReport>;
    /**
     * Drops the cached history and refuses any later read or write
     * (`READ_UNAVAILABLE`). Idempotent. It does not wait for pending asynchronous
     * head attestations: `await flush()` first when a KMS signer is configured.
     */
    close(): void;
}
export type SessionTailObservation = Readonly<{ status: 'SETTLED'; previousSize: number; tailBytes: number; size: number; sha256: string; lastLine: Readonly<{bytes: number; byteOffset: number; backingBytes: number; sha256: string}>; readAttempts: number; prefixVerifiedBytes: number }> | Readonly<{status: 'READ_FAILED'; previousSize: number; requestedSize: number; bytesRead: number; readAttempts: number; prefixVerifiedBytes: number}>;
export type SessionTailAccepted = Readonly<{ownerGeneration: number; receiptRevision: number; size: number; sha256: string; head: HistoryHead; rows: number}>;
