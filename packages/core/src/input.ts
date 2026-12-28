/**
 * Input capture for the local owner API (port of Core 0.3 `input.ts`).
 *
 * The facade accepts data, never behaviour: getters, proxies, symbols, cycles,
 * sparse arrays and executable object shapes are refused before any user code
 * could run. Errors thrown to callers are `IronTrellisError` (the Core 0.3
 * `ContinuityError`, kept as an alias) with a stable `code`.
 */
import { types } from "node:util";
import { captureValue, codePointLength, isProtocolString } from "./canonical.ts";

export type IronTrellisErrorCode =
  // Core 0.3 codes, all kept in the type for compatibility. CAPACITY_INCOMPATIBLE/BATCH/EXPECTED_HEAD and HISTORY_LIMIT are never
  // raised by this engine (docs/API.md §8: the 256/252/128-event caps are gone). CAPACITY_RESERVED is raised again for format 2:
  // the control-event reserve below the hard limits (SPEC §5.2 addendum; `capacity.ts`).
  | "CAPACITY_RESERVED"
  | "CAPACITY_INCOMPATIBLE"
  | "CAPACITY_EVENT_LIMIT"
  | "CAPACITY_BATCH_UNSUPPORTED"
  | "CAPACITY_EXPECTED_HEAD_REQUIRED"
  | "INVALID_INPUT"
  | "OUTPUT_LIMIT_EXCEEDED"
  | "INVALID_HISTORY"
  | "HISTORY_LIMIT"
  | "HISTORY_EXISTS"
  | "PROFILE_MISMATCH"
  | "CLOCK_INVALID"
  | "HISTORY_CONFLICT"
  | "POLICY_EVIDENCE_UNAVAILABLE"
  | "RUNTIME_NOT_CURRENT"
  | "OPERATION_CONFLICT"
  | "SIGNER_FAILED"
  | "RECEIPT_UNAVAILABLE"
  /**
   * The writer declines a transition (SPEC §18 [A-8] [A-12]). Under an ATTESTED owner policy (A-172.2) `detail.reason` is
   * `ATTESTATION_EXPIRY` (`detail.expiresAt`: a session-signed or administrative event would pass an attestation's expiry,
   * A-109.1) or `ATTESTATION_HORIZON` (`detail.horizon`: a control event whose single human-class signer would advance time
   * past the attestation horizon, A-119.4).
   */
  | "TRANSITION_REJECTED"
  | "READ_UNAVAILABLE"
  | "WRITE_UNCONFIRMED"
  // IronTrellis additions (docs/API.md §11)
  | "ROLLBACK_DETECTED"
  | "CONTROL_AUTHORIZATION_INVALID"
  | "KEY_UNAVAILABLE"
  | "KEY_MISMATCH"
  | "CAPACITY_CONTROL_ONLY"
  | "HISTORY_FILE_LIMIT"
  | "MIGRATION_UNSUPPORTED"
  | "KEY_EXISTS"
  | "ANCHOR_LOG_UNREADABLE"
  // Remote witnesses (docs/WITNESS.md)
  | "WITNESS_UNREADABLE"
  /**
   * The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before
   * acting again (Astra 20261214T064310Z; witness-state-lock.ts). `detail.reason` says which: ownership of the lock not kept
   * (WITNESS_LOCK_LOST, OUTSIDE_CHANGE: an older release beside this one, or a change made by hand) or its release not
   * confirmed (RELEASE_FAILED). `detail.phase` and `detail.publication` (unchanged, replaced, uncertain) say what happened to
   * the side file; it never implies anything about the history (WITNESS-STATE-FIX-DESIGN-02 section 6).
   */
  | "WITNESS_STATE_CONFLICT"
  | "WITNESS_UNAVAILABLE"
  | "WITNESS_SPLIT_VIEW"
  | "WITNESS_REJECTED"
  // IronTrellis Core, format 2 (SPEC §18; G0 §2)
  /** A legacy or format-1 file, or a migrated source, refuses writes (`detail: {reason: "LEGACY" | "FORMAT_1" | "MIGRATED", target?}`). */
  | "FORMAT_READ_ONLY"
  /** CHALLENGE-PROFILE-01: a format-2 write while the process runs the verify-only `frozen-r2.3` challenge profile (`detail: {profile}`); nothing is written. */
  | "CHALLENGE_PROFILE_READ_ONLY"
  | "MIGRATION_MARKER_INVALID"
  /** Informational (reported, never thrown): a snapshot was discarded and rebuilt. */
  | "SNAPSHOT_STALE"
  /** Addendum A-19.4: the file is not the history the handle was configured for (`historyId` ≠ `recordHash(0)`). */
  | "HISTORY_IDENTITY_MISMATCH"
  /** Addendum A-20.3: a valid owner attestation (pin or anchor log) over a state root the history does not have — key misuse evidence. */
  | "ATTESTED_STATE_ROOT_MISMATCH"
  /** CHECKPOINT-READER-PINS (Astra-Sec 20261110T205535Z (a)): a valid, qualified owner attestation (a cached reader pin) whose head commitment — its canonical time — this history does not have at that position, found after a successful full replay; key misuse evidence (`detail`: reason READER_PIN, position, keyId, attestedCanonicalTime, canonicalTime). */
  | "ATTESTED_HEAD_COMMITMENT_MISMATCH"
  /** The API refuses to write a checkpoint whose root disagrees with its own state (a self-check that must never fire). */
  | "CHECKPOINT_MISMATCH"
  /** Version set 2.3: an override's covered event was written but its OVERRIDE_DISPOSITION_RECORDED was not (a self-check that must never fire; `detail.eventIds`). */
  | "DISPOSITION_NOT_RECORDED"
  /**
   * CHECKPOINT-OUTCOME-01: the write was COMMITTED (it is in the history; never retry it, a retry is a duplicate), and a
   * step after it found a problem that must not be silenced: rollback or tamper evidence, a self-check, an unknown
   * failure. `mayHaveCommitted` is true; `detail: {committed: true, eventId, position, finding: {code, reason?}}`; the
   * original error is `cause`. Benign failures after a commit are not this error: they are reported on the result.
   */
  | "COMMITTED_WITH_FINDING"
  | "DUTY_WRITER_REQUIRED"
  /** SPEC §5.2: a hard limit (state records, file bytes) or the declared `maxStateRecords`. */
  | "CAPACITY_EXCEEDED"
  /** SPEC §10.2: the 65th effect of an intent. */
  | "EFFECT_LIMIT"
  /** SPEC §11.2: the counterparty envelope's signature does not verify. */
  | "COUNTERPARTY_SIGNATURE_INVALID"
  /** The writer re-derived the refusal before signing and the state decides otherwise (ALLOW, or another code). */
  | "REFUSAL_NOT_REPRODUCED"
  /** A-22.4: an enforcement reader found the head's time more than `maxClockSkewMs` (default 300 s) ahead of its clock; it denies regardless of failOpen. */
  | "CLOCK_AHEAD_OF_READER"
  /** A-29 / A-58.5: the signing session belongs to an earlier control epoch of its agent (format-2 replay code, passed through by the API). */
  | "SESSION_FENCED"
  /**
   * A-71.6 / A-86.2: `recordObservation`'s pre-check (and the replay code): an observation with this `(streamId, eventRef,
   * eventDigest)` is already accepted — recorded; the reconciler advances its checkpoint (`detail.position`, informative).
   */
  | "OBSERVATION_DUPLICATE"
  /**
   * The replay verdict code (SPEC Appendix A). Kept in this union for type compatibility; the API no longer throws it
   * (A-172.2): the A-109.1 / A-119.4 writer pre-checks refuse with `TRANSITION_REJECTED` and a `detail.reason`.
   */
  | "TRANSITION_INVALID";
/** @deprecated alias kept for one release; use `IronTrellisErrorCode`. */
export type ContinuityErrorCode = IronTrellisErrorCode;

export class IronTrellisError extends Error {
  readonly code: IronTrellisErrorCode;
  /** True when an I/O failure may have left bytes behind: inspect the file, never retry blindly. */
  readonly mayHaveCommitted: boolean;
  /** Machine-readable context for some codes (e.g. the administrative producer's `{ producerError: "PREPARE:POLICY_UNAVAILABLE", phase, code }`). */
  readonly detail: unknown;
  constructor(code: IronTrellisErrorCode, mayHaveCommitted = false, message?: string, detail?: unknown) {
    super(message ?? code);
    this.name = "IronTrellisError";
    this.code = code;
    this.mayHaveCommitted = mayHaveCommitted;
    this.detail = detail;
  }
}
/** @deprecated alias kept for one release; the class is `IronTrellisError`. */
export const ContinuityError = IronTrellisError;
export type ContinuityError = IronTrellisError;

export function requireCondition(value: unknown, code: IronTrellisErrorCode = "INVALID_INPUT", detail?: unknown): asserts value {
  // MR-346: an optional detail (INVALID_HISTORY's closed reason); without one, the refusal is exactly as before.
  if (!value) throw detail === undefined ? new IronTrellisError(code) : new IronTrellisError(code, false, undefined, detail);
}

/**
 * Whether assigning `key` on a fresh copy whose prototype is `proto` creates an own data field and runs no code (Astra-Sec
 * B3-ARRAY-GUARD-01): a null prototype; Object.prototype (its own prototype is immutably null); or Array.prototype while its
 * prototype is still Object.prototype. The topology is read with Object.getPrototypeOf only, which runs no trap on these
 * ordinary objects; only then may `in` look, and only along that standard chain. Anything else (a Proxy or other object
 * placed above Array.prototype) is never touched by `in` or by assignment: the field is defined instead.
 */
function assignable(proto: object | null, key: string | number): boolean {
  if (proto === null) return true;
  if (proto === Object.prototype) return !(key in Object.prototype);
  if (proto === Array.prototype) return Object.getPrototypeOf(Array.prototype) === Object.prototype && !(key in Array.prototype);
  return false;
}
function defineField(target: object, key: string | number, value: unknown): void {
  if (assignable(Object.getPrototypeOf(target), key)) (target as Record<string | number, unknown>)[key] = value;
  else Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}
// Identify only our own inspector limit errors without reading a host exception.
const permissionLimits = new WeakSet<object>();
export function isPermissionLimit(error: unknown): boolean {
  return typeof error === "object" && error !== null && permissionLimits.has(error);
}
export function permissionSnapshotLimit(): never {
  const error = new IronTrellisError("OUTPUT_LIMIT_EXCEEDED");
  permissionLimits.add(error);
  throw error;
}

/** Copy `input` from own data descriptors only; any accessor, proxy, symbol key, cycle or exotic shape is refused unread. */
export function captureData(input: unknown, maxBytes = 16_384, maxNodes = 2048, maxDepth = 16): unknown {
  let nodes = 0;
  const ancestors = new Set<object>();
  const copy = (value: unknown, depth: number): unknown => {
    requireCondition(++nodes <= maxNodes && depth <= maxDepth);
    if (value === null || ["string", "number", "bigint", "boolean"].includes(typeof value)) return value;
    requireCondition(typeof value === "object" && !types.isProxy(value) && !ancestors.has(value));
    const array = Array.isArray(value), proto = Object.getPrototypeOf(value);
    requireCondition(array ? proto === Array.prototype : proto === Object.prototype || proto === null);
    const keys = Reflect.ownKeys(value);
    requireCondition(keys.length <= maxNodes && keys.every((key) => typeof key === "string"));
    ancestors.add(value);
    try {
      if (array) {
        const length = Object.getOwnPropertyDescriptor(value, "length");
        requireCondition(length !== undefined && Object.hasOwn(length, "value") && Number.isSafeInteger(length.value) && length.value >= 0 && length.value <= maxNodes);
        requireCondition(keys.length === length.value + 1);
        const result: unknown[] = [];
        for (let i = 0; i < length.value; i++) {
          const d = Object.getOwnPropertyDescriptor(value, String(i));
          requireCondition(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
          defineField(result, i, copy(d.value, depth + 1));
        }
        return result;
      }
      const result: Record<string, unknown> = {};
      for (const key of keys as string[]) {
        const d = Object.getOwnPropertyDescriptor(value, key);
        requireCondition(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
        // Defined, never assigned: assignment consults Object.prototype (its legacy __proto__ setter, or any planted
        // accessor), which would drop, take or refuse the field.
        defineField(result, key, copy(d.value, depth + 1));
      }
      return result;
    } finally {
      ancestors.delete(value);
    }
  };
  const copied = copy(input, 0);
  try {
    return captureValue(copied, { maxTotalBytes: maxBytes });
  } catch {
    throw new IronTrellisError("INVALID_INPUT");
  }
}

/** A closed record: every required key present, no key outside required ∪ optional. */
export function record(input: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  const value = captureData(input);
  requireCondition(value !== null && typeof value === "object" && !Array.isArray(value));
  const r = value as Record<string, unknown>;
  requireCondition(required.every((key) => Object.hasOwn(r, key)) && Object.keys(r).every((key) => required.includes(key) || optional.includes(key)));
  return r;
}
export function identifier(value: unknown): string {
  // Well-formed Unicode too: a lone surrogate otherwise passed here and escaped later as a raw CanonicalError. "1–128
  // characters" counts code points (A-89.2); the event grammar's UTF-8 byte bound still applies where the field is an Identifier.
  requireCondition(typeof value === "string" && value.length > 0 && codePointLength(value, 128) <= 128 && !/[\u0000-\u001f\u007f]/.test(value) && isProtocolString(value));
  return value;
}
export function time(value: unknown): number {
  requireCondition(typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0));
  return value;
}
export function identifiers(value: unknown): readonly string[] {
  requireCondition(Array.isArray(value) && value.length > 0 && value.length <= 32);
  const items = value.map(identifier);
  requireCondition(new Set(items).size === items.length);
  return Object.freeze(items);
}
export function amount(value: unknown): bigint {
  requireCondition(typeof value === "bigint" && value >= 0n && value < (1n << 256n));
  return value;
}
export function contentHash(value: unknown): `0x${string}` {
  requireCondition(typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value));
  return value as `0x${string}`;
}
/** Keeps a field only when the caller supplied it (spread helper for optional event fields); `as` renames it. */
export const optional = <T>(r: Record<string, unknown>, key: string, convert: (value: unknown) => T, as: string = key): Record<string, T> =>
  Object.hasOwn(r, key) ? { [as]: convert(r[key]) } : {};
