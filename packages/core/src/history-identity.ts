/**
 * Founder decision 4cb (KNOWN-ISSUES 69): the history identity a verifier confirms from outside the file, the history id
 * (the position-0 record hash) and the first owner key set (the genesis's), and its comparison with what the history's
 * owner published. A substitute history, the same events re-signed under keys of its author's own, verifies clean on its
 * own terms; only the published id and keys tell the two apart. Pure; the CLI's verify and export verify use the same
 * comparison.
 */
import { IronTrellisError } from "./input.ts";
import { ownerKeysAt } from "./owner-keys.ts";
import type { OwnerKey, ReplayState } from "./types.ts";

/** What a history states: its id and its first owner keys as credentials (lowercase, de-duplicated, sorted). */
export type HistoryIdentity = Readonly<{ historyId: string; ownerKeys: readonly string[] }>;
/** What the verifier was given; either part may be absent. */
export type ExpectedIdentity = Readonly<{ historyId?: string; ownerKeys?: readonly string[] }>;
export type IdentityMismatch = Readonly<{ code: "HISTORY_ID_MISMATCH" | "OWNER_KEYS_MISMATCH"; expected: unknown; found: unknown; line: string }>;
/** The `identity` of a verification. `confirmed` is true only when both parts were given and matched. */
export type IdentityReport = Readonly<{
  confirmed: boolean;
  historyId: string | null;
  ownerKeys: readonly string[] | null;
  expected: Readonly<{ historyId: string | null; ownerKeys: readonly string[] | null }>;
  mismatches: readonly IdentityMismatch[];
}>;
/** The verify options of decision 4cb: the history id and the first owner keys the history's owner published. */
export type IdentityExpectations = Readonly<{
  /** 0x + 64 hex: the history id (what init prints as historyId). */
  expectHistoryId?: string;
  /** The first owner key set, compared as a set: an Ed25519 public key as 0x + 64 hex, an account address as 0x + 40 hex. */
  expectOwnerKeys?: readonly string[];
}>;

const HISTORY_ID = /^0x[0-9a-fA-F]{64}$/;
const CREDENTIAL = /^0x(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40})$/;

/** Owner keys as the identity compares them: credentials, lowercase, de-duplicated, sorted. */
export const identityCredentials = (keys: readonly OwnerKey[]): readonly string[] => [...new Set(keys.map((k) => k.credential.toLowerCase()))].sort();

/** The identity a replayed history states. */
export function historyIdentityOf(state: ReplayState): HistoryIdentity {
  return { historyId: state.eventHistoryHashes[0]!, ownerKeys: identityCredentials(ownerKeysAt(state, 0)) };
}

/** The expectations of `options`, normalized (lowercase; keys de-duplicated and sorted), or undefined when none is given. INVALID_INPUT when malformed. */
export function expectedIdentityOf(options: IdentityExpectations): ExpectedIdentity | undefined {
  const { expectHistoryId: id, expectOwnerKeys: keys } = options;
  if (id !== undefined && !(typeof id === "string" && HISTORY_ID.test(id))) throw new IronTrellisError("INVALID_INPUT", false, "expectHistoryId: 0x + 64 hex");
  if (keys !== undefined && !(Array.isArray(keys) && keys.length > 0 && keys.every((k) => typeof k === "string" && CREDENTIAL.test(k)))) {
    throw new IronTrellisError("INVALID_INPUT", false, "expectOwnerKeys: one or more keys, each an Ed25519 public key as 0x + 64 hex or an account address as 0x + 40 hex");
  }
  if (id === undefined && keys === undefined) return undefined;
  return { ...(id === undefined ? {} : { historyId: id.toLowerCase() }), ...(keys === undefined ? {} : { ownerKeys: [...new Set(keys.map((k) => k.toLowerCase()))].sort() }) };
}

/** Each part that was given and does not match; the key sets are compared as sets. */
export function identityMismatches(expected: ExpectedIdentity, found: HistoryIdentity): readonly IdentityMismatch[] {
  const out: IdentityMismatch[] = [];
  if (expected.historyId !== undefined && expected.historyId !== found.historyId.toLowerCase()) {
    out.push({ code: "HISTORY_ID_MISMATCH", expected: expected.historyId, found: found.historyId, line: `HISTORY_ID_MISMATCH: the history id is ${found.historyId}, not the expected ${expected.historyId}` });
  }
  if (expected.ownerKeys !== undefined) {
    const missing = expected.ownerKeys.filter((k) => !found.ownerKeys.includes(k)), extra = found.ownerKeys.filter((k) => !expected.ownerKeys!.includes(k));
    if (missing.length > 0 || extra.length > 0) {
      out.push({
        code: "OWNER_KEYS_MISMATCH", expected: expected.ownerKeys, found: found.ownerKeys,
        line: `OWNER_KEYS_MISMATCH: the first owner keys are ${found.ownerKeys.length === 0 ? "none" : found.ownerKeys.join(", ")}, not the expected ${expected.ownerKeys.join(", ")}${missing.length === 0 ? "" : ` (missing ${missing.join(", ")})`}${extra.length === 0 ? "" : ` (not expected ${extra.join(", ")})`}`,
      });
    }
  }
  return out;
}

/** The `identity` report; `found` parts are null when not established. */
export function identityReport(expected: ExpectedIdentity | undefined, found: Readonly<{ historyId: string | null; ownerKeys: readonly string[] | null }> | undefined, mismatches: readonly IdentityMismatch[]): IdentityReport {
  return Object.freeze({
    confirmed: expected?.historyId !== undefined && expected.ownerKeys !== undefined && found?.historyId != null && found.ownerKeys !== null && mismatches.length === 0,
    historyId: found?.historyId ?? null, ownerKeys: found?.ownerKeys ?? null,
    expected: Object.freeze({ historyId: expected?.historyId ?? null, ownerKeys: expected?.ownerKeys ?? null }),
    mismatches: Object.freeze([...mismatches]),
  });
}
