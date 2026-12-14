/**
 * CHECKPOINT-OUTCOME-01: what a write reports about the steps after its append has COMMITTED. Shared by the owner writes
 * (owner.ts settleAfterAppend) and anchoring (anchor.ts anchorHead), which cannot import owner.ts (owner → store → anchor).
 * A benign outcome goes on the write's result; a severe one is raised as COMMITTED_WITH_FINDING. Neither undoes the append.
 */
import { EngineError } from "./errors.ts";
import { witnessUpdateOutcomeOf } from "./witness-state.ts";
import { IronTrellisError } from "./input.ts";
import type { U53 } from "./types.ts";

/** Benign outcomes of the steps after a committed append, carried on the write's result. */
export type PostAppendOutcome = Readonly<{
  attestation?: Readonly<{ code: "ATTESTATION_PENDING"; reason: string; message: string }>;
  witness?: Readonly<{ code: "WITNESS_DELIVERY_PENDING"; reason: string; message: string }>;
}>;
const codeOf = (error: unknown): string | undefined => (error instanceof IronTrellisError || error instanceof EngineError ? error.code : undefined);
/** Benign attestation failures: the signer could not sign now, or the pin could not be rewritten; the next write attests again. */
export function benignAttestationFailure(error: unknown): boolean {
  const code = codeOf(error);
  return code === "SIGNER_FAILED" || code === "KEY_UNAVAILABLE" || code === "WRITE_UNCONFIRMED" || code === "STORE_BUSY" || code === "HISTORY_CONFLICT";
}
export const reasonOf = (error: unknown): string => {
  const code = codeOf(error);
  const detail = error instanceof IronTrellisError || error instanceof EngineError ? (error.detail as { reason?: unknown } | undefined) : undefined;
  return typeof detail?.reason === "string" ? `${code}:${detail.reason}` : code ?? "UNKNOWN";
};
/**
 * The owner attestation's outcome for one committed append. `stored` is the store's attestation failure once attestations
 * have settled, `earlier` the one it held before the append (an older failure is not this write's), `thrown` a benign
 * failure the attestation step itself threw. Returns the benign outcome for the result, or the severe failure to raise.
 */
export function attestationOutcome(stored: unknown, earlier: unknown, thrown?: unknown): Readonly<{ attestation?: PostAppendOutcome["attestation"]; severe?: unknown }> {
  const failure = stored !== undefined && stored !== earlier ? stored : thrown;
  if (failure === undefined) return {};
  // The store's attestation chain runs only the signer, its answer's check and the pin write: a failure there without an
  // IronTrellis code is the signer failing (owner.flush() reports it as SIGNER_FAILED too), so it is benign.
  const signerFailure = failure === stored && codeOf(failure) === undefined;
  if (!signerFailure && !benignAttestationFailure(failure)) return { severe: failure };
  return { attestation: Object.freeze({ code: "ATTESTATION_PENDING" as const, reason: signerFailure ? "SIGNER_FAILED" : reasonOf(failure), message: failure instanceof Error ? failure.message : String(failure) }) };
}
/**
 * Witness failure causes that are never benign, wherever they appear (the error's own code, `detail.cause`, or one of
 * `detail.errors`): the witness refused the head, answered something that does not verify, or holds evidence against
 * this copy.
 */
const SEVERE_WITNESS_CODES: ReadonlySet<string> = new Set(["WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "ROLLBACK_DETECTED"]);
/** WITNESS_UNAVAILABLE reasons that mean "not delivered yet, still queued": no witness answered, or not yet enough of them. */
const PENDING_WITNESS_REASONS: ReadonlySet<string> = new Set(["UNREACHABLE", "NOT_WITNESSED", "NOT_CHECKED", "NO_PROGRESS", "ROTATION_PENDING"]);
/**
 * CHECKPOINT-OUTCOME-01, the one classifier at the witness boundary after a committed append (an allow-list): a failure is
 * benign, a reported pending delivery, only when the head statement stays queued and nothing was refused or contradicted:
 * - WITNESS_UNAVAILABLE with no reason (the witness client's transport failure) or a pending reason (above), whose cause
 *   and listed per-witness errors are all themselves unavailability (WITNESS_UNAVAILABLE) or a missing signing key;
 * - KEY_UNAVAILABLE: no owner key in force is available to sign the head statement now; it stays queued.
 * Everything else is severe: a refusal, an invalid answer, rollback or split-view evidence, an alarm, any unknown failure.
 */
export function benignWitnessDelivery(error: unknown): boolean {
  const code = codeOf(error);
  if (code === "KEY_UNAVAILABLE") return true;
  if (code !== "WITNESS_UNAVAILABLE") return false;
  const detail = (error as { detail?: unknown }).detail as { reason?: unknown; cause?: unknown; errors?: unknown } | undefined;
  const reason = detail?.reason;
  if (reason !== undefined && !(typeof reason === "string" && PENDING_WITNESS_REASONS.has(reason))) return false;
  if (typeof detail?.cause === "string" && SEVERE_WITNESS_CODES.has(detail.cause)) return false;
  if (detail?.errors !== undefined) {
    if (!Array.isArray(detail.errors)) return false;
    for (const e of detail.errors) {
      const c = (e as { code?: unknown } | null)?.code;
      if (c !== "WITNESS_UNAVAILABLE" && c !== "KEY_UNAVAILABLE") return false;
    }
  }
  return true;
}
/** One severe finding of a step after a committed append. */
/**
 * One finding after a committed append. `phase` is structured: "pin-attestation" marks the attestation of the pinned head after
 * the append (the CLI's WRITTEN_UNATTESTED, exit 4, is mapped from it, never from the step's wording; Astra 20261213T053524Z).
 */
export type PostAppendFinding = Readonly<{ step: string; error: unknown; phase?: "pin-attestation" }>;
/** At most this many findings are listed in `detail.findings` (the rest are counted in `detail.moreFindings`). */
export const MAX_LISTED_FINDINGS = 8;
/** A finding's code, its `reason`, and its `cause` (the witness answer a translated WITNESS_UNAVAILABLE stands for, e.g. WITNESS_REJECTED). */
/** A bounded copy of a structured side-file outcome (its plain fields only), when the error carries one. */
const sideView = (value: unknown): Readonly<Record<string, unknown>> | undefined => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 16)) if (typeof v === "string" ? v.length <= 4096 : typeof v === "boolean" || typeof v === "number") out[k] = v;
  return Object.freeze(out);
};
const findingOf = (error: unknown): Readonly<{ code: string; reason?: string; cause?: string; sideFile?: Readonly<Record<string, unknown>> }> => {
  const detail = error instanceof IronTrellisError || error instanceof EngineError ? (error.detail as { reason?: unknown; cause?: unknown; sideFile?: unknown } | undefined) : undefined;
  // The observed side-file outcome: in the detail when a wrapper put it there, otherwise kept beside the error itself.
  const reason = detail?.reason, cause = detail?.cause, sideFile = sideView(detail?.sideFile ?? witnessUpdateOutcomeOf(error));
  return Object.freeze({ code: codeOf(error) ?? (error instanceof Error ? error.name : "UNKNOWN"), ...(typeof reason === "string" ? { reason } : {}), ...(typeof cause === "string" ? { cause } : {}), ...(sideFile === undefined ? {} : { sideFile }) });
};
/** Every per-witness side-file outcome the findings carry (`detail.sideFiles`), bounded. */
const sideFilesOf = (errors: readonly unknown[]): readonly Readonly<Record<string, unknown>>[] => {
  const out: Readonly<Record<string, unknown>>[] = [];
  for (const error of errors) {
    const list = error instanceof IronTrellisError || error instanceof EngineError ? (error.detail as { sideFiles?: unknown } | undefined)?.sideFiles : undefined;
    if (Array.isArray(list)) for (const item of list) { const v = sideView(item); if (v !== undefined && out.length < 16) out.push(v); }
  }
  return Object.freeze(out);
};
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
/**
 * The error for severe findings after a committed append: never a refusal, never retried (a retry is a duplicate). One
 * COMMITTED_WITH_FINDING carries every finding: `step` and `finding` (and `cause`) are the first, `detail.findings` lists
 * up to MAX_LISTED_FINDINGS of them in order ({ step, code, reason?, message }), `detail.moreFindings` counts the rest,
 * and the non-enumerable `causes` holds every original error.
 */
export function committedWithFinding(committed: Readonly<{ eventId: string; position: U53 }>, step: string, error: unknown): IronTrellisError;
export function committedWithFinding(committed: Readonly<{ eventId: string; position: U53 }>, findings: readonly PostAppendFinding[], error?: undefined, extra?: Readonly<Record<string, unknown>>): IronTrellisError;
export function committedWithFinding(committed: Readonly<{ eventId: string; position: U53 }>, stepOrFindings: string | readonly PostAppendFinding[], error?: unknown, extra: Readonly<Record<string, unknown>> = {}): IronTrellisError {
  const all: readonly PostAppendFinding[] = typeof stepOrFindings === "string" ? [{ step: stepOrFindings, error }] : stepOrFindings;
  if (all.length === 0) throw new Error("committedWithFinding needs at least one finding");
  const first = all[0]!, finding = findingOf(first.error);
  const listed = all.slice(0, MAX_LISTED_FINDINGS).map((f) => Object.freeze({ step: f.step, ...(f.phase === undefined ? {} : { phase: f.phase }), ...findingOf(f.error), message: messageOf(f.error).slice(0, 1024) }));
  const others = all.length > 1 ? `; ${all.length - 1} more finding(s): ${listed.slice(1).map((f) => `${f.step} found ${f.code}`).join(", ")}${all.length > MAX_LISTED_FINDINGS ? ", …" : ""}` : "";
  const result = new IronTrellisError("COMMITTED_WITH_FINDING", true,
    `${committed.eventId} was committed at position ${committed.position} (do not retry it: a retry writes a duplicate); then ${first.step} found ${finding.code}: ${messageOf(first.error)}${others}`,
    Object.freeze({
      committed: true, eventId: committed.eventId, position: committed.position, step: first.step, finding, findings: Object.freeze(listed),
      ...(sideFilesOf(all.map((f) => f.error)).length === 0 ? {} : { sideFiles: sideFilesOf(all.map((f) => f.error)) }), ...extra,
      ...(all.length > MAX_LISTED_FINDINGS ? { moreFindings: all.length - MAX_LISTED_FINDINGS } : {}),
    }));
  Object.defineProperty(result, "cause", { value: first.error, enumerable: false, configurable: true, writable: true });
  Object.defineProperty(result, "causes", { value: Object.freeze(all.map((f) => f.error)), enumerable: false, configurable: true, writable: true });
  return result;
}
/** CHECKPOINT-OUTCOME-01: the write is committed and a later step found a problem (never a refusal; never retried). */
export const committedFinding = (error: unknown): error is IronTrellisError => error instanceof IronTrellisError && error.code === "COMMITTED_WITH_FINDING";
