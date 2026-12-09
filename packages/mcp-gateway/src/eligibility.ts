/**
 * B2 packing, step 2: which finished operations may be packed (B2-STEP2-ELIGIBILITY-01, accepted by Astra-Sec
 * 20261110T162553Z with the tagged-final correction). Reads verified replay state and the operation's own files; writes
 * nothing. The packer (step 3) calls `eligibility` before packing, and every reader of a packed item calls
 * `checkFinalReference` against the current verified replay before relying on it.
 *
 * - The final reference is TAGGED. A dispatched call is final by its TRANSACTION_INTENT_CONSUMED (status SUBMITTED):
 *   {kind: "CONSUMPTION", eventId, position, status: "SUBMITTED"}. A call closed without dispatch is final by its
 *   admission lapse, which either TRANSACTION_OUTCOME_RECORDED NOT_DISPATCHED_AUTHORITY_LAPSED or ADMISSION_LAPSE_RECORDED
 *   records: {kind: "ADMISSION_LAPSE", eventId, position}. It is re-derived from replay on every lookup, and the tag, the
 *   event id and the position must all match. One kind's reference never satisfies the other, and an owner lapse is never
 *   called an outcome.
 * - A consumption binds the report by its CANONICAL hash (hashCanonical of the parsed report, as the gateway wrote the
 *   digest), not by the file's bytes; the packed item records the bytes and their SHA-256 separately.
 * - A simulator FAILED outcome is final in core but ineligible here (the gateway never writes one; there is no file shape).
 * - A stop marker is packable with a lapse only when it validates and names this history and this admission exactly.
 * - A used recovery permit must be one inode under the used name only (link count 1, the permit name absent).
 */
import { lstatSync } from "node:fs";
import { basename, join } from "node:path";
import type { ReplayState } from "@ramex-labs/irontrellis";
import { codeOf, hash, readPrivate, same } from "./data.ts";
import { dispatchPaths, dispatchStarted } from "./dispatch-files.ts";
import { readAnyStop, stoppingPath } from "./stopping-files.ts";
import type { FinalReference } from "./pack-format.ts";

export type { FinalReference };
type Rec = Readonly<Record<string, unknown>>;
const LAPSE_OUTCOME = "NOT_DISPATCHED_AUTHORITY_LAPSED";

/** The operation's final reference from verified replay, or undefined when it is not final for B2 (or is inconsistent). */
export function finalReference(state: ReplayState, operationId: string): FinalReference | undefined {
  const consumption = state.intentConsumptions.get(operationId), lapse = state.admissionLapses.get(operationId);
  if (consumption !== undefined && lapse !== undefined) return undefined; // replay forbids both; refuse rather than pick one
  if (consumption !== undefined) {
    const event = state.events[consumption.eventPosition];
    if (event === undefined || event.id !== consumption.eventId || event.type !== "TRANSACTION_INTENT_CONSUMED") return undefined;
    const d = event.data as Rec;
    if (d.intentId !== operationId || d.status !== "SUBMITTED") return undefined;
    return Object.freeze({ kind: "CONSUMPTION", eventId: event.id, position: consumption.eventPosition, status: "SUBMITTED" });
  }
  if (lapse !== undefined) {
    const position = lapse.position, eventId = lapse.eventId;
    if (!Number.isSafeInteger(position) || typeof eventId !== "string") return undefined;
    const event = state.events[position as number];
    if (event === undefined || event.id !== eventId || (event.data as Rec).intentId !== operationId) return undefined;
    const ok = event.type === "ADMISSION_LAPSE_RECORDED" || (event.type === "TRANSACTION_OUTCOME_RECORDED" && (event.data as Rec).status === LAPSE_OUTCOME);
    return ok ? Object.freeze({ kind: "ADMISSION_LAPSE", eventId, position: position as number }) : undefined;
  }
  return undefined;
}

/** A stored reference holds only when replay re-derives exactly it: same tag, event id, position (and status). */
export function checkFinalReference(state: ReplayState, operationId: string, reference: FinalReference): boolean {
  const current = finalReference(state, operationId);
  return current !== undefined && same(current as unknown, reference as unknown);
}

export type Eligibility =
  | Readonly<{ eligible: true; final: FinalReference; reportDigest: string | null }>
  | Readonly<{ eligible: false; reason: string }>;
const no = (reason: string): Eligibility => Object.freeze({ eligible: false, reason });

/** Whether one operation may be packed now. `historyId` is this history's id; nothing is written. */
export function eligibility(state: ReplayState, storage: string, operationId: string, historyId: string): Eligibility {
  const admission = state.intentAdmissions.get(operationId);
  if (admission === undefined) return no("NOT_ADMITTED");
  const final = finalReference(state, operationId);
  if (final === undefined) {
    const terminal = state.intentOutcomeStates.get(operationId)?.terminal as Rec | undefined;
    return no(terminal?.status === "FAILED" ? "SIMULATOR_FAILED" : "NOT_FINAL");
  }
  const paths = dispatchPaths(storage, operationId), permit = permitState(storage, operationId);
  if (permit !== "NONE" && permit !== "USED_SINGLE_LINK") return no(`PERMIT_${permit}`);
  if (final.kind === "CONSUMPTION") {
    if (dispatchStarted(stoppingPath(storage, operationId))) return no("MARKER_WITH_CONSUMPTION");
    const consumption = state.intentConsumptions.get(operationId)!;
    const result = (consumption.acknowledgment as Rec).result as Rec | undefined, digest = result?.reportDigest as Rec | undefined;
    if (result?.kind !== "REMOTE_SERVICE_REPORTED" || digest?.algorithm !== "sha256" || typeof digest.value !== "string") return no("NOT_A_REPORTED_CALL");
    let attempt: Rec, report: Rec;
    try { attempt = readPrivate<Rec>(paths.attempt); report = readPrivate<Rec>(paths.report); } catch { return no("FILES_UNREADABLE"); }
    if (report.version !== "irontrellis-mcp-response/1") return no("REPORT_INVALID");
    if (hash(report) !== digest.value) return no("REPORT_DIGEST_MISMATCH");
    if (report.attemptDigest !== hash(attempt) || !same(report.identity, attempt.identity)) return no("ATTEMPT_MISMATCH");
    return Object.freeze({ eligible: true, final, reportDigest: digest.value });
  }
  // ADMISSION_LAPSE: nothing was sent, so there is no attempt and no report.
  if (dispatchStarted(paths.attempt) || dispatchStarted(paths.report)) return no("LAPSE_WITH_ATTEMPT");
  if (dispatchStarted(stoppingPath(storage, operationId))) {
    let marker: Rec;
    try { marker = readAnyStop(storage, operationId) as unknown as Rec; } catch { return no("MARKER_INVALID"); }
    if (marker.historyId !== historyId || marker.admissionEventId !== admission.admissionEventId || !same(marker.admissionHead, admission.admissionHead))
      return no("MARKER_MISMATCH");
  }
  return Object.freeze({ eligible: true, final, reportDigest: null });
}

/** NONE, USED_SINGLE_LINK (packable), or why not: UNUSED (permit name present), BOTH_NAMES, LINKED, NOT_REGULAR. */
function permitState(storage: string, operationId: string): "NONE" | "USED_SINGLE_LINK" | "UNUSED" | "BOTH_NAMES" | "LINKED" | "NOT_REGULAR" {
  const stem = basename(dispatchPaths(storage, operationId).attempt).replace(/\.attempt\.json$/, "");
  const stat = (p: string) => { try { return lstatSync(p); } catch (e) { if (codeOf(e) === "ENOENT") return undefined; throw e; } };
  const permit = stat(join(storage, `${stem}.recovery-permit.json`)), used = stat(join(storage, `${stem}.recovery-used.json`));
  if (permit !== undefined && used !== undefined) return "BOTH_NAMES";
  if (permit !== undefined) return "UNUSED";
  if (used === undefined) return "NONE";
  if (!used.isFile()) return "NOT_REGULAR";
  return used.nlink === 1 ? "USED_SINGLE_LINK" : "LINKED";
}
