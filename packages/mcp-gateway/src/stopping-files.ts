/**
 * Private local STOPPING records. These are not signed history or evidence
 * about a provider. Creation requires the caller to hold the same history
 * writer lock as dispatch and to have checked replay evidence under that lock.
 */
import { unlinkSync } from "node:fs";
import { basename, join } from "node:path";
import { isIdentifier, type ContentHash, type HistoryHead } from "@ramex-labs/irontrellis";
import { check, codeOf, data, durableCreate, exact, privateDirectory, readPrivate, same, syncDirectory, syncPrivateFileAndDirectory } from "./data.ts";
import { dispatchPaths, dispatchStarted, type AttemptPresent } from "./dispatch-files.ts";

export type StoppingLapse = Readonly<{ cause: "REVOKED" | "EXPIRED"; authorityId: string }> |
  Readonly<{ cause: "FENCED" }> | Readonly<{ cause: "OTHER"; code: string }>;
export type StoppingRecord = Readonly<{
  version: "irontrellis-mcp-stopping/2"; operationId: string; historyId: ContentHash;
  admissionEventId: string; admissionHead: HistoryHead; lapses: readonly StoppingLapse[];
}>;
/** No authority lapse is asserted by this local marker. */
export type AmbiguousStop = Readonly<{
  version: "irontrellis-mcp-ambiguous/1"; operationId: string; historyId: ContentHash;
  admissionEventId: string; admissionHead: HistoryHead; reason: "ACCOUNTING_OR_AUTHORITY_UNAVAILABLE";
}>;
const isHash = (v: unknown): v is ContentHash => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const u53 = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const denialCodes = new Set(["DOMAIN_MISMATCH", "POLICY_MISMATCH", "INVALID_REQUEST", "INVALID_AMOUNT", "INVALID_DELEGATION", "AGENT_INACTIVE",
  "SESSION_NOT_FOUND", "SESSION_EXPIRED", "SESSION_CREDENTIAL_REQUIRED", "SESSION_CREDENTIAL_INVALID", "SESSION_FENCED", "STALE_EPOCH",
  "ROLE_TENURE_NOT_CURRENT", "INTENT_REQUIRED", "INTENT_NOT_DECLARED", "INTENT_MISMATCH", "INTENT_REPLAY", "NONCE_ALREADY_ADMITTED",
  "PROHIBITED", "REVOKED", "NOT_YET_VALID", "EXPIRED", "MISSING_INTERSECTION", "ACTION_NOT_ALLOWED", "RESOURCE_NOT_ALLOWED",
  "AMOUNT_REQUIRED", "AMOUNT_EXCEEDED", "CUMULATIVE_AMOUNT_EXCEEDED", "TRANSACTION_COUNT_EXCEEDED", "NO_AUTHORITY",
  "BUDGET_PER_OPERATION_EXCEEDED", "BUDGET_COUNT_EXCEEDED", "BUDGET_AMOUNT_EXCEEDED", "BUDGET_PERIOD_UNDEFINED", "BUDGET_SET_TOO_LARGE", "AMOUNT_OVERFLOW"]);
function validate(value: unknown): StoppingRecord {
  const r = data<StoppingRecord>(value);
  exact(r, ["version", "operationId", "historyId", "admissionEventId", "admissionHead", "lapses"]);
  exact(r.admissionHead, ["hash", "position", "canonicalTime"]);
  check(r.version === "irontrellis-mcp-stopping/2" && isHash(r.historyId) && isHash(r.admissionHead.hash) &&
    u53(r.admissionHead.position) && u53(r.admissionHead.canonicalTime) && isIdentifier(r.admissionEventId), "ADMISSION_MISMATCH");
  dispatchPaths("/tmp", r.operationId); // Validates the operation-id grammar; no path is touched.
  check(Array.isArray(r.lapses) && r.lapses.length > 0, "ADMISSION_MISMATCH");
  let phase = 0, previous: string | undefined;
  const pairs = new Set<string>();
  for (const item of r.lapses) {
    if (item.cause === "REVOKED" || item.cause === "EXPIRED") {
      exact(item, ["cause", "authorityId"]);
      check(isIdentifier(item.authorityId) && phase === 0 &&
        (previous === undefined || Buffer.compare(Buffer.from(previous, "utf8"), Buffer.from(item.authorityId, "utf8")) <= 0), "ADMISSION_MISMATCH");
      const pair = `${item.authorityId}\u0000${item.cause}`;
      check(!pairs.has(pair), "ADMISSION_MISMATCH"); pairs.add(pair); previous = item.authorityId;
    } else if (item.cause === "FENCED") {
      exact(item, ["cause"]); check(phase === 0, "ADMISSION_MISMATCH"); phase = 1;
    } else if (item.cause === "OTHER") {
      exact(item, ["cause", "code"]); check(phase < 2 && denialCodes.has(item.code), "ADMISSION_MISMATCH"); phase = 2;
    } else check(false, "ADMISSION_MISMATCH");
  }
  return r;
}
export function stoppingPath(storage: string, operationId: string): string {
  const attempt = dispatchPaths(storage, operationId).attempt;
  return join(storage, basename(attempt).replace(/\.attempt\.json$/, ".stopping.json"));
}
/** Any entry, including malformed, old-version or linked entries, blocks dispatch. */
export function stoppingExists(storage: string, operationId: string): boolean {
  privateDirectory(storage);
  return dispatchStarted(stoppingPath(storage, operationId));
}
function validateAmbiguous(value: unknown): AmbiguousStop {
  const r = data<AmbiguousStop>(value);
  exact(r, ["version", "operationId", "historyId", "admissionEventId", "admissionHead", "reason"]);
  exact(r.admissionHead, ["hash", "position", "canonicalTime"]);
  check(r.version === "irontrellis-mcp-ambiguous/1" && r.reason === "ACCOUNTING_OR_AUTHORITY_UNAVAILABLE" &&
    isHash(r.historyId) && isHash(r.admissionHead.hash) && u53(r.admissionHead.position) &&
    u53(r.admissionHead.canonicalTime) && isIdentifier(r.admissionEventId), "ADMISSION_MISMATCH");
  dispatchPaths("/tmp", r.operationId);
  return r;
}
/** All callers must hold the same writer lock used for dispatch. */
export function createAmbiguousStop(storage: string, input: AmbiguousStop, present: AttemptPresent): AmbiguousStop {
  privateDirectory(storage);
  const record = validateAmbiguous(input), path = stoppingPath(storage, record.operationId);
  check(!present(record.operationId), "DISPATCH_STARTED");
  let existed = false;
  try { durableCreate(path, record); } catch (error) { if (codeOf(error) !== "EEXIST") throw error; existed = true; }
  const existing = validateAmbiguous(readPrivate(path));
  check(same(existing, record), "ADMISSION_MISMATCH");
  if (existed) { syncPrivateFileAndDirectory(path); check(same(validateAmbiguous(readPrivate(path)), record), "ADMISSION_MISMATCH"); }
  return existing;
}
export function readAmbiguousStop(storage: string, operationId: string): AmbiguousStop {
  privateDirectory(storage);
  const record = validateAmbiguous(readPrivate(stoppingPath(storage, operationId)));
  check(record.operationId === operationId, "ADMISSION_MISMATCH");
  return record;
}
export function readAnyStop(storage: string, operationId: string): StoppingRecord | AmbiguousStop {
  privateDirectory(storage);
  return checkStopRecord(readPrivate(stoppingPath(storage, operationId)), operationId);
}
/** A stop marker's checks on a parsed value (either version), for this operation: a live file or a packed member (B3 §5.1). */
export function checkStopRecord(value: unknown, operationId: string): StoppingRecord | AmbiguousStop {
  const record = (value as { version?: unknown } | null)?.version === "irontrellis-mcp-ambiguous/1" ? validateAmbiguous(value) : validate(value);
  check(record.operationId === operationId, "ADMISSION_MISMATCH");
  return record;
}
/** Caller revalidated the current head and absence of dispatch under the writer lock. */
export function clearAmbiguousStop(storage: string, input: AmbiguousStop, present: AttemptPresent): void {
  privateDirectory(storage);
  const record = validateAmbiguous(input), path = stoppingPath(storage, record.operationId);
  check(!present(record.operationId), "DISPATCH_STARTED");
  check(same(validateAmbiguous(readPrivate(path)), record), "ADMISSION_MISMATCH");
  unlinkSync(path);
  syncDirectory(storage);
}
/** Read and validate the private marker without changing it. */
export function readStopping(storage: string, operationId: string): StoppingRecord {
  privateDirectory(storage);
  const marker = validate(readPrivate(stoppingPath(storage, operationId)));
  check(marker.operationId === operationId, "ADMISSION_MISMATCH");
  return marker;
}
/** Caller holds the history writer lock and has checked the authoritative history. */
export function createStopping(storage: string, input: StoppingRecord, present: AttemptPresent): StoppingRecord {
  privateDirectory(storage);
  const record = validate(input), path = stoppingPath(storage, record.operationId);
  check(!present(record.operationId), "DISPATCH_STARTED");
  let existed = false;
  try { durableCreate(path, record); } catch (error) { if (codeOf(error) !== "EEXIST") throw error; existed = true; }
  const existing = validate(readPrivate(path));
  check(same(existing, record), "ADMISSION_MISMATCH");
  if (existed) {
    syncPrivateFileAndDirectory(path);
    check(same(validate(readPrivate(path)), record), "ADMISSION_MISMATCH");
  }
  return existing;
}
/** Under the writer lock, retain a prior stop bound to the same admission even if more lapse facts have since appeared. */
export function ensureBoundStopping(storage: string, input: StoppingRecord, present: AttemptPresent): StoppingRecord | AmbiguousStop {
  privateDirectory(storage);
  const expected = validate(input), path = stoppingPath(storage, expected.operationId);
  check(!present(expected.operationId), "DISPATCH_STARTED");
  if (!stoppingExists(storage, expected.operationId)) return createStopping(storage, expected, present);
  const existing = readAnyStop(storage, expected.operationId);
  check(existing.operationId === expected.operationId && existing.historyId === expected.historyId &&
    existing.admissionEventId === expected.admissionEventId && same(existing.admissionHead, expected.admissionHead), "ADMISSION_MISMATCH");
  syncPrivateFileAndDirectory(path);
  check(same(readAnyStop(storage, expected.operationId), existing), "ADMISSION_MISMATCH");
  return existing;
}
/** Caller holds the history writer lock and has durably appended the matching closure. */
export function clearRecordedStopping(storage: string, input: StoppingRecord, present: AttemptPresent): void {
  privateDirectory(storage);
  const expected = validate(input), path = stoppingPath(storage, expected.operationId);
  check(!present(expected.operationId), "DISPATCH_STARTED");
  check(same(validate(readPrivate(path)), expected), "ADMISSION_MISMATCH");
  unlinkSync(path);
  syncDirectory(storage);
}
