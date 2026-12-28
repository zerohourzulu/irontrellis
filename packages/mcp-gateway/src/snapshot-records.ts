/**
 * The loose records of a snapshot, compared with the signed history of the same snapshot (`irontrellis-mcp-ops verify`).
 *
 * The snapshot's list (snapshot.jsonl, or snapshot.json for /1) carries no signature: whoever changes a record file can
 * write a list that fits it. So a match with the list alone says nothing about a record. The history does: for an admitted
 * call it holds the digest of the terms (the arguments are part of them), the submission's identity and, once the reply
 * was recorded, the digest of the whole reply record. Every loose record those digests cover must agree with them;
 * a difference is SNAPSHOT_MISMATCH with the file's path. The digests are over the parsed value (data.ts hash), as the
 * gateway made them, never over the file's bytes: the stored spelling of a string can differ from the hashed one.
 *
 * What the history has no digest for is counted and named, not refused: a reply the history never recorded (an unknown
 * outcome), a record of a call that was not admitted, stop, permit and barrier records. So is a file a crash cut off, as long
 * as the history records no reply for its call, and a record that should be there and is not.
 */
import { closeHeld, inspectStat, openChildDirectory, readHeldFile, type Expected, type HeldDirectory } from "./anchored-walk.ts";
import { borrowCommandBuffers } from "./command-buffer-accounting.ts";
import { GatewayError, algorithmFor, checkAt, codeOf, hash, withFields, type HashAlgorithm } from "./data.ts";
import { checkDispatchRequest } from "./dispatch-files.ts";
import type { openCommonInspectHistoryFacts } from "./inspect-history-facts.ts";
import { parseStrictJson } from "./strict-json.ts";

type Facts = ReturnType<typeof openCommonInspectHistoryFacts>;
type Operation = ReturnType<Facts["recordReads"]>["rows"][number]["operation"];
type Rec = Readonly<Record<string, unknown>>;
/** One file line of the snapshot's list. */
export type ListedRecord = Readonly<{ path: string }> & Expected;
/** A count, its first paths, and how many paths are not shown. */
type Named = Readonly<{ count: number; paths: readonly string[]; notShown: number }>;
export type RecordComparison = Readonly<{
  /** Loose records that agree with the digests in the signed history. */
  compared: Readonly<{ attempts: number; replies: number; requests: number }>;
  /** Files of calls whose reply the history records that are neither loose nor packed here; replies are named first. */
  missing: Named & Readonly<{ replies: number }>;
  /** Files that are not whole, of calls without a recorded reply: what a crash leaves. */
  unreadable: Named;
  /** Records the history holds no digest for: replies are named first, then attempts and requests, then the rest. */
  notCompared: Named;
  /** Admitted gateway calls, still open, with no attempt here: not sent yet, or kept elsewhere. */
  callsWithoutRecord: number;
  /** Files of the record directory that belong to no call (the storage generation, markers). */
  otherFiles: Named;
}>;

const FILE_LIMIT = 131072, NAMED = 16, BATCH = 32;
const CALL_FILE = /^records\/([0-9a-f]{64})\.([^/]+)$/, BARRIER_FILE = /^records\/barriers\/[0-9a-f]{64}\/barrier-(?:0|[1-9][0-9]*)\.json$/, GATEWAY_CALL = /^mcp(?:-call)?:([0-9a-f]{64})$/;

/** Which paths a reader needs first when not all are shown: a reply (it may be one under another name), then what was sent. */
const rank = (path: string): 0 | 1 | 2 => path.endsWith(".report.json") ? 0 : path.endsWith(".attempt.json") || /\.request-[^/]*\.json$/.test(path) ? 1 : 2;
class NamedFiles {
  private readonly counts = [0, 0, 0] as [number, number, number]; private readonly paths: readonly string[][] = [[], [], []];
  add(path: string): void { const at = rank(path), paths = this.paths[at]!; this.counts[at] += 1; if (paths.length < NAMED) paths.push(path); }
  get replies(): number { return this.counts[0]; }
  view(): Named {
    const count = this.counts[0] + this.counts[1] + this.counts[2], paths = this.paths.flat().slice(0, NAMED);
    return Object.freeze({ count, paths: Object.freeze(paths), notShown: count - paths.length });
  }
}
/** The sentence beside the status when a record was only counted. The status alone would read as "every record was compared". */
export function recordsNote({ missing, unreadable, notCompared }: RecordComparison): Readonly<{ note?: string }> {
  if (missing.count + unreadable.count + notCompared.count === 0) return {};
  const replies = missing.replies === 0 ? "" : missing.replies === 1 ? " 1 recorded reply has no file." : ` ${missing.replies} recorded replies have no file.`;
  return { note: `Some call records were only counted, not compared with the history: see records.${replies}` };
}
const isRecord = (value: unknown): value is Rec => value !== null && typeof value === "object" && !Array.isArray(value);
/** The digest of a value, or undefined when it is outside the bounds every recorded value was hashed in. */
const digestOf = (value: unknown, algorithm: HashAlgorithm = "sha256"): string | undefined => { try { return hash(value, algorithm); } catch { return undefined; } };
/** The parsed value of a file's bytes, or undefined when they are not one whole JSON value. The bounds are hash()'s or wider. */
function valueOf(bytes: Uint8Array): unknown {
  const release = borrowCommandBuffers([bytes]);
  try { return parseStrictJson(bytes, { maxBytes: FILE_LIMIT, maxDepth: 32, maxNodes: 32768 }); } catch { return undefined; } finally { release(); }
}
/** Whether the held directory has an entry of this name: metadata only, one name at a time, no link followed. */
const present = (directory: HeldDirectory, name: string): boolean => {
  try { inspectStat(directory, name); return true; } catch (error) { if (codeOf(error) === "ENOENT") return false; throw error; }
};
const mismatch = (path: string, what: string): GatewayError => withFields(new GatewayError("SNAPSHOT_MISMATCH", false, what), { path });

/** A loose file next to a packed copy of it: both must hold the same value. */
export function checkLooseCopy(records: HeldDirectory, name: string, packed: Uint8Array): void {
  const parts = name.split("/"), file = parts.pop()!, opened: HeldDirectory[] = [];
  try {
    let at = records;
    for (const part of parts) { if (!present(at, part)) return; at = openChildDirectory(at, part); opened.push(at); }
    if (!present(at, file)) return;
    const loose = readHeldFile(at, file, FILE_LIMIT);
    if (Buffer.compare(loose, packed) === 0) return;
    const digest = digestOf(valueOf(loose));
    checkAt(digest !== undefined && digest === digestOf(valueOf(packed)), "SNAPSHOT_MISMATCH", { path: `records/${name}` }, "a loose record is not the same as its packed copy");
  } finally { for (const directory of opened.reverse()) closeHeld(directory); }
}

/** What the history records for these calls. A stem is at most one gateway call: a job (mcp:) or a recorded call (mcp-call:). */
function operationsOf(facts: Facts, stems: readonly string[]): ReadonlyMap<string, Operation> {
  const batch = facts.recordReads(stems.flatMap((stem) => [{ operationId: `mcp:${stem}`, packedItem: null }, { operationId: `mcp-call:${stem}`, packedItem: null }]));
  if (!facts.issued(batch) || batch.rows.length !== stems.length * 2) throw new GatewayError("SNAPSHOT_INVALID", false, "record-read batch does not match the verified history", "EVIDENCE_INVALID");
  const found = new Map<string, Operation>();
  for (const row of batch.rows) if (row.operation.admission !== undefined) found.set(GATEWAY_CALL.exec(row.selector.operationId)![1]!, row.operation);
  return found;
}
const recordedReply = (operation: Operation): string | undefined => {
  const result = operation.consumption?.acknowledgment.result;
  return result?.kind === "REMOTE_SERVICE_REPORTED" && result.reportDigest?.algorithm === "sha256" ? result.reportDigest.value : undefined;
};

/**
 * Compare every listed loose record with the history. Each file is read again as exactly the bytes its list line names
 * (readHeldFile with the line's size and digest), so the file judged here is the file the first pass checked.
 */
export function compareLooseRecords(facts: Facts, records: HeldDirectory, listed: Iterable<ListedRecord>, packedCalls: ReadonlySet<string>): RecordComparison {
  // SHA-256 for an irontrellis domain, Keccak-256 for the older one. A migrated history can hold calls of both, so either fits.
  const domainAlgorithm = algorithmFor(facts.fullIdentity().domain), algorithms: readonly HashAlgorithm[] = [domainAlgorithm, domainAlgorithm === "sha256" ? "keccak256" : "sha256"];
  const termsAlgorithm = (value: unknown, terms: string): HashAlgorithm | undefined => algorithms.find((algorithm) => digestOf(value, algorithm) === terms);
  const notCompared = new NamedFiles(), unreadable = new NamedFiles(), missing = new NamedFiles(), otherFiles = new NamedFiles(), compared = { attempts: 0, replies: 0, requests: 0 };
  let callsWithoutRecord = 0;

  const judgeCall = (stem: string, operation: Operation | undefined, files: ReadonlyMap<string, ListedRecord>): void => {
    const admission = operation?.admission, terms = operation?.declaration?.data.termsCommitment, reply = operation === undefined ? undefined : recordedReply(operation);
    const read = (row: ListedRecord, name: string): unknown => valueOf(readHeldFile(records, name, FILE_LIMIT, row));
    // Both records carry the identity the admission recorded for the submission.
    const sameIdentity = (value: Rec): boolean => isRecord(value.identity) && value.identity.idempotencyKey === admission!.adapterIdentity.idempotencyKey &&
      value.identity.submissionFingerprint === admission!.adapterIdentity.submissionFingerprint;
    // A file that is not whole: a crash can leave one, but never of a call whose reply was recorded (both were synced before).
    const broken = (path: string): void => {
      if (reply !== undefined) throw mismatch(path, "a kept record of a call with a recorded reply can't be read");
      unreadable.add(path);
    };
    for (const [rest, row] of files) {
      const path = row.path, name = `${stem}.${rest}`;
      if (admission === undefined) { notCompared.add(path); continue; }
      if (rest === "attempt.json") {
        const attempt = read(row, name);
        if (attempt === undefined) { broken(path); continue; }
        if (typeof terms !== "string") { notCompared.add(path); continue; }
        if (!isRecord(attempt) || Object.keys(attempt).length !== 3 || attempt.version !== "irontrellis-mcp-attempt/1" || termsAlgorithm(attempt.terms, terms) === undefined)
          throw mismatch(path, "the kept arguments of a call are not the ones the signed history admitted");
        if (!sameIdentity(attempt)) throw mismatch(path, "a kept attempt does not carry the identity the signed history admitted");
        compared.attempts += 1;
      } else if (rest === "report.json") {
        const report = read(row, name);
        if (report === undefined) { broken(path); continue; }
        if (reply !== undefined && digestOf(report) !== reply) throw mismatch(path, "a kept reply is not the one the signed history recorded");
        // The reply names its attempt and carries the same identity, also when the history never recorded the reply.
        const attempt = present(records, `${stem}.attempt.json`) ? valueOf(readHeldFile(records, `${stem}.attempt.json`, FILE_LIMIT, files.get("attempt.json"))) : undefined;
        if (!isRecord(report) || report.version !== "irontrellis-mcp-response/1" || !sameIdentity(report) || (attempt !== undefined && report.attemptDigest !== digestOf(attempt)))
          throw mismatch(path, "a kept reply does not belong to the attempt and the admission of its call");
        if (reply === undefined) notCompared.add(path); else compared.replies += 1;
      } else if (typeof terms === "string" && rest === `request-${terms.slice(2)}.json`) {
        const request = read(row, name), operationId = operation!.intentId;
        if (request === undefined) { broken(path); continue; }
        try { checkDispatchRequest(request, operationId, terms, termsAlgorithm(isRecord(request) ? request.terms : undefined, terms) ?? domainAlgorithm); } catch { throw mismatch(path, "the kept request of a call is not the one the signed history admitted"); }
        compared.requests += 1;
      } else notCompared.add(path);
    }
  };
  let batch = new Map<string, Map<string, ListedRecord>>();
  const judgeBatch = (): void => {
    if (batch.size === 0) return;
    const operations = operationsOf(facts, [...batch.keys()]);
    for (const [stem, files] of batch) judgeCall(stem, operations.get(stem), files);
    batch = new Map();
  };
  for (const row of listed) {
    const match = CALL_FILE.exec(row.path);
    if (match === null) { if (BARRIER_FILE.test(row.path)) notCompared.add(row.path); else otherFiles.add(row.path); continue; }
    const [, stem, rest] = match as unknown as [string, string, string];
    if (!batch.has(stem)) { if (batch.size === BATCH) judgeBatch(); batch.set(stem, new Map()); }
    batch.get(stem)!.set(rest, row);
  }
  judgeBatch();

  // The other direction: calls the history admitted whose files are not here.
  let absent: string[] = [];
  const judgeAbsent = (): void => {
    if (absent.length === 0) return;
    const operations = operationsOf(facts, absent);
    for (const stem of absent) {
      const operation = operations.get(stem)!;
      if (recordedReply(operation) !== undefined) {
        for (const name of [`${stem}.attempt.json`, `${stem}.report.json`]) if (!present(records, name)) missing.add(`records/${name}`);
      } else if (operation.lapse === undefined && !present(records, `${stem}.attempt.json`)) callsWithoutRecord += 1;
    }
    absent = [];
  };
  for (let after: string | null = null; ;) {
    const page: ReturnType<Facts["admittedCalls"]> = facts.admittedCalls({ after, limit: 4096 });
    for (const { operationId } of page.rows) {
      const stem = GATEWAY_CALL.exec(operationId)?.[1];
      if (stem === undefined || packedCalls.has(operationId) || (present(records, `${stem}.attempt.json`) && present(records, `${stem}.report.json`))) continue;
      absent.push(stem);
      if (absent.length === BATCH) judgeAbsent();
    }
    if (page.next === null) break;
    after = page.next;
  }
  judgeAbsent();
  return Object.freeze({
    compared: Object.freeze(compared), missing: Object.freeze({ replies: missing.replies, ...missing.view() }), unreadable: unreadable.view(), notCompared: notCompared.view(),
    callsWithoutRecord, otherFiles: otherFiles.view(),
  });
}
