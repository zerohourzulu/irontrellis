/**
 * Anchoring (docs/HISTORY-FORMAT.md §10): an anchor target receives a signed
 * head attestation and returns a receipt; the receipt is recorded in the
 * history itself as an `ANCHOR_RECORDED` event, so later verification can show
 * that the anchored head is a prefix of the current history. Targets shipped:
 * the local anchor log (`<history>.anchors`, append-only, the offline fallback
 * that `verify()` always reads) and a Sigstore Rekor v2 (rekor-tiles) client (rekor.ts).
 * No target touches the network unless it is called; `fetch` is injectable so
 * tests never do.
 *
 * An anchor is evidence about a head, nothing more: whatever its receipt
 * holds, it never binds, unbinds or re-policies a remote witness. Remote
 * witnesses (the rollback defence, docs/WITNESS.md) are bound only by the
 * owner-signed `WITNESSES_BOUND` / `WITNESSES_UNBOUND` events.
 */
import { createHash, randomBytes, type KeyObject } from "node:crypto";
import { closeSync, fsyncSync } from "node:fs";
import { openRegularFileForAppendSync, readRegularFileSync, writeAllSync } from "./platform.ts";
import { basename, resolve } from "node:path";
import { CanonicalError, captureValue, isU53 } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { entityRuntime } from "./entity-runtime-registry.ts";
import { PlannedRootTable } from "./planned-root-table.ts";
import { isFormat2, isTrellis, LEGACY_FORMAT } from "./events.ts";
import { projectionHeadAt, rootAt } from "./state-records.ts";
import { hashCanonical } from "./hash.ts";
import { consistencyProofFromTiles, httpTileFetcher, REKOR_V2_READ_PREFIX, verifyConsistency, type TileFetcher, type TileFetchLike } from "./rekor-tiles.ts";
import { verifyCosignatures, type RekorWitnessKey } from "./rekor-witness.ts";
import { TIMESTAMP_MAX_BYTES, timeStampRequest, tokenOfResponse, verifyTimeStampToken, type PinnedTsa } from "./rfc3161.ts";
import { freshRekorPublisherKey, guardRekorUrl, hashedRekordV2Request, publisherSpkiOf, REKOR_PUBLISHER_SCHEME, REKOR_V2_RECEIPT_VERSION, rekorArtifactOf, rekorReceiptFormat, verifyCheckpointNote, verifyRekorReceipt, type RekorLogKey, type RekorReceiptReport, type RekorVerifyInput } from "./rekor.ts";
import { attestHead, signControlEvent, verifyHeadAttestation, type Signer } from "./signer.ts";
import { ownerKeysAt } from "./owner-keys.ts";
import { attestationOutcome, committedWithFinding, type PostAppendOutcome } from "./post-append.ts";
import type { HeadAttestation, HistoryStore, PinnedHead } from "./store.ts";
import type { RemoteWitnessReport, RemoteWitnessStatus } from "./witness-session.ts";
import type { AuthorizationDomain, CanonicalEvent, ContentHash, HashAlgorithm, HistoryFormat, HistoryHead, OwnerKey, ReplayState, U53 } from "./types.ts";

export type AnchorKind = "local" | "rekor" | "custom";
/**
 * What an anchor target needs to reconstruct the signed hash and the signing
 * key (an attestation carries neither). `ownerKeysAt` gives the owner keys in
 * force at a head position (owner key rotation, format 1): an attestation of
 * the head at position p must be signed by one of `ownerKeysAt(p)`. Without it,
 * `ownerKeys` stands for every position (enough for a history whose owner keys
 * never rotated). `anchorContextOf(state)` builds both from a replay state.
 */
export type AnchorContext = Readonly<{
  domain: AuthorizationDomain;
  algorithm: HashAlgorithm;
  ownerKeys: readonly OwnerKey[];
  ownerKeysAt?: (position: number) => readonly OwnerKey[];
}>;

/** The anchor context of a replayed history: its domain, hash algorithm, current owner keys and the keys in force at each position. */
export function anchorContextOf(state: ReplayState): AnchorContext {
  return Object.freeze({
    domain: state.genesis.domain, algorithm: state.hashAlgorithm, ownerKeys: ownerKeysAt(state, state.head.position + 1),
    ownerKeysAt: (position: number) => ownerKeysAt(state, position),
  });
}

/**
 * Addendum A-20: a format-2 attestation's `stateRoot`/`projectionHead` against the history's own at `position` (the
 * attestation already verified and `head` a prefix). `false` for other formats and for positions whose root the state
 * does not hold (a resumed state before its snapshot: the full replay of `verify()` holds every root).
 */
export const attestedRootMismatch = (attestation: unknown, state: ReplayState, position: number, plan?: PlannedRootTable): boolean => {
  if (!isFormat2(state.format)) return false;
  const a = attestation as { version?: unknown; stateRoot?: unknown; projectionHead?: unknown };
  if (a.version !== "irontrellis-head-attestation/2") return false;
  if (plan && !plan.hasPlan(position)) {
    throw new EngineError("READ_UNAVAILABLE", "attested state root was not planned", { reason: "PROJECTION_UNSUPPORTED", field: "stateRoots" });
  }
  const root = rootAt(state, position);
  if (root === undefined) return false;
  return root !== a.stateRoot || projectionHeadAt(state, position) !== a.projectionHead;
};
/** The owner keys a context accepts for an attestation of the head at `position`. */
export function contextKeysAt(context: AnchorContext, position: unknown): readonly OwnerKey[] {
  if (context.ownerKeysAt === undefined) return context.ownerKeys;
  return isU53(position) ? context.ownerKeysAt(position) : [];
}
/** `verifyHeadAttestation` against the keys `context` accepts at the attested head's position. */
const verifyInContext = (attestation: unknown, context: AnchorContext): boolean =>
  verifyHeadAttestation(attestation, context.domain, contextKeysAt(context, ((attestation as { head?: { position?: unknown } } | null)?.head)?.position), context.algorithm);
export type Receipt = Readonly<Record<string, unknown>>;
/** One head attestation an anchor log holds. */
export type AnchorLogEntry = Readonly<{ attestation: HeadAttestation; receivedAt?: U53 }>;
/** Private inspect sequence needs only ordered traversal/find/length; ordinary readonly arrays satisfy it. */
export interface AnchorEntrySequence extends Iterable<AnchorLogEntry> {
  readonly length: number;
  find(predicate: (entry: AnchorLogEntry) => boolean): AnchorLogEntry | undefined;
}
export type AnchorTarget = Readonly<{
  kind: AnchorKind;
  name: string;
  submit(attestation: HeadAttestation, context?: AnchorContext): Promise<Receipt>;
  verify?(attestation: HeadAttestation, receipt: Receipt, context?: AnchorContext): Promise<boolean>;
  /** Where the target keeps what it received (the local anchor log: its file, absolute); verify() consults each location once. */
  location?: string;
  /**
   * Every head attestation the target holds, oldest first, read synchronously
   * (the local anchor log reads its file). `undefined` when it holds nothing (no
   * log yet). Throws when the log exists but cannot be read or parsed.
   * `verify()` needs this to compare the log against the history; a target
   * with `entries()` is an anchor log.
   */
  entries?(): AnchorEntrySequence | undefined;
}>;
/** A head an anchor log holds, as `verify()` judged it against the history. */
export type AnchorLogHead = Readonly<{
  /** The anchor log's name (`ANCHOR_KIND_NAMES`, as `ANCHOR_RECORDED.data.anchor` records it). */
  log: string;
  location?: string;
  head: HistoryHead;
  keyId: string;
  receivedAt?: U53;
  /**
   * PREFIX_OK: signed by an owner key in force at its position and a prefix of the file.
   * NEWER_THAN_FILE: its position is past the file's head (events were removed).
   * NOT_A_PREFIX: the file holds another event history at that position (rewritten or replaced).
   * SIGNATURE_INVALID: not signed by an owner key of this history in force at its position (`ownerKeysAt`).
   * STATE_ROOT_MISMATCH (format 2, addendum A-20): a valid owner signature over a `stateRoot`/`projectionHead` that is not
   * the history's at that position — evidence of owner-key misuse.
   */
  status: "PREFIX_OK" | "NEWER_THAN_FILE" | "NOT_A_PREFIX" | "SIGNATURE_INVALID" | "STATE_ROOT_MISMATCH";
}>;
/**
 * The anchor logs' verdict. OK: at least one head held, all PREFIX_OK. NONE: no
 * anchor log holds anything (informational). ROLLBACK: a held head is newer than
 * the file or not a prefix of it. INVALID: a held head is not owner-signed.
 * UNREADABLE: an anchor log exists but cannot be read or parsed. MISSING: the
 * history records a local anchor whose log was not found. NOT_APPLICABLE:
 * legacy history (anchoring needs format 1). The finding codes are
 * `ANCHOR_LOG_*` (ANCHOR_LOG_ROLLBACK, …); remote witness findings are
 * `REMOTE_WITNESS_*`.
 */
export type AnchorLogStatus = "OK" | "NONE" | "ROLLBACK" | "INVALID" | "UNREADABLE" | "MISSING" | "NOT_APPLICABLE";
export type VerifyOptions = Readonly<{
  /**
   * Accept a format-1 history whose head is not owner-pinned: a missing pin
   * file, or a pin without an owner attestation, is then a note instead of a
   * failure. Defaults to the store's own `allowUnpinned` option.
   */
  allowUnpinned?: boolean;
  /**
   * Anchor logs to consult besides the local log `<history>.anchors` (always
   * consulted when it exists). Each must implement `entries()`.
   */
  anchorLogs?: readonly AnchorTarget[];
}>;
export type PinnedHeadStatus = "MATCHES" | "AHEAD" | "ROLLBACK" | "UNPINNED" | "MISSING" | "MALFORMED";
export type VerificationReport = Readonly<{
  /** True iff `failures` is empty. Callers need not interpret the other fields to decide. */
  ok: boolean;
  /**
   * Each failure as `CODE: explanation` (codes: PIN_ROLLBACK, PIN_MISSING, PIN_MALFORMED, PIN_ATTESTATION_MISSING, PIN_ATTESTATION_INVALID, ANCHOR_MISMATCH, ANCHOR_LOG_ROLLBACK, ANCHOR_LOG_INVALID, ANCHOR_LOG_UNREADABLE, ANCHOR_LOG_MISSING;
   * remote witnesses: REMOTE_WITNESS_ROLLBACK, REMOTE_WITNESS_SPLIT_VIEW, REMOTE_WITNESS_INVALID, REMOTE_WITNESS_UNREACHABLE).
   * Notes add ANCHOR_LOG_NONE, ANCHOR_LOG_IGNORED, UNWITNESSED_TAIL, REMOTE_WITNESS_NOT_CONSULTED, REMOTE_WITNESS_UNREGISTERED, REMOTE_WITNESS_UNREACHABLE (when accepted) and
   * REMOTE_WITNESS_EQUIVOCATION_RECORDED n (a witness recorded conflicting owner-signed heads for the history: see EQUIVOCATION_WARNING).
   */
  failures: readonly string[];
  /** Informational findings that do not fail verification (same `CODE: explanation` shape). */
  notes: readonly string[];
  path: string;
  format: HistoryFormat | undefined;
  head: HistoryHead | undefined;
  eventCount: U53;
  chain: "OK";
  pinnedHead?: PinnedHead;
  /**
   * MATCHES / AHEAD (the file is longer than the pin, normal between pins): fine.
   * ROLLBACK: the file does not contain the pinned head. MALFORMED: the pin file
   * cannot be parsed. MISSING: a format-1 history with events after genesis has
   * no pin file (a failure unless `allowUnpinned`). UNPINNED: no pin and none is
   * required (legacy files predate pinning; empty or genesis-only histories).
   */
  pinnedHeadStatus: PinnedHeadStatus;
  /** Format 1 with a pin: whether the pin carries an owner attestation that verifies (MISSING/INVALID fail verification). */
  pinnedAttestation?: "VERIFIED" | "INVALID" | "MISSING";
  /** The head the pin's verified attestation covers (it trails the pin when the last writers had no owner key). */
  attestedHead?: HistoryHead;
  /** Format 2 (SPEC §7.5): `rootAt(head.position)` and the projection head at the head (`null` with the projection off). */
  stateRoot?: ContentHash;
  projectionHead?: ContentHash | null;
  /** Format 2, when the handle opened in `CHECKPOINT_RESUME` mode: the snapshot was used, found stale (replayed in full, rebuilt) or absent. */
  snapshot?: "USED" | "STALE" | "NONE";
  /** Set when a rollback was accepted (`acceptRollback`) and the pin still records it. */
  rollbackAcceptedAt?: U53;
  previousPin?: PinnedHead;
  anchors: readonly Readonly<{ head: HistoryHead; anchor: string; eventId: string; status: "PREFIX_OK" | "MISMATCH" }>[];
  anchorLogStatus: AnchorLogStatus;
  anchorLogHeads: readonly AnchorLogHead[];
  controlSignatures: "VERIFIED" | "NOT_APPLICABLE";
  /**
   * Remote witnesses (formats 1 and 2, when configured or bound): OK, ROLLBACK,
   * SPLIT_VIEW, INVALID, UNREACHABLE, or NOT_CONSULTED (the
   * synchronous `verify()` does not ask them; `verifyWithWitnesses` does).
   */
  remoteWitnessStatus?: RemoteWitnessStatus;
  /** Per remote witness, as `verifyWithWitnesses` judged it. */
  remoteWitnesses?: readonly RemoteWitnessReport[];
}>;

/** The `ANCHOR_RECORDED.data.anchor` literal recorded for each anchor kind (events.ts ANCHOR_NAMES). */
export const ANCHOR_KIND_NAMES: Readonly<Record<AnchorKind, string>> = Object.freeze({ local: "local-head-file", rekor: "rekor-v2", custom: "custom" });
export const MAX_RECEIPT_BYTES = 65_536;

type FetchInit = Readonly<{ method: string; headers: Readonly<Record<string, string>>; body: string; redirect?: "error"; signal?: AbortSignal }>;
type FetchLike = (url: string, init: FetchInit) => Promise<Readonly<{
  ok: boolean; status: number; text(): Promise<string>;
  /** As fetch's Response has them: a body stream (read with a cap when present), and whether a redirect was followed. */
  body?: ReadableStream<Uint8Array> | null; redirected?: boolean; url?: string;
}>>;
const defaultFetch: FetchLike = (url, init) => globalThis.fetch(url, init);
/** The most a Rekor answer may hold before it is parsed; a larger one is refused while it streams. */
export const REKOR_RESPONSE_MAX_BYTES = 1024 * 1024;
/** How long a Rekor submission may take, the answer's body included (Sigstore's clients wait at least 20 s). */
export const REKOR_REQUEST_TIMEOUT_MS = 30_000;
/** The answer's bytes, read with a byte cap: from the body stream when there is one, else from arrayBuffer() (then checked). */
async function boundedAnswerBytes(response: Awaited<ReturnType<FetchLike>>, max: number, where: string): Promise<Uint8Array> {
  const body = response.body;
  if (body !== undefined && body !== null && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) { await reader.cancel().catch(() => {}); throw new Error(`${where} answered more than ${max} bytes`); }
      chunks.push(value);
    }
    return Buffer.concat(chunks, total);
  }
  const bytes = new Uint8Array(await (response as unknown as { arrayBuffer: () => Promise<ArrayBuffer> }).arrayBuffer());
  if (bytes.length > max) throw new Error(`${where} answered more than ${max} bytes`);
  return bytes;
}
/** The answer's text, read with a byte cap: from the body stream when there is one, else from text() (then checked). */
export async function boundedAnswer(response: Awaited<ReturnType<FetchLike>>, max: number, where: string): Promise<string> {
  const tooLarge = (): EngineError => new EngineError("ANCHOR_RECEIPT_INVALID", `rekor ${where} answered more than ${max} bytes; refused before parsing`, { reason: "TOO_LARGE", limit: max });
  const body = response.body;
  if (body !== undefined && body !== null && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) { await reader.cancel().catch(() => {}); throw tooLarge(); }
      chunks.push(value);
    }
    return Buffer.concat(chunks, total).toString("utf8");
  }
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > max) throw tooLarge();
  return text;
}
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

/** A receipt is a bounded plain protocol record (≤ 64 KiB canonical), so it can live inside an event. */
export function boundedReceipt(receipt: unknown): Receipt {
  if (!isRecord(receipt)) throw new EngineError("RECEIPT_INVALID", "an anchor receipt must be a plain record");
  try {
    return captureValue(receipt, { maxTotalBytes: MAX_RECEIPT_BYTES, maxDepth: 16 }) as Receipt;
  } catch (error) {
    throw new EngineError("RECEIPT_INVALID", `anchor receipt is not a bounded protocol record: ${error instanceof CanonicalError ? error.reason : messageOf(error)}`);
  }
}
const parseBody = (text: string): Receipt => {
  if (text.trim() === "") return Object.freeze({});
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return Object.freeze({ body: text });
  }
  return boundedReceipt(isRecord(parsed) ? parsed : { value: parsed });
};
const requireContext = (context: AnchorContext | undefined, target: string): AnchorContext => {
  if (context === undefined) throw new EngineError("INVALID_INPUT", `${target} needs the anchor context (domain, algorithm, ownerKeys)`);
  return context;
};

// ---------------------------------------------------------------- local anchor log

/** The local anchor log that `anchorHead` and `verify()` use by default. */
export function anchorsPathFor(historyFile: string): string {
  return `${historyFile}.anchors`;
}

const errnoOf = (error: unknown): string | undefined => (error as { code?: unknown } | null)?.code as string | undefined;
const localEntryHash = (entry: unknown): ContentHash => hashCanonical(entry, "sha256");

/** MEM-012/D-6: shared raw UTF-8 line ceiling, excluding its LF. */
export const ANCHOR_LINE_LIMIT=65_536;
export function requireAnchorLineBytes(bytes:number,path:string,index:number):void {
  if(!Number.isSafeInteger(bytes)||bytes<0||bytes>ANCHOR_LINE_LIMIT)
    throw new EngineError('ANCHOR_LOG_UNREADABLE',`anchor log ${path} line ${index+1} exceeds ${ANCHOR_LINE_LIMIT} bytes`,{location:path,line:index+1,cause:"LINE_TOO_LONG"});
}

/** Parses a local anchor log; `undefined` when absent, `ANCHOR_LOG_UNREADABLE` when unreadable or malformed. */
const readLocalLog = (path: string): readonly AnchorLogEntry[] | undefined => {
  let text: string;
  try {
    text = readRegularFileSync(path, "utf8");
  } catch (error) {
    if (errnoOf(error) === "ENOENT") return undefined;
    throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} cannot be read: ${messageOf(error)}`, { location: path, cause: errnoOf(error) });
  }
  const entries: AnchorLogEntry[] = [];
  const lines = text.split("\n");
  if (lines.at(-1) !== "") throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} ends with an incomplete line`, { location: path });
  lines.pop();
  lines.forEach((line, index) => {
    requireAnchorLineBytes(Buffer.byteLength(line, "utf8"),path,index);
    let entry: unknown;
    try {
      entry = JSON.parse(line);
    } catch {
      entry = undefined;
    }
    const attestation = isRecord(entry) ? entry.attestation : undefined;
    const head = isRecord(attestation) ? attestation.head : undefined;
    const receivedAt = isRecord(entry) ? entry.receivedAt : undefined;
    // Positions and times are canonical U53s; JSON.parse reads `-0` as -0 (fuzz VAST-FUZZ-01 F4).
    if (!isRecord(attestation) || !isRecord(head) || typeof head.hash !== "string" || !isU53(head.position) ||
      !isU53(head.canonicalTime) || typeof attestation.keyId !== "string" || (receivedAt !== undefined && !isU53(receivedAt))) {
      throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} line ${index + 1} is not an anchor log entry`, { location: path, line: index + 1 });
    }
    entries.push(Object.freeze({ attestation: attestation as unknown as HeadAttestation, ...(receivedAt === undefined ? {} : { receivedAt: receivedAt as U53 }) }));
  });
  return Object.freeze(entries);
};

/**
 * Appends `{attestation, receivedAt}` lines to `path` (by convention
 * `anchorsPathFor(history)`, `<history>.anchors`); the receipt names the entry
 * by its hash. With a context, `submit` refuses an attestation that is not
 * owner-signed and `verify` re-checks the attestation's signature; `verify`
 * without a context answers false. `entries()` lists the log for `verify()`.
 */
export function localAnchorLog(path: string): AnchorTarget {
  const location = resolve(path);
  return Object.freeze({
    kind: "local" as const,
    name: ANCHOR_KIND_NAMES.local,
    location,
    async submit(attestation: HeadAttestation, context?: AnchorContext): Promise<Receipt> {
      if (context !== undefined && !verifyInContext(attestation, context)) {
        throw new EngineError("ANCHOR_LOG_REJECTED", "the local anchor log refuses a head attestation that does not verify against the owner keys");
      }
      const entry = { attestation, receivedAt: Date.now() };
      const fd = openRegularFileForAppendSync(location, 0o600);
      try {
        writeAllSync(fd, `${JSON.stringify(entry)}\n`);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      return Object.freeze({ file: basename(location), receivedAt: entry.receivedAt, entryHash: localEntryHash(entry) });
    },
    async verify(attestation: HeadAttestation, receipt: Receipt, context?: AnchorContext): Promise<boolean> {
      if (context === undefined || !verifyInContext(attestation, context)) return false;
      let entries: readonly AnchorLogEntry[] | undefined;
      try {
        entries = readLocalLog(location);
      } catch {
        return false;
      }
      const wanted = hashCanonical(attestation, "sha256");
      return (entries ?? []).some((entry) => localEntryHash(entry) === receipt.entryHash && hashCanonical(entry.attestation, "sha256") === wanted);
    },
    entries(): readonly AnchorLogEntry[] | undefined {
      return readLocalLog(location);
    },
  });
}

// ---------------------------------------------------------------- local anchor receipts, one by one

/** Whether `entries` hold the exact entry a local receipt names: its hash, of exactly `head`, owner-verified, a prefix. */
function holdsExactEntry(entries: AnchorEntrySequence, entryHash: string, head: HistoryHead, state: ReplayState, context: AnchorContext): boolean {
  const entry = entries.find((e) => localEntryHash(e) === entryHash);
  if (entry === undefined) return false;
  const a = entry.attestation;
  return a.head.hash === head.hash && a.head.position === head.position && a.head.canonicalTime === head.canonicalTime &&
    verifyInContext(a, context) && state.eventHistoryHashes[head.position] === head.hash && !attestedRootMismatch(a, state, head.position);
}

/**
 * One `ANCHOR_RECORDED {anchor: "local-head-file"}` event's receipt, matched to its entry in the anchor log it names.
 * VERIFIED: the named log holds an entry whose hash is the receipt's `entryHash`, whose attestation is of exactly the
 * anchored head, is signed by an owner key in force there, and is a prefix of the history. FAILED: the readable logs
 * hold no entry for that head at all (LOCAL_ANCHOR_ENTRY_MISSING), or hold one that is not the receipt's (another
 * hash, or the receipt's hash over another head: LOCAL_ANCHOR_ENTRY_MISMATCH), or the receipt is malformed
 * (LOCAL_ANCHOR_RECEIPT_MALFORMED). NOT_CHECKED: the named log is absent or not among
 * `logPaths` (LOCAL_ANCHOR_LOG_ABSENT) or cannot be read (LOCAL_ANCHOR_LOG_UNREADABLE). Unlike checkAnchorLogs, which
 * judges the heads a log holds, this judges each receipt the history records.
 */
export type LocalAnchorReceiptCheck = Readonly<{ eventId: string; eventPosition: U53; position: U53; status: "VERIFIED" | "FAILED" | "NOT_CHECKED"; reason?: string }>;
/**
 * `logs.history` is the log beside the history (`<history>.anchors`): it is consulted for a receipt only when its file
 * name is the one the receipt gives. `logs.given` are the logs the caller named explicitly (`--anchors-file`): each is
 * searched for the exact entry whatever its file name (an archived copy may be renamed). Only logs with the receipt's
 * file name decide between FAILED (readable, entry missing) and NOT_CHECKED (absent or unreadable); a given log of
 * another name can only verify the exact entry, or show a different entry for the same head (MISMATCH).
 */
export function checkLocalAnchorReceipts(state: ReplayState, logs: Readonly<{ history?: string; given?: readonly string[] }>): readonly LocalAnchorReceiptCheck[] {
  const context = anchorContextOf(state);
  const read = new Map<string, readonly AnchorLogEntry[] | undefined | Error>();
  const entriesOf = (path: string): readonly AnchorLogEntry[] | undefined | Error => {
    if (!read.has(path)) { try { read.set(path, readLocalLog(path)); } catch (error) { read.set(path, error instanceof Error ? error : new Error(String(error))); } }
    return read.get(path);
  };
  const given = [...new Set(logs.given ?? [])];
  const out: LocalAnchorReceiptCheck[] = [];
  state.events.forEach((event, eventPosition) => {
    if (event.type !== "ANCHOR_RECORDED") return;
    const data = event.data as { anchor?: unknown; anchoredHead?: HistoryHead; receipt?: unknown };
    if (data.anchor !== ANCHOR_KIND_NAMES.local || data.anchoredHead === undefined) return;
    const head = data.anchoredHead;
    const base = { eventId: event.id, eventPosition, position: head.position };
    const judged = (status: LocalAnchorReceiptCheck["status"], reason?: string): void => { out.push(Object.freeze({ ...base, status, ...(reason === undefined ? {} : { reason }) })); };
    const receipt = isRecord(data.receipt) ? data.receipt : {};
    if (typeof receipt.file !== "string" || typeof receipt.entryHash !== "string") return judged("FAILED", "LOCAL_ANCHOR_RECEIPT_MALFORMED: the receipt names no anchor log file or entry hash");
    // The logs with the receipt's file name (beside the history, or given) decide FAILED vs NOT_CHECKED; every given log
    // is searched too, whatever its name. An exact entry in any of them verifies.
    const named = [...new Set([...(logs.history !== undefined && basename(logs.history) === receipt.file ? [logs.history] : []), ...given.filter((p) => basename(p) === receipt.file)])];
    const searched = [...new Set([...named, ...given])];
    let namedReadable = 0, sameHeadElsewhere: string | undefined;
    const unreadable: string[] = [];
    for (const path of searched) {
      const entries = entriesOf(path);
      if (entries instanceof Error) { if (named.includes(path)) unreadable.push(messageOf(entries)); continue; }
      if (entries === undefined) continue;
      if (named.includes(path)) namedReadable += 1;
      const entry = entries.find((e) => localEntryHash(e) === receipt.entryHash);
      if (entry === undefined) {
        // An entry for the same head under another hash is present but different (its bytes were changed or replaced):
        // never "missing".
        if (entries.some((e) => e.attestation.head.hash === head.hash && e.attestation.head.position === head.position)) sameHeadElsewhere ??= path;
        continue;
      }
      const a = entry.attestation;
      const same = a.head.hash === head.hash && a.head.position === head.position && a.head.canonicalTime === head.canonicalTime;
      if (!same || !verifyInContext(a, context) || state.eventHistoryHashes[head.position] !== head.hash || attestedRootMismatch(a, state, head.position)) {
        return judged("FAILED", `LOCAL_ANCHOR_ENTRY_MISMATCH: the entry with the receipt's hash in ${path} is not an owner-signed attestation of the anchored head at position ${head.position} of this history`);
      }
      return judged("VERIFIED");
    }
    if (sameHeadElsewhere !== undefined) return judged("FAILED", `LOCAL_ANCHOR_ENTRY_MISMATCH: ${sameHeadElsewhere} holds an entry for the anchored head at position ${head.position}, but not the one the receipt names (hash ${receipt.entryHash}): the entry was changed or replaced`);
    if (unreadable.length > 0) return judged("NOT_CHECKED", `LOCAL_ANCHOR_LOG_UNREADABLE: ${unreadable.join("; ")}`);
    if (namedReadable === 0) return judged("NOT_CHECKED", `LOCAL_ANCHOR_LOG_ABSENT: no anchor log named "${receipt.file}" exists among those consulted, and no given anchor log holds the entry`);
    return judged("FAILED", `LOCAL_ANCHOR_ENTRY_MISSING: no consulted anchor log holds an entry with the receipt's hash ${receipt.entryHash} (the anchor at position ${head.position}; the receipt names "${receipt.file}")`);
  });
  return Object.freeze(out);
}

// ---------------------------------------------------------------- anchor log comparison (used by verify())

export type AnchorLogCheck = Readonly<{ overlongLine?: number; status: AnchorLogStatus; heads: readonly AnchorLogHead[]; failures: readonly string[]; notes: readonly string[] }>;

/**
 * Compares every head the anchor logs hold with the history: each must be signed
 * by an owner key in force at its position (`ownerKeysAt`) and be a prefix of the file (position ≤ head and the
 * same event-history hash there). Logs sharing a `location` are read once.
 * Internal to `verify()`.
 */
export function checkAnchorLogs(logs: readonly AnchorTarget[], state: ReplayState | undefined, format: HistoryFormat | undefined): AnchorLogCheck {
  const heads: AnchorLogHead[] = [], failures: string[] = [], notes: string[] = [];
  return checkAnchorLogsInto(logs, state, format, {
    head: head => { heads.push(head); }, failure: line => { failures.push(line); }, note: line => { notes.push(line); },
    names: undefined, receipts: undefined,
    finish: (status, overlongLine) => Object.freeze({ status, ...(overlongLine === undefined ? {} : {overlongLine}), heads: Object.freeze(heads), failures: Object.freeze(failures), notes: Object.freeze(notes) }),
  });
}
/** Distinct private inspect result: no truncated public verification arrays or acceptance/authority fields. */
export type InspectAnchorFindings = Readonly<{
  status: AnchorLogStatus;
  firstRootMismatch?: AnchorLogHead;
  firstRollback?: AnchorLogHead;
  firstUnreadable?: string;
  overlongLine?: number;
}>;
export type InspectAnchorReceiptProbe = Readonly<{ head: HistoryHead; entryHash: string | undefined }>;
export interface InspectAnchorBacking {
  names(source: Iterable<string>): Iterable<string>;
  receipts(source: Iterable<InspectAnchorReceiptProbe>): Readonly<{ length: number; every(predicate: (row: InspectAnchorReceiptProbe) => boolean): boolean }>;
}
export function checkInspectAnchorFindings(logs: readonly AnchorTarget[], state: ReplayState | undefined, format: HistoryFormat | undefined, backing?: InspectAnchorBacking): InspectAnchorFindings {
  const roots = state && entityRuntime(state)?.rootMemo;
  let firstRootMismatch: AnchorLogHead | undefined, firstRollback: AnchorLogHead | undefined, firstUnreadable: string | undefined;
  return checkAnchorLogsInto(logs, state, format, {
    head(head) {
      if (head.status === 'STATE_ROOT_MISMATCH') firstRootMismatch ??= head;
      if (head.status === 'NEWER_THAN_FILE' || head.status === 'NOT_A_PREFIX') firstRollback ??= head;
    },
    failure(line) { if (line.startsWith('ANCHOR_LOG_UNREADABLE: ')) firstUnreadable ??= line; },
    note() {},
    names: backing === undefined ? undefined : source => backing.names(source),
    receipts: backing === undefined ? undefined : source => backing.receipts(source),
    finish: (status, overlongLine) => Object.freeze({ status,
      ...(firstRootMismatch === undefined ? {} : { firstRootMismatch }),
      ...(firstRollback === undefined ? {} : { firstRollback }),
      ...(overlongLine === undefined ? {} : { overlongLine }),
      ...(firstUnreadable === undefined ? {} : { firstUnreadable }),
    }),
  }, roots instanceof PlannedRootTable ? roots : undefined);
}
type AnchorCheckSink<T> = Readonly<{
  head(head: AnchorLogHead): void; failure(line: string): void; note(line: string): void; finish(status: AnchorLogStatus, overlongLine?: number): T;
  names: InspectAnchorBacking['names'] | undefined;
  receipts: InspectAnchorBacking['receipts'] | undefined;
}>;
/** One judgment algorithm and traversal order; only result retention differs for private inspect. */
function checkAnchorLogsInto<T>(logs: readonly AnchorTarget[], state: ReplayState | undefined, format: HistoryFormat | undefined, sink: AnchorCheckSink<T>, plan?: PlannedRootTable): T {
  const seen = new Set<string>();
  const unique = logs.filter((log) => {
    if (typeof log?.entries !== "function") throw new EngineError("INVALID_INPUT", `anchor target ${String(log?.name)} cannot list the heads it holds (entries())`);
    if (log.location === undefined) return true;
    if (seen.has(log.location)) return false;
    seen.add(log.location);
    return true;
  });
  const where = (log: AnchorTarget): string => (log.location === undefined ? log.name : `${log.name} (${log.location})`);
  if (format === LEGACY_FORMAT) {
    for (const log of unique) {
      try {
        if ((log.entries!()?.length ?? 0) > 0) sink.note(`ANCHOR_LOG_IGNORED: ${where(log)} holds head attestations, but a legacy history cannot be anchored; they were not checked`);
      } catch { /* not applicable either way */ }
    }
    return sink.finish("NOT_APPLICABLE");
  }
  let overlongLine: number | undefined;
  let unreadable = false, rollback = false, invalid = false, held = 0;
  const readable = new Set<string>();
  const readEntries: AnchorEntrySequence[] = [];
  const context = state === undefined ? undefined : anchorContextOf(state);
  for (const log of unique) {
    let entries: AnchorEntrySequence | undefined;
    try {
      entries = log.entries!();
    } catch (error) {
      if (!unreadable && error instanceof EngineError && error.code === 'ANCHOR_LOG_UNREADABLE' && isRecord(error.detail) &&
          error.detail.cause === 'LINE_TOO_LONG' && typeof error.detail.line === 'number') overlongLine = error.detail.line;
      unreadable = true;
      sink.failure(`ANCHOR_LOG_UNREADABLE: ${where(log)} cannot be read, so rollback cannot be excluded: ${messageOf(error)}`);
      continue;
    }
    if (entries === undefined) continue;
    if (log.location !== undefined) readable.add(basename(log.location));
    readEntries.push(entries);
    for (const entry of entries) {
      held += 1;
      const { attestation } = entry;
      const head = Object.freeze({ hash: attestation.head.hash, position: attestation.head.position, canonicalTime: attestation.head.canonicalTime });
      let status: AnchorLogHead["status"];
      if (context !== undefined && !verifyInContext(attestation, context)) {
        status = "SIGNATURE_INVALID";
        invalid = true;
        sink.failure(`ANCHOR_LOG_INVALID: ${where(log)} holds a head attestation (position ${head.position}, key ${attestation.keyId}) that does not verify against the owner keys of this history in force at that position`);
      } else if (state === undefined || head.position > state.head.position) {
        status = "NEWER_THAN_FILE";
        rollback = true;
        sink.failure(`ANCHOR_LOG_ROLLBACK: ${where(log)} holds an owner-attested head at position ${head.position}, but the history ${state === undefined ? "is empty" : `ends at position ${state.head.position}`}: events were removed`);
      } else if (state.eventHistoryHashes[head.position] !== head.hash) {
        status = "NOT_A_PREFIX";
        rollback = true;
        sink.failure(`ANCHOR_LOG_ROLLBACK: ${where(log)} holds an owner-attested head at position ${head.position} that is not a prefix of this history: the history was rewritten or replaced`);
      } else if (attestedRootMismatch(attestation, state, head.position, plan)) {
        // Addendum A-20: a valid signature over a wrong root is misuse evidence, reported under its own code.
        status = "STATE_ROOT_MISMATCH";
        invalid = true;
        sink.failure(`ATTESTED_STATE_ROOT_MISMATCH: ${where(log)} holds an owner-signed attestation of position ${head.position} (key ${attestation.keyId}) whose stateRoot or projectionHead is not this history's at that position: the owner key signed a state this history does not have (ANCHOR_LOG)`);
      } else {
        status = "PREFIX_OK";
      }
      sink.head(Object.freeze({
        log: log.name, ...(log.location === undefined ? {} : { location: log.location }), head, keyId: attestation.keyId,
        ...(entry.receivedAt === undefined ? {} : { receivedAt: entry.receivedAt }), status,
      }));
    }
  }
  // A history that records local anchors proves its anchor log existed: a log that has gone is a failure, not "no anchor log".
  let missing = false;
  if (state !== undefined) {
    const expectedRows = function* (): Generator<string> {
      for (const anchor of state.anchors) {
        if (anchor.anchor !== ANCHOR_KIND_NAMES.local) continue;
        const file = (state.events[anchor.eventPosition]?.data as { receipt?: { file?: unknown } } | undefined)?.receipt?.file;
        if (typeof file === "string") yield file;
      }
    };
    // Private backing MUST consume the entire name pass before returning its ordered view.
    const expected = sink.names === undefined ? new Set(expectedRows()) : sink.names(expectedRows());
    for (const file of expected) {
      if (readable.has(file)) continue;
      // A log archived under another name and given explicitly (--anchors-file) stands in for it when every receipt that
      // names it matches an exact, owner-verified entry there (Astra on rc3p-38): the evidence is present, only renamed.
      let count: number, matches: boolean;
      if (sink.receipts === undefined) {
        // Preserve the public array path and its all-reads-before-verification order.
        const receipts = state.anchors.filter((a) => a.anchor === ANCHOR_KIND_NAMES.local).map((a) => ({ head: a.head, receipt: (state.events[a.eventPosition]?.data as { receipt?: { file?: unknown; entryHash?: unknown } } | undefined)?.receipt }))
          .filter((r) => r.receipt?.file === file);
        count = receipts.length;
        matches = context !== undefined && count > 0 && receipts.every((r) => typeof r.receipt?.entryHash === "string" && readEntries.some((entries) => holdsExactEntry(entries, r.receipt!.entryHash as string, r.head, state, context)));
      } else {
        const probes = function* (): Generator<InspectAnchorReceiptProbe> {
          for (const anchor of state.anchors) {
            if (anchor.anchor !== ANCHOR_KIND_NAMES.local) continue;
            const receipt = (state.events[anchor.eventPosition]?.data as { receipt?: { file?: unknown; entryHash?: unknown } } | undefined)?.receipt;
            if (receipt?.file === file) yield { head: anchor.head, entryHash: typeof receipt?.entryHash === 'string' ? receipt.entryHash : undefined };
          }
        };
        // Collection snapshots every relevant event read before any verification, just as the public map/filter pass.
        const receipts = sink.receipts(probes()); count = receipts.length;
        matches = context !== undefined && count > 0 && receipts.every(r => r.entryHash !== undefined && readEntries.some(entries => holdsExactEntry(entries, r.entryHash!, r.head, state, context)));
      }
      if (matches) {
        sink.note(`ANCHOR_LOG_RENAMED: no anchor log named "${file}" was found, but every one of the ${count} anchors that name it matches an exact owner-signed entry in a given anchor log`);
        continue;
      }
      missing = true;
      sink.failure(`ANCHOR_LOG_MISSING: the history records anchors in the local anchor log "${file}", but that log was not found next to the history or among the given anchor logs`);
    }
  }
  const status: AnchorLogStatus = unreadable ? "UNREADABLE" : rollback ? "ROLLBACK" : invalid ? "INVALID" : missing ? "MISSING" : held > 0 ? "OK" : "NONE";
  if (status === "NONE") sink.note("ANCHOR_LOG_NONE: no anchor log holds a head for this history, so a restored older copy cannot be told apart from the latest one");
  return sink.finish(status, overlongLine);
}

// ---------------------------------------------------------------- rekor anchor (Rekor v2, rekor.ts)

export type RekorAnchorOptions = Readonly<{
  /** The Rekor v2 (rekor-tiles) log's base URL; there is no default. */
  baseUrl?: string;
  fetch?: FetchLike;
  /** The log's pinned public key and origin (`rekorLogKey`). The log's answer is verified against it before it is recorded. */
  log?: RekorLogKey;
  /**
   * A fixed ECDSA P-256 key to sign every entry (`loadRekorPublisherKey`); never an owner key. By default there is none:
   * each submission signs with a fresh key made for it and then dropped, so the key doesn't link one entry to the next
   * (the receipt keeps the public key, and the entry is tied to the history by the attestation hash, not by the key; the
   * digest and the time of each entry stay visible in the log).
   */
  publisherKey?: KeyObject;
  /** Allow a non-loopback host other than the public Sigstore logs (https only). */
  allowRemote?: boolean;
  /** Allow the public Sigstore Rekor v2 logs (entries there are public and permanent). */
  allowPublicLog?: boolean;
  /** The whole submission's time limit, the answer included (default REKOR_REQUEST_TIMEOUT_MS). */
  timeoutMs?: number;
  /**
   * Rekor part (d): the newest earlier anchor of this history in the same log (its receipt's log index and verified
   * checkpoint). The new receipt then carries an RFC 9162 consistency proof from that checkpoint to its own, read from
   * the log's tiles and verified before anything is recorded. A proof that does not verify refuses the anchor
   * (REKOR_CONSISTENCY_INVALID: the log is not consistent with what it showed this history before). Tiles that cannot
   * be read leave the receipt without a proof, saying why (the entry is already in the log).
   */
  previous?: Readonly<{ logIndex: number; checkpoint: Readonly<{ size: number; rootHash: Uint8Array }> }>;
  /** How tiles are read (default: over HTTP from `baseUrl`, httpTileFetcher). */
  tiles?: TileFetcher;
  /**
   * Rekor part (e): the witnesses whose cosignatures to look for (`rekorWitnessKey`). With any, the log's latest
   * checkpoint is read, proven to extend the entry's tree, and kept in the receipt with the witnesses that cosigned it.
   */
  witnesses?: readonly RekorWitnessKey[];
  /**
   * Rekor part (f): two RFC 3161 timestamps from a TSA whose chain is pinned, each with a fresh nonce. The first is over
   * the digest the entry logs (SHA-256 of the attestation's canonical bytes): the attestation existed by its time. The
   * second, asked once the inclusion proof has verified, is over SHA-256 of the exact signed checkpoint note that proof
   * verified against: the log contained the entry by its time. Each request sends the TSA a SHA-256 digest and a nonce,
   * nothing else. Each token is verified before it is kept; its time is the TSA's, never the log's. A TSA that cannot
   * be reached, or whose answer does not verify, is noted in the receipt instead.
   */
  timestamp?: Readonly<{ url: string; authorities: readonly PinnedTsa[] }>;
}>;

const looksLikeRekorV1Entry = (value: unknown): boolean => rekorReceiptFormat(value) === "rekor-v1";
const sha256Of = (bytes: Uint8Array): Buffer => createHash("sha256").update(bytes).digest();
/**
 * A receipt that does not verify, for a judge that depends on it: the receipt's own REKOR_* codes (each once, in
 * order) as structured `receiptFailures`, and a reason that names them; codes only, so the text stays bounded.
 */
const receiptUnchecked = (code: string, report: RekorReceiptReport): Readonly<{ reason: string; receiptFailures: readonly string[] }> => {
  const codes = Object.freeze([...new Set(report.failures.map((f) => f.split(":")[0]!))].slice(0, 16));
  return Object.freeze({ reason: `${code}: the receipt itself does not verify (${codes.join(", ")})`, receiptFailures: codes });
};
/** The most a TSA's answer may hold. */
const TSA_RESPONSE_MAX_BYTES = 64 * 1024;
/**
 * Part (f): a TimeStampReq over the SHA-256 `digest` with a fresh nonce, POSTed to the TSA (no redirects, bounded, a
 * time limit), its token verified against the pinned authorities before it is kept. The request carries the digest and
 * the nonce, nothing else. Never throws: what went wrong is kept instead (`unavailable`), because the entry is already
 * in the log.
 */
async function timestampOf(digest: Buffer, tsa: Readonly<{ url: string; authorities: readonly PinnedTsa[] }>, fetchImpl: FetchLike, timeoutMs: number): Promise<Readonly<Record<string, unknown>>> {
  const nonce = BigInt(`0x${randomBytes(8).toString("hex")}`) >> 1n;
  // A token every authority refused is kept as evidence only (rc3p-40): base64, bounded by TIMESTAMP_MAX_BYTES, under
  // `rejectedToken` with the nonce that was sent, so the refusal can be replayed offline. Nothing ever reads it as a
  // timestamp: the judges read `token`, which a refused answer never has.
  let evidence: Readonly<Record<string, unknown>> = {};
  try {
    const url = new URL(tsa.url);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && /^(127\.0\.0\.1|localhost|\[::1\])$/.test(url.host.replace(/:\d+$/, "")))) throw new Error(`the TSA URL must be https (or a loopback host): ${tsa.url}`);
    const response = await fetchImpl(tsa.url, { method: "POST", headers: { "content-type": "application/timestamp-query", accept: "application/timestamp-reply" },
      body: timeStampRequest(digest, nonce), redirect: "error", signal: AbortSignal.timeout(timeoutMs) } as never);
    if ((response.status >= 300 && response.status < 400) || response.redirected === true) throw new Error(`${tsa.url} answered with a redirect`);
    if (!response.ok) throw new Error(`${tsa.url} answered ${response.status}`);
    const bytes = Buffer.from(await boundedAnswerBytes(response, TSA_RESPONSE_MAX_BYTES, tsa.url));
    let token: Buffer;
    try { token = tokenOfResponse(bytes); } catch (error) {
      if ((error as { detail?: { reason?: unknown } } | null)?.detail?.reason === "TOO_LARGE") evidence = { rejectedTokenOmitted: `too large (${bytes.length} bytes)`, rejectedNonce: nonce.toString() };
      throw error;
    }
    const reasons: string[] = [];
    for (const authority of tsa.authorities) {
      try {
        const v = verifyTimeStampToken(token, digest, nonce, authority);
        return Object.freeze({ url: tsa.url, token: token.toString("base64"), nonce: nonce.toString(), genTime: v.genTime });
      } catch (error) { reasons.push(error instanceof Error ? error.message : String(error)); }
    }
    evidence = token.length <= TIMESTAMP_MAX_BYTES
      ? { rejectedToken: token.toString("base64"), rejectedNonce: nonce.toString() }
      : { rejectedTokenOmitted: `too large (${token.length} bytes)`, rejectedNonce: nonce.toString() };
    throw new Error(`the TSA's token does not verify against the pinned chain: ${reasons.join("; ")}`);
  } catch (error) {
    return Object.freeze({ url: tsa.url, unavailable: (error instanceof Error ? error.message : String(error)).slice(0, 600), ...evidence });
  }
}

/** GET `<base>/api/v2/checkpoint` (the latest signed checkpoint, with any cosignatures): no redirects, bounded, a time limit. */
async function readLatestCheckpoint(baseUrl: string, fetchImpl: FetchLike, timeoutMs: number): Promise<string> {
  const url = `${baseUrl}/${REKOR_V2_READ_PREFIX}/checkpoint`;
  const response = await fetchImpl(url, { method: "GET", headers: { accept: "text/plain" }, redirect: "error", signal: AbortSignal.timeout(timeoutMs) } as never);
  if ((response.status >= 300 && response.status < 400) || response.redirected === true || (response.url !== undefined && response.url !== "" && response.url !== url)) throw new Error(`${url} answered with a redirect`);
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  return boundedAnswer(response, 64 * 1024, url);
}

/**
 * Sigstore Rekor v2 (rekor-tiles) anchor target (docs/reference/anchoring-rekor.md). `submit` logs a `hashedrekord` 0.0.2 entry
 * whose artifact is the canonical bytes of the owner-signed head attestation, signed by the dedicated publisher key
 * (Rekor v2 does not accept the owner's pure-Ed25519 signature over a digest). It verifies the returned entry (body,
 * publisher signature, checkpoint signed by the pinned log key, inclusion proof) before returning the receipt
 * `irontrellis-rekor-v2-receipt/1`. `verify` re-checks a receipt against the pinned log; `verifyRekorReceipt` does the
 * same for every receipt shape, including the 1.0.0-rc.2.3 shape and Rekor v1 entries.
 */
export function rekorAnchor(options: RekorAnchorOptions = {}): AnchorTarget {
  const fetchImpl = options.fetch ?? defaultFetch;
  const verifyWith = (attestation: HeadAttestation, receipt: unknown, context: AnchorContext) => verifyRekorReceipt({
    receipt, anchoredHead: attestation.head, domain: context.domain, algorithm: context.algorithm,
    ownerKeys: contextKeysAt(context, attestation.head?.position), logs: options.log === undefined ? [] : [options.log],
  });
  return Object.freeze({
    kind: "rekor" as const,
    name: ANCHOR_KIND_NAMES.rekor,
    async submit(attestation: HeadAttestation, context?: AnchorContext): Promise<Receipt> {
      const checked = requireContext(context, "the rekor anchor");
      if (options.baseUrl === undefined) throw new EngineError("INVALID_INPUT", "the rekor anchor needs the URL of a Rekor v2 (rekor-tiles) log; there is no default");
      if (options.log === undefined) throw new EngineError("INVALID_INPUT", "the rekor anchor needs the log's pinned public key and origin (rekorLogKey) to verify its answer");
      const baseUrl = guardRekorUrl(options.baseUrl, options);
      if (!verifyInContext(attestation, checked)) throw new EngineError("ANCHOR_LOG_REJECTED", "the rekor anchor refuses a head attestation that does not verify against the owner keys");
      const artifact = rekorArtifactOf(attestation);
      // A fresh key for this entry unless the caller pinned one (so the key does not link one entry to the next).
      const publisherKey = options.publisherKey ?? freshRekorPublisherKey();
      const request = hashedRekordV2Request(artifact, publisherKey);
      const url = `${baseUrl}/api/v2/log/entries`;
      // The signed entry goes to this URL and nowhere else: redirects are refused (fetch's redirect: "error"), and an
      // answer that is a redirect, or says it followed one (an injected fetch), is refused too. A guard on the first URL
      // alone would let a redirect carry the same body to a log the caller never allowed.
      const timeoutMs = options.timeoutMs ?? REKOR_REQUEST_TIMEOUT_MS;
      const signal = AbortSignal.timeout(timeoutMs);
      const failed = (error: unknown): EngineError => {
        if (error instanceof EngineError && (error.code === "ANCHOR_ATTEMPT_PENDING" || error.code === "ANCHOR_LOG_REJECTED")) return error;
        const timedOut = signal.aborted || (error as { name?: unknown } | null)?.name === "TimeoutError";
        // fetch's redirect: "error" rejects with "fetch failed", the cause naming the redirect.
        const cause = (error as { cause?: { message?: unknown } } | null)?.cause?.message;
        if (!timedOut && /redirect/i.test(String(cause ?? ""))) return new EngineError("ANCHOR_LOG_REJECTED", `rekor ${baseUrl} answered with a redirect; a submission is never sent on to another URL`, { reason: "REDIRECT" });
        return new EngineError("ANCHOR_LOG_REJECTED", timedOut ? `rekor ${baseUrl} did not answer within ${timeoutMs} ms` : `rekor ${baseUrl} could not be reached: ${error instanceof Error ? error.message : String(error)}`,
          { reason: timedOut ? "TIMEOUT" : "UNREACHABLE" });
      };
      let response: Awaited<ReturnType<FetchLike>>;
      try {
        response = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(request), redirect: "error", signal });
      } catch (error) { throw failed(error); }
      if ((response.status >= 300 && response.status < 400) || response.redirected === true || (response.url !== undefined && response.url !== "" && response.url !== url)) {
        throw new EngineError("ANCHOR_LOG_REJECTED", `rekor ${baseUrl} answered with a redirect (${response.status}); a submission is never sent on to another URL`, { reason: "REDIRECT", status: response.status });
      }
      let text: string;
      try { text = await boundedAnswer(response, REKOR_RESPONSE_MAX_BYTES, baseUrl); } catch (error) { throw error instanceof EngineError ? error : failed(error); }
      if (!response.ok) {
        // A Rekor v1 server (or anything else without the v2 write API) answers 404/405/501 on this path.
        const v1 = response.status === 404 || response.status === 405 || response.status === 501;
        throw new EngineError("ANCHOR_LOG_REJECTED", v1
          ? `${baseUrl} does not serve the Rekor v2 write API (POST /api/v2/log/entries answered ${response.status}); it may be a Rekor v1 log, which this release does not write to`
          : `rekor ${baseUrl} answered ${response.status}: ${text.slice(0, 200)}`, { status: response.status, ...(v1 ? { reason: "NOT_REKOR_V2" } : { reason: "LOG_REFUSED" }) });
      }
      let entry: unknown;
      try { entry = JSON.parse(text); } catch { throw new EngineError("ANCHOR_RECEIPT_INVALID", `rekor ${baseUrl} answered ${response.status} with a body that is not JSON`); }
      if (looksLikeRekorV1Entry(entry)) throw new EngineError("ANCHOR_LOG_REJECTED", `${baseUrl} answered with a Rekor v1 entry; this release writes Rekor v2 entries only`);
      const receipt = {
        version: REKOR_V2_RECEIPT_VERSION, url: baseUrl,
        log: { origin: options.log.origin, checkpointKeyId: options.log.checkpointKeyId },
        publisher: { scheme: REKOR_PUBLISHER_SCHEME, publicKey: publisherSpkiOf(publisherKey) },
        attestation, entry,
      };
      const report = verifyWith(attestation, receipt, checked);
      // Fail closed: an answer that does not verify is not recorded (the entry may still be in the log).
      if (!report.ok) throw new EngineError("ANCHOR_RECEIPT_INVALID", `the Rekor log's answer does not verify: ${report.failures.join("; ")}`, { failures: report.failures });
      if (report.checkpoint === null) return boundedReceipt(receipt);
      const size = report.checkpoint.size, root = Buffer.from(report.checkpoint.rootHash.slice(2), "hex"), origin = options.log.origin, pinnedLog = options.log;
      const tileSource = options.tiles ?? httpTileFetcher(baseUrl, { timeoutMs, ...(options.fetch === undefined ? {} : { fetch: options.fetch as unknown as TileFetchLike }) });
      const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error)).slice(0, 300);
      const extra: Record<string, unknown> = {};
      // Part (d): the log's tree now must extend the tree it showed at the previous anchor.
      const previous = options.previous;
      if (previous !== undefined) {
        const from = { fromLogIndex: previous.logIndex, fromSize: previous.checkpoint.size, fromRootHash: Buffer.from(previous.checkpoint.rootHash).toString("base64") };
        const inconsistent = (why: string): EngineError => new EngineError("REKOR_CONSISTENCY_INVALID",
          `the Rekor log ${origin} is not consistent with the checkpoint it showed at this history's previous anchor (entry ${previous.logIndex}, tree size ${previous.checkpoint.size}): ${why}; nothing was recorded (the new entry is in the log)`,
          { ...from, toSize: size });
        if (previous.checkpoint.size > size) throw inconsistent(`its tree is now smaller (${size})`);
        let proof: readonly Buffer[] | undefined;
        // The tiles could not be read: the anchor is recorded, and its receipt says the proof is missing and why.
        try { proof = (await consistencyProofFromTiles(previous.checkpoint.size, size, tileSource)).proof; } catch (error) { extra.consistency = { ...from, unavailable: reason(error) }; }
        if (proof !== undefined) {
          if (!verifyConsistency(previous.checkpoint.size, size, previous.checkpoint.rootHash, root, proof)) throw inconsistent("the proof read from its tiles does not verify");
          extra.consistency = { ...from, proof: proof.map((h) => h.toString("base64")) };
        }
      }
      // Part (e): witnesses cosign the log's later checkpoints, not the one returned with the entry. The latest
      // checkpoint is read, verified under the pinned log key, proven to extend the entry's tree, and kept with the
      // configured witnesses that cosigned it. Unreadable, or not yet covering the entry: said, not failed.
      const witnesses = options.witnesses ?? [];
      if (witnesses.length > 0) {
        try {
          const latest = await readLatestCheckpoint(baseUrl, options.fetch ?? defaultFetch, timeoutMs);
          const verified = verifyCheckpointNote(latest, pinnedLog);
          if (verified.size < size) {
            extra.witnessed = { unavailable: `the log's latest checkpoint (tree size ${verified.size}) does not cover this entry's tree (size ${size}) yet` };
          } else {
            const proof = verified.size === size ? [] : (await consistencyProofFromTiles(size, verified.size, tileSource)).proof;
            if (!verifyConsistency(size, verified.size, root, verified.rootHash, proof)) {
              throw new EngineError("REKOR_CONSISTENCY_INVALID", `the Rekor log ${origin}'s latest checkpoint (tree size ${verified.size}) does not extend the tree its answer showed (size ${size}); nothing was recorded (the new entry is in the log)`);
            }
            const cosigned = verifyCosignatures(latest, witnesses).cosigned;
            extra.witnessed = { checkpoint: latest, proof: proof.map((h) => h.toString("base64")), cosigners: cosigned.map((c) => ({ name: c.name, timestamp: c.timestamp })) };
          }
        } catch (error) {
          if (error instanceof EngineError && error.code === "REKOR_CONSISTENCY_INVALID") throw error;
          extra.witnessed = { unavailable: reason(error) };
        }
      }
      // Part (f): the attestation existed by T1 (a token over its digest); the log contained the entry by T2 (a token over
      // the exact checkpoint note the inclusion proof above verified against, which report.ok guarantees).
      if (options.timestamp !== undefined) {
        extra.attestationTimestamp = await timestampOf(sha256Of(artifact), options.timestamp, options.fetch ?? defaultFetch, timeoutMs);
        const note = report.checkpointNote!;
        extra.checkpointTimestamp = { checkpoint: note, ...(await timestampOf(sha256Of(Buffer.from(note, "utf8")), options.timestamp, options.fetch ?? defaultFetch, timeoutMs)) };
      }
      return boundedReceipt({ ...receipt, ...extra });
    },
    async verify(attestation: HeadAttestation, receipt: Receipt, context?: AnchorContext): Promise<boolean> {
      if (context === undefined || options.log === undefined) return false;
      return verifyWith(attestation, receipt, context).ok;
    },
  });
}

/**
 * Part (d): whether a receipt's log was consistent with the previous anchor in the same log. VERIFIED: the proof takes
 * the earlier receipt's checkpoint to this one. UNAVAILABLE: the tiles could not be read when it was anchored (reason).
 * FAILED: the proof, or the earlier checkpoint it names, does not check. NONE: no proof (the first anchor in that log,
 * or a receipt written before part d).
 */
export type RekorConsistency = Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "FAILED" | "NONE"; fromLogIndex?: number; fromSize?: number; reason?: string; receiptFailures?: readonly string[] }>;
/**
 * Part (e): which configured witnesses cosigned a checkpoint that extends the receipt's tree. CHECKED: the kept
 * checkpoint verifies under the pinned log key and its proof from the receipt's tree verifies; `cosignedBy` names the
 * configured witnesses whose cosignatures verify (possibly none). UNAVAILABLE: the anchor could not read one (reason).
 * FAILED: the kept checkpoint or proof does not check, or fewer witnesses cosigned than the threshold requires.
 * NONE: the receipt keeps no witnessed checkpoint.
 */
export type RekorWitnessing = Readonly<{ status: "CHECKED" | "UNAVAILABLE" | "FAILED" | "NONE"; cosignedBy: readonly string[]; configured: number; threshold: number; checkpointSize?: number; cosignedAt?: readonly Readonly<{ name: string; time: string }>[]; reason?: string; receiptFailures?: readonly string[] }>;
/**
 * Part (f): one of the receipt's RFC 3161 timestamps. VERIFIED: the token verifies to one of the configured
 * authorities over its subject (the attestation's digest, or the inclusion checkpoint's), with its nonce; `genTime` is
 * the TSA's time. UNAVAILABLE: the anchor could not get one, or no chain is configured (reason). FAILED: it does not
 * verify, or one is required and missing. NONE: no such timestamp.
 */
export type RekorTimestamping = Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "FAILED" | "NONE"; url?: string; genTime?: string; reason?: string; receiptFailures?: readonly string[] }>;
/**
 * Both timestamps of a receipt: `attestation` (the attestation existed by its time) and `checkpoint` (the log contained
 * the entry by its time: a token over the exact checkpoint the inclusion proof verified against).
 */
export type RekorTimestamps = Readonly<{ attestation: RekorTimestamping; checkpoint: RekorTimestamping }>;
/** One `ANCHOR_RECORDED {anchor: "rekor-v2"}` event of a history, as `verifyRekorAnchors` judged its receipt. */
export type RekorAnchorCheck = Readonly<{ eventId: string; eventPosition: U53; anchoredHead: HistoryHead; prefix: "PREFIX_OK" | "MISMATCH"; report: RekorReceiptReport; consistency: RekorConsistency; witness: RekorWitnessing; timestamps: RekorTimestamps }>;

const isPlainRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const TIMESTAMP_SUBJECT = Object.freeze({ attestation: "the attestation", checkpoint: "the inclusion checkpoint" });
/**
 * Judges a receipt's two RFC 3161 timestamps (part f), `attestationTimestamp` and `checkpointTimestamp`, against the
 * configured authorities; `required` fails a missing one. The receipt is verified first, by the same code as anchor
 * verify (verifyRekorReceipt over `input`): no report is taken from the caller, so a token is only ever judged
 * against the entry, proof and checkpoint of the receipt it sits in. A receipt that does not verify leaves both
 * unchecked (REKOR_TIMESTAMP_UNCHECKED). The checkpoint token's kept checkpoint must be the exact note the inclusion
 * proof verified against, so it is shown to contain the entry.
 */
export function timestampingOf(input: RekorVerifyInput, authorities: readonly PinnedTsa[], required: boolean, unknownAuthority: "fail" | "note" = "fail"): RekorTimestamps {
  return timestampsOf(input.receipt, verifyRekorReceipt(input), authorities, required, unknownAuthority);
}
/** The refusals that mean a token is from another authority than every one configured (its certificate or signer is not theirs). */
const OTHER_AUTHORITY = new Set(["CERTIFICATE_NOT_PINNED", "SIGNER_ID"]);

/** `timestampingOf` for a receipt whose report the caller has just made from this same receipt object (verifyRekorAnchors). */
function timestampsOf(receipt: unknown, report: RekorReceiptReport, authorities: readonly PinnedTsa[], required: boolean, unknownAuthority: "fail" | "note" = "fail"): RekorTimestamps {
  const r = isPlainRecord(receipt) ? receipt : {};
  // The subjects the tokens must be over, read from the receipt (whose report this is).
  let subjects: Readonly<{ attestation: Buffer; checkpoint: Buffer; note: string }> | undefined, unchecked: Readonly<{ reason: string; receiptFailures?: readonly string[] }> | undefined;
  {
    let artifact: Buffer | undefined;
    try { artifact = rekorArtifactOf(r.attestation as HeadAttestation); } catch { artifact = undefined; }
    const entry = isPlainRecord(r.entry) ? r.entry : {};
    const proof = isPlainRecord(entry.inclusionProof) ? entry.inclusionProof : {};
    const note = isPlainRecord(proof.checkpoint) ? proof.checkpoint.envelope : undefined;
    if (!report.ok) unchecked = receiptUnchecked("REKOR_TIMESTAMP_UNCHECKED", report);
    else if (artifact === undefined || typeof note !== "string") unchecked = { reason: "REKOR_TIMESTAMP_UNCHECKED: the receipt has no canonical attestation or no inclusion checkpoint" };
    else subjects = Object.freeze({ attestation: sha256Of(artifact), checkpoint: sha256Of(Buffer.from(note, "utf8")), note });
  }
  const judge = (kind: "attestation" | "checkpoint"): RekorTimestamping => {
    const code = kind === "attestation" ? "REKOR_ATTESTATION_TIMESTAMP" : "REKOR_CHECKPOINT_TIMESTAMP";
    const t = kind === "attestation" ? r.attestationTimestamp : r.checkpointTimestamp;
    const record = isPlainRecord(t) ? t : {};
    const url = typeof record.url === "string" ? record.url : undefined;
    const at = url === undefined ? {} : { url };
    const failed = (reason: string): RekorTimestamping => Object.freeze({ status: "FAILED", ...at, reason });
    const missing = (status: "NONE" | "UNAVAILABLE", reason?: string): RekorTimestamping => (required
      ? failed(`REKOR_TIMESTAMP_REQUIRED: ${status === "NONE" ? `the receipt has no RFC 3161 timestamp over ${TIMESTAMP_SUBJECT[kind]}` : `the timestamp over ${TIMESTAMP_SUBJECT[kind]} was not checked (${reason ?? ""})`}`)
      : Object.freeze({ status, ...at, ...(reason === undefined ? {} : { reason }) }));
    if (t === undefined) return missing("NONE");
    if (typeof record.unavailable === "string" && record.token === undefined) return missing("UNAVAILABLE", record.unavailable);
    if (typeof record.token !== "string" || typeof record.nonce !== "string" || !/^[0-9]{1,40}$/.test(record.nonce)) return failed(`${code}_MALFORMED: the receipt's timestamp record is malformed`);
    if (subjects === undefined) return Object.freeze({ status: "FAILED", ...at, ...unchecked! });
    if (kind === "checkpoint" && record.checkpoint !== subjects.note) {
      return failed("REKOR_CHECKPOINT_TIMESTAMP_NOT_INCLUSION: the timestamped checkpoint is not the one the entry's inclusion proof verified against, so it is not shown to contain the entry");
    }
    // No chain configured: the token is not checked, and that is said (failed only when a timestamp is required).
    if (authorities.length === 0) return missing("UNAVAILABLE", "not checked: no timestamp authority chain is configured (--tsa-chain, or --log sigstore|sigstore-staging)");
    const token = Buffer.from(record.token, "base64"), nonce = BigInt(record.nonce);
    const reasons: string[] = [], codes: string[] = [];
    for (const authority of authorities) {
      try {
        const v = verifyTimeStampToken(token, subjects[kind], nonce, authority);
        return Object.freeze({ status: "VERIFIED", ...at, genTime: v.genTime });
      } catch (error) {
        const detail = (error as { detail?: { reason?: unknown } } | null)?.detail?.reason;
        codes.push(typeof detail === "string" ? detail : "");
        reasons.push(`${typeof detail === "string" ? `${detail} ` : ""}${error instanceof Error ? error.message : String(error)}`);
      }
    }
    // A token over the other subject is named as such (an attestation token kept as the checkpoint's, or the reverse).
    const other = kind === "attestation" ? "checkpoint" : "attestation";
    for (const authority of authorities) {
      try { verifyTimeStampToken(token, subjects[other], nonce, authority); return failed(`${code}_WRONG_SUBJECT: this token is over ${TIMESTAMP_SUBJECT[other]}, not ${TIMESTAMP_SUBJECT[kind]}`); } catch { /* not that either */ }
    }
    // Everyday verify (`unknownAuthority: "note"`): a token from an authority that is not configured is not checked,
    // and that is said; anchor verify, which names its authorities, fails it.
    if (unknownAuthority === "note" && codes.every((c) => OTHER_AUTHORITY.has(c))) {
      return missing("UNAVAILABLE", `not checked: the token is from a timestamp authority that is not configured here (${reasons.join("; ")})`);
    }
    return failed(`${code}_INVALID: ${reasons.join("; ")}`);
  };
  return Object.freeze({ attestation: judge("attestation"), checkpoint: judge("checkpoint") });
}

/**
 * Judges `receipt.witnessed` (part e) against the pinned logs (`input.logs`), the configured witnesses and the
 * threshold. The receipt is verified first by anchor verify's code (verifyRekorReceipt over `input`); no report is
 * taken from the caller.
 */
export function witnessingOf(input: RekorVerifyInput, witnesses: readonly RekorWitnessKey[], threshold: number): RekorWitnessing {
  return witnessOf(input.receipt, verifyRekorReceipt(input), input.logs, witnesses, threshold);
}
/** `witnessingOf` for a report the caller has just made from this same receipt (verifyRekorAnchors). */
function witnessOf(receipt: unknown, report: RekorReceiptReport, logs: readonly RekorLogKey[], witnesses: readonly RekorWitnessKey[], threshold: number): RekorWitnessing {
  const base = { configured: witnesses.length, threshold };
  const w = receipt !== null && typeof receipt === "object" ? (receipt as { witnessed?: unknown }).witnessed : undefined;
  const short = (cosignedBy: readonly string[]): RekorWitnessing | undefined => (cosignedBy.length < threshold
    ? Object.freeze({ status: "FAILED", cosignedBy, ...base, reason: `REKOR_WITNESS_THRESHOLD: cosigned by ${cosignedBy.length} of the configured witnesses, fewer than the ${threshold} required` })
    : undefined);
  if (w === undefined) return short([]) ?? Object.freeze({ status: "NONE", cosignedBy: [], ...base });
  const record = w !== null && typeof w === "object" && !Array.isArray(w) ? (w as Record<string, unknown>) : {};
  if (typeof record.unavailable === "string" && record.checkpoint === undefined) return short([]) ?? Object.freeze({ status: "UNAVAILABLE", cosignedBy: [], ...base, reason: record.unavailable });
  const failed = (reason: string): RekorWitnessing => Object.freeze({ status: "FAILED", cosignedBy: [], ...base, reason });
  if (!report.ok || report.checkpoint === null || report.log === null) return Object.freeze({ status: "FAILED", cosignedBy: [], ...base, ...receiptUnchecked("REKOR_WITNESS_UNCHECKED", report) });
  const log = logs.find((l) => l.origin === report.log!.origin && l.checkpointKeyId === report.log!.checkpointKeyId);
  if (typeof record.checkpoint !== "string" || log === undefined) return failed("REKOR_WITNESS_MALFORMED: the receipt's witnessed checkpoint is missing or its log is not pinned");
  let witnessed: ReturnType<typeof verifyCheckpointNote>;
  try { witnessed = verifyCheckpointNote(record.checkpoint, log); } catch (error) { return failed(`REKOR_WITNESS_CHECKPOINT_INVALID: ${error instanceof Error ? error.message : String(error)}`); }
  const proof = Array.isArray(record.proof) ? record.proof.map(b64Hash) : undefined;
  if (proof === undefined || proof.some((h) => h === undefined)) return failed("REKOR_WITNESS_MALFORMED: the receipt's proof is not a list of 32-byte hashes");
  const root = Buffer.from(report.checkpoint.rootHash.slice(2), "hex");
  if (!verifyConsistency(report.checkpoint.size, witnessed.size, root, witnessed.rootHash, proof as Buffer[])) {
    return failed(`REKOR_WITNESS_NOT_EXTENDING: the witnessed checkpoint (size ${witnessed.size}) is not shown to extend the entry's tree (size ${report.checkpoint.size})`);
  }
  const cosigned = verifyCosignatures(record.checkpoint, witnesses).cosigned;
  const cosignedBy = cosigned.map((c) => c.name);
  // cosignature/v1 signs the witness's time with the checkpoint: each verified witness's time over that checkpoint.
  const cosignedAt = Object.freeze(cosigned.map((c) => Object.freeze({ name: c.name, time: new Date(c.timestamp * 1000).toISOString() })));
  return short(cosignedBy) ?? Object.freeze({ status: "CHECKED", cosignedBy: Object.freeze(cosignedBy), ...base, checkpointSize: witnessed.size, cosignedAt });
}

const b64Hash = (value: unknown): Buffer | undefined => {
  if (typeof value !== "string") return undefined;
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 32 && bytes.toString("base64") === value ? bytes : undefined;
};
const u53Of = (value: unknown): number | undefined => (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined);
/**
 * Judges `receipt.consistency` against the earlier checks of the same history. The receipt is verified first by
 * anchor verify's code (verifyRekorReceipt over `input`); no report is taken from the caller.
 */
export function consistencyOf(input: RekorVerifyInput, earlier: readonly RekorAnchorCheck[]): RekorConsistency {
  return consistencyFor(input.receipt, verifyRekorReceipt(input), earlier);
}
/** `consistencyOf` for a report the caller has just made from this same receipt (verifyRekorAnchors). */
function consistencyFor(receipt: unknown, report: RekorReceiptReport, earlier: readonly RekorAnchorCheck[]): RekorConsistency {
  const c = receipt !== null && typeof receipt === "object" ? (receipt as { consistency?: unknown }).consistency : undefined;
  if (c === undefined) return Object.freeze({ status: "NONE" });
  const record = c !== null && typeof c === "object" && !Array.isArray(c) ? (c as Record<string, unknown>) : {};
  const fromLogIndex = u53Of(record.fromLogIndex), fromSize = u53Of(record.fromSize), fromRoot = b64Hash(record.fromRootHash);
  const failed = (reason: string): RekorConsistency => Object.freeze({ status: "FAILED", ...(fromLogIndex === undefined ? {} : { fromLogIndex }), ...(fromSize === undefined ? {} : { fromSize }), reason });
  if (fromLogIndex === undefined || fromSize === undefined || fromRoot === undefined || fromSize < 1) return failed("REKOR_CONSISTENCY_MALFORMED: the receipt's consistency record is malformed");
  if (typeof record.unavailable === "string" && record.proof === undefined) return Object.freeze({ status: "UNAVAILABLE", fromLogIndex, fromSize, reason: record.unavailable });
  const proof = Array.isArray(record.proof) ? record.proof.map(b64Hash) : undefined;
  if (proof === undefined || proof.some((h) => h === undefined)) return failed("REKOR_CONSISTENCY_MALFORMED: the receipt's proof is not a list of 32-byte hashes");
  if (!report.ok || report.checkpoint === null || report.log === null) return Object.freeze({ status: "FAILED", fromLogIndex, fromSize, ...receiptUnchecked("REKOR_CONSISTENCY_UNCHECKED", report) });
  const previous = earlier.find((k) => k.report.ok && k.report.log?.origin === report.log!.origin && k.report.logIndex === fromLogIndex);
  if (previous === undefined || previous.report.checkpoint === null) return failed(`REKOR_CONSISTENCY_NO_PREVIOUS: the proof starts at entry ${fromLogIndex} of ${report.log.origin}, which no earlier verified anchor of this history holds`);
  const previousRoot = Buffer.from(previous.report.checkpoint.rootHash.slice(2), "hex");
  if (previous.report.checkpoint.size !== fromSize || !previousRoot.equals(fromRoot)) return failed(`REKOR_CONSISTENCY_START_MISMATCH: the proof starts from a checkpoint that is not the one recorded with entry ${fromLogIndex}`);
  const root = Buffer.from(report.checkpoint.rootHash.slice(2), "hex");
  return verifyConsistency(fromSize, report.checkpoint.size, fromRoot, root, proof as Buffer[])
    ? Object.freeze({ status: "VERIFIED", fromLogIndex, fromSize })
    : failed(`REKOR_CONSISTENCY_INVALID: the proof does not take the tree of size ${fromSize} to this checkpoint's (size ${report.checkpoint.size})`);
}

/**
 * Checks the receipt of every Rekor anchor a replayed history records against pinned log keys (`rekorLogKey`), with
 * the owner keys in force at each anchored head. Offline: everything needed is in the receipt.
 */
/**
 * `unknownTimestampAuthority`: "fail" (default, anchor verify) fails a token from an authority that is not among
 * `timestampAuthorities`; "note" (everyday verify, which trusts only what the release pins) reports it as not checked.
 */
export function verifyRekorAnchors(state: ReplayState, options: Readonly<{ logs: readonly RekorLogKey[]; publisherKeys?: readonly string[]; witnesses?: readonly RekorWitnessKey[]; witnessThreshold?: number; timestampAuthorities?: readonly PinnedTsa[]; requireTimestamp?: boolean; unknownTimestampAuthority?: "fail" | "note" }>): readonly RekorAnchorCheck[] {
  const context = anchorContextOf(state);
  const checks: RekorAnchorCheck[] = [];
  state.events.forEach((event, eventPosition) => {
    if (event.type !== "ANCHOR_RECORDED") return;
    const data = event.data as { anchor?: unknown; anchoredHead?: HistoryHead; receipt?: unknown };
    if (data.anchor !== ANCHOR_KIND_NAMES.rekor || data.anchoredHead === undefined) return;
    const head = data.anchoredHead;
    const report = verifyRekorReceipt({
      receipt: data.receipt, anchoredHead: head, domain: context.domain, algorithm: context.algorithm, ownerKeys: contextKeysAt(context, head.position), logs: options.logs,
      ...(options.publisherKeys === undefined ? {} : { publisherKeys: options.publisherKeys }),
    });
    checks.push(Object.freeze({ eventId: event.id, eventPosition, anchoredHead: head, prefix: state.eventHistoryHashes[head.position] === head.hash ? "PREFIX_OK" : "MISMATCH", report, consistency: consistencyFor(data.receipt, report, checks),
      witness: witnessOf(data.receipt, report, options.logs, options.witnesses ?? [], options.witnessThreshold ?? 0),
      timestamps: timestampsOf(data.receipt, report, options.timestampAuthorities ?? [], options.requireTimestamp === true, options.unknownTimestampAuthority ?? "fail") }));
  });
  return Object.freeze(checks);
}

// ---------------------------------------------------------------- recording

/** The `ANCHOR_RECORDED` event (docs/HISTORY-FORMAT.md §10), unsigned: the caller adds the control authorization. */
export function anchorRecordedEvent(attestation: HeadAttestation, target: AnchorTarget, receipt: unknown, anchoredAt: U53, id: string): CanonicalEvent {
  const name = Object.hasOwn(ANCHOR_KIND_NAMES, target.kind) ? ANCHOR_KIND_NAMES[target.kind] : undefined;
  if (name === undefined) throw new EngineError("INVALID_INPUT", `unknown anchor kind ${JSON.stringify(target.kind)} (local, rekor or custom)`);
  return Object.freeze({
    id, type: "ANCHOR_RECORDED" as const, timestamp: anchoredAt,
    data: Object.freeze({ anchoredHead: attestation.head, anchor: name, receipt: boundedReceipt(receipt), anchoredAt }),
  });
}

/**
 * `attestation` is the anchored head attestation (the one submitted). `outcome` (CHECKPOINT-OUTCOME-01) carries the owner
 * attestation of the new pin when it is still pending, as `PostAppendOutcome.attestation` does on the owner writes; absent
 * when the pin was attested.
 */
export type AnchorResult = Readonly<{ attestation: HeadAttestation; receipt: Receipt; event: CanonicalEvent; head: HistoryHead; outcome?: PostAppendOutcome }>;

/**
 * End to end: attest the current head, submit it, then record the receipt as a
 * signed control event under the writer lock. `target` defaults to the local
 * anchor log `<history>.anchors`, the one `verify()` reads. After the append has committed, the owner attestation of the
 * new pin is settled as on every owner write: a benign failure (the signer could not sign now) is reported on
 * `outcome.attestation` as ATTESTATION_PENDING, a severe one is raised as COMMITTED_WITH_FINDING. Neither undoes the anchor.
 */
export async function anchorHead(store: HistoryStore, signer: Signer, target: AnchorTarget | undefined, options: Readonly<{ id: string; anchoredAt: U53 }>): Promise<AnchorResult> {
  target ??= localAnchorLog(anchorsPathFor(store.path));
  const state = store.state();
  if (!isTrellis(state.format)) throw new EngineError("UNSUPPORTED_VERSION", "anchoring needs an owner-signed history (format 1 or 2)");
  const context = anchorContextOf(state);
  // Format 2 (SPEC §7.4): the anchored attestation carries the state root and the projection head.
  const commitment = isFormat2(state.format) ? { stateRoot: rootAt(state, state.head.position)!, projectionHead: projectionHeadAt(state, state.head.position)! } : undefined;
  const attestation = await attestHead(signer, context.domain, state.head, context.algorithm, commitment);
  const receipt = await target.submit(attestation, context);
  const unsigned = anchorRecordedEvent(attestation, target, receipt, options.anchoredAt, options.id);
  const earlier = store.attestationFailure();
  const result = await store.withExclusiveWriter(async (writer) => {
    const previous = store.head();
    if (previous === undefined) throw new EngineError("HISTORY_EMPTY", "cannot anchor an empty history");
    const event = await signControlEvent(signer, unsigned, context.domain, previous, context.algorithm);
    return Object.freeze({ attestation, receipt, event, head: writer.appendAtExpectedHead(event, previous) });
  });
  // An asynchronous signer attests the new pin after the append (flush() still reports the failure too).
  await store.attestationsSettled();
  const { attestation: pending, severe } = attestationOutcome(store.attestationFailure(), earlier);
  if (severe !== undefined) throw committedWithFinding({ eventId: result.event.id, position: result.head.position }, "the owner attestation", severe);
  return pending === undefined ? result : Object.freeze({ ...result, outcome: Object.freeze({ attestation: pending }) });
}

/** Private descriptor-reader bridge: same local-anchor grammar, no path read. */
export function parseInspectAnchorLog(text: string, path: string): readonly AnchorLogEntry[] {
  const entries: AnchorLogEntry[] = [];
  const lines = text.split("\n");
  if (lines.at(-1) !== "") throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} ends with an incomplete line`, { location: path });
  lines.pop();
  lines.forEach((line, index) => {
    requireAnchorLineBytes(Buffer.byteLength(line, "utf8"),path,index);
    let entry: unknown;
    try {
      entry = JSON.parse(line);
    } catch {
      entry = undefined;
    }
    const attestation = isRecord(entry) ? entry.attestation : undefined;
    const head = isRecord(attestation) ? attestation.head : undefined;
    const receivedAt = isRecord(entry) ? entry.receivedAt : undefined;
    // Positions and times are canonical U53s; JSON.parse reads `-0` as -0 (fuzz VAST-FUZZ-01 F4).
    if (!isRecord(attestation) || !isRecord(head) || typeof head.hash !== "string" || !isU53(head.position) ||
      !isU53(head.canonicalTime) || typeof attestation.keyId !== "string" || (receivedAt !== undefined && !isU53(receivedAt))) {
      throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} line ${index + 1} is not an anchor log entry`, { location: path, line: index + 1 });
    }
    entries.push(Object.freeze({ attestation: attestation as unknown as HeadAttestation, ...(receivedAt === undefined ? {} : { receivedAt: receivedAt as U53 }) }));
  });
  return Object.freeze(entries);
}

/** Private streaming bridge: byte-identical existing per-line grammar and one-based error coordinates. */
export function parseInspectAnchorEntry(line: string, path: string, index: number): AnchorLogEntry {
  requireAnchorLineBytes(Buffer.byteLength(line,"utf8"),path,index);
  let entry: unknown;
  try {
    entry = JSON.parse(line);
  } catch {
    entry = undefined;
  }
  const attestation = isRecord(entry) ? entry.attestation : undefined;
  const head = isRecord(attestation) ? attestation.head : undefined;
  const receivedAt = isRecord(entry) ? entry.receivedAt : undefined;
  // Positions and times are canonical U53s; JSON.parse reads `-0` as -0 (fuzz VAST-FUZZ-01 F4).
  if (!isRecord(attestation) || !isRecord(head) || typeof head.hash !== "string" || !isU53(head.position) ||
    !isU53(head.canonicalTime) || typeof attestation.keyId !== "string" || (receivedAt !== undefined && !isU53(receivedAt))) {
    throw new EngineError("ANCHOR_LOG_UNREADABLE", `anchor log ${path} line ${index + 1} is not an anchor log entry`, { location: path, line: index + 1 });
  }
  return Object.freeze({ attestation: attestation as unknown as HeadAttestation, ...(receivedAt === undefined ? {} : { receivedAt: receivedAt as U53 }) });
}
