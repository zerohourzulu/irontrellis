/**
 * Per-reader checkpoint pins (CHECKPOINT-READER-PINS-DESIGN-01; Astra-Sec conditions 20261110T162921Z): the bounded,
 * disposable, engine-private cache `<history>.reader-pins` of extra `irontrellis-head-attestation/2` objects, one per
 * (history, snapshot position, signer key). The cache is an untrusted accelerator: never an anchor, a source of key
 * epochs, a signed-head floor, a witness policy or an input to `.head`. This module only stores and reads bytes. Every
 * signature, class, epoch, threshold and root check belongs to the reader that uses an entry (store.ts resume).
 *
 * Format: JSON lines. A header line `{"historyId":...,"version":"irontrellis-reader-pins/1"}`, then one canonical /2
 * attestation per line, sorted by (head.position, keyId), each tuple at most once. Bounds are enforced BEFORE any decoding,
 * splitting or parsing (Astra-Sec 20261110T205237Z item 3): at most 1 MiB in total (fstat before the read, and the read
 * itself stops at the bound plus one byte); then one pass over the raw bytes counts lines and measures each line, and stops
 * at the first line past header + 128 entries or the first line over 8 KiB. Only then is the text decoded and split, and
 * each line parsed strictly, at depth 4. An OK read carries the SHA-256 of exactly the bytes it parsed (item 4), never of
 * a second read.
 *
 * Reading never throws. Absent is ABSENT. A file that is not a private (owner-only), single-link regular file, is over a
 * bound, is not canonical, or names another history is UNUSABLE: the reader ignores the whole cache (FULL_REPLAY costs
 * performance only). Two entries for the same (position, keyId) tuple make that TUPLE unusable: neither is used (never
 * "pick one"); the rest stay usable.
 *
 * Writing happens only under the history's exclusive writer lock (the interprocess lock the caller holds). It goes
 * through a temporary file (created exclusively, owner-only, no-follow), fsync, rename over the cache and a directory
 * fsync. Over the entry bound it evicts deterministically (lowest position first, then keyId) and reports what it
 * evicted. A conflicting replacement for an existing tuple is refused (READER_PIN_CONFLICT), never overwritten.
 */
import { createHash, randomInt } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, openSync, readSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalEncode, isContentHash, isU53 } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { openNewFileAtName, replaceFileSync, syncDirectorySync, writeAllSync } from "./platform.ts";
import { HEAD_ATTESTATION_VERSION_2 } from "./signer.ts";
import { parseStrictJson } from "./strict-json.ts";
import type { ContentHash, U53 } from "./types.ts";

export const READER_PINS_VERSION = "irontrellis-reader-pins/1";
export const READER_PINS_MAX_BYTES = 1_048_576;
export const READER_PINS_MAX_ENTRIES = 128;
export const READER_PIN_MAX_LINE_BYTES = 8_192;

/** A cached /2 attestation as stored: exactly the canonical /2 object (signature not checked here). */
export type ReaderPin = Readonly<{
  version: typeof HEAD_ATTESTATION_VERSION_2; domain: unknown; head: Readonly<{ hash: ContentHash; position: U53; canonicalTime: U53 }>;
  stateRoot: ContentHash; projectionHead: ContentHash | null; keyId: string; scheme: string; signature: string;
}>;
export type ReaderPinTuple = Readonly<{ position: U53; keyId: string }>;
export type ReaderPinsRead = Readonly<{
  status: "ABSENT" | "OK" | "UNUSABLE";
  /** Why the whole cache is unusable (bounded text, no file content), when status is UNUSABLE. */
  reason?: string;
  /** Usable entries: well-formed, for this history, with a tuple that occurs once. */
  entries: readonly ReaderPin[];
  /** Tuples that occur more than once: unusable, reported, never chosen between. */
  conflicts: readonly ReaderPinTuple[];
  /** When status is OK: "0x" + SHA-256 of exactly the bytes this read parsed (the resident guard's resume input). */
  sha256?: string;
}>;

export const readerPinsPathFor = (historyFile: string): string => `${historyFile}.reader-pins`;

const ATTESTATION_KEYS = ["domain", "head", "keyId", "projectionHead", "scheme", "signature", "stateRoot", "version"];
const HEAD_KEYS = ["canonicalTime", "hash", "position"];
const sameKeys = (value: object, keys: readonly string[]): boolean => {
  const own = Object.keys(value).sort();
  return own.length === keys.length && own.every((k, i) => k === keys[i]);
};
const isPinShape = (value: unknown): value is ReaderPin => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || !sameKeys(value, ATTESTATION_KEYS)) return false;
  const v = value as Record<string, unknown>, head = v.head as Record<string, unknown> | null;
  return v.version === HEAD_ATTESTATION_VERSION_2 && head !== null && typeof head === "object" && !Array.isArray(head) && sameKeys(head, HEAD_KEYS) &&
    isContentHash(head.hash) && isU53(head.position) && isU53(head.canonicalTime) && isContentHash(v.stateRoot) &&
    (v.projectionHead === null || isContentHash(v.projectionHead)) && typeof v.keyId === "string" && v.keyId.length > 0 && v.keyId.length <= 256 &&
    typeof v.scheme === "string" && v.scheme.length > 0 && v.scheme.length <= 64 && typeof v.signature === "string" && v.signature.length <= 1024 &&
    v.domain !== null && typeof v.domain === "object" && !Array.isArray(v.domain);
};
const compareTuples = (a: ReaderPinTuple, b: ReaderPinTuple): number => a.position - b.position || (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0);
const tupleOf = (pin: ReaderPin): ReaderPinTuple => ({ position: pin.head.position, keyId: pin.keyId });
const headerLine = (historyId: ContentHash): string => canonicalEncode({ historyId, version: READER_PINS_VERSION });
const unusable = (reason: string): ReaderPinsRead => Object.freeze({ status: "UNUSABLE", reason, entries: Object.freeze([]), conflicts: Object.freeze([]) });

/**
 * Reads the cache for history `historyId` (recordHash(0)). Never throws: anything but a valid private canonical cache is
 * ABSENT or UNUSABLE, and a duplicated tuple is dropped as a conflict.
 */
export function readReaderPins(path: string, historyId: ContentHash): ReaderPinsRead {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    return code === "ENOENT" ? Object.freeze({ status: "ABSENT", entries: Object.freeze([]), conflicts: Object.freeze([]) }) : unusable(`cannot open (${String(code)})`);
  }
  let bytes: Buffer;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return unusable("not a regular file");
    if (stat.nlink !== 1) return unusable("more than one link");
    if (process.platform !== "win32" && ((stat.mode & 0o077) !== 0 || (typeof process.getuid === "function" && stat.uid !== process.getuid()))) return unusable("not private to this user");
    if (stat.size > READER_PINS_MAX_BYTES) return unusable(`over ${READER_PINS_MAX_BYTES} bytes`);
    // Read at most the bound plus one byte, so a file that grew after the fstat is still caught.
    const buffer = Buffer.alloc(Math.min(stat.size, READER_PINS_MAX_BYTES) + 1);
    let filled = 0;
    for (;;) {
      const n = readSync(fd, buffer, filled, buffer.length - filled, null);
      if (n === 0) break;
      filled += n;
      if (filled === buffer.length) break;
    }
    if (filled > READER_PINS_MAX_BYTES || filled !== stat.size) return unusable("changed while read");
    bytes = buffer.subarray(0, filled);
  } catch (error) {
    return unusable(`cannot read (${String((error as { code?: unknown }).code ?? "error")})`);
  } finally {
    closeSync(fd);
  }
  // Bounds on the raw bytes first: no string, array or JSON node is made for a file over the line or entry bound.
  const shape = rawShape(bytes);
  if (shape !== undefined) return unusable(shape);
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { return unusable("not UTF-8"); }
  const lines = text.slice(0, -1).split("\n");
  if (lines[0] !== headerLine(historyId)) return unusable("header is not this history's");
  const parsed: ReaderPin[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (Buffer.byteLength(line) > READER_PIN_MAX_LINE_BYTES) return unusable(`line ${i} over ${READER_PIN_MAX_LINE_BYTES} bytes`);
    let value: unknown;
    try { value = parseStrictJson(line, 4); } catch { return unusable(`line ${i} is not strict JSON`); }
    if (!isPinShape(value)) return unusable(`line ${i} is not a /2 attestation`);
    if (canonicalEncode(value) !== line) return unusable(`line ${i} is not canonical`);
    if (parsed.length > 0 && compareTuples(tupleOf(parsed.at(-1)!), tupleOf(value)) > 0) return unusable(`line ${i} is out of order`);
    parsed.push(Object.freeze(value));
  }
  // A tuple that occurs more than once is unusable: none of its entries is used.
  const counts = new Map<string, number>();
  for (const pin of parsed) { const k = `${pin.head.position}\u0000${pin.keyId}`; counts.set(k, (counts.get(k) ?? 0) + 1); }
  const entries = parsed.filter((pin) => counts.get(`${pin.head.position}\u0000${pin.keyId}`) === 1);
  const conflicts: ReaderPinTuple[] = [];
  for (const [k, n] of counts) if (n > 1) { const [p, keyId] = k.split("\u0000"); conflicts.push(Object.freeze({ position: Number(p) as U53, keyId: keyId! })); }
  return Object.freeze({ status: "OK", entries: Object.freeze(entries), conflicts: Object.freeze(conflicts.sort(compareTuples)),
    sha256: "0x" + createHash("sha256").update(bytes).digest("hex") });
}
/**
 * One pass over the raw bytes, before any decoding: the file ends with a newline, holds at most 1 + 128 lines, and no line
 * is over 8 KiB. Returns why not, or undefined. It stops at the first violation, so a newline-dense file costs one scan of
 * at most 1 MiB and makes nothing.
 */
const rawShape = (bytes: Uint8Array): string | undefined => {
  if (bytes.length === 0 || bytes[bytes.length - 1] !== 0x0a) return "not newline-terminated";
  let lines = 0, start = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] !== 0x0a) continue;
    if (i - start > READER_PIN_MAX_LINE_BYTES) return `line ${lines} over ${READER_PIN_MAX_LINE_BYTES} bytes`;
    lines += 1;
    if (lines > 1 + READER_PINS_MAX_ENTRIES) return `over ${READER_PINS_MAX_ENTRIES} entries`;
    start = i + 1;
  }
  return undefined;
};

export type ReaderPinsWrite = Readonly<{ written: number; evicted: readonly ReaderPinTuple[]; replacedUnusable: boolean; unchanged: boolean }>;

/**
 * Adds `pin` to the cache of history `historyId`. Call only under the history's exclusive writer lock. A tuple already
 * present with the same canonical bytes is a no-op (`unchanged`); with other bytes it is refused (READER_PIN_CONFLICT),
 * never replaced. An UNUSABLE cache is replaced by a fresh one (the old content was disposable). Over the entry bound
 * the lowest (position, keyId) tuples are evicted first, and they are reported.
 */
export function addReaderPin(path: string, historyId: ContentHash, pin: ReaderPin, options: Readonly<{ fsync?: boolean }> = {}): ReaderPinsWrite {
  if (!isPinShape(pin)) throw new EngineError("INVALID_INPUT", "a reader pin must be a /2 head attestation");
  const current = readReaderPins(path, historyId);
  const tuple = tupleOf(pin), line = canonicalEncode(pin);
  if (current.conflicts.some((c) => compareTuples(c, tuple) === 0)) throw new EngineError("READER_PIN_CONFLICT", `the cache already holds conflicting entries for position ${tuple.position} and key ${tuple.keyId}`, { position: tuple.position, keyId: tuple.keyId });
  const existing = current.entries.find((e) => compareTuples(tupleOf(e), tuple) === 0);
  if (existing !== undefined) {
    if (canonicalEncode(existing) === line) return Object.freeze({ written: current.entries.length, evicted: Object.freeze([]), replacedUnusable: false, unchanged: true });
    throw new EngineError("READER_PIN_CONFLICT", `the cache already holds another attestation for position ${tuple.position} and key ${tuple.keyId}`, { position: tuple.position, keyId: tuple.keyId });
  }
  // Conflicted tuples stay out of the rewritten file (they were never usable); keeping them would keep them conflicted.
  const next = [...current.entries, Object.freeze(pin)].sort((a, b) => compareTuples(tupleOf(a), tupleOf(b)));
  const evicted: ReaderPinTuple[] = [];
  while (next.length > READER_PINS_MAX_ENTRIES) evicted.push(tupleOf(next.shift()!));
  let body = `${headerLine(historyId)}\n`;
  for (const entry of next) body += `${canonicalEncode(entry)}\n`;
  while (Buffer.byteLength(body) > READER_PINS_MAX_BYTES && next.length > 0) {
    evicted.push(tupleOf(next.shift()!));
    body = `${headerLine(historyId)}\n` + next.map((e) => `${canonicalEncode(e)}\n`).join("");
  }
  if (!next.some((e) => compareTuples(tupleOf(e), tuple) === 0)) throw new EngineError("INVALID_INPUT", "the new reader pin does not fit the cache bounds");
  writeCacheAtomically(path, body, options.fsync !== false);
  return Object.freeze({ written: next.length, evicted: Object.freeze(evicted), replacedUnusable: current.status === "UNUSABLE", unchanged: false });
}

let temporaryCounter = randomInt(2 ** 40); // random, as in store.ts: never the name a killed process with this pid left
const writeCacheAtomically = (path: string, text: string, fsync: boolean): void => {
  const temporary = `${path}.tmp-${process.pid}-${(temporaryCounter += 1)}`;
  const fd = openNewFileAtName(temporary, 0o600, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0)); // MR-483: Windows has no O_NOFOLLOW
  try {
    writeAllSync(fd, Buffer.from(text));
    if (fsync) fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw error;
  }
  closeSync(fd);
  try { replaceFileSync(temporary, path); } catch (error) {
    try { unlinkSync(temporary); } catch { /* best effort */ }
    throw error;
  }
  if (fsync) syncDirectorySync(dirname(path));
};
