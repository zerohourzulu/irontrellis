/**
 * Read-only reader for the Continuity 0.3 preview directory store (`continuity-directory-history/1`, profile
 * `continuity-segmented-local/1`), the format Continuity 0.3.0-preview.10.2 wrote: `manifest.json` plus content-addressed
 * segments `segments/<sha256>.jsonl`, one tagged-tuple `continuity-event/0.2` event per line, and, after a migration,
 * a `continuity-migrated-file/1` marker in place of the old single-file history.
 *
 * It makes every check the frozen reference reader makes about the container
 * (packages/reference-0.3/packages/core-0.3/src/history-store/store.ts readManifest/readSnapshot, codec.ts decodeEvent):
 * the manifest's exact shape, instance (UUIDv4), generation, phase, genesis hash and head; the migration record's shape;
 * the profile limits; each segment descriptor's shape, a digest used once, contiguous positions, and its canonical
 * bytes, nodes and encoded bytes, recomputed from the segment and summed against the manifest; the segment's digest,
 * size and line count; the strict, canonical tagged encoding of every event with the codec's node, depth and array
 * limits; the genesis hash; the migration source head as a prefix of the history. The events are then replayed by
 * IronTrellis's legacy replay, which must accept them at exactly the manifest's head.
 *
 * What it does not check, unlike the reference reader at the machine that wrote the store: the migration binding's
 * machine-local parts (the configuration files and the marker at the absolute paths the manifest names, the
 * source-original.bin backup, the artifact files) and the 0.3 capacity census (room for further writes). A store is
 * read at its manifest head, read only; nothing is written. Every file is read as a regular file, without blocking,
 * with its size limit applied before the read.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, statSync, type Stats } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, posix, resolve } from "node:path";
import { canonicalEncode, compareProtocolStrings } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { LEGACY_FORMAT } from "./events.ts";
import { hashCanonical, hashEventHistory } from "./hash.ts";
import { replay } from "./replay.ts";

export const CONTINUITY_DIRECTORY_FORMAT = "continuity-directory-history/1";
export const CONTINUITY_DIRECTORY_PROFILE = "continuity-segmented-local/1";
export const CONTINUITY_MIGRATED_MARKER_VERSION = "continuity-migrated-file/1";

/** The reference profile (core-0.2 history CONTINUATION_PROFILE) and store limits (history-store/codec.ts LIMITS). */
const P = Object.freeze({ maxEvents: 1024, maxCanonicalHistoryBytes: 6 * 1024 * 1024, maxEventNodes: 512, maxEventDepth: 16, maxEventArrayMembers: 32, maxHistoryNodes: 524288 });
const LIMITS = Object.freeze({ eventBytes: 32768, segmentEvents: 64, segmentBytes: 2 * 1024 * 1024, historyBytes: 32 * 1024 * 1024, manifestBytes: 1024 * 1024, descriptorBytes: 512, segments: 1024, artifacts: 64, artifactBytes: 1024 * 1024, markerBytes: 4096 });

export type ContinuityHead = Readonly<{ hash: string; position: number; canonicalTime: number }>;
export type ContinuityDirectoryHistory = Readonly<{
  /** The store directory read, and the marker that named it (when the path was a marker). */
  store: string;
  marker: string | null;
  phase: "ACTIVE" | "INACTIVE";
  instance: string;
  generation: number;
  head: ContinuityHead;
  /** The decoded `continuity-event/0.2` events, oldest first (bigints as BigInt). */
  events: readonly unknown[];
  migrated: boolean;
  /**
   * Store paths other users on this machine could change: group- or other-writable, or owned by another user (the 0.3
   * reference reader refuses such a store; this reader reads it, because old histories stay readable, and says so:
   * `CONTINUITY_EXPOSED_WARNING`). Empty when every file and directory read is the user's own and owner-writable only.
   * Not checked on Windows, where POSIX modes do not apply.
   */
  exposed: readonly string[];
}>;

/** What a reader says when `exposed` is not empty (Coordinator ruling, 4 Nov 2026). */
export const CONTINUITY_EXPOSED_WARNING = "can be changed by other users on this machine; content checks passed; protect the files";
/** Why `info` is exposed, or undefined: the reference reader's rule (files.js: mode & 0o022, or another owner). */
const exposure = (info: Stats): string | undefined => {
  if (process.platform === "win32") return undefined;
  if ((info.mode & 0o022) !== 0) return (info.mode & 0o002) !== 0 ? "writable by other users" : "group-writable";
  if (typeof process.getuid === "function" && info.uid !== process.getuid()) return "owned by another user";
  return undefined;
};

/** A refusal: INVALID_HISTORY with the reference reader's reason code (MANIFEST_INVALID, SEGMENT_CORRUPT, ...). */
const fail = (reason: string, message: string): never => {
  throw new EngineError("INVALID_HISTORY", `Continuity 0.3 directory store: ${reason}: ${message}`, { reason });
};
const sha256 = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const exact = (v: unknown, keys: readonly string[], what: string): Record<string, unknown> => {
  if (!isRecord(v) || Object.keys(v).length !== keys.length || Object.keys(v).some((k) => !keys.includes(k))) fail("FORMAT_INVALID", `${what} must have exactly ${keys.join(", ")}`);
  return v as Record<string, unknown>;
};
const integer = (v: unknown, max: number): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && !Object.is(v, -0) && v <= max;
const digest = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const uuid = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const json = (v: unknown): Buffer => Buffer.from(`${JSON.stringify(v)}\n`);

/**
 * The whole of a regular file, at most `max` bytes, opened without blocking (a FIFO or device is refused at once) and
 * checked with fstat on that descriptor before anything is read. Store files are never followed through a symlink.
 */
function readBounded(path: string, max: number, what: string, followSymlink = false, exposed?: string[]): Buffer {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (followSymlink ? 0 : constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    const code = (error as { code?: string }).code;
    return fail(code === "ENOENT" ? "STORE_NOT_FOUND" : code === "ELOOP" ? "FILE_INVALID" : "READ_UNAVAILABLE", `${what} (${path}) cannot be opened${code === "ELOOP" ? ": it is a symlink" : `: ${code ?? String(error)}`}`);
  }
  try {
    const info = fstatSync(fd);
    if (!info.isFile()) fail("FILE_INVALID", `${what} (${path}) is not a regular file`);
    const why = exposure(info);
    if (why !== undefined) exposed?.push(`${path} (${why})`);
    if (info.size > max) fail(what === "manifest.json" ? "MANIFEST_LIMIT" : "SEGMENT_LIMIT", `${what} is ${info.size} bytes, more than ${max}`);
    const bytes = Buffer.alloc(info.size);
    let done = 0;
    while (done < bytes.length) {
      const n = readSync(fd, bytes, done, bytes.length - done, done);
      if (n === 0) break;
      done += n;
    }
    // The file grew or shrank while it was read: refuse rather than use a partial or longer copy.
    if (done !== info.size || readSync(fd, Buffer.alloc(1), 0, 1, done) !== 0) fail("FILE_INVALID", `${what} changed while it was read`);
    return bytes;
  } finally {
    closeSync(fd);
  }
}

/** The reference writer's JSON (`JSON.stringify(value) + "\n"`), byte for byte; anything else is a changed file. */
function parseExact(bytes: Buffer, what: string): unknown {
  let value: unknown;
  try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { return fail("ENCODING_INVALID", `${what} is not UTF-8 JSON`); }
  if (!json(value).equals(bytes)) fail("ENCODING_INVALID", `${what} is not in the writer's exact encoding`);
  return value;
}

const checkHead = (v: unknown, what: string): ContinuityHead => {
  const h = exact(v, ["hash", "position", "canonicalTime"], what);
  if (typeof h.hash !== "string" || !/^0x[0-9a-f]{64}$/.test(h.hash) || !integer(h.position, P.maxEvents - 1) || !integer(h.canonicalTime, Number.MAX_SAFE_INTEGER)) fail("MANIFEST_INVALID", `${what} is malformed`);
  return h as ContinuityHead;
};
// f21 round 3: the source is metadata naming where the store was migrated, never opened here. A store migrated on Linux
// or macOS names a POSIX path, which Windows path rules do not call absolute; on Windows that form is accepted too.
const absolute = (p: unknown): boolean => typeof p === "string" && p.length <= 4096 && (resolve(p) === p || (process.platform === "win32" && posix.resolve(p) === p));
function checkMigration(v: unknown): Record<string, unknown> | null {
  if (v === null) return null;
  const m = exact(v, ["id", "source", "sourceDigest", "sourceHead", "configurationFiles", "artifacts"], "manifest.migration");
  if (!uuid(m.id) || !absolute(m.source) || !digest(m.sourceDigest)) fail("MANIFEST_INVALID", "manifest.migration's id, source or sourceDigest is malformed");
  checkHead(m.sourceHead, "manifest.migration.sourceHead");
  const files = m.configurationFiles;
  if (!Array.isArray(files) || files.length < 1 || files.length > 16 || new Set(files).size !== files.length || !files.every(absolute)) fail("MANIFEST_INVALID", "manifest.migration.configurationFiles is malformed");
  if (!Array.isArray(m.artifacts) || m.artifacts.length > LIMITS.artifacts) fail("MANIFEST_INVALID", "manifest.migration.artifacts is malformed");
  const names = new Set<string>();
  for (const a of m.artifacts as unknown[]) {
    const r = exact(a, ["name", "digest", "bytes"], "a migration artifact");
    if (typeof r.name !== "string" || !/^artifact-[0-9]{2}\.bin$/.test(r.name) || names.has(r.name) || !digest(r.digest) || !integer(r.bytes, LIMITS.artifactBytes)) fail("MANIFEST_INVALID", "a migration artifact is malformed or listed twice");
    names.add(r.name as string);
  }
  return m;
}

/** The manifest, checked as the reference decodeManifest checks it (shape, values, limits, descriptor sums). */
function decodeManifest(bytes: Buffer): Record<string, unknown> {
  const m = exact(parseExact(bytes, "manifest.json"), ["format", "profile", "instance", "generation", "phase", "genesisHash", "head", "canonicalBytes", "nodes", "encodedBytes", "segments", "migration"], "manifest");
  if (m.format !== CONTINUITY_DIRECTORY_FORMAT || m.profile !== CONTINUITY_DIRECTORY_PROFILE) fail("MANIFEST_INVALID", `format ${String(m.format)} / profile ${String(m.profile)} (expected ${CONTINUITY_DIRECTORY_FORMAT} / ${CONTINUITY_DIRECTORY_PROFILE})`);
  if (!uuid(m.instance) || !integer(m.generation, 4096) || !["ACTIVE", "INACTIVE"].includes(m.phase as string) || typeof m.genesisHash !== "string" || !/^0x[0-9a-f]{64}$/.test(m.genesisHash)) {
    fail("MANIFEST_INVALID", "the manifest's instance, generation, phase or genesis hash is malformed");
  }
  const head = checkHead(m.head, "manifest.head");
  checkMigration(m.migration);
  if (!integer(m.canonicalBytes, P.maxCanonicalHistoryBytes) || !integer(m.nodes, P.maxHistoryNodes) || !integer(m.encodedBytes, LIMITS.historyBytes) ||
      !Array.isArray(m.segments) || m.segments.length < 1 || m.segments.length > LIMITS.segments) fail("MANIFEST_INVALID", "the manifest's totals or segment list are out of range");
  let position = 0, canonical = 0, nodes = 0, encoded = 0;
  const digests = new Set<string>();
  for (const d of m.segments as unknown[]) {
    const r = exact(d, ["digest", "start", "count", "canonicalBytes", "nodes", "encodedBytes"], "a segment descriptor");
    if (!digest(r.digest) || digests.has(r.digest) || r.start !== position || !integer(r.count, LIMITS.segmentEvents) || r.count === 0 ||
        !integer(r.canonicalBytes, 512 * 1024) || !integer(r.nodes, P.maxEventNodes * LIMITS.segmentEvents) || !integer(r.encodedBytes, LIMITS.segmentBytes) || r.encodedBytes === 0 ||
        json(r).length > LIMITS.descriptorBytes) fail("MANIFEST_INVALID", `segment descriptor ${digests.size} is malformed, out of order, or names a segment twice`);
    position += r.count as number; canonical += r.canonicalBytes as number; nodes += r.nodes as number; encoded += r.encodedBytes as number;
    digests.add(r.digest as string);
  }
  if (position !== head.position + 1 || canonical !== m.canonicalBytes || nodes !== m.nodes || encoded !== m.encodedBytes) fail("MANIFEST_INVALID", "the segment descriptors do not add up to the manifest's head and totals");
  return m;
}

/** Tagged-tuple decoding with the reference codec's limits (decodeEvent): nodes, depth, array members; canonical form only. */
function decodeEvent(bytes: Buffer, at: number): unknown {
  if (bytes.length > LIMITS.eventBytes) fail("ENCODED_EVENT_LIMIT", `event ${at} is larger than ${LIMITS.eventBytes} bytes`);
  let nodes = 0, arrays = 0;
  const visit = (value: unknown, depth: number): unknown => {
    if (++nodes > P.maxEventNodes || depth > P.maxEventDepth) fail("ENCODED_EVENT_LIMIT", `event ${at} exceeds the node or depth limit`);
    if (!Array.isArray(value)) return fail("ENCODING_INVALID", `event ${at} is not tagged`);
    const [tag, body] = value as [unknown, unknown];
    if (tag === "null" && value.length === 1) return null;
    if (value.length !== 2) return fail("ENCODING_INVALID", `event ${at} has a malformed tagged value`);
    if (tag === "string" && typeof body === "string") return body;
    if (tag === "boolean" && typeof body === "boolean") return body;
    if (tag === "number" && integer(body, Number.MAX_SAFE_INTEGER)) return body;
    if (tag === "bigint" && typeof body === "string" && /^(0|[1-9][0-9]*)$/.test(body) && body.length <= 78) {
      const n = BigInt(body);
      if (n < (1n << 256n)) return n;
    }
    if (tag === "array" && Array.isArray(body)) {
      arrays += body.length;
      if (arrays > P.maxEventArrayMembers) fail("ENCODED_EVENT_LIMIT", `event ${at} has more than ${P.maxEventArrayMembers} array members`);
      return body.map((v) => visit(v, depth + 1));
    }
    if (tag === "object" && Array.isArray(body)) {
      if (nodes + body.length > P.maxEventNodes) fail("ENCODED_EVENT_LIMIT", `event ${at} exceeds the node limit`);
      nodes += body.length;
      const result: Record<string, unknown> = Object.create(null);
      for (const entry of body) {
        if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string" || Object.hasOwn(result, entry[0])) fail("ENCODING_INVALID", `event ${at} has a malformed tagged object`);
        Object.defineProperty(result, entry[0] as string, { value: visit(entry[1], depth + 1), enumerable: true });
      }
      return result;
    }
    return fail("ENCODING_INVALID", `event ${at} has a malformed tagged value`);
  };
  const decoded = visit(parseExact(bytes, `event ${at}`), 0);
  if (!json(encodeTagged(decoded)).equals(bytes)) fail("ENCODING_INVALID", `event ${at} is not canonically tagged`);
  return decoded;
}
const encodeTagged = (v: unknown): unknown => v === null ? ["null"] : Array.isArray(v) ? ["array", v.map(encodeTagged)]
  : typeof v === "object" ? ["object", Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, encodeTagged(x)])]
    : typeof v === "bigint" ? ["bigint", v.toString()] : [typeof v, v];
/**
 * F1C: the legacy writer's tagged form (store.ts legacyLineV1, the Continuity 0.2 reference store): each record's keys
 * inserted in code-point order, then enumerated as ECMAScript does. The store reads back only these exact bytes.
 */
const encodeTaggedSorted = (v: unknown): unknown => {
  if (v === null || typeof v !== "object") return encodeTagged(v);
  if (Array.isArray(v)) return ["array", v.map(encodeTaggedSorted)];
  const ordered: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(v).sort(compareProtocolStrings)) ordered[key] = (v as Record<string, unknown>)[key];
  return ["object", Object.entries(ordered).map(([k, x]) => [k, encodeTaggedSorted(x)])];
};
/** The reference census (store.ts countNodes): one per value, plus one per object key. */
const countNodes = (v: unknown): number => 1 + (Array.isArray(v) ? v.reduce<number>((n, x) => n + countNodes(x), 0)
  : v !== null && typeof v === "object" ? Object.values(v).reduce<number>((n, x) => n + 1 + countNodes(x), 0) : 0);

/** True when `path` is a Continuity 0.3 store directory or a `continuity-migrated-file/1` marker (a cheap first look). */
export function isContinuityDirectoryHistory(path: string): boolean {
  try {
    if (statSync(path).isDirectory()) {
      // A surviving segments directory identifies an incomplete store so the reader can name a missing manifest.
      return statSync(join(path, "manifest.json"), { throwIfNoEntry: false })?.isFile() === true
        || statSync(join(path, "segments"), { throwIfNoEntry: false })?.isDirectory() === true;
    }
    const bytes = readBounded(path, LIMITS.markerBytes, "the marker", true);
    return (JSON.parse(bytes.toString("utf8")) as { version?: unknown } | null)?.version === CONTINUITY_MIGRATED_MARKER_VERSION;
  } catch {
    return false;
  }
}

/**
 * Reads a Continuity 0.3 directory store (the directory, or the `continuity-migrated-file/1` marker that names it),
 * checked as described above, and replays it with the legacy replay. Throws INVALID_HISTORY with a reference reason
 * code on any defect; returns the events at exactly the manifest head.
 */
export function readContinuityDirectoryHistory(path: string): ContinuityDirectoryHistory {
  const abs = resolve(path);
  const exposed: string[] = [];
  let store = abs, marker: Record<string, unknown> | null = null;
  if (!statSync(abs).isDirectory()) {
    const parsed = parseExact(readBounded(abs, LIMITS.markerBytes, "the marker", true, exposed), "the marker");
    if ((parsed as { version?: unknown } | null)?.version !== CONTINUITY_MIGRATED_MARKER_VERSION) fail("NOT_A_DIRECTORY_HISTORY", `${abs} is neither a store directory nor a ${CONTINUITY_MIGRATED_MARKER_VERSION} marker`);
    marker = exact(parsed, ["version", "migrationId", "target", "instance", "sourceDigest", "sourceHead"], "the marker");
    if (marker.version !== CONTINUITY_MIGRATED_MARKER_VERSION || !uuid(marker.migrationId) || !absolute(marker.target) || !uuid(marker.instance) || !digest(marker.sourceDigest)) fail("NOT_A_DIRECTORY_HISTORY", `${abs} is not a ${CONTINUITY_MIGRATED_MARKER_VERSION} marker`);
    checkHead(marker.sourceHead, "the marker's sourceHead");
    // The marker names the store by the absolute path it had when it was written; a moved store is looked for beside it.
    const candidates = [marker.target as string, join(dirname(abs), "store")];
    const found = candidates.find((p) => { try { return statSync(join(p, "manifest.json")).isFile(); } catch { return false; } });
    if (found === undefined) fail("STORE_NOT_FOUND", `the marker names ${String(marker.target)}, which holds no manifest.json, and no store sits beside it`);
    store = found!;
  }
  // The directories the reference reader checks (it refuses an exposed one; this reader notes it).
  for (const dir of [store, join(store, "segments")]) {
    try {
      const why = exposure(lstatSync(dir));
      if (why !== undefined) exposed.push(`${dir} (${why})`);
    } catch { /* a missing segments directory is refused below, when a segment is read */ }
  }
  const m = decodeManifest(readBounded(join(store, "manifest.json"), LIMITS.manifestBytes, "manifest.json", false, exposed));
  const migration = m.migration as Record<string, unknown> | null;
  if (marker !== null) {
    // The marker and the manifest agree on the migration (the machine-local paths aside).
    if (migration === null || marker.migrationId !== migration.id || marker.instance !== m.instance || marker.sourceDigest !== migration.sourceDigest || canonicalEncode(marker.sourceHead) !== canonicalEncode(migration.sourceHead)) {
      fail("MIGRATION_MARKER_MISMATCH", "the marker does not describe the migration its store's manifest records");
    }
  }
  const events: unknown[] = [];
  for (const d of m.segments as Record<string, unknown>[]) {
    const bytes = readBounded(join(store, "segments", `${d.digest as string}.jsonl`), LIMITS.segmentBytes, `segment ${d.digest as string}`, false, exposed);
    if (bytes.length !== d.encodedBytes || sha256(bytes) !== d.digest || bytes.at(-1) !== 10) fail("SEGMENT_CORRUPT", `segment ${d.digest as string} does not match its descriptor`);
    let lines: string[];
    try { lines = new TextDecoder("utf-8", { fatal: true }).decode(bytes).split("\n"); } catch { return fail("SEGMENT_CORRUPT", `segment ${d.digest as string} is not UTF-8`); }
    lines.pop();
    if (lines.length !== d.count) fail("SEGMENT_CORRUPT", `segment ${d.digest as string} holds ${lines.length} events, its descriptor ${String(d.count)}`);
    let segmentCanonical = 0, segmentNodes = 0;
    for (const line of lines) {
      const event = decodeEvent(Buffer.from(`${line}\n`), events.length);
      events.push(event);
      segmentCanonical += Buffer.byteLength(canonicalEncode(event));
      segmentNodes += countNodes(event);
    }
    if (segmentCanonical !== d.canonicalBytes || segmentNodes !== d.nodes) fail("SEGMENT_CORRUPT", `segment ${d.digest as string}'s canonical bytes or node count differ from its descriptor`);
  }
  const head = m.head as ContinuityHead;
  if (hashEventHistory(events.slice(0, 1), LEGACY_FORMAT) !== m.genesisHash) fail("MANIFEST_INVALID", "the genesis hash differs from the manifest's");
  const result = replay(events as never);
  if (result.status !== "ACCEPTED") fail("HISTORY_REJECTED", `the legacy replay rejects the history (${result.code}${result.position === undefined ? "" : ` at position ${result.position}`})`);
  const replayed = (result as { head: ContinuityHead }).head;
  if (replayed.hash !== head.hash || replayed.position !== head.position || replayed.canonicalTime !== head.canonicalTime) fail("HEAD_MISMATCH", "the replayed head differs from the manifest's head");
  if (migration !== null) {
    const source = migration.sourceHead as ContinuityHead;
    const prefix = replay(events.slice(0, source.position + 1) as never);
    const prefixHead = prefix.status === "ACCEPTED" ? (prefix as { head: ContinuityHead }).head : undefined;
    if (prefixHead === undefined || prefixHead.hash !== source.hash || prefixHead.position !== source.position || prefixHead.canonicalTime !== source.canonicalTime) {
      fail("SOURCE_PREFIX_MISMATCH", "the migrated source's head is not a prefix of the store's history");
    }
  }
  return Object.freeze({
    store, marker: marker === null ? null : abs, phase: m.phase as "ACTIVE" | "INACTIVE", instance: m.instance as string, generation: m.generation as number,
    head: Object.freeze({ ...head }), events: Object.freeze(events), migrated: migration !== null, exposed: Object.freeze(exposed),
  });
}

/**
 * The history's events as a `continuity-portable-file-store/0.2` file (the legacy single-file format), chained and
 * hashed as the legacy store writes it (Keccak-256 record hashes), which every IronTrellis read command opens read
 * only. It is a copy for reading: the store itself is never changed.
 */
export function continuityLegacyFileText(history: ContinuityDirectoryHistory): string {
  const version = "continuity-portable-file-store/0.2";
  let previousHash: string | null = null;
  const lines: string[] = [];
  for (const event of history.events) {
    const recordHash = hashCanonical({ version, previousHash, event } as never, "keccak256");
    lines.push(JSON.stringify({ version, previousHash, event: encodeTaggedSorted(event), recordHash }));
    previousHash = recordHash;
  }
  return `${lines.join("\n")}\n`;
}
