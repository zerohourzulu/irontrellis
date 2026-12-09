import {borrowCommandBuffers,borrowCommandText} from './command-buffer-accounting.ts';
/**
 * B2 packing, step 2: the packed-segment format and its identity checks (B2-PACKING-06 §3; B2-STEP2-ELIGIBILITY-01).
 * Pure functions over bytes: no file system access, no history access. The publisher (step 3) writes what `encodeSegment`
 * returns; every reader goes through `decodeSegment`, which refuses anything not exactly as encoded.
 *
 * - Names in packed/ have a closed grammar (`parsePackedName`); anything else is an unknown entry.
 * - A segment is JSON lines: a header, then one item per line, each line canonical JSON (core `canonicalEncode`) and "\n".
 *   File bodies are base64 in fixed 4,096-character chunks, so every string stays within the canonical string limit.
 * - The index binds {version, seq, historyId, storageId, segmentSha256} and each item's line, byte offset, length and
 *   SHA-256. Header and index must agree on every shared field.
 * - Bounds: at most 1,000 items and 64 MiB for the whole serialized segment; at most 16 MiB per item line (the canonical
 *   total limit); index at most 1,000 entries and 256 KiB.
 * What the history says about each item (eligibility, the report binding, retention) is checked by the caller.
 * Each item names its final event with a TAGGED reference (Astra-Sec 20261110T162553Z): {kind: "CONSUMPTION", eventId,
 * position, status: "SUBMITTED"} for a dispatched call, {kind: "ADMISSION_LAPSE", eventId, position} for a no-dispatch
 * closure. The tag is the item's whole disposition (no separate case field), and eligibility.ts re-derives it from
 * verified replay on every lookup; one kind's reference never satisfies the other.
 */
import { createHash } from "node:crypto";
import { canonicalEncode, type ContentHash } from "@ramex-labs/irontrellis";
import { dedicatedBuffer, dedicatedBytes, stagingBuffer } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { GatewayError, check, codeOf, exact, fail } from "./data.ts";
import { throwWithCleanup } from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import { parseStrictJson } from "./strict-json.ts";

export const SEGMENT_VERSION = "irontrellis-mcp-pack-segment/1";
export const ITEM_VERSION = "irontrellis-mcp-pack-item/1";
export const INDEX_VERSION = "irontrellis-mcp-pack-index/1";
export const MAX_ITEMS = 1000;
export const MAX_SEGMENT_BYTES = 64 * 1024 * 1024;
export const MAX_ITEM_BYTES = 16 * 1024 * 1024;
export const MAX_INDEX_BYTES = 256 * 1024;
export const MAX_MEMBER_BYTES = 131072;
const CHUNK = 4096;
const SEQ_DIGITS = 8;

export type ReceiptKind = "removal-intent" | "removal-result" | "prune-intent" | "prune-result";
export type PackedName =
  | Readonly<{ kind: "segment" | "index" | "pending"; seq: number }>
  | Readonly<{ kind: "removal-intent" | "removal-result"; seq: number; round: number }>
  | Readonly<{ kind: "prune-intent" | "prune-result"; seq: number; position: number }>
  | Readonly<{ kind: "temporary" | "marker" | "high-water" }>;
/**
 * The closed grammar of packed/ (B2 §3.2; B3 spec r3 §3.1): seg-<8 digits>.jsonl, .index.json, .index.pending.json,
 * .removal-<1..4>.json, .removed-<1..4>.json, .prune-<p>.json, .pruned-<p>.json (p a history position, no leading zero,
 * at most 16 digits), retention-marker.json, high-water.json, .tmp-<32 hex>. Anything else is undefined (PACK_UNKNOWN_ENTRY).
 */
export function parsePackedName(name: string): PackedName | undefined {
  const m = /^seg-([0-9]{8})\.(jsonl|index\.json|index\.pending\.json|removal-[1-4]\.json|removed-[1-4]\.json|prune-(?:0|[1-9][0-9]{0,15})\.json|pruned-(?:0|[1-9][0-9]{0,15})\.json)$/.exec(name);
  if (m !== null) {
    const seq = Number(m[1]), rest = m[2]!;
    if (seq < 1) return undefined;
    if (rest === "jsonl" || rest === "index.json" || rest === "index.pending.json") return Object.freeze({ kind: rest === "jsonl" ? "segment" : rest === "index.json" ? "index" : "pending", seq });
    const r = /^(removal|removed|prune|pruned)-([0-9]+)\.json$/.exec(rest)!;
    if (r[1] === "removal" || r[1] === "removed") return Object.freeze({ kind: r[1] === "removal" ? "removal-intent" : "removal-result", seq, round: Number(r[2]) });
    const position = Number(r[2]);
    if (!Number.isSafeInteger(position)) return undefined;
    return Object.freeze({ kind: r[1] === "prune" ? "prune-intent" : "prune-result", seq, position });
  }
  if (name === "retention-marker.json") return Object.freeze({ kind: "marker" });
  if (name === "high-water.json") return Object.freeze({ kind: "high-water" });
  return /^\.tmp-[0-9a-f]{32}$/.test(name) ? Object.freeze({ kind: "temporary" }) : undefined;
}
const pad = (seq: number): string => { check(Number.isSafeInteger(seq) && seq >= 1 && seq < 10 ** SEQ_DIGITS, "PACK_INVALID"); return String(seq).padStart(SEQ_DIGITS, "0"); };
export const segmentName = (seq: number): string => `seg-${pad(seq)}.jsonl`;
export const indexName = (seq: number): string => `seg-${pad(seq)}.index.json`;
export const pendingIndexName = (seq: number): string => `seg-${pad(seq)}.index.pending.json`;

export type Identity = Readonly<{ seq: number; historyId: ContentHash; storageId: ContentHash }>;
export type SegmentHeader = Identity & Readonly<{ version: typeof SEGMENT_VERSION; created: number }>;
export type PackedFile = Readonly<{ name: string; bytes: Uint8Array }>;
/** The final event of an operation, tagged by kind (Astra-Sec 20261110T162553Z). */
export type FinalReference =
  | Readonly<{ kind: "CONSUMPTION"; eventId: string; position: number; status: "SUBMITTED" }>
  | Readonly<{ kind: "ADMISSION_LAPSE"; eventId: string; position: number }>;
export type ItemHistory = Readonly<{
  admissionEventId: string; admissionPosition: number; final: FinalReference;
  termsCommitment: ContentHash; reportDigest: ContentHash | null;
  retention: Readonly<{ storageId: ContentHash; policy: Readonly<{ eventId: string; position: number }> | "default" }>;
}>;
export type PackItem = Readonly<{ operationId: string; history: ItemHistory; files: readonly PackedFile[] }>;
export type IndexEntry = Readonly<{ operationId: string; line: number; offset: number; length: number; itemSha256: ContentHash }>;
export type SegmentIndex = Identity & Readonly<{ version: typeof INDEX_VERSION; segmentSha256: ContentHash; items: readonly IndexEntry[] }>;

const sha256 = (bytes: Uint8Array): ContentHash => `0x${createHash("sha256").update(bytes).digest("hex")}` as ContentHash;
const isHash = (v: unknown): v is ContentHash => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const isU53 = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const isOperationId = (v: unknown): v is string => typeof v === "string" && /^mcp(?:-call)?:[0-9a-f]{64}$/.test(v);
const stemOf = (operationId: string): string => operationId.slice(operationId.indexOf(":") + 1);
/** A family member name for this stem (§1): <stem>.<rest> in the root, or barriers/<stem>/barrier-<n>.json. */
function memberNameValid(stem: string, name: string): boolean {
  if (name.startsWith(`barriers/${stem}/`)) return /^barrier-(0|[1-9][0-9]*)\.json$/.test(name.slice(`barriers/${stem}/`.length));
  return name.startsWith(`${stem}.`) && name.length <= 200 && !name.includes("/") && !name.includes("\u0000");
}
const line = (value: unknown, limit: number): Buffer => {
  let text: string;
  try { text = canonicalEncode(value, { maxTotalBytes: limit }); } catch { return fail("PACK_ITEM_TOO_LARGE"); }
  const bytes = stagingBuffer(`${text}\n`);
  check(bytes.length <= limit, "PACK_ITEM_TOO_LARGE");
  return bytes;
};
function chunks(bytes: Uint8Array): string[] {
  const text = Buffer.from(bytes).toString("base64"), out: string[] = [];
  for (let i = 0; i < text.length; i += CHUNK) out.push(text.slice(i, i + CHUNK));
  return out;
}
function canonicalMatches(text:string,expected:Uint8Array):boolean {
  const releaseText=borrowCommandText(text);
  try {const encoded=stagingBuffer(text),release=borrowCommandBuffers([expected,encoded]);
    try{return encoded.equals(expected);}finally{release();}
  }finally{releaseText();}
}
function unchunk(value: unknown, expectedBytes: number): Buffer {
  check(Array.isArray(value), "PACK_INVALID");
  const parts = value as unknown[];
  check(parts.every((p, i) => typeof p === "string" && (i === parts.length - 1 ? p.length <= CHUNK : p.length === CHUNK)), "PACK_INVALID");
  const text = (parts as string[]).join("");
  const releaseText=borrowCommandText(text);
  try {
    check(/^[A-Za-z0-9+/]*={0,2}$/.test(text) && text.length % 4 === 0, "PACK_INVALID");
    const bytes = stagingBuffer(text, "base64"),releaseBytes=borrowCommandBuffers([bytes]);
    try {
      check(bytes.length === expectedBytes,"PACK_INVALID");
      const roundtrip=bytes.toString("base64"),releaseRoundtrip=borrowCommandText(roundtrip);
      try{check(roundtrip===text,"PACK_INVALID");}finally{releaseRoundtrip();}
      return bytes;
    } finally { releaseBytes(); }
  } finally { releaseText(); }
}
const finalRecord = (f: FinalReference) => (f.kind === "CONSUMPTION"
  ? { kind: f.kind, eventId: f.eventId, position: f.position, status: f.status }
  : { kind: f.kind, eventId: f.eventId, position: f.position });
const historyRecord = (h: ItemHistory) => ({
  admissionEventId: h.admissionEventId, admissionPosition: h.admissionPosition, final: finalRecord(h.final),
  termsCommitment: h.termsCommitment, reportDigest: h.reportDigest,
  retention: { storageId: h.retention.storageId, policy: h.retention.policy === "default" ? "default" : { eventId: h.retention.policy.eventId, position: h.retention.policy.position } },
});
/** Exact equality of two items' history metadata (admission, final, terms, report digest, retention), in canonical form. */
export const sameHistory = (a: ItemHistory, b: ItemHistory): boolean => canonicalEncode(historyRecord(a)) === canonicalEncode(historyRecord(b));
/** A closed final reference: the tag decides the keys; a consumption is SUBMITTED. */
function checkFinal(v: unknown): FinalReference {
  const kind = v !== null && typeof v === "object" ? (v as { kind?: unknown }).kind : undefined;
  check(kind === "CONSUMPTION" || kind === "ADMISSION_LAPSE", "PACK_INVALID");
  const f = exact(v, kind === "CONSUMPTION" ? ["kind", "eventId", "position", "status"] : ["kind", "eventId", "position"]);
  check(typeof f.eventId === "string" && f.eventId.length > 0 && isU53(f.position) && (kind !== "CONSUMPTION" || f.status === "SUBMITTED"), "PACK_INVALID");
  return f as unknown as FinalReference;
}
function checkHistory(h: unknown): ItemHistory {
  const r = exact(h, ["admissionEventId", "admissionPosition", "final", "termsCommitment", "reportDigest", "retention"]);
  const final = checkFinal(r.final);
  check(typeof r.admissionEventId === "string" && r.admissionEventId.length > 0 && isU53(r.admissionPosition) &&
    final.position > (r.admissionPosition as number) &&
    isHash(r.termsCommitment) && (final.kind === "CONSUMPTION" ? isHash(r.reportDigest) : r.reportDigest === null), "PACK_INVALID");
  const ret = exact(r.retention, ["storageId", "policy"]);
  check(isHash(ret.storageId), "PACK_INVALID");
  if (ret.policy !== "default") {
    const p = exact(ret.policy, ["eventId", "position"]);
    check(typeof p.eventId === "string" && p.eventId.length > 0 && isU53(p.position) && (p.position as number) <= final.position, "PACK_INVALID");
  }
  return r as unknown as ItemHistory;
}

export type EncodedSegment = Readonly<{ bytes: Buffer; index: SegmentIndex; indexBytes: Buffer }>;
/** Encode one segment and its index (§3). Refuses a batch outside the bounds, never splits or drops an item. */
export function encodeSegment(identity: Identity, created: number, items: readonly PackItem[]): EncodedSegment {
  check(isHash(identity.historyId) && isHash(identity.storageId) && isU53(created) && items.length >= 1 && items.length <= MAX_ITEMS, "PACK_INVALID");
  const header: SegmentHeader = { version: SEGMENT_VERSION, seq: identity.seq, historyId: identity.historyId, storageId: identity.storageId, created };
  pad(identity.seq);
  const parts: Buffer[] = [line(header, CHUNK * 4)], entries: IndexEntry[] = [], seen = new Set<string>();
  let offset = parts[0]!.length;
  for (const [i, item] of items.entries()) {
    check(isOperationId(item.operationId) && !seen.has(item.operationId), "PACK_DUPLICATE_OPERATION");
    seen.add(item.operationId);
    // The caller's own reference is checked before historyRecord normalizes it, so an extra key refuses. Both checks refuse
    // as PACK_INVALID, as decoding does (exact() alone would say INVALID_INPUT).
    try { checkFinal(item.history.final); checkHistory(historyRecord(item.history)); } catch (error) { throw refusal(error); }
    const stem = stemOf(item.operationId), names = item.files.map((f) => f.name);
    // A no-dispatch lapse may own no file at all (no attempt, report, barrier, request, marker or permit; B2-PACKING-06 §2.2).
    check((item.files.length >= 1 || item.history.final.kind === "ADMISSION_LAPSE") && names.every((n) => memberNameValid(stem, n)) && new Set(names).size === names.length, "PACK_INVALID");
    const files = [...item.files].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)).map((f) => {
      check(f.bytes.length <= MAX_MEMBER_BYTES, "PACK_ITEM_TOO_LARGE");
      return { name: f.name, bytes: f.bytes.length, sha256: sha256(f.bytes), content: chunks(f.bytes) };
    });
    const bytes = line({ version: ITEM_VERSION, operationId: item.operationId, history: historyRecord(item.history), files }, MAX_ITEM_BYTES);
    entries.push({ operationId: item.operationId, line: i + 1, offset, length: bytes.length, itemSha256: sha256(bytes) });
    parts.push(bytes);
    offset += bytes.length;
    check(offset <= MAX_SEGMENT_BYTES, "PACK_SEGMENT_FULL");
  }
  const bytes = dedicatedBuffer(offset); { let at = 0; for (const part of parts) { bytes.set(part, at); at += part.length; } }
  const index: SegmentIndex = { version: INDEX_VERSION, seq: identity.seq, historyId: identity.historyId, storageId: identity.storageId, segmentSha256: sha256(bytes), items: entries };
  const indexBytes = stagingBuffer(canonicalEncode(index, { maxTotalBytes: MAX_INDEX_BYTES }));
  check(indexBytes.length <= MAX_INDEX_BYTES, "PACK_INVALID");
  return Object.freeze({ bytes, index: Object.freeze(index), indexBytes });
}

/** Parse an index's exact bytes (closed schema; canonical form required, so one index has one byte form). */
export function parseIndex(bytes: Uint8Array): SegmentIndex {
  try { return parseIndexUnsafe(bytes); } catch (error) { throw refusal(error); }
}
function parseIndexUnsafe(bytes: Uint8Array): SegmentIndex {
  check(bytes.length <= MAX_INDEX_BYTES, "PACK_INVALID");
  const r = exact(parseStrictJson(bytes, { maxBytes: MAX_INDEX_BYTES, maxDepth: 8, maxNodes: 8 * MAX_ITEMS + 16 }), ["version", "seq", "historyId", "storageId", "segmentSha256", "items"]);
  check(r.version === INDEX_VERSION && isU53(r.seq) && isHash(r.historyId) && isHash(r.storageId) && isHash(r.segmentSha256) && Array.isArray(r.items) &&
    (r.items as unknown[]).length >= 1 && (r.items as unknown[]).length <= MAX_ITEMS, "PACK_INVALID");
  pad(r.seq as number);
  for (const e of r.items as unknown[]) {
    const x = exact(e, ["operationId", "line", "offset", "length", "itemSha256"]);
    check(isOperationId(x.operationId) && isU53(x.line) && isU53(x.offset) && isU53(x.length) && isHash(x.itemSha256), "PACK_INVALID");
  }
  check(canonicalMatches(canonicalEncode(r, { maxTotalBytes: MAX_INDEX_BYTES }),bytes), "PACK_INVALID");
  return r as unknown as SegmentIndex;
}

export type DecodedItem = Readonly<{ operationId: string; history: ItemHistory; files: readonly PackedFile[]; itemSha256: ContentHash }>;
/**
 * Decode a segment against its index and the expected identity (§3.1). Every check refuses (PACK_INVALID, or
 * PACK_FOREIGN_STORAGE when `storageBound` rejects the header's storage id). Returns the items with their exact bytes.
 */
export function decodeSegment(bytes: Uint8Array, index: SegmentIndex, expected: Readonly<{ seq: number; historyId: ContentHash; storageBound: (storageId: ContentHash) => boolean }>): readonly DecodedItem[] {
  try { return decodeSegmentUnsafe(bytes, index, expected); } catch (error) { throw refusal(error); }
}
/** Every decoding failure is one refusal: PACK_FOREIGN_STORAGE as itself, anything else PACK_INVALID. */
const refusal = (error: unknown): GatewayError => new GatewayError(codeOf(error) === "PACK_FOREIGN_STORAGE" ? "PACK_FOREIGN_STORAGE" : "PACK_INVALID");
function decodeSegmentUnsafe(bytes: Uint8Array, index: SegmentIndex, expected: Readonly<{ seq: number; historyId: ContentHash; storageBound: (storageId: ContentHash) => boolean }>): readonly DecodedItem[] {
  const buffer = stagingBuffer(bytes),release=borrowCommandBuffers([bytes,buffer]);
  const releaseOutputs:(()=>void)[]=[];
  let result: readonly DecodedItem[] | undefined, failed = false, primary: unknown;
  try {
  check(buffer.length <= MAX_SEGMENT_BYTES && sha256(buffer) === index.segmentSha256, "PACK_INVALID");
  check(index.seq === expected.seq && index.historyId === expected.historyId, "PACK_INVALID");
  check(expected.storageBound(index.storageId), "PACK_FOREIGN_STORAGE");
  const first = buffer.indexOf(0x0a);
  check(first > 0, "PACK_INVALID");
  const header = exact(parseStrictJson(buffer.subarray(0, first), { maxBytes: CHUNK * 4, maxDepth: 4, maxNodes: 32 }), ["version", "seq", "historyId", "storageId", "created"]);
  check(header.version === SEGMENT_VERSION && header.seq === index.seq && header.historyId === index.historyId && header.storageId === index.storageId && isU53(header.created), "PACK_INVALID");
  check(canonicalMatches(`${canonicalEncode(header)}\n`,buffer.subarray(0, first + 1)), "PACK_INVALID");
  const out: DecodedItem[] = [], seen = new Set<string>();
  let offset = first + 1;
  for (const [i, entry] of index.items.entries()) {
    check(entry.line === i + 1 && entry.offset === offset && entry.length >= 2 && entry.length <= MAX_ITEM_BYTES && offset + entry.length <= buffer.length, "PACK_INVALID");
    const slice = buffer.subarray(offset, offset + entry.length);
    check(slice[slice.length - 1] === 0x0a && slice.indexOf(0x0a) === slice.length - 1 && sha256(slice) === entry.itemSha256, "PACK_INVALID");
    const r = exact(parseStrictJson(slice.subarray(0, slice.length - 1), { maxBytes: MAX_ITEM_BYTES, maxDepth: 8, maxNodes: 200000 }), ["version", "operationId", "history", "files"]);
    check(r.version === ITEM_VERSION && r.operationId === entry.operationId && isOperationId(r.operationId) && !seen.has(r.operationId) &&
      Array.isArray(r.files), "PACK_INVALID");
    seen.add(r.operationId as string);
    const history = checkHistory(r.history), stem = stemOf(r.operationId as string);
    // Zero members only for a no-dispatch lapse (as encoding allows); every other item carries its family.
    check((r.files as unknown[]).length >= 1 || history.final.kind === "ADMISSION_LAPSE", "PACK_INVALID");
    const files: PackedFile[] = [];
    let previous = "";
    for (const f of r.files as unknown[]) {
      const x = exact(f, ["name", "bytes", "sha256", "content"]);
      check(typeof x.name === "string" && memberNameValid(stem, x.name) && x.name > previous && isU53(x.bytes) && (x.bytes as number) <= MAX_MEMBER_BYTES && isHash(x.sha256), "PACK_INVALID");
      previous = x.name as string;
      const body = unchunk(x.content, x.bytes as number),releaseBody=borrowCommandBuffers([body]);
      // 3A item 8 (review 3A-01 finding 8): a failed release of the body never replaces the body check's own error.
      let bodyFailed=false,bodyError:unknown;
      try {
        check(sha256(body) === x.sha256, "PACK_INVALID");
        const bytes=dedicatedBytes(body);releaseOutputs.push(borrowCommandBuffers([bytes]));
        files.push(Object.freeze({ name: x.name as string, bytes }));
      } catch (error) { bodyFailed=true;bodyError=error; }
      try { releaseBody(); } catch (error) { if (!bodyFailed) throw error; throwWithCleanup(bodyError, [error], "PACK_BODY_AND_RELEASE_FAILED"); }
      if (bodyFailed) throw bodyError;
    }
    check(canonicalMatches(`${canonicalEncode(r, { maxTotalBytes: MAX_ITEM_BYTES })}\n`,slice), "PACK_INVALID");
    out.push(Object.freeze({ operationId: r.operationId as string, history, files: Object.freeze(files), itemSha256: entry.itemSha256 }));
    offset += entry.length;
  }
  check(offset === buffer.length, "PACK_INVALID");
  result = Object.freeze(out);
  } catch (error) { failed = true; primary = error; }
  // 3A item 8: every output release and the input release get their own attempt, in order; the decode's own error stays
  // primary (decodeSegment's public translation is unchanged), release errors are attached in execution order.
  const errors: unknown[] = [];
  for (const done of releaseOutputs) try { done(); } catch (error) { errors.push(error); }
  try { release(); } catch (error) { errors.push(error); }
  if (failed) throwWithCleanup(primary, errors, "PACK_DECODE_AND_RELEASE_FAILED");
  if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), "PACK_RELEASE_FAILED");
  return result!;
}
