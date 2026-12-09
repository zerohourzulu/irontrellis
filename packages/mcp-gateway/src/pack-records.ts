import {borrowCommandBuffers,borrowCommandText} from './command-buffer-accounting.ts';
/**
 * B3 spec r3 §3.3 to §3.7 and §3.10 (SNAPSHOT2-CHOICES-02 N2): the codecs of the small packed/ records. Pure functions over
 * bytes, no file access. Stage 1 writes none of these files; the one loader and snapshot /2 read them.
 *
 * Every body is canonical JSON with no trailing newline, at most 4,096 bytes. A reader parses strictly (a duplicate key
 * refuses), checks the closed shape and the scalar types, and re-encodes: the bytes must be the same, so a record has one
 * byte form (key order, whitespace, a trailing newline, an exponent or a leading zero all refuse). The name's <n> or <p>
 * must equal the field inside, and its <seq> the record's seq.
 *
 * Refusals: PACK_TAMPERED with reason HIGH_WATER_INVALID for the high-water record (§3.10), RECORD_INVALID for the others.
 */
import { canonicalEncode, isIdentifier } from "@ramex-labs/irontrellis";
import { stagingBuffer } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { GatewayError, exact } from "./data.ts";
import { parsePackedName, type PackedName } from "./pack-format.ts";
import { parseStrictJson } from "./strict-json.ts";

export const MAX_RECORD_BYTES = 4096;
export const MAX_SEGMENTS = 99_999_999;
export const RECORD_VERSIONS = Object.freeze({
  "removal-intent": "irontrellis-mcp-removal-intent/1",
  "removal-result": "irontrellis-mcp-removal-result/1",
  "prune-intent": "irontrellis-mcp-prune-intent/1",
  "prune-result": "irontrellis-mcp-prune-result/1",
  marker: "irontrellis-mcp-retention-marker/1",
  seal: "irontrellis-storage-seal/1",
  "high-water": "irontrellis-mcp-high-water/1",
} as const);
export type RecordKind = keyof typeof RECORD_VERSIONS;
export const SEAL_NOTICE = "This record directory holds packed records. It needs IronTrellis 1.0.0-rc.3 or later. Earlier releases cannot read packed records and must not use it. Do not delete this file.";

type Rec = Readonly<Record<string, unknown>>;
export type Head = Readonly<{ position: number; hash: string }>;
export type SegmentRef = Readonly<{ storageId: string; segmentSha256: string; indexSha256: string }>;
export type Authorization = Readonly<{ eventId: string; position: number }>;
export type RemovalIntent = Readonly<{ version: string; seq: number; round: number; historyId: string; slot: string; storageId: string; generationId: string; segment: SegmentRef; head: Head; operations: number; members: number }>;
export type RemovalResult = Readonly<{ version: string; seq: number; round: number; historyId: string; generationId: string; intentSha256: string; head: Head; removed: number; alreadyAbsent: number; completedAfterRestart: boolean }>;
export type PruneIntent = Readonly<{ version: string; seq: number; historyId: string; slot: string; storageId: string; generationId: string; segment: SegmentRef; authorization: Authorization; head: Head }>;
export type PruneResult = Readonly<{ version: string; seq: number; historyId: string; generationId: string; intentSha256: string; authorization: Authorization; head: Head; segmentBytes: number; completedAfterRestart: boolean }>;
export type RetentionMarker = Readonly<{ version: string; historyId: string; slot: string; storageId: string; generationId: string; policy: Authorization | "default"; pending: Readonly<{ eventId: string }> | null; head: Head }>;
export type Seal = Readonly<{ version: string; historyId: string; notice: string }>;
export type HighWater = Readonly<{ version: string; historyId: string; slot: string; segments: number; head: Head; generationId: string }>;
export type PackedRecord =
  | Readonly<{ kind: "removal-intent"; record: RemovalIntent }> | Readonly<{ kind: "removal-result"; record: RemovalResult }>
  | Readonly<{ kind: "prune-intent"; record: PruneIntent }> | Readonly<{ kind: "prune-result"; record: PruneResult }>
  | Readonly<{ kind: "marker"; record: RetentionMarker }> | Readonly<{ kind: "seal"; record: Seal }> | Readonly<{ kind: "high-water"; record: HighWater }>;

const isHash = (v: unknown): v is string => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const isU53 = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const isSeq = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1 && (v as number) <= MAX_SEGMENTS;
const isEventId = (v: unknown): v is string => isIdentifier(v);
const isSlot = (v: unknown): v is string => isIdentifier(v);

class Bad extends Error {}
const need = (ok: boolean): void => { if (!ok) throw new Bad(); };
const shape = (v: unknown, keys: readonly string[]): Rec => { try { return exact(v, keys); } catch { throw new Bad(); } };
const head = (v: unknown): Head => { const h = shape(v, ["position", "hash"]); need(isU53(h.position) && isHash(h.hash)); return h as unknown as Head; };
const segmentRef = (v: unknown): SegmentRef => { const s = shape(v, ["storageId", "segmentSha256", "indexSha256"]); need(isHash(s.storageId) && isHash(s.segmentSha256) && isHash(s.indexSha256)); return s as unknown as SegmentRef; };
const authorization = (v: unknown): Authorization => { const a = shape(v, ["eventId", "position"]); need(isEventId(a.eventId) && isU53(a.position)); return a as unknown as Authorization; };

const CHECKS: Readonly<Record<RecordKind, (r: Rec) => void>> = {
  "removal-intent": (r) => {
    shape(r, ["version", "seq", "round", "historyId", "slot", "storageId", "generationId", "segment", "head", "operations", "members"]);
    need(isSeq(r.seq) && Number.isSafeInteger(r.round) && (r.round as number) >= 1 && (r.round as number) <= 4 && isHash(r.historyId) && isSlot(r.slot) && isHash(r.storageId) && isHash(r.generationId) && isU53(r.operations) && isU53(r.members));
    segmentRef(r.segment); head(r.head);
  },
  "removal-result": (r) => {
    shape(r, ["version", "seq", "round", "historyId", "generationId", "intentSha256", "head", "removed", "alreadyAbsent", "completedAfterRestart"]);
    need(isSeq(r.seq) && Number.isSafeInteger(r.round) && (r.round as number) >= 1 && (r.round as number) <= 4 && isHash(r.historyId) && isHash(r.generationId) && isHash(r.intentSha256) &&
      isU53(r.removed) && isU53(r.alreadyAbsent) && typeof r.completedAfterRestart === "boolean");
    head(r.head);
  },
  "prune-intent": (r) => {
    shape(r, ["version", "seq", "historyId", "slot", "storageId", "generationId", "segment", "authorization", "head"]);
    need(isSeq(r.seq) && isHash(r.historyId) && isSlot(r.slot) && isHash(r.storageId) && isHash(r.generationId));
    segmentRef(r.segment); authorization(r.authorization); head(r.head);
  },
  "prune-result": (r) => {
    shape(r, ["version", "seq", "historyId", "generationId", "intentSha256", "authorization", "head", "segmentBytes", "completedAfterRestart"]);
    need(isSeq(r.seq) && isHash(r.historyId) && isHash(r.generationId) && isHash(r.intentSha256) && isU53(r.segmentBytes) && typeof r.completedAfterRestart === "boolean");
    authorization(r.authorization); head(r.head);
  },
  marker: (r) => {
    shape(r, ["version", "historyId", "slot", "storageId", "generationId", "policy", "pending", "head"]);
    need(isHash(r.historyId) && isSlot(r.slot) && isHash(r.storageId) && isHash(r.generationId));
    if (r.policy !== "default") authorization(r.policy);
    if (r.pending !== null) { const p = shape(r.pending, ["eventId"]); need(isEventId(p.eventId)); }
    head(r.head);
  },
  seal: (r) => { shape(r, ["version", "historyId", "notice"]); need(isHash(r.historyId) && r.notice === SEAL_NOTICE); },
  "high-water": (r) => {
    shape(r, ["version", "historyId", "slot", "segments", "head", "generationId"]);
    // §3.10: decided before any arithmetic. A JSON number outside 1..99,999,999, a fraction, a string, or a value above
    // what a JavaScript number holds exactly (it re-encodes differently, below) does not parse.
    need(isHash(r.historyId) && isSlot(r.slot) && isSeq(r.segments) && isHash(r.generationId));
    head(r.head);
  },
};

function refuse(kind: RecordKind, detail: string): never {
  throw new GatewayError("PACK_TAMPERED", false, detail, kind === "high-water" ? "HIGH_WATER_INVALID" : "RECORD_INVALID");
}
/** Parse one record body of `kind`: strict JSON, closed shape and types, and the same bytes when re-encoded. */
export function parseRecord(kind: RecordKind, bytes: Uint8Array): PackedRecord {
 const release=borrowCommandBuffers([bytes]);
 try{return parseRecordScoped(kind,bytes);}finally{release();}
}
function parseRecordScoped(kind: RecordKind, bytes: Uint8Array): PackedRecord {
  if (bytes.length > MAX_RECORD_BYTES) refuse(kind, `a ${kind} record is ${bytes.length} bytes; the limit is ${MAX_RECORD_BYTES}`);
  let value: unknown;
  try { value = parseStrictJson(bytes, { maxBytes: MAX_RECORD_BYTES, maxDepth: 4, maxNodes: 64 }); } catch { refuse(kind, `a ${kind} record is not strict JSON`); }
  try {
    need(value !== null && typeof value === "object" && !Array.isArray(value) && (value as Rec).version === RECORD_VERSIONS[kind]);
    CHECKS[kind](value as Rec);
    const text=canonicalEncode(value), releaseText=borrowCommandText(text);
    try {
      const encoded=stagingBuffer(text), releaseEncoded=borrowCommandBuffers([encoded]);
      try { need(encoded.equals(bytes)); } finally { releaseEncoded(); }
    } finally { releaseText(); }
  } catch (error) {
    if (error instanceof Bad || error instanceof GatewayError) refuse(kind, `a ${kind} record is not in its exact canonical form`);
    throw error;
  }
  return Object.freeze({ kind, record: value }) as PackedRecord;
}
/** Encode a record of `kind` (for tests and vectors): canonical bytes, accepted by parseRecord or refused. */
export function encodeRecord(kind: RecordKind, value: Rec): Buffer {
  const bytes = stagingBuffer(canonicalEncode(value));
  parseRecord(kind, bytes);
  return bytes;
}
/**
 * Parse the record a packed/ name holds, with §3.1's agreement between name and content: the name's seq is the record's,
 * a removal name's <n> its round, a prune name's <p> its authorization position. Returns undefined for a name that holds
 * no such record (a segment, an index, a pending index, a temporary).
 */
export function parseNamedRecord(name: string, bytes: Uint8Array): PackedRecord | undefined {
  const parsed: PackedName | undefined = parsePackedName(name);
  if (parsed === undefined || parsed.kind === "segment" || parsed.kind === "index" || parsed.kind === "pending" || parsed.kind === "temporary") return undefined;
  const r = parseRecord(parsed.kind, bytes);
  const record = r.record as Rec;
  if (Object.hasOwn(parsed, "seq") && record.seq !== (parsed as { seq: number }).seq) refuse(parsed.kind, `${name} holds the record of another sequence number`);
  if (Object.hasOwn(parsed, "round") && record.round !== (parsed as { round: number }).round) refuse(parsed.kind, `${name} holds the record of another round`);
  if (Object.hasOwn(parsed, "position") && (record.authorization as Authorization).position !== (parsed as { position: number }).position) refuse(parsed.kind, `${name} holds the record of another authorization position`);
  return r;
}
