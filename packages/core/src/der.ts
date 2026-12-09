/**
 * A minimal DER reader and writer (ITU-T X.690), for RFC 3161 timestamps (Rekor part f). Definite lengths only, as
 * DER requires; a value is refused when its length runs past its parent, when a length is not in its shortest form,
 * or when bytes are left over. Nothing here interprets certificates: X.509 checks use node:crypto's X509Certificate.
 */
import { EngineError } from "./errors.ts";

export type Der = Readonly<{
  /** The identifier octet (class, constructed bit, tag number < 31). */
  tag: number;
  /** The whole TLV. */
  raw: Buffer;
  /** The value octets. */
  value: Buffer;
  /** For a constructed value, its children. */
  children: readonly Der[];
}>;

const bad = (why: string): never => { throw new EngineError("TIMESTAMP_INVALID", `malformed DER: ${why}`, { reason: "DER_MALFORMED" }); };

/** The most bytes `parseDer` reads by default (an RFC 3161 response with its certificates fits well inside). */
export const DER_MAX_BYTES = 64 * 1024;
/** The most values (TLVs) one `parseDer` call builds by default: a node budget, so a small input cannot fan out. */
export const DER_MAX_NODES = 4096;
/** The most nesting `parseDer` follows by default. */
export const DER_MAX_DEPTH = 32;

/** Parses exactly one DER value from `bytes` (nothing may follow it), within a byte cap, a node budget and a depth limit. */
export function parseDer(bytes: Uint8Array, limits: Readonly<{ maxBytes?: number; maxNodes?: number; maxDepth?: number }> = {}): Der {
  const maxBytes = limits.maxBytes ?? DER_MAX_BYTES;
  if (bytes.length > maxBytes) throw new EngineError("TIMESTAMP_INVALID", `malformed DER: ${bytes.length} bytes is more than the cap of ${maxBytes}`, { reason: "TOO_LARGE" });
  const buf = Buffer.from(bytes);
  const budget = { nodes: limits.maxNodes ?? DER_MAX_NODES };
  const [value, end] = parseAt(buf, 0, buf.length, limits.maxDepth ?? DER_MAX_DEPTH, budget);
  if (end !== buf.length) bad("bytes after the value");
  return value;
}

function parseAt(buf: Buffer, start: number, limit: number, depth: number, budget: { nodes: number }): [Der, number] {
  if (depth < 0) bad("nested too deep");
  if (--budget.nodes < 0) bad("more values than the node budget");
  if (start + 2 > limit) bad("truncated");
  const tag = buf[start]!;
  if ((tag & 0x1f) === 0x1f) bad("high tag numbers are not used here");
  let offset = start + 1;
  let length = buf[offset++]!;
  if (length & 0x80) {
    const n = length & 0x7f;
    if (n === 0) bad("indefinite length");
    if (n > 4 || offset + n > limit) bad("length too long");
    length = 0;
    for (let i = 0; i < n; i += 1) length = length * 256 + buf[offset++]!;
    if (length < 128 || (n > 1 && buf[offset - n] === 0)) bad("length not in its shortest form");
  }
  const end = offset + length;
  if (end > limit) bad("the value runs past its parent");
  const value = buf.subarray(offset, end);
  const children: Der[] = [];
  if (tag & 0x20) {
    let at = offset;
    while (at < end) { const [child, next] = parseAt(buf, at, end, depth - 1, budget); children.push(child); at = next; }
  }
  return [Object.freeze({ tag, raw: buf.subarray(start, end), value, children: Object.freeze(children) }), end];
}

export const TAG = Object.freeze({ BOOLEAN: 0x01, INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, NULL: 0x05, OID: 0x06, UTF8: 0x0c, PRINTABLE: 0x13, GENERALIZED_TIME: 0x18, SEQUENCE: 0x30, SET: 0x31 });
/** A context-specific tag [n]: constructed (EXPLICIT, or IMPLICIT over a constructed type) or primitive. */
export const context = (n: number, constructed = true): number => 0x80 | (constructed ? 0x20 : 0) | n;

/** The child at `index` with `tag`, or a refusal naming `what`. */
export function expect(node: Der, tag: number, what: string): Der {
  if (node.tag !== tag) bad(`${what}: tag 0x${node.tag.toString(16)}, expected 0x${tag.toString(16)}`);
  return node;
}
export function child(node: Der, index: number, tag: number, what: string): Der {
  const c = node.children[index];
  if (c === undefined) bad(`${what} is missing`);
  return expect(c!, tag, what);
}

/** The most bytes an object identifier may take, and the largest arc accepted (2^32 - 1). */
export const OID_MAX_BYTES = 64;
export const OID_MAX_ARC = 2 ** 32 - 1;
/** Dotted OID text: arcs in minimal base-128 (no leading 0x80 group), none truncated, none above OID_MAX_ARC. */
export function oidOf(node: Der): string {
  expect(node, TAG.OID, "an object identifier");
  const v = node.value;
  if (v.length === 0) bad("an empty object identifier");
  if (v.length > OID_MAX_BYTES) bad(`an object identifier of more than ${OID_MAX_BYTES} bytes`);
  const parts: number[] = [];
  let acc = 0, arcStart = true;
  for (let i = 0; i < v.length; i += 1) {
    if (arcStart && v[i] === 0x80) bad("an object identifier arc not in minimal form (a leading 0x80 group)");
    arcStart = false;
    acc = acc * 128 + (v[i]! & 0x7f);
    if (acc > OID_MAX_ARC + 80) bad("an object identifier arc is too large");
    if ((v[i]! & 0x80) === 0) { parts.push(acc); acc = 0; arcStart = true; } else if (i === v.length - 1) bad("an object identifier ends inside an arc");
  }
  if (parts.slice(1).some((a) => a > OID_MAX_ARC)) bad("an object identifier arc is too large");
  const first = parts.shift()!;
  return [first < 80 ? Math.floor(first / 40) : 2, first < 80 ? first % 40 : first - 80, ...parts].join(".");
}
/** A non-negative INTEGER as a bigint (DER: no redundant leading byte). */
export function integerOf(node: Der): bigint {
  expect(node, TAG.INTEGER, "an integer");
  const v = node.value;
  if (v.length === 0 || (v.length > 1 && ((v[0] === 0 && (v[1]! & 0x80) === 0) || (v[0] === 0xff && (v[1]! & 0x80) !== 0)))) bad("an integer not in its shortest form");
  if (v[0]! & 0x80) bad("a negative integer");
  return v.length === 0 ? 0n : BigInt(`0x${v.toString("hex")}`);
}
/** The most fraction digits a GeneralizedTime may carry (finer than any TSA signs today, well inside the byte caps). */
export const GENERALIZED_TIME_MAX_FRACTION = 18;
/**
 * An instant exactly as signed: whole seconds since the epoch and the fraction's digits (no trailing zero; "" for
 * none). `iso` is ISO 8601 with the fraction as signed (2026-11-04T08:00:00.123456789Z, or 2026-11-04T08:00:00Z).
 */
export type ExactTime = Readonly<{ seconds: number; fraction: string; iso: string }>;
/**
 * Compares two exact times with no rounding: negative, zero or positive. A fraction is compared digit by digit, so an
 * instant a nanosecond after a whole second is after it.
 */
export function compareExactTime(a: Readonly<{ seconds: number; fraction: string }>, b: Readonly<{ seconds: number; fraction: string }>): number {
  if (a.seconds !== b.seconds) return a.seconds < b.seconds ? -1 : 1;
  const width = Math.max(a.fraction.length, b.fraction.length);
  const fa = a.fraction.padEnd(width, "0"), fb = b.fraction.padEnd(width, "0");
  return fa === fb ? 0 : fa < fb ? -1 : 1;
}
/** An epoch-milliseconds instant (a certificate's or the trusted root's bound) as an exact time. */
export function exactTimeOfMs(ms: number): ExactTime {
  const seconds = Math.floor(ms / 1000), fraction = String(ms - seconds * 1000).padStart(3, "0").replace(/0+$/, "");
  const iso = new Date(seconds * 1000).toISOString().replace(/\.000Z$/, fraction === "" ? "Z" : `.${fraction}Z`);
  return Object.freeze({ seconds, fraction, iso });
}
/**
 * UTC calendar fields (as written, digits) and a fraction without trailing zeros, as an exact time; `undefined` for a
 * date or time that does not exist (Feb 30, month 13, hour 24, second 60; leap days by the Gregorian rule) or one that
 * does not round-trip. Shared by GeneralizedTime and the trusted root's RFC 3339 bounds.
 */
export function exactTimeOfFields(fields: readonly [string, string, string, string, string, string], fraction: string): ExactTime | undefined {
  const [y, mo, d, h, mi, s] = fields.map(Number) as [number, number, number, number, number, number];
  if (![y, mo, d, h, mi, s].every(Number.isInteger) || !/^\d*$/.test(fraction) || /0$/.test(fraction)) return undefined;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (mo < 1 || mo > 12 || d < 1 || d > days[mo - 1]! || h > 23 || mi > 59 || s > 59) return undefined;
  const date = new Date(0);
  date.setUTCFullYear(y, mo - 1, d);
  date.setUTCHours(h, mi, s, 0);
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d || date.getUTCHours() !== h || date.getUTCMinutes() !== mi || date.getUTCSeconds() !== s) return undefined;
  const seconds = date.getTime() / 1000;
  if (!Number.isSafeInteger(seconds)) return undefined;
  return Object.freeze({ seconds, fraction, iso: `${fields[0]}-${fields[1]}-${fields[2]}T${fields[3]}:${fields[4]}:${fields[5]}${fraction === "" ? "" : `.${fraction}`}Z` });
}

/**
 * GeneralizedTime in its DER form (X.690 §11.7), YYYYMMDDHHMMSS[.f]Z, exactly as signed. Every field is range-checked
 * (leap days included, no leap second): a value Date.UTC would quietly normalize (Feb 30, month 13, hour 25) is
 * refused, and years below 100 are taken as written. A fraction has no trailing zero, no bare '.', and at most
 * GENERALIZED_TIME_MAX_FRACTION digits; it is kept, never rounded.
 */
export function generalizedTimeOf(node: Der): ExactTime {
  expect(node, TAG.GENERALIZED_TIME, "a GeneralizedTime");
  const text = node.value.toString("latin1");
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/.exec(text);
  if (m === null) bad(`the GeneralizedTime ${JSON.stringify(text.slice(0, 32))} is not in its DER form (YYYYMMDDHHMMSS[.f]Z, no trailing zero in the fraction)`);
  const fraction = m![7] ?? "";
  if (fraction.length > GENERALIZED_TIME_MAX_FRACTION) bad(`the GeneralizedTime's fraction has more than ${GENERALIZED_TIME_MAX_FRACTION} digits`);
  const exact = exactTimeOfFields(m!.slice(1, 7) as [string, string, string, string, string, string], fraction);
  if (exact === undefined) bad(`the GeneralizedTime ${text} names a date or time that does not exist`);
  return exact!;
}

// ---------------------------------------------------------------- writing

const lengthOf = (n: number): Buffer => {
  if (n < 128) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
export const tlv = (tag: number, value: Uint8Array): Buffer => Buffer.concat([Buffer.from([tag]), lengthOf(value.length), Buffer.from(value)]);
export const seq = (...items: Uint8Array[]): Buffer => tlv(TAG.SEQUENCE, Buffer.concat(items.map((i) => Buffer.from(i))));
export const set = (...items: Uint8Array[]): Buffer => tlv(TAG.SET, Buffer.concat(items.map((i) => Buffer.from(i))));
export const octets = (bytes: Uint8Array): Buffer => tlv(TAG.OCTET_STRING, bytes);
export const nul = (): Buffer => Buffer.from([TAG.NULL, 0]);
export const bool = (value: boolean): Buffer => Buffer.from([TAG.BOOLEAN, 1, value ? 0xff : 0]);
export function integer(value: bigint | number): Buffer {
  let v = BigInt(value);
  if (v < 0n) throw new EngineError("INVALID_INPUT", "negative integers are not written here");
  let hex = v === 0n ? "00" : v.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let bytes = Buffer.from(hex, "hex");
  if (bytes[0]! & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return tlv(TAG.INTEGER, bytes);
}
export function oid(dotted: string): Buffer {
  const arcs = dotted.split(".").map((a) => Number(a));
  if (arcs.length < 2 || arcs.some((a) => !Number.isSafeInteger(a) || a < 0)) throw new EngineError("INVALID_INPUT", `not an object identifier: ${dotted}`);
  const out: number[] = [];
  const push = (n: number): void => { const b: number[] = [n & 0x7f]; for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) b.unshift((v & 0x7f) | 0x80); out.push(...b); };
  push(arcs[0]! * 40 + arcs[1]!);
  for (const a of arcs.slice(2)) push(a);
  return tlv(TAG.OID, Buffer.from(out));
}
export const generalizedTime = (ms: number): Buffer => {
  const d = new Date(ms);
  const p = (n: number, w = 2): string => String(n).padStart(w, "0");
  return tlv(TAG.GENERALIZED_TIME, Buffer.from(`${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`, "latin1"));
};
