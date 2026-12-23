// Independent fixture for the v2 digest, never imported by production.
// Hash the two host streams as given, including any terminal newline, and the numeric exit code.
// JSON.stringify fixes escaping. The message envelope and its line separator are outside the hash.
// MR-539 addendum 17: the digest on the wire and in written covers the formatter name with the reply,
// sha256 of {"verdictKind":"<kind>","reply":<canonical reply bytes>}. The kind is always an argument here.
// No default exists, so a caller cannot build a line or a digest without saying which formatter its case means.
import { createHash } from "node:crypto";

export const VERDICT_KINDS = Object.freeze(["replyTool", "replyError"]);
function kindOf(kind) {
  if (kind !== "replyTool" && kind !== "replyError") throw new TypeError("verdict kind");
  return kind;
}

export const MAX_REPLY_BYTES = 65536;
export function replyBytes(reply) {
  if (!reply || Array.isArray(reply) || typeof reply !== "object" || Object.keys(reply).length !== 3 || !["stdout", "stderr", "exitCode"].every((k) => Object.hasOwn(reply, k))) throw new TypeError("reply fields");
  const { stdout, stderr, exitCode } = reply;
  for (const s of [stdout, stderr]) if (typeof s !== "string" || !s.isWellFormed()) throw new TypeError("reply stream");
  if (![0, 1, 2].includes(exitCode) || Object.is(exitCode, -0)) throw new TypeError("reply exit code");
  const bytes = Buffer.from(JSON.stringify({ stdout, stderr, exitCode }), "utf8");
  if (bytes.length > MAX_REPLY_BYTES) reject();
  return bytes;
}
// The digest of the canonical reply bytes alone pins the reply object codec. It is NOT the wire digest:
// a line or a written receipt that carries it is refused. Use verdictSha256 for anything on the wire.
export const replyBytesSha256 = (reply) => createHash("sha256").update(replyBytes(reply)).digest("hex");
const bound = (kind, bytes) => createHash("sha256").update('{"verdictKind":"' + kindOf(kind) + '","reply":').update(bytes).update("}").digest("hex");
export const verdictSha256 = (kind, reply) => bound(kind, replyBytes(reply));

function reject() { throw new TypeError("invalid v2 reply"); }

// Validate bytes before decoding. Keep a leading BOM in the text so the exact prefix rejects it.
// The two string values may use JSON escapes. Field spellings, order, punctuation and numbers are fixed.
export function readReply(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_REPLY_BYTES) reject();
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  let pos = 0;
  function take(literal) {
    if (!text.startsWith(literal, pos)) reject();
    pos += literal.length;
  }
  function stream() {
    const begin = pos;
    take('"');
    while (pos < text.length) {
      const ch = text[pos++];
      if (ch === "\\") pos++;
      else if (ch === '"') {
        const value = JSON.parse(text.slice(begin, pos));
        if (!value.isWellFormed()) reject();
        return value;
      }
    }
    reject();
  }
  take('{"stdout":');
  const stdout = stream();
  take(',"stderr":');
  const stderr = stream();
  take(',"exitCode":');
  const digit = text[pos++];
  if (digit !== "0" && digit !== "1" && digit !== "2") reject();
  take("}");
  if (pos !== text.length) reject();
  return { stdout, stderr, exitCode: Number(digit) };
}

// This codec rejects an unrepresentable value. MR-539 selects a compact completed denial separately.
// A malformed value cannot become an allow or an acknowledged denial through coercion.
export function verdictLine(id, kind, reply, writes) {
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id) || typeof writes !== "boolean") reject();
  const bytes = replyBytes(reply);
  const sha256 = bound(kind, bytes);
  return Buffer.concat([Buffer.from('{"v":2,"kind":"verdict","id":"' + id + '","verdictKind":"' + kind + '","reply":'), bytes,
    Buffer.from(',"writes":' + writes + ',"sha256":"' + sha256 + '"}\n')]);
}

// Validate one complete line and recompute its hash before any output. Host-form checks are separate.
export function readVerdict(line, expectedId) {
  if (!Buffer.isBuffer(line) || typeof expectedId !== "string" || !/^[0-9a-f]{32}$/.test(expectedId)) reject();
  const lead = Buffer.from('{"v":2,"kind":"verdict","id":"' + expectedId + '","verdictKind":"');
  if (!line.subarray(0, lead.length).equals(lead)) reject();
  // Exactly one of the two formatter names, then the reply field. Anything else is not a v2 verdict.
  const verdictKind = VERDICT_KINDS.find((k) => line.subarray(lead.length, lead.length + k.length + 10).equals(Buffer.from(k + '","reply":')));
  if (verdictKind === undefined) reject();
  const prefix = line.subarray(0, lead.length + verdictKind.length + 10);
  for (const writes of [false, true]) {
    const tail = Buffer.from(',"writes":' + writes + ',"sha256":"');
    const end = line.length - tail.length - 64 - 3;
    if (end <= prefix.length || end - prefix.length > MAX_REPLY_BYTES || !line.subarray(end, end + tail.length).equals(tail)) continue;
    const reply = readReply(line.subarray(prefix.length, end));
    // MR-539 addendum 19 M6: the reply on the line is the canonical spelling, byte for byte. Another escape is refused.
    if (!line.subarray(prefix.length, end).equals(replyBytes(reply))) reject();
    const sha256 = verdictSha256(verdictKind, reply);
    if (!line.subarray(end + tail.length).equals(Buffer.from(sha256 + '"}\n'))) reject();
    return { v: 2, kind: "verdict", id: expectedId, verdictKind, reply, writes, sha256 };
  }
  reject();
}
