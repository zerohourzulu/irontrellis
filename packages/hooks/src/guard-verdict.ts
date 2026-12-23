/**
 * Part B, MR-539: one v2 verdict line. No transport, host output or recording here.
 * Addendum 17 binds the formatter and canonical reply to written. This does
 * not authenticate a peer. Keep the parent, descriptor, nonce and slot checks,
 * and independently validate the exchange, host form and recording intent.
 * Undefined means unusable. It never authorizes an ordinary-hook retry.
 */
import { createHash } from "node:crypto";
import { toUSVString } from "node:util";
import type { Reply } from "./protocols/types.ts";

const REPLY_LIMIT = 65_536;
export type VerdictKind = "replyTool" | "replyError";
const body = (kind: VerdictKind) => '"verdictKind":"' + kind + '","reply":';
const prefix = (id: string, kind: VerdictKind) => Buffer.from('{"v":2,"kind":"verdict","id":"' + id + '",' + body(kind));
const suffix = (writes: boolean, sha256: string) => Buffer.from(',"writes":' + writes + ',"sha256":"' + sha256 + '"}\n');
const idOK = (id: string) => typeof id === "string" && id.length === 32 && /^[0-9a-f]+$/.test(id);
const digest = (kind: VerdictKind, reply: Buffer) =>
  createHash("sha256").update("{" + body(kind)).update(reply).update("}").digest("hex");
const suffixWidth = suffix(false, "0".repeat(64)).length;
export const VERDICT_LINE_LIMIT = prefix("0".repeat(32), "replyError").length + REPLY_LIMIT + suffixWidth;

export type DecodedVerdict = Readonly<{
  id: string; verdictKind: VerdictKind; reply: Reply; unverifiedWrites: boolean; sha256: string;
}>;

function scalar(s: unknown): s is string {
  return typeof s === "string" && s.length <= REPLY_LIMIT && toUSVString(s) === s;
}

function canonical(reply: Reply): Buffer | undefined {
  if (!reply || typeof reply !== "object" || Array.isArray(reply) || Object.keys(reply).length !== 3 ||
      !Object.hasOwn(reply, "stdout") || !Object.hasOwn(reply, "stderr") || !Object.hasOwn(reply, "exitCode")) return;
  const { stdout, stderr, exitCode } = reply;
  if (!scalar(stdout) || !scalar(stderr) || ![0, 1, 2].includes(exitCode) || Object.is(exitCode, -0)) return;
  const b = Buffer.from(JSON.stringify({ stdout, stderr, exitCode }));
  return b.length <= REPLY_LIMIT ? b : undefined;
}

/** Check the exact field order and tokens before verifying the canonical spelling of both strings. */
function decodeReply(bytes: Buffer): Reply | undefined {
  if (bytes.length > REPLY_LIMIT) return;
  // Keeping a BOM as a character ensures it cannot silently disappear before the first field.
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  let at = 0;
  function take(token: string): boolean {
    if (!text.startsWith(token, at)) return false;
    at += token.length;
    return true;
  }
  function stringValue(): string | undefined {
    const first = at;
    if (!take('"')) return;
    // Locate the closing quote without recursion. JSON.parse checks the escapes and controls.
    while (at < text.length) {
      const ch = text[at++];
      if (ch === "\\") at++;
      else if (ch === '"') return JSON.parse(text.slice(first, at)) as string;
    }
    return;
  }
  if (!take('{"stdout":')) return;
  const stdout = stringValue();
  if (stdout === undefined || !take(',"stderr":')) return;
  const stderr = stringValue();
  if (stderr === undefined || !take(',"exitCode":')) return;
  const digit = text[at++];
  if ((digit !== "0" && digit !== "1" && digit !== "2") || !take("}") || at !== text.length) return;
  return { stdout, stderr, exitCode: Number(digit) };
}

/** The caller selects any compact denial separately, before there is output. */
export function encodeVerdict(id: string, verdictKind: VerdictKind, reply: Reply, writes: boolean): Buffer | undefined {
  if (!idOK(id) || (verdictKind !== "replyTool" && verdictKind !== "replyError") || typeof writes !== "boolean") return;
  const bytes = canonical(reply);
  if (!bytes) return;
  return Buffer.concat([prefix(id, verdictKind), bytes, suffix(writes, digest(verdictKind, bytes))]);
}

/** Supply all bytes observed through commitment. LF ends the line, with no wait for EOF. */
export function decodeVerdict(line: Buffer, id: string): DecodedVerdict | undefined {
  if (!Buffer.isBuffer(line) || line.length > VERDICT_LINE_LIMIT || !idOK(id)) return;
  const tool = prefix(id, "replyTool");
  const verdictKind = line.subarray(0, tool.length).equals(tool) ? "replyTool" : "replyError";
  const head = verdictKind === "replyTool" ? tool : prefix(id, "replyError");
  if (!line.subarray(0, head.length).equals(head)) return;
  // The true suffix is one byte shorter. Never accept extra bytes before or after the LF.
  for (const writes of [false, true]) {
    const end = line.length - suffixWidth + (writes ? 1 : 0);
    if (end <= head.length || line[end - 1] !== 0x7d) continue;
    let reply: Reply | undefined;
    try {
      reply = decodeReply(line.subarray(head.length, end));
    } catch (error) {
      if (error instanceof SyntaxError || error instanceof TypeError) return;
      throw error;
    }
    if (!reply) return;
    const bytes = canonical(reply);
    if (!bytes) return;
    const sha256 = digest(verdictKind, bytes);
    // Addendum 19 M6. A valid digest over the decoded values alone
    // cannot establish byte-for-byte canonical spelling on the wire.
    if (!line.equals(Buffer.concat([head, bytes, suffix(writes, sha256)]))) return;
    return { id, verdictKind, reply, unverifiedWrites: writes, sha256 };
  }
  return;
}
