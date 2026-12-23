/**
 * H2/H7, before any transport. Only the installed two-argument tool entry
 * uses the guard. Keep the original arguments, stdin bytes and start time
 * for the ordinary hook when this function returns undefined. The caller
 * must also check the remaining budget before the first possible send.
 */
import { randomBytes } from "node:crypto";
import { isAbsolute } from "node:path";
import { frontIsOn, isGuardEvent } from "../bin/guard-events.mjs";
import { CLIENT_ENV, MAX_REQUEST_BYTES } from "./guard-limits.ts";

type LocalCall = Readonly<{
  args: readonly string[];
  stdin: Buffer;
  env: Readonly<Record<string, string | undefined>>;
  cwd: string;
  clientVersion: string;
  startedAt: number; // Integer epoch milliseconds, never a monotonic reading.
}>;

export type GuardRequest = Readonly<{ id: string; line: Buffer }>;

// Count the actual UTF-8 JSON line without first expanding a large string
// into one potentially oversized escaped value. The skeleton retains the
// quotes, keys, numbers and punctuation. Let the same JSON encoder count
// each string's contents in small pieces, keeping surrogate pairs intact.
function fitsLine(request: object): boolean {
  let bytes = 1; // final LF
  const skeleton = JSON.stringify(request, (_key, value: unknown) => {
    if (typeof value !== "string") return value;
    let start = 0;
    while (start < value.length && bytes <= MAX_REQUEST_BYTES) {
      let end = Math.min(start + 16_384, value.length);
      const last = value.charCodeAt(end - 1);
      if (end < value.length && last >= 0xd800 && last <= 0xdbff) end--;
      bytes += Buffer.byteLength(JSON.stringify(value.slice(start, end))) - 2;
      start = end;
    }
    return "";
  });
  return bytes + Buffer.byteLength(skeleton) <= MAX_REQUEST_BYTES;
}

/** H2 entry adapter. Floor the original wall start only for the v2 field.
 * The front keeps its unmodified origin for elapsed time and deadlines. */
export function guardRequestFromFront(call: Omit<LocalCall, "startedAt">, origin: Readonly<{ wallStart: number }>,
  platform: string = process.platform): GuardRequest | undefined {
  try {
    if (platform !== "darwin" && platform !== "linux") return;
    const args = call.args;
    if (args.length !== 2) return;
    const [host, event] = args;
    if (typeof host !== "string" || typeof event !== "string") return;
    const route = [host, event] as const;
    if (!isGuardEvent(route) || !frontIsOn(route, platform)) return;
    const start = origin.wallStart;
    if (typeof start !== "number" || !Number.isFinite(start)) return;
    return guardRequestFor({ args: route, stdin: call.stdin, cwd: call.cwd, clientVersion: call.clientVersion,
      env: call.env, startedAt: Math.floor(start) });
  } catch { return; }
}

export function guardRequestFor(call: LocalCall): GuardRequest | undefined {
  try {
    const args = call.args;
    if (args.length !== 2) return;
    const [protocol, event] = args;
    if (typeof protocol !== "string" || typeof event !== "string" || !isGuardEvent([protocol, event])) return;

    const { stdin, cwd, startedAt, clientVersion, env } = call;
    if (!Buffer.isBuffer(stdin) || stdin.length > MAX_REQUEST_BYTES ||
        !Number.isSafeInteger(startedAt) || startedAt <= 0 || startedAt > 8.64e15) return;
    // Bound input before escaping. The exact UTF-8 frame, including LF, must
    // also fit. Never truncate a value or discard a selected setting to fit.
    let left = MAX_REQUEST_BYTES - stdin.length;
    function fits(s: string): boolean {
      if (typeof s !== "string" || s.length > left || s.includes("\0")) return false;
      left -= Buffer.byteLength(s);
      return left >= 0;
    }
    if (!fits(cwd) || !isAbsolute(cwd) || !fits(clientVersion) || !clientVersion || /[^\x21-\x7e]/.test(clientVersion)) return;
    const selected: Record<string, string> = Object.create(null);
    for (const name of CLIENT_ENV) {
      if (!Object.hasOwn(env, name)) continue;
      const value = env[name];
      if (value === undefined) continue;
      if (!fits(value)) return;
      selected[name] = value;
    }
    // Keep a leading BOM if present. A conversion that needs replacement
    // characters would present the guard with different input.
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(stdin);
    const id = randomBytes(16).toString("hex");
    const request = { v: 2, kind: "request", id, clientVersion, startedAt,
      protocol, event, stdin: text, env: selected, cwd };
    if (!fitsLine(request)) return;
    const json = JSON.stringify(request);
    if (Buffer.byteLength(json) + 1 > MAX_REQUEST_BYTES) return;
    return { id, line: Buffer.from(json + "\n") };
  } catch {
    // Nothing has been sent. Never substitute an ID or alter the input.
    return;
  }
}
