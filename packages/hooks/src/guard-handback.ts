/**
 * Part B, H1–H9. The guard cannot serve a decision until Core can bind it to
 * the verified read. Even a successful screen ends in a named decline.
 * One bounded request frame or an already decoded request. No connection or delivery here.
 */
import { isAbsolute } from "node:path";
import { isAsyncFunction, isPromise } from "node:util/types";
import { CLIENT_ENV, GUARD_WAIT_MS, MAX_REQUEST_BYTES } from "./guard-limits.ts";
import { protocolFor, type HookEvent } from "./protocols/index.ts";

import { declines, exchange, type Decline, type DeclineReason } from "./guard-handback-wire.ts";
export { handBackLine, readHandBack, type Decline, type HandBack, type ReceivedHandBack, type Withdrawal } from "./guard-handback-wire.ts";

type Tool = Extract<HookEvent, { kind: "tool" }>;
type Env = Readonly<Record<string, string>>;

// MR-539 addendum 06. These disjoint subsets are local accounting only.
// Each increments PROTECTIVE once and never changes the client action.
type Subset = "PRECAUTION" | "ROUTE_STOP";
/** One listener-owned bound for a complete exchange. Pure, offline
 * selection has no socket. Neither clock can extend the other. */
export type ScreenDeadline = Readonly<{ mono: number; wall: number; onWallClip?: () => void }>;
/** Either deadline ends the screen immediately. The one-millisecond
 * tolerance applies only to accounting for a wall-clock disagreement. */
export function remainingScreenMs(end: ScreenDeadline): number {
  const mono = end.mono - performance.now();
  if (!(mono > 0)) return 0;
  const wall = end.wall - Date.now();
  if (wall > 0) return Math.min(mono, wall);
  // Date.now() resolves whole milliseconds. Sample monotonic time again
  // after the wall read so a scheduling pause cannot look like a step.
  if (Math.floor(end.mono) - Math.floor(performance.now()) > 1) end.onWallClip?.();
  return 0;
}
export function withinScreenTime(end?: ScreenDeadline): boolean {
  return !end || remainingScreenMs(end) > 0;
}
// A cleared route may check visible policy. "Unknown" cannot establish eligibility.
export type ScreenTool = (event: Tool, env: Env, cwd: string, end?: ScreenDeadline) =>
  { visiblePolicy: () => boolean | undefined } | "PROTECTIVE" | Subset;

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const fields = ["v", "kind", "id", "startedAt", "protocol", "event", "stdin", "env", "cwd"];

type Request = Readonly<{
  kind: "request"; id: string; startedAt: number; protocol: string; event: string; stdin: string; env: Env; cwd: string;
}>;
type OtherBuild = Readonly<{ kind: "other-build"; id: string }>;
// Local dispositions only. A close carries no wire response, input text or H9 count.
type Close = Readonly<{ close: "FRAME_SIZE" | "FRAME_FORMAT" | "ID" | "ENVELOPE" | "ENV_VALUE" |
  "BUILD_TIME" | "BUILD_ENV" | "NO_HAND_BACK" }>;
export type GuardSelection = Readonly<{ answer: Decline }> | Close;
const legacyLine = '{"fallback":"CLIENT_VERSION"}\n';
type Legacy = Readonly<{ legacy: typeof legacyLine; closeAfterReply: true }>;

// Both selectors consume one bounded line. Only dispatchFrame may return a v1 reply.
function frameOf(frame: Buffer): Readonly<{ raw: unknown }> | Close {
  if (!Buffer.isBuffer(frame) || frame.length < 2) return { close: "FRAME_FORMAT" };
  if (frame.length > MAX_REQUEST_BYTES) return { close: "FRAME_SIZE" };
  if (frame.indexOf(10) !== frame.length - 1) return { close: "FRAME_FORMAT" };
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(frame.subarray(0, -1));
    // Check the full envelope before either version can select a reply.
    // JSON.parse validates syntax, but retains only the last value of each
    // name. Compare the original number of member separators with the
    // decoded keys at every object level. Embedded stdin is still a string.
    let quoted = false, members = 0;
    for (let i = 0; i < text.length; i++) {
      if (quoted && text[i] === "\\") i++;
      else if (text[i] === '"') quoted = !quoted;
      else if (!quoted && text[i] === ":") members++;
    }
    const raw: unknown = JSON.parse(text, (_key, value: unknown) => {
      if (object(value)) members -= Object.keys(value).length;
      return value;
    });
    return members === 0 ? { raw } : { close: "ENVELOPE" };
  } catch { return { close: "FRAME_FORMAT" }; }
}

const legacyFields = ["v", "protocol", "event", "stdin", "env", "cwd"];
function legacyRequest(raw: Record<string, unknown>): boolean {
  if (Object.keys(raw).length !== legacyFields.length || !legacyFields.every(k => Object.hasOwn(raw, k))) return false;
  const { protocol, event, stdin, env, cwd } = raw;
  if (typeof protocol !== "string" || typeof event !== "string" || typeof stdin !== "string" ||
      typeof cwd !== "string" || !isAbsolute(cwd) || cwd.includes("\0") || !object(env)) return false;
  const names = Object.keys(env);
  for (const name of names) {
    const value = env[name];
    if (typeof value !== "string" || name.includes("\0") || value.includes("\0")) return false;
  }
  return true;
}

// MR-539 addendum 12 M10. The frame, request identity and closed set of
// top-level names precede the build check. Only the matching build may
// interpret the remaining values, including the environment and clock.
function requestOf(raw: unknown, version: string): Request | OtherBuild | Close {
  if (!object(raw) || !Object.hasOwn(raw, "v") || raw.v !== 2 ||
      !Object.hasOwn(raw, "kind") || raw.kind !== "request") return { close: "ENVELOPE" };
  const id = Object.hasOwn(raw, "id") ? raw.id : undefined;
  if (!exchange(id)) return { close: "ID" };
  if (!Object.keys(raw).every(key => key === "clientVersion" || fields.includes(key))) return { close: "ENVELOPE" };
  if (!Object.hasOwn(raw, "clientVersion")) return { kind: "other-build", id };
  const clientVersion = raw.clientVersion;
  if (typeof clientVersion !== "string") return { close: "ENVELOPE" };
  if (Buffer.byteLength(clientVersion) > MAX_REQUEST_BYTES - id.length) return { close: "FRAME_SIZE" };
  if (clientVersion !== version) return { kind: "other-build", id };
  if (!fields.every(key => Object.hasOwn(raw, key))) return { close: "ENVELOPE" };
  const { startedAt, protocol, event, stdin, cwd, env: sent } = raw;
  if (typeof startedAt !== "number" || !Number.isFinite(startedAt) || startedAt <= 0 ||
      typeof protocol !== "string" || typeof event !== "string" || typeof stdin !== "string" ||
      typeof cwd !== "string" || !isAbsolute(cwd) || cwd.includes("\0") || !object(sent)) return { close: "ENVELOPE" };

  // The decoded-object entry point has no raw line, so also bound the sum of its values.
  let remaining = MAX_REQUEST_BYTES;
  function fits(value: string): boolean {
    if (value.length > remaining) return false;
    remaining -= Buffer.byteLength(value);
    return remaining >= 0;
  }
  if (![id, clientVersion, protocol, event, stdin, cwd].every(fits)) return { close: "FRAME_SIZE" };
  const env: Record<string, string> = {};
  let unknown = false;
  for (const key of Object.keys(sent)) {
    const value = sent[key];
    if (typeof value !== "string" || value.includes("\0")) return { close: "ENV_VALUE" };
    if (!fits(key) || !fits(value)) return { close: "FRAME_SIZE" };
    if (!CLIENT_ENV.includes(key)) unknown = true;
    else env[key] = value;
  }
  if (!Number.isSafeInteger(startedAt) || startedAt > 8.64e15) return { close: "BUILD_TIME" };
  if (unknown) return { close: "BUILD_ENV" };
  return { kind: "request", id, startedAt, protocol, event, stdin, env: Object.freeze(env), cwd };
}

// A callback outside the contract cannot authorize a hand-back. A native
// promise returned by a non-async function must not leak a later rejection.
function pending(value: unknown): boolean {
  if (!isPromise(value)) return false;
  void value.catch(() => {});
  return true;
}

function reasonFor(raw: Request, screen: ScreenTool, end?: ScreenDeadline): DeclineReason | Subset | undefined {
  let input: unknown;
  try { input = JSON.parse(raw.stdin); }
  catch (error) {
    if (error instanceof SyntaxError) return "MALFORMED_INPUT";
    throw error;
  }
  if (!withinScreenTime(end)) return;
  if (!object(input)) return "MALFORMED_INPUT";
  const protocol = protocolFor(raw.protocol);
  if (!protocol || !protocol.toolEvents.includes(raw.event)) return;
  // The codecs return their documented malformed result. Unexpected
  // exceptions reach #select and close without a hand-back or count.
  const event = protocol.parse(raw.event, input);
  if (event.kind === "malformed") return "MALFORMED_INPUT";
  if (event.kind !== "tool" || !withinScreenTime(end)) return;
  const cleared = screen(event, raw.env, raw.cwd, end);
  if (cleared === "PROTECTIVE" || cleared === "PRECAUTION" || cleared === "ROUTE_STOP") return cleared;
  if (pending(cleared) || !object(cleared) || "then" in cleared || !Object.hasOwn(cleared, "visiblePolicy")) return;
  const check = cleared.visiblePolicy;
  if (typeof check !== "function" || isAsyncFunction(check) || !withinScreenTime(end)) return;
  const visible = check.call(cleared);
  if (pending(visible)) return;
  if (visible === true) return "WITNESS_POLICY";
  if (visible === false || visible === undefined) return "NO_VERIFIED_HANDLE";
  return;
}

/** A single instance per guard. Count once when the answer is selected, never from a received reason. */
export class ColdGuard {
  readonly #counts = { CLIENT_VERSION: 0, MALFORMED_INPUT: 0, PROTECTIVE: 0, WITNESS_POLICY: 0, NO_VERIFIED_HANDLE: 0 };

  #precautions = 0;
  #routeStops = 0;
  #legacy = 0;
  #wallClips = 0;
  readonly #wallClip = () => { this.#wallClips++; };
  readonly #version: string;
  readonly #screen: ScreenTool;
  constructor(version: string, screen: ScreenTool) {
    if (typeof version !== "string" || !version.trim()) throw new TypeError("missing guard version");
    if (typeof screen !== "function") throw new TypeError("missing guard screen");
    if (isAsyncFunction(screen)) throw new TypeError("guard screen must be synchronous");
    this.#version = version;
    this.#screen = screen;
  }

  /** The transport must also stop collecting as soon as the cap is exceeded.
   * Include the LF and all bytes already observed. Only encode a returned answer. */
  selectFrame(frame: Buffer): GuardSelection {
    const parsed = frameOf(frame);
    return "close" in parsed ? parsed : this.#select(parsed.raw);
  }

  /** Before a complete frame only. After selection the flush timer must
   * never attribute an output delay to the screen. */
  remainingForRead(accepted: ScreenDeadline): number {
    return remainingScreenMs({ ...accepted, onWallClip: this.#wallClip });
  }

  /** MR-539 addendum 09. Dispatch on the decoded JSON number before v2
   * selection. Numeric 1 includes 1.0 and 1e0. On a complete v1 line,
   * send the fixed line and close without waiting for the client to close.
   * It has no exchange ID and never enters the v2 screen or decline counts. */
  dispatchFrame(frame: Buffer, accepted?: ScreenDeadline): GuardSelection | Legacy {
    const end = accepted && { ...accepted, onWallClip: this.#wallClip };
    if (!withinScreenTime(end)) return { close: "NO_HAND_BACK" };
    const parsed = frameOf(frame);
    if ("close" in parsed) return parsed;
    const { raw } = parsed;
    if (!object(raw) || !Object.hasOwn(raw, "v")) return { close: "ENVELOPE" };
    if (raw.v === 2) return this.#select(raw, end);
    if (raw.v !== 1 || !legacyRequest(raw)) return { close: "ENVELOPE" };
    if (!withinScreenTime(end)) return { close: "NO_HAND_BACK" };
    this.#legacy++;
    return { legacy: legacyLine, closeAfterReply: true };
  }

  decline(raw: unknown): Decline | undefined {
    const result = this.#select(raw);
    return "answer" in result ? result.answer : undefined;
  }

  #select(raw: unknown, end?: ScreenDeadline): GuardSelection {
    try {
      if (!withinScreenTime(end)) return { close: "NO_HAND_BACK" };
      const request = requestOf(raw, this.#version);
      if ("close" in request) return request;
      // Addenda 17 and 19. Only a complete matching build has a client
      // clock. A future start gets one diagnostic and the accept bounds
      // alone. Suppress a second diagnostic if that wall bound expires.
      if (end && request.kind === "request") {
        if (request.startedAt > Date.now()) {
          this.#wallClips++;
          end = { mono: end.mono, wall: end.wall };
        } else {
          end = { ...end, wall: Math.min(end.wall, request.startedAt + GUARD_WAIT_MS) };
        }
      }
      if (!withinScreenTime(end)) return { close: "NO_HAND_BACK" };
      const selected = request.kind === "other-build" ? "CLIENT_VERSION" : reasonFor(request, this.#screen, end);
      if (selected === undefined || !withinScreenTime(end)) return { close: "NO_HAND_BACK" };
      const reason = selected === "PRECAUTION" || selected === "ROUTE_STOP" ? "PROTECTIVE" : selected;
      if (selected === "PRECAUTION") this.#precautions++;
      if (selected === "ROUTE_STOP") this.#routeStops++;
      this.#counts[reason]++;
      return { answer: { v: 2, kind: "decline", id: request.id, reason } };
    } catch {
      return { close: "NO_HAND_BACK" };
    }
  }

  // H5 rules out any tentative decision to withdraw on this route.
  get sentToHook(): number {
    return declines.reduce((n, key) => n + this.#counts[key], this.#legacy);
  }

  shutdown(): string {
    const sent = this.sentToHook;
    // Keep both v2 lines byte-for-byte. The CLI adds a final newline only
    // when absent. Each optional count gets its own line when positive.
    const legacy = this.#legacy ? `\nLEGACY_V1=${this.#legacy}` : "";
    const diagnostic = this.#wallClips ? `\nWALL_CLIP=${this.#wallClips}` : "";
    const extra = legacy + diagnostic;
    return `irontrellis-hook daemon: stopped (0 answered, ${sent} sent to the hook; 0 opens, 0 warm)\n` +
      this.summary() + (extra ? extra + "\n" : "");
  }

  summary(): string {
    return "declines " + declines.map(key => key + "=" + this.#counts[key]).join(" ") +
      " | withdrawals CHANGED_DURING_DECISION=0" +
      (this.#precautions ? " | protective subset PRECAUTION=" + this.#precautions : "") +
      (this.#routeStops ? " | protective subset ROUTE_STOP=" + this.#routeStops : "");
  }
}
