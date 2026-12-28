/**
 * Item 17, step 1, Part A (STEP-1-DESIGN-04.md section 2; Astra's pass, section 9): the front of a tool call on Linux and macOS.
 *
 * The launcher (bin/irontrellis-hook.mjs) runs this module, after its start step, for a guard or session event of a combination listed in
 * bin/guard-events.mjs (FRONT_COMBINATIONS). The front takes a slot of the call's route (design L8), starts the worker (today's hook,
 * the same program with the word --worker=<front pid>.<nonce> last), keeps one budget on two clocks (design L1), relays one complete,
 * validated reply (design L3), says "written" once after the delivery (design L4) and stays for the worker's writes at most the recording
 * allowance; and by itself it can only refuse, with one of three fixed reasons (design L2), whatever failOpen says (design L9). It never ends,
 * stops or signals the worker (design L6). Session events (design L7) use the same slots and clocks, but reply only after
 * their work and receive a nonblocking error on failure. There is no post-delivery work to authorize for them.
 *
 * Imports, in this order, the event and timeout table and the hosts' reply forms, and beyond those only Node's own modules and
 * what the start step has loaded already (state-paths.ts): no command module and not Core's main module (2.1; test AS-2-front).
 */
import { GUARD_EVENTS, HELPERS_PER_ROUTE, RECORDING_ALLOWANCE_MS, WORKERS_PER_ROUTE, frontLimitMs, sessionWaitFor, sessionWaitOf } from "../bin/guard-events.mjs";
import { PROTOCOLS } from "./protocols/index.ts";
import type { Protocol, ProtocolId, Reply } from "./protocols/index.ts";
import { defaultStateHome, sha256Hex } from "./state-paths.ts";
import { spawn, execFile, type ChildProcess } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";
import { fstatSync, closeSync, constants as fsConstants, linkSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, renameSync, unlinkSync, write as fsWrite, writeSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { Socket } from "node:net";
import { HOOK_TIMING, type HookTimingRecord } from "#test-seams";
import type { WorkerInput } from "./guard-input-frame.ts";
import type { cGuardBudget } from "./guard-clock.ts";
import type { NodeAction } from "./guard-node-route.ts";

/**
 * The measurement seam HOOK_TIMING (src/seams-inert.ts): one record where an event of the hook's own timing happens. As
 * published the seam is frozen and empty, so this does nothing; it is read from its own data property only (TEST-SEAMS-01).
 */
export function hookTiming(kind: string, fields: Readonly<Record<string, unknown>> = {}): void {
  const descriptor = Object.getOwnPropertyDescriptor(HOOK_TIMING, "record");
  const record = descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as ((r: HookTimingRecord) => void) | undefined) : undefined;
  if (typeof record === "function") record({ kind, at: performance.now(), wall: Date.now(), ...fields });
}

// ---------------------------------------------------------------- the three refusals (design L2)
export const FRONT_CODES = Object.freeze(["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "HOOK_NO_ANSWER"] as const);
export type FrontCode = (typeof FRONT_CODES)[number];
/** The next step for the agent (-04 L2's table; the first row is Astra's text). failure-text.ts registers these rows. */
export const FRONT_NEXT_STEPS: Readonly<Record<FrontCode, string>> = Object.freeze({
  HOOK_TIME_LIMIT: "Wait for the previous check to finish. If timeouts recur, have the operator check the installation, system load and history. If the verified history has a long tail since the last owner signature, the operator can consider signing the current head with irontrellis repin in their own terminal.",
  HOOK_STILL_WORKING: "Wait for any earlier work to finish, then make the call again.",
  HOOK_NO_ANSWER: "Have the operator run irontrellis doctor in their own terminal, then make the call again.",
});
/** Only the exit code and the signal's name vary. A failed import uses the launcher's fixed load form. */
export type NoAnswerCause = Readonly<{ kind: "preparation" | "not-started" }> | Readonly<{ kind: "exit"; code: number }> | Readonly<{ kind: "signal"; signal: string }> | Readonly<{ kind: "unreadable" }> | Readonly<{ kind: "guard" }>;
/**
 * The front's refusal: one fixed sentence that names the code (design L2). Nothing the worker printed is ever part of it ("A
 * 2,000-byte cut of raw error text is no confidentiality boundary."). A plain value, not an Error: the front loads no module
 * beyond 2.1's; worker.ts raises the same codes as HookError codes (the refusal registry).
 */
export type FrontRefusal = Readonly<{ code: FrontCode; message: string; effect?: "possible" }>;
export function frontRefusal(code: FrontCode, detail: Readonly<{ limitSeconds?: number; cause?: NoAnswerCause }> = {}): FrontRefusal {
  switch (code) {
    case "HOOK_TIME_LIMIT":
      return { code: "HOOK_TIME_LIMIT", message: `the check did not finish within the hook's time limit${detail.limitSeconds === undefined ? "" : ` of ${detail.limitSeconds} s`}; the call is refused` };
    case "HOOK_STILL_WORKING":
      return { code: "HOOK_STILL_WORKING", message: "the hook could not reserve a place on this route, so the call is refused" };
    case "HOOK_NO_ANSWER": {
      const c = detail.cause ?? { kind: "unreadable" };
      // After a possible send we cannot infer whether the guard recorded
      // a decision. Keep that distinction even when the reply is missing.
      if (c.kind === "guard") return { code, message: "the guard gave no answer that counts. The call is refused", effect: "possible" };
      if (c.kind === "preparation") return { code, message: "the hook could not prepare the check. The call is refused" };
      const why = c.kind === "not-started" ? "the worker could not be started"
        : c.kind === "exit" ? `the worker left with exit code ${c.code} and no reply`
          : c.kind === "signal" ? `a signal (${c.signal}) ended the worker before its reply`
            : "the worker's reply could not be read";
      return { code: "HOOK_NO_ANSWER", message: `the check gave no answer (${why}); the call is refused` };
    }
  }
}
/** The reason line, in the form of the hook's other failure lines (failure-text.ts): message [CODE] effect. Next: step. */
export const frontReasonText = (error: FrontRefusal): string => {
  const effect = error.effect === "possible"
    ? "Some files may have been written; check the history with irontrellis status."
    : "Nothing was changed.";
  return `IronTrellis: ${error.message}. [${error.code}] ${effect} Next: ${FRONT_NEXT_STEPS[error.code as FrontCode]}`;
};

/** L7: no tool refusal or promise of no effect. An admission under way may still complete. */
export function sessionFrontError(agent: ProtocolId, code: FrontCode, finalEnd = false): Reply {
  const why = code === "HOOK_TIME_LIMIT" ? "the session hook reached its time limit"
    : code === "HOOK_STILL_WORKING" ? "the session route is busy" : "the session hook gave no usable answer";
  const effect = code === "HOOK_STILL_WORKING" ? "This call did not start session work." : "Work already started may still finish.";
  const release = !finalEnd ? "" : code === "HOOK_STILL_WORKING" ? " This call did not release the session." : " Session release is unconfirmed.";
  return PROTOCOLS[agent].replyError(`IronTrellis: ${why}. [${code}] ${effect}${release} Check session status before retrying.`, false);
}

// ---------------------------------------------------------------- frames (design L3)
export const FRAME_VERSION = 1;
export const FRAME_MAX_BYTES = 64 * 1024;
/** A frame: four bytes of length (big-endian), then one JSON object of at most 64 KiB. */
export function frame(body: Readonly<Record<string, unknown>>): Buffer {
  const json = Buffer.from(JSON.stringify(body), "utf8");
  const out = Buffer.alloc(4 + json.length);
  out.writeUInt32BE(json.length, 0);
  json.copy(out, 4);
  return out;
}
export type ReplyFrame = Readonly<{ stdout: string; stderr: string; exitCode: number; writes: boolean }>;

// L3/L7. Budget the UTF-8 bytes of the outer JSON object, including escaping and the CLI's newline.
// Preserve ordinary frames except for the optional Claude Code admission notice.
// Never cut JSON, remove a refusal, or report a briefing that was omitted.
function sessionBody(r: Reply) {
  return { v: FRAME_VERSION, kind: "reply", stdout: r.stdout, stderr: r.stderr, exitCode: r.exitCode, writes: false };
}
// Preview the same warning suffix that runHook appends on return. Keep the original reply so it is appended once.
type FinalizeReply = (reply: Reply) => Reply;
function fitsSession(reply: Reply, finalize: FinalizeReply): boolean {
  const r = finalize(reply);
  const stderr = r.stderr && !r.stderr.endsWith("\n") ? r.stderr + "\n" : r.stderr;
  return Buffer.byteLength(JSON.stringify(sessionBody({ ...r, stderr })), "utf8") <= FRAME_MAX_BYTES;
}
export function sessionOpening(protocol: Protocol, context: string, warning: string | undefined, paragraph: string | undefined, admitted: boolean, framed: boolean, finalize: FinalizeReply = r => r) {
  const text = paragraph === undefined ? context : context + "\n\n" + paragraph;
  const full = protocol.replySessionStart(text, warning);
  // An optional Claude Code notice must never displace a warning, the opening context or the briefing.
  if (protocol.id === "claude-code" && admitted && warning === undefined && finalize(full).stderr === "") {
    const notice = "IronTrellis is active. It checks tool calls sent to it before Claude Code decides.";
    const reply = { ...full, stdout: protocol.replySessionStart(text, notice).stdout };
    if (fitsSession(reply, finalize)) return { reply, shown: paragraph !== undefined };
  }
  if (!framed || fitsSession(full, finalize)) return { reply: full, shown: paragraph !== undefined };
  const short = admitted
    ? "IronTrellis: opening context too long. Check duties and grants before acting. Only routed tool calls are checked."
    : "IronTrellis: this session was NOT admitted. Check session status before retrying.";
  if (paragraph !== undefined) {
    const brief = protocol.replySessionStart(short + "\n\n" + paragraph, warning);
    if (fitsSession(brief, finalize)) return { reply: brief, shown: true };
  }
  const compact = protocol.replySessionStart(short, warning);
  if (fitsSession(compact, finalize)) return { reply: compact, shown: false };
  return { reply: protocol.replyError(short + " Session warnings exceed the reply limit. Check session status and configuration.", false), shown: false };
}
export function sessionEnding(protocol: Protocol, summary: string, note: string, file: string, framed: boolean, finalize: FinalizeReply = r => r): Reply {
  const suffix = note === "" ? "" : "\n" + note;
  const full = protocol.replySessionEnd(summary + suffix);
  if (!framed || fitsSession(full, finalize)) return full;
  const short = "IronTrellis: summary too long. See the handover record";
  const compact = protocol.replySessionEnd(short + ": " + file + suffix);
  // Keep the release outcome even if the name of the handover file is itself too large.
  return fitsSession(compact, finalize) ? compact : protocol.replySessionEnd(short + "." + suffix);
}
/** Already emitted bytes, including any newline. Covers unexpected oversized diagnostics on other paths too. */
export function sessionFrame(r: Reply, finalEnd: boolean): Buffer {
  const body = sessionBody(r);
  if (Buffer.byteLength(JSON.stringify(body), "utf8") <= FRAME_MAX_BYTES) return frame(body);
  const outcome = finalEnd ? " Session release is unconfirmed." : "";
  return frame(sessionBody({ stdout: "", stderr: "IronTrellis: session output exceeded the reply limit." + outcome + " Check session status before retrying.\n", exitCode: 1 }));
}

/** L7: compare only with forms emitted by this host for this session event. Never accept a tool decision. */
export function validSessionReply(agent: ProtocolId, event: string, r: ReplyFrame): boolean {
  const protocol = PROTOCOLS[agent];
  if (r.writes || sessionWaitFor(agent, event) === undefined) return false;
  if (r.exitCode === 1) return r.stdout === "" && r.stderr.trim() !== "";
  if (r.exitCode !== 0) return false;
  if (r.stdout === protocol.replyIgnored().stdout && r.stderr === "") return true;
  if (event !== "SessionStart" && event !== "sessionStart") return r.stdout === protocol.replySessionEnd("").stdout;
  let o: unknown;
  try { o = JSON.parse(r.stdout); } catch { return false; }
  if (o === null || typeof o !== "object" || Array.isArray(o)) return false;
  const body = o as Record<string, unknown>;
  const context = agent === "cursor" ? body.additional_context : (body.hookSpecificOutput as Record<string, unknown> | null)?.additionalContext;
  const warning = body.systemMessage;
  if (typeof context !== "string" || (warning !== undefined && typeof warning !== "string")) return false;
  return r.stdout === protocol.replySessionStart(context, warning).stdout;
}

/**
 * Astra's section 9, decision 6: the reply must be a form this host's own reply code gives for a tool event. Validated whole
 * before any byte goes out; the policy is not decided again.
 */
export function hostFormProblem(agent: ProtocolId, r: ReplyFrame): string | undefined {
  if (![0, 1, 2].includes(r.exitCode)) return "an exit code the host's reply code never gives";
  let out: unknown;
  if (r.stdout !== "") {
    try { out = JSON.parse(r.stdout); } catch { return "standard output that is not one JSON object"; }
    if (out === null || typeof out !== "object" || Array.isArray(out)) return "standard output that is not one JSON object";
  }
  const o = out as Record<string, unknown> | undefined;
  const hookOut = o?.hookSpecificOutput as Record<string, unknown> | undefined;
  if (agent === "claude-code" || agent === "codex") {
    if (r.exitCode === 2) return r.stdout === "" && r.stderr.trim() !== "" ? undefined : "a blocking reply needs an empty standard output and a reason";
    if (r.exitCode === 1) return "exit code 1 is not a tool reply of this host";
    if (o === undefined) return undefined; // a defer, the plugin stepping aside, a let-through with no decision
    if (hookOut !== undefined) {
      const allowed = agent === "codex" ? ["allow", "deny"] : ["allow", "ask"];
      if (hookOut.hookEventName !== "PreToolUse" || !allowed.includes(String(hookOut.permissionDecision)) || typeof hookOut.permissionDecisionReason !== "string") return "a PreToolUse decision this host's reply code does not give";
      return undefined;
    }
    if (agent === "claude-code" && typeof o.systemMessage === "string" && Object.keys(o).length === 1) return undefined; // failOpen
    return "an object this host's reply code does not give";
  }
  // Cursor
  if (r.exitCode === 1) return r.stdout === "" ? undefined : "a non-blocking error with a standard output"; // failOpen
  if (o === undefined) return "a permission hook must answer (an empty reply is not a decision)";
  if (!["allow", "deny", "ask"].includes(String(o.permission))) return "a permission object this host's reply code does not give";
  if (r.exitCode === 2 && (o.permission !== "deny" || r.stderr.trim() === "")) return "a blocking reply needs the deny object and a reason";
  return undefined;
}

/**
 * Whether a validated reply is a denial in its host's form (Astra 20261212T230402Z: the late-completion acknowledgment is for
 * proven denials only): Claude Code and Codex, the blocking exit 2 or a structured `permissionDecision: "deny"` at exit 0;
 * Cursor, the `permission: "deny"` object (at exit 0 or 2). Allow, ask, defer, empty and fail-open replies are not denials.
 */
export function isDenialForm(agent: ProtocolId, r: ReplyFrame): boolean {
  if (hostFormProblem(agent, r) !== undefined) return false;
  let o: Record<string, unknown> | undefined;
  try { o = r.stdout === "" ? undefined : JSON.parse(r.stdout) as Record<string, unknown>; } catch { return false; }
  if (agent === "cursor") return o?.permission === "deny";
  if (r.exitCode === 2) return true;
  return (o?.hookSpecificOutput as Record<string, unknown> | undefined)?.permissionDecision === "deny";
}

/**
 * S29 (STEP-1-DESIGN-05-r3 section 3.5 points 2, 3 and 5; Astra 20261213T001306Z): the verdict on a delivery confirmed complete,
 * from ONE reading of both clocks at completion, latched: `at` is the front's elapsed time and `age` the delivery's age, each
 * the larger of its monotonic and wall readings. In time only while the age is strictly under one second (whether or not a
 * timer has run) and the limit has not passed. Past the limit only a proven denial, with the same age bound and more than
 * 250 ms left before the installed timeout (5/4 of the limit) by the same reading. Everything else blocks, with no word.
 */
export type DeliveryVerdict = "in-time" | "late-denial" | "blocking";
export function deliveryVerdict(r: Readonly<{ at: number; age: number; limit: number; denial: boolean }>): DeliveryVerdict {
  if (!(r.age < 1_000)) return "blocking";
  if (r.at < r.limit) return "in-time";
  if (r.denial && (r.limit * 5) / 4 - r.at > EXIT_RESERVE_MS) return "late-denial";
  return "blocking";
}
/** Where one output goes: a non-blocking stream (its write's own callback is the proof), or a descriptor written by count. */
export type DeliveryIo = Readonly<{
  stream: { write(bytes: Buffer, done: (error?: Error | null) => void): unknown } | null;
  write: (bytes: Buffer, offset: number, length: number, done: (error: Error | null, n: number) => void) => void;
}>;
/**
 * One output (section 3.5 points 1 and 2): begun only while `mayBegin()`, and each continuation after a short write likewise
 * (a timer that is only queued does not stop a hand-in in the same turn). `then` is called synchronously at the source: true
 * only on the whole write's own callback without error, or on an exact count of every byte; every error and every short or
 * zero count is false. An empty output calls back at once, in the same turn, without asking.
 */
export function deliverBytes(bytes: Buffer, io: DeliveryIo, mayBegin: () => boolean, then: (ok: boolean) => void): void {
  if (bytes.length === 0) { then(true); return; }
  if (!mayBegin()) { then(false); return; }
  if (io.stream !== null) { try { io.stream.write(bytes, (error) => then(error === undefined || error === null)); } catch { then(false); } return; }
  let at = 0;
  const step = (): void => io.write(bytes, at, bytes.length - at, (error, n) => {
    if (error !== null || !(n > 0)) { then(false); return; }
    at += n;
    if (at >= bytes.length) { then(true); return; }
    if (!mayBegin()) { then(false); return; }
    step();
  });
  step();
}
/**
 * The worker answer starts at the first permitted hand-in, not at validation or
 * stream setup. If the decision deadline arrives before that hand-in, the front
 * can still give its ordinary timeout answer. After permission even an error
 * leaves delivery uncertain. Never substitute another answer in that case.
 * The separate one-second delivery cap stays a hard stop.
 */
export function firstWriteGate(
  limit: number, reading: () => { at: number; age: number } | undefined,
  begin: () => void, expiredBeforeFirst: () => void,
): () => boolean {
  let begun = false, closed = false;
  return () => {
    if (closed) return false;
    const r = reading();
    if (r !== undefined && r.at < limit && r.age < 1_000) {
      if (!begun) { begun = true; begin(); }
      return true;
    }
    closed = true;
    if (!begun && r !== undefined && r.at >= limit && r.age < 1_000) expiredBeforeFirst();
    return false;
  };
}
/** A reply's two outputs: standard output, then standard error, each begun only while `mayBegin()` (the crossing between them included). */
export function deliverReply(out: Readonly<{ stdout: Buffer; stderr: Buffer }>, ioOf: (fd: 1 | 2) => DeliveryIo, mayBegin: () => boolean, then: (ok: boolean) => void): void {
  // Astra 20261213T023659Z: an empty output is never set up (no descriptor factory, no fstat, no socket): the completion is
  // latched at the success of the last non-empty write, in its own callback.
  if (out.stdout.length === 0 && out.stderr.length === 0) { then(true); return; }
  if (out.stdout.length === 0) { deliverBytes(out.stderr, ioOf(2), mayBegin, then); return; }
  deliverBytes(out.stdout, ioOf(1), mayBegin, (ok) => { if (!ok || out.stderr.length === 0) then(ok); else deliverBytes(out.stderr, ioOf(2), mayBegin, then); });
}
/** An expiry once seen stays seen (section 3.5 point 6): a wall clock that goes back across a wait does not reopen it. */
export function latchExpiry(left: () => number): () => number {
  let expired = false;
  return () => { if (expired) return -1; const v = left(); if (!(v > 0)) expired = true; return v; };
}

/**
 * The front's receiver: frames put together from as many reads as they take, by each frame's length, never by where a read
 * ends. Returns the frames complete so far, the bytes left over, or an error for a length over the bound. What follows a frame
 * is not accepted for that (STEP-1-DESIGN-04-NOTES.md section 1): before the commitment only the reply counts and nothing may
 * follow it; after the commitment only "done" counts, and a read holding "done" and more is read as "done".
 */
export function takeFrames(buffer: Buffer): { frames: Buffer[]; rest: Buffer; error?: string } {
  const frames: Buffer[] = [];
  let at = 0;
  while (buffer.length - at >= 4) {
    const length = buffer.readUInt32BE(at);
    if (length > FRAME_MAX_BYTES) return { frames, rest: buffer.subarray(at), error: "a frame over the bound" };
    if (buffer.length - at - 4 < length) break;
    frames.push(buffer.subarray(at, at + 4 + length));
    at += 4 + length;
  }
  return { frames, rest: buffer.subarray(at) };
}
export function parseFrame(bytes: Buffer): Record<string, unknown> | undefined {
  try {
    const body: unknown = JSON.parse(bytes.subarray(4).toString("utf8"));
    if (body === null || typeof body !== "object" || Array.isArray(body)) return undefined;
    const o = body as Record<string, unknown>;
    return o.v === FRAME_VERSION ? o : undefined;
  } catch { return undefined; }
}
export function replyOf(o: Record<string, unknown>): ReplyFrame | undefined {
  if (o.kind !== "reply" || typeof o.stdout !== "string" || typeof o.stderr !== "string" || !Number.isInteger(o.exitCode) || typeof o.writes !== "boolean") return undefined;
  const keys = Object.keys(o).sort().join(",");
  if (keys !== "exitCode,kind,stderr,stdout,v,writes") return undefined;
  return { stdout: o.stdout, stderr: o.stderr, exitCode: o.exitCode as number, writes: o.writes };
}

// ---------------------------------------------------------------- the route and its slots (design L8)
type Env = Readonly<Record<string, string | undefined>>;
/**
 * The route: what the front can see without looking at the file system: the host, the project directory (the host's project
 * variable when set and absolute, else the working directory; made absolute and normal by its text alone, no link resolved) and
 * the configuration variable (or null: not set). Its folder: the first 16 hex digits of the SHA-256 of the JSON array.
 */
export function routeOf(host: string, env: Env, cwd: string): Readonly<{ text: string; name: string }> {
  const projectVar = env.CLAUDE_PROJECT_DIR;
  const project = projectVar !== undefined && projectVar !== "" && isAbsolute(projectVar) ? resolve(projectVar) : resolve(cwd);
  const configVar = env.IRONTRELLIS_HOOK_CONFIG;
  const text = JSON.stringify([host, project, configVar === undefined || configVar === "" ? null : configVar]);
  return { text, name: sha256Hex(text).slice(0, 16) };
}
export const workersDir = (env: Env, route: string): string => join(defaultStateHome(env), "run", "workers", route);
export const slotName = (index: number): string => `slot-${index}.json`;
export const helperSlotName = (index: number): string => `helper-${index}.json`;
export const SLOT_VERSION = 1;
const SLOT_MAX_BYTES = 4096;
export type Slot = Readonly<{
  v: number; route: string; generation: string; writtenAt: number;
  front: Readonly<{ pid: number; wall: number; mono: number; budgetMs: number; start?: StartIdentity }>;
  worker?: Readonly<{ pid: number; publishedAt: number; start?: StartIdentity }>;
  hostSession?: string;
  /** STEP-1-DESIGN-05-r3 section 3.2: the mark, the route's next number, while this worker may still be recording. */
  recording?: number;
}>;
export const monoNowMs = (): number => Number(process.hrtime.bigint() / 1_000_000n);
/**
 * A folder the slots may live in: this account's alone, a directory, no link. Made when missing, ONE LEVEL AT A TIME: the
 * state home (as configured; it may itself be reached through a link) is made as it is, then each of the `depth` levels below
 * it (run, workers, the route) is examined BEFORE the next is made, and a level that is a link, not a directory, another
 * account's or open to others ends it: nothing is ever created through a link (RA14-CAUSE-02, finding 1).
 */
export function privateFolder(dir: string, depth = 3): boolean {
  const levels: string[] = [];
  for (let at = dir, i = 0; i < depth; at = resolve(at, ".."), i += 1) levels.unshift(at);
  try { mkdirSync(resolve(levels[0]!, ".."), { recursive: true, mode: 0o700 }); } catch { return false; }
  for (const level of levels) {
    let st;
    try { st = lstatSync(level); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return false;
      try { mkdirSync(level, { mode: 0o700 }); } catch (made) { if ((made as NodeJS.ErrnoException).code !== "EEXIST") return false; }
      try { st = lstatSync(level); } catch { return false; }
    }
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    if (process.getuid !== undefined && st.uid !== process.getuid()) return false;
    if ((st.mode & 0o077) !== 0) return false;
  }
  return true;
}
/**
 * A small file read by path without ever blocking (the core test side-files-non-regular): opened O_NONBLOCK and, unless asked,
 * O_NOFOLLOW; then fstat on the same descriptor: a regular file of this account; then at most `limit` bytes read, whatever its
 * size says (a /proc file says 0). A FIFO, a socket, a folder, a link, another account's file or a larger one: { code }.
 */
export function readSmallFile(path: string, limit: number, options: Readonly<{ follow?: boolean; anyOwner?: boolean }> = {}): { text: string } | { code: string } {
  const read = readSmallBytes(path, limit, options);
  return "code" in read ? read : { text: read.bytes.toString("utf8") };
}
/** readSmallFile's bytes, as read (no decoding): what a judgment of a slot is bound to (STEP-1-DESIGN-05-r3 section 3.4 point 6). */
export function readSmallBytes(path: string, limit: number, options: Readonly<{ follow?: boolean; anyOwner?: boolean }> = {}): { bytes: Buffer } | { code: string } {
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (options.follow === true ? 0 : (fsConstants.O_NOFOLLOW ?? 0))); } catch (error) { return { code: (error as NodeJS.ErrnoException).code ?? "EIO" }; }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { code: "NOT_REGULAR_FILE" };
    if (options.anyOwner !== true && process.getuid !== undefined && st.uid !== process.getuid()) return { code: "NOT_YOURS" };
    if (st.size > limit) return { code: "TOO_LARGE" };
    const buffer = Buffer.alloc(limit + 1);
    let n = 0;
    for (let got = 1; got > 0 && n <= limit;) { got = readSync(fd, buffer, n, buffer.length - n, null); n += got; }
    return n > limit ? { code: "TOO_LARGE" } : { bytes: Buffer.from(buffer.subarray(0, n)) };
  } catch (error) { return { code: (error as NodeJS.ErrnoException).code ?? "EIO" }; } finally { closeSync(fd); }
}
/** One slot file, read with its bound; "unreadable" for anything not a slot of this version (counted as held and late). */
export function readSlot(path: string): Slot | "absent" | "unreadable" {
  const r = readSlotBytes(path);
  return typeof r === "string" ? r : r.slot;
}
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/**
 * One read of a slot: its bytes and the slot parsed from THOSE bytes (STEP-1-DESIGN-05-r3 section 3.4 point 6; Astra
 * 20261213T003250Z). Bytes that are not valid UTF-8 are "unreadable", and a leading byte-order mark is kept (so the JSON does not
 * parse): a slot is never judged by a decoding that dropped or replaced bytes. Whether a slot is still the one judged is
 * decided on the raw bytes, never on text.
 */
export function readSlotBytes(path: string): { slot: Slot; bytes: Buffer } | "absent" | "unreadable" {
  let st;
  try { st = lstatSync(path); } catch (error) { return (error as NodeJS.ErrnoException).code === "ENOENT" ? "absent" : "unreadable"; }
  if (!st.isFile() || st.isSymbolicLink() || st.size > SLOT_MAX_BYTES || (process.getuid !== undefined && st.uid !== process.getuid())) return "unreadable";
  const read = readSmallBytes(path, SLOT_MAX_BYTES);
  if ("code" in read) return read.code === "ENOENT" ? "absent" : "unreadable"; // released meanwhile: free
  try {
    const o = JSON.parse(strictUtf8.decode(read.bytes)) as Slot;
    if (o === null || typeof o !== "object" || o.v !== SLOT_VERSION || typeof o.generation !== "string" || typeof o.writtenAt !== "number" || typeof o.front?.pid !== "number") return "unreadable";
    return { slot: o, bytes: read.bytes };
  } catch { return "unreadable"; }
}
/** Whether a process exists (asking sends nothing). */
export function exists(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
}
/** USER_HZ, the unit of /proc's clock-tick fields: ASSUMED to be 100 (Linux on x86_64 and arm64), and checked (procStart). */
export const PROC_TICKS_PER_SECOND = 100;
/**
 * Linux: when a process started, in ms since 1970, from field 22 of /proc/<pid>/stat (starttime, clock ticks since boot), read
 * after the LAST ")" (the command's name may hold spaces and parentheses), placed on the wall clock by /proc/uptime (seconds
 * since boot). Undefined, which is unsure and holds, for text of another form and for a start outside [0, uptime] since boot.
 */
export function startFromProc(statText: string, uptimeText: string, nowMs: number): number | undefined {
  const close = statText.lastIndexOf(")");
  if (close < 0) return undefined;
  const fields = statText.slice(close + 2).split(" "); // fields[0] is field 3 (the state), so field 22 is fields[19]
  const tickText = fields[19] ?? "", upText = (uptimeText.split(" ")[0] ?? "").trim();
  if (!/^\d+$/.test(tickText) || !/^\d+(\.\d+)?$/.test(upText)) return undefined;
  const sinceBoot = Number(tickText) / PROC_TICKS_PER_SECOND, up = Number(upText);
  if (!Number.isFinite(sinceBoot) || !Number.isFinite(up) || up <= 0 || sinceBoot < 0 || sinceBoot > up) return undefined;
  return nowMs - (up - sinceBoot) * 1000;
}
/**
 * Linux's start time of `pid`, its files read through `read` (the system's /proc; a test's text through this seam). The assumed
 * tick rate is checked on this process itself: its own start by /proc must agree, within 2 s, with its own uptime. Anything
 * unsure (a read that fails, a line of another form, a start outside the range, a rate that does not agree) is undefined, and
 * undefined HOLDS the slot (slotHeld): a wrong rate or a bad read can only make admission stricter, never free a live slot.
 */
export function procStart(pid: number, read: (path: string) => string | undefined, nowMs: number, ownUptimeSeconds = process.uptime()): number | undefined {
  const up = read("/proc/uptime"), own = read("/proc/self/stat"), stat = read(`/proc/${pid}/stat`);
  if (up === undefined || own === undefined || stat === undefined) return undefined;
  const mine = startFromProc(own, up, nowMs);
  if (mine === undefined || Math.abs((nowMs - mine) / 1000 - ownUptimeSeconds) > 2) return undefined;
  return startFromProc(stat, up, nowMs);
}
/** A /proc file's text, read without blocking (readSmallFile); /proc/uptime is root's, and a pid's own file may be another account's. */
const readProc = (path: string): string | undefined => { const r = readSmallFile(path, 4_096, { anyOwner: true }); return "code" in r ? undefined : r.text; };
/**
 * When the system says a process started, in ms since 1970, or undefined when it cannot be told in time. Linux: procStart (field
 * 22 of /proc/<pid>/stat), never the ctime of /proc/<pid>: procfs makes that inode when someone first looks at it, and again
 * after the kernel drops it, so its ctime is when it was looked at. macOS: the system's ps, by its full path, with an emptied
 * environment, bounded and never waited on beyond it.
 */
export function processStart(pid: number): Promise<number | undefined> {
  if (process.platform === "linux") return Promise.resolve(procStart(pid, readProc, Date.now()));
  return new Promise((done) => {
    try {
      execFile("/bin/ps", ["-o", "lstart=", "-p", String(pid)], { env: {}, timeout: 1_000 }, (error, stdout) => {
        if (error !== null) { done(undefined); return; }
        const t = Date.parse(String(stdout).trim());
        done(Number.isFinite(t) ? t : undefined);
      });
    } catch { done(undefined); } // the system would not run ps here: unsure, and unsure holds
  });
}
/**
 * Whether a slot is held: by its front or by its published worker, each a live process that the system says started before
 * the time that holder wrote the slot. Unsure counts as held (Astra 9.1: uncertainty holds).
 */
/**
 * STEP-1-DESIGN-05-r3 section 3.4 point 3: a process's stored start identity on Linux: field 22 of /proc/<pid>/stat as its raw
 * count of clock ticks (read after the LAST ")"), the system's boot id and the PID namespace. No clock is converted. Undefined
 * when any part cannot be read or is malformed.
 */
export type StartIdentity = Readonly<{ ticks: string; boot: string; ns: string }>;
const readLinkProc = (path: string): string | undefined => { try { return readlinkSync(path); } catch { return undefined; } };
export function startIdentity(pid: number | "self", read: (path: string) => string | undefined = readProc, link: (path: string) => string | undefined = readLinkProc): StartIdentity | undefined {
  const stat = read(`/proc/${pid}/stat`), bootText = read("/proc/sys/kernel/random/boot_id"), ns = link(`/proc/${pid}/ns/pid`);
  if (stat === undefined || bootText === undefined || ns === undefined) return undefined;
  const close = stat.lastIndexOf(")");
  if (close < 0) return undefined;
  const ticks = stat.slice(close + 2).split(" ")[19] ?? "", boot = bootText.trim();
  if (!/^\d+$/.test(ticks) || !/^[0-9a-f-]{8,64}$/.test(boot) || !/^pid:\[\d+\]$/.test(ns)) return undefined;
  return Object.freeze({ ticks, boot, ns });
}
/** This process's own stored start identity on Linux (undefined elsewhere: macOS keeps the fallback comparison). */
export const ownStartIdentity = (): StartIdentity | undefined => (process.platform === "linux" ? startIdentity("self") : undefined);
/**
 * A stored identity against an observation now: "same" (the same ticks on the same boot and namespace), "other" (other ticks on
 * the same boot and namespace, or another boot: known to be another process), or "unsure" (another namespace, a stored identity
 * of another form, or no observation). Unsure holds.
 */
export function identityVerdict(stored: unknown, now: StartIdentity | undefined): "same" | "other" | "unsure" {
  const s = stored as Partial<StartIdentity> | null | undefined;
  if (s === null || typeof s !== "object" || typeof s.ticks !== "string" || typeof s.boot !== "string" || typeof s.ns !== "string" || !/^\d+$/.test(s.ticks)) return "unsure";
  if (now === undefined) return "unsure";
  if (s.boot !== now.boot) return "other";
  if (s.ns !== now.ns) return "unsure";
  return s.ticks === now.ticks ? "same" : "other";
}
const defaultIdentityOf = (pid: number): StartIdentity | undefined => (process.platform === "linux" ? startIdentity(pid) : undefined);
export async function slotHeld(s: Slot, startOf: (pid: number) => Promise<number | undefined> = processStart, left?: () => number, identityOf: (pid: number) => StartIdentity | undefined = defaultIdentityOf): Promise<boolean> {
  const holders: [number, number, StartIdentity | undefined][] = [[s.front.pid, s.writtenAt, s.front.start]];
  if (s.worker !== undefined) holders.push([s.worker.pid, s.worker.publishedAt, s.worker.start]);
  for (const [pid, wrote, stored] of holders) {
    // Astra 20261213T013129Z: the caller's time is asked before each question (the second holder's included), and a question
    // gets at most what is left (and at most 1 s): no answer in time is unsure, and unsure holds.
    if (left !== undefined && left() <= 0) return true;
    if (!exists(pid)) continue;
    // Section 3.4 point 3: where the slot has a stored identity, it decides alone (another process: not this holder; the same or
    // unsure: held). Without one (an older slot; macOS), the fallback below.
    if (stored !== undefined) { if (identityVerdict(stored, identityOf(pid)) === "other") continue; return true; }
    // Astra 20261213T023659Z: asked again after the existence check, right before the lookup; the question has an absolute
    // deadline, tested again on its answer (an overdue answer whose callback ran ahead of the timer is unsure).
    const rest = left === undefined ? 1_000 : left();
    if (rest < QUESTION_MIN_MS) return true; // a question is not begun when it could not finish: unsure, and unsure holds
    const span = Math.min(1_000, rest), deadline = performance.now() + span;
    const started = await withinMs(startOf(pid), span);
    if (performance.now() > deadline || (left !== undefined && left() <= 0)) return true;
    if (started === undefined) return true;
    if (started <= wrote + 2_000) return true;
  }
  return false;
}
/** The least time a holder question is begun with (a lookup needs a process or a file read): less is unsure. */
export const QUESTION_MIN_MS = 25;
/** A promise's value, or undefined when it does not come within `ms` (its timer cleared either way). */
function withinMs<T>(p: Promise<T | undefined>, ms: number): Promise<T | undefined> {
  if (!(ms > 0)) return Promise.resolve(undefined);
  return new Promise((done) => {
    const timer = setTimeout(() => done(undefined), ms);
    p.then((v) => { clearTimeout(timer); done(v); }, () => { clearTimeout(timer); done(undefined); });
  });
}
/** Late: the slot's front budget has passed, by either clock (design L8). */
export const slotLate = (s: Slot, wallNow = Date.now(), monoNow = monoNowMs()): boolean =>
  wallNow - s.front.wall > s.front.budgetMs || monoNow - s.front.mono > s.front.budgetMs;

/**
 * The route's lock (Astra, 20261212T113231Z section 1): reclaim, publish and release of slots are serialized against each other,
 * stale claimants included. One file made exclusively, holding the holder's process id; a lock whose holder is gone is broken by
 * moving it aside and checking it there. Bounded: the caller says how long it may wait (the front waits briefly and never on its
 * exit path); undefined when it could not be had, and the caller then changes nothing.
 */
/** The lock's text, read without following a link: a small regular file of this account, else undefined (an unknown holder). */
function readLock(path: string): string | undefined {
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0)); } catch { return undefined; }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 256 || (process.getuid !== undefined && st.uid !== process.getuid())) return undefined;
    // A bounded read on the verified descriptor (Astra, the RA-14 ruling): at most 257 bytes, whatever the file grew to since.
    const buffer = Buffer.alloc(257);
    const n = readSync(fd, buffer, 0, buffer.length, 0);
    return n > 256 ? undefined : buffer.subarray(0, n).toString("utf8");
  } catch { return undefined; } finally { closeSync(fd); }
}
const LOCK_TEXT = /^([1-9][0-9]*) [0-9a-f]{16}$/;
export function routeLock(dir: string, waitMs: number, name = ".lock", left?: () => number): (() => void) | undefined {
  const path = join(dir, name), mine = `${process.pid} ${randomBytes(8).toString("hex")}`;
  const until = monoNowMs() + waitMs;
  // Astra 20261212T210450Z section 2: a caller's live remaining time (`left`) ends the wait too, checked on every try; the
  // lock's own wait stays at most `waitMs`.
  const spent = (): boolean => left !== undefined && left() <= 0;
  for (let first = true; ; first = false) {
    // Both ends on every try, on waking too (Astra 20261212T221341Z section 2): the caller's and the lock's own (the first try
    // is always made unless the caller is already spent).
    if (spent() || (!first && monoNowMs() >= until)) return undefined;
    let fd: number;
    try {
      fd = openSync(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") return undefined;
      fd = -1;
    }
    if (fd >= 0) {
      // Astra 20261213T033704Z and 20261213T043440Z: the lock is had only with its COMPLETE owner record and a clean close. The
      // file's identity is taken while the descriptor is still open (bigint dev and inode). A short write, no progress, an
      // error or a failed close fails closed: no lock, and this caller's own name is released only while it is still that very
      // file (never by retrying a possibly closed descriptor). An unknown holder is never removed (below).
      let made: { dev: bigint; ino: bigint } | undefined;
      try { const st = fstatSync(fd, { bigint: true }); made = { dev: st.dev, ino: st.ino }; } catch { made = undefined; }
      let complete = false;
      try { complete = writeSync(fd, mine) === Buffer.byteLength(mine); } catch { complete = false; }
      let closed = true;
      try { closeSync(fd); } catch { closed = false; }
      if (!complete || !closed || made === undefined) {
        try { const at = lstatSync(path, { bigint: true }); if (made !== undefined && at.dev === made.dev && at.ino === made.ino) unlinkSync(path); } catch { /* gone or not ours */ }
        return undefined;
      }
      return () => { try { if (readLock(path) === mine) unlinkSync(path); } catch { /* gone */ } };
    }
    // RA14-CAUSE-02, finding 2: the holder is read without following a link; a lock that is not a small regular file of this
    // account, or whose text is not a lock's, has an unknown holder: HELD, never broken. Only a lock of this form whose holder
    // has gone is broken, by moving it aside and checking the moved one (no link followed) before it is removed.
    const held = readLock(path);
    const holder = held === undefined ? undefined : LOCK_TEXT.exec(held)?.[1];
    if (held !== undefined && holder !== undefined && !exists(Number(holder))) {
      const aside = `${path}.${randomBytes(6).toString("hex")}.broken`;
      try {
        renameSync(path, aside);
        if (readLock(aside) !== held) { try { linkSync(aside, path); } catch { /* a newer lock is there */ } }
        unlinkSync(aside);
      } catch { /* another claimant broke it first */ }
    }
    // The deadline, on EVERY path (a lock that cannot be read included): the caller then refuses; never a loop past it.
    if (monoNowMs() >= until || spent()) return undefined;
    // The sleep is capped by both remainders.
    const nap = Math.max(0, Math.min(2, until - monoNowMs(), left === undefined ? 2 : left()));
    if (nap > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, nap);
  }
}
/** Runs `work` under the route's lock; undefined (and nothing done) when the lock could not be had in time. */
export function underLock<T>(dir: string, waitMs: number, work: () => T, name = ".lock", left?: () => number): T | undefined {
  const release = routeLock(dir, waitMs, name, left);
  if (release === undefined) return undefined;
  try { return work(); } finally { release(); }
}

/**
 * The writing of a file of one's own name, then a link to the slot's name: the slot appears whole or not at all. Never a slot
 * whose bytes a reader would not take (more than SLOT_MAX_BYTES of UTF-8, Astra 20261212T221510Z B4): refused before any file
 * is made. Every byte is checked written before the link, and the caller's time (`timely`) is asked once more right before
 * it: a caller spent by then links nothing (Astra 20261212T221341Z section 2).
 */
export function linkNew(dir: string, name: string, content: string, generation: string, timely: () => boolean = () => true): boolean {
  const bytes = Buffer.from(content, "utf8");
  if (bytes.length > SLOT_MAX_BYTES) return false;
  const tmp = join(dir, `.${generation}.${name}.tmp`);
  try {
    const fd = openSync(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
    let n = -1;
    try { n = writeSync(fd, bytes); } finally { closeSync(fd); }
    if (n !== bytes.length || !timely()) return false;
    try { linkSync(tmp, join(dir, name)); return true; } catch { return false; }
  } catch { return false; } finally { try { unlinkSync(tmp); } catch { /* gone */ } }
}
/**
 * Takes over a stale slot (caller holds the route's lock): only when its bytes are still exactly the ones judged stale, and
 * only while the caller's time is not spent, asked after this last read and right before the removal (STEP-1-DESIGN-05-r3
 * section 3.4 points 6 and 8).
 */
export function takeOverStale(dir: string, name: string, staleBytes: Buffer, timely: () => boolean = () => true): boolean {
  const read = readSmallBytes(join(dir, name), SLOT_MAX_BYTES);
  if ("code" in read || !read.bytes.equals(staleBytes) || !timely()) return false;
  try { unlinkSync(join(dir, name)); return true; } catch { return false; }
}
const dirOf = (path: string): string => resolve(path, "..");
/**
 * The lock a slot's changes are serialized under: the workers' slots under the route's lock, the helpers' reservations under
 * their own, so that a helper (stopped while it holds it, say) never holds up the admission of a worker (Astra, 20261212T113231Z
 * section 1: helper saturation independent of worker admission).
 */
export const HELPER_LOCK = ".helper-lock";
/** How long a front waits for the route's lock to admit a call, and a worker to publish itself (both within the front's limit). */
export const ADMISSION_LOCK_WAIT_MS = 5_000, PUBLICATION_LOCK_WAIT_MS = 5_000;
const lockOf = (path: string): string => (/^helper-\d+\.json$/.test(path.slice(path.lastIndexOf("/") + 1)) ? HELPER_LOCK : ".lock");
/** Removes a slot only when it still holds this generation, under the route's lock; never another generation's slot. */
export function releaseSlot(path: string, generation: string, waitMs = 500): void {
  underLock(dirOf(path), waitMs, () => {
    const s = readSlot(path);
    if (typeof s === "object" && s.generation === generation) { try { unlinkSync(path); } catch { /* gone */ } }
  }, lockOf(path));
}
/** Replaces a slot by one rename, only when it still holds this generation, under the route's lock (publishing an identity). */
export function republish(path: string, generation: string, change: (s: Slot) => Slot, waitMs = 500, left?: () => number): boolean {
  // The caller's time is asked after the lock is had, after the read and right before the rename (Astra 20261212T221341Z
  // section 2); a replacement whose bytes a reader would not take is refused and the slot stays as it was (20261212T221510Z B4).
  const spent = (): boolean => left !== undefined && left() <= 0;
  return underLock(dirOf(path), waitMs, () => {
    if (spent()) return false;
    const s = readSlot(path);
    if (typeof s !== "object" || s.generation !== generation || spent()) return false;
    const bytes = Buffer.from(JSON.stringify(change(s)), "utf8");
    if (bytes.length > SLOT_MAX_BYTES) return false;
    const tmp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      const fd = openSync(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
      let n = -1;
      try { n = writeSync(fd, bytes); } finally { closeSync(fd); }
      if (n !== bytes.length || spent()) { try { unlinkSync(tmp); } catch { /* gone */ } return false; }
      renameSync(tmp, path);
      return true;
    } catch { try { unlinkSync(tmp); } catch { /* gone */ } return false; }
  }, lockOf(path), left) === true;
}

/** How long a marking may take, its reading and its replacement included (STEP-1-DESIGN-05-r3 section 3.2). */
export const MARK_WITHIN_MS = 100;

// Private diagnostics for a single attempt. The timestamps bracket the operation, not the exact interval
// during which another process could see the mark. A missing receipt proves nothing about publication.
type Expiry = "caller" | "allowance" | "both";
type MarkFailure =
  | "no-session" | "invalid-session" | "no-route" | "lock-unavailable"
  | `${"lock" | "entry" | "scan" | "commit"}-expired-${Expiry}`
  | "unreadable-slot" | "invalid-mark" | "invalid-mark-session" | "own-slot-absent"
  | "wrong-generation" | "wrong-route" | "overflow" | "too-large"
  | "open-error" | "write-error" | "close-error" | "short-write" | "rename-error" | "exception";

export function recordingMarkStart(): number | undefined {
  // In a published install the timing object is empty. Do not take another clock reading there.
  try { return Object.hasOwn(HOOK_TIMING, "record") ? performance.now() : undefined; } catch { return undefined; }
}
export function recordingMarkTiming(started: number | undefined, outcome: MarkFailure | "published" | "cleared" | "clear-unconfirmed"): void {
  if (started === undefined) return;
  try { hookTiming("recording-mark", { outcome, elapsedMs: performance.now() - started }); } catch { /* observational only */ }
}
/**
 * The mark (STEP-1-DESIGN-05-r3 section 3.2; S49, S51): under the route's lock, from a complete and valid view of the route's
 * worker slots (the helpers' reservations are no part of it), one more than the largest standing mark (1 when there is none),
 * written with the hashed host session into this worker's own slot by one replacement. A slot that cannot be read, a mark that
 * is malformed or no safe whole number, a generation that does not agree, an overflow, a short write, a slot that would not
 * fit, or the end of the marking's time (MARK_WITHIN_MS, and the caller's `left`): the attempt publishes nothing and gives
 * undefined. Under the lock no process is asked about and nothing sleeps. A worker without a host session is not marked (a
 * mark without one matches no one).
 */
export function markRecording(dir: string, path: string, generation: string, hostSession: string | undefined, left?: () => number, route?: string): number | undefined {
  // Astra 20261213T043440Z: a marking never throws (a failure of any kind is no mark, and the reply goes out unchanged), its
  // host session is in the one hash's form, and every slot, its own included, carries the route the worker expects.
  const started = recordingMarkStart();
  let result: number | MarkFailure;
  try { result = markRecordingOnce(dir, path, generation, hostSession, left, route); } catch { result = "exception"; }
  // Never report under the route lock. Neither the mark number nor any caller data leaves this module.
  recordingMarkTiming(started, typeof result === "number" ? "published" : result);
  return typeof result === "number" ? result : undefined;
}
function markRecordingOnce(dir: string, path: string, generation: string, hostSession: string | undefined, left: (() => number) | undefined, route: string | undefined): number | MarkFailure {
  if (hostSession === undefined) return "no-session";
  if (!/^[0-9a-f]{16}$/.test(hostSession)) return "invalid-session";
  if (route === undefined) return "no-route";
  const until = monoNowMs() + MARK_WITHIN_MS;
  // Astra 20261213T033704Z: the caller's time is asked FIRST (its read can be slow: frontLeft rereads the slot), and the
  // marking's own clock is read after it, so the tighter bound is current right before each step and before the rename.
  let expiry: Expiry | undefined;
  const within = (): number => {
    const callerLeft = left === undefined ? Number.POSITIVE_INFINITY : left();
    const ownLeft = until - monoNowMs();
    const leftMs = Math.min(callerLeft, ownLeft);
    if (leftMs <= 0) expiry = callerLeft <= 0 ? (ownLeft <= 0 ? "both" : "caller") : "allowance";
    return leftMs;
  };
  const ownName = path.slice(path.lastIndexOf("/") + 1);
  const result = underLock(dir, MARK_WITHIN_MS, (): number | MarkFailure => {
    if (within() <= 0) return `entry-expired-${expiry!}`;
    let largest = 0;
    let own: Slot | undefined;
    const seen: Slot[] = [];
    for (let i = 0; i < WORKERS_PER_ROUTE; i += 1) {
      if (within() <= 0) return `scan-expired-${expiry!}`;
      const r = readSlotBytes(join(dir, slotName(i)));
      if (r === "absent") continue;
      if (r === "unreadable") return "unreadable-slot";
      const mark = (r.slot as { recording?: unknown }).recording;
      if (mark !== undefined) {
        if (typeof mark !== "number" || !Number.isSafeInteger(mark) || mark < 1) return "invalid-mark";
        // A mark counts only with a host session in the one hash's form (Astra 20261213T033704Z: the complete view).
        if (typeof r.slot.hostSession !== "string" || !/^[0-9a-f]{16}$/.test(r.slot.hostSession)) return "invalid-mark-session";
        largest = Math.max(largest, mark);
      }
      seen.push(r.slot);
      if (slotName(i) === ownName) own = r.slot;
    }
    if (own === undefined) return "own-slot-absent";
    if (own.generation !== generation) return "wrong-generation";
    // Every slot of the folder, its own included, must be of the route the worker expects: else the view is incomplete.
    if (seen.some((s) => s.route !== route)) return "wrong-route";
    const next = largest + 1;
    if (!Number.isSafeInteger(next)) return "overflow";
    const bytes = Buffer.from(JSON.stringify({ ...own, hostSession, recording: next }), "utf8");
    if (bytes.length > SLOT_MAX_BYTES) return "too-large";
    const tmp = `${join(dir, ownName)}.${randomBytes(6).toString("hex")}.tmp`;
    let failure: MarkFailure = "open-error";
    try {
      const fd = openSync(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
      let n = -1;
      failure = "write-error";
      try { n = writeSync(fd, bytes); } finally {
        try { closeSync(fd); } catch (error) { failure = "close-error"; throw error; }
      }
      failure = "exception";
      if (n !== bytes.length || within() <= 0) {
        try { unlinkSync(tmp); } catch { /* gone */ }
        return n !== bytes.length ? "short-write" : `commit-expired-${expiry!}`;
      }
      failure = "rename-error";
      renameSync(tmp, join(dir, ownName));
      return next;
    } catch { try { unlinkSync(tmp); } catch { /* gone */ } return failure; }
  }, ".lock", within);
  // Only the existing deadline check can establish expiry. No inference from elapsed time alone.
  return result ?? (expiry === undefined ? "lock-unavailable" : `lock-expired-${expiry}`);
}

/** STEP-1-DESIGN-05-r3 section 3.3, rule L14: the one allowance of a tool call's two waits, counted from its front's origin (trial). */
export const CALL_WAIT_ALLOWANCE_MS = 10_000;
/** How often the noted slots are read again while waiting, and how often a holder's identity is asked at most. */
export const WAIT_STEP_MS = 20, IDENTITY_EVERY_MS = 1_000;
export type Noted = { name: string; generation?: string; mark?: number; workerPid?: number; publishedAt?: number; dev?: bigint; ino?: bigint; asked?: number; state?: "pending" | "unresolved" };
export type Look = Readonly<{ predecessors: Noted[]; unresolved: Noted[]; complete: boolean }>;
/**
 * The look (STEP-1-DESIGN-05-r3 section 3.2): the route's worker slots read once, one after another, the waiter's own slot
 * passed over by name before any read. A predecessor is a readable slot with a mark and the waiter's own hashed host session
 * (and, for a marked waiter, a smaller mark) whose worker is alive as the same process. Unresolved: a slot that cannot be read
 * (noted by its file's identity where it can be told), or a marked slot of the session whose worker cannot be told. A look
 * that ran out of time is not complete, and is no clear look.
 */
export async function lookPredecessors(dir: string, ownName: string, hostSession: string, below: number | undefined, left: () => number, startOf: (pid: number) => Promise<number | undefined> = processStart): Promise<Look> {
  const predecessors: Noted[] = [], unresolved: Noted[] = [];
  for (let i = 0; i < WORKERS_PER_ROUTE; i += 1) {
    const name = slotName(i);
    if (name === ownName) continue;
    if (left() <= 0) return { predecessors, unresolved, complete: false };
    const path = join(dir, name);
    const r = readSlotBytes(path);
    if (r === "absent") continue;
    if (r === "unreadable") { let id: { dev: bigint; ino: bigint } | undefined; try { const st = lstatSync(path, { bigint: true }); id = { dev: st.dev, ino: st.ino }; } catch { id = undefined; } unresolved.push({ name, ...(id ?? {}) }); continue; }
    const s = r.slot, mark = s.recording;
    if (mark === undefined) continue; // still being decided: no predecessor
    if (s.hostSession !== hostSession) continue; // another session (or none)
    if (below !== undefined && !(mark < below)) continue;
    const judged = await workerIdentity(s, startOf, left);
    if (judged === "gone") continue;
    const noted: Noted = { name, generation: s.generation, mark, asked: performance.now() };
    if (judged === "same") predecessors.push(noted); else unresolved.push(noted);
  }
  // A look whose last question consumed the time that was left is not complete (Astra 20261213T074006Z).
  return { predecessors, unresolved, complete: left() > 0 };
}
/** The worker of a marked slot: the same live process ("same"), known not to be ("gone"), or not told ("unsure"). */
async function workerIdentity(s: Slot, startOf: (pid: number) => Promise<number | undefined>, left: () => number): Promise<"same" | "gone" | "unsure"> {
  if (s.worker === undefined) return "unsure";
  if (!exists(s.worker.pid)) return "gone";
  if (s.worker.start !== undefined) { const v = identityVerdict(s.worker.start, defaultIdentityOf(s.worker.pid)); return v === "same" ? "same" : v === "other" ? "gone" : "unsure"; }
  const rest = left();
  if (rest < QUESTION_MIN_MS) return "unsure";
  const span = Math.min(1_000, rest), deadline = performance.now() + span;
  const started = await withinMs(startOf(s.worker.pid), span);
  if (performance.now() > deadline || left() <= 0 || started === undefined) return "unsure";
  return started <= s.worker.publishedAt + 2_000 ? "same" : "gone";
}
/**
 * The wait (L14 (b) and (c)): follows the noted observations and no others, at short fixed steps (Astra 20261213T074006Z):
 * - the live end and the stop are checked on waking, before every read and around identity work, and an empty list counts as
 *   clear only while time is left (an observation after expiry never clears a wait);
 * - a holder with a known generation and mark (a predecessor, or an uncertain one whose worker could not be told) is followed
 *   through renames by that generation and mark: gone when its slot is gone, holds another generation or no longer that mark,
 *   or its worker is known not to be that process; a slot that cannot be read keeps it, uncertain;
 * - an unknown file (unreadable at the look, noted by its identity) is gone when it is gone or another file; once the same file
 *   can be read it is judged as at the look, and that observation is kept; a slot known by its name alone stays until it is gone
 *   or the bound;
 * - identity is asked at most once a second per holder.
 * The outcome carries the observations that survive (\`look\`), for a later wait.
 */
export type WaitOutcome = Readonly<{ end: "clear" | "bound"; pending: number; unresolved: number; complete: boolean; look: Look }>;
export async function waitNoted(dir: string, look: Look, hostSession: string, below: number | undefined, left: () => number, startOf: (pid: number) => Promise<number | undefined> = processStart, stop: () => boolean = () => false): Promise<WaitOutcome> {
  let pending: Noted[] = look.predecessors.map((n) => ({ ...n, state: "pending" as const })), unknown: Noted[] = look.unresolved.map((n) => ({ ...n, state: "unresolved" as const }));
  const done = (end: "clear" | "bound"): WaitOutcome => ({ end, pending: pending.length, unresolved: unknown.length, complete: look.complete, look: { predecessors: pending, unresolved: unknown, complete: look.complete } });
  const out = (): boolean => left() <= 0 || stop();
  for (;;) {
    if (out()) return done("bound");
    if (pending.length === 0 && unknown.length === 0) return done(look.complete ? "clear" : "bound");
    const askedMs = Math.max(1, Math.min(WAIT_STEP_MS, left())), sleptAt = performance.now();
    await new Promise((resolveNap) => setTimeout(resolveNap, askedMs));
    hookTiming("wake", { where: "predecessor-wait", sleptAt, wokeAt: performance.now(), askedMs });
    if (out()) return done("bound"); // on waking: nothing seen after the end counts
    const nextPending: Noted[] = [], nextUnknown: Noted[] = [];
    for (const n of [...pending, ...unknown]) {
      if (out()) return done("bound");
      const judged = await rejudge(dir, n, hostSession, below, left, startOf);
      if (out()) return done("bound");
      if (judged === "pending") nextPending.push({ ...n, state: "pending" });
      else if (judged === "unresolved") nextUnknown.push({ ...n, state: "unresolved" });
    }
    pending = nextPending; unknown = nextUnknown;
  }
}
/** One noted observation looked at again (waitNoted): "gone", still a "pending" predecessor, or "unresolved". */
async function rejudge(dir: string, n: Noted, hostSession: string, below: number | undefined, left: () => number, startOf: (pid: number) => Promise<number | undefined>): Promise<"gone" | "pending" | "unresolved"> {
  const path = join(dir, n.name);
  let st;
  try { st = lstatSync(path, { bigint: true }); } catch (error) { return (error as NodeJS.ErrnoException).code === "ENOENT" ? "gone" : "unresolved"; }
  // An unknown file (no generation known) is followed by its identity: another file is not followed.
  if (n.generation === undefined && n.dev !== undefined && n.ino !== undefined && (st.dev !== n.dev || st.ino !== n.ino)) return "gone";
  // A slot known by its name alone stays unresolved until it is gone (or the bound).
  if (n.generation === undefined && n.dev === undefined) return "unresolved";
  const r = readSlotBytes(path);
  if (r === "absent") return "gone";
  if (r === "unreadable") return "unresolved"; // uncertainty is kept while it cannot be read
  const s = r.slot;
  if (n.generation !== undefined) {
    if (s.generation !== n.generation || s.recording !== n.mark) return "gone"; // followed through renames by generation and mark
  } else {
    // The same unknown file, readable now: judged as at the look, and that observation is kept.
    if (s.recording === undefined || s.hostSession !== hostSession || (below !== undefined && !(s.recording < below))) return "gone";
    n.generation = s.generation; n.mark = s.recording;
  }
  if (n.asked !== undefined && performance.now() - n.asked < IDENTITY_EVERY_MS) return n.state ?? "unresolved";
  n.asked = performance.now();
  const id = await workerIdentity(s, startOf, left);
  return id === "gone" ? "gone" : id === "same" ? "pending" : "unresolved";
}
/** A span of \`totalMs\` counted on both clocks (the larger reading) from its own start, its expiry latched (Astra 20261213T074006Z). */
export function bothClocksLeft(totalMs: number): () => number {
  const p0 = performance.now(), w0 = Date.now();
  return latchExpiry(() => totalMs - Math.max(performance.now() - p0, Date.now() - w0));
}

/**
 * One observation that waits for nothing (STEP-1-DESIGN-05-r3 sections 3.1 and 3.3): the route's worker slots read once, no
 * process asked, no sleep. Marked slots of this host session count as pending; a slot that cannot be read as unresolved.
 */
export function observeOnce(dir: string, hostSession: string): Readonly<{ pending: number; unresolved: number }> {
  let pending = 0, unresolved = 0;
  for (let i = 0; i < WORKERS_PER_ROUTE; i += 1) {
    const r = readSlotBytes(join(dir, slotName(i)));
    if (r === "absent") continue;
    if (r === "unreadable") { unresolved += 1; continue; }
    if (r.slot.recording !== undefined && r.slot.hostSession === hostSession) pending += 1;
  }
  return { pending, unresolved };
}

type Admission = Readonly<{ kind: "taken"; path: string; generation: string }> | Readonly<{ kind: "refused" }> | Readonly<{ kind: "expired" }>;
/**
 * L8 admission: refused when any held slot is late (or cannot be read), or when every slot is held; otherwise a slot of its
 * own, taken atomically. Lateness is checked again right before the slot is taken. Bounded: at most WORKERS_PER_ROUTE files.
 */
export async function admit(dir: string, route: string, front: Slot["front"], left: () => number = () => Number.POSITIVE_INFINITY, startOf: (pid: number) => Promise<number | undefined> = processStart): Promise<Admission> {
  // Astra 20261212T210450Z section 2: the caller's live remaining time is checked before the scan, after each holder check
  // (asynchronous), at the lock on every try, right after the lock is had and before any change; a spent caller stops and
  // nothing is changed ("expired"), before a busy route is classified.
  const expired = { kind: "expired" } as const;
  if (left() <= 0) return expired;
  if (!privateFolder(dir)) return { kind: "refused" };
  const generation = randomBytes(16).toString("hex");
  // STEP-1-DESIGN-05-r3 section 3.4 point 6 (Astra 20261213T003250Z): ONE read of each slot. Its bytes are kept, the slot is
  // parsed from those bytes and judged, and under the lock a stale slot is taken over only while it still holds exactly those
  // bytes. Any change in between (another generation, or a publication or a mark of the same one) discards the judgment.
  const seen: Array<{ index: number; state: "free" | "stale" | "held"; bytes?: Buffer }> = [];
  for (let index = 0; index < WORKERS_PER_ROUTE; index += 1) {
    if (left() <= 0) return expired; // before each read (Astra 20261213T013129Z)
    const r = readSlotBytes(join(dir, slotName(index)));
    if (r === "absent") { seen.push({ index, state: "free" }); continue; }
    if (r === "unreadable") return { kind: "refused" };
    const held = await slotHeld(r.slot, startOf, left);
    if (left() <= 0) return expired;
    if (held && slotLate(r.slot)) return { kind: "refused" };
    seen.push({ index, state: held ? "held" : "stale", bytes: r.bytes });
  }
  if (left() <= 0) return expired;
  const content = JSON.stringify({ v: SLOT_VERSION, route, generation, writtenAt: Date.now(), front });
  // A slot whose bytes no reader would take is never published (Astra 20261212T221510Z B4): such a route (its project and
  // configuration texts near 2 KB each) is refused before any file is made; the supported-path residue is that.
  if (Buffer.byteLength(content, "utf8") > SLOT_MAX_BYTES) return { kind: "refused" };
  // The lock is held for a few file operations; waiting up to five seconds for it (of a 24 s or longer limit) keeps a busy
  // lock from refusing a call while a slot is free (seen in S8 (10), the daemon's agreement and route's notice under load with
  // 200 ms and then 1 s). A planted lock that is not a lock (RA14-CAUSE-02) is held: the wait then ends in HOOK_STILL_WORKING.
  const EXPIRED = Symbol("expired"), REFUSED = Symbol("refused");
  const taken = underLock(dir, ADMISSION_LOCK_WAIT_MS, (): string | symbol | undefined => {
    if (left() <= 0) return EXPIRED;
    // Section 3.4 point 7 (Astra 20261213T003250Z): before the first change, EVERY slot of the route is read again, formerly
    // free and stale ones included, even when an earlier index would fit. One that cannot be read refuses. A stale slot counts
    // as stale only while its bytes are exactly the ones judged. Any other slot there now (held at the reading, changed since,
    // or new in an index that was free) counts as held, and refuses when it is late. No holder is asked of the system under
    // the lock; a slot gone since is free.
    const now: Array<{ index: number; state: "free" | "stale" | "held"; bytes?: Buffer; slot?: Slot }> = [];
    for (const x of seen) {
      if (left() <= 0) return EXPIRED; // between reads (Astra 20261212T221341Z section 2)
      const r = readSlotBytes(join(dir, slotName(x.index)));
      // The caller's expiry first, at the final classification too (Astra 20261213T023659Z).
      if (r === "unreadable") return left() <= 0 ? EXPIRED : REFUSED;
      if (r === "absent") { now.push({ index: x.index, state: "free" }); continue; }
      if (x.state === "stale" && x.bytes !== undefined && r.bytes.equals(x.bytes)) { now.push({ index: x.index, state: "stale", bytes: x.bytes }); continue; }
      if (slotLate(r.slot)) return left() <= 0 ? EXPIRED : REFUSED;
      now.push({ index: x.index, state: "held", slot: r.slot });
    }
    // Astra 20261213T013129Z: a held slot can turn late DURING this scan or while the new slot is written. The held slots'
    // clocks from this scan are judged again on a fresh pair of readings right before the first change and at the change
    // itself (inside linkNew after its temporary file is written, and inside takeOverStale after its last read), with no
    // further question about a process. A caller whose time is spent stops first (HOOK_TIME_LIMIT before a busy route);
    // a holder seen late refuses the admission. Either ends this admission.
    let stop: symbol | undefined;
    const mayChange = (): boolean => {
      if (stop !== undefined) return false;
      if (left() <= 0) { stop = EXPIRED; return false; }
      const wallNow = Date.now(), monoNow = monoNowMs(); // one pair of readings for every held slot
      if (now.some((x) => x.state === "held" && x.slot !== undefined && slotLate(x.slot, wallNow, monoNow))) { stop = REFUSED; return false; }
      return true;
    };
    // Before every change (a stale slot's removal, after its last read; a link, after its temporary file): a caller spent by
    // then, or a holder late by then, changes nothing; no transient claim is made and none has to be cleaned up (section 3.4
    // point 8).
    for (const x of now) {
      const name = slotName(x.index);
      if (!mayChange()) return stop;
      if (x.state === "free" && linkNew(dir, name, content, generation, mayChange)) return name;
      if (stop !== undefined) return stop;
      if (x.state === "stale" && x.bytes !== undefined && takeOverStale(dir, name, x.bytes, mayChange) && linkNew(dir, name, content, generation, mayChange)) return name;
      if (stop !== undefined) return stop;
    }
    return undefined;
  }, ".lock", left);
  if (taken === EXPIRED || (taken === undefined && left() <= 0)) return expired;
  if (typeof taken !== "string") return { kind: "refused" };
  // Spent right after the claim: the claim, still this caller's, is given back (releaseSlot removes only this generation).
  if (left() <= 0) { releaseSlot(join(dir, taken), generation, 50); return expired; }
  return { kind: "taken", path: join(dir, taken), generation };
}

// ---------------------------------------------------------------- the front
const HOSTS: readonly ProtocolId[] = ["claude-code", "codex", "cursor"];
type Phase = "starting" | "waiting" | "delivering" | "committed" | "refusing" | "done";

/**
 * Linux: how much earlier the kernel started this process than Node's origin, in ms (Astra 20261212T210450Z section 1). The
 * kernel's start is field 22 of /proc/self/stat (after the last ")"), its age taken from the /proc/uptime sample, and Node's
 * age (performance.now()) is read right after that sample: the two are a pair, so a slow read is not charged twice. A lead is
 * never negative (the origin never moves later); a read that fails, a line of another form, a start outside [0, uptime] since
 * boot, or a lead over 2 s (the tolerance of the tick-rate check: a real lead that large falls back too) gives 0, with the
 * reason recorded apart.
 */
export function linuxLead(read: (path: string) => string | undefined = readProc, perf: () => number = () => performance.now()): { leadMs: number; fallback?: string } {
  const own = read("/proc/self/stat");
  const uptime = read("/proc/uptime");
  const perfAt = perf();
  if (own === undefined || uptime === undefined) return { leadMs: 0, fallback: "unreadable" };
  const close = own.lastIndexOf(")");
  const tickText = close < 0 ? "" : own.slice(close + 2).split(" ")[19] ?? "", upText = (uptime.split(" ")[0] ?? "").trim();
  if (!/^\d+$/.test(tickText) || !/^\d+(\.\d+)?$/.test(upText)) return { leadMs: 0, fallback: "malformed" };
  const sinceBoot = Number(tickText) / PROC_TICKS_PER_SECOND, up = Number(upText);
  if (!Number.isFinite(sinceBoot) || !Number.isFinite(up) || up <= 0 || sinceBoot > up) return { leadMs: 0, fallback: "out of range" };
  const lead = (up - sinceBoot) * 1000 - perfAt;
  if (lead < 0) return { leadMs: 0, fallback: "kernel start after Node's origin" };
  if (lead > 2_000) return { leadMs: 0, fallback: "lead over 2 s" };
  return { leadMs: lead };
}
/**
 * How long this process has run, in ms: Node's age (the greater of performance.now() and the wall clock since
 * performance.timeOrigin), and on Linux the kernel's lead over Node's origin (linuxLead). `perfNow` is not used for the lead:
 * the lead pairs its own reading with its /proc/uptime sample.
 */
export function processAgeMs(perfNow = performance.now(), wallNow = Date.now(), read: (path: string) => string | undefined = readProc, platform: string = process.platform): { nodeMs: number; kernelExtraMs: number } {
  const nodeMs = Math.max(perfNow, wallNow - performance.timeOrigin);
  return { nodeMs, kernelExtraMs: platform === "linux" ? linuxLead(read).leadMs : 0 };
}
/**
 * The front's origin (A6; Astra 20261212T210450Z section 1). Each start the front PUBLISHES is on its own clock: the wall start
 * is performance.timeOrigin less the lead; the monotonic start is a reading of the shared monotonic clock less the performance
 * age read together with it, less the lead. The greater of the two legs belongs to the front's own elapsed time only (never to
 * a published start). macOS: Node's origin (no ps): the time from the host's spawn through exec and the loader to Node's
 * origin is outside this measurement.
 */
export function frontOrigin(read: (path: string) => string | undefined = readProc, platform: string = process.platform): Readonly<{ leadMs: number; fallback?: string; perfAtPair: number; wallAtPair: number; wallStart: number; monoStart: number }> {
  const perfAtPair = performance.now(), monoAtPair = monoNowMs(), wallAtPair = Date.now();
  const lead = platform === "linux" ? linuxLead(read) : { leadMs: 0, fallback: "not Linux" };
  return { leadMs: lead.leadMs, ...(lead.fallback === undefined ? {} : { fallback: lead.fallback }), perfAtPair, wallAtPair, wallStart: performance.timeOrigin - lead.leadMs, monoStart: monoAtPair - perfAtPair - lead.leadMs };
}
/** How long a front leaves for its helper and its exit before the host's installed timeout (the helper is best effort, L10). */
export const HELPER_RESERVE_MS = 2_000, EXIT_RESERVE_MS = 250;

/** L10. Serialize before reserving a helper. A guard refusal is the
 * only possible-effect context. There is no fallback to a v1 line. */
export function guardNoticeBody(route: string, slot: string | null): Buffer {
  return Buffer.from(JSON.stringify({ v: 2, code: "HOOK_NO_ANSWER", cause: "guard", effect: "possible", route, slot }));
}

/** A launcher handling a fatal error must stop the front first. Only a
 * return from stop permits the launcher to give a startup refusal. */
type RegisterStop = (stop: () => void, answerExit: () => number | undefined) => void;
// Both shipping entries arm this writer before loading any package code.
// Keep the original interface for the development-only native caller.
type HostWriter = Readonly<{
  io(fd: number, mayContinue: () => boolean, refusal?: boolean): DeliveryIo;
  started(): void;
  bound?(reply: ReplyFrame): void;
  commit(code: number): void;
}>;
/** Runs the front for `args` (the arguments after the launcher, a guard or session event) and exits. */
export function runFront(args: readonly string[], launcher: string, registerStop?: RegisterStop, writer?: HostWriter): Promise<never> {
  return supervise(args, launcher, undefined, registerStop, writer);
}

type ClientTime = ReturnType<typeof cGuardBudget>;
/** Private paired entry. The word has already been consumed and is never
 * copied into a worker, helper or slot. No client selection in runFront. */
export function runTimedFront(args: readonly string[], launcher: string, time: ClientTime, input: WorkerInput, registerStop?: RegisterStop): Promise<never> {
  return supervise(args, launcher, { time, input }, registerStop);
}

type Terminal = Exclude<NodeAction, { kind: "run-full-hook" | "deliver-denial" }> |
  (Extract<NodeAction, { kind: "deliver-denial" }> & Readonly<{ socket: Socket }>);
type ClientCall = Readonly<{ time: ClientTime; input: WorkerInput; outcome?: never }> |
  Readonly<{ time: ClientTime; input?: never; outcome: Terminal }> |
  Readonly<{ time: Extract<ClientTime, { refusal: FrontRefusal }>; input?: never; outcome?: never }>;

/** Private Node handoff. The launcher transfers the established socket
 * only for a checked denial. Every other exchange is already closed.
 * The worker and helper always launch through the ordinary entry. */
export function runNodeFront(args: readonly string[], launcher: string,
  action: Terminal | Extract<NodeAction, { kind: "run-full-hook" }> | Extract<ClientTime, { refusal: FrontRefusal }>,
  registerStop?: RegisterStop, writer?: HostWriter): Promise<never> {
  if ("refusal" in action) return supervise(args, launcher, { time: action }, registerStop, writer);
  const time = { budget: action.budget };
  return supervise(args, launcher, action.kind === "run-full-hook" ?
    { time, input: action.input } : { time, outcome: action }, registerStop, writer);
}

async function supervise(args: readonly string[], launcher: string, paired?: ClientCall, registerStop?: RegisterStop, writer?: HostWriter): Promise<never> {
  // A6 (Astra 20261212T210450Z section 1): the origin is the process's start. The front's OWN elapsed time is the greater of
  // performance.now() and the wall clock since performance.timeOrigin, plus the Linux lead; each start it publishes in its
  // slot (wall0, mono0) is on its own clock (frontOrigin); performance.now() of two processes is never compared. Past the
  // limit is latched, from the first pair on: a later wall step never reopens it.
  const time = paired?.time, input = paired?.input;
  const outcome = paired?.outcome;
  const possibleSend = outcome?.kind === "refuse" || outcome?.kind === "deliver-denial";
  const budget = time && "budget" in time ? time.budget : undefined;
  let unavailable = paired !== undefined && !budget;
  const origin = budget?.origin ?? frontOrigin();
  hookTiming("origin", { stage: "front", ...origin });
  const elapsedRaw = (): number => budget ? budget.elapsed() : Math.max(performance.now(), Date.now() - performance.timeOrigin) + origin.leadMs;
  const wall0 = origin.wallStart, mono0 = origin.monoStart;
  const plugin = args[0] === "plugin";
  const agent = (plugin ? args[1] : args[0]) as ProtocolId, event = (plugin ? args[2] : args[1]) as string;
  const session = sessionWaitOf(args) !== undefined;
  if (!HOSTS.includes(agent) || (!session && !GUARD_EVENTS[agent].includes(event))) process.exit(2);
  const failureExit = session ? 1 : 2;
  const protocol: Protocol = PROTOCOLS[agent];
  const limit = frontLimitMs(agent, event) ?? 24_000;
  if (budget && (budget.host !== agent || budget.event !== event || budget.limitMs !== limit || session || args.length !== 2)) unavailable = true;
  const atPair = unavailable ? limit : budget?.elapsedAtPairMs ?? (Math.max(origin.perfAtPair, origin.wallAtPair - performance.timeOrigin) + origin.leadMs);
  let spent = atPair >= limit; // the first pair
  hookTiming("front-entry", { agent, event, limitMs: limit, elapsedAtPairMs: atPair, spentAtEntry: spent });
  /** The latch turns once (it is never reopened); the measurement sees where. */
  const latchSpent = (e: number): void => { if (!spent) hookTiming("front-spent", { elapsedMs: e, limitMs: limit }); spent = true; };
  const elapsed = (): number => {
    const e = elapsedRaw();
    if (budget && !Number.isFinite(e)) unavailable = true;
    if (e >= limit || unavailable) latchSpent(e);
    return spent ? Math.max(e, limit) : e;
  };
  /** What is left of the limit, live (admission, its lock); what is left before the host's installed timeout (5/4 of the limit). */
  const left = (): number => limit - elapsed();
  const hostLimit = (limit * 5) / 4;
  const hostLeft = (): number => hostLimit - elapsed();
  let phase: Phase = "starting";
  let refusalStarted = false;
  let worker: ChildProcess | undefined, fd4: number | undefined, nonce = "", slot: Admission | undefined;
  let exitTimer: NodeJS.Timeout | undefined;

  const leave = (code: number): never => {
    if (slot?.kind === "taken" && worker === undefined) releaseSlot(slot.path, slot.generation, 50); // no worker owns it; never a long wait on the exit path
    process.exit(code);
  };
  /** Writes all of `bytes` to a host stream without blocking the front; resolves true when the system has taken every byte. */
  // Astra 20261212T221341Z section 1: a write to a FIFO or a socket that the host does not read must not hold the front's exit.
  // A blocking write in Node's thread pool did: the exit waited for the pool. Such a host stream is written through a
  // non-blocking stream of the event loop instead (its callback comes when every byte has gone); process.exit does not wait
  // for it. A regular file or a terminal keeps the plain write.
  const hostStreams = new Map<number, Socket | null>();
  const streamOf = (fd: number): Socket | null => {
    if (!hostStreams.has(fd)) {
      let s: Socket | null = null;
      try {
        const st = fstatSync(fd);
        if (st.isFIFO() || st.isSocket()) { s = new Socket({ fd, readable: false, writable: true }); s.on("error", () => undefined); }
      } catch { s = null; }
      hostStreams.set(fd, s);
    }
    return hostStreams.get(fd) ?? null;
  };
  /**
   * Writes all of `bytes` and calls `then` with the outcome synchronously at its source (Astra 20261212T230402Z): true only on
   * a positive proof of complete delivery, the whole write's own callback without error (a non-blocking stream), or an exact
   * count of every byte (a file); every error and short count is false. An empty stream calls back at once, in the same turn.
   */
  const ioOf = (fd: number): DeliveryIo => ({ stream: streamOf(fd), write: (bytes, offset, length, done) => fsWrite(fd, bytes, offset, length, null, done) });
  const emitted = (reply: Reply): { stdout: Buffer; stderr: Buffer } => ({
    stdout: Buffer.from(reply.stdout, "utf8"),
    stderr: Buffer.from(reply.stderr === "" || reply.stderr.endsWith("\n") ? reply.stderr : `${reply.stderr}\n`, "utf8"),
  });

  /** L2 and L7: blocking for tools, nonblocking for sessions. At most one second for this output. */
  const refuse = async (error: FrontRefusal, budgetUnavailable = false): Promise<never> => {
    if (phase === "refusing" || phase === "done") return new Promise<never>(() => undefined);
    if (phase === "delivering" || phase === "committed") return new Promise<never>(() => undefined); // never a second decision
    phase = "refusing";
    if (input) {
      try { input.discard(); } catch { /* refusal still owns the host */ }
      worker?.stdin?.destroy();
    }
    try { process.stdin.unpipe(); process.stdin.pause(); } catch { /* no further input */ }
    const reply = session ? sessionFrontError(agent, error.code, event === "SessionEnd" || event === "sessionEnd") : protocol.replyError(frontReasonText(error), true);
    const out = emitted(reply);
    // With a known budget, callers reserve HOOK_TIME_LIMIT for a decision
    // at the limit. Any delay before output consumes part of the same
    // second. Keep the original immediate attempt when no time remains.
    const finishBy = Math.min(limit + 1_000, hostLimit - EXIT_RESERVE_MS);
    const p0 = performance.now(), w0 = Date.now();
    const remaining = left(), at = elapsed();
    const finishTimeout = !session && error.code === "HOOK_TIME_LIMIT" &&
      !budgetUnavailable && !unavailable && !possibleSend && at < finishBy;
    const cap = Math.min(1_000, hostLimit - at - EXIT_RESERVE_MS, finishTimeout ? finishBy - at : remaining);
    // A queued timer alone cannot stop a continuation in the same turn.
    // Use one budget for both descriptors, including short writes.
    const mayWrite = (): boolean => phase === "refusing" && (!finishTimeout ||
      (Math.max(performance.now() - p0, Date.now() - w0) < cap && elapsed() < finishBy && !unavailable));
    const deliver = (fd: number, bytes: Buffer): Promise<boolean> => new Promise((done) =>
      deliverBytes(bytes, writer?.io(fd, mayWrite, !session) ?? ioOf(fd), mayWrite, done));
    setTimeout(() => { startHelper(error, budgetUnavailable); leave(failureExit); }, Math.max(0, cap));
    refusalStarted = true;
    const ok = (await deliver(1, out.stdout)) && (await deliver(2, out.stderr));
    if (ok) writer?.commit(failureExit);
    hookTiming("front-refusal-delivery", { ok, code: error.code, elapsedMs: elapsed() });
    startHelper(error, budgetUnavailable);
    return leave(failureExit);
  };

  /** L10: one detached helper for a refusal of the front, when a helper slot of the route is free. One attempt, best effort. */
  let helperStarted = false;
  const startHelper = ({ code, effect }: FrontRefusal, budgetUnavailable: boolean): void => {
    if (session || helperStarted) return; // L10 records tool refusals only
    helperStarted = true;
    // The helper's work, bounded by the same clock: not begun this close to the host's installed timeout (best effort, L10).
    if (hostLeft() < HELPER_RESERVE_MS) return;
    try {
      const route = routeOf(agent, process.env, process.cwd());
      const dir = workersDir(process.env, route.name);
      if (!privateFolder(dir)) return;
      const helperNonce = randomBytes(16).toString("hex");
      // Astra (20261212T113231Z section 1): one of two helper slots is reserved BEFORE the helper starts, bound to the helper's
      // nonce and to the call's own slot generation. A reservation is held for two seconds from its making on the monotonic
      // clock, and after that while its front or its helper lives; a reservation whose helper was never identified stays held
      // (an ambiguous hand-off costs a line, never a third helper). Reclaim is serialized with publish and release (the lock).
      const call = slot?.kind === "taken" ? { slot: slot.path.split("/").pop()!, generation: slot.generation } : null;
      const guard = effect === "possible";
      if (guard && code !== "HOOK_NO_ANSWER") return;
      const body = guard ? guardNoticeBody(route.text, call?.slot ?? null) :
        Buffer.from(JSON.stringify({ v: 1, code, route: route.text, slot: call?.slot ?? null,
          ...(budgetUnavailable && code === "HOOK_TIME_LIMIT" ? { budgetUnavailable: true } : {}) }));
      const input = Buffer.concat([Buffer.from(helperNonce + "\n"), body]);
      if (guard && input.length > 4096) return;
      const reservation = JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: helperNonce, writtenAt: Date.now(), reservedMono: monoNowMs(), call, front: { pid: process.pid, wall: wall0, mono: mono0, budgetMs: limit } });
      const index = underLock(dir, 50, () => {
        for (let i = 0; i < HELPERS_PER_ROUTE; i += 1) {
          // One read: the reservation judged is the one taken over (STEP-1-DESIGN-05-r3 section 3.4 point 6).
          const name = helperSlotName(i), read = readSlotBytes(join(dir, name));
          if (read === "unreadable") continue;
          if (typeof read === "object") {
            const s = read.slot, r = s as Slot & { reservedMono?: unknown; helper?: { pid?: unknown } };
            const helperPid = typeof r.helper?.pid === "number" ? r.helper.pid : s.worker?.pid;
            const finished = typeof r.reservedMono === "number" && monoNowMs() - r.reservedMono > 2_000 && helperPid !== undefined && !exists(helperPid) && !exists(s.front.pid);
            if (!finished) continue;
            if (!takeOverStale(dir, name, read.bytes)) continue;
          }
          if (linkNew(dir, name, reservation, helperNonce)) return i;
        }
        return -1;
      }, HELPER_LOCK) ?? -1;
      if (index < 0) return; // no free helper slot (or the lock was busy): no line for this refusal (design L10)
      // Checked again after the reservation's work, right before the spawn (Astra 20261212T221341Z section 1).
      if (hostLeft() < HELPER_RESERVE_MS) { releaseSlot(join(dir, helperSlotName(index)), helperNonce, 50); return; }
      const helper = spawn(process.execPath, [...process.execArgv, launcher, ...args, `--helper=${helperNonce}`], { detached: true, stdio: ["pipe", "ignore", "ignore"], env: process.env, cwd: process.cwd() });
      helper.on("error", () => { releaseSlot(join(dir, helperSlotName(index)), helperNonce, 50); });
      // The front publishes the child's identity without waiting for a reply (a lost front leaves the reservation held).
      if (helper.pid !== undefined) republish(join(dir, helperSlotName(index)), helperNonce, (x) => ({ ...x, helper: { pid: helper.pid } } as Slot), 50);
      // The helper's input (STEP-1-DESIGN-04-NOTES.md section 2): the nonce and a line feed, then one JSON object, then the end.
      // Written with one synchronous write (under 4 KiB, so the pipe takes it whole), then closed: the front leaves at once after.
      const helperIn = helper.stdin as unknown as { _handle?: { fd?: number }; on: (e: string, f: () => void) => void; destroy: () => void } | null;
      helperIn?.on("error", () => undefined);
      try { if (helperIn?._handle?.fd !== undefined) writeSync(helperIn._handle.fd, input); } catch { /* one attempt */ }
      helperIn?.destroy();
      helper.unref();
    } catch { /* one attempt; it never changes the answer */ }
  };

  // Snapshot once. Clock reads during delivery must not reclassify the
  // refusal between the host message and either helper callback.
  const refuseLimit = (): Promise<never> => {
    const missing = unavailable;
    return refuse(frontRefusal("HOOK_TIME_LIMIT", missing ? {} : { limitSeconds: limit / 1000 }), missing);
  };

  let failDelivery: ((cause: string) => void) | undefined;
  // One host delivery path. The owner of the completed reply may
  // acknowledge it only here, with the same completion reading.
  const startDelivery = (sent: Reply, isDenial: () => boolean,
    acknowledge: (result: DeliveryVerdict, at: number) => void): void => {
    const out = emitted(sent), p0 = performance.now(), w0 = Date.now();
    // Astra 20261212T230402Z and 20261213T001306Z (S29; L4.2, L4.4, L5; STEP-1-DESIGN-05-r3 section 3.5). One outcome, latched
    // once (`settled`), by whichever comes first:
    // - the hard cutoff: one second from the delivery's start, never past the limit; at it, a delivery not confirmed complete
    //   (queued, partial, closed) is a delivery failure: no new output or word, exit 2 for tools or 1 for sessions;
    // - a positive proof of complete delivery at its source (deliverBytes' callback), decided in that same turn on ONE reading
    //   of both clocks (`reading`), which is latched: no later reading can revoke it, and none can extend it either.
    // Each output and each continuation is begun only while that reading leaves time (a timer that is only queued does not
    // stop a hand-in in the same turn). The verdict (deliveryVerdict): in time, "written" once, then today's stay; just past
    // the limit, ONLY a proven denial, acknowledged at once ("written" once, then leave with the reply's own exit: zero extra
    // wait, no helper), an explicit L4 audit exception and a late delivery for L1/M2/G5. Both need the delivery's age strictly
    // under one second on both clocks, whether or not a timer has run. Never a late grant.
    const reading = (): { at: number; age: number } => {
      const sample = budget?.read();
      const p = sample?.perfMs ?? performance.now(), w = sample?.wallMs ?? Date.now();
      const e = sample?.elapsedMs ?? (Math.max(p, w - performance.timeOrigin) + origin.leadMs);
      if (sample && !Number.isFinite(e)) unavailable = true;
      if (e >= limit) latchSpent(e);
      return { at: spent ? Math.max(e, limit) : e, age: Math.max(p - p0, w - w0) };
    };
    let settled = false;
    const cutoff = setTimeout(() => { if (settled || stopped()) return; settled = true; hookTiming("front-delivery", { ok: false, cause: "cutoff" }); leave(failureExit); }, Math.max(0, Math.min(1_000, limit - elapsed())));
    failDelivery = (cause) => { if (settled) return; settled = true; clearTimeout(cutoff); hookTiming("front-delivery", { ok: false, cause }); leave(failureExit); };
    // Keep the waiting phase through encoding and descriptor setup. A timeout
    // before the first hand-in settles this delivery before atLimit starts its
    // own refusal. The synchronous completed(false) below then does nothing.
    const mayBegin = firstWriteGate(limit, () => settled ? undefined : reading(),
      () => { phase = "delivering"; },
      () => {
        settled = true;
        clearTimeout(cutoff);
        hookTiming("front-delivery", { ok: false, cause: "limit-before-first-write" });
        atLimit();
      });
    const completed = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      clearTimeout(cutoff);
      // A missing clock or spent delivery allowance can also reject
      // the very first hand-in. No host byte could have started yet.
      if (!ok && possibleSend && phase === "waiting") { atLimit(); return; }
      if (!ok) { hookTiming("front-delivery", { ok: false, cause: "write" }); leave(failureExit); } // a delivery failure: no "written", no second decision (L4.2, L4.3)
      const now = reading();
      const verdict = deliveryVerdict({ ...now, limit, denial: isDenial() });
      hookTiming("front-delivery", { ok: true, readingAtMs: now.at, ageMs: now.age, verdict, limitMs: limit, spent });
      if (verdict === "blocking") leave(failureExit); // outside the bound: failure, no word
      phase = "committed";
      committedExit = sent.exitCode;
      writer?.commit(committedExit);
      if (session) leave(committedExit); // L7: the worker has already finished the event's writes
      acknowledge(verdict, now.at);
    };
    deliverReply(out, fd => writer?.io(fd, mayBegin, !session && sent.exitCode === 2) ?? ioOf(fd), mayBegin, completed);
  };

  const refuseGuard = (): Promise<never> => refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "guard" } }));
  // L1: one timer for the limit, armed first; the clocks looked at four times a second and at every step.
  const atLimit = (): void => {
    if (phase === "starting" || phase === "waiting") void (possibleSend ? refuseGuard() : refuseLimit());
    else if (phase === "delivering") leave(failureExit); // the writer alone owns the final stderr reason
    else if (phase === "committed") leave(committedExit);
  };
  let committedExit = 0;
  // Guard launcher only. No exception text on either host stream. Keep a
  // committed verdict, and never start another output after any hand-in.
  // "done" also disables the deadline and any queued worker callbacks.
  // An exit listener must be able to inspect ownership without calling
  // process.exit recursively. Undefined alone permits initial output.
  const answerExit = (): number | undefined => phase === "committed" ? committedExit :
    refusalStarted || phase === "delivering" || phase === "done" ? 2 : undefined;
  if (!session) registerStop?.(() => {
    const code = answerExit();
    if (code !== undefined) process.exit(code);
    phase = "done";
  }, answerExit);
  const stopped = (): boolean => phase === "done";
  setTimeout(atLimit, Math.max(0, limit - elapsed()));
  setInterval(() => { if (!stopped() && elapsed() >= limit) atLimit(); }, 250);
  if (time && "refusal" in time) return refuse(time.refusal, true);
  if (outcome?.kind === "refuse") return refuseGuard();
  if (outcome?.kind === "input-refused") {
    if (outcome.reason === "BUDGET_UNAVAILABLE") unavailable = true;
    if (outcome.reason !== "UNREADABLE" || elapsed() >= limit || unavailable) return refuseLimit();
    return refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "exit", code: 2 } }));
  }
  if (outcome?.kind === "deliver-denial") {
    // H2 was established by GuardClient. No new decision, worker slot
    // or timer for a guard response. Only L4 delivery and recording remain.
    const { reply, receipt, socket } = outcome;
    if (elapsed() >= limit || unavailable) {
      receipt.close();
      socket.destroy();
      return refuseGuard();
    }
    const finish = (): void => {
      receipt.close();
      if (phase === "committed") leave(committedExit);
    };
    socket.on("error", finish);
    socket.once("end", finish);
    socket.once("close", finish);
    socket.on("data", (bytes: Buffer) => {
      if (phase === "delivering") { failDelivery?.("invalidated"); return; }
      if (phase === "committed" && receipt.receive(bytes, elapsed()) !== "more") finish();
    });
    phase = "waiting";
    startDelivery(reply, () => true, (verdict, at) => {
      const written = receipt.delivered(verdict, at);
      if (!written || socket.destroyed || !socket.writable) return finish();
      try { socket.write(written); } catch { return finish(); }
      const left = receipt.remainingMs(elapsed());
      if (!(left > 0)) return finish();
      exitTimer = setTimeout(finish, left);
    });
    return new Promise<never>(() => undefined);
  }
  // The JavaScript entry must never fall through to the unframed route.
  if (paired && (!input || typeof input.send !== "function" || typeof input.discard !== "function")) {
    return refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "preparation" } }));
  }
  // A6, S55: a budget already spent at entry is refused here, synchronously, before any admission (a zero-delay timer alone can
  // lose to the inline work below).
  if (elapsed() >= limit) return refuseLimit();

  // L8: a slot of the route, or a refusal at once. Admission runs on the live remaining time (Astra 20261212T210450Z section 2):
  // a front that is spent during it stops and answers HOOK_TIME_LIMIT, before a busy route is classified.
  try {
    const route = routeOf(agent, process.env, process.cwd());
    const ownId = ownStartIdentity(); // section 3.4 point 3: the front's own stored start identity (Linux)
    slot = await admit(workersDir(process.env, route.name), route.text, { pid: process.pid, wall: wall0, mono: mono0, budgetMs: limit, ...(ownId === undefined ? {} : { start: ownId }) }, left);
  } catch {
    // Before worker startup this front still owns one full refusal.
    if (elapsed() >= limit) return refuseLimit();
    return refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "preparation" } }));
  }
  // Admission can finish during the launcher's final output.
  if (stopped()) {
    if (slot.kind === "taken") releaseSlot(slot.path, slot.generation, 50);
    return new Promise<never>(() => undefined);
  }
  if (slot.kind === "expired" || elapsed() >= limit) return refuseLimit();
  if (slot.kind === "refused") return refuse(frontRefusal("HOOK_STILL_WORKING"));

  // The worker: detached, on pipes of its own, with descriptor 3 (its messages) and 4 (the front's words).
  let ended = false, noAnswer: NoAnswerCause | undefined;
  try {
    nonce = randomBytes(16).toString("hex");
    const mark = `--worker=${process.pid}.${nonce}${paired ? ".input2" : ""}`;
    worker = spawn(process.execPath, [...process.execArgv, launcher, ...args, mark], { detached: true, stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"], env: process.env, cwd: process.cwd() });
  } catch { worker = undefined; }
  worker?.on("error", () => undefined); // a start that fails is handled once, below; its error event never ends the front
  if (worker === undefined || worker.pid === undefined) {
    worker = undefined;
    return refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "not-started" } }));
  }
  writer?.started();
  phase = "waiting";
  const w = worker;
  w.on("error", () => { if (!ended) { ended = true; void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "not-started" } })); } });
  w.stdout?.resume(); w.stderr?.resume(); // what the worker prints is never a decision and never reaches the host
  w.stdin?.on("error", () => undefined);
  const control = w.stdio[4] as unknown as { _handle?: { fd?: number }; on: (e: string, f: () => void) => void };
  control.on("error", () => undefined);
  fd4 = control._handle?.fd;
  const word = (text: string): boolean => {
    if (fd4 === undefined) return false;
    const bytes = Buffer.from(text, "utf8");
    try { return writeSync(fd4, bytes) === bytes.length; } catch { return false; }
  };
  // The nonce first (the handshake, 2.2). The worker finds its slot by its front's process id (design L8).
  if (!word(`${nonce}\n`)) return refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "unreadable" } }));
  let inputFailed = false;
  if (input) {
    const failed = (): void => {
      if (phase !== "waiting" || inputFailed) return;
      inputFailed = true;
      // Withhold the zero. The marked worker exits without a reply.
      // Let the exit handler report its actual code under the same limit.
      w.stdin!.destroy();
      try { input.discard(); } catch { /* the worker pipe is already closed */ }
      if (elapsed() >= limit) atLimit();
    };
    w.stdin!.once("error", failed);
    void input.send(w.stdin!, () => !inputFailed && phase === "waiting" && left() > 0).catch(failed);
  } else {
    process.stdin.on("error", () => undefined);
    process.stdin.pipe(w.stdin!);
  }

  // The reply, then (after "written") "done".
  let buffer: Buffer = Buffer.alloc(0), replyBytes: Buffer | undefined, reply: ReplyFrame | undefined;
  // The pre-output boundary (Astra 20261215T045525Z, 055241Z; L3, L4): "delivering" runs from the front's first write of the reply
  // to the host until the successful final callback (Tw, `completed` below), which commits it. The worker sends nothing in that span,
  // so any worker bytes OBSERVED then invalidate the reply once: exit 2, no further writes initiated, no "written", no refusal of the
  // front's own (bytes already submitted may include the entire answer). A read error is evidence of neither, and changes nothing.
  const messages = w.stdio[3] as unknown as NodeJS.ReadableStream;
  const finishAfterWritten = (): void => {
    const until = Math.min(RECORDING_ALLOWANCE_MS, limit - elapsed());
    exitTimer = setTimeout(() => leave(committedExit), Math.max(0, until));
  };
  const onFrames = async (): Promise<void> => {
    if (phase === "delivering") { if (failDelivery !== undefined) failDelivery("invalidated"); else leave(failureExit); return; } // a byte before the commitment: never a second decision
    const { frames, rest, error } = takeFrames(buffer);
    if (error !== undefined) { if (phase === "waiting") void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "unreadable" } })); return; }
    buffer = rest;
    for (const f of frames) {
      const o = parseFrame(f);
      if (phase === "committed") { if (o?.kind === "done") leave(committedExit); continue; } // nothing after the commitment changes the answer
      if (phase !== "waiting") continue;
      const r = o === undefined ? undefined : replyOf(o);
      if (r === undefined || (session ? !validSessionReply(agent, event, r) : hostFormProblem(agent, r) !== undefined) || replyBytes !== undefined) { void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "unreadable" } })); return; }
      // A worker that could not load can send its blocking, no-write
      // load-failure reply before consuming the input pipe.
      if (inputFailed && (r.writes || r.exitCode !== 2)) {
        void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "unreadable" } })); return;
      }
      replyBytes = f; reply = r;
    }
    if (phase === "waiting" && reply !== undefined) {
      if (buffer.length > 0 || frames.length > 1) { void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: { kind: "unreadable" } })); return; } // bytes after the reply (design L3)
      if (elapsed() >= limit) { atLimit(); return; }
      const sent = reply;
      writer?.bound?.(sent);
      startDelivery(sent, () => !session && isDenialForm(agent, sent), (verdict) => {
        // Tw: "written" once, bound to this worker and this reply (a failed or short word is S31/L5: no retry).
        word(`written ${nonce} ${createHash("sha256").update(replyBytes!).digest("hex")}\n`);
        if (!sent.writes || verdict === "late-denial") leave(committedExit);
        finishAfterWritten();
        if (buffer.length > 0) void onFrames();
      });
    }
  };
  messages.on("data", (chunk: Buffer) => { buffer = Buffer.concat([buffer, chunk]); void onFrames(); });
  messages.on("error", () => undefined);
  w.on("exit", (code, signal) => {
    if (ended) return;
    ended = true;
    noAnswer = signal !== null ? { kind: "signal", signal } : { kind: "exit", code: code ?? 0 };
    // What is already in the pipe is read for at most a tenth of a second, clipped to the budget; the pipe's end is not
    // waited for (a descendant may hold it).
    setTimeout(() => {
      if (phase === "waiting") void refuse(frontRefusal("HOOK_NO_ANSWER", { cause: reply === undefined && noAnswer !== undefined ? noAnswer : { kind: "unreadable" } }));
      if (phase === "committed" && exitTimer === undefined) leave(committedExit);
    }, Math.max(0, Math.min(100, limit - elapsed())));
  });
  return new Promise<never>(() => undefined);
}
