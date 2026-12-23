/**
 * Item 17, step 1, Parts A and B (STEP-1-DESIGN-04.md 2.2, L3 to L6, L10, L11; STEP-1-DESIGN-04-NOTES.md section 2): a process that
 * carries one of the launcher's two reserved words.
 *
 * - `--worker=<front pid>.<nonce>`: the worker, today's hook, bound to its front three ways: (a) its parent is the front named
 *   in the word, (b) descriptors 3 and 4 are of the kind the front gives (a socket or a FIFO: a filter only), (c) the first
 *   bytes on descriptor 4 within half a second are the nonce. It publishes itself into its front's slot before any protected
 *   work, hands its reply to the front as one frame before any write (design L4), and writes only after a fitting "written" (design L5).
 *   L7 session events reverse that order and need no word: their one frame follows the completed event.
 * - `--helper=<nonce>`: the front's helper (design L10): bound by the nonce as the first bytes of its standard input; writes the one
 *   operator line of a refusal by the front. One attempt, best effort.
 *
 * A reserved word that is malformed or given twice, or a process that is not bound, refuses with the host's refusing form
 * and the blocking exit code, and reads no event, opens nothing and writes nothing. Never the ordinary hook, never exit 0.
 */
import { fstatSync, readFileSync, writeSync } from "node:fs";
import { Socket } from "node:net";
import { Readable, Writable } from "node:stream";
import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import type { RouteValue } from "./hook.ts";
import { HELPERS_PER_ROUTE, WORKERS_PER_ROUTE, frontIsOn, isGuardEvent, sessionWaitOf } from "../bin/guard-events.mjs";
import { FRAME_VERSION, frame, sessionFrame, frontReasonText, frontRefusal, helperSlotName, readSlot, releaseSlot, republish, routeOf, slotName, workersDir, type FrontCode, type Slot, PUBLICATION_LOCK_WAIT_MS, readSmallFile, monoNowMs, latchExpiry, markRecording, recordingMarkStart, recordingMarkTiming, ownStartIdentity, lookPredecessors, waitNoted, CALL_WAIT_ALLOWANCE_MS, bothClocksLeft, type Look } from "./front.ts";
import { readRegularFile } from "./paths.ts";
import { handedOver, setHandOverGate, startStopClock, stopRequested } from "./handover.ts";
import { HookError } from "./hook-error.ts";
import { accountPlatform } from "./argv.ts";
import type { HookAccountSettings } from "@ramex-labs/irontrellis/internal-operator";
import { PROTOCOLS, type ProtocolId } from "./protocols/index.ts";
import { hostSessionKey } from "./protocols/types.ts";
import { beginRecordingScope, settleRecording } from "./recording.ts";
import type { Reply } from "./protocols/types.ts";
/** STEP-1-DESIGN-05-r3 section 3.4 point 3: this worker's own stored start identity (Linux), written with its publication. */
const ownWorkerId = ownStartIdentity();

const HOSTS: readonly string[] = ["claude-code", "codex", "cursor"];
const WORKER_WORD = /^--worker=([1-9][0-9]*)\.([0-9a-f]{32})(\.input2)?$/;
const HELPER_WORD = /^--helper=([0-9a-f]{32})$/;
type Marks = Readonly<{ kind: "worker"; input2?: true; front: number; nonce: string; rest: string[] }> | Readonly<{ kind: "helper"; nonce: string; rest: string[] }> | Readonly<{ kind: "unbound"; rest: string[] }>;

/** The reserved words of a command line (2.2): one word, last, well formed; anything else is not bound. */
export function marksOf(args: readonly string[]): Marks {
  const reserved = args.filter((a) => a.startsWith("--worker=") || a.startsWith("--helper=") ||
    a === "--client-clock" || a.startsWith("--client-clock="));
  const rest = args.filter((a) => !reserved.includes(a));
  if (reserved.length !== 1 || args.at(-1) !== reserved[0]) return { kind: "unbound", rest };
  const w = WORKER_WORD.exec(reserved[0]!), h = HELPER_WORD.exec(reserved[0]!);
  if (w !== null) {
    if (w[3] && (rest.length !== 2 || !isGuardEvent(rest) || !frontIsOn(rest))) return { kind: "unbound", rest };
    return { kind: "worker", front: Number(w[1]), nonce: w[2]!, rest, ...(w[3] ? { input2: true } : {}) };
  }
  if (h !== null) return { kind: "helper", nonce: h[1]!, rest };
  return { kind: "unbound", rest };
}

/** The front's three refusals as HookError codes (registered in the refusal registry; the front itself raises plain values). */
export function frontHookError(code: FrontCode): HookError {
  if (code === "HOOK_TIME_LIMIT") return new HookError("the check did not finish within the hook's time limit; the call is refused", "HOOK_TIME_LIMIT");
  if (code === "HOOK_STILL_WORKING") return new HookError("the hook could not reserve a place on this route, so the call is refused", "HOOK_STILL_WORKING");
  return new HookError("the check gave no answer; the call is refused", "HOOK_NO_ANSWER");
}

const agentOf = (rest: readonly string[]): ProtocolId | undefined => {
  const host = rest[0] === "plugin" ? rest[1] : rest[0];
  return host !== undefined && HOSTS.includes(host) ? host as ProtocolId : undefined;
};
const emittedOf = (reply: Reply): Reply => ({ stdout: reply.stdout, stderr: reply.stderr === "" || reply.stderr.endsWith("\n") ? reply.stderr : `${reply.stderr}\n`, exitCode: reply.exitCode });
const writeAll = (fd: number, text: string): void => { if (text === "") return; try { writeSync(fd, text); } catch { /* a closed pipe ends nothing */ } };

/** Not bound (2.2): the host's refusing form and the blocking exit code; nothing read, opened or written. */
export function refuseUnbound(rest: readonly string[]): never {
  const agent = agentOf(rest);
  const error = new HookError("this process carries a reserved word of the hook but is not bound to its front; the call is refused, and nothing was read or written", "HOOK_NO_ANSWER");
  const text = `IronTrellis: ${error.message}. [${error.code}] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.`;
  if (agent === undefined) writeAll(2, `${text}\n`);
  else { const r = emittedOf(PROTOCOLS[agent].replyError(text, true)); writeAll(1, r.stdout); writeAll(2, r.stderr); }
  process.exit(2);
}

/** Reads the first line of a stream within `ms`; the rest stays in `left`. */
function firstLine(stream: NodeJS.ReadableStream, ms: number): Promise<{ line: string | undefined; left: Buffer[] }> {
  return new Promise((done) => {
    let buffer = Buffer.alloc(0), finished = false;
    const finish = (line: string | undefined, left: Buffer[]): void => { if (finished) return; finished = true; stream.removeListener("data", onData); clearTimeout(timer); stream.pause(); done({ line, left }); };
    const onData = (chunk: Buffer): void => {
      buffer = Buffer.concat([buffer, chunk]);
      const at = buffer.indexOf(0x0a);
      if (at >= 0) finish(buffer.subarray(0, at).toString("latin1"), [buffer.subarray(at + 1)]);
      else if (buffer.length > 256) finish(undefined, []);
    };
    // -04 2.2 (c) counts the bytes that ARRIVE within the wait. When the timer runs out, the I/O that is already waiting is
    // read first (the poll phase runs before setImmediate's check phase): a process descheduled past its timer, with the
    // nonce already in its pipe, is still bound; a pipe that stayed silent is not.
    const timer = setTimeout(() => setImmediate(() => finish(undefined, [])), ms);
    stream.on("data", onData);
    stream.once("end", () => finish(undefined, []));
    stream.once("error", () => finish(undefined, []));
    stream.resume();
  });
}
const isPipe = (fd: number): boolean => { try { const s = fstatSync(fd); return s.isSocket() || s.isFIFO(); } catch { return false; } };

/** The worker or the helper: runs and leaves; never returns. `runMain` runs the hook's command (cli.ts main). */
export async function runMarked(args: readonly string[], runMain: (argv: string[], io: { stdin: Readable; stdout: Writable; stderr: Writable; env: NodeJS.ProcessEnv; cwd: string; route?: RouteValue }) => Promise<number>): Promise<never> {
  const marks = marksOf(args);
  if (marks.kind === "unbound") return refuseUnbound(marks.rest);
  if (marks.kind === "helper") return runHelper(marks.nonce, marks.rest);
  return runWorker(marks.front, marks.nonce, marks.rest, runMain, marks.input2 === true);
}

// ---------------------------------------------------------------- the worker
async function runWorker(front: number, nonce: string, rest: string[], runMain: Parameters<typeof runMarked>[1], input2: boolean): Promise<never> {
  // (a) and (b), then (c): the nonce as the first bytes on descriptor 4, within half a second.
  if (process.ppid !== front || !isPipe(3) || !isPipe(4)) return refuseUnbound(rest);
  let control: Socket;
  try { control = new Socket({ fd: 4, readable: true, writable: false }); } catch { return refuseUnbound(rest); }
  control.on("error", () => undefined);
  const first = await firstLine(control, 500);
  if (first.line !== nonce) return refuseUnbound(rest);
  // L11: the account check looks at the front's parent (from the system), and the worker's own parent is still the front.
  if (process.platform === "linux") {
    let frontParent = -1;
    { const stat = readSmallFile(`/proc/${front}/stat`, 4_096); const m = "code" in stat ? null : /^\d+ \(.*\) \S (\d+)/.exec(stat.text); frontParent = m === null ? -1 : Number(m[1]); }
    const { setAccountParent } = await import("./hook.ts");
    setAccountParent(frontParent);
  }
  if (process.ppid !== front) return refuseUnbound(rest);
  // L8: publish this worker into its front's slot before any protected work.
  const agent = agentOf(rest);
  if (agent === undefined) return refuseUnbound(rest);
  const session = sessionWaitOf(rest);
  const sessionEvent = session !== undefined;
  const route = routeOf(agent, process.env, process.cwd());
  const dir = workersDir(process.env, route.name);
  let mine: { path: string; generation: string } | undefined;
  for (let i = 0; i < WORKERS_PER_ROUTE && mine === undefined; i += 1) {
    const path = `${dir}/${slotName(i)}`, s = readSlot(path);
    // The publication waits for a busy route's lock within the front's limit (PUBLICATION_LOCK_WAIT_MS): under load a short wait
    // left the worker unbound (the Linux reds of item 6). Astra 20261212T210450Z section 2: and never past what is left of the
    // front's limit, by the starts the front published (the greater of the two clocks, as an observer reads them).
    if (typeof s === "object" && s.front.pid === front && s.worker === undefined && republish(path, s.generation, (x) => ({ ...x, worker: { pid: process.pid, publishedAt: Date.now(), ...(ownWorkerId === undefined ? {} : { start: ownWorkerId }) } }), PUBLICATION_LOCK_WAIT_MS, () => s.front.budgetMs - Math.max(monoNowMs() - s.front.mono, Date.now() - s.front.wall))) mine = { path, generation: s.generation };
  }
  if (mine === undefined) return refuseUnbound(rest);
  // Astra 20261212T221341Z section 2: no protected work once the front's limit has passed (by the starts it published), even
  // after a publication that succeeded: the worker gives its slot back and refuses.
  {
    const s = readSlot(mine.path);
    if (typeof s === "object" && s.generation === mine.generation && s.front.budgetMs - Math.max(monoNowMs() - s.front.mono, Date.now() - s.front.wall) <= 0) { releaseSlot(mine.path, mine.generation); return refuseUnbound(rest); }
  }
  const slot = mine;
  // Astra 20261212T230402Z: before new protected work after a wait (the event's input, the metadata), the slot must still hold
  // this worker's generation and its front's limit must not have passed (by the starts the front published).
  // An expiry once seen stays seen (STEP-1-DESIGN-05-r3 section 3.5 point 6): a wall clock that goes back across the optional
  // metadata waits does not reopen it.
  const frontLeft = latchExpiry((): number => {
    const s = readSlot(slot.path);
    if (typeof s !== "object" || s.generation !== slot.generation) return -1;
    return s.front.budgetMs - Math.max(monoNowMs() - s.front.mono, Date.now() - s.front.wall);
  });
  startStopClock();
  beginRecordingScope(); // this worker's one recording: only it enrolls runtimes and units, and only it settles them
  const leave = (code: number): never => { releaseSlot(slot.path, slot.generation); process.exit(code); };
  // A closed pipe ends no write (design L6): what was meant for it is dropped.
  for (const s of [process.stdout, process.stderr]) s.on("error", () => undefined);

  // "written": the one line "written <nonce> <sha256>" that fits this reply; anything else counts as none (L4.5, L5).
  let pending = Buffer.concat(first.left);
  let waiter: ((line: string | undefined) => void) | undefined;
  const lines: string[] = [];
  let closed = false;
  const take = (): void => {
    for (let at = pending.indexOf(0x0a); at >= 0; at = pending.indexOf(0x0a)) { lines.push(pending.subarray(0, at).toString("latin1")); pending = pending.subarray(at + 1); }
    while (waiter !== undefined && lines.length > 0) waiter(lines.shift());
    if (waiter !== undefined && closed) waiter(undefined);
  };
  control.on("data", (chunk: Buffer) => { pending = Buffer.concat([pending, chunk]); take(); });
  const onClose = (): void => { closed = true; take(); };
  control.on("end", onClose); control.on("close", onClose);
  control.resume();
  const writtenFor = (sha: string): Promise<boolean> => new Promise((done) => {
    waiter = (line) => { if (line === undefined) { waiter = undefined; done(false); } else if (line === `written ${nonce} ${sha}`) { waiter = undefined; done(true); } };
    take();
  });
  let hashedSession: string | undefined, marked: number | undefined;
  // L14 (STEP-1-DESIGN-05-r3 section 3.3): one allowance of 10 s for a call's two waits, counted from the front's origin as the
  // slot gives it on the two shared clocks (the larger reading); what (b) really took is charged once, and (c) has the rest.
  const published = readSlot(slot.path);
  const origin = typeof published === "object" ? published.front : undefined;
  if (sessionEvent && (typeof published !== "object" || published.generation !== slot.generation || published.route !== route.text || published.front.pid !== front || published.worker?.pid !== process.pid)) leave(1);
  const sinceOrigin = (): number => (origin === undefined ? Number.POSITIVE_INFINITY : Math.max(monoNowMs() - origin.mono, Date.now() - origin.wall));
  let lookB: Look | undefined, bTookMs = 0;
  // L7: even an error path that calls handOver must finish its session work before the one final frame.
  if (!sessionEvent) setHandOverGate(async (reply, writes) => {
    // STEP-1-DESIGN-05-r3 section 3.2: the mark, as the first step of handing over a reply that writes may follow, before its
    // frame is built. A marking that fails publishes nothing; the reply goes out unmarked and unchanged.
    if (writes) marked = markRecording(dir, slot.path, slot.generation, hashedSession, frontLeft, routeOf(agent, process.env, process.cwd()).text);
    const r = emittedOf(reply);
    const bytes = frame({ v: FRAME_VERSION, kind: "reply", stdout: r.stdout, stderr: r.stderr, exitCode: r.exitCode, writes });
    let n = -1;
    try { n = writeSync(3, bytes); } catch { n = -1; }
    if (n !== bytes.length) leave(2); // a short write: as one without "written" (design L3, L5)
    const sha = createHash("sha256").update(bytes).digest("hex");
    if (!(await writtenFor(sha))) leave(2); // the front has refused or is gone: nothing is written, never exit 0 (design L5)
    // L14 (c): when writes follow, after the fitting "written" and before the hand-over returns, a look of its own for smaller
    // marks (a worker whose mark failed follows only what is left of its look for (b)). It ends at the first of: they are gone;
    // what (b) left of the allowance is used; this worker's slot would turn late (rule L8); the request to stop (rule L6). Nothing is said.
    if (writes && hashedSession !== undefined && origin !== undefined) {
      // (c)'s own time on both clocks from its start (the larger reading), latched; the one allowance less what (b) took; and
      // never past the slot turning late (Astra 20261213T074006Z).
      const own = bothClocksLeft(CALL_WAIT_ALLOWANCE_MS - bTookMs);
      const cLeft = latchExpiry((): number => Math.min(own(), origin.budgetMs - sinceOrigin()));
      if (cLeft() > 0) {
        const look = marked !== undefined ? await lookPredecessors(dir, slot.path.slice(slot.path.lastIndexOf("/") + 1), hashedSession, marked, cLeft) : lookB;
        if (look !== undefined) await waitNoted(dir, look, hashedSession, marked, cLeft, undefined, stopRequested);
      }
    }
  });

  // The event, read whole from the front's pipe; the hashed host session goes into the slot once read (design L10).
  // Preserve original bytes for the CLI's strict input check. Decoding a
  // separate copy for optional slot fields can never repair the input.
  const foreign = accountPlatform && (await import("./hook.ts")).foreignParent();
  let raw: Buffer;
  if (foreign) {
    // Let the CLI render the account refusal. Do not consume the event
    // or inspect account metadata on behalf of a foreign parent.
    raw = Buffer.alloc(0);
  } else if (input2) {
    try {
      const { receiveWorkerInput } = await import("./guard-input-frame.ts");
      const bytes = await receiveWorkerInput(process.stdin);
      if (frontLeft() <= 0 || stopRequested()) return leave(2);
      raw = bytes;
    } catch { return leave(2); } // No reply frame. The front owns the single refusal.
  } else {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    raw = Buffer.concat(chunks);
  }
  // Session events have no refusal helper or recording mark. L14(a) selects the session in the hook itself.
  if (!sessionEvent && !foreign) try {
    // B3 (STEP-1-DESIGN-05-r3 section 3.2): the protocol's own selector, and the one hash (hostSessionKey).
    const text = accountPlatform ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw) : raw.toString("utf8");
    const payload = JSON.parse(text) as unknown;
    const session = payload !== null && typeof payload === "object" && !Array.isArray(payload) ? PROTOCOLS[agent].sessionIdOf(payload as Record<string, unknown>) : undefined;
    const hashed = hostSessionKey(session);
    hashedSession = hashed;
    // The configuration this call will be decided under, by its path and bytes, so that the helper of a refusal by the front
    // can confirm it is the call's own (Astra, section 9, decision 4).
    let config: { path: string; sha256: string } | undefined;
    try {
      if (accountPlatform) {
        // Reporting grants no authority. The decision verifies its own
        // current record after any wait, independently of this hint.
        if (payload && typeof payload === "object" && !Array.isArray(payload)) {
          const { prepareAccountEvent } = await import("./guard-account-policy.ts");
          const { policy } = prepareAccountEvent(PROTOCOLS[agent], rest, payload as Record<string, unknown>);
          config = policy.project?.config ?? policy.defaults ?? undefined;
        }
      } else {
        const { loadConfig } = await import("./config.ts");
        const projectVar = process.env.CLAUDE_PROJECT_DIR;
        const path = loadConfig(process.env, projectVar !== undefined && projectVar !== "" && isAbsolute(projectVar) ? projectVar : process.cwd()).path;
        config = { path, sha256: createHash("sha256").update(readRegularFile(path, 1_048_576), "utf8").digest("hex") };
      }
    } catch { config = undefined; }
    // The helper's configuration is optional: when the slot with it would not fit (more than 4096 bytes, refused by republish),
    // it is published without it, as when the configuration cannot be read (Astra 20261212T221510Z B4).
    const publish = (withConfig: boolean): boolean => republish(slot.path, slot.generation, (x) => ({ ...x, ...(hashed === undefined ? {} : { hostSession: hashed }), ...(config === undefined || !withConfig ? {} : { config }) } as Slot), 500, frontLeft);
    if (hashed !== undefined || config !== undefined) { if (!publish(true) && config !== undefined) publish(false); }
  } catch { /* no session: nothing is published */ }

  // No protected work once the slot is no longer this generation's, or its front's limit has passed (a slow input or metadata
  // wait): the worker gives its slot back and refuses (nothing was decided or written).
  if (frontLeft() <= 0) { releaseSlot(slot.path, slot.generation); return refuseUnbound(rest); }
  // L14 (b): after the hashed host session is published and before today's hook runs, the predecessors that the one look
  // saw (marked calls of this host session on this route whose worker lives) are waited for, until they are gone or 10 s after
  // the front's origin; the front's limit runs on. No session id: no predecessors, no wait. It goes on once; nothing is added.
  if (!sessionEvent && hashedSession !== undefined && origin !== undefined) {
    const bStart = performance.now();
    const bLeft = latchExpiry((): number => CALL_WAIT_ALLOWANCE_MS - sinceOrigin());
    if (bLeft() > 0) {
      const look = await lookPredecessors(dir, slot.path.slice(slot.path.lastIndexOf("/") + 1), hashedSession, undefined, bLeft);
      lookB = (await waitNoted(dir, look, hashedSession, undefined, bLeft, undefined, stopRequested)).look; // only what survives
    }
    bTookMs = performance.now() - bStart;
    // Astra 20261213T074006Z: the slot, the front's time and the stop are checked again after the wait, right before the
    // protected work: a worker that lost its slot (or its time) during the wait does none (unbound; a replacement is left as it is).
    if (frontLeft() <= 0 || stopRequested()) { releaseSlot(slot.path, slot.generation); return refuseUnbound(rest); }
  }
  // Today's hook, with its output captured: the front writes the reply; the worker's own streams are never a decision.
  let out = "", err = "";
  const sink = (add: (s: string) => void): Writable => new Writable({ write(chunk, _enc, cb) { add(String(chunk)); cb(); } });
  // The original route survives plugin forwarding. Both waits charge startup and input to the front's clocks.
  const code = await runMain(rest, {
    stdin: Readable.from([raw]), stdout: sink((s) => { out += s; }), stderr: sink((s) => { err += s; }),
    env: process.env, cwd: process.cwd(), ...(sessionEvent ? { route: { kind: "launcher", ...route, elapsed: sinceOrigin } as const } : {}),
  });
  if (!sessionEvent && !handedOver()) {
    // A path that built no hand-over of its own (an ignored or a non-tool reply): its emitted output is the reply, with no writes.
    const { handOver } = await import("./handover.ts");
    await handOver({ stdout: out, stderr: err, exitCode: code }, false);
  }
  // -04 L3, L4 (Astra 20261212T173725Z): "done" counts only when its one write put out every byte. A short or failed "done" is
  // never repeated or followed by another frame: the answer was committed when the front sent "written", the work is finished,
  // and the front leaves at Tw + 250 ms. The worker finishes as below either way.
  if (!sessionEvent) {
    const done = frame({ v: FRAME_VERSION, kind: "done" });
    let doneWritten = -1;
    try { doneWritten = writeSync(3, done); } catch { doneWritten = -1; /* the front has left */ }
    if (doneWritten !== done.length) process.exitCode = 0; // a short "done": nothing more is sent; the work stands
  }
  // STEP-1-DESIGN-05-r3 section 3.2: the recording settles (every tracked unit, then the recorder's runtimes closed once
  // and awaited), and only then is the mark cleared, by one more replacement under the route's lock: not at "done", not at the
  // hook's return, and not kept by a handle that has nothing to do with the recording. A close that fails leaves one bounded
  // diagnostic line on the worker's own standard error (never the host's) and no second verdict. The slot stays until the
  // worker leaves; a mark that could not be cleared goes with it.
  const settled = await settleRecording();
  if (settled.closeFailures > 0) { try { process.stderr.write(`irontrellis-hook worker: ${settled.closeFailures} recorder runtime close(s) failed\n`); } catch { /* closed */ } }
  if (marked !== undefined) {
    const started = recordingMarkStart();
    const cleared = republish(slot.path, slot.generation, (x) => { const { recording: _mark, ...rest } = x; return rest as Slot; }, 500);
    recordingMarkTiming(started, cleared ? "cleared" : "clear-unconfirmed");
  }
  if (sessionEvent) {
    // L7: a short write or a front that has already left neither revokes the work nor skips normal cleanup.
    const bytes = sessionFrame({ stdout: out, stderr: err, exitCode: code }, session.event === "SessionEnd" || session.event === "sessionEnd");
    try { writeSync(3, bytes); } catch { /* no retry */ }
  }
  // A write Core began and did not wait for (the side log's line, written with fs/promises past the recording allowance) is
  // finished before the worker leaves, its slot still held (design L6: a started unit is finished). The worker's own handles
  // are closed and it leaves when nothing is pending; a handle that never closes keeps it at most 30 s more.
  try { control.destroy(); } catch { /* closed */ }
  try { process.stdin.destroy(); } catch { /* closed */ }
  process.once("beforeExit", () => leave(0));
  setTimeout(() => leave(0), 30_000).unref();
  return new Promise<never>(() => undefined);
}

// ---------------------------------------------------------------- the helper (design L10)
async function runHelper(nonce: string, rest: string[]): Promise<never> {
  const agent = agentOf(rest);
  if (agent === undefined) return refuseUnbound(rest);
  const first = await firstLine(process.stdin, 500);
  if (first.line !== nonce) return refuseUnbound(rest);
  const chunks: Buffer[] = [...first.left];
  for await (const chunk of process.stdin) { chunks.push(chunk as Buffer); if (Buffer.concat(chunks).length > 4096) return refuseUnbound(rest); }
  const body = Buffer.concat(chunks);
  if (body.length > 4096) return refuseUnbound(rest);
  let context: { v?: unknown; code?: unknown; route?: unknown; slot?: unknown; budgetUnavailable?: unknown };
  try { context = JSON.parse(body.toString("utf8")) as typeof context; } catch { return refuseUnbound(rest); }
  const codes = ["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "HOOK_NO_ANSWER"];
  if (context === null || typeof context !== "object" || (context.v !== 1 && context.v !== 2) || typeof context.code !== "string" || !codes.includes(context.code) || typeof context.route !== "string" || !(context.slot === null || (typeof context.slot === "string" && /^slot-\d+\.json$/.test(context.slot)))) return refuseUnbound(rest);
  // The POSIX account entry has only PATH and LC_ALL. Its route uses
  // the working directory inherited from the front.
  const cwd = process.cwd();
  const route = routeOf(agent, process.env, cwd);
  if (route.text !== context.route) return refuseUnbound(rest);
  const dir = workersDir(process.env, route.name);
  // Astra (20261212T113231Z section 1): the helper's own reservation, made by the front before the helper started and bound to
  // this nonce. A missing reservation, a generation that does not match, or a publication that fails: no work, no operator
  // write, and no clean-up of another generation's slot.
  let reservation: { path: string; slot: Slot & { call?: { slot?: unknown; generation?: unknown } | null } } | undefined;
  for (let i = 0; i < HELPERS_PER_ROUTE && reservation === undefined; i += 1) {
    const path = `${dir}/${helperSlotName(i)}`, s = readSlot(path);
    if (typeof s === "object" && s.generation === nonce && s.route === route.text) reservation = { path, slot: s };
  }
  if (reservation === undefined) return refuseUnbound(rest);
  // Establish the binding from this helper's reservation, independently
  // of the body, before publication or any configuration lookup.
  let guardBinding: { route: string; slot: string | null } | undefined;
  if (context.v === 2) {
    if (rest.length !== 2 || !isGuardEvent(rest) || !frontIsOn(rest)) return refuseUnbound(rest);
    const call = reservation.slot.call;
    if (call === null) guardBinding = { route: route.text, slot: null };
    else if (typeof call?.slot === "string" && typeof call.generation === "string")
      guardBinding = { route: route.text, slot: call.slot };
    else return refuseUnbound(rest);
    const { checkGuardNotice } = await import("./guard-operator.ts");
    if ("refused" in checkGuardNotice(body, guardBinding)) return refuseUnbound(rest);
  }
  // The helper publishes its own identity before any work.
  if (!republish(reservation.path, nonce, (x) => ({ ...x, worker: { pid: process.pid, publishedAt: Date.now(), ...(ownWorkerId === undefined ? {} : { start: ownWorkerId }) } }))) return refuseUnbound(rest);
  const owned = reservation;
  try {
    // The call's own slot, by the name AND the generation the reservation holds, and the route: a recycled slot or pid is not
    // the call. HOOK_STILL_WORKING never takes a session (the slot that blocks is never read for it).
    const call = owned.slot.call;
    let callSlot: Slot | undefined;
    if (context.code !== "HOOK_STILL_WORKING" && call !== null && call !== undefined && typeof call.slot === "string" && call.slot === context.slot && typeof call.generation === "string") {
      const s = readSlot(`${dir}/${call.slot}`);
      if (typeof s === "object" && s.generation === call.generation && s.route === route.text) callSlot = s;
    }
    const hostSession = callSlot !== undefined && typeof callSlot.hostSession === "string" && /^[0-9a-f]{16}$/.test(callSlot.hostSession) ? callSlot.hostSession : undefined;
    // A busy route has no call slot. All other POSIX reports still need
    // the calling worker's own published pin. Omit unverified scope.
    let config: import("./config.ts").HookConfig | undefined;
    let settings: HookAccountSettings | undefined;
    try {
      const published = (callSlot as { config?: { path?: unknown; sha256?: unknown } } | undefined)?.config;
      if (accountPlatform) {
        if (context.v === 1 && context.code === "HOOK_STILL_WORKING" && context.slot === null && call === null) {
          const { busyRouteReport } = await import("./guard-account-policy.ts");
          const report = busyRouteReport(PROTOCOLS[agent], rest, cwd);
          config = report.config;
          settings = report.settings;
        } else if (typeof published?.path === "string" && typeof published.sha256 === "string") {
          const { accountReportPolicy } = await import("./guard-account-policy.ts");
          const report = accountReportPolicy(agent, published.path, published.sha256);
          config = report?.config;
          settings = report?.settings;
        }
      } else if (context.slot === null) {
        const { loadConfig } = await import("./config.ts");
        const projectVar = process.env.CLAUDE_PROJECT_DIR;
        config = loadConfig(process.env, projectVar !== undefined && projectVar !== "" && isAbsolute(projectVar) ? projectVar : process.cwd());
      } else if (typeof published?.path === "string" && typeof published.sha256 === "string" && createHash("sha256").update(readRegularFile(published.path, 1_048_576), "utf8").digest("hex") === published.sha256) {
        const { loadConfigFile } = await import("./config.ts");
        config = loadConfigFile(published.path);
      }
    } catch { config = undefined; }
    const { withHookAccountSettings } = await import("@ramex-labs/irontrellis/internal-operator");
    const record = (write: () => void) => settings ? withHookAccountSettings(settings, write) : write();
    if (guardBinding) {
      const { guardOperatorLine } = await import("./guard-operator.ts");
      const line = guardOperatorLine(body, guardBinding, {
        ...(config === undefined ? {} : { config }), ...(hostSession === undefined ? {} : { hostSession }),
      });
      if ("fields" in line) {
        const { recordRefusal } = await import("@ramex-labs/irontrellis/internal-operator");
        try { record(() => { recordRefusal(line.fields, "refusal"); }); } catch { /* the answer is final */ }
      }
    } else {
      const error = frontHookError(context.code as FrontCode);
      const { persistFrontRefusal } = await import("./operator-lines.ts");
      record(() => persistFrontRefusal(error.code as FrontCode, config, hostSession,
        Object.hasOwn(context, "budgetUnavailable") && context.budgetUnavailable === true));
    }
  } finally { releaseSlot(owned.path, nonce); }
  process.exit(0);
}

/** For tests and the doctor: the text of a front refusal as the host shows it. */
export const frontRefusalText = (code: FrontCode): string => frontReasonText(frontRefusal(code));
