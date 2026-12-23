// MR-573 B-05-2 (Astra's mapping, 19 Dec 2026): the guard's side of step1b-guard.test.mjs, in a process of its own.
// An instrument only: it asserts nothing. It runs three production entries and reports what they gave:
//   - the decoded-object selector, coldGuardFor(version, daemonEnv).decline(raw) (src/guard-screen.ts, src/guard-handback.ts);
//   - the framed selector, a SECOND guard of its own, coldGuardFor(version, daemonEnv).dispatchFrame(line, deadline): the request
//     as the one line a transport would hand over, with the deadline the listener gave before MR-578 (now plus GUARD_WAIT_MS on
//     both clocks). A guard counts once per selection, so the framed leg has its own guard and its own stop text;
//   - the actual listener, startDaemon(socket) (src/daemon.ts), driven over its own Unix socket from this process: one
//     connection, one request line. MR-578 (19 Dec 2026): the public listener closes every connection at once, with no
//     dispatch, no reply and no recording, so this leg reports a close and zero bytes; the reply bytes and the hand-back totals
//     the listener used to give are reported by the framed leg instead.
// Why a process of its own: the guard's screen asks for the account guard directory (src/protect.ts observedTargets). In a test
// process that has no checkout account home bound, that lookup fails and every tool call is a precaution inside PROTECTIVE, so
// the screen could never give NO_VERIFIED_HANDLE or WITNESS_POLICY. The test process cannot bind one (Core's seam binds one
// home per process and then makes no more, and every row makes a project with its own). This process is started with the
// project's own account environment (macOS: support/step1-account.mjs macAccountEnvironment, the account preload), as the
// project's hook processes are. It is not a hook process: it runs no launcher, no front, no worker and no client.
// It never runs answerRequest (the old version 1 measurement entry) and it enables no client route.
// Lines of JSON on standard input, one line of JSON back for each:
//   {op: "start", version, socket, watch}  -> {ok, account, accountError}   account: the bound account home, or null
//   {op: "request", request}               -> {ok, decoded, threw, framed, wire, opened, cache, daemon, summary}
//   {op: "raw", text, frame}               -> {ok, wire, framed, opened, cache, daemon}  text: the bytes for one connection
//                                             (null: connect and send nothing); frame true: the same bytes to the framed guard too
//   {op: "window", ms}                     -> {ok, cache, opened, waitedMs}  waits while nothing was opened, at most ms
//   {op: "stop"}                           -> {ok, decodedShutdown, framedShutdown, listenerShutdown, cache, daemon}, then this process ends
// wire is {line, closed, error, ms}: every byte received, whether the connection closed, the socket error code if any, and the
// time from the connect call to the close.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { createConnection } from "node:net";
import { resolve } from "node:path";
import { createInterface } from "node:readline";

// Every fs.openSync of a path under the watched prefix, in this process (as the test file itself recorded them before).
const opened = [];
let watch;
const realOpenSync = fs.openSync;
fs.openSync = function (path, ...rest) { if (watch !== undefined && typeof path === "string" && resolve(path).startsWith(watch)) opened.push(resolve(path)); return realOpenSync.call(this, path, ...rest); };
syncBuiltinESMExports();

const { startDaemon } = await import("../../dist/daemon.js");
const { coldGuardFor } = await import("../../dist/guard-screen.js");
const { handBackLine } = await import("../../dist/guard-handback-wire.js");
const { GUARD_WAIT_MS } = await import("../../dist/guard-limits.js");
const { accountLocation } = await import("../../dist/guard-account-reader.js");

/** One connection to the listener: the bytes out (none when frame is null), every byte back until the listener closes; bounded. */
const exchange = (socketPath, frame, limitMs = 10_000) => new Promise((done) => {
  const chunks = [];
  let settled = false, failure = null;
  const at = performance.now();
  const socket = createConnection(socketPath);
  const finish = (closed) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    socket.destroy();
    done({ line: Buffer.concat(chunks).toString("utf8"), closed, error: failure, ms: performance.now() - at });
  };
  const timer = setTimeout(() => finish(false), limitMs);
  socket.on("connect", () => { if (frame !== null) socket.write(frame); });
  socket.on("data", (d) => chunks.push(d));
  socket.on("error", (error) => { failure = String(error?.code ?? error?.message ?? error); });
  socket.on("close", () => finish(true));
});

const say = (answer) => new Promise((done) => process.stdout.write(JSON.stringify(answer) + "\n", () => done()));
let decoded, framed, daemon, socketPath;
/** The framed leg: one complete line to the second guard, under the deadline a listener would give. Reports the selection's own
 * keys, and for an answer the bytes production would put on a wire for it (handBackLine), as text. */
const dispatch = (frame) => {
  try {
    const choice = framed.dispatchFrame(frame, { mono: performance.now() + GUARD_WAIT_MS, wall: Date.now() + GUARD_WAIT_MS });
    const keys = Object.keys(choice).sort();
    if ("answer" in choice) { const line = handBackLine(choice.answer); return { keys, answer: choice.answer, line: line === undefined ? null : Buffer.from(line).toString("utf8"), threw: null }; }
    if ("legacy" in choice) return { keys, legacy: Buffer.from(choice.legacy).toString("utf8"), closeAfterReply: choice.closeAfterReply, threw: null };
    return { keys, close: choice.close, threw: null };
  } catch (error) { return { keys: [], threw: String(error?.stack ?? error) }; }
};
const counts = () => ({ cache: { opens: daemon.cache.stats.opens, hits: daemon.cache.stats.hits }, daemon: { answered: daemon.stats.answered, fallbacks: daemon.stats.fallbacks } });

for await (const text of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  let message;
  try {
    message = JSON.parse(text);
    if (message.op === "start") {
      let account = null, accountError = null;
      try { account = accountLocation().home; } catch (error) { accountError = String(error?.message ?? error); }
      // Both entries get this process's environment as the daemon's own, as startDaemon takes it (process.env).
      decoded = coldGuardFor(message.version, process.env);
      framed = coldGuardFor(message.version, process.env);
      socketPath = message.socket;
      daemon = await startDaemon(socketPath);
      watch = message.watch;
      await say({ ok: true, pid: process.pid, account, accountError });
    } else if (message.op === "request") {
      opened.length = 0;
      let result = null, threw = null;
      try { result = decoded.decline(message.request) ?? null; } catch (error) { threw = String(error?.stack ?? error); }
      const frame = Buffer.from(JSON.stringify(message.request) + "\n");
      // The framed leg before the socket leg: the deadline is clipped to the request's own start plus the wait.
      const framedResult = dispatch(frame);
      const wire = await exchange(socketPath, frame);
      await say({ ok: true, decoded: result, threw, framed: framedResult, wire, opened: opened.slice(), ...counts(), summary: decoded.summary() });
    } else if (message.op === "raw") {
      opened.length = 0;
      const frame = message.text === null ? null : Buffer.from(message.text, "utf8");
      const framedResult = message.frame === true && frame !== null ? dispatch(frame) : null;
      const wire = await exchange(socketPath, frame);
      await say({ ok: true, framed: framedResult, wire, opened: opened.slice(), ...counts() });
    } else if (message.op === "window") {
      opened.length = 0;
      const from = performance.now();
      while (daemon.cache.stats.opens === 0 && opened.length === 0 && performance.now() - from < message.ms) await new Promise((next) => setTimeout(next, 25));
      await say({ ok: true, opened: opened.slice(), ...counts(), waitedMs: performance.now() - from });
    } else if (message.op === "stop") {
      const listenerShutdown = daemon.shutdown();
      const last = counts();
      await daemon.close();
      await say({ ok: true, decodedShutdown: decoded.shutdown(), framedShutdown: framed.shutdown(), listenerShutdown, ...last });
      process.exit(0);
    } else {
      await say({ ok: false, error: "unknown op " + JSON.stringify(message?.op) });
    }
  } catch (error) {
    await say({ ok: false, error: String(error?.stack ?? error) });
  }
}
// Standard input ended without a stop: close the listener so its socket is removed.
try { await daemon?.close(); } catch { /* gone */ }
