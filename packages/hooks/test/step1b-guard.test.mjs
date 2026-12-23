/**
 * PART B of item 17, step 1 (STEP-1-DESIGN-04.md section 4): the hand-over between the opt-in resident guard and the hook, H1 to
 * H11. Part of 1.0.0-rc.4. Tests S14 to S20 and S38.
 *
 * MR-573 B-05-2 (19 Dec 2026), rewritten to Astra's mapping of each row to the operation it measures:
 * - Guard rows (S14 cold, S15, S16, S17, S18's guard half, S20) send decoded version 2 request objects. Their entries are the
 *   production selector coldGuardFor(version, daemonEnv).decline(raw); the framed selector, a second guard's
 *   dispatchFrame(line, deadline), in process; and the actual listener startDaemon. Each request goes through all three, in a
 *   guard process of this project's own account (support/step1b-guard-driver.mjs).
 * - MR-578 (19 Dec 2026): the public listener closes every connection at once: no dispatch, no reply, no recording (no client
 *   has a verified entry in rc.4). So the socket leg of every guard row now asserts: closed, zero bytes, closed within
 *   CLOSE_AT_ONCE_MS, the listener's counters all 0, and a listener stop text that counts nothing. Every assertion the socket
 *   leg made before is kept in process, on the same project, session, account and policy file: the exact reply bytes of each
 *   exchange (old E4) are asserted on the framed leg, and the listener's hand-back totals at the stop (old F1, F2) are
 *   asserted on the framed guard's stop text. "No receipt" is checked through what can fail at this head (MR-578 addendum (b)):
 *   zero reply bytes, unchanged counters, the side-effect digests, the watched opens and the stop text.
 *   The row "public listener (MR-578)" needs no account and also runs on Linux.
 * - answerRequest is the old version 1 offline owner/cache measurement only and is never the version 2 target. What this file
 *   still says about it is in one row of its own, marked LEGACY. The resident assertions deferred earlier stay deferred (the
 *   S14 resident todo, U-0034).
 * - S19, S38 and S18's client half are client requirements AFTER sending. No supported rc.4 host entry reaches that state: the
 *   public Node client (launchClient) refuses before selection and the C program always refuses. They are kept whole, with
 *   every original assertion, as named unexercised public client obligations (todo) until the client route is enabled. The
 *   public refusal and its no-contact evidence have a row of their own, which is not S19 or S38 evidence.
 * Not in any lane script yet: the Builder decides when this file joins one.
 */
import { createHash } from "node:crypto";
import { verdictLine } from "./support/step1b-reply.mjs";
import { checkHandBack, guardRequest, policyPrecedence } from "./support/step1b-outcomes.mjs";
import { checkClientOnly, checkV2Request } from "./support/step1b-observations.mjs";
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { spawn } from "./support/spawn-guard.mjs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { ENGINE_ENV, OwnerCache, answerRequest } from "../dist/daemon.js";
import { PROTOCOLS } from "../dist/index.js";
import { ACCOUNT_REFUSAL } from "../dist/guard-entry.js";
import { handBackLine } from "../dist/guard-handback-wire.js";
import { assertHostBlockingForm, emitted, envOf, events, frontReason, newProject, operatorLines, processes, settle, startHook, startSession } from "./support/step1-harness.mjs";
import { tracked } from "./support/tmp.mjs";
import { spawnBounded } from "./support/bounded-child.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { macAccountEnvironment } from "./support/step1-account.mjs";

// LANE-ROWS-06 (19 Dec 2026, MR-573 B-05-2). Where the account comes from, row by row:
// - Hook processes (startSession, startHook, the client of clientAgainst) get their macOS checkout account from the step-1
//   harness (support/step1-harness.mjs newProject and envOf: a private account home per project, bound in every child by the
//   binding preload, the project published in it). Unchanged.
// - The guard runs in a process of its own with that same account environment (startGuard below), not in this process. This
//   process cannot bind an account home: Core's seam binds one home per process and then refuses to make another
//   (packages/core/test/support/seams-live.mjs testRoot), and every row here calls newProject, which makes one. Without a bound
//   home the guard's screen stops every tool call at the account lookup (src/protect.ts observedTargets: a precaution inside
//   PROTECTIVE), which would turn the PROTECTIVE expectations below into passes that prove nothing and make NO_VERIFIED_HANDLE
//   and WITNESS_POLICY unreachable. startGuard therefore requires the guard process to report this project's account home.
// - On Linux no checkout account home can be bound in any test process (the binding is macOS only, 7b0573c2; MR-570 (ii) rules a
//   Linux one out). Two things follow there. The guard's screen would stop every tool call at the account lookup (a precaution
//   inside PROTECTIVE), so a guard row could not reach the reasons it measures (MR-573 B-05-2, LANE-ROWS-06 B-06-1). And before
//   that, every row that starts a session (startSession: the seamed hook reads the account record through the seam, and an
//   unbound read throws) stops at the session start. MR-582 addendum 4 (Coordinator) rules: no Linux binding is added; these
//   rows are NAMED SKIPS on Linux (SESSION_ROW: not passes, not todo) and run in the Mac H series. The rows that start no
//   session and need no account (LEGACY, the public listener) still run on Linux, and the two rows without a body stay todo.
const UNIX = { skip: process.platform === "win32" ? "the resident guard is Unix-only (daemon.ts startDaemon)" : false };
const LINUX_NOT_RUNNABLE = "not runnable at this head on Linux: the checkout account seam binds a home on darwin only (7b0573c2); MR-582 addendum 4; runs in the Mac H series";
/** A row that starts a session through the seamed hook: a named skip on Linux (MR-582 addendum 4), run on macOS. */
const SESSION_ROW = { skip: process.platform === "linux" ? LINUX_NOT_RUNNABLE : UNIX.skip };
/** A guard row: version 2 requests through coldGuardFor(...).decline and through the startDaemon listener, in a guard process. */
const GUARD_ROW = SESSION_ROW;
const PUBLIC_CLIENT_OBLIGATION = "MR-573 B-05-2 (Astra): an unexercised public client obligation. It is a client requirement AFTER sending (design 04, S19 and S38; NOTES-02 section 4), and no supported rc.4 host entry reaches that state: the public Node client (launchClient) refuses before selection and the C program always refuses. The public refusal row, the direct hook and the component tests of GuardClient, GuardWait and prepareNodeTool do not satisfy it. Red by design until the client route is enabled; then it must pass and this mark goes.";
/** A client row kept whole as a named obligation: its body runs and is reported as todo, never as a pass of the suite. */
const CLIENT_ROW = { ...SESSION_ROW, todo: PUBLIC_CLIENT_OBLIGATION };
// MR-582 addendum 3 (Coordinator): S19's on-time half ("the same bytes on time must be delivered") is a client-route
// expectation too, and it meets the open question of what a client built on GuardClient delivers. The row stays whole, as a todo.
const S19_ROW = { ...SESSION_ROW, todo: PUBLIC_CLIENT_OBLIGATION + " See KNOWN-ISSUES-r4 entry 145 (the experimental client cannot send requests in this release). The on-time half is a client-route expectation, and the route is unavailable in rc.4. Open inconsistency: src/guard-client.ts:28 requires an empty stderr for a Codex or Cursor tool denial, while src/guard-delivery.ts sends tool denials with their warnings on stderr; and GuardClient delivers only a denial, so this row's on-time reply (exit 0, text on stderr) is answered NOT_A_DENIAL, not delivered. Which side is right is decided before the client is enabled. MR-582 addendum 3." };
const GUARD_DRIVER = fileURLToPath(new URL("./support/step1b-guard-driver.mjs", import.meta.url));
const CLIENT = resolve(fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url)));
const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
// This process's own IronTrellis home (Core's operatorHome), never the account's real ~/.irontrellis (MR-464's rule): where the
// LEGACY row's in-process entry would write, and the guard process's home where it is not the project's (see startGuard).
const OWN_HOME = tracked(mkdtempSync(join(tmpdir(), "s1g-ith-")));
const saved = { IRONTRELLIS_HOME: process.env.IRONTRELLIS_HOME };
process.env.IRONTRELLIS_HOME = OWN_HOME;
after(() => { if (saved.IRONTRELLIS_HOME === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved.IRONTRELLIS_HOME; });

// The guard process of a project: support/step1b-guard-driver.mjs, started with the project's own account environment. It holds
// one decoded-object guard and one framed guard (coldGuardFor, twice), and one listener (startDaemon), and records every
// fs.openSync under the history's path.
// On macOS its IronTrellis home is the project's (the account preload requires <account home>/.irontrellis), so anything the
// guard wrote would show in the project's operator records; elsewhere it is OWN_HOME. sideEffects() reads both.
const DECLINES = ["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY", "NO_VERIFIED_HANDLE"];
/** MR-578: "at once". A listener that still read (the two-second wait of GUARD_WAIT_MS before MR-578) would hold a connection
 * that sends nothing for 2,000 ms; a close past this bound fails the row. */
const CLOSE_AT_ONCE_MS = 1_000;
/** The two stop lines of a guard that selected nothing: the whole stop text of the listener's guard after MR-578. */
const STOP_NOTHING = ["irontrellis-hook daemon: stopped (0 answered, 0 sent to the hook; 0 opens, 0 warm)",
  "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0"];
/** The exact bytes of one exchange's decline, written out (old E4): compared with production's handBackLine at every use. */
const declineBytes = (id, reason) => '{"v":2,"kind":"decline","id":"' + id + '","reason":"' + reason + '"}\n';
/** The socket leg after MR-578: closed by the listener at once, zero bytes back. sent: whether this connection wrote anything.
 * A connection that wrote may see its write fail, because the listener has already closed (EPIPE or ECONNRESET, and no other
 * error); a connection that wrote nothing may see no error at all. */
function assertClosedAtOnce(wire, sent, label) {
  assert.equal(wire.closed, true, label + " (listener, startDaemon): the listener closed the connection: " + JSON.stringify(wire));
  assert.equal(wire.line, "", label + " (listener, startDaemon): zero bytes came back");
  assert.ok(wire.error === null || (sent && (wire.error === "EPIPE" || wire.error === "ECONNRESET")), label + " (listener, startDaemon): no socket error other than a failed write to the closed connection: " + JSON.stringify(wire.error));
  assert.ok(typeof wire.ms === "number" && wire.ms < CLOSE_AT_ONCE_MS, label + " (listener, startDaemon): closed at once, not after a read wait: " + wire.ms + " ms");
}
/** The listener's own counters: its cache opened and reused nothing, it answered nothing and handed nothing back. */
function assertListenerCounters(seen, label) {
  assert.equal(seen.cache.opens, 0, label + ": no open");
  assert.equal(seen.cache.hits, 0, label + ": no reused owner");
  assert.equal(seen.daemon.answered, 0, label + ": zero resident decisions (the listener answered nothing itself)");
  assert.equal(seen.daemon.fallbacks, 0, label + ": the listener handed nothing back (MR-578: it selects nothing)");
}
async function startGuard(p, t) {
  const own = { ...process.env, NO_COLOR: "1", ...homeEnv(p.user) };
  const env = process.platform === "darwin" ? macAccountEnvironment(p, { ...own, IRONTRELLIS_HOME: p.home }) : { ...own, IRONTRELLIS_HOME: OWN_HOME };
  return startGuardProcess({ env, cwd: p.dir, watch: p.history, account: p.user }, t);
}
/** The guard process itself. account: the checkout account home it must report (a guard row), or null: it must report none
 * (the no-account listener row). */
async function startGuardProcess({ env, cwd, watch, account }, t) {
  let base = tracked(mkdtempSync(process.platform === "linux" ? "/tmp/s1g-" : join(tmpdir(), "s1g-")));
  if (base.length > 80) { rmSync(base, { recursive: true, force: true }); base = tracked(mkdtempSync("/tmp/s1g-")); }
  const dir = join(base, "run");
  mkdirSync(dir, { mode: 0o700 });
  const socket = join(dir, "g.sock");
  const child = spawnBounded(process.execPath, [GUARD_DRIVER], { cwd, env, stdio: ["pipe", "pipe", "pipe"] }, { limitMs: 300_000 });
  let stderr = "", buffer = "", exited;
  const waiting = [];
  const lost = () => new Error("the guard process ended before it answered (" + JSON.stringify(exited) + "): " + stderr);
  child.stdin.on("error", () => undefined);
  child.stderr.setEncoding("utf8").on("data", (s) => { stderr += s; });
  child.stdout.setEncoding("utf8").on("data", (s) => {
    buffer += s;
    for (let at = buffer.indexOf("\n"); at >= 0; at = buffer.indexOf("\n")) {
      const line = buffer.slice(0, at);
      buffer = buffer.slice(at + 1);
      waiting.shift()?.resolve(line);
    }
  });
  const gone = child.ended.then((r) => { exited = r; }, (error) => { exited = { error: String(error?.message ?? error) }; })
    .then(() => { for (const w of waiting.splice(0)) w.reject(lost()); });
  const ask = async (message) => {
    const line = await new Promise((resolveLine, reject) => {
      if (exited !== undefined) { reject(lost()); return; }
      waiting.push({ resolve: resolveLine, reject });
      child.stdin.write(JSON.stringify(message) + "\n");
    });
    const answer = JSON.parse(line);
    assert.equal(answer.ok, true, "the guard process could not do " + message.op + ": " + answer.error + stderr);
    return answer;
  };
  const end = async () => {
    if (exited === undefined) { child.stdin.end(); child.kill("SIGTERM"); }
    await gone;
    rmSync(base, { recursive: true, force: true });
  };
  const tally = Object.fromEntries(DECLINES.map((name) => [name, 0]));
  try {
    const ready = await ask({ op: "start", version: VERSION, socket, watch });
    // The fixture's own premise, checked: without this the screen's PROTECTIVE answers would be the account precaution.
    if (account !== null) assert.equal(ready.account, account, "the guard process is bound to this project's checkout account home (macOS: the account preload; no other platform can bind one in a test process, MR-570 (ii)). It reported: " + JSON.stringify([ready.account, ready.accountError]));
    else assert.equal(ready.account, null, "the no-account row's premise: the guard process has no checkout account home bound. It reported: " + JSON.stringify([ready.account, ready.accountError]));
  } catch (error) { await end(); throw error; }
  let legacy = 0;
  return {
    socketFolder: dir,
    send: (request) => ask({ op: "request", request }),
    raw: (text, frame = false) => ask({ op: "raw", text, frame }),
    countLegacy: () => { legacy += 1; },
    window: (ms) => ask({ op: "window", ms }),
    count: (reason) => { tally[reason] += 1; },
    end,
    /** The stop: the two in-process guards' own totals are this row's expected declines, each counted once; the listener's guard
     * counted nothing (MR-578); and nothing was answered or opened. Before MR-578 the second set of totals was the listener's
     * guard's (old F1, F2); the framed guard holds them now. decoded false: a row that sent no decoded-object request. */
    async finish(label, { decoded = true } = {}) {
      const stop = await ask({ op: "stop" });
      const sent = DECLINES.reduce((n, name) => n + tally[name], 0);
      const totals = "declines " + DECLINES.map((name) => name + "=" + tally[name]).join(" ") + " | withdrawals CHANGED_DURING_DECISION=0";
      if (!decoded) assert.deepEqual(stop.decodedShutdown.trimEnd().split("\n"), STOP_NOTHING, label + ", the decoded-object guard: it was given nothing in this row and counts nothing");
      for (const [which, text] of [...(decoded ? [["the decoded-object guard", stop.decodedShutdown]] : []), ["the framed guard (coldGuardFor(version, daemonEnv).dispatchFrame, in process)", stop.framedShutdown]]) {
        const [first, second, ...rest] = text.trimEnd().split("\n");
        // "0 opens, 0 warm" is fixed text of this edition's stop line (src/guard-handback.ts shutdown): the guard's own statement,
        // not an independent observation. The independent ones are the listener's cache counters and the recorded opens.
        assert.equal(first, "irontrellis-hook daemon: stopped (0 answered, " + (sent + legacy) + " sent to the hook; 0 opens, 0 warm)", label + ", " + which + ": every request was handed back once and none was answered");
        // The protective subsets (PRECAUTION, ROUTE_STOP) are local accounting inside PROTECTIVE (MR-539 addendum 06); the rows
        // below fix the five decline totals. A route stop would mean the engine settings differed, which no request here does.
        assert.equal(String(second).split(" | protective subset ")[0], totals, label + ", " + which + ": hand-back counts");
        assert.doesNotMatch(String(second), /ROUTE_STOP/, label + ", " + which + ": no request differed in its engine settings");
        assert.deepEqual(rest, legacy > 0 ? ["LEGACY_V1=" + legacy] : [], label + ", " + which + ": " + (legacy > 0 ? "the legacy version 1 lines of this row and no wall-clock diagnostic" : "no legacy version 1 line and no wall-clock diagnostic"));
        t?.diagnostic(label + ", " + which + ": " + second);
      }
      // MR-578: the listener's guard selected nothing, so its whole stop text is the two lines that count nothing: N = 0, the
      // five totals 0, no protective subset (so no ROUTE_STOP), no third line (no LEGACY_V1, no WALL_CLIP).
      assert.deepEqual(stop.listenerShutdown.trimEnd().split("\n"), STOP_NOTHING, label + ", the listener's guard (startDaemon): its stop text counts nothing");
      assert.doesNotMatch(stop.listenerShutdown, /ROUTE_STOP/, label + ", the listener's guard (startDaemon): no request differed in its engine settings");
      t?.diagnostic(label + ", the listener's guard (startDaemon): " + stop.listenerShutdown.trimEnd().split("\n")[1]);
      assert.deepEqual([stop.cache.opens, stop.cache.hits, stop.daemon.answered, stop.daemon.fallbacks], [0, 0, 0, 0], label + ": the listener's cache opened and reused nothing, and the listener answered and handed back nothing");
      return stop;
    },
  };
}

const engineEnv = () => Object.fromEntries(ENGINE_ENV.filter((n) => process.env[n] !== undefined).map((n) => [n, process.env[n]]));
const request = (p, payload) => guardRequest(VERSION, { cwd: p.dir, stdin: payload,
  env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: p.user, IRONTRELLIS_HOME: p.home, ...engineEnv() } });
// One request through the three entries. The decoded-object result (checkHandBack, as before) is selection only. The framed
// result is the same request as one line through a second guard's dispatchFrame under a listener's deadline: its selection is
// an answer and nothing else, and the bytes production encodes for it are the exact line of this exchange's decline (the
// assertion the socket leg made before MR-578, old E4, on the same fixture). The socket leg: the listener closes at once and
// sends nothing.
// "no open" and "no reused owner" are the listener's own cache counters (startDaemon's OwnerCache; before MR-573 they were
// read from a cache handed to answerRequest, which is the version 1 entry: see the LEGACY row).
async function expectDecline(guard, req, reason, label) {
  const { v, kind, id } = req;
  const seen = await guard.send(req);
  assert.equal(seen.threw, null, label + ": the selector threw");
  checkHandBack({ v, kind, id }, seen.decoded, "decline", reason, label + " (decoded request, coldGuardFor(version, daemonEnv).decline)");
  const line = handBackLine({ v: 2, kind: "decline", id, reason });
  assert.ok(Buffer.isBuffer(line), label + ": the expected reason is one of the five declared declines");
  assert.equal(line.toString("utf8"), declineBytes(id, reason), label + ": the exact bytes of this exchange's decline, written out");
  const framed = label + " (framed request, coldGuardFor(version, daemonEnv).dispatchFrame, in process)";
  assert.equal(seen.framed.threw, null, framed + ": the framed selector threw");
  assert.deepEqual(seen.framed.keys, ["answer"], framed + ": the selection is an answer and nothing else (no close, no legacy line): " + JSON.stringify(seen.framed) + "; the request was " + (Date.now() - req.startedAt) + " ms old when this was read");
  assert.deepEqual(seen.framed.answer, { v: 2, kind: "decline", id, reason }, framed + ": wrong exchange, outcome or reason");
  assert.equal(seen.framed.line, line.toString("utf8"), framed + ": the bytes production encodes for the answer (handBackLine) are this exchange's decline and nothing else");
  assert.ok(handBackLine(seen.framed.answer)?.equals(line), framed + ": the answer encodes, in this process too, to the exact line");
  assertClosedAtOnce(seen.wire, true, label);
  guard.count(reason);
  assertListenerCounters(seen, label);
  return seen;
}
// H9: a name can resolve to the signer. The independent no-name probes
// still distinguish cold from policy without changing the 21-call sequence.
const noPath = (p) => events["claude-code"].tool(p, "TodoRead", {});
const bash = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
const write = (p) => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" });
// Compare the contents too. Sizes and file presence alone miss a change to an existing spool or count.
// Keep the project's and daemon's operator records separate. Report digests rather than record contents.
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
function sideEffects(p) {
  const folder = dirname(p.history), prefix = basename(p.history) + ".refusals.";
  const files = fs.readdirSync(folder).filter((n) => n.startsWith(prefix)).sort();
  const records = (home) => digest(JSON.stringify(operatorLines({ home }).map((l) => l.raw)));
  return { history: digest(readFileSync(p.history)), refusals: files.map((n) => [n, digest(readFileSync(join(folder, n)))]),
    project: records(p.home), guard: records(OWN_HOME) };
}

test("S14 cold (Part B): decline unreadable input and a cold request before any decision or effect", GUARD_ROW, async (t) => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const guard = await startGuard(p, t);
  try {
    const before = sideEffects(p);
    await expectDecline(guard, request(p, "not json"), "MALFORMED_INPUT", "S14 input");
    assert.deepEqual(sideEffects(p), before);
    await expectDecline(guard, request(p, write(p)), "PROTECTIVE", "S14 unresolved name");
    assert.deepEqual(sideEffects(p), before);
    await expectDecline(guard, request(p, noPath(p)), "NO_VERIFIED_HANDLE", "S14 no path");
    assert.deepEqual(sideEffects(p), before);
    await guard.finish("S14");
    assert.deepEqual(sideEffects(p), before, "S14: unchanged after the guard stopped");
  } finally { await guard.end(); }
});

// UNFINISHED(U-0034) The resident case needs Core to bind a verified read to a handle.
// A warm-up cannot create that binding (H5). The separate fresh-owner component is not this exchange.
// Restore with an eligible guard. No effect through a turn before a matching written. The guard
// must claim once before recording. A duplicate or disconnect before that claim cancels recording.
// After the claim the guard completes one recording even if the client cannot receive done.
// Keep allow verdicts deferred with S14 until a written recording-intent rule is approved.
test.todo("S14 resident EXPECTED-RED (Core binding required): a delivered denial needs a matching written. Duplicate or disconnect before claim gives zero records, after claim one. Allow verdicts deferred pending an approved recording-intent rule. H10 resident counts deferred: 20 daemon answers and one fallback per client, plus the trusted resident answer and the engine comparison (mismatch hands back, match answers)");

// LEGACY, kept apart (MR-573 B-05-2): answerRequest is the old version 1 offline owner/cache measurement entry (src/daemon.ts
// MEASUREMENT_PROTOCOL). It is never the version 2 target, and nothing in this row is credit for S14 to S20. Before the rewrite
// every guard row of this file handed its version 2 request to answerRequest with a cache of its own and read "no open" and "no
// reused owner" from that cache. What that entry does with such a request at this head is all that is left to say about it here:
// it does not take it (its first check), opens nothing and reuses nothing. Its own rows are in daemon.test.mjs.
test("LEGACY version 1 measurement entry (answerRequest; not the version 2 target, no credit for S14 to S20): a version 2 request object is not taken, and nothing is opened or reused for it", UNIX, async () => {
  const cache = new OwnerCache();
  try {
    const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: OWN_HOME, IRONTRELLIS_HOME: OWN_HOME, ...engineEnv() };
    for (const [stdin, label] of [["not json", "input that is not JSON"], [{ session_id: "s1", cwd: OWN_HOME, hook_event_name: "PreToolUse", tool_name: "TodoRead", tool_input: {} }, "a tool call"]]) {
      const result = await answerRequest(cache, guardRequest(VERSION, { cwd: OWN_HOME, env, stdin }));
      assert.deepEqual(result, { fallback: "MALFORMED_REQUEST" }, "legacy version 1 entry, " + label + ": a version 2 request is not its request");
      assert.equal(cache.stats.opens, 0, "legacy version 1 entry, " + label + ": no open");
      assert.equal(cache.stats.hits, 0, "legacy version 1 entry, " + label + ": no reused owner");
    }
  } finally { cache.close(); }
});

test("S15 (Part B): protective rules first: a protective refusal is handed back with no digest and no open of the history (H3)", GUARD_ROW, async (t) => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const guard = await startGuard(p, t);
  try {
    // The guard process records every fs.openSync under the history's path, for the decoded-object call, the framed call and the
    // listener alike (one process): zero opens also shows the listener read nothing for the connection it closed.
    const { opened } = await expectDecline(guard, request(p, events["claude-code"].tool(p, "Write", { file_path: p.history, content: "" })), "PROTECTIVE", "S15");
    assert.equal(opened.length, 0, `S15: the guard read the history (its digest or its open) for a call the protective rules refuse: ${opened.length} opens of the history and its side files, first ${opened.slice(0, 3).map((x) => x.split("/").pop()).join(", ")}`);
    await guard.finish("S15");
  } finally { await guard.end(); }
});

test("S16 (Part B): no open on the caller's time (-04 H4, H5): with no verified handle the guard declines at once and opens nothing on the caller's time; the next event is not answered from a handle that was kept", GUARD_ROW, async (t) => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const guard = await startGuard(p, t);
  try {
    for (const which of ["first", "next"]) {
      await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S16 " + which);
    }
    await guard.finish("S16");
  } finally { await guard.end(); }
});

test("S17 (Part B): the guard keeps no handle from one event to the next (-04 H5: no), so a history swapped around an open can never be served from one; the swap stays as the proof to pass on the day reuse returns", GUARD_ROW, async (t) => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  // The files a fresh open trusts, as they are (F0) and after one more owner event (F1).
  const names = (h) => fs.readdirSync(join(h, "..")).filter((n) => n === h.split("/").pop() || n.startsWith(`${h.split("/").pop()}.`)).filter((n) => fs.statSync(join(h, "..", n)).isFile());
  const take = () => Object.fromEntries(names(p.history).map((n) => [n, readFileSync(join(p.history, "..", n))]));
  const put = (files) => { for (const n of names(p.history)) if (!(n in files)) rmSync(join(p.history, "..", n), { force: true }); for (const [n, b] of Object.entries(files)) writeFileSync(join(p.history, "..", n), b, { mode: 0o600 }); };
  const f0 = take();
  const owner = openLocalOwner({ historyFile: p.history, domain: p.config.domain, owner: p.config.owner, controller: p.config.controller, now: () => Date.now() });
  await owner.grant({ id: "grant:s17", to: p.config.agentId, actions: ["write-file"], resources: [`repo:${p.dir}`], expiresAt: Date.now() + 86_400_000 });
  owner.close?.();
  const f1 = take();
  put(f0);
  assert.ok(!f1[basename(p.history)].equals(f0[basename(p.history)]), "S17 fixture: F1 is the history one owner event past F0");
  // MR-573 B-05-2. Before, the swap was driven by a fingerprint seam of an OwnerCache handed to answerRequest: a coarse file clock
  // (identity never changes), and around the open a program of the same account put F1 in place and F0 back (the residue H5
  // names). That seam has no entry at this head: the version 2 guard takes no cache (coldGuardFor), and startDaemon gives its
  // listener no cache reference and takes no fingerprint. So the swap cannot be played against the guard; it is kept as the todo
  // below. What this row still shows is the cold half: three declines, nothing opened, nothing kept from one event to the next,
  // with the observation window for an asynchronous open, and F0 still in place at the end. A cold pass proves no positive binding.
  const guard = await startGuard(p, t);
  try {
    await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S17 first");
    await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S17 immediate");
    // The window of the original row (30 s while nothing was opened), kept: on the listener's cache and the recorded opens.
    await guard.window(30_000);
    await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S17 settled third call");
    await guard.finish("S17");
    assert.deepEqual(Object.keys(take()).sort(), Object.keys(f0).sort(), "S17: the trusted files are F0's set");
    for (const [n, bytes] of Object.entries(take())) assert.ok(bytes.equals(f0[n]), "S17: " + n + " is F0's, byte for byte (the guard changed nothing)");
  } finally { await guard.end(); }
});
test.todo("S17 swap (Part B) NO ENTRY AT THIS HEAD: a history swapped around an open (F1 put in place and F0 put back between the reuse check and the re-check, under a frozen identity) is never served from a kept handle. The row's fingerprint seam belonged to the OwnerCache of the version 1 entry (answerRequest); the version 2 guard takes no cache and startDaemon takes no fingerprint. Restore with the day reuse returns (design 04 S17, H5)");

test("S18 (Part B), the guard's half: client and guard of one version, or hand back: a request of another version, or with none, is handed back (H7)", GUARD_ROW, async (t) => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const guard = await startGuard(p, t);
  try {
    await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S18 matching build");
    const other = request(p, bash(p));
    other.clientVersion = "0.0.0-other";
    await expectDecline(guard, other, "CLIENT_VERSION", "S18 other build");
    const missing = request(p, bash(p));
    delete missing.clientVersion;
    await expectDecline(guard, missing, "CLIENT_VERSION", "S18 missing build");
    await guard.finish("S18");
  } finally { await guard.end(); }
});

// MR-578 addendum (c): one small row that needs no account, so the socket claim has a row that also runs on Linux (the guard rows
// above are named skips there, MR-582 addendum 4). The premise is a listener that started (startDaemon in the guard process answered the start). Five
// connections: nothing sent; one byte; a complete version 2 request line; a complete version 1 request line; text that is not
// JSON. Each is closed at once with zero bytes, whatever was sent. The contrast, in the same guard process: the same complete
// lines given to the framed guard in process DO select (a decline line, the fixed version 1 line), so the silence on the socket
// is the listener's, not a fault of the bytes. The requests here stop before the account lookup (another build; input that is
// not JSON), so they select the same on every platform. Not a moved assertion: new with MR-578.
test("public listener (MR-578): every connection is closed at once without a reply and nothing is recorded; no account needed, so this row also runs on Linux", { ...UNIX, timeout: 120_000 }, async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "s1g-pl-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), work = join(root, "work");
  mkdirSync(home); mkdirSync(work);
  const env = { ...process.env, NO_COLOR: "1", ...homeEnv(home), IRONTRELLIS_HOME: OWN_HOME };
  const guard = await startGuardProcess({ env, cwd: work, watch: root, account: null }, t);
  const tree = (dir) => fs.readdirSync(dir, { recursive: true }).map(String).sort();
  const state = () => ({ records: digest(JSON.stringify(operatorLines({ home: OWN_HOME }).map((l) => l.raw))), home: tree(home), work: tree(work), socketFolder: tree(guard.socketFolder) });
  try {
    const before = state();
    assert.deepEqual(before.socketFolder, ["g.sock"], "the premise: the listener started and its socket is the only file of its folder");
    const make = (stdin) => guardRequest(VERSION, { cwd: work, stdin, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: home, IRONTRELLIS_HOME: OWN_HOME, ...engineEnv() } });
    const malformed = make("not json");
    const other = { ...make(events["claude-code"].tool({ dir: work }, "TodoRead", {})), clientVersion: "0.0.0-other" };
    const v1 = { v: 1, protocol: "claude-code", event: "PreToolUse", stdin: "{}", env: { PATH: "/usr/bin:/bin", HOME: home }, cwd: work };
    const lineOf = (o) => JSON.stringify(o) + "\n";
    const cases = [
      ["nothing sent", null, null],
      ["one byte", "x", null],
      ["a version 2 request of this build, input that is not JSON", lineOf(malformed), { decline: [malformed.id, "MALFORMED_INPUT"] }],
      ["a version 2 request of another build", lineOf(other), { decline: [other.id, "CLIENT_VERSION"] }],
      ["a version 1 request", lineOf(v1), { legacy: true }],
      ["text that is not JSON", "not json\n", { close: "FRAME_FORMAT" }],
    ];
    for (const [what, text, inProcess] of cases) {
      const label = "public listener, " + what;
      const seen = await guard.raw(text, inProcess !== null);
      assertClosedAtOnce(seen.wire, text !== null, label);
      assertListenerCounters(seen, label);
      assert.deepEqual(seen.opened, [], label + ": the guard process opened no file under the row's folder");
      assert.deepEqual(state(), before, label + ": nothing was recorded or written");
      // The contrast: the same bytes, in process.
      if (inProcess === null) continue;
      const framed = label + " (the same bytes to the framed guard, in process)";
      assert.equal(seen.framed.threw, null, framed + ": the framed selector threw");
      if (inProcess.decline) {
        const [id, reason] = inProcess.decline;
        assert.deepEqual([seen.framed.keys, seen.framed.answer, seen.framed.line], [["answer"], { v: 2, kind: "decline", id, reason }, declineBytes(id, reason)], framed + ": a decline, with its exact line");
        assert.ok(handBackLine({ v: 2, kind: "decline", id, reason })?.equals(Buffer.from(declineBytes(id, reason))), framed + ": the line written out is production's");
        guard.count(reason);
      } else if (inProcess.legacy) {
        assert.deepEqual([seen.framed.keys, seen.framed.legacy, seen.framed.closeAfterReply], [["closeAfterReply", "legacy"], '{"fallback":"CLIENT_VERSION"}\n', true], framed + ": the fixed version 1 line");
        guard.countLegacy();
      } else {
        assert.deepEqual([seen.framed.keys, seen.framed.close], [["close"], inProcess.close], framed + ": closed for its form, no answer");
      }
    }
    await guard.finish("public listener", { decoded: false });
    assert.deepEqual(state(), { ...before, socketFolder: [] }, "public listener: nothing recorded after the stop, and the socket is removed");
  } finally { await guard.end(); }
});

// S18's other half is the client's: after sending, it must have sent its own version. Same class as S19 and S38 (below).
test("S18 (Part B), the client's half, UNEXERCISED PUBLIC CLIENT OBLIGATION: the client sends its own version (H7)", CLIENT_ROW, async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const seen = await clientAgainst(p, (line, socket) => {
    const { id } = JSON.parse(line);
    socket.end(JSON.stringify({ v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" }) + "\n");
  }, write(p));
  assert.deepEqual(seen.exchange, { connections: 1, extraBytes: false });
  checkV2Request(seen.request, VERSION, seen.t0, seen.t0 + seen.ms, "S18 client");
});

/** A socket server in the guard's place, under directories only this user can write (the client's trust rule); runs the client once. */
async function clientAgainst(p, serve, payload, limitMs = 30_000) {
  let base = tracked(mkdtempSync(process.platform === "linux" ? "/tmp/s1g-" : join(tmpdir(), "s1g-")));
  if (base.length > 80) { rmSync(base, { recursive: true, force: true }); base = tracked(mkdtempSync("/tmp/s1g-")); }
  const dir = join(base, "run");
  mkdirSync(dir, { mode: 0o700 });
  const socket = join(dir, "s.sock");
  let requestLine;
  const exchange = { connections: 0, extraBytes: false };
  const server = createServer((s) => {
    const first = ++exchange.connections === 1;
    s.on("error", () => undefined);
    if (!first) { s.end(); return; }
    let text = "";
    s.setEncoding("utf8");
    s.on("data", (d) => {
      if (requestLine !== undefined) { exchange.extraBytes = true; return; }
      text += d;
      const end = text.indexOf("\n");
      if (end < 0) return;
      requestLine = text.slice(0, end);
      exchange.extraBytes = end + 1 !== text.length;
      serve(requestLine, s);
    });
  });
  await new Promise((ok) => server.listen(socket, ok));
  fs.chmodSync(socket, 0o600);
  const effects = sideEffects(p), lines = operatorLines(p).map((l) => digest(JSON.stringify(l.raw)));
  const before = processes(p), t0 = Date.now(), mono = performance.now();
  try {
    const r = await new Promise((ok) => {
      const child = spawn(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { cwd: p.dir, env: envOf(p, { IRONTRELLISD_SOCKET: socket }), stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "", stderr = "";
      child.stdout.on("data", (d) => { stdout += d; }); child.stderr.on("data", (d) => { stderr += d; });
      child.stdin.end(JSON.stringify(payload));
      const bound = setTimeout(() => child.kill("SIGKILL"), limitMs);
      child.on("close", (code, signal) => { clearTimeout(bound); ok({ pid: child.pid, code, signal, stdout, stderr, ms: performance.now() - mono }); });
    });
    return { ...r, before, effects, lines, exchange, t0, request: requestLine === undefined ? {} : JSON.parse(requestLine) };
  } finally { await new Promise((ok) => server.close(ok)); rmSync(base, { recursive: true, force: true }); }
}

// MR-573 B-05-2, retained evidence, and NOT S19 or S38 evidence: what the public Node client does at this head. launchClient
// (hook-launch.mjs) answers a public client host call with the unverified-entry refusal before any selection or transport
// (MR-570), so the socket server in the guard's place sees no connection and no byte. This row holds that refusal and the
// no-contact observation. It says nothing about a client after sending: that is S19, S38 and S18's client half, below and above.
test("public Node client at this head (MR-570; retained evidence, not S19 or S38): the host call is refused before selection, with the fixed unverified-entry refusal, and the guard's socket sees no connection", SESSION_ROW, async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  let served = 0;
  const seen = await clientAgainst(p, () => { served += 1; }, write(p));
  await settle(p);
  assert.deepEqual([served, seen.exchange, seen.request], [0, { connections: 0, extraBytes: false }, {}], "no contact: no connection to the guard's socket and no request line");
  assert.equal(seen.signal, null, "the client ended by itself");
  assert.equal(seen.code, 2, "the refusal's exit code for a tool event: " + seen.stderr);
  assert.match(seen.stderr, /could not verify this project's hook configuration/, "the reason on the same reply");
  assert.deepEqual({ stdout: seen.stdout, stderr: seen.stderr, code: seen.code }, emitted(PROTOCOLS["claude-code"].replyError(ACCOUNT_REFUSAL, true)), "the fixed unverified-entry refusal (src/guard-entry.ts ACCOUNT_REFUSAL) in Claude Code's own blocking form, whole and alone");
  const after = sideEffects(p);
  assert.equal(after.history, seen.effects.history, "unchanged history");
  assert.deepEqual(after.refusals, seen.effects.refusals, "unchanged refusal files");
  assert.equal(after.guard, seen.effects.guard, "unchanged guard operator log");
});

test("S19 (Part B): a guard that replies after two seconds (-04 H8): the client takes no late reply; its request was sent, so the guard may hold a verdict: the client refuses and does not run the hook; the request carries the client's start time", S19_ROW, async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const late = { stdout: "", stderr: "S19 a late reply\n", exitCode: 0 };
  // Use a complete v2 verdict in both cases. Otherwise a v2 client could reject the old reply shape
  // immediately and still appear to observe the timer. The same bytes on time must be delivered.
  // MR-539 addendum 17: the line names its formatter and the digest is bound to it. This fake reply is not a denial,
  // and no product site fixes the kind of a non-denial. It stands for an ordinary tool reply, so the line says replyTool.
  const verdict = (line) => verdictLine(JSON.parse(line).id, "replyTool", late, false).toString();
  const timely = await clientAgainst(p, (line, socket) => socket.end(verdict(line)), write(p));
  checkV2Request(timely.request, VERSION, timely.t0, timely.t0 + timely.ms, "S19 on time");
  assert.deepEqual([timely.signal, timely.code, timely.stdout, timely.stderr], [null, late.exitCode, late.stdout, late.stderr]);
  assert.deepEqual(timely.exchange, { connections: 1, extraBytes: false });
  let sentLate = false;
  const seen = await clientAgainst(p, (line, socket) => {
    const message = verdict(line);
    const timer = setTimeout(() => { sentLate = true; socket.end(message); }, 5_000);
    socket.on("close", () => clearTimeout(timer));
  }, write(p));
  assert.equal(sentLate, false, "S19: client left before the late send");
  assert.notEqual(timely.request.id, seen.request.id, "S19: separate exchanges");
  assert.doesNotMatch(seen.stderr, /S19 a late reply/, `S19: the client took a reply that came after two seconds (H8; today it waits 15 s): exit ${seen.code}`);
  await checkAmbiguous(p, seen, "S19");
});

test("S20 (Part B): a history whose witness policy asks for a check at every open (requireOnOpen) is declined, both events (-03 H6: in scope, red today)", { ...GUARD_ROW, timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "s20-witness" });
  t.after(() => w.close());
  const p = newProject({ allow: "run-shell" });
  const owner = openLocalOwner({ historyFile: p.history, domain: p.config.domain, owner: p.config.owner, controller: p.config.controller, now: () => Date.now() });
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  owner.close?.();
  // Keep this process available to serve the fixture while the session starts.
  const start = await startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p)).done;
  assert.equal(start.code, 0, "S20: session setup completed");
  await settle(p);
  const policy = JSON.parse(readFileSync(`${p.history}.witness.json`, "utf8"));
  writeFileSync(`${p.history}.witness.json`, JSON.stringify({ ...policy, policy: { ...policy.policy, requireOnOpen: true, cacheMs: 0 } }), { mode: 0o600 });
  const guard = await startGuard(p, t);
  try {
    // The policy file is present on both calls. A generic build mismatch or a deferred reply cannot pass.
    // S42 separately counts actual witness contacts and distinguishes the other policy sources.
    for (const which of ["first", "next"]) {
      await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S20 unresolved name " + which);
      await expectDecline(guard, request(p, noPath(p)), "WITNESS_POLICY", "S20 no path " + which);
    }
    // Keep the policy and unresolved-name checks above. Reuse S15's protective example.
    const protective = events["claude-code"].tool(p, "Write", { file_path: p.history, content: "" });
    const before = sideEffects(p);
    for (const [req, reason, label] of policyPrecedence(payload => request(p, payload), protective)) {
      await expectDecline(guard, req, reason, "S20 H9 " + label);
      assert.deepEqual(sideEffects(p), before, "S20 H9 " + label + ": no recording");
    }
    await expectDecline(guard, request(p, bash(p)), "PROTECTIVE", "S20 unresolved name remains precautionary");
    await expectDecline(guard, request(p, noPath(p)), "WITNESS_POLICY", "S20 policy remains visible");
    assert.deepEqual(sideEffects(p), before, "S20 H9 ordinary decline: no recording");
    await guard.finish("S20");
    assert.deepEqual(sideEffects(p), before, "S20: unchanged after the guard stopped");
  } finally { await guard.end(); }
});

test("S38 (Part B): -04 H8: a guard that sends one byte a second: the client refuses after its single two-second budget and no hook answers", { ...CLIENT_ROW, timeout: 60_000 }, async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const timers = [];
  let seen;
  try {
    seen = await clientAgainst(p, (line, socket) => { const t = setInterval(() => { try { socket.write(" "); } catch { /* gone */ } }, 1_000); timers.push(t); socket.on("close", () => clearInterval(t)); socket.on("error", () => clearInterval(t)); }, write(p), 15_000);
  } finally { for (const t of timers) clearInterval(t); }
  assert.notEqual(seen.signal, "SIGKILL", "S38: the client was still waiting on a guard that sends one byte a second after 15 s and was ended by the test (H8: it gives up two seconds after its own start)");
  await checkAmbiguous(p, seen, "S38");
});

// H8: a local refusal can start its own diagnostic helper. It cannot start a second hook.
// Use the same client timer and outer observation slack as S43.
async function checkAmbiguous(p, r, label) {
  await settle(p);
  checkV2Request(r.request, VERSION, r.t0, r.t0 + r.ms, label);
  assert.equal(r.signal, null, label + ": client must exit normally");
  assert.equal(frontReason(r), "HOOK_NO_ANSWER", label + ": refusal belongs to the client");
  assert.match(r.stderr, /the guard gave no answer that counts/, label + ": the guard-specific reason");
  assert.equal(r.code, 2, label + ": refusal on ambiguity");
  assertHostBlockingForm("claude-code", r, label);
  assert.deepEqual(r.exchange, { connections: 1, extraBytes: false }, label + ": one request and no follow-up");
  const after = sideEffects(p);
  assert.equal(after.history, r.effects.history, label + ": unchanged history");
  assert.deepEqual(after.refusals, r.effects.refusals, label + ": unchanged refusal files");
  assert.equal(after.guard, r.effects.guard, label + ": unchanged guard operator log");
  // Operator files can be enumerated in a different order. Subtract the original multiset.
  const lines = operatorLines(p).map((l) => JSON.stringify(l.raw));
  for (const hash of r.lines) {
    const index = lines.findIndex((line) => digest(line) === hash);
    assert.notEqual(index, -1, label + ": missing existing operator line");
    lines.splice(index, 1);
  }
  assert.equal(lines.length, 1, label + ": exactly one diagnostic");
  assert.ok(lines[0].includes("HOOK_NO_ANSWER"), label + ": own refusal line");
  assert.ok(r.ms >= 1_900, label + ": premature refusal, ms " + r.ms);
  assert.ok(r.ms < 2_000 + 1_500, label + ": exceeded decision timer plus observer slack, ms " + r.ms);
  checkClientOnly(r.before, processes(p), r.pid, process.pid, label);
}