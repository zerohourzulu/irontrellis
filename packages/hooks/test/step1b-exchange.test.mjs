/**
 * Item 17, step 1 (1.0.0-rc.4), Part B: S43, the messages between the guard's client and the guard,
 * exchange version 2 (STEP-1-DESIGN-04-NOTES.md section 4, with Astra's clarifications of 20261212T113231Z section 2 and the
 * architect's confirmation: the client's timer is TWO SECONDS from the client's own start to the complete decision, delivery
 * under the original host budget, the done wait clipped to the allowance; the fifth HOOK_NO_ANSWER cause, "the guard gave no
 * answer that counts", for the guard's route only). A fake guard in this test speaks version 2 on the client's socket; the
 * client under test is bin/irontrellis-hook-client.mjs. RED on 1.0.0-rc.3.1 and on Part A by design: today's client speaks
 * version 1 (one request line, one reply line) and runs the hook whenever the guard gives no answer.
 * The proposed reply bytes are pinned independently in support/step1b-reply-vectors.json.
 */
import { checkClientOnly, checkV2Request } from "./support/step1b-observations.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "./support/spawn-guard.mjs";
import { verdictLine, verdictSha256 } from "./support/step1b-reply.mjs";
import { chmodSync, mkdirSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertHostBlockingForm, envOf, events, frontReason, newProject, operatorLines, processes, settle, sleep, startSession } from "./support/step1-harness.mjs";

// MR-582 addendum 4 (Coordinator). Every row here starts a session through the seamed hook (startSession). The live seam gives
// a hook process an account home only where one can be bound, and one can be bound on macOS only (7b0573c2: Core's testRoot;
// an unbound read throws), so on Linux each row would stop at the session start and never reach its own subject. There the
// rows are named skips: not passes and not todo. On macOS the step-1 harness binds a private checkout account home for each
// project (support/step1-harness.mjs newProject and envOf), and the rows run as before, with their todo notes.
const LINUX_NOT_RUNNABLE = "not runnable at this head on Linux: the checkout account seam binds a home on darwin only (7b0573c2); MR-582 addendum 4; runs in the Mac H series";
const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path" : process.platform === "linux" ? LINUX_NOT_RUNNABLE : false };
const CLIENT = resolve(fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url)));
const CLIENT_TIMER_MS = 2_000, ALLOWANCE_MS = 250, SLACK_MS = 1_500;
const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
const DENY = { stdout: "", stderr: "\nIronTrellis · DENY: s43 guard verdict (FAKE_GUARD)\n", exitCode: 2 };
// MR-539 addendum 17. DENY is a completed tool decision (protocol.replyTool), the only kind a client may deliver.
// The line names that formatter and carries the digest bound to it. written repeats the same bound digest.
const DENY_KIND = "replyTool";
const shaOf = (reply) => verdictSha256(DENY_KIND, reply);
const verdictOf = (id) => verdictLine(id, DENY_KIND, DENY, true).toString();

/** A fake guard of exchange version 2 on a private socket; \`script(request, socket, log)\` plays one case. */
async function fakeGuard(p, script) {
  const dir = join(p.root, "gd");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const path = join(dir, "g.sock");
  const log = { requests: [], received: [], closedAt: undefined, t0: undefined };
  const server = createServer((socket) => {
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("error", () => undefined);
    socket.on("close", () => { log.closedAt = performance.now(); });
    socket.on("data", (d) => {
      buffer += d;
      for (let at = buffer.indexOf("\n"); at >= 0; at = buffer.indexOf("\n")) {
        const line = buffer.slice(0, at); buffer = buffer.slice(at + 1);
        let m; try { m = JSON.parse(line); } catch { m = { unreadable: line }; }
        if (log.requests.length === 0) { log.requests.push(m); void script(m, socket, log); } else log.received.push({ ...m, at: performance.now() });
      }
    });
  });
  await new Promise((ok) => server.listen(path, ok));
  return { path, log, close: () => new Promise((ok) => server.close(ok)) };
}
/** The client run as a host runs a hook, timed from before its start. */
function runClient(p, socketPath) {
  const before = processes(p), start = Date.now();
  const t0 = performance.now();
  const child = spawn(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { cwd: p.dir, env: envOf(p, { IRONTRELLISD_SOCKET: socketPath }), stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => { stdout += d; }); child.stderr.on("data", (d) => { stderr += d; });
  child.stdin.end(JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" })));
  return new Promise((done) => child.on("close", (code) => done({ before, pid: child.pid, start, end: Date.now(), code, stdout, stderr, exitAt: performance.now(), exitMs: performance.now() - t0, t0 })));
}
function assertRequest(log, r, what) {
  assert.equal(log.requests.length, 1, what + ": expected one request");
  return checkV2Request(log.requests[0], VERSION, r.start, r.end, what);
}
// MR-581 M1 (addendum 68; KNOWN-ISSUES-r4 entry 145, approved under L1(c)): each note names the entry and its own outcome.
const S43_TODO = Object.freeze({
  1: "See KNOWN-ISSUES-r4 entry 145. A lost denial cannot be observed because the client refuses before sending. Restore this case before enabling the client.",
  2: "See KNOWN-ISSUES-r4 entry 145. A lost write confirmation cannot be observed because the client refuses before sending. Restore this case before enabling the client.",
  3: "See KNOWN-ISSUES-r4 entry 145. A late reply cannot be observed because the client refuses before sending. Restore this case before enabling the client.",
});
const frontLines = (p) => operatorLines(p).filter((l) => JSON.stringify(l.raw).includes("HOOK_NO_ANSWER"));

test("S43 (Part B) case 1: a denial lost on the way to the client: the guard sent a verdict the client never has whole: the client refuses (HOOK_NO_ANSWER, the host's blocking form) by two seconds from its start, sends no written, runs no hook; the guard writes nothing; the one trace is the line of the refusal", { ...POSIX, todo: S43_TODO[1], timeout: 120_000 }, async () => {
  const p = newProject();
  startSession(p);
  const history = readFileSync(p.history);
  const guard = await fakeGuard(p, async (m, socket) => {
    const line = verdictOf(m.id);
    socket.write(line.slice(0, Math.floor(line.length / 2))); // the rest never comes
  });
  let r;
  try { r = await runClient(p, guard.path); } finally { await guard.close(); }
  await settle(p);
  assertRequest(guard.log, r, "S43 (1)");
  assert.equal(frontReason(r), "HOOK_NO_ANSWER", "S43 (1): the client refuses: " + r.stdout + r.stderr);
  assertHostBlockingForm("claude-code", r, "S43 (1)");
  assert.match(r.stderr, /the guard gave no answer that counts/, "S43 (1): the guard-specific reason");
  assert.ok(r.exitMs < CLIENT_TIMER_MS + SLACK_MS, "S43 (1): by the client's two seconds: " + Math.round(r.exitMs) + " ms");
  assert.deepEqual(guard.log.received, [], "S43 (1): no written or additional message");
  checkClientOnly(r.before, processes(p), r.pid, process.pid, "S43 (1)", 1);
  assert.deepEqual(readFileSync(p.history), history, "S43 (1): nothing in the history");
  assert.equal(frontLines(p).length, 1, "S43 (1): one line, the refusal's own (L10)");
});

test("S43 (Part B) case 2: a written that is lost: the client delivered the guard's denial and sent written once with the exchange's id and the reply's sha256; the guard never acts on it: the host has the guard's denial byte for byte; the client leaves within the allowance; no hook, no helper, no record, no line", { ...POSIX, todo: S43_TODO[2], timeout: 120_000 }, async () => {
  const p = newProject();
  startSession(p);
  const history = readFileSync(p.history);
  const guard = await fakeGuard(p, async (m, socket) => {
    socket.write(verdictOf(m.id));
  });
  let r;
  try { r = await runClient(p, guard.path); } finally { await guard.close(); }
  await settle(p);
  const m = assertRequest(guard.log, r, "S43 (2)");
  assert.deepEqual({ stdout: r.stdout, stderr: r.stderr, code: r.code }, { stdout: DENY.stdout, stderr: DENY.stderr, code: DENY.exitCode }, "S43 (2): the host has the guard's denial, byte for byte");
  const written = guard.log.received.filter((x) => x.kind === "written");
  assert.equal(written.length, 1, "S43 (2): written, sent once");
  assert.deepEqual([written[0].v, written[0].id, written[0].sha256], [2, m.id, shaOf(DENY)], "S43 (2): with the exchange's id and the reply's sha256");
  assert.ok(r.exitAt - written[0].at < ALLOWANCE_MS + SLACK_MS, "S43 (2): the client leaves within the allowance after written: " + Math.round(r.exitAt - written[0].at) + " ms");
  checkClientOnly(r.before, processes(p), r.pid, process.pid, "S43 (2)", 0);
  assert.equal(guard.log.received.length, 1, "S43 (2): no second request or extra message");
  assert.deepEqual(readFileSync(p.history), history, "S43 (2): no record");
  assert.equal(operatorLines(p).length, 0, "S43 (2): no line");
});

test("S43 (Part B) case 3: a reply of the guard that comes late (after the client's two seconds): the client has refused and closed; the guard's verdict finds the connection closed; no hook; the one trace is the line of the refusal", { ...POSIX, todo: S43_TODO[3], timeout: 120_000 }, async () => {
  const p = newProject();
  startSession(p);
  const history = readFileSync(p.history);
  let lateWrite;
  const guard = await fakeGuard(p, async (m, socket) => {
    await sleep(CLIENT_TIMER_MS + 1_000);
    lateWrite = await new Promise((ok) => { if (socket.destroyed || !socket.writable) return ok("closed"); socket.write(verdictOf(m.id), (e) => ok(e ? "failed" : "written")); });
  });
  let r;
  try { r = await runClient(p, guard.path); await sleep(CLIENT_TIMER_MS + 1_500); } finally { await guard.close(); }
  await settle(p);
  assertRequest(guard.log, r, "S43 (3)");
  assert.equal(frontReason(r), "HOOK_NO_ANSWER", "S43 (3): the client refuses: " + r.stdout + r.stderr);
  assertHostBlockingForm("claude-code", r, "S43 (3)");
  assert.match(r.stderr, /the guard gave no answer that counts/, "S43 (3): the guard-specific reason");
  assert.ok(r.exitMs < CLIENT_TIMER_MS + SLACK_MS, "S43 (3): by the client's two seconds: " + Math.round(r.exitMs) + " ms");
  assert.ok(guard.log.closedAt !== undefined && guard.log.closedAt < r.exitAt + SLACK_MS, "S43 (3): the client closed the connection when it refused");
  assert.deepEqual(guard.log.received, [], "S43 (3): no written or additional message");
  assert.notEqual(lateWrite, "written", "S43 (3): the late verdict finds the connection closed");
  checkClientOnly(r.before, processes(p), r.pid, process.pid, "S43 (3)", 1);
  assert.deepEqual(readFileSync(p.history), history, "S43 (3): nothing in the history");
  assert.equal(frontLines(p).length, 1, "S43 (3): one line, the refusal's own (L10)");
});
