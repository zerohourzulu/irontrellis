/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-04.md, sha256 c8bf67da...): the worker, its handshake (2.2), its reply (L3), a lost
 * word (L4, L5), and the request to stop (L6). RED on 1.0.0-rc.3.1 by design: today there is no front and no worker (the hook is
 * one process, and the worker word --worker=<pid>.<nonce> means nothing to it). Each test names its design id (S5, S9, S22,
 * S23, S31, S32). The worker's misbehaviours are support/step1-process-preload.mjs's STEP1_WORKER_MODE: they act only in a
 * process that carries the worker word, at its first open of the history (after its handshake) unless the mode says otherwise.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "./support/spawn-guard.mjs";
import { closeSync, existsSync, openSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { openLocalOwner } from "@ramex-labs/irontrellis"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";
import {
  BIN, LIMIT_MS, START_MARGIN_MS, alive, answerWithin, assertWorkerStarted, envOf, events, eventsOf, callPair, measuredWorkers, frontReason, held, isAllowed, newProject,
  operatorLines, processes, releaseAndSettle, runSync, settle, sleep, slots, startHook, startSession, unrelease, waitHeld, workers,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const LIMIT = LIMIT_MS["claude-code"].tool;
const DRIVER = fileURLToPath(new URL("./support/step1-counts-driver.mjs", import.meta.url));
const TEMPLATE = "file:" + "$" + "{file_path}";
const bash = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
const write = (p) => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" });
const refusals = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED");
/** What a tool call's effects leave beside the history: the history's bytes, the spool, the rate-limit files, the operator lines. */
const effects = (p) => ({
  history: readFileSync(p.history).length,
  spool: existsSync(`${p.history}.refusals.spool`) ? readFileSync(`${p.history}.refusals.spool`, "utf8") : null,
  bucket: existsSync(`${p.history}.refusals.bucket`) ? readFileSync(`${p.history}.refusals.bucket`).length : null,
  rateLimited: existsSync(`${p.history}.refusals.ratelimited`) ? readFileSync(`${p.history}.refusals.ratelimited`, "utf8") : null,
  operatorLines: operatorLines(p).length,
});

test("S5 (Part A): the front gone before \"written\" (after a good handshake): the worker writes nothing (no record, no count, no spool entry, no operator line) and its exit code is the blocking one, never 0", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" }); // Write is not granted: the ordinary answer records a DENY
  startSession(p);
  const before = effects(p);
  const handle = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_HOLD: "history-open" } });
  try {
    const [h] = await waitHeld(p, 30_000, "the history's open");
    assert.ok(h.worker, "S5: the process held in the history's open carries no worker word: there is no front to lose (design 2.1, L5); today the hook is one process");
    handle.child.kill("SIGKILL"); // the front is gone
    await handle.done;
  } finally { await releaseAndSettle(p); await handle.done; }
  const { worker: w } = callPair(p, handle);
  assert.ok(w.ended !== undefined, "S5: the worker ended by itself");
  assert.equal(w.ended.code, 2, "S5: a worker whose front is gone exits with the blocking exit code, never 0 (L5)");
  assert.deepEqual(effects(p), before, "S5: no record, no count, no spool entry, no operator line (L5)");
});

// ---------------------------------------------------------------- S9 (-04 L3)
// Each a refusal by the front before any commitment: HOOK_NO_ANSWER ("the worker's reply could not be read", or the worker's
// end with no valid reply), and a printed allow is never passed on. Astra 20261215T045525Z: where what follows the reply is the
// case, the order is made explicit (the preload's STEP1_FRONT_FRAMES=one-read): the front's receiver is handed the reply and what
// follows it in ONE event, while it is waiting. A fixture that only writes the reply twice does not say when the front saw the
// second copy: after the commitment that copy changes nothing (below), and during the delivery it is the next test's case.
/** The preload's notes of STEP1_FRONT_FRAMES: the order in which the front's receiver was handed the worker's bytes. */
function frontFrames(p) {
  const names = readdirSync(p.s1).filter((n) => n.startsWith("front-frames."));
  assert.equal(names.length, 1, `the preload noted the order of one front: ${JSON.stringify(names)}`);
  return JSON.parse(readFileSync(join(p.s1, names[0]), "utf8"));
}
const ONE_READ = { STEP1_FRONT_FRAMES: "one-read" };
const S9_REFUSED = [
  ["stdout-answer", "a worker that prints an allow on its own standard output instead of the frame"],
  ["frame-malformed", "a malformed frame"],
  ["frame-cut", "a frame cut in half (then the worker is ended)"],
  ["frame-oversized", "a frame over the bound (32 MiB; the bound is 64 KiB)"],
  ["frame-other-version", "a frame of another version (the field v moved by one)"],
  ["frame-short", "a short write of the worker (half the frame, and the worker sees the short count)"],
  ["frame-trailing", "bytes after the reply (handed to the front in one read with the reply, while it waits)", ONE_READ],
  ["frame-second-reply", "a second reply before the commitment (handed to the front in one read with the reply, while it waits)", ONE_READ],
];
test("S9 (Part A): frames (-04 L3): a printed answer, a malformed, cut, oversized or other-version frame, a short write, bytes after the reply and a second reply before the commitment are each a refusal by the front (HOOK_NO_ANSWER); a frame in several reads is read rightly; a second reply after the commitment and a reply after the limit make no second answer", withLinuxAccountSkip({ ...POSIX, timeout: 600_000 }), async () => {
  for (const [mode, what, order] of S9_REFUSED) {
    const p = newProject();
    startSession(p);
    const handle = startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: mode, ...(order ?? {}) } });
    let r;
    try { r = await answerWithin(handle, LIMIT + START_MARGIN_MS); } finally { await releaseAndSettle(p); await handle.done; }
    assertWorkerStarted(p, `S9 (${what})`);
    assert.ok(r !== undefined, `S9 (${what}): no answer within the limit`);
    assert.ok(!isAllowed("claude-code", r), `S9 (${what}): a granted call was let through: the front took something other than one complete, valid frame for an answer (L3): ${r.stdout}${r.stderr}`);
    assert.equal(r.code, 2, `S9 (${what}): the blocking exit code: ${r.stderr}`);
    assert.equal(frontReason(r), "HOOK_NO_ANSWER", `S9 (${what}): L3's reason: ${r.stderr}`);
    assert.match(r.stderr, /HOOK_NO_ANSWER/, `S9 (${what}): the reason is on stderr`);
    assert.doesNotMatch(r.stdout, /printed, not framed/, `S9 (${what}): the worker's own standard output is never taken for the answer (L3)`);
    if (mode === "frame-other-version") assert.equal(existsSync(`${p.s1}/frame-format-unknown`), false, "S9: the preload found no field v in the reply frame");
    if (order !== undefined) {
      const { events: seen } = frontFrames(p);
      assert.deepEqual(seen.map((e) => [e.what, e.deliveryHeld, e.afterWritten]), [["reply-and-after", false, false]], `S9 (${what}): the order: one event, the reply and what follows it, before any delivery and before "written": ${JSON.stringify(seen)}`);
    }
  }
  // One frame in several reads: read rightly (the granted call's own answer).
  const q = newProject();
  startSession(q);
  const split = await (startHook(q, "claude-code", "PreToolUse", bash(q), { env: { STEP1_WORKER_MODE: "frame-split" } })).done;
  await settle(q);
  assertWorkerStarted(q, "S9 (a frame in two reads)");
  assert.ok(isAllowed("claude-code", split), `S9: a frame that comes in two reads is read rightly: ${split.stderr}`);
  // A second reply after the commitment (in place of "done"): no second answer. The worker writes it only after its fitting
  // "written" (the front sends that after the commitment, L4 point 4), and the preload notes that the front's receiver was handed
  // it after "written" (STEP1_FRONT_FRAMES=observe): the order is the protocol's, and it is checked.
  const s = newProject({ allow: "run-shell" });
  startSession(s);
  const after = await (startHook(s, "claude-code", "PreToolUse", write(s), { env: { STEP1_WORKER_MODE: "frame-second-after-commit", STEP1_FRONT_FRAMES: "observe" } })).done;
  await settle(s);
  assert.equal((after.stderr.match(/IronTrellis · DENY: /g) ?? []).length, 1, `S9: a second reply after the commitment makes no second answer: ${after.stderr}`);
  assert.equal(frontReason(after), undefined, "S9: and no refusal of the front after it (L3)");
  assert.equal(after.code, 2, `S9: the committed deny's own exit code stands: ${after.stderr}`);
  assert.match(after.stderr, /IronTrellis · DENY: /, "S9: the committed deny is what stderr carries");
  const observed = frontFrames(s).events;
  assert.ok(observed.length >= 2 && observed[0].afterWritten === false && observed.some((e) => e.afterWritten && e.sameAsReply), `S9: the order: the reply before "written", the same reply again after it: ${JSON.stringify(observed)}`);
  assert.equal(refusals(s).length, 1, "S9: the committed deny is recorded once: the copy after the commitment changes neither the answer nor its record");
  // A reply after the limit: the front has refused; the late reply changes nothing.
  const t = newProject();
  startSession(t);
  const late = startHook(t, "claude-code", "PreToolUse", bash(t), { env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker" } });
  let rl;
  try { rl = await answerWithin(late, LIMIT + START_MARGIN_MS); } finally { await releaseAndSettle(t); await late.done; }
  assert.ok(rl !== undefined && frontReason(rl) === "HOOK_TIME_LIMIT", `S9 (a reply after the limit): the front refused at its limit: ${rl?.stderr}`);
  assert.ok(!isAllowed("claude-code", rl), "S9: the late reply was not passed on");
});

// ---------------------------------------------------------------- S9: the delivery (-04 L3, L4; Astra 20261215T045525Z)
// The pre-output boundary: the front's answer is COMMITTED when the system has taken its last byte on the host's streams (Tw, L4
// point 4: deliverBytes' positive proof, latched in front.ts's completed()). From its first write to the host until then the front
// is DELIVERING. An invalidation that comes then (a second reply, bytes that are no frame) fails closed: the front writes nothing
// more, neither its own refusal nor "written", and leaves with the blocking exit code (the delivery failure of L4 point 2). The
// order is made explicit by the preload (STEP1_FRONT_FRAMES): the front's first write of its answer is held, and only then is it
// handed what followed the reply; the held write is let go on the turn after that, if the front is still there.
// EXPECTATION CHANGE (MR-539 addendum 19 H1 and addendum 20 item 1; listed under addendum 30 items 1 and 4): the front itself still
// writes nothing more and makes no second decision, but every host write now goes through ONE writer (scripts/hook-host-writer.mjs),
// and a process that leaves in the writer's "begun" state gets the host's fixed reason on standard error, once: alone when no
// byte of standard error is out, after a newline when part is out; standard output is never touched again; exit 2. So "nothing on
// either stream" and "an empty standard error" below became "exactly the writer's fixed reason". The bytes are pinned here.
// The fixture changed with it (addendum 30 item 1): the held write is the writer's fs.writeSync (EAGAIN), not a socket write.
const WRITER_BEGUN = "the check gave no usable answer. The call is refused. [HOOK_NO_ANSWER] Work already started may still finish. Check the history with irontrellis status.";
const writerBegun = (agent) => (agent === "claude-code" ? "\nIronTrellis · DENY: " : "IronTrellis: ") + WRITER_BEGUN + "\n";
const S9_IN_DELIVERY = [
  ["frame-second-reply", "rest-in-delivery", "a second reply, while no byte of the answer is out"],
  ["frame-trailing", "rest-in-delivery", "bytes that are no frame, while no byte of the answer is out"],
  ["frame-second-reply", "rest-in-delivery-partial", "a second reply, while half of the answer's bytes are out"],
];
for (const [mode, order, what] of S9_IN_DELIVERY) {
  test(`S9 (Part A, Astra 20261215T045525Z; -04 L3, L4): an invalidation DURING the delivery, before the commitment: ${what}: the front fails closed: the blocking exit code, no "written", nothing more of the answer; the host writer adds its fixed reason for the begun state on standard error, once (MR-539 addendum 19 H1)`, withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
    const p = newProject();
    startSession(p);
    const handle = startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: mode, STEP1_FRONT_FRAMES: order } });
    let r;
    try { r = await answerWithin(handle, LIMIT + START_MARGIN_MS); } finally { await releaseAndSettle(p); await handle.done; }
    assertWorkerStarted(p, `S9 delivery (${what})`);
    assert.ok(r !== undefined, `S9 delivery (${what}): no answer within the limit`);
    const f = frontFrames(p);
    assert.deepEqual(f.events.map((e) => [e.what, e.deliveryHeld, e.afterWritten]), [["reply", false, false], ["after-reply", true, false]], `S9 delivery (${what}): the order: the reply alone, then what follows it while the front's answer is held in delivery, before "written": ${JSON.stringify(f)}`);
    if (mode === "frame-second-reply") assert.equal(f.events[1].sameAsReply, true, `S9 delivery (${what}): what follows is the same reply again`);
    assert.ok(f.heldText.length > 0, `S9 delivery (${what}): the front began to deliver a complete, valid reply (the granted call's answer)`);
    assert.ok(!isAllowed("claude-code", r), `S9 delivery (${what}): a granted call was let through: the front took a reply that was invalidated before its commitment (L3, L4): ${r.code} ${r.stdout}${r.stderr}`);
    assert.equal(r.code, 2, `S9 delivery (${what}): the blocking exit code (a delivery failure, L4 point 2): ${r.code} ${r.stdout}${r.stderr}`);
    assert.equal(f.released, false, `S9 delivery (${what}): the front left before the held part of its answer could go out: nothing more of the answer after the invalidation`);
    // The granted call's answer has one output (Claude Code's defer: the reason on standard error, exit 0). The front adds nothing
    // of its own; the writer adds its fixed reason for the begun state, once, on standard error only (see EXPECTATION CHANGE above).
    const fixed = writerBegun("claude-code");
    assert.equal(f.fd, 2, `S9 delivery (${what}): the held write was the host writer's write on standard error: ${JSON.stringify(f)}`);
    assert.equal(r.stdout, "", `S9 delivery (${what}): standard output is never touched: ${r.stdout}`);
    // no byte of the answer out: the fixed reason alone; half of it out: that half, a newline, the fixed reason
    const whole = Buffer.from(f.heldText, "utf8");
    if (order !== "rest-in-delivery") assert.ok(f.partialOut > 0 && f.partialOut < whole.length, `S9 delivery (${what}): the first part of the answer went out (${f.partialOut} of ${whole.length} bytes)`);
    const expectedErr = order === "rest-in-delivery" ? fixed : Buffer.concat([whole.subarray(0, f.partialOut), Buffer.from("\n" + fixed, "utf8")]).toString("utf8");
    assert.equal(r.stderr, expectedErr, `S9 delivery (${what}): ${order === "rest-in-delivery" ? "no byte of the answer went out; the writer's fixed reason, once, and nothing else" : `the host holds the first part of the answer (${f.partialOut} of ${whole.length} bytes), then a newline and the writer's fixed reason, once, and nothing more of the answer`}`);
    assert.equal((r.stderr.match(/\[HOOK_[A-Z_]+\]/g) ?? []).length, 1, `S9 delivery (${what}): one reason, no second decision: ${r.stderr}`);
    const { worker: w } = callPair(p, handle);
    assert.ok(w?.ended !== undefined, `S9 delivery (${what}): the worker ended by itself`);
    assert.equal(w.ended.code, 2, `S9 delivery (${what}): the worker got no "written": it writes nothing and exits with the blocking exit code (L5)`);
  });
}

// Astra 20261215T055241Z: exit 2 alone is not a block on every host. Codex 0.163.0's PreToolUse blocks on exit 2 only with a
// nonblank standard error (empty: "failed", not blocked); the INSTALLED entry's wrapper (hook-wrappers.ts hostHookWrapper) supplies
// the reason. The same invalidation during the delivery, no byte of the answer out, through a bare invocation and through the
// installed Codex entry (/bin/sh -c <the installed command>, as Codex runs it): the bare front leaves 2 with an empty standard
// error (so the bare invocation is no block on Codex, and none is claimed for it); the installed entry gives 2 and a reason.
test("S9 (Part A, Astra 20261215T055241Z; -04 L3, L4): the installed Codex PreToolUse entry blocks on the invalidation during the delivery: exit 2 with a nonblank reason on standard error, through the bare front and through the installed entry alike: the host writer's fixed reason for the begun state (MR-539 addendum 19 H1), which the installed wrapper may follow with its own line", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const { hookEntryProgram, CODEX_HOOK_WRAPPER } = await import("../dist/index.js");
  const order = { STEP1_WORKER_MODE: "frame-second-reply", STEP1_FRONT_FRAMES: "rest-in-delivery" };
  // The bare front.
  const p = newProject({ agent: "codex" });
  startSession(p);
  const handle = startHook(p, "codex", "PreToolUse", events.codex.tool(p, "Bash", { command: "ls" }), { env: order });
  let bare;
  try { bare = await answerWithin(handle, LIMIT_MS.codex.tool + START_MARGIN_MS); } finally { await releaseAndSettle(p); await handle.done; }
  assert.ok(bare !== undefined, "S9 Codex (bare): no answer within the limit");
  assert.deepEqual(frontFrames(p).events.map((e) => [e.what, e.deliveryHeld, e.afterWritten]), [["reply", false, false], ["after-reply", true, false]], "S9 Codex (bare): the order");
  assert.equal(bare.code, 2, `S9 Codex (bare): the blocking exit code: ${bare.stdout}${bare.stderr}`);
  assert.equal(bare.stdout, "", `S9 Codex (bare): standard output is never touched: ${bare.stdout}`);
  assert.equal(bare.stderr, writerBegun("codex"), "S9 Codex (bare): the front adds nothing of its own; the host writer gives its fixed reason for the begun state, once (Codex 0.163.0 blocks on exit 2 with a nonblank standard error)");
  // The installed entry, run as Codex runs it: a shell with the installed command line (hookEntryProgram, as install writes it).
  const q = newProject({ agent: "codex" });
  startSession(q);
  const command = `${hookEntryProgram(process.execPath, realpathSync(BIN), CODEX_HOOK_WRAPPER)} codex PreToolUse`;
  const child = spawn("/bin/sh", ["-c", command], { cwd: q.dir, env: envOf(q, { ...order, STEP1_FRONT_UNDER_SHELL: "1" }), stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  child.stdin.on("error", () => undefined);
  child.stdin.end(JSON.stringify(events.codex.tool(q, "Bash", { command: "ls" })));
  const code = await new Promise((done) => child.on("close", (c) => done(c)));
  await releaseAndSettle(q);
  assertWorkerStarted(q, "S9 Codex (installed)");
  assert.deepEqual(frontFrames(q).events.map((e) => [e.what, e.deliveryHeld, e.afterWritten]), [["reply", false, false], ["after-reply", true, false]], "S9 Codex (installed): the order: the reply, then a second reply while the delivery is held");
  assert.ok(!/"permissionDecision":"(allow|defer)"/.test(stdout) && code !== 0, `S9 Codex (installed): not let through: ${code} ${stdout}${stderr}`);
  assert.equal(code, 2, `S9 Codex (installed): the blocking exit code: ${stdout}${stderr}`);
  assert.equal(stdout, "", `S9 Codex (installed): nothing of the answer on standard output: ${stdout}`);
  // The writer's reason comes first, whole; the installed wrapper may add its one line after it (addendum 32 H1: "An extra line
  // after a Node reason is acceptable"), and nothing else.
  const fixedCodex = writerBegun("codex");
  assert.ok(stderr.startsWith(fixedCodex), `S9 Codex (installed): the writer's fixed reason comes first, whole: ${JSON.stringify(stderr)}`);
  assert.ok(stderr === fixedCodex || stderr === fixedCodex + "IronTrellis: refused by the guard\n", `S9 Codex (installed): the writer's fixed reason, once, then at most the installed wrapper's line: ${JSON.stringify(stderr)}`);
});

// ---------------------------------------------------------------- S22 (-04 2.2)
/** A hook process started BY THIS TEST with the given arguments after <agent> <event>, and the given descriptors 3 and 4. */
function marked(p, payload, { words, fds = "pipes", viaShell = false, stdin } = {}) {
  const stdio = ["pipe", "pipe", "pipe", ...(fds === "pipes" ? ["pipe", "pipe"] : fds === "none" ? [] : fds)];
  const t0 = performance.now();
  const child = viaShell
    // /bin/sh stays the parent (a further command follows), and passes the hook's exit code on.
    ? spawn("/bin/sh", ["-c", '"$0" "$@"; exit $?', process.execPath, BIN, "claude-code", "PreToolUse", ...words], { cwd: p.dir, env: envOf(p), stdio })
    : spawn(process.execPath, [BIN, "claude-code", "PreToolUse", ...words], { cwd: p.dir, env: envOf(p), stdio });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  child.stdin.on("error", () => undefined);
  child.stdin.end(stdin ?? JSON.stringify(payload));
  const done = new Promise((ok) => child.on("close", (code) => ok({ code, stdout, stderr, ms: performance.now() - t0, pid: child.pid })));
  return { child, done, viaShell };
}
const word = (pid = process.pid) => `--worker=${pid}.${randomBytes(16).toString("hex")}`;
/** S22's common expectation: the host's refusing form, the blocking exit code, no process started, and no effect. */
async function assertUnbound(p, m, what, before) {
  const r = await m.done;
  try { m.child.stdio[4]?.destroy(); } catch { /* none */ }
  await settle(p);
  assert.notEqual(r.code, 0, `S22 (${what}): a marked process that is not bound never exits 0 (2.2)`);
  assert.equal(r.code, 2, `S22 (${what}): it refuses with the blocking exit code: ${r.stdout}${r.stderr}`);
  assert.match(r.stderr, /^\nIronTrellis · DENY: /, `S22 (${what}): the host's refusing form (it never runs the ordinary hook): exit ${r.code}, stdout ${JSON.stringify(r.stdout)}, stderr ${JSON.stringify(r.stderr)}`);
  // The hook process: the child itself, or (under /bin/sh) the shell's child. It starts no process of its own.
  const hookPids = m.viaShell ? processes(p).filter((x) => x.ppid === r.pid).map((x) => x.pid) : [r.pid];
  assert.equal(processes(p).filter((x) => hookPids.includes(x.ppid)).length, 0, `S22 (${what}): it starts no process`);
  assert.deepEqual(effects(p), before, `S22 (${what}): the history, the spool, the counts and the operator lines are as they were`);
}

test("S22 (Part A): the handshake (-04 2.2): the normal pair IS front and worker; a marked process that is not bound refuses with the host's refusing form and the blocking exit code, starts nothing and changes nothing: the word with no pipes (whatever the parent), a descriptor of the wrong kind on 3 or 4, no nonce in half a second, other bytes or end of file, the front ended before the worker's checks, a malformed word or a word given twice, and the helper's word without its nonce on standard input (no line)", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const p = newProject({ allow: "run-shell" }); // Write is not granted: the ordinary hook would record a deny, so any effect shows
  startSession(p);
  // (g) The normal pair.
  const normal = startHook(p, "claude-code", "PreToolUse", bash(p));
  await normal.done;
  await settle(p);
  const pair = measuredWorkers(p);
  callPair(p, normal);
  assert.equal(pair.length, 1, `S22 (g): in the normal case a worker whose parent is the front exists (descriptors 3 and 4 pass the filter on ${process.platform}): ${JSON.stringify(processes(p).map((x) => [x.pid, x.ppid, x.argv]))}`);
  let before = effects(p);
  // (a) the word with no pipes: this test as the parent, and /bin/sh as the parent.
  await assertUnbound(p, marked(p, write(p), { words: [word()], fds: "none" }), "the word, no pipes, the right parent", before);
  await assertUnbound(p, marked(p, write(p), { words: [word()], viaShell: true }), "the word, another parent", before);
  // (b) a descriptor of the wrong kind (a regular file) on 3, then on 4.
  const file = join(p.root, "not-a-pipe");
  writeFileSync(file, "x");
  for (const at of [3, 4]) {
    const fd = openSync(file, "r");
    try { await assertUnbound(p, marked(p, write(p), { words: [word()], fds: at === 3 ? [fd, "pipe"] : ["pipe", fd] }), `a regular file on descriptor ${at}`, before); } finally { closeSync(fd); }
  }
  // (c) the right parent and pipes, and on descriptor 4 nothing, other bytes, or end of file.
  for (const [what, act] of [["no nonce within half a second", () => undefined], ["other bytes", (c) => c.stdio[4].write("ffffffffffffffffffffffffffffffff\n")], ["end of file", (c) => c.stdio[4].end()]]) {
    const m = marked(p, write(p), { words: [word()] });
    act(m.child);
    await assertUnbound(p, m, what, before);
  }
  // (e) a malformed word, and a word given twice.
  for (const [what, words] of [["a malformed word", ["--worker=not-a-pid"]], ["a word with no nonce", [`--worker=${process.pid}`]], ["a word given twice", [word(), word()]]]) {
    await assertUnbound(p, marked(p, write(p), { words }), what, before);
  }
  // (d) the front ended by the test after the worker's start and before its checks (the worker stalls as it starts).
  const d = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_WORKER_MODE: "stall-at-start", STEP1_STALL_MS: "3000" } });
  const until = performance.now() + 10_000;
  while (!readdirSync(p.s1).some((n) => n.startsWith("stalled.")) && performance.now() < until) await sleep(20);
  assert.ok(readdirSync(p.s1).some((n) => n.startsWith("stalled.")), "S22 (d): a worker was started (and stalls before its checks)");
  d.child.kill("SIGKILL");
  await d.done;
  await settle(p);
  const stalled = callPair(p, d).worker;
  assert.equal(stalled.ended?.code, 2, "S22 (d): the worker whose front was ended before its checks refuses with the blocking exit code");
  assert.deepEqual(effects(p), before, "S22 (d): with no effect");
  // (f) the helper's word without its nonce on standard input: no line is written. ASSUMPTION: the helper's word is --helper=<nonce>
  // (-04 L10 does not print the word); the Builder sets the name here.
  before = effects(p);
  const f = marked(p, write(p), { words: [`--helper=${randomBytes(16).toString("hex")}`], fds: "none", stdin: "HOOK_TIME_LIMIT\n" });
  await assertUnbound(p, f, "the helper's word without its nonce on standard input", before);
});

// ---------------------------------------------------------------- S23 (-04 L2, L3)
test("S23 (Part A): no answer (-04 L2, L3): a worker ended by a signal, one that exits with a code and no reply, and one that cannot be started each give HOOK_NO_ANSWER with the fixed sentence of its cause (the signal's name or the exit code in it); nothing the worker printed appears in the front's output or in a line; a worker that writes a complete reply and leaves at once: the reply counts; a child that still holds the worker's pipes does not delay the refusal past the worker's end", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  for (const [mode, cause] of [["killed", /SIGKILL/], ["exit-3", /\b3\b/], ["orphan-exit-3", /\b3\b/]]) {
    const p = newProject();
    startSession(p);
    const text = `S23 worker text ${mode} ${randomBytes(4).toString("hex")}`;
    const wall0 = Date.now();
    const handle = startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: mode, STEP1_WORKER_TEXT: text } });
    let r;
    try { r = await answerWithin(handle, LIMIT + START_MARGIN_MS); } finally { await releaseAndSettle(p); await handle.done; }
    assertWorkerStarted(p, `S23 (${mode})`);
    assert.ok(r !== undefined, `S23 (${mode}): no answer within the limit`);
    assert.equal(r.code, 2, `S23 (${mode}): a refusal for the tool call (never "no decision"): ${r.stdout}${r.stderr}`);
    assert.equal(frontReason(r), "HOOK_NO_ANSWER", `S23 (${mode}): the front's reason: ${r.stderr}`);
    assert.match(r.stderr, cause, `S23 (${mode}): the fixed sentence names the cause (-04 L2): ${r.stderr}`);
    assert.ok(!(r.stdout + r.stderr).includes(text), `S23 (${mode}): nothing the worker printed is in the front's output (-04 L2)`);
    assert.ok(!JSON.stringify(operatorLines(p)).includes(text), `S23 (${mode}): nor in any operator line`);
    const { worker: w } = callPair(p, handle);
    if (w.ended?.at !== undefined) assert.ok(wall0 + r.exitMs - w.ended.at <= 1_000, `S23 (${mode}): the refusal came ${Math.round(wall0 + r.exitMs - w.ended.at)} ms after the worker's end (L3: a tenth of a second; 1 s allowed here for process start-up)`);
  }
  // A worker that cannot be started.
  const q = newProject();
  startSession(q);
  const rq = await answerWithin(startHook(q, "claude-code", "PreToolUse", bash(q), { env: { STEP1_FRONT_MODE: "spawn-fails" } }), LIMIT + START_MARGIN_MS);
  await settle(q);
  assert.ok(rq !== undefined, "S23 (no worker can be started): no answer");
  assert.equal(rq.code, 2, `S23 (no worker can be started): a refusal, never an uncaught error or a let-through: ${rq.stdout}${rq.stderr}`);
  assert.equal(frontReason(rq), "HOOK_NO_ANSWER", `S23 (no worker can be started): ${rq.stderr}`);
  assert.match(rq.stderr, /HOOK_NO_ANSWER/, "S23 (no worker can be started): the reason is on stderr");
  // A worker that writes a complete reply and leaves at once: the reply counts.
  const s = newProject();
  startSession(s);
  const rs = await (startHook(s, "claude-code", "PreToolUse", bash(s), { env: { STEP1_WORKER_MODE: "exit-after-reply" } })).done;
  await settle(s);
  assertWorkerStarted(s, "S23 (a reply, then the worker leaves)");
  assert.ok(isAllowed("claude-code", rs), `S23: a complete reply counts even when the worker leaves at once: ${rs.stderr}`);
});

// ---------------------------------------------------------------- S31 (-04 L4, L5)
test("S31 (Part A): a lost or odd word: the front ended after the delivery and before \"written\": the worker writes nothing and the next call is normal; a second \"written\": nothing is written twice; a \"written\" with another SHA-256 counts as none; an append complete while its \"done\" is not heard: the record exists once; a cut last line with no live writer is refused as today and left as it is", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  // (a) The front held just before its "written", then ended by the test.
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const before = effects(p);
  const handle = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_HOLD: "front-written", STEP1_HOLD_WHO: "front" } });
  try {
    await waitHeld(p, LIMIT, "the front's \"written\" (-04 L4 point 4: a write under 200 bytes carrying the reply's SHA-256)");
    handle.child.kill("SIGKILL");
  } finally { await releaseAndSettle(p); await handle.done; }
  assertWorkerStarted(p, "S31 (a)");
  assert.equal(callPair(p, handle).worker.ended?.code, 2, "S31 (a): the worker without \"written\" refuses, exit code 2 (L5)");
  assert.deepEqual(effects(p), before, "S31 (a): the worker wrote nothing (L5)");
  assert.ok(isAllowed("claude-code", runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(bash(p)) })), "S31 (a): the next call is normal");
  // (a2) A second "written": nothing is written twice.
  const n0 = refusals(p).length;
  await (startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_FRONT_MODE: "written-twice" } })).done;
  await settle(p);
  assert.ok(readdirSync(p.s1).some((x) => x.startsWith("written-twice.")), "S31 (a2): the front wrote \"written\" (and the preload a second one)");
  assert.equal(refusals(p).length - n0, 1, "S31 (a2): the record exists once");
  // (a3) A "written" with another SHA-256: it counts as none; the worker writes nothing and refuses.
  const n1 = effects(p);
  await (startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "mcp__s31__x", {}), { env: { STEP1_FRONT_MODE: "written-wrong" } })).done;
  await settle(p);
  assert.ok(readdirSync(p.s1).some((x) => x.startsWith("written-wrong.")), "S31 (a3): the front's \"written\" was changed");
  assert.deepEqual(effects(p), n1, "S31 (a3): a \"written\" that does not fit counts as none: nothing written (L5)");
  // (b) The worker held before its "done": the front leaves at the allowance; the record exists once; the next call is normal.
  unrelease(p);
  const refusalsBefore = refusals(p).length;
  const b = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "mcp__s31b__x", {}), { env: { STEP1_HOLD: "done", STEP1_HOLD_WHO: "worker" } });
  try { assert.ok(await answerWithin(b, 10_000) !== undefined, "S31 (b): no answer while the worker's \"done\" was held (L4: at most 250 ms after the delivery)"); } finally { await releaseAndSettle(p); await b.done; }
  assert.equal(refusals(p).length - refusalsBefore, 1, "S31 (b): the record exists once");
  assert.ok(isAllowed("claude-code", runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(bash(p)) })), "S31 (b): the next call is normal");
  // (c) A cut last line and no live writer: refused as today, the bytes left as they are.
  const cut = readFileSync(p.history, "utf8") + '{"cut":';
  writeFileSync(p.history, cut);
  const torn = runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(bash(p)) });
  assert.equal(torn.code, 2, `S31 (c): a call on a history with a cut last line is refused: ${torn.stderr}`);
  assert.match(torn.stderr, /INVALID_HISTORY|incomplete/, "S31 (c): for the cut line (today's refusal)");
  assert.equal(readFileSync(p.history, "utf8"), cut, "S31 (c): the bytes are left as they are");
});

// ---------------------------------------------------------------- S32 (-04 L6)
const ELEVEN_MINUTES = String(11 * 60_000);
const spooled = (p) => {
  const r = spawnSync(process.execPath, [DRIVER, JSON.stringify({ agent: "claude-code", event: "PreToolUse", payload: events["claude-code"].tool(p, "mcp__spool__x", {}), cwd: p.dir, scenario: "spool" })], { cwd: p.dir, env: envOf(p), encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 0, r.stderr);
};
/** The project file's policy with a Write rule whose resource renders tool input; given to newProject, so it is in the file before the account approves it. */
const policyTemplate = (c) => ({ ...c, policy: { ...c.policy, sideEffecting: [{ tool: "Write", action: "write-file", resource: TEMPLATE }, ...c.policy.sideEffecting.filter((x) => x.tool !== "Write")] } });

test("S32 (Part A): the request to stop (-04 L6): ten minutes pass on the worker's clocks (a) between two units: it begins no further unit, frees its slot and leaves; (b) while the side log's write is pending: the line is whole, then it leaves; (c) with the writer lock held inside the append: the line, its sync and its pin are finished and the lock is released; (d) held inside a synchronous call past ten minutes it is retired by no one: its slot stays, the route stays refused, then it finishes and leaves; and after the front has left, a warning to a closed pipe ends no write", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  // (a) At the drain of the spool (a unit boundary after "written"): no further unit begins.
  const a = newProject({ allow: "run-shell" });
  startSession(a);
  spooled(a);
  const recordsA = refusals(a).length;
  const ha = startHook(a, "claude-code", "PreToolUse", write(a), { env: { STEP1_HOLD: "spool-drain", STEP1_HOLD_WHO: "worker", STEP1_CLOCK_JUMP_AFTER_RELEASE_MS: ELEVEN_MINUTES } });
  try { await answerWithin(ha, LIMIT + START_MARGIN_MS); assertWorkerStarted(a, "S32 (a)"); } finally { await releaseAndSettle(a); await ha.done; }
  assert.equal(refusals(a).length, recordsA, "S32 (a): past ten minutes the worker begins no further unit (no drain, no append)");
  assert.equal(slots(a).length, 0, "S32 (a): it freed its slot");
  assert.ok(workers(a).every((w) => w.ended !== undefined), "S32 (a): and left by itself");
  // (b) The side log's write pending (Core writes it with fs/promises): the line is whole, then the worker leaves.
  const b = newProject({ allow: "run-shell", configure: policyTemplate });
  startSession(b);
  const hb = startHook(b, "claude-code", "PreToolUse", write(b), { env: { STEP1_HOLD: "side-log", STEP1_HOLD_WHO: "worker", STEP1_CLOCK_JUMP_AFTER_RELEASE_MS: ELEVEN_MINUTES } });
  try { await answerWithin(hb, LIMIT + START_MARGIN_MS); assertWorkerStarted(b, "S32 (b)"); } finally { await releaseAndSettle(b); await hb.done; }
  const side = readFileSync(`${b.history}.refusals.rendered.log`, "utf8");
  assert.ok(side.length > 0 && side.endsWith("\n"), "S32 (b): the pending side-log line is written whole before the worker leaves");
  // (c) Inside the append (the writer lock held): the line, its sync and its pin are finished, the lock released.
  const c = newProject({ allow: "run-shell" });
  startSession(c);
  const hc = startHook(c, "claude-code", "PreToolUse", write(c), { env: { STEP1_HOLD: "append-inside", STEP1_HOLD_WHO: "worker", STEP1_CLOCK_JUMP_AFTER_RELEASE_MS: ELEVEN_MINUTES } });
  try { await answerWithin(hc, 10_000); assertWorkerStarted(c, "S32 (c)"); } finally { await releaseAndSettle(c); await hc.done; }
  assert.equal(readFileSync(c.history).at(-1), 0x0a, "S32 (c): the line is complete");
  assert.ok(refusals(c).length >= 1, "S32 (c): the record reads");
  const owner = openLocalOwner({ historyFile: c.history, domain: c.config.domain, owner: c.config.owner, controller: c.config.controller, now: () => Date.now() });
  try { await owner.grant({ id: "grant:s32c", to: c.config.agentId, actions: ["read-file"], resources: ["*"], expiresAt: Date.now() + 86_400_000 }); } finally { owner.close?.(); }
  // (d) Held inside the append (a synchronous call) past its budget: no one retires it; its slot stays; the route is refused.
  const d = newProject({ allow: "run-shell" });
  startSession(d);
  const hd = startHook(d, "claude-code", "PreToolUse", write(d), { env: { STEP1_HOLD: "append-inside", STEP1_HOLD_WHO: "worker", STEP1_CLOCK_JUMP_AFTER_RELEASE_MS: ELEVEN_MINUTES } });
  try {
    await answerWithin(hd, 10_000);
    assertWorkerStarted(d, "S32 (d)");
    await sleep(LIMIT + START_MARGIN_MS);
    assert.equal(slots(d).length, 1, "S32 (d): the held worker's slot stays");
    const rd = await answerWithin(startHook(d, "claude-code", "PreToolUse", bash(d)), 3_000);
    assert.equal(frontReason(rd ?? { stdout: "", stderr: "" }), "HOOK_STILL_WORKING", "S32 (d): the route stays refused while it is held");
  } finally { await releaseAndSettle(d); await hd.done; }
  assert.equal(readFileSync(d.history).at(-1), 0x0a, "S32 (d): when the hold ends the worker finishes the unit");
  assert.equal(slots(d).length, 0, "S32 (d): and frees its slot");
  // (e) After the front has left, a warning to a pipe whose reader is gone ends no write (mutant: today's closed-pipe rule).
  const e = newProject({ allow: "run-shell" });
  startSession(e);
  const recordsE = refusals(e).length;
  const he = startHook(e, "claude-code", "PreToolUse", write(e), { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker", STEP1_WARN_AFTER_RELEASE: "1" } });
  try { assert.ok(await answerWithin(he, 10_000) !== undefined, "S32 (e): the front left (at most the allowance after its reply)"); } finally { await releaseAndSettle(e); await he.done; }
  assert.equal(refusals(e).length, recordsE + 1, "S32 (e): the worker finished its record after printing to a pipe whose reader had left (L6)");
  assert.equal(readFileSync(e.history).at(-1), 0x0a, "S32 (e): the last line is complete");
});

test("the handshake under load (-04 2.2 (c), the Linux reds of item 6): a worker, and a helper, descheduled for 800 ms right after arming the half-second wait, with the nonce already in its pipe, is still bound: the half second counts the nonce's arrival, not the process's scheduling; the call is answered as usual and the helper writes its line", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  startSession(p);
  const r = await answerWithin(startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_WORKER_MODE: "stall-after-arm" } }), LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.ok(processes(p).some((x) => x.worker && existsSync(join(p.s1, "stalled." + x.pid))), "the worker was held after arming its wait");
  assert.ok(r !== undefined && isAllowed("claude-code", r), "the worker was bound and the call answered as usual: " + (r?.stderr ?? "no answer"));
  // The helper: a refusal of the front (its worker is ended) starts it; held the same way, it is bound and writes its one line.
  const before = operatorLines(p).filter((l) => JSON.stringify(l.raw).includes("HOOK_NO_ANSWER")).length;
  const refused = await answerWithin(startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_WORKER_MODE: "killed", STEP1_HELPER_MODE: "stall-after-arm" } }), LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.equal(frontReason(refused ?? { stdout: "", stderr: "" }), "HOOK_NO_ANSWER", "the front's refusal");
  assert.ok(processes(p).some((x) => x.argv.some((a) => a.startsWith("--helper=")) && existsSync(join(p.s1, "stalled." + x.pid))), "the helper was held after arming its wait");
  assert.equal(operatorLines(p).filter((l) => JSON.stringify(l.raw).includes("HOOK_NO_ANSWER")).length, before + 1, "the helper was bound and wrote its line");
});

test("the route's lock under load (the Linux and Mac reds of item 6 and S8 (10)): a worker that finds the route's lock busy when it publishes itself waits for it within the front's budget and is bound; the call is answered as usual", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const { routeOf } = await import("../dist/front.js");
  const { WORKERS_DIR } = await import("./support/step1-harness.mjs");
  const { openSync: open, writeSync: put, closeSync: close, unlinkSync } = await import("node:fs");
  const { constants } = await import("node:fs");
  const p = newProject();
  startSession(p);
  // The worker stalls 3 s before its binding; meanwhile this test holds the route's lock (as a live holder would under load)
  // for 7 s from the front's admission, across the worker's publication (after its stall and its loading).
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_WORKER_MODE: "stall-at-start", STEP1_STALL_MS: "3000" } });
  const lock = join(WORKERS_DIR(p), routeOf("claude-code", envOf(p), p.dir).name, ".lock");
  const until = Date.now() + 10_000;
  while (slots(p).length === 0 && Date.now() < until) await sleep(20);
  assert.equal(slots(p).length, 1, "the front took its slot");
  let fd;
  for (const end = Date.now() + 2_000; fd === undefined && Date.now() < end;) { try { fd = open(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600); } catch { await sleep(5); } }
  assert.ok(fd !== undefined, "the test holds the route's lock");
  put(fd, process.pid + " " + randomBytes(8).toString("hex")); close(fd);
  await sleep(7_000); // past the worker's stall (3 s) and its loading: its publication falls inside this hold
  unlinkSync(lock);
  const r = await answerWithin(handle, LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.ok(r !== undefined && isAllowed("claude-code", r), "the worker waited for the lock, was bound and the call answered as usual: " + (r?.stderr ?? "no answer"));
});

test("the route's lock under load, at admission (the Mac reds of the daemon's agreement and route's undecided notice): a front that finds the route's lock busy for 2 s waits for it within its budget, then admits the call; it is answered as usual", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const { routeOf } = await import("../dist/front.js");
  const { WORKERS_DIR } = await import("./support/step1-harness.mjs");
  const { mkdirSync: mkdir, openSync: open, writeSync: put, closeSync: close, unlinkSync } = await import("node:fs");
  const { constants } = await import("node:fs");
  const p = newProject();
  startSession(p);
  const dir = join(WORKERS_DIR(p), routeOf("claude-code", envOf(p), p.dir).name), lock = join(dir, ".lock");
  mkdir(dir, { recursive: true, mode: 0o700 });
  const fd = open(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  put(fd, process.pid + " " + randomBytes(8).toString("hex")); close(fd);
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }));
  await sleep(2_000);
  unlinkSync(lock);
  const r = await answerWithin(handle, LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.ok(r !== undefined && isAllowed("claude-code", r), "the front waited for the lock and admitted the call: " + (r?.stderr ?? "no answer"));
});

test("a slot released during the admission's scan (the Mac reds of the daemon's agreement under load): a front whose scan finds a slot gone by the time it reads it treats it as free and admits the call, never refuses for it", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const { routeOf, slotName, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const { WORKERS_DIR } = await import("./support/step1-harness.mjs");
  const { mkdirSync: mkdir, writeFileSync: put, unlinkSync } = await import("node:fs");
  const p = newProject();
  startSession(p);
  const route = routeOf("claude-code", envOf(p), p.dir), dir = join(WORKERS_DIR(p), route.name);
  mkdir(dir, { recursive: true, mode: 0o700 });
  // A slot held by a live process (this test), inside its budget: the front checks when its holder started (slowed by 1.5 s).
  const slot = join(dir, slotName(0));
  put(slot, JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: randomBytes(16).toString("hex"), writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 600_000 } }), { mode: 0o600 });
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_FRONT_MODE: "slow-start-check" } });
  const until = Date.now() + 15_000;
  while (!readdirSync(p.s1).some((n) => n.startsWith("slow-check.")) && Date.now() < until) await sleep(10);
  assert.ok(readdirSync(p.s1).some((n) => n.startsWith("slow-check.")), "the front is checking the slot's holder");
  unlinkSync(slot); // its worker released it meanwhile
  const r = await answerWithin(handle, LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.ok(r !== undefined && isAllowed("claude-code", r), "a slot gone during the scan is free: the call is admitted and answered: " + (r?.stderr ?? "no answer"));
});

// ---------------------------------------------------------------- S9, the write counts (Astra 20261212T173725Z, -04 L3)
/** A copy of the built hooks package whose command graph throws as it loads (as mr465-launcher-fail-closed.test.mjs makes it). */
function brokenCopy() {
  const { cpSync, mkdtempSync, mkdirSync: mk, symlinkSync, realpathSync } = require_fs();
  const HOOKS = fileURLToPath(new URL("..", import.meta.url)), CORE = join(HOOKS, "..", "core");
  const root = realpathSync(mkdtempSync(join(tmpdirOf(), "s9-broken-")));
  const pkg = join(root, "packages", "hooks");
  mk(pkg, { recursive: true });
  for (const d of ["bin", "dist", "test"]) cpSync(join(HOOKS, d), join(pkg, d), { recursive: true });
  cpSync(join(HOOKS, "package.json"), join(pkg, "package.json"));
  // rc.4: the launcher (bin/irontrellis-hook.mjs startHost) imports ../hook-launch.mjs, a published file of the package
  // (package.json "files"). Without it the FIRST process fails to load and answers the writer's fixed load reply itself: no front,
  // no worker, and this row's case (a bound worker whose command graph fails to load) is never reached.
  cpSync(join(HOOKS, "hook-launch.mjs"), join(pkg, "hook-launch.mjs"));
  writeFileSync(join(pkg, "dist", "cli.js"), 'throw new Error("the command graph is broken");\n');
  mk(join(root, "node_modules", "@ramex-labs"), { recursive: true });
  symlinkSync(CORE, join(root, "node_modules", "@ramex-labs", "irontrellis"));
  return { launcher: join(pkg, "bin", "irontrellis-hook.mjs"), root };
}
import * as fsAll from "node:fs";
import { tmpdir as tmpdirOf } from "node:os";
const require_fs = () => fsAll;

test("S9 (Part A, Astra 20261212T173725Z, -04 L3): a SHORT load-failure reply (the bound worker's one frame goes out half) is unsuccessful: the front refuses with its own HOOK_NO_ANSWER in the host's blocking form, the worker writes no second frame, nothing is recorded", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const { launcher, root } = brokenCopy();
  const before = eventsOf(p.history).length;
  let r;
  try {
    r = spawnSync(process.execPath, [launcher, "claude-code", "PreToolUse"], { cwd: p.dir, input: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" })), encoding: "utf8", env: envOf(p, { STEP1_WORKER_MODE: "reply-short-now" }), timeout: 60_000 });
    await settle(p);
  } finally { fsAll.rmSync(root, { recursive: true, force: true }); }
  assert.equal(r.status, 2, r.stderr);
  assert.equal(frontReason({ stdout: r.stdout, stderr: r.stderr }), "HOOK_NO_ANSWER", "the front's own refusal: " + r.stderr);
  assert.match(r.stderr, /HOOK_NO_ANSWER/, "the front's own refusal is on stderr");
  assert.doesNotMatch(r.stdout + r.stderr, /the guard failed to load/, "the half frame is not delivered");
  const w = measuredWorkers(p);
  assert.equal(w.length, 1, "one worker");
  assert.equal(w[0].ended?.fd3Writes, 1, "the worker wrote one (short) frame and no second one");
  assert.equal(eventsOf(p.history).length, before, "nothing recorded");
});

test("S9 (Part A, Astra 20261212T173725Z, -04 L3): a SHORT \"done\" (the worker's second frame goes out half) leaves the committed answer and the completed work as they are: the deny reaches the host, its record is in the history, the worker writes nothing more", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const before = eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length;
  const r = await answerWithin(startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: join(p.dir, "a.txt"), content: "x" }), { env: { STEP1_WORKER_MODE: "done-short" } }), LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
  await settle(p);
  assert.ok(r !== undefined, "answered");
  assert.equal(r.code, 2, "the deny: " + r.stderr);
  assert.equal(frontReason(r), undefined, "the hook's own deny, not a refusal of the front: " + r.stderr);
  assert.match(r.stderr, /may not write files/, "the grants' deny");
  assert.equal(eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length, before + 1, "the work completed: the refusal is recorded");
  const w = measuredWorkers(p);
  assert.equal(w.length, 1, "one worker");
  assert.equal(w[0].ended?.fd3Writes, 2, "the reply and the short \"done\", nothing more");
});

// ---------------------------------------------------------------- when a slot's holder started (Linux: /proc/<pid>/stat)
// On Linux the ctime of /proc/<pid> is not the process's start: procfs makes that inode when someone first looks at it (and
// again after the kernel drops it). A live front looked at first more than 2 s after it wrote its slot was judged gone by
// slotHeld (started after the slot was written), so another front could take its slot. The start is field 22 of
// /proc/<pid>/stat (starttime, clock ticks since boot), read after the last ")", placed on the wall clock by /proc/uptime.
// The tick rate (USER_HZ) is ASSUMED to be 100; the guard: a start outside [0, uptime] since boot, a bad read or a stat line of
// another form, or this process's own start disagreeing with its own uptime (a different tick rate), is unsure, and unsure
// HOLDS: a wrong rate or a bad read can only make admission stricter, never let a live slot be taken over.
const statLine = (comm, ticks) => { const f = Array.from({ length: 50 }, (_, i) => String(i + 3)); f[0] = "S"; f[19] = String(ticks); return "4242 (" + comm + ") " + f.join(" ") + "\n"; };

test("the start time of a slot's holder (Linux: field 22 of /proc/<pid>/stat after the last \")\", by /proc/uptime): the form, and the guard (outside [0, uptime] since boot, or not a stat line: unsure)", async () => {
  const { startFromProc } = await import("../dist/front.js");
  const now = 1_000_000_000_000;
  assert.equal(startFromProc(statLine("a) (b c", 4200), "100.50 300.00\n", now), now - 58_500, "now - (uptime - starttime/100) s; a name with spaces and parentheses does not move the fields");
  assert.equal(startFromProc(statLine("a", 0), "100.50 300.00\n", now), now - 100_500, "a start at boot is inside the range");
  assert.equal(startFromProc(statLine("a", 10_051), "100.50 300.00\n", now), undefined, "a start after now (100.51 s since boot of an uptime of 100.50 s): outside the range, unsure");
  assert.equal(startFromProc("4242 a S 1", "100.50 300.00", now), undefined, "no \")\": not a stat line");
  assert.equal(startFromProc(statLine("a", "x"), "100.50 300.00", now), undefined, "field 22 not a number");
  assert.equal(startFromProc(statLine("a", "-5"), "100.50 300.00", now), undefined, "field 22 negative");
  assert.equal(startFromProc(statLine("a", 4200), "", now), undefined, "no uptime");
  assert.equal(startFromProc(statLine("a", 4200), "-3 1", now), undefined, "an uptime that is not one");
});

test("the guard on the start time: an impossible start, a malformed stat line, an unreadable file and a tick rate other than 100 each leave a live holder's slot HELD; a good start after the slot was written is judged stale (the seam is live)", async () => {
  const { procStart, slotHeld } = await import("../dist/front.js");
  const now = Date.now(), up = 5_000, ownUp = 12.5; // this process: started 12.5 s ago, so 4987.5 s after boot
  const files = (pidStat, own = statLine("node", Math.round((up - ownUp) * 100))) => (path) =>
    path === "/proc/uptime" ? up + ".00 9.00\n" : path === "/proc/self/stat" ? own : path === "/proc/" + process.pid + "/stat" ? pidStat : undefined;
  const slot = { v: 1, generation: "g", writtenAt: now - 60_000, front: { pid: process.pid, wall: now - 60_000, mono: 0, budgetMs: 24_000 } };
  const judged = (read, ownUptime = ownUp) => slotHeld(slot, (pid) => Promise.resolve(procStart(pid, read, now, ownUptime)));
  // The control: a start read well (10 s after the slot was written: a reused pid) is not the slot's holder.
  const late = Math.round((up - 50) * 100);
  assert.ok(Math.abs(procStart(process.pid, files(statLine("x", late)), now, ownUp) - (now - 50_000)) < 20, "the seam's start is read");
  assert.equal(await judged(files(statLine("x", late))), false, "control: a holder that started after its slot was written is judged gone (so a held answer below is the guard's)");
  assert.equal(await judged(files(statLine("x", up * 100 + 700))), true, "an impossible start (7 s after now): held");
  assert.equal(await judged(files("4242 x S 1 2 3")), true, "a malformed stat line: held");
  assert.equal(await judged(files(undefined)), true, "the holder's stat unreadable: held");
  // A tick rate of 1000: this process, started 400 s after boot (uptime 4600 s), reads 4000 s after boot at the assumed 100,
  // inside [0, uptime], so only the check on its own start catches the wrong rate.
  assert.equal(await judged(files(statLine("x", late), statLine("node", 400 * 1000)), 4_600), true, "the tick rate is not 100 (this process's own start, inside the range, disagrees with its own uptime): held");
  assert.equal(await judged(files(statLine("x", late), statLine("node", 400 * 100)), 4_600), false, "control of that case: at the rate of 100 the same holder is judged gone");
});

test("a live slot holder that no one looked at for 3 s after it started is still judged to hold its slot: its start time is when it started, not when /proc/<pid> was first looked at (Linux; macOS reads ps)", { ...POSIX, timeout: 60_000 }, async () => {
  const { processStart, slotHeld } = await import("../dist/front.js");
  const before = Date.now();
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
  const spawnedAt = Date.now();
  try {
    await sleep(3_000); // nothing here looks at /proc/<pid> meanwhile
    const started = await processStart(child.pid);
    assert.ok(started !== undefined, "the start time can be told");
    // macOS's ps gives whole seconds; Linux's field 22 hundredths of a second.
    assert.ok(started >= before - 1_500 && started <= spawnedAt + 1_500, "started " + Math.round(started - spawnedAt) + " ms from the spawn (it was first looked at 3 s after it)");
    const slot = { v: 1, generation: "g", writtenAt: spawnedAt, front: { pid: child.pid, wall: spawnedAt, mono: 0, budgetMs: 24_000 } };
    assert.equal(await slotHeld(slot), true, "the live holder holds its slot (never taken over as stale)");
  } finally { child.kill("SIGKILL"); }
});

// ---------------------------------------------------------------- the start time through a seam, deterministic on every system
// The gate-08 run of the kernel-dependent test above passed on the old code (that kernel did not show a late ctime), so this
// red is deterministic: the test process takes Linux's path (process.platform is set to "linux" for the call) and the /proc
// files it reads are served from this test (fs.openSync for /proc/uptime, /proc/self/stat and /proc/<pid>/stat; fs.lstatSync
// for /proc/<pid>, whose ctime is set 10 s after the holder wrote its slot: the misjudgment of a first look). The old code
// (ctime) judges the live holder gone and takes its slot over; field 22 holds it; an implausible field 22 is unsure and holds.
import fsMutable from "node:fs";
import { syncBuiltinESMExports as syncBuiltins } from "node:module";
import { mkdirSync as mkdirOf, mkdtempSync as mkdtempOf, rmSync as rmOf, writeFileSync as writeOf } from "node:fs";

async function asLinuxWithProc(files, ctimes, work) {
  const dir = mkdtempOf(join(tmpdirOf(), "s1-proc-"));
  const served = new Map();
  for (const [path, text] of Object.entries(files)) { const f = join(dir, "f" + served.size); writeOf(f, text); served.set(path, f); }
  const realOpen = fsMutable.openSync, realLstat = fsMutable.lstatSync, platform = Object.getOwnPropertyDescriptor(process, "platform");
  fsMutable.openSync = function (path, ...rest) { return realOpen.call(this, typeof path === "string" && served.has(path) ? served.get(path) : path, ...rest); };
  fsMutable.lstatSync = function (path, ...rest) {
    if (typeof path === "string" && Object.hasOwn(ctimes, path)) return { ctimeMs: ctimes[path], isFile: () => false, isDirectory: () => true, isSymbolicLink: () => false };
    return realLstat.call(this, path, ...rest);
  };
  syncBuiltins();
  Object.defineProperty(process, "platform", { ...platform, value: "linux" });
  try { return await work(); } finally {
    Object.defineProperty(process, "platform", platform);
    fsMutable.openSync = realOpen; fsMutable.lstatSync = realLstat; syncBuiltins();
    rmOf(dir, { recursive: true, force: true });
  }
}
const procLine = (pid, ticks) => { const f = Array.from({ length: 50 }, (_, i) => String(i + 3)); f[0] = "S"; f[19] = String(ticks); return pid + " (node) " + f.join(" ") + "\n"; };

for (const [name, implausible] of [["a live holder whose /proc entry was first looked at 10 s after it wrote its slot (a ctime 10 s late): field 22 gives its true start, so it HOLDS its slot", false], ["the same holder with an implausible field 22 (a start after now): unsure, so it HOLDS its slot (the guard)", true]]) {
  test("the start time through a seam, on every system (the gate-08 kernel showed no late ctime): " + name + "; admission takes another slot and never this one", { ...POSIX, timeout: 60_000 }, async () => {
    const { slotHeld, admit, processStart, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
    const monoAtSpawn = monoNowMs();
    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
    const spawnedAt = Date.now();
    const root = mkdtempOf(join(tmpdirOf(), "s1-adm-"));
    try {
      await sleep(200);
      const up = 5_000, wrote = spawnedAt + 50;
      const childTicks = implausible ? (up + 30) * 100 : Math.round((up - (Date.now() - spawnedAt) / 1000) * 100);
      const files = {
        "/proc/uptime": up + ".00 1.00\n",
        "/proc/self/stat": procLine(process.pid, Math.round((up - process.uptime()) * 100)),
        ["/proc/" + process.pid + "/stat"]: procLine(process.pid, Math.round((up - process.uptime()) * 100)),
        ["/proc/" + child.pid + "/stat"]: procLine(child.pid, childTicks),
      };
      const ctimes = { ["/proc/" + child.pid]: wrote + 10_000, ["/proc/" + process.pid]: Date.now() + 10_000 };
      const slot = { v: SLOT_VERSION, route: "r", generation: "holder-generation", writtenAt: wrote, front: { pid: child.pid, wall: spawnedAt, mono: monoAtSpawn, budgetMs: 3_600_000 } };
      const dir = join(root, "run", "workers", "r");
      mkdirOf(dir, { recursive: true, mode: 0o700 });
      for (const d of [join(root, "run"), join(root, "run", "workers"), dir]) fsMutable.chmodSync(d, 0o700);
      writeOf(join(dir, "slot-0.json"), JSON.stringify(slot), { mode: 0o600 });
      const { lookup, wallBefore, wallAfter, held, taken } = await asLinuxWithProc(files, ctimes, async () => {
        // Astra 20261212T210527Z: the default lookup itself (processStart), so that a lookup that always answers "unknown" (and
        // so always holds) is caught: case (a) must give the served field-22 start, case (b) must give no start.
        const wallBefore = Date.now(), lookup = await processStart(child.pid), wallAfter = Date.now();
        return { lookup, wallBefore, wallAfter, held: await slotHeld(slot), taken: await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }) };
      });
      if (implausible) assert.equal(lookup, undefined, "an implausible field 22 gives no start (unsure)");
      else {
        const ageMs = (up - childTicks / 100) * 1000; // the fixture's age of the child: uptime less its start, in ms
        assert.ok(Number.isFinite(lookup) && lookup >= wallBefore - ageMs - 10 && lookup <= wallAfter - ageMs + 10, "the lookup gives the served field-22 start (" + (lookup === undefined ? "unknown" : Math.round(lookup - (wallBefore - ageMs)) + " ms off") + ")");
      }
      assert.equal(held, true, "the live holder holds its slot (the ctime, 10 s late, must not decide)");
      assert.equal(taken.kind, "taken", "a free slot is taken: " + JSON.stringify(taken));
      assert.ok(taken.path.endsWith("slot-1.json"), "admission took " + taken.path + ", not the live holder's slot-0");
      assert.equal(JSON.parse(readFileSync(join(dir, "slot-0.json"), "utf8")).generation, "holder-generation", "the live holder's slot is untouched");
    } finally { child.kill("SIGKILL"); rmOf(root, { recursive: true, force: true }); }
  });
}

// ---------------------------------------------------------------- Astra 20261212T221341Z section 2 and 20261212T221510Z B4:
// no change to a slot after the caller is spent, and no slot published whose bytes no reader takes. The interleavings are
// controlled: the caller's remaining time turns to zero exactly when the held slot-0 is read again under the route's lock.
async function interleaving(work) {
  const realOpen = fsMutable.openSync, realLink = fsMutable.linkSync, realRename = fsMutable.renameSync;
  const seen = { links: [], renames: [], flip: false, watch: undefined, lock: undefined };
  fsMutable.openSync = function (path, ...rest) { if (typeof path === "string" && path === seen.watch && seen.lock !== undefined && fsMutable.existsSync(seen.lock)) seen.flip = true; return realOpen.call(this, path, ...rest); };
  fsMutable.linkSync = function (from, to, ...rest) { if (typeof to === "string" && /slot-\d+\.json$/.test(to)) seen.links.push(to.slice(to.lastIndexOf("/") + 1)); return realLink.call(this, from, to, ...rest); };
  fsMutable.renameSync = function (from, to, ...rest) { if (typeof to === "string" && /slot-\d+\.json$/.test(to)) seen.renames.push(to.slice(to.lastIndexOf("/") + 1)); return realRename.call(this, from, to, ...rest); };
  syncBuiltins();
  try { return await work(seen); } finally { fsMutable.openSync = realOpen; fsMutable.linkSync = realLink; fsMutable.renameSync = realRename; syncBuiltins(); }
}
const slotDirOf = (root) => { const dir = join(root, "run", "workers", "r"); mkdirOf(dir, { recursive: true, mode: 0o700 }); for (const d of [join(root, "run"), join(root, "run", "workers"), dir]) fsMutable.chmodSync(d, 0o700); return dir; };

for (const timely of [false, true]) {
  test("admission never links after the caller is spent (Astra 20261212T221341Z section 2): " + (timely ? "the control: still timely, it takes slot-1" : "spent while it re-reads the held slot-0 under the route's lock: expired, and NO link to another slot is ever made"), { ...POSIX, timeout: 60_000 }, async () => {
    const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
    const spawnedAt = Date.now(), monoAt = monoNowMs();
    const root = mkdtempOf(join(tmpdirOf(), "s1-late-link-"));
    try {
      await sleep(200);
      const dir = slotDirOf(root);
      writeOf(join(dir, "slot-0.json"), JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "holder", writtenAt: spawnedAt + 50, front: { pid: child.pid, wall: spawnedAt, mono: monoAt, budgetMs: 3_600_000 } }), { mode: 0o600 });
      const r = await interleaving(async (seen) => {
        seen.watch = join(dir, "slot-0.json"); seen.lock = join(dir, ".lock");
        const out = await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => (!timely && seen.flip ? 0 : 60_000));
        return { out, links: [...seen.links], flipped: seen.flip };
      });
      assert.ok(r.flipped, "slot-0 was read again under the route's lock (the interleaving happened)");
      if (timely) {
        assert.equal(r.out.kind, "taken", JSON.stringify(r.out));
        assert.deepEqual(r.links, ["slot-1.json"], "one link, to slot-1");
      } else {
        assert.equal(r.out.kind, "expired", JSON.stringify(r.out));
        assert.deepEqual(r.links, [], "no link was made after the caller was spent (not even a transient claim)");
        assert.equal(fsMutable.existsSync(join(dir, "slot-1.json")), false, "no slot-1");
      }
      assert.equal(JSON.parse(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8")).generation, "holder", "the held slot is untouched");
    } finally { child.kill("SIGKILL"); rmOf(root, { recursive: true, force: true }); }
  });
  test("a replacement never lands after the caller is spent (Astra 20261212T221341Z section 2): republish " + (timely ? "still timely: replaced" : "spent while it reads the slot under the lock: false, no rename, the slot as it was"), async () => {
    const { republish, SLOT_VERSION } = await import("../dist/front.js");
    const root = mkdtempOf(join(tmpdirOf(), "s1-late-rename-"));
    try {
      const dir = slotDirOf(root), path = join(dir, "slot-0.json");
      const original = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: 0, budgetMs: 24_000 } });
      writeOf(path, original, { mode: 0o600 });
      const r = await interleaving(async (seen) => {
        seen.watch = path; seen.lock = join(dir, ".lock");
        const ok = republish(path, "g", (x) => ({ ...x, worker: { pid: process.pid, publishedAt: Date.now() } }), 500, () => (!timely && seen.flip ? 0 : 60_000));
        return { ok, renames: [...seen.renames], flipped: seen.flip };
      });
      assert.ok(r.flipped, "the slot was read under the lock");
      if (timely) { assert.equal(r.ok, true); assert.ok(JSON.parse(fsMutable.readFileSync(path, "utf8")).worker !== undefined, "replaced"); }
      else {
        assert.equal(r.ok, false, "republish reports no replacement");
        assert.deepEqual(r.renames, [], "no rename was made after the caller was spent");
        assert.equal(fsMutable.readFileSync(path, "utf8"), original, "the slot is as it was");
      }
    } finally { rmOf(root, { recursive: true, force: true }); }
  });
}

test("a slot is never published with more bytes than a reader takes (Astra 20261212T221510Z B4): replacements of 4096 bytes are made, of 4097 bytes (also in UTF-8 two-byte text) are refused and leave the slot as it was; an initial slot too large is refused before any file is linked", async () => {
  const { republish, admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-slot-size-"));
  try {
    const dir = slotDirOf(root), path = join(dir, "slot-0.json");
    const base = { v: SLOT_VERSION, route: "r", generation: "g", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: 0, budgetMs: 24_000 } };
    writeOf(path, JSON.stringify(base), { mode: 0o600 });
    const padTo = (bytes, unit) => { const empty = Buffer.byteLength(JSON.stringify({ ...base, pad: "" })); const n = (bytes - empty) / Buffer.byteLength(unit); assert.ok(Number.isInteger(n), "padding fits exactly"); return { ...base, pad: unit.repeat(n) }; };
    const exact = padTo(4096, "a");
    assert.equal(republish(path, "g", () => exact), true, "4096 bytes: replaced");
    assert.equal(Buffer.byteLength(fsMutable.readFileSync(path)), 4096);
    const before = fsMutable.readFileSync(path, "utf8");
    assert.equal(republish(path, "g", () => padTo(4097, "a")), false, "4097 bytes: refused");
    assert.equal(fsMutable.readFileSync(path, "utf8"), before, "the slot as it was");
    const wide = { ...base, pad: "é".repeat(Math.ceil((4097 - Buffer.byteLength(JSON.stringify({ ...base, pad: "" }))) / 2)) };
    assert.ok(JSON.stringify(wide).length <= 4096 && Buffer.byteLength(JSON.stringify(wide)) > 4096, "fewer than 4097 characters, more than 4096 bytes");
    assert.equal(republish(path, "g", () => wide), false, "counted in bytes, not characters: refused");
    // The initial slot: a route text too long for a slot of 4096 bytes.
    const dir2 = join(root, "run", "workers", "big"); mkdirOf(dir2, { mode: 0o700 }); fsMutable.chmodSync(dir2, 0o700);
    const out = await admit(dir2, "x".repeat(4_100), { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 });
    assert.equal(out.kind, "refused", JSON.stringify(out));
    assert.deepEqual(fsMutable.readdirSync(dir2).filter((n) => !n.startsWith(".lock")), [], "no slot and no temporary file left");
  } finally { rmOf(root, { recursive: true, force: true }); }
});

test("S8 (6) on a fresh boot, through the Linux seam (the corrected hypothesis; Astra 20261212T224551Z): uptime 5 minutes, a live holder that started after the boot and before it wrote its slot, its budget clocks aged 11 minutes: held and late, so admission refuses and the slot is unchanged; no slot claims a write before the boot", { ...POSIX, timeout: 60_000 }, async () => {
  const { slotHeld, slotLate, admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
  const spawnedAt = Date.now();
  const root = mkdtempOf(join(tmpdirOf(), "s1-fresh-boot-"));
  try {
    await sleep(200);
    const up = 300; // seconds since boot
    const ownTicks = Math.round((up - process.uptime()) * 100);
    const childTicks = Math.round((up - (Date.now() - spawnedAt) / 1000) * 100); // started after the boot: its real age
    const files = { "/proc/uptime": up + ".00 1.00\n", "/proc/self/stat": procLine(process.pid, ownTicks), ["/proc/" + process.pid + "/stat"]: procLine(process.pid, ownTicks), ["/proc/" + child.pid + "/stat"]: procLine(child.pid, childTicks) };
    const now = Date.now(), aged = 11 * 60_000;
    const slot = { v: SLOT_VERSION, route: "r", generation: "holder", writtenAt: now, front: { pid: child.pid, wall: now - aged, mono: monoNowMs() - aged, budgetMs: 24_000 }, worker: { pid: child.pid, publishedAt: now } };
    assert.ok(slot.writtenAt - up * 1000 < now && slot.writtenAt > now - up * 1000, "the slot's write is after the boot");
    const dir = join(root, "run", "workers", "r");
    mkdirOf(dir, { recursive: true, mode: 0o700 });
    for (const d of [join(root, "run"), join(root, "run", "workers"), dir]) fsMutable.chmodSync(d, 0o700);
    const text = JSON.stringify(slot);
    writeOf(join(dir, "slot-0.json"), text, { mode: 0o600 });
    const out = await asLinuxWithProc(files, {}, async () => ({ held: await slotHeld(slot), late: slotLate(slot), admitted: await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }) }));
    assert.equal(out.held, true, "the live holder holds its slot");
    assert.equal(out.late, true, "its budget has passed");
    assert.equal(out.admitted.kind, "refused", "a held late slot refuses the admission: " + JSON.stringify(out.admitted));
    assert.equal(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8"), text, "the slot is unchanged");
  } finally { child.kill("SIGKILL"); rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- S54, the interleavings of section 3.4 points 6 and 7
// (STEP-1-DESIGN-05-r3; Astra 20261213T003250Z reproduced cases 3 to 5 on the Mac at 0bec5adb). A judgment holds for the exact
// bytes judged: the admission keeps the bytes of its one read, and under the route's lock takes a stale slot over only while
// it still holds exactly those bytes; any change discards the judgment (the slot then counts as held), a same-generation
// change included. Before the first change every slot of the route is looked at again for unreadability and lateness,
// formerly free and stale ones included; the caller's time is asked through the last read before a stale slot's removal.
// The changes are made at the holder check itself: when the admission asks the system for a holder's start (ps on macOS,
// /proc/<pid>/stat on Linux), between its read of the slot and the lock.
import cpMutable from "node:child_process";
async function duringProbe(pid, change, work) {
  const realExecFile = cpMutable.execFile, realOpen = fsMutable.openSync;
  const seen = { changed: false };
  const fire = () => { if (!seen.changed) { seen.changed = true; change(); } };
  cpMutable.execFile = function (file, args, ...rest) { if (file === "/bin/ps" && Array.isArray(args) && args.includes(String(pid))) fire(); return realExecFile.call(this, file, args, ...rest); };
  fsMutable.openSync = function (path, ...rest) { if (path === "/proc/" + pid + "/stat") fire(); return realOpen.call(this, path, ...rest); };
  syncBuiltins();
  try { return { out: await work(), changed: seen.changed }; } finally { cpMutable.execFile = realExecFile; fsMutable.openSync = realOpen; syncBuiltins(); }
}
const s54Cases = [
  { name: "unchanged live slot: kept, another index admitted", holder: "live", expect: { kind: "taken", at: "slot-1.json", slot0: "judged" } },
  { name: "unchanged stale slot: its index reused", holder: "other", expect: { kind: "taken", at: "slot-0.json", slot0: "mine" } },
  { name: "a stale generation released and a live generation placed there before the lock: the live one survives, another index admitted", holder: "other", change: "replace", expect: { kind: "taken", at: "slot-1.json", slot0: "live" } },
  { name: "the same generation republished with a live worker before the lock: the publication survives, another index admitted", holder: "other", change: "republish", expect: { kind: "taken", at: "slot-1.json", slot0: "republished" } },
  { name: "an index free at the reading filled with a live, late slot before the lock: refused, nothing changed", holder: "other", at: 1, change: "late-in-free", expect: { kind: "refused", slot0: "late" } },
  { name: "the caller's time spent at the last read before a stale slot's removal: expired, the stale slot not removed", holder: "other", spendAtLastRead: true, expect: { kind: "expired", slot0: "judged" } },
];
// The change is made when the admission asks the system for the holder's start: ps on macOS, /proc on Linux. Windows has no
// admission (the front is off there: design 2.5), so these run on Linux and macOS only.
for (const c of s54Cases) {
  test("S54 (STEP-1-DESIGN-05-r3 section 3.4 points 6 to 8; Astra 20261213T003250Z): " + c.name, { skip: process.platform === "win32" ? "the front and its admission are off on Windows (design 2.5)" : false }, async () => {
    const { admit, SLOT_VERSION, monoNowMs, slotName } = await import("../dist/front.js");
    // "live": the holder started before its slot was written (it holds); "other": a live process that started an hour after
    // the slot was written (known to be another process: the slot is stale), so that the holder check really asks the system.
    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
    const spawnedAt = Date.now(), monoAt = monoNowMs();
    const root = mkdtempOf(join(tmpdirOf(), "s1-s54-"));
    try {
      await sleep(200);
      const dir = slotDirOf(root), at = c.at ?? 0, judgedPath = join(dir, slotName(at));
      const wrote = c.holder === "live" ? spawnedAt + 50 : spawnedAt - 3_600_000;
      // Its budget runs two hours, so that a slot that turns held (by a change of the same generation) is not late.
      const judged = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "judged-generation", writtenAt: wrote, front: { pid: child.pid, wall: wrote, mono: monoAt - (spawnedAt - wrote), budgetMs: 7_200_000 } });
      writeOf(judgedPath, judged, { mode: 0o600 });
      const live = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "live-generation", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 } });
      const republished = JSON.stringify({ ...JSON.parse(judged), worker: { pid: process.pid, publishedAt: Date.now() } });
      const late = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "late-generation", writtenAt: Date.now() - 120_000, front: { pid: process.pid, wall: Date.now() - 120_000, mono: monoNowMs() - 120_000, budgetMs: 24_000 } });
      const change = () => {
        if (c.change === "replace") { fsMutable.unlinkSync(judgedPath); writeOf(judgedPath, live, { mode: 0o600 }); }
        if (c.change === "republish") { const tmp = judgedPath + ".t"; writeOf(tmp, republished, { mode: 0o600 }); fsMutable.renameSync(tmp, judgedPath); }
        if (c.change === "late-in-free") writeOf(join(dir, slotName(0)), late, { mode: 0o600 });
      };
      // The caller's time: spent at the SECOND read of the stale slot under the route's lock (Astra 20261213T013129Z: pin the
      // stage): the first is the locked rescan, the second the takeover's last read before the removal.
      let lockedOpens = 0;
      const realOpenC = fsMutable.openSync;
      if (c.spendAtLastRead) { fsMutable.openSync = function (path, ...rest) { if (path === judgedPath && fsMutable.existsSync(join(dir, ".lock"))) lockedOpens += 1; return realOpenC.call(this, path, ...rest); }; syncBuiltins(); }
      let r;
      try { r = await duringProbe(child.pid, change, () => admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => (c.spendAtLastRead && lockedOpens >= 2 ? 0 : 60_000))); }
      finally { if (c.spendAtLastRead) { fsMutable.openSync = realOpenC; syncBuiltins(); } }
      if (c.spendAtLastRead) assert.equal(lockedOpens, 2, "the caller was spent at the takeover's last read (the second locked read), not at the rescan");
      assert.ok(r.changed || c.change === undefined, "the change was made at the holder check (the interleaving happened)");
      assert.equal(r.out.kind, c.expect.kind, JSON.stringify(r.out));
      if (c.expect.at !== undefined) assert.ok(r.out.path.endsWith(c.expect.at), "admitted at " + r.out.path + ", expected " + c.expect.at);
      const slot0 = fsMutable.existsSync(join(dir, "slot-0.json")) ? fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8") : undefined;
      const expected = { judged, live, republished, late }[c.expect.slot0];
      if (c.expect.slot0 === "mine") assert.equal(JSON.parse(slot0).generation, r.out.generation, "the stale slot was taken over by this admission");
      else assert.equal(at === 0 ? slot0 : fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8"), expected, "slot-0 holds what it should: " + c.expect.slot0);
      if (c.expect.kind !== "taken") assert.deepEqual(fsMutable.readdirSync(dir).filter((n) => /^slot-\d+\.json$/.test(n)).sort(), at === 0 ? ["slot-0.json"] : ["slot-0.json", "slot-1.json"], "no slot was linked or removed");
    } finally { child.kill("SIGKILL"); rmOf(root, { recursive: true, force: true }); }
  });
}
test("S54 (STEP-1-DESIGN-05-r3 section 3.4 point 6; Astra 20261213T003250Z: readSmallFile decoded UTF-8 with replacement): a slot whose bytes are not valid UTF-8 is unreadable, never judged as the text a lossy decode gives: the admission refuses and changes nothing", async () => {
  const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-s54u-"));
  try {
    const dir = slotDirOf(root), path = join(dir, "slot-0.json");
    // A stale slot (its front long gone: a process id no system gives) whose generation holds a byte 0xFF: a lossy decode would
    // read it as the replacement character, and so would another such byte, so equal text would not mean equal bytes.
    const text = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g-QQ-x", writtenAt: Date.now() - 3_600_000, front: { pid: 2 ** 22 + 7, wall: Date.now() - 3_600_000, mono: monoNowMs() - 3_600_000, budgetMs: 24_000 } });
    const bytes = Buffer.from(text, "utf8"), at = bytes.indexOf(Buffer.from("QQ", "utf8"));
    const invalid = Buffer.concat([bytes.subarray(0, at), Buffer.from([0xff]), bytes.subarray(at + 2)]);
    writeOf(path, invalid, { mode: 0o600 });
    const out = await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => 60_000);
    assert.equal(out.kind, "refused", JSON.stringify(out));
    assert.deepEqual(fsMutable.readFileSync(path), invalid, "the slot's bytes are unchanged");
    assert.deepEqual(fsMutable.readdirSync(dir).filter((n) => /^slot-\d+\.json$/.test(n)), ["slot-0.json"], "nothing linked");
  } finally { rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- S54, section 3.4 point 7 at the mutation itself (Astra
// 20261213T013129Z, her reproduction): a LIVE holder whose budget runs out DURING the locked scan, or while the new slot's
// temporary file is written, must refuse the admission at the change itself (the instant before the link, the rename or the
// unlink). The holder's start comes from the deterministic lookup seam (admit's startOf), so no ps or /proc is asked.
async function holdAtOpen(match, ms, work) {
  // the hold is at the first look at the path (an absent slot is looked at by lstat only; a temporary file is opened)
  const realOpen = fsMutable.openSync, realLstat = fsMutable.lstatSync, seen = { held: 0 };
  const hold = (path) => { if (typeof path === "string" && match(path)) { seen.held += 1; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } };
  fsMutable.openSync = function (path, ...rest) { hold(path); return realOpen.call(this, path, ...rest); };
  fsMutable.lstatSync = function (path, ...rest) { hold(path); return realLstat.call(this, path, ...rest); };
  syncBuiltins();
  try { return { out: await work(), held: seen.held }; } finally { fsMutable.openSync = realOpen; fsMutable.lstatSync = realLstat; syncBuiltins(); }
}
for (const [where, ms] of [["slot-1 read under the lock, after slot-0", 10], ["slot-1 read under the lock, after slot-0", 500], ["the new slot's temporary file, before the link", 10], ["the new slot's temporary file, before the link", 500]]) {
  test("S54 (r3 section 3.4 point 7; Astra 20261213T013129Z): a live holder with about 300 ms of its budget left, the admission held " + ms + " ms at " + where + ": " + (ms > 300 ? "the holder turned late before the change: refused, no link" : "the control: taken at slot-1, slot-0 kept"), async () => {
    const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
    const root = mkdtempOf(join(tmpdirOf(), "s1-s54l-"));
    try {
      const dir = slotDirOf(root), budget = 24_000, leftMs = 300, startedAt = Date.now() - 60_000;
      const holder = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "holder", writtenAt: Date.now() - (budget - leftMs), front: { pid: process.pid, wall: Date.now() - (budget - leftMs), mono: monoNowMs() - (budget - leftMs), budgetMs: budget } });
      writeOf(join(dir, "slot-0.json"), holder, { mode: 0o600 });
      const lock = join(dir, ".lock");
      let once = false;
      const match = where.startsWith("slot-1") ? (p) => p === join(dir, "slot-1.json") && fsMutable.existsSync(lock) && !once && (once = true) : (p) => /\.slot-\d+\.json\.tmp$/.test(p);
      const r = await holdAtOpen(match, ms, () => admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => 60_000, async () => startedAt));
      assert.ok(r.held >= 1, "the hold happened at " + where);
      const names = fsMutable.readdirSync(dir).filter((n) => /^slot-\d+\.json$/.test(n)).sort();
      if (ms > leftMs) {
        assert.equal(r.out.kind, "refused", "the holder turned late before the change: " + JSON.stringify(r.out));
        assert.deepEqual(names, ["slot-0.json"], "no link was made");
      } else {
        assert.equal(r.out.kind, "taken", JSON.stringify(r.out));
        assert.ok(r.out.path.endsWith("slot-1.json"));
      }
      assert.equal(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8"), holder, "the holder's slot is untouched");
    } finally { rmOf(root, { recursive: true, force: true }); }
  });
}
test("S54 (r3 section 3.4 point 7; Astra 20261213T013129Z): a later slot that turns unreadable before the lock while an earlier index fits: refused, nothing linked", async () => {
  const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-s54x-"));
  try {
    const dir = slotDirOf(root), startedAt = Date.now() - 60_000;
    // slot-0 is free; slot-3 is held by this live process; when its holder is asked about, slot-5 is made a folder (no slot).
    writeOf(join(dir, "slot-3.json"), JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "live", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 } }), { mode: 0o600 });
    let changed = false;
    const out = await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => 60_000, async () => { if (!changed) { changed = true; fsMutable.mkdirSync(join(dir, "slot-5.json"), { mode: 0o700 }); } return startedAt; });
    assert.ok(changed);
    assert.equal(out.kind, "refused", JSON.stringify(out));
    assert.equal(fsMutable.existsSync(join(dir, "slot-0.json")), false, "the earlier free index was not taken");
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("S54 (Astra 20261213T013129Z, the initial scan): the caller's time is asked before each read and before each holder question, and a question is bounded by what is left: a caller spent during the first question asks no second one and links nothing", async () => {
  const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-s54t-"));
  try {
    const dir = slotDirOf(root);
    const slot = (g, pid) => JSON.stringify({ v: SLOT_VERSION, route: "r", generation: g, writtenAt: Date.now(), front: { pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 }, worker: { pid, publishedAt: Date.now() } });
    writeOf(join(dir, "slot-0.json"), slot("a", process.pid), { mode: 0o600 });
    writeOf(join(dir, "slot-1.json"), slot("b", process.pid), { mode: 0o600 });
    const t0 = performance.now(), until = t0 + 300; let asked = 0;
    // Each question takes 500 ms and then says "another process" (a start after the slot was written), so that the slot's
    // second holder (its worker) would be asked next. The caller has 300 ms. A timer can end up to 2 ms early, and a caller with
    // 1 ms left may rightly take a free slot; so this caller's clock counts less than 5 ms as spent.
    const left = () => { const v = until - performance.now(); return v < 5 ? 0 : v; };
    const out = await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, left, () => { asked += 1; return new Promise((done) => setTimeout(() => done(Date.now() + 10_000), 500)); });
    const took = performance.now() - t0;
    assert.equal(out.kind, "expired", JSON.stringify(out));
    assert.equal(asked, 1, "one question; none (the second holder's included) after the caller was spent");
    assert.ok(took < 450, "the question was bounded by what was left (300 ms): the admission took " + Math.round(took) + " ms");
    assert.deepEqual(fsMutable.readdirSync(dir).filter((n) => /^slot-\d+\.json$/.test(n)).sort(), ["slot-0.json", "slot-1.json"]);
  } finally { rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- B3 (STEP-1-DESIGN-05-r3 section 3.2, "The session is the
// protocol's"): one selector in each protocol gives the host session id to the protocol's own reading, to the worker and to
// every look, and one function hashes it (operator-lines.ts hostSessionKey). Cursor takes the first of conversation_id and
// session_id that is a text and not empty; Claude Code and Codex take session_id only.
test("B3 (r3 section 3.2): the worker publishes the hash of the protocol's own session id: a Cursor event carrying both conversation_id and a different session_id is published under conversation_id, as Cursor's reading keys the session", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip(["cursor", "beforeShellExecution"]), timeout: 60_000 }), async () => {
  const { createHash } = await import("node:crypto");
  const p = newProject({ agent: "cursor", allow: "write-file" });
  startSession(p, "cursor");
  const payload = { ...events.cursor.beforeShellExecution(p), session_id: "sess-other" };
  const handle = startHook(p, "cursor", "beforeShellExecution", payload, { env: { STEP1_HOLD: "history-open", STEP1_HOLD_WHO: "worker" } });
  try {
    await waitHeld(p, 20_000, "the history's open");
    const published = slots(p).map((s) => s.json?.hostSession).filter((h) => h !== undefined);
    const hash = (id) => createHash("sha256").update(id, "utf8").digest("hex").slice(0, 16);
    assert.deepEqual(published, [hash("conv-s1")], "published under conversation_id (" + hash("conv-s1") + "), not session_id (" + hash("sess-other") + ")");
  } finally { await releaseAndSettle(p); await handle.done; }
});
test("B3 (r3 section 3.2): the protocols' one selector: Cursor conversation_id first, then session_id, an empty text skipped; Claude Code and Codex session_id only", async () => {
  const { PROTOCOLS } = await import("../dist/protocols/index.js");
  assert.equal(PROTOCOLS.cursor.sessionIdOf({ conversation_id: "c", session_id: "s" }), "c");
  assert.equal(PROTOCOLS.cursor.sessionIdOf({ conversation_id: "", session_id: "s" }), "s");
  assert.equal(PROTOCOLS.cursor.sessionIdOf({ conversation_id: 7, session_id: "s" }), "s");
  assert.equal(PROTOCOLS.cursor.sessionIdOf({}), undefined);
  for (const id of ["claude-code", "codex"]) {
    assert.equal(PROTOCOLS[id].sessionIdOf({ session_id: "s", conversation_id: "c" }), "s");
    assert.equal(PROTOCOLS[id].sessionIdOf({ conversation_id: "c" }), undefined);
    assert.equal(PROTOCOLS[id].sessionIdOf({ session_id: "" }), undefined);
  }
  // the protocol's own reading uses the same selector
  assert.equal(PROTOCOLS.cursor.parse("beforeShellExecution", { conversation_id: "c", session_id: "s", command: "ls", cwd: "/" }).sessionId, "c");
});

// ---------------------------------------------------------------- the mark (STEP-1-DESIGN-05-r3 section 3.2; S49, S51): a worker
// marks its slot (recording: the route's next number, with its hashed host session) as the first step of handing over a
// reply that writes may follow, before the reply's frame is built; a reply that no write follows gets none. Numbered under
// the route's lock from a complete, valid view of the route's worker slots, or not at all, inside 100 ms.
const markOf = (p) => slots(p).map((s) => ({ name: s.name, recording: s.json?.recording, hostSession: s.json?.hostSession, keys: s.json === undefined ? [] : Object.keys(s.json).sort() }));
for (const [kind, allow, payload, writes] of [["a deny (writes follow)", "run-shell", (p) => events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), true], ["an allowed call (no write follows)", "run-shell", (p) => events["claude-code"].tool(p, "Bash", { command: "ls" }), false]]) {
  test("S49 (r3 section 3.2): " + kind + ": " + (writes ? "the slot carries the mark (1, with its hashed host session) before the reply is handed over, and nothing of the verdict" : "no mark"), withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
    const p = newProject({ allow });
    startSession(p);
    const handle = startHook(p, "claude-code", "PreToolUse", payload(p), { env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker" } });
    try {
      await waitHeld(p, 20_000, "the reply's hand-over");
      const marks = markOf(p);
      assert.equal(marks.length, 1, JSON.stringify(marks));
      if (writes) {
        assert.equal(marks[0].recording, 1, "marked with the route's next number: " + JSON.stringify(marks));
        assert.match(String(marks[0].hostSession), /^[0-9a-f]{16}$/);
        const allowed = ["config", "front", "generation", "hostSession", "recording", "route", "v", "worker", "writtenAt"];
        assert.deepEqual(marks[0].keys.filter((k) => !allowed.includes(k)), [], "only identity and coordination fields: " + JSON.stringify(marks[0].keys));
        assert.ok(!marks[0].keys.some((k) => /verdict|reason|tool|decision|text/i.test(k)), "nothing of the verdict in the slot");
      } else assert.equal(marks[0].recording, undefined, "no mark for a reply that no write follows");
    } finally { await releaseAndSettle(p); await handle.done; }
  });
}
test("S49/S51 units (r3 section 3.2): markRecording numbers from a complete, valid view under the route's lock, or publishes nothing", async () => {
  const { markRecording, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-mark-"));
  try {
    const dir = slotDirOf(root);
    const slot = (g, extra = {}) => JSON.stringify({ v: SLOT_VERSION, route: "r", generation: g, writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, worker: { pid: process.pid, publishedAt: Date.now() }, ...extra });
    const put = (i, text) => writeOf(join(dir, "slot-" + i + ".json"), text, { mode: 0o600 });
    const read = (i) => JSON.parse(fsMutable.readFileSync(join(dir, "slot-" + i + ".json"), "utf8"));
    // the first mark of a route is 1; the next is one more than the largest standing
    put(0, slot("g0")); put(1, slot("g1")); put(2, slot("g2"));
    assert.equal(markRecording(dir, join(dir, "slot-0.json"), "g0", "aaaaaaaaaaaaaaaa", undefined, "r"), 1);
    assert.equal(markRecording(dir, join(dir, "slot-1.json"), "g1", "aaaaaaaaaaaaaaaa", undefined, "r"), 2);
    assert.deepEqual([read(0).recording, read(0).hostSession, read(1).recording], [1, "aaaaaaaaaaaaaaaa", 2]);
    // Astra's case: marks 1 and 2 stand and the third worker cannot read the second slot: no mark, nothing published
    const before = fsMutable.readFileSync(join(dir, "slot-2.json"));
    const second = fsMutable.readFileSync(join(dir, "slot-1.json"));
    fsMutable.unlinkSync(join(dir, "slot-1.json")); fsMutable.mkdirSync(join(dir, "slot-1.json"));
    assert.equal(markRecording(dir, join(dir, "slot-2.json"), "g2", "aaaaaaaaaaaaaaaa", undefined, "r"), undefined, "no complete view: no mark");
    assert.deepEqual(fsMutable.readFileSync(join(dir, "slot-2.json")), before, "nothing published");
    // the control: the second slot readable again: the third worker takes 3
    fsMutable.rmdirSync(join(dir, "slot-1.json")); writeOf(join(dir, "slot-1.json"), second, { mode: 0o600 });
    assert.equal(markRecording(dir, join(dir, "slot-2.json"), "g2", "aaaaaaaaaaaaaaaa", undefined, "r"), 3);
    // a malformed mark, or one that is no safe whole number, gives no complete view
    for (const bad of ["x", -1, 0, 1.5, Number.MAX_SAFE_INTEGER]) {
      put(5, slot("g5", { recording: bad })); put(6, slot("g6"));
      assert.equal(markRecording(dir, join(dir, "slot-6.json"), "g6", "aaaaaaaaaaaaaaaa", undefined, "r"), undefined, "a standing mark " + JSON.stringify(bad) + ": no mark");
      assert.equal(read(6).recording, undefined);
    }
    fsMutable.unlinkSync(join(dir, "slot-5.json"));
    // a generation that does not agree: nothing
    assert.equal(markRecording(dir, join(dir, "slot-6.json"), "not-g6", "aaaaaaaaaaaaaaaa", undefined, "r"), undefined);
    // the route's lock held past 100 ms: no mark, and not much past 100 ms
    writeOf(join(dir, ".lock"), process.pid + " 0123456789abcdef", { mode: 0o600 });
    const t0 = performance.now();
    assert.equal(markRecording(dir, join(dir, "slot-6.json"), "g6", "aaaaaaaaaaaaaaaa", undefined, "r"), undefined);
    const took = performance.now() - t0;
    assert.ok(took >= 90 && took < 400, "gave up at its 100 ms: " + Math.round(took) + " ms");
    fsMutable.unlinkSync(join(dir, ".lock"));
    // the caller's time spent: nothing
    assert.equal(markRecording(dir, join(dir, "slot-6.json"), "g6", "aaaaaaaaaaaaaaaa", () => 0, "r"), undefined);
    assert.equal(read(6).recording, undefined);
  } finally { rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- Astra 20261213T023659Z, piece 1: no start lookup begins after
// the caller's time is spent (asked again after the existence check, right before the lookup), and an answer that comes after
// the question's absolute deadline (an overdue callback ahead of its timer) is unsure.
test("S54 (Astra 20261213T023659Z): an existence check that takes 130 ms with 90 ms left: no start lookup is begun after the caller is spent; expired, the slot kept", async () => {
  const { admit, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-s54e-"));
  const realKill = process.kill;
  try {
    const dir = slotDirOf(root), text = JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 } });
    writeOf(join(dir, "slot-0.json"), text, { mode: 0o600 });
    process.kill = function (pid, sig) { if (sig === 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 130); return realKill.call(this, pid, sig); };
    let lookups = 0;
    const until = performance.now() + 90;
    const out = await admit(dir, "r", { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, () => until - performance.now(), async () => { lookups += 1; return Date.now() - 60_000; });
    process.kill = realKill;
    assert.equal(out.kind, "expired", JSON.stringify(out));
    assert.equal(lookups, 0, "no start lookup was begun after the caller was spent");
    assert.equal(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8"), text);
  } finally { process.kill = realKill; rmOf(root, { recursive: true, force: true }); }
});
test("S54 (Astra 20261213T023659Z): an answer that comes after the question's absolute deadline (an overdue callback ahead of its timer) is unsure, and unsure holds", async () => {
  const { slotHeld, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const slot = { v: SLOT_VERSION, route: "r", generation: "g", writtenAt: Date.now() - 3_600_000, front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 } };
  const until = performance.now() + 100;
  // The lookup answers "another process" by a timer of 50 ms; the process is then blocked 200 ms (synchronous work), so the
  // answer's callback and the question's own 100 ms timer are both overdue, and the answer's runs first.
  const pending = slotHeld(slot, () => new Promise((done) => setTimeout(() => done(Date.now() + 10_000), 50)), () => until - performance.now());
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
  const held = await pending;
  assert.equal(held, true, "an answer past the question's absolute deadline is unsure: held");
  // the control: in time, "another process" is not a holder
  const until2 = performance.now() + 1_000;
  assert.equal(await slotHeld(slot, () => Promise.resolve(Date.now() + 10_000), () => until2 - performance.now()), false);
});

// The mark's clearing (r3 section 3.2; S49; B1): cleared, by one more replacement, when the recording has settled (the tracked
// writes, then the recorder's runtimes closed and awaited), after today's hook has returned: not at "done", not at the hook's
// return, and not kept by a handle that has nothing to do with the recording. The slot itself stays until the worker leaves.
test("S49 (r3 section 3.2, B1): the mark stands while the refusal's append is held, and is cleared once it has settled, while an unrelated handle keeps the worker (and its slot) alive", withLinuxAccountSkip({ ...POSIX, timeout: 90_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker", STEP1_WORKER_MODE: "linger" } });
  try {
    await waitHeld(p, 20_000, "the refusal's append");
    const r = await answerWithin(handle, 10_000);
    assert.ok(r !== undefined && r.code === 2, "the deny was answered");
    await sleep(1_000);
    assert.equal(markOf(p).find((m) => m.recording !== undefined)?.recording, 1, "the mark stands while the append is held: " + JSON.stringify(markOf(p)));
    const { release } = await import("./support/step1-harness.mjs");
    release(p);
    let seen;
    for (const end = Date.now() + 8_000; Date.now() < end; await sleep(100)) { seen = markOf(p); if (seen.length === 1 && seen[0].recording === undefined) break; }
    assert.ok(readdirSync(p.s1).some((n) => n.startsWith("linger.")), "the worker lingers on an unrelated handle");
    assert.deepEqual(seen.map((m) => [m.name, m.recording]), [["slot-0.json", undefined]], "the mark is cleared once the recording settled, while the slot stays (the worker lingers): " + JSON.stringify(seen));
  } finally { await releaseAndSettle(p); await handle.done; }
});
test("S49 units (B1): settleRecording awaits every tracked unit (one handed in during the settlement included), then closes each runtime once and awaits it; a close that fails is counted, never thrown", async () => {
  const { trackRuntime, trackWork, settleRecording, beginRecordingScope } = await import("../dist/recording.js");
  beginRecordingScope(); // the worker's scope (Astra 20261213T060353Z: nothing is tracked outside one)
  const order = [];
  let closes = 0;
  trackRuntime({ close: async () => { closes += 1; order.push("close-a"); } });
  trackRuntime({ close: async () => { order.push("close-b"); throw new Error("EIO"); } });
  let later;
  trackWork(new Promise((done) => setTimeout(() => { order.push("unit-1"); later = trackWork(new Promise((d2) => setTimeout(() => { order.push("unit-2"); d2(); }, 30))); done(); }, 20)));
  trackWork(Promise.reject(new Error("a failed unit"))).catch(() => undefined);
  const out = await settleRecording();
  assert.ok(later !== undefined);
  assert.deepEqual(order, ["unit-1", "unit-2", "close-a", "close-b"], "every unit settled before any close");
  assert.equal(closes, 1, "each runtime closed once");
  assert.deepEqual(out, { closeFailures: 1 });
  assert.deepEqual(await settleRecording(), { closeFailures: 0 }, "a second settlement closes nothing again");
});

// ---------------------------------------------------------------- Astra 20261213T033704Z: the mark's own bound, the route's lock
// under a short write, and the complete view for marks.
test("S49 (Astra 20261213T033704Z, 1): a slow last read of the caller's time after the temporary file is written (145 ms) puts the marking past its 100 ms: no rename is begun, no mark; the 5 ms control marks", async () => {
  const { markRecording, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-markt-"));
  try {
    const dir = slotDirOf(root);
    for (const [ms, expect] of [[5, 1], [145, undefined]]) {
      writeOf(join(dir, "slot-0.json"), JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g0", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 } }), { mode: 0o600 });
      const realRename = fsMutable.renameSync; let renames = 0;
      fsMutable.renameSync = function (...a) { renames += 1; return realRename.apply(this, a); };
      syncBuiltins();
      // the caller's time: plenty, but its read is slow once the temporary file is there (as frontLeft rereads the slot)
      const left = () => { if (fsMutable.readdirSync(dir).some((n) => n.endsWith(".tmp"))) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); return 60_000; };
      let out;
      try { out = markRecording(dir, join(dir, "slot-0.json"), "g0", "aaaaaaaaaaaaaaaa", left, "r"); } finally { fsMutable.renameSync = realRename; syncBuiltins(); }
      assert.equal(out, expect, ms + " ms");
      assert.equal(renames, expect === undefined ? 0 : 1, ms + " ms: rename attempts");
      assert.equal(JSON.parse(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8")).recording, expect);
      assert.deepEqual(fsMutable.readdirSync(dir).filter((n) => n.endsWith(".tmp")), [], "no temporary file left");
    }
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("S49/S51 (Astra 20261213T033704Z, complete view): a peer slot of another route, or a marked peer whose host session is no 16-hex hash, gives no complete view: no mark", async () => {
  const { markRecording, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-markv-"));
  try {
    const dir = slotDirOf(root);
    const slot = (g, extra = {}) => JSON.stringify({ v: SLOT_VERSION, route: "r", generation: g, writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, ...extra });
    for (const peer of [slot("p", { route: "another" }), slot("p", { recording: 4, hostSession: "not-a-hash" }), slot("p", { recording: 4 })]) {
      writeOf(join(dir, "slot-0.json"), slot("g0"), { mode: 0o600 });
      writeOf(join(dir, "slot-1.json"), peer, { mode: 0o600 });
      assert.equal(markRecording(dir, join(dir, "slot-0.json"), "g0", "aaaaaaaaaaaaaaaa", undefined, "r"), undefined, "peer " + peer.slice(0, 120));
    }
  } finally { rmOf(root, { recursive: true, force: true }); }
});
for (const [kind, fault] of [["a short write (1 byte)", (fd, data) => 1], ["no progress (0 bytes)", () => 0], ["an interrupted write (EINTR)", () => { throw Object.assign(new Error("interrupted"), { code: "EINTR" }); }]]) {
  test("routeLock (Astra 20261213T033704Z, 2): " + kind + " of the lock's owner record: no lock is had, the caller's own partial file is removed (by identity), and the next caller gets the lock", async () => {
    const { routeLock } = await import("../dist/front.js");
    const root = mkdtempOf(join(tmpdirOf(), "s1-lockw-"));
    try {
      const dir = slotDirOf(root);
      const realWrite = fsMutable.writeSync;
      fsMutable.writeSync = function (fd, data, ...rest) { if (typeof data === "string" && /^[1-9][0-9]* [0-9a-f]{16}$/.test(data)) { const n = fault(fd, data); if (n > 0) realWrite.call(this, fd, data.slice(0, n)); return n; } return realWrite.call(this, fd, data, ...rest); };
      syncBuiltins();
      let release;
      try { release = routeLock(dir, 200); } finally { fsMutable.writeSync = realWrite; syncBuiltins(); }
      assert.equal(release, undefined, "no lock without its complete owner record");
      assert.equal(fsMutable.existsSync(join(dir, ".lock")), false, "the caller's own partial lock file was removed");
      const next = routeLock(dir, 200);
      assert.equal(typeof next, "function", "the next caller gets the lock");
      next();
      assert.equal(fsMutable.existsSync(join(dir, ".lock")), false);
    } finally { rmOf(root, { recursive: true, force: true }); }
  });
}
test("routeLock (Astra 20261213T033704Z, 2): an unknown holder (a lock file whose text is short) is never removed: the next caller waits its bound and gets nothing", async () => {
  const { routeLock } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-lockx-"));
  try {
    const dir = slotDirOf(root);
    writeOf(join(dir, ".lock"), "1", { mode: 0o600 });
    const t0 = performance.now();
    assert.equal(routeLock(dir, 150), undefined);
    const took = performance.now() - t0;
    assert.ok(took >= 140 && took < 1_000, "bounded by its wait: " + Math.round(took));
    assert.equal(fsMutable.readFileSync(join(dir, ".lock"), "utf8"), "1", "the unknown holder's file is untouched");
  } finally { rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- Astra 20261213T043440Z: a close error of the route lock is a
// failed lock (no mark, the reply unchanged), never an escape; the route checked against the route the worker expects.
async function closeFailsOnLock(work) {
  const realOpen = fsMutable.openSync, realClose = fsMutable.closeSync, lockFds = new Set(); let failed = 0;
  fsMutable.openSync = function (path, flags, ...rest) { const fd = realOpen.call(this, path, flags, ...rest); if (typeof path === "string" && path.endsWith("/.lock") && typeof flags === "number" && (flags & fsMutable.constants.O_EXCL) !== 0) lockFds.add(fd); return fd; };
  fsMutable.closeSync = function (fd) { realClose.call(this, fd); if (lockFds.delete(fd)) { failed += 1; throw Object.assign(new Error("injected close failure"), { code: "EIO" }); } };
  syncBuiltins();
  try { return { out: await work(), failed }; } finally { fsMutable.openSync = realOpen; fsMutable.closeSync = realClose; syncBuiltins(); }
}
test("routeLock and markRecording (Astra 20261213T043440Z, 1): a close error after the complete owner record: no lock (the caller's own name released, by identity), markRecording returns no mark and never throws, and the next caller gets the lock", async () => {
  const { routeLock, markRecording, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-lockc-"));
  try {
    const dir = slotDirOf(root);
    const r = await closeFailsOnLock(() => routeLock(dir, 200));
    assert.equal(r.failed, 1, "the close failed once");
    assert.equal(r.out, undefined, "no lock after a close error");
    assert.equal(fsMutable.existsSync(join(dir, ".lock")), false, "the caller's own lock file was released");
    writeOf(join(dir, "slot-0.json"), JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g0", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 } }), { mode: 0o600 });
    let thrown;
    const m = await closeFailsOnLock(() => { try { return markRecording(dir, join(dir, "slot-0.json"), "g0", "aaaaaaaaaaaaaaaa", undefined, "r"); } catch (error) { thrown = error; return "threw"; } });
    assert.equal(thrown, undefined, "markRecording never throws");
    assert.equal(m.out, undefined, "no mark");
    assert.equal(JSON.parse(fsMutable.readFileSync(join(dir, "slot-0.json"), "utf8")).recording, undefined);
    const next = routeLock(dir, 200);
    assert.equal(typeof next, "function", "the next caller gets the lock"); next();
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("markRecording (Astra 20261213T043440Z, 2): every slot, its own included, must carry the route the worker expects; a malformed host session argument marks nothing", async () => {
  const { markRecording, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-markr-"));
  try {
    const dir = slotDirOf(root);
    const own = (extra) => JSON.stringify({ v: SLOT_VERSION, route: "r", generation: "g0", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 24_000 }, ...extra });
    for (const [what, text, session, expect] of [["a lone own slot of another route", own({ route: "another" }), "aaaaaaaaaaaaaaaa", undefined], ["a lone own slot without a route", own({ route: undefined }), "aaaaaaaaaaaaaaaa", undefined], ["a malformed host session", own({}), "not-a-hash", undefined], ["the control", own({}), "aaaaaaaaaaaaaaaa", 1]]) {
      writeOf(join(dir, "slot-0.json"), text, { mode: 0o600 });
      assert.equal(markRecording(dir, join(dir, "slot-0.json"), "g0", session, undefined, "r"), expect, what);
    }
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("S49 (Astra 20261213T043440Z, 1), a real worker: the close of its marking's route lock fails (EIO): no mark, and the reply stands unchanged (the policy deny, exit 2), never HOOK_NO_ANSWER", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_WORKER_LOCK_CLOSE_EIO: "3", STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker" } });
  try {
    await waitHeld(p, 20_000, "the reply's hand-over");
    assert.ok(readdirSync(p.s1).some((n) => n.startsWith("lock-close-eio.")), "the marking lock's close failed");
    const marks = markOf(p);
    assert.equal(marks.length, 1);
    assert.match(String(marks[0].hostSession), /^[0-9a-f]{16}$/, "the metadata was published (the failure was the marking's)");
    assert.equal(marks[0].recording, undefined, "no mark");
    const { release } = await import("./support/step1-harness.mjs");
    release(p);
    const r = await answerWithin(handle, 15_000);
    assert.ok(r !== undefined && r.code === 2, "exit 2");
    assert.equal(frontReason(r), undefined, "the worker's policy deny, not a front refusal: " + r.stderr);
  } finally { await releaseAndSettle(p); await handle.done; }
});
test("routeLock (Astra 20261213T043440Z, the control): a short write whose partial file was moved away and replaced by another holder: that holder is left alone", async () => {
  const { routeLock } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-lockm-"));
  try {
    const dir = slotDirOf(root), path = join(dir, ".lock");
    const realWrite = fsMutable.writeSync;
    fsMutable.writeSync = function (fd, data, ...rest) {
      if (typeof data === "string" && /^[1-9][0-9]* [0-9a-f]{16}$/.test(data)) { realWrite.call(this, fd, data.slice(0, 1)); fsMutable.renameSync(path, path + ".moved"); realWrite.call(this, fsMutable.openSync(path, "wx", 0o600), "4242 0123456789abcdef"); return 1; }
      return realWrite.call(this, fd, data, ...rest);
    };
    syncBuiltins();
    let release;
    try { release = routeLock(dir, 100); } finally { fsMutable.writeSync = realWrite; syncBuiltins(); }
    assert.equal(release, undefined);
    assert.equal(fsMutable.readFileSync(path, "utf8"), "4242 0123456789abcdef", "the other holder's lock is untouched");
  } finally { rmOf(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- S47, L14 (b) (STEP-1-DESIGN-05-r3 sections 3.2 and 3.3): a tool
// call's worker, after publishing its hashed host session and before today's hook runs, waits for the predecessors its one
// look saw: marked slots of its own host session on its route whose worker is alive. The wait ends when they are gone, or 10 s
// after the front's origin; the front's limit runs on. Calls of another session, and calls whose look came before a mark, do
// not wait. Here call A (a deny) is held in its refusal's append, its mark standing; call B is an allowed call of the route.
const startA = (p) => startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker" } });
for (const [kind, session, waits] of [["(3) a call of the same session whose look comes after the earlier call's mark", undefined, true], ["(1) a call of another host session during the recording", "thr_other", false]]) {
  test("S47 " + kind + ": " + (waits ? "waits for the recording, and goes on once the mark is gone" : "does not wait"), withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
    const p = newProject({ allow: "run-shell" });
    startSession(p);
    const a = startA(p);
    let b;
    try {
      await waitHeld(p, 20_000, "A's refusal append");
      assert.equal(markOf(p).find((m) => m.recording !== undefined)?.recording, 1, "A's mark stands");
      b = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }, session), {});
      const early = await answerWithin(b, 4_000);
      if (waits) {
        assert.equal(early, undefined, "B waited while A's recording was held: " + JSON.stringify(early && { code: early.code, out: early.stdout + early.stderr }));
        const { release } = await import("./support/step1-harness.mjs");
        const releasedAt = performance.now() - b.t0;
        release(p);
        const r = await answerWithin(b, 15_000);
        assert.ok(r !== undefined, "B answered once A's mark was gone");
        assert.ok(r.exitMs - releasedAt < 5_000, "B went on soon after A's recording settled: " + Math.round(r.exitMs - releasedAt) + " ms");
        assert.equal(frontReason(r), undefined, "B's own answer, not a front refusal: " + r.stderr);
        assert.ok(isAllowed("claude-code", r), "B's own allow (Astra 20261213T074006Z: a policy deny is no parallel decision either)");
      } else {
        assert.ok(early !== undefined, "B (another session) answered without waiting for A");
        assert.equal(frontReason(early), undefined, "B's own decision, not a front refusal (Astra 20261213T060353Z)");
      }
    } finally { await releaseAndSettle(p); await a.done; if (b !== undefined) await b.done; }
  });
}
test("S47 (2): a call of the same session whose look comes before the earlier call's mark (A held before it marks) does not wait", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "history-open", STEP1_HOLD_WHO: "worker" } });
  let b;
  try {
    await waitHeld(p, 20_000, "A's open");
    assert.equal(markOf(p).some((m) => m.recording !== undefined), false, "A has no mark yet");
    b = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), {});
    const early = await answerWithin(b, 4_000);
    assert.ok(early !== undefined, "B did not wait");
    assert.equal(frontReason(early), undefined, "B's own decision, not a front refusal (Astra 20261213T060353Z)");
    assert.ok(isAllowed("claude-code", early), "B's own allow (Astra 20261213T074006Z)");
  } finally { await releaseAndSettle(p); await a.done; if (b !== undefined) await b.done; }
});
test("S47 (3), the exact order (Astra 20261213T060353Z): B of the same session begins BEFORE A's answer, is held before its look, A then marks (held before its answer); B's look comes after A's mark: B waits, and answers only after A's answer, with its own allow", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const { release } = await import("./support/step1-harness.mjs");
  const b = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_HOLD: "before-look", STEP1_HOLD_WHO: "worker", STEP1_RELEASE_NAME: "release-b" } });
  let a;
  try {
    await waitHeld(p, 20_000, "B before its look");
    a = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker" } });
    for (const end = Date.now() + 20_000; Date.now() < end && !held(p).some((h) => h.what === "reply-handover"); ) await sleep(50);
    assert.ok(held(p).some((h) => h.what === "reply-handover"), "A is held before its answer");
    assert.equal(markOf(p).find((m) => m.recording !== undefined)?.recording, 1, "A's mark stands before its answer");
    writeFileSync(join(p.s1, "release-b"), "1"); // B looks now: after A's mark, while A's recording is pending
    assert.equal(await answerWithin(b, 3_000), undefined, "B waits for A");
    const releasedA = performance.now();
    release(p);
    const ra = await answerWithin(a, 15_000), rb = await answerWithin(b, 15_000);
    assert.ok(ra !== undefined && ra.code === 2 && frontReason(ra) === undefined, "A's policy deny");
    assert.ok(rb !== undefined && rb.code === 0 && frontReason(rb) === undefined, "B's own allow: " + rb?.stderr);
    assert.ok(b.t0 + rb.exitMs >= a.t0 + ra.exitMs, "B answered after A's answer");
    assert.ok(b.t0 + rb.exitMs >= releasedA, "B answered only after A was let go");
  } finally { writeFileSync(join(p.s1, "release-b"), "1"); await releaseAndSettle(p); await b.done; if (a !== undefined) await a.done; }
});
test("B1 scope (Astra 20261213T060353Z, 1): outside a worker's recording scope nothing is enrolled (an embedding caller's runtimes are not retained); inside one, settlement closes once and then releases every reference", async () => {
  const rec = await import("../dist/recording.js");
  assert.equal(typeof rec.beginRecordingScope, "function", "a scope owned by the worker");
  const before = rec.trackedCount();
  for (let i = 0; i < 4; i += 1) rec.trackRuntime({ close: async () => undefined });
  assert.equal(rec.trackedCount(), before, "four runtimes outside a scope: none retained");
  rec.beginRecordingScope();
  let closes = 0, later;
  rec.trackRuntime({ close: async () => { closes += 1; } });
  rec.trackWork(new Promise((done) => setTimeout(() => { later = true; done(); }, 30)));
  assert.equal(rec.trackedCount(), 1);
  assert.deepEqual(await rec.settleRecording(), { closeFailures: 0 });
  assert.equal(later, true, "the pending unit settled first");
  assert.equal(closes, 1);
  assert.equal(rec.trackedCount(), 0, "the scope's references are released after settlement");
});

// ---------------------------------------------------------------- Astra 20261213T074006Z and 074423Z: the shared wait (front.ts
// lookPredecessors and waitNoted): expiry checked before every read, on waking, around identity work and before a final clear;
// a known generation and mark followed through renames for an uncertain holder; identity asked at most once a second; only
// surviving observations carried on. The holders here are this live process (its start told by the lookup seam).
const waitSlot = (g, extra = {}) => JSON.stringify({ v: 1, route: "r", generation: g, writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: 0, budgetMs: 3_600_000 }, worker: { pid: process.pid, publishedAt: Date.now() }, hostSession: "aaaaaaaaaaaaaaaa", recording: 1, ...extra });
const budgetOf = (ms) => { const end = performance.now() + ms; return () => end - performance.now(); };
test("waitNoted (Astra 074006Z, 3): a noted slot removed during the last nap, after the budget ran out, does not make the wait clear", async () => {
  const { lookPredecessors, waitNoted } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-wn1-"));
  try {
    const dir = slotDirOf(root);
    writeOf(join(dir, "slot-0.json"), waitSlot("g0"), { mode: 0o600 });
    const same = async () => Date.now() - 60_000;
    const look = await lookPredecessors(dir, "slot-9.json", "aaaaaaaaaaaaaaaa", undefined, budgetOf(5_000), same);
    assert.equal(look.predecessors.length, 1);
    let spent = false;
    setTimeout(() => { spent = true; fsMutable.unlinkSync(join(dir, "slot-0.json")); }, 5);
    const out = await waitNoted(dir, look, "aaaaaaaaaaaaaaaa", undefined, () => (spent ? -1 : 5_000), same);
    assert.equal(out.end, "bound", "expired before the removal was seen: " + JSON.stringify(out));
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("lookPredecessors (Astra 074006Z, 3): an identity answer that comes after the budget is spent leaves the look incomplete, never complete and empty", async () => {
  const { lookPredecessors } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-wn2-"));
  try {
    const dir = slotDirOf(root);
    writeOf(join(dir, "slot-0.json"), waitSlot("g0"), { mode: 0o600 });
    const left = budgetOf(60);
    const look = await lookPredecessors(dir, "slot-9.json", "aaaaaaaaaaaaaaaa", undefined, left, () => new Promise((done) => setTimeout(() => done(Date.now() + 10_000), 40)).then((v) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50); return v; }));
    assert.ok(!(look.complete && look.predecessors.length === 0 && look.unresolved.length === 0), "not a clear look: " + JSON.stringify(look));
  } finally { rmOf(root, { recursive: true, force: true }); }
});
for (const [kind, change] of [["its mark cleared by a rename", (dir) => { const t = join(dir, "slot-0.json.t"); writeOf(t, waitSlot("g0", { recording: undefined }), { mode: 0o600 }); fsMutable.renameSync(t, join(dir, "slot-0.json")); }], ["a successor generation in its place", (dir) => { const t = join(dir, "slot-0.json.t"); writeOf(t, waitSlot("g1"), { mode: 0o600 }); fsMutable.renameSync(t, join(dir, "slot-0.json")); }]]) {
  test("waitNoted (Astra 074006Z, 2): an uncertain holder (its worker's start not told) is followed by its known generation and mark: " + kind + " ends it at once", async () => {
    const { lookPredecessors, waitNoted } = await import("../dist/front.js");
    const root = mkdtempOf(join(tmpdirOf(), "s1-wn3-"));
    try {
      const dir = slotDirOf(root);
      writeOf(join(dir, "slot-0.json"), waitSlot("g0"), { mode: 0o600 });
      const unsure = async () => undefined;
      const look = await lookPredecessors(dir, "slot-9.json", "aaaaaaaaaaaaaaaa", undefined, budgetOf(5_000), unsure);
      assert.equal(look.unresolved.length, 1, JSON.stringify(look));
      setTimeout(() => change(dir), 50);
      const t0 = performance.now();
      const out = await waitNoted(dir, look, "aaaaaaaaaaaaaaaa", undefined, budgetOf(3_000), unsure);
      assert.equal(out.end, "clear", JSON.stringify(out));
      assert.ok(performance.now() - t0 < 1_000, "ended soon after the change, not at the bound: " + Math.round(performance.now() - t0));
    } finally { rmOf(root, { recursive: true, force: true }); }
  });
}
test("waitNoted (Astra 074006Z, 2): identity is asked again at most once a second: an uncertain holder whose next answer rules it out is let go after about a second; never six questions in 200 ms", async () => {
  const { lookPredecessors, waitNoted } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-wn4-"));
  try {
    const dir = slotDirOf(root);
    writeOf(join(dir, "slot-0.json"), waitSlot("g0"), { mode: 0o600 });
    let asked = 0;
    const startOf = async () => { asked += 1; return asked === 1 ? undefined : Date.now() + 10_000; };
    const look = await lookPredecessors(dir, "slot-9.json", "aaaaaaaaaaaaaaaa", undefined, budgetOf(5_000), startOf);
    assert.equal(look.unresolved.length, 1);
    const t0 = performance.now();
    const out = await waitNoted(dir, look, "aaaaaaaaaaaaaaaa", undefined, budgetOf(3_000), startOf);
    const took = performance.now() - t0;
    assert.equal(out.end, "clear", "the second answer ruled the holder out: " + JSON.stringify(out));
    assert.ok(took >= 800 && took < 2_000, "asked again after about a second: " + Math.round(took));
    assert.equal(asked, 2, "two questions in all");
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("waitNoted (Astra 074006Z, 2): only surviving observations are carried on (the outcome names what still stands)", async () => {
  const { lookPredecessors, waitNoted } = await import("../dist/front.js");
  const root = mkdtempOf(join(tmpdirOf(), "s1-wn5-"));
  try {
    const dir = slotDirOf(root);
    writeOf(join(dir, "slot-0.json"), waitSlot("g0"), { mode: 0o600 });
    writeOf(join(dir, "slot-1.json"), waitSlot("g1", { recording: 2 }), { mode: 0o600 });
    const same = async () => Date.now() - 60_000;
    const look = await lookPredecessors(dir, "slot-9.json", "aaaaaaaaaaaaaaaa", undefined, budgetOf(5_000), same);
    assert.equal(look.predecessors.length, 2);
    setTimeout(() => fsMutable.unlinkSync(join(dir, "slot-0.json")), 20);
    const out = await waitNoted(dir, look, "aaaaaaaaaaaaaaaa", undefined, budgetOf(300), same);
    assert.equal(out.end, "bound");
    assert.deepEqual(out.look?.predecessors.map((n) => n.name), ["slot-1.json"], "only the survivor: " + JSON.stringify(out.look));
  } finally { rmOf(root, { recursive: true, force: true }); }
});
test("bothClocksLeft (Astra 074006Z, (c)'s clock): a span counted on both clocks from its own start, latched: a wall step that spends it ends it, and a step back does not reopen it", async () => {
  const { bothClocksLeft } = await import("../dist/front.js");
  const real = Date.now;
  try {
    const left = bothClocksLeft(10_000);
    assert.ok(left() > 9_000);
    Date.now = () => real() + 11_000;
    assert.ok(left() <= 0, "spent by the wall clock");
    Date.now = real;
    assert.ok(left() <= 0, "latched after the step back");
  } finally { Date.now = real; }
});
test("S47 (Astra 074006Z, 1): a worker whose slot is lost during its wait (b) does no protected work: no allow after the wait", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = startA(p);
  let b;
  try {
    await waitHeld(p, 20_000, "A's refusal append");
    b = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), {});
    let mine;
    for (const end = Date.now() + 10_000; Date.now() < end && mine === undefined; await sleep(50)) mine = slots(p).find((s) => s.json?.hostSession !== undefined && s.json?.recording === undefined && s.json?.worker !== undefined);
    assert.ok(mine !== undefined, "B's worker published itself");
    await sleep(400);
    fsMutable.renameSync(mine.path, mine.path + ".aside");
    const { release } = await import("./support/step1-harness.mjs");
    release(p);
    const r = await answerWithin(b, 30_000);
    assert.ok(r !== undefined, "B answered");
    assert.ok(!isAllowed("claude-code", r), "no allow from a worker whose slot was lost: " + JSON.stringify({ code: r.code, out: r.stdout, err: r.stderr.slice(0, 200) }));
  } finally { await releaseAndSettle(p); await a.done; if (b !== undefined) await b.done; }
});

// ---------------------------------------------------------------- 3.4 point 3 (STEP-1-DESIGN-05-r3; Astra: "Accept the stored raw
// start identity with boot scope for Linux"): each holder stores its own start (field 22 of /proc/<pid>/stat as raw ticks, the
// boot id, the PID namespace); where a slot has it, it decides alone: the same ticks on the same boot and namespace is the same
// process; other ticks (or another boot) is known to be another process; a namespace or a form that cannot be compared, or an
// observation that is missing, is unsure, and unsure holds. Fed here through the readers (Linux's /proc as text).
const idStatLine = (pid, comm, ticks) => pid + " (" + comm + ") S 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 " + ticks + " 1000 100 0";
const procOf = (files, links = {}) => ({ read: (p) => files[p], link: (p) => links[p] });
test("3.4 point 3: startIdentity reads field 22 after the LAST \")\" (a name with spaces and parentheses), the boot id and the namespace; any of them unreadable or malformed gives none", async () => {
  const { startIdentity } = await import("../dist/front.js");
  const boot = "0f6c1a52-8a1e-4c2e-9b44-7d3a7b6f9e10\n", ns = "pid:[4026531836]";
  const ok = procOf({ "/proc/42/stat": idStatLine(42, "we) (ird name", "123456"), "/proc/sys/kernel/random/boot_id": boot }, { "/proc/42/ns/pid": ns });
  assert.deepEqual(startIdentity(42, ok.read, ok.link), { ticks: "123456", boot: boot.trim(), ns });
  for (const [what, files, links] of [
    ["no stat", { "/proc/sys/kernel/random/boot_id": boot }, { "/proc/42/ns/pid": ns }],
    ["no boot id", { "/proc/42/stat": idStatLine(42, "x", "1") }, { "/proc/42/ns/pid": ns }],
    ["no namespace", { "/proc/42/stat": idStatLine(42, "x", "1"), "/proc/sys/kernel/random/boot_id": boot }, {}],
    ["no number in field 22", { "/proc/42/stat": idStatLine(42, "x", "abc"), "/proc/sys/kernel/random/boot_id": boot }, { "/proc/42/ns/pid": ns }],
  ]) { const r = procOf(files, links); assert.equal(startIdentity(42, r.read, r.link), undefined, what); }
});
test("3.4 point 3: identityVerdict: the same ticks on the same boot and namespace is the same process; other ticks, or another boot, is another process; another namespace, a malformed stored identity or no observation is unsure", async () => {
  const { identityVerdict } = await import("../dist/front.js");
  const id = { ticks: "100", boot: "b-1", ns: "pid:[1]" };
  assert.equal(identityVerdict(id, { ...id }), "same");
  assert.equal(identityVerdict(id, { ...id, ticks: "101" }), "other");
  assert.equal(identityVerdict(id, { ...id, boot: "b-2" }), "other", "another boot: the stored process cannot be alive now");
  assert.equal(identityVerdict(id, { ...id, ns: "pid:[2]" }), "unsure", "another namespace cannot be compared");
  assert.equal(identityVerdict({ ticks: 100, boot: "b-1", ns: "pid:[1]" }, id), "unsure", "a stored identity of another form");
  assert.equal(identityVerdict(id, undefined), "unsure", "no observation");
});
test("3.4 point 3: where the slot has a stored identity it decides alone (slotHeld): the same process holds whatever the start lookup says; another process does not; unsure holds", async () => {
  const { slotHeld, SLOT_VERSION } = await import("../dist/front.js");
  const id = { ticks: "100", boot: "b-1", ns: "pid:[1]" };
  const slot = (start) => ({ v: SLOT_VERSION, route: "r", generation: "g", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: 0, budgetMs: 24_000, start } });
  const laterStart = async () => Date.now() + 60_000, earlierStart = async () => Date.now() - 60_000; // the fallback's two answers
  assert.equal(await slotHeld(slot(id), laterStart, undefined, () => ({ ...id })), true, "same identity: held, though the fallback would say another process");
  assert.equal(await slotHeld(slot(id), earlierStart, undefined, () => ({ ...id, ticks: "999" })), false, "another identity: not held, though the fallback would say held");
  assert.equal(await slotHeld(slot(id), laterStart, undefined, () => undefined), true, "no observation: unsure holds");
  assert.equal(await slotHeld(slot(undefined), laterStart, undefined, () => ({ ...id })), false, "no stored identity: the fallback decides (an old slot)");
});
