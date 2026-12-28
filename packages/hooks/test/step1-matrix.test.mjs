/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-03.md, sha256 16028aca...): S28, the matrix (Astra 2, point 4). A tool call held in
 * turn at each named point. Before "written": exactly one answer, the front's HOOK_TIME_LIMIT, and the worker writes none of the
 * call's records. After "written": exactly one answer, the hook's own, well before the limit, and every write completes once
 * the hold is released. RED on 1.0.0-rc.3.1 by design: today the one hook process answers only after its writes, so no hold
 * gets an answer by the limit.
 *
 * The points are support/step1-process-preload.mjs's STEP1_HOLD names. "At the decision" has no point of its own: the decision
 * reads no file between the history's open and the hand-over, so it is covered from outside by "history-open" (before it) and
 * "reply-handover" (after it); a hold inside it needs a seam the Builder adds with the code (named in STEP1-RED-RESULT-03.md).
 * The mutant (-03 S31: "a front that ends the worker at the limit leaves a cut line and must fail S28") is the patch file
 * step1-mutant-s28-front-ends-worker.patch beside the step-1 records: it sets S28_MUTANT below. Not applied.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openLocalOwner } from "@ramex-labs/irontrellis"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
import {
  FRONT_CODES, LIMIT_MS, START_MARGIN_MS, answerWithin, envOf, events, eventsOf, frontReason, held, newProject, operatorLines, releaseAndSettle, startHook,
  startSession, workers,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
/** Set to "front-ends-worker-on-exit" ONLY by the S28 mutant patch. */
const S28_MUTANT = undefined;
const LIMIT = LIMIT_MS["claude-code"].tool;
const DRIVER = fileURLToPath(new URL("./support/step1-counts-driver.mjs", import.meta.url));
const BEFORE_WRITTEN = ["config-read", "history-open", "reply-handover"];
const AFTER_WRITTEN = ["spool-drain", "append-inside", "after-line-before-sync", "pin", "side-log", "counts", "operator-append", "done"];
const TEMPLATE = "file:" + "$" + "{file_path}"; // a resource that renders tool input (A-42): its refusal leaves a side-log line

const lines = (path) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter((l) => l.trim() !== "") : []);
/** What exists for calls, beside the front's own operator lines: the records, the spool, the side log, the counts, the other lines. */
function writes(p) {
  return {
    records: eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").map((e) => e.data.refusalId),
    spool: lines(`${p.history}.refusals.spool`),
    sideLog: lines(`${p.history}.refusals.rendered.log`),
    counts: lines(`${p.history}.refusals.ratelimited`),
    operator: operatorLines(p).filter((l) => !FRONT_CODES.includes(l.code)).map((l) => l.id ?? JSON.stringify(l)),
  };
}
const twice = (list) => list.filter((x, i) => list.indexOf(x) !== i);
/** The hold was reached; for the worker's own two points its absence means there is no worker frame at all. */
const assertReached = (x, point) => assert.ok(x.heldNow.length > 0, point === "reply-handover" || point === "done"
  ? `${x.what}: no worker wrote its ${point === "done" ? "\"done\"" : "reply frame"} on descriptor 3 (-03 L3, L4): the hook still runs as one process`
  : `${x.what}: the hold point was reached (else the scenario does not pass it)`);

/**
 * One project made ready for a call held at `point` (everything synchronous happens here: init, the session start, the
 * spooled refusal), so that no set-up blocks this process's event loop while another call of the batch is timed: on Linux
 * the batch's later set-ups timed an answer that came in time at 12.8 s (gate-06b, append-inside).
 */
async function prepareCall({ point, kind, failOpen, withId }) {
  // Both edits of the project file are made before the account approves it (support/step1-harness.mjs newProject).
  const p = newProject({ allow: "run-shell", failOpen,
    ...(point === "side-log" ? { configure: (c) => ({ ...c, policy: { ...c.policy, sideEffecting: [{ tool: "Write", action: "write-file", resource: TEMPLATE }, ...c.policy.sideEffecting.filter((r) => r.tool !== "Write")] } }) } : {}) });
  startSession(p);
  const tool = kind === "allow" ? events["claude-code"].tool(p, "Bash", { command: "ls" })
    : point === "operator-append" ? events["claude-code"].tool(p, "Write", { file_path: p.history, content: "" }) // a protective deny: its line comes after the reply
      : events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" });
  if (!withId) delete tool.tool_use_id;
  if (point === "spool-drain") {
    // A refusal spooled first (its signature held past the 250 ms budget), so this call drains the spool.
    // Started and awaited asynchronously: a synchronous spawn here blocks this process's event loop while the other calls of
    // the batch run, and their answers would be timed late (a call answered in time measured past LIMIT / 2).
    const r = await new Promise((done) => {
      const c = spawn(process.execPath, [DRIVER, JSON.stringify({ agent: "claude-code", event: "PreToolUse", payload: events["claude-code"].tool(p, "mcp__spool__x", {}), cwd: p.dir, scenario: "spool" })], { cwd: p.dir, env: envOf(p), stdio: ["ignore", "ignore", "pipe"] });
      let stderr = "";
      const timer = setTimeout(() => c.kill("SIGKILL"), 120_000);
      c.stderr.setEncoding("utf8"); c.stderr.on("data", (d) => { stderr += d; });
      c.on("close", (status) => { clearTimeout(timer); done({ status, stderr }); });
    });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(existsSync(`${p.history}.refusals.spool`), "S28 (spool-drain): a spooled refusal waits");
  }
  return { point, kind, failOpen, withId, p, tool };
}
/** The prepared call, held at `point`; returns what the host saw and what was written. */
async function heldCall({ point, kind, failOpen, withId, p, tool }) {
  const before = writes(p);
  const handle = startHook(p, "claude-code", "PreToolUse", tool, { env: { STEP1_HOLD: point, ...(S28_MUTANT === undefined ? {} : { STEP1_MUTANT: S28_MUTANT }) } });
  let r, heldNow;
  try {
    r = await answerWithin(handle, LIMIT + START_MARGIN_MS);
    // The host may have its answer before the worker has come to a point after "written": give the worker time to reach it.
    for (const until = performance.now() + 30_000; (heldNow = held(p)).length === 0 && performance.now() < until;) await new Promise((ok) => setTimeout(ok, 20));
  } finally { await releaseAndSettle(p); await handle.done; }
  return { point, p, r, heldNow, before, after: writes(p), what: `S28 (${point}, ${kind}, failOpen ${failOpen ? "on" : "off"}, ${withId ? "with" : "without"} a host call id)` };
}

/** What every run must show once its hold is released: whole files, a reader, a writer, nothing twice. */
async function assertWhole(x) {
  assert.equal(readFileSync(x.p.history).at(-1), 0x0a, `${x.what}: the history's last line is complete`);
  for (const [name, list] of Object.entries(x.after)) assert.deepEqual(twice(list), [], `${x.what}: nothing exists twice (${name})`);
  const owner = openLocalOwner({ historyFile: x.p.history, domain: x.p.config.domain, owner: x.p.config.owner, controller: x.p.config.controller, now: () => Date.now() });
  try { await owner.grant({ id: `grant:s28-${Date.now()}`, to: x.p.config.agentId, actions: ["read-file"], resources: ["*"], expiresAt: Date.now() + 86_400_000 }); } finally { owner.close?.(); }
  assert.ok(eventsOf(x.p.history).length > 0, `${x.what}: the next reader opens and the next writer appended (no lock left)`);
}

/** Each batch: its projects made one after another first, then its calls at once (see prepareCall). */
async function inBatches(list, size, run) {
  const out = [];
  for (let i = 0; i < list.length; i += size) {
    const ready = [];
    for (const cell of list.slice(i, i + size)) ready.push(await prepareCall(cell));
    out.push(...await Promise.all(ready.map(run)));
  }
  return out;
}
const MATRIX = (points, kinds) => points.flatMap((point) => kinds.flatMap((kind) => [false, true].flatMap((failOpen) => [true, false].map((withId) => ({ point, kind, failOpen, withId })))));

test("S28 (Part A): the matrix, before \"written\": a call held before the open, in the open, or just before the reply is handed over gets exactly one answer by the limit, the front's HOOK_TIME_LIMIT, also for a call the hook would allow; the worker writes none of the call's records; afterward the files are whole, a reader opens, a writer appends, nothing exists twice; with both failOpen settings, with and without a host call id", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const runs = await inBatches(MATRIX(BEFORE_WRITTEN, ["deny", "allow"]), 6, heldCall);
  for (const x of runs) {
    assertReached(x, x.point);
    assert.ok(x.r !== undefined, `${x.what}: no answer within the limit of ${LIMIT / 1000} s while held before "written" (L1)`);
    assert.equal(x.r.code, 2, `${x.what}: a refusal (the host runs nothing): ${x.r.stdout}${x.r.stderr}`);
    assert.equal(frontReason(x.r), "HOOK_TIME_LIMIT", `${x.what}: the front's refusal: ${x.r.stderr}`);
    assert.match(x.r.stderr, /HOOK_TIME_LIMIT/, `${x.what}: the reason is on stderr`);
    assert.deepEqual(x.after, x.before, `${x.what}: after a refusal by the front the worker wrote none of the call's records (L4, L5)`);
    await assertWhole(x);
  }
});

test("S28 (Part A): the matrix, after \"written\": a denied call held in the drain of the spool, inside the append, between the line and its sync, at the pin, at the side log, at the counts, at the operator line or at \"done\" gets exactly one answer, the hook's own, well before the limit; when the hold is released every write completes once; with both failOpen settings, with and without a host call id", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const runs = await inBatches(MATRIX(AFTER_WRITTEN, ["deny"]), 6, heldCall);
  for (const x of runs) {
    assertReached(x, x.point);
    assert.ok(x.r !== undefined, `${x.what}: no answer within the limit while held after the reply was decided: the answer still waits for the writes (L4)`);
    assert.equal(x.r.code, 2, `${x.what}: the deny: ${x.r.stderr}`);
    assert.match(x.r.stderr, /^\nIronTrellis · DENY: /, `${x.what}: the deny is what stderr carries`);
    assert.equal(frontReason(x.r), undefined, `${x.what}: the hook's own reply, not a refusal of the front: ${x.r.stderr}`);
    assert.ok(x.r.exitMs < LIMIT / 2, `${x.what}: answered at ${Math.round(x.r.exitMs)} ms, not near the limit (the front stays at most 250 ms after "written")`);
    await assertWhole(x);
    assert.ok(workers(x.p).every((w) => w.ended !== undefined), `${x.what}: the worker ended by itself, after its writes`);
  }
});
