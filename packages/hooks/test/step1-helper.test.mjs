/**
 * Item 17, step 1 (1.0.0-rc.4), Part A: the helper's hand-off, as Astra amended it (q-astra/mailbox/files/
 * 20261212T113231Z-astra-step1-notes04.md section 1; the architect's confirmation that it replaces section 2's two-second
 * hold of STEP-1-DESIGN-04-NOTES.md). One of two helper reservations is made BEFORE the helper starts, bound to its nonce;
 * the hold runs from the reservation on the monotonic clock and is never shortened by a wall jump or by the front's leaving;
 * the helper publishes its own identity before any work; a missing reservation or a failed publication means no work and
 * no operator write; an unbound helper leaves with the host's blocking form and exit code 2, with no effects (as an unbound
 * worker, S22). Shown RED against the hand-off before the amendment (test/fixtures is not used: the patch
 * gate69/item17/step1-mutant-helper-pre-amendment.patch restores the wall-clock reclaim, no published child and a helper that
 * ignores its publication): H1, H2, H4 and H5 fail there.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { routeOf, SLOT_VERSION } from "../dist/front.js";
import { BIN, LIMIT_MS, START_MARGIN_MS, WORKERS_DIR, alive, answerWithin, assertHostBlockingForm, envOf, events, frontReason, held, newProject, operatorLines, processes, releaseAndSettle, settle, sleep, startHook, startSession, tree } from "./support/step1-harness.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows stays on the direct path" : false };
const LIMIT = LIMIT_MS["claude-code"].tool;
const bash = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
/** A front refusal (HOOK_NO_ANSWER: its worker is ended by a signal) that starts the helper, held as the test says. */
const refusal = (p, env = {}) => startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: "killed", ...env } });
const helpersOf = (p) => processes(p).filter((x) => x.argv.some((a) => a.startsWith("--helper=")));
const liveHelpers = (p) => helpersOf(p).filter((x) => x.ended === undefined && alive(x.pid));
const nonceOf = (x) => x.argv.find((a) => a.startsWith("--helper=")).slice("--helper=".length);
const routeDir = (p, agent = "claude-code") => join(WORKERS_DIR(p), routeOf(agent, envOf(p), p.dir).name);
const helperSlots = (p) => { const d = routeDir(p); return existsSync(d) ? readdirSync(d).filter((n) => /^helper-\d+\.json$/.test(n)).map((n) => ({ name: n, ...JSON.parse(readFileSync(join(d, n), "utf8")) })) : []; };
const frontLines = (p) => operatorLines(p).filter((l) => JSON.stringify(l.raw).includes("HOOK_NO_ANSWER"));
async function answered(handle, what) {
  const r = await answerWithin(handle, LIMIT + START_MARGIN_MS);
  assert.ok(r !== undefined, what + ": no answer");
  assert.equal(frontReason(r), "HOOK_NO_ANSWER", what + ": the front's refusal: " + r.stderr);
  return r;
}

test("H1 (Part A, Astra 20261212T113231Z): a helper paused BEFORE it publishes itself, past two seconds, its front gone: its reservation stays held; never a third helper; later refusals get no helper and change nothing in their answer; after the pause the helper writes its one line", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  const p = newProject();
  startSession(p);
  const env = { STEP1_HOLD: "helper-start" };
  let peak = 0;
  const sample = () => { peak = Math.max(peak, liveHelpers(p).length); };
  const answers = [];
  try {
    answers.push(await answered(refusal(p, env), "H1 A"));
    const until = performance.now() + 20_000;
    while (held(p).length < 1 && performance.now() < until) await sleep(50);
    assert.equal(held(p).length, 1, "H1: helper A is held before its publication");
    await sleep(2_500); // past two seconds, front A gone
    for (const name of ["B", "C", "D"]) { answers.push(await answered(refusal(p, env), "H1 " + name)); await sleep(300); sample(); }
    await sleep(500); sample();
    assert.ok(peak <= 2, "H1: never more than two helpers alive (a held reservation is never reclaimed for its age): " + peak);
    assert.equal(liveHelpers(p).length, 2, "H1: helpers A and B hold the two reservations; C and D got none");
  } finally { await releaseAndSettle(p); }
  for (const r of answers.slice(1)) assert.deepEqual([r.code, r.stdout, r.stderr], [answers[0].code, answers[0].stdout, answers[0].stderr], "H1: the same answer, with or without a helper");
  assert.equal(helpersOf(p).length, 2, "H1: two helpers were started in all");
  assert.equal(frontLines(p).length, 2, "H1: one line each for A and B, none for C and D");
  assert.deepEqual(helperSlots(p), [], "H1: each helper released its own reservation");
});

test("H2 (Part A, Astra 20261212T113231Z): a wall jump never shortens the hold: a reservation made by a front whose wall clock is an hour behind is held while its helper lives; never a third helper", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  const p = newProject();
  startSession(p);
  let peak = 0;
  try {
    await answered(refusal(p, { STEP1_HOLD: "helper-start", STEP1_FRONT_WALL_OFFSET_MS: String(-3_600_000) }), "H2 A");
    const until = performance.now() + 20_000;
    while (held(p).length < 1 && performance.now() < until) await sleep(50);
    for (const name of ["B", "C"]) { await answered(refusal(p, { STEP1_HOLD: "helper-start" }), "H2 " + name); await sleep(300); peak = Math.max(peak, liveHelpers(p).length); }
    assert.ok(peak <= 2, "H2: never more than two helpers alive: " + peak);
  } finally { await releaseAndSettle(p); }
  assert.equal(helpersOf(p).length, 2, "H2: A's reservation was not taken over: two helpers in all");
  assert.equal(frontLines(p).length, 2, "H2: one line each for the two helpers");
});

test("H3 (Part A, control, Astra 20261212T113231Z): a helper paused AFTER it published itself, past two seconds, its front gone: held; never a third helper; then its one line", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  const p = newProject();
  startSession(p);
  let peak = 0;
  try {
    await answered(refusal(p, { STEP1_HOLD: "operator-append" }), "H3 A");
    const until = performance.now() + 20_000;
    while (held(p).length < 1 && performance.now() < until) await sleep(50);
    assert.equal(held(p).length, 1, "H3: helper A is held after its publication (at its open of the operator-record store)");
    await sleep(2_500);
    for (const name of ["B", "C", "D"]) { await answered(refusal(p, { STEP1_HOLD: "operator-append" }), "H3 " + name); await sleep(300); peak = Math.max(peak, liveHelpers(p).length); }
    assert.ok(peak <= 2, "H3: never more than two helpers alive: " + peak);
  } finally { await releaseAndSettle(p); }
  assert.equal(frontLines(p).length, helpersOf(p).length, "H3: each helper that ran wrote its one line");
  assert.ok(helpersOf(p).length <= 3, "H3: at most a third helper after A or B ended: " + helpersOf(p).length);
});

test("H4 (Part A, Astra 20261212T113231Z): a failed publication: the helper does no work and writes no operator line; it leaves with exit code 2; the answer is the same bytes", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  startSession(p);
  const normal = await answered(refusal(p), "H4 control");
  await settle(p);
  const before = frontLines(p).length;
  assert.equal(before, 1, "H4 control: a healthy helper writes one line");
  const r = await answered(refusal(p, { STEP1_HELPER_MODE: "publish-fails" }), "H4");
  await settle(p);
  assert.deepEqual([r.code, r.stdout, r.stderr], [normal.code, normal.stdout, normal.stderr], "H4: the same answer");
  const failed = helpersOf(p).filter((x) => existsSync(join(p.s1, "publish-failed." + x.pid)));
  assert.equal(failed.length, 1, "H4: the helper's publication was refused once");
  assert.equal(failed[0].ended?.code, 2, "H4: a helper whose publication failed exits 2, never 0");
  assert.equal(frontLines(p).length, before, "H4: no operator line after a failed publication");
});

test("H5 (Part A, Astra 20261212T113231Z; the architect's confirmation): an unbound helper (a valid input, no reservation of its nonce) leaves with the host's blocking form and exit code 2, and changes nothing: no line, no slot, no file", { ...POSIX, timeout: 240_000 }, async () => {
  for (const [agent, event] of [["claude-code", "PreToolUse"], ["codex", "PreToolUse"], ["cursor", "beforeShellExecution"]]) {
    const p = newProject({ agent });
    const nonce = "ab".repeat(16);
    const route = routeOf(agent, envOf(p), p.dir);
    const input = nonce + "\n" + JSON.stringify({ v: 1, code: "HOOK_NO_ANSWER", route: route.text, slot: null });
    const before = JSON.stringify(tree(p));
    const r = spawnSync(process.execPath, [BIN, agent, event, "--helper=" + nonce], { cwd: p.dir, input, encoding: "utf8", env: envOf(p), timeout: 60_000 });
    await settle(p);
    const reply = { code: r.status, stdout: r.stdout, stderr: r.stderr };
    assert.equal(reply.code, 2, agent + ": H5: exit code 2: " + r.stdout + r.stderr);
    assert.match(reply.stderr, /is not bound to its front; the call is refused, and nothing was read or written\. \[HOOK_NO_ANSWER\]/, agent + ": H5: the unbound refusal's own text: " + r.stderr);
    assertHostBlockingForm(agent, reply, agent + ": H5: an unbound helper");
    assert.equal(operatorLines(p).length, 0, agent + ": H5: no operator line");
    assert.equal(JSON.stringify(tree(p)), before, agent + ": H5: no file written or removed");
  }
});

test("H6 (Part A, Astra 20261212T113231Z): two stale reservations and four claimants at once: never more than two helpers, never two generations in one reservation, each live helper owns the reservation of its nonce, one line per helper", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  const p = newProject();
  startSession(p);
  const dir = routeDir(p);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dead = spawnSync(process.execPath, ["-e", ""]).pid;
  const route = routeOf("claude-code", envOf(p), p.dir).text;
  for (const i of [0, 1]) writeFileSync(join(dir, "helper-" + i + ".json"), JSON.stringify({ v: SLOT_VERSION, route, generation: "0".repeat(31) + i, writtenAt: 0, reservedMono: 0, call: null, helper: { pid: dead }, front: { pid: dead, wall: 0, mono: 0, budgetMs: 24_000 } }), { mode: 0o600 });
  let peak = 0;
  const handles = [];
  try {
    for (let i = 0; i < 4; i += 1) handles.push(refusal(p, { STEP1_HOLD: "operator-append" }));
    for (const h of handles) await answered(h, "H6");
    const until = performance.now() + 10_000;
    while (held(p).length < 2 && performance.now() < until) { peak = Math.max(peak, liveHelpers(p).length); await sleep(50); }
    await sleep(500);
    peak = Math.max(peak, liveHelpers(p).length);
    assert.ok(peak <= 2, "H6: never more than two helpers alive: " + peak);
    const owners = helperSlots(p).map((s) => s.generation).sort();
    assert.deepEqual(liveHelpers(p).map(nonceOf).sort(), owners, "H6: each live helper owns the reservation of its nonce, and no reservation is a stale claimant's");
  } finally { await releaseAndSettle(p); }
  assert.equal(frontLines(p).length, helpersOf(p).length, "H6: one line per helper");
  assert.ok(helpersOf(p).length <= 2, "H6: at most two helpers in all (the four refusals came within two seconds): " + helpersOf(p).length);
});

test("H7 (Part A, Astra 20261212T113231Z): helper saturation is independent of worker admission: a helper stopped while it holds the helpers' lock (right after its publication) holds up no worker: the next call is admitted and answered as usual", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  startSession(p);
  try {
    await answered(refusal(p, { STEP1_HOLD: "helper-published" }), "H7 A");
    const until = performance.now() + 20_000;
    while (held(p).length < 1 && performance.now() < until) await sleep(50);
    assert.equal(held(p).length, 1, "H7: helper A is held inside the helpers' lock");
    const workersBefore = processes(p).filter((x) => x.worker).length;
    const r = await answered(refusal(p), "H7 B");
    assert.equal(processes(p).filter((x) => x.worker).length, workersBefore + 1, "H7: B's worker was admitted (B's refusal is its own worker's, not HOOK_STILL_WORKING): " + r.stderr);
  } finally { await releaseAndSettle(p); }
});
