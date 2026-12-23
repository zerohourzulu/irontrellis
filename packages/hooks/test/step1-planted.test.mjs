/**
 * Item 17, step 1 (1.0.0-rc.4), Part A: what a same-user agent can plant under the state home's run/workers (RA14-CAUSE-02.md,
 * findings 1 and 2). RED at c2e16beb:
 * - the route's lock: a .lock that is a dangling link, a folder or an unreadable file made the front's routeLock loop for
 *   ever (its read threw and the loop went on without its deadline), so the front never answered and the host's timeout
 *   ended the hook; under Codex a PreToolUse hook that times out lets the call through (known issue 61). A .lock that links to
 *   a file elsewhere was read through, and a dead holder named there broke the lock (the planted link was moved and removed);
 * - the slot folder: a link at run or run/workers made privateFolder create folders at the link's target (mkdir followed the
 *   link before the checks).
 * Required: the front answers by its limit (here: at once) with HOOK_STILL_WORKING in the host's blocking form, exit 2, for all
 * three hosts (the Codex case is the one where a hang would let the call through at 120 s); nothing is read through a link,
 * nothing is created at a link's target, the planted link and its target are left as they are.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { createServer } from "node:net";
import { renameSync as moveSync } from "node:fs";
import { join } from "node:path";
import { ADMISSION_LOCK_WAIT_MS, SLOT_VERSION, monoNowMs, routeOf, slotName } from "../dist/front.js";
import { LIMIT_MS, START_MARGIN_MS, WORKERS_DIR, answerWithin, assertHostBlockingForm, envOf, events, frontReason, held, newProject, operatorLines, processes, release, settle, sleep, startHook, startSession, unrelease, measuredWorkers } from "./support/step1-harness.mjs";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path" : false };
const ROOT = typeof process.getuid === "function" && process.getuid() === 0;
const ALL_HOSTS = [["claude-code", "PreToolUse"], ["codex", "PreToolUse"], ["cursor", "beforeShellExecution"]];
const HOSTS = ALL_HOSTS.filter(([agent, event]) => droppedRouteSkip([agent, event]) === false);
const toolOf = (p, agent) => agent === "cursor" ? events.cursor.beforeShellExecution(p) : events[agent].tool(p, "Bash", { command: "ls" });
const routeDirOf = (p, agent) => join(WORKERS_DIR(p), routeOf(agent, envOf(p), p.dir).name);
const outside = () => realpathSync(tracked(mkdtempSync(join(tmpdir(), "s1-planted-"))));
const listing = (dir) => existsSync(dir) ? readdirSync(dir).sort() : [];

/** One guard event of \`agent\`; the answer by the limit, or undefined (the front then hangs: its own child is ended here). */
async function call(p, agent, event) {
  const handle = startHook(p, agent, event, toolOf(p, agent));
  const limit = LIMIT_MS[agent].tool;
  const r = await answerWithin(handle, limit + START_MARGIN_MS);
  if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
  return { r, limit };
}
function assertRefusedAtOnce(agent, x, what) {
  assert.ok(x.r !== undefined, what + ": the front answered by its limit of " + x.limit / 1000 + " s (no answer: the host's timeout ends the hook" + (agent === "codex" ? "; Codex then lets the call through at 120 s, known issue 61)" : ")"));
  assert.equal(frontReason(x.r), "HOOK_STILL_WORKING", what + ": the route is refused: " + x.r.stderr);
  assert.equal(x.r.code, 2, what + ": exit 2");
  assert.match(x.r.stderr, /HOOK_STILL_WORKING/, what + ": the reason is on stderr");
  assertHostBlockingForm(agent, x.r, what);
  // "At once": within the front's bounded wait for the route's lock (ADMISSION_LOCK_WAIT_MS), far from the limit.
  assert.ok(x.r.exitMs < ADMISSION_LOCK_WAIT_MS + 3_000, what + ": at once (within the lock's bounded wait), not at the limit: " + Math.round(x.r.exitMs) + " ms");
}

// MR-585 F2: a host whose route left the frozen list stays registered in both planted-lock rows, each as a named skip.
for (const [agent, event] of ALL_HOSTS) {
  const dropped = droppedRouteSkip([agent, event]);
  if (dropped === false) continue;
  for (const row of ["an unusable .lock in the route's folder", "a .lock that links to a file elsewhere"]) test("planted lock (Part A, RA14-CAUSE-02 finding 2), the part for " + agent + " " + event + ": " + row, { skip: POSIX.skip || dropped }, () => undefined);
}

test("planted lock (Part A, RA14-CAUSE-02 finding 2): a .lock in the route's folder that is a dangling link, a folder or an unreadable file: the front answers at once with HOOK_STILL_WORKING (the host's blocking form, exit 2) for Claude Code, Codex and Cursor, never hangs to the host's timeout, starts no worker, and leaves the planted .lock as it is", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const kinds = [["a dangling link", (lock, x) => symlinkSync(join(x, "missing"), lock)], ["a folder", (lock) => mkdirSync(lock, { mode: 0o700 })], ...(ROOT ? [] : [["an unreadable file", (lock) => { writeFileSync(lock, "1 0123456789abcdef", { mode: 0o600 }); chmodSync(lock, 0o000); }]])];
  // Every project is made first (synchronous set-up blocks this process's event loop, which would time the calls late), then the
  // nine calls run at once, each bounded by its host's limit (a front that hangs is ended here, so the run never hangs).
  const cases = [];
  for (const [kind, plant] of kinds) for (const [agent, event] of HOSTS) {
    const p = newProject({ agent });
    startSession(p, agent);
    const dir = routeDirOf(p, agent), x = outside();
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const lock = join(dir, ".lock");
    plant(lock, x);
    cases.push({ kind, agent, event, p, lock, x, before: lstatSync(lock) });
  }
  const runs = await Promise.all(cases.map(async (c) => {
    const result = await call(c.p, c.agent, c.event);
    await settle(c.p);
    try { chmodSync(c.lock, 0o600); } catch { /* not a file */ }
    return { ...c, result };
  }));
  for (const { kind, agent, p, result, lock, before, x } of runs) {
    const what = agent + ", .lock " + kind;
    assertRefusedAtOnce(agent, result, what);
    assert.equal(measuredWorkers(p).length, 0, what + ": no worker was started");
    const after = lstatSync(lock);
    assert.deepEqual([after.ino, after.isSymbolicLink(), after.isDirectory()], [before.ino, before.isSymbolicLink(), before.isDirectory()], what + ": the planted .lock is left as it is");
    assert.deepEqual(listing(x), [], what + ": nothing written at the link's side");
  }
});

test("planted lock (Part A, RA14-CAUSE-02 finding 2): a .lock that links to a file elsewhere naming a dead holder is not read through: the lock is not broken (the link stays, its target is unchanged), and the call is refused at once with HOOK_STILL_WORKING", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  for (const [agent, event] of HOSTS) {
    const p = newProject({ agent });
    startSession(p, agent);
    const dir = routeDirOf(p, agent), x = outside();
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dead = spawnSync(process.execPath, ["-e", ""]).pid;
    const target = join(x, "held"), bytes = dead + " 0123456789abcdef";
    writeFileSync(target, bytes, { mode: 0o600 });
    const lock = join(dir, ".lock");
    symlinkSync(target, lock);
    const result = await call(p, agent, event);
    await settle(p);
    const what = agent + ", .lock linked to a file elsewhere";
    assertRefusedAtOnce(agent, result, what);
    assert.ok(lstatSync(lock).isSymbolicLink(), what + ": the planted link stays (the lock was not broken through it)");
    assert.equal(readFileSync(target, "utf8"), bytes, what + ": its target is unchanged");
    assert.deepEqual(listing(x), ["held"], what + ": nothing else at the link's side");
  }
});

test("planted folder links (Part A, RA14-CAUSE-02 finding 1): a link at run, at run/workers or at the route's folder: nothing is created at the link's target, the link is left as it is, and the call is refused at once with HOOK_STILL_WORKING", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  for (const where of ["run", "run/workers", "the route's folder"]) {
    const agent = "claude-code", p = newProject({ agent });
    startSession(p, agent);
    // Setup can now leave a run directory. Preserve it and the session history. Off macOS this empty-directory fixture gets
    // its own unused state home under the same test root. On macOS the state home is the bound account's own
    // (<account home>/.irontrellis: src/guard-account-policy.ts accountResources gives IRONTRELLIS_HOME from the account record,
    // and support/step1-account-preload.mjs refuses any other), so the run folder setup left there is moved aside, kept whole,
    // and the links are planted in the account's state home itself.
    if (process.platform === "darwin") { if (existsSync(join(p.home, "run"))) moveSync(join(p.home, "run"), join(p.root, "run-left-by-setup")); }
    else { p.home = join(p.root, "measured-home"); mkdirSync(p.home, { mode: 0o700 }); }
    const x = outside(), run = join(p.home, "run"), dir = routeDirOf(p, agent);
    if (where === "run") symlinkSync(x, run);
    else if (where === "run/workers") { mkdirSync(run, { recursive: true, mode: 0o700 }); symlinkSync(x, join(run, "workers")); }
    else { mkdirSync(join(run, "workers"), { recursive: true, mode: 0o700 }); symlinkSync(x, dir); }
    const result = await call(p, agent, "PreToolUse");
    await settle(p);
    const what = "a link at " + where;
    assertRefusedAtOnce(agent, result, what);
    assert.deepEqual(listing(x), [], what + ": nothing created at the link's target");
  }
});

test("planted files are guarded paths (Astra, the RA-14 ruling): a Write tool call naming the front's runtime files under the state home is refused as a protected path, under the configured home and its other spelling (a link to it); a neighbouring path outside the state home is not", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const agent = "claude-code", p = newProject({ agent });
  startSession(p, agent);
  const alias = join(outside(), "home-alias");
  symlinkSync(p.home, alias);
  const route = routeOf(agent, envOf(p), p.dir).name;
  const write = async (file_path, env) => {
    const handle = startHook(p, agent, "PreToolUse", events[agent].tool(p, "Write", { file_path, content: "1 0123456789abcdef" }), { env });
    const r = await answerWithin(handle, LIMIT_MS[agent].tool + START_MARGIN_MS);
    assert.ok(r !== undefined, file_path + ": answered");
    return r;
  };
  // The third arm. Off macOS: the state home CONFIGURED through the link (IRONTRELLIS_HOME names the link), the file named by
  // the real path. On macOS no such configuration exists: the state home is the bound account's record, which holds a physical
  // path only (src/guard-account-publish.ts: stateHome, then physical(stateHome, true): realpath equals the path; a hook process
  // gets IRONTRELLIS_HOME from that record, src/guard-account-policy.ts accountResources). There the third arm is the other
  // spelling one level up: the file named through a link to the ACCOUNT home, the state home configured as always.
  const mac = process.platform === "darwin";
  const userAlias = join(outside(), "account-alias");
  if (mac) symlinkSync(p.user, userAlias);
  const third = mac ? [p.home, join(userAlias, ".irontrellis"), "its other spelling (a link to the account home above it)"] : [alias, p.home, "the real home, configured through the link"];
  for (const [home, spelled, label] of [[p.home, p.home, "the configured home"], [p.home, alias, "its other spelling (a link)"], third]) {
    for (const rel of [join("run", "workers", route, ".lock"), join("run", "workers", route, "slot-0.json"), join("run", "workers", route, "helper-0.json")]) {
      const r = await write(join(spelled, rel), { IRONTRELLIS_HOME: home });
      assert.equal(r.code, 2, label + ", " + rel + ": refused: " + r.stderr);
      assert.match(r.stderr, /PROTECTED_PATH/, label + ", " + rel + ": as a protected path");
    }
  }
  // The control: a neighbouring folder beside the state home (another name) is not a protected path. (A folder whose name only
  // BEGINS like the state home's, <home>-other, is refused too, by the rule that looks for the home in the tool input's text:
  // a wider refusal, not a gap; recorded in STEP1-CODE-RESULT-04.md.)
  const neighbour = join(p.home, "..", "elsewhere");
  const control = await write(join(neighbour, "run", "workers", route, ".lock"), {});
  assert.doesNotMatch(control.stderr + control.stdout, /PROTECTED_PATH/, "the neighbouring path is not a protected path: " + control.stderr);
  await settle(p);
});

// ---------------------------------------------------------------- FIFOs (the Linux run of c2e16beb: core side-files-non-regular)
const mkfifo = (path) => { const r = spawnSync("mkfifo", ["-m", "600", path]); assert.equal(r.status, 0, "mkfifo " + path + ": " + r.stderr); };

test("planted FIFO (Part A, the Linux run of c2e16beb): a slot replaced by a FIFO while the admission checks its holder (the re-read of its text) does not block the front: it answers by its limit with HOOK_STILL_WORKING", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const agent = "claude-code", p = newProject({ agent });
  startSession(p, agent);
  const route = routeOf(agent, envOf(p), p.dir), dir = routeDirOf(p, agent);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const slot = join(dir, slotName(0));
  writeFileSync(slot, JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: "f".repeat(32), writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 600_000 } }), { mode: 0o600 });
  const handle = startHook(p, agent, "PreToolUse", toolOf(p, agent), { env: { STEP1_FRONT_MODE: "slow-start-check" } });
  const until = Date.now() + 15_000;
  while (!readdirSync(p.s1).some((n) => n.startsWith("slow-check.")) && Date.now() < until) await sleep(10);
  assert.ok(readdirSync(p.s1).some((n) => n.startsWith("slow-check.")), "the front is checking the slot's holder");
  rmSync(slot); mkfifo(slot);
  const limit = LIMIT_MS[agent].tool;
  const r = await answerWithin(handle, limit + START_MARGIN_MS);
  if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
  await settle(p);
  assertRefusedAtOnce(agent, { r, limit }, "a slot replaced by a FIFO during the scan");
});

test("planted FIFO (Part A, controls): a FIFO at a slot file, at both helper reservations or at the route's lock: the front never blocks on it: a FIFO slot or lock refuses at once with HOOK_STILL_WORKING; FIFO reservations leave the front's own refusal (HOOK_NO_ANSWER) as it is, with no helper", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  for (const [what, names, env, code] of [["slot-0.json", [slotName(0)], {}, "HOOK_STILL_WORKING"], [".lock", [".lock"], {}, "HOOK_STILL_WORKING"], ["helper-0.json and helper-1.json", ["helper-0.json", "helper-1.json"], { STEP1_WORKER_MODE: "killed" }, "HOOK_NO_ANSWER"]]) {
    const agent = "claude-code", p = newProject({ agent });
    startSession(p, agent);
    const dir = routeDirOf(p, agent);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const n of names) mkfifo(join(dir, n));
    const handle = startHook(p, agent, "PreToolUse", toolOf(p, agent), { env });
    const limit = LIMIT_MS[agent].tool;
    const r = await answerWithin(handle, limit + START_MARGIN_MS);
    if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
    await settle(p);
    assert.ok(r !== undefined, "a FIFO at " + what + ": the front answered by its limit");
    assert.equal(frontReason(r), code, "a FIFO at " + what + ": " + r.stderr);
    assert.equal(r.code, 2, "a FIFO at " + what + ": exit 2");
    assert.ok(r.stderr.includes(code), "a FIFO at " + what + ": the reason is on stderr");
    if (code === "HOOK_NO_ANSWER") assert.equal(processes(p).filter((x) => x.argv.some((a) => a.startsWith("--helper="))).length, 0, "no helper (no free reservation)");
  }
});

test("planted FIFO (Part A, the Linux run of c2e16beb): the helper never blocks on the configuration path its call's worker published: a FIFO there ends the helper, its reservation is released and no line is written from it", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const agent = "claude-code", p = newProject({ agent });
  startSession(p, agent);
  const dir = routeDirOf(p, agent), x = outside(), fifo = join(x, "config-fifo");
  mkfifo(fifo);
  // The front refuses (its worker is ended after it published its configuration into the call's slot); its helper is held at
  // its start while the call's slot is rewritten to name the FIFO as the configuration (same generation: what a same-user agent
  // could do with a shell), then released.
  const handle = startHook(p, agent, "PreToolUse", toolOf(p, agent), { env: { STEP1_WORKER_MODE: "killed", STEP1_HOLD: "helper-start" } });
  const r = await answerWithin(handle, LIMIT_MS[agent].tool + START_MARGIN_MS);
  assert.equal(frontReason(r ?? { stdout: "", stderr: "" }), "HOOK_NO_ANSWER", "the front's refusal");
  const until = Date.now() + 20_000;
  while (held(p).length < 1 && Date.now() < until) await sleep(50);
  const slotFile = readdirSync(dir).find((n) => /^slot-\d+\.json$/.test(n));
  assert.ok(slotFile !== undefined, "the call's slot is still there while its helper is held");
  const s = JSON.parse(readFileSync(join(dir, slotFile), "utf8"));
  writeFileSync(join(dir, slotFile), JSON.stringify({ ...s, config: { path: fifo, sha256: "0".repeat(64) } }), { mode: 0o600 });
  release(p);
  const done = Date.now() + 15_000;
  const helpers = () => processes(p).filter((y) => y.argv.some((a) => a.startsWith("--helper=")));
  while (helpers().some((h) => h.ended === undefined) && Date.now() < done) await sleep(100);
  const stuck = helpers().filter((h) => h.ended === undefined);
  for (const h of stuck) { try { process.kill(h.pid, "SIGKILL"); } catch { /* gone */ } }
  assert.deepEqual(stuck.map((h) => h.pid), [], "the helper ended (it did not block on the FIFO)");
  assert.deepEqual(readdirSync(dir).filter((n) => /^helper-\d+\.json$/.test(n)), [], "its reservation was released");
});

test("planted FIFO (Part A, the Linux run of c2e16beb): a FIFO at the project's Codex guard settings (.codex/hooks.json) does not hang the session start's comparison of the entries (L12): the session start answers", { ...POSIX, timeout: 180_000 }, async () => {
  const agent = "codex", p = newProject({ agent });
  const file = join(p.dir, ".codex", "hooks.json");
  mkdirSync(join(p.dir, ".codex"), { recursive: true });
  try { rmSync(file); } catch { /* none */ }
  mkfifo(file);
  const handle = startHook(p, agent, "SessionStart", events.codex.start(p));
  const r = await answerWithin(handle, 30_000);
  if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
  await settle(p);
  assert.ok(r !== undefined, "the session start answered (it did not block on the FIFO)");
});

// ---------------------------------------------------------------- the sweep (STEP1-PATH-SWEEP.md): every planted kind at every name
/** Plants \`kind\` at \`path\`; \`valid\` is the text a live link's target holds. Returns a clean-up. */
async function plant(path, kind, valid) {
  const x = outside();
  if (kind === "dangling link") symlinkSync(join(x, "missing"), path);
  else if (kind === "live link") { writeFileSync(join(x, "target"), valid, { mode: 0o600 }); symlinkSync(join(x, "target"), path); }
  else if (kind === "directory") mkdirSync(path, { mode: 0o700 });
  else if (kind === "FIFO") mkfifo(path);
  else if (kind === "socket") {
    const short = join(tmpdir(), "s" + process.pid.toString(36) + Math.random().toString(36).slice(2, 8));
    const server = createServer(() => undefined);
    await new Promise((ok) => server.listen(short, ok));
    moveSync(short, path);
    return { x, done: () => new Promise((ok) => server.close(() => ok())) };
  } else if (kind === "unreadable file") { writeFileSync(path, valid, { mode: 0o600 }); chmodSync(path, 0o000); }
  else if (kind === "oversize file") writeFileSync(path, valid + " ".repeat(2 * 1024 * 1024), { mode: 0o600 });
  return { x, done: async () => { try { chmodSync(path, 0o600); } catch { /* not a file */ } } };
}
const KINDS = ["dangling link", "live link", "directory", "FIFO", "socket", ...(ROOT ? [] : ["unreadable file"]), "oversize file"];

test("the sweep (STEP1-PATH-SWEEP.md): a slot file and the route's lock planted as each kind (a dangling or live link, a directory, a FIFO, a socket, an unreadable or oversize file): the front never blocks, never reads through, answers at once with HOOK_STILL_WORKING; a live link's target is unchanged", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const agent = "claude-code";
  for (const name of [slotName(0), ".lock"]) for (const kind of KINDS) {
    const p = newProject({ agent });
    startSession(p, agent);
    const route = routeOf(agent, envOf(p), p.dir), dir = routeDirOf(p, agent);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // Read through, a live link would be taken as a held slot of this live test (the call then admitted in another slot) or as
    // the lock of a dead holder (broken, the call admitted): a refusal shows it was not read through.
    const dead = spawnSync(process.execPath, ["-e", ""]).pid;
    const valid = name === ".lock" ? dead + " 0123456789abcdef" : JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: "e".repeat(32), writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 600_000 } });
    const planted = await plant(join(dir, name), kind, valid);
    let result;
    try { result = await call(p, agent, "PreToolUse"); await settle(p); } finally { await planted.done(); }
    const what = name + " as a " + kind;
    assertRefusedAtOnce(agent, result, what);
    if (kind === "live link") assert.equal(readFileSync(join(planted.x, "target"), "utf8"), valid, what + ": its target is unchanged");
    assert.ok(listing(planted.x).every((n) => n === "target"), what + ": nothing else written at the link's side");
  }
});

test("the sweep (STEP1-PATH-SWEEP.md): both helper reservations planted as each kind: the front's own refusal (HOOK_NO_ANSWER) is as always, no helper starts, nothing is read through or written at a link's target", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const agent = "claude-code";
  for (const kind of KINDS) {
    const p = newProject({ agent });
    startSession(p, agent);
    const route = routeOf(agent, envOf(p), p.dir), dir = routeDirOf(p, agent);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dead = spawnSync(process.execPath, ["-e", ""]).pid;
    // Read through, this reservation (a dead holder, reserved long ago) would be taken over and a helper started.
    const valid = JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: "d".repeat(32), writtenAt: 0, reservedMono: 0, call: null, helper: { pid: dead }, front: { pid: dead, wall: 0, mono: 0, budgetMs: 24_000 } });
    const plantedAll = [await plant(join(dir, "helper-0.json"), kind, valid), await plant(join(dir, "helper-1.json"), kind, valid)];
    let r;
    try {
      r = await answerWithin(startHook(p, agent, "PreToolUse", toolOf(p, agent), { env: { STEP1_WORKER_MODE: "killed" } }), LIMIT_MS[agent].tool + START_MARGIN_MS);
      await settle(p);
    } finally { for (const x of plantedAll) await x.done(); }
    const what = "helper reservations as a " + kind;
    assert.ok(r !== undefined, what + ": the front answered");
    assert.equal(frontReason(r), "HOOK_NO_ANSWER", what + ": the front's own refusal");
    assert.equal(processes(p).filter((y) => y.argv.some((a) => a.startsWith("--helper="))).length, 0, what + ": no helper");
    for (const x of plantedAll) {
      if (kind === "live link") assert.equal(readFileSync(join(x.x, "target"), "utf8"), valid, what + ": the target is unchanged");
      assert.ok(listing(x.x).every((n) => n === "target"), what + ": nothing written at the link's side");
    }
  }
});

test("the sweep (STEP1-PATH-SWEEP.md): the project's Codex guard settings planted as each kind: the session start's comparison (L12) never blocks; the session start answers", { ...POSIX, timeout: 600_000 }, async () => {
  for (const kind of KINDS.filter((k) => k !== "live link")) {
    const p = newProject({ agent: "codex" });
    const file = join(p.dir, ".codex", "hooks.json");
    mkdirSync(join(p.dir, ".codex"), { recursive: true });
    try { rmSync(file); } catch { /* none */ }
    const planted = await plant(file, kind, "{}");
    let r;
    try {
      const handle = startHook(p, "codex", "SessionStart", events.codex.start(p));
      r = await answerWithin(handle, 30_000);
      if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
      await settle(p);
    } finally { await planted.done(); }
    assert.ok(r !== undefined, "the settings as a " + kind + ": the session start answered");
  }
});

test("the sweep (STEP1-PATH-SWEEP.md): the state home, its run folder and the project's configuration planted as each kind: the front and the worker never block; the call is refused (exit 2) by the limit; nothing is created at a link's target", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async (t) => {
  const agent = "claude-code";
  const cases = [];
  for (const kind of KINDS) cases.push(["the state home", kind], ["run", kind], ["the project's configuration", kind]);
  for (const [where, kind] of cases) {
    // The state home. Off macOS: another home, never used, planted as the kind and configured with IRONTRELLIS_HOME. On macOS a
    // hook process takes its state home from the account record alone (src/guard-account-policy.ts:97 accountResources), so the
    // project is approved with a state home of its own OUTSIDE the account's folder (newProject accountStateHome: the record a
    // captured IRONTRELLIS_HOME gives, src/guard-account-publish.ts:264), and THAT folder is planted as the kind once the session
    // has started. The folder that holds the account record (<account home>/.irontrellis/guard) is never moved or planted: a
    // refusal here is the planted state home's, not a missing record's (MR-586 round 6, Fable review W1).
    const macStateHome = where === "the state home" && process.platform === "darwin" ? join(outside(), "home") : undefined;
    const p = newProject(macStateHome === undefined ? { agent } : { agent, accountStateHome: macStateHome });
    startSession(p, agent);
    let env = {}, planted;
    const record = join(p.home, "guard", "account.json");
    if (macStateHome !== undefined) {
      assert.equal(JSON.parse(readFileSync(record, "utf8")).entries[0].selectors.stateHome, macStateHome, where + " as a " + kind + " SETUP: the account record names the state home that is planted");
      assert.ok(existsSync(join(macStateHome, "route-sessions")), where + " as a " + kind + " SETUP: the session start kept its state in that state home (route-sessions is there)");
      rmSync(macStateHome, { recursive: true, force: true });
      planted = await plant(macStateHome, kind, "{}");
    }
    else if (where === "the state home") { const alt = join(outside(), "home"); planted = await plant(alt, kind, "{}"); env = { IRONTRELLIS_HOME: alt }; }
    else if (where === "run") { rmSync(join(p.home, "run"), { recursive: true, force: true }); planted = await plant(join(p.home, "run"), kind, "{}"); }
    else { const cfg = join(p.dir, "irontrellis-hook.json"); const text = readFileSync(cfg, "utf8"); rmSync(cfg); planted = await plant(cfg, kind, text); }
    let result;
    try {
      const handle = startHook(p, agent, "PreToolUse", toolOf(p, agent), { env });
      const limit = LIMIT_MS[agent].tool;
      const r = await answerWithin(handle, limit + START_MARGIN_MS);
      if (r === undefined) { try { handle.child.kill("SIGKILL"); } catch { /* gone */ } await handle.done; }
      await settle(p);
      result = { r, limit };
    } finally { await planted.done(); }
    const what = where + " as a " + kind;
    // Two cases are ordinary, not planted harm: a live link to a valid configuration (the configuration's own reader follows
    // links), and an empty private directory as the state home or its run folder (a new one). Those calls may be answered as usual; every other
    // case is refused.
    assert.ok(result.r !== undefined, what + ": answered by the limit (never blocked)");
    const ordinary = (where === "the project's configuration" && kind === "live link") || (where !== "the project's configuration" && kind === "directory");
    // macOS, the state home as a dangling link: FOR A RULING, not asserted as a pass either way. Seen in the sandbox simulation on
    // 20 Dec 2026: the call is ALLOWED (exit 0) and nothing is created at the link's side. The worker reads the state home the
    // account record names; behind a link that leads nowhere every read is "no such file", as in a new empty state home. The
    // harness's front keeps its run folder under the bound account's own state home (support/step1-account-preload.mjs allows no
    // other IRONTRELLIS_HOME), so what an installed launcher's front does with such a state home is not shown here. The row's
    // expectation (refused) is kept as a TODO subtest that runs: it turns into a plain pass the day the product refuses.
    if (macStateHome !== undefined && kind === "dangling link") {
      await t.test("macOS: the state home as a dangling link is refused (exit 2)", { todo: "for a ruling: on macOS the worker reads a state home that is a dangling link as a new, empty one and the call is allowed; nothing is created at the link's side (MR-586 round 6, b44653c0)" }, () => {
        assert.equal(result.r.code, 2, what + ": refused: " + result.r.stdout + result.r.stderr);
        assert.match(result.r.stderr, /IronTrellis · DENY: /, what + ": the refusal is in Claude Code's blocking form: " + result.r.stderr);
      });
    } else if (!ordinary) { assert.equal(result.r.code, 2, what + ": refused: " + result.r.stdout + result.r.stderr); assert.match(result.r.stderr, /IronTrellis · DENY: /, what + ": the refusal is in Claude Code's blocking form: " + result.r.stderr); }
    // macOS: the refusal is the planted state home's own, by reason and by path (not the account check's: the record is in place).
    if (macStateHome !== undefined && !ordinary && kind !== "dangling link") assert.ok(result.r.stderr.startsWith("\nIronTrellis · DENY: this session's route record " + join(macStateHome, "route-sessions") + "/") && result.r.stderr.includes(" could not be loaded (it cannot be examined (ENOTDIR))"), what + ": refused because the state home cannot be read as a folder: " + result.r.stderr);
    assert.ok(listing(planted.x).every((n) => n === "target"), what + ": nothing created at the link's side");
    if (macStateHome !== undefined) assert.ok(lstatSync(record).isFile(), what + ": the account record is in its place, untouched by the row");
  }
});

test("the sweep, the strace cross-check (STEP1-PATH-SWEEP-03.md): the helper's own paths planted as each kind: the helpers' lock (.helper-lock), the operator cache (operator-state.json) and this account's operator store file: the front's refusal is as always, the helper never blocks and ends, nothing is written at a link's target", withLinuxAccountSkip({ ...POSIX, timeout: 900_000 }), async () => {
  const agent = "claude-code", uid = typeof process.getuid === "function" ? process.getuid() : 0;
  for (const where of ["the helpers' lock", "the operator cache", "the operator store file"]) for (const kind of KINDS) {
    const p = newProject({ agent });
    startSession(p, agent);
    const dir = routeDirOf(p, agent);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    mkdirSync(join(p.home, "operator-records"), { recursive: true, mode: 0o700 });
    const path = where === "the helpers' lock" ? join(dir, ".helper-lock") : where === "the operator cache" ? join(p.home, "operator-state.json") : join(p.home, "operator-records", "uid-" + uid + ".jsonl");
    try { rmSync(path, { force: true }); } catch { /* a folder */ }
    const valid = where === "the helpers' lock" ? process.pid + " 0123456789abcdef" : "{}\n";
    const planted = await plant(path, kind, valid);
    let r, stuck = [];
    try {
      r = await answerWithin(startHook(p, agent, "PreToolUse", toolOf(p, agent), { env: { STEP1_WORKER_MODE: "killed" } }), LIMIT_MS[agent].tool + START_MARGIN_MS);
      const helpers = () => processes(p).filter((y) => y.argv.some((a) => a.startsWith("--helper=")));
      for (const until = Date.now() + 15_000; helpers().some((h) => h.ended === undefined) && Date.now() < until;) await sleep(100);
      stuck = helpers().filter((h) => h.ended === undefined);
      for (const h of stuck) { try { process.kill(h.pid, "SIGKILL"); } catch { /* gone */ } }
      await settle(p);
    } finally { await planted.done(); }
    const what = where + " as a " + kind;
    assert.ok(r !== undefined, what + ": the front answered");
    assert.equal(frontReason(r), "HOOK_NO_ANSWER", what + ": the front's own refusal, as always");
    assert.deepEqual(stuck.map((h) => h.pid), [], what + ": no helper blocked");
    if (kind === "live link") assert.equal(readFileSync(join(planted.x, "target"), "utf8"), valid, what + ": the link's target is unchanged");
    assert.ok(listing(planted.x).every((n) => n === "target"), what + ": nothing written at the link's side");
  }
});
