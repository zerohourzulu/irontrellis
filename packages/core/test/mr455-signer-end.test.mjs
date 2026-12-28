// MR-455 (Astra's HIGH on MR-453 at 45709ee4): on Windows the command signer's refusal says the signer "was stopped" ONLY when
// its end was SEEN: after a delivered direct kill (child.kill returned true) or a taskkill that exited 0, within the bound
// (SIGNER_END_BOUND_MS after the direct kill). A kill request that is not delivered (false), that throws, or a signer that does not
// end in time gets neutral words ("a stop ... was requested, but its end was not confirmed") and a next step; the tree's result
// (taskkill's) is reported apart from the signer's end (signerEnded). And ONE teardown: an overflow, then the timeout while taskkill
// runs, starts taskkill once and gives one refusal with the first cause. Run on every host with process.platform forced to
// "win32" and taskkill stood in for through the setTaskkillForTests seam (as in mr453-tree-kill-failed.test.mjs); child.kill is
// stood in for, for the signer only, by patching ChildProcess.prototype.kill for the length of one sign.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";

const custody = await import("../src/custody/index.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");
const setTaskkillForTests = testHook("setTaskkillForTests");
const HASH = `0x${"ab".repeat(32)}`;
const P = process.execPath;
const NEXT = `Next step: end any processes left from the signing program the key reference names (look in Task Manager, or run tasklist /v)`;
const WINDOWS = "For example, Windows does not let a standard user in a non-interactive session (a service, or ssh) stop a program's child processes this way";
const TREE_FAILED = (who, why) => `${who} taskkill could not stop the processes it started (${why}), so they may still run; nothing was signed. ${NEXT}. ${WINDOWS}`;
const UNCONFIRMED = "a stop of the signer was requested, but its end was not confirmed, and";
const DIRECT_UNCONFIRMED = `a stop was requested, but its end was not confirmed (it, and any process it started, may still run); nothing was signed. ${NEXT}`;
const TIMEOUT = (ms, rest) => `the command signer the key reference names did not answer in time (its timeoutMs); ${rest}`;
const OVERFLOW = `the command signer the key reference names wrote more than 65536 bytes`;
const realKill = ChildProcess.prototype.kill;

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

/** A folder, pid lists and a cleanup that kills every listed process still alive and requires it gone (no orphan is left). */
function harness(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-mr455-")), pidDir = mkdtempSync(join(tmpdir(), "it-mr455p-")), pids = [], reports = [], pidFiles = [];
  t.after(async () => {
    ChildProcess.prototype.kill = realKill;
    setTaskkillForTests(undefined);
    for (const file of reports) if (existsSync(file)) pids.push(JSON.parse(readFileSync(file, "utf8")).signer);
    for (const file of pidFiles) if (existsSync(file)) pids.push(Number(readFileSync(file, "utf8")));
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true }); rmSync(pidDir, { recursive: true, force: true });
  });
  return { dir, pidDir, pids, reports, pidFiles };
}
/**
 * A signer (run as [node, file, report, endAt]) that reports {signer} and never answers. "exits": it ends on its own at endAt (epoch
 * ms). "flood": it writes more than 64 KiB on stdout. Every one ends itself after 30 s.
 */
function signerScript(dir, mode) {
  const file = join(dir, `signer-${mode}.mjs`);
  writeFileSync(file, [
    'import { writeFileSync } from "node:fs";',
    'writeFileSync(process.argv[2], JSON.stringify({ signer: process.pid }));',
    'setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref();',
    `if (${JSON.stringify(mode)} === "exits") setTimeout(() => process.exit(0), Math.max(0, Number(process.argv[3]) - Date.now()));`,
    `if (${JSON.stringify(mode)} === "flood") { process.stdout.on("error", () => {}); process.stdout.write("x".repeat(70000)); }`, "",
  ].join("\n"));
  return file;
}
/** The taskkill stand-in (through the seam): records its pid, then runs `body` (it kills nothing). Returns the pids it was asked for. */
function standIn(h, name, body) {
  const file = join(h.dir, `taskkill-${name}.mjs`), pidFile = join(h.pidDir, `taskkill-${name}.pid`), calls = [];
  writeFileSync(file, `import { writeFileSync } from "node:fs";\nwriteFileSync(process.argv[2], String(process.pid));\nsetTimeout(() => process.exit(0), 30000).unref();\n${body}\n`);
  h.pidFiles.push(pidFile);
  setTaskkillForTests((pid) => { calls.push(pid); return { file: P, args: [file, pidFile], env: {} }; });
  return calls;
}
/**
 * Signs (as win32) with a command signer in `mode`; `kill` ("false": child.kill reports a failed delivery as Node does, an
 * "error" event and false, and sends nothing (MR-459: false with no error is Node's ESRCH, "already gone"); "throw": it
 * throws; "noop": it returns true and sends nothing; undefined: the real one) stands in for the direct kill of this signer only.
 */
async function sign(h, name, mode, timeoutMs, expected, kill) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`), script = signerScript(h.dir, mode);
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [P, script, report, String(Date.now() + timeoutMs + 300)], timeoutMs } }));
  const requests = [];
  ChildProcess.prototype.kill = function (signal) {
    if (kill === undefined || !this.spawnargs?.includes(script)) return realKill.call(this, signal);
    requests.push(signal);
    if (kill === "throw") throw new Error("kill failed (stand-in)");
    if (kill === "false") this.emit("error", Object.assign(new Error("kill EPERM (stand-in)"), { code: "EPERM" }));
    return kill === "noop";
  };
  let error;
  const started = performance.now();
  const limit = new Promise((_, reject) => { const id = setTimeout(() => reject(new Error(`no refusal within ${timeoutMs + 3000 + 6000} ms`)), timeoutMs + 3000 + 6000); id.unref?.(); });
  try {
    await asWin32(() => assert.rejects(Promise.race([signer.signHash(HASH), limit]), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === expected; }));
  } finally { ChildProcess.prototype.kill = realKill; }
  const elapsed = performance.now() - started;
  assert.ok(existsSync(report), "setup: the signer started and reported before it was refused");
  const seen = JSON.parse(readFileSync(report, "utf8"));
  h.pids.push(seen.signer); // listed for the cleanup before any assertion
  return { error, seen, elapsed, requests };
}
const DENIED = 'process.stderr.write("ERROR: Access denied\\r\\n"); setTimeout(() => process.exit(1), 300);';

test("MR-455 (a): taskkill refused and the direct kill not delivered (child.kill false): the refusal does not say stopped; its end was not confirmed", async (t) => {
  const h = harness(t);
  standIn(h, "denied-a", DENIED);
  const r = await sign(h, "kill-false", "hold", 1000, "TIMEOUT", "false");
  assert.deepEqual(r.requests, ["SIGKILL"], "setup: the direct kill was asked for once");
  assert.equal(alive(r.seen.signer), true, "setup: the signer still runs (nothing was sent)");
  assert.equal(r.error.message, TIMEOUT(1000, TREE_FAILED(UNCONFIRMED, "Access denied")));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: false, stopRequest: "not-delivered" });
  assert.doesNotMatch(r.error.message, /was stopped/, "an undelivered request stopped nothing that was seen");
  assert.ok(r.elapsed >= 1000 + 300 + 1000 - 100, `the refusal looked for the signer's end for the whole end bound (${Math.round(r.elapsed)} ms)`);
});

test("MR-455 (a), no taskkill: the direct kill not delivered (child.kill false) gives neutral words, not \"and was stopped\" (stop: direct-kill)", async (t) => {
  const h = harness(t);
  setTaskkillForTests(() => undefined); // taskkill cannot be found: the direct kill at once
  const r = await sign(h, "direct-false", "hold", 1000, "TIMEOUT", "false");
  assert.equal(r.error.message, TIMEOUT(1000, DIRECT_UNCONFIRMED));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "direct-kill", signerEnded: false, stopRequest: "not-delivered" });
});

test("MR-455 (b): the direct kill throws: the refusal does not say stopped (stopRequest: failed), with taskkill refused and with none", async (t) => {
  const h = harness(t);
  setTaskkillForTests(() => undefined);
  const direct = await sign(h, "direct-throws", "hold", 1000, "TIMEOUT", "throw");
  assert.equal(direct.error.message, TIMEOUT(1000, DIRECT_UNCONFIRMED), "no taskkill, and the kill threw: nothing says the signer was stopped");
  assert.deepEqual(direct.error.detail, { signer: "command", reason: "TIMEOUT", stop: "direct-kill", signerEnded: false, stopRequest: "failed" });
  standIn(h, "denied-b", DENIED);
  const tree = await sign(h, "kill-throws", "hold", 1000, "TIMEOUT", "throw");
  assert.equal(tree.error.message, TIMEOUT(1000, TREE_FAILED(UNCONFIRMED, "Access denied")));
  assert.deepEqual(tree.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: false, stopRequest: "failed" });
});

test("MR-455 (c): the signer ends on its own while taskkill runs: its end is seen (signerEnded), not claimed as stopped; the tree's result apart", async (t) => {
  const h = harness(t);
  standIn(h, "slow-denied", 'process.stderr.write("ERROR: Access denied\\r\\n"); setTimeout(() => process.exit(1), 900);');
  const r = await sign(h, "exits", "exits", 1000, "TIMEOUT");
  assert.equal(await gone(r.seen.signer, 100), true, "setup: the signer had ended");
  assert.deepEqual(r.requests, [], "setup: no direct kill was needed");
  assert.equal(r.error.message, TIMEOUT(1000, TREE_FAILED("the signer has ended, but", "Access denied")));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true });
});

test("MR-455 (d): taskkill refused and the signer does not end within the bound (the kill reports delivered): neutral words, no \"stopped\"", async (t) => {
  const h = harness(t);
  standIn(h, "denied-d", DENIED);
  const r = await sign(h, "outlives", "hold", 1000, "TIMEOUT", "noop");
  assert.equal(alive(r.seen.signer), true, "setup: the signer outlived the bound");
  assert.equal(r.error.message, TIMEOUT(1000, TREE_FAILED(UNCONFIRMED, "Access denied")));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: false });
  assert.ok(r.elapsed < 1000 + 300 + 1000 + 1500, `the refusal came at the end bound, not later (${Math.round(r.elapsed)} ms)`);
});

test("MR-455 (e): an overflow, then the timeout while taskkill runs: one teardown (taskkill once), one refusal with the first cause (MALFORMED)", async (t) => {
  const h = harness(t);
  const calls = standIn(h, "denied-e", 'process.stderr.write("ERROR: Access denied\\r\\n"); setTimeout(() => process.exit(1), 1200);');
  const r = await sign(h, "flood", "flood", 600, "MALFORMED");
  assert.equal(calls.length, 1, `one teardown: taskkill was asked for once, not again at the timeout (${calls.length})`);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "MALFORMED", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true });
  assert.equal(r.error.message, `${OVERFLOW}; ${TREE_FAILED("the signer was stopped, but", "Access denied")}`);
  assert.equal(await gone(r.seen.signer, 1000), true, "the direct kill stopped the signer");
});

// MR-455 (POSIX, the Coordinator's ruling on the POSIX edge): after the group SIGKILL the refusal waits for the signer's exit (at
// most SIGNER_END_BOUND_MS) and says "was stopped" only for an exit it saw; else the same neutral words, with a ps next step.
const POSIX_SKIP = { skip: process.platform === "win32" ? "POSIX only: the process-group kill (Windows: the forced-win32 tests above)" : false };
const POSIX_UNCONFIRMED = `a stop was requested, but its end was not confirmed (it, and any process it started, may still run); nothing was signed. Next step: end any processes left from the signing program the key reference names (look for them with ps)`;
const STOPPED = (ms) => `the command signer the key reference names did not answer in time (its timeoutMs) and was stopped; nothing was signed`;
const realProcessKill = process.kill;
/** Signs on this host (POSIX); `group` stands in for the group kill (process.kill of -pid): "eperm" throws EPERM, "noop" returns true and sends nothing. */
async function posixSign(h, name, timeoutMs, group, kill) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`), script = signerScript(h.dir, "hold");
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [P, script, report, "0"], timeoutMs } }));
  const groupKills = [], requests = [];
  process.kill = function (pid, signal) {
    if (pid < 0 && group !== undefined) { groupKills.push([pid, signal]); if (group === "eperm") throw Object.assign(new Error("kill EPERM (stand-in)"), { code: "EPERM" }); return true; }
    return realProcessKill.call(process, pid, signal);
  };
  ChildProcess.prototype.kill = function (signal) {
    if (kill === undefined || !this.spawnargs?.includes(script)) return realKill.call(this, signal);
    requests.push(signal);
    if (kill === "throw") throw new Error("kill failed (stand-in)");
    return kill === "noop";
  };
  let error, exitedAt;
  const started = performance.now();
  try {
    await assert.rejects(signer.signHash(HASH), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === "TIMEOUT"; });
  } finally { process.kill = realProcessKill; ChildProcess.prototype.kill = realKill; }
  const elapsed = performance.now() - started;
  assert.ok(existsSync(report), "setup: the signer started and reported before it was refused");
  const seen = JSON.parse(readFileSync(report, "utf8"));
  h.pids.push(seen.signer); // listed for the cleanup before any assertion
  return { error, seen, elapsed, groupKills, requests, aliveAtRefusal: alive(seen.signer) };
}

test("MR-455 (f), POSIX: the group kill throws EPERM and child.kill throws: no \"stopped\"; neutral words (stopRequest: failed)", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await posixSign(h, "posix-eperm", 1000, "eperm", "throw");
  assert.equal(r.groupKills.length, 1, "setup: the group kill was asked for");
  assert.deepEqual(r.requests, ["SIGKILL"], "setup: the child.kill fallback was asked for");
  assert.equal(r.error.message, `the command signer the key reference names did not answer in time (its timeoutMs); ${POSIX_UNCONFIRMED}`);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", signerEnded: false, stopRequest: "failed" });
  assert.equal(r.aliveAtRefusal, true, "setup: the signer still ran (nothing was sent)");
});

test("MR-455 (g), POSIX: the group kill sends nothing (a no-op) and no exit comes within the bound: neutral words, refused at about the timeout + 1,000 ms", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await posixSign(h, "posix-noop", 1000, "noop");
  assert.equal(r.error.message, `the command signer the key reference names did not answer in time (its timeoutMs); ${POSIX_UNCONFIRMED}`);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", signerEnded: false });
  assert.ok(r.elapsed >= 1000 + 1000 - 100 && r.elapsed < 1000 + 1000 + 1000, `refused when the end bound ran out (${Math.round(r.elapsed)} ms)`);
  assert.equal(r.aliveAtRefusal, true, "setup: the signer still ran");
});

test("MR-455 (h), POSIX control: a delivered group SIGKILL keeps today's refusal byte for byte, refused right after the signer's exit", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await posixSign(h, "posix-normal", 1000);
  assert.equal(r.error.message, STOPPED(1000));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT" });
  assert.equal(r.aliveAtRefusal, false, "the refusal came after the signer's exit was seen");
  // Sweep row (SWEEP-WALL-CLOCK.md, high), left as it is on purpose: "refused right after the signer's exit, not at the end bound" (MR-455 (h)) is the product's behaviour; the 500 ms is the machine's margin against the 1,000 ms end bound it is contrasted with. A product promise is not loosened to make a
  // slow runner pass (the Coordinator's rule); a red here goes to the Builder as a product question, not a test-timing fix.
  assert.ok(r.elapsed < 1000 + 500, `refused right after the exit, not at the end bound (${Math.round(r.elapsed)} ms)`);
});
