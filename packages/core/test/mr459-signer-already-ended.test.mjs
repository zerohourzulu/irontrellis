// MR-459 (Astra's HIGH at 3e6e9f07): the command signer's refusal says "was stopped" ONLY when a kill was DELIVERED (the group kill
// did not throw, or the child.kill fallback returned true, without finding the signer gone) and its exit was then SEEN. A kill that
// finds the signer already gone (POSIX: ESRCH from the group kill; both platforms: child.kill returning false with no error, which
// is Node's ESRCH) means it "had already ended before it could be stopped": said so, with stopRequest "already-ended". POSIX arms
// stand in for the group kill (process.kill of -pid) and for child.kill of the signer only; the Windows arms force
// process.platform to "win32" and stand in for taskkill through the setTaskkillForTests seam (as in mr455-signer-end.test.mjs).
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
const WINDOWS = process.platform === "win32";
const ALREADY = "it had already ended before it could be stopped (a process it started may still run); nothing was signed";
const TIMEOUT = (ms, rest) => `the command signer the key reference names did not answer in time (its timeoutMs); ${rest}`;
const STOPPED = (ms) => `the command signer the key reference names did not answer in time (its timeoutMs) and was stopped; nothing was signed`;
const realKill = ChildProcess.prototype.kill, realProcessKill = process.kill;
const alive = (pid) => { try { realProcessKill.call(process, pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }
async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function harness(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-mr459-")), pids = [], reports = [];
  t.after(async () => {
    process.kill = realProcessKill; ChildProcess.prototype.kill = realKill; setTaskkillForTests(undefined);
    for (const file of reports) if (existsSync(file)) pids.push(JSON.parse(readFileSync(file, "utf8")).signer);
    for (const pid of new Set(pids)) if (Number.isSafeInteger(pid) && alive(pid)) try { realProcessKill.call(process, pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of new Set(pids)) if (Number.isSafeInteger(pid)) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone`);
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, pids, reports };
}
/** A signer that never answers; "exits": it ends on its own at argv[3] (epoch ms), 300 ms after its timeout. */
function signerScript(dir, mode) {
  const file = join(dir, `signer-${mode}.mjs`);
  writeFileSync(file, ['import { writeFileSync } from "node:fs";', 'writeFileSync(process.argv[2], JSON.stringify({ signer: process.pid }));',
    'setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref();',
    `if (${JSON.stringify(mode)} === "exits") setTimeout(() => process.exit(0), Math.max(0, Number(process.argv[3]) - Date.now()));`, ""].join("\n"));
  return file;
}
/**
 * Signs with the signer in `mode`. `group` (POSIX) stands in for the group kill: "esrch" throws ESRCH and kills nothing.
 * `kill` stands in for child.kill of this signer: "throw"; "gone" (it ends the process, then returns false with no error: what
 * Node reports when the process is already gone); "false-silent" (returns false, no error, kills nothing).
 */
async function sign(h, name, mode, timeoutMs, { group, kill, win32 = false } = {}) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`), script = signerScript(h.dir, mode);
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [P, script, report, String(Date.now() + timeoutMs + 300)], timeoutMs } }));
  const calls = { group: [], kill: [] };
  process.kill = function (pid, signal) {
    if (pid < 0 && group === "esrch") { calls.group.push(pid); throw Object.assign(new Error("kill ESRCH (stand-in)"), { code: "ESRCH" }); }
    return realProcessKill.call(process, pid, signal);
  };
  ChildProcess.prototype.kill = function (signal) {
    if (kill === undefined || !this.spawnargs?.includes(script)) return realKill.call(this, signal);
    calls.kill.push(signal);
    if (kill === "throw") throw new Error("kill failed (stand-in)");
    if (kill === "gone") { realKill.call(this, signal); return false; }
    return false;
  };
  let error;
  try {
    const run = () => assert.rejects(signer.signHash(HASH), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === "TIMEOUT"; });
    await (win32 ? asWin32(run) : run());
  } finally { process.kill = realProcessKill; ChildProcess.prototype.kill = realKill; }
  assert.ok(existsSync(report), "setup: the signer started and reported before it was refused");
  h.pids.push(JSON.parse(readFileSync(report, "utf8")).signer);
  return { error, calls };
}
const POSIX_SKIP = { skip: WINDOWS ? "POSIX only: the process-group kill (Windows: the forced-win32 arms below)" : false };
const alreadyEnded = (r, detail = {}) => {
  assert.equal(r.error.message, TIMEOUT(1000, ALREADY), "the refusal says the signer had already ended, not that it was stopped");
  assert.doesNotMatch(r.error.message, /was stopped/);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", ...detail, signerEnded: true, stopRequest: "already-ended" });
};

test("MR-459 (i), POSIX: the group kill finds no group (ESRCH) and the fallback throws; the signer ends: \"had already ended\", not \"was stopped\"", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await sign(h, "esrch-throw", "exits", 1000, { group: "esrch", kill: "throw" });
  assert.equal(r.calls.group.length, 1, "setup: the group kill was asked for");
  alreadyEnded(r);
});

test("MR-459 (ii), POSIX: ESRCH and an undelivered fallback (false); the signer ends: \"had already ended\", not \"was stopped\"", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await sign(h, "esrch-false", "exits", 1000, { group: "esrch", kill: "false-silent" });
  assert.deepEqual(r.calls.kill, ["SIGKILL"], "setup: the fallback was asked for");
  alreadyEnded(r);
});

test("MR-459 (iii), POSIX: ESRCH, then the exit is seen (the fallback reaches it): \"had already ended\", not \"was stopped\"", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await sign(h, "esrch-seen", "hold", 1000, { group: "esrch" });
  alreadyEnded(r);
});

test("MR-459 (iv), POSIX control: a delivered group kill with the exit seen keeps today's refusal byte for byte", POSIX_SKIP, async (t) => {
  const h = harness(t);
  const r = await sign(h, "delivered", "hold", 1000);
  assert.equal(r.error.message, STOPPED(1000));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT" });
});

test("MR-459 (v), Windows (forced): the plain kill reports the signer already gone (child.kill false, no error): \"had already ended\", not \"was stopped\" (stop: direct-kill)", async (t) => {
  const h = harness(t);
  setTaskkillForTests(() => undefined); // taskkill cannot be found: the direct kill at once
  const r = await sign(h, "win-gone", "hold", 1000, { kill: "gone", win32: true });
  assert.deepEqual(r.calls.kill, ["SIGKILL"]);
  alreadyEnded(r, { stop: "direct-kill" });
});

test("MR-459 (v), Windows (forced): taskkill refused, then the plain kill reports the signer already gone: the tree's result apart, no \"was stopped\"", async (t) => {
  const h = harness(t);
  const file = join(h.dir, "taskkill-denied.mjs");
  writeFileSync(file, 'process.stderr.write("ERROR: Access denied\\r\\n"); setTimeout(() => process.exit(1), 300);\n');
  setTaskkillForTests(() => ({ file: P, args: [file], env: {} }));
  const r = await sign(h, "win-tree-gone", "hold", 1000, { kill: "gone", win32: true });
  assert.match(r.error.message, /; the signer had already ended before it could be stopped, but taskkill could not stop the processes it started \(Access denied\)/);
  assert.doesNotMatch(r.error.message, /was stopped/);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true, stopRequest: "already-ended" });
});
