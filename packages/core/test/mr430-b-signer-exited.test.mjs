// MR-430 group B (Fable review of 1183d385, L-3 and L-4): a command signer that has already exited when its timeout fires.
//   L-3: nothing was stopped (stop: "signer-exited"), so the TIMEOUT refusal must not say "was stopped". Every other TIMEOUT
//        refusal keeps its bytes (MR-415: immediate and byte-identical where the signer was stopped).
//   L-4: POSIX: no process-group kill of a signer that has exited (the same guard as M2 on Windows): once no member is left in its
//        group, the id may belong to an unrelated new group leader. A running signer's group is still killed.
// The Windows arm runs on every host with process.platform forced to "win32" and taskkill stood in for (as in
// mr426-b-row44.test.mjs); the POSIX arm runs the real signer and watches process.kill.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";

const custody = await import("../src/custody/index.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");
const setTaskkillForTests = testHook("setTaskkillForTests");
const HASH = `0x${"ab".repeat(32)}`;
const WIN = process.platform === "win32";
const STOPPED = (ms) => `the command signer the key reference names did not answer in time (its timeoutMs) and was stopped; nothing was signed`;
const EXITED = (ms) => `the command signer the key reference names did not answer in time (its timeoutMs); it had exited without answering, so nothing was stopped (a process it started may still run); nothing was signed`;

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const realKill = process.kill.bind(process);
const alive = (pid) => { try { realKill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

/** A folder, a pid list and a cleanup that kills every listed process still alive and requires it gone (no orphan is left). */
function harness(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-mr430b-")), pids = [], reports = [];
  t.after(async () => {
    setTaskkillForTests(undefined);
    for (const file of reports) if (existsSync(file)) { const seen = JSON.parse(readFileSync(file, "utf8")); pids.push(seen.signer, seen.grandchild); }
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { realKill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, pids, reports };
}
/**
 * A signer (run as [node, file, report]) that reports {signer, grandchild}. "exits": it starts a grandchild (in the signer's process
 * group) that inherits its stdout and stderr (so they stay open), then exits at once without answering. "hold": it never answers.
 * On Windows the grandchild is detached: libuv puts a non-detached child in its parent's kill-on-close job, so it would die with the
 * signer and close the pipes (the R4 verdict run at ed0a3710 read that red; the same fix as mr426-b-row44's M2 grandchild).
 */
function signerScript(dir, mode) {
  const file = join(dir, `signer-${mode}.mjs`);
  writeFileSync(file, [
    'import { spawn } from "node:child_process";', 'import { writeFileSync } from "node:fs";',
    'const report = process.argv[2];',
    `const grandchild = ${JSON.stringify(mode)} === "exits" ? spawn(process.execPath, ["-e", "setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref()"], { stdio: ["ignore", "inherit", "inherit"], detached: process.platform === "win32" }).pid : undefined;`,
    'writeFileSync(report, JSON.stringify({ signer: process.pid, grandchild }));',
    `if (${JSON.stringify(mode)} === "exits") process.exit(0);`,
    'setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref();', "",
  ].join("\n"));
  return file;
}
/** Signs with a command signer in `mode`; `wrap` runs the sign (as win32, or as this host). Every process.kill call is recorded. */
async function sign(h, name, mode, timeoutMs, wrap = (fn) => fn()) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`);
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [process.execPath, signerScript(h.dir, mode), report], timeoutMs } }));
  const kills = [];
  let error;
  const started = performance.now();
  process.kill = (pid, signal) => { kills.push([pid, signal]); return realKill(pid, signal); };
  try {
    await wrap(() => assert.rejects(signer.signHash(HASH), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === "TIMEOUT"; }));
  } finally { process.kill = realKill; }
  const elapsed = performance.now() - started;
  assert.ok(existsSync(report), "setup: the signer started and reported before the timeout");
  const seen = JSON.parse(readFileSync(report, "utf8"));
  h.pids.push(seen.signer, seen.grandchild); // listed for the cleanup before any assertion
  assert.ok(elapsed < timeoutMs + 1000, `the refusal is returned at the timeout (${Math.round(elapsed)} ms)`);
  return { error, seen, kills };
}

test("MR-430 L-3, Windows arm: an exited signer's TIMEOUT refusal does not say it was stopped (stop: signer-exited)", async (t) => {
  const h = harness(t);
  const calls = [];
  setTaskkillForTests((pid) => { calls.push(pid); return { file: process.execPath, args: ["-e", "process.exit(0)"], env: {} }; });
  const r = await sign(h, "win-exits", "exits", 1500, asWin32);
  assert.equal(await gone(r.seen.signer, 1000), true, "setup: the signer itself had exited (its grandchild holds the pipes)");
  assert.deepEqual(calls, [], "setup: no taskkill for an exited signer");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "signer-exited" });
  assert.doesNotMatch(r.error.message, /and was stopped/, "nothing was stopped: neither taskkill nor the direct kill was sent");
  assert.equal(r.error.message, EXITED(1500));
});

test("MR-430 L-3 (pin), Windows arm: a running signer killed directly (stop: direct-kill) keeps today's refusal byte for byte", async (t) => {
  const h = harness(t);
  setTaskkillForTests(() => undefined); // taskkill cannot be found: the direct kill at once
  const r = await sign(h, "win-hold", "hold", 1000, asWin32);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "direct-kill" });
  assert.equal(r.error.message, STOPPED(1000), "MR-415: where the signer was stopped the refusal is unchanged");
  assert.equal(await gone(r.seen.signer, 1500), true, "the direct kill stopped the signer");
});

test("MR-430 L-4 and L-3, POSIX: an exited signer's process group is not killed; the refusal says nothing was stopped (stop: signer-exited)",
  { skip: WIN ? "POSIX only: Windows has no process groups (its arm is the forced-win32 test above)" : false }, async (t) => {
  const h = harness(t);
  const r = await sign(h, "posix-exits", "exits", 1500);
  assert.equal(await gone(r.seen.signer, 1000), true, "setup: the signer itself had exited (its grandchild holds the pipes)");
  assert.deepEqual(r.kills.filter(([pid]) => pid < 0), [], "no group kill: once no member is left in the exited signer's group, its id may be an unrelated group leader's");
  assert.deepEqual(r.kills, [], "no direct kill either: the signer's pid may be another process's by then");
  assert.equal(alive(r.seen.grandchild), true, "the grandchild was sent nothing (the cleanup stops it)");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "signer-exited" },
    "the refusal says nothing was sent, as on Windows");
  assert.equal(r.error.message, EXITED(1500));
});

test("MR-430 L-4 (contrast), POSIX: a running signer is still stopped with its process group, and its refusal is unchanged byte for byte",
  { skip: WIN ? "POSIX only: Windows has no process groups" : false }, async (t) => {
  const h = harness(t);
  const r = await sign(h, "posix-hold", "hold", 1000);
  assert.deepEqual(r.kills.filter(([pid]) => pid < 0), [[-r.seen.signer, "SIGKILL"]], "the running signer's whole group is killed");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT" }, "no stop field: the group kill is the normal stop");
  assert.equal(r.error.message, STOPPED(1000), "MR-415: where the signer was stopped the refusal is unchanged");
  assert.equal(await gone(r.seen.signer, 1500), true, "the signer is gone");
});
