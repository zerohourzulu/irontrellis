// MR-426 group B (Fable review of ea859003, M2 and L5): the Windows arm of a command signer's tree kill, run on every host with
// process.platform forced to "win32" in-process and taskkill stood in for through the setTaskkillForTests seam (the stand-ins kill
// nothing; each signer here is stopped by the direct kill, or by this file's cleanup).
//   M2: a signer that has already exited when its timeout fires (a grandchild still holds its pipes, so "close" has not come) gets
//       no taskkill and no direct kill: its pid may be another process's by then. The refusal says so (stop: "signer-exited").
//   L5: a taskkill whose spawn is refused (Node: no pid, "error" later) is known at once, so the refusal says stop: "direct-kill".
//       A taskkill that exits non-zero, or runs past its 2,000 ms bound, ends in the direct kill too. MR-453: the refusal now waits
//       for taskkill's outcome (at most its bound) and names it (stop: "tree-kill-failed", "tree-kill-timeout"); those two arms pin
//       when the direct kill comes (mr453-tree-kill-failed.test.mjs pins the refusal's words).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";

const custody = await import("../src/custody/index.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");
const setTaskkillForTests = testHook("setTaskkillForTests");
const HASH = `0x${"ab".repeat(32)}`;

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

/** A folder, a pid list and a cleanup that kills every listed process still alive and requires it gone (no orphan is left). */
function harness(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-mr426b-")), pids = [], reports = [];
  t.after(async () => {
    setTaskkillForTests(undefined);
    for (const file of reports) if (existsSync(file)) { const seen = JSON.parse(readFileSync(file, "utf8")); pids.push(seen.signer, seen.grandchild); }
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, pids, reports };
}
/**
 * A signer (run as [node, file, report]) that reports {signer, grandchild}. "exits": it starts a grandchild that inherits its
 * stdout and stderr (so they stay open), then exits at once without answering. "hold": it never answers. On Windows the grandchild
 * is detached: libuv puts a non-detached child in its parent's kill-on-close job, so it would die with the signer and close the
 * pipes (R4-pre at e26674cd: the refusal was then MALFORMED, not TIMEOUT).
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
/** Signs with a command signer in `mode` (the reference is made on this host; the sign runs as win32). `waitMs`: how long the refusal may wait for taskkill (MR-453). */
async function signAsWin32(h, name, mode, timeoutMs, waitMs = 0) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`);
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [process.execPath, signerScript(h.dir, mode), report], timeoutMs } }));
  let error;
  const started = performance.now();
  await asWin32(() => assert.rejects(signer.signHash(HASH), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === "TIMEOUT"; }));
  const refusedAt = Date.now(), elapsed = performance.now() - started;
  assert.ok(existsSync(report), "setup: the signer started and reported before the timeout");
  const seen = JSON.parse(readFileSync(report, "utf8"));
  h.pids.push(seen.signer, seen.grandchild); // listed for the cleanup before any assertion
  assert.ok(elapsed < timeoutMs + waitMs + 1000, `the refusal is returned at the timeout${waitMs === 0 ? "" : `, or when taskkill has ended (at most its bound)`} (${Math.round(elapsed)} ms)`);
  return { error, seen, refusedAt, elapsed };
}
/** The taskkill stand-in: records each pid it is asked to kill; runs node with `body` (it kills nothing). */
function taskkillStandIn(body) {
  const calls = [];
  setTaskkillForTests((pid) => { calls.push(pid); return { file: process.execPath, args: ["-e", body], env: {} }; });
  return calls;
}

test("MR-426 M2: a signer that has already exited when its timeout fires gets no taskkill and no direct kill (stop: signer-exited)", async (t) => {
  const h = harness(t);
  const calls = taskkillStandIn("process.exit(0)");
  const r = await signAsWin32(h, "exits", "exits", 1500);
  assert.equal(await gone(r.seen.signer, 1000), true, "setup: the signer itself had exited (its grandchild holds the pipes)");
  assert.equal(alive(r.seen.grandchild), true, "setup: the grandchild still runs (so close never came before the timeout)");
  assert.deepEqual(calls, [], "no taskkill /PID for a signer that has exited: its pid may belong to another process by then");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "signer-exited" },
    "the refusal says nothing was sent: the tree can no longer be found through the signer, so its grandchild may survive");
});

test("MR-426 L5: a taskkill whose spawn is refused is known at once: the signer is killed directly and the refusal says stop: direct-kill", async (t) => {
  const h = harness(t);
  // An existing file that cannot be executed: existsSync passes, the spawn is refused (EACCES).
  const notProgram = join(h.dir, "taskkill-not-executable.exe");
  writeFileSync(notProgram, "not a program\n"); chmodSync(notProgram, 0o644);
  const calls = [];
  setTaskkillForTests((pid) => { calls.push(pid); return { file: notProgram, args: [], env: {} }; });
  const r = await signAsWin32(h, "refused", "hold", 1000);
  assert.equal(calls.length, 1, "setup: taskkill was asked for (the signer was still running)");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "direct-kill" },
    "a refused taskkill spawn is known synchronously (no pid), so the refusal records the direct kill");
  assert.equal(await gone(r.seen.signer, 1500), true, "the direct kill stopped the signer at once, not at the 2,000 ms bound");
});

test("MR-426 L5 (pin), MR-453: a taskkill that exits non-zero ends in the direct kill at its exit; the refusal waits for it and says so", async (t) => {
  const h = harness(t);
  taskkillStandIn("setTimeout(() => process.exit(1), 300)");
  const r = await signAsWin32(h, "nonzero", "hold", 1000, 2000);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true },
    "MR-453: the refusal waited for taskkill's exit status and names it");
  assert.equal(await gone(r.seen.signer, 1500), true, "when taskkill exited (non-zero), the direct kill stopped the signer, before the bound");
  assert.ok(r.elapsed < 1000 + 1500, `stopped (and refused) at taskkill's exit, not at the 2,000 ms bound (${Math.round(r.elapsed)} ms)`);
});

test("MR-426 L5 (pin), MR-453: a taskkill past its 2,000 ms bound ends in the direct kill at the bound; the refusal waits for it and says so", async (t) => {
  const h = harness(t);
  taskkillStandIn("setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref()");
  const r = await signAsWin32(h, "bound", "hold", 1000, 2000);
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-timeout", signerEnded: true },
    "MR-453: the refusal waited for the bound and names it");
  assert.ok(r.elapsed >= 1000 + 2000 - 100, `1,500 ms into the bound the signer is still waited for (taskkill runs): the refusal came at the bound (${Math.round(r.elapsed)} ms)`);
  assert.equal(await gone(r.seen.signer, 1500), true, "at the bound the direct kill stopped the signer");
});
