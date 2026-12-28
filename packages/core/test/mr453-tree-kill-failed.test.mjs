// MR-453 (gate69 row 44, itrunner): on Windows, a standard user in a non-interactive session (a service, or ssh) gets "ERROR: Access
// denied" from taskkill /T /F after about 5 s, and nothing is stopped. The command signer's refusal said "was stopped" all the same.
// Now, when taskkill exits non-zero or is still running at its 2,000 ms bound, the signer itself is stopped with the plain process
// kill, and the refusal (which waits for taskkill's outcome, at most its bound) says exactly what was stopped and what may still run
// (stop: "tree-kill-failed" or "tree-kill-timeout"), with a next step. A taskkill that succeeds, and POSIX, keep today's refusals
// byte for byte. The Windows arms run on every host with process.platform forced to "win32" and taskkill stood in for through the
// setTaskkillForTests seam (as in mr426-b-row44.test.mjs); this code runs only on a signer's timeout or overflow.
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
const P = process.execPath;
const NEXT = `Next step: end any processes left from the signing program the key reference names (look in Task Manager, or run tasklist /v). For example, Windows does not let a standard user in a non-interactive session (a service, or ssh) stop a program's child processes this way`;
const FAILED = (why) => `the signer was stopped, but taskkill could not stop the processes it started (${why}), so they may still run; nothing was signed. ${NEXT}`;
const TIMED_OUT = `the signer was stopped, but taskkill did not finish within 2000 ms, so the processes it started may still run; nothing was signed. ${NEXT}`;
const TIMEOUT = (ms, rest) => `the command signer the key reference names did not answer in time (its timeoutMs); ${rest}`;
const STOPPED = (ms) => `the command signer the key reference names did not answer in time (its timeoutMs) and was stopped; nothing was signed`;
const OVERFLOW = `the command signer the key reference names wrote more than 65536 bytes`;

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
async function gone(pid, ms = 5000) { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return !alive(pid); }

/** A folder, pid lists and a cleanup that kills every listed process still alive and requires it gone (no orphan is left). */
function harness(t) {
  const dir = mkdtempSync(join(tmpdir(), "it-mr453-")), pidDir = mkdtempSync(join(tmpdir(), "it-mr453p-")), pids = [], reports = [], pidFiles = [];
  t.after(async () => {
    setTaskkillForTests(undefined);
    for (const file of reports) if (existsSync(file)) { const seen = JSON.parse(readFileSync(file, "utf8")); pids.push(seen.signer, seen.grandchild); }
    for (const file of pidFiles) if (existsSync(file)) pids.push(Number(readFileSync(file, "utf8")));
    const all = [...new Set(pids.filter((pid) => Number.isSafeInteger(pid) && pid > 0))];
    for (const pid of all) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
    for (const pid of all) assert.equal(await gone(pid), true, `cleanup: process ${pid} is gone (no orphan is left)`);
    rmSync(dir, { recursive: true, force: true }); rmSync(pidDir, { recursive: true, force: true });
  });
  return { dir, pidDir, pids, reports, pidFiles };
}
/**
 * A signer (run as [node, file, report]) that starts a grandchild (stdio ignored, so it holds no pipe; detached on Windows, outside
 * the signer's kill-on-close job, as a real signer's helper is), reports {signer, grandchild}, and never answers. "flood" then writes
 * more than 64 KiB on stdout. Every helper ends itself after 30 s.
 */
function signerScript(dir, mode) {
  const file = join(dir, `signer-${mode}.mjs`);
  writeFileSync(file, [
    'import { spawn } from "node:child_process";', 'import { writeFileSync } from "node:fs";',
    'const grandchild = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref()"], { stdio: "ignore", detached: process.platform === "win32" }).pid;',
    'writeFileSync(process.argv[2], JSON.stringify({ signer: process.pid, grandchild }));',
    'setInterval(() => {}, 1000); setTimeout(() => process.exit(0), 30000).unref();',
    `if (${JSON.stringify(mode)} === "flood") { process.stdout.on("error", () => {}); process.stdout.write("x".repeat(70000)); }`, "",
  ].join("\n"));
  return file;
}
/**
 * The taskkill stand-in (through the seam): run as [node, file, pid file, signer pid]; records its own pid, then runs `body`, which
 * may stop the signer (process.argv[3]) as a taskkill that succeeds does. Returns the pids it was asked to kill.
 */
function standIn(h, name, body) {
  const file = join(h.dir, `taskkill-${name}.mjs`), pidFile = join(h.pidDir, `taskkill-${name}.pid`), calls = [];
  writeFileSync(file, `import { writeFileSync } from "node:fs";\nwriteFileSync(process.argv[2], String(process.pid));\nsetTimeout(() => process.exit(0), 30000).unref();\n${body}\n`);
  h.pidFiles.push(pidFile);
  setTaskkillForTests((pid) => { calls.push(pid); return { file: P, args: [file, pidFile, String(pid)], env: {} }; });
  return { calls, pidFile };
}
/** Signs with a command signer in `mode`; `wrap` runs the sign (as win32, or as this host). Resolves the refusal and when it came. */
async function sign(h, name, mode, timeoutMs, expected, wrap = asWin32) {
  const pair = generateKeyPair("ed25519", "owner:1"), report = join(h.dir, `${name}.json`);
  h.reports.push(report);
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [P, signerScript(h.dir, mode), report], timeoutMs } }));
  let error;
  const started = performance.now();
  // A refusal that never comes fails here (not a hung run): the timeout, the bound and room for a slow host.
  const limit = new Promise((_, reject) => { const id = setTimeout(() => reject(new Error(`no refusal within ${timeoutMs + 2000 + 6000} ms`)), timeoutMs + 2000 + 6000); id.unref?.(); });
  await wrap(() => assert.rejects(Promise.race([signer.signHash(HASH), limit]), (e) => { error = e; return e.code === "SIGNER_FAILED" && e.detail?.reason === expected; }));
  const elapsed = performance.now() - started;
  assert.ok(existsSync(report), "setup: the signer started and reported before it was refused");
  const seen = JSON.parse(readFileSync(report, "utf8"));
  h.pids.push(seen.signer, seen.grandchild); // listed for the cleanup before any assertion
  return { error, seen, elapsed };
}
const DENIED = 'process.stderr.write("ERROR: Access denied\\r\\n"); setTimeout(() => process.exit(1), 300);';

test("MR-453 (a)+(b): taskkill refused (exit 1, \"ERROR: Access denied\"): the signer is stopped directly, and the TIMEOUT refusal says its processes may still run (stop: tree-kill-failed)", async (t) => {
  const h = harness(t);
  const tk = standIn(h, "denied", DENIED);
  const r = await sign(h, "denied", "tree", 1000, "TIMEOUT");
  assert.equal(tk.calls.length, 1, "setup: taskkill was asked for (the signer was still running)");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true },
    "the detail says taskkill failed (its exit status) and that the signer itself was stopped");
  assert.equal(r.error.message, TIMEOUT(1000, FAILED("Access denied")));
  assert.doesNotMatch(r.error.message, /and was stopped/, "the refusal no longer claims the whole signer was stopped");
  assert.ok(r.elapsed >= 1000 + 250, `the refusal waited for taskkill's end (${Math.round(r.elapsed)} ms)`);
  assert.ok(r.elapsed < 1000 + 2000, `the refusal came at taskkill's end, not at its 2,000 ms bound (${Math.round(r.elapsed)} ms)`);
  assert.equal(await gone(r.seen.signer, 1000), true, "(b) the plain process kill stopped the signer itself");
  assert.equal(alive(r.seen.grandchild), true, "setup: the process the signer started still runs, as the refusal says it may (the cleanup stops it)");
});

test("MR-453 (a)+(b): taskkill still running at its 2,000 ms bound: the signer is stopped directly, and the refusal says so (stop: tree-kill-timeout)", async (t) => {
  const h = harness(t);
  const tk = standIn(h, "hang", "setInterval(() => {}, 1000);");
  const r = await sign(h, "hang", "tree", 1000, "TIMEOUT");
  assert.equal(tk.calls.length, 1, "setup: taskkill was asked for");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-timeout", signerEnded: true });
  assert.equal(r.error.message, TIMEOUT(1000, TIMED_OUT));
  assert.ok(r.elapsed >= 1000 + 2000 - 100, `the refusal came at the bound, not before (${Math.round(r.elapsed)} ms)`);
  assert.equal(await gone(r.seen.signer, 1000), true, "(b) the plain process kill stopped the signer itself");
  assert.equal(await gone(Number(readFileSync(tk.pidFile, "utf8")), 3000), true, "the hung taskkill was stopped at its bound too");
  assert.equal(alive(r.seen.grandchild), true, "setup: the process the signer started still runs, as the refusal says it may");
});

test("MR-453 (a): an overflow (MALFORMED) whose taskkill is refused says the same (stop: tree-kill-failed)", async (t) => {
  const h = harness(t);
  standIn(h, "flood-denied", DENIED);
  const r = await sign(h, "flood-denied", "flood", 20000, "MALFORMED");
  assert.deepEqual(r.error.detail, { signer: "command", reason: "MALFORMED", stop: "tree-kill-failed", taskkillExit: 1, signerEnded: true });
  assert.equal(r.error.message, `${OVERFLOW}; ${FAILED("Access denied")}`);
  assert.equal(await gone(r.seen.signer, 1000), true, "(b) the plain process kill stopped the signer itself");
});

test("MR-453 (a): taskkill's reason is named only when it is short plain text; else its exit status", async (t) => {
  const h = harness(t);
  standIn(h, "reason", 'process.stderr.write("ERROR: The process with PID 5 (child process of PID 4) could not be terminated.\\r\\nReason: Access is denied.\\r\\n"); setTimeout(() => process.exit(255), 100);');
  const withReason = await sign(h, "reason", "tree", 1000, "TIMEOUT");
  assert.equal(withReason.error.message, TIMEOUT(1000, FAILED("Access is denied")), "the text after Reason: (its /T form)");
  assert.equal(withReason.error.detail.taskkillExit, 255);
  standIn(h, "translated", 'process.stderr.write("ERREUR : Accès refusé.\\r\\n"); setTimeout(() => process.exit(1), 100);');
  const translated = await sign(h, "translated", "tree", 1000, "TIMEOUT");
  assert.equal(translated.error.message, TIMEOUT(1000, FAILED("it exited with status 1")), "text that is not plain ASCII is left out: the status is named");
  standIn(h, "silent", "setTimeout(() => process.exit(128), 100);");
  const silent = await sign(h, "silent", "tree", 1000, "TIMEOUT");
  assert.equal(silent.error.message, TIMEOUT(1000, FAILED("it exited with status 128")));
  assert.deepEqual(silent.error.detail, { signer: "command", reason: "TIMEOUT", stop: "tree-kill-failed", taskkillExit: 128, signerEnded: true });
});

test("MR-453 (contrast): a taskkill that succeeds keeps today's TIMEOUT and MALFORMED refusals byte for byte (no stop in the detail)", async (t) => {
  const h = harness(t);
  // A taskkill that works: it stops the signer it was asked for, then exits 0.
  const ok = 'try { process.kill(Number(process.argv[3]), "SIGKILL"); } catch {} setTimeout(() => process.exit(0), 100);';
  standIn(h, "ok", ok);
  const r = await sign(h, "ok", "tree", 1000, "TIMEOUT");
  assert.equal(r.error.message, STOPPED(1000));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT" });
  assert.equal(await gone(r.seen.signer, 1000), true, "the signer is gone");
  standIn(h, "flood-ok", ok);
  const f = await sign(h, "flood-ok", "flood", 20000, "MALFORMED");
  assert.equal(f.error.message, OVERFLOW);
  assert.deepEqual(f.error.detail, { signer: "command", reason: "MALFORMED" });
});

test("MR-453 (contrast), POSIX: the group kill is untouched: no taskkill, and today's TIMEOUT and MALFORMED refusals byte for byte, at once",
  { skip: WIN ? "POSIX only: Windows has no process groups (its arms are the forced-win32 tests above)" : false }, async (t) => {
  const h = harness(t);
  const tk = standIn(h, "posix", DENIED);
  const r = await sign(h, "posix", "tree", 1000, "TIMEOUT", (fn) => fn());
  assert.deepEqual(tk.calls, [], "no taskkill off Windows");
  assert.equal(r.error.message, STOPPED(1000));
  assert.deepEqual(r.error.detail, { signer: "command", reason: "TIMEOUT" });
  assert.ok(r.elapsed < 1000 + 1000, `the refusal is returned at the timeout (${Math.round(r.elapsed)} ms)`);
  assert.equal(await gone(r.seen.signer), true, "the signer is gone");
  assert.equal(await gone(r.seen.grandchild), true, "its grandchild is gone too (its process group was killed)");
  const f = await sign(h, "posix-flood", "flood", 20000, "MALFORMED", (fn) => fn());
  assert.equal(f.error.message, OVERFLOW);
  assert.deepEqual(f.error.detail, { signer: "command", reason: "MALFORMED" });
  assert.equal(await gone(f.seen.grandchild), true, "the overflowing signer's grandchild is gone too");
});
