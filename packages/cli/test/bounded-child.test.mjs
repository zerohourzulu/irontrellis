// MR-475 item 3 (named for Astra): the proof that a child bound to its test cannot hold the run open. A child that never ends
// (and the child it starts, a member of its process group) is killed at its bound; the wait rejects naming the command; no
// child or group member is left (checked by process id). Before MR-475 the cli tests' helpers only awaited 'close' or 'exit'
// with no bound, so such a child held its test, and the run, open.
import test from "node:test";
import assert from "node:assert/strict";
// MR-477 (r9 itagent at fc9d587a, a test defect): the named command is the program's base name, "node.exe" on Windows.
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

// r11 itrunner at ee58edb3 (named, test-only): on Windows killTree first runs taskkill /T /F (spawnSync, bounded at 10 s), then
// child.kill (the ordering MR-479's comment states); for a standard user in a non-interactive session taskkill is slow or refused
// (MR-453: about 5 s). Upper bounds there include killTree's own bound (TASKKILL_LIMIT_MS); POSIX bounds are unchanged.
const { TASKKILL_LIMIT_MS } = await import("./support/bounded-child.mjs"); // the same bound killTree uses
const TASKKILL_MS = process.platform === "win32" ? TASKKILL_LIMIT_MS : 0;
const NEVER = "setInterval(() => {}, 1e9)";
/** Whether a process with this id still exists (EPERM: it exists, owned by another user). */
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === "EPERM"; } };
/** Waits (at most `ms`) for a killed process to be gone (a killed grandchild is reaped by the system shortly after). */
const gone = async (pid, ms = 5000) => { const end = Date.now() + ms; while (alive(pid) && Date.now() < end) await new Promise((resolve) => setTimeout(resolve, 25)); return !alive(pid); };

test("MR-475 (3) cli bounded-child: a child that never ends, and the child it started, are killed at the bound; the wait rejects naming the command; no member of its group is left", async (t) => {
  const { spawnBounded } = await import("./support/bounded-child.mjs");
  // The leader starts a grandchild (a member of its process group) that never ends either, prints its id, and never ends.
  const leader = `const { spawn } = require("node:child_process"); const c = spawn(process.execPath, ["-e", ${JSON.stringify(NEVER)}], { stdio: "ignore" }); process.stdout.write(c.pid + "\\n"); ${NEVER}`;
  const started = Date.now();
  const child = spawnBounded(process.execPath, ["-e", leader, "mr475-never-ends"], { stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 2000 });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (s) => { out += s; });
  const pids = [];
  t.after(() => { for (const pid of pids) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } } }); // only this test's own children
  assert.ok(child.pid > 0, "premise: the child was started");
  pids.push(child.pid);
  await assert.rejects(child.ended, (error) => /ran past its bound of 2000 ms and was killed with its process group: node(?:\.exe)? -e .* mr475-never-ends$/.test(error.message), "the wait rejects naming the command");
  const elapsed = Date.now() - started;
  const grandchild = Number(out.trim().split("\n")[0]);
  assert.ok(Number.isSafeInteger(grandchild) && grandchild > 0, "premise: the child started its own child: " + JSON.stringify(out));
  pids.push(grandchild);
  assert.ok(elapsed < 2000 + TASKKILL_MS + 5000, "killed within its bound: " + elapsed + " ms");
  assert.ok(await gone(child.pid), "the child is gone: pid " + child.pid);
  assert.ok(await gone(grandchild), "the member of its process group is gone: pid " + grandchild);
});

test("MR-475 (3) cli heap-b-harness runAsync (the shared async helper): a child that never ends is killed at its bound; the wait rejects naming the command; the child is gone", async (t) => {
  const { runAsync } = await import("./support/heap-b-harness.mjs");
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-mr475-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pidFile = join(dir, "pid");
  const started = Date.now();
  const waiting = runAsync("mr475-never-ends", ["-e", `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); ${NEVER}`], [], process.env, { limitMs: 2000 });
  waiting.catch(() => undefined);
  for (let i = 0; i < 200 && !existsSync(pidFile); i += 1) await new Promise((resolve) => setTimeout(resolve, 25));
  assert.ok(existsSync(pidFile), "premise: the child was started (it wrote its process id)");
  const pid = Number(readFileSync(pidFile, "utf8"));
  t.diagnostic("the never-ending child: pid " + pid); console.log("mr475-proof child pid " + pid);
  t.after(() => { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } }); // only this test's own child
  await assert.rejects(waiting, (error) => /ran past its bound of 2000 ms and was killed with its process group: node(?:\.exe)? -e .* mr475-never-ends$/.test(error.message), "the wait rejects naming the command");
  assert.ok(Date.now() - started < 2000 + TASKKILL_MS + 5000, "killed within its bound");
  assert.ok(await gone(pid), "the child is gone: pid " + pid);
});

test("MR-477 (3) cli bounded-child: a grandchild that left the group and holds the pipe open cannot hold the wait: about 5 s after the kill it settles, named: termination was requested, its end not confirmed (MR-479 wording)", async (t) => {
  // Red at fc9d587a: after the kill the wait only awaited 'close', which a process holding the pipe keeps from coming.
  const { spawnBounded, CLOSE_AFTER_KILL_MS } = await import("./support/bounded-child.mjs");
  // The child starts a grandchild OUTSIDE its process group (detached) that inherits its stdout and lives 60 s, prints the
  // grandchild's id, and exits: neither the group kill (POSIX) nor the tree kill of the exited child (Windows) reaches it.
  const holder = "setTimeout(() => {}, 60000)";
  const parent = `const { spawn } = require("node:child_process"); const c = spawn(process.execPath, ["-e", ${JSON.stringify(holder)}], { stdio: ["ignore", "inherit", "ignore"], detached: true, windowsHide: true }); c.unref(); process.stdout.write(c.pid + "\\n");`;
  const started = Date.now();
  const child = spawnBounded(process.execPath, ["-e", parent, "mr477-pipe-held"], { stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 1000 });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (s) => { out += s; });
  const pids = [child.pid];
  t.after(async () => { for (const pid of pids) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } } for (const pid of pids) assert.ok(await gone(pid), "cleanup: pid " + pid + " is gone"); });
  const GUARD_MS = 20_000;
  const settled = await Promise.race([child.ended.then(() => ({ resolved: true }), (error) => ({ error })), new Promise((resolve) => setTimeout(() => resolve({ guard: true }), GUARD_MS))]);
  const grandchild = Number(out.trim().split("\n")[0]);
  if (Number.isSafeInteger(grandchild) && grandchild > 0) pids.push(grandchild);
  assert.ok(Number.isSafeInteger(grandchild) && grandchild > 0, "premise: the child started the grandchild: " + JSON.stringify(out));
  assert.notEqual(settled.guard, true, "the wait settled within " + GUARD_MS + " ms (it awaited 'close', which the held pipe never gives)");
  assert.ok(alive(grandchild), "premise: the grandchild still held the pipe when the wait settled");
  assert.equal(CLOSE_AFTER_KILL_MS, 5000);
  assert.match(settled.error?.message ?? "(resolved)", /^the child process ran past its bound of 1000 ms; its termination was requested \(with its process group, or its tree on Windows\), but its end was not confirmed within 5 s \(a process it started may still hold its output open\): node(?:\.exe)? -e .* mr477-pipe-held$/);
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 1000 + 5000 - 250 && elapsed < 1000 + TASKKILL_MS + 5000 + 4000, "settled about 5 s after the kill: " + elapsed + " ms");
});
