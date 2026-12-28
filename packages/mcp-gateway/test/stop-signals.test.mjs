// SIGHUP and SIGINT end the gateway as SIGTERM does: the call that is running gets its outcome, the lease is released, exit 0.
// They used to end the process at once, so the lease stayed: after a restart of the computer (SIGTERM with SIGHUP right after it)
// or a closed terminal the next start could be refused with HOST_ALREADY_OWNED. The program itself runs here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { LOCK_FILE } from "../dist/operations.js";
import { setup } from "./fixtures.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const OPTIONS = { timeout: 120_000, skip: process.platform === "win32" && "sends POSIX signals; Windows ends the process outright (docs/PLATFORMS.md section 4)" };
const until = async (what, done) => { for (let i = 0; i < 1_500; i++) { if (done()) return; await new Promise((r) => setTimeout(r, 20)); } assert.fail("not reached: " + what); };
const CLEAN = { code: 0, signal: null };

async function served(t, { delay } = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-gateway-signal-")))), f = await setup(join(root, "case"));
  f.owner.close();
  const control = join(f.directory, "tickets.control.json"), lock = join(f.config.storage, LOCK_FILE), running = [];
  t.after(() => { for (const p of running) { try { process.kill(-p.pid, "SIGKILL"); } catch { /* it has ended */ } } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  if (delay !== undefined) writeFileSync(control, JSON.stringify({ delay }));
  const start = async () => {
    // Its own process group, as a terminal gives it: `group` signals its servers too.
    const child = spawn(process.execPath, [CLI, "--config", f.configFile], { stdio: ["pipe", "pipe", "pipe"], detached: true, env: { ...process.env, ...homeEnv(root) } }), waiting = new Map();
    running.push(child);
    let text = "", stderr = "", id = 0;
    child.stderr.on("data", (c) => { stderr += c; }); child.stdin.on("error", () => {});
    child.stdout.on("data", (c) => { text += c; for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n")) { const m = JSON.parse(text.slice(0, i)); text = text.slice(i + 1); waiting.get(m.id)?.(m); } });
    const exited = new Promise((done) => child.on("exit", (code, signal) => done({ code, signal })));
    const ask = (method, params) => new Promise((done) => { waiting.set(++id, done); child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); });
    await Promise.race([ask("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "signals", version: "1" } }), exited.then((e) => assert.fail(JSON.stringify(e) + stderr))]);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    return { child, exited, stderr: () => stderr, send: (...signals) => { for (const s of signals) child.kill(s); }, group: (signal) => process.kill(-child.pid, signal),
      call: () => ask("tools/call", { name: "create_incident_ticket", arguments: { title: "Synthetic signal control" } }).then((m) => m.result.structuredContent) };
  };
  return { start, lock, control, tickets: () => readdirSync(f.directory).filter((n) => /^ticket-\d+\.json$/.test(n)).length, sent: () => existsSync(join(f.directory, "tickets.calls.jsonl")),
    results: () => { const s = openHistoryStore(f.local.historyFile, { inspect: true, witness: false }); try { return s.state().intentConsumptions.size; } finally { s.close(); } } };
}

// A computer that stops sends SIGTERM and SIGHUP; bash and the system each send SIGHUP when a terminal closes.
for (const signals of [["SIGTERM"], ["SIGHUP"], ["SIGINT"], ["SIGTERM", "SIGHUP"], ["SIGHUP", "SIGHUP"]]) test(`${signals.join(" and ")}: the gateway closes, releases its lease and ends with 0`, OPTIONS, async (t) => {
  const f = await served(t), g = await f.start();
  assert.equal((await g.call()).status, "RESPONSE_RETAINED");
  assert.equal(existsSync(f.lock), true, "guard: the lease is held");
  g.send(...signals);
  assert.deepEqual(await g.exited, CLEAN, g.stderr());
  assert.equal(existsSync(f.lock), false, "the lease is released");
});

for (const signal of ["SIGHUP", "SIGINT"]) test(`${signal} during a call: its result is recorded, and the next start does not send it again`, OPTIONS, async (t) => {
  const f = await served(t, { delay: 1_500 }), g = await f.start();
  void g.call();
  await until("the call was sent", f.sent);
  g.send(signal);
  assert.deepEqual(await g.exited, CLEAN, g.stderr());
  assert.deepEqual([f.tickets(), f.results(), existsSync(f.lock)], [1, 1, false]);
  rmSync(f.control);
  const next = await f.start(), again = await next.call();
  assert.equal(again.status, "RECONCILIATION_ONLY", JSON.stringify(again));
  assert.equal(f.tickets(), 1);
});

test("SIGINT to the whole group during a call, so its server ends too: the outcome stays unknown, and the next start does not send it again", OPTIONS, async (t) => {
  const f = await served(t, { delay: 1_500 }), g = await f.start();
  void g.call();
  await until("the call was sent", f.sent);
  g.group("SIGINT");
  assert.deepEqual(await g.exited, CLEAN, g.stderr());
  assert.equal(existsSync(f.lock), false);
  rmSync(f.control);
  const next = await f.start(), again = await next.call();
  assert.equal(again.status, "OUTCOME_UNKNOWN", JSON.stringify(again));
  assert.equal(f.tickets(), 1);
});

for (const [first, second] of [["SIGTERM", "SIGTERM"], ["SIGINT", "SIGINT"]]) test(`a second ${second} ends a close that hangs`, OPTIONS, async (t) => {
  const f = await served(t, { delay: 60_000 }), g = await f.start();
  void g.call();
  await until("the call was sent", f.sent);
  g.send(first);
  await new Promise((r) => setTimeout(r, 1_000));
  assert.deepEqual([g.child.exitCode, g.child.signalCode], [null, null], "guard: it is still closing");
  g.send(second);
  assert.deepEqual(await g.exited, { code: null, signal: second });
});
