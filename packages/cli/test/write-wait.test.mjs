// How long a write command waits for other writers of the history (history.ts withRetry): 15 seconds from its first refusal, then it
// says that it gave up, and a command that stops something says first that it did not. Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome();

const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis.mjs");
const { withRetry } = await import("../dist/history.js");
const core = await import("@ramex-labs/irontrellis");

const started = async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-wait-"))), history = join(dir, "h.jsonl"), lock = history + ".writer-lock";
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const cli = async (...args) => {
    const from = performance.now(), r = await runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: history } });
    return { ...r, ms: performance.now() - from };
  };
  const ok = async (...args) => { const r = await cli(...args); assert.equal(r.code, 0, r.stdout + r.stderr); };
  await ok("init"); await ok("agent", "create", "bea"); await ok("agent", "create", "alex"); await ok("role", "create", "reviewer");
  await ok("succession", "declare", "s1", "--from", "bea", "--to", "alex", "--role", "reviewer");
  await ok("appoint", "bea", "--role", "reviewer", "--tenure", "shift:1", "--number", "1", "--succession", "s1");
  await ok("grant", "g1", "--to", "bea", "--actions", "read", "--resources", "r:1", "--expires", "+1h");
  // A lock of a writer that lives (this test).
  return { history, lock, cli, hold: () => writeFileSync(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() })) };
};

test("a stop waits for a writer that holds the lock for four seconds, and is then recorded", async (t) => {
  const { lock, cli, hold } = await started(t);
  hold();
  const pending = cli("revoke", "g1");
  await new Promise((done) => setTimeout(done, 4000));
  unlinkSync(lock);
  const r = await pending;
  assert.equal(r.code, 0, r.stdout + r.stderr);
});

test("a lock that is never released: refused after 15 seconds, nothing written; a stop says that it is not done yet", async (t) => {
  const { history, lock, cli, hold } = await started(t);
  hold();
  const before = readFileSync(history);
  const [revoke, end, other] = await Promise.all([cli("revoke", "g1"), cli("agent", "terminate", "bea", "--succession", "s1", "--role", "reviewer", "--tenure", "shift:1"), cli("agent", "create", "eve")]);
  unlinkSync(lock);
  assert.ok(readFileSync(history).equals(before), "nothing was written");
  const next = "Run the command again: another writer changed the history, or held its writer lock, while it ran.";
  for (const [r, first] of [[revoke, "The revocation is NOT recorded yet. "], [end, "The agent is NOT stopped yet. "], [other, ""]]) {
    assert.equal(r.code, 1);
    assert.ok(r.ms >= 15_000 && r.ms < 40_000, "gave up after " + Math.round(r.ms) + " ms");
    assert.match(r.stderr, /^error: HISTORY_CONFLICT — Another process holds the history's writer lock .*; the command gave up after 15 seconds, and nothing was written\./);
    assert.ok(r.stderr.includes("  Next: " + first + next), r.stderr);
  }
});

test("only a busy lock or a moved history is tried again: any other refusal comes at once", async () => {
  let calls = 0;
  await assert.rejects(withRetry(async () => { calls += 1; throw new core.EngineError("TRANSITION_REJECTED", "no"); }), (error) => error.code === "TRANSITION_REJECTED");
  assert.equal(calls, 1);
  assert.equal(await withRetry(async () => { calls += 1; if (calls < 9) throw new core.EngineError("STORE_BUSY", "busy"); return "written"; }), "written", "more than five refusals are no reason to give up");
});
