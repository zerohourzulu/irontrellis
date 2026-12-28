// TWO-GATEWAYS-1: another program holds the history's writer lock for a moment (an owner command, a second gateway) while a
// call makes its first checks. The call waits, within the bound of the later steps, and then checks everything again.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { createGateway, GatewayError, WRITER_BUSY_WAIT_MS } from "../dist/gateway.js";
import { WRITER_LOCK_WAIT_MS } from "../../core/dist/writer-wait.js";
import { setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { tracked } from "./support/tmp.mjs";

const HOLDER = fileURLToPath(new URL("./support/hold-writer-lock.mjs", import.meta.url));
const TOOL = "create_incident_ticket", title = { title: "Synthetic" };
async function fixture(t, recordCalls = true) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-writer-busy-"))), f = await setup(join(root, "case"), recordCalls ? { mode: "per-call", recordCalls } : { mode: "per-call" }), gateways = [], holders = [];
  t.after(async () => { setH2AwaitHook(undefined); for (const h of holders) { h.child.kill(); await h.gone; } for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const calls = join(f.directory, "tickets.calls.jsonl");
  const events = () => { const store = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return store.state().events.length; } finally { store.close(); } };
  return {
    ...f, events,
    sent: () => (existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").length : 0),
    async open() { const g = await createGateway({ ...f.config, local: f.local }); gateways.push(g); return g; },
    /** Resolves once the other program has the lock; `gone` once it has let go and ended. */
    async hold(ms) {
      const child = spawn(process.execPath, [HOLDER, f.config.historyFile, String(ms)], { stdio: ["ignore", "pipe", "inherit"] });
      const h = { child, gone: new Promise((resolve) => child.on("close", resolve)) }; holders.push(h);
      await new Promise((resolve, reject) => { child.stdout.once("data", resolve); child.on("close", () => reject(new Error("the holder ended without the lock"))); });
      return h;
    },
  };
}
const timed = async (work) => { const start = performance.now(), answer = await work(); return { answer, ms: performance.now() - start }; };

test("the gateway's bound is Core's bound on a wait for the writer lock", () => assert.equal(WRITER_BUSY_WAIT_MS, WRITER_LOCK_WAIT_MS));

test("the lock is held for 300 ms: the call waits and is sent", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.hold(300);
  const { answer } = await timed(() => g.run(TOOL, title));
  assert.equal(answer.status, "FORWARDED", JSON.stringify(answer));
  assert.equal(answer.outcomeRecorded, true);
  assert.equal(f.sent(), 1);
});

test("the lock is held for longer than the bound: a refusal that names the cause, with nothing recorded or sent", async (t) => {
  const f = await fixture(t), g = await f.open(), before = f.events();
  const holder = await f.hold(WRITER_BUSY_WAIT_MS + 2500);
  const { answer, ms } = await timed(() => g.run(TOOL, title));
  assert.deepEqual(answer, { status: "REFUSED", reason: "GATEWAY_UNAVAILABLE", mayHaveCommitted: false, detail: "another program was writing to this gateway's history and did not finish within the time the gateway waits; make the call again", nextStep: "Make the call again.", outcome: "Nothing was dispatched." });
  assert.ok(ms >= WRITER_BUSY_WAIT_MS && ms < WRITER_BUSY_WAIT_MS + 2000, "waited " + ms + " ms");
  const text = JSON.stringify(answer);
  for (const hidden of [f.directory, "history.jsonl", "writer-lock", String(holder.child.pid), "pid"]) assert.ok(!text.includes(hidden), hidden + " in " + text);
  await holder.gone;
  assert.equal(f.sent(), 0); assert.equal(f.events(), before);
  assert.equal((await g.run(TOOL, title)).status, "FORWARDED", "the same call, made again");
});

test("the owner withdraws the grant during the wait: the call is denied, on the state read after the wait", async (t) => {
  const f = await fixture(t), g = await f.open();
  const holder = await f.hold(300);
  let waits = 0;
  setH2AwaitHook((name) => (name === "gateway/writer-busy-wait" && ++waits === 1 ? holder.gone.then(() => f.owner.revoke("write")) : undefined));
  const answer = await g.run(TOOL, title);
  assert.equal(waits >= 1, true, "the call waited: " + JSON.stringify(answer));
  assert.deepEqual([answer.status, answer.reason, answer.decision], ["DENIED", "CORE_POLICY", "DENY"], JSON.stringify(answer));
  assert.equal(f.sent(), 0);
});

test("the lock is taken after the first checks, before the call is admitted: the call waits and is sent", async (t) => {
  const f = await fixture(t), g = await f.open();
  let holder; setH2AwaitHook((name) => (name === "gateway/await-036" && holder === undefined ? f.hold(300).then((h) => { holder = h; }) : undefined));
  const answer = await g.run(TOOL, title);
  assert.ok(holder !== undefined);
  assert.equal(answer.status, "FORWARDED", JSON.stringify(answer));
  assert.equal(f.sent(), 1);
});

test("a grant withdrawn during that later wait: Core denies the call when it would admit it", async (t) => {
  const f = await fixture(t), g = await f.open();
  let holder, waits = 0;
  setH2AwaitHook((name) => {
    if (name === "gateway/await-036" && holder === undefined) return f.hold(300).then((h) => { holder = h; });
    if (name === "gateway/writer-busy-wait" && ++waits === 1) return holder.gone.then(() => f.owner.revoke("write"));
    return undefined;
  });
  const answer = await g.run(TOOL, title);
  assert.equal(waits >= 1, true, "the call waited: " + JSON.stringify(answer));
  assert.equal(answer.status, "DENIED", JSON.stringify(answer));
  assert.equal(f.sent(), 0);
});

test("the call is no longer wanted during the wait: the wait ends, with nothing sent", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.hold(3000);
  let wanted = true; setTimeout(() => { wanted = false; }, 300);
  const { answer, ms } = await timed(() => g.run(TOOL, title, { assertCurrent() { if (!wanted) throw new GatewayError("HOST_NOT_OWNED"); } }));
  assert.deepEqual([answer.status, answer.reason, answer.outcome], ["REFUSED", "HOST_NOT_OWNED", "Nothing was dispatched."], JSON.stringify(answer));
  assert.ok(ms >= 250 && ms < 2000, "waited " + ms + " ms");
  assert.equal(f.sent(), 0);
});

test("the gateway closes during the wait: the wait ends, with nothing sent", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.hold(3000);
  let closing; setTimeout(() => { closing = g.close(); }, 300);
  const { answer, ms } = await timed(() => g.run(TOOL, title));
  assert.deepEqual([answer.status, answer.reason, answer.outcome], ["REFUSED", "GATEWAY_UNAVAILABLE", "Nothing was dispatched."], JSON.stringify(answer));
  assert.ok(ms >= 250 && ms < 2000, "waited " + ms + " ms");
  assert.equal(f.sent(), 0);
  await closing;
});

test("only a busy lock is waited for: a withdrawn grant is denied at once", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.owner.revoke("write");
  let waits = 0; setH2AwaitHook((name) => { if (name === "gateway/writer-busy-wait") waits++; return undefined; });
  const answer = await g.run(TOOL, title);
  assert.equal(answer.status, "DENIED"); assert.equal(waits, 0);
});

test("a call that is not recorded, the lock taken while the upstream is checked: the second check waits and the call is sent", async (t) => {
  const f = await fixture(t, false), g = await f.open();
  let holder; setH2AwaitHook((name) => (name === "gateway/await-038" && holder === undefined ? f.hold(300).then((h) => { holder = h; }) : undefined));
  const answer = await g.run(TOOL, title);
  assert.ok(holder !== undefined);
  assert.equal(answer.status, "FORWARDED", JSON.stringify(answer));
  assert.equal(f.sent(), 1);
});

test("two waits in one call share the bound: held for 3 s at the first checks and again before the admission, the call is refused after about 5 s in all", async (t) => {
  const f = await fixture(t), g = await f.open(), before = f.events();
  await f.hold(3000);
  let second; setH2AwaitHook((name) => (name === "gateway/await-036" && second === undefined ? f.hold(WRITER_BUSY_WAIT_MS + 2500).then((h) => { second = h; }) : undefined));
  const { answer, ms } = await timed(() => g.run(TOOL, title));
  assert.ok(second !== undefined);
  assert.deepEqual([answer.status, answer.reason, answer.nextStep, answer.outcome], ["REFUSED", "GATEWAY_UNAVAILABLE", "Make the call again.", "Nothing was dispatched."], JSON.stringify(answer));
  assert.ok(ms >= WRITER_BUSY_WAIT_MS && ms < WRITER_BUSY_WAIT_MS + 1800, "the call took " + ms + " ms");
  await second.gone;
  assert.equal(f.sent(), 0); assert.equal(f.events(), before);
});
