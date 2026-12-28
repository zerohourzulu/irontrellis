import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { h2Await } from "../src/h2-trace.ts";
import { h2Trace, setH2AwaitHook } from "#test-seams";

test("named await starts work synchronously when the test hook is absent", async (t) => {
  t.after(() => setH2AwaitHook(undefined)); setH2AwaitHook(undefined); h2Trace.length = 0;
  let entered = false;
  const pending = h2Await("test-sync-start", () => { entered = true; return 42; });
  assert.equal(entered, true, "V1 work must not move behind an added pre-work yield");
  assert.deepEqual(h2Trace, [{ kind: "AWAIT", name: "test-sync-start" }]);
  assert.equal(await pending, 42);
});

test("named await injection finishes before awaited work begins", async (t) => {
  t.after(() => setH2AwaitHook(undefined)); let release;
  const gate = new Promise((resolve) => { release = resolve; }), order = [];
  setH2AwaitHook(async (name) => { order.push(name); await gate; order.push("injected"); });
  const pending = h2Await("test-injection", () => { order.push("work"); return Promise.resolve("result"); });
  assert.deepEqual(order, ["test-injection"]); release();
  assert.equal(await pending, "result"); assert.deepEqual(order, ["test-injection", "injected", "work"]);
});

test("named await preserves work rejection and never runs work after an injection failure", async (t) => {
  t.after(() => setH2AwaitHook(undefined)); setH2AwaitHook(undefined);
  const expected = new Error("work failure");
  await assert.rejects(h2Await("test-work-failure", () => { throw expected; }), (error) => error === expected);
  let entered = false;
  setH2AwaitHook(async () => { throw new Error("injection failed"); });
  await assert.rejects(h2Await("test-hook-failure", () => { entered = true; }), /injection failed/);
  assert.equal(entered, false);
});
