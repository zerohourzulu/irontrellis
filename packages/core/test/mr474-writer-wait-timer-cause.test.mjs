// MR-474 (2): waitForWriterTurn's answer comes from which side ended its pause, never from a later clock read. A pause that runs
// to the budget's end and is ended by its timer is the budget spent (false), whatever performance.now() reads just after: a timer
// and performance.now() are separate clocks (pre97: the same trap named the wrong cause in coordinators.ts's QUERY path).
// The red-first technique ("clock lag"): from the moment the deciding timer is set, performance.now() reads 20 ms behind, so the
// timer ends the pause while a re-derived clock check still says the deadline has not passed.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { waitForWriterTurn, registerWriterLockPath, enterWriterTenure } from "../src/writer-wait.ts";

/** From the next setTimeout of at least minMs (the deciding timer), performance.now() reads lagMs behind; restored in t.after. */
function lagFromTheDecidingTimer(t, minMs, lagMs = 20) {
  const realNow = performance.now, realSetTimeout = globalThis.setTimeout;
  const state = { on: false, ms: undefined };
  const restore = () => { performance.now = realNow; globalThis.setTimeout = realSetTimeout; };
  t.after(restore);
  globalThis.setTimeout = (fn, ms, ...rest) => {
    const timer = realSetTimeout(fn, ms, ...rest);
    if (typeof ms === "number" && ms >= minMs) { globalThis.setTimeout = realSetTimeout; state.on = true; state.ms = ms; const now = realNow.bind(performance); performance.now = () => now() - lagMs; }
    return timer;
  };
  return { state, restore };
}
const budgetOf = (ms) => ({ deadline: performance.now() + ms, contended: false });

test("MR-474 (2) writer wait, no holder: a backoff that runs to the budget's end and is ended by its timer is the budget spent, whatever the clock reads then", async (t) => {
  const key = {}, budget = budgetOf(40);
  const lag = lagFromTheDecidingTimer(t, 20);
  const again = await waitForWriterTurn(budget, key, "mr474-probe-lock-wait", 5); // backoff 64 ms > 40 ms left: the pause is to the deadline
  lag.restore();
  assert.ok(lag.state.on, "the premise: the deciding timer was set (" + lag.state.ms + " ms) and the clock lagged from then");
  assert.equal(again, false, "the timer ended a pause to the budget's end: the budget is spent, not try again");
});

test("MR-474 (2) writer wait, a holder that does not release: the pause to the budget's end ended by its timer is the budget spent", async (t) => {
  const key = {}, lockPath = "/nonexistent/mr474-probe-history.jsonl.writer-lock";
  registerWriterLockPath(key, lockPath);
  const leave = enterWriterTenure(lockPath);
  t.after(leave);
  const budget = budgetOf(40);
  const lag = lagFromTheDecidingTimer(t, 20);
  const again = await waitForWriterTurn(budget, key, "mr474-probe-lock-wait", 0);
  lag.restore();
  assert.ok(lag.state.on, "the premise: the deciding timer was set (" + lag.state.ms + " ms) and the clock lagged from then");
  assert.equal(again, false, "the holder kept the lock to the budget's end: the budget is spent, not try again");
});

test("MR-474 (2) CONTRAST: a short backoff inside the budget, and a holder that releases early, are each 'try again'", async (t) => {
  assert.equal(await waitForWriterTurn(budgetOf(500), {}, "mr474-probe-lock-wait", 0), true, "a 2 ms backoff with 500 ms left: try again");
  const key = {}, lockPath = "/nonexistent/mr474-probe-history-2.jsonl.writer-lock";
  registerWriterLockPath(key, lockPath);
  const leave = enterWriterTenure(lockPath);
  t.after(leave);
  const releaser = setTimeout(leave, 20);
  t.after(() => clearTimeout(releaser));
  assert.equal(await waitForWriterTurn(budgetOf(500), key, "mr474-probe-lock-wait", 0), true, "the holder released after 20 ms of 500: try again");
});
