import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { firstOpen, sessionCall, sessionTrace } from "./support/step1-session-clock.mjs";

const host = "claude-code", event = "SessionEnd", plan = { deadlineMs: 8000, reserveMs: 5000, ceilingMs: 3000 };
function fixture(split = true) {
  const row = (pid, ppid, worker, timeOrigin) => ({
    pid, ppid, worker, front: !worker, timeOrigin, startedAt: timeOrigin + 10,
    argv: [host, event], ended: { at: 4500, seen: {} },
  });
  const f = row(10, 1, false, 1000), w = row(11, 10, true, 1200);
  const actor = split ? w : f;
  actor.ended.seen.firstHistoryOpen = { wall: 4010 };
  const rows = split ? [w, f] : [f];
  const trace = (p, records) => ({ pid: p.pid, timeOrigin: p.timeOrigin, argv: ["hook", ...p.argv], dropped: 0, records });
  const origin = { kind: "origin", stage: split ? "front" : "session-wait", wallStart: 1000, leadMs: 0, at: 14 };
  const wait = [
    { kind: "session-wait-start", ...plan, endMs: 3000, event, elapsedMs: 250, at: 50 },
    { kind: "session-wait-end", outcome: "pending", elapsedMs: 3000, at: 2800 },
  ];
  const launch = trace(f, [origin, ...(split ? [
    { kind: "front-entry", agent: host, event, limitMs: 8000, spentAtEntry: false, at: 16 },
    { kind: "front-delivery", limitMs: 8000, ok: true, spent: false, readingAtMs: 3100, at: 3101 },
  ] : wait)]);
  const worker = trace(w, wait);
  const read = (pid) => pid === f.pid ? launch : worker;
  return { f, w, rows, launch, worker, read, call: sessionCall(rows, f.pid, host, event, split) };
}
test("the direct baseline and split launch measure the same parent and launcher intervals", () => {
  for (const split of [false, true]) {
    const { call, read } = fixture(split);
    assert.deepEqual(firstOpen(call, 960), { inProcess: 3010, parent: 3050 });
    assert.equal(sessionTrace(call, read, plan).end.outcome, "pending");
  }
});
test("the selected route cannot fall back to an unrelated or missing worker", () => {
  const { f, w, rows } = fixture();
  assert.throws(() => sessionCall([f], f.pid, host, event, true), /one worker/);
  assert.throws(() => sessionCall(rows, f.pid, host, event, false), /unexpected worker/);
  assert.throws(() => sessionCall(rows, f.pid, host, "SessionStart", true), /recorded launch/);
  assert.throws(() => sessionCall([f, { ...w, ended: undefined }], f.pid, host, event, true), /completed session observation/);
});
test("only the end worker's first open is evidence, including when another call opened sooner", () => {
  const { f, w, call } = fixture();
  f.ended.seen.firstHistoryOpen = { wall: 1500 };
  assert.equal(firstOpen(call, 960).parent, 3050);
  w.ended.seen = {};
  assert.throws(() => firstOpen(call, 960), /first history open/);
});
test("reject an incomplete, mismatched, restarted or late timing trace", () => {
  for (const [expected, change] of [
    [/complete trace/, (x) => { x.worker.dropped = 1; }],
    [/complete trace/, (x) => { x.launch.dropped = 1; }],
    [/same origin/, (x) => { x.worker.timeOrigin += 1; }],
    [/timing trace pid/, (x) => { x.worker.pid = 50; }],
    [/time before worker startup/, (x) => { x.worker.records[0].elapsedMs = 50; }],
    [/no new wait or admission origin/, (x) => { x.worker.records.push({ kind: "origin", stage: "admission" }); }],
    [/session budget fields/, (x) => { x.worker.records[0].endMs = 4000; }],
    [/within the original deadline/, (x) => { x.launch.records[2].readingAtMs = 8000; }],
  ]) {
    const x = fixture();
    change(x);
    assert.throws(() => sessionTrace(x.call, x.read, plan), expected);
  }
});
