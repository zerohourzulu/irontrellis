// rc.4. Ordinary, isolated tests. No hook invocation, real route, slot, competing process or waiting.
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { HOOK_TIMING, SEAMS_LIVE, setHookTimingForTests } from "#test-seams";
import * as front from "../src/front.ts";

function observe(t, collect) {
  assert.equal(SEAMS_LIVE, true);
  const saved = HOOK_TIMING.record;
  t.after(() => setHookTimingForTests(saved));
  setHookTimingForTests(collect);
}

function check(record, outcome) {
  assert.deepEqual(Object.keys(record).sort(), ["at", "elapsedMs", "kind", "outcome", "wall"]);
  assert.equal(record.kind, "recording-mark");
  assert.equal(record.outcome, outcome);
  for (const n of [record.at, record.elapsedMs, record.wall]) assert.ok(Number.isFinite(n) && n >= 0);
  assert.ok(record.elapsedMs <= record.at);
}

test("mark refusal before any route access reports its exact branch and duration only", (t) => {
  const records = [];
  observe(t, (r) => records.push(r));
  for (const [session, route] of [[undefined, "private-route"], ["invalid", "private-route"], ["0123456789abcdef", undefined]]) {
    assert.equal(front.markRecording("", "", "private-generation", session, undefined, route), undefined);
  }
  assert.equal(records.length, 3);
  ["no-session", "invalid-session", "no-route"].forEach((why, i) => check(records[i], why));
  assert.equal(front.MARK_WITHIN_MS, 100);
});

test("an exhausted caller budget is reported on the first check without waiting or retrying", (t) => {
  const records = [];
  observe(t, (r) => records.push(r));
  const parent = mkdtempSync(join(tmpdir(), "hook-budget-unit-"));
  t.after(() => rmSync(parent, { recursive: true, force: true }));
  // The caller has no time left. This check precedes all route access, even the first attempt.
  const unused = join(parent, "unused");
  let checks = 0;
  const left = () => { checks += 1; return 0; };
  const result = front.markRecording(unused, join(unused, "slot"), "gen", "0123456789abcdef", left, "route");
  assert.equal(result, undefined);
  assert.equal(checks, 1);
  assert.deepEqual(readdirSync(parent), []);
  assert.equal(records.length, 1);
  // If the OS descheduled this process, the marking allowance can also have elapsed.
  const { outcome, elapsedMs } = records[0];
  assert.ok(outcome === "lock-expired-caller" || outcome === "lock-expired-both", outcome);
  if (outcome === "lock-expired-both") assert.ok(elapsedMs >= front.MARK_WITHIN_MS - 1);
  check(records[0], outcome);
});

test("publication and later clearance are separate observations, even for a short interval", (t) => {
  const records = [];
  observe(t, (r) => records.push(r));
  for (const outcome of ["published", "cleared", "clear-unconfirmed"]) {
    const started = performance.now();
    front.recordingMarkTiming(started, outcome);
    const event = records.at(-1);
    check(event, outcome);
    assert.ok(event.elapsedMs <= event.at - started);
  }
  assert.equal(records.length, 3);
  assert.ok(records[1].at >= records[0].at);
});

test("a diagnostic failure never escapes into the answer", (t) => {
  let calls = 0;
  observe(t, () => { calls += 1; throw new Error("sink unavailable"); });
  assert.equal(front.markRecording("", "", "", undefined), undefined);
  assert.equal(calls, 1);
  assert.doesNotThrow(() => front.recordingMarkTiming(performance.now(), "cleared"));
  assert.equal(calls, 2);
});

test("timing off is inert and cannot replay a previous observation", (t) => {
  observe(t, undefined);
  assert.equal(front.markRecording("", "", "", undefined), undefined);
  const records = [];
  setHookTimingForTests((r) => records.push(r));
  assert.equal(front.markRecording("", "", "", "invalid"), undefined);
  assert.equal(records.length, 1);
  check(records[0], "invalid-session");
});

test("opt-in mark-only receipt excludes unrelated timing and process arguments", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "hook-mark-unit-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  // This process imports only the source module. It runs no CLI or worker.
  const script = [
    'import * as front from "./src/front.ts";',
    'front.hookTiming("origin", { extra: "private-field" });',
    'front.markRecording("", "", "private-generation", undefined);',
  ].join("\n");
  const env = { ...process.env, IRONTRELLIS_TEST_MARK_TIMING: folder };
  delete env.IRONTRELLIS_TEST_HOOK_TIMING;
  delete env.NODE_OPTIONS;
  const child = spawnSync(process.execPath, ["--conditions=irontrellis-test", "--experimental-strip-types", "--input-type=module", "-e", script, "private-argument"], {
    cwd: new URL("../", import.meta.url), env, encoding: "utf8", timeout: 15_000,
  });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stdout, "");
  const name = "mark-" + child.pid + ".json";
  assert.deepEqual(readdirSync(folder), [name]);
  const report = JSON.parse(readFileSync(join(folder, name), "utf8"));
  assert.deepEqual(Object.keys(report).sort(), ["dropped", "pid", "ppid", "records", "timeOrigin"]);
  assert.equal(report.pid, child.pid);
  assert.equal(report.ppid, process.pid);
  assert.ok(Number.isFinite(report.timeOrigin));
  assert.equal(report.dropped, 0);
  assert.equal(report.records.length, 1);
  check(report.records[0], "no-session");
});

test("ordinary hook timing takes precedence over the separate mark receipt", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "hook-timing-unit-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const script = [
    'import * as front from "./src/front.ts";',
    'front.hookTiming("origin");',
    'front.markRecording("", "", "", undefined);',
  ].join("\n");
  const env = { ...process.env, IRONTRELLIS_TEST_MARK_TIMING: folder, IRONTRELLIS_TEST_HOOK_TIMING: folder };
  delete env.NODE_OPTIONS;
  const child = spawnSync(process.execPath, ["--conditions=irontrellis-test", "--experimental-strip-types", "--input-type=module", "-e", script], {
    cwd: new URL("../", import.meta.url), env, encoding: "utf8", timeout: 15_000,
  });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stdout, "");
  const name = "hook-" + child.pid + ".json";
  assert.deepEqual(readdirSync(folder), [name]);
  const report = JSON.parse(readFileSync(join(folder, name), "utf8"));
  assert.equal(report.dropped, 0);
  assert.deepEqual(report.records.map((r) => r.kind), ["origin", "recording-mark"]);
  check(report.records[1], "no-session");
});

test("only opt-in deny summaries carry the front identity, never the full handle", async () => {
  const { withMarkSource } = await import("./support/step1-mark-source.mjs");
  const answer = { role: "deny", kind: "busy" };
  const other = { role: "session" };
  const h = { pid: 19, t0: 10.25, private: "omit" };
  assert.equal(withMarkSource(answer, h, 20, 1000, false), answer);
  assert.equal(withMarkSource(other, h, 20, 1000, true), other);
  assert.equal(withMarkSource(answer, {}, 20, 1000, true), answer);
  assert.equal(withMarkSource(answer, h, NaN, 1000, true), answer);
  const tagged = withMarkSource(answer, h, 20, 1000, true);
  assert.deepEqual(tagged, { ...answer, markSource: { frontPid: 19, start: 1010.25, end: 1030.25 } });
  assert.equal(Object.hasOwn(answer, "markSource"), false);
});

test("worker receipt match needs one parent and startup interval, independent of when it clears", async () => {
  const { matchMarkReceipts } = await import("./support/step1-mark-source.mjs");
  const matchMarkReceipt = (a, rows) => matchMarkReceipts([a], rows)[0];
  const answer = { role: "deny", markSource: { frontPid: 19, start: 1000, end: 1030 } };
  const record = { pid: 31, ppid: 19, timeOrigin: 1001, dropped: 0, records: [
    { kind: "recording-mark", outcome: "published", at: 7, wall: 1008, elapsedMs: 1 },
    { kind: "recording-mark", outcome: "cleared", at: 70, wall: 1071, elapsedMs: 2 },
  ] };
  const unrelated = [{ ...record, pid: 32, ppid: 20 }, { ...record, pid: 33, timeOrigin: 999 }, { ...record, pid: 34, timeOrigin: 1031 }];
  assert.equal(matchMarkReceipt(answer, [record, ...unrelated]), record);
  assert.equal(matchMarkReceipt(answer, unrelated), undefined);
  assert.equal(matchMarkReceipt({}, [record]), undefined);
  assert.equal(matchMarkReceipt(answer, [record, { ...record, pid: 32 }]), undefined);
  assert.equal(matchMarkReceipt(answer, [{ ...record, dropped: 1 }]), undefined);
  assert.equal(matchMarkReceipt(answer, [{ ...record, records: [] }]), undefined);
});

test("only one deny can own a receipt, including the shared endpoint of two windows", async () => {
  const { matchMarkReceipts } = await import("./support/step1-mark-source.mjs");
  const answer = (start, end) => ({ role: "deny", markSource: { frontPid: 19, start, end } });
  const receipt = (pid, timeOrigin) => ({ pid, ppid: 19, timeOrigin, dropped: 0, records: [
    { kind: "recording-mark", outcome: "scan-expired-allowance", at: 101, wall: timeOrigin + 101, elapsedMs: 100 },
  ] });
  const a = answer(1000, 1030), b = answer(1030, 1070), c = answer(2000, 2050);
  const shared = receipt(31, 1030), other = receipt(32, 2001);
  assert.deepEqual(matchMarkReceipts([a, b, c], [other, shared]), [undefined, undefined, other]);
  assert.deepEqual(matchMarkReceipts([a, a], [shared]), [undefined, undefined]);
  assert.deepEqual(matchMarkReceipts([a, c], [shared, { ...other, pid: shared.pid }]), [undefined, undefined]);
  assert.deepEqual(matchMarkReceipts([a, c], [other, shared]), [shared, other]);
  // Do not assign a shared receipt by elimination when one window has multiple candidates.
  assert.deepEqual(matchMarkReceipts([a, b], [shared, receipt(33, 1010)]), [undefined, undefined]);
});

test("clearance requires an earlier publication and unknown sequences are inconclusive", async () => {
  const { matchMarkReceipts } = await import("./support/step1-mark-source.mjs");
  const answer = { role: "deny", markSource: { frontPid: 19, start: 1000, end: 1030 } };
  const step = (outcome, at) => ({ kind: "recording-mark", outcome, at, wall: 1001 + at, elapsedMs: 1 });
  const mark = step("published", 10), clear = step("cleared", 20), fail = step("wrong-generation", 10);
  const joined = (records) => matchMarkReceipts([answer], [{ pid: 31, ppid: 19, timeOrigin: 1001, dropped: 0, records }])[0];
  for (const rows of [[mark], [fail], [mark, clear], [mark, step("clear-unconfirmed", 30)]]) {
    assert.equal(joined(rows)?.records, rows);
  }
  for (const rows of [[clear], [fail, clear], [mark, mark], [mark, step("cleared", 9)],
                      [step("unknown", 10)], [step("scan-expired-unknown", 10)], [null]]) {
    assert.equal(joined(rows), undefined);
  }
});
