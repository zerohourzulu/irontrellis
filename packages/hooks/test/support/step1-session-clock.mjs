// Read only completed process notes and timing files. No clock sampling or test hooks here.
import assert from "node:assert/strict";
import { pairFor } from "./step1-observations.mjs";

function one(rows, what) {
  assert.equal(rows.length, 1, "expected one " + what);
  return rows[0];
}

// The caller supplies the expected launcher route. A missing worker must never select the direct case.
export function sessionCall(rows, pid, host, event, split) {
  const front = one(rows.filter((r) => r.front && r.pid === pid), "session launcher");
  assert.deepEqual(front.argv, [host, event], "the recorded launch is the measured event");
  if (!split) assert.equal(rows.filter((r) => r.worker && r.ppid === pid).length, 0, "unexpected worker on direct route");
  const actor = split ? pairFor(rows, pid).worker : front;
  for (const row of [front, actor]) {
    assert.ok(Number.isFinite(row.timeOrigin) && Number.isFinite(row.ended?.at), "completed session observation");
  }
  return { front, actor, split };
}

export function firstOpen({ front, actor }, spawnWall) {
  const at = actor.ended?.seen?.firstHistoryOpen?.wall;
  assert.ok(Number.isFinite(at), "the end process reached its first history open");
  assert.ok(at >= actor.startedAt && at <= actor.ended.at && at >= spawnWall, "open during the measured call");
  // Only the launcher's origin and the parent's pre-spawn reading start clocks.
  return { inProcess: at - front.timeOrigin, parent: at - spawnWall };
}

function fromProcess(row, read) {
  const d = read(row.pid);
  assert.equal(d.pid, row.pid, "timing trace pid");
  assert.equal(d.timeOrigin, row.timeOrigin, "trace and process have the same origin");
  assert.deepEqual(d.argv.slice(1), row.argv);
  assert.equal(d.dropped, 0, "complete trace");
  return d;
}

export function sessionTrace({ front, actor, split }, read, plan) {
  const launch = fromProcess(front, read);
  const d = split ? fromProcess(actor, read) : launch;
  const kind = (trace, name) => one(trace.records.filter((r) => r.kind === name), name);
  const origin = one(launch.records.filter((r) => r.kind === "origin" && r.stage === (split ? "front" : "session-wait")), "session clock origin");
  const start = kind(d, "session-wait-start"), end = kind(d, "session-wait-end");
  const { deadlineMs, reserveMs, ceilingMs } = plan;
  assert.deepEqual([start.event, start.deadlineMs, start.reserveMs, start.ceilingMs, start.endMs],
    [front.argv[1], deadlineMs, reserveMs, ceilingMs, Math.min(ceilingMs, deadlineMs - reserveMs)], "session budget fields");
  assert.ok(start.at <= end.at && Number.isFinite(start.elapsedMs) && Number.isFinite(end.elapsedMs));
  if (split) {
    const entry = kind(launch, "front-entry"), delivery = kind(launch, "front-delivery");
    assert.deepEqual([entry.agent, entry.event, entry.limitMs, entry.spentAtEntry], [...front.argv, deadlineMs, false]);
    assert.ok(origin.at <= entry.at && entry.at <= delivery.at && delivery.ok && delivery.limitMs === deadlineMs &&
      delivery.readingAtMs < deadlineMs && !delivery.spent, "delivery within the original deadline");
    assert.equal(launch.records.some((r) => r.kind.startsWith("session-wait-")), false, "only the worker waits");
    assert.equal(d.records.some((r) => r.kind === "origin"), false, "no new wait or admission origin");
    assert.equal(origin.wallStart, front.timeOrigin - origin.leadMs);
    assert.ok(start.elapsedMs >= actor.startedAt - origin.wallStart, "the wait includes time before worker startup");
  }
  return { d, origin, start, end };
}
