// Read-only views of the test harness's process records. Never change the records used for settlement.
import assert from "node:assert/strict";

function identity(row) {
  assert.ok(Number.isSafeInteger(row.pid) && row.pid > 0 && Number.isFinite(row.timeOrigin) && Number.isFinite(row.startedAt), "process identity requires valid times and pid");
  return JSON.stringify([row.pid, row.ppid, row.timeOrigin, row.startedAt, row.argv]);
}

// Capture *completed* work only. A live predecessor must still be visible. Neither a reused pid
// nor a wall-clock adjustment should make a later worker disappear from the observations.
export function completedBoundary(rows) {
  const ended = new Set(rows.filter((r) => Number.isFinite(r.ended?.at)).map(identity));
  return (records) => records.filter((r) => !ended.has(identity(r)));
}

// A measured call can overlap older calls. Identify its pair by the launcher's actual child id
// and the worker's recorded parent, never by the order in which files appeared.
export function pairFor(rows, pid) {
  assert.ok(Number.isSafeInteger(pid) && pid > 0, "the measured front has an id");
  const front = rows.filter((r) => r.front && r.pid === pid);
  assert.equal(front.length, 1, "exactly one front for the measured call");
  const workers = rows.filter((r) => r.worker && r.ppid === pid);
  assert.equal(workers.length, 1, "exactly one worker for the measured front");
  const [f] = front, [w] = workers;
  assert.ok(w.pid !== f.pid && w.argv.length >= 2 && f.argv.length >= 2, "distinct processes with recorded host and event");
  assert.deepEqual(w.argv.slice(0, 2), f.argv.slice(0, 2), "the worker belongs to the same host and event");
  return { front: f, worker: w };
}
