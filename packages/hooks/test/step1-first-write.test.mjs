// S29: deterministic in-memory checks. No host, clock change, processes or worker.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { deliverReply, firstWriteGate } from "../dist/front.js";

const b = text => Buffer.from(text);
const early = { at: 1999, age: 10 };
const expired = { at: 2000, age: 11 };

function delivery(stdout, stderr, times, counts = []) {
  const events = [];
  const steps = times.slice(), sizes = counts.slice();
  const mayBegin = firstWriteGate(2000, () => {
    assert.ok(steps.length, "unexpected clock read");
    return steps.shift();
  }, () => events.push("begin"), () => events.push("timeout"));
  deliverReply({ stdout: b(stdout), stderr: b(stderr) }, fd => {
    events.push("setup " + fd);
    return { stream: null, write(_bytes, offset, length, cb) {
      events.push("write " + fd + " at " + offset);
      const size = sizes.shift() ?? length;
      cb(size === -1 ? new Error("write error") : null, size);
    } };
  }, mayBegin, ok => events.push(ok ? "complete" : "incomplete"));
  assert.deepEqual(steps, []);
  assert.deepEqual(sizes, []);
  return events;
}

test("S29: the deadline reached in setup precedes the first nonempty output on either stream", () => {
  assert.deepEqual(delivery("out", "", [expired]), ["setup 1", "timeout", "incomplete"]);
  assert.deepEqual(delivery("", "err", [{ at: 2001, age: 12 }]), ["setup 2", "timeout", "incomplete"]);
  assert.deepEqual(delivery("out", "err", [expired]), ["setup 1", "timeout", "incomplete"]);
});

test("S29: the second stream or a continuation cannot substitute another answer", () => {
  assert.deepEqual(delivery("out", "err", [early, expired]),
    ["setup 1", "begin", "write 1 at 0", "setup 2", "incomplete"]);
  assert.deepEqual(delivery("", "err", [early, expired], [1]),
    ["setup 2", "begin", "write 2 at 0", "incomplete"]);
  for (const n of [0, -1]) assert.deepEqual(delivery("out", "", [early], [n]),
    ["setup 1", "begin", "write 1 at 0", "incomplete"]);
});

test("S29: no new answer on a settled delivery or the one-second cap, including a simultaneous cutoff", () => {
  for (const r of [undefined, { at: 1999, age: 1000 }, { at: 2000, age: 1000 }])
    assert.deepEqual(delivery("out", "", [r]), ["setup 1", "incomplete"]);
});

test("S29: successful delivery begins once, with no setup for empty output", () => {
  assert.deepEqual(delivery("", "", []), ["complete"]);
  assert.deepEqual(delivery("ok", "err", [early, early, early], [1, 1, 3]),
    ["setup 1", "begin", "write 1 at 0", "write 1 at 1", "setup 2", "write 2 at 0", "complete"]);
});

test("S29: a cutoff latches before reporting; a stream can neither reopen nor report twice", () => {
  const seen = [];
  const allowed = firstWriteGate(2000, () => {
    seen.push("read");
    return expired;
  }, () => seen.push("begin"), () => {
    seen.push("timeout");
    assert.equal(allowed(), false);
  });
  assert.equal(allowed(), false);
  assert.equal(allowed(), false);
  assert.deepEqual(seen, ["read", "timeout"]);
});

test("S29: once the stream accepts a write, a delayed callback cannot turn it into a first timeout", () => {
  let finish;
  const events = [], readings = [early, expired];
  const gate = firstWriteGate(2000, () => readings.shift(), () => events.push("begin"), () => events.push("timeout"));
  deliverReply({ stdout: b("out"), stderr: b("err") }, fd => ({
    stream: { write(_bytes, cb) { events.push("pending " + fd); finish = cb; } },
    write() { assert.fail("unexpected file operation"); }
  }), gate, ok => events.push(ok ? "complete" : "incomplete"));
  assert.deepEqual(events, ["begin", "pending 1"]);
  finish();
  assert.deepEqual(events, ["begin", "pending 1", "incomplete"]);
  assert.deepEqual(readings, []);
});
