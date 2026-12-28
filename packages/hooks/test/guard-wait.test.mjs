// Offline H8 observations, measured from the same client origin. No timer or transport starts.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { GuardWait, GUARD_WAIT_MS } from "../dist/guard-wait.js";
import { declines } from "../dist/guard-handback-wire.js";
import { VERDICT_LINE_LIMIT } from "../dist/guard-verdict.js";
import { verdictLine, VERDICT_KINDS } from "./support/step1b-reply.mjs";

const id = "0123456789abcdef".repeat(2);
const answer = { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" };
const withdraw = { v: 2, kind: "withdraw", id, reason: "CHANGED_DURING_DECISION" };
const line = o => Buffer.from(JSON.stringify(o) + "\n");
const refusal = { kind: "refuse" };
const reply = { stdout: "", stderr: "one reply π\n", exitCode: 2 };
// MR-539 addendum 17. The wait decodes either formatter name and passes it on. It decides nothing about the kind.
// The digests bound to each kind for this reply, computed outside the fixture.
const bound = { replyTool: "c1822609741bd15dec9a56e0f1e0c057c4edfbc12a494a33abed29a1fc4f9f1a",
  replyError: "c1acc9e41d53af7a2afe7e92ecc84697650200fe4e69a15bee2bcd2c5e6df077" };
function pending() {
  const w = new GuardWait(id);
  assert.equal(w.beginRequest(121), true);
  return w;
}

test("H8: only one write attempt, starting at the client's origin and never extending the budget", () => {
  assert.equal(GUARD_WAIT_MS, 2000);
  assert.throws(() => new GuardWait("short"), /exchange id/);
  const w = new GuardWait(id);
  assert.equal(w.remainingMs(345), 1655);
  assert.equal(w.beginRequest(501), true);
  assert.equal(w.beginRequest(502), false);
  assert.equal(w.remainingMs(400), 1499);
  assert.equal(w.receive(Buffer.from("{"), 555), "more");
  assert.equal(w.remainingMs(555), 1445);
  assert.equal(w.receive(Buffer.from('"'), 1555), "more");
  assert.equal(w.receive(Buffer.from("v"), 2000), "stop");
  assert.deepEqual(w.finish(0), refusal);
  assert.equal(w.abort(), undefined);
  assert.equal(w.beginRequest(0), false);
});

test("H8: before the first possible send a failure stays local, after it there is no retry", () => {
  for (const elapsed of [2000, 2001, NaN, Infinity, -1]) {
    const w = new GuardWait(id);
    assert.equal(w.beginRequest(elapsed), false);
    assert.equal(w.beginRequest(0), false);
    assert.deepEqual(w.abort(), { kind: "unsent" });
    assert.equal(w.finish(1), undefined);
    assert.equal(w.beginRequest(1), false);
  }
  assert.deepEqual(new GuardWait(id).abort(), { kind: "unsent" });
  assert.deepEqual(pending().abort(), refusal);
  assert.deepEqual(pending().finish(123), refusal);
  const w = new GuardWait(id);
  assert.equal(w.receive(line(answer), 5), "stop");
  assert.deepEqual(w.finish(6), refusal);
});

test("H8: a complete hand-back needs exactly its own line and exchange, even across fragments", () => {
  for (const value of [answer, withdraw, ...["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY"]
    .map(reason => ({ ...answer, reason }))]) {
    const b = line(value);
    for (let cut = 0; cut < b.length; cut++) {
      const w = pending();
      assert.equal(w.receive(b.subarray(0, cut), 610), "more");
      assert.equal(w.receive(b.subarray(cut), 1510), "ready");
      assert.deepEqual(w.finish(1999.99), { kind: "hand-back", answer: value });
      assert.equal(w.receive(b, 1999.99), "stop");
      assert.equal(w.finish(1999.99), undefined);
    }
  }
});

test("H8: a whole line received before the deadline cannot outlive it through decoding", () => {
  for (const bytes of [line(answer), line(withdraw), ...VERDICT_KINDS.map(kind => verdictLine(id, kind, reply, true))]) {
    for (const elapsed of [2000, 2050, NaN, "100"]) {
      const w = pending();
      assert.equal(w.receive(bytes, 1999), "ready");
      assert.deepEqual(w.finish(elapsed), refusal);
      assert.equal(w.finish(1999), undefined);
      const late = pending();
      assert.equal(late.receive(bytes, elapsed), "stop");
      assert.deepEqual(late.finish(1999), refusal);
    }
    const lost = pending();
    assert.equal(lost.receive(bytes, 123), "ready");
    assert.deepEqual(lost.abort(), refusal);
  }
});

test("H8: incomplete, unbound, v1 and surplus responses cannot hand an event back", () => {
  const valid = line(answer);
  for (const chunks of [[valid.subarray(0, -1)], [line({ ...answer, id: "7".repeat(32) })],
    [line({ fallback: "CLIENT_VERSION" })], [line(reply)], [Buffer.concat([valid, line(withdraw)])],
    [valid, Buffer.from(" ")], ...VERDICT_KINDS.map(kind => [verdictLine(id, kind, reply, true), valid]),
    [Buffer.alloc(VERDICT_LINE_LIMIT, 65)], [Buffer.alloc(VERDICT_LINE_LIMIT + 1)],
    [valid.subarray(0, 1), Buffer.alloc(VERDICT_LINE_LIMIT, 32)]]) {
    const w = pending();
    for (const chunk of chunks) w.receive(chunk, 500);
    assert.deepEqual(w.finish(501), refusal);
    assert.equal(w.finish(502), undefined);
  }
});

test("H8: even a complete verdict passes only to validation, with recording intent unverified", () => {
  for (const kind of VERDICT_KINDS) for (const writes of [false, true]) {
    const bytes = verdictLine(id, kind, reply, writes);
    const w = pending();
    for (let i = 0; i < bytes.length; i++) {
      const b = Buffer.from([bytes[i]]);
      assert.equal(w.receive(b, 500), i === bytes.length - 1 ? "ready" : "more");
      b.fill(0); // The caller can reuse its input buffer.
    }
    const result = w.finish(501);
    assert.equal(result.kind, "check-verdict");
    assert.equal(result.candidate.verdictKind, kind, "the candidate names the formatter on the line");
    assert.equal(result.candidate.sha256, bound[kind], "the digest bound to " + kind);
    assert.deepEqual(result, { kind: "check-verdict", candidate: {
      id, verdictKind: kind, reply, sha256: bound[kind], unverifiedWrites: writes,
    } });
    assert.equal(w.abort(), undefined);
    // One defect each, on the same complete line: the name changed under its digest, or a digest of another binding.
    const text = bytes.toString();
    const otherKind = kind === "replyTool" ? "replyError" : "replyTool";
    for (const damaged of [text.replace('"verdictKind":"' + kind + '"', '"verdictKind":"' + otherKind + '"'),
      text.replace(bound[kind], bound[otherKind]), text.replace('"verdictKind":"' + kind + '",', "")]) {
      assert.notEqual(damaged, text);
      const refused = pending();
      assert.equal(refused.receive(Buffer.from(damaged), 500), "stop");
      assert.deepEqual(refused.finish(501), refusal);
    }
  }
});

test("H8: a full-size valid verdict fits through its LF and not a byte beyond", () => {
  const empty = { stdout: "", stderr: "", exitCode: 0 };
  const full = { ...empty, stderr: "A".repeat(65536 - Buffer.byteLength(JSON.stringify(empty))) };
  // The limit is the longest line, the longer formatter name with writes false. The other name is one byte shorter.
  assert.equal(VERDICT_LINE_LIMIT, 65728);
  const tool = verdictLine(id, "replyTool", full, false);
  assert.equal(tool.length, VERDICT_LINE_LIMIT - 1);
  const shorter = pending();
  assert.equal(shorter.receive(tool, 510), "ready");
  assert.equal(shorter.finish(511).candidate.verdictKind, "replyTool");
  const bytes = verdictLine(id, "replyError", full, false);
  assert.equal(bytes.length, VERDICT_LINE_LIMIT);
  const w = pending();
  assert.equal(w.receive(bytes.subarray(0, -1), 510), "more");
  assert.equal(w.receive(bytes.subarray(-1), 520), "ready");
  const result = w.finish(521);
  assert.equal(result.kind, "check-verdict");
  assert.equal(result.candidate.verdictKind, "replyError");
  assert.deepEqual(result.candidate.reply, full);
  const extra = pending();
  assert.equal(extra.receive(bytes, 510), "ready");
  assert.equal(extra.receive(Buffer.from("x"), 511), "stop");
  assert.deepEqual(extra.finish(512), refusal);
});

test("H8: stop immediately on an early LF or non-byte input and require the final elapsed reading", () => {
  const good = line(answer);
  for (const b of [Buffer.from("\n"), Buffer.concat([good.subarray(0, -1), Buffer.from("\r\n")]),
    Buffer.concat([good, Buffer.from("x")]), good.toString(), null]) {
    const w = pending();
    assert.equal(w.receive(b, 122), "stop");
    assert.deepEqual(w.finish(123), refusal);
  }
  const w = pending();
  assert.equal(w.receive(good, 122), "ready");
  assert.deepEqual(w.finish(), refusal);
  const expired = new GuardWait(id);
  assert.equal(expired.beginRequest(2000), false);
  assert.equal(expired.receive(good, 2000), "stop");
  assert.deepEqual(expired.finish(2001), refusal);
});

test("H8: a normal close after a completed hand-back cannot change the chosen action", () => {
  const w = pending();
  assert.equal(w.receive(line(answer), 201), "ready");
  assert.deepEqual(w.finish(202), { kind: "hand-back", answer });
  assert.equal(w.abort(), undefined);
  assert.equal(w.receive(Buffer.from("x"), 203), "stop");
  assert.equal(w.finish(204), undefined);
});

test("H8/H9: all declines and the withdrawal require exactly one full hook and expose no label to dispatch", () => {
  const ordinary = { kind: "run-full-hook" };
  for (const response of [...declines.map(reason => ({ ...answer, reason })), withdraw]) {
    const { reason } = response;
    const bytes = line(response);
    const w = pending();
    assert.equal(w.receive(bytes, 130), "ready");
    assert.equal(w.receive(Buffer.alloc(0), 130), "ready");
    assert.deepEqual(w.finishAction(131), ordinary, reason);
    assert.equal(w.abortAction(), undefined);
    assert.equal(w.finishAction(132), undefined);
    const expired = pending();
    assert.equal(expired.receive(bytes, 1999), "ready");
    assert.deepEqual(expired.finishAction(2000), refusal);
    const wrong = pending();
    assert.equal(wrong.receive(line({ ...response, id: "8".repeat(32) }), 130), "stop");
    assert.deepEqual(wrong.finishAction(131), refusal);
  }
  assert.deepEqual(new GuardWait(id).abortAction(), ordinary);
  assert.deepEqual(pending().abortAction(), refusal);
});
