// S43 and S14. Only byte streams and time readings. No transport, timers or persistent effects.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { deliveryVerdict } from "../dist/front.js";
import { GuardClient } from "../dist/guard-client.js";
import { GuardWait } from "../dist/guard-wait.js";
import { ClientReceipt, GuardReceipt } from "../dist/guard-receipt.js";
import { checkDenial } from "./support/step1b-outcomes.mjs";
import { verdictLine, verdictSha256 } from "./support/step1b-reply.mjs";

const id = "0123456789abcdef".repeat(2);
const reply = { stdout: "", stderr: "denied π\n", exitCode: 2 };
// MR-539 addendum 17: written carries the digest bound to the formatter. A complete denial is a tool decision (replyTool).
const sha = verdictSha256("replyTool", reply);
const shaPinned = "035e27819db7bc2f256f613b18fee7c65686c26fbb7c023cd8b5fa2451f055f6"; // computed outside this fixture
const line = msg => Buffer.from(JSON.stringify(msg) + "\n");
const written = line({ v: 2, kind: "written", id, sha256: sha });
const done = line({ v: 2, kind: "done", id });
const client = () => new ClientReceipt(id, sha, true, 24_000);
const guard = () => new GuardReceipt(id, sha, true);

test("S43: a complete denial binds written to the decoded reply, once, after host delivery", () => {
  assert.equal(sha, shaPinned);
  const w = new GuardWait(id);
  assert.equal(w.beginRequest(129), true);
  assert.equal(w.receive(verdictLine(id, "replyTool", reply, true), 155), "ready");
  const action = w.finishAction(156);
  assert.equal(action.kind, "check-verdict");
  const c = action.candidate;
  assert.equal(c.verdictKind, "replyTool", "the decoded denial names the tool formatter");
  assert.equal(c.sha256, shaPinned, "the decoded digest is the one bound to replyTool");
  const receipt = checkDenial({ v: 2, kind: "request", id },
    { v: 2, kind: "verdict", id: c.id, verdictKind: c.verdictKind, reply: c.reply, writes: c.unverifiedWrites, sha256: c.sha256 }, "decoded denial", "denied π\n");
  assert.deepEqual(line(receipt), written);
  const host = new ClientReceipt(id, receipt.sha256, true, 24_000);
  assert.equal(host.remainingMs(157), 0);
  const message = host.delivered("in-time", 161);
  assert.deepEqual(message, written);
  assert.equal(host.delivered("in-time", 162), undefined);
  const g = guard();
  assert.equal(g.recorded(), undefined);
  assert.equal(g.receive(message), "ready");
  assert.equal(g.recorded(), undefined);
  assert.equal(g.claim(), true);
  assert.equal(g.claim(), false);
  assert.equal(g.receive(written), "stop");
  assert.deepEqual(g.recorded(), done);
  assert.equal(g.recorded(), undefined);
  assert.equal(host.receive(done, 165), "done");
  assert.equal(host.remainingMs(166), 0);
  assert.equal(host.receive(done, 167), "stop");
});

test("S43: incomplete and late replies never reach delivery or give the guard a receipt", () => {
  const bytes = verdictLine(id, "replyTool", reply, true);
  // Control: these very bytes, whole and in time, are a valid tool denial. So each refusal below is caused by the
  // missing LF or by the late reading alone, never by an unusable line.
  const control = new GuardWait(id);
  assert.equal(control.beginRequest(2), true);
  assert.equal(control.receive(bytes, 500), "ready");
  assert.deepEqual(control.finishAction(501), { kind: "check-verdict",
    candidate: { id, verdictKind: "replyTool", reply, unverifiedWrites: true, sha256: shaPinned } });
  const noAnswer = { kind: "refuse", code: "HOOK_NO_ANSWER", cause: "guard", effect: "possible", reason: "NO_VALID_RESPONSE" };
  for (const [frame, at, state] of [[bytes.subarray(0, -1), 500, "more"], [bytes, 2_000, "stop"]]) {
    const w = new GuardWait(id);
    assert.equal(w.beginRequest(2), true);
    assert.equal(w.receive(frame, at), state);
    assert.deepEqual(w.abortAction(), { kind: "refuse" });
    assert.equal(w.finishAction(at), undefined);
    // The client's own refusal for the same frame and reading: its code, cause, effect and reason, with no receipt.
    for (const end of ["finish", "abort"]) {
      const c = new GuardClient(id, "claude-code", "PreToolUse");
      assert.equal(c.beginRequest(2), true);
      assert.equal(c.receive(frame, at), state);
      assert.deepEqual(end === "finish" ? c.finish(() => at + 1) : c.abort(), noAnswer, end);
      assert.equal(c.finish(() => at + 2), undefined);
    }
    const g = guard();
    g.close();
    assert.equal(g.receive(written), "stop");
    assert.equal(g.claim(), false);
    assert.equal(g.recorded(), undefined);
  }
});

test("S43: no retry of lost written and no extension of the 250 ms stay for partial done", () => {
  const host = client();
  assert.deepEqual(host.delivered("in-time", 200), written);
  const silent = guard();
  silent.close();
  assert.equal(silent.claim(), false);
  assert.equal(host.remainingMs(200), 250);
  assert.equal(host.receive(done.subarray(0, -1), 449), "more");
  assert.equal(host.remainingMs(300), 1);
  assert.equal(host.receive(done.subarray(-1), 450), "stop");
  assert.equal(host.receive(done, 301), "stop");
  assert.equal(host.delivered("in-time", 301), undefined);
  assert.equal(host.remainingMs(301), 0);
});

test("L4: the original host limit clips the stay, late denials send once and leave immediately", () => {
  const host = client();
  assert.deepEqual(host.delivered("in-time", 23_990.5), written);
  assert.equal(host.remainingMs(23_990.5), 9.5);
  assert.equal(host.remainingMs(24_000), 0);
  assert.equal(host.receive(done, 23_991), "stop");
  const late = client();
  assert.deepEqual(late.delivered("late-denial", 24_000), written);
  assert.equal(late.remainingMs(24_000), 0);
  assert.equal(late.delivered("late-denial", 24_001), undefined);
});

test("L4: both ends of the late-denial window agree with the front and never start a wait", () => {
  for (const limit of [4_000, 24_000]) {
    const edge = limit * 5 / 4 - 250;
    for (const at of [limit - 0.5, limit, edge - 0.5, edge, edge + 0.5, 1e12]) {
      const c = new ClientReceipt(id, sha, true, limit);
      const answer = deliveryVerdict({ at, age: 1, limit, denial: true });
      assert.deepEqual(c.delivered("late-denial", at), answer === "late-denial" ? written : undefined);
      assert.equal(c.remainingMs(at), 0);
      assert.equal(c.delivered("in-time", 1), undefined);
    }
  }
});

test("L4: an overflowing timeout cannot justify a late receipt", () => {
  const host = new ClientReceipt(id, sha, true, Number.MAX_VALUE);
  assert.equal(host.delivered("late-denial", Number.MAX_VALUE), undefined);
  assert.equal(host.delivered("in-time", 1), undefined);
});

test("L4: a failed, uncommitted or non-recording result sends nothing", () => {
  for (const [result, at] of [["blocking", 200], ["partial", 200], ["in-time", 24_000], ["late-denial", 200],
    ["in-time", NaN], ["in-time", -1], ["in-time", Infinity]]) {
    const host = client();
    assert.equal(host.delivered(result, at), undefined);
    assert.equal(host.delivered("in-time", 201), undefined);
    assert.equal(host.remainingMs(201), 0);
  }
  const host = new ClientReceipt(id, sha, false, 24_000);
  assert.equal(host.delivered("in-time", 201), undefined);
  assert.equal(host.remainingMs(202), 0);
  const g = new GuardReceipt(id, sha, false);
  assert.equal(g.receive(written), "stop");
  assert.equal(g.claim(), false);
});

test("S43: every split of written and done, without EOF, preserves one transition", () => {
  for (let i = 1; i < written.length; i++) {
    const g = guard();
    assert.equal(g.receive(written.subarray(0, i)), "more");
    assert.equal(g.receive(written.subarray(i)), "ready");
    assert.equal(g.claim(), true);
    g.close();
    assert.equal(g.claim(), false);
    assert.deepEqual(g.recorded(), done);
  }
  for (let i = 1; i < done.length; i++) {
    const h = client();
    assert.deepEqual(h.delivered("in-time", 100), written);
    assert.equal(h.receive(done.subarray(0, i), 101), "more");
    assert.equal(h.receive(done.subarray(i), 349), "done");
    assert.equal(h.remainingMs(349), 0);
  }
});

test("S14: only one intact written matches the guard's own ID and reply digest", () => {
  // MR-539 addendum 19 M7: a written word over the reply-only digest, or over the other kind's digest, records nothing.
  const replyOnly = "290ada604d7079deab431395cae76aef2c041dc34c60833cf621fbabf960bddf";
  for (const wrong of [done, line({ v: 2, kind: "written", id: "0".repeat(32), sha256: sha }),
    line({ v: 2, kind: "written", id, sha256: "f".repeat(64) }),
    line({ v: 2, kind: "written", id, sha256: replyOnly }),
    line({ v: 2, kind: "written", id, sha256: "a02d4ba9e6eefc5049f9a1f84c2e48231642767475d5c0e18ce359fcc4fbbeba" }), // bound to replyError
    Buffer.concat([written, written]), Buffer.concat([written, Buffer.of(0)])]) {
    const g = guard();
    assert.equal(g.receive(wrong), "stop");
    assert.equal(g.receive(written), "stop");
    assert.equal(g.claim(), false);
    assert.equal(g.recorded(), undefined);
  }
  const early = guard();
  assert.equal(early.receive(written.subarray(0, -1)), "more");
  assert.equal(early.claim(), false);
  assert.equal(early.receive(written.subarray(-1)), "stop");
  const extra = guard();
  assert.equal(extra.receive(written), "ready");
  assert.equal(extra.receive(Buffer.of(10)), "stop");
  assert.equal(extra.claim(), false);
});

test("S14: the recording is committed at claim, with exactly one complete receipt observed", () => {
  for (const extra of [written, Buffer.of(10)]) {
    const before = guard();
    assert.equal(before.receive(written), "ready");
    assert.equal(before.receive(extra), "stop");
    assert.equal(before.claim(), false);
    assert.equal(before.recorded(), undefined);
    const after = guard();
    assert.equal(after.receive(written), "ready");
    assert.equal(after.claim(), true);
    assert.equal(after.receive(extra), "stop");
    assert.equal(after.claim(), false);
    assert.deepEqual(after.recorded(), done);
    assert.equal(after.recorded(), undefined);
  }
});

test("S43: receipt chunks must be nonempty Buffers and fit the remaining bytes", () => {
  for (const bad of [Buffer.alloc(0), new Uint8Array(written), written.toString()]) {
    const g = guard();
    assert.equal(g.receive(bad), "stop");
    assert.equal(g.receive(written), "stop");
    assert.equal(g.claim(), false);
  }
  const h = client();
  assert.deepEqual(h.delivered("in-time", 100), written);
  assert.equal(h.receive(done.subarray(0, 1), 101), "more");
  assert.equal(h.receive(Buffer.concat([done.subarray(1), Buffer.of(0)]), 102), "stop");
  assert.equal(h.remainingMs(103), 0);
});

test("S43: early, unrelated or malformed done closes the wait without a second decision", () => {
  const early = client();
  assert.equal(early.receive(done, 100), "stop");
  assert.equal(early.delivered("in-time", 101), undefined);
  for (const wrong of [written, line({ v: 2, kind: "done", id: "0".repeat(32) }), Buffer.concat([done, done])]) {
    const h = client();
    assert.deepEqual(h.delivered("in-time", 100), written);
    assert.equal(h.receive(wrong, 101), "stop");
    assert.equal(h.receive(done, 102), "stop");
    assert.equal(h.remainingMs(103), 0);
    assert.equal(h.delivered("in-time", 104), undefined);
  }
});

test("S43: refuse invalid receipt bindings and close on an unusable clock reading", () => {
  for (const args of [[id.slice(1), sha, true], [id, sha.slice(1), true], [id, sha, 1],
    ...["A", "g"].flatMap(ch => [[ch + id.slice(1), sha, true], [id, ch + sha.slice(1), true]])]) {
    assert.throws(() => new GuardReceipt(...args), /receipt binding/);
    assert.throws(() => new ClientReceipt(...args, 24_000), /receipt binding/);
  }
  for (const limit of [0, -1, NaN, Infinity]) {
    assert.throws(() => new ClientReceipt(id, sha, true, limit), /host limit/);
  }
  for (const at of [NaN, -1, Infinity]) {
    const h = client();
    assert.deepEqual(h.delivered("in-time", 450), written);
    assert.equal(h.remainingMs(at), 0);
    assert.equal(h.receive(done, 451), "stop");
  }
});
