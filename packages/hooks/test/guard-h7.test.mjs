// MR-539 addendum 03. A framed request through the real selector and client wait. No I/O.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { frontIsOn } from "../bin/guard-events.mjs";
import { ColdGuard, handBackLine } from "../dist/guard-handback.js";
import { GuardWait } from "../dist/guard-wait.js";
import { CLIENT_ENV, MAX_REQUEST_BYTES } from "../dist/guard-limits.js";
import { ordinaryHookRunsOnOriginalInput } from "./support/guard-ordinary-hook.mjs";

const version = "installed";
const id = "0123456789abcdef".repeat(2);
const other = "later";
const base = { v: 2, kind: "request", id, startedAt: 123, clientVersion: version,
  protocol: "claude-code", event: "PreToolUse", cwd: "/project", env: { HOME: "/home-fixture" },
  stdin: JSON.stringify({ session_id: "one", tool_name: "Read", tool_input: { file_path: "book" } }) };
const extra = Object.fromEntries([...CLIENT_ENV, "NEXT_BUILD_SETTING"].map(k => [k, "private-value"]));
const encode = o => Buffer.from(JSON.stringify(o) + "\n");
const versionAnswer = { v: 2, kind: "decline", id, reason: "CLIENT_VERSION" };

function fixture() {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return { visiblePolicy: () => false }; });
  const zero = guard.summary();
  function closed(frame, reason) {
    const w = new GuardWait(id);
    assert.equal(w.beginRequest(12), true);
    const before = guard.summary();
    assert.deepEqual(guard.selectFrame(frame), { close: reason });
    assert.equal(guard.summary(), before);
    assert.equal(calls, 0);
    // No bytes to give the client. A close after sending cannot launch the hook.
    assert.deepEqual(w.finish(50), { kind: "refuse" });
    assert.equal(w.abort(), undefined);
  }
  function handed(frame) {
    const w = new GuardWait(id);
    assert.equal(w.beginRequest(12), true);
    const result = guard.selectFrame(frame);
    assert.deepEqual(result, { answer: versionAnswer });
    const bytes = handBackLine(result.answer);
    assert.deepEqual(bytes, encode(versionAnswer));
    assert.equal(w.receive(bytes, 50), "ready");
    assert.deepEqual(w.finish(51), { kind: "hand-back", answer: versionAnswer });
    assert.equal(w.abort(), undefined);
    assert.equal(calls, 0);
  }
  // MR-539 addendum 25 item 1, MR-586 addendum 6. A hand-back row, and its consequence. `change` makes the row's frame
  // from a request: first from the fixed one above, then from the request a real client of the other build sent. The
  // guard answers that client CLIENT_VERSION under the client's own ID, and the client then runs the ordinary hook on
  // its original input. `exchanges` counts the real client exchanges (none where the platform has no guard client).
  let exchanges = 0;
  async function handedBack(change) {
    handed(change(base));
    const ran = await ordinaryHookRunsOnOriginalInput(other, sent => {
      const result = guard.selectFrame(change(sent));
      assert.deepEqual(result, { answer: { v: 2, kind: "decline", id: sent.id, reason: "CLIENT_VERSION" } });
      assert.notEqual(sent.id, id);
      return handBackLine(result.answer);
    });
    if (ran) exchanges++;
    assert.equal(calls, 0);
    return ran;
  }
  return { guard, zero, calls: () => calls, closed, handed, handedBack, exchanges: () => exchanges };
}

test("H7: missing and different versions hand back only the ID before local build checks", () => {
  assert.equal(CLIENT_ENV.length, 12);
  assert.equal(Object.keys(extra).length, 13);
  const f = fixture();
  for (const clientVersion of [other, undefined]) {
    // JSON.stringify omits a missing version. None of these calls may interpret stdin.
    for (const fields of [{ env: extra }, { startedAt: 123.25 },
      { startedAt: 123.25, env: extra, stdin: "not json", protocol: "future-tool" }]) {
      f.handed(encode({ ...base, clientVersion, ...fields }));
    }
  }
  assert.equal(f.guard.summary(), f.zero.replace("CLIENT_VERSION=0", "CLIENT_VERSION=6"));
});

test("H7/H8: this build alone enforces its time and environment rules, with no hand-back", () => {
  const f = fixture();
  f.closed(encode({ ...base, env: extra }), "BUILD_ENV");
  f.closed(encode({ ...base, env: { FUTURE: "x" } }), "BUILD_ENV");
  f.closed(encode({ ...base, startedAt: 123.25 }), "BUILD_TIME");
  f.closed(encode({ ...base, startedAt: 9e15 }), "BUILD_TIME");
  assert.equal(f.guard.summary(), f.zero);
  const env = Object.fromEntries(CLIENT_ENV.map(k => [k, "x"]));
  assert.deepEqual(f.guard.selectFrame(encode({ ...base, env })), {
    answer: { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" },
  });
  assert.equal(f.calls(), 1);
});

test("H7: the common envelope applies even to a different build", async () => {
  const f = fixture();
  let handBacks = 0;
  for (const clientVersion of [version, other, undefined]) {
    const request = { ...base, clientVersion };
    // The frame, a usable ID and the frozen top-level field set come before the build check: every build.
    for (const bad of ["", id.toUpperCase(), id + "\n", 12]) f.closed(encode({ ...request, id: bad }), "ID");
    for (const fields of [{ v: 1 }, { v: 3 }, { kind: "other" }, { unrecognized: true }])
      f.closed(encode({ ...request, ...fields }), "ENVELOPE");
    // The values of the other fields. The matching build checks them and closes. For a missing or different build
    // the guard uses none of them (MR-539 addendum 25 item 1): it answers the CLIENT_VERSION hand-back, and the
    // client runs its own ordinary hook on its original input (MR-586 addendum 6).
    const values = [
      ...[{ cwd: "/project\0suffix" }, { startedAt: 0 }, { startedAt: -1 }, { startedAt: "123" }, { cwd: "relative" },
        { event: null }, { protocol: [] }, { env: [] }, { stdin: {} }].map(fields => [fields, "ENVELOPE"]),
      ...[{ HOME: "a\0b" }, { HOME: 1 }, { FUTURE: false }].map(env => [{ env }, "ENV_VALUE"]),
    ];
    assert.equal(values.length, 12);
    for (const [fields, reason] of values) {
      if (clientVersion === version) f.closed(encode({ ...request, ...fields }), reason);
      else { await f.handedBack(r => encode({ ...r, clientVersion, ...fields })); handBacks++; }
    }
  }
  for (const clientVersion of [null, 1, {}]) f.closed(encode({ ...base, clientVersion }), "ENVELOPE");
  // A start time that JSON reads as infinite: closed for the matching build, a hand-back for a different one.
  const infinite = r => Buffer.from(JSON.stringify(r).replace(/"startedAt":\d+/, '"startedAt":1e999') + "\n");
  assert.ok(infinite(base).includes('"startedAt":1e999'));
  f.closed(infinite(base), "ENVELOPE");
  await f.handedBack(r => infinite({ ...r, clientVersion: other }));
  handBacks++;
  assert.equal(handBacks, 25);
  // One count per hand-back answered: each row from the fixed request, and again to each real client.
  assert.equal(f.exchanges(), frontIsOn(["claude-code", "PreToolUse"]) ? handBacks : 0);
  assert.equal(f.guard.summary(), f.zero.replace("CLIENT_VERSION=0", "CLIENT_VERSION=" + (handBacks + f.exchanges())));
});

test("H7/H8: the v2 field set is frozen even for older, newer and absent client builds", async () => {
  const f = fixture();
  let handBacks = 0;
  for (const clientVersion of [version, "earlier", other, undefined]) {
    const request = { ...base, clientVersion };
    const { cwd, ...withoutCwd } = request;
    assert.equal(cwd, "/project");
    // The frozen field set: another version number or an unknown top-level field closes for every build.
    for (const row of [{ ...request, v: 1 }, { ...request, v: 3 }, { ...request, future: "field" }])
      f.closed(encode(row), "ENVELOPE");
    // A missing or unusable cwd closes for the matching build only. A missing or different build is handed back
    // CLIENT_VERSION whatever cwd holds (MR-539 addendum 25 item 1), and the client then runs its own ordinary
    // hook on its original input (MR-586 addendum 6).
    const without = ({ cwd: _dropped, ...rest }) => rest;
    assert.deepEqual(without(request), withoutCwd);
    for (const change of [r => without(r), r => ({ ...r, cwd: "" }), r => ({ ...r, cwd: null })]) {
      if (clientVersion === version) f.closed(encode(change(request)), "ENVELOPE");
      else { await f.handedBack(r => encode(change({ ...r, clientVersion }))); handBacks++; }
    }
  }
  assert.equal(handBacks, 9);
  assert.equal(f.exchanges(), frontIsOn(["claude-code", "PreToolUse"]) ? handBacks : 0);
  assert.equal(f.guard.summary(), f.zero.replace("CLIENT_VERSION=0", "CLIENT_VERSION=" + (handBacks + f.exchanges())));
});

test("H7: one UTF-8 JSON line, with LF included in the byte limit", () => {
  const f = fixture();
  const req = { ...base, clientVersion: other, stdin: "" };
  const line = encode(req);
  const budget = MAX_REQUEST_BYTES - line.length;
  const atLimit = encode({ ...req, stdin: "x".repeat(budget) });
  assert.equal(atLimit.length, 4 * 1024 * 1024);
  f.handed(atLimit);
  for (const clientVersion of [version, other]) {
    const request = { ...req, clientVersion };
    const size = MAX_REQUEST_BYTES - encode(request).length;
    const over = encode({ ...request, stdin: "x".repeat(size - 1) + "é" });
    assert.equal(over.length, MAX_REQUEST_BYTES + 1);
    f.closed(over, "FRAME_SIZE");
  }
  const invalidText = Buffer.from(line);
  invalidText[line.indexOf(other)] = 0xff;
  for (const broken of [line.subarray(0, -1), Buffer.concat([line, line]), Buffer.concat([line, Buffer.from(" ")]),
    invalidText, Buffer.from("not json\n"), Buffer.from("\n")]) f.closed(broken, "FRAME_FORMAT");
  assert.equal(f.guard.summary(), f.zero.replace("CLIENT_VERSION=0", "CLIENT_VERSION=1"));
});
