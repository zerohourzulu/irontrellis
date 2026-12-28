// Test the same selector and response bytes used by the candidate. All inputs are in memory.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { frontIsOn } from "../bin/guard-events.mjs";
import { ColdGuard, handBackLine, readHandBack } from "../dist/guard-handback.js";
import { CLIENT_ENV, MAX_REQUEST_BYTES } from "../dist/guard-limits.js";
import { guardRequest, policyPrecedence } from "./support/step1b-outcomes.mjs";
import { ordinaryHookRunsOnOriginalInput } from "./support/guard-ordinary-hook.mjs";

const version = "fixture";
const id = "0123456789abcdef".repeat(2);
const env = { HOME: "/example" }, cwd = "/example/project";
const tool = { session_id: "fixture", tool_name: "Read", tool_input: { file_path: "ordinary.txt" } };
const make = stdin => guardRequest(version, { cwd, env, stdin });
const zero = "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0";
const declined = (req, reason) => ({ v: 2, kind: "decline", id: req.id, reason });
const bytes = obj => Buffer.from(JSON.stringify(obj) + "\n");

test("H9: use the first applicable reason, stop the screen there and count once per outcome", () => {
  const observed = [];
  let policy = true;
  const guard = new ColdGuard(version, (event, sent, location) => {
    assert.deepEqual(sent, env);
    assert.equal(location, cwd);
    observed.push(event.toolName);
    if (event.toolName === "Write") return "PROTECTIVE";
    return { visiblePolicy() { observed.push("policy"); return policy; } };
  });
  assert.equal(guard.summary(), zero);
  const protective = { ...tool, tool_name: "Write" };
  for (const [req, expected, label] of policyPrecedence(make, protective)) {
    const result = guard.decline(req);
    assert.deepEqual(result, declined(req, expected), label);
    const line = handBackLine(result);
    assert.deepEqual(readHandBack(line, req.id), result, label);
  }
  assert.deepEqual(observed, ["Write"]);
  assert.equal(guard.summary(), "declines CLIENT_VERSION=3 MALFORMED_INPUT=1 PROTECTIVE=1 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0");
  for (const value of [true, false, undefined]) {
    policy = value;
    const req = make(tool);
    assert.deepEqual(guard.decline(req), declined(req, value ? "WITNESS_POLICY" : "NO_VERIFIED_HANDLE"));
  }
  assert.deepEqual(observed, ["Write", "Read", "policy", "Read", "policy", "Read", "policy"]);
  assert.equal(guard.summary(), "declines CLIENT_VERSION=3 MALFORMED_INPUT=1 PROTECTIVE=1 WITNESS_POLICY=1 NO_VERIFIED_HANDLE=2 | withdrawals CHANGED_DURING_DECISION=0");
  assert.equal(new ColdGuard(version, () => undefined).summary(), zero);
});

test("H7/H9: no route work before decoding, and no attempt to serve session events", () => {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  for (const bad of ["", "not json", "null", "42", "[]", "{}", { ...tool, tool_name: null }]) {
    const req = make(bad);
    assert.deepEqual(guard.decline(req), declined(req, "MALFORMED_INPUT"));
  }
  const routes = [{ protocol: "other" }, { event: "SessionStart" }, { event: "SessionEnd" }, { event: "unknown" }];
  for (const fields of routes) {
    const bad = { ...make("not json"), ...fields };
    assert.deepEqual(guard.decline(bad), declined(bad, "MALFORMED_INPUT"));
    const old = { ...make("not json"), ...fields, clientVersion: "other" };
    assert.deepEqual(guard.decline(old), declined(old, "CLIENT_VERSION"));
    const unroutable = { ...make(tool), ...fields };
    assert.equal(guard.decline(unroutable), undefined);
  }
  assert.equal(calls, 0);
  assert.equal(guard.summary(), "declines CLIENT_VERSION=4 MALFORMED_INPUT=11 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0");
});

test("H5: each host's parsed event reaches the screen, never a resident answer", () => {
  for (const agent of ["claude-code", "cursor", "codex"]) {
    const seen = [];
    const guard = new ColdGuard(version, event => {
      seen.push([event.kind, event.sessionId]);
      return { visiblePolicy: () => false };
    });
    const req = { ...make(tool), protocol: agent, event: agent === "cursor" ? "preToolUse" : "PreToolUse" };
    assert.deepEqual(guard.decline(req), declined(req, "NO_VERIFIED_HANDLE"), agent);
    assert.deepEqual(seen, [["tool", "fixture"]], agent);
  }
});

test("H8: no exchange or count for an unusable request envelope", () => {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  const request = make(tool);
  for (const change of [{ v: 1 }, { kind: "written" }, { id: "" }, { id: id.toUpperCase() }, { id: id + "\n" },
    { startedAt: NaN }, { startedAt: 0 }, { env: [] }, { env: { HOME: null } }, { cwd: "" }, { stdin: {} },
    { startedAt: 9e15 }, { stdin: "x".repeat(4 * 1024 * 1024 + 1) }, { cwd: "relative" }, { cwd: "/bad\0path" },
    { env: { "": "v" } }, { env: { "foo=bar": "v" } }, { env: { HOME: "bad\0value" } },
    { extra: true }, { protocol: null }, { event: [] }]) assert.equal(guard.decline({ ...request, ...change }), undefined);
  for (const key of Object.keys(request).filter(k => k !== "clientVersion")) {
    const incomplete = { ...request };
    delete incomplete[key];
    assert.equal(guard.decline(incomplete), undefined, key);
  }
  assert.equal(calls, 0);
  assert.equal(guard.summary(), zero);
});

test("H8/H9: a failed or non-synchronous screen cannot return a hand-back or affect totals", () => {
  const request = make(tool);
  const broken = () => { throw new Error("test-only detail"); };
  const deferred = () => Promise.reject(new Error("test-only detail"));
  for (const screen of [broken, deferred, () => undefined, () => true, () => ({}),
    () => ({ then() {}, visiblePolicy: () => true }),
    () => Object.assign(Object.create({ then() {} }), { visiblePolicy: () => true }),
    () => ({ visiblePolicy: true }), () => ({ visiblePolicy: broken }), () => ({ visiblePolicy: async () => false }),
    () => ({ visiblePolicy: deferred }), () => ({ visiblePolicy: () => "yes" })]) {
    const guard = new ColdGuard(version, screen);
    assert.equal(guard.decline(request), undefined);
    assert.equal(guard.summary(), zero);
  }
  for (const invalid of ["", "  ", 1, null, undefined])
    assert.throws(() => new ColdGuard(invalid, broken), /missing guard version/);
  assert.throws(() => new ColdGuard(version, null), /missing guard screen/);
  assert.throws(() => new ColdGuard(version, async () => true), /must be synchronous/);
});

test("H8: emit only the fields checked, read exactly once", () => {
  const expected = declined({ id }, "PROTECTIVE");
  const reads = [];
  const line = handBackLine(Object.fromEntries(Object.entries(expected)));
  assert.deepEqual(line, bytes(expected));
  const answer = {};
  for (const [key, value] of Object.entries(expected)) {
    Object.defineProperty(answer, key, { enumerable: true, get() {
      reads.push(key);
      return reads.indexOf(key) === reads.length - 1 ? value : undefined;
    } });
  }
  assert.deepEqual(handBackLine(answer), line);
  assert.deepEqual(reads, ["v", "kind", "id", "reason"]);
  assert.equal(handBackLine({ ...expected, get reason() { throw new Error("bad field"); } }), undefined);
});

test("H8: recognize exactly the six named hand-backs for this exchange, never a legacy fallback", async () => {
  let opaque = 0, exchanges = 0;
  const reasons = ["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY", "NO_VERIFIED_HANDLE"];
  const withdrawal = { v: 2, kind: "withdraw", id, reason: "CHANGED_DURING_DECISION" };
  for (const result of [...reasons.map(r => declined({ id }, r)), withdrawal]) {
    const line = bytes(result);
    assert.deepEqual(handBackLine(result), line);
    assert.deepEqual(readHandBack(line, id), result);
    assert.equal(readHandBack(line, "f".repeat(32)), undefined);
    for (const bad of [line.subarray(0, -1), Buffer.concat([line, line]), Buffer.concat([line, Buffer.from(" ")])])
      assert.equal(readHandBack(bad, id), undefined);
    for (const other of [{ v: 1 }, { id: "" }, { kind: result.kind === "decline" ? "withdraw" : "decline" },
      { reason: "UNKNOWN" }, { writes: true }]) {
      const wrong = { ...result, ...other };
      // The sender keeps its five decline names and the one withdrawal: it emits none of these.
      assert.equal(handBackLine(wrong), undefined);
      // MR-539 addendum 12 M2, 13.1 and 25 item 3; MR-586 addendum 6. On receipt, a decline in the exact bound form
      // whose name the client does not know as a decline is opaque and still a hand-back: "UNKNOWN", and equally
      // the withdrawal's name sent as a decline. The client reads no label. It runs its own ordinary hook on its
      // original input. The four other changes stay unusable, and so does an unknown name on a withdrawal.
      const opaqueDecline = wrong.kind === "decline" && (other.reason === "UNKNOWN" || other.kind === "decline");
      if (!opaqueDecline) { assert.equal(readHandBack(bytes(wrong), id), undefined); continue; }
      opaque++;
      assert.ok(!reasons.includes(wrong.reason));
      assert.deepEqual(readHandBack(bytes(wrong), id), wrong);
      assert.equal(readHandBack(bytes(wrong), "f".repeat(32)), undefined);
      if (await ordinaryHookRunsOnOriginalInput(version, sent => bytes({ ...wrong, id: sent.id }))) exchanges++;
    }
  }
  // "UNKNOWN" on each of the five declines, and the withdrawal's name once as a decline.
  assert.equal(opaque, 6);
  assert.equal(exchanges, frontIsOn(["claude-code", "PreToolUse"]) ? opaque : 0);
  assert.equal(readHandBack(bytes({ fallback: "MALFORMED_REQUEST" }), id), undefined);
});

test("H9: the selector uses one validated snapshot, with its own read-only environment", () => {
  const original = make(tool);
  const input = {}, reads = new Map();
  for (const [key, value] of Object.entries(original)) {
    Object.defineProperty(input, key, { enumerable: true, get() {
      reads.set(key, (reads.get(key) ?? 0) + 1);
      return reads.get(key) === 1 ? value : undefined;
    } });
  }
  let passed, observedCwd;
  const guard = new ColdGuard(version, (_event, sent, dir) => {
    passed = sent;
    observedCwd = dir;
    return { visiblePolicy: () => false };
  });
  assert.deepEqual(guard.decline(input), declined(original, "NO_VERIFIED_HANDLE"));
  assert.deepEqual([...reads.keys()].sort(), Object.keys(original).sort());
  assert.ok([...reads.values()].every(n => n === 1));
  assert.equal(observedCwd, cwd);
  assert.notEqual(passed, env);
  assert.deepEqual(passed, env);
  assert.ok(Object.isFrozen(passed));
  assert.ok(!Object.isFrozen(env));
});

test("H2/H9: known session routes with tool-shaped input are not declined or counted", () => {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  for (const event of ["SessionStart", "SessionEnd"]) {
    assert.equal(guard.decline({ ...make(tool), event }), undefined);
  }
  assert.equal(calls, 0);
  assert.equal(guard.summary(), zero);
});

test("H8: enforce the aggregate value budget, client environment and millisecond time", () => {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  const req = make(tool), half = "x".repeat(MAX_REQUEST_BYTES / 2);
  for (const fields of [{ startedAt: 0.5 }, { startedAt: 1.5 }, { cwd: "/" + half + half },
    { env: { HOME: half, PATH: half } }, { env: { HOME: "é".repeat(MAX_REQUEST_BYTES / 2) } },
    { env: { NOT_A_CLIENT_VARIABLE: "" } }, { env: Object.fromEntries([...CLIENT_ENV, "extra"].map(k => [k, ""])) }])
    assert.equal(guard.decline({ ...req, ...fields }), undefined);
  assert.equal(guard.summary(), zero);
  const whole = { ...req, env: Object.fromEntries(CLIENT_ENV.map(k => [k, ""])) };
  assert.deepEqual(guard.decline(whole), declined(whole, "PROTECTIVE"));
  assert.equal(calls, 1);
});

test("H8: the decoded request budget counts UTF-8 bytes across fields, including environment names", () => {
  // The transport separately bounds the entire frame, including JSON syntax.
  const req = make(tool);
  const fixed = [req.id, req.protocol, req.event, req.stdin, req.cwd, req.clientVersion, "HOME", "PATH", "/é"];
  const room = 4 * 1024 * 1024 - fixed.reduce((n, s) => n + Buffer.byteLength(s), 0);
  const prefix = "a".repeat(room - 1);
  const at = { ...req, env: { HOME: "/é", PATH: prefix + "x" } };
  const over = { ...req, env: { HOME: "/é", PATH: prefix + "é" } };
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  assert.equal(guard.decline(over), undefined);
  assert.equal(guard.summary(), zero);
  assert.deepEqual(guard.decline(at), declined(at, "PROTECTIVE"));
  assert.equal(calls, 1);
});

test("H9: the screen observes each environment value from one read", () => {
  const reads = { HOME: 0, PATH: 0 };
  const req = { ...make(tool), env: {
    get HOME() { reads.HOME++; return "/example"; },
    get PATH() { reads.PATH++; return "/bin"; },
  } };
  let observed;
  const guard = new ColdGuard(version, (_event, sent) => {
    observed = sent;
    return { visiblePolicy: () => undefined };
  });
  assert.deepEqual(guard.decline(req), declined(req, "NO_VERIFIED_HANDLE"));
  assert.deepEqual(observed, { HOME: "/example", PATH: "/bin" });
  assert.ok(Object.isFrozen(observed));
  assert.deepEqual(reads, { HOME: 1, PATH: 1 });
});

test("H8: an embedded NUL in an allowed environment value stops before the screen", () => {
  let calls = 0;
  const guard = new ColdGuard(version, () => { calls++; return "PROTECTIVE"; });
  const request = { ...make(tool), env: { HOME: "/example\0other" } };
  assert.equal(guard.decline(request), undefined);
  assert.equal(guard.summary(), zero);
  assert.equal(calls, 0);
  const ordinary = { ...request, env: { HOME: "/example/other" } };
  assert.deepEqual(guard.decline(ordinary), declined(ordinary, "PROTECTIVE"));
  assert.equal(calls, 1);
});
