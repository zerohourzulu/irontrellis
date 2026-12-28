import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { checkClientOnly, checkV2Request } from "./support/step1b-observations.mjs";

const row = (pid, timeOrigin, argv, extra = {}) => ({
  pid, ppid: 1, timeOrigin, startedAt: Math.ceil(timeOrigin), argv, front: true, worker: false, ...extra,
});
const before = [row(2, 1, ["init"]), row(3, 2, ["claude-code", "SessionStart"]),
  row(4, 3, ["claude-code", "SessionStart", "--worker=3." + "a".repeat(32)], { ppid: 3, front: false, worker: true })];
const client = row(5, 4, ["claude-code", "PreToolUse"]);
const after = [...before, client];
const helper = row(6, 5, [...client.argv, "--helper=" + "b".repeat(32)], { ppid: 5, front: false });
test("Exchange observations exclude only setup, identify the client and distinguish its optional helper", () => {
  checkClientOnly(before, after, 5, 1, "plain", 0);
  checkClientOnly(before, [...after, helper], 5, 1, "diagnostic");
  assert.throws(() => checkClientOnly(before, [...after, helper], 5, 1, "no helper", 0), /helper count/);
  assert.throws(() => checkClientOnly(before, [...after, helper, { ...helper, pid: 7 }], 5, 1, "duplicate"), /helper count/);
  assert.throws(() => checkClientOnly(before, before, 5, 1, "absent"), /client observation/);
  assert.throws(() => checkClientOnly(before, after, 5, 7, "wrong parent"), /client observation/);
});
test("A second hook or worker cannot be counted as setup even with a reused pid", () => {
  for (const other of [row(7, 8, client.argv), row(7, 8, client.argv, { front: false, ppid: 5 }),
    { ...before[2], timeOrigin: 9 }, { ...helper, worker: true }, { ...helper, ppid: 1 }, { ...helper, argv: ["--helper=bad"] }]) {
    assert.throws(() => checkClientOnly(before, [...after, other], 5, 1, "unexpected"), /second hook/);
  }
});
test("Exchange request checks the named version, time, id and event fields", () => {
  const start = 1700000000000;
  const m = { v: 2, kind: "request", id: "a".repeat(32), clientVersion: "test", startedAt: start + 1,
    protocol: "claude-code", event: "PreToolUse", env: {}, stdin: "{}", cwd: "/example" };
  const check = (change) => checkV2Request({ ...m, ...change }, "test", start, start + 15, "case");
  assert.deepEqual(check({}), m);
  for (const change of [{ v: 1 }, { kind: "decline" }, { id: "short" }, { clientVersion: undefined, version: "test" },
    { clientVersion: "other" }, { startedAt: undefined, other: start }, { startedAt: 0 }, { startedAt: start + 800 },
    { event: "Stop" }, { protocol: "unknown" }, { env: [] }, { stdin: 3 }, { cwd: "" }]) {
    assert.throws(() => check(change), assert.AssertionError);
  }
});
