// MR-539 addendum 09. Ordinary complete requests, in memory only.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { ColdGuard } from "../dist/guard-handback.js";

const version = "local";
const encode = request => Buffer.from(JSON.stringify(request) + "\n");
const tool = { protocol: "claude-code", event: "PreToolUse",
  stdin: JSON.stringify({ session_id: "one", tool_name: "Read", tool_input: { file_path: "notes:today" } }),
  env: { HOME: "/project", PATH: "/usr/local/bin:/usr/bin" }, cwd: "/project" };
const legacy = { legacy: '{"fallback":"CLIENT_VERSION"}\n', closeAfterReply: true };
const stop = "irontrellis-hook daemon: stopped (0 answered, 19 sent to the hook; 0 opens, 0 warm)";
const empty = "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0";

test("an old client gets the fixed hand-back before screening and one separate count", () => {
  let screens = 0;
  const guard = new ColdGuard(version, () => { screens++; return "PROTECTIVE"; });
  assert.deepEqual(guard.dispatchFrame(encode({ v: 1, ...tool })), legacy);
  assert.equal(screens, 0);
  assert.equal(guard.summary(), empty);
  assert.equal(guard.shutdown(), "irontrellis-hook daemon: stopped (0 answered, 1 sent to the hook; 0 opens, 0 warm)\n" + empty + "\nLEGACY_V1=1\n");
});

test("ordinary v2 totals stay exact and a legacy hand-back leaves v2 counts alone", () => {
  let screens = 0;
  const guard = new ColdGuard(version, () => { screens++; return { visiblePolicy: () => false }; });
  for (let i = 1; i <= 19; i++) {
    const id = i.toString(16).padStart(32, "0");
    const request = { v: 2, kind: "request", id, startedAt: 123, clientVersion: version, ...tool };
    assert.deepEqual(guard.dispatchFrame(encode(request)), { answer: { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" } });
  }
  const v2 = empty.replace("NO_VERIFIED_HANDLE=0", "NO_VERIFIED_HANDLE=19");
  assert.equal(guard.shutdown(), stop + "\n" + v2);
  assert.deepEqual(guard.dispatchFrame(encode({ v: 1, ...tool, env: {} })), legacy);
  assert.equal(guard.shutdown(), "irontrellis-hook daemon: stopped (0 answered, 20 sent to the hook; 0 opens, 0 warm)\n" + v2 + "\nLEGACY_V1=1\n");
  assert.equal(screens, 19);
});
