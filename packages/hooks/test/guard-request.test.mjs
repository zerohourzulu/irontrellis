// H2/H7 before send. These cases use only local data and the real v2 parser.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { CONFIG_ENV } from "../dist/config.js";
import { STATE_HOME_ENV } from "../dist/paths.js";
import { CLIENT_ENV, MAX_REQUEST_BYTES } from "../dist/guard-limits.js";
import { frontOrigin } from "../dist/front.js";
import { guardRequestFor, guardRequestFromFront } from "../dist/guard-request.js";
import { ColdGuard } from "../dist/guard-handback.js";
import { PROTOCOLS } from "../dist/protocols/index.js";

const base = {
  args: ["claude-code", "PreToolUse"], startedAt: 1_800_000_000_101, cwd: resolve("/fixture"),
  env: {}, clientVersion: "same-build", stdin: Buffer.from(JSON.stringify({
    session_id: "sample", tool_name: "Read", tool_input: { file_path: "notes" }, command: "ls",
  })),
};
const prepare = changes => guardRequestFor({ ...base, ...changes });
const accepted = () => ({ visiblePolicy: () => false });

test("H2: send only installed tool entries and preserve the original start across all hosts", () => {
  const selected = new Set();
  const guard = new ColdGuard(base.clientVersion, accepted);
  for (const [host, protocol] of Object.entries(PROTOCOLS)) for (const event of protocol.events) {
    const prepared = prepare({ args: [host, event] });
    if (!protocol.toolEvents.includes(event)) {
      assert.equal(prepared, undefined, host + " " + event);
      continue;
    }
    const { id, line } = prepared;
    assert.match(id, /^[0-9a-f]{32}$/);
    assert.ok(!selected.has(id));
    selected.add(id);
    assert.equal(line.indexOf(10), line.length - 1);
    assert.deepEqual(JSON.parse(line.toString()), { v: 2, kind: "request", id, clientVersion: base.clientVersion,
      startedAt: base.startedAt, protocol: host, event, stdin: base.stdin.toString(), env: {}, cwd: base.cwd });
    assert.deepEqual(guard.selectFrame(line), { answer: { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" } });
  }
  assert.equal(selected.size, 5);
  let touched = false;
  for (const args of [[], ["codex"], ["other", "PreToolUse"], ["codex", "unknown"],
    ["plugin", ...base.args], [...base.args, "other"]]) {
    assert.equal(guardRequestFor({ ...base, args, get env() { touched = true; return {}; } }), undefined);
  }
  assert.equal(touched, false);
});

test("H2: qualify the entry before reading input and preserve the original front clock", () => {
  const { startedAt, ...call } = base;
  const actual = Object.freeze(frontOrigin());
  const fractional = Object.freeze({ wallStart: startedAt + 0.875 });
  for (const origin of [actual, fractional]) {
    const before = { ...origin };
    for (const platform of ["darwin", "linux"]) {
      const { line, id } = guardRequestFromFront(call, origin, platform);
      assert.equal(JSON.parse(line.toString()).startedAt, Math.floor(origin.wallStart));
      assert.deepEqual(new ColdGuard(base.clientVersion, accepted).selectFrame(line),
        { answer: { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" } });
      assert.deepEqual({ ...origin }, before);
    }
  }
  let reads = 0;
  const skip = { get wallStart() { reads++; return startedAt; } };
  for (const [platform, args] of [["win32", call.args], ["other", call.args], ["linux", ["claude-code", "SessionStart"]],
    ["darwin", ["plugin", ...call.args]], ["linux", [...call.args, "extra"]], ["darwin", ["other", "PreToolUse"]]]) {
    const untouched = { args, get stdin() { reads++; return call.stdin; } };
    assert.equal(guardRequestFromFront(untouched, skip, platform), undefined);
  }
  assert.equal(reads, 0);
  assert.equal(prepare({ startedAt: fractional.wallStart }), undefined);
});

test("H7: carry only configured names once, without pulling unrelated settings into the frame", () => {
  assert.deepEqual(CLIENT_ENV, ["CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_ROOT",
    "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CODEX_HOME", "HOME", "PATH", "SSH_AUTH_SOCK", CONFIG_ENV, STATE_HOME_ENV,
    "IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE"]);
  const reads = [], env = { get OTHER() { throw new Error("unexpected read"); } };
  for (const name of CLIENT_ENV) Object.defineProperty(env, name, {
    get() { reads.push(name); return name === "PATH" ? "" : name + "π"; },
  });
  const { line, id } = prepare({ env });
  assert.deepEqual(reads, CLIENT_ENV);
  const expected = Object.fromEntries(CLIENT_ENV.map(k => [k, k === "PATH" ? "" : k + "π"]));
  assert.deepEqual(JSON.parse(line.toString()).env, expected);
  const observed = [];
  const guard = new ColdGuard(base.clientVersion, (_tool, sent, cwd) => {
    observed.push([{ ...sent }, cwd]);
    return accepted();
  });
  assert.deepEqual(guard.selectFrame(line), { answer: { v: 2, kind: "decline", id, reason: "NO_VERIFIED_HANDLE" } });
  assert.deepEqual(observed, [[expected, base.cwd]]);
  assert.deepEqual(reads, CLIENT_ENV);
  const inherited = Object.create({ HOME: "old" });
  inherited.PATH = undefined;
  assert.deepEqual(JSON.parse(prepare({ env: inherited }).line.toString()).env, {});
});

test("H7: retain all stdin bytes, including BOM, controls, escaping and multi-byte text", () => {
  const stdin = Buffer.from("\ufeff\"π\\notes\"\r\n\0");
  const { id, line } = prepare({ stdin });
  assert.deepEqual(Buffer.from(JSON.parse(line.toString()).stdin), stdin);
  const same = new ColdGuard(base.clientVersion, accepted);
  assert.deepEqual(same.selectFrame(line), { answer: { v: 2, kind: "decline", id, reason: "MALFORMED_INPUT" } });
  const other = new ColdGuard("older", accepted);
  assert.deepEqual(other.selectFrame(line), { answer: { v: 2, kind: "decline", id, reason: "CLIENT_VERSION" } });
});

test("H7: exact byte bound after escaping and LF, never a partial request", () => {
  const room = MAX_REQUEST_BYTES - prepare({ stdin: Buffer.alloc(0) }).line.length;
  const text = "x".repeat(room - 4) + "é\n";
  const { line, id } = prepare({ stdin: Buffer.from(text) });
  assert.equal(line.length, MAX_REQUEST_BYTES);
  assert.deepEqual(new ColdGuard(base.clientVersion, accepted).selectFrame(line),
    { answer: { v: 2, kind: "decline", id, reason: "MALFORMED_INPUT" } });
  assert.equal(line.at(-1), 10);
  assert.equal(JSON.parse(line.toString()).stdin, text);
  assert.equal(prepare({ stdin: Buffer.from(text + "x") }), undefined);
  assert.equal(prepare({ stdin: Buffer.from(text), env: { HOME: "" } }), undefined);
  assert.equal(prepare({ stdin: Buffer.alloc(MAX_REQUEST_BYTES + 1) }), undefined);
});

test("H7: pre-send preparation failures stay local with the original input", () => {
  const original = Buffer.from(base.stdin);
  for (const fields of [{ cwd: "relative" }, { cwd: base.cwd + "\0" }, { clientVersion: "" },
    { clientVersion: " " }, { clientVersion: "two words" }, { clientVersion: "π" }, { startedAt: 0 }, { startedAt: Infinity }, { startedAt: 1.25 },
    { startedAt: 8.64e15 + 1 }, { env: { HOME: 4 } }, { env: { HOME: "a\0b" } },
    { env: { get HOME() { throw new Error("cannot read"); } } }, { stdin: Buffer.from([0xff]) }])
    assert.equal(prepare(fields), undefined);
  assert.deepEqual(base.stdin, original);
});
