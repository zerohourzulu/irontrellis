// Offline comparison only. The fixture takes a supplied ID to let us compare
// entire frames for the same exchange. No client or daemon is started.
import assert from "node:assert/strict";
import { plain } from "./spawn-guard.mjs";
import { resolve } from "node:path";
import { guardRequestFor } from "../../dist/guard-request.js";
import { CLIENT_ENV, MAX_REQUEST_BYTES } from "../../dist/guard-limits.js";
import { ColdGuard } from "../../dist/guard-handback.js";
import { PROTOCOLS } from "../../dist/protocols/index.js";

assert.equal(process.argv.length, 3);
const reader = resolve(process.argv[2]);
const clientVersion = "1.0.0-rc.4";
const ordinary = Buffer.from(JSON.stringify({ session_id: "s1", tool_name: "Read", tool_input: { file_path: "notes" }, command: "ls" }));
const base = { args: ["claude-code", "PreToolUse"], clientVersion, startedAt: 1800000000101,
  cwd: "/example/app π", stdin: ordinary,
  env: { ...Object.fromEntries(CLIENT_ENV.map(name => [name, name === "PATH" ? "" : name])), OTHER: "unused" } };
const guard = new ColdGuard(clientVersion, () => ({ visiblePolicy: () => false }));
let frames = 0, local = 0;
function compare(change, reason, mode = "all") {
  const call = { ...base, ...change };
  const prepared = guardRequestFor(call);
  const id = prepared?.id ?? "0".repeat(32);
  const c = plain.spawnSync(reader, [...call.args, call.cwd, call.clientVersion, id, mode],
    { input: call.stdin, maxBuffer: MAX_REQUEST_BYTES + 1, timeout: 10_000 });
  assert.ifError(c.error);
  assert.equal(c.status, 0, c.stderr.toString());
  assert.equal(c.stderr.length, 0);
  if (reason === "local") {
    assert.equal(prepared, undefined);
    assert.equal(c.stdout.length, 0);
    local++;
    return;
  }
  assert.ok(prepared);
  assert.equal(c.stdout.length, prepared.line.length);
  assert.ok(c.stdout.equals(prepared.line), "different bytes");
  assert.deepEqual(guard.selectFrame(c.stdout), { answer: { v: 2, kind: "decline", id, reason } });
  frames++;
  return c.stdout.length;
}

compare({ env: {} }, "NO_VERIFIED_HANDLE", "empty");
compare({ env: { HOME: "line\n\"room\"\\end", PATH: "", IRONTRELLIS_CHALLENGE_PROFILE: "profile\tABC" } },
  "NO_VERIFIED_HANDLE", "sparse");
for (const [name, protocol] of Object.entries(PROTOCOLS))
  for (const event of protocol.events)
    compare({ args: [name, event] }, protocol.toolEvents.includes(event) ? "NO_VERIFIED_HANDLE" : "local");
for (const args of [["other", "PreToolUse"], ["cursor", "PreToolUse"], ["codex", "unknown"]]) compare({ args }, "local");
for (const cwd of ["", "relative"]) compare({ cwd }, "local");
for (const version of ["", " ", "two words", "π"]) compare({ clientVersion: version }, "local");
compare({ clientVersion: "1.0.0-rc.5" }, "CLIENT_VERSION");
compare({ cwd: "/example/line\nfolder", stdin: Buffer.from("\ufeffπ世界😀\r\n") }, "MALFORMED_INPUT");
compare({ stdin: Buffer.from(Array.from({ length: 128 }, (_, i) => i)) }, "MALFORMED_INPUT");
for (const bytes of [[255], [0xc2], [0xe2, 0x82], [0xf0, 0x9f, 0x98], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80]])
  compare({ stdin: Buffer.from(bytes) }, "local");
const overhead = compare({ stdin: Buffer.alloc(0) }, "MALFORMED_INPUT");
const exact = Buffer.from("a".repeat(MAX_REQUEST_BYTES - overhead - 4) + "é\n");
assert.equal(compare({ stdin: exact }, "MALFORMED_INPUT"), MAX_REQUEST_BYTES);
compare({ stdin: Buffer.concat([exact, Buffer.from("a")]) }, "local");
compare({ stdin: Buffer.alloc(MAX_REQUEST_BYTES + 1, 65) }, "local");
console.log("H2/H7 C and Node " + process.versions.node, { frames, local });
