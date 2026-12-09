// SPEC-HEAP-SELF-RAISE-05 T29 (SEC-HEAP-B-03): a hook session admission killed part way, standing in for the system's memory
// kill: after the key file is written and before the admission; after the fence's epoch event is appended and before the
// admission; and at the admission's own append, once complete without an answer and once incomplete. In every state no tool
// call is admitted on the strength of a key file alone; the admission lock the dead process left is reclaimed; a completed
// admission is recognized by the next session start and not written twice; an incomplete last record makes every reader refuse.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const CLI = resolve(fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)));
const PRELOAD = pathToFileURL(fileURLToPath(new URL("./support/heap-b-admission-kill-preload.mjs", import.meta.url))).href;
const RISK = "--i-understand-same-user-risk";
function sandbox() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-t29-")))), home = join(root, "home"), state = join(root, "state"), project = join(root, "project");
  for (const d of [home, state, project]) mkdirSync(d, { recursive: true });
  const env = { ...homeEnv(home), IRONTRELLIS_HOME: state, PATH: dirname(process.execPath) + delimiter + "/usr/bin" + delimiter + "/bin", CLAUDE_PROJECT_DIR: project, NO_COLOR: "1" };
  const run = (args, { stdin = "", node = [], extra = {} } = {}) => noHang(spawnSync(process.execPath, [...node, BIN, ...args], { cwd: project, input: stdin, encoding: "utf8", env: { ...env, ...extra }, timeout: HANG_MS }), "irontrellis-hook " + args.join(" ") + (node.length === 0 ? "" : " (node " + node.join(" ") + ")"));
  const init = run(["init", "--agent", "claude-code", RISK, "--allow", "write-file", "--expires", "+1d"]);
  assert.equal(init.status, 0, init.stdout + init.stderr);
  const history = resolve(project, JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8")).history);
  const start = (id, opts) => run(["claude-code", "SessionStart"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "SessionStart", source: "startup" }), ...opts });
  const end = (id) => run(["claude-code", "SessionEnd"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "SessionEnd", reason: "exit" }) });
  const write = (id) => run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(project, "a.txt"), content: "x" }, tool_use_id: "toolu_" + id }) });
  const killed = (id, at) => { const log = join(root, "kill-" + id + ".log"); const r = start(id, { node: ["--import", PRELOAD], extra: { HEAPB_KILL_AT: at, HEAPB_KILL_LOG: log } }); return { r, log: existsSync(log) ? readFileSync(log, "utf8") : "" }; };
  const count = (type, session) => readFileSync(history, "utf8").split("\n").filter((l) => l.includes('"type":"' + type + '"') && (session === undefined || l.includes('"' + session + '"'))).length;
  const locks = () => { const out = []; const walk = (d) => { if (!existsSync(d)) return; for (const n of readdirSync(d)) { const p = join(d, n); if (n.endsWith(".admit.lock")) out.push(p); else { try { if (readdirSync(p)) walk(p); } catch { /* a file */ } } } }; walk(state); return out; };
  const status = () => spawnSync(process.execPath, [CLI, "status", "--history", history, "--json"], { encoding: "utf8", env: { ...env, IRONTRELLIS_HOOK_CONFIG: "" }, timeout: 60_000 });
  return { root, project, history, run, start, end, write, killed, count, locks, status };
}
const allowed = (r) => r.status === 0 && !/DENY/.test(r.stdout + r.stderr);
/**
 * The child killed itself at the boundary (the preload's marker written first). POSIX: the signal, SIGKILL. MR-464, Windows:
 * process.kill(pid, "SIGKILL") is TerminateProcess with exit code 1 and no signal (libuv), so the exit is 1 and the marker says
 * where it stopped (each test asserts the marker's text too).
 */
const assertKilled = (k) => {
  if (process.platform !== "win32") { assert.equal(k.r.signal, "SIGKILL", k.r.stdout + k.r.stderr); return; }
  assert.equal(k.r.signal, null, k.r.stdout + k.r.stderr); assert.equal(k.r.status, 1, k.r.stdout + k.r.stderr);
  assert.notEqual(k.log, "", "the kill marker was written before the kill");
};

test("T29: killed after the key file is written, before the admission: no tool call on the key file alone; the lock is reclaimed; the next start admits once", () => {
  const s = sandbox();
  const k = s.killed("cc-k", "key-written");
  assertKilled(k);
  assert.match(k.log, /^key-written .*\.sessions[\\/][0-9a-f]{64}\.json/, "killed after the key file: " + k.log); // MR-464: either separator
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-k"), 0, "no admission was appended");
  assert.equal(s.locks().length, 1, "the dead process's admission lock is left behind");
  assert.equal(allowed(s.write("cc-k")), false, "a tool call is not admitted on the strength of the key file alone");
  const t0 = Date.now(), next = s.start("cc-k");
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.ok(Date.now() - t0 < 15_000, "the dead lock is reclaimed at once, not waited out");
  assert.equal(s.locks().length, 0, "the lock is gone");
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-k"), 1, "admitted once");
  assert.ok(allowed(s.write("cc-k")), "after the admission the tool call is allowed");
});

test("T29: killed after the fence's epoch event, before the admission: no tool call admitted; the next start admits once and does not fence twice", () => {
  const s = sandbox();
  assert.equal(s.start("cc-a").status, 0);
  assert.equal(s.end("cc-a").status, 0, "the first session's key is released");
  const fencesBefore = s.count("CONTROL_EPOCH_ADVANCED");
  const k = s.killed("cc-b", "epoch-appended");
  assertKilled(k);
  assert.match(k.log, /^epoch-appended epoch line/);
  assert.equal(s.count("CONTROL_EPOCH_ADVANCED"), fencesBefore + 1, "the fence is on disk");
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-b"), 0, "no admission");
  assert.equal(allowed(s.write("cc-b")), false, "no tool call admitted");
  const next = s.start("cc-b");
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.equal(s.locks().length, 0, "the dead lock was reclaimed");
  assert.equal(s.count("CONTROL_EPOCH_ADVANCED"), fencesBefore + 1, "not fenced twice");
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-b"), 1, "admitted once");
  assert.ok(allowed(s.write("cc-b")));
});

test("T29: killed after its admission line was written in full, with no answer: the next start recognizes the admission and does not write it twice", () => {
  const s = sandbox();
  const k = s.killed("cc-c", "admission-complete");
  assertKilled(k);
  assert.match(k.log, /^admission-complete admission line/);
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-c"), 1);
  const next = s.start("cc-c");
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.equal(s.locks().length, 0, "the dead lock was reclaimed");
  assert.equal(s.count("RUNTIME_SESSION_ADMITTED", "session:cc-c"), 1, "recognized, not written twice");
  assert.ok(allowed(s.write("cc-c")));
});

test("T29: killed half way through its admission line: every reader refuses the incomplete last record, never skips it", () => {
  const s = sandbox();
  const k = s.killed("cc-d", "admission-incomplete");
  assertKilled(k);
  assert.match(k.log, /^admission-incomplete half of the admission line/);
  assert.ok(!readFileSync(s.history, "utf8").endsWith("\n"), "the incomplete record is the file's last bytes");
  const tool = s.write("cc-d");
  assert.equal(allowed(tool), false, "the hook refuses the tool call: " + tool.stdout + tool.stderr);
  const st = s.status();
  assert.notEqual(st.status, 0, "irontrellis status refuses: " + st.stdout);
  const again = s.start("cc-d");
  assert.notEqual(again.status, 0, "the next session start refuses too: " + again.stdout + again.stderr);
  assert.ok(!readFileSync(s.history, "utf8").endsWith("\n"), "nothing skipped the record or wrote past it");
});
