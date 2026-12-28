// Once the history has been opened, no further file of ours is loaded: whatever decides, refuses or records is in the process before
// it reads the history, so an upgrade or a missing file cannot change a call half way. Two files are the named exceptions, at a session
// start only: they build the text the agent is shown, and without them it gets one fixed sentence and no "briefing-shown" line.
// Linux: a session start runs in the hook's own process function (support/f25-hook-driver.mjs), and the row of a recorded refusal is a
// named skip, because a test account can be bound on macOS only (support/linux-account-skip.mjs). macOS and Windows: the launcher runs
// the events, so the front and the worker are covered there.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { hookCalls } from "./support/hook-settle.mjs";
import { LINUX_ACCOUNT_SKIP, macHookProject } from "./support/mac-account.mjs";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const BIN = here("../bin/irontrellis-hook.mjs"), NOTE = here("./support/load-order-note.mjs"), DRIVER = here("./support/f25-hook-driver.mjs");
const BRIEFING = ["core/dist/briefing.js", "core/dist/refusal-rows-data.js"];
// The front answers before its worker has written the record and ended, and a note is written at a process's end: read notes and records only then.
const CALLS = hookCalls();
const NOT_BUILT = "IronTrellis: the session briefing could not be built (its build failed).";

function project() {
  const init = ["init", "--agent", "claude-code", "--json"];
  const mac = macHookProject({ prefix: "it-order-", bin: BIN, init });
  if (mac !== undefined) return mac;
  const root = tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-order-"))), dir = join(root, "app"), user = join(root, "user"), home = join(root, "state"), history = join(root, "history.jsonl");
  for (const p of [dir, user]) mkdirSync(p, { mode: 0o700 });
  const env = withTestCondition({ ...process.env, HOME: user, USERPROFILE: user, IRONTRELLIS_HOME: home, NO_COLOR: "1" });
  const made = spawnSync(process.execPath, [BIN, ...init, "--history", history], { cwd: dir, env, encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr);
  return { dir, home, history, env };
}
/** Starts one process of ours with the note; answers its output and what the process that opened the history noted. */
function start(p, args, { input = "", ...options } = {}) {
  const folder = tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-order-note-"))), report = join(folder, "note");
  const child = spawnSync(process.execPath, ["--import", pathToFileURL(NOTE).href, ...args], { cwd: p.dir, input, encoding: "utf8", timeout: 60_000,
    env: CALLS.env({ ...p.env, LOAD_ORDER: JSON.stringify({ report, history: p.history, ...options }) }) });
  assert.ifError(child.error);
  CALLS.settleSync(child.pid);
  const notes = readdirSync(folder).map((name) => JSON.parse(readFileSync(join(folder, name), "utf8"))).filter((note) => note.opened);
  assert.ok(notes.length >= 1, "a process opened the history: " + child.stderr);
  for (const note of notes) assert.ok(note.before > 100, "and had loaded core before: " + note.before + " files");
  return { child, after: [...new Set(notes.flatMap((note) => note.after))].sort(), applied: notes.reduce((n, note) => n + note.applied, 0) };
}
/** One host event; answers its reply too. */
function event(p, name, more, options) {
  const payload = { session_id: "s1", transcript_path: join(p.dir, "t.jsonl"), cwd: p.dir, permission_mode: "default", hook_event_name: name, ...more };
  if (process.platform !== "linux") { const r = start(p, [BIN, "claude-code", name], { ...options, input: JSON.stringify(payload) }); return { ...r, reply: r.child.stdout, code: r.child.status }; }
  const r = start(p, [DRIVER, JSON.stringify({ agent: "claude-code", event: name, payload, cwd: p.dir })], options), reply = JSON.parse(r.child.stdout);
  return { ...r, reply: reply.stdout, code: reply.exitCode };
}
const session = (p, options) => event(p, "SessionStart", { source: "startup" }, options);
const write = (p, options) => event(p, "PreToolUse", { tool_name: "Write", tool_input: { file_path: join(p.dir, "a.txt"), content: "x" }, tool_use_id: "toolu_1" }, options);
const refusals = (p) => readFileSync(p.history, "utf8").split('"REQUEST_REFUSED"').length - 1;
/** The kinds of line in this account's operator records. */
const lines = (p) => { let names = []; try { names = readdirSync(join(p.home, "operator-records")); } catch { return []; }
  return names.flatMap((n) => readFileSync(join(p.home, "operator-records", n), "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l).kind)); };

const check = (p, options) => start(p, [BIN, "check", "claude-code", "Write", "--dir", p.dir, "--json"], options);

test("a check loads no file of ours once the history is open", () => {
  const p = project(), r = check(p);
  assert.equal(JSON.parse(r.child.stdout).verdict, "deny", "it read the history and decided");
  assert.deepEqual(r.after, []);
});

test("a session start loads only the two briefing files once the history is open", () => {
  const p = project(), opened = session(p);
  assert.equal(opened.code, 0, opened.child.stderr);
  assert.match(opened.reply, /IronTrellis briefing for this session:/);
  assert.deepEqual(opened.after, BRIEFING);
  assert.equal(lines(p).filter((kind) => kind === "briefing-shown").length, 1);
});

test("a refused tool call that is recorded in the history loads no file of ours once the history is open", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const p = project();
  session(p);
  const refused = write(p);
  // Claude Code is refused with exit code 2 and the reason on stderr; stdout stays empty (protocols/claude-code.ts).
  assert.equal(refused.child.status, 2, "the call is blocked: " + refused.child.stderr);
  assert.equal(refused.child.stdout, "", "no decision on stdout, so no allow either");
  assert.match(refused.child.stderr, /IronTrellis · DENY: claude-code may not write files/);
  assert.equal(refusals(p), 1, "the refusal is in the history");
  assert.deepEqual(refused.after, []);
});

test("when a briefing file cannot be loaded, the agent gets the fixed sentence and no briefing-shown line is written", () => {
  for (const missing of BRIEFING) {
    const p = project(), r = session(p, { missing });
    assert.equal(r.code, 0, missing + ": " + r.child.stderr);
    assert.ok(r.reply.includes(NOT_BUILT), missing + ": " + r.reply);
    assert.doesNotMatch(r.reply, /IronTrellis briefing for this session:/, missing);
    assert.equal(lines(p).filter((kind) => kind === "briefing-shown").length, 0, missing);
  }
});

test("the note itself: a deciding file loaded after the history is opened is noticed and named", () => {
  const r = check(project(), { late: true });
  assert.equal(JSON.parse(r.child.stdout).verdict, "deny", "the check still decided");
  assert.equal(r.applied, 1, "one place was changed");
  assert.deepEqual(r.after, ["hooks/dist/route.js"]);
});
