// SPEC-HEAP-SELF-RAISE-05 T29 (SEC-HEAP-B-03): a hook session admission killed part way, standing in for the system's memory
// kill: after the key file is written and before the admission; after the fence's epoch event is appended and before the
// admission; and at the admission's own append, once complete without an answer and once incomplete. In every state no tool
// call is admitted on the strength of a key file alone; the admission lock the dead process left is reclaimed; a completed
// admission is recognized by the next session start and not written twice; an incomplete last record makes every reader refuse.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { frontIsOn } from "../bin/guard-events.mjs";
import { checkSessionOutcome } from "./support/step1-session-outcome.mjs";
import { macAccountEnvironment, macProjectHome, prepareMacProject } from "./support/step1-account.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";

const sessionFront = frontIsOn(["claude-code", "SessionStart"]);

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const CLI = resolve(fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)));
const PRELOAD = pathToFileURL(fileURLToPath(new URL("./support/heap-b-admission-kill-preload.mjs", import.meta.url))).href;
const RISK = "--i-understand-same-user-risk";
// LANE-ROWS-02 (19 Dec 2026), fixture only. On Linux and macOS at this head the launcher answers a host event only in the
// account form, for a project the account record names. On macOS the sandbox is therefore a private checkout account, made the
// way the step-1 harness makes one (support/step1-account.mjs; MR-560 (b), MR-567): the account home is a folder under the
// test's own root, bound in every hook process by the binding preload, and the project is published in that home's record.
// Needs the checkout runner (scripts/with-test-seams.mjs), as the binding does. No assertion below is changed. On Linux this
// tree has no account fixture (the binding is macOS only, and no real-install helper is in this tree), so the rows stay red
// there on the account premise until one exists (see LANE-ROWS-02-README.md).
// MR-570 (ii), 19 Dec 2026: no real-install slot path was added. By reading, none can be chosen on Linux without a ruling: a
// hook process under the test condition has no account home unless one is bound (support/seams-live.mjs ACCOUNT_START.home), and
// the binding is macOS only; a hook process without the condition must start with exactly PATH and LC_ALL (src/guard-entry.ts
// accountStartToken), so it carries none of this file's variables, gives no outcome receipt (seams-live.mjs), and puts its worker
// slots under the account's real .irontrellis (src/front.ts workersDir), which the run's guard counts as a changed real home
// (scripts/with-tmp-guard.mjs). The evidence and the options are in LANE-ROWS-03-README.md, section 4.
const MAC_ACCOUNT = process.platform === "darwin";
function sandbox() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-t29-")))), project = join(root, "project");
  // macOS: the private account home and its state folder (<home>/.irontrellis, which the publish step creates itself).
  const account = MAC_ACCOUNT ? { agent: "claude-code", root, dir: project, ...macProjectHome(root) } : undefined;
  const home = account === undefined ? join(root, "home") : account.user, state = account === undefined ? join(root, "state") : account.home;
  if (account === undefined) for (const d of [home, state, project]) mkdirSync(d, { recursive: true });
  else for (const d of [home, project]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const base = { ...homeEnv(home), IRONTRELLIS_HOME: state, PATH: dirname(process.execPath) + delimiter + "/usr/bin" + delimiter + "/bin", CLAUDE_PROJECT_DIR: project, NO_COLOR: "1" };
  // The hook's processes: on macOS with the condition, the runner's marker (passed on, never written here) and the binding preload.
  // LANE-ROWS-04 (19 Dec 2026), fixture only: on macOS they also get this run's TMPDIR. The binding preload accepts an account home
  // only under the process's own temporary directory (packages/core/test/support/seams-live.mjs testRoot: realpath of os.tmpdir()).
  // Without TMPDIR a child's os.tmpdir() is /tmp, the sandbox root is under this run's TMPDIR, so the preload threw before the
  // launcher loaded: every hook call here ended with exit 1 and wrote nothing (lane-mac-01, 0 of 4). The setup calls
  // (prepareMacProject) already carried TMPDIR, which is why the sandbox itself was built. No assertion is changed.
  const env = account === undefined ? base : macAccountEnvironment(account, { ...base, TMPDIR: tmpdir(), IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN, NODE_OPTIONS: "--conditions=irontrellis-test" });
  const run = (args, { stdin = "", node = [], extra = {} } = {}) => noHang(spawnSync(process.execPath, [...node, BIN, ...args], { cwd: project, input: stdin, encoding: "utf8", env: { ...env, ...extra }, timeout: HANG_MS }), "irontrellis-hook " + args.join(" ") + (node.length === 0 ? "" : " (node " + node.join(" ") + ")"));
  const initArgs = ["init", "--agent", "claude-code", RISK, "--allow", "write-file", "--expires", "+1d"];
  let history;
  if (account === undefined) {
    const init = run(initArgs);
    assert.equal(init.status, 0, init.stdout + init.stderr);
    history = resolve(project, JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8")).history);
  } else {
    // init (with an explicit history under the root) and the publish of the project in the private account; both fail named.
    history = prepareMacProject(account, BIN, initArgs);
    assert.equal(resolve(project, JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8")).history), history);
  }
  const start = (id, opts) => run(["claude-code", "SessionStart"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "SessionStart", source: "startup" }), ...opts });
  const end = (id) => run(["claude-code", "SessionEnd"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "SessionEnd", reason: "exit" }) });
  const write = (id) => run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ session_id: id, cwd: project, hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(project, "a.txt"), content: "x" }, tool_use_id: "toolu_" + id }) });
  const killed = (id, at) => {
    const log = join(root, "kill-" + id + ".log");
    const conditions = sessionFront ? ["--conditions=irontrellis-test"] : [];
    // Fable review A545-06 M3 (K3), A545-07 N5: a child started with the test condition also gets the runner's marker, passed on
    // from this run (never written here): without it the live seam modules refuse to load.
    const mark = process.env.IRONTRELLIS_TEST_RUN === undefined ? {} : { IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN };
    const observation = sessionFront ? { IRONTRELLIS_TEST_SESSION_OUTCOME: root, ...mark } : {};
    const r = start(id, { node: [...conditions, "--import", PRELOAD], extra: { ...observation, HEAPB_KILL_AT: at, HEAPB_KILL_LOG: log } });
    const result = { r, log: existsSync(log) ? readFileSync(log, "utf8") : "" };
    if (!sessionFront) return result;
    const receipt = JSON.parse(readFileSync(join(root, "outcome-" + r.pid + ".json"), "utf8"));
    const records = locks();
    assert.equal(records.length, 1, "one admission record identifies the writer before recovery (the front: exit " + r.status + ", " + JSON.stringify(r.stderr) + "; the kill marker: " + JSON.stringify(result.log) + "; the front's outcome receipt: " + JSON.stringify(receipt) + "; searched: " + lockRoots.join(", ") + ")");
    const writerPid = JSON.parse(readFileSync(records[0], "utf8")).pid;
    return { ...result, receipt, writerPid, at };
  };
  const count = (type, session) => readFileSync(history, "utf8").split("\n").filter((l) => l.includes('"type":"' + type + '"') && (session === undefined || l.includes('"' + session + '"'))).length;
  // LANE-ROWS-05 (19 Dec 2026), fixture only. The admission lock is a file beside the session key: <history>.sessions/<key>.json.admit.lock
  // (src/hook.ts admitSession, src/paths.ts sessionsDir). Before the account fixture the history was under the state folder, so a
  // walk of the state folder found the lock. On macOS the history is now <root>/history.jsonl (prepareMacProject passes --history),
  // outside the state folder (<account home>/.irontrellis), so the walk could never find a lock: lane-mac-04 counted 0 records in
  // all four rows although the front's reply (exit 1, HOOK_NO_ANSWER) is the one a killed worker gives. The search now also covers
  // the history's own sessions folder when the history is not under the state folder. No assertion is changed.
  const lockRoots = history.startsWith(state + sep) ? [state] : [state, history + ".sessions"];
  const locks = () => { const out = []; const walk = (d) => { if (!existsSync(d)) return; for (const n of readdirSync(d)) { const p = join(d, n); if (n.endsWith(".admit.lock")) out.push(p); else { try { if (readdirSync(p)) walk(p); } catch { /* a file */ } } } }; for (const d of lockRoots) walk(d); return out; };
  const status = () => spawnSync(process.execPath, [CLI, "status", "--history", history, "--json"], { encoding: "utf8", env: { ...env, IRONTRELLIS_HOOK_CONFIG: "" }, timeout: 60_000 }); // on macOS with the condition and the scratch account, as the hook's processes
  return { root, project, history, run, start, end, write, killed, count, locks, status };
}
const allowed = (r) => r.status === 0 && !/DENY/.test(r.stdout + r.stderr);
/**
 * On the split route, the front reports failure and its worker owns the admission record.
 * Require independent agreement on the worker identity and outcome. On direct POSIX keep SIGKILL. MR-464, Windows:
 * process.kill(pid, "SIGKILL") is TerminateProcess with exit code 1 and no signal (libuv), so the exit is 1 and the marker says
 * where it stopped (each test asserts the marker's text too).
 */
const assertKilled = (k) => {
  if (sessionFront) {
    checkSessionOutcome(k.r, k.receipt, k.writerPid, k.log);
    console.log("T29 outcome", JSON.stringify({ stage: k.at, frontCode: k.r.status, frontSignal: k.r.signal, ...k.receipt, writerPid: k.writerPid }));
    return;
  }
  if (process.platform !== "win32") { assert.equal(k.r.signal, "SIGKILL", k.r.stdout + k.r.stderr); return; }
  assert.equal(k.r.signal, null, k.r.stdout + k.r.stderr); assert.equal(k.r.status, 1, k.r.stdout + k.r.stderr);
  assert.notEqual(k.log, "", "the kill marker was written before the kill");
};

test("T29: killed after the key file is written, before the admission: no tool call on the key file alone; the lock is reclaimed; the next start admits once", { skip: LINUX_ACCOUNT_SKIP }, () => {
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

test("T29: killed after the fence's epoch event, before the admission: no tool call admitted; the next start admits once and does not fence twice", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = sandbox();
  const first = s.start("cc-a");
  assert.equal(first.status, 0, first.stdout + first.stderr);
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

test("T29: killed after its admission line was written in full, with no answer: the next start recognizes the admission and does not write it twice", { skip: LINUX_ACCOUNT_SKIP }, () => {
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

test("T29: killed half way through its admission line: every reader refuses the incomplete last record, never skips it", { skip: LINUX_ACCOUNT_SKIP }, () => {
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
