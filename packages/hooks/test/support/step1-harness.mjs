// TEST ONLY (item 17, step 1: STEP-1-DESIGN-02.md). The shared harness of the step-1 tests (test/step1-*.test.mjs): a project
// with its own homes, the hook run as a process the way a host runs it (asynchronous, timed), and the observations of
// support/step1-process-preload.mjs (which processes ran, which was the worker, what was held, how each ended).
//
// The race-safe wait (design section 6, "Existing expectations that change"): under L4 the front answers before the worker has
// written the record, so a test that reads the history, the spool or the operator lines right after a hook process exits must
// first wait until the call's processes have ended. `settle` / `settleSync` wait, with a named bound, until every process
// the preload saw under this folder has ended (the worker and the helper of L10 included). That is design-independent and at
// least as strong as "the route has no worker marker" (L8): the marker is removed by the worker as it ends.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "./spawn-guard.mjs";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { PROTOCOLS } from "../../dist/index.js";
import { tracked } from "./tmp.mjs";
import { homeEnv } from "./home-env.mjs";
import { macAccountEnvironment, macProjectHome, prepareMacProject } from "./step1-account.mjs";
import { completedBoundary, pairFor } from "./step1-observations.mjs";
import { realInstall } from "./step1-real-install.mjs";

export const BIN = resolve(fileURLToPath(new URL("../../bin/irontrellis-hook.mjs", import.meta.url)));
export const PRELOAD = resolve(fileURLToPath(new URL("./step1-process-preload.mjs", import.meta.url)));
export const RISK = "--i-understand-same-user-risk";
/** design 2.1: the installed timeouts (seconds) and the front's limits (four fifths of them, ms), per host and kind of event. */
export const INSTALLED_S = Object.freeze({
  "claude-code": Object.freeze({ tool: 30, start: 30, stop: 30, end: 10 }),
  codex: Object.freeze({ tool: 120, start: 30, stop: 30, end: 3 }),
  cursor: Object.freeze({ tool: 30, start: 30, stop: 30, end: 10 }),
});
export const LIMIT_MS = Object.freeze(Object.fromEntries(Object.entries(INSTALLED_S).map(([host, row]) => [host, Object.freeze(Object.fromEntries(Object.entries(row).map(([k, s]) => [k, s * 800])))])));
/** design 2.3 L2: the front's three reasons (HookError codes, S11). */
export const FRONT_CODES = Object.freeze(["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "HOOK_NO_ANSWER"]);
/**
 * How late after its limit (measured by this test from before the spawn, so a Node start is inside it) a front's answer may
 * come and still count as "by its limit" (L1). The design's stop rule for the load measurement is the limit plus 500 ms; the
 * test adds the front's own start.
 */
export const START_MARGIN_MS = 1_500;
/** The bound of every wait for processes to end: past it the test fails, named, instead of stalling the run. */
export const SETTLE_BOUND_MS = 180_000;

const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** NODE_OPTIONS with the preload added (the seams' --conditions flag kept). */
export function preloadOptions(base = process.env.NODE_OPTIONS ?? "") {
  const flag = `--import=${pathToFileURL(PRELOAD).href}`;
  const options = base.split(/\s+/).filter((o) => o !== "");
  return (options.includes(flag) ? options : [...options, flag]).join(" ");
}

/**
 * A project the hook guards: `init` with `allow` granted for a day, in a folder of its own with its own home, IronTrellis home
 * and observation folder (s1). Every hook process this project runs carries the preload.
 * macOS (MR-582 addendum 4: the path of 7b0573c2, as in the lane tree ab0ccc9c, put back beside the slots of MR-560): the
 * project gets a private checkout account home of its own (support/step1-account.mjs macProjectHome), `init` and the
 * publishing of the project in that account run in processes bound to it (prepareMacProject), and envOf binds every hook
 * process to it (macAccountEnvironment). This process binds no home. A slot selection is taken first; real installs refuse a
 * Mac account themselves (support/step1-real-install.mjs), so no Mac fixture is made beside one.
 */
export function newProject({ agent = "claude-code", allow = "run-shell,write-file", prefix = "s1h-", configure, failOpen = false, accountStateHome } = {}) {
  // accountStateHome (MR-586 round 6, b44653c0; macOS only): the account approves the project with THIS folder as its state home,
  // as an install does for an operator whose IRONTRELLIS_HOME names it (src/guard-account-publish.ts:264). The account record
  // stays in <account home>/.irontrellis/guard; p.home is unchanged. Elsewhere a test configures a state home with IRONTRELLIS_HOME.
  // MR-586 AC-05: what a test needs in the project file goes in HERE, before the account approves the project (macOS). The
  // account approves the file's bytes, so a file edited after newProject is refused at the next host event ("could not verify
  // this project's hook configuration"). `configure(config)` returns the content to write; `failOpen` sets failOpen true in
  // the file and has the approval record fail-open (the stand-in for "install --fail-open" in the operator's own terminal).
  // Elsewhere the same edit is made right after init, where the tests made it themselves. With neither option: unchanged.
  const reconfigure = configure === undefined && failOpen !== true ? undefined : (c) => { const next = configure === undefined ? c : configure(c); return failOpen === true ? { ...next, failOpen: true } : next; };
  const rewrite = (q) => { const path = join(q.dir, "irontrellis-hook.json"); writeFileSync(path, JSON.stringify(reconfigure(JSON.parse(readFileSync(path, "utf8"))))); q.config = JSON.parse(readFileSync(path, "utf8")); return q; };
  if (SLOTS !== undefined) { const q = slotProject({ agent, allow, prefix }); return reconfigure === undefined ? q : rewrite(q); }
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  const mac = process.platform === "darwin";
  const homes = mac ? macProjectHome(root) : { home: join(root, "ith"), user: join(root, "u") };
  const p = { agent, root, dir: join(root, "app"), ...homes, s1: join(root, "s1") };
  for (const d of [p.dir, p.user, p.s1]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const init = ["init", "--agent", agent, "--allow", allow, "--expires", "+1d", RISK];
  let history;
  if (mac) history = prepareMacProject(p, BIN, init, { configure: reconfigure, failOpen: failOpen === true, captured: accountStateHome === undefined ? {} : { IRONTRELLIS_HOME: accountStateHome } });
  else {
    const r = runSync(p, init);
    assert.equal(r.code, 0, `init (${agent}): ${r.stdout}${r.stderr}`);
    if (reconfigure !== undefined) rewrite(p);
  }
  p.config = JSON.parse(readFileSync(join(p.dir, "irontrellis-hook.json"), "utf8"));
  p.history = resolve(p.dir, p.config.history);
  if (mac) assert.equal(p.history, history);
  return p;
}

/**
 * MR-560 (a), a disposable account only (support/step1-real-install.mjs has the rule and the reasons): with STEP1_PROJECT_DIR
 * (a folder of prepared slots) and STEP1_REAL_INSTALL_HOME (this account's own home), a project is not made by `init` here:
 * it is the prepared, really installed slot for its host and grant, put back to the copy made right after its install. The
 * account record admits it; no check of the guard is replaced. The observation folder and the HOME given to hook processes
 * stay folders of the test's own. A slot is used by one case at a time: the earlier user's processes must have ended.
 * With either variable unset, nothing here runs and `newProject` is what it was.
 */
const SLOTS = (() => {
  const base = process.env.STEP1_PROJECT_DIR;
  if (base === undefined || base === "") return undefined;
  const real = realInstall();
  if (real === undefined) throw new Error("STEP1_PROJECT_DIR needs STEP1_REAL_INSTALL_HOME (this account's own home: the statement that the whole account is disposable)");
  return { base: realpathSync(base), real, live: new Map() };
})();
function slotProject({ agent, allow, prefix }) {
  const at = SLOTS.real.slotAt(SLOTS.base, agent, allow);
  const earlier = SLOTS.live.get(at.root);
  if (earlier !== undefined) settleSync(earlier, 60_000);
  const slot = SLOTS.real.useSlot(SLOTS.base, agent, allow);
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  const p = { agent, root, dir: slot.dir, home: slot.home, user: join(root, "u"), s1: join(root, "s1"), slot: slot.root };
  for (const d of [p.user, p.s1]) mkdirSync(d, { recursive: true, mode: 0o700 });
  p.config = JSON.parse(readFileSync(join(p.dir, "irontrellis-hook.json"), "utf8"));
  p.history = resolve(p.dir, p.config.history);
  SLOTS.live.set(at.root, p);
  return p;
}

/** The environment of a hook process of `p` (its homes, the preload, the observation folder), plus `extra`. */
export function envOf(p, extra = {}) {
  const env = { ...process.env, NO_COLOR: "1", ...homeEnv(p.user), IRONTRELLIS_HOME: p.home, NODE_OPTIONS: preloadOptions(), STEP1_DIR: p.s1, STEP1_HOST_PID: String(process.pid), STEP1_HOLD_PATH: p.history ?? "", ...extra };
  return process.platform === "darwin" && p.slot === undefined ? macAccountEnvironment(p, env) : env;
}

/** One command of the launcher, synchronously (init, a call that must finish before the next step), then the race-safe wait. */
export function runSync(p, args, { stdin = "", env = {} } = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: p.dir, input: stdin, encoding: "utf8", env: envOf(p, env), timeout: 120_000 });
  assert.notEqual(r.error?.code, "ETIMEDOUT", `irontrellis-hook ${args.join(" ")} hung past 120 s`);
  settleSync(p);
  return { code: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr };
}

/**
 * A hook event run as a host runs it: asynchronously, the payload on standard input, timed from before the spawn. `stdio`
 * adds descriptors after 0, 1, 2 (S26: a parent that leaves further descriptors open). The handle's `done` resolves with
 * {code, signal, stdout, stderr, exitMs, outputEndMs, firstOutputMs, closeMs} (milliseconds after the spawn; closeMs: the child's close; firstOutputMs: the first byte on
 * standard output or error). With `clock` (plan 07 section 5.2, MR-531 B): P, process.hrtime.bigint() immediately before the
 * direct spawn (after t0, never in its place), and E on the same clock at the exit callback (after exitMs), in done.clock {P, E,
 * parentPid, childPid} as canonical decimal strings.
 */
export function startHook(p, agent, event, payload, { env = {}, extraFds = 0, args = [], clock = false } = {}) {
  const t0 = performance.now();
  const options = { cwd: p.dir, env: envOf(p, env), stdio: ["pipe", "pipe", "pipe", ...Array.from({ length: extraFds }, () => "pipe")] };
  const P = clock ? process.hrtime.bigint() : undefined;
  const child = spawn(process.execPath, [BIN, agent, event, ...args], options);
  let stdout = "", stderr = "", outputEndMs, firstOutputMs;
  child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => { firstOutputMs ??= performance.now() - t0; stdout += d; });
  child.stderr.on("data", (d) => { firstOutputMs ??= performance.now() - t0; stderr += d; });
  const outputEnd = new Promise((done) => child.stdout.on("end", () => { outputEndMs = performance.now() - t0; done(); }));
  let E;
  const exited = new Promise((done) => child.on("exit", (code, signal) => { const exitMs = performance.now() - t0; if (clock) E = process.hrtime.bigint(); done({ code, signal, exitMs }); }));
  child.stdin.on("error", () => { /* the front may answer before it read everything */ });
  child.stdin.end(typeof payload === "string" ? payload : JSON.stringify(payload));
  // G7 (Astra's plan-06 review, item 3): the parent's actual close (every stream of the child closed), kept apart from its exit and its answer.
  let closeMs;
  const closed = new Promise((ok) => child.on("close", () => { closeMs = performance.now() - t0; ok(); }));
  const done = Promise.all([exited, outputEnd, closed]).then(([e]) => ({ ...e, stdout, stderr, outputEndMs, firstOutputMs, closeMs, ...(clock ? { clock: { P: String(P), E: String(E), parentPid: process.pid, childPid: child.pid } } : {}) }));
  const outputEnded = outputEnd.then(() => ({ outputEndMs, stdout }));
  return { child, t0, done, outputEnded, pid: child.pid };
}

/** The hook's answer if it came within `ms` of the spawn, else undefined (the call goes on). */
export async function answerWithin(handle, ms) {
  const left = ms - (performance.now() - handle.t0);
  return Promise.race([handle.done, sleep(Math.max(0, left)).then(() => undefined)]);
}

/** Every process the preload saw for `p`: {pid, ppid, argv, worker, startedAt, ended?: {code, at}}. */
export function processes(p) {
  const folder = join(p.s1, "proc");
  if (!existsSync(folder)) return [];
  const out = [];
  for (const name of readdirSync(folder)) {
    if (!name.endsWith(".json")) continue;
    let info;
    try { info = JSON.parse(readFileSync(join(folder, name), "utf8")); } catch { continue; }
    const endedPath = join(folder, `${info.pid}.ended`);
    if (existsSync(endedPath)) { try { info.ended = JSON.parse(readFileSync(endedPath, "utf8")); } catch { info.ended = { code: null }; } }
    out.push(info);
  }
  return out.sort((a, b) => a.startedAt - b.startedAt);
}
export const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error?.code === "EPERM"; } };
const running = (p) => processes(p).filter((x) => x.ended === undefined && alive(x.pid));
// A successful synchronous setup has settled. Keep its completed records for diagnostics,
// but do not count them as part of the following calls. Settlement always sees every row.
const setupBoundary = new WeakMap();
function afterSetup(p) {
  const all = processes(p), select = setupBoundary.get(p);
  return select ? select(all) : all;
}
export const measuredWorkers = (p) => afterSetup(p).filter((x) => x.worker);
export const callPair = (p, handle) => pairFor(afterSetup(p), handle.pid);
/** The processes that carried the worker word (design 2.2). */
export const workers = (p) => processes(p).filter((x) => x.worker);
/** The fronts: the hook processes this test started itself (on today's build, the one hook process of each call). */
export const fronts = (p) => processes(p).filter((x) => x.front);
/** -04 L8: the slots of a route, `<state home>/run/workers/<route>/slot-<n>.json` (the state home is IRONTRELLIS_HOME here). */
export const WORKERS_DIR = (p) => join(p.home, "run", "workers");
export function slots(p) {
  const root = WORKERS_DIR(p), out = [];
  if (!existsSync(root)) return out;
  for (const route of readdirSync(root)) {
    let names = [];
    try { names = readdirSync(join(root, route)); } catch { continue; }
    for (const n of names) {
      if (!/^slot-\d+\.json$/.test(n)) continue;
      const path = join(root, route, n);
      let text = "";
      try { text = readFileSync(path, "utf8"); } catch { continue; }
      let json; try { json = JSON.parse(text); } catch { json = undefined; }
      out.push({ route, name: n, index: Number(n.slice(5, -5)), path, text, json });
    }
  }
  return out;
}
/** -04 2.1: the guard-events.mjs module (the table, the combinations, RECORDING_ALLOWANCE_MS, WORKERS_PER_ROUTE). */
export const GUARD_EVENTS_MODULE = new URL("../../bin/guard-events.mjs", import.meta.url).href;
export async function workersPerRoute() { const m = await import(GUARD_EVENTS_MODULE); return m.WORKERS_PER_ROUTE; }
/** What the preload holds now or held: [{pid, what, worker, at}]. */
export function held(p) {
  if (!existsSync(p.s1)) return [];
  // A note being written at this moment reads as part of a line: it is left for the next look.
  return readdirSync(p.s1).filter((n) => n.startsWith("held.")).flatMap((n) => { try { return [{ pid: Number(n.slice(5)), ...JSON.parse(readFileSync(join(p.s1, n), "utf8")) }]; } catch { return []; } });
}
export async function waitHeld(p, boundMs = 30_000, what = "a hold") {
  const until = performance.now() + boundMs;
  while (performance.now() < until) { const h = held(p); if (h.length > 0) return h; await sleep(20); }
  assert.fail(`no process reached ${what} within ${boundMs / 1000} s`);
}
/** Lets every held process go on. */
export const release = (p) => { if (existsSync(p.s1)) writeFileSync(join(p.s1, "release"), String(Date.now())); };
/** Holds again (the next hold of a new process waits for a new release). */
export const unrelease = (p) => { for (const n of existsSync(p.s1) ? readdirSync(p.s1) : []) if (n === "release" || n.startsWith("held.") || n.startsWith("released.")) rmSync(join(p.s1, n), { force: true }); };

/** The race-safe wait: every process this project's calls started has ended (bounded, named). */
export async function settle(p, boundMs = SETTLE_BOUND_MS) {
  // A detached process a call starts last (the helper of L10) shows up a moment after its front has left: the wait ends only
  // after the processes have been gone for half a second.
  const until = performance.now() + boundMs;
  let quietSince;
  while (performance.now() < until) {
    if (running(p).length === 0) { quietSince ??= performance.now(); if (performance.now() - quietSince >= 500) return; } else quietSince = undefined;
    await sleep(25);
  }
  assert.fail(`the race-safe wait: hook processes still running after ${boundMs / 1000} s: ${JSON.stringify(running(p).map((x) => [x.pid, x.argv]))}`);
}
export function settleSync(p, boundMs = SETTLE_BOUND_MS) {
  const until = performance.now() + boundMs;
  let quietSince;
  while (performance.now() < until) {
    if (running(p).length === 0) { quietSince ??= performance.now(); if (performance.now() - quietSince >= 500) return; } else quietSince = undefined;
    sleepSync(25);
  }
  assert.fail(`the race-safe wait: hook processes still running after ${boundMs / 1000} s: ${JSON.stringify(running(p).map((x) => [x.pid, x.argv]))}`);
}
/** Release, then the race-safe wait: every test's finally, so no worker outlives its test's folder. */
export async function releaseAndSettle(p) { release(p); await settle(p); }

// ---------------------------------------------------------------- the history and the operator lines
export function eventsOf(history) {
  const s = openHistoryStore(history, { inspect: true, witness: false });
  try { return s.state().events; } finally { s.close(); }
}
export const typesOf = (history) => eventsOf(history).map((e) => e.type);
/** Every line of every file in `p`'s operator-record store (Core's writer, f25), flattened: the body's fields, then kind, scope, id, historyPath (the scope's history). */
export function operatorLines(p) {
  const folder = join(p.home, "operator-records");
  if (!existsSync(folder)) return [];
  const out = [];
  for (const name of readdirSync(folder).sort()) {
    let text = "";
    try { text = readFileSync(join(folder, name), "utf8"); } catch { continue; }
    for (const l of text.split("\n")) if (l.trim() !== "") { const x = JSON.parse(l); out.push({ ...(x.body ?? {}), kind: x.kind, scope: x.scope, id: x.id, historyPath: x.scope?.history, raw: x }); }
  }
  return out;
}
/** Every file under `dirs` (relative name -> size), the observation folder excluded: what a call wrote. */
export function tree(p, dirs = [p.home, p.dir]) {
  const out = {};
  const walk = (base, at) => {
    let names = [];
    try { names = readdirSync(at); } catch { return; }
    for (const n of names) {
      const path = join(at, n);
      let st;
      try { st = statSync(path); } catch { continue; }
      if (st.isDirectory()) walk(base, path); else out[relative(base, path) + "@" + base.slice(-4)] = st.size;
    }
  };
  for (const d of dirs) walk(d, d);
  return out;
}

// ---------------------------------------------------------------- the hosts' events and reply forms
let toolIds = 0;
export const events = {
  "claude-code": {
    start: (p, s = "s1") => ({ session_id: s, transcript_path: `${p.dir}/.claude/t.jsonl`, cwd: p.dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" }),
    tool: (p, tool_name, tool_input, s = "s1") => ({ session_id: s, transcript_path: `${p.dir}/.claude/t.jsonl`, cwd: p.dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: `toolu_s1_${(toolIds += 1)}` }),
    end: (p, s = "s1") => ({ session_id: s, transcript_path: `${p.dir}/.claude/t.jsonl`, cwd: p.dir, permission_mode: "default", hook_event_name: "SessionEnd", reason: "prompt_input_exit" }),
  },
  codex: {
    start: (p, s = "thr_s1") => ({ session_id: s, transcript_path: `${p.dir}/.codex/r.jsonl`, cwd: p.dir, hook_event_name: "SessionStart", model: "gpt-5-codex", source: "startup" }),
    tool: (p, tool_name, tool_input, s = "thr_s1") => ({ session_id: s, transcript_path: `${p.dir}/.codex/r.jsonl`, cwd: p.dir, hook_event_name: "PreToolUse", model: "gpt-5-codex", permission_mode: "default", turn_id: "turn_1", tool_name, tool_input, tool_use_id: `call_s1_${(toolIds += 1)}` }),
  },
  cursor: {
    base: (p, hook_event_name) => ({ conversation_id: "conv-s1", generation_id: "gen-1", model: "claude-sonnet", hook_event_name, cursor_version: "2.3", workspace_roots: [p.dir], user_email: null, transcript_path: null }),
    start: (p) => ({ ...events.cursor.base(p, "sessionStart"), session_id: "conv-s1", is_background_agent: false, composer_mode: "agent" }),
    beforeShellExecution: (p) => ({ ...events.cursor.base(p, "beforeShellExecution"), command: "ls", cwd: p.dir }),
    beforeMCPExecution: (p) => ({ ...events.cursor.base(p, "beforeMCPExecution"), tool_name: "create_issue", tool_input: {}, mcp_server_name: "github", command: "npx server" }),
    preToolUse: (p) => ({ ...events.cursor.base(p, "preToolUse"), tool_name: "Shell", tool_input: { command: "ls" }, tool_use_id: `tu-s1-${(toolIds += 1)}`, cwd: p.dir }),
  },
};
/** The session start each host sends first (synchronously, before a tool call). */
export function startSession(p, agent = p.agent) {
  const name = { "claude-code": "SessionStart", codex: "SessionStart", cursor: "sessionStart" }[agent];
  const r = runSync(p, [agent, name], { stdin: JSON.stringify(events[agent].start(p)) });
  assert.equal(r.code, 0, `${agent} ${name}: ${r.stdout}${r.stderr}`);
  setupBoundary.set(p, completedBoundary(processes(p)));
  return r;
}
/** A reply as cli.ts emits it: a non-empty stderr ends with a newline. */
export const emitted = (reply) => ({ stdout: reply.stdout, stderr: reply.stderr === "" || reply.stderr.endsWith("\n") ? reply.stderr : `${reply.stderr}\n`, code: reply.exitCode });
/** The front's message in a reply: its standard error without the Claude Code lead and the final newline. */
export const messageOf = (agent, r) => { let m = r.stderr.endsWith("\n") ? r.stderr.slice(0, -1) : r.stderr; if (agent === "claude-code" && m.startsWith("\n")) m = m.slice(1); return m; };
/** S3: the reply equals what the host's own reply code gives for a blocking error with the same message. */
export function assertHostBlockingForm(agent, r, what) {
  const m = messageOf(agent, r);
  assert.deepEqual({ stdout: r.stdout, stderr: r.stderr, code: r.code }, emitted(PROTOCOLS[agent].replyError(m, true)), `${what}: the host's own blocking form (S3)`);
}
/** The front's reason named in a reply, or undefined. */
export const frontReason = (r) => FRONT_CODES.find((c) => `${r.stdout}${r.stderr}`.includes(c));
/** Fails, named, when no process carried the worker word: the hook still runs as one process (design 2.1, 2.2). */
export function assertWorkerStarted(p, what) {
  const seen = afterSetup(p);
  assert.ok(seen.some((x) => x.worker), `${what}: no process carried the worker word --worker=<front pid>.<nonce> (design 2.1, 2.2): the hook still runs as one process. Seen: ${JSON.stringify(seen.map((x) => x.argv))}`);
}
/** The ordinary answer of a granted call in each host's form (a defer for Claude Code and Codex, an allow for Cursor). */
export const isAllowed = (agent, r) => r.code === 0 && frontReason(r) === undefined && (agent === "cursor" ? /"permission":"allow"/.test(r.stdout) : !/"permissionDecision":"deny"/.test(r.stdout));
