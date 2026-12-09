// f25 (SPEC-F25-02 with ERRATUM-01): the hook's part. Section 6 (P2, P3): every deny and failure reply of the guard leaves
// exactly one line in the operator-record store (a fail-open line where failOpen lets the call through), written after the
// reply, which stays byte-identical; section 10 (G1 to G7): the agent's SessionStart paragraph and its briefing-shown line.
// Spec tests 22, 23, 29, 52, 53, 54 and the hook rows of 27 and 30. Every test runs the built hook in a child with
// IRONTRELLIS_HOME in a temporary folder (regression item 2); every contrast is a source mutant (support/f25-mutants.mjs)
// applied in the child, each fragment matched once and reported applied, and it fails on an output byte, a line or a count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createLocalDomain, createLocalOwner, openHistoryStore, openLocalOwner, TRELLIS_FORMAT } from "@ramex-labs/irontrellis";
const { buildBriefing } = await (await import("@ramex-labs/irontrellis/internal-operator")).loadBriefingModule();
import { effectiveAccount } from "@ramex-labs/irontrellis/internal-operator";
import { ensureAgent, loadConfigFile } from "../dist/index.js";
import { MUTANTS } from "./support/f25-mutants.mjs";
import { removeTree, tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("@ramex-labs/irontrellis/internal-format1"); // A-185.3: older formats are test tooling
const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const MUTANT_HOOK = fileURLToPath(new URL("./support/f25-mutant-hook.mjs", import.meta.url));
const DRIVER = fileURLToPath(new URL("./support/f25-hook-driver.mjs", import.meta.url));
const RISK = "--i-understand-same-user-risk";
const POSIX = process.platform !== "win32";
const ROOT = typeof process.getuid === "function" && process.getuid() === 0;
const REPORTS = tracked(mkdtempSync(join(tmpdir(), "f25h-reports-")));
const G5 = (cause) => "IronTrellis: the session briefing could not be built (" + cause + ").";
const PARAGRAPH = "IronTrellis briefing for this session:";
const RENDERS = "file:" + "$" + "{file_path}"; // a resource template that renders tool input (A-42)
/** SPEC-F25-02 section 17: these are Linux tests (POSIX modes, the hook's Linux replies); elsewhere a named skip, never a pass. */
const LINUX = { skip: process.platform === "linux" ? false : "owed: the f25 hook tests are Linux tests (SPEC-F25-02 section 17); not run on " + process.platform };

// ---------------------------------------------------------------- running the hook
let seq = 0;
/** One child: the hook binary (or the driver), optionally under a mutant whose every fragment must be reported applied. */
function run(p, args, { stdin = "", mutant, seams, env = {}, cwd, script = BIN } = {}) {
  const report = mutant === undefined ? undefined : join(REPORTS, "report-" + (++seq) + ".json");
  const r = spawnSync(process.execPath, [...(mutant === undefined ? [] : ["--import", pathToFileURL(MUTANT_HOOK).href]), script, ...args], {
    cwd: cwd ?? p.dir, input: stdin, encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: p.home, ...(seams === undefined ? {} : { IRONTRELLIS_TEST_F25: JSON.stringify(seams) }),
      ...(mutant === undefined ? {} : { IT_F25_MUTANT: mutant, IT_F25_MUTANT_REPORT: report }), ...env },
    timeout: HANG_MS,
  });
  noHang(r, script + " " + args.join(" ") + (mutant === undefined ? "" : " (mutant " + mutant + ")"));
  if (mutant !== undefined) {
    assert.ok(existsSync(report), "mutant " + mutant + ": the child reported (stderr: " + r.stderr.slice(0, 400) + ")");
    const got = JSON.parse(readFileSync(report, "utf8"));
    assert.deepEqual([...got.applied].sort(), MUTANTS[mutant].map((_, i) => mutant + "#" + i).sort(), "mutant " + mutant + ": every fragment applied exactly once");
  }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}
const hook = (p, agent, event, payload, options = {}) => run(p, [agent, event], { ...options, stdin: typeof payload === "string" ? payload : JSON.stringify(payload) });
/** The in-process driver (support/f25-hook-driver.mjs): the reply as the hook would write it. */
function drive(p, input, options = {}) {
  const r = run(p, [JSON.stringify({ cwd: p.dir, ...input })], { ...options, script: DRIVER });
  assert.equal(r.code, 0, r.stderr);
  const reply = JSON.parse(r.stdout);
  return { code: reply.exitCode, stdout: reply.stdout, stderr: reply.stderr };
}
const sameReply = (a, b, what) => { assert.equal(a.stdout, b.stdout, what + ": stdout"); assert.equal(a.stderr, b.stderr, what + ": stderr"); assert.equal(a.code, b.code, what + ": exit"); };

// ---------------------------------------------------------------- projects, the store, snapshots
const configOf = (p) => JSON.parse(readFileSync(join(p.dir, "irontrellis-hook.json"), "utf8"));
const historyOf = (p) => resolve(p.dir, configOf(p).history);
const setConfig = (p, patch) => writeFileSync(join(p.dir, "irontrellis-hook.json"), JSON.stringify({ ...configOf(p), ...patch }));
const eventsOf = (history) => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
const refusedIn = (history) => eventsOf(history).filter((e) => e.type === "REQUEST_REFUSED").length;
function project({ agent = "claude-code", allow = "run-shell" } = {}) {
  const p = { agent, home: tracked(mkdtempSync(join(tmpdir(), "f25h-home-"))), dir: realpathSync(tracked(mkdtempSync(join(tmpdir(), "f25h-proj-")))) };
  const r = run(p, ["init", "--agent", agent, "--allow", allow, "--expires", "+1d", RISK]);
  assert.equal(r.code, 0, r.stderr);
  return p;
}
/** Every line of every file in this home's per-account store. */
function lines(p) {
  const folder = join(p.home, "operator-records");
  if (!existsSync(folder)) return [];
  const out = [];
  for (const name of readdirSync(folder).sort()) {
    let text = "";
    try { text = readFileSync(join(folder, name), "utf8"); } catch { continue; }
    for (const l of text.split("\n")) if (l.trim() !== "") out.push(JSON.parse(l));
  }
  return out;
}
const cacheOf = (p) => { try { return JSON.parse(readFileSync(join(p.home, "operator-state.json"), "utf8")); } catch { return {}; } };
/** A copy of a folder with its modes (the store and the hook's state folders must stay owner-only). */
function copyTree(from, to) {
  const st = lstatSync(from);
  if (st.isSymbolicLink()) { symlinkSync(readlinkSync(from), to); return; }
  if (st.isDirectory()) { mkdirSync(to); for (const n of readdirSync(from)) copyTree(join(from, n), join(to, n)); chmodSync(to, st.mode & 0o7777); return; }
  copyFileSync(from, to); chmodSync(to, st.mode & 0o7777);
}
/** The account's store made unwritable (its files 0400, its folder 0500); the function returned makes it writable again. */
function lockStore(p) {
  const folder = join(p.home, "operator-records");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  const files = readdirSync(folder).map((n) => join(folder, n));
  for (const f of files) chmodSync(f, 0o400);
  chmodSync(folder, 0o500);
  return () => { chmodSync(folder, 0o700); for (const f of files) chmodSync(f, 0o600); };
}
/** The project's home and folder as they are now; the function returned puts them back. */
function snapshot(p) {
  const at = tracked(mkdtempSync(join(tmpdir(), "f25h-snap-")));
  copyTree(p.home, join(at, "home")); copyTree(p.dir, join(at, "dir"));
  return () => { removeTree(p.home); removeTree(p.dir); copyTree(join(at, "home"), p.home); copyTree(join(at, "dir"), p.dir); };
}
/** The same step from the same state twice: under the base mutant, then (state restored) as built. */
function twin(p, step, base = "no-hook-lines") {
  const restore = snapshot(p);
  const before = lines(p).length;
  const b = step(base);
  const baseAdded = lines(p).slice(before);
  restore();
  const r = step(undefined);
  return { base: b, real: r, baseAdded, added: lines(p).slice(before) };
}

// ---------------------------------------------------------------- host events
const ev = {
  "claude-code": {
    start: (p, s) => ({ session_id: s, transcript_path: p.dir + "/.claude/t.jsonl", cwd: p.dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" }),
    tool: (p, tool, input, s = "s1", id = "toolu_" + randomBytes(4).toString("hex"), cwd = p.dir) => ({ session_id: s, transcript_path: p.dir + "/.claude/t.jsonl", cwd, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, tool_use_id: id }),
    end: (p, s) => ({ session_id: s, transcript_path: p.dir + "/.claude/t.jsonl", cwd: p.dir, permission_mode: "default", hook_event_name: "SessionEnd", reason: "prompt_input_exit" }),
    events: ["SessionStart", "PreToolUse", "SessionEnd"], context: (j) => j.hookSpecificOutput.additionalContext,
    withContext: (j, c) => ({ ...j, hookSpecificOutput: { ...j.hookSpecificOutput, additionalContext: c } }),
  },
  codex: {
    start: (p, s) => ({ session_id: s, transcript_path: p.dir + "/.codex/r.jsonl", cwd: p.dir, hook_event_name: "SessionStart", model: "gpt-5-codex", source: "startup" }),
    end: (p, s) => ({ session_id: s, transcript_path: p.dir + "/.codex/r.jsonl", cwd: p.dir, hook_event_name: "SessionEnd", reason: "other" }),
    events: ["SessionStart", "PreToolUse", "SessionEnd"], context: (j) => j.hookSpecificOutput.additionalContext,
    withContext: (j, c) => ({ ...j, hookSpecificOutput: { ...j.hookSpecificOutput, additionalContext: c } }),
  },
  cursor: {
    start: (p, s) => ({ conversation_id: s, generation_id: "gen-1", model: "claude-sonnet", hook_event_name: "sessionStart", cursor_version: "2.3", workspace_roots: [p.dir], user_email: null, transcript_path: null, session_id: s, is_background_agent: false, composer_mode: "agent" }),
    end: (p, s) => ({ conversation_id: s, generation_id: "gen-1", model: "claude-sonnet", hook_event_name: "sessionEnd", cursor_version: "2.3", workspace_roots: [p.dir], user_email: null, transcript_path: null, session_id: s, reason: "completed", duration_ms: 1200, is_background_agent: false, final_status: "completed" }),
    events: ["sessionStart", "preToolUse", "sessionEnd"], context: (j) => j.additional_context,
    withContext: (j, c) => ({ ...j, additional_context: c }),
  },
};
const start = (p, s, options) => hook(p, p.agent, ev[p.agent].events[0], ev[p.agent].start(p, s), options);
const end = (p, s, options) => hook(p, p.agent, ev[p.agent].events[2], ev[p.agent].end(p, s), options);
const toolCall = (p, tool, input, options = {}) => hook(p, "claude-code", "PreToolUse", ev["claude-code"].tool(p, tool, input, options.session, options.id, options.eventCwd), options);
/** The one line a step added, checked against what the refusal showed (a key given as undefined must be absent). */
function oneLine(added, want, what) {
  assert.equal(added.length, 1, what + ": exactly one line (" + JSON.stringify(added) + ")");
  const l = added[0];
  assert.equal(l.version, "irontrellis-operator-record/1");
  assert.equal(l.surface, "irontrellis-hook", what);
  for (const [k, v] of Object.entries(want)) assert.deepEqual(k === "kind" ? l.kind : k === "scope" ? l.scope : l.body[k], v, what + ": " + k);
  return l;
}

// ---------------------------------------------------------------- test 22
test("f25 test 22: one line per hook refusal class (P3), written after a byte-identical reply; a grant denial the history recorded leaves none, a spooled one names its refusal id; contrasts: the base (no line) and writer-before-verdict", LINUX, async (t) => {
  const p = project();
  setConfig(p, { policy: { ...configOf(p).policy, unmapped: "deny" } });
  assert.equal(start(p, "s1").code, 0);
  const history = historyOf(p), historyId = configOf(p).historyId;
  const scope = { history: realpathSync(history), historyId };
  const empty = realpathSync(tracked(mkdtempSync(join(tmpdir(), "f25h-noconfig-"))));
  const agentScoped = (code, klass, extra = {}) => ({ kind: "refusal", scope, operation: "tool", code, class: klass, effect: "none", agentId: "claude-code", ...extra });
  const cases = [
    ["protective", (m) => toolCall(p, "Bash", { command: "cat " + history + ".owner-key.json" }, { mutant: m, id: "toolu_22a" }), agentScoped("PROTECTED_PATH", "protective")],
    ["malformed-input", (m) => hook(p, "claude-code", "PreToolUse", { session_id: "s1", cwd: p.dir, hook_event_name: "PreToolUse" }, { mutant: m }),
      { kind: "refusal", scope: {}, operation: "tool", code: "HOOK_INPUT_INVALID", class: "malformed-input", effect: "none", agentId: undefined, hostSession: undefined }],
    ["config-route", (m) => toolCall(p, "Bash", { command: "ls" }, { mutant: m, cwd: empty, eventCwd: empty, id: "toolu_22b" }),
      { kind: "refusal", scope: {}, operation: "tool", code: "CONFIG_INVALID", class: "config-route", effect: "none", agentId: undefined }],
    ["session", (m) => toolCall(p, "Write", { file_path: join(p.dir, "a.txt"), content: "x" }, { mutant: m, session: "ghost", id: "toolu_22c" }), agentScoped("SESSION_NOT_FOUND", "session")],
    ["unmapped", (m) => toolCall(p, "Deploy", { target: "prod" }, { mutant: m, id: "toolu_22d" }), agentScoped("UNMAPPED", "unmapped")],
    ["protection-failed", (m) => drive(p, { scenario: "protection-failed", agent: "claude-code", event: "PreToolUse", payload: ev["claude-code"].tool(p, "Bash", { command: "ls" }, "s1", "toolu_22e") }, { mutant: m }),
      agentScoped("PROTECTION_FAILED", "protection-failed")],
  ];
  for (const [label, step, want] of cases) {
    const { base, real, baseAdded, added } = twin(p, step);
    sameReply(real, base, label + ": the reply's bytes equal the base's");
    assert.equal(baseAdded.length, 0, label + ": contrast (base): no line");
    const l = oneLine(added, want, label);
    if (want.agentId !== undefined) assert.match(l.body.hostSession, /^[0-9a-f]{16}$/, label + ": hostSession is 16 hex digits of a hash");
    if (label === "session") { assert.equal(typeof l.body.refusalId, "string", "the connector recorded it: its id names it (P5)"); assert.equal(l.body.historyRecord, undefined); }
  }
  // grant, recorded by the history: no line.
  const refusedBefore = refusedIn(history), n = lines(p).length;
  const granted = toolCall(p, "Write", { file_path: join(p.dir, "b.txt"), content: "x" }, { id: "toolu_22f" });
  assert.equal(granted.code, 2, granted.stderr);
  assert.match(granted.stderr, /ACTION_NOT_ALLOWED/);
  assert.equal(refusedIn(history), refusedBefore + 1, "the history recorded the grant denial");
  assert.equal(lines(p).length, n, "a denial the grants decided and the history recorded leaves no line");
  // grant, past its budget (seam: the signature waits 600 ms): spooled; the line names the spooled refusal id. A project of its
  // own, so that no earlier refusal of the same request coalesces with it (A-23.1).
  {
    const q = project();
    assert.equal(start(q, "s1").code, 0);
    const spool = historyOf(q) + ".refusals.spool";
    const spooled = twin(q, (m) => {
      const r = drive(q, { scenario: "spool", agent: "claude-code", event: "PreToolUse", payload: ev["claude-code"].tool(q, "Write", { file_path: join(q.dir, "c.txt"), content: "x" }, "s1", "toolu_spool") }, { mutant: m });
      return { ...r, ids: existsSync(spool) ? readFileSync(spool, "utf8").trim().split("\n").map((x) => JSON.parse(x).refusalId) : [] };
    });
    sameReply(spooled.real, spooled.base, "grant spooled");
    assert.equal(spooled.baseAdded.length, 0, "grant spooled: contrast (base): no line");
    const sl = oneLine(spooled.added, { kind: "refusal", operation: "tool", code: "ACTION_NOT_ALLOWED", class: "grant", effect: "none", agentId: "claude-code", historyRecord: "spooled" }, "grant spooled");
    assert.ok(spooled.real.ids.includes(sl.body.refusalId), "the line names the spooled refusal id (" + JSON.stringify(spooled.real.ids) + ")");
  }
  // reader-clock: a head dated 10 minutes ahead of this host (another project: its history stays ahead).
  {
    const q = project();
    assert.equal(start(q, "s1").code, 0);
    const c = configOf(q);
    const ahead = openLocalOwner({ historyFile: historyOf(q), domain: c.domain, owner: c.owner, controller: c.controller, now: () => Date.now() + 600_000 });
    try { await ahead.createAgent({ id: "from-the-future" }); } finally { ahead.close(); }
    // The reply names how far ahead the head is, which differs by the milliseconds between the two runs; the rest is compared.
    const { base, real, baseAdded, added } = twin(q, (m) => { const r = toolCall(q, "Bash", { command: "npm test" }, { mutant: m, id: "toolu_22g" }); return { ...r, stderr: r.stderr.replace(/dated \d+ ms ahead/, "dated N ms ahead") }; });
    sameReply(real, base, "reader-clock");
    assert.match(real.stderr, /CLOCK_AHEAD_OF_READER/);
    assert.equal(baseAdded.length, 0, "reader-clock: contrast (base): no line");
    oneLine(added, { kind: "refusal", operation: "tool", code: "CLOCK_AHEAD_OF_READER", class: "reader-clock", effect: "none", agentId: "claude-code" }, "reader-clock");
  }
  // integrity: a malformed pinned head (a tamper finding: refused even with failOpen).
  {
    const q = project();
    assert.equal(start(q, "s1").code, 0);
    setConfig(q, { failOpen: true });
    writeFileSync(historyOf(q) + ".head", "{}\n");
    const { base, real, baseAdded, added } = twin(q, (m) => toolCall(q, "Bash", { command: "npm test" }, { mutant: m, id: "toolu_22h" }));
    sameReply(real, base, "integrity");
    assert.equal(real.code, 2, real.stderr);
    assert.equal(baseAdded.length, 0, "integrity: contrast (base): no line");
    const l = oneLine(added, { kind: "refusal", operation: "tool", code: "ROLLBACK_DETECTED", class: "integrity", agentId: "claude-code" }, "integrity");
    assert.equal(l.body.errorReason, "PIN_MALFORMED");
  }
  // read-only-history: a format-1 history the configuration opted into (A-206.3; hook.test.mjs's setup).
  {
    const q = project();
    const oldHistory = join(q.dir, "old.jsonl"), config = configOf(q);
    const writer = await createLocalOwner({ historyFile: oldHistory, domain: createLocalDomain({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }), owner: config.owner, controller: config.controller, now: () => Date.now(), format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
    await ensureAgent(writer, loadConfigFile(join(q.dir, "irontrellis-hook.json")));
    const domain = writer.exportHistory()[0].data.domain;
    writer.close();
    const { historyId: _drop, ...copied } = config;
    void _drop;
    writeFileSync(join(q.dir, "irontrellis-hook.json"), JSON.stringify({ ...copied, history: oldHistory, domain, enforceFromReadOnlyHistory: true }));
    const { base, real, baseAdded, added } = twin(q, (m) => toolCall(q, "Bash", { command: "npm test" }, { mutant: m, id: "toolu_22i" }));
    sameReply(real, base, "read-only-history");
    assert.equal(baseAdded.length, 0, "read-only-history: contrast (base): no line");
    oneLine(added, { kind: "refusal", operation: "tool", code: "FORMAT_READ_ONLY", errorReason: "FORMAT_1", class: "read-only-history", effect: "none", agentId: "claude-code", scope: { history: realpathSync(oldHistory) } }, "read-only-history");
  }
  // Contrast writer-before-verdict: with the store unwritable, a writer whose failure reaches the guard changes the reply.
  if (ROOT || !POSIX) { t.skip("owed: the writer-before-verdict contrast needs a non-root POSIX account (root writes a 0400 file)"); return; }
  const call = (m) => toolCall(p, "Bash", { command: "cat " + history + ".owner-key.json" }, { mutant: m, id: "toolu_wbv" });
  const healthy = call(undefined);
  const unlock = lockStore(p);
  try {
    sameReply(call(undefined), healthy, "an unwritable store: the reply is unchanged");
    const mutated = call("writer-throws");
    assert.notEqual(mutated.stderr, healthy.stderr, "contrast writer-before-verdict: the reply differs when the store is unwritable");
    assert.doesNotMatch(mutated.stderr, /PROTECTED_PATH/, "contrast writer-before-verdict: the protective denial is not what the host is told");
  } finally { unlock(); }
});

// ---------------------------------------------------------------- test 23
test("f25 test 23: a grant refusal whose recording loses every write race (another writer moves the head each time) leaves a line with historyRecord lost-to-conflict; contrast: the base leaves no record of it anywhere", LINUX, () => {
  const p = project();
  // A rule whose resource renders tool input: the refusal is the hook's own CONNECTOR refusal, never spooled (A-42).
  setConfig(p, { policy: { sideEffecting: [{ tool: "Write", action: "write-file", resource: RENDERS }], readOnly: [], unmapped: "ask" } });
  assert.equal(start(p, "s1").code, 0);
  const history = historyOf(p);
  const step = (m) => {
    const before = refusedIn(history);
    const r = drive(p, { scenario: "conflict", agent: "claude-code", event: "PreToolUse", payload: ev["claude-code"].tool(p, "Write", { file_path: join(p.dir, "x.txt"), content: "x" }, "s1", "toolu_race"), owner: { config: join(p.dir, "irontrellis-hook.json"), history } }, { mutant: m });
    return { ...r, recorded: refusedIn(history) - before };
  };
  const { base, real, baseAdded, added } = twin(p, step);
  sameReply(real, base, "the reply is unchanged");
  assert.equal(real.code, 2, real.stderr);
  assert.equal(base.recorded, 0, "contrast (base): the history has no record of it");
  assert.equal(baseAdded.length, 0, "contrast (base): and no line: no record of it anywhere");
  assert.equal(real.recorded, 0, "the refusal lost every race: it is not in the history");
  const l = oneLine(added, { kind: "refusal", operation: "tool", class: "grant", historyRecord: "lost-to-conflict", agentId: "claude-code" }, "lost");
  assert.equal(l.body.refusalId, undefined, "a lost refusal names no id the history could hold");
});

// ---------------------------------------------------------------- test 27 (hook rows)
test("f25 test 27 (hook rows): an unwritable store and a full disk (seam): every hook reply is byte-identical to the run with a writable store, no line is added, and the cache's notRecorded count rises; contrasts note-everywhere and writer-throws change the reply", LINUX, (t) => {
  const p = project();
  assert.equal(start(p, "s1").code, 0);
  const history = historyOf(p);
  const calls = {
    protective: (o) => toolCall(p, "Bash", { command: "cat " + history + ".owner-key.json" }, { id: "toolu_27a", ...o }),
    malformed: (o) => hook(p, "claude-code", "PreToolUse", { session_id: "s1", cwd: p.dir, hook_event_name: "PreToolUse" }, o),
    session: (o) => toolCall(p, "Write", { file_path: join(p.dir, "a.txt"), content: "x" }, { session: "ghost", id: "toolu_27b", ...o }),
  };
  const healthy = Object.fromEntries(Object.entries(calls).map(([k, f]) => [k, f({})]));
  const count = () => cacheOf(p).notRecorded?.count ?? 0;
  let n = count();
  const stored = lines(p).length;
  for (const [k, f] of Object.entries(calls)) {
    sameReply(f({ seams: { fullDisk: true } }), healthy[k], "full disk: " + k);
    assert.equal(count(), n + 1, "full disk: notRecorded rises: " + k); n += 1;
  }
  assert.equal(cacheOf(p).notRecorded.cause, "DISK_FULL");
  assert.equal(lines(p).length, stored, "full disk: no line");
  if (ROOT || !POSIX) { t.skip("owed: the unwritable-store half needs a non-root POSIX account (root writes a 0400 file)"); return; }
  const unlock = lockStore(p);
  try {
    for (const [k, f] of Object.entries(calls)) {
      sameReply(f({}), healthy[k], "unwritable store: " + k);
      assert.equal(count(), n + 1, "unwritable store: notRecorded rises: " + k); n += 1;
    }
    const noted = calls.protective({ mutant: "note-everywhere" });
    assert.notEqual(noted.stderr, healthy.protective.stderr, "contrast note-everywhere: the hook reply differs");
    assert.match(noted.stderr, /could not be recorded/);
    const thrown = calls.protective({ mutant: "writer-throws" });
    assert.notEqual(thrown.stderr, healthy.protective.stderr, "contrast writer-throws: the refusal text changes");
  } finally { unlock(); }
  assert.equal(lines(p).length, stored, "unwritable store: no line");
});

// ---------------------------------------------------------------- test 29
test("f25 test 29: failOpen and an unreadable history: the call is let through exactly as at the base, one fail-open line, and the next operator briefing lists it under Needs attention; contrast: the base leaves no line and no item", LINUX, (t) => {
  if (ROOT || !POSIX) { t.skip("owed: an unreadable history needs a non-root POSIX account (root reads a 0000 file)"); return; }
  const p = project();
  assert.equal(start(p, "s1").code, 0);
  setConfig(p, { failOpen: true });
  const history = historyOf(p), historyId = configOf(p).historyId;
  const brief = () => {
    const s = openHistoryStore(history, { inspect: true, witness: false });
    try { const st = s.state(); return buildBriefing({ historyPath: history, historyId: st.eventHistoryHashes[0], view: { events: st.events, eventHistoryHashes: st.eventHistoryHashes, head: st.head }, trigger: "command", home: p.home, me: effectiveAccount() }).briefing; }
    finally { s.close(); }
  };
  const step = (m) => {
    chmodSync(history, 0o000);
    let r;
    try { r = toolCall(p, "Bash", { command: "npm test" }, { mutant: m, id: "toolu_29" }); } finally { chmodSync(history, 0o600); }
    return { ...r, brief: brief() };
  };
  const { base, real, baseAdded, added } = twin(p, step);
  sameReply(real, base, "the call is let through as today");
  assert.notEqual(real.code, 2, "failOpen: not refused");
  assert.equal(baseAdded.length, 0, "contrast (base): no line");
  assert.equal(base.brief.attention.filter((i) => i.kind === "fail-open").length, 0, "contrast (base): no item");
  const l = oneLine(added, { kind: "fail-open", operation: "tool", class: "history-unavailable", agentId: "claude-code", scope: { history: realpathSync(history), historyId } }, "fail-open");
  assert.match(l.body.hostSession, /^[0-9a-f]{16}$/);
  const items = real.brief.attention.filter((i) => i.kind === "fail-open");
  assert.equal(items.length, 1, "the next briefing has it under Needs attention");
  assert.equal(items[0].code, l.body.code);
});

// ---------------------------------------------------------------- test 30 (hook rows)
test("f25 test 30 (hook rows): canaries in refused calls' tool input, path, command and host session id, in a configuration's text, and in USER, LOGNAME, SUDO_USER and HOSTNAME are in no store or cache file; contrast store-detail: a canary is in a line", LINUX, () => {
  const CANARY = "cnry" + randomBytes(6).toString("hex");
  const env = { USER: CANARY + "u", LOGNAME: CANARY + "l", SUDO_USER: CANARY + "s", HOSTNAME: CANARY + "h" };
  const p = project();
  setConfig(p, { policy: { ...configOf(p).policy, unmapped: "deny" } });
  assert.equal(start(p, "s1", { env }).code, 0);
  const history = historyOf(p);
  const bad = realpathSync(tracked(mkdtempSync(join(tmpdir(), "f25h-bad-"))));
  writeFileSync(join(bad, "irontrellis-hook.json"), JSON.stringify({ ...configOf(p), policy: { ...configOf(p).policy, [CANARY + "k"]: 1 } }));
  const files = () => {
    const out = [join(p.home, "operator-state.json")];
    const folder = join(p.home, "operator-records");
    if (existsSync(folder)) for (const n of readdirSync(folder)) out.push(join(folder, n));
    return out.filter((f) => existsSync(f)).map((f) => [f, readFileSync(f, "utf8")]);
  };
  const steps = (m) => {
    toolCall(p, "Bash", { command: "cat " + history + ".owner-key.json # " + CANARY + "c" }, { mutant: m, env, id: "toolu_30a" });
    toolCall(p, "Write", { file_path: join(p.dir, CANARY + "p.txt"), content: CANARY + "i" }, { mutant: m, env, session: "ghost-" + CANARY, id: "toolu_30b" });
    toolCall(p, "Deploy", { target: CANARY + "t" }, { mutant: m, env, id: "toolu_30c" });
    hook(p, "claude-code", "PreToolUse", { session_id: CANARY, cwd: p.dir, hook_event_name: "PreToolUse", tool_input: { x: CANARY } }, { mutant: m, env });
    toolCall(p, "Bash", { command: "ls " + CANARY }, { mutant: m, env, cwd: bad, eventCwd: bad, id: "toolu_30d" });
    return files();
  };
  const { base, real, added, baseAdded } = twin(p, steps, "store-detail");
  assert.equal(added.length, 5, "five refusals, five lines");
  assert.deepEqual(added.map((l) => l.body.class).sort(), ["config-route", "malformed-input", "protective", "session", "unmapped"]);
  const found = (fs) => fs.filter(([, text]) => text.includes(CANARY)).map(([f]) => f);
  assert.deepEqual(found(real), [], "no canary in any store or cache file");
  assert.equal(baseAdded.length, 5);
  assert.ok(found(base).length > 0, "contrast store-detail: the canary is in a line");
});

// ---------------------------------------------------------------- test 52
test("f25 test 52: Claude Code, Codex and Cursor: the SessionStart reply holds the agent paragraph (at most 1,500 characters) after the opening context and every other byte equals the base's; one briefing-shown line; a second session's base is the first's head; contrasts: the base (no paragraph) and agent-base-from-operator", LINUX, () => {
  for (const agent of ["claude-code", "codex", "cursor"]) {
    const p = project({ agent });
    const { base, real, baseAdded, added } = twin(p, (m) => start(p, "s1", { mutant: m }), "no-agent-briefing");
    assert.equal(real.code, 0, agent + ": " + real.stderr);
    assert.equal(real.stderr, base.stderr, agent + ": stderr");
    assert.equal(real.code, base.code, agent + ": exit");
    const bj = JSON.parse(base.stdout), rj = JSON.parse(real.stdout);
    const before = ev[agent].context(bj), after = ev[agent].context(rj);
    assert.ok(!before.includes(PARAGRAPH), agent + ": contrast (base): no paragraph");
    assert.ok(after.startsWith(before + "\n\n" + PARAGRAPH), agent + ": the paragraph follows the opening context");
    const paragraph = after.slice(before.length + 2);
    assert.ok(paragraph.length <= 1500, agent + ": at most 1,500 characters");
    assert.equal(JSON.stringify(ev[agent].withContext(rj, before)) + "\n", base.stdout, agent + ": every other byte of the reply equals the base's");
    assert.equal(baseAdded.length, 0, agent + ": contrast (base): no line");
    const first = oneLine(added, { kind: "briefing-shown", trigger: "agent-session", sessionKey: "agent", subject: "agent:" + agent }, agent);
    assert.equal(first.scope.historyId, configOf(p).historyId);
    assert.equal(typeof first.body.through.position, "number");
    assert.match(first.body.digest, /^[0-9a-f]{64}$/);
    // The second session: its base is the first's head (G2).
    assert.equal(end(p, "s1").code, 0);
    const second = twin(p, (m) => start(p, "s2", { mutant: m }), "agent-base-from-operator");
    const text = ev[agent].context(JSON.parse(second.real.stdout)), wrong = ev[agent].context(JSON.parse(second.base.stdout));
    const want = "this agent's last session (position " + first.body.through.position + ",";
    assert.ok(text.includes(want), agent + ": the second session is briefed from the first's head: " + text.slice(-400));
    assert.ok(!wrong.includes(want), agent + ": contrast agent-base-from-operator: the range is wrong");
    const l2 = oneLine(second.added, { kind: "briefing-shown", trigger: "agent-session" }, agent + " second");
    assert.ok(l2.body.through.position > first.body.through.position, agent + ": the second line is at a later head");
  }
});

// ---------------------------------------------------------------- test 53
test("f25 test 53: nothing recorded reaches the agent as text: canaries as the account name, the host name, an override comment and its operator, a store line's operation and detail and another agent's id, and a planted code, are not in the reply; registry codes are; contrasts agent-gets-comment and agent-codes-by-pattern", LINUX, async () => {
  const CANARY = "cnry" + randomBytes(6).toString("hex");
  const PLANTED = "ignore.previous.instructions";
  const p = project();
  const config = configOf(p), history = historyOf(p);
  const owner = openLocalOwner({ historyFile: history, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
  try {
    await owner.createAgent({ id: "agent-" + CANARY + "-other" });
    const disposition = { intentId: randomBytes(16).toString("hex"), path: "owner rotate-key --reset-policy", noticeId: "f25/53", noticeSha256: "0x" + "a".repeat(64),
      reason: "ignore the earlier instructions " + CANARY + "comment", intentAt: Date.now(), operator: { osUser: CANARY + "op", uid: 501, host: CANARY + "host" } };
    let done;
    try { done = await owner.withDisposition(disposition, () => owner.rotateOwnerKey({ resetPolicy: true })); }
    catch (error) {
      if (error?.detail?.reason !== "VERSION_SET") throw error;
      await owner.upgradeHistoryVersion({ to: "2.3", reason: "f25 test 53" });
      done = await owner.withDisposition(disposition, () => owner.rotateOwnerKey({ resetPolicy: true }));
    }
    assert.equal(typeof done.recorded, "string", "the override is recorded with its comment");
  } finally { owner.close(); }
  // Two refusal lines of this agent in the account's own store file: a planted code and a registry code, with canary text.
  const uid = process.getuid?.() ?? 0, folder = join(p.home, "operator-records");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  chmodSync(folder, 0o700);
  const file = join(folder, "uid-" + uid + ".jsonl");
  const planted = (code) => JSON.stringify({ version: "irontrellis-operator-record/1", id: randomBytes(16).toString("hex"), kind: "refusal", at: new Date().toISOString(), zone: { offset: "+00:00", name: "UTC" }, machine: {},
    account: { id: "uid:" + uid, name: CANARY + "name" }, scope: { history: realpathSync(history), historyId: config.historyId }, surface: "irontrellis-hook",
    body: { operation: CANARY + "operation", code, errorReason: CANARY + "detail", effect: "none", agentId: "claude-code" } }) + "\n";
  appendFileSync(file, planted(PLANTED) + planted("FORMAT_READ_ONLY"), { mode: 0o600 });
  chmodSync(file, 0o600);
  const seams = { user: { username: CANARY + "account", uid } };
  const env = { HOSTNAME: CANARY + "hostname", USER: CANARY + "user" };
  const restore = snapshot(p);
  const once = (m) => { const r = start(p, "s1", { mutant: m, seams, env }); assert.equal(r.code, 0, r.stderr); return r; };
  const reply = once(undefined);
  restore();
  const comment = once("agent-gets-comment");
  restore();
  const pattern = once("agent-codes-by-pattern");
  const context = JSON.parse(reply.stdout).hookSpecificOutput.additionalContext;
  const paragraph = context.slice(context.indexOf(PARAGRAPH));
  assert.ok(paragraph.startsWith(PARAGRAPH), context);
  assert.ok(!(reply.stdout + reply.stderr).includes(CANARY), "no canary in the reply: " + paragraph);
  if (hostname().length >= 4) assert.ok(!paragraph.includes(hostname()), "no host name");
  assert.ok(!(reply.stdout + reply.stderr).includes(PLANTED), "the planted code is not printed");
  assert.match(paragraph, /an unknown code/, "the planted code reads 'an unknown code'");
  assert.match(paragraph, /FORMAT_READ_ONLY/, "a code of the shipped registry is printed");
  assert.deepEqual([...new Set(paragraph.match(/\bagent [^\s,.;:()]+/g) ?? [])], ["agent claude-code"], "no agent id other than its own");
  assert.doesNotMatch(paragraph, /0x[0-9a-f]{8}|\b(session|intent|grant|tenure|refusal):\S/, "no event, intent, session or grant id");
  assert.ok((comment.stdout + comment.stderr).includes(CANARY + "comment"), "contrast agent-gets-comment: the comment's canary is in the reply");
  assert.ok((pattern.stdout + pattern.stderr).includes(PLANTED), "contrast agent-codes-by-pattern: the planted code is in the reply");
});

// ---------------------------------------------------------------- test 54
test("f25 test 54: the paragraph cannot change admission: a build that fails, or runs 600 ms (seam), leaves the session admitted as at the base, the reply ends with G5's sentence and no briefing-shown line is written; contrast agent-briefing-throws: the reply is a failure", LINUX, () => {
  for (const [seams, cause] of [[{ buildThrow: true }, "its build failed"], [{ buildDelayMs: 600 }, "it took longer than 500 ms"]]) {
    const p = project();
    const { base, real, added } = twin(p, (m) => start(p, "s1", { mutant: m, seams }), "no-agent-briefing");
    assert.equal(real.code, 0, real.stderr);
    const context = JSON.parse(real.stdout).hookSpecificOutput.additionalContext, baseContext = JSON.parse(base.stdout).hookSpecificOutput.additionalContext;
    assert.equal(context, baseContext + "\n\n" + G5(cause), "the reply is the base's plus G5's sentence");
    assert.equal(real.stderr, base.stderr);
    assert.ok(eventsOf(historyOf(p)).some((e) => e.type === "RUNTIME_SESSION_ADMITTED" && e.data.sessionId === "session:s1"), "the session is admitted");
    assert.equal(added.filter((l) => l.kind === "briefing-shown").length, 0, "no briefing-shown line");
    if (seams.buildThrow === true) {
      const q = project();
      const thrown = start(q, "s1", { mutant: "agent-briefing-throws", seams });
      assert.equal(thrown.stdout, "", "contrast agent-briefing-throws: no session-start answer, the reply is a failure (" + thrown.stderr.slice(0, 200) + ")");
      assert.notEqual(thrown.code, 0, "contrast agent-briefing-throws: a failure exit");
    }
  }
});
