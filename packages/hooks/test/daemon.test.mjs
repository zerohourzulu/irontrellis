/**
 * The resident guard (EXPERIMENTAL, src/daemon.ts) against the hook, as a release gate: one sequence of host events played
 * through `irontrellis-hook <agent> <event>` and through `irontrellis-hook-client <agent> <event>` with a running daemon,
 * each pass from the same saved project and state, must give the same replies byte for byte (stdout, stderr, exit code),
 * with 19 accounted declines and two direct routes until the Core binding (MR-539 addendum 02). The sequence covers allow, deny and
 * ask; the protective rules; malformed input; owner changes made outside the guard (a grant, a revoke, a large grant set
 * past the evidence bound); a file tool's path that is not a string; an anchor log that cannot be read under failOpen; a
 * second host; and an unknown agent (local by design). Build first (pnpm -r build): the bins run dist/.
 *
 * MR-570 (19 Dec 2026): in this edition that agreement cannot be played on Linux or macOS. The launcher refuses every public
 * client host call before any daemon contact, so the agreement row is replaced by the early-refusal row below (the 21 calls
 * kept, call for call), and the rows that counted hand-backs count none. The agreement row, its third pass through a compiled
 * C client (IRONTRELLIS_TEST_C_CLIENT) and support/step1b-counts.mjs come back if the client route is enabled.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { runBounded, spawnBounded } from "./support/bounded-child.mjs";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CLIENT_ENV, ENGINE_ENV, startDaemon } from "../dist/daemon.js";
import { PROTOCOLS, runHook } from "../dist/index.js";
import { ACCOUNT_REFUSAL, ACCOUNT_REINSTALL } from "../dist/guard-entry.js";
import { accountLocation } from "../dist/guard-account-reader.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
/** spawnSync with the bound and the named-hang check, for the hook, the client and the commands that run them. */
const hookSync = (command, args, options) => noHang(spawnSync(command, args, { ...options, timeout: HANG_MS }), (command === process.execPath ? args : [command, ...args]).join(" "));
const CLIENT = resolve(fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url)));
const C_CLIENT = resolve(fileURLToPath(new URL("../contrib/irontrellis-hook-client.c", import.meta.url)));
const RISK = "--i-understand-same-user-risk";
const unix = process.platform !== "win32";

/**
 * A short directory for the socket (Unix socket paths are limited to about 100 bytes), under directories only this user
 * or root can write, as the daemon requires: /tmp on Linux (a test runner's TMPDIR may sit under group-writable
 * directories), the per-user temporary directory elsewhere.
 */
const socketDir = (t) => {
  let base = tracked(mkdtempSync(process.platform === "linux" ? "/tmp/itd-" : join(tmpdir(), "itd-")));
  if (base.length > 80) { rmSync(base, { recursive: true, force: true }); base = tracked(mkdtempSync("/tmp/itd-")); }
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const dir = join(base, "run");
  mkdirSync(dir, { mode: 0o700 });
  return dir;
};
// MR-475 item 3: the daemon child is bound to its test: killed with its process group past 120 s (it lives for one test,
// stopped by stopChild); the waits then reject naming the command.
// Fable review A545-06 M3 (K3), A545-07 N5: this child is started with the test condition directly, so it also gets the
// runner's marker, passed on from this run (never written here): without it the live seam modules refuse to load (Hooks
// test/support/seams-live.mjs, Core test/support/seams-live.mjs).
const RUNNER_MARK = process.env.IRONTRELLIS_TEST_RUN === undefined ? {} : { IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN };
const startChild = (env, socket) => new Promise((resolveStart, reject) => {
  const child = spawnBounded(process.execPath, ["--conditions=irontrellis-test", BIN, "daemon", "--socket", socket], { env: { ...env, ...RUNNER_MARK }, stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 120_000 });
  child.ended.catch(reject); // the bound reached before it listened
  let out = "", err = "";
  child.stdout.on("data", (d) => { out += d; if (out.includes("listening")) resolveStart({ child, stderr: () => err }); });
  child.stderr.on("data", (d) => { err += d; });
  child.once("exit", (code) => reject(new Error(`daemon exited ${code}: ${out}${err}`)));
});
// 'close', not 'exit': 'exit' can come before the stderr pipe delivers its last data (the stop line), under load.
const stopChild = ({ child, stderr }) => new Promise((done, fail) => { child.removeAllListeners("exit"); child.ended.then(() => done(stderr()), fail); child.kill("SIGTERM"); });
/** This process's engine settings (ENGINE_ENV), for a client of a daemon started in this process (startDaemon). */
const engineEnv = () => Object.fromEntries(ENGINE_ENV.filter((name) => process.env[name] !== undefined).map((name) => [name, process.env[name]]));

// 19 Dec 2026 (Astra direct 109 and 110; Builder LANE-ROWS-02): the generated Node client (bin/irontrellis-hook-client.mjs) no longer
// carries a list of its own. It hands its arguments to hook-launch.mjs (launchClient), and the request path that launcher keeps
// (dist/guard-request.js), the hand-back check (dist/guard-handback.js) and the daemon all read ONE list, CLIENT_ENV of
// src/guard-limits.ts. MR-571: the C client (contrib) only refuses and carries no list; this row checks that. This row reads files only: it
// starts no process and asserts no refusal.
test("the clients' lists of variables are the daemon's (CLIENT_ENV): the daemon, the request path and the hand-back check read the one shared list of guard-limits; the Node client file and hook-launch.mjs carry no list of their own; the C client, which only refuses (MR-571), carries no list", async () => {
  const limits = await import("../dist/guard-limits.js");
  assert.equal(limits.CLIENT_ENV, CLIENT_ENV, "the daemon exports the shared list itself, not a copy of it");
  assert.ok(Object.isFrozen(CLIENT_ENV) && CLIENT_ENV.length > 0, "the shared list is frozen and not empty");
  const textOf = (relative) => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8");
  for (const name of ["daemon.js", "guard-request.js", "guard-handback.js"]) {
    const text = textOf("../dist/" + name);
    assert.match(text, /^import \{[^}]*\bCLIENT_ENV\b[^}]*\} from "\.\/guard-limits\.js";$/m, "dist/" + name + " takes the list from guard-limits");
    assert.doesNotMatch(text, /\b(?:const|let|var)\s+CLIENT_ENV\b/, "dist/" + name + " defines no list of its own");
  }
  const client = readFileSync(CLIENT, "utf8");
  assert.doesNotMatch(client, /CLIENT_ENV/, "the Node client file carries no list of its own: " + CLIENT);
  assert.match(client, /import\("\.\.\/hook-launch\.mjs"\)/, "the Node client file loads hook-launch.mjs");
  assert.match(client, /^await startHost\("launchClient"\);$/m, "the Node client file enters through launchClient");
  assert.doesNotMatch(textOf("../hook-launch.mjs"), /CLIENT_ENV/, "hook-launch.mjs carries no list of its own");
  // MR-571: the C client only refuses; it has no sender path and no list of variables.
  const c = readFileSync(C_CLIENT, "utf8");
  assert.doesNotMatch(c, /CLIENT_ENV/, "the C client carries no list of variables: " + C_CLIENT);
});

test("startDaemon refuses a socket directory others can reach, and a socket a live daemon already answers on", { skip: !unix }, async (t) => {
  const dir = socketDir(t);
  chmodSync(dir, 0o755);
  await assert.rejects(startDaemon(join(dir, "s.sock")), /must be 700/);
  chmodSync(dir, 0o700);
  const first = await startDaemon(join(dir, "s.sock"));
  t.after(() => first.close());
  await assert.rejects(startDaemon(join(dir, "s.sock")), /already answers/);
});

// MR-570 (Coordinator, 19 Dec 2026), B1, B2, B3 and point (i), with Astra's index 76. On Linux and macOS in this edition no
// paired account client is qualified: launchClient (hook-launch.mjs) answers every public client host call with the
// unverified-entry refusal before any account lookup or transport, so a daemon never sees the call. What the refusal is:
// - the reason is fixed per event (src/guard-entry.ts unverifiedEntryMessage): the reinstall guidance for an exact unversioned
//   session opening (SessionStart, Cursor's sessionStart), the plain refusal for every other event;
// - the exit code is the writer's: 2 for a tool event, 1 for a session event;
// - the bytes are each host's own form of that reason (its protocol's replyError), so they differ between hosts.
// The two texts are written out here: a changed text is a finding, not a silent pass.
const FIXED_REFUSAL = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
const FIXED_REINSTALL = "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
const SESSION_OPENING = { "claude-code": "SessionStart", codex: "SessionStart", cursor: "sessionStart" };
const TOOL_EVENTS = { "claude-code": ["PreToolUse"], codex: ["PreToolUse"], cursor: ["beforeShellExecution", "beforeMCPExecution", "preToolUse"] };
/** What a public host call that is not in the account form must give: {status, stdout, stderr}, and the reason behind it. */
function unverifiedReply(host, event) {
  assert.deepEqual([ACCOUNT_REFUSAL, ACCOUNT_REINSTALL], [FIXED_REFUSAL, FIXED_REINSTALL], "the two fixed reasons of src/guard-entry.ts");
  const tool = TOOL_EVENTS[host].includes(event);
  const reason = !tool && SESSION_OPENING[host] === event ? FIXED_REINSTALL : FIXED_REFUSAL;
  const reply = PROTOCOLS[host].replyError(reason, tool);
  assert.equal(reply.exitCode, tool ? 2 : 1, host + " " + event + ": the host form's own exit code");
  return { status: tool ? 2 : 1, stdout: reply.stdout, stderr: reply.stderr.endsWith("\n") ? reply.stderr : reply.stderr + "\n", reason };
}
/** The reply is the unverified-entry refusal of its event, whole and alone: the exit code, both streams, and the reason's own words. */
function assertUnverified(r, host, event, what) {
  const want = unverifiedReply(host, event);
  assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: want.status, stdout: want.stdout, stderr: want.stderr }, what + ": the unverified-entry refusal of " + host + " " + event + " in the host's form");
  const words = want.reason === FIXED_REINSTALL ? "needs a new hook installation for this account" : "could not verify this project's hook configuration";
  assert.ok((r.stdout + r.stderr).includes(words), what + ": the reason of this event (" + words + ")");
  assert.doesNotMatch(r.stdout + r.stderr, /"permissionDecision"\s*:\s*"allow"|"permission"\s*:\s*"allow"/, what + ": no allow form");
}

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
// MR-570 B1: before, the safe directory showed one hand-back ([0, 1]) and the title ended "and a client finding one turns to the
// hook". Kept: exit 2 on the safe directory, the unsafe run equal to the safe run, and startDaemon's own refusal.
test("a socket directory under a directory others can write: the daemon refuses it, and a public client host call is refused before any daemon contact in either directory", { skip: !unix || process.getuid?.() === 0, timeout: 60_000 }, async (t) => {
  const dir = socketDir(t), parent = join(dir, "..");
  const daemon = await startDaemon(join(dir, "s.sock"));
  t.after(() => daemon.close());
  // MR-464 (real-home rule): the client's own home and IronTrellis home (neither is in ENGINE_ENV).
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(join(dir, "home")), IRONTRELLIS_HOME: join(dir, "ith"), NO_COLOR: "1", IRONTRELLISD_SOCKET: join(dir, "s.sock"), ...engineEnv() });
  // Asynchronous, so this process's daemon could answer if the client (wrongly) connected.
  const client = () => runBounded(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { env, stdio: ["pipe", "pipe", "pipe"] }, { input: "not json", limitMs: HANG_MS })
    .then(({ code, stdout, stderr }) => ({ status: code, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") }));
  const trustedRun = await client();
  assert.equal(trustedRun.status, 2);
  assert.match(trustedRun.stderr, /could not verify this project's hook configuration/, "the reason on the same reply");
  assertUnverified(trustedRun, "claude-code", "PreToolUse", "a safe directory");
  assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [0, 0], "a safe directory: the daemon saw nothing (no answer, no hand-back)");
  chmodSync(parent, 0o777);
  try {
    const unsafeRun = await client();
    assert.deepEqual([unsafeRun.status, unsafeRun.stderr], [trustedRun.status, trustedRun.stderr], "the same refusal as in the safe directory");
    assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [0, 0], "an unsafe directory: the client did not use the daemon");
    await assert.rejects(startDaemon(join(dir, "t.sock")), /is writable by others \(mode 777\)/);
  } finally { chmodSync(parent, 0o700); }
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
// MR-570 B2 (the retitle variant; the row is kept): before, "malformed input is handed back both with different and with matching
// engine settings", with one hand-back after each call ([0, 1], then [0, 2]). Exit 2 is kept for both calls.
test("a public client host call with malformed input is refused before any daemon contact, with different and with matching engine settings", { skip: !unix || process.getuid?.() === 0 || UNSEAMED_START_SKIP, timeout: 60_000 }, async (t) => {
  const dir = socketDir(t);
  const daemon = await startDaemon(join(dir, "s.sock"));
  t.after(() => daemon.close());
  const base = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(join(dir, "home")), IRONTRELLIS_HOME: join(dir, "ith"), NO_COLOR: "1", IRONTRELLISD_SOCKET: join(dir, "s.sock") }; // MR-464: own homes
  const client = (env) => runBounded(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { env, stdio: ["pipe", "pipe", "pipe"] }, { input: "not json", limitMs: HANG_MS })
    .then(({ code, stdout, stderr }) => ({ status: code, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") }));
  const differs = await client({ ...base, ...engineEnv(), SSH_AUTH_SOCK: (process.env.SSH_AUTH_SOCK ?? "") + "/differs" });
  assert.equal(differs.status, 2);
  assert.match(differs.stderr, /could not verify this project's hook configuration/, "the reason on the same reply");
  assertUnverified(differs, "claude-code", "PreToolUse", "another SSH_AUTH_SOCK");
  assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [0, 0], "malformed input with another SSH_AUTH_SOCK: the daemon saw nothing");
  const matches = await client({ ...base, ...engineEnv() });
  assert.equal(matches.status, 2);
  assert.match(matches.stderr, /could not verify this project's hook configuration/, "the reason on the same reply");
  assertUnverified(matches, "claude-code", "PreToolUse", "the same engine settings");
  assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [0, 0], "the same engine settings: the daemon saw nothing");
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
// MR-570 B3: this row replaces "agreement (release gate): each client gives the hook's bytes from the same saved state, with the
// cold route accounted for". That row comes back if the client route is enabled: its sequence of 21 calls is kept here, call for
// call, and support/step1b-counts.mjs (the 19 declines and two direct routes it expected) is left in place.
// What is asserted now, with a daemon running as a child that writes one receipt for each request it sees:
// - each of the 20 host calls of the sequence gives the fixed refusal of its event in its host's form (18 Claude Code tool calls
//   and one Codex tool call: exit 2; the Claude Code SessionEnd: exit 1);
// - call 15 (gemini PreToolUse) names no host this edition knows. MR-577 M3 (Astra's change 079601e8; addendum 23, the B3 row):
//   the public Node client fails closed for it with the concrete outcome, asserted here: exit 2, empty stdout, and exactly
//   ACCOUNT_REFUSAL plus one line feed on stderr (no host form). Before M3 this row asserted "what the hook itself gives" (the
//   launcher's usage error, exit 1) and "no account refusal"; both are replaced by the ruled outcome, not kept beside it.
//   Its own independent check of no daemon contact: the same call again with IRONTRELLISD_SOCKET naming a listener this test
//   makes, which counts every connection (and is first shown to count one); the client must reach it zero times. And no
//   receipt: none in the daemon's folder, and the project's history and the state folder are byte for byte as before the call;
// - three session openings after the sequence (Astra's index 76: the reason depends on the event) give the reinstall guidance, exit 1;
// - the daemon wrote no receipt after any call or at its stop, and its stop lines count nothing.
// Not here: the C client (contrib). By reading, its source has no account refusal, so a pass through it is not this row's claim.
test("a public client host call is refused early (MR-570 B3; before: the agreement release gate): each host call of the 21-call sequence through the Node client gives the fixed unverified-entry refusal of its event in its host's form, exit 2 for a tool event and 1 for a session event, and the daemon writes no receipt. Run under the test condition (MR-586 addendum 11): the client refuses before the account entry seam is consulted (hook-launch.mjs launchClient), so the unverified-entry form is still the cause reached; the three session openings get the reinstall sentence, which only that form gives", { skip: !unix, timeout: 180_000 }, async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const socket = join(socketDir(t), "irontrellisd.sock");
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project, IRONTRELLISD_SOCKET: socket });
  // A real project (init is an operator call, which the launcher runs): a client that wrongly went on would find one.
  assert.equal(hookSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8" }).status, 0);
  const config = JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8"));
  const history = resolve(project, config.history);
  const base = { session_id: "cc-1", transcript_path: project + "/.claude/t.jsonl", cwd: project, permission_mode: "default" };
  let n = 0;
  const tool = (tool_name, tool_input, session = "cc-1") => ["claude-code", "PreToolUse", JSON.stringify({ ...base, session_id: session, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: "toolu_" + (n += 1) })];
  // The sequence of the agreement row: [agent, event, stdin]. The owner changes it made between calls are gone: no call gets that far.
  const sequence = [
    tool("Bash", { command: "ls" }),
    tool("Read", { file_path: project + "/a.txt" }),
    tool("Deploy", { target: "prod" }),
    tool("Write", { file_path: history, content: "" }),
    tool("Write", { file_path: join(project, "irontrellis-hook.json"), content: "{}" }),
    tool("Bash", { command: "irontrellis grant g --to claude-code --actions write-file" }),
    tool("Write", { file_path: [join(project, ".claude", "settings.json")], content: "{}" }),
    tool("Write", { file_path: project + "/a.txt", content: "x" }),
    tool("Bash", { command: "ls" }, "cc-unknown"),
    ["claude-code", "PreToolUse", "not json"],
    ["claude-code", "PreToolUse", ""],
    ["claude-code", "PreToolUse", "[1,2]"],
    ["claude-code", "PreToolUse", JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_input: {} })],
    ["codex", "PreToolUse", JSON.stringify({ session_id: "thr-1", cwd: project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "call_1" })],
    ["gemini", "PreToolUse", "{}"],
    tool("Write", { file_path: project + "/a.txt", content: "x" }),
    tool("Write", { file_path: project + "/a.txt", content: "x" }),
    tool("mcp__github__create_issue", { title: "x" }),
    tool("Bash", { command: "ls" }),
    tool("Bash", { command: "ls" }),
    ["claude-code", "SessionEnd", JSON.stringify({ ...base, hook_event_name: "SessionEnd", reason: "other" })],
  ];
  assert.equal(sequence.length, 21, "the 21 calls of the agreement row");
  const openings = [
    ["claude-code", "SessionStart", JSON.stringify({ ...base, hook_event_name: "SessionStart", source: "startup" })],
    ["codex", "SessionStart", JSON.stringify({ session_id: "thr-1", cwd: project, hook_event_name: "SessionStart", source: "startup" })],
    ["cursor", "sessionStart", JSON.stringify({ conversation_id: "conv-1", session_id: "conv-1", hook_event_name: "sessionStart", workspace_roots: [project] })],
  ];
  const run = (program, [agent, event, stdin]) => {
    const x = hookSync(process.execPath, [program, agent, event], { cwd: project, env: { ...env, IRONTRELLISD_FALLBACK: BIN }, input: stdin, encoding: "utf8" });
    return { status: x.status, stdout: x.stdout, stderr: x.stderr };
  };
  // One private folder of receipts for this daemon: looked at after every completed client, and again after the stop.
  const folder = mkdtempSync(join(root, "counts-"));
  const daemon = await startChild({ ...env, IRONTRELLIS_TEST_GUARD_COUNTS: folder }, socket);
  let stopped;
  const afterEach = [], codes = [];
  // Call 15's independent witness: a listener of this test's own that counts connections. Premise: it counts one when probed.
  const witnessPath = join(socketDir(t), "w.sock");
  let reached = 0;
  const witness = createServer((c) => { reached += 1; c.destroy(); });
  await new Promise((ok, fail) => { witness.once("error", fail); witness.listen(witnessPath, ok); });
  t.after(() => new Promise((done) => witness.close(() => done())));
  await new Promise((ok, fail) => { const probe = createConnection(witnessPath); probe.once("error", fail); probe.once("close", ok); });
  assert.equal(reached, 1, "call 15's witness listener counts a connection (the probe)");
  const treeOf = (dir) => readdirSync(dir, { recursive: true }).map(String).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.isFile() ? readFileSync(join(dir, name)).toString("base64") : "dir"]; });
  try {
    for (const [i, call] of [...sequence, ...openings].entries()) {
      const [agent, event] = call, which = "call " + (i + 1) + " (" + agent + " " + event + ")";
      const r = run(CLIENT, call);
      afterEach.push(readdirSync(folder).length);
      codes.push(r.status);
      if (agent === "gemini") {
        // MR-577 M3, B3 (addendum 23): the concrete outcome, whole and alone.
        assert.equal(i, 14, "the gemini call is call 15");
        assert.deepEqual(r, { status: 2, stdout: "", stderr: ACCOUNT_REFUSAL + "\n" }, which + ": exit 2, empty stdout, and exactly ACCOUNT_REFUSAL plus one line feed on stderr");
        assert.equal(r.stderr, FIXED_REFUSAL + "\n", which + ": the refusal's words, written out");
        assert.equal(afterEach.at(-1), 0, which + ": no receipt in the daemon's folder");
        // Independent of the daemon child: the same call against the witness listener, asynchronously, so a connection would be
        // accepted and counted while the client runs; then a wait for anything still on its way.
        const stateBefore = treeOf(state), historyBefore = readFileSync(history);
        const again = await runBounded(process.execPath, [CLIENT, agent, event], { cwd: project, env: { ...env, IRONTRELLISD_FALLBACK: BIN, IRONTRELLISD_SOCKET: witnessPath }, stdio: ["pipe", "pipe", "pipe"] }, { input: call[2], limitMs: HANG_MS });
        assert.deepEqual({ status: again.code, stdout: String(again.stdout ?? ""), stderr: String(again.stderr ?? "") }, r, which + ": the same outcome with the witness listener in the daemon's place");
        await new Promise((next) => setTimeout(next, 250));
        assert.equal(reached, 1, which + ": no daemon contact (the witness listener saw the probe and nothing else)");
        assert.ok(readFileSync(history).equals(historyBefore), which + ": the history is byte for byte as before (no receipt, no record)");
        assert.deepEqual(treeOf(state), stateBefore, which + ": the state folder is as before (nothing recorded)");
        assert.equal(readdirSync(folder).length, 0, which + ": still no receipt in the daemon's folder");
        continue;
      }
      assertUnverified(r, agent, event, which);
    }
  } finally { stopped = await stopChild(daemon); }
  // The exit code per event: 2 for the 19 tool calls, 1 for the session end and the three openings (call 15 apart: 2, MR-577 M3).
  assert.equal(codes[14], 2, "call 15 (gemini PreToolUse): exit 2");
  assert.equal(reached, 1, "the witness listener saw no connection from any call of the row");
  const hostCodes = codes.filter((_, i) => i !== 14);
  assert.deepEqual(hostCodes, [...Array.from({ length: 19 }, () => 2), 1, 1, 1, 1], "exit 2 for each tool event, 1 for each session event: " + codes);
  assert.deepEqual(afterEach, afterEach.map(() => 0), "no receipt after any client call");
  assert.deepEqual(readdirSync(folder), [], "the daemon wrote no receipt: it saw none of the " + afterEach.length + " calls");
  assert.deepEqual(stopped.trimEnd().split("\n"), [
    "irontrellis-hook daemon: stopped (0 answered, 0 sent to the hook; 0 opens, 0 warm)",
    "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0",
  ], "the daemon's stop lines count nothing");
  assert.equal(existsSync(socket), false, "the socket is removed at stop");
});

// MR-570 (i): the row is kept and retitled. Before: "with no daemon the client is the hook: the same reply, through the hook". It
// showed a fallback from the client to the hook; at this head neither program gets that far for a host event that is not in the
// account form: each gives the unverified-entry refusal itself (exit 2 was asserted before; the refusal's bytes are asserted now).
test("with no daemon, the client and the hook both refuse an unverified entry", { skip: !unix || UNSEAMED_START_SKIP }, (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-none-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(root), NO_COLOR: "1", IRONTRELLIS_HOME: join(root, "state"), IRONTRELLISD_SOCKET: join(root, "missing", "s.sock") };
  for (const program of [BIN, CLIENT]) {
    const r = hookSync(process.execPath, [program, "claude-code", "PreToolUse"], { cwd: root, env, input: "not json", encoding: "utf8" });
    assert.equal(r.status, 2, program + ": " + r.stderr);
    assert.match(r.stderr, /could not verify this project's hook configuration/, program + ": the reason on the same reply");
    assertUnverified(r, "claude-code", "PreToolUse", program);
  }
  const hook = hookSync(process.execPath, [BIN, "--version"], { env, encoding: "utf8" }), client = hookSync(process.execPath, [CLIENT, "--version"], { env, encoding: "utf8" });
  assert.deepEqual([client.status, client.stdout], [hook.status, hook.stdout]);
});

// Regression (9 Nov 2026): file identity alone missed same-size edits made inside one coarse clock tick (748 of 2,000 on
// irontrellistest, Linux 6.8 ext4). Inside one tick a same-size edit leaves dev, inode, size, mtime and ctime unchanged, so
// the identity check can't see it; the cache must reuse a warm handle only when the content digest also matches. The test
// simulates that clock with a fingerprint of names and sizes only, which is what identity amounts to within one tick.
test("a same-size history edit that identity can't see still forces the verifying open (content digest)", { skip: !unix }, async (t) => {
  const { OwnerCache } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-tick-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project });
  assert.equal(hookSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8" }).status, 0);
  const config = loadConfigFile(join(project, "irontrellis-hook.json"));
  const history = resolve(project, config.history);
  const sameTick = (h) => readdirSync(dirname(h)).filter((n) => n === basename(h) || n.startsWith(`${basename(h)}.`)).sort()
    .map((n) => `${n}:${statSync(join(dirname(h), n)).size}`).join("|");
  const cache = new OwnerCache({ fingerprint: sameTick });
  t.after(() => cache.close());
  cache.ownerFor(config, () => Date.now(), () => {});
  cache.ownerFor(config, () => Date.now(), () => {});
  assert.equal(cache.stats.opens, 1, "an unchanged history reuses the warm handle");
  assert.equal(cache.stats.hits, 1);
  // A same-size edit of a record before the last one: identity (as simulated) is unchanged.
  const original = readFileSync(history), at = original.indexOf(Buffer.from('"type"'));
  assert.ok(at > 0 && at < original.lastIndexOf(10, original.length - 2));
  const edited = Buffer.from(original); edited[at + 2] = edited[at + 2] === 0x79 ? 0x7a : 0x79; // "type" -> "tzpe"
  const print = sameTick(history); writeFileSync(history, edited); assert.equal(sameTick(history), print);
  // Identity alone would return the warm handle (a hit, no error). The content rule forces the verifying open, which refuses.
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "INVALID_HISTORY", "the verifying open refuses the edited record");
  assert.equal(cache.stats.hits, 1, "the warm handle was not reused");
  // The same for a side file: a same-size edit of the pin.
  writeFileSync(history, original);
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  const hits = cache.stats.hits, pin = readFileSync(`${history}.head`), changed = Buffer.from(pin);
  changed[Math.floor(pin.length / 2)] ^= 0x01;
  writeFileSync(`${history}.head`, changed);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "ROLLBACK_DETECTED", "the verifying open refuses the altered pin");
  assert.equal(cache.stats.hits, hits, "the warm handle was not reused after a same-size pin edit");
});

// LANE-ROWS-04 (19 Dec 2026), fixture only. On Linux and macOS the protective rules name the account guard directory as a
// protected path on every tool call (src/protect.ts observedTargets), and they ask the account reader for it
// (src/guard-account-reader.ts accountLocation). In a process run with the test condition the reader takes the home from the live
// seam alone (test/support/seams-live.mjs ACCOUNT_START.home), which throws while no checkout account home is bound in the
// process. This file bound none, so every PreToolUse that answerRequest passed to runHook was refused by the protective rules
// (UNCHECKABLE_INPUT, exit 2, "the account guard directory cannot be determined") before runHook asked the cache for an owner:
// rows 11, 24, 26, 27, 28 and 29 never reached the cache operation they measure (lane-mac-01 and lane-bt19, n22 and n24).
// On macOS the fixture now binds one private checkout account home in this process, once, the way account-status.test.mjs does
// (MR-560 (b), MR-567): a folder under the test's own temporary directory, never the real home. Nothing is published in it: the
// rows need the location only. No assertion is changed. On Linux the binding refuses (packages/core/test/support/seams-live.mjs
// testRoot, macOS only; MR-570 (ii) rules a Linux binding out). MR-572 then ruled the six rows macOS-only at this checkpoint: on
// Linux they are skipped with a named reason (MAC_ONLY_MR572 below), reported as skipped, never as passed.
let checkoutAccount;
const boundCheckoutAccount = () => {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  if (checkoutAccount === undefined) {
    const directory = tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "itd-account-")));
    checkoutAccount = seams.createAccountHomeForTests(directory);
  }
  assert.equal(accountLocation().home, checkoutAccount.home, "the fixture's checkout account home is the one the account reader gives");
  return checkoutAccount;
};

// GUARD-FIX-02 (9 Nov 2026, Astra-Sec's read of 8061c08). A project with a started session, for the tests below.
const startedProject = async (t, prefix) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project });
  assert.equal(hookSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8" }).status, 0);
  const base = { session_id: "cc-1", transcript_path: `${project}/.claude/t.jsonl`, cwd: project, permission_mode: "default" };
  boundCheckoutAccount(); // LANE-ROWS-04: macOS, the account location the protective rules need (see above)
  // LANE-ROWS-02 (19 Dec 2026), fixture only: the session is started in this process through runHook, the entry answerRequest
  // itself calls for every event below. Before, it was started through the launcher (bin/irontrellis-hook.mjs claude-code
  // SessionStart); on Linux and macOS at this head the launcher refuses a host event that is not in the account form
  // (hook-launch.mjs, the account check of launch), so no test below reached its first assertion. The rows below judge the
  // daemon's own code (answerRequest, OwnerCache, the digests); none of their assertions is changed.
  const started = await runHook(PROTOCOLS["claude-code"], "SessionStart", { ...base, hook_event_name: "SessionStart", source: "startup" }, { env, cwd: project, now: () => Date.now(), protectEnv: env });
  assert.equal(started.exitCode, 0, "the session start of the fixture: " + started.stdout + started.stderr);
  const configPath = join(project, "irontrellis-hook.json"), config = JSON.parse(readFileSync(configPath, "utf8"));
  let n = 0;
  const request = (tool_name = "Bash", tool_input = { command: "ls" }) => ({ v: 1, protocol: "claude-code", event: "PreToolUse", cwd: project, env,
    stdin: JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: `toolu_${(n += 1)}` }) });
  return { root, project, env, configPath, config, history: resolve(project, config.history), request };
};
const sameSizeEdit = (path) => {
  const original = readFileSync(path), at = original.indexOf(Buffer.from('"type"'));
  assert.ok(at > 0 && at < original.lastIndexOf(10, original.length - 2));
  const edited = Buffer.from(original); edited[at + 2] = edited[at + 2] === 0x79 ? 0x7a : 0x79;
  writeFileSync(path, edited);
};

// MR-572 (Coordinator, 19 Dec 2026), point 2 (LANE-ROWS-04 B-04-2). "Served" means the guard answered the event itself AND the
// answer is an allow: a reply with a stdout field and exit code 0. Before, a reply with a stdout field alone counted, and a
// refusal has one too: in lane-mac-01 and lane-bt19 rows 8, 12, 13, 14, 15 and 22 met their "served" lines with the
// UNCHECKABLE_INPUT refusal (exit 2). Every request these lines send is the fixture's allowed call (Bash "ls" under run-shell).
const assertServed = (reply, what = "served") => {
  assert.ok("stdout" in reply, what);
  assert.equal(reply.exitCode, 0, what + ": served means an allow, exit code 0 (MR-572); the reply was exit " + reply.exitCode + ", stderr " + JSON.stringify(reply.stderr));
};
// MR-572, point 1 (LANE-ROWS-04 B-04-1): rows 11, 24, 26, 27, 28 and 29 of this file are macOS-only at this checkpoint. On Linux
// no checkout account home can be bound in a test process (the binding is macOS only; MR-570 (ii) rules a Linux one out), so the
// protective rules refuse every tool call before the cache is asked for an owner and the rows cannot reach what they measure.
// There they are skipped with this reason. A skip is reported as a skip; it is not a pass, and Linux does not cover these rows.
const MR572_LINUX_SKIP = "MR-572: macOS-only at this checkpoint. On Linux no checkout account home can be bound in a test process, so this row cannot reach the cache operation it measures. Skipped, not passed: Linux does not cover this row.";
const MAC_ONLY_MR572 = { skip: !unix ? true : process.platform === "linux" ? MR572_LINUX_SKIP : false };

// MR-573 (Coordinator, 19 Dec 2026), B-05-1 of LANE-ROWS-05: rows 8, 12, 13, 14, 15 and 22 of this file have two halves. Their
// refusal half (SYMLINKED_PATH, PENDING_KEY_OR_ROTATION_FILE, UNKNOWN_SIDE_FILE, TOO_MANY_SIDE_FILES, DIRECTORY_TOO_LARGE,
// OWNER_KEY_UNREADABLE, and the cache's own counts) needs no account and runs on Linux and macOS, unchanged. Their "served" half
// (the assertServed lines) is macOS-only at this checkpoint, for the premise of MR-572 point 1: on Linux no checkout account home
// can be bound in a test process, so the protective rules refuse the fixture's allowed call (UNCHECKABLE_INPUT, exit 2) before
// the cache is asked for an owner. On Linux each served line is therefore reported as a skipped subtest with the reason below:
// skipped, not passed. The call itself is still made on Linux, in the same place, so the refusal half sees the same sequence.
// On macOS (and anywhere else that is not Linux) servedHalf is assertServed and nothing else: no subtest, no change.
// The skip states its premise and checks it: if Linux ever answers one of these calls with anything but that refusal, the row
// fails and says the skip is stale, instead of going on skipping a half that could now be measured.
const MR573_LINUX_SKIP = "MR-573: the served half of this row is macOS-only at this checkpoint. On Linux no checkout account home can be bound in a test process, so the fixture's allowed call is refused (UNCHECKABLE_INPUT) before the cache is asked for an owner. Skipped, not passed: Linux does not cover this served half. The refusal half of this row runs on Linux.";
const servedHalf = async (t, reply, what = "served") => {
  if (process.platform !== "linux") { assertServed(reply, what); return; }
  assert.equal(reply.exitCode, 2, what + ": MR-573's premise on Linux is the account refusal (exit 2) for this call; the reply was " + JSON.stringify(reply) + ". If Linux can serve it now, the skip is stale: measure the served half");
  assert.match(reply.stderr, /the account guard directory cannot be determined[^\n]*\(UNCHECKABLE_INPUT\)/, what + ": the reason on the same reply (MR-573's premise)");
  await t.test("served half, macOS-only (MR-573): " + what, { skip: MR573_LINUX_SKIP }, () => {});
};

test("a history reached through a symbolic link is never served from the cache: the daemon sends the event to the hook, and the cache opens afresh every time", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, cacheEligible } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await startedProject(t, "irontrellis-daemon-link-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  // The warm path still works on the real path (so the fallback below is caused by the link, not by the setup).
  await servedHalf(t, await answerRequest(cache, p.request(), {}));
  // The same history through a directory symlink, as a config may name it.
  const alias = join(p.root, "alias");
  symlinkSync(dirname(p.history), alias);
  writeFileSync(p.configPath, JSON.stringify({ ...p.config, history: join(alias, basename(p.history)) }));
  assert.equal(cacheEligible(join(alias, basename(p.history)), {}), false);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "SYMLINKED_PATH" });
  // Any other caller of the cache: every event is a verifying open, so a target edit or a pin change is seen at once.
  const config = loadConfigFile(p.configPath), opens = cache.stats.opens;
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  assert.deepEqual([cache.stats.opens - opens, cache.stats.hits], [2, 0], "no reuse through a link");
  const pin = readFileSync(`${p.history}.head`), original = readFileSync(p.history);
  sameSizeEdit(p.history);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "INVALID_HISTORY", "a same-size edit of the link's target is refused");
  writeFileSync(p.history, original);
  cache.ownerFor(config, () => Date.now(), () => {}); // the restored history opens again
  const changed = Buffer.from(pin); changed[Math.floor(pin.length / 2)] ^= 0x01; writeFileSync(`${p.history}.head`, changed);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "ROLLBACK_DETECTED", "a changed pin beside the link's target is refused");
  assert.equal(cache.stats.hits, 0);
});

test("a witness policy reached through a symbolic link: the daemon sends the event to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, cacheEligible } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-policy-");
  const real = join(p.root, "policy.json"), link = join(p.root, "policy-link.json");
  writeFileSync(real, JSON.stringify({ minimum: 0 })); symlinkSync(real, link);
  assert.equal(cacheEligible(p.history, { IRONTRELLIS_WITNESS_POLICY: real }), true);
  assert.equal(cacheEligible(p.history, { IRONTRELLIS_WITNESS_POLICY: link }), false);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const request = p.request();
  assert.deepEqual(await answerRequest(cache, { ...request, env: { ...request.env, IRONTRELLIS_WITNESS_POLICY: link } }, { IRONTRELLIS_WITNESS_POLICY: link }), { fallback: "SYMLINKED_PATH" });
  assert.equal(cache.stats.opens, 0, "nothing was opened for it");
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
test("bounded digest reads: a huge sparse file, a FIFO in place of a regular file and a file growing while read never block or run unbounded; nothing is cached then", { skip: !unix, timeout: 60_000 }, async (t) => {
  const { OwnerCache, historyContentDigest, DIGEST_CAPS } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await startedProject(t, "irontrellis-daemon-bounded-");
  assert.equal(typeof historyContentDigest(p.history, {}), "string");
  const timed = (fn) => { const t0 = process.hrtime.bigint(); const v = fn(); return { v, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };
  // Huge and sparse: over the side-file cap, refused from its size alone (no read).
  const side = `${p.history}.refusals.log`;
  writeFileSync(side, ""); truncateSync(side, DIGEST_CAPS.other + 1);
  const huge = timed(() => historyContentDigest(p.history, {}));
  assert.equal(huge.v, undefined); assert.ok(huge.ms < 1000, `${huge.ms} ms`);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const config = loadConfigFile(p.configPath);
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  assert.deepEqual([cache.stats.opens, cache.stats.hits], [2, 0], "not hashable: every event opens afresh");
  rmSync(side);
  // A FIFO where a trusted regular file is expected: opened non-blocking, seen as not regular, no read.
  assert.equal(spawnSync("mkfifo", [side]).status, 0);
  const fifo = timed(() => historyContentDigest(p.history, {}));
  assert.equal(fifo.v, undefined); assert.ok(fifo.ms < 1000, `${fifo.ms} ms`);
  rmSync(side);
  // A file a writer keeps growing: each digest reads at most the size it found first, so every call ends.
  writeFileSync(side, "");
  const writer = spawnBounded(process.execPath, ["-e", "const fs=require('node:fs');const b=Buffer.alloc(65536,120);const end=Date.now()+1500;while(Date.now()<end)fs.appendFileSync(process.argv[1],b);", "--", side], { stdio: "ignore" }, { limitMs: HANG_MS });
  const done = writer.ended; // MR-475 item 3: bound (killed past HANG_MS, the wait then rejects naming the command)
  let calls = 0, worst = 0;
  const until = Date.now() + 1200;
  while (Date.now() < until) { const r = timed(() => historyContentDigest(p.history, {})); calls += 1; worst = Math.max(worst, r.ms); assert.ok(r.v === undefined || typeof r.v === "string"); }
  await done;
  assert.ok(calls > 0 && worst < 2000, `${calls} calls, worst ${worst} ms`);
});

test("a history whose identity changes during the decision: the cached entry is dropped and the allow is not sent (the hook decides)", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-race-");
  // A deterministic seam: the real fingerprint, plus a marker that can change between the reuse check and the re-check.
  let armed = false, marker = 0;
  const { historyFingerprint } = await import("../dist/daemon.js");
  const fingerprint = (h) => { const value = `${historyFingerprint(h)}#${marker}`; if (armed) { armed = false; marker += 1; } return value; };
  const cache = new OwnerCache({ fingerprint });
  t.after(() => cache.close());
  const first = await answerRequest(cache, p.request(), {}), second = await answerRequest(cache, p.request(), {});
  assert.deepEqual([first.exitCode, second.exitCode], [0, 0], `${first.stderr}${second.stderr}`);
  assert.equal(cache.stats.hits, 1, "the second event was served warm");
  // The next reuse check sees the old identity; the re-check after the decision sees a new one.
  armed = true;
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "CHANGED_DURING_DECISION" });
  const opens = cache.stats.opens;
  assert.equal((await answerRequest(cache, p.request(), {})).exitCode, 0);
  assert.equal(cache.stats.opens, opens + 1, "the entry was dropped: the next event opens afresh");
  // A refusal is sent as decided: the re-check never turns a deny into anything else.
  await answerRequest(cache, p.request(), {});
  armed = true;
  const denied = await answerRequest(cache, p.request("Write", { file_path: `${p.project}/a.txt`, content: "x" }), {});
  assert.equal(denied.exitCode, 2, JSON.stringify(denied));
  assert.match(denied.stderr, /^\nIronTrellis · DENY: claude-code may not write files in app \(ACTION_NOT_ALLOWED; /, "the refusal is sent as decided: " + denied.stderr);
});

// GUARD-FIX-03 (9 Nov 2026, Astra-Sec's read of 422dcca). A fresh open reconciles a crashed rotation and staged or retired
// owner keys (owner.ts settleOwnerKeyFilesLocked; witness-session.ts reads them too). While any such file is present, the
// history is never served from the cache: the event goes to the hook, and the cache opens afresh even with a frozen
// identity fingerprint. Each family is shown on its own.
const RECONCILED_FAMILIES = [".rotation.pending.json", ".owner-key.pending.json", ".owner-next-key.pending.json"];
for (const suffix of RECONCILED_FAMILIES) test(`a history with ${suffix} beside it (a pending rotation or a staged key) is never served from the cache`, { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await startedProject(t, "irontrellis-daemon-family-");
  const config = loadConfigFile(p.configPath);
  {
    const frozen = () => "frozen"; // identity can't see anything: only the eligibility rule can refuse reuse
    const cache = new OwnerCache({ fingerprint: frozen });
    t.after(() => cache.close());
    await servedHalf(t, await answerRequest(cache, p.request(), {}), `${suffix}: served while absent`);
    writeFileSync(`${p.history}${suffix}`, "{}", { mode: 0o600 });
    assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "PENDING_KEY_OR_ROTATION_FILE" }, suffix);
    // The cache itself, frozen identity and all: the warm handle is not reused while the file is there. (That fresh open
    // may reconcile the file away, as any fresh open does: an invalid pending rotation record is dropped.)
    const opens = cache.stats.opens, hits = cache.stats.hits;
    cache.ownerFor(config, () => Date.now(), () => {});
    assert.deepEqual([cache.stats.opens - opens, cache.stats.hits - hits], [1, 0], `${suffix}: a fresh open, no reuse`);
    rmSync(`${p.history}${suffix}`, { force: true });
    await servedHalf(t, await answerRequest(cache, p.request(), {}), `${suffix}: served again once it is gone`);
  }
});

test("an unknown side file, too many side files or too large a directory: the hook decides; the walk stays bounded", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, NAMESPACE_CAPS } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-walk-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const timed = async (request) => { const t0 = process.hrtime.bigint(); const r = await answerRequest(cache, request, {}); return { r, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };
  writeFileSync(`${p.history}.something-new`, "x");
  assert.deepEqual((await timed(p.request())).r, { fallback: "UNKNOWN_SIDE_FILE" });
  rmSync(`${p.history}.something-new`);
  for (let i = 0; i <= NAMESPACE_CAPS.ordinarySideFiles; i += 1) writeFileSync(`${p.history}.writer-lock${i === 0 ? "" : `-x${i}`}`, "");
  // The count is checked before any name is judged.
  assert.deepEqual((await timed(p.request())).r, { fallback: "TOO_MANY_SIDE_FILES" });
  for (const name of readdirSync(dirname(p.history))) if (name.startsWith(`${basename(p.history)}.writer-lock`)) rmSync(join(dirname(p.history), name));
  await servedHalf(t, (await timed(p.request())).r, "served again");
  for (let i = 0; i < NAMESPACE_CAPS.entries + 1; i += 1) writeFileSync(join(dirname(p.history), `zz-${i}`), "");
  const large = await timed(p.request());
  assert.deepEqual(large.r, { fallback: "DIRECTORY_TOO_LARGE" });
  assert.ok(large.ms < 2000, `${large.ms} ms`);
});

test("the side-file budget counts names OTHER than the history: exactly 64 others pass the count, the 65th trips it (Astra-Sec, vm-final-01 review)", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, NAMESPACE_CAPS } = await import("../dist/daemon.js");
  assert.equal(NAMESPACE_CAPS.ordinarySideFiles, 64);
  const p = await startedProject(t, "irontrellis-daemon-sidecap-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const dir = dirname(p.history), base = basename(p.history);
  // The ordinary side files the project already has (the history itself, retired key files and bundles are not counted).
  const others = () => readdirSync(dir).filter((n) => n.startsWith(`${base}.`) && !/^\.owner-key\.[A-Za-z0-9._-]+\.retired\.json$/.test(n.slice(base.length)) && !/^\.key-event-\d+\.bundle\.json$/.test(n.slice(base.length))).length;
  const existing = others();
  assert.ok(existing > 0 && existing < 64, `the project has ${existing} ordinary side files`);
  // Only 21 side-file names are known, so the names that make up 64 are unknown ones: under the cap the walk finishes and
  // judges them (UNKNOWN_SIDE_FILE); over it, the walk stops on the count (TOO_MANY_SIDE_FILES). The difference is the boundary.
  for (let i = 0; i < 64 - existing; i += 1) writeFileSync(`${p.history}.extra-${i}`, "");
  assert.equal(others(), 64);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "UNKNOWN_SIDE_FILE" }, "64 other names: within the budget");
  writeFileSync(`${p.history}.extra-last`, "");
  assert.equal(others(), 65);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_SIDE_FILES" }, "65 other names: over it");
});

test("the pin is never read whole outside the bounded digest: a huge pin, or a pin that is a link, sends the event to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, historyFingerprint, DIGEST_CAPS } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-pin-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const pin = readFileSync(`${p.history}.head`);
  truncateSync(`${p.history}.head`, DIGEST_CAPS.other + 1);
  const t0 = process.hrtime.bigint(); historyFingerprint(p.history, {}); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(ms < 200, `the fingerprint reads no content: ${ms} ms`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" });
  writeFileSync(join(p.root, "pin-target"), pin); rmSync(`${p.history}.head`); symlinkSync(join(p.root, "pin-target"), `${p.history}.head`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" });
  assert.equal(cache.stats.opens, 0, "nothing was opened by the daemon for these events");
});

// GUARD-FIX-04 (9 Nov 2026, Astra-Sec's read of 6942b65). A key-reference owner signer (a command with passEnv names,
// Vault Transit's token, namespace and CA, ssh-agent) signs through the daemon's own environment, which the client neither
// sends nor can be compared on. Such a history always goes to the hook, before any open or signature, whichever side holds
// the signing credential; only a plain local key file is served from the cache.
const keyReferenceFile = (history, signer) => {
  const local = JSON.parse(readFileSync(`${history}.owner-key.json`, "utf8"));
  writeFileSync(`${history}.owner-key.json`, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: local.keyId, scheme: local.scheme, publicKey: local.credential, signer }), { mode: 0o600 });
};
for (const [label, signerOf, variable] of [
  ["a command reference with a passEnv name", (marker) => ({ kind: "command", argv: [process.execPath, "-e", `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "signed")`], passEnv: ["IT_SIGN_TOKEN"] }), "IT_SIGN_TOKEN"],
  ["a Vault Transit reference (ambient token)", () => ({ kind: "vault-transit", address: "https://vault.invalid:8200", key: "irontrellis-owner" }), "VAULT_TOKEN"],
]) for (const side of ["the daemon", "the client"]) test(`${label}, the signing variable set only for ${side}: the hook decides, before any open or signature`, { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-keyref-");
  const marker = join(p.root, "signed.marker");
  keyReferenceFile(p.history, signerOf(marker));
  const before = sideFilesOf(p.history);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const request = p.request();
  const reply = await answerRequest(cache, side === "the client" ? { ...request, env: { ...request.env, [variable]: "client-credential" } } : request, side === "the daemon" ? { [variable]: "daemon-credential" } : {});
  // The behavior first: nothing was opened, signed or written.
  assert.equal(cache.stats.opens, 0, "nothing opened by the daemon");
  assert.equal(existsSync(marker), false, "the command signer never ran");
  assert.deepEqual(sideFilesOf(p.history), before, "the history and its side files are unchanged");
  assert.deepEqual(reply, { fallback: "KEY_REFERENCE_SIGNER" });
});
const sideFilesOf = (history) => Object.fromEntries(readdirSync(dirname(history)).filter((n) => n === basename(history) || n.startsWith(`${basename(history)}.`)).sort()
  .map((n) => { const path = join(dirname(history), n); return [n, statSync(path).isFile() ? readFileSync(path).toString("base64") : "dir"]; }));

test("a plain local owner key file is served from the cache; an unreadable one goes to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = await startedProject(t, "irontrellis-daemon-localkey-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  await servedHalf(t, await answerRequest(cache, p.request(), {}), "a local key: served");
  const key = readFileSync(`${p.history}.owner-key.json`);
  writeFileSync(`${p.history}.owner-key.json`, "{ not json", { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "OWNER_KEY_UNREADABLE" });
  writeFileSync(`${p.history}.owner-key.json`, key, { mode: 0o600 });
  writeFileSync(`${p.history}.refusals.rendered.log`, "{}\n", { mode: 0o600 });
  await servedHalf(t, await answerRequest(cache, p.request(), {}), "the rendered refusal side log is a known non-trust file: still served");
});

// Astra-Sec's integration note on 5a7b6e2: beside the hand-written records, a schema-valid Vault Transit reference built
// and parsed by core itself (keyReference, keyReferenceText, loadOwnerKeyFile). The rule is the key file's version alone.
test("a schema-valid Vault Transit owner key reference (built and loaded by core) goes to the hook before any open", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { keyReference, keyReferenceText, loadOwnerKeyFile } = await import("@ramex-labs/irontrellis");
  const p = await startedProject(t, "irontrellis-daemon-vaultref-");
  const local = JSON.parse(readFileSync(`${p.history}.owner-key.json`, "utf8"));
  const reference = keyReference({ keyId: local.keyId, publicKey: local.credential, signer: { kind: "vault-transit", address: "https://vault.invalid:8200", mount: "transit", key: "irontrellis-owner", keyVersion: 1 } });
  writeFileSync(`${p.history}.owner-key.json`, keyReferenceText(reference), { mode: 0o600 });
  assert.equal(typeof loadOwnerKeyFile(`${p.history}.owner-key.json`).signHash, "function", "core loads it as a reference signer (schema-valid)");
  const before = sideFilesOf(p.history);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const reply = await answerRequest(cache, p.request(), { VAULT_TOKEN: "daemon-credential" });
  assert.equal(cache.stats.opens, 0, "nothing opened by the daemon");
  assert.deepEqual(sideFilesOf(p.history), before, "the history and its side files are unchanged");
  assert.deepEqual(reply, { fallback: "KEY_REFERENCE_SIGNER" });
});

// GUARD-RETIRED-01 (9 Nov 2026; the founder's question, the Coordinator's ruling (a)). A history whose owner key was rotated
// keeps retired key files (<history>.owner-key.<fragment>[-N].retired.json). They are trusted inputs (the witness path reads
// up to 256), so they are hashed with the other trusted files instead of sending every event to the hook: any change to
// one, or to the set, reopens the history. Pending key files and .rotation.pending.json still go to the hook.
const retiredFiles = (history) => readdirSync(dirname(history)).filter((n) => n.startsWith(`${basename(history)}.owner-key.`) && n.endsWith(".retired.json"));
const flipByte = (path) => { const b = readFileSync(path); b[Math.floor(b.length / 2)] ^= 0x01; writeFileSync(path, b, { mode: 0o600 }); };

// ROTATED-RESUME-01 (core f7f301b): a key change writes a checkpoint signed by the new key, so an open with the owner key
// loaded resumes from it instead of replaying and rewriting the snapshot (new inodes) every time, which kept the identity
// check from ever letting the handle be kept. This test was expected red (todo) until that fix; it is a real test now.
test("a rotated history (retired owner key files beside it) is served from the cache and answers as a fresh hook does", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = await startedProject(t, "irontrellis-daemon-rotated-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  assertServed(await answerRequest(cache, p.request(), {}), "served before the rotation");
  // Another handle rotates the owner key: the history gains the rotation, the old key file is archived as retired.
  const other = openOwner(loadConfigFile(p.configPath), () => Date.now());
  const rotated = await other.rotateOwnerKey({ reason: "test rotation" });
  other.close();
  assert.equal(typeof rotated.checkpointEventId, "string", `the key change wrote its checkpoint under the new key: ${JSON.stringify(rotated.checkpoint)}`);
  assert.ok(retiredFiles(p.history).length >= 1, `a retired key file: ${retiredFiles(p.history)}`);
  const opens = cache.stats.opens, hits = cache.stats.hits;
  const request = p.request();
  const viaDaemon = await answerRequest(cache, request, {});
  assertServed(viaDaemon, `served after the rotation, not sent to the hook: ${JSON.stringify(viaDaemon)}`);
  assert.equal(cache.stats.opens, opens + 1, "the rotation reopened the history");
  // The same event through a fresh hook gives the same reply. LANE-ROWS-02 (19 Dec 2026), fixture only: the fresh hook is runHook in
  // this process with no cache (its own verifying open), not the launcher: at this head the launcher refuses a host event that is
  // not in the account form on Linux and macOS, which would compare the daemon's answer with the account refusal. The comparison
  // itself (exit code and standard output, equal) is unchanged.
  const viaHook = await runHook(PROTOCOLS["claude-code"], "PreToolUse", JSON.parse(request.stdin), { env: p.env, cwd: p.project, now: () => Date.now(), protectEnv: p.env });
  assert.deepEqual([viaDaemon.exitCode, viaDaemon.stdout], [viaHook.exitCode, viaHook.stdout]);
  // Then it is served from the cache. (The first open after a rotation rewrites the snapshot, so that handle isn't kept and
  // the next event opens once more, as for any open that rewrites the snapshot; after that, hits.)
  for (let i = 0; i < 3; i += 1) assertServed(await answerRequest(cache, p.request(), {}));
  assert.ok(cache.stats.opens <= opens + 2, `at most one more open: ${cache.stats.opens - opens}`);
  assert.ok(cache.stats.hits >= hits + 2, `served from the cache: ${cache.stats.hits - hits} hits`);
});

test("a retired key file's bytes, or the set of retired key files, changed under a frozen identity: the cache reopens", { skip: !unix }, async (t) => {
  const { OwnerCache } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = await startedProject(t, "it-rk-edit-");
  const config = loadConfigFile(p.configPath);
  const other = openOwner(config, () => Date.now()); await other.rotateOwnerKey({ reason: "test rotation" }); other.close();
  const [retired] = retiredFiles(p.history);
  const cache = new OwnerCache({ fingerprint: () => "frozen" }); // identity can't see anything: only the content digest can
  t.after(() => cache.close());
  const use = () => cache.ownerFor(config, () => Date.now(), () => {});
  // Warm (the first open after the rotation rewrites the snapshot, so it takes up to two opens before a hit).
  for (let i = 0; i < 3 && cache.stats.hits === 0; i += 1) use();
  assert.ok(cache.stats.hits >= 1 && cache.stats.opens <= 2, `warm: ${cache.stats.opens} opens, ${cache.stats.hits} hits`);
  for (const [label, change] of [
    ["a retired file's bytes edited", () => flipByte(join(dirname(p.history), retired))],
    ["a retired file added", () => writeFileSync(`${p.history}.owner-key.extra-2.retired.json`, readFileSync(join(dirname(p.history), retired)), { mode: 0o600 })],
    ["a retired file removed", () => rmSync(`${p.history}.owner-key.extra-2.retired.json`)],
  ]) {
    const opens = cache.stats.opens, hits = cache.stats.hits;
    change();
    try { use(); } catch { /* an edited key may make the fresh open refuse it: still not a reuse */ }
    assert.deepEqual([cache.stats.opens - opens, cache.stats.hits - hits], [1, 0], `${label}: reopened, not reused`);
  }
});

test("retired key files the cache can't trust safely go to the hook: 257 of them, a link, a name outside the grammar", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = await startedProject(t, "it-rk-bounds-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const key = readFileSync(`${p.history}.owner-key.json`);
  writeFileSync(join(p.root, "retired-target.json"), key, { mode: 0o600 });
  symlinkSync(join(p.root, "retired-target.json"), `${p.history}.owner-key.linked.retired.json`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" }, "a link");
  rmSync(`${p.history}.owner-key.linked.retired.json`);
  writeFileSync(`${p.history}.owner-key.bad name.retired.json`, key, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "UNKNOWN_SIDE_FILE" }, "a name outside the grammar");
  rmSync(`${p.history}.owner-key.bad name.retired.json`);
  for (let i = 0; i < 257; i += 1) writeFileSync(`${p.history}.owner-key.k${i}.retired.json`, key, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_RETIRED_KEYS" }, "257 retired files");
  rmSync(`${p.history}.owner-key.k256.retired.json`);
  assertServed(await answerRequest(cache, p.request(), {}), "256 retired files: served");
  assert.equal(cache.stats.opens, 1, "nothing was opened for the refused events");
});

// Astra-Sec, GUARD-RETIRED-01 integration note 1: every rotation leaves a retired key file AND a key-event bundle, so the
// budget is per family. Production-shaped: one real rotation gives a real retired file and a real bundle; 256 of each (as
// 256 rotations leave) are served; one more of either family goes to the hook, naming that family. With one shared cap of
// 320 names (the code before), the 512 names went to the hook.
test("side-file budget per family: 256 retired key files and 256 key-event bundles (256 rotations) are served; a 257th of either goes to the hook", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = await startedProject(t, "irontrellis-daemon-family-caps-");
  const owner = openOwner(loadConfigFile(p.configPath), () => Date.now());
  await owner.rotateOwnerKey({ reason: "test rotation" });
  const exported = await owner.exportKeyEvents();
  owner.close();
  const [retiredName] = retiredFiles(p.history);
  const bundle = exported.find((e) => e.path !== undefined)?.path;
  assert.ok(retiredName !== undefined && bundle !== undefined, `a real retired file and a real bundle: ${JSON.stringify(exported)}`);
  const retired = readFileSync(join(dirname(p.history), retiredName)), bundleBytes = readFileSync(bundle);
  for (let i = 0; i < 255; i += 1) {
    writeFileSync(`${p.history}.owner-key.pad-${i}.retired.json`, retired, { mode: 0o600 });
    writeFileSync(`${p.history}.key-event-${1000 + i}.bundle.json`, bundleBytes);
  }
  assert.equal(retiredFiles(p.history).length, 256);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  // The behavior first: 256 + 256 (and the ordinary side files) are served from the cache.
  for (let i = 0; i < 3; i += 1) assertServed(await answerRequest(cache, p.request(), {}), `served with 256 retired files and 256 bundles (${i})`);
  assert.ok(cache.stats.hits >= 1, `from the cache: ${cache.stats.hits} hits`);
  writeFileSync(`${p.history}.key-event-9999.bundle.json`, bundleBytes);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_KEY_EVENT_BUNDLES" }, "257 bundles");
  rmSync(`${p.history}.key-event-9999.bundle.json`);
  writeFileSync(`${p.history}.owner-key.pad-extra.retired.json`, retired, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_RETIRED_KEYS" }, "257 retired files");
});

test("a retired key file that appears between the reuse check and the post-decision re-check: no allow is sent", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest, historyFingerprint } = await import("../dist/daemon.js");
  const p = await startedProject(t, "it-rk-race-");
  let armed = false;
  const key = readFileSync(`${p.history}.owner-key.json`);
  // The real fingerprint; when armed, a retired key file is written right after the reuse check took its sample.
  const fingerprint = (h) => { const value = historyFingerprint(h); if (armed) { armed = false; writeFileSync(`${h}.owner-key.late.retired.json`, key, { mode: 0o600 }); } return value; };
  const cache = new OwnerCache({ fingerprint });
  t.after(() => cache.close());
  await answerRequest(cache, p.request(), {}); await answerRequest(cache, p.request(), {});
  assert.equal(cache.stats.hits, 1, "warm");
  armed = true;
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "CHANGED_DURING_DECISION" });
  const opens = cache.stats.opens;
  assertServed(await answerRequest(cache, p.request(), {}));
  assert.equal(cache.stats.opens, opens + 1, "the next event reopens with the new retired file in the digest");
});

// CHECKPOINT-READER-PINS (Astra-Sec 20261110T205237Z item 4): the per-reader pin cache is a trusted resume input. It is hashed
// with the history's other trusted files (bounded, non-blocking, no-follow, at its own 1 MiB cap): any change to it means a
// fresh open; a link, a non-regular file or one over the cap is never hashed, so nothing is reused; unchanged, the warm
// handle is reused. It is never UNKNOWN_SIDE_FILE.
test("the reader-pin cache: absent/present, same-size mutation and rename-over change the digest; a symlink, a FIFO and an over-cap file are never reused; unchanged, the warm handle is", MAC_ONLY_MR572, async (t) => {
  const { OwnerCache, answerRequest, historyContentDigest, DIGEST_CAPS, TRUSTED_SUFFIXES } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  assert.ok(TRUSTED_SUFFIXES.includes(".reader-pins"));
  assert.equal(DIGEST_CAPS.readerPins, 1024 * 1024);
  const p = await startedProject(t, "irontrellis-daemon-pins-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const config = loadConfigFile(p.configPath);
  const pins = `${p.history}.reader-pins`;
  const warm = () => { const opens = cache.stats.opens, hits = cache.stats.hits; cache.ownerFor(config, () => Date.now(), () => {}); return [cache.stats.opens - opens, cache.stats.hits - hits]; };
  const absent = historyContentDigest(p.history, {});
  assert.equal(typeof absent, "string");
  warm();
  assert.deepEqual(warm(), [0, 1], "absent, unchanged: the warm handle is reused");
  writeFileSync(pins, "a".repeat(64) + "\n", { mode: 0o600 });
  const present = historyContentDigest(p.history, {});
  assert.notEqual(present, absent, "absent -> present changes the digest");
  assertServed(await answerRequest(cache, p.request(), {}), "a present cache is a known side file (never UNKNOWN_SIDE_FILE)");
  assert.deepEqual(warm(), [0, 1], "present, unchanged: reused");
  writeFileSync(pins, "b".repeat(64) + "\n", { mode: 0o600 });
  assert.notEqual(historyContentDigest(p.history, {}), present, "same size, other bytes: another digest");
  assert.deepEqual(warm(), [1, 0], "a mutated cache: a fresh open");
  writeFileSync(`${pins}.next`, "c".repeat(64) + "\n", { mode: 0o600 }); renameSync(`${pins}.next`, pins);
  assert.deepEqual(warm(), [1, 0], "renamed over: a fresh open");
  assert.deepEqual(warm(), [0, 1], "then unchanged: reused again");
  const hold = `${p.history}.pins-real`; renameSync(pins, hold); symlinkSync(hold, pins);
  assert.equal(historyContentDigest(p.history, {}), undefined, "a symlink is never followed or hashed");
  assert.deepEqual([warm(), warm()], [[1, 0], [1, 0]], "never reused while it is a link");
  rmSync(pins); renameSync(hold, pins);
  rmSync(pins); assert.equal(spawnSync("mkfifo", [pins]).status, 0);
  assert.equal(historyContentDigest(p.history, {}), undefined, "a FIFO is not hashed (and does not block)");
  rmSync(pins); writeFileSync(pins, "", { mode: 0o600 }); truncateSync(pins, DIGEST_CAPS.readerPins + 1);
  assert.equal(historyContentDigest(p.history, {}), undefined, "over the 1 MiB cap: not hashed");
  assert.deepEqual(warm(), [1, 0], "never reused over the cap");
  rmSync(pins);
  assert.equal(historyContentDigest(p.history, {}), absent, "removed: back to the absent digest");
});
