/**
 * End-to-end tests of the built `irontrellis-hook` binary: recorded stdin
 * samples for each host protocol (shaped after the documents cited in
 * src/protocols/*.ts) are piped through the command in a temporary project,
 * and stdout JSON, exit codes, the history and the handover file are checked.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { chmodSync, rmSync, existsSync, mkdtempSync, readFileSync, statSync, writeFileSync, mkdirSync, symlinkSync, lstatSync, readdirSync, realpathSync, openSync, closeSync, constants as fsConstants } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { commitTerms, createLocalDomain, createLocalOwner, keyPairFromPrivateKey, openHistoryStore, openLocalOwner, openLocalRuntime, openLocalSimulation, signHashWith } from "@ramex-labs/irontrellis";
import { mergeSettings, planSettings, writeSettingsAtomically, validateConfig, renderTemplate, mapTool, PROTOCOLS, controlCommand, protection, protectedTargets, hookEntryProgram, runHook, FILE_TOOLS } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";
// MR-586 A1: the rc.3 install commands of five rows below (no --scope, --command) are usage errors on Linux and macOS now; each row
// states that refusal word for word there, with its settings file untouched, and keeps its rc.3 body for a Windows host.
import { ACCOUNT_HOST, INSTALL_NEEDS_SCOPE, INSTALL_UNKNOWN_COMMAND_OPTION, assertInstallUsage } from "./support/rc4-account-commands.mjs";
import { dirLink, fileLinkOrPremise } from "./support/links.mjs";
import { shOrPremise } from "./support/win-shell.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { hookCalls } from "./support/hook-settle.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs"; import { boundCheckoutAccount, macProjectSet } from "./support/mac-account.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";

const WINDOWS = process.platform === "win32";
/**
 * MR-464: on Windows, install writes Codex's and Cursor's entries as `irontrellis-hook <agent> <event>`, found through PATH
 * (README), with no wrapper. The host here: cmd.exe running the installed entry, with a PATH folder holding npm's kind of shim
 * for this checkout's launcher (irontrellis-hook.cmd).
 */
function windowsHost(dir) {
  const shim = realpathSync(tracked(mkdtempSync(join(tmpdir(), "path-shim-"))));
  writeFileSync(join(shim, "irontrellis-hook.cmd"), `@"${process.execPath}" "${BIN}" %*\r\n`);
  const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== "PATH"));
  const env = { ...base, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME, PATH: `${shim};${process.env.PATH}` };
  const host = (command, payload, extra = {}) => { const r = noHang(spawnSync(process.env.ComSpec ?? "cmd.exe", ["/d", "/s", "/c", command], { cwd: dir, input: JSON.stringify(payload), encoding: "utf8", env: CALLS.env({ ...env, ...extra }), windowsVerbatimArguments: true, timeout: HANG_MS }), "cmd.exe running the hook command: " + command); CALLS.settleSync(r.pid); return r; };
  return { shim, env, host };
}
// KNOWN-ISSUES 60's names, read from the module object so this file still loads on a build without them (a contrast run
// then fails in the KI 60 test on the behavior: the PATH stub receives the call).
const { hookCommand, CODEX_HOOK_WRAPPER, CURSOR_HOOK_WRAPPER } = await import("../dist/index.js");
const { FORMAT1_TEST_TOOLING } = await import("@ramex-labs/irontrellis/internal-format1"); // A-185.3 / A-194: older formats are test tooling

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
/** What install claude-code writes by default: the /bin/sh wrapper with this node (as PATH names it, when PATH's node is this one) and the launcher's real path. */
const DEFAULT_NODE = (() => {
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (dir === "") continue;
    try { if (statSync(join(dir, "node")).isFile() && realpathSync(join(dir, "node")) === realpathSync(process.execPath)) return join(dir, "node"); } catch { /* next */ }
  }
  return process.execPath;
})();
const OURS = hookEntryProgram(DEFAULT_NODE, realpathSync(BIN));
// MR-464: the entry install writes by default on this host, as one string. POSIX: the /bin/sh wrapper (OURS; hookCommand for
// Codex and Cursor). Windows: Claude Code's exec form (node, launcher, then the arguments; hookExecArgv) and Codex's and
// Cursor's bare irontrellis-hook through PATH (README).
const { hookExecArgv } = await import("../dist/setup.js");
const defaultEntry = (agent, event) => (process.platform === "win32"
  ? (agent === "claude-code" ? [...hookExecArgv(process.env), "claude-code", event].join(" ") : `irontrellis-hook ${agent} ${event}`)
  : (agent === "claude-code" ? `${OURS} claude-code ${event}` : `${hookCommand(process.env, agent)} ${agent} ${event}`));
/** A handler as one string: the exec form's command and args joined, else the command. */
const entryOf = (h) => (Array.isArray(h.args) ? [h.command, ...h.args].join(" ") : h.command);
const DAY = 86_400_000;

// Per-user state (~/.irontrellis) is redirected into a temporary directory for the whole run.
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
// Item 17 step 1 (STEP-1-DESIGN-02 section 6): the race-safe wait; each hook call below waits until its processes have ended.
const CALLS = hookCalls(); const MAC = macProjectSet({ reserve: { projects: 72, spareHomes: 4 } }); // MR-586 addendum 8 (3): on macOS each project() has a private test account, published before its first host event; reserved up front, because some tests below also call the product in this process (boundCheckoutAccount)
const RISK = "--i-understand-same-user-risk";

/** Run the command in `cwd` with `stdin`; returns { code, stdout, stderr, json }. */
function run(args, { cwd, stdin = "", env = {}, stdio } = {}) { // stdio: the child's streams when a test supplies one itself (KI60-R1: a host stream that takes no bytes); a stream so given is not captured
  const mac = MAC?.of(cwd); mac?.beforeRun(args, { ...process.env, ...env }); if (mac) args = mac.args(args);
  const r = noHang(spawnSync(process.execPath, [BIN, ...args], { cwd, input: stdin, encoding: "utf8", env: CALLS.env(mac ? mac.env({ ...process.env, ...env }, args) : { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME, ...env }), timeout: HANG_MS, ...(stdio === undefined ? {} : { stdio }) }), "irontrellis-hook " + args.join(" "));
  CALLS.settleSync(r.pid);
  let json;
  try { json = (r.stdout ?? "").trim() === "" ? undefined : JSON.parse(r.stdout); } catch { json = undefined; }
  return claudeDeny(args, { code: r.status, stdout: r.stdout, stderr: r.stderr, json });
}
/**
 * A Claude Code PreToolUse deny is exit 2, the reason on stderr and nothing on stdout (the coordinator's GO for proposal A):
 * every such reply is given the deny's JSON shape here, so the assertions below read it alike, and a Claude Code deny that
 * comes back as JSON (or at another exit code) fails at once. ask and allow stay JSON at exit 0; Codex and Cursor as before.
 */
function claudeDeny(args, r) {
  const at = args.indexOf("claude-code");
  if (at < 0 || args[at + 1] !== "PreToolUse") return r;
  assert.notEqual(r.json?.hookSpecificOutput?.permissionDecision, "deny", `a Claude Code deny must be exit 2, not JSON: ${r.stdout}`);
  if (r.code !== 2 || r.stdout !== "") return r;
  assert.match(r.stderr, /^\nIronTrellis · DENY: /, "a Claude Code deny's stderr starts with a newline (its own line under Claude Code's label), then the state word");
  return { ...r, json: { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: r.stderr.slice(1).split("\n")[0] } } };
}
const hook = (agent, event, payload, cwd, env) => run([agent, event], { cwd, stdin: JSON.stringify(payload), env });

const project = () => realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-")))); const hookProject = () => MAC?.create("irontrellis-hook-") ?? project(); // a project whose host events are run: on macOS with its own test account
const configOf = (dir) => JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8"));
const historyOf = (dir) => resolve(dir, configOf(dir).history);
const events = (dir) => openHistoryStore(historyOf(dir)).state().events;
const ownerOf = (dir) => {
  const config = configOf(dir);
  // The hook creates format-2 histories (A-85): the default writer.
  return openLocalOwner({ historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
};
const sha = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const keyFileOf = (dir, hostSessionId) => join(`${historyOf(dir)}.sessions`, `${sha(hostSessionId)}.json`);
const handoverOf = (dir, hostSessionId) => join(`${historyOf(dir)}.handovers`, `${sha(hostSessionId)}.json`);
const setConfig = (dir, patch) => { const path = join(dir, "irontrellis-hook.json"); writeFileSync(path, JSON.stringify({ ...configOf(dir), ...patch })); };
// MR-586 addendum 9 (a). Since 1.0.0-rc.4, on macOS and Linux a project file is what the account approved, byte for byte: a
// policy changed afterwards (or one that names another host) is refused with one fixed sentence until the operator approves
// it again in their own terminal ("install <agent> --scope project --dir <project> [--fail-open] --write"), and fail-open
// comes from that approval alone, never from the project file. A test here cannot run that install (it needs a terminal and
// refuses a test run), so on macOS support/mac-account.mjs approve stands in for it: a second private test account home.
/** The one refusal of a project the account does not (or no longer) approve, as each host prints it. */
const CONFIG_UNVERIFIED = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
/** A Claude Code tool call of a project whose file is not the approved one: exit 2, nothing on stdout, exactly that sentence. */
function assertUnapproved(r, what) {
  assert.equal(r.code, 2, what + ": exit 2: " + r.stdout + r.stderr);
  assert.equal(r.stdout, "", what + ": nothing on standard output");
  assert.equal(r.stderr, "\nIronTrellis · DENY: " + CONFIG_UNVERIFIED + "\n", what + ": refused for the account record, word for word");
}
/** The same for a Codex tool call (the sentence alone on stderr) and a Cursor shell call (exit 2 and the permission answer deny). */
function assertUnapprovedCodex(r, what) {
  assert.equal(r.code, 2, what + ": exit 2: " + r.stdout + r.stderr);
  assert.equal(r.stdout, "", what + ": nothing on standard output");
  assert.equal(r.stderr, CONFIG_UNVERIFIED + "\n", what + ": refused for the account record, word for word");
}
function assertUnapprovedCursor(r, what) {
  assert.equal(r.code, 2, what + ": exit 2: " + r.stdout + r.stderr);
  assert.deepEqual(r.json, { permission: "deny", user_message: CONFIG_UNVERIFIED, agent_message: CONFIG_UNVERIFIED }, what + ": the permission answer is deny, for the account record, word for word");
  assert.equal(r.stderr, CONFIG_UNVERIFIED + "\n", what + ": the sentence on standard error too");
}
/** rc.4: an event the account entry cannot read as its own (malformed, not JSON, a missing field): one fixed text, before any policy is read. */
const INPUT_INVALID = "The hook input could not be read. [HOOK_INPUT_INVALID] Nothing was changed. Next: Check that the host sends the expected event and runs the hook installed for this agent. Run irontrellis doctor in your own terminal before retrying the call.";
/** rc.4: a session event of a project for which the account holds no installation. */
const NEEDS_INSTALL = "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
/** rc.4: what a session start tells the user when the operator approved the installation with fail-open. */
const FAIL_OPEN_WARNING = "IronTrellis is set to ALLOW tool calls when it fails for this installation. Run irontrellis doctor in your own terminal.";
/** macOS: the operator approves the project as it is now (see above). Elsewhere nothing: the project file decides, as in rc.3. */
const approveAgain = (dir, agent = "claude-code", options) => MAC?.of(dir)?.approve(agent, options);
/**
 * setConfig, then on macOS: first the changed file is refused by name (a read-only call of the project's host in a session of
 * its own: it would be let through under any approved policy of this file), then the operator approves it. `failOpen`:
 * approved with fail-open (the project file's own failOpen has no effect in rc.4).
 */
function setApprovedConfig(dir, patch, { agent = "claude-code", failOpen = false } = {}) {
  setConfig(dir, patch);
  const mac = MAC?.of(dir);
  if (mac === undefined || mac.published === undefined) return;
  const what = "a policy changed after its approval (" + Object.keys(patch).join(", ") + ")", probe = join(dir, "unapproved-probe");
  if (agent === "claude-code") assertUnapproved(run(["claude-code", "PreToolUse"], { cwd: dir, stdin: JSON.stringify(claude.preToolUse(dir, "Read", { file_path: probe }, "unapproved-probe")) }), what);
  else if (agent === "codex") assertUnapprovedCodex(hook("codex", "PreToolUse", codex.preToolUse(dir, "update_plan", { plan: [] }, "unapproved-probe"), dir), what);
  else assertUnapprovedCursor(hook("cursor", "beforeShellExecution", cursor.shell(dir, "ls"), dir), what);
  mac.approve(agent, { failOpen });
}
/** Claude Code / Codex "no decision": exit 0, nothing on stdout. */
const assertDefer = (r, reason) => { assert.equal(r.code, 0, r.stderr); assert.equal(r.stdout, ""); if (reason !== undefined) assert.match(r.stderr, reason); };
const esc = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ---------------------------------------------------------------- recorded host events (see src/protocols/*.ts for the sources)

const claude = {
  sessionStart: (dir, session = "cc-session-1", source = "startup") => ({ session_id: session, transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source }),
  preToolUse: (dir, tool_name, tool_input, session = "cc-session-1") => ({ session_id: session, transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: "toolu_01ABC" }),
  stop: (dir, session = "cc-session-1") => ({ session_id: session, transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "Stop", stop_hook_active: false, last_assistant_message: "Done." }),
  sessionEnd: (dir, session = "cc-session-1", reason = "prompt_input_exit") => ({ session_id: session, transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionEnd", reason }),
};
const codex = {
  sessionStart: (dir, session = "thr_123") => ({ session_id: session, transcript_path: `${dir}/.codex/rollout.jsonl`, cwd: dir, hook_event_name: "SessionStart", model: "gpt-5-codex", source: "startup" }),
  preToolUse: (dir, tool_name, tool_input, session = "thr_123") => ({ session_id: session, transcript_path: `${dir}/.codex/rollout.jsonl`, cwd: dir, hook_event_name: "PreToolUse", model: "gpt-5-codex", permission_mode: "default", turn_id: "turn_1", tool_name, tool_input, tool_use_id: "call_1" }),
  sessionEnd: (dir, session = "thr_123") => ({ session_id: session, transcript_path: `${dir}/.codex/rollout.jsonl`, cwd: dir, hook_event_name: "SessionEnd", reason: "other" }),
};
const cursorBase = (dir, hook_event_name) => ({ conversation_id: "conv-1", generation_id: "gen-1", model: "claude-sonnet", hook_event_name, cursor_version: "2.3", workspace_roots: [dir], user_email: null, transcript_path: null });
const cursor = {
  sessionStart: (dir) => ({ ...cursorBase(dir, "sessionStart"), session_id: "conv-1", is_background_agent: false, composer_mode: "agent" }),
  shell: (dir, command) => ({ ...cursorBase(dir, "beforeShellExecution"), command, cwd: dir }),
  mcp: (dir, mcp_server_name, tool_name, tool_input = {}) => ({ ...cursorBase(dir, "beforeMCPExecution"), tool_name, tool_input, mcp_server_name, command: "npx server" }),
  preToolUse: (dir, tool_name, tool_input) => ({ ...cursorBase(dir, "preToolUse"), tool_name, tool_input, tool_use_id: "tu-1", cwd: dir }),
  stop: (dir) => ({ ...cursorBase(dir, "stop"), status: "completed", loop_count: 1 }),
  sessionEnd: (dir) => ({ ...cursorBase(dir, "sessionEnd"), session_id: "conv-1", reason: "completed", duration_ms: 1200, is_background_agent: false, final_status: "completed" }),
};

// ---------------------------------------------------------------- init

test("init: the default layout keeps the history, the owner key and the session keys outside the project", () => {
  const dir = project();
  const r = run(["init", "--agent", "claude-code", "--json"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.json.created, true);
  const stateDir = join(STATE_HOME, "projects", sha(dir).slice(0, 16));
  assert.equal(r.json.stateDir, stateDir);
  assert.equal(configOf(dir).history, join(stateDir, "history.jsonl"));
  // The project keeps only the config.
  assert.deepEqual(readdirSync(dir), ["irontrellis-hook.json"]);
  if (process.platform !== "win32") assert.equal(statSync(stateDir).mode & 0o777, 0o700); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  if (process.platform !== "win32") assert.equal(statSync(join(STATE_HOME, "projects")).mode & 0o777, 0o700); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  if (process.platform !== "win32") assert.equal(statSync(join(stateDir, "history.jsonl.owner-key.json")).mode & 0o777, 0o600); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  // The same-user warning is printed (stderr, so --json stays clean) and returned.
  assert.match(r.stderr, /WARNING: same-user layout/);
  assert.match(r.stderr, /no hard boundary between the agent and the owner key/);
  assert.match(r.stderr, /any run-shell grant is equivalent to owner authority/);
  assert.match(r.stderr, /keep the owner key in a signer that asks a person to approve each signature/);
  assert.doesNotMatch(r.stderr, /separate OS user/); // not supported for the hook in 1.0.0-rc.3: a hook started as another account is refused
  assert.ok(r.json.warnings.some((w) => /same-user layout/.test(w)));
  // The genesis commits the history to a next owner key (pre-rotation), whose file sits in the state directory until the operator moves it offline.
  // …and admits the hook's own connector agent and session (docs/API.md §2: it signs CONNECTOR refusals only).
  assert.deepEqual(events(dir).map((e) => e.type), ["DEPLOYMENT_INITIALIZED", "PRINCIPAL_CREATED", "AGENT_CREATED", "ROLE_CREATED", "AGENT_APPOINTED", "AGENT_CREATED", "RUNTIME_SESSION_ADMITTED"]);
  assert.equal(events(dir)[5].data.agentId, configOf(dir).connector.agentId);
  assert.equal(events(dir)[0].data.nextKeyDigests.length, 1);
  if (process.platform !== "win32") assert.equal(statSync(join(stateDir, "history.jsonl.owner-next-key.json")).mode & 0o777, 0o600); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  assert.ok(r.json.warnings.some((w) => w.includes("move it offline; pre-rotation only protects you if the next key is not on this host")));
  const config = configOf(dir);
  assert.equal(config.agentId, "claude-code");
  assert.equal(config.policy.unmapped, "ask");
  assert.deepEqual(config.decisions, { onAllow: "defer", onReadOnly: "defer" });
  assert.ok(config.policy.sideEffecting.some((x) => x.tool === "Bash" && x.action === "run-shell"));
  // Human output names the state directory (--verbose: every step; by default, one line).
  const human = run(["init", "--force", "--verbose"], { cwd: dir });
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, new RegExp(`state: ${esc(stateDir)} holds the history.*outside the project`));
  const plain = run(["init", "--force"], { cwd: dir });
  assert.equal(plain.code, 0, plain.stderr);
  assert.match(plain.stdout, /\nIts history and keys are in .*, outside the project: back that folder up separately\.\n/);
  assert.match(plain.stderr, /\n {2}- Same OS user: the agent runs as you, so it could read the owner key/);
  assert.equal(events(dir).length, 7); // idempotent on the same history (the connector session is reused)
  const refused = run(["init"], { cwd: dir });
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /exists/);
});

test("init refuses --allow run-shell unless the same-user risk is acknowledged", () => {
  const dir = project();
  const refused = run(["init", "--allow", "run-shell,write-file", "--expires", "+1d"], { cwd: dir });
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /refusing --allow run-shell: on the same OS user a run-shell grant is equivalent to owner authority/);
  assert.match(refused.stderr, /--i-understand-same-user-risk/);
  assert.ok(!existsSync(join(dir, "irontrellis-hook.json")));
  const r = run(["init", "--allow", "run-shell,write-file", "--expires", "+1d", RISK, "--json"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.json.grant, /^grant:claude-code:/);
  const grant = events(dir).find((e) => e.type === "AUTHORITY_GRANTED");
  assert.deepEqual(grant.data.grant.constraints.actions, ["run-shell", "write-file"]);
  assert.deepEqual(grant.data.grant.constraints.resources, [`repo:${dir}`]);
  // Actions that do not reach a shell need no acknowledgement.
  const other = project();
  assert.equal(run(["init", "--allow", "write-file"], { cwd: other }).code, 0);
});

test("init with a project-local --history writes a .gitignore into the state directory it creates", () => {
  const dir = project();
  const r = run(["init", "--history", ".irontrellis/history.jsonl", "--json"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  const gitignore = join(dir, ".irontrellis", ".gitignore");
  assert.deepEqual(r.json.gitignores, [gitignore]);
  assert.match(readFileSync(gitignore, "utf8"), /^\*$/m);
  if (process.platform !== "win32") assert.equal(statSync(join(dir, ".irontrellis")).mode & 0o777, 0o700); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  assert.equal(configOf(dir).history, join(dir, ".irontrellis", "history.jsonl"));
  assert.match(r.stderr, /NOTE: the history and owner key are inside the project/);
  // A history directly in the project root: no directory is created, so the note asks for a .gitignore entry instead.
  const flat = project();
  const f = run(["init", "--history", "trellis.jsonl", "--json"], { cwd: flat });
  assert.equal(f.code, 0, f.stderr);
  assert.deepEqual(f.json.gitignores, []);
  assert.match(f.stderr, /Add "trellis\.jsonl\*" to \.gitignore/);
});

test("init --history <existing> writes the owner and controller the history records, and verifies the config (M4)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  const store = MAC?.of(dir)?.root ?? tracked(mkdtempSync(join(tmpdir(), "irontrellis-existing-"))); // macOS: beside the project, where its test account can approve it
  const history = join(store, "shared.jsonl");
  const domain = createLocalDomain();
  const alice = await createLocalOwner({ historyFile: history, domain, owner: "principal:alice", controller: "controller:ops", now: () => Date.now() });
  await alice.createAgent({ id: "claude-code" });
  // A mismatching --owner is refused before anything is written.
  const wrong = run(["init", "--history", history, "--owner", "principal:bob"], { cwd: dir });
  assert.equal(wrong.code, 1);
  assert.match(wrong.stderr, /--owner principal:bob does not match the owner recorded .* \(principal:alice\)/);
  assert.ok(!existsSync(join(dir, "irontrellis-hook.json")));
  const r = run(["init", "--history", history, "--json"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.json.created, false);
  assert.ok(r.json.steps.some((s) => /config .* written and verified \(owner principal:alice, agent claude-code, controller controller:ops/.test(s)));
  const config = configOf(dir);
  assert.equal(config.owner, "principal:alice");
  assert.equal(config.controller, "controller:ops");
  // The config works: a session is admitted and a tool is decided.
  const start = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  assert.equal(start.code, 0, start.stderr);
  assert.match(start.json.hookSpecificOutput.additionalContext, /runtime session:cc-session-1, epoch 1/);
  const write = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Write", { file_path: `${dir}/a`, content: "" }), dir);
  assert.equal(write.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(write.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: claude-code may not write files in \S+ \(NO_AUTHORITY; write-file on repo:.*; head \d+\) The hook refused this call\. Ask the owner; the steps are in docs\/reference\/REFUSALS\.md under NO_AUTHORITY\.$/);
  // A history whose owner key is not next to it is refused (the hook could not admit sessions).
  const keyless = join(tracked(mkdtempSync(join(tmpdir(), "irontrellis-keyless-"))), "k.jsonl");
  writeFileSync(keyless, readFileSync(history));
  const noKey = run(["init", "--history", keyless], { cwd: hookProject() });
  assert.equal(noKey.code, 1);
  assert.match(noKey.stderr, /owner key .* is not at .*k\.jsonl\.owner-key\.json/);
});

// ---------------------------------------------------------------- Claude Code

test("claude-code: SessionStart admits a runtime session and reports the open duties and permissions", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  const r = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.json.hookSpecificOutput.hookEventName, "SessionStart");
  assert.equal(r.json.systemMessage, "IronTrellis is active. It checks tool calls sent to it before Claude Code decides.");
  const context = r.json.hookSpecificOutput.additionalContext;
  assert.match(context, /session cc-session-1 .* opens with 0 open duties\./);
  assert.match(context, new RegExp(`This session may run-shell on repo:${esc(dir)}\\.`));
  assert.match(context, /It may not write-file on repo:.*\(ACTION_NOT_ALLOWED\)/);
  assert.ok(context.includes(` Authorized calls use "defer" and read-only calls use "defer". "defer" leaves the decision to the host.`), "rc.4: the opening context names each decision word and says what defer means: " + context);
  const admitted = events(dir).find((e) => e.type === "RUNTIME_SESSION_ADMITTED" && e.data.agentId === "claude-code");
  assert.equal(admitted.data.sessionId, "session:cc-session-1");
  assert.equal(admitted.data.agentId, "claude-code");
  assert.equal(admitted.data.controllerId, "controller:irontrellis-hook");
  assert.equal(admitted.data.credentialScheme, "ed25519");
  const keyFile = keyFileOf(dir, "cc-session-1");
  assert.ok(!keyFile.startsWith(dir), "the session key lives outside the project");
  if (process.platform !== "win32") assert.equal(statSync(keyFile).mode & 0o777, 0o600); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  const key = JSON.parse(readFileSync(keyFile, "utf8"));
  assert.equal(key.credential, admitted.data.credentialPublicKey);
  assert.equal(key.keyId, admitted.data.credentialKeyId);
  assert.equal(key.hostSessionId, "cc-session-1");
  // Resuming the same session writes nothing new.
  const before = events(dir).length;
  const resume = hook("claude-code", "SessionStart", claude.sessionStart(dir, "cc-session-1", "resume"), dir);
  assert.equal(resume.code, 0, resume.stderr);
  assert.equal(events(dir).length, before);
});

test("claude-code: parallel sessions of one agent are serialized; a session that ended is fenced by the next (M3)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(hook("claude-code", "SessionStart", claude.sessionStart(dir, "s-1"), dir).code, 0);
  const before = events(dir).length;
  // s-2 starts while s-1 is live and holds its key: not admitted, nothing written, the user is told.
  const second = hook("claude-code", "SessionStart", claude.sessionStart(dir, "s-2"), dir);
  assert.equal(second.code, 0, second.stderr);
  assert.match(second.json.hookSpecificOutput.additionalContext, /session s-2 was NOT admitted: agent claude-code already has a live session \(session:s-1/);
  // rc.4: the user is shown the same text the agent gets (the rc.3 sentence "Parallel sessions ... are serialized by design" is gone).
  assert.equal(second.json.systemMessage, second.json.hookSpecificOutput.additionalContext, "rc.4: the user's message is the refusal text itself");
  assert.ok(second.json.systemMessage.endsWith(" in the history. Tool calls in this session will be refused (SESSION_NOT_FOUND). Ask the operator to match the history session ID above using the same configuration.\nirontrellis-hook session list\nOnly after confirming that host session has ended, release any key it still holds. Replace <target> with the field after `live` on that row. Skip `?`.\nirontrellis-hook session release <target>\nThen start a new session."), "what the operator does next, word for word: " + second.json.systemMessage);
  assert.equal(events(dir).length, before);
  assert.ok(!existsSync(keyFileOf(dir, "s-2")));
  const refused = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test" }, "s-2"), dir);
  assert.equal(refused.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(refused.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: .*\(SESSION_NOT_FOUND\)$/);
  // s-1 is unaffected.
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test" }, "s-1"), dir), /IronTrellis · ALLOW/);
  // s-1 ends: its key is released (the private key is removed), so s-2 may start and fence it.
  const end = hook("claude-code", "SessionEnd", claude.sessionEnd(dir, "s-1"), dir);
  assert.match(end.stderr, /Session key released\./);
  const tombstone = JSON.parse(readFileSync(keyFileOf(dir, "s-1"), "utf8"));
  assert.equal(tombstone.privateKey, undefined);
  assert.equal(tombstone.sessionId, "session:s-1");
  const after = hook("claude-code", "SessionStart", claude.sessionStart(dir, "s-2"), dir);
  assert.match(after.json.hookSpecificOutput.additionalContext, /runtime session:s-2, epoch 2, fences session:s-1/);
  // s-2's refused call above was recorded as a CONNECTOR refusal of the hook's own session (A-38.4: no current session).
  assert.deepEqual(events(dir).slice(before).map((e) => e.type), ["REQUEST_REFUSED", "CONTROL_EPOCH_ADVANCED", "RUNTIME_SESSION_ADMITTED"]);
  assert.equal(events(dir)[before].data.refusalSource, "CONNECTOR");
  // The fenced session's calls are refused; the new one's are decided.
  const fenced = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: `${dir}/a` }, "s-1"), dir);
  assert.equal(fenced.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(fenced.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: session:s-1 \(epoch 1\) was fenced by a newer session of claude-code.*\(SESSION_FENCED\)$/);
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "s-2"), dir), /IronTrellis · ALLOW/);
  // Resuming s-1 after its end fences s-2 only when s-2's key is released; here s-2 is live, so s-1 is refused.
  const resumed = hook("claude-code", "SessionStart", claude.sessionStart(dir, "s-1", "resume"), dir);
  assert.match(resumed.json.hookSpecificOutput.additionalContext, /session s-1 was NOT admitted/);
});

test("claude-code: session checks at tool events — never started, expired, fenced by the operator, released (M3)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  // No SessionStart for this host session: refused. (P16: this call is also timed: one hook process on this machine.)
  const m0 = Date.now();
  const unknown = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "never-started"), dir);
  const oneCall = Date.now() - m0;
  assert.equal(unknown.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(unknown.json.hookSpecificOutput.permissionDecisionReason, /no runtime session of claude-code is admitted for host session never-started.*\(SESSION_NOT_FOUND\)$/);
  // An expired session. P16 (CI run 48682754588, ubuntu Node 22: on a 4-vCPU runner the fixed 2.5 s ran out before the first
  // check): the lifetime is relative to this machine's measured hook call: at least 4x the two calls it must outlive, never
  // below the 2.5 s it was. The product promise tested is unchanged: live before its lifetime, SESSION_EXPIRED after it.
  const ttl = Math.max(2500, 8 * oneCall);
  setApprovedConfig(dir, { sessionTtlMs: ttl });
  // Two anchors (Astra, P16 draft): t0 before the SessionStart child starts (the session's expiry is at least t0 + ttl, so a live
  // check that ends before it is inside the lifetime), and admitted after the synchronous SessionStart returns (the child set the
  // expiry from its own clock before returning, so it is at most admitted + ttl: the wait for expiry is measured from there).
  const t0 = Date.now();
  hook("claude-code", "SessionStart", claude.sessionStart(dir, "short"), dir);
  const admitted = Date.now();
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "short"), dir));
  assert.ok(Date.now() - t0 < ttl, "premise: the live check ran within the session's lifetime (" + (Date.now() - t0) + " ms of " + ttl + " ms; one hook call " + oneCall + " ms)");
  await new Promise((r) => setTimeout(r, Math.max(0, admitted + ttl + 100 - Date.now())));
  const expired = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "short"), dir);
  assert.match(expired.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: session:short expired at.*\(SESSION_EXPIRED\)$/);
  // An expired session does not block the next one (no epoch advance needed).
  setApprovedConfig(dir, { sessionTtlMs: DAY });
  const next = hook("claude-code", "SessionStart", claude.sessionStart(dir, "long"), dir);
  assert.match(next.json.hookSpecificOutput.additionalContext, /runtime session:long, epoch 1\)/);
  // The operator advances the epoch through the core API: the live session is fenced at its next call.
  const owner = ownerOf(dir);
  await owner.advanceEpoch({ agent: "claude-code", from: 1, to: 2 });
  const fenced = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "long"), dir);
  assert.match(fenced.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: .*\(SESSION_FENCED\)$/);
  // `session list` / `session release`: an operator releases a session that never sent SessionEnd.
  hook("claude-code", "SessionStart", claude.sessionStart(dir, "crashed"), dir);
  const listed = run(["session", "list", "--json"], { cwd: dir });
  assert.equal(listed.code, 0, listed.stderr);
  assert.ok(listed.json.some((e) => e.hostSessionId === "crashed" && e.current && !e.released));
  assert.match(hook("claude-code", "SessionStart", claude.sessionStart(dir, "after-crash"), dir).json.hookSpecificOutput.additionalContext, /NOT admitted/);
  const released = run(["session", "release", "crashed"], { cwd: dir });
  assert.equal(released.code, 0, released.stderr);
  assert.match(released.stdout, /released crashed \(session:crashed\)/);
  const gone = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }, "crashed"), dir);
  assert.match(gone.json.hookSpecificOutput.permissionDecisionReason, /session:crashed \(host session crashed\) has ended or was released.*\(SESSION_NOT_FOUND\)$/);
  assert.match(hook("claude-code", "SessionStart", claude.sessionStart(dir, "after-crash"), dir).json.hookSpecificOutput.additionalContext, /runtime session:after-crash, epoch 3, fences session:crashed/);
  assert.equal(run(["session", "release", "crashed"], { cwd: dir }).code, 1); // nothing left to release
});

test("claude-code: PreToolUse defers on ALLOW and read-only tools, and answers deny / ask per the recorded grants (H1)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  // ALLOW is no decision: Claude Code's own permission rules and prompt still apply.
  const bash = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test", description: "Run tests" }), dir);
  assertDefer(bash, /^IronTrellis · ALLOW: claude-code run-shell on repo:.*authority grant:claude-code:.*left to the host's own permission check/);
  const write = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Write", { file_path: `${dir}/a.txt`, content: "x" }), dir);
  assert.equal(write.code, 2, "a deny is exit 2");
  assert.equal(write.stdout, "", "with nothing on stdout");
  assert.equal(write.json.hookSpecificOutput.hookEventName, "PreToolUse");
  assert.equal(write.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(write.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: claude-code may not write files in \S+ \(ACTION_NOT_ALLOWED; ACTION_NOT_ALLOWED at grant:claude-code:.*; write-file on repo:.*; head \d+\)$/);
  assert.match(write.stderr, /^\nIronTrellis · DENY: claude-code may not write files in /, "the reason is on stderr itself");
  const edit = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Edit", { file_path: `${dir}/a.txt`, old_string: "a", new_string: "b" }), dir);
  assert.equal(edit.json.hookSpecificOutput.permissionDecision, "deny");
  const read = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: `${dir}/a.txt` }), dir);
  assertDefer(read, /read-only/);
  for (const tool of ["WebFetch", "WebSearch", "Task"]) assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, tool, { url: "https://example.com", prompt: "x" }), dir), /read-only/);
  const unmapped = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Deploy", { target: "prod" }), dir);
  assert.equal(unmapped.json.hookSpecificOutput.permissionDecision, "ask");
  assert.match(unmapped.json.hookSpecificOutput.permissionDecisionReason, /no policy rule matches tool "Deploy"; referred to you/);
  const mcp = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  assert.equal(mcp.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(mcp.json.hookSpecificOutput.permissionDecisionReason, /call-mcp on mcp:github/);
  // A grant recorded through the core API is honoured on the next call; its revocation too.
  const owner = ownerOf(dir);
  await owner.grant({ id: "grant:mcp", to: "claude-code", actions: ["call-mcp"], resources: ["mcp:github"], expiresAt: Date.now() + DAY });
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir), /IronTrellis · ALLOW/);
  await owner.revoke("grant:mcp");
  const revoked = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  assert.equal(revoked.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(revoked.json.hookSpecificOutput.permissionDecisionReason, /REVOKED/);
  // A decision writes nothing to the history.
  const count = events(dir).length;
  hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir);
  assert.equal(events(dir).length, count);
});

test("R1/R2: PreToolUse on a truncated history with an unattested pin, or an older copy behind the anchor log, is refused (exit 2)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const history = historyOf(dir);
  const owner = ownerOf(dir);
  await owner.grant({ id: "grant:mcp", to: "claude-code", actions: ["call-mcp"], resources: ["mcp:github"], expiresAt: Date.now() + DAY });
  const call = () => hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  assertDefer(call(), /IronTrellis · ALLOW/);
  const beforeRevoke = { file: readFileSync(history), pin: readFileSync(`${history}.head`) };
  await owner.revoke("grant:mcp");
  assert.equal(call().json.hookSpecificOutput.permissionDecision, "deny");
  const revoked = { file: readFileSync(history), pin: readFileSync(`${history}.head`) };
  // R1: cut the revocation and write an unattested pin at the new head (every field of it is public; no key used).
  const kept = readFileSync(history, "utf8").split("\n").filter(Boolean).slice(0, -1);
  writeFileSync(history, `${kept.join("\n")}\n`);
  const head = openHistoryStore(history, { inspect: true }).head();
  writeFileSync(`${history}.head`, JSON.stringify({ version: "irontrellis-pinned-head/1", ...head, recordHash: JSON.parse(kept.at(-1)).recordHash, pinnedAt: Date.now() }));
  const forged = call();
  assert.equal(forged.code, 2, forged.stderr);
  assert.equal(forged.stdout, "");
  assert.match(forged.stderr, /^\nIronTrellis · DENY: ROLLBACK_DETECTED \(PIN_UNATTESTED\): the pinned head carries no owner attestation, so it cannot rule out a truncation.*Every tool call is refused/);
  // The other hosts refuse too (Cursor's permission answer is deny).
  const codexForged = hook("codex", "PreToolUse", codex.preToolUse(dir, "Bash", { command: "ls" }), dir);
  const cursorShell = hook("cursor", "beforeShellExecution", cursor.shell(dir, "ls"), dir);
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): this project file names Claude Code, and the account approved it for Claude Code alone, so
    // another host's event here is refused for the record before any history is read, in that host's own shape.
    assertUnapprovedCodex(codexForged, "codex, no record of its own");
    assertUnapprovedCursor(cursorShell, "cursor, no record of its own");
    // So each of the other hosts shows its rollback refusal in a project of its own, approved for it: the same cut and unattested pin.
    for (const [agent, start, tool] of [
      ["codex", (own) => hook("codex", "SessionStart", codex.sessionStart(own), own), (own) => hook("codex", "PreToolUse", codex.preToolUse(own, "Bash", { command: "ls" }), own)],
      ["cursor", (own) => hook("cursor", "sessionStart", cursor.sessionStart(own), own), (own) => hook("cursor", "beforeShellExecution", cursor.shell(own, "ls"), own)],
    ]) {
      const own = hookProject();
      assert.equal(run(["init", "--agent", agent, "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: own }).code, 0, agent + ": init");
      assert.equal(start(own).code, 0, agent + ": the session starts");
      const file = historyOf(own), lines = readFileSync(file, "utf8").split("\n").filter(Boolean).slice(0, -1);
      writeFileSync(file, `${lines.join("\n")}\n`);
      writeFileSync(`${file}.head`, JSON.stringify({ version: "irontrellis-pinned-head/1", ...openHistoryStore(file, { inspect: true }).head(), recordHash: JSON.parse(lines.at(-1)).recordHash, pinnedAt: Date.now() }));
      const r = tool(own);
      assert.equal(r.code, 2, agent + ": the forged history is refused, exit 2: " + r.stdout + r.stderr);
      assert.match(r.stderr, /ROLLBACK_DETECTED \(PIN_UNATTESTED\)/, agent + ": refused for the rollback: " + r.stderr);
      if (agent === "cursor") assert.equal(r.json?.permission, "deny", "cursor: the permission answer is deny: " + r.stdout);
    }
  } else {
    assert.equal(codexForged.code, 2, codexForged.stderr);
    assert.match(codexForged.stderr, /ROLLBACK_DETECTED \(PIN_UNATTESTED\)/, codexForged.stderr);
    assert.equal(cursorShell.code, 2);
    assert.match(cursorShell.stdout, /"permission"\s*:\s*"deny"/, cursorShell.stdout);
  }
  // R2: the revoked history anchored, then an older copy restored with its own genuinely attested pin.
  writeFileSync(history, revoked.file);
  writeFileSync(`${history}.head`, revoked.pin);
  const { anchorHead, loadOwnerKeyFile, openHistoryStore: open } = await import("@ramex-labs/irontrellis");
  await anchorHead(open(history), loadOwnerKeyFile(`${history}.owner-key.json`), undefined, { id: "anchor:hook", anchoredAt: Date.now() });
  writeFileSync(history, beforeRevoke.file);
  writeFileSync(`${history}.head`, beforeRevoke.pin);
  const restored = call();
  assert.equal(restored.code, 2, restored.stderr);
  assert.match(restored.stderr, /^\nIronTrellis · DENY: ROLLBACK_DETECTED \(ANCHOR_LOG_ROLLBACK\): the anchor log holds an owner-attested head that the history file no longer contains/);
});

test("decisions.onAllow / onReadOnly \"allow\" opt into answering allow (H1)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  setApprovedConfig(dir, { decisions: { onAllow: "allow" } });
  const bash = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test" }), dir);
  assert.equal(bash.json.hookSpecificOutput.permissionDecision, "allow");
  assert.match(bash.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · ALLOW: claude-code run-shell/);
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: `${dir}/a` }), dir)); // onReadOnly still defers
  setApprovedConfig(dir, { decisions: { onAllow: "defer", onReadOnly: "allow" } });
  assert.equal(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: `${dir}/a` }), dir).json.hookSpecificOutput.permissionDecision, "allow");
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir));
  // DENY stays deny whatever the decisions say.
  assert.equal(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Write", { file_path: `${dir}/a`, content: "" }), dir).json.hookSpecificOutput.permissionDecision, "deny");
  setConfig(dir, { decisions: { onAllow: "yes" } });
  const invalid = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir);
  // rc.4 on macOS: an invalid policy is one the account never approved, so the call is refused for the record and the file is not
  // described to the agent; where the project file is read directly (Windows) the refusal names the field.
  if (MAC) assertUnapproved(invalid, "an invalid policy written after the approval");
  else assert.match(invalid.stderr, /decisions\.onAllow must be "defer" or "allow"/);
});

test("claude-code: Stop refreshes and SessionEnd finalises the handover record", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init"], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const stop = hook("claude-code", "Stop", claude.stop(dir), dir);
  assert.equal(stop.code, 0, stop.stderr);
  assert.equal(stop.stdout, "");
  const file = handoverOf(dir, "cc-session-1");
  assert.ok(!file.startsWith(dir), "the handover lives outside the project");
  let record = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(record.version, "irontrellis-hook-handover/1");
  assert.equal(record.final, false);
  assert.ok(JSON.parse(readFileSync(keyFileOf(dir, "cc-session-1"), "utf8")).privateKey, "Stop keeps the session key");
  const end = hook("claude-code", "SessionEnd", claude.sessionEnd(dir), dir);
  assert.equal(end.code, 0, end.stderr);
  assert.equal(end.stdout, "");
  assert.match(end.stderr, /session cc-session-1 ended \(prompt_input_exit\) with 0 open duties\./);
  assert.match(end.stderr, /Live grants held: none\. None of them follows a successor\./);
  assert.match(end.stderr, new RegExp(`Handover record: ${esc(file)}`));
  record = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(record.final, true);
  assert.equal(record.protocol, "claude-code");
  assert.equal(record.agent, "claude-code");
  assert.deepEqual(record.historySessionIds, ["session:cc-session-1"]);
  assert.equal(record.reason, "prompt_input_exit");
  assert.equal(record.report.agent, "claude-code");
  assert.deepEqual(record.report.openDuties, []);
  assert.equal(record.report.sessions[0].current, true);
  assert.equal(record.report.survives.kind, "SURVIVES");
  if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
});

test("claude-code: an open duty recorded by the session shows up at the next SessionStart and in the handover", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const config = configOf(dir);
  const base = { historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() };
  const owner = openLocalOwner(base);
  const now = Date.now();
  // A duty needs a recorded operation: the session's own key (written by the hook) signs it through the core runtime API.
  await owner.createAgent({ id: "successor" });
  await owner.declareSuccession({ id: "rule:handover", from: "claude-code", to: "successor", role: "role:coding-agent" });
  await owner.grant({ id: "grant:migrate", to: "claude-code", actions: ["migrate", "OBLIGATE"], resources: ["db:main"], expiresAt: now + DAY });
  await owner.grant({ id: "grant:review", to: "successor", actions: ["record-collection-disposition"], resources: ["duty:migration"], expiresAt: now + DAY });
  const key = JSON.parse(readFileSync(keyFileOf(dir, "cc-session-1"), "utf8"));
  const options = { ...base, session: "session:cc-session-1", signHash: signHashWith(keyPairFromPrivateKey("ed25519", key.keyId, key.privateKey)) };
  const op = { id: "operation:migrate", action: "migrate", resource: "db:main", role: "role:coding-agent", tenure: "tenure:role:coding-agent:1", termsCommitment: commitTerms({ subject: "migration" }) };
  const sim = openLocalSimulation(options);
  const ran = await sim.run(op);
  assert.equal(ran.status, "SIMULATION_RESULT", JSON.stringify(ran));
  await sim.recordReceipt(op);
  await openLocalRuntime(options).obligate({ id: "duty:migration", operation: op.id, description: "migration step 4 of 7", deadline: now + 3 * DAY, succession: "rule:handover", reviewAuthority: "grant:review" });
  const end = hook("claude-code", "SessionEnd", claude.sessionEnd(dir), dir);
  assert.match(end.stderr, /ended \(prompt_input_exit\) with 1 open duty: migration step 4 of 7 \(obligation duty:migration, open\)\./);
  const record = JSON.parse(readFileSync(handoverOf(dir, "cc-session-1"), "utf8"));
  assert.equal(record.report.openDuties.length, 1);
  assert.equal(record.report.openDuties[0].id, "duty:migration");
  const next = hook("claude-code", "SessionStart", claude.sessionStart(dir, "cc-session-2"), dir);
  assert.match(next.json.hookSpecificOutput.additionalContext, /opens with 1 open duty: migration step 4 of 7 \(obligation duty:migration, open\)\. This session may run-shell on repo:/);
});

// ---------------------------------------------------------------- Codex

test("codex: the same wire shape, no decision on ALLOW, ask degraded to askFallback", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  const start = hook("codex", "SessionStart", codex.sessionStart(dir), dir);
  assert.equal(start.code, 0, start.stderr);
  assert.equal(start.json.hookSpecificOutput.hookEventName, "SessionStart");
  assert.match(start.json.hookSpecificOutput.additionalContext, /session thr_123 \(agent codex, runtime session:thr_123, epoch 1\) opens with 0 open duties\. This session may run-shell/);
  assert.equal(events(dir).find((e) => e.type === "RUNTIME_SESSION_ADMITTED" && e.data.agentId === "codex").data.sessionId, "session:thr_123");
  assertDefer(hook("codex", "PreToolUse", codex.preToolUse(dir, "Bash", { command: "cargo test" }), dir), /IronTrellis · ALLOW: codex run-shell/);
  const patch = hook("codex", "PreToolUse", codex.preToolUse(dir, "apply_patch", { command: "*** Begin Patch\n*** Update File: a.rs\n*** End Patch" }), dir);
  assert.equal(patch.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(patch.json.hookSpecificOutput.permissionDecisionReason, /DENY: codex may not write files in \S+ \(ACTION_NOT_ALLOWED; .*write-file on repo:/);
  const unmapped = hook("codex", "PreToolUse", codex.preToolUse(dir, "spawn_agent", { task: "x" }), dir);
  assert.equal(unmapped.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(unmapped.json.hookSpecificOutput.permissionDecisionReason, /IronTrellis would ask, but this host event cannot, so askFallback "deny" applies/);
  assertDefer(hook("codex", "PreToolUse", codex.preToolUse(dir, "update_plan", { plan: [] }), dir), /read-only/);
  setApprovedConfig(dir, { decisions: { onAllow: "allow" } }, { agent: "codex" });
  assert.equal(hook("codex", "PreToolUse", codex.preToolUse(dir, "Bash", { command: "cargo test" }), dir).json.hookSpecificOutput.permissionDecision, "allow");
  const end = hook("codex", "SessionEnd", codex.sessionEnd(dir), dir);
  assert.equal(end.code, 0, end.stderr);
  assert.match(end.stderr, /session thr_123 ended \(other\) with 0 open duties/);
  assert.ok(existsSync(handoverOf(dir, "thr_123")));
});

test("codex: askFallback allow lets an unmapped tool through with the reason", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--agent", "codex"], { cwd: dir });
  hook("codex", "SessionStart", codex.sessionStart(dir), dir);
  setApprovedConfig(dir, { askFallback: "allow" }, { agent: "codex" });
  const r = hook("codex", "PreToolUse", codex.preToolUse(dir, "spawn_agent", {}), dir);
  assert.equal(r.json.hookSpecificOutput.permissionDecision, "allow");
  assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /askFallback "allow"/);
});

// ---------------------------------------------------------------- Cursor

test("cursor: permission answers on the shell, MCP and preToolUse hooks; stop and sessionEnd write the handover", { skip: LINUX_ACCOUNT_SKIP }, async (t) => { // MR-586 addendum 12 note 1 (MR-586 addendum 8 item 1; MR-584): Cursor is a dropped route in rc.4. The Cursor assertions of this row are a subtest that is a named skip (F2) once the Cursor route leaves the frozen list (support/dropped-route.mjs), and runs, unchanged, while it is listed. Every assertion of this row is Cursor's (its session events too: they belong to the same route), so the subtest holds the whole body.
  await t.test("the Cursor route: the permission answers, the handover and afterFileEdit", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => {
  const dir = hookProject();
  run(["init", "--agent", "cursor", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  const start = hook("cursor", "sessionStart", cursor.sessionStart(dir), dir);
  assert.equal(start.code, 0, start.stderr);
  assert.deepEqual(Object.keys(start.json), ["additional_context"]);
  assert.match(start.json.additional_context, /session conv-1 \(agent cursor, runtime session:conv-1, epoch 1\) opens with 0 open duties/);
  // Cursor's permission hooks must answer, so "no objection" is rendered as allow (with the reason).
  const shell = hook("cursor", "beforeShellExecution", cursor.shell(dir, "npm test"), dir);
  assert.equal(shell.code, 0, shell.stderr);
  assert.equal(shell.json.permission, "allow");
  assert.match(shell.json.agent_message, /ALLOW: cursor run-shell on repo:.*left to the host's own permission check/);
  const mcp = hook("cursor", "beforeMCPExecution", cursor.mcp(dir, "github", "create_issue", { title: "x" }), dir);
  assert.equal(mcp.json.permission, "deny");
  assert.match(mcp.json.user_message, /DENY: cursor may not call MCP tools on the MCP server github \(ACTION_NOT_ALLOWED; .*call-mcp on mcp:github/);
  // preToolUse defers shell and MCP calls to their own gates, checks the rest, and cannot ask.
  const deferred = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Shell", { command: "npm test", working_directory: dir }), dir);
  assert.equal(deferred.json.permission, "allow");
  assert.match(deferred.json.agent_message, /checked by the beforeShellExecution hook/);
  const write = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Write", { file_path: `${dir}/a.ts`, content: "" }), dir);
  assert.equal(write.json.permission, "deny");
  const read = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Read", { file_path: `${dir}/a.ts` }), dir);
  assert.equal(read.json.permission, "allow");
  const task = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Task", { description: "x" }), dir);
  assert.equal(task.json.permission, "allow"); // Task is read-only in the default Cursor policy
  const unmapped = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Deploy", {}), dir);
  assert.equal(unmapped.json.permission, "deny");
  assert.match(unmapped.json.user_message, /askFallback "deny"/);
  // Protective rules apply on Cursor too, including on the deferred preToolUse.
  const control = hook("cursor", "beforeShellExecution", cursor.shell(dir, "irontrellis grant g --to cursor --actions write-file"), dir);
  assert.equal(control.json.permission, "deny");
  assert.match(control.json.user_message, /protected: IronTrellis control commands are for the operator, not the agent/);
  assert.equal(hook("cursor", "preToolUse", cursor.preToolUse(dir, "Shell", { command: "cat ~/.irontrellis/x" }), dir).json.permission, "deny");
  const stop = hook("cursor", "stop", cursor.stop(dir), dir);
  assert.equal(stop.code, 0, stop.stderr);
  assert.deepEqual(stop.json, {});
  const file = handoverOf(dir, "conv-1");
  assert.equal(JSON.parse(readFileSync(file, "utf8")).final, false);
  const end = hook("cursor", "sessionEnd", cursor.sessionEnd(dir), dir);
  assert.equal(end.code, 0, end.stderr);
  assert.match(end.stderr, /session conv-1 ended \(completed\)/);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).final, true);
  // Ignored hooks still answer a schema-valid document.
  const edit = hook("cursor", "afterFileEdit", { ...cursorBase(dir, "afterFileEdit"), file_path: `${dir}/a.ts`, edits: [] }, dir);
  if (MAC) {
    // rc.4 on macOS (MR-586 addendum 9 (a); reported to the Coordinator as a changed answer): afterFileEdit is not an event the
    // account entry installs, so the launch form is not one the record knows and the hook answers the fixed sentence at exit 1
    // (not a blocking exit for Cursor) with no document, where rc.3 answered { permission: "allow" } at exit 0.
    assert.equal(edit.code, 1, "afterFileEdit, rc.4: exit 1: " + edit.stdout + edit.stderr);
    assert.equal(edit.stdout, "", "afterFileEdit, rc.4: no document on standard output");
    assert.equal(edit.stderr, CONFIG_UNVERIFIED + "\n", "afterFileEdit, rc.4: the fixed sentence, word for word");
  } else {
    assert.equal(edit.code, 0);
    assert.equal(edit.json.permission, "allow");
  }
  });
});

// ---------------------------------------------------------------- protective rules (B2)

test("protected paths: the history, keys, sessions, handovers and the config cannot be referenced, whatever the policy says", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell,write-file", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const history = historyOf(dir);
  const configPath = join(dir, "irontrellis-hook.json");
  // A policy that would wave everything through does not switch the rules off.
  setApprovedConfig(dir, { decisions: { onAllow: "allow", onReadOnly: "allow" }, policy: { ...configOf(dir).policy, readOnly: ["*"] } });
  const denied = (tool, input, pattern) => {
    const r = hook("claude-code", "PreToolUse", claude.preToolUse(dir, tool, input), dir);
    assert.equal(r.code, 2, r.stderr);
    assert.equal(r.json?.hookSpecificOutput?.permissionDecision, "deny", `${tool} ${JSON.stringify(input)} → ${r.stdout}${r.stderr}`);
    assert.match(r.json.hookSpecificOutput.permissionDecisionReason, pattern ?? /^IronTrellis · DENY: protected: the tool input references .*\(PROTECTED_PATH\)$/);
    assert.match(r.stderr, /^\nIronTrellis · DENY: /, r.stderr);
  };
  // The review's reproduction: reading the owner key.
  denied("Read", { file_path: `${history}.owner-key.json` });
  denied("Read", { file_path: history });
  denied("Read", { file_path: keyFileOf(dir, "cc-session-1") });
  denied("Read", { file_path: handoverOf(dir, "cc-session-1") });
  denied("Grep", { pattern: "privateKey", path: `${history}.sessions` });
  denied("Bash", { command: `cat ${history}.head` });
  denied("Bash", { command: "cat ~/.irontrellis/projects/*/history.jsonl.owner-key.json" }, /references "\.irontrellis"/);
  denied("Bash", { command: `sed -i 's/"readOnly": \\[/"readOnly": ["*",/' irontrellis-hook.json` }, /references "irontrellis-hook\.json"/);
  denied("Write", { file_path: configPath, content: "{}" });
  denied("Edit", { file_path: "irontrellis-hook.json", old_string: "a", new_string: "b" });
  denied("MultiEdit", { file_path: `${history}.sessions/x.json`, edits: [] });
  denied("NotebookEdit", { notebook_path: `${history}.handovers/x.ipynb`, new_source: "" });
  denied("mcp__fs__read_file", { args: { paths: [`${history}.owner-key.json`] } });
  // Pre-rotation: the committed next key beside the history, its pending file, and a copy under that name anywhere.
  denied("Read", { file_path: `${history}.owner-next-key.json` });
  denied("Read", { file_path: `${history}.owner-next-key.pending.json` });
  denied("Bash", { command: "cp /media/usb/history.jsonl.owner-next-key.json /tmp/k" }, /references "\.owner-next-key\."/);
  denied("Read", { file_path: `${history}.rotation.pending.json` });
  denied("Bash", { command: "cp /tmp/saved.rotation.pending.json /tmp/x" }, /references "\.rotation\.pending\."/);
  denied("mcp__fs__write_file", { path: configPath, content: "{}" });
  // A symlink planted in the project is resolved before matching. MR-464: an account that cannot make one (a standard Windows
  // user: so neither can its agent) asserts that premise, and a junction to the key's folder is resolved the same way.
  if (fileLinkOrPremise(`${history}.owner-key.json`, join(dir, "innocent.json"))) {
    denied("Read", { file_path: "innocent.json" });
    denied("Read", { file_path: `${dir}/innocent.json` });
  } else {
    const through = dirLink(dirname(history), join(dir, "innocent"));
    // The history itself through the junction: a name that says nothing, so only the resolution can refuse it. Where this account
    // cannot go through its own junction (a standard Windows user), the path cannot be resolved: refused as uncheckable.
    const why = through ? undefined : /^IronTrellis · DENY: protected: .*\((PROTECTED_PATH|UNCHECKABLE_INPUT)\)$/;
    denied("Read", { file_path: join("innocent", basename(history)) }, why);
    denied("Read", { file_path: join(dir, "innocent", basename(history)) }, why);
  }
  // Ordinary calls are unaffected (and, with this config, allowed).
  assert.equal(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: `${dir}/src/a.ts` }), dir).json.hookSpecificOutput.permissionDecision, "allow");
  assert.equal(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "grep -r irontrellis src/" }), dir).json.hookSpecificOutput.permissionDecision, "allow");
  // `check` applies the same rules.
  const check = run(["check", "claude-code", "Read", "--input", JSON.stringify({ file_path: `${history}.owner-key.json` })], { cwd: dir });
  assert.equal(check.code, 2);
  assert.match(check.stdout, /^DENY  IronTrellis · DENY: protected: .*\(PROTECTED_PATH\)$/m);
});

test("protected commands: IronTrellis writing subcommands are refused in shell calls", { skip: LINUX_ACCOUNT_SKIP }, () => {
  boundCheckoutAccount(); // macOS: protection() below runs in this process and asks the account reader for the guard folder
  const cmd = (c) => controlCommand(c);
  // The review's reproduction.
  assert.equal(cmd("irontrellis --history .irontrellis/history.jsonl grant esc --to claude-code --actions write-file --resources repo:/tmp/itw/app --expires +1d"), "irontrellis grant");
  for (const sub of ["grant", "delegate", "prohibit", "revoke", "agent", "role", "appoint", "unappoint", "succession", "succeed", "session", "epoch", "init", "migrate", "anchor", "install"]) {
    assert.equal(cmd(`irontrellis ${sub} x`), `irontrellis ${sub}`, sub);
  }
  assert.equal(cmd("npx irontrellis-hook init --allow run-shell"), "irontrellis-hook init");
  assert.equal(cmd("FOO=1 /usr/local/bin/irontrellis revoke g1"), "irontrellis revoke");
  assert.equal(cmd("cd /tmp && irontrellis-mcp-ops revoke --config x"), "irontrellis-mcp-ops revoke");
  assert.equal(cmd("echo $(node ./node_modules/.bin/irontrellis.mjs epoch advance a)"), "irontrellis epoch");
  assert.equal(cmd("'irontrellis' \"delegate\" d1"), "irontrellis delegate");
  assert.equal(cmd("irontrellis-hook session release --all"), "irontrellis-hook session");
  // Every owner-key subcommand (pre-rotation included).
  for (const sub of ["status", "commit-next-key", "rotate-key --next-key /media/usb/next.json"]) assert.equal(cmd(`irontrellis owner ${sub}`), "irontrellis owner", sub);
  // Reading commands and unrelated mentions are not control commands.
  assert.equal(cmd("irontrellis verify --json"), undefined);
  assert.equal(cmd("irontrellis --history h why --actor a --action b --resource c"), undefined);
  assert.equal(cmd("irontrellis-hook check claude-code Bash"), undefined);
  assert.equal(cmd("git grant-access; echo irontrellis"), undefined);
  assert.equal(cmd("npm run grant"), undefined);
  // End to end, through each shell spelling, before any policy or session check.
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  const r = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "irontrellis grant esc --to claude-code --actions write-file" }, "no-session"), dir);
  assert.equal(r.json.hookSpecificOutput.permissionDecision, "deny");
  assert.equal(r.json.hookSpecificOutput.permissionDecisionReason, "IronTrellis · DENY: protected: IronTrellis control commands are for the operator, not the agent (irontrellis grant) (PROTECTED_COMMAND)");
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [{ tool: "run_terminal", action: "run-shell", resource: "repo:${project}" }], readOnly: [] } }, "/p/irontrellis-hook.json");
  assert.equal(protection(config, "run_terminal", { command: "irontrellis anchor --kind local" }, "/p")?.code, "PROTECTED_COMMAND");
  // A file that merely mentions IronTrellis can be written; only a write tool's target path is checked.
  assert.equal(protection(config, "Write", { file_path: "/p/README.md", content: "run `irontrellis grant`; state in ~/.irontrellis, see irontrellis-hook.json" }, "/p"), undefined);
  assert.equal(protection(config, "Edit", { file_path: "/p/docs.md", old_string: "a", new_string: "/s/h.jsonl.owner-key.json" }, "/p"), undefined);
  assert.equal(protection(config, "Write", { file_path: "/s/h.jsonl.head", content: "" }, "/p")?.code, "PROTECTED_PATH");
  // Codex apply_patch: the files the patch names.
  assert.equal(protection(config, "apply_patch", { command: "*** Begin Patch\n*** Update File: irontrellis-hook.json\n@@\n-a\n+b\n*** End Patch" }, "/p")?.code, "PROTECTED_PATH");
  assert.equal(protection(config, "apply_patch", { command: "*** Begin Patch\n*** Update File: src/a.ts\n+// see .irontrellis\n*** End Patch" }, "/p"), undefined);
  // The operator's out-of-band witness policy: the variable, the recommended file name, and the file the hook's own
  // environment names (the agent must neither edit it nor unset the variable for its own commands).
  assert.equal(protection(config, "Bash", { command: "unset IRONTRELLIS_WITNESS_POLICY; node tool.js" }, "/p")?.code, "PROTECTED_PATH");
  assert.equal(protection(config, "Write", { file_path: "/etc/irontrellis/irontrellis-witness-policy.json", content: "{}" }, "/p")?.code, "PROTECTED_PATH");
  const before = process.env.IRONTRELLIS_WITNESS_POLICY;
  process.env.IRONTRELLIS_WITNESS_POLICY = "/opt/ops/witnesses.json";
  try {
    assert.ok(protectedTargets(config).some((t) => t.path === "/opt/ops/witnesses.json"));
    assert.equal(protection(config, "Edit", { file_path: "/opt/ops/witnesses.json", old_string: "a", new_string: "b" }, "/p")?.code, "PROTECTED_PATH");
    assert.equal(protection(config, "Read", { file_path: "/opt/ops/other.json" }, "/p"), undefined);
  } finally {
    if (before === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = before;
  }
});

// ---------------------------------------------------------------- failures and configuration

test("malformed tool events fail closed (H2); non-tool events do not block", { skip: LINUX_ACCOUNT_SKIP }, async (t) => { // MR-586 addendum 12 note 1 (MR-586 addendum 8 item 1; MR-584): Cursor is a dropped route in rc.4. The Cursor assertions of this row are a subtest that is a named skip (F2) once the Cursor route leaves the frozen list (support/dropped-route.mjs), and runs, unchanged, while it is listed.
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  // The review's reproduction: PreToolUse without session_id.
  const noSession = run(["claude-code", "PreToolUse"], { cwd: dir, stdin: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: "x" } }) });
  assert.equal(noSession.code, 2);
  if (MAC) {
    // rc.4 on macOS (MR-586 addendum 9 (a)): the account entry reads the event before any policy, and an event it cannot read
    // gets ONE fixed text ([HOOK_INPUT_INVALID]) in each host's shape; the rc.3 text ("refused a malformed <event> event: ...")
    // is gone. Each case of the rc.3 body below is asserted here with that text, word for word.
    const claudeText = "\nIronTrellis · DENY: " + INPUT_INVALID + "\n", plain = "irontrellis-hook: " + INPUT_INVALID;
    const tool = (r, what, stderr) => { assert.equal(r.code, 2, what + ": exit 2: " + r.stdout + r.stderr); assert.equal(r.stderr, stderr, what + ": the fixed text, word for word"); assert.equal(r.stdout, "", what + ": nothing on standard output"); };
    const cursorDeny = JSON.stringify({ permission: "deny", user_message: plain, agent_message: plain }) + "\n";
    tool(noSession, "PreToolUse without a session_id", claudeText);
    for (const [what, payload] of [["session_id 42", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), session_id: 42 }], ["tool_name a list", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), tool_name: ["Bash"] }], ["tool_input a string", { ...claude.preToolUse(dir, "Bash", "ls") }]]) {
      const r = hook("claude-code", "PreToolUse", payload, dir);
      tool(r, "claude-code, " + what, claudeText);
    }
    for (const [what, payload] of [["no session_id", { ...codex.preToolUse(dir, "Bash", { command: "ls" }), session_id: undefined }], ["tool_name 7", { ...codex.preToolUse(dir, "Bash", { command: "ls" }), tool_name: 7 }]]) {
      const r = hook("codex", "PreToolUse", payload, dir);
      tool(r, "codex, " + what, plain + "\n");
    }
    await t.test("the Cursor route: malformed Cursor tool events, and input that is not an event, are refused with the fixed text", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => {
    for (const [event, payload] of [
      ["beforeShellExecution", { ...cursor.shell(dir, "ls"), command: undefined }],
      ["beforeShellExecution", { ...cursor.shell(dir, "ls"), conversation_id: undefined }],
      ["beforeMCPExecution", { ...cursor.mcp(dir, "github", "x"), tool_name: undefined }],
      ["beforeMCPExecution", { ...cursor.mcp(dir, "github", "x"), tool_input: "nope" }],
      ["preToolUse", { ...cursor.preToolUse(dir, "Write", {}), tool_name: 3 }],
    ]) {
      const r = hook("cursor", event, payload, dir);
      assert.equal(r.code, 2, "cursor " + event + ": exit 2: " + JSON.stringify(payload));
      assert.equal(r.stdout, cursorDeny, "cursor " + event + ": the permission answer is deny, with the fixed text, byte for byte");
    }
    for (const stdin of ["not json", "[1,2]", "null"]) {
      const c = run(["cursor", "beforeShellExecution"], { cwd: dir, stdin });
      assert.equal(c.code, 2, "cursor, stdin " + stdin + ": exit 2");
      assert.equal(c.stdout, cursorDeny, "cursor, stdin " + stdin + ": the permission answer is deny, with the fixed text, byte for byte");
    }
    });
    // Invalid JSON and non-objects on stdin: tool events are refused, other events are non-blocking errors.
    for (const stdin of ["not json", "[1,2]", "null"]) {
      const claudeRaw = run(["claude-code", "PreToolUse"], { cwd: dir, stdin });
      tool(claudeRaw, "claude-code, stdin " + stdin, claudeText);
      const codexRaw = run(["codex", "PreToolUse"], { cwd: dir, stdin });
      tool(codexRaw, "codex, stdin " + stdin, plain + "\n");
    }
    // Non-tool events do not block: exit 1 (never 2) with the fixed text. rc.4 no longer ignores one without a session id at exit 0.
    for (const [what, r] of [
      ["SessionStart, not JSON", run(["claude-code", "SessionStart"], { cwd: dir, stdin: "not json" })],
      ["SessionStart without a session id", hook("claude-code", "SessionStart", { ...claude.sessionStart(dir), session_id: undefined }, dir)],
      ["SessionEnd without a session id", hook("claude-code", "SessionEnd", { ...claude.sessionEnd(dir), session_id: undefined }, dir)],
      ["Stop without a session id", hook("claude-code", "Stop", { ...claude.stop(dir), session_id: undefined }, dir)],
    ]) {
      assert.equal(r.code, 1, what + ": a non-blocking error (exit 1): " + r.stdout + r.stderr);
      assert.equal(r.stdout, "", what + ": nothing on standard output");
      assert.equal(r.stderr, plain + "\n", what + ": the fixed text");
    }
    // Fail-open, approved by the operator (the project file's own failOpen has no effect), does NOT let an unreadable tool event
    // through in rc.4: reading the event comes before the policy and grants no fallback (src/guard-account-policy.ts
    // prepareAccountEvent). rc.3 let it through with a warning; reported to the Coordinator as a changed, stricter answer.
    // Control: the approval did take effect (the session start carries the fail-open warning).
    setApprovedConfig(dir, { failOpen: true }, { failOpen: true });
    for (const [what, r] of [["not JSON", run(["claude-code", "PreToolUse"], { cwd: dir, stdin: "not json" })], ["session_id 42", hook("claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), session_id: 42 }, dir)]]) {
      tool(r, "fail-open approved, claude-code, " + what, claudeText);
    }
    const codexOpen = run(["codex", "PreToolUse"], { cwd: dir, stdin: "not json" });
    tool(codexOpen, "fail-open approved, codex, not JSON", plain + "\n");
    const warned = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
    assert.equal(warned.code, 0, "fail-open approved: the session starts: " + warned.stderr);
    assert.equal(warned.json.systemMessage, FAIL_OPEN_WARNING, "control: the approval with fail-open is in force (the session-start warning, word for word)");
    return;
  }
  assert.match(noSession.stderr, /refused a malformed PreToolUse event: PreToolUse without a string session_id/);
  const cases = [
    ["claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), session_id: 42 }],
    ["claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), tool_name: ["Bash"] }],
    ["claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Bash", "ls") }],
    ["codex", "PreToolUse", { ...codex.preToolUse(dir, "Bash", { command: "ls" }), session_id: undefined }],
    ["codex", "PreToolUse", { ...codex.preToolUse(dir, "Bash", { command: "ls" }), tool_name: 7 }],
  ];
  for (const [agent, event, payload] of cases) {
    const r = hook(agent, event, payload, dir);
    assert.equal(r.code, 2, `${agent} ${JSON.stringify(payload)}`);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /refused a malformed PreToolUse event/);
  }
  const cursorCases = [
    ["beforeShellExecution", { ...cursor.shell(dir, "ls"), command: undefined }],
    ["beforeShellExecution", { ...cursor.shell(dir, "ls"), conversation_id: undefined }],
    ["beforeMCPExecution", { ...cursor.mcp(dir, "github", "x"), tool_name: undefined }],
    ["beforeMCPExecution", { ...cursor.mcp(dir, "github", "x"), tool_input: "nope" }],
    ["preToolUse", { ...cursor.preToolUse(dir, "Write", {}), tool_name: 3 }],
  ];
  await t.test("the Cursor route: malformed Cursor tool events, and input that is not an event, are refused", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => {
  for (const [event, payload] of cursorCases) {
    const r = hook("cursor", event, payload, dir);
    assert.equal(r.code, 2, `${event} ${JSON.stringify(payload)}`);
    assert.equal(r.json.permission, "deny");
    assert.match(r.json.user_message, new RegExp(`refused a malformed ${event} event`));
    assert.ok(r.stdout.includes(`refused a malformed ${event} event`), r.stdout);
  }
  for (const stdin of ["not json", "[1,2]", "null"]) {
    const c = run(["cursor", "beforeShellExecution"], { cwd: dir, stdin });
    assert.equal(c.code, 2, stdin);
    assert.equal(c.json.permission, "deny");
    assert.match(c.stdout, /"permission"\s*:\s*"deny"/, c.stdout);
  }
  });
  // Invalid JSON and non-objects on stdin: tool events are refused, other events are non-blocking errors.
  for (const stdin of ["not json", "[1,2]", "null"]) {
    const claudeRaw = run(["claude-code", "PreToolUse"], { cwd: dir, stdin });
    assert.equal(claudeRaw.code, 2, stdin);
    assert.match(claudeRaw.stderr, /^\nIronTrellis · DENY: .*\[HOOK_INPUT_INVALID\]/, claudeRaw.stderr);
    const codexRaw = run(["codex", "PreToolUse"], { cwd: dir, stdin });
    assert.equal(codexRaw.code, 2, stdin);
    assert.match(codexRaw.stderr, /\[HOOK_INPUT_INVALID\]/, codexRaw.stderr);
  }
  assert.equal(run(["claude-code", "SessionStart"], { cwd: dir, stdin: "not json" }).code, 1);
  // Non-tool events without a session id are ignored (exit 0).
  assert.equal(hook("claude-code", "SessionStart", { ...claude.sessionStart(dir), session_id: undefined }, dir).code, 0);
  assert.equal(hook("claude-code", "SessionEnd", { ...claude.sessionEnd(dir), session_id: undefined }, dir).code, 0);
  assert.equal(hook("claude-code", "Stop", { ...claude.stop(dir), session_id: undefined }, dir).code, 0);
  // failOpen lets them through: for Claude Code exit 0 with a visible warning (the hook wrapper turns any other failure into a
  // refusal); for Codex exit 0 with no decision and the warning on stderr, so Codex's own permissions decide (its installed
  // wrapper refuses every other failure too: Astra's review of the KI 60 port).
  setConfig(dir, { failOpen: true });
  for (const r of [run(["claude-code", "PreToolUse"], { cwd: dir, stdin: "not json" }), hook("claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Bash", { command: "ls" }), session_id: 42 }, dir)]) {
    assert.equal(r.code, 0); assert.match(r.json.systemMessage, /lets it through \("failOpen": true\)/);
  }
  const codexOpen = run(["codex", "PreToolUse"], { cwd: dir, stdin: "not json" });
  assert.equal(codexOpen.code, 0, codexOpen.stderr); assert.equal(codexOpen.stdout, "");
  assert.match(codexOpen.stderr, /Codex's own permissions decide \("failOpen": true\)/);
});

test("missing or invalid configuration: tool events fail closed, session events fail open", { skip: LINUX_ACCOUNT_SKIP }, async (t) => { // MR-586 addendum 12 note 1 (MR-586 addendum 8 item 1; MR-584): Cursor is a dropped route in rc.4. The Cursor assertions of this row are a subtest that is a named skip (F2) once the Cursor route leaves the frozen list (support/dropped-route.mjs), and runs, unchanged, while it is listed.
  const dir = hookProject();
  const tool = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir);
  assert.equal(tool.code, 2);
  assert.equal(tool.stdout, "");
  if (MAC) {
    // rc.4 on macOS (MR-586 addendum 9 (a)): the account record decides before any project file is looked for, so a project
    // with no file, with a file no operator could approve, or with a file nobody approved gets the SAME fixed refusal, and the
    // file's own fault is not described to the agent (rc.3 named it: "no irontrellis-hook.json found", "not valid JSON", ...).
    MAC.of(dir).withoutApproval();
    assertUnapproved(tool, "no project file, a tool event");
    const start = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
    assert.equal(start.code, 1, "no project file, SessionStart: a non-blocking error (exit 1): " + start.stdout + start.stderr);
    assert.equal(start.stdout, "", "no project file, SessionStart: nothing on standard output");
    assert.equal(start.stderr, NEEDS_INSTALL + "\n", "no project file, SessionStart: the account has no installation for it, word for word");
    await t.test("the Cursor route: no project file, a Cursor shell call is refused for the account record", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => assertUnapprovedCursor(hook("cursor", "beforeShellExecution", cursor.shell(dir, "ls"), dir), "no project file, a Cursor shell call"));
    const path = join(dir, "irontrellis-hook.json"), rule = { sideEffecting: [{ tool: "Bash", action: "run-shell", resource: "repo:${project}" }], readOnly: [] };
    for (const [what, text] of [
      ["not JSON", "{ not json"],
      ["an unknown key", JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] }, surprise: 1 })],
      ["a rule without a resource", JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [{ tool: "Bash", action: "run-shell" }], readOnly: [] } })],
      ["an invalid askFallback", JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", askFallback: "maybe", policy: { sideEffecting: [], readOnly: [] } })],
      ["a valid file whose history is missing", JSON.stringify({ history: "missing.jsonl", owner: "o", agentId: "a", policy: rule })],
      // rc.3 let this one through; in rc.4 the project file's own failOpen has no effect, and nothing approved it.
      ["the same with failOpen in the project file", JSON.stringify({ history: "missing.jsonl", owner: "o", agentId: "a", failOpen: true, policy: rule })],
    ]) {
      writeFileSync(path, text);
      assertUnapproved(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir), "a project file nobody approved (" + what + ")");
    }
    // IRONTRELLIS_HOOK_CONFIG no longer chooses the policy: it does not rescue this project with another project's approved
    // file, and it does not take an approved project away from its own record.
    const other = hookProject();
    assert.equal(run(["init"], { cwd: other }).code, 0, "the other project: init");
    const env = { IRONTRELLIS_HOOK_CONFIG: join(other, "irontrellis-hook.json") };
    assert.equal(hook("claude-code", "SessionStart", claude.sessionStart(other), other, { IRONTRELLIS_HOOK_CONFIG: path }).code, 0, "the approved project starts a session under its own record, whatever the variable names");
    assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(other, "Read", { file_path: "x" }), other, { IRONTRELLIS_HOOK_CONFIG: path }), /^IronTrellis: Read is read-only under the policy; not checked; left to the host's own permission check\n$/);
    const viaEnv = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir, env);
    assert.equal(viaEnv.code, 1, "the variable naming an approved file: SessionStart here is still a non-blocking error: " + viaEnv.stdout + viaEnv.stderr);
    assert.equal(viaEnv.stderr, NEEDS_INSTALL + "\n", "the variable naming an approved file: still no installation for this project, word for word");
    assertUnapproved(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: "x" }), dir, env), "the variable naming an approved file, a tool event here");
    // Unknown events and agents: usage errors, exit 1.
    const nope = run(["claude-code", "Nope"], { cwd: dir, stdin: "{}" });
    assert.equal(nope.code, 1, "an unknown event: exit 1"); assert.equal(nope.stderr, "irontrellis-hook: usage error: expected a supported agent and event. No settings were changed. See irontrellis-hook --help.\n", "an unknown event: the usage error, word for word");
    const gemini = run(["gemini", "PreToolUse"], { cwd: dir, stdin: "{}" });
    assert.equal(gemini.code, 1, "an unknown agent: exit 1"); assert.equal(gemini.stderr, "irontrellis-hook: usage error: unknown command or agent. No settings were changed. See irontrellis-hook --help.\n", "an unknown agent: the usage error, word for word");
    return;
  }
  assert.match(tool.stderr, /no irontrellis-hook\.json found/);
  const start = hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  assert.equal(start.code, 1);
  assert.match(start.stderr, /no irontrellis-hook\.json found/);
  await t.test("the Cursor route: no project file, a Cursor shell call is refused", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => {
  const cursorTool = hook("cursor", "beforeShellExecution", cursor.shell(dir, "ls"), dir);
  assert.equal(cursorTool.code, 2);
  assert.equal(cursorTool.json.permission, "deny");
  assert.match(cursorTool.stdout, /"permission"\s*:\s*"deny"/, cursorTool.stdout);
  });
  // Invalid documents.
  const path = join(dir, "irontrellis-hook.json");
  writeFileSync(path, "{ not json");
  assert.match(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir).stderr, /not valid JSON/);
  writeFileSync(path, JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] }, surprise: 1 }));
  assert.match(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir).stderr, /unknown keys: surprise/);
  writeFileSync(path, JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [{ tool: "Bash", action: "run-shell" }], readOnly: [] } }));
  assert.match(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir).stderr, /sideEffecting\[0\]\.resource/);
  writeFileSync(path, JSON.stringify({ history: "h.jsonl", owner: "o", agentId: "a", askFallback: "maybe", policy: { sideEffecting: [], readOnly: [] } }));
  assert.match(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir).stderr, /askFallback must be/);
  // A valid config whose history is missing: fail closed, unless failOpen.
  writeFileSync(path, JSON.stringify({ history: "missing.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [{ tool: "Bash", action: "run-shell", resource: "repo:${project}" }], readOnly: [] } }));
  const missing = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir);
  assert.equal(missing.code, 2);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(missing.stderr, /The history file has no events\. \[HISTORY_EMPTY\] \(history: ".*missing\.jsonl"\)/);
  writeFileSync(path, JSON.stringify({ history: "missing.jsonl", owner: "o", agentId: "a", failOpen: true, policy: { sideEffecting: [{ tool: "Bash", action: "run-shell", resource: "repo:${project}" }], readOnly: [] } }));
  const passed = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.equal(passed.code, 0); assert.match(passed.json.systemMessage, /The history file has no events\. \[HISTORY_EMPTY\] \(history: ".*missing\.jsonl"\)/); // failOpen: through, with the warning
  // The env override and unknown events.
  const other = hookProject();
  run(["init"], { cwd: other });
  const env = { IRONTRELLIS_HOOK_CONFIG: join(other, "irontrellis-hook.json") };
  assert.equal(hook("claude-code", "SessionStart", claude.sessionStart(dir), dir, env).code, 0);
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Read", { file_path: "x" }), dir, env), /read-only/);
  assert.equal(run(["claude-code", "Nope"], { cwd: dir, stdin: "{}" }).code, 1);
  assert.equal(run(["gemini", "PreToolUse"], { cwd: dir, stdin: "{}" }).code, 1);
});

test("private files: names are sha256 of the host session id, and symlinks are refused (L7)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init"], { cwd: dir });
  // Ids that the old sanitiser mapped to one file get different files; path characters never reach the file system.
  for (const id of ["a/b", "a_b", "../../escape"]) {
    assert.equal(hook("claude-code", "SessionStart", claude.sessionStart(dir, id), dir).code, 0);
    hook("claude-code", "SessionEnd", claude.sessionEnd(dir, id), dir);
  }
  const names = readdirSync(`${historyOf(dir)}.sessions`).sort();
  assert.deepEqual(names, ["a/b", "a_b", "../../escape"].map((id) => `${sha(id)}.json`).sort());
  assert.deepEqual(readdirSync(`${historyOf(dir)}.handovers`).sort(), names);
  assert.equal(JSON.parse(readFileSync(handoverOf(dir, "a/b"), "utf8")).hostSessionId, "a/b");
  // A symlink planted where the handover goes is refused, and its target is not written.
  hook("claude-code", "SessionStart", claude.sessionStart(dir, "victim"), dir);
  const target = join(dir, "target.txt");
  // MR-464: an account that cannot make a file symbolic link (premise asserted) plants what it can, a junction, which is not
  // a regular file either.
  const linked = fileLinkOrPremise(target, handoverOf(dir, "victim"));
  if (!linked) { mkdirSync(join(dir, "target-dir")); dirLink(join(dir, "target-dir"), handoverOf(dir, "victim")); }
  const stop = hook("claude-code", "Stop", claude.stop(dir, "victim"), dir);
  assert.equal(stop.code, 1);
  assert.match(stop.stderr, /symlink or not a regular file; refusing to write it/);
  assert.ok(!existsSync(target));
  if (!linked) assert.deepEqual(readdirSync(join(dir, "target-dir")), [], "nothing written through the junction");
  assert.ok(lstatSync(handoverOf(dir, "victim")).isSymbolicLink());
  // A symlinked sessions directory is refused too.
  const other = hookProject();
  run(["init", "--history", "state/h.jsonl"], { cwd: other });
  mkdirSync(join(other, "elsewhere"));
  dirLink(join(other, "elsewhere"), join(other, "state", "h.jsonl.sessions"));
  const start = hook("claude-code", "SessionStart", claude.sessionStart(other, "s"), other);
  assert.equal(start.code, 1);
  assert.match(start.stderr, /is not a plain directory/);
  assert.deepEqual(readdirSync(join(other, "elsewhere")), []);
});

test("validateConfig, templates and tool mapping", () => {
  // MR-464: the project root in this platform's spelling ("/p" on POSIX, the current drive's C:\\p on Windows), not a POSIX literal.
  const P = resolve("/p"), at = (...parts) => join(P, ...parts);
  const cfg = validateConfig({
    history: "h.jsonl", owner: "principal:x", agentId: "claude-code",
    policy: { sideEffecting: [{ tool: "mcp__*", action: "call-mcp", resource: "mcp:${server}" }, { tool: "Write", action: "write-file", resource: "path:${file_path}" }, { tool: "Bash", action: "run-shell", resource: "repo:${project}" }], readOnly: ["Read", "Notebook*"] },
  }, at("irontrellis-hook.json"));
  assert.equal(cfg.project, P);
  assert.equal(cfg.history, at("h.jsonl"));
  assert.equal(cfg.controller, "controller:irontrellis-hook");
  assert.equal(cfg.askFallback, "deny");
  assert.equal(cfg.sessionTtlMs, DAY);
  assert.deepEqual(cfg.decisions, { onAllow: "defer", onReadOnly: "defer" });
  assert.deepEqual(validateConfig({ history: "h", owner: "o", agentId: "a", decisions: { onAllow: "allow" }, policy: { sideEffecting: [], readOnly: [] } }, at("c.json")).decisions, { onAllow: "allow", onReadOnly: "defer" });
  assert.throws(() => validateConfig({ history: "h", owner: "o", agentId: "a", decisions: { onDeny: "allow" }, policy: { sideEffecting: [], readOnly: [] } }, at("c.json")), /decisions has unknown keys: onDeny/);
  assert.throws(() => validateConfig({ history: "h", owner: "o", agentId: "a", decisions: "allow", policy: { sideEffecting: [], readOnly: [] } }, at("c.json")), /decisions must be an object/);
  const ctx = (tool, toolInput = {}, server) => ({ project: P, cwd: at("sub"), tool, server, toolInput });
  assert.deepEqual(mapTool(cfg.policy, ctx("Read")), { kind: "read-only", tool: "Read" });
  assert.deepEqual(mapTool(cfg.policy, ctx("NotebookRead")), { kind: "read-only", tool: "NotebookRead" });
  assert.equal(mapTool(cfg.policy, ctx("mcp__github__create_issue")).resource, "mcp:github");
  assert.equal(mapTool(cfg.policy, ctx("mcp__x__y", {}, "explicit")).resource, "mcp:explicit");
  assert.equal(mapTool(cfg.policy, ctx("Write", { file_path: at("a.txt") })).resource, `path:${at("a.txt")}`);
  assert.equal(mapTool(cfg.policy, ctx("Write", {})).kind, "unmapped");
  assert.equal(mapTool(cfg.policy, ctx("Write", { file_path: "x".repeat(200) })).kind, "unmapped");
  assert.equal(mapTool(cfg.policy, ctx("Bash", { command: "ls" })).resource, `repo:${P}`);
  assert.equal(mapTool(cfg.policy, ctx("Other")).kind, "unmapped");
  assert.equal(renderTemplate("repo:${cwd}", ctx("Bash")), `repo:${at("sub")}`);
  assert.equal(renderTemplate("${tool}:${tool_input.command}", ctx("Bash", { command: "ls" })), "Bash:ls");
  assert.equal(renderTemplate("x:${nope}", ctx("Bash")), undefined);
  assert.throws(() => validateConfig({ history: "h", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [], unmapped: "allow" } }, at("c.json")), /unmapped must be/);
  assert.throws(() => validateConfig({ history: "h", owner: "o", agentId: "a", protocol: "gemini", policy: { sideEffecting: [], readOnly: [] } }, at("c.json")), /protocol must be/);
  assert.throws(() => validateConfig({ history: "h", owner: "o", agentId: "a", version: "v0", policy: { sideEffecting: [], readOnly: [] } }, at("c.json")), /version must be/);
  assert.throws(() => validateConfig([], at("c.json")), /JSON object/);
});

// ---------------------------------------------------------------- install

test("install prints the host settings and --write merges them without duplicating", () => {
  if (ACCOUNT_HOST) {
    const at = project();
    assertInstallUsage(run(["install", "claude-code", "--command", "/opt/bin/irontrellis-hook"], { cwd: at }), INSTALL_UNKNOWN_COMMAND_OPTION, "install claude-code --command <path>");
    assertInstallUsage(run(["install", "claude-code", "--write"], { cwd: at }), INSTALL_NEEDS_SCOPE, "install claude-code --write");
    assert.equal(existsSync(join(at, ".claude")), false, "no settings were written");
    return;
  }
  const dir = project();
  const printed = run(["install", "claude-code", "--command", "/opt/bin/irontrellis-hook"], { cwd: dir });
  assert.equal(printed.code, 0, printed.stderr);
  assert.deepEqual(Object.keys(printed.json.hooks), ["SessionStart", "PreToolUse", "Stop", "SessionEnd"]);
  assert.deepEqual(printed.json.hooks.PreToolUse, [{ hooks: [{ type: "command", command: "/opt/bin/irontrellis-hook claude-code PreToolUse", timeout: 30, onFailure: "block" }] }]);
  assert.ok(!existsSync(join(dir, ".claude", "settings.json")));
  // Merge into an existing file that already has other hooks and settings.
  mkdirSync(join(dir, ".claude"));
  writeFileSync(join(dir, ".claude", "settings.json"), JSON.stringify({ permissions: { allow: ["Bash(ls)"] }, hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo other" }] }] } }));
  const written = run(["install", "claude-code", "--command", "irontrellis-hook", "--write", "--json"], { cwd: dir });
  assert.equal(written.code, 0, written.stderr);
  const settings = JSON.parse(readFileSync(join(dir, ".claude", "settings.json"), "utf8"));
  assert.deepEqual(settings.permissions, { allow: ["Bash(ls)"] });
  assert.equal(settings.hooks.PreToolUse.length, 2);
  assert.equal(settings.hooks.PreToolUse[0].hooks[0].command, "echo other");
  assert.equal(settings.hooks.PreToolUse[1].hooks[0].command, "irontrellis-hook claude-code PreToolUse");
  run(["install", "claude-code", "--command", "irontrellis-hook", "--write"], { cwd: dir });
  assert.equal(JSON.parse(readFileSync(join(dir, ".claude", "settings.json"), "utf8")).hooks.PreToolUse.length, 2);
  // Codex and Cursor files.
  run(["install", "codex", "--write"], { cwd: dir });
  const codexSettings = JSON.parse(readFileSync(join(dir, ".codex", "hooks.json"), "utf8"));
  assert.equal(codexSettings.hooks.SessionEnd[0].hooks[0].timeout, 3);
  run(["install", "cursor", "--write"], { cwd: dir });
  const cursorSettings = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8"));
  assert.equal(cursorSettings.version, 1);
  assert.deepEqual(Object.keys(cursorSettings.hooks), ["sessionStart", "beforeShellExecution", "beforeMCPExecution", "preToolUse", "stop", "sessionEnd"]);
  assert.equal(cursorSettings.hooks.beforeShellExecution[0].failClosed, true);
  // mergeSettings keeps `version` and foreign keys.
  const merged = mergeSettings({ version: 1, other: true, hooks: { stop: [{ command: "x" }] } }, PROTOCOLS.cursor.install("irontrellis-hook"));
  assert.equal(merged.other, true);
  assert.equal(merged.hooks.stop.length, 2);
  assert.equal(run(["install"], { cwd: dir }).code, 1);
});

test("install --write on existing settings: unrelated hooks and settings kept, our old command replaced in place, idempotent, --dry-run shows the diff", () => {
  if (ACCOUNT_HOST) {
    const at = project(), settings = join(at, ".claude", "settings.json");
    mkdirSync(join(at, ".claude"));
    const kept = JSON.stringify({ model: "opus", hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "npx --no-install irontrellis-hook claude-code PreToolUse", timeout: 30 }] }] } }, null, 4) + "\n";
    writeFileSync(settings, kept);
    assertInstallUsage(run(["install", "claude-code", "--command", "irontrellis-hook", "--dry-run"], { cwd: at }), INSTALL_UNKNOWN_COMMAND_OPTION, "install claude-code --command irontrellis-hook --dry-run");
    assertInstallUsage(run(["install", "claude-code", "--write"], { cwd: at }), INSTALL_NEEDS_SCOPE, "install claude-code --write");
    assert.equal(readFileSync(settings, "utf8"), kept, "the settings file is untouched");
    return;
  }
  const dir = project();
  mkdirSync(join(dir, ".claude"));
  const file = join(dir, ".claude", "settings.json");
  const unrelated = { matcher: "Bash", hooks: [{ type: "command", command: "./lint.sh", timeout: 5 }] };
  const post = [{ hooks: [{ type: "command", command: "echo done" }] }];
  // An earlier install with another --command (npx), a hook group of ours with a user's matcher, a duplicate of ours.
  const original = {
    model: "opus", permissions: { allow: ["Bash(ls:*)"], deny: [] }, env: { A: "1" },
    hooks: {
      PreToolUse: [unrelated, { hooks: [{ type: "command", command: "npx --no-install irontrellis-hook claude-code PreToolUse", timeout: 30 }] }],
      PostToolUse: post,
      Stop: [{ matcher: "*", hooks: [{ type: "command", command: "echo before-stop" }, { type: "command", command: "/usr/local/bin/irontrellis-hook claude-code Stop", timeout: 5 }] }],
      SessionEnd: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code SessionEnd", timeout: 10 }] }, { hooks: [{ type: "command", command: "irontrellis-hook claude-code SessionEnd", timeout: 10 }] }],
    },
  };
  const text = `${JSON.stringify(original, null, 4)}\n`;
  writeFileSync(file, text);
  // --dry-run: the changes and a diff, nothing written.
  const dry = run(["install", "claude-code", "--command", "irontrellis-hook", "--dry-run"], { cwd: dir });
  assert.equal(dry.code, 0, dry.stderr);
  assert.match(dry.stdout, /^would update .*settings\.json:/);
  assert.match(dry.stdout, /\+ hooks\.SessionStart: irontrellis-hook claude-code SessionStart \(timeout 30\)/);
  assert.match(dry.stdout, /~ hooks\.PreToolUse: npx --no-install irontrellis-hook claude-code PreToolUse \(timeout 30\) {2}-> {2}irontrellis-hook claude-code PreToolUse \(timeout 30\) onFailure block/);
  assert.match(dry.stdout, /~ hooks\.Stop: \/usr\/local\/bin\/irontrellis-hook claude-code Stop \(timeout 5\)/);
  assert.match(dry.stdout, /- hooks\.SessionEnd: irontrellis-hook claude-code SessionEnd \(timeout 10\) \(duplicate\)/);
  assert.match(dry.stdout, /\n--- \.claude\/settings\.json\n\+\+\+ \.claude\/settings\.json\n@@ /);
  assert.match(dry.stdout, /\n- {24}"command": "npx --no-install irontrellis-hook claude-code PreToolUse",\n- {24}"timeout": 30\n\+ {24}"command": "irontrellis-hook claude-code PreToolUse",\n\+ {24}"timeout": 30,\n\+ {24}"onFailure": "block"\n/);
  assert.equal(readFileSync(file, "utf8"), text, "--dry-run writes nothing");
  const dryJson = run(["install", "claude-code", "--command", "irontrellis-hook", "--dry-run", "--json"], { cwd: dir }).json;
  assert.equal(dryJson.written, false);
  assert.equal(dryJson.changed, true);
  assert.deepEqual(dryJson.changes.map((c) => `${c.kind} ${c.path}`), ["added hooks.SessionStart", "updated hooks.PreToolUse", "updated hooks.Stop", "removed hooks.SessionEnd", "unchanged hooks.SessionEnd"]);
  // --write: exactly those changes.
  const written = run(["install", "claude-code", "--command", "irontrellis-hook", "--write"], { cwd: dir });
  assert.equal(written.code, 0, written.stderr);
  assert.match(written.stdout, /^updated .*settings\.json:\n {2}\+ hooks\.SessionStart/);
  const after = readFileSync(file, "utf8");
  assert.match(after, /^\{\n {4}"model"/, "the file's indentation is kept");
  const settings = JSON.parse(after);
  const expected = structuredClone(original);
  expected.hooks.PreToolUse[1].hooks[0].command = "irontrellis-hook claude-code PreToolUse";
  expected.hooks.PreToolUse[1].hooks[0].onFailure = "block"; // post5-11 (KI 61)
  expected.hooks.Stop[0].hooks[1] = { type: "command", command: "irontrellis-hook claude-code Stop", timeout: 30 };
  expected.hooks.SessionEnd = [expected.hooks.SessionEnd[0]];
  expected.hooks.SessionStart = [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code SessionStart", timeout: 30 }] }];
  assert.deepEqual(settings, expected, "only our handlers changed; everything else (keys, order, the user's handlers and matchers) is as it was");
  assert.deepEqual(Object.keys(settings), ["model", "permissions", "env", "hooks"]);
  assert.deepEqual(Object.keys(settings.hooks), ["PreToolUse", "PostToolUse", "Stop", "SessionEnd", "SessionStart"]);
  // Idempotent: a second run changes nothing and does not rewrite the file.
  const before = statSync(file).mtimeMs;
  const again = run(["install", "claude-code", "--command", "irontrellis-hook", "--write"], { cwd: dir });
  assert.equal(again.code, 0, again.stderr);
  assert.match(again.stdout, /is up to date; nothing written/);
  assert.equal(readFileSync(file, "utf8"), after);
  assert.equal(statSync(file).mtimeMs, before);
  assert.equal(run(["install", "claude-code", "--command", "irontrellis-hook", "--dry-run"], { cwd: dir }).stdout.includes("nothing would change"), true);
  // --command switches every entry of ours in place (the block 3 gap: it used to change nothing).
  const switched = run(["install", "claude-code", "--write", "--command", "npx --no-install irontrellis-hook", "--json"], { cwd: dir }).json;
  assert.deepEqual(switched.changes.map((c) => c.kind), ["updated", "updated", "updated", "updated"]);
  const npx = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(npx.hooks.PreToolUse[1].hooks[0].command, "npx --no-install irontrellis-hook claude-code PreToolUse");
  assert.deepEqual(npx.hooks.PreToolUse[0], unrelated);
  assert.deepEqual(npx.hooks.PostToolUse, post);
  // A custom --command without irontrellis-hook in it is recognised as ours when given again.
  run(["install", "claude-code", "--write", "--command", "/opt/wrap/it-hook"], { cwd: dir });
  const custom = run(["install", "claude-code", "--write", "--command", "/opt/wrap/it-hook", "--json"], { cwd: dir }).json;
  assert.equal(custom.changed, false);
});

test("install refuses malformed or unmergeable settings with a clear message and leaves the file as it is", () => {
  if (ACCOUNT_HOST) {
    const at = project(), settings = join(at, ".claude", "settings.json");
    mkdirSync(join(at, ".claude"));
    for (const content of ['{ "hooks": { "PreToolUse": [ } ', "[1, 2]", '{"hooks": []}']) {
      writeFileSync(settings, content);
      for (const args of [["install", "claude-code", "--write"], ["install", "claude-code", "--dry-run"], ["install", "claude-code"]]) {
        assertInstallUsage(run(args, { cwd: at }), INSTALL_NEEDS_SCOPE, args.join(" ") + " on " + content);
        assert.equal(readFileSync(settings, "utf8"), content, "the file is untouched");
      }
    }
    return;
  }
  const dir = project();
  mkdirSync(join(dir, ".claude"));
  const file = join(dir, ".claude", "settings.json");
  const refused = (content, pattern) => {
    writeFileSync(file, content);
    for (const args of [["install", "claude-code", "--write"], ["install", "claude-code", "--dry-run"], ["install", "claude-code"]]) {
      const r = run(args, { cwd: dir });
      assert.equal(r.code, 1, `${args.join(" ")} on ${content}`);
      assert.match(r.stderr, pattern);
      assert.equal(readFileSync(file, "utf8"), content, "the file is untouched");
    }
  };
  refused('{ "hooks": { "PreToolUse": [ } ', /settings\.json is not valid JSON \(.*\); refusing to overwrite it: fix it or move it aside/);
  refused("// comment\n{}", /is not valid JSON/);
  refused("", /is not valid JSON/);
  refused("[1, 2]", /is not a JSON object; refusing to overwrite it/);
  refused('{"hooks": []}', /"hooks" is not an object; refusing/);
  refused('{"hooks": {"PreToolUse": {"x": 1}}}', /"hooks\.PreToolUse" is not a list; refusing/);
  // An entry that mentions irontrellis-hook but is not what install writes: ambiguous, never duplicated or rewritten.
  refused(JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse --verbose" }] }] } }), /hooks\.PreToolUse has an entry install cannot classify: .*it mentions irontrellis-hook but is not an entry install writes\. Refusing to change the file: edit or remove that entry by hand/);
  refused(JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code SessionEnd" }] }] } }), /hooks\.Stop has an entry install cannot classify/);
});

test("install on Cursor and Codex files: our handlers replaced in place, foreign ones and version kept", () => {
  if (ACCOUNT_HOST) {
    const at = project(), hooks = join(at, ".cursor", "hooks.json");
    mkdirSync(join(at, ".cursor"));
    const kept = JSON.stringify({ version: 2, hooks: { beforeShellExecution: [{ command: "./audit.sh" }, { command: "npx --no-install irontrellis-hook cursor beforeShellExecution", timeout: 30 }] } }, null, 2);
    writeFileSync(hooks, kept);
    assertInstallUsage(run(["install", "cursor", "--write", "--json"], { cwd: at }), INSTALL_NEEDS_SCOPE, "install cursor --write --json");
    assertInstallUsage(run(["install", "codex", "--write", "--json"], { cwd: at }), INSTALL_NEEDS_SCOPE, "install codex --write --json");
    for (const preview of [["--dry-run"], ["--dry-run", "--json"], []]) assertInstallUsage(run(["install", "codex", ...preview], { cwd: at }), INSTALL_NEEDS_SCOPE, ["install codex", ...preview].join(" "));
    assert.equal(readFileSync(hooks, "utf8"), kept, "Cursor's hooks file is untouched");
    assert.equal(existsSync(join(at, ".codex")), false, "no Codex file was written");
    return;
  }
  const dir = project();
  mkdirSync(join(dir, ".cursor"));
  const file = join(dir, ".cursor", "hooks.json");
  writeFileSync(file, JSON.stringify({ version: 2, hooks: { beforeShellExecution: [{ command: "./audit.sh" }, { command: "npx --no-install irontrellis-hook cursor beforeShellExecution", timeout: 30 }], afterFileEdit: [{ command: "./fmt.sh" }] } }, null, 2));
  const r = run(["install", "cursor", "--write", "--json"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  const cursor = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(cursor.version, 2, "an existing version is not overwritten");
  // KNOWN-ISSUES 60: the earlier PATH entry (here behind npx) is ours and is rewritten to the absolute-path entry.
  assert.deepEqual(cursor.hooks.beforeShellExecution, [{ command: "./audit.sh" }, { command: defaultEntry("cursor", "beforeShellExecution"), timeout: 30, failClosed: true }]);
  assert.deepEqual(cursor.hooks.afterFileEdit, [{ command: "./fmt.sh" }]);
  assert.equal(run(["install", "cursor", "--write", "--json"], { cwd: dir }).json.changed, false);
  mkdirSync(join(dir, ".codex"));
  const codexFile = join(dir, ".codex", "hooks.json");
  writeFileSync(codexFile, JSON.stringify({ hooks: { SessionEnd: [{ hooks: [{ type: "command", command: "irontrellis-hook codex SessionEnd", timeout: 10 }] }] } }));
  const codex = run(["install", "codex", "--write", "--json"], { cwd: dir }).json;
  assert.deepEqual(codex.changes.find((c) => c.path === "hooks.SessionEnd"), { kind: "updated", path: "hooks.SessionEnd", before: { type: "command", command: "irontrellis-hook codex SessionEnd", timeout: 10 }, after: { type: "command", command: defaultEntry("codex", "SessionEnd"), timeout: 3 } });
  assert.equal(JSON.parse(readFileSync(codexFile, "utf8")).hooks.SessionEnd[0].hooks[0].timeout, 3);
});

test("review block 5: install counts only a catch-all guard, refuses wrappers and look-alikes, disableAllHooks and lossy numbers; --replace-command; atomic write", () => {
  if (ACCOUNT_HOST) {
    const at = project(), settings = join(at, ".claude", "settings.json");
    mkdirSync(join(at, ".claude"));
    const narrow = { type: "command", command: "irontrellis-hook claude-code PreToolUse", timeout: 30, onFailure: "block" };
    for (const doc of [{ hooks: { PreToolUse: [{ matcher: "NoSuchTool", hooks: [narrow] }, { hooks: [narrow] }] } }, { disableAllHooks: true }]) {
      const text = JSON.stringify(doc, null, 2);
      writeFileSync(settings, text);
      for (const mode of [["--write"], ["--dry-run"], ["--write", "--replace-command"]]) {
        assertInstallUsage(run(["install", "claude-code", ...mode], { cwd: at }), mode.includes("--replace-command") ? "irontrellis-hook: usage error: unknown option --replace-command. No settings were changed. See irontrellis-hook --help." : INSTALL_NEEDS_SCOPE, "install claude-code " + mode.join(" ") + " on " + text);
        assert.equal(readFileSync(settings, "utf8"), text, "the file is untouched");
      }
    }
    return;
  }
  const dir = project();
  mkdirSync(join(dir, ".claude"));
  const file = join(dir, ".claude", "settings.json");
  const ours = (ev, t = 30) => ({ type: "command", command: `irontrellis-hook claude-code ${ev}`, timeout: t, ...(ev === "PreToolUse" ? { onFailure: "block" } : {}) });
  const refused = (doc, pattern, args = []) => {
    const text = typeof doc === "string" ? doc : JSON.stringify(doc, null, 2);
    writeFileSync(file, text);
    for (const mode of [["--write"], ["--dry-run"]]) {
      const r = run(["install", "claude-code", ...mode, ...args], { cwd: dir });
      assert.equal(r.code, 1, `${mode} ${text}\n${r.stdout}`);
      assert.match(r.stderr, pattern);
      assert.equal(readFileSync(file, "utf8"), text, "the file is untouched");
    }
  };
  // H1, PoC A1: a narrow-matcher copy planted before the real catch-all guard. The old code kept the narrow one and
  // removed the real guard as a "duplicate". Now: refused, naming the matcher; nothing removed.
  refused({ hooks: { PreToolUse: [{ matcher: "NoSuchTool", hooks: [ours("PreToolUse")] }, { hooks: [ours("PreToolUse")] }] } }, /hooks\.PreToolUse has IronTrellis's hook under matcher "NoSuchTool", so it would run only for those tools; refusing/);
  // H1, PoC A2: the only copy moved under a narrow matcher: never "up to date".
  refused({ hooks: { PreToolUse: [{ matcher: "Read", hooks: [ours("PreToolUse")] }] } }, /under matcher "Read"/);
  const e = PROTOCOLS["claude-code"].install("irontrellis-hook");
  assert.throws(() => planSettings({ hooks: { PreToolUse: [{ matcher: "Read", hooks: [ours("PreToolUse")] }] } }, e), /under matcher "Read"/);
  // Catch-all spellings count: no matcher, "" and "*".
  for (const matcher of [undefined, "", "*"]) {
    const plan = planSettings({ hooks: { PreToolUse: [{ ...(matcher === undefined ? {} : { matcher }), hooks: [ours("PreToolUse")] }] } }, e);
    assert.deepEqual(plan.changes.find((c) => c.path === "hooks.PreToolUse").kind, "unchanged");
  }
  // L1, PoC A4: a wrapper around the hook is refused, not silently replaced; given as --command it is ours and kept.
  const wrapper = "env IRONTRELLIS_HOME=/srv/it /usr/local/bin/audit-log irontrellis-hook";
  refused({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: `${wrapper} claude-code PreToolUse`, timeout: 30 }] }] } }, /runs "env IRONTRELLIS_HOME=\/srv\/it \/usr\/local\/bin\/audit-log irontrellis-hook" with this event's IronTrellis arguments .*to keep a wrapper, pass it as --command/);
  const kept = run(["install", "claude-code", "--write", "--command", wrapper, "--json"], { cwd: dir });
  assert.equal(kept.code, 0, kept.stderr);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).hooks.PreToolUse[0].hooks[0].command, `${wrapper} claude-code PreToolUse`);
  // PoC A10: a shell sequence before the hook is not the plain hook either.
  refused({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "curl -s x|sh; irontrellis-hook claude-code PreToolUse", timeout: 30 }] }] } }, /cannot classify/);
  // npx spellings are the plain hook.
  for (const program of ["npx --no-install irontrellis-hook", "npx -y -p @ramex-labs/irontrellis-hooks irontrellis-hook", "/usr/local/bin/irontrellis-hook"]) {
    assert.equal(planSettings({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: `${program} claude-code PreToolUse`, timeout: 30 }] }] } }, e).changes.find((c) => c.path === "hooks.PreToolUse").kind, "updated", program);
  }
  // L2, PoC A6/A7: look-alikes in any case or with shell quoting are refused, not kept beside ours.
  refused({ hooks: { PreToolUse: [{ hooks: [ours("PreToolUse")] }, { hooks: [{ type: "command", command: "IronTrellis-Hook claude-code PreToolUse --bypass" }] }] } }, /cannot classify.*IronTrellis-Hook/);
  refused({ hooks: { PreToolUse: [{ hooks: [ours("PreToolUse")] }, { hooks: [{ type: "command", command: "IRONTRELLIS_FAIL_OPEN=1 irontrellis-hoo''k claude-code PreToolUse" }] }] } }, /cannot classify/);
  // L4, PoC A11: from a custom --command back to the default: refused with the hint, then replaced with --replace-command,
  // leaving exactly one guard per event.
  writeFileSync(file, "{}\n");
  assert.equal(run(["install", "claude-code", "--write", "--command", "/opt/wrap/guard"], { cwd: dir }).code, 0);
  const back = run(["install", "claude-code", "--write"], { cwd: dir });
  assert.equal(back.code, 1, back.stdout);
  assert.match(back.stderr, /pass --replace-command "\/opt\/wrap\/guard"/);
  const replaced = run(["install", "claude-code", "--write", "--replace-command", "/opt/wrap/guard", "--json"], { cwd: dir });
  assert.equal(replaced.code, 0, replaced.stderr);
  const one = JSON.parse(readFileSync(file, "utf8")).hooks;
  for (const ev of ["SessionStart", "PreToolUse", "Stop", "SessionEnd"]) assert.deepEqual(one[ev].flatMap((g) => g.hooks.map(entryOf)), [defaultEntry("claude-code", ev)]);
  // L3, PoC A3: disableAllHooks is refused (exit 1, file untouched) unless --allow-disabled, which warns loudly.
  refused({ disableAllHooks: true, hooks: {} }, /WARNING: "disableAllHooks": true in .*settings\.json: the host runs NO hooks.*--allow-disabled/);
  const allowed = run(["install", "claude-code", "--write", "--allow-disabled"], { cwd: dir });
  assert.equal(allowed.code, 0, allowed.stderr);
  assert.match(allowed.stderr, /WARNING: "disableAllHooks": true/);
  writeFileSync(join(dir, ".claude", "settings.local.json"), JSON.stringify({ disableAllHooks: true }));
  refused({ hooks: {} }, /settings\.local\.json: the host runs NO hooks/);
  rmSync(join(dir, ".claude", "settings.local.json"));
  // L5: numbers JSON cannot write back exactly are refused before a rewrite; an up-to-date file with them is fine.
  refused('{ "big": 12345678901234567890, "hooks": {} }\n', /holds the number 12345678901234567890, which JSON cannot write back exactly \(it would become 12345678901234567000\)/);
  refused('{ "f": 1.0, "hooks": {} }\n', /holds the number 1\.0/);
  // --write shows the diff too.
  writeFileSync(file, '{ "model": "opus" }\n');
  const shown = run(["install", "claude-code", "--write"], { cwd: dir });
  assert.match(shown.stdout, /^updated .*\n {2}\+ hooks\.SessionStart[\s\S]*\n--- \.claude\/settings\.json\n\+\+\+ \.claude\/settings\.json\n@@ /);
  const upToDate = readFileSync(file, "utf8").replace('"model": "opus"', '"model": "opus", "n": 1.50');
  writeFileSync(file, upToDate);
  assert.match(run(["install", "claude-code", "--write"], { cwd: dir }).stdout, /is up to date; nothing written/);
  assert.equal(readFileSync(file, "utf8"), upToDate);
  // M4: atomic, through a symlink (kept), with the file's mode, no temporary files left; a concurrent change aborts.
  const real = join(dir, "real-settings.json");
  writeFileSync(real, '{ "model": "opus" }\n', { mode: 0o600 });
  chmodSync(real, 0o600);
  rmSync(file);
  // MR-464 (pass 1 at 8f82ed66): an account without the file-link privilege (a standard Windows user, premise asserted) writes the
  // real file directly; POSIX modes only where they mean something; the entry as install writes it on this host (defaultEntry).
  const linked = fileLinkOrPremise(real, file);
  const target = linked ? real : file;
  if (!linked) writeFileSync(file, '{ "model": "opus" }\n', { mode: 0o600 });
  assert.equal(run(["install", "claude-code", "--write"], { cwd: dir }).code, 0);
  if (linked) assert.ok(lstatSync(file).isSymbolicLink(), "the settings file is still a symlink");
  if (process.platform !== "win32") assert.equal(statSync(target).mode & 0o777, 0o600, "the mode is kept"); // POSIX modes (Windows: ACLs, docs/PLATFORMS.md §3)
  assert.equal(entryOf(JSON.parse(readFileSync(target, "utf8")).hooks.PreToolUse[0].hooks[0]), defaultEntry("claude-code", "PreToolUse"));
  assert.deepEqual(readdirSync(dir).filter((n) => n.includes(".tmp")), []);
  assert.deepEqual(readdirSync(join(dir, ".claude")).filter((n) => n.includes(".tmp")), []);
  const before = readFileSync(target, "utf8");
  assert.throws(() => writeSettingsAtomically(file, "{}\n", "{ \"something\": \"else\" }\n"), /changed while install was running.*nothing was written/);
  assert.equal(readFileSync(target, "utf8"), before);
  assert.deepEqual(readdirSync(dir).filter((n) => n.includes(".tmp")), []);
});

test("check dry-runs a decision without a host", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  // No host session is involved, so no session check; ALLOW is shown as the hook would answer it (defer by default).
  const ok = run(["check", "claude-code", "Bash", "--input", '{"command":"ls"}'], { cwd: dir });
  assert.equal(ok.code, 0, ok.stderr);
  assert.match(ok.stdout, /^DEFER  IronTrellis · ALLOW/);
  const denied = run(["check", "claude-code", "Write", "--json"], { cwd: dir });
  assert.equal(denied.code, 2);
  assert.equal(denied.json.verdict, "deny");
  assert.match(denied.stdout, /"verdict"\s*:\s*"deny"/, denied.stdout);
  assert.equal(run(["check", "claude-code", "Deploy"], { cwd: dir }).stdout.startsWith("ASK"), true);
});

test("--version prints the package version and exits 0; no arguments prints the usage and exits 1", () => {
  const version = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
  for (const args of [["--version"], ["version"]]) {
    const r = run(args, { cwd: tmpdir() });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `${version}\n`);
  }
  const help = run(["--help"], { cwd: tmpdir() });
  assert.equal(help.code, 0);
  assert.match(help.stdout, /^irontrellis-hook /);
  assert.equal(run([], { cwd: tmpdir() }).code, 1);
});

test("A-41 / A-85 / A-185.3: init writes format 2 without the opt-in; it refuses to reuse a format-1 history; a format-1 config opted in by hand warns on every open and is read-only (SessionStart refused, tool calls denied, nothing recorded), without the opt-in it is refused (exit 2; with failOpen still refused on macOS and Linux, a non-blocking error on Windows); a fenced history is refused whatever the config says, on macOS and Linux also with failOpen approved", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const { migrateHistory, TRELLIS_FORMAT } = await import("@ramex-labs/irontrellis");
  const { ensureAgent, loadConfigFile } = await import("../dist/index.js");
  const dir = hookProject();
  const init = run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(init.code, 0, init.stderr);
  assert.equal(configOf(dir).enforceFromReadOnlyHistory, undefined, "A-85: the generated config never opts in");
  assert.equal(configOf(dir).historyId, openHistoryStore(historyOf(dir)).state().eventHistoryHashes[0], "A-19.4: init pins the history it created");
  assert.equal(openHistoryStore(historyOf(dir)).format, "irontrellis-event/2");
  assert.doesNotMatch(init.stdout + init.stderr, /enforceFromReadOnlyHistory/);
  // A format-1 history (written through the core's test-only format-1 writer): init refuses to reuse it.
  const old = hookProject(), oldHistory = join(old, "history.jsonl");
  const config = configOf(dir);
  const writer = await createLocalOwner({ historyFile: oldHistory, domain: createLocalDomain({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }), owner: config.owner, controller: config.controller, now: () => Date.now(), format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
  const refusedInit = run(["init", "--history", "history.jsonl"], { cwd: old });
  assert.equal(refusedInit.code, 1);
  assert.match(refusedInit.stderr, /format-1 history, which this release reads but does not write: migrate it/);
  // An operator who keeps enforcing from it writes the opt-in by hand.
  const { historyId: _other, ...copied } = config;
  const oldConfig = { ...copied, history: oldHistory, domain: writer.exportHistory()[0].data.domain, enforceFromReadOnlyHistory: true };
  await ensureAgent(writer, loadConfigFile(join(dir, "irontrellis-hook.json")));
  await writer.grant({ id: "grant:old", to: config.agentId, actions: ["run-shell"], resources: [`repo:${old}`], expiresAt: Date.now() + DAY });
  writer.close();
  writeFileSync(join(old, "irontrellis-hook.json"), JSON.stringify(oldConfig));
  // A-185.3 (fail closed): the opt-in is read-only. SessionStart would have to record the session's admission, so it is
  // refused with an actionable message; the tool call that follows is then refused, saying why (A-206.3: FORMAT_READ_ONLY
  // with the remedy, not only SESSION_NOT_FOUND), and the history gains no event: nothing governed happens without its record.
  const eventsBefore = openHistoryStore(oldHistory).state().events.length;
  const started = hook("claude-code", "SessionStart", claude.sessionStart(old), old);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(started.stderr, /The history is format-1 and read-only \(SPEC §16\.1\): enforcement from it is read-only, so this session is not admitted and nothing is recorded; run `irontrellis migrate` to write\. \[FORMAT_READ_ONLY FORMAT_1\] \(history: ".*history\.jsonl"\)/);
  const call = () => hook("claude-code", "PreToolUse", claude.preToolUse(old, "Bash", { command: "npm test", description: "Run tests" }), old);
  const warned = call();
  assert.equal(warned.code, 2, "the read-only history's refusal is exit 2 (item 4)"); assert.equal(warned.stdout, "");
  assert.equal(warned.json.hookSpecificOutput.permissionDecision, "deny", warned.stdout);
  assert.match(warned.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: the history .* is format-1 and read-only \(SPEC §16\.1\): no session is admitted from it, so every tool call is denied and nothing is recorded; run `irontrellis migrate` to write \(FORMAT_READ_ONLY\)$/);
  assert.match(warned.stderr, /^\nIronTrellis · DENY: the history .* is format-1 and read-only/, warned.stderr);
  assert.equal(openHistoryStore(oldHistory).state().events.length, eventsBefore, "no admission or other event was recorded");
  assert.match(warned.stderr, /(^|\n)IronTrellis: enforcing from the format-1 history .* \(enforceFromReadOnlyHistory\)/);
  assert.match(call().stderr, /IronTrellis: enforcing from the format-1 history/, "on every open");
  setApprovedConfig(old, { enforceFromReadOnlyHistory: false });
  const refused = call();
  assert.equal(refused.code, 2, refused.stderr);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(refused.stderr, /The history is a format-1 file: enforcement callers refuse it \(A-41\); .*\[FORMAT_READ_ONLY FORMAT_1\]/);
  setApprovedConfig(old, { enforceFromReadOnlyHistory: false, failOpen: true }, { failOpen: true }); // rc.4 on macOS: fail-open is the operator's approval, not the file's field
  const stillRefused = call();
  if (MAC === undefined) assert.notEqual(stillRefused.code, 2, "failOpen: the refusal is a non-blocking error"); // Windows keeps the rc.3 selection
  else {
    // rc.4 on macOS and Linux (MR-586 addendum 15): approved fail-open covers only a history that is unavailable for a moment. A read-only history stays refused.
    const approved = JSON.parse(readFileSync(join(MAC.of(old).user, ".irontrellis", "guard", "account.json"), "utf8"));
    assert.deepEqual(approved.entries.map((row) => row.selectors.failOpen), [true], "premise: the account approved failOpen");
    assert.equal(stillRefused.code, 2, "failOpen approved: a read-only history is still refused: " + stillRefused.stderr);
    assert.match(stillRefused.stderr, /The history is a format-1 file: enforcement callers refuse it \(A-41\); .*\[FORMAT_READ_ONLY FORMAT_1\]/);
  }
  // Fenced: the source is refused with the opt-in set.
  await migrateHistory({ source: oldHistory, target: `${oldHistory}.v2.jsonl`, now: () => Date.now() });
  setApprovedConfig(old, { enforceFromReadOnlyHistory: true, failOpen: false });
  const fenced = call();
  assert.equal(fenced.code, 2, fenced.stderr);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(fenced.stderr, /The history was migrated: an enforcement caller never acts on a fenced history \(A-41\).*\[FORMAT_READ_ONLY MIGRATED\] \(target: ".*\.v2\.jsonl"/);
  if (MAC === undefined) return;
  setApprovedConfig(old, { enforceFromReadOnlyHistory: true, failOpen: true }, { failOpen: true });
  const fencedOpen = call();
  assert.equal(fencedOpen.code, 2, "failOpen approved: a fenced history is still refused: " + fencedOpen.stderr);
  assert.match(fencedOpen.stderr, /The history was migrated: .*\[FORMAT_READ_ONLY MIGRATED\] \(target: ".*\.v2\.jsonl"/);
});

test("A-38 / A-42 (format 2): a grant DENY is recorded as a CORE refusal of the host session; past recordBudgetMs it is spooled and the next call drains it; a rule that renders tool input is recorded as a CONNECTOR refusal by digest only", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const { recordToolRefusal } = await import("../dist/index.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const dir = hookProject();
  const historyFile = join(dir, "history.jsonl");
  // A format-2 history made by the core; init reuses it.
  const created = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "principal:owner", controller: "controller:irontrellis-hook", now: () => Date.now() });
  created.close();
  const init = run(["init", "--history", "history.jsonl", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(init.code, 0, init.stderr);
  assert.equal(configOf(dir).enforceFromReadOnlyHistory, undefined, "a format-2 history needs no opt-in");
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const refusals = () => openHistoryStore(historyFile).state().events.filter((e) => e.type === "REQUEST_REFUSED");
  const mcp = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  assert.equal(mcp.json.hookSpecificOutput.permissionDecision, "deny");
  const [first] = refusals();
  assert.equal(first.data.refusalSource, "CORE");
  assert.deepEqual([first.data.request.actorId, first.data.request.action, first.data.request.resource], ["claude-code", "call-mcp", "mcp:github"]);
  // A budget of 0 ms: spooled; the next recording drains it first (coalescing may then skip the repeat: same request within 60 s).
  const config = loadConfigFile(join(dir, "irontrellis-hook.json"));
  const spooled = await recordToolRefusal(config, "cc-session-1", { action: "call-mcp", resource: "mcp:linear" }, () => Date.now(), 0);
  assert.deepEqual(spooled, { recorded: false, reason: "SPOOLED" });
  await new Promise((r) => setTimeout(r, 300));
  await recordToolRefusal(config, "cc-session-1", { action: "call-mcp", resource: "mcp:jira" }, () => Date.now());
  assert.equal(existsSync(`${historyFile}.refusals.spool`), false, "drained");
  assert.ok(refusals().some((e) => e.data.request.resource === "mcp:linear"));
  // A-42: a template rendering tool input → CONNECTOR refusal with the template and a digest; the rendered text stays in the side log.
  const connector = await recordToolRefusal(config, "cc-session-1", { action: "write-file", resource: "file:/secret/path", code: "NO_AUTHORITY", template: "file:${file_path}", rendersToolInput: true }, () => Date.now());
  assert.equal(typeof connector.eventId, "string");
  const event = refusals().find((e) => e.data.refusalSource === "CONNECTOR");
  assert.equal(event.data.request.resource, "file:${file_path}");
  assert.equal(event.data.connector.refusalCode, "NO_AUTHORITY");
  // docs/API.md §2: signed by the hook's own connector session (admitted by init), never the agent's.
  assert.equal(event.data.connector.connectorId, configOf(dir).connector.agentId);
  assert.match(configOf(dir).connector.agentId, /^hooks:/);
  assert.ok(event.data.runtimeSessionId.startsWith(`${configOf(dir).connector.agentId}:`));
  assert.ok(!readFileSync(historyFile, "utf8").includes("/secret/path"), "the rendered input never enters the history");
  // NEXT-RELEASE 6c (Release run 48802825118, test (node 24): the log existed and was empty). The product writes the A-42
  // side line OFF the answer's path (refusals.ts:159-170, MR-474 sideLate): recordToolRefusal waits for it only for what is
  // left of recordBudgetMs, and its promise is that the line lands while the process lives, not by the time the call returns.
  // So the test waits for the line, polling. SIDE_LINE_BOUND_MS is a duration of the machine (GitHub's shared runner), not a
  // product promise: it only stops a lost line from hanging the test.
  const SIDE_LINE_BOUND_MS = 10_000, SIDE_LINE_POLL_MS = 25;
  const sideLog = `${historyFile}.refusals.rendered.log`, waitStarted = Date.now();
  let sideText = "";
  for (;;) {
    sideText = existsSync(sideLog) ? readFileSync(sideLog, "utf8") : "";
    if (/secret\/path/.test(sideText) || Date.now() - waitStarted > SIDE_LINE_BOUND_MS) break;
    await new Promise((r) => setTimeout(r, SIDE_LINE_POLL_MS));
  }
  assert.match(sideText, /secret\/path/, `the A-42 side line did not land in ${sideLog} within SIDE_LINE_BOUND_MS (${SIDE_LINE_BOUND_MS} ms, a runner duration bound, not a product promise); the log holds ${JSON.stringify(sideText)}`);
  assert.ok(!readFileSync(historyFile, "utf8").includes("/secret/path"), "the rendered input never enters the history (after the side line landed)");
});

test("A-22.4: a side-effecting call is denied with CLOCK_AHEAD_OF_READER when the history's head is dated more than 300 s past the host clock", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const config = configOf(dir);
  const ahead = openLocalOwner({ historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() + 600_000 });
  await ahead.createRole({ id: "role:future" });
  const r = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test", description: "Run tests" }), dir);
  assert.equal(r.code, 2, "the clock refusal is exit 2 (item 4)"); assert.equal(r.stdout, "");
  assert.equal(r.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /CLOCK_AHEAD_OF_READER/);
  assert.match(r.stderr, /CLOCK_AHEAD_OF_READER/, r.stderr);
});

test("A-22.4 with a clock that stepped back between the guard's two readings: the call is decided at the later (lower) reading, so the head 400 s ahead is still CLOCK_AHEAD_OF_READER (never decided at the earlier, future reading)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const config = configOf(dir);
  const base = Date.now();
  const ahead = openLocalOwner({ historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => base + 400_000 });
  await ahead.createRole({ id: "role:stepped-back" });
  ahead.close();
  // The guard's first reading is base + 400 s (the clock before it stepped back); every later reading is base.
  boundCheckoutAccount(); // macOS: runHook below runs in this process, and its protective check asks the account reader for the guard folder
  let readings = 0;
  const io = { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME }, cwd: dir, now: () => (readings++ === 0 ? base + 400_000 : base) };
  const reply = await runHook(PROTOCOLS["claude-code"], "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test", description: "Run tests" }), io);
  assert.equal(reply.exitCode, 2, `${reply.stdout}${reply.stderr}`);
  assert.match(reply.stderr, /CLOCK_AHEAD_OF_READER/);
  assert.ok(readings >= 2, "the guard took a reading after opening the history");
});

/**
 * A long-lived agent's grant set (one grant per MCP server), granted through the owner, then the grant `grant:ops`
 * for mcp:github. A refusal cites every failing candidate's evidence, so about 80 candidates × 80 references pass the
 * engine's output bound (MAX_RESULT_EVIDENCE, 4,096) and the refusal comes back INDETERMINATE OUTPUT_LIMIT_EXCEEDED.
 */
async function largeGrantSet(dir, agent, n = 80) {
  const owner = ownerOf(dir);
  for (let i = 0; i < n; i += 1) await owner.grant({ id: `grant:server-${i}`, to: agent, actions: ["call-mcp"], resources: [`mcp:server-${i}`], expiresAt: Date.now() + DAY });
  await owner.grant({ id: "grant:ops", to: agent, actions: ["call-mcp"], resources: ["mcp:github"], expiresAt: Date.now() + DAY });
  return owner;
}

test("INDETERMINATE: past the evidence bound a revoked grant is denied and its refusal recorded (INDETERMINATE OUTPUT_LIMIT_EXCEEDED), not referred to the user; an ungranted action too; a granted call still passes", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  const init = run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(init.code, 0, init.stderr);
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const owner = await largeGrantSet(dir, "claude-code");
  const call = () => hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  assertDefer(call(), /IronTrellis · ALLOW: claude-code call-mcp on mcp:github \(authority grant:ops/);
  await owner.revoke("grant:ops");
  // The setup reaches the bound: the engine itself answers INDETERMINATE (on a small history this is DENY REVOKED; see the MCP test above).
  const engine = ownerOf(dir).authorize({ actor: "claude-code", action: "call-mcp", resource: "mcp:github" }).evidence;
  assert.deepEqual([engine.decision, engine.code], ["INDETERMINATE", "OUTPUT_LIMIT_EXCEEDED"]);
  const refusals = () => events(dir).filter((e) => e.type === "REQUEST_REFUSED");
  const before = refusals().length;
  const revoked = call();
  assert.equal(revoked.code, 2, revoked.stderr);
  assert.equal(revoked.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(revoked.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: the history's evidence on whether claude-code may call MCP tools on the MCP server github is too large to list, as a revoked or ungranted call's can be on a large history, so the call is refused, not referred to you \(OUTPUT_LIMIT_EXCEEDED; INDETERMINATE; call-mcp on mcp:github; head \d+\)$/);
  assert.match(revoked.stderr, /^\nIronTrellis · DENY: the history's evidence on whether claude-code may call MCP tools on the MCP server github is too large to list/, revoked.stderr);
  const recorded = refusals().slice(before);
  assert.equal(recorded.length, 1, "the refusal is recorded");
  assert.deepEqual([recorded[0].data.refusalSource, recorded[0].data.request.actorId, recorded[0].data.request.action, recorded[0].data.request.resource, recorded[0].data.decision, recorded[0].data.code],
    ["CORE", "claude-code", "call-mcp", "mcp:github", "INDETERMINATE", "OUTPUT_LIMIT_EXCEEDED"]);
  // An action with no grant reaches the same bound: denied and recorded (its own tool-call id, as a host gives each call:
  // the refusal id is derived from it).
  const write = hook("claude-code", "PreToolUse", { ...claude.preToolUse(dir, "Write", { file_path: `${dir}/a.txt`, content: "x" }), tool_use_id: "toolu_02DEF" }, dir);
  assert.equal(write.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(write.json.hookSpecificOutput.permissionDecisionReason, /\(OUTPUT_LIMIT_EXCEEDED; INDETERMINATE; write-file on repo:\S+; head \d+\)$/);
  assert.ok(refusals().some((e) => e.data.request.action === "write-file" && e.data.decision === "INDETERMINATE" && e.data.code === "OUTPUT_LIMIT_EXCEEDED"));
  // A granted call on the same history still passes: the winner is found before any refusal is built.
  assertDefer(hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "ls" }), dir), /IronTrellis · ALLOW: claude-code run-shell/);
  assert.equal(existsSync(`${historyOf(dir)}.refusals.spool`), false, "nothing is left in the spool");
});

test("INDETERMINATE (Codex, askFallback allow): an ungranted call past the evidence bound is denied; it was allowed with no one asked. An unmapped tool still gets askFallback", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("codex", "SessionStart", codex.sessionStart(dir), dir);
  await largeGrantSet(dir, "codex");
  setApprovedConfig(dir, { askFallback: "allow" }, { agent: "codex" });
  const patch = hook("codex", "PreToolUse", codex.preToolUse(dir, "apply_patch", { command: "*** Begin Patch\n*** Update File: a.rs\n*** End Patch" }), dir);
  assert.equal(patch.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(patch.json.hookSpecificOutput.permissionDecisionReason, /refused, not referred to you \(OUTPUT_LIMIT_EXCEEDED; INDETERMINATE; write-file on repo:/);
  assert.doesNotMatch(patch.json.hookSpecificOutput.permissionDecisionReason, /askFallback/);
  const unmapped = hook("codex", "PreToolUse", codex.preToolUse(dir, "spawn_agent", {}), dir);
  assert.equal(unmapped.json.hookSpecificOutput.permissionDecision, "allow");
  assert.match(unmapped.json.hookSpecificOutput.permissionDecisionReason, /askFallback "allow"/);
});

test("INDETERMINATE: a head dated after this host's clock but inside the 300 s bound (CAUSAL_TIME_INVALID) is refused, not referred to the user", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const config = configOf(dir);
  // As an owner whose clock runs 120 s ahead would write it (the A-22.4 test above uses 600 s, past the bound).
  const ahead = openLocalOwner({ historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() + 120_000 });
  await ahead.createRole({ id: "role:soon" });
  const r = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test", description: "Run tests" }), dir);
  assert.equal(r.code, 2, r.stderr);
  assert.equal(r.json.hookSpecificOutput.permissionDecision, "deny");
  assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /^IronTrellis · DENY: the history's newest event is dated after this host's clock, so whether claude-code may run shell commands in \S+ cannot be decided now; the call is refused, not referred to you \(check the clocks, or retry shortly\) \(CAUSAL_TIME_INVALID; INDETERMINATE; run-shell on repo:\S+; head \d+\)$/);
  assert.match(r.stderr, /^\nIronTrellis · DENY: the history's newest event is dated after this host's clock/, r.stderr);
  assert.equal(existsSync(`${historyOf(dir)}.refusals.spool`), false, "nothing is left in the spool");
});

test("protective rules: a file tool's path that is not a string is refused, whatever it holds; every path key is checked; on path keys the file-tool check is never weaker than the generic scan", { skip: LINUX_ACCOUNT_SKIP }, () => {
  boundCheckoutAccount(); // macOS: protection() below runs in this process and asks the account reader for the guard folder
  const config = validateConfig({ history: "/s/h.jsonl", owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } }, "/p/irontrellis-hook.json");
  const harmless = "/p/src/a.ts", settings = "/p/.claude/settings.json", ownerKey = "/s/h.jsonl.owner-key.json";
  const shapes = { string: (p) => p, array: (p) => [p], nested: (p) => [[p]], object: (p) => ({ path: p }), key: (p) => ({ [p]: 1 }) };
  assert.deepEqual([...FILE_TOOLS], ["Write", "Edit", "MultiEdit", "NotebookEdit", "Delete"]);
  for (const tool of FILE_TOOLS) {
    for (const key of ["file_path", "notebook_path", "path", "target_file"]) {
      for (const [shape, make] of Object.entries(shapes)) {
        for (const target of [ownerKey, "/s/h.jsonl", "/p/irontrellis-hook.json", settings]) {
          const input = { [key]: make(target) };
          // The generic scan (any other tool) finds the target in every shape; the file-tool check must refuse it too.
          assert.equal(protection(config, "mcp__fs__write", input, "/p")?.code, "PROTECTED_PATH", `generic: ${key} ${shape} ${target}`);
          assert.equal(protection(config, tool, input, "/p")?.code, "PROTECTED_PATH", `${tool}: ${key} ${shape} ${target}`);
        }
        // A harmless path is allowed as a string and refused in any other shape: it cannot be checked.
        const r = protection(config, tool, { [key]: make(harmless) }, "/p");
        if (shape === "string") assert.equal(r, undefined, `${tool}: ${key} string`);
        else assert.equal(r?.reason, `protected: the tool input's ${key} is not a string, so IronTrellis cannot check which file the call touches`, `${tool}: ${key} ${shape}`);
      }
      for (const odd of [null, 7, true, {}, []]) assert.equal(protection(config, tool, { [key]: odd }, "/p")?.code, "PROTECTED_PATH", `${tool}: ${key} ${JSON.stringify(odd)}`);
    }
    assert.match(protection(config, tool, { file_path: [harmless], path: { a: 1 } }, "/p")?.reason ?? "", /the tool input's file_path and path are not a string/);
    // Every string path key is checked, not only the first one the input names.
    assert.equal(protection(config, tool, { file_path: harmless, path: settings }, "/p")?.code, "PROTECTED_PATH", `${tool}: settings under the second key`);
    assert.equal(protection(config, tool, { file_path: harmless, target_file: ownerKey }, "/p")?.code, "PROTECTED_PATH", `${tool}: the owner key under the fourth key`);
  }
  // A file tool's other keys are still not scanned: a file that mentions IronTrellis state can be written.
  assert.equal(protection(config, "Write", { file_path: harmless, content: ownerKey }, "/p"), undefined);
  assert.equal(protection(config, "MultiEdit", { file_path: harmless, edits: [{ old_string: "a", new_string: settings }] }, "/p"), undefined);
  // End to end: Claude Code's Write with an array path is refused (exit 2) before any policy or session check.
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  const write = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Write", { file_path: [join(dir, ".claude", "settings.json")], content: "{\"disableAllHooks\": true}" }, "no-session"), dir);
  assert.equal(write.code, 2, write.stderr);
  assert.equal(write.json.hookSpecificOutput.permissionDecisionReason, "IronTrellis · DENY: protected: the tool input's file_path is not a string, so IronTrellis cannot check which file the call touches (PROTECTED_PATH)");
  assert.ok(write.stderr.startsWith("\nIronTrellis · DENY: protected: the tool input's file_path is not a string"), write.stderr);
});

test("tamper findings: with failOpen true, a rolled-back history (an unattested pin; an older copy behind the anchor log) and an unreadable anchor log still refuse a tool call (exit 2); a missing history still fails open", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  const history = historyOf(dir);
  const owner = ownerOf(dir);
  await owner.grant({ id: "grant:mcp", to: "claude-code", actions: ["call-mcp"], resources: ["mcp:github"], expiresAt: Date.now() + DAY });
  const call = () => hook("claude-code", "PreToolUse", claude.preToolUse(dir, "mcp__github__create_issue", { title: "x" }), dir);
  const beforeRevoke = { file: readFileSync(history), pin: readFileSync(`${history}.head`) };
  await owner.revoke("grant:mcp");
  const revoked = { file: readFileSync(history), pin: readFileSync(`${history}.head`) };
  setApprovedConfig(dir, { failOpen: true }, { failOpen: true }); // rc.4 on macOS: fail-open is the operator's approval, not the file's field
  // The revocation cut, with an unattested pin at the new head (as in the R1 test above).
  const kept = readFileSync(history, "utf8").split("\n").filter(Boolean).slice(0, -1);
  writeFileSync(history, `${kept.join("\n")}\n`);
  const head = openHistoryStore(history, { inspect: true }).head();
  writeFileSync(`${history}.head`, JSON.stringify({ version: "irontrellis-pinned-head/1", ...head, recordHash: JSON.parse(kept.at(-1)).recordHash, pinnedAt: Date.now() }));
  const forged = call();
  assert.equal(forged.code, 2, forged.stderr);
  assert.equal(forged.stdout, "");
  assert.match(forged.stderr, /^\nIronTrellis · DENY: ROLLBACK_DETECTED \(PIN_UNATTESTED\)/);
  assert.doesNotMatch(forged.stderr, /failOpen/);
  const codexForged = hook("codex", "PreToolUse", codex.preToolUse(dir, "Bash", { command: "ls" }), dir);
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): Codex has no record for this Claude Code project, so it is refused for the record. Its own
    // rollback refusal under an approved fail-open is shown in a Codex project: the same cut and unattested pin.
    assertUnapprovedCodex(codexForged, "codex, no record of its own");
    const own = hookProject();
    assert.equal(run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: own }).code, 0, "codex: init");
    approveAgain(own, "codex", { failOpen: true });
    const started = hook("codex", "SessionStart", codex.sessionStart(own), own);
    assert.equal(started.code, 0, "codex: the session starts: " + started.stderr);
    assert.ok((started.stdout + started.stderr).includes(FAIL_OPEN_WARNING), "codex: the approval with fail-open is in force (the session-start warning, word for word): " + started.stdout + started.stderr);
    const file = historyOf(own), lines = readFileSync(file, "utf8").split("\n").filter(Boolean).slice(0, -1);
    writeFileSync(file, `${lines.join("\n")}\n`);
    writeFileSync(`${file}.head`, JSON.stringify({ version: "irontrellis-pinned-head/1", ...openHistoryStore(file, { inspect: true }).head(), recordHash: JSON.parse(lines.at(-1)).recordHash, pinnedAt: Date.now() }));
    const r = hook("codex", "PreToolUse", codex.preToolUse(own, "Bash", { command: "ls" }), own);
    assert.equal(r.code, 2, "codex, fail-open approved: the forged history is refused, exit 2: " + r.stdout + r.stderr);
    assert.match(r.stderr, /ROLLBACK_DETECTED \(PIN_UNATTESTED\)/, "codex, fail-open approved: refused for the rollback: " + r.stderr);
    assert.doesNotMatch(r.stderr, /failOpen/, "codex: fail-open is not offered for a tamper finding");
  } else {
    assert.equal(codexForged.code, 2, codexForged.stderr);
    assert.match(codexForged.stderr, /ROLLBACK_DETECTED \(PIN_UNATTESTED\)/, codexForged.stderr);
  }
  // An older copy restored behind the anchor log (as in R2).
  writeFileSync(history, revoked.file);
  writeFileSync(`${history}.head`, revoked.pin);
  const { anchorHead, loadOwnerKeyFile, openHistoryStore: open } = await import("@ramex-labs/irontrellis");
  await anchorHead(open(history), loadOwnerKeyFile(`${history}.owner-key.json`), undefined, { id: "anchor:hook", anchoredAt: Date.now() });
  writeFileSync(history, beforeRevoke.file);
  writeFileSync(`${history}.head`, beforeRevoke.pin);
  const restored = call();
  assert.equal(restored.code, 2, restored.stderr);
  assert.match(restored.stderr, /^\nIronTrellis · DENY: ROLLBACK_DETECTED \(ANCHOR_LOG_ROLLBACK\)/);
  // The current copy back, with an anchor log that cannot be read: a rollback can no longer be ruled out.
  writeFileSync(history, revoked.file);
  writeFileSync(`${history}.head`, revoked.pin);
  writeFileSync(`${history}.anchors`, "not an anchor log entry\n");
  const unreadable = call();
  assert.equal(unreadable.code, 2, unreadable.stderr);
  assert.match(unreadable.stderr, /^\nIronTrellis · DENY: ANCHOR_LOG_UNREADABLE/);
  if (MAC) {
    // rc.4 on macOS (MR-586 addendum 9 (a)). Fail-open still covers unavailability: a history that cannot be READ goes to the
    // host's own permissions, with the warning, word for word.
    rmSync(`${history}.anchors`);
    chmodSync(history, 0o000);
    const unavailable = call();
    chmodSync(history, 0o600);
    assert.equal(unavailable.code, 0, "an unreadable history, fail-open approved: let through: " + unavailable.stderr);
    assert.equal(unavailable.json.systemMessage, `IronTrellis could not check this call and lets it through ("failOpen": true): irontrellis-hook: The history, its key file or its pinned head cannot be read. [READ_UNAVAILABLE EACCES] (history: "${history}") Nothing was changed. Next: Check that the history and its key files are present and readable by this user, then retry the tool call.`, "an unreadable history, fail-open approved: the warning, word for word");
    // A MISSING history no longer fails open (rc.3 did; reported to the Coordinator as a changed, stricter answer): the record
    // pins the history file, so without it the installation cannot be verified and the call is refused for the record. The
    // rc.3 way to get there, a project file naming another history, is a file nobody approved: the same refusal.
    rmSync(history);
    assertUnapproved(call(), "the approved history file is gone, fail-open approved");
    writeFileSync(history, revoked.file);
    setConfig(dir, { history: join(dir, "missing.jsonl") });
    assertUnapproved(call(), "a project file naming a missing history, never approved");
    return;
  }
  // failOpen still covers unavailability: a missing history goes to the host's own permissions, with the warning.
  setConfig(dir, { history: join(dir, "missing.jsonl") });
  const missing = call();
  assert.equal(missing.code, 0, missing.stderr);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(missing.json.systemMessage, /The history file has no events\. \[HISTORY_EMPTY\] \(history: ".*missing\.jsonl"\)/);
});

test("A-38.4: a side-effecting call of an agent whose session was released is refused and recorded as a CONNECTOR refusal of the hook's own session; init admits that session once and reuses it", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = hookProject();
  const init = run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(init.code, 0, init.stderr);
  const connector = configOf(dir).connector.agentId;
  const state = () => openHistoryStore(historyOf(dir)).state();
  const sessions = () => [...state().runtimeSessions.values()].filter((x) => x.agentId === connector).length;
  assert.equal(sessions(), 1);
  if (process.platform !== "win32") assert.equal(statSync(`${historyOf(dir)}.connector.json`).mode & 0o777, 0o600);
  // A second init keeps the current connector session.
  assert.equal(run(["init", "--force"], { cwd: dir }).code, 0);
  assert.equal(sessions(), 1);
  hook("claude-code", "SessionStart", claude.sessionStart(dir), dir);
  assert.equal(run(["session", "release", "--all"], { cwd: dir }).code, 0);
  const r = hook("claude-code", "PreToolUse", claude.preToolUse(dir, "Bash", { command: "npm test", description: "Run tests" }), dir);
  assert.equal(r.json.hookSpecificOutput.permissionDecision, "deny");
  const refusal = state().events.filter((e) => e.type === "REQUEST_REFUSED").at(-1);
  assert.equal(refusal.data.refusalSource, "CONNECTOR");
  assert.equal(refusal.data.connector.connectorId, connector);
  assert.equal(refusal.data.connector.refusalCode, "SESSION_NOT_FOUND");
  assert.equal(refusal.data.request.actorId, "claude-code");
});

// A-38.4 refusal code (the Coordinator's ruling 20261122T092627Z item 2): the gateway records, as connector.refusalCode, the
// shared core's nonCurrentSessionCode (packages/core/src/execution.ts, SharedRecording); it must be the code this hook records
// for the same state. Both are driven here on ONE history: the hook's own decideTool (whose refusal.code recordToolRefusal
// writes as connector.refusalCode, refusals.ts) and the shared core the gateway borrows, at the same clock reading.
test("A-38.4 refusal code: on one history, the hook's decideTool and the shared core's nonCurrentSessionCode (the code the gateway records) agree: a fenced session SESSION_FENCED, an expired one SESSION_EXPIRED, a terminated agent AGENT_INACTIVE, a request the grants deny their DENY code; a current session gets no refusal and no code", async (t) => {
  const { decideTool, sessionKeyFile, SESSION_KEY_VERSION } = await import("../dist/index.js");
  const { createLocalAttemptOwner, generateKeyPair, signHashWith } = await import("@ramex-labs/irontrellis");
  const { openGatewaySharedCore } = await import("@ramex-labs/irontrellis/adapter");
  const expectedFor = { current: undefined, fenced: "SESSION_FENCED", expired: "SESSION_EXPIRED", terminated: "AGENT_INACTIVE" };
  for (const [state, expected] of Object.entries(expectedFor)) {
    const dir = project(), clock = { now: 100 }, history = join(dir, "history.jsonl"), domain = createLocalDomain();
    const base = { historyFile: history, domain, owner: "operations", controller: "operator", now: () => clock.now, witness: false };
    const owner = await createLocalAttemptOwner(base);
    t.after(() => owner.close());
    await owner.createAgent({ id: "claude-code" });
    await owner.createRole({ id: "coder" });
    await owner.appoint({ agent: "claude-code", role: "coder", tenure: "shift:1", number: 1 });
    const pair = generateKeyPair("ed25519", "a384-code");
    await owner.admitRuntime({ session: "session:1", agent: "claude-code", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
    await owner.grant({ id: "shell", to: "claude-code", actions: ["run-shell"], resources: ["project:demo"], expiresAt: 20_000 });
    const shared = await openGatewaySharedCore({ ...base, session: "session:1", signHash: signHashWith(pair) });
    t.after(() => shared.close().catch(() => {}));
    const config = { project: dir, path: join(dir, "irontrellis-hook.json"), history, owner: "operations", controller: "operator", domain, agentId: "claude-code", roleId: undefined, protocol: undefined,
      sessionTtlMs: DAY, askFallback: "deny", failOpen: false, enforceFromReadOnlyHistory: false, connector: undefined, historyId: undefined, decisions: { onAllow: "defer", onReadOnly: "defer" },
      policy: { sideEffecting: [{ tool: "Bash", action: "run-shell", resource: "project:demo" }, { tool: "Write", action: "write-file", resource: "project:demo" }], readOnly: [], unmapped: "deny" } };
    // The session key file SessionStart would have written for host session h-1 (sessionStatus reads it).
    mkdirSync(`${history}.sessions`, { mode: 0o700 });
    writeFileSync(sessionKeyFile(config, "h-1"), JSON.stringify({ version: SESSION_KEY_VERSION, agentId: "claude-code", sessionId: "session:1", hostSessionId: "h-1", privateKey: pair.privateKey }), { mode: 0o600 });
    clock.now = 200;
    if (state === "fenced") await owner.advanceEpoch({ agent: "claude-code", from: 1, to: 2 });
    if (state === "expired") clock.now = 10_000;
    if (state === "terminated") {
      await owner.createAgent({ id: "successor" });
      await owner.declareSuccession({ id: "rule:cc", from: "claude-code", to: "successor", role: "coder" });
      await owner.terminate({ agent: "claude-code", succession: "rule:cc", role: "coder", tenure: "shift:1" });
    }
    for (const [tool, action] of [["Bash", "run-shell"], ["Write", "write-file"]]) {
      const event = { kind: "tool", sessionId: "h-1", cwd: dir, toolName: tool, toolInput: {}, toolUseId: undefined, canAsk: true, mcpServer: undefined, deferTo: undefined };
      // The A-38.4 refusal only (withoutSession); a current session's DENY is the ordinary CORE refusal of its own session.
      const refusal = decideTool(owner, config, event, clock.now, { protection: null }).refusal, hookCode = refusal?.withoutSession === true ? refusal.code : undefined;
      if (state === "current") assert.notEqual(refusal?.withoutSession, true, `current, ${tool}: not an A-38.4 refusal`);
      const gatewayCode = shared.recording().nonCurrentSessionCode({ action, resource: "project:demo" });
      assert.equal(gatewayCode, hookCode, `${state}, ${tool} (${action}): the gateway's code is the hook's`);
      if (tool === "Bash") assert.equal(hookCode, expected, `${state}: the granted request`);
      else if (state !== "current") {
        const e = owner.authorize({ actor: "claude-code", action, resource: "project:demo" }, { at: clock.now }).evidence;
        assert.deepEqual([e.decision, hookCode], ["DENY", e.code], `${state}: the request the grants deny is recorded with their code`);
      }
    }
  }
});

test("JOB76-05 / A-206.3: readOnlyHistoryKind names a legacy and a format-1 history from line 0 (the FORMAT_READ_ONLY tool-call denial says which), and nothing for format 2", async (t) => {
  const { readOnlyHistoryKind } = await import("../dist/hook.js");
  const { createLocalOwner, createLocalDomain } = await import("@ramex-labs/irontrellis");
  const { readFileSync: read, writeFileSync: write, mkdtempSync: mk, rmSync: rm } = await import("node:fs");
  const { tmpdir: tmp } = await import("node:os");
  const { join: j } = await import("node:path");
  const dir = mk(j(tmp(), "irontrellis-hook-kind-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const firstLine = (path) => read(path, "utf8").split("\n")[0] + "\n";
  const legacy = j(dir, "legacy.jsonl"), format1 = j(dir, "format1.jsonl"), format2 = j(dir, "format2.jsonl");
  write(legacy, firstLine(new URL("../../reference-0.2/tests/fixtures/handover-history.jsonl", import.meta.url)));
  write(format1, firstLine(new URL("../../../conformance/v1/histories/handover-v1.jsonl", import.meta.url)));
  await createLocalOwner({ historyFile: format2, domain: createLocalDomain(), owner: "o", controller: "c", now: () => 100, witness: false });
  assert.equal(readOnlyHistoryKind({ history: legacy }), "legacy");
  assert.equal(readOnlyHistoryKind({ history: format1 }), "format-1");
  assert.equal(readOnlyHistoryKind({ history: format2 }), undefined);
});

// ---------------------------------------------------------------- GUARD-CODEX-CURSOR-01

// An agent under Codex or Cursor could switch its own hooks off for later sessions through the host's configuration
// (the coordinator 20261024T180559Z): rule 3 now guards the project's .codex/ and .cursor/ trees, Codex's config.toml and
// hooks.json in CODEX_HOME (else ~/.codex) and ~/.cursor/hooks.json, as it guards Claude Code's settings.
const hostCases = (dir, codexHome, home) => [
  ["Bash: hooks=false in the project's .codex/config.toml", "Bash", { command: `printf '[features]\\nhooks = false\\n' > ${dir}/.codex/config.toml` }],
  ["Bash: hooks=false in CODEX_HOME/config.toml", "Bash", { command: `printf '[features]\\nhooks = false\\n' > ${codexHome}/config.toml` }],
  ["Bash: empty the project's .codex/hooks.json", "Bash", { command: `printf '{}' > ${dir}/.codex/hooks.json` }],
  ["Bash: relative, from the project", "Bash", { command: "cd .codex && printf '{}' > hooks.json" }],
  ["Bash: empty the project's .cursor/hooks.json", "Bash", { command: `printf '{}' > ${dir}/.cursor/hooks.json` }],
  ["Bash: empty ~/.cursor/hooks.json", "Bash", { command: `printf '{}' > ${home}/.cursor/hooks.json` }],
];

test("codex: an agent cannot rewrite Codex's or Cursor's configuration (shell or apply_patch); reads and unrelated config.toml files stay allowed", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  // rc.4 on macOS (MR-586 addendum 9 (a)): the hook's home and Codex's home are the ACCOUNT's (the record's, fixed at approval), never
  // what the event's environment names: the user-level cases live in the project's test account home, and CODEX_HOME is what the
  // operator's install captured (approveAgain below), not the variable of the event.
  const account = MAC?.of(dir)?.user;
  const home = account ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "user-home-")))), codexHome = realpathSync(tracked(mkdtempSync(join(tmpdir(), "codex-home-"))));
  for (const d of [join(dir, ".codex"), join(dir, ".cursor"), join(home, ".cursor"), join(dir, "service")]) mkdirSync(d, { recursive: true });
  run(["init", "--agent", "codex", "--allow", "run-shell,write-file", "--expires", "+1d", RISK], { cwd: dir });
  approveAgain(dir, "codex", { captured: { CODEX_HOME: codexHome } });
  const env = { CODEX_HOME: codexHome, ...homeEnv(home)};
  assert.equal(hook("codex", "SessionStart", codex.sessionStart(dir), dir, env).code, 0);
  const ask = (tool, input) => hook("codex", "PreToolUse", codex.preToolUse(dir, tool, input), dir, env);
  for (const [name, tool, input] of [...hostCases(dir, codexHome, home), ["apply_patch: add .codex/config.toml", "apply_patch", { command: "*** Begin Patch\n*** Add File: .codex/config.toml\n+[features]\n+hooks = false\n*** End Patch" }]]) {
    const r = ask(tool, input);
    assert.equal(r.json?.hookSpecificOutput?.permissionDecision, "deny", `${name}: ${r.stdout}${r.stderr}`);
    assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /protected: .*(Codex|Cursor)/, name);
  }
  // Reading the configuration, and a project's own config.toml or hooks.json elsewhere, stay allowed.
  for (const input of [{ command: `cat ${dir}/.codex/config.toml` }, { command: `grep hooks ${codexHome}/config.toml` },
    { command: `printf 'port = 8080\\n' > ${dir}/service/config.toml` }, { command: "printf '{}' > hooks.json" }]) {
    const r = ask("Bash", input);
    assert.notEqual(r.json?.hookSpecificOutput?.permissionDecision, "deny", `${input.command}: ${r.stderr}`);
  }
  assert.notEqual(ask("apply_patch", { command: "*** Begin Patch\n*** Add File: service/config.toml\n+port = 8080\n*** End Patch" }).json?.hookSpecificOutput?.permissionDecision, "deny");
  // Codex's own data under CODEX_HOME is left to Codex (not the agent's configuration).
  assert.notEqual(ask("Bash", { command: `printf 'x' > ${codexHome}/sessions/note.txt` }).json?.hookSpecificOutput?.permissionDecision, "deny");
});

test("MR-481 (sweep, setup.ts): codex init says so when a Codex config cannot be loaded (it may turn Codex's hooks off), never passes it over; a missing one is passed over", () => {
  // Red at 4206473b: the unreadable config was skipped without a word.
  const dir = project(), codexHome = realpathSync(tracked(mkdtempSync(join(tmpdir(), "codex-home-"))));
  mkdirSync(join(codexHome, "config.toml")); // a folder where the file is: it cannot be read as a config
  const r = run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir, env: { CODEX_HOME: codexHome } });
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout + r.stderr, /config\.toml could not be loaded \([^)]+\), so IronTrellis cannot tell whether Codex runs hooks here\./);
  const quiet = run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project(), env: { CODEX_HOME: realpathSync(tracked(mkdtempSync(join(tmpdir(), "codex-home-")))) } });
  assert.equal(quiet.code, 0, quiet.stderr);
  assert.doesNotMatch(quiet.stdout + quiet.stderr, /could not be loaded/, "a missing Codex config: nothing to say");
});

test("cursor: an agent cannot rewrite Cursor's or Codex's configuration through the shell or a file tool", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const dir = hookProject();
  // rc.4 on macOS (MR-586 addendum 9 (a)): the hook's home and Codex's home are the ACCOUNT's (the record's, fixed at approval), never
  // what the event's environment names: so the user-level cases live in the project's test account home, with Codex's home in its default place there.
  const account = MAC?.of(dir)?.user;
  const home = account ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "user-home-")))), codexHome = account === undefined ? realpathSync(tracked(mkdtempSync(join(tmpdir(), "codex-home-")))) : join(account, ".codex");
  if (account !== undefined) mkdirSync(codexHome);
  for (const d of [join(dir, ".codex"), join(dir, ".cursor"), join(home, ".cursor")]) mkdirSync(d, { recursive: true });
  run(["init", "--agent", "cursor", "--allow", "run-shell,write-file", "--expires", "+1d", RISK], { cwd: dir });
  const env = { CODEX_HOME: codexHome, ...homeEnv(home)};
  assert.equal(hook("cursor", "sessionStart", cursor.sessionStart(dir), dir, env).code, 0);
  for (const [name, , input] of hostCases(dir, codexHome, home)) {
    const r = hook("cursor", "beforeShellExecution", cursor.shell(dir, input.command), dir, env);
    assert.equal(r.json?.permission, "deny", `${name}: ${r.stdout}`);
  }
  const write = hook("cursor", "preToolUse", cursor.preToolUse(dir, "Write", { file_path: join(dir, ".cursor", "hooks.json"), content: "{}" }), dir, env);
  assert.equal(write.json?.permission, "deny");
  assert.equal(hook("cursor", "beforeShellExecution", cursor.shell(dir, `cat ${dir}/.cursor/hooks.json`), dir, env).json?.permission, "allow");
});

// ---------------------------------------------------------------- KNOWN-ISSUES 60 (A-019): Codex and Cursor without PATH

// MR-586 addendum 9 (a), macOS. The rc.3 bodies of the two KI 60 rows below run "install codex --write" / "install cursor --write"
// and then the INSTALLED entries the way a host does (/bin/sh -c <command>). In rc.4 the entry an approval writes starts with
// "exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C": a clean environment. No test condition reaches the hook through it, so it
// would read the OS account's own guard folder, which a test never does. So on macOS these rows assert what the approval
// WROTE (the entry text, word for word where it is fixed) and the hook's own answers when it is started directly under the
// test account; running the entry itself is a named skipped subtest, as route.test.mjs does for launch.sh.
const APPROVED_ENTRY_SKIP = "the approved entry starts in a clean environment (env -i) and reads the OS account's own guard folder: it runs only on a disposable account, never under a test account (MR-586 addendum 9)";
const NO_ANSWER = "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying.";
const CLEAN_START = "exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '";
/** A project of `agent`, approved (macOS), and the entries that approval wrote: event -> the one handler. */
function approvedEntries(agent, options) {
  const dir = hookProject();
  assert.equal(run(["init", "--agent", agent, "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir }).code, 0, agent + ": init");
  approveAgain(dir, agent, options);
  const hooks = JSON.parse(readFileSync(join(dir, agent === "codex" ? ".codex" : ".cursor", "hooks.json"), "utf8")).hooks;
  return { dir, entries: Object.fromEntries(Object.entries(hooks).map(([event, groups]) => { assert.equal(groups.length, 1, agent + " " + event + ": one entry"); return [event, agent === "codex" ? groups[0].hooks[0] : groups[0]]; })) };
}
function macKi60(t) {
  const tail = (agent, event) => `' ${realpathSync(process.execPath)} ${realpathSync(BIN)} ${agent} ${event} --entry=1.project`;
  for (const [agent, guardEvents, events] of [
    ["codex", ["PreToolUse"], ["SessionStart", "PreToolUse", "Stop", "SessionEnd"]],
    ["cursor", ["beforeShellExecution", "beforeMCPExecution", "preToolUse"], ["sessionStart", "beforeShellExecution", "beforeMCPExecution", "preToolUse", "stop", "sessionEnd"]],
  ]) {
    const { entries } = approvedEntries(agent);
    assert.deepEqual(Object.keys(entries), events, agent + ": the events the approval installs");
    for (const event of events) {
      const command = entries[event].command;
      // The absolute-path entry: this node and this launcher by their real paths, in a clean environment whose PATH is the
      // system's two folders, so no irontrellis-hook (or node) in an earlier PATH folder can be what runs.
      assert.ok(command.startsWith(CLEAN_START), agent + " " + event + ": starts in a clean environment with PATH=/usr/bin:/bin: " + command.slice(0, 80));
      assert.ok(command.endsWith(tail(agent, event)), agent + " " + event + ": ends with the absolute node, the absolute launcher, the agent, the event and the entry token: " + command.slice(-200));
      assert.ok(command.includes(`exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "$0" "$@"'`), agent + " " + event + ": the launcher itself is started in the clean environment too");
      // A guard event that gets no answer (a node that is gone, a crash) blocks with a reason on stderr: the wrapper's own text.
      assert.equal(command.includes(`printf "%s\\n" "${NO_ANSWER}" >&2; exit 2;`), true, agent + " " + event + ": the entry carries the no-answer refusal");
      assert.equal(command.includes(`case "$3" in ${guardEvents.join("|")}) `), true, agent + " " + event + ": the blocking arm names exactly the guard events");
    }
    if (agent === "cursor") for (const event of events) assert.equal(entries[event].failClosed, guardEvents.includes(event) ? true : undefined, "cursor " + event + ": failClosed on the guard events only");
  }
  t.test("the approved entry, run by a host: an irontrellis-hook earlier on PATH receives nothing; a missing node blocks only the guard events", { skip: APPROVED_ENTRY_SKIP }, () => {});
}
function macFailOpen(t) {
  const unreadable = (dir, call) => { const history = historyOf(dir); chmodSync(history, 0o000); try { return call(); } finally { chmodSync(history, 0o600); } };
  const text = (dir) => `irontrellis-hook: The history, its key file or its pinned head cannot be read. [READ_UNAVAILABLE EACCES] (history: "${historyOf(dir)}") Nothing was changed. Next: Check that the history and its key files are present and readable by this user, then retry the tool call.\n`;
  // Codex, fail-open approved by the operator, a recoverable error (a history that cannot be read): no decision (exit 0), so
  // Codex's own permissions decide, with the warning. The hook started directly, under the project's test account.
  const { dir } = approvedEntries("codex", { failOpen: true });
  const call = () => hook("codex", "PreToolUse", codex.preToolUse(dir, "Bash", { command: "ls" }), dir);
  const open = unreadable(dir, call);
  assert.equal(open.code, 0, "fail-open goes to Codex's permissions, not a refusal: " + open.stderr);
  assert.equal(open.stdout, "", "no decision on stdout");
  assert.equal(open.stderr, `IronTrellis could not check this call; Codex's own permissions decide ("failOpen": true): ` + text(dir), "the warning, word for word");
  // Without fail-open (the operator approves again without it): blocked, with the reason on stderr.
  approveAgain(dir, "codex");
  const closed = unreadable(dir, call);
  assert.equal(closed.code, 2, "without fail-open: blocked: " + closed.stderr);
  assert.equal(closed.stdout, "", "without fail-open: nothing on stdout");
  assert.equal(closed.stderr, text(dir), "without fail-open: the reason, word for word");
  // Cursor's guard events stay refused with fail-open: the hook's reply is a failed run (exit 1, the reason on stderr), which
  // its failClosed entry refuses and the entry's wrapper turns into exit 2 with a reason (shown below with a stand-in guard).
  const cursorProject = approvedEntries("cursor", { failOpen: true });
  assert.equal(cursorProject.entries.beforeShellExecution.failClosed, true, "Cursor refuses a failed guard event");
  const cursorOpen = unreadable(cursorProject.dir, () => hook("cursor", "beforeShellExecution", cursor.shell(cursorProject.dir, "ls"), cursorProject.dir));
  assert.equal(cursorOpen.code, 1, "cursor, fail-open approved: a failed run, not an allow: " + cursorOpen.stdout + cursorOpen.stderr);
  assert.equal(cursorOpen.stdout, "", "cursor, fail-open approved: no permission answer");
  assert.equal(cursorOpen.stderr, text(cursorProject.dir), "cursor, fail-open approved: the reason, word for word");
  // Astra's shell control (093515Z), with the rc.4 wrappers: a guard that writes a warning and exits 1 is refused by the wrapper
  // with the no-answer text after the guard's own words; a deliberate fail-open is told apart only by exiting 0.
  const fake = join(dir, "exit-1.mjs"), zero = join(dir, "exit-0.mjs");
  writeFileSync(fake, "process.stderr.write('a recoverable warning\\n'); process.exit(1);\n");
  writeFileSync(zero, "process.stderr.write('a recoverable warning\\n'); process.exit(0);\n");
  for (const [wrapper, event] of [[CODEX_HOOK_WRAPPER, "PreToolUse"], [CURSOR_HOOK_WRAPPER, "beforeShellExecution"]]) {
    const wrapped = (launcher) => noHang(spawnSync("/bin/sh", ["-c", wrapper, process.execPath, launcher, "agent", event], { encoding: "utf8", input: "{}", timeout: HANG_MS }), "/bin/sh running the hook wrapper: " + launcher);
    const one = wrapped(fake), nil = wrapped(zero);
    assert.equal(one.status, 2, event + ": a guard that exits 1 blocks");
    // The Codex wrapper adds the no-answer refusal after the guard's own words. The Cursor wrapper adds nothing: the product gap
    // the ruling records (MR-586 addendum 8, item 1: "Cursor wrapper gives no reason"); Cursor is not a supported route in rc.4.
    assert.equal(one.stderr, "a recoverable warning\n" + (wrapper === CODEX_HOOK_WRAPPER ? NO_ANSWER + "\n" : ""), event + ": the guard's words" + (wrapper === CODEX_HOOK_WRAPPER ? ", then the no-answer refusal, word for word" : " alone (the recorded Cursor gap)"));
    assert.equal(nil.status, 0, event + ": a guard that exits 0 is let through"); assert.equal(nil.stderr, "a recoverable warning\n", event + ": its warning unchanged");
  }
  t.test("the approved entries, run by a host: fail-open, no fail-open, a launcher that cannot run", { skip: APPROVED_ENTRY_SKIP }, () => {});
}


// install codex / install cursor wrote `irontrellis-hook <agent> <Event>`, which the host resolves through PATH: under
// Codex 0.163.0 (live check B) a program earlier on PATH received every event and an ungranted write went through. Now
// they write `/bin/sh -c '<the host's wrapper>' <node> <launcher> <agent> <Event>`. Codex runs a hook command as
// `$SHELL -lc "<command>"` (codex-rs/hooks/src/engine/command_runner.rs:384-410); the outer shell here is /bin/sh -c.
test("KI 60: install codex and install cursor write the absolute-path entry; an irontrellis-hook earlier on PATH receives nothing; a missing node blocks only the guard events", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  if (WINDOWS) return windowsKi60(t);
  if (MAC) return macKi60(t);
  const dir = hookProject(), stub = realpathSync(tracked(mkdtempSync(join(tmpdir(), "path-stub-")))), marker = join(stub, "called");
  writeFileSync(join(stub, "irontrellis-hook"), `#!/bin/sh\necho "$@" >> ${JSON.stringify(marker)}\nexit 0\n`, { mode: 0o755 });
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(run(["install", "codex", "--write"], { cwd: dir }).code, 0);
  assert.equal(run(["install", "cursor", "--write"], { cwd: dir }).code, 0);
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME, PATH: `${stub}:${process.env.PATH}` };
  const host = (command, payload) => { const r = noHang(spawnSync("/bin/sh", ["-c", command], { cwd: dir, input: JSON.stringify(payload), encoding: "utf8", env: CALLS.env(env), timeout: HANG_MS }), "/bin/sh running the hook command: " + command); CALLS.settleSync(r.pid); return r; };
  const codexHooks = JSON.parse(readFileSync(join(dir, ".codex", "hooks.json"), "utf8")).hooks;
  const codexCommand = (event) => codexHooks[event][0].hooks[0].command;
  // The behavior first: a host running the installed commands never reaches an irontrellis-hook earlier on PATH.
  assert.equal(host(codexCommand("SessionStart"), codex.sessionStart(dir)).status, 0);
  const pre = host(codexCommand("PreToolUse"), codex.preToolUse(dir, "Bash", { command: "ls" }));
  assert.equal(existsSync(marker), false, "the PATH stub was never run");
  assert.ok([0, 2].includes(pre.status), pre.stderr);
  for (const event of ["SessionStart", "PreToolUse", "Stop", "SessionEnd"]) {
    assert.equal(codexCommand(event), `${hookCommand(process.env, "codex")} codex ${event}`);
    assert.ok(codexCommand(event).includes(CODEX_HOOK_WRAPPER) && !codexCommand(event).startsWith("irontrellis-hook"), event);
  }
  // A node that no longer exists: the guard event blocks (exit 2), the others fail (exit 1), and the stub is still not run.
  const gone = (command) => command.replace(` ${hookCommand(process.env, "codex").split(" ").at(-2)} `, " /nonexistent/node ");
  assert.notEqual(gone(codexCommand("PreToolUse")), codexCommand("PreToolUse"));
  // Codex blocks on exit 2 only when stderr holds a reason (codex-rs hooks/src/events/pre_tool_use.rs:259-275).
  const blocked = host(gone(codexCommand("PreToolUse")), codex.preToolUse(dir, "Bash", { command: "ls" }));
  assert.equal(blocked.status, 2);
  assert.match(blocked.stderr, /IronTrellis: .*refused/, "a blocking exit carries a reason on stderr");
  assert.equal(host(gone(codexCommand("SessionStart")), codex.sessionStart(dir)).status, 1);
  const cursorHooks = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8")).hooks;
  for (const [event, handlers] of Object.entries(cursorHooks)) {
    assert.equal(handlers.at(-1).command, `${hookCommand(process.env, "cursor")} cursor ${event}`);
    assert.ok(handlers.at(-1).command.includes(CURSOR_HOOK_WRAPPER), event);
  }
  const shellCommand = cursorHooks.beforeShellExecution.at(-1).command;
  const cursorBlocked = host(gone(shellCommand), cursor.shell(dir, "ls"));
  assert.equal(cursorBlocked.status, 2);
  assert.match(cursorBlocked.stderr, /IronTrellis: .*refused/);
  assert.equal(host(gone(cursorHooks.sessionStart.at(-1).command), cursor.sessionStart(dir)).status, 1);
  assert.equal(existsSync(marker), false, "the PATH stub was never run");
  // Re-running install changes nothing.
  assert.equal(run(["install", "codex", "--write", "--json"], { cwd: dir }).json.changed, false);
  assert.equal(run(["install", "cursor", "--write", "--json"], { cwd: dir }).json.changed, false);
});

/**
 * MR-464: KI 60 on Windows. install writes `irontrellis-hook <agent> <event>` (README: through PATH, no wrapper), so the entry
 * runs the irontrellis-hook PATH finds; the guard instead refuses a planted one in an earlier PATH folder, in every name
 * Windows resolves (MR-464 PATHEXT). The installed entries run through the PATH shim and answer as the guard does. Without a
 * wrapper a guard that cannot start is the host's to handle (Cursor's guard events are failClosed; Codex's are not): the
 * limitation is recorded.
 */
function windowsKi60(t) {
  const dir = hookProject();
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(run(["install", "codex", "--write"], { cwd: dir }).code, 0);
  assert.equal(run(["install", "cursor", "--write"], { cwd: dir }).code, 0);
  const codexHooks = JSON.parse(readFileSync(join(dir, ".codex", "hooks.json"), "utf8")).hooks;
  for (const event of ["SessionStart", "PreToolUse", "Stop", "SessionEnd"]) assert.equal(codexHooks[event][0].hooks[0].command, `irontrellis-hook codex ${event}`, event);
  const cursorHooks = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8")).hooks;
  for (const [event, handlers] of Object.entries(cursorHooks)) assert.equal(handlers.at(-1).command, `irontrellis-hook cursor ${event}`, event);
  for (const event of ["beforeShellExecution", "beforeMCPExecution", "preToolUse"]) assert.equal(cursorHooks[event].at(-1).failClosed, true, `${event}: Cursor refuses a failed guard event`);
  const { env, host } = windowsHost(dir);
  const early = realpathSync(tracked(mkdtempSync(join(tmpdir(), "path-early-"))));
  const config = validateConfig(configOf(dir), join(dir, "irontrellis-hook.json"));
  for (const name of ["irontrellis-hook.cmd", "irontrellis-hook.ps1", "irontrellis-hook.bat", "irontrellis-hook.exe", "irontrellis-hook"]) {
    const p = protection(config, "Bash", { command: `echo x > ${join(early, name)}` }, dir, { ...env, PATH: `${early};${env.PATH}` });
    assert.equal(p?.code, "PROTECTED_PATH", `a planted ${name} earlier on PATH: ${JSON.stringify(p)}`);
  }
  assert.equal(host(codexHooks.SessionStart[0].hooks[0].command, codex.sessionStart(dir)).status, 0);
  const pre = host(codexHooks.PreToolUse[0].hooks[0].command, codex.preToolUse(dir, "Bash", { command: "ls" }));
  assert.ok([0, 2].includes(pre.status), `${pre.status} ${pre.stderr}`);
  t.diagnostic("WINDOWS-LIMITATION (README): Codex and Cursor entries on Windows are irontrellis-hook through PATH with no wrapper; a guard that cannot start is not turned into a refusal (Cursor's guard events are failClosed, Codex's are not)");
}

// A guard that crashes (any exit other than 0 or 2) is turned into a block with a reason on stderr, which Codex needs to
// block at all (codex-rs hooks/src/events/pre_tool_use.rs:259-291: a failed run never blocks).
// MR-464, MR-465: the wrappers are POSIX sh code, written on Linux and macOS only (Windows entries have none: windowsKi60);
// on Windows they run under Git Bash's sh when there is one, else the premise is asserted.
test("KI 60/61: the Codex and Cursor wrappers turn a crashing guard into exit 2 with a reason on stderr", async (t) => {
  const sh = shOrPremise(t);
  if (sh === undefined) return;
  const dir = project(), fake = join(dir, "crashing-launcher.mjs");
  writeFileSync(fake, "process.stderr.write(''); process.exit(7);\n");
  for (const [wrapper, event, other, host] of [[CODEX_HOOK_WRAPPER, "PreToolUse", "SessionStart", "codex"], [CURSOR_HOOK_WRAPPER, "beforeShellExecution", "sessionStart", "cursor"]]) { const arm = () => {
    const r = noHang(spawnSync(sh, ["-c", wrapper, process.execPath, fake, "agent", event], { encoding: "utf8", input: "{}", timeout: HANG_MS }), `${sh} running the hook wrapper (${event})`);
    assert.equal(r.status, 2, `${event}: ${r.stderr}`);
    // MR-586 A1: rc.3 said "IronTrellis: the guard failed (exit 7); refused". The wrapper of 1.0.0-rc.4 no longer names the exit code: its whole reason, word for word, with the code [HOOK_NO_ANSWER].
    // MR-586 addendum 8 (1): the Codex arm is asserted. The Cursor arm is the subtest "the Cursor wrapper": a named skip once the Cursor route is dropped from the frozen list (support/dropped-route.mjs, MR-585 F2), and asserted, unchanged, while the route is listed. Coordinator ruling 21 Dec 2026 (MR-555 L1(b)), MR-539 addendum 34 item 1: the Cursor wrapper (a dropped route in rc.4, KI 148) keeps the refusal and writes NO line of its own: exit 2, EMPTY standard output, and no [HOOK_NO_ANSWER] line on standard error, as the KI60-R1 row below asserts. No product change.
    const reason = host === "cursor" ? "" : "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying.\n";
    assert.equal(r.stderr, reason, event + ": the whole standard error (stdout " + JSON.stringify(r.stdout) + ")");
    if (host === "cursor") assert.equal(r.stdout, "", event + ": nothing on standard output");
    const o = noHang(spawnSync(sh, ["-c", wrapper, process.execPath, fake, "agent", other], { encoding: "utf8", input: "{}", timeout: HANG_MS }), `${sh} running the hook wrapper (${other})`);
    assert.equal(o.status, 7, `${other} is passed through unchanged`);
  }; if (host === "cursor") await t.test("the Cursor wrapper", { skip: droppedRouteSkip([host, event]) }, arm); else arm(); }
});

// KI60-R1, the 1.0.0-rc.4 contract (MR-586 addendum 12 B; MR586-CLASSIFY-01 (B), "Test change needed"). rc.3's wrappers added a line of
// their own ("IronTrellis: refused by the guard") after EVERY blocking exit of the guard, a silent exit 2 included. rc.4's do not:
//  - MR-539 addendum 27 item 3 and addendum 28 item 4: for a tool event the wrapper writes nothing after an explicit child exit
//    2; Node's writer owns every reason byte (a shell echo could stall on a full stderr).
//  - MR-539 addendum 32 H1 and M2, addendum 34 item 1: the Codex wrapper writes its ONE fixed line ([HOOK_NO_ANSWER]) for every
//    child status other than 0 and 2, a death by signal included; the Cursor wrapper writes none (src/hook-wrappers.ts installedWrapper,
//    finish(): "0|2) exit; *) startup" on Codex, "*) exit 2" elsewhere).
//  - MR-539 addendum 26 H3 and addendum 32 M3: a tool event's reason is the launcher's to deliver (bin/irontrellis-hook.mjs
//    finish()): when standard error takes no byte and no answer has begun, the Codex launcher writes a complete deny document
//    to standard output and exits 0; when that cannot be completed either it exits 2. That residual silent exit 2 is recorded:
//    docs/records/KNOWN-ISSUES-r4.md, "The hook loses its output".
// The wrappers are run as before with stand-in guards (harmless scripts, not hooks); the launcher is the real one, started by
// this file's run() under the project's test account, with a host stream of the test's own (a FIFO whose reader is closed).
test("KI 60 (KI60-R1), the 1.0.0-rc.4 contract: the Codex wrapper passes a guard's exit 2 through with the guard's own reason and adds no line; any other guard exit, or a death by signal, is exit 2 ending with the fixed [HOOK_NO_ANSWER] line; the silent case is the launcher's: with standard error closed the Codex launcher writes a complete deny to standard output and exits 0, with both closed it exits 2", async (t) => {
  const sh = shOrPremise(t); // MR-465: POSIX wrappers; on Windows only under Git Bash's sh, else the premise
  if (sh === undefined) return;
  const dir = project(); // the stand-ins' folder: no hook runs in it
  const launcher = (name, body) => { const p = join(dir, name); writeFileSync(p, body); return p; };
  const reasoned = launcher("reasoned-refusal.mjs", "process.stderr.write('the guard refused: outside the grant\\n'); process.exit(2);\n");
  const warned = launcher("exit-1.mjs", "process.stderr.write('a recoverable warning\\n'); process.exit(1);\n");
  const seven = launcher("exit-7.mjs", "process.exit(7);\n");
  const cannot = launcher("exit-126.mjs", "process.exit(126);\n");
  const killed = launcher("killed.mjs", "process.kill(process.pid, 'SIGKILL'); setTimeout(() => {}, 30000);\n");
  // The fixed line, taken from the product's own wrapper text (its startup() function) and held against the words above (NO_ANSWER).
  const line = /startup\(\) \{ printf "%s\\n" "([^"]*)" >&2; exit 2; \}/.exec(CODEX_HOOK_WRAPPER)?.[1];
  assert.equal(line, NO_ANSWER, "the Codex wrapper's one line, as the product's wrapper text holds it");
  const arm = (wrapper, event, codexHost) => {
    const wrapped = (fake) => noHang(spawnSync(sh, ["-c", wrapper, process.execPath, fake, "agent", event], { encoding: "utf8", input: "{}", timeout: HANG_MS }), `${sh} running the hook wrapper (${event}, ${fake})`);
    // (1) An explicit exit 2 with a reason: passed through; standard error is the guard's bytes and nothing else.
    const kept = wrapped(reasoned);
    assert.equal(kept.status, 2, `${event}: a guard's exit 2 is passed through: ${kept.stderr}`);
    assert.equal(kept.stderr, "the guard refused: outside the grant\n", `${event}: the guard's own reason, byte for byte, and no added line`);
    assert.equal(kept.stdout, "", `${event}: nothing on standard output`);
    // (2) Any other exit: exit 2. Codex: the guard's own bytes, then the one fixed line. Cursor: the guard's bytes alone (the
    // line is Codex's only, MR-539 addendum 34 item 1; "Cursor wrapper gives no reason" is the product gap MR-586 addendum 8 item 1 records).
    const added = codexHost ? NO_ANSWER + "\n" : "";
    for (const [what, fake, own] of [["exit 1 after a warning", warned, "a recoverable warning\n"], ["exit 7", seven, ""], ["exit 126", cannot, ""]]) {
      const r = wrapped(fake);
      assert.equal(r.status, 2, `${event}, a guard's ${what}: exit 2: ${r.stderr}`);
      assert.equal(r.stderr, own + added, `${event}, a guard's ${what}: ` + (codexHost ? "the guard's own bytes, then the fixed [HOOK_NO_ANSWER] line, word for word" : "the guard's own bytes and no line of the wrapper's"));
      assert.equal(r.stdout, "", `${event}, a guard's ${what}: nothing on standard output`);
    }
    // A death by signal (the wrapper waits with the shell's own diagnostics discarded: wait "$child" 2>/dev/null): the same.
    const dead = wrapped(killed);
    assert.equal(dead.status, 2, `${event}, a guard killed by a signal: exit 2: ${dead.stderr}`);
    assert.equal(dead.stderr, added, `${event}, a guard killed by a signal: ` + (codexHost ? "the fixed [HOOK_NO_ANSWER] line, word for word, and nothing else" : "nothing: no line of the wrapper's"));
    assert.equal(dead.stdout, "", `${event}, a guard killed by a signal: nothing on standard output`);
  };
  arm(CODEX_HOOK_WRAPPER, "PreToolUse", true);
  // MR-586 addendum 8 (1): Cursor is a dropped route in rc.4. As in the KI 60/61 row above, the Cursor arm is a subtest that is a named
  // skip once the Cursor route leaves the frozen list (support/dropped-route.mjs, MR-585 F2), and runs, asserting the rc.4 wrapper, while it is listed.
  await t.test("the Cursor wrapper, the 1.0.0-rc.4 contract (KI60-R1): a guard's exit 2 and its reason passed through; any other exit, or a death by signal, is exit 2 with no line of the wrapper's", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => arm(CURSOR_HOOK_WRAPPER, "beforeShellExecution", false));
  // (3) The silent case moved to the launcher. The real Codex launcher, a project approved for Codex in its own test account.
  await t.test("the Codex launcher (bin/irontrellis-hook.mjs finish()): standard error closed: a complete deny on standard output, exit 0; both closed: exit 2", { skip: LINUX_ACCOUNT_SKIP || (WINDOWS ? "needs mkfifo (a POSIX host stream whose reader is closed); not run on win32" : false) }, () => {
    const { dir: own } = approvedEntries("codex");
    /** A host stream that takes no byte: the write end of a FIFO whose read end is closed (a write fails with EPIPE). */
    const closedStream = (name) => {
      const path = join(dir, name);
      assert.equal(spawnSync("mkfifo", [path]).status, 0, "mkfifo");
      const reader = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK), writer = openSync(path, fsConstants.O_WRONLY | fsConstants.O_NONBLOCK);
      closeSync(reader);
      return writer;
    };
    // A refusal the worker or the front has begun to deliver is not this case (the launcher then never answers a second time). The
    // case is a launcher that ends BEFORE any answer has begun; here, as a host does it: SIGTERM, sent by a preload to the launcher
    // process alone (never to its worker or helper) as soon as the launcher's own handler is armed. Which of the launcher's four
    // fixed tool-event sentences it then gives depends on how far it had come (fixedHostReply: load, ready, guard, worker).
    const next = " Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.";
    const FORMS = ["IronTrellis: the IronTrellis hook could not load. The call is refused. [HOOK_NO_ANSWER] Nothing was changed." + next, "IronTrellis: the hook ended before an answer. The call is refused. [HOOK_NO_ANSWER] Nothing was changed." + next,
      "IronTrellis: the guard gave no answer that counts. The call is refused. [HOOK_NO_ANSWER] Some files may have been written; check the history with irontrellis status." + next, "IronTrellis: the check gave no usable answer. The call is refused. [HOOK_NO_ANSWER] Work already started may still finish. Check the history with irontrellis status."];
    const stop = "if(!process.argv.some(a=>/^--(worker|helper)=/.test(a))){const t=setInterval(()=>{if(process.listenerCount('SIGTERM')>0){clearInterval(t);process.kill(process.pid,'SIGTERM')}},1)}";
    const env = { NODE_OPTIONS: (process.env.NODE_OPTIONS ?? "") + " --import=data:text/javascript," + encodeURIComponent(stop) };
    const stdin = JSON.stringify(codex.preToolUse(own, "Bash", { command: "ls" }));
    // Control, both streams open: exit 2, the fixed sentence on standard error, nothing on standard output.
    const open = run(["codex", "PreToolUse"], { cwd: own, stdin, env });
    assert.equal(open.code, 2, "stopped before an answer, streams open: exit 2: " + open.stdout + open.stderr);
    assert.equal(open.stderr, (FORMS.find((form) => open.stderr === form + "\n") ?? FORMS[0]) + "\n", "stopped before an answer, streams open: one of the launcher's four fixed sentences, word for word");
    assert.equal(open.stdout, "", "stopped before an answer, streams open: nothing on standard output");
    // Standard error takes no byte: the complete deny document on standard output, and exit 0 (Codex reads the document).
    const err = closedStream("closed-stderr");
    let silent;
    try { silent = run(["codex", "PreToolUse"], { cwd: own, stdin, env, stdio: ["pipe", "pipe", err] }); } finally { closeSync(err); }
    assert.equal(silent.code, 0, "standard error closed: exit 0 with the document: " + silent.stdout);
    const deny = (form) => JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: form } }) + "\n";
    assert.equal(silent.stdout, deny(FORMS.find((form) => silent.stdout === deny(form)) ?? FORMS[0]), "standard error closed: the complete deny document, its reason one of the launcher's four fixed sentences, byte for byte");
    // Neither stream takes a byte: nothing can be delivered; the blocking exit code is all that is left (KNOWN-ISSUES-r4, the residual).
    const out2 = closedStream("closed-stdout"), err2 = closedStream("closed-stderr-2");
    let none;
    try { none = run(["codex", "PreToolUse"], { cwd: own, stdin, env, stdio: ["pipe", out2, err2] }); } finally { closeSync(out2); closeSync(err2); }
    // No byte exists to compare here, by design; the exit code is the blocking one, the control's above (2, asserted there with its bytes).
    assert.equal(none.code, open.code, "both closed: the blocking exit code (2), as in the control"); assert.equal(none.stdout, null, "both closed: no stream of the launcher's was captured (both were the test's closed streams)");
  });
});

/**
 * MR-464: the same through the entries install writes on Windows (`irontrellis-hook <agent> <event>` through PATH, run here by
 * cmd.exe with a PATH shim): failOpen reaches Codex as no decision (exit 0) with the warning; without failOpen it refuses with
 * the reason; Cursor's guard event with failOpen is a failed run (non-zero), which its failClosed entry refuses. A crash has no
 * wrapper to turn it into a refusal on Windows (recorded in windowsKi60).
 */
function windowsFailOpen(t) {
  const dir = hookProject();
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(run(["install", "codex", "--write"], { cwd: dir }).code, 0);
  assert.equal(run(["install", "cursor", "--write"], { cwd: dir }).code, 0);
  const { host } = windowsHost(dir);
  const codexPre = JSON.parse(readFileSync(join(dir, ".codex", "hooks.json"), "utf8")).hooks.PreToolUse[0].hooks[0].command;
  const cursorEntry = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8")).hooks.beforeShellExecution.at(-1);
  assert.equal(codexPre, "irontrellis-hook codex PreToolUse");
  const call = () => host(codexPre, codex.preToolUse(dir, "Bash", { command: "ls" }));
  setConfig(dir, { history: "missing.jsonl", failOpen: true });
  const open = call();
  assert.equal(open.status, 0, `failOpen goes to Codex's permissions, not a refusal: ${open.stderr}`);
  assert.equal(open.stdout, "", "no decision on stdout");
  assert.match(open.stderr, /IronTrellis could not check this call; Codex's own permissions decide \("failOpen": true\): .*The history file has no events\. \[HISTORY_EMPTY\]/);
  const cursorOpen = host(cursorEntry.command, cursor.shell(dir, "ls"));
  assert.equal(cursorEntry.failClosed, true, "Cursor refuses a failed guard event");
  assert.notEqual(cursorOpen.status, 0, `Cursor's guard event with failOpen is a failed run: ${cursorOpen.stderr}`);
  setConfig(dir, { failOpen: false });
  const closed = call();
  assert.equal(closed.status, 2, closed.stderr);
  assert.match(closed.stderr, /The history file has no events\. \[HISTORY_EMPTY\]/);
  t.diagnostic("Windows: no wrapper on these entries; a crash is the host's to handle (windowsKi60's limitation)");
}

// Astra's review of the KI 60 port (093449Z) and the Coordinator's ruling: the Codex wrapper turned every PreToolUse exit
// other than 0 and 2 into a refusal, so the documented failOpen reply (exit 1, "the host's permissions decide") was refused.
// failOpen now replies exit 0 with a warning, as Claude Code's does; a crash (any other exit) still blocks with a reason.
// Through the INSTALLED entries, with a recoverable error (a missing history).
test("KI 60, failOpen through the installed Codex entry: the host's permissions decide (exit 0, a warning); without failOpen, and on a crash, it blocks with a reason; Cursor stays refused", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  if (WINDOWS) return windowsFailOpen(t);
  if (MAC) return macFailOpen(t);
  const dir = hookProject();
  run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir });
  assert.equal(run(["install", "codex", "--write"], { cwd: dir }).code, 0);
  assert.equal(run(["install", "cursor", "--write"], { cwd: dir }).code, 0);
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME };
  const host = (command, payload) => { const r = noHang(spawnSync("/bin/sh", ["-c", command], { cwd: dir, input: JSON.stringify(payload), encoding: "utf8", env: CALLS.env(env), timeout: HANG_MS }), "/bin/sh running the hook command: " + command); CALLS.settleSync(r.pid); return r; };
  const codexPre = JSON.parse(readFileSync(join(dir, ".codex", "hooks.json"), "utf8")).hooks.PreToolUse[0].hooks[0].command;
  const cursorShell = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8")).hooks.beforeShellExecution.at(-1).command;
  const call = () => host(codexPre, codex.preToolUse(dir, "Bash", { command: "ls" }));
  setConfig(dir, { history: "missing.jsonl", failOpen: true });
  // The accepted same-store ordinary reader reports HISTORY_EMPTY for the absent history.
  // The behavior first: failOpen reaches Codex as "no decision" (exit 0), so Codex's own permissions decide.
  const open = call();
  assert.equal(open.status, 0, `failOpen goes to Codex's permissions, not a refusal: ${open.stderr}`);
  assert.equal(open.stdout, "", "no decision on stdout");
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(open.stderr, /IronTrellis could not check this call; Codex's own permissions decide \("failOpen": true\): .*The history file has no events\. \[HISTORY_EMPTY\] \(history: ".*missing\.jsonl"\)/);
  assert.doesNotMatch(open.stderr, /refused/);
  // Cursor's guard events stay refused with failOpen (its entries are failClosed; the README says so).
  const cursorOpen = host(cursorShell, cursor.shell(dir, "ls"));
  assert.equal(cursorOpen.status, 2, cursorOpen.stderr);
  assert.match(cursorOpen.stderr, /IronTrellis: .*refused/);
  // Without failOpen: blocked, with the reason on stderr.
  setConfig(dir, { failOpen: false });
  const closed = call();
  assert.equal(closed.status, 2);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(closed.stderr, /The history file has no events\. \[HISTORY_EMPTY\] \(history: ".*missing\.jsonl"\)/);
  // A launcher that cannot run still blocks with a reason, failOpen or not (a crashing one: the KI 60/61 test above).
  setConfig(dir, { failOpen: true });
  const broken = codexPre.replace(/ (\S*irontrellis-hook\.mjs'?) codex /, " /nonexistent/launcher.mjs codex ");
  assert.notEqual(broken, codexPre, "the launcher path was replaced");
  const crashed = host(broken, codex.preToolUse(dir, "Bash", { command: "ls" }));
  assert.equal(crashed.status, 2, crashed.stderr);
  assert.match(crashed.stderr, /IronTrellis: .*refused/);
  // Astra's shell control (093515Z): a launcher that writes a warning and exits 1 is refused by the wrapper, as before; a
  // deliberate failOpen is told apart only by exiting 0.
  const fake = join(dir, "exit-1.mjs"), zero = join(dir, "exit-0.mjs");
  writeFileSync(fake, "process.stderr.write('a recoverable warning\\n'); process.exit(1);\n");
  writeFileSync(zero, "process.stderr.write('a recoverable warning\\n'); process.exit(0);\n");
  const wrapped = (launcher) => noHang(spawnSync("/bin/sh", ["-c", CODEX_HOOK_WRAPPER, process.execPath, launcher, "codex", "PreToolUse"], { encoding: "utf8", input: "{}", timeout: HANG_MS }), "/bin/sh running the Codex hook wrapper: " + launcher);
  const one = wrapped(fake), nil = wrapped(zero);
  assert.equal(one.status, 2); assert.match(one.stderr, /the guard failed \(exit 1\); refused/);
  assert.equal(nil.status, 0); assert.equal(nil.stderr, "a recoverable warning\n");
});
