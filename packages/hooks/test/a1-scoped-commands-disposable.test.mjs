// TEST ONLY (MR-586 addendum 16 (b); addendum 9 (d); addendum 14). The sixteen rows of MR-586 A1 that have no counterpart in the
// install planner (test/account-settings-plan.test.mjs lists them), each mapped BY ID to the real 1.0.0-rc.4 commands with a
// scope, run WITHOUT the test condition on a DISPOSABLE Linux account. The rc.3 rows themselves state, under the test condition,
// what the rc.3 command answers now and stop there; what their titles cover in rc.4 can only be shown where a real account
// record exists: "install <agent> --scope project --dir <project>" refuses any run that carries a test setting, and --write
// needs the operator's terminal.
//
// Where it runs: ONLY on the disposable Linux account of the spawn guard's one exception (support/spawn-guard.mjs
// disposableAccount: Linux, ROUTE_LAUNCH_ROWS=disposable-account, an allow-listed account name, HOME and STEP1_REAL_INSTALL_HOME
// the account's own home). Everywhere else every row is a NAMED SKIP (not a pass). The run script is
// mr586-linux-run-03.sh (step a1-scoped). NOT RUN when written (20 December 2026): the expected texts are taken from the product
// source, cited at each row; a red on the first run is to be read against the cited line, never re-pinned without a ruling.
// Still NOT RUN after the correction of 20 December 2026 (review FABLE-REVIEW-MR586-AC-03-05 section 4): every expected text,
// exit code and stream was read again against the source and carries its file:line. Three titles said more than the body
// asserts, and are renamed so that each says what its row asserts (the test IDs, which are derived from the titles, changed; the
// "A1 <id> (" label that names the rc.3 row, and so the run script's lookup, did not): 42a8cfc2 (a prepared project answers
// "installation unverified", not "no matching installation"), f98be91b (a word that is not 1, 2 or 3 is a usage error, not the
// fixed sentence) and baf19770 (a project settings file that switches hooks off is refused whatever a later file says).
//
// What it does there: makes projects under <home>/a1-scoped-<pid>-*/ with the product's own "init", installs with
// "install <agent> --scope project --dir <project> --write" typed on a pseudo-terminal (support/step1-real-install.mjs), runs
// the commands of each row in the operator's environment (PATH, HOME, NO_COLOR, the project's IRONTRELLIS_HOME), removes every
// install it made with the typed removal, and asserts that the account record holds as many entries after as before.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, test } from "node:test";
import { droppedRouteSkip } from "./support/dropped-route.mjs";
import { CHOICE_2_REFUSED, CHOICE_REFUSED, INSTALL_USAGE, assertChoiceRefused, chooseStatus } from "./support/rc4-account-commands.mjs";
import { DISPOSABLE_SELECTION, disposableAccount, spawnSync } from "./support/spawn-guard.mjs";
import { realInstall } from "./support/step1-real-install.mjs";

const SKIP = disposableAccount() ? false
  : "runs the 1.0.0-rc.4 install, choose and statusline commands on a real account record, without the test condition: only on a disposable Linux account, selected by " + DISPOSABLE_SELECTION + " (MR-586 addendum 16 (b)). Skipped, not passed";
const RISK = "--i-understand-same-user-risk";

// ---- the fixed texts of 1.0.0-rc.4, each with the line that prints it (re-read against the source on 20 December 2026, review
// FABLE-REVIEW-MR586-AC-03-05 section 4; paths are under packages/hooks unless they name another package)
/**
 * The whole standard error after a preview that was asked for with --dry-run: src/cli.ts:412 (writeStep is "Replace --dry-run
 * with --write" when --dry-run is given, "Repeat with --write" without it) and src/cli.ts:442 (the sentence, writeStep in lower
 * case); src/cli.ts:308 ends it with a newline. Every preview in this file passes --dry-run.
 */
const PREVIEW_ONLY = "Preview only. Review these settings, then replace --dry-run with --write in your own terminal.\n";
/** src/guard-account-publish.ts:24 "invalid" (installMessage, :28; installAccount, :743): every cause that is not an operator notice gives this one sentence. */
const NOT_VERIFIED = "The installation could not be verified. Review the account and host settings before retrying.\n";
/** src/guard-account-publish.ts:459 requireOperator (called first by installAccount, :736): --write without the operator's terminal. */
const NOT_A_TERMINAL = "Run install --write in your own terminal outside the host session.\n";
/**
 * src/guard-account-publish.ts:176 pluginState: install --plugin on an account WITHOUT Claude Code. With no ~/.local/bin/claude
 * link packages/core/src/claude-plugin-settings.ts:20-28 (nativeVersion) gives no version, so :184 sets the "unverified" warning
 * whatever the settings say; the test "!state.choice && !state.warning" of src/guard-account-publish.ts:172 is then false (the
 * "Enable irontrellis@irontrellis ..." sentence of :173 is NOT thrown), and installedPlugin (src/guard-account-reader.ts:155-171)
 * finds no plugin files under ~/.claude: the notice of :176, which installAccount passes on as it is (:742).
 */
const PLUGIN_FILES_UNVERIFIED = "Cannot verify the installed IronTrellis plugin files. Review the account's plugin installation.\n";
/** src/cli.ts:312 usage(): an option the account install grammar does not hold (src/argv.ts:21-23 COMMAND_GRAMMAR "install", :94 "unknown option"). */
const UNKNOWN_ALLOW_DISABLED = "irontrellis-hook: usage error: unknown option --allow-disabled. No settings were changed. See irontrellis-hook --help.";
/** src/argv.ts:189 (configurationProblem: a word after choose that is not 1, 2 or 3), printed by src/cli.ts:312 usage() (:369): exit 1, no usage lines (they are for install, :313). */
const CHOOSE_NOT_A_NUMBER = "irontrellis-hook: usage error: choose expects 1, 2 or 3. No settings were changed. See irontrellis-hook --help.\n";
/** src/cli.ts:605 statusline: an account record that holds a Claude Code entry for the folder. */
const STATUS_RECORDED = "IronTrellis: recorded hook (project), fail-open off, session unchecked\n";
/** src/cli.ts:606 statusline: the account record was read and holds no entry for the folder. */
const STATUS_NO_MATCH = "IronTrellis: no matching installation\n";
/**
 * src/cli.ts:607 statusline: the account record could not be read or matched. Two causes in this file: (1) a PREPARED project
 * that is not installed: the walk of src/guard-account-reader.ts:233-253 (matchingEntries) stops at :251 on a folder that holds an
 * irontrellis-hook.json no entry binds, and throws (:259); (2) no account.json at all: readAccount throws AccountNeedsInstall
 * (src/guard-account-reader.ts:99 and :102). Both end in the catch of src/cli.ts:607.
 */
const STATUS_UNVERIFIED = "IronTrellis: installation unverified\n";
/** src/hook-wrappers.ts installedWrapper startup(): the Codex wrapper's one line (finish(): any exit but 0 and 2). */
const NO_ANSWER = "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying.\n";
/** src/guard-account.ts:17 CLAUDE_ENTRY_SHA256: the SHA-256 of the entry script install writes for Claude Code (src/guard-account-publish.ts:318-319 and :360 check the same). */
const CLAUDE_ENTRY_SHA256 = "6c2d8d6a85185b610a6e8bcd4aba93e7b83a78b555642709596f31b9f00dc4d1";
/** bin/guard-events.mjs:54 ACCOUNT_ENTRY_TOKENS.project, as src/guard-entry.ts:29-31 entryArgument("project") writes it: the last word of a project entry. */
const PROJECT_ENTRY = "--entry=1.project";
/**
 * A Claude Code PreToolUse deny, whole (src/protocols/claude-code.ts:105-106: exit 2, nothing on standard output, DENY_LEAD (:55,
 * a newline) and the reason on standard error; src/cli.ts:308 ends it with a newline; hook.test.mjs:84-96 reads the same form).
 * The reason for a write to the project's irontrellis-hook.json: src/hook.ts:461 denyText (:981) around src/protect.ts protectionOrIncomplete, the
 * reference being the first PROTECTED_STRINGS name the path holds (src/protect.ts targetReference: "irontrellis-hook.json", in quotes).
 */
const DENY_HOOK_FILE = "\nIronTrellis · DENY: protected: the tool input references \"irontrellis-hook.json\"; IronTrellis state is for the operator, not the agent (PROTECTED_PATH)\n";
/** src/cli.ts:397-401 choose --status for a recorded project hook entry; "files" from src/guard-account-publish.ts:450 ("match") or :451 ("unverified"). */
const statusRecorded = (files, legacy = "none") => "Legacy preference: " + legacy + "\nRecorded route: hook (project), fail-open off\nInstallation files: " + files +
  "\nHost activation was not checked.\nirontrellis-hook install claude-code --scope project --dir <project>\n";
/** src/cli.ts:397-401 choose --status with no recorded entry ("none verified"); files as noRecordFiles (below) says, legacy from src/cli.ts:390. */
const statusNone = ({ files, legacy = "none", plugin = false }) => chooseStatus({ files, plugin }).replace("Legacy preference: none", "Legacy preference: " + legacy);

// ---- the account, made once (nothing is run or written off the disposable account)
const real = SKIP === false ? realInstall() : undefined;
const base = SKIP === false ? realpathSync(mkdtempSync(join(real.home, "a1-scoped-" + process.pid + "-"))) : undefined;
const entriesBefore = SKIP === false ? real.entries().length : undefined;
const installedHere = [];
let made = 0;
/**
 * Whether the account record is on file NOW. The product answers a folder with no recorded entry by this (machine state a test
 * cannot make without an install: the record is written by the first install --write and stays, with no entries, after the last
 * removal: src/guard-account-publish.ts:660). Read where the answer is asserted, never assumed.
 */
const accountOnFile = () => lstatSync(real.account, { throwIfNoEntry: false }) !== undefined;
/**
 * "Installation files:" of choose --status for a PREPARED project that is not installed (src/guard-account-publish.ts
 * claudeInstallStatus): with the record on file the walk of src/guard-account-reader.ts:233-253 stops at :251 on the project's
 * unbound irontrellis-hook.json and throws, which :451 reports as "unverified"; with no record on file priorAccount
 * (:47-54) gives nothing and :428 says "no matching record".
 */
const preparedFiles = () => (accountOnFile() ? "unverified" : "no matching record");
/** The same for a folder with NO irontrellis-hook.json on the way up: no entry matches, with or without a record on file (src/guard-account-publish.ts:428). */
const BARE_FILES = "no matching record";
/**
 * The statusline for a folder with no irontrellis-hook.json on the way up: src/cli.ts:606 when the record is on file (it is read
 * and holds no entry for the folder), src/cli.ts:607 when there is none (readAccount throws, src/guard-account-reader.ts:99, :102).
 */
const bareStatusLine = () => (accountOnFile() ? STATUS_NO_MATCH : STATUS_UNVERIFIED);

// ---- the disposable account's own ~/.claude/settings.json (row baf19770 edits it): what was there is saved in a file of its
// own BEFORE the first edit and put back by the row, by the file's last step, when the process exits, and, after a run that was
// killed inside the row, when this file is next loaded (nothing else would put it back for the next Node).
const userClaudeDir = SKIP === false ? join(real.home, ".claude") : undefined;
const userSettings = SKIP === false ? join(userClaudeDir, "settings.json") : undefined;
const userSettingsSaved = SKIP === false ? join(real.home, ".a1-scoped-user-settings.saved.json") : undefined;
function saveUserSettings() {
  if (existsSync(userSettingsSaved)) return; // an earlier save still stands: it holds the state to go back to
  const saved = { hadDir: existsSync(userClaudeDir), had: existsSync(userSettings) ? readFileSync(userSettings).toString("base64") : null };
  writeFileSync(userSettingsSaved + ".new", JSON.stringify(saved), { mode: 0o600 });
  renameSync(userSettingsSaved + ".new", userSettingsSaved); // whole, or not there
}
function restoreUserSettings() {
  if (SKIP !== false || !existsSync(userSettingsSaved)) return;
  const saved = JSON.parse(readFileSync(userSettingsSaved, "utf8"));
  if (saved.had !== null) writeFileSync(userSettings, Buffer.from(saved.had, "base64"));
  else rmSync(userSettings, { force: true });
  if (!saved.hadDir) { try { rmdirSync(userClaudeDir); } catch { /* not empty, or gone: left as it is */ } }
  rmSync(userSettingsSaved);
}
restoreUserSettings(); // a run killed inside baf19770 left its save: put the file back before anything reads it
if (SKIP === false) process.once("exit", () => { try { restoreUserSettings(); } catch { /* the row's own step reports a failure */ } });
after(() => {
  if (SKIP !== false) return;
  try { restoreUserSettings(); } catch { /* the removals and the count below still run; the exit step tries once more */ }
  for (const { agent, dir } of installedHere.splice(0)) { try { real.remove({ agent, dir }); } catch { /* the count below reports it */ } }
  const left = real.entries().length;
  rmSync(base, { recursive: true, force: true });
  assert.equal(left, entriesBefore, "the account record holds as many entries after this file as before it (" + entriesBefore + ")");
});

/** A folder for one project and its state home (ith): nothing in it yet. */
function place() {
  const root = join(base, "p" + (made += 1)), dir = join(root, "app"), ith = join(root, "ith");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const env = real.operatorEnv(ith);
  /** One product command in the operator's environment; standard input is not a terminal. */
  const run = (args, { input = "", cwd = dir } = {}) => {
    const r = spawnSync(real.node, [real.launcher, ...args], { cwd, env, input, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.error, undefined, args.join(" ") + ": " + r.error?.message);
    assert.equal(r.signal, null, args.join(" ") + ": ended by itself");
    return { code: r.status, status: r.status, stdout: r.stdout, stderr: r.stderr };
  };
  return { root, dir, ith, env, run, config: join(dir, "irontrellis-hook.json"), choiceFile: join(ith, "route-choices.json") };
}
/** A project prepared by "init" (not installed). */
function prepared(agent = "claude-code", allow = "run-shell") {
  const p = place();
  const init = p.run(["init", "--agent", agent, "--allow", allow, "--expires", "+1d", RISK]);
  assert.equal(init.code, 0, "init: " + init.stdout + init.stderr);
  return { ...p, init };
}
/**
 * A prepared project with a typed project-scope install, removed (typed) when the test ends. beforeRemoval(step): a step that
 * puts back what a test changed in the installed files; the steps run, last first, in the SAME hook as the removal and before
 * it (the typed removal needs the bytes the operator confirmed), whatever order a test registers its own hooks in; the
 * removal is tried even when a step fails, and the step's failure is then reported.
 */
function installed(t, agent = "claude-code") {
  const p = prepared(agent);
  const done = real.install({ agent, dir: p.dir, stateHome: p.ith });
  const mine = { agent, dir: p.dir };
  installedHere.push(mine);
  const putBack = [];
  t.after(() => {
    let failed;
    for (const step of putBack.splice(0).reverse()) { try { step(); } catch (error) { failed ??= error; } }
    if (real.remove(mine)) installedHere.splice(installedHere.indexOf(mine), 1);
    if (failed !== undefined) throw failed;
  });
  return { ...p, row: done.row, beforeRemoval: (step) => { putBack.push(step); } };
}
/** Every handler object of a host settings document for one event (Claude Code and Codex nest them in groups; Cursor does not). */
const handlers = (file, event) => (JSON.parse(readFileSync(file, "utf8")).hooks?.[event] ?? []).flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks : [g])).filter((h) => typeof h?.command === "string");
/** One event through the Claude Code handler the install wrote, as the host starts it: no seam, no preload, the host's environment. */
function claudeEvent(p, event, payload) {
  const handler = handlers(p.row.settings, event).find((h) => h.command.endsWith("/.irontrellis/guard/claude-entry") && Array.isArray(h.args));
  assert.ok(handler, p.row.settings + " holds the account's entry for " + event);
  const r = spawnSync(handler.command, handler.args, { cwd: p.dir, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: real.home, CLAUDE_PROJECT_DIR: p.dir }, input: JSON.stringify(payload), encoding: "utf8", timeout: 120_000 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}
const claudeBase = (p, session) => ({ session_id: session, transcript_path: p.dir + "/.claude/t.jsonl", cwd: p.dir, permission_mode: "default" });
const sessionStart = (p, session) => claudeEvent(p, "SessionStart", { ...claudeBase(p, session), hook_event_name: "SessionStart", source: "startup" });
const toolCall = (p, session, tool_name, tool_input) => claudeEvent(p, "PreToolUse", { ...claudeBase(p, session), hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: "toolu_a1_" + (made += 1) });
/** The names under a folder, recursively, sorted: to show that a refused command wrote nothing. */
const tree = (dir) => (existsSync(dir) ? readdirSync(dir, { recursive: true }).map(String).sort() : []);
const dryRun = (p, more = []) => p.run(["install", "claude-code", ...more, "--scope", "project", "--dir", p.dir, "--dry-run"]);
function assertPreview(r, p, what) {
  assert.equal(r.code, 0, what + ": exit 0: " + r.stderr);
  assert.equal(r.stderr, PREVIEW_ONLY, what + ": the whole standard error");
  const doc = JSON.parse(r.stdout);
  assert.deepEqual([doc.written, doc.account, doc.home, doc.proposed.host, doc.proposed.route, doc.proposed.scope, doc.proposed.project.path, doc.errorPolicy],
    [false, real.account, real.home, "claude-code", "hook", "project", p.dir, "Refuse on errors for this route."], what + ": the preview names the account record, the entry and the error policy");
  return doc;
}
function assertRefused(r, text, what) {
  assert.equal(r.code, 1, what + ": exit 1: " + r.stdout + r.stderr);
  assert.equal(r.stderr, text, what + ": the whole standard error, word for word");
  assert.equal(r.stdout, "", what + ": nothing on standard output");
}

test("A1 d877c745 (hook.test.mjs \"KI 60/61: the Codex and Cursor wrappers turn a crashing guard into exit 2 with a reason on stderr\"), on a real install: the entry that install codex --scope project --write wrote, with a guard that exits 7 in the launcher's place, is exit 2 with the fixed [HOOK_NO_ANSWER] line for PreToolUse and passes 7 through for SessionStart; the Cursor entry is exit 2 with no reason (the recorded gap)", { skip: SKIP, timeout: 600_000 }, async (t) => {
  const arm = (agent, guardEvent, otherEvent, wantStderr) => {
    const p = installed(t, agent), standIn = join(p.root, "crashing-guard.mjs");
    writeFileSync(standIn, "process.stderr.write(''); process.exit(7);\n");
    const entry = (event) => {
      const found = handlers(p.row.settings, event).filter((h) => h.command.includes(" " + real.launcher + " " + agent + " " + event + " "));
      assert.equal(found.length, 1, p.row.settings + ": one account entry for " + event);
      const command = found[0].command;
      // src/hook-wrappers.ts accountHostProgram (GUARD_EXEC_PREFIX: src/guard-entry.ts:23-27): one command string, "exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '<wrapper>' <node> <launcher> <host> <event> --entry=<token>".
      assert.ok(command.startsWith("exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '"), event + ": the fixed environment and shell: " + command.slice(0, 80));
      // src/hook-wrappers.ts accountHostProgram (tail and args): after the quoted wrapper, the runtime, the launcher, the host, the event and entryArgument("project"), each as written (src/shell-quote.ts shellQuote leaves these words bare).
      assert.ok(command.endsWith("' " + real.node + " " + real.launcher + " " + agent + " " + event + " " + PROJECT_ENTRY), event + ": the runtime, the launcher, the host, the event, the entry word: " + command.slice(-200));
      assert.equal(command.split(" " + real.launcher + " ").length, 2, "the launcher is named once");
      return command.replace(" " + real.launcher + " ", () => " " + standIn + " ");
    };
    const host = (event) => { const r = spawnSync("/bin/sh", ["-c", entry(event)], { cwd: p.dir, env: { PATH: "/usr/bin:/bin", HOME: real.home }, input: "{}", encoding: "utf8", timeout: 60_000 }); return { status: r.status, stdout: r.stdout, stderr: r.stderr }; };
    // A guard event: any exit but 0 and 2 is a refusal (src/hook-wrappers.ts installedWrapper finish(): "*) startup" for Codex, "*) exit 2" elsewhere).
    assert.deepEqual(host(guardEvent), { status: 2, stdout: "", stderr: wantStderr }, agent + " " + guardEvent + ": a guard that exits 7");
    // Another event (src/hook-wrappers.ts installedWrapper, its last line): the wrapper's last words are "exec <fixed environment> <node> <launcher> ...": the exit is passed through unchanged.
    assert.equal(host(otherEvent).status, 7, agent + " " + otherEvent + ": passed through unchanged");
  };
  arm("codex", "PreToolUse", "SessionStart", NO_ANSWER);
  // Known gap (docs/records/TEST-DEBT-RC4-HOOKS-LINUX.md, "The Cursor wrapper gives no reason after a crash"): exit 2, nothing on either stream.
  await t.test("the Cursor entry", { skip: droppedRouteSkip(["cursor", "beforeShellExecution"]) }, () => arm("cursor", "beforeShellExecution", "sessionStart", ""));
});

test("A1 5bfcba78 (route.test.mjs \"declined: recorded per user (0600), silent, still refuses the agent's choice; reset returns to undecided; a corrupt choice file reads as no choice\"), 1.0.0-rc.4 on a real account: choose --decline, --reset and --use-hook write nothing; an rc.3 choice file is only reported by choose --status (declined; unreadable when corrupt) and changes neither the install preview nor the status line", { skip: SKIP, timeout: 300_000 }, () => {
  const p = prepared();
  const before = tree(p.root);
  for (const word of ["--decline", "--reset", "--use-hook"]) assertChoiceRefused(p.run(["choose", word]), CHOICE_REFUSED, "choose " + word);
  assert.equal(existsSync(p.choiceFile), false, "no choice file was written");
  assert.deepEqual(tree(p.root), before, "nothing was written in the project or its state home");
  const status = () => { const r = p.run(["choose", "--status"]); assert.equal(r.code, 0, r.stderr); assert.equal(r.stderr, ""); return r.stdout; };
  assert.equal(status(), statusNone({ files: preparedFiles() }), "no choice file");
  // An rc.3 decline for this project (src/route.ts:78-83 readChoices; src/cli.ts:390): reported as the legacy preference, nothing more.
  writeFileSync(p.choiceFile, JSON.stringify({ version: "irontrellis-route-choice/1", projects: { [p.dir]: { choice: "declined", at: "2026-10-23T00:00:00.000Z" } } }), { mode: 0o600 });
  assert.equal(status(), statusNone({ files: preparedFiles(), legacy: "declined" }), "an rc.3 decline is named and decides nothing");
  assertPreview(dryRun(p), p, "the install preview with an rc.3 decline on file");
  // A prepared project that is not installed: "installation unverified" (STATUS_UNVERIFIED above), with or without a record on file.
  const line = p.run(["statusline"]);
  assert.deepEqual([line.code, line.stderr, line.stdout], [0, "", STATUS_UNVERIFIED], "the status line reads the account record, not the choice file");
  // A corrupt choice file: "unreadable" (src/paths.ts:379-386 readPrivateJson gives nothing, src/route.ts:82 "corrupt"); still no refusal of the preview.
  writeFileSync(p.choiceFile, "not json", { mode: 0o600 });
  assert.equal(status(), statusNone({ files: preparedFiles(), legacy: "unreadable" }), "a corrupt choice file");
  assertPreview(dryRun(p), p, "the install preview with a corrupt choice file");
});

test("A1 d354f92c (route.test.mjs \"precedence: a decline is refused for a configured project, and a decline planted for it leaves the guard running\"), on a real install: choose --decline is refused and writes nothing; an rc.3 decline planted for the installed project leaves the record, the status and the guard as they were (a session is admitted, a granted call goes through, a write to the project's hook file is denied as PROTECTED_PATH)", { skip: SKIP, timeout: 600_000 }, (t) => {
  const p = installed(t);
  assertChoiceRefused(p.run(["choose", "--decline"]), CHOICE_REFUSED, "choose --decline in an installed project");
  assert.equal(existsSync(p.choiceFile), false, "no choice file was written");
  writeFileSync(p.choiceFile, JSON.stringify({ version: "irontrellis-route-choice/1", projects: { [p.dir]: { choice: "declined", at: "2026-10-23T00:00:00.000Z" } } }), { mode: 0o600 });
  const status = p.run(["choose", "--status"]);
  assert.deepEqual([status.code, status.stderr, status.stdout], [0, "", statusRecorded("match", "declined")], "the recorded route stands beside the legacy preference");
  assert.equal(p.run(["statusline"]).stdout, STATUS_RECORDED);
  // The guard runs: the installed entry admits a session, lets a granted call through and denies a write to the hook file.
  const started = sessionStart(p, "a1-d354");
  assert.equal(started.status, 0, "SessionStart through the installed entry: " + started.stderr);
  const ls = toolCall(p, "a1-d354", "Bash", { command: "ls" });
  assert.equal(ls.status, 0, "a granted call (run-shell): " + ls.stderr);
  assert.doesNotMatch(ls.stdout, /"permissionDecision"\s*:\s*"deny"/, "no deny for the granted call");
  const write = toolCall(p, "a1-d354", "Write", { file_path: p.config, content: "{}" });
  // A Claude Code deny (DENY_HOOK_FILE above): exit 2, nothing on standard output, the reason on standard error, word for word.
  assert.deepEqual(write, { status: 2, stdout: "", stderr: DENY_HOOK_FILE }, "a write to irontrellis-hook.json: the running guard denies it, by name of the protection");
});

test("A1 c46bdf19 (route.test.mjs \"FIFOs are refused, not read: a settings file or a config that is a FIFO does not hang the guard\"), 1.0.0-rc.4 on a real account: with a FIFO where a Claude Code settings file or the project's hook file would be, the install preview and choose --status return at once; the preview is refused with the one sentence and nothing is written", { skip: SKIP, timeout: 300_000 }, () => {
  const fifo = (path) => { const made = spawnSync("/usr/bin/mkfifo", [path]); assert.equal(made.status, 0, "mkfifo " + path + ": " + made.stderr); };
  const bounded = (p, args, what) => {
    const r = spawnSync(real.node, [real.launcher, ...args], { cwd: p.dir, env: p.env, input: "", encoding: "utf8", timeout: 15_000 });
    assert.notEqual(r.error?.code, "ETIMEDOUT", what + " did not hang on the FIFO");
    assert.equal(r.signal, null, what + " returned by itself");
    return { code: r.status, stdout: r.stdout, stderr: r.stderr };
  };
  const preview = ["install", "claude-code", "--scope", "project", "--dir"];
  // (1) the local settings file (src/guard-account-publish.ts:186-203 hostState reads the three Claude Code files through settingsBytes, :147-149, and readBoundFile, src/guard-account-reader.ts:64-75: not a regular file).
  const a = prepared();
  mkdirSync(join(a.dir, ".claude"), { recursive: true });
  fifo(join(a.dir, ".claude", "settings.local.json"));
  assertRefused(bounded(a, [...preview, a.dir, "--dry-run"], "the install preview"), NOT_VERIFIED, "a FIFO as settings.local.json");
  const status = bounded(a, ["choose", "--status"], "choose --status");
  assert.deepEqual([status.code, status.stderr, status.stdout], [0, "", statusNone({ files: preparedFiles() })], "choose --status: no recorded route, the FIFO is not opened");
  // (2) the project's own settings file, which the install would write.
  const b = prepared();
  mkdirSync(join(b.dir, ".claude"), { recursive: true });
  fifo(join(b.dir, ".claude", "settings.json"));
  assertRefused(bounded(b, [...preview, b.dir, "--dry-run"], "the install preview"), NOT_VERIFIED, "a FIFO as settings.json");
  assert.equal(readdirSync(join(b.dir, ".claude")).join(), "settings.json", "nothing was written beside the FIFO");
  // (3) the project's hook file itself (src/guard-account-publish.ts:250 propose; src/guard-account-reader.ts:144-147 readPolicySource).
  const c = prepared();
  rmSync(c.config); fifo(c.config);
  assertRefused(bounded(c, [...preview, c.dir, "--dry-run"], "the install preview"), NOT_VERIFIED, "a FIFO as irontrellis-hook.json");
  // Contrast: the same preview with ordinary files is given.
  const d = prepared();
  assertPreview(dryRun(d), d, "the same preview without a FIFO");
});

test("A1 80384351 (route.test.mjs \"live check 01, the bug: the plugin route never reports both routes; a settings hook does, worded by whether it is the verified entry\"), on a real install: choose --status names ONE recorded route (hook, project) and says whether the installed files are the verified ones: match after the install, unverified once the handler in settings.json is another command, match again when it is put back", { skip: SKIP, timeout: 600_000 }, (t) => {
  const p = installed(t);
  const status = () => { const r = p.run(["choose", "--status"]); assert.deepEqual([r.code, r.stderr], [0, ""]); return r.stdout; };
  assert.equal(status(), statusRecorded("match"), "after the install");
  assert.equal(status().split("\n").filter((l) => l.startsWith("Recorded route: ")).length, 1, "one route, never two");
  const original = readFileSync(p.row.settings, "utf8");
  const local = join(p.dir, ".claude", "settings.local.json");
  // Registered BEFORE the first edit, and run before the typed removal (installed()): the removal needs the confirmed bytes.
  p.beforeRemoval(() => { writeFileSync(p.row.settings, original); rmSync(local, { force: true }); });
  // The same handler with another program: not the verified entry (src/guard-account-publish.ts:445 claudeInstallStatus; src/guard-account-host.ts:65-97 recordedSettingsMatch).
  const doc = JSON.parse(original);
  const first = doc.hooks.PreToolUse.flatMap((g) => g.hooks).find((h) => h.command.endsWith("/.irontrellis/guard/claude-entry"));
  first.command = "/usr/bin/true";
  writeFileSync(p.row.settings, JSON.stringify(doc, null, 2) + "\n");
  assert.equal(status(), statusRecorded("unverified"), "another command in the recorded handler's place");
  // The plugin enabled beside the recorded hook entry: still one route, the recorded one.
  writeFileSync(p.row.settings, original);
  writeFileSync(local, JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  // src/cli.ts:392: the route is the RECORDED one (pluginEnabled is asked only when nothing is recorded), so the whole status is as after the install.
  assert.equal(status(), statusRecorded("match"), "the recorded route alone: no \"both\", and the install line names no plugin");
  rmSync(local);
  assert.equal(status(), statusRecorded("match"), "put back: match again");
});

test("A1 f98be91b (route.test.mjs \"live check 01: choose 1, 2 and 3 are the notice's choices (the user's, never the agent's); anything else is refused; choose 2 names no hook-route install\"), 1.0.0-rc.4 on a real account: choose 1, 2 and 3 are refused with the fixed sentence (choose 2 with the init sentence), exit 1, and any other word (4, yes) is a usage error, exit 1, with nothing on standard output; none writes a choice, a project or an account entry", { skip: SKIP, timeout: 300_000 }, () => {
  const p = place();
  const count = real.entries().length;
  for (const [word, text] of [["1", CHOICE_REFUSED], ["2", CHOICE_2_REFUSED], ["3", CHOICE_REFUSED]]) assertChoiceRefused(p.run(["choose", word]), text, "choose " + word);
  // Any other word never reaches the choice (src/argv.ts:189): a usage error, exit 1, nothing on standard output (CHOOSE_NOT_A_NUMBER above).
  for (const word of ["4", "yes"]) assertRefused(p.run(["choose", word]), CHOOSE_NOT_A_NUMBER, "choose " + word);
  assert.deepEqual(tree(p.root), ["app"], "no project file, no state home and no choice file");
  assert.equal(real.entries().length, count, "no account entry");
  // In a prepared project the same.
  const q = prepared(), before = tree(q.root);
  for (const [word, text] of [["1", CHOICE_REFUSED], ["2", CHOICE_2_REFUSED], ["3", CHOICE_REFUSED]]) assertChoiceRefused(q.run(["choose", word]), text, "choose " + word + " in a prepared project");
  assert.deepEqual(tree(q.root), before, "nothing changed in the prepared project");
});

test("A1 42a8cfc2 (route.test.mjs \"live check 01: statusline prints one line for Claude Code's statusLine: not set up, declined, guarded by the plugin or the hook route\"), 1.0.0-rc.4 on a real account: one line each, from the account record alone: a folder that is not set up is no matching installation (installation unverified before the account's first install); a prepared project that is not installed is installation unverified; an installed one gives the recorded route, scope and fail-open setting, by --dir, by the working folder and by Claude Code's status JSON; --dir takes precedence over the working folder", { skip: SKIP, timeout: 600_000 }, (t) => {
  const line = (r, what) => { assert.equal(r.code, 0, what + ": " + r.stderr); assert.equal(r.stderr, "", what); assert.equal(r.stdout.split("\n").length, 2, what + ": one line"); return r.stdout; };
  const bare = place();
  // A folder that is not set up: "no matching installation" once the account holds a record, "installation unverified" before its first install (bareStatusLine above).
  assert.equal(line(bare.run(["statusline"]), "not set up"), bareStatusLine());
  const ready = prepared();
  // A prepared project that is not installed is NOT "no matching installation": its unbound irontrellis-hook.json stops the walk (STATUS_UNVERIFIED above).
  assert.equal(line(ready.run(["statusline"]), "prepared, not installed"), STATUS_UNVERIFIED);
  const p = installed(t);
  assert.equal(line(p.run(["statusline"]), "installed, the working folder"), STATUS_RECORDED);
  assert.equal(line(bare.run(["statusline", "--dir", p.dir]), "installed, --dir from another folder"), STATUS_RECORDED);
  assert.equal(line(p.run(["statusline", "--dir", ready.dir]), "--dir takes precedence over the working folder"), STATUS_UNVERIFIED);
  assert.equal(line(p.run(["statusline", "--dir", bare.dir]), "--dir to a folder that is not set up, the record on file"), STATUS_NO_MATCH);
  assert.equal(line(bare.run(["statusline"], { input: JSON.stringify({ session_id: "a1-42a8", cwd: p.dir, workspace: { current_dir: p.dir, project_dir: p.dir } }) }), "the folder from Claude Code's status JSON"), STATUS_RECORDED);
});

test("A1 6bce7bed (route.test.mjs \"post5-10 F4: init and choose 2 print a few plain lines by default (the warnings one sentence each, ~ for the home), --verbose every step and the full warnings\"), 1.0.0-rc.4 on a real account: init says the project is prepared and that install comes next, with ~ for the home, and prints the scoped install command; --verbose prints every step; choose 2 prints its one refusal and prepares nothing", { skip: SKIP, timeout: 300_000 }, () => {
  const short = (path) => "~" + path.slice(real.home.length);
  const p = place();
  const plain = p.run(["init", "--agent", "claude-code", RISK]);
  assert.equal(plain.code, 0, plain.stderr);
  // The state folder init uses: <IRONTRELLIS_HOME>/projects/<the first 16 hex of sha256(project path)> (src/state-paths.ts:27-28 defaultStateDir, :36-39 initHistoryPath).
  const stateDir = (at) => join(at.ith, "projects", createHash("sha256").update(at.dir, "utf8").digest("hex").slice(0, 16));
  // src/cli.ts:265 and :269 initCommand, the account platform's lines (short: src/shell-quote.ts homeShort).
  assert.equal(plain.stdout.split("\n")[0], "Prepared " + short(p.dir) + " for Claude Code. Run install before using the hooks.", "the first line");
  assert.equal(plain.stdout.split("\n")[1], "Its history and keys are in " + short(stateDir(p)) + "/, outside the project: back that folder up separately.", "the second line, ~ for the home");
  // src/cli.ts:249 (the command), :275 (the two lines: init prints no --dry-run, so "repeat with --write" is its sentence) and :290 ("next:").
  assert.ok(plain.stdout.includes("\nnext:\n  irontrellis-hook install claude-code --scope project --dir " + p.dir + "\n  # Review the preview, then repeat with --write in your own terminal.\n"), "the scoped install command and what to do with it: " + plain.stdout);
  assert.doesNotMatch(plain.stdout, /install claude-code --write|plugin route|choose/, "no rc.3 install line, no route talk");
  // src/cli.ts initCommand (beforeHistoryWrite): what stays in the history, one line, before anything is written.
  // src/cli.ts:271: an empty line, the heading (the history as src/shell-quote.ts shellPath writes it), one line for each note, a final newline.
  const [stays, ...warned] = plain.stderr.split("\n"), notes = warned.slice(2, -1);
  assert.ok(stays.startsWith("These names stay in the history for good; "), "what stays comes first: " + plain.stderr);
  assert.deepEqual([warned[0], warned[1], warned.at(-1)], ["", "Warnings (irontrellis doctor " + short(join(stateDir(p), "history.jsonl")) + " explains them; --verbose shows every note):", ""], "the warnings: the heading, word for word: " + plain.stderr);
  assert.ok(notes.length >= 3 && notes.every((n) => /^  - [^\n]+$/.test(n)), "the warnings, one line each: " + plain.stderr);
  // The notes init always gives for a new history on an account platform (src/setup.ts:253, :338, :443-444); others depend on the account's settings files and its receipt folder.
  assert.equal(notes[0], "  - Same OS user: the agent runs as you, so it could read the owner key; here IronTrellis is a tripwire, not a boundary.", "the first note");
  assert.ok(notes.includes("  - The next owner key is on this machine, beside the owner key: move it offline, or it cannot protect a rotation."), "the next-key note: " + plain.stderr);
  assert.equal(notes.at(-1), "  - Project preparation only. Automatic runtime pinning is disabled. Run irontrellis-hook install in your own terminal before using the hooks.", "the last note");
  const q = place();
  const verbose = q.run(["init", "--agent", "claude-code", RISK, "--verbose"]);
  assert.equal(verbose.code, 0, verbose.stderr);
  assert.ok(verbose.stdout.startsWith("irontrellis-hook init (Claude Code)\n  "), "--verbose: the heading and the steps: " + verbose.stdout.slice(0, 200));
  assert.ok(verbose.stdout.includes("next:\n  irontrellis-hook install claude-code --scope project --dir " + q.dir + "\n"), "--verbose: the same scoped install command");
  assert.ok(verbose.stderr.length > plain.stderr.length, "--verbose: the full warnings are longer than the one-sentence ones");
  const r = place();
  assertChoiceRefused(r.run(["choose", "2"]), CHOICE_2_REFUSED, "choose 2");
  assertChoiceRefused(r.run(["choose", "2", "--verbose"]), CHOICE_2_REFUSED, "choose 2 --verbose");
  assert.deepEqual(tree(r.root), ["app"], "choose 2 prepared nothing");
});

test("A1 57e170fb (route.test.mjs \"post5-10 F5: the statusline says guarded from the next session for a session the guard did not admit, guarded once it is\"), on a real install: the status line does not look at the session at all (\"session unchecked\"): the same line for a session the guard has not seen and after the installed entry admitted it", { skip: SKIP, timeout: 600_000 }, (t) => {
  const p = installed(t);
  const line = (session) => { const r = p.run(["statusline"], { input: JSON.stringify({ session_id: session, cwd: p.dir }) }); assert.deepEqual([r.code, r.stderr], [0, ""]); return r.stdout; };
  assert.equal(line("a1-57e1-not-started"), STATUS_RECORDED, "a session the guard never saw");
  const started = sessionStart(p, "a1-57e1");
  assert.equal(started.status, 0, "SessionStart through the installed entry: " + started.stderr);
  assert.equal(line("a1-57e1"), STATUS_RECORDED, "the admitted session: the same line (rc.3's two wordings are gone)");
});

test("A1 baf19770 (route.test.mjs \"MR-481 item 3: install reads Claude Code's EFFECTIVE hooks switch (user, then project, then local): an unloadable USER settings file refuses unless --allow-disabled; a later file that turns hooks back on lets install go on\"), 1.0.0-rc.4 on a real account: install --scope project reads the hooks switch from the user, project and local files in that order, the last file that holds it deciding; a project settings file that switches hooks off is refused with the one sentence whatever a later file says; a user file that switches them off is refused unless a later file turns them on; an unloadable user file is refused whatever a later file says; --allow-disabled is a usage error", { skip: SKIP, timeout: 300_000 }, (t) => {
  const p = prepared();
  const claude = join(p.dir, ".claude"), project = join(claude, "settings.json"), local = join(claude, "settings.local.json");
  const on = JSON.stringify({ disableAllHooks: false }), off = JSON.stringify({ disableAllHooks: true });
  mkdirSync(claude, { recursive: true });
  assertPreview(dryRun(p), p, "no settings file switches hooks off");
  // src/guard-account-publish.ts:186-203 hostState: the user, project and local files in that order (src/guarded-paths.ts claudeSettingsFiles);
  // the last file that holds disableAllHooks decides (:197-200); check(!disabled) (:203).
  writeFileSync(project, off);
  assertRefused(dryRun(p), NOT_VERIFIED, "the project file switches every hook off");
  // The local file, read after it, turns hooks on, so hostState passes. The project's settings.json is also the file this
  // install would write, and a settings file whose own switch is not false is never merged into (src/setup.ts:794-797
  // planAccountSettings, called at src/guard-account-publish.ts:383): refused with the same sentence (:743).
  writeFileSync(local, on);
  assertRefused(dryRun(p), NOT_VERIFIED, "the local file turns hooks on, but the file the install would write still switches them off");
  writeFileSync(local, off); writeFileSync(project, on);
  assertRefused(dryRun(p), NOT_VERIFIED, "the local file, read last, switches them off");
  writeFileSync(local, JSON.stringify({ disableAllHooks: "no" }));
  assertRefused(dryRun(p), NOT_VERIFIED, "a switch that is not true or false (src/guard-account-publish.ts:198)");
  rmSync(local); rmSync(project);
  // The USER file (the disposable account's own ~/.claude/settings.json). What is there is saved, and its restore registered,
  // BEFORE the first edit; it is put back as soon as the last user-file case is read (see saveUserSettings above).
  saveUserSettings();
  t.after(restoreUserSettings);
  mkdirSync(userClaudeDir, { recursive: true, mode: 0o700 });
  writeFileSync(userSettings, off);
  assertRefused(dryRun(p), NOT_VERIFIED, "the user file switches every hook off");
  writeFileSync(local, on);
  assertPreview(dryRun(p), p, "the local file, read after the user file, turns hooks back on");
  rmSync(local);
  writeFileSync(project, on);
  assertPreview(dryRun(p), p, "the project file, read after the user file, turns hooks back on");
  // src/guard-account-publish.ts:195 parseStrictJson throws on it, whatever a later file says.
  writeFileSync(userSettings, "{ not json\n");
  assertRefused(dryRun(p), NOT_VERIFIED, "an unloadable user file, even with hooks turned on later");
  restoreUserSettings();
  // rc.3's way past it is gone (src/argv.ts:21-23 COMMAND_GRAMMAR "install" on an account platform, :94): a usage error and the four usage lines (src/cli.ts:312-318), nothing changed.
  const forced = p.run(["install", "claude-code", "--scope", "project", "--dir", p.dir, "--allow-disabled", "--dry-run"]);
  assert.deepEqual([forced.code, forced.stdout, forced.stderr], [1, "", UNKNOWN_ALLOW_DISABLED + "\n" + INSTALL_USAGE], "--allow-disabled");
  // --write without the operator's terminal is refused before anything is read (src/guard-account-publish.ts:736).
  assertRefused(p.run(["install", "claude-code", "--scope", "project", "--dir", p.dir, "--write"]), NOT_A_TERMINAL, "--write with standard input that is not a terminal");
});

// The five rows of mr465-plugin-shell.test.mjs (MR-473): the plugin route's warning about a missing POSIX sh. That warning is
// Windows text (src/route.ts pluginShellWarning, reached only from the rc.3 commands: src/cli.ts:554 and :571, which an account
// platform leaves at src/cli.ts:376-449 before it gets there). On a Linux account the commands that carried it answer as below:
// every stream is compared whole, so a warning in any of them fails the comparison.
const pluginOn = (p) => { mkdirSync(join(p.dir, ".claude"), { recursive: true }); writeFileSync(join(p.dir, ".claude", "settings.local.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } })); };

test("A1 79f3d647 (mr465-plugin-shell.test.mjs \"MR-473 forced win32: choose --status warns on the plugin route with no POSIX sh (the places looked, pinned)\"), 1.0.0-rc.4 on a real Linux account: choose --status in a prepared project with the plugin enabled prints the account status with the --plugin install line and no shell warning", { skip: SKIP, timeout: 300_000 }, () => {
  const p = prepared(); pluginOn(p);
  const r = p.run(["choose", "--status"]);
  // A prepared project (preparedFiles above); the install line names --plugin because the plugin is enabled and nothing is recorded (src/cli.ts:392, :395).
  assert.deepEqual([r.code, r.stderr, r.stdout], [0, "", statusNone({ files: preparedFiles(), plugin: true })]);
});

test("A1 cd9575d6 (mr465-plugin-shell.test.mjs \"MR-473 forced win32: an sh in Git for Windows' place or on PATH still warns (not supported on Windows); no plugin route at all: no warning\"), 1.0.0-rc.4 on a real Linux account: with no plugin route at all choose --status prints the plain status and no warning, and install --plugin is refused by name of its cause (the plugin is not enabled, or its files cannot be verified), with no shell warning", { skip: SKIP, timeout: 300_000 }, (t) => {
  const p = prepared();
  const r = p.run(["choose", "--status"]);
  assert.deepEqual([r.code, r.stderr, r.stdout], [0, "", statusNone({ files: preparedFiles() })]);
  // The sentence below is the one for an account WITHOUT Claude Code (PLUGIN_FILES_UNVERIFIED above): the state it depends on is
  // read first, so on an account that has the native link this row fails here, by name, and not on the sentence.
  assert.equal(lstatSync(join(real.home, ".local", "bin", "claude"), { throwIfNoEntry: false }), undefined,
    "this row is pinned for an account without Claude Code: " + join(real.home, ".local", "bin", "claude") + " must not exist (packages/core/src/claude-plugin-settings.ts:20-28)");
  assertRefused(dryRun(p, ["--plugin"]), PLUGIN_FILES_UNVERIFIED, "install --plugin on an account without Claude Code: the plugin's files cannot be verified");
});

test("A1 d78a9f6f (mr465-plugin-shell.test.mjs \"MR-473 forced win32: the plugin enabled in the settings (not set up) warns too\"), 1.0.0-rc.4 on a real Linux account: the plugin enabled in a folder that is not set up: choose --status names the --plugin install line, with no warning, and choose 2 prepares nothing", { skip: SKIP, timeout: 300_000 }, () => {
  const p = place(); pluginOn(p);
  const r = p.run(["choose", "--status"]);
  // A folder with no irontrellis-hook.json: no entry matches (BARE_FILES above).
  assert.deepEqual([r.code, r.stderr, r.stdout], [0, "", statusNone({ files: BARE_FILES, plugin: true })]);
  assertChoiceRefused(p.run(["choose", "2"]), CHOICE_2_REFUSED, "choose 2 with the plugin enabled");
  assert.equal(existsSync(p.config), false, "no project was prepared");
});

test("A1 ed8c87dc (mr465-plugin-shell.test.mjs \"MR-473 POSIX contrast: /bin/sh, never warned about\"), on a real install: neither the preview, the typed install, choose --status nor the status line says anything about a shell; the installed entry is the fixed /bin/sh form", { skip: SKIP, timeout: 600_000 }, (t) => {
  const q = prepared();
  // The preview's standard error is compared whole (assertPreview); its document holds the keys of a hook preview with fail-open
  // off and no warning of any kind (src/guard-account-publish.ts:470-482 display: no "warning", "managedHooksWarning" or "settingsWarning").
  const doc = assertPreview(dryRun(q), q, "the preview");
  assert.deepEqual(Object.keys(doc), ["projectReview", "entryScript", "written", "account", "uid", "home", "old", "proposed", "errorPolicy", "changes", "review"], "the preview carries no warning");
  const p = installed(t);
  const status = p.run(["choose", "--status"]);
  assert.deepEqual([status.code, status.stderr, status.stdout], [0, "", statusRecorded("match")]);
  assert.equal(p.run(["statusline"]).stdout, STATUS_RECORDED);
  // The entry script the install wrote for Claude Code (src/hook-wrappers.ts claudeEntryScript; src/guard-entry.ts:23-27 GUARD_EXEC_PREFIX): #!/bin/sh, then the fixed environment and /bin/sh; byte for byte the script of this release.
  const script = readFileSync(join(real.guard, "claude-entry"), "utf8");
  assert.ok(script.startsWith("#!/bin/sh\nexec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '"), "the entry script: " + script.slice(0, 90));
  assert.equal(createHash("sha256").update(script).digest("hex"), CLAUDE_ENTRY_SHA256, "the entry script is the one this release approves");
});

test("A1 2e45da83 (mr465-plugin-shell.test.mjs \"MR-473 forced win32: choose 2 (the plugin route) warns after init, with or without a POSIX sh\"), 1.0.0-rc.4 on a real Linux account: choose 2 is refused with its one sentence before and after init, runs no init, writes nothing and prints no shell warning", { skip: SKIP, timeout: 300_000 }, () => {
  const p = place();
  const first = p.run(["choose", "2"]);
  assertChoiceRefused(first, CHOICE_2_REFUSED, "choose 2 in a new folder");
  assert.equal(existsSync(p.config), false, "no project config was written");
  const q = prepared(), before = tree(q.root), config = readFileSync(q.config, "utf8");
  const second = q.run(["choose", "2"]);
  assertChoiceRefused(second, CHOICE_2_REFUSED, "choose 2 after init");
  assert.deepEqual([tree(q.root), readFileSync(q.config, "utf8")], [before, config], "the prepared project is as it was");
});

test("A1 5860f60c (heap-b-hook.test.mjs \"T21: choose 2 on an existing history restarts once and completes; init on a new project never restarts\"), 1.0.0-rc.4 on a real account: choose 2 beside an existing history is refused, leaves the history byte for byte and writes no project file; init on a new project completes in one run with no heap refusal", { skip: SKIP, timeout: 300_000 }, () => {
  // An existing history with no project file: init, then the project file is taken away (as heap-b-hook's existing()).
  const p = prepared();
  const history = JSON.parse(readFileSync(p.config, "utf8")).history;
  assert.ok(typeof history === "string" && existsSync(history), "init made a history: " + history);
  rmSync(p.config);
  const before = readFileSync(history);
  const chosen = p.run(["choose", "2"]);
  assertChoiceRefused(chosen, CHOICE_2_REFUSED, "choose 2 on an existing history");
  assert.equal(existsSync(p.config), false, "choose 2 wrote no project file");
  assert.ok(readFileSync(history).equals(before), "the history is byte for byte as before");
  assert.doesNotMatch(chosen.stdout + chosen.stderr, /OWNER_WRITE_HEAP_TOO_SMALL|JavaScript heap/);
  const fresh = place();
  const created = fresh.run(["init", "--agent", "claude-code", RISK]);
  assert.equal(created.code, 0, "a new project: " + created.stdout + created.stderr);
  assert.ok(existsSync(fresh.config), "init completed");
  assert.doesNotMatch(created.stdout + created.stderr, /OWNER_WRITE_HEAP_TOO_SMALL|JavaScript heap/, "no heap refusal");
  // What this cannot show without the test seams: the count of restarts (heap-b-hook.test.mjs reads it from IRONTRELLIS_TEST_HEAP_TRACE,
  // a test setting that an unseamed process does not read). The row above is its evidence under the test condition.
});
