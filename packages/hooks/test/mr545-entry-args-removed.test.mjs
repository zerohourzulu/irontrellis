// MR-545 addendum 14 item 5 (the fail-open hazard): no qualified entry form may be one where dropped arguments end in
// exit 0. Every entry form install writes is run here with its arguments removed, and each must exit 2 with reason bytes
// on stderr. Nothing here reads the account home: each form refuses before it looks for an account.
//
// What "arguments removed" means for each form:
//   exec form (Claude Code: { command, args }): the command alone, as a host that ignored "args" would start it;
//     and the command with every shorter prefix of its args.
//   command-string form (Codex, Cursor: one shell line): the line without its trailing words
//     (<node> <launcher> <host> <event> --entry=...), run by /bin/sh as the host runs it.
//   plugin (hooks.json: /bin/sh "<root>/scripts/launch.sh" <Event>): the line without the event word.
// Pure rows: no seam, no install, no account file.
import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, plain, spawnSync } from "./support/spawn-guard.mjs";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HOOK_TIMEOUTS } from "../bin/guard-events.mjs";
import { CLAUDE_ENTRY_SHA256, accountDigest, claudeEntryPath } from "../dist/guard-account.js";
import { ACCOUNT_REFUSAL } from "../dist/guard-entry.js";
import { accountHostProgram, claudeEntryScript, shellQuote } from "../dist/protect.js";

const accountPlatform = process.platform === "darwin" || process.platform === "linux";
const only = { skip: accountPlatform ? false : "The account entry forms apply to macOS and Linux." }, starts = { skip: only.skip || UNSEAMED_START_SKIP }; // MR-586 addendum 11: the rows that START an entry form do it without the test condition
const LAUNCHER = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const NODE = accountPlatform ? realpathSync.native(process.execPath) : process.execPath;
const PLUGIN = fileURLToPath(new URL("../../../plugins/irontrellis/", import.meta.url));
// A host starts hooks with its own, project-settable environment; none of these may change the outcome.
const HOST_ENV = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: "/nonexistent-home-for-args-removed", IRONTRELLIS_HOME: "/nonexistent", IRONTRELLIS_HOOK_CONFIG: "/nonexistent/irontrellis-hook.json", ENV: "/nonexistent/env.sh", BASH_ENV: "/nonexistent/bash-env.sh" };
const PAYLOAD = JSON.stringify({ session_id: "args-removed", cwd: "/", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "true" } });

function fixtureHome(t) {
  const home = mkdtempSync(join(realpathSync.native(tmpdir()), "it-a545-entry-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  return home;
}
const rows = (host) => ["project", "user"].flatMap((scope) => Object.keys(HOOK_TIMEOUTS[host]).map((event) => ({ scope, event,
  program: (home) => accountHostProgram({ host, scope, route: "hook", runtime: NODE, launcher: { path: LAUNCHER } }, event, home) })));
const start = (command, args) => spawnSync(command, args, { env: HOST_ENV, input: PAYLOAD, encoding: "utf8", timeout: 20_000 });
/** The one acceptable outcome: exit 2, a reason on stderr, nothing on stdout that could read as an allow. */
function problem(label, result) {
  const reason = result.stderr ?? "";
  // MR-586 A4: every form here refuses WITHOUT reading its input, so it can end before this process has written the payload; the write then fails with EPIPE, and spawnSync reports that beside the child's own exit status and output (seen on Linux, Node 24.22.3: "did not start (EPIPE)" for a child that had started and refused). That is the outcome under test, not a failed start: with an exit status present it is judged below like any other. Any other error, or EPIPE with no exit status, is still "did not start".
  if (result.error && !(result.error.code === "EPIPE" && result.status !== null && result.signal === null)) return label + ": did not start (" + result.error.code + ")";
  if (result.status === 2 && reason.includes("IronTrellis") && reason.trim().length >= 40) return undefined;
  return label + ": exit " + (result.status ?? result.signal) + ", stderr " + JSON.stringify(reason.slice(0, 160)) + ", stdout " + JSON.stringify((result.stdout ?? "").slice(0, 80));
}

test("[pure] args removed, Claude Code exec form: the command alone refuses with exit 2 and the fixed reason (8 entries)", starts, (t) => {
  const home = fixtureHome(t), list = [];
  for (const { scope, event, program } of rows("claude-code")) {
    const { command, args } = program(home);
    const label = "claude-code " + scope + " " + event;
    assert.ok(Array.isArray(args) && args.length === 5, label + " is the exec form");
    // The rule's own wording: the command is an absolute IronTrellis launcher script, never env or a shell.
    assert.ok(isAbsolute(command) && command === claudeEntryPath(home), label + ": command " + command);
    assert.ok(!["env", "sh", "bash", "dash", "zsh", "node"].includes(basename(command)), label + ": command " + command);
    // Publish the script install publishes (the same bytes, checked by digest) at the path the entry names.
    const script = claudeEntryScript();
    assert.equal(accountDigest(script), CLAUDE_ENTRY_SHA256);
    assert.ok(script.startsWith("#!/bin/sh\nexec /usr/bin/env -i "), "the script re-executes itself through env -i first");
    mkdirSync(dirname(command), { recursive: true, mode: 0o700 });
    writeFileSync(command, script, { mode: 0o700 });
    chmodSync(command, 0o700);
    const none = start(command, []);
    const why = problem(label + " with no arguments", none);
    if (why) list.push(why);
    else if (none.stderr !== ACCOUNT_REFUSAL + "\n" || none.stdout !== "") list.push(label + " with no arguments: reason " + JSON.stringify(none.stderr));
    for (let kept = 1; kept < args.length; kept += 1) {
      const partial = problem(label + " with " + kept + " of " + args.length + " arguments", start(command, args.slice(0, kept)));
      if (partial) list.push(partial);
    }
  }
  assert.deepEqual(list, []);
});

for (const host of ["codex", "cursor"]) {
  test("[pure] args removed, " + host + " command-string form: the line has no args field a host could drop (" + rows(host).length + " entries)", only, (t) => {
    const home = fixtureHome(t);
    for (const { scope, event, program } of rows(host)) {
      const entry = program(home);
      assert.deepEqual(Object.keys(entry), ["command"], host + " " + scope + " " + event);
      assert.equal(typeof entry.command, "string");
    }
  });
  test("[pure] args removed, " + host + " command-string form: the line without its trailing words refuses with exit 2 and a reason (" + rows(host).length + " entries)", starts, (t) => {
    const home = fixtureHome(t), list = [];
    for (const { scope, event, program } of rows(host)) {
      const { command } = program(home);
      const label = host + " " + scope + " " + event;
      const tail = " " + [NODE, LAUNCHER, host, event, "--entry=" + (scope === "user" ? "1.user" : "1.project")].map(shellQuote).join(" ");
      assert.ok(command.endsWith(tail), label + ": the line ends with its node, launcher, host, event and entry words");
      const why = problem(label + " without its trailing words", start("/bin/sh", ["-c", command.slice(0, -tail.length)]));
      if (why) list.push(why);
    }
    assert.deepEqual(list, []);
  });
}

test("[pure] args removed, Claude Code plugin form: launch.sh without its event word refuses with exit 2 and the fixed reason (4 entries)", starts, () => {
  const hooks = JSON.parse(readFileSync(join(PLUGIN, "hooks", "hooks.json"), "utf8")).hooks, list = [];
  const script = join(PLUGIN, "scripts", "launch.sh");
  assert.deepEqual(Object.keys(hooks), Object.keys(HOOK_TIMEOUTS["claude-code"]));
  for (const [event, groups] of Object.entries(hooks)) {
    const handler = groups[0].hooks[0];
    assert.deepEqual(Object.keys(handler).filter((key) => key === "args"), [], "plugin " + event + " has no args field");
    assert.equal(handler.command, '/bin/sh "' + "$" + '{CLAUDE_PLUGIN_ROOT}/scripts/launch.sh" ' + event);
    const none = start("/bin/sh", [script]);
    const why = problem("plugin " + event + " without its event word", none);
    if (why) list.push(why);
    else if (none.stderr !== ACCOUNT_REFUSAL + "\n" || none.stdout !== "") list.push("plugin " + event + ": reason " + JSON.stringify(none.stderr));
  }
  assert.deepEqual(list, []);
});

test("[pure] args removed, contrast: the hazard form (/usr/bin/env as the command) run alone exits 0, which a host reads as allow", only, () => {
  // Why the rule exists, shown on this machine: if this ever stops exiting 0 the rows above lose their contrast.
  const bare = plain.spawnSync("/usr/bin/env", [], { env: HOST_ENV, input: PAYLOAD, encoding: "utf8", timeout: 20_000 });
  assert.equal(bare.status, 0);
  assert.ok(bare.stdout.includes("IRONTRELLIS_HOME=/nonexistent"), "env with no command prints the environment");
});
