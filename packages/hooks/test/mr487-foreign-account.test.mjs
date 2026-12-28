// MR-487 (3), the interim fail-closed guard for rc.3: the hook started BY SUDO as another account (the separate-account layout this
// build does not support end to end) refuses every event, HOOK_ACCOUNT_UNSUPPORTED, and failOpen never applies. A host itself
// started through sudo (SUDO_COMMAND names the shell or the host, not this launcher) is not refused. Red at 4a5722c1: there was no
// guard (the hook answered from the other account's view).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
const hook = await import("../dist/hook.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const POSIX = process.platform === "win32" && "POSIX (no sudo launch on Windows)";
const me = process.getuid?.() ?? 0, other = String(me + 4242);
const LAUNCH = "/opt/it/node /opt/it/hooks/bin/irontrellis-hook.mjs claude-code PreToolUse";
// MR-489 item 4: sudo ran THIS hook: this process's node with this launcher as its script (exact path or realpath).
const THIS_LAUNCH = process.execPath + " " + process.argv[1] + " claude-code PreToolUse";

test("MR-487 (3): started by sudo (SUDO_COMMAND names this launcher) as another account: refused, named", { skip: POSIX }, () => {
  const e = hook.foreignAccountLaunch({ SUDO_UID: other, SUDO_USER: "agent", SUDO_COMMAND: LAUNCH }, "/opt/it/hooks/bin/irontrellis-hook.mjs", "/opt/it/node");
  assert.equal(e?.code, "HOOK_ACCOUNT_UNSUPPORTED");
  assert.match(e.message, /started through sudo as another account .*running the hook as another account isn't supported in this build/);
});

test("MR-487 (3): every event is refused before anything is read, a tool event exit 2 (never failOpen), SessionStart not admitted", withLinuxAccountSkip({ skip: POSIX }), async () => {
  const io = { env: { SUDO_UID: other, SUDO_COMMAND: THIS_LAUNCH, CLAUDE_PROJECT_DIR: "/nonexistent/project" }, cwd: "/nonexistent/project", now: () => Date.now() };
  const base = { session_id: "s-487", transcript_path: "/nonexistent/t.jsonl", cwd: "/nonexistent/project", permission_mode: "default" };
  const tool = await hook.runHook(PROTOCOLS["claude-code"], "PreToolUse", { ...base, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } }, io);
  assert.equal(tool.exitCode, 2, JSON.stringify(tool));
  assert.match(tool.stderr + tool.stdout, /\[HOOK_ACCOUNT_UNSUPPORTED\] Nothing was changed\. Next: Run the host and hook under the same operating system account\. Remove sudo from the hook entry\. Review the installation in your own terminal before retrying\./, "named, with the next step as rc.4 words it (MR-586 addendum 9 (a): src/failure-text.ts HOOK_ACCOUNT_UNSUPPORTED; 4a5722c1: another refusal or an answer)");
  const start = await hook.runHook(PROTOCOLS["claude-code"], "SessionStart", { ...base, hook_event_name: "SessionStart", source: "startup" }, io);
  assert.match(start.stderr + start.stdout, /\[HOOK_ACCOUNT_UNSUPPORTED\]/);
  assert.doesNotMatch(start.stdout, /opens with/, "no session admitted");
});

test("MR-487 (3) controls (through runHook, the base API): a host started through sudo (SUDO_COMMAND names the shell), sudo to this same account, and no sudo are not refused by the guard", { skip: POSIX }, async () => {
  const base = { session_id: "s-487c", transcript_path: "/nonexistent/t.jsonl", cwd: "/nonexistent/project", permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } };
  for (const env of [{ SUDO_UID: other, SUDO_COMMAND: "/bin/bash" }, { SUDO_UID: String(me), SUDO_COMMAND: LAUNCH }, {}, { SUDO_UID: other }]) {
    const reply = await hook.runHook(PROTOCOLS["claude-code"], "PreToolUse", base, { env: { ...env, CLAUDE_PROJECT_DIR: "/nonexistent/project" }, cwd: "/nonexistent/project", now: () => Date.now() });
    assert.doesNotMatch(reply.stderr + reply.stdout, /HOOK_ACCOUNT_UNSUPPORTED/, JSON.stringify(env));
  }
});

test("MR-487 (3), Linux: the per-event entry's parent process runs as another account (su, runuser): refused; a parent it cannot see refuses too", () => {
  // The rule's own arms (the platform and /proc read given, so they run on every host); the real su and runuser launches run on LANE-2b.
  const status = (uid) => `Name:\tsu\nUid:\t${uid}\t${uid}\t${uid}\t${uid}\n`;
  assert.equal(hook.foreignParent(4242, 1000, "linux", () => status(0))?.code, "HOOK_ACCOUNT_UNSUPPORTED", "su: the parent runs as root");
  assert.match(hook.foreignParent(4242, 1000, "linux", () => status(0)).message, /parent process \(pid 4242\) runs as uid 0, and the hook as uid 1000/);
  assert.equal(hook.foreignParent(4242, 1000, "linux", () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }); })?.code, "HOOK_ACCOUNT_UNSUPPORTED", "a parent it cannot see");
  assert.equal(hook.foreignParent(4242, 1000, "linux", () => status(1000)), undefined, "the parent is this account: the host's own launch");
  assert.equal(hook.foreignParent(4242, 1000, "darwin", () => status(0)), undefined, "macOS: no /proc, the SUDO_* rule only (named)");
});

test("MR-489 item 4: never a substring: a host started through sudo whose ARGUMENTS mention irontrellis-hook is the host's own account (not refused)", { skip: POSIX }, async () => {
  // Red at 48a05d7a: SUDO_COMMAND merely containing "irontrellis-hook" refused every event.
  const base = { session_id: "s-489", transcript_path: "/nonexistent/t.jsonl", cwd: "/nonexistent/project", permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } };
  for (const cmd of ["/usr/local/bin/claude --settings /opt/it/hooks/bin/irontrellis-hook.mjs", "/bin/bash -c irontrellis-hook claude-code PreToolUse", "/opt/it/node /opt/other/irontrellis-hook.mjs claude-code PreToolUse"]) {
    const reply = await hook.runHook(PROTOCOLS["claude-code"], "PreToolUse", base, { env: { SUDO_UID: other, SUDO_COMMAND: cmd, CLAUDE_PROJECT_DIR: "/nonexistent/project" }, cwd: "/nonexistent/project", now: () => Date.now() });
    assert.doesNotMatch(reply.stderr + reply.stdout, /HOOK_ACCOUNT_UNSUPPORTED/, cmd);
  }
});
