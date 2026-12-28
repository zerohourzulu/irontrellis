// What the default Claude Code rules (the ones a new init writes) answer for each built-in tool of a current Claude Code, name by
// name. The names are the built-in list of Claude Code 2.1.333, read from the installed program without starting it. A tool no rule
// names is referred to the user on every call (policy.unmapped "ask"): these rows keep that from changing unnoticed, in either
// direction. An existing project keeps the rules its own file holds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { claudeCode, configProtection, decideTool, mapTool, OWN_SKILL, validateConfig } from "../dist/index.js";
import { homeEnv } from "./support/home-env.mjs";
import { boundCheckoutAccount, LINUX_ACCOUNT_SKIP } from "./support/mac-account.mjs";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";

/** Read-only under the default rules: the hook decides nothing and Claude Code's own permissions apply. */
const ADDED = [ // until this list grew (after 204d6ee9) each of these was an "ask" on every call
  "CronList", "ListAgents", "LSP", "ReadNotifications", "ReportFindings", "SetGoal", "StructuredOutput", "SubagentHandback",
  "TaskCreate", "TaskGet", "TaskList", "TaskStop", "TaskUpdate", "WaitForMcpServers",
];
const LEFT_TO_HOST = ["AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "Glob", "Grep", "Read", "TodoWrite", "ToolSearch", "WebFetch", "WebSearch", ...ADDED];
/** Reading one resource of an MCP server, checked as a call to the server the input names (before: "ask"). */
const MCP_RESOURCE = "ReadMcpResourceTool";
/** Checked against the recorded grants. */
const BY_GRANT = { Bash: "run-shell", Monitor: "run-shell", PowerShell: "run-shell", Edit: "write-file", NotebookEdit: "write-file", Write: "write-file" };
/** No rule names them: the hook answers "ask" on every call. */
const REFERRED = [
  "Agent", "Artifact", "ClaudeDesign", "CronCreate", "CronDelete", "EndConversation", "EnterWorktree", "ExitWorktree", "ListMcpResourcesTool", "OfferChromeSetup", "Projects",
  "propose_skills", "PushNotification", "ReadMcpResourceDirTool", "RemoteTrigger", "ScheduleWakeup", "SendFeedback", "SendMessage", "SendUserFile", "SendUserMessage",
  "ShareOnboardingGuide", "ShowOnboardingRolePicker", "Skill", "Workflow",
  // Not in the built-in list, but offered by some sessions of the same program.
  "REPL",
];
/** Names no version is known to have, and near misses of names the rules hold: a tool a later version adds asks until a rule names it. */
const UNKNOWN = ["AToolOfALaterVersion", "TaskCreateBatch", "taskcreate", "Read ", "XRead", "mcp_files_read"];
/** The rules init wrote before (204d6ee9), as an existing project's file holds them. */
const EARLIER_RULES = {
  sideEffecting: [["Bash", "run-shell"], ["PowerShell", "run-shell"], ["Monitor", "run-shell"], ["Write", "write-file"], ["Edit", "write-file"], ["MultiEdit", "write-file"], ["NotebookEdit", "write-file"]]
    .map(([tool, action]) => ({ tool, action, resource: "repo:${project}" })).concat({ tool: "mcp__*", action: "call-mcp", resource: "mcp:${server}" }),
  readOnly: ["Read", "Grep", "Glob", "LS", "WebFetch", "WebSearch", "TodoWrite", "TodoRead", "Task", "AskUserQuestion", "NotebookRead", "BashOutput", "ToolSearch", "EnterPlanMode", "ExitPlanMode"],
  unmapped: "ask",
};
/** The host's permission modes, and an event without the field. */
const MODES = [undefined, "default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"];

const mapped = (tool, toolInput = {}) => mapTool(claudeCode.defaultPolicy(), { project: "/p", cwd: "/p", tool, server: undefined, toolInput });
const configOf = (policy) => validateConfig({ history: "/p-state/h.jsonl", owner: "o", agentId: "a", protocol: "claude-code", policy }, "/p/irontrellis-hook.json");
const configWith = (unmapped) => configOf({ ...claudeCode.defaultPolicy(), unmapped });
/** An owner whose every use fails the row: a call no rule names never reaches the grants. */
const UNUSED_OWNER = new Proxy({}, { get(_t, name) { throw new Error(`the history was asked (${String(name)})`); } });
/** The hook's reply to one PreToolUse event, from the host's payload to the bytes: parse, decide, reply. The session check and the protective rules have rows of their own. */
const answer = (config, tool, input, mode, protection = null) => {
  const event = claudeCode.parse("PreToolUse", { session_id: "s", transcript_path: "/p/t.jsonl", cwd: "/p", hook_event_name: "PreToolUse", ...(mode === undefined ? {} : { permission_mode: mode }), tool_name: tool, tool_input: input, tool_use_id: "toolu_1" });
  assert.equal(event.kind, "tool", tool);
  return claudeCode.replyTool(event, decideTool(UNUSED_OWNER, config, event, 1, { checkSession: false, protection }));
};

test("each built-in Claude Code tool has the answer written here under the default rules: left to the host, by grant, or no rule", () => {
  for (const tool of LEFT_TO_HOST) assert.equal(mapped(tool).kind, "read-only", tool);
  for (const [tool, action] of Object.entries(BY_GRANT)) assert.deepEqual({ kind: mapped(tool).kind, action: mapped(tool).action }, { kind: "side-effect", action }, tool);
  for (const tool of [...REFERRED, ...UNKNOWN]) assert.deepEqual(mapped(tool), { kind: "unmapped", tool, why: `no policy rule matches tool "${tool}"` }, tool);
});

test("a tool left to the host gets no decision (exit 0, no output) in every permission mode; a protected call of it is still refused", () => {
  const config = configWith("ask"), protection = { code: "PROTECTED_PATH", reason: "protected: a row's reason" };
  for (const tool of LEFT_TO_HOST) {
    for (const mode of MODES) assert.deepEqual(answer(config, tool, {}, mode), { stdout: "", stderr: `IronTrellis: ${tool} is read-only under the policy; not checked; left to the host's own permission check`, exitCode: 0 }, `${tool} in mode ${mode}`);
    const refused = answer(config, tool, {}, "default", protection);
    assert.deepEqual({ stdout: refused.stdout, exitCode: refused.exitCode }, { stdout: "", exitCode: 2 }, tool);
    assert.match(refused.stderr, /DENY: protected: a row's reason/, tool);
  }
});

/** A project, a history outside it and an environment of their own; `inputs` are the shapes in which an added tool can name a path. */
const protectedWorld = () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-tool-names-")))), project = join(root, "app"), home = join(root, "home"), slash = (p) => p.replaceAll("\\", "/");
  for (const dir of [project, home]) mkdirSync(dir);
  const env = { ...process.env, ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis"), CLAUDE_PROJECT_DIR: project };
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "a", protocol: "claude-code", policy: { ...claudeCode.defaultPolicy(), unmapped: "ask" } }, join(project, "irontrellis-hook.json"));
  // LSP's own field for a file; for the others a text field, on its own and inside a list.
  const inputs = (tool, path) => tool === "LSP" ? [{ operation: "hover", filePath: path, line: 1, character: 1 }] : [{ text: path }, { items: [{ text: `see ${path}` }] }];
  return { project, env, config, inputs, settings: slash(join(project, ".claude", "settings.json")), history: slash(join(root, "state", "h.jsonl")), other: slash(join(project, "notes.txt")) };
};

test("each tool added to the list is refused by the real protection() when its input names Claude Code's settings or the history, and left to the host otherwise", { skip: LINUX_ACCOUNT_SKIP }, () => {
  boundCheckoutAccount(); // macOS: a private account home for this process, so the account reader answers
  const w = protectedWorld();
  // No `protection` given: decideTool evaluates protection() itself, as the hook does.
  const decide = (tool, toolInput) => {
    const event = claudeCode.parse("PreToolUse", { session_id: "s", cwd: w.project, hook_event_name: "PreToolUse", tool_name: tool, tool_input: toolInput, tool_use_id: "toolu_1" });
    return claudeCode.replyTool(event, decideTool(UNUSED_OWNER, w.config, event, 1, { checkSession: false, env: w.env }));
  };
  for (const tool of ADDED) {
    for (const path of [w.settings, w.history]) for (const input of w.inputs(tool, path)) {
      const r = decide(tool, input);
      assert.deepEqual({ stdout: r.stdout, exitCode: r.exitCode }, { stdout: "", exitCode: 2 }, `${tool} ${path}`);
      assert.match(r.stderr, /DENY: protected: .*PROTECTED_PATH/s, `${tool} ${path}`);
    }
    for (const input of w.inputs(tool, w.other)) assert.deepEqual({ ...decide(tool, input), stderr: "" }, { stdout: "", stderr: "", exitCode: 0 }, `${tool} with another path`);
  }
});

test("on every platform the rule for Claude Code's own settings, one of those protection() applies, reads the input of each added tool", () => {
  const w = protectedWorld();
  for (const tool of ADDED) {
    for (const input of w.inputs(tool, w.settings)) assert.match(configProtection([w.project], tool, input, w.project, w.env) ?? "not refused", /Claude Code's configuration/, tool);
    for (const input of w.inputs(tool, w.other)) assert.equal(configProtection([w.project], tool, input, w.project, w.env), undefined, tool);
  }
});

test("reading an MCP server's resource is a call-mcp on the server the input names; an input that names none is referred to the user", () => {
  const m = mapped(MCP_RESOURCE, { server: "files", uri: "file:///a" });
  assert.deepEqual({ kind: m.kind, action: m.action, resource: m.resource }, { kind: "side-effect", action: "call-mcp", resource: "mcp:files" });
  assert.equal(m.resource, mapped("mcp__files__read").resource, "the resource a tool call to that server has");
  for (const input of [{ uri: "file:///a" }, { server: "" }, { server: 7 }, { server: "x".repeat(200) }]) assert.equal(mapped(MCP_RESOURCE, input).kind, "unmapped", JSON.stringify(input).slice(0, 40));
  // The guide's example: the name as configured here, the name Claude Code writes into the tool's name there.
  assert.deepEqual([mapped(MCP_RESOURCE, { server: "files.example" }).resource, mapped("mcp__files_example__read").resource], ["mcp:files.example", "mcp:files_example"]);
});

test("a project prepared earlier keeps its own rules: every name added since is still an ask there", () => {
  const config = configOf(EARLIER_RULES);
  assert.equal(ADDED.length, 14);
  for (const tool of [...ADDED, MCP_RESOURCE]) assert.equal(JSON.parse(answer(config, tool, { server: "files" }, "default").stdout).hookSpecificOutput.permissionDecision, "ask", tool);
});

test("init --force says that the default rules changed and names the tools that no longer ask; a first init and another host's do not", () => {
  const root = realpathSync.native(tracked(mkdtempSync(join(tmpdir(), "irontrellis-tool-names-")))), home = join(root, "home"), bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  mkdirSync(home, { mode: 0o700 });
  const env = withTestCondition({ PATH: process.env.PATH, ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis") });
  const run = (agent, ...more) => {
    const project = join(root, agent);
    mkdirSync(project, { recursive: true, mode: 0o700 });
    const r = spawnSync(process.execPath, [bin, "init", "--agent", agent, "--dir", project, ...more], { cwd: project, encoding: "utf8", env });
    assert.equal(r.status, 0, r.stderr);
    return r.stderr;
  };
  assert.doesNotMatch(run("claude-code"), /default rules/, "nothing to rewrite");
  const said = /The new file has this release's default rules, which differ from those of earlier releases\. IronTrellis no longer asks before these tools and leaves them to Claude Code's own permissions: ([A-Za-z, ]+)\. ReadMcpResourceTool now needs a call-mcp grant for its server\./.exec(run("claude-code", "--force"));
  assert.deepEqual(said?.[1].split(", ").sort(), [...ADDED].sort());
  run("cursor");
  assert.doesNotMatch(run("cursor", "--force"), /default rules/);
});

test("the subagent tool: the older name Task is left to the host, the current name Agent is referred to the user", () => {
  assert.deepEqual([mapped("Task").kind, mapped("Agent").kind], ["read-only", "unmapped"]);
});

test("a tool no rule names is an ask in the hook's JSON at exit 0, the same bytes in every permission mode, without asking the history", () => {
  const config = configWith("ask");
  for (const tool of [...REFERRED, ...UNKNOWN]) for (const mode of MODES) {
    assert.deepEqual(answer(config, tool, {}, mode), {
      stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: `IronTrellis: no policy rule matches tool "${tool}"; referred to you` } }) + "\n",
      stderr: "", exitCode: 0,
    }, `${tool} in mode ${mode}`);
  }
});

test("with policy.unmapped \"deny\" the same tools are refused at exit 2 in every permission mode, with the reason", () => {
  const config = configWith("deny");
  for (const tool of [...REFERRED, ...UNKNOWN]) for (const mode of MODES) {
    const r = answer(config, tool, {}, mode);
    assert.deepEqual({ stdout: r.stdout, exitCode: r.exitCode }, { stdout: "", exitCode: 2 }, `${tool} in mode ${mode}`);
    assert.match(r.stderr, new RegExp(`^\\nIronTrellis · DENY: no policy rule matches tool "${tool}"; refused by policy \\(unmapped: deny\\)$`), tool);
  }
});

test("of all skills only IronTrellis's own is left to the host; another skill, or one that only contains its name, is referred", () => {
  const config = configWith("ask");
  assert.equal(answer(config, "Skill", { skill: OWN_SKILL }, "default").stdout, "", "its own skill: no decision");
  for (const skill of ["deploy", `${OWN_SKILL}x`, `x${OWN_SKILL}`]) assert.equal(JSON.parse(answer(config, "Skill", { skill }, "default").stdout).hookSpecificOutput.permissionDecision, "ask", skill);
});

test("text that names .claude/settings.json is refused in a message or a task, and not in a subagent's or a skill's text", () => {
  const project = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-tool-names-")))), home = join(project, "home");
  mkdirSync(home);
  const env = { ...process.env, ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis") };
  const rule = (tool, input) => configProtection([project], tool, input, project, env);
  const text = "look at .claude/settings.json";
  for (const [tool, input] of [["SendMessage", { to: "b", message: text }], ["TaskCreate", { subject: "s", description: text }], ["TaskUpdate", { taskId: "1", description: text }], ["Workflow", { script: text }]]) {
    assert.match(rule(tool, input) ?? "not refused", /Claude Code's configuration/, tool);
    assert.equal(rule(tool, { ...input, message: "hello", description: "hello", script: "hello" }), undefined, `${tool} without the name`);
  }
  for (const [tool, input] of [["Agent", { prompt: text }], ["Skill", { skill: "x", args: text }], ["TodoWrite", { todos: [{ content: text }] }]]) assert.equal(rule(tool, input), undefined, tool);
});

const GUIDE = new URL("../../../docs/reference/operator-integrations-platforms.md", import.meta.url);
test("the operator guide's table of the default Claude Code rules names each tool with its answer", { skip: existsSync(GUIDE) ? false : "the guide is not beside this package" }, () => {
  const text = readFileSync(GUIDE, "utf8");
  const names = (answer) => {
    const row = text.split("\n").filter((line) => line.startsWith(`| ${answer} | `));
    assert.equal(row.length, 1, answer);
    return [...row[0].matchAll(/`([A-Za-z_]+)`/g)].map((m) => m[1]).sort();
  };
  assert.deepEqual(names("Checked against the grants"), [...Object.keys(BY_GRANT), MCP_RESOURCE].sort());
  assert.deepEqual(names("Left to Claude Code's own permissions"), [...LEFT_TO_HOST].sort());
  assert.deepEqual(names("A prompt on every call"), [...REFERRED].sort());
});
