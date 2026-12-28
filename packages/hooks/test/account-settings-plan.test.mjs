// TEST ONLY (MR-586 addendum 11 item 6 and addendum 9 (d), Coordinator rulings of 20 Dec 2026). In-process tests of the
// install planner of 1.0.0-rc.4, planAccountSettings (src/setup.ts), for the "A1" rows: the 26 tests that commit c97e1763
// rewrote because "irontrellis-hook install <agent>" without a scope no longer runs on Linux and macOS. What those rows used
// to show through the rc.3 command (merge without duplicating, replace in place, refuse a document that cannot be merged
// safely, count only a catch-all guard, ...) is decided in rc.4 by the planner, which "install <agent> --scope project --dir
// <project> [--write]" calls (src/guard-account-publish.ts review) and which "choose --status" calls again on the recorded
// file. The scoped command itself refuses under every test setting and --write needs the operator's own terminal, so it is
// exercised on the disposable Linux account (test/support/step1-real-install.mjs), not here.
//
// Each test names the A1 row it backs by ID (the first 8 hex of sha256 of that row's title), file and title. A row whose claim
// has no counterpart in the planner (the rc.3 choice file, the status and statusline words, the plugin route, FIFOs, a
// running wrapper) has NO test here; the list is at the end of this file.
//
// Pure: no process is started (no process module, no spawn guard needed), no file or folder is read, written or made, and no
// account home is bound or looked at. The planner is given strings: a home, a project, a runtime and a launcher that are
// literal paths which exist nowhere, and the settings text. So every expected document is the same bytes on every machine.
//
// Platform: the planner is POSIX-only BY THE PRODUCT. accountHostProgram (src/protect.ts) throws "The account hook entry
// could not be prepared." unless process.platform is darwin or linux, so on a Windows host no account entry can be planned
// at all. There every test below is a named skip with that reason, except the row for 5b897971, which asserts that refusal.
// The Windows branch is not run on Linux or macOS (no forced platform: MR-586 addendum 8 item 2).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { planAccountSettings, planHostRemoval } from "../dist/setup.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { accountHostProgram } from "../dist/protect.js";
import { recordedSettingsMatch } from "../dist/guard-account-host.js";

const WINDOWS = process.platform === "win32";
const POSIX_ONLY = WINDOWS ? "the account settings planner is POSIX-only by the product: accountHostProgram (src/protect.ts) refuses off darwin and linux; the Windows answer is asserted in the row for 5b897971" : false;

// Literal inputs. Nothing exists at these paths and nothing looks.
const HOME = "/scratch/it-plan/home", PROJECT = "/scratch/it-plan/project";
const RUNTIME = "/opt/it/node/bin/node", LAUNCHER = "/opt/it/hooks/bin/irontrellis-hook.mjs";
const TOKEN = "--entry=1.project";
/** The one refusal the planner gives for a document it will not merge, whatever the cause (it names none, on purpose). */
const REFUSAL = "Cannot safely merge the host settings. Check for duplicate, disabled or unrecognized hook entries.";

/** What install proposes for a project-scope hook-route installation (src/guard-account-host.ts AccountProposal). */
const proposal = (host, over = {}) => ({
  host, route: "hook", scope: "project", token: "1.project",
  project: { path: PROJECT, identity: "1:2", config: { path: PROJECT + "/irontrellis-hook.json", sha256: "0".repeat(64) } },
  defaults: null, runtime: RUNTIME, runtimeIdentity: "1:3", launcher: { path: LAUNCHER, sha256: "1".repeat(64) }, pluginPin: null,
  selectors: { capture: { CLAUDE_CONFIG_DIR: null, CODEX_HOME: null }, history: "/scratch/it-plan/history.jsonl", historyId: "0".repeat(64),
    stateHome: HOME + "/.irontrellis", failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  ...over,
});
/** The plan for "host" over the settings text "original" (undefined: no file), with the earlier account entries "prior". */
const plan = (host, original, prior = []) => planAccountSettings(PROTOCOLS[host], HOME, proposal(host), prior, original);
/** The account entry that an approved plan is recorded as. */
const recorded = (host, p) => ({ ...proposal(host), settings: p.file, entriesDigest: p.entriesDigest });
const verified = (host, p, text) => recordedSettingsMatch(PROTOCOLS[host], HOME, recorded(host, p), text);
const refused = (host, original, what, prior = []) => assert.throws(() => plan(host, original, prior),
  (e) => { assert.equal(e.name, "HookError", what); assert.equal(e.code, "HOOK_REFUSED", what); assert.equal(e.message, REFUSAL, what); return true; }, what);
const doc = (value, indent = 2) => JSON.stringify(value, null, indent) + "\n";
const kinds = (p) => p.changes.map((c) => c.kind + " " + c.path);
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

// Claude Code: the planned handler of each event, written out. Key order as the planner writes it.
const CLAUDE_TIMEOUTS = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };
const claude = (event) => ({ type: "command", command: HOME + "/.irontrellis/guard/claude-entry", timeout: CLAUDE_TIMEOUTS[event],
  ...(event === "PreToolUse" ? { onFailure: "block" } : {}), args: [RUNTIME, LAUNCHER, "claude-code", event, TOKEN] });
const claudeGroup = (event) => [{ hooks: [claude(event)] }];
const CLAUDE_FRESH = { hooks: { SessionStart: claudeGroup("SessionStart"), PreToolUse: claudeGroup("PreToolUse"), Stop: claudeGroup("Stop"), SessionEnd: claudeGroup("SessionEnd") } };
/** An rc.3 entry: the plain hook by name, by path or behind npx. The planner may upgrade it in place on the hook route. */
const legacy = (program, event, timeout = 30) => ({ type: "command", command: program + " claude-code " + event, timeout });

// Codex and Cursor: one command string. Its head and tail are written out here; the wrapper script between them is the
// product's (accountHostProgram), and the whole planned document is pinned by digest in the row for 5b897971.
const SH_HEAD = "exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c '";
const shTail = (host, event) => "' " + RUNTIME + " " + LAUNCHER + " " + host + " " + event + " " + TOKEN;
const shCommand = (host, event) => accountHostProgram(proposal(host), event, HOME).command;
const CODEX_TIMEOUTS = { SessionStart: 30, PreToolUse: 120, Stop: 30, SessionEnd: 3 };
const codex = (event) => ({ type: "command", command: shCommand("codex", event), timeout: CODEX_TIMEOUTS[event] });
const CURSOR_TIMEOUTS = { sessionStart: 30, beforeShellExecution: 30, beforeMCPExecution: 30, preToolUse: 30, stop: 30, sessionEnd: 10 };
const CURSOR_GUARD_EVENTS = ["beforeShellExecution", "beforeMCPExecution", "preToolUse"];
const cursor = (event) => ({ command: shCommand("cursor", event), timeout: CURSOR_TIMEOUTS[event], ...(CURSOR_GUARD_EVENTS.includes(event) ? { failClosed: true } : {}) });

test("A1 023090a3 (hook.test.mjs \"install prints the host settings and --write merges them without duplicating\"): the planner's document for a project with no settings file, byte for byte; merged into a file with other hooks it is added once, and planning again changes nothing", { skip: POSIX_ONLY }, () => {
  // No settings file: the whole document, and where it goes.
  const fresh = plan("claude-code", undefined);
  assert.equal(fresh.file, PROJECT + "/.claude/settings.json");
  assert.equal(fresh.original, undefined);
  assert.equal(fresh.intended, doc(CLAUDE_FRESH), "the planned document, byte for byte");
  assert.equal(fresh.changed, true);
  assert.deepEqual(fresh.changes, ["SessionStart", "PreToolUse", "Stop", "SessionEnd"].map((event) => ({ kind: "added", path: "hooks." + event, after: claude(event) })));
  // The rc.3 row's file: another hook under a matcher, and a setting of the user's (one line, no final newline).
  const other = { matcher: "Bash", hooks: [{ type: "command", command: "echo other" }] };
  const existing = JSON.stringify({ permissions: { allow: ["Bash(ls)"] }, hooks: { PreToolUse: [other] } });
  const merged = plan("claude-code", existing);
  assert.equal(merged.intended, JSON.stringify({ permissions: { allow: ["Bash(ls)"] },
    hooks: { PreToolUse: [other, { hooks: [claude("PreToolUse")] }], SessionStart: claudeGroup("SessionStart"), Stop: claudeGroup("Stop"), SessionEnd: claudeGroup("SessionEnd") } }, null, 2),
    "the user's setting and hook are kept first and as they were; ours is added after; no final newline is added to a file that had none");
  assert.deepEqual(kinds(merged), ["added hooks.SessionStart", "added hooks.PreToolUse", "added hooks.Stop", "added hooks.SessionEnd"]);
  // Contrast, "without duplicating": the merged file planned again is the same text, with nothing to change.
  const again = plan("claude-code", merged.intended, [recorded("claude-code", merged)]);
  assert.equal(again.changed, false);
  assert.equal(again.intended, merged.intended, "the same bytes: no second copy");
  assert.deepEqual(kinds(again), ["unchanged hooks.SessionStart", "unchanged hooks.PreToolUse", "unchanged hooks.Stop", "unchanged hooks.SessionEnd"]);
  assert.equal(JSON.parse(again.intended).hooks.PreToolUse.length, 2, "one group of the user's, one of ours");
  // The same without a record of the earlier installation (the entry is recognised by its own text).
  assert.equal(plan("claude-code", merged.intended).intended, merged.intended);
});

test("A1 daa6318d (hook.test.mjs \"install --write on existing settings: unrelated hooks and settings kept, our old command replaced in place, idempotent, --dry-run shows the diff\"): an rc.3 entry is replaced where it stands, everything else and the file's indentation are kept, the change list names each event, and a second plan changes nothing; a duplicate of ours is refused, not removed", { skip: POSIX_ONLY }, () => {
  const unrelated = { matcher: "Bash", hooks: [{ type: "command", command: "./lint.sh", timeout: 5 }] };
  const post = [{ hooks: [{ type: "command", command: "echo done" }] }];
  const before = { type: "command", command: "echo before-stop" };
  const npx = legacy("npx --no-install irontrellis-hook", "PreToolUse"), byPath = legacy("/usr/local/bin/irontrellis-hook", "Stop", 5);
  const original = {
    model: "opus", permissions: { allow: ["Bash(ls:*)"], deny: [] }, env: { A: "1" },
    hooks: { PreToolUse: [unrelated, { hooks: [npx] }], PostToolUse: post, Stop: [{ matcher: "*", hooks: [before, byPath] }] },
  };
  const text = doc(original, 4);
  const p = plan("claude-code", text);
  const expected = {
    model: "opus", permissions: { allow: ["Bash(ls:*)"], deny: [] }, env: { A: "1" },
    hooks: { PreToolUse: [unrelated, { hooks: [claude("PreToolUse")] }], PostToolUse: post, Stop: [{ matcher: "*", hooks: [before, claude("Stop")] }],
      SessionStart: claudeGroup("SessionStart"), SessionEnd: claudeGroup("SessionEnd") },
  };
  assert.equal(p.intended, doc(expected, 4), "only our handlers changed, each where it stood; keys, order, the user's handlers and matchers and the 4-space indentation are as they were");
  assert.equal(p.original, text);
  assert.equal(p.changed, true);
  // What the operator is shown before --write is built from this list (guard-account-publish.ts display): one line per event.
  assert.deepEqual(p.changes, [
    { kind: "added", path: "hooks.SessionStart", after: claude("SessionStart") },
    { kind: "updated", path: "hooks.PreToolUse", before: npx, after: claude("PreToolUse") },
    { kind: "updated", path: "hooks.Stop", before: byPath, after: claude("Stop") },
    { kind: "added", path: "hooks.SessionEnd", after: claude("SessionEnd") },
  ]);
  // Idempotent: the planned text planned again is returned as it is.
  const again = plan("claude-code", p.intended, [recorded("claude-code", p)]);
  assert.equal(again.changed, false);
  assert.equal(again.intended, p.intended);
  assert.deepEqual(kinds(again), ["unchanged hooks.SessionStart", "unchanged hooks.PreToolUse", "unchanged hooks.Stop", "unchanged hooks.SessionEnd"]);
  // Contrast (a changed answer): rc.3 removed a second copy of ours as "(duplicate)". The rc.4 planner refuses the file instead.
  const twice = structuredClone(original);
  twice.hooks.SessionEnd = [{ hooks: [legacy("irontrellis-hook", "SessionEnd", 10)] }, { hooks: [legacy("irontrellis-hook", "SessionEnd", 10)] }];
  refused("claude-code", doc(twice, 4), "two rc.3 entries of ours under one event");
  const planned = JSON.parse(p.intended);
  planned.hooks.SessionEnd.push({ hooks: [claude("SessionEnd")] });
  refused("claude-code", doc(planned, 4), "two account entries of ours under one event");
  // Contrast: one copy of that rc.3 SessionEnd entry is simply replaced.
  const once = structuredClone(original);
  once.hooks.SessionEnd = [{ hooks: [legacy("irontrellis-hook", "SessionEnd", 10)] }];
  assert.deepEqual(kinds(plan("claude-code", doc(once, 4))), ["added hooks.SessionStart", "updated hooks.PreToolUse", "updated hooks.Stop", "updated hooks.SessionEnd"]);
});

test("A1 90550085 (hook.test.mjs \"install refuses malformed or unmergeable settings with a clear message and leaves the file as it is\"): every malformed or unmergeable document of that row gets the planner's one refusal, word for word, and no plan; an empty object is planned", { skip: POSIX_ONLY }, () => {
  for (const [what, text] of [
    ["not valid JSON", '{ "hooks": { "PreToolUse": [ } '],
    ["a comment before the object", "// comment\n{}"],
    ["an empty file", ""],
    ["a list, not an object", "[1, 2]"],
    ["hooks is a list", '{"hooks": []}'],
    ["an event that is not a list", '{"hooks": {"PreToolUse": {"x": 1}}}'],
    ["a duplicate key", '{"hooks": {}, "hooks": {}}'],
    ["an entry that mentions irontrellis-hook but is not one install writes", JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse --verbose" }] }] } })],
    ["another event's entry under Stop", JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code SessionEnd" }] }] } })],
  ]) refused("claude-code", text, what + ": " + text);
  // Contrast: the smallest documents that can be merged are planned, so the refusals above are about the content.
  assert.equal(plan("claude-code", "{}").intended, JSON.stringify(CLAUDE_FRESH, null, 2));
  assert.equal(plan("claude-code", '{"hooks": {}}\n').intended, doc(CLAUDE_FRESH));
  assert.equal(plan("claude-code", '{"hooks": {"PreToolUse": []}}\n').changed, true);
});

test("A1 49b7da13 (hook.test.mjs \"install on Cursor and Codex files: our handlers replaced in place, foreign ones and version kept\"): in Cursor's and Codex's files an rc.3 handler of ours is replaced where it stands and foreign ones are kept; Cursor's version 1 is kept, any other version is refused (rc.3 kept it)", { skip: POSIX_ONLY }, () => {
  // Cursor: handlers are the list items themselves.
  const audit = { command: "./audit.sh" }, fmt = [{ command: "./fmt.sh" }];
  const old = { command: "npx --no-install irontrellis-hook cursor beforeShellExecution", timeout: 30 };
  const cursorFile = (version) => JSON.stringify({ ...(version === undefined ? {} : { version }), other: true, hooks: { beforeShellExecution: [audit, old], afterFileEdit: fmt } }, null, 2);
  const c = plan("cursor", cursorFile(1));
  assert.equal(c.file, PROJECT + "/.cursor/hooks.json");
  assert.equal(c.intended, JSON.stringify({ version: 1, other: true, hooks: {
    beforeShellExecution: [audit, cursor("beforeShellExecution")], afterFileEdit: fmt,
    sessionStart: [cursor("sessionStart")], beforeMCPExecution: [cursor("beforeMCPExecution")], preToolUse: [cursor("preToolUse")], stop: [cursor("stop")], sessionEnd: [cursor("sessionEnd")] } }, null, 2),
    "ours replaced in place after the user's audit handler; afterFileEdit, version and the other key kept");
  assert.deepEqual(c.changes.find((x) => x.path === "hooks.beforeShellExecution"), { kind: "updated", path: "hooks.beforeShellExecution", before: old, after: cursor("beforeShellExecution") });
  assert.equal(plan("cursor", c.intended, [recorded("cursor", c)]).changed, false, "planned again: nothing to change");
  // No version in the file: the planner adds version 1 and says so.
  assert.deepEqual(plan("cursor", cursorFile(undefined)).changes[0], { kind: "setting", path: "version", after: 1 });
  // A changed answer: rc.3 left "version": 2 as it was and merged. The rc.4 planner refuses any version but 1.
  refused("cursor", cursorFile(2), "Cursor hooks file with version 2");
  // The entry is the POSIX one: /bin/sh behind an empty environment, then the runtime, the launcher, the host, the event and the entry token.
  assert.ok(cursor("beforeShellExecution").command.startsWith(SH_HEAD) && cursor("beforeShellExecution").command.endsWith(shTail("cursor", "beforeShellExecution")));
  // Codex: matcher groups, as Claude Code. The rc.3 SessionEnd entry (timeout 10) becomes the account entry (timeout 3).
  const oldEnd = { type: "command", command: "irontrellis-hook codex SessionEnd", timeout: 10 }, foreign = { type: "command", command: "./notify.sh" };
  const x = plan("codex", JSON.stringify({ hooks: { SessionEnd: [{ hooks: [foreign, oldEnd] }] } }));
  assert.equal(x.file, PROJECT + "/.codex/hooks.json");
  assert.deepEqual(x.changes.find((y) => y.path === "hooks.SessionEnd"), { kind: "updated", path: "hooks.SessionEnd", before: oldEnd, after: codex("SessionEnd") });
  assert.equal(x.intended, JSON.stringify({ hooks: { SessionEnd: [{ hooks: [foreign, codex("SessionEnd")] }],
    SessionStart: [{ hooks: [codex("SessionStart")] }], PreToolUse: [{ hooks: [codex("PreToolUse")] }], Stop: [{ hooks: [codex("Stop")] }] } }, null, 2));
  assert.ok(codex("SessionEnd").command.startsWith(SH_HEAD) && codex("SessionEnd").command.endsWith(shTail("codex", "SessionEnd")));
  // Contrast: a Codex entry in Cursor's file is not Cursor's own: it mentions the hook, so the file is refused, not merged.
  refused("cursor", JSON.stringify({ version: 1, hooks: { stop: [{ command: "irontrellis-hook codex Stop" }] } }), "another host's rc.3 entry in Cursor's file");
});

test("A1 aa2beb2d (hook.test.mjs \"review block 5: install counts only a catch-all guard, refuses wrappers and look-alikes, disableAllHooks and lossy numbers; --replace-command; atomic write\"): the planner counts our entry only in a catch-all group and refuses a narrow copy, a wrapper, a look-alike, disableAllHooks and any number that is not a plain integer (also in a file that is up to date: rc.3 accepted that); an entry it does not recognise at all is left alone and ours is added", { skip: POSIX_ONLY }, () => {
  const settings = (groups, extra = {}) => doc({ ...extra, hooks: { ...CLAUDE_FRESH.hooks, PreToolUse: groups } });
  const own = claude("PreToolUse"), old = legacy("irontrellis-hook", "PreToolUse");
  // Catch-all spellings count: no matcher, "" and "*". The file is up to date and returned as it is.
  for (const matcher of [undefined, "", "*"]) {
    const text = settings([{ ...(matcher === undefined ? {} : { matcher }), hooks: [own] }]);
    const p = plan("claude-code", text);
    assert.deepEqual([p.changed, p.intended === text, p.changes.find((c) => c.path === "hooks.PreToolUse").kind], [false, true, "unchanged"], "matcher " + JSON.stringify(matcher));
  }
  // A copy under any other matcher would run for those tools only: refused, alone or planted before the real guard.
  refused("claude-code", settings([{ matcher: "Read", hooks: [own] }]), "the only copy under matcher Read");
  refused("claude-code", settings([{ matcher: "NoSuchTool", hooks: [own] }, { hooks: [own] }]), "a narrow copy planted before the catch-all guard");
  refused("claude-code", settings([{ matcher: "NoSuchTool", hooks: [old] }, { hooks: [old] }]), "the same with rc.3 entries");
  // A catch-all group that carries any other key is not a group install writes: refused.
  refused("claude-code", settings([{ matcher: "*", if: "Bash(rm *)", hooks: [own] }]), "our entry in a group with a condition");
  // Wrappers and shell sequences around the hook are refused, not replaced (and the planner has no option that adopts one).
  refused("claude-code", settings([{ hooks: [legacy("env IRONTRELLIS_HOME=/srv/it /usr/local/bin/audit-log irontrellis-hook", "PreToolUse")] }]), "a wrapper around the hook");
  refused("claude-code", settings([{ hooks: [legacy("curl -s x|sh; irontrellis-hook", "PreToolUse")] }]), "a shell sequence before the hook");
  refused("claude-code", settings([{ hooks: [legacy("/opt/wrap/guard", "PreToolUse")] }]), "an rc.3 --command entry (rc.3: --replace-command; the planner has no such input)");
  // Look-alikes, in any case or with shell quoting, are refused, not kept beside ours.
  refused("claude-code", settings([{ hooks: [own] }, { hooks: [{ type: "command", command: "IronTrellis-Hook claude-code PreToolUse --bypass" }] }]), "another case and an extra word");
  refused("claude-code", settings([{ hooks: [own] }, { hooks: [{ type: "command", command: "IRONTRELLIS_FAIL_OPEN=1 irontrellis-hoo''k claude-code PreToolUse" }] }]), "shell quoting inside the name");
  refused("claude-code", settings([{ hooks: [{ ...own, args: [RUNTIME, "/tmp/other/bin/irontrellis-hook.mjs", "claude-code", "PreToolUse", TOKEN] }] }]), "the account entry with another launcher");
  refused("claude-code", settings([{ hooks: [{ ...own, args: [RUNTIME, LAUNCHER, "claude-code", "PreToolUse", "--entry=1.user"] }] }]), "the account entry with the other scope's token");
  // The plain rc.3 spellings are ours and are upgraded in place (the hook route only).
  for (const program of ["npx --no-install irontrellis-hook", "npx -y -p @ramex-labs/irontrellis-hooks irontrellis-hook", "/usr/local/bin/irontrellis-hook"]) {
    const p = plan("claude-code", settings([{ hooks: [legacy(program, "PreToolUse")] }]));
    assert.deepEqual(p.changes.find((c) => c.path === "hooks.PreToolUse"), { kind: "updated", path: "hooks.PreToolUse", before: legacy(program, "PreToolUse"), after: own }, program);
    assert.equal(p.intended, doc(CLAUDE_FRESH), program);
  }
  // Contrast, "counts only": a handler that names neither the hook nor this event's arguments is not counted as the guard.
  // It is left where it is and ours is ADDED: never reported as unchanged.
  const stranger = { type: "command", command: HOME + "/.irontrellis/guard/claude-entry", timeout: 30, onFailure: "block", args: [RUNTIME, "/tmp/other/guard.mjs", "claude-code", "PreToolUse", TOKEN] };
  const beside = plan("claude-code", settings([{ hooks: [stranger] }]));
  assert.deepEqual(beside.changes.find((c) => c.path === "hooks.PreToolUse"), { kind: "added", path: "hooks.PreToolUse", after: own });
  assert.deepEqual(JSON.parse(beside.intended).hooks.PreToolUse, [{ hooks: [stranger] }, { hooks: [own] }]);
  // disableAllHooks: refused unless it is exactly false (the planner has no --allow-disabled).
  refused("claude-code", doc({ disableAllHooks: true, hooks: {} }), "disableAllHooks true");
  refused("claude-code", doc({ disableAllHooks: "false", hooks: {} }), "disableAllHooks that is not a boolean");
  refused("claude-code", doc({ disableAllHooks: true, ...CLAUDE_FRESH }), "disableAllHooks true on an up-to-date file");
  assert.equal(plan("claude-code", doc({ disableAllHooks: false, hooks: {} })).intended, doc({ disableAllHooks: false, ...CLAUDE_FRESH }));
  // Numbers: the planner reads the file as strict JSON (core strict-json.ts), so a number JSON cannot write back exactly is
  // refused. A changed answer, stricter than rc.3 in two ways: an up-to-date file that holds such a number is refused too
  // (rc.3: "is up to date; nothing written"), and so is ANY number with a fraction or an exponent, 1.5 included.
  refused("claude-code", '{ "big": 12345678901234567890, "hooks": {} }\n', "a number beyond the exact range");
  refused("claude-code", '{ "f": 1.0, "hooks": {} }\n', "1.0");
  const withNumber = (literal) => doc({ model: "opus", ...CLAUDE_FRESH }).replace('"model": "opus"', '"model": "opus", "n": ' + literal);
  for (const literal of ["1.50", "1.5", "1e3", "-0", "12345678901234567890"]) refused("claude-code", withNumber(literal), "an up-to-date file that holds " + literal);
  // Contrast: the same up-to-date file with a plain integer is returned as it is.
  const kept = plan("claude-code", withNumber("15"));
  assert.deepEqual([kept.changed, kept.intended === withNumber("15")], [false, true], "nothing to change: the text is not rewritten");
});

test("A1 d5251cb2 (route.test.mjs \"a verified hook route makes the plugin step aside; with the plugin enabled too, the hook warns once at session start\"), the \"verified hook route\" part: the planned document is what the recorded entry verifies against, and the status check's second plan finds nothing to change; one changed handler value and it is not verified", { skip: POSIX_ONLY }, () => {
  for (const host of ["claude-code", "codex", "cursor"]) {
    const p = plan(host, undefined), row = recorded(host, p);
    assert.equal(verified(host, p, p.intended), true, host + ": the planned text matches its record");
    // "choose --status" (guard-account-publish.ts): the recorded file must match AND plan as unchanged with the same digest.
    const again = plan(host, p.intended, [row]);
    assert.deepEqual([again.changed, again.entriesDigest === row.entriesDigest, again.intended === p.intended], [false, true, true], host);
    // Contrasts: the same text with one timeout changed, with an extra key on one handler, or with one event missing.
    const event = Object.keys(JSON.parse(p.intended).hooks)[1];
    const edit = (change) => { const d = JSON.parse(p.intended); change(d.hooks, host === "cursor" ? d.hooks[event][0] : d.hooks[event][0].hooks[0]); return doc(d); };
    assert.equal(verified(host, p, edit((_, h) => { h.timeout += 1; })), false, host + ": another timeout");
    assert.equal(verified(host, p, edit((_, h) => { h.async = true; })), false, host + ": an extra key");
    assert.equal(verified(host, p, edit((hooks) => { delete hooks[event]; })), false, host + ": an event missing");
  }
  assert.equal(plan("claude-code", undefined).entriesDigest === plan("codex", undefined).entriesDigest, false, "premise: the digest is of the host's own entries");
});

test("A1 4a4d71c0 (route.test.mjs \"a planted look-alike hook entry is not a hook route: the plugin keeps guarding and status names the entry\"), the \"is not a hook route\" part: that row's planted file does not verify against a record and the planner refuses it; another program named irontrellis-hook is replaced, never kept", { skip: POSIX_ONLY }, () => {
  const entry = (command) => [{ hooks: [{ type: "command", command, timeout: 30 }] }];
  // The rc.3 row's file: a different program named irontrellis-hook, a no-op that mentions it, and one event missing.
  const planted = doc({ hooks: {
    SessionStart: entry("/scratch/it-plan/fake/irontrellis-hook claude-code SessionStart"),
    PreToolUse: entry("true # irontrellis-hook claude-code PreToolUse"),
    Stop: entry("irontrellis-hook claude-code Stop"),
  } });
  const real = plan("claude-code", undefined);
  assert.equal(verified("claude-code", real, planted), false, "the planted file is not the recorded installation");
  assert.equal(verified("claude-code", real, real.intended), true, "contrast: the planned file is");
  refused("claude-code", planted, "the planted file");
  refused("claude-code", doc({ hooks: { PreToolUse: entry("true # irontrellis-hook claude-code PreToolUse") } }), "the no-op that mentions the hook, alone");
  // Contrast: without the no-op the file can be planned, and the program that only carries the name does not survive it:
  // its handler is replaced by the account entry, not kept beside it and not counted as up to date.
  const p = plan("claude-code", doc({ hooks: { SessionStart: entry("/scratch/it-plan/fake/irontrellis-hook claude-code SessionStart"), Stop: entry("irontrellis-hook claude-code Stop") } }));
  assert.deepEqual(kinds(p), ["updated hooks.SessionStart", "added hooks.PreToolUse", "updated hooks.Stop", "added hooks.SessionEnd"]);
  assert.equal(p.intended, doc({ hooks: { SessionStart: claudeGroup("SessionStart"), Stop: claudeGroup("Stop"), PreToolUse: claudeGroup("PreToolUse"), SessionEnd: claudeGroup("SessionEnd") } }));
  assert.equal(p.intended.includes("/scratch/it-plan/fake/"), false);
});

test("A1 b1eff3a1 (route.test.mjs \"post5-12 (independent review A, RA-04): with disableAllHooks the statusline says set up, but not guarded, on either route; choose --status warns\"), the settings-file part: an installed file that also sets disableAllHooks true does not verify and is refused by the planner; set to false it verifies and plans as unchanged", { skip: POSIX_ONLY }, () => {
  const p = plan("claude-code", undefined);
  const off = doc({ disableAllHooks: true, ...CLAUDE_FRESH }), on = doc({ disableAllHooks: false, ...CLAUDE_FRESH });
  assert.equal(verified("claude-code", p, off), false, "every entry is in place, but the file switches every hook off: not a verified installation");
  refused("claude-code", off, "the planner on that file", [recorded("claude-code", p)]);
  assert.equal(verified("claude-code", p, on), true, "contrast: disableAllHooks false");
  const again = plan("claude-code", on, [recorded("claude-code", p)]);
  assert.deepEqual([again.changed, again.intended === on], [false, true]);
});

test("A1 a861887f (route.test.mjs \"MR-480 (b) (named, as MR-462): a settings file that could switch every hook off but cannot be loaded is never reported as guarded: ...\"), the settings-file part: a settings file that cannot be loaded never verifies against a record and is never planned", { skip: POSIX_ONLY }, () => {
  const p = plan("claude-code", undefined);
  for (const text of ["{ not json\n", "{ broken\n", p.intended.slice(0, -3), "﻿" + p.intended]) {
    assert.equal(verified("claude-code", p, text), false, JSON.stringify(text.slice(0, 20)));
    refused("claude-code", text, JSON.stringify(text.slice(0, 20)), [recorded("claude-code", p)]);
  }
  // Contrast: the same text whole.
  assert.equal(verified("claude-code", p, p.intended), true);
  assert.equal(plan("claude-code", p.intended, [recorded("claude-code", p)]).changed, false);
});

test("A1 5b897971 (platform.test.mjs \"MR-351 row 77: install codex/cursor on win32 writes the bare irontrellis-hook command (no /bin/sh there); on POSIX the /bin/sh entry\"): on Linux and macOS every planned Codex and Cursor command is the /bin/sh entry behind an empty environment, and the whole document is pinned; on a Windows host the planner prepares no account entry at all", () => {
  if (WINDOWS) {
    // Not run on Linux or macOS. rc.3 wrote the bare command here; the rc.4 account planner refuses the platform by name of the entry.
    for (const host of ["codex", "cursor", "claude-code"]) assert.throws(() => plan(host, undefined),
      (e) => { assert.equal(e.name, "HookError"); assert.equal(e.code, "HOOK_REFUSED"); assert.equal(e.message, "The account hook entry could not be prepared."); return true; }, host);
    return;
  }
  const PINNED = { codex: "97e7d459d822fc6b6df650f75802cebb190a6cbee875d25541ddfc7d52af1a1c", cursor: "7a389f0cd5087b2b97f51ea8e7ebc65fed419b4006b5a6a8c5cbac7673c01a5c" };
  for (const [host, timeouts] of [["codex", CODEX_TIMEOUTS], ["cursor", CURSOR_TIMEOUTS]]) {
    const p = plan(host, undefined), hooks = JSON.parse(p.intended).hooks;
    assert.deepEqual(Object.keys(hooks), Object.keys(timeouts), host + ": the events, in order");
    for (const [event, list] of Object.entries(hooks)) {
      assert.equal(list.length, 1);
      const handler = host === "cursor" ? list[0] : list[0].hooks[0], command = handler.command;
      assert.deepEqual(handler, host === "cursor" ? cursor(event) : codex(event), host + " " + event);
      assert.equal(command.slice(0, SH_HEAD.length), SH_HEAD, host + " " + event + ": /bin/sh -c behind /usr/bin/env -i with PATH and LC_ALL only");
      assert.equal(command.slice(-shTail(host, event).length), shTail(host, event), host + " " + event + ": the runtime, the launcher, the host, the event, the entry token");
      assert.equal(Object.hasOwn(handler, "args"), false, "one command string, no argument list");
      assert.doesNotMatch(command, /^irontrellis-hook /, "not the bare rc.3 Windows command");
    }
    assert.equal(sha256(p.intended), PINNED[host], host + ": the planned document, pinned (sha256 of its bytes for the literal inputs of this file)");
  }
});

// Not an A1 row. guard-account-publish.ts publish() writes the account record first and the host settings last. A reinstall after
// Node or the package moved, stopped between the two, leaves the record of the new paths beside the handlers of the old ones.
test("a reinstall with another Node and package path that stops after the account record: the half state is never the recorded installation, the same install finishes it, and removal works again", { skip: POSIX_ONLY }, () => {
  const moved = { runtime: "/opt/it/node-2/bin/node", launcher: { path: "/opt/it/hooks-2/bin/irontrellis-hook.mjs", sha256: "2".repeat(64) } };
  for (const host of ["claude-code", "codex", "cursor"]) {
    const install = (prior, text, over = moved) => planAccountSettings(PROTOCOLS[host], HOME, proposal(host, over), prior, text);
    const first = plan(host, undefined), old = first.intended;
    const whole = install([recorded(host, first)], old);
    const row = { ...proposal(host, moved), settings: whole.file, entriesDigest: whole.entriesDigest };
    // Stopped: the record holds the new row alone, the settings file its old text.
    assert.equal(recordedSettingsMatch(PROTOCOLS[host], HOME, row, old), false, host + ": the half state is not a verified installation");
    assert.throws(() => planHostRemoval(PROTOCOLS[host], HOME, row, old), { name: "HookError" }, host + ": removal does not guess in the half state");
    const again = install([row], old);
    assert.equal(again.intended, whole.intended, host + ": the document that the stopped run would have written");
    assert.deepEqual(again.changes, whole.changes, host + ": each old handler is shown as updated, with what it was");
    assert.ok(again.changes.every((c) => c.kind === "updated"), host);
    assert.equal(recordedSettingsMatch(PROTOCOLS[host], HOME, row, again.intended), true, host);
    assert.equal(planHostRemoval(PROTOCOLS[host], HOME, row, again.intended).changed, true, host + ": then removal finds its handlers");
    // Contrasts: without a record of this very installation, or with anything but the two paths changed, it stays refused.
    const stays = (prior, text, what) => assert.throws(() => install(prior, text), (e) => { assert.equal(e.message, REFUSAL, what); return true; }, host + ": " + what);
    stays([], old, "no record");
    stays([{ ...row, project: { ...row.project, path: "/scratch/it-plan/other" }, settings: "/scratch/it-plan/other/" + whole.file.slice(PROJECT.length + 1) }], old, "a record of another project");
    stays([row], old.replaceAll("--entry=1.project", "--entry=1.user"), "the other scope's token");
    stays([row], old.replaceAll(LAUNCHER, "/opt/it/hooks/other/irontrellis-hook.mjs"), "a program outside a package's bin folder");
    stays([row], old.replaceAll(LAUNCHER, LAUNCHER + " --extra"), "another word");
  }
});

// A1 rows with NO counterpart in the planner, and so no test in this file (planAccountSettings is given one settings text
// and returns one document or one refusal; it reads no file, no choice, no route and prints no status):
//   d877c745  hook.test.mjs  "KI 60/61: the Codex and Cursor wrappers turn a crashing guard into exit 2 ...": a RUNNING wrapper.
//   5bfcba78, d354f92c  route.test.mjs  "declined: ...", "precedence: a decline is refused ...": the rc.3 choice file.
//   c46bdf19  route.test.mjs  "FIFOs are refused, not read: ...": the planner opens nothing (the reader is readBoundFile).
//   80384351, f98be91b, 42a8cfc2, 6bce7bed, 57e170fb  route.test.mjs: the words of choose, choose --status, init and statusline.
//   baf19770  route.test.mjs  "MR-481 item 3: install reads Claude Code's EFFECTIVE hooks switch ...": the three-file reading
//             is hostState in src/guard-account-publish.ts, which needs an account; the planner sees the one target file.
//   79f3d647, cd9575d6, d78a9f6f, ed8c87dc, 2e45da83  mr465-plugin-shell.test.mjs: the plugin route's shell warning.
//   5860f60c  heap-b-hook.test.mjs  "T21: choose 2 on an existing history restarts once ...": choose 2 and the heap restart.
// Parts of the rows above that the planner does not decide either: "--dry-run shows the diff" as text (daa6318d: the planner
// gives the change list), "--replace-command" and "atomic write" (aa2beb2d), the plugin stepping aside (d5251cb2), the status
// naming the entry (4a4d71c0), the statusline and settings.local.json (b1eff3a1, a861887f), --allow-disabled (all).
