// MR-460 item 3 (Astra's HIGH at 198c1a28, (c)): the guard failed OPEN on input it could not inspect. configProtection's shell
// reader returned no words for a segment longer than 16,384 characters, and the caller treated the segment as inspected; the
// same cap skipped other tools' long values and rule 1's word-by-word reading; a shell command that was not text was read as
// no command. Each such call is now refused UNCHECKABLE_INPUT (the existing outcome). Forced-win32 arms read the Windows
// spellings; a real-Windows arm runs the Windows long-path case on the Windows hosts; POSIX contrasts pin what stays allowed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { protection, validateConfig } from "../dist/index.js";
import { choiceProtection } from "../dist/route.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const WINDOWS = process.platform === "win32";
const HOOKS_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const DIST_CLI = join(HOOKS_ROOT, "dist", "cli.js");
const PAD = "x".repeat(65_600); // one word longer than the 65,536-character reading limit (MR-461)
const LONG = /^protected: a value in the tool input is longer than 65,536 characters, so IronTrellis cannot check all of what the call touches$/; // the POSIX or the Windows limit (MR-461 guards; pinned in mr461-heredoc-cap.test.mjs)
const NOT_TEXT = /^protected: the shell command \(tool_input\.command\) is not text or a list of strings, so IronTrellis cannot check all of what the call touches$/;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr460-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), bin = join(root, "bin");
  for (const d of [join(project, ".claude"), join(root, "state"), bin]) mkdirSync(d, { recursive: true });
  // A stand-in file, not a copy of Node (about 120 MB a test on Linux, where a copy is not a clone): the guard only needs a file
  // on PATH named node (guarded-paths.ts onPath), never runs it. (MR-461 pre91: the copies loaded test129's disk under the full set.)
  writeFileSync(join(bin, "node"), "#!/bin/sh\n", { mode: 0o755 });
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: bin };
  return { root, project, config, env, call: (tool, input) => protection(config, tool, input, project, env) };
}
const back = (p) => p.replace(/\//g, "\\");

// [label, tool, input(w, spell)]: each was ALLOWED at 198c1a28 (the reader declined, and the call went through unchecked).
const DECLINED = [
  ["Bash: one segment past the cap writing the guard's own dist/cli.js", "Bash", (w, p) => ({ command: `printf '%s' '${PAD}' > ${p(DIST_CLI)}` }), LONG],
  ["Bash: one segment past the cap writing .claude/settings.json", "Bash", (w, p) => ({ command: `printf '%s' '${PAD}' > ${p(join(w.project, ".claude", "settings.json"))}` }), LONG],
  ["Bash: a long command reading the history by a relative path (rule 1)", "Bash", (w) => ({ command: `cat ../state/h.jsonl ${PAD}` }), LONG],
  ["PowerShell: one segment past the cap with Set-Content on dist/cli.js", "PowerShell", (w, p) => ({ command: `Set-Content -Path ${p(DIST_CLI)} -Value '${PAD}'` }), LONG],
  ["MCP move: a long value naming the project folder", "mcp__fs__move_file", (w, p) => ({ source: `${" ".repeat(65_600)}${p(w.project)}`, destination: p(join(w.root, "moved")) }), LONG],
  ["Bash: the command is an object, not text", "Bash", (w) => ({ command: { 0: "rm -rf .claude" } }), NOT_TEXT],
  ["Bash: the command list holds an object", "Bash", (w, p) => ({ command: ["rm", "-rf", { path: p(join(w.project, ".claude")) }] }), NOT_TEXT],
];
// Allowed at 198c1a28 too, refused now by name (the long value is content or a patch body: what it touches is still inspected).
const NAMED = [
  ["apply_patch longer than the cap adding the guard's own dist/cli.js", "apply_patch", (w, p) => ({ command: `*** Begin Patch\n*** Add File: ${p(DIST_CLI)}\n+${PAD}\n*** End Patch` }), /^protected: the installed IronTrellis guard \(the hooks package\)/],
];

for (const [label, tool, input, why] of DECLINED) {
  test(`MR-460 (3) POSIX reading: ${label} is refused UNCHECKABLE_INPUT`, (why !== NOT_TEXT ? withLinuxAccountSkip({ skip: WINDOWS ? "POSIX reading (the Windows arm is below)" : false }) : { skip: WINDOWS ? "POSIX reading (the Windows arm is below)" : false }), (t) => {
    const w = world(t);
    const p = w.call(tool, input(w, (x) => x));
    assert.equal(p?.code, "UNCHECKABLE_INPUT", `${label}: ${JSON.stringify(p)?.slice(0, 300)}`);
    assert.match(p.reason, why);
  });
  test(`MR-460 (3) forced win32: ${label}, Windows spelling, is refused UNCHECKABLE_INPUT`, { skip: why !== NOT_TEXT && FORCED_WIN32_SKIP }, async (t) => {
    const w = world(t);
    await asPlatform("win32", () => {
      const p = w.call(tool, input(w, back));
      assert.equal(p?.code, "UNCHECKABLE_INPUT", `${label}: ${JSON.stringify(p)?.slice(0, 300)}`);
      assert.match(p.reason, why);
    });
  });
}

for (const [label, tool, input, why] of NAMED) {
  test(`MR-460 (3): ${label} is refused by name (POSIX and forced win32)`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const w = world(t);
    if (!WINDOWS) { const p = w.call(tool, input(w, (x) => x)); assert.equal(p?.code, "PROTECTED_PATH", JSON.stringify(p)?.slice(0, 300)); assert.match(p.reason, why); }
    await t.test(FORCED_WIN32_ARM, { skip: FORCED_WIN32_SKIP }, () => asPlatform("win32", () => { const p = w.call(tool, input(w, back)); assert.equal(p?.code, "PROTECTED_PATH", JSON.stringify(p)?.slice(0, 300)); assert.match(p.reason, why); }));
  });
}

test("MR-460 (3) contrasts: a long value that is content is not refused for its length; the path beside it is still checked", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const w = world(t);
  for (const spell of [(x) => x, back]) {
    const run = () => {
      assert.equal(w.call("mcp__fs__write_file", { path: spell(join(w.project, "notes.txt")), content: PAD }), undefined, "an MCP write of long content to an ordinary file");
      assert.match(w.call("mcp__fs__write_file", { path: spell(join(w.project, ".claude", "settings.json")), content: PAD })?.reason ?? "", /Claude Code's configuration/, "the path beside long content is still checked");
      assert.equal(w.call("apply_patch", { command: `*** Begin Patch\n*** Add File: ${spell(join(w.project, "big.txt"))}\n+${PAD}\n*** End Patch` }), undefined, "a long patch adding an ordinary file");
      assert.equal(w.call("mcp__fs__write_file", { path: spell(join(w.project, "notes.txt")), note: PAD })?.code, "UNCHECKABLE_INPUT", "a long value under any other key is still refused");
    };
    if (spell === back) await t.test(FORCED_WIN32_ARM, { skip: FORCED_WIN32_SKIP }, () => asPlatform("win32", run)); else if (!WINDOWS) run();
  }
});

test("apply_patch: each file line of a patch is checked (add, update, delete, move to; short and long patches; spacing and line ends)", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t);
  for (const ends of [["\n"], ["\r\n"], ["\n", "\r\n"], ["\r\n", "\n"]]) for (const pad of ["x", PAD]) for (const space of ["", " ", "\t", " \t "]) {
    const patch = (...lines) => w.call("apply_patch", { command: ["*** Begin Patch", "*** Add File: big.txt", "+" + pad, ...lines, "*** End Patch"].map((line, i) => line + ends[i % ends.length]).join("") })?.code;
    for (const file of ["../state/h.jsonl", "irontrellis-hook.json", ".claude/settings.json", DIST_CLI]) {
      const what = JSON.stringify([ends, pad.length, space, file]);
      for (const kind of ["Add", "Update", "Delete"]) assert.equal(patch(space + "*** " + kind + " File: " + file), "PROTECTED_PATH", kind + " " + what);
      assert.equal(patch("*** Update File: a.txt", space + "*** Move to: " + file), "PROTECTED_PATH", "Move " + what);
    }
    assert.equal(patch(space + "*** Update File: notes.txt", space + "*** Move to: other.txt", "@@", "+x", space + "*** Delete File: old.txt"), undefined, "ordinary files");
  }
});

test("apply_patch: a file name is checked as it stands in the patch, whatever white space it holds; ordinary files with the same names stay allowed (short and long patches)", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t), spaces = [" ", "\t", "\v", "\f", "\r", "\x85", "\xa0", "\u1680", "\u2003", "\u2028", "\u2029", "\u202f", "\u3000", "\ufeff"];
  const shapes = [(space, file) => "a" + space + "b/../" + file, (space, file) => "a" + space + "/../" + file, (space, file) => space + "/../" + file, (space, file) => file + space];
  for (const pad of ["x", PAD]) for (const space of spaces) for (const [i, shape] of shapes.entries()) {
    const patch = (...lines) => w.call("apply_patch", { command: ["*** Begin Patch", "*** Add File: big.txt", "+" + pad, ...lines, "*** End Patch"].join("\n") })?.code;
    for (const file of ["../state/h.jsonl", "irontrellis-hook.json", ".claude/settings.json", relative(w.project, DIST_CLI)]) {
      const name = shape(space, file), what = JSON.stringify([pad.length, i, space, file]);
      for (const kind of ["Add", "Update", "Delete"]) assert.equal(patch("*** " + kind + " File: " + name), "PROTECTED_PATH", kind + " " + what);
      assert.equal(patch("*** Update File: a.txt", "*** Move to: " + name), "PROTECTED_PATH", "Move " + what);
    }
    assert.equal(patch("*** Update File: " + shape(space, "notes.txt"), "*** Move to: " + shape(space, "docs/other.txt"), "@@", "+x"), undefined, "ordinary files " + JSON.stringify([pad.length, i, space]));
  }
});

test("MR-460 (3): a shell tool with no command at all has its other strings checked (Monitor naming .claude/settings.json)", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const w = world(t);
  const input = { url: "wss://example.invalid/feed", file: join(w.project, ".claude", "settings.json") };
  const posix = w.call("Monitor", input);
  assert.equal(posix?.code, "PROTECTED_PATH", JSON.stringify(posix));
  assert.match(posix.reason, /^protected: Claude Code's configuration \(\.claude\//);
  await t.test(FORCED_WIN32_ARM, { skip: FORCED_WIN32_SKIP }, () => asPlatform("win32", () => {
    const win = w.call("Monitor", { ...input, file: back(input.file) });
    assert.equal(win?.code, "PROTECTED_PATH", JSON.stringify(win));
  }));
});

test("a shell input that holds both command and cmd has both checked, in either order", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const w = world(t);
  for (const [bad, code] of [["rm -rf .claude", "PROTECTED_PATH"], ["irontrellis grant g1", "PROTECTED_COMMAND"]]) for (const other of ["", "ls"]) {
    assert.equal(w.call("Bash", { command: other, cmd: bad })?.code, code, "cmd: " + bad);
    assert.equal(w.call("Bash", { command: bad, cmd: other })?.code, code, "command: " + bad);
  }
  assert.equal(w.call("Bash", { command: "ls", cmd: "git status" }), undefined);
});

test("the check without a configuration reads a shell input the same way: both fields in either order, and a command that is not text is refused", (t) => {
  const w = world(t), env = { IRONTRELLIS_HOME: join(w.root, "state") }, said = (input) => choiceProtection(env, "Bash", input, w.project), own = "irontrellis-hook choose 1";
  for (const input of [{ command: own }, { cmd: own }, { command: own, cmd: "ls" }, { command: "ls", cmd: own }, { command: "", cmd: own }]) assert.match(said(input) ?? "", /^Only you can approve the plugin\.|^installation policy: only you, the human operator, may /, JSON.stringify(input));
  for (const input of [{ command: { 0: own } }, { command: ["ls", { path: "x" }] }, { command: "ls", cmd: 7 }]) assert.match(said(input) ?? "", /^the shell command .* is not text or a list of strings, .*\(UNCHECKABLE_INPUT\)$/, JSON.stringify(input));
  for (const input of [{}, { command: "" }, { command: "ls", cmd: "git status" }, { command: ["ls", "-la"] }]) assert.equal(said(input), undefined, JSON.stringify(input));
});

test("MR-460 (3) forced win32: a path word between 4,097 and 32,767 characters is checked (a Windows long path reaches the guard's dist/cli.js)", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  const dir = back(join(HOOKS_ROOT, "dist"));
  const long = `${dir}${"\\.".repeat(2600)}\\cli.js`; // 5,200+ characters; Windows reads each \. as "this folder"
  assert.ok(long.length > 4096 && long.length < 32_767);
  await asPlatform("win32", () => {
    const p = w.call("Bash", { command: `echo x > ${long}` });
    assert.equal(p?.code, "PROTECTED_PATH", JSON.stringify(p)?.slice(0, 300));
    assert.match(p.reason, /the installed IronTrellis guard \(the hooks package\)/);
  });
});

test("MR-460 (3) POSIX contrast: a word longer than 4,096 characters names no file (ENAMETOOLONG), so it is not a path to check", withLinuxAccountSkip({ skip: WINDOWS ? "POSIX contrast" : false }), (t) => {
  const w = world(t);
  const long = `${w.root}${"/.".repeat(2100)}/probe.txt`;
  assert.throws(() => writeFileSync(long, "x"), (e) => e.code === "ENAMETOOLONG", "the OS refuses the path itself");
  assert.equal(w.call("Bash", { command: `echo x > ${long}` }), undefined, "nothing to refuse: no file can be written through it");
});

test("MR-460 (3) contrasts: inspected calls stay as before (a long value under the cap; a long value for a tool that names no file)", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const w = world(t);
  const under = "y".repeat(16_000);
  assert.equal(w.call("Bash", { command: `printf '%s' '${under}' > ${join(w.project, "notes.txt")}` }), undefined, "16,000 characters: read word by word, nothing protected");
  assert.match(w.call("Bash", { command: `printf '%s' '${under}' > ${DIST_CLI}` })?.reason ?? "", /the installed IronTrellis guard/, "under the cap the protected write is still refused by name");
  assert.equal(w.call("Agent", { prompt: PAD + " see notes.txt" }), undefined, "a long subagent prompt names no file the tool acts on (NO_PATH_TOOLS): checked as written, not refused");
  assert.equal(w.call("TodoWrite", { todos: [{ content: PAD, status: "pending" }] }), undefined);
  assert.equal(w.call("Bash", { command: ["ls", "-la"] }), undefined, "a list of strings is a command");
  await t.test(FORCED_WIN32_ARM, { skip: FORCED_WIN32_SKIP }, () => asPlatform("win32", () => {
    assert.equal(w.call("PowerShell", { command: `Set-Content -Path ${back(join(w.project, "notes.txt"))} -Value '${under}'` }), undefined);
  }));
});

test("MR-460 (3) real Windows: a long-path write to the guard's dist\\cli.js (\\.\\ segments past 4,096 characters) is refused", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, (t) => {
  const w = world(t);
  const long = `${join(HOOKS_ROOT, "dist")}${"\\.".repeat(2600)}\\cli.js`;
  const p = w.call("PowerShell", { command: `Set-Content -Path ${long} -Value x` });
  assert.equal(p?.code, "PROTECTED_PATH", JSON.stringify(p)?.slice(0, 300));
  const q = w.call("Bash", { command: `printf '%s' '${PAD}' > ${DIST_CLI}` });
  assert.equal(q?.code, "UNCHECKABLE_INPUT", JSON.stringify(q)?.slice(0, 300));
});
