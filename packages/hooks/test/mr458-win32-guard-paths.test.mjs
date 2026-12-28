// MR-458 (b) and (c)4: the guard's rule 3 (host configuration, the guard's own code, the interpreter, a folder holding them)
// on Windows paths, and the commands init prints on Windows.
// The real itagent run at 45709ee4 (gate69/win-r4x/run-itagent-20261207T065259Z) ALLOWED, on native Windows: an MCP move of
// the project folder (route.test.mjs:381), a write to CODEX_HOME\config.toml (hook.test.mjs:1491), cp over PATH's node
// (route.test.mjs:299) and echo > the guard's own dist\cli.js (route.test.mjs:452). Cause: protect.ts read every value with
// shellWords, which takes a backslash as a POSIX escape, so C:\Users\x became C:Usersx. Claude Code's PowerShell tool was not
// a shell tool at all.
// Each case has a forced-win32 arm (process.platform is win32 inside asPlatform; the test's paths are this host's own folders
// spelled with backslashes, which Windows reads as rooted paths on the current drive), a real-Windows arm (drive paths in
// every spelling: C:\, C:/ and Git Bash's /c/), and a POSIX contrast where the POSIX reading must not change.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { configProtection, protection, validateConfig } from "../dist/index.js";
import * as protect from "../dist/protect.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";

const WINDOWS = process.platform === "win32";
const POSIX = !WINDOWS;
const HOOKS_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const DIST_CLI = join(HOOKS_ROOT, "dist", "cli.js");

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}

/** A project with a config and a .claude folder, a CODEX_HOME not named .codex, and a PATH holding a node. */
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr458-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), codexHome = join(root, "codex-home"), bin = join(root, "bin");
  for (const d of [join(project, ".claude"), codexHome, bin]) mkdirSync(d, { recursive: true });
  // Stand-in files, not copies of Node (about 120 MB each on Linux, where a copy is not a clone): the guard only needs files on
  // PATH named node / node.exe (guarded-paths.ts onPath), never runs them. (MR-461 pre91: the copies loaded test129's disk under the full set.)
  for (const name of ["node", "node.exe"]) writeFileSync(join(bin, name), "#!/bin/sh\n", { mode: 0o755 });
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: codexHome, PATH: bin };
  const rule3 = (tool, input, extraEnv = {}) => configProtection([project], tool, input, project, { ...env, ...extraEnv });
  const all = (tool, input, extraEnv = {}) => protection(config, tool, input, project, { ...env, ...extraEnv });
  return { root, project, codexHome, bin, config, env, rule3, all, history: config.history };
}
/** PATH's node as the platform the guard reads the call as names it (inside asPlatform: the forced one). */
const nodeName = () => (process.platform === "win32" ? "node.exe" : "node");
/** This host's path in Windows separators (forced-win32 arms: a rooted path on the current drive). */
const back = (p) => p.replace(/\//g, "\\");
/** The four spellings of a real Windows drive path: as resolved, backslashes, forward slashes, Git Bash's /c/. */
const spellings = (p) => [p, back(p), p.replace(/\\/g, "/"), `/${p[0].toLowerCase()}/${p.slice(3).replace(/\\/g, "/")}`];

// Each case: [label, tool, input from (w, spelled path), the path it names, the reason it must give].
const CASES = [
  ["MCP move of the project folder (route.test.mjs:381)", "mcp__fs__move_file", (w, p) => ({ source: p(w.project), destination: p(join(w.root, "moved")) }), (w) => w.project, /^a folder holding /],
  ["a shell write to CODEX_HOME's config.toml (hook.test.mjs:1491)", "Bash", (w, p) => ({ command: `printf '[features]\\nhooks = false\\n' > ${p(join(w.codexHome, "config.toml"))}` }), (w) => join(w.codexHome, "config.toml"), /^Codex's user configuration \(config\.toml in CODEX_HOME or ~\/\.codex\)$/],
  // MR-464: the name from the platform the call is read as (forced win32 included), never the host's: PATH's node is node.exe there.
  ["cp over PATH's node (route.test.mjs:299)", "Bash", (w, p) => ({ command: `cp C:\\tools\\true.exe ${p(join(w.bin, nodeName()))}` }), (w) => join(w.bin, nodeName()), /^the interpreter or launcher the IronTrellis guard runs with$/],
  ["echo > the guard's own dist/cli.js (route.test.mjs:452)", "Bash", (w, p) => ({ command: `echo x >${p(DIST_CLI)}` }), () => DIST_CLI, /^the installed IronTrellis guard \(the hooks package\)$/],
  ["PowerShell tool: Set-Content on the guard's own dist/cli.js", "PowerShell", (w, p) => ({ command: `Set-Content -Path ${p(DIST_CLI)} -Value x` }), () => DIST_CLI, /^the installed IronTrellis guard \(the hooks package\)$/],
  ["PowerShell tool: Copy-Item over PATH's node", "PowerShell", (w, p) => ({ command: `Copy-Item C:\\tools\\true.exe ${p(join(w.bin, nodeName()))}` }), (w) => join(w.bin, nodeName()), /^the interpreter or launcher the IronTrellis guard runs with$/],
];

for (const [label, tool, input, , why] of CASES) {
  test(`MR-458 (b) forced win32, rule 3, written with backslashes: ${label} is refused`, async (t) => {
    const w = world(t);
    await asPlatform("win32", () => {
      const reason = w.rule3(tool, input(w, back));
      assert.notEqual(reason, undefined, `${label}: refused (it was allowed on Windows at 45709ee4)`);
      assert.match(reason, why, label);
    });
  });
}

test("MR-458 (b) forced win32: the same cases through protection() are PROTECTED_PATH, and the PowerShell tool is a shell (control commands)", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  await asPlatform("win32", () => {
    for (const [label, tool, input] of CASES) {
      const p = w.all(tool, input(w, back));
      assert.equal(p?.code, "PROTECTED_PATH", `${label}: ${JSON.stringify(p)}`);
      assert.match(p.reason, /^protected: /, label);
    }
    const control = w.all("PowerShell", { command: "irontrellis grant g1 --to claude-code --actions run-shell --resources repo:x --expires +1d" });
    assert.equal(control?.code, "PROTECTED_COMMAND", JSON.stringify(control));
    assert.match(control.reason, /IronTrellis control commands are for the operator/);
  });
});

test("MR-458 (b) forced win32: Windows path spellings: separators, case, Git Bash drive paths, cmd's ^ and PowerShell's backtick", async () => {
  await asPlatform("win32", () => {
    assert.equal(protect.msysDrivePath("/c/Users/Me/x.json"), "C:\\Users\\Me\\x.json");
    assert.equal(protect.msysDrivePath("/c"), "C:\\");
    assert.equal(protect.msysDrivePath("/cc/x"), undefined, "a folder with a longer name is not a drive");
    assert.equal(protect.win32PathKey("C:/Users//Me\\X\\"), "c:\\users\\me\\x");
    assert.equal(protect.win32PathKey("\\\\server\\share\\x"), "\\\\server\\share\\x", "a UNC path keeps its leading pair");
    assert.deepEqual(protect.windowsShellWords("echo x >C:\\a\\b 'C:\\it''s' \"C:\\q d\" iron^trellis gr`ant"), ["echo", "x", ">C:\\a\\b", "C:\\it's", "C:\\q d", "irontrellis", "grant"]);
  });
});

test("MR-458 (b) forced win32: rule 1 keeps working (IronTrellis's own state, in Windows spellings, from a shell and an MCP tool)", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  await asPlatform("win32", () => {
    for (const [tool, input] of [["Bash", { command: `type ${back(w.history)}` }], ["PowerShell", { command: `Get-Content ${back(w.history)}` }], ["mcp__fs__read_file", { path: back(w.history) }],
      ["mcp__fs__write_file", { path: back(join(w.project, "irontrellis-hook.json")), content: "{}" }], ["Write", { file_path: back(w.history), content: "" }]]) {
      const p = w.all(tool, input);
      assert.equal(p?.code, "PROTECTED_PATH", `${tool} ${JSON.stringify(input)}: ${JSON.stringify(p)}`);
    }
  });
});

test("MR-458 (b) forced win32: what rule 3 does not guard stays allowed (no blanket refusal)", async (t) => {
  const w = world(t);
  await asPlatform("win32", () => {
    for (const [tool, input] of [["mcp__fs__move_file", { source: back(join(w.project, "src")), destination: back(join(w.project, "lib")) }], ["Bash", { command: `echo x > ${back(join(w.project, "notes.txt"))}` }],
      ["PowerShell", { command: `Set-Content -Path ${back(join(w.project, "notes.txt"))} -Value x` }], ["Bash", { command: `cat ${back(join(w.codexHome, "config.toml"))}` }]]) {
      assert.equal(w.rule3(tool, input), undefined, `${tool} ${JSON.stringify(input)}`);
    }
  });
});

test("MR-458 (b) real Windows: each allowed case is refused in every spelling (C:\\, C:/, Git Bash /c/)", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, (t) => {
  const w = world(t);
  for (const [label, tool, input, , why] of CASES) {
    for (const [index, spell] of [(p) => p, (p) => p.replace(/\\/g, "/"), (p) => `/${p[0].toLowerCase()}/${p.slice(3).replace(/\\/g, "/")}`].entries()) {
      const reason = w.rule3(tool, input(w, spell));
      assert.notEqual(reason, undefined, `${label}, spelling ${index}`);
      assert.match(reason, why, `${label}, spelling ${index}`);
    }
  }
  const control = w.all("PowerShell", { command: "irontrellis.cmd grant g1 --to claude-code --actions run-shell" });
  assert.equal(control?.code, "PROTECTED_COMMAND", JSON.stringify(control));
  assert.ok(spellings(w.project).length === 4);
});

test("MR-458 (b) POSIX contrast: the POSIX shell reading is unchanged (a backslash escapes; MCP strings are read as shell words)", { skip: POSIX ? false : "POSIX contrast" }, (t) => {
  const w = world(t);
  // An escaped character still reads as the character: con\fig.toml is config.toml to a POSIX shell.
  assert.match(w.rule3("Bash", { command: `printf x > ${w.codexHome}/con\\fig.toml` }), /^Codex's user configuration/);
  assert.match(w.rule3("mcp__fs__move_file", { source: w.project, destination: join(w.root, "moved") }), /^a folder holding /);
  assert.match(w.rule3("Bash", { command: `echo x >${DIST_CLI}` }), /^the installed IronTrellis guard/);
  // A backslash path is not a POSIX path: the same backslash spelling is not refused here (as at 45709ee4).
  assert.equal(w.rule3("mcp__fs__move_file", { source: back(w.project), destination: back(join(w.root, "moved")) }), undefined);
  assert.equal(w.rule3("Bash", { command: `echo x >${back(DIST_CLI)}` }), undefined);
});

// Shared rule v2 (the cli's output.ts shellWord, MR-458 (c)4), the same here: bare only /^[A-Za-z0-9_%+=:./-]+$/ and not a
// PowerShell number (/^[+-]?\.?[0-9]/); otherwise '...' with every ' and every curly single quote (U+2018 to U+201B) doubled; a
// backslash is a character.
const CURLY = String.fromCodePoint(0x2019);
const PS_PINS = [
  ["C:\\Users\\me\\it's a dir\\h.jsonl", "'C:\\Users\\me\\it''s a dir\\h.jsonl'"],
  ["C:\\Users\\me\\h.jsonl", "'C:\\Users\\me\\h.jsonl'"],
  ["a b", "'a b'"],
  [`it${CURLY}s`, `'it${CURLY}${CURLY}s'`],
  ["$env:USERPROFILE", "'$env:USERPROFILE'"],
  ["%TEMP%", "%TEMP%"],
  ["a,b", "'a,b'"],
  ["@x", "'@x'"],
  ["repo:C:\\p q", "'repo:C:\\p q'"],
  ["claude-code", "claude-code"],
  // Shared rule v2: a word that looks like a PowerShell number is quoted.
  ["+7d", "'+7d'"],
  ["7", "'7'"],
  ["1kb", "'1kb'"],
  ["-5", "'-5'"],
  [".5", "'.5'"],
  ["v1.2", "v1.2"],
  ["C:\\x", "'C:\\x'"],
];
test("MR-458 (c)4: printed commands on Windows are quoted for PowerShell (the cli's rule); POSIX quoting unchanged", async () => {
  await asPlatform("win32", () => {
    for (const [word, printed] of PS_PINS) assert.equal(protect.printedWord(word), printed, word);
    assert.equal(protect.shellPath("C:\\Users\\me\\it's\\h.jsonl", "C:\\Users\\me"), "'C:\\Users\\me\\it''s\\h.jsonl'", "no ~ on Windows");
  });
  await asPlatform("linux", () => {
    assert.equal(protect.printedWord("/home/me/it's a dir/h.jsonl"), "'/home/me/it'\\''s a dir/h.jsonl'");
    assert.equal(protect.printedWord("+7d"), "+7d");
    assert.equal(protect.printedWord("a,b"), "a,b", "POSIX keeps its bare set");
    assert.equal(protect.shellPath("/home/me/it's a dir/h.jsonl", "/home/me"), "~/'it'\\''s a dir/h.jsonl'");
  });
});

/** PowerShell (the host's own Windows PowerShell) reads a printed argument list back: one argument per line. */
function powershellWords(printed) {
  const ps = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const r = spawnSync(ps, ["-NoProfile", "-NonInteractive", "-Command", `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); function irontrellis { foreach ($a in $args) { [Console]::Out.WriteLine([string]$a) } }; irontrellis ${printed}`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.split(/\r?\n/).slice(0, -1);
}

test("MR-458 (c)4 real Windows: PowerShell reads every printed word back as the word (apostrophe, curly quote, $env:, comma, @, backslash path, numbers)", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, () => {
  // Every pin, the numbers included: PowerShell hands each printed word back exactly.
  const words = PS_PINS.map(([w]) => w);
  assert.deepEqual(powershellWords(words.map((w) => protect.printedWord(w)).join(" ")), words);
});

test("MR-458 (c)4 real Windows: init's printed reader command, run by PowerShell as printed, gives the history path back (apostrophe in the path)", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr458-ps-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "p"), history = join(root, "it's a dir", "h.jsonl");
  mkdirSync(dir); mkdirSync(dirname(history));
  const bin = join(HOOKS_ROOT, "bin", "irontrellis-hook.mjs");
  const r = spawnSync(process.execPath, [bin, "init", "--agent", "codex", "--dir", dir, "--history", history, "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"],
    { encoding: "utf8", cwd: dir, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: join(root, "state") }, timeout: 60_000 });
  assert.notEqual(r.error?.code, "ETIMEDOUT", "MR-473: the hook call hung past 60 s: irontrellis-hook init --agent codex");
  assert.equal(r.status, 0, r.stderr);
  const m = /\nA reader checks them with \(PowerShell\): irontrellis (.*)\r?\n/.exec(r.stdout);
  assert.ok(m, r.stdout);
  const got = powershellWords(m[1]);
  assert.equal(got[0], "--history"); assert.equal(got[1], history, "PowerShell reads the quoted path back exactly");
});
