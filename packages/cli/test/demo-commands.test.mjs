// The follow-up commands `irontrellis demo` prints must run, as printed, in the shell the demo was
// launched from: a source build (`node packages/cli/bin/irontrellis.mjs demo`), npx, or an
// `irontrellis` on PATH. Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { expectedWord, runPrinted } from "./support/printed-command.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const here = fileURLToPath(new URL(".", import.meta.url));
const PKG = resolve(here, "..");
const BIN = join(PKG, "bin", "irontrellis.mjs");
assert.ok(existsSync(join(PKG, "dist", "demo.js")), "build the package first: pnpm build");
const { invocation, replayCommands } = await import("../dist/demo.js");
const { VERSION } = await import("../dist/cli.js");

const tempDir = (t, prefix = "irontrellis-demo-cmds-") => {
  const dir = tracked(mkdtempSync(join(tmpdir(), prefix)));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
/** process.env without what a package manager adds (the suite itself runs under `pnpm test`). */
const plainEnv = (extra = {}) => {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^(npm_|pnpm_|PNPM_|IRONTRELLIS_)/i.test(k) && k !== "INIT_CWD") env[k] = v;
  // NODE_OPTIONS keeps the checkout condition. Pass its runner marker through to the same children.
  if (process.env.IRONTRELLIS_TEST_RUN !== undefined) env.IRONTRELLIS_TEST_RUN = process.env.IRONTRELLIS_TEST_RUN;
  // MR-464 (the suite guard): the CLI's per-user folder stays this file's own (isolateHome below), named here as well as by HOME.
  return { ...env, NO_COLOR: "1", IRONTRELLIS_HOME: process.env.IRONTRELLIS_HOME, ...extra };
};
/** The demo, human output, launched as the README's source build does; returns the printed follow-up lines. */
const demoLines = (dir, { cwd = PKG, env = plainEnv(), argv1 = BIN } = {}) => {
  const r = spawnSyncBounded(process.execPath, [argv1, "demo", "--dir", dir], { encoding: "utf8", cwd, env }, 120_000);
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trimEnd().split("\n");
  const at = lines.indexOf("Ask it yourself:");
  assert.ok(at > 0, r.stdout);
  return lines.slice(at + 1).map((l) => l.trim());
};
/** Run a printed line as a reader pasting it would: /bin/sh, or on Windows PowerShell (MR-464; support/printed-command.mjs), with
 * this node first on the PATH for a printed `node …`. */
const withNode = (env) => { const key = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH"; return { ...env, [key]: dirname(process.execPath) + delimiter + (env[key] ?? "") }; };
const sh = (line, { cwd, env = plainEnv(), define }) => runPrinted(line, { cwd, env: process.platform === "win32" ? withNode(env) : env, define });
/** MR-464: a relative bin path as printed: `/` on POSIX; on Windows the separators are \\ and the word is PowerShell-quoted. */
const nodeOf = (p) => "node " + expectedWord(p);

// ------------------------------------------------------------------ the prefix, by launch

test("demo prefix: a source build prints `node <bin>`, relative to the working directory when inside it", () => {
  const root = resolve(PKG, "..", "..");
  assert.equal(invocation({ bin: BIN, argv1: BIN, env: plainEnv({ PATH: "" }), cwd: root }), nodeOf(join("packages", "cli", "bin", "irontrellis.mjs")));
  assert.equal(invocation({ bin: BIN, argv1: BIN, env: plainEnv({ PATH: "" }), cwd: PKG }), nodeOf(join("bin", "irontrellis.mjs")));
  // Outside the working directory: the absolute path.
  assert.equal(invocation({ bin: BIN, argv1: BIN, env: plainEnv({ PATH: "" }), cwd: tmpdir() }), nodeOf(BIN));
  // argv[1] given as a relative path still names this bin.
  assert.equal(invocation({ bin: BIN, argv1: relative(root, BIN), env: plainEnv({ PATH: "" }), cwd: root }), nodeOf(join("packages", "cli", "bin", "irontrellis.mjs")));
  // When argv[1] is some other script (the CLI embedded in-process), the package's own bin is printed.
  assert.equal(invocation({ bin: BIN, argv1: join(here, "demo-commands.test.mjs"), env: plainEnv({ PATH: "" }), cwd: root }), nodeOf(join("packages", "cli", "bin", "irontrellis.mjs")));
});

test("demo prefix: npx prints `npx irontrellis@<this version>`; pnpm exec, which also sets npm_command=exec, does not", () => {
  const npxEnv = plainEnv({ npm_command: "exec", npm_lifecycle_event: "npx", npm_config_user_agent: "npm/10.9.9 node/v22.23.4 linux x64 workspaces/false" });
  assert.equal(invocation({ bin: BIN, argv1: BIN, env: npxEnv, cwd: PKG }), `npx irontrellis@${VERSION}`);
  // The package in npm's exec cache, whatever the environment says.
  const cached = "/home/u/.npm/_npx/84f7c0b08783edb7/node_modules/irontrellis/bin/irontrellis.mjs";
  assert.equal(invocation({ bin: cached, argv1: "/home/u/.npm/_npx/84f7c0b08783edb7/node_modules/.bin/irontrellis", env: plainEnv(), cwd: "/home/u" }), `npx irontrellis@${VERSION}`);
  const pnpmExec = plainEnv({ npm_command: "exec", npm_config_user_agent: "pnpm/11.19.0 npm/? node/? linux x64" });
  assert.equal(invocation({ bin: BIN, argv1: BIN, env: pnpmExec, cwd: PKG }), nodeOf(join("bin", "irontrellis.mjs")));
});

test("demo prefix: bare `irontrellis` only when the first one on PATH is this CLI and no package manager put it there", (t) => {
  const dir = tempDir(t);
  const mine = join(dir, "mine"), other = join(dir, "other");
  mkdirSync(mine); mkdirSync(other);
  // MR-464: a standard Windows account may not make a symbolic link (EPERM: no SeCreateSymbolicLinkPrivilege), and a link is the
  // only way to stand in for a global install that points at this bin. There the positive case is asserted unreachable (premise);
  // the three negative cases below need no link and run everywhere. Accounts that may link (Linux, macOS, an administrator) run it.
  let linked = true;
  try { symlinkSync(BIN, join(mine, "irontrellis")); } catch (error) {
    assert.deepEqual([process.platform, error.code], ["win32", "EPERM"], "only a Windows account without the link privilege cannot link: " + error.message);
    linked = false;
  }
  writeFileSync(join(other, "irontrellis"), "#!/bin/sh\nexit 1\n");
  chmodSync(join(other, "irontrellis"), 0o755);
  const at = (PATH, extra = {}) => invocation({ bin: BIN, argv1: join(mine, "irontrellis"), env: plainEnv({ PATH, ...extra }), cwd: dir });
  if (linked) assert.equal(at([mine, "/usr/bin"].join(delimiter)), "irontrellis", "a global install");
  else assert.match(at([mine, "/usr/bin"].join(delimiter)), /^node /, "no link: nothing named irontrellis on PATH is this CLI");
  assert.match(at([other, mine].join(delimiter)), /^node /, "the shell would run a different irontrellis first");
  assert.match(at("/usr/bin"), /^node /, "not on PATH");
  assert.match(at(mine, { npm_lifecycle_event: "demo", npm_command: "run-script" }), /^node /, "npm run puts node_modules/.bin on PATH for that run only");
});

test("demo prefix: a bin path with a space or a quote is shell-quoted", (t) => {
  const dir = join(tempDir(t), "it's a dir");
  mkdirSync(join(dir, "bin"), { recursive: true });
  const bin = join(dir, "bin", "irontrellis.mjs");
  writeFileSync(bin, "");
  assert.equal(invocation({ bin, argv1: bin, env: plainEnv({ PATH: "" }), cwd: PKG }), nodeOf(bin));
  assert.ok(nodeOf(bin).startsWith("node '"), "the quote and the space make the word quoted on every platform");
  assert.equal(invocation({ bin, argv1: bin, env: plainEnv({ PATH: "" }), cwd: dir }), nodeOf(join("bin", "irontrellis.mjs")));
});

test("demo commands: the history path is shell-quoted only when it needs it", () => {
  assert.equal(replayCommands("/tmp/irontrellis-demo-x/history.jsonl", "irontrellis")[0], "irontrellis --history /tmp/irontrellis-demo-x/history.jsonl verify");
  const spaced = replayCommands("/tmp/my demo/history.jsonl", "npx irontrellis@1.2.3");
  assert.equal(spaced.length, 8);
  for (const line of spaced) assert.ok(line.startsWith("npx irontrellis@1.2.3 --history '/tmp/my demo/history.jsonl' "), line);
  // MR-458 (c)4: the word is quoted for the shell it is pasted into: POSIX '\'' for a quote; on Windows PowerShell's '' (doubled).
  assert.equal(replayCommands("/tmp/it's/history.jsonl", "irontrellis")[0], process.platform === "win32"
    ? "irontrellis --history '/tmp/it''s/history.jsonl' verify" : "irontrellis --history '/tmp/it'\\''s/history.jsonl' verify");
  assert.equal(replayCommands("/tmp/$HOME `x`/h.jsonl", "irontrellis")[0], "irontrellis --history '/tmp/$HOME `x`/h.jsonl' verify");
});

// ------------------------------------------------------------------ end to end, through a shell

test("demo, source build, temp path with a space: every printed command runs as printed in /bin/sh", (t) => {
  const root = resolve(PKG, "..", "..");
  const dir = join(tempDir(t), "demo with space");
  const lines = demoLines(dir, { cwd: root });
  assert.equal(lines.length, 8);
  const history = join(dir, "history.jsonl");
  for (const line of lines) assert.ok(line.startsWith(`${nodeOf(join("packages", "cli", "bin", "irontrellis.mjs"))} --history ${expectedWord(history)} `), line);
  for (const line of lines) {
    const r = sh(`${line} --json`, { cwd: root });
    // authorize answers DENY for alex reading incident:42 (exit 2): a decision, not a failure to run.
    assert.ok(line.includes(" authorize ") ? [0, 2, 3].includes(r.status) : r.status === 0, `${line}\nexit ${r.status}\n${r.stderr}`);
    assert.doesNotThrow(() => JSON.parse(r.stdout), `${line} printed one JSON document`);
  }
  assert.equal(JSON.parse(sh(`${lines[0]} --json`, { cwd: root }).stdout).ok, true, "verify, as printed, verifies the demo history");
  // --json carries the same commands.
  const j = spawnSyncBounded(process.execPath, [BIN, "demo", "--dir", join(dir, "again"), "--json"], { encoding: "utf8", cwd: root, env: plainEnv() }, 120_000);
  assert.equal(j.status, 0, j.stderr);
  const doc = JSON.parse(j.stdout);
  assert.equal(doc.commands[0], `${nodeOf(join("packages", "cli", "bin", "irontrellis.mjs"))} --history ${expectedWord(doc.history)} verify`);
});

test("demo under npx: the printed commands start `npx irontrellis@<version>` and the rest parses as printed", (t) => {
  const dir = join(tempDir(t), "npx demo's dir");
  const env = plainEnv({ npm_command: "exec", npm_lifecycle_event: "npx", npm_config_user_agent: "npm/10.9.9 node/v22.23.4 linux x64 workspaces/false" });
  const lines = demoLines(dir, { env, cwd: tmpdir() });
  const prefix = `npx irontrellis@${VERSION} `;
  for (const line of lines) assert.ok(line.startsWith(prefix), line);
  // Stand in for npx (no registry here): drop the package spec and run this bin with the words the shell produced.
  for (const line of lines.filter((l) => !l.includes(" authorize "))) {
    const r = sh(`${line} --json`, { cwd: tmpdir(), env: plainEnv({ IT_NODE: process.execPath, IT_BIN: BIN }), define: { npx: "skip1" } });
    assert.equal(r.status, 0, `${line}\n${r.stderr}`);
  }
});

test("demo: the verify line names the local anchor log, attested with the same owner key, not a witness (the demo has none)", (t) => {
  const r = spawnSyncBounded(process.execPath, [BIN, "demo", "--dir", join(tempDir(t), "d")], { encoding: "utf8", cwd: PKG, env: plainEnv() }, 120_000);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /· local anchor log OK \(same owner key\) ·/);
  assert.doesNotMatch(r.stdout, /witness OK/);
});
