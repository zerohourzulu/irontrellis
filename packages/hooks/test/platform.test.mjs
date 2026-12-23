// Windows readiness of the hook (docs/PLATFORMS.md): the control-command tripwire sees the spellings a Windows shell
// runs (npm's .cmd and .ps1 shims, backslash paths, any case), `~\` paths, and a config's history path that is
// rooted but not drive-qualified resolves against the project's drive.
import { test } from "node:test";
import { ACCOUNT_HOST, INSTALL_NEEDS_SCOPE, assertInstallUsage } from "./support/rc4-account-commands.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, sep } from "node:path";
import { Readable } from "node:stream";
import { controlCommand, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}

test("control commands in their Windows spellings: .cmd/.ps1/.bat/.exe shims, backslash paths, any case, PowerShell's call operator", () => {
  const cases = [
    ["irontrellis.cmd grant g --to a", "irontrellis grant"],
    ["irontrellis.ps1 revoke g1", "irontrellis revoke"],
    ["IronTrellis.CMD owner rotate-key", "irontrellis owner"],
    ["C:\\Users\\me\\AppData\\Roaming\\npm\\irontrellis.cmd delegate d1", "irontrellis delegate"],
    ["\"C:\\Program Files\\nodejs\\irontrellis-hook.cmd\" init --allow run-shell", "irontrellis-hook init"],
    ["& 'C:\\tools\\irontrellis-mcp-ops.ps1' revoke --config x", "irontrellis-mcp-ops revoke"],
    ["node C:\\repo\\node_modules\\irontrellis\\bin\\irontrellis.mjs epoch advance a", "irontrellis epoch"],
    ["cmd /c irontrellis.bat anchor", "irontrellis anchor"],
  ];
  for (const [command, expected] of cases) assert.equal(controlCommand(command), expected, command);
  assert.equal(controlCommand("C:\\tools\\irontrellis.cmd verify --json"), undefined, "reading commands stay allowed");
  assert.equal(controlCommand("irontrellis-docs.cmd grant"), undefined, "another program");
});

test("a config's history path: drive-qualified is kept; a rooted path without a drive resolves against the project's drive on win32", async () => {
  const raw = { owner: "o", agentId: "a", policy: { sideEffecting: [], readOnly: [] } };
  if (process.platform === "win32") {
    // MR-464, real Windows: path.resolve is win32 here, so the rule itself runs: a rooted path takes the project's drive.
    const drive = process.cwd().slice(0, 2);
    assert.equal(validateConfig({ ...raw, history: "/state/h.jsonl" }, `${drive}\\p\\irontrellis-hook.json`).history, `${drive}\\state\\h.jsonl`);
    assert.equal(validateConfig({ ...raw, history: "state/h.jsonl" }, `${drive}\\p\\irontrellis-hook.json`).history, `${drive}\\p\\state\\h.jsonl`);
    assert.equal(validateConfig({ ...raw, history: "Q:\\state\\h.jsonl" }, `${drive}\\p\\irontrellis-hook.json`).history, "Q:\\state\\h.jsonl", "drive-qualified is kept");
  } else {
    assert.equal(validateConfig({ ...raw, history: "/state/h.jsonl" }, "/p/irontrellis-hook.json").history, "/state/h.jsonl");
    assert.equal(validateConfig({ ...raw, history: "state/h.jsonl" }, "/p/irontrellis-hook.json").history, "/p/state/h.jsonl");
  }
  await asPlatform("win32", () => {
    // (path.resolve stays POSIX on this host; what matters is that the rooted spelling is no longer taken as final.)
    assert.equal(validateConfig({ ...raw, history: "C:\\state\\h.jsonl" }, "/p/irontrellis-hook.json").history, "C:\\state\\h.jsonl");
    assert.notEqual(validateConfig({ ...raw, history: "\\state\\h.jsonl" }, "/p/irontrellis-hook.json").history, "\\state\\h.jsonl");
  });
});

// ---------------------------------------------------------------- MR-351 rows 76, 77, 78 (MR-389): the hooks' Windows branches, each with
// its contrast. On Windows they run natively; on a POSIX host the win32 branch runs with process.platform reporting "win32" (the
// file system stays POSIX), so a mutant that drops a Windows guard goes red on any host. Native-only parts skip off Windows.
const POSIX = process.platform !== "win32";
const onWindows = (fn) => (POSIX ? asPlatform("win32", fn) : fn());
const scratch = (t, prefix) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
/** Records the path of every fs.openSync call (the product's named imports see it through syncBuiltinESMExports). */
function watchOpens(t) {
  const real = fs.openSync, seen = [];
  fs.openSync = function (path, ...rest) { seen.push(String(path)); return real.call(this, path, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = real; syncBuiltinESMExports(); });
  return seen;
}

test("MR-351 row 76: physicalPath applies `..` lexically on win32 (as Windows resolves it) after a junction or link; POSIX walks the link first", async (t) => {
  const { physicalPath } = await import("../dist/paths.js");
  const base = scratch(t, "irontrellis-canon-");
  const canon = POSIX ? base : realpathSync.native(base);
  mkdirSync(join(base, "elsewhere", "inner"), { recursive: true });
  symlinkSync(join(base, "elsewhere", "inner"), join(base, "link"), POSIX ? "dir" : "junction");
  assert.ok(lstatSync(join(base, "link")).isSymbolicLink(), "setup: link is a symbolic link (a junction on Windows)");
  const raw = ["link", "..", "x.txt"].join(sep);
  await onWindows(() => assert.equal(physicalPath(raw, base), join(canon, "x.txt"), "win32: `..` is applied to the path as written"));
  if (POSIX) assert.equal(physicalPath(raw, base), join(base, "elsewhere", "x.txt"), "POSIX: the link is followed before `..`");
});

test("MR-351 row 76: realpathLoose on win32 is the native resolver: the on-disk spelling of each existing component (case; 8.3 short names on Windows)", async (t) => {
  const { realpathLoose, physicalPath } = await import("../dist/paths.js");
  const base = scratch(t, "irontrellis-native-");
  const real = join(POSIX ? base : realpathSync.native(base), "MixedCase Folder");
  mkdirSync(real);
  writeFileSync(join(real, "f.txt"), "");
  const typed = join(base, "MIXEDCASE FOLDER");
  if (!existsSync(typed)) { t.skip("this volume is case-sensitive: there is no second spelling of a folder to canonicalize"); return; }
  await onWindows(() => {
    assert.equal(realpathLoose(typed), real, "win32: the stored spelling");
    assert.equal(realpathLoose(join(typed, "f.txt")), join(real, "f.txt"));
    assert.equal(realpathLoose(join(typed, "missing", "y.txt")), join(real, "missing", "y.txt"), "a missing tail is kept after the resolved head");
  });
  if (POSIX) assert.equal(realpathLoose(typed), typed, "POSIX: the JavaScript resolver keeps the spelling as typed");
  if (POSIX) return;
  // Windows: an 8.3 short name expands to the long one (realpathSync leaves it as written, so it could slip past a protected path).
  const r = spawnSync(process.env.ComSpec ?? "cmd.exe", ["/d", "/c", `for %I in ("${real}") do @echo %~sI`], { encoding: "utf8", windowsVerbatimArguments: true });
  const short = r.stdout.trim();
  if (r.status !== 0 || short === "" || basename(short).toLowerCase() === basename(real).toLowerCase()) { t.skip(`8.3 short names are off on this volume (fsutil 8dot3name query): ${JSON.stringify(short)}`); return; }
  assert.equal(realpathLoose(short), real, "the short name expands");
  assert.equal(realpathLoose(join(short, "f.txt")), join(real, "f.txt"));
  assert.equal(physicalPath(join(short, "f.txt"), base), join(real, "f.txt"), "and so does the protected-path check's input");
});

test("MR-351 row 77: install codex/cursor on win32 writes the bare irontrellis-hook command (no /bin/sh there); on POSIX the /bin/sh entry", async (t) => {
  if (ACCOUNT_HOST) {
    // MR-586 A1: on a Linux or macOS host install needs an explicit scope, whatever platform is forced (src/argv.ts accountPlatform is
    // the host's), so the rc.3 command of this row is a usage error there: stated word for word, forced win32 and not. The rc.3
    // body below still runs on a Windows host.
    const { main: cli } = await import("../dist/index.js");
    const at = scratch(t, "irontrellis-install-win-");
    const refused = async (agent) => {
      let out = "", err = "";
      const code = await cli(["install", agent, "--dir", at, "--json"], { stdin: Readable.from([]), stdout: { write: (s) => { out += s; return true; } }, stderr: { write: (s) => { err += s; return true; } }, env: { ...process.env }, cwd: at });
      return { code, out, err };
    };
    for (const agent of ["codex", "cursor"]) {
      assertInstallUsage(await onWindows(() => refused(agent)), INSTALL_NEEDS_SCOPE, "forced win32 on an account host: install " + agent + " --dir <project> --json");
      assertInstallUsage(await refused(agent), INSTALL_NEEDS_SCOPE, "install " + agent + " --dir <project> --json");
    }
    assert.equal(existsSync(join(at, ".codex")) || existsSync(join(at, ".cursor")), false, "nothing was written");
    return;
  }
  const { main } = await import("../dist/index.js");
  const project = scratch(t, "irontrellis-install-win-");
  const commands = async (agent) => {
    let out = "", err = "";
    const io = { stdin: Readable.from([]), stdout: { write: (s) => { out += s; return true; } }, stderr: { write: (s) => { err += s; return true; } }, env: { ...process.env }, cwd: project };
    assert.equal(await main(["install", agent, "--dir", project, "--json"], io), 0, err);
    const found = [];
    const walk = (v) => { if (Array.isArray(v)) v.forEach(walk); else if (v !== null && typeof v === "object") for (const [k, x] of Object.entries(v)) { if (k === "command" && typeof x === "string") found.push(x); else walk(x); } };
    walk(JSON.parse(out).settings);
    assert.ok(found.length >= 4, `setup: ${agent}'s planned settings name its hook commands: ${out}`);
    return found;
  };
  for (const agent of ["codex", "cursor"]) {
    const win = await onWindows(() => commands(agent));
    for (const c of win) assert.match(c, new RegExp(`^irontrellis-hook ${agent} \\w+$`), `win32: ${c}`);
    if (POSIX) for (const c of await commands(agent)) assert.match(c, /^\/bin\/sh -c '/, `POSIX: ${c.slice(0, 40)}`);
  }
  assert.equal(existsSync(join(project, ".codex")) || existsSync(join(project, ".cursor")), false, "--json without --write writes nothing");
});

test("MR-351 row 77: the node named in hook entries is the PATH entry spelled node.exe on win32 (node on POSIX) when it is this node", async (t) => {
  const { stableNode } = await import("../dist/setup.js");
  const base = scratch(t, "irontrellis-stable-node-");
  const other = join(base, "other");
  mkdirSync(other);
  writeFileSync(join(other, "node"), ""); writeFileSync(join(other, "node.exe"), "");
  if (POSIX) {
    const bin = join(base, "bin");
    mkdirSync(bin);
    symlinkSync(process.execPath, join(bin, "node")); symlinkSync(process.execPath, join(bin, "node.exe"));
    await asPlatform("win32", () => assert.equal(stableNode({ PATH: bin }), join(bin, "node.exe"), "win32: node.exe on PATH"));
    assert.equal(stableNode({ PATH: bin }), join(bin, "node"), "POSIX: node on PATH");
  } else {
    // A junction to this node's folder: the PATH spelling differs from process.execPath, so only the lookup can pick it.
    const link = join(base, "nodedir");
    symlinkSync(dirname(process.execPath), link, "junction");
    let through = true;
    try { statSync(join(link, "node.exe")); } catch (error) {
      // MR-464 (probe-itrunner): a standard Windows user cannot go through a junction it made itself (Redirection Guard: stat,
      // realpath and lstat through it fail "UNKNOWN"). The premise is asserted; stableNode then names this node's own path.
      assert.ok(["UNKNOWN", "EPERM", "EACCES"].includes(error?.code), `premise: only the account's junction rule stops it (${error?.code})`);
      through = false;
    }
    if (through) assert.equal(stableNode({ PATH: link }), join(link, "node.exe"), "win32: node.exe on PATH");
    else {
      assert.equal(stableNode({ PATH: link }), process.execPath, "an untraversable PATH entry is not named: this node's own path");
      t.diagnostic("WINDOWS-ACCOUNT (MR-464): stableNode's junction case cannot be exercised as a standard user (no traversal of its own junction)");
    }
  }
  // Contrast: a PATH entry that is another program is never named; this node's own path is.
  await onWindows(() => assert.equal(stableNode({ PATH: other }), process.execPath));
});

test("MR-351 row 77: writeSettingsAtomically opens no folder on win32 (a folder cannot be fsynced there) and syncs it on POSIX; the file is written either way", async (t) => {
  const { writeSettingsAtomically } = await import("../dist/index.js");
  const base = scratch(t, "irontrellis-settings-sync-");
  const opened = watchOpens(t);
  const write = (name) => { const file = join(base, name); writeSettingsAtomically(file, '{"a":1}\n', undefined); assert.equal(readFileSync(file, "utf8"), '{"a":1}\n', `${name} was written`); };
  opened.length = 0;
  await onWindows(() => write("win.json"));
  assert.ok(opened.some((p) => basename(p).startsWith(".win.json.irontrellis-")), "setup: the watch saw the temporary file's open");
  assert.deepEqual(opened.filter((p) => p === base), [], "win32: no folder opened");
  opened.length = 0;
  await asPlatform("linux", () => write("posix.json"));
  assert.equal(opened.filter((p) => p === base).length, 1, "POSIX: the folder is opened once, for its fsync");
});

test("MR-351 row 78: the daemon refuses win32 before it makes or checks its socket folder; the same call starts on POSIX", async (t) => {
  const { startDaemon } = await import("../dist/daemon.js");
  // A short folder: Unix socket paths are limited to about 100 bytes (as daemon.test.mjs).
  let base = realpathSync(tracked(mkdtempSync(process.platform === "linux" ? "/tmp/itw-" : join(tmpdir(), "itw-"))));
  if (base.length > 80) { rmSync(base, { recursive: true, force: true }); base = realpathSync(tracked(mkdtempSync("/tmp/itw-"))); }
  t.after(() => rmSync(base, { recursive: true, force: true, maxRetries: 10 }));
  const folder = join(base, "run"), socket = join(folder, "d.sock");
  const outcome = await onWindows(() => startDaemon(socket).then((daemon) => daemon, (error) => error));
  if (!(outcome instanceof Error)) { await outcome.close(); assert.fail("win32: the daemon started; it must refuse"); }
  assert.match(outcome.message, /Unix sockets only; not on Windows/);
  assert.equal(existsSync(folder), false, "win32: the socket folder was neither made nor checked");
  if (!POSIX) return;
  const daemon = await startDaemon(socket);
  try { assert.ok(lstatSync(socket).isSocket(), "POSIX: the daemon listens on its socket"); } finally { await daemon.close(); }
});

test("MR-351 row 78: no ~ abbreviation of a home path on win32; on POSIX a path below home reads ~/…", async () => {
  const { homeShort, shellPath } = await import("../dist/protect.js");
  const home = "/home/alice", p = "/home/alice/proj/h.jsonl";
  await onWindows(() => {
    assert.equal(homeShort(p, home), p);
    assert.equal(shellPath(p, home), p);
    assert.equal(homeShort("C:/Users/alice/proj/h.jsonl", "C:/Users/alice"), "C:/Users/alice/proj/h.jsonl");
  });
  await asPlatform("linux", () => {
    assert.equal(homeShort(p, home), "~/proj/h.jsonl");
    assert.equal(shellPath(p, home), "~/proj/h.jsonl");
    assert.equal(homeShort("/home/alicex/y", home), "/home/alicex/y", "only below home");
  });
});
