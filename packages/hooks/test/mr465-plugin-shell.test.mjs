// MR-473 (3) (supersedes MR-465's "needs Git Bash"): the plugin route is NOT SUPPORTED on Windows in this release. choose --status
// warns when the plugin route is set up, verified alongside, or enabled, and choose 2 (which sets the plugin route up) warns after
// init, whatever sh is present (MR-465 warned only when no POSIX sh was found; with Git Bash it said nothing: flipped by MR-473);
// on POSIX there is no warning. Every Windows name (the
// environment's ProgramFiles, LOCALAPPDATA, PATH with ";", sh.exe) is the forced platform's, never the host's.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { Readable } from "node:stream";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main } from "../dist/cli.js";
// Read from the module object, so this file loads on a build without it (the checks then fail on the behaviour).
const route = await import("../dist/route.js");
const pluginShell = route.pluginShell ?? (() => ({ found: undefined, looked: undefined }));
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";
// MR-586 A1: on a Linux or macOS host the rc.3 choose commands these rows drive are gone, whatever platform a row forces
// (src/argv.ts accountPlatform is the host's): choose --status prints the account state and choose 2 writes nothing. Each row
// states that answer word for word there and keeps its rc.3 body for a Windows host. This test process binds no account home,
// so the account cannot be read: "Installation files: unverified".
import { ACCOUNT_HOST, CHOICE_2_REFUSED, assertChoiceRefused, chooseStatus } from "./support/rc4-account-commands.mjs";
const assertAccountStatus = (s, plugin, what) => { assert.equal(s.code, 0, s.err); assert.equal(s.out, chooseStatus({ files: "unverified", plugin }), what); assert.equal(s.err, "", what); assert.doesNotMatch(s.out, NOT_SUPPORTED, what + ": no Windows warning on this host"); };

const WARNING = "The IronTrellis plugin route is not supported on Windows. Preview the direct hook in the intended project and review it before writing";
const NOT_SUPPORTED = /plugin route is not supported on Windows/;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** A project, a state home and Windows-style install places (empty unless an sh is put there). */
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr465-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const d = (name) => { const p = join(root, name); mkdirSync(p, { recursive: true }); return p; };
  const w = { root, project: d("project"), home: d("home"), state: d("state"), pf: d("pf"), pf86: d("pf86"), local: d("local"), bin1: d("bin1"), bin2: d("bin2") };
  w.env = (extra = {}) => ({ ...homeEnv(w.home), IRONTRELLIS_HOME: w.state, CLAUDE_PROJECT_DIR: w.project, NO_COLOR: "1", ProgramFiles: w.pf, "ProgramFiles(x86)": w.pf86, LOCALAPPDATA: w.local, Path: [w.bin1, w.bin2].join(";"), ...extra });
  w.run = async (args, env = w.env()) => {
    let out = "", err = "";
    const code = await main(args, { stdin: Readable.from([]), stdout: { write: (s) => { out += s; return true; } }, stderr: { write: (s) => { err += s; return true; } }, env, cwd: w.project });
    return { code, out, err };
  };
  w.sh = (path) => { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, ""); };
  return w;
}

test("MR-473 forced win32: choose --status warns on the plugin route with no POSIX sh (the places looked, pinned)", async (t) => {
  const w = world(t);
  writeFileSync(join(w.project, "irontrellis-hook.json"), "{}"); // set up: the plugin route
  await asPlatform("win32", async () => {
    const s = await w.run(["choose", "--status"]);
    if (ACCOUNT_HOST) assertAccountStatus(s, false, "forced win32 on an account host, a project config present");
    else {
      assert.equal(s.code, 0, s.err);
      assert.match(s.out, /route:\s+plugin/);
      assert.ok(s.out.split("\n").includes("warning: " + WARNING), s.out);
    }
    assert.deepEqual(pluginShell(w.env()).looked, [join(w.pf, "Git", "bin", "sh.exe"), join(w.pf, "Git", "usr", "bin", "sh.exe"), join(w.pf86, "Git", "bin", "sh.exe"), join(w.pf86, "Git", "usr", "bin", "sh.exe"),
      join(w.local, "Programs", "Git", "bin", "sh.exe"), join(w.local, "Programs", "Git", "usr", "bin", "sh.exe"), join(w.bin1, "sh.exe"), join(w.bin2, "sh.exe")]);
  });
});

test("MR-473 forced win32: an sh in Git for Windows' place or on PATH still warns (not supported on Windows); no plugin route at all: no warning", async (t) => {
  const w = world(t);
  await asPlatform("win32", async () => {
    const undecided = await w.run(["choose", "--status"]);
    if (ACCOUNT_HOST) assertAccountStatus(undecided, false, "forced win32 on an account host, nothing set up");
    else { assert.match(undecided.out, /route:\s+undecided/); assert.doesNotMatch(undecided.out, NOT_SUPPORTED, "nothing chosen or enabled: no warning"); }
    writeFileSync(join(w.project, "irontrellis-hook.json"), "{}");
    w.sh(join(w.bin2, "sh.exe"));
    const onPath = await w.run(["choose", "--status"]);
    if (ACCOUNT_HOST) assertAccountStatus(onPath, false, "forced win32 on an account host, sh.exe on PATH");
    else assert.ok(onPath.out.split("\n").includes("warning: " + WARNING), "sh.exe on PATH: still not supported");
    rmSync(join(w.bin2, "sh.exe"));
    w.sh(join(w.local, "Programs", "Git", "usr", "bin", "sh.exe"));
    const perUser = await w.run(["choose", "--status"]);
    if (ACCOUNT_HOST) assertAccountStatus(perUser, false, "forced win32 on an account host, Git for Windows per-user");
    else assert.ok(perUser.out.split("\n").includes("warning: " + WARNING), "Git for Windows per-user: still not supported");
    assert.equal(pluginShell(w.env()).found, join(w.local, "Programs", "Git", "usr", "bin", "sh.exe"));
  });
});

test("MR-473 forced win32: the plugin enabled in the settings (not set up) warns too", async (t) => {
  const w = world(t);
  mkdirSync(join(w.project, ".claude"), { recursive: true });
  writeFileSync(join(w.project, ".claude", "settings.local.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  await asPlatform("win32", async () => {
    const s = await w.run(["choose", "--status"]);
    if (ACCOUNT_HOST) { assertAccountStatus(s, true, "forced win32 on an account host, the plugin enabled: the install line names --plugin"); return; }
    assert.match(s.out, /plugin:\s+enabled/);
    assert.ok(s.out.split("\n").includes("warning: " + WARNING), s.out);
  });
});

test("MR-473 POSIX contrast: /bin/sh, never warned about", { skip: process.platform === "win32" ? "POSIX contrast" : false }, async (t) => {
  const w = world(t);
  writeFileSync(join(w.project, "irontrellis-hook.json"), "{}");
  const s = await w.run(["choose", "--status"]);
  if (ACCOUNT_HOST) assertAccountStatus(s, false, "POSIX, a project config present");
  else assert.match(s.out, /route:\s+plugin/);
  assert.doesNotMatch(s.out, NOT_SUPPORTED);
  assert.deepEqual(pluginShell(w.env()), { found: "/bin/sh", looked: [] });
});

test("MR-473 forced win32: choose 2 (the plugin route) warns after init, with or without a POSIX sh", async (t) => {
  const w = world(t);
  await asPlatform("win32", async () => {
    const r = await w.run(["choose", "2"]);
    if (ACCOUNT_HOST) { assertChoiceRefused(r, CHOICE_2_REFUSED, "forced win32 on an account host: choose 2"); assert.equal(existsSync(join(w.project, "irontrellis-hook.json")), false, "no project config was written"); return; }
    assert.equal(r.code, 0, r.err);
    assert.ok(r.err.includes("WARNING: " + WARNING + ".\n"), r.err);
  });
  const v = world(t);
  v.sh(join(v.pf, "Git", "bin", "sh.exe"));
  await asPlatform("win32", async () => {
    const r = await v.run(["choose", "2"]);
    if (ACCOUNT_HOST) { assertChoiceRefused(r, CHOICE_2_REFUSED, "forced win32 on an account host, Git Bash present: choose 2"); assert.equal(existsSync(join(v.project, "irontrellis-hook.json")), false, "no project config was written"); return; }
    assert.equal(r.code, 0, r.err); assert.ok(r.err.includes("WARNING: " + WARNING + ".\n"), "Git Bash present: still not supported: " + r.err);
  });
});
