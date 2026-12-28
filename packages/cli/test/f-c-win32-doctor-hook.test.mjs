// MR-439 item 4 (F-C): doctor's view of the Claude Code hook route on Windows (doctor.ts claudeRoutes): install's exec-form
// entries ("command": <node>, "args": [<launcher>, "claude-code", <Event>], PreToolUse with "onFailure": "block") count when
// the node and launcher pass hookPathRefusal, the hooks package's check (the two copies agree); a UNC path, a path outside
// the account's own profile, a junction or symbolic link, or a shell character is listed as unrecognized with its own
// code. On a POSIX host the win32 branch runs with process.platform reporting "win32"; the POSIX contrast is as before F-C.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as doctor from "../dist/doctor.js";
import { outsideProfileScratch } from "../../core/test/helpers/outside-profile.mjs";
import { homeEnv } from "../../core/test/helpers/home-env.mjs";
import * as hooksProtect from "../../hooks/dist/protect.js";
import * as hooksSetup from "../../hooks/dist/setup.js";
import { claudeCode } from "../../hooks/dist/protocols/index.js";

const POSIX = process.platform !== "win32";
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const onWindows = (fn) => (POSIX ? asPlatform("win32", fn) : fn());
const EVENTS = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };

/** A profile folder with a node.exe, a launcher at …/bin/irontrellis-hook.mjs, a project and a home; removed after the test. */
function profileTree(t, parent = tmpdir()) {
  const profile = realpathSync(mkdtempSync(join(parent, "itdw32-")));
  t.after(() => rmSync(profile, { recursive: true, force: true }));
  const node = join(profile, "nodejs", "node.exe"), launcher = join(profile, "hooks", "bin", "irontrellis-hook.mjs"), project = join(profile, "project"), home = join(profile, "home");
  for (const d of [join(profile, "nodejs"), join(profile, "hooks", "bin"), join(project, ".claude"), join(home, ".claude")]) mkdirSync(d, { recursive: true });
  writeFileSync(node, "#!/bin/sh\nexit 0\n"); chmodSync(node, 0o755); writeFileSync(launcher, "// launcher\n");
  return { profile, node, launcher, project, home, file: join(project, ".claude", "settings.json") };
}
const execEntries = (node, launcher) => Object.fromEntries(Object.entries(EVENTS).map(([event, timeout]) =>
  [event, [{ hooks: [{ type: "command", command: node, args: [launcher, "claude-code", event], timeout, ...(event === "PreToolUse" ? { onFailure: "block" } : {}) }] }]]));
const settings = (file, doc) => writeFileSync(file, JSON.stringify(doc));

test("F-C win32 doctor: install's exec-form entries inside the own profile are the hook route (all four events), counted with the plugin", async (t) => {
  const p = profileTree(t);
  settings(p.file, { hooks: execEntries(p.node, p.launcher) });
  settings(join(p.home, ".claude", "settings.json"), { enabledPlugins: { "irontrellis@irontrellis": true } });
  await onWindows(() => {
    const r = doctor.claudeRoutes(p.project, homeEnv(p.home), { profile: p.profile, running: p.node });
    assert.deepEqual({ ...r, hookEvents: [...r.hookEvents].sort() }, { plugin: true, hookEvents: Object.keys(EVENTS).sort(), unrecognized: [] }, "win32: the exact entries (so doctor says installed twice)");
    // Without onFailure on PreToolUse it is not install's entry.
    const loose = execEntries(p.node, p.launcher); delete loose.PreToolUse[0].hooks[0].onFailure;
    settings(p.file, { hooks: loose });
    assert.deepEqual(doctor.claudeRoutes(p.project, homeEnv(p.home), { profile: p.profile, running: p.node }).hookEvents.includes("PreToolUse"), false, "win32: PreToolUse without onFailure block");
  });
});

test("F-C win32 doctor: UNC, a launcher outside the profile, a link and a shell character are each unrecognized with their own code; a node.exe outside the profile is counted", async (t) => {
  // MR-464: the node check is decided against the ACCOUNT's profile (hookInterpreterRefusal passes no profile; the profile seam
  // reaches the launcher only). On real Windows the temp folder is inside that profile, so the "other" tree (its node.exe) is
  // made outside it (C:\Users\Public, else %ProgramData%\it-test-<user>, else the harness's folder); elsewhere the temp folder
  // already is. The premise is asserted on every host.
  const p = profileTree(t), other = profileTree(t, POSIX ? tmpdir() : outsideProfileScratch(t, "itdw32-out-")), linked = join(p.profile, "linked");
  const key = (x) => x.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase(), account = doctor.accountProfile();
  assert.ok(account !== undefined && !key(other.node).startsWith(key(account) + "\\"), `premise: ${other.node} is outside the account's profile ${account}`);
  symlinkSync(join(p.profile, "nodejs"), linked, POSIX ? "dir" : "junction");
  const odd = join(p.profile, "a;b"); mkdirSync(odd); writeFileSync(join(odd, "node.exe"), ""); chmodSync(join(odd, "node.exe"), 0o755);
  const cases = [["\\\\server\\share\\node.exe", p.launcher, "HOOK_PATH_UNC"], [p.node, other.launcher, "HOOK_PATH_OUTSIDE_PROFILE"], [join(linked, "node.exe"), p.launcher, "HOOK_PATH_LINKED"], [join(odd, "node.exe"), p.launcher, "HOOK_PATH_UNSAFE"]];
  await onWindows(() => {
    // MR-440 item 2: a node.exe outside the profile (as C:\Program Files\nodejs is) with the launcher inside it counts.
    settings(p.file, { hooks: execEntries(other.node, p.launcher) });
    assert.deepEqual([...doctor.claudeRoutes(p.project, homeEnv(p.home), { profile: p.profile, running: other.node }).hookEvents].sort(), Object.keys(EVENTS).sort(), "win32: an out-of-profile node.exe");
    for (const [node, launcher, code] of cases) {
      settings(p.file, { hooks: execEntries(node, launcher) });
      const r = doctor.claudeRoutes(p.project, homeEnv(p.home), { profile: p.profile, running: p.node });
      assert.deepEqual(r.hookEvents, [], `win32: ${node}`);
      assert.equal(r.unrecognized.length, 4, `win32: ${node}`);
      for (const line of r.unrecognized) assert.ok(line.includes(` (${code}: `), `win32: ${code}: ${line}`);
    }
  });
});

test("F-C, MR-448: doctor's copy of the hook-entry rule is the hooks package's text, byte for byte, and gives the same answers on win32 and here", async (t) => {
  const between = (text) => { const a = text.indexOf("// >>> the hook-entry rule"), b = text.indexOf("// <<< the hook-entry rule"); assert.ok(a >= 0 && b > a, "markers"); return text.slice(a, b); };
  const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");
  const hooksSrc = new URL("../../hooks/src/", import.meta.url), holders = readdirSync(hooksSrc).filter((f) => f.endsWith(".ts") && readFileSync(new URL(f, hooksSrc), "utf8").includes("// >>> the hook-entry rule"));
  assert.equal(holders.length, 1, "one file of the hooks package holds the rule: " + holders);
  assert.equal(between(read("../src/doctor.ts")), between(read("../../hooks/src/" + holders[0])), "doctor.ts holds the hooks package's hook-entry rule as it is");
  const p = profileTree(t), linked = join(p.profile, "linked");
  symlinkSync(join(p.profile, "nodejs"), linked, POSIX ? "dir" : "junction");
  const id = (x) => ({ dev: 1n, ino: BigInt(x.length), size: 100n });
  const plain = { isLink: () => false, realpath: (x) => x, identity: id }, linkAt = (at) => ({ ...plain, isLink: (x) => x === at });
  const cases = [
    ["C:\\Users\\me\\nodejs\\node.exe", "C:\\Users\\me", plain], ["C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\me", plain], ["C:\\Program Files\\nodejs\\node.exe", undefined, plain],
    ["\\\\server\\share\\node.exe", "C:\\Users\\me", plain], ["//server/share/node.exe", "C:\\Users\\me", plain], ["C:\\Users\\me\\a;b\\node.exe", "C:\\Users\\me", plain],
    ["C:\\Users\\me\\a:b\\node.exe", "C:\\Users\\me", plain], ["C:\\Users\\me\\..\\x\\node.exe", "C:\\Users\\me", plain],
    ["C:\\Users\\me\\AppData\\node.exe", "C:\\Users\\me", linkAt("C:\\Users\\me\\AppData")], ["C:\\Users\\me\\node.exe", "C:\\Users\\me", { ...plain, realpath: () => "D:\\x" }],
    ["C:\\Users\\me\\node.exe", "C:\\Users\\me", { ...plain, isLink: () => undefined }], ["C:\\Users\\me\\node.exe", "C:\\Users\\me", { ...plain, realpath: () => undefined }],
    ["C:\\Users\\me\\node.exe", "C:\\Users\\me", { ...plain, identity: () => undefined }], ["C:\\Users\\me\\cmd\\node.exe", "C:\\Users\\me", { ...plain, identity: (x) => ({ ...id(x), size: x.includes("cmd") ? 9n : 100n }) }],
    [p.node, p.profile, undefined], [join(linked, "node.exe"), p.profile, undefined], ["/usr/bin/node", "/usr", plain], ["/tmp/$x/node", "/tmp", plain],
  ];
  const running = "C:\\Users\\me\\nodejs\\node.exe";
  for (const platform of ["win32", process.platform]) {
    await asPlatform(platform, () => {
      for (const [path, profile, fs] of cases) {
        for (const role of ["launcher", "node"]) assert.deepEqual(doctor.hookPathRefusal(path, profile, fs, role), hooksProtect.hookPathRefusal(path, profile, fs, role), `${platform} ${role}: ${path}`);
        for (const run of [running, p.node]) assert.deepEqual(doctor.hookInterpreterRefusal(path, fs, run), hooksProtect.hookInterpreterRefusal(path, fs, run), `${platform} interpreter (${run}): ${path}`);
      }
    });
  }
});

test("F-C POSIX contrast: the shell form without an account entry is an older entry, never the installed route; without onFailure block (MR-440 item 3) and in the exec form it is unrecognized", { skip: POSIX ? false : "POSIX only" }, (t) => {
  const p = profileTree(t), wrapper = doctor.HOOK_WRAPPER, node = join(p.profile, "nodejs", "node"), all = Object.keys(EVENTS);
  writeFileSync(node, "#!/bin/sh\nexit 0\n"); chmodSync(node, 0o755);
  const shell = (onFailure) => Object.fromEntries(Object.entries(EVENTS).map(([event, timeout]) => [event, [{ hooks: [{ type: "command", command: `/bin/sh -c '${wrapper}' ${node} ${p.launcher} claude-code ${event}`, timeout, ...(onFailure && event === "PreToolUse" ? { onFailure: "block" } : {}) }] }]]));
  const routes = () => doctor.claudeRoutes(p.project, homeEnv(p.home), { profile: p.profile, running: node });
  const older = (hooks) => all.filter((event) => { const r = doctor.hookRoute(p.file, "claude-code", event, hooks[event][0].hooks[0], hooks[event][0]); return r?.supported === true && r.obsolete === true; });
  settings(p.file, { hooks: shell(true) });
  assert.deepEqual(routes(), { plugin: false, hookEvents: [], unrecognized: [] }, "older entries are not the installed route");
  assert.deepEqual(older(shell(true)), all, "each is recognised as an older entry");
  settings(p.file, { hooks: shell(false) });
  assert.deepEqual(routes(), { plugin: false, hookEvents: [], unrecognized: [`${p.file}: PreToolUse`] }, "PreToolUse without onFailure is not install's entry");
  assert.deepEqual(older(shell(false)), all.filter((event) => event !== "PreToolUse"));
  settings(p.file, { hooks: execEntries(node, p.launcher) });
  assert.deepEqual(routes(), { plugin: false, hookEvents: [], unrecognized: all.map((e) => `${p.file}: ${e}`) });
});

// MR-440 item 3: doctor counts the entries install itself writes, PreToolUse's "onFailure": "block" included (before, doctor
// wanted exactly type, command and timeout, so a real install's PreToolUse read as unrecognized and HOOKS_INSTALLED_TWICE never fired).
// The macOS and Linux entries of this release are in doctor-earlier-entries.test.mjs.
test("F-C doctor (MR-440 item 3): the entries install writes are the hook route on win32, PreToolUse with onFailure included", async (t) => {
  const w = profileTree(t);
  await onWindows(() => {
    const written = hooksSetup.install(claudeCode, w.project, "", true, { exec: [w.node, w.launcher] });
    assert.equal(written.settings.hooks.PreToolUse[0].hooks[0].onFailure, "block", "win32: install's PreToolUse entry");
    const r = doctor.claudeRoutes(w.project, homeEnv(w.home), { profile: w.profile, running: w.node });
    assert.deepEqual({ events: [...r.hookEvents].sort(), unrecognized: r.unrecognized }, { events: Object.keys(EVENTS).sort(), unrecognized: [] }, "win32: install's own exec-form entries");
  });
});
