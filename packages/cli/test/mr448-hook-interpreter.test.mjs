// MR-448 (Astra's HIGH at 53bffaed): on Windows a Claude Code hook entry is the hook route only when its program is the
// Node.js running the check (hooks/src/hook-wrappers.ts hookInterpreterRefusal; doctor.ts holds the same text). Each negative case
// leaves the hook unverified, with its own reason, and the route (hooks route.ts hookRoute), doctor (claudeRoutes) and
// install (setup.ts checkHookPaths) agree on it. On a POSIX host the win32 branch runs with process.platform reporting
// "win32"; on Windows natively (the copies are plain files there too). POSIX keeps its route as before (the contrast).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as doctor from "../dist/doctor.js";
import * as hooksProtect from "../../hooks/dist/protect.js";
import * as hooksSetup from "../../hooks/dist/setup.js";
import * as hooksRoute from "../../hooks/dist/route.js";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const POSIX = process.platform !== "win32";
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const onWindows = (fn) => (POSIX ? asPlatform("win32", fn) : fn());
const EVENTS = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };
const execEntries = (node, launcher) => Object.fromEntries(Object.entries(EVENTS).map(([event, timeout]) =>
  [event, [{ hooks: [{ type: "command", command: node, args: [launcher, "claude-code", event], timeout, ...(event === "PreToolUse" ? { onFailure: "block" } : {}) }] }]]));

/**
 * A profile folder with the Node.js "running" the check (nodejs/node.exe, a plain file standing in for it), the launcher at
 * hooks/bin/irontrellis-hook.mjs (this test's own launcher for the route), a project and a home; removed after the test.
 */
function tree(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "itmr448-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const node = join(root, "nodejs", "node.exe"), launcher = join(root, "hooks", "bin", "irontrellis-hook.mjs"), project = join(root, "project"), home = join(root, "home");
  for (const d of [join(root, "nodejs"), join(root, "hooks", "bin"), join(project, ".claude"), join(home, ".claude")]) mkdirSync(d, { recursive: true });
  writeFileSync(node, "MZ stand-in for node.exe: the program running IronTrellis\n".repeat(40)); chmodSync(node, 0o755);
  writeFileSync(launcher, "// launcher\n");
  const file = join(project, ".claude", "settings.json");
  const place = (rel, content) => { const p = join(root, rel); mkdirSync(join(p, ".."), { recursive: true }); writeFileSync(p, content); chmodSync(p, 0o755); return p; };
  return { root, node, launcher, project, home, file, place, check: { profile: root, running: node } };
}
/** The route's, doctor's and install's answers for one node.exe (the launcher fixed). */
function answers(w, node, check = w.check) {
  writeFileSync(w.file, JSON.stringify({ hooks: execEntries(node, w.launcher) }));
  const route = hooksRoute.hookRoute(w.project, homeEnv(w.home), w.launcher, check), doc = doctor.claudeRoutes(w.project, homeEnv(w.home), check);
  let install; try { hooksSetup.checkHookPaths(node, w.launcher, check); install = "accepted"; } catch (error) { install = error.code; }
  const reason = (lines) => [...new Set(lines.map((l) => /\((HOOK_[A-Z_]+): /.exec(l)?.[1] ?? "none"))];
  return { route: { verified: route.verified, reasons: reason(route.unrecognized) }, doctor: { events: doc.hookEvents.length, reasons: reason(doc.unrecognized) }, install };
}
const refused = (code) => ({ route: { verified: false, reasons: [code] }, doctor: { events: 0, reasons: [code] }, install: code });

test("MR-448 win32: install's own node.exe (the Node.js running the check) is the hook route for route, doctor and install alike", async (t) => {
  const w = tree(t);
  await onWindows(() => assert.deepEqual(answers(w, w.node), { route: { verified: true, reasons: [] }, doctor: { events: 4, reasons: [] }, install: "accepted" }));
});

test("MR-448 win32: a copied or renamed cmd.exe or powershell.exe named node.exe is not the route: HOOK_NODE_OTHER_FILE from route, doctor and install", async (t) => {
  const w = tree(t);
  const cmd = w.place("other/cmd/node.exe", "MZ stand-in for cmd.exe\n"), ps = w.place("other/ps/node.exe", "MZ stand-in for powershell.exe\n".repeat(3));
  await onWindows(() => {
    assert.deepEqual(answers(w, cmd), refused("HOOK_NODE_OTHER_FILE"), "cmd.exe as node.exe");
    assert.deepEqual(answers(w, ps), refused("HOOK_NODE_OTHER_FILE"), "powershell.exe as node.exe");
    // The same program renamed in the folder install wrote: still not the running Node.js.
    const renamed = w.place("nodejs2/node.exe", "MZ stand-in for cmd.exe\n");
    assert.deepEqual(answers(w, renamed), refused("HOOK_NODE_OTHER_FILE"), "renamed cmd.exe");
  });
});

test("MR-448 win32: a node.exe in another folder than the one install wrote (a copy of the same file) is not the route: HOOK_NODE_OTHER_PATH", async (t) => {
  const w = tree(t), copy = join(w.root, "elsewhere", "node.exe");
  mkdirSync(join(w.root, "elsewhere")); copyFileSync(w.node, copy); chmodSync(copy, 0o755);
  await onWindows(() => assert.deepEqual(answers(w, copy), refused("HOOK_NODE_OTHER_PATH")));
});

test("MR-448 win32: a linked node.exe (a junction or symbolic link to install's folder) is not the route: HOOK_PATH_LINKED", async (t) => {
  const w = tree(t), linked = join(w.root, "linked");
  symlinkSync(join(w.root, "nodejs"), linked, POSIX ? "dir" : "junction");
  await onWindows(() => assert.deepEqual(answers(w, join(linked, "node.exe")), refused("HOOK_PATH_LINKED")));
});

test("MR-448 win32: a failed lstat (HOOK_PATH_UNREADABLE) or a failed realpath (HOOK_PATH_UNRESOLVED) is never a pass", async (t) => {
  const w = tree(t);
  // The real reads, through the seam, so one read at a time can be made to fail.
  const nativeLike = {
    isLink: (p) => { try { return lstatSync(p).isSymbolicLink(); } catch { return undefined; } },
    realpath: (p) => { try { return realpathSync.native(p); } catch { return undefined; } },
    identity: (p) => { try { const s = statSync(p, { bigint: true }); return s.isFile() ? { dev: s.dev, ino: s.ino, size: s.size } : undefined; } catch { return undefined; } },
  };
  await onWindows(() => {
    const failLstat = { ...nativeLike, isLink: (p) => (p === join(w.root, "nodejs") ? undefined : nativeLike.isLink(p)) };
    const failRealpath = { ...nativeLike, realpath: (p) => (p === w.node ? undefined : nativeLike.realpath(p)) };
    assert.deepEqual(answers(w, w.node, { ...w.check, fs: failLstat }), refused("HOOK_PATH_UNREADABLE"), "lstat of a folder on the way failed");
    assert.deepEqual(answers(w, w.node, { ...w.check, fs: failRealpath }), refused("HOOK_PATH_UNRESOLVED"), "realpath failed");
    // The launcher's realpath alone failing (the node's reads all made): the path check itself refuses.
    const failLauncherRealpath = { ...nativeLike, realpath: (p) => (p === w.launcher ? undefined : nativeLike.realpath(p)) };
    assert.deepEqual(answers(w, w.node, { ...w.check, fs: failLauncherRealpath }), refused("HOOK_PATH_UNRESOLVED"), "the launcher's realpath failed");
    const failLauncherLstat = { ...nativeLike, isLink: (p) => (p === join(w.root, "hooks", "bin") ? undefined : nativeLike.isLink(p)) };
    assert.deepEqual(answers(w, w.node, { ...w.check, fs: failLauncherLstat }), refused("HOOK_PATH_UNREADABLE"), "lstat of a folder on the launcher's way failed");
    // The same seam with every read made is the route: the refusals above come from the failed read alone.
    assert.deepEqual(answers(w, w.node, { ...w.check, fs: nativeLike }), { route: { verified: true, reasons: [] }, doctor: { events: 4, reasons: [] }, install: "accepted" });
  });
});

test("MR-448 POSIX contrast: the rule is the shell characters alone, and the shell-form route is unchanged", { skip: POSIX ? false : "POSIX only" }, (t) => {
  const w = tree(t), cmd = w.place("other/cmd/node.exe", "MZ stand-in for cmd.exe\n");
  assert.equal(hooksProtect.hookInterpreterRefusal(cmd, undefined, w.node), undefined, "POSIX: no identity check");
  assert.equal(doctor.hookInterpreterRefusal(cmd, undefined, w.node), undefined, "POSIX: no identity check (doctor)");
  assert.equal(hooksProtect.hookInterpreterRefusal("/tmp/a;b/node")?.code, "HOOK_PATH_UNSAFE");
  writeFileSync(w.file, JSON.stringify({ hooks: execEntries(w.node, w.launcher) }));
  assert.deepEqual(hooksRoute.hookRoute(w.project, homeEnv(w.home), w.launcher, w.check), { verified: false, files: [], unrecognized: Object.keys(EVENTS).map((e) => `${w.file}: ${e}: ${w.node}`) }, "POSIX: the exec form is not the route, no reason, as before");
});
