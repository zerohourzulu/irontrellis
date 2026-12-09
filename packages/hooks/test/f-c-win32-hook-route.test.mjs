// MR-439 item 4 (F-C): the Claude Code hook route on Windows. install claude-code writes the exec form there
// ("command": <node>, "args": [<launcher>, "claude-code", <Event>]; Claude Code spawns it with no shell,
// https://code.claude.com/docs/en/hooks "Exec form and shell form"), and a node or launcher path is judged by
// hookPathRefusal: a drive path's backslashes pass the shell-character check; a UNC path, a path outside the account's own
// profile and a junction or symbolic link on the way are each refused with their own code; every other shell character is
// still refused. On a POSIX host the win32 branch runs with process.platform reporting "win32" (the file system stays
// POSIX); on Windows it runs natively. The POSIX contrasts stay byte-identical to the entries and texts before F-C.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as protect from "../dist/protect.js";
import * as setup from "../dist/setup.js";
import * as route from "../dist/route.js";
import { claudeCode } from "../dist/protocols/index.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const POSIX = process.platform !== "win32";
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const onWindows = (fn) => (POSIX ? asPlatform("win32", fn) : fn());
const fresh = (prefix) => realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
/** A file system with no links where every path is its own real path (Windows paths on a POSIX host). */
const plainFs = { isLink: () => false, realpath: (p) => p, identity: (p) => ({ dev: 1n, ino: BigInt([...p.toLowerCase()].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 1000000007, 7)), size: 100n }) };
const PROFILE = "C:\\Users\\me";
const NODE = "C:\\Users\\me\\AppData\\Local\\Programs\\nodejs\\node.exe";
const LAUNCHER = "C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\@ramex-labs\\irontrellis-hooks\\bin\\irontrellis-hook.mjs";
const EVENTS = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };
const refusalOf = (fn) => { try { fn(); } catch (error) { return error; } return undefined; };

/** A profile folder holding a node (an executable file named node.exe) and a launcher at …/bin/irontrellis-hook.mjs, no links. */
function profileTree() {
  const profile = fresh("itw32-"), node = join(profile, "nodejs", "node.exe"), launcher = join(profile, "hooks", "bin", "irontrellis-hook.mjs");
  mkdirSync(join(profile, "nodejs")); mkdirSync(join(profile, "hooks", "bin"), { recursive: true });
  writeFileSync(node, "#!/bin/sh\nexit 0\n"); chmodSync(node, 0o755);
  copyFileSync(new URL("../bin/irontrellis-hook.mjs", import.meta.url), launcher);
  const project = join(profile, "project"), home = join(profile, "home");
  mkdirSync(join(project, ".claude"), { recursive: true }); mkdirSync(home);
  return { profile, node, launcher, project, home, env: { ...homeEnv(home)} };
}
const execEntries = (node, launcher) => Object.fromEntries(Object.entries(EVENTS).map(([event, timeout]) =>
  [event, [{ hooks: [{ type: "command", command: node, args: [launcher, "claude-code", event], timeout, ...(event === "PreToolUse" ? { onFailure: "block" } : {}) }] }]]));
const writeSettings = (project, hooks) => writeFileSync(join(project, ".claude", "settings.json"), `${JSON.stringify({ hooks }, null, 2)}\n`);

test("F-C win32: an own-profile drive path (C:\\…, backslashes and the drive colon) passes; install's exec-form entries are the verified route and install again changes nothing", async () => {
  await onWindows(() => {
    assert.equal(protect.hookPathRefusal(NODE, PROFILE, plainFs), undefined, "win32: an own-profile drive path to node.exe");
    assert.equal(protect.hookPathRefusal(LAUNCHER, PROFILE, plainFs), undefined, "win32: an own-profile drive path to the launcher");
    assert.equal(protect.hookPathRefusal("c:/users/ME/AppData/node.exe", PROFILE, plainFs), undefined, "win32: forward slashes and another case are the same folder");
    assert.doesNotThrow(() => setup.checkHookPaths(NODE, LAUNCHER, { profile: PROFILE, fs: plainFs, running: NODE }), "win32: install's check takes the drive paths");
  });
  const t = profileTree();
  await onWindows(() => {
    const first = setup.install(claudeCode, t.project, `${t.node} ${t.launcher}`, true, { exec: [t.node, t.launcher] });
    assert.equal(first.written, true);
    const written = JSON.parse(readFileSync(join(t.project, ".claude", "settings.json"), "utf8"));
    assert.deepEqual(written.hooks, execEntries(t.node, t.launcher), "win32: the exec form, no /bin/sh, PreToolUse with onFailure block");
    const again = setup.install(claudeCode, t.project, `${t.node} ${t.launcher}`, true, { exec: [t.node, t.launcher] });
    assert.equal(again.changed, false, `win32: install recognizes its own exec-form entries: ${JSON.stringify(again.changes)}`);
    assert.deepEqual(route.hookRoute(t.project, t.env, t.launcher, { profile: t.profile, running: t.node }), { verified: true, unrecognized: [], files: [join(t.project, ".claude", "settings.json")] }, "win32: the verified hook route");
  });
});

test("F-C win32: a UNC path is refused with HOOK_PATH_UNC (\\\\server\\share, \\\\?\\, \\\\.\\, //server)", async () => {
  await onWindows(() => {
    for (const p of ["\\\\server\\share\\nodejs\\node.exe", "\\\\?\\C:\\Users\\me\\node.exe", "\\\\.\\C:\\Users\\me\\node.exe", "//server/share/node.exe"]) {
      assert.equal(protect.hookPathRefusal(p, PROFILE, plainFs)?.code, "HOOK_PATH_UNC", `win32: ${p}`);
      assert.equal(protect.hookPathRefusal(p, PROFILE, plainFs, "node")?.code, "HOOK_PATH_UNC", `win32: node ${p}`);
    }
    assert.equal(refusalOf(() => setup.checkHookPaths(NODE, "\\\\server\\share\\bin\\irontrellis-hook.mjs", { profile: PROFILE, fs: plainFs, running: NODE }))?.code, "HOOK_PATH_UNC", "win32: a UNC launcher");
    const error = refusalOf(() => setup.checkHookPaths("\\\\server\\share\\node.exe", LAUNCHER, { profile: PROFILE, fs: plainFs, running: NODE }));
    assert.equal(error?.code, "HOOK_PATH_UNC", String(error));
    assert.match(error.message, /is a network \(UNC\) path; on Windows a hook entry names a file on a local drive; pass --command$/);
  });
  const t = profileTree();
  await onWindows(() => {
    writeSettings(t.project, execEntries("\\\\server\\share\\node.exe", t.launcher));
    const r = route.hookRoute(t.project, t.env, t.launcher, { profile: t.profile, running: t.node });
    assert.equal(r.verified, false);
    assert.equal(r.unrecognized.length, 4);
    for (const line of r.unrecognized) assert.match(line, /\(HOOK_PATH_UNC: /, line);
  });
});

test("F-C win32 (MR-440 item 2): a launcher outside the account's own profile is refused with HOOK_PATH_OUTSIDE_PROFILE; a node.exe outside it (Program Files) is accepted", async () => {
  const PF_NODE = "C:\\Program Files\\nodejs\\node.exe";
  await onWindows(() => {
    for (const p of ["C:\\Program Files\\irontrellis\\bin\\irontrellis-hook.mjs", "C:\\Users\\me2\\bin\\irontrellis-hook.mjs", "C:\\Users\\me\\..\\other\\irontrellis-hook.mjs", "D:\\Users\\me\\irontrellis-hook.mjs", "C:\\Users\\me"]) {
      assert.equal(protect.hookPathRefusal(p, PROFILE, plainFs)?.code, "HOOK_PATH_OUTSIDE_PROFILE", `win32: launcher ${p}`);
    }
    assert.equal(protect.hookPathRefusal(PF_NODE, PROFILE, plainFs, "node"), undefined, "win32: the MSI's node.exe (its folder's ACL is not checked)");
    assert.doesNotThrow(() => setup.checkHookPaths(PF_NODE, LAUNCHER, { profile: PROFILE, fs: plainFs, running: PF_NODE }), "win32: install takes a Program Files node.exe with an own-profile launcher");
    const error = refusalOf(() => setup.checkHookPaths(PF_NODE, "C:\\Program Files\\irontrellis\\bin\\irontrellis-hook.mjs", { profile: PROFILE, fs: plainFs, running: PF_NODE }));
    assert.equal(error?.code, "HOOK_PATH_OUTSIDE_PROFILE", String(error));
    assert.match(error.message, /is outside your own profile folder \(C:\\Users\\me\); on Windows a hook entry names a launcher inside it; pass --command$/);
    const notExe = refusalOf(() => setup.checkHookPaths("C:\\Program Files\\nodejs\\node.cmd", LAUNCHER, { profile: PROFILE, fs: plainFs, running: PF_NODE }));
    assert.equal(notExe?.code, "HOOK_NODE_OTHER_FILE", String(notExe));
    assert.match(notExe.message, /"C:\\\\Program Files\\\\nodejs\\\\node\.cmd" is not a \.exe, so it is not the Node\.js running IronTrellis \(C:\\Program Files\\nodejs\\node\.exe\); pass --command$/);
  });
  const t = profileTree(), elsewhere = profileTree();
  await onWindows(() => {
    // A node.exe outside the profile (as Program Files is) with the launcher inside it: the verified route.
    writeSettings(t.project, execEntries(elsewhere.node, t.launcher));
    assert.deepEqual(route.hookRoute(t.project, t.env, t.launcher, { profile: t.profile, running: elsewhere.node }), { verified: true, unrecognized: [], files: [join(t.project, ".claude", "settings.json")] }, "win32: an out-of-profile node.exe");
    // The launcher outside the profile: refused for that alone.
    writeSettings(t.project, execEntries(t.node, elsewhere.launcher));
    const r = route.hookRoute(t.project, t.env, elsewhere.launcher, { profile: t.profile, running: t.node });
    assert.equal(r.verified, false);
    assert.equal(r.unrecognized.length, 4);
    for (const line of r.unrecognized) assert.match(line, /\(HOOK_PATH_OUTSIDE_PROFILE: /, line);
    // A node that is not a .exe is not install's entry.
    const bare = join(t.profile, "nodejs", "node"); writeFileSync(bare, ""); chmodSync(bare, 0o755);
    writeSettings(t.project, execEntries(bare, t.launcher));
    assert.equal(route.hookRoute(t.project, t.env, t.launcher, { profile: t.profile, running: t.node }).verified, false, "win32: node without .exe");
    // This package's launcher is not in a fresh profile folder: install refuses it (on a POSIX host this node has no .exe, which
    // the interpreter rule refuses first).
    const error = refusalOf(() => setup.hookExecArgv({ PATH: "" }, { profile: t.profile }));
    assert.equal(error?.code, POSIX ? "HOOK_NODE_OTHER_FILE" : "HOOK_PATH_OUTSIDE_PROFILE", `win32: ${String(error)}`);
  });
});

test("F-C win32: a junction or symbolic link on the way is refused with HOOK_PATH_LINKED (each component, and the real path)", async () => {
  await onWindows(() => {
    const linkAt = (at) => ({ isLink: (p) => p === at, realpath: (p) => p });
    assert.equal(protect.hookPathRefusal(NODE, PROFILE, linkAt("C:\\Users\\me\\AppData\\Local"))?.code, "HOOK_PATH_LINKED", "win32: a junction in the middle");
    assert.equal(protect.hookPathRefusal(NODE, PROFILE, linkAt(NODE))?.code, "HOOK_PATH_LINKED", "win32: the file itself a link");
    assert.equal(protect.hookPathRefusal(NODE, PROFILE, { isLink: () => false, realpath: () => "D:\\elsewhere\\node.exe" })?.code, "HOOK_PATH_LINKED", "win32: a real path elsewhere (a mount point, a subst drive)");
    assert.match(protect.hookPathRefusal(NODE, PROFILE, linkAt("C:\\Users\\me\\AppData"))?.text ?? "", /goes through a junction or symbolic link \(C:\\Users\\me\\AppData\); on Windows a hook entry names the folder itself/);
  });
  // A real link on this file system (a junction on Windows).
  const t = profileTree(), linked = join(t.profile, "linked");
  symlinkSync(join(t.profile, "nodejs"), linked, POSIX ? "dir" : "junction");
  await onWindows(() => {
    assert.equal(protect.hookPathRefusal(join(linked, "node.exe"), t.profile)?.code, "HOOK_PATH_LINKED", "win32: through a real link");
    assert.equal(protect.hookPathRefusal(join(linked, "node.exe"), undefined, undefined, "node")?.code, "HOOK_PATH_LINKED", "win32: a node.exe through a real link, wherever it is");
    const launcherLink = join(t.profile, "hooks-linked"); symlinkSync(join(t.profile, "hooks"), launcherLink, POSIX ? "dir" : "junction");
    assert.equal(refusalOf(() => setup.checkHookPaths(t.node, join(launcherLink, "bin", "irontrellis-hook.mjs"), { profile: t.profile, running: t.node }))?.code, "HOOK_PATH_LINKED", "win32: a launcher through a junction");
    assert.equal(protect.hookPathRefusal(t.node, t.profile), undefined, "win32: the same node in its real folder");
    const error = refusalOf(() => setup.checkHookPaths(join(linked, "node.exe"), t.launcher, { profile: t.profile, running: t.node }));
    assert.equal(error?.code, "HOOK_PATH_LINKED", String(error));
    writeSettings(t.project, execEntries(join(linked, "node.exe"), t.launcher));
    const r = route.hookRoute(t.project, t.env, t.launcher, { profile: t.profile, running: t.node });
    assert.equal(r.verified, false);
    for (const line of r.unrecognized) assert.match(line, /\(HOOK_PATH_LINKED: /, line);
  });
});

test("F-C win32: every other shell character is still refused (HOOK_PATH_UNSAFE), and so is a backslash outside a drive path or a second colon", async () => {
  const others = ["$", "`", "\"", "'", "\n", "\r", ";", "&", "|", "<", ">", "(", ")", "{", "}", "*", "?", "[", "]", "!", "#", "~"];
  await onWindows(() => {
    for (const c of others) {
      assert.equal(protect.hookPathRefusal(`C:\\Users\\me\\a${c}b\\node.exe`, PROFILE, plainFs)?.code, "HOOK_PATH_UNSAFE", `win32: ${JSON.stringify(c)}`);
    }
    for (const p of ["Users\\me\\node.exe", "C:\\Users\\me\\a:b\\node.exe", "C:relative\\node.exe"]) {
      assert.equal(protect.hookPathRefusal(p, PROFILE, plainFs)?.code, "HOOK_PATH_UNSAFE", `win32: ${p}`);
    }
    const error = refusalOf(() => setup.checkHookPaths("C:\\Users\\me\\a;b\\node.exe", LAUNCHER, { profile: PROFILE, fs: plainFs, running: NODE }));
    assert.equal(error?.code, "HOOK_REFUSED", String(error));
    assert.match(error.message, /a path with shell characters \(\$, quotes, ;, \|, …\); pass --command$/);
  });
  // The drive-path set is HOOK_PATH_UNSAFE without the backslash, character for character.
  for (let code = 0; code < 128; code += 1) {
    const c = String.fromCharCode(code);
    assert.equal(protect.HOOK_PATH_UNSAFE_DRIVE?.test(c), c !== "\\" && protect.HOOK_PATH_UNSAFE.test(c), `character ${code}`);
  }
});

test("F-C POSIX contrast: the same paths are judged by the shell characters alone; the refusal text as before F-C", { skip: POSIX ? false : "POSIX only" }, () => {
  for (const p of [NODE, "\\\\server\\share\\node.exe", "C:\\Program Files\\nodejs\\node.exe", "/tmp/a;b/node"]) {
    assert.equal(protect.hookPathRefusal(p, PROFILE, plainFs)?.code, "HOOK_PATH_UNSAFE", `POSIX: ${p}`);
  }
  for (const p of ["/usr/local/bin/node", "/opt/elsewhere/node"]) assert.equal(protect.hookPathRefusal(p, PROFILE, { isLink: () => true, realpath: () => "/x" }), undefined, `POSIX: ${p}`);
  const error = refusalOf(() => setup.checkHookPaths("/tmp/a;b/node", "/l/irontrellis-hook.mjs"));
  assert.equal(error?.code, "HOOK_REFUSED");
  assert.equal(error.message, 'cannot write a hook entry for "/tmp/a;b/node" "/l/irontrellis-hook.mjs": a path with shell characters ($, quotes, ;, |, …); pass --command');
});

// Runs unchanged before and after F-C (only APIs both have): the byte-identical contrast.
test("F-C POSIX contrast: install's Claude Code entry, the verified route and the unrecognized text are byte for byte as before F-C", { skip: POSIX ? false : "POSIX only" }, () => {
  // install's Claude Code entry is the shell form, byte for byte.
  assert.deepEqual(claudeCode.install("/bin/sh -c 'w' /n /l"), { path: ".claude/settings.json", content: { hooks: {
    SessionStart: [{ hooks: [{ type: "command", command: "/bin/sh -c 'w' /n /l claude-code SessionStart", timeout: 30 }] }],
    PreToolUse: [{ hooks: [{ type: "command", command: "/bin/sh -c 'w' /n /l claude-code PreToolUse", timeout: 30, onFailure: "block" }] }],
    Stop: [{ hooks: [{ type: "command", command: "/bin/sh -c 'w' /n /l claude-code Stop", timeout: 30 }] }],
    SessionEnd: [{ hooks: [{ type: "command", command: "/bin/sh -c 'w' /n /l claude-code SessionEnd", timeout: 10 }] }],
  } } });
  const t = profileTree(), file = join(t.project, ".claude", "settings.json");
  // The exec form is not the route on POSIX; its lines read as before (the command, no reason).
  writeSettings(t.project, execEntries(t.node, t.launcher));
  assert.deepEqual(route.hookRoute(t.project, t.env, t.launcher, t.profile), { verified: false, files: [], unrecognized: Object.keys(EVENTS).map((e) => `${file}: ${e}: ${t.node}`) });
  // The shell form install writes on POSIX is the verified route, as before.
  const shell = Object.fromEntries(Object.entries(EVENTS).map(([event, timeout]) => [event, [{ hooks: [{ type: "command", command: `${protect.hookEntryProgram(t.node, t.launcher)} claude-code ${event}`, timeout, ...(event === "PreToolUse" ? { onFailure: "block" } : {}) }] }]]));
  writeSettings(t.project, shell);
  assert.deepEqual(route.hookRoute(t.project, t.env, t.launcher, t.profile), { verified: true, unrecognized: [], files: [file] });
});
// UNFINISHED(U-0028): Make the hook launcher refuse a \\localhost UNC path by name (docs/records/UNFINISHED.md).
