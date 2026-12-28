// MR-481 item 1 (Astra HIGH at 4206473b): findConfigFile looked for the config with existsSync, which answers false for a name
// that cannot be examined (EACCES, EPERM, ELOOP). The walk then went on to an ANCESTOR's config, or read the project as
// unconfigured. Now a level that cannot be examined refuses (CONFIG_INVALID, named), and the refusal reaches routeStatus,
// pluginEvent (a tool call is denied) and failOpenForRoute (never fail-open). Red at 4206473b: the ancestor's permissive config was
// used. Controls: a genuinely missing config (ENOENT) and a component that is not a folder (ENOTDIR) still walk up, as before.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
const here = dirname(fileURLToPath(import.meta.url));
const launcher = resolve(here, "../bin/irontrellis-hook.mjs");
const { runBounded } = await import("./support/bounded-child.mjs");
const { tracked } = await import("./support/tmp.mjs");
const config = await import("../dist/config.js");
const route = await import("../dist/route.js");
const { failOpenForRoute } = await import("../dist/hook.js");
const STATE_HOME = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const runHook = (args, cwd) => runBounded(process.execPath, [launcher, ...args], { cwd, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME } }, { input: "", limitMs: 60_000, what: `irontrellis-hook ${args.join(" ")}` });

/**
 * The fs stand-in (MR-477, reused for MR-479): `examine` makes statSync and lstatSync at the named paths throw `code` (EPERM, EACCES: what a
 * Redirection Guard or an ACL gives) and existsSync answer false there (what existsSync does with any error), while `when`
 * holds; openSync and readFileSync at those exact paths fail the same way (the name cannot be opened either; `ops` narrows
 * this to the looks an arm is about; after `limit` refusals the name answers again, so a loop that never ends on fc9d587a
 * ends in the red run). Every
 * change under `root` (an open for writing, mkdir, rename, link, unlink, rm, writeFile, copyFile) is recorded in
 * `changes`, so "nothing was created or changed" is checked directly, a file made and removed again included. No
 * product seam: node:fs is patched and syncBuiltinESMExports() carries it to the product's named imports.
 */
function examineStandIn(t, { at, code, root, when = () => true, ops = ["statSync", "lstatSync", "existsSync", "readFileSync", "openSync"], limit = Infinity }) {
  const blocked = at.map((p) => resolve(p));
  const inRoot = (p) => typeof p === "string" && (resolve(p) === resolve(root) || resolve(p).startsWith(resolve(root) + sep));
  const state = { hits: 0, changes: [] };
  const saved = {};
  const real = (name) => saved[name] ?? fs[name];
  const refused = (p, name) => ops.includes(name) && state.hits < limit && typeof p === "string" && blocked.includes(resolve(p)) && when();
  const fail = (syscall, p) => Object.assign(new Error(`${code}: stand-in for a name that cannot be examined, ${syscall} '${resolve(p)}'`), { code, errno: code === "EACCES" ? -13 : -1, syscall, path: resolve(p) });
  const writes = (flags) => typeof flags === "number" ? (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_APPEND)) !== 0 : typeof flags === "string" && /[wa+]/.test(flags);
  const wrap = {
    statSync: (r) => function (p, ...rest) { if (refused(p, "statSync")) { state.hits += 1; throw fail("stat", p); } return r.call(this, p, ...rest); },
    lstatSync: (r) => function (p, ...rest) { if (refused(p, "lstatSync")) { state.hits += 1; throw fail("lstat", p); } return r.call(this, p, ...rest); },
    existsSync: (r) => function (p) { if (refused(p, "existsSync")) { state.hits += 1; return false; } return r.call(this, p); },
    readFileSync: (r) => function (p, ...rest) { if (refused(p, "readFileSync")) { state.hits += 1; throw fail("open", p); } return r.call(this, p, ...rest); },
    openSync: (r) => function (p, flags, ...rest) {
      if (refused(p, "openSync")) { state.hits += 1; throw fail("open", p); }
      if (inRoot(p) && writes(flags ?? "r")) state.changes.push(`open ${p}`);
      return r.call(this, p, flags, ...rest);
    },
  };
  for (const name of ["mkdirSync", "renameSync", "linkSync", "unlinkSync", "rmSync", "writeFileSync", "copyFileSync", "symlinkSync"]) {
    wrap[name] = (r) => function (p, ...rest) { if (inRoot(p) || inRoot(rest[0])) state.changes.push(`${name.replace(/Sync$/, "")} ${p}${typeof rest[0] === "string" ? " " + rest[0] : ""}`); return r.call(this, p, ...rest); };
  }
  for (const [name, make] of Object.entries(wrap)) { saved[name] = fs[name]; fs[name] = make(saved[name]); }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, r] of Object.entries(saved)) fs[name] = r; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore, realExists: (p) => real("existsSync")(p) });
}

/** An ancestor with a PERMISSIVE config (failOpen on), and a project below it that has its own config file. */
async function tree(t) {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-"))));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const ancestor = join(root, "ancestor"), project = join(ancestor, "project");
  fs.mkdirSync(project, { recursive: true });
  assert.equal((await runHook(["init"], ancestor)).code, 0, "init the ancestor");
  const ancestorConfig = join(ancestor, "irontrellis-hook.json");
  fs.writeFileSync(ancestorConfig, JSON.stringify({ ...JSON.parse(fs.readFileSync(ancestorConfig, "utf8")), failOpen: true }, null, 2) + "\n");
  const projectConfig = join(project, "irontrellis-hook.json");
  fs.copyFileSync(ancestorConfig, projectConfig);
  const env = { ...process.env, IRONTRELLIS_HOME: STATE_HOME, CLAUDE_PROJECT_DIR: project };
  return { root, ancestor, project, ancestorConfig, projectConfig, env };
}
const refusedLookup = (e, path, code) => e?.code === "CONFIG_INVALID" && e.message === `the config file ${path} could not be examined (${code}): IronTrellis cannot tell which config applies here and does not use another folder's instead; fix it or move it aside`;

for (const code of ["EACCES", "EPERM", "ELOOP"]) {
  test(`MR-481 item 1 (Astra HIGH at 4206473b, named), ${code}: a project config that cannot be examined refuses; the ancestor's permissive config is never used, routeStatus refuses, a plugin tool call is denied, failOpenForRoute is false`, async (t) => {
    const s = await tree(t);
    // The control first, with nothing in the way: the project's own config is found, and the ancestor's is failOpen (permissive).
    assert.equal(config.findConfigFile(s.project), s.projectConfig, "premise: the project's own config is found");
    assert.equal(config.loadConfigFile(s.ancestorConfig).failOpen, true, "premise: the ancestor's config is permissive");
    const st = examineStandIn(t, { at: [s.projectConfig], code, root: s.root, ops: ["statSync", "lstatSync", "existsSync"] });
    let thrown, got; try { got = config.findConfigFile(s.project); } catch (error) { thrown = error; }
    assert.ok(refusedLookup(thrown, s.projectConfig, code), "refused, named (4206473b: the ancestor's config was used): " + (thrown?.message ?? "returned " + got));
    assert.deepEqual(config.lookupConfigFile(s.project), { kind: "refused", path: s.projectConfig, why: code });
    assert.throws(() => config.loadConfig(s.env, s.project), (e) => refusedLookup(e, s.projectConfig, code), "loadConfig refuses, never loads the ancestor's");
    assert.throws(() => route.routeStatus(s.env, s.project), (e) => refusedLookup(e, s.projectConfig, code), "routeStatus refuses, never 'unconfigured' or the ancestor's");
    assert.equal(failOpenForRoute(s.env, s.project, "cc-481"), false, "never fail-open (the ancestor's config would answer true)");
    let forwarded = false;
    const reply = await route.pluginEvent("PreToolUse", { session_id: "cc-481", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(s.project, "a.txt"), content: "x" } },
      { env: s.env, cwd: s.project }, async () => { forwarded = true; return { stdout: "", stderr: "", exitCode: 0 }; });
    assert.equal(forwarded, false, "the guard was not run with another folder's config");
    assert.equal(reply.exitCode, 2, "a plugin tool call is denied: " + reply.stdout + reply.stderr);
    assert.match(reply.stderr, /IronTrellis · DENY: the config file .* could not be examined/);
    const start = await route.pluginEvent("SessionStart", { session_id: "cc-481", cwd: s.project, hook_event_name: "SessionStart", source: "startup" }, { env: s.env, cwd: s.project }, async () => { forwarded = true; return { stdout: "", stderr: "", exitCode: 0 }; });
    assert.equal(forwarded, false); assert.notEqual(start.exitCode, 0, "SessionStart answers the reason");
    assert.deepEqual(st.changes, [], "nothing was written");
  });
}

test("MR-483 item 2: a project config that is a link leading NOWHERE (dangling) is refused, never read as absent: the ancestor's permissive config is not used", async (t) => {
  // Red at a0ef71ee: stat followed the link, met ENOENT, and the walk went on to the ancestor's config.
  const s = await tree(t);
  fs.rmSync(s.projectConfig);
  let made = true; try { fs.symlinkSync(join(s.root, "nowhere.json"), s.projectConfig); } catch (error) { made = error?.code; }
  if (made !== true) { assert.equal(process.platform, "win32", "only Windows may refuse this account a symbolic link (" + made + ")"); t.skip("this Windows account cannot create a symbolic link (" + made + "): the lstat-first look is shared with the stand-in arms above"); return; }
  let thrown, got; try { got = config.findConfigFile(s.project); } catch (error) { thrown = error; }
  assert.ok(refusedLookup(thrown, s.projectConfig, "it is a link that leads nowhere"), "refused (a0ef71ee: " + (thrown?.message ?? "returned " + got) + ")");
  assert.equal(failOpenForRoute(s.env, s.project), false, "never fail-open (the ancestor's config would answer true)");
  // Contrast: a link that leads to a real config is found (followed), as before.
  fs.rmSync(s.projectConfig); fs.symlinkSync(s.ancestorConfig, s.projectConfig);
  assert.equal(config.findConfigFile(s.project), s.projectConfig, "a link to a real config: found");
});

test("MR-481 item 1 controls: a config that is genuinely missing (ENOENT) walks up to the ancestor's, as before; a component that is not a folder (ENOTDIR) too; none at any level is absent", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const s = await tree(t);
  fs.rmSync(s.projectConfig);
  // Passes at 4206473b too (the behaviour kept): only findConfigFile and failOpenForRoute, the API both trees have.
  assert.equal(config.findConfigFile(s.project), s.ancestorConfig, "ENOENT: the ancestor's");
  // rc.4 (MR-586 addendum 9 (a)): on macOS and Linux fail-open comes from the account's approval alone, never from a project
  // file found by this lookup, an ancestor's included (src/hook.ts failOpenForRoute: "A legacy route lookup can never
  // establish account approval"). Elsewhere the ancestor's failOpen applies, as before.
  if (process.platform === "darwin" || process.platform === "linux") assert.equal(failOpenForRoute(s.env, s.project), false, "the ancestor's failOpen does not apply on an account platform: fail-open comes from the account's approval alone");
  else assert.equal(failOpenForRoute(s.env, s.project), true, "and its failOpen applies, as before (the user's choice in that folder)");
  const file = join(s.project, "a-file"); fs.writeFileSync(file, "x\n");
  assert.equal(config.findConfigFile(join(file, "below")), s.ancestorConfig, "ENOTDIR: a component that is not a folder walks up");
  const bare = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-none-"))));
  t.after(() => fs.rmSync(bare, { recursive: true, force: true }));
  const none = config.findConfigFile(bare);
  assert.ok(none === undefined || !none.startsWith(bare + sep), "no config at the folder or below it: " + String(none));
});

// The next three rows bind no account and start no process, so they run on Linux too. The names of the hosts' own files are read on macOS and Linux only.
const HOST_FILES = { skip: process.platform === "win32" && "Windows: the lookup reads no host's own project file" };
/** A folder with a config, a project below it without one, and a plain file in the project. */
function plainTree() {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-plain-")))), ancestor = join(root, "ancestor"), project = join(ancestor, "project");
  fs.mkdirSync(project, { recursive: true });
  const above = join(ancestor, "irontrellis-hook.json"), file = join(project, "a-file"), host = join(project, "irontrellis-hook.claude-code.json");
  fs.writeFileSync(above, "{}\n"); fs.writeFileSync(file, "x\n");
  return { root, project, above, file, host };
}

test("the lookup goes on above a component that is not a folder, whatever the depth, and only when both looks say so", HOST_FILES, (t) => {
  const s = plainTree();
  assert.deepEqual(config.lookupConfigFile(s.project), { kind: "found", path: s.above }, "the control: a project without a config");
  for (const below of [s.file, join(s.file, "below"), join(s.file, "below", "deeper")]) assert.deepEqual(config.lookupConfigFile(below), { kind: "found", path: s.above }, below);
  const hosts = join(s.file, "below", "irontrellis-hook.claude-code.json");
  examineStandIn(t, { at: [hosts], code: "EACCES", root: s.root, ops: ["lstatSync"] });
  assert.deepEqual(config.lookupConfigFile(join(s.file, "below")), { kind: "refused", path: hosts, why: "cannot inspect the project policy" }, "the second look gives another answer");
});

test("a project that holds a host's own file and no original policy refuses, also for a path below that file: the walk stops at the project, never at the config above", HOST_FILES, () => {
  const s = plainTree();
  fs.writeFileSync(s.host, "{}\n");
  for (const start of [s.project, s.host, join(s.host, "below"), join(s.file, "below")]) assert.deepEqual(config.lookupConfigFile(start), { kind: "refused", path: s.host, why: "the original project policy is missing" }, start);
});

test("a host's own file that answers ENOTDIR beside a policy that is merely absent (ENOENT) refuses", HOST_FILES, (t) => {
  const s = plainTree();
  const st = examineStandIn(t, { at: [s.host], code: "ENOTDIR", root: s.root, ops: ["lstatSync"] });
  assert.deepEqual(config.lookupConfigFile(s.project), { kind: "refused", path: s.host, why: "cannot inspect the project policy" });
  assert.equal(st.hits, 1, "the stand-in answered the second look");
});

test("MR-481 item 1, the real thing on POSIX: a project folder this account cannot search (mode 0600) refuses with EACCES, never the ancestor's config", { skip: (process.platform === "win32" && "Windows: the stand-in arms above carry it (no POSIX modes)") || (process.getuid?.() === 0 && "root searches any folder") }, async (t) => {
  const s = await tree(t);
  fs.chmodSync(s.project, 0o600);
  let thrown, got; try { got = config.findConfigFile(s.project); } catch (error) { thrown = error; } finally { fs.chmodSync(s.project, 0o700); }
  assert.ok(refusedLookup(thrown, s.projectConfig, "EACCES"), "refused (4206473b: the ancestor's config): " + (thrown?.message ?? "returned " + got));
});
