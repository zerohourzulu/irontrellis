// MR-477 item 1 (the sweep, Astra's HIGH at fc9d587a): a write decided by a look at a name (existsSync, stat) whose
// error was read as "absent". Only ENOENT (and ENOTDIR, said where used) means absent; any other error refuses, named,
// before anything is written. These arms cover hooks/src/setup.ts (install's settings file; init's config and history)
// and hooks/src/route.ts (writeChoice). Red first: on fc9d587a each arm writes over a name it could not examine.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { macProjectSet } from "./support/mac-account.mjs"; const MAC = macProjectSet(); // MR-586 addendum 8 (3): on macOS each project of this file has a private test account, published before its first host event
const here = fileURLToPath(new URL(".", import.meta.url));
const setup = await import("../dist/setup.js");
const route = await import("../dist/route.js");
const { choiceFile, STATE_HOME_ENV } = await import("../dist/paths.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { CONFIG_FILE } = await import("../dist/config.js");
const claudeCode = PROTOCOLS["claude-code"];
const launcher = resolve(here, "../bin/irontrellis-hook.mjs");

/**
 * The fs stand-in (MR-477): `examine` makes statSync and lstatSync at the named paths throw `code` (EPERM, EACCES: what a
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
/** The names and bytes under `dir`, for "the directory contents stay unchanged". */
const snapshot = (dir) => {
  const out = {};
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) { out[p + "/"] = ""; walk(p); } else out[p] = e.isFile() ? fs.readFileSync(p).toString("base64") : "?"; } };
  walk(dir);
  return out;
};
/** The premise: the stand-in is in force (stat at the name throws the code, existsSync reads false). */
function premise(name, code) {
  assert.throws(() => fs.statSync(name), (e) => e.code === code, "the stand-in makes stat of the name fail with " + code);
  assert.equal(fs.existsSync(name), false, "existsSync reads the failing name as absent (the hazard)");
}

function scratch(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
const initOptions = (root, project, extra = {}) => ({
  protocol: claudeCode, project, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined, agentId: undefined,
  roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now(), ...extra,
});
const refusedWith = (code, what, name) => (error) => error?.name === "HookError" && error.code === "HOOK_REFUSED" && error.message === `${what} ${name} cannot be examined (${code}); nothing was written`;

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 setup.ts install, ${code}: a settings file that cannot be examined is refused, never replaced by a fresh one`, (t) => {
    const root = scratch(t), project = join(root, "project"), settings = join(project, ".claude", "settings.json");
    fs.mkdirSync(join(project, ".claude"), { recursive: true });
    fs.writeFileSync(settings, JSON.stringify({ permissions: { allow: ["Read"] }, theirs: true }, null, 2) + "\n");
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [settings], code, root });
    premise(settings, code);
    let refusal;
    try { setup.install(claudeCode, project, `${process.execPath} ${launcher}`, true, { exec: [process.execPath, launcher] }); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: a new settings file was renamed over the user's)");
    assert.deepEqual(snapshot(root), before, "the destination and the directory contents are unchanged");
    assert.ok(refusedWith(code, "the settings file", settings)(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 route.ts writeChoice, ${code}: a route choice file that cannot be examined is refused, its other projects' choices kept`, (t) => {
    const root = scratch(t), env = { [STATE_HOME_ENV]: join(root, "state") }, file = choiceFile(env);
    fs.mkdirSync(join(root, "state"), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, JSON.stringify({ version: route.ROUTE_CHOICE_VERSION, projects: { "/elsewhere": { choice: "declined", at: "2026-12-01T00:00:00.000Z" } } }, null, 2) + "\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [file], code, root });
    premise(file, code);
    let refusal;
    try { route.writeChoice(env, join(root, "project"), "use-hook", Date.now()); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: the file was rewritten from an empty reading)");
    assert.deepEqual(snapshot(root), before, "the other project's choice is still there");
    assert.ok(refusedWith(code, "the route choice file", file)(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 setup.ts init, ${code}: a config that cannot be examined refuses (without --force) before anything is created`, async (t) => {
    const root = scratch(t), project = join(root, "project"), config = join(project, CONFIG_FILE);
    fs.mkdirSync(project, { recursive: true, mode: 0o700 });
    fs.writeFileSync(config, "{\"theirs\": true}\n");
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [config], code, root });
    premise(config, code);
    let refusal;
    try { await setup.init(initOptions(root, project)); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was created (fc9d587a: a history, its keys and a new config were written)");
    assert.deepEqual(snapshot(root), before, "the destination and the directory contents are unchanged");
    assert.ok(refusedWith(code, "the config", config)(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 setup.ts init, ${code}: a history that cannot be examined is not taken as absent: refused before anything is created`, async (t) => {
    const root = scratch(t), project = join(root, "project"), history = join(project, "history.jsonl");
    fs.mkdirSync(project, { recursive: true, mode: 0o700 });
    fs.writeFileSync(history, "a history this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [history], code, root });
    premise(history, code);
    let refusal;
    try { await setup.init(initOptions(root, project)); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was created (fc9d587a: key files were made beside it, then removed)");
    assert.deepEqual(snapshot(root), before, "the directory contents are unchanged");
    assert.ok(refusedWith(code, "the history", history)(refusal), String(refusal?.message ?? refusal));
  });
}

// ---------------------------------------------------------------- pass 2: refusals.ts:130 (the recorder writes with the witnesses off)
// As hooks/test/witness.test.mjs's pending-rotation test: init and a session through the real CLI, then the recorder is
// called in this process, where the stand-in makes the pending rotation record one that cannot be examined.
const { runBounded } = await import("./support/bounded-child.mjs");
const { tracked } = await import("./support/tmp.mjs");
const { recordToolRefusal } = await import("../dist/refusals.js");
const { loadConfigFile } = await import("../dist/config.js");
const { openHistoryStore } = await import("@ramex-labs/irontrellis");
const STATE_HOME = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const runHook = (args, cwd, stdin = "") => runBounded(process.execPath, [launcher, ...(MAC?.of(cwd)?.args(args) ?? args)], { cwd, env: (MAC?.of(cwd)?.beforeRun(args), MAC?.of(cwd)?.env()) ?? { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME } }, { input: stdin, limitMs: 60_000, what: `irontrellis-hook ${args.join(" ")}` });
for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 refusals.ts recordToolRefusal, ${code}: a pending rotation record that cannot be examined is never "none": the connector refusal is ROTATION_PENDING, the session refusal is refused READ_UNAVAILABLE by the runtime's own look; nothing is appended`, withLinuxAccountSkip({ timeout: 120_000 }), async (t) => {
    const dir = MAC?.create("irontrellis-mr477-hook-") ?? fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-hook-"))));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    assert.equal((await runHook(["init"], dir)).code, 0, "init");
    const start = { session_id: "s-1", transcript_path: `${dir}/t.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" };
    assert.equal((await runHook(["claude-code", "SessionStart"], dir, JSON.stringify(start))).code, 0, "SessionStart");
    const config = loadConfigFile(join(dir, "irontrellis-hook.json"));
    const history = config.history, pending = `${history}.rotation.pending.json`;
    fs.writeFileSync(pending, "{}\n", { mode: 0o600 });
    const head = () => openHistoryStore(history, { inspect: true, witness: false }).state().head;
    const before = head();
    // The looks at the name fail (stat, lstat, existsSync); reading it is left alone, so what decides is each guard's look.
    // Both spellings of the record's name (the store opens the history by its real path: /private/var on macOS), so every host's
    // looks meet the stand-in (pre99, Linux: the Mac had missed the core look by the spelling).
    const realPending = join(fs.realpathSync(dirname(pending)), basename(pending));
    const st = examineStandIn(t, { at: [...new Set([pending, realPending])], code, root: dir, ops: ["statSync", "lstatSync", "existsSync"] });
    premise(pending, code);
    let connector, connectorThrown, session, sessionThrown;
    try { connector = await recordToolRefusal(config, "s-1", { action: "call-mcp", resource: "mcp:b", code: "NO_AUTHORITY", withoutSession: true }, () => Date.now()); } catch (error) { connectorThrown = error; }
    try { session = await recordToolRefusal(config, "s-1", { action: "call-mcp", resource: "mcp:a", code: "NO_AUTHORITY" }, () => Date.now()); } catch (error) { sessionThrown = error; }
    st.restore();
    assert.deepEqual(head(), before, "nothing appended (fc9d587a: the record read as none and the refusals were appended)");
    // The CONNECTOR refusal is decided by the hook's own look (refusals.ts): pending, not recorded.
    assert.equal(connectorThrown, undefined, String(connectorThrown?.message ?? connectorThrown));
    assert.deepEqual(connector, { recorded: false, reason: "ROTATION_PENDING" });
    // The session refusal first opens the agent's runtime, whose own look at the record (core, MR-477) refuses, named, before
    // anything is written (the hook still denies the call: hook.ts records the throw as best effort). Named for Astra.
    assert.equal(session, undefined, "the session refusal is refused by the runtime's own look: " + JSON.stringify(session));
    assert.equal(sessionThrown?.code, "READ_UNAVAILABLE", String(sessionThrown?.message ?? sessionThrown));
    assert.match(sessionThrown.message, new RegExp("^cannot examine the pending rotation file .*rotation\\.pending\\.json \\(" + code + "\\); nothing was written$"));
  });
}
