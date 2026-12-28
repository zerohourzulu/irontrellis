// MR-479 item 1 (the sweep, Astra's HIGH at 62a18e8c): a lenient read (undefined on any failure) whose result feeds a
// later write or replace. Only a missing file starts empty; a file that is there but cannot be loaded (cannot be opened
// or read after a successful stat, or invalid content) refuses, named, before anything is written or replaced. These arms
// cover hooks/src/setup.ts ensureConnector (the connector key file) and hooks/src/hook.ts admitSession (the session key
// file). Red first: on 62a18e8c each arm replaces the file (and appends to the history).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
const setup = await import("../dist/setup.js");
const hook = await import("../dist/hook.js");
const { connectorKeyFile, routeSessionFile } = await import("../dist/paths.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { openHistoryStore } = await import("@ramex-labs/irontrellis");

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
/** The names and bytes under `dir`, for "the directory contents stay unchanged". */
const snapshot = (dir) => {
  const out = {};
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) { out[p + "/"] = ""; walk(p); } else out[p] = e.isFile() ? fs.readFileSync(p).toString("base64") : "?"; } };
  walk(dir);
  return out;
};
/** The premise: the name is examined fine (lstat works), but opening it fails with the code (the seam after a successful stat). */
function openFails(name, code) {
  assert.ok(fs.lstatSync(name).isFile(), "lstat of the name works");
  assert.throws(() => fs.openSync(name, "r"), (e) => e.code === code, "opening it fails with " + code);
}
const OPEN = ["openSync", "readFileSync"];

async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr479-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project");
  fs.mkdirSync(dir, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  const config = result.config;
  const owner = hook.openOwner(config, () => Date.now(), "admin");
  t.after(() => owner.close?.());
  const head = () => JSON.stringify(openHistoryStore(config.history, { inspect: true, witness: false }).state().head);
  return { root, dir, config, owner, head };
}
const bytes = (p) => fs.readFileSync(p).toString("base64");
const listing = (d) => fs.readdirSync(d).sort();

for (const [variant, code] of [["invalid JSON", undefined], ["open fails after stat (EPERM)", "EPERM"], ["open fails after stat (EACCES)", "EACCES"]]) {
  test(`MR-479 setup.ts ensureConnector, ${variant}: a connector key file that cannot be loaded is not replaced; nothing is admitted`, async (t) => {
    const p = await project(t);
    const keyFile = connectorKeyFile(p.config.history);
    assert.ok(fs.existsSync(keyFile), "init made the connector key file");
    if (code === undefined) fs.writeFileSync(keyFile, "not json\n", { mode: 0o600 });
    const before = bytes(keyFile), head = p.head();
    const st = code === undefined ? undefined : examineStandIn(t, { at: [keyFile], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(keyFile, code);
    let refusal;
    // Past the connector session's TTL (365 days): its session is no longer live, so the core's one-live-session rule no
    // longer stands in the way, and 62a18e8c admitted a new session and wrote its key over the file it could not read.
    const later = Date.now() + 400 * 86_400_000, owner = hook.openOwner(p.config, () => later, "admin");
    t.after(() => owner.close?.());
    try { await setup.ensureConnector(owner, p.config, later); } catch (error) { refusal = error; }
    st?.restore();
    assert.equal(bytes(keyFile), before, "the key file is unchanged (62a18e8c: replaced by a new session's key)");
    assert.equal(p.head(), head, "nothing appended (62a18e8c: a new connector session was admitted)");
    const why = code === undefined ? "it is not valid JSON" : `it cannot be opened (${code})`;
    assert.equal(refusal?.message, `the connector key file ${keyFile} cannot be loaded (${why}); nothing was admitted or replaced: preserve the file and have the owner review the connector key and session before retrying`);
  });

  test(`MR-479 hook.ts admitSession, ${variant}: a session key file that cannot be loaded is not replaced; the live session is not fenced`, async (t) => {
    const p = await project(t);
    await hook.admitSession(p.owner, p.config, "s-1", Date.now());
    const keyFile = hook.sessionKeyFile(p.config, "s-1"), sessions = join(keyFile, "..");
    if (code === undefined) fs.writeFileSync(keyFile, "not json\n", { mode: 0o600 });
    const before = bytes(keyFile), head = p.head(), names = listing(sessions);
    const st = code === undefined ? undefined : examineStandIn(t, { at: [keyFile], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(keyFile, code);
    let refusal;
    try { await hook.admitSession(p.owner, p.config, "s-1", Date.now()); } catch (error) { refusal = error; }
    st?.restore();
    assert.equal(bytes(keyFile), before, "the key file is unchanged (62a18e8c: a new key was written over it)");
    assert.equal(p.head(), head, "nothing appended (62a18e8c: the live session was fenced and a new one admitted)");
    assert.deepEqual(listing(sessions), names, "the sessions folder holds the same names");
    const why = code === undefined ? "it is not valid JSON" : `it cannot be opened (${code})`;
    assert.equal(refusal?.message, `the session key file ${keyFile} cannot be loaded (${why}); nothing was fenced, admitted or replaced: check it, or move it aside, then start the session again`);
  });
}

// ---------------------------------------------------------------- hook.ts SessionStart: the session's route record
for (const [variant, code] of [["invalid JSON", undefined], ["open fails after stat (EPERM)", "EPERM"], ["open fails after stat (EACCES)", "EACCES"]]) {
  test(`MR-479 hook.ts SessionStart route record, ${variant}: a record that cannot be loaded is not written over; the start says so`, async (t) => {
    const p = await project(t);
    const env = { IRONTRELLIS_HOME: join(p.root, "state"), CLAUDE_PROJECT_DIR: p.dir };
    const io = { env, cwd: p.dir, now: () => Date.now() };
    const start = { session_id: "s-1", transcript_path: `${p.dir}/t.jsonl`, cwd: p.dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" };
    await hook.runHook(PROTOCOLS["claude-code"], "SessionStart", start, io);
    const record = routeSessionFile(env, "s-1");
    assert.ok(fs.existsSync(record), "the first start recorded the session's route");
    if (code === undefined) fs.writeFileSync(record, "not json\n", { mode: 0o600 });
    const before = bytes(record);
    const st = code === undefined ? undefined : examineStandIn(t, { at: [record], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(record, code);
    let reply, thrown;
    try { reply = await hook.runHook(PROTOCOLS["claude-code"], "SessionStart", start, io); } catch (error) { thrown = error; }
    st?.restore();
    assert.equal(thrown, undefined, String(thrown?.message ?? thrown));
    assert.equal(bytes(record), before, "the route record is unchanged (62a18e8c: read as none and written over)");
    const why = code === undefined ? "it is not valid JSON" : `it cannot be opened (${code})`;
    const text = `IronTrellis: this session's route record ${record} could not be loaded (${why}); it was left as it is, and this session's route was not recorded: check it, or move it aside, then start the session again`;
    assert.ok(JSON.stringify(reply).includes(JSON.stringify(text).slice(1, -1)), `the start's warning names it: ${JSON.stringify(reply).slice(0, 600)}`);
  });
}
