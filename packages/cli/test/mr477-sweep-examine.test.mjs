// MR-477 item 1 (the sweep, Astra's HIGH at fc9d587a): a write decided by a look at a name (existsSync, stat) whose
// error was read as "absent". Only ENOENT (and ENOTDIR, said where used) means absent; any other error refuses, named,
// before anything is written. These arms cover cli/src/overrides.ts: the disposition-log record (read, and written), and a
// write's choice of log. Red first: on fc9d587a each arm writes a record over, or beside, a name it could not examine.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
const { chooseOverrideLog } = await import("../dist/overrides.js");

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
  fs.mkdirSync(join(root, "home"), { mode: 0o700 });
  const historyPath = join(root, "history.jsonl");
  return { root, historyPath, beside: `${historyPath}.dispositions-binding.json`, o: { historyPath, history: { historyId: `0x${"ab".repeat(32)}` }, env: { IRONTRELLIS_HOME: join(root, "home") } } };
}
const run = (o) => { try { chooseOverrideLog(o, "write").record(); return undefined; } catch (error) { return error; } };

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 overrides.ts readLogBinding, ${code}: a record that cannot be examined refuses like one that cannot be read, never written over`, (t) => {
    const { root, beside, o } = scratch(t);
    fs.writeFileSync(beside, "a record this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [beside], code, root });
    premise(beside, code);
    const refusal = run(o);
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: a new record was renamed over it)");
    assert.deepEqual(snapshot(root), before, "the record and the directory contents are unchanged");
    assert.equal(refusal?.code, "DISPOSITION_LOG_BINDING_UNREADABLE", String(refusal?.message ?? refusal));
    assert.equal(refusal.message, `the record of this history's disposition log cannot be read (${code}); check it or give --disposition-log PATH. Nothing was done`);
  });

  test(`MR-477 overrides.ts writeLogBinding, ${code}: with --disposition-log, a record that cannot be examined is not written over`, (t) => {
    const { root, beside, o } = scratch(t);
    fs.writeFileSync(beside, "a record this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [beside], code, root });
    premise(beside, code);
    const refusal = run({ ...o, explicitLog: join(root, "chosen.jsonl") });
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: a new record was renamed over it)");
    assert.deepEqual(snapshot(root), before, "the record and the directory contents are unchanged");
    assert.equal(refusal?.code, "DISPOSITION_LOG_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.equal(refusal.message, `the record of this history's disposition log could not be written durably (${code}); it is left as it was before this write`);
  });

  test(`MR-477 overrides.ts chooseOverrideLog, ${code}: a candidate log that cannot be examined refuses a write's choice before any record names a log`, (t) => {
    const { root, historyPath, o } = scratch(t);
    const log = `${historyPath}.dispositions.jsonl`;
    fs.writeFileSync(log, "lines this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [log], code, root });
    premise(log, code);
    const refusal = run(o);
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: a record naming another log was written)");
    assert.deepEqual(snapshot(root), before, "the directory contents are unchanged");
    assert.equal(refusal?.code, "DISPOSITION_LOG_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.equal(refusal.message, `the disposition log ${log} cannot be examined (${code}); nothing was done`);
  });
}

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 overrides.ts historyAt, ${code}: a history that cannot be examined is never taken as one being created (no PENDING record is planned)`, (t) => {
    const { root, historyPath, o } = scratch(t);
    fs.writeFileSync(historyPath, "a history this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [historyPath], code, root });
    premise(historyPath, code);
    const choice = chooseOverrideLog({ historyPath, env: o.env }, "write");
    choice.record();
    st.restore();
    // The folder probe of the default log's choice (made and removed again, on fc9d587a too) is not a record.
    assert.deepEqual(st.changes.filter((c) => !c.includes(".irontrellis-write-probe-")), [], "nothing was written");
    assert.deepEqual(snapshot(root), before, "the directory contents are unchanged");
    assert.equal(choice.creating, undefined, "not a history being created (fc9d587a: read as absent, so the write would first put a PENDING record beside it)");
    assert.equal(choice.notice, `The history ${historyPath} exists but cannot be read (it cannot be examined: ${code}); the record of its disposition log is left as it is, and this run uses ${choice.log}.`);
  });
}

// ---------------------------------------------------------------- pass 2: dispositions-commands.ts:69
const { signedNoticeLookup } = await import("../dist/dispositions-commands.js");
for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 dispositions-commands.ts signedNoticeLookup, ${code}: a log that cannot be examined is named unreadable, never passed over as absent`, (t) => {
    const { root, historyPath, o } = scratch(t);
    const log = `${historyPath}.dispositions.jsonl`;
    fs.writeFileSync(log, "lines this account cannot examine\n", { mode: 0o600 });
    const savedHome = process.env.IRONTRELLIS_HOME;
    process.env.IRONTRELLIS_HOME = o.env.IRONTRELLIS_HOME;
    t.after(() => { if (savedHome === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = savedHome; });
    const before = snapshot(root);
    const st = examineStandIn(t, { at: [log], code, root });
    premise(log, code);
    const lookup = signedNoticeLookup(historyPath, o.history.historyId);
    const shown = lookup({ intentId: "intent:mr477", noticeSha256: "0x" + "00".repeat(32) });
    st.restore();
    assert.deepEqual(snapshot(root), before);
    assert.equal(shown.text, null);
    assert.equal(shown.note, `no local disposition log holds this intent's line (unreadable: ${log}), so the text shown cannot be displayed here`, "fc9d587a: the log was passed over as absent");
  });
}
