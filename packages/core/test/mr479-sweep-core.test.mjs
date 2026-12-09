// MR-479 item 1 (the sweep, Astra's HIGH at 62a18e8c): a lenient read (empty on any failure) whose result feeds a later
// write or replace. Only a missing file starts empty; a file that is there but cannot be loaded refuses, named, before it
// is replaced or removed. These arms cover core/src/operator-records.ts (readCache feeding writeCache: the operator
// state) and core/src/refusal-counts.ts (an orphaned claim removed after a failed read). Red first: on 62a18e8c the
// operator state is replaced from an empty reading, and the claim (with its counts) is removed unread.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname, tmpdir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { tracked } from "./support/tmp.mjs";
const records = await import("../src/operator-records.ts");
const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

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

const bytes = (p) => fs.readFileSync(p).toString("base64");
function scratch(t) {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr479-"))));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

for (const [variant, code] of [["invalid JSON", undefined], ["open fails after stat (EPERM)", "EPERM"], ["open fails after stat (EACCES)", "EACCES"]]) {
  test(`MR-479 operator-records.ts readCache -> writeCache, ${variant}: operator state that cannot be loaded is never replaced`, (t) => {
    const home = join(scratch(t), "home");
    fs.mkdirSync(home, { mode: 0o700 });
    const path = records.cachePath(home);
    if (code === undefined) fs.writeFileSync(path, "not json\n", { mode: 0o600 });
    else {
      const seeded = records.emptyCache();
      seeded.acks["2026-12-08"] = { seeded: 1 };
      assert.equal(records.writeCache(home, seeded), true, "a loaded cache is written as before");
    }
    const before = bytes(path);
    const st = code === undefined ? undefined : examineStandIn(t, { at: [path], code, root: home, ops: OPEN });
    if (code !== undefined) openFails(path, code);
    const cache = records.readCache(home);
    cache.acks["2026-12-08"] = { mr479: 1 };
    const written = records.writeCache(home, cache);
    st?.restore();
    assert.equal(bytes(path), before, "the operator state is unchanged (62a18e8c: replaced from an empty reading)");
    assert.equal(written, false, "the write is refused");
    const why = code === undefined ? "it is not valid JSON" : `it cannot be opened (${code})`;
    assert.equal(records.cacheWriteRefusal?.(cache), `the operator state ${path} could not be loaded (${why}); it was left as it is and not updated: check it, or move it aside, then run the command again`);
  });
}

// refusal-counts.ts: as rate-limit-count.test.mjs's crash tests (a dead process's claim file on this host).
const HOUR = 3_600_000;
async function rates(t) {
  const dir = scratch(t);
  const config = { historyFile: join(dir, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() };
  const owner = await core.createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  const bea = generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: bea.credential, expiresAt: Date.now() + HOUR });
  const rt = core.openLocalRuntime({ ...config, session: "session:bea", signHash: signHashWith(bea), witness: false });
  const head = () => JSON.stringify(core.openHistoryStore(config.historyFile, { inspect: true, witness: false }).state().head);
  return { dir, h: config.historyFile, rt, head };
}
const line = (batchId, count) => `${JSON.stringify({ version: core.RATE_COUNT_PENDING_VERSION, actorId: "bea", batchId, count, firstAttemptAt: Date.now() - 1000, lastAttemptAt: Date.now() - 500, merged: false, saturated: false })}\n`;
const deadPid = () => spawnSync(process.execPath, ["-e", ""]).pid;

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-479 refusal-counts.ts flush, ${code}: an orphaned claim that cannot be read after a successful stat is kept, never removed unread`, async (t) => {
    const f = await rates(t);
    const claim = join(dirname(f.h), `${basename(core.rateCountPendingPathFor(f.h))}.claimed.${hostname()}.${deadPid()}.deadbeef`);
    fs.writeFileSync(claim, line("ratelimit:47900000000000000000000000000001", 7), { mode: 0o600 });
    const before = bytes(claim), head = f.head();
    const st = examineStandIn(t, { at: [claim], code, root: f.dir, ops: OPEN });
    openFails(claim, code);
    let refusal;
    try { await f.rt.flushRateCounts("bea"); } catch (error) { refusal = error; }
    st.restore();
    assert.ok(fs.existsSync(claim), "the claim is still there (62a18e8c: removed, its 7 counts never read)");
    assert.equal(bytes(claim), before);
    assert.equal(f.head(), head, "nothing appended");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.equal(refusal.message, `the rate-limit count file ${claim} cannot be read (${code}); it was left as it is, and nothing was replaced or removed: check it, then flush again`);
  });
}
