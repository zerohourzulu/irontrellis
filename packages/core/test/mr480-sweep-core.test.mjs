// MR-480 item 1 (the sweep, Astra's HIGH at ee58edb3): a lenient read whose result feeds an authorization decision. Here
// core/src/rotation-pending.ts readPendingRotation: a prepared-rotation record that is there but cannot be read was read
// as garbage (null), which the writers pass over as "no record": the authority check (and the witness session's
// outstanding check) then let writes through that could fork a witness. Red first: on ee58edb3 the check finds nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { createLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { pendingRotationPathFor, rotationAuthorityFinding } = await import("../src/rotation-pending.ts");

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


for (const code of ["EPERM", "EACCES"]) {
  test(`MR-480 rotation-pending.ts readPendingRotation, ${code}: a record that cannot be read after a successful look refuses, never reads as garbage`, async (t) => {
    const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr480-"))));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const historyFile = join(dir, "history.jsonl");
    const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
    await owner.createAgent({ id: "bea" });
    owner.close();
    const state = openHistoryStore(historyFile, { inspect: true, witness: false }).state();
    const pending = pendingRotationPathFor(historyFile);
    fs.writeFileSync(pending, "a prepared rotation this account cannot read\n", { mode: 0o600 });
    const before = fs.readFileSync(pending);
    const st = examineStandIn(t, { at: [pending], code, root: dir, ops: OPEN });
    openFails(pending, code);
    let finding, refusal;
    try { finding = rotationAuthorityFinding(historyFile, state); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(fs.readFileSync(pending), before);
    assert.equal(finding, undefined);
    assert.equal(refusal?.code, "READ_UNAVAILABLE", `refused (ee58edb3: read as garbage, so no finding and writes go on): ${String(refusal?.message ?? refusal)}`);
    assert.equal(refusal.message, `cannot read the pending rotation file ${pending} (${code}); nothing was written`);
  });
}
