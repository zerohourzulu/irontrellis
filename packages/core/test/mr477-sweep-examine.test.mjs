// MR-477 item 1 (the sweep, Astra's HIGH at fc9d587a): a write decided by a look at a name (existsSync, stat) whose
// error was read as "absent". Only ENOENT (and ENOTDIR, said where used) means absent; any other error refuses, named,
// before anything is created, replaced or removed. These arms cover core/src/owner.ts: the owner key file's archive, the
// key-file settlement after a rotation (owner key and next key), and createLocalOwner's "no history there yet" check.
// Red first: on fc9d587a each arm writes over (or creates beside) a name it could not examine.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const signer = await import("../src/signer.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, openLocalOwner: openLocalOwnerDefault } = await import("../src/owner.ts");
const { IronTrellisError } = await import("../src/input.ts");
// As owner-key-rotation.test.mjs: the format-1 owner API (named for every handle), no next key at creation.
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const openLocalOwner = (options) => openLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const TD = { protocol: "irontrellis", version: "1", deploymentId: "mr477-sweep" };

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

async function setup(t, extra = {}) {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let tick = 100;
  const config = { historyFile: join(dir, "history.jsonl"), owner: "operations", controller: "operator", now: () => (tick += 1), domain: TD, nextKey: false, ...extra };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  return { owner, config, dir, history: config.historyFile };
}
const bytes = (p) => fs.readFileSync(p).toString("base64");
const forcedWin32 = async (fn) => {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
};
/** The win32 outcome (MR-488): the rotation refused whole at its own look at the key file; nothing committed or changed; the next open is on the old key. */
async function refusedWhole(owner, config, keyPath, pending, retired, oldKey, restore, wrap = (fn) => fn()) {
  const before = fs.readFileSync(config.historyFile, "utf8");
  await assert.rejects(wrap(() => owner.rotateOwnerKey({ reason: "mr477" })), (e) => e.code === "KEY_UNAVAILABLE" && /cannot be examined/.test(e.message) && e.mayHaveCommitted === false);
  restore();
  assert.equal(fs.readFileSync(config.historyFile, "utf8"), before, "nothing was committed");
  assert.equal(bytes(keyPath), oldKey, "the owner key file is unchanged");
  assert.equal(fs.existsSync(pending), false, "nothing was left staged");
  assert.equal(fs.existsSync(retired), false, "nothing was archived");
  owner.close();
  const reopened = openLocalOwner(config);
  await reopened.createRole({ id: "desk" });
  assert.equal(signer.loadOwnerKeyFile(keyPath).keyId, "owner:1", "the next open is on the old key");
  reopened.close();
}

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 owner.ts archiveOwnerKeyFile, ${code}: a retired-key name that cannot be examined is never written over; the old key file stays`, async (t) => {
    const { owner, dir, history } = await setup(t);
    const keyPath = signer.ownerKeyPathFor(history), retired = signer.retiredOwnerKeyPathFor(history, "owner:1"), pending = signer.pendingOwnerKeyPathFor(history);
    fs.writeFileSync(retired, "another program's bytes\n", { mode: 0o600 });
    const oldKey = bytes(keyPath), planted = bytes(retired);
    const st = examineStandIn(t, { at: [retired], code, root: dir });
    premise(retired, code);
    const result = await owner.rotateOwnerKey({ reason: "mr477" });
    st.restore();
    assert.equal(bytes(retired), planted, "the retired-key name that could not be examined is unchanged (fc9d587a: written over)");
    assert.equal(bytes(keyPath), oldKey, "the owner key file is not replaced while its archive is refused");
    assert.equal(fs.existsSync(pending), true, "the staged key stays pending: the settlement's refusal leaves it for the next open");
    assert.equal(result.keyFile, pending, "the rotation reports the key file as still pending");
    assert.equal(result.retiredKeyFile, undefined);
    owner.close();
  });

  test(`MR-477 owner.ts settleOwnerKeyFiles, ${code}: an owner key file that cannot be examined is neither replaced nor left unarchived`, async (t) => {
    const { owner, config, dir, history } = await setup(t);
    const keyPath = signer.ownerKeyPathFor(history), pending = signer.pendingOwnerKeyPathFor(history), retired = signer.retiredOwnerKeyPathFor(history, "owner:1");
    const oldKey = bytes(keyPath);
    let st;
    // Only the looks at the name fail: the rotation loads the key file it signs with after staging (that read is not the decision here).
    st = examineStandIn(t, { at: [keyPath], code, root: dir, when: () => st !== undefined && st.realExists(pending), ops: ["statSync", "lstatSync", "existsSync"] });
    assert.equal(fs.existsSync(keyPath), true, "before the key is staged the name is examined as usual");
    // MR-488 (r14 itagent, real Windows), an EXPECTATION CHANGE named: with no O_NOFOLLOW (win32) the key loader looks at the name
    // before it opens it (MR-483 item 1), so the rotation's own load of the key file is the decision: refused whole, nothing changed.
    if (process.platform === "win32") { await refusedWhole(owner, config, keyPath, pending, retired, oldKey, () => st.restore()); return; }
    const result = await owner.rotateOwnerKey({ reason: "mr477" });
    st.restore();
    assert.ok(st.hits > 0, "the settlement looked at the owner key file while the stand-in was in force");
    assert.equal(bytes(keyPath), oldKey, "the owner key file is unchanged (fc9d587a: replaced by the pending key, the old key never archived)");
    assert.equal(fs.existsSync(retired), false, "nothing archived");
    assert.equal(fs.existsSync(pending), true, "the staged key stays pending");
    assert.equal(result.keyFile, pending);
    owner.close();
    // Once the name can be examined again, the next open settles it: archived, then moved into place.
    const reopened = openLocalOwner(config);
    await reopened.createRole({ id: "desk" });
    assert.equal(signer.loadOwnerKeyFile(keyPath).keyId, "owner:2");
    assert.equal(bytes(retired), oldKey, "the old key is archived as before");
    assert.equal(fs.existsSync(pending), false);
    reopened.close();
  });

  test(`MR-477 / MR-483, forced win32, ${code}: the rotation's own look at an owner key file that cannot be examined refuses it WHOLE (KEY_UNAVAILABLE, nothing committed, staged, archived or replaced); the next open is on the old key`, async (t) => {
    // The win32 branch above, on every host (no O_NOFOLLOW is the forced platform's): the evidence r14 itagent gave natively.
    const { owner, config, dir, history } = await setup(t);
    const keyPath = signer.ownerKeyPathFor(history), pending = signer.pendingOwnerKeyPathFor(history), retired = signer.retiredOwnerKeyPathFor(history, "owner:1");
    const oldKey = bytes(keyPath);
    let st;
    st = examineStandIn(t, { at: [keyPath], code, root: dir, when: () => st !== undefined && st.realExists(pending), ops: ["statSync", "lstatSync", "existsSync"] });
    await refusedWhole(owner, config, keyPath, pending, retired, oldKey, () => st.restore(), forcedWin32);
  });

  test(`MR-477 owner.ts settleNextKeyFiles, ${code}: a next-key file that cannot be examined is not replaced by the staged next key`, async (t) => {
    const { owner, dir, history } = await setup(t);
    await owner.rotateOwnerKey({ reason: "first: commits a next key" });
    const nextPath = signer.nextOwnerKeyPathFor(history), pendingNext = signer.pendingNextOwnerKeyPathFor(history);
    assert.equal(fs.existsSync(nextPath), true, "the first rotation committed a next key in its file");
    const before = bytes(nextPath);
    let st;
    st = examineStandIn(t, { at: [nextPath], code, root: dir, when: () => st !== undefined && st.realExists(pendingNext) });
    const result = await owner.rotateOwnerKey({ reason: "second: pre-rotated" });
    st.restore();
    assert.ok(st.hits > 0, "the settlement looked at the next-key file while the stand-in was in force");
    assert.equal(bytes(nextPath), before, "the next-key file is unchanged (fc9d587a: replaced without the check of what it holds)");
    assert.equal(fs.existsSync(pendingNext), true, "the staged next key stays pending");
    assert.equal(result.nextKeyFile ?? pendingNext, pendingNext, "not reported as moved into place");
    owner.close();
  });

  test(`MR-477 owner.ts createLocalOwner, ${code}: a history name that cannot be examined refuses, named, before any key file is created`, async (t) => {
    const dir = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-")));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const historyFile = join(dir, "history.jsonl");
    fs.writeFileSync(historyFile, "a history this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: [historyFile], code, root: dir });
    premise(historyFile, code);
    let refusal;
    try { await createLocalOwner({ historyFile, owner: "operations", controller: "operator", now: () => 1, domain: TD }); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was created, not even for a moment (fc9d587a: the key files were made, then removed)");
    assert.deepEqual(snapshot(dir), before, "the directory contents are unchanged");
    assert.ok(refusal instanceof IronTrellisError, "refused");
    assert.equal(refusal.code, "READ_UNAVAILABLE");
    assert.equal(refusal.message, `${historyFile} cannot be examined (${code}); nothing was created, replaced or removed`);
  });
}

// ---------------------------------------------------------------- migrate.ts, store.ts, witness-state.ts

const { migrateHistory, migrationPlanPathFor } = await import("../src/migrate.ts");
const { createHistoryStore: createHistoryStoreStrict } = await import("../src/store.ts");
const { updateWitnessState } = await import("../src/witness-state.ts");
const { EngineError } = await import("../src/errors.ts");
// reference.mjs's fixturesRoot, named directly: reference.mjs also loads viem, which some hosts (this Mac) do not have.
const FIXTURES = fileURLToPath(new URL("../../reference-0.2/tests/fixtures/", import.meta.url));
const revive = (_k, v) => (v !== null && typeof v === "object" && typeof v["$continuity.bigint"] === "string" ? BigInt(v["$continuity.bigint"]) : v);
// A pinned legacy source (as migrate.test.mjs's L5 test), in its own folder: the target's folder is the one watched.
function legacySource(t) {
  const srcDir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-src-"))));
  t.after(() => fs.rmSync(srcDir, { recursive: true, force: true }));
  const source = join(srcDir, "legacy.jsonl");
  createHistoryStoreStrict(source, JSON.parse(fs.readFileSync(`${FIXTURES}handover-history.json`, "utf8"), revive), { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true });
  return source;
}
function targetDir(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr477-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
const named = (code, name, tail) => (error) => error?.code === "READ_UNAVAILABLE" && error.message === `${name} cannot be examined (${code}); ${tail}`;

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 migrate.ts readPlan, ${code}: a plan that cannot be examined refuses before anything is written; the plan is never written over`, async (t) => {
    const source = legacySource(t), dir = targetDir(t), target = join(dir, "migrated.jsonl"), plan = migrationPlanPathFor(target);
    fs.writeFileSync(plan, "a plan this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: [plan], code, root: dir });
    premise(plan, code);
    let refusal;
    try { await migrateHistory({ source, target, now: () => 5000 }); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: the plan was read as absent and a new one written over it)");
    assert.deepEqual(snapshot(dir), before, "the plan and the directory contents are unchanged");
    assert.ok(named(code, plan, "nothing was created, replaced or removed")(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 migrate.ts target, ${code}: a target that cannot be examined refuses before any key file or plan is made`, async (t) => {
    const source = legacySource(t), dir = targetDir(t), target = join(dir, "migrated.jsonl");
    fs.writeFileSync(target, "a history this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: [target], code, root: dir });
    premise(target, code);
    let refusal;
    try { await migrateHistory({ source, target, now: () => 5000 }); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: key files and a plan were made beside it)");
    assert.deepEqual(snapshot(dir), before, "the directory contents are unchanged");
    assert.ok(named(code, target, "nothing was created, replaced or removed")(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 store.ts createHistoryStore, ${code}: an owner key name that cannot be examined refuses before the history is created`, async (t) => {
    const { owner } = await setup(t);
    const genesis = owner.exportHistory().slice(0, 1);
    owner.close();
    const dir = targetDir(t), history = join(dir, "h.jsonl"), keyPath = signer.ownerKeyPathFor(history);
    fs.writeFileSync(keyPath, "a key file this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: [keyPath], code, root: dir });
    premise(keyPath, code);
    let refusal;
    try { createHistoryStoreStrict(history, genesis, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true }).close(); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (fc9d587a: the history was created beside the key file)");
    assert.deepEqual(snapshot(dir), before, "the directory contents are unchanged");
    assert.ok(refusal instanceof EngineError && named(code, keyPath, "nothing was written")(refusal), String(refusal?.message ?? refusal));
  });

  test(`MR-477 witness-state.ts withStateLock, ${code}: a lock that cannot be examined refuses, named, instead of retrying without end`, (t) => {
    const dir = targetDir(t), path = join(dir, "history.jsonl.witness.json"), lock = `${path}.lock`;
    fs.writeFileSync(lock, "", { mode: 0o600 });
    const before = snapshot(dir);
    // Only the look at the lock fails (its O_EXCL create still meets the real file); after 300 looks the name answers
    // again, so fc9d587a's loop ends (in STORE_BUSY, after the 2 s wait) instead of spinning until the run is killed.
    // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02): the lock is now examined without following a link (lstat), so the stand-in
    // covers that call too; the property is unchanged: a lock that cannot be examined refuses, named.
    const st = examineStandIn(t, { at: [lock], code, root: dir, ops: ["statSync", "lstatSync"], limit: 300 });
    let refusal;
    try { updateWitnessState(path, undefined, () => undefined); } catch (error) { refusal = error; }
    st.restore();
    // r10 itagent at 62a18e8c (named, test-only): on Windows EPERM/EACCES on a lock is also how a just-released, delete-pending lock
    // answers (isWindowsTransientError), so it is looked at again until the lock wait's deadline, then refused, named: bounded.
    // Elsewhere it is refused at the first look. fc9d587a looked until the stand-in gave up (300 looks), then STORE_BUSY.
    if (process.platform === "win32") assert.ok(st.hits >= 1 && st.hits < 300, "Windows: looked at until the deadline, then refused (bounded): " + st.hits + " looks");
    else assert.equal(st.hits, 1, "the lock is looked at once, then refused (fc9d587a: looked at again and again)");
    assert.deepEqual(snapshot(dir), before, "the lock and the directory contents are unchanged");
    assert.ok(refusal instanceof EngineError, String(refusal?.message ?? refusal));
    assert.equal(refusal.code, "WITNESS_UNREADABLE");
    assert.ok(refusal.message.startsWith(`cannot lock witness state ${path}: the lock ${lock} cannot be examined (${code}: `), refusal.message);
  });
}

// ---------------------------------------------------------------- pass 2: the pending-rotation record family, the recovery's key look, anchors

const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
const { pendingRotationPathFor, rotationAuthorityFinding } = await import("../src/rotation-pending.ts");
const { abandonAnchorAttempt } = await import("../src/anchor-disclosure.ts");
const { anchorReceiptPath } = await import("../src/anchor-recovery.ts");
const { openHistoryStore: openHistoryStoreStrict } = await import("../src/store.ts");
const openStore = (path, options = {}) => openHistoryStoreStrict(path, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
// The text the family's one look gives (rotation-pending.ts pendingRotationRecordPresent), and store.ts's own look at 3611.
const familyText = (code, path) => `cannot examine the pending rotation file ${path} (${code}); nothing was written`;
const storeText = (code, path) => `${path} cannot be examined (${code}); nothing was written`;
/** Which function refused (shown in the run's output, so the report can name the site that answered). */
/** The name as the test gave it and as the store holds it (its realpath: /tmp is /private/tmp on macOS). */
const spellings = (dir, name) => [...new Set([join(dir, name), join(fs.realpathSync(dir), name)])];
const oneOf = (texts, message) => texts.includes(message);
const whoRefused = (t, error) => t.diagnostic(`refused at: ${String(error?.stack ?? "").split("\n").slice(1, 4).map((l) => l.trim()).join(" | ")}`);

for (const code of ["EPERM", "EACCES"]) {
  test(`MR-477 rotation-pending.ts rotationAuthorityFinding, ${code}: a pending rotation record that cannot be examined refuses, never reads as none`, async (t) => {
    const { owner, dir, history } = await setup(t);
    owner.close();
    const pending = pendingRotationPathFor(history), names = spellings(dir, "history.jsonl.rotation.pending.json");
    fs.writeFileSync(pending, "a record this account cannot examine\n", { mode: 0o600 });
    const state = openStore(history, { inspect: true, witness: false }).state();
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: names, code, root: dir });
    premise(pending, code);
    let finding, refusal;
    try { finding = rotationAuthorityFinding(history, state); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(snapshot(dir), before);
    assert.equal(finding, undefined);
    assert.ok(refusal instanceof EngineError, "refused (fc9d587a: read as no record, so the authority check passed)");
    assert.equal(refusal.code, "READ_UNAVAILABLE");
    assert.ok(oneOf(names.map((n) => familyText(code, n)), refusal.message), refusal.message);
  });

  test(`MR-477 store.ts:3611 append with the witnesses off, ${code}: a pending rotation record that cannot be examined refuses the append`, async (t) => {
    const { owner, config, dir, history } = await setup(t);
    owner.close();
    const handle = openLocalOwner({ ...config, witness: false });
    t.after(() => handle.close());
    const pending = pendingRotationPathFor(history), names = spellings(dir, "history.jsonl.rotation.pending.json");
    fs.writeFileSync(pending, "a record this account cannot examine\n", { mode: 0o600 });
    const before = bytes(history);
    // Only store.ts's own look fails (the frame that called stat/existsSync is in store.ts): the owner's earlier looks at
    // the record (the family's, which answer first in the fixed tree) see it, so this arm reaches the guard before the append.
    const fromStore = () => /[\\/]core[\\/]src[\\/]store\.ts:/.test(new Error().stack.split("\n")[4] ?? "");
    const st = examineStandIn(t, { at: names, code, root: dir, when: fromStore });
    let refusal;
    try { await handle.createAgent({ id: "after" }); } catch (error) { refusal = error; }
    st.restore();
    whoRefused(t, refusal);
    assert.equal(bytes(history), before, "nothing appended (fc9d587a: appended on top of a head a witness may have moved past)");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.ok(oneOf(names.map((n) => storeText(code, n)), refusal.message), `store.ts's own look before the append answered: ${refusal.message}`);
  });

  test(`MR-477 witness-session.ts beforeOwnerWrite, ${code}: with witnesses on, a pending rotation record that cannot be examined refuses the owner write`, async (t) => {
    const w = await startFakeWitness({ name: `mr477-${code}`, seed: code === "EPERM" ? 4771 : 4772 });
    t.after(() => w.close());
    const { owner, dir, history } = await setup(t, { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
    t.after(() => owner.close());
    await owner.flush();
    const pending = pendingRotationPathFor(history), names = spellings(dir, "history.jsonl.rotation.pending.json");
    fs.writeFileSync(pending, "a record this account cannot examine\n", { mode: 0o600 });
    const before = bytes(history);
    const st = examineStandIn(t, { at: names, code, root: dir });
    premise(pending, code);
    let refusal;
    try { await owner.createAgent({ id: "after" }); } catch (error) { refusal = error; }
    st.restore();
    whoRefused(t, refusal);
    assert.equal(bytes(history), before, "nothing appended (fc9d587a: the record read as none and the write went on)");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.ok(oneOf(names.map((n) => familyText(code, n)), refusal.message), refusal.message);
  });

  test(`MR-477 witness-session.ts flush, ${code}: a pending rotation record that cannot be examined is not passed over`, async (t) => {
    const w = await startFakeWitness({ name: `mr477-flush-${code}`, seed: code === "EPERM" ? 4773 : 4774 });
    t.after(() => w.close());
    const { owner, dir, history } = await setup(t, { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
    t.after(() => owner.close());
    await owner.flush();
    const pending = pendingRotationPathFor(history), names = spellings(dir, "history.jsonl.rotation.pending.json");
    fs.writeFileSync(pending, "a record this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: names, code, root: dir });
    let refusal;
    try { await owner.flush(); } catch (error) { refusal = error; }
    st.restore();
    whoRefused(t, refusal);
    assert.deepEqual(snapshot(dir), before);
    assert.equal(refusal?.code, "READ_UNAVAILABLE", `refused (fc9d587a: flushed as if no prepared rotation were there): ${String(refusal?.message ?? refusal)}`);
    assert.ok(oneOf(names.map((n) => familyText(code, n)), refusal.message), refusal.message);
  });

  test(`MR-477 owner.ts resolveLeftoverRotation, ${code}: a rotation does not start over a pending rotation record that cannot be examined`, async (t) => {
    const { owner, dir, history } = await setup(t);
    t.after(() => owner.close());
    const pending = pendingRotationPathFor(history), names = spellings(dir, "history.jsonl.rotation.pending.json");
    fs.writeFileSync(pending, "a record this account cannot examine\n", { mode: 0o600 });
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: names, code, root: dir });
    premise(pending, code);
    let refusal;
    try { await owner.rotateOwnerKey({ reason: "mr477" }); } catch (error) { refusal = error; }
    st.restore();
    whoRefused(t, refusal);
    assert.deepEqual(snapshot(dir), before, "nothing staged, appended or moved (fc9d587a: the rotation went on)");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.ok(oneOf(names.map((n) => familyText(code, n)), refusal.message), refusal.message);
  });

  test(`MR-477 anchor-disclosure.ts abandonAnchorAttempt, ${code}: a retained receipt that cannot be examined refuses the abandonment first`, async (t) => {
    const { owner, dir, history } = await setup(t);
    owner.close();
    const store = openStore(history, { witness: false });
    t.after(() => store.close());
    const attempt = "ab".repeat(16), receipt = anchorReceiptPath(fs.realpathSync(history), attempt);
    fs.writeFileSync(receipt, "a receipt this account cannot examine\n", { mode: 0o600 });
    fs.writeFileSync(join(dir, "journal.jsonl"), "", { mode: 0o600 }); // anchorJournalId looks at the journal before the receipt check
    const before = snapshot(dir);
    const st = examineStandIn(t, { at: [receipt], code, root: dir });
    premise(receipt, code);
    let refusal;
    try { await abandonAnchorAttempt(store, join(dir, "journal.jsonl"), attempt, "mr477", signer.loadOwnerKeyFile(signer.ownerKeyPathFor(history))); } catch (error) { refusal = error; }
    st.restore();
    assert.deepEqual(snapshot(dir), before);
    assert.equal(refusal?.code, "READ_UNAVAILABLE", `the receipt look refuses (fc9d587a: passed it over; a later step refused): ${String(refusal?.code)} ${String(refusal?.message ?? refusal)}`);
    assert.equal(refusal.message, `cannot examine the retained anchor receipt ${receipt} (${code}); nothing was written`);
  });
}
