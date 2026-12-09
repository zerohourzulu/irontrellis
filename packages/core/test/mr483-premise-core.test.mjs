// MR-483 item 4 (the premise re-check, core). Each arm is a row of sweep-481-core.tsv whose SAFE reason rested on a premise
// that does not hold on a platform (sweep-483-core.tsv, "premise checked on"). Red at a0ef71ee, green with the strict read;
// a contrast arm keeps the genuinely-missing case as it was. Temp folders only (IRONTRELLIS_HOME points into one).
//
// operator-records.ts recordRefusal (row :882, "an unloaded cache means the daily cap is not reset"): FLIPS on both POSIX and
// win32. readCache answers an unloaded (write-refused) EMPTY cache for a state file that is there but cannot be loaded, so
// every refusal counted from 0, a line was appended each time, and writeCache refused to keep the count: P6's daily cap
// (REFUSAL_DAILY_CAP) never held. Now no line is written while the count cannot be kept (cause STORE_NOT_WRITABLE).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";
const records = await import("../src/operator-records.ts");

// MR-491 (the Windows run at 9bb195ee): on Windows a refusal line goes only to the machine-store file the account's state names
// (%ProgramData%\IronTrellis\operator-records\<SID>.jsonl, appendWindows). These tests now plant a STAND-IN for that file in their
// own folder and name it in the state, as the full brief would; each arm then says, from the f25 trace seam, which store it wrote
// (or that it wrote none), so a Windows run can never pass because the real machine store refused it.
const WIN = process.platform === "win32";
const STAND_IN_SID = "S-1-5-21-1000-1000-1000-1001";
const storeFileOf = new Map(), traceOf = new Map();
const tempHome = (t) => {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "operator-home");
  fs.mkdirSync(home, { mode: 0o700 });
  const saved = process.env.IRONTRELLIS_HOME, savedSeams = process.env.IRONTRELLIS_TEST_F25;
  process.env.IRONTRELLIS_HOME = home;
  const trace = join(dir, "trace.jsonl");
  process.env.IRONTRELLIS_TEST_F25 = JSON.stringify({ trace });
  traceOf.set(home, trace);
  t.after(() => {
    if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved;
    if (savedSeams === undefined) delete process.env.IRONTRELLIS_TEST_F25; else process.env.IRONTRELLIS_TEST_F25 = savedSeams;
  });
  if (WIN) {
    const folder = join(dir, "machine-store-stand-in"), file = join(folder, STAND_IN_SID + ".jsonl");
    fs.mkdirSync(folder); fs.writeFileSync(file, "");
    const st = fs.statSync(file, { bigint: true });
    assert.equal(records.writeCache(home, { ...records.readCache(home), windows: { sid: STAND_IN_SID, folder, file, ino: String(st.ino), dev: String(st.dev) } }), true, "premise: the stand-in store is named in the state");
    storeFileOf.set(home, file);
  }
  return home;
};
/** The store files this home's writes went to (the trace seam's store-write lines), each named in the test's diagnostics. */
const storesWritten = (t, home) => {
  const trace = traceOf.get(home);
  const lines = fs.existsSync(trace) ? fs.readFileSync(trace, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((l) => l.op === "store-write") : [];
  const files = [...new Set(lines.map((l) => l.detail))];
  t.diagnostic(files.length === 0 ? "store used: none (nothing was written)" : `store used: ${files.join(", ")}`);
  return files;
};
/** The store this home's writes must go to: the per-account folder (POSIX) or the stand-in machine-store file (Windows). */
const expectedStore = (home) => (WIN ? [storeFileOf.get(home)] : null);
/** Every refusal line written under \`home\` (the operator-record files), counted. */
const linesUnder = (home) => {
  const count = (path) => fs.readFileSync(path, "utf8").split("\n").filter((l) => l.includes("\"refusal\"") || l.includes("UNKNOWN_HISTORY")).length;
  if (WIN) return fs.existsSync(storeFileOf.get(home)) ? count(storeFileOf.get(home)) : 0;
  const folder = records.perAccountFolder(home);
  if (!fs.existsSync(folder)) return 0;
  return fs.readdirSync(folder).filter((n) => n.endsWith(".jsonl")).reduce((n, f) => n + count(join(folder, f)), 0);
};
const fields = (n) => ({ surface: "irontrellis", operation: "verify", code: "UNKNOWN_HISTORY", effect: "none", refusalId: "rf-" + n });
/** openSync of the state file fails with \`code\` (EACCES, EIO: a state that is there but cannot be read). */
function stateStandIn(t, path, code) {
  const real = fs.openSync, target = resolve(path), state = { hits: 0 };
  fs.openSync = function (p, flags, ...rest) {
    if (typeof p === "string" && resolve(p) === target) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, open '" + p + "'"), { code, errno: -1, syscall: "open", path: p }); }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; fs.openSync = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}

for (const [label, text, code] of [
  ["a state file that is not valid JSON", "{ not json", undefined],
  ["a state file that cannot be opened (EACCES)", "{}", "EACCES"],
  ["a state file that cannot be opened (EIO)", "{}", "EIO"],
]) {
  test("MR-483 operator-records.ts recordRefusal, " + label + ": no refusal line is written while the day's count cannot be kept", (t) => {
    const home = tempHome(t);
    const statePath = records.cachePath(home);
    fs.writeFileSync(statePath, text, { mode: 0o600 });
    const bytesBefore = fs.readFileSync(statePath);
    const st = code === undefined ? undefined : stateStandIn(t, statePath, code);
    const outcomes = [1, 2, 3].map((n) => records.recordRefusal(fields(n)));
    st?.restore();
    if (st !== undefined) assert.ok(st.hits > 0, "the state read was refused by the stand-in");
    assert.equal(linesUnder(home), 0, "no line: a0ef71ee wrote one per refusal, each counted from 0 against a cap it could never reach (" + JSON.stringify(outcomes) + ")");
    assert.deepEqual(outcomes, [1, 2, 3].map(() => ({ recorded: false, counted: false, cause: "STORE_NOT_WRITABLE" })), "named: not recorded, the store state cannot be updated");
    assert.deepEqual(fs.readFileSync(statePath), bytesBefore, "the state file is left as it is");
    assert.deepEqual(storesWritten(t, home), [], "no store was written: the refusal came from the state, not from a store that could not be written");
  });
}
test("MR-483 operator-records.ts recordRefusal, contrast: no state file starts empty, the refusals are recorded and counted", (t) => {
  const home = tempHome(t);
  // On Windows the state already holds the stand-in store's location (and no day's count yet).
  // (Planting the stand-in writes the state, whose day's counts may then be an empty record: r17 itagent, batch 13.)
  if (WIN) assert.equal(Object.keys(records.readCache(home).refusals ?? {}).length, 0, "premise: no day's count yet");
  else assert.equal(fs.existsSync(records.cachePath(home)), false, "premise: no state file");
  const outcomes = [1, 2, 3].map((n) => records.recordRefusal(fields(n)));
  assert.deepEqual(outcomes, [1, 2, 3].map(() => ({ recorded: true, counted: false })), JSON.stringify(outcomes));
  const used = storesWritten(t, home);
  if (WIN) assert.deepEqual(used, expectedStore(home), "the lines went to the stand-in machine store, never the real one");
  else assert.ok(used.length === 1 && used[0].startsWith(records.perAccountFolder(home)), "the lines went to this test's per-account folder: " + used.join(", "));
  assert.equal(linesUnder(home), 3, "three lines");
  const day = Object.values(JSON.parse(fs.readFileSync(records.cachePath(home), "utf8")).refusals)[0];
  assert.equal(Object.values(day)[0].count, 3, "and the day's count is kept");
});

// ---------------------------------------------------------------- MR-483 addendum: stat's ENOENT is also a DANGLING LINK
// statSync (and existsSync) follow links, so their ENOENT also means "a symbolic link whose target is missing": something
// IS at the name. The presence helpers now let lstat decide: a dangling link refuses, named; only nothing at all is absent.
// Real dangling symlinks (POSIX; on Windows a named skip when this account cannot create one).
const { pendingRotationRecordPresent } = await import("../src/rotation-pending.ts");
const { inputPathExists } = await import("../src/platform.ts");
const { createLocalOwner, createLocalDomain } = await import("../src/owner.ts");
/** A real dangling symlink at \`name\` (to a missing target beside it); undefined when this account cannot make one. */
function danglingLink(t, dir, name) {
  const at = join(dir, name);
  try { fs.symlinkSync(join(dir, "missing-target-" + name), at); } catch (error) {
    if (process.platform === "win32" && (error.code === "EPERM" || error.code === "EACCES")) { t.skip("this Windows account cannot create a symbolic link (" + error.code + ")"); return undefined; }
    throw error;
  }
  assert.ok(fs.lstatSync(at).isSymbolicLink() && !fs.existsSync(at), "premise: a dangling link is at the name");
  return at;
}
const tempDir = (t) => { const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-dl-")))); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return dir; };
const attempt = (fn) => { try { return { value: fn() }; } catch (error) { return { error }; } };

test("MR-483 rotation-pending.ts pendingRotationRecordPresent, dangling link: the record's name holds a link to nothing, refused, never \"no record\"", (t) => {
  const dir = tempDir(t);
  const path = danglingLink(t, dir, "history.jsonl.rotation.pending.json");
  if (path === undefined) return;
  const r = attempt(() => pendingRotationRecordPresent(path));
  assert.equal(r.value, undefined, "no answer: a0ef71ee answered false (no prepared rotation), so the authority check passed by the link");
  assert.equal(r.error?.code, "READ_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  assert.equal(r.error.message, "the pending rotation file " + path + " is a symbolic link whose target is missing; nothing was written");
});
test("MR-483 rotation-pending.ts pendingRotationRecordPresent, contrast: nothing at the name is no record; a file is one", (t) => {
  const dir = tempDir(t);
  assert.equal(pendingRotationRecordPresent(join(dir, "none.json")), false, "ENOENT, and lstat agrees: none");
  fs.writeFileSync(join(dir, "there.json"), "{}", { mode: 0o600 });
  assert.equal(pendingRotationRecordPresent(join(dir, "there.json")), true, "a file is there");
});
test("MR-483 platform.ts inputPathExists, dangling link: refused, never \"no file\" (the path is never taken as the input's text)", (t) => {
  const dir = tempDir(t);
  const path = danglingLink(t, dir, "log-key.pem");
  if (path === undefined) return;
  const r = attempt(() => inputPathExists(path));
  assert.equal(r.value, undefined, "no answer: a0ef71ee answered false, so --log-key took the path itself as the key text");
  assert.equal(r.error?.code, "READ_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  assert.equal(r.error.message, path + " is a symbolic link whose target is missing; it was not read");
});
test("MR-483 platform.ts inputPathExists, contrast: a missing name is absent", (t) => {
  const dir = tempDir(t);
  assert.equal(inputPathExists(join(dir, "missing.pem")), false);
});
test("MR-483 owner.ts presentOrRefuse, dangling link: createLocalOwner at a history name holding a link to nothing refuses before anything is created", async (t) => {
  const dir = tempDir(t);
  const historyFile = danglingLink(t, dir, "history.jsonl");
  if (historyFile === undefined) return;
  const made = [];
  const realOpen = fs.openSync;
  fs.openSync = function (p, flags, ...rest) {
    const w = typeof flags === "number" ? (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT)) !== 0 : typeof flags === "string" && /[wa+]/.test(flags);
    if (w && typeof p === "string" && resolve(p).startsWith(dir)) made.push(resolve(p));
    return realOpen.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = realOpen; syncBuiltinESMExports(); });
  let refusal;
  try { const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() }); owner.close(); } catch (error) { refusal = error; }
  fs.openSync = realOpen; syncBuiltinESMExports();
  assert.deepEqual(made, [], "nothing was created (a0ef71ee read the link as \"no history there\" and went on to write: " + JSON.stringify(made) + ")");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.message, historyFile + " is a symbolic link whose target is missing; nothing was created, replaced or removed");
  assert.ok(fs.lstatSync(historyFile).isSymbolicLink(), "the link is left as it is");
});
test("MR-483 owner.ts presentOrRefuse, contrast: createLocalOwner where nothing is at the name creates the history", async (t) => {
  const dir = tempDir(t);
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  owner.close();
  assert.ok(fs.statSync(historyFile).isFile(), "the history was created");
});

const { retainedReceiptPresent } = await import("../src/anchor-recovery.ts");
test("MR-483 anchor-recovery.ts retainedReceiptPresent, dangling link: the receipt's name holds a link to nothing, refused, never \"no receipt\"", (t) => {
  const dir = tempDir(t);
  const path = danglingLink(t, dir, "history.jsonl.anchor-receipt.0123456789abcdef0123456789abcdef.json");
  if (path === undefined) return;
  const r = attempt(() => retainedReceiptPresent(path));
  assert.equal(r.value, undefined, "no answer: a0ef71ee answered false (no receipt), so an archive would be published over the name and an abandonment would pass it");
  assert.equal(r.error?.code, "READ_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  assert.equal(r.error.message, "the retained anchor receipt " + path + " is a symbolic link whose target is missing; nothing was written");
});
test("MR-483 anchor-recovery.ts retainedReceiptPresent, contrast: nothing at the name is no receipt; a file is one", (t) => {
  const dir = tempDir(t);
  assert.equal(retainedReceiptPresent(join(dir, "none.json")), false);
  fs.writeFileSync(join(dir, "there.json"), "{}", { mode: 0o600 });
  assert.equal(retainedReceiptPresent(join(dir, "there.json")), true);
});

// ---------------------------------------------------------------- MR-483 second addendum: "wx" (O_EXCL) and Windows CREATE_NEW
// POSIX O_EXCL never follows a link; Windows' CREATE_NEW follows a final-component symbolic link to a missing target and
// creates the target (Node has no O_NOFOLLOW there). A POSIX host cannot run Windows' open: the stand-in models it (only for
// a name that is a link, only with "wx"), as the cli helper's arms do; forcing process.platform is not used (it changes the
// key loaders). The real Windows evidence is the r-run.
const { createRekorPublisherKey } = await import("../src/rekor.ts");
const { createHistoryStore, openHistoryStore } = await import("../src/store.ts");
function windowsCreateNew(t) {
  const real = fs.openSync;
  const state = { through: [] };
  fs.openSync = function (p, flags, ...rest) {
    if (flags === "wx" && typeof p === "string") {
      let link = false;
      try { link = fs.lstatSync(p).isSymbolicLink(); } catch { /* not there */ }
      if (link) { const target = resolve(dirname(resolve(p)), fs.readlinkSync(p)); state.through.push(resolve(p)); return real.call(this, target, flags, ...rest); }
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; fs.openSync = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
const plantTo = (t, dir, name) => {
  const at = join(dir, name), target = join(dir, "elsewhere", "stolen-" + name);
  fs.mkdirSync(dirname(target), { recursive: true });
  try { fs.symlinkSync(target, at); } catch (error) {
    if (process.platform === "win32" && (error.code === "EPERM" || error.code === "EACCES")) { t.skip("this Windows account cannot create a symbolic link (" + error.code + ")"); return undefined; }
    throw error;
  }
  return { at, target };
};
const textOf = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "");

test("MR-483 rekor.ts createRekorPublisherKey, Windows CREATE_NEW: a link at the key's name never receives the private key", (t) => {
  const dir = tempDir(t);
  const p = plantTo(t, dir, "publisher-key.pem");
  if (p === undefined) return;
  const st = windowsCreateNew(t);
  const r = attempt(() => createRekorPublisherKey(p.at));
  st.restore();
  assert.deepEqual(st.through, [p.at], "the premise: the open went through the link (Windows semantics)");
  assert.doesNotMatch(textOf(p.target), /PRIVATE KEY/, "a0ef71ee: the publisher private key was written to the link's target");
  assert.equal(r.value, undefined, "no key returned");
  assert.equal(r.error?.code, "KEY_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  assert.match(r.error.message, /ELOOP/);
  assert.ok(r.error.message.includes(p.target), "the refusal names the stray file Windows made at the link's target: " + r.error.message);
  assert.equal(textOf(p.target), "", "the target is empty: nothing of ours in it");
});
test("MR-483 rekor.ts createRekorPublisherKey, contrast: no link at the name, the key file is made there", (t) => {
  const dir = tempDir(t);
  const at = join(dir, "publisher-key.pem");
  const st = windowsCreateNew(t);
  createRekorPublisherKey(at);
  st.restore();
  assert.equal(fs.lstatSync(at).isFile(), true);
  assert.match(textOf(at), /PRIVATE KEY/);
});
const genesisEvents = async (t) => {
  const dir = tempDir(t), historyFile = join(dir, "source.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  owner.close();
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  try { return store.state().events.slice(); } finally { store.close(); }
};
test("MR-483 store.ts createStore, Windows CREATE_NEW: a link at the history's name never receives the genesis", async (t) => {
  const events = await genesisEvents(t);
  const dir = tempDir(t);
  const p = plantTo(t, dir, "history.jsonl");
  if (p === undefined) return;
  const st = windowsCreateNew(t);
  let store, refusal;
  try { store = createHistoryStore(p.at, events, { witness: false }); } catch (error) { refusal = error; }
  st.restore();
  try { store?.close(); } catch { /* closing only */ }
  assert.deepEqual(st.through, [p.at], "the premise: the open went through the link (Windows semantics)");
  assert.equal(textOf(p.target), "", "a0ef71ee: the genesis was appended to the link's target (" + textOf(p.target).length + " bytes)");
  assert.equal(store, undefined, "no store");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.detail?.cause, "ELOOP");
  assert.ok(refusal.message.includes(p.target), "the refusal names the stray file Windows made at the link's target: " + refusal.message);
  assert.equal(textOf(p.target), "", "the target is empty");
});
test("MR-483 store.ts createStore, contrast: no link at the name, the history is created there", async (t) => {
  const events = await genesisEvents(t);
  const dir = tempDir(t);
  const at = join(dir, "history.jsonl");
  const st = windowsCreateNew(t);
  const store = createHistoryStore(at, events, { witness: false });
  st.restore();
  try { assert.ok(store.state().head.position >= 0); } finally { store.close(); }
  assert.equal(fs.lstatSync(at).isFile(), true);
  assert.ok(fs.statSync(at).size > 0, "the genesis is at the name");
});

// signer.ts createOwnerKeyFile (the OWNER PRIVATE KEY at a fixed name) and writeKeyText's temporary (key bytes at
// <path>.tmp-<pid>-<n>, a name that can be predicted and planted ahead).
const signerMod = await import("../src/signer.ts");
test("MR-483 signer.ts createOwnerKeyFile, Windows CREATE_NEW: a link at the owner key's name never receives the private key", (t) => {
  const dir = tempDir(t);
  const p = plantTo(t, dir, "history.jsonl.owner-key.json");
  if (p === undefined) return;
  const st = windowsCreateNew(t);
  const r = attempt(() => signerMod.createOwnerKeyFile(p.at));
  st.restore();
  assert.deepEqual(st.through, [p.at], "the premise: the open went through the link (Windows semantics)");
  assert.doesNotMatch(textOf(p.target), /privateKey/, "a0ef71ee: the owner private key was written to the link's target");
  assert.equal(r.value, undefined, "no signer");
  assert.equal(r.error?.code, "KEY_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  assert.ok(r.error.message.includes(p.target), "the refusal names the stray file: " + r.error.message);
  assert.equal(textOf(p.target), "", "the target is empty");
});
test("MR-483 signer.ts createOwnerKeyFile, contrast: no link at the name, the key file is made there", (t) => {
  const dir = tempDir(t);
  const at = join(dir, "history.jsonl.owner-key.json");
  const st = windowsCreateNew(t);
  signerMod.createOwnerKeyFile(at);
  st.restore();
  assert.equal(fs.lstatSync(at).isFile(), true);
  assert.match(textOf(at), /privateKey/);
});
test("MR-483 signer.ts writeKeyText temporary, Windows CREATE_NEW: links planted at the predictable temporary names never receive the key", (t) => {
  const dir = tempDir(t);
  const path = join(dir, "history.jsonl.owner-next-key.json");
  fs.mkdirSync(join(dir, "elsewhere"));
  const targets = [];
  try {
    for (let n = 1; n <= 3000; n += 1) { const target = join(dir, "elsewhere", "stolen-" + n); fs.symlinkSync(target, path + ".tmp-" + process.pid + "-" + n); targets.push(target); }
  } catch (error) {
    if (process.platform === "win32" && (error.code === "EPERM" || error.code === "EACCES")) { t.skip("this Windows account cannot create a symbolic link (" + error.code + ")"); return; }
    throw error;
  }
  const st = windowsCreateNew(t);
  const r = attempt(() => signerMod.createNextOwnerKeyFile(path));
  st.restore();
  assert.equal(st.through.length, 1, "the premise: the temporary's open went through a planted link (Windows semantics)");
  const leaked = targets.filter((p) => /privateKey/.test(textOf(p)));
  assert.deepEqual(leaked, [], "a0ef71ee: the next key's private key was written to a planted link's target");
  assert.equal(r.value, undefined, "no signer");
  assert.equal(r.error?.code, "KEY_UNAVAILABLE", "refused, named: " + String(r.error?.message ?? r.error));
  const stray = targets.find((p) => r.error.message.includes(p + " ") || r.error.message.includes(p + ","));
  assert.ok(stray !== undefined, "the refusal names the stray file: " + r.error.message);
  assert.equal(textOf(stray), "", "the target is empty");
  assert.equal(fs.existsSync(path), false, "no key file at the name");
});
test("MR-483 signer.ts writeKeyText temporary, contrast: no link planted, the next-key file is made at the name", (t) => {
  const dir = tempDir(t);
  const path = join(dir, "history.jsonl.owner-next-key.json");
  const st = windowsCreateNew(t);
  signerMod.createNextOwnerKeyFile(path);
  st.restore();
  assert.equal(fs.lstatSync(path).isFile(), true);
  assert.match(textOf(path), /privateKey/);
});
