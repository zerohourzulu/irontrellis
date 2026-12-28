// MR-481 item 6 (the sweep, hooks paths.ts; BUILDER rows of sweep-481-hooks.tsv): where a path leads, and a lock file, read STRICTLY.
// A component whose look fails other than "not there" (ENOENT, ENOTDIR) leaves where the path leads unknown: physicalPathChecked and
// realpathLooseChecked answer undefined (protect.ts then refuses the call, UNCHECKABLE_INPUT), where 4206473b took it as written
// (POSIX) or as missing (win32) and compared a lexical path against the protected set. A lock file that cannot be examined is
// refused, where 4206473b retried without end (no deadline check on that path). Controls: a component that is really missing.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const paths = await import("../dist/paths.js");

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

function root(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481p-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(join(dir, "a", "b"), { recursive: true });
  fs.writeFileSync(join(dir, "a", "b", "file"), "x\n");
  return dir;
}
/** r15 itrunner: an account without the symbolic-link privilege cannot make the test's own link; it skips, named (EPERM/EACCES
 * at symlink, on Windows only). These tests' Windows evidence comes from itagent's native runs. */
function link(t, target, name) {
  try { fs.symlinkSync(target, name); return true; } catch (error) {
    if (process.platform === "win32" && (error?.code === "EPERM" || error?.code === "EACCES") && error?.syscall === "symlink") { t.skip("this Windows account cannot create a symbolic link (SeCreateSymbolicLinkPrivilege): " + error.code); return false; }
    throw error;
  }
}

for (const code of ["EACCES", "EPERM"]) {
  test(`MR-481 paths.ts, ${code}: a path below a component that cannot be examined leads to an UNKNOWN place: physicalPathChecked and realpathLooseChecked answer undefined (never a path taken as written)`, (t) => {
    const dir = root(t);
    const file = join(dir, "a", "b", "file");
    // Premise, nothing in the way: both resolve it.
    assert.equal(paths.physicalPathChecked(file, "/"), file);
    assert.equal(paths.realpathLooseChecked(file), file);
    // The component a cannot be examined, and so nothing below it (as the system answers for a folder it cannot search).
    const st = examineStandIn(t, { at: [join(dir, "a"), join(dir, "a", "b"), file], code, root: dir, ops: ["statSync", "lstatSync", "existsSync"] });
    assert.equal(paths.physicalPathChecked(file, "/"), undefined, "physicalPathChecked: unknown (4206473b: a path taken as written)");
    assert.equal(paths.realpathLooseChecked(file), undefined, "realpathLooseChecked: unknown (4206473b: a lexical path below the root)");
    assert.ok(st.hits >= 2, "the stand-in was met: " + st.hits);
    assert.deepEqual(st.changes, []);
  });
}

test("MR-481 paths.ts control: a component that is really missing (ENOENT) is taken as written, as before; ENOTDIR (a file as a folder) too", (t) => {
  const dir = root(t);
  const missing = join(dir, "missing", "x");
  assert.equal(paths.physicalPathChecked(missing, "/"), missing);
  assert.equal(paths.realpathLooseChecked(missing), missing);
  const below = join(dir, "a", "b", "file", "below");
  assert.equal(paths.realpathLooseChecked(below), below);
  if (process.platform !== "win32") assert.equal(paths.physicalPathChecked(below, "/"), below);
});

test("MR-481 paths.ts control: a COMPONENT too long to exist (over 255 bytes: ENAMETOOLONG) is not there, as before: taken as written, never unknown", (t) => {
  // pre102 (Linux) showed it: MR-460 (3)'s long path words met ENAMETOOLONG, which the first cut of the strict look refused.
  const dir = root(t);
  const long = join(dir, "x".repeat(300), "y");
  assert.equal(paths.physicalPathChecked(long, "/"), long);
  assert.equal(paths.realpathLooseChecked(long), long);
});

/** A real file at the end of `levels` folders of 200-character names, made and removed by relative steps (an absolute path that long is refused by the system). */
function deepFile(t, levels) {
  const dir = root(t), cwd = process.cwd(), seg = "d".repeat(200);
  process.chdir(dir);
  try { for (let i = 0; i < levels; i += 1) { fs.mkdirSync(seg); process.chdir(seg); } fs.writeFileSync("f", "x\n"); } finally { process.chdir(cwd); }
  // Removed by the same relative steps, in the test itself (before root's own removal, which runs first among the after hooks).
  const remove = () => {
    const back = process.cwd();
    // unlinkSync, not rmSync: rmSync resolves the relative name against process.cwd(), which Node 22 cannot report this deep (uv_cwd ERANGE).
    try { process.chdir(dir); for (let i = 0; i < levels; i += 1) process.chdir(seg); try { fs.unlinkSync("f"); } catch (e) { if (e.code !== "ENOENT") throw e; } for (let i = 0; i < levels; i += 1) { process.chdir(".."); fs.rmdirSync(seg); } } finally { process.chdir(back); }
  };
  return { path: join(dir, ...Array(levels).fill(seg), "f"), remove };
}

test("MR-481 paths.ts (Coordinator ruling: two ENAMETOOLONGs), POSIX: a whole path past PATH_MAX made of SHORT components names a real file: unknown (undefined), never absent", { skip: process.platform === "win32" && "Windows: Node's long-path names reach every path up to 32,767 characters, past which no name exists (absent is true there)" }, (t) => {
  // Red at 78e98493: any ENAMETOOLONG counted as "not there", so the path was taken as written (a link inside it never followed).
  const { path: deep, remove } = deepFile(t, 25); // more than 5,000 characters; no component over 255 bytes
  try {
    assert.ok(deep.length > 4096, "premise: past PATH_MAX (" + deep.length + ")");
    assert.throws(() => fs.statSync(deep), (e) => e.code === "ENAMETOOLONG", "premise: the absolute path is refused by the system");
    assert.equal(paths.physicalPathChecked(deep, "/"), undefined, "physicalPathChecked: unknown");
    assert.equal(paths.realpathLooseChecked(deep), undefined, "realpathLooseChecked: unknown");
  } finally { remove(); }
});

/** realpathSync at `at` throws `code` (the name is there, but where it leads cannot be resolved). */
function realpathFails(t, at, code) {
  const real = fs.realpathSync, state = { hits: 0 };
  const wrapped = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(at)) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, realpath '" + p + "'"), { code, syscall: "realpath", path: p }); } return real.call(this, p, ...rest); };
  wrapped.native = real.native;
  fs.realpathSync = wrapped; syncBuiltinESMExports();
  t.after(() => { fs.realpathSync = real; syncBuiltinESMExports(); });
  return state;
}
const POSIX_WALK = process.platform === "win32" && "the POSIX walk (Windows resolves through realpathLooseChecked itself: MR-461 ii, arms above)";

test("MR-483 item 3: the end of the POSIX walk keeps UNKNOWN: a path whose real path cannot be resolved is undefined, with no cache and with the call's cache (twice: the cache keeps it)", { skip: POSIX_WALK }, (t) => {
  // Red at a0ef71ee: the walk ended in realpathLoose, which answered the lexical path.
  const dir = root(t);
  const file = join(dir, "a", "b", "file");
  const st = realpathFails(t, file, "EACCES");
  assert.equal(paths.physicalPathChecked(file, "/"), undefined, "no cache: unknown (a0ef71ee: the lexical path)");
  const cache = paths.newResolveCache();
  assert.equal(paths.physicalPathChecked(file, "/", undefined, cache), undefined, "with the cache: unknown");
  assert.equal(paths.physicalPathChecked(file, "/", undefined, cache), undefined, "again from the cache: still unknown");
  assert.ok(st.hits >= 2, "the stand-in was met: " + st.hits);
});

test("MR-483 item 3: past the link budget (a loop) the POSIX walk keeps UNKNOWN, never the lexical path", { skip: POSIX_WALK }, (t) => {
  // Red at a0ef71ee: after 40 links the walk returned realpathLoose of the raw path (lexical).
  const dir = root(t);
  fs.symlinkSync(join(dir, "b-loop"), join(dir, "a-loop")); fs.symlinkSync(join(dir, "a-loop"), join(dir, "b-loop"));
  assert.equal(paths.physicalPathChecked(join(dir, "a-loop", "x"), "/"), undefined, "a link loop: unknown");
});

test("MR-483 item 3 control: an ordinary path still resolves to its real path at the end of the walk (no cache, and with it)", (t) => {
  const dir = root(t);
  const file = join(dir, "a", "b", "file");
  assert.equal(paths.physicalPathChecked(file, "/"), file);
  assert.equal(paths.physicalPathChecked(file, "/", undefined, paths.newResolveCache()), file);
});

/**
 * Windows CREATE_NEW, modelled on any host: an O_EXCL create at a name holding a symbolic link to a missing target follows the link
 * and creates the target (POSIX refuses it with EEXIST). The real Windows evidence comes from the r-runs.
 */
function createNewFollowsLinks(t) {
  const real = fs.openSync;
  fs.openSync = function (p, flags, ...rest) {
    if (typeof p === "string" && typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0) {
      let st; try { st = fs.lstatSync(p); } catch { st = undefined; }
      if (st?.isSymbolicLink()) { const target = resolve(join(p, ".."), fs.readlinkSync(p)); return real.call(this, target, flags & ~(fs.constants.O_NOFOLLOW ?? 0), ...rest); }
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = real; syncBuiltinESMExports(); });
}

test("MR-483 (the CREATE_NEW finding) paths.ts withLockFile: a link planted at the lock's name is refused, NAMING the stray file Windows created at its target; nothing is written into it and the section never runs", async (t) => {
  // Red at a0ef71ee: the create followed the link, the token was written into the target, and the section ran.
  const dir = root(t);
  fs.mkdirSync(join(dir, "state"), { recursive: true, mode: 0o700 });
  const lock = join(dir, "state", "x.lock"), target = join(dir, "elsewhere.json");
  if (!link(t, target, lock)) return;
  createNewFollowsLinks(t);
  let ran = false, thrown;
  try { await paths.withLockFile(lock, () => { ran = true; }, { waitMs: 2_000 }); } catch (error) { thrown = error; }
  assert.equal(ran, false, "the section did not run");
  assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", String(thrown?.message ?? thrown));
  assert.ok(thrown.message.includes("Windows may have created an empty file at " + target + " (named from the link; check it before removing anything)"), thrown.message);
  assert.ok(!/remove it/.test(thrown.message), "MR-485 item 4: no unconditional \"remove it\"");
  assert.ok(fs.existsSync(target), "premise: the modelled CREATE_NEW created the target");
  assert.equal(fs.statSync(target).size, 0, "nothing of ours was written into it");
  assert.ok(fs.lstatSync(lock).isSymbolicLink(), "the link is left as it was (never removed through)");
});

test("MR-483 paths.ts control (passes at a0ef71ee too): with no link at the name, a private file is written and a lock is taken, as before, under the same CREATE_NEW model", async (t) => {
  const dir = root(t);
  createNewFollowsLinks(t);
  fs.mkdirSync(join(dir, "state"), { recursive: true, mode: 0o700 });
  const file = join(dir, "state", "f.json");
  paths.writePrivateFile(file, "{}\n");
  assert.equal(fs.readFileSync(file, "utf8"), "{}\n", "written at its name");
  let ran = false;
  await paths.withLockFile(join(dir, "state", "y.lock"), () => { ran = true; }, { waitMs: 2_000 });
  assert.equal(ran, true, "the lock was taken");
});

/** The Redirection Guard, modelled: every look THROUGH the alias fails (UNKNOWN), while the alias itself (the link) can be read. */
function guardBlocks(t, alias) {
  const realS = fs.statSync, realL = fs.lstatSync, a = resolve(alias);
  const fail = (p, sc) => Object.assign(new Error("UNKNOWN: stand-in, " + sc + " '" + p + "'"), { code: "UNKNOWN", syscall: sc, path: p });
  const below = (p) => typeof p === "string" && resolve(p).startsWith(a + sep);
  fs.statSync = function (p, ...rest) { if (typeof p === "string" && (resolve(p) === a || below(p))) throw fail(p, "stat"); return realS.call(this, p, ...rest); };
  fs.lstatSync = function (p, ...rest) { if (below(p)) throw fail(p, "lstat"); return realL.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.statSync = realS; fs.lstatSync = realL; syncBuiltinESMExports(); });
}

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}

test("MR-483 (r13 itrunner, RA-14), forced win32: a path through a link this account cannot go through (the Redirection Guard) is followed by the link's TEXT to the real place, never unknown and never the lexical path", async (t) => {
  // Red at a0ef71ee: the failed look at the file through the alias answered unknown at once, so realpathLoose fell back to the
  // lexical alias path, and route.ts no longer recognized the route choice file written through the alias (the Write was allowed).
  const dir = root(t);
  const state = join(dir, "state"); fs.mkdirSync(state);
  const alias = join(dir, "state-alias"); if (!link(t, state, alias)) return;
  guardBlocks(t, alias);
  const nativeReal = (p) => fs.realpathSync(p); // a POSIX host's own resolver stands in for the Windows one
  await asWin32(() => {
    assert.equal(paths.realpathLooseChecked(join(alias, "route-choices.json"), nativeReal), join(state, "route-choices.json"), "followed by its text (a0ef71ee: unknown)");
    assert.equal(paths.realpathLoose(join(alias, "route-choices.json")), join(state, "route-choices.json"), "realpathLoose too (a0ef71ee: the lexical alias path)");
  });
});

// RA-14 for real (r15 itrunner gap): r13's premise is a link made by ANOTHER account, which the Redirection Guard keeps this
// account from going through. The r-run's itagent step makes it (itrunner cannot make links) and names it here; no stand-in, no
// forced platform. Every other host skips, named; the r-run's RA-14 (itrunner) gate needs this exact title to PASS.
const RA14_ALIAS = process.env.IRONTRELLIS_TEST_RA14_ALIAS, RA14_STATE = process.env.IRONTRELLIS_TEST_RA14_STATE;
test("MR-483 RA-14 native (itrunner): a path through a link made by another account (the Redirection Guard) is followed by the link's TEXT to the real place", { skip: (RA14_ALIAS === undefined || RA14_STATE === undefined) && "needs a link made by another account (IRONTRELLIS_TEST_RA14_ALIAS and IRONTRELLIS_TEST_RA14_STATE, prepared by the r-run's itagent step)" }, (t) => {
  assert.equal(fs.lstatSync(RA14_ALIAS).isSymbolicLink(), true, "the premise: the alias is a symbolic link");
  let through;
  try { fs.statSync(RA14_ALIAS); through = "followed"; } catch (error) { through = error.code; }
  t.diagnostic(`a look through the alias by this account: ${through}`);
  const want = join(RA14_STATE, "route-choices.json");
  assert.equal(paths.realpathLooseChecked(join(RA14_ALIAS, "route-choices.json")), want, "followed by its text, never unknown");
  assert.equal(paths.realpathLoose(join(RA14_ALIAS, "route-choices.json")), want, "realpathLoose too, never the lexical alias path");
});

test("MR-483 RA-14 restriction (Coordinator), POSIX: a link ABOVE an unreadable folder that holds another link is unknown (UNCHECKABLE), never the lexical remainder", { skip: process.platform === "win32" && "the POSIX rule" }, (t) => {
  // An unrestricted cut (follow by text on every platform) answered the lexical remainder below the unreadable folder here, never
  // seeing the inner link: batch 7's class. POSIX keeps a failed look as unknown.
  const dir = root(t);
  const state = join(dir, "state"), sub = join(state, "sub"), elsewhere = join(dir, "elsewhere");
  fs.mkdirSync(sub, { recursive: true }); fs.mkdirSync(elsewhere);
  fs.symlinkSync(elsewhere, join(sub, "inner"));
  const alias = join(dir, "state-alias"); fs.symlinkSync(state, alias);
  const blockedAt = resolve(join(state, "sub")), viaAlias = resolve(join(alias, "sub"));
  const realS = fs.statSync, realL = fs.lstatSync;
  // A folder this account cannot search: it can be looked at itself, but every look BELOW it fails (EACCES).
  const under = (p) => typeof p === "string" && [blockedAt, viaAlias].some((b) => resolve(p).startsWith(b + sep));
  const fail = (p, sc) => Object.assign(new Error("EACCES: stand-in"), { code: "EACCES", syscall: sc, path: p });
  fs.statSync = function (p, ...rest) { if (under(p)) throw fail(p, "stat"); return realS.call(this, p, ...rest); };
  fs.lstatSync = function (p, ...rest) { if (under(p)) throw fail(p, "lstat"); return realL.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.statSync = realS; fs.lstatSync = realL; syncBuiltinESMExports(); });
  const target = join(alias, "sub", "inner", "x.json");
  assert.equal(paths.realpathLooseChecked(target), undefined, "unknown, never " + join(state, "sub", "inner", "x.json"));
  assert.equal(paths.physicalPathChecked(target, "/"), undefined, "the POSIX walk: unknown (UNCHECKABLE)");
});

test("MR-483 RA-14 control: a look that fails with NO link on the way up stays unknown (batch 7's strictness kept)", (t) => {
  const dir = root(t);
  const file = join(dir, "a", "b", "file");
  const realS = fs.statSync, realL = fs.lstatSync, a = join(dir, "a");
  const fail = (p, sc) => Object.assign(new Error("UNKNOWN: stand-in"), { code: "UNKNOWN", syscall: sc, path: p });
  fs.statSync = function (p, ...rest) { if (typeof p === "string" && resolve(p).startsWith(a)) throw fail(p, "stat"); return realS.call(this, p, ...rest); };
  fs.lstatSync = function (p, ...rest) { if (typeof p === "string" && resolve(p).startsWith(a)) throw fail(p, "lstat"); return realL.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.statSync = realS; fs.lstatSync = realL; syncBuiltinESMExports(); });
  assert.equal(paths.realpathLooseChecked(file), undefined);
});

test("MR-481 paths.ts withLockFile, EPERM: a held lock that cannot be examined is refused at once, named; nothing runs (4206473b: retried without end, past the deadline)", async (t) => {
  const dir = root(t);
  const lock = join(dir, "state", "x.lock");
  fs.mkdirSync(join(dir, "state"), { recursive: true, mode: 0o700 });
  fs.writeFileSync(lock, "held by another copy\n", { mode: 0o600 });
  // limit: on 4206473b the loop ends once the stand-in lets go (then the stale lock is taken over and the section runs).
  const st = examineStandIn(t, { at: [lock], code: "EPERM", root: dir, ops: ["lstatSync"], limit: 200 });
  let ran = false, thrown;
  try { await paths.withLockFile(lock, () => { ran = true; }, { waitMs: 2_000 }); } catch (error) { thrown = error; }
  assert.equal(ran, false, "the section did not run (4206473b: it ran after " + st.hits + " looks)");
  assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", String(thrown?.message ?? thrown));
  assert.equal(thrown.message, "a lock file cannot be examined (EPERM)");
  assert.equal(thrown.path, lock);
  assert.equal(st.hits, 1, "one look, then the refusal");
});

test("MR-481 paths.ts withLockFile control: a lock that is released meanwhile (ENOENT) is retried and taken, as before", async (t) => {
  const dir = root(t);
  const lock = join(dir, "state", "y.lock");
  let ran = false;
  await paths.withLockFile(lock, () => { ran = true; }, { waitMs: 2_000 });
  assert.equal(ran, true);
  assert.equal(fs.existsSync(lock), false, "released at the end");
});
