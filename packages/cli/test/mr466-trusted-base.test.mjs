// MR-466: a co-signer's trusted inputs (--trusted-history, --trusted-evidence, --replay-history) are read only by a path no one
// else can redirect (core trusted-input.ts). POSIX: every folder above the file is examined, and a link there is accepted only
// when root owns it and the folder holding it, and that folder is not writable by group or other (the system's links, such as
// macOS /var and /tmp); Windows: the custody profile rule with a CLEAR ancestry (MR-457/MR-463). The decision is bound to the read
// (MR-460): opened once, decided on the opened object, read from that handle, decided again. COSIGN_BASE_UNAVAILABLE carries a
// closed context.reason. cli-cosign.test.mjs ("cosign verifies the exact independent base") runs the links through the CLI on
// each account; this file runs the walk's rule through its seam, the forced-Windows rule, and swaps between check and read.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const seams = await import("@ramex-labs/irontrellis/test-seams");
const { withIndependentHistory } = await import("../dist/cosign-base.js");

const temp = (t, prefix) => { const dir = tracked(mkdtempSync(join(tmpdir(), prefix))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };
/** A format-2 history (no witness) at dir/name. */
async function history(dir, name = "independent-history.jsonl") {
  const file = join(dir, name);
  const owner = await core.createLocalOwner({ historyFile: file, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now, nextKey: false });
  await owner.flush(); owner.close();
  return file;
}
/** withIndependentHistory on `file`: { historyId } it inspected, or { code, reason } it refused with. */
function read(file) {
  try {
    const { result } = withIndependentHistory({ history: file }, (state) => state.eventHistoryHashes[0]);
    return { historyId: result };
  } catch (error) { return { code: error.code, reason: error.context?.reason }; }
}
const idOf = (file) => core.openHistoryStore(file, { inspect: true, witness: false }).state().eventHistoryHashes[0];
/** A stand-in lstat result (bigint fields as Node gives them). */
const fake = (kind, uid, mode) => ({ uid: BigInt(uid), mode: BigInt(mode), dev: 1n, ino: 1n, isSymbolicLink: () => kind === "link", isDirectory: () => kind === "dir", isFile: () => kind === "file" });

test("MR-466 POSIX walk (through its lstat seam, every host): a system link is accepted; a user's link, a root link in a writable folder and an unexaminable folder are not", (t) => {
  t.after(() => seams.setTrustedInputLstatForTests(undefined));
  const cases = [
    ["a root-owned link in a root-owned 0755 folder (the system's own: macOS /var)", { "/sys1": fake("link", 0, 0o120755), "/": fake("dir", 0, 0o40755) }, "CLEAR"],
    ["a link owned by an account", { "/sys1": fake("link", 501, 0o120755), "/": fake("dir", 0, 0o40755) }, "LINK"],
    ["a root-owned link in a folder writable by group", { "/sys1": fake("link", 0, 0o120777), "/": fake("dir", 0, 0o40775) }, "LINK"],
    ["a root-owned link in a folder writable by other (sticky too: /tmp's mode)", { "/sys1": fake("link", 0, 0o120777), "/": fake("dir", 0, 0o41777) }, "LINK"],
    ["a root-owned link in a folder an account owns", { "/sys1": fake("link", 0, 0o120755), "/": fake("dir", 501, 0o40755) }, "LINK"],
    ["a folder that cannot be examined", {}, "UNKNOWN"],
    ["a plain folder", { "/sys1": fake("dir", 501, 0o40700) }, "CLEAR"],
    ["something not a folder on the way", { "/sys1": fake("file", 501, 0o100600) }, "UNKNOWN"],
  ];
  for (const [label, table, expected] of cases) {
    seams.setTrustedInputLstatForTests((p) => { if (!Object.hasOwn(table, p)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }); return table[p]; });
    assert.equal(core.posixTrustedAncestry("/sys1/trusted.jsonl"), expected, label);
  }
});

test("MR-466 POSIX (this host): a trusted base through an account's folder link is refused LINK; the plain path, and a path under a system link, are read", { skip: process.platform === "win32" ? "POSIX only (Windows: the forced-Windows test below and cli-cosign's Windows arm)" : false }, async (t) => {
  const dir = realpathSync(temp(t, "mr466-posix-"));
  const kept = join(dir, "kept"); mkdirSync(kept);
  const file = await history(kept);
  assert.deepEqual(read(file), { historyId: idOf(file) }, "the plain path is read");
  const folderLink = join(dir, "kept-link");
  symlinkSync(kept, folderLink, "dir");
  assert.deepEqual(read(join(folderLink, "independent-history.jsonl")), { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, "an account's folder link above the file");
  const fileLink = join(dir, "file-link");
  symlinkSync(file, fileLink);
  assert.deepEqual(read(fileLink), { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, "a link as the file itself");
  // A system link above: the first root-owned link to a folder among the usual ones (macOS /var, /tmp; merged-usr Linux /bin).
  const systemLinks = ["/tmp", "/var", "/etc", "/bin", "/lib", "/sbin"].filter((p) => { try { const s = lstatSync(p); return s.isSymbolicLink() && s.uid === 0 && (lstatSync("/").mode & 0o022) === 0 && lstatSync("/").uid === 0; } catch { return false; } });
  if (systemLinks.length === 0) { t.diagnostic("this host has no root-owned link among /tmp /var /etc /bin /lib /sbin: the seam test above covers the rule"); return; }
  for (const system of systemLinks) assert.equal(core.posixTrustedAncestry(join(system, "x")), "CLEAR", system + ": a system link above is accepted by the walk");
  // On macOS the temporary folder itself lies under /tmp or /var: read a base by the path through it, as given.
  const system = systemLinks.find((s) => tmpdir().startsWith(s + "/"));
  const viaSystem = system === undefined ? undefined : tmpdir();
  if (viaSystem === undefined) t.diagnostic("this host's temporary folder is not under a system link: the walk checks above cover it");
  else {
    const sysDir = tracked(mkdtempSync(join(viaSystem, "mr466-sys-")));
    t.after(() => rmSync(sysDir, { recursive: true, force: true }));
    assert.notEqual(realpathSync(sysDir), sysDir, "the premise: this path goes through the system link");
    const f = await history(sysDir);
    assert.deepEqual(read(f), { historyId: idOf(f) }, "a base under " + system + " is read");
  }
});

test("MR-466 forced Windows (the profile rule through its test seams, every host): in the profile and clear is read; a link (file or folder) is LINK; outside the profile is OUTSIDE_PROFILE", async (t) => {
  const home = realpathSync(temp(t, "mr466-home-")), outside = realpathSync(temp(t, "mr466-out-"));
  const set = (name, value) => { const was = process.env[name]; process.env[name] = value; t.after(() => { if (was === undefined) delete process.env[name]; else process.env[name] = was; }); };
  set("IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", "win32");
  set("IRONTRELLIS_TEST_PROFILE_RULE_HOME", home);
  const kept = join(home, "kept"); mkdirSync(kept);
  const file = await history(kept);
  assert.deepEqual(read(file), { historyId: idOf(file) }, "inside the profile, no link: read");
  const away = await history(outside);
  assert.deepEqual(read(away), { code: "COSIGN_BASE_UNAVAILABLE", reason: "OUTSIDE_PROFILE" }, "outside the profile");
  const folderLink = join(home, "kept-link");
  symlinkSync(kept, folderLink, process.platform === "win32" ? "junction" : "dir");
  assert.deepEqual(read(join(folderLink, "independent-history.jsonl")), { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, "a folder link (a junction on Windows) above the file");
  let fileLinked = true;
  try { symlinkSync(file, join(home, "file-link"), "file"); } catch (error) { assert.deepEqual([process.platform, error.code], ["win32", "EPERM"], error.message); fileLinked = false; }
  if (fileLinked) assert.deepEqual(read(join(home, "file-link")), { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, "a file link");
});

test("MR-466 a swap between the decision and the read: the file replaced at its name, or its folder replaced by a link: refused, never the swapped bytes", async (t) => {
  t.after(() => seams.setTrustedInputReadHookForTests(undefined));
  const dir = realpathSync(temp(t, "mr466-swap-"));
  const kept = join(dir, "kept"); mkdirSync(kept);
  const other = join(dir, "other"); mkdirSync(other);
  const file = await history(kept), swapped = await history(other);
  const originalId = idOf(file), swappedId = idOf(swapped);
  assert.notEqual(originalId, swappedId);
  // (1) After the decision, before the read: another history is moved over the name.
  let swappedFile = false;
  seams.setTrustedInputReadHookForTests((stage, path) => {
    if (stage !== "checked" || swappedFile) return;
    const spare = join(other, "spare.jsonl"); writeFileSync(spare, readFileSync(swapped));
    try { renameSync(spare, path); swappedFile = true; } catch (error) { t.diagnostic("the file could not be replaced while open (" + error.code + ")"); }
  });
  const r1 = read(file);
  assert.notEqual(r1.historyId, swappedId, "never the swapped history");
  if (swappedFile) assert.equal(r1.code, "COSIGN_BASE_CHANGED", "the replaced name is refused: " + JSON.stringify(r1));
  else assert.equal(r1.historyId, originalId, "where the swap could not happen, the original is read");
  // (2) After the open, before the decision: the file's folder is replaced by a link to a folder holding another history.
  const kept2 = join(dir, "kept2"); mkdirSync(kept2);
  const file2 = await history(kept2);
  writeFileSync(join(other, "independent-history.jsonl"), readFileSync(swapped));
  let swappedFolder = false;
  seams.setTrustedInputReadHookForTests((stage) => {
    if (stage !== "opened" || swappedFolder) return;
    try { renameSync(kept2, kept2 + "-away"); symlinkSync(other, kept2, process.platform === "win32" ? "junction" : "dir"); swappedFolder = true; }
    catch (error) { t.diagnostic("the folder could not be replaced while a file in it was open (" + error.code + ")"); }
  });
  const r2 = read(file2);
  assert.notEqual(r2.historyId, swappedId, "never the swapped history");
  if (swappedFolder) assert.deepEqual(r2, { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, "the folder now a link is refused");
  else assert.equal(r2.historyId, idOf(file2), "where the swap could not happen, the original is read");
});

// ---------------------------------------------------------------- MR-476 (named for Astra): a raw errno through the user's own junction
// itrunner pass 2 (91948a57, a Windows standard user): cli-cosign.test "the trusted history through a junction to its folder" got
// INTERNAL_ERROR (errorReason UNKNOWN), and the forced-Windows arm above read() a raw fs error (code UNKNOWN): the side files of the
// base (the rotation fence, the pending record) were stat'ed through the junction before the trusted-input rule looked at it.
/**
 * MR-476 stand-in for Windows Redirection Guard (itrunner pass 2): a junction a standard user made is not followed for that user,
 * so a file-system call that goes THROUGH it (any call on a path below it, and a following call on the junction itself: stat,
 * open, mkdir, realpath) fails with a raw errno (UNKNOWN; EPERM or EACCES at the reparse point), while lstat and readlink of the
 * junction itself still read it. `through`: the junctions; `at`: paths that cannot be examined at all (every call on them and
 * below fails); `only`: limit the stand-in to these calls. Patched on node:fs and synced into its ESM exports
 * (syncBuiltinESMExports), so the product's own `import { lstatSync } from "node:fs"` meets it; restored by restore() and in
 * t.after. `hits` counts the calls it refused (the premise that it was met).
 */
function redirectionGuard(t, { through = [], at = [], code = "UNKNOWN", only } = {}) {
  const roots = (list) => list.map((p) => resolve(p));
  const junctions = roots(through), blocked = roots(at);
  const NOT_FOLLOWING = new Set(["lstatSync", "readlinkSync"]);
  const refused = (name, abs) => blocked.some((r) => abs === r || abs.startsWith(r + sep)) ||
    junctions.some((r) => abs.startsWith(r + sep) || (abs === r && !NOT_FOLLOWING.has(name)));
  const state = { hits: 0 };
  const saved = {};
  const wrap = (name, real) => function (p, ...rest) {
    if (typeof p === "string" && (only === undefined || only.includes(name))) {
      const abs = resolve(p);
      if (refused(name, abs)) {
        state.hits += 1;
        if (name === "existsSync") return false;
        const syscall = name.replace(/Sync$/, "");
        throw Object.assign(new Error(code + ": stand-in for Redirection Guard, " + syscall + " '" + abs + "'"), { code, errno: code === "UNKNOWN" ? -4094 : -1, syscall, path: abs });
      }
    }
    return real.call(this, p, ...rest);
  };
  for (const name of ["lstatSync", "statSync", "openSync", "readFileSync", "mkdirSync", "readlinkSync", "readdirSync", "accessSync", "realpathSync", "existsSync"]) {
    const real = fs[name];
    saved[name] = real;
    const wrapped = wrap(name, real);
    if (name === "realpathSync") wrapped.native = wrap("realpathSync", real.native);
    fs[name] = wrapped;
  }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, real] of Object.entries(saved)) fs[name] = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}

test("MR-476 forced Windows with Redirection Guard stood in: through the account's own junction (a raw UNKNOWN, or EPERM at the reparse point) the base is refused LINK, never a raw error; a plain folder that cannot be examined is UNKNOWN", async (t) => {
  const home = realpathSync(temp(t, "mr476-home-"));
  const set = (name, value) => { const was = process.env[name]; process.env[name] = value; t.after(() => { if (was === undefined) delete process.env[name]; else process.env[name] = was; }); };
  set("IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", "win32");
  set("IRONTRELLIS_TEST_PROFILE_RULE_HOME", home);
  const kept = join(home, "kept"); mkdirSync(kept);
  const file = await history(kept);
  const junction = join(home, "kept-junction");
  symlinkSync(kept, junction, process.platform === "win32" ? "junction" : "dir");
  assert.equal(lstatSync(junction).isSymbolicLink(), true, "premise: the junction is a link");
  for (const code of ["UNKNOWN", "EPERM"]) {
    const guard = redirectionGuard(t, { through: [junction], code });
    let r;
    try { r = read(join(junction, "independent-history.jsonl")); } finally { guard.restore(); }
    assert.ok(guard.hits > 0, code + ": premise: a call through the junction met the stand-in");
    assert.deepEqual(r, { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK" }, code + " through the junction: refused LINK, never the raw error (" + JSON.stringify(r) + ")");
  }
  const guard = redirectionGuard(t, { at: [kept], code: "UNKNOWN" });
  let plain;
  try { plain = read(file); } finally { guard.restore(); }
  assert.ok(guard.hits > 0, "premise: a call in the folder met the stand-in");
  assert.deepEqual(plain, { code: "COSIGN_BASE_UNAVAILABLE", reason: "UNKNOWN" }, "a plain folder that cannot be examined: UNKNOWN, never the raw error (" + JSON.stringify(plain) + ")");
  assert.deepEqual(read(file), { historyId: idOf(file) }, "contrast: without the stand-in the base is read");
});

test("MR-477 item 4 (POSIX scope, named): under the POSIX rule a raw error on the base's side files (the rotation fence's lstat, the pending record's lstat) is COSIGN_BASE_UNAVAILABLE UNKNOWN, never INTERNAL_ERROR (an intended POSIX change of MR-476 A)", { skip: process.platform === "win32" ? "the POSIX rule (Windows: the forced arms above)" : false }, async (t) => {
  const home = realpathSync(temp(t, "mr477-posix-"));
  const kept = join(home, "kept"); mkdirSync(kept);
  const file = await history(kept);
  for (const [side, code] of [[".rotation.incomplete", "EIO"], [".rotation.incomplete", "EACCES"], [".rotation.pending.json", "EIO"]]) {
    const guard = redirectionGuard(t, { at: [file + side], code, only: ["lstatSync"] });
    let r;
    try { r = read(file); } finally { guard.restore(); }
    assert.ok(guard.hits > 0, side + " " + code + ": premise: the side file's lstat met the stand-in");
    assert.deepEqual(r, { code: "COSIGN_BASE_UNAVAILABLE", reason: "UNKNOWN" }, side + " " + code + ": the named refusal, never the raw error (" + JSON.stringify(r) + ")");
  }
  assert.deepEqual(read(file), { historyId: idOf(file) }, "contrast: without the stand-in the base is read");
});
