// MR-480 item 1 (the sweep, Astra's HIGH at ee58edb3): a lenient read (empty or undefined on a failed or invalid read)
// whose result feeds an allow, a fail-open or an authorization decision. A load that is refused must never widen what is
// allowed: the safe answer, named. These arms cover hooks/src/protect.ts: the programs IronTrellis's hook entries name in a
// Claude Code settings file, and the plugin's runtime pin, both protected paths. Red first: on ee58edb3 a settings file or a
// pin that cannot be loaded drops those paths from the protected set, and a write to them is not refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();
const setup = await import("../dist/setup.js");
const { protection } = await import("../dist/protect.js");
const { runtimePinFile } = await import("../dist/paths.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");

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
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr480-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  // The user's own Claude Code files are this test's (HOME), and the plugin's state home is the project's (IRONTRELLIS_HOME).
  const env = { HOME: home, IRONTRELLIS_HOME: join(root, "state"), PATH: process.env.PATH };
  return { root, dir, config: result.config, env };
}
const write = (p, path) => protection(p.config, "Write", { file_path: path, content: "x" }, p.dir, p.env);
const VARIANTS = [["invalid content", undefined], ["open fails after stat (EPERM)", "EPERM"], ["open fails after stat (EACCES)", "EACCES"]];

for (const [variant, code] of VARIANTS) {
  test(`MR-480 protect.ts hookPrograms, ${variant}: a settings file that cannot be loaded refuses the check, never drops the programs it names`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const p = await project(t);
    const settings = join(p.dir, ".claude", "settings.json"), launcher = join(p.root, "opt", "irontrellis-launcher.mjs");
    fs.mkdirSync(join(p.dir, ".claude"), { recursive: true });
    // The entry as install writes it on this platform: POSIX, the /bin/sh form; win32, the exec form (MR-439 item 4: command + args).
    // r12 itagent at 4206473b (named, test-only): the POSIX form on win32 is not a hook entry there (its backslashed paths are not
    // shell words), so the premise failed on the test's entry, not the product.
    const handler = process.platform === "win32"
      ? { type: "command", command: process.execPath, args: [launcher, "claude-code", "PreToolUse"] }
      : { type: "command", command: `/bin/sh -c 'exec "$@"' ${process.execPath} ${launcher} claude-code PreToolUse` };
    const entry = { hooks: { PreToolUse: [{ hooks: [handler] }] } };
    fs.writeFileSync(settings, JSON.stringify(entry, null, 2) + "\n");
    assert.ok(write(p, launcher) !== undefined, "the premise: the launcher a hook entry names is protected while the file loads");
    if (code === undefined) fs.writeFileSync(settings, "{ \"hooks\": not json\n");
    const st = code === undefined ? undefined : examineStandIn(t, { at: [settings], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(settings, code);
    let verdict, thrown;
    try { verdict = write(p, launcher); } catch (error) { thrown = error; }
    st?.restore();
    assert.equal(thrown, undefined, String(thrown?.message ?? thrown));
    assert.ok(verdict !== undefined, "refused (ee58edb3: the launcher was no longer protected, and the write was not refused)");
    const why = code === undefined ? "it is not valid JSON" : code;
    assert.equal(verdict.code, "UNCHECKABLE_INPUT");
    assert.ok(verdict.reason.includes(`the settings file ${settings} cannot be loaded (${why})`), verdict.reason);
  });

  test(`MR-480 protect.ts runtime pin, ${variant}: a pin that cannot be loaded refuses the check, never drops the guard's interpreter and launcher`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const p = await project(t);
    const pin = runtimePinFile(p.env), node = join(p.root, "opt", "pinned-node"), launcher = join(p.root, "opt", "pinned-launcher.mjs");
    fs.mkdirSync(join(p.root, "state"), { recursive: true, mode: 0o700 });
    fs.writeFileSync(pin, `${node}\n${launcher}\n`, { mode: 0o600 });
    assert.ok(write(p, node) !== undefined, "the premise: the pinned interpreter is protected while the pin loads");
    if (code === undefined) fs.writeFileSync(pin, `${node}\n`, { mode: 0o600 }); // no launcher line: not a pin
    const st = code === undefined ? undefined : examineStandIn(t, { at: [pin], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(pin, code);
    let verdict, thrown;
    try { verdict = write(p, node); } catch (error) { thrown = error; }
    st?.restore();
    assert.equal(thrown, undefined, String(thrown?.message ?? thrown));
    assert.ok(verdict !== undefined, "refused (ee58edb3: the pinned interpreter was no longer protected, and the write was not refused)");
    assert.equal(verdict.code, "UNCHECKABLE_INPUT");
    assert.ok(verdict.reason.includes(`the plugin's runtime pin ${pin} cannot be loaded`), verdict.reason);
  });
}
