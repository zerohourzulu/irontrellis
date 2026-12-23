// MR-481 item 6 (the systematic sweep, package hooks): a failed look must never mean "absent" or "allowed". Two sites in
// hooks/src/protect.ts are fixed here (sweep-481-hooks.tsv lists every site): custodyOf (a key file that is there but cannot
// be loaded now applies every custody rule, as an unreadable one already did) and the extraction-target check of the
// shell rule (a configuration name in the target that cannot be examined now refuses the call, named). Red first: on
// 4206473b both read the failure as "nothing there". Each has a contrast: the genuinely missing case still reads as absent.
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
const { custodyOf, protection } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { homeEnv } = await import("./support/home-env.mjs");
// MR-464: this process's own home is a folder the test made (init and the guard read HOME), never the real profile.
const PROCESS_HOME = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-home-")));
Object.assign(process.env, homeEnv(PROCESS_HOME));
process.on("exit", () => fs.rmSync(PROCESS_HOME, { recursive: true, force: true }));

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



/** The premise: the stand-in is in force (stat of the name throws the code, existsSync reads false). */
function premise(name, code) {
  assert.throws(() => fs.statSync(name), (e) => e.code === code, "the stand-in makes stat of the name fail with " + code);
  assert.equal(fs.existsSync(name), false, "existsSync reads the failing name as absent (the hazard)");
}
async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  // A temp home only: the test never reads or writes the real profile.
  const env = { HOME: home, IRONTRELLIS_HOME: join(root, "state"), SSH_AUTH_SOCK: join(root, "agent.sock"), PATH: process.env.PATH };
  return { root, dir, home, config: result.config, env };
}
const ALL_RULES = (p) => ({ sshAgent: true, vault: true, paths: [p.env.SSH_AUTH_SOCK, join(p.home, ".vault-token")] });

for (const [variant, code] of [["not JSON", undefined], ["a read error after a successful look (EIO)", "EIO"]]) {
  test(`MR-481 protect.ts custodyOf, owner key file ${variant}: every custody rule applies, never none`, async (t) => {
    const p = await project(t);
    const keyFile = `${p.config.history}.owner-key.json`;
    assert.ok(fs.existsSync(keyFile), "init made the owner key file");
    if (code === undefined) fs.writeFileSync(keyFile, "not json\n", { mode: 0o600 });
    const st = code === undefined ? undefined : examineStandIn(t, { at: [keyFile], code, root: p.root, ops: OPEN });
    if (code !== undefined) openFails(keyFile, code);
    const custody = custodyOf(p.config, p.env);
    st?.restore();
    assert.deepEqual({ sshAgent: custody.sshAgent, vault: custody.vault, paths: [...custody.paths] }, ALL_RULES(p),
      "every custody rule applies (4206473b: nothing was protected for a key file that could not be loaded)");
  });
}
test("MR-481 protect.ts custodyOf, contrast: key files that are genuinely missing declare nothing", async (t) => {
  const p = await project(t);
  for (const f of [`${p.config.history}.owner-key.json`, `${p.config.history}.owner-next-key.json`]) fs.rmSync(f, { force: true });
  const custody = custodyOf(p.config, p.env);
  assert.deepEqual({ sshAgent: custody.sshAgent, vault: custody.vault, paths: [...custody.paths] }, { sshAgent: false, vault: false, paths: [] });
});

const tar = (p, into) => protection(p.config, "Bash", { command: `tar -xf ${join(p.root, "a.tar")} -C ${into}` }, p.dir, p.env);
for (const code of ["EPERM", "EACCES"]) {
  test(`MR-481 protect.ts extraction target, ${code}: a configuration name that cannot be examined refuses the call, named`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const p = await project(t);
    const into = join(p.root, "elsewhere"), name = join(into, ".claude");
    fs.mkdirSync(name, { recursive: true });
    assert.ok(tar(p, into) !== undefined, "the premise: a folder holding .claude is refused while it can be examined");
    const st = examineStandIn(t, { at: [name], code, root: p.root, ops: ["statSync", "lstatSync", "existsSync"] });
    premise(name, code);
    let verdict, thrown;
    try { verdict = tar(p, into); } catch (error) { thrown = error; }
    st.restore();
    assert.equal(thrown, undefined, String(thrown?.message ?? thrown));
    assert.ok(verdict !== undefined, "refused (4206473b: the failed look read as no .claude, and the extraction was allowed)");
    assert.ok(verdict.reason.includes(`a folder whose .claude cannot be examined (${name}: ${code})`), verdict.reason);
  });
}
test("MR-481 protect.ts extraction target, contrast: a folder with no configuration name in it is not refused for that", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = await project(t);
  const into = join(p.root, "plain");
  fs.mkdirSync(into, { recursive: true });
  assert.equal(tar(p, into), undefined);
});
