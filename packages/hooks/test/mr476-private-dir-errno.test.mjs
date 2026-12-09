// MR-476 (named for Astra): a raw Windows errno on the hook's private files is the NAMED refusal, never an internal error. itrunner
// pass 2 at 91948a57 (a standard user): hook.test L7 "symlinks are refused" got INTERNAL_ERROR UNKNOWN where a sessions directory
// is a junction the account made: Windows does not follow it for that account (Redirection Guard), so mkdir's own stat through it
// threw errno UNKNOWN. A link or junction on the path is refused as one; a path that cannot be examined as that. The errno is made
// by a stand-in for Redirection Guard on node:fs (below; no product seam), in this process (paths.ts from dist).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { ensurePrivateDir, writePrivateFile } = await import("../dist/paths.js");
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

const scratch = (t) => { const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-mr476-hook-")))); t.after(() => rmSync(root, { recursive: true, force: true })); return root; };
const junctionTo = (target, at) => { symlinkSync(target, at, process.platform === "win32" ? "junction" : "dir"); assert.equal(lstatSync(at).isSymbolicLink(), true, "premise: the junction is a link"); return at; };
/**
 * `run` under the stand-in: the error it throws (undefined: none). The premise first: the stand-in refuses a call at `probe` (a
 * stat through the junction, or the lstat of a path that cannot be examined), as Windows does for the account that made it.
 */
function attempt(t, guardOptions, probe, run) {
  const guard = redirectionGuard(t, guardOptions);
  let thrown;
  try {
    const call = guardOptions.only?.includes("lstatSync") ? fs.lstatSync : fs.statSync;
    assert.throws(() => call(probe), (error) => error.code === (guardOptions.code ?? "UNKNOWN"), "premise: the stand-in refuses a call at " + probe);
    try { run(); } catch (error) { thrown = error; }
  } finally { guard.restore(); }
  return thrown;
}
const refusedWith = (thrown, pattern, label) => {
  assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", label + ": a named refusal, never the raw errno (the hook would answer INTERNAL_ERROR): " + (thrown?.code ?? "nothing thrown") + " " + thrown?.message);
  assert.match(thrown.message, pattern, label);
};

test("MR-476 private directory that IS the account's own junction: refused as not a plain directory (mkdir's own stat through it no longer escapes raw), nothing written through it", (t) => {
  const root = scratch(t);
  const elsewhere = join(root, "elsewhere"); mkdirSync(elsewhere);
  const sessions = junctionTo(elsewhere, join(root, "h.jsonl.sessions"));
  refusedWith(attempt(t, { through: [sessions] }, sessions, () => ensurePrivateDir(sessions)), /is not a plain directory/, "the junction itself");
  assert.deepEqual(readdirSync(elsewhere), [], "nothing written through the junction");
});

test("MR-476 private directory below the account's own junction (a raw UNKNOWN; on Windows EPERM at the reparse point too): refused as reached through a link or junction; elsewhere EPERM is refused as a path that cannot be examined (MR-477)", (t) => {
  const root = scratch(t);
  const elsewhere = join(root, "elsewhere"); mkdirSync(elsewhere);
  const state = junctionTo(elsewhere, join(root, "state"));
  for (const code of ["UNKNOWN", "EPERM"]) {
    const thrown = attempt(t, { through: [state], code }, join(state, "h.jsonl.sessions"), () => ensurePrivateDir(join(state, "h.jsonl.sessions")));
    // Builder review (MR-476): only Windows blames a permission error on a link (Redirection Guard). MR-477 (named flip): elsewhere
    // the lstat failure is no longer thrown raw: it is refused as a path that cannot be examined, still not blamed on the link.
    if (code === "EPERM" && process.platform !== "win32") refusedWith(thrown, /^a private directory cannot be examined/, "POSIX: EPERM below a link, not blamed on the link");
    else refusedWith(thrown, /reached through a symbolic link or junction/, code + " below the junction");
  }
  assert.deepEqual(readdirSync(elsewhere), [], "nothing created through the junction");
});

test("MR-476 private directory in a plain folder that cannot be examined (a raw UNKNOWN, no link on the path): refused as one that cannot be examined", (t) => {
  const root = scratch(t);
  const plain = join(root, "plain"); mkdirSync(plain);
  refusedWith(attempt(t, { at: [plain] }, plain, () => ensurePrivateDir(join(plain, "h.jsonl.sessions"))), /cannot be examined/, "a plain folder");
});

test("MR-476 private file whose own name cannot be examined (a raw UNKNOWN on its lstat): refused, not written over", (t) => {
  const root = scratch(t);
  const dir = join(root, "h.jsonl.handovers"); mkdirSync(dir, { mode: 0o700 });
  const file = join(dir, "x.json"); writeFileSync(file, "kept\n", { mode: 0o600 });
  refusedWith(attempt(t, { at: [file], only: ["lstatSync"] }, file, () => writePrivateFile(file, "new\n")), /a private file cannot be examined/, "its lstat");
  assert.equal(fs.readFileSync(file, "utf8"), "kept\n", "not written over");
  assert.ok(existsSync(file));
});
