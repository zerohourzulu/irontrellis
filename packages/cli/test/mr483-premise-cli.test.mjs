// MR-483 item 4 (the premise re-check, package cli; the Coordinator's ruling 20261208T171024Z): a SAFE row whose reason rested
// on open semantics ("wx never writes anywhere but the name") that do not hold on Windows. POSIX O_EXCL never follows a link;
// Windows CREATE_NEW follows a final-component symbolic link to a missing target and creates that target (Node has no
// O_NOFOLLOW there). So on Windows a link planted at the name of a new private file sent the bytes to the link's target.
// Red first at a0ef71ee: each arm, with the Windows open emulated, writes the secret (or the record) through the link; green
// with the fix (openNewFileAtName: decided on the opened object before a byte is written). Contrast arms: no link, the file
// is made at the name. A POSIX host cannot run Windows' open: the stand-in below models it (only for a name that is a link,
// only with "wx"); the real Windows evidence is the r-run. Temp homes only (isolateHome).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome("it-mr483-");

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(fs.existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const { main } = await import("../dist/cli.js");
const { chooseOverrideLog } = await import("../dist/overrides.js");

/**
 * Windows' CREATE_NEW, modelled on a POSIX host: openSync(name, "wx") where the name is a symbolic link opens the link's
 * target "wx" (created, as Windows does) instead of failing EEXIST (POSIX). Every other open is the real one. \`through\`
 * lists the names opened through a link. No product seam: node:fs is patched and syncBuiltinESMExports() carries it to the
 * product's named imports.
 */
function windowsCreateNew(t, plantOn) {
  const real = fs.openSync;
  const state = { through: [] };
  fs.openSync = function (p, flags, ...rest) {
    if (flags === "wx" && typeof p === "string") {
      // plantOn(name): a link planted at a name that cannot be predicted ahead (it carries the run's time), just before the open.
      const plant = plantOn?.(resolve(p));
      if (plant !== undefined && !fs.existsSync(p)) fs.symlinkSync(plant, p);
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
const scratch = (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
};
function initHistory(t) {
  const root = scratch(t), history = join(root, "history.jsonl");
  const r = spawnSyncBounded(process.execPath, [BIN, "init", "--history", history, "--no-next-key", "--reason", "test: a history without a next key", "--json"],
    { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }, 60_000);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  return { root, history };
}
async function cli(args) {
  let out = "", err = "";
  const code = await main([...args, "--json"], { stdout: (s) => { out += s; }, stderr: (s) => { err += s; } });
  let value; try { value = JSON.parse(out); } catch { value = undefined; }
  return { code, out, err, value };
}
const refusalOf = (r) => r.value?.error ?? r.value;
/** The command in this process WITHOUT --json: what the operator reads (stdout and stderr together). */
async function cliText(args) {
  let out = "";
  const code = await main([...args], { stdout: (s) => { out += s; }, stderr: (s) => { out += s; } });
  return { code, out };
}
/** The Builder's addendum: the JSON error carries the stray target as a field too (strayTarget), not only in its sentence. */
const assertStrayField = (json, target) => assert.ok(json.includes('"strayTarget":' + JSON.stringify(target)), "the JSON error carries strayTarget " + target + ": " + json);
const text = (p) => fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
/** The planted link: \`name\` -> \`target\` (a missing file in a folder the planter reads). */
/**
 * The Coordinator's stray-file rule: Windows CREATE_NEW has already made an EMPTY file at the link's target when the check
 * refuses. The refusal names that path (so the operator can remove it), and nothing of ours is in it.
 */
function assertStray(target, refusalText) {
  assert.equal(fs.existsSync(target), true, "the premise: the modelled CREATE_NEW made the target");
  assert.equal(fs.statSync(target).size, 0, "the stray target is EMPTY: nothing of ours was written into it");
  const needle = "Windows may have created an empty file at " + target + " (named from the link; check it before removing anything)"; // MR-485 item 4
  assert.ok(refusalText.includes(needle) || refusalText.includes(JSON.stringify(needle).slice(1, -1)), "the refusal names the stray target " + target + ": " + refusalText);
}
/** r15 itrunner: an account without the symbolic-link privilege cannot plant the link; it skips, named (EPERM/EACCES at symlink,
 * on Windows only), and these tests' Windows evidence comes from itagent's native runs. */
const cannotLink = (error) => process.platform === "win32" && (error?.code === "EPERM" || error?.code === "EACCES") && error?.syscall === "symlink";
const NO_LINK = "this Windows account cannot create a symbolic link (SeCreateSymbolicLinkPrivilege): ";
function plant(t, name, target) {
  try { fs.symlinkSync(target, name); } catch (error) { if (cannotLink(error)) { t.skip(NO_LINK + error.code); return false; } throw error; }
  assert.equal(fs.lstatSync(name).isSymbolicLink(), true); assert.equal(fs.existsSync(target), false);
  return true;
}
/** The same for a test whose link is planted later, inside the CREATE_NEW stand-in: probed first, in a scratch folder. */
function canLink(t) {
  const dir = scratch(t);
  try { fs.symlinkSync(join(dir, "target"), join(dir, "link")); return true; } catch (error) { if (cannotLink(error)) { t.skip(NO_LINK + error.code); return false; } throw error; }
}

// ---------------------------------------------------------------- custody.ts signer to-ssh --out (an owner private key)
test("MR-483 custody.ts signer to-ssh, Windows CREATE_NEW: a link at --out never receives the private key", async (t) => {
  const h = initHistory(t);
  const out = join(h.root, "owner.ssh"), stolen = join(h.root, "elsewhere", "stolen.ssh");
  fs.mkdirSync(dirname(stolen));
  if (!plant(t, out, stolen)) return;
  const st = windowsCreateNew(t);
  const r = await cli(["signer", "to-ssh", "--key", "current", "--history", h.history, "--out", out]);
  st.restore();
  assert.deepEqual(st.through, [out], "the premise: the open went through the link (Windows semantics)");
  assert.doesNotMatch(text(stolen), /PRIVATE KEY/, "a0ef71ee: the OpenSSH private key was written to the link's target");
  assertStray(stolen, JSON.stringify(r.value));
  assertStrayField(JSON.stringify(r.value), stolen);
  assert.notEqual(r.code, 0, r.out);
  assert.equal(refusalOf(r)?.code, "FILE_UNWRITABLE", r.out + r.err);
  assert.match(JSON.stringify(r.value), /ELOOP/);
  // The text the operator reads names it too (a second planted name: the first run left its stray target).
  const out2 = join(h.root, "owner2.ssh"), stolen2 = join(h.root, "elsewhere", "stolen2.ssh");
  if (!plant(t, out2, stolen2)) return;
  const st2 = windowsCreateNew(t);
  const text2 = await cliText(["signer", "to-ssh", "--key", "current", "--history", h.history, "--out", out2]);
  st2.restore();
  assert.notEqual(text2.code, 0, text2.out);
  assertStray(stolen2, text2.out);
});
test("MR-483 custody.ts signer to-ssh, contrast: no link at --out, the key file is made at the name", async (t) => {
  const h = initHistory(t);
  const out = join(h.root, "owner.ssh");
  const st = windowsCreateNew(t);
  const r = await cli(["signer", "to-ssh", "--key", "current", "--history", h.history, "--out", out]);
  st.restore();
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(fs.lstatSync(out).isFile(), true);
  assert.match(text(out), /OPENSSH PRIVATE KEY/);
});

// ---------------------------------------------------------------- commands.ts session admit --new-key (a session private key)
const ADMIT = (h, file) => ["session", "admit", "s1", "--agent", "agent:1", "--epoch", "0", "--key", "session:1", "--expires", "2099-01-01T00:00:00Z", "--new-key", file, "--history", h.history];
test("MR-483 commands.ts session admit --new-key, Windows CREATE_NEW: a link at the name never receives the session's private key", async (t) => {
  const h = initHistory(t);
  const file = join(h.root, "session.key.json"), stolen = join(h.root, "elsewhere", "stolen.json");
  fs.mkdirSync(dirname(stolen));
  if (!plant(t, file, stolen)) return;
  const st = windowsCreateNew(t);
  const r = await cli(ADMIT(h, file));
  st.restore();
  assert.deepEqual(st.through, [file], "the premise: the open went through the link (Windows semantics)");
  assert.doesNotMatch(text(stolen), /privateKey/, "a0ef71ee: the session key file was written to the link's target");
  assertStray(stolen, JSON.stringify(r.value));
  assertStrayField(JSON.stringify(r.value), stolen);
  assert.notEqual(r.code, 0, r.out);
  assert.equal(refusalOf(r)?.code, "FILE_UNWRITABLE", r.out + r.err);
  assert.match(JSON.stringify(r.value), /ELOOP/);
  const file2 = join(h.root, "session2.key.json"), stolen2 = join(h.root, "elsewhere", "stolen2.json");
  if (!plant(t, file2, stolen2)) return;
  const st2 = windowsCreateNew(t);
  const text2 = await cliText(ADMIT(h, file2));
  st2.restore();
  assert.notEqual(text2.code, 0, text2.out);
  assertStray(stolen2, text2.out);
});
test("MR-483 commands.ts session admit --new-key, contrast: no link, the key file is made at the name", async (t) => {
  const h = initHistory(t);
  const file = join(h.root, "session.key.json");
  const st = windowsCreateNew(t);
  await cli(ADMIT(h, file)); // the admission itself may be refused (no such agent): the key file is made first
  st.restore();
  assert.equal(fs.lstatSync(file).isFile(), true);
  assert.match(text(file), /privateKey/);
});

// ---------------------------------------------------------------- overrides.ts writeLogBinding (the binding record's temporary file)
function bindingCase(t) {
  const root = scratch(t);
  fs.mkdirSync(join(root, "home"), { mode: 0o700 });
  const historyPath = join(root, "history.jsonl");
  return { root, historyPath, beside: historyPath + ".dispositions-binding.json", o: { historyPath, history: { historyId: "0x" + "ab".repeat(32) }, env: { IRONTRELLIS_HOME: join(root, "home") } } };
}
test("MR-483 overrides.ts writeLogBinding, Windows CREATE_NEW: a link at the temporary name never becomes the record", (t) => {
  const c = bindingCase(t);
  const tmp = c.beside + "." + process.pid + ".tmp", elsewhere = join(c.root, "elsewhere.json");
  if (!plant(t, tmp, elsewhere)) return;
  const st = windowsCreateNew(t);
  let refusal;
  try { chooseOverrideLog(c.o, "write").record(); } catch (error) { refusal = error; }
  st.restore();
  assert.deepEqual(st.through, [tmp], "the premise: the open went through the link (Windows semantics)");
  assert.equal(fs.lstatSync(c.beside, { throwIfNoEntry: false })?.isSymbolicLink() ?? false, false, "a0ef71ee: the link was renamed into place as the record");
  assert.equal(text(elsewhere), "", "a0ef71ee: the record's bytes went to the link's target");
  assert.equal(refusal?.code, "DISPOSITION_LOG_UNAVAILABLE", String(refusal?.message ?? refusal));
  assert.match(refusal.message, /\(ELOOP\)/);
  assertStray(elsewhere, refusal.message);
  assert.equal(refusal.context?.strayTarget, elsewhere, "the refusal carries strayTarget as a field");
});
test("MR-483 overrides.ts writeLogBinding, contrast: no link, the record is made at the name", (t) => {
  const c = bindingCase(t);
  const st = windowsCreateNew(t);
  chooseOverrideLog(c.o, "write").record();
  st.restore();
  assert.equal(fs.lstatSync(c.beside).isFile(), true);
  assert.match(text(c.beside), /"historyId"/);
});

// ---------------------------------------------------------------- the addendum: stat's ENOENT is also "a dangling link"
// statSync (and existsSync) follow a link, so ENOENT also means "a symbolic link whose target is missing": something IS at the
// name. Red first at a0ef71ee with a REAL dangling link (no stand-in): each look read it as absent. Contrast: a genuinely
// missing name still reads absent. On Windows an account that cannot create a symbolic link skips, named.
const { historyOverrideContext } = await import("../dist/overrides.js");
const FIXTURE = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");
function dangling(t, name) {
  const target = name + ".missing-target";
  try { fs.symlinkSync(target, name); } catch (error) {
    if (process.platform === "win32" && (error.code === "EPERM" || error.code === "EACCES")) { t.skip("this Windows account cannot create a symbolic link (SeCreateSymbolicLinkPrivilege): " + error.code); return false; }
    throw error;
  }
  assert.equal(fs.lstatSync(name).isSymbolicLink(), true);
  assert.equal(fs.existsSync(name), false, "the premise: stat/existsSync read the dangling link as absent");
  return true;
}
const P = { options: new Map([["reason", "test: an override"]]), positionals: [] };
const USES = [{ path: "mr483 test override", readOnly: true }];
test("MR-483 overrides.ts presentOrRefuse (historyOverrideContext): a dangling link at the owner key name refuses, named, never \"no owner key file\"", async (t) => {
  const h = initHistory(t), keyPath = h.history + ".owner-key.json";
  fs.rmSync(keyPath);
  if (!dangling(t, keyPath)) return;
  let ctx, refusal;
  try { ctx = await historyOverrideContext(P, { history: h.history }, USES); } catch (error) { refusal = error; }
  assert.equal(ctx?.keyUnavailable, undefined, "a0ef71ee: read as no key file; the line would say so");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
  assert.equal(refusal.message, keyPath + " cannot be examined (DANGLING_LINK); nothing was done");
});
test("MR-483 overrides.ts presentOrRefuse, contrast: a genuinely missing owner key file still reads as absent", async (t) => {
  const h = initHistory(t);
  fs.rmSync(h.history + ".owner-key.json");
  const ctx = await historyOverrideContext(P, { history: h.history }, USES);
  assert.equal(ctx.keyUnavailable, "no owner key file beside the history");
});
test("MR-483 overrides.ts readLogBinding/writeLogBinding: a dangling link at the binding record's name refuses, never replaced by a new record", (t) => {
  const c = bindingCase(t);
  if (!dangling(t, c.beside)) return;
  let refusal;
  try { chooseOverrideLog(c.o, "write").record(); } catch (error) { refusal = error; }
  assert.equal(fs.lstatSync(c.beside).isSymbolicLink(), true, "a0ef71ee: a new record was renamed over the link");
  assert.equal(refusal?.code, "DISPOSITION_LOG_BINDING_UNREADABLE", String(refusal?.message ?? refusal));
  assert.match(refusal.message, /\(DANGLING_LINK\)/);
});
test("MR-483 overrides.ts historyAt: a dangling link at the history's name is not a history being created (no PENDING record planned)", (t) => {
  const c = bindingCase(t);
  if (!dangling(t, c.historyPath)) return;
  const choice = chooseOverrideLog({ historyPath: c.historyPath, env: c.o.env }, "write");
  assert.equal(choice.creating, undefined, "a0ef71ee: read as absent, so a PENDING record would be written beside it");
  assert.match(String(choice.notice), /cannot be examined: DANGLING_LINK/);
});
test("MR-483 overrides.ts historyAt, contrast: a genuinely missing history is one being created", (t) => {
  const c = bindingCase(t);
  const choice = chooseOverrideLog({ historyPath: c.historyPath, env: c.o.env }, "write");
  assert.notEqual(choice.creating, undefined);
});
test("MR-483 commands.ts migrate: a dangling link at the plan's name refuses, named, before any intent is written", async (t) => {
  if (!fs.existsSync(FIXTURE)) assert.fail("the vendored legacy fixture " + FIXTURE + " is required");
  const root = scratch(t), source = join(root, "legacy.jsonl"), target = join(root, "target.jsonl"), plan = target + ".migration-plan.json";
  fs.copyFileSync(FIXTURE, source);
  if (!dangling(t, plan)) return;
  const r = await cli(["migrate", source, target, "--accept-unpinned-source", "--reason", "test: the legacy fixture has no pinned head"]);
  assert.equal(fs.existsSync(target + ".dispositions.jsonl"), false, "a0ef71ee: the override's intent was written beside the target");
  assert.equal(fs.existsSync(target), false);
  assert.equal(refusalOf(r)?.code, "READ_UNAVAILABLE", r.out + r.err);
  assert.ok(JSON.stringify(r.value).includes("DANGLING_LINK"), r.out);
});

// ---------------------------------------------------------------- history.ts openNewFileAtName itself, and the copy aside
test("MR-483 history.ts openNewFileAtName, Windows CREATE_NEW: a link at the name refuses ELOOP naming the stray (empty) target; never removed", async (t) => {
  const h = await import("../dist/history.js");
  assert.equal(typeof h.openNewFileAtName, "function", "a0ef71ee: no check of the new file at the name");
  const root = scratch(t), name = join(root, "new.json"), target = join(root, "elsewhere", "target.json");
  fs.mkdirSync(dirname(target));
  if (!plant(t, name, target)) return;
  const st = windowsCreateNew(t);
  let refusal;
  try { const fd = h.openNewFileAtName(name); fs.closeSync(fd); } catch (error) { refusal = error; }
  st.restore();
  assert.equal(refusal?.code, "ELOOP", String(refusal?.message ?? refusal));
  assert.equal(refusal.strayTarget, target);
  assertStray(target, refusal.message);
  assert.equal(fs.lstatSync(name).isSymbolicLink(), true, "the link is left as it is (never deleted through)");
});
test("MR-483 history.ts openNewFileAtName, contrast: no link, the new file is made at the name", async (t) => {
  const h = await import("../dist/history.js");
  assert.equal(typeof h.openNewFileAtName, "function", "a0ef71ee: no such helper");
  const root = scratch(t), name = join(root, "new.json");
  const st = windowsCreateNew(t);
  const fd = h.openNewFileAtName(name); fs.closeSync(fd);
  st.restore();
  assert.equal(fs.lstatSync(name).isFile(), true);
});
test("MR-483 overrides.ts copyAsideDurably, Windows CREATE_NEW: a link at the copy-aside name never receives the unreadable record's copy", (t) => {
  if (!canLink(t)) return;
  const c = bindingCase(t);
  fs.writeFileSync(c.beside, "a record that cannot be read as one\n", { mode: 0o600 });
  const elsewhere = join(c.root, "stolen-copy.json");
  const st = windowsCreateNew(t, (p) => /\.unreadable-[0-9TZ-]+$/.test(p) ? elsewhere : undefined);
  let refusal;
  try { chooseOverrideLog({ ...c.o, explicitLog: join(c.root, "chosen.jsonl") }, "write").record(); } catch (error) { refusal = error; }
  st.restore();
  assert.equal(st.through.length, 1, "the premise: the copy-aside open went through a link (Windows semantics)");
  assert.equal(text(elsewhere), "", "a0ef71ee: the unreadable record's copy went to the link's target");
  assert.equal(refusal?.code, "ELOOP", String(refusal?.message ?? refusal));
  assertStray(elsewhere, refusal.message);
  assert.equal(text(c.beside), "a record that cannot be read as one\n", "the unreadable record is left as it was");
});

test("MR-488 (operator usability): a refusal at a name that is a link gives the link's next step in --json (error.nextStep), and the stray file stays in error.fields.strayTarget", async (t) => {
  // Red at 4a5722c1: the code's generic step ("Create the directory or choose a path this user can write...").
  const h = initHistory(t);
  const file = join(h.root, "session3.key.json"), stolen = join(h.root, "elsewhere3", "stolen.json");
  fs.mkdirSync(dirname(stolen));
  if (!plant(t, file, stolen)) return;
  const st = windowsCreateNew(t);
  const r = await cli(ADMIT(h, file));
  st.restore();
  const error = r.value?.error;
  assert.equal(error?.code, "FILE_UNWRITABLE", r.out + r.err);
  assert.equal(error.fields?.strayTarget, stolen, "the stray file is named in the fields");
  assert.equal(error.nextStep, "The name is a symbolic link: check the file named above, remove or replace the link, then run the command again.", "the link case's own next step (4a5722c1: " + error.nextStep + ")");
});

test("MR-488 control: a refusal with no link (no strayTarget) keeps the code's own next step", async (t) => {
  const h = initHistory(t);
  const file = join(h.root, "no-such-folder", "session.key.json");
  const r = await cli(ADMIT(h, file));
  const error = r.value?.error;
  assert.equal(error?.code, "FILE_UNWRITABLE", r.out + r.err);
  assert.equal(error.fields?.strayTarget, undefined);
  assert.match(error.nextStep, /Create the directory or choose a path this user can write/);
});
// UNFINISHED(U-0026): Name the link when an owner key file reads as UNKNOWN (docs/records/UNFINISHED.md).
