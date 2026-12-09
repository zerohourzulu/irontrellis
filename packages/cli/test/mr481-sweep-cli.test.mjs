// MR-481 item 6 (the sweep, package cli; the Coordinator's ruling 20261208T145855Z): a write decided by a look at a name
// whose error was read as "absent". Only ENOENT (and ENOTDIR) means absent; any other error refuses, named with the file
// and the code (READ_UNAVAILABLE), before anything is written. Red first at 4206473b: each arm below writes (an intent
// beside the target, an unsigned repair line saying no key file is there) or decides from the failed look; green with the
// sweep's fix. Each has its contrast: the name genuinely missing still reads as absent. Temp homes only (isolateHome).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome("it-mr481-");

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(fs.existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const { main } = await import("../dist/cli.js");
const { historyOverrideContext } = await import("../dist/overrides.js");
// r13 itrunner: a Windows absolute path is not an import specifier (ERR_UNSUPPORTED_ESM_URL_SCHEME); a file: URL is.
const { setMigrationCutHookForTests } = await import(pathToFileURL(resolve(here, "../../core/test/support/seams-live.mjs")).href);
const FIXTURE = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");

/**
 * The fs stand-in (the MR-477 sweep's, mr477-sweep-examine.test.mjs): statSync/lstatSync at the named paths throw \`code\`
 * (EPERM, EACCES: what a Redirection Guard or an ACL gives) and existsSync answers false there (what existsSync does with
 * any error), while armed; openSync/readFileSync there fail the same way. Every change under \`root\` is recorded in
 * \`changes\`. \`armOn(path)\`: arms the stand-in when a change touches a path it accepts (default: armed from the start).
 * No product seam: node:fs is patched and syncBuiltinESMExports() carries it to the product's named imports.
 */
function examineStandIn(t, { at, code, root, armOn }) {
  const blocked = at.map((p) => resolve(p));
  const inRoot = (p) => typeof p === "string" && (resolve(p) === resolve(root) || resolve(p).startsWith(resolve(root) + sep));
  const state = { hits: 0, changes: [], armed: armOn === undefined };
  const saved = {};
  const refused = (p) => state.armed && typeof p === "string" && blocked.includes(resolve(p));
  const fail = (syscall, p) => Object.assign(new Error(code + ": stand-in for a name that cannot be examined, " + syscall + " '" + resolve(p) + "'"), { code, errno: code === "EACCES" ? -13 : -1, syscall, path: resolve(p) });
  const writes = (flags) => typeof flags === "number" ? (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_APPEND)) !== 0 : typeof flags === "string" && /[wa+]/.test(flags);
  const touched = (p) => { if (inRoot(p)) state.changes.push(p); if (!state.armed && armOn !== undefined && typeof p === "string" && armOn(resolve(p))) state.armed = true; };
  const wrap = {
    statSync: (r) => function (p, ...rest) { if (refused(p)) { state.hits += 1; throw fail("stat", p); } return r.call(this, p, ...rest); },
    lstatSync: (r) => function (p, ...rest) { if (refused(p)) { state.hits += 1; throw fail("lstat", p); } return r.call(this, p, ...rest); },
    existsSync: (r) => function (p) { if (refused(p)) { state.hits += 1; return false; } return r.call(this, p); },
    readFileSync: (r) => function (p, ...rest) { if (refused(p)) { state.hits += 1; throw fail("open", p); } return r.call(this, p, ...rest); },
    openSync: (r) => function (p, flags, ...rest) {
      if (refused(p)) { state.hits += 1; throw fail("open", p); }
      if (writes(flags ?? "r")) touched(p);
      return r.call(this, p, flags, ...rest);
    },
  };
  for (const name of ["mkdirSync", "renameSync", "linkSync", "unlinkSync", "rmSync", "writeFileSync", "appendFileSync", "copyFileSync", "symlinkSync"]) {
    wrap[name] = (r) => function (p, ...rest) { touched(p); if (typeof rest[0] === "string") touched(rest[0]); return r.call(this, p, ...rest); };
  }
  for (const [name, make] of Object.entries(wrap)) { saved[name] = fs[name]; fs[name] = make(saved[name]); }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, r] of Object.entries(saved)) fs[name] = r; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
/** The names and bytes under \`dir\`, for "the directory contents stay unchanged". */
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
const scratch = (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
};
/** A history made by \`irontrellis init\` (a child process, before any stand-in), its owner key beside it. */
function initHistory(t) {
  const root = scratch(t), history = join(root, "history.jsonl");
  const r = spawnSyncBounded(process.execPath, [BIN, "init", "--history", history, "--no-next-key", "--reason", "test: a history without a next key", "--json"],
    { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }, 60_000);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  return { root, history, keyPath: history + ".owner-key.json", log: history + ".dispositions.jsonl" };
}
/** The command in this process (so the stand-in reaches it): its exit code and JSON answer. */
async function cli(args) {
  let out = "", err = "";
  const code = await main([...args, "--json"], { stdout: (s) => { out += s; }, stderr: (s) => { err += s; } });
  let value; try { value = JSON.parse(out); } catch { value = undefined; }
  return { code, out, err, value };
}
const logLines = (path) => fs.readFileSync(path, "utf8").split("\n").filter((l) => l !== "").flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
const refusalOf = (r) => r.value?.error ?? r.value;
/** The refusal is READ_UNAVAILABLE and names the file and the code (the sentence is the catalog's; the fields carry both). */
function assertNamedRefusal(r, path, code) {
  assert.equal(refusalOf(r)?.code, "READ_UNAVAILABLE", r.out + r.err);
  const text = JSON.stringify(r.value);
  assert.ok(text.includes(JSON.stringify(path)) && text.includes(JSON.stringify(code)), "the refusal names " + path + " and " + code + ": " + r.out);
}

// ---------------------------------------------------------------- overrides.ts historyOverrideContext (the owner key)
const P = { options: new Map([["reason", "test: an override"]]), positionals: [] };
const USES = [{ path: "mr481 test override", readOnly: true }];
for (const code of ["EPERM", "EACCES"]) {
  test("MR-481 overrides.ts historyOverrideContext, " + code + ": an owner key file that cannot be examined refuses, named, never \"no owner key file beside the history\"", async (t) => {
    const h = initHistory(t);
    const st = examineStandIn(t, { at: [h.keyPath], code, root: h.root });
    premise(h.keyPath, code);
    let ctx, refusal;
    try { ctx = await historyOverrideContext(P, { history: h.history }, USES); } catch (error) { refusal = error; }
    st.restore();
    assert.equal(ctx?.keyUnavailable, undefined, "4206473b: the line would be written unsigned, saying no key file is there");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", String(refusal?.message ?? refusal));
    assert.equal(refusal.message, h.keyPath + " cannot be examined (" + code + "); nothing was done");
  });
}
test("MR-481 overrides.ts historyOverrideContext, contrast: a genuinely missing owner key file still reads as absent", async (t) => {
  const h = initHistory(t);
  fs.rmSync(h.keyPath);
  const ctx = await historyOverrideContext(P, { history: h.history }, USES);
  assert.equal(ctx.keyUnavailable, "no owner key file beside the history");
  assert.equal(ctx.signer, undefined);
});

// ---------------------------------------------------------------- dispositions-commands.ts context() (dispositions repair)
const REPAIR = (h) => ["dispositions", "repair", "--history", h.history, "--reason", "test: a torn tail"];
const tear = (h) => fs.appendFileSync(h.log, "{\"torn\":");
const repairLine = (h) => logLines(h.log).filter((l) => /repair/i.test(String(l.kind))).at(-1);
for (const code of ["EPERM", "EACCES"]) {
  test("MR-481 dispositions-commands.ts repair, " + code + ": an owner key file that cannot be examined refuses before the log is changed", async (t) => {
    const h = initHistory(t);
    tear(h);
    const before = snapshot(h.root);
    const st = examineStandIn(t, { at: [h.keyPath], code, root: h.root });
    premise(h.keyPath, code);
    const r = await cli(REPAIR(h));
    st.restore();
    assert.deepEqual(snapshot(h.root), before, "the log and the folder are unchanged (4206473b: repaired, with an unsigned line saying no key file is there)");
    assert.notEqual(r.code, 0, r.out);
    assertNamedRefusal(r, h.keyPath, code);
  });
}
test("MR-481 dispositions-commands.ts repair: a key file that is there but cannot be loaded is named as that, never \"no owner key file\"", async (t) => {
  const h = initHistory(t);
  tear(h);
  fs.writeFileSync(h.keyPath, "not a key file\n", { mode: 0o600 });
  const r = await cli(REPAIR(h));
  assert.equal(r.code, 0, r.out + r.err);
  const line = JSON.stringify(repairLine(h));
  assert.doesNotMatch(line, /no owner key file beside the history/, "4206473b: the line said no key file is there");
  assert.match(line, /the owner key file could not be loaded/);
});
test("MR-481 dispositions-commands.ts repair, contrast: a genuinely missing owner key file still reads as absent", async (t) => {
  const h = initHistory(t);
  tear(h);
  fs.rmSync(h.keyPath);
  const r = await cli(REPAIR(h));
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(JSON.stringify(repairLine(h)), /no owner key file beside the history/);
});

// ---------------------------------------------------------------- commands.ts migrate (the plan, the target)
function migrateCase(t) {
  if (!fs.existsSync(FIXTURE)) assert.fail("the vendored legacy fixture " + FIXTURE + " is required");
  const root = scratch(t), source = join(root, "legacy.jsonl"), target = join(root, "target.jsonl");
  fs.copyFileSync(FIXTURE, source);
  return { root, source, target, plan: target + ".migration-plan.json", log: target + ".dispositions.jsonl" };
}
const MIGRATE = (m) => ["migrate", m.source, m.target, "--accept-unpinned-source", "--reason", "test: the legacy fixture has no pinned head"];
for (const [which, pick] of [["plan", (m) => m.plan], ["target", (m) => m.target]]) {
  test("MR-481 commands.ts migrate, EPERM: a " + which + " that cannot be examined refuses, named, before any intent is written", async (t) => {
    const m = migrateCase(t);
    const before = snapshot(m.root);
    const st = examineStandIn(t, { at: [pick(m)], code: "EPERM", root: m.root });
    premise(pick(m), "EPERM");
    const r = await cli(MIGRATE(m));
    st.restore();
    assert.deepEqual(st.changes, [], "nothing was written (4206473b: the override's intent was written beside the target first)");
    assert.deepEqual(snapshot(m.root), before);
    assertNamedRefusal(r, pick(m), "EPERM");
  });
}
test("MR-481 commands.ts migrate, contrast: no plan and no target (genuinely missing) is a first run", async (t) => {
  const m = migrateCase(t);
  const r = await cli(MIGRATE(m));
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(fs.existsSync(m.target), true);
});
test("MR-481 commands.ts migrate: after a failure, a target that cannot be examined is marked as possibly written (the intent stays open), never not-applied", async (t) => {
  const m = migrateCase(t);
  // The migration fails at its last step (the fence), after the target was written; from then on the target cannot be examined.
  const st = examineStandIn(t, { at: [m.target], code: "EPERM", root: m.root, armOn: () => false });
  setMigrationCutHookForTests((name) => { if (name === "before-fence") { st.armed = true; throw Object.assign(new Error("injected failure at before-fence (test)"), { code: "EIO" }); } });
  t.after(() => setMigrationCutHookForTests(undefined));
  let r;
  try { r = await cli(MIGRATE(m)); } finally { setMigrationCutHookForTests(undefined); st.restore(); }
  assert.notEqual(r.code, 0, r.out);
  assert.equal(fs.existsSync(m.target), true, "the target was written before the failure");
  const lines = logLines(m.log);
  assert.ok(lines.some((l) => l.kind === "intent" && l.path === "migrate --accept-unpinned-source"), JSON.stringify(lines));
  assert.deepEqual(lines.filter((l) => l.kind === "outcome").map((l) => l.result ?? l.outcome), [], "no outcome: the intent stays open (4206473b: recorded as not applied)");
});
test("MR-481 commands.ts migrate, contrast: a failure before the target was written leaves the target genuinely missing and records not applied", async (t) => {
  const m = migrateCase(t);
  setMigrationCutHookForTests((name) => { if (name === "plan-written") throw Object.assign(new Error("injected failure at plan-written (test)"), { code: "EIO" }); });
  t.after(() => setMigrationCutHookForTests(undefined));
  let r;
  try { r = await cli(MIGRATE(m)); } finally { setMigrationCutHookForTests(undefined); }
  assert.notEqual(r.code, 0, r.out);
  assert.equal(fs.existsSync(m.target), false);
  assert.equal(logLines(m.log).filter((l) => l.kind === "outcome").length, 1, JSON.stringify(logLines(m.log)));
});

// ---------------------------------------------------------------- dispositions-commands.ts record: a retained anchor receipt
const core = await import("@ramex-labs/irontrellis");
/** An anchor intent (no outcome: waiting) in the history's disposition log, as the anchor command writes one. */
function anchorIntent(h) {
  const state = core.openHistoryStore(h.history, { inspect: true, witness: false }).state();
  const notice = core.noticeForPath("anchor --allow-remote");
  const { intentId } = core.appendIntent(h.log, {
    path: "anchor --allow-remote", readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
    reason: "test: an anchor dispatch", args: [], history: { path: h.history, historyId: state.eventHistoryHashes[0], head: { position: state.head.position, hash: state.head.hash } },
  }, { keyUnavailable: "test: unsigned" });
  return { intentId, receipt: core.anchorReceiptPath(h.history, intentId) };
}
const RECORD_DRY = (h) => ["dispositions", "record", "--dry-run", "--history", h.history];
for (const code of ["EPERM", "EACCES"]) {
  test("MR-481 dispositions-commands.ts record, " + code + ": a retained anchor receipt that cannot be examined refuses, named, never read as no receipt", async (t) => {
    const h = initHistory(t);
    const a = anchorIntent(h);
    fs.writeFileSync(a.receipt, "{}\n", { mode: 0o600 });
    const st = examineStandIn(t, { at: [a.receipt], code, root: h.root });
    premise(a.receipt, code);
    const r = await cli(RECORD_DRY(h));
    st.restore();
    assert.doesNotMatch(r.out, new RegExp("\"intentId\":\"" + a.intentId + "\"[^}]*\"advice\""), "the intent is not listed as skipped either");
    assertNamedRefusal(r, a.receipt, code);
  });
}
test("MR-481 dispositions-commands.ts record, contrast: a receipt that is there skips the intent; one genuinely missing does not", async (t) => {
  const h = initHistory(t);
  const a = anchorIntent(h);
  const missing = await cli(RECORD_DRY(h));
  assert.equal(missing.code, 0, missing.out + missing.err);
  assert.equal(JSON.stringify(missing.value).includes("anchor --complete " + a.intentId), false, missing.out);
  fs.writeFileSync(a.receipt, "{}\n", { mode: 0o600 });
  const there = await cli(RECORD_DRY(h));
  assert.equal(there.code, 0, there.out + there.err);
  assert.equal(JSON.stringify(there.value).includes("anchor --complete " + a.intentId), true, "a retained receipt skips the intent: " + there.out);
});
