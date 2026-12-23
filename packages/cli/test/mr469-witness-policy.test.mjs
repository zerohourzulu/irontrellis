// MR-469: the witness policy (IRONTRELLIS_WITNESS_POLICY) constrains the AGENT, so its rule is "the agent cannot change it"
// (core trusted-input.ts witnessPolicyRefusal): POSIX, no link on its path, the file and its folder not writable by group or
// other, any owner, except that a reader in the agent's context (a program that does not declare itself the operator's, such as
// the hook) refuses a policy its own account owns; the irontrellis CLI declares itself the operator's. Windows: no profile rule,
// a clear path and no link at the name; neither the ACL nor the owner is checked there (a stated limitation).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const seams = await import("@ramex-labs/irontrellis/test-seams");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const CORE = pathToFileURL(fileURLToPath(new URL("../../core/dist/index.js", import.meta.url))).href;
const POSIX = process.platform !== "win32";
const POLICY = JSON.stringify({ witnesses: [] });
const temp = (t, prefix) => { const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), prefix)))); t.after(() => { try { fs.chmodSync(dir, 0o700); } catch { /* gone */ } fs.rmSync(dir, { recursive: true, force: true }); }); return dir; };
function placed(t, label, { dirMode = 0o755, fileMode = 0o644 } = {}) {
  const base = temp(t, "mr469-" + label + "-");
  const dir = join(base, "policy"); fs.mkdirSync(dir); fs.chmodSync(dir, dirMode);
  const file = join(dir, "irontrellis-witness-policy.json"); fs.writeFileSync(file, POLICY); fs.chmodSync(file, fileMode);
  return { base, dir, file };
}
const why = (file) => core.witnessPolicyRefusal(file, fs.statSync(file));
/** A program that does not declare itself the operator's (as the hook): Core's own reading of the policy, in a child. */
function agentRead(file, env = {}) {
  const script = "const c = await import(" + JSON.stringify(CORE) + "); try { c.minimumWitnessPolicy(); console.log('ACCEPTED'); } catch (e) { console.log(JSON.stringify({ code: e.code, detail: e.detail, message: e.message })); }";
  const r = spawnSyncBounded(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", env: { ...process.env, IRONTRELLIS_WITNESS_POLICY: file, ...env } }, 60_000);
  return r.stdout.trim().startsWith("{") ? JSON.parse(r.stdout) : r.stdout.trim();
}

test("MR-469 POSIX rule: reader-owned refused in the agent's context, accepted for the operator; another account's 0644 in a 0755 folder accepted for the agent; group-writable file or folder and a link refused", { skip: POSIX ? false : "POSIX rule (Windows: the forced-Windows test below)" }, (t) => {
  t.after(() => { seams.setWitnessPolicyReaderUidForTests(undefined); seams.resetWitnessPolicyReaderForTests(); });
  const own = placed(t, "own");
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("agent");
  assert.equal(why(own.file), "READER_OWNED", "the agent's own account owns it: refused");
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("operator");
  assert.equal(why(own.file), undefined, "the operator's own command may read a policy it owns");
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("agent");
  seams.setWitnessPolicyReaderUidForTests(process.getuid() + 4242); // the reader is now another account than the file's owner
  assert.equal(why(own.file), undefined, "another account's 0644 policy in a 0755 folder: accepted for the agent");
  assert.equal(why(placed(t, "gw-file", { fileMode: 0o664 }).file), "WRITABLE_BY_OTHERS", "a group-writable file");
  assert.equal(why(placed(t, "gw-dir", { dirMode: 0o775 }).file), "WRITABLE_BY_OTHERS", "a group-writable folder");
  const linked = placed(t, "link"); const via = join(linked.base, "policy-link"); fs.symlinkSync(linked.dir, via, "dir");
  assert.equal(why(join(via, "irontrellis-witness-policy.json")), "LINK", "a link on its path");
});

test("MR-469 POSIX end to end: the hook's reading (no declaration) refuses a policy its account owns (READER_OWNED, with the sentence); the irontrellis CLI (the operator's) opens with it", { skip: POSIX ? false : "POSIX rule" }, (t) => {
  const own = placed(t, "e2e");
  const agent = agentRead(own.file);
  assert.equal(agent.code, "WITNESS_UNREADABLE", JSON.stringify(agent));
  assert.deepEqual([agent.detail?.reason, agent.detail?.cause], ["WITNESS_POLICY_UNREADABLE", "READER_OWNED"]);
  assert.match(agent.message, /is owned by the account running this command, which can always rewrite its own file; give it to root or another account/);
  const home = temp(t, "mr469-cli-"), h = join(home, "h.jsonl");
  const run = (args, env = {}) => { const r = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...env } }, 60_000); let json; try { json = JSON.parse(r.stdout); } catch { json = undefined; } return { ...r, json }; };
  assert.equal(run(["init", "--history", h]).status, 0);
  const status = run(["status", "--history", h], { IRONTRELLIS_WITNESS_POLICY: own.file });
  assert.notEqual(status.json?.error?.code, "WITNESS_UNREADABLE", "the operator's CLI reads a policy it owns: " + status.stdout);
});

test("MR-469 forced Windows (the platform seam, every host): no profile rule (a policy outside any profile is read); a link on its path is refused; the owner is not checked (stated limitation)", (t) => {
  const was = process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM;
  process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM = "win32";
  t.after(() => { if (was === undefined) delete process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM; else process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM = was; seams.resetWitnessPolicyReaderForTests(); });
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("agent");
  const p = placed(t, "win");
  assert.equal(why(p.file), undefined, "outside any profile, owned by the reader: read (Windows checks neither the ACL nor the owner)");
  const via = join(p.base, "policy-junction"); fs.symlinkSync(p.dir, via, process.platform === "win32" ? "junction" : "dir");
  // MR-476 B: a standard Windows user cannot follow its own junction (Redirection Guard): the walk refuses UNKNOWN, as safe as LINK.
  // The handle's stat comes from the real file (a stat through the junction itself fails there), the premise decides the reason.
  let through = true; try { fs.readdirSync(via); } catch (error) { through = error?.code ?? "error"; }
  if (through !== true) assert.equal(process.platform, "win32", "premise: only Windows refuses to follow this account's own junction (" + through + ")");
  const viaWhy = core.witnessPolicyRefusal(join(via, "irontrellis-witness-policy.json"), fs.statSync(p.file));
  if (through === true) assert.equal(viaWhy, "LINK", "a link or junction on its path");
  else assert.ok(viaWhy === "LINK" || viaWhy === "UNKNOWN", "a junction this account cannot follow (" + through + "): LINK or UNKNOWN, got " + viaWhy);
});

// The real-Windows arm (both accounts): the Windows run's setup (as itagent, an administrator) writes an admin-only-writable policy
// under C:\ProgramData\it-test-policy\ and names it in IRONTRELLIS_TEST_WIN_POLICY; each account reads it in the agent's context.
const WIN_POLICY = process.env.IRONTRELLIS_TEST_WIN_POLICY ?? "";
test("MR-469 real Windows: a machine-wide policy under ProgramData is read in the agent's context; an account's own policy is read too (the owner is not checked on Windows: stated limitation)", { skip: process.platform === "win32" && WIN_POLICY !== "" ? false : "Windows only, after an administrator has written the policy that IRONTRELLIS_TEST_WIN_POLICY names; docs/TESTING.md says when it last ran" }, (t) => {
  assert.equal(agentRead(WIN_POLICY), "ACCEPTED", "the admin-made ProgramData policy, read in the agent's context");
  const own = placed(t, "win-own");
  assert.equal(agentRead(own.file), "ACCEPTED", "stated limitation: a policy this account owns is not refused on Windows (Node cannot read the owner SID from the handle)");
});

test("MR-470 the declaration is one-shot: the same value again is a no-op, a different value throws; undeclared, the first read is the agent's and fixes it", (t) => {
  t.after(() => seams.resetWitnessPolicyReaderForTests());
  seams.resetWitnessPolicyReaderForTests();
  core.setWitnessPolicyReader("operator");
  core.setWitnessPolicyReader("operator"); // the same value: no-op
  assert.throws(() => core.setWitnessPolicyReader("agent"), /already declared the operator's/, "a different value throws");
  assert.equal(core.witnessPolicyReader(), "operator", "the first declaration stands");
  seams.resetWitnessPolicyReaderForTests();
  assert.equal(core.witnessPolicyReader(), "agent", "undeclared: the agent's (fail-closed)");
  assert.throws(() => core.setWitnessPolicyReader("operator"), /already declared the agent's/, "after a read as the agent's, a later operator declaration throws");
  assert.throws(() => core.setWitnessPolicyReader("both"), TypeError);
});

test("MR-470 the shipped seams have no reset path: seams-inert's TEST_HOOKS cannot register, so resetWitnessPolicyReaderForTests exists only in the test-seams build", async () => {
  const inert = await import(pathToFileURL(fileURLToPath(new URL("../../core/dist/seams-inert.js", import.meta.url))).href);
  assert.equal(Object.getOwnPropertyDescriptor(inert.TEST_HOOKS, "register"), undefined, "seams-inert TEST_HOOKS has no register");
  assert.equal(inert.resetWitnessPolicyReaderForTests, undefined, "and no reset export");
  const source = fs.readFileSync(fileURLToPath(new URL("../../core/dist/trusted-input.js", import.meta.url)), "utf8");
  assert.match(source, /ownSeam\(TEST_HOOKS, "register"\)\?\.\("resetWitnessPolicyReaderForTests"/, "the reset is only a registration through the seam");
});

test("MR-469 the cross-process reader-uid seam (IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID) works only in the test-seams build: honoured with the test condition, ignored without it (the shipped seams-inert has no TEST_ENV.envValue)", { skip: POSIX ? false : "POSIX (the reader-owned refusal is POSIX only)" }, async (t) => {
  const inert = await import(pathToFileURL(fileURLToPath(new URL("../../core/dist/seams-inert.js", import.meta.url))).href);
  assert.equal(Object.getOwnPropertyDescriptor(inert.TEST_ENV, "envValue"), undefined, "seams-inert TEST_ENV has no envValue");
  const own = placed(t, "seam");
  const other = { IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID: String(process.getuid() + 1) };
  assert.equal(agentRead(own.file, other), "ACCEPTED", "with the test condition (this suite's NODE_OPTIONS): the reader is another account");
  const product = agentRead(own.file, { ...other, NODE_OPTIONS: "" });
  assert.equal(product.detail?.cause, "READER_OWNED", "without the test condition (a product build's resolution): the variable is ignored: " + JSON.stringify(product));
});
