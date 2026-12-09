// MR-472 (Astra's HIGH at 8f82ed66, POSIX ancestor authority): a file the reader trusts, and the witness policy, are refused when ANY
// folder on the path, from the root down (and along a permitted system link's target), could be used by another account to swap
// what is below it: owned by an account the rule does not allow, or writable by group or other (a sticky folder such as /tmp is the
// one writable folder allowed: the next component is held to the owner rule). The refusal names the folder. Ownership by other
// accounts is stood in for through core's lstat seam (no second account is needed); modes are real where a test can set them.
// POSIX only: Windows keeps its profile rule (MR-457/MR-463). Named for Astra.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const seams = await import("@ramex-labs/irontrellis/test-seams");
const POSIX = process.platform !== "win32";
const SKIP = POSIX ? false : "POSIX rule (Windows keeps its profile rule)";
const ME = POSIX ? BigInt(process.getuid()) : 0n;
const OTHER = ME + 4242n;
const temp = (t, prefix) => { const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), prefix)))); t.after(() => { for (const d of fs.readdirSync(dir, { recursive: true }).map((r) => join(dir, r))) try { fs.chmodSync(d, 0o700); } catch { /* a file */ } fs.chmodSync(dir, 0o700); fs.rmSync(dir, { recursive: true, force: true }); }); return dir; };
/** base/<path...>/file (folders 0700 unless given, file 0600 or as given); returns the file's path and each folder's. */
function tree(t, prefix, folders, fileMode = 0o600) {
  const base = temp(t, prefix);
  let at = base; const made = {};
  for (const [name, mode] of folders) { at = join(at, name); fs.mkdirSync(at); fs.chmodSync(at, mode); made[name] = at; }
  const file = join(at, "trusted.pem"); fs.writeFileSync(file, "x\n"); fs.chmodSync(file, fileMode);
  return { base, file, ...made };
}
/** The real lstat, with the owner (and, when given, the mode) of chosen paths stood in for; or a path made unreadable. */
function standIn(t, table) {
  t.after(() => seams.setTrustedInputLstatForTests(undefined));
  seams.setTrustedInputLstatForTests((p) => {
    const real = fs.lstatSync(p, { bigint: true });
    const over = table[p];
    if (over === undefined) return real;
    if (over === "EACCES") throw Object.assign(new Error("EACCES: permission denied, lstat '" + p + "'"), { code: "EACCES" });
    return Object.assign(Object.create(Object.getPrototypeOf(real)), real, over);
  });
}
const held = (file) => { const s = fs.statSync(file, { bigint: true }); return { mode: s.mode, uid: s.uid }; };
const trusted = (file) => core.trustedPathRefusal(file, held(file));

test("MR-472 (a) a private folder under an ordinary group/other-writable ancestor: REFUSED WRITABLE_BY_OTHERS, naming the ancestor", { skip: SKIP }, (t) => {
  const w = tree(t, "mr472-open-", [["open", 0o777], ["private", 0o700]]);
  assert.equal(fs.statSync(w.open).mode & 0o7777, 0o777, "premise: the ancestor is writable by group and other, not sticky");
  assert.deepEqual(trusted(w.file), { reason: "WRITABLE_BY_OTHERS", at: w.open });
  // the contrast: the same tree with that ancestor owner-only is accepted
  fs.chmodSync(w.open, 0o755);
  assert.equal(trusted(w.file), undefined);
});

test("MR-472 (a) an ancestor owned by another ordinary account: REFUSED OWNED_BY_OTHER, naming it", { skip: SKIP }, (t) => {
  const w = tree(t, "mr472-owned-", [["theirs", 0o755], ["mine", 0o700]]);
  standIn(t, { [w.theirs]: { uid: OTHER } });
  assert.deepEqual(trusted(w.file), { reason: "OWNED_BY_OTHER", at: w.theirs });
  // root's is allowed
  standIn(t, { [w.theirs]: { uid: 0n } });
  assert.equal(trusted(w.file), undefined);
});

test("MR-472 (c) a sticky folder (+t) is allowed only when the next component is owned by root or the reader", { skip: SKIP }, (t) => {
  const w = tree(t, "mr472-sticky-", [["shared", 0o755], ["next", 0o700]]);
  const sticky = { uid: 0n, mode: (fs.lstatSync(w.shared, { bigint: true }).mode & ~0o7777n) | 0o1777n };
  standIn(t, { [w.shared]: sticky });
  assert.equal(trusted(w.file), undefined, "a root-owned 1777 folder, then a private folder of this account: ACCEPTED");
  standIn(t, { [w.shared]: sticky, [w.next]: { uid: OTHER } });
  assert.deepEqual(trusted(w.file), { reason: "OWNED_BY_OTHER", at: w.next }, "the next component another account's: REFUSED");
  standIn(t, { [w.shared]: { ...sticky, mode: sticky.mode & ~0o1000n } });
  assert.deepEqual(trusted(w.file), { reason: "WRITABLE_BY_OTHERS", at: w.shared }, "the same folder without the sticky bit: REFUSED");
});

test("MR-472 (c) the system temporary layout: a private folder of this account in the real temporary folder is ACCEPTED", { skip: SKIP }, (t) => {
  const w = tree(t, "mr472-tmp-", [["private", 0o700]]);
  assert.equal(trusted(w.file), undefined, "under " + tmpdir());
  if (fs.existsSync("/tmp") && (fs.statSync("/tmp").mode & 0o1000) !== 0) {
    // /tmp itself is sticky and writable by all; a file directly in a sticky folder stays refused (the folder holding it must be
    // writable only by its owner, MR-467), naming it.
    const st = fs.statSync("/tmp");
    assert.equal(st.mode & 0o1777, 0o1777, "premise: /tmp is 1777");
  }
});

test("MR-472 macOS: /var -> private/var/folders/<xx>/<yy>/T (the account's own temporary folder) is ACCEPTED for a file the reader trusts", { skip: process.platform === "darwin" ? false : "macOS only (its per-user temporary folder)" }, () => {
  const T = execFileSync("/usr/bin/getconf", ["DARWIN_USER_TEMP_DIR"], { encoding: "utf8" }).trim().replace(/\/$/, "");
  assert.match(T, /^\/var\/folders\//, "premise: reached through the /var link");
  const rule = (uid) => (uid === 0n || uid === ME ? "OK" : "OWNED_BY_OTHER");
  assert.equal(core.posixFolderAuthority(join(T, "trusted.pem"), rule), undefined, T);
  assert.deepEqual(core.posixFolderAuthority(join(T, "trusted.pem"), (uid) => (uid === 0n ? "OK" : "OWNED_BY_OTHER")), { reason: "OWNED_BY_OTHER", at: dirname(fs.realpathSync(T)) }, "contrast: the account's own folders count (the rule is applied along the link's target)");
});

test("MR-472 (d) an ancestor that cannot be examined: UNKNOWN, naming it", { skip: SKIP }, (t) => {
  const w = tree(t, "mr472-unknown-", [["sealed", 0o755], ["inner", 0o700]]);
  standIn(t, { [w.sealed]: "EACCES" });
  assert.deepEqual(trusted(w.file), { reason: "UNKNOWN", at: w.sealed });
});

test("MR-472 (a) the refusal names the folder: a trusted file (--log-key and the like): the field \"folder\" and the sentence", { skip: SKIP }, async (t) => {
  const w = tree(t, "mr472-text-", [["open", 0o777], ["private", 0o700]]);
  const { readTrustedFile } = await import("../dist/trusted-file.js");
  let error;
  try { readTrustedFile("--log-key", w.file, () => new Error("unreadable")); } catch (e) { error = e; }
  assert.equal(error?.code, "USAGE", String(error?.message));
  assert.equal(error.refusalFields?.folder, w.open);
  assert.equal(error.refusalFields?.cause, "WRITABLE_BY_OTHERS");
  assert.match(error.message, new RegExp("every folder on its path .* \\(the folder: " + w.open.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\)$"));
});

// ---------------------------------------------------------------- (b) the witness policy
const policy = (t, prefix, folders) => {
  const w = tree(t, prefix, folders, 0o644);
  fs.writeFileSync(w.file, JSON.stringify({ witnesses: [] }));
  return w;
};
const asAgent = (t, readerUid) => {
  t.after(() => { seams.setWitnessPolicyReaderUidForTests(undefined); seams.resetWitnessPolicyReaderForTests(); });
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("agent");
  seams.setWitnessPolicyReaderUidForTests(Number(readerUid));
};
const policyRefusal = (file) => { try { core.minimumWitnessPolicy({ IRONTRELLIS_WITNESS_POLICY: file }); return undefined; } catch (e) { return { cause: e.detail?.cause, message: e.message }; } };

test("MR-472 (b) agent context: the operator's policy in the operator's folders under root's is ACCEPTED", { skip: SKIP }, (t) => {
  const w = policy(t, "mr472-pol-ok-", [["operator", 0o755]]);
  asAgent(t, OTHER); // the hook runs as another account than the operator (this test's own account owns the folders and the file)
  assert.equal(core.witnessPolicyRefusal(w.file, fs.statSync(w.file)), undefined);
  assert.equal(policyRefusal(w.file), undefined);
});

test("MR-472 (b) agent context: a folder above the policy owned by the READER is REFUSED (READER_OWNED, naming it); another account's is OWNED_BY_OTHER", { skip: SKIP }, (t) => {
  const w = policy(t, "mr472-pol-reader-", [["agents", 0o755], ["operator", 0o755]]);
  asAgent(t, OTHER);
  standIn(t, { [w.agents]: { uid: OTHER } });
  assert.equal(core.witnessPolicyRefusal(w.file, fs.statSync(w.file)), "READER_OWNED");
  const reader = policyRefusal(w.file);
  assert.equal(reader?.cause, "READER_OWNED", JSON.stringify(reader));
  assert.ok(reader.message.includes("is below a folder owned by the account running this command, which could replace it") && reader.message.includes(w.agents), reader.message);
  standIn(t, { [w.agents]: { uid: OTHER + 1n } });
  const other = policyRefusal(w.file);
  assert.equal(other?.cause, "OWNED_BY_OTHER", JSON.stringify(other));
  assert.ok(other.message.includes("is below a folder owned by another account, which could replace it") && other.message.includes(w.agents), other.message);
});

test("MR-472 (b) the policy below a group/other-writable folder (not sticky) is REFUSED, naming it", { skip: SKIP }, (t) => {
  const w = policy(t, "mr472-pol-open-", [["open", 0o777], ["operator", 0o755]]);
  asAgent(t, OTHER);
  const r = policyRefusal(w.file);
  assert.equal(r?.cause, "WRITABLE_BY_OTHERS", JSON.stringify(r));
  assert.ok(r.message.includes(w.open), r.message);
});

test("MR-472 (b) the operator's own commands: folders owned by root or the reader (the rule of (a)); another account's is OWNED_BY_OTHER", { skip: SKIP }, (t) => {
  const w = policy(t, "mr472-pol-op-", [["theirs", 0o755], ["operator", 0o755]]);
  t.after(() => seams.resetWitnessPolicyReaderForTests());
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("operator");
  assert.equal(policyRefusal(w.file), undefined, "the operator's own folders and file");
  standIn(t, { [w.theirs]: { uid: OTHER } });
  assert.equal(policyRefusal(w.file)?.cause, "OWNED_BY_OTHER");
});

test("MR-472 (b) the policy's owner is the trust anchor in both contexts: a third account's policy in that account's folders is ACCEPTED by the operator's commands and in the agent's context; the agent's own policy stays READER_OWNED", { skip: SKIP }, (t) => {
  const w = policy(t, "mr472-pol-third-", [["third", 0o755], ["policy", 0o755]]);
  const THIRD = OTHER + 7n, AGENT = OTHER + 9n;
  // The third account's tree: every folder this test's account owns (its temporary folders included) stands in as the third's.
  const asThird = (extra = {}) => { t.after(() => seams.setTrustedInputLstatForTests(undefined)); seams.setTrustedInputLstatForTests((p) => {
    const real = fs.lstatSync(p, { bigint: true });
    const uid = extra[p] ?? (real.uid === ME ? THIRD : real.uid);
    return Object.assign(Object.create(Object.getPrototypeOf(real)), real, { uid });
  }); };
  asThird();
  const owned = { mode: fs.statSync(w.file).mode, uid: THIRD }; // the opened file, the third account's
  t.after(() => { seams.setWitnessPolicyReaderUidForTests(undefined); seams.resetWitnessPolicyReaderForTests(); });
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("operator");
  assert.equal(core.witnessPolicyRefusal(w.file, owned), undefined, "the operator's command (this account): folders of the policy's owner are allowed");
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("agent"); seams.setWitnessPolicyReaderUidForTests(Number(AGENT));
  assert.equal(core.witnessPolicyRefusal(w.file, owned), undefined, "the agent's context (another account): the same");
  assert.equal(core.witnessPolicyRefusal(w.file, { mode: owned.mode, uid: AGENT }), "READER_OWNED", "the agent's own policy: refused");
  // contrast: a folder of yet another account stays refused in both contexts
  asThird({ [w.third]: OTHER + 11n });
  assert.equal(core.witnessPolicyRefusal(w.file, owned), "OWNED_BY_OTHER");
  seams.resetWitnessPolicyReaderForTests(); core.setWitnessPolicyReader("operator"); seams.setWitnessPolicyReaderUidForTests(undefined);
  assert.equal(core.witnessPolicyRefusal(w.file, owned), "OWNED_BY_OTHER");
});

// MR-475 (1) (Astra's HIGH at 91948a57): the walk follows the FILESYSTEM order. A permitted link's target, and the path itself, are
// walked component by component; a ".." step goes to the parent of the folder the kernel is in, after that folder was judged. At
// 91948a57 the target (and the path) were resolved lexically first, so "gw/.." never looked at gw, a folder the kernel goes through.
function linkPast(t, prefix, target) {
  const base = temp(t, prefix);
  const sys = join(base, "sys"), gw = join(base, "gw"), real = join(base, "real");
  fs.mkdirSync(sys); fs.chmodSync(sys, 0o755);
  fs.mkdirSync(gw); fs.chmodSync(gw, 0o777);
  fs.mkdirSync(real); fs.chmodSync(real, 0o700);
  const file = join(real, "trusted.pem"); fs.writeFileSync(file, "x\n"); fs.chmodSync(file, 0o600);
  fs.symlinkSync(target, join(sys, "L"));
  // The system's own link: the link and the folder holding it owned by root (stood in), that folder not writable by others.
  standIn(t, { [sys]: { uid: 0n }, [join(sys, "L")]: { uid: 0n } });
  return { base, sys, gw, real, file, via: join(sys, "L", "trusted.pem") };
}
test("MR-475 (1) a root-owned link whose target goes through '..' past a group/other-writable folder: REFUSED, naming that folder", { skip: SKIP }, (t) => {
  const w = linkPast(t, "mr475-dotdot-", "../gw/../real");
  assert.equal(fs.statSync(w.gw).mode & 0o7777, 0o777, "premise: gw is writable by group and other, not sticky");
  assert.equal(fs.realpathSync(w.via), w.file, "premise: the kernel reaches the file through sys/L, gw and '..'");
  assert.deepEqual(core.trustedPathRefusal(w.via, held(w.file)), { reason: "WRITABLE_BY_OTHERS", at: w.gw });
  // CONTRAST: the same system link straight to the folder (no detour through gw) is accepted.
  const c = linkPast(t, "mr475-straight-", "../real");
  assert.equal(core.trustedPathRefusal(c.via, held(c.file)), undefined);
});
test("MR-475 (1) the path itself: '..' past a group/other-writable folder is REFUSED, naming it (no lexical shortcut)", { skip: SKIP }, (t) => {
  const w = tree(t, "mr475-path-", [["real", 0o700]]);
  const gw = join(w.base, "gw"); fs.mkdirSync(gw); fs.chmodSync(gw, 0o777);
  const via = w.base + "/gw/../real/trusted.pem"; // by hand: path.join would drop the ".." step
  assert.ok(via.includes("/gw/../"), "premise: the path keeps the '..' step");
  assert.equal(fs.realpathSync(via), w.file, "premise: the kernel reaches the file through gw and '..'");
  assert.deepEqual(core.trustedPathRefusal(via, held(w.file)), { reason: "WRITABLE_BY_OTHERS", at: gw });
  // CONTRAST: the plain path is accepted.
  assert.equal(core.trustedPathRefusal(w.file, held(w.file)), undefined);
});
test("MR-475 (1) the system temporary folder /tmp (on macOS the system link /tmp -> private/tmp, walked in order): a private folder there is ACCEPTED", { skip: SKIP }, (t) => {
  const base = fs.mkdtempSync("/tmp/mr475-tmp-"); t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  fs.chmodSync(base, 0o700);
  const file = base + "/trusted.pem"; fs.writeFileSync(file, "x\n"); fs.chmodSync(file, 0o600);
  if (process.platform === "darwin") assert.equal(fs.lstatSync("/tmp").isSymbolicLink(), true, "premise (macOS): /tmp is the system's link");
  assert.equal(core.trustedPathRefusal(file, held(file)), undefined);
});
