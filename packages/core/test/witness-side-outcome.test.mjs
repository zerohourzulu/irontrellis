// The side-file outcome carried to the caller (Astra 20261213T013806Z section 3; 20261213T020553Z Q2 and rotation): what was
// published (unchanged, replaced, uncertain), its durability and the lock's release travel with every error, through the owner
// API's translation and the committed finding; a record that WAS published is never reported as missing; the failure is
// attributed to the witness whose write failed; a failed clear is named; a rotation's pending record says whether it is there.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { readWitnessState, updateWitnessStateWithOutcome, witnessStatePathFor, witnessUpdateOutcomeOf } = await import("../src/witness-state.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));
const WIN = process.platform === "win32";

/** Wraps one node:fs call for this process (the product's own imports see it), restored after the test. */
function wrap(t, name, make) {
  const real = fs[name];
  fs[name] = make(real);
  syncBuiltinESMExports();
  const restore = () => { if (fs[name] !== real) { fs[name] = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return restore;
}
const dirOf = () => realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-woutcome-"))));
/** One rename of the side file's temporary fails with EIO, before or after it took effect, when `when(text)` holds for its content. */
function failRename(t, when, after) {
  let fired = 0;
  const restore = wrap(t, "renameSync", (real) => function (from, to, ...rest) {
    if (fired === 0 && /\.witness\.json\.tmp-/.test(String(from)) && when(readFileSync(from, "utf8"))) {
      fired += 1;
      if (after) real.call(this, from, to, ...rest);
      throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" });
    }
    return real.call(this, from, to, ...rest);
  });
  return { fired: () => fired, restore };
}
async function owner(t, witnesses = []) {
  const dir = dirOf(), historyFile = join(dir, "history.jsonl"), domain = ownerApi.createLocalDomain(fmt({}));
  const o = await ownerApi.createLocalOwner(fmt({ historyFile, domain, owner: "owner", controller: "controller", now }));
  await o.createAgent({ id: "agent:1" });
  for (const w of witnesses) await o.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  t.after(() => o.close());
  return { dir, historyFile, owner: o, statePath: witnessStatePathFor(historyFile) };
}
const refusalsOf = (statePath) => Object.values(readWitnessState(statePath).witnesses).filter((e) => e.headRefused !== undefined).map((e) => e.verifierKey);

for (const after of [false, true]) test(`X1 a side-file update whose replace fails ${after ? "after" : "before"} it took effect: the owner API's translation keeps publication ${after ? "replaced" : "unchanged"}`, (t) => {
  const dir = dirOf(), statePath = join(dir, "history.jsonl.witness.json");
  const gate = failRename(t, () => true, after);
  let error;
  try { updateWitnessStateWithOutcome(statePath, undefined, (doc) => ({ ...doc, pending: [] })); } catch (e) { error = e; }
  gate.restore();
  assert.equal(gate.fired(), 1, "guard: the replace was gated");
  assert.equal(fs.existsSync(statePath), after, "guard: the file is " + (after ? "present" : "absent"));
  let translated;
  try { ownerApi.translate(error, "WRITE_UNCONFIRMED"); } catch (e) { translated = e; }
  assert.equal(translated?.detail?.sideFile?.publication, after ? "replaced" : "unchanged", "the observed publication reaches the caller: " + JSON.stringify(translated?.detail));
  assert.equal(translated.detail.sideFile.phase, "replace");
  assert.equal(translated.detail.sideFile.released, true);
  assert.equal(translated.mayHaveCommitted, after, "a replace that provably did not happen is not reported as possibly committed");
});

test("X1b a frozen error thrown by the change still carries its outcome", () => {
  const dir = dirOf(), statePath = join(dir, "history.jsonl.witness.json");
  const frozen = Object.freeze(new Error("frozen by the test"));
  let error;
  try { updateWitnessStateWithOutcome(statePath, undefined, () => { throw frozen; }); } catch (e) { error = e; }
  assert.equal(error, frozen);
  assert.deepEqual(witnessUpdateOutcomeOf(error), { acquired: true, phase: "change", publication: "unchanged", durability: "none", released: true });
});

test("X2 two witnesses refuse and only the second one's record cannot be written: the finding names that witness, not the first", async (t) => {
  const a = await startFakeWitness({ name: "xa", seed: 81 }), b = await startFakeWitness({ name: "xb", seed: 82 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await owner(t, [a, b]);
  a.rejectHeads = b.rejectHeads = "HEAD_REFUSED_BY_TEST";
  // The write that would add the second refusal record fails (before its replace); the first one is published.
  failRename(t, (text) => (text.match(/"headRefused"/g) ?? []).length === 2, false);
  let failure;
  try { await h.owner.createAgent({ id: "agent:2" }); } catch (e) { failure = e; }
  const recorded = refusalsOf(h.statePath);
  assert.equal(recorded.length, 1, "guard: one record published, one not");
  const missing = [a, b].find((w) => !recorded.includes(w.verifierKey));
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const notes = JSON.stringify(failure.detail);
  assert.ok(failure.message.includes("NOT recorded"), failure.message);
  const sideFiles = failure.detail.sideFiles ?? [];
  assert.deepEqual(sideFiles.filter((s) => s.recorded !== true).map((s) => s.url), [missing.url], "the witness whose write failed is named, only it: " + notes);
});

test("X3 a refusal record published before the lock's release failed is reported as recorded (release failed), never as missing", async (t) => {
  const w = await startFakeWitness({ name: "x3", seed: 83 });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  let fired = 0;
  const published = () => { try { return fs.readFileSync(h.statePath, "utf8").includes("headRefused"); } catch { return false; } };
  // The release after the publication fails. POSIX: its unlink of the lock name (RELEASE_FAILED, the name remains). Windows
  // (Astra 20261214T053604Z: a native release-error injection, no skip): the release is the identity look and then the close
  // (delete on close, no unlink); the look, the first lstat of the lock name once the record is published, fails
  // (WITNESS_LOCK_LOST), and the close still deletes the file.
  if (WIN) wrap(t, "lstatSync", (real) => function (p, ...rest) {
    if (fired === 0 && String(p) === h.statePath + ".lock" && published()) { fired += 1; throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    return real.call(this, p, ...rest);
  });
  else wrap(t, "unlinkSync", (real) => function (p, ...rest) {
    if (fired === 0 && String(p) === h.statePath + ".lock" && published()) { fired += 1; throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    return real.call(this, p, ...rest);
  });
  let failure;
  try { await h.owner.createAgent({ id: "agent:2" }); } catch (e) { failure = e; }
  assert.equal(fired, 1, "guard: the release after the publication failed");
  assert.equal(refusalsOf(h.statePath).length, 1, "guard: the record is on disk");
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  assert.equal(failure.message.includes("NOT recorded"), false, "a published record is never called missing: " + failure.message);
  const entry = h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(entry?.sideFile?.recorded, true, JSON.stringify(entry?.sideFile));
  assert.equal(entry.sideFile.publication, "replaced");
  assert.equal(entry.sideFile.released, false);
  assert.equal(entry.sideFile.reason, WIN ? "WITNESS_LOCK_LOST" : "RELEASE_FAILED", "the release's own failure: " + JSON.stringify(entry.sideFile));
  assert.equal(entry.sideFile.phase, "release", JSON.stringify(entry.sideFile));
  if (WIN) assert.equal(fs.existsSync(h.statePath + ".lock"), false, "Windows: the close deleted the lock (delete on close)");
});

/**
 * P3 (Astra 20261214T062238Z): the Windows release of the witness lock is its identity look and then the close of its handle
 * (delete on close; no unlink). From the first lstat of `lockPath` for which `when()` holds (the release's look) to the next
 * closeSync (the release's close), that close fails EIO without closing: the handle stays open and the lock really remains.
 * `lookFails`: that look fails EIO too. Windows: native. Elsewhere process.platform reads "win32" for exactly that interval (the
 * release's own steps), so the Windows release runs on this process's own descriptor and name; everything before and after runs as
 * this platform. `secondCloses` counts any later close of the failed descriptor (no retry, no second close). `cleanup` closes it
 * for real and, where no delete on close happened (forced), removes the lock; it also runs after the test.
 */
function failWindowsReleaseClose(t, lockPath, { when = () => true, lookFails = false } = {}) {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const forced = process.platform !== "win32";
  const realLstat = fs.lstatSync, realClose = fs.closeSync;
  const s = { fired: 0, armed: false, fd: undefined, secondCloses: 0, forced };
  const unforce = () => { if (forced) Object.defineProperty(process, "platform", platform); };
  fs.lstatSync = function (p, ...rest) {
    if (s.fired === 0 && !s.armed && String(p) === lockPath && when()) {
      s.armed = true;
      if (forced) Object.defineProperty(process, "platform", { ...platform, value: "win32" });
      if (lookFails) throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" });
    }
    return realLstat.call(this, p, ...rest);
  };
  fs.closeSync = function (fd) {
    if (s.armed) { s.armed = false; s.fired += 1; s.fd = fd; unforce(); throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    if (s.fd !== undefined && fd === s.fd) s.secondCloses += 1;
    return realClose.call(this, fd);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { unforce(); if (!restored) { restored = true; fs.lstatSync = realLstat; fs.closeSync = realClose; syncBuiltinESMExports(); } };
  s.cleanup = () => {
    restore();
    if (s.fd !== undefined) { try { realClose(s.fd); } catch { /* closed */ } s.fd = undefined; }
    if (forced) fs.rmSync(lockPath, { force: true });
  };
  t.after(s.cleanup);
  return s;
}

test("X3c a refusal record published before the lock's release failed at its close (the Windows release; elsewhere win32 forced for that release only) is reported as recorded, the release failed (RELEASE_FAILED), never as missing", async (t) => {
  // Astra 20261214T062238Z: identity loss alone (X3 on Windows) cannot cover P3; this is the close itself failing.
  const w = await startFakeWitness({ name: "x3c", seed: 87 });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const published = () => { try { return fs.readFileSync(h.statePath, "utf8").includes("headRefused"); } catch { return false; } };
  const fault = failWindowsReleaseClose(t, h.statePath + ".lock", { when: published });
  let failure;
  try { await h.owner.createAgent({ id: "agent:2" }); } catch (e) { failure = e; }
  assert.equal(fault.fired, 1, "guard: the release's close after the publication failed");
  assert.equal(refusalsOf(h.statePath).length, 1, "guard: the record is on disk");
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  assert.equal(fs.existsSync(h.statePath + ".lock"), true, "the lock remains (the close did not take effect)");
  fault.cleanup();
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  assert.equal(failure.message.includes("NOT recorded"), false, "a published record is never called missing: " + failure.message);
  const entry = h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(entry?.sideFile?.recorded, true, JSON.stringify(entry?.sideFile));
  assert.equal(entry.sideFile.publication, "replaced");
  assert.equal(entry.sideFile.released, false);
  assert.equal(entry.sideFile.reason, "RELEASE_FAILED", "the close's failure, distinct from WITNESS_LOCK_LOST: " + JSON.stringify(entry.sideFile));
  assert.equal(entry.sideFile.phase, "release", JSON.stringify(entry.sideFile));
});

test("X4 an invalid answer whose refusal record cannot be written: the short-coverage exit says so too", async (t) => {
  const w = await startFakeWitness({ name: "x4", seed: 84 });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  w.wrongKey();
  failRename(t, (text) => text.includes("headRefused"), false);
  let failure;
  try { await h.owner.createAgent({ id: "agent:2" }); } catch (e) { failure = e; }
  assert.ok(failure !== undefined, "the invalid answer is reported");
  assert.ok(failure.message.includes("NOT recorded"), "the failed record write is said: " + failure.message);
});

test("X5 a verified clear that cannot be written is named on the error a flush returns", async (t) => {
  const w = await startFakeWitness({ name: "x5", seed: 85 });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  await assert.rejects(h.owner.createAgent({ id: "agent:2" }), (e) => e.code === "COMMITTED_WITH_FINDING");
  w.rejectHeads = undefined;
  // Only the write that takes the record away (the verified clear): every other write keeps the record.
  failRename(t, (text) => !text.includes("headRefused") && readFileSync(h.statePath, "utf8").includes("headRefused"), false);
  let failure;
  try { await h.owner.flush(); } catch (e) { failure = e; }
  const entry = h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(entry?.sideFile?.kind, "clear", "guard: the clear was not written: " + JSON.stringify(entry));
  assert.ok(failure !== undefined, "the flush reports it");
  assert.match(failure.message, /clear .*could not be written|NOT cleared/i, failure.message);
  assert.ok((failure.detail?.sideFiles ?? []).some((s) => s.kind === "clear" && s.url === w.url), JSON.stringify(failure.detail));
});

for (const after of [false, true]) test(`X6 a rotation whose pending record's replace fails ${after ? "after" : "before"} it took effect: the finding says the record is ${after ? "there" : "not there"}`, async (t) => {
  const w = await startFakeWitness({ name: "x6" + after, seed: 86 + Number(after) });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  const gate = failRename(t, (text) => /"pending":\s*\[\s*\{/.test(text), after);
  let failure;
  try { await h.owner.rotateOwnerKey({ reason: "scheduled" }); } catch (e) { failure = e; }
  gate.restore();
  assert.equal(gate.fired(), 1, "guard: the pending rotation's replace was gated");
  assert.equal(readWitnessState(h.statePath).pending.length > 0, after, "guard: the pending record is " + (after ? "there" : "absent"));
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const side = failure.detail.findings.find((f) => f.sideFile !== undefined)?.sideFile;
  assert.equal(side?.publication, after ? "replaced" : "unchanged", "the finding carries what was published: " + JSON.stringify(failure.detail));
  if (after) assert.equal(/could not be written/.test(failure.message), false, "a published pending record is not called unwritten: " + failure.message);
});

for (const after of [false, true]) test(`X7 a verified clear whose replace fails ${after ? "after" : "before"} it took effect is said as a clear, as observed`, async (t) => {
  const w = await startFakeWitness({ name: "x7" + after, seed: 130 + Number(after) });
  t.after(() => w.close());
  const h = await owner(t, [w]);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  await assert.rejects(h.owner.createAgent({ id: "agent:2" }), (e) => e.code === "COMMITTED_WITH_FINDING");
  w.rejectHeads = undefined;
  failRename(t, (text) => !text.includes("headRefused") && readFileSync(h.statePath, "utf8").includes("headRefused"), after);
  let failure;
  try { await h.owner.flush(); } catch (e) { failure = e; }
  assert.equal(refusalsOf(h.statePath).length, after ? 0 : 1, "guard: the refusal is " + (after ? "gone" : "still there"));
  const side = h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey)?.sideFile;
  assert.equal(side?.kind, "clear", JSON.stringify(side));
  assert.equal(side.recorded, after, JSON.stringify(side));
  assert.equal(side.publication, after ? "replaced" : "unchanged");
  if (failure !== undefined) {
    if (after) assert.match(failure.message, /clear of witness \S+ was written/, failure.message);
    else assert.match(failure.message, /clear of witness \S+ could not be written/, failure.message);
    assert.equal(/still holds its refusal/.test(failure.message), !after, "never says the refusal remains when it is gone: " + failure.message);
  }
});
