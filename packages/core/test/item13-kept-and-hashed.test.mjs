// Item 13: the kept copy beside hashing, one scenario at a time. Every scenario runs twice, hashed and kept, and both must answer
// alike: what the call says, whether its protected work ran, whether the history was read anew, and what the next two calls say.
// item13-compare.test.mjs plants changes between calls and at the comparison's own steps. Here the file changes while the check
// reads it and just after its last look at the file, on both paths alike; the history goes back, or forks, with and without its
// pinned head; a first filling fails; an append fails; and two loaded copies of the built package share one limit.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs, { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import * as seams from "#test-seams";

const core = await import("../src/index.ts");
const { openLocalOwner } = await import("../src/owner.ts");
const { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } = await import("../src/signer.ts");
const { openHistoryStore, enablePooledPrefixChecks, historyCheckOf, EXECUTION_PREFIX_DIGEST } = await import("../src/store.ts");
const { resetStoreCountersForTests, storeCounters } = seams;
const CHUNK = 512, MIB = 1024 * 1024;
const ON = Object.freeze({ chunkBytes: CHUNK, minBytes: 0, boundBytes: 256 * MIB });
const keep = (options) => seams.setKeptHistoryForTests(options);
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
test.afterEach(async () => { seams.setStoreCutHookForTests(undefined); await keep(undefined); });

const OWNER = { owner: "operations", controller: "operator", now: () => 100, witness: false };
/** The history and its side files, never a lock or a key: what an operator would put back from a copy. */
const sideFiles = (dir) => readdirSync(dir).filter((n) => /^history\.jsonl(\.head|\.anchors)?$/.test(n));
const snap = (dir) => new Map(sideFiles(dir).map((n) => [n, readFileSync(join(dir, n))]));
const put = (dir, stage) => { for (const [name, bytes] of stage) writeFileSync(join(dir, name), bytes); };
/** A history and its next two states, each one accepted event further, and a fork: another event after the first state. */
async function stages(t) {
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13both-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const config = { historyFile: join(dir, "history.jsonl"), domain: core.createLocalDomain(), ...OWNER };
  const owner = await core.createLocalAttemptOwner(config);
  await owner.createAgent({ id: "bea" });
  for (let i = 0; i < 12; i += 1) await owner.createAgent({ id: "filler:" + i });
  const states = [snap(dir)];
  for (const id of ["peer:1", "peer:2"]) { await owner.createAgent({ id }); states.push(snap(dir)); }
  owner.close();
  put(dir, states[0]);
  const other = openLocalOwner(config);
  await other.createAgent({ id: "fork:1" }); await other.flush(); other.close();
  const fork = snap(dir);
  put(dir, states[0]);
  return { dir, file: config.historyFile, domain: config.domain, states, fork };
}
/** A protected store. Each call is one full check under the writer lock, then an event that is always refused: its code is the judgment. */
function open(t, s) {
  const signer = loadOwnerKeyFile(ownerKeyPathFor(s.file));
  const store = openHistoryStore(s.file, { witness: false, fsync: false, signer, [EXECUTION_PREFIX_DIGEST]: true });
  enablePooledPrefixChecks(store);
  t.after(() => { try { store.close(); } catch { /* closed by the test */ } });
  const call = () => {
    let worked = false, code;
    resetStoreCountersForTests();
    try { store.withExclusiveWriter((w) => { worked = true; w.appendAtExpectedHead({ id: "both-probe", type: "AGENT_CREATED", timestamp: 1, data: {} }, store.head()); }); code = "WROTE"; }
    catch (error) { code = error?.code ?? error?.name; }
    return { code, worked, anew: storeCounters.poolReloads };
  };
  return { store, signer, call, how: () => historyCheckOf(store)?.how, kept: () => seams.keptHistoryOfStoreForTests(store).kept };
}
const flip = (file, offset) => {
  const fd = fs.openSync(file, "r+"), b = Buffer.alloc(1);
  try { const st = fs.fstatSync(fd); fs.readSync(fd, b, 0, 1, offset); b[0] ^= 1; fs.writeSync(fd, b, 0, 1, offset); fs.futimesSync(fd, st.atime, st.mtime); } finally { fs.closeSync(fd); }
};
/** Runs act once, from inside the full check: after its first read of the file, or after its last look at the file by name. */
function during(t, file, moment, act) {
  const real = { readSync: fs.readSync, statSync: fs.statSync }, seen = { by: undefined };
  const site = () => { const limit = Error.stackTraceLimit; Error.stackTraceLimit = 30; const stack = new Error().stack ?? ""; Error.stackTraceLimit = limit; return /at (hashHistoryPrefix|compareKeptHistory|seedKeptHistory) /.exec(stack)?.[1]; };
  const restore = () => { fs.readSync = real.readSync; fs.statSync = real.statSync; syncBuiltinESMExports(); };
  const fire = () => { const by = site(); if (by === undefined || seen.by !== undefined) return; seen.by = by; restore(); act(); };
  if (moment === "while it reads") fs.readSync = function (...a) { const n = real.readSync.apply(this, a); fire(); return n; };
  else fs.statSync = function (path, ...a) { const st = real.statSync.call(this, path, ...a); if (String(path) === file) fire(); return st; };
  syncBuiltinESMExports();
  t.after(restore);
  return seen;
}
const onBoth = async (t, scenario) => {
  const out = {};
  for (const path of ["hashed", "kept"]) { await keep(path === "kept" ? ON : undefined); out[path] = await scenario(path); await keep(undefined); }
  t.diagnostic(JSON.stringify(out));
  assert.deepEqual(out.kept, out.hashed, "both paths answer alike");
  return out.kept;
};
/** The kept bytes, where they count, are the file's bytes. */
const honest = (o, s) => { const k = o.kept(); if (k !== undefined && k.covered >= 0) assert.equal(k.sha256, sha(readFileSync(s.file).subarray(0, k.covered)), "what is kept is what the file holds"); };

// ---- the file changes during a check, or right after it
const CHANGES = {
  "another event is appended": (s, next) => { fs.appendFileSync(s.file, next.get("history.jsonl").subarray(fs.statSync(s.file).size)); for (const [n, b] of next) if (n !== "history.jsonl") writeFileSync(join(s.dir, n), b); },
  "one byte near the start changes": (s) => flip(s.file, 5),
  "one byte in the last piece changes": (s) => flip(s.file, s.states[0].get("history.jsonl").length - 40),
  "the file is cut": (s) => fs.truncateSync(s.file, s.states[0].get("history.jsonl").length - 10),
  "the same bytes come in a new file": (s) => { fs.copyFileSync(s.file, s.file + ".new"); fs.renameSync(s.file + ".new", s.file); },
};
const HARMLESS = ["another event is appended", "the same bytes come in a new file"];
for (const tail of ["nothing new", "a tail already there"]) for (const moment of ["while it reads", "after its last look"]) for (const name of Object.keys(CHANGES)) {
  test("item 13 kept and hashed: with " + tail + ", " + moment + ", " + name, async (t) => {
    const r = await onBoth(t, async (path) => {
      const s = await stages(t), o = open(t, s), valid = o.call();
      assert.equal(o.call().code, valid.code);
      if (tail !== "nothing new") CHANGES["another event is appended"](s, s.states[1]);
      const seen = during(t, s.file, moment, () => CHANGES[name](s, s.states[tail === "nothing new" ? 1 : 2]));
      const first = o.call();
      assert.equal(seen.by, path === "kept" ? "compareKeptHistory" : "hashHistoryPrefix", "the change came from inside the check of this path");
      const second = o.call(), third = o.call();
      honest(o, s);
      return { valid, first, second, third };
    });
    // A change that is no damage is accepted. Damage is refused by the next check at the latest; a writer that takes the lock
    // cannot make a change after the check's last look, so nothing is promised about the call in which that happens.
    if (HARMLESS.includes(name)) assert.deepEqual([r.first.code, r.second.code], [r.valid.code, r.valid.code]);
    else { assert.notEqual(r.second.code, r.valid.code); assert.equal(r.second.worked, false); if (moment === "while it reads") { assert.notEqual(r.first.code, r.valid.code); assert.equal(r.first.worked, false); } }
  });
}

// ---- another state of the history under the name, judged with the pinned head
const pinOf = (stage) => new Map([...stage].filter(([n]) => n !== "history.jsonl")), linesOf = (stage) => new Map([["history.jsonl", stage.get("history.jsonl")]]);
for (const [name, to, refused] of [
  ["it goes back one event, the pinned head stays", (s) => new Map([...pinOf(s.states[1]), ...linesOf(s.states[0])]), true],
  ["it goes back one event, and the pinned head with it", (s) => s.states[0], undefined],
  ["another event stands in the place of the last one, the pinned head stays", (s) => new Map([...pinOf(s.states[1]), ...linesOf(s.fork)]), true],
  ["another event stands in the place of the last one, with its own pinned head", (s) => s.fork, undefined],
]) test("item 13 kept and hashed: " + name, async (t) => {
  const r = await onBoth(t, async (path) => {
    const s = await stages(t); put(s.dir, s.states[1]);
    const o = open(t, s), valid = o.call(), again = o.call();
    assert.equal(o.how(), path === "kept" ? "compared" : "hashed", "each side takes its own path");
    put(s.dir, to(s));
    const first = o.call(), second = o.call(); honest(o, s);
    put(s.dir, s.states[1]);
    const back = o.call(); honest(o, s);
    return { valid, again, first, second, back };
  });
  if (refused) { assert.notEqual(r.first.code, r.valid.code); assert.equal(r.first.worked, false); }
});

test("item 13 kept and hashed: another handle rotates the owner's key; both paths judge the rotated history alike, and a change in it is refused", async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { baseHistory, bindWitness, OWNER: ROTATING, rotateDisposition } = await import("./support/f5-fixture.mjs");
  const r = await onBoth(t, async (path) => {
    let clock = Date.now(); const now = () => (clock += 1);
    const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13both-rot-")));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const { historyFile, domain } = await baseHistory(join(root, "base"), 6 * CHUNK + 100, { now });
    const witness = await startFakeWitness({ name: "item13both-" + path, seed: 1316 });
    t.after(() => witness.close());
    const policy = await bindWitness({ historyFile, domain, now, witness });
    const o = open(t, { file: historyFile }), valid = o.call();
    assert.equal(o.call().code, valid.code);
    assert.equal(o.how(), path === "kept" ? "compared" : "hashed");
    const owner = openLocalOwner({ historyFile, domain, ...ROTATING, now, witness: policy });
    try { await owner.flush(); await owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })); await owner.flush(); } finally { owner.close(); }
    const first = o.call(), second = o.call(); honest(o, { file: historyFile });
    flip(historyFile, CHUNK + 7);
    return { valid, first, second, changed: o.call() };
  });
  assert.notEqual(r.changed.code, r.second.code);
  assert.equal(r.changed.worked, false);
});

// ---- a failure, and then the copy is used again
test("item 13 kept and hashed: the first filling fails; the next check fills again, the one after it compares, and a change is refused", async (t) => {
  await onBoth(t, async (path) => {
    const s = await stages(t), o = open(t, s), how = [];
    const seen = during(t, s.file, "while it reads", () => CHANGES["the same bytes come in a new file"](s));
    const answers = [];
    for (let i = 0; i < 3; i += 1) { answers.push(o.call()); how.push(o.how()); }
    assert.equal(seen.by, path === "kept" ? "seedKeptHistory" : "hashHistoryPrefix");
    assert.deepEqual(how, path === "kept" ? ["seeded", "seeded", "compared"] : ["hashed", "hashed", "hashed"]);
    honest(o, s); flip(s.file, CHUNK + 7);
    const changed = o.call();
    assert.notEqual(changed.code, answers[2].code); assert.equal(changed.worked, false);
    return { answers, changed };
  });
});
test("item 13 kept and hashed: an append fails after its bytes are in the file; the next checks fill and compare, and a change is refused", async (t) => {
  await onBoth(t, async (path) => {
    const s = await stages(t), o = open(t, s), valid = o.call(), again = o.call();
    assert.equal(o.how(), path === "kept" ? "compared" : "hashed", "each side takes its own path");
    const id = "both-grant", domain = o.store.state().genesis.domain, before = fs.statSync(s.file).size;
    const data = { grant: { authorityId: id, rootAuthorityId: id, granteeId: "bea", grantorId: "operations", independent: true, kind: "PERMISSION",
      constraints: { actions: ["read"], resources: ["both:1"], expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } } };
    const event = await signControlEvent(o.signer, { id: "event:" + id, type: "AUTHORITY_GRANTED", timestamp: 1000, data }, domain, o.store.head(), "sha256");
    seams.setStoreCutHookForTests((p) => { if (p === "before-reply") throw new Error("the completion fails here"); });
    try { assert.throws(() => o.store.append(event), /the completion fails here/); } finally { seams.setStoreCutHookForTests(undefined); }
    assert.ok(fs.statSync(s.file).size > before, "the bytes are in the file");
    const answers = [], how = [];
    for (let i = 0; i < 3; i += 1) { answers.push(o.call()); how.push(o.how()); }
    assert.equal(how[2], path === "kept" ? "compared" : "hashed");
    honest(o, s); flip(s.file, CHUNK + 7);
    const changed = o.call();
    assert.notEqual(changed.code, answers[2].code); assert.equal(changed.worked, false);
    return { valid, again, answers, changed };
  });
});

// ---- what a match has to say, and what it may not depend on
test("item 13 kept and hashed: a comparison that left a byte out is no match, although it found no difference", async (t) => {
  const s = await stages(t);
  for (const mutant of [{ kind: "shortPiece", piece: 1 }, { kind: "skipPiece", piece: 1 }]) {
    await keep(ON);
    const o = open(t, s), valid = o.call();
    assert.deepEqual([o.call().anew, seams.keptHistoryCounters.keptMatches], [0, 1], "the control matches");
    await keep({ ...ON, mutant });
    const r = o.call();
    assert.deepEqual([r.code, r.anew, seams.keptHistoryCounters.keptCompares, seams.keptHistoryCounters.keptMatches], [valid.code, 1, 1, 0], mutant.kind + ": the history is read anew");
    o.store.close();
  }
});
test("item 13 kept and hashed: a clock that fails inside the check changes no answer; how the check ran is then not known", async (t) => {
  const now = performance.now;
  t.after(() => { performance.now = now; });
  const r = await onBoth(t, async (path) => {
    const s = await stages(t), o = open(t, s), valid = o.call();
    let failed = 0;
    performance.now = function () { if (/fullPrefixCheck/.test(new Error().stack ?? "")) { failed += 1; throw new Error("no clock"); } return now.call(performance); };
    const first = o.call(), how = o.how(), { keptCompares, keptMatches } = seams.keptHistoryCounters;
    assert.deepEqual([keptCompares, keptMatches], path === "kept" ? [1, 1] : [0, 0], "each side takes its own path, counted without the clock");
    flip(s.file, CHUNK + 7);
    const changed = o.call();
    performance.now = now;
    assert.ok(failed > 0, "the check asked for the time");
    return { valid, first, how, changed };
  });
  assert.equal(r.first.code, r.valid.code);
  assert.equal(r.how, undefined);
  assert.notEqual(r.changed.code, r.valid.code);
});
test("item 13 kept and hashed: the reason for hashing cannot be told: the hash's own result stands, for a good history and for a changed one", async (t) => {
  for (const [label, options] of [["keeping is off", {}], ["the limit is too small", { ...ON, boundBytes: 1024 }]]) {
    await keep(options);
    const s = await stages(t), o = open(t, s), valid = o.call();
    assert.equal(o.how(), "hashed", label);
    await keep({ ...options, reasonFault: true });
    assert.deepEqual([o.call(), o.how()], [valid, undefined], label + ": the same answer, and nothing claimed about the check");
    flip(s.file, CHUNK + 7);
    const changed = o.call();
    assert.notEqual(changed.code, valid.code, label); assert.equal(changed.worked, false);
    await keep(options);
    assert.equal(o.call().code, changed.code, label + ": the same refusal with the reason told");
    o.store.close();
  }
});
test("item 13 kept and hashed: closing clears a copy's pieces at once; the working buffer is cleared when the last copy closes", async () => {
  const { KeptHistory } = await import("../src/kept-history.ts");
  await keep({ ...ON, freshReserve: true });
  const bytes = Buffer.alloc(3 * CHUNK + 100, 7), pieces = [];
  let buffer;
  const read = (into) => (target, offset, want, position) => { into(target); const n = Math.max(0, Math.min(want, bytes.length - position)); bytes.copy(target, offset, position, position + n); return n; };
  const fill = (list) => { const k = new KeptHistory(); assert.ok(k.prepare(bytes.length)); const epoch = k.epoch; k.fill(bytes.length, read((x) => { if (!list.includes(x)) list.push(x); }), () => {}); assert.ok(k.publish(bytes.length, bytes.length, epoch)); return k; };
  const first = fill(pieces), second = fill([]);
  assert.equal(first.compare(bytes.length, read((x) => { buffer = x; })).equal, true);
  assert.equal(pieces.length, 4);
  first.giveUp();
  assert.ok(pieces.every((p) => p.every((b) => b === 0)), "the closed copy's pieces hold nothing");
  assert.ok(buffer.some((b) => b === 7), "the working buffer still holds bytes while another copy lives: the text says so");
  assert.equal(second.compare(bytes.length, read(() => {})).equal, true, "the other copy goes on");
  second.giveUp();
  assert.ok(buffer.every((b) => b === 0), "nothing is left after the last one");
});

// ---- two loaded copies of the built package, the product's own sizes, one limit for both
const SIDE = fileURLToPath(new URL("./support/kept-two-copies-side.mjs", import.meta.url)), BUILD = fileURLToPath(new URL("./support/kept-planted-side.mjs", import.meta.url));
function child(script, args, setting) {
  const env = { ...process.env };
  for (const name of ["NODE_TEST_CONTEXT", "IRONTRELLIS_TEST_KEPT_HISTORY", "IRONTRELLIS_KEPT_HISTORY_MIB"]) delete env[name];
  env.NODE_OPTIONS = (env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "" && o !== "--conditions=irontrellis-test").join(" ");
  if (setting !== undefined) env.IRONTRELLIS_KEPT_HISTORY_MIB = setting;
  const r = spawnSync(process.execPath, [script, ...args], { env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr + r.stdout);
  return JSON.parse(r.stdout);
}
test("item 13 kept and hashed: two loaded copies of the built package, through close and reopening: both fit, or only the first does", async (t) => {
  assert.ok(existsSync(fileURLToPath(new URL("../dist/kept-history.js", import.meta.url))), "the package is built (pnpm -r build): a missing build is not a pass");
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13both-two-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "made"), { mode: 0o700 });
  const facts = child(BUILD, ["build", JSON.stringify({ file: join(root, "made", "history.jsonl"), bytes: 1.5 * MIB })]);
  assert.ok(facts.bytes > 1.4 * MIB && facts.bytes < 1.9 * MIB, "two pieces: " + facts.bytes);
  const run = (name, setting) => { cpSync(join(root, "made"), join(root, name), { recursive: true }); return child(SIDE, [join(root, name, "history.jsonl")], setting); };
  const hashed = run("hashed"), both = run("both", "8"), one = run("one", "4");
  t.diagnostic(JSON.stringify({ hashed, both, one }));
  const how = (r) => Object.fromEntries(Object.entries(r.how).map(([k, list]) => [k, list.map((x) => x.reason ?? x.how).join(" ")]));
  assert.deepEqual(how(hashed), { first: "off off", second: "off off", "second, the first closed": "off", "first, opened again": "off off" });
  assert.deepEqual(how(both), { first: "seeded compared", second: "seeded compared", "second, the first closed": "compared", "first, opened again": "seeded compared" });
  assert.deepEqual(how(one), { first: "seeded compared", second: "denied denied", "second, the first closed": "denied", "first, opened again": "seeded compared" }, "a copy cannot use the pieces that another copy keeps idle");
  for (const r of [both, one]) { assert.ok(r.peak <= r.limit, "never above the limit"); assert.equal(r.granted[2], r.granted[0], "opened again from its own idle pieces"); }
  for (const r of [both, one]) assert.deepEqual(r.answers, hashed.answers, "the same answers as with hashing");
  for (const a of ["first, changed", "second, changed"]) assert.notEqual(hashed.answers[a], "ANSWERED", a + ": refused");
});
test("item 13 kept and hashed: telling how a small history was checked settles nothing: the first history large enough to be kept brings the limit", async (t) => {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13both-look-"))), files = {};
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [name, bytes] of [["small", 0.2 * MIB], ["large", 1.5 * MIB]]) { mkdirSync(join(root, name), { mode: 0o700 }); files[name] = join(root, name, "history.jsonl"); child(BUILD, ["build", JSON.stringify({ file: files[name], bytes })]); }
  const look = (...unusable) => child(SIDE.replace("kept-two-copies-side", "kept-look-side"), [files.small, files.large, ...unusable], "8");
  const r = look();
  assert.deepEqual(r.first, { seen: [["hashed", "small", 8 * MIB], ["hashed", "small", 8 * MIB]], installed: null }, "the limit that would hold is told, and none is installed");
  assert.deepEqual(r.second, { seen: [["seeded", null, 16 * MIB], ["compared", null, 16 * MIB]], installed: 16 * MIB });
  for (const why of ["it can be replaced", "its balance is above its limit"]) assert.deepEqual(look(why), {
    first: { seen: [["hashed", "small", 0], ["hashed", "small", 0]], installed: 8 * MIB }, second: { seen: [["hashed", "denied", 0], ["hashed", "denied", 0]], installed: 8 * MIB },
  }, "an account that cannot be used gives no limit, for a small history either: " + why);
});
