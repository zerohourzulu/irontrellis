// NEXT-RELEASE item 13, DESIGN-COMPARE-01 (Fable 5.2, 12 Dec 2026; Astra's GO 20261212T130052Z and her conditions
// 20261212T124157Z): the pool's full check (V1, V2 and every other full boundary) reads every replayed byte under the writer
// lock, as today, and compares the bytes exactly with the store's kept bytes; a store without usable kept bytes makes today's
// serial SHA-256 pass. A bounded prototype; ruling MR-526: nothing of item 13 is in rc.3.2. The design's tests CT1-CT19 are
// named where they are. "Red first" rows fail on the release for the stated reason (no compare path, no kept-history module);
// the parity rows are green on the release's serial path and must stay green.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import * as seams from "#test-seams";

const { h2Trace, setH2AwaitHook, storeCounters, resetStoreCountersForTests } = seams;
const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { openGatewaySharedCore, openHistoryStore, enablePooledPrefixChecks, EXECUTION_PREFIX_DIGEST } = await import("../src/store.ts");
const ROOT = new URL("../../../", import.meta.url).pathname;

/** A test-only chunk size, so the suite's small histories span many chunks and a last, shorter piece (CT16). */
const CHUNK = 512;
const ON = Object.freeze({ chunkBytes: CHUNK, minBytes: 0, boundBytes: 256 * 1024 * 1024 });
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
/** The test-only traces of what each full check did (undefined on the release, whose seams do not have them). */
const kc = () => seams.keptHistoryCounters ?? {};
/** Sets the kept-history seam; false on the release, whose store has no compare path (the parity rows then run serial). */
async function keep(options) {
  if (typeof seams.setKeptHistoryForTests !== "function") return false;
  try { await seams.setKeptHistoryForTests(options); return true; } catch (error) { if (/not loaded yet/.test(String(error?.message))) return false; throw error; }
}
const account = () => seams.keptHistoryAccountForTests();
test.afterEach(async () => { setH2AwaitHook(undefined); seams.setStoreCutHookForTests(undefined); await keep(undefined); });

async function fixture(t, fillers = 12) {
  const directory = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13cmp-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let now = 100;
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => now, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "item13-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  // Enough agents for many 512-byte chunks and a last, shorter piece.
  for (let i = 0; i < fillers; i += 1) await owner.createAgent({ id: "filler:" + i });
  return { directory, owner, local: { ...config, session: "session:1", signHash: signHashWith(pair) } };
}
const operation = (n) => ({ id: "operation:" + n, intentId: "intent:" + n, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: "item13cmp " + n }) });
const hooks = () => ({ resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } });
const countingAdapter = (record) => {
  const simulator = core.createSimulatedAdapter(), seen = { sent: 0 };
  return { seen, adapter: { adapterProfile: simulator.adapterProfile, submit(input) { seen.sent += 1; record?.(input); return simulator.submit(input); }, reconcile(input) { record?.(input); return simulator.reconcile(input); } } };
};
const flip = (file, offset) => { const b = readFileSync(file); b[offset] ^= 1; writeFileSync(file, b); };
/** One byte changed in place, the size unchanged and the modification time put back. */
const flipKeepTime = (file, offset) => { const st = statSync(file); flip(file, offset); utimesSync(file, st.atime, st.mtime); };
const FORGED = "{\"forged\":true}\n";
const appendForged = (file) => {
  const r = spawnSync(process.execPath, ["-e", "require('node:fs').appendFileSync(process.argv[1], process.argv[2])", file, FORGED], { stdio: "pipe" });
  assert.equal(r.status, 0, String(r.stderr));
};
/** The judgment a fresh protected store on another handle gives of the file as it is now (its probe is refused). */
function controlCode(file) {
  const other = openHistoryStore(file, { witness: false, fsync: false, [EXECUTION_PREFIX_DIGEST]: true });
  try {
    enablePooledPrefixChecks(other);
    other.withExclusiveWriter((w) => w.appendAtExpectedHead({ id: "item13cmp-probe", type: "AGENT_CREATED", timestamp: 1, data: {} }, other.head()));
    return "WROTE";
  } catch (error) { return error?.code ?? error?.name; } finally { other.close(); }
}
const validations = () => h2Trace.filter((e) => e.kind === "VALIDATE").map((e) => e.name);

/** A protected store on its own handle: each probe is one full check under the writer lock; the probe itself is always
 * refused, so its code is the store's judgment of the file (option A's drive, carried over). */
async function storeFixture(t, options = ON, fillers = 12) {
  assert.ok(await keep(options), "the store has the compare path");
  const f = await fixture(t, fillers);
  const { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } = await import("../src/signer.ts");
  const signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const store = openHistoryStore(f.local.historyFile, { witness: false, fsync: false, signer, [EXECUTION_PREFIX_DIGEST]: true });
  enablePooledPrefixChecks(store);
  t.after(() => { try { store.close(); } catch { /* closed by the test */ } });
  let k = 0;
  const grant = async () => {
    k += 1;
    const id = "cmp-grant:" + k, domain = store.state().genesis.domain;
    const data = { grant: { authorityId: id, rootAuthorityId: id, granteeId: "bea", grantorId: "operations", independent: true, kind: "PERMISSION",
      constraints: { actions: ["read"], resources: ["cmp:" + k], expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } } };
    return signControlEvent(signer, { id: "event:" + id, type: "AUTHORITY_GRANTED", timestamp: 1000 + k, data }, domain, store.head(), "sha256");
  };
  const junk = { id: "item13cmp-probe", type: "AGENT_CREATED", timestamp: 1, data: {} };
  const probe = () => { try { store.withExclusiveWriter((w) => w.appendAtExpectedHead(junk, store.head())); return "WROTE"; } catch (error) { return error?.code ?? error?.name; } };
  const look = () => seams.keptHistoryOfStoreForTests(store);
  return { f, file: f.local.historyFile, store, grant, probe, look };
}

// ---- CT1 (red first): a warm recorded call compares at V1 and at V2, every byte, with no SHA-256 pass over the file
test("item 13 compare CT1: a warm recorded call: V1 and V2 each read and compare exactly the replayed size on a descriptor of their own; no SHA-256 pass", async (t) => {
  assert.ok(await keep(ON), "the store has the compare path (on the release: none; each boundary makes a SHA-256 pass)");
  const f = await fixture(t), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const { adapter } = countingAdapter();
  assert.equal((await shared.run(operation("seed"), adapter, hooks())).invocation.status, "SUBMITTED");
  resetStoreCountersForTests(); h2Trace.length = 0;
  assert.equal((await shared.run(operation("warm"), adapter, hooks())).invocation.status, "SUBMITTED");
  const c = kc();
  assert.equal(storeCounters.poolPrefixHashes, 2, "one full validation at V1 and one at V2 (the counters keep their meaning)");
  assert.deepEqual(validations(), ["V1", "V2"]);
  assert.equal(c.serialPrefixPasses, 0, "no SHA-256 pass over the file (the release makes two)");
  assert.equal(c.keptSeeds, 0, "no seeding pass on a warm call");
  assert.equal(c.keptCompares, 2, "both full checks compared");
  assert.equal(c.keptMatches, 2);
  assert.equal(c.keptOpens, 2, "each check opened the history once, on a descriptor of its own");
  assert.equal(c.keptReadBytes, storeCounters.poolPrefixBytes, "every replayed byte read, at both checks");
  assert.equal(c.keptComparedBytes, storeCounters.poolPrefixBytes, "every replayed byte compared, at both checks");
  t.diagnostic(JSON.stringify({ storeCounters: { ...storeCounters }, kept: { ...c } }));
});

// ---- CT14: the production counters keep their keys; both paths count two validations and twice the replayed size
test("item 13 compare CT14: the production counters have the keys they have today", () => {
  assert.deepEqual(Object.keys(storeCounters), ["fullReplays", "resumes", "snapshotRebuilds", "rootRecomputations", "poolPrefixHashes", "poolPrefixBytes", "poolReloads", "packedItemIndexBuilds", "packedItemIndexEvents"]);
});
for (const path of ["serial", "compare"]) {
  test("item 13 compare CT14: a recorded call on the " + path + " path counts two prefix hashes and twice the replayed size", async (t) => {
    const on = await keep(path === "compare" ? ON : undefined);
    if (path === "compare") assert.ok(on, "the store has the compare path");
    const f = await fixture(t), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    const { adapter } = countingAdapter();
    assert.equal((await shared.run(operation("seed"), adapter, hooks())).invocation.status, "SUBMITTED");
    resetStoreCountersForTests();
    assert.equal((await shared.run(operation("warm"), adapter, hooks())).invocation.status, "SUBMITTED");
    assert.equal(storeCounters.poolPrefixHashes, 2);
    assert.ok(storeCounters.poolPrefixBytes >= 2 * 1000, "two full checks of the whole prefix: " + storeCounters.poolPrefixBytes);
    if (seams.keptHistoryCounters !== undefined) {
      const c = kc();
      if (path === "serial") assert.deepEqual([c.serialPrefixPasses, c.keptCompares, c.keptSeeds], [2, 0, 0], "keeping off: today's serial pass at both checks");
      else {
        assert.deepEqual([c.serialPrefixPasses, c.keptCompares], [0, 2]);
        // Amended: the sum of the replayed sizes at V1 and at V2 (they differ when the admission made the file grow).
        assert.equal(c.keptComparedBytes, storeCounters.poolPrefixBytes, "the bytes compared are the sum of the two replayed sizes");
      }
    }
  });
}

// ---- CT2: parity. Every change runs on both paths; the same verdict, refusal, upstream calls and reload each time.
const lastPieceAt = (n) => Math.floor((n - 1) / CHUNK) * CHUNK + Math.floor(((n - 1) % CHUNK) / 2);
const CHANGES = {
  "one byte at the first byte": (f) => flipKeepTime(f.file, 0),
  "one byte in the first chunk": (f) => flipKeepTime(f.file, 7),
  "one byte in a middle chunk": (f) => flipKeepTime(f.file, Math.floor(statSync(f.file).size / CHUNK / 2) * CHUNK + 9),
  "one byte in the last whole chunk": (f) => flipKeepTime(f.file, (Math.floor(statSync(f.file).size / CHUNK) - 1) * CHUNK + 3),
  "one byte in the last, shorter piece": (f) => flipKeepTime(f.file, lastPieceAt(statSync(f.file).size)),
  "one byte at the last byte": (f) => flipKeepTime(f.file, statSync(f.file).size - 1),
  "a change together with an append": (f) => { flipKeepTime(f.file, Math.floor(statSync(f.file).size / 2)); appendForged(f.file); },
  "the file cut and regrown to the same bytes": (f) => { const b = readFileSync(f.file), half = Math.floor(b.length / 2); truncateSync(f.file, half); appendFileSync(f.file, b.subarray(half)); },
  "the same bytes in a new file": (f) => { copyFileSync(f.file, f.file + ".new"); renameSync(f.file + ".new", f.file); },
  "another valid history under the name": (f) => { copyFileSync(f.other, f.file + ".new"); renameSync(f.file + ".new", f.file); },
};
async function parityRun(t, name, point, path) {
  await keep(path === "compare" ? ON : undefined);
  const f = await fixture(t), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const target = { file: f.local.historyFile, other: name.startsWith("another") ? (await fixture(t)).local.historyFile : undefined };
  const { seen, adapter } = countingAdapter();
  assert.equal((await shared.run(operation("warm"), adapter, hooks())).invocation.status, "SUBMITTED");
  resetStoreCountersForTests();
  assert.equal((await shared.run(operation("warm2"), adapter, hooks())).invocation.status, "SUBMITTED");
  const used = { ...kc() };
  seen.sent = 0;
  let original;
  setH2AwaitHook((at) => { if (at !== point || original !== undefined) return; original = readFileSync(target.file); CHANGES[name](target); });
  resetStoreCountersForTests(); h2Trace.length = 0;
  let result, refused;
  try { result = await shared.run(operation("changed"), adapter, hooks()); } catch (error) { refused = error; }
  setH2AwaitHook(undefined);
  assert.ok(original, "the named await was reached");
  const outcome = { status: result?.invocation?.status ?? null, refusal: refused?.code ?? refused?.name ?? null, sent: seen.sent, reloaded: storeCounters.poolReloads > 0, validated: validations() };
  writeFileSync(target.file, original);
  return { outcome, used };
}
for (const name of Object.keys(CHANGES)) {
  for (const [boundary, point] of [["V1", "before-invoke"], ["V2", "upstream"]]) {
    test("item 13 compare CT2 parity at " + boundary + ": " + name + ": the compare path and the serial path give the same verdict", async (t) => {
      const serial = await parityRun(t, name, point, "serial");
      const on = await keep(ON);
      if (!on) { t.diagnostic("release: the serial path only (no compare path to set against it): " + JSON.stringify(serial.outcome)); return; }
      const compare = await parityRun(t, name, point, "compare");
      assert.deepEqual([compare.used.keptCompares, compare.used.serialPrefixPasses], [2, 0], "the warm call before the change compared at V1 and V2");
      assert.deepEqual(compare.outcome, serial.outcome, "the same verdict, refusal, upstream calls and reload");
      if (/^one byte/.test(name) && boundary === "V1") assert.equal(compare.outcome.sent, 0, "a refused V1 dispatches nothing");
      if (/^one byte/.test(name) && boundary === "V2") assert.equal(compare.outcome.status, "OUTCOME_UNKNOWN", "a refused V2 records the outcome as unknown");
      t.diagnostic(JSON.stringify(compare.outcome));
    });
  }
}

// ---- the unit rows: the kept bytes themselves (red on the release: the module does not exist)
const keptModule = () => import("../src/kept-history.ts");
const fakeRead = (bytes) => (target, offset, want, position) => { const n = Math.max(0, Math.min(want, bytes.length - position)); bytes.copy(target, offset, position, position + n); return n; };
let seed = 1313;
const random = (n) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i += 1) { seed = (seed * 1103515245 + 12345) & 0x7fffffff; b[i] = seed >> 16; } return b; };
/** A seeded KeptHistory over bytes (prepare, the seeding pass's reading, publish), and the digest the pass fed. */
function seeded(m, bytes) {
  const k = new m.KeptHistory();
  assert.equal(k.prepare(bytes.length), true, "granted and allocated");
  const h = createHash("sha256"), epoch = k.epoch;
  assert.equal(k.fill(bytes.length, fakeRead(bytes), (b) => h.update(b)), bytes.length);
  const digest = h.digest("hex");
  assert.equal(k.publish(bytes.length, bytes.length, epoch), true);
  return { k, digest };
}
const C = 16;

test("item 13 compare CT3 (unit): sizes 1, C-1, C, C+1 and many; growth across a chunk's edge twice; every byte compared at exactly one place", async () => {
  const m = await keptModule();
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20 }));
  assert.equal(m.keptHistoryWanted(0), false, "size 0 is never kept");
  for (const total of [1, C - 1, C, C + 1, 5 * C + 7]) {
    const bytes = random(total), { k, digest } = seeded(m, bytes);
    assert.equal(digest, sha(bytes), "the seeding pass fed SHA-256 exactly the bytes read");
    assert.deepEqual(k.compare(total, fakeRead(bytes)), { equal: true, complete: true, readBytes: total, comparedBytes: total });
    for (let p = 0; p < total; p += 1) { const c = Buffer.from(bytes); c[p] ^= 1; assert.equal(k.compare(total, fakeRead(c)).equal, false, "a change at byte " + p + " of " + total); }
    let grown = Buffer.from(bytes);
    for (const add of [C - (grown.length % C) + 1, C + 3]) {
      const more = random(add), s = k.stage(more, grown.length);
      assert.ok(s, "staged");
      assert.equal(k.usableFor(grown.length), true, "staged bytes do not count before the commit");
      assert.equal(k.usableFor(grown.length + add), false);
      assert.equal(k.commit(s, grown.length + add + 1), false, "a commit to another size never counts");
      assert.equal(k.commit(s, grown.length + add), true);
      grown = Buffer.concat([grown, more]);
      assert.equal(k.usableFor(grown.length), true, "the covered length is the new size");
      assert.deepEqual(k.compare(grown.length, fakeRead(grown)), { equal: true, complete: true, readBytes: grown.length, comparedBytes: grown.length });
      for (const p of [0, grown.length - add - 1, grown.length - add, grown.length - 1]) { const c = Buffer.from(grown); c[p] ^= 1; assert.equal(k.compare(grown.length, fakeRead(c)).equal, false, "after growth, byte " + p); }
    }
    assert.equal(k.compare(grown.length, fakeRead(grown.subarray(0, grown.length - 1))).complete, false, "a file that ends early is no match");
    k.giveUp();
  }
});

// ---- CT20 (addendum C15): growth in place. The kept bytes grow only by taking one more chunk; no buffer is ever replaced
// by a larger one, joined or copied (lane A, 12 Dec 2026: a single growing buffer held the old and the new copy until a
// major collection, +191 MiB at 100,000 records as found).
test("item 13 compare CT20 (unit): growth takes only the new chunks, idle ones first; nothing is replaced or copied; the charge covers every allocation", async () => {
  const m = await keptModule();
  const samples = [];
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, freshReserve: true, trackBackings: true, allocProbe: (a) => samples.push({ granted: a.grantedBytes, allocations: account().allocations }) }));
  let bytes = random(3 * C + 5);
  const { k } = seeded(m, bytes);
  for (const add of [2, C, 3 * C + 1, 1, 5 * C]) {
    const before = account(), chunksBefore = k.viewForTests().chunks;
    const more = random(add), s = k.stage(more, bytes.length);
    bytes = Buffer.concat([bytes, more]);
    assert.equal(k.commit(s, bytes.length), true);
    const after = account(), added = Math.ceil(bytes.length / C) - chunksBefore;
    assert.equal(after.chunkAllocations - before.chunkAllocations, Math.max(0, added), "only the new chunks were allocated (+" + add + " bytes)");
    assert.equal(after.grantedBytes - before.grantedBytes, Math.max(0, added) * (C + 1024), "granted by exactly the budgeted capacity added (chunk + 1 KiB)");
    assert.equal(k.viewForTests().chunks, Math.ceil(bytes.length / C), "as many chunks as needed, none twice");
    assert.deepEqual(k.compare(bytes.length, fakeRead(bytes)), { equal: true, complete: true, readBytes: bytes.length, comparedBytes: bytes.length });
  }
  assert.equal(account().chunkCopies, 0, "the seam that counts copies between chunks counts none");
  assert.equal(account().leaseConflicts, 0);
  assert.ok(samples.length > 0);
  k.giveUp();
});

test("item 13 compare CT20 (store): own appends and another writer's tails across chunk edges: chunks added in place, none copied", async (t) => {
  const s = await storeFixture(t, { ...ON, freshReserve: true, trackBackings: true });
  const control = s.probe();
  const start = account();
  let n = 0;
  // Another writer's tails first, then own appends (the own events carry later times than the owner's clock).
  for (const step of ["tail", "tail", "tail", "own", "own", "own"]) {
    n += 1;
    if (step === "own") s.store.append(await s.grant()); else await s.f.owner.createAgent({ id: "grow:" + n });
    assert.equal(s.probe(), control);
    assert.equal(s.look().kept.covered, statSync(s.file).size, step);
  }
  const chunks = s.look().kept.chunks;
  assert.equal(chunks, Math.ceil(statSync(s.file).size / CHUNK), "one chunk per 512 bytes, none spare and none doubled");
  assert.ok(account().chunkAllocations - start.chunkAllocations <= chunks, "growth allocated chunks only");
  assert.equal(account().chunkCopies, 0);
});

test("item 13 compare CT20 (memory, as found, no forced collection): growing 32 MiB of kept bytes by 8 MiB raises buffers by the 8 MiB granted, never a second copy", async () => {
  const program = [
    'const root = new URL("./packages/core/", "file://" + process.cwd() + "/");',
    'const seams = await import(new URL("test/support/seams-live.mjs", root).href);',
    'const m = await import(new URL("src/kept-history.ts", root).href);',
    'await seams.setKeptHistoryForTests({ chunkBytes: 1024 * 1024, minBytes: 0, boundBytes: 256 * 1024 * 1024 });',
    'const MB = 1024 * 1024, bytes = Buffer.alloc(32 * MB + 12345, 7);',
    'const read = (target, offset, want, position) => { const n = Math.max(0, Math.min(want, bytes.length - position)); bytes.copy(target, offset, position, position + n); return n; };',
    'const k = new m.KeptHistory(); k.prepare(bytes.length); const e = k.epoch; const got = k.fill(bytes.length, read, () => {}); k.publish(bytes.length, got, e);',
    'const growth = []; for (let i = 0; i < 8; i += 1) growth.push(Buffer.alloc(MB, i));',
    'globalThis.gc(); const before = { ab: process.memoryUsage().arrayBuffers, granted: seams.keptHistoryAccountForTests().grantedBytes };',
    'let at = bytes.length; for (const g of growth) { const s = k.stage(g, at); at += g.length; k.commit(s, at); }',
    'const after = { ab: process.memoryUsage().arrayBuffers, granted: seams.keptHistoryAccountForTests().grantedBytes };',
    'process.stdout.write(JSON.stringify({ before, after, covered: k.usableFor(at) }) + String.fromCharCode(10));',
    'process.exit(0);',
  ].join("\n");
  const out = await childRun(program, { nodeOptions: ["--expose-gc"] });
  const MB = 1024 * 1024, rise = out.after.ab - out.before.ab, granted = out.after.granted - out.before.granted;
  assert.equal(out.covered, true);
  assert.equal(granted, 8 * (MB + 1024), "eight new chunks granted at their budgeted capacity");
  assert.ok(rise <= granted, "resident buffers rose by no more than the grant, never by a copy of the 32 MiB: " + JSON.stringify({ rise, granted }));
});

test("item 13 compare CT4 (negative controls): a piece left out, or compared one byte short, hides a change there; without the mutant it is seen", async () => {
  const m = await keptModule();
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20 }));
  const bytes = random(4 * C + 5), { k } = seeded(m, bytes);
  const inPiece1 = Buffer.from(bytes); inPiece1[C + 4] ^= 1;
  const lastOfPiece1 = Buffer.from(bytes); lastOfPiece1[2 * C - 1] ^= 1;
  const lastOfShort = Buffer.from(bytes); lastOfShort[bytes.length - 1] ^= 1;
  assert.equal(k.compare(bytes.length, fakeRead(inPiece1)).equal, false);
  assert.equal(k.compare(bytes.length, fakeRead(lastOfPiece1)).equal, false);
  assert.equal(k.compare(bytes.length, fakeRead(lastOfShort)).equal, false);
  await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, mutant: { kind: "skipPiece", piece: 1 } });
  assert.equal(k.compare(bytes.length, fakeRead(inPiece1)).equal, true, "the mutant 'piece skipped' passes the change: CT2 and CT3 kill it");
  await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, mutant: { kind: "shortPiece", piece: 1 } });
  assert.equal(k.compare(bytes.length, fakeRead(lastOfPiece1)).equal, true, "the mutant 'one byte short' passes a change in the piece's last byte");
  await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, mutant: { kind: "shortPiece", piece: 4 } });
  assert.equal(k.compare(bytes.length, fakeRead(lastOfShort)).equal, true, "and in the last, shorter piece's last byte");
  await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20 });
  k.giveUp();
});

test("item 13 compare CT5 (unit): reads that return fewer bytes than asked, also at a chunk's edge and in the last piece: every piece filled whole", async () => {
  const m = await keptModule();
  const asks = [];
  const cap = (pass, piece, filled) => { asks.push([pass, piece, filled]); return filled === C - 1 ? 1 : (piece % 2 === 0 ? 3 : 5); };
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, readCap: cap }));
  for (const total of [C - 1, C + 1, 3 * C + 2]) {
    const bytes = random(total), { k, digest } = seeded(m, bytes);
    assert.equal(digest, sha(bytes), "the seeding pass across short reads fed every byte once");
    assert.deepEqual(k.compare(total, fakeRead(bytes)), { equal: true, complete: true, readBytes: total, comparedBytes: total }, "the clean bytes match");
    for (const p of [0, C - 1, C, total - 1].filter((x) => x < total)) { const c = Buffer.from(bytes); c[p] ^= 1; assert.equal(k.compare(total, fakeRead(c)).equal, false, "byte " + p + " seen across short reads"); }
    k.giveUp();
  }
  assert.ok(asks.some(([, , filled]) => filled === C - 1), "a read was asked at a chunk's last byte");
  assert.ok(asks.some(([pass]) => pass === "seed") && asks.some(([pass]) => pass === "compare"));
});

test("item 13 compare CT6 (unit): a difference in the first chunk of a long history: the whole covered length is still read and compared", async () => {
  const m = await keptModule();
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20 }));
  const bytes = random(40 * C + 3), { k } = seeded(m, bytes);
  const changed = Buffer.from(bytes); changed[2] ^= 1;
  assert.deepEqual(k.compare(bytes.length, fakeRead(changed)), { equal: false, complete: true, readBytes: bytes.length, comparedBytes: bytes.length }, "no early exit");
  k.giveUp();
});

// ---- CT5, CT6, CT7, CT8 on a store: the reading, the guard, the verdict
test("item 13 compare CT5 (store): short reads at every piece: the clean file matches; a change is judged as a fresh open judges it", async (t) => {
  for (const where of ["a chunk's last byte", "the middle", "the last piece"]) {
    const s = await storeFixture(t, { ...ON, readCap: (pass, piece, filled) => (filled === CHUNK - 1 ? 1 : 97) });
    const control = s.probe();
    resetStoreCountersForTests();
    assert.equal(s.probe(), control, "the clean file matches across short reads");
    assert.deepEqual([kc().keptCompares, kc().keptMatches, storeCounters.poolReloads], [1, 1, 0]);
    const size = statSync(s.file).size;
    flipKeepTime(s.file, where === "the middle" ? Math.floor(size / 2) : where === "the last piece" ? lastPieceAt(size) : CHUNK - 1);
    resetStoreCountersForTests();
    const verdict = s.probe();
    assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 0], "seen by the comparison");
    assert.notEqual(verdict, control, "a change at " + where + " is refused");
    assert.equal(verdict, controlCode(s.file), "the verdict is a fresh open's");
  }
});

test("item 13 compare CT5 (amended): on a mismatch the behavior is a fresh open's, the acceptance of a valid replacement included", async (t) => {
  let armed = false, file;
  const s = await storeFixture(t, { ...ON, readCap: 97, barrier: (pass, piece) => {
    if (!armed || pass !== "compare" || piece !== 2) return;
    armed = false;
    // A valid replacement: the history as another writer extended it, renamed over the name during the read.
    const extended = readFileSync(file + ".extended"); writeFileSync(file + ".new", extended); renameSync(file + ".new", file);
  } });
  file = s.file;
  const control = s.probe();
  assert.equal(s.probe(), control);
  const original = readFileSync(s.file);
  await s.f.owner.createAgent({ id: "valid-replacement" });
  copyFileSync(s.file, s.file + ".extended");
  writeFileSync(s.file + ".old", original); renameSync(s.file + ".old", s.file);
  armed = true;
  resetStoreCountersForTests();
  assert.equal(s.probe(), control, "the valid replacement is accepted, as a fresh open accepts it");
  assert.equal(armed, false);
  assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 0], "no match: the guard failed");
  assert.ok(storeCounters.poolReloads >= 1, "the reload judged the replacement");
  assert.equal(controlCode(s.file), control, "a fresh open accepts it too");
  rmSync(s.file + ".extended");
});

test("item 13 compare CT6 (store): a difference in the first chunk: the check reads the whole replayed size, judges the guard, and is no match", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  assert.equal(s.probe(), control);
  const size = statSync(s.file).size;
  flipKeepTime(s.file, 3);
  resetStoreCountersForTests();
  assert.notEqual(s.probe(), control, "refused");
  assert.equal(kc().keptCompares, 1);
  assert.equal(kc().keptReadBytes, size, "every byte read after the first difference");
  assert.equal(kc().keptComparedBytes, size);
  assert.equal(kc().keptMatches, 0);
  assert.ok(storeCounters.poolReloads >= 1, "the reload follows, judged as a fresh open");
});

test("item 13 compare CT7: the guard: the same bytes renamed over the name during the read, or a time changed during the read: no match, reload", async (t) => {
  for (const kind of ["renamed", "time"]) {
    let armed = false;
    const s = await storeFixture(t, { ...ON, barrier: (pass, piece) => {
      if (!armed || pass !== "compare" || piece !== 1) return;
      armed = false;
      if (kind === "renamed") { copyFileSync(s.file, s.file + ".new"); renameSync(s.file + ".new", s.file); }
      else { const st = statSync(s.file); utimesSync(s.file, st.atime, new Date(st.mtimeMs + 5000)); }
    } });
    const control = s.probe();
    assert.equal(s.probe(), control);
    armed = true;
    resetStoreCountersForTests();
    assert.equal(s.probe(), control, kind + ": the same bytes: the reload accepts them");
    assert.equal(armed, false, "the change was made during the read");
    assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 0], kind + ": the comparison found every byte equal and still is no match: the guard failed");
    assert.ok(storeCounters.poolReloads >= 1, kind + ": the reload followed, as on the serial path");
    assert.equal(s.look().kept.covered, -1, "the kept bytes were emptied (the reload's next check seeds again)");
  }
});

test("item 13 compare CT7: a file that grew and stands still matches on the covered bytes; its tail goes through today's validation", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  assert.equal(s.probe(), control);
  const before = statSync(s.file).size;
  await s.f.owner.createAgent({ id: "peer:grew" }); // another writer's append, finished before the check
  const after = statSync(s.file).size;
  assert.ok(after > before);
  resetStoreCountersForTests();
  assert.equal(s.probe(), control, "accepted");
  assert.deepEqual([kc().keptCompares, kc().keptMatches, storeCounters.poolReloads], [1, 1, 0], "a match on the covered bytes, no reload: growth is not a guard failure");
  assert.equal(kc().keptComparedBytes, before, "the comparison covered the replayed size");
  assert.deepEqual([kc().keptStaged, kc().keptCommits], [1, 1], "the tail was validated as today, then counted");
  const v = s.look();
  assert.equal(v.kept.covered, after);
  assert.equal(v.kept.sha256, sha(readFileSync(s.file)));
  // A forged tail that stands still: the covered bytes match; today's tail validation refuses it.
  appendForged(s.file);
  assert.notEqual(s.probe(), control, "a forged tail is refused by today's validation of the tail");
});

test("item 13 compare CT8: the file ends early; a read throws at the first, a middle and the last piece: no match, emptied, the reload judges", async (t) => {
  for (const piece of ["first", "middle", "last", "short file"]) {
    const s = await storeFixture(t);
    const control = s.probe();
    assert.equal(s.probe(), control);
    const size = statSync(s.file).size, pieces = Math.ceil(size / CHUNK);
    const at = piece === "first" ? 0 : piece === "middle" ? Math.floor(pieces / 2) : pieces - 1;
    const original = readFileSync(s.file);
    if (piece === "short file") truncateSync(s.file, size - 10);
    else await keep({ ...ON, readFault: { pass: "compare", piece: at } });
    resetStoreCountersForTests();
    const verdict = s.probe();
    assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 0], piece + ": no match");
    assert.ok(storeCounters.poolReloads >= 1, piece + ": the reload follows");
    if (piece === "short file") assert.notEqual(verdict, control, "a shortened history is refused");
    else assert.equal(verdict, control, piece + ": the file is unchanged: the reload accepts it");
    writeFileSync(s.file, original);
    await keep(ON);
  }
});

// ---- CT9: seeding, only by a serial pass that matched the raw pool digest (C5; open point O1)
test("item 13 compare CT9 (a, e): the load keeps nothing; the first full check is one seeding pass; later checks compare", async (t) => {
  const s = await storeFixture(t);
  const e0 = s.look().kept;
  assert.ok(e0 === undefined || e0.covered === -1, "(e) after the load and before the first full check, no usable kept bytes (idle chunks may sit in the reserve)");
  resetStoreCountersForTests();
  const control = s.probe();
  const bytes = readFileSync(s.file);
  assert.deepEqual([kc().keptSeeds, kc().keptPublished, kc().serialPrefixPasses, kc().keptCompares], [1, 1, 0, 0], "(a) one seeding pass, published");
  assert.equal(kc().keptSeedBytes, bytes.length, "the seeding pass read the replayed size once");
  const v = s.look();
  assert.equal(v.kept.covered, bytes.length);
  assert.equal(v.kept.sha256, sha(bytes), "the kept bytes are the file's bytes");
  assert.equal(v.poolDigest, sha(bytes), "and the raw pool digest the seeding pass matched");
  assert.equal(v.kept.ownBackings, true, "every chunk has a backing store of its own");
  resetStoreCountersForTests();
  assert.equal(s.probe(), control);
  assert.deepEqual([kc().keptSeeds, kc().keptCompares, kc().keptMatches], [0, 1, 1], "later checks compare");
});

test("item 13 compare CT9 (b, d): control: a byte changed before the first full check is refused, and nothing is kept", async (t) => {
  const s = await storeFixture(t);
  const control = controlCode(s.file);
  flipKeepTime(s.file, Math.floor(statSync(s.file).size / 2));
  resetStoreCountersForTests();
  const changed = s.probe();
  assert.notEqual(changed, control, "refused: " + changed);
  assert.deepEqual([kc().keptSeeds, kc().keptPublished], [1, 0], "the seeding pass ran and its digest did not match: nothing published");
  assert.ok(s.look().kept === undefined || s.look().kept.covered === -1, "nothing is kept");
});

test("item 13 compare CT9 (c, first barrier): a change while the seeding pass reads, under the guard: nothing published; the reload follows", async (t) => {
  let armed = true, file;
  const s = await storeFixture(t, { ...ON, barrier: (pass, piece) => { if (armed && pass === "seed" && piece === 1) { armed = false; flip(file, 5); } } });
  file = s.file;
  armed = false;
  const control = controlCode(s.file);
  armed = true;
  resetStoreCountersForTests();
  const first = s.probe();
  assert.equal(armed, false, "the change was made after piece 0 was read");
  assert.equal(kc().keptPublished, 0, "the guard failed: nothing published, although the digest of what was read matched");
  assert.notEqual(first, control, "the tenure of the seeding pass refuses the changed file: " + first);
  assert.notEqual(s.probe(), control, "and the next tenure: nothing kept from the changed file");
});

test("item 13 compare CT9 (c, second barrier): a change after the guard held and before the publication: nothing is read twice; the next full check refuses it", async (t) => {
  let armed = true, file;
  const s = await storeFixture(t, { ...ON, barrier: (pass) => { if (armed && pass === "seed-guarded") { armed = false; flipKeepTime(file, CHUNK + 5); } } });
  file = s.file;
  const size = statSync(s.file).size;
  resetStoreCountersForTests();
  const first = s.probe();
  assert.equal(armed, false, "the change was made after the guard held");
  assert.deepEqual([kc().keptSeeds, kc().keptSeedBytes, kc().keptPublished], [1, size, 1], "one reading of each piece; the pass published what it read");
  resetStoreCountersForTests();
  const next = s.probe();
  assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 0], "the next full check compared and found the change");
  assert.notEqual(next, first, "the next full check refuses it: " + next);
  assert.equal(next, controlCode(s.file), "as a fresh open refuses it");
});

// ---- CT10: growth is staged at the digest's statement and counted only after acceptance; every other way out empties
test("item 13 compare CT10 (a): another writer's tail in an ordinary store, across chunk edges twice: counted once applied", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  for (let i = 0; i < 3; i += 1) {
    const before = statSync(s.file).size;
    for (let n = 0; n < 8 && Math.floor(statSync(s.file).size / CHUNK) === Math.floor(before / CHUNK); n += 1) await s.f.owner.createAgent({ id: "peer:" + i + ":" + n });
    resetStoreCountersForTests();
    assert.equal(s.probe(), control);
    const bytes = readFileSync(s.file), v = s.look();
    assert.ok(Math.floor(bytes.length / CHUNK) > Math.floor(before / CHUNK), "crossed a chunk's edge");
    assert.deepEqual([kc().keptStaged, kc().keptCommits, kc().keptCommitsVoid], [1, 1, 0]);
    assert.equal(v.kept.covered, bytes.length, "the covered length equals the replayed size");
    assert.equal(v.kept.sha256, sha(bytes), "CT17: SHA-256 over the kept bytes equals the file's");
    assert.equal(v.poolDigest, sha(bytes), "CT17: the raw pool digest is the file's SHA-256");
    resetStoreCountersForTests();
    assert.equal(s.probe(), control);
    assert.deepEqual([kc().keptCompares, kc().keptMatches, kc().keptComparedBytes], [1, 1, bytes.length], "the next check compares the new bytes too");
  }
});

test("item 13 compare CT10 (c): the store's own append, across chunk edges twice: staged, counted only once the completion has returned", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  for (let i = 0; i < 3; i += 1) {
    const before = statSync(s.file).size;
    let during;
    seams.setStoreCutHookForTests((point) => { if (point === "before-reply") during = s.look(); });
    t.after(() => seams.setStoreCutHookForTests(undefined));
    try { s.store.append(await s.grant()); } finally { seams.setStoreCutHookForTests(undefined); }
    const bytes = readFileSync(s.file), v = s.look();
    assert.equal(during.size, bytes.length, "inside the completion the store's size is the new size");
    assert.equal(during.kept.covered, before, "the staged bytes do not count before the completion returns");
    assert.equal(v.kept.covered, bytes.length, "counted after it");
    assert.equal(v.kept.sha256, sha(bytes));
    assert.equal(v.poolDigest, sha(bytes));
    assert.equal(v.runningDigest, sha(bytes), "CT17: the running digest is the file's SHA-256");
    resetStoreCountersForTests();
    assert.equal(s.probe(), control);
    assert.deepEqual([kc().keptCompares, kc().keptMatches, kc().keptComparedBytes], [1, 1, bytes.length]);
  }
});

/** After an emptying event: nothing usable at once, the next full check does not compare, and a change made then is refused. */
async function afterEmptying(s, control, label) {
  assert.ok(s.look().kept === undefined || s.look().kept.covered === -1, label + ": nothing usable remains at once");
  const bytes = readFileSync(s.file);
  flipKeepTime(s.file, CHUNK + 7);
  resetStoreCountersForTests();
  const changed = s.probe();
  assert.notEqual(changed, "WROTE");
  assert.notEqual(changed, control, label + ": a change made then is refused: " + changed);
  assert.equal(kc().keptCompares, 0, label + ": the next check did not compare against old content");
  writeFileSync(s.file, bytes);
}

test("item 13 compare CT10 (b): another writer's tail that fails to apply empties the kept bytes", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  assert.equal(s.probe(), control);
  const bytes = readFileSync(s.file);
  appendForged(s.file);
  resetStoreCountersForTests();
  assert.notEqual(s.probe(), control, "the forged tail is refused");
  assert.deepEqual([kc().keptStaged, kc().keptCommits], [1, 0], "staged at the digest's statement, never counted");
  writeFileSync(s.file, bytes);
  await afterEmptying(s, control, "a failed tail");
});

for (const point of ["before-append", "line-appended"]) {
  test("item 13 compare CT10 (d): an append whose outcome is uncertain (a cut " + point + ") empties the kept bytes", async (t) => {
    const s = await storeFixture(t);
    const control = s.probe();
    s.store.append(await s.grant());
    assert.equal(s.look().kept.covered, statSync(s.file).size, "a confirmed append is counted");
    const event = await s.grant();
    let failure;
    t.after(() => seams.setStoreCutHookForTests(undefined));
    try {
      seams.setStoreCutHookForTests((p) => { if (p === point) throw new Error("item 13: the append's outcome is made uncertain here"); });
      s.store.append(event);
    } catch (error) { failure = error; } finally { seams.setStoreCutHookForTests(undefined); }
    assert.ok(failure, "the append failed");
    await afterEmptying(s, control, "an uncertain append (" + point + ")");
  });
}

test("item 13 compare CT10 (e): a failure in the completion after the pin, with the bytes already in the file, empties the kept bytes", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  const before = statSync(s.file).size;
  let failure;
  t.after(() => seams.setStoreCutHookForTests(undefined));
  try {
    seams.setStoreCutHookForTests((p) => { if (p === "before-reply") throw new Error("item 13: the completion fails here"); });
    s.store.append(await s.grant());
  } catch (error) { failure = error; } finally { seams.setStoreCutHookForTests(undefined); }
  assert.ok(failure, "the completion failed");
  assert.ok(statSync(s.file).size > before, "the bytes are in the file");
  await afterEmptying(s, control, "a failed completion");
});

test("item 13 compare CT10 (e): a failure of the pin (the pinned head cannot be replaced) empties the kept bytes", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  const head = s.file + ".head", saved = readFileSync(head), before = statSync(s.file).size;
  let failure;
  t.after(() => seams.setStoreCutHookForTests(undefined));
  try {
    // After the bytes are down and before the pin: a folder under the head's name, so the pin step fails.
    seams.setStoreCutHookForTests((p) => { if (p === "line-appended") { rmSync(head); mkdirSync(head); } });
    s.store.append(await s.grant());
  } catch (error) { failure = error; } finally { seams.setStoreCutHookForTests(undefined); }
  rmSync(head, { recursive: true, force: true }); writeFileSync(head, saved);
  assert.ok(failure, "the pin failed");
  assert.ok(statSync(s.file).size > before, "the bytes are in the file: " + String(failure?.code) + " " + String(failure?.message).slice(0, 200));
  assert.ok(s.look().kept === undefined || s.look().kept.covered === -1, "nothing usable remains at once");
});

test("item 13 compare CT10 (g): an emptying between a staging and its commit: the commit has no effect", async (t) => {
  const s = await storeFixture(t);
  const control = s.probe();
  t.after(() => seams.setStoreCutHookForTests(undefined));
  resetStoreCountersForTests();
  try {
    seams.setStoreCutHookForTests((p) => { if (p === "before-reply") seams.emptyKeptHistoryForTests(s.store); });
    s.store.append(await s.grant());
  } finally { seams.setStoreCutHookForTests(undefined); }
  assert.deepEqual([kc().keptStaged, kc().keptCommits, kc().keptCommitsVoid], [1, 0, 1], "the commit found another epoch");
  await afterEmptying(s, control, "an emptying between staging and commit");
});

test("item 13 compare CT10 (f): a prepared rotation empties the kept bytes of the store that publishes it and stages nothing", async (t) => {
  assert.ok(await keep(ON), "the store has the compare path");
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { baseHistory, bindWitness, OWNER, rotateDisposition } = await import("./support/f5-fixture.mjs");
  const { openLocalOwner } = await import("../src/owner.ts");
  let clock = Date.now();
  const now = () => (clock += 1);
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13cmp-rot-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { historyFile, domain } = await baseHistory(join(root, "base"), 6 * CHUNK + 100, { now });
  const witness = await startFakeWitness({ name: "item13cmp-rot", seed: 1315 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain, now, witness });
  seams.keptStoresForTests(true);
  let owner, listed;
  try { owner = openLocalOwner({ historyFile, domain, ...OWNER, now, witness: policy }); await owner.flush(); }
  finally { listed = seams.keptStoresForTests(false); }
  t.after(() => owner.close());
  const store = listed.find((x) => x.path === realpathSync(historyFile) && !x.closed);
  assert.ok(store, "the owner's store is listed: " + listed.length);
  enablePooledPrefixChecks(store);
  const junk = { id: "item13cmp-rot-probe", type: "AGENT_CREATED", timestamp: 1, data: {} };
  const probe = () => { try { store.withExclusiveWriter((w) => w.appendAtExpectedHead(junk, store.head())); return "WROTE"; } catch (error) { return error?.code ?? error?.name; } };
  const control = probe();
  assert.equal(seams.keptHistoryOfStoreForTests(store).kept.covered, statSync(historyFile).size, "the owner's store keeps bytes before the rotation");
  resetStoreCountersForTests();
  await owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true }));
  assert.ok(kc().keptEmptied >= 1, "the publication emptied the kept bytes: " + JSON.stringify(kc()));
  const v0 = seams.keptHistoryOfStoreForTests(store);
  assert.ok(v0.kept.covered === -1 || kc().keptPublished >= 1, "after the rotation nothing counts unless a seeding pass matched since: " + JSON.stringify({ v0, c: kc() }));
  const published = readFileSync(historyFile);
  enablePooledPrefixChecks(store);
  assert.equal(probe(), control);
  const v = seams.keptHistoryOfStoreForTests(store);
  assert.equal(v.kept.covered, published.length, "the next check seeded again over the published file");
  assert.equal(v.kept.sha256, sha(published));
  flip(historyFile, CHUNK + 7);
  assert.notEqual(probe(), control, "a change is refused");
  writeFileSync(historyFile, published);
});

// ---- CT11, session store (openMutableSessionHistoryStore): its locked append runs the full check without first promoting
// the session. ADDENDUM-03 (C16), an expectation change: that check, made while the session's owner is present, is today's
// serial pass and keeps nothing; the promotion follows; the next full check, without an owner, seeds.
test("item 13 compare CT11, session store: the check made with the session's owner present keeps nothing; after the promotion the next check seeds", async (t) => {
  assert.ok(await keep(ON), "the store has the compare path");
  const f = await fixture(t);
  const { openMutableSessionHistoryStore, sessionStoreDiagnostics } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } = await import("../src/signer.ts");
  const signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const reader = openHistoryStore(f.local.historyFile, { witness: false, inspect: true });
  const domain = reader.state().genesis.domain;
  reader.close();
  const store = openMutableSessionHistoryStore(f.local.historyFile, { witness: false, fsync: false });
  enablePooledPrefixChecks(store);
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  assert.equal(sessionStoreDiagnostics(store).mode, "SESSION");
  const data = { grant: { authorityId: "sess", rootAuthorityId: "sess", granteeId: "bea", grantorId: "operations", independent: true, kind: "PERMISSION",
    constraints: { actions: ["read"], resources: ["sess:1"], expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } } };
  const event = await signControlEvent(signer, { id: "event:sess", type: "AUTHORITY_GRANTED", timestamp: 1001, data }, domain, store.head(), "sha256");
  resetStoreCountersForTests();
  store.append(event);
  const d = sessionStoreDiagnostics(store), v = seams.keptHistoryOfStoreForTests(store);
  t.diagnostic(JSON.stringify({ mode: d.mode, promotions: d.promotions, lastPromotion: d.lastPromotion, kept: v.kept, c: kc() }));
  assert.deepEqual([kc().keptSeeds, kc().keptPublished, kc().serialPrefixPasses], [0, 0, 1], "C16: the full check made while the session held the history was today's serial pass and seeded nothing");
  assert.equal(d.promotions, 1, "then the session's owner was promoted");
  assert.ok(v.kept === undefined || v.kept.covered === -1, "nothing is kept");
  // The next full check seeds again, from a pass that matched; a change made then is refused.
  const bytes = readFileSync(f.local.historyFile);
  const junk = { id: "item13cmp-probe", type: "AGENT_CREATED", timestamp: 1, data: {} };
  const probe = () => { try { store.withExclusiveWriter((w) => w.appendAtExpectedHead(junk, store.head())); return "WROTE"; } catch (error) { return error?.code ?? error?.name; } };
  const control = probe();
  assert.equal(seams.keptHistoryOfStoreForTests(store).kept.sha256, sha(bytes), "seeded again over the file as it is");
  flipKeepTime(f.local.historyFile, CHUNK + 7);
  assert.notEqual(probe(), control, "a change is refused");
  writeFileSync(f.local.historyFile, bytes);
});

// ---- CT11: each emptying event, the reload refused after it adopted another state among them; old content never counts
test("item 13 compare CT11: a reload refused after it adopted another history: nothing usable at once; the old bytes, put back, are not compared against", async (t) => {
  assert.ok(await keep(ON));
  const f = await fixture(t), other = await fixture(t);
  const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]);
  const store = openHistoryStore(f.local.historyFile, { witness: false, historyId, [EXECUTION_PREFIX_DIGEST]: true });
  enablePooledPrefixChecks(store);
  t.after(() => store.close());
  let entries = 0;
  store.withExclusiveWriter(() => { entries += 1; });
  const original = readFileSync(f.local.historyFile);
  assert.equal(seams.keptHistoryOfStoreForTests(store).kept.sha256, sha(original), "the chunks hold the original bytes");
  copyFileSync(other.local.historyFile, f.local.historyFile + ".other");
  renameSync(f.local.historyFile + ".other", f.local.historyFile);
  let code;
  try { store.withExclusiveWriter(() => { entries += 1; }); } catch (error) { code = error?.code; }
  assert.equal(code, "HISTORY_IDENTITY_MISMATCH", "the reload adopted the other history and refused it");
  assert.equal(entries, 1, "no writer callback ran");
  const v = seams.keptHistoryOfStoreForTests(store);
  assert.equal(v.kept.covered, -1, "nothing usable at once");
  // Astra 20261212T154907Z (Q13): a reload that throws after its adoption is an unsuccessful reload: the lease goes back
  // at once (cleared, idle, still charged), not at close. Before this change this line required the lease to stay.
  assert.equal(v.kept.holding, false, "the failed reload returned the store's lease");
  assert.equal(v.kept.chunks, 0, "the store holds no chunk: they are cleared and idle in the reserve");
  writeFileSync(f.local.historyFile + ".back", original); renameSync(f.local.historyFile + ".back", f.local.historyFile);
  resetStoreCountersForTests();
  store.withExclusiveWriter(() => { entries += 1; });
  assert.equal(entries, 2, "the original history is accepted again");
  assert.equal(kc().keptCompares, 0, "the old content in the chunks was never compared against");
  assert.equal(seams.keptHistoryOfStoreForTests(store).kept.sha256, sha(original), "seeded again, from a pass that matched");
});

test("item 13 compare CT11: close returns the lease once: chunks cleared and idle, still charged; a second close returns nothing", async (t) => {
  const s = await storeFixture(t, { ...ON, freshReserve: true });
  s.probe();
  const chunks = s.look().kept.chunks, holding = account();
  assert.ok(chunks > 0);
  s.store.close();
  const after = account(), v = s.look();
  assert.equal(v.kept.holding, false);
  assert.equal(v.kept.chunks, 0);
  assert.equal(after.idleChunks - holding.idleChunks, chunks, "every chunk went idle, in this copy's reserve");
  assert.equal(after.cleared - holding.cleared, chunks, "each cleared before it was listed idle");
  assert.equal(holding.grantedBytes - after.grantedBytes, 64 * 1024, "only the store's 64 KiB went back: the chunks stay charged (Q14)");
  s.store.close();
  assert.equal(account().grantedBytes, after.grantedBytes, "a second close returns nothing");
  assert.equal(account().idleChunks, after.idleChunks);
});

// ---- CT12: ownership. Nothing outside the store's check receives a chunk, the scratch or a view of either
test("item 13 compare CT12: the sources: only store.ts uses the kept bytes, and kept-history.ts writes, posts and logs nothing", async () => {
  const src = join(ROOT, "packages");
  const users = [];
  const walk = (dir) => { for (const name of readdirSync(dir)) { const p = join(dir, name); if (name === "node_modules" || name === "dist") continue; if (statSync(p).isDirectory()) walk(p); else if (p.endsWith(".ts") && name !== "kept-history.ts" && readFileSync(p, "utf8").includes("kept-history")) users.push(p.slice(src.length + 1)); } };
  for (const pkg of readdirSync(src)) if (!pkg.startsWith("reference-0.") && statSync(join(src, pkg)).isDirectory()) { try { walk(join(src, pkg, "src")); } catch { /* no src */ } }
  assert.deepEqual(users.sort(), ["core/src/store.ts"], "only store.ts imports the kept bytes");
  const text = readFileSync(join(ROOT, "packages/core/src/kept-history.ts"), "utf8");
  const code = text.split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*\*)/.test(l)).join("\n");
  for (const forbidden of [/writeSync|writeFile|appendFile|createWriteStream|openSync|readSync/, /postMessage|new Worker|transferList|MessageChannel/, /console\.|process\.std(out|err)/, /return (this\.#chunks|scratch|s|chunk|chunks)\s*[;)}]/])
    assert.doesNotMatch(code, forbidden, "kept-history.ts: " + forbidden);
  // Every line naming the chunks or the scratch, outside the class's own bookkeeping, reads, compares or hashes.
  const lines = code.split("\n").filter((l) => /#chunks|scratch/.test(l));
  for (const l of lines) assert.doesNotMatch(l, /tests\?\.|barrier|\bview|export /, "a chunk or the scratch near a test hook or an export: " + l.trim());
});

test("item 13 compare CT12: a recorded run: no buffer given to a callback, a hook, the adapter or a result shares a backing store with the kept bytes", async (t) => {
  assert.ok(await keep({ ...ON, trackBackings: true }));
  const f = await fixture(t), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const recorded = [];
  const { adapter } = countingAdapter((input) => recorded.push(input));
  setH2AwaitHook((...args) => { recorded.push(args); });
  seams.setStoreCutHookForTests((...args) => { recorded.push(args); });
  for (const n of [1, 2, 3]) recorded.push(await shared.run(operation("recorded-" + n), adapter, hooks()));
  setH2AwaitHook(undefined); seams.setStoreCutHookForTests(undefined);
  recorded.push(h2Trace.slice(), account());
  const tracked = seams.keptBackingSharedForTests(undefined).tracked;
  assert.ok(tracked >= 2, "the run kept bytes (chunks and a scratch are tracked): " + tracked);
  const seen = new Set();
  let views = 0;
  const visit = (value, depth) => {
    if (value === null || typeof value !== "object" || seen.has(value) || depth > 12) return;
    seen.add(value);
    if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) { views += 1; assert.equal(seams.keptBackingSharedForTests(value).shared, false, "a buffer handed out shares a backing store with the kept bytes"); return; }
    for (const key of Reflect.ownKeys(value)) { let v; try { v = value[key]; } catch { continue; } visit(v, depth + 1); }
  };
  visit(recorded, 0);
  t.diagnostic(JSON.stringify({ tracked, views, objects: seen.size }));
});

// ---- CT13, CT21 (amended Q8-Q16): the account counts budgeted capacity; the reserve keeps every chunk allocated and charged
const capacity = (size, chunk = CHUNK) => Math.ceil(size / chunk) * (chunk + 1024) + 64 * 1024;
test("item 13 compare CT13 (a): a limit below the history: no chunk allocated, serial passes, the same verdicts", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const base = account();
  const s = await storeFixture(t, { ...ON, boundBytes: (base.grantedBytes ?? 0) + CHUNK + 1024 + 2048 });
  resetStoreCountersForTests();
  const control = s.probe();
  assert.deepEqual([kc().serialPrefixPasses, kc().keptSeeds], [1, 0], "today's serial pass");
  assert.equal(account().chunkAllocations, base.chunkAllocations, "no chunk was allocated");
  assert.ok(account().grantedBytes <= (base.grantedBytes ?? 0) + CHUNK + 1024 + 2048, "never above the limit");
  flipKeepTime(s.file, Math.floor(statSync(s.file).size / 2));
  assert.notEqual(s.probe(), control, "a change is refused, serially");
});

test("item 13 compare CT13 (b): growth the limit refuses returns the whole lease; later checks are serial; the granted figure does not rise", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const base = account();
  const size = statSync((await fixture(t)).local.historyFile).size;
  const limit = (base.grantedBytes ?? 0) + (base.scratchBytes >= CHUNK ? 0 : CHUNK + 1024) + capacity(size) + (CHUNK + 1024); // the history and one chunk more
  const s = await storeFixture(t, { ...ON, boundBytes: limit });
  const control = s.probe();
  assert.ok(s.look().kept.covered > 0, "kept within the limit");
  for (let i = 0; i < 4 && s.look().kept?.holding !== false; i += 1) s.store.append(await s.grant());
  const v = s.look(), peak = account();
  assert.equal(v.kept.holding, false, "the store returned its lease");
  assert.equal(v.kept.chunks, 0, "all of it, never a part");
  assert.ok(peak.grantedBytes <= limit, "never above the limit");
  resetStoreCountersForTests();
  assert.equal(s.probe(), control);
  assert.deepEqual([kc().serialPrefixPasses, kc().keptCompares], [1, 0], "serial from byte zero (denied means serial)");
  assert.equal(account().grantedBytes, peak.grantedBytes, "asking again took nothing more");
});

test("item 13 compare CT13 (c), CT21: several stores: the granted figure never passes the limit; first come; a closed store's chunks serve the next", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true, trackBackings: true }));
  const base = account();
  const fs3 = [await fixture(t), await fixture(t), await fixture(t)];
  const sizes = fs3.map((f) => statSync(f.local.historyFile).size);
  const limit = (base.grantedBytes ?? 0) + (base.scratchBytes >= CHUNK ? 0 : CHUNK + 1024) + capacity(sizes[0]) + capacity(sizes[1]) + Math.floor(capacity(sizes[2]) / 2);
  assert.ok(await keep({ ...ON, boundBytes: limit, trackBackings: true }));
  const stores = fs3.map((f) => { const st = openHistoryStore(f.local.historyFile, { witness: false, [EXECUTION_PREFIX_DIGEST]: true }); enablePooledPrefixChecks(st); return st; });
  t.after(() => { for (const st of stores) { try { st.close(); } catch { /* closed */ } } });
  const within = () => assert.ok(account().grantedBytes <= limit, JSON.stringify(account()));
  for (const st of stores) { st.withExclusiveWriter(() => {}); within(); }
  assert.deepEqual(stores.map((st) => seams.keptHistoryOfStoreForTests(st).kept?.holding === true), [true, true, false], "first come: the third does not fit and stays serial");
  const beforeClose = account();
  stores[0].close();
  stores[0].close();
  assert.equal(beforeClose.grantedBytes - account().grantedBytes, 64 * 1024, "one lease returned once; its chunks stay charged, idle");
  stores[2].withExclusiveWriter(() => {}); within();
  const third = seams.keptHistoryOfStoreForTests(stores[2]).kept;
  assert.equal(third.holding, true, "it asks again at each full check, and now fits, from the idle chunks");
  assert.ok(account().reused - beforeClose.reused > 0, "chunks were reused");
  assert.equal(account().chunkAllocations, beforeClose.chunkAllocations + Math.max(0, third.chunks - Math.ceil(sizes[0] / CHUNK)), "new chunks only for what the idle ones did not cover");
  assert.equal(account().dirtyTakes, 0, "every reused chunk was all zero when the next store received it");
  assert.equal(account().leaseConflicts, 0, "no chunk in two leases");
  stores[1].close(); stores[2].close(); stores[2].close();
  assert.equal(account().liveLeases, base.liveLeases, "no store holds a lease after close");
});

for (const where of ["first", "middle", "last"]) {
  test("item 13 compare CT13 (f), CT21: an allocation that fails at the " + where + " chunk: the chunks before it stay charged and idle; the serial verdict", async (t) => {
    assert.ok(await keep({ ...ON, freshReserve: true }));
    const s = await storeFixture(t, { ...ON, freshReserve: true });
    const pieces = Math.ceil(statSync(s.file).size / CHUNK), at = where === "first" ? 0 : where === "middle" ? Math.floor(pieces / 2) : pieces - 1;
    await keep({ ...ON, allocFault: at });
    const base = account();
    resetStoreCountersForTests();
    const control = s.probe();
    const after = account();
    assert.deepEqual([kc().keptPublished, kc().serialPrefixPasses], [0, 1], "the serial pass");
    assert.equal(s.look().kept?.holding ?? false, false, "nothing kept");
    assert.equal(after.chunkAllocations - base.chunkAllocations, at, "the chunks before the failure were allocated");
    assert.equal(after.idleChunks - base.idleChunks, at, "and are idle in the reserve");
    assert.equal(after.grantedBytes - base.grantedBytes, at * (CHUNK + 1024) + (base.scratchBytes >= CHUNK ? 0 : CHUNK + 1024), "still charged; the never-allocated part of the grant went back");
    flipKeepTime(s.file, Math.floor(statSync(s.file).size / 2));
    assert.notEqual(s.probe(), control, "a change is refused");
  });
}

test("item 13 compare CT21 (unit): a history that shrinks and grows again reuses its chunks; a second or stale return does nothing", async () => {
  const m = await keptModule();
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, freshReserve: true, trackBackings: true }));
  const long = random(10 * C + 3), short = long.subarray(0, 2 * C + 1);
  const a = seeded(m, long).k;
  const afterLong = account();
  assert.equal(a.prepare(short.length), true); const e1 = a.epoch;
  assert.equal(a.fill(short.length, fakeRead(short), () => {}), short.length); assert.equal(a.publish(short.length, short.length, e1), true);
  assert.equal(account().idleChunks - afterLong.idleChunks, 10 - 2, "the chunks beyond the last in use went idle");
  assert.equal(a.prepare(long.length), true); const e2 = a.epoch;
  assert.equal(a.fill(long.length, fakeRead(long), () => {}), long.length); assert.equal(a.publish(long.length, long.length, e2), true);
  assert.equal(account().chunkAllocations, afterLong.chunkAllocations, "grown again from the idle chunks: no new allocation");
  assert.equal(account().grantedBytes, afterLong.grantedBytes, "the granted figure did not rise");
  assert.equal(account().dirtyTakes, 0, "the idle chunks were cleared");
  assert.equal(a.giveUp(), true);
  const once = account();
  assert.equal(a.giveUp(), false, "a second return does nothing");
  assert.deepEqual([account().grantedBytes, account().idleChunks], [once.grantedBytes, once.idleChunks]);
  const b = seeded(m, long).k;
  assert.equal(account().chunkAllocations, afterLong.chunkAllocations, "another store took the returned chunks");
  assert.equal(account().leaseConflicts, 0);
  assert.equal(b.publish(long.length, long.length - 1, b.epoch), false, "a seeding pass that read fewer bytes than the size never publishes");
  const e3 = b.epoch; b.empty();
  assert.equal(b.publish(long.length, long.length, e3), false, "a seeding pass never publishes after the epoch changed");
  b.giveUp();
});

async function childRun(program, { env: extra = {}, nodeOptions = [] } = {}) {
  const env = { ...process.env, ...extra }; delete env.NODE_TEST_CONTEXT;
  for (const [k, v] of Object.entries(extra)) if (v === undefined) delete env[k];
  const base = (env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "" && !/^--max-(old|semi)-space-size/.test(o));
  if (!base.includes("--conditions=irontrellis-test")) base.push("--conditions=irontrellis-test");
  env.NODE_OPTIONS = [...base, ...nodeOptions].join(" ");
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", program], { cwd: ROOT, env, encoding: "utf8", timeout: 180_000 });
  assert.equal(r.status, 0, (r.stdout ?? "") + (r.stderr ?? ""));
  return JSON.parse(r.stdout.trim().split("\n").at(-1));
}
/** A child that builds a history, opens a protected store, runs two full checks and a changed one, and reports. */
const CHILD = (before, options) => [
  'import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";',
  'import { tmpdir } from "node:os"; import { join } from "node:path";',
  'const root = new URL("./packages/core/", "file://" + process.cwd() + "/");',
  'const seams = await import(new URL("test/support/seams-live.mjs", root).href);',
  'const m = await import(new URL("src/kept-history.ts", root).href);',
  'const { openHistoryStore, enablePooledPrefixChecks, EXECUTION_PREFIX_DIGEST } = await import(new URL("src/store.ts", root).href);',
  'const { baseHistory } = await import(new URL("test/support/f5-fixture.mjs", root).href);',
  'let clock = Date.now(); const now = () => (clock += 1);',
  'const dir = mkdtempSync(join(tmpdir(), "item13cmp-child-"));',
  'const { historyFile } = await baseHistory(join(dir, "base"), 3 * 4096 + 500, { now });',
  'await seams.setKeptHistoryForTests(' + JSON.stringify(options) + ');',
  'const out = { entries: 0, errors: [], getterCalls: 0 };',
  before,
  'const store = openHistoryStore(historyFile, { witness: false, [EXECUTION_PREFIX_DIGEST]: true });',
  'enablePooledPrefixChecks(store);',
  'for (let i = 0; i < 2; i += 1) { try { store.withExclusiveWriter(() => { out.entries += 1; }); } catch (error) { out.errors.push(String(error?.code ?? error?.name) + ": " + error?.message); } }',
  'out.getterCallsAtChecks = out.getterCalls;',
  'out.counters = { ...seams.keptHistoryCounters };',
  'out.view = seams.keptHistoryOfStoreForTests(store).kept ?? null;',
  'out.slotPeakAfter = (() => { const d = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account")); return d !== undefined && Object.hasOwn(d, "value") ? d.value?.peakGrantedBytes ?? null : null; })();',
  'out.account = seams.keptHistoryAccountForTests();',
  'const slot = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account"));',
  'out.slot = slot === undefined ? null : Object.hasOwn(slot, "value") ? { data: true, version: slot.value?.version ?? null, granted: slot.value?.grantedBytes ?? null } : { data: false };',
  'out.constants = { first: m.KEPT_HISTORY_FIRST_TRIAL_MIB, proposed: m.KEPT_HISTORY_PROPOSED_MIB, max: m.KEPT_HISTORY_MAX_MIB, setting: m.KEPT_HISTORY_SETTING, version: m.KEPT_HISTORY_ACCOUNT_VERSION };',
  'const bytes = readFileSync(historyFile); bytes[4096 + 7] ^= 1; writeFileSync(historyFile, bytes);',
  'try { store.withExclusiveWriter(() => { out.entries += 1; }); out.changed = "ENTERED"; } catch (error) { out.changed = error?.code ?? error?.name; }',
  'try { store.close(); } catch {} rmSync(dir, { recursive: true, force: true });',
  'process.stdout.write(JSON.stringify(out) + String.fromCharCode(10));',
  'process.exit(0);',
].join("\n");
const serialChild = (out, label) => {
  assert.deepEqual(out.errors, [], label + ": no exception inside a check");
  assert.equal(out.entries, 2, label + ": both writer callbacks ran");
  assert.deepEqual([out.counters.serialPrefixPasses, out.counters.keptSeeds, out.counters.keptCompares], [2, 0, 0], label + ": serial passes");
  assert.equal(out.view?.holding ?? false, false, label + ": nothing kept");
  assert.equal(out.changed, "INVALID_HISTORY", label + ": a changed history is refused, serially");
};

test("item 13 compare: keeping is off by default: without the setting no account is made and every full check is today's serial pass", async () => {
  const out = await childRun(CHILD("", { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: undefined } });
  serialChild(out, "absent");
  assert.equal(out.account.made, false, "no account on the process: today's behavior exactly");
  assert.equal(out.slot, null);
});

for (const value of ["0", "", " ", "abc", "-1", "+1", "1.5", "1e3", "0x10", "00", "01", " 128", "128 ", "16385", "99999", "123456", "128.0"]) {
  test("item 13 compare CT22 the setting " + JSON.stringify(value) + " counts as 0: nothing kept, no account made, serial verdicts", async () => {
    const out = await childRun(CHILD("", { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: value } });
    serialChild(out, JSON.stringify(value));
    assert.equal(out.account.made, false);
  });
}
test("item 13 compare CT22 the setting parser: accepted strings only, tested before any arithmetic", async () => {
  const m = await keptModule();
  assert.equal(m.keptHistorySettingBytes("128"), 128 * 1024 * 1024);
  assert.equal(m.keptHistorySettingBytes("16384"), 16384 * 1024 * 1024);
  assert.equal(m.keptHistorySettingBytes("1"), 1024 * 1024);
  for (const bad of [undefined, "0", "16385", "00", "012", "1 ", " 1", "+1", "-0", "1.0", "1e2", "0x1", "١٢٨", "128\n"]) assert.equal(m.keptHistorySettingBytes(bad), 0, JSON.stringify(bad));
});

test("item 13 compare CT13 (g): the setting at the trial bound (128 MiB): the account's limit is that; the store compares", async () => {
  const out = await childRun(CHILD("", { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.deepEqual(out.constants, { first: 128, proposed: 576, max: 16384, setting: "IRONTRELLIS_KEPT_HISTORY_MIB", version: 2 }, "the named constants");
  assert.equal(out.account.made, true);
  assert.deepEqual(out.slot, { data: true, version: 2, granted: out.account.grantedBytes }, "a data property, numbers only");
  assert.equal(out.account.limitBytes, out.constants.first * 1024 * 1024);
  assert.deepEqual([out.counters.keptSeeds, out.counters.keptPublished, out.counters.keptCompares, out.counters.keptMatches, out.counters.serialPrefixPasses], [1, 1, 1, 1, 0]);
  assert.ok(out.account.grantedBytes > 0 && out.account.grantedBytes <= out.account.limitBytes, JSON.stringify(out.account));
  assert.equal(out.changed, "INVALID_HISTORY");
});

const SYMBOL = 'Symbol.for("irontrellis.kept-history.account")';
for (const [label, before, expectSlot] of [
  ["an accessor that throws", 'Object.defineProperty(process, ' + SYMBOL + ', { get() { out.getterCalls += 1; throw new Error("getter"); }, configurable: false });', { data: false }],
  ["an accessor that returns a well-formed account", 'Object.defineProperty(process, ' + SYMBOL + ', { get() { out.getterCalls += 1; return { version: m.KEPT_HISTORY_ACCOUNT_VERSION, limitBytes: 1 << 26, grantedBytes: 0, peakGrantedBytes: 0 }; }, configurable: false });', { data: false }],
  ["another version's account", 'Object.defineProperty(process, ' + SYMBOL + ', { value: { version: 99, limitBytes: 1 << 26, grantedBytes: 0 }, configurable: false, writable: false });', { data: true, version: 99, granted: 0 }],
  ["malformed figures (a negative limit)", 'Object.defineProperty(process, ' + SYMBOL + ', { value: { version: m.KEPT_HISTORY_ACCOUNT_VERSION, limitBytes: -1, grantedBytes: 0, peakGrantedBytes: 0 }, configurable: false, writable: false });', { data: true, version: "V", granted: 0 }],
  ["malformed figures (a granted figure that is not a whole number)", 'Object.defineProperty(process, ' + SYMBOL + ', { value: { version: m.KEPT_HISTORY_ACCOUNT_VERSION, limitBytes: 1 << 26, grantedBytes: 0.5, peakGrantedBytes: 0.5 }, configurable: false, writable: false });', { data: true, version: "V", granted: 0.5 }],
  ["a figure behind an accessor", 'const acct = { version: m.KEPT_HISTORY_ACCOUNT_VERSION, limitBytes: 1 << 26, peakGrantedBytes: 0 }; Object.defineProperty(acct, "grantedBytes", { get() { out.getterCalls += 1; return 0; } }); Object.defineProperty(process, ' + SYMBOL + ', { value: acct, configurable: false, writable: false });', { data: true, version: "V", granted: 0 }],
  ["an install that throws (a process object that cannot be extended)", "Object.preventExtensions(process);", null],
  ["an install that does not stick", 'const realDefine = Object.defineProperty; Object.defineProperty = (o, k, d) => (o === process && k === ' + SYMBOL + ' ? o : realDefine(o, k, d));', null],
]) {
  test("item 13 compare CT22 (Q9): " + label + ": no kept bytes, no exception in a check, writer callbacks run, the account untouched, no getter invoked", async () => {
    const out = await childRun(CHILD(before, { chunkBytes: 512, minBytes: 0, boundBytes: 1 << 26 }));
    serialChild(out, label);
    assert.equal(out.account.unavailable, true, "the inability is remembered for this copy's life");
    assert.equal(out.getterCallsAtChecks, 0, "no getter was invoked by Core");
    const expected = expectSlot?.version === "V" ? { ...expectSlot, version: out.constants.version } : expectSlot;
    if (expectSlot !== undefined) assert.deepEqual(out.slot?.data === false ? { data: false } : out.slot, expected, "the other account is never displaced, changed or cleared");
  });
}

test("item 13 compare CT13 (d, e): two loaded copies of Core share one account, each with its own reserve and scratch; Core in a worker thread keeps nothing", async () => {
  const program = [
    'import { Worker } from "node:worker_threads";',
    'const root = new URL("./packages/core/", "file://" + process.cwd() + "/");',
    'const seams = await import(new URL("test/support/seams-live.mjs", root).href);',
    'const src = new URL("src/kept-history.ts", root).href;',
    'const m1 = await import(src + "?copy=1"), m2 = await import(src + "?copy=2");',
    'await seams.setKeptHistoryForTests({ chunkBytes: 1024, minBytes: 0, boundBytes: 1 << 20 });',
    'const k1 = new m1.KeptHistory(), k2 = new m2.KeptHistory();',
    'const prepared = [k1.prepare(5000), k2.prepare(5000)];',
    'const both = { ...seams.keptHistoryAccountForTests() };',
    'k1.giveUp(); k2.giveUp();',
    'const after = { ...seams.keptHistoryAccountForTests() };',
    'const inWorker = await new Promise((resolve, reject) => {',
    '  const w = new Worker("import(process.argv.at(-1)).then(async (m) => { const s = await import(process.argv.at(-2)); await s.setKeptHistoryForTests({ chunkBytes: 1024, minBytes: 0, boundBytes: 1 << 20 }); const k = new m.KeptHistory(); const wt = await import(process.argv.at(-3)); wt.parentPort.postMessage({ wanted: m.keptHistoryWanted(5000), prepared: k.prepare(5000), account: s.keptHistoryAccountForTests() }); });", { eval: true, argv: ["node:worker_threads", new URL("test/support/seams-live.mjs", root).href, src + "?copy=3"] });',
    '  w.once("message", resolve); w.once("error", reject);',
    '});',
    'process.stdout.write(JSON.stringify({ prepared, both, after, inWorker }) + String.fromCharCode(10));',
    'process.exit(0);',
  ].join("\n");
  const out = await childRun(program);
  const chunk = 1024 + 1024;
  assert.deepEqual(out.prepared, [true, true]);
  assert.equal(out.both.grantedBytes, 2 * (5 * chunk + 64 * 1024) + 2 * chunk, "one account: five chunks and 64 KiB for each store, one scratch for each copy, each at its budgeted capacity");
  assert.equal(out.after.grantedBytes, 2 * 5 * chunk + 2 * chunk, "after both returns the chunks stay charged, idle in each copy's own reserve");
  assert.equal(out.inWorker.wanted, false, "a worker thread keeps nothing");
  assert.equal(out.inWorker.prepared, false);
  assert.equal(out.inWorker.account.made, false);
});

// ---- CT19 (amended; Astra 154907Z): memory as a test, split in two. (1) Deterministic: this mechanism's own backing, the
// leases and the reuse, from the account and the test view, over 16 rounds of open, check, refused reload and close: no lease
// after close, a plateau of granted capacity, backing and allocations. (2) Process memory, paired: the same rounds in a child
// with keeping on and in a child with keeping off (the serial control), unforced (no collection); the rise of arrayBuffers and
// RSS over round two is recorded for both, and the kept arm may exceed the control by no more than CS5's 64 MiB.
const CT19_CHILD = (bound) => [
  'import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";',
  'import { tmpdir } from "node:os"; import { join } from "node:path";',
  'const root = new URL("./packages/core/", "file://" + process.cwd() + "/");',
  'const seams = await import(new URL("test/support/seams-live.mjs", root).href);',
  'const { openHistoryStore, enablePooledPrefixChecks, EXECUTION_PREFIX_DIGEST } = await import(new URL("src/store.ts", root).href);',
  'const { baseHistory } = await import(new URL("test/support/f5-fixture.mjs", root).href);',
  'let clock = Date.now(); const now = () => (clock += 1);',
  'const dir = mkdtempSync(join(tmpdir(), "item13cmp-mem-"));',
  'const files = [];',
  'for (let i = 0; i < 3; i += 1) files.push((await baseHistory(join(dir, "b" + i), 2 * 1024 * 1024 + 4321, { now })).historyFile);',
  'await seams.setKeptHistoryForTests({ chunkBytes: 256 * 1024, minBytes: 0, boundBytes: ' + bound + ' });',
  'const rounds = [], bad = [];',
  'const sample = (label) => { const a = seams.keptHistoryAccountForTests(); if (!((a.grantedBytes ?? 0) <= ' + bound + ')) bad.push(label); const mu = process.memoryUsage(); return { label, granted: a.grantedBytes ?? 0, leases: a.liveLeases, idle: a.idleChunks, allocations: a.chunkAllocations, backing: a.allocatedBytes, ab: mu.arrayBuffers, rss: mu.rss }; };',
  'for (let round = 0; round < 16; round += 1) {',
  '  const stores = files.map((f) => { const s = openHistoryStore(f, { witness: false, [EXECUTION_PREFIX_DIGEST]: true }); enablePooledPrefixChecks(s); return s; });',
  '  for (const s of stores) { s.withExclusiveWriter(() => {}); s.withExclusiveWriter(() => {}); }',
  '  const i = round % 3, b = readFileSync(files[i]); b[100] ^= 1; writeFileSync(files[i], b);',
  '  try { stores[i].withExclusiveWriter(() => {}); } catch { /* refused: a reload that ends with an error returns the lease */ }',
  '  b[100] ^= 1; writeFileSync(files[i], b);',
  '  const open = sample("open " + round);',
  '  for (const s of stores) s.close();',
  '  rounds.push({ open, closed: sample("closed " + round) });',
  '}',
  'rmSync(dir, { recursive: true, force: true });',
  'process.stdout.write(JSON.stringify({ rounds, bad }) + String.fromCharCode(10));',
  'process.exit(0);',
].join("\n");
test("item 13 compare CT19 (1, deterministic): 16 rounds of open, check, refused reload and close: no lease after close; granted, backing and allocations on a plateau", async () => {
  const out = await childRun(CT19_CHILD(16 * 1024 * 1024));
  assert.deepEqual(out.bad, [], "the granted figure never passed the limit");
  for (const r of out.rounds) assert.equal(r.closed.leases, 0, "no store holds a lease after close: " + r.closed.label);
  const plateau = out.rounds[1].closed;
  for (const r of out.rounds.slice(1)) {
    assert.equal(r.closed.granted, plateau.granted, "granted stays on its plateau: " + r.closed.label);
    assert.equal(r.closed.backing, plateau.backing, "this mechanism's backing stays on its plateau: " + r.closed.label);
    assert.equal(r.closed.allocations, plateau.allocations, "no new chunk after the first rounds: " + r.closed.label);
    assert.ok(r.closed.idle > 0, "the idle chunks stay");
  }
  assert.ok(plateau.backing <= plateau.granted, "the backing is within the grant");
});
/** CT19 (2): the same rounds, 24 of them, sampled at every round as found, then once after forced collections. */
const CT19_PROCESS = (bound) => CT19_CHILD(bound).replace("round < 16", "round < 24").replace("rmSync(dir, { recursive: true, force: true });",
  "globalThis.gc(); await new Promise((r) => setTimeout(r, 100)); globalThis.gc(); const g = seams.keptHistoryAccountForTests(), m = process.memoryUsage(); rounds.push({ open: { label: 'after collection', ab: m.arrayBuffers, rss: m.rss, backing: g.allocatedBytes ?? 0, peak: g.peakGrantedBytes ?? 0 }, closed: { leases: 0 } }); rmSync(dir, { recursive: true, force: true });");
test("item 13 compare CT19 (2, process memory, paired with the serial control): on the plateau the kept arm exceeds the control by no more than its charge plus 64 MiB; after collection only the reserve remains", async (t) => {
  // Astra 154907Z: on Node 22 the largest sample over round two rose by 28 to 54 MiB with keeping and 37 MiB with a zero
  // bound, while this mechanism's backing stayed fixed: samples as found follow the collector, not the kept bytes. So the
  // two arms are compared by the medians of the second half of the rounds, and once after forced collections.
  // RSS follows the collector and the machine: on GitHub's Node 22 the control alone read 213 MiB in one run and 271 MiB in the
  // next. So if the first pair is over the limit, two more pairs are measured, and the median of the three differences decides.
  const pair = async () => [await childRun(CT19_PROCESS(16 * 1024 * 1024), { nodeOptions: ["--expose-gc"] }), await childRun(CT19_PROCESS(0), { nodeOptions: ["--expose-gc"] })];
  const [kept, serial] = await pair();
  const MiB = 1024 * 1024, median = (xs) => { const s = [...xs].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
  const plateau = (out, key) => median(out.rounds.slice(12, 24).map((r) => r.open[key])) / MiB;
  const end = (out) => out.rounds.at(-1).open;
  const figures = { node: process.version, keptAb: plateau(kept, "ab"), serialAb: plateau(serial, "ab"), keptRss: plateau(kept, "rss"), serialRss: plateau(serial, "rss"),
    keptAbAfterGc: end(kept).ab / MiB, serialAbAfterGc: end(serial).ab / MiB, keptBacking: end(kept).backing / MiB, keptPeak: end(kept).peak / MiB };
  t.diagnostic(JSON.stringify(figures));
  assert.equal(end(serial).backing, 0, "the serial control allocated no kept bytes");
  assert.ok(figures.keptAb - figures.serialAb <= figures.keptPeak + 64, "arrayBuffers on the plateau: " + JSON.stringify(figures));
  const over = [figures.keptRss - figures.serialRss];
  if (over[0] > figures.keptPeak + 64) {
    for (let n = 0; n < 2; n += 1) { const [k, s] = await pair(); over.push(plateau(k, "rss") - plateau(s, "rss")); }
    t.diagnostic("RSS differences of three pairs: " + JSON.stringify(over));
  }
  assert.ok(median(over) <= figures.keptPeak + 64, "RSS on the plateau (CS5's form): " + JSON.stringify({ ...figures, over }));
  assert.ok(figures.keptAbAfterGc - figures.serialAbAfterGc <= figures.keptBacking + 4, "after collection the kept arm holds no more buffers than its reserve: " + JSON.stringify(figures));
});

test("item 13 compare: the measurement interface (lane A, CM3): the account on the process, numbers only, read through its descriptor", async () => {
  const m = await keptModule();
  assert.equal(m.KEPT_HISTORY_ACCOUNT_KEY, Symbol.for("irontrellis.kept-history.account"));
  assert.equal(m.KEPT_HISTORY_ACCOUNT_VERSION, 2, "version 2: the peak figure was added (Astra 154907Z, CM3)");
  assert.equal(m.KEPT_HISTORY_FIRST_TRIAL_MIB, 128);
  assert.equal(m.KEPT_HISTORY_PROPOSED_MIB, 576);
  assert.equal(m.KEPT_HISTORY_MAX_MIB, 16384);
  assert.equal(m.KEPT_HISTORY_CHUNK_BYTES, 1024 * 1024);
  assert.equal(m.KEPT_HISTORY_CHUNK_OVERHEAD_BYTES, 1024);
  assert.equal(m.KEPT_HISTORY_STORE_BYTES, 64 * 1024);
  assert.equal(m.KEPT_HISTORY_MIN_BYTES, 1024 * 1024);
  assert.ok(await keep(ON));
  const b = new m.KeptHistory(); assert.equal(b.prepare(4000), true);
  const slot = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account"));
  assert.ok(Object.hasOwn(slot, "value") && slot.writable === false && slot.configurable === false, "an own data property that cannot be written or reconfigured");
  assert.deepEqual(Object.keys(slot.value).sort(), ["grantedBytes", "limitBytes", "peakGrantedBytes", "version"]);
  assert.ok(slot.value.peakGrantedBytes >= slot.value.grantedBytes, "the peak is never below the balance");
  for (const v of Object.values(slot.value)) assert.equal(typeof v, "number", "numbers only, never bytes or functions");
  b.giveUp();
});

// ---- Astra 20261212T140603Z (her confirmation of ADDENDUM-01): the four details, red first.
// (1) The scratch is reserved at the first seed, once per copy, as part of the all-capacity-first reservation: both edges
// of the 128 MiB trial with real 1 MiB chunks (126 chunks fit with the scratch, 127 do not), and two copies.
const EDGE = (body) => [
  'const root = new URL("./packages/core/", "file://" + process.cwd() + "/");',
  'const seams = await import(new URL("test/support/seams-live.mjs", root).href);',
  'const src = new URL("src/kept-history.ts", root).href;',
  'const setup = () => seams.setKeptHistoryForTests({ minBytes: 0 });',
  'const MiB = 1024 * 1024, KiB = 1024;',
  'const view = () => { const a = seams.keptHistoryAccountForTests(); return { granted: a.grantedBytes, limit: a.limitBytes, chunkAllocations: a.chunkAllocations, scratch: a.scratchBytes }; };',
  body,
  'process.exit(0);',
].join("\n");
for (const [chunks, fits] of [[126, true], [127, false]]) {
  test("item 13 compare (Astra 140603Z 1): at the trial bound of 128 MiB a history of " + chunks + " chunks " + (fits ? "fits with the scratch" : "does not fit: serial, and no unallocated credit consumed"), async () => {
    const out = await childRun(EDGE([
      'const m = await import(src); await setup();',
      'const k = new m.KeptHistory();',
      'const prepared = k.prepare(' + chunks + ' * MiB);',
      'process.stdout.write(JSON.stringify({ prepared, after: view(), wanted: m.keptHistoryWanted(' + chunks + ' * MiB) }) + String.fromCharCode(10));',
    ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
    assert.equal(out.after.limit, 128 * 1024 * 1024);
    assert.equal(out.prepared, fits);
    if (fits) assert.equal(out.after.granted, (chunks * 1025 + 64 + 1025) * 1024, "the chunks, the lease and the scratch, each at its budgeted capacity, within the limit");
    else {
      // ADDENDUM-02 section 3 (1): a request that cannot be granted with the scratch is denied whole: no credit is taken.
      assert.equal(out.after.granted, 0, "denied whole: the scratch, the lease and the chunks consumed nothing (131,264 KiB > 131,072)");
      assert.equal(out.after.chunkAllocations, 0, "no chunk was allocated");
    }
    assert.equal(out.after.scratch, fits ? 1024 * 1024 : 0, fits ? "the scratch was reserved with the first request, before any comparison" : "no scratch either");
  });
}
test("item 13 compare (Astra 140603Z 1, ADDENDUM-02 3.1): one store of 63 chunks in each of two copies, each with its own scratch, needs 131,328 KiB: the second is denied whole", async () => {
  const out = await childRun(EDGE([
    'const m1 = await import(src + "?copy=1"), m2 = await import(src + "?copy=2"); await setup();',
    'const a = new m1.KeptHistory(); const first = a.prepare(63 * MiB); const afterFirst = view();',
    'const c = new m2.KeptHistory(); const second = c.prepare(63 * MiB);',
    'process.stdout.write(JSON.stringify({ first, afterFirst, second, afterSecond: view() }) + String.fromCharCode(10));',
  ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.equal(out.first, true);
  assert.equal(out.afterFirst.granted, (1025 + 64 + 63 * 1025) * 1024, "65,664 KiB: the scratch, the lease and 63 chunks");
  assert.equal(out.second, false, "the second copy's own scratch, lease and chunks would need 131,328 KiB in all");
  assert.equal(out.afterSecond.granted, out.afterFirst.granted, "denied whole: no credit taken");
});

test("item 13 compare (Astra 140603Z 1): two stores of 63 chunks fit one copy (130,303 KiB) but not two copies (131,328 KiB): the second copy is serial", async () => {
  const out = await childRun(EDGE([
    'const m1 = await import(src + "?copy=1"), m2 = await import(src + "?copy=2"); await setup();',
    'const a = new m1.KeptHistory(), b = new m1.KeptHistory();',
    'const one = [a.prepare(63 * MiB), b.prepare(63 * MiB)]; const oneView = view();',
    'b.giveUp();',
    'const beforeOther = view(); const c = new m2.KeptHistory(); const other = c.prepare(63 * MiB);',
    'process.stdout.write(JSON.stringify({ one, oneView, beforeOther, other, afterOther: view() }) + String.fromCharCode(10));',
  ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.deepEqual(out.one, [true, true], "two stores of 63 chunks in one copy");
  assert.equal(out.oneView.granted, 130303 * 1024);
  assert.equal(out.other, false, "the other copy's own scratch would cross the limit: serial");
  assert.equal(out.afterOther.granted, out.beforeOther.granted, "the denial consumed no credit");
});

// (2) Shrink: the surplus is split off before the shorter seed publishes; the new seed is usable; an old return never
// clears a live buffer.
test("item 13 compare (Astra 140603Z 2): a shorter seed keeps its accepted prefix usable; a stale return clears no live buffer", async () => {
  const m = await keptModule();
  assert.ok(await keep({ chunkBytes: C, minBytes: 0, boundBytes: 1 << 20, freshReserve: true }));
  const long = random(10 * C + 3), short = long.subarray(0, 4 * C + 1);
  const { k: a } = seeded(m, long);
  assert.equal(a.prepare(short.length), true);
  const e = a.epoch;
  assert.equal(a.fill(short.length, fakeRead(short), () => {}), short.length);
  assert.equal(a.publish(short.length, short.length, e), true);
  assert.deepEqual(a.compare(short.length, fakeRead(short)), { equal: true, complete: true, readBytes: short.length, comparedBytes: short.length }, "the shorter seed is usable");
  const changed = Buffer.from(short); changed[3 * C] ^= 1;
  assert.equal(a.compare(short.length, fakeRead(changed)).equal, false);
  assert.equal(a.viewForTests().chunks, 5, "only the surplus beyond the new length went back");
  assert.equal(a.giveUp(), true);
  const { k: b } = seeded(m, long);
  assert.equal(a.giveUp(), false, "a stale return does nothing");
  assert.deepEqual(b.compare(long.length, fakeRead(long)), { equal: true, complete: true, readBytes: long.length, comparedBytes: long.length }, "the other store's live chunks were not cleared by the stale return");
  b.giveUp();
});

// (3) The account's fields: version and limit cannot be replaced; the granted balance is a checked number that cannot be
// turned into an accessor; the backing this mechanism allocated is counted apart from the process's arrayBuffers.
test("item 13 compare (Astra 140603Z 3): the installed account: version and limit non-replaceable; the balance a checked number; this mechanism's backing never above the grant", async () => {
  const out = await childRun(EDGE([
    'const m = await import(src);',
    'await seams.setKeptHistoryForTests({ minBytes: 0, chunkBytes: 4096, allocProbe: (a) => { const v = seams.keptHistoryAccountForTests(); if (v.allocatedBytes > v.grantedBytes) bad.push(v); } });',
    'const bad = [];',
    'const k = new m.KeptHistory(); const prepared = k.prepare(40000);',
    'const acct = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account")).value;',
    'const d = (n) => { const x = Object.getOwnPropertyDescriptor(acct, n); return { writable: x.writable, configurable: x.configurable, data: Object.hasOwn(x, "value") }; };',
    'const fields = { version: d("version"), limitBytes: d("limitBytes"), grantedBytes: d("grantedBytes") };',
    'const attempts = { setLimit: Reflect.set(acct, "limitBytes", 1), setVersion: Reflect.set(acct, "version", 2), accessor: Reflect.defineProperty(acct, "grantedBytes", { get() { return 0; } }), extra: Reflect.set(acct, "chunks", []) };',
    'const v = seams.keptHistoryAccountForTests();',
    'process.stdout.write(JSON.stringify({ prepared, fields, attempts, keys: Object.keys(acct).sort(), allocated: v.allocatedBytes, granted: v.grantedBytes, bad }) + String.fromCharCode(10));',
  ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.equal(out.prepared, true);
  assert.deepEqual(out.fields, { version: { writable: false, configurable: false, data: true }, limitBytes: { writable: false, configurable: false, data: true }, grantedBytes: { writable: true, configurable: false, data: true } });
  // Version 2 adds peakGrantedBytes, a writable, non-configurable number (Astra 154907Z, CM3).
  assert.deepEqual(out.attempts, { setLimit: false, setVersion: false, accessor: false, extra: false }, "nothing can be replaced or added");
  assert.deepEqual(out.keys, ["grantedBytes", "limitBytes", "peakGrantedBytes", "version"]);
  assert.deepEqual(out.bad, [], "at every allocation this mechanism's backing was within the grant");
  assert.equal(out.allocated, 10 * 4096 + 1024 * 1024 * 0 + 4096, "ten chunks and the scratch, at the test chunk size");
  assert.ok(out.allocated <= out.granted);
});

// ---- Astra 20261212T154907Z (code review of b587fce6) and 20261212T155023Z (GO for ADDENDUM-03: C16 and I1), red first.
// Q13: every unsuccessful reload returns the lease at once: a throw after the adoption, a throw before it, the early
// error return; the original refusal is kept; the 64 KiB comes back once; the chunks stay charged and serve another store
// at once, before the failed store is closed.
test("item 13 compare Q13: a reload refused after its adoption returns the lease at once; another store reuses the chunks before the failed store closes", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const f = await fixture(t), other = await fixture(t);
  const historyId = core.historyIdOfGenesis(f.owner.exportHistory()[0]);
  const opts = { witness: false, [EXECUTION_PREFIX_DIGEST]: true };
  const s = openHistoryStore(f.local.historyFile, { ...opts, historyId }), b = openHistoryStore(other.local.historyFile, opts);
  t.after(() => { s.close(); b.close(); });
  enablePooledPrefixChecks(s); enablePooledPrefixChecks(b);
  s.withExclusiveWriter(() => {});
  const held = account(), chunks = seams.keptHistoryOfStoreForTests(s).kept.chunks;
  // A tight limit: the other store can seed only from the chunks the refused store gives back.
  assert.ok(await keep({ ...ON, boundBytes: held.grantedBytes + 64 * 1024 }));
  copyFileSync(other.local.historyFile, f.local.historyFile + ".other"); renameSync(f.local.historyFile + ".other", f.local.historyFile);
  assert.throws(() => s.withExclusiveWriter(() => assert.fail("no writer callback on a refused reload")), { code: "HISTORY_IDENTITY_MISMATCH" }, "the original refusal is kept");
  const refused = account();
  assert.equal(seams.keptHistoryOfStoreForTests(s).kept.holding, false, "the refused store holds no lease");
  assert.equal(held.grantedBytes - refused.grantedBytes, 64 * 1024, "the lease's 64 KiB came back once; the chunks stay charged");
  assert.equal(refused.idleChunks - held.idleChunks, chunks, "its chunks are cleared and idle");
  resetStoreCountersForTests();
  b.withExclusiveWriter(() => {});
  assert.deepEqual([kc().keptPublished, kc().serialPrefixPasses], [1, 0], "the other store seeded at once, before the refused store closed");
  assert.equal(account().chunkAllocations, refused.chunkAllocations, "from the returned chunks, with no new allocation");
});

test("item 13 compare Q13: a reload that throws before its adoption (an unreadable history) returns the lease", async (t) => {
  const s = await storeFixture(t, { ...ON, freshReserve: true });
  const control = s.probe();
  assert.equal(s.look().kept.holding, true);
  const before = account();
  const { chmodSync } = await import("node:fs");
  chmodSync(s.file, 0);
  t.after(() => { try { chmodSync(s.file, 0o600); } catch { /* removed with its folder */ } });
  const refused = s.probe();
  chmodSync(s.file, 0o600);
  assert.notEqual(refused, control, "refused: " + refused);
  assert.equal(s.look().kept.holding, false, "the failed reload returned the lease");
  assert.equal(before.grantedBytes - account().grantedBytes, 64 * 1024, "the lease's 64 KiB came back once");
});

test("item 13 compare Q13: the early error return of a reload (a defect in the history) returns the lease", async (t) => {
  const s = await storeFixture(t, { ...ON, freshReserve: true });
  const control = s.probe();
  const original = readFileSync(s.file);
  flipKeepTime(s.file, Math.floor(original.length / 2));
  assert.notEqual(s.probe(), control);
  assert.equal(s.look().kept?.holding ?? false, false, "no lease after a reload that ended with an error");
  writeFileSync(s.file, original);
});

// C16 and I1 (ADDENDUM-03): a store that has a session's owner is not seeded, before the usable fast path and before any
// account lookup, request or grant; the session tail and the session writer empty at their entry and stage nothing.
async function sessionFixture(t, options = ON) {
  assert.ok(await keep(options), "the store has the compare path");
  const f = await fixture(t);
  const { openMutableSessionHistoryStore, withSessionRead, sessionStoreDiagnostics } = await import("../src/store.ts");
  const store = openMutableSessionHistoryStore(f.local.historyFile, { witness: false, fsync: false });
  enablePooledPrefixChecks(store);
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const row = () => {
    const d = sessionStoreDiagnostics(store), a = account(), k = seams.keptHistoryOfStoreForTests(store).kept, c = kc();
    return { mode: d.mode, serial: c.serialPrefixPasses, seeds: c.keptSeeds, published: c.keptPublished, compares: c.keptCompares, matches: c.keptMatches,
      covered: k?.covered ?? -1, holding: k?.holding ?? false, granted: a.grantedBytes ?? 0, staged: c.keptStaged, commits: c.keptCommits, emptied: c.keptEmptied,
      beside: c.keptBesideOwner, gaveUp: c.keptGiveUps, tails: d.tailCommits, commands: d.mutableCommits };
  };
  return { f, file: f.local.historyFile, store, row, read: (fn) => withSessionRead(store, fn), diag: sessionStoreDiagnostics };
}

test("item 13 compare CT23 (a), red first: a store with a session's owner: one plain serial pass and no request first; then a seed; then a comparison", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  const start = s.row();
  assert.equal(start.mode, "SESSION");
  const rows = [];
  for (let i = 0; i < 3; i += 1) { s.store.appendAll([]); rows.push(s.row()); }
  t.diagnostic(JSON.stringify({ start, rows }));
  assert.deepEqual([rows[0].mode, rows[0].serial, rows[0].seeds, rows[0].published, rows[0].covered, rows[0].granted], ["ORDINARY", 1, 0, 0, -1, start.granted], "the first full check, with the owner present, is one plain serial pass with no request to the reserve");
  assert.deepEqual([rows[1].seeds, rows[1].published], [1, 1], "the second, without an owner, seeds");
  assert.deepEqual([rows[2].compares, rows[2].matches], [1, 1], "the third compares");
  assert.equal(rows[2].beside, 0, "no staging or commit with an owner present");
});

test("item 13 compare CT23 (b), red first: the active borrow: a rejected nested command caught inside a session read leaves no kept bytes beside the live owner", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  const start = s.row();
  s.read(() => assert.throws(() => s.store.appendAll([]), { code: "READ_UNAVAILABLE" }));
  const after = s.row();
  t.diagnostic(JSON.stringify({ start, after }));
  assert.deepEqual([after.mode, after.serial, after.seeds, after.published, after.covered, after.granted], ["SESSION", 1, 0, 0, -1, start.granted], "the owner is still there, and nothing is kept beside it");
});

test("item 13 compare CT23 (b), control: the same rejection escaping the session read: nothing usable", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  assert.throws(() => s.read(() => s.store.appendAll([])), { code: "READ_UNAVAILABLE" });
  assert.equal(s.row().covered, -1);
});

test("item 13 compare CT10 (a, b), session halves: another writer's tail and an invalid tail in a session store: zero staging, zero commits, the serial verdicts", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  s.read(() => assert.throws(() => s.store.appendAll([]), { code: "READ_UNAVAILABLE" }));
  await s.f.owner.createAgent({ id: "session-tail:1" });
  const head = s.store.head();
  const tail = s.row();
  assert.ok(head.position > 0);
  assert.equal(tail.mode, "SESSION");
  assert.equal(tail.tails, 1, "the session's own tail path took the tail");
  assert.deepEqual([tail.staged, tail.commits, tail.covered], [0, 0, -1], "nothing staged, nothing committed, nothing kept");
  const bytes = readFileSync(s.file);
  appendForged(s.file);
  assert.throws(() => s.store.head(), { code: "INVALID_HISTORY" }, "the invalid tail is refused, as on the serial path");
  assert.deepEqual([s.row().staged, s.row().commits], [0, 0]);
  writeFileSync(s.file, bytes);
});

/** CT23 (c): usable kept bytes forced beside a live owner: the test hook makes one full check without the owner and puts it back. */
async function forcedBesideOwner(t) {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  assert.ok(seams.forceFullCheckForTests(s.store), "the one-shot full check matched");
  const forced = s.row();
  assert.equal(forced.mode, "SESSION");
  assert.ok(forced.covered > 0, "forced: usable kept bytes beside a live owner: " + JSON.stringify(forced));
  resetStoreCountersForTests();
  return s;
}
for (const throws of [false, true]) test("item 13 compare CT23 (c), the test hook itself: the session's owner is back after it, " + (throws ? "also when its check throws" : "after a check that matched"), async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  const before = s.diag(s.store), real = seams.STORE_COUNTERS.count, sentinel = new Error("item 13 sentinel");
  if (throws) {
    // Counting is the one call of the check that a test can make fail outside its own catches: at the publication of the seed.
    seams.STORE_COUNTERS.count = (name, amount) => { if (name === "keptPublished") throw sentinel; return real(name, amount); };
    try { assert.throws(() => seams.forceFullCheckForTests(s.store), (error) => error === sentinel); } finally { seams.STORE_COUNTERS.count = real; }
  } else assert.equal(seams.forceFullCheckForTests(s.store), true);
  assert.ok(s.row().covered > 0, "the check ran without the owner: it kept bytes");
  const after = s.diag(s.store);
  assert.deepEqual([after.mode, after.sessionsOpened], ["SESSION", before.sessionsOpened], "the same session, none opened anew");
  assert.equal(s.read((state) => state.head.position), s.store.head().position, "the owner answers a session read");
  resetStoreCountersForTests();
  s.read(() => assert.throws(() => s.store.appendAll([]), { code: "READ_UNAVAILABLE" }));
  const next = s.row();
  assert.deepEqual([next.mode, next.serial, next.seeds, next.compares, next.covered, next.holding], ["SESSION", 1, 0, 0, -1, false], "the next check sees the owner: serial, and the forced bytes are gone");
});
test("item 13 compare CT23 (c): forced kept bytes beside an owner: the session tail empties at its entry, stages and commits nothing", async (t) => {
  const s = await forcedBesideOwner(t);
  await s.f.owner.createAgent({ id: "forced-tail:1" });
  s.store.head();
  const r = s.row();
  assert.equal(r.tails, 1);
  assert.deepEqual([r.covered, r.staged, r.commits, r.beside], [-1, 0, 0, 0], "emptied at the entry; nothing staged or committed");
  assert.ok(r.emptied >= 1);
});
test("item 13 compare CT23 (c): an actual session commit, then forced kept bytes beside the owner: the command stages nothing; the promotion clears them and returns the lease; then a seed, then a comparison", async (t) => {
  // Astra (early check of 75aa8f24): the earlier form reached ORDINARY with zero session commits. Here the session's own
  // writer commits first (an unpooled mutable session store commits inside the owner's append without promoting), and the
  // commit is counted; only then are pooled checks enabled and kept bytes forced beside the owner (test-only seam).
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const f = await fixture(t);
  const { openMutableSessionHistoryStore, sessionStoreDiagnostics } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } = await import("../src/signer.ts");
  const signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const reader = openHistoryStore(f.local.historyFile, { witness: false, inspect: true });
  const domain = reader.state().genesis.domain;
  reader.close();
  const store = openMutableSessionHistoryStore(f.local.historyFile, { witness: false, fsync: false });
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const look = () => seams.keptHistoryOfStoreForTests(store).kept;
  const data = { grant: { authorityId: "commit", rootAuthorityId: "commit", granteeId: "bea", grantorId: "operations", independent: true, kind: "PERMISSION",
    constraints: { actions: ["read"], resources: ["commit:1"], expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } } };
  resetStoreCountersForTests();
  store.append(await signControlEvent(signer, { id: "event:commit", type: "AUTHORITY_GRANTED", timestamp: 1001, data }, domain, store.head(), "sha256"));
  const committed = sessionStoreDiagnostics(store);
  assert.equal(committed.mode, "SESSION", "still a session store");
  assert.equal(committed.mutableCommits, 1, "an actual session commit happened, inside the owner's append");
  assert.ok(readFileSync(f.local.historyFile, "utf8").includes("event:commit"), "and it is in the history");
  assert.deepEqual([kc().keptStaged, kc().keptCommits, kc().keptBesideOwner], [0, 0, 0], "the session command staged and committed nothing");
  // Kept bytes forced beside the owner (the test hook makes one full check without it and puts it back).
  enablePooledPrefixChecks(store);
  assert.ok(seams.forceFullCheckForTests(store), "the one-shot full check matched");
  assert.equal(sessionStoreDiagnostics(store).mode, "SESSION");
  assert.ok(look().covered > 0 && look().holding, "forced: usable kept bytes and a lease beside the live owner");
  const before = account();
  resetStoreCountersForTests();
  // The promotion, by itself (readAll promotes and makes no full check): the session's owner goes, the kept bytes are
  // emptied and the lease returned (ADDENDUM-03).
  store.readAll();
  const promoted = sessionStoreDiagnostics(store), afterPromotion = look();
  assert.equal(promoted.mode, "ORDINARY", "promoted");
  assert.equal(promoted.lastPromotion, "readAll");
  assert.equal(kc().keptCompares, 0, "the forced bytes were never compared against");
  assert.ok(afterPromotion === undefined || (afterPromotion.covered === -1 && afterPromotion.holding === false), "the promotion cleared the kept bytes and returned the lease: " + JSON.stringify(afterPromotion));
  assert.equal(before.grantedBytes - account().grantedBytes, 64 * 1024, "exactly the lease's 64 KiB came back");
  resetStoreCountersForTests();
  store.withExclusiveWriter(() => {});
  assert.deepEqual([kc().keptSeeds, kc().keptPublished, kc().keptCompares], [1, 1, 0], "the next full check, without an owner, seeds");
  resetStoreCountersForTests();
  store.withExclusiveWriter(() => {});
  assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 1], "the one after compares");
});
test("item 13 compare CT23 (c), CT11: forced kept bytes beside an owner: the promotion empties them, and the next full check seeds, never compares against them", async (t) => {
  const s = await forcedBesideOwner(t);
  s.store.withExclusiveWriter(() => {});
  const r = s.row();
  assert.equal(r.mode, "ORDINARY");
  // The promotion empties the forced bytes; since the source change of 3c1369b8 it also returns the lease (counted as a give-up).
  assert.ok(r.emptied + r.gaveUp >= 1, "the promotion emptied (or gave back) the forced bytes");
  assert.equal(r.compares, 0, "no comparison against the forced bytes");
});
test("item 13 compare CT23 (c), CT11: forced kept bytes beside an owner: close returns the lease", async (t) => {
  const s = await forcedBesideOwner(t);
  s.store.close();
  assert.equal(s.row().holding, false);
});

// Q9, C14 and the peak (Astra 154907Z): an existing account must have the installed descriptor contract and
// 0 <= granted <= limit; once established, the account's limit is the one process-wide choice; a peak figure is kept.
test("item 13 compare Q9: an existing account with replaceable fields, or with granted above its limit, is refused: serial", async () => {
  for (const [label, before] of [
    ["replaceable fields", 'Object.defineProperty(process, Symbol.for("irontrellis.kept-history.account"), { value: { version: m.KEPT_HISTORY_ACCOUNT_VERSION, limitBytes: 1 << 26, grantedBytes: 0, peakGrantedBytes: 0 }, configurable: false, writable: false });'],
    ["granted above its limit", 'Object.defineProperty(process, Symbol.for("irontrellis.kept-history.account"), { value: Object.preventExtensions(Object.defineProperties({}, { version: { value: m.KEPT_HISTORY_ACCOUNT_VERSION, enumerable: true }, limitBytes: { value: 16 * 1024 * 1024, enumerable: true }, grantedBytes: { value: 17 * 1024 * 1024, writable: true, enumerable: true }, peakGrantedBytes: { value: 17 * 1024 * 1024, writable: true, enumerable: true } })), configurable: false, writable: false });'],
  ]) {
    const out = await childRun(CHILD(before + ' out.wantedBefore = m.keptHistoryWanted(4096);', { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
    serialChild(out, label);
    assert.equal(out.wantedBefore, false, label + ": not wanted");
    assert.equal(out.account.unavailable, true, label + ": unavailable for this copy");
  }
});

test("item 13 compare C14: once an account is established, a copy whose own setting reads 0 uses it (one process-wide choice)", async () => {
  const out = await childRun(EDGE([
    'const m1 = await import(src + "?copy=1");',
    'await seams.setKeptHistoryForTests({ minBytes: 0, chunkBytes: 4096 });',
    'const a = new m1.KeptHistory(); const first = a.prepare(10000);',
    'process.env.IRONTRELLIS_KEPT_HISTORY_MIB = "0";',
    'const m2 = await import(src + "?copy=2");',
    'await seams.setKeptHistoryForTests({ minBytes: 0, chunkBytes: 4096 });',
    'const b = new m2.KeptHistory(); const second = b.prepare(10000);',
    'process.stdout.write(JSON.stringify({ first, second, limit: view().limit }) + String.fromCharCode(10));',
  ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.deepEqual(out, { first: true, second: true, limit: 128 * 1024 * 1024 }, "the established limit holds for every copy");
});

test("item 13 compare CM3: the account keeps a peak over every grant update, reservations included; grantedBytes is the current balance", async () => {
  const out = await childRun(EDGE([
    'const m = await import(src);',
    'await seams.setKeptHistoryForTests({ minBytes: 0, chunkBytes: 4096 });',
    'const acct = () => { const v = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account")).value; return { granted: v.grantedBytes, peak: v.peakGrantedBytes }; };',
    'const k = new m.KeptHistory(); k.prepare(10000); const live = acct(); k.giveUp(); const closed = acct();',
    'await seams.setKeptHistoryForTests({ minBytes: 0, chunkBytes: 4096, allocFault: 3 });',
    'const j = new m.KeptHistory(); const failed = j.prepare(10 * 4096); const afterFault = acct();',
    'process.stdout.write(JSON.stringify({ live, closed, failed, afterFault }) + String.fromCharCode(10));',
  ].join("\n")), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  const chunk = 4096 + 1024;
  assert.equal(out.live.granted, 3 * chunk + chunk + 64 * 1024, "three chunks, the scratch and the lease");
  assert.equal(out.live.peak, out.live.granted);
  assert.equal(out.closed.granted, out.live.granted - 64 * 1024, "the balance falls by the lease's 64 KiB at close");
  assert.equal(out.closed.peak, out.live.granted, "the peak stays");
  assert.equal(out.failed, false);
  assert.equal(out.afterFault.peak, out.closed.granted + 64 * 1024 + (10 - 3) * chunk, "the peak includes the whole reservation of the failed request (idle chunks reused first)");
  assert.equal(out.afterFault.granted, out.closed.granted + 3 * chunk, "after the failure only the three chunks allocated before it stay charged (idle); the rest of the reservation went back");
});


// ---- Lane A's arm F (b587fce6 on shani-07, 12 Dec 2026): a history that fits under the bound, then grows past it. The
// growth's request is denied and the store gives its lease back: a give-up, counted once (it was not counted). From then
// on each full check asks once (Q6, Q15), is denied (counted as keptDenied) and makes today's serial pass, with no
// allocation; a close returns nothing more; once capacity is there again, the next full check seeds.
test("item 13 compare (lane A arm F): growth past the bound is one counted give-up; each later check asks once, is denied and is serial; close returns nothing more", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const base = account();
  const size = statSync((await fixture(t)).local.historyFile).size;
  const limit = (base.grantedBytes ?? 0) + (base.scratchBytes >= CHUNK ? 0 : CHUNK + 1024) + capacity(size) + (CHUNK + 1024);
  const s = await storeFixture(t, { ...ON, boundBytes: limit });
  const control = s.probe();
  assert.equal(s.look().kept.holding, true, "seeded and published under the bound");
  resetStoreCountersForTests();
  let before = account().grantedBytes, drop;
  for (let i = 0; i < 6 && s.look().kept.holding; i += 1) {
    s.store.append(await s.grant());
    if (!s.look().kept.holding) drop = before - account().grantedBytes;
    before = account().grantedBytes;
  }
  assert.equal(s.look().kept.holding, false, "the growth past the bound gave the lease back");
  assert.equal(kc().keptGiveUps, 1, "the give-up is counted, once");
  assert.equal(drop, 64 * 1024, "exactly the lease's 64 KiB came back; the chunks stay charged");
  const held = account();
  resetStoreCountersForTests();
  for (let i = 0; i < 3; i += 1) assert.equal(s.probe(), control);
  assert.deepEqual([kc().serialPrefixPasses, kc().keptDenied, kc().keptPublished, kc().keptCompares, kc().keptGiveUps], [3, 3, 0, 0, 0], "each later check asked once, was denied and was serial");
  assert.deepEqual([account().grantedBytes, account().chunkAllocations], [held.grantedBytes, held.chunkAllocations], "a denied request takes no credit and allocates nothing");
  // Capacity there again (a larger test bound): the next full check seeds from the idle chunks (asking again is by design).
  assert.ok(await keep({ ...ON, boundBytes: limit + 4 * (CHUNK + 1024) }));
  resetStoreCountersForTests();
  assert.equal(s.probe(), control);
  assert.deepEqual([kc().keptDenied, kc().keptPublished], [0, 1], "with room again the store seeds");
  const live = account();
  s.store.close();
  assert.equal(live.grantedBytes - account().grantedBytes, 64 * 1024, "close returns exactly the lease's 64 KiB (no credit was left unallocated)");
});

// ---- Astra 20261212T180607Z (re-review of a06fd079): the Q9 slot and peak, CT23 (b, c) completed, CT11 release and
// replacement apart from close, and the retry under Q6/Q15 at a fixed bound.
const VALID_ACCOUNT = (granted, peak, limit = "16 * 1024 * 1024") => 'Object.preventExtensions(Object.defineProperties({}, { version: { value: m.KEPT_HISTORY_ACCOUNT_VERSION, enumerable: true }, limitBytes: { value: ' + limit + ', enumerable: true }, grantedBytes: { value: ' + granted + ', writable: true, enumerable: true }, peakGrantedBytes: { value: ' + peak + ', writable: true, enumerable: true } }))';
const PLACE = (account, slot) => 'Object.defineProperty(process, Symbol.for("irontrellis.kept-history.account"), { value: ' + account + ', ' + slot + ' }); out.slotPeakBefore = Object.getOwnPropertyDescriptor(process, Symbol.for("irontrellis.kept-history.account")).value.peakGrantedBytes;';
for (const [label, before] of [
  ["a valid account under a writable slot", PLACE(VALID_ACCOUNT(0, 0), "writable: true, configurable: false")],
  ["a valid account under a configurable slot", PLACE(VALID_ACCOUNT(0, 0), "writable: false, configurable: true")],
  ["an impossible peak (peak 17 MiB above a 16 MiB limit)", PLACE(VALID_ACCOUNT(0, "17 * 1024 * 1024"), "writable: false, configurable: false")],
  ["granted above the peak", PLACE(VALID_ACCOUNT("1024 * 1024", 0), "writable: false, configurable: false")],
  ["a peak of the wrong type (a string)", PLACE(VALID_ACCOUNT(0, '"0"'), "writable: false, configurable: false")],
]) {
  test("item 13 compare Q9 (Astra 180607Z 1): " + label + ": refused on adoption; the account unchanged; the copy serial", async () => {
    const out = await childRun(CHILD(before + ' out.wantedBefore = m.keptHistoryWanted(4096);', { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
    serialChild(out, label);
    assert.equal(out.wantedBefore, false, label + ": not wanted");
    assert.equal(out.account.unavailable, true, label + ": unavailable for this copy");
    assert.equal(out.slot.granted, label.startsWith("granted above") ? 1024 * 1024 : 0, label + ": the balance unchanged");
    assert.equal(out.slotPeakAfter, out.slotPeakBefore, label + ": the peak unchanged");
  });
}
test("item 13 compare Q9 (Astra 180607Z 1), control: a valid account under a fixed slot is adopted, charged and used", async () => {
  const out = await childRun(CHILD(PLACE(VALID_ACCOUNT(0, 0, "128 * 1024 * 1024"), "writable: false, configurable: false"), { chunkBytes: 512, minBytes: 0 }), { env: { IRONTRELLIS_KEPT_HISTORY_MIB: "128" } });
  assert.deepEqual(out.errors, []);
  assert.equal(out.account.unavailable, false, "adopted");
  assert.deepEqual([out.counters.keptSeeds, out.counters.keptPublished, out.counters.keptCompares, out.counters.serialPrefixPasses], [1, 1, 1, 0], "seeded, then compared");
  assert.ok(out.account.grantedBytes > 0 && out.account.peakGrantedBytes >= out.account.grantedBytes, JSON.stringify(out.account));
  assert.equal(out.changed, "INVALID_HISTORY");
});

test("item 13 compare CT23 (c), command entry (Astra 180607Z 2): kept bytes forced beside an unpooled session's owner, then an actual session command: emptied at its entry; nothing staged or committed", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const f = await fixture(t);
  const { openMutableSessionHistoryStore, sessionStoreDiagnostics } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } = await import("../src/signer.ts");
  const signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const reader = openHistoryStore(f.local.historyFile, { witness: false, inspect: true });
  const domain = reader.state().genesis.domain;
  reader.close();
  const store = openMutableSessionHistoryStore(f.local.historyFile, { witness: false, fsync: false });
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const look = () => seams.keptHistoryOfStoreForTests(store).kept;
  const data = { grant: { authorityId: "entry", rootAuthorityId: "entry", granteeId: "bea", grantorId: "operations", independent: true, kind: "PERMISSION",
    constraints: { actions: ["read"], resources: ["entry:1"], expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } } };
  const event = await signControlEvent(signer, { id: "event:entry", type: "AUTHORITY_GRANTED", timestamp: 1001, data }, domain, store.head(), "sha256");
  // One test-only full check, made without the owner, forces usable kept bytes beside it.
  assert.ok(seams.forceFullCheckForTests(store), "the one-shot full check matched");
  assert.equal(sessionStoreDiagnostics(store).mode, "SESSION");
  assert.ok(look().covered > 0 && look().holding, "forced: usable kept bytes and a lease beside the owner");
  resetStoreCountersForTests();
  store.append(event);
  const d = sessionStoreDiagnostics(store);
  assert.equal(d.mode, "SESSION", "still a session store");
  assert.equal(d.mutableCommits, 1, "an actual session commit");
  assert.equal(look().covered, -1, "the command emptied the kept bytes at its entry");
  assert.deepEqual([kc().keptStaged, kc().keptCommits, kc().keptBesideOwner], [0, 0, 0], "nothing staged or committed beside the owner");
});

// Astra 192021Z: the pending state is set just before the promotion's real guard and restored after it, so these rows fail
// if the real guard call is removed (the earlier seam threw a synthetic error after the guard).
test("item 13 compare CT23 (b), pending command (Astra 180607Z 3, 192021Z): a simulated pending session command at the promotion's real guard, after the full check: SESSION stays; one serial pass, no seed, no lease, no balance change", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  const start = s.row();
  seams.pendingCommandAtNextPromotionForTests(s.store);
  assert.throws(() => s.store.appendAll([]), { code: "READ_UNAVAILABLE" });
  const after = s.row();
  assert.deepEqual([after.mode, after.serial, after.seeds, after.published, after.covered, after.holding, after.granted], ["SESSION", 1, 0, 0, -1, false, start.granted]);
});
// Astra 20261212T200736Z (optional): the hook is one-shot and restores the session-command state. After the simulated
// pending command the next locked call, not rearmed, succeeds and promotes; the two after it seed, then compare.
test("item 13 compare CT23 (b), pending command, recovery (Astra 200736Z): the refusal names SESSION_PENDING_COMMAND; the next call recovers; then a seed, then a comparison", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  resetStoreCountersForTests();
  seams.pendingCommandAtNextPromotionForTests(s.store);
  assert.throws(() => s.store.appendAll([]), (error) => error?.code === "READ_UNAVAILABLE" && error?.detail?.reason === "SESSION_PENDING_COMMAND");
  s.store.appendAll([]);
  const recovered = s.row();
  assert.deepEqual([recovered.mode, recovered.serial, recovered.seeds, recovered.holding], ["ORDINARY", 2, 0, false], "not rearmed: the next call succeeds and promotes; still serial and no lease (the owner was present at its check)");
  s.store.appendAll([]);
  assert.deepEqual([s.row().seeds, s.row().published], [1, 1], "then a seed");
  resetStoreCountersForTests();
  s.store.appendAll([]);
  assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 1], "then a comparison");
});
test("item 13 compare CT23 (b), pending command, with kept bytes forced beside the owner: the same real-guard failure leaves none of them: C16 gave up the bytes and the lease before the check", async (t) => {
  const s = await forcedBesideOwner(t);
  const forced = s.row();
  assert.ok(forced.covered > 0 && forced.holding, "the figures show kept bytes and a lease beside an owner: " + JSON.stringify(forced));
  seams.pendingCommandAtNextPromotionForTests(s.store);
  assert.throws(() => s.store.appendAll([]), { code: "READ_UNAVAILABLE" });
  const after = s.row();
  assert.deepEqual([after.mode, after.serial, after.seeds, after.compares, after.covered, after.holding, after.gaveUp], ["SESSION", 1, 0, 0, -1, false, 1]);
  assert.equal(forced.granted - after.granted, 64 * 1024, "exactly the lease's 64 KiB came back");
});

test("item 13 compare CT11, release (Astra 180607Z 3): a sentinel thrown from a session read releases the owner and returns exactly the lease, before any close", async (t) => {
  const s = await forcedBesideOwner(t);
  const before = account();
  const sentinel = new Error("item 13 sentinel");
  let caught;
  try { s.read(() => { throw sentinel; }); } catch (error) { caught = error; }
  assert.equal(caught, sentinel, "the sentinel itself came back");
  const r = s.row();
  assert.equal(r.mode, "ORDINARY", "the session's owner was released");
  assert.deepEqual([r.covered, r.holding], [-1, false], "the release cleared the kept bytes and returned the lease");
  assert.equal(before.grantedBytes - account().grantedBytes, 64 * 1024, "exactly the lease's 64 KiB, before any close");
});

test("item 13 compare CT11, replacement (Astra 180607Z 3): a reload that replaces the session's owner returns the lease once", async (t) => {
  const s = await forcedBesideOwner(t);
  const opened = s.diag(s.store).sessionsOpened, before = account();
  seams.reloadForTests(s.store);
  const d = s.diag(s.store), r = s.row();
  assert.equal(d.mode, "SESSION", "a new owner");
  assert.equal(d.sessionsOpened, opened + 1, "one owner replaced by one owner");
  assert.deepEqual([r.covered, r.holding], [-1, false], "nothing kept beside the new owner");
  assert.equal(before.grantedBytes - account().grantedBytes, 64 * 1024, "the lease's 64 KiB returned once");
});

// Astra 192021Z: the adoption's own return, apart from the release of an old owner. The owner is released first (a sentinel
// from a session read); one test-only full check seeds the unchanged history while the store has no owner; then a reload
// adopts a new owner with no prior owner to release: the adoption alone must clear the kept bytes and return the lease.
// The check is forced before the normal stale recovery (test seam); ordinary calls are not claimed to take this path.
test("item 13 compare CT11, adoption without a prior owner (Astra 192021Z): the adoption alone returns the lease", async (t) => {
  const s = await sessionFixture(t, { ...ON, freshReserve: true });
  const sentinel = new Error("item 13: release for a test");
  assert.throws(() => s.read(() => { throw sentinel; }), (error) => error === sentinel);
  const noOwner = s.diag(s.store);
  assert.deepEqual([noOwner.activeSessionOwners, noOwner.mode], [0, "ORDINARY"], "no owner left");
  assert.ok(seams.forceFullCheckForTests(s.store), "seeded while ownerless");
  const before = s.row();
  assert.ok(before.holding && before.covered > 0);
  resetStoreCountersForTests();
  seams.reloadForTests(s.store);
  const after = s.row(), d = s.diag(s.store);
  const v = { opened: d.sessionsOpened - noOwner.sessionsOpened, released: d.sessionsReleased - noOwner.sessionsReleased, owners: d.activeSessionOwners, mode: after.mode,
    covered: after.covered, held: after.holding, returned: before.granted - after.granted, giveUps: after.gaveUp };
  t.diagnostic(JSON.stringify(v));
  assert.deepEqual([v.opened, v.released, v.owners, v.mode, v.covered, v.held, v.returned, v.giveUps], [1, 0, 1, "SESSION", -1, false, 65536, 1], "one new owner, no release, nothing kept, the lease returned once by the adoption");
});

test("item 13 compare Q6/Q15 retry at a fixed bound (Astra 180607Z): after a give-up the store asks once per full check and is denied; when a peer closes it seeds from the idle chunks, then compares", async (t) => {
  assert.ok(await keep({ ...ON, freshReserve: true }));
  const base = account();
  const fa = await fixture(t), fb = await fixture(t);
  const sizes = [fa, fb].map((f) => statSync(f.local.historyFile).size);
  const limit = (base.grantedBytes ?? 0) + (base.scratchBytes >= CHUNK ? 0 : CHUNK + 1024) + capacity(sizes[0]) + capacity(sizes[1]) + (CHUNK + 1024);
  const s = await storeFixture(t, { ...ON, boundBytes: limit });
  const peer = openHistoryStore(fb.local.historyFile, { witness: false, [EXECUTION_PREFIX_DIGEST]: true });
  enablePooledPrefixChecks(peer);
  t.after(() => { try { peer.close(); } catch { /* closed */ } });
  const control = s.probe();
  peer.withExclusiveWriter(() => {});
  assert.equal(seams.keptHistoryOfStoreForTests(peer).kept.holding, true, "the peer keeps bytes");
  resetStoreCountersForTests();
  for (let i = 0; i < 6 && s.look().kept.holding; i += 1) s.store.append(await s.grant());
  assert.equal(s.look().kept.holding, false);
  assert.equal(kc().keptGiveUps, 1, "one give-up");
  const after = account();
  resetStoreCountersForTests();
  for (let i = 0; i < 3; i += 1) assert.equal(s.probe(), control);
  assert.deepEqual([kc().keptDenied, kc().serialPrefixPasses, kc().keptPublished], [3, 3, 0], "three checks: three requests, three denials, three serial passes, the same verdict");
  assert.equal(account().chunkAllocations, after.chunkAllocations, "no new backing");
  peer.close();
  resetStoreCountersForTests();
  assert.equal(s.probe(), control);
  assert.deepEqual([kc().keptPublished, kc().keptDenied], [1, 0], "the peer's chunks served the same store: it seeded, at the same bound");
  assert.equal(account().chunkAllocations, after.chunkAllocations, "from the idle chunks, with no new allocation");
  resetStoreCountersForTests();
  assert.equal(s.probe(), control);
  assert.deepEqual([kc().keptCompares, kc().keptMatches], [1, 1], "and compared at the next check");
});

// ---- CT15, CT16: the suite's own tests, untouched, with keeping forced on their small histories
test("item 13 compare CT15/CT16: the suite's tamper, parity, refusal and witness-stall tests, untouched, pass with the comparison forced", { timeout: 1_700_000 }, async (t) => {
  const files = ["packages/core/test/h2-pooled-matrix.test.mjs", "packages/core/test/h2-shared-refusal.test.mjs", "packages/core/test/h2-shared-witness-staged.test.mjs"];
  const LIMIT_S = 1_650, childEnv = { ...process.env, IRONTRELLIS_TEST_KEPT_HISTORY: "512:0:67108864" };
  delete childEnv.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [join(ROOT, "scripts/with-test-seams.mjs"), "--test", "--test-reporter=tap", "--experimental-strip-types", ...files.map((f) => join(ROOT, f))],
    { cwd: ROOT, encoding: "utf8", env: childEnv, timeout: LIMIT_S * 1000, maxBuffer: 256 * 1024 * 1024 });
  const out = (r.stdout ?? "") + (r.stderr ?? "");
  // Every result by its name, green or red, in one form on every Node: a red one is never lost with a cut message.
  const results = out.match(/^\s*(?:not )?ok \d+ .*$/gm) ?? [];
  t.diagnostic("the forced run, " + results.length + " results:\n" + results.map((line) => line.trim()).join("\n"));
  // The whole output first, then a message that names the red rows: a cut message once lost the only name.
  const whole = r.status === 0 ? "" : join(mkdtempSync(join(tmpdir(), "item13-ct15-")), "output.txt");
  if (whole !== "") writeFileSync(whole, out);
  // What a red row printed about itself (its own line stands above its result) comes along too: on 24 December the MR-413 row was
  // red here and its line, with the renewals and the final code, was lost with the temporary folder.
  const lines = out.split("\n"), said = [];
  lines.forEach((line, i) => {
    if (!/^\s*not ok /.test(line)) return;
    for (let k = i - 1; k >= 0 && !/^\s*(?:\.\.\.$|(?:not )?ok )/.test(lines[k]); k--) if (/^\s*# \{/.test(lines[k])) said.push(lines[k].trim().slice(0, 8000));
  });
  // A run that its time limit cut off has no red row, so the message says it. Node names a row only when it has ended: the one that was running is the next one.
  const cut = r.error?.code === "ETIMEDOUT" ? "\ncut off by its time limit after " + LIMIT_S + " s; the last row that ended: " + (results.at(-1)?.trim() ?? "none") + "; the next one was running" : "";
  assert.equal(r.status, 0, "whole output: " + whole + cut + "\nthe red rows said: " + (said.join("\n") || "nothing") + "\nred: " + (out.match(/^\s*not ok .*(?:\n(?!\s*(?:not )?ok ).*){0,30}/gm) ?? ["none named"]).join("\n").slice(0, 6000) + "\nend: " + out.slice(-3000));
  const traces = [...out.matchAll(/ITEM13-KEPT (\{[^\n]*\})/g)].map((x) => JSON.parse(x[1]));
  assert.ok(traces.length >= files.length, "every test process reported: " + traces.length);
  // Amended: primed cases (a first full check seeds, the next ones compare), and the seeding checks covered apart.
  assert.ok(traces.every((tr) => tr.keptCompares > 0 && tr.keptMatches > 0), "comparisons ran in every file: " + JSON.stringify(traces));
  assert.ok(traces.every((tr) => tr.keptSeeds > 0 && tr.keptPublished > 0), "seeding passes ran and published in every file: " + JSON.stringify(traces));
  // CT23 (d): no staging and no commit in any store that has a session's owner, in the whole forced run.
  assert.ok(traces.every((tr) => tr.keptBesideOwner === 0), "no staging or commit beside a session's owner: " + JSON.stringify(traces.map((tr) => tr.keptBesideOwner)));
});
