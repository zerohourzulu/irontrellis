// CHECKPOINT-READER-PINS, explicit cosign (reader-pins-cosign.ts) and per-key coverage (cache-coverage.ts readerPinCoverage);
// design 01 "explicit cosign and independent computation", Astra-Sec conditions 20261110T162921Z items 3-5, addendum 04,
// Astra-Sec AMEND 20261110T205237Z items 1, 2 and 5, ruling 20261110T205535Z (b). Real fake witnesses over HTTP for the
// addendum-04 cases: no callback stands in for the store's own witness status.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
const { createLocalOwner, createLocalDomain, openLocalOwner, openHistoryStore, authorizeControlEvent, ownerKeyDigest, readSnapshotFiles, readerPinsPathFor, pub, S, O1, O2, N1, N2, X1, H, twoReaders, open, attestBase, plant } = await import("./helpers/reader-pins-fixture.mjs");

const { cosignReaderPin } = await import("../src/reader-pins-cosign.ts");
const { readReaderPins } = await import("../src/reader-pins.ts");
/** S(p) with a call counter, an optional gate the signature waits for, and an optional action once it has signed. */
function counted(p, { gate, after } = {}) {
  const base = S(p); let calls = 0;
  const signer = { keyId: base.keyId, scheme: base.scheme, credential: base.credential, signHash: async (hash) => {
    calls += 1; if (gate !== undefined) await gate;
    const signature = await base.signHash(hash);
    if (after !== undefined) await after();
    return signature;
  } };
  return { signer, calls: () => calls };
}
const historyIdOf = (file) => { const s = openHistoryStore(file, { witness: false }); try { return s.state().eventHistoryHashes[0]; } finally { s.close(); } };
const cacheOf = (h) => readReaderPins(readerPinsPathFor(h.historyFile), historyIdOf(h.historyFile));
/** The bytes of everything canonical beside the history: the history, .head and the anchor log (absent → null). */
const canonical = (file) => [file, `${file}.head`, `${file}.anchors`].map((p) => (existsSync(p) ? readFileSync(p) : null));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- the basic contract
test("cosign: owner:2 computes and signs the base itself; owner:2 then resumes; .head and the history are untouched", async (t) => {
  const h = await twoReaders(t);
  const before = canonical(h.historyFile);
  const { signer, calls } = counted(O2);
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.equal(calls(), 1);
  assert.deepEqual([result.keyId, result.position, result.cache.unchanged], ["owner:2", readSnapshotFiles(h.historyFile).base.position, false]);
  assert.equal(open(h.historyFile, S(O2)).loadedBy, "CHECKPOINT_RESUME");
  assert.deepEqual(canonical(h.historyFile), before);
  const again = await cosignReaderPin({ historyFile: h.historyFile, signer: S(O2) });
  assert.equal(again.cache.unchanged, true, "the same tuple again is a no-op");
});

test("cosign signs the root the history has, never a supplied or cached one", async (t) => {
  const h = await twoReaders(t);
  const honest = attestBase(h.historyFile, O2);
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer: S(O2), position: honest.base });
  assert.deepEqual([result.attestation.stateRoot, result.attestation.projectionHead, result.attestation.head], [honest.attestation.stateRoot, honest.attestation.projectionHead, honest.attestation.head]);
});

for (const [name, setup, who, reason] of [
  ["a key that is not an owner key", (t) => twoReaders(t), X1, "NOT_OWNER_KEY_AT_POSITION"],
  ["a checkpoint threshold of two", (t) => twoReaders(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" }), O2, "RESUME_ROOT_RULE"],
]) {
  test(`cosign refuses ${name} before any signer call; nothing is cached`, async (t) => {
    const h = await setup(t);
    const { signer, calls } = counted(who);
    await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer, position: 2 }), (e) => e.code === "READER_PIN_NOT_QUALIFIED" && e.detail?.reason === reason);
    assert.equal(calls(), 0, "no signer call");
    assert.equal(cacheOf(h).status, "ABSENT");
  });
}

// ---------------------------------------------------------------- AMEND item 1: the facade owns its configuration
for (const extra of [{ storeOptions: { acceptRollback: true } }, { acceptRollback: true }, { allowUnpinned: true }, { witness: false }, { inspect: true },
  { storeOptions: { witness: false } }, { renewWitness: async () => {} }, { trust: "CHECKPOINT_RESUME" }]) {
  test(`cosign refuses the option ${Object.keys(extra)[0]} before anything is opened: zero signer calls, files byte-identical`, async (t) => {
    const h = await twoReaders(t);
    const before = canonical(h.historyFile);
    const { signer, calls } = counted(O2);
    await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer, ...extra }), (e) => e.code === "INVALID_INPUT" && e.detail?.option === Object.keys(extra)[0]);
    assert.equal(calls(), 0);
    assert.deepEqual(canonical(h.historyFile), before);
    assert.equal(cacheOf(h).status, "ABSENT");
  });
}
test("cosign refuses an inherited or accessor option (own data properties only)", async (t) => {
  const h = await twoReaders(t);
  const { signer, calls } = counted(O2);
  const inherited = Object.create({ acceptRollback: true }); inherited.historyFile = h.historyFile; inherited.signer = signer;
  // An inherited option is not read at all: the open is the history's default, and the cosign succeeds without it.
  await cosignReaderPin(inherited);
  const accessor = { signer }; Object.defineProperty(accessor, "historyFile", { enumerable: true, get: () => h.historyFile });
  await assert.rejects(cosignReaderPin(accessor), (e) => e.code === "INVALID_INPUT" && e.detail?.option === "historyFile");
  assert.equal(calls(), 1);
});
for (const [name, damage, code] of [
  ["a missing pin", (f) => rmSync(`${f}.head`), /PIN|ROLLBACK|INVALID_HISTORY|HEAD/],
  ["a malformed pin", (f) => writeFileSync(`${f}.head`, "{not json", { mode: 0o600 }), /PIN|ROLLBACK|INVALID_HISTORY|HEAD/],
  ["a rolled-back history (truncated under a newer .head)", null, /ROLLBACK/],
]) {
  test(`cosign over ${name}: the history's own validation refuses, zero signer calls, nothing written`, async (t) => {
    const h = await twoReaders(t);
    if (damage === null) {
      const older = readFileSync(h.historyFile);
      const o1 = openLocalOwner({ ...h.config, signer: S(O1) }); await o1.createAgent({ id: "later" }); o1.close();
      writeFileSync(h.historyFile, older, { mode: 0o600 }); // the pin now names a head the file no longer has
    } else damage(h.historyFile);
    const before = canonical(h.historyFile);
    const { signer, calls } = counted(O2);
    await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer }), (e) => code.test(String(e.code)));
    assert.equal(calls(), 0);
    assert.deepEqual(canonical(h.historyFile), before, "history, .head and anchors byte-identical");
    assert.equal(existsSync(readerPinsPathFor(h.historyFile)), false);
  });
}
test("cosign captures the signer once: changing the caller's object while it signs changes nothing used", async (t) => {
  const h = await twoReaders(t);
  let reads = 0;
  const base = S(O2), signer = {};
  for (const key of ["keyId", "scheme", "credential"]) Object.defineProperty(signer, key, { enumerable: true, get: () => { reads += 1; return base[key]; } });
  Object.defineProperty(signer, "signHash", { enumerable: true, get: () => { reads += 1; return async (x) => { signer.keyIdOverride = "x:1"; return base.signHash(x); }; } });
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.equal(reads, 4, "keyId, scheme, credential and signHash read once each");
  assert.equal(result.keyId, "owner:2");
});

test("cosign passes the signing context through: exactly one signer call, with purpose head-attestation (Astra-Sec 215055Z)", async (t) => {
  const h = await twoReaders(t);
  const base = S(O2), contexts = [];
  const signer = { keyId: base.keyId, scheme: base.scheme, credential: base.credential, signHash: async (hash, context) => { contexts.push(context); return base.signHash(hash, context); } };
  await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.deepEqual(contexts, [{ purpose: "head-attestation" }]);
});
test("cosign through the command custody backend: the signer process is asked once, for purpose head-attestation (never unspecified)", async (t) => {
  const custody = await import("../src/custody/index.ts");
  const { commandSignerScript } = await import("./helpers/ssh-agent.mjs");
  const h = await twoReaders(t);
  const dir = join(h.historyFile, ".."), log = join(dir, "purposes.log");
  writeFileSync(log, "");
  const script = commandSignerScript(dir, `0x${(0xa002).toString(16).padStart(64, "0")}`, "ok", "signer-o2.mjs", { logFile: log });
  const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:2", publicKey: O2.credential, signer: { kind: "command", argv: [process.execPath, script] } }));
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.equal(result.keyId, "owner:2");
  assert.deepEqual(readFileSync(log, "utf8").trim().split("\n"), ["head-attestation"]);
});

// ---------------------------------------------------------------- ruling (b): the whole tip and snapshot are bound
// A rotation to an equivalent policy written differently (an explicit STATE_CHECKPOINT: 1): checkpoints still need one key.
const policyRotation = async (h) => { const o = openLocalOwner({ ...h.config, signer: S(O1) }); await o.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 1 }, recovery: "COMMITTED_NEXT_KEYS" } }); o.close(); };
for (const [name, during] of [
  ["an exact append (a checkpoint at the tip)", async (h) => { const o = openLocalOwner({ ...h.config, signer: S(O1) }); await o.checkpoint(); o.close(); }],
  ["an unrelated append (a new agent)", async (h) => { const o = openLocalOwner({ ...h.config, signer: S(O1) }); await o.createAgent({ id: "unrelated" }); o.close(); }],
  ["a snapshot replacement (no append)", async (h) => { rmSync(`${h.historyFile}.state`); rmSync(`${h.historyFile}.state.journal`, { force: true }); open(h.historyFile, S(O1)); }],
  ["a snapshot file swapped for a byte-identical copy (a new file, same base)", async (h) => { const f = `${h.historyFile}.state`, bytes = readFileSync(f); rmSync(f); writeFileSync(f, bytes, { mode: 0o600 }); }],
  ["a policy rotation", policyRotation],
  ["a checkpoint threshold rising to two", async (h) => { const o = openLocalOwner({ ...h.config, signer: S(O1) }); await o.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" } }); o.close(); }],
]) {
  test(`cosign while ${name} happens: READER_PIN_STATE_CHANGED, nothing published or re-signed`, async (t) => {
    const h = await twoReaders(t);
    let release; const gate = new Promise((r) => { release = r; });
    const { signer, calls } = counted(O2, { gate });
    const pending = cosignReaderPin({ historyFile: h.historyFile, signer });
    await sleep(50);
    await during(h);
    release();
    await assert.rejects(pending, (e) => e.code === "READER_PIN_STATE_CHANGED");
    assert.equal(calls(), 1, "signed once; the signature was dropped, never re-signed");
    assert.equal(cacheOf(h).status, "ABSENT", "nothing published");
  });
}

// ---------------------------------------------------------------- addendum 04: the owned witness renewal (real witnesses)
/** twoReaders with a required (requireOnOpen) witness: every default open needs a current witness view. */
async function witnessedReaders(t, witnessCount = 1) {
  const witnesses = [];
  for (let i = 0; i < witnessCount; i += 1) { const w = await startFakeWitness({ name: `pins-${i}`, seed: 9700 + i }); t.after(() => w.close()); witnesses.push(w); }
  const policy = { witnesses: [{ url: witnesses[0].url, verifierKey: witnesses[0].verifierKey }], mode: "sync", requireOnOpen: true, cacheMs: 0, maxUnwitnessedEvents: 1000 }; // cacheMs 0: no owner-sealed answer opens the gate; every read past 1 s asks
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-w-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = Date.now();
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1) };
  const handle = await createLocalOwner({ ...config, witness: policy, signer: S(O1), nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1), pub(O2)], nextKeyDigests: [ownerKeyDigest(pub(N1)), ownerKeyDigest(pub(N2))], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent(S(O1), prepared)]);
  await handle.checkpoint(); await handle.flush(); handle.close();
  open(config.historyFile, S(O1));
  const addWitness = async (w) => { const o = openLocalOwner({ ...config, signer: S(O1) }); try { await o.checkWitnesses?.(); await o.addWitness({ url: w.url, verifierKey: w.verifierKey }); } finally { o.close(); } };
  return { config, historyFile: config.historyFile, witnesses, addWitness };
}

test("addendum 04 (1): a required witness and a signer slower than 1,000 ms: renewal after the signer, then the locked recheck; published", async (t) => {
  const h = await witnessedReaders(t);
  let afterSign = 0;
  const { signer } = counted(O2, { gate: sleep(1200), after: () => { afterSign = h.witnesses[0].state.requests.length; } });
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.ok(h.witnesses[0].state.requests.length > afterSign, "the witness was asked again after the signer returned (the owned renewal)");
  assert.equal(cacheOf(h).entries.length, 1);
  assert.equal(result.keyId, "owner:2");
});

test("addendum 04 (2): the witness becomes unavailable after the signer: WITNESS_UNAVAILABLE, no attestation returned, no cache, .head unchanged", async (t) => {
  const h = await witnessedReaders(t);
  const before = canonical(h.historyFile);
  const { signer, calls } = counted(O2, { gate: sleep(1100), after: () => { h.witnesses[0].down = true; } });
  await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer }), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.reason === "UNREACHABLE", "the renewal's own answer (the witness did not answer), not the locked gate's NOT_CHECKED");
  assert.equal(calls(), 1);
  assert.equal(existsSync(readerPinsPathFor(h.historyFile)), false);
  assert.deepEqual(canonical(h.historyFile), before);
});

test("addendum 04 (3): the binding changes once during the renewal: one restart, every file fact re-read; the moved tip discards the signature", async (t) => {
  const h = await witnessedReaders(t, 2);
  const [w0, w1] = h.witnesses;
  const { signer, calls } = counted(O2, { gate: sleep(1100), after: () => { w0.onRequest = () => h.addWitness(w1); } });
  await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer }), (e) => e.code === "READER_PIN_STATE_CHANGED");
  assert.equal(calls(), 1, "never re-signed");
  assert.ok(w1.state.requests.length > 0, "the restarted check asked the newly bound witness");
  assert.equal(existsSync(readerPinsPathFor(h.historyFile)), false);
});

test("addendum 04 (4): the binding changes again in the restarted check: bounded NOT_CHECKED, nothing published, no further retry", async (t) => {
  const h = await witnessedReaders(t, 3);
  const [w0, w1, w2] = h.witnesses;
  const { signer, calls } = counted(O2, { gate: sleep(1100), after: () => {
    w0.onRequest = async () => { await h.addWitness(w1); w1.onRequest = () => h.addWitness(w2); };
  } });
  await assert.rejects(cosignReaderPin({ historyFile: h.historyFile, signer }), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.reason === "NOT_CHECKED" && /binding kept changing/.test(e.message), "the renewal's bounded churn refusal, not the locked gate's");
  assert.equal(calls(), 1);
  assert.equal(existsSync(readerPinsPathFor(h.historyFile)), false);
});

test("addendum 04 (5): no required witness and an asynchronous signer: the post-sign checks only, no network wait", async (t) => {
  const h = await twoReaders(t);
  const { signer } = counted(O2, { gate: sleep(300) });
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  assert.equal(result.keyId, "owner:2");
  assert.equal(cacheOf(h).entries.length, 1);
});

// ---------------------------------------------------------------- per-key coverage (AMEND item 5: present vs qualified)
const { readerPinCoverage } = await import("../src/cache-coverage.ts");
const row = (coverage, keyId) => coverage.readers.find((r) => r.keyId === keyId);

test("coverage names each key's root source and position at the current base, before and after owner:2 co-signs", async (t) => {
  const h = await twoReaders(t);
  const before = readerPinCoverage(h.historyFile);
  assert.deepEqual([row(before, "owner:1").result, row(before, "owner:1").rootSource, row(before, "owner:2").result, row(before, "owner:2").rootSource, row(before, "owner:2").presentPositions],
    ["CHECKPOINT_RESUME", "PIN", "FULL_REPLAY", null, []]);
  await cosignReaderPin({ historyFile: h.historyFile, signer: S(O2) });
  const after = readerPinCoverage(h.historyFile), base = after.snapshotBase, r = row(after, "owner:2");
  assert.deepEqual([r.result, r.rootSource, r.rootPosition, r.presentPositions, r.qualifiedPositions, r.baseUsable], ["CHECKPOINT_RESUME", "READER_PIN", base, [base], [base], true]);
});

for (const [name, entry] of [
  ["a wrong signature (signed by another key, labelled owner:2)", (f) => { const a = attestBase(f, X1); return { ...a, attestation: { ...a.attestation, keyId: "owner:2", scheme: "ed25519" } }; }],
  ["a wrong root", (f) => attestBase(f, O2, "stateRoot")],
  ["a wrong canonical time", (f) => attestBase(f, O2, "canonicalTime")],
]) {
  test(`coverage: ${name} is present but not qualified`, async (t) => {
    const h = await twoReaders(t);
    const planted = entry(h.historyFile);
    plant(h.historyFile, planted);
    const r = row(readerPinCoverage(h.historyFile), "owner:2");
    assert.deepEqual([r.presentPositions, r.qualifiedPositions], [[planted.base], []]);
  });
}
test("coverage: a policy that disqualifies single-key roots leaves owner:2's honest entry present but not qualified", async (t) => {
  const h = await twoReaders(t);
  const honest = attestBase(h.historyFile, O2);
  plant(h.historyFile, honest);
  const o = openLocalOwner({ ...h.config, signer: S(O1) }); await o.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" } }); o.close();
  const r = row(readerPinCoverage(h.historyFile), "owner:2");
  assert.deepEqual([r.presentPositions, r.qualifiedPositions], [[honest.base], []]);
});
test("coverage: a conflicted tuple is neither present nor qualified", async (t) => {
  const h = await twoReaders(t);
  const honest = attestBase(h.historyFile, O2), other = attestBase(h.historyFile, O2, "stateRoot");
  const { canonicalEncode } = await import("../src/canonical.ts");
  const header = canonicalEncode({ historyId: honest.historyId, version: "irontrellis-reader-pins/1" });
  writeFileSync(readerPinsPathFor(h.historyFile), [header, canonicalEncode(honest.attestation), canonicalEncode(other.attestation)].join("\n") + "\n", { mode: 0o600 });
  const r = row(readerPinCoverage(h.historyFile), "owner:2");
  assert.deepEqual([r.presentPositions, r.qualifiedPositions], [[], []]);
});
test("coverage: the 129th entry evicts the lowest tuple; owner:2's evicted entry is no longer present or qualified", async (t) => {
  const h = await twoReaders(t);
  const honest = attestBase(h.historyFile, O2);
  plant(h.historyFile, honest);
  assert.deepEqual(row(readerPinCoverage(h.historyFile), "owner:2").qualifiedPositions, [honest.base]);
  const { addReaderPin: add, READER_PINS_MAX_ENTRIES } = await import("../src/reader-pins.ts");
  let evicted = [];
  for (let i = 1; i <= READER_PINS_MAX_ENTRIES; i += 1) {
    const filler = { ...honest.attestation, keyId: `filler:${String(i).padStart(3, "0")}`, head: { ...honest.attestation.head, position: honest.base + i } };
    evicted = evicted.concat(add(readerPinsPathFor(h.historyFile), honest.historyId, filler, { fsync: false }).evicted);
  }
  assert.deepEqual(evicted, [{ position: honest.base, keyId: "owner:2" }], "the 129th entry evicted exactly the lowest tuple, owner:2's");
  const r = row(readerPinCoverage(h.historyFile), "owner:2");
  assert.deepEqual([r.presentPositions, r.qualifiedPositions], [[], []]);
});


test("same key, root vs base: owner:2's cached root at an older base is reported, but the current base is not covered for owner:2", async (t) => {
  const h = await twoReaders(t);
  const first = await cosignReaderPin({ historyFile: h.historyFile, signer: S(O2) });
  const o1 = openLocalOwner({ ...h.config, signer: S(O1) });
  for (let i = 0; i < 3; i += 1) await o1.createAgent({ id: `later:${i}` });
  await o1.checkpoint(); o1.close();
  rmSync(`${h.historyFile}.state`, { force: true }); rmSync(`${h.historyFile}.state.journal`, { force: true });
  open(h.historyFile, S(O1));
  const coverage = readerPinCoverage(h.historyFile);
  assert.ok(coverage.snapshotBase > first.position, `the base moved (${first.position} -> ${coverage.snapshotBase})`);
  const r = row(coverage, "owner:2");
  assert.deepEqual([r.result, r.baseUsable, r.rootSource, r.presentPositions, r.qualifiedPositions], ["FULL_REPLAY", false, null, [first.position], [first.position]]);
  assert.equal(row(coverage, "owner:1").baseUsable, true);
});

// ---------------------------------------------------------------- old-reader interop (condition 5)
const priorReader = process.env.IRONTRELLIS_PRIOR_READER;
test("the immediately prior reader (rc.2.3) ignores a reader-pin cache: no history rejection, the same head", { skip: priorReader === undefined ? "IRONTRELLIS_PRIOR_READER is not set (needs a built rc.2.3 checkout); runs at the final head in skips-01 PLAN.md run P (the published rc.2.3 core; receipt mac-core-rc23-prior-reader.tap)" : false }, async (t) => {
  const { pathToFileURL } = await import("node:url");
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-prior-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now, witness: false, signer: S(O1), nextKey: false, versionSet: "2.0" }); // rc.2.3 reads 2.0 only: later sets carry writtenBy, which it predates
  for (let i = 0; i < 3; i += 1) await owner.createAgent({ id: `agent:${i}` });
  await owner.checkpoint(); owner.close();
  open(historyFile, S(O1));
  await cosignReaderPin({ historyFile, signer: S(O1) });
  const prior = await import(pathToFileURL(join(priorReader, "packages", "core", "dist", "index.js")).href);
  for (const trust of ["FULL_REPLAY", "CHECKPOINT_RESUME"]) {
    const store = prior.openHistoryStore(historyFile, { trust, witness: false });
    try {
      const current = openHistoryStore(historyFile, { witness: false });
      try { assert.deepEqual(store.state().head, current.state().head, `rc.2.3 (${trust}) reads the same head`); } finally { current.close(); }
    } finally { store.close(); }
  }
});
// UNFINISHED(U-0030): Keep the head file's group read with the separate-account hook (docs/records/UNFINISHED.md).
