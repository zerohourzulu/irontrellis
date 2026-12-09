// B3 stage 1: the one-item derived facts a format-2 gateway verifies a packed item with (packed-item-facts.ts; Coordinator
// ruling (a); Astra-Sec 20261111T051829Z, 052352Z, 052743Z; Astra 052619Z, 052654Z). Controls:
//  - parity: at every position, the retention binding equals what a full scan of the replayed history derives (the gateway's
//    retentionAt), across repeated generations of one id before and after a rebind, and policies before/at/after;
//  - every generation recorded for the fixed slot is known (older ones too); unknown and other-slot ids are not;
//  - the permit's history point (hash and canonical time), or null beyond the history;
//  - the closed request (no accessor runs, no extra key, safe integers, generation-id grammar) and its exact echo;
//  - no rescan: repeated queries index nothing; a grown history indexes only its suffix; a rewritten prefix re-indexes;
//  - through the shared core: present exactly when requested with a storage binding, frozen, and refused before the lock
//    when malformed.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, replay } = core;
const signer = await import("../src/signer.ts");
const { capturePackedItemRequest, packedItemFacts } = await import("../src/packed-item-facts.ts");
import { storeCounters } from "#test-seams";
const counters = () => ({ builds: storeCounters.packedItemIndexBuilds, eventsIndexed: storeCounters.packedItemIndexEvents });
const { openGatewaySharedCore } = await import("../src/store.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

const hex = (c) => `0x${c.repeat(64)}`;
/** Core's answers are null-prototype records; compare their data (strict deepEqual also compares prototypes). */
const plain = (v) => (v === null || v === undefined ? v : JSON.parse(JSON.stringify(v)));
const A = hex("a"), B = hex("b"), C = hex("c");
async function setup(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packed-facts-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1) };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  return { owner, config, ownerSigner: signer.loadOwnerKeyFile(signer.ownerKeyPathFor(config.historyFile)), events: () => owner.exportHistory() };
}
async function accept(f, events, type, data) {
  const state = replay(events).state;
  const event = await signer.signControlEvent(f.ownerSigner, { id: `${type}:${events.length}`, type, timestamp: state.head.canonicalTime + 1, data }, state.genesis.domain, state.head, "sha256");
  const result = replay([...events, event]);
  assert.equal(result.status, "ACCEPTED", `${type}: ${result.code} ${result.reason}`);
  return [...events, event];
}
const headOf = (events) => { const h = replay(events).state.head; return { hash: h.hash, position: h.position, canonicalTime: h.canonicalTime }; };
const advance = (events, slot, storageId, generationId, previousGenerationId, extra = {}) =>
  ({ slot, storageId, generationId, previousGenerationId, recoveryHead: headOf(events), reason: "recovery", ...extra });
const custody = { disclosureHash: hex("d"), location: "vault" };

/** The reference: a full scan of the replayed state, as the gateway's retentionAt reads it (null instead of a refusal). */
function reference(state, slot, r) {
  let storageId;
  for (let i = 0; i <= r && i < state.events.length; i += 1) {
    const e = state.events[i];
    if (e.type === "STORAGE_GENERATION_ADVANCED" && e.data.slot === slot) storageId = e.data.storageId;
  }
  if (storageId === undefined) return null;
  let policy = "default";
  for (const rec of state.recordRetentions.values()) {
    if (rec.storageId === storageId && rec.position <= r && (policy === "default" || rec.position > policy.position)) policy = { eventId: rec.eventId, position: rec.position };
  }
  return { storageId, policy };
}
/** A history with: A advanced three times with a policy between; a rebind to B; B's policies; B advanced again; slot "other" bound to C. */
async function richHistory(f) {
  let events = f.events();
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "attempts", A, hex("1"), null));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "attempts", A, hex("2"), hex("1")));
  events = await accept(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" });
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "attempts", A, hex("3"), hex("2")));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "other", C, hex("6"), null));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "attempts", B, hex("4"), null, { rebind: { previousStorageId: A } }));
  events = await accept(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: B, policy: "PRUNE_AFTER_DAYS", days: 30, custody, reason: "policy" });
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", advance(events, "attempts", B, hex("5"), hex("4")));
  events = await accept(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: B, policy: "KEEP_ALL", reason: "policy" });
  return events;
}

test("parity: at every position the binding equals the full-history derivation (generations before and after a rebind, policies before/at/after)", async (t) => {
  const f = await setup(t), events = await richHistory(f), state = replay(events).state;
  for (let r = 0; r <= state.events.length + 2; r += 1) {
    const facts = packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: r }));
    assert.deepEqual(plain(facts.retention), reference(state, "attempts", r), `position ${r}`);
  }
  // Before the first binding the answer is null, never the current binding.
  assert.equal(packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: 0 })).retention, null);
  // The other slot sees only its own id.
  assert.deepEqual(plain(packedItemFacts(state, "other", capturePackedItemRequest({ finalPosition: state.events.length })).retention), { storageId: C, policy: "default" });
  assert.equal(packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: 1 })).admissions, state.intentAdmissions.size);
});

test("generation membership: every generation recorded for the fixed slot, older ones included; unknown and other-slot ids are not", async (t) => {
  const f = await setup(t), events = await richHistory(f), state = replay(events).state, p = state.events.length - 1;
  const recorded = (generationId, slot = "attempts") =>
    packedItemFacts(state, slot, capturePackedItemRequest({ finalPosition: p, permit: { approvedPosition: p, generationId } })).permit.generationRecordedForSlot;
  for (const g of ["1", "2", "3", "4", "5"]) assert.equal(recorded(hex(g)), true, `generation ${g}`);
  assert.equal(recorded(hex("6")), false, "recorded for another slot");
  assert.equal(recorded(hex("9")), false, "never recorded");
  assert.equal(recorded(hex("6"), "other"), true);
});

test("the permit's history point: the hash and canonical time at the position, or null beyond the history", async (t) => {
  const f = await setup(t), events = await richHistory(f), state = replay(events).state;
  for (const p of [0, 3, state.events.length - 1]) {
    const facts = packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: p, permit: { approvedPosition: p, generationId: hex("1") } }));
    assert.deepEqual(plain(facts.permit.head), { hash: state.eventHistoryHashes[p], canonicalTime: state.events[p].timestamp }, `position ${p}`);
    assert.equal(facts.permit.approvedPosition, p);
  }
  const beyond = packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: 1, permit: { approvedPosition: state.events.length, generationId: hex("1") } }));
  assert.equal(beyond.permit.head, null);
});

test("the request is closed and captured: no accessor runs; extra keys, bad integers and bad ids refuse; the answer echoes the exact capture", () => {
  let reads = 0;
  const accessor = { get finalPosition() { reads += 1; return 1; } };
  const bad = [null, [], 1, "x", {}, { finalPosition: -1 }, { finalPosition: 1.5 }, { finalPosition: 2 ** 53 }, { finalPosition: "1" }, { finalPosition: 1, extra: 1 },
    accessor, { finalPosition: 1, permit: null }, { finalPosition: 1, permit: { approvedPosition: 1 } }, { finalPosition: 1, permit: { approvedPosition: 1, generationId: "0xABC" } },
    { finalPosition: 1, permit: { approvedPosition: -1, generationId: hex("1") } }, { finalPosition: 1, permit: { approvedPosition: 1, generationId: hex("1"), x: 1 } },
    Object.assign(Object.create({ inherited: 1 }), { finalPosition: 1 }), { finalPosition: 1, [Symbol("s")]: 1 }];
  // (The message names the row by index: stringifying the input would itself run the accessor.)
  for (const [i, input] of bad.entries()) assert.throws(() => capturePackedItemRequest(input), (e) => e.message === "INVALID_INPUT", `row ${i}`);
  assert.equal(reads, 0, "no accessor was invoked");
  const caller = { finalPosition: 4, permit: { approvedPosition: 3, generationId: hex("1") } };
  const captured = capturePackedItemRequest(caller);
  caller.finalPosition = 9; caller.permit.generationId = hex("2");
  assert.deepEqual(plain(captured), { finalPosition: 4, permit: { approvedPosition: 3, generationId: hex("1") } });
  assert.ok(Object.isFrozen(captured) && Object.isFrozen(captured.permit));
});

test("no rescan: a repeated query indexes nothing; a grown history indexes only its suffix; a rewritten prefix re-indexes", () => {
  const ev = (type, data) => ({ id: `e:${Math.random()}`, type, data, timestamp: 1 });
  const state = { events: [ev("X", {}), ev("STORAGE_GENERATION_ADVANCED", { slot: "s", storageId: A, generationId: hex("1") })], eventHistoryHashes: [hex("0"), hex("1")], intentAdmissions: new Map() };
  const request = capturePackedItemRequest({ finalPosition: 1 });
  const start = counters();
  packedItemFacts(state, "s", request);
  assert.deepEqual([counters().builds - start.builds, counters().eventsIndexed - start.eventsIndexed], [1, 2]);
  for (let i = 0; i < 5; i += 1) packedItemFacts(state, "s", request);
  assert.deepEqual([counters().builds - start.builds, counters().eventsIndexed - start.eventsIndexed], [1, 2], "repeated queries scan nothing");
  state.events.push(ev("X", {})); state.eventHistoryHashes.push(hex("2"));
  packedItemFacts(state, "s", request);
  assert.deepEqual([counters().builds - start.builds, counters().eventsIndexed - start.eventsIndexed], [1, 3], "only the suffix");
  // The same object with a rewritten prefix (a rollback and a different append): the fence re-indexes from the start.
  state.events.pop(); state.eventHistoryHashes.pop(); state.events.pop(); state.eventHistoryHashes.pop();
  state.events.push(ev("STORAGE_GENERATION_ADVANCED", { slot: "s", storageId: B, generationId: hex("7") }), ev("X", {})); state.eventHistoryHashes.push(hex("8"), hex("9"));
  const facts = packedItemFacts(state, "s", request);
  assert.equal(counters().builds - start.builds, 2);
  assert.deepEqual(plain(facts.retention), { storageId: B, policy: "default" }, "the old prefix's binding is not trusted");
});

test("through the shared core: present exactly when requested with a storage binding; frozen; a malformed request refuses before the callback", async (t) => {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packed-shared-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  const pair = generateKeyPair("ed25519", "packed-facts-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.advanceStorageGeneration({ slot: "attempts", storageId: A, generationId: hex("1"), reason: "initial-recovery" });
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  let seen = [];
  const shared = await openGatewaySharedCore({ ...local, storageBinding: { id: A, slot: "attempts" }, inspectOperation(projection) { seen.push(projection); return { ok: true }; } });
  t.after(() => shared.close());
  shared.inspectOperationStatus("intent:packed", [], [], { finalPosition: 2, permit: { approvedPosition: 1, generationId: hex("1") } });
  shared.inspectOperationStatus("intent:packed");
  const [withView, without] = seen;
  assert.equal(Object.hasOwn(without, "packedItemFacts"), false, "no request, no view");
  const facts = withView.packedItemFacts;
  assert.deepEqual(plain(facts.request), { finalPosition: 2, permit: { approvedPosition: 1, generationId: hex("1") } });
  assert.equal(facts.permit.generationRecordedForSlot, true);
  assert.ok(Object.isFrozen(facts) && Object.isFrozen(facts.request) && Object.isFrozen(facts.permit));
  const before = seen.length;
  let reads = 0;
  assert.throws(() => shared.inspectOperationStatus("intent:packed", [], [], { get finalPosition() { reads += 1; return 1; } }), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => shared.inspectOperationLocked("intent:packed", [], [], { finalPosition: 1, extra: true }), (e) => e.code === "INVALID_INPUT");
  assert.equal(seen.length, before, "the callback never ran");
  assert.equal(reads, 0);
  // Without a storage binding there is nothing to derive the slot from: no view, whatever is requested.
  const unbound = await openGatewaySharedCore({ ...local, inspectOperation(projection) { seen.push(projection); return {}; } });
  t.after(() => unbound.close());
  unbound.inspectOperationStatus("intent:packed", [], [], { finalPosition: 1 });
  assert.equal(Object.hasOwn(seen.at(-1), "packedItemFacts"), false);
});

test("a Proxy request is refused unread, top level and nested permit, through both queries; no trap runs and the callback never runs (Astra-Sec 055050Z)", async (t) => {
  let traps = 0;
  const counting = (target) => new Proxy(target, {
    getPrototypeOf(o) { traps += 1; return Reflect.getPrototypeOf(o); }, ownKeys(o) { traps += 1; return Reflect.ownKeys(o); },
    getOwnPropertyDescriptor(o, k) { traps += 1; return Reflect.getOwnPropertyDescriptor(o, k); }, get(o, k, r) { traps += 1; return Reflect.get(o, k, r); },
    has(o, k) { traps += 1; return Reflect.has(o, k); },
  });
  const top = counting({ finalPosition: 1 });
  const nested = { finalPosition: 1, permit: counting({ approvedPosition: 1, generationId: hex("1") }) };
  for (const input of [top, nested]) assert.throws(() => capturePackedItemRequest(input), (e) => e.message === "INVALID_INPUT");
  assert.equal(traps, 0, "no trap ran in the capture");
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packed-proxy-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  const pair = generateKeyPair("ed25519", "packed-proxy-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.advanceStorageGeneration({ slot: "attempts", storageId: A, generationId: hex("1"), reason: "initial-recovery" });
  let inspected = 0;
  const shared = await openGatewaySharedCore({ ...config, session: "session:1", signHash: signHashWith(pair), storageBinding: { id: A, slot: "attempts" }, inspectOperation() { inspected += 1; return {}; } });
  t.after(() => shared.close());
  for (const input of [top, nested]) {
    assert.throws(() => shared.inspectOperationStatus("intent:proxy", [], [], input), (e) => e.code === "INVALID_INPUT");
    assert.throws(() => shared.inspectOperationLocked("intent:proxy", [], [], input), (e) => e.code === "INVALID_INPUT");
  }
  assert.deepEqual([traps, inspected], [0, 0], "no trap ran and the inspection callback never ran");
});

test("an inherited permit is never read: Object.prototype.permit as a getter or as data is ignored, unread (Astra 055540Z item 1)", () => {
  let reads = 0;
  for (const planted of [{ get() { reads += 1; return { approvedPosition: 1, generationId: hex("1") }; } }, { value: { approvedPosition: 1, generationId: hex("1") } }]) {
    Object.defineProperty(Object.prototype, "permit", { ...planted, configurable: true });
    try {
      const captured = capturePackedItemRequest({ finalPosition: 3 });
      assert.deepEqual(plain(captured), { finalPosition: 3 });
      assert.equal(Object.hasOwn(captured, "permit"), false);
    } finally { delete Object.prototype.permit; }
  }
  assert.equal(reads, 0, "the inherited getter never ran");
  // An own permit is still taken, and an own undefined permit refuses.
  assert.deepEqual(plain(capturePackedItemRequest({ finalPosition: 3, permit: { approvedPosition: 1, generationId: hex("1") } }).permit), { approvedPosition: 1, generationId: hex("1") });
  assert.throws(() => capturePackedItemRequest({ finalPosition: 3, permit: undefined }), (e) => e.message === "INVALID_INPUT");
});

/** Plant counting getters (or data) on Object.prototype for `keys` while `run` runs; always removed in finally. */
function withPlanted(keys, mode, run) {
  const reads = { count: 0 };
  for (const key of keys) Object.defineProperty(Object.prototype, key, mode === "getter"
    ? { get() { reads.count += 1; return key === "value" ? 1 : { approvedPosition: 1, generationId: hex("1") }; }, configurable: true }
    : { value: key === "value" ? 1 : { approvedPosition: 1, generationId: hex("1") }, configurable: true, writable: true });
  try { return [run(), reads.count]; } finally { for (const key of keys) delete Object.prototype[key]; }
}

test("an inherited descriptor `value` never makes an accessor data: the accessor and the inherited member stay unread (Astra-Sec 060904Z item 1)", () => {
  for (const mode of ["getter", "data"]) {
    let accessorReads = 0;
    const [, reads] = withPlanted(["value"], mode, () => {
      assert.throws(() => capturePackedItemRequest({ get finalPosition() { accessorReads += 1; return 1; } }), (e) => e.message === "INVALID_INPUT");
      assert.throws(() => capturePackedItemRequest({ finalPosition: 1, permit: { get approvedPosition() { accessorReads += 1; return 1; }, generationId: hex("1") } }), (e) => e.message === "INVALID_INPUT");
    });
    assert.deepEqual([reads, accessorReads], [0, 0], mode);
  }
});

test("an inherited permit stays unread through capture, packedItemFacts and both Core queries; the no-permit answer is unchanged (Astra-Sec 060904Z items 2, 3)", async (t) => {
  const f = await setup(t), events = await richHistory(f), state = replay(events).state;
  const plain = packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: 3 }));
  for (const mode of ["getter", "data"]) {
    const [facts, reads] = withPlanted(["permit"], mode, () => packedItemFacts(state, "attempts", capturePackedItemRequest({ finalPosition: 3 })));
    assert.equal(reads, 0, mode);
    assert.equal(Object.hasOwn(facts, "permit"), false, mode);
    assert.equal(Object.getPrototypeOf(facts), null);
    assert.deepEqual(JSON.parse(JSON.stringify(facts)), JSON.parse(JSON.stringify(plain)), mode);
  }
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packed-inherit-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  const pair = generateKeyPair("ed25519", "packed-inherit-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.advanceStorageGeneration({ slot: "attempts", storageId: A, generationId: hex("1"), reason: "initial-recovery" });
  const seen = [];
  const shared = await openGatewaySharedCore({ ...config, session: "session:1", signHash: signHashWith(pair), storageBinding: { id: A, slot: "attempts" }, inspectOperation(projection) { seen.push(projection); return {}; } });
  t.after(() => shared.close());
  for (const mode of ["getter", "data"]) {
    const [, reads] = withPlanted(["permit"], mode, () => {
      shared.inspectOperationStatus("intent:inherit", [], [], { finalPosition: 2 });
      shared.inspectOperationLocked("intent:inherit", [], [], { finalPosition: 2 });
    });
    assert.equal(reads, 0, mode);
    for (const projection of seen.splice(0)) assert.equal(Object.hasOwn(projection.packedItemFacts, "permit"), false, mode);
  }
  // Astra 20261111T071320Z (and 065649Z on the gateway side): a valid OWN permit through both real entry points, under an
  // Object.prototype.permit planted as a getter without a setter, a capturing setter and read-only data. The projection
  // Core hands the gateway (operationProjection, input.ts captureData) must equal the unplanted one; nothing runs the plant.
  const own = () => ({ finalPosition: 2, permit: { approvedPosition: 1, generationId: hex("1") } });
  const both = () => { shared.inspectOperationStatus("intent:inherit", [], [], own()); shared.inspectOperationLocked("intent:inherit", [], [], own()); return seen.splice(0).map((p) => JSON.stringify(p)); };
  const baseline = both();
  assert.equal(baseline.length, 2);
  for (const p of baseline) assert.equal(JSON.parse(p).packedItemFacts.permit.approvedPosition, 1, "the own permit is answered");
  const plants = {
    "getter without setter": (count) => ({ get() { count.reads += 1; return { approvedPosition: 9, generationId: hex("9") }; }, configurable: true }),
    "capturing setter": (count) => ({ get() { count.reads += 1; return undefined; }, set() { count.writes += 1; }, configurable: true }),
    "read-only data": () => ({ value: { approvedPosition: 9, generationId: hex("9") }, writable: false, configurable: true }),
  };
  for (const [mode, plant] of Object.entries(plants)) {
    const count = { reads: 0, writes: 0 };
    let after, error;
    Object.defineProperty(Object.prototype, "permit", plant(count));
    try { after = both(); } catch (caught) { error = caught; } finally { delete Object.prototype.permit; }
    assert.equal(error, undefined, `${mode}: ${error?.stack}`);
    assert.deepEqual(after, baseline, mode);
    assert.deepEqual(count, { reads: 0, writes: 0 }, mode);
  }
});
