// Version set 2.4, design 02 §2 and Astra-Sec's acceptance conditions (20261110T034043Z): STORAGE_GENERATION_ADVANCED's
// replay rules, each refusal shown on an owner-signed event (so the refusal is the rule's, never the signature's); a
// storageId bound to one slot for life (cross-slot reuse, retired-id reuse); the bounded id limit; the inert retention
// policy (replay rules; the writer refuses RETENTION_INACTIVE); and the writer's locked hooks (design 02 §2.5).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, replay, historyVersionSetOf } = core;
const signer = await import("../src/signer.ts");

const hex = (c) => `0x${c.repeat(64)}`;
const A = hex("a"), B = hex("b"), C = hex("c");
async function setup(t, options = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-f24-storage-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), ...options };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  const ownerSigner = signer.loadOwnerKeyFile(signer.ownerKeyPathFor(config.historyFile));
  return { owner, config, ownerSigner, events: () => owner.exportHistory() };
}
/** An owner-signed control event over the head of `events`, and the replay of `events` plus it. */
async function signed(f, events, type, data, id = `${type}:${events.length}`) {
  const state = replay(events).state;
  const event = await signer.signControlEvent(f.ownerSigner, { id, type, timestamp: state.head.canonicalTime + 1, data }, state.genesis.domain, state.head, "sha256");
  return { event, result: replay([...events, event]) };
}
const headOf = (events) => { const h = replay(events).state.head; return { hash: h.hash, position: h.position, canonicalTime: h.canonicalTime }; };
const generation = (events, slot, storageId, generationId, previousGenerationId, extra = {}) =>
  ({ slot, storageId, generationId, previousGenerationId, recoveryHead: headOf(events), reason: "recovery", ...extra });
/** Appends an accepted event to the running list. */
async function accept(f, events, type, data) {
  const { event, result } = await signed(f, events, type, data);
  assert.equal(result.status, "ACCEPTED", `${type}: ${result.code} ${result.reason}`);
  return [...events, event];
}
async function refused(f, events, type, data, tag) {
  const { result } = await signed(f, events, type, data);
  assert.equal(result.status, "REJECTED", `${tag}: accepted`);
  assert.equal(result.position, events.length, tag);
  assert.ok(String(result.reason).includes(tag), `${tag}: got ${result.code} ${result.reason}`);
  return result;
}

test("2.4: a chain of generations for one id; the records are bounded (latest and previous, a count) and the slot names the id", async (t) => {
  const f = await setup(t);
  let events = f.events();
  assert.equal(historyVersionSetOf(replay(events).state), "2.4");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("2"), hex("1")));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("3"), hex("2")));
  const state = replay(events).state, record = state.storageGenerations.get(A);
  assert.deepEqual([record.generationId, record.previousGenerationId, record.generationCount, record.retired, record.slot],
    [hex("3"), hex("2"), 3, false, "attempts"]);
  assert.equal(record.eventPosition, events.length - 1);
  assert.equal(record.recoveryHeadPosition, events.length - 2, "the head before the event, from the history");
  assert.equal(state.storageSlots.get("attempts").storageId, A);
  assert.equal(state.storageGenerations.size, 1, "one record per id, however many generations");
  const kinds = new Set(core.stateRecordsOf(state).map((r) => r.kind));
  assert.ok(kinds.has("storageGeneration") && kinds.has("storageSlot"));
});

test("2.4 refusals: STALE_RECOVERY_HEAD, GENERATION_CHAIN, GENERATION_REUSED anywhere in the history (each on an owner-signed event)", async (t) => {
  const f = await setup(t);
  let events = f.events();
  const stale = headOf(events.slice(0, -1));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", { ...generation(events, "attempts", A, hex("1"), null), recoveryHead: stale }, "STALE_RECOVERY_HEAD");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), hex("9")), "GENERATION_CHAIN");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("2"), null), "GENERATION_CHAIN");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "other", B, hex("1"), null), "GENERATION_REUSED");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("2"), hex("1")));
  // "Used anywhere before" (design 02 §2.3 as accepted; Astra-Sec 061611Z): every earlier recovery event in the history.
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), hex("2")), "GENERATION_REUSED");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "other", B, hex("2"), null), "GENERATION_REUSED");
  // Three generations back: X → Y → Z on one id, then X again (neither the latest nor the previous) is still refused.
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("3"), hex("2")));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("4"), hex("3")));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), hex("4")), "GENERATION_REUSED");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "other", B, hex("1"), null), "GENERATION_REUSED");
});

test("2.4: one slot per id for life — cross-slot reuse is STORAGE_SLOT_FOREIGN; a bound slot needs an owner rebind (SLOT_BOUND)", async (t) => {
  const f = await setup(t);
  let events = f.events();
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "other", A, hex("2"), hex("1")), "STORAGE_SLOT_FOREIGN");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("2"), null), "SLOT_BOUND");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("2"), null, { rebind: { previousStorageId: C } }), "SLOT_BOUND");
  // A rebind must bind an id the history has not seen: B is first bound to its own slot, then offered as the rebind target.
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "spare", B, hex("2"), null));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("3"), hex("2"), { rebind: { previousStorageId: A } }), "STORAGE_SLOT_FOREIGN");
  // (A rebind naming the event's own id is refused by the schema, `rebind.previousStorageId must differ from storageId`.)
});

test("2.4: a rebind retires the old id for good — its reuse is STORAGE_RETIRED, with or without another rebind", async (t) => {
  const f = await setup(t);
  let events = f.events();
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("2"), null, { rebind: { previousStorageId: A } }));
  const state = replay(events).state;
  assert.equal(state.storageGenerations.get(A).retired, true);
  assert.equal(state.storageSlots.get("attempts").storageId, B);
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("3"), hex("1")), "STORAGE_RETIRED");
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("3"), hex("1"), { rebind: { previousStorageId: B } }), "STORAGE_RETIRED");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("3"), hex("2")));
});

test(`2.4: at most ${64} storage ids per history (STORAGE_CAPACITY); a further generation of a known id still fits`, async (t) => {
  const f = await setup(t);
  assert.equal(core.STORAGE_ID_LIMIT, 64);
  let events = f.events();
  const id = (n) => `0x${n.toString(16).padStart(64, "0")}`, gen = (n) => `0x${(1000 + n).toString(16).padStart(64, "f")}`;
  for (let n = 1; n <= 64; n += 1) events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, `slot-${n}`, id(n), gen(n), null));
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "slot-65", id(65), gen(65), null), "STORAGE_CAPACITY");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "slot-1", id(1), gen(66), gen(1)));
  assert.equal(replay(events).state.storageGenerations.size, 64);
});

test("2.4 schema: closed records, exact lowercase 64-hex ids, a fresh generation differs from its predecessor", async (t) => {
  const f = await setup(t);
  const events = f.events();
  const base = generation(events, "attempts", A, hex("1"), null);
  for (const [name, data] of [
    ["extra field", { ...base, extra: 1 }], ["upper-case id", { ...base, storageId: hex("A") }], ["short id", { ...base, storageId: "0xabc" }],
    ["no reason", (({ reason: _r, ...rest }) => rest)(base)], ["rebind extra field", { ...base, rebind: { previousStorageId: B, slot: "x" } }],
    ["same as previous", { ...base, previousGenerationId: hex("1") }],
  ]) {
    const { result } = await signed(f, events, "STORAGE_GENERATION_ADVANCED", data);
    assert.deepEqual([result.status, result.code], ["REJECTED", "EVENT_DATA_INVALID"], name);
  }
});

test("2.4: below 2.4 the event is refused by replay (VERSION_SET) and the writer refuses STORAGE_GENERATION_REQUIRED, signing nothing", async (t) => {
  const f = await setup(t, { versionSet: "2.3" });
  const events = f.events();
  await refused(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null), "VERSION_SET");
  await assert.rejects(f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "recovery" }),
    (e) => e.code === "FORMAT_READ_ONLY" && e.detail?.reason === "STORAGE_GENERATION_REQUIRED");
  assert.equal(f.events().length, events.length);
});

test("2.4 retention (inert, B1): replay rules on owner-signed events; the writer refuses RETENTION_INACTIVE", async (t) => {
  const f = await setup(t);
  let events = f.events();
  await refused(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" }, "RETENTION_STORAGE_UNKNOWN");
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  await refused(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "PRUNE_AFTER_DAYS", days: 29, custody: { disclosureHash: hex("d"), location: "vault" }, reason: "policy" }, "RETENTION_MINIMUM");
  await refused(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "PRUNE_AFTER_DAYS", days: 30, reason: "policy" }, "CUSTODY_REQUIRED");
  events = await accept(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" });
  events = await accept(f, events, "RECORD_RETENTION_POLICY_SET", { slot: "attempts", storageId: A, policy: "PRUNE_AFTER_DAYS", days: 30, custody: { disclosureHash: hex("d"), location: "vault" }, reason: "policy" });
  assert.equal(replay(events).state.recordRetentions.size, 2, "every policy is kept, keyed by its effective position");
  const before = f.events().length;
  await assert.rejects(f.owner.setRecordRetentionPolicy({ slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" }),
    (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "RETENTION_INACTIVE");
  // Every writer path: the generic prepare/submit pair refuses it too, so nothing signs a policy before B2.
  await assert.rejects(f.owner.prepareControlEvent({ type: "RECORD_RETENTION_POLICY_SET", data: { slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" } }),
    (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "RETENTION_INACTIVE");
  await assert.rejects(f.owner.submitControlEvent({ event: { id: "x", type: "RECORD_RETENTION_POLICY_SET", timestamp: 1, data: {} }, previousHead: replay(events).state.head }, []),
    (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "RETENTION_INACTIVE");
  assert.equal(f.events().length, before);
});

test("2.4 writer hooks: a refusing locked precondition writes nothing; a failing locked after-append step leaves the event committed and says so", async (t) => {
  const f = await setup(t);
  const before = f.events().length;
  await assert.rejects(f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "recovery" },
    { lockedPrecondition() { throw Object.assign(new Error("config moved"), { code: "STORAGE_UNAVAILABLE" }); } }),
  (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "HOST_PRECONDITION_REFUSED" && e.detail?.hostCode === "STORAGE_UNAVAILABLE");
  assert.equal(f.events().length, before);
  let seenHead;
  const written = await f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "recovery" },
    { lockedAfterAppend(head) { seenHead = head; throw Object.assign(new Error("disk full"), { code: "ENOSPC_LIKE" }); } });
  assert.equal(f.events().length, before + 1, "the event is committed");
  assert.deepEqual([written.afterAppend?.code, written.afterAppend?.hostCode], ["AFTER_APPEND_FAILED", "ENOSPC_LIKE"]);
  assert.equal(seenHead.position, written.head.position, "the step ran with the appended head");
  const ok = await f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "recovery" }, { lockedAfterAppend() {} });
  assert.equal(ok.afterAppend, undefined);
  const record = replay(f.events()).state.storageGenerations.get(A);
  assert.equal(record.generationCount, 2);
  // expectedHead: the caller decided on a head (recover-storage, under its lease); a moved history signs nothing.
  const stale = replay(f.events().slice(0, -1)).state.head;
  const count = f.events().length;
  await assert.rejects(f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "r" }, { expectedHead: stale }), (e) => e.code === "HISTORY_CONFLICT");
  assert.equal(f.events().length, count);
  const current = replay(f.events()).state.head;
  await f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "r" }, { expectedHead: { hash: current.hash, position: current.position, canonicalTime: current.canonicalTime } });
  assert.equal(f.events().length, count + 1);
  await assert.rejects(f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "r" }, { lockedAfterAppend: 1 }), (e) => e.code === "INVALID_INPUT");
  await assert.rejects(f.owner.advanceStorageGeneration({ slot: "attempts", storageId: A, reason: "r" }, { other() {} }), (e) => e.code === "INVALID_INPUT");
});

test("2.4 storage view: a frozen, detached projection (no live state crosses the H2 boundary) with exactly what a storage check reads", async (t) => {
  const f = await setup(t);
  let events = f.events();
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", B, hex("2"), null, { rebind: { previousStorageId: A } }));
  const state = replay(events).state, view = core.storageGenerationView(state, { id: B, slot: "attempts" });
  assert.deepEqual(Object.keys(view).sort(), ["atVersionSet24", "historyId", "record", "retiredInSlot", "slot", "slotStorageId"]);
  assert.deepEqual([view.historyId, view.atVersionSet24, view.slot, view.slotStorageId], [state.eventHistoryHashes[0], true, "attempts", B]);
  assert.deepEqual(view.record, { storageId: B, slot: "attempts", generationId: hex("2"), previousGenerationId: null, eventPosition: events.length - 1, recoveryHeadPosition: events.length - 2, retired: false });
  assert.deepEqual(view.retiredInSlot.map((r) => [r.storageId, r.generationId, r.retired]), [[A, hex("1"), true]]);
  for (const part of [view, view.record, view.retiredInSlot, view.retiredInSlot[0]]) assert.ok(Object.isFrozen(part));
  assert.notEqual(view.record, state.storageGenerations.get(B), "a copy, not the state's own record");
  assert.equal(core.storageGenerationView(state, { id: undefined, slot: "other" }).record, null);
  assert.equal(core.admittedSince(state, 0), false, "no admission in this history");
});

test("2.4 retention guard (Astra-Sec 061611Z): an accessor that answers a benign type to the early check and RECORD_RETENTION_POLICY_SET later is still refused, nothing written", async (t) => {
  const f = await setup(t);
  let events = f.events();
  events = await accept(f, events, "STORAGE_GENERATION_ADVANCED", generation(events, "attempts", A, hex("1"), null));
  const before = f.events().length;
  // A properly signed retention event, as an owner could prepare it by hand.
  const unsigned = { id: "retention:sneak", type: "RECORD_RETENTION_POLICY_SET", timestamp: replay(events).state.head.canonicalTime + 1,
    data: { slot: "attempts", storageId: A, policy: "KEEP_ALL", reason: "policy" } };
  const benign = { ...unsigned, type: "AGENT_CREATED" };
  let reads = 0;
  const prepared = { previousHead: replay(events).state.head, get event() { reads += 1; return reads === 1 ? benign : unsigned; } };
  await assert.rejects(f.owner.submitControlEvent(prepared, [{ keyId: "owner:0", signature: `0x${"ab".repeat(64)}` }]),
    (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "RETENTION_INACTIVE");
  assert.ok(reads >= 2, "the early check saw the benign type; a later read saw the retention type");
  assert.equal(f.events().length, before, "nothing written");
});
