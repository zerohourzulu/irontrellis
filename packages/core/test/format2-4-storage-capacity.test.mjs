// Version set 2.4, Astra-Sec 20261110T041837Z ruling 2: STORAGE_GENERATION_ADVANCED is an owner control event, so it is
// admitted past the declared maxEvents, the declared maxStateRecords and the control-event reserve, like every control
// event; it is never admitted past the hard record or file-byte caps (CAPACITY_EXCEEDED, nothing written). The reserve is
// shared by every control event: it is not a guarantee that a recovery stays possible after others use it up.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalSimulation, commitTerms, replay } = core;
const { setCapacityLimitsForTests } = await import("#test-seams"); // module-private since TEST-SEAMS-02; reached through the live seams
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

const ID = `0x${"5a".repeat(32)}`;
async function setup(t, options = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-f24-capacity-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 100;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => tick, ...options };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "key:1");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 10_000_000 });
  const runtime = openLocalSimulation({ ...config, session: "session:1", signHash: signHashWith(pair) });
  const op = (id) => ({ id, intentId: id, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: commitTerms({ id }) });
  return { owner, config, runtime, op };
}
const recover = (owner) => owner.advanceStorageGeneration({ slot: "attempts", storageId: ID, reason: "storage-recovery" });
const recorded = (owner) => owner.exportHistory().filter((e) => e.type === "STORAGE_GENERATION_ADVANCED").length;
const refusal = { actorId: "bea", action: "read", resource: "nowhere", claimedAt: 100 };

test("2.4 capacity: a full declared maxEvents refuses a new declaration (CAPACITY_CONTROL_ONLY) and admits the recovery", async (t) => {
  // 7 setup events, all control events (always admitted); with maxEvents 6 the history is already past its declared size.
  const f = await setup(t, { maxEvents: 6 });
  assert.ok(f.owner.exportHistory().length > 6);
  assert.equal(core.historyVersionSetOf(replay(f.owner.exportHistory()).state), "2.4");
  await assert.rejects(f.runtime.run(f.op("op:1")), (e) => e.code === "CAPACITY_CONTROL_ONLY");
  const written = await recover(f.owner);
  assert.equal(recorded(f.owner), 1);
  assert.equal(f.owner.exportHistory().at(-1).id, written.eventId);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("2.4 capacity: at the declared maxStateRecords a ◇ write is CAPACITY_EXCEEDED and the recovery is admitted", async (t) => {
  const probe = await setup(t);
  const records = probe.owner.stateRoot().recordCount;
  const f = await setup(t, { maxStateRecords: records });
  await assert.rejects(f.runtime.recordRefusal({ request: refusal }), (e) => e.code === "CAPACITY_EXCEEDED");
  await recover(f.owner);
  assert.equal(recorded(f.owner), 1);
  assert.ok(f.owner.stateRoot().recordCount > records, "past the declared cap");
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("2.4 capacity: inside the shared control-event reserve a ◇ write is CAPACITY_RESERVED and the recovery is admitted", async (t) => {
  t.after(() => setCapacityLimitsForTests());
  const f = await setup(t);
  const records = f.owner.stateRoot().recordCount;
  setCapacityLimitsForTests({ maxStateRecords: records + 20, reservedStateRecords: 30 });
  await assert.rejects(f.runtime.recordRefusal({ request: refusal }), (e) => e.code === "CAPACITY_RESERVED");
  await recover(f.owner);
  assert.equal(recorded(f.owner), 1);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("2.4 capacity: the hard record cap and the hard byte cap refuse the recovery (CAPACITY_EXCEEDED); nothing is written", async (t) => {
  t.after(() => setCapacityLimitsForTests());
  const f = await setup(t);
  const records = f.owner.stateRoot().recordCount, before = f.owner.exportHistory().length;
  setCapacityLimitsForTests({ maxStateRecords: records + 1, reservedStateRecords: 0 }); // the event's own record fits, its generation and slot records do not
  await assert.rejects(recover(f.owner), (e) => e.code === "CAPACITY_EXCEEDED");
  assert.equal(f.owner.exportHistory().length, before);
  setCapacityLimitsForTests();
  const bytes = statSync(f.config.historyFile).size;
  setCapacityLimitsForTests({ maxFileBytes: bytes + 50, reservedFileBytes: 0 }); // the event's line is far longer than 50 bytes
  await assert.rejects(recover(f.owner), (e) => e.code === "CAPACITY_EXCEEDED");
  assert.equal(f.owner.exportHistory().length, before);
  assert.equal(statSync(f.config.historyFile).size, bytes);
  setCapacityLimitsForTests();
  await recover(f.owner); // the same write under the real limits
  assert.equal(recorded(f.owner), 1);
});
