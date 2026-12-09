// rc.3 (Astra-Sec task 4, finding 1): in a format-2 history a rotation's head must be the record the rotation makes after
// previousHead (recoveryHeadOf). A rotation detached from the record chain (eventHead a held head with another hash) is
// refused live and by the admin route, and the replay (so check-log) refuses a ROTATED entry that records one.
// Format-2 histories are built the way recovery-signer.test.mjs builds them (owner API, then the commitment rotation).
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, core, keyPair, ownerKeyOf, signerOf, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const RECOVERY = "COMMITTED_NEXT_KEYS";

/** A format-2 history: owner:1, owner:2, an agent, then the commitment rotation (position `commitAt`), then one agent. */
async function rotationHistory(name, seed) {
  const { dir, cleanup } = tempDir(`itw-t4rot-${name}-`);
  const O1 = keyPair("owner:1", seed), O2 = keyPair("owner:2", seed + 1), N1 = keyPair("next:1", seed + 2), N2 = keyPair("next:2", seed + 3);
  let tick = 1_800_000_000_000;
  const historyFile = join(dir, "history.jsonl");
  const base = { historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const handle = await core.createLocalOwner({ ...base, signer: signerOf(O1), nextKey: false, coOwnerKeys: [ownerKeyOf(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({
    type: "OWNER_KEYS_ROTATED",
    data: { ownerKeys: [ownerKeyOf(O1), ownerKeyOf(O2)], nextKeyDigests: [core.ownerKeyDigest(ownerKeyOf(N1)), core.ownerKeyDigest(ownerKeyOf(N2))], ownerPolicy: { threshold: 1, recovery: RECOVERY } },
  });
  await handle.submitControlEvent(prepared, [await core.authorizeControlEvent(signerOf(O1), prepared)]);
  await handle.createAgent({ id: "after" });
  handle.close();
  const state = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const events = state.events.map((event) => JSON.parse(JSON.stringify(event)));
  const heads = events.map((event, position) => Object.freeze({ hash: state.eventHistoryHashes[position], position, canonicalTime: event.timestamp }));
  const historyId = state.eventHistoryHashes[0];
  const ref = (position) => ({ hash: heads[position].hash, position });
  const commitAt = events.findIndex((event) => event.type === "OWNER_KEYS_ROTATED");
  const sign = (signer, head, previous) => t.signHeadStatement(signer, {
    version: t.HEAD_STATEMENT_VERSION, historyId, domain: events[0].data.domain, head, previous: previous === null ? null : { hash: previous.hash, position: previous.position },
  });
  const statement = (position, from) => sign(signerOf(O1), heads[position], from === null ? null : heads[from]);
  const keyEvent = (extra = {}) => ({ event: events[commitAt], previousHead: ref(commitAt - 1), eventHead: ref(commitAt), ...extra });
  return { dir, cleanup, O1, events, heads, historyId, ref, commitAt, sign, statement, keyEvent };
}

const sizeOf = async (client) => Number((await client.get("/v1/checkpoint")).text.split("\n")[1]);
const logLines = (dir) => readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line.length > 0).map((line) => JSON.parse(line));
const fakeHash = `0x${"7e".repeat(32)}`;

test("format 2: a rotation whose eventHead is a held head with another hash is refused KEY_EVENT_INVALID (live and admin), nothing appended; the genuine head is accepted", async () => {
  const h = await rotationHistory("net", 0x7501);
  const handle = await startWitness({ dir: join(h.dir, "witness") });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    const heads = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.post(heads, await h.statement(h.commitAt - 1, null))).status, 201);
    // A head at the rotation's position that is not the record the rotation makes, signed by the old key and held by the witness.
    const fake = { hash: fakeHash, position: h.commitAt, canonicalTime: h.heads[h.commitAt].canonicalTime };
    assert.equal((await client.post(heads, await h.sign(signerOf(h.O1), fake, h.heads[h.commitAt - 1]))).status, 201);
    const before = await sizeOf(client);
    const latestBefore = (await client.get(`/v1/histories/${h.historyId}`)).json.latest;
    const body = h.keyEvent({ eventHead: { hash: fakeHash, position: h.commitAt } });
    const live = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
    assert.deepEqual([live.status, live.json?.error?.code], [400, "KEY_EVENT_INVALID"], live.text);
    assert.match(live.json.error.message, /not the record it makes after previousHead/);
    const admin = await client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...body, statement: await h.sign(signerOf(h.O1), fake, h.heads[h.commitAt - 1]) }, { authorization: `Bearer ${ADMIN_TOKEN}` });
    assert.deepEqual([admin.status, admin.json?.error?.code], [400, "KEY_EVENT_INVALID"], admin.text);
    assert.match(admin.json.error.message, /not the record it makes after previousHead/);
    assert.equal(await sizeOf(client), before, "nothing appended");
    assert.deepEqual((await client.get(`/v1/histories/${h.historyId}`)).json.latest, latestBefore, "latest unchanged");
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("format 2 control: the genuine rotation (eventHead the computed head) is accepted, live and in check-log", async () => {
  const h = await rotationHistory("ctl", 0x7511);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.commitAt - 1, null))).status, 201);
    const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent({ statement: await h.statement(h.commitAt, h.commitAt - 1) }));
    assert.equal(reply.status, 201, reply.text);
    assert.equal(reply.json.receipt.entry.kind, "ROTATED");
    const computed = t.recoveryHeadOf(h.ref(h.commitAt - 1), h.events[h.commitAt]);
    assert.equal(computed.hash, h.heads[h.commitAt].hash, "the computed head is the real record");
    const report = witnessLib.checkLog(dir, { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin });
    assert.equal(report.ok, true, JSON.stringify(report.problems));
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("format 2 replay: a log whose ROTATED entry records a detached rotationHead (a held head with another hash) is refused by applyEntry", async () => {
  // Done at the state level (witnessLib.applyEntry, as recovery-signer.test.mjs does): the live route now refuses to write
  // such a leaf, so the log is replayed up to the held fake head and the ROTATED entry is applied directly.
  const h = await rotationHistory("replay", 0x7521);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    const heads = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.post(heads, await h.statement(h.commitAt - 1, null))).status, 201);
    const fake = { hash: fakeHash, position: h.commitAt, canonicalTime: h.heads[h.commitAt].canonicalTime };
    assert.equal((await client.post(heads, await h.sign(signerOf(h.O1), fake, h.heads[h.commitAt - 1]))).status, 201);
    await handle.close();
    const lines = logLines(dir), lookup = (index) => lines[index].entry;
    const rotated = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: h.historyId, rotation: h.events[h.commitAt], previousHead: h.ref(h.commitAt - 1), rotationHead: { hash: fakeHash, position: h.commitAt }, receivedAt: 1 };
    assert.equal(t.validateEntry(rotated), null, "a structurally valid ROTATED entry");
    for (const verify of [true, false]) {
      const state = witnessLib.emptyState();
      for (const line of lines) assert.equal(witnessLib.applyEntry(state, line.entry, line.index, { verify, lookup }), null);
      const size = state.size;
      const result = witnessLib.applyEntry(state, rotated, size, { verify, lookup });
      assert.equal(typeof result, "string", `verify ${verify}`);
      assert.match(result, /not the record it makes after previousHead/, `verify ${verify}: ${result}`);
      assert.equal(state.size, size, "the state is unchanged");
    }
  } finally {
    await handle.close().catch(() => {});
    h.cleanup();
  }
});

test("format 2 negative control: a validly signed detached ROTATED line planted in log.jsonl is named by check-log and refused at start-up", async () => {
  // The live route refuses such a rotation now, so the line is written by hand: the log holds the owner-signed HEAD at the
  // fake hash (the witness accepted it as an ordinary head) and the planted ROTATED whose rotationHead is that fake head.
  // No checkpoint covers the planted line (the last checkpoint is of the log before it), so check-log reaches it first.
  const h = await rotationHistory("planted", 0x7531);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    const heads = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.post(heads, await h.statement(h.commitAt - 1, null))).status, 201);
    const fake = { hash: fakeHash, position: h.commitAt, canonicalTime: h.heads[h.commitAt].canonicalTime };
    assert.equal((await client.post(heads, await h.sign(signerOf(h.O1), fake, h.heads[h.commitAt - 1]))).status, 201);
    const verifier = { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin };
    await handle.close();
    assert.equal(witnessLib.checkLog(dir, verifier).ok, true, "the log before the planted line is clean");
    const lines = logLines(dir);
    const rotated = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: h.historyId, rotation: h.events[h.commitAt], previousHead: h.ref(h.commitAt - 1), rotationHead: { hash: fakeHash, position: h.commitAt }, receivedAt: 1 };
    assert.equal(t.validateEntry(rotated), null);
    const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
    appendFileSync(join(dir, "log.jsonl"), `${core.canonicalEncode({ index: lines.length, entry: rotated })}\n`);

    const report = witnessLib.checkLog(dir, verifier);
    assert.equal(report.ok, false);
    const named = report.problems.find((problem) => problem.file === "log.jsonl" && problem.line === lines.length + 1);
    assert.ok(named, JSON.stringify(report.problems));
    assert.match(named.message, /not the record it makes after previousHead/);

    // Start-up verifies the entries past the last checkpoint: it refuses, naming the line, and signs nothing.
    const key = witnessLib.loadWitnessKey(join(dir, "witness-key.json"));
    const config = witnessLib.loadConfig(join(dir, "config.json"));
    await assert.rejects(
      witnessLib.Witness.open({ dataDir: dir, origin: config.origin, signer: key.signer, verifierKey: key.verifierKey, logger: { info: () => {}, warn: () => {}, error: () => {} } }),
      (error) => {
        assert.ok(error instanceof witnessLib.DataError, String(error));
        assert.match(error.message, new RegExp(`log\\.jsonl line ${lines.length + 1}: .*not the record it makes after previousHead`));
        return true;
      },
    );
    assert.equal(readFileSync(join(dir, "checkpoints.jsonl"), "utf8"), checkpointsBefore, "no checkpoint written on the refusal");
  } finally {
    await handle.close().catch(() => {});
    h.cleanup();
  }
});

// ---------------------------------------------------------------- the rotation head's canonicalTime must be the rotation's timestamp
const retimedOf = (h) => ({ ...h.heads[h.commitAt], canonicalTime: h.heads[h.commitAt].canonicalTime + 1000 });
const TIME_REASON = /not the rotation's timestamp/;

test("format 2: a statement for the genuine rotation head with canonicalTime + 1000 is refused INVALID_STATEMENT (live and admin), nothing appended", async () => {
  const h = await rotationHistory("retime", 0x7541);
  const handle = await startWitness({ dir: join(h.dir, "witness") });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.commitAt - 1, null))).status, 201);
    const before = await sizeOf(client);
    const retimed = await h.sign(signerOf(h.O1), retimedOf(h), h.heads[h.commitAt - 1]);
    const body = h.keyEvent({ statement: retimed });
    const live = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
    assert.deepEqual([live.status, live.json?.error?.code], [400, "INVALID_STATEMENT"], live.text);
    assert.match(live.json.error.message, TIME_REASON);
    const admin = await client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...body }, { authorization: `Bearer ${ADMIN_TOKEN}` });
    assert.deepEqual([admin.status, admin.json?.error?.code], [400, "INVALID_STATEMENT"], admin.text);
    assert.match(admin.json.error.message, TIME_REASON);
    assert.equal(await sizeOf(client), before, "nothing appended");
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("format 2: the witness already holds the genuine rotation hash and position with canonicalTime + 1000 as an ordinary head; the key event (even with a correct statement) is refused", async () => {
  const h = await rotationHistory("heldretime", 0x7551);
  const handle = await startWitness({ dir: join(h.dir, "witness") });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    const heads = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.post(heads, await h.statement(h.commitAt - 1, null))).status, 201);
    assert.equal((await client.post(heads, await h.sign(signerOf(h.O1), retimedOf(h), h.heads[h.commitAt - 1]))).status, 201, "an ordinary head");
    const before = await sizeOf(client);
    const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent({ statement: await h.statement(h.commitAt, h.commitAt - 1) }));
    assert.deepEqual([reply.status, reply.json?.error?.code], [400, "KEY_EVENT_INVALID"], reply.text);
    assert.match(reply.json.error.message, TIME_REASON);
    assert.equal(await sizeOf(client), before, "nothing appended");
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("format 2 negative control: a planted ROTATED line after a retimed HEAD line (genuine hash and position, canonicalTime + 1000) is named by check-log and refused at start-up", async () => {
  const h = await rotationHistory("plantedtime", 0x7561);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    assert.equal((await client.register(h.events[0])).status, 201);
    const heads = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.post(heads, await h.statement(h.commitAt - 1, null))).status, 201);
    assert.equal((await client.post(heads, await h.sign(signerOf(h.O1), retimedOf(h), h.heads[h.commitAt - 1]))).status, 201);
    const verifier = { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin };
    await handle.close();
    assert.equal(witnessLib.checkLog(dir, verifier).ok, true, "the log before the planted line is clean");
    const lines = logLines(dir);
    const rotated = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: h.historyId, rotation: h.events[h.commitAt], previousHead: h.ref(h.commitAt - 1), rotationHead: h.ref(h.commitAt), receivedAt: 1 };
    assert.equal(t.validateEntry(rotated), null);
    const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
    appendFileSync(join(dir, "log.jsonl"), `${core.canonicalEncode({ index: lines.length, entry: rotated })}\n`);

    const report = witnessLib.checkLog(dir, verifier);
    assert.equal(report.ok, false);
    const named = report.problems.find((problem) => problem.file === "log.jsonl" && problem.line === lines.length + 1);
    assert.ok(named, JSON.stringify(report.problems));
    assert.match(named.message, TIME_REASON);

    const key = witnessLib.loadWitnessKey(join(dir, "witness-key.json"));
    const config = witnessLib.loadConfig(join(dir, "config.json"));
    await assert.rejects(
      witnessLib.Witness.open({ dataDir: dir, origin: config.origin, signer: key.signer, verifierKey: key.verifierKey, logger: { info: () => {}, warn: () => {}, error: () => {} } }),
      (error) => {
        assert.ok(error instanceof witnessLib.DataError, String(error));
        assert.match(error.message, new RegExp(`log\\.jsonl line ${lines.length + 1}: .*not the rotation's timestamp`));
        return true;
      },
    );
    assert.equal(readFileSync(join(dir, "checkpoints.jsonl"), "utf8"), checkpointsBefore, "no checkpoint written on the refusal");
  } finally {
    await handle.close().catch(() => {});
    h.cleanup();
  }
});
