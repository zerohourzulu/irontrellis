// Version set 2.2 interop: a real witness (the HTTP service) registers a format-2.2 genesis (refusalAccountingVersion) and witnesses a
// head past a REFUSALS_RATE_LIMITED count written by a session; the log replays. A witness never parses ordinary events,
// so what it must accept is the 2.2 genesis and heads over the new event's records.
import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { core, startWitness, t, tempDir, TestClient } from "./helpers.mjs";

test("a 2.2 history with a signed rate-limit count is registered and witnessed end to end by the HTTP witness", async () => {
  const { dir, cleanup } = tempDir("irontrellis-witness-ratecount-");
  const handle = await startWitness({ dir: join(dir, "witness") });
  try {
    const client = new TestClient(handle.url, handle.witness.verifierKey);
    const historyFile = join(dir, "history.jsonl");
    const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), nextKey: false, witness: false });
    await owner.createAgent({ id: "bea" });
    const pair = core.generateKeyPair("ed25519", "key:bea");
    await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + 3_600_000 });
    const domain = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state().genesis.domain;
    const runtime = core.openLocalRuntime({ historyFile, domain,
      owner: "o", controller: "o", now: () => Date.now(), session: "session:bea", signHash: core.signHashWith(pair), witness: false });
    const at = Date.now();
    await runtime.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:0123456789abcdef0123456789abcdef", count: 12, firstAttemptAt: at - 100, lastAttemptAt: at - 1, merged: false, saturated: false }] });
    const signer = core.loadOwnerKeyFile(`${historyFile}.owner-key.json`);
    const state = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state();
    assert.equal(state.genesis.versions.refusalAccountingVersion, "irontrellis-refusal-accounting/1");
    const p = state.events.findIndex((e) => e.type === "REFUSALS_RATE_LIMITED");
    assert.equal(p, state.head.position, "the count is the head");
    const historyId = state.eventHistoryHashes[0];
    const registered = await client.register(state.events[0]);
    assert.equal(registered.status, 201, registered.text);
    assert.equal(registered.json.historyId, historyId);
    const head = (n) => ({ hash: state.eventHistoryHashes[n], position: n, canonicalTime: state.events[n].timestamp });
    const statement = (n, previous) => t.signHeadStatement(signer, { version: t.HEAD_STATEMENT_VERSION, historyId, domain: state.genesis.domain, head: head(n), previous: previous === null ? null : { hash: head(previous).hash, position: previous } });
    const heads = `/v1/histories/${historyId}/heads`;
    assert.equal((await client.post(heads, await statement(0, null))).status, 201);
    const past = await client.post(heads, await statement(p, 0));
    assert.equal(past.status, 201, past.text);
    assert.deepEqual((await client.get(`/v1/histories/${historyId}`)).json.latest.head, head(p));
    owner.close();
  } finally {
    await handle.close();
    cleanup();
  }
});

test("an upgraded 2.1 history: the HTTP witness registers its 2.1 genesis and witnesses heads past HISTORY_VERSION_UPGRADED and a count after it", async () => {
  const { dir, cleanup } = tempDir("irontrellis-witness-upgrade-");
  const handle = await startWitness({ dir: join(dir, "witness") });
  try {
    const client = new TestClient(handle.url, handle.witness.verifierKey);
    const historyFile = join(dir, "history.jsonl");
    const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), nextKey: false, witness: false, versionSet: "2.1" });
    await owner.createAgent({ id: "bea" });
    const pair = core.generateKeyPair("ed25519", "key:bea");
    await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + 3_600_000 });
    await owner.upgradeHistoryVersion({ to: "2.2", reason: "version set 2.2" });
    const domain = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state().genesis.domain;
    const runtime = core.openLocalRuntime({ historyFile, domain, owner: "o", controller: "o", now: () => Date.now(), session: "session:bea", signHash: core.signHashWith(pair), witness: false });
    await runtime.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:" + "0f".repeat(16), count: 5, firstAttemptAt: Date.now() - 100, lastAttemptAt: Date.now() - 1, merged: false, saturated: false }] });
    const signer = core.loadOwnerKeyFile(`${historyFile}.owner-key.json`);
    const state = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state();
    assert.equal("refusalAccountingVersion" in state.genesis.versions, false, "the genesis stays 2.1");
    const u = state.events.findIndex((e) => e.type === "HISTORY_VERSION_UPGRADED"), c = state.events.findIndex((e) => e.type === "REFUSALS_RATE_LIMITED");
    assert.ok(u > 0 && c === u + 1 && c === state.head.position);
    const historyId = state.eventHistoryHashes[0];
    assert.equal((await client.register(state.events[0])).status, 201);
    const head = (n) => ({ hash: state.eventHistoryHashes[n], position: n, canonicalTime: state.events[n].timestamp });
    const statement = (n, previous) => t.signHeadStatement(signer, { version: t.HEAD_STATEMENT_VERSION, historyId, domain: state.genesis.domain, head: head(n), previous: previous === null ? null : { hash: head(previous).hash, position: previous } });
    const heads = `/v1/histories/${historyId}/heads`;
    assert.equal((await client.post(heads, await statement(0, null))).status, 201);
    const atUpgrade = await client.post(heads, await statement(u, 0));
    assert.equal(atUpgrade.status, 201, atUpgrade.text);
    const atCount = await client.post(heads, await statement(c, u));
    assert.equal(atCount.status, 201, atCount.text);
    assert.deepEqual((await client.get(`/v1/histories/${historyId}`)).json.latest.head, head(c));
    owner.close();
  } finally {
    await handle.close();
    cleanup();
  }
});
