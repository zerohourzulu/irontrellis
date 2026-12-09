// rc.3 (Astra-Sec task 4, finding 2): a head is {hash, position, canonicalTime}. The same hash at the same position with
// another canonicalTime is conflicting evidence (409 EQUIVOCATION), never ALREADY_WITNESSED; the structural EQUIVOCATION
// check accepts two statements that differ only in canonicalTime and still refuses two identical heads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildHistory, startWitness, t, tempDir, TestClient, wire } from "./helpers.mjs";

test("a statement with the same hash and position but another canonicalTime is 409 EQUIVOCATION, not ALREADY_WITNESSED: for the latest head and for an earlier held head", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const h = await buildHistory({ name: "t4-time", agents: 4, seed: 0x7401 });
    const path = `/v1/histories/${h.historyId}/heads`;
    assert.equal((await client.register(h.genesis)).status, 201);
    assert.equal((await client.post(path, await h.statement(1, null))).status, 201);
    const second = await client.post(path, await h.statement(2, 1));
    assert.equal(second.status, 201);
    // The same head 2 (the latest), the same previous, signed by the same key, with another canonicalTime.
    const retimed = (position, from) => t.signHeadStatement(h.signer1, {
      version: t.HEAD_STATEMENT_VERSION, historyId: h.historyId, domain: h.domain, head: { ...h.heads[position], canonicalTime: h.heads[position].canonicalTime + 1000 }, previous: from === null ? null : h.at(h.heads[from]),
    });
    const before = handle.witness.size;
    const latest = await client.post(path, await retimed(2, 1));
    assert.notEqual(latest.json?.status, "ALREADY_WITNESSED", latest.text);
    assert.equal(latest.status, 409, latest.text);
    assert.equal(latest.json.error.code, "EQUIVOCATION");
    assert.equal(latest.json.receipt.entry.kind, "EQUIVOCATION");
    assert.deepEqual(latest.json.receipt.entry.first, wire(await h.statement(2, 1)));
    assert.equal(handle.witness.size, before + 1, "the evidence entry is appended");
    // An earlier held head (1), retimed.
    const earlier = await client.post(path, await retimed(1, null));
    assert.notEqual(earlier.json?.status, "ALREADY_WITNESSED", earlier.text);
    assert.equal(earlier.status, 409, earlier.text);
    assert.equal(earlier.json.error.code, "EQUIVOCATION");
    assert.equal(earlier.json.receipt.entry.kind, "EQUIVOCATION");
    // The genuine statements are still ALREADY_WITNESSED.
    assert.equal((await client.post(path, await h.statement(2, 1))).json.status, "ALREADY_WITNESSED");
    assert.equal((await client.post(path, await h.statement(1, null))).json.status, "ALREADY_WITNESSED");
  } finally {
    await handle.close();
    cleanup();
  }
});

test("validateEntry: an EQUIVOCATION whose statements share hash and position but differ in canonicalTime is valid; identical hash, position and time is refused", async () => {
  const h = await buildHistory({ name: "t4-entry", agents: 2, seed: 0x7411 });
  const sign = (canonicalTime) => t.signHeadStatement(h.signer1, {
    version: t.HEAD_STATEMENT_VERSION, historyId: h.historyId, domain: h.domain, head: { ...h.heads[2], canonicalTime }, previous: h.at(h.heads[1]),
  });
  const first = await sign(h.heads[2].canonicalTime);
  const entry = (a, b) => ({ version: t.WITNESS_ENTRY_VERSION, kind: "EQUIVOCATION", historyId: h.historyId, first: a, second: b, receivedAt: 1 });
  assert.equal(t.validateEntry(entry(first, await sign(h.heads[2].canonicalTime + 1))), null);
  const same = t.validateEntry(entry(first, await sign(h.heads[2].canonicalTime)));
  assert.equal(typeof same, "string");
  assert.match(same, /two different heads at the same position/);
});
