// The witness recovery signer (WITNESS-RECOVERY-SIGNER-SCOPING-02, -03; Astra's controls 2 and 3): a pure recovery, signed
// only by committed next keys, reaches a witness through ONE version-2 HEAD leaf that carries the recovery rotation and
// the statement of the head it produces, signed by a key the rotation reveals. The head is computed from the rotation,
// never taken from the request; a recovery-signed statement must extend the rotation's own previousHead (L =
// previousHead, RECOVERY_SUPERSEDE_GAP otherwise). Real format-2 histories built with the owner API, an in-process
// witness on an ephemeral port, every receipt verified (TestClient), restart replay and check-log on every log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, core, keyPair, ownerKeyOf, signerOf, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const { checkLog } = witnessLib;
const RECOVERY = "COMMITTED_NEXT_KEYS";

/**
 * A format-2 history: owner:1 (signs here) and owner:2, an agent, then a rotation that keeps both keys, commits to next:1
 * and next:2 and turns recovery on (threshold 1), `extra` more events by owner:1, and then (locally, no witness) a pure
 * recovery: next:1 reveals itself and alone signs, committing to x:1. Returns the events and heads, the signers, and
 * statement makers.
 */
/**
 * `attested`: the policy is ATTESTED (humanFloor), with attestations for owner:1, owner:2 and next:1 (not next:2); the
 * recovery reveals `revealed` (next:1, or next:1 and next:2) and keeps the policy ATTESTED for the new set (next:1 attested).
 * `keep`: the current owner keys (key ids) the recovery keeps in the new set.
 */
async function recoveryHistory(name, seed, { extra = 2, after = 1, attested = false, revealedBoth = false, keep = [] } = {}) {
  const { dir, cleanup } = tempDir(`itw-recsig-${name}-`);
  const O1 = keyPair("owner:1", seed), O2 = keyPair("owner:2", seed + 1), N1 = keyPair("next:1", seed + 2), N2 = keyPair("next:2", seed + 3), X1 = keyPair("x:1", seed + 4);
  let tick = 1_800_000_000_000;
  const historyFile = join(dir, "history.jsonl");
  const base = { historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const AT = keyPair("attester:1", seed + 5), AT2 = keyPair("attester:2", seed + 6);
  let historyIdForStatements;
  const attestation = async (subject) => {
    const body = { version: "irontrellis-human-attestation/1", audience: base.domain, subject: ownerKeyOf(subject), profile: "phl:ceremony/1", attesterKeyId: AT.keyId, evidenceDigest: `0x${"cd".repeat(32)}`, notBefore: 0, expiresAt: 4_000_000_000_000, historyId: historyIdForStatements };
    return { ...body, signature: await signerOf(AT).signHash(core.humanAttestationHash({ ...body, signature: "" })) };
  };
  const attestedPolicy = async (subjects) => ({ threshold: 1, recovery: RECOVERY, humanFloor: "ATTESTED", attesters: [ownerKeyOf(AT), ownerKeyOf(AT2)], attestations: await Promise.all(subjects.map(attestation)) });
  const handle = await core.createLocalOwner({ ...base, signer: signerOf(O1), nextKey: false, coOwnerKeys: [ownerKeyOf(O2)] });
  // A statement set after the genesis names the history (A-107.4).
  historyIdForStatements = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state().eventHistoryHashes[0];
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({
    type: "OWNER_KEYS_ROTATED",
    data: { ownerKeys: [ownerKeyOf(O1), ownerKeyOf(O2)], nextKeyDigests: [core.ownerKeyDigest(ownerKeyOf(N1)), core.ownerKeyDigest(ownerKeyOf(N2))], ownerPolicy: attested ? await attestedPolicy([O1, O2, N1]) : { threshold: 1, recovery: RECOVERY } },
  });
  await handle.submitControlEvent(prepared, [await core.authorizeControlEvent(signerOf(O1), prepared)]);
  for (let i = 0; i < extra; i += 1) await handle.createAgent({ id: `pre-${i}` });
  handle.close();
  const recovered = await core.openLocalOwner({ ...base }).recoverOwnerKeys({
    revealed: revealedBoth ? [signerOf(N1), signerOf(N2)] : [signerOf(N1)], nextPublicKeys: [X1.credential], keepOwnerKeys: keep, ownerPolicy: attested ? await attestedPolicy([N1]) : { threshold: 1, recovery: RECOVERY },
  });
  const owner = core.openLocalOwner({ ...base, signer: signerOf(N1) });
  for (let i = 0; i < after; i += 1) await owner.createAgent({ id: `post-${i}` });
  owner.close();
  const state = core.openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const events = state.events.map((event) => JSON.parse(JSON.stringify(event)));
  const heads = events.map((event, position) => Object.freeze({ hash: state.eventHistoryHashes[position], position, canonicalTime: event.timestamp }));
  const historyId = state.eventHistoryHashes[0];
  const ref = (position) => ({ hash: heads[position].hash, position });
  const commitAt = events.findIndex((event) => event.type === "OWNER_KEYS_ROTATED");
  const r = recovered.head.position;
  assert.equal(events[r].type, "OWNER_KEYS_ROTATED");
  const sign = (signer, head, previous) => t.signHeadStatement(signer, {
    version: t.HEAD_STATEMENT_VERSION, historyId, domain: events[0].data.domain, head, previous: previous === null ? null : { hash: previous.hash, position: previous.position },
  });
  /** The statement of head `position` (previous `from`, a position or null), by `signer` (default owner:1 before r, next:1 from r). */
  const statement = (position, from, signer = signerOf(position >= r ? N1 : O1)) => sign(signer, heads[position], from === null ? null : heads[from]);
  const keyEvent = (position, extraBody = {}) => ({ event: events[position], previousHead: ref(position - 1), eventHead: ref(position), ...extraBody });
  return { dir, cleanup, O1, O2, N1, N2, X1, events, heads, historyId, ref, commitAt, r, sign, statement, keyEvent };
}

/** Registers the history and brings the witness to head `upTo` (the commitment rotation delivered with its statement). */
async function feed(client, h, upTo) {
  assert.equal((await client.register(h.events[0])).status, 201);
  assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.commitAt - 1, null))).status, 201);
  const commit = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.commitAt, { statement: await h.statement(h.commitAt, h.commitAt - 1) }));
  assert.equal(commit.status, 201, commit.text);
  for (let p = h.commitAt + 1; p <= upTo; p += 1) {
    const reply = await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(p, p - 1));
    assert.equal(reply.status, 201, reply.text);
  }
}

const logLines = (dir) => readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line.length > 0).map((line) => JSON.parse(line));
const sizeOf = async (client) => Number((await client.get("/v1/checkpoint")).text.split("\n")[1]);
const restart = async (handle, dir) => { await handle.close(); const next = await startWitness({ dir, init: false }); return [next, new TestClient(next.url, next.witness.verifierKey)]; };
const audit = (dir, handle) => checkLog(dir, { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin });

test("a pure recovery reaches the witness: one version-2 HEAD leaf (no ROTATED), epochs advance to the revealed key, its statements count after; a byte-identical retry is 200 with nothing appended; restart and check-log", async () => {
  const h = await recoveryHistory("pos", 0x6101);
  let handle = await startWitness({ dir: join(h.dir, "witness"), init: true });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    const info = (await client.get("/v1/witness")).json;
    assert.equal(info.recoverySigner, true, "the capability is advertised");
    // Before the recovery: a plain (version-1) HEAD at r by the revealed key is refused, as before.
    const plain = await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.r, h.r - 1));
    assert.deepEqual([plain.status, plain.json.error.code], [400, "SIGNATURE_INVALID"]);
    const before = await sizeOf(client);
    const body = h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) });
    const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
    assert.equal(reply.status, 201, reply.text);
    assert.equal(await sizeOf(client), before + 1, "exactly one leaf");
    const entry = reply.json.receipt.entry;
    assert.deepEqual([entry.version, entry.kind, entry.recovery.previousHead, entry.signedStatement.keyId], [t.WITNESS_ENTRY_VERSION_2, "HEAD", h.ref(h.r - 1), "next:1"]);
    assert.deepEqual(reply.json.latest.head, h.heads[h.r]);
    assert.deepEqual(reply.json.epochs.at(-1).keys.map((key) => key.keyId), ["next:1"]);
    assert.equal(reply.json.epochs.at(-1).fromPosition, h.r + 1);
    // The retry: the recorded key event, byte-identical, nothing appended.
    const retry = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
    assert.deepEqual([retry.status, retry.json.receipt.index], [200, reply.json.receipt.index]);
    assert.equal(await sizeOf(client), before + 1);
    // The revealed key, now in force, signs the next head as any owner key.
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.r + 1, h.r))).status, 201);
    // Only this leaf is version 2; every other leaf stays version 1; no ROTATED leaf for the recovery.
    const lines = logLines(join(h.dir, "witness"));
    assert.deepEqual(lines.filter((line) => line.entry.version === t.WITNESS_ENTRY_VERSION_2).map((line) => line.index), [reply.json.receipt.index]);
    assert.equal(lines.filter((line) => line.entry.kind === "ROTATED").length, 1, "only the commitment rotation has a ROTATED leaf");
    const summary = (await client.get(`/v1/histories/${h.historyId}`)).json;
    [handle, client] = await restart(handle, join(h.dir, "witness"));
    const again = (await client.get(`/v1/histories/${h.historyId}`)).json;
    assert.deepEqual({ ...again, checkpoint: undefined }, { ...summary, checkpoint: undefined }, "the replay rebuilds the same state");
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, body)).status, 200, "still recorded after a restart");
    await handle.close();
    const report = audit(join(h.dir, "witness"), handle);
    handle = undefined;
    assert.equal(report.ok, true, JSON.stringify(report.problems));
  } finally {
    await handle?.close();
    h.cleanup();
  }
});

test("the binding: a valid recovery rotation with an independently signed different head (same position, same previous), or with another eventHead, or with either reference substituted, is refused and nothing is appended; the admin route alike", async () => {
  const h = await recoveryHistory("bind", 0x6201);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    const other = { hash: `0x${"5a".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime };
    const signer = signerOf(h.N1);
    const before = await sizeOf(client);
    const cases = [
      ["a different head at r (signed by the revealed key, previous r - 1)", h.keyEvent(h.r, { statement: await h.sign(signer, other, h.heads[h.r - 1]) }), "INVALID_STATEMENT"],
      ["eventHead substituted with that head", { ...h.keyEvent(h.r), eventHead: { hash: other.hash, position: h.r }, statement: await h.sign(signer, other, h.heads[h.r - 1]) }, "KEY_EVENT_INVALID"],
      ["the statement's previous substituted (another held head)", h.keyEvent(h.r, { statement: await h.sign(signer, h.heads[h.r], h.heads[h.r - 2]) }), "RECOVERY_SUPERSEDE_GAP"],
      ["previousHead substituted (another held head), statement unchanged", { ...h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) }), previousHead: h.ref(h.r - 2) }, undefined],
      ["the computed head with another canonicalTime", h.keyEvent(h.r, { statement: await h.sign(signer, { ...h.heads[h.r], canonicalTime: h.heads[h.r].canonicalTime + 1 }, h.heads[h.r - 1]) }), "INVALID_STATEMENT"],
      ["signed by the other committed key, which the rotation does not reveal", h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1, signerOf(h.N2)) }), "SIGNATURE_INVALID"],
    ];
    for (const [name, body, code] of cases) {
      const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
      assert.equal(reply.status >= 400, true, `${name}: ${reply.text}`);
      if (code !== undefined) assert.equal(reply.json.error.code, code, `${name}: ${reply.text}`);
      const bundle = { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...body };
      const admin = await client.post("/v1/admin/key-events", bundle, { authorization: `Bearer ${ADMIN_TOKEN}` });
      assert.equal(admin.status >= 400, true, `${name} (admin): ${admin.text}`);
      assert.equal(await sizeOf(client), before, `${name}: nothing appended`);
    }
    // The genuine pair is accepted, through the admin import too (a fresh witness).
    const genuine = h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) });
    const bundle = { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...genuine };
    const imported = await client.post("/v1/admin/key-events", bundle, { authorization: `Bearer ${ADMIN_TOKEN}` });
    assert.equal(imported.status, 201, imported.text);
    assert.equal(imported.json.receipt.entry.version, t.WITNESS_ENTRY_VERSION_2);
    assert.equal((await client.post("/v1/admin/key-events", bundle, { authorization: `Bearer ${ADMIN_TOKEN}` })).status, 200, "a byte-identical import retry");
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("L earlier than previousHead (the witness lacks r - 1): RECOVERY_SUPERSEDE_GAP, live and admin, retried byte-identical, nothing appended; the same recovery is accepted once r - 1 is delivered", async () => {
  const h = await recoveryHistory("gap", 0x6301);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 2);
    const body = h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) });
    const before = await sizeOf(client);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
      assert.deepEqual([reply.status, reply.json.error.code], [400, "RECOVERY_SUPERSEDE_GAP"], reply.text);
      const admin = await client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...body }, { authorization: `Bearer ${ADMIN_TOKEN}` });
      assert.deepEqual([admin.status, admin.json.error.code], [400, "RECOVERY_SUPERSEDE_GAP"], admin.text);
    }
    // A chain (supersede request) from the same gap is refused the same way.
    const chained = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain: await h.statement(h.r, h.r - 1) }));
    assert.deepEqual([chained.status, chained.json.error.code], [400, "RECOVERY_SUPERSEDE_GAP"]);
    assert.equal(await sizeOf(client), before, "nothing appended");
    // The other side of the boundary: with r - 1 delivered, L = previousHead and the same request is accepted.
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(h.r - 1, h.r - 2))).status, 201);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, body)).status, 201);
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("supersede by a recovery signer (L = previousHead): a thief's heads after r - 1 are superseded by SUPERSEDED then one version-2 HEAD; 409 SUPERSEDED after; a later conflicting head at r is an EQUIVOCATION whose first is the recovery statement; restart and check-log", async () => {
  const h = await recoveryHistory("sup", 0x6401);
  const dir = join(h.dir, "witness");
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    // The thief holds owner:1: two heads of their own after L = r - 1.
    const thief = signerOf(h.O1);
    const forged1 = await h.sign(thief, { hash: `0x${"b1".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
    const forged2 = await h.sign(thief, { hash: `0x${"b2".repeat(32)}`, position: h.r + 1, canonicalTime: h.heads[h.r].canonicalTime + 1 }, forged1.statement.head);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged1)).status, 201);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged2)).status, 201);
    // A statement alone does not supersede: STALE_PREVIOUS.
    const statementOnly = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) }));
    assert.deepEqual([statementOnly.status, statementOnly.json.error.code], [409, "STALE_PREVIOUS"]);
    const chain = await h.statement(h.r, h.r - 1);
    const body = h.keyEvent(h.r, { chain });
    const before = await sizeOf(client);
    const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
    assert.equal(reply.status, 201, reply.text);
    assert.equal(await sizeOf(client), before + 2, "SUPERSEDED and one version-2 HEAD");
    assert.deepEqual([reply.json.superseded.entry.kind, reply.json.superseded.entry.supersededCount], ["SUPERSEDED", 2]);
    assert.deepEqual([reply.json.receipt.entry.version, reply.json.receipt.entry.kind], [t.WITNESS_ENTRY_VERSION_2, "HEAD"]);
    assert.deepEqual(reply.json.latest.head, h.heads[h.r]);
    // The thief's head at r states a superseded head (owner:1 is still in force at r): 409 SUPERSEDED. Past r owner:1 is
    // retired, so its head at r + 1 no longer verifies at all.
    assert.deepEqual([(await client.post(`/v1/histories/${h.historyId}/heads`, forged1)).json.error.code], ["SUPERSEDED"]);
    assert.deepEqual([(await client.post(`/v1/histories/${h.historyId}/heads`, forged2)).json.error.code], ["SIGNATURE_INVALID"]);
    // A different head at r by a key in force there (the thief again): evidence, the recovery statement is `first`.
    const conflicting = await h.sign(thief, { hash: `0x${"b3".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
    const equivocation = await client.post(`/v1/histories/${h.historyId}/heads`, conflicting);
    assert.deepEqual([equivocation.status, equivocation.json.error.code], [409, "EQUIVOCATION"]);
    assert.equal(equivocation.json.receipt.entry.first.keyId, "next:1");
    // One supersede per rotation: the retry is the recorded key event.
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, body)).status, 200);
    [handle, client] = await restart(handle, dir);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged1)).json.error.code, "SUPERSEDED");
    await handle.close();
    const report = audit(dir, handle);
    handle = undefined;
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.equal(report.kinds.SUPERSEDED, 1);
  } finally {
    await handle?.close();
    h.cleanup();
  }
});

test("a recovery's head that a thief of the lost key delivered, and the thief's head after it: the recovery without its chain is refused 409 STALE_PREVIOUS and nothing is recorded; the owner's chain then replaces both; without a later head it is recorded as before; restart and check-log", async () => {
  for (const later of [true, false]) {
    const h = await recoveryHistory(later ? "later" : "alone", later ? 0x6431 : 0x6441);
    const dir = join(h.dir, "witness");
    let handle = await startWitness({ dir });
    let client = new TestClient(handle.url, handle.witness.verifierKey);
    try {
      await feed(client, h, h.r - 1);
      const heads = `/v1/histories/${h.historyId}/heads`, events = `/v1/histories/${h.historyId}/key-events`, thief = signerOf(h.O1);
      // owner:1 (lost or stolen) is in force at r here: the genuine head r with its statement, then a head of the thief's.
      assert.equal((await client.post(heads, await h.sign(thief, h.heads[h.r], h.heads[h.r - 1]))).status, 201);
      const forged = await h.sign(thief, { hash: `0x${"b7".repeat(32)}`, position: h.r + 2, canonicalTime: h.heads[h.r].canonicalTime + 2 }, h.heads[h.r]);
      if (later) assert.equal((await client.post(heads, forged)).status, 201);
      const before = await sizeOf(client), statement = await h.statement(h.r, h.r - 1);
      const plain = await client.post(events, h.keyEvent(h.r, { statement }));
      if (!later) {
        assert.equal(plain.status, 201, plain.text);
        assert.deepEqual([plain.json.receipt.entry.kind, plain.json.latest.head], ["ROTATED", h.heads[h.r]]);
      } else {
        for (const reply of [plain, await client.post(events, h.keyEvent(h.r))]) {
          assert.deepEqual([reply.status, reply.json.error?.code], [409, "STALE_PREVIOUS"], reply.text);
          assert.match(reply.json.error.message, /chain/);
          assert.deepEqual(reply.json.latest.head, forged.statement.head);
        }
        assert.equal(await sizeOf(client), before, "nothing was recorded");
        const replaced = await client.post(events, h.keyEvent(h.r, { chain: statement }));
        assert.equal(replaced.status, 201, replaced.text);
        assert.deepEqual([replaced.json.superseded.entry.supersededCount, replaced.json.latest.head], [2, h.heads[h.r]]);
      }
      assert.equal((await client.post(heads, await h.statement(h.r + 1, h.r))).status, 201, "the new key's next head");
      [handle, client] = await restart(handle, dir);
      assert.deepEqual((await client.get(`/v1/histories/${h.historyId}`)).json.latest.head, h.heads[h.r + 1]);
      await handle.close();
      const report = audit(dir, handle);
      handle = undefined;
      assert.equal(report.ok, true, JSON.stringify(report.problems));
    } finally {
      await handle?.close();
      h.cleanup();
    }
  }
});

/** The recovery's own hash with another time, signed by a key in force at r: the witness held it before the recovery arrived. */
const retimedHead = (h, shift = 1000) => ({ ...h.heads[h.r], canonicalTime: h.heads[h.r].canonicalTime + shift });
const NOT_THE_TIME = /the head held at \d+ names canonicalTime \d+, not the rotation's timestamp/;

test("a recovery whose own hash with another time (a second later, or one millisecond earlier) is held, signed with a lost key: refused without a chain; the recovery-signed chain replaces it; twice; a restart in between; and a second witness that was a head behind takes the chain by the old key from the head it held", async () => {
  for (const [n, [later, shift]] of [[false, 1000], [true, 1000], [false, -1], [true, -1]].entries()) {
    const h = await recoveryHistory(`ret${n}`, 0x6461 + 16 * n), thief = signerOf(h.O1);
    const heads = `/v1/histories/${h.historyId}/heads`, events = `/v1/histories/${h.historyId}/key-events`, statement = await h.statement(h.r, h.r - 1);
    const forged = await h.sign(thief, { hash: `0x${"ba".repeat(32)}`, position: h.r + 2, canonicalTime: h.heads[h.r].canonicalTime + 1001 }, h.heads[h.r]);
    const handles = [];
    try {
      for (const last of [h.r - 1, h.r - 2]) {
        const dir = join(h.dir, `witness-${last}`), behind = last === h.r - 2;
        let handle = await startWitness({ dir }), client = new TestClient(handle.url, handle.witness.verifierKey);
        handles.push(() => handle.close());
        await feed(client, h, last);
        assert.equal((await client.post(heads, await h.sign(thief, retimedHead(h, shift), h.heads[last]))).status, 201);
        if (later) assert.equal((await client.post(heads, forged)).status, 201);
        const before = await sizeOf(client);
        const refusals = [h.keyEvent(h.r), h.keyEvent(h.r, { statement }), ...(behind ? [h.keyEvent(h.r, { chain: statement })] : [])];
        for (const again of [false, true]) {
          if (again) [handle, client] = await restart(handle, dir);
          for (const body of refusals) {
            const reply = await client.post(events, body);
            assert.deepEqual([reply.status, reply.json.error?.code], [400, "KEY_EVENT_INVALID"], reply.text);
            assert.match(reply.json.error.message, NOT_THE_TIME);
          }
        }
        assert.equal(await sizeOf(client), before, "nothing was recorded");
        const body = h.keyEvent(h.r, { chain: behind ? await h.sign(thief, h.heads[h.r], h.heads[last]) : statement });
        const replaced = await client.post(events, body);
        assert.equal(replaced.status, 201, replaced.text);
        assert.deepEqual([replaced.json.superseded.entry.supersededCount, replaced.json.latest.head], [later ? 2 : 1, h.heads[h.r]]);
        assert.deepEqual(logLines(dir).slice(before).map((line) => [line.entry.kind, line.entry.version === t.WITNESS_ENTRY_VERSION_2]), behind ? [["SUPERSEDED", false], ["HEAD", false], ["ROTATED", false]] : [["SUPERSEDED", false], ["HEAD", true]]);
        assert.equal((await client.post(events, body)).status, 200, "the owner sends it twice");
        [handle, client] = await restart(handle, dir);
        assert.equal((await client.post(events, body)).status, 200, "and after a restart");
        assert.equal(await sizeOf(client), before + (behind ? 3 : 2));
        assert.equal((await client.post(heads, await h.statement(h.r + 1, h.r))).status, 201, "the new key's next head");
        await handle.close();
        const report = audit(dir, handle);
        assert.equal(report.ok, true, JSON.stringify(report.problems));
      }
    } finally {
      for (const close of handles) await close().catch(() => {});
      h.cleanup();
    }
  }
});

test("a key that the recovery keeps signed that head: no chain replaces it, live or in the replay of a planted SUPERSEDED; the same head by a key that was not kept is replaced", async () => {
  const h = await recoveryHistory("retkept", 0x64c1, { keep: ["owner:1"] });
  assert.deepEqual(h.events[h.r].data.ownerKeys.map((key) => key.keyId).sort(), ["next:1", "owner:1"]);
  const heads = `/v1/histories/${h.historyId}/heads`, events = `/v1/histories/${h.historyId}/key-events`, previous = h.heads[h.r - 1];
  const chains = [await h.statement(h.r, h.r - 1), await h.sign(signerOf(h.O1), h.heads[h.r], previous), await h.sign(signerOf(h.O2), h.heads[h.r], previous)];
  try {
    for (const [pair, kept] of [[h.O1, true], [h.O2, false]]) for (const [n, chain] of chains.entries()) {
      const dir = join(h.dir, `witness-${kept}-${n}`), handle = await startWitness({ dir }), client = new TestClient(handle.url, handle.witness.verifierKey);
      try {
        await feed(client, h, h.r - 1);
        assert.equal((await client.post(heads, await h.sign(signerOf(pair), retimedHead(h), previous))).status, 201);
        const lines = logLines(dir), size = lines.length, lookup = (index) => lines[index].entry;
        const reply = await client.post(events, h.keyEvent(h.r, { chain }));
        if (kept) {
          assert.deepEqual([reply.status, reply.json.error?.code], [400, "KEY_EVENT_INVALID"], reply.text);
          assert.match(reply.json.error.message, NOT_THE_TIME);
          assert.equal(await sizeOf(client), size, "nothing was recorded");
        } else assert.equal(reply.status, 201, reply.text);
        // The replay judges the same: the entry a witness without this rule would have written.
        const held = retimedHead(h);
        const planted = (signed) => ({ version: t.WITNESS_ENTRY_VERSION, kind: "SUPERSEDED", historyId: h.historyId, rotation: h.events[h.r], previousHead: h.ref(h.r - 1), rotationHead: h.ref(h.r), chain: signed,
          supersededFromIndex: size - 2, supersededToIndex: size, supersededLatest: { position: held.position, hash: held.hash, index: size - 1 }, supersededCount: 1, receivedAt: 1 });
        const retimedChain = await h.sign(signerOf(h.O2), held, previous);
        for (const verify of [true, false]) {
          const replay = (entry) => {
            assert.equal(t.validateEntry(entry), null);
            const state = witnessLib.emptyState();
            for (const line of lines) assert.equal(witnessLib.applyEntry(state, line.entry, line.index, { verify, lookup }), null);
            return witnessLib.applyEntry(state, entry, size, { verify, lookup });
          };
          if (kept) assert.match(replay(planted(chain)), NOT_THE_TIME);
          else assert.equal(replay(planted(chain)), null);
          assert.match(replay(planted(retimedChain)), /a statement of the rotation's head names canonicalTime/, "the chain's own time is always checked");
        }
      } finally { await handle.close(); }
    }
  } finally { h.cleanup(); }
});

test("a supersede across a gap (the witness holds a head before r - 1 and a thief's heads after it): RECOVERY_SUPERSEDE_GAP, nothing appended", async () => {
  const h = await recoveryHistory("supgap", 0x6501);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 2);
    const thief = signerOf(h.O1);
    const forged = await h.sign(thief, { hash: `0x${"c1".repeat(32)}`, position: h.r - 1, canonicalTime: h.heads[h.r - 1].canonicalTime }, h.heads[h.r - 2]);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged)).status, 201);
    const before = await sizeOf(client);
    for (const chain of [await h.statement(h.r, h.r - 1), await h.sign(signerOf(h.N1), h.heads[h.r], h.heads[h.r - 2])]) {
      const reply = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain }));
      assert.deepEqual([reply.status, reply.json.error.code], [400, "RECOVERY_SUPERSEDE_GAP"], reply.text);
    }
    assert.equal(await sizeOf(client), before);
  } finally {
    await handle.close();
    h.cleanup();
  }
});

test("a recovery whose head the lost key signed onto a head before r - 1, and a thief's head after it: the recovery-signed statement is refused and nothing is recorded, because the witness cannot know that no chain will come: the same statement is public at another witness, and a chain by the old key still replaces both heads", async () => {
  const h = await recoveryHistory("gapheld", 0x6451);
  const dir = join(h.dir, "witness");
  const first = await startWitness({ dir: join(h.dir, "first") });
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const heads = `/v1/histories/${h.historyId}/heads`, events = `/v1/histories/${h.historyId}/key-events`, thief = signerOf(h.O1);
    // Another witness has the recovery: its statement, signed by the revealed key, can be read there by anyone.
    const other = new TestClient(first.url, first.witness.verifierKey);
    await feed(other, h, h.r - 1);
    assert.equal((await other.post(events, h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) }))).status, 201);
    const copied = (await other.get(`${heads}/${h.r}`)).json.receipt.entry.signedStatement;
    assert.equal(copied.keyId, h.N1.keyId);
    // This one is a head behind (r - 2) when the thief comes.
    await feed(client, h, h.r - 2);
    assert.equal((await client.post(heads, await h.sign(thief, h.heads[h.r], h.heads[h.r - 2]))).status, 201);
    const forged = await h.sign(thief, { hash: `0x${"b9".repeat(32)}`, position: h.r + 2, canonicalTime: h.heads[h.r].canonicalTime + 2 }, h.heads[h.r]);
    assert.equal((await client.post(heads, forged)).status, 201);
    const before = await sizeOf(client);
    for (const [body, answer] of [[h.keyEvent(h.r, { statement: copied }), [400, "RECOVERY_SUPERSEDE_GAP"]], [h.keyEvent(h.r, { chain: copied }), [400, "RECOVERY_SUPERSEDE_GAP"]], [h.keyEvent(h.r), [409, "STALE_PREVIOUS"]]]) {
      const reply = await client.post(events, body);
      assert.deepEqual([reply.status, reply.json.error?.code], answer, reply.text);
    }
    assert.equal(await sizeOf(client), before, "nothing was recorded");
    [handle, client] = await restart(handle, dir);
    // The owner finds the old key again (a backup, a co-owner): its chain from the head this witness did hold.
    const replaced = await client.post(events, h.keyEvent(h.r, { chain: await h.sign(signerOf(h.O1), h.heads[h.r], h.heads[h.r - 2]) }));
    assert.equal(replaced.status, 201, replaced.text);
    assert.deepEqual([replaced.json.superseded.entry.supersededCount, replaced.json.latest.head], [2, h.heads[h.r]]);
    assert.equal((await client.post(heads, await h.statement(h.r + 1, h.r))).status, 201, "the new key's next head");
    await handle.close();
    const report = audit(dir, handle);
    handle = undefined;
    assert.equal(report.ok, true, JSON.stringify(report.problems));
  } finally {
    await handle?.close();
    await first.close();
    h.cleanup();
  }
});

test("crash: SUPERSEDED written, the version-2 HEAD torn; the restarted witness cuts the fragment; the client's retry appends only the version-2 HEAD (no second supersede); check-log passes. And a torn version-2 HEAD on the normal path, then the retry", async () => {
  for (const supersede of [true, false]) {
    const h = await recoveryHistory(supersede ? "crs" : "crn", supersede ? 0x6601 : 0x6701);
    const dir = join(h.dir, "witness");
    let handle = await startWitness({ dir });
    let client = new TestClient(handle.url, handle.witness.verifierKey);
    try {
      await feed(client, h, h.r - 1);
      if (supersede) {
        const forged = await h.sign(signerOf(h.O1), { hash: `0x${"d1".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
        assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged)).status, 201);
      }
      const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
      const body = h.keyEvent(h.r, supersede ? { chain: await h.statement(h.r, h.r - 1) } : { statement: await h.statement(h.r, h.r - 1) });
      assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, body)).status, 201);
      await handle.close();
      // The crash: the last line (the version-2 HEAD) half written; the checkpoints issued after the decision never were.
      const text = readFileSync(join(dir, "log.jsonl"), "utf8");
      const lines = text.split("\n").filter((line) => line.length > 0);
      const last = lines.pop();
      assert.match(last, /irontrellis-witness-entry\/2/);
      writeFileSync(join(dir, "log.jsonl"), `${lines.join("\n")}\n`);
      appendFileSync(join(dir, "log.jsonl"), last.slice(0, Math.floor(last.length / 2)));
      writeFileSync(join(dir, "checkpoints.jsonl"), checkpointsBefore);
      handle = await startWitness({ dir, init: false });
      client = new TestClient(handle.url, handle.witness.verifierKey);
      const size = await sizeOf(client);
      assert.equal(size, lines.length, "the fragment was cut");
      const retry = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
      assert.equal(retry.status, 201, retry.text);
      assert.equal(retry.json.superseded, undefined, "no second supersede");
      assert.equal(await sizeOf(client), size + 1, "only the version-2 HEAD");
      assert.equal(retry.json.receipt.entry.version, t.WITNESS_ENTRY_VERSION_2);
      await handle.close();
      const report = audit(dir, handle);
      handle = undefined;
      assert.equal(report.ok, true, JSON.stringify(report.problems));
    } finally {
      await handle?.close();
      h.cleanup();
    }
  }
});

test("replay and check-log refuse a planted SUPERSEDED whose recovery-signed chain does not extend its rotation's previousHead (naming the line); and a planted version-2 HEAD whose statement is not by a recovery signer", async () => {
  const h = await recoveryHistory("plant", 0x6801);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    const forged = await h.sign(signerOf(h.O1), { hash: `0x${"e1".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged)).status, 201);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain: await h.statement(h.r, h.r - 1) }))).status, 201);
    const trust = { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin };
    await handle.close();
    const path = join(dir, "log.jsonl");
    const original = readFileSync(path, "utf8");
    const plant = (kind, change) => {
      const lines = original.split("\n");
      const at = lines.findIndex((line) => line.includes(`"kind":"${kind}"`) && (kind !== "HEAD" || line.includes("irontrellis-witness-entry/2")));
      const record = JSON.parse(lines[at]);
      change(record.entry);
      lines[at] = core.canonicalEncode(record);
      writeFileSync(path, lines.join("\n"));
      return at + 1;
    };
    // The chain re-signed by the revealed key with previous = r - 2 (a held head): a recovery-signed chain off previousHead.
    // The range is moved to L' = r - 2 too (its leaf, and the two heads held after it), so every older supersede rule
    // holds and only the recovery rule (L = previousHead) can refuse it.
    const offChain = await h.sign(signerOf(h.N1), h.heads[h.r], h.heads[h.r - 2]);
    const leafOf = (position) => JSON.parse(original.split("\n").find((text) => text.includes('"kind":"HEAD"') && JSON.parse(text).entry.signedStatement?.statement.head.position === position)).index;
    const line = plant("SUPERSEDED", (entry) => { entry.chain = offChain; entry.supersededFromIndex = leafOf(h.r - 2); entry.supersededCount = 2; });
    const report = checkLog(dir, trust);
    assert.equal(report.ok, false);
    assert.ok(report.problems.some((problem) => problem.line === line && /RECOVERY_SUPERSEDE_GAP|previousHead/.test(problem.message)), JSON.stringify(report.problems));
    await assert.rejects(startWitness({ dir, init: false }), (error) => /RECOVERY_SUPERSEDE_GAP|previousHead/.test(error.message) || /log\.jsonl/.test(error.message));
    // A version-2 HEAD whose statement is by owner:2 (in force at r, not a recovery signer).
    writeFileSync(path, original);
    const owner2 = await h.sign(signerOf(h.O2), h.heads[h.r], h.heads[h.r - 1]);
    const headLine = plant("HEAD", (entry) => { entry.signedStatement = owner2; });
    const second = checkLog(dir, trust);
    // Since A-1 the SUPERSEDED before it binds that HEAD to its stored chain, so the same line is refused first as "not the
    // stored chain"; either reason names the line.
    assert.ok(second.problems.some((problem) => problem.line === headLine && /recovery signer|not completed: the HEAD is not the stored chain/.test(problem.message)), JSON.stringify(second.problems));
  } finally {
    await handle.close().catch(() => {});
    h.cleanup();
  }
});

// ---------------------------------------------------------------- SCOPING-02 §5 (2) and (3): format and standing (part 1b, Astra's 051632Z)

test("standing (the Coordinator's Q2): under DECLARED the revealed key is HUMAN and accepted (the positive test above); under ATTESTED a currently attested revealed key is accepted, and a revealed key without an attestation (class NONE) is refused WITNESS_SIGNER_UNQUALIFIED with nothing appended", async () => {
  // ATTESTED, next:1 attested: accepted.
  const valid = await recoveryHistory("att-valid", 0x6901, { attested: true });
  let handle = await startWitness({ dir: join(valid.dir, "witness") });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, valid, valid.r - 1);
    const reply = await client.post(`/v1/histories/${valid.historyId}/key-events`, valid.keyEvent(valid.r, { statement: await valid.statement(valid.r, valid.r - 1) }));
    assert.equal(reply.status, 201, reply.text);
    assert.equal(reply.json.receipt.entry.version, t.WITNESS_ENTRY_VERSION_2);
  } finally {
    await handle.close();
    valid.cleanup();
  }
  // ATTESTED, the recovery reveals next:1 (attested, it authorizes) and next:2 (no attestation: NONE); next:2 signs the statement.
  const missing = await recoveryHistory("att-missing", 0x6a01, { attested: true, revealedBoth: true });
  handle = await startWitness({ dir: join(missing.dir, "witness") });
  client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, missing, missing.r - 1);
    assert.equal(missing.events[missing.r].data.nextKeyAuthorizations.length, 2, "both revealed keys proved possession");
    const before = await sizeOf(client);
    const refused = await client.post(`/v1/histories/${missing.historyId}/key-events`, missing.keyEvent(missing.r, { statement: await missing.statement(missing.r, missing.r - 1, signerOf(missing.N2)) }));
    assert.deepEqual([refused.status, refused.json.error.code], [400, "WITNESS_SIGNER_UNQUALIFIED"], refused.text);
    assert.match(refused.json.error.message, /next:2 is NONE/);
    assert.equal(await sizeOf(client), before, "nothing appended");
    // The same recovery with its statement by the attested key: accepted (the refusal was the signer's standing alone).
    assert.equal((await client.post(`/v1/histories/${missing.historyId}/key-events`, missing.keyEvent(missing.r, { statement: await missing.statement(missing.r, missing.r - 1) }))).status, 201);
  } finally {
    await handle.close();
    missing.cleanup();
  }
});

test("format 2 only (RECOVERY_SIGNER_FORMAT): the decision and the replay both refuse a recovery-signed statement or version-2 HEAD in a history that is not format 2 (defence in depth: a format-1 epoch carries no recovery policy, so a valid format-1 registration never reaches this path)", async () => {
  const h = await recoveryHistory("fmt", 0x6b01);
  const dir = join(h.dir, "witness");
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    await handle.close();
    // The witness state rebuilt from its own log, then the history marked format 1.
    const lines = logLines(dir);
    const entries = lines.map((line) => line.entry);
    const lookup = (index) => entries[index];
    const build = () => {
      const state = witnessLib.emptyState();
      for (const line of lines) assert.equal(witnessLib.applyEntry(state, line.entry, line.index, { lookup }), null);
      state.histories.get(h.historyId).format = "irontrellis-event/1";
      return state;
    };
    const body = h.keyEvent(h.r, { statement: await h.statement(h.r, h.r - 1) });
    const decision = witnessLib.decideKeyEvent(build(), h.historyId, body, { now: 1, lookup });
    assert.deepEqual([decision.status, decision.error?.code, decision.append], [400, "RECOVERY_SIGNER_FORMAT", undefined]);
    // On the format-2 state the same body is accepted (the format is the only difference).
    const accepted = witnessLib.decideKeyEvent((() => { const state = witnessLib.emptyState(); for (const line of lines) witnessLib.applyEntry(state, line.entry, line.index, { lookup }); return state; })(), h.historyId, body, { now: 1, lookup });
    assert.equal(accepted.status, 201);
    const v2 = accepted.append.entries[0];
    assert.equal(v2.version, t.WITNESS_ENTRY_VERSION_2);
    // Replay of that version-2 HEAD into the format-1-marked state: refused, the state unchanged.
    const marked = build();
    const size = marked.size;
    assert.match(String(witnessLib.applyEntry(marked, v2, size, { lookup })), /not format 2/);
    assert.equal(marked.size, size);
  } finally {
    h.cleanup();
  }
});

// ---------------------------------------------------------------- malformed recovery rotations (Astra's block on ff041a3, 051840Z)
/** Malformed variants of a genuine recovery rotation: each passes the entry's own validation (it has a timestamp and a type). */
const malformedRotations = (genuine) => {
  const { data, ...head } = genuine;
  const { controlAuthorization: _ca, ...withoutAuthorization } = data;
  return [
    ["no data", head],
    ["empty data (Astra's case, independent-malformed-replay-01, 7bcc1275)", { ...head, data: {} }],
    ["ownerKeys not an array", { ...head, data: { ...data, ownerKeys: "next:1" } }],
    ["an owner key without its credential", { ...head, data: { ...data, ownerKeys: [{ keyId: "next:1" }] } }],
    ["nextKeyAuthorizations not an array", { ...head, data: { ...data, nextKeyAuthorizations: { keyId: "next:1" } } }],
    ["additionalControlAuthorizations not an array", { ...head, data: { ...data, additionalControlAuthorizations: 5 } }],
    ["no controlAuthorization", { ...head, data: withoutAuthorization }],
  ];
};

test("malformed recovery rotations never throw: live and admin refuse KEY_EVENT_INVALID with nothing appended; replay (with and without verify) returns a reason with the state unchanged; check-log names the line; the witness refuses to start, naming log.jsonl (ported from Astra's independent-malformed-replay-01, 7bcc1275)", async () => {
  const h = await recoveryHistory("malformed", 0x6c01);
  const dir = join(h.dir, "witness");
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    const previousHead = h.ref(h.r - 1);
    const variants = malformedRotations(h.events[h.r]);
    const prepared = [];
    for (const [name, rotation] of variants) {
      const computed = t.recoveryHeadOf(previousHead, rotation);
      assert.ok(computed, `${name}: the head is computable`);
      const signed = await h.sign(signerOf(h.N1), computed, h.heads[h.r - 1]);
      const entry = { version: t.WITNESS_ENTRY_VERSION_2, kind: "HEAD", historyId: h.historyId, signedStatement: signed, recovery: { rotation, previousHead }, receivedAt: computed.canonicalTime };
      assert.equal(t.validateEntry(entry), null, `${name}: a structurally valid version-2 envelope`);
      prepared.push({ name, rotation, computed, signed, entry });
    }
    // Live and admin.
    const before = await sizeOf(client);
    for (const { name, rotation, computed, signed } of prepared) {
      const body = { event: rotation, previousHead, eventHead: { hash: computed.hash, position: computed.position }, statement: signed };
      const live = await client.post(`/v1/histories/${h.historyId}/key-events`, body);
      assert.deepEqual([live.status, live.json?.error?.code], [400, "KEY_EVENT_INVALID"], `${name} (live): ${live.text}`);
      const admin = await client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: h.historyId, ...body }, { authorization: `Bearer ${ADMIN_TOKEN}` });
      assert.equal(admin.status, 400, `${name} (admin): ${admin.text}`);
    }
    assert.equal(await sizeOf(client), before, "nothing appended");
    assert.equal((await client.get("/v1/witness")).status, 200, "the witness still serves");
    const trust = { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin };
    await handle.close();
    handle = undefined;
    // Replay, directly.
    const lines = logLines(dir), lookup = (index) => lines[index].entry;
    for (const verify of [true, false]) {
      for (const { name, entry } of prepared) {
        const state = witnessLib.emptyState();
        for (const line of lines) assert.equal(witnessLib.applyEntry(state, line.entry, line.index, { verify, lookup }), null);
        const size = state.size;
        let result, thrown;
        try { result = witnessLib.applyEntry(state, entry, size, { verify, lookup }); } catch (error) { thrown = error; }
        assert.equal(thrown, undefined, `${name} (verify ${verify}): no exception (${thrown?.message})`);
        assert.equal(typeof result, "string", `${name} (verify ${verify})`);
        assert.match(result, /malformed|recovery/, `${name} (verify ${verify}): ${result}`);
        assert.equal(state.size, size, `${name}: the state is unchanged`);
      }
    }
    // A planted line: check-log names it; the witness refuses to start.
    const path = join(dir, "log.jsonl");
    const original = readFileSync(path, "utf8");
    for (const { name, entry } of prepared) {
      writeFileSync(path, `${original}${core.canonicalEncode({ index: lines.length, entry })}\n`);
      let report, thrown;
      try { report = checkLog(dir, trust); } catch (error) { thrown = error; }
      assert.equal(thrown, undefined, `${name} (check-log): no exception`);
      assert.equal(report.ok, false, name);
      // A structural failure, or (no controlAuthorization: valid structure, but then no revealed key signs it, so it is no
      // recovery) the recovery-signer rule: a reason on that line either way.
      assert.ok(report.problems.some((problem) => problem.line === lines.length + 1 && /malformed|recovery signer/.test(problem.message)), `${name}: ${JSON.stringify(report.problems)}`);
      await assert.rejects(startWitness({ dir, init: false }), (error) => /log\.jsonl/.test(error.message) || error.line === lines.length + 1, name);
    }
    writeFileSync(path, original);
  } finally {
    await handle?.close();
    h.cleanup();
  }
});

// ---------------------------------------------------------------- K1 A-1 on the recovery path (design 03)
test("A-1 lockout contrast (recovery path): SUPERSEDED written, the version-2 HEAD lost; a thief head extending L is refused SUPERSEDE_PENDING (93ae3e0: 201), a retry by another key is SUPERSEDE_SIGNER_CHANGED, and the attachment-less completion appends the stored chain as one version-2 HEAD; check-log clean", async () => {
  const h = await recoveryHistory("pend", 0x6d01);
  const dir = join(h.dir, "witness");
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    await feed(client, h, h.r - 1);
    const forged = await h.sign(signerOf(h.O1), { hash: `0x${"f1".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, forged)).status, 201);
    const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
    const chain = await h.statement(h.r, h.r - 1);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain }))).status, 201);
    await handle.close();
    const lines = readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line.length > 0);
    assert.match(lines.at(-1), /irontrellis-witness-entry\/2/);
    writeFileSync(join(dir, "log.jsonl"), `${lines.slice(0, -1).join("\n")}\n`);
    writeFileSync(join(dir, "checkpoints.jsonl"), checkpointsBefore);
    handle = await startWitness({ dir, init: false });
    client = new TestClient(handle.url, handle.witness.verifierKey);
    const supersededAt = lines.length - 2;
    const size = await sizeOf(client);
    // The thief (owner:1 is still in force at r): refused while the supersede is pending (93ae3e0: 201).
    const thief = await h.sign(signerOf(h.O1), { hash: `0x${"f2".repeat(32)}`, position: h.r, canonicalTime: h.heads[h.r].canonicalTime }, h.heads[h.r - 1]);
    const refused = await client.post(`/v1/histories/${h.historyId}/heads`, thief);
    assert.deepEqual([refused.status, refused.json.error?.code], [409, "SUPERSEDE_PENDING"], refused.text);
    assert.deepEqual((await client.get(`/v1/histories/${h.historyId}`)).json.supersedePending, { index: supersededAt, stage: "HEAD" });
    // The stored statement re-signed by another key (next:2 is not this recovery's signer): the evidence never changes.
    const other = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain: await h.sign(signerOf(h.N2), h.heads[h.r], h.heads[h.r - 1]) }));
    assert.deepEqual([other.status, other.json.error.code], [409, "SUPERSEDE_SIGNER_CHANGED"], other.text);
    assert.equal(await sizeOf(client), size);
    // The attachment-less completion.
    const done = await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r));
    assert.equal(done.status, 201, done.text);
    assert.equal(await sizeOf(client), size + 1, "one version-2 HEAD");
    assert.equal(done.json.receipt.entry.version, t.WITNESS_ENTRY_VERSION_2);
    assert.equal(core.canonicalEncode(done.json.receipt.entry.signedStatement), core.canonicalEncode(JSON.parse(lines[supersededAt]).entry.chain), "the stored chain's bytes");
    assert.equal((await client.post(`/v1/histories/${h.historyId}/key-events`, h.keyEvent(h.r, { chain }))).status, 200, "the owner's retry afterwards: recorded");
    await handle.close();
    const report = audit(dir, handle);
    handle = undefined;
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.deepEqual(report.incompleteRotations, []);
  } finally {
    await handle?.close();
    h.cleanup();
  }
});
