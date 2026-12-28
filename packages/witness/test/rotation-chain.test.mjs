// A rotation and the heads its retired key signed after it. The owner replaces a key; before a witness records that, a
// thief of the old key gives it the rotation's own head (public at another witness) and then a head of the thief's.
// A rotation that arrives without its chain must not be recorded then: it would leave the retired key's head as the
// latest, and a recorded rotation is only answered with its receipt, so the owner's chain could no longer replace it.
// The witness answers 409 STALE_PREVIOUS and asks for the chain. The recovery path is in recovery-signer.test.mjs, the
// owner's client in packages/core/test/witness-rotation-chain.test.mjs. In-process witness, test keys, every receipt
// verified, restart and check-log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, buildHistory, buildKeyEventHistory, core, keyPair, ownerKeyOf, signerOf, silentLogger, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const { checkLog, importKeyEvents } = witnessLib;
const logLines = (dir) => readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line.length > 0);
const kinds = (dir) => logLines(dir).map((line) => JSON.parse(line).entry.kind);
const audit = (dir, handle) => checkLog(dir, { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin });
const ref = (head) => ({ hash: head.hash, position: head.position });

/**
 * A real format-1 history whose genesis commits to the next key (the init default), with two pre-rotated rotations:
 * 0 genesis (key 1), 1 principal, 2 agent, 3 rotation to key 2, 4 and 5 agents, 6 rotation to key 3, 7 agent.
 * With `keep`, the first rotation adds key 2 and keeps key 1.
 */
async function twoRotations(name, seed, { keep = false } = {}) {
  const pairs = [0, 1, 2, 3].map((n) => keyPair(`owner:${name}:${n + 1}`, seed + n)), signers = pairs.map(signerOf);
  const digest = (n) => [core.ownerKeyDigest(ownerKeyOf(pairs[n]))];
  const base = await buildHistory({ name, agents: 0, seed });
  const domain = base.domain, genesis = { ...base.genesis, data: { ...base.genesis.data, nextKeyDigests: digest(1) } };
  const hasher = new core.HistoryHasher("irontrellis-event/1"), events = [], heads = [];
  const push = (event) => { heads.push(Object.freeze({ hash: hasher.push(event), position: events.length, canonicalTime: event.timestamp })); events.push(event); };
  push(genesis);
  let epoch = 0;
  const control = (event) => core.signControlEvent(signers[epoch], { timestamp: events.length, ...event }, domain, heads.at(-1), "sha256");
  const agent = async () => push(await control({ id: `agent:${events.length}`, type: "AGENT_CREATED", data: { agentId: `agent:${events.length}`, principalId: "owner", controllerId: "controller", initialControlEpoch: 1 } }));
  const rotate = async () => {
    const previous = heads.at(-1);
    const signed = await control({ id: `rotation:${epoch + 1}`, type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [...(keep && epoch === 0 ? [ownerKeyOf(pairs[0])] : []), ownerKeyOf(pairs[epoch + 1])], nextKeyDigests: digest(epoch + 2) } });
    const challenge = core.controlAuthorizationHash({ domain, eventId: signed.id, eventType: signed.type, timestamp: signed.timestamp, previousHead: ref(previous), effectHash: core.controlEffectHash(signed, "sha256") }, "sha256");
    push({ ...signed, data: { ...signed.data, nextKeyAuthorizations: [{ keyId: pairs[epoch + 1].keyId, scheme: pairs[epoch + 1].scheme, signature: await signers[epoch + 1].signHash(challenge) }] } });
    epoch += 1;
  };
  push(await control({ id: "principal", type: "PRINCIPAL_CREATED", data: { principalId: "owner" } }));
  await agent(); await rotate(); await agent(); await agent(); await rotate(); await agent();
  const id = heads[0].hash;
  const sign = (signer, head, previous) => t.signHeadStatement(signer, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain, head, previous: previous === null ? null : ref(previous) });
  const signerAt = (position) => signers[position <= 3 ? 0 : position <= 6 ? 1 : 2];
  /** The genuine statement of head p after head q (null: none), by the key in force at p. */
  const statement = (p, q) => sign(signerAt(p), heads[p], q === null ? null : heads[q]);
  const rotation = (p, extra = {}) => ({ event: events[p], previousHead: ref(heads[p - 1]), eventHead: ref(heads[p]), ...extra });
  /** What a thief of key 1 signs: a head of its own at position p after the head previous. */
  const forge = (p, previous, tag = 0xd1) => sign(signers[0], { hash: `0x${tag.toString(16).repeat(32)}`, position: p, canonicalTime: p }, previous);
  return { id, genesis, events, heads, signers, sign, statement, rotation, forge, r: 3, r2: 6 };
}

/** A witness, its client, and what a row does with them; closed and removed in every case. */
async function withWitness(body) {
  const { dir, cleanup } = tempDir("itw-chain-");
  const w = { dir, handle: undefined, client: undefined };
  const attach = () => { w.client = new TestClient(w.handle.url, w.handle.witness.verifierKey); };
  w.handle = await startWitness({ dir }); attach();
  w.restart = async (between = () => {}) => { await w.handle.close(); await between(); w.handle = await startWitness({ dir, init: false }); attach(); };
  w.head = (id, signed) => w.client.post(`/v1/histories/${id}/heads`, signed);
  w.event = (id, request) => w.client.post(`/v1/histories/${id}/key-events`, request);
  w.summary = async (id) => (await w.client.get(`/v1/histories/${id}`)).json;
  try { await body(w); } finally { await w.handle.close().catch(() => {}); cleanup(); }
}
const accepted = (reply, what) => assert.equal(reply.status, 201, `${what}: ${reply.text}`);
const asksForChain = (reply, latest) => {
  assert.deepEqual([reply.status, reply.json?.error?.code], [409, "STALE_PREVIOUS"], reply.text);
  assert.match(reply.json.error.message, /nothing was recorded; send the rotation again with its chain/);
  assert.deepEqual(reply.json.latest.head, latest, "the answer names the head that has to be replaced");
};
/** Steps 1 to 3 of the attack: the witness holds L = r - 1; the thief delivers the genuine head r, then its own head. */
async function attacked(w, h) {
  accepted(await w.client.register(h.genesis), "registration");
  accepted(await w.head(h.id, await h.statement(h.r - 1, null)), "head L");
  accepted(await w.head(h.id, await h.statement(h.r, h.r - 1)), "the rotation's genuine head, delivered by anyone");
  const forged = await h.forge(h.r + 2, h.heads[h.r]);
  accepted(await w.head(h.id, forged), "the thief's head: this witness has not recorded the rotation");
  return forged;
}

test("RC1 a head signed by the retired key lies after the rotation's head: the rotation without its chain is refused 409 and nothing is recorded (plain, with a statement, with a bundle, offline); the owner's delivery with the chain then replaces that head, and only the new key counts", async () => {
  await withWitness(async (w) => {
    const h = await twoRotations("rc1", 0x9101), forged = await attacked(w, h);
    const before = logLines(w.dir), genuine = await h.statement(h.r, h.r - 1);
    // The thief, or anyone: the public rotation without a chain, and with the genuine statement of its head.
    asksForChain(await w.event(h.id, h.rotation(h.r)), forged.statement.head);
    asksForChain(await w.event(h.id, h.rotation(h.r, { statement: genuine })), forged.statement.head);
    // The witness operator's import of a bundle without a chain: the same answer, over the admin route and offline.
    const bundle = { version: "irontrellis-key-event-bundle/1", historyId: h.id, ...h.rotation(h.r, { statement: genuine }) };
    asksForChain(await w.client.post("/v1/admin/key-events", bundle, { authorization: `Bearer ${ADMIN_TOKEN}` }), forged.statement.head);
    await w.restart(async () => {
      const file = join(w.dir, "bundle.json");
      writeFileSync(file, JSON.stringify(bundle));
      const [item] = await importKeyEvents({ dataDir: w.dir, files: [file], logger: silentLogger });
      assert.deepEqual([item.accepted, item.status, item.code], [false, 409, "STALE_PREVIOUS"], JSON.stringify(item));
    });
    assert.deepEqual(logLines(w.dir), before, "nothing was recorded");
    assert.equal((await w.summary(h.id)).epochs.length, 1, "the rotation is not used up");
    // The owner: the same rotation with the chain from the last good head.
    const replaced = await w.event(h.id, h.rotation(h.r, { chain: genuine }));
    accepted(replaced, "the rotation with its chain");
    assert.deepEqual([replaced.json.superseded.entry.supersededCount, replaced.json.latest.head], [2, h.heads[h.r]]);
    assert.deepEqual(kinds(w.dir).slice(before.length), ["SUPERSEDED", "HEAD", "ROTATED"]);
    assert.equal((await w.head(h.id, forged)).json.error.code, "SIGNATURE_INVALID", "the retired key no longer counts after r");
    accepted(await w.head(h.id, await h.statement(h.r + 1, h.r)), "the new key's next head");
    await w.restart();
    assert.deepEqual((await w.summary(h.id)).latest.head, h.heads[h.r + 1]);
    await w.handle.close();
    const report = audit(w.dir, w.handle);
    assert.equal(report.ok, true, JSON.stringify(report.problems));
  });
});

test("RC2 many heads of the retired key, a restart in between, and a chain sent when nothing lies after the rotation's head", async () => {
  await withWitness(async (w) => {
    const h = await twoRotations("rc2", 0x9111);
    let last = (await attacked(w, h)).statement.head;
    for (let n = 0; n < 5; n += 1) { const next = await h.forge(last.position + 1, last, 0xe1 + n); accepted(await w.head(h.id, next), "another head of the thief's"); last = next.statement.head; }
    await w.restart();
    asksForChain(await w.event(h.id, h.rotation(h.r)), last);
    const replaced = await w.event(h.id, h.rotation(h.r, { chain: await h.statement(h.r, h.r - 1) }));
    accepted(replaced, "the rotation with its chain");
    assert.deepEqual([replaced.json.superseded.entry.supersededCount, replaced.json.latest.head], [7, h.heads[h.r]]);
  });
  await withWitness(async (w) => {
    const h = await twoRotations("rc2b", 0x9115);
    await w.client.register(h.genesis);
    await w.head(h.id, await h.statement(h.r - 1, null));
    await w.head(h.id, await h.statement(h.r, h.r - 1));
    accepted(await w.event(h.id, h.rotation(h.r, { chain: await h.statement(h.r, h.r - 1) })), "nothing to replace: as before");
    assert.deepEqual(kinds(w.dir), ["REGISTERED", "HEAD", "HEAD", "ROTATED"]);
  });
});

test("RC3 a stop between the rotation's HEAD and its ROTATED: with nothing after it the rotation is recorded without a chain; with a head of the retired key after it the chain is asked for and replaces that head", async () => {
  for (const thief of [false, true]) await withWitness(async (w) => {
    const h = await twoRotations(thief ? "rc3t" : "rc3", 0x9121);
    await w.client.register(h.genesis);
    await w.head(h.id, await h.statement(h.r - 1, null));
    const checkpoints = readFileSync(join(w.dir, "checkpoints.jsonl"), "utf8"), body = h.rotation(h.r, { statement: await h.statement(h.r, h.r - 1) });
    accepted(await w.event(h.id, body), "HEAD and ROTATED in one append");
    await w.restart(() => {
      writeFileSync(join(w.dir, "log.jsonl"), `${logLines(w.dir).slice(0, -1).join("\n")}\n`);
      writeFileSync(join(w.dir, "checkpoints.jsonl"), checkpoints);
    });
    assert.deepEqual(kinds(w.dir), ["REGISTERED", "HEAD", "HEAD"], "the ROTATED line is lost");
    if (thief) {
      const forged = await h.forge(h.r + 1, h.heads[h.r]);
      accepted(await w.head(h.id, forged), "the thief's head in that window");
      asksForChain(await w.event(h.id, body), forged.statement.head);
      accepted(await w.event(h.id, h.rotation(h.r, { chain: body.statement })), "the rotation with its chain");
    } else accepted(await w.event(h.id, body), "the client's retry, as before");
    assert.deepEqual((await w.summary(h.id)).latest.head, h.heads[h.r]);
    accepted(await w.head(h.id, await h.statement(h.r + 1, h.r)), "the new key's next head");
  });
});

test("RC4 honest deliveries stay as they are: on time, twice, late after later heads, to a witness that is behind, and late after heads by a key the rotation kept", async () => {
  await withWitness(async (w) => {
    const h = await twoRotations("rc4", 0x9131), statement = await h.statement(h.r, 1);
    await w.client.register(h.genesis);
    accepted(await w.head(h.id, await h.statement(1, null)), "a witness two heads behind");
    accepted(await w.event(h.id, h.rotation(h.r, { statement })), "the rotation with the statement from its latest head");
    const size = logLines(w.dir).length;
    assert.equal((await w.event(h.id, h.rotation(h.r, { statement }))).status, 200, "twice: the recorded receipt");
    accepted(await w.head(h.id, await h.statement(h.r + 1, h.r)), "the new key's next head");
    assert.equal((await w.event(h.id, h.rotation(h.r))).status, 200, "late, after later heads: the recorded receipt");
    assert.equal(logLines(w.dir).length, size + 1, "only the new head was added");
  });
  await withWitness(async (w) => {
    // A commitment-only rotation keeps key 1. Heads that key 1 signed after it are the owner's own, not a retired key's.
    const k = await buildKeyEventHistory({ name: "rc4k", seed: 0x9141 });
    await w.client.register(k.genesis);
    await w.head(k.historyId, await k.statement(k.commitAt, null));
    accepted(await w.head(k.historyId, await k.statement(k.commitAt + 1, k.commitAt)), "a later head by the kept key");
    accepted(await w.event(k.historyId, k.keyEvent(k.commitment, k.commitAt)), "the rotation that kept the key, late and without a chain");
    assert.deepEqual((await w.summary(k.historyId)).latest.head, k.heads[k.commitAt + 1]);
  });
  await withWitness(async (w) => {
    // The same after a pre-rotated rotation that adds key 2 and keeps key 1.
    const h = await twoRotations("rc4b", 0x9145, { keep: true });
    await w.client.register(h.genesis);
    accepted(await w.head(h.id, await h.statement(1, null)), "a head before the rotation");
    accepted(await w.head(h.id, await h.statement(h.r, 1)), "the rotation's head");
    accepted(await w.head(h.id, await h.sign(h.signers[0], h.heads[h.r + 1], h.heads[h.r])), "a later head by the kept key");
    accepted(await w.event(h.id, h.rotation(h.r)), "the rotation, late and without a chain");
    assert.deepEqual((await w.summary(h.id)).latest.head, h.heads[h.r + 1]);
  });
});

test("RC5 where no chain can replace the head, the rotation is recorded as before, because that at least ends the old key's use: a rotation that is not pre-rotated, and a witness that holds no head before the rotation's", async () => {
  await withWitness(async (w) => {
    const h = await buildHistory({ name: "rc5", agents: 5, rotateAt: 4, seed: 0x9151 }), id = h.historyId, r = h.rotateAt;
    await w.client.register(h.genesis);
    await w.head(id, await h.statement(r - 1, null));
    await w.head(id, await h.statement(r, r - 1));
    const sign = (position, previous) => t.signHeadStatement(h.signer1, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: h.domain, head: { hash: `0x${"d5".repeat(32)}`, position, canonicalTime: position }, previous });
    const forged = await sign(r + 1, h.at(h.heads[r]));
    accepted(await w.head(id, forged), "the thief's head");
    const body = { event: h.rotation, previousHead: h.at(h.heads[r - 1]), eventHead: h.at(h.heads[r]) };
    const chain = await w.event(id, { ...body, chain: await h.statement(r, r - 1) });
    assert.equal(chain.json.error.code, "SUPERSEDE_REFUSED", "no chain can replace it: the rotation is not pre-rotated");
    accepted(await w.event(id, body), "the rotation without a chain");
    assert.equal((await w.head(id, await sign(r + 2, ref(forged.statement.head)))).json.error.code, "SIGNATURE_INVALID", "the old key can add nothing more");
  });
  await withWitness(async (w) => {
    const h = await twoRotations("rc5b", 0x9155);
    await w.client.register(h.genesis);
    accepted(await w.head(h.id, await h.statement(h.r, null)), "the rotation's head is the first head held");
    const forged = await h.forge(h.r + 1, h.heads[h.r]);
    accepted(await w.head(h.id, forged), "the thief's head");
    accepted(await w.event(h.id, h.rotation(h.r)), "the rotation without a chain");
    assert.equal((await w.head(h.id, await h.forge(h.r + 2, forged.statement.head))).json.error.code, "SIGNATURE_INVALID", "the old key can add nothing more");
    // The next rotation of the owner has a head to start from: it replaces the thief's.
    const chain = await h.sign(h.signers[1], h.heads[h.r2], h.heads[h.r]);
    accepted(await w.event(h.id, h.rotation(h.r2, { chain })), "the next rotation with its chain");
    assert.deepEqual((await w.summary(h.id)).latest.head, h.heads[h.r2]);
  });
});

test("RC6 a log that 1.0.0-rc.4 wrote in this state still replays and passes check-log; the same rotation with its chain comes too late there (200, nothing replaced); the owner's next pre-rotated rotation with a chain replaces the old key's head", async () => {
  await withWitness(async (w) => {
    const h = await twoRotations("rc6", 0x9161), forged = await attacked(w, h);
    // The line 1.0.0-rc.4 appended here for a rotation without a chain.
    await w.restart(() => {
      const entry = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: h.id, rotation: h.events[h.r], previousHead: ref(h.heads[h.r - 1]), rotationHead: ref(h.heads[h.r]), receivedAt: 1 };
      assert.equal(t.validateEntry(entry), null);
      appendFileSync(join(w.dir, "log.jsonl"), `${core.canonicalEncode({ index: logLines(w.dir).length, entry })}\n`);
    });
    const summary = await w.summary(h.id);
    assert.deepEqual([summary.latest.head, summary.epochs.length], [forged.statement.head, 2], "recorded, and the retired key's head is the latest");
    const size = logLines(w.dir).length;
    assert.equal((await w.head(h.id, await h.statement(h.r + 1, h.r))).json.error.code, "STALE_PREVIOUS", "the new key's head is refused");
    const late = await w.event(h.id, h.rotation(h.r, { chain: await h.statement(h.r, h.r - 1) }));
    assert.deepEqual([late.status, late.json.latest.head], [200, forged.statement.head], "the recorded receipt; the head stays");
    assert.equal(logLines(w.dir).length, size);
    const chain = await h.sign(h.signers[1], h.heads[h.r2], h.heads[h.r]);
    accepted(await w.event(h.id, h.rotation(h.r2, { chain })), "the next rotation with its chain");
    accepted(await w.head(h.id, await h.statement(h.r2 + 1, h.r2)), "the newest key's next head");
    await w.restart();
    assert.deepEqual((await w.summary(h.id)).latest.head, h.heads[h.r2 + 1]);
    await w.handle.close();
    const report = audit(w.dir, w.handle);
    assert.equal(report.ok, true, JSON.stringify(report.problems));
  });
});

test("RC7 a retired key cannot use up the room for evidence: from 32 recorded conflicts on, its own are answered from the cap, and a conflict signed by the key in force is still recorded", async () => {
  await withWitness(async (w) => {
    const k = await buildKeyEventHistory({ name: "rc7", commitAt: 2, rotateAt: 40, agents: 2, seed: 0x9171 }), id = k.historyId, r = k.rotateAt;
    await w.client.register(k.genesis);
    for (let p = 1; p <= r + 1; p += 1) {
      accepted(await w.head(id, await k.statement(p, p === 1 ? null : p - 1)), `head ${p}`);
      if (p === k.commitAt) accepted(await w.event(id, k.keyEvent(k.commitment, p)), "the commitment");
      if (p === r) accepted(await w.event(id, k.keyEvent(k.rotation, p)), "the rotation");
    }
    const evidence = () => kinds(w.dir).filter((kind) => kind === "EQUIVOCATION").length;
    for (let p = 1; p <= 36; p += 1) assert.equal((await w.head(id, await k.forge(p, null))).json.error.code, "EQUIVOCATION", "always answered as a conflict");
    assert.equal(evidence(), 32);
    const inForce = await t.signHeadStatement(k.signer2, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: k.domain, head: { hash: `0x${"c4".repeat(32)}`, position: r + 1, canonicalTime: r + 1 }, previous: null });
    const recorded = await w.head(id, inForce);
    assert.deepEqual([recorded.json.error.code, recorded.json.receipt.entry.second.keyId], ["EQUIVOCATION", k.signer2.keyId]);
    assert.equal(evidence(), 33);
    await w.restart();
    await w.handle.close();
    assert.equal(audit(w.dir, w.handle).ok, true);
  });
});
