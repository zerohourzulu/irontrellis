// Key events on the witness (WITNESS-DESIGN §11.3, §11.4), in process on an ephemeral port: POST …/key-events with a
// commitment-only rotation and a pre-rotated rotation (each with the statement for its head), epochs that carry the
// commitment, a genesis commitment known from the registration, the SUPERSEDED entry of a leaked old key's heads (409 SUPERSEDED afterwards, the supersede count in the
// history summary and the version-2 latest note), the admin route and the offline import (same checks, the server lock),
// the replay at start-up and check-log. Every receipt is verified and every checkpoint checked for consistency.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, buildHistory, buildKeyEventHistory, core, silentLogger, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const { checkLog, importKeyEvents, loadConfig, loadWitnessKey } = witnessLib;
const NONCE = Buffer.alloc(32, 7).toString("base64url");

const bundleOf = async (k, position, extra = {}) => ({
  version: "irontrellis-key-event-bundle/1", historyId: k.historyId, ...k.keyEvent(position === k.rotateAt ? k.rotation : k.commitment, position),
  statement: await k.statement(position, position - 1), ...extra,
});

test("key-events: a commitment-only rotation and a pre-rotated rotation, each delivered with the statement for its head; epochs carry the commitment", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const k = await buildKeyEventHistory({ name: "ke-http" });
    const id = k.historyId;
    await client.register(k.genesis);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.commitAt - 1, null));
    // The commitment-only rotation with the statement for its head in the same request: HEAD c, then ROTATED.
    const committed = await client.post(`/v1/histories/${id}/key-events?nonce=${NONCE}`, k.keyEvent(k.commitment, k.commitAt, { statement: await k.statement(k.commitAt, k.commitAt - 1) }));
    assert.equal(committed.status, 201, committed.text);
    assert.equal(committed.json.receipt.entry.kind, "ROTATED");
    assert.deepEqual(committed.json.latest.head, k.heads[k.commitAt]);
    assert.deepEqual(committed.json.epochs[1].nextKeyDigests, [k.commitment.data.nextKeyDigests[0]]);
    const note = t.verifyLatestNote(committed.json.latestNote, [handle.witness.verifierKey], { historyId: id, nonce: NONCE });
    assert.equal(note.ok, true);
    assert.equal(note.latest.supersedes, 0);
    // Idempotent.
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.commitment, k.commitAt))).status, 200);
    const summary = await client.get(`/v1/histories/${id}`);
    assert.deepEqual(summary.json.epochs, [
      { fromPosition: 0, keys: [k.genesis.data.ownerKeys[0]] },
      { fromPosition: k.commitAt + 1, keys: [k.genesis.data.ownerKeys[0]], nextKeyDigests: k.commitment.data.nextKeyDigests },
    ]);
    assert.equal(summary.json.supersedes, 0);
    // A rotation that does not reveal the committed key (a thief of the current key): KEY_EVENT_INVALID.
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.rotateAt - 1, k.commitAt));
    const thief = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.plainRotation, k.rotateAt, { statement: await k.statement(k.rotateAt, k.rotateAt - 1) }));
    assert.equal(thief.status, 400);
    assert.equal(thief.json.error.code, "KEY_EVENT_INVALID");
    assert.match(thief.json.error.message, /pre-rotation|committed/);
    // Without its head: KEY_EVENT_HEAD_UNKNOWN; a statement that does not extend the latest: 409 STALE_PREVIOUS with latest.
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, k.rotateAt))).json.error.code, "KEY_EVENT_HEAD_UNKNOWN");
    const stale = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, k.rotateAt, { statement: await k.statement(k.rotateAt, 1) }));
    assert.deepEqual([stale.status, stale.json.error.code, stale.json.latest.head.position], [409, "STALE_PREVIOUS", k.rotateAt - 1]);
    const rotated = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, k.rotateAt, { statement: await k.statement(k.rotateAt, k.rotateAt - 1) }));
    assert.equal(rotated.status, 201, rotated.text);
    assert.deepEqual(rotated.json.epochs.map((epoch) => epoch.fromPosition), [0, k.commitAt + 1, k.rotateAt + 1]);
    assert.ok(rotated.json.epochs[2].nextKeyDigests.length === 1, "the new epoch's commitment");
    // Idempotent: the same key event again gets the recorded receipt.
    const again = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, k.rotateAt));
    assert.deepEqual([again.status, again.json.receipt.index], [200, rotated.json.receipt.index]);
    const report = checkLog(dir, { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin });
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.deepEqual(Object.keys(report.kinds).sort(), ["EQUIVOCATION", "HEAD", "REGISTERED", "ROTATED", "SUPERSEDED"]);
    assert.equal(report.kinds.ROTATED, 2);
  } finally {
    await handle.close();
    cleanup();
  }
});

test("a genesis commitment is known from the registration alone: a rotation that does not reveal the committed key is refused, the pre-rotated one accepted, and OWNER_NEXT_KEYS_COMMITTED is not a key event", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const k = await buildKeyEventHistory({ name: "ke-genesis" });
    // The same owner keys, with the commitment moved into the genesis (a fresh history: every control event re-signed).
    const genesis = { ...k.genesis, data: { ...k.genesis.data, nextKeyDigests: k.commitment.data.nextKeyDigests } };
    const hasher = new core.HistoryHasher("irontrellis-event/1");
    const events = [genesis];
    const heads = [{ hash: hasher.push(genesis), position: 0, canonicalTime: 0 }];
    const control = async (event, signer) => {
      const signed = await core.signControlEvent(signer, event, k.domain, heads.at(-1), "sha256");
      events.push(signed);
      heads.push({ hash: hasher.push(signed), position: events.length - 1, canonicalTime: signed.timestamp });
      return signed;
    };
    await control({ id: "principal", type: "PRINCIPAL_CREATED", timestamp: 1, data: { principalId: "owner" } }, k.signer1);
    const historyId = heads[0].hash;
    const statement = (p, q, signer = k.signer1) => t.signHeadStatement(signer, { version: t.HEAD_STATEMENT_VERSION, historyId, domain: k.domain, head: heads[p], previous: q === null ? null : { hash: heads[q].hash, position: q } });
    const registered = await client.register(genesis);
    assert.ok(registered.status === 201, registered.text);
    const info = await client.get(`/v1/histories/${historyId}`);
    assert.deepEqual(info.json.epochs, [{ fromPosition: 0, keys: genesis.data.ownerKeys, nextKeyDigests: genesis.data.nextKeyDigests }], "epoch 0's commitment from the genesis");
    await client.post(`/v1/histories/${historyId}/heads`, await statement(1, null));
    // A thief of key 1 rotating to its own key: refused (the rotation reveals no committed key).
    const at = heads.at(-1);
    const thief = await core.signControlEvent(k.signer1, { id: "rotation:thief", type: "OWNER_KEYS_ROTATED", timestamp: 2, data: { ownerKeys: [k.plainRotation.data.ownerKeys[0]] } }, k.domain, at, "sha256");
    const thiefHead = { hash: hasher.clone().push(thief), position: 2 };
    const refused = await client.post(`/v1/histories/${historyId}/key-events`, { event: thief, previousHead: { hash: at.hash, position: 1 }, eventHead: thiefHead });
    assert.deepEqual([refused.status, refused.json.error.code], [400, "KEY_EVENT_INVALID"]);
    assert.match(refused.json.error.message, /committed/);
    // An OWNER_NEXT_KEYS_COMMITTED event is no key event (the type does not exist).
    const legacyShaped = { id: "commit:1", type: "OWNER_NEXT_KEYS_COMMITTED", timestamp: 2, data: { nextKeyDigests: k.commitment.data.nextKeyDigests } };
    const notAKeyEvent = await client.post(`/v1/histories/${historyId}/key-events`, { event: legacyShaped, previousHead: { hash: at.hash, position: 1 }, eventHead: thiefHead });
    assert.deepEqual([notAKeyEvent.status, notAKeyEvent.json.error.code], [400, "KEY_EVENT_INVALID"]);
  } finally {
    await handle.close();
    cleanup();
  }
});

test("supersede (§11.4): the owner's pre-rotated rotation overrides the thief's heads after L; 409 SUPERSEDED; counted in the summary and the latest note; replayed at start; check-log VALID, tampering found", async () => {
  const { dir, cleanup } = tempDir();
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const k = await buildKeyEventHistory({ name: "ke-sup" });
    const id = k.historyId, r = k.rotateAt;
    await client.register(k.genesis);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.commitAt, null));
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.commitment, k.commitAt))).status, 201);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(r - 1, k.commitAt));
    // The thief of key 1: two heads of their own after L = r - 1 (one at r itself, one past it).
    const forged1 = await k.forge(r, r - 1, 1);
    assert.equal((await client.post(`/v1/histories/${id}/heads`, forged1)).status, 201);
    const forged2 = await t.signHeadStatement(k.signer1, { ...forged1.statement, head: { hash: `0x${"b2".repeat(32)}`, position: r + 2, canonicalTime: r + 2 }, previous: { hash: forged1.statement.head.hash, position: r } });
    assert.equal((await client.post(`/v1/histories/${id}/heads`, forged2)).status, 201);
    // Without the next key the thief cannot supersede: its rotation is not pre-rotated (KEY_EVENT_INVALID), and a chain
    // from a head the witness does not hold is refused.
    const thiefChain = await k.statement(r, r - 1, k.signer1);
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.plainRotation, r, { chain: thiefChain }))).json.error.code, "KEY_EVENT_INVALID");
    const notHeld = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, r, { chain: await k.statement(r, 2, k.signer1) }));
    assert.deepEqual([notHeld.status, notHeld.json.error.code], [409, "SUPERSEDE_REFUSED"]);
    // The owner: the pre-rotated rotation with the chain statement for r (old key) from L.
    const chain = await k.statement(r, r - 1, k.signer1);
    const superseded = await client.post(`/v1/histories/${id}/key-events?nonce=${NONCE}`, k.keyEvent(k.rotation, r, { chain }));
    assert.equal(superseded.status, 201, superseded.text);
    const entry = superseded.json.superseded.entry;
    assert.equal(entry.kind, "SUPERSEDED");
    assert.deepEqual([entry.supersededLatest.position, entry.supersededCount, entry.supersededToIndex], [r + 2, 2, superseded.json.superseded.index]);
    assert.deepEqual(superseded.json.latest.head, k.heads[r], "latest reset to L, then the chain's head r");
    assert.equal(t.verifyLatestNote(superseded.json.latestNote, [handle.witness.verifierKey], { historyId: id, nonce: NONCE }).latest.supersedes, 1);
    // Statements that state or extend a superseded head: 409 SUPERSEDED (where the old key still counts), with the latest.
    const again = await client.post(`/v1/histories/${id}/heads`, forged1);
    assert.deepEqual([again.status, again.json.error.code, again.json.latest.head.position], [409, "SUPERSEDED", r]);
    // One supersede per rotation: a repeat is the recorded key event (idempotent), nothing more.
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, r, { chain }))).status, 200);
    // The owner continues with the new key.
    assert.equal((await client.post(`/v1/histories/${id}/heads`, await k.statement(r + 1, r))).status, 201);
    const summary = (await client.get(`/v1/histories/${id}`)).json;
    assert.equal(summary.supersedes, 1);
    assert.equal(summary.lastSupersede.entry.kind, "SUPERSEDED");
    // Restart: the replay rebuilds the same state.
    await handle.close();
    handle = await startWitness({ dir, init: false });
    client = new TestClient(handle.url, handle.witness.verifierKey);
    assert.deepEqual((await client.get(`/v1/histories/${id}`)).json, { ...summary, checkpoint: (await client.get(`/v1/histories/${id}`)).json.checkpoint });
    assert.equal((await client.post(`/v1/histories/${id}/heads`, forged1)).json.error.code, "SUPERSEDED");
    const trust = { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin };
    await handle.close();
    handle = undefined;
    const report = checkLog(dir, trust);
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.equal(report.kinds.SUPERSEDED, 1);
    // A tampered SUPERSEDED line (the count of superseded heads lowered): check-log pinpoints it.
    const path = join(dir, "log.jsonl");
    const lines = readFileSync(path, "utf8").split("\n");
    const at = lines.findIndex((line) => line.includes('"kind":"SUPERSEDED"'));
    const record = JSON.parse(lines[at]);
    record.entry.supersededCount = 1;
    lines[at] = JSON.stringify(record);
    writeFileSync(path, lines.join("\n"));
    const tampered = checkLog(dir, trust);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.problems[0].line, at + 1);
    assert.match(tampered.problems[0].message, /supersededCount/);
  } finally {
    await handle?.close();
    cleanup();
  }
});

test("key events on a held head: a supplied statement still verifies (identical or another valid one accepted), on the network and the admin route; nothing new is stored (protocol §9.2 rule 5, §9.9)", async () => {
  const { dir, cleanup } = tempDir();
  let handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
  let heads = 0, rotated = 0;
  try {
    for (const route of ["network", "admin"]) {
      const post = (k, body) => (route === "admin"
        ? client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: k.historyId, ...body }, auth)
        : client.post(`/v1/histories/${k.historyId}/key-events`, body));
      // A history whose witness already holds the commitment's head (posted on its own, before the key event).
      const holding = async (name) => {
        const k = await buildKeyEventHistory({ name: `${name}-${route}` });
        await client.register(k.genesis);
        assert.equal((await client.post(`/v1/histories/${k.historyId}/heads`, await k.statement(k.commitAt - 1, null))).status, 201);
        assert.equal((await client.post(`/v1/histories/${k.historyId}/heads`, await k.statement(k.commitAt, k.commitAt - 1))).status, 201);
        heads += 2;
        return k;
      };
      const k = await holding("held");
      const held = await k.statement(k.commitAt, k.commitAt - 1);
      const withStatement = (kk, statement) => kk.keyEvent(kk.commitment, kk.commitAt, { statement });
      // Refused although the head is held: another key's signature, a garbage signature, a statement of another head.
      const forged = await post(k, withStatement(k, await k.statement(k.commitAt, k.commitAt - 1, k.thiefSigner)));
      assert.deepEqual([forged.status, forged.json?.error?.code], [400, "SIGNATURE_INVALID"], `${route}: ${forged.text}`);
      const garbage = await post(k, withStatement(k, { ...held, signature: `0x${"11".repeat(64)}` }));
      assert.deepEqual([garbage.status, garbage.json?.error?.code], [400, "SIGNATURE_INVALID"], `${route}: ${garbage.text}`);
      // A statement of another head: the admin route's bundle shape check refuses it first (a bundle's statement must
      // state eventHead); the network route reaches the held-head check.
      const elsewhere = await post(k, withStatement(k, await k.statement(k.commitAt - 1, null)));
      assert.deepEqual([elsewhere.status, elsewhere.json?.error?.code], [400, route === "admin" ? "INVALID_REQUEST" : "INVALID_STATEMENT"], `${route}: ${elsewhere.text}`);
      // Accepted: a byte-identical copy of the held statement.
      const identical = await post(k, withStatement(k, held));
      assert.equal(identical.status, 201, `${route}: ${identical.text}`);
      assert.equal(identical.json.receipt.entry.kind, "ROTATED");
      rotated += 1;
      // Another valid statement of the same head by the key in force there (here: another `previous`): accepted on the
      // network route (rule 5); a bundle's statement must extend previousHead exactly, so the admin route refuses it at
      // bundle validation (K1 #27).
      const k2 = await holding("other");
      const another = await post(k2, withStatement(k2, await k2.statement(k2.commitAt, k2.commitAt - 2)));
      if (route === "admin") {
        assert.deepEqual([another.status, another.json?.error?.code], [400, "INVALID_REQUEST"], `${route}: ${another.text}`);
        assert.match(another.json.error.message, /statement\.previous must be previousHead/);
      } else {
        assert.equal(another.status, 201, `${route}: ${another.text}`);
        assert.equal(another.json.receipt.entry.kind, "ROTATED");
        rotated += 1;
      }
      if (route === "network") {
        // No statement at all on a held head (a bundle always carries one): accepted as before.
        const k3 = await holding("bare");
        const bare = await post(k3, k3.keyEvent(k3.commitment, k3.commitAt));
        assert.equal(bare.status, 201, bare.text);
        rotated += 1;
      }
    }
    await handle.close();
    handle = undefined;
    // Nothing was stored for any supplied statement: the log holds exactly the posted HEADs and one ROTATED per accepted event.
    const key = loadWitnessKey(join(dir, "witness-key.json"));
    const report = checkLog(dir, { verifierKey: key.verifierKey, origin: loadConfig(join(dir, "config.json")).origin });
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.equal(report.kinds.HEAD, heads);
    assert.equal(report.kinds.ROTATED, rotated);
  } finally {
    await handle?.close();
    cleanup();
  }
});

test("key-event bundles: POST /v1/admin/key-events needs the admin token and runs the network checks; import-key-events takes the server lock", async () => {
  const { dir, cleanup } = tempDir();
  let handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const k = await buildKeyEventHistory({ name: "ke-admin" });
    const id = k.historyId;
    await client.register(k.genesis);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.commitAt - 1, null));
    const commitment = await bundleOf(k, k.commitAt);
    assert.equal((await client.post("/v1/admin/key-events", commitment)).status, 401, "no token");
    assert.equal((await client.post("/v1/admin/key-events", commitment, { authorization: "Bearer itw_wrong" })).status, 401);
    const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
    assert.equal((await client.post("/v1/admin/key-events", { ...commitment, version: "irontrellis-key-event-bundle/9" }, auth)).json.error.code, "INVALID_REQUEST");
    // The token gates the channel, not the trust: a bundle whose statement is signed by another key is refused like on the network.
    const forged = { ...commitment, statement: await k.statement(k.commitAt, k.commitAt - 1, k.thiefSigner) };
    assert.equal((await client.post("/v1/admin/key-events", forged, auth)).json.error.code, "SIGNATURE_INVALID");
    const imported = await client.post("/v1/admin/key-events", commitment, auth);
    assert.equal(imported.status, 201, imported.text);
    assert.equal(imported.json.receipt.entry.kind, "ROTATED");
    // Offline: while the server runs, the import cannot take the lock; once it is stopped, the rotation bundle goes in.
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.rotateAt - 1, k.commitAt));
    const rotationBundle = join(dir, "rotation.bundle.json");
    writeFileSync(rotationBundle, JSON.stringify(await bundleOf(k, k.rotateAt)));
    await assert.rejects(importKeyEvents({ dataDir: dir, files: [rotationBundle], logger: silentLogger }), /another witness server holds the lock/);
    await handle.close();
    handle = undefined;
    const outcomes = await importKeyEvents({ dataDir: dir, files: [rotationBundle], logger: silentLogger });
    assert.deepEqual(outcomes.map((o) => [o.status, o.accepted]), [[201, true]]);
    assert.deepEqual((await importKeyEvents({ dataDir: dir, files: [rotationBundle], logger: silentLogger })).map((o) => o.status), [200], "idempotent");
    const key = loadWitnessKey(join(dir, "witness-key.json"));
    const report = checkLog(dir, { verifierKey: key.verifierKey, origin: loadConfig(join(dir, "config.json")).origin });
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.deepEqual(Object.keys(report.kinds).sort(), ["EQUIVOCATION", "HEAD", "REGISTERED", "ROTATED", "SUPERSEDED"]);
    assert.equal(report.kinds.ROTATED, 2);
    handle = await startWitness({ dir, init: false });
    const after = await new TestClient(handle.url, handle.witness.verifierKey).get(`/v1/histories/${id}`);
    assert.deepEqual(after.json.epochs.map((epoch) => epoch.fromPosition), [0, k.commitAt + 1, k.rotateAt + 1]);
  } finally {
    await handle?.close();
    cleanup();
  }
});

test("a retry of a recorded key event: its statement or chain is still checked before the recorded receipt (200) is returned, on the network and the admin route (protocol §9.2 rules 2 and 5, §9.9)", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
  try {
    for (const route of ["network", "admin"]) {
      const post = (k, body) => (route === "admin"
        ? client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: k.historyId, ...body }, auth)
        : client.post(`/v1/histories/${k.historyId}/key-events`, body));
      const k = await buildKeyEventHistory({ name: `retry-${route}` });
      await client.register(k.genesis);
      assert.equal((await client.post(`/v1/histories/${k.historyId}/heads`, await k.statement(k.commitAt - 1, null))).status, 201);
      assert.equal((await client.post(`/v1/histories/${k.historyId}/heads`, await k.statement(k.commitAt, k.commitAt - 1))).status, 201);
      const held = await k.statement(k.commitAt, k.commitAt - 1);
      const send = (statement) => post(k, k.keyEvent(k.commitment, k.commitAt, statement === undefined ? {} : { statement }));
      const first = await send(held);
      assert.equal(first.status, 201, `${route}: ${first.text}`);
      // Refused on the retry: another key's signature, a garbage signature, a statement of another head.
      const forged = await send(await k.statement(k.commitAt, k.commitAt - 1, k.thiefSigner));
      assert.deepEqual([forged.status, forged.json?.error?.code], [400, "SIGNATURE_INVALID"], `${route}: ${forged.text}`);
      const garbage = await send({ ...held, signature: `0x${"11".repeat(64)}` });
      assert.deepEqual([garbage.status, garbage.json?.error?.code], [400, "SIGNATURE_INVALID"], `${route}: ${garbage.text}`);
      const elsewhere = await send(await k.statement(k.commitAt - 1, null));
      assert.deepEqual([elsewhere.status, elsewhere.json?.error?.code], [400, route === "admin" ? "INVALID_REQUEST" : "INVALID_STATEMENT"], `${route}: ${elsewhere.text}`);
      // Accepted on the retry, with the recorded receipt: the identical statement, another valid one, none (network).
      const same = await send(held);
      assert.equal(same.status, 200, `${route}: ${same.text}`);
      const another = await send(await k.statement(k.commitAt, k.commitAt - 2));
      // Admin: a bundle's statement must extend previousHead exactly (K1 #27), checked before the recorded receipt.
      assert.equal(another.status, route === "admin" ? 400 : 200, `${route}: ${another.text}`);
      if (route === "network") assert.equal((await send(undefined)).status, 200);
    }
  } finally {
    await handle.close();
    cleanup();
  }
});

test("supersede with a valid owner chain and a bad statement attached is refused before anything is superseded or appended (§9.9)", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    const k = await buildKeyEventHistory({ name: "ke-sup-bad" });
    const id = k.historyId, r = k.rotateAt;
    await client.register(k.genesis);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(k.commitAt, null));
    assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.commitment, k.commitAt))).status, 201);
    await client.post(`/v1/histories/${id}/heads`, await k.statement(r - 1, k.commitAt));
    // The thief's heads after L = r - 1.
    const forged1 = await k.forge(r, r - 1, 1);
    assert.equal((await client.post(`/v1/histories/${id}/heads`, forged1)).status, 201);
    const chain = await k.statement(r, r - 1, k.signer1);
    const before = (await client.get(`/v1/histories/${id}`)).json;
    for (const [label, statement] of [["another key", await k.statement(r, r - 1, k.thiefSigner)], ["garbage signature", { ...chain, signature: `0x${"11".repeat(64)}` }]]) {
      const refused = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, r, { chain, statement }));
      assert.deepEqual([refused.status, refused.json?.error?.code], [400, "SIGNATURE_INVALID"], `${label}: ${refused.text}`);
      assert.deepEqual((await client.get(`/v1/histories/${id}`)).json, before, `${label}: nothing superseded or appended (the summary is unchanged)`);
    }
    // The same supersede with the chain alone goes through.
    const ok = await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.rotation, r, { chain }));
    assert.equal(ok.status, 201, ok.text);
    assert.equal(ok.json.superseded.entry.kind, "SUPERSEDED");
  } finally {
    await handle.close();
    cleanup();
  }
});

test("a key event that delivers its head: every attachment verifies, not only the first valid one; a valid statement with a bad chain (or the reverse) is refused and nothing is appended, on the network and the admin route (§9.2 rule 3, §9.9)", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
  try {
    for (const route of ["network", "admin"]) {
      const post = (k, body) => (route === "admin"
        ? client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: k.historyId, ...body }, auth)
        : client.post(`/v1/histories/${k.historyId}/key-events`, body));
      const k = await buildKeyEventHistory({ name: `new-head-${route}` });
      await client.register(k.genesis);
      assert.equal((await client.post(`/v1/histories/${k.historyId}/heads`, await k.statement(k.commitAt - 1, null))).status, 201);
      // The witness does not hold the commitment's head: the request delivers it.
      const statement = await k.statement(k.commitAt, k.commitAt - 1);
      const bad = { ...statement, signature: `0x${"11".repeat(64)}` };
      const before = (await client.get(`/v1/histories/${k.historyId}`)).json;
      for (const [label, attached] of [["valid statement, bad chain", { statement, chain: bad }], ["bad statement, valid chain", { statement: bad, chain: statement }]]) {
        const refused = await post(k, k.keyEvent(k.commitment, k.commitAt, attached));
        assert.equal(refused.status, 400, `${route}, ${label}: ${refused.text}`);
        if (route === "network") assert.equal(refused.json?.error?.code, "SIGNATURE_INVALID", `${label}: ${refused.text}`);
        assert.deepEqual((await client.get(`/v1/histories/${k.historyId}`)).json, before, `${route}, ${label}: nothing appended (the summary is unchanged)`);
      }
      // The valid statement alone delivers the head and the key event.
      const ok = await post(k, k.keyEvent(k.commitment, k.commitAt, { statement }));
      assert.equal(ok.status, 201, `${route}: ${ok.text}`);
      assert.equal(ok.json.receipt.entry.kind, "ROTATED");
    }
  } finally {
    await handle.close();
    cleanup();
  }
});

test("K1 #14: a supersede refused because the rotation is not pre-rotated names the witness's latest head, like every other supersede refusal", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    // A rotation out of an epoch with no next-key commitment (not pre-rotated), at r = 4.
    const h = await buildHistory({ name: "k1-14", agents: 5, rotateAt: 4 });
    const r = h.rotateAt;
    await client.register(h.genesis);
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(r - 2, null))).status, 201);
    // A head the witness holds after L = r - 2, signed by key 1 (still in force at r - 1).
    assert.equal((await client.post(`/v1/histories/${h.historyId}/heads`, await h.statement(r - 1, r - 2))).status, 201);
    const chain = await h.statement(r, r - 2, h.signer1);
    const refused = await client.post(`/v1/histories/${h.historyId}/key-events`, { event: h.rotation, previousHead: h.at(h.heads[r - 1]), eventHead: h.at(h.heads[r]), chain });
    assert.deepEqual([refused.status, refused.json.error.code], [409, "SUPERSEDE_REFUSED"], refused.text);
    assert.match(refused.json.error.message, /pre-rotated/);
    assert.equal(refused.json.latest?.head?.position, r - 1, "the refusal names the latest head");
  } finally {
    await handle.close();
    cleanup();
  }
});
