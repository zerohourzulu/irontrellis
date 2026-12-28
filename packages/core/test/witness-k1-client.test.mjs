// K1 (cloud audit of the witness spec against the code), the client's answer checks: a redirect is never followed (#3);
// epochs must be well formed (#8); an EQUIVOCATION answer needs a latest head (#2); a latest note with no head must be
// tied to the reply's checkpoint (#5); a key event's own receipt is for the latest note's tree size (#4); a SUPERSEDED
// receipt's range ends at its own leaf. A stub witness built from the real transparency primitives (signed checkpoints,
// receipts, latest notes) answers exactly what each case needs; every case has a positive control.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";

const t = await import("../src/transparency/index.ts");
const { remoteWitness, withWitnessRegistrationReads } = await import("../src/witness-client.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");

const seed32 = (n) => { const s = new Uint8Array(32); s[0] = n; s[31] = 7; return s; };
const NAME = "k1.witness", signer = t.noteSignerFromSeed(NAME, seed32(41)), VKEY = t.verifierKey(NAME, signer.publicKey), ORIGIN = `irontrellis-witness/${NAME}`;
const HISTORY = `0x${"ab".repeat(32)}`;
const DOMAIN = { protocol: "irontrellis", version: "2", deploymentId: "k1" };
const owner = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", `0x${"0".repeat(62)}31`));
const event = { id: "rot-1", type: "OWNER_KEYS_ROTATED", timestamp: 5, data: { ownerKeys: [] } };
const previousHead = { hash: `0x${"11".repeat(32)}`, position: 3 }, eventHead = { hash: `0x${"22".repeat(32)}`, position: 4 };
const GOOD_EPOCHS = [{ fromPosition: 0, keys: [{ keyId: "owner:1", scheme: "ed25519", credential: owner.credential }] }];

/** A stub witness: a real Merkle tree of `entries`; `answer(method, path, url)` decides each reply; proofs are served. */
function stub(entries, answer) {
  const tree = new t.MerkleTree();
  for (const entry of entries) tree.append(t.entryLeafHash(entry));
  const checkpoint = (size) => t.signNote(t.formatCheckpoint(ORIGIN, size, tree.root(size)), signer);
  const receipt = (index, size) => JSON.parse(JSON.stringify(t.buildReceipt({ origin: ORIGIN, verifierKey: VKEY, entry: entries[index], index, checkpoint: checkpoint(size), inclusionProof: tree.inclusionProof(index, size) })));
  const note = (nonce, treeSize, latest = null) => t.signNote(t.formatLatestNote({ origin: ORIGIN, historyId: HISTORY, nonce, treeSize, equivocations: 0, supersedes: 0, latest }), signer);
  const seen = [];
  const fetch = async (url, init) => {
    seen.push(init);
    const u = new URL(url);
    if (u.pathname === "/v1/proofs/consistency") {
      const from = Number(u.searchParams.get("from")), to = Number(u.searchParams.get("to"));
      return reply(200, { from, to, proof: (from === 0 || from === to ? [] : tree.consistencyProof(from, to)).map(t.encodeBase64) });
    }
    const [status, body] = await answer(init.method, u.pathname, u, { checkpoint, receipt, note, nonce: u.searchParams.get("nonce") });
    return reply(status, body);
  };
  const reply = (status, body) => ({ ok: status >= 200 && status < 300, status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });
  return { fetch, seen, client: remoteWitness({ url: "http://127.0.0.1:9", verifierKey: VKEY, fetch }) };
}
const sign = (head, previous) => t.signHeadStatement(owner, { version: t.HEAD_STATEMENT_VERSION, historyId: HISTORY, domain: DOMAIN, head: { canonicalTime: 5, ...head }, previous });
const rotatedEntry = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: HISTORY, rotation: event, previousHead, rotationHead: eventHead, receivedAt: 1 };
const filler = (n) => ({ version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: `0x${n.toString(16).padStart(64, "0")}`, rotation: { ...event, id: `filler-${n}` }, previousHead, rotationHead: eventHead, receivedAt: 1 });

test("K1 #3: the client never follows a redirect: it asks with redirect manual, and a 3xx answer is WITNESS_INVALID_RESPONSE (REDIRECT); a 200 is read", async () => {
  for (const status of [301, 302, 307, 308]) {
    const s = stub([], async () => [status, { location: "http://elsewhere.example/v1/witness" }]);
    await assert.rejects(s.client.info(), (e) => e.code === "WITNESS_INVALID_RESPONSE" && e.detail?.reason === "REDIRECT", String(status));
    assert.equal(s.seen[0].redirect, "manual");
  }
  const ok = stub([], async () => [200, { version: "irontrellis-witness/1", origin: ORIGIN, verifierKey: VKEY }]);
  assert.equal((await ok.client.info()).origin, ORIGIN);
});

test("protected witness opening permits an anonymous GET, rejects redirects and refuses registration before transport", async () => {
  const url = "https://witness.invalid";
  const requests = [];
  let status = 200;
  const client = remoteWitness({ url, verifierKey: VKEY, token: "fixture-only", fetch: async (destination, init) => {
    requests.push({ destination, init });
    return { ok: status === 200, status, text: async () => JSON.stringify({ version: "1", origin: ORIGIN, verifierKey: VKEY }) };
  } });
  const check = operation => withWitnessRegistrationReads({ url, verifierKey: VKEY, start: send => send() }, operation);
  assert.equal((await check(() => client.info())).origin, ORIGIN);
  status = 307;
  await assert.rejects(check(() => client.info()), e => e.code === "WITNESS_INVALID_RESPONSE" && e.detail.reason === "REDIRECT");
  await assert.rejects(check(() => client.register({ id: "fixture-genesis" })),
    e => e.code === "WITNESS_UNAVAILABLE" && /permits only reads/.test(e.message));
  assert.equal(requests.length, 2);
  for (const { destination, init } of requests) {
    assert.equal(destination, url + "/v1/witness");
    assert.equal(init.method, "GET");
    assert.equal(init.redirect, "manual");
    assert.equal(init.body, undefined);
    assert.equal(new Headers(init.headers).has("authorization"), false);
  }
});

test("K1 #8: malformed epochs in a key-event answer are refused (none, a first epoch not at 0, negative or unordered positions, an epoch without keys); well-formed ones pass that check", async () => {
  const key = GOOD_EPOCHS[0].keys[0];
  const bad = [
    [],
    [{ fromPosition: 2, keys: [key] }],
    [{ fromPosition: 0, keys: [key] }, { fromPosition: -1, keys: [key] }],
    [{ fromPosition: 0, keys: [key] }, { fromPosition: 9, keys: [key] }, { fromPosition: 5, keys: [key] }],
    [{ fromPosition: 0, keys: [key] }, { fromPosition: 9, keys: [key] }, { fromPosition: 9, keys: [key] }],
    [{ fromPosition: 0, keys: [] }],
  ];
  for (const epochs of bad) {
    const s = stub([rotatedEntry], async () => [201, { epochs, latest: null, receipt: {} }]);
    await assert.rejects(s.client.keyEvent(HISTORY, { event, previousHead, eventHead }), (e) => e.code === "WITNESS_INVALID_RESPONSE" && /malformed key-event response/.test(e.message), JSON.stringify(epochs));
  }
  // Positive control: the same answer with good epochs gets past that check (and fails later, on its empty receipt).
  const s = stub([rotatedEntry], async () => [201, { epochs: GOOD_EPOCHS, latest: null, receipt: {} }]);
  await assert.rejects(s.client.keyEvent(HISTORY, { event, previousHead, eventHead }), (e) => !/malformed key-event response/.test(e.message));
});

test("K1 #2: an EQUIVOCATION answer with latest null is an invalid answer (an equivocating witness holds a head)", async () => {
  const statement = await sign(eventHead, previousHead);
  const s = stub([], async () => [409, { error: { code: "EQUIVOCATION", message: "x" }, receipt: {}, latest: null }]);
  await assert.rejects(s.client.submit(statement), (e) => e.code === "WITNESS_INVALID_RESPONSE" && /without its receipt and a latest head/.test(e.message));
});

test("K1 #5: a latest note with no head must be tied to the reply's checkpoint: without one the answer is invalid (it used to skip the check); with it, and the matching size, it is read", async () => {
  const statement = await sign(eventHead, previousHead);
  const entries = [filler(1), filler(2)];
  const bare = stub(entries, async (m, p, u, k) => [409, { error: { code: "STALE_PREVIOUS", message: "x" }, latest: null, latestNote: k.note(k.nonce, 2) }]);
  await assert.rejects(bare.client.submit(statement), (e) => e.code === "WITNESS_INVALID_RESPONSE" && e.detail?.reason === "LATEST_NOTE_MISMATCH" && /no checkpoint/.test(e.message));
  const tied = stub(entries, async (m, p, u, k) => [409, { error: { code: "STALE_PREVIOUS", message: "x" }, latest: null, latestNote: k.note(k.nonce, 2), checkpoint: k.checkpoint(2) }]);
  assert.equal((await tied.client.submit(statement)).kind, "STALE_PREVIOUS");
  const off = stub(entries, async (m, p, u, k) => [409, { error: { code: "STALE_PREVIOUS", message: "x" }, latest: null, latestNote: k.note(k.nonce, 1), checkpoint: k.checkpoint(2) }]);
  await assert.rejects(off.client.submit(statement), (e) => e.detail?.reason === "LATEST_NOTE_MISMATCH");
});

test("K1 #4: a key event's own receipt is for the latest note's tree size; a receipt at another size is refused, the same receipt at that size is read", async () => {
  const entries = [rotatedEntry, filler(3)];
  const answer = (receiptSize) => async (m, p, u, k) => [201, { epochs: GOOD_EPOCHS, latest: null, receipt: k.receipt(0, receiptSize), checkpoint: k.checkpoint(2), latestNote: k.note(k.nonce, 2) }];
  await assert.rejects(stub(entries, answer(1)).client.keyEvent(HISTORY, { event, previousHead, eventHead }), (e) => e.detail?.reason === "LATEST_NOTE_MISMATCH" && /receipt is for tree size 1/.test(e.message));
  assert.equal((await stub(entries, answer(2)).client.keyEvent(HISTORY, { event, previousHead, eventHead })).kind, "ACCEPTED");
});

test("K1: a SUPERSEDED receipt whose supersededToIndex is not its own leaf index is refused; the consistent one is read", async () => {
  const L = { hash: `0x${"33".repeat(32)}`, position: 2 };
  const chain = await sign(eventHead, L);
  const superseded = (to) => ({
    version: t.WITNESS_ENTRY_VERSION, kind: "SUPERSEDED", historyId: HISTORY, rotation: event, previousHead, rotationHead: eventHead, chain,
    supersededFromIndex: 0, supersededToIndex: to, supersededLatest: { position: 3, hash: `0x${"44".repeat(32)}`, index: 1 }, supersededCount: 1, receivedAt: 1,
  });
  for (const [to, ok] of [[3, false], [2, true]]) {
    // Leaves: two fillers, the SUPERSEDED at leaf 2, then the ROTATED at leaf 3.
    const entries = [filler(5), filler(6), superseded(to), rotatedEntry];
    const s = stub(entries, async (m, p, u, k) => [201, { epochs: GOOD_EPOCHS, latest: null, receipt: k.receipt(3, 4), superseded: k.receipt(2, 4), checkpoint: k.checkpoint(4), latestNote: k.note(k.nonce, 4) }]);
    const result = s.client.keyEvent(HISTORY, { event, previousHead, eventHead, chain });
    if (ok) assert.equal((await result).kind, "ACCEPTED");
    else await assert.rejects(result, (e) => /supersededToIndex is not its own leaf index/.test(e.message));
  }
});

test("K1 #27: a key-event bundle's statement must extend previousHead exactly; another previous (an earlier head, null, another hash) is refused; the exact one validates", async () => {
  const bundle = async (previous) => ({ version: t.KEY_EVENT_BUNDLE_VERSION, historyId: HISTORY, event, previousHead, eventHead, statement: await sign(eventHead, previous) });
  assert.equal(t.validateKeyEventBundle(await bundle(previousHead)), null);
  for (const previous of [{ hash: previousHead.hash, position: 2 }, { hash: `0x${"99".repeat(32)}`, position: 3 }, null]) {
    assert.match(String(t.validateKeyEventBundle(await bundle(previous))), /statement\.previous must be previousHead/, JSON.stringify(previous));
  }
});
