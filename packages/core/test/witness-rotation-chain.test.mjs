// The owner's client when a witness holds a rotation's head and, after it, a head the retired key signed (a thief's): the
// witness refuses the rotation without its chain (packages/witness/test/rotation-chain.test.mjs), and the client brings the
// chain by itself, from the last good head it knows the witness held. Rows: the next owner write of a new process; the
// thief's head arriving while a delivery is under way; a client whose newest receipt from the witness is for the rotation's
// head itself; two witnesses at different heads; a missing retired key file; no receipt at all (a new machine, a lost side
// file), a witness that then answers wrongly, and the rotation's head held with another time. Against the in-test fake witness, test keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readdirSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { windowsTestApproval } from "./support/windows-test-approval.mjs";

windowsTestApproval();
const { createLocalOwner, openLocalOwner, createLocalDomain, verifyHistoryWithWitnesses } = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/signer.ts");
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const tp = await import("../src/transparency/index.ts");

let clock = 1_800_000_000_000;
const now = () => (clock += 1);
const isKeyEvents = (url, init) => init.method === "POST" && url.pathname.endsWith("/key-events");
const post = (w, path, body) => fetch(`${w.url}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const kinds = (w, id) => w.entries.filter((entry) => entry.historyId === id).map((entry) => entry.kind);

/** An owner bound to the witnesses (sync), two agents, the current key copied by a thief, and the thief's moves. */
async function setup(t, witnesses) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "rotation-chain-"))), historyFile = join(directory, "history.jsonl");
  const domain = createLocalDomain(), net = { hook: undefined };
  const policy = {
    witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync",
    fetch: async (url, init) => {
      const answer = await net.hook?.(new URL(url), init);
      if (answer === "drop") throw new TypeError("fetch failed: connection refused (test)");
      return answer instanceof Response ? answer : globalThis.fetch(url, init);
    },
  };
  const base = { historyFile, domain, owner: "owner", controller: "controller", now, witness: policy };
  const owner = await createLocalOwner(base);
  for (const id of ["agent:1", "agent:2"]) await owner.createAgent({ id });
  await owner.flush();
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const id = disk().eventHistoryHashes[0], leaked = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
  const sign = (head, previous) => tp.signHeadStatement(leaked, { version: tp.HEAD_STATEMENT_VERSION, historyId: id, domain: disk().genesis.domain, head, previous: { hash: previous.hash, position: previous.position } });
  const push = async (w, head) => {
    const reply = await post(w, `/v1/histories/${id}/heads`, await sign(head, w.latest(id)));
    assert.equal(reply.status, 201, "the witness has not recorded the rotation: the retired key still counts there");
  };
  const forgedAfter = (head) => ({ hash: `0x${"d7".repeat(32)}`, position: head.position + 4, canonicalTime: head.canonicalTime + 9 });
  /** A new owner process (`file`: on another copy of the history). */
  const open = (file = historyFile) => { resetWitnessViews(); return openLocalOwner({ ...base, historyFile: file }); };
  /** The witness ends at the owner's head after one supersede, and the owner's copy verifies with the note. */
  const replaced = async (w) => {
    assert.equal(w.histories.get(id).supersedes, 1, kinds(w, id).join(" "));
    const { hash, position } = disk().head, latest = w.latest(id);
    assert.deepEqual([latest.hash, latest.position], [hash, position]);
    const report = await verifyHistoryWithWitnesses(historyFile, { witness: policy });
    assert.equal(report.ok, true, report.failures.join("\n"));
    assert.ok(report.notes.some((note) => note.startsWith("REMOTE_WITNESS_SUPERSEDED 1")), report.notes.join("\n"));
  };
  return { historyFile, owner, net, policy, disk, id, push, forgedAfter, open, replaced };
}
/** The key is replaced at once (local first) while the witness is down; then the witness is back. Returns the rotation's head, with its time. */
async function rotatedWhileDown(h, w) {
  w.down = true;
  const rotated = await h.owner.rotateOwnerKey({ emergency: true, reason: "the owner key leaked" });
  h.owner.close();
  w.down = false;
  const r = rotated.head.position, state = h.disk();
  return { r, head: { hash: state.eventHistoryHashes[r], position: r, canonicalTime: state.events[r].timestamp }, event: state.events[r], previousHead: { hash: state.eventHistoryHashes[r - 1], position: r - 1 } };
}
const witness = async (t, name, seed) => { const w = await startFakeWitness({ name, seed }); t.after(() => w.close()); return w; };

test("CC1 the thief gives the witness the rotation's head, its own head and the rotation without a chain: the witness records no rotation, and the owner's next write brings the chain by itself", async (t) => {
  const w = await witness(t, "chain-1", 941), h = await setup(t, [w]);
  const rotation = await rotatedWhileDown(h, w);
  await h.push(w, rotation.head);
  await h.push(w, h.forgedAfter(rotation.head));
  const early = await post(w, `/v1/histories/${h.id}/key-events`, { event: rotation.event, previousHead: rotation.previousHead, eventHead: { hash: rotation.head.hash, position: rotation.r } });
  assert.deepEqual([early.status, (await early.json()).error?.code], [409, "STALE_PREVIOUS"]);
  assert.equal(kinds(w, h.id).includes("ROTATED"), false);
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  await h.replaced(w);
});

test("CC2 the thief's head arrives while the owner's rotation is on its way to the witness: the refusal asks for the chain and the same call delivers it", async (t) => {
  const w = await witness(t, "chain-2", 942), h = await setup(t, [w]);
  const rotation = await rotatedWhileDown(h, w);
  await h.push(w, rotation.head);
  let sent = 0;
  h.net.hook = async (url, init) => { if (isKeyEvents(url, init) && (sent += 1) === 1) { assert.equal(JSON.parse(init.body).chain, undefined, "the first delivery has no chain"); await h.push(w, h.forgedAfter(rotation.head)); } };
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  assert.equal(sent, 2, "one refused delivery, one with the chain");
  await h.replaced(w);
});

test("CC3 the client's newest receipt from the witness is for the rotation's head itself: the last good head is the one that receipt's statement extends", async (t) => {
  const w = await witness(t, "chain-3", 943), h = await setup(t, [w]);
  const rotation = await rotatedWhileDown(h, w);
  await h.push(w, rotation.head);
  // This process sees the witness at the rotation's head, but its delivery of the rotation is lost on the way.
  h.net.hook = (url, init) => (isKeyEvents(url, init) ? "drop" : undefined);
  const cut = h.open();
  await cut.flush().then(() => assert.fail("the rotation cannot be delivered"), (error) => assert.equal(error.code, "WITNESS_UNAVAILABLE", error.message));
  cut.close();
  const held = readWitnessState(witnessStatePathFor(h.historyFile)).witnesses[w.origin].held;
  assert.equal(held.entry.signedStatement.statement.head.position, rotation.r, "the kept receipt is for the rotation's head");
  let asked = 0;
  h.net.hook = (url, init) => { if (isHeadQuestion(url, init)) asked += 1; };
  await h.push(w, h.forgedAfter(rotation.head));
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  assert.equal(asked, 0, "the receipt names it: the witness is not asked");
  await h.replaced(w);
});

test("CC4 two witnesses: the first has the rotation, the second is slower and the thief is there first with the rotation's head and its own: one rotateOwnerKey call ends with the rotation at both", async (t) => {
  const a = await witness(t, "chain-4a", 944), b = await witness(t, "chain-4b", 945), h = await setup(t, [a, b]);
  let done = false;
  h.net.hook = async (url, init) => {
    if (done || !isKeyEvents(url, init) || url.origin !== new URL(b.url).origin) return;
    done = true;
    for (let n = 0; n < 500 && !kinds(a, h.id).includes("ROTATED"); n += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    const { head } = JSON.parse(init.body).statement.statement;
    await h.push(b, head);
    await h.push(b, h.forgedAfter(head));
  };
  const rotated = await h.owner.rotateOwnerKey({ reason: "the owner key leaked" });
  assert.deepEqual([rotated.witnesses.accepted, rotated.witnesses.refused.map((one) => [one.url, one.code])], [[a.url], [[b.url, "STALE_PREVIOUS"]]]);
  await h.owner.flush();
  assert.equal(h.owner.witnessStatus().rotationIncomplete, false);
  assert.deepEqual([a.histories.get(h.id).supersedes, b.histories.get(h.id).supersedes], [0, 1]);
  assert.deepEqual(b.latest(h.id), a.latest(h.id));
  await h.owner.createAgent({ id: "agent:after" });
  await h.replaced(b);
});

test("CC5 without the retired key file nobody can sign the chain: the client stops and names the missing file; with the file back the next write brings the chain", async (t) => {
  const w = await witness(t, "chain-5", 946), h = await setup(t, [w]);
  const rotation = await rotatedWhileDown(h, w);
  await h.push(w, rotation.head);
  await h.push(w, h.forgedAfter(rotation.head));
  const folder = dirname(h.historyFile), retired = readdirSync(folder).filter((name) => name.startsWith(basename(h.historyFile)) && name.endsWith(".retired.json"));
  assert.equal(retired.length, 1);
  renameSync(join(folder, retired[0]), join(folder, "put-away.json"));
  await assert.rejects(h.open().createAgent({ id: "agent:after" }), (error) => error.code === "ROLLBACK_DETECTED" && /KEY_UNAVAILABLE.*retired\.json/.test(error.detail.supersede));
  assert.equal(kinds(w, h.id).includes("ROTATED"), false, "the rotation is not used up");
  renameSync(join(folder, "put-away.json"), join(folder, retired[0]));
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  await h.replaced(w);
});

/** The thief has given the witness the rotation's head and its own; the owner's folder without the witness side file, copied to a new place (or left where it is). */
async function withoutReceipts(t, name, seed, { copy }) {
  const w = await witness(t, name, seed), h = await setup(t, [w]), rotation = await rotatedWhileDown(h, w);
  const last = w.latest(h.id);
  await h.push(w, rotation.head);
  await h.push(w, h.forgedAfter(rotation.head));
  let historyFile = h.historyFile;
  if (copy) {
    const folder = tracked(mkdtempSync(join(tmpdir(), "rotation-chain-new-")));
    cpSync(dirname(historyFile), folder, { recursive: true });
    historyFile = join(folder, basename(historyFile));
  }
  rmSync(witnessStatePathFor(historyFile));
  return { w, h, rotation, last, historyFile };
}
const isHeadQuestion = (url, init) => (init.method ?? "GET") === "GET" && /\/heads\/\d+$/.test(url.pathname);

for (const [row, where, copy] of [["CC6", "on a new machine (the history and the key files, no side file)", true], ["CC7", "after the side file was lost", false]]) {
  test(`${row} no receipt from the witness, ${where}: the client asks the witness for its head at the rotation's position, takes the last good head from that statement and brings the chain by itself`, async (t) => {
    const { w, h, rotation, last, historyFile } = await withoutReceipts(t, `chain-${row.toLowerCase()}`, copy ? 947 : 948, { copy });
    const asked = [];
    h.net.hook = (url, init) => { if (isHeadQuestion(url, init)) asked.push(url.pathname); };
    const owner = h.open(historyFile);
    await owner.createAgent({ id: "agent:after" });
    await owner.flush();
    owner.close();
    assert.deepEqual(asked, [`/v1/histories/${h.id}/heads/${rotation.r}`], "asked once, at the rotation's position");
    const chains = w.state.keyEventsReceived.filter((body) => body.chain !== undefined);
    assert.deepEqual(chains.map((body) => body.chain.statement.previous), [{ hash: last.hash, position: last.position }]);
    assert.equal(w.histories.get(h.id).supersedes, 1);
    const latest = w.latest(h.id), { head } = openHistoryStore(historyFile, { inspect: true, witness: false }).state();
    assert.deepEqual([latest.hash, latest.position], [head.hash, head.position]);
  });
}

test("CC8 no receipt, and the witness's answer about its head at the rotation's position is wrong or missing: the client stops with ROLLBACK_DETECTED, names the reason and sends no chain", async (t) => {
  const seed = 949, { w, h, rotation, last, historyFile } = await withoutReceipts(t, "chain-8", seed, { copy: true });
  const real = async (position) => (await fetch(`${w.url}/v1/histories/${h.id}/heads/${position}`)).json();
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const good = await real(rotation.r), changed = (change) => { const copy = structuredClone(good); change(copy); return copy; };
  // A dishonest witness: a receipt that verifies (its own key, its own log plus one leaf) for a statement of its choice.
  const seedBytes = new Uint8Array(32); seedBytes[0] = seed & 0xff; seedBytes[1] = (seed >> 8) & 0xff; seedBytes[31] = 7;
  const noteSigner = tp.noteSignerFromSeed("chain-8", seedBytes);
  const signedBy = async (key, head, previous) => {
    const statement = { version: tp.HEAD_STATEMENT_VERSION, historyId: h.id, domain: h.disk().genesis.domain, head, previous };
    const entry = { version: tp.WITNESS_ENTRY_VERSION, kind: "HEAD", historyId: h.id, signedStatement: await tp.signHeadStatement(key, statement), receivedAt: 1 };
    const tree = new tp.MerkleTree();
    for (const one of [...w.entries, entry]) tree.append(tp.entryLeafHash(one));
    const index = tree.size - 1, checkpoint = tp.signNote(tp.formatCheckpoint(w.origin, tree.size, tree.root(tree.size)), noteSigner);
    return { head, receipt: JSON.parse(JSON.stringify(tp.buildReceipt({ origin: w.origin, verifierKey: w.verifierKey, entry, index, checkpoint, inclusionProof: tree.inclusionProof(index, tree.size) }))), checkpoint, proof: (from) => tree.consistencyProof(from, tree.size) };
  };
  const retired = loadOwnerKeyFile(join(dirname(historyFile), readdirSync(dirname(historyFile)).find((name) => name.endsWith(".retired.json"))));
  const current = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
  const previous = { hash: last.hash, position: last.position };
  const rows = [
    ["out of reach", () => "drop", /cannot be used/],
    ["no head there", () => json({ error: { code: "NOT_FOUND", message: "no head at that position" } }, 404), /holds no head at the rotation's position/],
    ["another position", async () => json(await real(last.position)), /cannot be used: .*asked for position/],
    ["a changed proof", () => json(changed((one) => { one.receipt.inclusionProof[0] = Buffer.alloc(32, 9).toString("base64"); })), /cannot be used: .*receipt does not verify/],
    ["a changed statement", () => json(changed((one) => { one.receipt.entry.signedStatement.statement.previous = { hash: h.disk().eventHistoryHashes[1], position: 1 }; })), /cannot be used: .*receipt does not verify/],
    ["a head that its receipt does not state", () => json(changed((one) => { one.head.canonicalTime += 1; })), /cannot be used: .*states another head/],
    ["a statement by a key that is not in force there", () => signedBy(current, rotation.head, previous), /not signed by an owner key in force there/],
    ["the first head the witness held", () => signedBy(retired, rotation.head, null), /is the first head the witness held/],
    ["a previous head that is not in this history", () => signedBy(retired, rotation.head, { hash: `0x${"e1".repeat(32)}`, position: rotation.r - 1 }), /is not a head of this history/],
  ];
  for (const [name, answer, reason] of rows) {
    const made = await answer();
    let asked = 0;
    h.net.hook = (url, init) => {
      if (isHeadQuestion(url, init)) { asked += 1; return made instanceof Response || made === "drop" ? (made === "drop" ? made : made.clone()) : json({ head: made.head, receipt: made.receipt, checkpoint: made.checkpoint }); }
      // The dishonest witness proves its longer log too.
      if (made.proof !== undefined && url.pathname === "/v1/proofs/consistency" && Number(url.searchParams.get("to")) === w.entries.length + 1) {
        const from = Number(url.searchParams.get("from"));
        return json({ from, to: w.entries.length + 1, proof: made.proof(from).map((hash) => Buffer.from(hash).toString("base64")) });
      }
      return undefined;
    };
    rmSync(witnessStatePathFor(historyFile), { force: true });
    const owner = h.open(historyFile);
    await assert.rejects(owner.createAgent({ id: "agent:after" }), (error) => {
      assert.equal(error.code, "ROLLBACK_DETECTED", `${name}: ${error.message}`);
      assert.match(error.detail.supersede, reason, name);
      return true;
    });
    owner.close();
    assert.equal(asked, 1, name);
    assert.equal(w.state.keyEventsReceived.filter((body) => body.chain !== undefined).length, 0, `${name}: no chain was sent`);
  }
  // The honest answer in the same place: the chain goes out.
  h.net.hook = undefined;
  rmSync(witnessStatePathFor(historyFile), { force: true });
  const owner = h.open(historyFile);
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  owner.close();
  assert.equal(w.histories.get(h.id).supersedes, 1);
});

test("CC9 two witnesses hold the rotation's hash with another time, one a second later and with a later head of the thief's, one a millisecond earlier: the owner's next write brings both the chain by itself, also without the witness side file", async (t) => {
  for (const lost of [false, true]) {
    const a = await witness(t, lost ? "chain-9c" : "chain-9a", lost ? 952 : 950), b = await witness(t, lost ? "chain-9d" : "chain-9b", lost ? 953 : 951), h = await setup(t, [a, b]);
    a.down = b.down = true;
    const rotated = await h.owner.rotateOwnerKey({ emergency: true, reason: "the owner key leaked" });
    h.owner.close();
    a.down = b.down = false;
    const r = rotated.head.position, state = h.disk(), head = { hash: state.eventHistoryHashes[r], position: r, canonicalTime: state.events[r].timestamp };
    await h.push(a, { ...head, canonicalTime: head.canonicalTime + 1000 });
    await h.push(a, { ...h.forgedAfter(head), canonicalTime: head.canonicalTime + 1001 });
    await h.push(b, { ...head, canonicalTime: head.canonicalTime - 1 });
    const early = await post(b, `/v1/histories/${h.id}/key-events`, { event: state.events[r], previousHead: { hash: state.eventHistoryHashes[r - 1], position: r - 1 }, eventHead: { hash: head.hash, position: r } });
    assert.deepEqual([early.status, (await early.json()).error?.code], [400, "KEY_EVENT_INVALID"], "without a chain it stays refused");
    if (lost) rmSync(witnessStatePathFor(h.historyFile));
    const owner = h.open();
    await owner.createAgent({ id: "agent:after" });
    await owner.flush();
    owner.close();
    for (const w of [a, b]) {
      await h.replaced(w);
      assert.equal(kinds(w, h.id).filter((kind) => kind === "ROTATED").length, 1);
    }
  }
});
