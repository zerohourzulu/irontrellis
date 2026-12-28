// The owner key is lost, and the delivery of a prepared recovery, or of a rotation prepared before the loss, got lost too. No handle
// has an owner key in force then, so the prepared change was never sent again and every owner write stayed refused. The two commands
// that settle it (witness sync, owner recover: owner-state.ts settleKeyChange) send the same record again. They sign nothing for it,
// and they go by the witnesses' own answers, as for every interrupted key change (docs/reference/witness-operations.md §7.1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, openLocalOwner, createLocalDomain, authorizeControlEvent, setWitnessPolicyReader, verifyHistoryWithWitnesses } = await import("../src/index.ts");
setWitnessPolicyReader("operator");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { ownerKeyDigest } = await import("../src/owner-keys.ts");
const { canonicalEncode } = await import("../src/canonical.ts");
const { leaveKeyChange, settleKeyChange } = await import("../src/owner-state.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { witnessStatePathFor } = await import("../src/index.ts");
const { pendingRotationPathFor } = await import("../src/rotation-pending.ts");

const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, `0x${n.toString(16).padStart(64, "0")}`);
const pub = ({ keyId, scheme, credential }) => ({ keyId, scheme, credential });
const O1 = pair("owner:1", 0x9401), N1 = pair("next:1", 0x9411), N2 = pair("next:2", 0x9412), X1 = pair("x:1", 0x9421), S = signerFromKeyPair;
const POLICY = { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" };
const RECOVERY = { revealed: [S(N1)], nextPublicKeys: [X1.credential], ownerPolicy: POLICY };
let clock = 1_800_000_000_000;
const now = () => (clock += 1);
const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const refusal = (code, reason) => (e) => { assert.deepEqual([e.code, e.detail?.reason], [code, reason], String(e?.stack)); return true; };

/**
 * Bound witnesses and a history whose owner key owner:1 is on no file: a handle without a signer has no owner key in force.
 * `net.deliver(name)` decides each delivery of a key change: "lost" (never sent), "late" (sent when `net.land()` lets it),
 * "answer lost" (sent, no answer), "refused" (the witness's own refusal), a number (a bare answer with that status).
 * `net.silent`: a witness that answers nothing at all. `net.sent`: the witnesses a key change was sent to, in order.
 */
async function setup(t, { names = ["one"], seed, quorum = 1, requireOnOpen = false }) {
  const witnesses = await Promise.all(names.map((name, i) => startFakeWitness({ name: `rec-lost-${name}`, seed: seed + i })));
  t.after(() => Promise.all(witnesses.map((w) => w.close())));
  const by = Object.fromEntries(names.map((name, i) => [name, witnesses[i]])), waiting = [];
  const net = { deliver: undefined, silent: undefined, sent: [], land: async () => Promise.all(waiting.splice(0).map((send) => send())) };
  const fetch = async (url, init) => {
    const { origin, pathname } = new URL(url), name = names.find((n) => new URL(by[n].url).origin === origin);
    if (net.silent === name) throw new TypeError("fetch failed: connection refused (test)");
    if (init.method !== "POST" || !pathname.endsWith("/key-events")) return globalThis.fetch(url, init);
    net.sent.push(name);
    const verdict = net.deliver?.(name);
    if (verdict === undefined) return globalThis.fetch(url, init);
    if (verdict === "refused") return answer(400, { error: { code: "KEY_EVENT_INVALID", message: "refused (test)" } });
    if (typeof verdict === "number") return answer(verdict, { message: "an answer of something else (test)" });
    if (verdict === "answer lost") { await (await globalThis.fetch(url, init)).text(); net.silent = name; } // and no answer to a question after it
    if (verdict === "late") waiting.push(async () => { const { signal: _signal, ...rest } = init; return (await globalThis.fetch(url, rest)).status; });
    throw new TypeError("fetch failed: no answer in time (test)");
  };
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "recovery-lost-answer-"))));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const historyFile = join(directory, "history.jsonl"), record = pendingRotationPathFor(historyFile);
  const witness = { witnesses: names.map((name) => ({ url: by[name].url, verifierKey: by[name].verifierKey })), mode: "sync", quorum, requireOnOpen, cacheMs: 0, fetch };
  const who = { historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now, witness };
  const first = await createLocalOwner({ ...who, signer: S(O1), nextKey: false });
  await first.createAgent({ id: "agent:1" });
  const change = await first.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1)], nextKeyDigests: [ownerKeyDigest(pub(N1)), ownerKeyDigest(pub(N2))], ownerPolicy: POLICY } });
  await first.submitControlEvent(change, [await authorizeControlEvent(S(O1), change)]);
  await first.flush();
  first.close();
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state(), before = disk().head;
  /** A new process without an owner key in force; `mark` is what its command sets. With requireOnOpen it asks the witnesses first, as every command does. */
  const open = async (mark, signer) => {
    resetWitnessViews();
    const owner = openLocalOwner({ ...who, ...(signer === undefined ? {} : { signer }) });
    mark?.(owner);
    if (requireOnOpen) await owner.checkWitnesses();
    return owner;
  };
  return {
    by, net, witness, historyFile, record, disk, before, open, id: disk().eventHistoryHashes[0],
    kept: () => (existsSync(record) ? readFileSync(record, "utf8") : undefined),
    after: () => disk().events.slice(before.position + 1).map((event) => event.type),
    /** irontrellis witness sync without the owner key. */
    sync: async () => { const owner = await open(settleKeyChange); try { await owner.flush(); } finally { owner.close(); } },
  };
}
/** The recovery whose outcome stays unknown: nothing appended, the record kept. */
async function lostRecovery(h, deliver) {
  h.net.deliver = deliver;
  const owner = await h.open(settleKeyChange);
  await assert.rejects(owner.recoverOwnerKeys(RECOVERY), refusal("WITNESS_UNAVAILABLE", "ROTATION_OUTCOME_UNKNOWN"));
  owner.close();
  h.net.deliver = h.net.silent = undefined;
  assert.deepEqual([h.disk().head, h.kept() === undefined], [h.before, false], "nothing appended, the record is kept");
  h.net.sent.length = 0;
  return JSON.parse(h.kept()).event.id;
}
/** That recovery is in the history once and at every witness, nothing is left over, and the new owner key signs. */
async function completed(h, eventId, recoveries = 1) {
  assert.deepEqual([h.after(), h.disk().events.at(-1).id, h.kept()], [["OWNER_KEYS_ROTATED"], eventId, undefined]);
  const owner = await h.open(undefined, S(N1));
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  owner.close();
  assert.deepEqual(h.after(), ["OWNER_KEYS_ROTATED", "AGENT_CREATED"]);
  for (const [name, w] of Object.entries(h.by)) assert.deepEqual([w.latest(h.id).position, w.entries.filter((e) => e.historyId === h.id && e.recovery !== undefined).length], [h.disk().head.position, recoveries], name + ": the head, and one key change");
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.witness });
  assert.equal(report.ok, true, report.failures.join("\n"));
}

let seed = 1701;
for (const requireOnOpen of [false, true]) {
  for (const how of ["lost", 429, "late"]) {
    test(`the line to the witness breaks (${how}${requireOnOpen ? ", requireOnOpen" : ""}) and the old owner key is lost: witness sync sends the same recovery again and completes it`, async (t) => {
      const h = await setup(t, { seed: seed++, requireOnOpen }), eventId = await lostRecovery(h, () => how), prepared = h.kept();
      h.net.deliver = () => "lost";
      await h.sync().catch(() => {});
      assert.deepEqual([h.net.sent, h.after(), h.kept()], [["one"], [], prepared], "no answer yet: one attempt for one command, everything is kept");
      h.net.deliver = undefined;
      await h.sync();
      await h.net.land();
      await completed(h, eventId);
    });
    test(`the line to the witness breaks (${how}${requireOnOpen ? ", requireOnOpen" : ""}) and the old owner key is lost: owner recover again finishes that recovery and says that it is done`, async (t) => {
      const h = await setup(t, { seed: seed++, requireOnOpen }), eventId = await lostRecovery(h, () => how);
      const owner = await h.open(settleKeyChange);
      await assert.rejects(owner.recoverOwnerKeys(RECOVERY), refusal("INVALID_INPUT", "ALREADY_IN_FORCE"));
      owner.close();
      await completed(h, eventId);
    });
  }
}

test("the witness recorded the recovery and only its answer was lost: witness sync completes it and sends nothing", async (t) => {
  const h = await setup(t, { seed: seed++ }), eventId = await lostRecovery(h, () => "answer lost");
  await h.sync();
  assert.deepEqual(h.net.sent, []);
  await completed(h, eventId);
});

test("every witness refuses the recovery by its own answer: it is discarded, and a new recovery works", async (t) => {
  const h = await setup(t, { names: ["one", "two"], seed: (seed += 2) }), eventId = await lostRecovery(h, () => "lost");
  h.net.deliver = (name) => (name === "one" ? "refused" : "lost");
  await h.sync().catch(() => {});
  assert.deepEqual([h.after(), h.kept() === undefined], [[], false], "one refusal and one silence decide nothing");
  h.net.deliver = () => "refused";
  await h.sync();
  assert.deepEqual([h.after(), h.kept()], [[], undefined]);
  h.net.deliver = undefined;
  const owner = await h.open(settleKeyChange), result = await owner.recoverOwnerKeys(RECOVERY);
  owner.close();
  assert.notEqual(result.eventId, eventId);
  assert.deepEqual(result.recovery.revealed, ["next:1"]);
});

for (const quorum of [1, 2]) {
  test(`two witnesses, quorum ${quorum}, one of them silent: the recovery stays undecided until it answers, then it is completed`, async (t) => {
    const h = await setup(t, { names: ["one", "two"], seed: (seed += 2), quorum }), eventId = await lostRecovery(h, () => "lost"), prepared = h.kept();
    h.net.silent = "two";
    await h.sync().catch(() => {});
    assert.deepEqual([h.net.sent, h.after(), h.kept()], [[], [], prepared], "not every witness answered: nothing is sent");
    h.net.silent = undefined;
    await h.sync();
    await completed(h, eventId);
  });
}

test("no other handle sends or discards a prepared recovery without the owner key: a reader or any other command (no mark), and one that leaves key changes alone, also with the mark", async (t) => {
  const h = await setup(t, { seed: seed++ });
  await lostRecovery(h, () => "lost");
  const prepared = h.kept();
  for (const [what, mark] of [["no mark", undefined], ["leaves it", leaveKeyChange], ["both marks", (owner) => { settleKeyChange(owner); leaveKeyChange(owner); }]]) {
    const owner = await h.open(mark);
    await owner.flush().catch(() => {});
    await owner.checkWitnesses({ force: true }).catch(() => {});
    await assert.rejects(owner.recoverOwnerKeys(RECOVERY), (e) => refusal("WITNESS_UNAVAILABLE", "ROTATION_PENDING")(e) && /run irontrellis witness sync/.test(e.message), what);
    owner.close();
    assert.deepEqual([h.net.sent, h.after(), h.kept()], [[], [], prepared], what);
  }
});

test("rotate-key was prepared, its line broke, then the old owner key was lost: only a command that settles it sends that rotation, with the old key's own signatures, and completes it", async (t) => {
  const h = await setup(t, { seed: seed++ });
  h.net.deliver = () => "lost";
  const first = await h.open(undefined, S(O1));
  await assert.rejects(first.rotateOwnerKey({ nextSigner: S(N1), newNextPublicKey: X1.credential, ownerPolicy: POLICY }), refusal("WITNESS_UNAVAILABLE", "ROTATION_OUTCOME_UNKNOWN"));
  first.close();
  h.net.deliver = undefined;
  h.net.sent.length = 0;
  const prepared = h.kept(), eventId = JSON.parse(prepared).event.id, plain = await h.open();
  await plain.flush();
  plain.close();
  assert.deepEqual([h.net.sent, h.after(), h.kept()], [[], [], prepared], "a handle without the mark, as before");
  await h.sync();
  await completed(h, eventId, 0);
});

test("a recovery that witness sync finished, given again: it is told as recorded, before what a new recovery would need of the witnesses", async (t) => {
  const h = await setup(t, { seed: seed++ }), eventId = await lostRecovery(h, () => "lost");
  await h.sync();
  rmSync(witnessStatePathFor(h.historyFile)); // nothing here shows what the witness holds: a new recovery would be refused for that
  h.net.sent.length = 0;
  const owner = await h.open(settleKeyChange);
  await assert.rejects(owner.recoverOwnerKeys(RECOVERY), (e) => refusal("INVALID_INPUT", "ALREADY_IN_FORCE")(e) && e.detail.eventId === eventId);
  owner.close();
  assert.deepEqual([h.net.sent, h.after()], [[], ["OWNER_KEYS_ROTATED"]]);
});
for (const alarm of ["a copy with the last event removed", "a recorded split view"]) {
  test(`a witness alarm comes before "already recorded" (${alarm}): the finished recovery run again names the alarm, and writes and sends nothing`, async (t) => {
    const h = await setup(t, { seed: seed++ }), eventId = await lostRecovery(h, () => "lost"), folder = dirname(h.historyFile), kept = folder + ".kept";
    t.after(() => { for (const f of [kept, folder + ".newer"]) rmSync(f, { recursive: true, force: true }); });
    await h.sync();
    const again = async (ask) => { const owner = await h.open(settleKeyChange); try { if (ask) await owner.checkWitnesses({ force: true }).catch(() => {}); return await owner.recoverOwnerKeys(RECOVERY).then(() => "done", (e) => [e.code, e.detail?.reason, e.detail?.eventId]); } finally { owner.close(); } };
    assert.deepEqual(await again(true), ["INVALID_INPUT", "ALREADY_IN_FORCE", eventId], "premise: without an alarm");
    if (alarm.startsWith("a copy")) {
      cpSync(folder, kept, { recursive: true, preserveTimestamps: true });
      const owner = await h.open(undefined, S(N1));
      await owner.createAgent({ id: "agent:removed" });
      await owner.flush();
      owner.close();
      renameSync(folder, folder + ".newer");
      renameSync(kept, folder);
    } else {
      const side = witnessStatePathFor(h.historyFile), doc = JSON.parse(readFileSync(side, "utf8"));
      for (const entry of Object.values(doc.witnesses)) entry.splitView = { detectedAt: now(), message: "recorded by the test" };
      writeFileSync(side, JSON.stringify(doc), { mode: 0o600 });
    }
    const before = readFileSync(h.historyFile, "utf8"), entries = h.by.one.entries.length;
    h.net.sent.length = 0;
    let found;
    try { found = await again(true); } catch (e) { found = [e.code, "at the open"]; }
    assert.equal(found[0], alarm.startsWith("a copy") ? "ROLLBACK_DETECTED" : "WITNESS_SPLIT_VIEW", JSON.stringify(found));
    t.diagnostic(alarm + ": " + JSON.stringify(found));
    assert.deepEqual([h.net.sent, h.by.one.entries.length, readFileSync(h.historyFile, "utf8")], [[], entries, before]);
  });
}

test("a refusal for an unfinished key change says that no owner key in force is held here, and only then", async (t) => {
  const h = await setup(t, { seed: seed++ });
  await lostRecovery(h, () => "lost");
  h.net.deliver = () => "lost";
  for (const [signer, noOwnerKey] of [[undefined, true], [S(O1), undefined]]) for (const act of [(owner) => owner.previewOwnerRecovery(RECOVERY), (owner) => owner.recoverOwnerKeys(RECOVERY), ...(signer === undefined ? [] : [(owner) => owner.createAgent({ id: "agent:refused" })])]) {
    const owner = await h.open(undefined, signer);
    await assert.rejects(act(owner), (e) => { assert.deepEqual([e.code, e.detail?.reason, e.detail?.noOwnerKey], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING", noOwnerKey], String(e?.stack)); return true; });
    owner.close();
  }
});

for (const [what, change] of [
  ["changed", (record) => { record.createdAt += 1; }],
  ["not fully signed", (record) => { record.event.data.nextKeyAuthorizations = []; }],
]) {
  test(`a prepared record that is ${what} is never sent`, async (t) => {
    const h = await setup(t, { seed: seed++ });
    await lostRecovery(h, () => "lost");
    const record = JSON.parse(h.kept()), whole = h.kept();
    change(record);
    writeFileSync(h.record, canonicalEncode(record) + "\n", { mode: 0o600 });
    assert.notEqual(h.kept(), whole, "premise");
    await h.sync().catch(() => {});
    assert.deepEqual([h.net.sent, h.after()], [[], []]);
  });
}
