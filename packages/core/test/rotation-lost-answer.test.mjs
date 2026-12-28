// The answer to the delivery of a two-phase owner key rotation gets lost (a slow or restarting witness, a 502 or 504 before it).
// The witness may still record the rotation afterwards, and it answers GET without waiting for an append that is under way, so
// a GET that shows the old head never says that the rotation did not happen. Nothing is thrown away for it: the command says
// ROTATION_OUTCOME_UNKNOWN, and the next owner command sends the same rotation again and goes by the witness's answer
// (docs/reference/witness-operations.md §7.1). Only refusals by the witnesses themselves end a rotation.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, realpathSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { windowsTestApproval } from "./support/windows-test-approval.mjs";

windowsTestApproval();
const cjsFs = createRequire(import.meta.url)("node:fs");
const { createLocalOwner, openLocalOwner, createLocalDomain, verifyHistoryWithWitnesses } = await import("../src/owner.ts");
const { setOperatorOutput } = await import("../src/operator-output.ts");
const { openHistoryStore, witnessSessionOf } = await import("../src/store.ts");
const { loadOwnerKeyFile, ownerKeyPathFor, nextOwnerKeyPathFor, pendingOwnerKeyPathFor, pendingNextOwnerKeyPathFor } = await import("../src/signer.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { pendingRotationPathFor } = await import("../src/rotation-pending.ts");
const { updateWitnessState, witnessConfigFingerprint, witnessStatePathFor } = await import("../src/witness-state.ts");
const { leaveKeyChange } = await import("../src/owner-state.ts");
const { EngineError } = await import("../src/errors.ts");
const { POST_APPEND_TEST_SEAMS } = await import("#test-seams");
afterEach(() => { setOperatorOutput(undefined); });

let clock = 9_000_000;
const now = () => (clock += 1);
const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/**
 * A history with bound witnesses and a transport to break: `net.deliver(name)` decides each POST of a key event. "lost": it never
 * arrives; "late": no answer now, and it arrives when `net.land()` lets it; "refused": the witness's own refusal; a number: a bare
 * answer with that status, as a server in front of the witness gives; { code }: a refusal with that code. `net.proof(name)` breaks
 * the read of the log's consistency proof that checks an answer: a status, or "broken" for a proof that does not verify.
 * `net.sent`: the witnesses it was sent to, in order.
 */
async function setup(t, { names = ["one"], seed, requireOnOpen = false }) {
  const witnesses = await Promise.all(names.map((name, i) => startFakeWitness({ name: `lost-${name}`, seed: seed + i })));
  t.after(() => Promise.all(witnesses.map((w) => w.close())));
  const by = Object.fromEntries(names.map((name, i) => [name, witnesses[i]]));
  const directory = tracked(mkdtempSync(join(tmpdir(), "lost-answer-"))), historyFile = join(directory, "history.jsonl"), domain = createLocalDomain();
  const waiting = [];
  const net = { deliver: undefined, onGet: undefined, proof: undefined, proofs: 0, sent: [], land: async () => Promise.all(waiting.splice(0).map((send) => send())) };
  const fetch = async (url, init) => {
    const { origin, pathname } = new URL(url), name = names.find((n) => new URL(by[n].url).origin === origin);
    if (init.method === "GET" && /^\/v1\/histories\/0x[0-9a-f]{64}$/.test(pathname)) { const reply = await globalThis.fetch(url, init); await net.onGet?.(name); return reply; }
    if (pathname === "/v1/proofs/consistency") {
      net.proofs += 1;
      const verdict = net.proof?.(name);
      if (typeof verdict === "number") return answer(verdict, { message: "an answer of something else (test)" });
      const reply = await globalThis.fetch(url, init);
      if (verdict !== "broken") return reply;
      const body = await reply.json();
      return answer(200, { ...body, proof: body.proof.map(() => Buffer.alloc(32, 7).toString("base64")) });
    }
    if (init.method !== "POST" || !pathname.endsWith("/key-events")) return globalThis.fetch(url, init);
    net.sent.push(name);
    const verdict = net.deliver?.(name, net.sent.length);
    if (verdict === undefined) return globalThis.fetch(url, init);
    if (verdict === "refused") return answer(400, { error: { code: "KEY_EVENT_INVALID", message: "refused (test)" } });
    if (typeof verdict === "number") return answer(verdict, { message: "an answer of something else (test)" });
    if (verdict === "behind") { // STALE_PREVIOUS with the signed latest head that the witness holds now
      const { latest, latestNote } = await (await globalThis.fetch(url.replace("/key-events", ""), { headers: init.headers })).json();
      return answer(409, { error: { code: "STALE_PREVIOUS", message: "refused (test)" }, latest, latestNote });
    }
    if (typeof verdict === "object") return answer(verdict.status ?? 400, { error: { code: verdict.code, message: "refused (test)" } });
    if (verdict === "late") waiting.push(async () => { const { signal: _signal, ...rest } = init; const reply = await globalThis.fetch(url, rest); return [reply.status, (await reply.json()).receipt?.index]; });
    throw new TypeError("fetch failed: no answer in time (test)");
  };
  const policy = { witnesses: names.map((name) => ({ url: by[name].url, verifierKey: by[name].verifierKey })), mode: "sync", requireOnOpen, cacheMs: 0, fetch };
  const who = { historyFile, domain, owner: "owner", controller: "controller", now, witness: policy };
  const owner = await createLocalOwner(who);
  await owner.createAgent({ id: "agent:1" });
  await owner.flush();
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const before = disk().head, id = disk().eventHistoryHashes[0], bytes = (paths) => paths.map((path) => (existsSync(path) ? readFileSync(path, "utf8") : undefined));
  const files = { record: pendingRotationPathFor(historyFile), key: pendingOwnerKeyPathFor(historyFile), next: pendingNextOwnerKeyPathFor(historyFile) };
  return {
    by, net, historyFile, owner, disk, before, id, files, policy,
    inForce: () => bytes([ownerKeyPathFor(historyFile), nextOwnerKeyPathFor(historyFile)]),
    prepared: () => bytes(Object.values(files)),
    /** A new process. */
    open: () => { resetWitnessViews(); return openLocalOwner(who); },
    after: () => disk().events.slice(before.position + 1).map((event) => event.type),
  };
}
const unknown = (error) => { assert.deepEqual([error.code, error.detail?.reason], ["WITNESS_UNAVAILABLE", "ROTATION_OUTCOME_UNKNOWN"], String(error?.stack));
  // The prepared change is kept: recorded with --emergency it can lock a history that asks its witnesses before every read.
  assert.match(error.message, /^Wait for the witnesses to answer, then run irontrellis witness sync and check the result\. Do not start another rotation\. No bound witness confirmed the rotation, and whether /);
  assert.doesNotMatch(error.message, /--emergency/);
  return true;
};
const pending = (error) => { assert.deepEqual([error.code, error.detail?.reason], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"], String(error?.stack)); return true; };
/** rotate-key whose outcome stays unknown: nothing in force changed, everything that was prepared is kept. */
async function unknownRotation(h, deliver) {
  h.net.deliver = deliver;
  const inForce = h.inForce();
  await assert.rejects(h.owner.rotateOwnerKey(), unknown);
  h.owner.close?.();
  h.net.deliver = undefined;
  assert.deepEqual(h.disk().head, h.before, "nothing appended");
  assert.deepEqual(h.inForce(), inForce, "the owner key and the next key in force, byte for byte");
  const prepared = h.prepared();
  assert.ok(prepared.every((content) => content !== undefined), "the record and both staged keys are kept");
  h.net.sent.length = 0;
  return { prepared, newKey: loadOwnerKeyFile(h.files.key).keyId };
}
/** The rotation is in the history once, with the key it was prepared with, and nothing is left over. */
async function completed(h, newKey, then) {
  assert.deepEqual(h.after(), ["OWNER_KEYS_ROTATED", ...then]);
  assert.deepEqual(h.prepared(), [undefined, undefined, undefined]);
  assert.equal(loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)).keyId, newKey);
  resetWitnessViews();
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(report.ok, true, report.failures.join("\n"));
}

test("the witness holds the delivery longer than the client waits and shows the old head meanwhile: the outcome is unknown, both keys are kept; it lands, and the next owner command completes that one rotation", async (t) => {
  const h = await setup(t, { seed: 1501 });
  const { newKey } = await unknownRotation(h, () => "late");
  assert.deepEqual(h.by.one.latest(h.id).position, h.before.position, "guard: a GET shows the old head");
  const landed = await h.net.land();
  assert.deepEqual([landed.map(([status]) => status).sort(), new Set(landed.map(([, index]) => index)).size], [[200, 201], 1], "sent twice, recorded once: the second got the same receipt");
  assert.equal(h.by.one.latest(h.id).position, h.before.position + 1);
  await h.open().createAgent({ id: "agent:after" });
  assert.deepEqual(h.net.sent, [], "the witness holds it: nothing to send");
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("the next owner command comes while the delivery still waits at the witness: it sends the rotation again and completes it; the late one changes nothing and is no fork", async (t) => {
  const h = await setup(t, { seed: 1511 });
  const { newKey } = await unknownRotation(h, () => "late");
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  assert.deepEqual(h.net.sent, ["one"]);
  const head = h.disk().head;
  assert.deepEqual((await h.net.land()).map(([status]) => status), [200, 200]);
  assert.deepEqual(h.by.one.latest(h.id), head, "the witness stands at the head of the history");
  await owner.createAgent({ id: "agent:later" });
  await completed(h, newKey, ["AGENT_CREATED", "AGENT_CREATED"]);
});

test("the delivery never arrived: writes wait and everything is kept as long as no answer comes; then the same rotation is sent again and completed", async (t) => {
  const h = await setup(t, { seed: 1521 });
  const { prepared, newKey } = await unknownRotation(h, () => "lost");
  h.net.deliver = () => "lost";
  await assert.rejects(h.open().createAgent({ id: "agent:refused" }), pending);
  assert.deepEqual(h.net.sent, ["one"], "one attempt for one command");
  assert.deepEqual([h.after(), h.prepared()], [[], prepared]);
  h.net.deliver = undefined;
  await h.open().flush(); // irontrellis witness sync
  await completed(h, newKey, []);
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("two witnesses, one records it and the other's answer is lost: the rotation is recorded, the other is named as unknown, and the queue delivers it there", async (t) => {
  const h = await setup(t, { names: ["one", "two"], seed: 1531 });
  h.net.deliver = (name) => (name === "two" ? "lost" : undefined);
  const rotated = await h.owner.rotateOwnerKey();
  assert.deepEqual([rotated.witnesses.accepted, rotated.witnesses.refused, rotated.witnesses.unknown.map((w) => w.url), rotated.rotationIncomplete], [[h.by.one.url], [], [h.by.two.url], true]);
  h.net.deliver = undefined;
  await h.owner.flush();
  assert.equal(h.owner.witnessStatus().rotationIncomplete, false);
  assert.deepEqual(h.by.two.latest(h.id), h.disk().head);
  await completed(h, rotated.keyId, ["STATE_CHECKPOINT"]);
});

test("two witnesses, one refuses by its own answer and the other's answer is lost: unknown, and nothing is thrown away until each has refused by its own answer", async (t) => {
  const h = await setup(t, { names: ["one", "two"], seed: 1541 });
  const halfRefused = (name) => (name === "one" ? "refused" : "lost");
  const { prepared } = await unknownRotation(h, halfRefused);
  h.net.deliver = halfRefused;
  await assert.rejects(h.open().createAgent({ id: "agent:refused" }), pending);
  assert.deepEqual([h.after(), h.prepared()], [[], prepared]);
  h.net.deliver = () => "refused";
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  assert.deepEqual(h.after(), ["AGENT_CREATED"], "discarded: the write goes on");
  h.net.deliver = undefined;
  owner.close();
  const rotated = await h.open().rotateOwnerKey();
  assert.equal(rotated.head.position, h.before.position + 2);
  assert.deepEqual(h.prepared(), [undefined, undefined, undefined]);
});

test("one refuses, the other's answer was lost: the next command completes it with the one that records it", async (t) => {
  const h = await setup(t, { names: ["one", "two"], seed: 1551 });
  const { newKey } = await unknownRotation(h, (name) => (name === "one" ? "refused" : "lost"));
  h.net.deliver = (name, nth) => (name === "one" && nth <= 2 ? "refused" : undefined); // refused again, then taken from the queue
  const owner = h.open();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  await completed(h, newKey, ["AGENT_CREATED"]);
  for (const name of ["one", "two"]) assert.deepEqual(h.by[name].latest(h.id), h.disk().head, name);
});

/** The codes a witness gives as its decision about a key event, under its own write lock (docs/reference/witness-protocol.md §9.6). */
const DECISIONS = ["KEY_EVENT_INVALID", "INVALID_STATEMENT", "SIGNATURE_INVALID", "WITNESS_SIGNER_UNQUALIFIED"];
for (const verdict of [429, 403, 404, 502, { code: "INVALID_REQUEST" }, { code: "UNAUTHORIZED", status: 401 }, { code: "PAYLOAD_TOO_LARGE", status: 413 }, { code: "SOMETHING_NEW" }]) {
  const what = typeof verdict === "number" ? `a bare ${verdict}` : `${verdict.status ?? 400} ${verdict.code}`;
  test(`${what} says nothing about the rotation, on its first delivery as on a later one: it may have been passed on, or an earlier delivery may still wait. The outcome is unknown and everything is kept`, async (t) => {
    const h = await setup(t, { seed: 1561 });
    const { prepared, newKey } = await unknownRotation(h, () => verdict);
    h.net.deliver = () => verdict;
    await assert.rejects(h.open().createAgent({ id: "agent:refused" }), pending);
    assert.deepEqual([h.net.sent, h.after(), h.prepared()], [["one"], [], prepared]);
    h.net.deliver = undefined;
    await h.open().createAgent({ id: "agent:after" });
    await completed(h, newKey, ["AGENT_CREATED"]);
  });
}

test("a code the witness gives before its write queue, while the first delivery still waits in it, ends nothing: the delivery lands later and the change is completed", async (t) => {
  const h = await setup(t, { seed: 1565 });
  const { newKey } = await unknownRotation(h, (_name, nth) => (nth === 1 ? "late" : { code: "UNAUTHORIZED", status: 401 }));
  h.net.deliver = () => ({ code: "PAYLOAD_TOO_LARGE", status: 413 });
  await assert.rejects(h.open().createAgent({ id: "agent:refused" }), pending);
  h.net.deliver = undefined;
  assert.deepEqual((await h.net.land()).map(([status]) => status), [201]);
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

for (const code of DECISIONS) {
  test(`${code} is the witness's own decision: on the first delivery nothing is written and nothing is kept; after a lost answer it ends the change too`, async (t) => {
    const h = await setup(t, { seed: 1567 }), inForce = h.inForce();
    h.net.deliver = () => ({ code });
    await assert.rejects(h.owner.rotateOwnerKey(), (e) => { assert.deepEqual([e.detail?.reason, e.detail.refused[0].code], ["ROTATION_ABORTED", code]); return true; });
    assert.deepEqual([h.net.sent, h.after(), h.prepared(), h.inForce()], [["one"], [], [undefined, undefined, undefined], inForce]);
    h.net.sent.length = 0;
    await unknownRotation(h, () => "lost");
    h.net.deliver = () => ({ code });
    await h.open().createAgent({ id: "agent:after" });
    assert.deepEqual([h.after(), h.prepared(), h.inForce()], [["AGENT_CREATED"], [undefined, undefined, undefined], inForce]);
  });
}

for (const [what, proof, code] of [
  ["429 to the read of the log's consistency proof", 429, "WITNESS_UNAVAILABLE"],
  ["that read refused", 400, "WITNESS_SPLIT_VIEW"],
  ["a consistency proof that does not verify", "broken", "WITNESS_SPLIT_VIEW"],
]) {
  test(`the witness records the very first delivery and only the check of its answer fails (${what}): unknown, never a refusal; everything is kept`, async (t) => {
    const h = await setup(t, { seed: 1571 }), inForce = h.inForce();
    h.net.proof = () => proof;
    let error;
    await assert.rejects(h.owner.rotateOwnerKey(), (e) => { error = e; return unknown(e); });
    assert.ok(h.net.proofs > 0, "guard: the proof was asked for");
    assert.equal(h.by.one.latest(h.id).position, h.before.position + 1, "guard: the witness holds the key change");
    assert.deepEqual(error.detail.unknown.map((w) => [w.url, w.code]), [[h.by.one.url, code]]);
    assert.deepEqual([h.disk().head, h.inForce()], [h.before, inForce]);
    const prepared = h.prepared();
    assert.ok(prepared.every((content) => content !== undefined), "the record and both staged keys are kept");
    const newKey = loadOwnerKeyFile(h.files.key).keyId, split = code === "WITNESS_SPLIT_VIEW";
    assert.equal(h.owner.witnessStatus().alarm?.code, split ? code : undefined, "the alarm of a split view stays");
    h.owner.close();
    h.net.proof = undefined;
    if (split) {
      assert.throws(() => h.open(), (e) => { assert.equal(e.code, code, String(e.stack)); return true; });
      assert.deepEqual([h.after(), h.prepared()], [[], prepared], "the alarm throws nothing away either");
      return;
    }
    await h.open().createAgent({ id: "agent:after" });
    await completed(h, newKey, ["AGENT_CREATED"]);
  });
}

test("after an answer 201 that does not verify, a refusal of the repeat in the same delivery ends nothing", async (t) => {
  const h = await setup(t, { seed: 1575 });
  const { newKey } = await unknownRotation(h, (_name, nth) => (nth === 1 ? 201 : { code: "KEY_EVENT_INVALID", status: 400 }));
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("the append fails on a full disk after the witness recorded the rotation: the record and both staged keys stay, and the next command completes it", async (t) => {
  const h = await setup(t, { seed: 1577 }), { ino } = statSync(h.historyFile), real = cjsFs.writeSync, inForce = h.inForce();
  let failed = 0;
  cjsFs.writeSync = function (fd, ...rest) {
    if (cjsFs.fstatSync(fd).ino === ino) { failed += 1; throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC", errno: -28, syscall: "write" }); }
    return real.call(this, fd, ...rest);
  };
  syncBuiltinESMExports();
  try { await assert.rejects(h.owner.rotateOwnerKey(), (e) => { assert.notEqual(e.detail?.reason, "ROTATION_ABORTED", String(e)); return true; }); }
  finally { cjsFs.writeSync = real; syncBuiltinESMExports(); }
  assert.ok(failed > 0, "guard: the append met the full disk");
  assert.equal(h.by.one.latest(h.id).position, h.before.position + 1, "guard: the witness holds it");
  h.owner.close();
  assert.deepEqual([h.disk().head, h.inForce()], [h.before, inForce]);
  assert.ok(h.prepared().every((content) => content !== undefined));
  const newKey = loadOwnerKeyFile(h.files.key).keyId;
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("the files of an aborted key change put back (a restored copy of the folder): the next owner command delivers and completes that change", async (t) => {
  const h = await setup(t, { seed: 1579 });
  let copy;
  h.net.deliver = () => { copy = h.prepared(); return "refused"; };
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => { assert.equal(e.detail?.reason, "ROTATION_ABORTED"); return true; });
  assert.deepEqual(h.prepared(), [undefined, undefined, undefined]);
  h.owner.close();
  h.net.deliver = undefined;
  h.net.sent.length = 0;
  Object.values(h.files).forEach((path, i) => writeFileSync(path, copy[i], { mode: 0o600 }));
  const newKey = loadOwnerKeyFile(h.files.key).keyId;
  await h.open().createAgent({ id: "agent:after" });
  assert.deepEqual(h.net.sent, ["one"]);
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("two owner commands at once while no witness is known to hold the change: one rotation in the history, and both commands' own events", async (t) => {
  const h = await setup(t, { seed: 1583 });
  const { newKey } = await unknownRotation(h, () => "lost");
  const [one, two] = [h.open(), h.open()];
  await Promise.all([one.createAgent({ id: "agent:two" }), two.createAgent({ id: "agent:three" })]);
  await completed(h, newKey, ["AGENT_CREATED", "AGENT_CREATED"]);
});

test("a bound witness with a remembered head refusal that does not hold the change is asked like any other: it takes the change, and nothing is lost", async (t) => {
  const h = await setup(t, { names: ["one", "two"], seed: 1585 });
  const { newKey } = await unknownRotation(h, () => "lost");
  updateWitnessState(witnessStatePathFor(h.historyFile), h.id, (doc) => ({ ...doc, witnesses: Object.fromEntries(Object.entries(doc.witnesses).map(([origin, entry]) =>
    [origin, entry.verifierKey === h.by.one.verifierKey ? { ...entry, headRefused: { code: "WITNESS_REJECTED", message: "refused (test)", position: h.before.position, detectedAt: Date.now(), config: witnessConfigFingerprint(h.policy.witnesses[0]) } } : entry])) }));
  // Too few witnesses count for a write's own check, so the write leaves the change alone; irontrellis witness sync (flush) asks both.
  const owner = h.open();
  await assert.rejects(owner.createAgent({ id: "agent:refused" }), (e) => { assert.deepEqual([e.code, e.detail?.reason], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"], String(e.stack)); return true; });
  assert.deepEqual([h.net.sent, h.after()], [[], []]);
  assert.ok(h.prepared().every((content) => content !== undefined));
  // The refusal still keeps this history from any owner write, a completion included; the witnesses hold the change, and its keys are here.
  await assert.rejects(owner.flush(), (e) => { assert.deepEqual([e.code, e.detail?.reason, e.detail?.cause], ["WITNESS_UNAVAILABLE", "UNREACHABLE", "WITNESS_REJECTED"], String(e.stack)); return true; });
  owner.close();
  assert.deepEqual([h.net.sent.slice().sort(), h.after()], [["one", "two"], []]);
  assert.ok(h.prepared().every((content) => content !== undefined), "the record and both staged keys are kept");
  // Once that witness's refusal is no longer remembered, the change is completed.
  updateWitnessState(witnessStatePathFor(h.historyFile), h.id, (doc) => ({ ...doc, witnesses: Object.fromEntries(Object.entries(doc.witnesses).map(([origin, { headRefused: _gone, ...entry }]) => [origin, entry])) }));
  resetWitnessViews();
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

test("a handle that leaves an interrupted key change alone (the hooks, a connector renewal, the gateway): it sends nothing, completes and discards nothing, and its writes are refused, whatever the witness holds", async (t) => {
  const h = await setup(t, { seed: 1587 });
  const { prepared, newKey } = await unknownRotation(h, () => "late");
  const refuses = async (what, code, reason) => {
    const owner = h.open();
    leaveKeyChange(owner);
    await assert.rejects(owner.createAgent({ id: "agent:refused" }), (e) => { assert.deepEqual([e.code, e.detail?.reason], [code, reason], `${what}: ${e.stack}`); return true; });
    await owner.flush().catch(() => {});
    await owner.checkWitnesses().catch(() => {});
    owner.close();
    assert.deepEqual([h.net.sent, h.after(), h.prepared()], [[], [], prepared], what);
  };
  await refuses("no witness holds it", "WITNESS_UNAVAILABLE", "ROTATION_PENDING");
  await h.net.land();
  await refuses("the witness holds it", "WITNESS_UNAVAILABLE", "ROTATION_PENDING");
  const whole = prepared[2];
  rmSync(h.files.next);
  prepared[2] = undefined;
  await refuses("the witness holds it and a staged key is gone", "ROLLBACK_DETECTED", "WITNESS_AHEAD");
  writeFileSync(h.files.next, whole, { mode: 0o600 });
  await h.open().createAgent({ id: "agent:after" });
  await completed(h, newKey, ["AGENT_CREATED"]);
});

for (const [what, spoil] of [
  ["one field this release does not know", (text) => JSON.stringify({ ...JSON.parse(text), laterField: 1 })],
  ["a later version", (text) => JSON.stringify({ ...JSON.parse(text), version: "irontrellis-pending-rotation/99" })],
  ["its end cut off", (text) => text.slice(0, -40)],
]) {
  test(`a sealed record with ${what} is not "no record": opening and writing keep it and both staged keys, and the write is refused; the record back as it was, the change is completed`, async (t) => {
    const h = await setup(t, { seed: 1591 });
    const { prepared, newKey } = await unknownRotation(h, () => "lost");
    writeFileSync(h.files.record, spoil(prepared[0]), { mode: 0o600 });
    const kept = h.prepared(), inForce = h.inForce();
    for (const act of [(owner) => owner.createAgent({ id: "agent:refused" }), (owner) => owner.rotateOwnerKey(), (owner) => owner.rotateOwnerKey({ emergency: true })]) {
      const owner = h.open();
      await assert.rejects(act(owner), (e) => { assert.deepEqual([e.code, e.detail?.reason, e.detail?.path], ["READ_UNAVAILABLE", "ROTATION_RECORD_UNKNOWN", realpathSync(h.files.record)], String(e?.stack)); return true; });
      await owner.flush().catch(() => {});
      owner.close();
      assert.deepEqual([h.net.sent, h.after(), h.prepared(), h.inForce()], [[], [], kept, inForce]);
    }
    writeFileSync(h.files.record, prepared[0], { mode: 0o600 });
    await h.open().createAgent({ id: "agent:after" });
    await completed(h, newKey, ["AGENT_CREATED"]);
  });
}

for (const [which, other] of [["key", "next"], ["next", "key"]]) {
  test(`a staged key file that is certainly gone (${which}): the rotation is never sent again; it is discarded, and the operator is told what WITNESS_AHEAD would mean`, async (t) => {
    const h = await setup(t, { seed: which === "key" ? 1571 : 1573 });
    await unknownRotation(h, () => "lost");
    const lines = [], inForce = h.inForce();
    setOperatorOutput((line) => lines.push(line));
    rmSync(h.files[which]);
    await h.open().createAgent({ id: "agent:after" });
    assert.deepEqual([h.net.sent, h.after(), h.inForce()], [[], ["AGENT_CREATED"], inForce]);
    assert.equal(lines.length, 1);
    assert.ok(lines[0].includes(`${h.files[which]} is gone. A witness may still record it from an earlier delivery; a later WITNESS_AHEAD may concern this key change`), lines[0]);
    h.open().close();
    assert.deepEqual(h.prepared(), [undefined, undefined, undefined], `nothing left over, the ${other} file included`);
  });
}

for (const [what, which, spoil, posixOnly] of [
  ["its mode lets others read it", "key", (path) => { chmodSync(path, 0o644); return () => chmodSync(path, 0o600); }, true],
  ["its content is cut off", "next", (path) => { const whole = readFileSync(path); writeFileSync(path, whole.subarray(0, 20)); return () => writeFileSync(path, whole); }, false],
  ["it holds another key", "key", (path, h) => { const own = readFileSync(path); writeFileSync(path, readFileSync(ownerKeyPathFor(h.historyFile))); return () => writeFileSync(path, own); }, false],
]) {
  test(`a staged key file that is there and cannot be used now (${what}) is not gone: nothing is sent, nothing is discarded, and the refusal names the file; put right, the rotation is completed`, { skip: posixOnly && process.platform === "win32" ? "POSIX modes" : false }, async (t) => {
    const h = await setup(t, { seed: 1581 + what.length });
    const { newKey } = await unknownRotation(h, () => "lost"), path = h.files[which];
    const restore = spoil(path, h), spoiled = h.prepared();
    await assert.rejects(h.open().createAgent({ id: "agent:refused" }), (e) => { pending(e); assert.ok(e.message.includes(path) && e.message.endsWith("put that file right first"), e.message); return true; });
    assert.deepEqual([h.net.sent, h.after(), h.prepared()], [[], [], spoiled]);
    restore();
    await h.open().createAgent({ id: "agent:after" });
    assert.deepEqual(h.net.sent, ["one"]);
    await completed(h, newKey, ["AGENT_CREATED"]);
  });
}

test("the record is looked at again under the writer lock: another process discarded the rotation while this one waited for the lock, so nothing is sent and no witness gets a rotation the history does not know", async (t) => {
  const h = await setup(t, { seed: 1601 });
  await unknownRotation(h, () => "lost");
  const marks = { held: join(h.historyFile, "..", "held"), go: join(h.historyFile, "..", "go") };
  // The other owner process: it holds the writer lock, removes the record and its staged keys, and lets the lock go.
  const code = `import { existsSync, rmSync, writeFileSync } from "node:fs"; import { openHistoryStore } from ${JSON.stringify(new URL("../src/store.ts", import.meta.url).href)};
    const store = openHistoryStore(${JSON.stringify(h.historyFile)}, { witness: false });
    store.withExclusiveWriter(() => { writeFileSync(${JSON.stringify(marks.held)}, ""); const wait = new Int32Array(new SharedArrayBuffer(4));
      for (let n = 0; n < 400 && !existsSync(${JSON.stringify(marks.go)}); n += 1) Atomics.wait(wait, 0, 0, 25);
      for (const path of ${JSON.stringify(Object.values(h.files))}) rmSync(path); }); store.close();`;
  let child, ended;
  h.net.onGet = async () => {
    if (child !== undefined) return;
    child = spawn(process.execPath, [...process.execArgv.filter((arg) => !arg.startsWith("--test")), "--input-type=module", "-e", code], { stdio: ["ignore", "ignore", "pipe"] });
    let errors = "";
    child.stderr.on("data", (chunk) => { errors += chunk; });
    ended = new Promise((done) => child.on("close", (status) => done([status, errors])));
    for (let n = 0; n < 800 && !existsSync(marks.held) && child.exitCode === null; n += 1) await new Promise((done) => setTimeout(done, 25));
    setTimeout(() => writeFileSync(marks.go, ""), 300);
  };
  await h.open().createAgent({ id: "agent:after" });
  const [status, errors] = await ended;
  assert.equal(status, 0, errors);
  assert.deepEqual([h.net.sent, h.after()], [[], ["AGENT_CREATED"]]);
  assert.deepEqual(h.by.one.latest(h.id), h.disk().head);
});

test("a handle without the owner key, and one whose requireOnOpen check has not ended well, neither send the rotation again nor discard it", async (t) => {
  const h = await setup(t, { seed: 1611, requireOnOpen: true });
  const { prepared } = await unknownRotation(h, () => "lost");
  const open = (more) => { resetWitnessViews(); return openHistoryStore(h.historyFile, { witness: h.policy, ...more }); };
  const without = open({});
  await without.checkWitnesses();
  assert.equal(await witnessSessionOf(without).resolvePending(), "UNRESOLVED");
  without.close();
  const closed = open({ signer: loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)) });
  assert.equal(await witnessSessionOf(closed).resolvePending(), "UNRESOLVED");
  assert.throws(() => closed.state(), (e) => { assert.equal(e.detail?.reason, "NOT_CHECKED", "guard: the gate is closed"); return true; });
  assert.deepEqual([h.net.sent, h.after(), h.prepared()], [[], [], prepared]);
  await closed.checkWitnesses();
  assert.equal(await witnessSessionOf(closed).resolvePending(), "COMPLETED", "the contrast: the same handle after its check");
  closed.close();
});

for (const [what, notNow] of [["WITNESS_POLICY_UNKNOWN", { code: "WITNESS_POLICY_UNKNOWN", status: 409 }], ["KEY_EVENT_HEAD_UNKNOWN", { code: "KEY_EVENT_HEAD_UNKNOWN", status: 409 }], ["STALE_PREVIOUS from a witness that is not past the old head", "behind"]]) {
  test(`${what} means "not now": it ends nothing while the first delivery is still under way; that one lands later and the change is completed`, async (t) => {
    const h = await setup(t, { seed: 1583 });
    const { prepared, newKey } = await unknownRotation(h, (_name, nth) => (nth === 1 ? "late" : notNow));
    h.net.deliver = () => notNow;
    await assert.rejects(h.open().createAgent({ id: "agent:refused" }), (e) => { pending(e); assert.equal(e.detail.undecided?.length, 1, JSON.stringify(e.detail)); assert.match(e.detail.undecided[0].message, /^refused \(test\)|^the witness/, "guard: the witness's own answer, not a broken one"); return true; });
    assert.deepEqual([h.net.sent, h.after(), h.prepared()], [["one"], [], prepared]);
    h.net.deliver = undefined;
    assert.deepEqual((await h.net.land()).map(([status]) => status), [201]);
    await h.open().createAgent({ id: "agent:after" });
    await completed(h, newKey, ["AGENT_CREATED"]);
  });
}

for (const requireOnOpen of [false, true]) {
  test(`rotateOwnerKey again while the witness gives no decision${requireOnOpen ? ", with requireOnOpen: the message doesn't name --emergency, which can lock such a history" : ": the message names --emergency"}`, async (t) => {
    const h = await setup(t, { seed: 1617, requireOnOpen });
    const { prepared } = await unknownRotation(h, () => "lost");
    h.net.deliver = () => 504;
    const owner = h.open();
    await owner.checkWitnesses();
    await assert.rejects(owner.rotateOwnerKey(), (e) => {
      pending(e);
      assert.deepEqual([e.detail.requireOnOpen, e.message.endsWith("retry when the witnesses answer"), e.message.endsWith("retry when the witnesses answer, or rotate with --emergency to record that prepared rotation now")], [requireOnOpen ? true : undefined, requireOnOpen, !requireOnOpen], e.message);
      return true;
    });
    assert.deepEqual([h.after(), h.prepared()], [[], prepared]);
  });
}

test("STALE_PREVIOUS with another head at the old head's own position is a conflicting head, not a later one: it is named so and ends nothing", async (t) => {
  const h = await setup(t, { seed: 1589 });
  const { prepared } = await unknownRotation(h, () => "lost");
  const held = h.by.one.heads(h.id).at(-1), other = `0x${"c".repeat(64)}`, conflicting = { ...held, statement: { ...held.statement, head: { ...held.statement.head, hash: other } } };
  assert.equal(held.statement.head.position, h.before.position, "guard: the witness holds the old head");
  h.net.deliver = () => { h.by.one.forceHead(h.id, conflicting); return "behind"; };
  const owner = h.open(), session = witnessSessionOf(openHistoryStore(h.historyFile, { witness: h.policy, signer: loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)) }));
  const { refused, unknown: open } = await session.deliverPreparedRotation(JSON.parse(readFileSync(h.files.record, "utf8")));
  assert.deepEqual([refused, open.map((one) => [one.url, one.code])], [[], [[h.by.one.url, "STALE_PREVIOUS"]]]);
  assert.ok(open[0].message.startsWith(`the witness shows a conflicting head at position ${h.before.position} (${other}), where this history has ${h.before.hash}`), open[0].message);
  h.net.deliver = () => "behind";
  await assert.rejects(owner.createAgent({ id: "agent:refused" }), (e) => { assert.deepEqual([e.code, e.detail?.reason], ["ROLLBACK_DETECTED", "WITNESS_FORK"], e.stack); return true; });
  assert.deepEqual([h.after(), h.prepared()], [[], prepared]);
});

/** `--emergency` in a program of one's own: the disposition that the command line would give. */
const emergencyOverride = () => {
  return { intentId: "5".repeat(32), path: "owner rotate-key --emergency", noticeId: "owner.emergency/1", noticeSha256: `0x${"c".repeat(64)}`, reason: "the key leaked", intentAt: clock, operator: { osUser: "op", uid: 501, host: "h" } };
};
for (const finding of [false, true]) {
  test(`emergency under an override that only records an earlier prepared change${finding ? ", with a finding after it: the finding is given, and the missing record is said beside it" : ": that change is recorded, and the call says that the override is not; nothing claims to be in its append"}`, async (t) => {
    const h = await setup(t, { seed: 1591 }), lines = [];
    const { newKey } = await unknownRotation(h, () => "lost"), eventId = JSON.parse(readFileSync(h.files.record, "utf8")).event.id;
    h.net.deliver = () => "lost";
    setOperatorOutput((line) => lines.push(line));
    const owner = h.open();
    if (finding) {
      let fired = false;
      POST_APPEND_TEST_SEAMS.witness = () => { if (!fired) { fired = true; throw new EngineError("ROLLBACK_DETECTED", "synthetic: rollback evidence while delivering the committed head"); } };
      t.after(() => { delete POST_APPEND_TEST_SEAMS.witness; });
    }
    await assert.rejects(owner.withDisposition(emergencyOverride(), () => owner.rotateOwnerKey({ emergency: true })), (e) => {
      assert.deepEqual([e.code, finding ? e.detail.finding.code : e.detail.eventIds], finding ? ["COMMITTED_WITH_FINDING", "ROLLBACK_DETECTED"] : ["DISPOSITION_NOT_RECORDED", [eventId]], e.stack);
      return true;
    });
    const said = lines.filter((line) => line.includes("the record of this command's override is not"));
    assert.deepEqual(said, finding ? [`irontrellis: the earlier owner key change is recorded (event ${eventId}), and the record of this command's override is not. Do not run the command again: look into the finding first, then run irontrellis dispositions record --dry-run\n`] : []);
    const events = h.disk().events.slice(h.before.position + 1);
    assert.deepEqual([events[0].id, events.some((event) => event.type === "OVERRIDE_DISPOSITION_RECORDED")], [eventId, false]);
    assert.equal(loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)).keyId, newKey);
  });
}

test("a call that records an earlier prepared change says which one: recorded first and followed by the change asked for, or, with emergency, that change itself and no other", async (t) => {
  for (const emergency of [false, true]) {
    const h = await setup(t, { seed: 1587 });
    const { newKey } = await unknownRotation(h, () => "lost");
    const eventId = JSON.parse(readFileSync(h.files.record, "utf8")).event.id, lines = [];
    setOperatorOutput((line) => lines.push(line));
    if (emergency) h.net.deliver = () => "lost";
    const result = await h.open().rotateOwnerKey(emergency ? { emergency } : {}), changes = h.disk().events.filter((event) => event.type === "OWNER_KEYS_ROTATED").map((event) => event.id);
    assert.equal(result.earlierChangeEventId, eventId);
    assert.deepEqual([changes, result.keyId === newKey], emergency ? [[eventId], true] : [[eventId, result.eventId], false]);
    assert.deepEqual(lines.filter((line) => line.includes(eventId)), [`irontrellis: an earlier owner key change, prepared at position ${h.before.position + 1}, ${emergency ? "is recorded now without a witness's confirmation" : "was completed first and is recorded now"} (event ${eventId})\n`]);
  }
  const h = await setup(t, { seed: 1589 });
  assert.equal("earlierChangeEventId" in await h.owner.rotateOwnerKey(), false);
});
