// K1 A-1 (design 03, the Coordinator's rulings, Astra's conditions): a SUPERSEDED entry leaves the history with a supersede
// pending until its completion is in the log. The lockout it closes: after a torn append (SUPERSEDED written, the chain's
// HEAD not), a thief head extending L used to be accepted and the owner's retry then got SUPERSEDE_REFUSED for good.
// Ordinary (version-1) path here, on a real format-1 history with a pre-rotated rotation; the recovery path is in
// recovery-signer.test.mjs. In-process witness, every receipt verified, restart and check-log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, buildKeyEventHistory, core, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const { checkLog } = witnessLib;
const logLines = (dir) => readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line.length > 0);
const sizeOf = async (client) => Number((await client.get("/v1/checkpoint")).text.split("\n")[1]);
const audit = (dir, handle) => checkLog(dir, { verifierKey: handle.witness.verifierKey, origin: handle.witness.origin });

/**
 * A witness that superseded a thief's heads with the owner's pre-rotated rotation, then "crashed" with only the first
 * `keep` leaves of that append on disk (1: SUPERSEDED; 2: SUPERSEDED and the chain HEAD), optionally with half of the next
 * line as a torn fragment, and restarted. Returns the history, the restarted witness, its client, the supersede body and
 * the forged heads.
 */
async function tornSupersede(name, keep, { fragment = false } = {}) {
  const { dir, cleanup } = tempDir(`itw-pending-${name}-`);
  let handle = await startWitness({ dir });
  let client = new TestClient(handle.url, handle.witness.verifierKey);
  const k = await buildKeyEventHistory({ name });
  const id = k.historyId, r = k.rotateAt;
  await client.register(k.genesis);
  await client.post(`/v1/histories/${id}/heads`, await k.statement(k.commitAt, null));
  assert.equal((await client.post(`/v1/histories/${id}/key-events`, k.keyEvent(k.commitment, k.commitAt))).status, 201);
  await client.post(`/v1/histories/${id}/heads`, await k.statement(r - 1, k.commitAt));
  const forged1 = await k.forge(r, r - 1, 1);
  assert.equal((await client.post(`/v1/histories/${id}/heads`, forged1)).status, 201);
  const chain = await k.statement(r, r - 1, k.signer1);
  const body = k.keyEvent(k.rotation, r, { chain });
  const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
  const sizeBefore = await sizeOf(client);
  assert.equal((await client.post(`/v1/histories/${id}/key-events`, body)).status, 201);
  await handle.close();
  const lines = logLines(dir);
  assert.equal(lines.length, sizeBefore + 3, "SUPERSEDED, the chain HEAD, ROTATED");
  const kept = lines.slice(0, sizeBefore + keep);
  writeFileSync(join(dir, "log.jsonl"), `${kept.join("\n")}\n`);
  if (fragment) appendFileSync(join(dir, "log.jsonl"), lines[sizeBefore + keep].slice(0, 40));
  writeFileSync(join(dir, "checkpoints.jsonl"), checkpointsBefore);
  handle = await startWitness({ dir, init: false });
  client = new TestClient(handle.url, handle.witness.verifierKey);
  return { dir, cleanup, k, id, r, handle, client, body, chain, forged1, supersededAt: sizeBefore, lines };
}

test("A-1 lockout contrast (ordinary path): after a torn append, a thief head extending L is refused SUPERSEDE_PENDING and the owner's retry completes (on 93ae3e0: the thief head 201, the retry SUPERSEDE_REFUSED); reported pending until then; check-log clean after", async () => {
  const w = await tornSupersede("lockout", 1);
  try {
    // The thief, with a head extending L (key 1 is still in force at r): refused, nothing appended. (The contrast: on
    // 93ae3e0 this is 201, and the owner's retry below is SUPERSEDE_REFUSED.)
    const size = await sizeOf(w.client);
    const thief = await w.k.forge(w.r, w.r - 1, 7);
    const refused = await w.client.post(`/v1/histories/${w.id}/heads`, thief);
    assert.deepEqual([refused.status, refused.json.error?.code], [409, "SUPERSEDE_PENDING"], refused.text);
    assert.match(refused.json.error.message, /retry afterwards/);
    assert.equal(await sizeOf(w.client), size);
    // Reported as an incomplete rotation meanwhile.
    const summary = (await w.client.get(`/v1/histories/${w.id}`)).json;
    assert.deepEqual(summary.supersedePending, { index: w.supersededAt, stage: "HEAD" });
    const metrics = await fetch(`${w.handle.url}/metrics`).then((reply) => reply.text()).catch(() => "");
    if (metrics.includes("irontrellis_witness_")) assert.match(metrics, /irontrellis_witness_supersedes_pending 1/);
    // The owner's retry: exactly the missing leaves.
    const done = await w.client.post(`/v1/histories/${w.id}/key-events`, w.body);
    assert.equal(done.status, 201, done.text);
    assert.equal(await sizeOf(w.client), size + 2, "the chain HEAD and ROTATED");
    assert.equal(done.json.receipt.entry.kind, "ROTATED");
    assert.equal((await w.client.post(`/v1/histories/${w.id}/key-events`, w.body)).status, 200, "a second retry: the recorded key event");
    assert.equal((await w.client.get(`/v1/histories/${w.id}`)).json.supersedePending, undefined);
    // After completion the witness holds the owner's head at r: the thief's earlier head there is superseded, and its new
    // conflicting one is recorded as evidence (an equivocation by a key in force at r).
    assert.equal((await w.client.post(`/v1/histories/${w.id}/heads`, w.forged1)).json.error.code, "SUPERSEDED");
    assert.equal((await w.client.post(`/v1/histories/${w.id}/heads`, thief)).json.error.code, "EQUIVOCATION");
    await w.handle.close();
    const report = audit(w.dir, w.handle);
    assert.equal(report.ok, true, JSON.stringify(report.problems));
    assert.deepEqual(report.incompleteRotations, []);
  } finally {
    await w.handle.close().catch(() => {});
    w.cleanup();
  }
});

test("A-1 exact prefixes (ordinary path): torn after SUPERSEDED (with and without a fragment of the next line) and after the chain HEAD; each restored pending at the right stage, completed live or by admin import, no duplicate leaf; another history interleaves; check-log agrees (pending valid but reported; then clean)", async () => {
  for (const [keep, fragment, route] of [[1, false, "network"], [1, true, "admin"], [2, false, "network"], [2, true, "admin"]]) {
    const w = await tornSupersede(`prefix-${keep}-${fragment ? "f" : "n"}-${route}`, keep, { fragment });
    try {
      const stage = keep === 1 ? "HEAD" : "ROTATED";
      assert.deepEqual((await w.client.get(`/v1/histories/${w.id}`)).json.supersedePending, { index: w.supersededAt, stage });
      // check-log while pending: valid, with the incomplete rotation listed.
      await w.handle.close();
      const pendingReport = audit(w.dir, w.handle);
      assert.equal(pendingReport.ok, true, JSON.stringify(pendingReport.problems));
      assert.deepEqual(pendingReport.incompleteRotations.map((item) => [item.supersededAt, item.stage]), [[w.supersededAt, stage]]);
      assert.ok(pendingReport.warnings.some((warning) => /incomplete rotation/.test(warning)));
      w.handle = await startWitness({ dir: w.dir, init: false });
      w.client = new TestClient(w.handle.url, w.handle.witness.verifierKey);
      // Another history interleaves while this one is pending.
      const other = await buildKeyEventHistory({ name: `other-${keep}-${route}`, seed: 0x7a01 + keep });
      assert.equal((await w.client.register(other.genesis)).status, 201);
      const size = await sizeOf(w.client);
      const reply = route === "admin"
        ? await w.client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: w.id, ...w.k.keyEvent(w.k.rotation, w.r, { statement: w.chain }) }, { authorization: `Bearer ${ADMIN_TOKEN}` })
        : await w.client.post(`/v1/histories/${w.id}/key-events`, w.body);
      assert.equal(reply.status, 201, reply.text);
      assert.equal(await sizeOf(w.client), size + (keep === 1 ? 2 : 1), "exactly the missing leaves");
      const added = logLines(w.dir).slice(size).map((line) => JSON.parse(line).entry);
      assert.deepEqual(added.map((entry) => entry.kind), keep === 1 ? ["HEAD", "ROTATED"] : ["ROTATED"]);
      if (keep === 1) assert.equal(core.canonicalEncode(added[0].signedStatement), core.canonicalEncode(JSON.parse(w.lines[w.supersededAt]).entry.chain), "the stored chain's bytes");
      await w.handle.close();
      const report = audit(w.dir, w.handle);
      assert.equal(report.ok, true, JSON.stringify(report.problems));
      assert.deepEqual(report.incompleteRotations, []);
    } finally {
      await w.handle.close().catch(() => {});
      w.cleanup();
    }
  }
});

test("A-1 completion without the old key's signature (design 03 §1.5): an attachment-less request completes from the stored chain; one with another event, previousHead or eventHead is refused SUPERSEDE_PENDING; a retry signed by another key is SUPERSEDE_SIGNER_CHANGED; a different statement is SUPERSEDE_PENDING; when nothing is pending, the attachment-less form gets the normal refusal", async () => {
  const w = await tornSupersede("bare", 1);
  try {
    const size = await sizeOf(w.client);
    const at = (head) => ({ hash: head.hash, position: head.position });
    const cases = [
      ["another event", { ...w.k.keyEvent(w.k.plainRotation, w.r) }, "SUPERSEDE_PENDING"],
      ["another previousHead", { ...w.k.keyEvent(w.k.rotation, w.r), previousHead: at(w.k.heads[w.r - 2]) }, "SUPERSEDE_PENDING"],
      ["another eventHead", { ...w.k.keyEvent(w.k.rotation, w.r), eventHead: { hash: `0x${"5c".repeat(32)}`, position: w.r } }, "SUPERSEDE_PENDING"],
      ["the stored statement signed by another key", w.k.keyEvent(w.k.rotation, w.r, { chain: await t.signHeadStatement(w.k.thiefSigner, w.chain.statement) }), "SUPERSEDE_SIGNER_CHANGED"],
      ["another statement", w.k.keyEvent(w.k.rotation, w.r, { chain: await w.k.statement(w.r, w.r - 2, w.k.signer1) }), "SUPERSEDE_PENDING"],
    ];
    for (const [name, body, code] of cases) {
      const reply = await w.client.post(`/v1/histories/${w.id}/key-events`, body);
      assert.deepEqual([reply.status, reply.json?.error?.code], [409, code], `${name}: ${reply.text}`);
    }
    assert.equal(await sizeOf(w.client), size, "nothing appended");
    // The attachment-less completion: the stored chain's bytes are appended.
    const done = await w.client.post(`/v1/histories/${w.id}/key-events`, w.k.keyEvent(w.k.rotation, w.r));
    assert.equal(done.status, 201, done.text);
    const added = logLines(w.dir).slice(size).map((line) => JSON.parse(line).entry);
    assert.deepEqual(added.map((entry) => entry.kind), ["HEAD", "ROTATED"]);
    assert.equal(core.canonicalEncode(added[0].signedStatement), core.canonicalEncode(JSON.parse(w.lines[w.supersededAt]).entry.chain));
    // Nothing pending any more: the attachment-less form for a head the witness does not hold gets the normal refusal.
    const later = await w.k.statement(w.r + 1, w.r);
    void later;
    const unheld = await w.client.post(`/v1/histories/${w.id}/key-events`, { ...w.k.keyEvent(w.k.rotation, w.r), eventHead: { hash: `0x${"6d".repeat(32)}`, position: w.r } });
    assert.equal(unheld.status >= 400, true, unheld.text);
    assert.notEqual(unheld.json?.error?.code, "SUPERSEDE_PENDING");
  } finally {
    await w.handle.close().catch(() => {});
    w.cleanup();
  }
});

test("A-1 replay: a log with another entry of the history after an incomplete supersede (the lockout state an older witness could reach) is refused at start-up and by check-log, naming the same line; the stored supersede is re-validated before a completion (a corrupted stored chain or rotation: 500, nothing appended)", async () => {
  const w = await tornSupersede("replay", 1);
  try {
    await w.handle.close();
    const path = join(w.dir, "log.jsonl");
    const lines = logLines(w.dir);
    const trust = { verifierKey: w.handle.witness.verifierKey, origin: w.handle.witness.origin };
    // The lockout state: a thief HEAD extending L right after the SUPERSEDED (what 93ae3e0 accepted live).
    const thief = await w.k.forge(w.r, w.r - 1, 9);
    writeFileSync(path, `${[...lines, core.canonicalEncode({ index: lines.length, entry: { version: t.WITNESS_ENTRY_VERSION, kind: "HEAD", historyId: w.id, signedStatement: thief, receivedAt: 1 } })].join("\n")}\n`);
    const report = checkLog(w.dir, trust);
    assert.ok(report.problems.some((problem) => problem.line === lines.length + 1 && /supersede at leaf \d+ not completed/.test(problem.message)), JSON.stringify(report.problems));
    await assert.rejects(startWitness({ dir: w.dir, init: false }), (error) => new RegExp(`log\\.jsonl line ${lines.length + 1}: supersede at leaf \\d+ not completed`).test(error.message));
    writeFileSync(path, `${lines.join("\n")}\n`);
    // Re-validation before completion (Astra's condition), on the decision itself: a state replayed without verify from
    // a log whose SUPERSEDED carries a corrupted chain signature, or a rotation with a corrupted authorization.
    const lookupOf = (entries) => (index) => entries[index];
    for (const [name, change] of [
      ["the stored chain's signature", (entry) => { entry.chain = { ...entry.chain, signature: entry.chain.signature.replace(/^0x(..)/, (m, b) => `0x${b === "00" ? "11" : "00"}`) }; }],
      ["the stored rotation's authorization", (entry) => { entry.rotation = { ...entry.rotation, data: { ...entry.rotation.data, controlAuthorization: { ...entry.rotation.data.controlAuthorization, signature: entry.rotation.data.controlAuthorization.signature.replace(/^0x(..)/, (m, b) => `0x${b === "00" ? "11" : "00"}`) } } }; }],
    ]) {
      const entries = lines.map((line) => JSON.parse(line).entry);
      change(entries[w.supersededAt]);
      const state = witnessLib.emptyState();
      entries.forEach((entry, index) => assert.equal(witnessLib.applyEntry(state, entry, index, { lookup: lookupOf(entries) }), null, `${name}: replays without verify`));
      // The completing request names the stored rotation by its bytes (a request with other bytes is not a completion).
      const stored = entries[w.supersededAt];
      const decision = witnessLib.decideKeyEvent(state, w.id, { ...w.body, event: stored.rotation }, { now: 1, lookup: lookupOf(entries) });
      assert.deepEqual([decision.status, decision.error?.code, decision.append], [500, "INTERNAL", undefined], `${name}: ${JSON.stringify(decision.error)}`);
      assert.match(decision.error.message, /does not validate/);
      const bare = witnessLib.decideKeyEvent(state, w.id, { ...w.k.keyEvent(w.k.rotation, w.r), event: stored.rotation }, { now: 1, lookup: lookupOf(entries) });
      assert.deepEqual([bare.status, bare.append], [500, undefined], `${name} (attachment-less)`);
    }
  } finally {
    w.cleanup();
  }
});

test("A-1 invalid stored supersede, through the real witness (design 03 §1.4, Astra's 41c9060 review): a SUPERSEDED that a signed checkpoint covers but whose chain, or separately whose rotation, no longer validates; caller errors first leave the witness healthy; the completion request then gets 500 with no new leaf, the witness latches its failed state (a write to ANOTHER history is refused 503, /healthz failed, the metric 1), and check-log names the line", async () => {
  for (const [name, change] of [
    ["the stored chain", (entry) => { entry.chain = { ...entry.chain, signature: entry.chain.signature.replace(/^0x(..)/, (m, b) => `0x${b === "00" ? "11" : "00"}`) }; }],
    ["the stored rotation", (entry) => { entry.rotation = { ...entry.rotation, data: { ...entry.rotation.data, controlAuthorization: { ...entry.rotation.data.controlAuthorization, signature: entry.rotation.data.controlAuthorization.signature.replace(/^0x(..)/, (m, b) => `0x${b === "00" ? "11" : "00"}`) } } }; }],
  ]) {
    const w = await tornSupersede(`invalid-${name.split(" ")[2]}`, 1);
    try {
      await w.handle.close();
      // The SUPERSEDED line changed as an older release's rules might have let it through, and a checkpoint over that log
      // signed with the witness's own key: the start-up boundary covers it, so it replays without verification.
      const logPath = join(w.dir, "log.jsonl"), checkpointsPath = join(w.dir, "checkpoints.jsonl");
      const records = logLines(w.dir).map((line) => JSON.parse(line));
      change(records[w.supersededAt].entry);
      writeFileSync(logPath, `${records.map((record) => core.canonicalEncode(record)).join("\n")}\n`);
      const tree = new t.MerkleTree();
      for (const record of records) tree.append(t.entryLeafHash(record.entry));
      const key = witnessLib.loadWitnessKey(join(w.dir, "witness-key.json"));
      const lastRecord = JSON.parse(readFileSync(checkpointsPath, "utf8").trim().split("\n").at(-1));
      const resigned = { ...lastRecord, note: t.signNote(t.formatCheckpoint(w.handle.witness.origin, records.length, tree.root(records.length)), key.signer), size: records.length };
      appendFileSync(checkpointsPath, `${core.canonicalEncode(resigned)}\n`);
      const handle = await startWitness({ dir: w.dir, init: false });
      const client = new TestClient(handle.url, handle.witness.verifierKey);
      try {
        const health = async () => { const reply = await fetch(`${handle.url}/healthz`); return [reply.status, (await reply.json()).status]; };
        assert.deepEqual(await health(), [200, "ok"], `${name}: it starts (the boundary covers the changed line)`);
        assert.deepEqual((await client.get(`/v1/histories/${w.id}`)).json.supersedePending, { index: w.supersededAt, stage: "HEAD" });
        const size = await sizeOf(client);
        const stored = records[w.supersededAt].entry;
        // Caller errors never latch: a thief's head, and a completion naming another eventHead.
        const thief = await client.post(`/v1/histories/${w.id}/heads`, await w.k.forge(w.r, w.r - 1, 11));
        assert.deepEqual([thief.status, thief.json.error?.code], [409, "SUPERSEDE_PENDING"], thief.text);
        const other = await client.post(`/v1/histories/${w.id}/key-events`, { ...w.body, event: stored.rotation, eventHead: { ...w.body.eventHead, hash: `0x${"e1".repeat(32)}` } });
        assert.deepEqual([other.status, other.json.error?.code], [409, "SUPERSEDE_PENDING"], other.text);
        assert.deepEqual(await health(), [200, "ok"], `${name}: caller errors leave the witness healthy`);
        // The completion of the stored supersede: re-validation fails; 500; nothing appended; the failed state latched.
        const completion = await client.post(`/v1/histories/${w.id}/key-events`, { ...w.body, event: stored.rotation });
        assert.deepEqual([completion.status, completion.json.error?.code], [500, "INTERNAL"], completion.text);
        assert.equal(logLines(w.dir).length, records.length, `${name}: no new leaf`);
        assert.equal(await sizeOf(client), size);
        // Another history is refused too: the witness is failed, not just this history. (On 41c9060: 201, /healthz ok.)
        const second = await buildKeyEventHistory({ name: `other-${name.split(" ")[2]}`, seed: 0x5701 });
        const register = await client.register(second.genesis);
        assert.equal(register.status, 503, register.text);
        assert.equal(register.json.error?.code, "INTERNAL");
        assert.deepEqual(await health(), [503, "failed"]);
        assert.match(completion.json.error.message, /does not validate .*the witness stops accepting writes/);
        const metrics = await fetch(`${handle.url}/metrics`).then((reply) => reply.text()).catch(() => "");
        if (metrics.includes("irontrellis_witness_")) assert.match(metrics, /irontrellis_witness_storage_failed 1/);
      } finally {
        await handle.close();
      }
      // check-log verifies every entry: it names the changed SUPERSEDED line.
      const report = audit(w.dir, w.handle);
      assert.ok(report.problems.some((problem) => problem.line === w.supersededAt + 1), `${name}: ${JSON.stringify(report.problems)}`);
    } finally {
      w.cleanup();
    }
  }
});
