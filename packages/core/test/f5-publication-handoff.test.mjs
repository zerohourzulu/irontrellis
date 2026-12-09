// DESIGN-06 finding 5, controls C6 and C2 (PLAN-F5-01): the handoff observations of the measured run
// (RC3-DESIGN06-F5-run.mjs) with the repository's fake witness, and the published file byte for byte. The full replays here
// are test oracles only (Astra-Sec 20261122T174129Z): the published file, and the original with the batch appended in place,
// replay to the writer's own final state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, fileDigest, MiB, OWNER, rotateDisposition } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const { openLocalOwner } = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { assessPendingRotation, pendingRotationPathFor, readPendingRotation } = await import("../src/rotation-pending.ts");
const { setStoreCutHookForTests } = await import("#test-seams");

let clock = Date.now();
const now = () => (clock += 1);
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const fullReplay = path => {
  const store = openHistoryStore(path, { inspect: true, witness: false, allowUnpinned: true, trust: "FULL_REPLAY" });
  try { const state = store.state(); return { state, head: store.head() }; } finally { store.close(); }
};

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(() => { setStoreCutHookForTests(undefined); });

test("C6 and C2: the sealed handoff, the published bytes and an independent replay of a witnessed rotate-key --reset-policy", async t => {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-handoff-")));
  const { historyFile, domain } = await baseHistory(join(root, "base"), 3.5 * MiB, { now });
  const pending = pendingRotationPathFor(historyFile);
  const handoffs = [];
  const witness = await startFakeWitness({ name: "design06-f5", seed: 715, afterRoute(method, path, status) {
    if (method !== "POST" || !path.endsWith("/key-events")) return;
    const record = readPendingRotation(pending);
    if (record) handoffs.push({ status, record, event: record.event.id, version: record.version,
      sourceBytes: record.source?.bytes, sourceInode: record.source?.inode, publicationInode: record.publication?.inode,
      visibleBytes: statSync(historyFile).size, dispositionIds: record.dispositions?.map(d => d.id) });
  } });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain, now, witness });
  const before = statSync(historyFile, { bigint: true });
  const inputBytes = Number(before.size);
  const original = readFileSync(historyFile);
  const owner = openLocalOwner({ historyFile, domain, ...OWNER, now, witness: policy });
  t.after(() => owner.close());
  await owner.flush();
  let publishedBytes;
  setStoreCutHookForTests(point => { if (point === "rotation-publication-replayed") publishedBytes = readFileSync(historyFile); });
  let reply;
  try { reply = await owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })); }
  finally { setStoreCutHookForTests(undefined); }
  owner.close();

  // C6: the handoff, as the measured run records it.
  assert.equal(reply.result.preRotated, true);
  assert.equal(reply.result.emergency, false);
  assert.equal(reply.result.rotationIncomplete, false);
  assert.deepEqual(reply.result.witnesses.accepted, [witness.url]);
  assert.equal(reply.recordedIds.length, 1);
  const posted = handoffs.find(h => h.event === reply.result.eventId && h.status >= 200 && h.status < 300);
  assert.ok(posted, "the witness accepted the key event with its sealed pending record");
  assert.equal(posted.version, "irontrellis-pending-rotation/3");
  assert.equal(posted.sourceBytes, inputBytes);
  assert.equal(posted.visibleBytes, inputBytes);
  assert.equal(posted.sourceInode, String(before.ino));
  assert.deepEqual(posted.dispositionIds, reply.recordedIds);
  const after = statSync(historyFile, { bigint: true });
  assert.notEqual(after.ino, before.ino);
  assert.equal(posted.publicationInode, String(after.ino));
  assert.equal(fileDigest(historyFile, 0, inputBytes), sha(original), "the original prefix is unchanged");
  assert.ok(!existsSync(pending), "the pending record is cleared");
  const added = readFileSync(historyFile).subarray(inputBytes).toString().trimEnd().split("\n").map(line => JSON.parse(line).event);
  assert.deepEqual(added.slice(0, 2).map(e => [e.type, e.id]), [["OWNER_KEYS_ROTATED", reply.result.eventId], ["OVERRIDE_DISPOSITION_RECORDED", reply.recordedIds[0]]]);
  assert.equal(added[1].data.path, "owner rotate-key --reset-policy");
  assert.deepEqual(added[1].data.coveredEventIds, [reply.result.eventId]);
  const check = openHistoryStore(historyFile, { inspect: true, witness: false });
  try { assert.deepEqual(check.head(), fullReplay(historyFile).head, "an independent open and a full replay agree on the head"); } finally { check.close(); }

  // C2: the published file is the original followed by the batch, and equals the original with the batch appended in place.
  const record = posted.record;
  assert.ok(publishedBytes, "read at rotation-publication-replayed");
  assert.deepEqual(publishedBytes.subarray(0, inputBytes), original);
  const batch = publishedBytes.subarray(inputBytes);
  assert.deepEqual(batch.toString().trimEnd().split("\n").map(line => JSON.parse(line).event), [record.event, ...record.dispositions]);
  mkdirSync(join(root, "published")); mkdirSync(join(root, "in-place"));
  const publishedCopy = join(root, "published", "history.jsonl"), inPlace = join(root, "in-place", "history.jsonl");
  writeFileSync(publishedCopy, publishedBytes);
  writeFileSync(inPlace, original);
  appendFileSync(inPlace, batch);
  assert.deepEqual(readFileSync(inPlace), publishedBytes, "an in-place append of the batch on a twin copy gives the same bytes");

  // Test oracle only: both files replay from genesis to the sealed final head, the record reads RECORDED against them,
  // and the state root at that head is the one the writer itself signed in its next checkpoint.
  const replayed = fullReplay(publishedCopy), twin = fullReplay(inPlace);
  assert.deepEqual(replayed.head, record.finalHead);
  assert.deepEqual(twin.head, record.finalHead);
  assert.equal(assessPendingRotation(replayed.state, record).status, "RECORDED");
  assert.equal(replayed.state.stateRoots.at(-1), twin.state.stateRoots.at(-1));
  const checkpoint = added.find(e => e.type === "STATE_CHECKPOINT");
  assert.ok(checkpoint, "the writer checkpointed after the batch");
  assert.equal(checkpoint.data.head.position, record.finalHead.position);
  assert.equal(checkpoint.data.stateRoot, replayed.state.stateRoots.at(-1), "the replayed state is the writer's");
});
