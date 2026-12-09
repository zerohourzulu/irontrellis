// DESIGN-06 finding 5, control C4 (PLAN-F5-01, option D; Astra-Sec scoped pass 20261122T174129Z conditions 2, 3, 5 and 6):
// a witnessed owner rotate-key --reset-policy with its disposition is published only when the private copy is byte for byte
// the original the writer replayed followed by the writer's batch. Every row below is refused with
// ROTATION_PUBLICATION_CHANGED and leaves the public history as it was (the post-rename row: fenced). The contrast rows
// publish: an untampered copy (resumed and fully replayed writers), and one read back through short positional reads.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, openSync, closeSync, readFileSync, renameSync, statSync, writeFileSync, writeSync, fstatSync, realpathSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { createHash } from "node:crypto";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, copyFixture, MiB, OWNER, rotateDisposition } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const { openLocalOwner } = await import("../src/owner.ts");
const { openHistoryStore, withRotationPublication, witnessSessionOf } = await import("../src/store.ts");
const { pendingRotationBatch, pendingRotationPathFor, readPendingRotation, rotationPublicationPath, rotationFencePath } = await import("../src/rotation-pending.ts");
const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/signer.ts");
const { RotationFault } = await import("../src/owner.ts");
const { setStoreCutHookForTests, setRotationFaultForTests } = await import("#test-seams");

let clock = Date.now();
const now = () => (clock += 1);
const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-tamper-")));
// Four 1 MiB chunks: the base ends inside the last one, and the batch follows it there.
const base = await baseHistory(join(root, "base"), 3.5 * MiB, { now });
const changedRefusal = error => error?.code === "READ_UNAVAILABLE" && error.detail?.reason === "ROTATION_PUBLICATION_CHANGED"
  && error.message === "The original history, its sealed record or its prepared copy changed. Keep all evidence for explicit inspection.";

/** fs.readSync, as the store's own import sees it, rewritten for reads of one inode until restored. */
function rewriteReads(inode, rewrite) {
  const original = fs.readSync;
  const seen = { calls: 0 };
  fs.readSync = function (fd, buffer, offset, length, position) {
    if (typeof position === "number" && typeof length === "number" && fstatSync(fd, { bigint: true }).ino === inode) {
      seen.calls += 1;
      const allowed = rewrite(position, length);
      return allowed <= 0 ? 0 : original.call(fs, fd, buffer, offset, Math.min(length, allowed), position);
    }
    return original.apply(fs, arguments);
  };
  syncBuiltinESMExports();
  seen.restore = () => { fs.readSync = original; syncBuiltinESMExports(); };
  return seen;
}

/** One witnessed rotation on a fresh copy of the base. at.handoff runs while the witness answers the sealed key event. */
async function rotation(t, name, at = {}) {
  const historyFile = copyFixture(join(root, "base"), join(root, name));
  const pending = pendingRotationPathFor(historyFile);
  const seen = {};
  const witness = await startFakeWitness({ name: "f5-" + name, seed: 905, afterRoute(method, path, status) {
    if (method !== "POST" || !path.endsWith("/key-events") || status >= 300 || seen.record) return;
    seen.record = readPendingRotation(pending);
    seen.stage = rotationPublicationPath(pending, seen.record.event.id);
    at.handoff?.(historyFile, seen);
  } });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain: base.domain, now, witness });
  const owner = openLocalOwner({ historyFile, domain: base.domain, ...OWNER, now, witness: policy, ...(at.trust ? { trust: at.trust } : {}) });
  t.after(() => owner.close());
  await owner.flush();
  const prior = statSync(historyFile, { bigint: true });
  at.beforeRotate?.(historyFile);
  const original = readFileSync(historyFile);
  seen.cuts = [];
  setStoreCutHookForTests(point => { seen.cuts.push(point); at.cut?.(point, historyFile, seen); });
  let reply, error;
  try { reply = await owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })); }
  catch (failure) { error = failure; }
  finally { setStoreCutHookForTests(undefined); seen.reads?.restore(); }
  return { historyFile, pending, prior, original, seen, reply, error };
}

/**
 * Refused before the rename, by the staged checks: the append reached the publication and stopped before
 * rotation-publication-verified; the public file is untouched, the copy still withheld, nothing armed, nothing fenced.
 * The refusal is ROTATION_PUBLICATION_CHANGED. Where the test itself left the public base invalid, withDisposition's read of
 * the state after a failed body (owner.ts, unchanged here) reloads that base and reports its INVALID_HISTORY instead.
 */
function refusedUnpublished(r, publicBytes = r.original, { baseInvalid = false } = {}) {
  assert.ok(r.seen.cuts.includes("before-append"), r.seen.cuts.join(","));
  assert.equal(r.seen.cuts.includes("rotation-publication-verified"), false, r.seen.cuts.join(","));
  if (baseInvalid) assert.ok(changedRefusal(r.error) || /record integrity check failed/.test(r.error?.message), String(r.error?.stack ?? r.error));
  else assert.ok(changedRefusal(r.error), String(r.error?.stack ?? r.error));
  assert.deepEqual(readFileSync(r.historyFile), publicBytes);
  assert.ok(r.seen.record, "the witness held the sealed key event");
  assert.equal(readFileSync(r.seen.stage)[0], 0, "the private copy keeps its withheld first byte");
  assert.equal(existsSync(r.seen.stage + ".armed"), false);
  assert.equal(existsSync(rotationFencePath(r.historyFile)), false);
  assert.equal(readPendingRotation(r.pending).version, "irontrellis-pending-rotation/3");
}

function published(r) {
  assert.equal(r.error, undefined, String(r.error?.stack ?? r.error));
  const after = readFileSync(r.historyFile);
  const record = r.seen.record;
  assert.notEqual(statSync(r.historyFile, { bigint: true }).ino, r.prior.ino);
  assert.deepEqual(after.subarray(0, r.original.length), r.original);
  const added = after.subarray(r.original.length).toString().trimEnd().split("\n").map(line => JSON.parse(line).event);
  assert.deepEqual(added.slice(0, 1 + record.dispositions.length), [record.event, ...record.dispositions]);
  const reader = openHistoryStore(r.historyFile, { inspect: true, witness: false });
  try { assert.deepEqual(reader.state().events.slice(record.head.position, record.finalHead.position + 1), [record.event, ...record.dispositions]); } finally { reader.close(); }
  assert.equal(existsSync(r.pending), false);
}

const flipAt = (file, offset) => {
  const fd = openSync(file, "r+");
  try { const b = Buffer.alloc(1); fs.readSync(fd, b, 0, 1, offset); b[0] ^= 0x01; writeSync(fd, b, 0, 1, offset); } finally { closeSync(fd); }
};

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(() => { setStoreCutHookForTests(undefined); setRotationFaultForTests(undefined); });

test("C4 contrast: an untampered private copy publishes (resumed writer, and a writer that replayed in full)", async t => {
  published(await rotation(t, "contrast-resumed"));
  published(await rotation(t, "contrast-full", { trust: "FULL_REPLAY" }));
});

test("C4 contrast: positional reads that return fewer bytes than asked still verify every byte and publish", async t => {
  const r = await rotation(t, "partial-reads", { handoff(history, seen) {
    seen.reads = rewriteReads(BigInt(seen.record.publication.inode), (position, length) => Math.min(length, 4093));
  } });
  assert.ok(r.seen.reads.calls > 2 * (3.5 * MiB) / 4093, "the passes read the copy and the published name through short reads");
  published(r);
});

for (const [row, offset] of [["a prefix byte in the first chunk", () => 100], ["a byte just after the first 1 MiB chunk (a middle chunk)", () => MiB + 1],
  ["a prefix byte in the last chunk", source => source - 3], ["a batch byte", source => source + 10]]) {
  test("C4 tamper: " + row + " of the private copy is refused before anything is public", async t => {
    const r = await rotation(t, row.replace(/\W+/g, "-"), { handoff(history, seen) {
      const at = offset(seen.record.source.bytes);
      if (row !== "a batch byte") assert.ok(at < seen.record.source.bytes);
      if (row === "a prefix byte in the last chunk") assert.equal(Math.floor(at / MiB), Math.floor((statSync(seen.stage).size - 1) / MiB));
      flipAt(seen.stage, at);
    } });
    refusedUnpublished(r);
  });
}

test("C4 tamper: one byte after the batch (a trailing byte) is refused before anything is public", async t => {
  const r = await rotation(t, "trailing-byte", { handoff(history, seen) {
    const fd = openSync(seen.stage, "r+");
    try { writeSync(fd, Buffer.from("\n"), 0, 1, statSync(seen.stage).size); } finally { closeSync(fd); }
  } });
  refusedUnpublished(r);
});

test("C4 tamper: a positional read that ends early inside the batch (a short read) is refused before anything is public", async t => {
  const r = await rotation(t, "short-read", { handoff(history, seen) {
    const end = seen.record.source.bytes + 10;
    seen.reads = rewriteReads(BigInt(seen.record.publication.inode), position => end - position);
  } });
  assert.ok(r.seen.reads.calls > 0);
  refusedUnpublished(r);
});

test("C4 tamper: the original swapped for another file of the same size (here the same bytes) is refused", async t => {
  let swapped;
  const r = await rotation(t, "same-size-swap", { handoff(history) {
    swapped = readFileSync(history);
    writeFileSync(history + ".swap", swapped);
    renameSync(history + ".swap", history);
  } });
  refusedUnpublished(r, swapped);
});

test("C4 tamper: the original changed in place after sealing (same size and file) is refused", async t => {
  let changed;
  const r = await rotation(t, "in-place-after-seal", { handoff(history) { flipAt(history, MiB + 50); changed = readFileSync(history); } });
  refusedUnpublished(r, changed, { baseInvalid: true });
});

test("MR-7: a rotation seal refuses the same semantic history respelled in place", async t => {
  let alternate;
  const r = await rotation(t, "respelled-source", { handoff(history) {
    const base = readFileSync(history);
    const lf = base.indexOf(0x0a);
    const original = JSON.parse(base.subarray(0, lf));
    const { event, recordHash, previousHash, version } = original;
    const first = Buffer.from(JSON.stringify({ event, recordHash, previousHash, version }));
    assert.equal(first.length, lf);
    assert.deepEqual(JSON.parse(first), original);
    alternate = Buffer.concat([first, base.subarray(lf)]);
    writeFileSync(history, alternate);
  } });
  const hash = bytes => "0x" + createHash("sha256").update(bytes).digest("hex");
  assert.equal(r.seen.record.source.sha256, hash(r.original));
  assert.notEqual(hash(alternate), r.seen.record.source.sha256);
  refusedUnpublished(r, alternate);
  t.diagnostic(`rotation source sha256=${hash(r.original)} rewrite sha256=${hash(alternate)}`);
});

test("C4 tamper: a base whose bytes differ from what the writer replayed is refused (the Coordinator's row)", async t => {
  // The writer has opened and replayed the base; then one byte inside an earlier line changes in place. Its size and its last
  // line are unchanged, so the writer does not reload, and the private copy and the seal are made from the changed bytes.
  let changed;
  const r = await rotation(t, "base-not-replayed", { beforeRotate(history) { flipAt(history, 2 * MiB + 7); changed = readFileSync(history); } });
  assert.equal(r.seen.record.source.sha256, "0x" + createHash("sha256").update(changed).digest("hex"), "the seal binds the changed bytes");
  refusedUnpublished(r, changed, { baseInvalid: true });
});

test("C4 tamper: a published file that differs after the rename is refused and fenced (condition 5)", async t => {
  // The refusal itself is ROTATION_PUBLICATION_CHANGED; withDisposition's read of the state after the failed body meets the
  // fence first and reports it (ROTATION_BATCH_INCOMPLETE).
  const r = await rotation(t, "after-rename", { cut(point, history) { if (point === "rotation-publication-synced") flipAt(history, MiB + 9); } });
  assert.ok(r.seen.cuts.includes("rotation-publication-synced") && !r.seen.cuts.includes("rotation-publication-replayed"), r.seen.cuts.join(","));
  assert.ok(changedRefusal(r.error) || r.error?.detail?.reason === "ROTATION_BATCH_INCOMPLETE", String(r.error?.stack ?? r.error));
  assert.ok(existsSync(rotationFencePath(r.historyFile)), "the uncertain publication is quarantined");
  assert.throws(() => openHistoryStore(r.historyFile, { witness: false }), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
  assert.equal(readPendingRotation(r.pending).version, "irontrellis-pending-rotation/3");
});

test("C4 check 2: a sealed record that is not the batch the writer applies is refused before the batch is applied; the sealed one publishes", async t => {
  // The rotation stops after the witness accepted it (the record and the withheld copy stay). A writer then completes it
  // through the store's own API, once with the record as sealed and once with its final head moved by one millisecond.
  const historyFile = copyFixture(join(root, "base"), join(root, "check-2"));
  const witness = await startFakeWitness({ name: "f5-check-2", seed: 907 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain: base.domain, now, witness });
  const owner = openLocalOwner({ historyFile, domain: base.domain, ...OWNER, now, witness: policy });
  try {
    await owner.flush();
    setRotationFaultForTests("after-delivery");
    await assert.rejects(owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })), e => e instanceof RotationFault);
  } finally { owner.close(); }
  const record = readPendingRotation(pendingRotationPathFor(historyFile));
  const stage = rotationPublicationPath(pendingRotationPathFor(historyFile), record.event.id);
  const original = readFileSync(historyFile);
  const complete = (sealed) => {
    const store = openHistoryStore(historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)), witness: policy });
    const cuts = [];
    setStoreCutHookForTests(point => cuts.push(point));
    try {
      const events = pendingRotationBatch(store.state(), record);
      return { head: witnessSessionOf(store).allowingPending(() => withRotationPublication(store, sealed, () => store.appendAllAtExpectedHead(events, record.previousHead))), cuts };
    } catch (error) { return { error, cuts }; }
    finally { setStoreCutHookForTests(undefined); store.close(); }
  };
  const forged = complete({ ...record, finalHead: { ...record.finalHead, canonicalTime: record.finalHead.canonicalTime + 1 } });
  assert.ok(changedRefusal(forged.error), String(forged.error?.stack ?? forged.error));
  assert.equal(forged.cuts.includes("rotation-publication-verified"), false, forged.cuts.join(","));
  assert.deepEqual(readFileSync(historyFile), original);
  assert.equal(readFileSync(stage)[0], 0);
  const sealed = complete(record);
  assert.equal(sealed.error, undefined, String(sealed.error?.stack ?? sealed.error));
  assert.deepEqual(sealed.head, record.finalHead);
  assert.deepEqual(readFileSync(historyFile).subarray(0, original.length), original);
});
