// Q's memo input ownership (Astra 20261123T011439Z item 2; the Coordinator 20261123T014805Z): the remembered base judgement
// is keyed by the digest of the record file's bytes, so the record readPendingRotation returns must be the value those bytes
// describe for as long as anyone holds it. Through the public API: every nested object of a returned record is frozen, a
// change to it is refused, and a changed copy has no digest and is judged in full, never a cached pass.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, copyFixture, OWNER, rotateDisposition } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const core = await import("../src/index.ts");
const { RotationFault } = await import("../src/owner.ts");
const { rotationCounters, setRotationFaultForTests } = await import("#test-seams");

let clock = Date.now();
const now = () => (clock += 1);
const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-own-")));
const base = await baseHistory(join(root, "base"), 0, { now });
const replays = () => rotationCounters.baseReplays;
const flip = (hex) => hex.slice(0, -2) + (hex.endsWith("00") ? "11" : "00");
const status = (state, record) => { try { return core.judgePendingRotation(state, record).status; } catch (error) { return error.detail?.reason ?? error.code; } };
const unfrozen = (value, path = "record") => value === null || typeof value !== "object" ? [] :
  [...(Object.isFrozen(value) ? [] : [path]), ...Object.entries(value).flatMap(([k, v]) => unfrozen(v, path + "." + k))];

/** A witnessed --reset-policy rotation stopped after the append: the batch is in the history, the record still on disk. */
async function recordedRotation(t) {
  const historyFile = copyFixture(join(root, "base"), join(root, "rotation"));
  const witness = await startFakeWitness({ name: "f5-q-own", seed: 917 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain: base.domain, now, witness });
  const owner = core.openLocalOwner({ historyFile, domain: base.domain, ...OWNER, now, witness: policy });
  t.after(() => owner.close());
  await owner.flush();
  setRotationFaultForTests("after-append");
  await assert.rejects(owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })), e => e instanceof RotationFault);
  return { historyFile, pending: core.pendingRotationPathFor(historyFile) };
}

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(() => { setRotationFaultForTests(undefined); });

test("Q memo ownership: a nested change to a record read through the public API never gets a cached pass", async t => {
  const r = await recordedRotation(t);
  const reader = core.openHistoryStore(r.historyFile, { witness: false });
  t.after(() => reader.close());
  const state = reader.state();
  const record = core.readPendingRotation(r.pending);
  const original = core.canonicalEncode(record);
  let before = replays();
  assert.equal(status(state, record), "RECORDED");
  assert.equal(replays(), before, "the open judged these bytes; the public judge hits the remembered base judgement");
  const changes = {
    "the statement's signature": (rec) => { rec.statement.signature = flip(rec.statement.signature); },
    "the statement's key id": (rec) => { rec.statement.keyId = "owner:forged"; },
    "the signed head statement": (rec) => { rec.statement.statement.forged = true; },
    "the rotation event's data": (rec) => { rec.event.data.forged = true; },
    "a sealed disposition": (rec) => { rec.dispositions[0].data.forged = true; },
    "a sealed intermediate head": (rec) => { rec.dispositionHeads[0].hash = rec.finalHead.hash; },
    "the physical source": (rec) => { rec.source.forged = true; },
  };
  for (const [label, change] of Object.entries(changes)) {
    let refused = false;
    try { change(record); } catch (error) { refused = error instanceof TypeError; }
    const changed = core.canonicalEncode(record) !== original;
    const verdict = status(state, record);
    assert.ok(!changed || verdict !== "RECORDED", label + ": a changed record got a cached pass (" + verdict + ")");
    assert.ok(refused && !changed, label + ": the change is refused and the record keeps the value its digest describes");
    assert.equal(verdict, "RECORDED");
  }
  assert.deepEqual(unfrozen(record), [], "every nested object of the returned record is frozen");
  // A changed copy is a new value with no digest: judged in full (one base replay), and the forged statement refused.
  const forged = structuredClone(record);
  forged.statement.signature = flip(forged.statement.signature);
  before = replays();
  const judged = core.judgePendingRotation(state, forged);
  assert.equal(judged.status, "OBSOLETE");
  assert.match(judged.reason, /statement/);
  assert.equal(replays(), before + 1, "the copy was judged at its base, not remembered");
  assert.equal(status(state, structuredClone(record)), "RECORDED", "an unchanged copy passes on its own full judgement");
});
