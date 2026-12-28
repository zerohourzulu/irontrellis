// TEST-SEAMS-01 commit 2: the two writer switches the conformance generator uses for its frozen vectors (the Coordinator's
// ruling (a) and RULING-EVERYEVENTS-01, 9 Nov 2026), through the live `#test-seams` only (the published build ignores them:
// scripts/test-seams-pack.test.mjs TS-PACK-10), and the test-only environment switch read through the seams.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KEY_CHANGE, CHECKPOINT_PLACEMENT, TEST_ENV } from "#test-seams";

const core = await import("../src/index.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");

const history = async (t, extra = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-seams2-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false, ...extra });
  t.after(() => owner.close());
  return owner;
};
const checkpointPositions = (owner) => owner.exportHistory().flatMap((e, i) => (e.type === "STATE_CHECKPOINT" ? [i] : []));

test("KEY_CHANGE.skip (live seams only): the key change writes no checkpoint and reports CHECKPOINT_SUPPRESSED {TEST_TOOLING}; cleared, the next one writes it", async (t) => {
  const owner = await history(t);
  for (let i = 0; i < 3; i += 1) await owner.createAgent({ id: `agent:${i}` });
  KEY_CHANGE.skip = true;
  t.after(() => { delete KEY_CHANGE.skip; });
  const skipped = await owner.rotateOwnerKey({ reason: "generator" });
  const events = owner.exportHistory(), at = events.findIndex((e) => e.type === "OWNER_KEYS_ROTATED");
  assert.equal(events[at + 1], undefined, "nothing follows the key change");
  assert.deepEqual([skipped.checkpointEventId, skipped.checkpoint?.code, skipped.checkpoint?.reason], [undefined, "CHECKPOINT_SUPPRESSED", "TEST_TOOLING"]);
  delete KEY_CHANGE.skip;
  const written = await owner.rotateOwnerKey({ reason: "normal" });
  assert.equal(typeof written.checkpointEventId, "string", `the next key change writes its checkpoint: ${JSON.stringify(written.checkpoint)}`);
  assert.equal(owner.exportHistory().at(-1).type, "STATE_CHECKPOINT");
});

test("CHECKPOINT_PLACEMENT.legacy (live seams only): legacy writer placement (pre-rc.3) puts the first automatic checkpoint one event earlier than the current placement", async (t) => {
  const place = async (legacy) => {
    if (legacy) CHECKPOINT_PLACEMENT.legacy = true; else delete CHECKPOINT_PLACEMENT.legacy;
    try {
      const owner = await history(t, { checkpointPolicy: { everyEvents: 4 } });
      for (let i = 0; i < 10; i += 1) await owner.createAgent({ id: `agent:${i}` });
      return checkpointPositions(owner);
    } finally { delete CHECKPOINT_PLACEMENT.legacy; }
  };
  const current = await place(false), legacy = await place(true);
  assert.ok(current.length >= 2 && legacy.length >= 2, `checkpoints written: current ${current}, legacy ${legacy}`);
  assert.equal(legacy[0], current[0] - 1, `legacy ${legacy} vs current ${current}`);
});

test("TEST_ENV (live seams): IRONTRELLIS_TEST_ASYNC_SIGNERS is read through the seams; the published build ignores it (TS-PACK-10)", () => {
  assert.equal(typeof TEST_ENV.envValue, "function");
  const pair = core.generateKeyPair("ed25519", "test-env-async-signers");
  const before = process.env.IRONTRELLIS_TEST_ASYNC_SIGNERS;
  try {
    process.env.IRONTRELLIS_TEST_ASYNC_SIGNERS = "1";
    assert.equal(signerFromKeyPair(pair).signHashSync, undefined, "async-only under the test switch");
    process.env.IRONTRELLIS_TEST_ASYNC_SIGNERS = "0";
    assert.equal(typeof signerFromKeyPair(pair).signHashSync, "function");
  } finally { if (before === undefined) delete process.env.IRONTRELLIS_TEST_ASYNC_SIGNERS; else process.env.IRONTRELLIS_TEST_ASYNC_SIGNERS = before; }
});
