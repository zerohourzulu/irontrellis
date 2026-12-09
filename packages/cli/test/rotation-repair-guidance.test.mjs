import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { setRotationFaultForTests } from "@ramex-labs/irontrellis/test-seams";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { approveHelperForTest, helperApprovedEnv } from "./support/windows-helper.mjs";

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();
nodeTestHooks.afterEach(() => { setRotationFaultForTests(undefined); });

test("successful CLI repair directs the operator to a separate verified backup and leaves the history quarantined", async t => {
  const dir = mkdtempSync(join(tmpdir(), "n9-cli-repair-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const witness = await startFakeWitness({ name: "n9-repair", seed: 815 });
  t.after(() => witness.close());
  approveHelperForTest(t); // MR-464: on Windows the rotation publishes through the f24 helper, approved for the test
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops",
    now: Date.now, nextKey: false, witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  try {
    await owner.flush();
    setRotationFaultForTests("after-delivery");
    const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
      noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
    await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), /after-delivery/);
  } finally { owner.close(); }
  const marker = core.quarantineRotationBatch(history);
  const fence = readFileSync(marker), original = readFileSync(history);
  const repaired = spawnSyncBounded(process.execPath, [fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), "repair", "rotation-batch", "--history", history], { encoding: "utf8", env: { ...process.env, ...helperApprovedEnv() } }, 60_000);
  assert.equal(repaired.status, 0, repaired.stdout + repaired.stderr);
  assert.match(repaired.stdout, /private rotation copy verified/i);
  assert.match(repaired.stdout, /history stays quarantined/i);
  assert.match(repaired.stdout, /restore a complete backup to a separate location and verify it against your trusted head/i);
  const guide = readFileSync(new URL("../../../docs/reference/witness-operations.md", import.meta.url), "utf8");
  assert.match(guide, /restore a complete backup at a separate location/i);
  assert.match(guide, /verify its history identity, position and hash/i);
  assert.deepEqual(readFileSync(marker), fence);
  assert.deepEqual(readFileSync(history), original);
});
