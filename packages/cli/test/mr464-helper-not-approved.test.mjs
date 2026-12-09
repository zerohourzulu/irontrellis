// MR-464 (HELPER arm): on Windows a key rotation published to a witness needs an administrator's approval of the publication helper
// for its history (f24 A1). Where none exists (a fresh temporary history), owner rotate-key refuses HELPER_NOT_APPROVED before
// anything is written or sent, and says what an administrator runs; with the helper approved (the test approval of the
// with-test-seams build, MR-301) the same rotation completes. Off Windows there is no helper and no gate: the rotation completes
// without any approval (the contrast). The cli tests that rotate for another purpose run approved (support/windows-helper.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { BIN, childEnv, freshHistory, runAsync } from "./support/heap-b-harness.mjs";
import { assertHelperNotApproved, HELPER_GATE, helperApprovedEnv } from "./support/windows-helper.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const json = (r) => { try { return JSON.parse(r.stdout); } catch { return undefined; } };

test("HELPER_NOT_APPROVED: a witnessed owner rotate-key with no approval of the Windows helper refuses, nothing written or sent; approved, it completes (off Windows: no gate)", async (t) => {
  const witness = await startFakeWitness({ name: "mr464-helper", seed: 4641 });
  t.after(() => witness.close());
  const { dir, historyFile } = await freshHistory("mr464-helper");
  const env = childEnv(dir);
  delete env.IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED;
  const added = await runAsync(BIN, [], ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync", "--history", historyFile, "--json"], env);
  assert.equal(added.status, 0, added.stdout + added.stderr);
  const before = readFileSync(historyFile), keyEvents = witness.state.keyEventsReceived.length;
  const rotate = ["owner", "rotate-key", "--reset-policy", "--reason", "MR-464 helper gate", "--history", historyFile, "--json"];
  const plain = await runAsync(BIN, [], rotate, env);
  if (!HELPER_GATE) {
    assert.equal(plain.status, 0, "no helper and no gate off Windows: " + plain.stdout + plain.stderr);
    assert.equal(json(plain)?.rotated, true);
    return;
  }
  assert.equal(plain.status, 1, plain.stdout + plain.stderr);
  assertHelperNotApproved(json(plain)?.error, historyFile, "no approval");
  assert.match(json(plain).error.nextStep, /^An administrator must run this command in an elevated terminal on this computer \(a terminal opened with Run as administrator\): irontrellis windows approve-helper --history /);
  assert.deepEqual(readFileSync(historyFile), before, "nothing written");
  assert.equal(witness.state.keyEventsReceived.length, keyEvents, "nothing sent to the witness");
  const approved = await runAsync(BIN, [], rotate, { ...env, ...helperApprovedEnv() });
  assert.equal(approved.status, 0, "approved (the test approval): " + approved.stdout + approved.stderr);
  assert.equal(json(approved)?.rotated, true);
});
