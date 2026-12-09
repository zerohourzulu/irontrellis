// DESIGN-06 finding 5, control C5 (PLAN-F5-01): publishing a sealed rotation of a 64 MiB history runs no full replay and holds
// no buffer the size of the history. At e0b6a46e the publication replayed the whole file twice (storeCounters.fullReplays 2)
// from one buffer of the file's size (arrayBuffers +64 MiB or more); both assertions are red there.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, statSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, MiB, OWNER, rotateDisposition } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const { openLocalOwner } = await import("../src/owner.ts");
const { storeCounters, setStoreCutHookForTests } = await import("#test-seams");

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(() => { setStoreCutHookForTests(undefined); });

test("C5: a witnessed rotate-key --reset-policy on a 64 MiB history publishes with no full replay and under 8 MiB of buffers", async t => {
  let clock = Date.now();
  const now = () => (clock += 1);
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-memory-")));
  const { historyFile, domain } = await baseHistory(join(root, "base"), 64 * MiB, { now });
  const witness = await startFakeWitness({ name: "f5-memory", seed: 906 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain, now, witness });
  const resumesBefore = storeCounters.resumes;
  const owner = openLocalOwner({ historyFile, domain, ...OWNER, now, witness: policy });
  t.after(() => owner.close());
  await owner.flush();
  const inputBytes = statSync(historyFile).size;
  assert.ok(inputBytes >= 64 * MiB);
  const marks = [];
  setStoreCutHookForTests(point => { marks.push({ point, fullReplays: storeCounters.fullReplays, arrayBuffers: process.memoryUsage().arrayBuffers }); });
  try { await owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })); }
  finally { setStoreCutHookForTests(undefined); }
  const verified = marks.findIndex(m => m.point === "rotation-publication-verified");
  const start = marks.slice(0, verified).findLastIndex(m => m.point === "before-append");
  const end = marks.findIndex(m => m.point === "rotation-publication-replayed");
  assert.ok(start >= 0 && verified > start && end > verified, marks.map(m => m.point).join(","));
  const window = marks.slice(start, end + 1);
  const figures = { inputBytes, writerResumed: storeCounters.resumes > resumesBefore,
    fullReplaysDuringPublication: window.at(-1).fullReplays - window[0].fullReplays,
    arrayBuffersGrowthMiB: (Math.max(...window.map(m => m.arrayBuffers)) - window[0].arrayBuffers) / MiB,
    perCut: window.map(m => [m.point, m.fullReplays, +(m.arrayBuffers / MiB).toFixed(1)]) };
  t.diagnostic(JSON.stringify(figures));
  assert.equal(figures.fullReplaysDuringPublication, 0, "the publication replays nothing");
  assert.ok(figures.arrayBuffersGrowthMiB < 8, "buffers grew by " + figures.arrayBuffersGrowthMiB.toFixed(1) + " MiB during the publication");
});
