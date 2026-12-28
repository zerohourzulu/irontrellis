// The early heap refusal on the session-signed writes and the rotation-batch write tools (the Coordinator's ruling
// 20261123T033737Z): authorize --record-refusal and quarantine rotation-batch, on a 1 MiB history, are refused one MiB below
// their line (the steepest, every unmeasured write's) with nothing written, and run at it; a plain authorize and inspect
// rotation-batch read only and keep no guard: inspect leaves every file as it was, under a heap below the line too.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { approveHelperForTest } from "./support/windows-helper.mjs";
import { baseHistory, bindWitness, copyFixture, MiB, OWNER, rotateDisposition } from "../../core/test/support/f5-fixture.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const { ownerWriteHeapNeedMiB } = await import("../dist/history.js");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const run = (node, args) => {
  const r = spawnSyncBounded(process.execPath, [...node, BIN, ...args, "--json"], { encoding: "utf8", input: "", timeout: 120_000, env });
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { code: r.status, value, text: r.stdout + r.stderr };
};
const heapLimitMiB = (oldSpaceMiB) => Math.floor(Number(spawnSync(process.execPath, ["--max-old-space-size=" + oldSpaceMiB, "-p",
  "require('node:v8').getHeapStatistics().heap_size_limit"], { encoding: "utf8" }).stdout.trim()) / 2 ** 20);
const listing = (dir) => readdirSync(dir).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.size, s.mtimeMs, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]; });
const lines = (file) => readFileSync(file, "utf8").split("\n").filter(Boolean).length;
let clock = Date.now();
const now = () => (clock += 1);
const young = heapLimitMiB(64) - 64;
/** --max-old-space-size values whose heap limits are one MiB below and exactly at the line for this command and history. */
function edges(historyFile, command) {
  const need = ownerWriteHeapNeedMiB(statSync(historyFile).size, command);
  const at = need - young, below = at - 1;
  assert.deepEqual([heapLimitMiB(below), heapLimitMiB(at)], [need - 1, need], command + ": limits one MiB below and at the line");
  return { need, below: ["--max-old-space-size=" + below], at: ["--max-old-space-size=" + at] };
}

test("a session-signed write and a rotation-batch write: refused one MiB below the line with nothing written, and run at it", async () => {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-guard-all-")));
  const { historyFile } = await baseHistory(join(root, "h"), 1 * MiB, { now });
  const dir = join(root, "h"), keys = join(root, "keys");
  mkdirSync(keys);
  const key = join(keys, "s-heap.key.json");
  assert.equal(run([], ["agent", "create", "bot-heap", "--history", historyFile]).code, 0);
  const admitted = run([], ["session", "admit", "s-heap", "--agent", "bot-heap", "--epoch", "1", "--key", "k-heap", "--expires", "+1d", "--new-key", key, "--history", historyFile]);
  assert.equal(admitted.code, 0, admitted.text);
  // An unmeasured write's need is never below a measured route's (SPEC-HEAP-SELF-RAISE-05 R38).
  for (const route of ["owner rotate-key", "witness add", "owner recover", "revoke"]) assert.ok(ownerWriteHeapNeedMiB(statSync(historyFile).size, "authorize") >= ownerWriteHeapNeedMiB(statSync(historyFile).size, route), route);

  // authorize --record-refusal: the DENY is recorded as a session-signed event.
  const refusal = ["authorize", "--actor", "bot-heap", "--action", "read", "--resource", "doc:heap", "--record-refusal", "--session", "s-heap", "--session-key", key, "--history", historyFile];
  let e = edges(historyFile, "authorize");
  let before = listing(dir), events = lines(historyFile);
  const refused = run(e.below, refusal);
  assert.equal(refused.value?.error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", refused.text);
  assert.match(refused.value.error.message, new RegExp("recording the refusal \\(a session-signed write\\) needs about " + e.need + " MiB of JavaScript heap \\(this command was not measured itself: [^)]*\\) and this process allows " + (e.need - 1) + " MiB\\. IronTrellis did not raise the limit itself: the heap limit was set with --max-old-space-size \\(in NODE_OPTIONS or on the node command line\\), and your setting is kept\\. Nothing was written\\. Run again with NODE_OPTIONS=--max-old-space-size=\\d+"));
  assert.deepEqual(listing(dir), before, "authorize --record-refusal refused: the history and every side file are unchanged");
  const decided = run(e.below, refusal.filter((a) => a !== "--record-refusal" && a !== "--session" && a !== "s-heap" && a !== "--session-key" && a !== key));
  assert.equal(decided.value?.decision, "DENY", "a plain decision reads only and keeps no guard: " + decided.text);
  assert.deepEqual(listing(dir), before);
  const recorded = run(e.at, refusal);
  assert.equal(recorded.value?.decision, "DENY", recorded.text);
  assert.equal(lines(historyFile), events + 1, "at the line the refusal is recorded");

  // quarantine rotation-batch: writes its marker after a whole-history open.
  writeFileSync(historyFile + ".rotation.pending.json", "{}", { mode: 0o600 }); // without a record, a history that verifies is not marked (SR-8)
  e = edges(historyFile, "quarantine rotation-batch");
  before = listing(dir);
  const fenced = run(e.below, ["quarantine", "rotation-batch", "--history", historyFile]);
  assert.equal(fenced.value?.error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", fenced.text);
  assert.match(fenced.value.error.message, new RegExp("the quarantine needs about " + e.need + " MiB"));
  assert.deepEqual(listing(dir), before, "quarantine refused: no marker, nothing changed");
  const quarantined = run(e.at, ["quarantine", "rotation-batch", "--history", historyFile]);
  assert.equal(quarantined.value?.status, "QUARANTINED", quarantined.text);
  assert.ok(existsSync(quarantined.value.marker));
});

test("inspect rotation-batch reads only: a full inspection of a quarantined, recorded rotation changes no file, and a heap below the line does not refuse it", async (t) => {
  const { openLocalOwner, RotationFault } = await import("../../core/src/owner.ts");
  const { setRotationFaultForTests } = await import("../../core/test/support/seams-live.mjs");
  approveHelperForTest(t); // MR-464: on Windows the rotation publishes through the f24 helper, approved for the test
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-inspect-")));
  const base = await baseHistory(join(root, "base"), 0, { now });
  const historyFile = copyFixture(join(root, "base"), join(root, "rot"));
  const witness = await startFakeWitness({ name: "f5-q-inspect", seed: 923 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain: base.domain, now, witness });
  const owner = openLocalOwner({ historyFile, domain: base.domain, ...OWNER, now, witness: policy });
  try {
    await owner.flush();
    setRotationFaultForTests("after-append");
    await assert.rejects(owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })), (error) => error instanceof RotationFault);
  } finally { setRotationFaultForTests(undefined); owner.close(); } // MR-302 (3): cleared even when refused before it fires
  assert.equal(run([], ["quarantine", "rotation-batch", "--history", historyFile]).value?.status, "QUARANTINED");
  const dir = join(root, "rot"), before = listing(dir);
  const below = edges(historyFile, "inspect rotation-batch").below;
  for (const node of [[], below]) {
    const inspected = run(node, ["inspect", "rotation-batch", "--history", historyFile]);
    assert.equal(inspected.value?.status, "COMPLETE_BATCH", inspected.text);
    assert.deepEqual(listing(dir), before, "inspect rotation-batch wrote nothing (" + (node.length ? "a heap below the line" : "Node's default heap") + ")");
  }
});
