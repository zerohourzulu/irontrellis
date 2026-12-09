// DESIGN-06 finding 5, control C1 (PLAN-F5-01): the SDK twin (support/f5-twin.mjs) is deterministic, so its history, pin,
// witness log entries and JSON reply can be compared byte for byte across trees (the receipts run it on e0b6a46e and on this
// tree at 1 MiB and 10 MiB). The pin's pinnedAt is the store's wall clock, the one field the twin does not fix.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { runF5Twin } from "./support/f5-twin.mjs";
import { MiB } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const freePort = () => new Promise((resolve, reject) => {
  const server = createServer();
  server.once("error", reject);
  server.listen(0, "127.0.0.1", () => { const { port } = server.address(); server.close(() => resolve(port)); });
});
const withoutPinnedAt = pin => pin.toString().replace(/"pinnedAt":\d+/, '"pinnedAt":0');

test("C1: two runs of the twin give the same history, pin, witness entries and reply, byte for byte", async () => {
  const dir = join(tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-twin-"))), "twin");
  const options = { dir, targetBytes: 1 * MiB, startTime: Date.now(), port: await freePort() };
  const first = await runF5Twin(options), second = await runF5Twin(options);
  assert.ok(first.history.length > MiB);
  assert.deepEqual(second.history, first.history);
  assert.equal(withoutPinnedAt(second.pin), withoutPinnedAt(first.pin));
  assert.equal(second.witnessEntries, first.witnessEntries);
  assert.equal(second.replyJson, first.replyJson);
  assert.deepEqual(first.history.subarray(0, first.original.length), first.original, "the original prefix is kept");
});
