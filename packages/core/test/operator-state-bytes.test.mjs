// The operator state is limited to 64 KiB in bytes. It was trimmed by its count of characters, so with letters outside ASCII
// (a home folder such as /Users/José, a folder name in Japanese) it could be written larger than the reader takes: from then
// on no refusal was recorded and no briefing could be marked as read.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const records = await import("../src/operator-records.ts");

const today = new Date().toISOString().slice(0, 10), now = Date.now();
/** 200 histories (h199 used last) and today's refusal counts for 80 histories whose paths hold `letter` (600 bytes each). */
const state = (letter) => {
  const cache = records.emptyCache();
  for (let i = 0; i < 200; i += 1) cache.histories["h" + i] = { lastBuild: now - (200 - i) * 1000, sessions: { ["session:" + i]: now - (200 - i) * 1000 } };
  cache.refusals[today] = {};
  for (let i = 0; i < 80; i += 1) cache.refusals[today]["/home/" + letter.repeat(600 / Buffer.byteLength(letter)) + "/" + i + "/history.jsonl"] = { count: i + 1, overflow: 0, codes: {} };
  return cache;
};
function home(t) {
  const dir = join(fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-state-bytes-")))), "home");
  t.after(() => fs.rmSync(join(dir, ".."), { recursive: true, force: true }));
  fs.mkdirSync(dir, { mode: 0o700 });
  return dir;
}
/** The state reads back, within its limit, with today's counts whole and the histories used last. */
function kept(at, letter) {
  const back = records.readCache(at), size = fs.statSync(records.cachePath(at)).size;
  assert.equal(records.cacheWriteRefusal(back), undefined);
  assert.ok(size <= records.CACHE_LIMIT, size + " bytes");
  assert.deepEqual(back.refusals, state(letter).refusals, "today's counts");
  assert.ok("h199" in back.histories, "the history used last");
  return back;
}

for (const letter of ["a", "é", "予", "🪙"]) test("the operator state is trimmed by bytes: 200 histories and 80 paths of 600 bytes of " + letter, (t) => {
  const at = home(t);
  assert.equal(records.writeCache(at, state(letter)), true);
  kept(at, letter);
});

test("a state that an earlier build wrote larger than 64 KiB is read whole, and the next write trims it", (t) => {
  const at = home(t), old = state("予");
  for (let i = 0; i < 100; i += 1) delete old.histories["h" + i];
  const text = JSON.stringify(old);
  assert.ok(text.length <= records.CACHE_LIMIT && Buffer.byteLength(text) > 64 * 1024 - 20_000, "premise: within the limit in characters");
  old.histories.h100.sessions["予".repeat(9000)] = 1; // over the limit in bytes, still under it in characters
  fs.writeFileSync(records.cachePath(at), JSON.stringify(old), { mode: 0o600 });
  assert.ok(JSON.stringify(old).length <= records.CACHE_LIMIT && fs.statSync(records.cachePath(at)).size > records.CACHE_LIMIT, "premise");
  const read = records.readCache(at);
  assert.equal(records.cacheWriteRefusal(read), undefined);
  assert.equal(Object.keys(read.histories).length, 100, "nothing is dropped by the read");
  read.acks[today] = { h199: 1 };
  assert.equal(records.writeCache(at, read), true);
  assert.deepEqual(kept(at, "予").acks, { [today]: { h199: 1 } });
});

test("a state larger than an earlier build could write is still not read, and never replaced", (t) => {
  const at = home(t), path = records.cachePath(at);
  fs.writeFileSync(path, JSON.stringify({ ...records.emptyCache(), filler: "x".repeat(3 * records.CACHE_LIMIT) }), { mode: 0o600 });
  const before = fs.readFileSync(path, "utf8"), read = records.readCache(at);
  assert.match(records.cacheWriteRefusal(read), /it is larger than 196608 bytes/);
  assert.equal(records.writeCache(at, read), false);
  assert.equal(fs.readFileSync(path, "utf8"), before);
});
