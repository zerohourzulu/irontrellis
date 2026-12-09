// f21 round 4 (U4, MR-198(2)): the refusal bucket's locked take replaces the bucket file by rename while it holds the file
// open; Windows refuses to replace an open file (EPERM), so every take failed there and every hook refusal came back
// RATE_LIMITED (refusal-counts.ts takeRefusalTokenLocked). Two takes on a fresh history: both succeed, each leaves one
// token fewer, and nothing but the bucket is left beside the history. Runs on every platform.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, closeSync, mkdtempSync, openSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { takeRefusalTokenLocked, refusalBucketPathFor, refusalBucketStatus, refusalTokensAt } from "../src/refusal-counts.ts";

test("refusal bucket: two locked takes on a fresh history each take one token and leave only the bucket", () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "refusal-bucket-"))), history = join(dir, "h.jsonl");
  writeFileSync(history, "");
  const at = 1_800_000_000_000;
  assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, undefined, { eventId: "e1", position: 1 }), true, "the first take");
  const first = JSON.parse(readFileSync(refusalBucketPathFor(history), "utf8")).actors.actor;
  assert.deepEqual([first.tokens, first.refusalEventId], [5, "e1"]);
  const latest = { eventId: "e1", position: 1, evaluationTime: at };
  assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, latest, { eventId: "e2", position: 2 }), true, "the second take");
  const second = JSON.parse(readFileSync(refusalBucketPathFor(history), "utf8")).actors.actor;
  assert.deepEqual([second.tokens, second.refusalEventId], [4, "e2"]);
  assert.deepEqual(readdirSync(dir).sort(), ["h.jsonl", "h.jsonl.refusals.bucket"], "no temporary file left");
});

// ---------------------------------------------------------------- MR-351 rows 37 and 38 (the Windows branches)
const WIN = process.platform === "win32";
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function withUid(uid, fn) {
  const had = Object.hasOwn(process, "getuid"), saved = process.getuid;
  process.getuid = () => uid;
  try { return fn(); } finally { if (had) process.getuid = saved; else delete process.getuid; }
}
const fresh = () => { const dir = tracked(mkdtempSync(join(tmpdir(), "refusal-bucket-"))), history = join(dir, "h.jsonl"); writeFileSync(history, ""); return { dir, history, bucket: refusalBucketPathFor(history) }; };

test("MR-351 row 37: on Windows the bucket's synthetic mode and its owner are not held against it; elsewhere they refuse its custody", async () => {
  const { history, bucket } = fresh();
  const at = 1_800_000_000_000;
  assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, undefined, { eventId: "e1", position: 1 }), true, "setup: a take wrote the bucket");
  const latest = { eventId: "e1", position: 1, evaluationTime: at };
  // A bucket whose mode says group/other may read it (on a Windows host: the 0666 it reports for every writable file).
  chmodSync(bucket, 0o644);
  // Contrast: the POSIX rule refuses its custody, and a refused bucket has no tokens (every refusal is RATE_LIMITED).
  await asPlatform("linux", () => {
    assert.equal(refusalBucketStatus(history).state, "CUSTODY_REFUSED");
    assert.equal(refusalTokensAt(history, "actor", at, 6, latest, 1), 0);
  });
  await asPlatform("win32", () => {
    assert.equal(refusalBucketStatus(history).state, "PRESENT");
    assert.equal(refusalTokensAt(history, "actor", at, 6, latest, 1), 5, "the actor's own entry: one token taken");
  });
  // The owner: a private bucket, read by a process whose uid is not the file's.
  chmodSync(bucket, 0o600);
  const other = statSync(bucket).uid + 1;
  await asPlatform("linux", () => withUid(other, () => {
    assert.equal(refusalBucketStatus(history).state, "CUSTODY_REFUSED", "elsewhere another user's bucket is refused");
    assert.equal(refusalTokensAt(history, "actor", at, 6, latest, 1), 0);
  }));
  await asPlatform("win32", () => withUid(other, () => {
    assert.equal(refusalBucketStatus(history).state, "PRESENT");
    assert.equal(refusalTokensAt(history, "actor", at, 6, latest, 1), 5);
  }));
});

// Off Windows, Windows' rule is emulated for the bucket: a rename that would replace it fails EPERM while any descriptor
// opened on it is still open (node:fs replaced for the call; ESM named imports follow). On a Windows host nothing is
// replaced: the file system itself refuses.
const fsMutable = createRequire(import.meta.url)("node:fs");
async function windowsReplaceRule(bucket, fn) {
  if (WIN) return fn(new Set());
  const open = new Set(), saved = { openSync: fsMutable.openSync, closeSync: fsMutable.closeSync, renameSync: fsMutable.renameSync };
  fsMutable.openSync = function (p, ...rest) { const fd = saved.openSync.call(this, p, ...rest); if (p === bucket) open.add(fd); return fd; };
  fsMutable.closeSync = function (fd) { open.delete(fd); return saved.closeSync.call(this, fd); };
  fsMutable.renameSync = function (from, to) {
    if (to === bucket && open.size > 0) throw Object.assign(new Error(`EPERM: operation not permitted, rename '${from}' -> '${to}' (emulated: the target is open)`), { code: "EPERM" });
    return saved.renameSync.call(this, from, to);
  };
  syncBuiltinESMExports();
  try { return await fn(open); } finally { Object.assign(fsMutable, saved); syncBuiltinESMExports(); }
}

test("MR-351 row 38: on Windows the take closes its descriptor on the bucket before the rename replaces it; a bucket another handle holds is refused, and nothing is left beside it", async (t) => {
  const { dir, history, bucket } = fresh();
  const at = 1_800_000_000_000;
  const tokens = () => JSON.parse(readFileSync(bucket, "utf8")).actors.actor;
  await windowsReplaceRule(bucket, () => asPlatform("win32", () => {
    assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, undefined, { eventId: "e1", position: 1 }), true, "the first take (creates the bucket)");
    assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, { eventId: "e1", position: 1, evaluationTime: at }, { eventId: "e2", position: 2 }), true, "the second take (replaces an existing bucket)");
  }));
  assert.deepEqual([tokens().tokens, tokens().refusalEventId], [4, "e2"], "both takes landed");
  assert.deepEqual(readdirSync(dir).sort(), ["h.jsonl", "h.jsonl.refusals.bucket"], "no temporary file left");
  // Held: another handle has the bucket open. Guard first, natively: this Windows refuses to replace a file held open.
  if (WIN) {
    const probe = join(dir, "probe");
    writeFileSync(probe, "x"); writeFileSync(join(dir, "held"), "h");
    const held = openSync(join(dir, "held"), "r");
    let code = "replaced";
    try { renameSync(probe, join(dir, "held")); } catch (e) { code = e.code; } finally { closeSync(held); }
    for (const name of ["probe", "held"]) try { fsMutable.rmSync(join(dir, name), { force: true }); } catch { /* best effort */ }
    if (code === "replaced") { t.diagnostic("this Windows host replaces a file held open; the held-bucket arm is not run"); return; }
  }
  const before = readFileSync(bucket);
  await windowsReplaceRule(bucket, (open) => asPlatform("win32", () => {
    const fd = openSync(bucket, "r");
    if (!WIN) open.add(fd);
    try {
      assert.equal(takeRefusalTokenLocked(history, "actor", at, 6, { eventId: "e2", position: 2, evaluationTime: at }, { eventId: "e3", position: 3 }), false, "a bucket held open elsewhere: the take is refused");
    } finally { closeSync(fd); }
  }));
  assert.deepEqual(readFileSync(bucket), before, "the bucket is unchanged");
  assert.deepEqual(readdirSync(dir).sort(), ["h.jsonl", "h.jsonl.refusals.bucket"], "the refused take left no temporary file");
});
