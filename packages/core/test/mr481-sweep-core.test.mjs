// MR-481 item 6 (THE SWEEP, core): every site in packages/core/src where a failed look or read was taken as "absent",
// "empty" or "default" and fed an allow, a cap, a protection or a write (sweep-481-core.tsv). Each arm below is red at
// 4206473b and green with the strict read: only ENOENT (and ENOTDIR where said) is absent; any other error refuses,
// named, with the file and the code, before anything is written or allowed. Each has a contrast arm: the genuinely
// missing case still reads as absent. Temp folders only (never a real home).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { inputPathExists } = await import("../src/platform.ts");
const { dispositionLogPathFor } = await import("../src/dispositions.ts");
const counts = await import("../src/refusal-counts.ts");
const { drainRefusalSpool, refusalSpoolPathFor, REFUSAL_SPOOL_VERSION } = await import("../src/refusal-spool.ts");

/**
 * The fs stand-in (as MR-477/479/480): the named fs calls fail with \`code\` for the paths \`match\` accepts (existsSync
 * answers false there, what existsSync does with any error). No product seam: node:fs is patched and
 * syncBuiltinESMExports() carries it to the product's named imports. \`hits\` counts the refused calls.
 */
function standIn(t, { match, code, ops }) {
  const state = { hits: 0 };
  const saved = {};
  const fail = (name, p) => Object.assign(new Error(code + ": stand-in for a name that cannot be examined, " + name + " '" + String(p) + "'"), { code, errno: -1, syscall: name.replace(/Sync$/, ""), path: String(p) });
  for (const name of ops) {
    const real = fs[name];
    saved[name] = real;
    fs[name] = function (p, ...rest) {
      if (typeof p === "string" && match(resolve(p), name)) { state.hits += 1; if (name === "existsSync") return false; throw fail(name, p); }
      return real.call(this, p, ...rest);
    };
  }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, r] of Object.entries(saved)) fs[name] = r; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
const tempDir = (t) => {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const refusalOf = (fn) => { try { fn(); return undefined; } catch (error) { return error; } };
const refusalOfAsync = async (fn) => { try { await fn(); return undefined; } catch (error) { return error; } };

// ---------------------------------------------------------------- platform.ts inputPathExists (the CLI's "file or text" choice)
for (const code of ["EACCES", "EPERM", "ELOOP"]) {
  test("MR-481 platform.ts inputPathExists, " + code + ": a name that cannot be examined refuses, never reads as \"no file\"", (t) => {
    const dir = tempDir(t);
    const input = join(dir, "log-key.pem");
    fs.writeFileSync(input, "a trust anchor this account cannot examine\n", { mode: 0o600 });
    const st = standIn(t, { match: (p) => p === input, code, ops: ["statSync", "existsSync"] });
    let answer;
    const refusal = refusalOf(() => { answer = inputPathExists(input); });
    st.restore();
    assert.ok(st.hits > 0, "the stand-in was reached");
    assert.equal(answer, undefined, "no answer: 4206473b answered false (no file), so --log-key took the path itself as the key text");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, input + " cannot be examined (" + code + "); it was not read");
    assert.equal(refusal.detail?.path, input);
    assert.equal(refusal.detail?.cause, code);
  });
}
test("MR-481 platform.ts inputPathExists, contrast: a missing name (and one under a regular file) is absent; a file is there", (t) => {
  const dir = tempDir(t);
  const file = join(dir, "present.txt");
  fs.writeFileSync(file, "x\n", { mode: 0o600 });
  assert.equal(inputPathExists(join(dir, "missing.txt")), false, "ENOENT: absent");
  assert.equal(inputPathExists(join(file, "below")), false, "ENOTDIR: a component is not a folder, so nothing is there");
  assert.equal(inputPathExists(file), true, "a regular file is there");
});

// ---------------------------------------------------------------- dispositions.ts dispositionLogPathFor (where the log is written and read)
for (const code of ["EIO", "ENOSPC"]) {
  test("MR-481 dispositions.ts defaultWritable, " + code + ": a failed probe refuses, never moves the log to the per-user folder", (t) => {
    const dir = tempDir(t), userDir = join(dir, "per-user");
    const historyPath = join(dir, "history.jsonl");
    fs.writeFileSync(historyPath + ".dispositions.jsonl", "", { mode: 0o600 }); // a log beside the history already
    const st = standIn(t, { match: (p) => p.startsWith(join(dir, ".irontrellis-write-probe-")), code, ops: ["openSync"] });
    let path;
    const refusal = refusalOf(() => { path = dispositionLogPathFor(historyPath, { historyId: "0xabc", userDir }); });
    st.restore();
    assert.ok(st.hits > 0, "the probe was refused by the stand-in");
    assert.equal(path, undefined, "no path: 4206473b answered the per-user log " + join(userDir, "abc.jsonl") + ", leaving the log beside the history unread");
    assert.equal(refusal?.code, "DISPOSITION_LOG_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, "cannot tell whether the history's folder " + dir + " is writable (" + code + "); give --disposition-log PATH. Nothing was done");
    assert.equal(fs.existsSync(userDir), false, "nothing was made in the per-user folder");
  });
}
test("MR-481 dispositions.ts defaultWritable, contrast: a folder this account may not write in (EACCES) still goes per-user; a writable one keeps the log beside", (t) => {
  const dir = tempDir(t), userDir = join(dir, "per-user");
  const historyPath = join(dir, "history.jsonl");
  assert.equal(dispositionLogPathFor(historyPath, { historyId: "0xabc", userDir }), historyPath + ".dispositions.jsonl", "writable: beside the history");
  const st = standIn(t, { match: (p) => p.startsWith(join(dir, ".irontrellis-write-probe-")), code: "EACCES", ops: ["openSync"] });
  const path = dispositionLogPathFor(historyPath, { historyId: "0xabc", userDir });
  st.restore();
  assert.ok(st.hits > 0, "the probe was refused by the stand-in");
  // The per-user log's spelling is the product's own (`${userDir}/<id>.jsonl`, unchanged since before batch 7); r13 itrunner showed
  // join()'s backslash differs from it on Windows (both name the same file there).
  assert.equal(path, `${userDir}/abc.jsonl`, "EACCES: not writable, so the per-user log");
});

// ---------------------------------------------------------------- refusal-counts.ts flushRateCounts (the pending file's byte bound; the held claims)
const noWrites = { recordRateCount: async () => { throw new Error("no write expected: deadlineMs 0"); } };
const mockAccess = { locked: (critical) => critical(), counted: () => false };
const pendingSetup = (t) => {
  const dir = tempDir(t), h = join(dir, "history.jsonl");
  const pending = counts.rateCountPendingPathFor(h);
  fs.writeFileSync(pending, "", { mode: 0o600 });
  counts.noteRateLimited(h, "bea", Date.now());
  return { dir, h, pending };
};
test("MR-481 refusal-counts.ts fileSize, EIO: the pending file's byte bound is never skipped because its size could not be looked at", async (t) => {
  const { h, pending } = pendingSetup(t);
  const before = fs.readFileSync(pending);
  const st = standIn(t, { match: (p) => p === pending, code: "EIO", ops: ["statSync"] });
  const refusal = await refusalOfAsync(() => counts.flushRateCounts(h, "bea", noWrites, mockAccess, { deadlineMs: 0 }));
  st.restore();
  assert.ok(st.hits > 0, "the size look was refused by the stand-in");
  assert.deepEqual(fs.readFileSync(pending), before, "nothing appended: 4206473b took the size as 0 and appended past the bound unchecked");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.message, "the rate-limit count file " + pending + " cannot be examined (EIO); nothing was appended to it: check it, then flush again");
  assert.equal(counts.runningRateCount(h, "bea"), 1, "the batch is held for a later flush, not lost");
});
test("MR-481 refusal-counts.ts held claims, EACCES: a folder whose claims cannot be listed refuses before the pending file is rewritten", async (t) => {
  const { dir, h, pending } = pendingSetup(t);
  const before = fs.readFileSync(pending);
  const st = standIn(t, { match: (p) => p === dir, code: "EACCES", ops: ["readdirSync"] });
  const refusal = await refusalOfAsync(() => counts.flushRateCounts(h, "bea", noWrites, mockAccess, { deadlineMs: 0 }));
  st.restore();
  assert.ok(st.hits > 0, "the listing was refused by the stand-in");
  assert.deepEqual(fs.readFileSync(pending), before, "nothing appended or rewritten: 4206473b read the held claims as none");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.message, "the folder of the rate-limit count file " + pending + " cannot be listed (EACCES); it was left as it is, and nothing was replaced or removed: check it, then flush again");
  assert.equal(counts.runningRateCount(h, "bea"), 1, "the batch is held for a later flush, not lost");
});
test("MR-481 refusal-counts.ts, contrast: a pending file that is simply not there is empty, and the batch is appended", async (t) => {
  const dir = tempDir(t), h = join(dir, "history.jsonl");
  const pending = counts.rateCountPendingPathFor(h);
  counts.noteRateLimited(h, "bea", Date.now());
  const out = await counts.flushRateCounts(h, "bea", noWrites, mockAccess, { deadlineMs: 0 });
  assert.deepEqual(out.written, [], "nothing signed (deadline 0)");
  assert.equal(fs.readFileSync(pending, "utf8").split("\n").filter(Boolean).length, 1, "ENOENT: no file, so size 0 and no claims; the batch was appended");
  assert.equal(counts.runningRateCount(h, "bea"), 0, "the batch left memory: it is durable");
});

// ---------------------------------------------------------------- refusal-spool.ts drainRefusalSpool (a claimed spool that cannot be read)
const spoolLine = (actorId) => JSON.stringify({ version: REFUSAL_SPOOL_VERSION, refusalId: "rf-1", attemptedAt: 1, request: { actorId, action: "x" } }) + "\n";
const unexpectedWrites = { recordRefusal: async () => { throw new Error("no write expected"); } };
for (const code of ["EACCES", "EIO"]) {
  test("MR-481 refusal-spool.ts drainRefusalSpool, " + code + ": a claimed spool that cannot be read is put back and refuses, never drained as empty", async (t) => {
    const dir = tempDir(t), h = join(dir, "history.jsonl");
    const spool = refusalSpoolPathFor(h);
    fs.writeFileSync(spool, spoolLine("bea"), { mode: 0o600 });
    const before = fs.readFileSync(spool);
    const st = standIn(t, { match: (p) => p.startsWith(spool + ".") && p.endsWith(".draining"), code, ops: ["openSync", "readFileSync"] });
    let outcomes;
    const refusal = await refusalOfAsync(async () => { outcomes = await drainRefusalSpool(h, unexpectedWrites, "bea", () => 2, () => false); });
    st.restore();
    assert.ok(st.hits > 0, "the read of the claimed spool was refused by the stand-in");
    assert.equal(outcomes, undefined, "no outcomes: 4206473b answered [] and left the entries under a .draining name no drain reads");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, "the refusal spool " + spool + " cannot be read (" + code + "); it was put back, and nothing was drained");
    assert.deepEqual(fs.readFileSync(spool), before, "the spool is back under its name, as it was");
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.endsWith(".draining")), [], "no claimed name is left behind");
  });
}
test("MR-481 refusal-spool.ts drainRefusalSpool, contrast: no spool is nothing to drain", async (t) => {
  const dir = tempDir(t), h = join(dir, "history.jsonl");
  assert.deepEqual(await drainRefusalSpool(h, unexpectedWrites, "bea", () => 2, () => false), [], "ENOENT: nothing to drain");
  assert.deepEqual(fs.readdirSync(dir), [], "nothing was made");
});

// UNFINISHED(U-0027): Reclaim a refusal spool left by a drain that stopped, and name an operator-records cache that doctor cannot update (docs/records/UNFINISHED.md).
