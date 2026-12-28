// The operator records on Windows after a writer was killed inside a line, on any host: the platform is forced through the test
// seams and a file in this test's folder stands in for the account's record file. No Windows machine is needed or meant.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setWindowsRotationSeamsForTests } from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const records = await import("../src/operator-records.ts");
const rotation = await import("../src/windows-rotation.ts");
const SID = "S-1-5-21-1-2-3-1001";

/** A home whose state names `file` as this account's Windows record file, as a full brief leaves it; the platform is "win32". */
function windowsHome(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-oprecwin-"))));
  const home = join(dir, "home"), folder = join(dir, "records"), file = join(folder, SID + ".jsonl"), saved = process.env.IRONTRELLIS_TEST_F25;
  fs.mkdirSync(home, { mode: 0o700 }); fs.mkdirSync(folder); fs.writeFileSync(file, "");
  process.env.IRONTRELLIS_TEST_F25 = JSON.stringify({ platform: "win32", windowsSid: SID });
  t.after(() => {
    if (saved === undefined) delete process.env.IRONTRELLIS_TEST_F25; else process.env.IRONTRELLIS_TEST_F25 = saved;
    setWindowsRotationSeamsForTests(undefined);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const s = fs.statSync(file, { bigint: true });
  assert.equal(records.writeCache(home, { ...records.emptyCache(), windows: { sid: SID, name: "u", folder, file, ino: String(s.ino), dev: String(s.dev) } }), true, "premise");
  return { home, folder, file, s };
}
const lines = (file) => fs.readFileSync(file, "utf8").split("\n").filter((l) => l !== "").map((l) => { try { return JSON.parse(l).body.n; } catch { return "torn"; } });
const tear = (file) => fs.truncateSync(file, fs.statSync(file).size - 40); // the last writer was killed inside its write
/** fs.closeSync of a handle on `file` closes it, does `also` and then reports an error, once: the first handle that closes with more in the file than before. */
function closeFails(file, also, work) {
  const real = fs.closeSync, before = fs.statSync(file);
  let hits = 0;
  fs.closeSync = (fd) => {
    const s = fs.fstatSync(fd), mine = hits === 0 && s.ino === before.ino && s.size > before.size;
    real.call(fs, fd);
    if (mine) { hits += 1; also(); throw Object.assign(new Error("EIO: i/o error, close"), { code: "EIO" }); }
  };
  syncBuiltinESMExports();
  try { return work(); } finally { fs.closeSync = real; syncBuiltinESMExports(); assert.equal(hits, 1, "the failing close was reached"); }
}

test("Windows, the briefing's lines: a torn last line costs only itself; what is reported as recorded can be read", (t) => {
  const { home, file } = windowsHome(t), append = (n) => records.appendOperatorLine("briefing-acknowledged", {}, { n }, { home });
  assert.deepEqual([append(1).written, append(2).written], [true, true]);
  tear(file);
  assert.deepEqual([append(3).written, append(4).written], [true, true]);
  assert.deepEqual(lines(file), [1, "torn", 3, 4]);
});

test("Windows, the approval's and the refusal's lines: a torn last line costs only itself; an error at closing is not a lost line", (t) => {
  const { folder, file, s } = windowsHome(t);
  setWindowsRotationSeamsForTests({ records: folder });
  const read = { sid: SID, name: "u", machine: "m", computer: "c", folders: [], files: [{ name: SID + ".jsonl", ownerSid: SID, ownerName: "u", reparse: false, vol: s.dev.toString(), ino: s.ino.toString(), check: "0" }] };
  const append = (n) => rotation.appendOperatorRecord(read, "refused", { path: join(folder, "history.jsonl") }, { n });
  assert.deepEqual([append(1), append(2)], [true, true]);
  tear(file);
  assert.deepEqual([append(3), append(4)], [true, true]);
  assert.deepEqual(lines(file), [1, "torn", 3, 4]);
  assert.equal(closeFails(file, () => {}, () => append(5)), true, "an error at closing: the line is there");
  assert.deepEqual(lines(file), [1, "torn", 3, 4, 5]);
  const size = fs.statSync(file).size;
  assert.equal(closeFails(file, () => fs.truncateSync(file, size), () => append(6)), "unconfirmed", "the line was not found again: neither recorded nor not recorded");
});

test("a last byte that cannot be looked at counts as inside a line: readers skip an empty line, but not one joined to a torn one", (t) => {
  const { file } = windowsHome(t);
  assert.equal(rotation.endsInsideLineAt(file, 0), false);
  assert.equal(rotation.endsInsideLineAt(join(file, "none"), 5), true);
});

for (const forced of process.platform === "win32" ? [true] : [true, false]) {
  test(`an error at closing after the whole line was written: recorded when the line is there, otherwise not confirmed, which no text calls "not recorded" (${forced ? "Windows" : "this host"})`, (t) => {
    const w = windowsHome(t);
    if (!forced) delete process.env.IRONTRELLIS_TEST_F25;
    const append = (n) => records.appendOperatorLine("briefing-acknowledged", {}, { n }, { home: w.home });
    const first = append(1);
    assert.equal(first.written, true, String(first.cause));
    assert.equal(closeFails(first.file, () => {}, () => append(2)).written, true);
    assert.deepEqual(lines(first.file), [1, 2]);
    const size = fs.statSync(first.file).size;
    assert.deepEqual(closeFails(first.file, () => fs.truncateSync(first.file, size), () => append(3)), { written: false, cause: "NOT_CONFIRMED" });
    assert.deepEqual(lines(first.file), [1, 2]);
    assert.match(records.notRecordedSentence("NOT_CONFIRMED"), /^note: this refusal may be missing from the next operator's briefing \(the line was written, but closing its file failed, so it is not certain that it was kept\)\.$/);
  });
}
