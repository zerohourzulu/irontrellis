// The rule for rows whose time budget the machine can take (helpers/machine-time.mjs), checked on itself.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { closeSync, fsyncSync, mkdtempSync, openSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inWords, measured, stallOf, watchDisk } from "./helpers/machine-time.mjs";
import { tracked } from "./support/tmp.mjs";

const fake = () => { const said = []; return { said, name: "a row", diagnostic: (line) => { said.push(line); }, after: () => { throw new Error("the row's cleanup must not wait for the end of the test"); } }; };

test("a row that passes runs once, and its cleanup runs in the order it was given", async () => {
  const t = fake(), order = [];
  assert.equal(await measured(t, async (own, m) => { own.after(() => { order.push("first"); }); own.after(async () => { order.push("second"); }); m.invalidIf(() => "never asked"); order.push("row " + m.run); return 7; }), 7);
  assert.deepEqual(order, ["row 1", "first", "second"]);
  assert.deepEqual(t.said, []);
});

test("a failure the rule gives no reason for is thrown as it is, and the row is not repeated", async () => {
  const t = fake(), finding = new Error("a real finding");
  let runs = 0;
  await assert.rejects(measured(t, async (_t, m) => { runs += 1; m.invalidIf(() => undefined); throw finding; }), (e) => e === finding);
  await assert.rejects(measured(t, async () => { runs += 1; throw finding; }), (e) => e === finding, "a row without a rule");
  assert.equal(runs, 2);
  assert.deepEqual(t.said, []);
});

test("an invalid measurement is repeated once after its own cleanup; a real failure in the second run stays one", async () => {
  const t = fake(), order = [], finding = new Error("a real finding");
  await measured(t, async (own, m) => { own.after(() => { order.push("cleanup " + m.run); }); m.invalidIf(() => "the disk took it"); order.push("row " + m.run); if (m.run === 1) throw new Error("late"); });
  assert.deepEqual(order, ["row 1", "cleanup 1", "row 2", "cleanup 2"]);
  assert.match(t.said.join("\n"), /^INVALID MEASUREMENT, run 1: the disk took it\. The row said: late$/);
  await assert.rejects(measured(fake(), async (_t, m) => { m.invalidIf(() => m.run === 1 ? "the disk took it" : undefined); throw finding; }), (e) => e === finding);
});

test("two invalid measurements fail the row by that name and never pass it", async () => {
  let runs = 0;
  await assert.rejects(measured(fake(), async (_t, m) => { runs += 1; m.invalidIf(() => "reason " + m.run); throw new Error("late"); }),
    (e) => e.code === "ERR_ASSERTION" && e.message === "INVALID MEASUREMENT, twice (never a pass): the disk time explains both; compare the calls before blaming the machine: reason 1; then reason 2");
  assert.equal(runs, 2);
});

test("a cleanup that fails is reported when the row passed, and does not hide the row's own failure", async () => {
  const late = new Error("cleanup"), finding = new Error("a real finding");
  await assert.rejects(measured(fake(), async (own) => { own.after(() => { throw late; }); }), (e) => e === late);
  await assert.rejects(measured(fake(), async (own) => { own.after(() => { throw late; }); throw finding; }), (e) => e === finding);
});

test("a stall is only the disk time beyond the normal one, and none when there were more calls than normal", () => {
  const normal = { calls: 10, ms: 50 };
  assert.equal(stallOf({ count: 10, ms: 1_050 }, normal), 1_000);
  assert.equal(stallOf({ count: 10, ms: 50 }, normal), 0);
  assert.equal(stallOf({ count: 3, ms: 20 }, normal), 0);
  assert.equal(stallOf({ count: 11, ms: 1_050 }, normal), 0, "one call more is the product's work");
});

test("the disk watch counts each synchronous call once, by its time inside the window, and leaves node:fs as it was", () => {
  const before = fs.fsyncSync, path = join(tracked(mkdtempSync(join(tmpdir(), "irontrellis-machine-time-"))), "file");
  const disk = watchDisk();
  let seen, none;
  try {
    const from = performance.now(), fd = openSync(path, "w");
    try { writeSync(fd, "x"); fsyncSync(fd); } finally { closeSync(fd); }
    seen = disk.between(from, performance.now());
    none = disk.between(from - 2, from - 1);
  } finally { disk.stop(); }
  assert.equal(seen.count, 3, "open, write and sync, through the named imports too");
  assert.ok(seen.ms >= seen.longest.ms && seen.longest.ms > 0);
  assert.deepEqual(none, { count: 0, ms: 0, longest: { name: undefined, ms: 0 } });
  assert.match(inWords(seen), /^3 disk calls took \d+ ms, the longest (open|write|fsync)Sync \d+ ms$/);
  assert.equal(fs.fsyncSync, before);
});
