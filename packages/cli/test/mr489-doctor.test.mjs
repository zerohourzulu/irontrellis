// MR-489 (Astra at 48a05d7a), doctor. Item 1: hookCustodyInventory judges the SHARED table of key records (core/test/helpers/
// key-record-table.mjs) as the hook does (hooks/test/mr489-custody-validate.test.mjs), and never shows a private file's value whole.
// Item 2: custodyPathCheck on a missing leaf checks CREATE permission in the deepest existing folder (a sticky 1777 folder still lets
// others create an unused name: WARN), and a symbolic link on the way is UNCERTAIN, never fine. POSIX. Red at 48a05d7a.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const core = await import("@ramex-labs/irontrellis");
const doctor = await import("../dist/doctor.js");
const { keyRecordTable, rowFile, LEAK } = await import("../../core/test/helpers/key-record-table.mjs");
const POSIX = process.platform === "win32" && "POSIX owners and modes (Windows: later list)";

function folder(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr489-doctor-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

for (const row of keyRecordTable(core)) {
  test(`MR-489 item 1, the shared table (doctor): ${row.name}: ${row.valid ? "valid" : "INVALID: the inventory is incomplete"}`, { skip: POSIX }, (t) => {
    const dir = folder(t), history = join(dir, "h.jsonl");
    fs.writeFileSync(rowFile(history, row), JSON.stringify(row.record) + "\n", { mode: 0o600 });
    const inv = doctor.hookCustodyInventory(history, {});
    if (row.valid) assert.equal(inv.incomplete, undefined, "valid: " + inv.incomplete);
    else {
      assert.ok(inv.incomplete !== undefined, "invalid: the inventory is incomplete (48a05d7a: " + JSON.stringify(inv) + ")");
      assert.ok(!inv.incomplete.includes(LEAK), "the private file's value is never shown whole: " + inv.incomplete.slice(0, 300));
    }
  });
}

test("MR-489 item 2: a missing signer path in a STICKY 1777 folder: others can still create it there: WARN (CUSTODY_PATH_WRITABLE)", { skip: POSIX }, (t) => {
  const dir = folder(t), sticky = join(dir, "shared");
  fs.mkdirSync(sticky); fs.chmodSync(sticky, 0o1777);
  const check = doctor.custodyPathCheck(join(sticky, "agent.sock"));
  assert.equal(check?.kind, "weak", "48a05d7a: " + JSON.stringify(check));
  assert.match(check.why, /does not exist yet, and .*shared is writable by group or others \(mode 01777\), so another account could create it/);
});

test("MR-489 item 2: a missing signer path under a SYMLINKED folder is UNCERTAIN, never fine", { skip: POSIX }, (t) => {
  const dir = folder(t), real = join(dir, "real"), link = join(dir, "link");
  fs.mkdirSync(real, { mode: 0o700 }); fs.symlinkSync(real, link);
  const check = doctor.custodyPathCheck(join(link, "sockets", "agent.sock"));
  assert.equal(check?.kind, "uncertain", "48a05d7a: " + JSON.stringify(check));
  assert.match(check.why, /symbolic link/);
});

test("MR-489 item 2: an existing signer path reached through a symlinked folder, and a leaf that is itself a link, are UNCERTAIN", { skip: POSIX }, (t) => {
  const dir = folder(t), real = join(dir, "real"), link = join(dir, "link");
  fs.mkdirSync(real, { mode: 0o700 }); fs.symlinkSync(real, link);
  fs.writeFileSync(join(real, "token"), "x\n", { mode: 0o600 });
  assert.equal(doctor.custodyPathCheck(join(link, "token"))?.kind, "uncertain", "through a link");
  fs.symlinkSync(join(real, "token"), join(dir, "token-link"));
  assert.equal(doctor.custodyPathCheck(join(dir, "token-link"))?.kind, "uncertain", "the leaf a link");
});

test("MR-489 item 2 controls: a missing path in a private folder, and a private file, are fine", { skip: POSIX }, (t) => {
  const dir = folder(t);
  assert.equal(doctor.custodyPathWeakness(join(dir, "agent.sock")), undefined);
  fs.writeFileSync(join(dir, "token"), "x\n", { mode: 0o600 });
  assert.equal(doctor.custodyPathWeakness(join(dir, "token")), undefined);
});
// UNFINISHED(U-0029): Check custody paths in doctor on Windows (docs/records/UNFINISHED.md).
