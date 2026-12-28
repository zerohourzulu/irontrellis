// MR-308 (audit L3): an operator-record append that the OS completes only in part reports "not recorded" (false), and the
// partial line is closed so the NEXT record is still read whole (before the fix: both calls returned true, the reader found zero
// records and one malformed line).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";
import path from "node:path";
import { setWindowsRotationSeamsForTests } from "#test-seams";
import { appendOperatorRecord, readOperatorRecords } from "../src/windows-rotation.ts";

test("MR-308 L3: a short write is not success, and the next record survives", (t) => {
  const folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "it-l3-")));
  t.after(() => { setWindowsRotationSeamsForTests(undefined); fs.rmSync(folder, { recursive: true, force: true }); });
  const refused = [];
  setWindowsRotationSeamsForTests({ records: folder, onRecordRefused: (kind, reason) => refused.push(reason) });
  const sid = "S-1-5-21-1-2-3-1001";
  fs.writeFileSync(path.join(folder, sid + ".jsonl"), "");
  // MR-340: on Windows (MR-308 M3) an append needs the identity the helper read the owner on; the fixture gives the real file's
  // (Node's dev and ino, exact on NTFS: check "0"), so the identity check passes and the short write is what this test reaches.
  const s = fs.statSync(path.join(folder, sid + ".jsonl"), { bigint: true });
  const read = { sid, name: "u", machine: "m", computer: "c", folders: [], files: [{ name: sid + ".jsonl", ownerSid: sid, ownerName: "u", reparse: false, vol: s.dev.toString(), ino: s.ino.toString(), check: "0" }] };
  const scope = { path: path.join(folder, "history.jsonl") };
  const realWrite = fs.writeSync;
  let calls = 0;
  fs.writeSync = function (fd, buffer, ...rest) {
    calls += 1;
    if (calls === 1) { const b = typeof buffer === "string" ? Buffer.from(buffer) : buffer; return realWrite.call(fs, fd, b, 0, 8); } // the OS takes 8 bytes
    if (calls === 2) throw Object.assign(new Error("EIO: i/o error, write"), { code: "EIO" }); // and then fails
    return realWrite.call(fs, fd, buffer, ...rest);
  };
  syncBuiltinESMExports(); // the product imports node:fs as a namespace
  let first;
  try { first = appendOperatorRecord(read, "refused", scope, { n: 1 }); } finally { fs.writeSync = realWrite; syncBuiltinESMExports(); }
  assert.ok(!refused.includes("IDENTITY_UNPROVEN") && !refused.includes("NOT_OWN_FILE"), "the identity check passed: " + refused);
  assert.ok(calls >= 2, "the injected short write was reached: " + calls);
  assert.deepEqual(refused, ["PARTIAL_WRITE"], "the one refusal is the partial write");
  assert.equal(first, false, "a record written only in part is not recorded");
  assert.equal(appendOperatorRecord(read, "refused", scope, { n: 2 }), true);
  const got = readOperatorRecords(read, scope.path);
  assert.deepEqual(got.lines.map((l) => l.line.body.n), [2], "the next record is read whole");
  assert.equal(got.malformed, 1, "the partial line is one malformed line");
});
