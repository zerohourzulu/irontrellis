// MR-280, MR-281 (B2, SPEC-F26B-03): Windows file ids. The helper's packing check (mirrored here) on the measured ReFS rows,
// its contrasts, the helper text's own constants, and the in-process rule per filesystem fact.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import * as platform from "../dist/platform.js";

const rows = JSON.parse(fs.readFileSync(fileURLToPath(new URL("./fixtures/windows-id-packing-c1.json", import.meta.url)), "utf8")).rows;

test("B2 T-tag: every measured ReFS row (tags 3 to 7) is exact under the helper's rule", () => {
  assert.ok(rows.length >= 479);
  const tags = new Set();
  for (const r of rows) { assert.equal(platform.windowsIdPackingCheck(BigInt(r.index), BigInt(r.low), BigInt(r.high)), 0, JSON.stringify(r)); tags.add(Number(BigInt(r.index) >> 60n)); }
  assert.deepEqual([...tags].sort(), [3, 4, 5, 6, 7]);
});
test("B2 T-tag contrasts: a flipped bit, an unmeasured tag, a wrong NTFS id, a too-large entry", () => {
  const r = rows[rows.length - 1], index = BigInt(r.index), low = BigInt(r.low), high = BigInt(r.high);
  assert.equal(platform.windowsIdPackingCheck(index ^ 1n, low, high), 3, "a flipped bit of the 64-bit id");
  assert.equal(platform.windowsIdPackingCheck(index, low ^ 1n, high), 3, "a flipped bit of the entry");
  assert.equal(platform.windowsIdPackingCheck((8n << 60n) | 0x10000000n, 0n, 0x10000000n), 2, "hi >= 2^28 (tag 8, unmeasured) is not accepted");
  assert.equal(platform.windowsIdPackingCheck(42n, 42n, 0n), 0, "the NTFS form");
  assert.equal(platform.windowsIdPackingCheck(43n, 42n, 0n), 3, "the NTFS form, another id");
  assert.equal(platform.windowsIdPackingCheck((3n << 60n) | (1n << 48n) | 0x703n, 1n << 48n, 0x703n), 3, "an entry too large for its tag");
});
test("B2: the helper text carries the same rule (tags 3 to 7, the 60-bit body) and class 36", () => {
  const h = platform.WINDOWS_ROTATION_HELPER_TEXT;
  for (const s of ["$tg=3; while($tg -lt 16 -and ($fh -shr (4*$tg)) -ne 0){ $tg++ }", "if($tg -gt 7){ $xc=2 }", "(60-4*$tg)", "-shl 60", "if($ih[4] -ne 0){ Q 36 $ih[4] }", "if($ia[4] -ne 0){ Q 36 $ia[4] }", "if($id[4] -ne 0){ Q 36 $id[4] }",
    "if(-not $env:IRX_VOL64 -or $ih[5] -ne $env:IRX_VOL64){ Q 25 0 }", "if($ia[5] -ne $env:IRX_VOL64){ Q 21 0 }", "if($id[5] -ne $env:IRX_VOL64){ Q 25 0 }"]) assert.ok(h.includes(s), s);
  assert.ok(!h.includes("$hiZero"), "VolOk no longer refuses a non-zero high quadword");
  // MR-283: record-create gives the file to the process's own user (an elevated create would otherwise be Administrators').
  for (const s of ["'O:'+$u+'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)(A;;0x12019d;;;OW)'", "$h=$T::CreateFileW($env:IRX_RECORD,128,7,$sa,1,2097280,[IntPtr]::Zero)"]) assert.ok(h.includes(s), s);
  assert.ok(!/0x12019d;;;OW\)'[^\n]*FA;;;OW/.test(h), "the owner gets no full access");
  assert.deepEqual(platform.WINDOWS_EXACT_ID_TAGS, [3, 4, 5, 6, 7]);
});
test("B2 in-process rule (MR-281 1): by filesystem fact; unknown accepts tags below 8 only; not Windows always", () => {
  const t = (tag) => (BigInt(tag) << 60n) | 0x1234n;
  assert.equal(platform.windowsInoExact(9n, t(9), "linux"), true, "not Windows");
  assert.equal(platform.windowsInoExact(101n, t(7), "win32"), true, "unknown, tag 7");
  assert.equal(platform.windowsInoExact(101n, t(8), "win32"), false, "unknown, tag 8");
  assert.equal(platform.windowsInoExact(101n, t(0), "win32"), true, "unknown, an NTFS id");
  platform.noteWindowsIdVerdict("102", "1", { vol64: "77", tagged: false, check: 0 });
  assert.equal(platform.windowsInoExact(102n, t(9), "win32"), true, "NTFS: any id (the high bits are the MFT sequence)");
  platform.noteWindowsIdVerdict("103", "1", { vol64: "88", tagged: true, check: 0 });
  assert.equal(platform.windowsInoExact(103n, t(5), "win32"), true, "tagged, tag 5");
  assert.equal(platform.windowsInoExact(103n, t(2), "win32"), false, "tagged, tag 2");
  assert.equal(platform.windowsInoExact(103n, t(7), "win32"), true, "tagged, tag 7");
  assert.equal(platform.windowsInoExact(103n, t(8), "win32"), false, "tagged, tag 8");
  platform.noteWindowsIdVerdict("102", "2", { vol64: "99", tagged: true, check: 0 });
  assert.equal(platform.windowsInoExact(102n, t(9), "win32"), false, "a dev seen tagged once counts as tagged");
  assert.equal(platform.windowsIdVerdict("103", "1")?.vol64, "88", "the verdict is kept for the checked object");
  assert.equal(platform.windowsIdVerdict("103", "2"), undefined, "and not for another object on the volume");
  assert.equal(platform.sameFileIdentity({ dev: 103n, ino: t(8) }, { dev: 103n, ino: t(8) }, "win32"), false, "same pair, not exact: a different file");
  assert.equal(platform.sameFileIdentity({ dev: 103n, ino: t(4) }, { dev: 103n, ino: t(4) }, "win32"), true);
});
