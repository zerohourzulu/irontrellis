// MR-280, MR-281 (B2, SPEC-F26B-03): Windows file ids. The helper's packing check (mirrored here) on the measured ReFS rows,
// its contrasts, the helper text's own constants, and the in-process rule per filesystem fact.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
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
test("B2 in-process rule (MR-281 1, a partial narrowing for ReFS and Dev Drive: id forms, not file systems): NTFS ids accepted; ReFS and Dev Drive ids refused; unknown volumes accept tags below 8; not Windows always", () => {
  const t = (tag) => (BigInt(tag) << 60n) | 0x1234n;
  assert.equal(platform.windowsInoExact(9n, t(9), "linux"), true, "not Windows");
  // P14: on NTFS the top 4 bits are the top of the MFT sequence number; a record reused 4,096 times gives tag 1 (measured: 17 of
  // 300 new files on the Windows test machine's NTFS volume). An unknown volume accepts tags 0 to 7 and refuses 8 and up.
  for (const tag of [0, 1, 2, 3, 4, 5, 6, 7]) assert.equal(platform.windowsInoExact(101n, t(tag), "win32"), true, "unknown volume, tag " + tag + ": accepted (an NTFS id, sequence below 0x8000)");
  for (const tag of [8, 9, 15]) assert.equal(platform.windowsInoExact(101n, t(tag), "win32"), false, "unknown volume, tag " + tag + ": refused");
  assert.equal(platform.windowsInoExact(101n, 0x14ed0000000d4972n, "win32"), true, "a measured NTFS id with sequence 0x14ed on an unknown volume");
  platform.noteWindowsIdVerdict("102", "1", { vol64: "77", tagged: false, check: 0 });
  for (const tag of [0, 3, 9, 15]) assert.equal(platform.windowsInoExact(102n, t(tag), "win32"), true, "NTFS volume, tag " + tag + ": the high bits are the MFT sequence");
  platform.noteWindowsIdVerdict("103", "1", { vol64: "88", tagged: true, check: 0 });
  for (const tag of [0, 2, 3, 5, 7, 8]) assert.equal(platform.windowsInoExact(103n, t(tag), "win32"), false, "ReFS or Dev Drive volume, tag " + tag + ": refused in-process");
  assert.equal(platform.windowsInoExact(103n, 1n, "win32"), false, "even the object the helper judged exact: only the helper decides there");
  platform.noteWindowsIdVerdict("102", "2", { vol64: "99", tagged: true, check: 0 });
  assert.equal(platform.windowsInoExact(102n, t(9), "win32"), false, "a dev seen tagged once counts as tagged");
  assert.equal(platform.windowsIdVerdict("103", "1")?.vol64, "88", "the verdict is kept for the checked object");
  assert.equal(platform.windowsIdVerdict("103", "2"), undefined, "and not for another object on the volume");
  assert.equal(platform.sameFileIdentity({ dev: 103n, ino: t(4) }, { dev: 103n, ino: t(4) }, "win32"), false, "same pair on ReFS: a different file");
  assert.equal(platform.sameFileIdentity({ dev: 104n, ino: t(0) }, { dev: 104n, ino: t(0) }, "win32"), true, "same pair, NTFS id, unknown volume");
});

test("B2 contrast (mutants): the earlier rule (measured ReFS tags 3 to 7 accepted on a tagged volume) and the P10 rule (unknown volumes tag 0 only) each fail this table", () => {
  const text = fs.readFileSync(new URL("../src/platform.ts", import.meta.url), "utf8");
  const m = /export function windowsInoExact\(dev: bigint, ino: bigint, platform: string = process\.platform\): boolean \{\n([\s\S]*?)\n\}\n/.exec(text);
  assert.ok(m, "the rule's source");
  const build = (body) => new Function("verdicts", "forms", "TAGS", "return (dev, ino, platform) => {\n" + body.replaceAll("windowsIdVerdicts", "verdicts").replaceAll("windowsDevForms", "forms").replaceAll("WINDOWS_EXACT_ID_TAGS", "TAGS") + "\n};");
  const table = (fn) => { const v = new Map(), f = new Map([["103", "tagged"], ["102", "ntfs"]]); const r = fn(v, f, [3, 4, 5, 6, 7]); const t = (tag) => (BigInt(tag) << 60n) | 0x1234n;
    return [r(103n, t(5), "win32"), r(101n, t(1), "win32"), r(101n, t(8), "win32"), r(102n, t(9), "win32"), r(101n, t(0), "win32")]; };
  assert.deepEqual(table(build(m[1])), [false, true, false, true, true], "the rule as shipped");
  const before = m[1].replace('if (form === "tagged") return false;', 'if (form === "tagged") return WINDOWS_EXACT_ID_TAGS.includes(tag);');
  assert.notEqual(before, m[1], "the first mutant changes the source");
  assert.deepEqual(table(build(before)), [true, true, false, true, true], "the earlier rule accepts the ReFS id on a tagged volume that this table refuses");
  const zeroOnly = m[1].replace("return tag < 8;", "return tag === 0;");
  assert.notEqual(zeroOnly, m[1], "the second mutant changes the source");
  assert.deepEqual(table(build(zeroOnly)), [false, false, false, true, true], "the P10 rule refuses an NTFS id whose MFT record was reused 4,096 times");
});

test("B2: every in-process consumer reaches the Windows id rule only through windowsInoExact or sameFileIdentity (no second copy of the tag logic)", () => {
  const root = new URL("../../", import.meta.url);
  const files = [];
  const walk = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = new URL(e.name + (e.isDirectory() ? "/" : ""), dir); if (e.isDirectory()) { if (!["node_modules", "dist", "test"].includes(e.name)) walk(p); } else if (/\.(ts|mts|mjs|js|cjs)$/.test(e.name) && !/\.d\.ts$/.test(e.name)) files.push(p); } };
  for (const pkg of fs.readdirSync(root)) { const s = new URL(pkg + "/src/", root); if (fs.existsSync(s)) walk(s); }
  const rel = (u) => u.pathname.slice(root.pathname.length);
  const consumers = files.filter((u) => /\b(windowsInoExact|sameFileIdentity)\(/.test(fs.readFileSync(u, "utf8"))).map(rel).sort();
  const secondCopy = files.filter((u) => !rel(u).endsWith("core/src/platform.ts") && /WINDOWS_EXACT_ID_TAGS|>>\s*60n/.test(fs.readFileSync(u, "utf8"))).map(rel);
  assert.deepEqual(secondCopy, [], "no consumer decides on the tag itself");
  assert.deepEqual(consumers, [
    "core/src/adapters/packet-executor.ts", "core/src/custody/profile.ts", "core/src/dispositions.ts", "core/src/entity-runtime.ts", "core/src/operator-records.ts",
    "core/src/platform.ts", "core/src/rotation-pending.ts", "core/src/windows-rotation.ts", "core/src/witness-state-lock.ts", "core/src/witness-state.ts", "mcp-evidence/src/config.ts", "mcp-gateway/src/access-policy.ts",
    "mcp-gateway/src/data.ts", "mcp-gateway/src/operations-lease.ts",
  ], "the consumers this rule covers (a new one is named here)");
});
