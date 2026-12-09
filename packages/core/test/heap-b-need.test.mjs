// SPEC-HEAP-SELF-RAISE-05 core tests: T26 (the need function and its points against the sealed receipts), T25 (the peak
// estimate against the sealed runs), T24 (the rule clauses and the refusal's details) and T27 (the control-group reader).
// Children run with the live seams (--conditions=irontrellis-test) where a seam is needed; sizes come from sparse files.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { closeSync, copyFileSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync, ftruncateSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
const WIN_SKIP_CGROUP = process.platform === "win32" && "reads Linux cgroup files (/proc/self/cgroup)";

const DIST = fileURLToPath(new URL("../dist/mem-internal/", import.meta.url));
const SRC = fileURLToPath(new URL("../src/mem-internal/", import.meta.url));
const HS = pathToFileURL(join(DIST, "heap-start.js")).href;
const hs = await import(HS);
const receipts = JSON.parse(readFileSync(new URL("./fixtures/heap-need-receipts.json", import.meta.url), "utf8"));
const MiB = 2 ** 20;
const ROUTES = ["owner rotate-key", "witness add", "owner recover", "revoke", "irontrellis-mcp-ops revoke"];
const work = mkdtempSync(join(tmpdir(), "heap-b-need-"));
test.after(() => rmSync(work, { recursive: true, force: true }));
/** A sparse file of exactly `bytes` (only its size is read). */
const sized = (name, bytes) => { const p = join(work, name); const fd = openSync(p, "w"); ftruncateSync(fd, bytes); closeSync(fd); return p; };
const seg = (points, mib) => {
  let i = 0; while (i < points.length - 2 && mib > points[i + 1].historyBytes / MiB) i += 1;
  const a = points[i], b = points[i + 1], xa = a.historyBytes / MiB, xb = b.historyBytes / MiB, ya = a.oldSpaceMiB + 192, yb = b.oldSpaceMiB + 192;
  return mib === xb ? yb : mib === xa ? ya : ya + ((yb - ya) / (xb - xa)) * (mib - xa);
};
/** Runs a module script in a child with the live seams and the given seam variables; returns its JSON on stdout. */
const child = (script, env = {}) => {
  const r = spawnSyncBounded(process.execPath, ["--conditions=irontrellis-test", "--input-type=module", "-e", script], { encoding: "utf8", env: { ...process.env, NODE_OPTIONS: "", ...env } }, 120_000);
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};

test("T26: the points in the code equal the sealed receipts, three per measured route (fails while any is pending)", () => {
  assert.deepEqual(Object.keys(hs.MEASURED_HEAP_POINTS).sort(), [...ROUTES].sort());
  for (const route of ROUTES) {
    const code = hs.MEASURED_HEAP_POINTS[route].map((p) => [p.historyBytes, p.oldSpaceMiB]);
    assert.deepEqual(code, receipts.points[route].map((p) => [p.historyBytes, p.oldSpaceMiB]), route);
  }
  assert.deepEqual(hs.GATEWAY_START_HEAP_POINTS.map((p) => [p.historyBytes, p.oldSpaceMiB]), receipts.gatewayStart.points.map((p) => [p.historyBytes, p.oldSpaceMiB]), "the gateway start points (G4)");
  const pending = [...Object.entries(receipts.points).flatMap(([r, ps]) => ps.filter((p) => p.receipt.startsWith("PENDING")).map((p) => r + ": " + p.receipt)),
    ...Object.entries(hs.MEASURED_HEAP_POINTS).flatMap(([r, ps]) => ps.filter((p) => p.receipt.startsWith("PENDING")).map((p) => r + " (code): " + p.receipt))];
  assert.deepEqual(pending, [], "points still pending a sealed receipt");
});

test("T26: at each point the need is the receipt's setting plus 192; between points the segment; beyond the ends the extended segment, with the margin above the last", () => {
  const m = hs.HEAP_NEED_MARGIN;
  for (const route of ROUTES) {
    const points = hs.MEASURED_HEAP_POINTS[route];
    for (const p of points) assert.equal(hs.ownerWriteHeapNeedMiB(p.historyBytes, route), p.oldSpaceMiB + 192, route + " at " + p.historyBytes);
    for (const mib of [1, 5, 30, 55.5, 200, 400]) assert.equal(hs.ownerWriteHeapNeedMiB(Math.round(mib * MiB), route), Math.ceil(seg(points, Math.round(mib * MiB) / MiB)), route + " at " + mib);
    const last = points.at(-1).historyBytes / MiB;
    for (const mib of [last + 1, 700, 1024]) assert.equal(hs.ownerWriteHeapNeedMiB(Math.round(mib * MiB), route), Math.ceil(seg(points, Math.round(mib * MiB) / MiB) * (1 + m)), route + " above, margin once, at " + mib);
  }
});

test("T26: an unmeasured route takes the highest measured need plus the margin, at five sizes, never less than any measured route", () => {
  const m = hs.HEAP_NEED_MARGIN;
  for (const mib of [1, 10.0009, 100.0032, 557, 800]) {
    const bytes = Math.round(mib * MiB);
    const highest = Math.max(...ROUTES.map((r) => seg(hs.MEASURED_HEAP_POINTS[r], bytes / MiB)));
    for (const command of [undefined, "anchor", "authorize", "irontrellis-mcp-ops recover-storage", "irontrellis-hook init"]) {
      const need = hs.ownerWriteHeapNeedMiB(bytes, command);
      assert.equal(need, Math.ceil(highest * (1 + m)), String(command) + " at " + mib);
      for (const r of ROUTES) assert.ok(need >= hs.ownerWriteHeapNeedMiB(bytes, r), String(command) + " not below " + r + " at " + mib);
    }
  }
});

test("T26: the margin is one constant, written once; a second value moves every need and message figure with it", () => {
  const src = readFileSync(join(SRC, "heap-start.ts"), "utf8");
  assert.equal((src.match(/HEAP_NEED_MARGIN = 0\.15;/g) ?? []).length, 1);
  const code = src.split("\n").filter((l) => !/^\s*(\/\*\*|\*|\/\/)/.test(l)).map((l) => l.replace(/\/\/.*$/, "")).join("\n");
  assert.equal((code.match(/\b0\.15\b|\b1\.15\b|\b15%/g) ?? []).length, 1, "the figure is written once in code, at the constant");
  const probe = join(DIST, "heap-start.margin-probe-" + process.pid + ".js");
  writeFileSync(probe, readFileSync(join(DIST, "heap-start.js"), "utf8").replace("HEAP_NEED_MARGIN = 0.15;", "HEAP_NEED_MARGIN = 0.25;"));
  try {
    const out = child(`const h = await import(${JSON.stringify(pathToFileURL(probe).href)}); const big = ${JSON.stringify(sized("m700", 700 * MiB))};
      const r = h.heapRefusal(big, "witness add"); process.stdout.write(JSON.stringify({ m: h.HEAP_NEED_MARGIN, need: h.ownerWriteHeapNeedMiB(700 * 2 ** 20, "witness add"), un: h.ownerWriteHeapNeedMiB(50 * 2 ** 20, undefined), msg: r.message, pct: r.detail.heapRule.marginPercent }));`,
      { IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: "1" });
    const points = hs.MEASURED_HEAP_POINTS["witness add"];
    assert.equal(out.m, 0.25);
    assert.equal(out.need, Math.ceil(seg(points, 700) * 1.25));
    assert.equal(out.un, Math.ceil(Math.max(...ROUTES.map((r) => seg(hs.MEASURED_HEAP_POINTS[r], 50))) * 1.25));
    assert.equal(out.pct, 25);
    assert.match(out.msg, / with 25% added because no larger history was measured\)/);
  } finally { rmSync(probe, { force: true }); }
});

test("T26: the step and the refusal check call the one need function (source scan)", () => {
  const src = readFileSync(join(SRC, "heap-start.ts"), "utf8");
  const step = src.slice(src.indexOf("export function raiseHeapAtStart("), src.indexOf("// ---------------------------------------------------------------- A: the refusal"));
  const check = src.slice(src.indexOf("export function heapRefusal("), src.indexOf("// ---------------------------------------------------------------- the gateway server's start warning"));
  assert.match(step, /ownerWriteHeapNeedMiB\(bytes, planned\.command\)/);
  assert.match(check, /ownerWriteHeapNeedMiB\(bytes, command\)/);
  const cliHistory = readFileSync(fileURLToPath(new URL("../../cli/src/history.ts", import.meta.url)), "utf8");
  assert.doesNotMatch(cliHistory, /heapLine|perMiB|baseMiB|getHeapStatistics/, "the CLI computes no need of its own");
});

test("T25: PEAK_PER_LIMIT is the largest sealed ratio at a printed setting, rounded up; every sealed printed run is at or under its estimate", () => {
  const printed = receipts.peakRuns.filter((r) => r.printed);
  const ratio = Math.max(...printed.map((r) => r.peakMiB / r.heapLimitMiB));
  assert.equal(hs.PEAK_PER_LIMIT, Math.ceil(ratio * 100) / 100);
  for (const r of printed) assert.ok(hs.expectedPeakMemoryMiB(r.oldSpaceMiB) >= r.peakMiB, r.receipt);
  // A run at a setting A does not print (the 20,480 MiB rounds) does not enter the constant.
  const withUnprinted = Math.max(...receipts.peakRuns.map((r) => r.peakMiB / r.heapLimitMiB));
  assert.equal(Math.ceil(ratio * 100) / 100, hs.PEAK_PER_LIMIT);
  assert.ok(receipts.peakRuns.some((r) => !r.printed) && withUnprinted === ratio || withUnprinted !== ratio);
});

test("T24: the four rule clauses print the need function's own points, rate and margin; the details keep every old key and add the new", () => {
  const p100 = sized("r200", 200 * MiB), p700 = sized("r700", 700 * MiB), p5 = sized("r5", 5 * MiB);
  const out = child(`const h = await import(${JSON.stringify(HS)}); const o = {};
    for (const [k, path, cmd] of [["mBelow", ${JSON.stringify(p100)}, "owner rotate-key"], ["mAbove", ${JSON.stringify(p700)}, "owner rotate-key"], ["uBelow", ${JSON.stringify(p100)}, "anchor"], ["uAbove", ${JSON.stringify(p700)}, undefined], ["mSmall", ${JSON.stringify(p5)}, "witness add"]])
      o[k] = h.heapRefusal(path, cmd, cmd === "anchor" ? { noun: "an anchor write" } : {});
    process.stdout.write(JSON.stringify(o));`, { IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: "1" });
  const rot = hs.MEASURED_HEAP_POINTS["owner rotate-key"], wad = hs.MEASURED_HEAP_POINTS["witness add"];
  const at = (ps, i) => [Math.round(ps[i].historyBytes / MiB), ps[i].oldSpaceMiB + 192];
  const [s1, a] = at(rot, 0), [s2, b] = at(rot, 1), [s3, c] = at(rot, 2);
  assert.match(out.mBelow.message, new RegExp("JavaScript heap \\(measured for this command: " + b + " MiB at " + s2 + " MiB of history and " + c + " MiB at " + s3 + " MiB\\) and this process allows 1 MiB\\. Nothing was written\\."));
  const rate = Math.ceil(((rot[2].oldSpaceMiB - rot[1].oldSpaceMiB) / ((rot[2].historyBytes - rot[1].historyBytes) / MiB)) * 10) / 10;
  assert.match(out.mAbove.message, new RegExp("\\(measured for this command: " + c + " MiB at " + s3 + " MiB of history; beyond that, about " + rate + " MiB for each further MiB, with 15% added because no larger history was measured\\)"));
  assert.match(out.uBelow.message, /^This history is 200 MiB; an anchor write needs about \d+ MiB of JavaScript heap \(this command was not measured itself: the highest measured write needs \d+ MiB at 100 MiB of history and \d+ MiB at 557 MiB, and 15% is added\)/);
  assert.match(out.uAbove.message, /\(this command was not measured itself: the highest measured write needs \d+ MiB at 557 MiB of history and about [\d.]+ MiB for each further MiB, and 15% is added\)/);
  const [w1, wa] = at(wad, 0), [w2, wb] = at(wad, 1);
  assert.match(out.mSmall.message, new RegExp("\\(measured for this command: " + wa + " MiB at " + w1 + " MiB of history and " + wb + " MiB at " + w2 + " MiB\\)"), "under the smallest size: the two smallest points");
  for (const r of Object.values(out)) {
    assert.equal(r.code, "OWNER_WRITE_HEAP_TOO_SMALL");
    for (const k of ["historyBytes", "command", "neededHeapMiB", "heapLimitMiB", "suggestedMaxOldSpaceSizeMiB", "neededMemoryMiB", "heapRule", "selfRaise"]) assert.ok(Object.hasOwn(r.detail, k), k);
    assert.equal(r.detail.suggestedMaxOldSpaceSizeMiB, hs.suggestedOldSpaceMiB(r.detail.neededHeapMiB));
    assert.equal(r.detail.neededMemoryMiB, hs.expectedPeakMemoryMiB(r.detail.suggestedMaxOldSpaceSizeMiB));
    assert.match(r.message, new RegExp("Run again with NODE_OPTIONS=--max-old-space-size=" + r.detail.suggestedMaxOldSpaceSizeMiB + " \\(MiB of heap\\) on a machine with about " + r.detail.neededMemoryMiB + " MiB of memory free for it\\.$"));
    assert.deepEqual(r.detail.selfRaise, { outcome: "not run", reason: null }, "no step in this process: no why sentence");
  }
});

// T27: made-up control-group trees under the seam's root.
const tree = (name, files) => { const root = join(work, "cg-" + name); for (const [rel, text] of Object.entries(files)) { mkdirSync(join(root, rel, ".."), { recursive: true }); writeFileSync(join(root, rel), text); } return root; };
const reader = (root, extra = {}) => child(`const h = await import(${JSON.stringify(HS)}); process.stdout.write(JSON.stringify({ group: h.controlGroupLimitBytes() ?? null, trusted: h.trustedMemory() ?? null }));`,
  { IRONTRELLIS_TEST_CGROUP_ROOT: root, IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "65536", IRONTRELLIS_TEST_HEAP_TRACE: join(root, "..", "trace-" + Math.random().toString(36).slice(2) + ".jsonl"), ...extra });
const G = (n) => String(n * MiB);
test("T27: the reader finds the smallest limit up the whole chain, v2 and v1; unknown values contribute nothing; never above the total", () => {
  const v2own = tree("v2own", { "proc/self/cgroup": "0::/a/b\n", "sys/fs/cgroup/cgroup.controllers": "memory\n", "sys/fs/cgroup/a/b/memory.max": G(1024) + "\n" });
  assert.deepEqual(reader(v2own).trusted, { mib: 1024, source: "limit" });
  const parent = tree("parent", { "proc/self/cgroup": "0::/a/b/c\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/a/b/c/memory.max": "max\n", "sys/fs/cgroup/a/b/memory.max": "max\n", "sys/fs/cgroup/a/memory.max": G(512) + "\n" });
  assert.deepEqual(reader(parent).trusted, { mib: 512, source: "limit" }, "a limit two levels up, the case Node misses");
  const allMax = tree("allmax", { "proc/self/cgroup": "0::/a\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/a/memory.max": "max\n", "sys/fs/cgroup/memory.max": "max\n" });
  assert.deepEqual(reader(allMax).trusted, { mib: 65536, source: "machine" });
  const v1 = tree("v1", { "proc/self/cgroup": "5:memory:/x/y\n", "sys/fs/cgroup/memory/x/memory.limit_in_bytes": G(256) + "\n" });
  assert.deepEqual(reader(v1).trusted, { mib: 256, source: "limit" });
  const v1none = tree("v1none", { "proc/self/cgroup": "5:cpu,memory:/x\n", "sys/fs/cgroup/memory/x/memory.limit_in_bytes": "9223372036854771712\n" });
  assert.equal(reader(v1none).group, null, "version 1's no-limit number contributes nothing");
  const unified = tree("unified", { "proc/self/cgroup": "0::/u\n", "sys/fs/cgroup/unified/cgroup.controllers": "", "sys/fs/cgroup/unified/u/memory.max": G(768) });
  assert.deepEqual(reader(unified).trusted, { mib: 768, source: "limit" });
  const missingDir = tree("missingdir", { "proc/self/cgroup": "0::/gone/away\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/memory.max": G(2048) });
  assert.deepEqual(reader(missingDir).trusted, { mib: 2048, source: "limit" }, "the tree's root is still read");
  const dotdot = tree("dotdot", { "proc/self/cgroup": "0::/a/../b\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/b/memory.max": G(100), "sys/fs/cgroup/memory.max": G(3000) });
  assert.deepEqual(reader(dotdot).trusted, { mib: 3000, source: "limit" }, "a path with .. is not followed: only the root");
  const junk = tree("junk", { "proc/self/cgroup": "0::/a/b/c\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/a/b/c/memory.max": "", "sys/fs/cgroup/a/b/memory.max": "lots\n", "sys/fs/cgroup/a/memory.max": "1".repeat(70) });
  assert.equal(reader(junk).group, null, "empty, not a number, over 64 bytes: nothing");
  const noSelf = tree("noself", { "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/memory.max": G(10) });
  assert.equal(reader(noSelf).group, null, "no /proc/self/cgroup: no figure");
  const big = tree("big", { "proc/self/cgroup": "0::/a\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/a/memory.max": G(999999) });
  assert.deepEqual(reader(big).trusted, { mib: 65536, source: "machine" }, "never above the total");
  assert.deepEqual(reader(v2own, { IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "700" }).trusted, { mib: 700, source: "limit" }, "Node's figure, when smaller");
  for (const v of ["0", "max"]) assert.deepEqual(reader(allMax, { IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: v }).trusted, { mib: 65536, source: "machine" }, "constrained " + v + " is unknown");
});

test("T27 (Astra-Sec finding 1): a group path deeper than 64 is incomplete, so nothing is trusted, even with a tight limit the walk never reached", () => {
  const parts = Array.from({ length: 66 }, (_, i) => "g" + (i + 1));
  const files = { "proc/self/cgroup": "0::/" + parts.join("/") + "\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/memory.max": "max\n" };
  files["sys/fs/cgroup/" + parts.slice(0, 65).join("/") + "/memory.max"] = G(64) + "\n";
  const deep = tree("deep", files);
  const out = reader(deep, { IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" });
  assert.equal(out.group, "incomplete");
  assert.equal(out.trusted, null, "trusted memory is unknown: no raise");
  const at64 = Array.from({ length: 64 }, (_, i) => "g" + (i + 1));
  const ok = tree("deep64", { "proc/self/cgroup": "0::/" + at64.join("/") + "\n", "sys/fs/cgroup/cgroup.controllers": "", ["sys/fs/cgroup/" + at64.join("/") + "/memory.max"]: G(100) + "\n" });
  assert.deepEqual(reader(ok).trusted, { mib: 100, source: "limit" }, "64 components are still read in full, the group's own file included");
});

test("T27: the reader's trace shows no read outside the seam's root", { skip: WIN_SKIP_CGROUP }, () => {
  const root = tree("traced", { "proc/self/cgroup": "0::/a/b\n5:memory:/a\n", "sys/fs/cgroup/cgroup.controllers": "", "sys/fs/cgroup/a/b/memory.max": G(64), "sys/fs/cgroup/memory/a/memory.limit_in_bytes": G(65) });
  const traceFile = join(work, "trace-root.jsonl");
  child(`const h = await import(${JSON.stringify(HS)}); h.controlGroupLimitBytes(); process.stdout.write("{}");`, { IRONTRELLIS_TEST_CGROUP_ROOT: root, IRONTRELLIS_TEST_HEAP_TRACE: traceFile });
  const reads = readFileSync(traceFile, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((r) => r.kind === "cgroup-read").map((r) => r.file);
  assert.ok(reads.length >= 3, JSON.stringify(reads));
  for (const f of reads) assert.ok(f.startsWith(root + "/"), f);
});
