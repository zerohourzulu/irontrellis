// docs/reference/WINDOWS-TEST-CLASSES.md stays current (f21 round 4, MR-198(4)): every named Windows skip reason in the test
// trees (a `const WIN_SKIP_… =` or `const NO_OPENSSL =`) is a row of its table with the number of test files that define it,
// and every row is still used; the table of the full-suite reds adds up (each group's Core and Gateway counts to its total, the
// classes to the totals line); and the page stays outside the docs word budget by name.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PAGE = join(ROOT, "docs", "reference", "WINDOWS-TEST-CLASSES.md");
const DEFINITION = /^const (WIN_SKIP_[A-Z0-9_]+|NO_OPENSSL)\s*=/gm;

function* testFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (["node_modules", "dist", ".git"].includes(entry.name)) continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* testFiles(path);
    else if (/\.(mjs|cjs|js)$/.test(entry.name)) yield path;
  }
}

test("WINDOWS-TEST-CLASSES.md lists every named Windows skip reason with its number of test files, and nothing else", () => {
  const inCode = new Map();
  for (const root of [join(ROOT, "packages"), join(ROOT, "scripts")]) {
    for (const file of testFiles(root)) {
      if (!/[\\/]test[\\/]|-test\.test\.mjs$|\.test\.mjs$/.test(file)) continue;
      const names = new Set([...readFileSync(file, "utf8").matchAll(DEFINITION)].map((m) => m[1]));
      for (const name of names) inCode.set(name, (inCode.get(name) ?? 0) + 1);
    }
  }
  const inPage = new Map([...readFileSync(PAGE, "utf8").matchAll(/^\| `([A-Z0-9_]+)` \| [^|]+ \| [^|]+ \| (\d+) \|$/gm)].map((m) => [m[1], Number(m[2])]));
  assert.ok(inCode.size >= 10, "the scan finds the named reasons: " + [...inCode.keys()].join(", "));
  assert.deepEqual(Object.fromEntries([...inPage].sort()), Object.fromEntries([...inCode].sort()), "the page's table (reason: test files) against the test trees");
});

test("WINDOWS-TEST-CLASSES.md: the classed full-suite reds add up, and the page is named outside the docs word budget", () => {
  const page = readFileSync(PAGE, "utf8");
  const rows = [...page.matchAll(/^\| ([XPHEU]\d+) [^|]+ \| ([^|]+?) \| (\d+) \((\d+), (\d+)\) \| [^|]+ \| (\d+), (\d+), (\d+) \|$/gm)];
  assert.ok(rows.length >= 30, "the table's rows are read: " + rows.length);
  const byClass = new Map();
  let all = 0, core = 0, gateway = 0;
  for (const [, group, cls, total, c, g, pass, skip, fail] of rows) {
    assert.equal(Number(c) + Number(g), Number(total), group + ": Core and Gateway add up to the group's total");
    assert.ok(Number(pass) + Number(skip) + Number(fail) <= Number(total) + 1, group + ": the after-column is not larger than the group");
    byClass.set(cls, (byClass.get(cls) ?? 0) + Number(total));
    all += Number(total); core += Number(c); gateway += Number(g);
  }
  const totals = /^Totals: (.+); (\d+) in all\.$/m.exec(page);
  assert.ok(totals, "the totals line is present");
  assert.equal(Number(totals[2]), all, "the totals line's sum");
  assert.deepEqual(Object.fromEntries(totals[1].split(", ").map((s) => { const m = /^(.+) (\d+)$/.exec(s); return [m[1], Number(m[2])]; })), Object.fromEntries(byClass), "the totals line's classes");
  assert.match(page, new RegExp(`had ${all} failing tests on [^:]+: ${core} in Core and ${gateway} in Gateway`), "the starting figures in the text");
  // check-coherence runs when imported, so its table is read as text (as generate-refusals.test.mjs does).
  const gate = readFileSync(join(ROOT, "scripts", "check-coherence.mjs"), "utf8");
  assert.match(gate, /export const GENERATED_OUTSIDE_BUDGET = new Map\(\[[\s\S]*?\n  \["reference\/WINDOWS-TEST-CLASSES\.md", "checked by scripts\/windows-test-classes\.test\.mjs/, "check-coherence names the page outside the docs budget");
});
