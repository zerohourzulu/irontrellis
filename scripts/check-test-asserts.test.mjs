// The baseline comparison of check-test-asserts.mjs (MR-582 A, addendum 5). Each row runs the real checker on a scratch tree
// with a scratch baseline. The fixture sources are text only and are never loaded.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const checker = join(here, "check-test-asserts.mjs");
// The text of each call, as the identifier hashes it (no semicolon).
const first = "assert.equal(r.status, 2)";
const second = "assert.equal(s.exitCode, 2)";
const header = "# a scratch baseline\n";
const sha = s => createHash("sha256").update(s).digest("hex");

// A scratch tree with one test file. The identifiers are computed here, not read back from the checker.
function scratch(t, lines) {
  const dir = mkdtempSync(join(tmpdir(), "assert-baseline-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, "tree"));
  const file = join(dir, "tree", "example.test.mjs");
  writeFileSync(file, lines.map(l => l + ";\n").join(""));
  const path = relative(repo, file).split(sep).join("/");
  const id = (line, text) => path + ":" + line + ":1:" + sha(text);
  const run = baseline => {
    const args = [checker, join(dir, "tree")];
    if (baseline !== undefined) { writeFileSync(join(dir, "baseline.txt"), baseline); args.splice(1, 0, "--baseline=" + join(dir, "baseline.txt")); }
    else args.splice(1, 0, "--baseline=" + join(dir, "absent.txt"));
    const r = spawnSync(process.execPath, args, { encoding: "utf8" });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  return { path, id, run };
}
const two = [first, second];

test("every finding is in the baseline: exit 0", t => {
  const s = scratch(t, two);
  const r = s.run(header + s.id(1, first) + "\n" + s.id(2, second) + "\n");
  assert.deepEqual(r, { code: 0, out: "check-test-asserts: ok (1 files)\nmatched 2, new 0, stale 0\n", err: "" });
});

test("one finding outside the baseline: FAIL names it", t => {
  const s = scratch(t, two);
  const r = s.run(header + s.id(1, first) + "\n");
  assert.equal(r.code, 1);
  assert.equal(r.out, "");
  const lines = r.err.split("\n");
  assert.equal(lines[0], "FAIL new " + s.id(2, second) + " exit 2 needs a byte comparison on the same result");
  assert.deepEqual(lines.slice(-2), ["matched 1, new 1, stale 0", ""]);
  assert.equal(lines.filter(l => l.startsWith("FAIL ")).length, 1);
});

test("one baseline line no longer found: FAIL names it", t => {
  const s = scratch(t, two);
  const gone = s.id(3, first);
  const r = s.run(header + s.id(1, first) + "\n" + s.id(2, second) + "\n" + gone + "\n");
  assert.equal(r.code, 1);
  assert.equal(r.out, "");
  const lines = r.err.split("\n");
  assert.equal(lines[0], "FAIL stale " + gone + " is in the baseline and is no longer found");
  assert.deepEqual(lines.slice(-2), ["matched 2, new 0, stale 1", ""]);
  assert.equal(lines.filter(l => l.startsWith("FAIL ")).length, 1);
});

test("an edited assertion is one new finding and one stale line", t => {
  const s = scratch(t, two);
  const r = s.run(header + s.id(1, first) + "\n" + s.id(2, first) + "\n");
  assert.equal(r.code, 1);
  const lines = r.err.split("\n");
  assert.ok(lines.includes("FAIL new " + s.id(2, second) + " exit 2 needs a byte comparison on the same result"));
  assert.ok(lines.includes("FAIL stale " + s.id(2, first) + " is in the baseline and is no longer found"));
  assert.deepEqual(lines.slice(-2), ["matched 1, new 1, stale 1", ""]);
});

test("a finding with no identifier cannot be listed: always new", t => {
  const bare = "await assert." + "rejects(work())";
  const s = scratch(t, [bare]);
  const r = s.run(header);
  assert.equal(r.code, 1);
  const lines = r.err.split("\n");
  assert.equal(lines[0], "FAIL new " + s.path + ":1 assert." + "rejects with no expected error (none)");
  assert.deepEqual(lines.slice(-2), ["matched 0, new 1, stale 0", ""]);
});

test("no findings and an empty baseline: exit 0", t => {
  const s = scratch(t, ["assert.equal(r.count, 2)"]);
  assert.deepEqual(s.run(header), { code: 0, out: "check-test-asserts: ok (1 files)\nmatched 0, new 0, stale 0\n", err: "" });
});

const good = s => s.id(1, first) + "\n" + s.id(2, second) + "\n";
const malformed = [
  ["absent file", () => undefined, /^FAIL baseline \S*absent\.txt: cannot be read \(ENOENT\)$/],
  ["a line that is not an identifier", s => header + good(s) + "tree/example.test.mjs:3\n", /^FAIL baseline \S*baseline\.txt:4: not a finding identifier \(path:line:column:sha256\)$/],
  ["an identifier followed by its message", s => header + s.id(1, first) + " exit 2 needs a byte comparison on the same result\n" + s.id(2, second) + "\n", /^FAIL baseline \S*baseline\.txt:2: not a finding identifier/],
  ["a short digest", s => header + good(s).slice(0, -2) + "\n", /^FAIL baseline \S*baseline\.txt:3: not a finding identifier/],
  ["a blank line", s => header + "\n" + good(s), /^FAIL baseline \S*baseline\.txt:2: not a finding identifier/],
  ["the same identifier twice", s => header + good(s) + s.id(1, first) + "\n", /^FAIL baseline \S*baseline\.txt:4: the same identifier as line 2$/],
  ["no final newline", s => header + good(s).slice(0, -1), /^FAIL baseline \S*baseline\.txt: does not end with a newline$/],
  ["empty file", () => "", /^FAIL baseline \S*baseline\.txt: does not end with a newline$/],
];
for (const [name, make, expected] of malformed) {
  test("malformed baseline, " + name + ": FAIL, nothing compared", t => {
    const s = scratch(t, two);
    const r = s.run(make(s));
    assert.equal(r.code, 1);
    assert.equal(r.out, "");
    const lines = r.err.split("\n");
    assert.match(lines[0], expected);
    assert.deepEqual(lines.slice(-2), ["check-test-asserts: FAIL, the baseline is malformed; nothing was compared (2 finding(s) now).", ""]);
    assert.ok(!r.err.includes("matched "));
  });
}

test("an unknown option is refused", t => {
  const r = spawnSync(process.execPath, [checker, "--baseline"], { encoding: "utf8" });
  assert.deepEqual([r.status, r.stdout, r.stderr], [1, "", "FAIL usage: unknown option --baseline\n"]);
});

test("the committed baseline has its header and 90 identifiers, sorted", () => {
  const lines = readFileSync(join(here, "check-test-asserts-baseline.txt"), "utf8").split("\n");
  assert.equal(lines[0], "# 1.0.0-rc.4 test debt per MR-582 A (cleared next release).");
  const ids = lines.filter(l => l !== "" && !l.startsWith("#"));
  assert.equal(ids.length, 90);
  assert.deepEqual(ids, [...ids].sort((a, b) => a < b ? -1 : a > b ? 1 : 0));
});
