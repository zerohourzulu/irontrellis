// conformance:check (KNOWN-ISSUES 19): the frozen format-1 half. A copy of the frozen material passes; a one-byte
// change, a missing, extra or duplicated file, a malformed line or a changed list each turn it red.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkFrozenV1 } from "./check-v1-conformance.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function copy(t) {
  const root = mkdtempSync(join(tmpdir(), "v1-frozen-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  cpSync(join(ROOT, "conformance/FROZEN.sha256"), join(root, "conformance/FROZEN.sha256"));
  cpSync(join(ROOT, "conformance/v1"), join(root, "conformance/v1"), { recursive: true });
  return root;
}
const flipLastByte = (path) => { const b = readFileSync(path); b[b.length - 1] ^= 1; writeFileSync(path, b); };

test("the repository's frozen format-1 files pass", () => {
  assert.deepEqual(checkFrozenV1(ROOT), []);
});

test("an exact copy passes", (t) => {
  assert.deepEqual(checkFrozenV1(copy(t)), []);
});

test("contrast: a one-byte change to a frozen v1 file turns the check red", (t) => {
  const root = copy(t);
  flipLastByte(join(root, "conformance/v1/vectors.json"));
  const problems = checkFrozenV1(root);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /^MODIFIED {3}conformance\/v1\/vectors\.json: sha256 [0-9a-f]{64}, recorded [0-9a-f]{64}$/);
});

test("contrast: a one-byte change to the frozen generator itself turns it red", (t) => {
  const root = copy(t);
  flipLastByte(join(root, "conformance/v1/generate.mjs"));
  assert.deepEqual(checkFrozenV1(root).map((p) => p.split(":")[0]), ["MODIFIED   conformance/v1/generate.mjs"]);
});

test("a missing frozen file, an unlisted file and a symlink in place of a file are each red", (t) => {
  const root = copy(t);
  unlinkSync(join(root, "conformance/v1/MANIFEST.json"));
  writeFileSync(join(root, "conformance/v1/extra.json"), "{}\n");
  assert.deepEqual(checkFrozenV1(root), ["MISSING    conformance/v1/MANIFEST.json", "UNEXPECTED conformance/v1/extra.json (not in conformance/FROZEN.sha256)"]);
  const root2 = copy(t);
  unlinkSync(join(root2, "conformance/v1/vectors.json"));
  symlinkSync(join(ROOT, "conformance/v1/vectors.json"), join(root2, "conformance/v1/vectors.json"));
  assert.deepEqual(checkFrozenV1(root2), ["NOT A FILE conformance/v1/vectors.json"]);
});

test("a changed list is red even when the files match it (the list's own pin)", (t) => {
  const root = copy(t);
  appendFileSync(join(root, "conformance/FROZEN.sha256"), "not a line\n");
  const problems = checkFrozenV1(root);
  assert.match(problems[0], /^conformance\/FROZEN\.sha256: sha256 [0-9a-f]{64}, pinned 501b1967/);
  assert.ok(problems.some((p) => /malformed line$/.test(p)));
});

test("a duplicated v1 line is red", (t) => {
  const root = copy(t);
  const list = readFileSync(join(root, "conformance/FROZEN.sha256"), "utf8");
  const v1 = list.split("\n").find((l) => l.includes("  v1/"));
  writeFileSync(join(root, "conformance/FROZEN.sha256"), `${list}${v1}\n`);
  const pinned = checkFrozenV1(root).filter((p) => !p.includes("pinned"));
  assert.ok(pinned.some((p) => p.endsWith("listed twice")), pinned.join("\n"));
});
