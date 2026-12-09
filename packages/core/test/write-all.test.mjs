// 4ge R10 (Astra-Sec's R9 F4): writeAllSync writes every byte or fails. A short write continues from where it stopped;
// a write that returns 0, a negative or non-integer count, or more than was asked is an error (EIO), never success with
// bytes missing. Durable writes across core, the CLI, hooks and the witness use it instead of one writeSync.
import test from "node:test";
import assert from "node:assert/strict";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { writeAllSync } = await import("../src/platform.ts");

const withFile = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-write-all-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "f");
  return { path, fd: openSync(path, "wx", 0o600) };
};

test("short writes (one byte, then two, ...) complete the whole text, multi-byte characters included", (t) => {
  const { path, fd } = withFile(t);
  const text = `{"note":"naïve — ☃ ${"x".repeat(300)}"}\n`;
  let calls = 0, step = 0;
  const short = (f, buf, off, len) => { calls += 1; step = step % 3 + 1; return writeSync(f, buf, off, Math.min(step, len)); };
  try { writeAllSync(fd, text, short); } finally { closeSync(fd); }
  assert.equal(readFileSync(path, "utf8"), text);
  assert.ok(calls > 100, "it took many short writes");
});

test("a write that returns 0, a negative, a fraction or more than asked is EIO with the bytes still to write", (t) => {
  for (const [what, bad] of [["zero", () => 0], ["negative", () => -1], ["fraction", () => 0.5], ["over", (f, b, o, len) => len + 1], ["not a number", () => Number.NaN]]) {
    const { fd } = withFile(t);
    try {
      assert.throws(() => writeAllSync(fd, "hello", bad), (e) => e.code === "EIO" && /5 of 5 bytes still to write/.test(e.message), what);
    } finally { closeSync(fd); }
  }
  // After some progress: the message says how much is left.
  const { fd } = withFile(t);
  let first = true;
  const thenZero = (f, b, o, len) => { if (first) { first = false; return writeSync(f, b, o, 2); } return 0; };
  try { assert.throws(() => writeAllSync(fd, Buffer.from("hello"), thenZero), /3 of 5 bytes still to write/); } finally { closeSync(fd); }
});

test("bytes and an empty input: bytes are written as given; nothing to write calls nothing", (t) => {
  const { path, fd } = withFile(t);
  let calls = 0;
  try {
    writeAllSync(fd, new Uint8Array([0, 1, 2, 255]));
    writeAllSync(fd, "", () => { calls += 1; return 0; });
  } finally { closeSync(fd); }
  assert.deepEqual([...readFileSync(path)], [0, 1, 2, 255]);
  assert.equal(calls, 0);
});
