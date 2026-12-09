// Per-reader checkpoint pins, the cache file alone (reader-pins.ts; Astra-Sec conditions 20261110T162921Z item 3): bounds
// before parse, private canonical single-link files, same-tuple conflicts unusable (never "pick one"), conflicting
// replacement refused, deterministic eviction, atomic replace. The cache never throws on read: anything wrong is UNUSABLE.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { canonicalEncode } from "../src/canonical.ts";
import { addReaderPin, readReaderPins, readerPinsPathFor, READER_PINS_MAX_BYTES, READER_PINS_MAX_ENTRIES, READER_PINS_VERSION } from "../src/reader-pins.ts";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const H = (c) => "0x" + c.repeat(64);
const HISTORY = H("a"), OTHER = H("b");
const pin = (position, keyId = "k1", root = "c") => ({
  version: "irontrellis-head-attestation/2", domain: { deployment: "d", owner: "o" }, head: { hash: H("d"), position, canonicalTime: 1000 + position },
  stateRoot: H(root), projectionHead: null, keyId, scheme: "ed25519", signature: "0x" + "ab".repeat(64),
});
function place(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "reader-pins-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return readerPinsPathFor(join(dir, "history.jsonl"));
}
const header = (historyId = HISTORY) => canonicalEncode({ historyId, version: READER_PINS_VERSION });
const writeRaw = (path, lines, mode = 0o600) => { writeFileSync(path, lines.join("\n") + "\n", { mode }); chmodSync(path, mode); };

test("absent cache is ABSENT; an added pin reads back exactly, canonical and sorted", (t) => {
  const path = place(t);
  assert.equal(readReaderPins(path, HISTORY).status, "ABSENT");
  addReaderPin(path, HISTORY, pin(5, "k2"));
  const result = addReaderPin(path, HISTORY, pin(3, "k1"));
  assert.deepEqual([result.written, result.evicted, result.unchanged], [2, [], false]);
  const read = readReaderPins(path, HISTORY);
  assert.equal(read.status, "OK");
  assert.deepEqual(read.entries.map((e) => [e.head.position, e.keyId]), [[3, "k1"], [5, "k2"]]);
  assert.equal(readFileSync(path, "utf8"), [header(), canonicalEncode(pin(3, "k1")), canonicalEncode(pin(5, "k2"))].join("\n") + "\n");
  assert.equal(readdirSync(join(path, "..")).filter((n) => n.includes(".tmp-")).length, 0, "no temporary file left");
});

test("the same tuple again is a no-op; other bytes for the same tuple are refused, never replaced", (t) => {
  const path = place(t);
  addReaderPin(path, HISTORY, pin(3));
  assert.equal(addReaderPin(path, HISTORY, pin(3)).unchanged, true);
  const before = readFileSync(path);
  assert.throws(() => addReaderPin(path, HISTORY, pin(3, "k1", "e")), (e) => e.code === "READER_PIN_CONFLICT");
  assert.deepEqual(readFileSync(path), before, "the cache is unchanged");
});

test("two entries for one tuple make that tuple unusable (neither is used); the other entries stay; adding to it is refused", (t) => {
  const path = place(t);
  writeRaw(path, [header(), canonicalEncode(pin(2)), canonicalEncode(pin(3, "k1", "c")), canonicalEncode(pin(3, "k1", "e")), canonicalEncode(pin(4))]);
  const read = readReaderPins(path, HISTORY);
  assert.equal(read.status, "OK");
  assert.deepEqual(read.entries.map((e) => e.head.position), [2, 4]);
  assert.deepEqual(read.conflicts, [{ position: 3, keyId: "k1" }]);
  assert.throws(() => addReaderPin(path, HISTORY, pin(3)), (e) => e.code === "READER_PIN_CONFLICT");
});

for (const [name, make] of [
  ["another history", (p) => writeRaw(p, [header(OTHER), canonicalEncode(pin(1))])],
  ["a non-canonical line", (p) => writeRaw(p, [header(), JSON.stringify(pin(1), null, 1).replace(/\n/g, "")])],
  ["an out-of-order line", (p) => writeRaw(p, [header(), canonicalEncode(pin(5)), canonicalEncode(pin(1))])],
  ["a /1 attestation", (p) => writeRaw(p, [header(), canonicalEncode({ version: "irontrellis-head-attestation/1", head: pin(1).head, keyId: "k1", scheme: "ed25519", signature: "0x00" })])],
  ["an extra field", (p) => writeRaw(p, [header(), canonicalEncode({ ...pin(1), extra: 1 })])],
  ["a duplicate key", (p) => writeRaw(p, [header(), canonicalEncode(pin(1)).replace('{"domain"', '{"keyId":"x","domain"')])],
  ["no final newline", (p) => writeFileSync(p, header(), { mode: 0o600 })],
  ["a group-readable mode", (p) => writeRaw(p, [header(), canonicalEncode(pin(1))], 0o640)],
  ["over the entry bound", (p) => writeRaw(p, [header(), ...Array.from({ length: READER_PINS_MAX_ENTRIES + 1 }, (_, i) => canonicalEncode(pin(i)))])],
  ["over the byte bound", (p) => writeRaw(p, [header(), "x".repeat(READER_PINS_MAX_BYTES)])],
  ["an over-long line", (p) => writeRaw(p, [header(), canonicalEncode({ ...pin(1), keyId: "k".repeat(200) }).padEnd(9000, " ")])],
]) {
  test(`a cache with ${name} is UNUSABLE as a whole (no entry is used) and reading never throws`, { skip: name === "a group-readable mode" && WIN_SKIP_MODES }, (t) => {
    const path = place(t); make(path);
    const read = readReaderPins(path, HISTORY);
    assert.equal(read.status, "UNUSABLE", JSON.stringify(read));
    assert.deepEqual([read.entries.length, read.conflicts.length], [0, 0]);
  });
}

test("a symlinked or hard-linked cache is UNUSABLE; an UNUSABLE cache is replaced by a fresh one on add", { skip: WIN_SKIP_SYMLINK }, (t) => {
  const path = place(t), real = path + ".real";
  writeRaw(real, [header(), canonicalEncode(pin(1))]);
  symlinkSync(real, path);
  assert.equal(readReaderPins(path, HISTORY).status, "UNUSABLE");
  rmSync(path); linkSync(real, path);
  assert.equal(readReaderPins(path, HISTORY).status, "UNUSABLE");
  rmSync(path); writeRaw(path, [header(OTHER), canonicalEncode(pin(9))]);
  const result = addReaderPin(path, HISTORY, pin(2));
  assert.equal(result.replacedUnusable, true);
  assert.deepEqual(readReaderPins(path, HISTORY).entries.map((e) => e.head.position), [2]);
});

test("over the entry bound the lowest (position, keyId) tuples are evicted first and reported", (t) => {
  const path = place(t);
  for (let i = 0; i < READER_PINS_MAX_ENTRIES; i += 1) addReaderPin(path, HISTORY, pin(i + 10), { fsync: false });
  const result = addReaderPin(path, HISTORY, pin(500), { fsync: false });
  assert.deepEqual(result.evicted, [{ position: 10, keyId: "k1" }]);
  const read = readReaderPins(path, HISTORY);
  assert.equal(read.entries.length, READER_PINS_MAX_ENTRIES);
  assert.equal(read.entries[0].head.position, 11);
  assert.equal(read.entries.at(-1).head.position, 500);
});

test("addReaderPin refuses a value that is not a /2 attestation", (t) => {
  const path = place(t);
  assert.throws(() => addReaderPin(path, HISTORY, { ...pin(1), version: "irontrellis-head-attestation/1" }), (e) => e.code === "INVALID_INPUT");
  assert.equal(readReaderPins(path, HISTORY).status, "ABSENT");
});

// Astra-Sec 20261110T205237Z item 3: bounds before any decoding, splitting or parsing.
test("a newline-dense cache just under 1 MiB is refused from one scan of its bytes, before any line is decoded or parsed", (t) => {
  const path = place(t);
  writeFileSync(path, Buffer.concat([Buffer.from(header() + "\n"), Buffer.alloc(READER_PINS_MAX_BYTES - header().length - 2, 0x0a)]), { mode: 0o600 });
  const started = process.hrtime.bigint();
  const read = readReaderPins(path, HISTORY);
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.deepEqual([read.status, read.reason], ["UNUSABLE", `over ${READER_PINS_MAX_ENTRIES} entries`]);
  assert.ok(ms < 200, `${ms} ms`);
  // One line more than the bound, in otherwise well-formed shape: still refused before parsing (the reason names the count).
  writeRaw(path, [header(), ...Array.from({ length: READER_PINS_MAX_ENTRIES + 1 }, () => "{")]);
  assert.equal(readReaderPins(path, HISTORY).reason, `over ${READER_PINS_MAX_ENTRIES} entries`);
  // A single over-long line is refused by the scan too (not "not strict JSON").
  writeRaw(path, [header(), "{" + " ".repeat(9000)]);
  assert.match(readReaderPins(path, HISTORY).reason, /over 8192 bytes/);
});

// Astra-Sec 20261110T205237Z item 4: an OK read names the digest of exactly the bytes it parsed.
test("an OK read carries the SHA-256 of exactly the bytes it parsed", async (t) => {
  const { createHash } = await import("node:crypto");
  const path = place(t);
  addReaderPin(path, HISTORY, pin(3));
  const read = readReaderPins(path, HISTORY);
  assert.equal(read.sha256, "0x" + createHash("sha256").update(readFileSync(path)).digest("hex"));
  assert.equal(readReaderPins(path + ".absent", HISTORY).sha256, undefined);
});

// MR-351 row 37 (reader-pins.ts, the custody check on the descriptor): Windows reports a synthetic mode (0666 for any
// writable file) and no POSIX owner, so there the cache is not refused for them (its folder's ACL protects it); elsewhere a
// group/other-readable cache, or one another user owns, is UNUSABLE. The win32 arm runs with process.platform reporting
// "win32" (natively on a Windows host); the owner rule is driven by a getuid that names another user.
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
function withUid(uid, fn) {
  const had = Object.hasOwn(process, "getuid"), saved = process.getuid;
  process.getuid = () => uid;
  try { return fn(); } finally { if (had) process.getuid = saved; else delete process.getuid; }
}
test("MR-351 row 37: on Windows a cache's synthetic mode and its owner are not held against it; elsewhere they make it UNUSABLE", async (t) => {
  const path = place(t);
  writeRaw(path, [header(), canonicalEncode(pin(1)), canonicalEncode(pin(2))], 0o644);
  const positions = (read) => read.entries.map((e) => e.head.position);
  // Contrast first: the POSIX rule (on a Windows host the mode it reports, 0666) refuses the cache as a whole.
  const posix = await asPlatform("linux", () => readReaderPins(path, HISTORY));
  assert.deepEqual([posix.status, posix.entries.length], ["UNUSABLE", 0], JSON.stringify(posix));
  const win = await asPlatform("win32", () => readReaderPins(path, HISTORY));
  assert.deepEqual([win.status, positions(win)], ["OK", [1, 2]], JSON.stringify(win));
  // The owner: a private cache, read by a process whose uid is not the file's.
  chmodSync(path, 0o600);
  const other = statSync(path).uid + 1;
  const posixOwner = await asPlatform("linux", () => withUid(other, () => readReaderPins(path, HISTORY)));
  assert.equal(posixOwner.status, "UNUSABLE", "elsewhere another user's cache is not used");
  const winOwner = await asPlatform("win32", () => withUid(other, () => readReaderPins(path, HISTORY)));
  assert.deepEqual([winOwner.status, positions(winOwner)], ["OK", [1, 2]], JSON.stringify(winOwner));
});
