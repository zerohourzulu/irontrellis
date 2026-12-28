// One rule for a line of a local anchor log. Three readers use it: the anchor log target (store and verify), the reader of
// a whole text (held replay) and the reader of one line (the bounded inspect snapshot). Each line of the table goes through
// all three: the same entry, or the same refusal with the same line number.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { ANCHOR_LINE_LIMIT, localAnchorLog, parseInspectAnchorEntry, parseInspectAnchorLog } = await import("../src/anchor.ts");

const attestation = { head: { hash: "0x" + "ab".repeat(32), position: 3, canonicalTime: 40 }, keyId: "key:1", signature: "0x00" };
const entry = (change = {}, more = {}) => ({ attestation: { ...attestation, ...change }, receivedAt: 50, ...more });
const head = (change) => entry({ head: { ...attestation.head, ...change } });
const text = JSON.stringify;
const without = (value, name) => { const copy = { ...value }; delete copy[name]; return copy; };
const MAX = Number.MAX_SAFE_INTEGER, TWO_BYTES = String.fromCharCode(0xe9);
/** A valid line of exactly `bytes` bytes; the filler is a character of two bytes in UTF-8, so characters are not bytes. */
const sized = (bytes) => { const room = bytes - Buffer.byteLength(text(entry({ note: "" }))); return text(entry({ note: TWO_BYTES.repeat(room >> 1) + "x".repeat(room % 2) })); };

const ACCEPTED = [
  ["an entry", text(entry())], ["no time of receipt", text(without(entry(), "receivedAt"))], ["position and times 0", text(entry({ head: { ...attestation.head, position: 0, canonicalTime: 0 } }, { receivedAt: 0 }))],
  ["the largest numbers", text(entry({ head: { ...attestation.head, position: MAX, canonicalTime: MAX } }, { receivedAt: MAX }))], ["further fields", text(entry({ stateRoot: "0x01" }, { other: true }))],
  ["spaces and a carriage return around it", "  " + text(entry()) + " \r"], ["exactly the limit of bytes", sized(ANCHOR_LINE_LIMIT)],
];
const MALFORMED = [
  ["an empty line", ""], ["not JSON", "{"], ["null", "null"], ["a list", text([entry()])], ["a string", text("entry")],
  ["no attestation", text(without(entry(), "attestation"))], ["the attestation is a list", text({ attestation: [], receivedAt: 1 })], ["no head", text({ attestation: without(attestation, "head") })],
  ["the head is null", text(entry({ head: null }))], ["no hash", text(head({ hash: undefined }))], ["the hash is a number", text(head({ hash: 1 }))],
  ["no position", text(head({ position: undefined }))], ["the position is text", text(head({ position: "3" }))], ["the position is below 0", text(head({ position: -1 }))],
  ["the position is -0", text(head({ position: 987654321 })).replace(":987654321", ":-0")], ["the position is a fraction", text(head({ position: 1.5 }))], ["the position is too large", text(head({ position: MAX + 1 }))],
  ["no time of the head", text(head({ canonicalTime: undefined }))], ["the time of the head is -0", text(head({ canonicalTime: 987654321 })).replace(":987654321", ":-0")], ["no key id", text(entry({ keyId: undefined }))],
  ["the key id is a number", text(entry({ keyId: 7 }))], ["the time of receipt is null", text(entry({}, { receivedAt: null }))], ["the time of receipt is text", text(entry({}, { receivedAt: "50" }))],
  ["the time of receipt is -0", text(entry({}, { receivedAt: 987654321 })).replace(":987654321", ":-0")],
];
const good = text(entry());

/** What each reader answers for `line` as the third line of a log: the entry, or the refusal. */
function answers(t, line) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-anchor-line-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "h.jsonl.anchors"), whole = [good, good, line, good].join("\n") + "\n";
  writeFileSync(path, whole);
  const answer = (read) => { try { return { entry: read() }; } catch (error) { return { name: error.constructor.name, code: error.code, message: error.message, detail: error.detail }; } };
  return { path, readers: {
    "the anchor log target": answer(() => localAnchorLog(path).entries()[2]),
    "a whole text": answer(() => parseInspectAnchorLog(whole, path)[2]),
    "one line": answer(() => parseInspectAnchorEntry(line, path, 2)),
  } };
}

test("a valid line of the anchor log gives the same entry in all three readers", (t) => {
  for (const [what, line] of ACCEPTED) {
    const { readers } = answers(t, line), value = JSON.parse(line);
    for (const [reader, got] of Object.entries(readers)) {
      assert.deepEqual(got, { entry: { attestation: value.attestation, ...("receivedAt" in value ? { receivedAt: value.receivedAt } : {}) } }, what + ": " + reader);
      assert.ok(Object.isFrozen(got.entry), what + ": " + reader + ": frozen");
    }
  }
});

test("a malformed line of the anchor log gets the same refusal, with its line number, from all three readers", (t) => {
  for (const [what, line] of MALFORMED) {
    const { path, readers } = answers(t, line);
    for (const [reader, got] of Object.entries(readers)) {
      assert.deepEqual(got, { name: "EngineError", code: "ANCHOR_LOG_UNREADABLE", message: "anchor log " + path + " line 3 is not an anchor log entry", detail: { location: path, line: 3 } }, what + ": " + reader);
    }
  }
});

test("a line of the anchor log over the limit of bytes gets the same refusal from all three readers, before it is parsed", (t) => {
  for (const [what, line] of [["valid, one byte over", sized(ANCHOR_LINE_LIMIT + 1)], ["not JSON, one byte over", "{".repeat(ANCHOR_LINE_LIMIT + 1)]]) {
    const { path, readers } = answers(t, line);
    for (const [reader, got] of Object.entries(readers)) {
      assert.deepEqual(got, { name: "EngineError", code: "ANCHOR_LOG_UNREADABLE", message: "anchor log " + path + " line 3 exceeds 65536 bytes", detail: { location: path, line: 3, cause: "LINE_TOO_LONG" } }, what + ": " + reader);
    }
  }
});
