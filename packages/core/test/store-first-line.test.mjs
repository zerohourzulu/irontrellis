// The first line of a history is refused like any other line (cloud audit P1 F2): INVALID_HISTORY names position 0, and a
// first record without a readable version that is not strict JSON gets the strict reason, not "unknown store format undefined".
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const { openHistoryStore } = await import("../src/store.ts");
const V1_HISTORY = fileURLToPath(new URL("../../../conformance/v1/histories/handover-v1.jsonl", import.meta.url));

const refusedAt = (t, firstLine, rest = []) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-first-line-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "h.jsonl");
  writeFileSync(path, [firstLine, ...rest].join("\n") + "\n");
  let caught;
  try { openHistoryStore(path, { acceptRollback: true }).state(); } catch (error) { caught = error; }
  assert.ok(caught !== undefined, "the history is refused");
  assert.equal(caught.code, "INVALID_HISTORY", caught.message);
  return caught;
};

test("a first record whose key carries a lone surrogate: INVALID_HISTORY at position 0 with the strict reason", (t) => {
  // The JSON text escapes the surrogate (\ud800), as stored bytes must; the key decodes to "version" + U+D800.
  const error = refusedAt(t, String.raw`{"version\ud800":"irontrellis-portable-file-store/1","previousHash":null,"event":{},"recordHash":"0x00"}`);
  assert.equal(error.detail?.position, 0, `the position is named: ${JSON.stringify(error.detail)}`);
  assert.match(error.message, /^first record is unparsable: a lone surrogate in a string at offset \d+/);
});

test("an unparsable first record and an unknown first-line format both name position 0; the label detail stays", (t) => {
  const broken = refusedAt(t, "{not json");
  assert.equal(broken.detail?.position, 0, `the position is named: ${JSON.stringify(broken.detail)}`);
  assert.match(broken.message, /^first record is unparsable: /);
  const lines = readFileSync(V1_HISTORY, "utf8").split("\n").filter((l) => l !== "");
  const unknown = refusedAt(t, lines[0].replace('"irontrellis-portable-file-store/1"', '"irontrellis-portable-file-store/3"'), lines.slice(1));
  assert.equal(unknown.detail?.position, 0, `the position is named: ${JSON.stringify(unknown.detail)}`);
  assert.ok(unknown.message.startsWith("unknown store format irontrellis-portable-file-store/3: "), unknown.message);
  assert.equal(unknown.detail.formatLabel.known, false);
});
