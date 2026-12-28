// MR-428 item 1 (Fable review of ea859003, Open 1 of the S05a-v2 notes): a member named twice in a format-2 line is one fault,
// so it is refused with one closed reason, DUPLICATE_KEY, with its line's position, on every line. Before the fix only line 0
// gave DUPLICATE_KEY (readFirstLine's scan); a later line went to the strict parser, whose refusal was UNPARSABLE (parserCode
// DUPLICATE_KEY, which the record wrappers in store.ts applyLines and s1/foundation.ts scanHistory do not pass on), so the
// operator saw UNPARSABLE. Also pinned here (already right at ea859003, a guard): INVALID_UTF8 with its position on every line.
//
// The faults are the AT-M20 generator's own edits (verification/testing/mem52-mac/generate-m20.py, sha256 780fba74..., its
// changed() for duplicateKey and invalidUtf8), ported byte for byte, at the generator's three positions (0, the middle line,
// the last line) of a repository format-2 history. With MR428_M20_CORPUS set to the M20 corpus directory (the one holding
// generate-m20.py, cases.jsonl and seeds/), the M20 cases themselves (format2-duplicateKey-0/-307/-613,
// format2-invalidUtf8-0/-307/-613) are rebuilt from the seed, checked against the generator's sha256 in cases.jsonl, and read.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const { loadBytes, readFirstLine, lineFormatOf, parseLine } = await import("../src/store.ts");
const { defaultReplayHooks } = await import("../src/replay.ts");
const { replayHeldWithCombinedOwner } = await import("../src/replay-held-combined-owner.ts");
const { scanHistory } = await import("../src/s1/foundation.ts");
const { LINE_REFUSALS } = await import("../src/history-reader-text.ts");

const SOURCE = fileURLToPath(new URL("../../../conformance/v2-regenerated/histories/rich-v2.jsonl", import.meta.url));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** generate-m20.py changed(kind, line), for the two kinds this finding is about (Buffers in, a Buffer out). */
function changed(kind, line) {
  if (kind === "invalidUtf8") {
    // re.search(rb'"event":\{.*?"id":"', line).end(), then that one byte becomes 0xFF.
    const m = /"event":\{.*?"id":"/.exec(line.toString("latin1"));
    assert.ok(m, "the line has an event id");
    const start = m.index + m[0].length;
    return Buffer.concat([line.subarray(0, start), Buffer.from([0xff]), line.subarray(start + 1)]);
  }
  if (kind === "duplicateKey") {
    // line.replace(b'"event":', b'"version":"irontrellis-portable-file-store/2","event":', 1)
    const at = line.indexOf('"event":');
    assert.ok(at >= 0, "the line has an event member");
    return Buffer.concat([line.subarray(0, at), Buffer.from('"version":"irontrellis-portable-file-store/2",'), line.subarray(at)]);
  }
  throw new Error("unknown kind " + kind);
}
/** generate-m20.py chunks(case, lines) for a fault case: every line, the one at position edited, each followed by LF. */
function faultCase(history, kind, position) {
  assert.equal(history.at(-1), 0x0a, "the seed ends with LF");
  const lines = [];
  for (let from = 0; from < history.length - 1;) { const lf = history.indexOf(0x0a, from); const end = lf === -1 ? history.length - 1 : lf; lines.push(history.subarray(from, end)); from = end + 1; }
  const out = [];
  lines.forEach((line, i) => { const edit = i === position ? changed(kind, line) : line; if (i === position) assert.notDeepEqual(edit, line, "the edit changes the line, as the generator asserts"); out.push(edit, Buffer.from("\n")); });
  return { bytes: Buffer.concat(out), count: lines.length };
}
const shape = (error) => ({ code: error?.code, message: error?.message, detail: JSON.parse(JSON.stringify(error?.detail ?? null)) });
/** The three Core readers M20 drives (verification/testing/mem52-mac/m20-readers.mjs): the whole-file replay (store.ts
 * loadBytes, applyLines' record wrapper), the held replay of the timed commands (replay-held-combined-owner.ts) and the bounded
 * scan alone (s1/foundation.ts scanHistory, its record wrapper). Each gives its refusal's code, message and detail. */
function readers(t, bytes) {
  const dir = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "mr428-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "history.jsonl");
  writeFileSync(file, bytes, { mode: 0o600 });
  const caught = (fn) => { try { fn(); } catch (error) { if (typeof error?.code !== "string" || error.code.startsWith("ERR_")) throw error; return shape(error); } return { accepted: true }; };
  const ordinary = caught(() => { const r = loadBytes(bytes, defaultReplayHooks); if (r.error) throw r.error; });
  const fd = openSync(file, "r");
  try {
    const held = caught(() => { const r = replayHeldWithCombinedOwner(fd); r.recordView?.close(); });
    const scanned = caught(() => scanHistory(fd, { lineFormatOf, readFirstLine, parseLine, onLine() {} }));
    return { ordinary, held, scanned };
  } finally { closeSync(fd); }
}
const EXPECT = {
  duplicateKey: (p) => ({ code: "INVALID_HISTORY", message: `record ${p}: ${LINE_REFUSALS.duplicateKey}`, detail: { position: p, reason: "DUPLICATE_KEY" } }),
  invalidUtf8: (p) => ({ code: "INVALID_HISTORY", message: `record ${p}: not valid UTF-8`, detail: { position: p, reason: "INVALID_UTF8" } }),
};
function assertSame(got, kind, position, label) {
  const want = EXPECT[kind](position);
  for (const reader of ["ordinary", "held", "scanned"]) assert.deepEqual(got[reader], want, `${label}: ${reader} gives ${want.detail.reason} at ${position}`);
}

test("MR-428 control: the unedited repository history reads in all three readers (so a refusal below is the edit's)", (t) => {
  const got = readers(t, readFileSync(SOURCE));
  assert.deepEqual(got, { ordinary: { accepted: true }, held: { accepted: true }, scanned: { accepted: true } });
});

const source = readFileSync(SOURCE);
const sourceLines = source.toString("latin1").trimEnd().split("\n").length;
const POSITIONS = [0, Math.floor(sourceLines / 2), sourceLines - 1];
for (const kind of ["duplicateKey", "invalidUtf8"]) {
  test(`MR-428 ${kind}: the generator's edit at line 0, the middle line and the last line gives ${EXPECT[kind](0).detail.reason} with that line's position in every reader`, (t) => {
    assert.equal(sourceLines > 2, true, "three distinct positions");
    for (const position of POSITIONS) {
      const { bytes, count } = faultCase(source, kind, position);
      assert.equal(count, sourceLines);
      assertSame(readers(t, bytes), kind, position, `rich-v2 ${kind}-${position}`);
    }
  });
}

// The AT-M20 cases themselves, from the M20 corpus (outside the repository: its signed seed is not checked in).
const CORPUS = process.env.MR428_M20_CORPUS;
test("MR-428 AT-M20 cases format2-duplicateKey-0/-307/-613 and format2-invalidUtf8-0/-307/-613: each rebuilt case has the generator's sha256 and reads as DUPLICATE_KEY or INVALID_UTF8 at its position", (t) => {
  if (CORPUS === undefined || !existsSync(join(CORPUS, "cases.jsonl"))) {
    t.skip("MR428_M20_CORPUS does not name the M20 corpus directory (cases.jsonl, seeds/format2/history.jsonl); the repository-history cases above cover the same edits");
    return;
  }
  const rows = new Map(readFileSync(join(CORPUS, "cases.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).map((r) => [r.id, r]));
  const seed = readFileSync(join(CORPUS, "seeds", "format2", "history.jsonl"));
  const seen = [];
  for (const kind of ["duplicateKey", "invalidUtf8"]) {
    for (const position of [0, 307, 613]) {
      const id = `format2-${kind}-${position}`, row = rows.get(id);
      assert.ok(row, id + " is a case of the corpus");
      assert.equal(row.position, position);
      const { bytes } = faultCase(seed, kind, position);
      assert.equal(sha256(bytes), row.sha256, id + ": the rebuilt bytes are the generator's case");
      assertSame(readers(t, bytes), kind, position, id);
      seen.push(id);
    }
  }
  assert.equal(seen.length, 6);
});
