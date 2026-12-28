// F1C: legacy (continuity-0.2) and format-1 history lines must be canonical I-JSON. A line that names a member twice, at
// any depth, is refused ("record N: duplicate key"), and a line that is not byte for byte the line its format's writer
// writes for the value it holds is refused ("record N: not in canonical form"). The writer's line forms are frozen
// (store.ts format1LineV1, legacyLineV1) and pinned here to every genuine line the repository and the released sources
// hold. The shared case file is also read by python/tests/test_history_line_form.py, so both readers give the same verdicts.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const store = await import("../src/store.ts");
const { canonicalEncode } = await import("../src/canonical.ts");
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { buildLineCases, casesText, CASES_PATH } = await import("./support/f1c-line-cases.mjs");

const F1 = "irontrellis-event/1", LEGACY = "continuity-event/0.2";
const here = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const workspace = (t) => { const dir = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "f1c-")); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };
// The F1C refusals start with a short reason (kept for scripts) and go on in plain words (store.ts LINE_REFUSALS); the rows
// compare the short reason, and "F1C plain words" checks the full text once.
const short = (message) => typeof message === "string" ? message.replace(/^((?:record \d+: )?(?:duplicate key|not in canonical form|line ending differs from record 0))\. [\s\S]*$/, "$1") : message;
const refusal = (error) => ({ code: error?.code, message: short(error?.message), position: error?.detail?.position });

// ---------------------------------------------------------------- golden: the frozen line forms
test("F1C golden: format1LineV1 and legacyLineV1 rebuild every genuine writer line byte for byte (269 format-1, 236 legacy)", () => {
  const rows = readFileSync(here("./fixtures/f1c/genuine-lines-v1.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const count = { [F1]: 0, [LEGACY]: 0 };
  for (const row of rows) {
    assert.equal(sha256(row.line), row.sha256, row.seenIn[0]);
    const record = JSON.parse(row.line);
    // The reader's form check (one docs sample carries an illustrative record hash, so the hash is not checked here).
    const read = store.parseReadOnlyRecord(row.line, row.format);
    const rebuilt = row.format === F1 ? store.format1LineV1(record.version, record.previousHash, read.event, record.recordHash)
      : store.legacyLineV1(record.version, record.previousHash, untag(record.event), record.recordHash);
    assert.equal(rebuilt, row.line, row.seenIn[0]);
    count[row.format] += 1;
  }
  assert.deepEqual(count, { [F1]: 269, [LEGACY]: 236 });
  // The pinned list: any change to the fixture is a change to this hash.
  assert.equal(sha256(rows.map((r) => r.sha256).sort().join("\n")), GOLDEN_LIST_SHA256);
});
/** The legacy tagged-tuple decoding (Continuity 0.2 reference store), for the golden test only. */
const untag = ([tag, body]) => tag === "null" ? null : tag === "bigint" ? BigInt(body) : tag === "array" ? body.map(untag)
  : tag === "object" ? body.reduce((o, [k, v]) => Object.defineProperty(o, k, { value: untag(v), enumerable: true }), Object.create(null)) : body;
const GOLDEN_LIST_SHA256 = "a3226ee872dd569193b0595b23d14b8f96def7eb264fb3c933b009a71e407737";

// ---------------------------------------------------------------- the shared cases (TypeScript side)
test("F1C cases: the committed case file is what the case builder produces", async () => {
  assert.equal(readFileSync(CASES_PATH, "utf8"), casesText(await buildLineCases()));
});
test("F1C cases: every shared line case gets its verdict from the line reader", () => {
  const { cases } = JSON.parse(readFileSync(CASES_PATH, "utf8"));
  const wrong = [];
  for (const c of cases) {
    let got;
    try { store.parseLine(c.line, c.format, c.previousHash, c.position); got = "accept"; } catch (error) {
      if (error?.code !== "INVALID_HISTORY") throw error;
      got = short(error.message) === "duplicate key" || short(error.message) === "not in canonical form" ? short(error.message) : "refuse";
      if (c.expect === "refuse") got = "refuse";
    }
    if (got !== c.expect) wrong.push(c.id + ": expected " + c.expect + ", got " + got);
  }
  assert.deepEqual(wrong, []);
  assert.equal(cases.length, 72);
});

test("F1C plain words: each refusal keeps its short reason first, then says what is wrong, that the file is unchanged, and what to do", (t) => {
  const { LINE_REFUSALS } = store;
  for (const [key, reason] of [["duplicateKey", "duplicate key"], ["notCanonical", "not in canonical form"], ["lineEnding", "line ending differs from record 0"]]) {
    const text = LINE_REFUSALS[key];
    assert.ok(text.startsWith(reason + ". "), key);
    assert.match(text, /IronTrellis has not changed the file\./, key);
    assert.match(text, /irontrellis verify --report-lines/, key);
  }
  assert.match(LINE_REFUSALS.notCanonical, /record hash still matches, so the content is what was recorded/);
  assert.match(LINE_REFUSALS.duplicateKey, /A field appears twice in this line/);
  // On the real read path the whole text follows "record N: ".
  const path = withLine(t, D26, 2, caseLine("format1/duplicate-event-type"));
  try { const s = store.openHistoryStore(path, { inspect: true }); s.state(); s.close(); assert.fail("opened"); } catch (error) { assert.equal(error.message, "record 2: " + LINE_REFUSALS.duplicateKey); }
});

// ---------------------------------------------------------------- the real read path: open, verify, genesis hint
const D26 = here("../../mcp-gateway/test/fixtures/d26-snapshot-copy/ordinary/history.jsonl");
const LEGACY_FIXTURE = here("../../reference-0.2/tests/fixtures/handover-history.jsonl");
const FORMAT2_FIXTURE = here("../../../conformance/v2-regenerated/histories/capacity-v2.jsonl");
const caseLine = (id) => JSON.parse(readFileSync(CASES_PATH, "utf8")).cases.find((c) => c.id === id).line;
const withLine = (t, source, index, line, name = "h.jsonl") => {
  const lines = readFileSync(source, "utf8").split("\n").filter((l) => l.length > 0);
  lines[index] = line;
  const path = join(workspace(t), name);
  writeFileSync(path, lines.join("\n") + "\n");
  return path;
};
const openRefusal = (path) => { try { const s = store.openHistoryStore(path, { inspect: true }); try { s.state(); } finally { s.close(); } return { ok: true }; } catch (error) { return refusal(error); } };

const DUPLICATES = ["duplicate-top-recordHash", "duplicate-event-type", "duplicate-data-controllerId", "duplicate-data-initialControlEpoch", "duplicate-deep-controlAuthorization-keyId"];
for (const id of DUPLICATES) {
  test("F1C open: a format-1 line with a " + id.replace("duplicate-", "duplicate ") + " (the first one differs) is refused: record 2: duplicate key", (t) => {
    const path = withLine(t, D26, 2, caseLine("format1/" + id));
    assert.deepEqual(openRefusal(path), { code: "INVALID_HISTORY", message: "record 2: duplicate key", position: 2 });
  });
}
const VARIANTS = ["space-after-colons", "space-after-commas", "leading-space", "trailing-spaces", "u-escape-of-a-plain-character", "escaped-slash", "number-1.0", "number-1e0", "number-1.006e3", "key-order-top", "key-order-event", "key-order-data"];
for (const id of VARIANTS) {
  test("F1C open: a format-1 line respelled (" + id + ") is refused: record 2: not in canonical form", (t) => {
    const path = withLine(t, D26, 2, caseLine("format1/" + id));
    assert.deepEqual(openRefusal(path), { code: "INVALID_HISTORY", message: "record 2: not in canonical form", position: 2 });
  });
}
test("F1C line 0 is parsed once: the open path's format selection and replay share one JSON.parse of it (format 1, legacy, format 2)", (t) => {
  for (const source of [D26, LEGACY_FIXTURE, FORMAT2_FIXTURE]) {
    const line0 = readFileSync(source, "utf8").split("\n")[0];
    const path = withLine(t, source, 0, line0);
    const parse = JSON.parse;
    let calls = 0;
    JSON.parse = function counted(text, ...rest) { if (text === line0) calls += 1; return parse.call(this, text, ...rest); };
    try { const s = store.openHistoryStore(path, { inspect: true }); try { s.state(); } finally { s.close(); } }
    finally { JSON.parse = parse; }
    assert.equal(calls, 1, source);
  }
});
test("F1C line endings and line 0: every shared file row (all LF or all CRLF as record 0; line 0's duplicate names refused in every format)", (t) => {
  const { files } = JSON.parse(readFileSync(CASES_PATH, "utf8"));
  const wrong = [];
  for (const row of files) {
    const path = join(workspace(t), "h.jsonl");
    writeFileSync(path, row.text);
    const got = openRefusal(path);
    const want = row.expect.ok ? { ok: true } : { code: "INVALID_HISTORY", message: "record " + row.expect.position + ": " + row.expect.reason, position: row.expect.position };
    if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(row.id + ": " + JSON.stringify(got));
  }
  assert.deepEqual(wrong, []);
  assert.equal(files.length, 22);
});
for (const [id, message] of [["duplicate-top-recordHash", "duplicate key"], ["duplicate-top-same-value", "duplicate key"], ["space-after-colons", "not in canonical form"], ["number-24E+0", "not in canonical form"], ["number-24.0", "not in canonical form"], ["key-order-top", "not in canonical form"], ["tagged-entry-order", "not in canonical form"], ["u-escape-of-a-plain-character", "not in canonical form"]]) {
  test("F1C open: a legacy line (" + id + ") is refused: record 24: " + message, (t) => {
    const path = withLine(t, LEGACY_FIXTURE, 24, caseLine("legacy/" + id));
    assert.deepEqual(openRefusal(path), { code: "INVALID_HISTORY", message: "record 24: " + message, position: 24 });
  });
}
test("F1C open: the genuine files still open, and verify() of an open handle refuses a line respelled afterwards", (t) => {
  for (const source of [D26, LEGACY_FIXTURE]) assert.deepEqual(openRefusal(withLine(t, source, 0, readFileSync(source, "utf8").split("\n")[0])), { ok: true });
  const path = withLine(t, D26, 2, readFileSync(D26, "utf8").split("\n")[2]);
  const handle = store.openHistoryStore(path, { inspect: true });
  t.after(() => handle.close());
  writeFileSync(path, readFileSync(path, "utf8").replace('"timestamp":1006,', '"timestamp":1.006e3,'));
  let outcome;
  try { outcome = handle.verify(); } catch (error) { outcome = refusal(error); }
  assert.deepEqual(outcome, { code: "INVALID_HISTORY", message: "record 2: not in canonical form", position: 2 });
});
test("F1C genesis hint: readGenesisLine reads line 0 with the same rules (a duplicate or respelled line 0 gives no hint)", (t) => {
  const genuine = readFileSync(D26, "utf8").split("\n")[0];
  assert.equal(store.readGenesisLine(withLine(t, D26, 0, genuine, "a.jsonl"))?.format, F1);
  assert.equal(store.readGenesisLine(withLine(t, D26, 0, genuine.replace('{"version"', '{"recordHash":"0x' + "00".repeat(32) + '","version"'), "b.jsonl")), undefined);
  assert.equal(store.readGenesisLine(withLine(t, D26, 0, genuine.replaceAll('":', '": '), "c.jsonl")), undefined);
  const legacy = readFileSync(LEGACY_FIXTURE, "utf8").split("\n")[0];
  assert.equal(store.readGenesisLine(withLine(t, LEGACY_FIXTURE, 0, legacy, "d.jsonl"))?.format, LEGACY);
  assert.equal(store.readGenesisLine(withLine(t, LEGACY_FIXTURE, 0, legacy + " ", "e.jsonl")), undefined);
});

// ---------------------------------------------------------------- writer round trip (seeded)
const SEED = Number(process.env.F1C_SEED ?? 20261119);
const mulberry32 = (a) => () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const CHARS = ["a", "Z", "0", " ", '"', String.fromCharCode(92), "/", String.fromCharCode(0), String.fromCharCode(9), String.fromCharCode(10), String.fromCharCode(13), String.fromCharCode(8), String.fromCharCode(12), String.fromCharCode(31), String.fromCharCode(0x7f), String.fromCharCode(0xe9), String.fromCharCode(0x4e2d), String.fromCharCode(0x2028), String.fromCharCode(0xfffd), String.fromCodePoint(0x1f600), String.fromCharCode(0xe000)];
const KEYS = ["a", "b", "data", "id", "Z", "0", "1", "2", "10", "007", "-1", "4294967294", "4294967295", "__proto__", "constructor", String.fromCharCode(0xe9), String.fromCodePoint(0x1f600), String.fromCharCode(0xfffd), "a b", ""];
function randomValue(rand, depth, format) {
  const pick = rand();
  if (depth > 3 || pick < 0.35) {
    const kind = Math.floor(rand() * 6);
    if (kind === 0) return Array.from({ length: Math.floor(rand() * 6) }, () => CHARS[Math.floor(rand() * CHARS.length)]).join("");
    if (kind === 1) return Math.floor(rand() * Number.MAX_SAFE_INTEGER) * (format === F1 && rand() < 0.2 ? -1 : 1) || 0;
    if (kind === 2) return BigInt(Math.floor(rand() * 1e15)) * 10n ** BigInt(Math.floor(rand() * 40));
    if (kind === 3) return rand() < 0.5;
    if (kind === 4) return null;
    return Math.floor(rand() * 1000);
  }
  if (pick < 0.6) return Array.from({ length: Math.floor(rand() * 4) }, () => randomValue(rand, depth + 1, format));
  const record = {};
  for (let i = Math.floor(rand() * 5); i > 0; i -= 1) Object.defineProperty(record, KEYS[Math.floor(rand() * KEYS.length)], { value: randomValue(rand, depth + 1, format), enumerable: true, writable: true, configurable: true });
  return record;
}
test("F1C round trip: lines the real writer writes for seeded random events read back, byte for byte and value for value (seed " + SEED + ")", (t) => {
  t.diagnostic("F1C_SEED=" + SEED + " (override with the F1C_SEED environment variable)");
  const rand = mulberry32(SEED);
  let lines = 0;
  for (const format of [F1, LEGACY]) {
    let previousHash = null;
    for (let position = 0; position < 400; position += 1) {
      const event = { id: "event:" + position, type: "RANDOM", timestamp: position, data: randomValue(rand, 0, format) };
      const { bytes, recordHash } = store.encodeLine(format, previousHash, event, position);
      const text = bytes.toString("utf8");
      assert.ok(text.endsWith("\n") && !text.slice(0, -1).includes("\n"), "one LF-terminated line");
      const line = text.slice(0, -1);
      const parsed = store.parseLine(line, format, previousHash, position);
      assert.equal(parsed.recordHash, recordHash);
      assert.equal(canonicalEncode(parsed.event), canonicalEncode(event), "seed " + SEED + ", " + format + " position " + position);
      store.parseReadOnlyRecord(line, format);
      previousHash = recordHash;
      lines += 1;
    }
  }
  assert.equal(lines, 800);
});
test("F1C round trip: the format-1 test-tooling store writes histories its own reader opens", (t) => {
  const path = join(workspace(t), "tooling.jsonl");
  const genesis = JSON.parse(readFileSync(D26, "utf8").split("\n")[0]).event;
  const s = store.createHistoryStore(path, [genesis], { allowUnpinned: true, [FORMAT1_TEST_TOOLING]: true });
  s.close();
  assert.equal(readFileSync(path, "utf8"), readFileSync(D26, "utf8").split("\n")[0] + "\n");
  assert.deepEqual(openRefusal(path), { ok: true });
});

// ---------------------------------------------------------------- negative fixture inventory
test("F1C inventory: the deliberately malformed store regressions keep refusing (one changed: legacy-tagged-number-exponent)", (t) => {
  const dir = here("../../../fuzz/regressions/store");
  const seen = {};
  for (const name of readdirSync(dir).sort()) {
    const regression = JSON.parse(readFileSync(join(dir, name), "utf8"));
    const w = workspace(t);
    for (const [file, spec] of Object.entries(regression.input.files)) writeFileSync(join(w, file), spec.text);
    try { const s = store.openHistoryStore(join(w, "history.jsonl"), { inspect: true }); seen[name] = { ok: true, events: s.state().events.length }; s.close(); }
    catch (error) { seen[name] = refusal(error); }
  }
  assert.deepEqual(seen, {
    "first-defect-in-file-order.json": { code: "INVALID_HISTORY", message: "history rejected at position 3: EVENT_ID_DUPLICATE (event id event:rotation:5 already accepted)", position: 3 },
    "legacy-history-in-format-1-file.json": { code: "INVALID_HISTORY", message: "history rejected at position 0: EVENT_DATA_INVALID ($.data.ownerKeys: is required)", position: 0 },
    // Changed by F1C: accepted before (24E+0 read as the number 24); the line is not the legacy writer's.
    "legacy-tagged-number-exponent.json": { code: "INVALID_HISTORY", message: "record 24: not in canonical form", position: 24 },
    "negative-zero-in-store-line.json": { code: "INVALID_HISTORY", message: "record 3: record is not canonical: Canonical number at $.event.data.grant.constraints.maxDelegationDepth must be a signed safe integer other than negative zero.", position: 3 },
    "pin-attestation-null.json": { ok: true, events: 7 },
    "pin-previous-pin-null.json": { ok: true, events: 7 },
  });
});
