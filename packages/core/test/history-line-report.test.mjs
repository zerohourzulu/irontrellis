// F1C (founder decision 3): reportHistoryLines, the read-only line report behind `irontrellis verify --report-lines`. It reads a
// legacy or format-1 history to the end and lists every line that is not as it was written, with whether its record hash
// still matches, and it writes nothing (the file's bytes, modification time and directory listing are unchanged).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const { reportHistoryLines } = await import("../src/store.ts");
const here = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const D26 = readFileSync(here("../../mcp-gateway/test/fixtures/d26-snapshot-copy/ordinary/history.jsonl"), "utf8").split("\n").filter(Boolean);
const LEGACY = readFileSync(here("../../reference-0.2/tests/fixtures/handover-history.jsonl"), "utf8").split("\n").filter(Boolean);
const FORMAT2 = readFileSync(here("../../../conformance/v2-regenerated/histories/capacity-v2.jsonl"), "utf8");
const workspace = (t) => { const dir = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "f1c-report-")); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };
const once = (s, from, to) => { assert.ok(s.split(from).length === 2, from); return s.replace(from, () => to); };
const brief = (r) => r.findings.map((f) => { assert.equal(f.recordIndex, f.line - 1); return [f.line, f.kind, f.recordHashMatches]; });
const snapshot = (dir, path) => ({ bytes: readFileSync(path).toString("base64"), mtimeMs: statSync(path).mtimeMs, size: statSync(path).size, listing: readdirSync(dir).sort() });

test("F1C line report: every affected line of a format-1 history, read to the end, with its record-hash state; nothing written", (t) => {
  const dir = workspace(t), path = join(dir, "history.jsonl");
  const lines = [...D26];
  lines[1] = once(lines[1], '"data":{', '"data":{"principalId":"other",');      // line 2: a field twice
  lines[2] = lines[2].replaceAll('":', '": ');                                    // line 3: spacing differs, content as recorded
  lines[3] = lines[3] + "\r";                                                     // line 4: CRLF in an LF file
  lines[4] = once(lines[4], '"timestamp":1008', '"timestamp":1009');              // line 5: content changed, written as IronTrellis writes
  writeFileSync(path, lines.join("\n") + "\n");
  const before = snapshot(dir, path);
  const report = reportHistoryLines(path);
  assert.equal(report.format, "irontrellis-event/1");
  assert.equal(report.lines, 5);
  assert.deepEqual(brief(report), [[2, "DUPLICATE_FIELD", true], [3, "NOT_AS_WRITTEN", true], [4, "LINE_ENDING", true], [5, "CONTENT_CHANGED", false]]);
  for (const f of report.findings) assert.ok(f.sentence.length > 20 && f.sentence.endsWith("."), f.sentence);
  assert.deepEqual(snapshot(dir, path), before, "the report wrote nothing: bytes, modification time and directory listing unchanged");
});

test("F1C line report: a legacy history (24E+0, a reordered tagged entry) and a file without its last line ending", (t) => {
  const dir = workspace(t), path = join(dir, "history.jsonl");
  const lines = [...LEGACY];
  lines[24] = once(lines[24], '["number",24]', '["number",24E+0]');
  const rec = JSON.parse(lines[5]); rec.event[1].reverse(); lines[5] = JSON.stringify(rec);
  writeFileSync(path, lines.join("\n"));                                          // no LF after the last line
  const before = snapshot(dir, path);
  const report = reportHistoryLines(path);
  assert.equal(report.format, "continuity-event/0.2");
  assert.deepEqual(brief(report), [[6, "NOT_AS_WRITTEN", true], [25, "NOT_AS_WRITTEN", true], [26, "INCOMPLETE", null]]);
  assert.deepEqual(snapshot(dir, path), before);
});

test("F1C line report: genuine histories list nothing; a format-2 history is named and not reported; an all-CRLF file lists nothing", (t) => {
  const dir = workspace(t);
  const write = (name, text) => { const p = join(dir, name); writeFileSync(p, text); return p; };
  assert.deepEqual(brief(reportHistoryLines(write("f1.jsonl", D26.join("\n") + "\n"))), []);
  assert.deepEqual(brief(reportHistoryLines(write("legacy.jsonl", LEGACY.join("\n") + "\n"))), []);
  assert.deepEqual(brief(reportHistoryLines(write("crlf.jsonl", D26.join("\r\n") + "\r\n"))), []);
  const f2 = reportHistoryLines(write("f2.jsonl", FORMAT2));
  assert.equal(f2.format, "irontrellis-event/2");
  assert.deepEqual(f2.findings, []);
  assert.equal(reportHistoryLines(write("empty.jsonl", "")).lines, 0);
});
