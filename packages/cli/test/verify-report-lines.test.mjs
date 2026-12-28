// F1C (founder decision 3): `irontrellis verify --report-lines` lists every line of a legacy or format-1 history that is not as
// it was written, reads to the end, and writes nothing. The plain refusal of an ordinary verify points to it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const D26 = readFileSync(fileURLToPath(new URL("../../mcp-gateway/test/fixtures/d26-snapshot-copy/ordinary/history.jsonl", import.meta.url)), "utf8").split("\n").filter(Boolean);
const cli = (...args) => spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", timeout: 60_000, env: { ...process.env, NO_COLOR: "1" } });
const tempDir = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-report-lines-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };
const once = (s, from, to) => { assert.equal(s.split(from).length, 2, from); return s.replace(from, () => to); };
const state = (dir, path) => ({ bytes: readFileSync(path).toString("base64"), mtimeMs: statSync(path).mtimeMs, listing: readdirSync(dir).sort() });
const damaged = (dir) => {
  const lines = [...D26];
  lines[1] = once(lines[1], '"data":{', '"data":{"principalId":"other",');
  lines[2] = lines[2].replaceAll('":', '": ');
  const path = join(dir, "history.jsonl");
  writeFileSync(path, lines.join("\n") + "\n");
  return path;
};

test("verify --report-lines lists each affected line with its record-hash state, exits 1, and writes nothing", (t) => {
  const dir = tempDir(t), path = damaged(dir), before = state(dir, path);
  const json = cli("verify", "--history", path, "--report-lines", "--json");
  assert.equal(json.status, 1, json.stderr);
  const out = JSON.parse(json.stdout);
  assert.equal(out.ok, false);
  assert.deepEqual(out.reportLines.findings.map((f) => [f.line, f.recordIndex, f.kind, f.recordHashMatches]), [[2, 1, "DUPLICATE_FIELD", true], [3, 2, "NOT_AS_WRITTEN", true]]);
  const text = cli("verify", "--history", path, "--report-lines");
  assert.equal(text.status, 1, text.stderr);
  assert.match(text.stdout, /line 2 \(record 1\): a field appears twice; record hash matches\./);
  assert.match(text.stdout, /line 3 \(record 2\): not as it was written; record hash matches\. The record hash still matches, so the content is what was recorded/);
  assert.match(text.stdout, /2 lines listed\. IronTrellis has not changed the file, and this release will not read it until these lines are as they were written\. Where the record hash matches, the recorded events are intact and only how the line is written differs\. Where it does not match, the content was changed\. Restore the original from a backup or snapshot\./);
  assert.deepEqual(state(dir, path), before, "nothing written: bytes, modification time and directory listing (no pin, lock or side file) unchanged");
});

test("verify --report-lines on a genuine history lists nothing and exits 0; with an override option it is refused before anything is written", (t) => {
  const dir = tempDir(t), path = join(dir, "history.jsonl");
  writeFileSync(path, D26.join("\n") + "\n");
  const before = state(dir, path);
  const ok = cli("verify", "--history", path, "--report-lines");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /every line is as it was written/);
  for (const extra of [["--accept-rollback"], ["--no-remote"], ["--allow-unpinned"]]) {
    const both = cli("verify", "--history", path, "--report-lines", ...extra, "--reason", "test: --report-lines takes no override");
    assert.notEqual(both.status, 0, extra.join(" "));
    assert.match(`${both.stdout}\n${both.stderr}`, /--report-lines is read only and takes none of verify's overrides/);
    assert.deepEqual(state(dir, path), before, extra.join(" ") + ": nothing written (no disposition log either)");
  }
});

test("a plain verify refuses the first affected line in plain words and points to --report-lines", (t) => {
  const dir = tempDir(t), path = damaged(dir);
  const r = cli("verify", "--history", path, "--no-remote", "--allow-unpinned");
  assert.equal(r.status, 1);
  const all = `${r.stdout}\n${r.stderr}`;
  assert.match(all, /record 1: duplicate key\. A field appears twice in this line/);
  assert.match(all, /IronTrellis has not changed the file\./);
  assert.match(all, /irontrellis verify --report-lines/);
});

test("verify --report-lines on a format-2 history never says ok: null when nothing was checked, the refusal when a line cannot be read", (t) => {
  const dir = tempDir(t), path = join(dir, "history.jsonl");
  for (const args of [["init"], ["agent", "create", "bea"]]) assert.equal(cli(...args, "--history", path).status, 0, args.join(" "));
  const healthy = cli("verify", "--history", path, "--report-lines", "--json");
  assert.equal(healthy.status, 0, healthy.stdout);
  assert.equal(JSON.parse(healthy.stdout).ok, null);
  const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
  lines[1] = lines[1].replace("{", '{"version":"other",');
  const bad = join(dir, "bad.jsonl");
  writeFileSync(bad, lines.join("\n") + "\n");
  const damagedTwo = cli("verify", "--history", bad, "--report-lines", "--json");
  assert.equal(damagedTwo.status, 1, damagedTwo.stdout);
  const { error } = JSON.parse(damagedTwo.stdout);
  assert.deepEqual([error.code, error.context.reason, error.context.position], ["INVALID_HISTORY", "DUPLICATE_KEY", 1]);
});

test("verify --report-lines refuses the options it would not read", (t) => {
  const dir = tempDir(t), path = join(dir, "history.jsonl");
  writeFileSync(path, D26.join("\n") + "\n");
  const valued = ["expect-history-id", "expect-owner-key", "expect-owner-keys", "anchors-file", "log-key", "log-origin", "tsa-chain", "witness"].map((name) => [`--${name}`, "0x" + "ab".repeat(32)]);
  for (const extra of [...valued, ["--require-anchor"], ["--require-timestamp"]]) {
    const r = cli("verify", "--history", path, "--report-lines", ...extra, "--json");
    assert.equal(r.status, 1, extra.join(" ") + ": " + r.stdout);
    const { error } = JSON.parse(r.stdout);
    assert.equal(error.code, "USAGE", extra.join(" "));
    assert.ok(error.message.includes(`not ${extra[0]}: `), error.message);
  }
});
