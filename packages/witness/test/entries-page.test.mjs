// GET /v1/entries (docs/reference/witness-protocol.md §9.6): anyone may ask, and an entry can carry a large genesis, so a page is
// bounded in bytes as well as in entries, and following the pages still reaches every entry.
import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildHistory, keyPair, ownerKeyOf, startWitness, t, tempDir, TestClient, wire } from "./helpers.mjs";

const { LogFile, encodeLogLine } = await import("../dist/log.js");

const PAGE_BYTES = 3 * 1024 * 1024;

test("a page of entries stays within 3 MiB, and the pages together hold every entry of the log", async () => {
  const { dir, cleanup } = tempDir();
  const handle = await startWitness({ dir });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  try {
    // Genesis records as large as 64 owner keys with the longest ids make them: together more than one page holds.
    const { genesis } = await buildHistory({ name: "large", agents: 0 });
    const ownerKeys = Array.from({ length: 64 }, (_, n) => ownerKeyOf(keyPair(`${n}:`.padEnd(256, "k"), 0x9000 + n)));
    const large = (n) => ({ ...genesis, data: { ...genesis.data, ownerKeys, canonicalLineageId: `lineage:${n}` } });
    const each = JSON.stringify(large(0)).length;
    const count = Math.ceil((PAGE_BYTES * 1.2) / each);
    assert.ok(count < 1000, `${count} entries fit the limit of 1,000 a page, so only the bytes can end it`);
    for (let n = 0; n < count; n += 1) assert.equal((await client.register(large(n))).status, 201);

    const all = [], sizes = [];
    for (;;) {
      const page = await client.get(`/v1/entries?start=${all.length}`);
      assert.equal(page.status, 200);
      assert.equal(page.json.start, all.length);
      if (page.json.entries.length === 0) break;
      sizes.push(Buffer.byteLength(page.text));
      all.push(...page.json.entries);
    }
    assert.ok(sizes.every((size) => size <= PAGE_BYTES), `pages of ${sizes.join(", ")} bytes`);
    assert.equal(sizes.length, 2, "the first page ended at the byte limit, not at the end of the log");
    assert.ok(sizes[0] + 2 * each > PAGE_BYTES, "a page is filled as far as it goes");
    assert.equal(all.length, count);
    assert.deepEqual(all.map((entry) => entry.genesis.data.canonicalLineageId), Array.from({ length: count }, (_, n) => `lineage:${n}`));
    const { body } = t.openNote((await client.get("/v1/checkpoint")).text, [handle.witness.verifierKey]);
    assert.equal(t.encodeBase64(t.rootOf(all.map((entry) => t.entryLeafHash(entry)))), t.encodeBase64(t.parseCheckpoint(body).root), "the pages rebuild the signed root");
  } finally {
    await handle.close();
    cleanup();
  }
});

test("an entry larger than a page is a page of its own, never an empty one that would read as the end of the log", async () => {
  const { dir, cleanup } = tempDir();
  const path = join(dir, "log.jsonl");
  const { genesis, historyId } = await buildHistory({ name: "pages", agents: 0 });
  const lines = [0, 1, 2].map((index) => encodeLogLine({ index, entry: wire({ version: "irontrellis-witness-entry/1", kind: "REGISTERED", historyId, genesis, receivedAt: index }) }));
  writeFileSync(path, lines.join(""));
  const log = await LogFile.open(path, () => {}, () => {});
  try {
    const length = Buffer.byteLength(lines[0]);
    assert.deepEqual([0, 1, 2].map((start) => log.pageEnd(start, 3, length - 1)), [1, 2, 3], "one line at a time");
    assert.equal(log.pageEnd(0, 3, 2 * length), 2, "a page may be exactly full");
    assert.equal(log.pageEnd(0, 3, 2 * length - 1), 1, "and never passes the limit after its first line");
    assert.equal(log.pageEnd(0, 3, 10 * length), 3);
    assert.equal(log.pageEnd(3, 3, length), 3, "past the last line the page is empty");
  } finally {
    await log.close();
    cleanup();
  }
});
