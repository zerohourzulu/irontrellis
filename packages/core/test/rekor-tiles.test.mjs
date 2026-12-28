// Rekor part (d): consistency proofs derived from tiles (C2SP tlog-tiles, RFC 9162 §2.1.4). The live fixture is Astra's
// read-only capture of 4 Nov 2026 (H1-CONSISTENCY-PROOF-01): two production checkpoints and the five tiles her fetcher
// used. This derivation must ask for exactly those tiles, give her 23-node proof, and verify against both signed roots.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const tiles = await import("../src/rekor-tiles.ts");
const rekor = await import("../src/rekor.ts");
const trust = await import("../src/sigstore-trust.ts");
const DIR = fileURLToPath(new URL("../../../conformance/sigstore-trust/production/consistency-01/", import.meta.url));
const read = (name) => readFileSync(`${DIR}${name}`);
const sha256 = (...parts) => { const h = createHash("sha256"); for (const p of parts) h.update(p); return h.digest(); };

test("tile paths follow C2SP tlog-tiles", () => {
  assert.equal(tiles.tilePath(0, 714498), "tile/0/x714/498");
  assert.equal(tiles.tilePath(1, 2791), "tile/1/x002/791");
  assert.equal(tiles.tilePath(2, 10, 231), "tile/2/010.p/231");
  assert.equal(tiles.tilePath(3, 0, 10), "tile/3/000.p/10");
  assert.equal(tiles.tilePath(0, 1234067), "tile/0/x001/x234/067");
  for (const bad of [[-1, 0, 256], [0, -1, 256], [0, 0, 0], [0, 0, 257], [0, 1.5, 256]]) assert.throws(() => tiles.tilePath(...bad), (e) => e.code === "INVALID_INPUT" && /not a tile/.test(e.message));
});

test("the live production pair: the same five tiles, Astra's 23-node proof, and both signed roots verify", async () => {
  const log = trust.sigstoreRekorWriteLog("production", Date.parse("2026-11-04T04:00:00Z")).log;
  const older = rekor.verifyCheckpointNote(read("old.checkpoint").toString("utf8"), log);
  const newer = rekor.verifyCheckpointNote(read("new.checkpoint").toString("utf8"), log);
  assert.deepEqual([older.size, newer.size], [182911598, 182931043]);
  // The tiles by URL, as her request log recorded them (full tiles, or a partial one where the full one was 404).
  const files = new Map(JSON.parse(read("requests.json")).filter((r) => r.status === 200).map((r) => [r.url.replace("https://log2025-1.rekor.sigstore.dev/", ""), r.file]));
  const asked = [];
  const fetch = async (level, index, width) => {
    asked.push(tiles.tilePath(level, index, width));
    const file = files.get(tiles.tilePath(level, index, width)) ?? files.get(tiles.tilePath(level, index));
    if (file === undefined) throw new Error(`not in the capture: ${tiles.tilePath(level, index, width)}`);
    return read(file);
  };
  const { proof } = await tiles.consistencyProofFromTiles(older.size, newer.size, fetch);
  const expected = JSON.parse(read("result.json"));
  assert.deepEqual(proof.map((p) => p.toString("hex")), expected.proofHex, "her proof, node for node");
  assert.equal(proof.length, 23);
  assert.deepEqual(new Set(asked), new Set(["tile/0/x714/498", "tile/1/x002/791.p/78", "tile/0/x714/574.p/99", "tile/2/010.p/231", "tile/3/000.p/10"]), JSON.stringify(asked));
  assert.ok(tiles.verifyConsistency(older.size, newer.size, older.rootHash, newer.rootHash, proof));
  // Negative controls: one changed node, the roots swapped, another size, a dropped node.
  const changed = proof.map((p, i) => (i === 0 ? Buffer.from(p.map((b, j) => (j === 0 ? b ^ 1 : b))) : p));
  assert.equal(tiles.verifyConsistency(older.size, newer.size, older.rootHash, newer.rootHash, changed), false);
  assert.equal(tiles.verifyConsistency(older.size, newer.size, newer.rootHash, older.rootHash, proof), false);
  assert.equal(tiles.verifyConsistency(older.size + 1, newer.size, older.rootHash, newer.rootHash, proof), false);
  assert.equal(tiles.verifyConsistency(older.size, newer.size, older.rootHash, newer.rootHash, proof.slice(0, -1)), false);
});

/** Tiles of an in-memory tree, and its roots computed from the leaves alone (the independent side). */
const memoryTree = (leaves) => {
  // rootOfLeaves takes leaf hashes (RFC 9162 MTH over them).
  const leafHashes = leaves.map((l) => rekor.rekorLeafHash(l));
  const nodeAt = (level, i) => rekor.rootOfLeaves(leafHashes.slice(i * 256 ** level, (i + 1) * 256 ** level));
  const fetch = async (level, index, width) => Buffer.concat(Array.from({ length: width }, (_v, k) => (level === 0 ? leafHashes[index * 256 + k] : nodeAt(level, index * 256 + k))));
  return { fetch, root: (size) => rekor.rootOfLeaves(leafHashes.slice(0, size)) };
};

test("derived proofs verify, and nothing else does: every pair of sizes in small trees, and random pairs across tile boundaries", async () => {
  const leaves = Array.from({ length: 70000 }, (_v, i) => Buffer.from(`leaf ${i}`));
  const tree = memoryTree(leaves);
  const pairs = [];
  for (let n = 1; n <= 40; n += 1) for (let m = 1; m <= n; m += 1) pairs.push([m, n]);
  for (const [m, n] of [[255, 256], [256, 257], [1, 65536], [65535, 65537], [300, 69999], [65536, 70000], [12345, 67890]]) pairs.push([m, n]);
  for (let i = 0; i < 40; i += 1) { const n = 1 + (randomBytes(4).readUInt32BE() % 70000); pairs.push([1 + (randomBytes(4).readUInt32BE() % n), n]); }
  for (const [m, n] of pairs) {
    const { proof } = await tiles.consistencyProofFromTiles(m, n, tree.fetch);
    const [a, b] = [tree.root(m), tree.root(n)];
    assert.ok(tiles.verifyConsistency(m, n, a, b, proof), `${m} → ${n}`);
    if (m < n) {
      assert.equal(tiles.verifyConsistency(m, n, b, a, proof), false, `${m} → ${n} with the roots swapped`);
      assert.equal(tiles.verifyConsistency(m, n, a, sha256(b), proof), false, `${m} → ${n} with another new root`);
    }
  }
});

test("a tile that is short, too long or not whole hashes is refused; a lying tile makes verification fail, never pass", async () => {
  const leaves = Array.from({ length: 600 }, (_v, i) => Buffer.from(`x${i}`));
  const tree = memoryTree(leaves);
  await assert.rejects(tiles.consistencyProofFromTiles(10, 600, async (l, i, w) => (await tree.fetch(l, i, w)).subarray(0, w * 32 - 1)), (e) => e.code === "REKOR_TILE_INVALID");
  await assert.rejects(tiles.consistencyProofFromTiles(10, 600, async () => Buffer.alloc(257 * 32)), (e) => e.code === "REKOR_TILE_INVALID");
  const lying = async (l, i, w) => { const b = Buffer.from(await tree.fetch(l, i, w)); b[5] ^= 1; return b; };
  const { proof } = await tiles.consistencyProofFromTiles(10, 600, lying);
  assert.equal(tiles.verifyConsistency(10, 600, tree.root(10), tree.root(600), proof), false);
  assert.equal(tiles.verifyConsistency(5, 5, tree.root(5), tree.root(5), []), true, "equal sizes: no proof, equal roots");
  assert.equal(tiles.verifyConsistency(5, 6, tree.root(5), tree.root(6), []), false, "an empty proof never shows growth");
});

// Astra's review of f926132: tree sizes reach 2^53 - 1, so no 32-bit bit operator may touch them.
test("exact arithmetic: isPow2 around 2^32 and 2^53", () => {
  for (const [n, pow2] of [[1, true], [2 ** 32 - 1, false], [2 ** 32, true], [2 ** 32 + 1, false], [4294967297, false], [4294967298, false], [2 ** 32 + 2, false], [2 ** 52, true], [2 ** 53 - 1, false], [2 ** 31, true], [3 * 2 ** 31, false], [0, false], [-4, false], [1.5, false], [2 ** 53, false]]) {
    assert.equal(tiles.isPow2(n), pow2, String(n));
  }
});

/**
 * A virtual tree of `size` leaves, all equal, so a complete subtree of height h has the closed-form hash f(h): every
 * tile entry at level L is f(8L), and a root comes from the sizes alone (computed here independently of the reader).
 */
const equalLeafTree = () => {
  const f = [rekor.rekorLeafHash(Buffer.from("same"))];
  const fOf = (h) => { while (f.length <= h) f.push(sha256(Buffer.from([1]), f.at(-1), f.at(-1))); return f[h]; };
  // root(n): the largest power of two k < n on the left (RFC 9162), the rest on the right.
  const mth = (n) => {
    if (n === 1) return fOf(0);
    let k = 1, h = 0;
    while (k * 2 < n) { k *= 2; h += 1; }
    if (k * 2 === n) return fOf(h + 1);
    return sha256(Buffer.from([1]), fOf(h), mth(n - k));
  };
  const fetch = async (level, _index, width) => Buffer.concat(Array.from({ length: width }, () => fOf(8 * level)));
  return { fetch, root: mth };
};

test("real proof build and verify on trees around 2^32 and up to 2^53 - 1", async () => {
  const tree = equalLeafTree();
  const P32 = 2 ** 32, P53 = 2 ** 53;
  for (const [m, n] of [[P32 - 1, P32], [P32 - 1, P32 + 1], [P32, P32 + 2], [P32 + 1, P32 + 2], [P32 + 2, P32 + 3], [P32, P32 + 1], [P32 + 1, P32 + 5], [P32 - 1, 2 ** 33 + 3], [4294967297, 4294967297 + 256], [2 ** 40 + 12345, 2 ** 41 + 7],
    [P53 - 2 ** 20, P53 - 1], [1, P53 - 1], [2 ** 52, P53 - 1], [P53 - 2, P53 - 1], [P53 - 1, P53 - 1]]) {
    const { proof } = await tiles.consistencyProofFromTiles(m, n, tree.fetch);
    const [a, b] = [tree.root(m), tree.root(n)];
    assert.ok(tiles.verifyConsistency(m, n, a, b, proof), `${m} → ${n}`);
    if (m < n) {
      assert.equal(tiles.verifyConsistency(m, n, a, tree.root(n - 1), proof), false, `${m} → ${n}: another new root`);
      if (m > 1) assert.equal(tiles.verifyConsistency(m, n, tree.root(m - 1), b, proof), false, `${m} → ${n}: another old root`);
    }
  }
});

test("httpTileFetcher over loopback: an oversized tile is refused while it streams; a stalled body times out; a redirect is refused; a 404 partial falls back to the full tile", async (t) => {
  const { createServer } = await import("node:http");
  let full = 0;
  const server = createServer((req, res) => {
    if (req.url === "/api/v2/tile/0/000.p/5") { res.writeHead(200); const chunk = Buffer.alloc(64 * 1024); const timer = setInterval(() => res.write(chunk), 1); req.on("close", () => clearInterval(timer)); return; }
    if (req.url === "/api/v2/tile/0/001.p/5") { res.writeHead(200); res.write(Buffer.alloc(10)); return; } // never ends
    if (req.url === "/api/v2/tile/0/002.p/5") { res.writeHead(302, { location: "http://127.0.0.1:1/elsewhere" }); res.end(); return; }
    if (req.url === "/api/v2/tile/0/003.p/5") { res.writeHead(404); res.end(); return; }
    if (req.url === "/api/v2/tile/0/003") { full += 1; res.writeHead(200); res.end(Buffer.alloc(256 * 32, 7)); return; }
    res.writeHead(404); res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { server.closeAllConnections?.(); server.close(); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const fetchTile = tiles.httpTileFetcher(base, { timeoutMs: 500 });
  const started = Date.now();
  await assert.rejects(fetchTile(0, 0, 5), (e) => e.code === "REKOR_TILE_INVALID" && /more than a full tile/.test(e.message));
  assert.ok(Date.now() - started < 5000, "refused while it streamed, not after");
  await assert.rejects(fetchTile(0, 1, 5), (e) => e.code === "REKOR_TILE_UNAVAILABLE");
  await assert.rejects(fetchTile(0, 2, 5), (e) => e.code === "REKOR_TILE_UNAVAILABLE");
  const bytes = await fetchTile(0, 3, 5);
  assert.deepEqual([bytes.length, full], [256 * 32, 1]);
  await assert.rejects(fetchTile(0, 4, 5), (e) => e.code === "REKOR_TILE_UNAVAILABLE" && /answered 404/.test(e.message));
});
