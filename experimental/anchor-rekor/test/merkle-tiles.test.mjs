// RFC 9162 verification and proof construction, cross-checked exhaustively on small trees and through synthesized
// tlog tiles (tile boundaries, a level-1 tile, partial tiles).
import test from "node:test";
import assert from "node:assert/strict";
import { leafHash, nodeHash, prover, rootOfLeaves, verifyConsistency, verifyInclusion } from "../src/merkle.mjs";
import { tileIndexPath, treeReader } from "../src/tiles.mjs";

const leaves = (n) => Array.from({ length: n }, (_, i) => leafHash(Buffer.from(`entry ${i}`)));
const memoryProver = (hashes) => prover(async (level, index) => rootOfLeaves(hashes.slice(index * 2 ** level, (index + 1) * 2 ** level)));
const flip = (b) => { const c = Buffer.from(b); c[0] ^= 1; return c; };

test("RFC 9162 test shape: the root of 0, 1 and 2 leaves", () => {
  assert.equal(rootOfLeaves([]).toString("hex"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  const [a, b] = leaves(2);
  assert.ok(rootOfLeaves([a]).equals(a));
  assert.ok(rootOfLeaves([a, b]).equals(nodeHash(a, b)));
});

test("inclusion: every index of every tree up to 40 leaves verifies, and a flipped proof hash or wrong index does not", async () => {
  for (let n = 1; n <= 40; n += 1) {
    const hs = leaves(n), root = rootOfLeaves(hs), p = memoryProver(hs);
    for (let i = 0; i < n; i += 1) {
      const proof = await p.inclusion(i, n);
      assert.ok(verifyInclusion(i, n, hs[i], proof, root), `n=${n} i=${i}`);
      if (proof.length > 0) assert.ok(!verifyInclusion(i, n, hs[i], [flip(proof[0]), ...proof.slice(1)], root));
      if (n > 1) assert.ok(!verifyInclusion((i + 1) % n, n, hs[i], proof, root));
      assert.ok(!verifyInclusion(i, n, hs[i], [...proof, hs[0]], root), "an extra hash");
    }
    assert.ok(!verifyInclusion(n, n, hs[0], [], root), "index outside the tree");
  }
});

test("consistency: every pair of sizes up to 40 verifies; wrong roots, sizes or proofs do not", async () => {
  for (let n = 1; n <= 40; n += 1) {
    const hs = leaves(n), p = memoryProver(hs), r2 = rootOfLeaves(hs);
    for (let m = 1; m <= n; m += 1) {
      const r1 = rootOfLeaves(hs.slice(0, m)), proof = await p.consistency(m, n);
      assert.ok(verifyConsistency(m, n, proof, r1, r2), `m=${m} n=${n}`);
      if (m < n) {
        assert.ok(!verifyConsistency(m, n, proof, flip(r1), r2));
        assert.ok(!verifyConsistency(m, n, proof, r1, flip(r2)));
        if (proof.length > 0) assert.ok(!verifyConsistency(m, n, [flip(proof[0]), ...proof.slice(1)], r1, r2));
      }
    }
  }
  assert.ok(!verifyConsistency(5, 4, [], rootOfLeaves(leaves(5)), rootOfLeaves(leaves(4))));
});

test("tile index paths (C2SP tlog-tiles)", () => {
  assert.equal(tileIndexPath(0), "000");
  assert.equal(tileIndexPath(255), "255");
  assert.equal(tileIndexPath(1234067), "x001/x234/067");
  assert.equal(tileIndexPath(1000), "x001/000");
});

/** Synthesizes the static layout of a tree of `n` leaves: level-0 and level-1 hash tiles and entry bundles. */
function synthesize(n) {
  const entries = Array.from({ length: n }, (_, i) => Buffer.from(`entry ${i}`)), hs = entries.map(leafHash), files = new Map();
  const put = (prefix, idx, width, bytes) => files.set(`tile/${prefix}/${tileIndexPath(idx)}${width < 256 ? `.p/${width}` : ""}`, bytes);
  for (let t = 0; t * 256 < n; t += 1) {
    const slice = hs.slice(t * 256, t * 256 + 256), ents = entries.slice(t * 256, t * 256 + 256);
    put("0", t, slice.length, Buffer.concat(slice));
    put("entries", t, ents.length, Buffer.concat(ents.flatMap((e) => { const l = Buffer.alloc(2); l.writeUInt16BE(e.length); return [l, e]; })));
  }
  const level8 = Array.from({ length: Math.floor(n / 256) }, (_, i) => rootOfLeaves(hs.slice(i * 256, i * 256 + 256)));
  if (level8.length > 0) put("1", 0, level8.length, Buffer.concat(level8));
  return { hs, files, source: async (path) => { if (!files.has(path)) throw new Error(`no ${path}`); return files.get(path); } };
}

test("tiles: a 600-leaf tree (two full tiles, one partial, a level-1 tile) yields its root and verifiable proofs", async () => {
  const { hs, source } = synthesize(600), root = rootOfLeaves(hs), reader = treeReader(source, 600);
  assert.ok((await reader.root(600)).equals(root));
  for (const i of [0, 255, 256, 511, 512, 599]) assert.ok(verifyInclusion(i, 600, hs[i], await reader.inclusion(i, 600), root), `i=${i}`);
  for (const m of [1, 255, 256, 257, 512, 599]) assert.ok(verifyConsistency(m, 600, await reader.consistency(m, 600), rootOfLeaves(hs.slice(0, m)), root), `m=${m}`);
  let count = 0;
  for await (const { index, entry } of reader.entries()) { assert.equal(entry.toString(), `entry ${index}`); count += 1; }
  assert.equal(count, 600);
});

test("tiles: a wrong-length tile and an entry that does not hash to its tile leaf are refused", async () => {
  const { files, source } = synthesize(10);
  files.set("tile/0/000.p/10", files.get("tile/0/000.p/10").subarray(0, 300));
  await assert.rejects(treeReader(source, 10).root(10), /bytes, expected 320/);
  const s2 = synthesize(10);
  const bundle = Buffer.from(s2.files.get("tile/entries/000.p/10")); bundle[bundle.length - 1] ^= 1;
  s2.files.set("tile/entries/000.p/10", bundle);
  await assert.rejects(async () => { for await (const _ of treeReader(s2.source, 10).entries()); }, /does not hash to its tile leaf/);
});
