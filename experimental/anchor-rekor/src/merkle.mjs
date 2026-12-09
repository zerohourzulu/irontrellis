// RFC 9162 §2.1 Merkle trees (the hashing Rekor v2 / Tessera logs use): leaf and node hashes, inclusion and consistency
// verification, and proof construction from a reader of complete-subtree hashes (the tiles of tiles.mjs).
import { createHash } from "node:crypto";

const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
export const leafHash = (entry) => sha256(Buffer.from([0]), Buffer.from(entry));
export const nodeHash = (left, right) => sha256(Buffer.from([1]), left, right);
export const EMPTY_ROOT = sha256();

const big = (n, what) => {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError(`${what} must be a non-negative safe integer`);
  return BigInt(n);
};
const eq = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === 32 && a.equals(b);

/** RFC 9162 §2.1.3.2. `proof` is an array of 32-byte Buffers. */
export function verifyInclusion(index, size, leaf, proof, root) {
  let fn = big(index, "index"), sn = big(size, "size") - 1n, r = leaf;
  if (fn > sn) return false;
  for (const p of proof) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && eq(r, root);
}

/** RFC 9162 §2.1.4.2. A first tree of size 0 is consistent with anything (empty proof). */
export function verifyConsistency(size1, size2, proof, root1, root2) {
  const m = big(size1, "size1"), n = big(size2, "size2");
  if (m > n) return false;
  if (m === n) return proof.length === 0 && eq(root1, root2);
  if (m === 0n) return proof.length === 0;
  const path = (m & (m - 1n)) === 0n ? [root1, ...proof] : [...proof];
  if (path.length === 0) return false;
  let fn = m - 1n, sn = n - 1n;
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && eq(fr, root1) && eq(sr, root2);
}

const largestPow2Below = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };

/** MTH over a list of leaf hashes (RFC 9162 §2.1.1), computed from the leaves alone. */
export function rootOfLeaves(leaves) {
  const mth = (lo, hi) => {
    if (hi - lo === 0) return EMPTY_ROOT;
    if (hi - lo === 1) return leaves[lo];
    const k = largestPow2Below(hi - lo);
    return nodeHash(mth(lo, lo + k), mth(lo + k, hi));
  };
  return mth(0, leaves.length);
}

/**
 * Proof construction (RFC 6962 §2.1.1–§2.1.2) over `node(level, index)`, an async reader of the hash of the complete,
 * aligned subtree of 2^level leaves starting at leaf index·2^level.
 */
export function prover(node) {
  const mth = async (lo, hi) => {
    const n = hi - lo;
    if (n === 0) return EMPTY_ROOT;
    if ((n & (n - 1)) === 0 && lo % n === 0) return node(Math.log2(n), lo / n);
    const k = largestPow2Below(n);
    return nodeHash(await mth(lo, lo + k), await mth(lo + k, hi));
  };
  const path = async (m, lo, hi) => {
    const n = hi - lo;
    if (n === 1) return [];
    const k = largestPow2Below(n);
    return m < k ? [...await path(m, lo, lo + k), await mth(lo + k, hi)] : [...await path(m - k, lo + k, hi), await mth(lo, lo + k)];
  };
  const subproof = async (m, lo, hi, b) => {
    const n = hi - lo;
    if (m === n) return b ? [] : [await mth(lo, hi)];
    const k = largestPow2Below(n);
    return m <= k ? [...await subproof(m, lo, lo + k, b), await mth(lo + k, hi)] : [...await subproof(m - k, lo + k, hi, false), await mth(lo, lo + k)];
  };
  return Object.freeze({
    root: (size) => mth(0, size),
    inclusion: (index, size) => { if (!(index < size)) throw new RangeError("index outside the tree"); return path(index, 0, size); },
    consistency: (size1, size2) => { if (!(0 < size1 && size1 <= size2)) throw new RangeError("bad sizes"); return size1 === size2 ? Promise.resolve([]) : subproof(size1, 0, size2, true); },
  });
}
