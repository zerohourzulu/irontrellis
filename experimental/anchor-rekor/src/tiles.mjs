// C2SP tlog-tiles read side: hash tiles and entry bundles for a tree of a given (verified) size. A source is
// `async (path) => Uint8Array` over the log's static layout (`checkpoint`, `tile/<L>/<N>[.p/<W>]`, `tile/entries/<N>[.p/<W>]`).
import { readFile } from "node:fs/promises";
import { join, normalize } from "node:path";
import { leafHash, nodeHash, prover } from "./merkle.mjs";

const WIDTH = 256;

/** tlog-tiles index encoding: 3-digit groups, all but the last prefixed with "x" (1234067 → x001/x234/067). */
export function tileIndexPath(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("tile index");
  const groups = [];
  do { groups.unshift(String(n % 1000).padStart(3, "0")); n = Math.floor(n / 1000); } while (n > 0);
  return groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join("/");
}
const tilePath = (prefix, n, width) => `tile/${prefix}/${tileIndexPath(n)}${width < WIDTH ? `.p/${width}` : ""}`;

export const dirSource = (dir) => async (path) => {
  const full = normalize(join(dir, path));
  if (!full.startsWith(normalize(dir))) throw new Error("path escapes the tile directory");
  return readFile(full);
};
export const httpSource = (baseUrl, fetchImpl = globalThis.fetch) => async (path) => {
  const response = await fetchImpl(`${baseUrl.replace(/\/+$/, "")}/${path}`, { method: "GET", headers: {} });
  if (!response.ok) throw new Error(`tile read ${path}: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
};

/** A reader of the tree of `size` leaves. Nothing it returns is trusted until a root it derives equals a verified checkpoint's. */
export function treeReader(source, size) {
  const cache = new Map();
  const tile = async (tileLevel, n) => {
    const below = Math.floor(size / WIDTH ** tileLevel); // complete nodes at level 8·tileLevel
    const width = Math.min(WIDTH, below - n * WIDTH);
    if (width <= 0) throw new RangeError("tile outside the tree");
    const key = `${tileLevel}/${n}/${width}`;
    if (!cache.has(key)) {
      cache.set(key, (async () => {
        const bytes = Buffer.from(await source(tilePath(String(tileLevel), n, width)));
        if (bytes.length !== width * 32) throw new Error(`tile ${key}: ${bytes.length} bytes, expected ${width * 32}`);
        return Array.from({ length: width }, (_, i) => bytes.subarray(i * 32, i * 32 + 32));
      })());
    }
    return cache.get(key);
  };
  const node = async (level, index) => {
    const tileLevel = Math.floor(level / 8), up = level - 8 * tileLevel, span = 2 ** up;
    const start = index * span;
    const hashes = (await tile(tileLevel, Math.floor(start / WIDTH))).slice(start % WIDTH, (start % WIDTH) + span);
    if (hashes.length !== span) throw new RangeError("node outside the tree");
    let row = hashes;
    while (row.length > 1) row = Array.from({ length: row.length / 2 }, (_, i) => nodeHash(row[2 * i], row[2 * i + 1]));
    return row[0];
  };
  /** Entry bundle `n`, split into entries (uint16 big-endian length prefix each). */
  const bundle = async (n) => {
    const width = Math.min(WIDTH, size - n * WIDTH);
    if (width <= 0) throw new RangeError("bundle outside the tree");
    const bytes = Buffer.from(await source(tilePath("entries", n, width)));
    const entries = [];
    for (let at = 0; at < bytes.length;) {
      if (at + 2 > bytes.length) throw new Error("entry bundle truncated");
      const length = bytes.readUInt16BE(at);
      if (at + 2 + length > bytes.length) throw new Error("entry bundle truncated");
      entries.push(bytes.subarray(at + 2, at + 2 + length));
      at += 2 + length;
    }
    if (entries.length !== width) throw new Error(`entry bundle ${n}: ${entries.length} entries, expected ${width}`);
    return entries;
  };
  /** Every entry, each checked against the level-0 tile hash at its index. */
  async function* entries() {
    for (let n = 0; n * WIDTH < size; n += 1) {
      const leaves = await tile(0, n), list = await bundle(n);
      for (const [i, entry] of list.entries()) {
        if (!leafHash(entry).equals(leaves[i])) throw new Error(`entry ${n * WIDTH + i} does not hash to its tile leaf`);
        yield { index: n * WIDTH + i, entry };
      }
    }
  }
  return Object.freeze({ size, node, entries, ...prover(node) });
}
