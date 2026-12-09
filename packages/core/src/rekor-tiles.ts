/**
 * Rekor part (d): checkpoint consistency from tiles (C2SP tlog-tiles; RFC 9162 §2.1.4).
 *
 * A Rekor v2 log publishes its Merkle tree as tiles: `tile/<L>/<N>` holds 256 hashes of the nodes at height 8L, a
 * partial tile `tile/<L>/<N>.p/<W>` its first W. Any complete aligned subtree's hash comes from one tile of the
 * highest level that covers it, so a consistency proof between two checkpoints is derived from a handful of tiles.
 * The proof is then checked against the two signed roots, so a tile that lies makes the check fail, never pass.
 */
import { createHash } from "node:crypto";
import { EngineError } from "./errors.ts";

const sha256 = (...parts: readonly Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const node = (left: Uint8Array, right: Uint8Array): Buffer => sha256(Buffer.from([1]), left, right);
// Tree sizes and indexes go up to 2^53 - 1: no bit operator (they truncate to 32 bits), only exact arithmetic.
export const isPow2 = (n: number): boolean => {
  if (!Number.isSafeInteger(n) || n < 1) return false;
  let v = n;
  while (v % 2 === 0) v /= 2;
  return v === 1;
};
/** log2 of a power of two, exactly. */
const log2Exact = (n: number): number => { let h = 0; for (let v = n; v > 1; v /= 2) h += 1; return h; };
/** The largest power of two strictly below `n` (n ≥ 2). */
const splitOf = (n: number): number => { let k = 1; while (k * 2 < n) k *= 2; return k; };

export const TILE_WIDTH = 256;
export const TILE_HASH_BYTES = 32;

/** C2SP tlog-tiles path of a tile: the index in 3-digit groups, every group but the last prefixed `x`; `.p/<W>` when partial. */
export function tilePath(level: number, index: number, width: number = TILE_WIDTH): string {
  if (!Number.isSafeInteger(level) || level < 0 || level > 63 || !Number.isSafeInteger(index) || index < 0 || !Number.isSafeInteger(width) || width < 1 || width > TILE_WIDTH) {
    throw new EngineError("INVALID_INPUT", `not a tile: level ${level}, index ${index}, width ${width}`);
  }
  let digits = String(index);
  while (digits.length % 3 !== 0) digits = `0${digits}`;
  const groups = digits.match(/.{3}/g)!;
  const path = `tile/${level}/${groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join("/")}`;
  return width === TILE_WIDTH ? path : `${path}.p/${width}`;
}

/** The bytes of tile (`level`, `index`), at least `width` hashes (a full tile is accepted where a partial one is asked). */
export type TileFetcher = (level: number, index: number, width: number) => Promise<Uint8Array>;

/** How many hashes tile (`level`, `index`) holds in a tree of `size` leaves. */
export const tileWidthAt = (size: number, level: number, index: number): number =>
  Math.min(TILE_WIDTH, Math.floor(size / 2 ** (8 * level)) - index * TILE_WIDTH);

/**
 * Hashes of a tree of `size` leaves, read from tiles through `fetch` (each tile asked once). `subtree(lo, hi)` is
 * MTH(D[lo:hi]) for any range inside the tree.
 */
export function tileReader(size: number, fetch: TileFetcher): Readonly<{ subtree: (lo: number, hi: number) => Promise<Buffer>; tilesRead: () => readonly string[] }> {
  const cache = new Map<string, Promise<Buffer[]>>();
  const tile = (level: number, index: number): Promise<Buffer[]> => {
    const width = tileWidthAt(size, level, index);
    const key = tilePath(level, index, width);
    let pending = cache.get(key);
    if (pending === undefined) {
      pending = fetch(level, index, width).then((bytes) => {
        if (bytes.length < width * TILE_HASH_BYTES || bytes.length % TILE_HASH_BYTES !== 0 || bytes.length > TILE_WIDTH * TILE_HASH_BYTES) {
          throw new EngineError("REKOR_TILE_INVALID", `${key}: ${bytes.length} bytes is not a tile of at least ${width} hashes`);
        }
        return Array.from({ length: width }, (_v, i) => Buffer.from(bytes.subarray(i * TILE_HASH_BYTES, (i + 1) * TILE_HASH_BYTES)));
      });
      cache.set(key, pending);
    }
    return pending;
  };
  /** A complete aligned subtree [start, start + 2^height): from the tile of level floor(height / 8). */
  const complete = async (start: number, height: number): Promise<Buffer> => {
    const level = Math.floor(height / 8), rest = height - 8 * level;
    const first = start / 2 ** (8 * level);
    const hashes = await tile(level, Math.floor(first / TILE_WIDTH));
    const offset = first % TILE_WIDTH;
    let layer = hashes.slice(offset, offset + 2 ** rest);
    if (layer.length !== 2 ** rest) throw new EngineError("REKOR_TILE_INVALID", `the tile does not hold the subtree at ${start} of height ${height}`);
    while (layer.length > 1) layer = Array.from({ length: layer.length / 2 }, (_v, i) => node(layer[2 * i]!, layer[2 * i + 1]!));
    return layer[0]!;
  };
  const subtree = async (lo: number, hi: number): Promise<Buffer> => {
    const n = hi - lo;
    if (!(Number.isSafeInteger(lo) && lo >= 0 && n >= 1 && hi <= size)) throw new EngineError("INVALID_INPUT", `not a range of a tree of ${size}: [${lo}, ${hi})`);
    if (isPow2(n) && lo % n === 0) return complete(lo, log2Exact(n));
    const k = splitOf(n);
    return node(await subtree(lo, lo + k), await subtree(lo + k, hi));
  };
  return Object.freeze({ subtree, tilesRead: () => [...cache.keys()] });
}

/** RFC 9162 §2.1.4.1 PROOF(m, D[n]): the consistency proof from size `m` to size `n`, read from tiles of the size-`n` tree. */
export async function consistencyProofFromTiles(m: number, n: number, fetch: TileFetcher): Promise<Readonly<{ proof: readonly Buffer[]; tilesRead: readonly string[] }>> {
  if (!(Number.isSafeInteger(m) && Number.isSafeInteger(n) && m >= 1 && m <= n)) throw new EngineError("INVALID_INPUT", `no consistency proof from ${m} to ${n}`);
  const reader = tileReader(n, fetch);
  const proof: Buffer[] = [];
  // SUBPROOF(m, D[lo:hi], b), with absolute offsets.
  const sub = async (mm: number, lo: number, hi: number, b: boolean): Promise<void> => {
    const size = hi - lo;
    if (mm === size) { if (!b) proof.push(await reader.subtree(lo, hi)); return; }
    const k = splitOf(size);
    if (mm <= k) { await sub(mm, lo, lo + k, b); proof.push(await reader.subtree(lo + k, hi)); }
    else { await sub(mm - k, lo + k, hi, false); proof.push(await reader.subtree(lo, lo + k)); }
  };
  if (m < n) await sub(m, 0, n, true);
  return Object.freeze({ proof: Object.freeze(proof), tilesRead: reader.tilesRead() });
}

/** RFC 9162 §2.1.4.2: whether `proof` shows the tree of size `m` and root `oldRoot` is a prefix of the one of size `n` and root `newRoot`. */
export function verifyConsistency(m: number, n: number, oldRoot: Uint8Array, newRoot: Uint8Array, proof: readonly Uint8Array[]): boolean {
  if (!(Number.isSafeInteger(m) && Number.isSafeInteger(n) && m >= 1 && m <= n) || oldRoot.length !== 32 || newRoot.length !== 32 || proof.some((p) => p.length !== 32)) return false;
  if (m === n) return proof.length === 0 && Buffer.from(oldRoot).equals(Buffer.from(newRoot));
  // Step 1: an empty proof fails. Step 2: if m is an exact power of two, prepend the first tree's root.
  if (proof.length === 0) return false;
  let path = [...proof];
  if (isPow2(m)) path = [Buffer.from(oldRoot), ...path];
  let fn = m - 1, sn = n - 1;
  // Step 4: shift right while the low bit of fn is set.
  while (fn % 2 === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
  let fr: Buffer = Buffer.from(path[0]!), sr: Buffer = Buffer.from(path[0]!);
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = node(c, fr); sr = node(c, sr);
      if (fn % 2 === 0) { while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); } }
    } else {
      sr = node(sr, c);
    }
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && fr.equals(Buffer.from(oldRoot)) && sr.equals(Buffer.from(newRoot));
}

/** The `fetch` a tile reader uses (a subset of the global one). */
export type TileFetchLike = (url: string, init: { method: "GET"; redirect: "error"; signal: AbortSignal; headers: Record<string, string> }) =>
  Promise<{ ok: boolean; status: number; redirected?: boolean; url?: string; body?: { getReader: () => { read: () => Promise<{ done: boolean; value?: Uint8Array }>; cancel: () => Promise<void> } } | null; arrayBuffer: () => Promise<ArrayBuffer> }>;

/**
 * Where a Rekor v2 (rekor-tiles) log serves its read API, relative to the log's URL: `<url>/api/v2/checkpoint` and
 * `<url>/api/v2/tile/...` (Sigstore staging and production, 4 Nov 2026; the root answers 404). The write path is
 * `<url>/api/v2/log/entries`.
 */
export const REKOR_V2_READ_PREFIX = "api/v2";
/**
 * Tiles over HTTP from a Rekor v2 log at `baseUrl` (already allowed by guardRekorUrl), read at
 * `<baseUrl>/api/v2/tile/...`. A partial tile is asked as
 * `.p/<W>`; if the log has grown past it and answers 404, the full tile is asked, and its first W hashes are the same.
 * No redirects; at most a full tile's bytes; each request within `timeoutMs`.
 */
export function httpTileFetcher(baseUrl: string, options: Readonly<{ fetch?: TileFetchLike; timeoutMs?: number }> = {}): TileFetcher {
  const fetchImpl: TileFetchLike = options.fetch ?? ((url, init) => globalThis.fetch(url, init) as never);
  const timeoutMs = options.timeoutMs ?? 20_000;
  const get = async (path: string): Promise<{ status: number; bytes?: Uint8Array }> => {
    const url = `${baseUrl}/${REKOR_V2_READ_PREFIX}/${path}`;
    let response: Awaited<ReturnType<TileFetchLike>>;
    try {
      response = await fetchImpl(url, { method: "GET", redirect: "error", signal: AbortSignal.timeout(timeoutMs), headers: { accept: "application/octet-stream" } });
    } catch (error) {
      throw new EngineError("REKOR_TILE_UNAVAILABLE", `${url} could not be read: ${error instanceof Error ? error.message : String(error)}`);
    }
    if ((response.status >= 300 && response.status < 400) || response.redirected === true || (response.url !== undefined && response.url !== "" && response.url !== url)) {
      throw new EngineError("REKOR_TILE_UNAVAILABLE", `${url} answered with a redirect; tiles are read from the pinned log only`);
    }
    if (!response.ok) return { status: response.status };
    // Read the body as a stream and stop at one full tile's size: an oversized answer is refused while it arrives,
    // never buffered whole. A body that stalls ends with the request's time limit (the same signal).
    const max = TILE_WIDTH * TILE_HASH_BYTES;
    const tooLarge = (n: number): EngineError => new EngineError("REKOR_TILE_INVALID", `${url} answered more than a full tile (${n} bytes or more); refused while it streamed`);
    try {
      if (response.body !== undefined && response.body !== null && typeof response.body.getReader === "function") {
        const reader = response.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value!.byteLength;
          if (total > max) { await reader.cancel().catch(() => {}); throw tooLarge(total); }
          chunks.push(value!);
        }
        return { status: response.status, bytes: Buffer.concat(chunks, total) };
      }
      // An injected fetch without a body stream (tests): its answer is already in memory.
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (bytes.length > max) throw tooLarge(bytes.length);
      return { status: response.status, bytes };
    } catch (error) {
      if (error instanceof EngineError) throw error;
      throw new EngineError("REKOR_TILE_UNAVAILABLE", `${url} could not be read to the end: ${error instanceof Error ? error.message : String(error)}`);
    }
  };
  return async (level, index, width) => {
    const first = await get(tilePath(level, index, width));
    if (first.bytes !== undefined) return first.bytes;
    if (first.status === 404 && width < TILE_WIDTH) {
      const full = await get(tilePath(level, index));
      if (full.bytes !== undefined) return full.bytes;
    }
    throw new EngineError("REKOR_TILE_UNAVAILABLE", `${baseUrl}/${REKOR_V2_READ_PREFIX}/${tilePath(level, index, width)} answered ${first.status}`);
  };
}
