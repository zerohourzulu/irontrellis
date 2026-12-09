// An in-process Rekor log for offline tests: a real RFC 9162 tree and signed-note checkpoints under its own key, so
// every proof it returns verifies (or, when a test tampers with it, does not). No network: it is a `fetch` function.
// It does not check the entry's signature (the real rekor-tiles server does; the client re-checks it anyway).
import { createHash, generateKeyPairSync, sign } from "node:crypto";

const { inclusionProofOf, rekorLeafHash, rekorLogKey, rootOfLeaves } = await import("../../src/rekor.ts");

const keyPair = (type) => (type === "ecdsa" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ed25519"));

/** A signed-note checkpoint of `size` and `root` signed by `privateKey` under `log` (and optionally a foreign line). */
export function signCheckpoint(log, privateKey, size, root, { origin = log.origin } = {}) {
  const text = `${origin}\n${size}\n${Buffer.from(root).toString("base64")}\n`;
  const sig = log.scheme === "ed25519" ? sign(null, Buffer.from(text), privateKey) : sign("sha256", Buffer.from(text), privateKey);
  return `${text}\n— ${log.origin} ${Buffer.concat([log.keyId.subarray(0, 4), sig]).toString("base64")}\n`;
}

/** A Rekor v2 (rekor-tiles) log. `fetch` answers POST /api/v2/log/entries with a TransparencyLogEntry. */
/** A fake witness: an Ed25519 key, its C2SP verifier key, and `cosign(text)` (a cosignature/v1 line for a checkpoint). */
export function fakeWitness(name) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const keyBytes = Buffer.concat([Buffer.from([4]), publicKey.export({ type: "spki", format: "der" }).subarray(12)]);
  const keyId = createHash("sha256").update(name).update(Buffer.from([0x0a])).update(keyBytes).digest().subarray(0, 4);
  const verifierKey = `${name}+${keyId.toString("hex")}+${keyBytes.toString("base64")}`;
  const cosign = (text, time = 1762224512) => {
    const t = Buffer.alloc(8); t.writeBigUInt64BE(BigInt(time));
    const sig = sign(null, Buffer.concat([Buffer.from(`cosignature/v1\ntime ${time}\n`), Buffer.from(text)]), privateKey);
    return `— ${name} ${Buffer.concat([keyId, t, sig]).toString("base64")}`;
  };
  return { name, verifierKey, cosign };
}

export function fakeRekorV2({ origin = "rekor-fake.irontrellis.test", keyType = "ed25519", prefill = 2, witnesses = [], rootReads = false } = {}) {
  const { privateKey, publicKey } = keyPair(keyType);
  const log = rekorLogKey(origin, publicKey);
  const leaves = [];
  for (let i = 0; i < prefill; i += 1) leaves.push(rekorLeafHash(Buffer.from(`prefill ${i}`)));
  const requests = [];
  /** Appends a body and returns its TLE (protobuf JSON, as rekor-tiles writes it). */
  const append = (bodyBytes) => {
    const index = leaves.length;
    leaves.push(rekorLeafHash(bodyBytes));
    const size = leaves.length, root = rootOfLeaves(leaves);
    return {
      logIndex: String(index), logId: { keyId: log.keyId.toString("base64") }, kindVersion: { kind: "hashedrekord", version: "0.0.2" }, integratedTime: "0", inclusionPromise: null,
      inclusionProof: { logIndex: String(index), rootHash: root.toString("base64"), treeSize: String(size), hashes: inclusionProofOf(leaves, index).map((h) => h.toString("base64")), checkpoint: { envelope: signCheckpoint(log, privateKey, size, root) } },
      canonicalizedBody: Buffer.from(bodyBytes).toString("base64"),
    };
  };
  const bodyOf = (request) => Buffer.from(JSON.stringify({ apiVersion: "0.0.2", kind: "hashedrekord", spec: { hashedRekordV002: { data: { algorithm: "SHA2_256", digest: request.digest }, signature: request.signature } } }));
  // Tiles (C2SP tlog-tiles) of the current tree: GET /tile/<L>/<N>[.p/<W>]. `tiles.off` answers 404 to every tile,
  // `tiles.lie` flips a byte in every tile, and `fork(index, hash)` rewrites an earlier leaf (a log that changed history).
  const tiles = { off: false, lie: false };
  // GET /api/v2/checkpoint: the latest tree, signed by the log and cosigned by `witnesses` (fakeWitness). `latest.off` answers
  // 404, `latest.behind` serves the tree that many entries back, `latest.fork` a root that is not this tree's.
  const latest = { off: false, behind: 0, fork: false };
  const latestCheckpoint = () => {
    const size = leaves.length - latest.behind;
    const root = latest.fork ? Buffer.alloc(32, 0xee) : rootOfLeaves(leaves.slice(0, size));
    const note = signCheckpoint(log, privateKey, size, root);
    const text = note.slice(0, note.lastIndexOf("\n\n") + 1);
    return witnesses.length === 0 ? note : `${note}${witnesses.map((w) => w.cosign(text)).join("\n")}\n`;
  };
  const notFound = { ok: false, status: 404, text: async () => '{"code":5,"message":"Not Found"}', arrayBuffer: async () => new ArrayBuffer(0) };
  const tileAnswer = (pathname) => {
    const m = /^\/tile\/(\d+)\/((?:x\d{3}\/)*\d{3})(?:\.p\/(\d+))?$/.exec(pathname);
    if (m === null || tiles.off) return notFound;
    const level = Number(m[1]), index = Number(m[2].replace(/x|\//g, "")), width = m[3] === undefined ? 256 : Number(m[3]);
    const span = 256 ** level, count = Math.floor(leaves.length / span) - index * 256;
    if (width < 1 || width > 256 || count < width || (m[3] === undefined && count < 256)) return notFound;
    const bytes = Buffer.concat(Array.from({ length: width }, (_v, k) => rootOfLeaves(leaves.slice((index * 256 + k) * span, (index * 256 + k + 1) * span))));
    if (tiles.lie) bytes[3] ^= 1;
    return { ok: true, status: 200, text: async () => bytes.toString("latin1"), arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) };
  };
  const fork = (index, hash) => { leaves[index] = hash; };
  const fetch = async (url, init) => {
    requests.push({ url, init });
    const pathname = new URL(url).pathname;
    // The read API sits under /api/v2, as on Sigstore's logs; the root answers 404 (unless `rootReads`, a server laid out
    // the old way, to prove a root-only server is refused).
    const read = rootReads ? pathname : pathname.startsWith("/api/v2/") ? pathname.slice("/api/v2".length) : undefined;
    if (read !== undefined && read.startsWith("/tile/") && (init.method ?? "GET") === "GET") return tileAnswer(read);
    if (read === "/checkpoint" && (init.method ?? "GET") === "GET") {
      if (latest.off) return notFound;
      const body = latestCheckpoint();
      return { ok: true, status: 200, text: async () => body, arrayBuffer: async () => new TextEncoder().encode(body).buffer };
    }
    if (pathname !== "/api/v2/log/entries" || init.method !== "POST") return notFound;
    const entry = append(bodyOf(JSON.parse(init.body).hashedRekordRequestV002));
    return { ok: true, status: 201, text: async () => JSON.stringify(entry) };
  };
  return { log, privateKey, publicKey, fetch, requests, append, bodyOf, leaves, tiles, fork, latest, witnesses };
}

/** A Rekor v1 log (ECDSA P-256 key, shard origin "<name> - <tree id>", hex proofs and a SET). */
export function fakeRekorV1({ name = "rekor-v1-fake.irontrellis.test", treeId = "1193050959916656506" } = {}) {
  const { privateKey, publicKey } = keyPair("ecdsa");
  const log = rekorLogKey(name, publicKey);
  const leaves = [rekorLeafHash(Buffer.from("v1 prefill"))];
  const append = (bodyBytes, integratedTime = 1_700_000_000) => {
    const index = leaves.length;
    leaves.push(rekorLeafHash(bodyBytes));
    const size = leaves.length, root = rootOfLeaves(leaves);
    const body = Buffer.from(bodyBytes).toString("base64"), logID = log.keyId.toString("hex"), logIndex = 9_000_000 + index;
    const set = sign("sha256", Buffer.from(JSON.stringify({ body, integratedTime, logID, logIndex })), privateKey).toString("base64");
    return {
      [`24296fb24b8ad77a${String(index).padStart(48, "0")}`]: {
        body, integratedTime, logID, logIndex,
        verification: {
          inclusionProof: { checkpoint: signCheckpoint(log, privateKey, size, root, { origin: `${name} - ${treeId}` }), hashes: inclusionProofOf(leaves, index).map((h) => h.toString("hex")), logIndex: index, rootHash: root.toString("hex"), treeSize: size },
          signedEntryTimestamp: set,
        },
      },
    };
  };
  return { log, privateKey, append };
}
