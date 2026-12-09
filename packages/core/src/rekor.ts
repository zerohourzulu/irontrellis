/**
 * Sigstore Rekor anchoring (docs/reference/anchoring-rekor.md): pinned log keys, C2SP signed-note checkpoints, RFC 9162 inclusion
 * proofs, the Rekor v2 (rekor-tiles) `hashedrekord` 0.0.2 request, and one verifier for every receipt shape a history
 * can hold under `ANCHOR_RECORDED {anchor: "rekor-v2"}`:
 *
 * - `rekor-v2`: written by this release (`irontrellis-rekor-v2-receipt/1`). The logged artifact is the canonical bytes
 *   of the owner-signed head attestation, signed by a dedicated P-256 publisher key.
 * - `rekor-v2-rc2.3`: the bare TransparencyLogEntry 1.0.0-rc.2.3 recorded. Its artifact is the 32-byte attestation hash
 *   and its signature the owner's Ed25519 signature. A real Rekor v2 log refuses that request, but such receipts stay
 *   readable and are verified the same way when they exist.
 * - `rekor-v1`: a Rekor v1 `LogEntry` (`{<uuid>: {body, integratedTime, logID, logIndex, verification}}`) over the same
 *   artifact as 1.0.0-rc.2.3. Read and verified only; this release never writes to a Rekor v1 log.
 *
 * What a verified receipt shows: the pinned log signed a checkpoint whose tree includes an entry over this artifact.
 * It says nothing about the history's content beyond the attested head (see the doc for the full list).
 * Everything here is local computation; nothing touches the network.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify, type KeyObject } from "node:crypto";
import { closeSync } from "node:fs";
import { canonicalEncode, isU53 } from "./canonical.ts";
import { EngineError } from "./errors.ts";
import { openNewFileAtName, readRegularFileSync, writeAllSync } from "./platform.ts";
import { headAttestationHash, verifyHeadAttestation } from "./signer.ts";
import type { HeadAttestation } from "./store.ts";
import type { AuthorizationDomain, HashAlgorithm, HistoryHead, OwnerKey } from "./types.ts";

export const REKOR_V2_RECEIPT_VERSION = "irontrellis-rekor-v2-receipt/1";
export const REKOR_PUBLISHER_SCHEME = "ecdsa-p256-sha256";
const PUBLISHER_KEY_DETAILS = "PKIX_ECDSA_P256_SHA_256";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

// ---------------------------------------------------------------- small helpers

const sha256 = (...parts: readonly Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
};
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
/** Strict standard base64 (round-trips), else `undefined`. */
const b64 = (value: unknown): Buffer | undefined => {
  if (typeof value !== "string" || value === "") return undefined;
  const bytes = Buffer.from(value, "base64");
  return bytes.toString("base64") === value ? bytes : undefined;
};
const hexOf = (value: unknown): Buffer | undefined => (typeof value === "string" && /^([0-9a-f]{2})+$/.test(value) ? Buffer.from(value, "hex") : undefined);
/** Protobuf JSON writes int64 as a decimal string; Rekor v1 writes numbers. */
const u53 = (value: unknown): number | undefined => {
  const n = typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : value;
  return isU53(n) ? (n as number) : undefined;
};
const ed25519Key = (raw: Uint8Array): KeyObject => createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });

// ---------------------------------------------------------------- RFC 9162 Merkle tree

export const rekorLeafHash = (entry: Uint8Array): Buffer => sha256(Buffer.from([0]), entry);
const nodeHash = (left: Uint8Array, right: Uint8Array): Buffer => sha256(Buffer.from([1]), left, right);

/** RFC 9162 §2.1.3.2: does `proof` take `leaf` at `index` of a tree of `size` leaves to `root`? */
export function verifyInclusion(index: number, size: number, leaf: Uint8Array, proof: readonly Uint8Array[], root: Uint8Array): boolean {
  if (!isU53(index) || !isU53(size) || index >= size) return false;
  let fn = BigInt(index), sn = BigInt(size) - 1n;
  let r: Buffer = Buffer.from(leaf);
  for (const p of proof) {
    if (p.length !== 32 || sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && root.length === 32 && r.equals(root);
}

/** RFC 9162 inclusion proof for leaf `index` over a list of leaf hashes (tests and fixtures). */
export function inclusionProofOf(leaves: readonly Uint8Array[], index: number): Buffer[] {
  const split = (n: number): number => { let k = 1; while (k * 2 < n) k *= 2; return k; };
  const mth = (lo: number, hi: number): Buffer => {
    if (hi - lo === 1) return Buffer.from(leaves[lo]!);
    const k = split(hi - lo);
    return nodeHash(mth(lo, lo + k), mth(lo + k, hi));
  };
  const path = (m: number, lo: number, hi: number): Buffer[] => {
    if (hi - lo === 1) return [];
    const k = split(hi - lo);
    return m < k ? [...path(m, lo, lo + k), mth(lo + k, hi)] : [...path(m - k, lo + k, hi), mth(lo, lo + k)];
  };
  if (!(index >= 0 && index < leaves.length)) throw new RangeError("index outside the tree");
  return path(index, 0, leaves.length);
}
/** RFC 9162 root over a list of leaf hashes (tests and fixtures). */
export function rootOfLeaves(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256();
  const mth = (lo: number, hi: number): Buffer => {
    if (hi - lo === 1) return Buffer.from(leaves[lo]!);
    let k = 1; while (k * 2 < hi - lo) k *= 2;
    return nodeHash(mth(lo, lo + k), mth(lo + k, hi));
  };
  return mth(0, leaves.length);
}

// ---------------------------------------------------------------- pinned log keys

/**
 * A log public key pinned by the verifier, never taken from a receipt. `origin` is the checkpoint origin (for a Rekor
 * v1 log, the signature name: `rekor.sigstore.dev`, whose checkpoints carry the origin `rekor.sigstore.dev - <tree>`).
 * `keyId` is what the log calls its log ID: for Ed25519 the C2SP key ID SHA-256(origin ‖ 0x0A ‖ 0x01 ‖ key), for
 * ECDSA P-256 SHA-256 of the SPKI DER (the Rekor v1 and rekor-tiles convention). The note key hash is its first 4 bytes.
 */
export type RekorLogKey = Readonly<{ origin: string; scheme: "ed25519" | "ecdsa-p256"; publicKey: KeyObject; keyId: Buffer; checkpointKeyId: string }>;

const validName = (name: string): boolean => name !== "" && !/\s/.test(name) && !name.includes("+") && Buffer.byteLength(name) <= 256;

/**
 * Pins a log key. `key` may be a PEM or DER SPKI public key (Ed25519 or ECDSA P-256), a raw 32-byte Ed25519 key (bytes
 * or base64), or a C2SP note verifier key `<origin>+<hash>+<base64(0x01 ‖ key)>`, which also names the origin.
 */
export function rekorLogKey(origin: string | undefined, key: string | Uint8Array | KeyObject): RekorLogKey {
  let publicKey: KeyObject | undefined;
  let named: string | undefined;
  try {
    if (typeof key === "string") {
      const text = key.trim();
      const vkey = /^([^+\s]+)\+([0-9a-f]{8})\+([A-Za-z0-9+/=]+)$/.exec(text);
      if (text.startsWith("-----BEGIN")) publicKey = createPublicKey(text);
      else if (vkey !== null) {
        const bytes = Buffer.from(vkey[3]!, "base64");
        if (bytes.length !== 33 || bytes[0] !== 0x01) throw new Error("only Ed25519 (type 0x01) note verifier keys are supported");
        named = vkey[1]!;
        publicKey = ed25519Key(bytes.subarray(1));
        if (sha256(Buffer.from(named, "utf8"), Buffer.from([0x0a, 0x01]), bytes.subarray(1)).subarray(0, 4).toString("hex") !== vkey[2]) throw new Error("the verifier key's hash does not match its name and key");
      } else {
        const bytes = b64(text);
        if (bytes === undefined) throw new Error("not PEM, base64 or a note verifier key");
        publicKey = bytes.length === 32 ? ed25519Key(bytes) : createPublicKey({ key: bytes, format: "der", type: "spki" });
      }
    } else if (key instanceof Uint8Array) {
      publicKey = key.length === 32 ? ed25519Key(key) : createPublicKey({ key: Buffer.from(key), format: "der", type: "spki" });
    } else {
      publicKey = key.type === "public" ? key : createPublicKey(key);
    }
  } catch (error) {
    throw new EngineError("INVALID_INPUT", `the Rekor log key cannot be read: ${messageOf(error)}`);
  }
  const name = origin ?? named;
  if (name === undefined) throw new EngineError("INVALID_INPUT", "the Rekor log key needs the log's checkpoint origin (its --hostname; for a note verifier key, its name)");
  if (named !== undefined && origin !== undefined && named !== origin) throw new EngineError("INVALID_INPUT", `the verifier key names ${JSON.stringify(named)}, not the origin ${JSON.stringify(origin)}`);
  if (!validName(name)) throw new EngineError("INVALID_INPUT", `not a checkpoint origin: ${JSON.stringify(name)}`);
  const spki = publicKey.export({ type: "spki", format: "der" });
  let scheme: RekorLogKey["scheme"], keyId: Buffer;
  if (publicKey.asymmetricKeyType === "ed25519") {
    scheme = "ed25519";
    keyId = sha256(Buffer.from(name, "utf8"), Buffer.from([0x0a, 0x01]), spki.subarray(12));
  } else if (publicKey.asymmetricKeyType === "ec" && publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1") {
    scheme = "ecdsa-p256";
    keyId = sha256(spki);
  } else {
    throw new EngineError("INVALID_INPUT", `unsupported Rekor log key type ${String(publicKey.asymmetricKeyType)} (Ed25519 or ECDSA P-256)`);
  }
  return Object.freeze({ origin: name, scheme, publicKey, keyId, checkpointKeyId: `0x${keyId.toString("hex")}` });
}

// ---------------------------------------------------------------- signed-note checkpoints

export type VerifiedCheckpoint = Readonly<{ origin: string; size: number; rootHash: Buffer }>;

/**
 * Verifies a C2SP signed-note checkpoint against one pinned log: the origin is the pinned one, at least one signature
 * line carries the log's key hash and every such line verifies (Ed25519 over the note text, or ECDSA P-256 SHA-256 DER).
 * Lines from other keys (witness cosignatures) are ignored. Throws with the reason.
 */
export function verifyCheckpointNote(envelope: unknown, log: RekorLogKey): VerifiedCheckpoint {
  if (typeof envelope !== "string" || !envelope.endsWith("\n")) throw new Error("the checkpoint is not a signed note");
  const cut = envelope.lastIndexOf("\n\n");
  if (cut < 0) throw new Error("the checkpoint has no signature block");
  const text = envelope.slice(0, cut + 1);
  const lines = text.split("\n").slice(0, -1);
  if (lines.length < 3) throw new Error("the checkpoint has fewer than three lines");
  const [origin, sizeText, rootText] = lines as [string, string, string];
  const size = /^(0|[1-9][0-9]*)$/.test(sizeText) ? Number(sizeText) : Number.NaN;
  const rootHash = b64(rootText);
  if (!isU53(size) || rootHash === undefined || rootHash.length !== 32) throw new Error("the checkpoint's size or root hash is malformed");
  // A Rekor v1 shard writes "<name> - <tree id>" as its origin and signs as <name>.
  const v1Origin = log.scheme === "ecdsa-p256" && origin.startsWith(`${log.origin} - `) && /^[0-9]+$/.test(origin.slice(log.origin.length + 3));
  if (origin !== log.origin && !v1Origin) throw new Error(`the checkpoint origin ${JSON.stringify(origin)} is not the pinned log ${JSON.stringify(log.origin)}`);
  const keyHash = log.keyId.subarray(0, 4);
  const signatures: Buffer[] = [];
  for (const line of envelope.slice(cut + 2, -1).split("\n")) {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (m === null) throw new Error("the checkpoint has a malformed signature line");
    // C2SP signed-note: a decoder rejects noncanonical base64 (extra padding, nonzero pad bits): strict round trip.
    const bytes = b64(m[2]);
    if (bytes === undefined) throw new Error("the checkpoint has a signature line that is not canonical base64");
    if (m[1] === log.origin && bytes.length > 4 && bytes.subarray(0, 4).equals(keyHash)) signatures.push(bytes.subarray(4));
  }
  if (signatures.length === 0) throw new Error(`the checkpoint carries no signature by the pinned key of ${log.origin} (${log.checkpointKeyId})`);
  const message = Buffer.from(text, "utf8");
  const verifies = (sig: Buffer): boolean => {
    try {
      return log.scheme === "ed25519" ? sig.length === 64 && nodeVerify(null, message, log.publicKey, sig) : nodeVerify("sha256", message, log.publicKey, sig);
    } catch { return false; }
  };
  if (!signatures.every(verifies)) throw new Error("the checkpoint signature does not verify with the pinned log key");
  return Object.freeze({ origin, size, rootHash });
}

// ---------------------------------------------------------------- publisher key (the Rekor v2 entry signer)

/** The publisher key's DER SPKI, base64 (what the entry's verifier and the receipt name). */
export const publisherSpkiOf = (key: KeyObject): string => createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64");
const isP256 = (key: KeyObject): boolean => key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1";

/** A new ECDSA P-256 private key for one Rekor v2 entry: the default, so that the key does not link one entry to the next (the digest and time of each entry stay visible in the log). */
export const freshRekorPublisherKey = (): KeyObject => generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
/** `<history>.rekor-publisher.pem`: a fixed ECDSA P-256 publisher key, for an operator who chooses one (never an owner key). */
export const rekorPublisherKeyPathFor = (historyFile: string): string => `${historyFile}.rekor-publisher.pem`;

/** Reads a PKCS#8 PEM P-256 private key; `KEY_UNAVAILABLE` when missing or not P-256. */
export function loadRekorPublisherKey(path: string): KeyObject {
  let pem: string;
  try {
    pem = readRegularFileSync(path, "utf8");
  } catch (error) {
    throw new EngineError("KEY_UNAVAILABLE", `the Rekor publisher key ${path} cannot be read: ${messageOf(error)}`);
  }
  return rekorPublisherKeyFromPem(pem, path);
}
/** MR-467: the publisher key from PEM text already read (by the caller's own rule; `path` names it in a refusal). */
export function rekorPublisherKeyFromPem(pem: string, path: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch (error) {
    throw new EngineError("KEY_UNAVAILABLE", `the Rekor publisher key ${path} cannot be read: ${messageOf(error)}`);
  }
  if (!isP256(key)) throw new EngineError("KEY_UNAVAILABLE", `the Rekor publisher key ${path} is not an ECDSA P-256 key`);
  return key;
}

/** Creates a new publisher key file (exclusive, mode 0600) and returns the key; `KEY_EXISTS` when the file exists. */
export function createRekorPublisherKey(path: string): KeyObject {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  let fd: number;
  try {
    // MR-483: the private key goes into the file at the name, never through a link there (Windows CREATE_NEW follows one).
    fd = openNewFileAtName(path, 0o600);
  } catch (error) {
    if ((error as { code?: unknown }).code === "EEXIST") throw new EngineError("KEY_EXISTS", `${path} already exists`);
    throw new EngineError("KEY_UNAVAILABLE", `cannot create ${path}: ${messageOf(error)}`);
  }
  try { writeAllSync(fd, privateKey.export({ type: "pkcs8", format: "pem" }) as string); } finally { closeSync(fd); }
  return privateKey;
}

/** The artifact a Rekor v2 receipt logs: the canonical bytes of the owner-signed head attestation. */
export const rekorArtifactOf = (attestation: HeadAttestation): Buffer => Buffer.from(canonicalEncode(attestation), "utf8");

/** The `CreateEntryRequest` body (protobuf JSON) for `POST /api/v2/log/entries`. */
export function hashedRekordV2Request(artifact: Uint8Array, publisherKey: KeyObject): Readonly<Record<string, unknown>> {
  if (publisherKey.type !== "private" || !isP256(publisherKey)) throw new EngineError("INVALID_INPUT", "the Rekor publisher key must be an ECDSA P-256 private key");
  return {
    hashedRekordRequestV002: {
      digest: sha256(artifact).toString("base64"),
      signature: { content: nodeSign("sha256", artifact, publisherKey).toString("base64"), verifier: { publicKey: { rawBytes: publisherSpkiOf(publisherKey) }, keyDetails: PUBLISHER_KEY_DETAILS } },
    },
  };
}

// ---------------------------------------------------------------- receipt verification

export type RekorReceiptFormat = "rekor-v2" | "rekor-v2-rc2.3" | "rekor-v1" | "unrecognized";
export type RekorReceiptReport = Readonly<{
  ok: boolean;
  format: RekorReceiptFormat;
  /** Each failure as `REKOR_*: explanation`. */
  failures: readonly string[];
  logIndex: number | null;
  /** The pinned log whose checkpoint verified. */
  log: Readonly<{ origin: string; checkpointKeyId: string }> | null;
  checkpoint: Readonly<{ origin: string; size: number; rootHash: string }> | null;
  /** The exact signed checkpoint note that verified under the pinned log key (the one the inclusion proof is checked against). */
  checkpointNote: string | null;
  /** sha256 of the logged artifact, `0x`-hex. */
  artifactDigest: string | null;
  /** Rekor v1 only: the log's own claim of when it integrated the entry (seconds), signed in its SET. Rekor v2 has none. */
  integratedTime: number | null;
}>;
export type RekorVerifyInput = Readonly<{
  receipt: unknown;
  /** The head the `ANCHOR_RECORDED` event names. */
  anchoredHead: HistoryHead;
  domain: AuthorizationDomain;
  algorithm: HashAlgorithm;
  /** The owner keys in force at `anchoredHead.position`. */
  ownerKeys: readonly OwnerKey[];
  /** Pinned log keys; a receipt verifies only under one of them. */
  logs: readonly RekorLogKey[];
  /** Optional: accept Rekor v2 entries only from these publisher keys (DER SPKI base64). */
  publisherKeys?: readonly string[];
}>;

/** Which receipt shape a recorded receipt has (`unrecognized`: none this release can verify). */
export function rekorReceiptFormat(receipt: unknown): RekorReceiptFormat {
  if (!isRecord(receipt)) return "unrecognized";
  if (receipt.version === REKOR_V2_RECEIPT_VERSION) return "rekor-v2";
  if (typeof receipt.canonicalizedBody === "string" && isRecord(receipt.inclusionProof)) return "rekor-v2-rc2.3";
  const values = Object.values(receipt);
  if (values.length === 1 && isRecord(values[0]) && typeof values[0].body === "string" && isRecord(values[0].verification)) return "rekor-v1";
  return "unrecognized";
}

const sameHead = (a: unknown, b: HistoryHead): boolean =>
  isRecord(a) && a.hash === b.hash && a.position === b.position && a.canonicalTime === b.canonicalTime;

/** The 1.0.0-rc.2.3 / v1 artifact: the 32-byte head attestation hash, which is what the owner key signed. */
const legacyArtifact = (input: RekorVerifyInput): Buffer => Buffer.from(headAttestationHash(input.domain, input.anchoredHead, input.algorithm).slice(2), "hex");
/** Is `key` an Ed25519 owner key in force, and does its signature over `artifact` verify? */
const ownerSigned = (input: RekorVerifyInput, key: KeyObject, signature: Buffer, artifact: Buffer): boolean => {
  if (key.asymmetricKeyType !== "ed25519") return false;
  const raw = `0x${key.export({ type: "spki", format: "der" }).subarray(12).toString("hex")}`;
  if (!input.ownerKeys.some((k) => k.scheme === "ed25519" && k.credential === raw)) return false;
  try { return nodeVerify(null, artifact, key, signature); } catch { return false; }
};

/**
 * Verifies one recorded Rekor receipt for the head an `ANCHOR_RECORDED` event names, against pinned log keys.
 * Never throws for a bad receipt: `failures` says what failed and `ok` is false. Codes: REKOR_RECEIPT_UNRECOGNIZED,
 * REKOR_RECEIPT_MALFORMED, REKOR_ATTESTATION_INVALID, REKOR_BODY_MISMATCH, REKOR_SIGNATURE_INVALID,
 * REKOR_PUBLISHER_NOT_PINNED, REKOR_LOG_NOT_PINNED, REKOR_CHECKPOINT_INVALID, REKOR_CHECKPOINT_NOT_COVERING,
 * REKOR_PROOF_FIELDS_MISMATCH, REKOR_INCLUSION_INVALID, REKOR_SET_INVALID.
 */
export function verifyRekorReceipt(input: RekorVerifyInput): RekorReceiptReport {
  const format = rekorReceiptFormat(input.receipt);
  const failures: string[] = [];
  const bad = (code: string, message: string): void => { failures.push(`${code}: ${message}`); };
  let logIndex: number | null = null, artifactDigest: string | null = null, integratedTime: number | null = null;
  let checkpoint: VerifiedCheckpoint | undefined, log: RekorLogKey | undefined, checkpointNote: string | null = null;
  const done = (): RekorReceiptReport => Object.freeze({
    ok: failures.length === 0, format, failures: Object.freeze(failures), logIndex,
    log: log === undefined ? null : Object.freeze({ origin: log.origin, checkpointKeyId: log.checkpointKeyId }),
    checkpoint: checkpoint === undefined ? null : Object.freeze({ origin: checkpoint.origin, size: checkpoint.size, rootHash: `0x${checkpoint.rootHash.toString("hex")}` }),
    checkpointNote, artifactDigest, integratedTime,
  });
  if (format === "unrecognized") { bad("REKOR_RECEIPT_UNRECOGNIZED", "the receipt is not a Rekor v2 receipt, an 1.0.0-rc.2.3 Rekor entry or a Rekor v1 entry"); return done(); }
  if (input.logs.length === 0) { bad("REKOR_LOG_NOT_PINNED", "no Rekor log key was pinned, so no checkpoint can be trusted"); return done(); }
  const receipt = input.receipt as Record<string, unknown>;

  /** The pinned log a checkpoint verifies under (preferring the one whose key ID the entry names). */
  const checkpointUnder = (envelope: unknown, claimedKeyId: Buffer | undefined): void => {
    const candidates = claimedKeyId === undefined ? input.logs : input.logs.filter((l) => l.keyId.equals(claimedKeyId));
    if (candidates.length === 0) { bad("REKOR_LOG_NOT_PINNED", `the entry names log ${claimedKeyId === undefined ? "?" : `0x${claimedKeyId.toString("hex")}`}, which is not a pinned log`); return; }
    const reasons: string[] = [];
    for (const candidate of candidates) {
      try { checkpoint = verifyCheckpointNote(envelope, candidate); log = candidate; checkpointNote = envelope as string; return; } catch (error) { reasons.push(messageOf(error)); }
    }
    bad("REKOR_CHECKPOINT_INVALID", reasons.join("; "));
  };
  const inclusion = (leaf: Buffer, index: number, proof: readonly Buffer[] | undefined, fields: Readonly<{ logIndex: unknown; treeSize: unknown; rootHash: Buffer | undefined }>): void => {
    if (checkpoint === undefined) return;
    if (index >= checkpoint.size) { bad("REKOR_CHECKPOINT_NOT_COVERING", `the entry's index ${index} is not inside the checkpoint's tree of size ${checkpoint.size}`); return; }
    if (u53(fields.treeSize) !== checkpoint.size || u53(fields.logIndex) !== index || fields.rootHash === undefined || !fields.rootHash.equals(checkpoint.rootHash)) {
      bad("REKOR_PROOF_FIELDS_MISMATCH", "the inclusion proof's index, tree size or root hash disagree with the signed checkpoint");
    }
    if (proof === undefined || !verifyInclusion(index, checkpoint.size, leaf, proof, checkpoint.rootHash)) bad("REKOR_INCLUSION_INVALID", "the inclusion proof does not take the entry to the signed checkpoint root");
  };

  if (format === "rekor-v1") {
    const entry = Object.values(receipt)[0] as Record<string, unknown>;
    const body = b64(entry.body), verification = entry.verification as Record<string, unknown>;
    const proofRecord = isRecord(verification.inclusionProof) ? verification.inclusionProof : undefined;
    logIndex = u53(entry.logIndex) ?? null;
    const shardIndex = u53(proofRecord?.logIndex);
    const logId = hexOf(entry.logID);
    if (body === undefined || logIndex === null || shardIndex === undefined || logId === undefined || proofRecord === undefined) { bad("REKOR_RECEIPT_MALFORMED", "the Rekor v1 entry lacks body, logIndex, logID or an inclusion proof"); return done(); }
    const artifact = legacyArtifact(input);
    artifactDigest = `0x${sha256(artifact).toString("hex")}`;
    let parsed: unknown;
    try { parsed = JSON.parse(body.toString("utf8")); } catch { parsed = undefined; }
    const spec = isRecord(parsed) && parsed.kind === "hashedrekord" && parsed.apiVersion === "0.0.1" && isRecord(parsed.spec) ? parsed.spec : undefined;
    const data = spec !== undefined && isRecord(spec.data) && isRecord(spec.data.hash) ? spec.data.hash : undefined;
    const sig = spec !== undefined && isRecord(spec.signature) ? spec.signature : undefined;
    if (data?.algorithm !== "sha256" || data.value !== artifactDigest.slice(2)) bad("REKOR_BODY_MISMATCH", "the logged hash is not the hash of this head's attestation artifact");
    else {
      let key: KeyObject | undefined;
      try { key = createPublicKey(Buffer.from(String((sig?.publicKey as Record<string, unknown> | undefined)?.content), "base64").toString("utf8")); } catch { key = undefined; }
      const signature = b64(sig?.content);
      if (key === undefined || signature === undefined || !ownerSigned(input, key, signature, artifact)) bad("REKOR_SIGNATURE_INVALID", "the entry is not signed over the artifact by an owner key in force at that head");
    }
    checkpointUnder(proofRecord.checkpoint, logId);
    const proof = Array.isArray(proofRecord.hashes) ? proofRecord.hashes.map(hexOf) : undefined;
    inclusion(rekorLeafHash(body), shardIndex, proof?.every((h) => h?.length === 32) === true ? (proof as Buffer[]) : undefined, { logIndex: proofRecord.logIndex, treeSize: proofRecord.treeSize, rootHash: hexOf(proofRecord.rootHash) });
    // The SET: the log's signature over {body, integratedTime, logID, logIndex}, the only signed time a Rekor log gives.
    const time = u53(entry.integratedTime), set = b64(verification.signedEntryTimestamp);
    if (log !== undefined) {
      const payload = Buffer.from(JSON.stringify({ body: entry.body, integratedTime: time, logID: entry.logID, logIndex }), "utf8");
      let okSet = false;
      try { okSet = time !== undefined && set !== undefined && nodeVerify("sha256", payload, log.publicKey, set); } catch { okSet = false; }
      if (okSet) integratedTime = time!;
      else bad("REKOR_SET_INVALID", "the signed entry timestamp is missing or does not verify with the pinned log key");
    }
    return done();
  }

  // Rekor v2 TransparencyLogEntry (new receipt: receipt.entry; 1.0.0-rc.2.3: the receipt itself).
  const entry = format === "rekor-v2" ? receipt.entry : receipt;
  const proofRecord = isRecord(entry) && isRecord(entry.inclusionProof) ? entry.inclusionProof : undefined;
  const bodyBytes = isRecord(entry) ? b64(entry.canonicalizedBody) : undefined;
  logIndex = isRecord(entry) ? u53(entry.logIndex) ?? null : null;
  if (proofRecord === undefined || bodyBytes === undefined || logIndex === null) { bad("REKOR_RECEIPT_MALFORMED", "the entry lacks logIndex, canonicalizedBody or an inclusion proof"); return done(); }
  const tle = entry as Record<string, unknown>;
  let body: unknown;
  try { body = JSON.parse(bodyBytes.toString("utf8")); } catch { body = undefined; }
  const spec = isRecord(body) && body.kind === "hashedrekord" && body.apiVersion === "0.0.2" && isRecord(body.spec) && isRecord(body.spec.hashedRekordV002) ? body.spec.hashedRekordV002 : undefined;
  const kv = isRecord(tle.kindVersion) ? tle.kindVersion : undefined;
  const signature = spec !== undefined && isRecord(spec.signature) ? spec.signature : undefined;
  const verifier = signature !== undefined && isRecord(signature.verifier) ? signature.verifier : undefined;
  const verifierSpki = verifier !== undefined && isRecord(verifier.publicKey) ? b64(verifier.publicKey.rawBytes) : undefined;
  const signatureBytes = b64(signature?.content);
  let artifact: Buffer | undefined;
  if (spec === undefined || (kv !== undefined && (kv.kind !== "hashedrekord" || kv.version !== "0.0.2"))) {
    bad("REKOR_BODY_MISMATCH", "the logged body is not a hashedrekord 0.0.2 entry");
  } else if (format === "rekor-v2") {
    const attestation = receipt.attestation;
    if (!sameHead((attestation as { head?: unknown } | null)?.head, input.anchoredHead)) bad("REKOR_ATTESTATION_INVALID", "the receipt's attestation is not of the anchored head");
    else if (!verifyHeadAttestation(attestation, input.domain, input.ownerKeys, input.algorithm)) bad("REKOR_ATTESTATION_INVALID", "the receipt's head attestation does not verify against the owner keys in force at that head");
    try { artifact = rekorArtifactOf(attestation as HeadAttestation); } catch { artifact = undefined; }
    if (artifact !== undefined) {
      artifactDigest = `0x${sha256(artifact).toString("hex")}`;
      const data = isRecord(spec.data) ? spec.data : undefined;
      if (data?.algorithm !== "SHA2_256" || b64(data.digest)?.equals(sha256(artifact)) !== true) bad("REKOR_BODY_MISMATCH", "the logged digest is not the digest of the receipt's head attestation");
      if (verifier?.keyDetails !== PUBLISHER_KEY_DETAILS || verifierSpki === undefined) bad("REKOR_SIGNATURE_INVALID", "the entry's verifier is not an ECDSA P-256 publisher key");
      else {
        const named = (receipt.publisher as { publicKey?: unknown } | undefined)?.publicKey;
        if (named !== verifierSpki.toString("base64")) bad("REKOR_BODY_MISMATCH", "the receipt names another publisher key than the logged entry");
        if (input.publisherKeys !== undefined && !input.publisherKeys.includes(verifierSpki.toString("base64"))) bad("REKOR_PUBLISHER_NOT_PINNED", "the entry was signed by a publisher key that is not pinned");
        // The label says P-256; the key itself must be one (an RSA or another curve's key under that label is refused).
        let publisher: KeyObject | undefined;
        try { publisher = createPublicKey({ key: verifierSpki, format: "der", type: "spki" }); } catch { publisher = undefined; }
        const p256 = publisher !== undefined && publisher.asymmetricKeyType === "ec" && publisher.asymmetricKeyDetails?.namedCurve === "prime256v1";
        if (!p256) bad("REKOR_SIGNATURE_INVALID", "the entry's verifier key is not an ECDSA P-256 key, whatever its label says");
        else {
          let ok = false;
          try { ok = signatureBytes !== undefined && nodeVerify("sha256", artifact, publisher!, signatureBytes); } catch { ok = false; }
          if (!ok) bad("REKOR_SIGNATURE_INVALID", "the publisher signature does not verify over the attestation bytes");
        }
      }
    } else bad("REKOR_ATTESTATION_INVALID", "the receipt's attestation is not canonical");
  } else {
    artifact = legacyArtifact(input);
    artifactDigest = `0x${sha256(artifact).toString("hex")}`;
    const data = isRecord(spec.data) ? spec.data : undefined;
    if (data?.algorithm !== "SHA2_256" || b64(data.digest)?.equals(sha256(artifact)) !== true) bad("REKOR_BODY_MISMATCH", "the logged digest is not the digest of this head's attestation artifact");
    let key: KeyObject | undefined;
    try { key = verifierSpki === undefined ? undefined : createPublicKey({ key: verifierSpki, format: "der", type: "spki" }); } catch { key = undefined; }
    if (key === undefined || signatureBytes === undefined || !ownerSigned(input, key, signatureBytes, artifact)) bad("REKOR_SIGNATURE_INVALID", "the entry is not signed over the artifact by an owner key in force at that head");
  }
  const claimedKeyId = isRecord(tle.logId) ? b64(tle.logId.keyId) : undefined;
  checkpointUnder(isRecord(proofRecord.checkpoint) ? proofRecord.checkpoint.envelope : undefined, claimedKeyId);
  const proof = Array.isArray(proofRecord.hashes) ? proofRecord.hashes.map(b64) : undefined;
  inclusion(rekorLeafHash(bodyBytes), logIndex, proof?.every((h) => h?.length === 32) === true ? (proof as Buffer[]) : undefined, { logIndex: proofRecord.logIndex, treeSize: proofRecord.treeSize, rootHash: b64(proofRecord.rootHash) });
  return done();
}

// ---------------------------------------------------------------- write guard

const PUBLIC_V1_HOSTS = new Set(["rekor.sigstore.dev", "rekor.sigstage.dev"]);
const PUBLIC_SIGSTORE = /(^|\.)(sigstore\.dev|sigstage\.dev)$/i;

/**
 * The Rekor URL a submission may go to. Loopback is always allowed. A public Sigstore log needs `allowPublicLog`
 * (entries there are public and permanent, and show the history's anchoring cadence); any other remote host needs
 * `allowRemote`. A remote URL must be https. The public Rekor v1 hosts are refused with an explanation.
 */
export function guardRekorUrl(url: string, options: Readonly<{ allowRemote?: boolean; allowPublicLog?: boolean }> = {}): string {
  let u: URL;
  try { u = new URL(url); } catch { throw new EngineError("INVALID_INPUT", `not a URL: ${JSON.stringify(url)}`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new EngineError("INVALID_INPUT", `the Rekor URL must be http or https: ${url}`);
  // One terminal DNS root dot names the same host ("rekor.sigstore.dev." is rekor.sigstore.dev): it is removed before the
  // host is classified, so it cannot step around the v1 refusal or the public-log consent; more than one, or an empty
  // label, is refused. (A DNS alias of a public host is another name, and is not recognized by name.)
  let host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host === "" || host.endsWith(".") || host.startsWith(".") || host.includes("..")) throw new EngineError("INVALID_INPUT", `the Rekor URL's host name is malformed: ${url}`);
  if (u.hostname !== host && !u.hostname.startsWith("[")) u.hostname = host;
  if (PUBLIC_V1_HOSTS.has(host)) {
    throw new EngineError("ANCHOR_LOG_REJECTED", `${host} serves the Rekor v1 API, which this release does not write to; pass the URL of a Rekor v2 (rekor-tiles) log`, { reason: "REKOR_V1_API", host });
  }
  const loopback = host === "localhost" || host === "::1" || /^127\.\d+\.\d+\.\d+$/.test(host);
  if (!loopback) {
    if (PUBLIC_SIGSTORE.test(host) ? options.allowPublicLog !== true : options.allowRemote !== true) {
      throw new EngineError("ANCHOR_LOG_REJECTED", PUBLIC_SIGSTORE.test(host)
        ? `${host} is a public Sigstore log: its entries are public and permanent; pass allowPublicLog (--allow-public-log) to write there`
        : `${host} is not a loopback host; pass allowRemote (--allow-remote) to write to a remote Rekor log`, { reason: PUBLIC_SIGSTORE.test(host) ? "PUBLIC_LOG" : "REMOTE_NOT_ALLOWED", host });
    }
    if (u.protocol !== "https:") throw new EngineError("ANCHOR_LOG_REJECTED", `a remote Rekor log must be reached over https: ${url}`, { reason: "NOT_HTTPS", host });
  }
  return u.href.replace(/\/+$/, "");
}
