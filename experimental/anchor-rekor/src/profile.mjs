// Draft Rekor v2 profile objects (PROFILE.md §R.3): the manifest payload, the trust root, its load checks, and the
// `irontrellis-anchor-statement/1` binding (§19.4 read for a log). Draft literals carry "/draft-1": nothing here is frozen.
import { createPublicKey } from "node:crypto";
import { canonicalEncode, isIdentifier } from "../../../packages/core/src/canonical.ts";
import { hashCanonical } from "../../../packages/core/src/hash.ts";
import { noteKeyId } from "./note.mjs";

export const MANIFEST_VERSION = "irontrellis-rekor-profile-manifest/draft-1";
export const TRUST_ROOT_VERSION = "irontrellis-rekor-trust-root/draft-1";
export const STATEMENT_VERSION = "irontrellis-anchor-statement/1";
/** Draft class table (PROFILE.md §R.7): TEST only; not a row of the A-183.1 table, which a ruling would have to extend. */
export const REKOR_TEST_PROFILE_ID = "irontrellis-anchoring-profile/rekor-v2-test/1";
export const PUBLISHER_SCHEME = "ecdsa-p256-sha256";

const STATEMENT_KEYS = ["attestationDigest", "availability", "chain", "domain", "evidence", "genesisEventHash", "head", "historyId",
  "predecessor", "previousHead", "profile", "projectionHead", "sequence", "stateRoot", "version"];
const MANIFEST_KEYS = ["domain", "genesisEventHash", "historyId", "id", "log", "publisher", "supersedes", "version", "witnessThreshold", "witnesses"];

export class ProfileError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.code = code; }
}
const fail = (check, message) => { throw new ProfileError("TRUST_ROOT_INVALID", `(${check}) ${message}`); };
const isHash = (v) => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const keysAre = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o) && JSON.stringify(Object.keys(o).sort()) === JSON.stringify(keys);
const b64 = (s) => { const b = Buffer.from(String(s), "base64"); if (b.toString("base64") !== s) throw new Error("not canonical base64"); return b; };

export const statementBytes = (statement) => Buffer.from(canonicalEncode(statement), "utf8");
export const statementDigest = (statement) => hashCanonical(statement, "sha256");
export const checkpointKeyIdOf = (origin, logPublicKey) => `0x${noteKeyId(origin, 0x01, logPublicKey).toString("hex")}`;
export const chainOf = (manifest) => Object.freeze({ id: `sigstore-rekor-v2:${manifest.log.origin}`, destination: manifest.log.checkpointKeyId });

/** Builds the payload; `log.checkpointKeyId` is derived, not supplied. */
export function rekorManifest({ id = REKOR_TEST_PROFILE_ID, domain, historyId, genesisEventHash, log, publisherSpki, witnesses = [], witnessThreshold = 0, supersedes = null }) {
  const logKey = b64(log.publicKey);
  return { version: MANIFEST_VERSION, id, domain, historyId, genesisEventHash,
    log: { origin: log.origin, publicKey: log.publicKey, checkpointKeyId: checkpointKeyIdOf(log.origin, logKey) },
    publisher: { scheme: PUBLISHER_SCHEME, publicKey: Buffer.from(publisherSpki).toString("base64") },
    witnesses: witnesses.map((w) => ({ name: w.name, publicKey: w.publicKey })), witnessThreshold, supersedes };
}
export const trustRootOf = (manifest) => ({ version: TRUST_ROOT_VERSION, manifest, manifestHash: hashCanonical(manifest, "sha256") });

/** Load validation (PROFILE.md §R.3, checks R1–R6). Returns a frozen, decoded view; throws TRUST_ROOT_INVALID {check}. */
export function loadTrustRoot(root) {
  if (!keysAre(root, ["manifest", "manifestHash", "version"]) || root.version !== TRUST_ROOT_VERSION) fail("R1", "not a trust root");
  const m = root.manifest;
  if (!keysAre(m, MANIFEST_KEYS) || m.version !== MANIFEST_VERSION || !isIdentifier(m.id)) fail("R1", "manifest shape");
  if (!isHash(m.historyId) || !isHash(m.genesisEventHash) || m.supersedes !== null) fail("R1", "manifest bindings (supersedes is not drafted)");
  let canonicalOk = true;
  try { canonicalEncode(m); } catch { canonicalOk = false; }
  if (!canonicalOk || root.manifestHash !== hashCanonical(m, "sha256")) fail("R2", "manifestHash is not hashCanonical(manifest)");
  if (!keysAre(m.log, ["checkpointKeyId", "origin", "publicKey"]) || !isIdentifier(m.log.origin) || /\s/.test(m.log.origin)) fail("R3", "log shape");
  let logKey, publisher;
  try { logKey = b64(m.log.publicKey); } catch { fail("R3", "log key encoding"); }
  if (logKey.length !== 32) fail("R3", "log key is not a raw Ed25519 key");
  if (m.log.checkpointKeyId !== checkpointKeyIdOf(m.log.origin, logKey)) fail("R3", "checkpointKeyId is not the C2SP key ID of origin and key");
  if (!keysAre(m.publisher, ["publicKey", "scheme"]) || m.publisher.scheme !== PUBLISHER_SCHEME) fail("R4", "publisher scheme");
  try { publisher = createPublicKey({ key: b64(m.publisher.publicKey), format: "der", type: "spki" }); } catch { fail("R4", "publisher key encoding"); }
  if (publisher.asymmetricKeyType !== "ec" || publisher.asymmetricKeyDetails?.namedCurve !== "prime256v1") fail("R4", "publisher key is not P-256");
  if (!Array.isArray(m.witnesses) || !Number.isSafeInteger(m.witnessThreshold) || m.witnessThreshold < 0 || m.witnessThreshold > m.witnesses.length) fail("R5", "witness policy");
  const names = new Set();
  const witnesses = m.witnesses.map((w) => {
    if (!keysAre(w, ["name", "publicKey"]) || !isIdentifier(w.name) || /\s/.test(w.name) || names.has(w.name)) fail("R5", "witness entry");
    names.add(w.name);
    let key; try { key = b64(w.publicKey); } catch { fail("R5", "witness key encoding"); }
    if (key.length !== 32 || key.equals(logKey)) fail("R5", "witness key must be a raw Ed25519 key distinct from the log key");
    return Object.freeze({ name: w.name, publicKey: key });
  });
  if (m.id !== REKOR_TEST_PROFILE_ID) fail("R6", "profile id outside the draft class table");
  return Object.freeze({ root, manifest: m, manifestHash: root.manifestHash, class: "TEST", chain: chainOf(m),
    log: Object.freeze({ origin: m.log.origin, publicKey: logKey, checkpointKeyId: m.log.checkpointKeyId }),
    publisher, publisherSpki: b64(m.publisher.publicKey), witnesses: Object.freeze(witnesses), witnessThreshold: m.witnessThreshold });
}

/** A statement for this trust root: the history-side fields come from the caller, the profile and chain from the root. */
export function rekorStatement(t, { head, stateRoot, projectionHead, attestationDigest, sequence = 0, predecessor = null, previousHead = null,
  evidence = { manifestDigest: null, certificateDigest: null, checkpointEventId: null }, availability = "ANCHOR_ONLY" }) {
  const m = t.manifest;
  return { version: STATEMENT_VERSION, domain: m.domain, historyId: m.historyId, genesisEventHash: m.genesisEventHash,
    profile: { id: m.id, manifestHash: t.manifestHash }, head, stateRoot, projectionHead, attestationDigest, sequence,
    predecessor, previousHead, chain: { ...t.chain }, evidence, availability };
}

/** §19.4 read for this profile, plus closed shape and the §6.2 sequence-0 rule. Returns the list of failed checks (empty = bound). */
export function bindingFailures(t, s) {
  const out = [];
  if (!keysAre(s, STATEMENT_KEYS) || s.version !== STATEMENT_VERSION) return ["statement is not a closed irontrellis-anchor-statement/1"];
  const m = t.manifest;
  const same = (a, b) => { try { return canonicalEncode(a) === canonicalEncode(b); } catch { return false; } };
  if (s.profile?.manifestHash !== t.manifestHash) out.push("profile.manifestHash");
  if (s.profile?.id !== m.id) out.push("profile.id");
  if (!same(s.domain, m.domain)) out.push("domain");
  if (s.historyId !== m.historyId) out.push("historyId");
  if (s.genesisEventHash !== m.genesisEventHash) out.push("genesisEventHash");
  if (s.chain?.id !== t.chain.id) out.push("chain.id");
  if (s.chain?.destination !== t.chain.destination) out.push("chain.destination");
  if ((s.sequence === 0) !== (s.predecessor === null && s.previousHead === null)) out.push("sequence/predecessor");
  return out;
}
