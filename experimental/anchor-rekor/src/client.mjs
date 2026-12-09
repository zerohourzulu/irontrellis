// Rekor v2 anchoring client (PROFILE.md): submit an `irontrellis-anchor-statement/1` as a hashedrekord entry signed by
// the profile's dedicated publisher key, and verify inclusion of that exact statement against a log-signed checkpoint,
// optionally a later consistent checkpoint and pinned witness cosignatures. Experimental; outside Core.
import { createPublicKey, sign, verify } from "node:crypto";
import { leafHash, rootOfLeaves, verifyConsistency, verifyInclusion } from "./merkle.mjs";
import { verifyCheckpoint } from "./note.mjs";
import { bindingFailures, statementBytes, statementDigest } from "./profile.mjs";
import { treeReader } from "./tiles.mjs";

export const REPORT_VERSION = "irontrellis-rekor-anchor-report/draft-1";
const KEY_DETAILS = "PKIX_ECDSA_P256_SHA_256";
const PUBLIC_SIGSTORE = /(^|\.)(sigstore\.dev|sigstage\.dev)$/i;

export class RekorAnchorError extends Error {
  constructor(code, message, detail) { super(`${code}: ${message}`); this.code = code; this.detail = detail; }
}

/** Loopback only unless `allowRemote`; the public Sigstore instances are refused outright by this prototype. */
export function guardWriteUrl(url, { allowRemote = false } = {}) {
  let u;
  try { u = new URL(url); } catch { throw new RekorAnchorError("REKOR_URL_INVALID", `not a URL: ${url}`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new RekorAnchorError("REKOR_URL_INVALID", "http or https only");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (PUBLIC_SIGSTORE.test(host)) throw new RekorAnchorError("REKOR_PUBLIC_LOG_REFUSED", `${host} is a public Sigstore log; this prototype never writes to one`);
  const loopback = host === "localhost" || host === "::1" || /^127\.\d+\.\d+\.\d+$/.test(host);
  if (!loopback && !allowRemote) throw new RekorAnchorError("REKOR_REMOTE_REFUSED", `${host} is not loopback (pass allowRemote for a private log)`);
  return u.href.replace(/\/+$/, "");
}

/** The hashedrekord request for a statement: digest = sha256(canonical bytes) = the statement digest; ECDSA P-256 over the bytes. */
export function hashedRekordRequest(t, statement, publisherKey) {
  if (createPublicKey(publisherKey).export({ type: "spki", format: "der" }).equals(t.publisherSpki) === false) {
    throw new RekorAnchorError("REKOR_PUBLISHER_KEY_MISMATCH", "the signing key is not the trust root's publisher key");
  }
  const bytes = statementBytes(statement);
  const digest = statementDigest(statement);
  return { bytes, digest, body: { hashedRekordRequestV002: {
    digest: Buffer.from(digest.slice(2), "hex").toString("base64"),
    signature: { content: sign("sha256", bytes, publisherKey).toString("base64"),
      verifier: { publicKey: { rawBytes: t.publisherSpki.toString("base64") }, keyDetails: KEY_DETAILS } } } } };
}

/**
 * Submits one statement and verifies the returned entry before returning it. Returns `{digest, entry, report}`; `entry`
 * (the TransparencyLogEntry as returned) and the statement bytes are what the evidence bundle keeps.
 */
export async function submitStatement({ trustRoot: t, statement, publisherKey, writeUrl, fetch: fetchImpl = globalThis.fetch, allowRemote = false }) {
  const base = guardWriteUrl(writeUrl, { allowRemote });
  const unbound = bindingFailures(t, statement);
  if (unbound.length > 0) throw new RekorAnchorError("REKOR_STATEMENT_UNBOUND", `statement is not bound to the trust root: ${unbound.join(", ")}`, unbound);
  const { digest, body } = hashedRekordRequest(t, statement, publisherKey);
  const response = await fetchImpl(`${base}/api/v2/log/entries`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body) });
  const text = await response.text();
  if (!response.ok) throw new RekorAnchorError("REKOR_REJECTED", `log answered ${response.status}: ${text.slice(0, 200)}`, { status: response.status });
  let entry;
  try { entry = JSON.parse(text); } catch { throw new RekorAnchorError("REKOR_RECEIPT_INVALID", "response is not JSON"); }
  const report = await verifyRekorAnchor({ trustRoot: t, statement, entry });
  if (!report.ok) throw new RekorAnchorError("REKOR_RECEIPT_INVALID", `the log's answer does not verify: ${report.failures.join("; ")}`, report);
  return Object.freeze({ digest, entry, report });
}

const b64list = (list) => (Array.isArray(list) ? list.map((h) => Buffer.from(String(h), "base64")) : null);
const u53 = (v) => { const n = typeof v === "string" && /^(0|[1-9][0-9]*)$/.test(v) ? Number(v) : v; return Number.isSafeInteger(n) && n >= 0 ? n : null; };

/**
 * Verifies that `statement` is the entry `entry` of the pinned log (PROFILE.md §R.4, V1–V7). Options: `predecessor` (the
 * statement at sequence − 1, for §6.3's first obligation), `later` ({envelope, proof?: base64[], source?}) a later
 * checkpoint to extend the entry's tree to, with a consistency proof given or built from a tile source.
 * Never throws for a bad entry: the report's `failures` say what failed and `ok` is false.
 */
export async function verifyRekorAnchor({ trustRoot: t, statement, entry, predecessor = null, later = null }) {
  const failures = [];
  const bad = (code, message) => failures.push(`${code}: ${message}`);
  let digest = null;
  // V1 binding and V2 bytes.
  const unbound = bindingFailures(t, statement);
  if (unbound.length > 0) bad("REKOR_STATEMENT_UNBOUND", unbound.join(", "));
  try { digest = statementDigest(statement); } catch (e) { bad("REKOR_STATEMENT_NOT_CANONICAL", e.message); }
  if (predecessor !== null && digest !== null) {
    if (statement.predecessor !== statementDigest(predecessor) || statement.sequence !== predecessor.sequence + 1 ||
      statement.previousHead?.hash !== predecessor.head.hash || statement.previousHead?.position !== predecessor.head.position ||
      statement.head.position < predecessor.head.position) bad("REKOR_PREDECESSOR_MISMATCH", "predecessor/previousHead/sequence do not chain");
  }
  // V3 the logged body is a hashedrekord 0.0.2 over this digest, by the pinned publisher key, with a signature that verifies.
  const logIndex = u53(entry?.logIndex);
  const bodyBytes = typeof entry?.canonicalizedBody === "string" ? Buffer.from(entry.canonicalizedBody, "base64") : null;
  let leaf = null;
  if (logIndex === null || bodyBytes === null || bodyBytes.length === 0) bad("REKOR_ENTRY_MALFORMED", "logIndex or canonicalizedBody missing");
  else {
    leaf = leafHash(bodyBytes);
    let body = null;
    try { body = JSON.parse(bodyBytes.toString("utf8")); } catch { /* reported below */ }
    const spec = body?.spec?.hashedRekordV002;
    if (body?.kind !== "hashedrekord" || body?.apiVersion !== "0.0.2" || entry?.kindVersion?.kind !== "hashedrekord" || entry?.kindVersion?.version !== "0.0.2" || spec === undefined) {
      bad("REKOR_ENTRY_UNSUPPORTED", "only hashedrekord 0.0.2 is understood");
    } else {
      if (spec.data?.algorithm !== "SHA2_256" || digest === null || spec.data?.digest !== Buffer.from(digest.slice(2), "hex").toString("base64")) bad("REKOR_BODY_MISMATCH", "logged digest is not this statement's digest");
      const v = spec.signature?.verifier;
      if (v?.keyDetails !== KEY_DETAILS || v?.publicKey?.rawBytes !== t.publisherSpki.toString("base64")) bad("REKOR_PUBLISHER_MISMATCH", "entry is not signed by the pinned publisher key");
      else if (digest !== null) {
        let ok = false;
        try { ok = verify("sha256", statementBytes(statement), t.publisher, Buffer.from(String(spec.signature.content), "base64")); } catch { ok = false; }
        if (!ok) bad("REKOR_SIGNATURE_INVALID", "publisher signature does not verify over the statement bytes");
      }
    }
  }
  if (entry?.logId?.keyId !== undefined && entry.logId.keyId !== Buffer.from(t.log.checkpointKeyId.slice(2), "hex").toString("base64")) bad("REKOR_LOG_MISMATCH", "logId is not the pinned log's checkpoint key ID");
  // V4 the checkpoint is signed by the pinned log; V5 inclusion of the leaf at logIndex under its root.
  let checkpoint = null;
  try { checkpoint = verifyCheckpoint(entry?.inclusionProof?.checkpoint?.envelope, t.log, t.witnesses); } catch (e) { bad("REKOR_CHECKPOINT_INVALID", e.message); }
  const proof = b64list(entry?.inclusionProof?.hashes);
  if (checkpoint !== null && leaf !== null) {
    if (u53(entry.inclusionProof.treeSize) !== checkpoint.size || u53(entry.inclusionProof.logIndex) !== logIndex ||
      entry.inclusionProof.rootHash !== checkpoint.rootHash.toString("base64")) bad("REKOR_PROOF_FIELDS_MISMATCH", "inclusionProof fields disagree with the signed checkpoint");
    if (proof === null || proof.some((h) => h.length !== 32) || !verifyInclusion(logIndex, checkpoint.size, leaf, proof, checkpoint.rootHash)) {
      bad("REKOR_INCLUSION_INVALID", "inclusion proof does not verify against the signed checkpoint");
    }
  }
  // V6 a later checkpoint, consistent with the entry's.
  let extended = null;
  const cosigned = new Map(checkpoint?.cosignatures.map((c) => [c.name, c.time]) ?? []);
  if (later !== null && checkpoint !== null) {
    try {
      const next = verifyCheckpoint(later.envelope, t.log, t.witnesses);
      const cproof = later.proof !== undefined ? b64list(later.proof) : checkpoint.size === 0 ? [] : await treeReader(later.source, next.size).consistency(checkpoint.size, next.size);
      if (!verifyConsistency(checkpoint.size, next.size, cproof, checkpoint.rootHash, next.rootHash)) bad("REKOR_CONSISTENCY_INVALID", `checkpoint ${next.size} is not consistent with ${checkpoint.size}`);
      else {
        extended = { size: next.size, rootHash: `0x${next.rootHash.toString("hex")}` };
        for (const c of next.cosignatures) if (!cosigned.has(c.name) || cosigned.get(c.name) < c.time) cosigned.set(c.name, c.time);
      }
    } catch (e) { bad("REKOR_CONSISTENCY_INVALID", e.message); }
  }
  // V7 witnesses: distinct pinned witnesses that cosigned the entry's checkpoint or a consistent later one.
  const witnessed = t.witnessThreshold > 0 && cosigned.size >= t.witnessThreshold;
  return Object.freeze({
    version: REPORT_VERSION, ok: failures.length === 0, failures: Object.freeze(failures),
    profileId: t.manifest.id, class: t.class,
    log: { origin: t.log.origin, checkpointKeyId: t.log.checkpointKeyId },
    statement: { digest, historyId: statement?.historyId ?? null, head: statement?.head ? { hash: statement.head.hash, position: statement.head.position } : null, sequence: statement?.sequence ?? null },
    entry: { logIndex, leafHash: leaf === null ? null : `0x${leaf.toString("hex")}` },
    checkpoint: checkpoint === null ? null : { size: checkpoint.size, rootHash: `0x${checkpoint.rootHash.toString("hex")}` },
    consistency: extended,
    witnesses: { threshold: t.witnessThreshold, cosigned: [...cosigned].map(([name, time]) => ({ name, time })).sort((a, b) => (a.name < b.name ? -1 : 1)) },
    mode: witnessed ? "WITNESSED" : "LOG_SIGNED",
    time: null,
  });
}

/** The printed headline (never a report field, as §14.2 rules for the chain report). */
export function headlineOf(report) {
  if (!report.ok) return "not verified";
  const base = "transparency-log evidence (not bracketing; no finality claim); test profile";
  return report.mode === "WITNESSED" ? `${base}; witnessed` : `${base}; log-signed only, split view not excluded`;
}

/**
 * Monitor (PROFILE.md §R.5): scans every entry of the tree at a verified checkpoint, re-deriving the root from the
 * entries alone, and lists the entries the pinned publisher key signed. `known` are the statement digests the evidence
 * chain accounts for; any other publisher entry is `unknown` (equivocation or publisher-key misuse).
 */
export async function monitorPublisher({ trustRoot: t, checkpointEnvelope, source, known = [] }) {
  const cp = verifyCheckpoint(checkpointEnvelope, t.log, t.witnesses);
  const reader = treeReader(source, cp.size);
  const leaves = [], found = [];
  const spki = t.publisherSpki.toString("base64");
  for await (const { index, entry } of reader.entries()) {
    leaves.push(leafHash(entry));
    let body = null;
    try { body = JSON.parse(entry.toString("utf8")); } catch { continue; }
    const spec = body?.kind === "hashedrekord" ? body?.spec?.hashedRekordV002 : undefined;
    if (spec?.signature?.verifier?.publicKey?.rawBytes === spki) found.push({ index, digest: `0x${Buffer.from(String(spec.data?.digest), "base64").toString("hex")}` });
  }
  if (!rootOfLeaves(leaves).equals(cp.rootHash)) throw new RekorAnchorError("REKOR_MONITOR_ROOT_MISMATCH", "entries do not hash to the signed checkpoint root");
  const knownSet = new Set(known);
  return Object.freeze({ size: cp.size, publisherEntries: found, unknown: found.filter((f) => !knownSet.has(f.digest)) });
}
