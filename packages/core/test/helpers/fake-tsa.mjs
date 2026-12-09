// An in-process RFC 3161 timestamp authority for offline tests (Rekor part f): its own P-384 chain (root, an optional
// intermediate, leaf; written here, since node:crypto reads X.509 but does not write it) and a `fetch` answering
// TimeStampReq POSTs with CMS SignedData tokens. Every malformed variant below is SIGNED by the leaf, so a refusal
// comes from the rule under test, not from a broken signature.
import { createHash, generateKeyPairSync, sign } from "node:crypto";

const der = await import("../../src/der.ts");
const { seq, set, tlv, integer, oid, octets, nul, bool, generalizedTime, parseDer, child, integerOf, TAG, context } = der;
const OIDS = { sha1: "1.3.14.3.2.26", sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", ecdsaSha256: "1.2.840.10045.4.3.2", ecdsaSha384: "1.2.840.10045.4.3.3",
  signedData: "1.2.840.113549.1.7.2", tstInfo: "1.2.840.113549.1.9.16.1.4", data: "1.2.840.113549.1.7.1",
  contentType: "1.2.840.113549.1.9.3", messageDigest: "1.2.840.113549.1.9.4", signingCertificate: "1.2.840.113549.1.9.16.2.12", signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
  keyUsage: "2.5.29.15", eku: "2.5.29.37", basicConstraints: "2.5.29.19", timeStamping: "1.3.6.1.5.5.7.3.8", serverAuth: "1.3.6.1.5.5.7.3.1", cn: "2.5.4.3", policy: "1.3.6.1.4.1.57264.2" };

const name = (cn) => seq(set(seq(oid(OIDS.cn), tlv(0x0c, Buffer.from(cn)))));
const utcTime = (ms) => { const d = new Date(ms); const p = (n) => String(n).padStart(2, "0"); return tlv(0x17, Buffer.from(`${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`)); };
/** A certificate signed by `issuerKey` (ECDSA P-384 SHA-384). */
function certificate({ serial, issuer, subject, publicKey, issuerKey, from, to, extensions, spki: givenSpki }) {
  const sigAlg = seq(oid(OIDS.ecdsaSha384));
  const spki = givenSpki ?? publicKey.export({ type: "spki", format: "der" });
  const tbs = seq(tlv(context(0), integer(2)), integer(serial), sigAlg, name(issuer), seq(utcTime(from), utcTime(to)), name(subject), spki, tlv(context(3), seq(...extensions)));
  return seq(tbs, sigAlg, tlv(TAG.BIT_STRING, Buffer.concat([Buffer.from([0]), sign("sha384", tbs, issuerKey)])));
}
const extension = (id, critical, value) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
/** keyUsage bits: digitalSignature (bit 0) for a leaf; keyCertSign + cRLSign (bits 5, 6) for a CA. */
const DIGITAL_SIGNATURE = tlv(TAG.BIT_STRING, Buffer.from([7, 0x80])), CERT_SIGN = tlv(TAG.BIT_STRING, Buffer.from([1, 0x06])), CRL_SIGN_ONLY = tlv(TAG.BIT_STRING, Buffer.from([1, 0x02]));
const caExtensions = ({ ca = true, critical = true, keyCertSign = true, pathLen = undefined } = {}) => [
  extension(OIDS.basicConstraints, critical, seq(...(ca ? [bool(true)] : []), ...(pathLen === undefined ? [] : [integer(pathLen)]))), extension(OIDS.keyUsage, true, keyCertSign ? CERT_SIGN : CRL_SIGN_ONLY)];

const DAY = 86_400_000;
/**
 * A TSA. `chain` is [leaf, (intermediate,) root] DER, as a trusted root's certChain lists it; `fetch` answers POST <url>
 * with a TimeStampResp.
 * Chain options: `intermediate` (adds one), `intermediateCa` {ca, critical, keyCertSign, pathLen}, `rootCa` (the same,
 * for the root), `timeStampingOnly`, `ekuCritical`, `intermediateTo` (its notAfter), `leafFrom`/`leafTo`, `leafKey`
 * ("p384" default | "p256" | "p521" | "rsa" | "ed25519" | "p384-as-p256": the leaf's key; the token is really signed with
 * it; "p384-as-p256" writes a P-384 point under an SPKI that names P-256).
 * Token switches in `mode` (all signed): `time` (genTime ms) or `genTimeText` (genTime as written), `status`,
 * `otherDigest`, `otherNonce`, `badSignature`, `otherLeaf` (signed by a leaf the chain does not pin), `duplicate`
 * ("contentType" | "messageDigest": a second instance), `extraValue` (the same names: a second value), `ess`
 * ("v2" default | "v1" | "none" | "both" | "otherCert" | "otherSerial" | "otherIssuer"), `essIssuerSerial` (default
 * true), `digestAlgorithm` ("sha384" default; "sha256" signs a digest that does not match ecdsa-with-SHA384),
 * `signatureAlgorithm` ("ecdsaSha384" default | "ecdsaSha256": the label in the SignerInfo), `extraCert` (carries a
 * certificate the chain does not pin), `carryChain` (carries the whole pinned chain), `crls`
 * (adds an empty CRLs [1] element, outside the supported layout).
 */
export function fakeTsa({ now = Date.parse("2026-11-04T08:00:00Z"), leafFrom = Date.parse("2025-01-01T00:00:00Z"), leafTo = Date.parse("2035-01-01T00:00:00Z"),
  timeStampingOnly = true, ekuCritical = true, intermediate = false, intermediateCa = {}, rootCa = {}, intermediateTo = leafTo, leafKey = "p384" } = {}) {
  const keys = () => generateKeyPairSync("ec", { namedCurve: "P-384" });
  const root = keys(), inter = keys(), stranger = keys();
  const leafKeys = leafKey === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : leafKey === "p256" ? generateKeyPairSync("ec", { namedCurve: "P-256" })
    : leafKey === "p521" ? generateKeyPairSync("ec", { namedCurve: "P-521" }) : leafKey === "ed25519" ? generateKeyPairSync("ed25519") : keys();
  // A P-384 point under an SPKI that names P-256 (the curve OID swapped; the point left as it is).
  const mislabelled = leafKey !== "p384-as-p256" ? undefined : (() => {
    const real = parseDer(leafKeys.publicKey.export({ type: "spki", format: "der" }));
    return seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), real.children[1].raw);
  })();
  const rootCert = certificate({ serial: 1, issuer: "fake-tsa-root", subject: "fake-tsa-root", publicKey: root.publicKey, issuerKey: root.privateKey, from: leafFrom - DAY, to: leafTo + DAY, extensions: caExtensions(rootCa) });
  const interCert = certificate({ serial: 4, issuer: "fake-tsa-root", subject: "fake-tsa-intermediate", publicKey: inter.publicKey, issuerKey: root.privateKey, from: leafFrom - DAY, to: intermediateTo, extensions: caExtensions(intermediateCa) });
  const [leafIssuer, leafIssuerKey] = intermediate ? ["fake-tsa-intermediate", inter.privateKey] : ["fake-tsa-root", root.privateKey];
  const leafExt = [extension(OIDS.keyUsage, true, DIGITAL_SIGNATURE), extension(OIDS.eku, ekuCritical, seq(oid(OIDS.timeStamping), ...(timeStampingOnly ? [] : [oid(OIDS.serverAuth)])))];
  const leafCert = certificate({ serial: 2, issuer: leafIssuer, subject: "fake-tsa", publicKey: leafKeys.publicKey, issuerKey: leafIssuerKey, from: leafFrom, to: leafTo, extensions: leafExt, spki: mislabelled });
  const strangerCert = certificate({ serial: 3, issuer: leafIssuer, subject: "fake-tsa-other", publicKey: stranger.publicKey, issuerKey: leafIssuerKey, from: leafFrom, to: leafTo, extensions: leafExt });
  const chain = intermediate ? [leafCert, interCert, rootCert] : [leafCert, rootCert];
  const mode = { time: now, genTimeText: undefined, status: 0, otherDigest: false, otherNonce: false, badSignature: false, otherLeaf: false,
    duplicate: undefined, extraValue: undefined, ess: "v2", essIssuerSerial: true, digestAlgorithm: "sha384", signatureAlgorithm: "ecdsaSha384", extraCert: false, carryChain: false, crls: false };
  const requests = [];
  let serialNumber = 100n;
  /** The ESS signing-certificate attribute(s) for `cert` (serial `serial`) per `mode.ess`. */
  const essAttributes = (cert, serial) => {
    const issuerSerial = (issuer, n) => (mode.essIssuerSerial ? [seq(seq(tlv(context(4), name(issuer))), integer(n))] : []);
    const named = mode.ess === "otherCert" ? strangerCert : cert;
    const issuerName = mode.ess === "otherIssuer" ? "someone-else" : leafIssuer, n = mode.ess === "otherSerial" ? serial + 10 : serial;
    const v1 = seq(oid(OIDS.signingCertificate), set(seq(seq(seq(octets(createHash("sha1").update(named).digest()), ...issuerSerial(issuerName, n))))));
    const v2 = seq(oid(OIDS.signingCertificateV2), set(seq(seq(seq(octets(createHash("sha256").update(named).digest()), ...issuerSerial(issuerName, n))))));
    return { none: [], v1: [v1], both: [v1, v2] }[mode.ess] ?? [v2];
  };
  /** A TimeStampResp for a TimeStampReq (DER); each answer is also kept in `requests` (`.response`). */
  const respond = (request) => { const answer = respondTo(request); requests[requests.length - 1].response = answer; return answer; };
  const respondTo = (request) => {
    const req = parseDer(request);
    const imprint = child(req, 1, TAG.SEQUENCE, "imprint");
    let digest = Buffer.from(child(imprint, 1, TAG.OCTET_STRING, "digest").value);
    let nonce = req.children.find((c, i) => i >= 2 && c.tag === TAG.INTEGER);
    nonce = nonce === undefined ? undefined : integerOf(nonce);
    requests.push({ digest, nonce });
    if (mode.status !== 0) return seq(seq(integer(mode.status)));
    if (mode.otherDigest) digest = createHash("sha256").update(digest).digest();
    if (mode.otherNonce && nonce !== undefined) nonce += 1n;
    serialNumber += 1n;
    const genTime = mode.genTimeText === undefined ? generalizedTime(mode.time) : tlv(TAG.GENERALIZED_TIME, Buffer.from(mode.genTimeText, "latin1"));
    const tst = seq(integer(1), oid(OIDS.policy), seq(seq(oid(OIDS.sha256), nul()), octets(digest)), integer(serialNumber), genTime, ...(nonce === undefined ? [] : [integer(nonce)]));
    const hash = mode.digestAlgorithm;
    const tstDigest = createHash(hash).update(tst).digest();
    const [key, cert, certSerial] = mode.otherLeaf ? [stranger.privateKey, strangerCert, 3] : [leafKeys.privateKey, leafCert, 2];
    const contentType = seq(oid(OIDS.contentType), set(oid(OIDS.tstInfo), ...(mode.extraValue === "contentType" ? [oid(OIDS.data)] : [])));
    const messageDigest = seq(oid(OIDS.messageDigest), set(octets(tstDigest), ...(mode.extraValue === "messageDigest" ? [octets(Buffer.alloc(tstDigest.length))] : [])));
    const attrs = [contentType, messageDigest, ...essAttributes(cert, certSerial)];
    if (mode.duplicate === "contentType") attrs.push(seq(oid(OIDS.contentType), set(oid(OIDS.tstInfo))));
    if (mode.duplicate === "messageDigest") attrs.push(seq(oid(OIDS.messageDigest), set(octets(tstDigest))));
    const signedAttrs = set(...attrs);
    const signWith = (data) => sign(key.asymmetricKeyType === "ed25519" ? null : hash, data, key);
    let signature = signWith(signedAttrs);
    if (mode.badSignature) signature = signWith(Buffer.from("something else"));
    const signerInfo = seq(integer(1), seq(name(leafIssuer), integer(certSerial)), seq(oid(OIDS[hash])),
      tlv(context(0), Buffer.concat(attrs)), seq(oid(OIDS[mode.signatureAlgorithm])), octets(signature));
    const carried = [...(mode.carryChain ? chain : [cert]), ...(mode.extraCert ? [strangerCert] : [])];
    const signedData = seq(integer(3), set(seq(oid(OIDS[hash]))), seq(oid(OIDS.tstInfo), tlv(context(0), octets(tst))), tlv(context(0), Buffer.concat(carried)), ...(mode.crls ? [tlv(context(1), Buffer.alloc(0))] : []), set(signerInfo));
    return seq(seq(integer(0)), seq(oid(OIDS.signedData), tlv(context(0), signedData)));
  };
  const fetch = async (url, init) => {
    if (init.method !== "POST") return { ok: false, status: 405, arrayBuffer: async () => new ArrayBuffer(0), text: async () => "" };
    const body = respond(Buffer.from(init.body));
    requests[requests.length - 1].url = url;
    return { ok: true, status: 200, arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.length), text: async () => body.toString("latin1") };
  };
  return { chain, pinned: { chain, validFrom: null, validUntil: null }, fetch, requests, mode, respond, strangerCert };
}
