/**
 * RFC 3161 timestamps (Rekor part f): a time a TSA signs over a digest, verified to a pinned certificate chain.
 *
 * Rekor v2 signs no time. The time a Rekor anchor can show comes from a timestamp authority instead: Sigstore's
 * (timestamp.sigstore.dev), whose chain is in the pinned trusted root.
 *
 * Supported profile (the Coordinator's ruling, 4 Nov 2026): a token must verify under exactly the chain pinned in the
 * trusted root we ship (leaf, any intermediates, root, as Sigstore publishes it). There is no path building:
 *   - every link of the pinned chain is checked: each certificate is issued and signed by the next, the root by itself;
 *   - every non-leaf certificate is a CA (basicConstraints cA, critical) that may sign certificates (keyUsage
 *     keyCertSign), within its pathLenConstraint (RFC 5280 §6.1.4); the leaf's extended key usage is present, critical,
 *     and time-stamping only;
 *   - every certificate is valid at genTime (both bounds inclusive), and genTime is inside the authority's validity in
 *     the trusted root, compared exactly: genTime is kept as signed, its fraction never rounded;
 *   - a certificate in the token that is not in the pinned chain is refused.
 * The CMS SignedData (version 3) carries one SignerInfo whose identifier names the pinned leaf. Its signed attributes
 * hold exactly one content type (id-ct-TSTInfo), exactly one message digest (of the TSTInfo, with the signer's digest
 * algorithm) and exactly one ESS signing-certificate binding (V1 or V2) naming the leaf. The digest algorithm is the
 * one the signature algorithm uses; the leaf's key is one that algorithm accepts (ECDSA with SHA-256 or SHA-384 on an
 * EC key on P-256 or P-384; Ed25519 with an Ed25519 key; nothing else, RSA and P-521 included); and the signature
 * verifies under the leaf. The TSTInfo's imprint is SHA-256 over
 * exactly the digest asked, and its nonce is the one sent.
 * Every refusal is TIMESTAMP_INVALID with a `detail.reason` naming the rule. The time shown is the TSA's genTime,
 * never a time from the log.
 */
import { createHash, verify as nodeVerify, X509Certificate } from "node:crypto";
import { EngineError } from "./errors.ts";
import type { ExactTime } from "./der.ts";
import { bool, child, compareExactTime, context, exactTimeOfFields, exactTimeOfMs, expect, GENERALIZED_TIME_MAX_FRACTION, generalizedTimeOf, integer, integerOf, nul, octets, oid, oidOf, parseDer, seq, TAG, type Der } from "./der.ts";

export const OID = Object.freeze({
  sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3",
  signedData: "1.2.840.113549.1.7.2", tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3", messageDigest: "1.2.840.113549.1.9.4",
  signingCertificate: "1.2.840.113549.1.9.16.2.12", signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
  ecdsaSha256: "1.2.840.10045.4.3.2", ecdsaSha384: "1.2.840.10045.4.3.3",
  ed25519: "1.3.101.112", timeStamping: "1.3.6.1.5.5.7.3.8",
  subjectKeyIdentifier: "2.5.29.14", keyUsage: "2.5.29.15", basicConstraints: "2.5.29.19", extKeyUsage: "2.5.29.37",
});
const HASH_OF: Readonly<Record<string, string>> = Object.freeze({ [OID.sha256]: "sha256", [OID.sha384]: "sha384", [OID.sha512]: "sha512" });
/** The digest algorithm each supported signature algorithm signs with (Ed25519 in CMS uses SHA-512, RFC 8419 §3). */
const SIGNATURE_HASH: Readonly<Record<string, string>> = Object.freeze({ [OID.ecdsaSha256]: OID.sha256, [OID.ecdsaSha384]: OID.sha384, [OID.ed25519]: OID.sha512 });
/**
 * The leaf key each supported signature algorithm needs (the Coordinator's rc3p-40 ruling, 4 Nov 2026, replacing the
 * 083150Z curve/digest coupling): ECDSA with SHA-256 or SHA-384 on an EC key on P-256 or P-384, the pinned key's own
 * curve, the digest being the one the OID names (RFC 5480 §4 only RECOMMENDS matching curve and digest; Sigstore's
 * staging TSA signs over SHA-256 with a P-384 key); Ed25519 only with an Ed25519 key. Node's verify picks the
 * operation from the key, so the key is checked against the label; every other key (RSA, P-521, ...) is refused.
 */
const ECDSA_CURVES: readonly string[] = Object.freeze(["prime256v1", "secp384r1"]);
const SIGNATURE_KEY: Readonly<Record<string, Readonly<{ type: string; curves?: readonly string[] }>>> = Object.freeze({
  [OID.ecdsaSha256]: { type: "ec", curves: ECDSA_CURVES }, [OID.ecdsaSha384]: { type: "ec", curves: ECDSA_CURVES }, [OID.ed25519]: { type: "ed25519" },
});

/** The most bytes a TimeStampResp, token or TSTInfo may have before it is parsed. */
export const TIMESTAMP_MAX_BYTES = 32 * 1024;
/** The node budget for parsing one (a token with a two- or three-certificate chain needs a few hundred values). */
export const TIMESTAMP_MAX_NODES = 2048;
const parse = (bytes: Uint8Array): Der => parseDer(bytes, { maxBytes: TIMESTAMP_MAX_BYTES, maxNodes: TIMESTAMP_MAX_NODES });

/**
 * A trusted authority's validFrom / validUntil: canonical RFC 3339 UTC only, YYYY-MM-DDTHH:MM:SS[.fraction]Z, every
 * field range-checked like GeneralizedTime, the fraction kept exactly (at most GENERALIZED_TIME_MAX_FRACTION digits;
 * trailing zeros carry no value and are dropped). An offset form, an impossible date and anything else are refused
 * (AUTHORITY_TIME_INVALID): no Date.parse, so nothing is normalized or rounded toward a bound.
 */
export function authorityTimeOf(text: string): ExactTime {
  const m = typeof text === "string" ? /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$/.exec(text) : null;
  const fraction = (m?.[7] ?? "").replace(/0+$/, "");
  const exact = m === null || (m[7] ?? "").length > GENERALIZED_TIME_MAX_FRACTION ? undefined : exactTimeOfFields(m.slice(1, 7) as [string, string, string, string, string, string], fraction);
  if (exact === undefined) bad("AUTHORITY_TIME_INVALID", `the authority's validity bound ${JSON.stringify(String(text).slice(0, 40))} is not a canonical RFC 3339 UTC time (YYYY-MM-DDTHH:MM:SS[.fraction]Z, a date that exists)`);
  return exact!;
}
const bad = (reason: string, why: string): never => { throw new EngineError("TIMESTAMP_INVALID", why, { reason }); };

/** A TimeStampReq (DER) over the SHA-256 `digest` with `nonce`, asking for the signer's certificate. */
export function timeStampRequest(digest: Uint8Array, nonce: bigint): Buffer {
  if (digest.length !== 32) throw new EngineError("INVALID_INPUT", "the digest to timestamp is 32 bytes (SHA-256)");
  return seq(integer(1), seq(seq(oid(OID.sha256), nul()), octets(digest)), integer(nonce), bool(true));
}

export type PinnedTsa = Readonly<{
  /** The authority's chain, leaf first and root last, as DER (from the trusted root's certChain). */
  chain: readonly Uint8Array[];
  /** The authority's validity in the trusted root (ISO times). */
  validFrom: string | null;
  validUntil: string | null;
}>;
/** `genTime` is the TSA's time exactly as signed (ISO 8601, its fraction kept); `genTimeExact` the same, for comparison. */
export type VerifiedTimestamp = Readonly<{ genTime: string; genTimeExact: ExactTime; serialNumber: string; policy: string }>;

/** The TimeStampToken (ContentInfo) of a TimeStampResp, if its status is granted (0) or granted with mods (1). */
export function tokenOfResponse(response: Uint8Array): Buffer {
  const resp = expect(parse(response), TAG.SEQUENCE, "the TimeStampResp");
  const status = integerOf(child(child(resp, 0, TAG.SEQUENCE, "the PKIStatusInfo"), 0, TAG.INTEGER, "the status"));
  if (status !== 0n && status !== 1n) bad("NOT_GRANTED", `the TSA did not grant the request (status ${status})`);
  return Buffer.from(child(resp, 1, TAG.SEQUENCE, "the timeStampToken").raw);
}

type Extension = Readonly<{ critical: boolean; value: Buffer }>;
/** The TBSCertificate of a certificate (version 3: [0] version, serial, signature, issuer, validity, subject, ...). */
const tbsOf = (cert: X509Certificate): Der => child(parseDer(cert.raw), 0, TAG.SEQUENCE, "the TBSCertificate");
/** A certificate's extensions by OID, each at most once, read from its DER. */
function extensionsOf(cert: X509Certificate): ReadonlyMap<string, Extension> {
  const wrapper = tbsOf(cert).children.find((c) => c.tag === context(3));
  const out = new Map<string, Extension>();
  for (const e of wrapper === undefined ? [] : child(wrapper, 0, TAG.SEQUENCE, "the extensions").children) {
    const id = oidOf(child(e, 0, TAG.OID, "an extension id"));
    if (out.has(id)) bad("CHAIN_EXTENSION", `a pinned certificate has the extension ${id} twice`);
    const critical = e.children.length === 3 && expect(e.children[1]!, TAG.BOOLEAN, "an extension's critical flag").value[0] === 0xff;
    out.set(id, Object.freeze({ critical, value: Buffer.from(child(e, e.children.length - 1, TAG.OCTET_STRING, "an extension value").value) }));
  }
  return out;
}
/** Whether a keyUsage extension sets bit `n` (0 digitalSignature, 5 keyCertSign). */
function keyUsageBit(ext: Extension, n: number): boolean {
  const bits = expect(parseDer(ext.value), TAG.BIT_STRING, "keyUsage").value;
  const byte = bits[1 + Math.floor(n / 8)];
  return byte !== undefined && (byte & (0x80 >> (n % 8))) !== 0;
}
/** A basicConstraints extension: cA, and its pathLenConstraint if any. */
function basicConstraintsOf(ext: Extension): Readonly<{ ca: boolean; pathLen: bigint | undefined }> {
  const seqNode = expect(parseDer(ext.value), TAG.SEQUENCE, "basicConstraints");
  const first = seqNode.children[0];
  const ca = first !== undefined && first.tag === TAG.BOOLEAN && first.value[0] === 0xff;
  const last = seqNode.children[seqNode.children.length - 1];
  return Object.freeze({ ca, pathLen: last !== undefined && last.tag === TAG.INTEGER ? integerOf(last) : undefined });
}
const serialOf = (cert: X509Certificate): Buffer => child(tbsOf(cert), 1, TAG.INTEGER, "the serial number").raw;
const issuerOf = (cert: X509Certificate): Buffer => child(tbsOf(cert), 3, TAG.SEQUENCE, "the issuer").raw;

/**
 * The pinned chain by the supported profile: every link, the CA rules on non-leaf certificates, and the leaf's
 * critical, time-stamping-only extended key usage. With `at` (genTime, exactly as signed), every certificate must be
 * valid then: notBefore <= at <= notAfter (RFC 5280: both inclusive), compared with no rounding.
 */
export function checkPinnedChain(tsa: PinnedTsa, at?: ExactTime): Readonly<{ leaf: X509Certificate; chain: readonly X509Certificate[] }> {
  if (tsa.chain.length < 2) bad("CHAIN_INCOMPLETE", "the pinned authority needs its leaf and root certificates");
  const certs = tsa.chain.map((c, i) => {
    let cert: X509Certificate | undefined;
    try { cert = new X509Certificate(Buffer.from(c)); void cert.publicKey; } catch (error) {
      // A certificate Node cannot read, or whose public key is not a valid point of the curve its SPKI names.
      bad("CHAIN_KEY_INVALID", `certificate ${i} of the pinned chain, or its public key, cannot be read: ${error instanceof Error ? error.message : String(error)}`);
    }
    return cert!;
  });
  // The CA rules come first: OpenSSL's checkIssued also refuses an issuer without keyCertSign, and the refusal should
  // name the CA rule rather than the link.
  certs.forEach((cert, i) => {
    if (i === 0) return;
    const ext = extensionsOf(cert);
    const bc = ext.get(OID.basicConstraints), ku = ext.get(OID.keyUsage);
    const constraints = bc === undefined ? undefined : basicConstraintsOf(bc);
    if (bc === undefined || !bc.critical || constraints?.ca !== true) bad("CHAIN_CA", `certificate ${i} of the pinned chain is not a CA (basicConstraints cA, critical)`);
    if (ku === undefined || !keyUsageBit(ku, 5)) bad("CHAIN_CA", `certificate ${i} of the pinned chain may not sign certificates (keyUsage keyCertSign)`);
    // RFC 5280 §6.1.4 (l, m): the non-self-issued CA certificates between this one and the leaf are at most its pathLenConstraint.
    const below = certs.slice(1, i).filter((c) => c.subject !== c.issuer).length;
    if (constraints?.pathLen !== undefined && BigInt(below) > constraints.pathLen) {
      bad("CHAIN_PATHLEN", `certificate ${i} of the pinned chain allows ${constraints.pathLen} CA certificates below it (pathLenConstraint), but the chain has ${below}`);
    }
  });
  certs.forEach((cert, i) => {
    const last = i === certs.length - 1, issuer = certs[last ? i : i + 1]!;
    if (!cert.checkIssued(issuer) || !cert.verify(issuer.publicKey)) {
      bad("CHAIN_LINK", last ? "the pinned root is not self-signed" : `certificate ${i} of the pinned chain is not issued and signed by certificate ${i + 1}`);
    }
    if (at !== undefined && !(compareExactTime(exactTimeOfMs(Date.parse(cert.validFrom)), at) <= 0 && compareExactTime(at, exactTimeOfMs(Date.parse(cert.validTo))) <= 0)) {
      bad("CHAIN_VALIDITY", `certificate ${i} of the pinned chain is not valid at genTime ${at.iso}`);
    }
  });
  const eku = extensionsOf(certs[0]!).get(OID.extKeyUsage);
  const purposes = eku === undefined ? [] : expect(parseDer(eku.value), TAG.SEQUENCE, "extKeyUsage").children.map(oidOf);
  if (eku === undefined || !eku.critical || purposes.length !== 1 || purposes[0] !== OID.timeStamping) {
    bad("CHAIN_EKU", "the pinned leaf's extended key usage is not present, critical and time-stamping only");
  }
  return Object.freeze({ leaf: certs[0]!, chain: Object.freeze(certs) });
}

/**
 * The exact layout of a constructed value: `required` tags in order, with `optional` tags allowed at their places
 * (each a [position, tag] pair: the optional element may sit before the required element at that position). Anything
 * else (an unknown or repeated element, a wrong tag, an element out of order) is refused with `reason`, so nothing in a
 * token is silently skipped.
 */
function layout(node: Der, reason: string, what: string, slots: readonly (Readonly<{ tag: number; optional?: boolean }>)[]): readonly (Der | undefined)[] {
  const out: (Der | undefined)[] = [];
  let at = 0;
  for (const slot of slots) {
    const c = node.children[at];
    if (c !== undefined && c.tag === slot.tag) { out.push(c); at += 1; } else if (slot.optional === true) out.push(undefined);
    else bad(reason, `${what}: element ${at} is ${c === undefined ? "missing" : `tag 0x${c.tag.toString(16)}`}, expected 0x${slot.tag.toString(16)}`);
  }
  if (at !== node.children.length) bad(reason, `${what}: element ${at} (tag 0x${node.children[at]!.tag.toString(16)}) is not part of the supported layout`);
  return out;
}

/** The signed attributes of type `id`. */
const attributesOf = (attrs: Der, id: string): Der[] => attrs.children.filter((a) => oidOf(child(expect(a, TAG.SEQUENCE, "an attribute"), 0, TAG.OID, "an attribute type")) === id);
/** The one value of the one signed attribute `id`: none, two instances or two values are refused with `reason`. */
function singleAttribute(attrs: Der, id: string, reason: string, what: string): Der {
  const found = attributesOf(attrs, id);
  if (found.length !== 1) bad(reason, `the signed attributes hold ${found.length} ${what} attributes, not exactly one`);
  const values = child(found[0]!, 1, TAG.SET, `the ${what} values`).children;
  if (values.length !== 1) bad(reason, `the ${what} attribute holds ${values.length} values, not exactly one`);
  return values[0]!;
}

/**
 * Verifies a TimeStampToken over `digest` (SHA-256) with `nonce` against a pinned authority. Returns the TSA's time.
 * Throws TIMESTAMP_INVALID, with `detail.reason`.
 */
export function verifyTimeStampToken(token: Uint8Array, digest: Uint8Array, nonce: bigint | undefined, tsa: PinnedTsa): VerifiedTimestamp {
  const { leaf, chain } = checkPinnedChain(tsa);
  const info = expect(parse(token), TAG.SEQUENCE, "the ContentInfo");
  layout(info, "TOKEN_LAYOUT", "the ContentInfo", [{ tag: TAG.OID }, { tag: context(0) }]);
  if (oidOf(child(info, 0, TAG.OID, "the content type")) !== OID.signedData) bad("NOT_SIGNED_DATA", "the token is not CMS SignedData");
  const wrapper = child(info, 1, context(0), "the SignedData wrapper");
  layout(wrapper, "TOKEN_LAYOUT", "the SignedData wrapper", [{ tag: TAG.SEQUENCE }]);
  // SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates?, signerInfos. CRLs ([1]) are not part
  // of the supported profile, and nothing else may sit between the content and the signers.
  const signedData = child(wrapper, 0, TAG.SEQUENCE, "the SignedData");
  layout(signedData, "TOKEN_LAYOUT", "the SignedData", [{ tag: TAG.INTEGER }, { tag: TAG.SET }, { tag: TAG.SEQUENCE }, { tag: context(0), optional: true }, { tag: TAG.SET }]);
  // Version 3 (RFC 5652 §5.1: the content is not id-data).
  if (integerOf(child(signedData, 0, TAG.INTEGER, "the SignedData version")) !== 3n) bad("SIGNED_DATA_VERSION", "the SignedData version is not 3");
  const encap = child(signedData, 2, TAG.SEQUENCE, "the encapsulated content");
  layout(encap, "TOKEN_LAYOUT", "the encapsulated content", [{ tag: TAG.OID }, { tag: context(0) }]);
  layout(child(encap, 1, context(0), "the eContent wrapper"), "TOKEN_LAYOUT", "the eContent wrapper", [{ tag: TAG.OCTET_STRING }]);
  if (oidOf(child(encap, 0, TAG.OID, "the eContentType")) !== OID.tstInfo) bad("NOT_TSTINFO", "the encapsulated content is not a TSTInfo");
  const tstBytes = child(child(encap, 1, context(0), "the eContent wrapper"), 0, TAG.OCTET_STRING, "the eContent").value;
  // Every certificate the token carries is one of the pinned chain's.
  const carried = signedData.children.find((c) => c.tag === context(0));
  if (carried !== undefined && !carried.children.every((c) => chain.some((p) => p.raw.equals(c.raw)))) {
    bad("CERTIFICATE_NOT_PINNED", "the token carries a certificate that is not in the pinned chain");
  }
  const signerInfos = expect(signedData.children[signedData.children.length - 1]!, TAG.SET, "the signerInfos");
  if (signerInfos.children.length !== 1) bad("SIGNER_COUNT", "the token carries more or fewer than one signer");
  // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1] unsignedAttrs?
  const signer = expect(signerInfos.children[0]!, TAG.SEQUENCE, "the SignerInfo");
  // The sid is a SEQUENCE (issuer and serial, version 1) or [0] (subject key identifier, version 3); unsigned attributes ([1]) may follow.
  const sidTag = signer.children[1]?.tag === context(0, false) ? context(0, false) : TAG.SEQUENCE;
  layout(signer, "TOKEN_LAYOUT", "the SignerInfo", [{ tag: TAG.INTEGER }, { tag: sidTag }, { tag: TAG.SEQUENCE }, { tag: context(0) }, { tag: TAG.SEQUENCE }, { tag: TAG.OCTET_STRING }, { tag: context(1), optional: true }]);
  const digestAlg = oidOf(child(child(signer, 2, TAG.SEQUENCE, "the digest algorithm"), 0, TAG.OID, "the digest algorithm OID"));
  const hash = HASH_OF[digestAlg] ?? bad("DIGEST_ALGORITHM", `the signer's digest algorithm ${digestAlg} is not SHA-256, -384 or -512`);
  if (!child(signedData, 1, TAG.SET, "the digest algorithms").children.some((a) => oidOf(child(expect(a, TAG.SEQUENCE, "a digest algorithm"), 0, TAG.OID, "a digest algorithm OID")) === digestAlg)) {
    bad("DIGEST_ALGORITHM", "the SignedData does not list the signer's digest algorithm");
  }
  const sigAlg = oidOf(child(child(signer, 4, TAG.SEQUENCE, "the signature algorithm"), 0, TAG.OID, "the signature algorithm OID"));
  const sigHash = SIGNATURE_HASH[sigAlg] ?? bad("SIGNATURE_ALGORITHM", `the signature algorithm ${sigAlg} is not ECDSA with SHA-256 or SHA-384, or Ed25519`);
  if (sigHash !== digestAlg) bad("ALGORITHM_MISMATCH", `the digest algorithm ${digestAlg} is not the one the signature algorithm ${sigAlg} uses (${sigHash})`);
  const wanted = SIGNATURE_KEY[sigAlg]!, key = leaf.publicKey;
  if (key.asymmetricKeyType !== wanted.type || (wanted.curves !== undefined && !wanted.curves.includes(key.asymmetricKeyDetails?.namedCurve ?? ""))) {
    bad("KEY_TYPE_MISMATCH", `the pinned leaf's key (${key.asymmetricKeyType}${key.asymmetricKeyDetails?.namedCurve === undefined ? "" : ` ${key.asymmetricKeyDetails.namedCurve}`}) is not a key the signature algorithm ${sigAlg} accepts (${wanted.curves === undefined ? wanted.type : `${wanted.type} on ${wanted.curves.join(" or ")}`})`);
  }
  // The signer identifier names the pinned leaf: version 1 with its issuer and serial number, or version 3 with its
  // subject key identifier.
  const signerVersion = integerOf(child(signer, 0, TAG.INTEGER, "the SignerInfo version"));
  if (signerVersion === 1n) {
    const sid = child(signer, 1, TAG.SEQUENCE, "the issuer and serial number");
    if (!child(sid, 0, TAG.SEQUENCE, "the signer's issuer").raw.equals(issuerOf(leaf)) || !child(sid, 1, TAG.INTEGER, "the signer's serial").raw.equals(serialOf(leaf))) {
      bad("SIGNER_ID", "the signer identifier does not name the pinned leaf (issuer and serial number)");
    }
  } else if (signerVersion === 3n) {
    const ski = child(signer, 1, context(0, false), "the subject key identifier").value;
    const leafSki = extensionsOf(leaf).get(OID.subjectKeyIdentifier);
    if (leafSki === undefined || !expect(parseDer(leafSki.value), TAG.OCTET_STRING, "the leaf's key identifier").value.equals(ski)) {
      bad("SIGNER_ID", "the signer identifier does not name the pinned leaf (subject key identifier)");
    }
  } else bad("SIGNER_ID", `the SignerInfo version ${signerVersion} is not 1 or 3`);
  // Signed attributes: one content type (TSTInfo), one message digest (the TSTInfo's), one ESS binding to the leaf.
  const attrs = child(signer, 3, context(0), "the signed attributes");
  const contentType = singleAttribute(attrs, OID.contentType, "ATTRIBUTE_CONTENT_TYPE", "content-type");
  if (oidOf(expect(contentType, TAG.OID, "the content type")) !== OID.tstInfo) bad("ATTRIBUTE_CONTENT_TYPE", "the signed content type is not a TSTInfo");
  const md = expect(singleAttribute(attrs, OID.messageDigest, "ATTRIBUTE_MESSAGE_DIGEST", "message-digest"), TAG.OCTET_STRING, "the message digest").value;
  if (!md.equals(createHash(hash).update(tstBytes).digest())) bad("ATTRIBUTE_MESSAGE_DIGEST", "the signed message digest is not the TSTInfo's");
  checkSigningCertificate(attrs, leaf);
  const signature = child(signer, 5, TAG.OCTET_STRING, "the signature").value;
  // RFC 5652 §5.4: the signature covers the DER of the signed attributes with the SET tag in place of [0].
  const signedBytes = Buffer.concat([Buffer.from([TAG.SET]), attrs.raw.subarray(1)]);
  let signed = false;
  try { signed = nodeVerify(sigAlg === OID.ed25519 ? null : hash, signedBytes, leaf.publicKey, signature); } catch { signed = false; }
  if (!signed) bad("SIGNATURE_INVALID", "the TSA signature does not verify under the pinned leaf certificate");
  // TSTInfo: version, policy, messageImprint, serialNumber, genTime, accuracy?, ordering?, nonce?, tsa?, extensions?
  const tst = expect(parse(tstBytes), TAG.SEQUENCE, "the TSTInfo");
  layout(tst, "TSTINFO_LAYOUT", "the TSTInfo", [{ tag: TAG.INTEGER }, { tag: TAG.OID }, { tag: TAG.SEQUENCE }, { tag: TAG.INTEGER }, { tag: TAG.GENERALIZED_TIME },
    { tag: TAG.SEQUENCE, optional: true }, { tag: TAG.BOOLEAN, optional: true }, { tag: TAG.INTEGER, optional: true }, { tag: context(0), optional: true }, { tag: context(1), optional: true }]);
  if (integerOf(child(tst, 0, TAG.INTEGER, "the TSTInfo version")) !== 1n) bad("TSTINFO_VERSION", "the TSTInfo version is not 1");
  const policy = oidOf(child(tst, 1, TAG.OID, "the policy"));
  const imprint = child(tst, 2, TAG.SEQUENCE, "the message imprint");
  if (oidOf(child(child(imprint, 0, TAG.SEQUENCE, "the imprint algorithm"), 0, TAG.OID, "the imprint algorithm OID")) !== OID.sha256) bad("IMPRINT_ALGORITHM", "the imprint is not SHA-256");
  if (!child(imprint, 1, TAG.OCTET_STRING, "the imprint").value.equals(Buffer.from(digest))) bad("IMPRINT_MISMATCH", "the timestamp is over another digest");
  const serialNumber = integerOf(child(tst, 3, TAG.INTEGER, "the serial number")).toString();
  let genTime: ExactTime;
  try { genTime = generalizedTimeOf(child(tst, 4, TAG.GENERALIZED_TIME, "genTime")); } catch (error) {
    return bad("GENTIME_INVALID", error instanceof Error ? error.message : String(error));
  }
  const nonceNode = tst.children.slice(5).find((c) => c.tag === TAG.INTEGER);
  if (nonce !== undefined && (nonceNode === undefined || integerOf(nonceNode) !== nonce)) bad("NONCE_MISMATCH", "the timestamp's nonce is not the one sent");
  checkPinnedChain(tsa, genTime);
  // The trusted root's window: validFrom inclusive, validUntil exclusive (as before), compared exactly.
  if (!((tsa.validFrom === null || compareExactTime(authorityTimeOf(tsa.validFrom), genTime) <= 0) && (tsa.validUntil === null || compareExactTime(genTime, authorityTimeOf(tsa.validUntil)) < 0))) {
    bad("AUTHORITY_VALIDITY", "genTime is outside the authority's validity in the trusted root");
  }
  return Object.freeze({ genTime: genTime.iso, genTimeExact: genTime, serialNumber, policy });
}

/**
 * RFC 3161 §2.4.1 with RFC 5035: exactly one ESS signing-certificate attribute (signingCertificate, SHA-1, or
 * signingCertificateV2, SHA-256 unless it names another hash), whose first certificate id is the pinned leaf's hash;
 * an issuerSerial, if present, must name the leaf's issuer and serial number.
 */
function checkSigningCertificate(attrs: Der, leaf: X509Certificate): void {
  const v1 = attributesOf(attrs, OID.signingCertificate).length, v2 = attributesOf(attrs, OID.signingCertificateV2).length;
  if (v1 + v2 !== 1) bad("ESS_MISSING", `the signed attributes hold ${v1 + v2} ESS signing-certificate attributes, not exactly one`);
  const value = singleAttribute(attrs, v2 === 1 ? OID.signingCertificateV2 : OID.signingCertificate, "ESS_MISSING", "ESS signing-certificate");
  const certIds = child(expect(value, TAG.SEQUENCE, "the signing certificate"), 0, TAG.SEQUENCE, "the ESS certificate ids");
  const first = child(certIds, 0, TAG.SEQUENCE, "the first ESS certificate id");
  let at = 0, hashName = v2 === 1 ? "sha256" : "sha1";
  if (v2 === 1 && first.children[0]?.tag === TAG.SEQUENCE) {
    const alg = oidOf(child(first.children[0], 0, TAG.OID, "the ESS hash algorithm"));
    hashName = HASH_OF[alg] ?? bad("ESS_HASH", `the ESS hash algorithm ${alg} is not SHA-256, -384 or -512`);
    at = 1;
  }
  if (!child(first, at, TAG.OCTET_STRING, "the ESS certificate hash").value.equals(createHash(hashName).update(leaf.raw).digest())) {
    bad("ESS_MISMATCH", "the ESS signing-certificate binding does not name the pinned leaf");
  }
  const issuerSerial = first.children[at + 1];
  if (issuerSerial === undefined) return;
  // IssuerSerial: issuer GeneralNames (one directoryName [4], the leaf's issuer), serialNumber.
  const names = child(expect(issuerSerial, TAG.SEQUENCE, "the ESS issuer and serial"), 0, TAG.SEQUENCE, "the ESS issuer names").children;
  const issuerMatches = names.length === 1 && names[0]!.tag === context(4) && child(names[0]!, 0, TAG.SEQUENCE, "the ESS issuer").raw.equals(issuerOf(leaf));
  if (!issuerMatches || !child(issuerSerial, 1, TAG.INTEGER, "the ESS serial number").raw.equals(serialOf(leaf))) {
    bad("ESS_MISMATCH", "the ESS binding's issuer and serial number are not the pinned leaf's");
  }
}
