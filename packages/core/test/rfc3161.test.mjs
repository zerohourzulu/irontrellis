// Rekor part (f): RFC 3161 timestamps verified to a pinned chain, by the supported profile (Coordinator, 4 Nov 2026).
// The fake TSA (helpers/fake-tsa.mjs) has its own P-384 chain and SIGNS every malformed variant, so each refusal comes
// from the rule under test. Every negative pins its refusal: TIMESTAMP_INVALID with detail.reason. The real Sigstore
// TSA chain from the pinned trusted root is checked as a chain (no token was ever requested from it: that waits for h).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { fakeTsa } from "./helpers/fake-tsa.mjs";

const tsaMod = await import("../src/rfc3161.ts");
const der = await import("../src/der.ts");
const digest = createHash("sha256").update("an attestation").digest();
const nonce = 0x1234567890abcdefn;
/** Asserts `fn` throws TIMESTAMP_INVALID with exactly `reason`. */
const refuses = (fn, reason, label = reason) => assert.throws(fn, (e) => {
  assert.equal(e.code, "TIMESTAMP_INVALID", `${label}: ${e.message}`);
  assert.equal(e.detail?.reason, reason, `${label}: ${e.message}`);
  return true;
});
/** A token from a fake TSA built with `options`, after `setup(mode)`. */
const issued = (setup = () => {}, options = {}) => {
  const tsa = fakeTsa(options);
  setup(tsa.mode);
  return { tsa, token: tsaMod.tokenOfResponse(tsa.respond(tsaMod.timeStampRequest(digest, nonce))) };
};
const verifies = ({ tsa, token }) => tsaMod.verifyTimeStampToken(token, digest, nonce, tsa.pinned);

test("a token over the digest and nonce verifies to its pinned chain, with its genTime (ESS V2, V1, an intermediate, the whole chain carried)", () => {
  const v = verifies(issued());
  assert.equal(v.genTime, "2026-11-04T08:00:00Z", "shown exactly as signed: no fraction was signed");
  assert.equal(v.policy, "1.3.6.1.4.1.57264.2");
  verifies(issued((m) => { m.ess = "v1"; }));
  verifies(issued((m) => { m.essIssuerSerial = false; }));
  verifies(issued(() => {}, { intermediate: true }));
  verifies(issued((m) => { m.carryChain = true; }, { intermediate: true }));
  assert.equal(verifies(issued((m) => { m.genTimeText = "20261104080000.5Z"; })).genTime, "2026-11-04T08:00:00.5Z");
  assert.equal(verifies(issued((m) => { m.genTimeText = "20261104080000.123456789Z"; })).genTime, "2026-11-04T08:00:00.123456789Z", "the fraction is kept as signed");
  // A P-256 leaf signs with ecdsa-with-SHA256 (the key goes with the label).
  verifies(issued((m) => { m.digestAlgorithm = "sha256"; m.signatureAlgorithm = "ecdsaSha256"; }, { leafKey: "p256" }));
  // pathLenConstraint 1 with one subordinate CA, and 0 directly above the leaf (the real Sigstore root's).
  verifies(issued(() => {}, { intermediate: true, rootCa: { pathLen: 1 } }));
  verifies(issued(() => {}, { rootCa: { pathLen: 0 } }));
});

test("exact time at the validity bounds (RFC 5280: both inclusive, no rounding), signed", () => {
  const options = { leafFrom: Date.parse("2025-01-01T00:00:00Z"), leafTo: Date.parse("2035-01-01T00:00:00Z") };
  assert.equal(verifies(issued((m) => { m.genTimeText = "20350101000000Z"; }, options)).genTime, "2035-01-01T00:00:00Z", "exactly at notAfter");
  refuses(() => verifies(issued((m) => { m.genTimeText = "20350101000000.000000001Z"; }, options)), "CHAIN_VALIDITY", "a nanosecond after notAfter");
  refuses(() => verifies(issued((m) => { m.genTimeText = "20350101000000.0001Z"; }, options)), "CHAIN_VALIDITY", "a tenth of a millisecond after notAfter (would floor into validity)");
  assert.equal(verifies(issued((m) => { m.genTimeText = "20250101000000Z"; }, options)).genTime, "2025-01-01T00:00:00Z", "exactly at notBefore");
  refuses(() => verifies(issued((m) => { m.genTimeText = "20241231235959.999999999Z"; }, options)), "CHAIN_VALIDITY", "a nanosecond before notBefore");
  refuses(() => verifies(issued((m) => { m.genTimeText = `20261104080000.${"1".repeat(der.GENERALIZED_TIME_MAX_FRACTION + 1)}Z`; })), "GENTIME_INVALID", "a fraction over the cap");
});

test("authority bounds: canonical RFC 3339 UTC only, exact fractions, 1 ns either side (validFrom inclusive, validUntil exclusive), signed", () => {
  const at = (text, bounds) => { const { tsa, token } = issued((m) => { m.genTimeText = text; }); return tsaMod.verifyTimeStampToken(token, digest, nonce, { ...tsa.pinned, ...bounds }); };
  const from = { validFrom: "2026-11-04T08:00:00.000000001Z", validUntil: null }, until = { validFrom: null, validUntil: "2026-11-04T08:00:00.000000001Z" };
  refuses(() => at("20261104080000Z", from), "AUTHORITY_VALIDITY", "1 ns before a fractional validFrom");
  assert.equal(at("20261104080000.000000001Z", from).genTime, "2026-11-04T08:00:00.000000001Z", "exactly at validFrom");
  assert.equal(at("20261104080000Z", until).genTime, "2026-11-04T08:00:00Z", "1 ns before validUntil");
  refuses(() => at("20261104080000.000000001Z", until), "AUTHORITY_VALIDITY", "exactly at validUntil (exclusive)");
  // Trailing zeros in an RFC 3339 fraction carry no value.
  assert.equal(tsaMod.authorityTimeOf("2026-11-04T08:00:00.500Z").iso, "2026-11-04T08:00:00.5Z");
  for (const bad of ["2026-11-04T08:00:00+00:00", "2026-11-04T09:00:00+01:00", "2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "2026-11-04T24:00:00Z", "2026-11-04 08:00:00Z",
    "2026-11-04T08:00:00z", "2026-11-04T08:00Z", "2026-11-04T08:00:00.Z", `2026-11-04T08:00:00.${"1".repeat(der.GENERALIZED_TIME_MAX_FRACTION + 1)}Z`, "junk", ""]) {
    refuses(() => tsaMod.authorityTimeOf(bad), "AUTHORITY_TIME_INVALID", JSON.stringify(bad));
    refuses(() => at("20261104080000Z", { validFrom: bad, validUntil: null }), "AUTHORITY_TIME_INVALID", `validFrom ${JSON.stringify(bad)}`);
  }
});

test("key profile (rc3p-40): an EC key on P-256 or P-384 with ecdsa-with-SHA256 or -SHA384; everything else refused, signed", () => {
  const sha256 = (m) => { m.digestAlgorithm = "sha256"; m.signatureAlgorithm = "ecdsaSha256"; };
  // Accepted: the staging profile (P-384 over SHA-256), the reverse, and the matched pairs.
  verifies(issued(sha256, { leafKey: "p384" }));
  verifies(issued(() => {}, { leafKey: "p256" }));
  verifies(issued(() => {}, { leafKey: "p384" }));
  verifies(issued(sha256, { leafKey: "p256" }));
  // Refused: P-521, RSA under an ECDSA label, an Ed25519 key under an ECDSA label (each really signed with its key).
  refuses(() => verifies(issued(() => {}, { leafKey: "p521" })), "KEY_TYPE_MISMATCH", "P-521 under ecdsa-with-SHA384");
  refuses(() => verifies(issued(() => {}, { leafKey: "rsa" })), "KEY_TYPE_MISMATCH", "RSA under ecdsa-with-SHA384");
  refuses(() => verifies(issued(() => {}, { leafKey: "ed25519" })), "KEY_TYPE_MISMATCH", "Ed25519 under ecdsa-with-SHA384");
  // A P-384 point under an SPKI that names P-256: the key cannot be read as the curve it claims.
  refuses(() => verifies(issued(sha256, { leafKey: "p384-as-p256" })), "CHAIN_KEY_INVALID", "P-384 key labelled P-256");
});

test("TSTInfo and request: another digest, another nonce, a refusal status, a bad signature", () => {
  refuses(() => verifies(issued((m) => { m.otherDigest = true; })), "IMPRINT_MISMATCH");
  refuses(() => verifies(issued((m) => { m.otherNonce = true; })), "NONCE_MISMATCH");
  refuses(() => verifies(issued((m) => { m.badSignature = true; })), "SIGNATURE_INVALID");
  const tsa = fakeTsa();
  tsa.mode.status = 2;
  refuses(() => tsaMod.tokenOfResponse(tsa.respond(tsaMod.timeStampRequest(digest, nonce))), "NOT_GRANTED");
});

test("CMS 4: content type and message digest each exactly one instance with one value; the ESS binding is required and names the leaf", () => {
  for (const which of ["contentType", "messageDigest"]) {
    const reason = which === "contentType" ? "ATTRIBUTE_CONTENT_TYPE" : "ATTRIBUTE_MESSAGE_DIGEST";
    refuses(() => verifies(issued((m) => { m.duplicate = which; })), reason, `two ${which} attributes`);
    refuses(() => verifies(issued((m) => { m.extraValue = which; })), reason, `two ${which} values`);
  }
  refuses(() => verifies(issued((m) => { m.ess = "none"; })), "ESS_MISSING", "no ESS attribute");
  refuses(() => verifies(issued((m) => { m.ess = "both"; })), "ESS_MISSING", "V1 and V2 both");
  refuses(() => verifies(issued((m) => { m.ess = "otherCert"; })), "ESS_MISMATCH", "ESS names another certificate");
  refuses(() => verifies(issued((m) => { m.ess = "otherSerial"; })), "ESS_MISMATCH", "ESS issuerSerial with another serial");
  refuses(() => verifies(issued((m) => { m.ess = "otherIssuer"; })), "ESS_MISMATCH", "ESS issuerSerial with another issuer");
});

test("CMS 5: the digest algorithm must be the signature algorithm's (SHA-256 under ecdsa-with-SHA384, signed, is refused)", () => {
  refuses(() => verifies(issued((m) => { m.digestAlgorithm = "sha256"; })), "ALGORITHM_MISMATCH");
});

test("chain 6: links, CA rules, the leaf's critical time-stamping EKU, validity at genTime, certificates outside the pin", () => {
  // Signed by a leaf the pin does not name; the token also carries it.
  refuses(() => verifies(issued((m) => { m.otherLeaf = true; })), "CERTIFICATE_NOT_PINNED", "a stranger leaf");
  refuses(() => verifies(issued((m) => { m.extraCert = true; })), "CERTIFICATE_NOT_PINNED", "an extra certificate");
  // Links: a root that did not issue the leaf; an intermediate left out; a root that is not self-signed.
  { const a = issued(), b = fakeTsa(); refuses(() => tsaMod.verifyTimeStampToken(a.token, digest, nonce, { ...a.tsa.pinned, chain: [a.tsa.chain[0], b.chain[1]] }), "CHAIN_LINK", "another root"); }
  { const a = issued(() => {}, { intermediate: true }); refuses(() => tsaMod.verifyTimeStampToken(a.token, digest, nonce, { ...a.tsa.pinned, chain: [a.tsa.chain[0], a.tsa.chain[2]] }), "CHAIN_LINK", "intermediate dropped"); }
  { const a = issued(() => {}, { intermediate: true }); refuses(() => tsaMod.verifyTimeStampToken(a.token, digest, nonce, { ...a.tsa.pinned, chain: [a.tsa.chain[0], a.tsa.chain[1]] }), "CHAIN_LINK", "intermediate as root"); }
  // CA rules on non-leaf certificates.
  refuses(() => verifies(issued(() => {}, { intermediate: true, intermediateCa: { ca: false } })), "CHAIN_CA", "intermediate not a CA");
  refuses(() => verifies(issued(() => {}, { intermediate: true, intermediateCa: { critical: false } })), "CHAIN_CA", "intermediate basicConstraints not critical");
  refuses(() => verifies(issued(() => {}, { intermediate: true, intermediateCa: { keyCertSign: false } })), "CHAIN_CA", "intermediate without keyCertSign");
  refuses(() => verifies(issued(() => {}, { rootCa: { keyCertSign: false } })), "CHAIN_CA", "root without keyCertSign");
  // pathLenConstraint (RFC 5280 §6.1.4): 0 on a root above a subordinate CA.
  refuses(() => verifies(issued(() => {}, { intermediate: true, rootCa: { pathLen: 0 } })), "CHAIN_PATHLEN", "root pathLen 0 above an intermediate");
  // The leaf's extended key usage.
  refuses(() => verifies(issued(() => {}, { timeStampingOnly: false })), "CHAIN_EKU", "EKU not time-stamping only");
  refuses(() => verifies(issued(() => {}, { ekuCritical: false })), "CHAIN_EKU", "EKU not critical");
  // Validity at genTime: the leaf expired, the intermediate expired, and the authority's window in the trusted root.
  refuses(() => verifies(issued((m) => { m.time = Date.parse("2040-01-01T00:00:00Z"); })), "CHAIN_VALIDITY", "leaf expired at genTime");
  refuses(() => verifies(issued(() => {}, { intermediate: true, intermediateTo: Date.parse("2026-01-01T00:00:00Z") })), "CHAIN_VALIDITY", "intermediate expired at genTime");
  { const a = issued(); refuses(() => tsaMod.verifyTimeStampToken(a.token, digest, nonce, { ...a.tsa.pinned, validFrom: "2027-01-01T00:00:00Z" }), "AUTHORITY_VALIDITY"); }
  refuses(() => tsaMod.checkPinnedChain({ chain: [fakeTsa().chain[0]], validFrom: null, validUntil: null }), "CHAIN_INCOMPLETE");
});

test("genTime: signed tokens with a non-DER or impossible genTime are refused (GENTIME_INVALID)", () => {
  for (const text of ["20260230080000Z", "20261104080000.50Z", "20261104080000.Z", "20261104080000", "20261104080000+0000", "2026110408Z", "20261304080000Z", "20261104250000Z"]) {
    refuses(() => verifies(issued((m) => { m.genTimeText = text; })), "GENTIME_INVALID", text);
  }
});

test("layout: a CRLs element (outside the supported profile) is refused, signed; every single-bit change anywhere in a token is refused", () => {
  refuses(() => verifies(issued((m) => { m.crls = true; })), "TOKEN_LAYOUT");
  // Exhaustive: every bit of every byte (a changed [0] certificates tag once slipped through as an unknown element).
  const { tsa, token } = issued((m) => { m.carryChain = true; }, { intermediate: true });
  for (let i = 0; i < token.length; i += 1) {
    for (let bit = 0; bit < 8; bit += 1) {
      const t = Buffer.from(token);
      t[i] ^= 1 << bit;
      assert.throws(() => tsaMod.verifyTimeStampToken(t, digest, nonce, tsa.pinned), (e) => e.code === "TIMESTAMP_INVALID" && typeof e.detail?.reason === "string", `byte ${i} bit ${bit}`);
    }
  }
});

test("the real Sigstore TSA chains from the pinned trusted roots pass the supported profile (P-384, valid to 2035)", () => {
  for (const env of ["production", "staging"]) {
    const tr = JSON.parse(readFileSync(fileURLToPath(new URL(`../../../conformance/sigstore-trust/${env}/trusted_root.json`, import.meta.url)), "utf8"));
    for (const authority of tr.timestampAuthorities) {
      const chain = authority.certChain.certificates.map((c) => Buffer.from(c.rawBytes, "base64"));
      // Every bound the release ships parses under the strict rule.
      for (const bound of [authority.validFor.start, authority.validFor.end]) if (bound !== undefined) assert.equal(tsaMod.authorityTimeOf(bound).iso, bound, `${env} ${bound}`);
      const { leaf } = tsaMod.checkPinnedChain({ chain, validFrom: authority.validFor.start, validUntil: authority.validFor.end ?? null }, der.exactTimeOfMs(Date.parse("2026-11-04T08:00:00Z")));
      assert.equal(leaf.publicKey.asymmetricKeyDetails.namedCurve, "secp384r1", env);
    }
  }
});

// ---------------------------------------------------------------- DER (items 1-3)

const gt = (text) => der.generalizedTimeOf(der.parseDer(der.tlv(der.TAG.GENERALIZED_TIME, Buffer.from(text, "latin1"))));
const malformed = (fn, reason = "DER_MALFORMED", label = reason) => assert.throws(fn, (e) => {
  assert.equal(e.code, "TIMESTAMP_INVALID", `${label}: ${e.message}`);
  assert.equal(e.detail?.reason, reason, `${label}: ${e.message}`);
  return true;
});

test("DER 1: GeneralizedTime in its DER form only, every field range-checked, leap days, low years as written", () => {
  assert.deepEqual(gt("20240229120000Z"), { seconds: Date.parse("2024-02-29T12:00:00Z") / 1000, fraction: "", iso: "2024-02-29T12:00:00Z" });
  assert.equal(gt("20000229000000Z").seconds, Date.parse("2000-02-29T00:00:00Z") / 1000);
  assert.deepEqual(gt("20261104080000.123Z"), { seconds: Date.parse("2026-11-04T08:00:00Z") / 1000, fraction: "123", iso: "2026-11-04T08:00:00.123Z" });
  assert.equal(gt("20261104080000.000000001Z").fraction, "000000001", "finer than milliseconds, kept");
  assert.equal(new Date(gt("00500101000000Z").seconds * 1000).getUTCFullYear(), 50, "a year below 100 is the year written, not 1950");
  assert.equal(new Date(gt("00000101000000Z").seconds * 1000).getUTCFullYear(), 0);
  // Exact comparison: no rounding toward a boundary.
  assert.equal(der.compareExactTime(gt("20350101000000.0001Z"), der.exactTimeOfMs(Date.parse("2035-01-01T00:00:00Z"))), 1);
  assert.equal(der.compareExactTime(gt("20350101000000Z"), der.exactTimeOfMs(Date.parse("2035-01-01T00:00:00Z"))), 0);
  for (const text of ["20250229000000Z", "19000229000000Z", "20260230000000Z", "20260431000000Z", "20261300000000Z", "20260001000000Z", "20261100000000Z",
    "20261104240000Z", "20261104086000Z", "20261104080060Z"]) malformed(() => gt(text), "DER_MALFORMED", `impossible ${text}`);
  for (const text of ["20261104080000.50Z", "20261104080000.0Z", "20261104080000.Z", "20261104080000,5Z", "20261104080000", "20261104080000+0100", "202611040800Z", "20261104080000z", " 20261104080000Z"]) {
    malformed(() => gt(text), "DER_MALFORMED", `non-DER ${JSON.stringify(text)}`);
  }
});

test("DER 2: object identifiers in minimal base-128, not truncated, not oversize", () => {
  const raw = (bytes) => der.oidOf(der.parseDer(der.tlv(der.TAG.OID, Buffer.from(bytes))));
  assert.equal(raw([0x2a, 0x86, 0x48]), "1.2.840");
  assert.equal(der.oidOf(der.parseDer(der.oid(`2.5.${der.OID_MAX_ARC}`))), `2.5.${der.OID_MAX_ARC}`);
  malformed(() => raw([0x2a, 0x80, 0x86, 0x48]), "DER_MALFORMED", "a leading 0x80 group");
  malformed(() => raw([0x80, 0x2a]), "DER_MALFORMED", "a leading 0x80 group in the first arc");
  malformed(() => raw([0x2a, 0x86]), "DER_MALFORMED", "truncated arc");
  malformed(() => raw([]), "DER_MALFORMED", "empty");
  malformed(() => raw([0x2a, 0x90, 0x80, 0x80, 0x80, 0x00]), "DER_MALFORMED", "arc 2^32");
  malformed(() => raw([0x2a, ...Array(der.OID_MAX_BYTES).fill(0x01)]), "DER_MALFORMED", "more than OID_MAX_BYTES");
});

test("DER 3: a byte cap and a node budget before any untrusted DER is used (DER_MAX_BYTES, DER_MAX_NODES; TIMESTAMP_MAX_BYTES, TIMESTAMP_MAX_NODES)", () => {
  malformed(() => der.parseDer(Buffer.alloc(der.DER_MAX_BYTES + 1)), "TOO_LARGE", "over DER_MAX_BYTES");
  // A flat SEQUENCE of NULLs: small, but more values than the budget.
  const flat = (n) => der.seq(...Array.from({ length: n }, () => der.nul()));
  assert.equal(der.parseDer(flat(der.DER_MAX_NODES - 1)).children.length, der.DER_MAX_NODES - 1);
  malformed(() => der.parseDer(flat(der.DER_MAX_NODES)), "DER_MALFORMED", "over DER_MAX_NODES");
  malformed(() => tsaMod.tokenOfResponse(Buffer.alloc(tsaMod.TIMESTAMP_MAX_BYTES + 1)), "TOO_LARGE", "over TIMESTAMP_MAX_BYTES");
  malformed(() => tsaMod.tokenOfResponse(flat(tsaMod.TIMESTAMP_MAX_NODES)), "DER_MALFORMED", "over TIMESTAMP_MAX_NODES");
  let deep = der.nul();
  for (let i = 0; i <= der.DER_MAX_DEPTH; i += 1) deep = der.seq(deep);
  malformed(() => der.parseDer(deep), "DER_MALFORMED", "over DER_MAX_DEPTH");
});

test("DER: lengths in their shortest form only, nothing after the value, integers and OIDs round-trip", () => {
  assert.throws(() => der.parseDer(Buffer.from([0x04, 0x81, 0x01, 0x00])), /shortest form/);
  assert.throws(() => der.parseDer(Buffer.from([0x04, 0x01, 0x00, 0x00])), /after the value/);
  assert.throws(() => der.parseDer(Buffer.from([0x30, 0x80, 0x00, 0x00])), /indefinite/);
  assert.throws(() => der.parseDer(Buffer.from([0x04, 0x05, 0x00])), /runs past/);
  for (const n of [0n, 1n, 127n, 128n, 255n, 256n, BigInt(`0x${randomBytes(20).toString("hex")}`)]) assert.equal(der.integerOf(der.parseDer(der.integer(n))), n);
  for (const o of ["1.2.840.113549.1.9.16.1.4", "2.16.840.1.101.3.4.2.1", "1.3.6.1.4.1.57264.2", "2.999.3"]) assert.equal(der.oidOf(der.parseDer(der.oid(o))), o);
});
