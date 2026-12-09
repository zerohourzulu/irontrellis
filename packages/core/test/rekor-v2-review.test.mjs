// Regression tests for the Rekor v2 review (4 Nov 2026). All local: loopback servers and in-memory logs only.
//  1. the signed submission is never sent on by a redirect (301, 302, 303, 307, 308), and the second endpoint gets nothing;
//  2. a terminal DNS dot cannot step around the Rekor v1 refusal or the public-log consent;
//  3. a publisher key labelled P-256 must be one (an RSA or P-384 key under that label is refused);
//  4. the log's answer is read with a byte cap and a time limit, before it is parsed;
//  5. checkpoint signature lines must be canonical base64;
//  6. the CLI help does not say that a Rekor v2 anchor shows a time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { fileURLToPath } from "node:url";
import { fakeRekorV2, signCheckpoint } from "./helpers/fake-rekor.mjs";

const rekor = await import("../src/rekor.ts");
const anchor = await import("../src/anchor.ts");
const signer = await import("../src/signer.ts");
const suites = await import("../src/crypto/suites.ts");

const ownerPair = suites.generateKeyPair("ed25519", "owner:review");
const ownerKeys = [{ keyId: ownerPair.keyId, scheme: "ed25519", credential: ownerPair.credential }];
const DOMAIN = Object.freeze({ protocol: "irontrellis", version: "1", deploymentId: "deployment:rekor-review" });
const HEAD = Object.freeze({ hash: `0x${"ab".repeat(32)}`, position: 3, canonicalTime: 5 });
const context = { domain: DOMAIN, algorithm: "sha256", ownerKeys };
const attestation = await signer.attestHead(signer.signerFromKeyPair(ownerPair), DOMAIN, HEAD, "sha256");
const publisherKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
const rejected = async (promise, code, reason, pattern) => {
  try { await promise; } catch (error) {
    assert.equal(error.code, code, error.message);
    if (reason !== undefined) assert.equal(error.detail?.reason, reason, error.message);
    if (pattern !== undefined) assert.match(error.message, pattern);
    return error;
  }
  assert.fail(`expected ${code}`);
};
/** A loopback HTTP server; `handler(req, res, body)`. Returns its base URL and the requests it saw. */
async function server(t, handler) {
  const seen = [];
  const s = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => { seen.push({ method: req.method, url: req.url, body }); handler(req, res, body); });
  });
  await new Promise((resolve) => s.listen(0, "127.0.0.1", resolve));
  t.after(() => { s.closeAllConnections?.(); s.close(); });
  return { url: `http://127.0.0.1:${s.address().port}`, seen };
}

test("1. a redirect never carries the signed entry on: 301, 302, 303, 307 and 308 are refused, and the second endpoint receives nothing", async (t) => {
  const second = await server(t, (req, res) => { res.writeHead(201, { "content-type": "application/json" }); res.end("{}"); });
  for (const status of [301, 302, 303, 307, 308]) {
    const first = await server(t, (req, res) => { res.writeHead(status, { location: `${second.url}/api/v2/log/entries` }); res.end(); });
    const target = anchor.rekorAnchor({ baseUrl: first.url, log: fakeRekorV2().log, publisherKey }); // the default fetch
    await rejected(target.submit(attestation, context), "ANCHOR_LOG_REJECTED", "REDIRECT", /redirect/);
    assert.equal(first.seen.length, 1, `${status}: the first endpoint got the one request`);
  }
  assert.equal(second.seen.length, 0, "the second endpoint received nothing");
  // An injected fetch that followed a redirect (or answered one) is refused just the same.
  const log = fakeRekorV2();
  for (const answer of [{ ok: true, status: 201, redirected: true }, { ok: true, status: 201, url: "https://elsewhere.example/api/v2/log/entries" }, { ok: false, status: 307 }]) {
    const fetch = async () => ({ ...answer, text: async () => "{}" });
    await rejected(anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch }).submit(attestation, context), "ANCHOR_LOG_REJECTED", "REDIRECT");
  }
  // The request itself asks fetch to refuse redirects.
  let init;
  await anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch: async (u, i) => { init = i; return log.fetch(u, i); } }).submit(attestation, context);
  assert.equal(init.redirect, "error");
  assert.ok(init.signal instanceof AbortSignal);
});

test("2. a terminal DNS dot names the same host: the v1 refusal and the public-log consent still apply; malformed names are refused", () => {
  for (const [url, opts, pattern] of [
    ["https://rekor.sigstore.dev./", { allowRemote: true, allowPublicLog: true }, /Rekor v1 API/],
    ["https://rekor.sigstage.dev./", { allowRemote: true }, /Rekor v1 API/],
    ["https://log2025-1.rekor.sigstore.dev./", { allowRemote: true }, /public Sigstore log/],
    ["https://LOG2025-1.Rekor.Sigstore.Dev./", { allowRemote: true }, /public Sigstore log/],
    ["https://log2025-alpha3.rekor.sigstage.dev./", { allowRemote: true }, /public Sigstore log/],
  ]) assert.throws(() => rekor.guardRekorUrl(url, opts), (e) => e.code === "ANCHOR_LOG_REJECTED" && pattern.test(e.message), url);
  assert.equal(rekor.guardRekorUrl("https://log2025-1.rekor.sigstore.dev./", { allowPublicLog: true }), "https://log2025-1.rekor.sigstore.dev", "canonical host, with consent");
  assert.equal(rekor.guardRekorUrl("http://localhost.:3003/"), "http://localhost:3003", "loopback with a terminal dot");
  for (const url of ["https://rekor.sigstore.dev../", "https://.rekor.sigstore.dev/"]) assert.throws(() => rekor.guardRekorUrl(url, { allowRemote: true, allowPublicLog: true }), (e) => e.code === "INVALID_INPUT" || e.code === "ANCHOR_LOG_REJECTED", url);
});

/** A receipt for an entry the fake log appended, signed by `key` with `scheme`, its verifier labelled P-256 whatever it is. */
function receiptSignedBy(log, privateKey, publicKey, digestAlgorithm = "sha256") {
  const artifact = rekor.rekorArtifactOf(attestation);
  const spki = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const request = {
    digest: createHash("sha256").update(artifact).digest("base64"),
    signature: { content: sign(digestAlgorithm, artifact, privateKey).toString("base64"), verifier: { publicKey: { rawBytes: spki }, keyDetails: "PKIX_ECDSA_P256_SHA_256" } },
  };
  const entry = log.append(log.bodyOf(request));
  return { version: rekor.REKOR_V2_RECEIPT_VERSION, url: "http://127.0.0.1:1", log: { origin: log.log.origin, checkpointKeyId: log.log.checkpointKeyId }, publisher: { scheme: rekor.REKOR_PUBLISHER_SCHEME, publicKey: spki }, attestation, entry };
}

test("3. the publisher key must actually be ECDSA P-256: an RSA or a P-384 key labelled P-256, with a valid signature, is refused", () => {
  const log = fakeRekorV2();
  const verify = (receipt) => rekor.verifyRekorReceipt({ receipt, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [log.log] });
  const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
  assert.deepEqual(verify(receiptSignedBy(log, p256.privateKey, p256.publicKey)).failures, [], "the control: a real P-256 key verifies");
  for (const [label, pair, digest] of [["RSA", generateKeyPairSync("rsa", { modulusLength: 2048 }), "sha256"], ["P-384", generateKeyPairSync("ec", { namedCurve: "P-384" }), "sha256"]]) {
    const report = verify(receiptSignedBy(log, pair.privateKey, pair.publicKey, digest));
    assert.equal(report.ok, false, label);
    assert.ok(report.failures.some((f) => /^REKOR_SIGNATURE_INVALID: .*not an ECDSA P-256 key/.test(f)), `${label}: ${report.failures}`);
  }
});

test("4. the answer is read with a byte cap and a time limit before it is parsed", async (t) => {
  const log = fakeRekorV2();
  // More than REKOR_RESPONSE_MAX_BYTES, streamed: refused while it streams.
  const big = await server(t, (req, res) => {
    res.writeHead(201, { "content-type": "application/json" });
    const chunk = Buffer.alloc(64 * 1024, 0x20);
    let sent = 0;
    const more = () => { while (sent < anchor.REKOR_RESPONSE_MAX_BYTES + 2 * chunk.length) { sent += chunk.length; if (!res.write(chunk)) { res.once("drain", more); return; } } res.end(); };
    more();
  });
  await rejected(anchor.rekorAnchor({ baseUrl: big.url, log: log.log, publisherKey }).submit(attestation, context), "ANCHOR_RECEIPT_INVALID", "TOO_LARGE", /more than 1048576 bytes; refused before parsing/);
  // Headers sent, the body never ends: the time limit stops it.
  const stalled = await server(t, (req, res) => { res.writeHead(201, { "content-type": "application/json" }); res.write("{"); });
  const started = Date.now();
  await rejected(anchor.rekorAnchor({ baseUrl: stalled.url, log: log.log, publisherKey, timeoutMs: 300 }).submit(attestation, context), "ANCHOR_LOG_REJECTED", "TIMEOUT", /did not answer within 300 ms/);
  assert.ok(Date.now() - started < 10_000, "stopped by the limit");
  // No answer at all (the connection accepted, nothing written).
  const silent = await server(t, () => {});
  await rejected(anchor.rekorAnchor({ baseUrl: silent.url, log: log.log, publisherKey, timeoutMs: 300 }).submit(attestation, context), "ANCHOR_LOG_REJECTED", "TIMEOUT");
  // An injected fetch without a body stream is capped too.
  const fetch = async () => ({ ok: true, status: 201, text: async () => " ".repeat(anchor.REKOR_RESPONSE_MAX_BYTES + 1) });
  await rejected(anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch }).submit(attestation, context), "ANCHOR_RECEIPT_INVALID", "TOO_LARGE");
  // The control: a normal answer still goes through.
  const ok = await anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch: log.fetch }).submit(attestation, context);
  assert.equal(ok.version, rekor.REKOR_V2_RECEIPT_VERSION);
});

test("5. a checkpoint signature line must be canonical base64: extra padding and nonzero pad bits are refused", () => {
  const log = fakeRekorV2();
  const note = signCheckpoint(log.log, log.privateKey, 5, Buffer.alloc(32, 9));
  assert.equal(rekor.verifyCheckpointNote(note, log.log).size, 5, "the control");
  const [text, sigLine] = [note.slice(0, note.lastIndexOf("\n\n") + 2), note.slice(note.lastIndexOf("\n\n") + 2, -1)];
  const [prefix, b64] = [sigLine.slice(0, sigLine.lastIndexOf(" ") + 1), sigLine.slice(sigLine.lastIndexOf(" ") + 1)];
  const bytes = Buffer.from(b64, "base64");
  assert.ok(b64.endsWith("="), "the control signature line carries padding (68 bytes: key hash and Ed25519 signature)");
  // Extra padding, and the same bytes with nonzero pad bits (both decode to the same signature in Node).
  const canonical = bytes.toString("base64");
  const variants = [`${canonical}=`, `${canonical}==`];
  const last = canonical.replace(/=+$/, "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const bumped = last.slice(0, -1) + alphabet[alphabet.indexOf(last.at(-1)) + 1] + canonical.slice(last.length);
  if (Buffer.from(bumped, "base64").equals(bytes)) variants.push(bumped);
  for (const v of variants) assert.throws(() => rekor.verifyCheckpointNote(`${text}${prefix}${v}\n`, log.log), /not canonical base64/, v);
  assert.ok(variants.length >= 2);
  // A noncanonical foreign line (a witness) is refused too: the whole note must be well formed.
  const witness = generateKeyPairSync("ed25519");
  const foreign = Buffer.concat([Buffer.alloc(4, 1), sign(null, Buffer.from("x"), witness.privateKey)]).toString("base64");
  assert.throws(() => rekor.verifyCheckpointNote(`${note}— witness.example ${foreign}=\n`, log.log), /not canonical base64/);
});

test("6. the CLI help does not say a Rekor v2 anchor shows a time", () => {
  const BIN = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
  const r = spawnSyncBounded(process.execPath, [BIN, "anchor", "--help"], { encoding: "utf8" }, 60_000);
  // Whitespace collapsed: the help wraps long option texts.
  const help = `${r.stdout}${r.stderr}`.replace(/\s+/g, " ");
  assert.ok(help.includes("allow-public-log"), help.slice(0, 400));
  assert.doesNotMatch(help, /show when this history is anchored/);
  assert.match(help, /Rekor v2 itself signs no time/);
});
