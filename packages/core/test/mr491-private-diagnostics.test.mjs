// MR-491 item 1 (Astra at 9bb195ee): NO value that comes from a private file is echoed, in the message OR in the structured detail.
// A length cap is not confidentiality: a short printable value can be secret too. Harmless MARKERS are planted in private key files
// and key references (grammar-valid versions of 41 to 96 characters and a short one, an unknown signer kind, unknown field names,
// a scheme, program and Vault values, malformed JSON) and in the values a signer is reached through (an ssh-agent socket, a Vault
// address's mount and key, a token file path, a program path). Each refusal is checked whole: message and JSON detail. A runtime
// failure names the key reference FILE (its path), never a value in it. Red at 9bb195ee: the values were shown (bounded) or carried
// in the detail (kind, socket, address, mount, key, program).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { commandSignerScript, fakeKey, localSocketPath, scratchDir, startFakeAgent } from "./helpers/ssh-agent.mjs";
const custody = await import("../src/custody/index.ts");
const reference = await import("../src/custody/reference.ts");
const signerLib = await import("../src/signer.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");

const MARK = "qx7privm";
const HASH = "0x" + "ab".repeat(32);
/** The whole refusal (its message and its JSON detail) never holds the marker. */
function clean(e, what) {
  const text = String(e?.message ?? e) + "\n" + JSON.stringify(e?.detail ?? null);
  assert.ok(!text.toLowerCase().includes(MARK), `${what}: a value from the private file is shown: ${text.slice(0, 500)}`);
  return text;
}
/** No reference VALUE is carried as a detail field (9bb195ee carried them: socket, address, mount, key, keyVersion, program, timeoutMs, caFile). */
const VALUE_FIELDS = ["socket", "address", "mount", "key", "keyVersion", "program", "timeoutMs", "caFile", "kind"];
const noValueFields = (e, what) => { const present = VALUE_FIELDS.filter((f) => e?.detail !== undefined && Object.hasOwn(e.detail, f)); assert.deepEqual(present, [], `${what}: the detail carries reference values: ${JSON.stringify(e?.detail)}`); };
/** A grammar-valid version label of exactly n characters that carries the marker. */
const label = (n) => (MARK + "-" + "v".repeat(200)).slice(0, n - 2) + "/9";
const pair = generateKeyPair("ed25519", "owner:1");
const good = () => ({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: pair.credential, signer: { kind: "ssh-agent" } });
const ABS = process.execPath;

// ---------------------------------------------------------------- parse time: a reference and its signer descriptor
const parseCases = [
  ...[41, 64, 96].map((n) => [`a grammar-valid unknown version of ${n} characters`, () => ({ ...good(), version: label(n) }), /an unknown version/]),
  ["a short printable unknown version", () => ({ ...good(), version: MARK }), /an unknown version/],
  ["an unknown signer kind", () => ({ ...good(), signer: { kind: MARK + "-kind" } }), /names a signer kind this installation does not know/],
  ["unknown field names", () => ({ ...good(), [MARK + "_a"]: 1, [MARK + "_b"]: 2 }), /it has 2 fields this version does not know/],
  ["a scheme that is not ed25519", () => ({ ...good(), scheme: MARK }), /scheme must be ed25519/],
  ["a command program that is not absolute", () => ({ ...good(), signer: { kind: "command", argv: [MARK + "/sign"] } }), /argv\[0\] must be an absolute path/],
  ["a command file argument by a relative path", () => ({ ...good(), signer: { kind: "command", argv: [ABS, "./" + MARK + ".key"] } }), /argv\[1\] names a file by a relative path/],
  ["an unknown command signer field", () => ({ ...good(), signer: { kind: "command", argv: [ABS], [MARK]: 1 } }), /it has 1 field this version does not know/],
  ["an unknown ssh-agent signer field", () => ({ ...good(), signer: { kind: "ssh-agent", [MARK]: 1 } }), /it has 1 field this version does not know/],
  ["a Vault address that is not a URL", () => ({ ...good(), signer: { kind: "vault-transit", address: MARK, key: "k", keyVersion: 1 } }), /its address is not a URL/],
  ["a Vault address that is not https (the marker as its scheme)", () => ({ ...good(), signer: { kind: "vault-transit", address: MARK + "://v.example", key: "k", keyVersion: 1 } }), /must be https/],
  ["a Vault address on plain http that is not loopback", () => ({ ...good(), signer: { kind: "vault-transit", address: "http://" + MARK + ".example:8200", key: "k", keyVersion: 1 } }), /plain http is refused/],
  ["a Vault field named like a token", () => ({ ...good(), signer: { kind: "vault-transit", address: "https://v.example", key: "k", keyVersion: 1, [MARK + "_token"]: "x" } }), /a field named like a token/],
  ["an unknown Vault field", () => ({ ...good(), signer: { kind: "vault-transit", address: "https://v.example", key: "k", keyVersion: 1, [MARK]: 1 } }), /it has 1 field this version does not know/],
];
for (const [name, record, why] of parseCases) {
  test(`MR-491 item 1, parse time: ${name}: refused with a closed reason; the marker is in neither the message nor the detail`, () => {
    let caught;
    try { reference.parseKeyReference(record(), "the reference"); } catch (error) { caught = error; }
    assert.equal(caught?.code, "KEY_UNAVAILABLE", String(caught?.message));
    const text = clean(caught, name);
    assert.match(text, why);
  });
}

test("MR-491 item 1, files: malformed JSON, an unknown key-file version and unusable key material: closed reasons; the marker is never shown", (t) => {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(scratchDir(t), "f-"))));
  const ref = join(dir, "ref.json");
  fs.writeFileSync(ref, `{"version": "irontrellis-owner-key-ref/1", "keyId": "${MARK}`, { mode: 0o600 });
  let e1; try { signerLib.readKeyReferenceFile(ref); } catch (error) { e1 = error; }
  assert.match(clean(e1, "a reference that is not valid JSON"), /it is not valid JSON/);
  const keyFile = join(dir, "h.jsonl.owner-key.json");
  fs.writeFileSync(keyFile, `{"version": "${MARK}`, { mode: 0o600 });
  let e2; try { signerLib.loadOwnerKeyFile(keyFile); } catch (error) { e2 = error; }
  assert.match(clean(e2, "a key file that is not valid JSON"), /it is not valid JSON/);
  fs.writeFileSync(keyFile, JSON.stringify({ version: label(64), keyId: "k", scheme: "ed25519", credential: pair.credential, privateKey: pair.privateKey }), { mode: 0o600 });
  let e3; try { signerLib.loadOwnerKeyFile(keyFile); } catch (error) { e3 = error; }
  assert.equal(e3?.code, "KEY_UNAVAILABLE", String(e3?.message));
  clean(e3, "a key file with an unknown version");
  fs.writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key/1", keyId: "k", scheme: "ed25519", credential: pair.credential, privateKey: "0x" + MARK }), { mode: 0o600 });
  let e4; try { signerLib.loadOwnerKeyFile(keyFile); } catch (error) { e4 = error; }
  assert.match(clean(e4, "key material that is not a key"), /its privateKey is not a key of its scheme/);
});

// ---------------------------------------------------------------- runtime: a reference that parsed, a signer that fails
const REF = (dir) => join(dir, "history.jsonl.owner-key.json");
async function failure(t, dir, signer, code, reason) {
  const s = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer }), REF(dir));
  let caught;
  try { await s.signHash(HASH); } catch (error) { caught = error; }
  assert.equal(caught?.code, code, String(caught?.message));
  if (reason !== undefined) assert.equal(caught.detail?.reason, reason, String(caught?.message));
  const text = clean(caught, reason ?? code);
  noValueFields(caught, reason ?? code);
  assert.ok(caught.message.includes(`(the key reference ${REF(dir)})`), "the failure names the key reference file: " + caught.message);
  assert.equal(caught.detail?.referencePath, REF(dir), "and its detail carries that file's path");
  t.diagnostic(caught.message.slice(0, 240));
  return text;
}
async function withToken(value, fn) {
  const before = process.env.VAULT_TOKEN;
  if (value === undefined) delete process.env.VAULT_TOKEN; else process.env.VAULT_TOKEN = value;
  try { return await fn(); } finally { if (before === undefined) delete process.env.VAULT_TOKEN; else process.env.VAULT_TOKEN = before; }
}
async function vaultStandIn(t, answer) {
  const server = createServer((req, res) => answer(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(() => resolve())));
  return `http://127.0.0.1:${server.address().port}`;
}

test("MR-491 item 1, runtime: an ssh-agent the reference names that cannot be reached: SIGNER_FAILED, the socket never shown", async (t) => {
  const dir = scratchDir(t);
  await failure(t, dir, { kind: "ssh-agent", socket: localSocketPath(dir, MARK + ".sock"), timeoutMs: 2000 }, "SIGNER_FAILED", "UNREACHABLE");
});
for (const [behaviour, code, reason] of [["refuse", "SIGNER_FAILED", "REFUSED"], ["malformed", "SIGNER_FAILED", "MALFORMED"]]) {
  test(`MR-491 item 1, runtime: an ssh-agent that answers "${behaviour}": ${code} (${reason}), the socket never shown`, async (t) => {
    const dir = scratchDir(t);
    const key = fakeKey(generateKeyPair);
    const agent = await startFakeAgent(t, dir, { keys: [key], behaviour, name: MARK + ".sock" });
    const s = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: key.pair.credential, signer: { kind: "ssh-agent", socket: agent.socket } }), REF(dir));
    let caught; try { await s.signHash(HASH); } catch (error) { caught = error; }
    assert.equal(caught?.code, code, String(caught?.message));
    assert.equal(caught.detail?.reason, reason);
    clean(caught, behaviour);
    noValueFields(caught, behaviour);
    assert.ok(caught.message.includes(`(the key reference ${REF(dir)})`), caught.message);
  });
}
test("MR-491 item 1, runtime: an ssh-agent that does not hold the key: KEY_UNAVAILABLE, the socket never shown", async (t) => {
  const dir = scratchDir(t);
  const agent = await startFakeAgent(t, dir, { keys: [], name: MARK + ".sock" });
  await failure(t, dir, { kind: "ssh-agent", socket: agent.socket }, "KEY_UNAVAILABLE", "KEY_NOT_IN_AGENT");
});
test("MR-491 item 1, runtime: Vault that cannot be reached: SIGNER_FAILED, the address, mount and key never shown", async (t) => {
  const dir = scratchDir(t);
  const address = await new Promise((resolve) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const a = `http://127.0.0.1:${s.address().port}`; s.close(() => resolve(a)); }); });
  await withToken("t-token", () => failure(t, dir, { kind: "vault-transit", address, mount: MARK + "-mount", key: MARK + "-key", keyVersion: 1, timeoutMs: 2000 }, "SIGNER_FAILED", "UNREACHABLE"));
});
test("MR-491 item 1, runtime: Vault refusing the token (HTTP 403, its error text naming the path): SIGNER_FAILED, no value shown", async (t) => {
  const dir = scratchDir(t);
  const address = await vaultStandIn(t, (req, res) => { res.statusCode = 403; res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ errors: ["1 error occurred: permission denied on " + req.url] })); });
  const text = await withToken("t-token", () => failure(t, dir, { kind: "vault-transit", address, mount: MARK + "-mount", key: MARK + "-key", keyVersion: 1 }, "SIGNER_FAILED", "PERMISSION_DENIED"));
  assert.match(text, /HTTP 403/);
});
test("MR-491 item 1, runtime: a Vault token file the reference names that cannot be read: SIGNER_FAILED, its path never shown", async (t) => {
  const dir = scratchDir(t);
  await withToken(undefined, () => failure(t, dir, { kind: "vault-transit", address: "https://vault.example:8200", key: "k", keyVersion: 1, tokenFile: join(dir, MARK, "token") }, "SIGNER_FAILED", "NO_TOKEN"));
});
test("MR-491 item 1, runtime: a command signer that cannot be started: SIGNER_FAILED, its program never shown", async (t) => {
  const dir = scratchDir(t);
  await failure(t, dir, { kind: "command", argv: [join(dir, MARK, process.platform === "win32" ? "sign.exe" : "sign")] }, "SIGNER_FAILED", "SPAWN");
});
test("MR-491 item 1, runtime: a command signer that does not answer in time: SIGNER_FAILED, no value from the reference shown", async (t) => {
  const dir = scratchDir(t), scripts = join(dir, MARK + "-scripts");
  fs.mkdirSync(scripts);
  const script = commandSignerScript(scripts, pair.privateKey, "sleep");
  await failure(t, dir, { kind: "command", argv: [process.execPath, script], timeoutMs: 400 }, "SIGNER_FAILED", "TIMEOUT");
});
