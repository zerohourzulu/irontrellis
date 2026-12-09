// MR-493 (Astra at 5b6fd136, HIGH; batch 13): a signing failure carries NO value from the key reference and NO text the signer
// itself wrote, in the message or the detail, on every branch: the command signer's argv (its program AND its arguments), the key id
// and public key the reference names (not matched to a history at this layer), the signer's stderr and JSON error message, the key it
// answered for; ssh-agent's and Vault's answers; and the Windows profile refusal's named file (forced win32 here; native on Windows).
// Harmless MARKERS are planted in each. Owner-run diagnostics are the exception, on purpose: `irontrellis signer test` asks with
// ownerDiagnostic (the signer's own output is shown), and doctor uses ownerDescription (the full argv). Red at 5b6fd136 for the named
// reasons (the argv in the invalid-signature message, detail.program, the key id, stderr, the answered key, Vault's type and key,
// detail.namedPath).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { fakeKey, scratchDir, startFakeAgent } from "./helpers/ssh-agent.mjs";
const custody = await import("../src/custody/index.ts");
const { COMMAND_BACKEND } = await import("../src/custody/command.ts");
const signerLib = await import("../src/signer.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");

const MARK = "qx7privm";
const HASH = "0x" + "ab".repeat(32);
const KEY_ID = "owner:" + MARK; // a free-form key id the history would not record
const pair = generateKeyPair("ed25519", KEY_ID);
const PUBLIC_HEX = pair.credential.slice(2).toLowerCase();
/** Fields a refusal never carries (MR-491 and MR-493). */
const VALUE_FIELDS = ["socket", "address", "mount", "key", "keyVersion", "program", "argv", "timeoutMs", "caFile", "kind", "keyId", "publicKey", "sshPublicKey", "vaultPublicKey", "namedPath", "type"];
function clean(e, what) {
  assert.ok(e !== undefined, what + ": no refusal");
  const text = String(e.message ?? e) + "\n" + JSON.stringify(e.detail ?? null);
  assert.ok(!text.toLowerCase().includes(MARK), `${what}: a value from the key reference or the signer's own output is shown: ${text.slice(0, 600)}`);
  assert.ok(!text.toLowerCase().includes(PUBLIC_HEX), `${what}: the public key the reference names is shown: ${text.slice(0, 400)}`);
  const present = VALUE_FIELDS.filter((f) => e.detail !== undefined && e.detail !== null && Object.hasOwn(e.detail, f));
  assert.deepEqual(present, [], `${what}: the detail carries values: ${JSON.stringify(e.detail)}`);
  return text;
}
const REF = (dir) => join(dir, "h.jsonl.owner-key.json");
async function signWith(dir, signer, context) {
  const s = custody.referenceSigner(custody.keyReference({ keyId: KEY_ID, publicKey: pair.credential, signer }), REF(dir));
  try { await s.signHash(HASH, context); } catch (error) { return error; }
  return undefined;
}
/** A command signer script in a folder whose name carries the marker; its behaviour echoes markers wherever a signer could. */
function markerSigner(dir, behaviour) {
  const folder = join(dir, MARK + "-bin"); fs.mkdirSync(folder, { recursive: true });
  const file = join(folder, behaviour + ".mjs");
  fs.writeFileSync(file, `
import { createPrivateKey, sign } from "node:crypto";
const chunks = []; for await (const c of process.stdin) chunks.push(c);
const request = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const b = ${JSON.stringify(behaviour)}, arg = process.argv[2] ?? "";
const seed = b === "wrong" ? Buffer.alloc(32, 9) : Buffer.from(${JSON.stringify(pair.privateKey.replace(/^0x/, ""))}, "hex");
const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const sig = () => sign(null, Buffer.from(request.message, "base64"), key).toString("base64");
if (b === "exit") { process.stderr.write("${MARK} failed for " + arg + "\\n"); process.exit(3); }
if (b === "exit-json") { process.stdout.write(JSON.stringify({ error: { code: "FAILED", message: "${MARK} " + arg } })); process.exit(3); }
if (b === "key-unavailable") { process.stdout.write(JSON.stringify({ error: { code: "KEY_UNAVAILABLE", message: "${MARK} has no " + arg } })); process.exit(2); }
if (b === "no-signature") { process.stderr.write("${MARK} said " + arg); process.stdout.write("not json"); process.exit(0); }
if (b === "mismatch") { process.stdout.write(JSON.stringify({ signature: sig(), publicKey: "0x${MARK}" + "00".repeat(28) })); process.exit(0); }
process.stdout.write(JSON.stringify({ signature: sig() }) + "\\n");
`, { mode: 0o700 });
  // argv[0] the program (node, absolute: its path carries no marker here), argv[1] the script (its folder carries the marker), argv[2]
  // an argument with the marker in it.
  return { kind: "command", argv: [process.execPath, file, "--label=" + MARK + "-secret-arg"], timeoutMs: 20000 };
}

const branches = [
  ["exit with stderr", "exit", "SIGNER_FAILED", "EXIT"],
  ["exit with a JSON error message", "exit-json", "SIGNER_FAILED", "EXIT"],
  ["key not held, with the signer's message", "key-unavailable", "KEY_UNAVAILABLE", "KEY_NOT_HELD"],
  ["no signature printed, with stderr", "no-signature", "SIGNER_FAILED", "MALFORMED"],
  ["an answer for another public key", "mismatch", "KEY_UNAVAILABLE", "PUBLIC_KEY_MISMATCH"],
  ["a signature that does not verify (the backend's description)", "wrong", "SIGNER_FAILED", "SIGNATURE_INVALID"],
];
for (const [name, behaviour, code, reason] of branches) {
  test(`MR-493 item 1, the command signer, ${name}: ${code} (${reason}); no argv, program, key id, public key or signer output; the reference file named`, async (t) => {
    const dir = scratchDir(t);
    const e = await signWith(dir, markerSigner(dir, behaviour));
    assert.equal(e?.code, code, String(e?.message));
    assert.equal(e.detail?.reason, reason, String(e?.message));
    const text = clean(e, name);
    assert.ok(e.message.includes(`(the key reference ${REF(dir)})`), "the failure names the key reference file: " + e.message);
    assert.equal(e.detail?.referencePath, REF(dir));
    if (["exit", "no-signature"].includes(behaviour)) {
      assert.match(e.message, /it wrote \d+ bytes? of error output/, "how much the signer wrote, never what");
      assert.ok(e.message.includes(`Next step: run irontrellis signer test --ref ${REF(dir)} as the owner to see the signer's own output`), e.message);
    }
    t.diagnostic(text.slice(0, 220));
  });
}
test("MR-493 item 3, the owner-run diagnostic: signer test's ownerDiagnostic shows the signer's own output; every other caller never does", async (t) => {
  const dir = scratchDir(t);
  const spec = markerSigner(dir, "exit");
  const plain = await signWith(dir, spec);
  clean(plain, "an ordinary caller");
  const owner = await signWith(dir, spec, { purpose: "signer-test", ownerDiagnostic: true });
  assert.equal(owner?.code, "SIGNER_FAILED");
  assert.ok(owner.message.includes(MARK), "the owner sees what the signer wrote: " + owner.message);
});
test("MR-493 item 1: describe() is closed for every built-in backend; ownerDescription (doctor only) names the values", () => {
  const command = custody.signerBackend("command"), agent = custody.signerBackend("ssh-agent"), vault = custody.signerBackend("vault-transit");
  const cmd = { kind: "command", argv: ["/opt/" + MARK + "/sign", "--key=" + MARK] };
  assert.ok(!command.describe(cmd).includes(MARK), command.describe(cmd));
  assert.ok(command.ownerDescription(cmd).includes(MARK), "doctor names the argv on purpose");
  const sock = { kind: "ssh-agent", socket: "/run/" + MARK + ".sock" };
  assert.ok(!agent.describe(sock).includes(MARK));
  assert.ok(agent.ownerDescription(sock).includes(MARK));
  const v = { kind: "vault-transit", address: "https://" + MARK + ".example:8200", mount: MARK, key: MARK, keyVersion: 1 };
  assert.ok(!vault.describe(v).includes(MARK));
  assert.ok(vault.ownerDescription(v).includes(MARK));
  assert.equal(COMMAND_BACKEND.describe(cmd), "command signer the key reference names");
});
test("MR-493 item 4, ssh-agent: an agent that does not hold the key: KEY_UNAVAILABLE; no key id, public key or ssh form of it", async (t) => {
  const dir = scratchDir(t);
  const other = fakeKey(generateKeyPair);
  const agent = await startFakeAgent(t, dir, { keys: [other] });
  const e = await signWith(dir, { kind: "ssh-agent", socket: agent.socket });
  assert.equal(e?.code, "KEY_UNAVAILABLE", String(e?.message));
  assert.equal(e.detail?.reason, "KEY_NOT_IN_AGENT");
  clean(e, "ssh-agent key not held");
});
async function vaultAnswering(t, keyAnswer) {
  const server = createServer((req, res) => { res.setHeader("content-type", "application/json"); if (req.method === "GET") { res.end(JSON.stringify({ data: keyAnswer })); return; } res.statusCode = 500; res.end("{}"); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(() => resolve())));
  return `http://127.0.0.1:${server.address().port}`;
}
async function withToken(value, fn) { const before = process.env.VAULT_TOKEN; process.env.VAULT_TOKEN = value; try { return await fn(); } finally { if (before === undefined) delete process.env.VAULT_TOKEN; else process.env.VAULT_TOKEN = before; } }
for (const [name, answer, reason] of [
  ["a key of another type (Vault's own type text)", { type: MARK + "-rsa", derived: false, latest_version: 1, min_encryption_version: 0, keys: { 1: { public_key: Buffer.alloc(32, 7).toString("base64") } } }, "WRONG_KEY_TYPE"],
  ["another public key than the one the reference names", { type: "ed25519", derived: false, latest_version: 1, min_encryption_version: 0, keys: { 1: { public_key: Buffer.alloc(32, 7).toString("base64") } } }, "PUBLIC_KEY_MISMATCH"],
]) {
  test(`MR-493 item 3, Vault: ${name}: KEY_UNAVAILABLE (${reason}); no text Vault answered with, no key id or public key`, async (t) => {
    const dir = scratchDir(t);
    const address = await vaultAnswering(t, answer);
    const e = await withToken("t-token", () => signWith(dir, { kind: "vault-transit", address, mount: "transit", key: "owner", keyVersion: 1 }));
    assert.equal(e?.code, "KEY_UNAVAILABLE", String(e?.message));
    assert.equal(e.detail?.reason, reason);
    clean(e, name);
    assert.ok(!e.message.includes(Buffer.alloc(32, 7).toString("hex")), "Vault's public key is not shown");
  });
}
test("MR-493 item 4, the owner layer: a reference signer whose key is NOT in force (a free-form key id the history does not record): refused before its signer is asked; neither the key id nor its argv is shown", async (t) => {
  const { createLocalOwner, openLocalOwner, createLocalDomain } = await import("../src/owner.ts");
  const { signerFromKeyPair } = await import("../src/signer.ts");
  const dir = scratchDir(t);
  const o1 = generateKeyPair("ed25519", "owner:1");
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const made = await createLocalOwner({ ...config, signer: signerFromKeyPair(o1) });
  await made.close?.();
  // The same public key, another key id (one the history never recorded), and a command signer whose folder and argument carry the marker.
  const stranger = custody.referenceSigner(custody.keyReference({ keyId: KEY_ID, publicKey: o1.credential, signer: markerSigner(dir, "ok") }), REF(dir));
  const owner = await openLocalOwner({ ...config, signer: stranger });
  let e; try { await owner.createAgent({ id: "bea" }); } catch (error) { e = error; }
  await owner.close?.();
  assert.ok(e !== undefined, "the write was refused");
  const text = String(e.message) + "\n" + JSON.stringify(e.detail ?? null);
  assert.ok(!text.toLowerCase().includes(MARK), "the key id or a value from its reference is shown: " + text.slice(0, 500));
  assert.match(e.message, /is not an owner key in force for this history; its signer was not asked/);
});
for (const field of ["tokenFile", "caFile"]) {
  test(`MR-493 item 2, Windows profile rule (forced win32): a reference naming a ${field} outside the profile: KEY_UNAVAILABLE OUTSIDE_PROFILE; the category and the reference's own path, never the named file`, (t) => {
    // The real path: a temp folder reached through a link (macOS /var -> /private/var) would refuse the reference itself first.
    const dir = fs.realpathSync(scratchDir(t)), profile = join(dir, "profile"), outside = join(dir, "outside", MARK);
    fs.mkdirSync(profile, { recursive: true }); fs.mkdirSync(outside, { recursive: true });
    const saved = { p: process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM, h: process.env.IRONTRELLIS_TEST_PROFILE_RULE_HOME };
    process.env.IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM = "win32"; process.env.IRONTRELLIS_TEST_PROFILE_RULE_HOME = profile;
    t.after(() => { for (const [k, v] of [["IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", saved.p], ["IRONTRELLIS_TEST_PROFILE_RULE_HOME", saved.h]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });
    const named = join(outside, field === "tokenFile" ? "token" : "ca.pem");
    fs.writeFileSync(named, "x\n", { mode: 0o600 });
    const ref = join(profile, "h.jsonl.owner-key.json");
    fs.writeFileSync(ref, JSON.stringify(custody.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "vault-transit", address: "https://vault.example:8200", key: "owner", keyVersion: 1, [field]: named } })) + "\n", { mode: 0o600 });
    let e; try { signerLib.loadOwnerKeyFile(ref); } catch (error) { e = error; }
    assert.equal(e?.code, "KEY_UNAVAILABLE", String(e?.message));
    assert.equal(e.detail?.reason, "OUTSIDE_PROFILE", String(e?.message));
    clean(e, field);
    assert.match(e.message, field === "tokenFile" ? /names a token file that/ : /names a CA file that/);
    assert.ok(e.message.includes(ref), "the reference file's own path is named");
  });
}
