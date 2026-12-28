// Node's web library (node:http, node:https) is fetched when a request is sent, not when core loads. The two places that send
// through it, the witness client's retry on a fresh connection and the call to Vault, get the library their address needs; and
// when it cannot be loaded, the request is refused with the code of any failed request.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { startFakeWitness } from "./helpers/fake-witness.mjs";

const { remoteWitness } = await import("../src/witness-client.ts");
const custody = await import("../src/custody/index.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");

const HASH = `0x${"cd".repeat(32)}`;
const isWeb = (id) => id === "node:http" || id === "node:https";

/** Runs `work` while the library's loads are noted; with `fails`, each of them fails. Answers what was asked for, in order. */
async function noted(fails, work) {
  const real = process.getBuiltinModule, asked = [];
  process.getBuiltinModule = (id) => {
    if (isWeb(id)) { asked.push(id); if (fails) throw new Error("the library cannot be loaded"); }
    return real.call(process, id);
  };
  try { await work(); } finally { process.getBuiltinModule = real; }
  return asked;
}
/** Runs `work` while the default transport reports a connection closed before any response, the case the retry is for. */
async function closedFirst(work) {
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error("other side closed"), { code: "UND_ERR_SOCKET" }) }); };
  try { await work(); } finally { globalThis.fetch = real; }
}
const unavailable = (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.attempts === 2;

test("the witness client's retry fetches the library its address needs, and answers", async (t) => {
  const w = await startFakeWitness({ name: "web1", seed: 131 });
  t.after(() => w.close());
  const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 3000 });
  assert.deepEqual(await noted(false, () => closedFirst(async () => { assert.ok((await client.checkpoint()).size >= 0); })), ["node:http"]);
  // No server answers at this address: the request is refused, after asking for the library of https.
  const secure = remoteWitness({ url: "https://127.0.0.1:1", verifierKey: w.verifierKey, timeoutMs: 3000 });
  assert.deepEqual(await noted(false, () => closedFirst(() => assert.rejects(secure.checkpoint(), unavailable))), ["node:https"]);
});

test("the witness client refuses with WITNESS_UNAVAILABLE when the library cannot be loaded", async (t) => {
  const w = await startFakeWitness({ name: "web2", seed: 132 });
  t.after(() => w.close());
  const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 3000 });
  assert.deepEqual(await noted(true, () => closedFirst(() => assert.rejects(client.checkpoint(), unavailable))), ["node:http"]);
  await closedFirst(async () => { assert.ok((await client.checkpoint()).size >= 0, "and the next request answers again"); });
});

test("a Vault signer fetches the library its address needs, and refuses with SIGNER_FAILED when it cannot be loaded", async () => {
  const publicKey = generateKeyPair("ed25519", "k").credential, before = process.env.VAULT_TOKEN;
  const signerAt = (address) => custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey, signer: { kind: "vault-transit", address, key: "k", keyVersion: 1, timeoutMs: 3000 } }));
  const unreachable = (e) => e.code === "SIGNER_FAILED" && e.detail?.reason === "UNREACHABLE" && /nothing was signed/.test(e.message);
  process.env.VAULT_TOKEN = "t";
  try {
    for (const [address, library] of [["http://127.0.0.1:1", "node:http"], ["https://127.0.0.1:1", "node:https"]]) for (const fails of [false, true])
      assert.deepEqual(await noted(fails, () => assert.rejects(signerAt(address).signHash(HASH), unreachable)), [library], `${address}, ${fails ? "the library fails to load" : "no server answers"}`);
  } finally { if (before === undefined) delete process.env.VAULT_TOKEN; else process.env.VAULT_TOKEN = before; }
});
