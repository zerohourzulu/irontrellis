// MR-421 (Astra P-23 re-audit at 20390065, item 3; the Coordinator's ruling): a Vault 403 carries which call was refused, as the
// closed detail.operation: "read-key" (GET <mount>/keys/<key>, Vault's "read") or "sign" (POST <mount>/sign/<key>, "update"), so
// the CLI's next step names the capability the token's policy lacks. The code and reason stay SIGNER_FAILED / PERMISSION_DENIED.
// Runs against a loopback stand-in for Vault (plain http is allowed to loopback); the Docker run covers the real server.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

// The custody index first (the backend registry and vault-transit import each other), then the backend itself.
await import("../src/custody/index.ts");
const { VAULT_TRANSIT_BACKEND, readVaultKey } = await import("../src/custody/vault-transit.ts");

const { publicKey } = generateKeyPairSync("ed25519");
const RAW_PUBLIC = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
const KEY = { keyId: "owner:1", publicKey: `0x${RAW_PUBLIC.toString("hex")}` };
const DENIED = JSON.stringify({ errors: ["1 error occurred:\n\t* permission denied\n\n"] });

/** A stand-in Vault: the key read is refused (route "read-key") or answered, and the sign call is refused. */
async function standIn(t, refuse) {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    req.resume();
    req.on("end", () => {
      const keyRead = req.method === "GET" && req.url === "/v1/transit/keys/owner-key";
      if (keyRead && refuse === "sign") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: { name: "owner-key", type: "ed25519", derived: false, latest_version: 1, min_encryption_version: 0, keys: { "1": { public_key: RAW_PUBLIC.toString("base64") } } } }));
        return;
      }
      res.writeHead(403, { "content-type": "application/json" });
      res.end(DENIED);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }));
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-vop-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const tokenFile = join(dir, "token");
  writeFileSync(tokenFile, "s.stand-in-token\n", { mode: 0o600 });
  const spec = { kind: "vault-transit", address: `http://127.0.0.1:${server.address().port}`, mount: "transit", key: "owner-key", keyVersion: 1, tokenFile };
  return { spec, requests };
}
const denied = (operation) => (e) => {
  assert.equal(e.code, "SIGNER_FAILED", String(e.stack ?? e));
  assert.equal(e.detail?.reason, "PERMISSION_DENIED");
  assert.equal(e.detail?.status, 403);
  assert.equal(e.detail?.operation, operation, "the refused call is named: " + JSON.stringify(e.detail));
  // MR-491 (batch 12; was: detail.mount "transit" and detail.key "owner-key"): no value from the key reference is carried, in the
  // detail or the message; the CLI's next step names <mount>/keys/<key> without values (cli vault-permission-step).
  assert.equal(e.detail?.mount, undefined); assert.equal(e.detail?.key, undefined);
  // (detail.signer is the kind "vault-transit", not a value from the reference.)
  for (const v of Object.values(e.detail ?? {})) assert.ok(v !== "transit" && v !== "owner-key", "no detail value is the mount or the key: " + JSON.stringify(e.detail));
  assert.ok(!e.message.includes("owner-key") && !/transit\//.test(e.message), "the message names neither the key nor the mount path: " + e.message);
  return true;
};

test("MR-421 item 3: a 403 on the key read is SIGNER_FAILED/PERMISSION_DENIED with operation read-key (signing and readVaultKey)", async (t) => {
  const { spec, requests } = await standIn(t, "read-key");
  await assert.rejects(VAULT_TRANSIT_BACKEND.sign(VAULT_TRANSIT_BACKEND.parse(spec), KEY, new Uint8Array(32)), denied("read-key"));
  assert.deepEqual(requests, ["GET /v1/transit/keys/owner-key"], "refused at the key read: no sign request was made");
  await assert.rejects(readVaultKey(spec), denied("read-key"));
});

test("MR-421 item 3: a 403 on the sign call (the key read allowed) is SIGNER_FAILED/PERMISSION_DENIED with operation sign", async (t) => {
  const { spec, requests } = await standIn(t, "sign");
  await assert.rejects(VAULT_TRANSIT_BACKEND.sign(VAULT_TRANSIT_BACKEND.parse(spec), KEY, new Uint8Array(32)), denied("sign"));
  assert.deepEqual(requests, ["GET /v1/transit/keys/owner-key", "POST /v1/transit/sign/owner-key"]);
});
