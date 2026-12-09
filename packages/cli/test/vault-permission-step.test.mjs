// MR-402 (2): when Vault refuses the signer's token (vault-transit SIGNER_FAILED, reason PERMISSION_DENIED, HTTP 403), the next step
// names the token's sources and the Transit sign path its policy must allow, not "key file, ssh-agent or signing command".
// Runs without Vault (the refusal is built as vault-transit builds it); the Docker run D covers the real 403 (custody-vault).
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { runBounded } from "./support/bounded-child.mjs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";
import { EngineError } from "@ramex-labs/irontrellis";

const { writeCliError } = await import("../dist/error-output.js");
const { style } = await import("../dist/output.js");
const render = (error, json) => {
  let stdout = "", stderr = "";
  writeCliError(error, { argv: ["grant"], style: style({ isTTY: false, env: {} }, false), json, io: { stdout: (t) => { stdout += t; }, stderr: (t) => { stderr += t; } }, commandName: (a) => a[0] });
  return json ? JSON.parse(stdout).error : stderr;
};
const denied = new EngineError("SIGNER_FAILED", "Vault at https://vault.example:8200 refused to sign with Transit key transit/cli-next at https://vault.example:8200: permission denied (1 error occurred: * permission denied); the token is revoked, expired, or its policy lacks this path; nothing was signed",
  { signer: "vault-transit", reason: "PERMISSION_DENIED", status: 403, address: "https://vault.example:8200", mount: "transit", key: "cli-next" });
test("MR-402: Vault's PERMISSION_DENIED has its own next step: the token's sources and the sign path its policy must allow", () => {
  for (const json of [true, false]) {
    const out = render(denied, json), next = json ? out.nextStep : out;
    assert.match(next, /Vault \(the server the key reference names\) refused the signer's token/, String(json));
    assert.doesNotMatch(next, /vault\.example|cli-next|transit\//, "MR-491: the step names no value from the reference, even when the context carries them: " + String(json));
    assert.match(next, /tokenFile, else the VAULT_TOKEN environment variable, else ~\/\.vault-token/, String(json));
    assert.match(next, /"update" on <mount>\/sign\/<key>/, String(json));
    assert.doesNotMatch(next, /ssh-agent/, String(json));
  }
  const j = render(denied, true);
  assert.equal(j.code, "SIGNER_FAILED"); assert.equal(j.context.reason, "PERMISSION_DENIED"); assert.equal(j.context.status, 403);
});
test("MR-402 contrast: any other signer failure keeps the general next step", () => {
  for (const ctx of [{ signer: "vault-transit", reason: "UNREACHABLE", address: "https://vault.example:8200" }, { reason: "PERMISSION_DENIED", status: 403, address: "https://vault.example:8200" }, { reason: "PERMISSION_DENIED" }, undefined]) {
    const j = render(new EngineError("SIGNER_FAILED", "x", ctx), true);
    assert.match(j.nextStep, /key file, ssh-agent or signing command/, JSON.stringify(ctx));
  }
});

// MR-421 (Astra P-23 re-audit at 20390065, item 3): the refused call is the closed context.operation. A refused key read names
// "read" on <mount>/keys/<key>; a refused sign names "update" on <mount>/sign/<key>; without a known operation, both.
const deniedOn = (operation) => new EngineError("SIGNER_FAILED", "Vault refused: permission denied; nothing was signed",
  { signer: "vault-transit", reason: "PERMISSION_DENIED", status: 403, address: "https://vault.example:8200", mount: "transit", key: "cli-next", ...(operation === undefined ? {} : { operation }) });
test("MR-421 item 3: a refused key read names \"read\" on the keys path; a refused sign names \"update\" on the sign path", () => {
  for (const json of [true, false]) {
    const read = json ? render(deniedOn("read-key"), true).nextStep : render(deniedOn("read-key"), false);
    assert.match(read, /policy must allow "read" on <mount>\/keys\/<key> \(reading the key's metadata was refused\), for this signer's mount and key/, String(json));
    assert.doesNotMatch(read, /"update"|\/sign\//, String(json));
    const sign = json ? render(deniedOn("sign"), true).nextStep : render(deniedOn("sign"), false);
    assert.match(sign, /policy must allow "update" on <mount>\/sign\/<key> \(signing was refused\), for this signer's mount and key/, String(json));
    assert.doesNotMatch(sign, /"read"|\/keys\//, String(json));
  }
  for (const operation of [undefined, "delete", 7]) {
    const step = render(deniedOn(operation), true).nextStep;
    assert.match(step, /"read" on <mount>\/keys\/<key> and "update" on <mount>\/sign\/<key>/, String(operation));
    assert.doesNotMatch(step, /vault\.example|cli-next/, String(operation));
  }
  const j = render(deniedOn("read-key"), true);
  assert.equal(j.code, "SIGNER_FAILED"); assert.equal(j.context.reason, "PERMISSION_DENIED"); assert.equal(j.context.operation, "read-key");
});

// Both routes through the irontrellis command (signer test, inline vault-transit reference) against a loopback stand-in for Vault.
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const { publicKey: standInKey } = generateKeyPairSync("ed25519");
const STAND_IN_PUBLIC = Buffer.from(standInKey.export({ format: "jwk" }).x, "base64url");
async function vaultStandIn(t, refuse) {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    req.resume();
    req.on("end", () => {
      if (req.method === "GET" && req.url === "/v1/transit/keys/cli-owner" && refuse === "sign") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: { name: "cli-owner", type: "ed25519", derived: false, latest_version: 1, min_encryption_version: 0, keys: { "1": { public_key: STAND_IN_PUBLIC.toString("base64") } } } }));
        return;
      }
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ errors: ["1 error occurred:\n\t* permission denied\n\n"] }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }));
  return { address: `http://127.0.0.1:${server.address().port}`, requests };
}
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const signerTest = (address) => runBounded(process.execPath, [BIN, "signer", "test", "--signer", "vault-transit", "--vault-addr", address, "--vault-key", "cli-owner", "--vault-key-version", "1",
    "--public-key", `0x${STAND_IN_PUBLIC.toString("hex")}`, "--json"], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: "", VAULT_ADDR: "", VAULT_TOKEN: "s.stand-in-token" } })
  .then(({ code, stdout, stderr }) => { let value; try { value = JSON.parse(stdout); } catch { value = undefined; } return { code, stdout, stderr, value }; });
for (const [route, operation, allow, not] of [["the key read", "read-key", /"read" on <mount>\/keys\/<key>/, /"update"/], ["the sign call", "sign", /"update" on <mount>\/sign\/<key>/, /"read" on/]]) {
  test(`MR-421 item 3 through the CLI: Vault refusing ${route} (HTTP 403) gives SIGNER_FAILED/PERMISSION_DENIED, operation ${operation}, and its own next step`, async (t) => {
    const vault = await vaultStandIn(t, operation);
    const r = await signerTest(vault.address);
    assert.equal(r.code, 1, r.stdout + r.stderr);
    const e = r.value?.error;
    assert.equal(e?.code, "SIGNER_FAILED", r.stdout + r.stderr);
    assert.equal(e.context.reason, "PERMISSION_DENIED"); assert.equal(e.context.status, 403);
    assert.equal(e.context.operation, operation);
    assert.match(e.nextStep, allow);
    assert.doesNotMatch(e.nextStep, not);
    assert.equal(vault.requests.some((q) => q.startsWith("POST ")), operation === "sign", "a sign request only when the key read was allowed");
  });
}
