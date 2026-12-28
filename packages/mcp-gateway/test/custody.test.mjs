// Block 4 (owner-key custody): the gateway with an owner key held by a signer. The runtime writes (sessions, attempts)
// never touch the owner key; the operator's revoke signs through a key reference (here a command signer) and waits for
// its pin attestation; a signer that answers with a wrong signature writes nothing; a signer that signs the revocation and
// then fails its pin attestation leaves a recorded revocation, which the operator hears about (WRITTEN_UNATTESTED, exit 4).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { keyReference, keyReferenceText, loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor, verifyHistory } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { revokeAuthority } from "../dist/operations.js";
import { createGateway } from "../dist/gateway.js";
import { commandSignerScript } from "../../core/test/helpers/ssh-agent.mjs";
import { tracked } from "./support/tmp.mjs";

test("the gateway and its operator revoke with the owner key behind a command signer (a key reference): signed, attested, verified; a wrong signature writes nothing", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-gw-custody-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const f = await setup(join(root, "case"));
  const keyPath = ownerKeyPathFor(f.local.historyFile);
  const record = JSON.parse(readFileSync(keyPath, "utf8"));
  // The key material moves into the signing program's own file; the history keeps a reference.
  const refOf = (mode) => keyReference({ keyId: record.keyId, publicKey: record.credential, signer: { kind: "command", argv: [process.execPath, commandSignerScript(root, record.privateKey, mode)] } });
  writeFileSync(keyPath, keyReferenceText(refOf("ok")), { mode: 0o600 });
  const g = await createGateway({ ...f.config, local: f.local });
  t.after(() => g.close());
  assert.equal(g.why("create_incident_ticket").decision, "ALLOW");
  assert.equal((await g.run("create_incident_ticket", { title: "before" })).status, "RESPONSE_RETAINED", "runtime writes need no owner key");
  // A signer answering with another key's signature: SIGNER_FAILED, nothing written.
  writeFileSync(keyPath, keyReferenceText(refOf("wrong")), { mode: 0o600 });
  const before = readFileSync(f.local.historyFile);
  await assert.rejects(revokeAuthority({ historyFile: f.local.historyFile, authority: "write" }), (e) => e.code === "SIGNER_FAILED" && e.detail?.reason === "SIGNATURE_INVALID");
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  // The right signer: the revocation is signed through it and its pin attested before the call returns.
  writeFileSync(keyPath, keyReferenceText(refOf("ok")), { mode: 0o600 });
  const revoked = await revokeAuthority({ historyFile: f.local.historyFile, authority: "write" });
  assert.equal(revoked.status, "AUTHORITY_REVOKED");
  const events = openHistoryStore(f.local.historyFile).state().events;
  assert.equal(events.at(-1).data.controlAuthorization.keyId, record.keyId);
  const report = verifyHistory(f.local.historyFile);
  assert.equal(report.ok, true, report.failures.join("; "));
  assert.equal(report.pinnedAttestation, "VERIFIED", "the pin attests the revocation's head");
  assert.equal(g.why("create_incident_ticket").decision, "DENY");
});

// KNOWN-ISSUES 94: a signer that signs the revocation and then fails its pin attestation (a declined touch, a timeout). The
// revocation IS recorded, and a copy cut back to the last attested head would still verify (SECURITY.md §3), so the operator
// must not be told AUTHORITY_REVOKED: revokeAuthority throws WRITTEN_UNATTESTED (mayHaveCommitted), as the irontrellis CLI
// does, and irontrellis-mcp-ops exits 4 with that status. With the signer working again, a repeat writes nothing.
test("a revocation whose pin attestation fails after the write is WRITTEN_UNATTESTED (irontrellis-mcp-ops exits 4), never AUTHORITY_REVOKED", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-gw-unattested-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const f = await setup(join(root, "case"));
  const keyPath = ownerKeyPathFor(f.local.historyFile);
  const record = JSON.parse(readFileSync(keyPath, "utf8"));
  const decline = join(root, "decline-attestation"), prog = join(root, "declining-signer.mjs");
  writeFileSync(prog, `import { createPrivateKey, sign } from "node:crypto";
import { existsSync } from "node:fs";
const c = []; for await (const x of process.stdin) c.push(x); const r = JSON.parse(Buffer.concat(c));
if (r.purpose === "head-attestation" && existsSync(${JSON.stringify(decline)})) { process.stderr.write("declined"); process.exit(3); }
const k = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from("${record.privateKey.replace(/^0x/, "")}", "hex")]), format: "der", type: "pkcs8" });
process.stdout.write(JSON.stringify({ signature: sign(null, Buffer.from(r.message, "base64"), k).toString("base64") }));`);
  writeFileSync(keyPath, keyReferenceText(keyReference({ keyId: record.keyId, publicKey: record.credential, signer: { kind: "command", argv: [process.execPath, prog] } })), { mode: 0o600 });
  writeFileSync(decline, "");
  const count = () => openHistoryStore(f.local.historyFile).state().events.length;
  const before = count();
  await assert.rejects(revokeAuthority({ historyFile: f.local.historyFile, authority: "write" }),
    (e) => e.code === "WRITTEN_UNATTESTED" && e.mayHaveCommitted === true && /IS recorded/.test(e.detail) && /SIGNER_FAILED/.test(e.detail) && /irontrellis repin/.test(e.detail));
  const events = openHistoryStore(f.local.historyFile).state().events;
  assert.equal(events.length, before + 1, "the revocation is in the history");
  assert.equal(events.at(-1).type, "AUTHORITY_REVOKED");
  // The operator CLI: exit 4, and an answer on stdout that says the revocation is recorded.
  const cli = spawnSync(process.execPath, [fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url)), "revoke", "--history", f.local.historyFile, "--authority", "read"], { encoding: "utf8" });
  assert.equal(cli.status, 4, cli.stderr);
  const answer = JSON.parse(cli.stdout);
  assert.deepEqual([answer.status, answer.written, answer.authorityId], ["WRITTEN_UNATTESTED", true, "read"]);
  assert.match(answer.detail, /IS recorded/);
  assert.equal(count(), before + 2);
  // Asked again while the pin still trails the revocation: ALREADY_REVOKED, with the step that is still open.
  const trailing = await revokeAuthority({ historyFile: f.local.historyFile, authority: "read" });
  assert.equal(trailing.status, "ALREADY_REVOKED");
  assert.match(trailing.nextStep ?? "", /does not attest it yet.*Run irontrellis repin/);
  // The signer works again: both are already revoked, and nothing more is written.
  unlinkSync(decline);
  assert.equal(existsSync(decline), false);
  assert.equal((await revokeAuthority({ historyFile: f.local.historyFile, authority: "write" })).status, "ALREADY_REVOKED");
  assert.equal(count(), before + 2);
  // repin attests the head: no step is left.
  const store = openHistoryStore(f.local.historyFile, { signer: loadOwnerKeyFile(keyPath) });
  store.repin();
  await store.flush();
  store.close();
  const settled = await revokeAuthority({ historyFile: f.local.historyFile, authority: "read" });
  assert.deepEqual([settled.status, settled.nextStep], ["ALREADY_REVOKED", undefined]);
});
