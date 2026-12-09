// KNOWN-ISSUES 84: under an owner policy that needs two owner signatures to admit a session but one to fence (here
// {threshold: 1, byType: {RUNTIME_SESSION_ADMITTED: 2}}), SessionStart fenced the previous session and then failed to admit
// the new one, so the agent was left fenced with no session. The hook now checks the admission before it fences: the
// refusal is the same CONTROL_AUTHORIZATION_INVALID {required, present}, and nothing is written.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authorizeControlEvent, createLocalDomain, createLocalOwner, generateKeyPair, loadOwnerKeyFile, ownerKeyPathFor, OWNER_KEY_VERSION } from "@ramex-labs/irontrellis";
import { admitSession, openOwner, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

test("KNOWN-ISSUES 84: when admitting needs two owner signatures and fencing one, SessionStart refuses before it fences", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-ki84-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let clock = 1_000_000, n = 0;
  const now = () => (clock += 1);
  const history = join(dir, "history.jsonl"), domain = createLocalDomain();
  const second = generateKeyPair("ed25519", "owner:2");
  const owner = await createLocalOwner({
    historyFile: history, domain, owner: "ops", controller: "operator", now, ids: () => `e:${(n += 1)}`, witness: false,
    coOwnerKeys: [{ keyId: second.keyId, scheme: "ed25519", credential: second.credential }],
    ownerPolicy: { threshold: 1, byType: { RUNTIME_SESSION_ADMITTED: 2 } },
  });
  await owner.createAgent({ id: "bot" });
  await owner.createRole({ id: "worker" });
  await owner.appoint({ agent: "bot", role: "worker", tenure: "t:1", number: 1 });
  // A session admitted earlier with both owner signatures. Its host session is gone (the hook holds no key for it), so the
  // next SessionStart fences it: one signature suffices for CONTROL_EPOCH_ADVANCED under this policy.
  const runtimeKey = generateKeyPair("ed25519", "key:old");
  const prepared = await owner.prepareControlEvent({ type: "RUNTIME_SESSION_ADMITTED", data: {
    sessionId: "session:old", agentId: "bot", controllerId: "operator", controlEpoch: 1, credentialKeyId: "key:old",
    credentialScheme: "ed25519", credentialPublicKey: runtimeKey.credential, expiresAt: clock + 86_400_000 } });
  const secondFile = join(dir, "second.owner-key.json");
  writeFileSync(secondFile, JSON.stringify({ version: OWNER_KEY_VERSION, ...second }), { mode: 0o600 });
  const signers = [loadOwnerKeyFile(ownerKeyPathFor(history)), loadOwnerKeyFile(secondFile)];
  await owner.submitControlEvent(prepared, await Promise.all(signers.map((s) => authorizeControlEvent(s, prepared))));
  const before = owner.exportHistory().length;
  owner.close();

  const config = validateConfig({
    history, owner: "ops", controller: "operator", domain, agentId: "bot", roleId: "worker", protocol: "claude-code", sessionTtlMs: 86_400_000,
    decisions: { onAllow: "allow", onReadOnly: "defer" }, policy: { sideEffecting: [], readOnly: ["Read"], unmapped: "ask" },
  }, join(dir, "irontrellis-hook.json"));
  const handle = openOwner(config, now);
  t.after(() => handle.close());
  await assert.rejects(admitSession(handle, config, "host-new", clock),
    (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail?.required === 2 && e.detail?.present === 1);
  const after = handle.exportHistory();
  assert.equal(after.length, before, "nothing is written: the previous session is not fenced");
  assert.equal(after.filter((e) => e.type === "CONTROL_EPOCH_ADVANCED").length, 0);
});
