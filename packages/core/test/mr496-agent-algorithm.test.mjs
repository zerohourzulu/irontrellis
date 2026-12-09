// MR-496 (Astra at 7717a8f0; batch 14): the ssh-agent's sign answer names its signature algorithm, which is text the signer wrote.
// An ordinary refusal keeps SIGNER_FAILED/MALFORMED with a FIXED description; only the owner-run diagnostic (signer test asks with
// SignContext.ownerDiagnostic) shows the name. A harmless MARKER is planted as the algorithm a fake agent answers with. Red at
// 7717a8f0 for the named reason: the marker in the ordinary message ("signature type <marker>, not ssh-ed25519").
import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { fakeKey, scratchDir, startFakeAgent } from "./helpers/ssh-agent.mjs";
const custody = await import("../src/custody/index.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");

const MARK = "qx7algom";
const HASH = "0x" + "ab".repeat(32);
const key = fakeKey(generateKeyPair, "owner:1");
async function signWith(dir, socket, context) {
  const s = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: key.pair.credential, signer: { kind: "ssh-agent", socket } }), join(dir, "h.jsonl.owner-key.json"));
  try { await s.signHash(HASH, context); } catch (error) { return error; }
  return undefined;
}

test("MR-496: an ssh-agent answer with another algorithm: an ordinary refusal is MALFORMED with a fixed description; neither the message nor the serialized error holds the algorithm the agent named", async (t) => {
  const dir = scratchDir(t);
  const agent = await startFakeAgent(t, dir, { keys: [key], signatureType: "rsa-" + MARK });
  const e = await signWith(dir, agent.socket);
  assert.ok(e !== undefined, "the answer is refused");
  assert.equal(e.detail?.reason, "MALFORMED", JSON.stringify(e.detail));
  const text = String(e.message) + "\n" + JSON.stringify(e) + "\n" + JSON.stringify(e.detail ?? null);
  assert.ok(!text.includes(MARK), "the algorithm the agent named is shown: " + text.slice(0, 600));
  assert.match(String(e.message), /answered with a signature of an unexpected algorithm/, "the fixed description");
});

test("MR-496: the owner-run diagnostic (ownerDiagnostic) shows the algorithm the agent named, bounded and quoted", async (t) => {
  const dir = scratchDir(t);
  const agent = await startFakeAgent(t, dir, { keys: [key], signatureType: "rsa-" + MARK });
  const e = await signWith(dir, agent.socket, { purpose: "signer-test", ownerDiagnostic: true });
  assert.ok(e !== undefined, "the answer is refused");
  assert.equal(e.detail?.reason, "MALFORMED");
  assert.ok(String(e.message).includes(MARK), "the owner diagnostic shows the name: " + String(e.message).slice(0, 400));
});

test("MR-496 control: a well-formed ssh-ed25519 answer signs (the fake agent, its default algorithm)", async (t) => {
  const dir = scratchDir(t);
  const agent = await startFakeAgent(t, dir, { keys: [key] });
  assert.equal(await signWith(dir, agent.socket), undefined);
});
