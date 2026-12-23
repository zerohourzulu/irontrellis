// MR-488 item 1 (Astra at 4a5722c1): a key file beside the history that decodes as JSON but is not a validated raw key or a signer
// reference whose descriptor its backend accepts (an unknown version, malformed key material, a missing, unknown or unusable signer
// descriptor) fell through as "nothing declared": its custom paths were never derived, and the inventory looked complete. Now each
// record is classified, and an invalid one leaves the inventory INCOMPLETE (UNCHECKABLE_INPUT, named). Red at 4a5722c1.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();
const setup = await import("../dist/setup.js");
const { protection, custodyOf } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const core = await import("@ramex-labs/irontrellis");

async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr488-classify-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  return { root, dir, config: result.config, env: { HOME: home, IRONTRELLIS_HOME: join(root, "state"), PATH: process.env.PATH } };
}
const retired = (p, record) => fs.writeFileSync(p.config.history + ".owner-key.old.retired.json", JSON.stringify(record) + "\n", { mode: 0o600 });
const write = (p) => protection(p.config, "Write", { file_path: join(p.dir, "notes.txt"), content: "x" }, p.dir, p.env);

// MR-489 item 1: each row an otherwise VALID reference (scheme, publicKey) with ONE defect, named by field and reason in core's words.
const KEY = core.generateKeyPair("ed25519", "owner:old").credential;
const R = (extra) => ({ version: "irontrellis-owner-key-ref/1", keyId: "owner:old", scheme: "ed25519", publicKey: KEY, ...extra });
const INVALID = [
  ["an unknown version", R({ version: "irontrellis-owner-key-ref/9", signer: { kind: "ssh-agent", socket: "/run/custom/agent.sock" } }), /an unknown version/],
  ["a reference with no signer descriptor", R({}), /signer must be a record with a kind/],
  ["a reference naming an unknown signer kind", R({ signer: { kind: "kms-unknown", keyArn: "x" } }), /names a signer kind this installation does not know/],
  ["a reference whose signer descriptor is unusable (vault-transit without an address)", R({ signer: { kind: "vault-transit", key: "owner" } }), /vault-transit signer: address must be the Vault URL/],
  ["malformed key material", { version: "irontrellis-owner-key/1", keyId: 5, privateKey: "0x00" }, /its keyId is not a string/],
];
for (const [what, record, why] of INVALID) {
  test(`MR-488 item 1: ${what} beside the history leaves the inventory INCOMPLETE; a dependent call is UNCHECKABLE_INPUT, named`, async (t) => {
    const p = await project(t);
    retired(p, record);
    const c = custodyOf(p.config, p.env);
    assert.match(c.incomplete ?? "", why, "incomplete, named (4a5722c1: " + String(c.incomplete) + ")");
    const verdict = write(p);
    assert.equal(verdict?.code, "UNCHECKABLE_INPUT", JSON.stringify(verdict));
    assert.match(verdict.reason, /the owner key inventory is incomplete \(the owner key file .*history\.jsonl\.owner-key\.old\.retired\.json is not a valid key or key reference/);
  });
}

test("MR-488 item 1 controls: a valid ssh-agent reference's custom socket is derived and protected; the init's own key material is valid; an ordinary write is not UNCHECKABLE", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = await project(t);
  assert.equal(custodyOf(p.config, p.env).incomplete, undefined, "the init's own owner key file (key material) is valid");
  const socket = join(p.root, "custom", "agent.sock");
  // MR-489 item 1: a VALID reference by core's authoritative validation (scheme and publicKey included; the batch-10 record omitted them).
  retired(p, { version: "irontrellis-owner-key-ref/1", keyId: "owner:old", scheme: "ed25519", publicKey: core.generateKeyPair("ed25519", "owner:old").credential, signer: { kind: "ssh-agent", socket } });
  const c = custodyOf(p.config, p.env);
  assert.equal(c.incomplete, undefined);
  assert.ok(c.paths.includes(socket), "the custom socket is derived");
  assert.equal(protection(p.config, "Write", { file_path: socket, content: "x" }, p.dir, p.env)?.code, "PROTECTED_PATH");
  assert.notEqual(write(p)?.code, "UNCHECKABLE_INPUT");
});
