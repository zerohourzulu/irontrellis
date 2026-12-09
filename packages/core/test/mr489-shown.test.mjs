// MR-489 item 1, the sweep (Astra at 48a05d7a): a refusal built from a private file's content (a key file, a key reference: its
// version, scheme, publicKey, field names, signer kind, a command signer's argv, a Vault address) never shows the value whole and
// never through JSON.stringify: only a printable string of at most 40 characters is shown (core shownValue). Red at 48a05d7a:
// each message carried the whole value.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const reference = await import("../src/custody/reference.ts");
const signer = await import("../src/signer.ts");
const { generateKeyPair } = await import("../src/crypto/suites.ts");
const LEAK = "SECRET-MARKER-" + "x".repeat(120);
const good = () => ({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: generateKeyPair("ed25519", "x").credential, signer: { kind: "ssh-agent" } });
const messageOf = (fn) => { try { fn(); } catch (e) { return String(e?.message ?? e); } return "(no refusal)"; };

const CASES = [
  ["an unknown version", (r) => ({ ...r, version: LEAK })],
  ["a scheme that is not ed25519", (r) => ({ ...r, scheme: LEAK })],
  ["a publicKey that is not a key", (r) => ({ ...r, publicKey: LEAK })],
  ["a field a reference does not allow", (r) => ({ ...r, [LEAK]: 1 })],
  ["an unknown signer kind", (r) => ({ ...r, signer: { kind: LEAK } })],
  ["a command signer's program that is not absolute", (r) => ({ ...r, signer: { kind: "command", argv: [LEAK] } })],
  ["a command signer's relative file argument", (r) => ({ ...r, signer: { kind: "command", argv: ["/usr/bin/signer", "./" + LEAK + ".key"] } })],
  ["a Vault address that is not a URL", (r) => ({ ...r, signer: { kind: "vault-transit", address: "https://" + LEAK + " x", key: "owner", keyVersion: 1 } })],
  ["an ssh-agent signer field it does not allow", (r) => ({ ...r, signer: { kind: "ssh-agent", [LEAK]: 1 } })],
];
for (const [what, bad] of CASES) {
  test(`MR-489 item 1 sweep: parseKeyReference, ${what}: refused, and the private file's value is not shown whole`, () => {
    const m = messageOf(() => reference.parseKeyReference(bad(good()), "the reference"));
    assert.notEqual(m, "(no refusal)");
    assert.ok(!m.includes(LEAK), "48a05d7a showed it: " + m.slice(0, 200));
    assert.ok(!m.includes("SECRET-MARKER-xxxxxxxxxxxxxxxxxxxxxxxxxxx"), "not even its first characters: " + m.slice(0, 200));
  });
}

test("MR-489 item 1 sweep: readKeyReferenceFile, an unknown version: refused, and the value is not shown whole", (t) => {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr489-shown-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const p = join(dir, "ref.json");
  fs.writeFileSync(p, JSON.stringify({ ...good(), version: LEAK }) + "\n", { mode: 0o600 });
  const m = messageOf(() => signer.readKeyReferenceFile(p));
  assert.match(m, /is not a key reference \(an unknown version\)/, m.slice(0, 300));
  assert.ok(!m.includes(LEAK));
});

test("MR-489 item 1 sweep controls, MR-491: a short printable unknown version is not shown either (a length cap is not confidentiality); a good reference passes", async () => {
  const { shownValue } = await import("../src/custody/shown.ts");
  assert.equal(shownValue("irontrellis-owner-key-ref/9"), '"irontrellis-owner-key-ref/9"');
  assert.equal(shownValue("x".repeat(41)), "(a string of 41 characters, not shown)");
  assert.equal(shownValue(7), "(a number, not shown)");
  assert.equal(shownValue(["a"]), "(a list, not shown)");
  assert.equal(shownValue("tab" + String.fromCharCode(9)), "(a string of 4 characters, not shown)");
  assert.match(messageOf(() => reference.parseKeyReference({ ...good(), version: "irontrellis-owner-key-ref/9" }, "the reference")), /an unknown version/);
  assert.equal(messageOf(() => reference.parseKeyReference(good(), "the reference")), "(no refusal)");
});
