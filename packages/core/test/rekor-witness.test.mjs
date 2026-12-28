// Rekor part (e): C2SP cosignature/v1 witness cosignatures. The live production checkpoint Astra captured on 4 Nov 2026
// (H1-WITNESS-VERIFICATION-02) carries four third-party cosignatures; each must verify under the key its operator
// published, and a changed line, time or checkpoint must not.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const witness = await import("../src/rekor-witness.ts");
const CHECKPOINT = readFileSync(fileURLToPath(new URL("../../../conformance/sigstore-trust/production/checkpoint.txt", import.meta.url)), "utf8");

test("the pinned staging witnesses: each verifier key's ID checks; each cosigned the live production checkpoint", () => {
  const keys = witness.sigstoreStagingWitnessKeys();
  assert.deepEqual(keys.map((k) => k.name), ["krabbel.ct.ipng.ch", "witness.stagemole.eu", "staging.witness.transparency.goog/ring-any-bells", "witness.navigli.sunlight.geomys.org"]);
  const r = witness.verifyCosignatures(CHECKPOINT, keys);
  assert.deepEqual(r.invalid, []);
  assert.deepEqual(r.cosigned.map((c) => c.name).sort(), keys.map((k) => k.name).sort(), "all four (in the checkpoint's line order)");
  // Astra's record: every cosignature at 2026-11-04T02:48:32Z.
  for (const c of r.cosigned) assert.equal(new Date(c.timestamp * 1000).toISOString(), "2026-11-04T02:48:32.000Z", c.name);
  assert.ok(witness.SIGSTORE_STAGING_WITNESSES.every((w) => /staging/.test(w.classification)), "every one is staging or test by its operator's account");
});

test("a changed checkpoint, a changed time or a changed signature does not verify; other keys' lines are ignored", () => {
  const keys = witness.sigstoreStagingWitnessKeys();
  const lines = CHECKPOINT.split("\n");
  // The tree size changed: the log line no longer matters here; every cosignature fails.
  const changed = [lines[0], String(Number(lines[1]) + 1), ...lines.slice(2)].join("\n");
  const r1 = witness.verifyCosignatures(changed, keys);
  assert.equal(r1.cosigned.length, 0);
  assert.equal(r1.invalid.length, 4);
  // One cosignature's time changed (bytes 4..12 of its line).
  const krabbel = lines.findIndex((l) => l.startsWith("— krabbel.ct.ipng.ch "));
  const bytes = Buffer.from(lines[krabbel].split(" ")[2], "base64"); bytes[11] ^= 1;
  const timed = lines.map((l, i) => (i === krabbel ? `— krabbel.ct.ipng.ch ${bytes.toString("base64")}` : l)).join("\n");
  const r2 = witness.verifyCosignatures(timed, keys);
  assert.deepEqual(r2.cosigned.map((c) => c.name).includes("krabbel.ct.ipng.ch"), false);
  assert.equal(r2.invalid.length, 1);
  // With no witness configured, nothing is cosigned and nothing is invalid.
  assert.deepEqual(witness.verifyCosignatures(CHECKPOINT, []), { cosigned: [], invalid: [] });
});

test("a cosignature made here verifies under its own verifier key, and key IDs and key types are checked", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(12);
  const name = "witness.irontrellis.test";
  const keyBytes = Buffer.concat([Buffer.from([4]), raw]);
  const id = createHash("sha256").update(name).update(Buffer.from([0x0a])).update(keyBytes).digest().subarray(0, 4);
  const vkey = `${name}+${id.toString("hex")}+${keyBytes.toString("base64")}`;
  const key = witness.rekorWitnessKey(vkey);
  const text = "log.example\n5\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
  const time = Buffer.alloc(8); time.writeBigUInt64BE(1762224512n);
  const sig = sign(null, Buffer.concat([Buffer.from(`cosignature/v1\ntime 1762224512\n`), Buffer.from(text)]), privateKey);
  const note = `${text}\n— ${name} ${Buffer.concat([id, time, sig]).toString("base64")}\n`;
  assert.deepEqual(witness.verifyCosignatures(note, [key]).cosigned, [{ name, timestamp: 1762224512 }]);
  assert.throws(() => witness.rekorWitnessKey(`${name}+00000000+${keyBytes.toString("base64")}`), /ID 00000000 is not the one/);
  assert.throws(() => witness.rekorWitnessKey(`${name}+${id.toString("hex")}+${Buffer.concat([Buffer.from([1]), raw]).toString("base64")}`), /0x04/);
  assert.throws(() => witness.rekorWitnessKey("not a key"), /not a witness verifier key/);
});
