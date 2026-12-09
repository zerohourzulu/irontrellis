/**
 * Rekor part (e): witness cosignatures on Rekor v2 checkpoints (C2SP tlog-cosignature `cosignature/v1`).
 *
 * A witness cosigns a checkpoint it has checked for consistency, adding a line `— <name> base64(keyID ‖ time ‖ sig)`
 * to the signed note: keyID = SHA-256(name ‖ "\n" ‖ 0x04 ‖ key)[:4], time is 8 bytes big-endian (seconds), and the
 * Ed25519 signature covers `cosignature/v1\ntime <time>\n` followed by the checkpoint text. The witness set is ours to
 * choose: Sigstore publishes none yet (no witness key, accepted set or threshold in its TUF repository), so a verifier
 * names the witnesses it trusts, and how many it requires (none by default until production witnesses exist).
 */
import { createHash, createPublicKey, verify as nodeVerify, type KeyObject } from "node:crypto";
import { EngineError } from "./errors.ts";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const COSIGNATURE_V1 = 0x04;

export type RekorWitnessKey = Readonly<{ name: string; keyId: Buffer; publicKey: KeyObject; verifierKey: string }>;

/** A witness from its C2SP verifier key `<name>+<keyID hex>+<base64(0x04 ‖ Ed25519 key)>`; the key ID is checked. */
export function rekorWitnessKey(verifierKey: string): RekorWitnessKey {
  const m = /^([^+\s]+)\+([0-9a-f]{8})\+([A-Za-z0-9+/=]+)$/.exec(verifierKey.trim());
  if (m === null) throw new EngineError("INVALID_INPUT", `not a witness verifier key (<name>+<keyID>+<key>): ${JSON.stringify(verifierKey).slice(0, 120)}`);
  const [, name, hash, encoded] = m as unknown as [string, string, string, string];
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.toString("base64") !== encoded || bytes.length !== 33 || bytes[0] !== COSIGNATURE_V1) {
    throw new EngineError("INVALID_INPUT", `${name}: a witness key is 0x04 (cosignature/v1) followed by a 32-byte Ed25519 key`);
  }
  const keyId = createHash("sha256").update(name, "utf8").update(Buffer.from([0x0a])).update(bytes).digest().subarray(0, 4);
  if (keyId.toString("hex") !== hash) throw new EngineError("INVALID_INPUT", `${name}: the verifier key's ID ${hash} is not the one its name and key give (${keyId.toString("hex")})`);
  const publicKey = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, bytes.subarray(1)]), format: "der", type: "spki" });
  return Object.freeze({ name, keyId, publicKey, verifierKey: verifierKey.trim() });
}

export type Cosignature = Readonly<{ name: string; timestamp: number }>;
/**
 * The cosignatures of `witnesses` that verify on a signed-note checkpoint, and the lines that name one of them but
 * do not verify. Lines from other keys (the log's, unknown witnesses') are ignored.
 */
export function verifyCosignatures(envelope: string, witnesses: readonly RekorWitnessKey[]): Readonly<{ cosigned: readonly Cosignature[]; invalid: readonly string[] }> {
  const cut = envelope.lastIndexOf("\n\n");
  if (!envelope.endsWith("\n") || cut < 0) throw new EngineError("INVALID_INPUT", "the checkpoint is not a signed note");
  const text = Buffer.from(envelope.slice(0, cut + 1), "utf8");
  const cosigned: Cosignature[] = [], invalid: string[] = [];
  for (const line of envelope.slice(cut + 2, -1).split("\n")) {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (m === null) continue;
    const bytes = Buffer.from(m[2]!, "base64");
    const witness = witnesses.find((w) => w.name === m[1] && bytes.length >= 4 && bytes.subarray(0, 4).equals(w.keyId));
    if (witness === undefined) continue;
    if (bytes.length !== 4 + 8 + 64 || bytes.toString("base64") !== m[2]) { invalid.push(`${witness.name}: the cosignature line is not keyID ‖ time ‖ Ed25519 signature`); continue; }
    const time = bytes.readBigUInt64BE(4);
    const message = Buffer.concat([Buffer.from(`cosignature/v1\ntime ${time}\n`, "utf8"), text]);
    let ok = false;
    try { ok = nodeVerify(null, message, witness.publicKey, bytes.subarray(12)); } catch { ok = false; }
    if (!ok) { invalid.push(`${witness.name}: the cosignature does not verify`); continue; }
    if (time > BigInt(Number.MAX_SAFE_INTEGER)) { invalid.push(`${witness.name}: the cosignature time is out of range`); continue; }
    if (!cosigned.some((c) => c.name === witness.name)) cosigned.push(Object.freeze({ name: witness.name, timestamp: Number(time) }));
  }
  return Object.freeze({ cosigned: Object.freeze(cosigned), invalid: Object.freeze(invalid) });
}

/**
 * The witnesses this release names for the public Sigstore Rekor v2 logs: four third-party witnesses whose
 * cosignatures were on the production checkpoint of 4 Nov 2026 02:48:39Z, each key taken from its operator's own
 * published source and verified (Astra's H1-WITNESS-VERIFICATION-02). Every one is a staging or test witness by its
 * operator's own account; production witnesses do not exist yet (transparency.dev's witness-network table: "Not
 * available yet"). They are therefore reported, never required: the default threshold is zero.
 */
export const SIGSTORE_STAGING_WITNESSES: readonly Readonly<{ verifierKey: string; operator: string; classification: string; source: string }>[] = Object.freeze([
  { verifierKey: "krabbel.ct.ipng.ch+4b10dbd8+BO4sLOtnhktlqMCejDx9C5LDd+/xZxbmBb6BP9ZD2Def", operator: "IPng Networks GmbH", classification: "staging", source: "https://ipng.ch/assets/ct/krabbel-ed25519.pub.vkey" },
  { verifierKey: "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv", operator: "Mullvad VPN AB", classification: "test/staging", source: "https://witness.stagemole.eu/about" },
  { verifierKey: "staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL", operator: "TrustFabric at Google", classification: "staging", source: "https://transparency.dev/witnesses" },
  { verifierKey: "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G", operator: "Geomys", classification: "staging", source: "https://navigli.sunlight.geomys.org/" },
].map((w) => Object.freeze(w)));
export const sigstoreStagingWitnessKeys = (): readonly RekorWitnessKey[] => Object.freeze(SIGSTORE_STAGING_WITNESSES.map((w) => rekorWitnessKey(w.verifierKey)));
