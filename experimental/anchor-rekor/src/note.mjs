// C2SP signed-note, tlog-checkpoint and tlog-cosignature/v1, Ed25519 only (the key type of the local Rekor v2 log here and
// of the C2SP witness ecosystem). ECDSA log keys are not handled by this prototype.
import { createHash, createPublicKey, sign as nodeSign, verify } from "node:crypto";

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();

export const ed25519Raw = (spkiOrRaw) => {
  const b = Buffer.from(spkiOrRaw);
  if (b.length === 32) return b;
  if (b.length === 44 && b.subarray(0, 12).equals(SPKI_ED25519)) return b.subarray(12);
  throw new TypeError("not an Ed25519 public key (raw 32 bytes or SPKI)");
};
const ed25519Key = (raw) => createPublicKey({ key: Buffer.concat([SPKI_ED25519, ed25519Raw(raw)]), format: "der", type: "spki" });

/** C2SP signed-note key ID: SHA-256(name ‖ 0x0A ‖ type ‖ key); the note line carries the first 4 bytes. 0x01 Ed25519, 0x04 cosignature/v1. */
export const noteKeyId = (name, type, raw) => sha256(Buffer.from(name, "utf8"), Buffer.from([0x0a, type]), ed25519Raw(raw));

/** Splits a signed note into its text (ending in "\n") and signature lines `{name, keyHash, sig}`. Throws on malformed input. */
export function parseNote(envelope) {
  if (typeof envelope !== "string") throw new TypeError("note must be a string");
  const cut = envelope.lastIndexOf("\n\n");
  if (cut < 0 || !envelope.endsWith("\n")) throw new SyntaxError("note: no signature block");
  const text = envelope.slice(0, cut + 1);
  const signatures = envelope.slice(cut + 2, -1).split("\n").map((line) => {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (m === null) throw new SyntaxError("note: malformed signature line");
    const bytes = Buffer.from(m[2], "base64");
    if (bytes.length < 5) throw new SyntaxError("note: short signature");
    return Object.freeze({ name: m[1], keyHash: bytes.subarray(0, 4), sig: bytes.subarray(4) });
  });
  if (signatures.length === 0) throw new SyntaxError("note: no signature lines");
  return Object.freeze({ text, signatures });
}

/** C2SP tlog-checkpoint body: origin, decimal size, base64 root, optional extension lines. */
export function parseCheckpointText(text) {
  const lines = text.split("\n");
  lines.pop(); // text ends with "\n"
  if (lines.length < 3) throw new SyntaxError("checkpoint: fewer than three lines");
  const [origin, sizeText, rootText] = lines;
  if (origin === "" || !/^(0|[1-9][0-9]*)$/.test(sizeText)) throw new SyntaxError("checkpoint: bad origin or size");
  const size = Number(sizeText);
  const rootHash = Buffer.from(rootText, "base64");
  if (!Number.isSafeInteger(size) || rootHash.length !== 32 || rootHash.toString("base64") !== rootText) throw new SyntaxError("checkpoint: bad size or root");
  return Object.freeze({ origin, size, rootHash, extensions: Object.freeze(lines.slice(3)) });
}

/**
 * Verifies a checkpoint note against the pinned log (origin and Ed25519 key) and, optionally, pinned witnesses.
 * Returns `{origin, size, rootHash, text, cosignatures: [{name, time}]}`; throws when the log signature is absent or bad.
 * A witness line whose name or key hash is not pinned is ignored; a pinned witness line that fails verification throws.
 */
export function verifyCheckpoint(envelope, log, witnesses = []) {
  const { text, signatures } = parseNote(envelope);
  const body = parseCheckpointText(text);
  if (body.origin !== log.origin) throw new Error(`checkpoint origin ${JSON.stringify(body.origin)} is not the pinned ${JSON.stringify(log.origin)}`);
  const logHash = noteKeyId(log.origin, 0x01, log.publicKey).subarray(0, 4);
  const logLines = signatures.filter((s) => s.name === log.origin && s.keyHash.equals(logHash));
  if (logLines.length === 0) throw new Error("checkpoint carries no signature by the pinned log key");
  if (!logLines.every((s) => s.sig.length === 64 && verify(null, Buffer.from(text), ed25519Key(log.publicKey), s.sig))) throw new Error("checkpoint log signature does not verify");
  const cosignatures = [];
  for (const w of witnesses) {
    const hash = noteKeyId(w.name, 0x04, w.publicKey).subarray(0, 4);
    for (const s of signatures.filter((x) => x.name === w.name && x.keyHash.equals(hash))) {
      if (s.sig.length !== 72) throw new Error(`witness ${w.name}: cosignature/v1 must be 72 bytes`);
      const time = s.sig.readBigUInt64BE(0);
      const message = Buffer.from(`cosignature/v1\ntime ${time}\n${text}`);
      if (!verify(null, message, ed25519Key(w.publicKey), s.sig.subarray(8))) throw new Error(`witness ${w.name}: cosignature does not verify`);
      cosignatures.push(Object.freeze({ name: w.name, time: Number(time) }));
    }
  }
  return Object.freeze({ ...body, text, cosignatures: Object.freeze(cosignatures) });
}

/** Adds a cosignature/v1 line (test and witness-simulation helper; `privateKey` an Ed25519 KeyObject). */
export function cosign(envelope, name, privateKey, timeSeconds) {
  const { text } = parseNote(envelope);
  const pub = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const t = Buffer.alloc(8); t.writeBigUInt64BE(BigInt(timeSeconds));
  const sig = nodeSign(null, Buffer.from(`cosignature/v1\ntime ${timeSeconds}\n${text}`), privateKey);
  const line = `— ${name} ${Buffer.concat([noteKeyId(name, 0x04, pub).subarray(0, 4), t, sig]).toString("base64")}\n`;
  return envelope + line;
}
