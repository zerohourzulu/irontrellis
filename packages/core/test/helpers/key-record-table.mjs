// MR-489 item 1 (Astra at 48a05d7a): ONE table of key records, valid and invalid, that the hook (hooks protect.ts custodyOf) and
// doctor (cli doctor.ts hookCustodyInventory, through core's loaders) must judge the same way. Each row names the file it is
// written to ("retired": an owner key file kept after a rotation; "next": the next-key file) and whether core's validation accepts it.
// LEAK carries a marker no user-visible message may contain whole (MR-489: never a private file's value in a message).
export const LEAK = "SECRET-MARKER-" + "x".repeat(120);
export function keyRecordTable(core) {
  const owner = core.generateKeyPair("ed25519", "owner:old"), next = core.generateKeyPair("ed25519", "owner:next");
  const ref = (version, signer, extra = {}) => ({ version, keyId: "owner:old", scheme: "ed25519", publicKey: owner.credential, signer, ...extra });
  const material = (version, pair, extra = {}) => ({ version, keyId: pair.keyId, scheme: "ed25519", credential: pair.credential, privateKey: pair.privateKey, ...extra });
  const R = "irontrellis-owner-key-ref/1", RN = "irontrellis-owner-next-key-ref/1", K = "irontrellis-owner-key/1", KN = "irontrellis-owner-next-key/1";
  return [
    { name: "retired owner key material", file: "retired", valid: true, record: material(K, owner) },
    { name: "retired ssh-agent reference with a socket", file: "retired", valid: true, record: ref(R, { kind: "ssh-agent", socket: "/run/custom/agent.sock" }) },
    // MR-491 (the Windows run at 9bb195ee): an absolute program path on THIS platform (a POSIX path is not absolute on Windows).
    { name: "retired command reference", file: "retired", valid: true, record: ref(R, { kind: "command", argv: [process.platform === "win32" ? "C:\\Tools\\sign-owner.exe" : "/usr/local/bin/sign-owner"] }) },
    { name: "retired vault-transit reference", file: "retired", valid: true, record: ref(R, { kind: "vault-transit", address: "https://vault.example:8200", key: "owner", keyVersion: 1 }) },
    { name: "next-key material in the next-key file", file: "next", valid: true, record: material(KN, next) },
    { name: "next-key reference in the next-key file", file: "next", valid: true, record: { ...ref(RN, { kind: "ssh-agent" }), keyId: "owner:next", publicKey: next.credential } },
    { name: "an unknown version (long)", file: "retired", valid: false, record: ref(LEAK, { kind: "ssh-agent" }) },
    { name: "a version that is not a string", file: "retired", valid: false, record: ref(7, { kind: "ssh-agent" }) },
    { name: "a next key's version in a retired owner key file", file: "retired", valid: false, record: ref(RN, { kind: "ssh-agent" }) },
    { name: "a reference with no scheme", file: "retired", valid: false, record: (({ scheme, ...r }) => r)(ref(R, { kind: "ssh-agent" })) },
    { name: "a reference with a scheme that is not ed25519 (long)", file: "retired", valid: false, record: ref(R, { kind: "ssh-agent" }, { scheme: LEAK }) },
    { name: "a reference with no publicKey", file: "retired", valid: false, record: (({ publicKey, ...r }) => r)(ref(R, { kind: "ssh-agent" })) },
    { name: "a reference whose publicKey is not a key (long)", file: "retired", valid: false, record: ref(R, { kind: "ssh-agent" }, { publicKey: LEAK }) },
    { name: "a reference with a field a reference does not allow (long name)", file: "retired", valid: false, record: ref(R, { kind: "ssh-agent" }, { [LEAK]: 1 }) },
    { name: "a reference whose keyId has a control character", file: "retired", valid: false, record: ref(R, { kind: "ssh-agent" }, { keyId: "owner" + String.fromCharCode(1) }) },
    { name: "a reference with no signer descriptor", file: "retired", valid: false, record: (({ signer, ...r }) => r)(ref(R, { kind: "ssh-agent" })) },
    { name: "a reference naming an unknown signer kind (long)", file: "retired", valid: false, record: ref(R, { kind: LEAK }) },
    { name: "a vault-transit reference with an address that is not a URL (long)", file: "retired", valid: false, record: ref(R, { kind: "vault-transit", address: LEAK, key: "owner", keyVersion: 1 }) },
    { name: "a command reference whose program is not an absolute path (long)", file: "retired", valid: false, record: ref(R, { kind: "command", argv: [LEAK] }) },
    { name: "key material whose keyId is not a string", file: "retired", valid: false, record: material(K, owner, { keyId: 5 }) },
    { name: "key material whose privateKey is not a key", file: "retired", valid: false, record: material(K, owner, { privateKey: LEAK }) },
  ];
}
/** The file a row is written to, for a history at `history`. */
export const rowFile = (history, row) => row.file === "next" ? history + ".owner-next-key.json" : history + ".owner-key.owner-old.retired.json";
