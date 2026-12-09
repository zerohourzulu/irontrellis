/**
 * f22 step 6 (STEP45-NOTES §6.9, MR-193): the rows of the input refusals that once wrapped a Core or runtime parser's own
 * message ("--witness: <Core's sentence>"). The parser's message never leaves (LAYER-DESIGN-02 §5): the refusal names the
 * flag, this row's sentence and the parser's closed cause (its own code or errno, else its class name), and carries the
 * row's reason as its subreason (text: "error: USAGE [<REASON>] — …"; --json: error.context.reason).
 */
import { UsageError } from "./args.ts";
import { causeToken } from "./refusal-text.ts";

export const INPUT_ROWS = Object.freeze({
  PUBLIC_KEY_INVALID: "not a valid public key (an Ed25519 key as 0x + 64 hexadecimal characters, or an OpenSSH ssh-ed25519 line)",
  SIGNER_COMMAND_INVALID: "not a JSON array of strings",
  VAULT_SIGNER_UNAVAILABLE: "the Vault key could not be read (check --vault-addr, --vault-key, the token file and the CA file)",
  KEY_REFERENCE_INVALID: "the signer flags do not make a valid key reference",
  LOG_KEY_UNREADABLE: "the file cannot be read",
  LOG_KEY_INVALID: "not a Rekor log key this command can use: a PEM public key or a base64 key also needs the log's checkpoint origin (--log-origin), and a note verifier key must name that origin",
  WITNESS_KEY_INVALID: "not a witness verifier key (<name>+<keyID>+<key>)",
  TSA_CHAIN_INVALID: "not a usable time-stamping chain (the leaf must be issued by the root, for time-stamping only)",
  // MR-467: a file this command trusts (a TSA chain, a Rekor log key, the owner keys to expect, a publisher key). The cause says
  // which check refused it: LINK, WRITABLE_BY_OTHERS, OWNED_BY_OTHER, OUTSIDE_PROFILE, NOT_REGULAR_FILE, SIZE or UNKNOWN (core
  // trusted-input.ts). MR-472: on POSIX every folder on its path counts, not only the one holding it.
  TRUSTED_FILE_UNSAFE: "this file is trusted, so it is read only where no other account can change it: a regular file with no link on its path, owned by you or root, with every folder on its path owned by you or root and writable only by its owner (a sticky folder such as /tmp aside; on Windows: inside your own profile folder); keep it in a folder only you can write",
} satisfies Readonly<Record<string, string>>);
export type InputRowReason = keyof typeof INPUT_ROWS;

/**
 * f22 step 6 (MR-194): the vault-transit signer's setting checks (core custody/vault-transit.ts) carry a closed reason: the
 * refused error's own `reason` (readVaultKey), or `detail.signerReason` once the key-reference check has wrapped it. Each
 * reason has a row; the check's message is never read or printed. An error without a known reason gets `fallback`'s row.
 */
export const VAULT_ROWS = Object.freeze({
  VAULT_PLAIN_HTTP: "--vault-addr: plain http is refused for a host that is not loopback (the Vault token travels in every request); use https, with --vault-ca-file for a private CA",
  VAULT_ADDRESS_SCHEME: "--vault-addr must be an https:// URL",
  VAULT_ADDRESS_EXTRA: "--vault-addr must not carry credentials, a query or a fragment",
  VAULT_ADDRESS_INVALID: "--vault-addr must be the Vault URL, for example https://vault.example:8200",
  VAULT_MOUNT_INVALID: "--vault-mount must be the Transit mount path (letters, digits, _ . - and /), for example transit",
  VAULT_KEY_INVALID: "--vault-key must be the Transit key name (letters, digits, _ . -)",
  VAULT_KEY_VERSION_INVALID: "--vault-key-version must be the pinned key version, an integer of 1 or more (a Vault key rotation must not switch the owner key silently)",
  VAULT_NAMESPACE_INVALID: "--vault-namespace must be a Vault namespace path (letters, digits, _ . - and /)",
  VAULT_TIMEOUT_INVALID: "the signer's timeout must be from 100 to 600000 ms",
  VAULT_TOKEN_FILE_INVALID: "--vault-token-file must be an absolute path",
  VAULT_CA_FILE_INVALID: "--vault-ca-file must be an absolute path",
  VAULT_TOKEN_IN_REFERENCE: "a key reference never holds the Vault token: use --vault-token-file, VAULT_TOKEN or ~/.vault-token",
  VAULT_FIELD_UNKNOWN: "the reference names a vault-transit field this release does not know (allowed: address, mount, key, keyVersion, namespace, tokenFile, caFile, timeoutMs)",
} satisfies Readonly<Record<string, string>>);
const ownString = (value: unknown, key: string): unknown => value !== null && typeof value === "object" ? Object.getOwnPropertyDescriptor(value, key)?.value : undefined;
/** The usage refusal for a vault-transit setting the signer refused: its reason's row, or `fallback`'s. */
export function vaultInputError(subject: string, fallback: InputRowReason, error: unknown): UsageError {
  const reason = ownString(error, "reason") ?? ownString(ownString(error, "detail"), "signerReason");
  if (typeof reason !== "string" || !Object.hasOwn(VAULT_ROWS, reason)) return inputError(subject, fallback, error);
  return new UsageError(`${subject}: ${VAULT_ROWS[reason as keyof typeof VAULT_ROWS]}`, Object.freeze({ reason }));
}

/** The usage refusal for a flag value a parser refused: "<subject>: <row sentence> (<cause>)", with the row's reason. */
export function inputError(subject: string, reason: InputRowReason, error: unknown): UsageError {
  const cause = causeToken(error);
  return new UsageError(`${subject}: ${INPUT_ROWS[reason]} (${cause})`, Object.freeze({ reason, cause }));
}
