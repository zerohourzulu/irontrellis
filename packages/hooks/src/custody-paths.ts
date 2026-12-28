/** Which signers hold the owner keys of a history, and the paths that belong to them. */
import { homedir } from "node:os";
import { isAbsolute, resolve } from "node:path";
import { keyPairFromPrivateKey, OWNER_KEY_REF_VERSION, OWNER_KEY_VERSION, OWNER_NEXT_KEY_REF_VERSION, OWNER_NEXT_KEY_VERSION, parseKeyReference, retiredOwnerKeyFilesForStrict, isKnownFormatLabel, SIGNATURE_SCHEMES, type OwnerKeyReference, type SignatureScheme } from "@ramex-labs/irontrellis";
import type { HookConfig } from "./config.ts";
import { historyNames, readRegularFile } from "./paths.ts";

/**
 * What the history's key files say about custody: signer paths to protect, and whether an ssh-agent holds a key. Never throws.
 * MR-485 item 1 (Astra HIGH at 2112a0b5), MR-486 (ruling (B)): `incomplete` names why the inventory is not whole (the retired-key
 * listing refused or over its limit; a key file that is there but cannot be loaded, whoever owns it): every decision that depends on
 * it answers UNCHECKABLE_INPUT. The hook reads every owner key reference beside the history: it runs as the account that holds the
 * owner key (docs/CUSTODY.md §8, packages/hooks/README.md), so a reference it cannot read is never "the layout".
 * A configured history that is a link: the key files lie beside the real file (the owner's commands resolve the link), so both
 * names are read; a name that cannot be resolved leaves the inventory incomplete.
 */
export function custodyOf(config: HookConfig, env: Readonly<Record<string, string | undefined>> = process.env): Readonly<{ sshAgent: boolean; vault: boolean; paths: readonly string[]; incomplete?: string }> {
  let sshAgent = false, vault = false, incomplete: string | undefined;
  const paths: string[] = [];
  // Retired owner keys too: a retired key's signer (an ssh-agent socket, a command, a Vault token) still signs head
  // statements a witness accepts until every witness has recorded the rotation (doctor's HOOKS_PROTECT_GAP).
  // MR-483: the retired key files listed strictly: a history folder that cannot be listed leaves them unknown, so every custody rule
  // applies (an empty list would leave a retired key's signer unprotected).
  const allRules = (): void => {
    sshAgent = true; vault = true;
    const socket = env.SSH_AUTH_SOCK;
    if (socket !== undefined && socket !== "" && isAbsolute(socket)) paths.push(socket);
    paths.push(resolve(env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir(), ".vault-token"));
  };
  const { names, unresolved } = historyNames(config.history);
  if (unresolved) { allRules(); incomplete ??= `where the history ${config.history} leads cannot be determined, so the owner key files beside the real file are unknown`; }
  const retired: string[] = [];
  for (const name of names) {
    try { retired.push(...retiredOwnerKeyFilesForStrict(name)); } catch (error) { allRules(); incomplete ??= error instanceof Error ? error.message : String(error); }
  }
  // MR-489 item 1: each file by its kind, as core's loaders (and doctor) take it: the owner key and every retired key file hold an
  // owner key or an owner key reference; the next-key file a next key or a next-key reference.
  for (const [file, kind] of [...names.flatMap((name) => [[`${name}.owner-key.json`, "owner"], [`${name}.owner-next-key.json`, "next"]] as const), ...retired.map((f) => [f, "owner"] as const)] as const) {
    let record: { version?: unknown; signer?: { kind?: unknown; socket?: unknown; argv?: unknown; tokenFile?: unknown; caFile?: unknown } } | undefined;
    try { record = JSON.parse(readRegularFile(file, 65_536)) as typeof record; } catch (error) {
      // A key file that is there but cannot be loaded (MR-481: a read error, not a regular file, too large, not JSON; MR-486: one
      // this account cannot read, whoever owns it): the history declares owner keys, so every custody rule applies, and the
      // inventory is incomplete (MR-485 item 1): its custom signer paths are unknown. Only a missing one (ENOENT; ENOTDIR: a
      // component of the path is not a folder) declares nothing.
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        allRules();
        // The common real cause (a chmod; another account's file; on macOS a privacy-protected folder gives EPERM): the next step is named.
        if (code === "EACCES" || code === "EPERM") incomplete ??= `the owner key file ${file} cannot be read (${code}): the hook's account must be able to read it (see CUSTODY.md §8); fix its permissions or move it`;
        else incomplete ??= `the owner key file ${file} cannot be read (${typeof code === "string" ? code : error instanceof SyntaxError ? "it is not valid JSON" : "it cannot be read"})`;
      }
      continue;
    }
    // MR-488 item 1 (Astra at 4a5722c1): every record classified. Validated raw key material (it names no signer), a signer reference
    // whose descriptor its backend accepts (core signerBackend(kind).parse, the loaders' own check), or INVALID: an unknown version,
    // malformed key material, a missing or unusable signer descriptor. An invalid one leaves the inventory incomplete, named.
    const invalid = (why: string): void => { allRules(); incomplete ??= `the owner key file ${file} is not a valid key or key reference (${why})`; };
    // MR-489 item 1, MR-491: every defect is named by FIELD and REASON; no value from this private file is shown (only labels the code lists).
    if (record === null || typeof record !== "object" || Array.isArray(record)) { invalid("it is not a JSON record"); continue; }
    const version = (record as { version?: unknown }).version;
    const material = kind === "next" ? OWNER_NEXT_KEY_VERSION : OWNER_KEY_VERSION, referenceVersion = kind === "next" ? OWNER_NEXT_KEY_REF_VERSION : OWNER_KEY_REF_VERSION;
    if (version === material) {
      // Key material, checked as core's loader checks it (keyPairFromPrivateKey derives the pair; nothing is signed).
      const raw = record as Record<string, unknown>;
      if (typeof raw.keyId !== "string") { invalid("its keyId is not a string"); continue; }
      if (!(SIGNATURE_SCHEMES as readonly unknown[]).includes(raw.scheme)) { invalid("its scheme is not a known signature scheme"); continue; }
      if (typeof raw.privateKey !== "string") { invalid("its privateKey is not a string"); continue; }
      try { keyPairFromPrivateKey(raw.scheme as SignatureScheme, raw.keyId, raw.privateKey); } catch { invalid("its privateKey is not a key of its scheme"); continue; }
      continue;
    }
    if (typeof version !== "string") { invalid("its version is not a string"); continue; }
    if (version === (kind === "next" ? OWNER_KEY_VERSION : OWNER_NEXT_KEY_VERSION) || version === (kind === "next" ? OWNER_KEY_REF_VERSION : OWNER_NEXT_KEY_REF_VERSION)) { invalid(kind === "next" ? "its version is an owner key's, not a next key's" : "its version is a next key's, not an owner key's"); continue; }
    if (version !== referenceVersion) { invalid(isKnownFormatLabel(version) ? `its version ${JSON.stringify(version)} is not this file's kind` : "an unknown version"); continue; }
    // MR-489 item 1 (Astra at 48a05d7a): core's AUTHORITATIVE validation of a reference (parseKeyReference: the key identity, scheme,
    // publicKey, the allowed fields and the signer descriptor; core's messages name the field and never the whole value), the one
    // doctor takes through core's loaders.
    let parsed: OwnerKeyReference;
    try { parsed = parseKeyReference(record, "the reference"); } catch (error) {
      invalid((error instanceof Error ? error.message : "it fails core's reference validation").replace(/^the reference (is not a valid key reference: )?/, ""));
      continue;
    }
    const signer = parsed.signer as { kind?: unknown; socket?: unknown; argv?: unknown; tokenFile?: unknown; caFile?: unknown };
    if (signer?.kind === "ssh-agent") {
      sshAgent = true;
      const socket = typeof signer.socket === "string" ? signer.socket : env.SSH_AUTH_SOCK;
      if (socket !== undefined && socket !== "" && isAbsolute(socket)) paths.push(socket);
    } else if (signer?.kind === "command" && Array.isArray(signer.argv)) {
      for (const arg of signer.argv) if (typeof arg === "string" && isAbsolute(arg)) paths.push(arg);
    } else if (signer?.kind === "vault-transit") {
      // The Vault token (the reference's tokenFile, else the Vault CLI's ~/.vault-token; a VAULT_TOKEN in the agent's
      // environment cannot be hidden by a hook: docs/CUSTODY.md §7) and the CA bundle the client trusts.
      vault = true;
      if (typeof signer.tokenFile === "string" && isAbsolute(signer.tokenFile)) paths.push(signer.tokenFile);
      else paths.push(resolve(env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir(), ".vault-token"));
      if (typeof signer.caFile === "string" && isAbsolute(signer.caFile)) paths.push(signer.caFile);
    }
  }
  return Object.freeze({ sshAgent, vault, paths: Object.freeze([...new Set(paths)]), ...(incomplete === undefined ? {} : { incomplete }) });
}
