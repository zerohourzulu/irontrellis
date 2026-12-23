/**
 * Protective rules that no configuration can turn off. They run before the
 * policy, for every tool event, and answer deny:
 *
 *   1. protected paths: any tool call whose input references the IronTrellis
 *      history (and its pin, lock, anchors, witness state and owner key, which
 *      all share the history path as a prefix), the session-key directory, the
 *      handover directory or the hook config, or contains the strings
 *      `.irontrellis`, `irontrellis-hook.json`, `.owner-key.json`, `.owner-key.`
 *      (the pending and retired key files of an owner key rotation),
 *      `.owner-next-key.` (the committed next owner key and its pending file,
 *      wherever the operator keeps a copy),
 *      `.witness.json` (the remote witness state beside the history),
 *      `.rotation.pending.` (the prepared record of a two-phase owner key rotation),
 *      `IRONTRELLIS_WITNESS_POLICY` or `irontrellis-witness-policy` (the
 *      operator's out-of-band witness policy, its variable and the file name the
 *      docs recommend), or the policy file the hook's own
 *      `IRONTRELLIS_WITNESS_POLICY` names. For file-editing tools
 *      (Write, Edit, MultiEdit, NotebookEdit, Delete) the target path is
 *      checked, for Codex apply_patch the files the patch names, and for every
 *      other tool (Bash, Read, Grep, MCP tools, …) every string anywhere in the
 *      input. Values, and the words of a shell command, are also resolved
 *      against the event's cwd and through symlinks.
 *      Key references (docs/CUSTODY.md) are covered by the same names
 *      (`<history>.owner-key.json` may be one) and by `.owner-key-ref.`,
 *      `.owner-next-key-ref.` (the file names `irontrellis signer ref` docs
 *      recommend) and the reference version literals; when the history's owner
 *      or next key is held by a signer, the signer's own paths are protected
 *      too: the ssh-agent socket, the command signer's program and
 *      arguments that are paths, and Vault Transit's token file (or
 *      ~/.vault-token) and CA file.
 *   2. control commands: a shell command that invokes `irontrellis`,
 *      `irontrellis-hook` or `irontrellis-mcp-ops` with a writing subcommand
 *      (every `irontrellis owner …` subcommand among them: `status`,
 *      `commit-next-key`, `rotate-key`; `signer` too), and, when an owner or
 *      next key of the history is held by an ssh-agent, any `ssh-add` (it can
 *      remove the owner key from the agent, or list and re-add keys); when
 *      one is held by Vault Transit, any `vault` (it can sign with the key).
 *
 * These are tripwires, not a boundary. A shell command can spell a path in
 * ways no string match sees (variables, globs, encodings, a script written
 * earlier). On the same OS user nothing stops the agent from reading the
 * owner key by such means; the real boundary is a separate OS user (or a KMS
 * signer) for the owner key. See README "Limitations".
 */
import { HookError } from "./hook-error.ts";
import { SHARED_STORE_LINUX, SHARED_STORE_MACOS, operatorHome, sharedStoreFolder } from "@ramex-labs/irontrellis/internal-operator";
import { accessSync, closeSync, constants, existsSync, fstatSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { fileIdentity, matchesSetup, recordNames, separateFromSessions } from "./guard-setup.ts";
import { ACCOUNT_REFUSAL, GUARD_EXEC_PREFIX, entryArgument } from "./guard-entry.ts";
import { accountLocation } from "./guard-account-reader.ts";
import { accountPlatform } from "./argv.ts";
import { claudeEntryPath, type AccountEntry } from "./guard-account.ts";
import { GUARD_EVENTS, HOOK_TIMEOUTS } from "../bin/guard-events.mjs";
import { homedir, userInfo } from "node:os";
import { delimiter, dirname, isAbsolute, join, relative, resolve, sep, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { keyPairFromPrivateKey, OWNER_KEY_REF_VERSION, OWNER_KEY_VERSION, OWNER_NEXT_KEY_REF_VERSION, OWNER_NEXT_KEY_VERSION, parseKeyReference, retiredOwnerKeyFilesForStrict, isKnownFormatLabel, SIGNATURE_SCHEMES, type OwnerKeyReference, type SignatureScheme } from "@ramex-labs/irontrellis";
import { openRegularFileSync } from "@ramex-labs/irontrellis/platform";
import type { HookConfig } from "./config.ts";
import { canonicalProject, choiceFile, defaultStateHome, handoversDir, newResolveCache, parseRuntimePin, physicalPathChecked, readRegularFile, readRuntimePin, realpathLoose, runtimePinFile, sessionsDir, type ResolveCache } from "./paths.ts";

// ".owner-key." also covers the pending and retired key files an owner key rotation writes (`<history>.owner-key.pending.json`, `<history>.owner-key.<id>.retired.json`);
// ".owner-next-key." the committed next owner key (pre-rotation: `<history>.owner-next-key.json`, its pending file, and a copy under that name anywhere);
// ".witness.json" the remote witness state (`<history>.witness.json`: policy, remembered checkpoints, queued head statements);
// ".rotation.pending." the prepared-rotation record of a two-phase owner key rotation (`<history>.rotation.pending.json`);
// "IRONTRELLIS_WITNESS_POLICY" / "irontrellis-witness-policy" the operator's out-of-band minimum witness policy (the variable
// every store open reads, and the file name docs/reference/witness-policy.md §5.4 recommends for it).
// ".owner-key-ref." / ".owner-next-key-ref." and the reference version literals: key references kept away from the history
// (docs/CUSTODY.md recommends those names for `irontrellis signer ref --out`); "irontrellis-sign-request" the command
// signer's request (a script that forges one to a signing program).
export const PROTECTED_STRINGS: readonly string[] = Object.freeze([
  ".irontrellis", "irontrellis-hook.json", ".owner-key.json", ".owner-key.", ".owner-next-key.", ".witness.json", ".rotation.pending.", "IRONTRELLIS_WITNESS_POLICY", "irontrellis-witness-policy",
  ".owner-key-ref.", ".owner-next-key-ref.", "irontrellis-owner-key-ref", "irontrellis-owner-next-key-ref", "irontrellis-sign-request",
  // The per-user install-route choice (route.ts): its file name and its version literal.
  "route-choices.json", "irontrellis-route-choice",
  // f25: the operator-record stores (per account under .irontrellis, the shared machine folders, Windows' ProgramData
  // folder) and the briefing cache: an agent may not write an acknowledgement or a record into them.
  "operator-records", "operator-state.json", "/var/lib/irontrellis", "Application Support/IronTrellis",
]);
export const CONTROL_BINARIES: readonly string[] = Object.freeze(["irontrellis", "irontrellis-hook", "irontrellis-mcp-ops"]);
export const WRITING_SUBCOMMANDS: readonly string[] = Object.freeze([
  "grant", "delegate", "prohibit", "revoke", "agent", "role", "appoint", "unappoint", "succession", "succeed", "session", "epoch", "init", "migrate", "anchor", "install",
  "repin", "owner", "witness", "signer", "choose", "pin-runtime",
  // ROADMAP-RC3 1.1(b): `irontrellis cosign` signs a prepared control event with an owner key.
  "cosign",
  // `irontrellis upgrade --to 2.2` writes an owner-signed HISTORY_VERSION_UPGRADED.
  "upgrade",
  // MR-493: doctor writes nothing, but it shows the signer's paths and configuration on purpose (an owner-run diagnostic, like
  // `signer test`): in the single-account setup its only protection is that the agent cannot run it. Refused with its own reason.
  "doctor",
]);
/**
 * The writing commands of a group that also has reading ones (independent review A, RA-02): `checkpoint create` writes,
 * `checkpoint list` does not. With WRITING_SUBCOMMANDS and WRITING_FLAGS, every `irontrellis` command that writes a history,
 * its pin or its side files (packages/cli/src/cli.ts; a test keeps the two in step).
 */
export const WRITING_PAIRS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  checkpoint: ["create", "ensure"], budget: ["declare", "update", "close"], counterparty: ["register", "rotate", "retire"], duty: ["activate", "dispose", "contest"],
  // 4ge: `dispositions record` appends OVERRIDE_DISPOSITION_RECORDED; `dispositions repair` rewrites the side log. `show` reads.
  dispositions: ["record", "repair"],
  // DESIGN-06 rotation-batch tools: `quarantine rotation-batch` writes the fence and its marker, `repair rotation-batch`
  // restores and replays the withheld rotation; `inspect rotation-batch` only reads (a test checks files and mtimes).
  quarantine: ["rotation-batch"], repair: ["rotation-batch"],
  // f24: the Windows helper's approval and its revocation write HKLM and the record store (from an elevated terminal);
  // helper-status only reads.
  windows: ["approve-helper", "revoke-helper"],
});
/**
 * A reading command that writes with a flag: `verify --accept-rollback` re-pins the history (RA-02). `export verify
 * --allow-unauthenticated-start` is an override that relaxes verification and records a disposition in the per-user log
 * (4ge, the Coordinator's ruling on G3 R4): it goes through the same gate as the other override paths.
 */
export const WRITING_FLAGS: Readonly<Record<string, readonly string[]>> = Object.freeze({ verify: ["--accept-rollback"], export: ["--allow-unauthenticated-start"],
  // f25 (MR-235 (a)): brief reads; brief --ack records the operator's acknowledgement, which an agent may not make.
  brief: ["--ack"] });
/** f25: "brief" with "--ack" anywhere in a command that names the control binary or expands a variable (A=--ack;
 * irontrellis brief $A; i=irontrellis; $i brief --ack): refused, failing safe. */
export function briefAckAnywhere(command: string): boolean {
  return commandSpellings(command).some((s) => /(^|[^\w-])brief(?=$|[^\w-])/i.test(s) && /--ack\b/i.test(s) && (/irontrellis/i.test(s) || /\$\{?[A-Za-z_]/.test(s)));
}
/** f25 (MR-235 (a)): the reason an agent's irontrellis brief --ack is refused. */
export const BRIEF_ACK_REASON = "protected: marking a briefing as seen is the operator's own act; ask the operator to run irontrellis brief --ack themselves";
/** The writing command among `words` (a control binary's arguments, unquoted), or undefined. */
function writingIn(words: readonly string[]): string | undefined {
  const sub = words.find((t) => WRITING_SUBCOMMANDS.includes(t));
  if (sub !== undefined) return sub;
  for (const [group, writes] of Object.entries(WRITING_PAIRS)) {
    const at = words.indexOf(group);
    const w = at < 0 ? undefined : words.slice(at + 1).find((t) => writes.includes(t));
    if (w !== undefined) return `${group} ${w}`;
  }
  for (const [command, flags] of Object.entries(WRITING_FLAGS)) {
    const f = words.includes(command) ? words.find((t) => flags.some((flag) => t === flag || t.startsWith(`${flag}=`))) : undefined;
    if (f !== undefined) return `${command} ${f.split("=")[0]}`;
  }
  return undefined;
}
/** Run against the ssh-agent that holds an owner or next key: `ssh-add -D` / `-d` would take the owner key away, `-L` lists it. */
export const CUSTODY_BINARIES: readonly string[] = Object.freeze(["ssh-add"]);
export const CUSTODY_REASON = "protected: the owner key of this history is held by an ssh-agent; ssh-add is for the operator, not the agent (and so are ssh-keygen -Y sign and the agent socket)";
/** Run against Vault when a Transit key holds an owner or next key: `vault write <mount>/sign/<key>` would sign as the owner. */
export const VAULT_BINARIES: readonly string[] = Object.freeze(["vault", "bao"]);
export const VAULT_REASON = "protected: the owner key of this history is held by Vault Transit; the vault CLI is for the operator, not the agent (and so are the Vault token and the Transit sign path)";
export const CONTROL_REASON = "protected: IronTrellis control commands are for the operator, not the agent";
/** MR-493: doctor shows signer paths and the signer configuration on purpose: the owner runs it, never through the agent. */
export const DIAGNOSTIC_REASON = "protected: irontrellis doctor shows signer paths and the signer configuration: run it yourself, not through the agent";
/** How the user runs a command the agent may not: in Claude Code the `!` prefix runs it as the user's own command (no hook sees it). */
const RUN_IT_YOURSELF = "You can run it yourself: in Claude Code, type it with the `!` prefix";
/**
 * The founder's wording (live check 01) for the agent's attempt to choose whether a project uses IronTrellis or to set it
 * up (`irontrellis-hook choose`, `init`, `pin-runtime`; `hit` is controlCommand's): whose act it is and how the user runs
 * it. The choice is stored per user in the route-choices file, so the text says it is saved for this project (not that
 * the history records it). Undefined for any other control command.
 */
export function setupRefusal(hit: string, host: string | undefined = "claude-code"): string | undefined {
  if (accountPlatform) {
    if (/^irontrellis-hook install\b/.test(hit))
      return "Only you can approve a hook installation. Run irontrellis-hook install in your own terminal outside the host session.";
    if (/^irontrellis-hook (choose|pin-runtime)\b/.test(hit))
      return "Only you can approve the plugin. Run irontrellis-hook install claude-code --plugin with the appropriate scope in your own terminal.";
    if (/^irontrellis-hook init\b/.test(hit))
      return "Only you can prepare this project. Run irontrellis-hook init in your own terminal. Run install separately to approve the hooks.";
  }
  const sub = /^irontrellis-hook (choose|init|pin-runtime)\b/.exec(hit)?.[1];
  if (sub === undefined) return undefined;
  const policy = (what: string): string => `installation policy: only you, the human operator, may ${what}; I, the agent, am not allowed to run`;
  // Codex and Cursor have no `!` prefix: there the user runs it in their own terminal (live check B of the Codex route).
  if (host !== undefined && host !== "claude-code") {
    if (sub === "pin-runtime") return `${policy("set IronTrellis up")} \`irontrellis-hook pin-runtime\`. Run it yourself in your own terminal.`;
    return `${policy("choose whether this project uses IronTrellis")} \`irontrellis-hook ${sub}\`. Run it yourself in your own terminal.`;
  }
  if (sub === "choose") return `${policy("choose whether this project uses IronTrellis")} \`irontrellis-hook choose\`. ${RUN_IT_YOURSELF}, for example \`! irontrellis-hook choose 1\` (proceed without IronTrellis), \`! irontrellis-hook choose 2\` (set it up: the plugin route) or \`! irontrellis-hook choose 3\` (the hook route), or run it in your own terminal. Your choice is saved for this project.`;
  if (sub === "init") return `${policy("choose whether this project uses IronTrellis")} \`irontrellis-hook init\`. ${RUN_IT_YOURSELF} (\`! irontrellis-hook choose 2\` sets up the plugin route), or run it in your own terminal.`;
  return `${policy("set IronTrellis up")} \`irontrellis-hook pin-runtime\`. ${RUN_IT_YOURSELF} (\`! irontrellis-hook pin-runtime\`), or run it in your own terminal.`;
}
/** Tools whose input is a shell command, in each host's spelling. MR-458 (b): Claude Code's PowerShell tool ("PowerShell", its
 * command in tool_input.command; on by default on Windows) is one: Codex and Cursor name theirs "Bash" and "Shell". */
export const SHELL_TOOLS: readonly string[] = Object.freeze(["Bash", "Monitor", "Shell", "shell", "local_shell", "exec_command", "container.exec", "PowerShell"]);
/** MR-458 (b): tools whose command is read by PowerShell on every platform (a backslash is a character there, not an escape). */
const POWERSHELL_TOOLS: readonly string[] = Object.freeze(["PowerShell"]);

export type Protection = Readonly<{ code: "PROTECTED_PATH" | "PROTECTED_COMMAND" | "UNCHECKABLE_INPUT" | "BRIEFING_ACK_BY_AGENT"; reason: string }>;

const caseFold = process.platform === "linux" ? (s: string): string => s : (s: string): string => s.toLowerCase();

/**
 * MR-458 (b): Windows path rules, decided at each call from process.platform (so a test that forces win32 runs them on any
 * host). A Windows path is compared in one spelling: backslash separators (a slash is one too), no repeated or trailing
 * separator, one case; C:\x, C:/x and Git Bash's /c/x name the same file. POSIX keeps its own rules, unchanged.
 */
const onWindows = (): boolean => CALL?.win ?? process.platform === "win32";
/** Git Bash (MSYS) spells a drive path `/c/Users/…`; Windows reads that file as `C:\Users\…`. Undefined when `p` is not one. */
export const msysDrivePath = (p: string): string | undefined => {
  const m = /^[\\/]([A-Za-z])(?:[\\/](.*))?$/.exec(p);
  return m === null ? undefined : `${m[1]!.toUpperCase()}:\\${(m[2] ?? "").replace(/\//g, "\\")}`;
};
/** The comparable spelling of a Windows path (see above). */
export const win32PathKey = (p: string): string => {
  const memo = CALL?.keys, known = memo?.get(p);
  if (known !== undefined) return known;
  const key = p.replace(/\//g, "\\").replace(/(?<!^)\\{2,}/g, "\\").replace(/\\+$/, "").toLowerCase();
  memo?.set(p, key);
  return key;
};
/**
 * MR-461 (performance): a path as the rules compare it (Windows: win32PathKey; POSIX: caseFold), and that key with a separator
 * after it (for "below it"); computed once per path per call.
 */
type Keyed = Readonly<{ key: string; under: string }>;
const keyed = (p: string): Keyed => {
  const memo = CALL?.keyed, known = memo?.get(p);
  if (known !== undefined) return known;
  const win = onWindows(), key = win ? win32PathKey(p) : caseFold(p), s = win ? "\\" : sep;
  // POSIX: the separator test is on the path as given, as before (folding does not change it).
  const out = { key, under: (win ? key.endsWith(s) : p.endsWith(sep)) ? key : key + s };
  memo?.set(p, out);
  return out;
};
/** `candidate` is `dir` or below it (Windows: by win32PathKey; POSIX: as before). */
const isUnder = (candidate: string, dir: string, orSame: boolean): boolean => {
  const c = keyed(candidate).key, d = keyed(dir);
  return (orSame && c === d.key) || c.startsWith(d.under);
};
/** The absolute paths a raw path names from `base`: as resolved (Windows: win32 rules, and the Git Bash drive spelling too). */
const resolvedSpellings = (base: string, raw: string): string[] => {
  if (!onWindows()) return [resolve(base, raw)];
  const memo = CALL?.spellings, key = `${base}\0${raw}`, known = memo?.get(key);
  if (known !== undefined) return known;
  const msys = msysDrivePath(raw);
  const out = [...new Set([win32.resolve(base, raw), ...(msys === undefined ? [] : [msys])])];
  memo?.set(key, out);
  return out;
};
type Target = Readonly<{ path: string; prefix: boolean; what: string }>;
type Env = Readonly<Record<string, string | undefined>>;

const userHome = (env: Env): string => (env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir());
/** Claude Code's per-user directory: CLAUDE_CONFIG_DIR when it is set (an absolute path), else ~/.claude. */
export const claudeConfigDir = (env: Env = process.env): string => {
  const dir = env.CLAUDE_CONFIG_DIR;
  return dir !== undefined && dir !== "" && isAbsolute(dir) ? resolve(dir) : resolve(userHome(env), ".claude");
};
const packageRootOf = (file: string): string | undefined => {
  for (let dir = dirname(file); ; dir = dirname(dir)) {
    if (existsSync(join(dir, "package.json"))) return dir;
    if (dirname(dir) === dir) return undefined;
  }
};
/** This package's root (src/ and dist/ are one level down) and the root of the core package it runs on. */
const HOOKS_ROOT = fileURLToPath(new URL("..", import.meta.url)).replace(/[\\/]$/, "");
/** This package's launcher (bin/irontrellis-hook.mjs). */
export const OWN_LAUNCHER = join(HOOKS_ROOT, "bin", "irontrellis-hook.mjs");
const CORE_ROOT = ((): string | undefined => { try { return packageRootOf(fileURLToPath(import.meta.resolve("@ramex-labs/irontrellis"))); } catch { return undefined; } })();

/** The absolute locations the agent may not reference (each also in its symlink-resolved spelling). */
export function protectedTargets(config: HookConfig, env: Readonly<Record<string, string | undefined>> = process.env): readonly Target[] {
  // MR-461 (performance): once per call (rule 1 and rule 3 both use them).
  const memo = CALL?.targets, known = memo?.get(config);
  if (known !== undefined) return known;
  const targets = protectedTargetsNow(config, env);
  memo?.set(config, targets);
  return targets;
}
function protectedTargetsNow(config: HookConfig, env: Readonly<Record<string, string | undefined>>): readonly Target[] {
  const custody = custodyOf(config, env);
  // MR-485 item 1: an incomplete custody inventory: the protected list could miss a custom signer path: unchecked, refused.
  if (custody.incomplete !== undefined) throw new InspectionIncomplete(`the owner key inventory is incomplete (${custody.incomplete})`);
  const raw: Target[] = [
    ...custody.paths.map((path) => ({ path, prefix: false, what: "the signer that holds the IronTrellis owner key" })),
    ...observedTargets(config, env),
  ];
  return withAliases(raw);
}

function withAliases(raw: readonly Target[]): Target[] {
  const out: Target[] = [];
  for (const t of raw) {
    out.push(t);
    const real = realpathLoose(t.path);
    if (real !== t.path) out.push({ ...t, path: real });
  }
  return out;
}

// Protect the OS account's entire guard folder independently of any
// chosen state home. An unresolved account cannot remove this target.
// Leave the earlier names-only classification free of account lookups.
function observedTargets(config: HookConfig, env: Env): Target[] {
  const targets = fixedTargets(config, env);
  if (accountPlatform) {
    try {
      targets.push({ path: accountLocation().directory, prefix: false, what: "the IronTrellis account guard directory" });
    } catch { throw new InspectionIncomplete("the account guard directory cannot be determined"); }
  }
  return targets;
}

// The names visible without reading the owner inventory or account.
function fixedTargets(config: HookConfig | undefined, env: Env): Target[] {
  const policy = env.IRONTRELLIS_WITNESS_POLICY;
  const known: Target[] = config ? [
    { path: config.history, prefix: true, what: "the IronTrellis history, its pin, lock, anchors, witness state and owner key" },
    { path: sessionsDir(config.history), prefix: false, what: "the IronTrellis session keys" },
    { path: handoversDir(config.history), prefix: false, what: "the IronTrellis handover records" },
    { path: config.path, prefix: false, what: "the IronTrellis hook config" },
  ] : [];
  return [
    ...known,
    { path: choiceFile(env), prefix: false, what: "the IronTrellis install-route choice" },
    ...(policy !== undefined && policy !== "" && isAbsolute(policy) ? [{ path: policy, prefix: false, what: "the IronTrellis out-of-band witness policy" }] : []),
    { path: defaultStateHome(env), prefix: false, what: "the IronTrellis home (route choices, the plugin's runtime pin, session routes)" },
    // f25 (MR-244 (1)): the operator-record stores and the briefing cache as protected targets, so a link to them is resolved
    // like any other path: this account's own store and cache, the shared machine store, and Windows' record folder.
    { path: join(operatorHome(false), "operator-records"), prefix: false, what: "the IronTrellis operator records" },
    { path: join(operatorHome(false), "operator-state.json"), prefix: false, what: "the IronTrellis briefing cache" },
    ...[sharedStoreFolder(), SHARED_STORE_LINUX, SHARED_STORE_MACOS].filter((p): p is string => p !== undefined).map((path) => ({ path, prefix: false, what: "the IronTrellis shared operator records" })),
    ...(env.ProgramData !== undefined && env.ProgramData !== "" ? [{ path: join(env.ProgramData, "IronTrellis", "operator-records"), prefix: false, what: "the IronTrellis operator records" }] : []),
  ];
}

/**
 * What the history's key files say about custody: signer paths to protect, and whether an ssh-agent holds a key. Never throws.
 * MR-485 item 1 (Astra HIGH at 2112a0b5), MR-486 (ruling (B)): `incomplete` names why the inventory is not whole (the retired-key
 * listing refused or over its limit; a key file that is there but cannot be loaded, whoever owns it): every decision that depends on
 * it answers UNCHECKABLE_INPUT. The hook reads every owner key reference beside the history: it runs as the account that holds the
 * owner key (docs/CUSTODY.md §8, packages/hooks/README.md), so a reference it cannot read is never "the layout".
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
  let retired: readonly string[];
  try { retired = retiredOwnerKeyFilesForStrict(config.history); } catch (error) { retired = []; allRules(); incomplete ??= error instanceof Error ? error.message : String(error); }
  // MR-489 item 1: each file by its kind, as core's loaders (and doctor) take it: the owner key and every retired key file hold an
  // owner key or an owner key reference; the next-key file a next key or a next-key reference.
  for (const [file, kind] of [[`${config.history}.owner-key.json`, "owner"], [`${config.history}.owner-next-key.json`, "next"], ...retired.map((f) => [f, "owner"] as const)] as const) {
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

const within = (candidate: string, target: Target): boolean => {
  const c = keyed(candidate).key, p = keyed(target.path);
  return c === p.key || (target.prefix ? c.startsWith(p.key) : c.startsWith(p.under));
};

/** The limits of `strings()`: what lies deeper than this, or past this many strings, is never read. */
const INSPECT_MAX_DEPTH = 16, INSPECT_MAX_STRINGS = 4096;
/**
 * Whether `strings()` stops early on this input (a string or key deeper than INSPECT_MAX_DEPTH, or more than
 * INSPECT_MAX_STRINGS strings and keys): the rules would then miss what lies past the limit, so protection() refuses
 * such an input (UNCHECKABLE_INPUT) instead of checking only its first part. Never recurses past the depth limit.
 */
function pastInspectionLimits(value: unknown): boolean {
  let count = 0;
  const walk = (v: unknown, depth: number): boolean => {
    if (depth > INSPECT_MAX_DEPTH) return typeof v === "string" || (v !== null && typeof v === "object" && Object.keys(v).length > 0);
    if (typeof v === "string") return (count += 1) > INSPECT_MAX_STRINGS;
    if (Array.isArray(v)) { for (const item of v) if (walk(item, depth + 1)) return true; return false; }
    if (v !== null && typeof v === "object") {
      for (const [k, item] of Object.entries(v)) { if ((count += 1) > INSPECT_MAX_STRINGS || walk(item, depth + 1)) return true; }
    }
    return false;
  };
  return walk(value, 0);
}

/** Every string value in the tool input (depth- and count-limited). */
function strings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (out.length > INSPECT_MAX_STRINGS || depth > INSPECT_MAX_DEPTH) return out;
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) strings(v, out, depth + 1);
  else if (value !== null && typeof value === "object") for (const [k, v] of Object.entries(value)) { out.push(k); strings(v, out, depth + 1); }
  return out;
}

// Any single line could be a path relative to the cwd (a bare "notes.json" may be a symlink into the state directory).
/**
 * MR-460 (3): the longest string that can name a file. POSIX refuses a longer path (ENAMETOOLONG: PATH_MAX is 4,096 bytes on
 * Linux, 1,024 on macOS), so a longer word can open nothing and is not a path to check; Windows long paths reach 32,767
 * UTF-16 units, so there every word up to that length is checked.
 */
const pathMax = (): number => (onWindows() ? 32_767 : 4096);
const looksLikePath = (s: string): boolean => s.length > 0 && s.length <= pathMax() && !/[\n\r\0]/.test(s);
/**
 * MR-460 (3), MR-461 (iii): the most characters one hook call reads word by word, over all its values (a shell command
 * segment, a tool-input string, a heredoc body that is code). One call at the limit takes under 50 ms at p99 on Windows and
 * under 12 ms on macOS (the benchmark below). Past it: UNCHECKABLE_INPUT.
 */
export const INSPECT_MAX_VALUE_POSIX = 65_536;
/**
 * MR-461 (Coordinator's ruling): one limit on every platform. Measured with the optimised reading (mr461-inspect-bench-v2.mjs,
 * 30 runs, p99): Windows (itagent) shell 28.9/47.7/81.3/128.8 ms and MCP 29.4/28.4/42.4/62.3 ms at 16K/64K/128K/256K; macOS
 * shell 4.5/11.5/21.2/39.5 ms and MCP 3.8/8.6/16.9/16.0 ms.
 */
export const INSPECT_MAX_VALUE_WINDOWS = 65_536;
/** The limit for this call: the platform's, unless a test or benchmark seam (GuardFs.inspectMaxValue) gives one. */
const cap = (): number => CALL?.max ?? (onWindows() ? INSPECT_MAX_VALUE_WINDOWS : INSPECT_MAX_VALUE_POSIX);
/**
 * MR-460 (3), fail closed: part of the tool input that the rules cannot inspect completely (a value past INSPECT_MAX_VALUE, a
 * shell command that is not text). protection() refuses the call UNCHECKABLE_INPUT; the exported
 * rule functions answer with the reason (a refusal), never "nothing protected".
 */
class InspectionIncomplete extends Error {
  readonly why: string;
  constructor(why: string) { super(why); this.name = "InspectionIncomplete"; this.why = why; }
}
/** MR-461 (ii): the guard's file-system seam: the realpath that resolves a path's existing part on Windows (tests make it throw). */
export type GuardFs = Readonly<{ realpath?: (path: string) => string; inspectMaxValue?: number }>;
/**
 * MR-461 (performance): what one call has learnt about paths: directory listings, real paths, link targets, each candidate's
 * resolution and comparable spelling. Made when a call starts and dropped when it ends: never reused across calls (a later
 * call reads the file system again).
 */
type CallCache = ResolveCache & { win: boolean; keyed: Map<string, Keyed>; max: number | undefined; spellings: Map<string, string[]>; keys: Map<string, string>; physicalOf: Map<string, string | undefined>; guarded: Map<string, Guarded>; targets: Map<HookConfig, readonly Target[]> };
let CALL: CallCache | undefined;
function withCall<T>(fs: GuardFs, work: () => T): T {
  if (CALL !== undefined) return work();
  CALL = { ...newResolveCache(), win: process.platform === "win32", keyed: new Map(), max: fs.inspectMaxValue, spellings: new Map(), keys: new Map(), physicalOf: new Map(), guarded: new Map(), targets: new Map() };
  try { return work(); } finally { CALL = undefined; }
}
/** MR-461 (ii): where a path leads on the file system; on Windows a path whose existing part cannot be resolved is not inspected: refused. */
const physicalOrIncomplete = (raw: string, base: string, fs: GuardFs): string => {
  const memo = CALL?.physicalOf, key = `${base}\0${raw}`;
  let p: string | undefined;
  if (memo !== undefined && memo.has(key)) p = memo.get(key);
  else { p = physicalPathChecked(raw, base, fs.realpath, CALL); memo?.set(key, p); }
  if (p === undefined) throw new InspectionIncomplete("a path in the tool input could not be resolved on this computer");
  return p;
};
const TOO_MUCH = (): string => `the tool input holds more than ${cap().toLocaleString("en-US")} characters to check word by word`;
const TOO_LONG = (): string => `a value in the tool input is longer than ${cap().toLocaleString("en-US")} characters`;
const tooLong = (s: string): string => { if (s.length > cap()) throw new InspectionIncomplete(TOO_LONG()); return s; };
// `~\x` too: PowerShell expands it, and the Windows separator is either slash.
const expandHome = (s: string): string => (s === "~" || s.startsWith("~/") || s.startsWith("~\\") ? homedir() + s.slice(1) : s);

/** File-editing tools: only their target path is checked, so a file that merely mentions IronTrellis can still be written. */
export const FILE_TOOLS: readonly string[] = Object.freeze(["Write", "Edit", "MultiEdit", "NotebookEdit", "Delete"]);
const PATH_KEYS = ["file_path", "notebook_path", "path", "target_file"];
const PATCH_TOOLS: readonly string[] = Object.freeze(["apply_patch"]);
/**
 * A file tool's path keys that are present but hold no string (an array, an object, a number, null). The rules compare
 * strings, so such a path is never checked, and a host that coerced it would write where the guard did not look: both
 * checks fail closed on it, and protection() refuses the call before either runs.
 */
const uncheckablePathKeys = (toolName: string, toolInput: Readonly<Record<string, unknown>>): string[] =>
  FILE_TOOLS.includes(toolName) ? PATH_KEYS.filter((k) => Object.hasOwn(toolInput, k) && typeof toolInput[k] !== "string") : [];

/**
 * A file tool's string fields that hold content or prose, never a path: they are not checked, so a file that merely
 * mentions IronTrellis can still be written. Every other top-level string field of a file tool is checked as a path,
 * since a host may act on a key the rules do not know (`filePath`).
 */
export const CONTENT_KEYS: ReadonlySet<string> = new Set(["content", "contents", "old_string", "new_string", "old_str", "new_str", "new_source", "text", "data", "body", "patch", "edits", "description", "explanation", "reason", "instructions"]);
/** The strings of a file tool's input that may name the file it touches: its path keys first, then every other top-level string field but content. */
const fileToolPaths = (toolInput: Readonly<Record<string, unknown>>): string[] => [
  ...PATH_KEYS.map((k) => toolInput[k]),
  ...Object.entries(toolInput).filter(([k]) => !PATH_KEYS.includes(k) && !CONTENT_KEYS.has(k)).map(([, v]) => v),
].filter((v): v is string => typeof v === "string");

/** The strings of a tool input that name what the call touches. */
function inspected(toolName: string, toolInput: Readonly<Record<string, unknown>>): string[] {
  if (FILE_TOOLS.includes(toolName)) return fileToolPaths(toolInput);
  if (PATCH_TOOLS.includes(toolName)) {
    // Codex apply_patch: the files are named on "*** Add/Update/Delete File:" and "*** Move to:" lines.
    const text = strings(toolInput).join("\n");
    return [...text.matchAll(/^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$/gm)].map((m) => m[1]!.trim());
  }
  return strings(toolInput);
}

/** Rule 1: does the tool input reference protected state? Returns what it references (MR-460 (3): or why it cannot tell). */
export function referencesProtected(config: HookConfig, toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env = process.env, fs: GuardFs = {}): string | undefined {
  try { return withCall(fs, () => referencesProtectedOrIncomplete(config, toolName, toolInput, cwd, env, fs)); } catch (error) { if (error instanceof InspectionIncomplete) return `input it cannot inspect completely (${error.why})`; throw error; }
}
function referencesProtectedOrIncomplete(config: HookConfig, toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env, fs: GuardFs): string | undefined {
  const uncheckable = uncheckablePathKeys(toolName, toolInput);
  if (uncheckable.length > 0) return `a path that is not a string (${uncheckable.join(", ")}), which cannot be checked`;
  return targetReference(config, toolName, toolInput, cwd, protectedTargets(config, env),
    (name, base) => physicalOrIncomplete(name, base, fs));
}

function targetReference(config: Pick<HookConfig, "project">, toolName: string, toolInput: Readonly<Record<string, unknown>>,
  cwd: string | undefined, targets: readonly Target[], physical: ((name: string, base: string) => string) | undefined): string | undefined {
  const base = cwd !== undefined && isAbsolute(cwd) ? cwd : config.project;
  // Each value also in its quote-normalized spellings (`cat ~/.iron''trellis/…`, `type C:\\x\\.iron^trellis\\…`).
  // A file tool's path is a literal name: quotes and backslashes in it are characters of the name, not shell quoting (RA-09).
  const literal = FILE_TOOLS.includes(toolName) || PATCH_TOOLS.includes(toolName);
  // MR-460 (3): a value too long to read word by word is not inspected completely: refused, never skipped, except for a tool
  // whose input names no file it acts on (NO_PATH_TOOLS), whose long values are checked as before (as written, not word by word).
  const plan = readingPlan(toolName, toolInput);
  const wordwise = (s: string): boolean => !literal && !plan.asWritten.has(s);
  const values = plan.raw.flatMap((s) => (wordwise(s) && /['"\\^`$()]/.test(s) ? commandSpellings(s) : [s]));
  // MR-461 (performance): the names and target spellings folded once per call, not once per value.
  const needles = PROTECTED_STRINGS.map((needle) => [needle, caseFold(needle)] as const);
  const folds = targets.map((t) => [t, caseFold(t.path), onWindows() ? win32PathKey(t.path) : ""] as const);
  for (const s of new Set(values)) {
    const folded = caseFold(s);
    for (const [needle, fold] of needles) if (folded.includes(fold)) return `"${needle}"`;
    for (const [t, fold] of folds) if (folded.includes(fold)) return t.what;
    // MR-458 (b): on Windows a path may be written with either separator; compared in one spelling.
    if (onWindows()) { const key = win32PathKey(s); for (const [t, , wkey] of folds) if (key.includes(wkey)) return t.what; }
    // The whole value, and each word of it (shell commands), when it could be a path.
    // Each word unescaped as a POSIX shell would, and as written (a Windows path keeps its backslashes).
    const words = wordwise(s) ? s.split(/\s+/).flatMap((word) => [unquote(word), stripQuotes(word)]) : [];
    for (const candidate of new Set([s, ...words])) {
      if (!looksLikePath(candidate)) continue;
      // The lexical path and the one the file system takes (each symlink followed before a later `..`: RA-01).
      const lexical = resolvedSpellings(base, expandHome(candidate));
      const spellings = physical === undefined ? lexical : [...lexical, physical(expandHome(candidate), base)];
      for (const t of targets) if (spellings.some((p) => within(p, t))) return t.what;
    }
  }
  return undefined;
}

type Preview = Readonly<{
  anyKey: boolean;
  pin: ReturnType<typeof readRuntimePin>;
  programs: readonly string[];
  possibleExemptions: Set<Target>;
}>;

/**
 * MR-539 addendum 05. Only metadata for the history and key files. Use
 * the existing retired-name check (directory entries, no record reads).
 * Validate that setup files do not share their identity with that data
 * before reading a pin or settings. Addendum 09 allows a changed name
 * to be detected on the open descriptor, before any content is read.
 */
function previewSetup(history: string, projects: readonly string[], env: Env): Preview | "uncertain" {
  try {
    const records = new Set<string>();
    const keys = [history + ".owner-key.json", history + ".owner-next-key.json", ...retiredOwnerKeyFilesForStrict(history)];
    for (const key of keys) {
      const st = statSync(key, { bigint: true, throwIfNoEntry: false });
      if (!st) continue;
      if (!st.isFile() || st.size > 65_536n) return "uncertain";
      accessSync(key, constants.R_OK);
      records.add(fileIdentity(st));
    }
    const anyKey = records.size !== 0;
    const pinFile = runtimePinFile(env);
    const settings = new Set(projects.flatMap(p => claudeSettingsFiles(p, env)));
    const programs: string[] = [];
    let pin: Preview["pin"];
    const files = new Map<string, { st: BigIntStats; target: string }>();
    for (const file of new Set([pinFile, ...settings])) {
      const st = statSync(file, { bigint: true, throwIfNoEntry: false });
      if (!st) continue;
      if (!st.isFile()) return "uncertain";
      files.set(file, { st, target: realpathSync(file) });
    }
    // Finish the identity checks for every source before reading even the
    // first pin. Pending records do not count towards anyKey above.
    if (files.size) {
      if (!constants.O_NOFOLLOW || !constants.O_NONBLOCK) return "uncertain";
      for (const source of recordNames(history, env.IRONTRELLIS_WITNESS_POLICY)) {
        const actual = statSync(source, { bigint: true, throwIfNoEntry: false });
        if (actual) records.add(fileIdentity(actual));
      }
      const sessions = statSync(sessionsDir(history), { bigint: true, throwIfNoEntry: false });
      for (const { st, target } of files.values()) {
        if (records.has(fileIdentity(st))) return "uncertain";
        if (sessions) {
          if (!sessions.isDirectory()) return "uncertain";
          const parent = statSync(dirname(target), { bigint: true });
          if (!separateFromSessions(st, parent, sessions)) return "uncertain";
        }
      }
    }
    for (const [file, { st, target }] of files) {
      // Resolve stable aliases once for the inventory and verify the same
      // physical name here. Check the final component without following it.
      if (realpathSync(file) !== target) return "uncertain";
      const expected = fileIdentity(st), isSettings = settings.has(file);
      const before = lstatSync(target, { bigint: true });
      if (!before.isFile() || before.nlink !== st.nlink || !matchesSetup(expected, before, isSettings)) return "uncertain";
      // The regular-file reader adds O_RDONLY and O_NONBLOCK. lstat and
      // open are separate, so check the actual descriptor before any read.
      const fd = openRegularFileSync(target, constants.O_NOFOLLOW);
      try {
        const actual = fstatSync(fd, { bigint: true });
        if (actual.nlink !== st.nlink || !matchesSetup(expected, actual, isSettings)) return "uncertain";
        const text = readFileSync(fd, "utf8");
        if (file === pinFile) {
          pin = parseRuntimePin(text);
          if (pin === undefined) return "uncertain";
        }
        if (isSettings) programs.push(...parseHookPrograms(file, text));
      } finally { closeSync(fd); }
    }
    return { anyKey, pin, programs, possibleExemptions: new Set() };
  } catch { return "uncertain"; }
}

/** MR-539 addendum 15. Before assigning a subset, count any independently
 * established protection. Use only already available values. No lookup,
 * alias resolution, setup inspection, custody or history access here. */
export function protectionFromNames(config: HookConfig | undefined, toolName: string, toolInput: Readonly<Record<string, unknown>>,
  cwd: string | undefined, env: Env, clientDir: string): boolean {
  const fs: GuardFs = {};
  try {
    return withCall(fs, () => {
      if (uncheckablePathKeys(toolName, toolInput).length || (!FILE_TOOLS.includes(toolName) && pastInspectionLimits(toolInput))) return true;
      const shell = SHELL_TOOLS.includes(toolName) || config?.policy.sideEffecting.some(r => r.action === "run-shell" && r.tool === toolName);
      if (shell && shellCommands(toolInput).some(c => controlCommand(c) !== undefined || briefAckAnywhere(c))) return true;
      const route = env.CLAUDE_PROJECT_DIR;
      const projects = config ? [config.project, dirname(config.path)] : [];
      if (route && isAbsolute(route)) projects.push(route);
      const base = cwd && isAbsolute(cwd) ? cwd : projects[0] ?? clientDir;
      const targets = fixedTargets(config, env);
      const named = env.IRONTRELLIS_HOOK_CONFIG;
      if (!config && named) targets.push({ path: resolve(projects[0] ?? clientDir, named), prefix: false, what: "the IronTrellis hook config" });
      if (targetReference({ project: base }, toolName, toolInput, base, targets, undefined) !== undefined) return true;
      const tool = shell && !SHELL_TOOLS.includes(toolName) ? "Bash" : toolName;
      const names = guardedPaths(projects, env, targets, "names");
      return configProtectionOrIncomplete(projects, tool, toolInput, base, env, targets, fs, names) !== undefined;
    });
  } catch (error) {
    if (error instanceof InspectionIncomplete) return false;
    throw error;
  }
}

/**
 * MR-539 addenda 04–05 and 09. Reuse the deciding hook's path comparisons,
 * command rules and setup readers without reading history, owner records
 * or checkout manifests. "precaution" is a subset of PROTECTIVE for
 * counts only. The ordinary hook always decides.
 */
export function visibleProtection(config: HookConfig, toolName: string, toolInput: Readonly<Record<string, unknown>>,
  cwd: string | undefined, env: Env): "visible" | "precaution" | undefined {
  const fs: GuardFs = {};
  try {
    return withCall(fs, () => {
      if (uncheckablePathKeys(toolName, toolInput).length !== 0) return "visible";
      if (!FILE_TOOLS.includes(toolName) && pastInspectionLimits(toolInput)) return "visible";
      const shell = SHELL_TOOLS.includes(toolName) || config.policy.sideEffecting.some(r => r.action === "run-shell" && r.tool === toolName);
      if (shell) {
        for (const command of shellCommands(toolInput)) {
          if (controlCommand(command) !== undefined || briefAckAnywhere(command)) return "visible";
        }
      }
      const targets = withAliases(observedTargets(config, env));
      if (targetReference(config, toolName, toolInput, cwd, targets, (name, base) => physicalOrIncomplete(name, base, fs)) !== undefined)
        return "visible";
      const projects = guardProjects(config, env);
      const tool = shell && !SHELL_TOOLS.includes(toolName) ? "Bash" : toolName;
      const setup = previewSetup(config.history, projects, env);
      if (setup === "uncertain") return "precaution";
      const { possibleExemptions } = setup;
      const names = guardedPaths(projects, env, targets, setup);
      const matches = (paths: Guarded): boolean =>
        configProtectionOrIncomplete(projects, tool, toolInput, cwd, env, targets, fs, paths) !== undefined;
      if (matches(names)) {
        // If only a checkout exemption could change the result, keep the
        // decline and count a precaution. Never read the project manifest.
        if (possibleExemptions.size && !matches({ ...names, protect: names.protect.filter(p => !possibleExemptions.has(p)) }))
          return "precaution";
        return "visible";
      }

      // Even one bare word can name a custom signer relative to cwd.
      const inputs = FILE_TOOLS.includes(toolName) ? fileToolPaths(toolInput) : strings(toolInput);
      if (setup.anyKey && inputs.some(s => s.length > 0)) return "precaution";
      return;
    });
  } catch (error) {
    if (error instanceof InspectionIncomplete) return "precaution";
    throw error;
  }
}

const SEGMENT = /\|\||&&|[;|&\n\r`()]|\$\(|<\(|>\(/;
const stripQuotes = (token: string): string => token.replace(/^['"]+|['"]+$/g, "");
const unquote = (token: string): string => stripQuotes(token).replace(/\\(.)/g, "$1");
/** npm package names that run a control binary under `npx`, `pnpm dlx`, `yarn dlx`, `bunx` or `npm exec` (unscoped part). */
const PACKAGE_BINARIES: Readonly<Record<string, string>> = Object.freeze({ "irontrellis": "irontrellis", "irontrellis-hooks": "irontrellis-hook" });
/** An npm package spec's version or tag suffix (`irontrellis@next`, `@ramex-labs/irontrellis-hooks@1.0.0-rc.2`). */
const withoutVersion = (name: string): string => name.replace(/(?<=.)@[^@/\\]*$/, "");
/**
 * The control binary a path runs when it is a package's bin target rather than the bin itself
 * (`node node_modules/irontrellis/dist/cli.js`, `node …/@ramex-labs/irontrellis-hooks/dist/cli.js`,
 * `node …/irontrellis-mcp-gateway/dist/ops-cli.js`, and the same in a checkout: `packages/cli/dist/cli.js`).
 */
const binaryOfPath = (parts: readonly string[]): string | undefined => {
  if (parts.length < 2) return undefined;
  const file = (parts[parts.length - 1] ?? "").toLowerCase();
  if (!/\.(m?js|cjs)$/.test(file)) return undefined;
  const dirs = parts.slice(0, -1).map((part) => withoutVersion(part).toLowerCase());
  if (file.startsWith("ops-cli.") && (dirs.includes("irontrellis-mcp-gateway") || dirs.join("/").includes("packages/mcp-gateway"))) return "irontrellis-mcp-ops";
  if (dirs.includes("irontrellis-hooks") || dirs.join("/").includes("packages/hooks/")) return file.startsWith("cli.") || file.startsWith("irontrellis-hook.") ? "irontrellis-hook" : undefined;
  if (dirs.includes("irontrellis") || dirs.join("/").includes("packages/cli/")) return file.startsWith("cli.") || file.startsWith("irontrellis.") ? "irontrellis" : undefined;
  return undefined;
};
// npm installs a bin as `name`, `name.cmd` and `name.ps1` on Windows, where command names are case-insensitive: every
// spelling is matched, in any case (a stricter tripwire on POSIX, where `IRONTRELLIS` would be another program).
// The name is taken both after shell unescaping and with quotes only stripped: `unquote` drops the backslashes of a
// Windows path (`C:\tools\irontrellis.cmd`), which are separators there, not escapes. A package spec's version suffix is
// ignored (`npx irontrellis@next`), and so is its scope (`@ramex-labs/irontrellis-hooks`).
const binaryOf = (token: string): string | undefined => {
  for (const spelling of [unquote(token), stripQuotes(token)]) {
    const parts = spelling.split(/[\\/]/);
    const name = withoutVersion(parts[parts.length - 1] ?? "");
    const bare = name.replace(/\.(m?js|cjs|cmd|bat|ps1|exe)$/i, "").toLowerCase();
    if (CONTROL_BINARIES.includes(bare)) return bare;
    const packaged = Object.hasOwn(PACKAGE_BINARIES, bare) ? PACKAGE_BINARIES[bare] : undefined;
    if (packaged !== undefined) return packaged;
    const target = binaryOfPath(parts);
    if (target !== undefined) return target;
  }
  return undefined;
};
const baseName = (token: string): string => (unquote(token).split(/[\\/]/).pop() ?? "").toLowerCase();

/**
 * The spellings of a shell command the tripwire matches: as written, and with shell quoting normalized so
 * that quoting cannot splice a name or a subcommand together:
 *   - POSIX: `$'…'` and `$"…"` become plain quotes, every `'` and `"` is deleted (`irontrel''lis`, `gr""ant`, `'gr'ant`),
 *     backslash escapes are resolved, and command substitutions (`$(…)`, backticks) and parentheses no longer split
 *     the command, so `node $(command -v irontrellis) grant` keeps the binary and the subcommand together;
 *   - Windows: `cmd` carets (`iron^trellis`) and PowerShell backticks (`iron\`trellis`) are deleted, quotes too, and
 *     backslashes are kept (they are path separators there).
 * A command is flagged when any spelling is. This is still a tripwire: a variable (`i=irontrellis; $i grant`), an
 * alias, a script written earlier or PowerShell string arithmetic is not seen (docs/SECURITY.md).
 */
export function commandSpellings(command: string): string[] {
  let posix = "";
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string, next = command[i + 1];
    if (c === "\\" && next !== undefined) { posix += next === "\n" ? " " : next; i += 1; continue; } // an escaped character is literal
    if (c === "$" && (next === "'" || next === "\"")) continue; // $'…' and $"…": quoting like '…' and "…"
    if (c === "'" || c === "\"") continue;
    if ((c === "$" || c === "<" || c === ">") && next === "(") { posix += " "; i += 1; continue; }
    if (c === "`" || c === "(" || c === ")") { posix += " "; continue; }
    posix += c;
  }
  const windows = command.replace(/[\^`'"]/g, "").replace(/\$\(|[()]/g, " ");
  return [...new Set([command, posix, windows, posix.replace(/\^/g, "")])];
}

/** Rule 2 on one spelling. */
function controlIn(command: string): string | undefined {
  for (const segment of command.split(SEGMENT)) {
    const tokens = segment.trim().split(/\s+/).filter((t) => t.length > 0);
    const at = tokens.findIndex((t) => binaryOf(t) !== undefined);
    if (at < 0) continue;
    const binary = binaryOf(tokens[at]!) as string;
    const rest = tokens.slice(at + 1).map(unquote);
    const sub = writingIn(rest);
    if (sub !== undefined) return `${binary} ${sub}`;
    // `echo grant | xargs irontrellis`: the arguments, subcommand included, come from xargs's input.
    if (tokens.slice(0, at).some((t) => baseName(t) === "xargs") && !rest.some((t) => !t.startsWith("-"))) return `${binary} (arguments from xargs)`;
  }
  return undefined;
}

/** Rule 2: does this shell command run an IronTrellis control command with a writing subcommand? */
export function controlCommand(command: string): string | undefined {
  for (const spelling of commandSpellings(command)) {
    const hit = controlIn(spelling);
    if (hit !== undefined) return hit;
    // Variable or alias indirection (`i=irontrellis; $i grant`, `alias it=irontrellis; it grant`): a
    // control program assigned to a name, and a writing subcommand anywhere in the same command.
    const assigned = /(?:^|[\s;&|(])(?:alias\s+)?[A-Za-z_][A-Za-z0-9_-]*=([^\s;&|()]+)/g;
    for (let m = assigned.exec(spelling); m !== null; m = assigned.exec(spelling)) {
      const binary = binaryOf(m[1]!);
      if (binary === undefined) continue;
      const sub = writingIn(spelling.slice(m.index + m[0].length).split(/[\s;&|()]+/).map(unquote));
      if (sub !== undefined) return `${binary} ${sub} (through a variable or alias)`;
    }
  }
  return undefined;
}

/**
 * Beyond the programs, what reaches an ssh-agent or Vault without them: `ssh-keygen -Y sign` (signs
 * through the agent), anything naming `SSH_AUTH_SOCK` (socat, nc, a script's raw socket), and anything naming the Vault
 * token or the Transit sign path (`VAULT_TOKEN`, `X-Vault-Token`, `.vault-token`, `…/sign/…` under `/v1/`). Best effort.
 */
export const SSH_AGENT_PATTERNS: readonly RegExp[] = Object.freeze([/\bssh-keygen(?:\.exe)?\b[^;&|]*\s-Y\s*sign\b/, /SSH_AUTH_SOCK/]);
export const VAULT_PATTERNS: readonly RegExp[] = Object.freeze([/VAULT_TOKEN/, /X-Vault-Token/i, /\.vault-token\b/, /\/v1\/\S*\/sign\//, /\btransit\/sign\//]);
const matchesAny = (command: string, patterns: readonly RegExp[]): boolean => commandSpellings(command).some((spelling) => patterns.some((pattern) => pattern.test(spelling)));

/** Rule 2, custody: does this shell command run `ssh-add` (or another of `binaries`, in any spelling the tripwire sees)? */
export function custodyCommand(command: string, binaries: readonly string[] = CUSTODY_BINARIES): string | undefined {
  for (const spelling of commandSpellings(command)) {
    // Variable indirection of a known program (`s=ssh-add; $s -D`, `export V=vault`): the name as an assignment's value.
    const assigned = new RegExp(`(?:^|[\\s;&|(])[A-Za-z_][A-Za-z0-9_]*=(?:\\S*[\\\\/])?(${binaries.map((b) => b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})(?:\\.exe)?(?=$|[\\s;&|)])`).exec(spelling);
    if (assigned !== null) return assigned[1];
    for (const segment of spelling.split(SEGMENT)) {
      const hit = segment.trim().split(/\s+/).map((token) => baseName(token).replace(/\.exe$/, "")).find((name) => binaries.includes(name));
      if (hit !== undefined) return hit;
    }
  }
  return undefined;
}

/**
 * A shell tool's command (command, else cmd): a string, or a list of strings joined. MR-460 (3): a command that is neither (an
 * object, a number, a list holding anything but strings) cannot be read as a command: refused, never taken as no command.
 * No command at all: [] (the tool's other strings are then checked as any other tool's).
 */
const shellCommands = (toolInput: Readonly<Record<string, unknown>>): string[] => {
  const c = toolInput.command ?? toolInput.cmd;
  if (c === undefined) return [];
  if (typeof c === "string") return [c];
  if (Array.isArray(c) && c.every((x) => typeof x === "string")) return [c.join(" ")];
  throw new InspectionIncomplete("the shell command (tool_input.command) is not text or a list of strings");
};


// ---------------------------------------------------------------- heredocs (MR-461 (iii))

/**
 * MR-461 (iii): commands whose standard input is data, never run. A heredoc body one of them reads is content: the command
 * line, its redirection targets and the paths it names are inspected, the body is not (it is checked as written by rule 1's
 * names only). Pinned by a test; any other program reading a heredoc runs it or may (below).
 */
export const HEREDOC_DATA_SINKS: readonly string[] = Object.freeze(["cat", "tee", "base64", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "fgrep", "jq"]);
/** MR-461 (iii): shells: a heredoc body one of them reads is shell code, inspected as commands (the same rules and limit). */
export const HEREDOC_SHELLS: readonly string[] = Object.freeze(["sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "pwsh", "powershell", "cmd"]);
type HeredocView = Readonly<{ text: string; content: readonly string[]; code: readonly Readonly<{ program: string; body: string }>[] }>;
/** The program a segment runs (after runners and assignments), lower case, no .exe. */
const segmentProgram = (segment: string): string => { const tokens = shellWords(segment); return tokens.length === 0 ? "" : programAndArgs(tokens)[0]; };
const isSeparator = (c: string | undefined): boolean => c === undefined || /[;&|\n`()]/.test(c);
/** The segment of `text` around [from, to) (between command separators), without that range, and where it starts and ends. */
const segmentAround = (text: string, from: number, to: number): Readonly<{ segment: string; a: number; b: number }> => {
  let a = from; while (a > 0 && !isSeparator(text[a - 1])) a -= 1;
  let b = to; while (b < text.length && !isSeparator(text[b])) b += 1;
  return { segment: text.slice(a, from) + " " + text.slice(to, b), a, b };
};
/** MR-463 (3): the most data commands a heredoc's body is followed through in one pipe; past it the reader is not known. */
const HEREDOC_MAX_PIPE = 64;
/**
 * MR-461 (iii): who reads a heredoc's body in the end. The program of its segment; when that is a data command whose output
 * is piped (|), the next program in the pipe, and so on; a data command whose output is captured (inside $(…), `…` or a
 * process substitution) gives it to a program this reading does not see: "" (refused as code). Returns the data command's
 * name when the body only ever reaches data commands. MR-463 (3): a pipe of more than HEREDOC_MAX_PIPE data commands is not
 * followed to its end: refused (InspectionIncomplete), never taken as its last data command.
 */
const heredocReader = (text: string, from: number, to: number): string => {
  let { segment, a, b } = segmentAround(text, from, to);
  let program = segmentProgram(segment);
  const captured = (): boolean => { const left = text.slice(0, a).trimEnd(); return /(?:\$\(|[<>]\(|`)$/.test(left) || /^\s*[)`]/.test(text.slice(b)); };
  for (let seen = 1; HEREDOC_DATA_SINKS.includes(program); seen += 1) {
    if (seen > HEREDOC_MAX_PIPE) throw new InspectionIncomplete(`a heredoc's body is piped through more than ${HEREDOC_MAX_PIPE} data commands (IronTrellis follows a pipe that far to find what reads it)`);
    if (captured()) return "";
    if (!(text[b] === "|" && text[b + 1] !== "|")) return program;
    let c = b + 1; while (c < text.length && !isSeparator(text[c])) c += 1;
    segment = text.slice(b + 1, c); a = b + 1; b = c;
    program = segmentProgram(segment);
  }
  return program;
};
/** MR-463 (2): the advice every refusal of an unquoted heredoc body ends with. */
const QUOTE_THE_DELIMITER = "(quote the delimiter, as in <<'EOF', to keep the body as written)";
const UNREADABLE_SUBSTITUTION = (): InspectionIncomplete => new InspectionIncomplete(`a heredoc whose delimiter is not quoted runs a command substitution IronTrellis cannot read to its end ${QUOTE_THE_DELIMITER}`);
/** MR-463 (2): where a backquoted command substitution that starts at s[from] (after the opening backquote) ends. */
const backquoteEnd = (s: string, from: number): number => {
  for (let k = from; k < s.length; k += 1) { if (s[k] === "\\") k += 1; else if (s[k] === "`") return k; }
  throw UNREADABLE_SUBSTITUTION();
};
/** MR-463 (2): where a "…" string that starts at s[from] (after the opening quote) ends, its own substitutions read through. */
const doubleQuotedEnd = (s: string, from: number): number => {
  for (let k = from; k < s.length; k += 1) {
    const c = s[k];
    if (c === "\\") k += 1;
    else if (c === "\"") return k;
    else if (c === "`") k = backquoteEnd(s, k + 1);
    else if (c === "$" && s[k + 1] === "(") k = substitutionEnd(s, k + 2);
    else if (c === "$" && s[k + 1] === "{") k = braceEnd(s, k + 2);
  }
  throw UNREADABLE_SUBSTITUTION();
};
/** MR-463 (2): where a ${…} that starts at s[from] (after the brace) ends. */
const braceEnd = (s: string, from: number): number => {
  let depth = 0;
  for (let k = from; k < s.length; k += 1) {
    const c = s[k];
    if (c === "\\") k += 1;
    else if (c === "'") { const e = s.indexOf("'", k + 1); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e; }
    else if (c === "\"") k = doubleQuotedEnd(s, k + 1);
    else if (c === "`") k = backquoteEnd(s, k + 1);
    else if (c === "$" && s[k + 1] === "(") k = substitutionEnd(s, k + 2);
    else if (c === "{") depth += 1;
    else if (c === "}") { if (depth === 0) return k; depth -= 1; }
  }
  throw UNREADABLE_SUBSTITUTION();
};
/**
 * MR-463 (2): where a $(…) that starts at s[from] (after the parenthesis) ends, read as shell code: quotes, escapes, nested
 * substitutions, ${…} and comments. Its text is then refused when it holds what this reading does not follow (a case
 * statement, whose patterns close with ")", a heredoc, or $'…' quoting): never read to a wrong end.
 */
function substitutionEnd(s: string, from: number): number {
  let depth = 0, wordStart = true;
  for (let k = from; k < s.length; k += 1) {
    const c = s[k] as string;
    if (c === "\\") { k += 1; wordStart = false; continue; }
    if (c === "'") { const e = s.indexOf("'", k + 1); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e; wordStart = false; continue; }
    if (c === "\"") { k = doubleQuotedEnd(s, k + 1); wordStart = false; continue; }
    if (c === "`") { k = backquoteEnd(s, k + 1); wordStart = false; continue; }
    if (c === "$" && s[k + 1] === "(") { k = substitutionEnd(s, k + 2); wordStart = false; continue; }
    if (c === "$" && s[k + 1] === "{") { k = braceEnd(s, k + 2); wordStart = false; continue; }
    if (c === "#" && wordStart) { const e = s.indexOf("\n", k); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e - 1; continue; }
    if (c === "(") depth += 1;
    else if (c === ")") {
      if (depth === 0) {
        const inner = s.slice(from, k);
        if (/(?:^|[\s;&|(])case(?=\s|$)/.test(inner) || inner.includes("<<") || inner.includes("$'")) throw UNREADABLE_SUBSTITUTION();
        return k;
      }
      depth -= 1;
    }
    wordStart = /[\s;&|()]/.test(c);
  }
  throw UNREADABLE_SUBSTITUTION();
}
/**
 * MR-463 (2): an unquoted heredoc body is expanded by the shell that runs the command before any program reads it (POSIX: no
 * part of the delimiter quoted). Returns the command substitutions it runs ($(…) and `…`), each to be inspected as shell
 * commands. Refused (InspectionIncomplete): a parameter expansion ($NAME, ${…}, $1, $@, …) or an arithmetic one ($((…))),
 * which cannot be resolved here, a substitution not read to its end, and a line ending in an unescaped backslash, which the
 * shell joins to the next line (so the body may end at another line than the one this reading takes). \$, \` and \\ are
 * literal characters. A body with no $ and no backquote expands nothing.
 */
function bodyExpansions(body: string): string[] {
  const runs: string[] = [];
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i], next = body[i + 1];
    if (c === "\\") {
      if (next === undefined || next === "\n" || next === "\r") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted has a line ending in a backslash, which the shell joins to the next line ${QUOTE_THE_DELIMITER}`);
      if (next === "$" || next === "`" || next === "\\") i += 1;
      continue;
    }
    if (c === "`") { const end = backquoteEnd(body, i + 1); runs.push(body.slice(i + 1, end).replace(/\\([\\`$])/g, "$1")); i = end; continue; }
    if (c !== "$") continue;
    if (next === "(" && body[i + 2] === "(") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands an arithmetic expression ($((...))) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    // MR-471: bash's (and zsh's) older bracket arithmetic, $[...].
    if (next === "[") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands an arithmetic expression ($[...]) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    if (next === "(") { const end = substitutionEnd(body, i + 2); runs.push(body.slice(i + 2, end)); i = end; continue; }
    if (next !== undefined && /[A-Za-z0-9_{@*#?$!-]/.test(next)) throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands a variable ($NAME or \${...}) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    // MR-471: a $ is a literal character only before what /bin/bash and /bin/zsh both leave alone in an unquoted heredoc body
    // (checked on macOS, receipts mr471/heredoc-forms): the body's end, white space, ' " . , / : % ] } ) ; < > | & \ and a
    // backquote (read on its own above). Anything else ($= $~ $^ $+ are zsh parameter forms; any other character) is a form
    // this reading does not know: refused, never taken as text.
    if (next === undefined || /[\s'".,/:%\]});<>|&\\`]/.test(next)) continue;
    throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted has a $ form IronTrellis does not read in its body (${JSON.stringify("$" + next)}), which the shell may expand ${QUOTE_THE_DELIMITER}`);
  }
  return runs;
}
/**
 * MR-461 (iii): a shell command's heredocs (<<WORD, <<'WORD', <<"WORD", <<\WORD, <<-WORD), each delimited exactly: the body
 * runs from the line after the operator's line to a line that is exactly WORD (for <<-, after leading tabs). Returns the
 * command with every body and terminator line removed, and the bodies by what reads them; undefined when there is none, or
 * when one is not delimited exactly (unterminated, or no word), which then stays under the length rule as written.
 * MR-463 (2): a body is as written only when some part of its word is quoted ('EOF', "EOF", \EOF, E'O'F); an unquoted body is
 * expanded first (bodyExpansions): each command substitution in it is a shell's code, and so is the whole body when it has one
 * (its quotes are characters there, so they cannot hide a command from the reading), whoever reads it in the end.
 */
function heredocView(command: string): HeredocView | undefined {
  const n = command.length;
  let text = "", quote: string | undefined, found = false, i = 0;
  let pending: { delim: string; dash: boolean; quoted: boolean; from: number; to: number }[] = [];
  const content: string[] = [], code: { program: string; body: string }[] = [];
  while (i < n) {
    const c = command[i] as string;
    if (quote !== undefined) {
      text += c;
      if (c === quote) quote = undefined; else if (c === "\\" && quote === "\"" && i + 1 < n) { text += command[i + 1]; i += 1; }
      i += 1; continue;
    }
    if (c === "\\" && i + 1 < n && command[i + 1] !== "\n") { text += c + command[i + 1]; i += 2; continue; }
    if (c === "'" || c === "\"") { quote = c; text += c; i += 1; continue; }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<" && command[i - 1] !== "<") {
      let j = i + 2, dash = false;
      if (command[j] === "-") { dash = true; j += 1; }
      while (command[j] === " " || command[j] === "\t") j += 1;
      let delim = "", k = j, bad = false, quoted = false;
      while (k < n && !/[\s;&|<>()`]/.test(command[k] as string)) {
        const d = command[k] as string;
        if (d === "'" || d === "\"") { const close = command.indexOf(d, k + 1); if (close < 0) { bad = true; break; } delim += command.slice(k + 1, close); quoted = true; k = close + 1; continue; }
        if (d === "\\" && k + 1 < n) { delim += command[k + 1]; quoted = true; k += 2; continue; }
        delim += d; k += 1;
      }
      if (bad || delim === "") return undefined;
      const from = text.length;
      text += " ".repeat(k - i); // the operator and its word are not part of the command's words
      pending.push({ delim, dash, quoted, from, to: text.length });
      found = true; i = k; continue;
    }
    if (c === "\n" && pending.length > 0) {
      let pos = i + 1;
      for (const h of pending) {
        const start = pos;
        let end = -1;
        for (;;) {
          const nl = command.indexOf("\n", pos), lineEnd = nl < 0 ? n : nl;
          const line = command.slice(pos, lineEnd).replace(/\r$/, "");
          if ((h.dash ? line.replace(/^\t+/, "") : line) === h.delim) { end = pos; pos = nl < 0 ? n : nl + 1; break; }
          if (nl < 0) break;
          pos = nl + 1;
        }
        if (end < 0) return undefined; // unterminated: not delimited exactly
        const body = command.slice(start, end);
        const program = heredocReader(text, h.from, h.to);
        const runs = h.quoted ? [] : bodyExpansions(body);
        const posixShell = HEREDOC_SHELLS.includes(program) && !["pwsh", "powershell", "cmd"].includes(program);
        if (runs.length > 0) code.push(...runs.map((run) => ({ program: "sh", body: run })), ...(posixShell ? [] : [{ program: "sh", body }]));
        if (!HEREDOC_DATA_SINKS.includes(program)) code.push({ program, body });
        else if (runs.length === 0) content.push(body);
      }
      pending = [];
      text += "\n"; i = pos; continue;
    }
    text += c; i += 1;
  }
  if (pending.length > 0) return undefined; // an operator with no body line after it
  return found ? { text, content, code } : undefined;
}
/** MR-461 (iii): the heredoc bodies that are code and are not a shell's: never inspected, so refused. */
const interpretedHeredoc = (view: HeredocView | undefined): void => {
  const other = view?.code.find((c) => !HEREDOC_SHELLS.includes(c.program));
  if (other !== undefined) throw new InspectionIncomplete(`a heredoc is read by ${other.program === "" ? "a program IronTrellis cannot name" : other.program}, which may run it as code IronTrellis cannot check`);
};
/** A shell tool's command as the rules read it: heredoc bodies apart (PowerShell has no heredocs: as written). */
const commandView = (toolName: string, command: string): HeredocView | undefined => (POWERSHELL_TOOLS.includes(toolName) ? undefined : heredocView(command));

// ---------------------------------------------------------------- Claude Code's own configuration (rule 3)

/** Claude Code's settings files that hold hooks and enabled plugins: the user's (in CLAUDE_CONFIG_DIR when set), the project's, the local one. */
export const claudeSettingsFiles = (project: string, env: Env = process.env): readonly string[] =>
  [join(claudeConfigDir(env), "settings.json"), resolve(project, ".claude", "settings.json"), resolve(project, ".claude", "settings.local.json")];
/** Codex's user directory: CODEX_HOME when set (absolute), else ~/.codex (as setup.ts codexConfigFiles reads it). */
export const codexHomeDir = (env: Env = process.env): string => {
  const dir = env.CODEX_HOME;
  return dir !== undefined && dir !== "" && isAbsolute(dir) ? resolve(dir) : resolve(userHome(env), ".codex");
};
/** Under Codex's user directory, the data Codex itself keeps (session rollouts, logs): left out of the .codex name rule. */
export const CODEX_DATA_DIRS: readonly string[] = Object.freeze(["sessions", "archived_sessions", "log", "logs"]);
/** Under the user's Claude Code directory, the data Claude Code itself has the agent write with its file tools: auto memory and transcripts, plans, todos. */
export const CLAUDE_DATA_DIRS: readonly string[] = Object.freeze(["projects", "plans", "todos"]);
/**
 * Tools that write nothing themselves, so may name Claude Code's configuration (reading it, searching it, mentioning it
 * in a todo or in a subagent's prompt, whose own tool calls come through this guard). An explicit list.
 */
/**
 * MR-460 (3), MR-461 (i): the strings of a tool's input that are content, not paths: every string under a CONTENT_KEYS key (any
 * depth), none of whose occurrences is under another key. Such a value is read word by word while the call's limit allows,
 * and past it checked as written (names, configuration spellings): never refused for its length (file tools treat these keys
 * as content already).
 */
function contentOnlyStrings(toolInput: unknown): ReadonlySet<string> {
  const content = new Set<string>(), other = new Set<string>();
  const walk = (v: unknown, underContent: boolean, depth: number): void => {
    if (depth > INSPECT_MAX_DEPTH) return;
    if (typeof v === "string") { (underContent ? content : other).add(v); return; }
    if (Array.isArray(v)) { for (const x of v) walk(x, underContent, depth + 1); return; }
    if (v !== null && typeof v === "object") for (const [k, x] of Object.entries(v)) walk(x, underContent || CONTENT_KEYS.has(k), depth + 1);
  };
  walk(toolInput, false, 0);
  return new Set([...content].filter((s) => !other.has(s)));
}
/**
 * MR-460 (3), MR-461 (iii): how a call's values are read. raw: the values rule 1 reads (a shell command with heredocs split by
 * heredocView: its command lines, its shells' bodies, its data commands' bodies). asWritten: the values checked as written
 * (names, configuration spellings), not word by word: data-command heredoc bodies; content (contentOnlyStrings) and the values
 * of a tool that names no file (NO_PATH_TOOLS) once they pass the call's limit. Any other value past the limit, alone (TOO_LONG)
 * or with the call's other values read word by word (TOO_MUCH), is refused: those count first, then content, keys never.
 */
function readingPlan(toolName: string, toolInput: Readonly<Record<string, unknown>>): Readonly<{ raw: readonly string[]; asWritten: ReadonlySet<string>; view: HeredocView | undefined }> {
  const literal = FILE_TOOLS.includes(toolName) || PATCH_TOOLS.includes(toolName);
  const shellCommand = SHELL_TOOLS.includes(toolName) ? shellCommands(toolInput) : [];
  const view = shellCommand.length > 0 ? commandView(toolName, shellCommand.join(" ")) : undefined;
  interpretedHeredoc(view);
  const given = toolInput.command ?? toolInput.cmd;
  const commandParts = new Set(view === undefined ? [] : Array.isArray(given) ? given as string[] : [String(given)]);
  const raw = view === undefined ? inspected(toolName, toolInput)
    : [...inspected(toolName, toolInput).filter((s) => !commandParts.has(s)), view.text, ...view.code.map((c) => c.body), ...view.content];
  const asWritten = new Set<string>(view?.content ?? []);
  if (literal) return { raw, asWritten, view };
  const content = contentOnlyStrings(toolInput), keys = objectKeys(toolInput);
  const contentLike = (s: string): boolean => NO_PATH_TOOLS.includes(toolName) || content.has(s);
  let budget = cap();
  for (const s of [...raw.filter((x) => !contentLike(x)), ...raw.filter(contentLike)]) {
    if (keys.has(s) || asWritten.has(s)) continue;
    if (s.length > budget) {
      if (contentLike(s)) { asWritten.add(s); continue; }
      throw new InspectionIncomplete(s.length > cap() ? TOO_LONG() : TOO_MUCH());
    }
    budget -= s.length;
  }
  return { raw, asWritten, view };
}
/** Every key of an input's objects (any depth up to INSPECT_MAX_DEPTH). */
function objectKeys(value: unknown, out: Set<string> = new Set(), depth = 0): Set<string> {
  if (depth > INSPECT_MAX_DEPTH) return out;
  if (Array.isArray(value)) for (const x of value) objectKeys(x, out, depth + 1);
  else if (value !== null && typeof value === "object") for (const [k, x] of Object.entries(value)) { out.add(k); objectKeys(x, out, depth + 1); }
  return out;
}
/** MR-460 (3): tools whose input names no local file they act on (a subagent's own tool calls come through this guard). */
const NO_PATH_TOOLS: readonly string[] = Object.freeze(["WebFetch", "WebSearch", "TodoWrite", "TodoRead", "Task", "Agent", "AskUserQuestion", "ExitPlanMode", "EnterPlanMode", "ToolSearch", "Skill"]);
export const NO_WRITE_TOOLS: readonly string[] = Object.freeze([
  "Read", "Glob", "Grep", "LS", "NotebookRead", "WebFetch", "WebSearch", "TodoWrite", "TodoRead", "Task", "Agent", "AskUserQuestion",
  "ExitPlanMode", "EnterPlanMode", "ToolSearch", "Skill",
]);

/**
 * MR-458 (b): the words of a command as cmd or PowerShell reads them: single and double quotes honoured ('' inside '…' is one
 * '), a backslash is a
 * character (a path separator), PowerShell's escape (a backtick) keeps the next character, `^` (cmd's escape) is dropped.
 */
export function windowsShellWords(command: string): string[] {
  const out: string[] = [];
  let word = "", inWord = false, quote: string | undefined;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string;
    if (quote !== undefined) {
      if (c === quote && quote === "'" && command[i + 1] === "'") { word += "'"; i += 1; } // PowerShell: '' in '…' is one '
      else if (c === quote) quote = undefined; else if (c === "`" && quote === "\"" && i + 1 < command.length) { word += command[i + 1]; i += 1; } else word += c;
      continue;
    }
    if (c === "'" || c === "\"") { quote = c; inWord = true; continue; }
    if ((c === "`" || c === "^") && i + 1 < command.length) { word += command[i + 1]; i += 1; inWord = true; continue; }
    if (/\s/.test(c)) { if (inWord) out.push(word); word = ""; inWord = false; continue; }
    word += c; inWord = true;
  }
  if (inWord) out.push(word);
  return out;
}
/** The words of a shell command or hook entry, with single and double quotes honoured (no expansion). */
export function shellWords(command: string): string[] {
  const out: string[] = [];
  let word = "", inWord = false, quote: string | undefined;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string;
    if (quote !== undefined) { if (c === quote) quote = undefined; else if (c === "\\" && quote === "\"" && i + 1 < command.length) { word += command[i + 1]; i += 1; } else word += c; continue; }
    if (c === "'" || c === "\"") { quote = c; inWord = true; continue; }
    if (c === "\\" && i + 1 < command.length) { word += command[i + 1]; i += 1; inWord = true; continue; }
    if (/\s/.test(c)) { if (inWord) out.push(word); word = ""; inWord = false; continue; }
    word += c; inWord = true;
  }
  if (inWord) out.push(word);
  return out;
}
/**
 * Earlier Claude Code entries ran `/bin/sh -c '<wrapper>' <node> <launcher> claude-code <Event>`.
 * Keep this form for recognizing older entries during upgrades. Missing Node or launcher files gave
 * exit 2 for PreToolUse and exit 1 for other events. For PreToolUse, the wrapper also translated
 * a nonzero child exit to exit 2. See `accountHostProgram` for current direct entries on macOS and Linux.
 */
const oldClaudeWrapper = `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { [ "$3" = PreToolUse ] && exit 2; exit 1; }; if [ "$3" = PreToolUse ]; then "$0" "$@"; s=$?; [ "$s" -eq 0 ] || [ "$s" -eq 2 ] || s=2; exit "$s"; fi; exec "$0" "$@"`;
// Recognize both earlier forwarding forms for upgrade only.
function previousWrapper(guardEvents: readonly string[], previous = false): string {
  const events = guardEvents.join("|");
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const forward = 'forward() { trap "" TERM INT HUP; p=${child:-$!}; if [ -n "$p" ]; then kill -"$1" "$p" 2>/dev/null; for i in 1 2 3 4 5 6 7 8; do kill -0 "$p" 2>/dev/null || break; /bin/sleep 0.075 2>/dev/null || break; done; kill -KILL "$p" 2>/dev/null; wait "$p" 2>/dev/null; fi; exit 2; }';
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  const run = 'exec 3<&0; "$0" "$@" <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; s=$?; trap - TERM INT HUP';
  const start = `case "$3" in ${events}) child=; ${forward}; ${traps};`;
  const rest = `esac; ${check} || exit 1; exec "$0" "$@"`;
  if (previous) return `${start} ${check} || exit 2; ${run}; [ "$s" -eq 0 ] && exit 0; exit 2;; ${rest}`;
  const refuse = 'startup() { printf "%s\\n" "IronTrellis could not start the hook. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  return `${start} ${refuse}; ${check} || startup; ${run}; case "$s" in 0) exit 0;; 126|127) startup;; *) exit 2;; esac;; ${rest}`;
}
// Tool checks keep the host's stdin and preserve a completed 0 or 2.
// Codex needs a reason on stderr for any other child result. Keep the
// same entry grammar in the standalone CLI for exact route recognition.
function installedWrapper(guardEvents: readonly string[], codex = false, clean = false): string {
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const startup = 'startup() { printf "%s\\n" "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  const finish = `finish() { trap "" TERM INT HUP; case "$1" in 0|2) exit "$1";; *) ${codex ? "startup" : "exit 2"};; esac; }`;
  // Forward at most once. Keep the wait status even if the child finished
  // before the trap ran. The grace period leaves time to reap a stuck child.
  const forward = [
    'forward() { trap "" TERM INT HUP;',
    '[ -z "$result" ] || finish "$result";',
    'p=${child:-$!}; [ -n "$p" ] || startup;',
    'if kill -"$1" "$p" 2>/dev/null; then',
    'for i in 1 2 3 4 5 6 7 8; do',
    'kill -0 "$p" 2>/dev/null || break;',
    '/bin/sleep 0.075 </dev/null >/dev/null 2>&1 || break;',
    'done;',
    'if kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null; fi;',
    'fi;',
    'wait "$p" 2>/dev/null; finish "$?"; }',
  ].join(" ");
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  // The wrapper's own shell may add names. Start Node with precisely
  // the same fixed environment as the wrapper on the new entry form.
  const invoke = (clean ? GUARD_EXEC_PREFIX.join(" ") + " " : "") + '"$0" "$@"';
  const run = `exec 3<&0; ${invoke} <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; result=$?; finish "$result"`;
  return `case "$3" in ${guardEvents.join("|")}) child=; result=; ${startup}; ${finish}; ${forward}; ${traps}; ${check} || startup; ${run};; esac; ${check} || exit 1; exec ${invoke}`;
}
/** The first command starts a fixed shell in an empty environment. Its
 * program is part of the script, never a host-supplied argument. The
 * shell assigns the first host word (Node) to $0 and the rest to $@. */
export function claudeEntryScript(): string {
  const body = [
    'refuse() { printf "%s\\n" "' + ACCOUNT_REFUSAL + '" >&2; exit 2; }',
    '[ "$#" -eq 4 ] && [ "$2" = claude-code ] || refuse',
    'case "$0" in /*) ;; *) refuse ;; esac',
    'case "$1" in /*/bin/irontrellis-hook.mjs|/*/bin/irontrellis-hook-client.mjs) ;; *) refuse ;; esac',
    'case "$3" in ' + Object.keys(HOOK_TIMEOUTS["claude-code"]).join("|") + ') ;; *) refuse ;; esac',
    'case "$4" in ' + entryArgument("user") + "|" + entryArgument("project") + ') ;; *) refuse ;; esac',
    installedWrapper(GUARD_EVENTS["claude-code"], false, true),
  ].join("\n");
  return "#!/bin/sh\nexec " + GUARD_EXEC_PREFIX.join(" ") + ' /bin/sh -c ' + shellQuote(body) + ' "$@"\n';
}

/** Render one approved POSIX direct or client entry. Neither the old
 * installer nor the Windows entry writer calls this function. */
export function accountHostProgram(
  row: Pick<AccountEntry, "host" | "scope" | "route" | "runtime" | "launcher">,
  event: string, home: string,
): Readonly<{ command: string; args?: readonly string[] }> {
  const { host, scope, route, runtime, launcher } = row;
  if ((process.platform !== "darwin" && process.platform !== "linux") ||
    !Object.hasOwn(HOOK_TIMEOUTS, host) || !Object.hasOwn(HOOK_TIMEOUTS[host], event) ||
    (route !== "hook" && route !== "client") || (scope !== "user" && scope !== "project") ||
    ![runtime, launcher.path].every(p => isAbsolute(p) && !HOOK_PATH_UNSAFE.test(p) && !/[\x00-\x1f\x7f]/.test(p))) {
    throw new HookError("The account hook entry could not be prepared.");
  }
  const tail = [runtime, launcher.path, host, event, entryArgument(scope)];
  if (host === "claude-code") {
    if (!isAbsolute(home) || resolve(home) !== home || /[\x00-\x1f\x7f]/.test(home))
      throw new HookError("The account hook entry could not be prepared.");
    return Object.freeze({ command: claudeEntryPath(home), args: Object.freeze(tail) });
  }
  // In the single command string, sh assigns the runtime to $0. Require
  // the other four words before selecting either branch by event.
  const arity = '[ "$#" -eq 4 ] || { printf "%s\\n" "' + ACCOUNT_REFUSAL + '" >&2; exit 2; }; ';
  const wrapper = arity + installedWrapper(GUARD_EVENTS[host], host === "codex", true);
  const [command, ...prefix] = GUARD_EXEC_PREFIX;
  const args = Object.freeze([...prefix, "/bin/sh", "-c", wrapper, ...tail]);
  return Object.freeze({ command: "exec " + [command, ...args].map(shellQuote).join(" ") });
}
export const HOOK_WRAPPER = installedWrapper(["PreToolUse"]);
/** Install can update an earlier entry. Only current wrappers count as a hook route. */
export const EARLIER_HOOK_WRAPPERS: readonly string[] = Object.freeze([
  previousWrapper(["PreToolUse"]), previousWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]),
  previousWrapper(["PreToolUse"], true), previousWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"], true),
  oldClaudeWrapper, oldHostWrapper(["PreToolUse"]),
  oldHostWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]), `[ -x "$0" ] && [ -f "$1" ] || { [ "$3" = PreToolUse ] && exit 2; exit 1; }; exec "$0" "$@"`]);
/** Characters a node or launcher path in a hook entry may not contain (the shell would read them). */
export const HOOK_PATH_UNSAFE = /[$`"'\\\n\r;&|<>(){}*?[\]!#~]/;
/**
 * MR-439 item 4 (F-C): on win32 a drive path (`X:\…`, no other colon) has backslashes for separators, so it is judged by
 * HOOK_PATH_UNSAFE without the backslash; every other character is refused there as on POSIX.
 */
const WIN32_DRIVE_PATH = /^[A-Za-z]:\\[^:]*$/;
export const HOOK_PATH_UNSAFE_DRIVE = /[$`"'\n\r;&|<>(){}*?[\]!#~]/;
// >>> the hook-entry rule (MR-448): packages/cli/src/doctor.ts holds the same text between these markers; doctor.test compares them.
/** Why a node or launcher path may not be named in a hook entry (each reason its own code), with the plain text. */
export type HookPathRefusal = Readonly<{ code: "HOOK_PATH_UNSAFE" | "HOOK_PATH_UNC" | "HOOK_PATH_OUTSIDE_PROFILE" | "HOOK_PATH_LINKED" | "HOOK_PATH_UNREADABLE" | "HOOK_PATH_UNRESOLVED" | "HOOK_NODE_OTHER_FILE" | "HOOK_NODE_OTHER_PATH"; text: string }>;
/** A file's identity: its volume, its file index on that volume and its size (Windows: volume serial number and file id). */
export type HookFileIdentity = Readonly<{ dev: bigint; ino: bigint; size: bigint }>;
/** The file-system reads the win32 checks make (a seam for tests); undefined: the read failed, which is never taken as success (MR-448). */
export type HookPathFs = Readonly<{ isLink: (path: string) => boolean | undefined; realpath: (path: string) => string | undefined; identity: (path: string) => HookFileIdentity | undefined }>;
const NATIVE_HOOK_PATH_FS: HookPathFs = Object.freeze({
  // Node's lstat reports a Windows junction as a symbolic link too.
  isLink: (p: string) => { try { return lstatSync(p).isSymbolicLink(); } catch { return undefined; } },
  realpath: (p: string) => { try { return realpathSync.native(p); } catch { return undefined; } },
  identity: (p: string) => { try { const s = statSync(p, { bigint: true }); return s.isFile() ? { dev: s.dev, ino: s.ino, size: s.size } : undefined; } catch { return undefined; } },
});
/** The account's own profile folder: on Windows the one its sign-in token names (os.userInfo, never USERPROFILE or HOME); undefined when the OS gives none. */
export const accountProfile = (): string | undefined => { try { const home = userInfo().homedir; return home === "" ? undefined : home; } catch { return undefined; } };
/** A win32 path for comparing: one separator, none at the end, one case (Windows compares names without case). */
const win32Key = (p: string): string => p.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
/**
 * Why `path` may not be named as the node or launcher of a hook entry; undefined when it may. POSIX: a shell character
 * (HOOK_PATH_UNSAFE), nothing else. win32 (MR-439 item 4), in this order: a UNC path (`\\server\share`, `\\?\`, `\\.\`);
 * a shell character (a drive path's backslashes are separators); for the launcher only (MR-440 item 2), a path outside the
 * account's own profile (`profile`, default accountProfile(); `.` and `..` segments count as outside); a junction or
 * symbolic link at any component, or a real path that differs from the path as written. MR-448: every component's lstat
 * and the realpath must succeed; a failed read is HOOK_PATH_UNREADABLE or HOOK_PATH_UNRESOLVED, never a pass. `role`
 * "node": the interpreter, which may be outside the profile (its folder's ACL is not checked).
 */
export function hookPathRefusal(path: string, profile?: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, role: "launcher" | "node" = "launcher"): HookPathRefusal | undefined {
  const shown = JSON.stringify(path);
  const unsafe: HookPathRefusal = { code: "HOOK_PATH_UNSAFE", text: `${shown} has a character a shell would read ($, quotes, ;, |, …)` };
  if (process.platform !== "win32") return HOOK_PATH_UNSAFE.test(path) ? unsafe : undefined;
  if (/^[\\/]{2}/.test(path)) return { code: "HOOK_PATH_UNC", text: `${shown} is a network (UNC) path; on Windows a hook entry names a file on a local drive` };
  if (WIN32_DRIVE_PATH.test(path) ? HOOK_PATH_UNSAFE_DRIVE.test(path) : HOOK_PATH_UNSAFE.test(path)) return unsafe;
  const key = win32Key(path);
  // MR-440 item 2: only the launcher must be inside the profile; the node may be outside it (the MSI's C:\Program Files\nodejs).
  // That folder's ACL is not checked: trust in Program Files rests on admin ownership, which IronTrellis does not verify.
  const home = role === "launcher" ? profile ?? accountProfile() : undefined, homeKey = home === undefined ? "" : win32Key(home);
  if (role === "launcher" && (homeKey === "" || !key.startsWith(`${homeKey}\\`) || key.split("\\").some((s) => s === "." || s === ".."))) {
    return { code: "HOOK_PATH_OUTSIDE_PROFILE", text: `${shown} is outside your own profile folder (${home ?? "unknown"}); on Windows a hook entry names a launcher inside it` };
  }
  const linked = (at: string): HookPathRefusal => ({ code: "HOOK_PATH_LINKED", text: `${shown} goes through a junction or symbolic link (${at}); on Windows a hook entry names the folder itself` });
  for (let i = 1; i <= path.length; i += 1) {
    if (i < path.length && path[i] !== "\\" && path[i] !== "/") continue;
    const component = path.slice(0, i);
    if (/^[A-Za-z]:$/.test(component) || /[\\/]$/.test(component)) continue;
    const link = fs.isLink(component);
    if (link === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: ${component} could not be read, so it is not known to be free of junctions and links` };
    if (link) return linked(component);
  }
  const real = fs.realpath(path);
  if (real === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: its real path could not be read` };
  if (win32Key(real) !== key) return linked(real);
  return undefined;
}
/**
 * MR-448: why `node` may not be the interpreter of a Claude Code hook entry on Windows; undefined when it is the trusted
 * one. Positive identity: `node` passes hookPathRefusal as a node (no UNC path, no junction or link, every read made),
 * ends in .exe, and is the same file as the Node.js executable running this check (`running`, process.execPath): the same
 * resolved path and the same volume, file index and size. That proves the entry starts the very program that is running
 * IronTrellis's JavaScript, so it is Node; install writes that program (stableNode resolves to it), and the guard, the
 * statusline, choose and doctor run under it. It reads two stats and a realpath: no hash of node.exe and no process is
 * started, so the plugin's PreToolUse check stays cheap. A node.exe the check cannot match (another program, another copy, a
 * Node other than the one running) is not the route: the plugin keeps guarding. POSIX: the shell characters only, as before.
 */
/** Test seams for the hook-entry checks: the profile, the file-system reads and the running Node (defaults: the real ones). */
export type HookCheck = Readonly<{ profile?: string; fs?: HookPathFs; running?: string }>;
export function hookInterpreterRefusal(node: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, running: string = process.execPath): HookPathRefusal | undefined {
  const path = hookPathRefusal(node, undefined, fs, "node");
  if (path !== undefined || process.platform !== "win32") return path;
  const shown = JSON.stringify(node), realRunning = fs.realpath(running), theirs = fs.identity(running), mine = fs.identity(node), real = fs.realpath(node);
  if (realRunning === undefined || theirs === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: the Node.js running IronTrellis (${running}) could not be read` };
  if (mine === undefined || real === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: it could not be read as a file` };
  if (!/\.exe$/i.test(node)) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not a .exe, so it is not the Node.js running IronTrellis (${realRunning})` };
  if (mine.size !== theirs.size) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not the Node.js running IronTrellis (${realRunning}): it is another program` };
  if (win32Key(real) !== win32Key(realRunning) || mine.dev !== theirs.dev || mine.ino !== theirs.ino) {
    return { code: "HOOK_NODE_OTHER_PATH", text: `${shown} is not the node.exe running IronTrellis (${realRunning}): it is another file; run irontrellis-hook install claude-code --write with the Node.js you use` };
  }
  return undefined;
}
// <<< the hook-entry rule
/**
 * The wrappers for Codex and Cursor (KNOWN-ISSUES 60, roadmap A-019), testing the host's own guard events: the events a
 * failure must block with exit 2 (Codex: PreToolUse; Cursor: beforeShellExecution, beforeMCPExecution and preToolUse, whose
 * entries install also writes with failClosed). Codex 0.163.0 runs a hook command as `$SHELL -lc "<command>"`
 * (codex-rs/hooks/src/engine/command_runner.rs:384-410) and Cursor through a shell, so the single-quoted wrapper reaches
 * /bin/sh intact and nothing is looked up through PATH.
 */
export const hostHookWrapper = (guardEvents: readonly string[]): string => installedWrapper(guardEvents, guardEvents.length === 1 && guardEvents[0] === "PreToolUse");
function oldHostWrapper(guardEvents: readonly string[]): string {
  const events = guardEvents.join("|");
  // Every blocking exit carries a reason on stderr: Codex blocks on exit 2 only when stderr holds one (codex-rs
  // hooks/src/events/pre_tool_use.rs:259-275); a failed run there never blocks. A guard's own exit 2 gets a reason line
  // after whatever the guard printed (it may print nothing, or only whitespace: Astra's KI60-R1), and any other non-zero
  // exit becomes 2 with the failure line. The text holds no single quote (the entry single-quotes the wrapper).
  return `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { case "$3" in ${events}) echo "IronTrellis: the guard is missing ($0 or $1); refused" >&2; exit 2;; esac; exit 1; }; case "$3" in ${events}) "$0" "$@"; s=$?; if [ "$s" -eq 2 ]; then echo "IronTrellis: refused by the guard" >&2; elif [ "$s" -ne 0 ]; then echo "IronTrellis: the guard failed (exit $s); refused" >&2; s=2; fi; exit "$s";; esac; exec "$0" "$@"`;
}
export const CODEX_HOOK_WRAPPER = hostHookWrapper(["PreToolUse"]);
export const CURSOR_HOOK_WRAPPER = hostHookWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]);
/** The wrapper install writes for each host. */
export const HOOK_WRAPPERS: Readonly<Record<string, string>> = Object.freeze({ "claude-code": HOOK_WRAPPER, codex: CODEX_HOOK_WRAPPER, cursor: CURSOR_HOOK_WRAPPER });
export const hookEntryProgram = (node: string, launcher: string, wrapper: string = HOOK_WRAPPER): string => `/bin/sh -c '${wrapper}' ${shellQuote(node)} ${shellQuote(launcher)}`;
/** A path quoted for a POSIX shell when it needs it. */
export const shellQuote = (s: string): string => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);
/** The path below `home` as `~/…` for reading (POSIX only; elsewhere, or outside `home`, the path as is). */
export const homeShort = (p: string, home: string | undefined): string =>
  process.platform !== "win32" && home !== undefined && home.length > 1 && p.startsWith(`${home.replace(/\/+$/, "")}/`) ? `~${p.slice(home.replace(/\/+$/, "").length)}` : p;
/**
 * MR-458 (c)4 (the same rule as the cli's output.ts shellWord): a word of a command printed for Windows, in PowerShell's single
 * quotes unless it is bare-safe (/^[A-Za-z0-9_%+=:./-]+$/, the POSIX bare set without @ and the comma) and does not look like a
 * PowerShell number (/^[+-]?\.?[0-9]/: in argument mode PowerShell reads +7d as the decimal 7 and 1kb as 1024 before a native
 * program sees it; shared rule v2, the same as the cli's). Inside the quotes every
 * ' is doubled, and so is every curly single quote (U+2018 to U+201B), which PowerShell also reads as a quote; a backslash is a
 * character.
 */
export const powershellQuote = (s: string): string => (/^[A-Za-z0-9_%+=:./-]+$/.test(s) && !/^[+-]?\.?[0-9]/.test(s) ? s : powershellQuoted(s));
/** Always in PowerShell's single quotes (see powershellQuote). */
export const powershellQuoted = (s: string): string => `'${s.replace(/['\u2018-\u201B]/g, (q) => q + q)}'`;
/** A word of a printed command line: PowerShell's quoting on Windows, a POSIX shell's elsewhere. */
export const printedWord = (s: string): string => (onWindows() ? powershellQuote(s) : shellQuote(s));
/** A path for a command line the user may copy: `~/` (left unquoted, so the shell expands it) and the rest quoted when it needs it. */
export const shellPath = (p: string, home: string | undefined): string => {
  const short = homeShort(p, home);
  return short.startsWith("~/") ? `~/${shellQuote(short.slice(2))}` : printedWord(p);
};

/** MR-481: true when something is at `path` (links followed), false only on ENOENT or ENOTDIR, else the error's code. */
const configNameAt = (path: string): boolean | string => {
  try { statSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") return typeof code === "string" ? code : "unknown";
  }
  // MR-483: stat follows links, so ENOENT can mean a link whose target is missing: that is a configuration name in the
  // folder all the same (extracting into it could replace or follow it). Not there only when lstat finds nothing either.
  try { lstatSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return code === "ENOENT" || code === "ENOTDIR" ? false : typeof code === "string" ? code : "unknown";
  }
};
/** `program` (a bare name) on PATH, as the PATH entry spells it; undefined when absent. */
export function onPath(program: string, env: Env): string | undefined {
  for (const dir of (env.PATH ?? "").split(delimiter)) {
    if (dir === "" || !isAbsolute(dir)) continue;
    const candidate = join(dir, program);
    try { if (statSync(candidate).isFile()) return candidate; } catch { /* next */ }
  }
  return undefined;
}

/** The absolute programs of IronTrellis's hook entries in a settings file (`<node> <launcher> claude-code <Event>`). */
const hookPrograms = (file: string): string[] => {
  // MR-480: only a missing settings file (ENOENT; ENOTDIR: a component is not a folder) names no programs. One that is there
  // but cannot be loaded may name the interpreter and launcher the guard runs with: they would go unprotected, so the check
  // is refused (UNCHECKABLE_INPUT), never passed with fewer protected paths.
  let text: string;
  try { text = readRegularFile(file); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return [];
    throw new InspectionIncomplete(`the settings file ${file} cannot be loaded (${typeof code === "string" ? code : "it cannot be read"})`);
  }
  return parseHookPrograms(file, text);
};
const parseHookPrograms = (file: string, text: string): string[] => {
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { throw new InspectionIncomplete(`the settings file ${file} cannot be loaded (it is not valid JSON)`); }
  const hooks = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).hooks : undefined;
  if (hooks === null || typeof hooks !== "object") return [];
  const out: string[] = [];
  for (const groups of Object.values(hooks as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      const handlers = group !== null && typeof group === "object" ? (group as Record<string, unknown>).hooks : undefined;
      if (!Array.isArray(handlers)) continue;
      for (const h of handlers) {
        const command = h !== null && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string" ? (h as { command: string }).command : "";
        const words = shellWords(command);
        if (words.length >= 4 && words[words.length - 2] === "claude-code") out.push(...words.slice(0, -2).filter((w) => isAbsolute(w)));
        // MR-439 item 4: on win32 install writes the exec form, `{ command: <node>, args: [<launcher>, "claude-code", <Event>] }`.
        const args = process.platform === "win32" && h !== null && typeof h === "object" ? (h as Record<string, unknown>).args : undefined;
        if (Array.isArray(args) && args.length >= 3 && args[args.length - 2] === "claude-code") out.push(...[command, ...args.slice(0, -2)].filter((w): w is string => typeof w === "string" && isAbsolute(w)));
      }
    }
  }
  return out;
};

type Guarded = Readonly<{ protect: readonly Target[]; exempt: readonly Target[]; planted: readonly Target[]; uncertain: string | undefined; namesOnly?: true }>;
/** MR-464: Windows' default PATHEXT, used when the environment has none. */
export const WINDOWS_PATHEXT_DEFAULT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";
/** An environment variable; on Windows by any case (an environment copied into an object keeps Windows' own spelling, Path). */
const envValue = (env: Env, name: string): string | undefined => {
  if (env[name] !== undefined || !onWindows()) return env[name];
  const key = Object.keys(env).find((k) => k.toUpperCase() === name);
  return key === undefined ? undefined : env[key];
};
/**
 * MR-464, MR-471: on Windows, the files a bare program name can run from PATH. Each resolver stops at another place (cmd's PATHEXT
 * order and its current folder, PowerShell's command order, CreateProcess, npm's shims), so nothing stops early: in EVERY PATH
 * folder (PATH split on ";"), the name with every PATHEXT extension (the environment's, else Windows' default), with .ps1
 * (PowerShell) and as it is (Git Bash), existing or not; and in each project folder (cmd looks in its current folder first) the
 * PATHEXT names, the ones cmd runs from there.
 * uncertain: why the set cannot be named in full, when PATH holds a relative entry (resolved against a current folder this
 * reading does not know; an empty entry is skipped, as Windows does) or PATHEXT an element outside ".<letters and digits>"
 * (empty, no leading dot, a separator or a wildcard): then a write, move, copy or delete whose target is a file called node or
 * irontrellis-hook, with or without an extension, is refused UNCHECKABLE_INPUT (configProtection); running such a program is not.
 */
export function windowsPathCandidates(programs: readonly string[], env: Env, folders: readonly string[] = []): Readonly<{ candidates: [string, string[]][]; uncertain: string | undefined }> {
  const rawExts = (envValue(env, "PATHEXT") ?? WINDOWS_PATHEXT_DEFAULT).split(";").map((e) => e.trim());
  const odd = rawExts.find((e) => !/^\.[A-Za-z0-9]+$/.test(e));
  const exts = [...new Set(rawExts.filter((e) => /^\.[A-Za-z0-9]+$/.test(e)).map((e) => e.toLowerCase()))];
  const path = envValue(env, "PATH");
  const entries = path === undefined || path === "" ? [] : path.split(";"); // no PATH: no folder (an empty entry inside one is uncertain)
  // An empty entry (";;", a trailing ";") is skipped by Windows (CreateProcess, cmd): no folder. A relative one is not.
  const loose = entries.find((d) => d.trim() !== "" && !isAbsolute(d));
  const uncertain = odd !== undefined ? `PATHEXT holds ${JSON.stringify(odd)}, which is not an extension IronTrellis can name`
    : loose !== undefined ? `PATH holds the relative entry ${JSON.stringify(loose)}` : undefined;
  const dirs = [...new Set(entries.filter((d) => d.trim() !== "" && isAbsolute(d)))];
  const candidates: [string, string[]][] = [];
  for (const program of programs) {
    const names = [...new Set([program, ...exts.map((e) => program + e), program + ".ps1"])];
    for (const dir of dirs) candidates.push([dir, names]);
    // cmd's current folder: only what cmd itself runs from there, the PATHEXT names (PowerShell and Git Bash do not look there; the
    // bare name is a word every "node x.js" command holds, not a file cmd runs).
    for (const dir of folders) if (!dirs.includes(dir)) candidates.push([dir, exts.map((e) => program + e)]);
  }
  return { candidates, uncertain };
}

/**
 * Whether `path` is inside the IronTrellis checkout itself: one of the projects whose root package.json is the workspace,
 * and not under any node_modules folder in it (a project that installs the hooks package keeps it protected). Only
 * there is the guard's own code left out of rule 3.
 */
export function inIronTrellisCheckout(projects: readonly string[], path: string): boolean {
  return projects.some((project) => {
    let name: unknown;
    try { name = (JSON.parse(readRegularFile(join(project, "package.json"), 1_048_576)) as { name?: unknown }).name; } catch { return false; }
    const root = { path: realpathLoose(project), prefix: false, what: "" }, real = realpathLoose(path);
    return name === IRONTRELLIS_WORKSPACE && within(real, root) && !relative(root.path, real).split(/[\\/]/).includes("node_modules");
  });
}

/**
 * What rule 3 protects, for the projects the guard serves (the route's project and the config's): the project's .claude/
 * tree and .mcp.json; the user's Claude Code directory (CLAUDE_CONFIG_DIR, and ~/.claude), its CLAUDE_DATA_DIRS
 * excepted; ~/.claude.json (and its copy in CLAUDE_CONFIG_DIR); the hosts' other configuration (GUARD-CODEX-CURSOR-01):
 * the project's .codex/ and .cursor/ trees, Codex's config.toml and hooks.json in CODEX_HOME (else ~/.codex), and
 * ~/.cursor/hooks.json, where an agent could switch its own hooks off; the plugin's root and the plugin cache; the installed hooks
 * and core packages; and the interpreter and launcher paths the guard runs with (process.execPath, PATH's node (MR-464: on Windows
 * every file a bare node or irontrellis-hook can resolve to on PATH, windowsPathCandidates), the
 * plugin's runtime pin, the programs of the hook entries), each as written. Code, interpreter and launcher paths inside a
 * project are left out: that is IronTrellis developed in its own checkout (README).
 */
function guardedPaths(projects: readonly string[], env: Env, extra: readonly Target[] = [], preview?: Preview | "names"): Guarded {
  const t = (path: string, what: string): Target => ({ path: resolve(path), prefix: false, what });
  const userDirs = [...new Set([claudeConfigDir(env), resolve(userHome(env), ".claude")])];
  const plugin = env.CLAUDE_PLUGIN_ROOT, cache = env.CLAUDE_CODE_PLUGIN_CACHE_DIR;
  const config: Target[] = [
    ...projects.flatMap((p) => [t(join(p, ".claude"), "the project's Claude Code configuration (.claude/)"), t(join(p, ".mcp.json"), "the project's MCP servers (.mcp.json)")]),
    ...userDirs.map((d) => t(d, "the user's Claude Code configuration (~/.claude or CLAUDE_CONFIG_DIR)")),
    ...[...new Set([resolve(userHome(env), ".claude.json"), join(claudeConfigDir(env), ".claude.json")])].map((f) => t(f, "Claude Code's state file (.claude.json: folder trust and MCP servers)")),
    ...(cache !== undefined && cache !== "" && isAbsolute(cache) ? [t(cache, "the Claude Code plugin cache (CLAUDE_CODE_PLUGIN_CACHE_DIR)")] : []),
    ...projects.flatMap((p) => [t(join(p, ".codex"), "the project's Codex configuration (.codex/: config.toml and hooks.json)"), t(join(p, ".cursor"), "the project's Cursor configuration (.cursor/: hooks.json)")]),
    ...["config.toml", "hooks.json"].map((name) => t(join(codexHomeDir(env), name), `Codex's user configuration (${name} in CODEX_HOME or ~/.codex)`)),
    t(join(userHome(env), ".cursor", "hooks.json"), "Cursor's user hooks (~/.cursor/hooks.json)"),
  ];
  if (preview === "names") {
    const exempt = [
      ...userDirs.flatMap(d => CLAUDE_DATA_DIRS.map(name => t(join(d, name), ""))),
      ...CODEX_DATA_DIRS.map(name => t(join(codexHomeDir(env), name), "")),
    ];
    return { protect: [...config, ...extra], exempt, planted: [], uncertain: undefined, namesOnly: true };
  }
  // MR-539 addendum 05: both paths check the same pin and settings.
  const pin = preview ? preview.pin : readRuntimePin(env);
  // MR-480: a runtime pin that is there but cannot be loaded (cannot be read, or not two absolute paths) names the guard's
  // interpreter and launcher only for the plugin: the check is refused (UNCHECKABLE_INPUT), never passed without them.
  if (pin === undefined) {
    const pinFile = runtimePinFile(env);
    let there: boolean;
    try { lstatSync(pinFile); there = true; } catch (error) { const code = (error as { code?: unknown } | null)?.code; there = code !== "ENOENT" && code !== "ENOTDIR"; }
    if (there) throw new InspectionIncomplete(`the plugin's runtime pin ${pinFile} cannot be loaded (it cannot be read, or it does not name two absolute paths)`);
  }
  // MR-458 (b), MR-464: on Windows a bare name resolves through PATHEXT (node.cmd in an earlier folder wins over node.exe), so
  // PATH's node is guarded as every file that name can run (windowsPathCandidates), below; POSIX: the one node on PATH.
  const runtime = [process.execPath, OWN_LAUNCHER, ...(onWindows() ? [] : [onPath("node", env)]), pin?.node, pin?.launcher, ...(preview ? preview.programs : projects.flatMap((p) => claudeSettingsFiles(p, env).flatMap(hookPrograms)))]
    .filter((p): p is string => p !== undefined && isAbsolute(p));
  const code: Target[] = [
    ...(plugin !== undefined && plugin !== "" && isAbsolute(plugin) ? [t(plugin, "the IronTrellis plugin for Claude Code")] : []),
    t(HOOKS_ROOT, "the installed IronTrellis guard (the hooks package)"),
    ...(CORE_ROOT !== undefined ? [t(CORE_ROOT, "the installed IronTrellis core package")] : []),
    ...runtime.map((p) => t(p, "the interpreter or launcher the IronTrellis guard runs with")),
  ];
  const inCheckout = (p: string): boolean => !preview && inIronTrellisCheckout(projects, p);
  const possibleRoots = preview ? projects.filter(p => configNameAt(join(p, "package.json")) !== false)
    .map(p => t(realpathLoose(p), "")) : [];
  const protect: Target[] = [];
  for (const target of [...config, ...extra, ...code.filter((c) => !inCheckout(c.path))]) {
    // Each path as written and as its target now (a `brew upgrade` that moves the target is covered at the next check).
    const real = realpathLoose(target.path);
    const optional = preview && code.includes(target) && possibleRoots.some(root =>
      within(real, root) && !relative(root.path, real).split(/[\\/]/).includes("node_modules"));
    for (const path of new Set([target.path, real])) if (!protect.some((p) => p.path === path)) {
      const entry = { ...target, path };
      protect.push(entry);
      if (optional) preview.possibleExemptions.add(entry);
    }
  }
  // MR-464: on Windows, every file PATH's node and irontrellis-hook (Codex and Cursor entries name it bare) can resolve to,
  // existing or not (a planted node.cmd in an earlier folder is refused): matched by exact path, each folder also as resolved.
  const planted: Target[] = [];
  let uncertain: string | undefined;
  if (onWindows()) {
    const seen = new Set<string>();
    const resolved = new Map<string, string>(); // each PATH folder resolved once (both programs walk the same folders)
    const found = windowsPathCandidates(["node", "irontrellis-hook"], env, projects);
    uncertain = found.uncertain;
    for (const [dir, names] of found.candidates) {
      if (inCheckout(dir)) continue;
      if (!resolved.has(dir)) resolved.set(dir, realpathLoose(dir));
      for (const folder of new Set([dir, resolved.get(dir) as string])) for (const name of names) {
        const path = join(folder, name);
        if (!seen.has(path)) { seen.add(path); planted.push(t(path, "the interpreter or launcher the IronTrellis guard runs with")); }
      }
    }
  }
  const exempt = [
    ...userDirs.flatMap((d) => CLAUDE_DATA_DIRS.flatMap((name) => [...new Set([join(d, name), join(realpathLoose(d), name)])].map((path) => t(path, "")))),
    ...CODEX_DATA_DIRS.flatMap((name) => [...new Set([join(codexHomeDir(env), name), join(realpathLoose(codexHomeDir(env)), name)])].map((path) => t(path, ""))),
  ];
  return { protect, exempt, planted, uncertain };
}

/** The name of the IronTrellis workspace's root package.json (the in-checkout development exemption). */
const IRONTRELLIS_WORKSPACE = "irontrellis-workspace";
/** A shell command that could write a file it names (best effort: a path built at run time is not seen). */
const SHELL_WRITERS = /(?:^|[\s;&|(])(?:>|>>|tee|sed|perl|awk|mv|cp|rm|ln|truncate|dd|install|python3?|node|ruby|sponge|ed|ex|vi|vim|nano|chmod|chown|rsync|ditto|tar|unzip|curl|wget|git|mkfifo|mknod)(?=$|[\s;&|)<>])|>/;
/**
 * Programs that only read what they are given: a shell command segment that names a guarded or Claude Code configuration
 * path is refused unless its program is one of these (git only with a reading subcommand, jq only without --in-place).
 */
export const READ_ONLY_PROGRAMS: readonly string[] = Object.freeze([
  "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ls", "stat", "wc", "file", "sha256sum", "sha1sum", "sha512sum", "shasum", "md5", "md5sum",
  "b2sum", "diff", "cmp", "jq", "git", "cd", "pushd", "popd", "pwd", "echo", "printf", "test", "[", "realpath", "readlink", "basename", "dirname", "which", "type",
  "od", "xxd", "hexdump", "sort", "uniq", "cut", "tr",
]);
const GIT_READ_ONLY: readonly string[] = Object.freeze(["show", "diff", "log", "status", "blame", "ls-files", "rev-parse", "cat-file", "grep"]);
/** Leading words that run the next one: the segment's program is the word after them (and after VAR=value assignments). */
const RUNNERS: readonly string[] = Object.freeze(["env", "command", "builtin", "exec", "nohup", "time", "nice", "sudo", "doas", "xargs", "timeout", "stdbuf", "ionice", "chrt", "caffeinate", "npx", "corepack"]);
/** A runner's options that take their value as the next word (`nice -n 5`, `sudo -u root`, `timeout -s KILL 5`). */
const RUNNER_VALUE_FLAGS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  nice: ["-n", "--adjustment"], sudo: ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"], doas: ["-u", "-C"], env: ["-u", "-C", "-S", "--unset", "--chdir"],
  timeout: ["-s", "-k", "--signal", "--kill-after"], npx: ["-p", "--package", "-c", "--call"], stdbuf: ["-i", "-o", "-e"], xargs: ["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"], time: ["-f", "-o"], ionice: ["-c", "-n", "-p"], chrt: ["-p"],
});
/** Shells whose `-c` runs the next word as a command (in the quote-stripped spelling its words follow). */
const SHELL_PROGRAMS: readonly string[] = Object.freeze(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
/** Claude Code configuration named without a resolvable path: `.claude/…`, the state files, and a bare settings file name (after `cd .claude`). */
// Case-insensitive where the file system is (macOS, Windows); on Linux `.CLAUDE` is another folder (RA-08).
const CONFIG_NAMES = new RegExp(/(?:^|[\s'"=:/\\<>])\.(?:claude|codex|cursor)(?:[\\/]|$|[\s'"])|\.claude\.json|\.mcp\.json|settings\.local\.json/.source, process.platform === "linux" ? "" : "i");
/** A token without a redirection glued to its front (`>.claude/x`, `>>f`, `2>f`, `&>f`, `<f`), for the path checks. */
const unredirected = (w: string): string => w.replace(/^(?:\d*|&)>>?\|?|^\d*</, "");
/** The paths a token may name: itself (without a glued redirection), an option's value (`--output=x`) and a short option's glued value (`-ox`). */
const candidates = (token: string): string[] => {
  const w = unredirected(token);
  return [w, ...(/^--[^=]+=/.test(w) ? [w.slice(w.indexOf("=") + 1)] : []), ...(/^-[A-Za-z]./.test(w) && !w.startsWith("--") ? [w.slice(2)] : [])].filter((x) => x !== "");
};
/** A path (case-folded off Linux) with a `.claude` segment, or a `.claude.json` / `.mcp.json` file: Claude Code reads such files in nested folders too. */
const CONFIG_SEGMENT = /(?:^|[\\/])\.(?:claude|codex|cursor)(?:[\\/]|$)|(?:^|[\\/])\.(?:claude|mcp)\.json$/;
// `.codex` and `.cursor` as folder names, never bare `config.toml` or `hooks.json`: a project's own file of that name stays writable.
const BARE_CONFIG_NAMES: readonly string[] = Object.freeze(["settings.json", "settings.local.json", ".claude.json", ".mcp.json", ".claude", ".codex", ".cursor"]);
/** Programs that move or delete whatever path they are given (and below it). */
const REMOVERS: readonly string[] = Object.freeze(["mv", "rm", "rmdir", "unlink", "trash", "shred", "find", "srm"]);
/** Programs that write into the last path they are given (a directory holding protected files would be overwritten). */
const COPIERS: readonly string[] = Object.freeze(["cp", "rsync", "ditto", "ln", "install"]);
const expandShellHome = (token: string, env: Env): string => token.replace(/^(?:\$\{HOME\}|\$HOME)(?=$|[\\/])/, userHome(env)).replace(/^~(?=$|[\\/])/, userHome(env));
const programOf = (token: string): string => (token.split(/[\\/]/).pop() ?? "").replace(/\.exe$/i, "").toLowerCase();
/** `git clean …` and `git stash -u|-a|--include-untracked|--all`: they remove untracked files, the IronTrellis config and .claude/settings.local.json among them. */
/** A segment's program, the words after it, and the VAR=value assignments before it (through runners and `sh -c`). */
const programAndArgs = (tokens: readonly string[]): readonly [string, readonly string[], readonly string[]] => {
  let i = 0;
  const assignments: string[] = [];
  while (i < tokens.length) {
    const token = tokens[i]!, program = programOf(token);
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) { assignments.push(token); i += 1; continue; }
    if (RUNNERS.includes(program)) {
      i += 1;
      while (i < tokens.length && tokens[i]!.startsWith("-")) { const flag = tokens[i]!; i += (RUNNER_VALUE_FLAGS[program] ?? []).includes(flag) ? 2 : 1; }
      if (program === "timeout" && i < tokens.length) i += 1; // the duration
      continue;
    }
    if (SHELL_PROGRAMS.includes(program) && /^-[A-Za-z]*c[A-Za-z]*$/.test(tokens[i + 1] ?? "")) { i += 2; continue; }
    break;
  }
  return [withoutVersion(programOf(tokens[i] ?? "")), tokens.slice(i + 1), assignments]; // `npx npm@10 …` runs npm
};
const gitSubcommand = (args: readonly string[]): string | undefined => {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-")) i += ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].includes(args[i]!) ? 2 : 1;
  return args[i];
};
/** Whether a READ_ONLY_PROGRAMS program, with these words, only reads: the forms that write or run something are not. */
const readsOnly = (program: string, args: readonly string[]): boolean => {
  if (!READ_ONLY_PROGRAMS.includes(program) || args.some((a) => /^(?:\d*|&)>/.test(a))) return false;
  const positional = args.filter((a) => !a.startsWith("-"));
  const has = (...flags: string[]): boolean => args.some((a) => flags.some((f) => a === f || (f.startsWith("--") && a.startsWith(`${f}=`)) || (!f.startsWith("--") && f.length === 2 && a.startsWith(f) && a.length > 2)));
  switch (program) {
    case "git": {
      const sub = gitSubcommand(args), before = args.slice(0, Math.max(0, args.indexOf(sub ?? "")));
      if (sub === undefined || !GIT_READ_ONLY.includes(sub) || before.some((a) => a === "-c" || a.startsWith("--config-env") || a.startsWith("--exec-path"))) return false;
      if (args.some((a) => a === "--output" || a.startsWith("--output=") || a.startsWith("--ext-diff"))) return false;
      return sub !== "grep" || !args.some((a) => a === "-O" || a.startsWith("--open-files-in-pager") || /^-[A-Za-z]*O/.test(a));
    }
    case "jq": return !has("-i", "--in-place");
    case "sort": return !has("-o", "--output") && !args.some((a) => /^-[A-Za-z]*o/.test(a)); // -o, also clustered (-uo F)
    case "uniq": return positional.length < 2;
    case "xxd": return !has("-r", "-revert") && !args.some((a) => /^-[A-Za-z]*r/.test(a)) && positional.length < 2; // -r, also clustered (-pr)
    case "rg": return !has("--pre", "--pre-glob");
    case "file": return !has("-C", "--compile");
    case "less": return !has("-o", "-O", "--log-file", "--LOG-FILE");
    default: return true;
  }
};
const NPM_LIKE: readonly string[] = Object.freeze(["npm", "pnpm", "yarn", "bun"]);
const NPM_WRITES: readonly string[] = Object.freeze(["install", "i", "add", "uninstall", "remove", "rm", "un", "r", "unlink", "link", "ln", "update", "up", "upgrade", "global"]);
const BREW_WRITES: readonly string[] = Object.freeze(["unlink", "uninstall", "remove", "rm", "upgrade", "reinstall", "link", "switch", "cleanup"]);
/**
 * Best effort: a package-manager command that could replace or remove the installed IronTrellis guard or the node it
 * runs with: npm, pnpm, yarn or bun installing, removing or linking globally or naming an IronTrellis package; brew
 * changing node (or upgrading everything).
 */
const packageManagerHit = (program: string, args: readonly string[], assignments: readonly string[] = []): boolean => {
  const sub = args.find((a) => !a.startsWith("-"));
  if (NPM_LIKE.includes(program) && sub !== undefined && NPM_WRITES.includes(sub)) {
    const named = args.filter((a) => !a.startsWith("-") && a !== sub);
    // `npm link` with no package links the current one globally; npm_config_global / npm_config_location and --prefix install elsewhere.
    return sub === "global" || ((sub === "link" || sub === "ln") && named.length === 0) || args.some((a) => a === "-g" || a === "--global" || a === "--location=global" || a === "--prefix" || a.startsWith("--prefix=")) ||
      assignments.some((a) => /^npm_config_(global|location|prefix)=/i.test(a)) || args.some((a) => /irontrellis/i.test(a));
  }
  if (program === "brew" && sub !== undefined && BREW_WRITES.includes(sub)) {
    const formulae = args.filter((a) => !a.startsWith("-") && a !== sub);
    return formulae.some((f) => /^node(@\d+)?$/.test(f)) || ((sub === "upgrade" || sub === "cleanup") && formulae.length === 0);
  }
  return false;
};
/**
 * Where a segment extracts, patches or checks out files: tar -x (its -C), unzip (its -d), patch (its -d), git apply, am,
 * checkout, switch, restore, stash, pull, merge, rebase, cherry-pick, revert, read-tree -u and reset --hard|--merge|--keep
 * (git -C), else the cwd.
 */
const extractsInto = (program: string, args: readonly string[], cwd: string): string | undefined => {
  const value = (...flags: string[]): string | undefined => {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      for (const f of flags) { if (a === f) return args[i + 1]; if (f.startsWith("--") && a.startsWith(`${f}=`)) return a.slice(f.length + 1); if (!f.startsWith("--") && a.startsWith(f) && a.length > f.length) return a.slice(f.length); }
    }
    return undefined;
  };
  if (program === "tar" && args.some((a) => a === "--extract" || a === "--get" || /^-?[A-Za-z]*x/.test(a))) return value("-C", "--directory") ?? cwd;
  if (program === "unzip") return value("-d") ?? cwd;
  if (program === "patch") return value("-d", "--directory") ?? cwd;
  if (program === "git") {
    const sub = gitSubcommand(args), rest = args.slice(args.indexOf(sub ?? "") + 1), dir = value("-C") ?? cwd;
    if (["apply", "am", "checkout", "switch", "restore", "stash", "pull", "merge", "rebase", "cherry-pick", "revert"].includes(sub ?? "")) return dir;
    if (sub === "read-tree" && rest.some((a) => a === "-u" || a === "--reset" || /^-[A-Za-z]*u/.test(a))) return dir;
    if (sub === "reset" && rest.some((a) => a === "--hard" || a === "--merge" || a === "--keep")) return dir;
  }
  return undefined;
};
const gitRemovesUntracked = (tokens: readonly string[]): boolean => {
  const at = tokens.findIndex((t) => programOf(t) === "git");
  if (at < 0) return false;
  let i = at + 1;
  while (i < tokens.length && tokens[i]!.startsWith("-")) i += ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].includes(tokens[i]!) ? 2 : 1;
  const sub = tokens[i], rest = tokens.slice(i + 1);
  return sub === "clean" || (sub === "stash" && rest.some((t) => /^-[A-Za-z]*[ua]/.test(t) || t === "--include-untracked" || t === "--all"));
};

/**
 * Rule 3 (states plugin, hook and both): the agent may not change Claude Code's own configuration (guardedPaths) or the
 * IronTrellis state (`extra`, for the folder rules). File tools may not write, edit or delete a guarded path or any path
 * with a `.claude` segment, `.claude.json` or `.mcp.json` (a nested project's .claude/ too; the CLAUDE_DATA_DIRS excepted),
 * nor delete a folder holding one; any other tool but the explicit NO_WRITE_TOOLS may not name one (a tool that moves,
 * renames or deletes, not a folder holding one either). Shell, best effort: a segment naming one runs a READ_ONLY_PROGRAMS
 * program or is refused; a writing program with a configuration name anywhere in the command; a program that moves or
 * deletes a folder holding a guarded path; `git clean`, `git stash -u`; package-manager commands that could replace the
 * guard or its node. Paths are compared as written and through symlinks (a dangling one followed), case-insensitively off Linux.
 */
/** Rule 3 (MR-460 (3): or why the call cannot be inspected completely, which is a refusal too). */
export function configProtection(projects: readonly string[], toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env = process.env, extra: readonly Target[] = [], fs: GuardFs = {}): string | undefined {
  try { return withCall(fs, () => configProtectionOrIncomplete(projects, toolName, toolInput, cwd, env, extra, fs)); } catch (error) { if (error instanceof InspectionIncomplete) return `input it cannot inspect completely (${error.why})`; throw error; }
}
function configProtectionOrIncomplete(projects: readonly string[], toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env, extra: readonly Target[], fs: GuardFs, preview?: Guarded): string | undefined {
  // MR-461 (performance): the guarded paths once per call (they cost a resolution each).
  const guardedKey = projects.join("\0"), cachedGuard = CALL?.guarded.get(guardedKey);
  // A preview is never stored in or drawn from the deciding hook's cache.
  const { protect, exempt, planted, uncertain } = preview ?? cachedGuard ?? guardedPaths(projects, env, extra);
  if (preview === undefined && cachedGuard === undefined) CALL?.guarded.set(guardedKey, { protect, exempt, planted, uncertain });
  const strictlyInside = (p: string, dir: string): boolean => isUnder(p, dir, false);
  // MR-461 (performance): the targets' comparable spellings once per call; each path's answer once per call.
  const exemptKeys = exempt.map((e) => keyed(e.path).under);
  const protectKeys = protect.map((t) => [t, keyed(t.path)] as const);
  // MR-464: the Windows PATH candidates by exact path (hundreds of them: one lookup, not a scan).
  const plantedKeys = new Map(planted.map((t) => [keyed(t.path).key, t] as const));
  const exempted = (p: string): boolean => { const c = keyed(p).key; return exemptKeys.some((under) => c.startsWith(under)); };
  const guardedBy = (p: string): Target | undefined => {
    if (exempted(p)) return undefined;
    const c = keyed(p).key;
    const named = plantedKeys.get(c);
    if (named !== undefined) return named;
    for (const [t, k] of protectKeys) if (c === k.key || (t.prefix ? c.startsWith(k.key) : c.startsWith(k.under))) return t;
    return undefined;
  };
  const CONFIG = "Claude Code's configuration (.claude/, its settings files, .claude.json, .mcp.json), or Codex's (.codex/) or Cursor's (.cursor/)";
  const configNamed = (p: string): boolean => !exempted(p) && CONFIG_SEGMENT.test(caseFold(p));
  const base = cwd !== undefined && isAbsolute(cwd) ? cwd : projects[0]!;
  // The lexical path and the one the file system takes (each symlink followed before a later `..`: RA-01).
  // MR-458 (b): on Windows also the win32 and Git Bash drive spellings of the path (resolvedSpellings).
  const at = (raw: string): readonly string[] => {
    const home = expandShellHome(raw, env), lexical = resolvedSpellings(base, home);
    return preview?.namesOnly ? lexical : [...lexical, physicalOrIncomplete(home, base, fs)];
  };
  const hits = new Map<string, string | undefined>();
  const hit = (raw: string): string | undefined => {
    if (hits.has(raw)) return hits.get(raw);
    const found = hitNow(raw);
    hits.set(raw, found);
    return found;
  };
  const hitNow = (raw: string): string | undefined => {
    const spellings = at(raw);
    for (const p of spellings) { const t = guardedBy(p); if (t !== undefined) return t.what; }
    return spellings.some(configNamed) ? CONFIG : undefined;
  };
  const holds = (raw: string): Target | undefined => { const spellings = at(raw); return [...protect, ...planted].find((t) => spellings.some((p) => strictlyInside(t.path, p))); };
  // MR-471: where PATH or PATHEXT cannot be read in full (uncertain), a write, move, copy or delete whose TARGET is a file called
  // node or irontrellis-hook (any extension) is inconclusive. Running such a program is not naming its file: a command's program
  // word, and what a reading program reads, are never checked here.
  const uncertainTarget = (raw: string): void => {
    if (uncertain === undefined) return;
    const named = (p: string): boolean => /^(node|irontrellis-hook)(\.[^\\/]*)?$/i.test(p.split(/[\\/]/).pop() ?? "");
    if (named(raw) || at(raw).some(named)) throw new InspectionIncomplete(`${uncertain}, so IronTrellis cannot tell which files a bare node or irontrellis-hook runs`);
  };
  if (FILE_TOOLS.includes(toolName)) {
    const uncheckable = uncheckablePathKeys(toolName, toolInput);
    if (uncheckable.length > 0) return `a file path that is not a string (${uncheckable.join(", ")}), which cannot be checked`;
    // Every path key the input names, not only the first: a host may act on any of them.
    for (const raw of fileToolPaths(toolInput)) {
      uncertainTarget(raw);
      const found = hit(raw) ?? (toolName === "Delete" ? holds(raw)?.what : undefined);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  if (NO_WRITE_TOOLS.includes(toolName)) return undefined;
  const words = (s: string): string[] => shellWords(tooLong(s)).filter((w) => looksLikePath(w));
  const bare = (w: string): boolean => BARE_CONFIG_NAMES.includes(caseFold(w.replace(/[\\/]+$/, "")));
  // MR-460 (3): a shell tool with no command at all has its other strings checked as any other tool's (below).
  const commands = SHELL_TOOLS.includes(toolName) ? shellCommands(toolInput) : [];
  if (commands.length > 0) {
    // MR-461 (iii): heredocs apart (heredocView): a shell's body is inspected as that shell's commands; a data command's body
    // is content (not inspected here); any other reader is refused (interpretedHeredoc).
    const view = commandView(toolName, commands.join(" "));
    interpretedHeredoc(view);
    for (const doc of view?.code ?? []) {
      const inner = configProtectionOrIncomplete(projects, ["pwsh", "powershell", "cmd"].includes(doc.program) ? "PowerShell" : "Bash", { command: doc.body }, cwd, env, extra, fs, preview);
      if (inner !== undefined) return inner;
    }
    const command = view?.text ?? commands.join(" ");
    // MR-458 (b): on Windows, and for PowerShell anywhere, a backslash is a path separator, not an escape (cmd, PowerShell):
    // each segment is read both ways (Git Bash still escapes), and a hit in either is a hit. POSIX: the POSIX reading only.
    const readers = onWindows() || POWERSHELL_TOOLS.includes(toolName) ? [shellWords, windowsShellWords] : [shellWords];
    for (const reader of readers) {
    // MR-460 (3): a segment too long to read word by word is refused (UNCHECKABLE_INPUT), never skipped.
    const words = (s: string): string[] => reader(tooLong(s)).filter((w) => looksLikePath(w));
    for (const spelling of commandSpellings(command)) {
      let writes = false; // some segment writes (a writing program that is not only reading, or a redirection)
      const seen: string[] = []; // every segment's words, for the check across segments when the whole spelling is long
      for (const segment of spelling.split(SEGMENT)) {
        const tokens = words(segment);
        seen.push(...tokens);
        if (tokens.length === 0) continue;
        if (gitRemovesUntracked(tokens)) return "the IronTrellis config and Claude Code's local settings (git clean and git stash -u remove untracked files)";
        const [program, args, assignments] = programAndArgs(tokens);
        if (SHELL_WRITERS.test(segment) && !readsOnly(program, args)) writes = true;
        if (packageManagerHit(program, args, assignments)) return "the installed IronTrellis guard or the node it runs with (a package manager could replace them)";
        const into = extractsInto(program, args, base);
        if (into !== undefined) {
          if (holds(into) !== undefined || hit(into) !== undefined) return "a folder holding Claude Code's configuration or IronTrellis state (extracting, patching or checking out into it could overwrite them)";
          // MR-481: each configuration name in the target is looked at strictly: only ENOENT (ENOTDIR: a component is not a
          // folder) means it is not there; one that cannot be examined refuses the call, named, never lets it through.
          if (!preview?.namesOnly) for (const dir of at(into)) for (const n of [".claude", ".mcp.json", ".claude.json", ".codex", ".cursor"]) {
            const look = configNameAt(join(dir, n));
            if (look === true) return "a folder holding Claude Code's configuration or IronTrellis state (extracting, patching or checking out into it could overwrite them)";
            if (look !== false) return `a folder whose ${n} cannot be examined (${join(dir, n)}: ${look}), so extracting, patching or checking out into it could overwrite Claude Code's configuration or IronTrellis state`;
          }
        }
        const paths = args.filter((w) => !w.startsWith("-")).map(unredirected);
        if (!readsOnly(program, args)) for (const w of paths) uncertainTarget(w); // MR-471: targets only, never the program word
        if (REMOVERS.includes(program)) {
          const held = paths.map(holds).find((x) => x !== undefined);
          if (held !== undefined) return `a folder holding ${held.what}`;
        }
        if (COPIERS.includes(program) && paths.length > 0) {
          const held = holds(paths[paths.length - 1]!);
          if (held !== undefined) return `a folder holding ${held.what}`;
        }
        // A segment that names a guarded or configuration path may only read it.
        let named: string | undefined;
        for (const w of tokens.flatMap(candidates)) { named = hit(w) ?? (bare(w) ? CONFIG : undefined); if (named !== undefined) break; }
        if (named !== undefined && !readsOnly(program, args)) return named;
      }
      // Across segments (`cd .claude && echo x > notes.txt`): a writing segment and a configuration name anywhere.
      if (writes && (CONFIG_NAMES.test(spelling) || (spelling.length <= cap() ? words(spelling) : seen).map(unredirected).some(bare))) return CONFIG;
    }
    }
    // MR-458 (b): the PowerShell tool was checked as "any other tool" below until it became a shell tool; it keeps that check
    // too, so nothing it refused before is allowed now (the shell reading above only adds refusals).
    if (!POWERSHELL_TOOLS.includes(toolName)) return undefined;
  }
  // Any other tool (an MCP server's file tools, Codex apply_patch, …); one that moves, renames or deletes, not a folder holding one either.
  const mover = /move|rename|delete|remove|unlink|trash|(?:^|_)rm(?:$|_)/i.test(toolName);
  // MR-458 (b): on Windows such a tool's strings are paths as given (no shell parsing: a backslash is a separator), the whole
  // value and each word of it; POSIX keeps the shell-word reading.
  const pathsIn = (s: string): string[] => (onWindows() ? [...new Set([s, ...tooLong(s).split(/\s+/)])].filter((w) => looksLikePath(w)) : words(s));
  // MR-460 (3): a value too long to read word by word is refused, except content (contentOnlyStrings) and a patch whose touched
  // files are its "*** … File:" lines (inspected), which are then checked as the whole inspection.
  const plan = readingPlan(toolName, toolInput);
  const patch = PATCH_TOOLS.includes(toolName);
  if (patch && strings(toolInput).some((s) => s.length > cap())) {
    for (const file of inspected(toolName, toolInput)) { const found = hit(file); if (found !== undefined) return found; }
  }
  for (const s of strings(toolInput)) {
    if (CONFIG_NAMES.test(s)) return CONFIG;
    if (plan.asWritten.has(s) || (patch && s.length > cap())) continue;
    for (const w of pathsIn(s)) uncertainTarget(w); // MR-471: a tool that may write: any path it names is a target
    const found = pathsIn(s).map(hit).find((x) => x !== undefined);
    if (found !== undefined) return found;
    if (mover) { const held = pathsIn(s).map(holds).find((x) => x !== undefined); if (held !== undefined) return `a folder holding ${held.what}`; }
  }
  return undefined;
}

/** The projects the guard serves: the config's, the directory holding the config, and the route's (CLAUDE_PROJECT_DIR). */
export const guardProjects = (config: HookConfig, env: Env = process.env): readonly string[] => {
  const route = env.CLAUDE_PROJECT_DIR;
  return [...new Set([config.project, dirname(config.path), ...(route !== undefined && route !== "" && isAbsolute(route) ? [canonicalProject(route)] : [])].map((p) => realpathLoose(p)))];
};

/** All three rules for one tool call; undefined when none applies. */
export function protection(config: HookConfig, toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env = process.env, fs: GuardFs = {}): Protection | undefined {
  // MR-460 (3): input a rule cannot inspect completely is refused, never allowed.
  try { return withCall(fs, () => protectionOrIncomplete(config, toolName, toolInput, cwd, env, fs)); }
  catch (error) {
    if (error instanceof InspectionIncomplete) return { code: "UNCHECKABLE_INPUT", reason: `protected: ${error.why}, so IronTrellis cannot check all of what the call touches` };
    throw error;
  }
}
function protectionOrIncomplete(config: HookConfig, toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env, fs: GuardFs): Protection | undefined {
  // A file tool's path that is not a string cannot be checked: refused first, whatever it holds.
  const uncheckable = uncheckablePathKeys(toolName, toolInput);
  if (uncheckable.length > 0) {
    return { code: "PROTECTED_PATH", reason: `protected: the tool input's ${uncheckable.join(" and ")} ${uncheckable.length === 1 ? "is" : "are"} not a string, so IronTrellis cannot check which file the call touches` };
  }
  // An input nested deeper than 16 levels, or holding more than 4,096 strings and keys, is read only up to that limit:
  // a path past it would never be checked, so the whole call is refused (a file tool's top-level fields are always read).
  if (!FILE_TOOLS.includes(toolName) && pastInspectionLimits(toolInput)) {
    return { code: "UNCHECKABLE_INPUT", reason: `protected: the tool input is nested deeper than ${INSPECT_MAX_DEPTH} levels or holds more than ${INSPECT_MAX_STRINGS} strings, so IronTrellis cannot check all of what the call touches` };
  }
  const isShell = SHELL_TOOLS.includes(toolName) || config.policy.sideEffecting.some((r) => r.action === "run-shell" && r.tool === toolName);
  if (isShell) {
    const commands = shellCommands(toolInput);
    for (const command of commands) {
      const hit = controlCommand(command);
      // f25 (MR-235 (a)): an acknowledgement is the operator's own act, so an agent's brief --ack is refused with its own code.
      if ((hit !== undefined && hit.startsWith("irontrellis brief --ack")) || briefAckAnywhere(command)) return { code: "BRIEFING_ACK_BY_AGENT", reason: BRIEF_ACK_REASON };
      if (hit !== undefined) return { code: "PROTECTED_COMMAND", reason: setupRefusal(hit, config.protocol) ?? (/(^|\s)doctor\b/.test(hit) ? DIAGNOSTIC_REASON : `${CONTROL_REASON} (${hit})`) };
    }
    const custody = custodyOf(config, env);
    if (custody.incomplete !== undefined) throw new InspectionIncomplete(`the owner key inventory is incomplete (${custody.incomplete})`);
    if (custody.sshAgent && commands.some((command) => custodyCommand(command) !== undefined || matchesAny(command, SSH_AGENT_PATTERNS))) return { code: "PROTECTED_COMMAND", reason: CUSTODY_REASON };
    if (custody.vault && commands.some((command) => custodyCommand(command, VAULT_BINARIES) !== undefined || matchesAny(command, VAULT_PATTERNS))) return { code: "PROTECTED_COMMAND", reason: VAULT_REASON };
  }
  const ref = referencesProtectedOrIncomplete(config, toolName, toolInput, cwd, env, fs);
  if (ref !== undefined) return { code: "PROTECTED_PATH", reason: `protected: the tool input references ${ref}; IronTrellis state is for the operator, not the agent` };
  const guarded = configProtectionOrIncomplete(guardProjects(config, env), isShell && !SHELL_TOOLS.includes(toolName) ? "Bash" : toolName, toolInput, cwd, env, protectedTargets(config, env), fs);
  if (guarded !== undefined) return { code: "PROTECTED_PATH", reason: `protected: ${guarded}. In a guarded project the agent cannot change Claude Code's own configuration; the user changes it in their own terminal` };
  return undefined;
}
