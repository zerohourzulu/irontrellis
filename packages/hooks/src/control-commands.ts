/** Rule 2 of protect.ts: the commands of IronTrellis and of the owner key's signers that an agent may not run. */
import { accountPlatform } from "./argv.ts";
import { SEGMENT, baseName, commandSpellings, stripQuotes, unquote, withoutVersion } from "./shell-words.ts";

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
/** npm package names that run a control binary under `npx`, `pnpm dlx`, `yarn dlx`, `bunx` or `npm exec` (unscoped part). */
const PACKAGE_BINARIES: Readonly<Record<string, string>> = Object.freeze({ "irontrellis": "irontrellis", "irontrellis-hooks": "irontrellis-hook" });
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
export const matchesAny = (command: string, patterns: readonly RegExp[]): boolean => commandSpellings(command).some((spelling) => patterns.some((pattern) => pattern.test(spelling)));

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
