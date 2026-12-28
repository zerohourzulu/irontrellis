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
import { SHARED_STORE_LINUX, SHARED_STORE_MACOS, operatorHome, sharedStoreFolder } from "@ramex-labs/irontrellis/internal-operator";
import { accessSync, closeSync, constants, fstatSync, lstatSync, readFileSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { fileIdentity, matchesSetup, recordNames, separateFromSessions } from "./guard-setup.ts";
import { accountLocation, otherProjects, readAccount } from "./guard-account-reader.ts";
import { accountPlatform } from "./argv.ts";
import { PROJECT_CONFIG_NAME, PROJECT_SIBLINGS } from "./guard-account.ts";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { retiredOwnerKeyFilesForStrict } from "@ramex-labs/irontrellis";
import { openRegularFileSync } from "@ramex-labs/irontrellis/platform";
import type { HookConfig } from "./config.ts";
import { CONNECTOR_KEY_VERSION, canonicalProject, choiceFile, defaultStateHome, handoversDir, historyNames, parseRuntimePin, readRegularFile, realpathLoose, runtimePinFile, sessionsDir, tooLongToBeThere } from "./paths.ts";
import { CALL, type Env, type GuardFs, type Guarded, InspectionIncomplete, TOO_LONG, TOO_MANY, TOO_MUCH, type Target, cap, caseFold, expandHome, keyed, looksLikePath, onWindows, physicalOrIncomplete, resolvedSpellings, tooLong, win32PathKey, withCall } from "./guard-inspection.ts";
import { POWERSHELL_TOOLS, SEGMENT, SHELL_TOOLS, commandSpellings, programAndArgs, shellCommands, shellWords, stripQuotes, unquote, windowsShellWords } from "./shell-words.ts";
import { type HeredocView, commandView, interpretedHeredoc } from "./heredoc.ts";
import { BRIEF_ACK_REASON, CONTROL_REASON, CUSTODY_REASON, DIAGNOSTIC_REASON, SSH_AGENT_PATTERNS, VAULT_BINARIES, VAULT_PATTERNS, VAULT_REASON, briefAckAnywhere, controlCommand, custodyCommand, matchesAny, setupRefusal } from "./control-commands.ts";
import { custodyOf } from "./custody-paths.ts";
import { COPIERS, REMOVERS, SHELL_WRITERS, extractsInto, gitRemovesUntracked, packageManagerHit, readsOnly } from "./writing-programs.ts";
import { type Preview, claudeSettingsFiles, configNameAt, guardedPaths, parseHookPrograms, userHome } from "./guarded-paths.ts";
export { claudeConfigDir, OWN_LAUNCHER, claudeSettingsFiles, codexHomeDir, CODEX_DATA_DIRS, CLAUDE_DATA_DIRS, onPath, WINDOWS_PATHEXT_DEFAULT, windowsPathCandidates, inIronTrellisCheckout } from "./guarded-paths.ts";

export { claudeEntryScript, accountHostProgram, HOOK_WRAPPER, EARLIER_HOOK_WRAPPERS, HOOK_PATH_UNSAFE, HOOK_PATH_UNSAFE_DRIVE, type HookPathRefusal, type HookFileIdentity, type HookPathFs, accountProfile, hookPathRefusal, type HookCheck, hookInterpreterRefusal, hostHookWrapper, CODEX_HOOK_WRAPPER, CURSOR_HOOK_WRAPPER, HOOK_WRAPPERS, hookEntryProgram } from "./hook-wrappers.ts";

export { shellQuote, homeShort, powershellQuote, powershellQuoted, printedWord, shellPath } from "./shell-quote.ts";

export { READ_ONLY_PROGRAMS } from "./writing-programs.ts";

export { custodyOf } from "./custody-paths.ts";

export { CONTROL_BINARIES, WRITING_SUBCOMMANDS, WRITING_PAIRS, WRITING_FLAGS, briefAckAnywhere, BRIEF_ACK_REASON, CUSTODY_BINARIES, CUSTODY_REASON, VAULT_BINARIES, VAULT_REASON, CONTROL_REASON, DIAGNOSTIC_REASON, setupRefusal, controlCommand, SSH_AGENT_PATTERNS, VAULT_PATTERNS, custodyCommand } from "./control-commands.ts";

export { HEREDOC_DATA_SINKS, HEREDOC_SHELLS } from "./heredoc.ts";

export { SHELL_TOOLS, commandSpellings, windowsShellWords, shellWords } from "./shell-words.ts";

export { msysDrivePath, win32PathKey, INSPECT_MAX_VALUE_POSIX, INSPECT_MAX_VALUE_WINDOWS, type GuardFs } from "./guard-inspection.ts";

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
  ".irontrellis", "irontrellis-hook.json", ...(accountPlatform ? Object.values(PROJECT_SIBLINGS) : []), ".owner-key.json", ".owner-key.", ".owner-next-key.", ".witness.json", ".rotation.pending.", "IRONTRELLIS_WITNESS_POLICY", "irontrellis-witness-policy",
  ".owner-key-ref.", ".owner-next-key-ref.", "irontrellis-owner-key-ref", "irontrellis-owner-next-key-ref", "irontrellis-sign-request",
  // The per-user install-route choice (route.ts): its file name and its version literal.
  "route-choices.json", "irontrellis-route-choice",
  // f25: the operator-record stores (per account under .irontrellis, the shared machine folders, Windows' ProgramData
  // folder) and the briefing cache: an agent may not write an acknowledgement or a record into them.
  "operator-records", "operator-state.json", "/var/lib/irontrellis", "Application Support/IronTrellis",
]);

export type Protection = Readonly<{ code: "PROTECTED_PATH" | "PROTECTED_COMMAND" | "UNCHECKABLE_INPUT" | "BRIEFING_ACK_BY_AGENT"; reason: string }>;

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
    // A decided event brings the projects of the record that it was verified against. Elsewhere (check, a diagnosis) the record
    // is read here, and without a readable one only this project's own files are known, as before.
    let others = config.otherProjects;
    if (others === undefined) try { others = otherProjects(readAccount()); } catch { others = []; }
    const known = new Set(targets.map(t => t.path));
    for (const { history, config: file } of others) {
      if (!known.has(history)) targets.push({ path: history, prefix: true, what: "another project's IronTrellis history, its pin, lock, anchors, witness state and owner key" },
        { path: sessionsDir(history), prefix: false, what: "another project's IronTrellis session keys" },
        { path: handoversDir(history), prefix: false, what: "another project's IronTrellis handover records" });
      if (!known.has(file)) targets.push({ path: file, prefix: false, what: "another project's IronTrellis hook config" });
      known.add(history).add(file);
    }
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
    ...(accountPlatform ? [PROJECT_CONFIG_NAME, ...Object.values(PROJECT_SIBLINGS)]
      .map(name => join(config.project, name)).filter(path => path !== config.path)
      .map(path => ({ path, prefix: false, what: "a reserved IronTrellis project policy" })) : []),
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

/** File-editing tools: only their target path is checked, so a file that merely mentions IronTrellis can still be written. */
export const FILE_TOOLS: readonly string[] = Object.freeze(["Write", "Edit", "MultiEdit", "NotebookEdit", "Delete"]);
const PATH_KEYS = ["file_path", "notebook_path", "path", "target_file"];
const PATCH_TOOLS: readonly string[] = Object.freeze(["apply_patch"]);
/** A line of a patch that names a file, and the file. */
const PATCH_FILE_LINE = /^(?:[^\S\r\n\p{Zl}\p{Zp}]|\x85)*\*\*\* (?:Add File|Update File|Delete File|Move to):(.+)$/gimu;
/** The same line in a patch split at line feeds alone: everything after the marker. */
const PATCH_NAME = /^[\s\x85]*\*\*\* (?:Add File|Update File|Delete File|Move to):(.*)$/isu;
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

/**
 * The files a patch names. Only a line feed ends a line of a patch, so a name may hold any other white space, also a carriage
 * return or a line separator, and it is taken from the character after the marker's one space. Readers differ in what they
 * trim: each name is given as written, without the white space at its end, and trimmed on both sides, beside the names that
 * PATCH_FILE_LINE finds.
 */
function patchFiles(text: string): string[] {
  const names = new Set([...text.matchAll(PATCH_FILE_LINE)].map((m) => m[1]!.trim()));
  for (const line of text.split("\n")) {
    const name = PATCH_NAME.exec(line)?.[1]?.replace(/^ /, "");
    if (name === undefined) continue;
    let end = name.length;
    while (end > 0 && /[\s\x85]/.test(name[end - 1]!)) end -= 1;
    for (const read of [name, name.slice(0, end), name.trim()]) names.add(read);
  }
  return [...names].filter((name) => name !== "");
}

/** The strings of a tool input that name what the call touches. */
function inspected(toolName: string, toolInput: Readonly<Record<string, unknown>>): string[] {
  if (FILE_TOOLS.includes(toolName)) return fileToolPaths(toolInput);
  if (PATCH_TOOLS.includes(toolName)) {
    // Codex apply_patch: the files are named on "*** Add/Update/Delete File:" and "*** Move to:" lines.
    return patchFiles(strings(toolInput).join("\n"));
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

const SESSION_KEY = /\.sessions[\\/]+[0-9a-f]{64}\.json/i, SESSIONS_PART = /\.sessions(?=$|[\\/])/i;
const CONNECTOR_KEY = /\.connector\.json(?:\.pending-[0-9a-f]+)?$/i, CONNECTOR_MARK = CONNECTOR_KEY_VERSION.replace(/\/.*/, "/");
const KEY_FILE = "a connector key or the session keys of an IronTrellis history";
/** A name that cannot be looked at counts as there, but not one too long to be there (a long command as one path, or as one name). */
const isFile = (path: string): boolean => {
  try { return statSync(path, { throwIfNoEntry: false })?.isFile() === true; }
  catch (error) { return !((error as { code?: unknown }).code === "ENAMETOOLONG" && CALL !== undefined && tooLongToBeThere(path, CALL)); }
};
const isFolder = (path: string): boolean => { try { return statSync(path, { throwIfNoEntry: false })?.isDirectory() === true; } catch { return false; } };
/**
 * The keys that sign for a session or for the hook, beside any history: the account record does not know every history (the
 * command line's, a removed entry's). A session key file has a name of its own. "x.connector.json" and "x.sessions" can be a
 * client's own: they are ours when the history x lies beside them, or our mark is in the file, or the file cannot be read.
 */
function isKeyFile(path: string): boolean {
  if (SESSION_KEY.test(path)) return true;
  const connector = CONNECTOR_KEY.test(path), end = path.search(connector ? CONNECTOR_KEY : SESSIONS_PART);
  if (end < 0) return false;
  if (isFile(path.slice(0, end))) return true;
  if (!connector || !isFile(path)) return false;
  try { return readRegularFile(path, 65_536).includes(CONNECTOR_MARK); } catch (error) { return (error as { code?: unknown }).code !== "TOO_LARGE"; }
}
/** How often one call may look for such names in folders, and for folders among its words (more for a folder with a long path).
 * Each look asks the file system, and some hosts let a call through that they waited too long for: past these it is refused. */
const KEY_LOOKS = 4_096, FOLDER_LOOKS = 262_144;
type Looks = { folders: number; readonly keys: Set<string> };
const tooManyLooks = (): never => { throw new InspectionIncomplete(TOO_MANY); };
/** Such a name in a shell command: a word, a part of one or a quoted part, looked at in every folder that the command names,
 * since it may go there first. One with a wildcard or a variable cannot be looked at and counts as ours. */
function namesKeyFile(command: string, base: string, physical: (name: string, base: string) => string, looks: Looks): boolean {
  if (SESSION_KEY.test(command)) return true;
  if (!/\.(?:connector\.json|sessions)/i.test(command)) return false;
  const words = shellWords(command), quoted = [/"(.*?)"/g, /'(.*?)'/g].flatMap((q) => [...command.matchAll(q)].map((m) => m[1]!));
  const names = [...new Set([...words, ...quoted, ...command.split(/[\s'"<>|;&()=,@]+/)])].filter((n) => looksLikePath(n) && (CONNECTOR_KEY.test(n) || SESSIONS_PART.test(n)));
  if (names.length === 0) return false;
  if (names.some((n) => /[*?[\]{}$`]/.test(n))) return true;
  // A folder may stand right before the separator (cd /place; cat …): a word with one is also read in its parts.
  const places = words.flatMap((word) => { const parts = word.split(/[;&|()<>]+/); return parts.length > 1 ? [word, ...parts.filter((part) => part !== "")] : [word]; });
  const folders = new Set([base]);
  for (const word of places) for (const from of [...folders]) {
    if ((looks.folders += 1 + (from.length >> 6)) > FOLDER_LOOKS) tooManyLooks();
    const at = resolve(from, expandHome(word));
    if (!folders.has(at) && isFolder(at)) folders.add(at);
    if (names.length * folders.size > KEY_LOOKS) tooManyLooks();
  }
  return names.some((n) => [...folders].some((from) => {
    const look = from + "\0" + n;
    if (looks.keys.has(look)) return false; // looked at in another spelling of the command
    if (looks.keys.add(look).size > KEY_LOOKS) tooManyLooks();
    return isKeyFile(resolve(from, expandHome(n))) || isKeyFile(physical(expandHome(n), from));
  }));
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
  const values = plan.raw.flatMap((s) => (wordwise(s) && /['"\\^`$()<>]/.test(s) ? commandSpellings(s) : [s]));
  // MR-461 (performance): the names and target spellings folded once per call, not once per value.
  const needles = PROTECTED_STRINGS.map((needle) => [needle, caseFold(needle)] as const);
  const folds = targets.map((t) => [t, caseFold(t.path), onWindows() ? win32PathKey(t.path) : ""] as const);
  const looks: Looks = { folders: 0, keys: new Set() }, held = targets.map((t) => [t, keyed(t.path)] as const);
  for (const s of new Set(values)) {
    const folded = caseFold(s);
    for (const [needle, fold] of needles) if (folded.includes(fold)) return `"${needle}"`;
    for (const [t, fold] of folds) if (folded.includes(fold)) return t.what;
    // MR-458 (b): on Windows a path may be written with either separator; compared in one spelling.
    if (onWindows()) { const key = win32PathKey(s); for (const [t, , wkey] of folds) if (key.includes(wkey)) return t.what; }
    if (physical !== undefined && wordwise(s) && namesKeyFile(s, base, physical, looks)) return KEY_FILE;
    // The whole value, and each word of it (shell commands), when it could be a path.
    // Each word unescaped as a POSIX shell would, and as written (a Windows path keeps its backslashes).
    const words = wordwise(s) ? s.split(/\s+/).flatMap((word) => [unquote(word), stripQuotes(word)]) : [];
    for (const candidate of new Set([s, ...words])) {
      if (!looksLikePath(candidate)) continue;
      // The lexical path and the one the file system takes (each symlink followed before a later `..`: RA-01).
      const lexical = resolvedSpellings(base, expandHome(candidate));
      const spellings = physical === undefined ? lexical : [...lexical, physical(expandHome(candidate), base)];
      const keys = spellings.map((p) => keyed(p).key);
      for (const [t, k] of held) for (const c of keys) if (c === k.key || c.startsWith(t.prefix ? k.key : k.under)) return t.what;
      if (physical !== undefined && spellings.some(isKeyFile)) return KEY_FILE;
    }
  }
  return undefined;
}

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
    // Beside a link and beside the real file, as custodyOf.
    const { names, unresolved } = historyNames(history);
    if (unresolved) return "uncertain";
    const keys = names.flatMap(name => [name + ".owner-key.json", name + ".owner-next-key.json", ...retiredOwnerKeyFilesForStrict(name)]);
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
      for (const source of names.flatMap(name => recordNames(name, env.IRONTRELLIS_WITNESS_POLICY))) {
        const actual = statSync(source, { bigint: true, throwIfNoEntry: false });
        if (actual) records.add(fileIdentity(actual));
      }
      const folders = names.map(name => statSync(sessionsDir(name), { bigint: true, throwIfNoEntry: false })).filter(st => st !== undefined);
      for (const { st, target } of files.values()) {
        if (records.has(fileIdentity(st))) return "uncertain";
        for (const sessions of folders) {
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
const expandShellHome = (token: string, env: Env): string => token.replace(/^(?:\$\{HOME\}|\$HOME)(?=$|[\\/])/, userHome(env)).replace(/^~(?=$|[\\/])/, userHome(env));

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
const GIT_RESERVED = "This hook reserves git clean, including previews, and stash operations that include untracked files for the operator";
function configProtectionOrIncomplete(projects: readonly string[], toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd: string | undefined, env: Env, extra: readonly Target[], fs: GuardFs, preview?: Guarded): string | undefined {
  // MR-461 (performance): the guarded paths once per call (they cost a resolution each).
  const guardedKey = projects.join("\0"), cachedGuard = CALL?.guarded.get(guardedKey);
  // A preview is never stored in or drawn from the deciding hook's cache.
  const { protect, exempt, planted, uncertain } = preview ?? cachedGuard ?? guardedPaths(projects, env, extra);
  if (preview === undefined && cachedGuard === undefined) CALL?.guarded.set(guardedKey, { protect, exempt, planted, uncertain });
  // Every folder above a guarded path, and the first path that it holds: one lookup for a folder, not a look at every path.
  const guards = [...protect, ...planted], above = new Map<string, number>();
  guards.forEach((t, n) => { const { key } = keyed(t.path), s = onWindows() ? "\\" : sep; for (let i = key.indexOf(s); i >= 0; i = key.indexOf(s, i + 1)) if (!above.has(key.slice(0, i + 1))) above.set(key.slice(0, i + 1), n); });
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
  const holds = (raw: string): Target | undefined => guards[Math.min(...at(raw).map((p) => above.get(keyed(p).under) ?? Infinity))];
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
        if (gitRemovesUntracked(tokens)) return GIT_RESERVED;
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
  // files are its "*** … File:" lines (inspected). Those are checked whole in every patch; in a long one they are the whole inspection.
  const plan = readingPlan(toolName, toolInput);
  const patch = PATCH_TOOLS.includes(toolName);
  if (patch) {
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
  if (guarded !== undefined) return { code: "PROTECTED_PATH", reason: `protected: ${guarded}${guarded === GIT_RESERVED ? "" : ". Only the operator can change this protected configuration"}` };
  return undefined;
}
