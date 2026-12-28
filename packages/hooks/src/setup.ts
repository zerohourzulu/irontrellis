/**
 * `init` (create the history and the config) and `install` (the host's hook
 * settings). Both are operator commands run by a person, never by the host.
 */
import { rendersToolInput } from "./policy.ts";
import { HookError } from "./hook-error.ts";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, fchmodSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync } from "node:fs";
import { replaceFileSync, syncDirectorySync, writeAllSync } from "@ramex-labs/irontrellis/platform";
import { hookInitReceipt, leaveKeyChange } from "@ramex-labs/irontrellis/internal-operator";
import { readBoundFile } from "./guard-account-reader.ts";
import { heapRefusal } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { initHistoryPath } from "./state-paths.ts";
import { basename, dirname, join, relative, resolve, isAbsolute, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { ADDED_READ_ONLY } from "./protocols/claude-code.ts";
import { homedir, hostname } from "node:os";
import {
  createLocalDomain, createLocalOwner, generateKeyPair, loadOwnerKeyFile, NEXT_KEY_ON_HOST_WARNING, nextOwnerKeyPathFor, openHistoryStore, openLocalOwner, type AuthorizationDomain, type CanonicalEvent, type LocalOwner,
} from "@ramex-labs/irontrellis";
import { CONFIG_ENV, CONFIG_FILE, CONFIG_VERSION, configIdentifier, loadConfigFile, validateConfig, type HookConfig } from "./config.ts";

import { ensureAgent, generatedHookId, openOwner, releaseSessionKey, sessionKeyFile, sessionKeys, type SessionKeyProblem } from "./hook.ts";
import { CONNECTOR_KEY_VERSION, RUNTIME_PIN_NAME, canonicalProject, readRegularFile, connectorKeyFile, ensurePrivateDir, ownerKeyPath, readPrivateJson, readPrivateJsonStrict, sessionsDir, writePrivateFile, openNewFileAtName } from "./paths.ts";
import { claudeSettingsFiles, EARLIER_HOOK_WRAPPERS, HOOK_WRAPPERS, hookEntryProgram, hookInterpreterRefusal, hookPathRefusal, onPath, OWN_LAUNCHER, printedWord, shellQuote, shellWords, type HookCheck } from "./protect.ts";
import type { InstallEntry, Protocol } from "./protocols/types.ts";
import { hooksSwitch, pluginEnabled, readSettingsStrict } from "./route.ts";
import { causeToken } from "./cause-token.ts";
import { codePointLength, IronTrellisError, isIdentifier, isU53, parseStrictJson } from "@ramex-labs/irontrellis";
import { ACCOUNT_LIMIT, PROJECT_SIBLINGS, accountDigest, type AccountEntry } from "./guard-account.ts";
import { accountPlatform, connectorNameProblem, grantActionCountProblem, reservedHookId, sessionReleaseArgument } from "./argv.ts";
import { accountHostProgram } from "./protect.ts";
import { accountGroup, accountSettingsPath, accountSnippet, canonical, handlersOf, isCatchAll,
  recordedSettingsMatch, sameProgram, type AccountProposal } from "./guard-account-host.ts";
export { accountSettingsPath } from "./guard-account-host.ts";

/** The longest resource a grant may name (A-89.2, the core's validation). */
const MAX_RESOURCE_CHARS = 128;
/** The core's bound on any Identifier, a resource included: 256 bytes of UTF-8. */
const MAX_RESOURCE_BYTES = 256;

export type InitOptions = Readonly<{
  protocol: Protocol;
  project: string;
  /** Explicit history path (relative to the project); default `<stateHome>/projects/<hash>/history.jsonl`. */
  history: string | undefined;
  /** Base of the per-user state; default `~/.irontrellis` (IRONTRELLIS_HOME). */
  stateHome: string;
  owner: string | undefined;
  controller: string | undefined;
  agentId: string | undefined;
  roleId: string | undefined;
  /** The connector's name in the history, `hooks:<name>`; default this computer's name. */
  connectorName?: string | undefined;
  /** Actions to grant on `repo:<project>` right away (e.g. run-shell, write-file); none by default. */
  allow: readonly string[];
  expiresAt: number;
  force: boolean;
  /** Operator notice before preparing a forced rewrite of an existing file. */
  beforeRewrite?: (file: string) => void;
  /** Called once a config with the owner's own settings is replaced: a later step can still fail. */
  afterRewrite?: (replaced: ReplacedSettings) => void;
  /** The names init is about to put into the history for good, before anything is written. */
  beforeHistoryWrite?: (names: LastingNames) => void;
  /** Required to grant run-shell: on one OS user, run-shell reaches the owner key (see README). */
  acceptSameUserRisk: boolean;
  now: () => number;
  /** How a path is shown in `notes` (the command shortens the home directory to ~); default as is. */
  showPath?: (path: string) => string;
}>;
/** What init writes into the history by name. No record can be changed or removed later, so neither can these. */
export type LastingNames = Readonly<{
  owner: string; controller: string; agent: string; role: string; connector: string;
  /** Where the connector's name comes from: this computer's name, or `connectorName`. */
  connectorNameFrom: "computer" | "option";
  /** The initial grant's resource, with the project path; null when init grants nothing. */
  grantResource: string | null;
}>;
export type ReplacedSettings = Readonly<{ settings: readonly string[]; copy: string; otherHistory: boolean }>;
export type InitResult = Readonly<{
  configFile: string; history: string; stateDir: string; ownerKey: string; created: boolean; steps: readonly string[]; grant: string | undefined; config: HookConfig;
  /** `.gitignore` files written into project-local state directories. */
  gitignores: readonly string[];
  /** The names init wrote into the history, or found there under the same id. */
  staysInHistory: LastingNames;
  /** Recorded changes that the owner's signer did not sign the head after (unsignedHead). */
  signaturePending: "this run" | "earlier" | undefined;
  /** The owner's own settings that --force replaced by the defaults, the copy of the old file, and whether that names another history. */
  replacedSettings: ReplacedSettings | undefined;
  /** Printed prominently by the command (with --verbose or --json). */
  warnings: readonly string[];
  /** The same warnings in one sentence each, for the command's default output (founder's live check 02). */
  notes: readonly string[];
}>;

/** Codex's config files, user (CODEX_HOME, else ~/.codex) then project; a later one overrides. */
export const codexConfigFiles = (project: string, env: Readonly<Record<string, string | undefined>>): readonly string[] =>
  [join(env.CODEX_HOME !== undefined && env.CODEX_HOME !== "" ? env.CODEX_HOME : join(env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir(), ".codex"), "config.toml"), join(project, ".codex", "config.toml")];

/**
 * What a Codex config.toml says about hooks: `hooks` (or the older `codex_hooks`) under `[features]`, or `features.hooks`
 * at the top level; the last value wins; undefined when it says nothing. A plain line reader, not a TOML parser: enough for
 * this one key (a comment after it, spaces around `=`).
 */
export function codexHooksSetting(text: string): boolean | undefined {
  let table = "", value: boolean | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s#.*$|^#.*$/, "").trim();
    const header = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (header !== null) { table = header[1]!.replace(/\s+/g, ""); continue; }
    const kv = /^([A-Za-z0-9_.-]+)\s*=\s*(true|false)$/.exec(line);
    if (kv === null) continue;
    const key = table === "" ? kv[1]! : `${table}.${kv[1]}`;
    if (key === "features.hooks" || key === "features.codex_hooks") value = kv[2] === "true";
  }
  return value;
}

/** Actions that let the agent run arbitrary programs as this OS user. */
export const SHELL_ACTIONS: readonly string[] = Object.freeze(["run-shell"]);

/**
 * The same-user layout warning when the owner key is held by a signer (a key reference: docs/CUSTODY.md). The agent
 * cannot read the key, but whatever can reach the signer can ask it to sign: the boundary is the signer's own gate.
 */
export const signerHeldWarning = (ownerKey: string, held: string): string => [
  `NOTE: the owner key is held by ${held}; ${ownerKey} is only a reference (no secret). The agent cannot read the key, but`,
  "anything that can reach that signer as this OS user (the agent's shell, a script it wrote) can ask it to sign as the owner",
  "unless every use needs a person's approval (1Password, ssh-add -c with an askpass, a hardware key with touch) or the signer",
  "is out of the agent's reach (another OS user, no SSH_AUTH_SOCK in the agent's environment). IronTrellis refuses tool calls",
  "that reference the signer's socket or run ssh-add, but that is a tripwire, not a boundary (docs/CUSTODY.md).",
].join("\n");

/** What protects a file init wrote: its mode, or on Windows, where no mode exists, the access list its folder gives it. */
const FILE_ACCESS = process.platform === "win32" ? "its folder's access list decides who can read it" : "mode 0600";
export const sameUserWarning = (ownerKey: string, stateDir: string): string => [
  "WARNING: same-user layout. The agent host, this hook and the owner key run as the same OS user.",
  `There is no hard boundary between the agent and the owner key (${ownerKey}): anything the agent can run as this user`,
  "(a shell command, a script it wrote earlier) can read the key and record grants the owner never made, and the",
  "history would verify clean. IronTrellis refuses tool calls that reference its state or run its control commands,",
  "but that is a tripwire, not a boundary. Under this layout any run-shell grant is equivalent to owner authority.",
  "For a real boundary, keep the owner key in a signer that asks a person to approve each signature",
  "(docs/reference/custody-signers.md §4: ssh-add -c, or a hardware key with a touch policy); on a host with no person",
  `to approve, such a signer refuses every request. Keep ${stateDir} private (${process.platform === "win32" ? "its access list decides who can read it" : "mode 0700"}).`,
].join("\n");

/** The signer that holds the owner key when `<history>.owner-key.json` is a key reference, else `undefined`. Never throws. */
const heldBy = (ownerKey: string): string | undefined => {
  try { const signer = loadOwnerKeyFile(ownerKey); return signer.custody?.holder === "reference" ? signer.custody.description : undefined; } catch { return undefined; }
};

/** Match the spelling that the installed hook uses for its project resource. */
export const physicalInstallProject = (directory: string): string => realpathSync.native(resolve(directory));

const isInside = (parent: string, child: string): boolean => {
  const r = relative(parent, child);
  if (!accountPlatform) return r === "" || (!r.startsWith("..") && !isAbsolute(r));
  return !isAbsolute(r) && r !== ".." && !r.startsWith(".." + sep);
};

/** Use the root as spelled in the history path for local-state warnings
 * and ignore paths. Leave the selected history and its startup plan alone. */
export function initStateRoot(project: string, directory: string, state: string): string | undefined {
  if (isInside(project, state)) return project;
  if (!accountPlatform) return;
  if (directory !== project) {
    const original = canonicalProject(directory);
    if (isInside(original, state)) return original;
  }
  // An absolute history may spell the project differently from both
  // --dir and the physical path. Its state directory may not exist yet.
  const root = resolve(state).split(sep).slice(0, project.split(sep).length).join(sep);
  if (!root || root.normalize("NFC").toLowerCase() !== project.normalize("NFC").toLowerCase()) return;
  try {
    // Case folding alone cannot distinguish two directories on a
    // case-sensitive volume. Require the same physical root without links.
    if (realpathSync(root) === root && realpathSync.native(root) === project) return root;
  } catch { /* No additional match. The normal path checks still apply. */ }
}

/**
 * MR-477: whether something is at `path` (links followed, as existsSync). Only ENOENT means absent (and ENOTDIR: a
 * component of the path is not a folder, so nothing can be there); any other error (EPERM, EACCES, a raw UNKNOWN)
 * refuses, named, before anything is written: a name that cannot be examined is not "absent".
 */
function presentOrRefuse(path: string, what: string): boolean {
  try { statSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return !absentAtName(path, what);
    throw new HookError(`${what} ${path} cannot be examined (${String(code ?? "unknown")}); nothing was written`);
  }
}
/**
 * MR-483: stat follows links, so its ENOENT can mean "a link whose target is missing", which is something at the name:
 * written over, the link would be lost. Absent only when lstat finds nothing either (ENOENT, or ENOTDIR: a component is
 * not a folder); a dangling link refuses, named; a name lstat cannot examine refuses too; one there by now is present.
 */
function absentAtName(path: string, what: string): boolean {
  let st;
  try { st = lstatSync(path); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return true;
    throw new HookError(`${what} ${path} cannot be examined (${String(code ?? "unknown")}); nothing was written`);
  }
  if (st.isSymbolicLink()) throw new HookError(`${what} ${path} is a symbolic link whose target is missing; nothing was written: fix the link or remove it, then run the command again`);
  return false;
}

/** The outermost directory on the way from `project` to `dir` that does not exist yet (inside the project only). */
const firstMissingInside = (project: string, dir: string): string | undefined => {
  if (!isInside(project, dir) || dir === project) return undefined;
  let missing: string | undefined;
  for (let d = dir; d !== project && isInside(project, d); d = dirname(d)) if (!presentOrRefuse(d, "the state directory's folder")) missing = d;
  return missing;
};

/** The history init uses (state-paths.ts, where the start step's plan reads it too; AS-2), exported here as before. */
export { initHistoryPath };

/** Only init records origin. Repeating an identical preparation may
 * reuse its exact private receipt. Never overwrite an existing file. */
function notePreparation(config: HookConfig, text: string): boolean {
  try {
    const digest = accountDigest(text);
    const receipt = hookInitReceipt(config.path, digest, config.history, config.historyId ?? null);
    if (!receipt || readBoundFile(config.path, undefined, 1_048_576) !== text) return false;
    if (!lstatSync(receipt.path, { throwIfNoEntry: false })) {
      const fd = openNewFileAtName(receipt.path, 0o600);
      try { writeAllSync(fd, receipt.text); fsyncSync(fd); } finally { closeSync(fd); }
      if (!syncDirectorySync(receipt.directory)) return false;
    }
    return readBoundFile(receipt.path, receipt.uid, 1024) === receipt.text &&
      hookInitReceipt(config.path, digest, config.history, config.historyId ?? null)?.path === receipt.path;
  } catch { return false; }
}

// Direct library callers do not pass through the command's argument checks.
// Check both the owner's character bound and the event format's byte bound.
function checkInitialId(value: string): void {
  if (!isIdentifier(value) || codePointLength(value, 128) > 128) throw new IronTrellisError("INVALID_INPUT");
}

function initialGrant(options: InitOptions, resource: string) {
  const actions = [...new Set(options.allow)];
  if (actions.length === 0) return undefined;
  const countProblem = grantActionCountProblem(actions.length);
  if (countProblem) throw new HookError(countProblem);
  for (const action of actions) checkInitialId(action);
  checkInitialId(resource);
  const expiresAt = options.expiresAt;
  if (!isU53(expiresAt)) throw new IronTrellisError("INVALID_INPUT");
  // A valid Core time can exceed Date's range. Format the same value we
  // will submit before creating a history or committing a grant.
  return { actions, expiresAt, until: new Date(expiresAt).toISOString() };
}

/** Single-host setup writes only the original. The runtime reader also
 * supports approved version 2 policies, so its selection rules differ. */
export function projectSiblingProblem(project: string): string | undefined {
  if (!accountPlatform) return;
  const guidance = "Nothing was created for this project. Nothing was written to the account record or host settings. Run irontrellis doctor from the project and review the existing setup.";
  for (const name of Object.values(PROJECT_SIBLINGS)) {
    const file = join(project, name);
    const label = JSON.stringify(file).replace(/[\x7f-\x9f\u2028-\u202e\u2066-\u2069]/gu,
      c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
    let entry;
    try { entry = lstatSync(file, { throwIfNoEntry: false }); }
    catch { return `${label} cannot be examined. ${guidance}`; }
    if (entry) return `${label} is reserved for another project policy. ${guidance}`;
  }
}

/** --force must not leave the history that the config names, with its grants, prohibitions and owner key, by accident. Refused:
 * a selected path that the config names and where no file is (init would create a new history there), and, without --history, any
 * other recorded history (a moved project, or an earlier --history). A config that cannot be read names none. */
function refuseOtherHistory(configFile: string, project: string, options: InitOptions): void {
  let config: { history?: unknown; historyId?: unknown } | null;
  try { config = parseStrictJson(readRegularFile(configFile, 1_048_576)) as typeof config; } catch { return; }
  const named = config?.history, id = config?.historyId;
  if (typeof named !== "string" || named === "" || named.includes("\0")) return;
  const recorded = resolve(project, named), selected = initHistoryPath(options), same = canonicalProject(recorded) === canonicalProject(selected);
  if (!existsSync(recorded)) {
    if (!same && options.history !== undefined) return;
    throw new HookError(`${configFile} names the history ${recorded}, and no file is there. Nothing was created or changed. Find the existing history and verify its ID` +
      `${typeof id === "string" && /^0x[0-9a-f]{64}$/.test(id) ? ` (${id})` : ""} before choosing --history. A missing path can create a new history.`);
  }
  if (same || options.history !== undefined) return;
  const command = (path: string): string => `irontrellis-hook init --agent ${options.protocol.id} --dir ${printedWord(project)} --force --history ${printedWord(path)}`;
  throw new HookError(`${configFile} names another history: ${recorded}. Nothing was created or changed. To keep that history with its grants and owner key, run: ${command(recorded)}. Check the recorded history ID before proceeding. Choose the default path only to switch histories. If absent, it creates a new history and owner key: ${command(selected)}`);
}

/** Whether an owner's change is recorded after the last head that the pin holds an owner signature for: the signer signed the event,
 * then not the head. Core reports it on the write's result; only the pin shows it to a later command. Another process's events
 * after a signed head are ordinary. Call it only for a history that opened: the open checks that signature. */
export function unsignedHead(history: string, events: readonly CanonicalEvent[]): boolean {
  const pin = readPrivateJson(history + ".head") as { attestation?: { head?: { position?: unknown } | null } | null } | null | undefined;
  const signed = pin?.attestation?.head?.position;
  return events.findLastIndex((e) => e.data.controlAuthorization !== undefined) > (typeof signed === "number" ? signed : 0);
}
/** What a command says then: the same outcome as the command line's WRITTEN_UNATTESTED (exit 4), with the command that settles it.
 * Where this run recorded nothing, the pin alone is no word about who wrote the change, so the history is verified first. */
export const unsignedHeadText = (history: string, recorded: boolean): string =>
  (recorded ? "The changes are recorded in the history, but the owner's signer did not sign the new head. [WRITTEN_UNATTESTED] Do not repeat this command to get the signature. When the signer answers, run in your own terminal:\n"
    : `The pin does not show an owner signature covering the latest control change. [WRITTEN_UNATTESTED] Verify the history before repinning. Run in your own terminal:\nirontrellis verify --history ${printedWord(history)}\n`) +
  `irontrellis repin --history ${printedWord(history)}`;

/** Create (or reuse) the history, the agent and the role, write the config, and optionally grant the first actions. */
/** The present config's settings that are neither this release's defaults nor 1.0.0-rc.4's. None for a file that cannot be read. */
function ownSettings(configFile: string, defaults: Record<string, unknown>, earlier: Record<string, unknown>): { text: string; settings: string[]; history: unknown } | undefined {
  let text: string, old: unknown;
  try { text = readRegularFile(configFile, 1_048_576); } catch { return undefined; }
  try { old = parseStrictJson(text); } catch { /* named whole */ }
  if (!isRecord(old)) return { text, settings: ["the whole file (it is not valid JSON)"], history: undefined };
  const settings: string[] = [], same = (a: unknown, b: unknown): boolean => isDeepStrictEqual(JSON.parse(JSON.stringify(a)), JSON.parse(JSON.stringify(b)));
  const compare = (from: Record<string, unknown>, to: Record<string, unknown>, group: string): void => {
    for (const [name, value] of Object.entries(to)) {
      const mine = from[name];
      if (mine === undefined) continue;
      if (group === "" && isRecord(mine) && isRecord(value)) compare(mine, value, name + ".");
      else if (!same(mine, value) && !(group === "policy." && name in earlier && same(mine, earlier[name]))) settings.push(group + name);
    }
  };
  compare(old, defaults, "");
  return settings.length === 0 ? undefined : { text, settings, history: old.history };
}

/** Keep the old config beside the history, under a new name that starts with the history's (so the protective rules cover it). */
function keepOldSettings(configFile: string, history: string, text: string): string {
  const refuse = (error: unknown): HookError => new HookError(`${configFile} holds your own rules, and no copy of it could be kept in ${dirname(history)} (${causeToken(error)}). ` +
    "The settings and the histories were not changed. Correct that folder's access or free disk space, then run the command again.");
  for (let n = 1; ; n += 1) {
    const copy = `${history}.replaced-settings${n === 1 ? "" : `-${n}`}.json`;
    let fd: number;
    try { fd = openNewFileAtName(copy); } catch (error) { if ((error as { code?: unknown } | null)?.code === "EEXIST") continue; throw refuse(error); }
    try { try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); } } catch (error) { try { unlinkSync(copy); } catch { /* gone */ } throw refuse(error); }
    return copy;
  }
}

export async function init(options: InitOptions): Promise<InitResult> {
  // A missing project would fail the config write after a grant, or be
  // created incidentally by a nested history without a physical project path.
  const directory = resolve(options.project);
  if (!presentOrRefuse(directory, "the project") || !statSync(directory).isDirectory()) {
    throw new HookError("init needs an existing project directory. Create the directory first or select one with --dir.");
  }
  // Keep initHistoryPath on the original arguments, just like the startup plan.
  const project = accountPlatform ? physicalInstallProject(directory) : canonicalProject(directory);
  const configFile = resolve(project, CONFIG_FILE);
  const problem = projectSiblingProblem(project);
  if (problem) throw new HookError(problem);
  const policy = options.protocol.defaultPolicy();
  const defaults = {
    sessionTtlMs: 24 * 3_600_000, askFallback: "deny", failOpen: false, enforceFromReadOnlyHistory: false, decisions: { onAllow: "defer", onReadOnly: "defer" },
    policy: { sideEffecting: policy.sideEffecting, readOnly: policy.readOnly, unmapped: "ask" },
  };
  let old: ReturnType<typeof ownSettings>, replacedSettings: ReplacedSettings | undefined;
  if (presentOrRefuse(configFile, "the config")) {
    if (!options.force) throw new HookError(`${configFile} exists (use --force to rewrite it)${accountPlatform ? ". Nothing was created. Run irontrellis doctor from the project first." : ""}`);
    refuseOtherHistory(configFile, project, options);
    old = ownSettings(configFile, defaults, { readOnly: policy.readOnly.filter(tool => !ADDED_READ_ONLY.includes(tool)), sideEffecting: policy.sideEffecting.filter(rule => rule.tool !== "ReadMcpResourceTool") });
    options.beforeRewrite?.(configFile);
  }
  const shellGrant = options.allow.filter((a) => SHELL_ACTIONS.includes(a));
  const defaultLayout = options.history === undefined;
  const historyPath = initHistoryPath(options);
  const stateDir = dirname(historyPath);
  const stateRoot = initStateRoot(project, options.project, stateDir);
  const ownerKey = ownerKeyPath(historyPath);
  const held = heldBy(ownerKey);
  const show = options.showPath ?? ((p: string): string => p);
  const warnings = [held === undefined ? sameUserWarning(ownerKey, stateDir) : signerHeldWarning(ownerKey, held)];
  const notes = [held === undefined
    ? "Same OS user: the agent runs as you, so it could read the owner key; here IronTrellis is a tripwire, not a boundary."
    : `The owner key is held by ${held}: anything running as you can ask it to sign, unless each use needs your approval.`];
  if (shellGrant.length > 0 && !options.acceptSameUserRisk) {
    throw new HookError(`refusing --allow ${shellGrant.join(",")}: on the same OS user a run-shell grant is equivalent to owner authority (the agent's shell can read ${ownerKey}). ` +
      "Pass --i-understand-same-user-risk to grant it anyway, or keep the owner key in a signer that asks a person to approve each signature (docs/reference/custody-signers.md §4).");
  }
  // A grant's resource is at most 128 characters (A-89.2): refuse before anything is written, not after the history exists.
  const resource = `repo:${project}`;
  // The core also bounds an Identifier at 256 UTF-8 bytes, which a path of multi-byte characters reaches first.
  if (options.allow.length > 0 && ([...resource].length > MAX_RESOURCE_CHARS || Buffer.byteLength(resource, "utf8") > MAX_RESOURCE_BYTES)) {
    throw new HookError(`refusing --allow: the grant's resource ${resource} is ${[...resource].length} characters (${Buffer.byteLength(resource, "utf8")} bytes in UTF-8), more than the ${MAX_RESOURCE_CHARS} characters or ${MAX_RESOURCE_BYTES} bytes a resource may have; ` +
      "run init without --allow and grant on a shorter resource with `irontrellis grant`, or move the project to a shorter path");
  }
  const grant = initialGrant(options, resource);
  const steps: string[] = [];
  const gitignores: string[] = [];
  let owner: LocalOwner;
  let created = false;
  let domain: AuthorizationDomain;
  let ownerId: string;
  let controllerId: string;
  const agentId = options.agentId ?? options.protocol.id;
  if ([agentId, options.roleId, options.owner, options.controller].some(v => v !== undefined && reservedHookId(v))) {
    throw new HookError("reserved identifier prefix in a hook identity");
  }
  checkInitialId(configIdentifier(agentId, "agentId"));
  if (options.roleId !== undefined) checkInitialId(configIdentifier(options.roleId, "roleId"));
  if (options.owner !== undefined) checkInitialId(options.owner);
  if (options.controller !== undefined) checkInitialId(options.controller);
  const nameProblem = options.connectorName === undefined ? undefined : connectorNameProblem(options.connectorName);
  if (nameProblem !== undefined) throw new HookError(nameProblem);
  const connector = connectorAgentId(agentId, options.connectorName);
  const lasting = (owner: string, controller: string): LastingNames => Object.freeze({
    owner, controller, agent: agentId, role: options.roleId ?? "role:coding-agent", connector,
    connectorNameFrom: options.connectorName === undefined ? "computer" : "option", grantResource: grant === undefined ? null : resource,
  });
  // Before anything is written to a history.
  const keepOld = (): void => {
    if (old !== undefined) replacedSettings = { settings: old.settings, copy: keepOldSettings(configFile, historyPath, old.text), otherHistory: typeof old.history !== "string" || resolve(project, old.history) !== historyPath };
  };
  if (presentOrRefuse(historyPath, "the history")) {
    // The config must name the owner (and the agent's controller) the history records, or every hook call fails.
    if (!existsSync(ownerKey)) throw new HookError(`the owner key for ${historyPath} is not at ${ownerKey}; the hook needs it to create the agent and admit sessions`);
    // SPEC-HEAP-SELF-RAISE-05 (A, table 2.1 row 7): the early refusal before init's first whole-history open, before anything
    // is written; core's one message, word for word, as an Error whose code is OWNER_WRITE_HEAP_TOO_SMALL.
    const refusal = heapRefusal(historyPath, "irontrellis-hook init");
    if (refusal !== undefined) throw new HookError(refusal.message, refusal.code);
    const store = openHistoryStore(historyPath);
    if (store.format === undefined) throw new HookError(`history ${historyPath} has no events`);
    const state = store.state();
    domain = state.genesis.domain;
    const principal = state.events.find((e) => e.type === "PRINCIPAL_CREATED");
    if (principal === undefined) throw new HookError(`history ${historyPath} records no owner (no PRINCIPAL_CREATED event)`);
    const recordedOwner = String(principal.data.principalId);
    if (options.owner !== undefined && options.owner !== recordedOwner) throw new HookError(`--owner ${options.owner} does not match the owner recorded in ${historyPath} (${recordedOwner})`);
    ownerId = recordedOwner;
    const agentEvent = state.events.find((e) => e.type === "AGENT_CREATED" && e.data.agentId === agentId);
    const recordedController = agentEvent === undefined ? undefined : String(agentEvent.data.controllerId);
    if (options.controller !== undefined && recordedController !== undefined && options.controller !== recordedController) {
      throw new HookError(`--controller ${options.controller} does not match the controller recorded for ${agentId} in ${historyPath} (${recordedController})`);
    }
    controllerId = options.controller ?? recordedController ?? "controller:irontrellis-hook";
    // SPEC §16.1, A-85: the hook writes format 2 only; a legacy, format-1 or fenced history is migrated first (init never
    // sets "enforceFromReadOnlyHistory": an operator who keeps enforcing from an older file sets it by hand).
    const readOnly = store.readOnlyReason();
    if (readOnly !== undefined) {
      throw new HookError(readOnly === "MIGRATED"
        ? `history ${historyPath} was migrated to format 2 and is kept read only; run init with --history <the migration target>`
        : `history ${historyPath} is a ${readOnly === "LEGACY" ? "legacy" : "format-1"} history, which this release reads but does not write: migrate it (irontrellis migrate ${historyPath} <target.jsonl>) and run init with --history <target.jsonl>`);
    }
    refuseOtherConnector(historyPath, configFile, agentId, connector, options.connectorName);
    keepOld();
    options.beforeHistoryWrite?.(lasting(ownerId, controllerId));
    owner = openLocalOwner({ historyFile: historyPath, domain, owner: ownerId, controller: controllerId, now: options.now });
    leaveKeyChange(owner); // an interrupted owner key change is settled by irontrellis witness sync, not by the way by an init
    steps.push(`history ${historyPath} reused (${state.head.position + 1} events, owner ${ownerId})`);
  } else {
    ownerId = options.owner ?? "principal:owner";
    controllerId = options.controller ?? "controller:irontrellis-hook";
    const missing = stateRoot === undefined ? undefined : firstMissingInside(stateRoot, stateDir);
    options.beforeHistoryWrite?.(lasting(ownerId, controllerId));
    if (defaultLayout) {
      ensurePrivateDir(options.stateHome);
      ensurePrivateDir(join(options.stateHome, "projects"));
    }
    ensurePrivateDir(stateDir);
    if (defaultLayout || missing !== undefined) chmodSync(stateDir, 0o700);
    if (missing !== undefined) {
      // A project-local state directory must never be committed (it holds private keys).
      const gitignore = join(missing, ".gitignore");
      const ignoreFd = openNewFileAtName(gitignore, 0o666); // MR-483: the file at the name, never through a link
      try { writeAllSync(ignoreFd, "# IronTrellis state: history, owner key, session keys. Never commit.\n*\n"); } finally { closeSync(ignoreFd); }
      gitignores.push(gitignore);
      steps.push(`${gitignore} written (the directory holds private keys)`);
    }
    keepOld();
    domain = createLocalDomain();
    owner = await createLocalOwner({ historyFile: historyPath, domain, owner: ownerId, controller: controllerId, now: options.now });
    created = true;
    steps.push(`history ${historyPath} created (owner key ${ownerKey}, ${FILE_ACCESS}; committed next owner key ${nextOwnerKeyPathFor(historyPath)}, ${FILE_ACCESS})`);
    // Pre-rotation: only the committed next key can rotate the owner key, and only while it is not on this host.
    warnings.push(`NOTE: the next owner key ${nextOwnerKeyPathFor(historyPath)} was written beside the owner key: ${NEXT_KEY_ON_HOST_WARNING} (irontrellis owner status; rotate with irontrellis owner rotate-key --next-key <file>).`);
    notes.push("The next owner key is on this machine, beside the owner key: move it offline, or it cannot protect a rotation.");
  }
  const historyRoot = initStateRoot(project, options.project, historyPath);
  if (historyRoot !== undefined) {
    const ignored = gitignores.length > 0 || existsSync(join(stateDir, ".gitignore"));
    warnings.push(`NOTE: the history and owner key are inside the project (${historyPath}), where the agent's own file tools can reach them. ` +
      "The protective rules refuse tool calls that name them, but the default layout (no --history) keeps them under ~/.irontrellis/projects/." +
      (ignored ? "" : ` Add "${relative(historyRoot, historyPath)}*" to .gitignore: it holds the owner key, session keys and handovers.`));
    notes.push(`The history and owner key are inside the project, where the agent's file tools can reach them${ignored ? "" : `; add "${relative(historyRoot, historyPath)}*" to .gitignore`}.`);
  }
  // A-42.3: a rule whose resource renders tool input is recorded by digest only (CONNECTOR refusal, never the rendered text).
  for (const rule of policy.sideEffecting) {
    if (rendersToolInput(rule.resource)) warnings.push(`NOTE: the rule for ${rule.tool} renders tool input into its resource (${rule.resource}); its refusals are recorded as CONNECTOR refusals carrying the template and a digest of the rendered request, never the tool input itself (A-42).`);
  }
  const raw = {
    version: CONFIG_VERSION,
    history: historyPath,
    owner: ownerId, controller: controllerId, domain,
    agentId, roleId: options.roleId ?? "role:coding-agent", protocol: options.protocol.id,
    sessionTtlMs: defaults.sessionTtlMs, askFallback: defaults.askFallback, failOpen: defaults.failOpen, connector: { agentId: connector },
    historyId: openHistoryStore(historyPath, { inspect: true, witness: false }).state().eventHistoryHashes[0],
    decisions: defaults.decisions,
    policy: defaults.policy,
  };
  const config = validateConfig(raw, configFile), atOpen = created ? 0 : owner.exportHistory().length;
  steps.push(...(await ensureAgent(owner, config)));
  steps.push(...(await ensureConnector(owner, config, options.now())));
  let grantId: string | undefined;
  if (grant) {
    const hookGrantAt = options.now();
    grantId = generatedHookId("grant", config.agentId, hookGrantAt);
    const permission = { to: config.agentId, actions: grant.actions, resources: [resource], expiresAt: grant.expiresAt };
    if (reservedHookId(grantId)) await owner.grant({ ...permission, hookGrantAt });
    else await owner.grant({ ...permission, id: grantId });
    steps.push(`granted ${options.allow.join(", ")} on ${resource} to ${config.agentId} until ${grant.until} (${grantId})`);
  }
  // Verify before reporting success: the config, read back from disk, opens the history as the hook will.
  verifyConfig(config);
  // Temp + rename: a FIFO or device left at the path (with --force) is replaced, never opened and written into.
  const configTemporary = `${configFile}.irontrellis-${process.pid}-${randomBytes(4).toString("hex")}.tmp`;
  const configFd = openNewFileAtName(configTemporary, 0o666); // MR-483: the file at the name, never through a link
  const prepared = JSON.stringify(raw, null, 2) + "\n";
  try { writeAllSync(configFd, prepared); fsyncSync(configFd); } finally { closeSync(configFd); }
  try { replaceFileSync(configTemporary, configFile); } catch (error) { try { unlinkSync(configTemporary); } catch { /* gone */ } throw error; }
  if (replacedSettings !== undefined) options.afterRewrite?.(replacedSettings);
  const written = loadConfigFile(configFile);
  const head = verifyConfig(written);
  steps.push(`config ${configFile} written and verified (owner ${written.owner}, agent ${written.agentId}, controller ${written.controller}, head ${head})`);
  if (options.protocol.id === "codex") {
    // Codex runs no hook at all when its config turns hooks off (live check B of the Codex route): the user's to check.
    // The user's config, then the project's: the last value wins.
    let off: string | undefined;
    for (const file of codexConfigFiles(project, process.env)) {
      let text: string;
      try { text = readRegularFile(file, 1_048_576); } catch (error) {
        // MR-481: only a missing config is passed over; one that cannot be read may turn Codex's hooks off: said, not skipped.
        const code = (error as { code?: unknown } | null)?.code;
        if (code === "ENOENT" || code === "ENOTDIR") continue;
        const why = typeof code === "string" ? code : "it cannot be read";
        warnings.push(`WARNING: ${file} could not be loaded (${why}): IronTrellis cannot tell whether Codex runs hooks here ([features] hooks). Check it in your own terminal.`);
        notes.push(`${show(file)} could not be loaded (${why}), so IronTrellis cannot tell whether Codex runs hooks here.`);
        continue;
      }
      const setting = codexHooksSetting(text);
      if (setting !== undefined) off = setting ? undefined : file;
    }
    if (off !== undefined) {
      warnings.push(`WARNING: ${off} sets [features] hooks = false: Codex runs no hooks there, so IronTrellis does not guard this project. Check it in your own terminal.`);
      notes.push(`${show(off)} turns Codex's hooks off ([features] hooks = false), so IronTrellis does not guard this project.`);
    }
  }
  if (options.protocol.id === "claude-code") {
    // Settings that would switch the guard off or run code beside it, found before the guard protects them: the user's to check.
    for (const file of claudeSettingsFiles(project, process.env)) {
      const read = readSettingsStrict(file);
      if (read.kind === "unloadable") {
        // MR-480: one that cannot be loaded may switch every hook off: said, not passed over.
        warnings.push(`WARNING: ${file} could not be loaded (${read.why}): IronTrellis cannot tell whether it switches every hook off ("disableAllHooks") or gives the hooks environment variables. Check it in your own terminal.`);
        notes.push(`${show(file)} could not be loaded (${read.why}), so IronTrellis cannot tell whether Claude Code runs hooks here.`);
        continue;
      }
      if (read.kind === "missing") continue;
      const doc = read.doc;
      const env = isRecord(doc.env) ? Object.keys(doc.env).filter((k) => /^(PATH$|NODE_|IRONTRELLIS_|CLAUDE_CONFIG_DIR$|DYLD_|LD_PRELOAD$|LD_LIBRARY_PATH$|LD_AUDIT$)/.test(k)) : [];
      if (doc.disableAllHooks === true) {
        warnings.push(`WARNING: ${file} sets "disableAllHooks": true: Claude Code runs no hooks there, so IronTrellis does not guard this project. Check it in your own terminal.`);
        notes.push(`${show(file)} sets "disableAllHooks": true, so IronTrellis does not guard this project.`);
      }
      if (env.length > 0) {
        warnings.push(`WARNING: ${file} sets ${env.join(", ")} in "env", which Claude Code gives the hooks: check that you set ${env.length === 1 ? "it" : "them"} yourself.`);
        notes.push(`${show(file)} gives the hooks ${env.join(", ")}: check that you set ${env.length === 1 ? "it" : "them"} yourself.`);
      }
    }
    if (!accountPlatform) {
      const pin = pinRuntime(options.stateHome);
      steps.push(`plugin runtime ${pin.file} written (node ${pin.node}, launcher ${pin.launcher})`);
    }
  }
  if (accountPlatform) {
    if (notePreparation(config, prepared)) steps.push("Saved a private project origin receipt. Hook approval is separate.");
    else {
      const origin = "Project origin unverified. A private preparation receipt outside the project could not be confirmed.";
      notes.push(origin);
      warnings.push(origin);
    }
    const note = "Project preparation only. Automatic runtime pinning is disabled. Run irontrellis-hook install in your own terminal before using the hooks.";
    notes.push(note);
    warnings.push(note);
  }
  const events = owner.exportHistory();
  return { configFile, history: historyPath, stateDir, ownerKey, created, steps, grant: grantId, config: written, gitignores, staysInHistory: lasting(ownerId, controllerId), signaturePending: !unsignedHead(historyPath, events) ? undefined : events.length > atOpen ? "this run" : "earlier", replacedSettings, warnings, notes };
}

// ---------------------------------------------------------------- the interpreter and launcher, by absolute path

/**
 * The node to name in hook entries and the plugin's runtime pin: the PATH entry that resolves to this process's node (it
 * survives an upgrade that moves the real binary, e.g. Homebrew's /opt/homebrew/bin/node), else process.execPath.
 */
export function stableNode(env: Readonly<Record<string, string | undefined>> = process.env): string {
  const exec = realpathSync(process.execPath), named = onPath(process.platform === "win32" ? "node.exe" : "node", env);
  try { if (named !== undefined && realpathSync(named) === exec) return named; } catch { /* fall through */ }
  return process.execPath;
}
/**
 * Refuse a node or launcher a hook entry may not name (hook-wrappers.ts hookPathRefusal): a shell character on every platform, and
 * on win32 (MR-439 item 4) a UNC path, a launcher outside the account's own profile (MR-440 item 2: the node may be outside
 * it), or a junction or symbolic link on the way, each with its own code; MR-448: a path whose reads fail, and a node that is
 * not the Node.js running install (hook-wrappers.ts hookInterpreterRefusal, the rule route and doctor share). `check` is for tests.
 */
export function checkHookPaths(node: string, launcher: string, check: HookCheck = {}): void {
  const refusal = hookInterpreterRefusal(node, check.fs, check.running) ?? hookPathRefusal(launcher, check.profile, check.fs);
  if (refusal === undefined) return;
  const entry = `cannot write a hook entry for ${JSON.stringify(node)} ${JSON.stringify(launcher)}`;
  if (refusal.code === "HOOK_PATH_UNC") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_PATH_UNC");
  if (refusal.code === "HOOK_PATH_OUTSIDE_PROFILE") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_PATH_OUTSIDE_PROFILE");
  if (refusal.code === "HOOK_PATH_LINKED") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_PATH_LINKED");
  if (refusal.code === "HOOK_PATH_UNREADABLE") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_PATH_UNREADABLE");
  if (refusal.code === "HOOK_PATH_UNRESOLVED") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_PATH_UNRESOLVED");
  if (refusal.code === "HOOK_NODE_OTHER_FILE") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_NODE_OTHER_FILE");
  if (refusal.code === "HOOK_NODE_OTHER_PATH") throw new HookError(`${entry}: ${refusal.text}; pass --command`, "HOOK_NODE_OTHER_PATH");
  throw new HookError(`${entry}: a path with shell characters ($, quotes, ;, |, …); pass --command`);
}
/**
 * Build a shell command from the Node and launcher paths and a host wrapper.
 * On macOS and Linux, `irontrellis-hook install` generates direct entries for the recorded scope.
 * Windows uses the exec form for Claude Code and `irontrellis-hook` on PATH for Codex and Cursor by default.
 */
export const hookCommand = (env: Readonly<Record<string, string | undefined>> = process.env, agent = "claude-code"): string => {
  const node = stableNode(env), launcher = realpathSync(OWN_LAUNCHER);
  checkHookPaths(node, launcher);
  const wrapper = HOOK_WRAPPERS[agent];
  if (wrapper === undefined) throw new HookError(`no hook entry for agent ${JSON.stringify(agent)}`);
  return hookEntryProgram(node, launcher, wrapper);
};
/**
 * Claude Code on Windows (MR-439 item 4): the program and first argument of the exec-form entry install writes,
 * `{ "command": <node>, "args": [<launcher>, "claude-code", <Event>] }`. Claude Code spawns that with no shell ("Exec form
 * runs when args is present ... There is no shell", https://code.claude.com/docs/en/hooks, Exec form and shell form), where a
 * shell-form entry would run in Git Bash, or in PowerShell when Git Bash is not installed. Checked as hookCommand's paths are;
 * the node is the PATH entry when it passes, else this node's real path.
 */
export const hookExecArgv = (env: Readonly<Record<string, string | undefined>> = process.env, check: HookCheck = {}): readonly [string, string] => {
  const launcher = realpathSync(OWN_LAUNCHER), named = stableNode(env);
  let real: string | undefined;
  try { real = realpathSync.native(process.execPath); } catch { real = undefined; }
  const node = real !== undefined && real !== named && hookInterpreterRefusal(named, check.fs, check.running) !== undefined && hookInterpreterRefusal(real, check.fs, check.running) === undefined ? real : named;
  checkHookPaths(node, launcher, check);
  return Object.freeze([node, launcher] as const);
};
/** Write the plugin's runtime pin (`<state home>/plugin-runtime`: the node, then the launcher's realpath; 0600). */
export function pinRuntime(stateHome: string, env: Readonly<Record<string, string | undefined>> = process.env): Readonly<{ file: string; node: string; launcher: string }> {
  if (accountPlatform) throw new HookError("No pin was written. Use irontrellis-hook install claude-code --plugin with an explicit scope in your own terminal.");
  const node = stableNode(env), launcher = realpathSync(OWN_LAUNCHER), file = join(stateHome, RUNTIME_PIN_NAME);
  if (/[\n\r]/.test(node + launcher)) throw new HookError(`cannot pin a node or launcher path with a line break (${JSON.stringify(node)}, ${JSON.stringify(launcher)})`);
  ensurePrivateDir(stateHome);
  writePrivateFile(file, `${node}\n${launcher}\n`);
  return { file, node, launcher };
}

/** Open the history exactly as the hook does and read the agent; returns the head position. */
function verifyConfig(config: HookConfig): number {
  const owner = openOwner(config, () => Date.now());
  const report = owner.handover(config.agentId);
  const events = owner.exportHistory();
  const agent = events.find((e) => e.type === "AGENT_CREATED" && e.data.agentId === config.agentId);
  if (agent !== undefined && String(agent.data.controllerId) !== config.controller) throw new HookError(`config check failed: ${config.agentId} is controlled by ${String(agent.data.controllerId)}, not ${config.controller}`);
  return report.head.position;
}

// ---------------------------------------------------------------- the hook's connector identity

/** `hooks:<host>` (docs/API.md §2), as an identifier: the host name's unusual characters become `-`. `init --connector-name` gives another name. */
export const connectorAgentId = (agentId: string, name?: string): string => {
  const host = name ?? (hostname().toLowerCase().replace(/[^a-z0-9.-]+/g, "-").slice(0, 64) || "host");
  const id = `hooks:${host}`;
  return id === agentId ? `${id}:connector` : id;
};
/**
 * The computer's name is worked out here only; every later step reads the connector from the config. So init run again on a
 * history whose connector has another name must not add this one: the connector's key file names it, or, when the key is
 * lost, the config that --force replaces. Refused before anything is added; ensureConnector would refuse the key file only
 * after the agent was written.
 */
function refuseOtherConnector(history: string, configFile: string, agentId: string, connector: string, chosen: string | undefined): void {
  const read = readPrivateJsonStrict(connectorKeyFile(history));
  let recorded: string | undefined;
  if (read.kind === "loaded") {
    if (isRecord(read.value) && read.value.version === CONNECTOR_KEY_VERSION && typeof read.value.agentId === "string") recorded = read.value.agentId;
  } else if (read.kind === "missing" && chosen === undefined) {
    try { const config = loadConfigFile(configFile); if (config.history === history) recorded = config.connector?.agentId; } catch { /* none, or one --force repairs */ }
  }
  if (recorded === undefined || recorded === connector) return;
  const name = /^hooks:([a-z0-9.-]{1,64})(?::connector)?$/.exec(recorded)?.[1];
  // The option with the recorded name in it. "hooks:<name>:connector" exists only beside the agent "hooks:<name>", and that agent never has "hooks:<name>".
  const next = name === undefined ? "--connector-name cannot give that name, so have the owner review the connector"
    : connectorAgentId(agentId, name) === recorded ? `to keep it, run init again with --connector-name=${name}`
    : recorded === agentId ? `to keep it, run init again with --connector-name=${name} and another --agent-id`
    : `to keep it, run init again with --agent-id=hooks:${name} --connector-name=${name}`;
  throw new HookError(`the connector of ${history} is ${JSON.stringify(recorded)}, not ${JSON.stringify(connector)}; nothing was added to the history: ${next}`);
}
/** One year: the connector session outlives agent sessions; a missing live key requires explicit owner renewal. */
const CONNECTOR_TTL_MS = 365 * 86_400_000;

/**
 * The hook's own agent and runtime session, created under the owner key (never by an agent): it signs CONNECTOR refusals
 * only (A-42 rendered resources, A-38.4 agents without a current session). Its key is kept in `<history>.connector.json`
 * (owner-only, under the protect list's history prefix). Idempotent: a current session with its key file is reused.
 */
export async function ensureConnector(owner: LocalOwner, config: HookConfig, now: number): Promise<readonly string[]> {
  if (config.connector === undefined || owner.format !== "irontrellis-event/2") return [];
  const agentId = config.connector.agentId, keyFile = connectorKeyFile(config.history), steps: string[] = [];
  if (!owner.exportHistory().some((e) => e.type === "AGENT_CREATED" && e.data.agentId === agentId)) {
    await owner.createAgent({ id: agentId });
    steps.push(`connector agent ${agentId} created (it signs CONNECTOR refusals only)`);
  }
  // MR-479: the key file is read strictly. Only a missing one is made anew; one that cannot be loaded (cannot be examined,
  // opened or read, a link, not a regular file, too large, not JSON, or not this agent's connector key record) refuses
  // before a session is admitted or the file is replaced: it may hold the key of a connector session the history admits.
  const read = readPrivateJsonStrict(keyFile);
  const held = read.kind === "loaded" ? read.value as Record<string, unknown> | null : undefined;
  const why = read.kind === "refused" ? read.why
    : read.kind === "loaded" && (held === null || typeof held !== "object" || Array.isArray(held) || held.version !== CONNECTOR_KEY_VERSION || held.agentId !== agentId || typeof held.sessionId !== "string")
      ? "it is not this agent's connector key record" : undefined;
  if (why !== undefined) throw new HookError(`the connector key file ${keyFile} cannot be loaded (${why}); nothing was admitted or replaced: preserve the file and have the owner review the connector key and session before retrying`);
  if (held !== undefined && held !== null && typeof held === "object" && held.version === CONNECTOR_KEY_VERSION && held.agentId === agentId && typeof held.sessionId === "string") {
    const session = owner.runtimeSession(held.sessionId);
    if (session !== null && session.controlEpoch === session.agentControlEpoch && !session.agentTerminated && (session.expiresAt === undefined || now < session.expiresAt)) return steps;
  }
  const sessions = owner.handover(agentId, { at: now }).sessions;
  if (sessions.some(s => s.current))
    throw new HookError("The connector still has a current session. Keep hosts closed. Only the owner may run init --renew-connector after verifying the missing key, history ID and connector agent.");
  const last = sessions.at(-1);
  const epoch = last ? owner.runtimeSession(last.sessionId)?.agentControlEpoch : 1;
  if (!epoch) throw new HookError("Cannot verify the connector epoch.");
  const sessionId = `${agentId}:${now}`;
  await admitConnector(owner, agentId, epoch, sessionId, keyFile, now, false);
  steps.push(`connector session ${sessionId} admitted until ${new Date(now + CONNECTOR_TTL_MS).toISOString()} (key ${keyFile}, ${FILE_ACCESS})`);
  return steps;
}

export async function admitConnector(owner: LocalOwner, agentId: string, epoch: number, sessionId: string,
  keyFile: string, now: number, exclusive: boolean): Promise<void> {
  const pair = generateKeyPair("ed25519", sessionId);
  await owner.admitRuntime({ session: sessionId, agent: agentId, epoch, key: sessionId, credential: pair.credential, expiresAt: now + CONNECTOR_TTL_MS });
  const text = JSON.stringify({ version: CONNECTOR_KEY_VERSION, agentId, sessionId, keyId: pair.keyId, scheme: pair.scheme,
    credential: pair.credential, privateKey: pair.privateKey, admittedAt: now }, null, 2) + "\n";
  if (!exclusive) return writePrivateFile(keyFile, text);
  try {
    // Keep the private staging name under the protected history prefix.
    // Like the owner key, publish only complete bytes without overwriting.
    const pending = keyFile + ".pending-" + randomBytes(12).toString("hex");
    const fd = openNewFileAtName(pending, 0o600);
    try {
      try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
      linkSync(pending, keyFile);
    } finally { unlinkSync(pending); }
    if (process.platform !== "win32" && !syncDirectorySync(dirname(keyFile))) throw new HookError("Cannot confirm the connector key.");
  } finally {
    // A completed admission needs its head attestation even if key storage failed.
    await owner.flush();
  }
}

// ---------------------------------------------------------------- session list / release (operator)

export type SessionEntry = Readonly<{ hostSessionId: string | undefined; sessionId: string; keyFile: string; current: boolean; released: boolean }>;

/** The session key files held for the config's agent, with whether each session is current in the history. */
export function listSessions(config: HookConfig, now: number, problems: SessionKeyProblem[] = []): readonly SessionEntry[] {
  const owner = openOwner(config, () => now, "admin");
  const sessions = owner.handover(config.agentId, { at: now }).sessions;
  return sessionKeys(config, problems).map((k) => ({ hostSessionId: k.hostSessionId, sessionId: k.sessionId, keyFile: k.path, current: sessions.some((s) => s.sessionId === k.sessionId && s.current), released: k.released }));
}

/**
 * Remove the private key for one host session or all of them. Return the affected entries with their current history status.
 * A record that could not be checked or rewritten is added to `problems`, and the others are still released. For one host
 * session that is only its own file, or the folder.
 */
export function releaseSessions(config: HookConfig, hostSessionId: string | undefined, now: number, problems: SessionKeyProblem[] = []): readonly SessionEntry[] {
  const unchecked: SessionKeyProblem[] = [];
  const keys = sessionKeys(config, unchecked).filter((k) => hostSessionId === undefined || k.hostSessionId === hostSessionId);
  const own = hostSessionId === undefined ? undefined : [sessionKeyFile(config, hostSessionId), sessionsDir(config.history)];
  problems.push(...unchecked.filter((p) => own === undefined || own.includes(p.path)));
  const released = new Set<string>();
  for (const k of keys) {
    try { if (releaseSessionKey(k, now)) released.add(k.path); }
    catch (error) { problems.push({ path: k.path, why: `its key could not be removed (${String((error as { code?: unknown } | null)?.code ?? "unknown")})` }); }
  }
  return listSessions(config, now).filter((e) => released.has(e.keyFile));
}

/** What an installation says when a session key of its agent is still held: a session that ended while its calls were refused
 * could not release its key, and until then no other session of the agent is admitted. Reads only; undefined when none is held.
 * The variable names the policy, so the printed commands work from any directory. */
export function heldSessionText(file: string, now: number): string | undefined {
  const command = (words: string): string => `${CONFIG_ENV}=${shellQuote(file)} irontrellis-hook session ${words}`;
  let held: readonly SessionEntry[];
  try { held = listSessions(loadConfigFile(file), now).filter((e) => e.current && !e.released); }
  catch { return "Could not check whether a session key is still held. Check it with:\n" + command("list"); }
  if (held.length === 0) return undefined;
  return "A session key of this agent is still held. Until it is released or expires, no other session of this agent is admitted.\n" +
    "If that session is still open in the host, leave its key. Only after you confirm that it has ended, release it with:\n" +
    held.map((e) => command(e.hostSessionId === undefined ? "list" : "release " + sessionReleaseArgument(e.hostSessionId))).join("\n");
}

// ---------------------------------------------------------------- install

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** One change `install` makes (or would make) to the settings file. */
export type InstallChange = Readonly<{
  /** added: our handler was missing; updated: our handler differed (old command/timeout); unchanged; removed: a duplicate of ours; setting: a top-level key we need was absent. */
  kind: "added" | "updated" | "unchanged" | "removed" | "setting";
  /** Where, e.g. `hooks.PreToolUse` or `version`. */
  path: string;
  before?: unknown;
  after?: unknown;
}>;
export type SettingsPlan = Readonly<{ settings: Record<string, unknown>; changes: readonly InstallChange[]; changed: boolean }>;

const unquote = (token: string): string => token.replace(/^["']+|["']+$/g, "");
/** A node interpreter by name or path (`node`, `node.exe`). */
const isNode = (w: string): boolean => /^node(\.exe)?$/i.test(w.split(/[\\/]/).pop() ?? "");
/** `irontrellis-hook` as a program: by name or path, with a Windows or script suffix. */
const isHookProgram = (token: string): boolean => /^irontrellis-hook(\.cmd|\.ps1|\.js|\.mjs|\.exe)?$/i.test(unquote(token).split(/[\\/]/).pop() ?? "");
/** For the look-alike net: quotes, backslashes, carets and backticks removed, lower case. */
const normalized = (text: string): string => text.replace(/['"\\`^]/g, "").toLowerCase();

/**
 * The program part is the hook itself: `irontrellis-hook` (by name or path) as the only token, or after `npx` and its
 * flags (`--no-install`, `-y`, `-p <pkg>` …). A wrapper (`env X=1 audit irontrellis-hook`, `a; irontrellis-hook`) is
 * not: keeping or dropping it is the operator's call, so such an entry is refused unless it is given as `--command`.
 */
const isPlainHookProgram = (program: string): boolean => {
  // The forms install writes, any node (a node upgrade must not make an entry foreign): `/bin/sh -c '<a HOOK_WRAPPERS wrapper>' <node>
  // <launcher>` now, and `<node> <launcher>` (3e3cf1d).
  const quoted = shellWords(program);
  if (quoted.length === 5 && quoted[0] === "/bin/sh" && quoted[1] === "-c" && [...Object.values(HOOK_WRAPPERS), ...EARLIER_HOOK_WRAPPERS].includes(quoted[2]!) && isNode(quoted[3]!) && isHookProgram(quoted[4]!)) return true;
  if (quoted.length === 2 && isNode(quoted[0]!) && isHookProgram(quoted[1]!)) return true;
  const tokens = program.split(/\s+/);
  if (tokens.length === 1) return isHookProgram(tokens[0]!);
  if (tokens[0] !== "npx") return false;
  let i = 1;
  while (i < tokens.length - 1) {
    const t = tokens[i]!;
    if (t === "-p" || t === "--package") { i += 2; continue; }
    if (/^(--no-install|--yes|-y|--no|-q|--quiet|--package=\S+)$/.test(t)) { i += 1; continue; }
    return false;
  }
  return i === tokens.length - 1 && isHookProgram(tokens[i]!);
};

export type PlanOptions = Readonly<{
  /** The command IronTrellis's entries run now (`install --command`). */
  command?: string;
  /** An earlier `--command` whose entries are IronTrellis's too, to be replaced (`install --replace-command`). */
  replaceCommand?: string;
}>;

type Verdict = "ours" | "foreign" | Readonly<{ ambiguous: string }>;

/**
 * Classify a handler found under `event`. Ours: the command ends with exactly ` <agent> <event>` and its program is the
 * plain hook, the `--command` given now or the `--replace-command`. Anything else that mentions irontrellis-hook
 * (any case, quotes and escapes removed) or ends with the ` <agent> <event>` tail is ambiguous (refused with a hint).
 */
const classify = (handler: unknown, agent: string, event: string, options: PlanOptions): Verdict => {
  // MR-439 item 4: Claude Code's exec form on win32, `{ command: <node>, args: [<launcher>, <agent>, <event>] }` (any node).
  if (process.platform === "win32" && isRecord(handler) && Array.isArray(handler.args)) {
    const argv: unknown[] = [handler.command, ...handler.args];
    if (argv.length === 4 && argv.every((w) => typeof w === "string") && argv[2] === agent && argv[3] === event && isNode(argv[0] as string) && isHookProgram(argv[1] as string)) return "ours";
  }
  const text = isRecord(handler) && typeof handler.command === "string" ? handler.command.trim() : undefined;
  const tail = ` ${agent} ${event}`;
  if (text !== undefined && text.endsWith(tail)) {
    const program = text.slice(0, -tail.length).trim();
    if (program !== "" && (program === options.command?.trim() || program === options.replaceCommand?.trim() || isPlainHookProgram(program))) return "ours";
    return { ambiguous: `it runs ${JSON.stringify(program)} with this event's IronTrellis arguments (if it is an earlier IronTrellis entry, pass --replace-command ${JSON.stringify(program)}; to keep a wrapper, pass it as --command)` };
  }
  if (normalized(JSON.stringify(handler)).includes("irontrellis-hook")) return { ambiguous: "it mentions irontrellis-hook but is not an entry install writes" };
  if (text !== undefined && normalized(text).trimEnd().endsWith(normalized(tail))) return { ambiguous: "it ends with this event's IronTrellis arguments" };
  return "foreign";
};

/** The agent id and command our entry was built with (`<command> <agent> <event>`). */
const entryIdentity = (entry: InstallEntry): { agent: string; command: string } => {
  const hooks = entry.content.hooks as Record<string, readonly unknown[]>;
  const [event, entries] = Object.entries(hooks)[0]!;
  const handler = handlersOf(entries[0])[0] as { command: string; args?: readonly string[] };
  // The exec form (MR-439 item 4): its program and arguments, spelled as a shell command.
  if (handler.args !== undefined) return { agent: handler.args[handler.args.length - 2]!, command: [handler.command, ...handler.args.slice(0, -2)].map(shellQuote).join(" ") };
  const text = handler.command;
  const words = text.slice(0, -(event.length + 1)).trimEnd();
  const agent = words.slice(words.lastIndexOf(" ") + 1);
  return { agent, command: words.slice(0, words.length - agent.length).trimEnd() };
};

/**
 * Plan the merge of our hook entries into an existing settings document. Only IronTrellis's own handlers are
 * touched (see `classify`): a missing one is added, one with an old command or timeout is replaced in place, and
 * duplicates of ours in the same event are removed. Ours counts as installed only in a catch-all group (no matcher,
 * `""` or `"*"`); a copy under any other matcher would run for those tools only, so the document is refused rather than
 * "repaired". Every other key, event and handler is kept, in its order. Refuses (throws) a document
 * it cannot merge safely: not an object, `hooks` or an event list of the wrong type, or an ambiguous handler.
 */
export function planSettings(existing: unknown, entry: InstallEntry, file = entry.path, options: PlanOptions = {}): SettingsPlan {
  if (existing !== undefined && !isRecord(existing)) throw new HookError(`${file} is not a JSON object; refusing to overwrite it (fix or move it aside, then install again)`);
  const identity = entryIdentity(entry), agent = identity.agent;
  const opts: PlanOptions = { command: options.command ?? identity.command, ...(options.replaceCommand === undefined ? {} : { replaceCommand: options.replaceCommand }) };
  return mergePlan(existing, entry, file, (h, event) => classify(h, agent, event, opts), false);
}

function mergePlan(existing: Record<string, unknown> | undefined, entry: InstallEntry, file: string,
  classifyEntry: (handler: unknown, event: string) => Verdict, account: boolean): SettingsPlan {
  const base: Record<string, unknown> = { ...(existing ?? {}) };
  const changes: InstallChange[] = [];
  for (const [key, value] of Object.entries(entry.content)) {
    if (key !== "hooks") {
      if (base[key] === undefined) { base[key] = value; changes.push({ kind: "setting", path: key, after: value }); }
      continue;
    }
    if (base.hooks !== undefined && !isRecord(base.hooks)) throw new HookError(`${file}: "hooks" is not an object; refusing to overwrite it`);
    const hooks: Record<string, unknown> = { ...((base.hooks as Record<string, unknown> | undefined) ?? {}) };
    for (const [event, ourEntries] of Object.entries(value as Record<string, readonly unknown[]>)) {
      const path = `hooks.${event}`;
      if (hooks[event] !== undefined && !Array.isArray(hooks[event])) throw new HookError(`${file}: "${path}" is not a list; refusing to overwrite it`);
      const ourHandler = handlersOf(ourEntries[0])[0] as Record<string, unknown>;
      const current: unknown[] = [...((hooks[event] as unknown[] | undefined) ?? [])];
      // Locate our handlers: [entry index, handler index or -1 for a Cursor-style handler entry].
      const found: [number, number][] = [];
      const check = (h: unknown, where: string): boolean => {
        const verdict = classifyEntry(h, event);
        if (verdict === "ours") return true;
        if (verdict !== "foreign") throw ambiguous(file, `${path}${where}`, h, verdict.ambiguous);
        return false;
      };
      current.forEach((e, i) => {
        if (isRecord(e) && Array.isArray(e.hooks)) {
          e.hooks.forEach((h, j) => {
            if (!check(h, "")) return;
            if (account && !accountGroup(e)) throw new HookError("Review the hook group before installing.");
            if (!isCatchAll(e)) {
              throw new HookError(`${file}: ${path} has IronTrellis's hook under matcher ${JSON.stringify(e.matcher)}, so it would run only for those tools; refusing to count it as installed or to change the file (remove that entry or its matcher group by hand, then install again): ${JSON.stringify(h)}`);
            }
            found.push([i, j]);
          });
        } else if (check(e, "")) found.push([i, -1]);
      });
      if (account && (found.length > 1 || found.some(([, j]) => (j < 0) !== (ourHandler === ourEntries[0])))) {
        throw new HookError("Review the duplicate or misplaced hook entries before installing.");
      }
      if (found.length === 0) {
        current.push(...ourEntries);
        changes.push({ kind: "added", path, after: ourHandler });
      } else {
        const handlerAt = ([i, j]: [number, number]): unknown => (j < 0 ? current[i] : (current[i] as { hooks: unknown[] }).hooks[j]);
        const [first, ...duplicates] = found;
        const before = handlerAt(first!);
        // Duplicates first, from the end, so earlier indices stay valid; a matcher group left empty goes too.
        for (const [i, j] of [...duplicates].reverse()) {
          changes.push({ kind: "removed", path, before: handlerAt([i, j]) });
          if (j < 0) { current.splice(i, 1); continue; }
          const group = { ...(current[i] as Record<string, unknown>) }, list = [...(group.hooks as unknown[])];
          list.splice(j, 1);
          if (list.length === 0) current.splice(i, 1);
          else { group.hooks = list; current[i] = group; }
        }
        if (canonical(before) === canonical(ourHandler)) changes.push({ kind: "unchanged", path, after: ourHandler });
        else {
          const [i, j] = first!;
          if (j < 0) current[i] = ourHandler;
          else { const group = { ...(current[i] as Record<string, unknown>) }, list = [...(group.hooks as unknown[])]; list[j] = ourHandler; group.hooks = list; current[i] = group; }
          changes.push({ kind: "updated", path, before, after: ourHandler });
        }
      }
      hooks[event] = current;
    }
    base.hooks = hooks;
  }
  return { settings: base, changes, changed: changes.some((c) => c.kind !== "unchanged") };
}

/** Memory-only review. Hand the terminal a list of proposed entry changes,
 * never the full settings document or the contents of unrelated handlers. */
export function planAccountSettings(protocol: Protocol, home: string, row: AccountProposal, prior: readonly AccountEntry[],
  original: string | undefined) {
  const file = accountSettingsPath(home, row);
  const snippet = accountSnippet(protocol, home, row);
  const sameKey = (old: AccountEntry) => old.host === row.host && old.scope === row.scope &&
    old.route === row.route && old.project?.path === row.project?.path;
  if (prior.some(old => sameKey(old) && old.settings !== file)) {
    throw new HookError("The settings location changed. Review the earlier installation before continuing.");
  }
  const recorded = prior.filter(old => old.host === row.host && old.settings === file && old.route !== "plugin");
  /** The entry install writes for this row, with nothing but its Node path and package path different. */
  const isEarlierProgram = (handler: unknown, event: string): boolean => {
    if (!isRecord(handler) || typeof handler.command !== "string") return false;
    const words: readonly unknown[] = Array.isArray(handler.args) ? handler.args : shellWords(handler.command);
    const [runtime, path] = words.slice(-5);
    if (typeof runtime !== "string" || typeof path !== "string" || !path.endsWith("/bin/" + basename(row.launcher.path))) return false;
    try { return sameProgram(handler, accountHostProgram({ ...row, runtime, launcher: { ...row.launcher, path } }, event, home)); }
    catch { return false; }
  };
  const identify = (handler: unknown, event: string): Verdict => {
    if (sameProgram(handler, accountHostProgram(row, event, home))) return "ours";
    for (const old of recorded) {
      if (sameProgram(handler, accountHostProgram(old, event, home))) return sameKey(old) ? "ours" : "foreign";
    }
    // A reinstall that stopped after the account record left the handlers of the
    // earlier Node or package path. Replace those for the recorded key alone.
    if (recorded.some(sameKey) && isEarlierProgram(handler, event)) return "ours";
    // A plain legacy hook is eligible for a hook upgrade only. Never
    // adopt a custom wrapper or quietly switch between hook and client.
    const legacy = classify(handler, row.host, event, {});
    if (legacy === "ours" && (row.route !== "hook" || !isRecord(handler) || Object.hasOwn(handler, "args"))) {
      return { ambiguous: "unrecognized earlier installation" };
    }
    return legacy;
  };
  try {
    const existing = original === undefined ? undefined : parseStrictJson(original);
    if (existing !== undefined && (!isRecord(existing) ||
      (Object.hasOwn(existing, "disableAllHooks") && existing.disableAllHooks !== false) ||
      (row.host === "cursor" && existing.version !== undefined && existing.version !== 1))) {
      throw new HookError("Review the host settings.");
    }
    const plan = mergePlan(existing, snippet, file, identify, true);
    if (plan.changed && original !== undefined && lossyNumber(original)) throw new HookError("Review the settings numbers.");
    const intended = !plan.changed && original !== undefined ? original :
      JSON.stringify(plan.settings, null, original === undefined ? 2 : indentOf(original)) +
      (original === undefined || original.endsWith("\n") ? "\n" : "");
    const entriesDigest = accountDigest(canonical(snippet.content));
    return Object.freeze({ file, entriesDigest, original, intended, changed: plan.changed, changes: plan.changes });
  } catch {
    // classify and the legacy merger can include whole settings in an
    // error. Do not transport those values into diagnostics.
    throw new HookError("Cannot safely merge the host settings. Check for duplicate, disabled or unrecognized hook entries.");
  }
}

/** Invert an exact recorded installation in memory. Only the file path
 * and event names belong in a preview. Both documents are private inputs
 * to the later review and write, never diagnostic text. */
export function planRecordedHostRemoval(protocol: Protocol, home: string, row: AccountEntry, original: string) {
  const refuse = () => new HookError("Cannot verify the recorded handlers. Review the host settings before removing this entry.");
  try {
    // Verify the derived location, full handler digest, event coverage
    // and group shape before selecting anything for removal.
    if (!recordedSettingsMatch(protocol, home, row, original) || lossyNumber(original)) throw refuse();
    const settings = parseStrictJson(original);
    const expected = accountSnippet(protocol, home, row).content.hooks;
    if (!isRecord(settings) || !isRecord(settings.hooks) || !isRecord(expected)) throw refuse();
    const hooks = settings.hooks, events = Object.keys(expected);
    for (const event of events) {
      const groups = hooks[event];
      if (!Array.isArray(groups)) throw refuse();
      const program = accountHostProgram(row, event, home);
      let removed = 0;
      for (let i = groups.length - 1; i >= 0; i--) {
        const group: unknown = groups[i];
        const j = handlersOf(group).findIndex(handler => sameProgram(handler, program));
        if (j < 0) continue;
        if (row.host === "cursor") groups.splice(i, 1);
        else {
          if (!isRecord(group) || !Array.isArray(group.hooks)) throw refuse();
          group.hooks.splice(j, 1);
          if (!group.hooks.length) groups.splice(i, 1);
        }
        removed++;
      }
      if (removed !== 1) throw refuse();
      if (!groups.length) delete hooks[event];
    }
    const intended = JSON.stringify(settings, null, indentOf(original)) + (original.endsWith("\n") ? "\n" : "");
    if (!events.length || Buffer.byteLength(intended) > ACCOUNT_LIMIT) throw refuse();
    return Object.freeze({ file: row.settings, original, intended, events: Object.freeze(events) });
  } catch { throw refuse(); }
}

/** A completed host change can precede its account update. Only a
 * completely absent set is eligible for record cleanup. Any other
 * recognizable entry requires a separate operator review. */
export function planHostRemoval(protocol: Protocol, home: string, row: AccountEntry, original: string | undefined) {
  const refuse = () => new HookError("Review the recorded hook set before removing this installation.");
  const file = accountSettingsPath(home, row);
  if (row.settings !== file || row.route === "plugin" || protocol.id !== row.host) throw refuse();
  const absent = (text: string | undefined) => {
    if (text === undefined) return true;
    if (Buffer.byteLength(text) > ACCOUNT_LIMIT) throw refuse();
    const settings = parseStrictJson(text);
    if (!isRecord(settings)) throw refuse();
    if (!Object.hasOwn(settings, "hooks")) return true;
    if (!isRecord(settings.hooks)) throw refuse();
    for (const [event, groups] of Object.entries(settings.hooks)) {
      if (!Array.isArray(groups)) throw refuse();
      for (const group of groups) {
        if (!isRecord(group)) throw refuse();
        const text = normalized(JSON.stringify(group));
        if (text.includes("irontrellis-hook") || text.includes("--entry=1.")) return false;
        for (const handler of handlersOf(group)) {
          if (classify(handler, row.host, event, {}) !== "foreign") return false;
        }
      }
    }
    return true;
  };
  if (absent(original)) return Object.freeze({ file, original, intended: original, events: Object.freeze([]), changed: false as const });
  if (original === undefined) throw refuse();
  const plan = planRecordedHostRemoval(protocol, home, row, original);
  if (!absent(plan.intended)) throw refuse();
  return Object.freeze({ ...plan, changed: true as const });
}

const ambiguous = (file: string, path: string, handler: unknown, why: string): Error =>
  new HookError(`${file}: ${path} has an entry install cannot classify: ${JSON.stringify(handler)}; ${why}. Refusing to change the file: edit or remove that entry by hand, then install again`);

/** Merge our entries into an existing settings document (see `planSettings`); returns the merged document. */
export function mergeSettings(existing: unknown, entry: InstallEntry, options: PlanOptions = {}): Record<string, unknown> {
  return planSettings(existing, entry, entry.path, options).settings;
}

/**
 * The first number literal in `text` (outside strings) that JSON cannot write back as it is (`12345678901234567890`,
 * `1.0`, `1e3`, `-0`): rewriting would silently change it.
 */
export function lossyNumber(text: string): { literal: string; rewritten: string } | undefined {
  const re = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    const literal = m[0];
    if (literal.startsWith("\"")) continue;
    const rewritten = JSON.stringify(JSON.parse(literal));
    if (rewritten !== literal) return { literal, rewritten };
  }
  return undefined;
}

/** A minimal unified diff (3 lines of context) between two texts, for `install --dry-run`. */
export function unifiedDiff(before: string, after: string, name: string): string {
  const a = before === "" ? [] : before.replace(/\n$/, "").split("\n"), b = after.replace(/\n$/, "").split("\n");
  const n = a.length, m = b.length;
  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) for (let j = m - 1; j >= 0; j -= 1) lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!);
  const ops: { op: " " | "-" | "+"; line: string; ai: number; bi: number }[] = [];
  let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { ops.push({ op: " ", line: a[i]!, ai: i, bi: j }); i += 1; j += 1; }
    else if (i < n && (j >= m || lcs[i + 1]![j]! >= lcs[i]![j + 1]!)) { ops.push({ op: "-", line: a[i]!, ai: i, bi: j }); i += 1; }
    else { ops.push({ op: "+", line: b[j]!, ai: i, bi: j }); j += 1; }
  }
  const changed = ops.flatMap((o, k) => (o.op === " " ? [] : [k]));
  if (changed.length === 0) return "";
  // Hunks: each change with 3 lines of context, merged where they touch.
  const ranges: [number, number][] = [];
  for (const k of changed) {
    const lo = Math.max(0, k - 3), hi = Math.min(ops.length, k + 4), last = ranges[ranges.length - 1];
    if (last !== undefined && lo <= last[1]) last[1] = Math.max(last[1], hi); else ranges.push([lo, hi]);
  }
  const out = [`--- ${name}${before === "" ? " (new file)" : ""}`, `+++ ${name}`];
  for (const [lo, hi] of ranges) {
    const hunk = ops.slice(lo, hi);
    const aCount = hunk.filter((o) => o.op !== "+").length, bCount = hunk.filter((o) => o.op !== "-").length;
    out.push(`@@ -${hunk[0]!.ai + (aCount === 0 ? 0 : 1)},${aCount} +${hunk[0]!.bi + (bCount === 0 ? 0 : 1)},${bCount} @@`);
    for (const o of hunk) out.push(`${o.op}${o.line}`);
  }
  return `${out.join("\n")}\n`;
}

export type InstallResult = Readonly<{
  file: string;
  /** The file was written (only with write, when something changed). */
  written: boolean;
  /** Something in the file would change (false: already up to date, nothing written). */
  changed: boolean;
  changes: readonly InstallChange[];
  /** Unified diff of the file, before → after ("" when nothing changes). */
  diff: string;
  /** Loud notes for the operator (a `disableAllHooks` accepted with allowDisabled). */
  warnings: readonly string[];
  settings: Record<string, unknown>;
  snippet: InstallEntry;
}>;
export type InstallOptions = Readonly<{
  replaceCommand?: string; allowDisabled?: boolean;
  /** Claude Code on Windows (MR-439 item 4): write the exec form with this program and first argument (hookExecArgv). */
  exec?: readonly string[];
}>;

/** The file's indentation (first indented line), so a rewrite keeps its style; 2 spaces for a new file. */
const indentOf = (text: string): string | number => /\n([ \t]+)\S/.exec(text)?.[1] ?? 2;

/** Settings files that switch every hook off (Claude Code `disableAllHooks`), this one or a local override beside it. */
function disabledBy(protocol: Protocol, project: string, file: string, settings: unknown): { disabled: string[]; unknown: string[] } {
  if (protocol.id !== "claude-code") return { disabled: isRecord(settings) && settings.disableAllHooks === true ? [file] : [], unknown: [] };
  // The file being installed into, read but not a JSON object: install refuses it itself (planSettings), with its own text.
  if (settings !== undefined && !isRecord(settings)) return { disabled: [], unknown: [] };
  // MR-481: Claude Code's EFFECTIVE switch, as the statusline reads it (route.ts hooksSwitch: user, then project, then local; a
  // later file overrides). Off names the file that decides; a settings file that cannot be loaded (and no later file sets it) is
  // unknown, never passed over (MR-480).
  const sw = hooksSwitch(project, process.env);
  if (sw.state === "off") return { disabled: [sw.file ?? file], unknown: [] };
  if (sw.state === "unknown") return { disabled: [], unknown: [`${sw.file} could not be loaded (${sw.why})`] };
  return { disabled: [], unknown: [] };
}

/**
 * Write `text` over `file` atomically: a temporary file in the directory of the real target
 * (a symlinked settings file stays a symlink), the target's mode, fsync, a re-check that the file still holds exactly
 * what was read (`expected`; undefined: it did not exist), rename, directory fsync.
 */
export function writeSettingsAtomically(file: string, text: string, expected: string | undefined): void {
  const target = expected === undefined ? file : realpathSync(file);
  const dir = dirname(target);
  mkdirSync(dir, { recursive: true });
  const mode = expected === undefined ? 0o644 : statSync(target).mode & 0o7777;
  const temporary = join(dir, `.${basename(target)}.irontrellis-${process.pid}-${randomBytes(4).toString("hex")}.tmp`);
  const fd = openNewFileAtName(temporary, mode); // MR-483: the file at the name, never through a link
  try {
    try { writeAllSync(fd, text); fchmodSync(fd, mode); fsyncSync(fd); } finally { closeSync(fd); }
    const now = presentOrRefuse(target, "the settings file") ? readRegularFile(target) : undefined;
    if (now !== expected) throw new HookError(`${file} changed while install was running (another program wrote it); nothing was written: run install again`);
    renameSync(temporary, target);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* already renamed or gone */ }
    throw error;
  }
  if (process.platform !== "win32") {
    try { const d = openSync(dir, "r"); try { fsyncSync(d); } finally { closeSync(d); } } catch { /* best effort */ }
  }
}

// Both install and doctor require the system shell's own printf. No
// host setting, executable on PATH or caller directory enters this check.
export function shellHasPrintf(): boolean {
  if (process.platform === "win32") return true;
  try {
    const p = spawnSync("/bin/sh", ["-c", '[ "$(command -v printf)" = printf ] && printf "%s" builtin'], {
      cwd: "/", env: { PATH: "/dev/null", LC_ALL: "C" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
      timeout: 1000, killSignal: "SIGKILL", maxBuffer: 1024,
    });
    return !p.error && p.status === 0 && p.stdout === "builtin";
  } catch { return false; }
}

/**
 * Plan host settings and apply changes when `write` is true. This helper leaves the account record untouched.
 * On macOS and Linux, use `irontrellis-hook install` to approve a project or user policy.
 * Refuse malformed JSON, unsafe merges and lossy number conversions. Disabled hooks require `allowDisabled`.
 * These checks leave the file intact. Skip unchanged files and replace changed files atomically.
 */
export function install(protocol: Protocol, project: string, command: string, write: boolean, options: InstallOptions = {}): InstallResult {
  if (!shellHasPrintf()) throw new HookError("The system /bin/sh needs a built-in printf for hook startup. No settings were changed.");
  const snippet = protocol.install(command, options.exec);
  const file = resolve(project, snippet.path);
  let existing: unknown, text: string | undefined;
  if (presentOrRefuse(file, "the settings file")) {
    text = readRegularFile(file);
    try { existing = JSON.parse(text); } catch (error) {
      throw new HookError(`${file} is not valid JSON (${causeToken(error)}); refusing to overwrite it: fix it or move it aside, then install again`);
    }
  }
  const warnings: string[] = [];
  const { disabled, unknown } = disabledBy(protocol, project, file, existing);
  if (disabled.length > 0) {
    const note = `WARNING: "disableAllHooks": true in ${disabled.join(" and ")}: the host runs NO hooks, so IronTrellis would not guard anything`;
    if (options.allowDisabled !== true) throw new HookError(`${note}; refusing to report the hooks as installed (remove the setting, or pass --allow-disabled to install anyway)`);
    warnings.push(note);
  }
  if (unknown.length > 0) {
    const note = `WARNING: ${unknown.join(" and ")}: IronTrellis cannot tell whether the host runs hooks ("disableAllHooks"), so it may guard nothing`;
    if (options.allowDisabled !== true) throw new HookError(`${note}; refusing to report the hooks as installed (fix the file or move it aside, or pass --allow-disabled to install anyway)`);
    warnings.push(note);
  }
  // Both install routes (route.ts): with the IronTrellis plugin for Claude Code enabled, the plugin steps aside once these entries
  // are written and verified; say so, so that one route is chosen deliberately.
  if (protocol.id === "claude-code" && pluginEnabled(project, process.env)) {
    warnings.push("NOTE: the IronTrellis plugin for Claude Code (`irontrellis` in /plugin) is enabled for this project too; once these hook entries are in place it steps aside and this hook is the one guard (choose one route per project: disable the plugin, or remove these entries)");
  }
  const plan = planSettings(existing, snippet, file, { command, ...(options.replaceCommand === undefined ? {} : { replaceCommand: options.replaceCommand }) });
  if (plan.changed && text !== undefined) {
    const lossy = lossyNumber(text);
    if (lossy !== undefined) throw new HookError(`${file} holds the number ${lossy.literal}, which JSON cannot write back exactly (it would become ${lossy.rewritten}); refusing to rewrite the file: write that value as a string or add the hooks by hand`);
  }
  const after = `${JSON.stringify(plan.settings, null, text === undefined ? 2 : indentOf(text))}${text === undefined || text.endsWith("\n") ? "\n" : ""}`;
  const diff = plan.changed ? unifiedDiff(text ?? "", after, snippet.path) : "";
  let written = false;
  if (write && plan.changed) {
    writeSettingsAtomically(file, after, text);
    written = true;
  }
  return { file, written, changed: plan.changed, changes: plan.changes, diff, warnings, settings: plan.settings, snippet };
}

/** Human lines for `install`'s changes. */
export function describeChanges(changes: readonly InstallChange[]): string[] {
  const cmd = (h: unknown): string => (isRecord(h) ? `${String(h.command)}${Array.isArray(h.args) ? ` ${h.args.map((a) => shellQuote(String(a))).join(" ")}` : ""}${h.timeout === undefined ? "" : ` (timeout ${String(h.timeout)})`}${h.failClosed === true ? " failClosed" : ""}${typeof h.onFailure === "string" ? ` onFailure ${h.onFailure}` : ""}` : JSON.stringify(h));
  return changes.map((c) => {
    switch (c.kind) {
      case "added": return `  + ${c.path}: ${cmd(c.after)}`;
      case "updated": return `  ~ ${c.path}: ${cmd(c.before)}  ->  ${cmd(c.after)}`;
      case "removed": return `  - ${c.path}: ${cmd(c.before)} (duplicate)`;
      case "setting": return `  + ${c.path}: ${JSON.stringify(c.after)}`;
      default: return `  = ${c.path}: ${cmd(c.after)}`;
    }
  });
}
