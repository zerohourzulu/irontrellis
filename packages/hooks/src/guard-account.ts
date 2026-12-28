/** Operator-approved hook entries. Keep this module independent of Core,
 * project discovery, environment variables and any filesystem writes. */
import { HookError } from "./hook-error.ts";
import { createHash } from "node:crypto";
import { dirname, join, posix } from "node:path";
import { ACCOUNT_ENTRY_TOKENS } from "../bin/guard-events.mjs";
import type { ProtocolId } from "./protocols/types.ts";

export const ACCOUNT_LIMIT = 4 * 1024 * 1024;
// The installation writer stays at version 1 until all readers are deployed.
export const ACCOUNT_VERSION = "irontrellis-guard-account/1";
export const SECOND_ACCOUNT_VERSION = "irontrellis-guard-account/2";
/** Only a missing account or an obsolete document format warrants the
 * special SessionStart installation notice. It grants no fallback. */
export class AccountNeedsInstall extends HookError {
  constructor() { super("The account hook configuration could not be verified."); }
}
/** The recorded path and file number match, on a disk with another device number than the recorded one. */
export class AccountDiskChanged extends HookError {
  constructor() { super("The account hook configuration could not be verified."); }
}
/** A refusal of the proposed entry whose text names the operator's way out. It holds no private value. */
export class AccountNotice extends HookError {}
export const accountDigest = (text: string): string => createHash("sha256").update(text).digest("hex");
export const CLAUDE_ENTRY_SHA256 = "6c2d8d6a85185b610a6e8bcd4aba93e7b83a78b555642709596f31b9f00dc4d1";
export const CLAUDE_ENTRY_NAME = "claude-entry";
export const claudeEntryPath = (home: string) => join(home, ".irontrellis", "guard", CLAUDE_ENTRY_NAME);
export const PROJECT_CONFIG_NAME = "irontrellis-hook.json";
export const PROJECT_SIBLINGS = Object.freeze({
  "claude-code": "irontrellis-hook.claude-code.json",
  codex: "irontrellis-hook.codex.json",
  cursor: "irontrellis-hook.cursor.json",
});

type FilePin = Readonly<{ path: string; sha256: string }>;
type Project = Readonly<{ path: string; identity: string; config: FilePin }>;
type Scope = "project" | "user";
export const entryToken = (scope: Scope) => ACCOUNT_ENTRY_TOKENS[scope];
export const PLUGIN_TOKEN = ACCOUNT_ENTRY_TOKENS.plugin;

// Each of these is an explicit operator choice or absence. This object
// must never be spread into process.env. It is input to selector checks.
export const CAPTURE_NAMES = Object.freeze([
  "CLAUDE_CONFIG_DIR", "CODEX_HOME", "SSH_AUTH_SOCK", "IRONTRELLIS_HOME", "IRONTRELLIS_HISTORY",
  "IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_WITNESS_POLICY", "IRONTRELLISD_SOCKET",
  "IRONTRELLIS_CHALLENGE_PROFILE", "IRONTRELLIS_VERIFY_THREADS",
] as const);
type Capture = Readonly<Record<typeof CAPTURE_NAMES[number], string | null>>;
type Selectors = Readonly<{
  capture: Capture;
  history: string;
  historyId: string;
  stateHome: string;
  failOpen: boolean;
  witnessPolicy: FilePin | null;
  ownerReference: FilePin | null;
  nextReference: FilePin | null;
  retiredReferences: readonly FilePin[];
}>;
export type AccountEntry = Readonly<{
  host: ProtocolId;
  route: "hook" | "client" | "plugin";
  scope: Scope;
  token: ReturnType<typeof entryToken> | typeof PLUGIN_TOKEN;
  project: Project | null;
  /** Explicit account policy source. Never a walked project file. */
  defaults: FilePin | null;
  settings: string;
  entriesDigest: string;
  runtime: string;
  runtimeIdentity: string;
  launcher: FilePin;
  pluginPin: FilePin | null;
  selectors: Selectors;
}>;
export type GuardAccount = Readonly<{
  version: typeof ACCOUNT_VERSION | typeof SECOND_ACCOUNT_VERSION;
  uid: number;
  home: string;
  entries: readonly AccountEntry[];
}>;

function check(ok: unknown): asserts ok {
  if (!ok) throw new HookError("The account hook configuration could not be verified.");
}
function fields(value: unknown, names: string): void {
  check(value !== null && typeof value === "object" && !Array.isArray(value));
  const keys = Object.keys(value), expected = names.split(" ");
  check(keys.length === expected.length && expected.every((k, i) => keys[i] === k));
}
function path(value: string): void {
  check(typeof value === "string" && posix.isAbsolute(value) && value === posix.normalize(value) &&
    !value.endsWith("/") && !/[\x00-\x1f\x7f\ud800-\udfff]/u.test(value));
}
function digest(value: string): void {
  check(typeof value === "string" && /^[0-9a-f]{64}$/.test(value));
}
function pin(value: FilePin): void {
  fields(value, "path sha256");
  path(value.path);
  digest(value.sha256);
}
function identity(value: string): void {
  check(typeof value === "string" && /^(?:0|[1-9][0-9]*):[1-9][0-9]*$/.test(value));
}
function selectors(row: Selectors): void {
  fields(row, "capture history historyId stateHome failOpen witnessPolicy ownerReference nextReference retiredReferences");
  fields(row.capture, CAPTURE_NAMES.join(" "));
  for (const name of CAPTURE_NAMES) {
    const value = row.capture[name];
    if (value === null) continue;
    if (name === "IRONTRELLIS_CHALLENGE_PROFILE") {
      check(value === "g3" || value === "frozen-r2.3");
    } else if (name === "IRONTRELLIS_VERIFY_THREADS") {
      check(typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) && Number.isSafeInteger(Number(value)));
    } else path(value);
  }
  path(row.history);
  path(row.stateHome);
  check(typeof row.historyId === "string" && /^0x[0-9a-f]{64}$/.test(row.historyId));
  check(typeof row.failOpen === "boolean");
  for (const ref of [row.witnessPolicy, row.ownerReference, row.nextReference]) if (ref !== null) pin(ref);
  if (row.ownerReference) check(row.ownerReference.path === row.history + ".owner-key.json");
  if (row.nextReference) check(row.nextReference.path === row.history + ".owner-next-key.json");
  check(Array.isArray(row.retiredReferences) && row.retiredReferences.length <= 256);
  let previous = "";
  for (const ref of row.retiredReferences) {
    pin(ref);
    const prefix = row.history + ".owner-key.", suffix = ".retired.json";
    check(dirname(ref.path) === dirname(row.history) && ref.path.startsWith(prefix) &&
      ref.path.endsWith(suffix) && ref.path.length > prefix.length + suffix.length && ref.path > previous);
    previous = ref.path;
  }
}
function entry(row: AccountEntry, home: string, version: GuardAccount["version"]): void {
  fields(row, "host route scope token project defaults settings entriesDigest runtime runtimeIdentity launcher pluginPin selectors");
  check(row.host === "claude-code" || row.host === "codex" || row.host === "cursor");
  check(row.route === "hook" || row.route === "client" || row.route === "plugin");
  check(row.scope === "project" || row.scope === "user");
  check(row.token === (row.route === "plugin" ? PLUGIN_TOKEN : entryToken(row.scope)));
  if (row.scope === "project") {
    check(row.defaults === null && row.project !== null);
    fields(row.project, "path identity config");
    path(row.project.path);
    identity(row.project.identity);
    pin(row.project.config);
    check(row.project.config.path === join(row.project.path, PROJECT_CONFIG_NAME) ||
      (version === SECOND_ACCOUNT_VERSION && row.project.config.path === join(row.project.path, PROJECT_SIBLINGS[row.host])));
  } else {
    check(row.project === null && row.defaults !== null);
    pin(row.defaults);
  }
  path(row.settings);
  digest(row.entriesDigest);
  path(row.runtime);
  identity(row.runtimeIdentity);
  pin(row.launcher);
  const bin = row.route === "client" ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs";
  check(row.launcher.path.endsWith("/bin/" + bin));
  if (row.route === "plugin") {
    check(row.host === "claude-code" && row.pluginPin !== null);
    pin(row.pluginPin);
    check(row.pluginPin.path === join(home, ".irontrellis", "guard", "plugin-runtime"));
    check(row.pluginPin.sha256 === accountDigest(row.runtime + "\n" + row.launcher.path + "\n"));
  } else check(row.pluginPin === null);
  selectors(row.selectors);
  const s = row.selectors, c = s.capture;
  check(s.stateHome === (c.IRONTRELLIS_HOME ?? join(home, ".irontrellis")));
  check(c.IRONTRELLIS_HISTORY === null || c.IRONTRELLIS_HISTORY === s.history);
  check(c.IRONTRELLIS_HOOK_CONFIG === null || c.IRONTRELLIS_HOOK_CONFIG === (row.project?.config ?? row.defaults)?.path);
  check(c.IRONTRELLIS_WITNESS_POLICY === (s.witnessPolicy?.path ?? null));
}

function key(row: AccountEntry): string {
  return JSON.stringify([row.host, row.route, row.scope, row.project?.path ?? null]);
}
function freeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

/** A root has a single original host. Its routes must agree on the
 * approved file and history. Each other host gets a separate history. */
function checkProjects(rows: readonly AccountEntry[]): void {
  const roots = new Map<string, Map<string, AccountEntry>>();
  for (const row of rows) {
    if (!row.project) continue;
    const hosts = roots.get(row.project.path) ?? new Map<string, AccountEntry>();
    const prior = hosts.get(row.host);
    if (prior) {
      check(prior.project?.config.path === row.project.config.path && prior.project.config.sha256 === row.project.config.sha256 &&
        prior.selectors.history === row.selectors.history && prior.selectors.historyId === row.selectors.historyId);
    }
    hosts.set(row.host, row);
    roots.set(row.project.path, hosts);
  }
  for (const [root, hosts] of roots) {
    const entries = [...hosts.values()];
    check(entries.filter(row => row.project?.config.path === join(root, PROJECT_CONFIG_NAME)).length === 1);
    check(new Set(entries.map(row => row.selectors.history)).size === entries.length);
    check(new Set(entries.map(row => row.selectors.historyId)).size === entries.length);
  }
}

/** The writer emits a fixed key order and a single LF. Checking the
 * complete image also rejects repeated keys, including escaped spellings. */
export function decodeAccount(text: string, uid: number, home: string): GuardAccount {
  try {
    check(typeof text === "string" && Buffer.byteLength(text) <= ACCOUNT_LIMIT);
    const tree = JSON.parse(text) as GuardAccount;
    fields(tree, "version uid home entries");
    if (tree.version !== ACCOUNT_VERSION && tree.version !== SECOND_ACCOUNT_VERSION && typeof tree.version === "string" &&
        /^irontrellis-guard-account\/[0-9]+$/.test(tree.version)) throw new AccountNeedsInstall();
    check((tree.version === ACCOUNT_VERSION || tree.version === SECOND_ACCOUNT_VERSION) && tree.uid === uid && Number.isSafeInteger(uid) && uid >= 0);
    path(tree.home);
    check(tree.home === home && Array.isArray(tree.entries));
    const keys = new Set<string>(), roots = new Map<string, string>(), ids = new Map<string, string>();
    let plugin: string | undefined;
    const reserved = new Set<string>(["account.json", "plugin-runtime", CLAUDE_ENTRY_NAME, "install.lock"].map(name => join(home, ".irontrellis", "guard", name)));
    for (const row of tree.entries) {
      entry(row, home, tree.version);
      reserved.add(row.settings);
      const id = key(row);
      check(!keys.has(id));
      keys.add(id);
      if (row.project) {
        const root = row.project;
        check(!roots.has(root.path) || roots.get(root.path) === root.identity);
        check(!ids.has(root.identity) || ids.get(root.identity) === root.path);
        roots.set(root.path, root.identity);
        ids.set(root.identity, root.path);
      }
      // All plugin calls start at the same fixed account pin.
      if (row.pluginPin) {
        check(plugin === undefined || plugin === row.pluginPin.sha256);
        plugin = row.pluginPin.sha256;
      }
    }
    if (tree.version === SECOND_ACCOUNT_VERSION) checkProjects(tree.entries);
    // Recheck older defaults when a project is added later. A user
    // policy cannot be the configuration of any recorded project.
    for (const row of tree.entries) {
      if (!row.defaults) continue;
      const source = row.defaults.path;
      check(!reserved.has(source));
      for (let at = dirname(source); ; at = dirname(at)) {
        check(!roots.has(at));
        if (dirname(at) === at) break;
      }
    }
    check(JSON.stringify(tree) + "\n" === text);
    return freeze(tree);
  } catch (error) {
    if (error instanceof AccountNeedsInstall) throw error;
    throw new HookError("The account hook configuration could not be verified.");
  }
}

const recordHint = "The account record at ~/.irontrellis/guard/account.json lists the recorded paths. Nothing was written.";

/** Preview only. The installer must check host settings for duplicate
 * entries separately and confirm the complete change before writing. */
export function previewAccount(prior: GuardAccount | undefined, uid: number, home: string, next: AccountEntry) {
  check(!prior || (prior.uid === uid && prior.home === home && prior.version === ACCOUNT_VERSION));
  const entries = [...(prior?.entries ?? [])];
  const index = entries.findIndex(old => key(old) === key(next));
  const replaced = entries[index];
  entries[index < 0 ? entries.length : index] = next;
  const root = next.project;
  if (root && entries.some(old => old.project?.identity === root.identity && old.project.path !== root.path))
    throw new AccountNotice("This project directory is recorded under another path. It may have been moved or renamed. Remove that entry first with irontrellis-hook install <agent> --remove, the recorded path and the same scope and route. " + recordHint);
  // All plugin entries share the operator pin, so one alone cannot move to another Node or package path.
  const earlier = next.pluginPin ? entries.filter(old => old.pluginPin && old.pluginPin.sha256 !== next.pluginPin?.sha256).length : 0;
  if (earlier) throw new AccountNotice("Another Node or package path is in use now. The number of other plugin entries that record the earlier one is " + earlier +
    ". All plugin entries must share one. Remove each of the others with irontrellis-hook install claude-code --remove --plugin, repeat this installation, then install the others again. " + recordHint);
  const document = JSON.stringify({ version: ACCOUNT_VERSION, uid, home, entries }) + "\n";
  const account = decodeAccount(document, uid, home);
  return Object.freeze({ replaced, document, account });
}

/** An operator can explicitly choose either policy. Otherwise only a
 * matching prior record can supply a previous choice. A policy file
 * cannot grant itself permission to defer errors to the host. */
export function installationFailOpen(prior: GuardAccount | undefined,
  choice: Pick<AccountEntry, "host" | "route" | "scope"> & { failOpen?: boolean },
  binding: Readonly<{ project: AccountEntry["project"]; policyPath: string; policySha256: string; history: string; historyId: string }>): boolean {
  if (choice.failOpen !== undefined) {
    check(typeof choice.failOpen === "boolean");
    return choice.failOpen;
  }
  return prior?.entries.some(old => {
    if (!old.selectors.failOpen || old.host !== choice.host || old.route !== choice.route || old.scope !== choice.scope) return false;
    if (old.selectors.history !== binding.history || old.selectors.historyId !== binding.historyId) return false;
    const project = binding.project;
    if (choice.scope === "project") {
      return !!old.project && !!project && old.project.path === project.path && old.project.identity === project.identity &&
        old.project.config.path === project.config.path && old.project.config.sha256 === project.config.sha256 &&
        project.config.path === binding.policyPath && project.config.sha256 === binding.policySha256;
    }
    return project === null && old.defaults?.path === binding.policyPath && old.defaults.sha256 === binding.policySha256;
  }) ?? false;
}

export type RevocationTarget = Readonly<Pick<AccountEntry, "host" | "scope" | "route"> & { location: string }>;

/** Both operator actions refer to one exact recorded location. */
export function recordedMatches(prior: GuardAccount, target: RevocationTarget) {
  return prior.entries.filter(entry => entry.host === target.host && entry.route === target.route &&
    entry.scope === target.scope && (entry.project?.path ?? entry.defaults?.path) === target.location);
}
function recordedEntry(prior: GuardAccount, target: RevocationTarget) {
  path(target.location);
  const matches = recordedMatches(prior, target);
  const old = matches[0];
  check(matches.length === 1 && old);
  return old;
}

/** Prepare the account image without touching host settings. Even the
 * last removal leaves a canonical document for this account. The caller
 * must finish and sync the host change before publishing this image. */
export function previewRemoval(prior: GuardAccount, target: RevocationTarget) {
  check(prior.version === ACCOUNT_VERSION);
  const removed = recordedEntry(prior, target);
  const index = prior.entries.indexOf(removed);
  const entries = prior.entries.filter((_, i) => i !== index);
  const document = JSON.stringify({ ...prior, entries }) + "\n";
  const account = decodeAccount(document, prior.uid, prior.home);
  return Object.freeze({ removed, index, document, account });
}

/** Match the recorded spelling, even when the project has moved.
 * Only clear the one error policy bit. No path lookup or enrollment. */
export function previewRevocation(prior: GuardAccount, target: RevocationTarget) {
  const old = recordedEntry(prior, target);
  const next = { ...old, selectors: { ...old.selectors, failOpen: false } };
  const image = previewAccount(prior, prior.uid, prior.home, next);
  check(image.replaced === old);
  const index = prior.entries.indexOf(old);
  const digest = accountDigest(JSON.stringify(["revoke-fail-open/1", index, prior, image.document]));
  const display = Object.freeze({
    recordOnly: true, entry: index + 1, host: old.host, route: old.route, scope: old.scope,
    location: target.location, priorFailOpen: old.selectors.failOpen, failOpen: false,
    changed: old.selectors.failOpen, review: digest,
  });
  return Object.freeze({ image, display });
}
