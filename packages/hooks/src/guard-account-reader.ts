/** Read-only POSIX bootstrap. Keep project code and Core out of this graph. */
import { HookError } from "./hook-error.ts";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, type BigIntStats } from "node:fs";
import { ACCOUNT_START } from "#test-seams";
import { userInfo } from "node:os";
import { dirname, isAbsolute, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { accountStartToken } from "./guard-entry.ts";
import { ACCOUNT_LIMIT, CLAUDE_ENTRY_SHA256, claudeEntryPath, PROJECT_CONFIG_NAME, PROJECT_SIBLINGS, SECOND_ACCOUNT_VERSION, AccountDiskChanged, AccountNeedsInstall, accountDigest, decodeAccount, type AccountEntry, type GuardAccount } from "./guard-account.ts";

type Location = Readonly<{ uid: number; home: string; directory: string; document: string; claudeEntry: string; pluginPin: string }>;

function check(valid: unknown): asserts valid {
  if (!valid) throw new HookError("The account hook configuration could not be verified.");
}

/** The OS supplies the home even in a process with no environment. */
export function accountLocation(): Location {
  check(process.platform === "darwin" || process.platform === "linux");
  const { uid, homedir: accountHome } = userInfo();
  const homedir = ACCOUNT_START?.home() ?? accountHome;
  check(Number.isSafeInteger(uid) && uid >= 0 && uid === process.getuid?.() && uid === process.geteuid?.());
  check(isAbsolute(homedir) && homedir !== dirname(homedir) && !/[\x00-\x1f\x7f\ud800-\udfff]/u.test(homedir));
  const directory = join(homedir, ".irontrellis", "guard");
  check(dirname(dirname(directory)) === homedir);
  return Object.freeze({ uid, home: homedir, directory, document: join(directory, "account.json"),
    claudeEntry: claudeEntryPath(homedir), pluginPin: join(directory, "plugin-runtime") });
}

const identity = (s: BigIntStats): string => s.dev + ":" + s.ino;

const recordedPaths = (value: unknown): string[] => typeof value === "string" ? (isAbsolute(value) ? [value] : []) :
  value !== null && typeof value === "object" ? Object.values(value).flatMap(recordedPaths) : [];

/** A restart can give a disk another device number. The recorded path with
 * the recorded file number also counts on the disk that holds the account's
 * home now, unless another recorded path shows that the recorded device
 * number is still in use. Identities written together were read together:
 * if one of them has the present number, that disk was never renumbered.
 * Every other disk is refused with a message of its own. */
function checkIdentity(tree: GuardAccount, path: string, st: BigIntStats, recorded: string, together: readonly (string | undefined)[]): void {
  if (identity(st) === recorded) return;
  const [device, file] = recorded.split(":");
  check(String(st.ino) === file);
  const present = (p: string) => lstatSync(p, { bigint: true, throwIfNoEntry: false })?.dev;
  if (st.dev !== present(accountLocation().home) || together.some(other => other?.startsWith(st.dev + ":")) ||
      recordedPaths(tree.entries).some(p => p !== path && String(present(p)) === device)) throw new AccountDiskChanged();
}

function checkedDirectory(path: string, uid: number, privateDirectory: boolean): string {
  const st = lstatSync(path, { bigint: true });
  check(st.isDirectory() && st.ino > 0n);
  check(st.uid === BigInt(uid) || (!privateDirectory && st.uid === 0n));
  check(privateDirectory ? (st.mode & 0o7777n) === 0o700n : (st.mode & 0o022n) === 0n);
  return identity(st);
}

function checkedChain(location: Location, directory = location.directory): string {
  const chain: string[] = [];
  for (let part = directory; ; part = dirname(part)) {
    chain.push(part);
    if (dirname(part) === part) break;
  }
  const ids = chain.reverse().map(p => checkedDirectory(p, location.uid, p === location.directory));
  check(realpathSync.native(directory) === directory);
  return ids.join("/");
}

/** Verify the existing portion before creating the next directory.
 * Resolve each level from this process's account, never a caller's path. */
export function accountDirectoryIdentity(level: "home" | "parent" | "guard"): string {
  const loc = accountLocation();
  const parent = dirname(loc.directory);
  const directory = level === "guard" ? loc.directory : level === "parent" ? parent : dirname(parent);
  const result = checkedChain(loc, directory);
  check(lstatSync(directory, { bigint: true }).uid === BigInt(loc.uid));
  return result;
}

// Do not accept a short read, an extra byte, another named inode, a link,
// a shared account file or a file outside the size bound. Errors are never printed.
export function readBoundFile(path: string, uid: number | undefined, limit: number): string {
  return checkedRead(path, uid, limit, "private");
}
function checkedRead(path: string, uid: number | undefined, limit: number, kind: "private" | "policy" | "entry"): string {
  check(Number.isSafeInteger(limit) && limit > 0 && limit <= ACCOUNT_LIMIT);
  check(realpathSync.native(path) === path);
  const before = lstatSync(path, { bigint: true });
  const valid = (s: BigIntStats): boolean => s.isFile() && s.ino > 0n &&
    (uid === undefined || (s.nlink === 1n && s.uid === BigInt(uid) &&
      (kind === "policy" ? (s.mode & 0o022n) === 0n : (s.mode & 0o7777n) === (kind === "entry" ? 0o700n : 0o600n)))) && s.size > 0n && s.size <= BigInt(limit) &&
    s.size === before.size && s.ctimeNs === before.ctimeNs && s.mtimeNs === before.mtimeNs && identity(s) === identity(before);
  check(valid(before));
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    check(valid(fstatSync(fd, { bigint: true })));
    const data = Buffer.alloc(Number(before.size) + 1);
    let used = 0;
    while (used < data.length) {
      const n = readSync(fd, data, used, data.length - used, null);
      if (n === 0) break;
      used += n;
    }
    check(used === data.length - 1 && valid(fstatSync(fd, { bigint: true })) && valid(lstatSync(path, { bigint: true })));
    check(realpathSync.native(path) === path);
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data.subarray(0, used));
  } finally { closeSync(fd); }
}

/** A missing, unreadable or invalid account never creates a default. */
export function readAccount(): GuardAccount {
  try {
    const loc = accountLocation();
    let chain: string;
    try { chain = accountDirectoryIdentity("guard"); }
    catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") throw new AccountNeedsInstall();
      throw error;
    }
    if (!lstatSync(loc.document, { throwIfNoEntry: false })) throw new AccountNeedsInstall();
    const data = readBoundFile(loc.document, loc.uid, ACCOUNT_LIMIT);
    const account = decodeAccount(data, loc.uid, loc.home);
    check(accountDirectoryIdentity("guard") === chain);
    return account;
  } catch (error) {
    if (error instanceof AccountNeedsInstall) throw error;
    throw new HookError("The account hook configuration could not be verified.");
  }
}

/** The history and hook config of every row. The rules for protected files (protect.ts) cover them in each project. */
export function otherProjects(account: GuardAccount) {
  return account.entries.map(row => Object.freeze({ history: row.selectors.history, config: (row.project?.config ?? row.defaults)!.path }));
}

/** Read only the fixed, owner-executable launcher in the OS account. */
export function observedClaudeEntry(): string {
  const loc = accountLocation(), chain = accountDirectoryIdentity("guard");
  const digest = accountDigest(checkedRead(loc.claudeEntry, loc.uid, 65_536, "entry"));
  check(accountDirectoryIdentity("guard") === chain);
  return digest;
}

/** One exact format for the operator and the early plugin reader. The
 * executable is the running Node, never a name resolved from PATH. */
export function pluginPinImage(runtime: string, launcher: string) {
  const loc = accountLocation();
  check(isAbsolute(runtime) && isAbsolute(launcher) && !/[\x00-\x1f\x7f]/.test(runtime + launcher));
  check(realpathSync.native(process.execPath) === runtime && realpathSync.native(runtime) === runtime);
  check(realpathSync.native(launcher) === launcher && launcher.endsWith("/bin/irontrellis-hook.mjs"));
  check(lstatSync(runtime).isFile() && lstatSync(launcher).isFile());
  const text = runtime + "\n" + launcher + "\n";
  check(Buffer.byteLength(text) <= 65_536);
  return Object.freeze({ path: loc.pluginPin, sha256: accountDigest(text), text });
}

export function observedPluginPin(runtime: string, launcher: string) {
  const loc = accountLocation(), chain = accountDirectoryIdentity("guard");
  const expected = pluginPinImage(runtime, launcher);
  check(readBoundFile(loc.pluginPin, loc.uid, 65_536) === expected.text);
  check(accountDirectoryIdentity("guard") === chain);
  return Object.freeze({ path: expected.path, sha256: expected.sha256 });
}

/** Use only after resolving the scope and checking the physical project.
 * Parse this exact text once. Only the account's failOpen may take effect. */
export function readPolicySource(path: string, scope: AccountEntry["scope"]): string {
  const owner = scope === "user" ? accountLocation().uid : undefined;
  return checkedRead(path, owner, 1_048_576, "policy");
}

// Bind the account cache to the distribution, never to a digest supplied
// by host settings, plugin metadata or the project. A matching copy says
// nothing about which handlers the host actually invoked.
const pluginRelease = "1.0.0-rc.5";
const scriptDigest = "50f697ece0ccd97d1be66b5781a4c9c11e72c7509ce3878cfaca6c88bb143ed7";
const hooksDigest = "b5d6f9f48e9579117849548ed08af0641c2a336bf30f9840bda20fd0227b1b16";
export function installedPlugin(config: string, project: string | null) {
  const loc = accountLocation();
  const root = join(config, "plugins/cache/irontrellis/irontrellis", pluginRelease);
  check(isAbsolute(config) && realpathSync.native(config) === config);
  for (let at = root; ; at = dirname(at)) {
    check(at !== project && at !== loc.directory);
    if (at === dirname(at)) break;
  }
  const script = join(root, "scripts/launch.sh"), hooks = join(root, "hooks/hooks.json");
  for (const [file, expected] of [[script, scriptDigest], [hooks, hooksDigest]] as const) {
    const directory = dirname(file), prior = checkedChain(loc, directory);
    check(accountDigest(checkedRead(file, loc.uid, 1_048_576, "policy")) === expected);
    check(checkedChain(loc, directory) === prior);
  }
  const entriesDigest = accountDigest(JSON.stringify([pluginRelease, script, scriptDigest, hooks, hooksDigest]));
  return { script, scriptDigest, hooks, hooksDigest, entriesDigest };
}

export function readApprovedPolicy(row: AccountEntry): string {
  try {
    const ref = row.scope === "project" ? row.project?.config : row.defaults;
    check(ref);
    const text = readPolicySource(ref.path, row.scope);
    check(accountDigest(text) === ref.sha256);
    return text;
  } catch { throw new HookError("The approved hook configuration could not be verified."); }
}

// The caller derives host and route from its entry form, never from
// a project configuration. The token is public and conveys no authority.
export type AccountInvocation = Readonly<Pick<AccountEntry, "host" | "route"> & { token: string }>;
export type AccountMatch = Readonly<{
  invoked: AccountEntry;
  policy: AccountEntry;
  accountHandler: AccountEntry | null;
  project: string | null;
  projectText: string | null;
}>;
const order = { hook: 0, client: 1, plugin: 2 } as const;

/** Classify the recorded setting by location. A project may inherit
 * plugin enablement from the account, while a user-selected settings
 * directory could itself be inside a project. This classification is
 * never evidence that a handler is present or runs for this event. */
function accountSource(row: AccountEntry, home: string, directory: string, projects: ReadonlyMap<string, string>) {
  if (row.scope !== "user" && row.route !== "plugin") return false;
  const capture = row.selectors.capture;
  const expected = row.host === "claude-code" ? join(capture.CLAUDE_CONFIG_DIR ?? join(home, ".claude"), "settings.json") :
    row.host === "codex" ? join(capture.CODEX_HOME ?? join(home, ".codex"), "hooks.json") : join(home, ".cursor", "hooks.json");
  if (row.settings !== expected) return false;
  for (let at = dirname(expected); ; at = dirname(at)) {
    if (at === directory || projects.has(at)) return false;
    if (dirname(at) === at) return true;
  }
}

/** Resolve only the nearest physical project, then order the matching
 * records. This does not grant permission, establish that a host entry
 * is still live or tell a lower-priority hook to stand aside. */
function matchingEntries(tree: GuardAccount, hostId: AccountEntry["host"], directory: string) {
  try {
    check(isAbsolute(directory));
    const route = realpathSync.native(directory);
    const ids = new Map<string, string>(), paths = new Map<string, string>();
    const bindings = new Map<string, AccountEntry[]>();
    for (const row of tree.entries) {
      if (row.project) {
        paths.set(row.project.path, row.project.identity);
        ids.set(row.project.identity, row.project.path);
        if (row.host === hostId) {
          const rows = bindings.get(row.project.path) ?? [];
          rows.push(row);
          bindings.set(row.project.path, rows);
        }
      }
    }
    const host = tree.entries.filter(row => row.host === hostId);
    let project: string | null = null, projectText: string | null = null;
    for (let at = route; ; at = dirname(at)) {
      const st = lstatSync(at, { bigint: true });
      check(st.isDirectory() && st.ino > 0n);
      const id = identity(st);
      if (ids.has(id)) check(ids.get(id) === at);
      const expected = paths.get(at);
      if (expected !== undefined) checkIdentity(tree, at, st, expected, tree.entries.filter(row => row.project?.path === at).map(row => row.runtimeIdentity));
      // A reserved sibling, including one supplied by a checkout, is
      // a project boundary. Never load an unapproved sibling as policy.
      const bound = bindings.get(at);
      const recorded = paths.has(at) ? tree.entries.filter(row => row.project?.path === at) : [];
      for (const name of Object.values(PROJECT_SIBLINGS)) {
        const path = join(at, name);
        const present = lstatSync(path, { throwIfNoEntry: false });
        if (present) check(present.isFile() && present.nlink === 1 && recorded.some(row => row.project?.config.path === path));
      }
      if (recorded.length && tree.version === SECOND_ACCOUNT_VERSION) check(bound);
      if (bound) {
        // Check the binding even if the first entry will use account
        // defaults. No disappearing or changed file can select defaults.
        const row = bound[0]!;
        const original = join(at, PROJECT_CONFIG_NAME);
        if (row.project?.config.path !== original) {
          const boundary = recorded.find(item => item.project?.config.path === original);
          check(boundary);
          readApprovedPolicy(boundary);
        }
        const text = readApprovedPolicy(row);
        check(bound.every(other => other.project?.config.sha256 === row.project?.config.sha256));
        check(identity(lstatSync(at, { bigint: true })) === id && realpathSync.native(at) === at);
        project = at;
        projectText = text;
        break;
      }
      // Stop on any nearer unapproved name. Never open its contents.
      check(lstatSync(join(at, PROJECT_CONFIG_NAME), { throwIfNoEntry: false }) === undefined);
      if (dirname(at) === at) break;
    }
    const candidates = host.filter(row => row.scope === "user" || row.project?.path === project);
    candidates.sort((a, b) => order[a.route] - order[b.route] ||
      Number(a.scope === "user") - Number(b.scope === "user"));
    const accountHandler = candidates.find(row => accountSource(row, tree.home, route, paths)) ?? null;
    return { candidates, project, projectText, accountHandler };
  } catch (error) {
    if (error instanceof AccountDiskChanged) throw error;
    throw new HookError("The account hook configuration could not be verified.");
  }
}

/** Operator display only. A matching record is no proof of activation. */
export function recordedClaudeEntry(tree: GuardAccount, directory: string) {
  return matchingEntries(tree, "claude-code", directory).candidates[0];
}

export function matchAccount(tree: GuardAccount, call: AccountInvocation, directory: string): AccountMatch {
  const { candidates, project, projectText, accountHandler } = matchingEntries(tree, call.host, directory);
  // The shared plugin argument carries no project hint. Within that
  // route the first matching physical binding wins over user scope.
  const invoked = candidates.find(row => row.route === call.route && row.token === call.token);
  const policy = candidates[0];
  check(policy && invoked);
  return Object.freeze({ invoked, policy, accountHandler, project, projectText });
}

function verifyPrograms(tree: GuardAccount, row: AccountEntry, project: string | null) {
  const runtime = lstatSync(row.runtime, { bigint: true });
  check(runtime.isFile() && realpathSync.native(row.runtime) === row.runtime);
  checkIdentity(tree, row.runtime, runtime, row.runtimeIdentity, [row.project?.identity]);
  check(accountDigest(readBoundFile(row.launcher.path, undefined, 1_048_576)) === row.launcher.sha256);
  if (row.host === "claude-code" && row.route !== "plugin") check(observedClaudeEntry() === CLAUDE_ENTRY_SHA256);
  if (row.route === "plugin") {
    const pin = observedPluginPin(row.runtime, row.launcher.path);
    check(pin.path === row.pluginPin?.path && pin.sha256 === row.pluginPin.sha256);
    const config = row.selectors.capture.CLAUDE_CONFIG_DIR ?? join(accountLocation().home, ".claude");
    check(installedPlugin(config, project).entriesDigest === row.entriesDigest);
  }
}

/** The policy record and the process that may handle it are independent.
 * Until separate live account-handler evidence exists, this invocation
 * must decide locally. No fallback to another policy on any failure. */
export function selectAccountForEvent(host: AccountEntry["host"], route: AccountEntry["route"],
  argument: string | undefined, event: Readonly<{ cwd: string | undefined }>) {
  try {
    const token = accountStartToken(argument);
    check(token && event.cwd && isAbsolute(event.cwd));
    const directory = realpathSync.native(event.cwd);
    const account = readAccount();
    const match = matchAccount(account, { host, route, token }, directory);
    const { invoked, policy, accountHandler, projectText } = match;
    const bin = route === "client" ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs";
    const launcher = fileURLToPath(new URL("../bin/" + bin, import.meta.url));
    const actual = process.argv[1];
    check(actual && isAbsolute(actual) && realpathSync.native(actual) === launcher && invoked.launcher.path === launcher);
    check(realpathSync.native(process.execPath) === invoked.runtime);
    verifyPrograms(account, invoked, match.project ?? directory);
    if (policy !== invoked) verifyPrograms(account, policy, match.project ?? directory);
    // A new directory with no project record may use user policy. The
    // directory itself cannot supply that policy, even on the first call.
    for (const row of account.entries) {
      if (row.host !== host || row.scope !== "user") continue;
      if (row.defaults) check(!row.defaults.path.startsWith(directory === sep ? sep : directory + sep));
      if (row !== policy) readApprovedPolicy(row);
    }
    const text = policy.scope === "project" ? projectText : readApprovedPolicy(policy);
    check(text);
    return Object.freeze({ invoked, policy, accountHandler, directory,
      project: match.project ?? directory, text, home: account.home, otherProjects: otherProjects(account) });
  } catch (error) {
    if (error instanceof AccountNeedsInstall || error instanceof AccountDiskChanged) throw error;
    throw new HookError("The account hook configuration could not be verified.");
  }
}
