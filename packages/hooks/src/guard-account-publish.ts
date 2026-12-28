/** Privileged operator path for install. Never load from the host entry.
 * All persistent names are derived here from the OS and the reviewed
 * proposal. No caller-supplied target, writer or confirmation callback. */
import { randomBytes } from "node:crypto";
import { closeSync, fchmodSync, fsyncSync, lstatSync, mkdirSync, realpathSync, renameSync, rmdirSync, unlinkSync } from "node:fs";
import { claudeManagedHookReview, claudePluginReview, decidingUserPolicies, overlappingHookEntries, hookInitReceipt, installOwner, newInstallOwner, projectPolicyReview, type PolicyBaseline } from "@ramex-labs/irontrellis/internal-operator";
import { dirname, join, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline/promises";
import { openHistoryStore, parseStrictJson } from "@ramex-labs/irontrellis";
import { syncDirectorySync, writeAllSync } from "@ramex-labs/irontrellis/platform";
import { openNewFileAtName, writePrivateFile } from "./paths.ts";
import { OWN_LAUNCHER, claudeEntryScript, claudeSettingsFiles } from "./protect.ts";
import { PROTOCOLS } from "./protocols/index.ts";
import { accountSettingsPath, checkHookPaths, physicalInstallProject, projectSiblingProblem, planAccountSettings, planHostRemoval, shellHasPrintf, writeSettingsAtomically } from "./setup.ts";
import { recordedSettingsMatch } from "./guard-account-host.ts";
import { accountDigest, AccountNotice, ACCOUNT_LIMIT, CLAUDE_ENTRY_SHA256, CAPTURE_NAMES, entryToken, installationFailOpen, PLUGIN_TOKEN, previewAccount, previewRemoval, previewRevocation,
  PROJECT_CONFIG_NAME, recordedMatches, type AccountEntry, type RevocationTarget } from "./guard-account.ts";
import { accountDirectoryIdentity, accountLocation, installedPlugin, observedClaudeEntry, observedPluginPin, pluginPinImage, readAccount, readApprovedPolicy, readBoundFile, readPolicySource, recordedClaudeEntry } from "./guard-account-reader.ts";
import { approvedHookConfig, approvedPolicy, ownerAgentByVariable, signerReferences } from "./guard-account-policy.ts";
import { validateConfig } from "./config.ts";

type InstallProposal = Omit<AccountEntry, "settings" | "entriesDigest">;
type Location = ReturnType<typeof accountLocation>;
const invalid = "The installation could not be verified. Review the account and host settings before retrying.";
/** Only operator-safe text can cross the command boundary. */
class InstallationNotice extends Error {}
class OverlapNotice extends InstallationNotice {}
class SiblingNotice extends InstallationNotice {}
function checkProjectSiblings(root: string) {
  const problem = projectSiblingProblem(root);
  if (problem) throw new SiblingNotice(problem);
}
export const installMessage = (error: unknown) => error instanceof InstallationNotice || error instanceof AccountNotice ? error.message : invalid;
function check(ok: unknown): asserts ok {
  if (!ok) throw new InstallationNotice(invalid);
}
function absent(path: string): boolean {
  try { lstatSync(path); return false; }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
    throw error;
  }
}
function physical(path: string, directory: boolean): string {
  const st = lstatSync(path, { bigint: true });
  check(realpathSync.native(path) === path && st.ino > 0n && (directory ? st.isDirectory() : st.isFile()));
  return st.dev + ":" + st.ino;
}
function separate(a: string, b: string): boolean {
  return relative(a, b).startsWith(".." + sep) && relative(b, a).startsWith(".." + sep);
}
/** Says that a folder's mode is the reason for its refusal, when it is. The text names the kind of folder, not its path. */
export function folderModeNotice(path: string, level: "parent" | "guard"): AccountNotice | undefined {
  const st = lstatSync(path);
  if (!st.isDirectory() || st.uid !== process.getuid?.() || (level === "guard" ? (st.mode & 0o7777) === 0o700 : (st.mode & 0o022) === 0)) return undefined;
  return new AccountNotice((level === "guard" ? "The guard folder in your account's IronTrellis folder doesn't have the mode 0700." :
    "Your account's IronTrellis folder can be changed by other accounts.") + " Set its mode to 0700, then run the command again.");
}
function checkedFolder(path: string, level: "parent" | "guard"): void {
  try { accountDirectoryIdentity(level); }
  catch (error) { throw folderModeNotice(path, level) ?? error; }
}
function priorAccount(loc: Location) {
  accountDirectoryIdentity("home");
  if (absent(dirname(loc.directory))) return;
  checkedFolder(dirname(loc.directory), "parent");
  if (absent(loc.directory)) return;
  checkedFolder(loc.directory, "guard");
  if (!absent(loc.document)) return readAccount();
}
function ensureDirectory(loc: Location) {
  const home = accountDirectoryIdentity("home"), parent = dirname(loc.directory);
  if (absent(parent)) {
    mkdirSync(parent, { mode: 0o700 });
    check(syncDirectorySync(loc.home));
  }
  check(accountDirectoryIdentity("home") === home);
  const before = accountDirectoryIdentity("parent");
  if (absent(loc.directory)) {
    mkdirSync(loc.directory, { mode: 0o700 });
    check(syncDirectorySync(parent));
  }
  check(accountDirectoryIdentity("parent") === before);
  return accountDirectoryIdentity("guard");
}

// One populated directory is published as the reservation. A contender
// cannot replace a populated directory with rename. Removal addresses the
// unique owner file that the operator reviewed, never a generic file name.
function removeOwner(loc: Location, directory: string, name: string) {
  const lock = join(loc.directory, "install.lock");
  check(accountDirectoryIdentity("guard") === directory);
  unlinkSync(join(lock, name));
  rmdirSync(lock);
  check(syncDirectorySync(loc.directory));
}

function describeOwner(status: ReturnType<typeof installOwner>): string {
  if (status.state === "free") return "No install lock is present.";
  if (!("pid" in status)) return "The install lock cannot be verified. Review the account directory.";
  const info = "Install lock held by PID " + status.pid + ", started " + status.started + ". ";
  return info + (status.state === "stale" ? "That process is gone. Review irontrellis-hook install --break-stale-lock." :
    status.state === "live" ? "Wait for the installation to finish." :
    "This computer cannot tell whether that process still runs. Its name may have changed since, or the lock may come from another computer or container that uses this home folder. If no installation is running on any of them, remove the folder ~/.irontrellis/guard/install.lock yourself. Otherwise leave it in place.");
}

// The owner record is complete before becoming visible. No existing
// lock is removed on the install path, even if its owner is gone.
function serialized(loc: Location, publish: (verify: () => void) => void): void {
  const directory = ensureDirectory(loc);
  const name = newInstallOwner();
  const lock = join(loc.directory, "install.lock"), staging = join(loc.directory, "." + name);
  mkdirSync(staging, { mode: 0o700 });
  const marker = join(staging, name);
  try {
    const fd = openNewFileAtName(marker);
    try { fsyncSync(fd); } finally { closeSync(fd); }
    check(syncDirectorySync(staging));
    check(accountDirectoryIdentity("guard") === directory && absent(lock));
    renameSync(staging, lock);
  } catch (error) {
    try { unlinkSync(marker); } catch { /* no record to remove */ }
    try { rmdirSync(staging); } catch { /* leave an uncertain directory for inspection */ }
    throw error;
  }
  const verify = () => {
    check(accountDirectoryIdentity("guard") === directory);
    const current = installOwner();
    check("name" in current && current.name === name && current.pid === process.pid);
  };
  verify();
  try {
    check(syncDirectorySync(loc.directory));
    publish(verify);
  } finally {
    verify();
    removeOwner(loc, directory, name);
  }
}

export async function breakStaleInstallLock(write: boolean): Promise<string> {
  const status = installOwner();
  const description = describeOwner(status);
  if (status.state !== "stale") {
    if (write) throw new InstallationNotice(description);
    return description;
  }
  if (!write) return description + " To clear this stale lock, repeat the command with --write in your own terminal.";
  requireOperator();
  const loc = accountLocation(), directory = accountDirectoryIdentity("guard");
  const expected = "clear " + status.pid + " " + accountDigest(status.name).slice(0, 12);
  const prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
  try {
    const reply = await prompt.question(description + "\nType " + expected + " to clear only this lock. ");
    if (reply !== expected) throw new InstallationNotice("Canceled. No lock was cleared.");
  } finally { prompt.close(); }
  requireOperator();
  const current = installOwner();
  check(current.state === "stale" && current.name === status.name);
  removeOwner(loc, directory, status.name);
  return "Cleared the reviewed stale install lock. Review the installation before retrying.";
}

function settingsBytes(file: string): string | undefined {
  return absent(file) ? undefined : readBoundFile(file, undefined, ACCOUNT_LIMIT);
}
function settingsParent(file: string) {
  const parent = dirname(file);
  const base = physical(dirname(parent), true);
  return [base, absent(parent) ? null : physical(parent, true)] as const;
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

class PluginNotice extends InstallationNotice {}
class ManagedHooksNotice extends InstallationNotice {}
function pluginState(loc: Location, row: InstallProposal) {
  const config = row.selectors.capture.CLAUDE_CONFIG_DIR ?? join(loc.home, ".claude");
  const project = row.project?.path ?? null;
  const state = claudePluginReview(config, project);
  check(state && row.host === "claude-code");
  if (state.marketplace)
    throw new PluginNotice("Project settings define an irontrellis marketplace. Review the marketplace in your own terminal.");
  if (state.ambiguous)
    throw new PluginNotice("More than one plugin source is possible. Review the IronTrellis marketplace.");
  if (state.disabled || state.cachedOff)
    throw new PluginNotice("A Claude Code settings file disables the plugin or its hooks. Review the host settings.");
  if (!state.choice && !state.warning)
    throw new PluginNotice("Enable irontrellis@irontrellis in Claude Code for the intended scope first.");
  let files: ReturnType<typeof installedPlugin>;
  try { files = installedPlugin(config, project); }
  catch { throw new PluginNotice("Cannot verify the installed IronTrellis plugin files. Review the account's plugin installation."); }
  const info = { version: state.version ?? null, source: state.choice ?? null, warning: state.warning,
    cachedDisable: !!state.cachedOff, files,
    limit: "Only local files were checked. Server policy, device policy and session overrides can change which hooks run." };
  // Without a readable positive source, identify the distribution file
  // in the record. Never invent an account-level settings match.
  return { plugin: state.choice?.path ?? files.script, info, inputs: [state.digest, info] };
}

// A user-wide installation has no implicit project.
function hostState(loc: Location, row: InstallProposal) {
  if (row.route === "plugin") return { ...pluginState(loc, row), managed: undefined };
  const env = { HOME: loc.home, CLAUDE_CONFIG_DIR: row.selectors.capture.CLAUDE_CONFIG_DIR ?? undefined };
  const candidates = claudeSettingsFiles(row.project?.path ?? loc.home, env);
  const files = row.host !== "claude-code" ? [] : row.project ? candidates : candidates.slice(0, 1);
  let disabled = false;
  const inputs = files.map(file => {
    const text = settingsBytes(file);
    if (text === undefined) return null;
    const settings = parseStrictJson(text);
    check(record(settings));
    if (Object.hasOwn(settings, "disableAllHooks")) {
      check(typeof settings.disableAllHooks === "boolean");
      disabled = settings.disableAllHooks;
    }
    return accountDigest(text);
  });
  check(!disabled);
  const managed = row.host === "claude-code" ?
    claudeManagedHookReview(env.CLAUDE_CONFIG_DIR ?? join(loc.home, ".claude")) : undefined;
  if (row.host === "claude-code") {
    check(managed);
    if (managed.disabled)
      throw new ManagedHooksNotice("A managed Claude Code setting or its local cache disables direct hooks. Review the policy with your administrator.");
    inputs.push(managed.digest);
  }
  return { plugin: undefined, info: undefined, inputs, managed };
}

/** Operator choices. The project directory and the user policy are
 * mutually exclusive. Neither defaults to the current project. */
export type InstallationChoice = Readonly<{
  host: AccountEntry["host"];
  route: AccountEntry["route"];
  failOpen?: boolean;
}> & (Readonly<{ scope: "project"; directory: string }> | Readonly<{ scope: "user"; policy: string }>);

class UnsupportedVariable extends InstallationNotice {}
function captureSelectors() {
  const allowed = new Set<string>(CAPTURE_NAMES);
  const unknown = Object.keys(process.env).find(name =>
    (name.startsWith("IRONTRELLIS_") || name.startsWith("IRONTRELLISD_")) && !allowed.has(name));
  if (unknown) {
    const name = JSON.stringify(unknown).replace(/[\x7f-\x9f\u2028-\u202e\u2066-\u2069]/gu,
      c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
    throw new UnsupportedVariable("Unsupported installation setting " + name + ". Review it in your own terminal.");
  }
  const capture = {} as Record<typeof CAPTURE_NAMES[number], string | null>;
  for (const name of CAPTURE_NAMES) capture[name] = process.env[name] ?? null;
  return Object.freeze(capture);
}
/** The terminal may name a history only when it is this project's own. The text shows neither path. */
export function checkHistoryVariable(named: string | null, history: string): void {
  if (named !== null && named !== history)
    throw new UnsupportedVariable("IRONTRELLIS_HISTORY names another history than this project's. Unset it, then run the command again.");
}

function propose(choice: InstallationChoice, loc: Location, prior: ReturnType<typeof priorAccount>): InstallProposal {
  const { scope, host, route } = choice;
  check(Object.hasOwn(PROTOCOLS, host));
  check(route === "hook" || route === "client" || (route === "plugin" && host === "claude-code"));
  check(scope === "project" || scope === "user");
  const requested = choice.scope === "project" ? choice.directory : choice.policy;
  check(typeof requested === "string" && requested.trim() && !/[\x00-\x1f\x7f]/.test(requested));
  const root = choice.scope === "project" ? physicalInstallProject(choice.directory) : null;
  if (root !== null) checkProjectSiblings(root);
  const capture = captureSelectors();
  const projectIdentity = root === null ? null : physical(root, true);
  const path = choice.scope === "user" ? resolve(choice.policy) : join(root!, PROJECT_CONFIG_NAME);
  check(capture.IRONTRELLIS_HOOK_CONFIG === null || capture.IRONTRELLIS_HOOK_CONFIG === path);
  const text = readPolicySource(path, scope);
  const source = Object.freeze({ path, sha256: accountDigest(text) });
  const raw = parseStrictJson(text);
  check(record(raw));
  // Read the binding before deciding whether the old policy carries over.
  const config = validateConfig({ ...raw, failOpen: false }, path);
  if (config.protocol && config.protocol !== host)
    throw new AccountNotice("This policy was prepared for " + config.protocol + ", not for " + host + ". No settings were changed. Install it for " + config.protocol + ", or give " + host + " a policy of its own.");
  const history = config.history;
  if (absent(history))
    throw new AccountNotice("The history file that this policy names is missing: " + JSON.stringify(history) + ". No settings were changed. Find out where the file went and put your latest copy back, then install again.");
  check(realpathSync.native(history) === history && lstatSync(history).isFile());
  checkHistoryVariable(capture.IRONTRELLIS_HISTORY, history);
  const historyId = openHistoryStore(history, { inspect: true, witness: false }).state().eventHistoryHashes[0];
  check(historyId && (!config.historyId || historyId === config.historyId));
  const project = root ? { path: root, identity: projectIdentity!, config: source } : null;
  const failOpen = installationFailOpen(prior, choice, { project, policyPath: path, policySha256: source.sha256, history, historyId });
  const stateHome = capture.IRONTRELLIS_HOME ?? join(loc.home, ".irontrellis");
  if (!absent(stateHome)) physical(stateHome, true);
  const runtime = realpathSync.native(process.execPath);
  const executable = route === "client" ? join(dirname(OWN_LAUNCHER), "irontrellis-hook-client.mjs") : OWN_LAUNCHER;
  const launcher = { path: executable, sha256: accountDigest(readBoundFile(executable, undefined, 1_048_576)) };
  const pin = route === "plugin" ? pluginPinImage(runtime, executable) : null;
  return {
    host, route, scope, token: route === "plugin" ? PLUGIN_TOKEN : entryToken(scope),
    project,
    defaults: root ? null : source, runtime, runtimeIdentity: physical(runtime, false), launcher,
    pluginPin: pin ? { path: pin.path, sha256: pin.sha256 } : null,
    selectors: {
      capture, history, historyId, stateHome, failOpen,
      witnessPolicy: approvedPolicy(capture.IRONTRELLIS_WITNESS_POLICY),
      ...signerReferences(history, loc.uid),
    },
  };
}

/** Display the deciding user policy for this host.
 * The account decoder has checked the locations against every project
 * in the proposed image. Do not open other histories for comparison. */
function comparison(row: AccountEntry, projectText: string, entries: readonly AccountEntry[]) {
  if (!row.project) return;
  const document = parseStrictJson(projectText);
  check(record(document));
  const accounts: PolicyBaseline[] = [];
  for (const other of decidingUserPolicies(entries)) {
    if (other.host !== row.host) continue;
    const label = { entry: entries.indexOf(other) + 1, host: other.host, route: other.route };
    try {
      check(other.defaults);
      const policy = parseStrictJson(readApprovedPolicy(other));
      check(record(policy));
      accounts.push({ ...label, source: { path: other.defaults.path, document: policy, binding: other.selectors } });
    } catch { accounts.push({ ...label, source: null }); }
  }
  const { path, sha256 } = row.project.config;
  const summary = projectPolicyReview({ path, document, binding: row.selectors }, accounts);
  const { history, historyId } = row.selectors;
  const receipt = hookInitReceipt(path, sha256, history, historyId);
  let origin = "origin unverified";
  try {
    if (receipt && readBoundFile(receipt.path, receipt.uid, 1024) === receipt.text &&
        hookInitReceipt(path, sha256, history, historyId)?.path === receipt.path)
      origin = "This account's init receipt matches the project file.";
  } catch { /* Origin is advisory only. */ }
  return { origin, ...(summary ?? { history, historyId, note: "Policy comparison unavailable." }) };
}

// The account supplies the path. Bind a regular file with unsafe
// permissions or links by metadata alone, without reading its bytes.
// Only the new private file is written or chmodded.
function launcherReview(loc: Location) {
  const sha256 = accountDigest(claudeEntryScript());
  check(sha256 === CLAUDE_ENTRY_SHA256);
  const path = loc.claudeEntry;
  const st = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!st) return { path, previous: null, sha256, changed: true };
  const chain = accountDirectoryIdentity("guard");
  check(st.isFile() && st.uid === BigInt(loc.uid) && st.ino > 0n && realpathSync.native(path) === path);
  if (st.nlink !== 1n || (st.mode & 0o7777n) !== 0o700n) {
    const identity = accountDigest([chain, st.dev, st.ino, st.uid, st.mode, st.nlink, st.size, st.mtimeNs, st.ctimeNs].join(":"));
    check(accountDirectoryIdentity("guard") === chain);
    return { path, previous: "unverified", identity, sha256, changed: true };
  }
  const previous = observedClaudeEntry();
  return { path, previous, sha256, changed: previous !== sha256 };
}

function publishLauncher(loc: Location, plan: ReturnType<typeof launcherReview>, verify: () => void) {
  const checkPrior = () => {
    verify();
    check(JSON.stringify(launcherReview(loc)) === JSON.stringify(plan));
  };
  checkPrior();
  if (plan.changed) {
    const script = claudeEntryScript();
    check(accountDigest(script) === plan.sha256);
    const tmp = join(loc.directory, ".claude-entry-" + randomBytes(16).toString("hex"));
    const fd = openNewFileAtName(tmp);
    try {
      try {
        writeAllSync(fd, script);
        fchmodSync(fd, 0o700);
        fsyncSync(fd);
      } finally { closeSync(fd); }
      checkPrior();
      renameSync(tmp, plan.path);
    } catch (error) {
      try { unlinkSync(tmp); } catch { /* An incomplete publish stays unconfirmed. */ }
      throw error;
    }
  }
  check(syncDirectorySync(loc.directory));
  verify();
  check(observedClaudeEntry() === plan.sha256);
}

class ShellNotice extends InstallationNotice {}
function review(choice: InstallationChoice) {
  if (!shellHasPrintf())
    throw new ShellNotice("The system /bin/sh needs a built-in printf for hook startup. No settings were changed.");
  const loc = accountLocation(), prior = priorAccount(loc), input = propose(choice, loc, prior);
  const runtime = realpathSync.native(process.execPath);
  const launcher = input.route === "client" ? join(dirname(OWN_LAUNCHER), "irontrellis-hook-client.mjs") : OWN_LAUNCHER;
  check(input.runtime === runtime && physical(runtime, false) === input.runtimeIdentity);
  check(input.launcher.path === launcher && accountDigest(readBoundFile(launcher, undefined, 1_048_576)) === input.launcher.sha256);
  checkHookPaths(runtime, launcher);
  if (input.project) {
    check(separate(input.project.path, loc.directory) && physical(input.project.path, true) === input.project.identity);
  }

  const host = hostState(loc, input);
  const file = host.plugin ?? accountSettingsPath(loc.home, input);
  check(separate(loc.directory, file));
  const parent = host.info ? undefined : settingsParent(file);
  const original = host.info ? undefined : settingsBytes(file);
  const plan = input.route === "plugin" ? undefined :
    planAccountSettings(PROTOCOLS[input.host], loc.home, input, prior?.entries ?? [], original);
  check(!plan || (file === plan.file && Buffer.byteLength(plan.intended) <= ACCOUNT_LIMIT));
  const pin = input.route === "plugin" ? pluginPinImage(runtime, launcher) : undefined;
  if (pin) check(input.pluginPin?.path === pin.path && input.pluginPin.sha256 === pin.sha256);
  const entriesDigest = plan?.entriesDigest ?? host.info?.files.entriesDigest;
  check(entriesDigest);
  const { host: id, route, scope, token, project, defaults, runtimeIdentity, pluginPin, selectors } = input;
  const row: AccountEntry = { host: id, route, scope, token, project, defaults, settings: file,
    entriesDigest, runtime, runtimeIdentity, launcher: input.launcher, pluginPin, selectors };
  const image = previewAccount(prior, loc.uid, loc.home, row);
  // Review the resulting handler, including a changed plugin command.
  // A policy-only update on the same plugin keeps a single handler.
  // Revoking fail-open has a separate path and stays available.
  const index = image.replaced && prior ? prior.entries.indexOf(image.replaced) : image.account.entries.length - 1;
  const candidate = image.account.entries[index];
  check(candidate);
  const sameHandler = image.replaced && image.replaced.project?.identity === candidate.project?.identity &&
    (row.route !== "plugin" || (image.replaced.pluginPin?.sha256 === row.pluginPin?.sha256 &&
      image.replaced.entriesDigest === row.entriesDigest));
  if (!sameHandler && overlappingHookEntries(image.account.entries).includes(candidate))
    throw new OverlapNotice("This version allows one handler per host and physical project. A user installation covers every project and prevents a separate project installation for that host. Only the same plugin with the same pin and launch command can have both policies. Review the entries with irontrellis doctor in your own terminal.");
  if (plan) check(recordedSettingsMatch(PROTOCOLS[row.host], loc.home, row, plan.intended));
  check(!image.replaced || row.route === "plugin" || image.replaced.settings === file);
  const text = readApprovedPolicy(row);
  const config = approvedHookConfig(row, text);
  const projectReview = comparison(row, text, image.account.entries);
  const first = openHistoryStore(config.history, { inspect: true, witness: false }).state().eventHistoryHashes[0];
  check(first === selectors.historyId);
  const entryScript = row.host === "claude-code" && row.route !== "plugin" ? launcherReview(loc) : null;
  const digest = accountDigest(JSON.stringify([prior ?? null, image.document, parent, original ?? null, entryScript,
    plan?.intended ?? null, host.inputs, pin?.sha256 ?? null, projectReview ?? null]));
  const ownerAgent = selectors.ownerReference !== null && ownerAgentByVariable(selectors.history, loc.uid);
  return { loc, prior, row, image, parent, plan, entryScript, pin, digest, projectReview, ownerAgent, plugin: host.info, managed: host.managed, inputs: host.inputs };
}

type Review = ReturnType<typeof review>;

const managedHooksWarning = "Managed hook policy could not be verified. Check it with your administrator and verify activation in Claude Code.";

/** Read-only file comparison for choose --status. No enrollment,
 * reservation, selector capture, history replay or host invocation. */
export function claudeInstallStatus(directory: string) {
  let recorded: (Pick<AccountEntry, "route" | "scope"> & { failOpen: boolean }) | null = null;
  try {
    const loc = accountLocation(), account = priorAccount(loc);
    const row = account && recordedClaudeEntry(account, directory);
    if (!account || !row) return { recorded, files: "no matching record" } as const;
    recorded = { route: row.route, scope: row.scope, failOpen: row.selectors.failOpen };
    readApprovedPolicy(row);
    check(physical(row.runtime, false) === row.runtimeIdentity);
    check(accountDigest(readBoundFile(row.launcher.path, undefined, 1_048_576)) === row.launcher.sha256);
    const state = hostState(loc, row);
    if (row.route === "plugin") {
      check(state.plugin === row.settings && state.info && !state.info.warning &&
        state.info.files.entriesDigest === row.entriesDigest);
      const pin = observedPluginPin(row.runtime, row.launcher.path);
      check(row.pluginPin?.path === pin.path && row.pluginPin.sha256 === pin.sha256);
    } else {
      check(state.managed);
      if (state.managed.unverified) return { recorded, files: "unverified", managedHooksWarning } as const;
      check(observedClaudeEntry() === CLAUDE_ENTRY_SHA256);
      check(accountSettingsPath(loc.home, row) === row.settings);
      const text = settingsBytes(row.settings);
      check(text !== undefined && recordedSettingsMatch(PROTOCOLS[row.host], loc.home, row, text));
      // Retain the operator's separate check for conflicting entries.
      const plan = planAccountSettings(PROTOCOLS[row.host], loc.home, row, account.entries, text);
      check(!plan.changed && plan.entriesDigest === row.entriesDigest);
    }
    return { recorded, files: "match" } as const;
  } catch { return { recorded, files: "unverified" } as const; }
}

function requireOperator() {
  const markers = ["CLAUDECODE", "CLAUDE_PROJECT_DIR", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_SESSION_ID",
    "CLAUDE_CODE_SESSION_ID", "CLAUDE_PLUGIN_ROOT", "CODEX_THREAD_ID", "CODEX_SANDBOX",
    "CODEX_SHELL", "CURSOR_AGENT", "CURSOR_SESSION_ID", "CURSOR_TRACE_ID"];
  if (process.stdin.isTTY !== true || markers.some(k => Object.hasOwn(process.env, k))) {
    throw new InstallationNotice("Run install --write in your own terminal outside the host session.");
  }
}

const allowWarning = "This entry ALLOWS calls when the guard fails";
function agentNotice(socket: string | null): string {
  return "The owner key reference uses SSH_AUTH_SOCK. " + (socket === null ?
    "SSH_AUTH_SOCK is not set here, so the hook would refuse every new session. Set it and preview again." :
    "This installation records the present socket " + socket + ". If its path changes, as it can with a new login or a restart, " +
    "the hook refuses new sessions until you install again. A key reference that names a socket with a fixed path avoids this.");
}
function display(current: Review, json: boolean): string {
  const { loc, image, row, plan, digest } = current;
  // Keep unrelated settings, history contents and key material private.
  const actions = plan?.changes.map(c => ({ action: c.kind, event: c.path,
    previous: record(c.before) && typeof c.before.command === "string" ?
      { form: Array.isArray(c.before.args) ? "exec" : "command", sha256: accountDigest(JSON.stringify(c.before)) } : null }));
  const preview = JSON.stringify({
    ...(row.selectors.failOpen ? { warning: allowWarning } : {}),
    projectReview: current.projectReview,
    plugin: current.plugin,
    ...(current.managed?.unverified ? { managedHooksWarning } : {}),
    ...(current.ownerAgent ? { ownerAgentNotice: agentNotice(row.selectors.capture.SSH_AUTH_SOCK) } : {}),
    ...(current.entryScript ? { entryScript: current.entryScript } : {}),
    written: false, account: loc.document, uid: loc.uid, home: loc.home, old: image.replaced ?? null, proposed: row,
    ...(current.plugin?.source && row.project && row.settings.startsWith(row.project.path + sep)
      ? { settingsWarning: "The plugin is enabled by a file inside this project." } : {}),
    errorPolicy: row.selectors.failOpen ?
      "Fail-open enabled for this route. Eligible errors can leave the decision to the host." :
      "Refuse on errors for this route.",
    changes: actions ?? [], review: digest,
  }, null, 2).replace(/[\x7f-\x9f\u2028-\u202e\u2066-\u2069]/gu, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  return row.selectors.failOpen && !json ? allowWarning + "\n" + preview : preview;
}
async function confirmChange(preview: string, expected: string, json: boolean, retry?: { input: InstallationChoice; digest: string }) {
  requireOperator();
  const prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
  const stop = new AbortController();
  const cancel = () => stop.abort();
  prompt.once("close", cancel);
  prompt.once("SIGINT", cancel);
  const canceled = "Canceled. Nothing was written.";
  const ask = async (question: string) => {
    try { return await prompt.question(question, { signal: stop.signal }); }
    catch { throw new InstallationNotice(canceled); }
  };
  try {
    for (;;) {
      requireOperator();
      (json ? process.stderr : process.stdout).write(preview + "\n");
      const reply = await ask("Type " + expected + " to confirm this change. ");
      if (stop.signal.aborted) throw new InstallationNotice(canceled);
      if (reply === expected) break;
      if (!retry || reply.trim() === "" || reply.trim().toLowerCase() === "cancel")
        throw new InstallationNotice(canceled);
      const again = await ask("The phrase did not match. Nothing was written. Type review to see the same proposal again, or press Enter to cancel. ");
      if (stop.signal.aborted || again !== "review") throw new InstallationNotice(canceled);
      requireOperator();
      // Another look authorizes nothing. Require the entire proposal to
      // match before redisplaying it, including any fail-open warning.
      const fresh = review(retry.input);
      if (fresh.digest !== retry.digest || display(fresh, false) !== preview)
        throw new InstallationNotice("The proposal changed. Nothing was written. Run install again and review the new proposal.");
    }
  } finally { prompt.close(); }
  requireOperator();
}
async function confirm(current: Review, input: InstallationChoice, json: boolean) {
  const change = current.row.selectors.failOpen || current.image.replaced?.selectors.failOpen;
  await confirmChange(display(current, false), change ? "fail-open " + current.row.route + " " + current.digest :
    "install " + current.digest.slice(0, 12), json, { input, digest: current.digest });
}

/** A revocation needs only the recorded identity. Never resolve a
 * project path, consult host settings or run installation discovery. */
export async function revokeFailOpen(target: RevocationTarget, write: boolean, json = false) {
  if (write) requireOperator();
  const owner = installOwner();
  if (owner.state !== "free") throw new InstallationNotice(describeOwner(owner));
  const loc = accountLocation();
  const read = () => previewRevocation(readAccount(), target);
  let initial: ReturnType<typeof read>;
  try { initial = read(); }
  catch { throw new InstallationNotice("Cannot verify the recorded entry. Check the host, route, scope and exact recorded absolute path."); }
  const { display } = initial;
  const response = (written: boolean) => ({ written, changed: display.changed,
    text: JSON.stringify({ ...display, written }, null, 2)
      .replace(/[\x7f-\x9f\u2028-\u202e\u2066-\u2069]/gu, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) });
  if (!write || !display.changed) return response(false);
  await confirmChange(response(false).text, "fail-open " + display.route + " " + display.review, json);
  try {
    check(read().display.review === display.review);
    serialized(loc, verify => {
      const current = read();
      check(current.display.review === display.review);
      requireOperator();
      verify();
      writePrivateFile(loc.document, current.image.document);
      check(syncDirectorySync(loc.directory));
      verify();
      check(JSON.stringify(readAccount()) === JSON.stringify(current.image.account));
    });
    return response(true);
  } catch {
    throw new InstallationNotice("The change could not be confirmed. Review the recorded fail-open setting before retrying.");
  }
}

// A marketplace installation may serve multiple approvals. The operator
// owns the account pin, never the marketplace files or managed settings.
function removalPluginState(loc: Location, row: AccountEntry, remaining: readonly AccountEntry[]) {
  check(row.host === "claude-code" && row.pluginPin?.path === loc.pluginPin);
  const others = remaining.filter(r => r.route === "plugin");
  const shared = others.length > 0;
  const pin = absent(loc.pluginPin) ? null : accountDigest(readBoundFile(loc.pluginPin, loc.uid, 65_536));
  check(pin === row.pluginPin.sha256 || (!shared && pin === null));
  if (shared) {
    check(others.every(r => r.pluginPin?.sha256 === pin && r.entriesDigest === row.entriesDigest));
    const project = row.project?.path;
    const policies = others.map(r => ({ scope: r.scope, location: r.project?.path ?? r.defaults?.path, failOpen: r.selectors.failOpen }));
    const next = policies.filter(p => p.scope === "user" || (project && p.location && project.startsWith(p.location + sep)))
      .sort((a, b) => a.scope === b.scope ? (b.location?.length ?? 0) - (a.location?.length ?? 0) :
        a.scope === "project" ? -1 : 1)[0] ?? null;
    return { pin, shared, evidence: null, display: { action: "retain shared plugin and pin", policies,
      nextPolicyForRemovedScope: next, otherDirectories: "Only matching recorded policies apply. The next policy is a candidate. An unapproved project configuration prevents its use." } };
  }
  const config = row.selectors.capture.CLAUDE_CONFIG_DIR ?? join(loc.home, ".claude");
  const account = claudePluginReview(config, null);
  const local = row.project ? claudePluginReview(config, row.project.path) : account;
  if (!account?.localFilesComplete || account.ambiguous || account.choice?.enabled ||
      !local?.localFilesComplete || local.ambiguous || local.marketplace || local.choice?.enabled !== false) {
    throw new PluginNotice("Disable irontrellis@irontrellis in Claude Code before removing the last plugin entry. Check user and project settings for an explicit disablement.");
  }
  return { pin, shared, evidence: [account.digest, local.digest], display: {
    action: pin === null ? "pin already absent" : "remove the operator pin", disabledBy: local.choice.path,
    warning: local.warning ?? account.warning ?? null, limit: "Only local files were checked. No marketplace files will be changed." } };
}

// Match the recorded path before inspecting any settings. Only a missing
// path or a different physical directory permits record-only cleanup.
// An inaccessible path, link or non-directory still stops removal.
function projectCleanup(loc: Location, row: AccountEntry) {
  if (!row.project) return null;
  const { path, identity } = row.project;
  check(separate(loc.directory, path));
  if (absent(path)) return { state: "absent", observed: null } as const;
  const observed = physical(path, true);
  return observed === identity ? null : { state: "recreated", observed } as const;
}

// The exact recorded host, route, scope and absolute path select one
// record. Only a matching project can supply settings for removal.
function removalReview(target: RevocationTarget) {
  const loc = accountLocation(), chain = accountDirectoryIdentity("guard");
  const prior = readAccount(), image = previewRemoval(prior, target);
  const row = image.removed;
  check(prior.uid === loc.uid && prior.home === loc.home);
  if (row.route !== "plugin")
    check(row.settings === accountSettingsPath(loc.home, row) && separate(loc.directory, row.settings));
  const cleanup = projectCleanup(loc, row);
  const plugin = !cleanup && row.route === "plugin" ? removalPluginState(loc, row, image.account.entries) : null;
  const direct = () => {
    const parent = settingsParent(row.settings);
    const plan = planHostRemoval(PROTOCOLS[row.host], loc.home, row, settingsBytes(row.settings));
    return { parent, plan };
  };
  const host = cleanup || plugin ? null : direct();
  check(chain === accountDirectoryIdentity("guard"));
  const digest = accountDigest(JSON.stringify(["remove/1", prior, image.index, image.document, chain, host, plugin, cleanup]));
  return { loc, chain, prior, image, host, plugin, cleanup, digest };
}

type RemovalReview = ReturnType<typeof removalReview>;
function removalText(review: RemovalReview, written: boolean) {
  const { loc, image, host, plugin, cleanup, digest } = review;
  // Show every captured value in the chosen account row, never the
  // unrelated host settings or their contents.
  return JSON.stringify({ written, action: "remove", account: loc.document, uid: loc.uid, home: loc.home,
    entry: image.index + 1, removed: image.removed, remaining: image.account.entries.length,
    ...(!written && image.removed.project ? {
      projectIdentityLimit: "The directory check cannot detect inode reuse on the same device. Review the proposed changes before confirming."
    } : {}),
    hostChange: cleanup ? { action: "remove account record only", events: [], project: cleanup.state,
      notice: cleanup.state === "absent"
        ? "The recorded project directory is absent. The recorded handlers are treated as absent."
        : "The directory has a different identity. The recorded handlers are treated as absent. The settings file in the new directory is not read or changed.",
      ...(image.removed.route === "plugin" ? { plugin: "Plugin settings and the runtime pin are unchanged." } : {})
    } : host ? { action: host.plan.changed ? "remove recorded handlers" : "recorded handlers already absent",
      events: host.plan.events } : plugin?.display, review: digest }, null, 2)
    .replace(/[\x7f-\x9f\u2028-\u202e\u2066-\u2069]/gu, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

// Complete and sync the host step before changing the account. A later
// retry can recognize a fully absent set without deleting the account.
function publishRemoval(current: RemovalReview, verify: () => void) {
  const { loc, chain, prior, image, host, plugin, cleanup } = current;
  const row = image.removed;
  const validate = () => {
    verify();
    requireOperator();
    check(accountDirectoryIdentity("guard") === chain);
    check(JSON.stringify(projectCleanup(loc, row)) === JSON.stringify(cleanup));
    if (host) check(JSON.stringify(settingsParent(host.plan.file)) === JSON.stringify(host.parent));
  };
  const unchanged = () => check(JSON.stringify(readAccount()) === JSON.stringify(prior));
  const pluginStateNow = () => removalPluginState(loc, row, image.account.entries);
  const validateHost = () => {
    if (cleanup) return;
    if (host) check(settingsBytes(host.plan.file) === host.plan.intended);
    else {
      check(plugin);
      const now = pluginStateNow();
      check(now.pin === (plugin.shared ? plugin.pin : null) && JSON.stringify(now.evidence) === JSON.stringify(plugin.evidence));
    }
  };
  validate();
  unchanged();
  if (cleanup) {
    check(!host && !plugin);
  } else if (host) {
    const { plan, parent } = host;
    check(settingsBytes(plan.file) === plan.original);
    if (plan.changed) writeSettingsAtomically(plan.file, plan.intended, plan.original);
    check(syncDirectorySync(parent[1] === null ? dirname(dirname(plan.file)) : dirname(plan.file)));
  } else {
    check(plugin && JSON.stringify(pluginStateNow()) === JSON.stringify(plugin));
    if (!plugin.shared && plugin.pin !== null) unlinkSync(loc.pluginPin);
    check(syncDirectorySync(loc.directory));
  }
  validate();
  validateHost();
  unchanged();
  writePrivateFile(loc.document, image.document);
  check(syncDirectorySync(loc.directory));
  validate();
  check(JSON.stringify(readAccount()) === JSON.stringify(image.account));
  validateHost();
}

// Only a record that can be read and verified shows that an entry is absent.
function nothingRecorded(target: RevocationTarget): boolean {
  try { return recordedMatches(readAccount(), target).length === 0; } catch { return false; }
}

export async function removeAccountEntry(input: RevocationTarget, write: boolean, json = false) {
  const target = Object.freeze({ ...input });
  if (write) requireOperator();
  const owner = installOwner();
  if (owner.state !== "free") throw new InstallationNotice(describeOwner(owner));
  let initial: RemovalReview;
  try { initial = removalReview(target); }
  catch (error) {
    if (error instanceof PluginNotice) throw error;
    if (nothingRecorded(target))
      throw new InstallationNotice("No installation is recorded for this host, route, scope and exact path, so there is nothing to remove. Nothing was changed. If you expected one, use the absolute path that the installation was made with.");
    throw new InstallationNotice("Cannot verify the recorded entry. Review the host, route, scope, exact absolute path and complete handler set. If an installation was interrupted, run the same install command again before removing it.");
  }
  const preview = removalText(initial, false);
  if (!write) return { written: false, text: preview };
  await confirmChange(preview, "remove " + target.host + " " + target.scope, json);
  try {
    check(removalReview(target).digest === initial.digest);
    serialized(initial.loc, verify => {
      const current = removalReview(target);
      check(current.digest === initial.digest);
      publishRemoval(current, verify);
    });
    return { written: true, text: removalText(initial, true) };
  } catch {
    throw new InstallationNotice("Removal could not be confirmed. Some changes may have been saved. Review the host settings and account record before retrying.");
  }
}

// The account record is durable and read back before the pin or any
// host setting changes. Never roll it back over a later operator action.
function publish(current: Review, verify: () => void) {
  const { loc, image, prior, plan, pin, row, parent } = current;
  verify();
  check(JSON.stringify(priorAccount(loc)) === JSON.stringify(prior));
  // Check again immediately before the first installation write, even
  // when the account record itself would stay unchanged.
  if (row.project) checkProjectSiblings(row.project.path);
  if (JSON.stringify(prior) !== JSON.stringify(image.account)) writePrivateFile(loc.document, image.document);
  check(syncDirectorySync(loc.directory));
  verify();
  check(JSON.stringify(readAccount()) === JSON.stringify(image.account));
  if (current.entryScript) publishLauncher(loc, current.entryScript, verify);
  if (pin) {
    // A pre-existing pin is never an input to enrollment. Only the
    // runtime and launcher confirmed in this preview supply its bytes.
    writePrivateFile(loc.pluginPin, pin.text);
    check(syncDirectorySync(loc.directory));
    verify();
    check(observedPluginPin(row.runtime, row.launcher.path).sha256 === pin.sha256);
  }
  if (plan) {
    check(parent && JSON.stringify(settingsParent(plan.file)) === JSON.stringify(parent));
    check(settingsBytes(plan.file) === plan.original);
    if (plan.changed) {
      writeSettingsAtomically(plan.file, plan.intended, plan.original);
      check(syncDirectorySync(dirname(plan.file)));
      if (parent[1] === null) check(syncDirectorySync(dirname(dirname(plan.file))));
    }
    const saved = settingsBytes(plan.file);
    check(saved === plan.intended && recordedSettingsMatch(PROTOCOLS[row.host], loc.home, row, saved));
  }
  verify();
  const state = hostState(loc, row);
  if (current.entryScript) check(observedClaudeEntry() === current.entryScript.sha256);
  if (current.managed) check(state.managed?.digest === current.managed.digest);
  if (pin) check(state.plugin === row.settings && JSON.stringify(state.inputs) === JSON.stringify(current.inputs));
  check(JSON.stringify(readAccount()) === JSON.stringify(image.account));
}

/** Only the operator install command may call this entry. A dry run
 * creates neither the account directory nor a reservation. */
export async function installAccount(input: InstallationChoice, write: boolean, json = false) {
  if (input.route === "client") throw new InstallationNotice("--client is not available in this release.");
  if (write) requireOperator();
  const owner = installOwner();
  if (owner.state !== "free") throw new InstallationNotice(describeOwner(owner));
  let initial: Review;
  try { initial = review(input); }
  catch (error) {
    if (error instanceof SiblingNotice) throw error;
    if (error instanceof ShellNotice || error instanceof UnsupportedVariable || error instanceof PluginNotice || error instanceof ManagedHooksNotice || error instanceof OverlapNotice || error instanceof AccountNotice) throw error;
    throw new InstallationNotice(invalid);
  }
  if (!write) return { written: false, preview: display(initial, json) } as const;
  await confirm(initial, input, json);
  try {
    check(review(input).digest === initial.digest);
    serialized(initial.loc, verify => {
      const final = review(input);
      check(final.digest === initial.digest);
      requireOperator();
      publish(final, verify);
    });
    return { written: true, settings: initial.row.settings } as const;
  } catch (error) {
    if (error instanceof SiblingNotice) throw error;
    throw new InstallationNotice("Installation could not be confirmed. Some changes may have been saved. Review the account and host settings before retrying.");
  }
}
