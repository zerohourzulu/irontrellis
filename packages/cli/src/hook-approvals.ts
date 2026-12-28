/** Static account diagnostics. No Hooks dependency, host invocation,
 * execution of a configured program or authority to admit a call.
 * Policy comparisons identify histories and fields, never raw rules. */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { userInfo } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { parseStrictJson } from "@ramex-labs/irontrellis";
import { claudePluginReview, decidingUserPolicies, overlappingHookEntries, hookInitReceipt, pluginUnverified, projectPolicyReview, type PolicyBaseline, type PolicySource } from "@ramex-labs/irontrellis/internal-operator";
import type { Finding } from "./doctor.ts";
import { InputError } from "./args.ts";
import { shellWord } from "./output.ts";

export const accountPlatform = process.platform === "darwin" || process.platform === "linux";
export const upgrade = "Upgrading means reinstalling.";
const next = upgrade + " Preview irontrellis-hook install in your own terminal with the intended scope.";
const limit = 4 * 1024 * 1024;
// Same bytes as the installed Claude Code launcher. Never run it from doctor.
const claudeEntrySha256 = "6c2d8d6a85185b610a6e8bcd4aba93e7b83a78b555642709596f31b9f00dc4d1";
const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");
const id = (s: BigIntStats) => s.dev + ":" + s.ino;
function requireFact(value: unknown): asserts value {
  if (!value) throw new InputError("Unverified installation record");
}
function record(value: unknown): asserts value is Record<string, unknown> {
  requireFact(value && typeof value === "object" && !Array.isArray(value));
}
const warn = (code: string, message: string, fix = next): Finding =>
  ({ area: "hooks", level: "WARN", code, message, fix });

export const originalPolicy = "irontrellis-hook.json";
export const siblingPolicies = ["irontrellis-hook.claude-code.json", "irontrellis-hook.codex.json", "irontrellis-hook.cursor.json"] as const;
const sibling = (file: string) => siblingPolicies.some(name => file === join(dirname(file), name));

type Row = Readonly<{
  number: number; host: string; route: string; scope: string; failOpen: boolean;
  project: null | { path: string; identity: string; sha256: string; file: string };
  defaults: null | { path: string; sha256: string };
  binding: { history: string; historyId: string };
  pluginPin: Readonly<{ sha256: string }> | null;
  entriesDigest: string;
  settings: string | null;
  pluginConfig: string | null;
  runtime: string | null;
  launcher: string | null;
}>;

/** Project the fields used for warnings only. This is deliberately not
 * an installer or a substitute for the guard's authorization checks. */
export function accountReportRows(text: string, uid: number, home: string): Row[] {
  requireFact(Buffer.byteLength(text) <= limit);
  const tree: unknown = JSON.parse(text);
  record(tree);
  requireFact(JSON.stringify(tree) + "\n" === text && Object.keys(tree).join(" ") === "version uid home entries");
  const second = tree.version === "irontrellis-guard-account/2";
  requireFact((second || tree.version === "irontrellis-guard-account/1") && tree.uid === uid && tree.home === home);
  requireFact(Array.isArray(tree.entries));
  const rows: Row[] = tree.entries.map((item: unknown, index: number) => {
    record(item);
    const { host, scope, route, project, selectors, pluginPin, entriesDigest } = item;
    requireFact(typeof entriesDigest === "string" && /^[0-9a-f]{64}$/.test(entriesDigest));
    requireFact(host === "claude-code" || host === "codex" || host === "cursor");
    requireFact(route === "hook" || route === "client" || (host === "claude-code" && route === "plugin"));
    requireFact(scope === "project" || scope === "user");
    record(selectors);
    const { history, historyId } = selectors;
    requireFact(typeof selectors.failOpen === "boolean" && typeof history === "string" && isAbsolute(history) &&
      typeof historyId === "string" && /^0x[0-9a-f]{64}$/.test(historyId));
    let defaults: Row["defaults"] = null;
    let binding: Row["project"] = null, pin: string | null = null;
    if (scope === "project") {
      record(project);
      const { path, identity, config } = project;
      record(config);
      requireFact(typeof path === "string" && isAbsolute(path) && typeof identity === "string");
      requireFact(typeof config.path === "string" && (config.path === join(path, originalPolicy) ||
        (second && config.path === join(path, `irontrellis-hook.${host}.json`))) && typeof config.sha256 === "string" &&
        /^[0-9a-f]{64}$/.test(config.sha256));
      binding = { path, identity, sha256: config.sha256, file: config.path };
      requireFact(item.defaults === null);
    } else {
      requireFact(project === null);
      const source = item.defaults;
      record(source);
      requireFact(typeof source.path === "string" && isAbsolute(source.path) && source.path === resolve(source.path) &&
        typeof source.sha256 === "string" && /^[0-9a-f]{64}$/.test(source.sha256));
      defaults = { path: source.path, sha256: source.sha256 };
    }
    let pluginConfig: string | null = null;
    if (route === "plugin") {
      record(selectors.capture);
      const dir = selectors.capture.CLAUDE_CONFIG_DIR;
      requireFact(dir === null || (typeof dir === "string" && isAbsolute(dir) && resolve(dir) === dir));
      pluginConfig = dir ?? join(home, ".claude");
      record(pluginPin);
      requireFact(pluginPin.path === join(home, ".irontrellis", "guard", "plugin-runtime") &&
        typeof pluginPin.sha256 === "string" && /^[0-9a-f]{64}$/.test(pluginPin.sha256));
      pin = pluginPin.sha256;
    }
    const settings = route === "plugin" ? null : directSettings(home, host, binding, selectors.capture, item.settings);
    const text = (value: unknown): string | null => typeof value === "string" && isAbsolute(value) ? value : null;
    const runtime = text(item.runtime), launcher = text((item.launcher as { path?: unknown } | null | undefined)?.path);
    return { number: index + 1, host, route, scope, settings, failOpen: selectors.failOpen, project: binding,
      binding: { history, historyId }, defaults, pluginPin: pin === null ? null : { sha256: pin }, entriesDigest, pluginConfig, runtime, launcher };
  });
  if (second) {
    const roots = new Map<string, Map<string, Row>>();
    for (const row of rows) {
      if (!row.project) continue;
      const hosts = roots.get(row.project.path) ?? new Map<string, Row>();
      const prior = hosts.get(row.host);
      if (prior) requireFact(prior.project?.file === row.project.file && prior.project.sha256 === row.project.sha256 &&
        prior.project.identity === row.project.identity && prior.binding.history === row.binding.history &&
        prior.binding.historyId === row.binding.historyId);
      hosts.set(row.host, row);
      roots.set(row.project.path, hosts);
    }
    for (const [root, hosts] of roots) {
      const entries = [...hosts.values()];
      requireFact(entries.filter(row => row.project?.file === join(root, originalPolicy)).length === 1 &&
        new Set(entries.map(row => row.project?.identity)).size === 1 &&
        new Set(entries.map(row => row.binding.history)).size === entries.length &&
        new Set(entries.map(row => row.binding.historyId)).size === entries.length);
    }
  }
  return rows;
}

export function errorPolicyWarnings(rows: readonly Row[]): Finding[] {
  return rows.filter(row => row.failOpen).map(row => warn("HOOKS_FAIL_OPEN",
    `Account entry ${row.number} enables fail-open for ${row.host} (${row.route}, ${row.scope} scope). Eligible errors can defer to host permissions.`,
    recordedInstall(row, row.route === "client" ? "--remove" : "--no-fail-open --record-only")));
}
/** A change of one recorded entry, with the host, route, scope and exact path that the record holds. */
function recordedInstall(row: Row, change: string): string {
  const place = row.project?.path ?? row.defaults?.path ?? "";
  const only = row.route === "client" ? "This edition ends fail-open of a client route only by removing the route, which ends its checks too. " : "";
  if (!place || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(place)) return `${only}Use the same host, scope and exact recorded absolute path with ${change}. Review the preview before adding --write.`;
  return `${only}Preview in your own terminal, then add --write: irontrellis-hook install ${row.host}${row.route === "hook" ? "" : " --" + row.route} ` +
    `${row.project ? "--scope project --dir" : "--scope user --account-policy"} ${shellWord(place)} ${change}`;
}

/** The command that installs a recorded entry again, last in the advice so that it can be copied. */
function installCommand(row: Row): string {
  const place = row.project?.path ?? row.defaults?.path ?? "";
  if (row.route === "client" || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(place)) return next;
  return `Run in your own terminal: irontrellis-hook install ${row.host}${row.route === "plugin" ? " --plugin" : ""} ` +
    `${row.project ? "--scope project --dir" : "--scope user --account-policy"} ${shellWord(place)} --write`;
}

/** A recorded Node or hook program that is no longer there, for the entries that apply in one of these directories. The
 * hook cannot start, so the host decides about its calls. Only a missing name counts, never an unreadable one. */
function missingProgramFindings(rows: readonly Row[], directories: readonly string[], hasHooks: boolean, gone: Set<string>): Finding[] {
  const missing = (path: string | null): path is string => {
    try { if (path !== null) statSync(path); return false; }
    catch (error) { return ["ENOENT", "ENOTDIR"].includes((error as NodeJS.ErrnoException).code ?? ""); }
  };
  const applicable = new Set(directories.flatMap(directory => [...applicableRows(rows, directory)]));
  return rows.filter(row => applicable.has(row)).flatMap(row => {
    const paths = [row.runtime, row.launcher].filter(missing);
    if (!paths.length) return [];
    if (row.launcher) gone.add(row.launcher);
    return [{ area: "hooks", level: "FAIL" as const, code: "HOOKS_REINSTALL_NEEDED",
      message: `Account entry ${row.number} (${row.host}, ${row.route}, ${row.scope}) names a program that is gone: ${paths.map(path => JSON.stringify(path)).join(", ")}. The hook cannot start. The host decides whether calls proceed. Keep host permissions restrictive until you reinstall and verify the hook.`,
      fix: (hasHooks ? "" : "This Node has no IronTrellis hooks package. Install @ramex-labs/irontrellis-hooks first. ") +
        "Install the hook again with this Node. The installation then names a session key that is still held and the command that releases it. " + installCommand(row) }];
  });
}

function privateChain(directory: string, uid: number): string {
  const parts: string[] = [];
  for (let at = directory; ; at = dirname(at)) {
    const s = lstatSync(at, { bigint: true });
    requireFact(s.isDirectory() && s.ino > 0n && (s.uid === BigInt(uid) || (at !== directory && s.uid === 0n)));
    requireFact(at === directory ? (s.mode & 0o7777n) === 0o700n : (s.mode & 0o022n) === 0n);
    parts.push(id(s));
    if (at === dirname(at)) break;
  }
  requireFact(realpathSync.native(directory) === directory);
  return parts.join("/");
}

class LauncherOwnerMismatch extends Error {}

function bytes(file: string, max: number, uid?: number, kind: "private" | "policy" | "entry" = "private"): Buffer {
  const before = lstatSync(file, { bigint: true });
  const same = (s: BigIntStats) => {
    if (kind === "entry" && uid !== undefined && s.isFile() && s.uid !== BigInt(uid)) {
      throw new LauncherOwnerMismatch();
    }
    return s.isFile() && s.ino > 0n && id(s) === id(before) &&
      s.size === before.size && s.size > 0n && s.size <= BigInt(max) && s.ctimeNs === before.ctimeNs &&
      s.mtimeNs === before.mtimeNs && (uid === undefined ||
        (s.uid === BigInt(uid) && s.nlink === 1n &&
          (kind === "policy" ? (s.mode & 0o022n) === 0n : (s.mode & 0o7777n) === (kind === "entry" ? 0o700n : 0o600n))));
  };
  requireFact(same(before) && realpathSync.native(file) === file);
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    requireFact(same(fstatSync(fd, { bigint: true })));
    const data = Buffer.alloc(Number(before.size) + 1);
    let used = 0;
    while (used < data.length) {
      const count = readSync(fd, data, used, data.length - used, null);
      if (!count) break;
      used += count;
    }
    requireFact(used === data.length - 1 && same(fstatSync(fd, { bigint: true })) &&
      same(lstatSync(file, { bigint: true })) && realpathSync.native(file) === file);
    return data.subarray(0, used);
  } finally { closeSync(fd); }
}

/** A record can outlive its host entry. Use the account's captured
 * directory, never the environment or project of the doctor process. */
function directSettings(home: string, host: string, project: Row["project"], capture: unknown, file: unknown): string | null {
  const folder = host === "claude-code" ? ".claude" : host === "codex" ? ".codex" : ".cursor";
  let directory = join(project?.path ?? home, folder);
  if (!project && host !== "cursor") {
    if (!capture || typeof capture !== "object" || Array.isArray(capture)) return null;
    const value = (capture as Record<string, unknown>)[host === "codex" ? "CODEX_HOME" : "CLAUDE_CONFIG_DIR"];
    if (value !== null) {
      if (typeof value !== "string" || !isAbsolute(value) || resolve(value) !== value) return null;
      directory = value;
    }
  }
  const expected = join(directory, host === "claude-code" ? "settings.json" : "hooks.json");
  return file === expected && !/[\x00-\x1f\x7f]/.test(expected) ? expected : null;
}

// Identify candidates by event and scope. Only the digest of the whole
// recorded subset can confirm a match. Never interpret a host command.
export function directSettingsState(row: Row, text: string): "missing" | "present" | "unverified" {
  try {
    requireFact(row.route !== "plugin" && row.settings && Buffer.byteLength(text) <= limit);
    const document = parseStrictJson(text);
    record(document);
    if (!Object.hasOwn(document, "hooks")) return "missing";
    record(document.hooks);
    const flat = row.host === "cursor";
    const hooks: Record<string, unknown[]> = Object.create(null);
    for (const [event, groups] of Object.entries(document.hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const group of groups) {
        if (!group || typeof group !== "object") continue;
        const handlers: unknown[] = flat ? [group] : Array.isArray(group.hooks) ? group.hooks : [];
        for (const value of handlers) {
          if (!value || typeof value !== "object" || Array.isArray(value)) continue;
          const handler = value as Record<string, unknown>, args = handler.args;
          const token = "--entry=1." + row.scope;
          const match = row.host === "claude-code"
            ? Array.isArray(args) && args.at(-3) === row.host && args.at(-2) === event && args.at(-1) === token
            : typeof handler.command === "string" && handler.command.endsWith(" " + row.host + " " + event + " " + token);
          if (!match) continue;
          requireFact(!Object.hasOwn(hooks, event) && (flat ||
            (Object.keys(group).every(k => k === "matcher" || k === "hooks") &&
              (group.matcher === undefined || group.matcher === "" || group.matcher === "*"))));
          hooks[event] = flat ? [handler] : [{ hooks: [handler] }];
        }
      }
    }
    if (!Object.keys(hooks).length) return "missing";
    const subset = flat ? { version: document.version, hooks } : { hooks };
    const sorted = JSON.stringify(subset, (_key, v: unknown) => v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : v);
    return digest(Buffer.from(sorted)) === row.entriesDigest ? "present" : "unverified";
  } catch { return "unverified"; }
}

// Report the last check reached. Do not include paths, host data or exceptions.
const settingsChecks = {
  path: "checking the recorded settings path",
  project: "checking the project directory",
  lookup: "locating the settings file",
  read: "reading the settings file",
  handlers: "comparing the handlers",
} as const;
type SettingsCheck = keyof typeof settingsChecks;

export function directSettingsFinding(row: Pick<Row, "number" | "host" | "route" | "scope">, step: SettingsCheck | "missing"): Finding {
  const label = `Account entry ${row.number} (${row.host}, ${row.route}, ${row.scope})`;
  if (step === "missing") return warn("HOOKS_NOT_INSTALLED",
    label + " has no matching hook in the recorded settings.", "Review the recorded installation and host settings in your own terminal.");
  return warn("HOOKS_ACCOUNT_UNVERIFIED",
    label + " could not be verified against the recorded host settings. Verification stopped while " + settingsChecks[step] + ".");
}

function directSettingsWarnings(rows: readonly Row[]): Finding[] {
  const out: Finding[] = [];
  for (const row of rows) {
    if (row.route === "plugin") continue;
    let step: SettingsCheck = "path";
    let state: ReturnType<typeof directSettingsState> = "unverified";
    try {
      requireFact(row.settings);
      if (row.project) {
        step = "project";
        const root = lstatSync(row.project.path, { bigint: true });
        requireFact(root.isDirectory() && id(root) === row.project.identity &&
          realpathSync.native(row.project.path) === row.project.path);
      }
      step = "lookup";
      if (!lstatSync(row.settings, { throwIfNoEntry: false })) state = "missing";
      else {
        step = "read";
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes(row.settings, limit));
        step = "handlers";
        state = directSettingsState(row, text);
      }
    } catch { /* A read error says nothing about whether a handler is present. */ }
    if (state !== "present") out.push(directSettingsFinding(row, state === "missing" ? "missing" : step));
  }
  return out;
}

export function pluginFileFindings(number: number, state: ReturnType<typeof claudePluginReview>): Finding[] {
  const out: Finding[] = [], entry = "Claude Code plugin entry " + number + ". ";
  const fix = "Review the settings and installed plugin in Claude Code before relying on this entry.";
  if (!state || state.warning || state.ambiguous)
    out.push(warn("HOOKS_PLUGIN_UNVERIFIED", entry + pluginUnverified + ".", fix));
  if (state?.marketplace)
    out.push(warn("HOOKS_PLUGIN_MARKETPLACE", entry + "Project settings define an irontrellis marketplace.", fix));
  if (state?.disabled) {
    const scope = state.disabled.scope;
    out.push(warn("HOOKS_PLUGIN_DISABLED", entry + (scope === "project" || scope === "local" ?
      "Project settings disable the plugin or its hooks." : "Account or managed settings disable the plugin or its hooks."), fix));
  } else if (state && !state.choice && !state.warning) {
    out.push(warn("HOOKS_PLUGIN_NOT_ENABLED", entry + "No local settings file enables this plugin.", fix));
  }
  if (state?.cachedOff)
    out.push(warn("HOOKS_PLUGIN_CACHED_DISABLE", entry + "The cached server policy disables this plugin. Current server policy is unknown.", fix));
  return out;
}

// For a recorded project check its physical identity before reading its
// two fixed settings names. A user-wide record also covers the current
// directory, including when there is no project configuration.
function pluginWarnings(rows: readonly Row[], configs: readonly string[]): Finding[] {
  if (!rows.some(row => row.pluginConfig)) return [];
  const roots = new Set<string>();
  for (const directory of [process.cwd(), ...configs.map(file => dirname(file))]) {
    try { roots.add(realpathSync.native(directory)); } catch { /* Other diagnostics cover missing files. */ }
  }
  const out: Finding[] = [];
  const reviews = new Map<string, ReturnType<typeof claudePluginReview>>();
  for (const row of rows) {
    if (!row.pluginConfig) continue;
    if (row.project) {
      try {
        const root = lstatSync(row.project.path, { bigint: true });
        requireFact(root.isDirectory() && id(root) === row.project.identity &&
          realpathSync.native(row.project.path) === row.project.path);
      } catch {
        out.push(...pluginFileFindings(row.number, undefined));
        continue;
      }
    }
    const selected = row.project ? [row.project.path] : [null, ...roots];
    const seen = new Set<string>();
    for (const project of selected) {
      const key = JSON.stringify([row.pluginConfig, project]);
      if (!reviews.has(key)) {
        try { reviews.set(key, claudePluginReview(row.pluginConfig, project)); }
        catch { reviews.set(key, undefined); }
      }
      for (const finding of pluginFileFindings(row.number, reviews.get(key))) {
        if (!seen.has(finding.code)) out.push(finding);
        seen.add(finding.code);
      }
    }
  }
  return out;
}

/** Only a recorded user policy may supply a comparison. Its path comes
 * from the private account record, never from the selected project. */
function policyBaselines(rows: readonly Row[], root: string, uid: number, protocol: unknown): PolicyBaseline[] {
  const projects = new Set([root, ...rows.flatMap(row => row.project ? [row.project.path] : [])]);
  const accounts: PolicyBaseline[] = [];
  for (const row of decidingUserPolicies(rows)) {
    if (!row.defaults || (protocol !== undefined && row.host !== protocol)) continue;
    const { path, sha256 } = row.defaults;
    const label = { entry: row.number, host: row.host, route: row.route };
    try {
      requireFact(rows.filter(other => other.scope === "user" && other.host === row.host && other.route === row.route).length === 1);
      for (let at = dirname(path); ; at = dirname(at)) {
        requireFact(!projects.has(at));
        if (at === dirname(at)) break;
      }
      const data = bytes(path, 1_048_576, uid, "policy");
      requireFact(digest(data) === sha256);
      const document = parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
      record(document);
      accounts.push({ ...label, source: { path, document, binding: row.binding } });
    } catch { accounts.push({ ...label, source: null }); }
  }
  return accounts;
}

/** The audit of one history, last in the advice so that it can be copied; undefined for a path that one line cannot hold. */
export const auditCommand = (history: string): string | undefined =>
  /[\p{Cc}\p{Zl}\p{Zp}]/u.test(history) ? undefined : `irontrellis doctor ${shellWord(history)}`;

/** Keep the association local to this doctor report. No policy fields or
 * directory contents are attached to the public finding. */
export type ProjectCheck = Readonly<{
  file: string; finding: Finding; history: string; historyId: string; approved: boolean; missingReceipt: boolean; connector: boolean;
  document: Readonly<Record<string, unknown>>;
}>;

/** Called only after successful local history verification. Inspect the
 * connector name derived from that history, never a policy-supplied path. */
export function applyRestoreAdvice(findings: Finding[], checks: readonly ProjectCheck[], history: string, historyId: string) {
  let connectorReported = false;
  for (const check of checks) {
    if (check.history !== history || check.historyId !== historyId) continue;
    const index = findings.indexOf(check.finding);
    if (index < 0) continue;
    if (check.missingReceipt && check.finding.code === "HOOKS_PROJECT_ORIGIN_UNVERIFIED") {
      findings[index] = warn(check.finding.code,
        check.finding.message + " The private preparation receipt is missing. This is expected after a restore without the receipt.",
        "Keep the project file. Compare it and its recorded approval with your independent records. Verify the history ID and latest head before reopening the host.");
    }
    if (!check.connector || connectorReported) continue;
    try {
      if (lstatSync(history + ".connector.json", { throwIfNoEntry: false })) continue;
    } catch { continue; } // An inaccessible name is not evidence of absence.
    connectorReported = true;
    findings.push(warn("HOOKS_CONNECTOR_KEY_MISSING",
      "The connector key is missing. The hook can refuse a call but cannot sign connector refusals for this history.",
      "Keep hosts closed. With a Hooks version that supports renewal, have the owner verify the history ID, latest head and connector agent before using init --renew-connector. This fences a current connector session. Preserve the policies and check the new head before reopening." + renewal(check)));
  }
}

/** The renewal of the connector that this project file names, only while the account's approval backs the file; in the form that Hooks accepts (packages/hooks/src/argv.ts). */
function renewal({ approved, document, history, historyId }: ProjectCheck): string {
  const agent = String((document.connector as { agentId?: unknown }).agentId);
  if (!approved || !/^hooks:[a-z0-9.-]{1,64}(:connector)?$/.test(agent) || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(history)) return "";
  return ` The command: irontrellis-hook init --renew-connector ${agent} --history ${shellWord(history)} --history-id ${historyId}`;
}

// The receipt name depends on the policy bytes. An earlier receipt
// can mean that the policy changed. Never infer a restore on a partial scan.
function noInitReceipts(directory: string): boolean {
  const dir = opendirSync(directory);
  try {
    for (let count = 0; count < 4096; count++) {
      const entry = dir.readSync();
      if (!entry) return true;
      if (entry.name.startsWith(".irontrellis-init-") && entry.name.endsWith(".json")) return false;
    }
    return false;
  } finally { dir.closeSync(); }
}

export function policyReviewFinding(project: PolicySource, baselines: readonly PolicyBaseline[], configDigest?: string, userHosts?: string, checks?: ProjectCheck[]): Finding {
  const review = projectPolicyReview(project, baselines);
  if (!review) return warn("HOOKS_PROJECT_ORIGIN_UNVERIFIED", "Project origin unverified. Policy comparison unavailable.");
  let verified = false, missingReceipt = false;
  if (configDigest) {
    const receipt = hookInitReceipt(project.path, configDigest, review.history, review.historyId);
    try {
      verified = !!receipt && bytes(receipt.path, 1024, receipt.uid).equals(Buffer.from(receipt.text)) &&
        hookInitReceipt(project.path, configDigest, review.history, review.historyId)?.path === receipt.path;
    } catch {
      try {
        missingReceipt = !!receipt && noInitReceipts(receipt.directory) && !lstatSync(receipt.path, { throwIfNoEntry: false }) &&
          hookInitReceipt(project.path, configDigest, review.history, review.historyId)?.path === receipt.path;
      } catch { /* No claim of absence if inspection failed. */ }
    }
  }
  const lines = userHosts === undefined ? [verified ? "This account's init receipt matches the project file." : "Project origin unverified.",
    `Project history ${JSON.stringify(review.history)}. History ID ${review.historyId ?? "unavailable"}.`] :
    [`The selected user policy matches the account record for ${userHosts}. Host activation remains unchecked.`,
      verified ? "This account's init receipt matches the policy file." : "User policy origin unverified."];
  if (review.note && userHosts === undefined) lines.push(review.note);
  for (const row of review.comparisons) {
    const label = `Account entry ${row.entry} (${row.host}, ${row.route})`;
    if (!row.available) {
      lines.push(`${label} could not be verified for comparison.`);
      continue;
    }
    lines.push(`${label} uses history ${JSON.stringify(row.history)}. History ID ${row.historyId}.`);
    const differences = [...(row.historyDiffers ? ["history path"] : []),
      ...(row.historyIdDiffers ? ["history ID"] : []), ...row.changedFields];
    if (row.historyIdDiffers === null) lines.push("The project history ID is unavailable for comparison.");
    if (differences.length) lines.push(`Different fields include ${differences.join(", ")}.`);
    else if (row.historyIdDiffers !== null) lines.push("The history path, history ID and compared policy fields match.");
  }
  const audit = project.binding ? auditCommand(project.binding.history) : undefined;
  const fix = userHosts === undefined && !verified && audit !== undefined ?
    `Keep the file: this account approved it as it is, for this history. Doctor takes a history from a project file only while the file and its folders are as init left them. Name it: ${audit}` :
    userHosts === undefined ?
    "Review the file and each host's approvals. If no host needs the file, remove it to keep the approved account policy." :
    "Review the user policy and its installation in your own terminal.";
  const finding: Finding = !verified ? warn("HOOKS_PROJECT_ORIGIN_UNVERIFIED", lines.join(" "), fix) :
    review.comparisons.some(row => !row.available) ? warn("HOOKS_ACCOUNT_COMPARISON_UNVERIFIED", lines.join(" "), fix) :
    { area: "hooks", level: "OK", code: "HOOKS_INIT_RECEIPT_MATCH", message: lines.join(" "), fix: null };
  if (checks && userHosts === undefined && review.historyId && project.document.historyId === review.historyId) {
    const value = project.document.connector;
    const connector = !!value && typeof value === "object" && !Array.isArray(value) &&
      Object.hasOwn(value, "agentId") && typeof (value as Record<string, unknown>).agentId === "string";
    checks.push({ file: project.path, finding, history: review.history, historyId: review.historyId, approved: !!project.binding, missingReceipt, connector, document: project.document });
  }
  return finding;
}

type Coverage = Pick<Row, "host" | "project">;
type PolicyEntry = Pick<Row, "project" | "defaults">;

/** The scan describes the current working directory, even when --hook-config
 * also asks about a different file. No executable is run. */
export function missingHostEntries(rows: readonly Coverage[], directory: string, detected: readonly string[]): Finding[] {
  const applicable = applicableHosts(rows, directory);
  return [...new Set(detected)].sort().filter(host => !applicable.has(host)).map(host =>
    warn("HOOKS_HOST_NO_ENTRY", `Found an executable or settings for ${host}, but no IronTrellis account entry covers this directory for that host.`,
      "If you use this host here, preview irontrellis-hook install " + host + " with the intended scope. Check activation separately."));
}

function applicableRows<T extends Coverage>(rows: readonly T[], directory: string): Set<T> {
  const ancestors = new Set<string>();
  for (let at = directory; ; at = dirname(at)) {
    ancestors.add(at);
    if (dirname(at) === at) break;
  }
  return new Set(rows.filter(row => !row.project || ancestors.has(row.project.path)));
}
const applicableHosts = (rows: readonly Coverage[], directory: string): Set<string> =>
  new Set([...applicableRows(rows, directory)].map(row => row.host));

/** A selected user policy outside the current project chain is not a
 * request to find project hooks beside that file. The nearest file and
 * every recorded project configuration still take the project path. */
export function selectedUserPolicy(rows: readonly PolicyEntry[], config: string, nearest: string | undefined): boolean {
  return config !== nearest && rows.some(row => row.defaults?.path === config) &&
    !rows.some(row => row.project?.file === config);
}

function userPolicyFinding(rows: readonly Row[], config: string, uid: number): Finding {
  try {
    const entries = rows.filter(row => row.defaults?.path === config);
    const data = bytes(config, 1_048_576, uid, "policy"), sha = digest(data);
    const document = parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
    record(document);
    requireFact(entries.length > 0 && entries.every(row => row.defaults?.sha256 === sha &&
      (document.protocol === undefined || document.protocol === row.host) &&
      projectPolicyReview({ path: config, document, binding: row.binding }, []) !== undefined));
    const hosts = [...new Set(entries.map(row => row.host))].sort().join(", ");
    const source = { path: config, document, binding: entries[0]!.binding };
    return policyReviewFinding(source, [], sha, hosts);
  } catch {
    return warn("HOOKS_USER_POLICY_UNVERIFIED", "The selected user policy could not be verified against its account entry.",
      "Review the recorded user policy and preview its installation again.");
  }
}

export function blockedHostFindings(gaps: readonly string[]): Finding[] {
  return gaps.map(host => ({
    area: "hooks", level: "FAIL", code: "HOOKS_PROJECT_BLOCKS_HOST",
    message: `The nearest project configuration has no approval for ${host}. IronTrellis refuses every tool call routed to it for ${host} in this directory.`,
    fix: "Review the project file and each host's approval. Use separate checkouts for separate project policies, or review user policies for both hosts in a project without a project file.",
  }));
}

/** Follow the first project name or recorded binding for each host.
 * An explicit selection elsewhere cannot supply a binding here. */
export function directoryPolicyFindings(rows: readonly Pick<Row, "host" | "project" | "defaults">[],
  directory: string, nearest: string | undefined): Finding[] {
  const out: Finding[] = [];
  const level = nearest === undefined ? undefined : dirname(nearest);
  const prefix = directory === sep ? sep : directory + sep;
  for (const host of [...applicableHosts(rows, directory)].sort()) {
    const entries = rows.filter(row => row.host === host);
    const bindings = new Set(entries.map(row => row.project?.path));
    let stopped = false;
    for (let at = directory; ; at = dirname(at)) {
      if (at === level) {
        if (!bindings.has(at)) {
          out.push(...blockedHostFindings([host]));
          stopped = true;
        }
        break;
      }
      if (bindings.has(at)) {
        out.push({ area: "hooks", level: "FAIL", code: "HOOKS_PROJECT_POLICY_MISSING",
          message: `The recorded project policy for ${host} was absent from the directory scan. IronTrellis refuses every tool call routed to it for ${host} here.`,
          fix: "Check access to the recorded project and its irontrellis-hook.json before reinstalling." });
        stopped = true;
        break;
      }
      if (dirname(at) === at) break;
    }
    if (!stopped && entries.some(row => row.defaults?.path.startsWith(prefix))) {
      out.push({ area: "hooks", level: "FAIL", code: "HOOKS_USER_POLICY_INSIDE",
        message: `A recorded user policy for ${host} is inside the working directory. IronTrellis refuses every tool call routed to it for ${host} here.`,
        fix: "Run the host from its intended project. Keep user policies outside working projects." });
    }
  }
  return out;
}

function projectWarnings(rows: readonly Row[], config: string, uid: number, nearest: string | undefined, checks: ProjectCheck[]): Finding[] {
  const out: Finding[] = [];
  try {
    const root = realpathSync.native(dirname(config));
    const matches = rows.filter(row => row.project?.path === root && row.project.file === config);
    const projectFile = config === join(dirname(config), originalPolicy) || sibling(config);
    if (sibling(config) && matches.length === 0) {
      return [{ area: "hooks", level: "FAIL", code: "HOOKS_SIBLING_UNAPPROVED",
        message: `${JSON.stringify(config)} has no project approval on this account. A checkout can contain this file. It stops calls below that project boundary even without a local installation for that host.`,
        fix: "Review the file and its origin in your own terminal. Use a reviewed checkout without the unapproved file or have the operator approve the intended installation. Do not run commands from this file." }];
    }
    const covered = new Set(rows.filter(row => row.project?.path === root).map(row => row.host));
    const gaps = projectFile && config !== nearest ? [...applicableHosts(rows, root)].filter(host => !covered.has(host)).sort() : [];
    if (gaps.length) {
      out.push(warn("HOOKS_CONFIG_UNBOUND",
        `The selected configuration has no matching project approval for ${gaps.join(", ")}.`,
        "Review each host's project approval before changing the file."));
    } else if (!projectFile || !matches.length) {
      out.push(warn("HOOKS_CONFIG_UNBOUND", "The selected configuration has no matching project approval."));
    }
    if (!projectFile) return out;
    const identity = id(lstatSync(root, { bigint: true }));
    const path = config;
    if (sibling(config)) requireFact(lstatSync(path).nlink === 1);
    const data = bytes(path, 1_048_576);
    const selected = parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
    record(selected);
    const sha = digest(data);
    const approved = matches.length > 0 && matches.every(row => row.project?.identity === identity && row.project.sha256 === sha &&
      (!sibling(config) || (selected.protocol === row.host && selected.historyId === row.binding.historyId)));
    const first = matches[0]?.binding;
    const same = approved && first && matches.every(row => row.binding.history === first.history && row.binding.historyId === first.historyId);
    const source = { path, document: selected, ...(same ? { binding: first } : {}) };
    out.push(policyReviewFinding(source, policyBaselines(rows, root, uid, selected.protocol), sha, undefined, same || !matches.length ? checks : undefined));
    if (!matches.length) return out;
    if (typeof selected.failOpen === "boolean" && matches.some(row => row.failOpen !== selected.failOpen))
      out.push(warn("HOOKS_PROJECT_FAIL_OPEN_DIFFERS", "The project failOpen setting differs from a recorded approval.",
        "The account record controls this choice. Review the selected entry in your own terminal."));
    if (approved) {
      if (rows.some(entry => entry.project?.path === root && sibling(entry.project.file))) {
        for (const row of matches) out.push({ area: "hooks", level: "OK", code: "HOOKS_POLICY_RECORDED",
          message: `${row.host} project policy ${JSON.stringify(path)} matches entry ${row.number}. History ${JSON.stringify(row.binding.history)} (${row.binding.historyId}). Host activation remains unchecked.`, fix: null });
      }
      return out;
    }
  } catch { /* No account or project data in the warning. */ }
  if (rows.some(row => row.project?.file === config) && (sibling(config) ||
    rows.some(row => row.project?.path === dirname(config) && sibling(row.project.file)))) {
    return [...out, { area: "hooks", level: "FAIL", code: "HOOKS_BOUNDARY_UNVERIFIED",
      message: `The approved project policy ${JSON.stringify(config)} could not be verified. Calls that depend on it are refused.`,
      fix: "Check the project identity and restore the reviewed policy before relying on this installation." }];
  }
  // A recorded approval that no longer matches: the hook refuses every call that this entry decides.
  const row = rows.find(item => item.project?.file === config);
  if (row) return [...out, { area: "hooks", level: "FAIL", code: "HOOKS_CONFIG_STALE",
    message: `${JSON.stringify(config)} or its project directory is no longer as approved, or could not be read. Every tool call that depends on it is refused.`,
    fix: "Review the file first. If the change is yours, approve it by installing again. If not, restore the reviewed file. " + installCommand(row) }];
  return [...out, warn("HOOKS_CONFIG_STALE", "The selected project or its approved configuration could not be verified.")];
}

export function hookAccountFindings(configs: readonly string[], hasHooks: boolean, nearest: string | undefined, detected: readonly string[], observed: readonly string[] = [], checks: ProjectCheck[] = []) {
  const findings: Finding[] = [], userPolicies = new Set<string>();
  const codexSettings = new Set<string>();
  const byHistory = new Map<string, string>();
  const gone = new Set<string>();
  const report = { findings, userPolicies, codexSettings, byHistory, gone };
  if (!accountPlatform) return report;
  try {
    const { uid, homedir: home } = userInfo();
    requireFact(uid >= 0 && uid === process.getuid?.() && uid === process.geteuid?.() &&
      isAbsolute(home) && home !== dirname(home));
    const directory = join(home, ".irontrellis", "guard"), file = join(directory, "account.json");
    let present: boolean;
    try { present = !!lstatSync(file, { throwIfNoEntry: false }); }
    catch {
      findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED",
        message: "Cannot inspect the hook installation record. Check access to the account directory.", fix: next });
      return report;
    }
    if (!present) {
      findings.push(warn("HOOKS_ACCOUNT_MISSING", "No hook installation record was found for this account."));
      findings.push(...missingHostEntries([], process.cwd(), detected));
      for (const config of configs) findings.push(...projectWarnings([], config, uid, nearest, checks));
      return report;
    }
    let chain: string, rows: Row[];
    try {
      chain = privateChain(directory, uid);
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes(file, limit, uid));
      rows = accountReportRows(text, uid, home);
      requireFact(privateChain(directory, uid) === chain);
    } catch {
      findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED",
        message: "The hook installation record is present but could not be verified.", fix: next });
      return report;
    }
    findings.push(...errorPolicyWarnings(rows));
    for (const row of overlappingHookEntries(rows)) {
      findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_ENTRY_OVERLAP",
        message: `Account entry ${row.number} (${row.host}, ${row.route}, ${row.scope}) overlaps another installation. Session events lack a unique call ID.`,
        fix: "Review the account and host settings in your own terminal. Keep one installation for each host and project." });
    }
    for (const row of rows) {
      if (row.host === "codex" && row.scope === "user" && row.settings) codexSettings.add(row.settings);
    }
    findings.push(...directSettingsWarnings(rows));
    findings.push(...pluginWarnings(rows, configs));
    const workingDirectory = realpathSync.native(process.cwd());
    findings.push(...missingHostEntries(rows, workingDirectory, detected));
    findings.push(...directoryPolicyFindings(rows, workingDirectory, nearest));
    findings.push(...missingProgramFindings(rows, [workingDirectory, ...configs.map(file => dirname(file))], hasHooks, gone));
    if (nearest) {
      const root = dirname(nearest);
      const observedFiles = new Set(observed);
      for (const row of rows) {
        if (!row.project || row.project.path !== root) continue;
        if (observedFiles.has(row.project.file)) byHistory.set(row.binding.history, row.project.file);
        else findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_PROJECT_POLICY_MISSING",
          message: `Recorded policy ${JSON.stringify(row.project.file)} for ${row.host} was absent from the project scan.`,
          fix: "Check the recorded file and its permissions before relying on this installation." });
      }
    }
    for (const config of configs) {
      if (!(observed.includes(config) && sibling(config)) && selectedUserPolicy(rows, config, nearest)) {
        // A policy directory is not an installation directory. Direct settings
        // and plugin checks above still report missing or unverifiable entries.
        userPolicies.add(config);
        findings.push(userPolicyFinding(rows, config, uid));
      } else {
        findings.push(...projectWarnings(rows, config, uid, nearest, checks));
      }
    }
    if (rows.some(row => row.host === "claude-code" && row.route !== "plugin")) {
      try {
        const script = bytes(join(directory, "claude-entry"), 65_536, uid, "entry");
        requireFact(privateChain(directory, uid) === chain && digest(script) === claudeEntrySha256);
      } catch (error) {
        if (error instanceof LauncherOwnerMismatch) {
          findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED",
            message: "The Claude Code hook launcher is owned by another user.",
            fix: "Ask an administrator to remove .irontrellis/guard/claude-entry from your home directory, then preview irontrellis-hook install claude-code with the intended scope." });
        } else {
          findings.push(warn("HOOKS_ACCOUNT_UNVERIFIED", "The Claude Code hook launcher could not be verified.",
            upgrade + " Preview irontrellis-hook install claude-code with the intended scope."));
        }
      }
    }
    if (rows.some(row => row.pluginPin !== null)) {
      try {
        const pin = digest(bytes(join(directory, "plugin-runtime"), 65536, uid));
        requireFact(privateChain(directory, uid) === chain && rows.every(row => row.pluginPin === null || row.pluginPin.sha256 === pin));
      } catch {
        findings.push(warn("HOOKS_PLUGIN_PIN_UNVERIFIED", "The installed plugin pin could not be verified.",
          upgrade + " Preview irontrellis-hook install claude-code --plugin with the intended scope."));
      }
    }
    if (!rows.length && hasHooks) {
      findings.push(warn("HOOKS_ACCOUNT_MISSING", "The account record contains no hook entries.",
        "If you removed the last entry, keep the empty record. Otherwise review the installation in your own terminal."));
    } else {
      findings.push({ area: "hooks", level: "OK", code: "HOOKS_ACCOUNT_SUMMARY",
        message: `Read ${rows.length} recorded hook entries. Host activation remains unchecked. ${upgrade}`, fix: null });
    }
  } catch {
    findings.push(warn("HOOKS_ACCOUNT_UNVERIFIED", "Cannot read the hook approvals or confirm the recorded error policies."));
  }
  return report;
}
