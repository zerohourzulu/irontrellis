/** Static account diagnostics. No Hooks dependency, host invocation,
 * execution of a configured program or authority to admit a call.
 * Policy comparisons identify histories and fields, never raw rules. */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, type BigIntStats } from "node:fs";
import { userInfo } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { parseStrictJson } from "@ramex-labs/irontrellis";
import { claudePluginReview, decidingUserPolicies, overlappingHookEntries, hookInitReceipt, pluginUnverified, projectPolicyReview, type PolicyBaseline, type PolicySource } from "@ramex-labs/irontrellis/internal-operator";
import type { Finding } from "./doctor.ts";
import { InputError } from "./args.ts";

export const accountPlatform = process.platform === "darwin" || process.platform === "linux";
const upgrade = "Upgrading means reinstalling.";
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

type Row = Readonly<{
  number: number; host: string; route: string; scope: string; failOpen: boolean;
  project: null | { path: string; identity: string; sha256: string };
  defaults: null | { path: string; sha256: string };
  binding: { history: string; historyId: string };
  pluginPin: Readonly<{ sha256: string }> | null;
  entriesDigest: string;
  settings: string | null;
  pluginConfig: string | null;
}>;

/** Project the fields used for warnings only. This is deliberately not
 * an installer or a substitute for the guard's authorization checks. */
export function accountReportRows(text: string, uid: number, home: string): Row[] {
  requireFact(Buffer.byteLength(text) <= limit);
  const tree: unknown = JSON.parse(text);
  record(tree);
  requireFact(JSON.stringify(tree) + "\n" === text && Object.keys(tree).join(" ") === "version uid home entries");
  requireFact(tree.version === "irontrellis-guard-account/1" && tree.uid === uid && tree.home === home);
  requireFact(Array.isArray(tree.entries));
  return tree.entries.map((item: unknown, index: number) => {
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
      requireFact(config.path === join(path, "irontrellis-hook.json") && typeof config.sha256 === "string" &&
        /^[0-9a-f]{64}$/.test(config.sha256));
      binding = { path, identity, sha256: config.sha256 };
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
    return { number: index + 1, host, route, scope, settings, failOpen: selectors.failOpen, project: binding,
      binding: { history, historyId }, defaults, pluginPin: pin === null ? null : { sha256: pin }, entriesDigest, pluginConfig };
  });
}

export function errorPolicyWarnings(rows: readonly Row[]): Finding[] {
  return rows.filter(row => row.failOpen).map(row => warn("HOOKS_FAIL_OPEN",
    `Account entry ${row.number} enables fail-open for ${row.host} (${row.route}, ${row.scope} scope). Eligible errors can defer to host permissions.`,
    row.route === "client" ? "Review the recorded client route before using the host." :
      `Use the same host, scope and exact recorded absolute path with ${row.route === "plugin" ? "--plugin " : ""}--no-fail-open --record-only. Review the preview before adding --write.`));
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

export function policyReviewFinding(project: PolicySource, baselines: readonly PolicyBaseline[], configDigest?: string): Finding {
  const review = projectPolicyReview(project, baselines);
  if (!review) return warn("HOOKS_PROJECT_ORIGIN_UNVERIFIED", "Project origin unverified. Policy comparison unavailable.");
  let verified = false;
  if (configDigest) {
    const receipt = hookInitReceipt(project.path, configDigest, review.history, review.historyId);
    try {
      verified = !!receipt && bytes(receipt.path, 1024, receipt.uid).equals(Buffer.from(receipt.text)) &&
        hookInitReceipt(project.path, configDigest, review.history, review.historyId)?.path === receipt.path;
    } catch { /* A missing or unreadable receipt conveys no origin evidence. */ }
  }
  const lines = [verified ? "This account's init receipt matches the project file." : "Project origin unverified.",
    `Project history ${JSON.stringify(review.history)}. History ID ${review.historyId ?? "unavailable"}.`];
  if (review.note) lines.push(review.note);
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
  const fix = "Review the file and each host's approvals. If no host needs the file, remove it to keep the approved account policy.";
  if (!verified) return warn("HOOKS_PROJECT_ORIGIN_UNVERIFIED", lines.join(" "), fix);
  if (review.comparisons.some(row => !row.available)) return warn("HOOKS_ACCOUNT_COMPARISON_UNVERIFIED", lines.join(" "), fix);
  return { area: "hooks", level: "OK", code: "HOOKS_INIT_RECEIPT_MATCH", message: lines.join(" "), fix: null };
}

/** The hook checks project bindings for its own host. A file below a
 * recorded project also needs its own binding before that host can use it.
 * Count host coverage by physical path only. The caller checks freshness. */
export function projectApprovalGaps(rows: readonly Row[], root: string): string[] {
  const ancestors = new Set<string>();
  for (let at = root; ; at = dirname(at)) {
    ancestors.add(at);
    if (dirname(at) === at) break;
  }
  const covered = new Set<string>(), applicable = new Set<string>();
  for (const row of rows) {
    if (!row.project || ancestors.has(row.project.path)) applicable.add(row.host);
    if (row.project?.path === root) covered.add(row.host);
  }
  return [...applicable].filter(host => !covered.has(host)).sort();
}

function projectWarnings(rows: readonly Row[], config: string, uid: number): Finding[] {
  const out: Finding[] = [];
  try {
    const root = realpathSync.native(dirname(config));
    const matches = rows.filter(row => row.project?.path === root);
    const projectFile = config === join(dirname(config), "irontrellis-hook.json");
    const gaps = projectFile ? projectApprovalGaps(rows, root) : [];
    if (gaps.length) {
      out.push(warn("HOOKS_CONFIG_UNBOUND",
        `The selected configuration has no matching project approval for ${gaps.join(", ")}.`,
        "Review approvals for each host before changing a shared file. A direct user installation cannot add a project policy for that host."));
    } else if (!projectFile || !matches.length) {
      out.push(warn("HOOKS_CONFIG_UNBOUND", "The selected configuration has no matching project approval."));
    }
    if (!projectFile) return out;
    const identity = id(lstatSync(root, { bigint: true }));
    const path = join(root, "irontrellis-hook.json");
    const data = bytes(path, 1_048_576);
    const selected = parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
    record(selected);
    const sha = digest(data);
    const approved = matches.length > 0 && matches.every(row => row.project?.identity === identity && row.project.sha256 === sha);
    const first = matches[0]?.binding;
    const same = approved && first && matches.every(row => row.binding.history === first.history && row.binding.historyId === first.historyId);
    const source = { path, document: selected, ...(same ? { binding: first } : {}) };
    out.push(policyReviewFinding(source, policyBaselines(rows, root, uid, selected.protocol), sha));
    if (!matches.length) return out;
    if (typeof selected.failOpen === "boolean" && matches.some(row => row.failOpen !== selected.failOpen))
      out.push(warn("HOOKS_PROJECT_FAIL_OPEN_DIFFERS", "The project failOpen setting differs from a recorded approval.",
        "The account record controls this choice. Review the selected entry in your own terminal."));
    if (approved) return out;
  } catch { /* No account or project data in the warning. */ }
  return [...out, warn("HOOKS_CONFIG_STALE", "The selected project or its approved configuration could not be verified.")];
}

export function hookAccountFindings(configs: readonly string[], hasHooks: boolean): Finding[] {
  if (!accountPlatform) return [];
  const findings: Finding[] = [];
  try {
    const { uid, homedir: home } = userInfo();
    requireFact(uid >= 0 && uid === process.getuid?.() && uid === process.geteuid?.() &&
      isAbsolute(home) && home !== dirname(home));
    const directory = join(home, ".irontrellis", "guard"), file = join(directory, "account.json");
    let present: boolean;
    try { present = !!lstatSync(file, { throwIfNoEntry: false }); }
    catch {
      return [{ area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED",
        message: "Cannot inspect the hook installation record. Check access to the account directory.", fix: next }];
    }
    if (!present) {
      findings.push(warn("HOOKS_ACCOUNT_MISSING", "No hook installation record was found for this account."));
      for (const config of configs) findings.push(...projectWarnings([], config, uid));
      return findings;
    }
    let chain: string, rows: Row[];
    try {
      chain = privateChain(directory, uid);
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes(file, limit, uid));
      rows = accountReportRows(text, uid, home);
      requireFact(privateChain(directory, uid) === chain);
    } catch {
      return [{ area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED",
        message: "The hook installation record is present but could not be verified.", fix: next }];
    }
    findings.push(...errorPolicyWarnings(rows));
    for (const row of overlappingHookEntries(rows)) {
      findings.push({ area: "hooks", level: "FAIL", code: "HOOKS_ENTRY_OVERLAP",
        message: `Account entry ${row.number} (${row.host}, ${row.route}, ${row.scope}) overlaps another installation. Session events lack a unique call ID.`,
        fix: "Review the account and host settings in your own terminal. Keep one installation for each host and project." });
    }
    findings.push(...directSettingsWarnings(rows));
    findings.push(...pluginWarnings(rows, configs));
    for (const config of configs) findings.push(...projectWarnings(rows, config, uid));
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
  return findings;
}
