/** Local evidence for operators. Does not identify a running session or
 * authorize a host. Never execute a launcher or consult PATH. */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readSync, realpathSync, type BigIntStats } from "node:fs";
import { userInfo } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { parseStrictJson } from "./strict-json.ts";

type Source = Readonly<{ scope: "user" | "project" | "local" | "managed" | "cache"; path: string }>;
type Choice = Source & { enabled: boolean };
type Input = Source & { text: string | null | undefined };
const id = "irontrellis@irontrellis";
const record = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);
const projectSource = (s: Source) => s.scope === "project" || s.scope === "local";
export const pluginUnverified = "plugin enablement unverified for this host version";

// Version evidence is limited to the OS account's native installation
// link. Other layouts and multiple versions on disk are never guessed.
function nativeVersion(home: string) {
  try {
    const link = join(home, ".local/bin/claude");
    if (!lstatSync(link).isSymbolicLink()) return;
    const path = realpathSync.native(link), version = basename(path);
    if (dirname(path) === join(home, ".local/share/claude/versions") &&
        /^\d+\.\d+\.\d+$/.test(version) && lstatSync(path).isFile()) return version;
  } catch { /* Version unavailable. */ }
}

// undefined means no file, null means unreadable. Never follow a
// settings link or let one unavailable file mask another file's choice.
function sourceText(path: string) {
  try {
    const before = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!before) return undefined;
    const valid = (s: BigIntStats) => s.isFile() && s.ino > 0n && s.ino === before.ino &&
      s.dev === before.dev && s.size > 0n && s.size <= 4_194_304n && s.size === before.size &&
      s.ctimeNs === before.ctimeNs && s.mtimeNs === before.mtimeNs;
    if (!valid(before) || realpathSync.native(path) !== path) return null;
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      if (!valid(fstatSync(fd, { bigint: true }))) return null;
      const data = Buffer.alloc(Number(before.size) + 1);
      let used = 0;
      while (used < data.length) {
        const n = readSync(fd, data, used, data.length - used, null);
        if (!n) break;
        used += n;
      }
      if (used !== data.length - 1 || !valid(fstatSync(fd, { bigint: true })) ||
          !valid(lstatSync(path, { bigint: true })) || realpathSync.native(path) !== path) return null;
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data.subarray(0, used));
    } finally { closeSync(fd); }
  } catch { return null; }
}

// Managed settings are the base followed by visible JSON fragments.
// Include an unreadable marker if the list cannot be established.
function* managedFiles(system: string): Generator<Input> {
  const base = join(system, "managed-settings.json"), dir = join(system, "managed-settings.d");
  yield { scope: "managed", path: base, text: sourceText(base) };
  const names: string[] = [];
  let incomplete = false;
  try {
    const existing = lstatSync(dir, { throwIfNoEntry: false });
    if (!existing) return;
    if (existing.isDirectory() && realpathSync.native(dir) === dir) {
      const handle = opendirSync(dir);
      try {
        for (let count = 0; ; count++) {
          const entry = handle.readSync();
          if (!entry) break;
          if (count >= 256) { incomplete = true; break; }
          const name = entry.name;
          if (name.startsWith(".") || !name.endsWith(".json")) continue;
          if (!/^[a-z0-9_-]+\.json$/.test(name)) incomplete = true;
          names.push(name);
        }
      } finally { handle.closeSync(); }
    } else incomplete = true;
  } catch { incomplete = true; }
  for (const name of names.sort()) {
    const path = join(dir, name);
    yield { scope: "managed", path, text: sourceText(path) ?? null };
  }
  if (incomplete) yield { scope: "managed", path: dir, text: null };
}

function* layers(config: string, project: string | null, system: string, username: string): Generator<Input> {
  const source = (scope: Source["scope"], path: string) => ({ scope, path, text: sourceText(path) });
  yield source("user", join(config, "settings.json"));
  if (project !== null) {
    yield source("project", join(project, ".claude/settings.json"));
    yield source("local", join(project, ".claude/settings.local.json"));
  }
  yield* managedLayers(config, system, username);
}

function* managedLayers(config: string, system: string, username: string): Generator<Input> {
  yield* managedFiles(system);
  // A managed-preferences domain may be supplied outside the JSON
  // stack. Never execute a converter or assume a plist is JSON.
  if (process.platform === "darwin") {
    const root = "/Library/Managed Preferences";
    const folders = [root];
    if (/^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/.test(username)) folders.push(join(root, username));
    for (const folder of folders) {
      const path = join(folder, "com.anthropic.claudecode.plist");
      try { if (!lstatSync(path, { throwIfNoEntry: false })) continue; }
      catch { /* Cannot determine whether a profile applies. */ }
      yield { scope: "managed", path, text: null };
    }
  }
  const path = join(config, "remote-settings.json");
  yield { scope: "cache", path, text: sourceText(path) };
}

/** Low to high file precedence. A cached negative can warn against
 * enrollment, but a cached positive never overrides a file denial.
 * A missing cache gives no evidence about a server policy. */
export function claudePluginSelection(inputs: Iterable<Input>, version: string | undefined) {
  return selectSettings(inputs, version).plugin;
}

function selectSettings(inputs: Iterable<Input>, version: string | undefined) {
  let cachedHooksOff = false, managedUnknown = false;
  let choice: Choice | undefined, projectChoice: Choice | undefined;
  let marketplace: Source | undefined, hooksOff: Source | undefined, cachedOff: Source | undefined;
  let managedOnly: Source | undefined;
  let incomplete = false, cached = false;
  let ambiguous = false;
  const hash = createHash("sha256");
  for (const { scope, path, text } of inputs) {
    const source = { scope, path };
    hash.update(JSON.stringify([scope, path, text === undefined ? false : text]));
    if (text === undefined) continue;
    if (scope === "cache") cached = true;
    if (text === null) { managedUnknown = incomplete = true; continue; }
    let settings: unknown;
    try { settings = parseStrictJson(text); }
    catch { managedUnknown = incomplete = true; continue; }
    if (!record(settings)) { managedUnknown = incomplete = true; continue; }
    if (Object.hasOwn(settings, "enabledPlugins")) {
      const map = settings.enabledPlugins;
      if (!record(map)) incomplete = true;
      else for (const [name, value] of Object.entries(map)) {
        if (name.split("@")[0]?.toLowerCase() !== "irontrellis") continue;
        if (name !== id) { ambiguous = true; continue; }
        if (typeof value !== "boolean") { incomplete = true; continue; }
        if (scope === "cache") { if (!value) cachedOff = source; continue; }
        choice = { ...source, enabled: value };
        if (projectSource(source)) projectChoice = choice;
      }
    }
    if (Object.hasOwn(settings, "extraKnownMarketplaces")) {
      const map = settings.extraKnownMarketplaces;
      if (!record(map)) incomplete = true;
      else if (projectSource(source) && Object.keys(map).some(name => name.toLowerCase() === "irontrellis"))
        marketplace = source;
    }
    if (Object.hasOwn(settings, "disableAllHooks")) {
      if (typeof settings.disableAllHooks !== "boolean") managedUnknown = incomplete = true;
      else if (scope === "cache") {
        if (settings.disableAllHooks) { cachedOff = source; cachedHooksOff = true; }
      }
      else hooksOff = settings.disableAllHooks ? source : undefined;
    }
    // A readable managed-only rule excludes this plugin even when
    // enabledPlugins names it. Keep the existing limits on file evidence
    // (including for removal). A cache can only add a negative signal.
    if (Object.hasOwn(settings, "allowManagedHooksOnly")) {
      incomplete = true;
      const only = settings.allowManagedHooksOnly;
      if (scope === "managed" && typeof only === "boolean") managedOnly = only ? source : undefined;
      if (scope === "cache" && only === true) { cachedOff = source; cachedHooksOff = true; }
      if (typeof only !== "boolean") managedUnknown = true;
    }
    if (["strictKnownMarketplaces", "blockedMarketplaces",
      "managedSourcesBehavior", "policyHelper"].some(key => Object.hasOwn(settings, key))) incomplete = true;
  }
  const forced = choice?.scope === "managed" && choice.enabled;
  const disabled = managedOnly ?? (choice?.enabled === false ? choice :
    forced && hooksOff?.scope !== "managed" ? undefined : hooksOff);
  const warning = incomplete || cached || cachedOff || !version || !/^2\.1\.\d+$/.test(version) ? pluginUnverified : undefined;
  const digest = hash.digest("hex");
  const plugin = { version, choice, projectChoice, marketplace, disabled, cachedOff, ambiguous,
    localFilesComplete: !incomplete, warning, digest };
  // Direct hooks are independent of plugin enablement and marketplaces.
  const direct = { disabled: !!managedOnly || hooksOff?.scope === "managed" || cachedHooksOff,
    unverified: managedUnknown || cached, digest };
  return { plugin, direct };
}

function managedRoot() {
  return process.platform === "darwin" ? "/Library/Application Support/ClaudeCode" :
    process.platform === "linux" ? "/etc/claude-code" : undefined;
}

/** Direct enrollment reads only the managed layers and their local cache.
 * The installer checks user and project settings separately. */
export function claudeManagedHookReview(config: string) {
  const system = managedRoot();
  if (!system || !isAbsolute(config) || resolve(config) !== config) return;
  const { uid, username } = userInfo();
  if (uid < 0 || uid !== process.getuid?.() || uid !== process.geteuid?.()) return;
  return selectSettings(managedLayers(config, system, username), undefined).direct;
}

export function claudePluginReview(config: string, project: string | null) {
  const system = managedRoot();
  if (!system || !isAbsolute(config) || resolve(config) !== config ||
      (project !== null && (!isAbsolute(project) || resolve(project) !== project))) return;
  const { homedir: home, uid, username } = userInfo();
  if (uid < 0 || uid !== process.getuid?.() || uid !== process.geteuid?.() || !isAbsolute(home)) return;
  return claudePluginSelection(layers(config, project, system, username), nativeVersion(home));
}
