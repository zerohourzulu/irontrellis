// TEST-SEAMS-01, the hooks package: the live test seams. Never published (`files` lists dist and bin only), and package.json
// "imports" maps `#test-seams` here only under `--conditions=irontrellis-test`. Same export names as src/seams-inert.ts, plus
// the test setter and a pure test receipt selector. One instance per process.
import fs from "node:fs";
import { channel } from "node:diagnostics_channel";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { ACCOUNT_ENTRY_TOKENS } from "../../bin/guard-events.mjs";
// MR-586 addendum 19 (S5). In-process product code runs outside the spawn guard (support/spawn-guard.mjs checks the starts of children,
// not this process). Every in-process use of the product under the test condition loads this module, and from here on it
// REFUSES (throws HomeGuardRefusal) when the product reads a state home, an account home or a config folder that is the real
// account home or inside it: HOME, USERPROFILE, IRONTRELLIS_HOME, IRONTRELLIS_HISTORY, CLAUDE_CONFIG_DIR, CODEX_HOME from
// process.env, os.homedir(), and the five path names ACCOUNT_PATH_NAMES also lists (HOOK_CONFIG, WITNESS_POLICY, PROJECT_DIR, PLUGIN_ROOT, PLUGIN_CACHE_DIR: the real home or its own folders only). The real home is os.userInfo().homedir, links resolved, letter case ignored. Not on the
// addendum 14 disposable account (the spawn guard's four conditions: Linux, ROUTE_LAUNCH_ROWS=disposable-account, a listed name,
// HOME and STEP1_REAL_INSTALL_HOME the same folder under /home/<name>) and not on Windows. It is in this file, not a module of
// its own, because the load-order pins (step1-pins AS-2, mr465) list every module the front loads. It exports nothing (the
// export names equal src/seams-inert.ts's); the functions are on process[Symbol.for("irontrellis.test.home-guard")] for its test.
import os from "node:os";
import { syncBuiltinESMExports } from "node:module";
import nodePath from "node:path";

// Only the package import condition selects this file. Require the checkout
// runner's existing context as well, before initializing any live export.
if (process.env.IRONTRELLIS_TEST_RUN !== "with-test-seams-v1") {
  throw new Error("Run checkout tests through scripts/with-test-seams.mjs.");
}

export const SEAMS_LIVE = true;

// Keep the binding in Core's checkout module so the owner lookup and
// the reader see the same home. Load it only for account fixtures.
const require = createRequire(import.meta.url);
function accountFixture() {
  if (import.meta.resolve("#test-seams") !== import.meta.url) throw new Error("Expected the checkout runner.");
  return require("@ramex-labs/irontrellis/test-seams");
}
let boundHome;
export function makeAccountHomeForChild(directory) {
  return accountFixture().makeAccountHomeForChild(directory);
}
export function createAccountHomeForTests(directory) {
  return bindAccountHomeForTests(directory, makeAccountHomeForChild(directory));
}
export function bindAccountHomeForTests(directory, home) {
  boundHome = accountFixture().bindAccountHomeForTests(directory, home);
  return boundHome;
}
export async function publishAccountForTests(project, host) {
  if (!boundHome || import.meta.resolve("#test-seams") !== import.meta.url) throw new Error("Bind the checkout account first.");
  const { publish } = await import("./account-home.mjs");
  return publish(boundHome, project, host);
}

// Redirect only the home. The real uid, file checks and policy checks remain.
export const ACCOUNT_START = Object.freeze({
  home() {
    if (!boundHome) throw new Error("No checkout account home is bound in this process.");
    return boundHome.home;
  },
  environment: Object.freeze({ PATH: "/usr/bin:/bin", LC_ALL: "C" }),
  words(args) {
    const plugin = args[0] === "plugin";
    if (args.length !== (plugin ? 3 : 2)) return args;
    const token = plugin ? ACCOUNT_ENTRY_TOKENS.plugin : ACCOUNT_ENTRY_TOKENS.project;
    return [...args, "--entry=" + token];
  },
});

/**
 * STEP-1 M7 and G7 (Astra 20261214T155335Z): the hook's own timing (src/seams-inert.ts HookTimingRecord). Off unless set: a
 * test sets `record` with setHookTimingForTests; a measurement sets IRONTRELLIS_TEST_HOOK_TIMING to a folder, and every hook
 * process then writes <folder>/hook-<pid>.json at exit: {pid, ppid, argv, timeOrigin, enabled: true, records, dropped}. At
 * most 5,000 records are kept; the rest are counted in dropped (a measurement treats any drop as incomplete).
 */
export const HOOK_TIMING = {};
export const setHookTimingForTests = (fn) => { if (fn === undefined) delete HOOK_TIMING.record; else HOOK_TIMING.record = fn; };
{
  const folder = process.env.IRONTRELLIS_TEST_HOOK_TIMING;
  if (folder !== undefined && folder !== "") {
    const records = [];
    let dropped = 0;
    HOOK_TIMING.record = (record) => { try { if (records.length < 5_000) records.push(record); else dropped += 1; } catch { /* never into the product */ } };
    process.on("exit", () => {
      try { fs.writeFileSync(resolve(folder, `hook-${process.pid}.json`), JSON.stringify({ pid: process.pid, ppid: process.ppid, argv: process.argv.slice(1), timeOrigin: performance.timeOrigin, enabled: true, records, dropped })); } catch { /* the folder is gone */ }
    });
  }
}

// MR-539 addendum 02. The agreement test counts exchanges on the daemon only.
// One event per request before responding. No input, identifier or path in a receipt.
// Neither production nor the front loads a new module for this observation.
{
  const folder = process.env.IRONTRELLIS_TEST_GUARD_COUNTS;
  if (folder && HOOK_TIMING.record === undefined) {
    let seen = 0;
    HOOK_TIMING.record = (r) => {
      if (r.kind !== "guard-outcome" || seen >= 20) return;
      const n = ++seen; // the twentieth receipt is already one too many
      try {
        fs.writeFileSync(resolve(folder, n + ".json"), JSON.stringify({ kind: r.outcome, reason: r.reason }),
          { flag: "wx", mode: 0o600 });
      } catch { /* a missing receipt must fail the count */ }
    };
  }
}

// Optional diagnostic for a separately identified worker. The ordinary timing collector takes precedence.
// Use a fresh private folder per trial. No arguments, paths, host session, generation, mark number or errors.
// Record in memory. At process exit, write once without replacing another receipt. Missing data is inconclusive.
{
  const folder = process.env.IRONTRELLIS_TEST_MARK_TIMING;
  if (folder && HOOK_TIMING.record === undefined) {
    const { pid, ppid } = process;
    const records = [];
    let dropped = 0;
    HOOK_TIMING.record = (r) => {
      if (r.kind !== "recording-mark") return;
      if (records.length >= 2) { dropped += 1; return; }
      const { kind, at, wall, outcome, elapsedMs } = r;
      records.push({ kind, at, wall, outcome, elapsedMs });
    };
    process.on("exit", () => {
      if (records.length === 0) return;
      try {
        fs.writeFileSync(resolve(folder, `mark-${pid}.json`),
          JSON.stringify({ pid, ppid, timeOrigin: performance.timeOrigin, records, dropped }), { flag: "wx", mode: 0o600 });
      } catch { /* an absent receipt is not an outcome */ }
    });
  }
}

// Keep the selector here so the front loads no additional test or assertion module.
export function sessionOutcome(frontPid, children) {
  const workers = [];
  for (const child of children) {
    const args = child.spawnargs;
    if (!Array.isArray(args) || args.at(-3) !== "claude-code" || args.at(-2) !== "SessionStart" ||
        !args.at(-1)?.startsWith(`--worker=${frontPid}.`)) continue;
    workers.push({ pid: child.pid, code: child.exitCode, signal: child.signalCode });
  }
  return { frontPid, workers };
}

// T29. Only the measured launcher's test build observes its own child results.
// Keep references until exit, when Node has populated the outcome. No listeners on the
// children, process control, message parsing, or changes to the ordinary timing recorder.
{
  const folder = process.env.IRONTRELLIS_TEST_SESSION_OUTCOME;
  if (folder && process.argv.length === 4 && process.argv[2] === "claude-code" && process.argv[3] === "SessionStart") {
    const children = [];
    channel("child_process").subscribe(({ process: child }) => { children.push(child); });
    process.once("exit", () => {
      try {
        const row = sessionOutcome(process.pid, children);
        fs.writeFileSync(resolve(folder, `outcome-${process.pid}.json`), JSON.stringify(row), { flag: "wx", mode: 0o600 });
      } catch { /* a missing receipt fails the observation in the test */ }
    });
  }
}

// ---- MR-586 addendum 19 (S5): the home guard (see the head of the import list) ----
const WATCHED_NAMES = Object.freeze(["HOME", "USERPROFILE", "IRONTRELLIS_HOME", "IRONTRELLIS_HISTORY", "CLAUDE_CONFIG_DIR", "CODEX_HOME"]);
// (MR-586 AC-09, F3) The path names the spawn guard also checks (ACCOUNT_PATH_NAMES): refused when the value is the real home itself or
// one of the real account's own folders. A checkout or a project inside the home is not refused (as in the spawn guard).
const WATCHED_PATH_NAMES = Object.freeze(["IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_WITNESS_POLICY", "CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR"]);
const ACCOUNT_FOLDERS = Object.freeze([".irontrellis", ".claude", ".codex", ".cursor", "IronTrellis-bureau-key"]); // as ACCOUNT_FOLDERS in spawn-guard.mjs
const DISPOSABLE_NAMES = Object.freeze(["itdisp", "ithooks", "ithooks2", "it-s36"]); // as DISPOSABLE_ACCOUNT_NAMES in spawn-guard.mjs
const physical = (p) => { try { return fs.realpathSync.native(p); } catch { return nodePath.resolve(p); } };
function deep(p) {
  let cur = nodePath.resolve(p); const rest = [];
  for (let turns = 0; turns < 64; turns += 1) {
    try { return nodePath.join(fs.realpathSync.native(cur), ...rest); } catch { /* not there yet, or a link that leads nowhere */ }
    let link; try { link = fs.lstatSync(cur).isSymbolicLink() ? fs.readlinkSync(cur) : undefined; } catch { link = undefined; }
    if (link !== undefined) { cur = nodePath.resolve(nodePath.dirname(cur), link); continue; }
    const up = nodePath.dirname(cur);
    if (up === cur) break;
    rest.unshift(nodePath.basename(cur)); cur = up;
  }
  return nodePath.resolve(p);
}
const spellings = (p) => [...new Set([nodePath.resolve(p), physical(p), deep(p)].map((q) => q.toLowerCase()))];
const within = (p, root) => p === root || p.startsWith(root.endsWith(nodePath.sep) ? root : root + nodePath.sep);

class HomeGuardRefusal extends Error {
  constructor(name, reason) {
    super("home guard (MR-586 addendum 19, S5): in-process product code read " + name + ": " + reason + ". Refused.");
    this.name = "HomeGuardRefusal"; this.code = "HOME_GUARD_REFUSED"; this.reason = reason;
  }
}
/** Same four conditions as the spawn guard's exception (addendum 14). */
function exempt(env = process.env, platform = process.platform, account = os.userInfo()) {
  if (platform === "win32") return true;
  if (platform !== "linux" || env.ROUTE_LAUNCH_ROWS !== "disposable-account") return false;
  if (typeof account.username !== "string" || !DISPOSABLE_NAMES.includes(account.username) || !Number.isSafeInteger(account.uid) || account.uid <= 0) return false;
  const own = "/home/" + account.username, home = env.HOME, stated = env.STEP1_REAL_INSTALL_HOME;
  if (typeof home !== "string" || typeof stated !== "string" || !home.startsWith("/") || !stated.startsWith("/")) return false;
  return within(physical(home), own) && within(physical(stated), own) && physical(home) === physical(stated);
}
/** Why this value of a watched name is the real home or inside it, or undefined. Relative values are read against the working folder. */
function realHomeRefusal(value, realHome) {
  if (typeof value !== "string" || value === "") return undefined;
  for (const real of spellings(realHome)) for (const p of spellings(nodePath.resolve(value))) {
    if (p === real) return "it is the REAL account home";
    if (within(p, real)) return "it is inside the REAL account home";
  }
  return undefined;
}
/** Why this value of a watched path name is the real home itself or one of the real account's own folders, or undefined. */
function accountFolderRefusal(value, realHome) {
  if (typeof value !== "string" || value === "") return undefined;
  for (const real of spellings(realHome)) for (const p of spellings(nodePath.resolve(value))) {
    if (p === real) return "it is the REAL account home";
    for (const folder of ACCOUNT_FOLDERS) if (within(p, nodePath.join(real, folder.toLowerCase()))) return "it is inside the REAL account's own folder " + folder;
  }
  return undefined;
}
/** A view of env that throws on a read of a watched name whose value is refused. Other names, writes and deletes pass through. */
function watchEnvironment(env, realHome, skip = () => false) {
  return new Proxy(env, { set(target, prop, value) { target[prop] = value; return true; }, get(target, prop, receiver) {
    const value = Reflect.get(target, prop, receiver);
    const watched = typeof prop === "string" && (WATCHED_NAMES.includes(prop) || WATCHED_PATH_NAMES.includes(prop));
    if (watched && !skip()) {
      const why = WATCHED_NAMES.includes(prop) ? realHomeRefusal(value, realHome) : accountFolderRefusal(value, realHome);
      if (why !== undefined) throw new HomeGuardRefusal(prop, why);
    }
    return value;
  } });
}
const HOME_GUARD = Symbol.for("irontrellis.test.home-guard");
/**
 * Idempotent. Wraps process.env and os.homedir() in this process. (MR-586 AC-09)
 * F1: the exemption is evaluated against the UNWRAPPED environment (raw), so no read of HOME recurses into the view it is deciding.
 * F2: the platform is captured ONCE here; a later assignment to process.platform does not switch the guard off.
 * F3: the five path names ACCOUNT_PATH_NAMES also lists are watched too. os.userInfo() is NOT wrapped: product code reads its homedir in more than
 * 300 passing rows (src/guard-account-reader.ts accountLocation computes a path from it, then the seam redirects the home), and a throw would turn them red.
 * host: the process-like object and the os-like module to wrap; the default is this process (a test passes stand-ins).
 */
function installHomeGuard(host = { proc: process, osModule: os }) {
  const { proc, osModule } = host;
  const platform = host.platform ?? proc.platform;
  if (proc[HOME_GUARD] !== undefined || platform === "win32") return;
  const raw = proc.env, homedir = osModule.homedir, userInfo = osModule.userInfo;
  const realHome = userInfo.call(osModule).homedir;
  const skip = () => exempt(raw, platform, userInfo.call(osModule));
  proc[HOME_GUARD] = Object.freeze({ rawEnvironment: () => raw, WATCHED_NAMES, WATCHED_PATH_NAMES, HomeGuardRefusal, exempt, realHomeRefusal, accountFolderRefusal, watchEnvironment, install: installHomeGuard });
  proc.env = watchEnvironment(raw, realHome, skip);
  osModule.homedir = function () {
    const home = homedir.call(osModule);
    const why = skip() ? undefined : realHomeRefusal(home, realHome);
    if (why !== undefined) throw new HomeGuardRefusal("os.homedir()", why);
    return home;
  };
  if (proc === process) syncBuiltinESMExports();
}
// (MR-586 AC-10) A test process whose HOME is the real home gets a scratch home BEFORE the guard wraps the environment, so every
// in-process use of the product (and every support module) starts with a home that is not the real one, and the guard refuses from
// then on. The conditions are those of the scratch swap in support/spawn-guard.mjs, which takes the same step when it loads first.
// The reads here are of the raw environment: the guard is not installed yet.
const SCRATCH_HOME_KEY = Symbol.for("irontrellis.test.scratch-home");
function giveScratchHome() {
  const platform = process.platform, env = process.env;
  if ((platform !== "linux" && platform !== "darwin") || process[HOME_GUARD] !== undefined) return;
  const account = os.userInfo();
  if (exempt(env, platform, account) || (env.STEP1_REAL_INSTALL_HOME ?? "") !== "") return;
  const home = env.HOME;
  if (typeof home === "string" && home !== "" && nodePath.isAbsolute(home) && realHomeRefusal(home, account.homedir) === undefined) return;
  const made = fs.mkdtempSync(nodePath.join(fs.realpathSync.native(os.tmpdir()), "it-scratch-home-")), owner = process.pid;
  env.HOME = made; env.USERPROFILE = made;
  Object.defineProperty(process, SCRATCH_HOME_KEY, { value: made, enumerable: false });
  process.on("exit", () => { if (process.pid === owner) { try { fs.rmSync(made, { recursive: true, force: true }); } catch { /* the temp-folder guard reports what is left */ } } });
}
giveScratchHome();
installHomeGuard();
