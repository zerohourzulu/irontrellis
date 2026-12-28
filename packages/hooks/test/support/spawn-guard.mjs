// TEST ONLY (MR-586 addendum 11, Coordinator ruling 20 Dec 2026, PRIVACY). The one place a Hooks test starts a process.
// Since 1.0.0-rc.4 a hook process on Linux or macOS asks the account reader for the OS account's own guard folder
// (<passwd home>/.irontrellis/guard) unless it runs under the test condition, where the live seam alone gives the home. Twice on
// 20 Dec 2026 a test run started the real launcher without the condition, and the launcher consulted the real account. So no
// test file and no support module imports node:child_process: each imports the same names from here, and every start is
// checked first. A start is REFUSED (SpawnGuardRefusal thrown, nothing started) unless
//   (a) the child gets the test condition: --conditions=irontrellis-test in its NODE_OPTIONS (or, for a node command, among
//       node's own options) AND the runner's marker IRONTRELLIS_TEST_RUN=with-test-seams-v1; and
//   (b) the child gets a scratch account home: HOME, and the home a binding preload names (support/step1-account-preload.mjs
//       ?home=), at least one of them set, and none of them the real account home (os.userInfo().homedir, also resolved
//       through links) or a folder inside it; and
//   (c) the start is not one that drops its environment (launch.sh, an installed entry: "env -i"): such a child can never
//       carry the test condition, whatever this process gives it; and
//   (d) (MR-586 addendum 16 (f)) no variable the product reads as a state home, a history, a policy or a host's settings folder
//       (ACCOUNT_PATH_NAMES) names the real account home itself or one of the real account's own folders (ACCOUNT_FOLDERS:
//       ~/.irontrellis, ~/.claude, ~/.codex, ~/.cursor, ~/IronTrellis-bureau-key). A scratch HOME does not excuse it.
//   (e) (MR-586 addendum 18, S2) the command line does not itself clear, unset or set what (a), (b) and (d) check: "env" with any
//       option (-i, -, -u NAME, --ignore-environment, -S ..., also behind nice or another wrapper, also inside a command
//       string), an assignment to or an unset of NODE_OPTIONS, HOME, the runner's marker or one of ACCOUNT_PATH_NAMES in a word or
//       a command string (sh -c "HOME=... node ..."). execArgv counts as the place of the flag for fork alone; and
//   (f) (addendum 18, S3) every path is compared after its links are resolved, a path that does not exist yet through its
//       deepest existing ancestor (deepPhysical), letter case ignored: a link to the real home with a new folder behind it is the
//       real home; and
//   (g) (addendum 18, S4) rule (d) also holds for CLAUDE_PLUGIN_ROOT, CLAUDE_CODE_PLUGIN_CACHE_DIR and CLAUDE_PROJECT_DIR, for
//       the child's working folder and for a --dir argument; and
//   (h) (addendum 19) the plugin launcher is recognised by what it is, not by its name: a word of the command line (or a word
//       inside a command string) that is an existing file with the launcher's real path, its device and inode (a link, a hard
//       link), its content (sha256) or its two distinctive lines (an edited copy) is the launcher, whatever its name. It is
//       refused as launch.sh is: "plain" may not name it, a checked start counts it as dropping its environment.
// In-process product code is checked apart from this file (the home guard in support/seams-live.mjs).
// This holds for EVERY command, a tool as much as the launcher: the guard does not try to tell which program ends up running a
// hook. A tool that is given a bare environment on purpose (a compiler, mkfifo, a C reference program) is started through
// "plain", which starts anything EXCEPT a command line that names a hook entry (PLAIN_REFUSES) and (addendum 18, S1) EXCEPT
// Node on a file of this package, Node with an option or inline code, and anything from inside the package's dist, src or bin:
// product modules would load there without the test condition and name the real account. Such a start goes through the
// checked names, or the row is a named skip off the disposable account.
// The ONE exception (MR-586 addendum 14), explicit: a disposable Linux account, where the real install is the thing under test.
// ALL of: Linux; ROUTE_LAUNCH_ROWS=disposable-account; the OS account's name on DISPOSABLE_ACCOUNT_NAMES (accounts a harness run
// script creates; never a person's); HOME and STEP1_REAL_INSTALL_HOME both resolving under /home/<that name>, to the same folder.
// Never macOS, never root. There every start goes through unchecked, and withTestCondition leaves an environment as it is.
// Windows: the account reader does not exist there (src/argv.ts accountPlatform), so the wrappers pass through unchanged.
// On load, in a process whose own HOME is unset, the real home or inside it, HOME and USERPROFILE are set to a fresh folder
// under the temporary directory (removed when the process ends), so that a child that inherits this process's environment
// has a scratch home. A test that names the real home itself is still refused. Not with STEP1_REAL_INSTALL_HOME set: that run
// states that the account is disposable, its own rule needs HOME to be the account's home (realInstallRefusals), and a start is
// then refused by name until ROUTE_LAUNCH_ROWS=disposable-account completes the selection.
import "../../../../scripts/test-runner-only.mjs"; import cp from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const TEST_CONDITION = "--conditions=irontrellis-test";
export const TEST_RUN_MARK = "with-test-seams-v1";
export const DISPOSABLE_SELECTION = 'ROUTE_LAUNCH_ROWS=disposable-account STEP1_REAL_INSTALL_HOME="$HOME"';
/** A command line that names a hook entry: what "plain" refuses, and what marks a start that drops its environment. */
export const PLAIN_REFUSES = /irontrellis-hook(?:-client|-c-v2)?\.mjs|irontrellis-hook(?![\w.-])|hook-launch\.mjs|launch\.sh|[\\/]hooks[\\/](?:bin|dist|src)[\\/]|(?:^|[\s\/])env\s+-/;
const DROPS_ENVIRONMENT = /(?:^|[\\/\s"'])launch\.sh(?:["'\s]|$)|(?:^|[\s\/])env\s+-i(?:\s|$)/;
const LAUNCHER_REASON = "it starts its child in a clean environment (launch.sh, or an installed entry's env -i), which cannot carry the test condition; it runs only on a disposable Linux account (" + DISPOSABLE_SELECTION + ")";
const ACCOUNT_PLATFORM = (platform) => platform === "linux" || platform === "darwin";

export class SpawnGuardRefusal extends Error {
  constructor(what, reason) {
    super("spawn guard (MR-586 addendum 11): refused to start " + what + ": " + reason + ". Nothing was started.");
    this.name = "SpawnGuardRefusal"; this.code = "SPAWN_GUARD_REFUSED"; this.reason = reason;
  }
}

/** The account names a harness run script may create as disposable (MR-586 addendum 14). Never a person's account. */
export const DISPOSABLE_ACCOUNT_NAMES = Object.freeze(["itdisp", "ithooks", "ithooks2", "it-s36"]);
const physical = (p) => { try { return fs.realpathSync.native(p); } catch { return path.resolve(p); } };
/**
 * (S3) The path with its links resolved, also when its tail does not exist yet: the deepest existing ancestor is resolved (a
 * link that leads nowhere is followed by its own text) and the rest appended. "physical" alone falls back to the path as
 * written when it does not exist, which let <a link to the real home>/new-folder through.
 */
export function deepPhysical(p) {
  let cur = path.resolve(p); const rest = [];
  for (let turns = 0; turns < 64; turns += 1) {
    try { return path.join(fs.realpathSync.native(cur), ...rest); } catch { /* not there, or a link that leads nowhere */ }
    let link; try { link = fs.lstatSync(cur).isSymbolicLink() ? fs.readlinkSync(cur) : undefined; } catch { link = undefined; }
    if (link !== undefined) { cur = path.resolve(path.dirname(cur), link); continue; }
    const up = path.dirname(cur);
    if (up === cur) break;
    rest.unshift(path.basename(cur)); cur = up;
  }
  return path.resolve(p);
}
/** Every spelling a path is compared in: as written, resolved when it exists, resolved through its deepest existing ancestor; letter case ignored. */
const spellings = (p) => [...new Set([path.resolve(p), physical(p), deepPhysical(p)].map((q) => q.toLowerCase()))];
const within = (p, root) => p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
/**
 * True only for the ONE exception (MR-586 addendum 14), ALL of: (1) the platform is Linux; (2) ROUTE_LAUNCH_ROWS is
 * "disposable-account"; (3) the OS account's name is on DISPOSABLE_ACCOUNT_NAMES; (4) HOME and STEP1_REAL_INSTALL_HOME both
 * resolve to /home/<that name> or under it, and to the same folder. Never root. Never macOS, whatever is set.
 */
export function disposableAccount(env = process.env, platform = process.platform, account = os.userInfo()) {
  if (platform !== "linux" || env.ROUTE_LAUNCH_ROWS !== "disposable-account") return false;
  if (typeof account.username !== "string" || !DISPOSABLE_ACCOUNT_NAMES.includes(account.username)) return false;
  if (!Number.isSafeInteger(account.uid) || account.uid <= 0) return false;
  const own = "/home/" + account.username, home = env.HOME, stated = env.STEP1_REAL_INSTALL_HOME;
  if (typeof home !== "string" || typeof stated !== "string" || !home.startsWith("/") || !stated.startsWith("/")) return false;
  return within(physical(home), own) && within(physical(stated), own) && physical(home) === physical(stated);
}

/** Why this home may not be a child's account home, or undefined: unset, not absolute, the real account home, or inside it. */
export function homeRefusal(home, realHome = os.userInfo().homedir) {
  if (typeof home !== "string" || home === "") return "no scratch account home is set for the child (HOME is unset or empty)";
  if (!path.isAbsolute(home)) return "the child's account home (" + home + ") is not an absolute path";
  for (const real of spellings(realHome)) for (const h of spellings(home)) {
    if (h === real) return "the child's account home is the REAL account home";
    if (within(h, real)) return "the child's account home is inside the REAL account home";
  }
  return undefined;
}

/** The real account's own folders, by name under its home: never a child's state home, history, policy or host settings. */
export const ACCOUNT_FOLDERS = Object.freeze([".irontrellis", ".claude", ".codex", ".cursor", "IronTrellis-bureau-key"]);
/** The variables the product reads as a path of the account (src/guard-account.ts CAPTURE_NAMES, src/guard-limits.ts CLIENT_ENV, src/state-paths.ts), and USERPROFILE. HOME has the stricter rule of homeRefusal. */
export const ACCOUNT_PATH_NAMES = Object.freeze(["USERPROFILE", "IRONTRELLIS_HOME", "IRONTRELLIS_HISTORY", "IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_WITNESS_POLICY", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PROJECT_DIR"]);
/** (S2) The names a command line may not clear, unset or set for its child: what rules (a), (b) and (d) read. */
export const GUARDED_NAMES = Object.freeze(["NODE_OPTIONS", "HOME", "IRONTRELLIS_TEST_RUN", ...ACCOUNT_PATH_NAMES]);
/**
 * Why this value of one of ACCOUNT_PATH_NAMES may not reach a child, or undefined: it is the real account home itself, or one of
 * the real account's own folders, or inside one (either spelling of each, letter case ignored). A path elsewhere inside the home
 * (a checkout under it, as on a CI runner) is not refused here.
 */
export function accountPathRefusal(name, value, realHome = os.userInfo().homedir, cwd = process.cwd()) {
  if (typeof value !== "string" || value === "") return undefined;
  for (const real of spellings(realHome)) for (const p of spellings(path.resolve(cwd, value))) {
    if (p === real) return "the child's " + name + " is the REAL account home";
    for (const folder of ACCOUNT_FOLDERS) if (within(p, path.join(real, folder.toLowerCase()))) return "the child's " + name + " names the REAL account's " + folder + " folder";
  }
  return undefined;
}

/** (h) The plugin launcher, by content or resolved real path. Its two distinctive lines let an edited copy be recognised too. */
const LAUNCHER_FILE = fileURLToPath(new URL("../../../../plugins/irontrellis/scripts/launch.sh", import.meta.url));
const LAUNCHER_LINES = Object.freeze(["registration_required() {", "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c"]);
let launcherIdentity;
function theLauncher() {
  if (launcherIdentity !== undefined) return launcherIdentity;
  launcherIdentity = { real: undefined, dev: undefined, ino: undefined, sha: undefined };
  try {
    const st = fs.statSync(LAUNCHER_FILE);
    launcherIdentity = { real: fs.realpathSync.native(LAUNCHER_FILE), dev: st.dev, ino: st.ino, sha: createHash("sha256").update(fs.readFileSync(LAUNCHER_FILE)).digest("hex") };
  } catch { /* a tree without the plugin: content alone */ }
  return launcherIdentity;
}
/** The largest file compared with the launcher by content, and the longest command word searched for it. A word or text file beyond either is refused, not skipped (MR-586 AC-09, F6). */
export const LAUNCHER_MAX_BYTES = 1 << 20, COMMAND_WORD_MAX = 8192;
/**
 * True when the file at this path is the plugin launcher: the same file (path, link or hard link), the same bytes, or a file with its
 * two distinctive lines. The path and device/inode tests come first and need no size limit; the content tests read at most
 * LAUNCHER_MAX_BYTES. "me" is the launcher's identity (a test passes its own to pin one branch alone).
 */
export function isLauncherFile(file, me = theLauncher()) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return false;
    if ((me.ino !== undefined && st.ino === me.ino && st.dev === me.dev) || (me.real !== undefined && fs.realpathSync.native(file) === me.real)) return true;
    if (st.size > LAUNCHER_MAX_BYTES) return false;
    const bytes = fs.readFileSync(file);
    if (me.sha !== undefined && createHash("sha256").update(bytes).digest("hex") === me.sha) return true;
    const text = bytes.toString("latin1");
    return LAUNCHER_LINES.every((line) => text.includes(line));
  } catch { return false; }
}
/** The name of the real account's own folder (ACCOUNT_FOLDERS) this path is inside, or undefined. (MR-586 AC-09, F7) */
export function accountFolderOf(file, realHome = os.userInfo().homedir) {
  for (const real of spellings(realHome)) for (const p of spellings(file)) for (const folder of ACCOUNT_FOLDERS) if (within(p, path.join(real, folder.toLowerCase()))) return folder;
  return undefined;
}
/** True for a file of more than LAUNCHER_MAX_BYTES that is text (no NUL byte in its first 8 KiB): a script too large to compare, not a program. */
function oversizeText(file, size) {
  if (size <= LAUNCHER_MAX_BYTES) return false;
  let fd; try { fd = fs.openSync(file, "r"); const buf = Buffer.alloc(8192); const n = fs.readSync(fd, buf, 0, buf.length, 0); return !buf.subarray(0, n).includes(0); } catch { return true; } finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* nothing to close */ } } }
}
/**
 * (h) What the words of a command line say about the plugin launcher, or undefined when nothing is found. Each word, and each piece of a
 * word split at white space, quotes and shell punctuation (a command string), that is an existing file is looked at, in this order, with
 * no read before the order is done (MR-586 AC-09, F7):
 *   1. a word longer than COMMAND_WORD_MAX: { why } (it is not searched, so it is refused: F6);
 *   2. a file inside one of the real account's own folders: { why } (it is not read at all: F7);
 *   3. the launcher itself, by path, inode, bytes or its two distinctive lines: { token, launcher: true };
 *   4. a text file over LAUNCHER_MAX_BYTES: { why } (it cannot be compared, so it is refused: F6).
 * The caller runs every account-path and real-home rule BEFORE this, so a start that names the real home is refused without a file read.
 */
export function launcherCheck(words, cwd = process.cwd(), realHome = os.userInfo().homedir) {
  for (const w of words) {
    if (typeof w !== "string" || w === "") continue;
    if (w.length > COMMAND_WORD_MAX) return { why: "has a command word of " + w.length + " characters (more than " + COMMAND_WORD_MAX + "), which is not searched for the plugin launcher" };
    for (const token of new Set([w, ...(/[\s"'\x60;&|()<>=]/.test(w) ? w.split(/[\s"'\x60;&|()<>=]+/) : [])])) {
      if (token === "" || token.length >= 4096) continue;
      const file = path.resolve(cwd, token);
      let st; try { st = fs.statSync(file); } catch { continue; }
      if (!st.isFile()) continue;
      const folder = accountFolderOf(file, realHome);
      if (folder !== undefined) return { token, why: "names a file inside the REAL account's own " + folder + " folder (" + token.slice(0, 80) + "), which the guard does not read" };
      if (isLauncherFile(file)) return { token, launcher: true };
      if (oversizeText(file, st.size)) return { token, why: "names a text file of " + st.size + " bytes (more than " + LAUNCHER_MAX_BYTES + "), too large to compare with the plugin launcher (" + token.slice(0, 80) + ")" };
    }
  }
  return undefined;
}

const isEnvCommand = (word) => /^env(?:\.exe)?$/i.test(path.basename(word));
const NAMES = GUARDED_NAMES.join("|");
const ENV_WITH_OPTION = /(?:^|[\s;&|(){}'"\/\x60])env\s+-/;
const SETS_A_NAME = new RegExp("(?:^|[\\s;&|(){}'\"\\x60])(?:(?:export|readonly|declare|typeset|local)\\s+(?:-\\w+\\s+)*)?(" + NAMES + ")\\+?=");
const UNSETS_A_NAME = new RegExp("(?:^|[\\s;&|(){}'\"\\x60])(?:unset|export\\s+-n)\\s[^;&|\\n]*?\\b(" + NAMES + ")\\b");
/**
 * (S2) Why this command line may not be started, or undefined: it clears, unsets or sets for its child what the guard checks in
 * the environment it was given. Words: [command, ...args]. "env" anywhere among them (behind nice, time, a shell) with ANY
 * option; "env NAME=value" for a guarded name; and, in any word (a command string of sh -c most of all), "env -...", an
 * assignment to a guarded name, or an unset of one.
 */
export function environmentChangeRefusal(words) {
  for (let i = 0; i < words.length; i += 1) {
    if (isEnvCommand(words[i])) {
      for (let j = i + 1; j < words.length; j += 1) {
        if (words[j].startsWith("-")) return "its command line runs env with an option (" + words[j].slice(0, 40) + "), which can clear, unset or set what the guard checked";
        const set = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(words[j]);
        if (set === null) break;
        if (GUARDED_NAMES.includes(set[1])) return "its command line sets " + set[1] + " for the child (env " + set[1] + "=...), past what the guard checked";
      }
    }
    if (ENV_WITH_OPTION.test(words[i])) return "its command line runs env with an option, which can clear, unset or set what the guard checked";
    const unset = UNSETS_A_NAME.exec(words[i]);
    if (unset !== null) return "its command line unsets " + unset[1] + " for the child, past what the guard checked";
    const set = SETS_A_NAME.exec(words[i]);
    if (set !== null) return "its command line sets " + set[1] + " for the child, past what the guard checked";
  }
  return undefined;
}
/** (S4) The values of --dir among the words: "--dir X", "--dir=X", and either form inside a command string. */
function dirArguments(words) {
  const out = [];
  for (let i = 0; i < words.length; i += 1) {
    if (words[i] === "--dir" && i + 1 < words.length) out.push(words[i + 1]);
    else if (words[i].startsWith("--dir=")) out.push(words[i].slice("--dir=".length));
    else if (/\s/.test(words[i])) for (const m of words[i].matchAll(/(?:^|\s)--dir(?:=|\s+)(?:"([^"]*)"|'([^']*)'|(\S+))/g)) out.push(m[1] ?? m[2] ?? m[3]);
  }
  return out.filter((v) => v !== "");
}

/** This package (packages/hooks) and, in it, where product modules are: what "plain" may not run Node on or start from. */
const PACKAGE_ROOT = fileURLToPath(new URL("../../", import.meta.url));
const PRODUCT_FOLDERS = Object.freeze(["dist", "src", "bin"]);
const inPackage = (p) => spellings(PACKAGE_ROOT).some((root) => spellings(p).some((q) => within(q, root)));
const inProduct = (p) => spellings(PACKAGE_ROOT).some((root) => spellings(p).some((q) => PRODUCT_FOLDERS.some((f) => within(q, path.join(root, f)))));
const isNodeWord = (word) => word === process.execPath || /^node(?:js)?(?:\.exe)?$/i.test(path.basename(word));
/**
 * (S1) Why a plain (tool) start is refused beyond PLAIN_REFUSES, or undefined. Node anywhere on the command line (the command,
 * or a word a wrapper or a C program is given to start) is let through only as "node <a script outside this package>": never
 * with an option or inline code (-e, --input-type, --import: any program could follow), never with no script, never on a file
 * of this package (a support script imports dist/ without the test condition). No start from inside dist, src or bin, and no
 * command string that names node.
 */
function plainNodeRefusal(words, cwd) {
  if (inProduct(cwd)) return "a plain (tool) start may not run from inside the package's dist, src or bin (" + cwd + ")";
  for (let i = 0; i < words.length; i += 1) {
    if (i > 0 && /\s/.test(words[i]) && /(?:^|[\s;&|(){}'"\/\x60])node(?:js)?(?:\.exe)?(?:[\s'"]|$)/.test(words[i])) return "a plain (tool) start may not carry a command string that runs Node (" + words[i].slice(0, 80) + ")";
    if (!isNodeWord(words[i])) continue;
    const script = words[i + 1];
    if (script === undefined) return "a plain (tool) start may not run Node with no script";
    if (script.startsWith("-")) return "a plain (tool) start may not give Node an option or inline code (" + script.slice(0, 40) + "): unseamed product modules could load";
    if (inPackage(path.resolve(cwd, script))) return "a plain (tool) start may not run Node on a file of this package (" + script.slice(0, 120) + "): product modules would load without the test condition";
  }
  return undefined;
}

const text = (v) => (typeof v === "string" ? v : v instanceof URL ? v.href : String(v));
/** (command, args?, options?) as child_process reads them. */
function read(command, args, options) {
  if (!Array.isArray(args)) { if (args !== null && typeof args === "object") options = args; args = []; }
  return { command: text(command), args: args.map(text), options: options !== null && typeof options === "object" ? options : {} };
}
const isNode = (command) => command === process.execPath || /^node(?:\.exe)?$/i.test(path.basename(command));
function nodeOptions(args) { const out = []; for (const a of args) { if (!a.startsWith("-")) break; out.push(a); } return out; }
const boundHome = (options) => { const m = /step1-account-preload\.mjs\?home=(\S+)/.exec(options); if (m === null) return undefined; try { return decodeURIComponent(m[1]); } catch { return m[1]; } };

/**
 * Why this start is refused, or undefined when it may go ahead. context: { platform, own (this process's environment, for the
 * disposable selection), account, plain, how (the name of the way of starting: execArgv counts for "fork" alone) }. Pure:
 * nothing is started. Every account-path and real-home rule runs first and reads nothing but the paths' own links; only then is a file a
 * word names looked at (rule (h)), and never a file inside the real account's own folders (MR-586 AC-09, F7).
 */
export function spawnRefusal(command, args, options, context = {}) {
  const { platform = process.platform, own = process.env, account = os.userInfo(), plain = false, how } = context;
  if (!ACCOUNT_PLATFORM(platform)) return undefined;
  if (disposableAccount(own, platform, account)) return undefined;
  const c = read(command, args, options), words = [c.command, ...c.args];
  const cwd = typeof c.options.cwd === "string" ? c.options.cwd : c.options.cwd instanceof URL ? fileURLToPath(c.options.cwd) : process.cwd();
  if (plain) {
    if (words.some((w) => PLAIN_REFUSES.test(w))) return "a plain (tool) start may not name a hook entry (" + words.find((w) => PLAIN_REFUSES.test(w)).slice(0, 120) + ")";
    const found = launcherCheck(words, cwd, account.homedir);
    if (found !== undefined) return found.launcher ? "a plain (tool) start may not name the plugin launcher, by its content or real path (" + found.token.slice(0, 120) + ")" : "a plain (tool) start " + found.why;
    return plainNodeRefusal(words, cwd);
  }
  if (words.some((w) => DROPS_ENVIRONMENT.test(w)) || (path.basename(c.command) === "env" && c.args.includes("-i")))
    return LAUNCHER_REASON;
  const changed = environmentChangeRefusal(words);
  if (changed !== undefined) return changed;
  const env = c.options.env ?? own, nodeWide = text(env.NODE_OPTIONS ?? "");
  // execArgv is read by fork alone (child_process passes it to no other start): elsewhere it is not the child's flag (S2).
  const flagged = nodeWide.split(/\s+/).includes(TEST_CONDITION) || (isNode(c.command) && nodeOptions(c.args).includes(TEST_CONDITION)) || (how === "fork" && Array.isArray(c.options.execArgv) && nodeOptions(c.options.execArgv.map(text)).includes(TEST_CONDITION));
  if (!flagged) return "the child would start without the test condition (" + TEST_CONDITION + ")";
  if (env.IRONTRELLIS_TEST_RUN !== TEST_RUN_MARK) return "the child would start without the runner's marker (IRONTRELLIS_TEST_RUN=" + TEST_RUN_MARK + ")";
  const homes = [env.HOME, boundHome(nodeWide)].filter((h) => h !== undefined && h !== "");
  if (homes.length === 0) return homeRefusal(undefined, account.homedir);
  for (const home of homes) { const why = homeRefusal(home, account.homedir); if (why !== undefined) return why; }
  for (const name of ACCOUNT_PATH_NAMES) { const why = accountPathRefusal(name, env[name], account.homedir, cwd); if (why !== undefined) return why; }
  // (S4) The child's working folder and a --dir argument are paths the product reads as much as a variable.
  const where = accountPathRefusal("working folder", cwd, account.homedir, cwd);
  if (where !== undefined) return where;
  for (const dir of dirArguments(words)) { const why = accountPathRefusal("--dir argument", dir, account.homedir, cwd); if (why !== undefined) return why; }
  // (h) Last, after every account-path and real-home rule: only now is a file named by a word looked at (MR-586 AC-09, F7).
  const found = launcherCheck(words, cwd, account.homedir);
  if (found !== undefined) return found.launcher ? LAUNCHER_REASON : "it " + found.why;
  return undefined;
}

function check(how, plain, a) {
  const why = spawnRefusal(a[0], a[1], a[2], { plain, how });
  if (why === undefined) return;
  const c = read(a[0], a[1], a[2]), what = how + " " + [path.basename(c.command), ...c.args.slice(0, 4).map((w) => (w.length > 80 ? w.slice(0, 77) + "..." : w))].join(" ");
  const log = process.env.IRONTRELLIS_TEST_SPAWN_GUARD_LOG;
  if (log !== undefined && log !== "") { try { fs.appendFileSync(log, JSON.stringify({ at: new Date().toISOString(), pid: process.pid, script: process.argv[1], what, why }) + "\n"); } catch { /* the refusal itself is the record */ } }
  throw new SpawnGuardRefusal(what, why);
}
const guarded = (name, plain) => function (...a) { check(name, plain, a); return cp[name](...a); };

export const spawn = guarded("spawn", false);
export const spawnSync = guarded("spawnSync", false);
export const execFile = guarded("execFile", false);
export const execFileSync = guarded("execFileSync", false);
export const fork = guarded("fork", false);
/** For a TOOL that is not a hook and does not start one (see the head of this file): any environment, but never a hook entry. */
export const plain = Object.freeze({ spawn: guarded("spawn", true), spawnSync: guarded("spawnSync", true), execFile: guarded("execFile", true), execFileSync: guarded("execFileSync", true) });

/**
 * A hand-made child environment with the test condition added, as scripts/with-test-seams.mjs gives it: the flag in NODE_OPTIONS
 * and the runner's marker, the marker only as THIS process has it (outside the checkout runner the child gets none, and the
 * start is refused). For a test that builds its children's environment from nothing (a scratch HOME, a state home, PATH).
 * On the disposable account the environment is returned unchanged.
 */
export function withTestCondition(env) {
  if (disposableAccount()) return env; // there the real, unseamed product is the thing under test
  const options = text(env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== ""), out = { ...env, NODE_OPTIONS: (options.includes(TEST_CONDITION) ? options : [...options, TEST_CONDITION]).join(" ") };
  if (process.env.IRONTRELLIS_TEST_RUN === undefined) delete out.IRONTRELLIS_TEST_RUN; else out.IRONTRELLIS_TEST_RUN = process.env.IRONTRELLIS_TEST_RUN;
  return out;
}

/** The skip of a row whose whole point is a start WITHOUT the test condition (an installed entry form, the unseamed launcher). */
export const UNSEAMED_START_SKIP = !ACCOUNT_PLATFORM(process.platform) || disposableAccount() ? false
  : "starts the launcher or an installed entry without the test condition, which the spawn guard refuses (MR-586 addendum 11): it runs only on a disposable Linux account, selected by " + DISPOSABLE_SELECTION + ". Skipped, not passed";

/** The scratch home this process gave itself on load, or undefined (its HOME was a scratch folder already, or the exception applies). */
export let SCRATCH_HOME = process[Symbol.for("irontrellis.test.scratch-home")];
// (MR-586 AC-10) This module's own reads are of the RAW environment: the home guard (support/seams-live.mjs) wraps process.env and refuses a
// read of HOME while it is the real home, which is what this step is about to replace. The guard hands the raw object out; with no guard the plain one.
const RAW_ENV = process[Symbol.for("irontrellis.test.home-guard")]?.rawEnvironment?.() ?? process.env;
if (ACCOUNT_PLATFORM(process.platform) && !disposableAccount(RAW_ENV) && (RAW_ENV.STEP1_REAL_INSTALL_HOME ?? "") === "" && homeRefusal(RAW_ENV.HOME) !== undefined) {
  const made = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), "it-scratch-home-")), owner = process.pid;
  RAW_ENV.HOME = made; RAW_ENV.USERPROFILE = made; SCRATCH_HOME = made;
  process.on("exit", () => { if (process.pid === owner) { try { fs.rmSync(made, { recursive: true, force: true }); } catch { /* the temp-folder guard reports what is left */ } } });
}
