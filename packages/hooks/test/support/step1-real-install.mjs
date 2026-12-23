// TEST ONLY (MR-560 (a), Coordinator 20261218T164531Z): real, typed-confirmation installs for the step-1 harness on a
// DISPOSABLE account. Since the account model (MR-545), a host event is admitted only when the OS account's own record
// (<passwd home>/.irontrellis/guard/account.json) holds an entry for the project. The MR-556 seam replaces the account-start
// check alone, so on such a head a step-1 session starts only where a real record exists. This module makes that record the
// way an operator does and in no other way: the product's own "install <agent> --scope project --dir <project> --write", run
// WITHOUT the test seams and without the preload, on a real pseudo-terminal, confirmed by typing the phrase the product asks
// for; and it removes the record the same way ("install <agent> --remove ... --write"). Nothing here writes the account
// folder itself, and no product module is replaced, preloaded or patched for the install.
//
// Where the installs are made: OUTSIDE the test runs, by the run script (the "prepare" command below), never by a test. A test
// run goes through scripts/with-tmp-guard.mjs, which fails a run that changes <real home>/.irontrellis (MR-464); with the
// installs made before the run and removed after it, that guard stays as it is and stays green: a test run only READS the record.
//
// Why a SLOT for each host and grant, restored before each use (and not one "init" for each test, as before): the record pins the
// project folder's path and identity (device and inode), the digest of its irontrellis-hook.json, the host settings file, the
// history's path and first event hash, the state home and the Node binary (src/guard-account-publish.ts propose). "init" makes
// a new history each time, so a project made by a test can never match a record made before the run. A slot is one project
// (app/) and its state home (ith/, the history inside it), made by "init", installed once, and copied to pristine/ right after
// the install. The harness (STEP1_PROJECT_DIR) puts app/ and ith/ back to that copy before each use: files are rewritten in
// place and what was added is removed, so the folders and files the record names keep their identity and hold the bytes the
// operator confirmed. Each case therefore starts from the state "init, then install" and nothing of an earlier case, which is
// what a project of its own gave it. No two live cases may share a slot: the selected cases (S29, S9 delivery, the sweep) use
// their projects one after the other; runs at the same time each get their own folder of slots.
// Why not user scope: the MR-556 seam supplies the PROJECT entry word only (test/support/seams-live.mjs words()), and
// matchAccount takes the invoked entry by route and token, so a user-scope record is never the invoked entry of these calls;
// a user record also binds one policy file, one history and one state home for every folder.
//
// Off unless STEP1_REAL_INSTALL_HOME names the OS account's own home. It refuses (throws, before anything is run) on a home
// under /Users (never a Mac account), for root, when HOME is another folder, and inside a host session. With the variables
// unset the harness is exactly what it was.
import { spawnSync } from "./spawn-guard.mjs";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = resolve(fileURLToPath(new URL("../../bin/irontrellis-hook.mjs", import.meta.url)));
/** The terminal driver: the text of PTY_DRIVER in scripts/verify-install-confirmed.mjs (MR-545 addenda 03, 12, 14), unchanged. */
const DRIVER = resolve(fileURLToPath(new URL("./step1-terminal-driver.py", import.meta.url)));
const RISK = "--i-understand-same-user-risk";
/** As requireOperator in src/guard-account-publish.ts: the product refuses install --write when one of these is set. */
export const HOST_SESSION_MARKERS = Object.freeze(["CLAUDECODE", "CLAUDE_PROJECT_DIR", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PLUGIN_ROOT", "CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_SHELL", "CURSOR_AGENT", "CURSOR_SESSION_ID", "CURSOR_TRACE_ID"]);
const underUsers = (path) => typeof path === "string" && /^\/Users(\/|$)/i.test(path);

/**
 * Why real installs may not be used: an empty list means they may. want: the value of STEP1_REAL_INSTALL_HOME;
 * account: { homedir, uid, realUid, effectiveUid, realHome }. The rule of confirmedInstallRefusals (verify-install), for this use.
 */
export function realInstallRefusals(want, account, env, platform) {
  const why = [];
  if (platform !== "linux" && platform !== "darwin") why.push("real installs are for Linux and macOS accounts, not " + platform);
  if (typeof account.homedir !== "string" || !account.homedir.startsWith("/") || account.homedir === "/") why.push("the OS gives no usable home for this account (" + account.homedir + ")");
  if (want !== account.homedir) why.push("STEP1_REAL_INSTALL_HOME (" + want + ") is not this account's home (" + account.homedir + "): it is the statement that this whole account is disposable");
  if (env.HOME !== account.homedir) why.push("HOME (" + (env.HOME ?? "unset") + ") is not this account's own home (" + account.homedir + ")");
  for (const home of new Set([account.homedir, env.HOME, want, account.realHome])) if (underUsers(home)) why.push(home + " is under /Users: real installs never run in a Mac account");
  if (!Number.isSafeInteger(account.uid) || account.uid <= 0 || account.realUid !== account.uid || account.effectiveUid !== account.uid) why.push("the account is root, or the real and effective users differ");
  if (account.realHome !== account.homedir) why.push("the home " + account.homedir + " is reached through a link or cannot be resolved");
  const markers = HOST_SESSION_MARKERS.filter((name) => Object.hasOwn(env, name));
  // The install below runs in a clean environment. Without this line that would hide a host session from the product's own check.
  if (markers.length > 0) why.push("a host session is around this run (" + markers.join(", ") + "): the product refuses install --write there, and so does this");
  return why;
}

/** The folder name of a slot: the host and its grant (sorted), e.g. claude-code--run-shell+write-file. */
export const slotName = (agent, allow) => agent + "--" + String(allow).split(",").filter((a) => a !== "").sort().join("+");

/** A tree, entry by entry (relative name -> type, mode and content digest), parents before their contents. */
function listing(base) {
  const out = new Map();
  const visit = (abs, rel) => {
    const st = lstatSync(abs), mode = st.mode & 0o7777;
    if (st.isSymbolicLink()) { out.set(rel, { type: "link", target: readlinkSync(abs) }); return; }
    if (st.isDirectory()) { out.set(rel, { type: "dir", mode }); for (const name of readdirSync(abs).sort()) visit(join(abs, name), rel === "" ? name : rel + "/" + name); return; }
    if (!st.isFile()) { out.set(rel, { type: "other" }); return; }
    out.set(rel, { type: "file", mode, sha256: createHash("sha256").update(readFileSync(abs)).digest("hex") });
  };
  visit(base, "");
  return out;
}
const sameListing = (a, b) => JSON.stringify([...a]) === JSON.stringify([...b]);
function removeTree(path) {
  try { rmSync(path, { recursive: true, force: true }); return; } catch { /* permissions: make it writable and retry */ }
  const open = (at) => { const st = lstatSync(at, { throwIfNoEntry: false }); if (st === undefined || st.isSymbolicLink() || !st.isDirectory()) return; chmodSync(at, 0o700); for (const name of readdirSync(at)) open(join(at, name)); };
  open(path);
  rmSync(path, { recursive: true, force: true });
}
/** Copies the tree at src to the new folder dst (types, modes and bytes), and checks the copy. */
export function snapshotTree(src, dst) {
  const want = listing(src);
  for (const [rel, e] of want) {
    const to = rel === "" ? dst : join(dst, rel);
    if (e.type === "dir") mkdirSync(to, { mode: 0o700 });
    else if (e.type === "file") writeFileSync(to, readFileSync(join(src, rel)), { mode: 0o600, flag: "wx" });
    else if (e.type === "link") symlinkSync(e.target, to);
    else throw new Error("cannot copy " + join(src, rel) + ": not a file, a folder or a link");
  }
  for (const [rel, e] of [...want].reverse()) if (e.type !== "link") chmodSync(rel === "" ? dst : join(dst, rel), e.mode);
  if (!sameListing(listing(dst), want)) throw new Error("the copy of " + src + " at " + dst + " differs from it");
}
/**
 * Puts the tree at live back to the copy at pristine, IN PLACE: what the copy does not have is removed, each file of the copy
 * is rewritten where it is (the same inode when it is still there), modes are set, and the result is checked against the copy.
 * The folder live itself is never removed or replaced.
 */
export function restoreTree(pristine, live) {
  const want = listing(pristine);
  const prune = (abs, rel) => {
    const st = lstatSync(abs), e = want.get(rel);
    const type = st.isSymbolicLink() ? "link" : st.isDirectory() ? "dir" : st.isFile() ? "file" : "other";
    if (rel !== "" && (e === undefined || e.type !== type || type === "link" || type === "other")) { removeTree(abs); return; }
    if (type !== "dir") { if (rel === "") throw new Error(live + " is not a folder"); return; }
    chmodSync(abs, 0o700);
    for (const name of readdirSync(abs)) prune(join(abs, name), rel === "" ? name : rel + "/" + name);
  };
  prune(live, "");
  for (const [rel, e] of want) {
    const to = rel === "" ? live : join(live, rel);
    if (e.type === "dir") { if (!existsSync(to)) mkdirSync(to, { mode: 0o700 }); }
    else if (e.type === "file") { if (existsSync(to)) chmodSync(to, 0o600); writeFileSync(to, readFileSync(join(pristine, rel)), { mode: 0o600 }); chmodSync(to, e.mode); }
    else if (e.type === "link") symlinkSync(e.target, to);
    else throw new Error("the copy at " + pristine + " holds " + rel + ", which is not a file, a folder or a link");
  }
  for (const [rel, e] of [...want].reverse()) if (e.type === "dir") chmodSync(rel === "" ? live : join(live, rel), e.mode);
  if (!sameListing(listing(live), want)) throw new Error(live + " could not be put back to " + pristine);
}

const tail = (text, n = 12) => String(text ?? "").trimEnd().split("\n").slice(-n).join("\n");

/** The real-install tools for this account, or undefined when STEP1_REAL_INSTALL_HOME is unset. Throws when it is set and refused. */
export function realInstall(env = process.env) {
  const want = env.STEP1_REAL_INSTALL_HOME;
  if (want === undefined || want === "") return undefined;
  const info = userInfo();
  let realHome;
  try { realHome = realpathSync(info.homedir); } catch { realHome = undefined; }
  const why = realInstallRefusals(want, { homedir: info.homedir, uid: info.uid, realUid: process.getuid?.(), effectiveUid: process.geteuid?.(), realHome }, env, process.platform);
  if (why.length > 0) throw new Error("STEP1_REAL_INSTALL_HOME REFUSED; nothing was run or written:\n  " + why.join("\n  "));
  const home = info.homedir, guard = join(home, ".irontrellis", "guard"), account = join(guard, "account.json");
  const node = realpathSync(process.execPath), launcher = realpathSync(BIN);
  const logFile = env.STEP1_REAL_INSTALL_LOG;
  const log = (row) => { if (logFile !== undefined && logFile !== "") appendFileSync(logFile, JSON.stringify({ at: new Date().toISOString(), node: process.version, ...row }) + "\n"); };

  /** The operator's environment: the account's own home, no test seam, no preload, no IRONTRELLIS_* but the state home to record. */
  const operatorEnv = (stateHome) => {
    const out = { PATH: env.PATH ?? "/usr/bin:/bin", HOME: home, NO_COLOR: "1" };
    if (env.TERM !== undefined) out.TERM = env.TERM;
    if (stateHome !== undefined) out.IRONTRELLIS_HOME = stateHome;
    return out;
  };
  /** The recorded entries (the document as the product wrote it); none when there is no document. */
  const entries = () => {
    if (lstatSync(account, { throwIfNoEntry: false }) === undefined) return [];
    const doc = JSON.parse(readFileSync(account, "utf8"));
    if (!Array.isArray(doc.entries)) throw new Error(account + " has no entries list");
    return doc.entries;
  };
  const rowsFor = (agent, dir) => entries().filter((e) => e.host === agent && e.scope === "project" && e.route === "hook" && e.project?.path === dir);
  /** One command on a real pseudo-terminal; the phrase is typed only when it matches the pattern (anything else cancels). */
  const typed = (argv, pattern, { cwd, runEnv, seconds = 60 }) => {
    const r = spawnSync("python3", [DRIVER, pattern, String(seconds), ...argv], { cwd, env: runEnv, encoding: "utf8", timeout: (seconds + 30) * 1000, maxBuffer: 64 * 1024 * 1024 });
    if (r.error) throw new Error("the terminal driver did not run: " + r.error.message);
    let report;
    try { report = JSON.parse(r.stdout); } catch { throw new Error("the terminal driver gave no report (exit " + r.status + "): " + tail(r.stdout + r.stderr)); }
    return report;
  };

  /** install <agent> --scope project --dir <dir> --write, typed; then the record is read back and checked. */
  function install({ agent, dir, stateHome }) {
    const t0 = Date.now(), before = entries().length;
    const r = typed([node, launcher, "install", agent, "--scope", "project", "--dir", dir, "--write"], "install [0-9a-f]{12}", { cwd: dir, runEnv: operatorEnv(stateHome) });
    const ok = r.code === 0 && r.timedOut === false && /^install [0-9a-f]{12}$/.test(r.typed ?? "") && r.output.includes("Installation saved.");
    if (!ok) { log({ action: "install", ok: false, agent, dir, code: r.code, typed: r.typed }); throw new Error("install " + agent + " --scope project --dir " + dir + " --write on a terminal: exit " + r.code + ", typed " + JSON.stringify(r.typed) + (r.timedOut ? ", TIMED OUT" : "") + ":\n" + tail(r.output)); }
    const rows = rowsFor(agent, dir), row = rows[0], now = entries().length;
    const problems = [];
    if (rows.length !== 1) problems.push(rows.length + " matching entries");
    else {
      if (row.runtime !== node) problems.push("runtime " + row.runtime + ", not " + node);
      if (row.launcher?.path !== launcher) problems.push("launcher " + row.launcher?.path + ", not " + launcher);
      if (row.selectors?.stateHome !== stateHome) problems.push("state home " + row.selectors?.stateHome + ", not " + stateHome);
      if (row.selectors?.failOpen !== false) problems.push("the entry is fail-open");
    }
    if (now !== before + 1) problems.push("account.json holds " + now + " entries (before: " + before + ")");
    log({ action: "install", ok: problems.length === 0, agent, dir, typed: r.typed, ms: Date.now() - t0, entries: now });
    if (problems.length > 0) throw new Error("install " + agent + " for " + dir + " was confirmed, but the record is not as expected: " + problems.join("; "));
    return { typed: r.typed, row };
  }
  /** install <agent> --remove --scope project --dir <dir> --write, typed; then the record is read back. False when no entry was recorded. */
  function remove({ agent, dir }) {
    if (rowsFor(agent, dir).length === 0) return false;
    const t0 = Date.now(), phrase = "remove " + agent + " project";
    const r = typed([node, launcher, "install", agent, "--remove", "--scope", "project", "--dir", dir, "--write"], phrase, { cwd: home, runEnv: operatorEnv(undefined) });
    const left = rowsFor(agent, dir).length;
    const ok = r.code === 0 && r.timedOut === false && r.typed === phrase && left === 0;
    log({ action: "remove", ok, agent, dir, typed: r.typed, code: r.code, ms: Date.now() - t0, entries: entries().length });
    if (!ok) throw new Error("install " + agent + " --remove --scope project --dir " + dir + " --write on a terminal: exit " + r.code + ", typed " + JSON.stringify(r.typed) + (r.timedOut ? ", TIMED OUT" : "") + ", " + left + " matching entries left:\n" + tail(r.output));
    return true;
  }
  /** The paths of the slot for a host and grant under base. */
  const slotAt = (base, agent, allow) => { const root = join(base, slotName(agent, allow)); return { root, dir: join(root, "app"), home: join(root, "ith"), pristine: join(root, "pristine"), note: join(root, "slot.json") }; };
  /**
   * A slot ready for a case: it exists, its record is in account.json for THIS Node binary and this launcher, and app/ and ith/
   * are back at the copy made right after the install. Throws, named, otherwise. Reads the account record; writes nothing there.
   */
  function useSlot(base, agent, allow) {
    const slot = slotAt(base, agent, allow);
    if (!existsSync(slot.note)) throw new Error("no prepared project for " + agent + " with --allow " + allow + " under " + base + " (" + slot.root + "): prepare it before the run: node test/support/step1-real-install.mjs prepare " + base + " " + agent + " " + allow);
    const rows = rowsFor(agent, slot.dir);
    if (rows.length !== 1 || rows[0].runtime !== node || rows[0].launcher?.path !== launcher || rows[0].selectors?.stateHome !== slot.home)
      throw new Error("the account record does not hold one entry for " + slot.dir + " with this Node (" + node + "), this launcher and the state home " + slot.home + ": " + JSON.stringify(rows.map((e) => [e.runtime, e.launcher?.path, e.selectors?.stateHome])));
    restoreTree(join(slot.pristine, "app"), slot.dir);
    restoreTree(join(slot.pristine, "ith"), slot.home);
    return slot;
  }
  /** Makes a slot: a new project by "init" (the operator's environment, the slot's state home), a typed install, the copy. */
  function prepareSlot(base, agent, allow) {
    if (base !== realpathSync(base) || !base.startsWith(home + sep)) throw new Error("the folder of slots must be an existing physical folder under " + home + ", not " + base);
    const slot = slotAt(base, agent, allow);
    if (existsSync(slot.root)) throw new Error(slot.root + " exists: a slot is prepared once");
    mkdirSync(slot.dir, { recursive: true, mode: 0o700 });
    const init = spawnSync(node, [launcher, "init", "--agent", agent, "--allow", allow, "--expires", "+1d", RISK], { cwd: slot.dir, env: operatorEnv(slot.home), encoding: "utf8", timeout: 120_000 });
    if (init.status !== 0) throw new Error("init (" + agent + ", --allow " + allow + "): exit " + init.status + ": " + tail(init.stdout + init.stderr));
    const done = install({ agent, dir: slot.dir, stateHome: slot.home });
    mkdirSync(slot.pristine, { mode: 0o700 });
    snapshotTree(slot.dir, join(slot.pristine, "app"));
    snapshotTree(slot.home, join(slot.pristine, "ith"));
    const config = JSON.parse(readFileSync(join(slot.dir, "irontrellis-hook.json"), "utf8"));
    const note = { agent, allow, dir: slot.dir, home: slot.home, history: config.history, historyId: done.row.selectors.historyId, runtime: done.row.runtime, launcher: done.row.launcher.path, settings: done.row.settings, typed: done.typed, at: new Date().toISOString(), grantExpires: "+1d from the init" };
    writeFileSync(slot.note, JSON.stringify(note) + "\n", { mode: 0o600, flag: "wx" });
    return note;
  }
  return Object.freeze({ home, guard, account, node, launcher, operatorEnv, entries, install, remove, log, slotAt, useSlot, prepareSlot });
}

// ---------------------------------------------------------------- run directly (the Linux run script uses these)
//   node step1-real-install.mjs entries           prints the recorded entries; exit 0 when there are none, 3 otherwise
//   node step1-real-install.mjs preflight <dir>   in a new folder <dir> under the home: init, a typed install, one SessionStart
//                                                 through the entry the install wrote (no seam), a typed removal; exit 0 when all held
//   node step1-real-install.mjs prepare <base> <agent> <allow>   a slot under the existing folder <base>: init, a typed install, the copy
//   node step1-real-install.mjs remove-all        a typed removal of every recorded project hook entry; exit 0 when none is left
const direct = (() => { try { return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (direct) {
  const say = (row) => process.stdout.write(JSON.stringify(row) + "\n");
  const brief = (e) => ({ host: e.host, route: e.route, scope: e.scope, location: e.project?.path ?? e.defaults?.path, runtime: e.runtime });
  let code = 1;
  try {
    const real = realInstall();
    if (real === undefined) throw new Error("set STEP1_REAL_INSTALL_HOME to this account's home: the statement that the whole account is disposable");
    const [command, arg] = process.argv.slice(2);
    if (command === "entries") {
      const list = real.entries();
      say({ account: real.account, present: existsSync(real.account), installLock: existsSync(join(real.guard, "install.lock")), entries: list.length, list: list.map(brief) });
      code = list.length === 0 && !existsSync(join(real.guard, "install.lock")) ? 0 : 3;
    } else if (command === "prepare" && process.argv.length === 6) {
      say({ step: "prepared", ...real.prepareSlot(realpathSync(resolve(arg)), process.argv[4], process.argv[5]), entries: real.entries().length });
      code = 0;
    } else if (command === "remove-all") {
      for (const e of real.entries()) {
        if (e.scope !== "project" || e.route !== "hook") { say({ action: "left", why: "not a project hook entry", ...brief(e) }); continue; }
        try { real.remove({ agent: e.host, dir: e.project.path }); say({ action: "removed", ...brief(e) }); } catch (error) { say({ action: "remove FAILED", ...brief(e), error: String(error.message).slice(0, 2000) }); }
      }
      const left = real.entries();
      say({ entries: left.length, list: left.map(brief) });
      code = left.length === 0 ? 0 : 3;
    } else if (command === "preflight" && typeof arg === "string") {
      const base = resolve(arg);
      if (!base.startsWith(real.home + sep) || existsSync(base)) throw new Error("preflight needs a new folder under " + real.home + ", not " + base);
      const dir = join(base, "app"), stateHome = join(base, "ith");
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      try {
        const init = spawnSync(real.node, [real.launcher, "init", "--agent", "claude-code", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir, env: real.operatorEnv(stateHome), encoding: "utf8", timeout: 120_000 });
        if (init.status !== 0) throw new Error("init: exit " + init.status + ": " + tail(init.stdout + init.stderr));
        const project = realpathSync(dir);
        const { typed: phrase, row } = real.install({ agent: "claude-code", dir: project, stateHome });
        say({ step: "install", typed: phrase, settings: row.settings, runtime: row.runtime, launcher: row.launcher.path, entries: real.entries().length });
        let failure;
        try {
          // One SessionStart as Claude Code sends it, through the handler the install wrote (no seam, no preload): the record admits a session.
          const groups = JSON.parse(readFileSync(row.settings, "utf8")).hooks?.SessionStart ?? [];
          const handler = groups.flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks : [g])).find((h) => typeof h?.command === "string" && (h.command.endsWith("/.irontrellis/guard/claude-entry") || h.command.includes("/bin/irontrellis-hook.mjs")));
          if (handler === undefined) throw new Error(row.settings + " has no IronTrellis handler for SessionStart");
          const input = JSON.stringify({ session_id: "a30-preflight", transcript_path: project + "/.claude/t.jsonl", cwd: project, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" });
          const hostEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: real.home, CLAUDE_PROJECT_DIR: project };
          const started = Array.isArray(handler.args) ? spawnSync(handler.command, handler.args, { cwd: project, env: hostEnv, input, encoding: "utf8", timeout: 120_000 })
            : spawnSync("/bin/sh", ["-c", handler.command], { cwd: project, env: hostEnv, input, encoding: "utf8", timeout: 120_000 });
          say({ step: "SessionStart through the installed entry", form: Array.isArray(handler.args) ? "exec" : "command", code: started.status, stdout: String(started.stdout).slice(0, 300), stderr: String(started.stderr).slice(0, 600) });
          if (started.status !== 0) throw new Error("SessionStart through the installed entry: exit " + started.status);
        } catch (error) { failure = error; }
        const removed = real.remove({ agent: "claude-code", dir: project });
        say({ step: "remove", removed, entries: real.entries().length });
        if (failure !== undefined) throw failure;
        code = removed ? 0 : 1;
      } finally { rmSync(base, { recursive: true, force: true }); }
    } else throw new Error("usage: node step1-real-install.mjs entries | preflight <new folder under the home> | prepare <folder of slots> <agent> <allow> | remove-all");
  } catch (error) { process.stderr.write("step1-real-install: " + error.message + "\n"); code = code === 0 ? 1 : code; }
  process.exit(code);
}
