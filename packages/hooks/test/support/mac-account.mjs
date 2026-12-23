// TEST ONLY (MR-586 C, Coordinator ruling 20 Dec 2026). The test account of the files that bound none.
// On Linux and macOS the product asks the account reader for the account home (src/guard-account-reader.ts accountLocation):
// the hook entry before any policy is read, and the ordinary check (src/protect.ts observedTargets) for the account guard
// directory. In a process run with the test condition the reader takes the home from the live seam alone
// (test/support/seams-live.mjs ACCOUNT_START.home), which throws while no checkout account home is bound in the process, and a
// home can be bound on macOS only (packages/core/test/support/seams-live.mjs testRoot, commit 7b0573c2). MR-570 (ii) rules a
// Linux binding out, and MR-586 keeps that: nothing here binds on Linux.
//  - macOS: the EXISTING paths. A test that calls the product in its own process binds one private checkout account home in
//    that process, once (boundCheckoutAccount, as daemon.test.mjs, guard-screen-paths.test.mjs and s17-v1-swap.test.mjs do). A
//    test that runs the hook as a process gets a project with its own account home, prepared and published in processes
//    bound to it, and binds every hook process to it (support/step1-account.mjs macProjectHome, prepareMacProject,
//    macAccountEnvironment, as support/step1-harness.mjs newProject does).
//  - Linux: every test that needs the account is a NAMED skip (support/linux-account-skip.mjs LINUX_ACCOUNT_SKIP): reported as
//    skipped, never as passed, and counted in docs/records/TEST-DEBT-RC4-HOOKS-LINUX.md. Each must pass in the Mac H series.
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import * as seams from "#test-seams";
import { accountLocation } from "../../dist/guard-account-reader.js";
import { tracked } from "./tmp.mjs";
import { chmodSync, constants, copyFileSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync, utimesSync } from "node:fs";
import { homeEnv } from "./home-env.mjs";
import { macAccountEnvironment, macProjectHome, prepareMacProject } from "./step1-account.mjs";
import { spawnSync } from "./spawn-guard.mjs";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

export { LINUX_ACCOUNT_SKIP, LINUX_ACCOUNT_SKIP_REASON, orLinuxAccountSkip, withLinuxAccountSkip } from "./linux-account-skip.mjs";

let checkoutAccount;
/**
 * macOS under the test condition: one private checkout account home for THIS process, bound once, in a folder of its own under
 * the test's temporary directory (never the real home). Nothing is published in it: it gives the account reader a location.
 * Elsewhere: nothing (undefined).
 */
export function boundCheckoutAccount() {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  if (checkoutAccount === undefined) {
    const directory = tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-mr586-account-")));
    checkoutAccount = seams.createAccountHomeForTests(directory);
  }
  assert.equal(accountLocation().home, checkoutAccount.home, "the fixture's checkout account home is the one the account reader gives");
  return checkoutAccount;
}

/**
 * macOS under the test condition: a project a hook PROCESS can be run in, the way support/step1-harness.mjs newProject makes
 * one: a private folder of its own under the test's temporary directory holding the project (<root>/app), a private checkout
 * account home (macProjectHome), `init` run and the project published in that account by processes bound to it
 * (prepareMacProject: the history is <root>/history.jsonl), and `env`, the environment that binds a hook process to it
 * (macAccountEnvironment over this process's environment, the fixture's HOME and IRONTRELLIS_HOME). The caller removes
 * `root` (it is tracked for the file's end as well). Elsewhere: undefined, and the caller keeps its own setup.
 * `init` is the whole init argument list ("init", ...); it must not name --history.
 */
export function macHookProject({ prefix, agent = "claude-code", bin, init, env = process.env }) {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  const root = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), prefix))));
  const p = { agent, root, dir: join(root, "app"), ...macProjectHome(root) };
  mkdirSync(p.dir, { mode: 0o700 });
  const history = prepareMacProject(p, bin, init);
  return { ...p, history, env: macAccountEnvironment(p, { ...env, NO_COLOR: "1", ...homeEnv(p.user), IRONTRELLIS_HOME: p.home }) };
}


/** A copy that keeps each folder's and file's mode and each file's times (fs.cpSync on Node 22 makes the folders with the default mode, and the product refuses state folders that are not private). Sockets and pipes are not copied. */
function copyTree(from, to) {
  const st = lstatSync(from);
  if (st.isSymbolicLink()) symlinkSync(readlinkSync(from), to);
  else if (st.isDirectory()) { mkdirSync(to, { mode: st.mode & 0o7777 }); chmodSync(to, st.mode & 0o7777); for (const name of readdirSync(from)) copyTree(join(from, name), join(to, name)); }
  else if (st.isFile()) { copyFileSync(from, to, constants.COPYFILE_EXCL); chmodSync(to, st.mode & 0o7777); utimesSync(to, st.atime, st.mtime); }
}

/**
 * MR-586 addendum 8 (3) and addendum 9 (a). macOS under the test condition: the projects of a test file that runs the hook as
 * a process in a fixture of its own, each made the way support/step1-harness.mjs newProject makes one, with the steps apart so
 * that the file's own setup stays where it is. Elsewhere: undefined, and the file keeps its own setup.
 *   create(prefix)  a private folder of its own under the test's temporary directory (tracked for the file's end) holding the
 *                   project (<root>/app) and a private checkout account home (macProjectHome). Returns the project folder.
 *   of(dir)         the project made by create for that folder, or undefined (a folder the file made itself: unchanged).
 * A project: { root, dir, user, home, history, published, accounts, args(args), env(base, args), publish(agent),
 * approve(agent, options), beforeRun(args, base) }.
 *   args(args)      "init" without --history gets --history <root>/history.jsonl, as prepareMacProject gives it: the fresh
 *                   account folder stays free for the publisher's exclusive creation. Every other command line: unchanged.
 *   env(base, args) the environment that binds a process to one of the project's account homes (macAccountEnvironment), over
 *                   base: the home that approved the host `args` names (<agent> <event>, or plugin <agent> <event>), else
 *                   the home approved last.
 *   publish(agent)  publishes the project, AS IT IS NOW, in its first account home, in a process bound to it (the existing
 *                   checkout publisher, support/step1-account-publish.mjs). Once: the publisher creates the record and
 *                   rewrites nothing.
 *   beforeRun(args) before a host event of a project not yet published that has its irontrellis-hook.json: publish(agent). So
 *                   what a test writes into the project between "init" and its first host event is what the account approves;
 *                   what it changes later is NOT approved until the test calls approve.
 *   withoutApproval()
 *                   beforeRun publishes nothing for this project from now on: the test runs host events of a project the
 *                   account does not approve (a policy no operator could approve, for one), to assert that refusal.
 *   approve(agent, { failOpen, captured })
 *                   addendum 9 (a): the test's stand-in for the operator running "install <agent> --scope project --dir
 *                   <project> [--fail-open] --write" in their own terminal (the product refuses that under a test run and
 *                   needs a terminal). `captured`: what that install would capture from the operator's environment
 *                   (CODEX_HOME, for one), recorded as given. The first approval is publish (with failOpen, by support/mac-account-republish.mjs).
 *                   A later one (a policy edited after approval, fail-open switched, a second host in the project) makes a
 *                   SECOND private account home beside the first (macProjectHome again), publishes the project there AS IT IS
 *                   NOW through the same publisher, and binds the later processes to it. Nothing is rewritten in an account
 *                   home: each home holds one record, created once. Two things the stand-in does that an install in place
 *                   would not need: (1) the host settings file the earlier approval of the same host created in the project is
 *                   removed first (only when it still holds exactly the bytes that approval wrote; otherwise the test fails),
 *                   because its entry names the earlier home's launcher; (2) what the earlier home held beside its guard
 *                   folder (<home>/.irontrellis, every entry but "guard") is copied into the new home, because an install in
 *                   place keeps that state. Known limit: after a second HOST is approved, the two hosts' homes no longer share
 *                   what is written there later.
 *   reserve: { projects, spareHomes }
 *                   for a file that ALSO calls the product in the test process (boundCheckoutAccount): the seam makes account
 *                   homes for children only in a process that has bound none itself (core seams-live.mjs testRoot), so the
 *                   set makes that many project folders now, each with its first home and spareHomes more for approve, and
 *                   create and approve hand them out. Past the reserve they make new ones, which the seam refuses once this
 *                   process is bound: the test then fails by name, and the reserve is raised.
 * No product module is replaced and no check is relaxed: every hook process verifies its record exactly as installed code does.
 */
export function macProjectSet({ hosts = ["claude-code", "codex", "cursor"], reserve } = {}) {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  const PUBLISH = fileURLToPath(new URL("./step1-account-publish.mjs", import.meta.url));
  const REPUBLISH = fileURLToPath(new URL("./mac-account-republish.mjs", import.meta.url));
  const SETTINGS = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
  const projects = new Map();
  const hostOf = (args) => (args?.[0] === "plugin" ? args[1] : args?.[0]);
  const fresh = (prefix, spareHomes) => {
    const root = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), prefix))));
    return { root, first: macProjectHome(root), spare: Array.from({ length: spareHomes }, () => macProjectHome(root)) };
  };
  const reserved = Array.from({ length: reserve?.projects ?? 0 }, () => fresh("it-mac-project-", reserve.spareHomes ?? 0));
  function create(prefix) {
    const { root, first, spare } = reserved.shift() ?? fresh(prefix, 0);
    const p = { root, dir: join(root, "app"), history: join(root, "history.jsonl"), published: undefined, accounts: [], ...first };
    mkdirSync(p.dir, { mode: 0o700 });
    const bound = (account, base) => macAccountEnvironment(account, { ...base, NO_COLOR: "1", ...homeEnv(account.user), IRONTRELLIS_HOME: account.home });
    const accountOf = (host) => p.accounts.findLast((a) => a.host === host) ?? p.accounts.at(-1) ?? { user: p.user, home: p.home };
    p.env = (base = process.env, args) => bound(accountOf(hostOf(args)), base);
    p.args = (args) => (args[0] === "init" && !args.includes("--history") ? [...args, "--history", p.history] : args);
    const publishIn = (account, agent, base, options) => {
      const settings = join(p.dir, SETTINGS[agent]);
      const plain = options.failOpen !== true && options.captured === undefined && !existsSync(dirname(settings)) && !existsSync(account.home);
      const argv = plain ? [PUBLISH, agent] : [REPUBLISH, agent, JSON.stringify({ failOpen: options.failOpen === true, hostFolder: existsSync(dirname(settings)), stateHome: existsSync(account.home), captured: options.captured ?? {} })];
      const r = spawnSync(process.execPath, argv, { cwd: p.dir, env: bound(account, base), stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 120_000 });
      if (r.error || r.status !== 0) assert.fail("Mac checkout publish failed (" + agent + "), " + (r.error?.message ?? r.signal ?? "exit " + r.status) + "\nstdout: " + (r.stdout ?? "") + "\nstderr: " + (r.stderr ?? ""));
      p.accounts.push({ ...account, host: agent, failOpen: options.failOpen === true, settings, written: readFileSync(settings, "utf8") });
      p.user = account.user; p.home = account.home; p.published = agent;
    };
    p.publish = (agent, base = process.env, options = {}) => {
      assert.equal(p.published, undefined, "a Mac test project is published once in its first account home (" + p.dir + ")");
      publishIn({ user: p.user, home: p.home }, agent, base, options);
    };
    p.approve = (agent = p.published, { failOpen = false, captured, base = process.env } = {}) => {
      assert.ok(hosts.includes(agent), "approve names the host: " + agent);
      if (p.published === undefined) return p.publish(agent, base, { failOpen, captured });
      const earlier = p.accounts.findLast((a) => a.host === agent), last = p.accounts.at(-1);
      if (earlier !== undefined) {
        assert.equal(readFileSync(earlier.settings, "utf8"), earlier.written, "the host settings the earlier approval wrote are unchanged (" + earlier.settings + ")");
        rmSync(earlier.settings);
      }
      const next = spare.shift() ?? macProjectHome(p.root);
      publishIn(next, agent, base, { failOpen, captured });
      for (const name of readdirSync(last.home)) if (name !== "guard") copyTree(join(last.home, name), join(next.home, name));
    };
    p.withoutApproval = () => { p.held = true; };
    p.beforeRun = (args, base = process.env) => { if (p.held !== true && p.published === undefined && hosts.includes(hostOf(args)) && existsSync(join(p.dir, "irontrellis-hook.json"))) p.publish(hostOf(args), base); };
    projects.set(p.dir, p);
    return p.dir;
  }
  return Object.freeze({ create, of: (dir) => projects.get(dir) });
}
