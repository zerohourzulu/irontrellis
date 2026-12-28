// MR-586 addendum 11 (Coordinator ruling 20 Dec 2026, PRIVACY): the spawn guard's own test. test/support/spawn-guard.mjs is the
// one place a Hooks test starts a process; these rows show that it refuses a start without the test condition, with the real
// account home, with no home, and a start that drops its environment; that it lets a start with the condition and a scratch
// home through; that the one exception is the disposable Linux account, selected explicitly; and that no test file or support
// module starts a process any other way. No row here starts a hook: the refused commands are harmless node one-liners that
// would leave a file behind if they ran, and the file's absence is asserted.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fsDefault, { appendFileSync, copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { join, sep } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as guard from "./support/spawn-guard.mjs";
import * as scan from "./support/spawn-scan.mjs";
import { realInstallRefusals } from "./support/step1-real-install.mjs";
import { tracked } from "./support/tmp.mjs";

const HERE = fileURLToPath(new URL("./", import.meta.url));
const ACCOUNT = process.platform === "linux" || process.platform === "darwin";
const only = { skip: ACCOUNT && !guard.disposableAccount() ? false : "the guard checks starts on Linux and macOS, outside the disposable account" };
const REAL = userInfo().homedir;
const root = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-spawn-guard-"))));
const scratch = join(root, "home"), LAUNCHER = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
/** A child environment with the test condition and a scratch home; each row removes or replaces one part. */
const good = (extra = {}) => ({ PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: scratch, NODE_OPTIONS: guard.TEST_CONDITION, IRONTRELLIS_TEST_RUN: guard.TEST_RUN_MARK, ...extra });
const without = (env, name) => { const out = { ...env }; delete out[name]; return out; };
let n = 0;
/** A command that leaves a file when it runs: [args, the file]. */
const leaves = () => { const file = join(root, "ran-" + (n += 1)); return [["-e", "require('node:fs').writeFileSync(" + JSON.stringify(file) + ", 'ran')"], file]; };
const refused = (reason) => (error) => { assert.equal(error.name, "SpawnGuardRefusal"); assert.equal(error.code, "SPAWN_GUARD_REFUSED"); assert.match(error.reason, reason); assert.match(error.message, /Nothing was started\.$/); return true; };

test("the spawn guard refuses a start WITHOUT the test condition: no flag, or no runner's marker; nothing runs", only, () => {
  for (const [what, env, reason] of [
    ["no flag", without(good(), "NODE_OPTIONS"), /^the child would start without the test condition \(--conditions=irontrellis-test\)$/],
    ["another condition", good({ NODE_OPTIONS: "--conditions=irontrellis-testing" }), /^the child would start without the test condition/],
    ["no marker", without(good(), "IRONTRELLIS_TEST_RUN"), /^the child would start without the runner's marker \(IRONTRELLIS_TEST_RUN=with-test-seams-v1\)$/],
    ["another marker", good({ IRONTRELLIS_TEST_RUN: "1" }), /^the child would start without the runner's marker/],
    ["an empty environment", {}, /^the child would start without the test condition/],
  ]) {
    const [args, file] = leaves();
    assert.throws(() => guard.spawnSync(process.execPath, args, { env }), refused(reason), what);
    assert.equal(existsSync(file), false, what + ": the command did not run");
    // The launcher itself, by name: refused for the same reason, and never started.
    assert.match(guard.spawnRefusal(process.execPath, [LAUNCHER, "claude-code", "PreToolUse"], { env }), reason, what + " (the launcher)");
  }
  // The flag among node's own options counts for a node command only; the marker is still needed.
  assert.equal(guard.spawnRefusal(process.execPath, [guard.TEST_CONDITION, "x.mjs"], { env: without(good(), "NODE_OPTIONS") }), undefined);
  assert.match(guard.spawnRefusal("/bin/sh", [guard.TEST_CONDITION, "x.mjs"], { env: without(good(), "NODE_OPTIONS") }), /without the test condition/);
  assert.match(guard.spawnRefusal(process.execPath, ["x.mjs", guard.TEST_CONDITION], { env: without(good(), "NODE_OPTIONS") }), /without the test condition/, "after the script it is the script's argument");
});

test("the spawn guard refuses the REAL account home as the child's home: the home itself, a folder inside it, either spelling; nothing runs", only, () => {
  const physical = realpathSync.native(REAL);
  for (const [what, home, reason] of [
    ["the real home", REAL, /^the child's account home is the REAL account home$/],
    ["the real home, resolved", physical, /^the child's account home is the REAL account home$/],
    ["the real home with a trailing separator", REAL + sep, /^the child's account home is the REAL account home$/],
    ["a folder inside it", join(REAL, "it-spawn-guard-no-such-folder"), /^the child's account home is inside the REAL account home$/],
    ["a path that leads back into it", join(root, "..", "..", "..", "..", "..", "..", "..", "..", "..", "..", REAL, "x"), /^the child's account home is inside the REAL account home$/],
    ["not absolute", "home", /is not an absolute path$/],
  ]) {
    const [args, file] = leaves();
    assert.throws(() => guard.spawnSync(process.execPath, args, { env: good({ HOME: home }) }), refused(reason), what);
    assert.equal(existsSync(file), false, what + ": the command did not run");
  }
  // A scratch HOME does not excuse a binding preload that names the real home, and the other way round.
  const preload = (home) => "--import=file:///x/test/support/step1-account-preload.mjs?home=" + encodeURIComponent(home) + " " + guard.TEST_CONDITION;
  assert.match(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ NODE_OPTIONS: preload(REAL) }) }), /^the child's account home is the REAL account home$/);
  assert.match(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ HOME: REAL, NODE_OPTIONS: preload(scratch) }) }), /^the child's account home is the REAL account home$/);
  assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ NODE_OPTIONS: preload(scratch) }) }), undefined);
});

test("the spawn guard refuses a start with NO account home set (unset, empty); nothing runs", only, () => {
  for (const [what, env] of [["unset", without(good(), "HOME")], ["empty", good({ HOME: "" })]]) {
    const [args, file] = leaves();
    assert.throws(() => guard.spawnSync(process.execPath, args, { env }), refused(/^no scratch account home is set for the child \(HOME is unset or empty\)$/), what);
    assert.equal(existsSync(file), false, what + ": the command did not run");
  }
});

test("the spawn guard refuses a start that drops its environment (launch.sh, an installed entry's env -i), whatever it is given", only, () => {
  const fake = join(root, "launch.sh"), file = join(root, "ran-launch");
  writeFileSync(fake, "#!/bin/sh\n: > " + JSON.stringify(file) + "\n", { mode: 0o700 });
  const reason = /^it starts its child in a clean environment .* it runs only on a disposable Linux account \(ROUTE_LAUNCH_ROWS=disposable-account STEP1_REAL_INSTALL_HOME="\$HOME"\)$/;
  assert.throws(() => guard.spawnSync("/bin/sh", [fake, "PreToolUse"], { env: good() }), refused(reason));
  assert.equal(existsSync(file), false, "the script did not run");
  for (const [command, args] of [
    ["/usr/bin/env", ["-i", "PATH=/usr/bin:/bin", "LC_ALL=C", process.execPath, LAUNCHER, "claude-code", "PreToolUse", "--entry=1.project"]],
    ["/bin/sh", ["-c", "exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C '" + process.execPath + "' '" + LAUNCHER + "' codex PreToolUse --entry=1.project"]],
    ["/bin/sh", ["-c", '/bin/sh "/plugins/irontrellis/scripts/launch.sh" PreToolUse']],
  ]) assert.match(guard.spawnRefusal(command, args, { env: good() }), reason, command + " " + args.join(" "));
});

test("the spawn guard lets a start with the test condition and a scratch home through, for every way of starting", only, async () => {
  const [args, file] = leaves();
  const r = guard.spawnSync(process.execPath, args, { env: good(), encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr); assert.equal(readFileSync(file, "utf8"), "ran");
  assert.equal(guard.execFileSync(process.execPath, ["-e", "process.stdout.write('through')"], { env: good(), encoding: "utf8" }), "through");
  const ended = (child) => new Promise((resolve, reject) => { child.on("error", reject); child.on("close", (code) => resolve(code)); });
  assert.equal(await ended(guard.spawn(process.execPath, ["-e", ""], { env: good(), stdio: "ignore" })), 0);
  assert.equal(await new Promise((resolve, reject) => guard.execFile(process.execPath, ["-e", "process.stdout.write('cb')"], { env: good() }, (error, stdout) => (error ? reject(error) : resolve(stdout)))), "cb");
  const module = join(root, "forked.mjs"); writeFileSync(module, "process.exitCode = 0;\n");
  assert.equal(await ended(guard.fork(module, [], { env: good(), stdio: "ignore" })), 0);
  // The launcher by name with both parts set is what the guard exists to allow (decided here, not started).
  assert.equal(guard.spawnRefusal(process.execPath, [LAUNCHER, "claude-code", "PreToolUse"], { env: good() }), undefined);
  // A child that inherits this process's environment: the runner gave the condition, and this process has a scratch home.
  assert.equal(guard.homeRefusal(process.env.HOME), undefined, "this test process's own HOME is a scratch folder (the guard set one on load if the runner gave none)");
  assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], undefined), undefined, "an inherited environment under the checkout runner");
});

test("every way of starting refuses alike: spawn, spawnSync, execFile, execFileSync and fork throw before anything starts", only, () => {
  const env = without(good(), "NODE_OPTIONS"), why = refused(/without the test condition/);
  for (const name of ["spawn", "spawnSync", "execFile", "execFileSync"]) {
    const [args, file] = leaves();
    assert.throws(() => guard[name](process.execPath, args, { env }), why, name);
    assert.equal(existsSync(file), false, name);
  }
  assert.throws(() => guard.fork(join(root, "never.mjs"), [], { env }), why, "fork");
  assert.throws(() => guard.fork(new URL("file://" + join(root, "never.mjs")), { env }), why, "fork with no argument list");
  assert.throws(() => guard.spawnSync(process.execPath, { env }), why, "spawnSync with no argument list");
});

test("plain starts a tool with any environment, and refuses a command line that names a hook entry", only, () => {
  // A tool that prints the environment it got (MR-586 addendum 18, S1: "plain" no longer runs Node with inline code, so env itself is the tool).
  const r = guard.plain.spawnSync("/usr/bin/env", [], { env: {}, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr); assert.deepEqual(r.stdout.split("\n").filter((l) => l !== "" && !l.startsWith("__CF_USER_TEXT_ENCODING=")), [], "an empty environment, as given");
  for (const [command, args] of [
    [process.execPath, [LAUNCHER, "claude-code", "PreToolUse"]],
    [process.execPath, [fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url)), "codex", "PreToolUse"]],
    [process.execPath, [fileURLToPath(new URL("../hook-launch.mjs", import.meta.url))]],
    [process.execPath, [fileURLToPath(new URL("../dist/cli.js", import.meta.url)), "init"]],
    ["/bin/sh", ["/plugins/irontrellis/scripts/launch.sh", "PreToolUse"]],
    ["/bin/sh", ["-c", "irontrellis-hook claude-code PreToolUse"]],
    ["/bin/sh", ["-c", "exec /usr/bin/env -i PATH=/usr/bin:/bin node x"]],
    ["python3", ["driver.py", "60", process.execPath, LAUNCHER, "install"]],
  ]) {
    assert.throws(() => guard.plain.spawnSync(command, args, { env: good() }), refused(/^a plain \(tool\) start may not name a hook entry/), command + " " + args.join(" "));
  }
  assert.equal(guard.spawnRefusal("tar", ["-tzf", "/x/ramex-labs-irontrellis-hooks-1.0.0-rc.4.tgz"], { env: {} }, { plain: true }), undefined, "the package's name is not an entry");
});

test("the ONE exception is the disposable Linux account (MR-586 addendum 14): Linux, the flag, an allow-listed account name, both homes under /home/<name>; each failing condition is refused", () => {
  const account = { username: "ithooks2", homedir: "/home/ithooks2", uid: 1001 };
  const selected = { ROUTE_LAUNCH_ROWS: "disposable-account", STEP1_REAL_INSTALL_HOME: "/home/ithooks2", HOME: "/home/ithooks2" };
  const unseamed = (home) => [process.execPath, [LAUNCHER, "claude-code", "PreToolUse"], { env: { PATH: "/usr/bin:/bin", HOME: home } }];
  assert.deepEqual([...guard.DISPOSABLE_ACCOUNT_NAMES], ["itdisp", "ithooks", "ithooks2", "it-s36"]);
  assert.ok(!guard.DISPOSABLE_ACCOUNT_NAMES.includes(userInfo().username) || process.platform === "linux", "the account running this test on a Mac is never on the list");
  for (const name of guard.DISPOSABLE_ACCOUNT_NAMES) {
    const who = { username: name, homedir: "/home/" + name, uid: 1001 }, env = { ...selected, STEP1_REAL_INSTALL_HOME: "/home/" + name, HOME: "/home/" + name };
    assert.equal(guard.disposableAccount(env, "linux", who), true, name);
    assert.equal(guard.spawnRefusal(...unseamed("/home/" + name), { platform: "linux", own: env, account: who }), undefined, name + ": there, a start is not checked");
  }
  for (const [what, env, platform, who] of [
    ["macOS (darwin), everything else as selected", selected, "darwin", account],
    ["the flag missing", without(selected, "ROUTE_LAUNCH_ROWS"), "linux", account],
    ["the flag with another value", { ...selected, ROUTE_LAUNCH_ROWS: "1" }, "linux", account],
    ["the account's name not on the list", { ...selected, STEP1_REAL_INSTALL_HOME: "/home/runner", HOME: "/home/runner" }, "linux", { username: "runner", homedir: "/home/runner", uid: 1001 }],
    ["a name that only begins like a listed one", { ...selected, STEP1_REAL_INSTALL_HOME: "/home/ithooks22", HOME: "/home/ithooks22" }, "linux", { username: "ithooks22", homedir: "/home/ithooks22", uid: 1001 }],
    ["the account running this test, with its own home", { ...selected, STEP1_REAL_INSTALL_HOME: REAL, HOME: REAL }, process.platform === "darwin" ? "darwin" : "linux", { ...userInfo(), username: "not-" + userInfo().username }],
    ["HOME outside /home/<name>: a temporary folder", { ...selected, HOME: "/tmp/x" }, "linux", account],
    ["HOME outside /home/<name>: another account's home", { ...selected, HOME: "/home/other" }, "linux", account],
    ["HOME outside /home/<name>: a sibling whose name begins the same", { ...selected, HOME: "/home/ithooks2x" }, "linux", account],
    ["HOME outside /home/<name>: a path that leads out", { ...selected, HOME: "/home/ithooks2/../other" }, "linux", account],
    ["HOME unset", without(selected, "HOME"), "linux", account],
    ["HOME under /Users", { ...selected, HOME: "/Users/ithooks2", STEP1_REAL_INSTALL_HOME: "/Users/ithooks2" }, "linux", { ...account, homedir: "/Users/ithooks2" }],
    ["STEP1_REAL_INSTALL_HOME missing", without(selected, "STEP1_REAL_INSTALL_HOME"), "linux", account],
    ["STEP1_REAL_INSTALL_HOME mismatched: another account's home", { ...selected, STEP1_REAL_INSTALL_HOME: "/home/other" }, "linux", account],
    ["STEP1_REAL_INSTALL_HOME mismatched: a folder inside the home, not the home HOME names", { ...selected, STEP1_REAL_INSTALL_HOME: "/home/ithooks2/slots" }, "linux", account],
    ["STEP1_REAL_INSTALL_HOME mismatched: not absolute", { ...selected, STEP1_REAL_INSTALL_HOME: "home/ithooks2" }, "linux", account],
    ["root under a listed name", selected, "linux", { ...account, uid: 0 }],
  ]) {
    assert.equal(guard.disposableAccount(env, platform, who), false, what);
    assert.notEqual(guard.spawnRefusal(...unseamed(env.HOME ?? "/home/ithooks2"), { platform, own: env, account: who }), undefined, what + ": the start is checked, and refused");
  }
  // The guard's exception is never looser than the real-install rule of support/step1-real-install.mjs where both can be asked.
  const asReal = (env, who) => realInstallRefusals(env.STEP1_REAL_INSTALL_HOME, { homedir: who.homedir, uid: who.uid, realUid: who.uid, effectiveUid: who.uid, realHome: who.homedir }, env, "linux");
  assert.deepEqual(asReal(selected, account), [], "the selected account is accepted by both");
  assert.notDeepEqual(asReal({ ...selected, STEP1_REAL_INSTALL_HOME: "/home/other" }, account), []);
  assert.notDeepEqual(asReal({ ...selected, HOME: "/tmp/x" }, account), []);
  assert.equal(guard.spawnRefusal(...unseamed("/home/ithooks2"), { platform: "win32", own: {}, account }), undefined, "Windows has no account reader: nothing is checked there");
  // withTestCondition: the flag and this process's marker are added; an environment that has the flag is not given it twice.
  const made = guard.withTestCondition({ PATH: "/usr/bin:/bin", HOME: scratch, NODE_OPTIONS: "--no-warnings" });
  assert.deepEqual(made, { PATH: "/usr/bin:/bin", HOME: scratch, NODE_OPTIONS: "--no-warnings " + guard.TEST_CONDITION, ...(process.env.IRONTRELLIS_TEST_RUN === undefined ? {} : { IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN }) });
  assert.equal(guard.withTestCondition(made).NODE_OPTIONS, made.NODE_OPTIONS);
});

// MR-586 addendum 16 (f). On load the guard gives a test process whose HOME is the real home a scratch HOME. That must not hide
// a use of the real home: the refusal compares with the OS account's home (os.userInfo().homedir), which no environment changes.
test("the scratch HOME the guard gives a test process on load hides no use of the real home: the OS account's home is unchanged for a child, a child without the test condition is still refused, and a start that names the real home is refused by name", { skip: only.skip || ((process.env.STEP1_REAL_INSTALL_HOME ?? "") !== "" ? "STEP1_REAL_INSTALL_HOME is set: the guard gives no scratch HOME then" : false) }, async () => {
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  let fresh;
  try {
    process.env.HOME = REAL; process.env.USERPROFILE = REAL; // what a run outside the checkout runner's scratch home looks like
    fresh = await import("./support/spawn-guard.mjs?loaded-with-the-real-home");
    assert.equal(typeof fresh.SCRATCH_HOME, "string", "a scratch HOME was given on load");
    assert.equal(process.env.HOME, fresh.SCRATCH_HOME); assert.equal(process.env.USERPROFILE, fresh.SCRATCH_HOME);
    assert.equal(fresh.homeRefusal(process.env.HOME), undefined, "the scratch HOME is outside the real home");
    assert.equal(userInfo().homedir, REAL, "the OS account's home is what it was: the substitution changes the environment only");
    // 1. A child that inherits the substituted environment and asks the OS for the account's home still gets the REAL one. So the
    //    scratch HOME alone protects nothing: what does is rule (a), the test condition, under which the product takes the home
    //    from the seam only and refuses when none is bound (account-entry-unbound.test.mjs, the M6 rows, with a file trace).
    const told = join(root, "told-home.json");
    const asks = ["-e", "const os = require('node:os'); require('node:fs').writeFileSync(" + JSON.stringify(told) + ", JSON.stringify({ os: os.userInfo().homedir, env: process.env.HOME, homedir: os.homedir() }))"];
    const inherited = { ...process.env, NODE_OPTIONS: guard.TEST_CONDITION, IRONTRELLIS_TEST_RUN: guard.TEST_RUN_MARK };
    assert.equal(fresh.spawnSync(process.execPath, asks, { env: inherited }).status, 0);
    assert.deepEqual(JSON.parse(readFileSync(told, "utf8")), { os: REAL, env: fresh.SCRATCH_HOME, homedir: fresh.SCRATCH_HOME }, "the child's HOME is the scratch home; the OS still names the real one");
    // 2. The same child without the test condition (the product would then read os.userInfo().homedir): refused, nothing runs.
    for (const [what, env, reason] of [
      ["no flag", without(inherited, "NODE_OPTIONS"), /^the child would start without the test condition/],
      ["no marker", without(inherited, "IRONTRELLIS_TEST_RUN"), /^the child would start without the runner's marker/],
    ]) {
      const [args, file] = leaves();
      for (const g of [fresh, guard]) assert.throws(() => g.spawnSync(process.execPath, args, { env }), refused(reason), what);
      assert.equal(existsSync(file), false, what + ": the command did not run");
      assert.match(fresh.spawnRefusal(process.execPath, [LAUNCHER, "claude-code", "PreToolUse"], { env }), reason, what + " (the launcher)");
    }
    // 3. A start that names the real home itself, whatever this process's HOME now is: the path as the OS gives it, the same path
    //    written out (a hard-coded real path), a folder inside it, a link that leads to it, a binding preload that names it.
    const link = join(root, "link-to-the-real-home"); symlinkSync(REAL, link);
    const preload = (home) => "--import=file:///x/test/support/step1-account-preload.mjs?home=" + encodeURIComponent(home) + " " + guard.TEST_CONDITION;
    for (const [what, extra, reason] of [
      ["os.userInfo().homedir", { HOME: userInfo().homedir }, /^the child's account home is the REAL account home$/],
      ["the real path written out", { HOME: [...REAL].join("") }, /^the child's account home is the REAL account home$/],
      ["a folder inside it", { HOME: join(REAL, ".irontrellis") }, /^the child's account home is inside the REAL account home$/],
      ["a link that leads to it", { HOME: link }, /^the child's account home is the REAL account home$/],
      ["a folder reached through that link", { HOME: join(link, "Documents") }, /^the child's account home is inside the REAL account home$/],
      ["a binding preload that names it", { NODE_OPTIONS: preload(REAL) }, /^the child's account home is the REAL account home$/],
    ]) {
      const [args, file] = leaves();
      for (const g of [fresh, guard]) assert.throws(() => g.spawnSync(process.execPath, args, { env: { ...inherited, ...extra } }), refused(reason), what);
      assert.equal(existsSync(file), false, what + ": the command did not run");
    }
    assert.equal(process.env.HOME, fresh.SCRATCH_HOME, "no refusal changed this process's HOME");
  } finally {
    for (const [name, value] of Object.entries(before)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    if (fresh?.SCRATCH_HOME !== undefined) rmSync(fresh.SCRATCH_HOME, { recursive: true, force: true });
  }
});

// MR-586 AC-10. On a CI runner HOME is the account's real home. The support modules read it raw to swap in the scratch home; product code
// under test reads it through the home guard and is still refused. Without the swap the guard refused the support module's own read and 19 files crashed at import.
test("the support swap works when HOME is the real home path (it reads the raw environment), and a product read of the real home is still refused", { skip: only.skip || ((process.env.STEP1_REAL_INSTALL_HOME ?? "") !== "" ? "STEP1_REAL_INSTALL_HOME is set: the guard gives no scratch HOME then" : false) }, async () => {
  await import("./support/seams-live.mjs"); // installs the home guard if no earlier row did
  const homeGuard = process[Symbol.for("irontrellis.test.home-guard")];
  assert.equal(typeof homeGuard?.rawEnvironment, "function", "the home guard is installed in this process and hands the support modules the raw environment");
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  let fresh;
  try {
    process.env.HOME = REAL; process.env.USERPROFILE = REAL; // the guard is installed: a read of either now is refused
    assert.throws(() => process.env.HOME, (e) => e.name === "HomeGuardRefusal" && e.code === "HOME_GUARD_REFUSED" && /^it is the REAL account home$/.test(e.reason), "a product read of HOME = the real home is refused");
    fresh = await import("./support/spawn-guard.mjs?loaded-with-the-real-home-path-ac10"); // must not throw: its own reads are raw
    assert.equal(typeof fresh.SCRATCH_HOME, "string", "a scratch HOME was given on load");
    assert.equal(process.env.HOME, fresh.SCRATCH_HOME); assert.equal(process.env.USERPROFILE, fresh.SCRATCH_HOME);
    assert.equal(fresh.homeRefusal(process.env.HOME), undefined, "the scratch HOME is outside the real home");
    // From here the product reads the scratch home; every other way to the real home is refused as before.
    for (const name of ["IRONTRELLIS_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME"]) {
      process.env[name] = join(REAL, ".irontrellis");
      assert.throws(() => process.env[name], (e) => e.name === "HomeGuardRefusal" && /REAL account home/.test(e.reason), name);
      delete process.env[name];
    }
    process.env.HOME = REAL;
    assert.throws(() => process.env.HOME, (e) => e.name === "HomeGuardRefusal", "putting the real home back is refused again on the next read");
  } finally {
    for (const [name, value] of Object.entries(before)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    if (fresh?.SCRATCH_HOME !== undefined) rmSync(fresh.SCRATCH_HOME, { recursive: true, force: true });
  }
});

test("a scratch HOME does not excuse another variable that names the real account's folders: a state home, a history, a policy or a host's settings folder under the real ~/.irontrellis, ~/.claude, ~/.codex, ~/.cursor or ~/IronTrellis-bureau-key is refused; nothing runs", only, () => {
  assert.deepEqual([...guard.ACCOUNT_PATH_NAMES], ["USERPROFILE", "IRONTRELLIS_HOME", "IRONTRELLIS_HISTORY", "IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_WITNESS_POLICY", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PROJECT_DIR"]); // the last three: MR-586 addendum 18 (S4)
  assert.deepEqual([...guard.ACCOUNT_FOLDERS], [".irontrellis", ".claude", ".codex", ".cursor", "IronTrellis-bureau-key"]);
  const physical = realpathSync.native(REAL), link = join(root, "link-2"); symlinkSync(REAL, link);
  for (const name of guard.ACCOUNT_PATH_NAMES) {
    for (const [what, value, reason] of [
      ["the real home", REAL, new RegExp("^the child's " + name + " is the REAL account home$")],
      ["the real state folder", join(REAL, ".irontrellis"), new RegExp("^the child's " + name + " names the REAL account's \\.irontrellis folder$")],
      ["the real guard folder", join(physical, ".irontrellis", "guard", "account.json"), new RegExp("^the child's " + name + " names the REAL account's \\.irontrellis folder$")],
      ["the real state folder in other letter case", join(REAL, ".IronTrellis", "history.jsonl").toUpperCase(), new RegExp("^the child's " + name + " names the REAL account's \\.irontrellis folder$")],
      ["the real state folder through a link", join(link, ".irontrellis"), new RegExp("^the child's " + name + " names the REAL account's \\.irontrellis folder$")],
      ["Claude Code's real settings folder", join(REAL, ".claude"), new RegExp("^the child's " + name + " names the REAL account's \\.claude folder$")],
      ["Codex's real folder", join(REAL, ".codex", "config.toml"), new RegExp("^the child's " + name + " names the REAL account's \\.codex folder$")],
      ["Cursor's real folder", join(REAL, ".cursor"), new RegExp("^the child's " + name + " names the REAL account's \\.cursor folder$")],
      ["the bureau key folder", join(REAL, "IronTrellis-bureau-key"), new RegExp("^the child's " + name + " names the REAL account's IronTrellis-bureau-key folder$")],
    ]) {
      const [args, file] = leaves();
      assert.throws(() => guard.spawnSync(process.execPath, args, { env: good({ [name]: value }) }), refused(reason), name + ": " + what);
      assert.equal(existsSync(file), false, name + ": " + what + ": the command did not run");
      assert.match(guard.spawnRefusal(process.execPath, [LAUNCHER, "init"], { env: good({ [name]: value }) }), reason, name + ": " + what + " (the launcher)");
    }
    // Not refused: a scratch folder, and a folder elsewhere inside the home that is none of the account's own (a checkout on a CI runner).
    assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ [name]: join(scratch, ".irontrellis") }) }), undefined, name + ": a scratch folder");
    assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ [name]: join(REAL, "work", "checkout", "packages", "hooks", "test", "fixtures") }) }), undefined, name + ": a checkout inside the home");
    assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ [name]: join(REAL, ".irontrellis-other") }) }), undefined, name + ": a sibling whose name only begins alike");
  }
  // A relative value is read against the child's working folder.
  assert.match(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ IRONTRELLIS_HOME: ".irontrellis" }), cwd: REAL }), /^the child's IRONTRELLIS_HOME names the REAL account's \.irontrellis folder$/);
  assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ IRONTRELLIS_HOME: ".irontrellis" }), cwd: scratch }), undefined);
  // The disposable Linux account is the one place where the real folders are the thing under test (covered by the exception's own row).
});

// ---------------------------------------------------------------- MR-586 addendum 18 (Fable review S1 to S4): stricter only.
// S1. "plain" ran Node on unseamed product modules at three sites (an inline program that imported ./dist, a support script that
// imports dist/ handed to a C program). Each form is refused now, by reason; nothing runs.
test("S1 (MR-586 addendum 18): plain refuses Node on this package's files, Node with an option or inline code, Node with no script, a command string that runs Node, a start from inside dist, src or bin, and a src path; a tool and a script outside the package still start", only, () => {
  const pkg = fileURLToPath(new URL("../", import.meta.url)), reader = fileURLToPath(new URL("./support/step1b-feeder-reader.mjs", import.meta.url));
  const outsideScript = join(root, "tool.mjs"); writeFileSync(outsideScript, "process.stdout.write('tool');\n");
  for (const [what, command, args, options, reason] of [
    ["inline code that imports ./dist (account-start-unseamed.test.mjs:57 as it was)", process.execPath, ["--input-type=module", "-e", "import('./dist/guard-account-reader.js')"], { cwd: pkg }, /^a plain \(tool\) start may not give Node an option or inline code \(--input-type=module\)/],
    ["inline code alone", process.execPath, ["-e", "import('../dist/cli.js')"], {}, /^a plain \(tool\) start may not name a hook entry|^a plain \(tool\) start may not give Node an option or inline code \(-e\)/],
    ["-e with harmless code", process.execPath, leaves()[0], {}, /^a plain \(tool\) start may not give Node an option or inline code \(-e\)/],
    ["a preload", process.execPath, ["--import=./x.mjs", outsideScript], {}, /^a plain \(tool\) start may not give Node an option or inline code \(--import=\.\/x\.mjs\)/],
    ["a support script of this package", process.execPath, [reader, "claude-code", "PreToolUse"], {}, /^a plain \(tool\) start may not run Node on a file of this package/],
    ["a support script by a relative path", process.execPath, ["test/support/step1b-feeder-reader.mjs"], { cwd: pkg }, /^a plain \(tool\) start may not run Node on a file of this package/],
    ["a C program handed Node and a support script (guard-native-feeder.test.mjs:108 as it was)", join(root, "program"), [process.execPath, reader, "claude-code", "PreToolUse"], { env: {} }, /^a plain \(tool\) start may not run Node on a file of this package/],
    ["a wrapper handed node by name", "nice", ["node", reader], {}, /^a plain \(tool\) start may not run Node on a file of this package/],
    ["Node with no script (its program would come from standard input)", process.execPath, [], {}, /^a plain \(tool\) start may not run Node with no script$/],
    ["a command string that runs Node", "/bin/sh", ["-c", "node ./tool.mjs"], {}, /^a plain \(tool\) start may not carry a command string that runs Node/],
    ["a relative product path under src", process.execPath, ["src/cli.ts"], { cwd: pkg }, /^a plain \(tool\) start may not run Node on a file of this package/],
    ["a tool started from inside dist", "tar", ["-tzf", "x.tgz"], { cwd: join(pkg, "dist") }, /^a plain \(tool\) start may not run from inside the package's dist, src or bin/],
    ["a tool started from inside bin", "/bin/sh", ["x.sh"], { cwd: join(pkg, "bin") }, /^a plain \(tool\) start may not run from inside the package's dist, src or bin/],
    ["a path under hooks/src by name", "cat", [join("/x", "packages", "hooks", "src", "cli.ts")], {}, /^a plain \(tool\) start may not name a hook entry/],
  ]) {
    assert.match(guard.spawnRefusal(command, args, options, { plain: true }) ?? "", reason, what);
    assert.throws(() => guard.plain.spawnSync(command, args, options), refused(reason), what);
  }
  const [args, file] = leaves();
  assert.throws(() => guard.plain.spawnSync(process.execPath, args, { env: good() }), refused(/inline code/)); assert.equal(existsSync(file), false, "the inline program did not run");
  // Contrast: what plain is for still starts.
  const tool = guard.plain.spawnSync(process.execPath, [outsideScript], { env: {}, encoding: "utf8" });
  assert.equal(tool.status, 0, tool.stderr); assert.equal(tool.stdout, "tool", "node on a script outside the package, any environment");
  assert.equal(guard.spawnRefusal(join(root, "program"), ["claude-code", "PreToolUse"], { env: {} }, { plain: true }), undefined, "a C reference program with its own words");
  assert.equal(guard.spawnRefusal("cc", ["-std=c11", join(pkg, "contrib", "guard-check.c"), "-o", join(root, "program")], {}, { plain: true }), undefined, "a compiler on a source of the package");
});

// S2. A command line that itself clears, unsets or sets what the guard checked in the environment it was given.
test("S2 (MR-586 addendum 18): a command line that clears, unsets or sets NODE_OPTIONS, HOME, the marker or an account path is refused: env with any option (also behind nice, also in a command string), env NAME=value, an assignment or an unset in sh -c; execArgv is the flag's place for fork alone; nothing runs", only, () => {
  const node = process.execPath, option = /^its command line runs env with an option/;
  const sets = (name) => new RegExp("^its command line sets " + name + " for the child"), unsets = (name) => new RegExp("^its command line unsets " + name + " for the child");
  for (const [what, command, args, reason] of [
    ["env -u NODE_OPTIONS", "/usr/bin/env", ["-u", "NODE_OPTIONS", node, LAUNCHER, "claude-code", "PreToolUse"], option],
    ["env --unset=HOME", "env", ["--unset=HOME", node, "x.mjs"], option],
    ["env -", "/usr/bin/env", ["-", node, LAUNCHER], option],
    ["env --ignore-environment", "/usr/bin/env", ["--ignore-environment", node, LAUNCHER], option],
    ["env -iS", "/usr/bin/env", ["-iS", node + " " + LAUNCHER], option],
    ["env -S", "/usr/bin/env", ["-S", "HOME=" + REAL + " " + node + " x.mjs"], option],
    ["env -C (any option)", "/usr/bin/env", ["-C", "/", node, "x.mjs"], option],
    ["nice /usr/bin/env -i", "nice", ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin", node, LAUNCHER], option],
    ["nice -n 5 env -u", "/usr/bin/nice", ["-n", "5", "env", "-u", "IRONTRELLIS_TEST_RUN", node, "x.mjs"], option],
    ["env HOME=<the real home>", "/usr/bin/env", ["HOME=" + REAL, node, LAUNCHER], sets("HOME")],
    ["env NODE_OPTIONS=", "/usr/bin/env", ["PATH=/usr/bin:/bin", "NODE_OPTIONS=", node, LAUNCHER], sets("NODE_OPTIONS")],
    ["env IRONTRELLIS_HOME=<real state folder>", "env", ["IRONTRELLIS_HOME=" + join(REAL, ".irontrellis"), node, "x.mjs"], sets("IRONTRELLIS_HOME")],
    ["sh -c NODE_OPTIONS= node", "/bin/sh", ["-c", "NODE_OPTIONS= node '" + LAUNCHER + "' claude-code PreToolUse"], sets("NODE_OPTIONS")],
    ["sh -c unset NODE_OPTIONS", "/bin/sh", ["-c", "unset NODE_OPTIONS; node x.mjs"], unsets("NODE_OPTIONS")],
    ["sh -c unset -v HOME among others", "/bin/sh", ["-c", "unset -v FOO HOME && node x.mjs"], unsets("HOME")],
    ["sh -c export -n", "/bin/bash", ["-c", "export -n IRONTRELLIS_TEST_RUN; node x.mjs"], unsets("IRONTRELLIS_TEST_RUN")],
    ["sh -c HOME=<the real home> node", "/bin/sh", ["-c", "HOME=" + REAL + " node '" + LAUNCHER + "'"], sets("HOME")],
    ["sh -c export HOME=", "/bin/sh", ["-c", "cd /; export HOME=" + REAL + "; exec node x.mjs"], sets("HOME")],
    ["sh -c export CLAUDE_CONFIG_DIR=", "/bin/sh", ["-c", "export CLAUDE_CONFIG_DIR=" + join(REAL, ".claude") + " && node x.mjs"], sets("CLAUDE_CONFIG_DIR")],
    ["sh -c IRONTRELLIS_TEST_RUN=", "/bin/sh", ["-c", "IRONTRELLIS_TEST_RUN=x node x.mjs"], sets("IRONTRELLIS_TEST_RUN")],
    ["sh -c env -u in the string", "/bin/sh", ["-c", "exec /usr/bin/env -u NODE_OPTIONS node x.mjs"], option],
    ["sh -c env - in the string", "/bin/sh", ["-c", "env - node x.mjs"], option],
    ["a bare assignment word", node, ["x.mjs", "HOME=" + REAL], sets("HOME")],
  ]) {
    assert.match(guard.spawnRefusal(command, args, { env: good() }) ?? "", reason, what);
    assert.match(guard.environmentChangeRefusal([command, ...args]) ?? "", reason, what + " (the rule alone)");
  }
  // Nothing runs: three of the forms through the real names, each with a command that would leave a file.
  for (const make of [(a) => ["/usr/bin/env", ["-u", "NODE_OPTIONS", node, ...a]], (a) => ["/usr/bin/env", ["HOME=" + scratch, node, ...a]], (a) => ["/bin/sh", ["-c", "NODE_OPTIONS= '" + node + "' " + a.map((w) => "'" + w.replaceAll("'", "'\\''") + "'").join(" ")]]]) {
    const [args, file] = leaves(), [command, words] = make(args);
    assert.throws(() => guard.spawnSync(command, words, { env: good() }), refused(/^its command line (?:runs env with an option|sets (?:HOME|NODE_OPTIONS) for the child)/), command + " " + words.join(" "));
    assert.equal(existsSync(file), false, command + ": the command did not run");
  }
  // Contrast: env with no option and no guarded name, and a command string that touches none of them, are checked as any start.
  assert.equal(guard.spawnRefusal("/usr/bin/env", ["LC_ALL=C", node, "x.mjs"], { env: good() }), undefined);
  assert.equal(guard.spawnRefusal("/bin/sh", ["-c", "FOO=1 exec node x.mjs"], { env: good() }), undefined);
  assert.equal(guard.spawnRefusal("/bin/sh", ["-c", "echo $HOME; node x.mjs"], { env: good() }), undefined, "reading a name is not setting it");
  // execArgv: child_process reads it for fork alone. Elsewhere it is not the child's flag.
  const bare = without(good(), "NODE_OPTIONS"), flag = { execArgv: [guard.TEST_CONDITION] };
  assert.equal(guard.spawnRefusal(join(root, "forked.mjs"), [], { env: bare, ...flag }, { how: "fork" }), undefined, "fork: execArgv carries the flag");
  for (const how of ["spawn", "spawnSync", "execFile", "execFileSync", undefined]) {
    assert.match(guard.spawnRefusal("/bin/sh", ["-c", "node '" + LAUNCHER + "'"], { env: bare, ...flag }, { how }), /^the child would start without the test condition/, String(how) + ": execArgv is not read");
    assert.match(guard.spawnRefusal(node, [LAUNCHER], { env: bare, ...flag }, { how }), /^the child would start without the test condition/, String(how) + ", node: execArgv is not read");
  }
  for (const name of ["spawn", "spawnSync", "execFile", "execFileSync"]) {
    const [args, file] = leaves();
    assert.throws(() => guard[name](node, args, { env: bare, ...flag }), refused(/without the test condition/), name);
    assert.equal(existsSync(file), false, name + ": the command did not run");
  }
  assert.match(guard.spawnRefusal(join(root, "forked.mjs"), [], { env: bare, execArgv: ["x.mjs", guard.TEST_CONDITION] }, { how: "fork" }), /without the test condition/, "fork: after a script word it is no option");
});

// S3. A path that does not exist yet is resolved through its deepest existing ancestor: a link plus a missing tail hides nothing.
test("S3 (MR-586 addendum 18): a link to the real home with a folder behind it that does not exist yet, a link that leads to a missing folder inside it, and the real home in other letter case with a missing child are the real home; nothing runs", only, () => {
  // A stand-in "real home" under this test's own folder for the account-folder cases, so nothing is looked up under the real ~/.irontrellis.
  const standIn = join(root, "stand-in-home"), who = { ...userInfo(), homedir: standIn };
  mkdirSync(join(standIn, ".irontrellis"), { recursive: true });
  const toStandIn = join(root, "link-s3-stand-in"), dangling = join(root, "link-s3-dangling"), chain = join(root, "link-s3-chain");
  symlinkSync(standIn, toStandIn); symlinkSync(join(standIn, "not-made-yet"), dangling); symlinkSync(toStandIn, chain);
  const inside = /^the child's account home is inside the REAL account home$/;
  assert.equal(guard.deepPhysical(join(toStandIn, "a", "b")), join(standIn, "a", "b"));
  assert.equal(guard.deepPhysical(join(dangling, "c")), join(standIn, "not-made-yet", "c"));
  assert.equal(guard.deepPhysical(join(root, "plain", "missing")), join(root, "plain", "missing"));
  for (const [what, env, reason] of [
    ["HOME = <link>/new-folder", { HOME: join(toStandIn, "new-folder") }, inside],
    ["HOME = <link>/a/b/c, none of it made", { HOME: join(toStandIn, "a", "b", "c") }, inside],
    ["HOME = a link that leads to a missing folder inside it", { HOME: dangling }, inside],
    ["HOME = a folder behind that link", { HOME: join(dangling, "deeper") }, inside],
    ["HOME = a link to a link, then a new folder", { HOME: join(chain, "new-folder") }, inside],
    ["HOME in other letter case with a missing child", { HOME: join(standIn.toUpperCase(), "Missing-Child") }, inside],
    ["HOME in other letter case", { HOME: standIn.toUpperCase() }, /^the child's account home is the REAL account home$/],
    ["a binding preload naming <link>/new-folder", { NODE_OPTIONS: "--import=file:///x/test/support/step1-account-preload.mjs?home=" + encodeURIComponent(join(toStandIn, "new-folder")) + " " + guard.TEST_CONDITION }, inside],
    ["IRONTRELLIS_HOME = <link>/.irontrellis/new-folder", { IRONTRELLIS_HOME: join(toStandIn, ".irontrellis", "new-folder") }, /^the child's IRONTRELLIS_HOME names the REAL account's \.irontrellis folder$/],
    ["IRONTRELLIS_HISTORY behind a link to a link", { IRONTRELLIS_HISTORY: join(chain, ".irontrellis", "projects", "x", "history.jsonl") }, /^the child's IRONTRELLIS_HISTORY names the REAL account's \.irontrellis folder$/],
    ["CODEX_HOME = <link>/.codex (not made)", { CODEX_HOME: join(toStandIn, ".codex") }, /^the child's CODEX_HOME names the REAL account's \.codex folder$/],
    ["CLAUDE_CONFIG_DIR = <link> itself", { CLAUDE_CONFIG_DIR: toStandIn }, /^the child's CLAUDE_CONFIG_DIR is the REAL account home$/],
  ]) assert.match(guard.spawnRefusal(process.execPath, [LAUNCHER, "claude-code", "PreToolUse"], { env: good(env) }, { account: who }) ?? "", reason, what);
  // The real account home itself (no account folder is named): through the real names, nothing runs.
  const toReal = join(root, "link-s3-real"); symlinkSync(REAL, toReal);
  for (const [what, home] of [["<link to the real home>/a folder that does not exist", join(toReal, "it-spawn-guard-no-such-folder", "deeper")], ...(process.platform === "darwin" ? [["the real home in capitals with a missing child", join(REAL.toUpperCase(), "IT-SPAWN-GUARD-NO-SUCH-FOLDER")]] : [])]) {
    const [args, file] = leaves();
    assert.throws(() => guard.spawnSync(process.execPath, args, { env: good({ HOME: home }) }), refused(inside), what);
    assert.equal(existsSync(file), false, what + ": the command did not run");
  }
  // Contrast: a link to a scratch folder with a missing tail is a scratch folder.
  const toScratch = join(root, "link-s3-scratch"); mkdirSync(scratch, { recursive: true }); symlinkSync(scratch, toScratch);
  assert.equal(guard.spawnRefusal(process.execPath, ["x.mjs"], { env: good({ HOME: join(toScratch, "new-folder"), IRONTRELLIS_HOME: join(toScratch, ".irontrellis") }) }, { account: who }), undefined);
});

// S4. The working folder and a --dir argument are paths the product reads; three more variables are (the list is asserted, and
// each name gets every spelling, in the row "a scratch HOME does not excuse another variable" above).
test("S4 (MR-586 addendum 18): a child whose working folder or --dir argument is the real account home or one of the real account's folders is refused, as CLAUDE_PLUGIN_ROOT, CLAUDE_CODE_PLUGIN_CACHE_DIR and CLAUDE_PROJECT_DIR are; nothing runs", only, () => {
  const standIn = join(root, "stand-in-home-s4"), who = { ...userInfo(), homedir: standIn };
  for (const folder of guard.ACCOUNT_FOLDERS) mkdirSync(join(standIn, folder), { recursive: true });
  mkdirSync(join(standIn, "work", "checkout"), { recursive: true });
  const link = join(root, "link-s4"); symlinkSync(standIn, link);
  const node = process.execPath, at = (options, args = ["x.mjs"]) => guard.spawnRefusal(node, args, { env: good(), ...options }, { account: who }) ?? "";
  // The working folder.
  assert.match(at({ cwd: standIn }), /^the child's working folder is the REAL account home$/);
  for (const folder of guard.ACCOUNT_FOLDERS) {
    const named = new RegExp("^the child's working folder names the REAL account's " + folder.replace(".", "\\.") + " folder$");
    assert.match(at({ cwd: join(standIn, folder) }), named, folder);
    assert.match(at({ cwd: join(link, folder, "inside") }), named, folder + " through a link, a folder not made");
    assert.match(at({ cwd: new URL("file://" + join(standIn, folder)) }), named, folder + " as a URL");
  }
  assert.equal(at({ cwd: join(standIn, "work", "checkout") }), "", "a checkout elsewhere inside the home is not an account folder");
  assert.equal(at({ cwd: scratch }), "");
  // A --dir argument: two words, one word, inside a command string, relative to the working folder.
  const dir = /^the child's --dir argument names the REAL account's \.irontrellis folder$/;
  assert.match(at({}, [LAUNCHER, "init", "--dir", join(standIn, ".irontrellis")]), dir);
  assert.match(at({}, [LAUNCHER, "install", "claude-code", "--dir=" + join(link, ".irontrellis", "x")]), dir);
  assert.match(at({ cwd: join(standIn, "work") }, [LAUNCHER, "init", "--dir", "../.irontrellis"]), dir, "relative to the working folder");
  assert.match(guard.spawnRefusal("/bin/sh", ["-c", "irontrellis-hook init --dir '" + join(standIn, ".irontrellis") + "'"], { env: good() }, { account: who }) ?? "", dir, "in a command string");
  assert.match(guard.spawnRefusal("/bin/sh", ["-c", "irontrellis-hook init --dir=" + join(standIn, ".claude")], { env: good() }, { account: who }) ?? "", /^the child's --dir argument names the REAL account's \.claude folder$/);
  assert.match(at({}, [LAUNCHER, "init", "--dir", standIn]), /^the child's --dir argument is the REAL account home$/);
  assert.equal(at({}, [LAUNCHER, "init", "--dir", join(standIn, "work", "checkout")]), "");
  assert.equal(at({}, [LAUNCHER, "init", "--dir", join(scratch, "project")]), "");
  // The three variables, each once here by name (every spelling of each: the row above).
  for (const name of ["CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PROJECT_DIR"]) {
    assert.ok(guard.ACCOUNT_PATH_NAMES.includes(name), name);
    assert.match(guard.spawnRefusal(node, ["x.mjs"], { env: good({ [name]: join(standIn, ".claude", "plugins", "cache") }) }, { account: who }) ?? "", new RegExp("^the child's " + name + " names the REAL account's \\.claude folder$"), name);
    assert.equal(guard.spawnRefusal(node, ["x.mjs"], { env: good({ [name]: join(standIn, "work", "checkout") }) }, { account: who }), undefined, name + ": a checkout inside the home");
  }
  // Through the real names with the real account: nothing runs (the real home as the working folder; no account folder is entered).
  for (const [what, options, extra, reason] of [
    ["cwd = the real home", { cwd: REAL }, [], /^the child's working folder is the REAL account home$/],
    ["--dir = the real state folder", {}, ["--dir", join(REAL, ".irontrellis")], dir],
    ["CLAUDE_CODE_PLUGIN_CACHE_DIR under the real ~/.claude", { env: good({ CLAUDE_CODE_PLUGIN_CACHE_DIR: join(REAL, ".claude", "plugins", "cache") }) }, [], /^the child's CLAUDE_CODE_PLUGIN_CACHE_DIR names the REAL account's \.claude folder$/],
  ]) {
    const [args, file] = leaves();
    assert.throws(() => guard.spawnSync(node, [...args, ...extra], { env: good(), ...options }), refused(reason), what);
    assert.equal(existsSync(file), false, what + ": the command did not run");
  }
});

test("coverage: no file under packages/hooks/test starts a process but through the guard (every import of node:child_process, by name)", () => {
  // The files that may name a process-starting module themselves, and why. Anything else fails this row.
  const allowed = new Map([
    ["support/spawn-guard.mjs", "the guard itself"],
    ["support/step1-process-preload.mjs", "a preload that runs INSIDE an already started hook process and wraps its child_process; it starts only node -e sleepers"],
    ["step1-worker.test.mjs", "the default import it patches (execFile) to observe the product's own /bin/ps call in this process; its starts use the guard's names"],
    ["bounded-child.test.mjs", "text of node -e one-liners (sleepers), started through support/bounded-child.mjs"],
    ["support/spawn-scan.mjs", "the coverage row's own patterns (names are assembled from pieces; it starts nothing and imports nothing)"],
    ["support/step1-terminal-driver.py", "the pseudo-terminal driver: it runs the command line a GUARDED node start gave it (support/step1-real-install.mjs, g5-launcher-owner.test.mjs), on a disposable account only"],
    ["support/install-dialogue.py", "a terminal with a separate standard output: it runs the command line a GUARDED node start gave it (install-dialogue-disposable.test.mjs), on a disposable account only"],
    ["support/step1b-check.py", "run by hand: starts cc, the C reference programs and the node cross scripts, whose own starts go through the guard"],
    ["support/step1b-reply-cross.py", "run by hand: starts a C reference program"],
    ["support/step1b-verdict-cross.py", "run by hand: starts a C reference program"],
  ]);
  const files = readdirSync(HERE, { recursive: true }).map((f) => String(f).split(sep).join("/")).filter((f) => /\.(mjs|js|cjs|ts|py)$/.test(f) && !f.includes("node_modules/") && !f.startsWith("fixtures/")).sort();
  assert.ok(files.length > 200 && files.includes("route.test.mjs") && files.includes("support/win-shell.mjs"), "the listing is the test folder (" + files.length + " files)");
  const direct = [], through = [];
  for (const f of files) {
    const source = readFileSync(join(HERE, f), "utf8");
    if (f === "spawn-guard.test.mjs") continue; // names the module in its own patterns
    if (/["']node:child_process["']|["']child_process["']|process\.binding\(|\bsubprocess\b|\bos\.(?:system|exec[lv]p?e?|posix_spawn|popen)\b/.test(source) && !(f === "support/seams-live.mjs")) direct.push(f);
    if (/from "\.\/(?:support\/)?spawn-guard\.mjs"|import\("\.\/(?:support\/)?spawn-guard\.mjs"\)/.test(source)) through.push(f);
  }
  assert.deepEqual(direct, [...allowed.keys()].sort((a, b) => (a < b ? -1 : 1)).filter((f) => direct.includes(f)), "files that start processes outside the guard and the allowed list: " + direct.filter((f) => !allowed.has(f)).join(", "));
  for (const f of direct) assert.ok(allowed.has(f), f);
  // (MR-586 addendum 19, S6) The name above is read as written. Every other spelling is read here (support/spawn-scan.mjs): the name
  // split, escaped, joined or built from codes; a dynamic import or require of anything but a plain string; a require made at
  // run time, the built-in loader by name, the process binding and the internal binding names; code from text; worker_threads and cluster; and a
  // file that imports or re-exports one of the files that name the module. Anything it finds fails this row, unless the file is
  // named below with the rule and the reason (and the rule still fires there: a stale entry fails too).
  const NAMES_OK = new Set([...allowed.keys(), "spawn-guard.test.mjs", "support/seams-live.mjs"]);
  const dyn = "a dynamic import or require of a constant path of the product's own dist, a URL built from import.meta.url or a plain variable that holds one; it cannot name a node: module";
  const codes = "a constant character code (a backslash, a quote, a curly apostrophe) in a test of a path or text";
  const exemptions = new Map([
    ["support/spawn-scan.mjs", { rules: ["makes-a-require", "module-loader-internals", "name-built-from-codes"], why: "the scanner's own patterns, assembled from pieces" }],
    ["support/seams-live.mjs", { rules: ["makes-a-require"], why: "a require made at run time loads Core's test-seams module by its package name" }],
    ["drain-bound.test.mjs", { rules: ["makes-a-require"], why: "a require made at run time, called with the file system module's name only" }],
    ["custody.test.mjs", { rules: ["dynamic-import-not-a-plain-string", "dynamic-require-not-a-plain-string"], why: "the text of a child program that imports dist/index.js by its absolute path" }],
    ["guard-native-feeder.test.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: "the text of a node -e program that imports two dist modules by URL" }],
    ["step1-hook-timing.test.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["step1-limit.test.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["step1-pins.test.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["support/account-start-pack.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["support/lost-route-driver.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["support/step1-harness.mjs", { rules: ["dynamic-import-not-a-plain-string"], why: dyn }],
    ["support/command-messages.mjs", { rules: ["makes-a-require"], why: "a require made at run time loads the TypeScript parser by name, to read sources; it starts nothing" }],
    ["f-c-win32-hook-route.test.mjs", { rules: ["name-built-from-codes"], why: codes }],
    ["mr458-win32-guard-paths.test.mjs", { rules: ["name-built-from-codes"], why: codes }],
    ["mr545-account-path.test.mjs", { rules: ["name-built-from-codes"], why: codes }],
    ["route.test.mjs", { rules: ["name-built-from-codes"], why: codes }],
  ]);
  // Files that are the process names themselves: what another file may not import or re-export (the guard and the scanner are the ways in).
  const aliasTargets = new Set([...allowed.keys()].filter((f) => f !== "support/spawn-guard.mjs" && f !== "support/spawn-scan.mjs"));
  const unread = [], used = new Set();
  for (const f of files) {
    const source = readFileSync(join(HERE, f), "utf8");
    let forms = scan.processForms(source);
    if (NAMES_OK.has(f)) forms = forms.filter((r) => !/^names-the-module/.test(r) && r !== "python-or-shell-start");
    const exempt = exemptions.get(f);
    for (const rule of exempt?.rules ?? []) { assert.ok(forms.includes(rule), f + ": the exemption for " + rule + " is stale (the rule no longer fires there)"); used.add(f); }
    forms = forms.filter((r) => !(exempt?.rules ?? []).includes(r));
    if (forms.length > 0) unread.push(f + ": " + forms.join(", "));
    if (!NAMES_OK.has(f)) for (const target of scan.resolveSpecifiers(source, f)) if (aliasTargets.has(target)) unread.push(f + ": imports or re-exports " + target + ", a file that names the process module");
  }
  assert.deepEqual(unread, [], "files that reach a process-starting module in a spelling the guard does not allow: " + unread.join("; "));
  assert.equal(used.size, exemptions.size, "every exemption names a file that exists");
  assert.doesNotMatch(readFileSync(join(HERE, "spawn-guard.test.mjs"), "utf8"), /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*)["'](?:node:)?child_process["']/, "this file imports no process module");
  // The Python terminal driver forks a pseudo-terminal child; it is started only by a guarded node start that carries its command line.
  assert.match(readFileSync(join(HERE, "support/step1-terminal-driver.py"), "utf8"), /pty\.fork\(\)/);
  assert.ok(through.length >= 80, "the files that start processes import the guard (" + through.length + ")");
  // step1-worker.test.mjs: the one mixed file. Its named imports come from the guard; the default import starts nothing.
  const worker = readFileSync(join(HERE, "step1-worker.test.mjs"), "utf8");
  assert.match(worker, /^import \{ spawn, spawnSync \} from "\.\/support\/spawn-guard\.mjs";$/m);
  assert.deepEqual(worker.match(/cpMutable\.\w+/g).filter((u) => u !== "cpMutable.execFile"), [], "the default import is used for execFile's replacement alone");
});

test("coverage scan (S6): the scanner fires on every spelling of a way to a process-starting module, with the rule that names it, and on no clean source", () => {
  const data = JSON.parse(readFileSync(join(HERE, "fixtures", "spawn-scan", "spellings.json"), "utf8"));
  assert.ok(data.spellings.length >= 25, "the spellings are read (" + data.spellings.length + ")");
  const rules = new Set();
  for (const { rule, what, source } of data.spellings) {
    const fired = scan.processForms(source);
    assert.ok(fired.includes(rule), what + ": rule " + rule + " did not fire (fired: " + fired.join(", ") + ")");
    rules.add(rule);
  }
  for (const rule of ["names-the-module", "makes-a-require", "dynamic-import-not-a-plain-string", "dynamic-require-not-a-plain-string", "builtin-by-name-at-run-time", "internal-binding", "worker-or-cluster", "code-from-text", "module-loader-internals", "name-built-from-codes", "python-or-shell-start"]) assert.ok(rules.has(rule), "a spelling for " + rule);
  // The name built from pieces is not in the file as written: only the normalized reading finds it.
  for (const what of ["dynamic import, name split by +", "dynamic import, name in a template", "name joined from an array", "name with a hex escape", "name with a unicode escape", "name through concat"]) {
    const { source } = data.spellings.find((s) => s.what === what);
    assert.ok(!scan.processForms(source).includes("names-the-module-as-written"), what + ": the name is not there as written");
  }
  for (const source of data.clean) assert.deepEqual(scan.processForms(source), [], "a clean source: " + source.slice(0, 40));
});

test("coverage scan (S6): a file that imports or re-exports a file that names the process module is found by where the specifier lands", () => {
  const data = JSON.parse(readFileSync(join(HERE, "fixtures", "spawn-scan", "spellings.json"), "utf8"));
  for (const { what, importer, source, target } of data.aliases) assert.deepEqual(scan.resolveSpecifiers(source, importer), [target], what);
  assert.deepEqual(scan.resolveSpecifiers('import { a } from "../x.mjs"; import("./y.mjs"); import b from "node:fs"; import c from "#test-seams";', "support/z.mjs"), ["x.mjs", "support/y.mjs"]);
});

test("home guard (S5): in-process product code that reads a state home, account home or config folder at or inside the real home is refused; a scratch folder is not", only, async () => {
  // The guard is in support/seams-live.mjs, which every in-process use of the product loads under the test condition: loading it installs it.
  await import("./support/seams-live.mjs");
  const homeGuard = process[Symbol.for("irontrellis.test.home-guard")];
  assert.ok(homeGuard !== undefined, "installed by support/seams-live.mjs");
  const stand = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-home-guard-")))), real = join(stand, "real-home"), scratchHome = join(stand, "scratch");
  mkdirSync(join(real, ".irontrellis"), { recursive: true }); mkdirSync(scratchHome);
  const link = join(stand, "link-to-real"); symlinkSync(real, link);
  const view = (env) => homeGuard.watchEnvironment(env, real);
  const refusal = (reason) => (error) => { assert.equal(error.name, "HomeGuardRefusal"); assert.equal(error.code, "HOME_GUARD_REFUSED"); assert.match(error.reason, reason); assert.match(error.message, /Refused\.$/); return true; };
  const names = ["HOME", "USERPROFILE", "IRONTRELLIS_HOME", "IRONTRELLIS_HISTORY", "CLAUDE_CONFIG_DIR", "CODEX_HOME"];
  assert.deepEqual([...homeGuard.WATCHED_NAMES], names);
  for (const name of names) {
    for (const [what, value, reason] of [
      ["the real home", real, /^it is the REAL account home$/],
      ["the real home in capitals", real.toUpperCase(), /^it is the REAL account home$/],
      ["a folder inside it", join(real, ".irontrellis"), /^it is inside the REAL account home$/],
      ["a folder inside it that does not exist yet", join(real, ".irontrellis", "new-folder"), /^it is inside the REAL account home$/],
      ["a link to the real home", link, /^it is the REAL account home$/],
      ["a link to the real home with a new folder behind it", join(link, ".claude", "new"), /^it is inside the REAL account home$/],
    ]) assert.throws(() => view({ [name]: value })[name], refusal(reason), name + ": " + what);
    assert.equal(view({ [name]: scratchHome })[name], scratchHome, name + ": a scratch folder");
    assert.equal(view({ [name]: real + "-sibling" })[name], real + "-sibling", name + ": a sibling whose name only begins alike");
    assert.equal(view({})[name], undefined, name + ": unset is not a read of a home");
    assert.equal(view({ [name]: "" })[name], "", name + ": empty is not a read of a home");
  }
  assert.equal(view({ PATH: real })["PATH"], real, "a name that is not a home is not watched");
  assert.equal(homeGuard.realHomeRefusal(real, real), "it is the REAL account home");
  const unwatched = homeGuard.watchEnvironment({ HOME: real }, real, () => true);
  assert.equal(unwatched.HOME, real, "the skip (the disposable account) reads it");
  // The exception is the guard's own, word for word: Linux, the selection, a listed name, one home for both variables.
  const who = { username: "ithooks2", uid: 1002 }, ok = { ROUTE_LAUNCH_ROWS: "disposable-account", HOME: "/home/ithooks2", STEP1_REAL_INSTALL_HOME: "/home/ithooks2" };
  assert.equal(homeGuard.exempt(ok, "linux", who), true);
  assert.equal(homeGuard.exempt(ok, "linux", who), guard.disposableAccount(ok, "linux", who));
  for (const [what, env, platform, account] of [
    ["macOS", ok, "darwin", who], ["no selection", { ...ok, ROUTE_LAUNCH_ROWS: "" }, "linux", who], ["a name not on the list", ok, "linux", { username: "alice", uid: 1002 }],
    ["root", ok, "linux", { username: "ithooks2", uid: 0 }], ["another home", { ...ok, HOME: "/home/alice" }, "linux", who], ["the two homes differ", { ...ok, STEP1_REAL_INSTALL_HOME: "/home/ithooks2/x" }, "linux", who],
  ]) { assert.equal(homeGuard.exempt(env, platform, account), false, what); assert.equal(guard.disposableAccount(env, platform, account), false, what + " (the spawn guard agrees)"); }
  // Live: in this process, a read is refused. Nothing is created.
  {
    const had = { ...process.env };
    try {
      process.env.IRONTRELLIS_HOME = join(REAL, ".irontrellis", "never-created");
      assert.throws(() => process.env.IRONTRELLIS_HOME, refusal(/^it is inside the REAL account home$/));
      process.env.IRONTRELLIS_HOME = scratch;
      assert.equal(process.env.IRONTRELLIS_HOME, scratch);
    } finally { if (had.IRONTRELLIS_HOME === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = had.IRONTRELLIS_HOME; }
    const homeBefore = had.HOME;
    try {
      process.env.HOME = REAL;
      assert.throws(() => process.env.HOME, refusal(/^it is the REAL account home$/));
      assert.throws(() => homedir(), refusal(/^it is the REAL account home$/));
    } finally { process.env.HOME = homeBefore; }
    assert.equal(process.env.HOME, homeBefore);
  }
});

test("spawn guard (h): the plugin launcher is recognised by its content or real path, so a copy, a link or an edited copy under another name is refused as launch.sh is", only, () => {
  const launcher = fileURLToPath(new URL("../../../plugins/irontrellis/scripts/launch.sh", import.meta.url));
  assert.ok(existsSync(launcher), "the launcher is in this checkout");
  const dir = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-launcher-copy-"))));
  const copy = join(dir, "start-hook.sh"), soft = join(dir, "hook-link"), hard = join(dir, "hook-hard"), edited = join(dir, "run.txt"), other = join(dir, "other.sh");
  copyFileSync(launcher, copy); symlinkSync(launcher, soft);
  try { linkSync(launcher, hard); } catch { linkSync(copy, hard); } // a hard link across devices is not allowed everywhere: then the copy's own (content decides)
  writeFileSync(edited, readFileSync(launcher, "latin1") + "# a trailing comment\n", "latin1");
  writeFileSync(other, "#!/bin/sh\nexec /usr/bin/true\n");
  const clean = /^it starts its child in a clean environment \(launch\.sh, or an installed entry's env -i\), which cannot carry the test condition; it runs only on a disposable Linux account/;
  const plainRefused = /^a plain \(tool\) start may not name the plugin launcher, by its content or real path \(/;
  const name = (file) => file.split(sep).pop();
  for (const file of [copy, soft, hard, edited]) {
    assert.ok(!/launch\.sh/.test(file), name(file) + ": the name does not say launch.sh");
    assert.match(guard.spawnRefusal("/bin/sh", [file, "PreToolUse"], { env: good() }) ?? "", clean, name(file) + ": checked start, as an argument");
    assert.match(guard.spawnRefusal(file, ["PreToolUse"], { env: good() }) ?? "", clean, name(file) + ": checked start, as the command");
    assert.match(guard.spawnRefusal("/bin/sh", ["-c", "cd " + dir + " && exec " + file + " SessionStart"], { env: good() }) ?? "", clean, name(file) + ": inside a command string");
    assert.match(guard.spawnRefusal("/bin/sh", [file], { env: good() }, { plain: true }) ?? "", plainRefused, name(file) + ": plain");
    assert.match(guard.spawnRefusal("/bin/sh", ["-c", "exec " + file], { env: good() }, { plain: true }) ?? "", plainRefused, name(file) + ": plain, inside a command string");
  }
  assert.match(guard.spawnRefusal("/bin/sh", [name(copy)], { env: good(), cwd: dir }) ?? "", clean, "a relative name, against the working folder");
  // Contrast: another script, and the same names with no launcher behind them, are not the launcher.
  assert.equal(guard.spawnRefusal("/bin/sh", [other], { env: good() }), undefined, "another script");
  assert.equal(guard.spawnRefusal("/bin/sh", [other], { env: good() }, { plain: true }), undefined, "another script, plain");
  assert.equal(guard.spawnRefusal("/bin/sh", [join(dir, "no-such-file.sh")], { env: good() }), undefined, "a name with no file behind it");
  assert.equal(guard.isLauncherFile(launcher), true);
  assert.equal(guard.isLauncherFile(other), false);
  assert.equal(guard.isLauncherFile(dir), false, "a folder");
  // The launcher by its real path with the old name test as before.
  assert.match(guard.spawnRefusal("/bin/sh", [launcher], { env: good() }) ?? "", clean, "launch.sh itself, as before");
});

// ---- MR-586 AC-09 (Fable review of af9086ec): F1, F2, F3, F6, F7, F8 ----
const HOME_GUARD_KEY = Symbol.for("irontrellis.test.home-guard");
const homeRefusal = (reason, name) => (error) => { assert.equal(error.name, "HomeGuardRefusal", String(error)); assert.equal(error.code, "HOME_GUARD_REFUSED"); assert.match(error.reason, reason); if (name !== undefined) assert.match(error.message, new RegExp("read " + name.replace(/[().]/g, "\\$&") + ":")); return true; };
/** Installs a home guard on stand-ins for process and os (the live ones are not touched): { proc, osModule }. */
async function standIns({ platform = "linux", env = {}, account = { username: "ithooks2", uid: 1002, homedir: "/home/ithooks2" } } = {}) {
  await import("./support/seams-live.mjs");
  const proc = { platform, env: { PATH: "/usr/bin", ...env } }, osModule = { homedir: () => account.homedir, userInfo: () => ({ ...account }) };
  process[HOME_GUARD_KEY].install({ proc, osModule });
  return { proc, osModule, account };
}
const DISPOSABLE = { ROUTE_LAUNCH_ROWS: "disposable-account", HOME: "/home/ithooks2", STEP1_REAL_INSTALL_HOME: "/home/ithooks2" };

test("home guard (F1): on the addendum 14 account (stand-in platform and account) a read of HOME, os.homedir(), a spread of the environment and the spawn guard's own disposableAccount(process.env) all return; nothing recurses", only, async () => {
  const { proc, osModule, account } = await standIns({ env: DISPOSABLE });
  assert.equal(proc.env.HOME, "/home/ithooks2");
  assert.equal(osModule.homedir(), "/home/ithooks2");
  assert.equal({ ...proc.env }.HOME, "/home/ithooks2");
  assert.equal(guard.disposableAccount(proc.env, "linux", account), true);
  assert.equal(osModule.userInfo().homedir, "/home/ithooks2");
  assert.equal(proc.env.PATH, "/usr/bin");
  // Contrast: the same stand-ins with ONE of the four conditions missing refuse the same read, by name, with no recursion (RangeError).
  for (const [what, env, who] of [
    ["a name not on the list", DISPOSABLE, { username: "alice", uid: 1002, homedir: "/home/ithooks2" }],
    ["no selection", { ...DISPOSABLE, ROUTE_LAUNCH_ROWS: "" }, undefined],
    ["the two homes differ", { ...DISPOSABLE, STEP1_REAL_INSTALL_HOME: "/home/ithooks2/x" }, undefined],
  ]) {
    const refusedOne = await standIns({ env, ...(who === undefined ? {} : { account: who }) });
    assert.throws(() => refusedOne.proc.env.HOME, homeRefusal(/^it is the REAL account home$/, "HOME"), what + ": env");
    assert.throws(() => refusedOne.osModule.homedir(), homeRefusal(/^it is the REAL account home$/, "os.homedir()"), what + ": os.homedir()");
    assert.throws(() => ({ ...refusedOne.proc.env }), homeRefusal(/^it is the REAL account home$/), what + ": a spread");
  }
});

test("home guard (F2): the platform is captured when the guard installs; a later assignment to process.platform does not switch it off", only, async () => {
  const { proc, osModule } = await standIns({ platform: "darwin", env: { HOME: "/home/ithooks2" } });
  assert.throws(() => proc.env.HOME, homeRefusal(/^it is the REAL account home$/, "HOME"), "before");
  proc.platform = "win32";
  assert.throws(() => proc.env.HOME, homeRefusal(/^it is the REAL account home$/, "HOME"), "after the platform is set to win32: env");
  assert.throws(() => osModule.homedir(), homeRefusal(/^it is the REAL account home$/, "os.homedir()"), "after the platform is set to win32: os.homedir()");
  // Live: the real process, the way mr458-win32-guard-paths.test.mjs sets it around a product call.
  const platformWas = Object.getOwnPropertyDescriptor(process, "platform"), homeWas = process.env.HOME;
  try {
    Object.defineProperty(process, "platform", { value: "win32", configurable: true });
    process.env.HOME = REAL;
    assert.throws(() => process.env.HOME, homeRefusal(/^it is the REAL account home$/, "HOME"), "live: process.platform is win32");
    assert.throws(() => homedir(), homeRefusal(/^it is the REAL account home$/, "os.homedir()"), "live: os.homedir()");
  } finally { Object.defineProperty(process, "platform", platformWas); process.env.HOME = homeWas; }
  assert.equal(process.env.HOME, homeWas);
});

test("home guard (F3): the five path names the spawn guard also checks are refused at the real home or its own folders; a checkout inside the home is not; os.userInfo() is left alone", only, async () => {
  const stand = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-home-guard-f3-")))), real = join(stand, "real-home");
  mkdirSync(join(real, ".irontrellis"), { recursive: true }); mkdirSync(join(real, "work", "checkout"), { recursive: true });
  const account = { username: "someone", uid: 501, homedir: real };
  const { osModule } = await standIns({ platform: "darwin", account });
  assert.deepEqual(osModule.userInfo(), account, "os.userInfo() is not wrapped: product code reads its homedir in more than 300 passing rows");
  const homeGuard = process[HOME_GUARD_KEY];
  assert.deepEqual([...homeGuard.WATCHED_PATH_NAMES], ["IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_WITNESS_POLICY", "CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR"]);
  for (const name of guard.ACCOUNT_PATH_NAMES.filter((n) => !homeGuard.WATCHED_NAMES.includes(n))) assert.ok(homeGuard.WATCHED_PATH_NAMES.includes(name), name + " is watched as the spawn guard checks it");
  const view = (env) => homeGuard.watchEnvironment(env, real);
  for (const name of homeGuard.WATCHED_PATH_NAMES) {
    assert.throws(() => view({ [name]: real })[name], homeRefusal(/^it is the REAL account home$/, name), name + ": the real home");
    for (const folder of guard.ACCOUNT_FOLDERS) assert.throws(() => view({ [name]: join(real, folder, "x") })[name], homeRefusal(new RegExp("^it is inside the REAL account's own folder " + folder.replace(".", "\\.") + "$"), name), name + ": inside " + folder);
    const checkout = join(real, "work", "checkout");
    assert.equal(view({ [name]: checkout })[name], checkout, name + ": a checkout inside the home is not refused");
    assert.equal(view({ [name]: stand })[name], stand, name + ": a scratch folder");
  }
});

test("spawn guard (F7): the real-home and account-path rules run before any file is read; a file inside the real account's own folders is never read", only, () => {
  const stand = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-no-read-")))), real = join(stand, "real-home"), account = { ...userInfo(), homedir: real };
  mkdirSync(join(real, ".irontrellis"), { recursive: true });
  const secret = join(real, ".irontrellis", "history.sh"), elsewhere = join(stand, "elsewhere.sh");
  writeFileSync(secret, "#!/bin/sh\n"); copyFileSync(fileURLToPath(new URL("../../../plugins/irontrellis/scripts/launch.sh", import.meta.url)), elsewhere);
  const reads = [], originals = {};
  const watch = () => { for (const name of ["readFileSync", "openSync", "createReadStream"]) { originals[name] = fsDefault[name]; fsDefault[name] = function (...a) { reads.push(String(a[0])); return originals[name].apply(this, a); }; } };
  const unwatch = () => { for (const name of Object.keys(originals)) fsDefault[name] = originals[name]; };
  const inside = () => reads.filter((r) => r === real || r.startsWith(real + sep));
  const ask = (...a) => { reads.length = 0; watch(); try { return guard.spawnRefusal(a[0], a[1], a[2], { account, ...a[3] }) ?? ""; } finally { unwatch(); } };
  for (const [what, args, options, reason] of [
    ["IRONTRELLIS_HOME assigned in a command string", ["-c", "IRONTRELLIS_HOME=" + secret + " true"], { env: good() }, /^its command line sets IRONTRELLIS_HOME for the child/],
    ["--dir= in a command string", ["-c", "true --dir=" + secret], { env: good() }, /^the child's --dir argument names the REAL account's \.irontrellis folder$/],
    ["IRONTRELLIS_HOME in the environment", ["-c", "true " + secret], { env: good({ IRONTRELLIS_HOME: secret }) }, /^the child's IRONTRELLIS_HOME names the REAL account's \.irontrellis folder$/],
    ["a bare word that names the file, no path rule applies", [secret], { env: good() }, /^it names a file inside the REAL account's own \.irontrellis folder \(.*\), which the guard does not read$/],
    ["the same inside a command string", ["-c", "sh " + secret], { env: good() }, /^it names a file inside the REAL account's own \.irontrellis folder/],
  ]) {
    assert.match(ask("/bin/sh", args, options), reason, what);
    assert.deepEqual(inside(), [], what + ": nothing inside the real home was read");
  }
  assert.match(ask("/bin/sh", [secret], { env: good() }, { plain: true }), /^a plain \(tool\) start names a file inside the REAL account's own \.irontrellis folder/, "plain");
  assert.deepEqual(inside(), [], "plain: nothing inside the real home was read");
  // Contrast: the same watch sees a read of a launcher copy outside the home (the spy works, and that file is still compared).
  assert.match(ask("/bin/sh", [elsewhere], { env: good() }), /^it starts its child in a clean environment/, "a launcher copy outside the home is the launcher");
  assert.ok(reads.some((r) => r === elsewhere), "its content was read: " + reads.join(", "));
});

test("spawn guard (F6): a command word of more than 8192 characters and a text file of more than 1 MiB that would be checked as a possible launcher are refused, not skipped; a program and a word at the limit are not", only, () => {
  const dir = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-limits-"))));
  const launcher = fileURLToPath(new URL("../../../plugins/irontrellis/scripts/launch.sh", import.meta.url));
  const padded = join(dir, "padded.sh"), bigText = join(dir, "big.txt"), bigBinary = join(dir, "big.bin"), atLimit = join(dir, "at-limit.txt");
  writeFileSync(padded, readFileSync(launcher, "latin1") + "#" + "x".repeat((1 << 20) + 10) + "\n", "latin1");
  writeFileSync(bigText, "a line\n".repeat(200_000)); writeFileSync(bigBinary, Buffer.alloc((1 << 20) + 10)); writeFileSync(atLimit, "x".repeat(1 << 20));
  const ask = (args, context) => guard.spawnRefusal("/bin/sh", args, { env: good() }, context) ?? "";
  const longWord = "exec true #" + "x".repeat(8200), word8192 = ("true #" + "x".repeat(8192)).slice(0, 8192);
  assert.match(ask(["-c", longWord]), /^it has a command word of 8211 characters \(more than 8192\), which is not searched for the plugin launcher$/);
  assert.match(ask(["-c", longWord], { plain: true }), /^a plain \(tool\) start has a command word of 8211 characters/);
  assert.equal(word8192.length, 8192);
  assert.equal(ask(["-c", word8192]), "", "a word of exactly 8192 characters");
  for (const file of [padded, bigText]) {
    assert.match(ask([file]), /^it names a text file of \d+ bytes \(more than 1048576\), too large to compare with the plugin launcher/, file.split(sep).pop() + ": checked");
    assert.match(ask(["-c", "exec " + file], { plain: true }), /^a plain \(tool\) start names a text file of \d+ bytes/, file.split(sep).pop() + ": plain");
  }
  assert.equal(ask([bigBinary]), "", "a program (a NUL byte in its head) over 1 MiB is not a script");
  assert.equal(ask([atLimit]), "", "a text file of exactly 1 MiB is compared, and is not the launcher");
  assert.equal(ask([process.execPath, "--version"]), "", "the node program itself");
});

test("spawn guard (F8): the launcher is recognised by each of its path, its inode, its bytes and its two distinctive lines alone, and the size limit does not hide the first two", only, () => {
  const dir = realpathSync.native(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "it-branches-"))));
  const target = join(dir, "target.txt"), soft = join(dir, "soft"), hard = join(dir, "hard"), copy = join(dir, "copy"), other = join(dir, "other"), lines = join(dir, "lines"), oneLine = join(dir, "one-line"), big = join(dir, "big"), bigSoft = join(dir, "big-soft");
  writeFileSync(target, "not the launcher, and has none of its lines\n"); writeFileSync(other, "something else entirely\n");
  symlinkSync(target, soft); linkSync(target, hard); copyFileSync(target, copy);
  const text = readFileSync(fileURLToPath(new URL("../../../plugins/irontrellis/scripts/launch.sh", import.meta.url)), "latin1");
  const two = ["registration_required() {", "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c"];
  writeFileSync(lines, "# an edited copy\n" + two.join("\n") + "\n"); writeFileSync(oneLine, two[0] + "\n");
  assert.ok(two.every((l) => text.includes(l)), "the two lines are the launcher's");
  writeFileSync(big, "x".repeat((2 << 20))); symlinkSync(big, bigSoft);
  const none = { real: undefined, dev: undefined, ino: undefined, sha: undefined };
  const st = statSync(target), sha = createHashOf(target);
  const identity = { path: { ...none, real: realpathSync.native(target) }, inode: { ...none, dev: st.dev, ino: st.ino }, bytes: { ...none, sha } };
  // Path alone: a link to the file, but not a copy of it, and not another file.
  assert.equal(guard.isLauncherFile(soft, identity.path), true, "path: a link");
  assert.equal(guard.isLauncherFile(copy, identity.path), false, "path: a copy is not it");
  assert.equal(guard.isLauncherFile(other, identity.path), false, "path: another file");
  assert.equal(guard.isLauncherFile(soft, none), false, "no identity: the link is nothing");
  // Inode alone: a hard link, not a copy.
  assert.equal(guard.isLauncherFile(hard, identity.inode), true, "inode: a hard link");
  assert.equal(guard.isLauncherFile(copy, identity.inode), false, "inode: a copy has another inode");
  assert.equal(guard.isLauncherFile(hard, none), false, "no identity: the hard link is nothing");
  // Bytes alone: a copy, whatever its path or inode.
  assert.equal(guard.isLauncherFile(copy, identity.bytes), true, "bytes: a copy");
  assert.equal(guard.isLauncherFile(other, identity.bytes), false, "bytes: another file");
  assert.equal(guard.isLauncherFile(copy, none), false, "no identity: the copy is nothing");
  // The two lines alone: both, not one.
  assert.equal(guard.isLauncherFile(lines, none), true, "lines: both");
  assert.equal(guard.isLauncherFile(oneLine, none), false, "lines: one is not enough");
  // F6: the size limit comes after the path and inode tests, so a file over 1 MiB that IS the launcher is still found.
  const bigIdentity = { ...none, real: realpathSync.native(big) };
  assert.equal(guard.isLauncherFile(bigSoft, bigIdentity), true, "path, over 1 MiB");
  assert.equal(guard.isLauncherFile(bigSoft, none), false, "no identity, over 1 MiB: content is not compared");
});
function createHashOf(file) { return createHash("sha256").update(readFileSync(file)).digest("hex"); }
