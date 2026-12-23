// verify-install --confirmed-install (MR-545 addenda 03, 12 and 14): the rule that lets the mode start, and its terminal
// driver. The mode itself is never started here: the rule is a function over made-up accounts, and the driver is run
// against a stand-in command that asks the way the product asks and touches no account.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HOST_SESSION_MARKERS, PTY_DRIVER, confirmedInstallRefusals } from "./verify-install-confirmed.mjs";

const HOME = "/home/vi-disposable";
const opt = (over = {}) => ({ confirmed: true, disposableHome: HOME, accountPreview: true, ...over });
const account = (over = {}) => ({ homedir: HOME, uid: 1001, realUid: 1001, effectiveUid: 1001, realHome: HOME, ...over });
const env = (over = {}) => ({ HOME, PATH: "/usr/bin:/bin", ...over });
const refusal = (list, pattern) => assert.ok(list.some((line) => pattern.test(line)), "expected a reason matching " + pattern + " in " + JSON.stringify(list));

test("confirmed-install rule: a disposable Linux account, named exactly, with HOME its own home, may start", () => {
  assert.deepEqual(confirmedInstallRefusals(opt(), account(), env(), "linux"), []);
});

test("confirmed-install rule: without the explicit statement that the account is disposable it refuses", () => {
  const list = confirmedInstallRefusals(opt({ disposableHome: undefined }), account(), env(), "linux");
  assert.equal(list.length, 1);
  refusal(list, /--disposable-account-home <home> is required/);
  refusal(confirmedInstallRefusals(opt({ disposableHome: "/home/someone-else" }), account(), env(), "linux"), /is not this account's home/);
  refusal(confirmedInstallRefusals(opt({ disposableHome: HOME + "/" }), account(), env(), "linux"), /is not this account's home/);
  refusal(confirmedInstallRefusals(opt({ confirmed: false }), account(), env(), "linux"), /only for --confirmed-install/);
});

test("confirmed-install rule: HOME that is not the OS account's home refuses (the product ignores HOME; the mode must not be fooled by it)", () => {
  refusal(confirmedInstallRefusals(opt(), account(), env({ HOME: "/tmp/elsewhere" }), "linux"), /HOME \(\/tmp\/elsewhere\) is not this account's own home/);
  refusal(confirmedInstallRefusals(opt(), account(), { PATH: "/usr/bin" }, "linux"), /HOME \(unset\)/);
  // Pointing HOME and the option at a scratch folder does not make another account's home disposable.
  const list = confirmedInstallRefusals(opt({ disposableHome: "/tmp/scratch" }), account({ homedir: "/Users/someone", realHome: "/Users/someone" }), env({ HOME: "/tmp/scratch" }), "darwin");
  refusal(list, /is not this account's home \(\/Users\/someone\)/);
  refusal(list, /\/Users\/someone is under \/Users/);
});

test("confirmed-install rule: any home under /Users refuses, whatever else is said (never a Mac account)", () => {
  for (const home of ["/Users/someone", "/Users/test-account", "/users/someone", "/Users"]) {
    for (const platform of ["darwin", "linux"]) {
      const list = confirmedInstallRefusals(opt({ disposableHome: home }), account({ homedir: home, realHome: home }), env({ HOME: home }), platform);
      refusal(list, /is under \/Users: this mode never runs in a Mac account/);
    }
  }
  refusal(confirmedInstallRefusals(opt(), account(), env({ HOME: "/Users/someone" }), "linux"), /\/Users\/someone is under \/Users/);
  refusal(confirmedInstallRefusals(opt(), account({ realHome: "/Users/someone" }), env(), "linux"), /\/Users\/someone is under \/Users/);
  // A name that only begins with the same letters is not /Users.
  assert.deepEqual(confirmedInstallRefusals(opt({ disposableHome: "/UsersData/x" }), account({ homedir: "/UsersData/x", realHome: "/UsersData/x" }), env({ HOME: "/UsersData/x" }), "linux"), []);
});

test("confirmed-install rule: root, a differing effective user, a linked home, another platform and a host session each refuse", () => {
  refusal(confirmedInstallRefusals(opt({ disposableHome: "/root" }), account({ homedir: "/root", realHome: "/root", uid: 0, realUid: 0, effectiveUid: 0 }), env({ HOME: "/root" }), "linux"), /the account is root/);
  refusal(confirmedInstallRefusals(opt(), account({ effectiveUid: 0 }), env(), "linux"), /real and effective users differ/);
  refusal(confirmedInstallRefusals(opt(), account({ realHome: "/data/homes/vi-disposable" }), env(), "linux"), /reached through a link/);
  refusal(confirmedInstallRefusals(opt(), account({ realHome: undefined }), env(), "linux"), /cannot be resolved/);
  refusal(confirmedInstallRefusals(opt(), account(), env(), "win32"), /not win32/);
  refusal(confirmedInstallRefusals(opt({ accountPreview: false }), account(), env(), "linux"), /contradict/);
  for (const marker of HOST_SESSION_MARKERS) refusal(confirmedInstallRefusals(opt(), account(), env({ [marker]: "1" }), "linux"), new RegExp("a host session is around this run \\(" + marker + "\\)"));
  assert.ok(HOST_SESSION_MARKERS.includes("CLAUDECODE") && HOST_SESSION_MARKERS.includes("CODEX_THREAD_ID") && HOST_SESSION_MARKERS.includes("CURSOR_AGENT"));
});

test("confirmed-install rule: verify-install applies it before it creates, packs or runs anything", () => {
  const source = readFileSync(fileURLToPath(new URL("./verify-install.mjs", import.meta.url)), "utf8");
  const rule = source.indexOf("confirmedInstallRefusals(OPT,");
  assert.ok(rule > 0);
  const block = source.slice(rule, rule + 400);
  assert.match(block, /REFUSED; nothing was created, run or written/);
  assert.match(block, /process\.exit\(2\)/);
  for (const first of ["mkdtempSync(", "mkdirSync(", "spawn(command", "writeFileSync("]) {
    const at = source.indexOf(first);
    assert.ok(at > rule + 400, first + " comes after the rule (at " + at + ", the rule at " + rule + ")");
  }
  // Every write into the account home sits behind the option the rule guards.
  assert.match(source, /const CONFIRMED = OPT\.confirmed \? /);
  assert.match(source, /\nif \(OPT\.confirmed\) \{\n  const hooksLauncher/);
});

// The stand-in asks exactly as guard-account-publish.ts confirmChange does: readline on a terminal, the preview and the
// phrase in one prompt on stderr. It refuses to run without a terminal, as requireOperator does.
const ASKER = [
  'import { createInterface } from "node:readline/promises";',
  'if (process.stdin.isTTY !== true) { console.error("Run install --write in your own terminal outside the host session."); process.exit(1); }',
  'const phrase = process.argv[2];',
  'const prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: true });',
  'const reply = await prompt.question(JSON.stringify({ written: false, review: "0123456789abcdef".repeat(4), changes: [1, 2, 3, 4] }, null, 2) + "\\nType " + phrase + " to confirm this change. ");',
  'prompt.close();',
  'if (reply !== phrase) { console.error("Canceled. Nothing was written."); process.exit(1); }',
  'console.log("Installation saved. Check host activation before relying on the hooks.");',
  "",
].join("\n");
const python = spawnSync("python3", ["-c", "import pty, select"], { encoding: "utf8" });

test("terminal driver: types the phrase the command asks for when it is the expected one, on a real pseudo-terminal", { skip: python.status === 0 ? false : "python3 with the pty module is not on this machine" }, (t) => {
  const dir = mkdtempSync(join(realpathSync.native(tmpdir()), "vi-driver-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "driver.py"), PTY_DRIVER);
  writeFileSync(join(dir, "asker.mjs"), ASKER);
  const drive = (expect, phrase) => {
    const out = spawnSync("python3", [join(dir, "driver.py"), expect, "60", process.execPath, join(dir, "asker.mjs"), phrase], { encoding: "utf8", timeout: 90_000, env: { PATH: process.env.PATH ?? "/usr/bin:/bin" } });
    assert.equal(out.status, 0, "the driver itself failed: " + out.stderr);
    return JSON.parse(out.stdout);
  };
  // Without a terminal the stand-in refuses, so the passes below show a terminal was really there.
  const piped = spawnSync(process.execPath, [join(dir, "asker.mjs"), "install 0123456789ab"], { encoding: "utf8", input: "install 0123456789ab\n" });
  assert.equal(piped.status, 1);
  assert.match(piped.stderr, /in your own terminal/);
  const install = drive("install [0-9a-f]{12}", "install 0123456789ab");
  assert.deepEqual({ code: install.code, typed: install.typed, timedOut: install.timedOut }, { code: 0, typed: "install 0123456789ab", timedOut: false });
  assert.match(install.output, /Installation saved\./);
  const remove = drive("remove claude-code project", "remove claude-code project");
  assert.deepEqual({ code: remove.code, typed: remove.typed }, { code: 0, typed: "remove claude-code project" });
  // A phrase the caller did not expect is never typed: a fail-open confirmation, a longer phrase, another host's removal.
  for (const [expect, asked] of [["install [0-9a-f]{12}", "fail-open hook " + "ab".repeat(32)], ["install [0-9a-f]{12}", "install 0123456789abc"], ["remove claude-code project", "remove claude-code user"]]) {
    const declined = drive(expect, asked);
    assert.deepEqual({ code: declined.code, typed: declined.typed }, { code: 1, typed: "" }, asked);
    assert.match(declined.output, /Canceled\. Nothing was written\./);
    assert.doesNotMatch(declined.output, /Installation saved/);
  }
});
