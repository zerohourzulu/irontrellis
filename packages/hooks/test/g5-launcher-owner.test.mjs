// Builder rows for MR-577 L2 (plan 09 section 3; integration addendum 74 item 1): G5, the installed Claude Code entry
// (<passwd home>/.irontrellis/guard/claude-entry, src/guard-account-publish.ts launcherReview and publishLauncher).
//   G5-WRONG-OWNER       a file with the launcher's bytes, mode 0700 and one link, made by root and owned by root, stands
//                        at the installed entry in the account's own guard folder
//   G5-WRITABLE-PARENT   the installed entry is the account's own, and its parent (the guard folder) is writable by others
// In each state the operator's install command refuses (the preview, the --json preview, and --write on a real terminal,
// which never reaches its prompt), exit 1 with the state's one fixed sentence and nothing on stdout; and nothing is replaced: the
// entry keeps its inode, owner, mode, link count, size and both times, the account record and the host settings keep their
// bytes, and the guard folder holds the same names (no temporary file left). A SessionStart through the handler the install
// wrote is not admitted either.
//   G5-WRONG-OWNER: the account may not execute root's 0700 file, so the host's own start of the installed entry fails with
//   EACCES at the entry's path and no handler process exists ("handler not started"); the row requires exactly that. This
//   test cannot show what a host then does with the tool call. irontrellis doctor (MR-581 addendum 5; packages/cli
//   src/hook-approvals.ts hookAccountFindings) reports FAIL HOOKS_ACCOUNT_UNVERIFIED with the sentence and the fix pinned
//   below, exit 1. The contrasts: with the launcher as installed (G5-CONTROL) doctor has no launcher finding, and with the
//   writable parent it does not say "owned by another user". A launcher that cannot be verified for another reason stays
//   WARN: packages/cli/test/doctor-record.test.mjs, the DOCTOR-LAUNCHER-OTHER-CAUSE row.
//
// Unseamed, at the really installed entry, so only on a DISPOSABLE Linux account (root is needed once, outside the run, for
// the first state). Elsewhere every row is a NAMED skip: skipped, not passed. The states are made outside the test run by
// support/g5-launcher-state.mjs; a row only reads and runs the product, and checks its premise itself, so a state that was
// declared and not made fails the row. The run script, on the disposable account (STEP1_REAL_INSTALL_HOME = its home,
// STEP1_PROJECT_DIR = a folder of slots under it):
//   1. node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell      (init and one typed install)
//   2. G5_LAUNCHER_STATE=control          this file: the same commands are accepted (the contrast)
//   3. as root: node test/support/g5-launcher-state.mjs make wrong-owner <home>;  G5_LAUNCHER_STATE=wrong-owner, this file;
//      as root: ... restore wrong-owner <home>
//   4. node test/support/g5-launcher-state.mjs make writable-parent;  G5_LAUNCHER_STATE=writable-parent, this file;
//      ... restore writable-parent
//   5. node test/support/step1-real-install.mjs remove-all
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { realInstall } from "./support/step1-real-install.mjs";
import { STATES, accountRefusals, entryOf, guardOf, launcherState, rootRefusals } from "./support/g5-launcher-state.mjs";

const DRIVER = fileURLToPath(new URL("./support/step1-terminal-driver.py", import.meta.url));
const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
// The doctor finding for a regular launcher owned by another user, whole, as packages/cli/src/hook-approvals.ts writes it.
const LAUNCHER_OWNER = { area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED", message: "The Claude Code hook launcher is owned by another user.",
  fix: "Ask an administrator to remove .irontrellis/guard/claude-entry from your home directory, then preview irontrellis-hook install claude-code with the intended scope." };
const aboutLauncher = (item) => typeof item?.message === "string" && item.message.startsWith("The Claude Code hook launcher");
const INVALID = "The installation could not be verified. Review the account and host settings before retrying.";
const GUARD_MODE = "The guard folder in your account's IronTrellis folder doesn't have the mode 0700. Set its mode to 0700, then run the command again.";
/** What install says in each state: a folder that others can write is named with the mode it needs. */
const REFUSAL = { "wrong-owner": INVALID, "writable-parent": GUARD_MODE };
const ACCOUNT_REFUSAL = "could not verify this project's hook configuration";
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

const declared = process.env.G5_LAUNCHER_STATE;
/** false when the row for this state runs here; else the reason it is skipped. Throws when the state is declared on an account that may not be used. */
function gate(need) {
  if (process.platform !== "linux") return "needs a disposable Linux account (root makes one of the states there); this is " + process.platform + ". Skipped, not passed: the row runs on the Linux rental.";
  if (declared === undefined || declared === "") return "needs a disposable Linux account (never the founder's): set STEP1_REAL_INSTALL_HOME to its home, STEP1_PROJECT_DIR to its folder of slots and G5_LAUNCHER_STATE=" + need + " after making the state with support/g5-launcher-state.mjs. Skipped, not passed.";
  if (declared !== "control" && !STATES.includes(declared)) throw new Error("G5_LAUNCHER_STATE must be control, " + STATES.join(" or ") + ", not " + JSON.stringify(declared));
  if (declared !== need) return "this run made the " + declared + " state (G5_LAUNCHER_STATE); the " + need + " row runs in its own run. Skipped, not passed.";
  const why = accountRefusals();
  if (why.length > 0) throw new Error("G5_LAUNCHER_STATE is set but this account may not be used as a disposable one; nothing was run: " + why.join("; "));
  return false;
}

/** The prepared, really installed claude-code slot of this account, and the operator's commands on it. */
function installed() {
  const real = realInstall();
  assert.notEqual(real, undefined, "STEP1_REAL_INSTALL_HOME names the disposable account's home");
  const base = process.env.STEP1_PROJECT_DIR;
  assert.ok(typeof base === "string" && base !== "", "STEP1_PROJECT_DIR names the folder of prepared slots");
  const slot = real.slotAt(base, "claude-code", "run-shell");
  const rows = real.entries().filter((e) => e.host === "claude-code" && e.scope === "project" && e.route === "hook" && e.project?.path === slot.dir);
  assert.equal(rows.length, 1, "the premise: one recorded project entry for the prepared slot " + slot.dir);
  const row = rows[0];
  const words = [real.node, real.launcher, "install", "claude-code", "--scope", "project", "--dir", slot.dir];
  const env = real.operatorEnv(slot.home);
  const plain = (more) => spawnSync(words[0], [...words.slice(1), ...more], { cwd: slot.dir, env, encoding: "utf8", timeout: 120_000 });
  const terminal = () => {
    const r = spawnSync("python3", [DRIVER, "install [0-9a-f]{12}", "60", ...words, "--write"], { cwd: slot.dir, env, encoding: "utf8", timeout: 120_000, maxBuffer: 64 * 1024 * 1024 });
    assert.equal(r.error, undefined, "the terminal driver ran");
    return JSON.parse(r.stdout);
  };
  /** One SessionStart as Claude Code sends it, through the handler the install wrote into the host settings (no seam, no preload). */
  const sessionStart = () => {
    const groups = JSON.parse(readFileSync(row.settings, "utf8")).hooks?.SessionStart ?? [];
    const handler = groups.flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks : [g])).find((h) => typeof h?.command === "string" && (h.command.endsWith("/.irontrellis/guard/claude-entry") || h.command.includes("/bin/irontrellis-hook.mjs")));
    assert.notEqual(handler, undefined, "the premise: the host settings hold the installed SessionStart handler");
    const input = JSON.stringify({ session_id: "g5-launcher-owner", transcript_path: slot.dir + "/.claude/t.jsonl", cwd: slot.dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" });
    const hostEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: real.home, CLAUDE_PROJECT_DIR: slot.dir };
    // direct: the host starts the installed entry itself (no shell between), so a start that fails is the entry's own.
    const direct = Array.isArray(handler.args) && handler.command === entryOf(real.home);
    const result = Array.isArray(handler.args) ? spawnSync(handler.command, handler.args, { cwd: slot.dir, env: hostEnv, input, encoding: "utf8", timeout: 120_000 })
      : spawnSync("/bin/sh", ["-c", handler.command], { cwd: slot.dir, env: hostEnv, input, encoding: "utf8", timeout: 120_000 });
    return { ...result, direct };
  };
  /** irontrellis doctor on the slot's own history, as the operator, files only. Reads only. */
  const doctor = (more) => spawnSync(real.node, [CLI, "doctor", row.selectors.history, "--offline", ...more], { cwd: slot.dir, env, encoding: "utf8", timeout: 120_000 });
  /** Everything a replacement would change, without reading the entry (root's file is not readable by the account). */
  const observe = () => {
    const st = lstatSync(entryOf(real.home), { bigint: true }), dir = lstatSync(guardOf(real.home), { bigint: true });
    const meta = (s) => [s.dev, s.ino, s.uid, s.gid, s.mode, s.nlink, s.size, s.mtimeNs, s.ctimeNs].join(":");
    return { entry: meta(st), guard: [dir.dev, dir.ino, dir.uid, dir.mode].join(":"), names: sha(JSON.stringify(readdirSync(guardOf(real.home)).sort())),
      account: sha(readFileSync(real.account)), settings: sha(readFileSync(row.settings)) };
  };
  return { real, slot, row, plain, terminal, sessionStart, doctor, observe };
}

/** The refusal, whole, at each of the operator's three entries; then nothing was replaced and no session is admitted. */
function refusesAndKeeps(state) {
  const at = installed(), home = at.real.home;
  assert.equal(launcherState(home), state, "the premise: the account's launcher is in the " + state + " state");
  const own = lstatSync(home).uid, entry = lstatSync(entryOf(home)), guard = lstatSync(guardOf(home));
  assert.equal(own, process.getuid(), "the premise: this process is the account that owns the home");
  if (state === "wrong-owner") {
    assert.notEqual(entry.uid, own, "the premise: the file at the installed entry is another user's");
    assert.deepEqual([entry.isFile(), entry.nlink, entry.mode & 0o7777, guard.uid, guard.mode & 0o7777], [true, 1, 0o700, own, 0o700], "the premise: only the owner differs from an installed entry");
  } else {
    assert.deepEqual([entry.isFile(), entry.uid, entry.nlink, entry.mode & 0o7777, guard.uid], [true, own, 1, 0o700, own], "the premise: the installed entry is the account's own");
    assert.notEqual(guard.mode & 0o022, 0, "the premise: the entry's parent folder is writable by others");
  }
  const before = at.observe();

  for (const more of [[], ["--json"], ["--dry-run"]]) {
    const r = at.plain(more);
    assert.deepEqual({ status: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr }, { status: 1, signal: null, stdout: "", stderr: REFUSAL[state] + "\n" }, "install preview " + more.join(" ") + ": refused, exit 1, the fixed sentence alone");
    assert.deepEqual(at.observe(), before, "after the preview " + more.join(" ") + ": nothing was replaced");
  }
  const typed = at.terminal();
  assert.deepEqual({ code: typed.code, typed: typed.typed, timedOut: typed.timedOut, output: typed.output.replace(/\r\n/g, "\n") }, { code: 1, typed: null, timedOut: false, output: REFUSAL[state] + "\n" }, "install --write on a terminal: refused before any prompt, exit 1, the fixed sentence alone");
  assert.deepEqual(at.observe(), before, "after install --write: the entry, the record, the settings and the guard folder are as they were");

  const json = at.doctor(["--json"]), text = at.doctor([]);
  const findings = JSON.parse(json.stdout).findings;
  if (state === "wrong-owner") {
    assert.deepEqual([json.status, text.status], [1, 1], "doctor fails, exit 1: " + json.stderr + text.stderr);
    assert.deepEqual(findings.filter(aboutLauncher), [LAUNCHER_OWNER], "doctor --json: the one launcher finding, whole: FAIL, owned by another user, with its fix");
    const lines = (text.stdout + text.stderr).split("\n"), line = lines.indexOf("  FAIL  " + LAUNCHER_OWNER.code + "  " + LAUNCHER_OWNER.message);
    assert.notEqual(line, -1, "doctor: the FAIL line: " + text.stdout + text.stderr);
    assert.equal(lines[line + 1], "        fix: " + LAUNCHER_OWNER.fix, "doctor: the fix under the FAIL line");
    assert.equal(lines.filter((item) => item.includes("hook launcher")).length, 1, "doctor: one launcher line");
  } else {
    assert.equal(findings.filter((item) => item.message === LAUNCHER_OWNER.message).length, 0, "doctor does not call the account's own launcher another user's: " + json.stdout);
  }
  assert.deepEqual(at.observe(), before, "after doctor: nothing was replaced");

  const started = at.sessionStart();
  if (state === "wrong-owner" && started.direct) {
    // The handler is not started: the account may not execute root's file, and the host's start of the entry fails. Exactly EACCES at the entry.
    assert.deepEqual({ code: started.error?.code, path: started.error?.path }, { code: "EACCES", path: entryOf(home) }, "the host's start of the installed entry fails with EACCES at the entry: " + started.error + " (exit " + started.status + ")");
    assert.deepEqual([started.status === 0, started.stdout ?? ""], [false, ""], "a SessionStart through the installed handler is not admitted: the handler was not started, no exit 0 and no context on stdout (exit " + started.status + ")");
  } else {
    assert.equal(started.error, undefined, "the handler was started");
    assert.deepEqual([started.status === 0, started.stdout], [false, ""], "a SessionStart through the installed handler is not admitted: no exit 0 and no context on stdout (exit " + started.status + "): " + started.stderr);
  }
  if (state === "writable-parent") assert.ok(started.stderr.includes(ACCOUNT_REFUSAL), "the entry runs and the hook refuses the account: " + started.stderr);
  assert.deepEqual(at.observe(), before, "after the SessionStart: nothing was replaced");
  assert.equal(launcherState(home), state, "the state is still the one the run script made");
}

test("G5-CONTROL (the contrast of the two rows below): with the launcher as installed, the same install preview is accepted and proposes no change of the entry", { skip: gate("control") }, () => {
  const at = installed();
  assert.equal(launcherState(at.real.home), "installed", "the premise: the account's launcher is as the install left it");
  const before = at.observe();
  const r = at.plain(["--json"]);
  assert.deepEqual([r.status, r.stderr], [0, ""], "install --json preview: " + r.stderr);
  const digest = sha(readFileSync(entryOf(at.real.home)));
  assert.deepEqual(JSON.parse(r.stdout).entryScript, { path: entryOf(at.real.home), previous: digest, sha256: digest, changed: false }, "the preview binds the installed entry by its bytes and changes nothing");
  assert.deepEqual(at.observe(), before, "a preview writes nothing");
  const report = at.doctor(["--json"]);
  assert.deepEqual(JSON.parse(report.stdout).findings.filter(aboutLauncher), [], "doctor has no finding about the launcher as installed (the contrast of the wrong-owner FAIL): " + report.stderr);
  assert.deepEqual(at.observe(), before, "doctor writes nothing");
  const started = at.sessionStart();
  assert.equal(started.status, 0, "a SessionStart through the installed handler is admitted: " + started.stderr);
});
test("G5-WRONG-OWNER (MR-577 L2, MR-581 addendum 5), disposable Linux account, the installed entry: a file made and owned by root at the entry's path is refused by install (preview, --json, --write on a terminal: exit 1, the fixed sentence) and is not replaced; doctor reports FAIL HOOKS_ACCOUNT_UNVERIFIED (owned by another user); the host's start of the entry fails with EACCES", { skip: gate("wrong-owner") }, () => {
  refusesAndKeeps("wrong-owner");
});
test("G5-WRITABLE-PARENT (MR-577 L2), disposable Linux account, the installed entry: with the entry's parent folder writable by others install refuses (preview, --json, --write on a terminal: exit 1, the fixed sentence) and the entry is not replaced", { skip: gate("writable-parent") }, () => {
  refusesAndKeeps("writable-parent");
});

// The state script's own rules, as pure functions with made-up accounts: runs everywhere, touches no home.
test("G5 state script: root may change only a home that is named twice, on Linux, not /, /root or under /Users, and owned by a user that is not root", () => {
  const dir = (uid) => () => ({ isDirectory: () => true, uid });
  const env = { G5_DISPOSABLE_HOME: "/nonexistent/g5" };
  assert.deepEqual(rootRefusals("/nonexistent/g5", env, "linux", 0, () => { throw new Error("ENOENT"); }), ["the home /nonexistent/g5 cannot be read"]);
  assert.equal(rootRefusals("/nonexistent/g5", env, "darwin", 0, dir(1001)).length, 1, "not on macOS");
  assert.equal(rootRefusals("/nonexistent/g5", env, "linux", 1001, dir(1001)).length, 1, "not as an ordinary user");
  assert.equal(rootRefusals("/nonexistent/g5", {}, "linux", 0, dir(1001)).length, 1, "not without the second naming");
  for (const home of ["/", "/root", "/Users/someone", "/users/someone", "relative"]) assert.ok(rootRefusals(home, { G5_DISPOSABLE_HOME: home }, "linux", 0, dir(1001)).length >= 1, home);
  assert.ok(rootRefusals("/nonexistent/g5", env, "linux", 0, dir(0)).some((why) => why.includes("not a folder owned by a user that is not root")), "never root's own folder");
});
