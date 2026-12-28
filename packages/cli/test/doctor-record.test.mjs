// Builder rows for addendum 30 (RC4-REMAINING-01 item 2, MR-555 L4): the outcomes of irontrellis doctor for the account's hook
// installation record, <passwd home>/.irontrellis/guard/account.json (src/hook-approvals.ts hookAccountFindings; the branches
// before any record is parsed). No other tracked test asserts them:
//   DOCTOR-RECORD-MISSING      no record                                  WARN  HOOKS_ACCOUNT_MISSING
//   DOCTOR-RECORD-UNVERIFIED   a record that is there but cannot be       FAIL  HOOKS_ACCOUNT_UNVERIFIED
//                              verified, or that cannot be inspected
// doctor takes the home from the passwd entry (os.userInfo), which no environment variable changes. So each outcome has rows
// at two levels, and neither level ever reads a state made in, or writes to, a real account that is not disposable:
//   - "replaced passwd home": the doctor process is started with a preload (support/doctor-record-home.mjs) that makes
//     os.userInfo() report a throwaway folder of this test as the home. Runs on every macOS and Linux machine. It shows the
//     product's findings for each state; it is NOT an unseamed row, and says so in its title.
//   - "disposable account": no preload, no seam; the real passwd home of an account declared disposable (STEP1_REAL_INSTALL_HOME
//     names it, by the rule of the Hooks harness: never under /Users, never root). The state is prepared outside the test run
//     (support/doctor-record-state.mjs); the row only reads, and runs only when DOCTOR_RECORD_STATE names the state it needs and
//     the home really is in it. Otherwise it is a named skip: skipped, not passed.
// Each finding is pinned whole in --json and as its line in the text output, with the exit code. Not on Windows: doctor reads no
// account record there (accountPlatform).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { MARKER, disposableRefusals, recordState } from "./support/doctor-record-state.mjs";

const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const CLOCK = new URL("./support/clock-after-fixture.mjs", import.meta.url).href;
const PRELOAD = new URL("./support/doctor-record-home.mjs", import.meta.url).href;
const cleanHistory = () => JSON.parse(readFileSync(new URL("../../core/test/fixtures/m5b/rc32-form.json", import.meta.url), "utf8")).files;
const ACCOUNT = process.platform === "darwin" || process.platform === "linux";
const NEXT = "Upgrading means reinstalling. Preview irontrellis-hook install in your own terminal with the intended scope.";
const OUTCOMES = {
  // Nothing at all of an earlier installation: the advice of a first one (first-installation.test.mjs has the traces that keep NEXT).
  never: { exit: 0, finding: { area: "hooks", level: "WARN", code: "HOOKS_ACCOUNT_MISSING", message: "No hook installation record was found for this account.", fix: "Not installed yet." + NEXT.slice(NEXT.indexOf(" Preview")) } },
  missing: { exit: 0, finding: { area: "hooks", level: "WARN", code: "HOOKS_ACCOUNT_MISSING", message: "No hook installation record was found for this account.", fix: NEXT } },
  unverified: { exit: 1, finding: { area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED", message: "The hook installation record is present but could not be verified.", fix: NEXT } },
  uninspectable: { exit: 1, finding: { area: "hooks", level: "FAIL", code: "HOOKS_ACCOUNT_UNVERIFIED", message: "Cannot inspect the hook installation record. Check access to the account directory.", fix: NEXT } },
};

/** doctor (text and --json) on a private copy of a clean history; home: the replaced passwd home, or undefined for the real one. */
function doctor(t, home) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "doctor-record-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(cleanHistory())) writeFileSync(join(root, name), text, { flag: "wx", mode: 0o600 });
  const run = (json, n) => {
    const proof = join(root, "proof-" + n + ".json");
    // The disposable-account rows keep HOME as the account's own home (the passwd home is what doctor reads either way).
    const env = { HOME: home === undefined ? process.env.HOME : root, TMPDIR: root, TEMP: root, TMP: root, IRONTRELLIS_HOME: root, ...(home === undefined ? {} : { DOCTOR_RECORD_TEST_HOME: home, DOCTOR_RECORD_TEST_PROOF: proof }) };
    const words = ["--import", CLOCK, ...(home === undefined ? [] : ["--import", PRELOAD]), bin, "--history", join(root, "history"), "doctor", "--offline", ...(json ? ["--json"] : [])];
    const result = spawnSync(process.execPath, words, { cwd: root, env, encoding: "utf8", timeout: 60_000 });
    if (home !== undefined) assert.deepEqual(JSON.parse(readFileSync(proof, "utf8")), { homedir: home }, "the doctor process ran with the replaced passwd home: " + result.stderr);
    return result;
  };
  return { text: run(false, 1), json: run(true, 2) };
}
/** The outcome, whole: the one finding with its code in --json, its two lines in the text, the exit code, and neither of the other record outcomes. */
function assertOutcome(out, name) {
  const want = OUTCOMES[name];
  assert.equal(out.json.status, want.exit, "doctor --json exit: " + out.json.stderr + out.json.stdout);
  assert.equal(out.text.status, want.exit, "doctor exit: " + out.text.stderr + out.text.stdout);
  const report = JSON.parse(out.json.stdout);
  const records = report.findings.filter((item) => item.code === "HOOKS_ACCOUNT_MISSING" || item.code === "HOOKS_ACCOUNT_UNVERIFIED" || item.code === "HOOKS_ACCOUNT_SUMMARY");
  assert.deepEqual(records, [want.finding], "the one record finding, whole, and no other record outcome beside it");
  assert.equal(report.summary.fail, want.finding.level === "FAIL" ? 1 : 0, "the record finding is the only FAIL, or there is none: " + out.json.stdout);
  assert.equal(report.ok, want.exit === 0);
  assert.equal(report.findings.filter((item) => item.code === "HISTORY_VERIFIES" && item.level === "OK").length, 1, "the history itself verifies: the outcome is the record's");
  const lines = (out.text.stdout + out.text.stderr).split("\n");
  const at = lines.indexOf("  " + want.finding.level.padEnd(4) + "  " + want.finding.code + "  " + want.finding.message);
  assert.notEqual(at, -1, out.text.stdout + out.text.stderr);
  assert.equal(lines[at + 1], "        fix: " + want.finding.fix);
  assert.equal(lines.filter((line) => /HOOKS_ACCOUNT_(MISSING|UNVERIFIED|SUMMARY)/.test(line)).length, 1);
}

// Level 1: the replaced passwd home.
const REPLACED = { skip: ACCOUNT ? false : "doctor reads no account record on this platform (accountPlatform)" };
function throwawayHome(t) {
  const home = mkdtempSync(join(realpathSync.native(tmpdir()), "doctor-record-home-"));
  t.after(() => { try { chmodSync(join(home, ".irontrellis", "guard"), 0o700); } catch { /* not made */ } rmSync(home, { recursive: true, force: true }); });
  return home;
}
test("DOCTOR-RECORD-MISSING, replaced passwd home (a preload, not an unseamed row): a throwaway home with no hook installation record gives WARN HOOKS_ACCOUNT_MISSING, exit 0", REPLACED, (t) => {
  assertOutcome(doctor(t, throwawayHome(t)), "never");
});
test("DOCTOR-RECORD-MISSING, replaced passwd home (a preload, not an unseamed row): an empty guard folder is still no record: WARN HOOKS_ACCOUNT_MISSING, exit 0", REPLACED, (t) => {
  const home = throwawayHome(t);
  mkdirSync(join(home, ".irontrellis", "guard"), { recursive: true, mode: 0o700 });
  assertOutcome(doctor(t, home), "missing");
});
test("DOCTOR-RECORD-UNVERIFIED, replaced passwd home (a preload, not an unseamed row): a record that is present and is not a record gives FAIL HOOKS_ACCOUNT_UNVERIFIED, exit 1", REPLACED, (t) => {
  const home = throwawayHome(t);
  mkdirSync(join(home, ".irontrellis", "guard"), { recursive: true, mode: 0o700 });
  writeFileSync(join(home, ".irontrellis", "guard", "account.json"), MARKER, { flag: "wx", mode: 0o600 });
  assertOutcome(doctor(t, home), "unverified");
});
test("DOCTOR-RECORD-UNVERIFIED, replaced passwd home (a preload, not an unseamed row): a guard folder that cannot be searched gives FAIL HOOKS_ACCOUNT_UNVERIFIED (cannot inspect), exit 1", { skip: !ACCOUNT ? REPLACED.skip : process.getuid?.() === 0 ? "root can search any folder" : false }, (t) => {
  const home = throwawayHome(t);
  mkdirSync(join(home, ".irontrellis", "guard"), { recursive: true, mode: 0o700 });
  chmodSync(join(home, ".irontrellis", "guard"), 0o000);
  assertOutcome(doctor(t, home), "uninspectable");
});

// DOCTOR-LAUNCHER-OTHER-CAUSE (MR-581 addendum 5): the contrast of the wrong-owner FAIL, which needs a file made by root and
// is asserted unseamed in packages/hooks/test/g5-launcher-owner.test.mjs. Every other cause that leaves the Claude Code
// launcher unverified stays WARN. The record is a made-up one with a single direct claude-code entry (doctor only projects it).
// doctor accepts the record only under folders that others cannot write, so under a shared temporary folder (/tmp) the row is
// a NAMED skip: skipped, not passed.
const LAUNCHER_WARN = { area: "hooks", level: "WARN", code: "HOOKS_ACCOUNT_UNVERIFIED", message: "The Claude Code hook launcher could not be verified.", fix: "Upgrading means reinstalling. Preview irontrellis-hook install claude-code with the intended scope." };
const LAUNCHER_OWNER = "The Claude Code hook launcher is owned by another user.";
function sharedAncestor(folder) {
  for (let at = folder; ; at = dirname(at)) {
    const st = lstatSync(at);
    if ((st.uid !== process.getuid() && st.uid !== 0) || (st.mode & 0o022) !== 0) return at;
    if (at === dirname(at)) return undefined;
  }
}
test("DOCTOR-LAUNCHER-OTHER-CAUSE, replaced passwd home (a preload, not an unseamed row): a Claude Code launcher that is the account's own and is absent, has other bytes, mode 0600 or two links, or is a symbolic link, gives WARN HOOKS_ACCOUNT_UNVERIFIED (could not be verified), never the FAIL of another user's file, exit 0", REPLACED, (t) => {
  const shared = sharedAncestor(realpathSync.native(tmpdir()));
  if (shared !== undefined) return t.skip("the temporary folder is under " + shared + ", which others can write or own: doctor stops at the record there and never looks at the launcher. Set TMPDIR to a folder of this account alone. Skipped, not passed.");
  const causes = {
    absent: () => {},
    "other bytes": (entry) => { writeFileSync(entry, "#!/bin/sh\nexit 0\n", { flag: "wx", mode: 0o700 }); chmodSync(entry, 0o700); },
    "mode 0600": (entry) => { writeFileSync(entry, "#!/bin/sh\nexit 0\n", { flag: "wx", mode: 0o600 }); chmodSync(entry, 0o600); },
    "two links": (entry) => { writeFileSync(entry, "#!/bin/sh\nexit 0\n", { flag: "wx", mode: 0o700 }); chmodSync(entry, 0o700); linkSync(entry, entry + "-second"); },
    "a symbolic link": (entry) => { writeFileSync(entry + "-target", "#!/bin/sh\nexit 0\n", { flag: "wx", mode: 0o700 }); symlinkSync(entry + "-target", entry); },
  };
  for (const [cause, make] of Object.entries(causes)) {
    const home = throwawayHome(t), guard = join(home, ".irontrellis", "guard");
    mkdirSync(guard, { recursive: true, mode: 0o700 });
    chmodSync(join(home, ".irontrellis"), 0o700); chmodSync(guard, 0o700);
    const entry = { host: "claude-code", scope: "user", route: "hook", project: null, defaults: { path: join(home, "account-policy.json"), sha256: "1".repeat(64) },
      settings: join(home, ".claude", "settings.json"), entriesDigest: "2".repeat(64), pluginPin: null,
      selectors: { capture: { CLAUDE_CONFIG_DIR: null }, history: join(home, "history.jsonl"), historyId: "0x" + "3".repeat(64), failOpen: false } };
    writeFileSync(join(guard, "account.json"), JSON.stringify({ version: "irontrellis-guard-account/1", uid: process.getuid(), home, entries: [entry] }) + "\n", { flag: "wx", mode: 0o600 });
    make(join(guard, "claude-entry"));
    const out = doctor(t, home), report = JSON.parse(out.json.stdout);
    assert.deepEqual(report.findings.filter((item) => item.message.startsWith("The Claude Code hook launcher")), [LAUNCHER_WARN], cause + ": the one launcher finding, whole, a WARN: " + out.json.stdout);
    assert.equal(report.findings.filter((item) => item.message === LAUNCHER_OWNER).length, 0, cause + ": not reported as another user's file");
    assert.equal(report.findings.filter((item) => item.code === "HOOKS_ACCOUNT_SUMMARY" && item.level === "OK").length, 1, cause + ": the record itself was read (the finding is the launcher's)");
    assert.deepEqual({ fail: report.summary.fail, ok: report.ok, json: out.json.status, text: out.text.status }, { fail: 0, ok: true, json: 0, text: 0 }, cause + ": no FAIL, exit 0: " + out.json.stdout);
    const lines = (out.text.stdout + out.text.stderr).split("\n"), at = lines.indexOf("  WARN  " + LAUNCHER_WARN.code + "  " + LAUNCHER_WARN.message);
    assert.notEqual(at, -1, cause + ": " + out.text.stdout + out.text.stderr);
    assert.equal(lines[at + 1], "        fix: " + LAUNCHER_WARN.fix, cause);
  }
});

// Level 2: a disposable account, unseamed. DOCTOR_RECORD_STATE=missing|unverified says which state the run script prepared.
const declared = process.env.DOCTOR_RECORD_STATE;
function disposable(need) {
  if (!ACCOUNT) return "doctor reads no account record on this platform (accountPlatform)";
  if (declared === undefined || declared === "") return "needs a disposable account (never the founder's): set STEP1_REAL_INSTALL_HOME to that account's own home and DOCTOR_RECORD_STATE=" + need + " after preparing the state with support/doctor-record-state.mjs. Skipped, not passed: this run does not cover the unseamed row.";
  if (declared !== "missing" && declared !== "unverified") throw new Error("DOCTOR_RECORD_STATE must be missing or unverified, not " + JSON.stringify(declared));
  if (declared !== need) return "this run prepared the " + declared + " state (DOCTOR_RECORD_STATE); the " + need + " row runs in its own run. Skipped, not passed.";
  const why = disposableRefusals();
  if (why.length > 0) throw new Error("DOCTOR_RECORD_STATE is set but this account may not be used as a disposable one; nothing was read in its home: " + why.join("; "));
  return false;
}
test("DOCTOR-RECORD-MISSING, disposable account (unseamed, the real passwd home): no hook installation record gives WARN HOOKS_ACCOUNT_MISSING, exit 0", { skip: disposable("missing") }, (t) => {
  assert.equal(recordState(), "missing", "the premise: the disposable account has no hook installation record");
  // Which of the two advices depends on what else that account holds (a guard folder, host settings); the finding is the same.
  const out = doctor(t, undefined), first = JSON.parse(out.json.stdout).findings.some((item) => item.fix === OUTCOMES.never.finding.fix);
  assertOutcome(out, first ? "never" : "missing");
  assert.equal(recordState(), "missing", "doctor made no record");
});
test("DOCTOR-RECORD-UNVERIFIED, disposable account (unseamed, the real passwd home): a record that is present and is not a record gives FAIL HOOKS_ACCOUNT_UNVERIFIED, exit 1", { skip: disposable("unverified") }, (t) => {
  assert.equal(recordState(), "marker", "the premise: the disposable account's record file holds the marker the run script wrote, not a record");
  assertOutcome(doctor(t, undefined), "unverified");
  assert.equal(recordState(), "marker", "doctor left the file as it was");
});
