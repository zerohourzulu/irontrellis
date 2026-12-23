// CHECKPOINT-OUTCOME-01 in the hook: COMMITTED_WITH_FINDING (a write that committed and then found rollback or tamper
// evidence, or an unknown failure) is tamper-class. A tool call is refused even under "failOpen": true, and nothing is
// retried: a retried write would be a duplicate. Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { PROTOCOLS, runHook } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount, macProjectSet } from "./support/mac-account.mjs";
const MAC = macProjectSet();

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const committed = () => new IronTrellisError("COMMITTED_WITH_FINDING", true,
  "event:x was committed at position 7 (do not retry it: a retry writes a duplicate); then the witness delivery found ROLLBACK_DETECTED: synthetic",
  { committed: true, eventId: "event:x", position: 7, step: "the witness delivery", finding: { code: "ROLLBACK_DETECTED" } });

function project(t) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-committed-"))));
  t.after(() => { rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME };
  assert.equal(noHang(spawnSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"], { cwd: dir, env, encoding: "utf8", timeout: HANG_MS }), "irontrellis-hook init").status, 0);
  const configPath = join(dir, "irontrellis-hook.json");
  writeFileSync(configPath, JSON.stringify({ ...JSON.parse(readFileSync(configPath, "utf8")), failOpen: true }));
  const preToolUse = { session_id: "cc-committed", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "toolu_1" };
  return { dir, env, preToolUse };
}

test("hook: COMMITTED_WITH_FINDING refuses a tool call even with failOpen (tamper-class); the owner is asked once (no retry)", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = project(t);
  let asked = 0;
  const io = { env: p.env, cwd: p.dir, now: () => Date.now(), ownerFor: () => { asked += 1; throw committed(); } };
  const reply = await runHook(PROTOCOLS["claude-code"], "PreToolUse", p.preToolUse, io);
  // The behavior first: refused (exit 2), not let through.
  assert.equal(reply.exitCode, 2, `${reply.stdout}${reply.stderr}`);
  assert.match(reply.stderr, /COMMITTED_WITH_FINDING|was committed at position 7/);
  assert.equal(asked, 1, "asked once: nothing retried");
});

/**
 * The control on macOS (MR-586 addendum 9 (a)). Since 1.0.0-rc.4 fail-open comes from the account's approval alone
 * ("install --fail-open" in the operator's own terminal), and runHook called in a test process has no approval to take it
 * from (src/hook.ts failOpenForRoute answers false on an account platform), so the in-process form of this control cannot let
 * a call through there. The control is therefore made with hook PROCESSES of a project with its own test account
 * (support/mac-account.mjs): the same ordinary failure (a history this account cannot read, READ_UNAVAILABLE) is refused
 * under an approval without fail-open, refused for the account record when only the project file asks for failOpen, and let
 * through in a project the operator approved with fail-open.
 */
function macControlRun() {
  if (process.getuid() === 0) assert.fail("the control needs an account that is not root (root reads a 0000 file)");
  // Two projects, each approved once: one without fail-open, one with it (as "install --fail-open" would record it).
  const made = (failOpen) => {
    const dir = MAC.create("irontrellis-hook-committed-"), mac = MAC.of(dir);
    const run = (args, input = "") => noHang(spawnSync(process.execPath, [BIN, ...mac.args(args)], { cwd: dir, input, env: mac.env(process.env, args), encoding: "utf8", timeout: HANG_MS }), "irontrellis-hook " + args.join(" "));
    assert.equal(run(["init", "--agent", "claude-code", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"]).status, 0, "init in the project's own test account");
    const configPath = join(dir, "irontrellis-hook.json"), history = JSON.parse(readFileSync(configPath, "utf8")).history;
    const failOpenInFile = () => writeFileSync(configPath, JSON.stringify({ ...JSON.parse(readFileSync(configPath, "utf8")), failOpen: true }));
    if (failOpen) failOpenInFile();
    mac.approve("claude-code", { failOpen });
    const call = (id) => {
      chmodSync(history, 0o000);
      try { return run(["claude-code", "PreToolUse"], JSON.stringify({ session_id: "cc-committed", transcript_path: dir + "/.claude/t.jsonl", cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: id })); }
      finally { chmodSync(history, 0o600); }
    };
    return { mac, history, call, failOpenInFile };
  };
  const a = made(false), b = made(true);
  const closed = a.call("toolu_1");
  a.failOpenInFile();
  const fileOnly = a.call("toolu_2");
  const open = b.call("toolu_3");
  for (const p of [a, b]) rmSync(p.mac.root, { recursive: true, force: true, maxRetries: 10 });
  return { closed, fileOnly, open, closedHistory: a.history, openHistory: b.history };
}
// One process holds one account binding, and a process that has bound its own cannot make another project's account home
// (packages/core/test/support/seams-live.mjs testRoot). So the Mac control's hook processes run here, before this process binds
// the checkout account home its in-process calls need; the control row below judges what they answered.
let macControl;
if (MAC) { try { macControl = { answers: macControlRun() }; } catch (error) { macControl = { error }; } }
boundCheckoutAccount();

test("hook control: an ordinary failure (not tamper-class) with failOpen lets the call through, so the refusal above is the finding's", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  if (MAC) {
    if (macControl.error) throw macControl.error;
    const { closed, fileOnly, open, closedHistory, openHistory } = macControl.answers;
    const failureOf = (history) => "The history, its key file or its pinned head cannot be read. [READ_UNAVAILABLE EACCES] (history: " + JSON.stringify(history) + ") Nothing was changed. Next: Check that the history and its key files are present and readable by this user, then retry the tool call.";
    // Approved without fail-open: the ordinary failure refuses the call, by its own reason.
    assert.deepEqual([closed.status, closed.stdout, closed.stderr], [2, "", "\nIronTrellis · DENY: " + failureOf(closedHistory) + "\n"], "approved without fail-open: the ordinary failure (READ_UNAVAILABLE) refuses the call");
    // failOpen written into the project file only: not approved, so it is refused for the account record and opens nothing.
    assert.deepEqual([fileOnly.status, fileOnly.stdout, fileOnly.stderr], [2, "", "\nIronTrellis · DENY: IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n"], "failOpen in the project file alone: refused for the account record, word for word");
    // Approved with fail-open: the same ordinary failure lets the call through, with the warning.
    assert.equal(open.status, 0, "approved with fail-open: the ordinary failure lets the call through: " + open.stdout + open.stderr);
    assert.deepEqual(JSON.parse(open.stdout), { systemMessage: "IronTrellis could not check this call and lets it through (\"failOpen\": true): irontrellis-hook: " + failureOf(openHistory) }, "approved with fail-open: Claude Code is told the call is let through, and why");
    assert.equal(open.stderr, "irontrellis-hook: " + failureOf(openHistory) + "\n", "approved with fail-open: the failure on standard error");
    return;
  }
  const p = project(t);
  const io = { env: p.env, cwd: p.dir, now: () => Date.now(), ownerFor: () => { throw new IronTrellisError("READ_UNAVAILABLE", false, "synthetic: the history could not be read"); } };
  const reply = await runHook(PROTOCOLS["claude-code"], "PreToolUse", p.preToolUse, io);
  assert.equal(reply.exitCode, 0, `${reply.stdout}${reply.stderr}`);
});
