// A FIFO planted where the hook's history should be: PreToolUse answers at once (refused, failOpen off) instead of
// blocking in open(2) until the host's timeout. On a host that lets a timed-out PreToolUse through, that hang disabled
// the guard. Each call runs with a time limit, so a regression fails instead of hanging the suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
// MR-586 addendum 9 (a): on macOS the project has a private test account (support/mac-account.mjs), approved before the FIFO is planted.
import { macProjectSet } from "./support/mac-account.mjs";
const MAC = macProjectSet();

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: a hook call that hangs past its 30 s bound fails its test, named, instead of stalling the run (the PreToolUse call keeps its own named check below). */
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past 30 s: ${what}`); return r; };
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;

test("PreToolUse with a FIFO at the history path is refused at once (exit 2), it does not hang", withLinuxAccountSkip({ skip: !hasMkfifo && "needs mkfifo (POSIX)" }), (t) => {
  // macOS: init keeps the DEFAULT history location (no --history: this row asserts it), which lies in the test account's own
  // state home, beside the project under the fixture's folder, so the account can approve it.
  const macDir = MAC?.create("irontrellis-fifo-"), mac = MAC?.of(macDir);
  const home = mac ? mac.home : tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-home-")));
  const dir = macDir ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-proj-"))));
  t.after(() => { for (const d of [mac ? mac.root : home, dir]) rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }); // MR-586 addendum 11: the hook's recorder may still be writing its state when the row ends (ENOTEMPTY seen once under load, final-mac-n24); the removal waits for it, bounded (2 s)
  const env = mac ? mac.env(process.env, ["claude-code"]) : { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home };
  const run = (args, stdin = "") => spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input: stdin, encoding: "utf8", env, timeout: 30_000 });
  assert.equal(noHang(run(["init", "--agent", "claude-code", "--allow", "write-file", "--json"]), "irontrellis-hook init").status, 0);
  const history = JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8")).history;
  assert.equal(history, join(home, "projects", createHash("sha256").update(dir).digest("hex").slice(0, 16), "history.jsonl"));
  // macOS: the operator approves the project while its history is the regular file init made (neither the installer nor the
  // test's stand-in approves a history that is not a regular file); the FIFO is planted afterwards.
  mac?.approve("claude-code");
  rmSync(history);
  assert.equal(spawnSync("mkfifo", [history]).status, 0);
  const payload = { session_id: "cc-1", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(dir, "notes.txt"), content: "x" }, tool_use_id: "t1" };
  const r = run(["claude-code", "PreToolUse"], JSON.stringify(payload));
  assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook blocked on the FIFO");
  assert.equal(r.signal, null);
  assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`);
  // rc.4 on an account platform (MR-586 addendum 9 (a)): the approval names the history as a regular file and every event
  // checks that first, without opening it (src/guard-account-policy.ts approvedHookConfig: lstat, isFile), so the FIFO is
  // answered at once with the one fixed sentence for the account record; "not a regular file" is the legacy path's reason.
  const reason = mac ? /^\nIronTrellis · DENY: IronTrellis could not verify this project's hook configuration\. The call is refused\. Upgrading means reinstalling\. Run irontrellis-hook install in your own terminal\.\n$/ : /not a regular file/;
  assert.match(r.stderr, reason, mac ? "refused for the account record, word for word (the whole of standard error)" : "refused: not a regular file");
});

// MR-586 addendum 12, note 2 (MR586-CLASSIFY-01 note 2). Since 1.0.0-rc.4 the hook answers the row above (bfbd335f) with the one
// fixed account sentence on macOS and Linux, where it used to say "not a regular file". The operator learns the cause from
// "irontrellis doctor <history> --hook-config <file>". This row backs that: for the same fixture (a project approved while its
// history was the regular file init made, then a FIFO planted there) the doctor answers at once, it does not block on the
// FIFO, and its report holds exactly one HISTORY_UNREADABLE finding that names the history and says it is not a regular
// file, word for word. The CLI is started through the spawn guard with the project's own test environment. A doctor that
// does not name the cause is a product finding: the row stays red.
const CLI = resolve(fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)));
test("MR-586 addendum 12 note 2 (backs the FIFO row: the hook now gives only the fixed account sentence): irontrellis doctor names the cause for a FIFO at the history path: exactly one HISTORY_UNREADABLE finding, \"is not a regular file\", word for word, and it does not hang", withLinuxAccountSkip({ skip: !hasMkfifo && "needs mkfifo (POSIX)" }), (t) => {
  const macDir = MAC?.create("irontrellis-fifo-"), mac = MAC?.of(macDir);
  const home = mac ? mac.home : tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-home-")));
  const dir = macDir ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-proj-"))));
  t.after(() => { for (const d of [mac ? mac.root : home, dir]) rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }); // MR-586 addendum 11: the hook's recorder may still be writing its state when the row ends (ENOTEMPTY seen once under load, final-mac-n24); the removal waits for it, bounded (2 s)
  const env = mac ? mac.env(process.env, ["claude-code"]) : { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home };
  assert.equal(noHang(spawnSync(process.execPath, [BIN, "init", "--agent", "claude-code", "--allow", "write-file", "--json"], { cwd: dir, input: "", encoding: "utf8", env, timeout: 30_000 }), "irontrellis-hook init").status, 0);
  const config = join(dir, "irontrellis-hook.json"), history = JSON.parse(readFileSync(config, "utf8")).history;
  mac?.approve("claude-code");
  rmSync(history);
  assert.equal(spawnSync("mkfifo", [history]).status, 0);
  const d = spawnSync(process.execPath, [CLI, "doctor", history, "--json", "--hook-config", config], { cwd: dir, encoding: "utf8", env, timeout: 30_000 });
  assert.notEqual(d.error?.code, "ETIMEDOUT", "the doctor blocked on the FIFO");
  assert.equal(d.signal, null);
  let report;
  try { report = JSON.parse(d.stdout); } catch { assert.fail("doctor --json gave no JSON (exit " + d.status + "): " + d.stdout.slice(0, 300) + d.stderr.slice(0, 300)); }
  assert.equal(report.history, history, "the report is about this history");
  assert.deepEqual(report.findings.filter((f) => f.area === "history"), [{ level: "FAIL", area: "history", code: "HISTORY_UNREADABLE",
    message: "the history cannot be opened: READ_UNAVAILABLE: cannot read history: " + history + " is not a regular file",
    fix: "irontrellis verify says more; docs/OPERATOR.md §6 lists the recoveries" }],
    "the doctor's one finding about the history names the cause, word for word (codes found: " + report.findings.map((f) => f.code).join(" ") + ")");
});
