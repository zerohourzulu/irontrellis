// Builder-owned (Fable review A545-06, finding M6 and K5). The hook entry started under the test condition and the runner's
// marker but with NO account home bound (no support/step1-account-preload.mjs): the live seams then have no home to give, and
// the call must be refused before any account file is read. Before, only accountLocation and INSTALL_HOME were run unbound.
//
// What each row shows:
// - the untraced row: the refusal itself (the host's blocking form of ACCOUNT_REFUSAL, exit 2, nothing else). The text alone
//   cannot show that no account was read: a hook that fell back to the account's real home would, with no installation
//   there, give the same text.
// - the traced row (FS_TRACE_567=<absolute path of the fs-trace-567.mjs template>): every process of the call carries the
//   Builder's file-access trace: zero accesses under the account's real .irontrellis folder; and, as the contrast, the same
//   call traced on its own state folder records accesses (the trace was live in the processes that did the work). Without
//   FS_TRACE_567 that row is SKIPPED, and a skip is not a pass.
//
// The homes and the state folder are folders of this test. HOME is given, but the account reader does not use it.
import assert from "node:assert/strict";
import { plain, spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";
import { ACCOUNT_REFUSAL } from "../dist/guard-entry.js";
import { PROTOCOLS } from "../dist/index.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const TEMPLATE = process.env.FS_TRACE_567;
const posix = process.platform === "darwin" || process.platform === "linux";
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function fixture(t) {
  const root = realpathSync.native(tracked(mkdtempSync(join(tmpdir(), "hooks-entry-unbound-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })); // MR-586 round 6: the refused call's recorder may still be writing under the state folder when the row ends (ENOTEMPTY in this hook under load: final-mac-n24 of round 6, and 3 of 4 runs of the file beside a full run; 6 of 6 clean alone); the removal waits for it, bounded (2 s), as fifo-history's does
  const dirs = { root, home: join(root, "home"), state: join(root, "state"), project: join(root, "project") };
  for (const d of [dirs.home, dirs.state, dirs.project]) mkdirSync(d, { mode: 0o700 });
  return dirs;
}
/** One tool call of Claude Code through the launcher: the condition and the marker, no binding import. */
function unboundCall({ home, state, project }, traceCopies = []) {
  const options = [...traceCopies.map((copy) => "--import=" + pathToFileURL(copy).href), "--conditions=irontrellis-test"];
  const input = JSON.stringify({ session_id: "m6", transcript_path: project + "/.claude/t.jsonl", cwd: project, permission_mode: "default",
    hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "toolu_m6_1" });
  const r = spawnSync(process.execPath, [BIN, "claude-code", "PreToolUse"], {
    cwd: project, input, encoding: "utf8", timeout: 60_000,
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C", TMPDIR: tmpdir(), NO_COLOR: "1", ...homeEnv(home), IRONTRELLIS_HOME: state,
      IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN, NODE_OPTIONS: options.join(" ") },
  });
  assert.ifError(r.error);
  return r;
}
function assertRefused(r) {
  const expected = PROTOCOLS["claude-code"].replyError(ACCOUNT_REFUSAL, true);
  assert.equal(expected.exitCode, 2);
  assert.deepEqual({ status: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr },
    { status: 2, signal: null, stdout: expected.stdout, stderr: expected.stderr.endsWith("\n") ? expected.stderr : expected.stderr + "\n" },
    "the host's blocking form of the account refusal, and nothing else");
  assert.doesNotMatch(r.stdout + r.stderr, /No checkout account home is bound|Run checkout tests through|"permissionDecision"\s*:\s*"allow"/);
}
/** fs-trace-567.mjs as a tool: no product code, no test condition; PATH only. */
function traceTool(args) {
  const r = plain.spawnSync(process.execPath, [TEMPLATE, ...args], { encoding: "utf8", timeout: 60_000, env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } });
  assert.ifError(r.error);
  return r;
}
function traceCopy(root, name, protectedRoot) {
  const copy = join(root, name + ".mjs"), notes = join(root, name + ".jsonl");
  const made = traceTool(["make-copy", copy, notes, ...(protectedRoot === undefined ? [] : [protectedRoot])]);
  assert.equal(made.status, 0, "fs-trace-567 make-copy: " + made.stdout + made.stderr);
  return { copy, notes };
}
/** verify, once every traced process has written its summary (the worker and the refusal helper outlive the front a moment). */
function verdictOf(notes) {
  let last;
  for (let i = 0; i < 80; i += 1) {
    const r = traceTool(["verify", notes]);
    last = { code: r.status, report: JSON.parse(r.stdout) };
    if (last.code !== 3) return last; // 3: a process loaded the trace and has not ended yet
    sleepSync(250);
  }
  return last;
}

test("M6: the hook entry under the test condition and the runner's marker with no account home bound: a Claude Code tool call is refused in the host's blocking form (the account refusal text, exit 2)", { skip: !posix, timeout: 120_000 }, (t) => {
  assert.equal(process.env.IRONTRELLIS_TEST_RUN, "with-test-seams-v1", "this row runs under scripts/with-test-seams.mjs (the marker is passed on, never written here)");
  assertRefused(unboundCall(fixture(t)));
});

test("M6, traced (fs-trace-567): the same unbound call with the trace in every process: refused, with zero file accesses under the account's real .irontrellis folder (no account read); the contrast, traced on the call's own state folder, records the accesses to its worker slots", {
  skip: !posix ? true : TEMPLATE === undefined || TEMPLATE === "" ? "SKIPPED, NOT A PASS: set FS_TRACE_567 to the absolute path of the fs-trace-567.mjs template" : false,
  timeout: 240_000,
}, (t) => {
  assert.ok(isAbsolute(TEMPLATE) && existsSync(TEMPLATE), "FS_TRACE_567 names the template: " + TEMPLATE);
  {
    const dirs = fixture(t);
    const { copy, notes } = traceCopy(dirs.root, "trace-real");
    assertRefused(unboundCall(dirs, [copy]));
    const { code, report } = verdictOf(notes);
    assert.equal(code, 0, "fs-trace-567 verify (the real folder): " + JSON.stringify(report));
    assert.equal(report.totalHits, 0);
    assert.ok(report.processesLoaded >= 2 && report.summaries === report.processesLoaded, "the front and its worker carried the trace and ended: " + JSON.stringify(report));
    const loads = readFileSync(notes, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l)).filter((l) => l.loaded === true);
    for (const l of loads) assert.ok(l.roots.some((r) => r.toLowerCase() === join(userInfo().homedir, ".irontrellis").toLowerCase()), "the protected root is the account's real folder: " + JSON.stringify(l.roots));
  }
  {
    const dirs = fixture(t);
    const { copy, notes } = traceCopy(dirs.root, "trace-state", dirs.state);
    assertRefused(unboundCall(dirs, [copy]));
    const { code, report } = verdictOf(notes);
    assert.equal(code, 1, "fs-trace-567 verify (the call's own state folder): hits are expected: " + JSON.stringify(report));
    assert.ok(report.processesLoaded >= 2, JSON.stringify(report));
    const hits = readFileSync(notes, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l)).filter((l) => typeof l.op === "string");
    assert.ok(hits.some((l) => l.path.includes(join("run", "workers"))), "the call's own worker slot folder is among the recorded accesses: " + JSON.stringify(hits.slice(0, 5)));
  }
});
