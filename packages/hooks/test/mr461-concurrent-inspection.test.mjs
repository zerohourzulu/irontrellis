// MR-461 (Coordinator's proof request): a long inspection holds no history lock or writer, and another hook process records its
// refusal to the same history meanwhile, within its record budget, with no HISTORY_CONFLICT.
// Where the hook takes what (src/hook.ts, answer()): protection() runs first (:624) on the config and the call only; the history
// is opened after it (openOwner, :647); a refusal is recorded after the decision (recordToolRefusal, :690), and the history's
// writer lock is taken only inside that append (core owner.ts appendEvent), bounded by recordBudgetMs (src/refusals.ts:102).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { runBounded } from "./support/bounded-child.mjs";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { loadConfig, protection } from "../dist/index.js";
import * as protect from "../dist/protect.js";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const WINDOWS = process.platform === "win32";

function project(t) {
  const home = tracked(mkdtempSync(join(tmpdir(), "mr461-conc-home-")));
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr461-conc-proj-"))));
  t.after(() => { rmSync(home, { recursive: true, force: true }); rmSync(dir, { recursive: true, force: true }); });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home, CLAUDE_PROJECT_DIR: dir };
  const run = (args, stdin = "") => noHang(spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input: stdin, encoding: "utf8", env, timeout: HANG_MS }), "irontrellis-hook " + args.join(" "));
  assert.equal(run(["init", "--agent", "claude-code", "--allow", "write-file", "--json"]).status, 0);
  const history = JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8")).history;
  const base = { session_id: "cc-1", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default" };
  assert.equal(run(["claude-code", "SessionStart"], JSON.stringify({ ...base, hook_event_name: "SessionStart", source: "startup" })).status, 0);
  const event = (command, n) => JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command }, tool_use_id: `t${n}` });
  const shellSync = (command, n) => run(["claude-code", "PreToolUse"], event(command, n));
  // An MCP call to server srvN: refused (no call-mcp grant), its refusal key differs per server, so it is appended, not coalesced.
  const mcpSync = (server, n) => run(["claude-code", "PreToolUse"], JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name: `mcp__${server}__do`, tool_input: {}, tool_use_id: `m${n}` }));
  // MR-475 item 3: bound to the test (killed with its process group past 60 s; the wait then rejects naming the command).
  const shellAsync = (command, n) => runBounded(process.execPath, [BIN, "claude-code", "PreToolUse"], { cwd: dir, env, stdio: ["pipe", "pipe", "pipe"] }, { input: event(command, n), limitMs: HANG_MS })
    .then(({ code, stdout, stderr }) => ({ status: code, stdout, stderr }));
  const refusals = () => openHistoryStore(history).state().events.filter((e) => e.type === "REQUEST_REFUSED").length;
  const spooled = () => { const f = `${history}.refusals.spool`; return existsSync(f) ? readFileSync(f, "utf8").trim().split("\n").filter(Boolean).length : 0; };
  return { dir, env, history, shellSync, mcpSync, shellAsync, refusals, spooled };
}
/** A long shell command of path-like words (the slowest inspection: every word is resolved), just under this host's limit. */
function longCommand(dir, length) {
  let s = "ls", i = 0;
  while (s.length < length - 80) { s += ` src/mod${i % 20}/part${i % 5}/file${i}.ts ${join(dir, "lib", `m${i % 30}`, `f${i}.js`)}`; i += 1; }
  return s;
}
const notConflict = (r) => assert.doesNotMatch(`${r.stdout}${r.stderr}`, /HISTORY_CONFLICT|already has an active writer|RECORD_DEADLINE/);

test("MR-461 proof (in process): while protection() inspects a long call, no writer lock exists and another hook process records its refusal at once", async (t) => {
  const p = project(t);
  const config = loadConfig(p.env, p.dir);
  const before = p.refusals();
  let seen;
  // The seam's realpath is called inside protection() (forced win32: the root of the first path it resolves): the call is
  // mid-inspection there. Process B records its refusal then.
  const seam = { realpath: (path) => {
    if (seen === undefined) {
      seen = { lockDuringInspection: existsSync(`${p.history}.writer-lock`) };
      seen.b = p.mcpSync("srvb", 2); // refused (no call-mcp grant) and recorded
    }
    return realpathSync.native(path);
  } };
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  let a;
  try { a = protection(config, "Bash", { command: longCommand(p.dir, protect.INSPECT_MAX_VALUE_WINDOWS - 200) }, p.dir, p.env, seam); }
  finally { Object.defineProperty(process, "platform", descriptor); }
  assert.ok(seen !== undefined, "the seam ran inside protection()");
  assert.equal(seen.lockDuringInspection, false, "no history writer lock while protection() inspects");
  assert.equal(seen.b.status, 2, `${seen.b.stdout}${seen.b.stderr}`); notConflict(seen.b);
  assert.equal(p.refusals(), before + 1, "B's refusal is in the history (recorded within its budget, not spooled)");
  assert.equal(p.spooled(), 0, "nothing spooled");
  assert.equal(a, undefined, "A's long call names nothing protected");
});

test("MR-461 proof (processes): a hook process on a long call near the limit and another hook process recording a refusal, side by side: both record, no conflict", { timeout: 300_000 }, async (t) => {
  const p = project(t);
  const limit = WINDOWS ? protect.INSPECT_MAX_VALUE_WINDOWS : protect.INSPECT_MAX_VALUE_POSIX;
  const long = longCommand(p.dir, limit - 500);
  assert.ok(long.length < limit && long.length > limit - 600);
  const before = p.refusals();
  for (let round = 0; round < 3; round += 1) {
    const a = p.shellAsync(long, 100 + round);   // A: the long inspection, then its own refusal (no run-shell grant)
    const b = p.mcpSync(`srv${round}`, 200 + round); // B: started at the same moment, records its own (a new key each round)
    const ra = await a;
    for (const r of [ra, b]) { assert.equal(r.status, 2, `${r.stdout}${r.stderr}`); notConflict(r); }
  }
  // A's refusals share one key (coalesced within 60 s when A's own is the latest); each B's is new: at least B's three and A's
  // first are appended. None was spooled: each record was made (or coalesced) within its budget, and none met a live writer.
  assert.ok(p.refusals() >= before + 4, `refusals: ${p.refusals() - before}`);
  assert.equal(p.spooled(), 0, "none was spooled: each was recorded within its budget");
});
