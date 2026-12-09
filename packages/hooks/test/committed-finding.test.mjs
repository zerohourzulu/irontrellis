// CHECKPOINT-OUTCOME-01 in the hook: COMMITTED_WITH_FINDING (a write that committed and then found rollback or tamper
// evidence, or an unknown failure) is tamper-class. A tool call is refused even under "failOpen": true, and nothing is
// retried: a retried write would be a duplicate. Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { PROTOCOLS, runHook } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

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

test("hook: COMMITTED_WITH_FINDING refuses a tool call even with failOpen (tamper-class); the owner is asked once (no retry)", async (t) => {
  const p = project(t);
  let asked = 0;
  const io = { env: p.env, cwd: p.dir, now: () => Date.now(), ownerFor: () => { asked += 1; throw committed(); } };
  const reply = await runHook(PROTOCOLS["claude-code"], "PreToolUse", p.preToolUse, io);
  // The behavior first: refused (exit 2), not let through.
  assert.equal(reply.exitCode, 2, `${reply.stdout}${reply.stderr}`);
  assert.match(reply.stderr, /COMMITTED_WITH_FINDING|was committed at position 7/);
  assert.equal(asked, 1, "asked once: nothing retried");
});

test("hook control: an ordinary failure (not tamper-class) with failOpen lets the call through, so the refusal above is the finding's", async (t) => {
  const p = project(t);
  const io = { env: p.env, cwd: p.dir, now: () => Date.now(), ownerFor: () => { throw new IronTrellisError("READ_UNAVAILABLE", false, "synthetic: the history could not be read"); } };
  const reply = await runHook(PROTOCOLS["claude-code"], "PreToolUse", p.preToolUse, io);
  assert.equal(reply.exitCode, 0, `${reply.stdout}${reply.stderr}`);
});
