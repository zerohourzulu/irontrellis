// ROTATED-RESUME-01 through the built hook: after an owner key change with nothing signed under the new key since, the
// SessionStart reply warns ROTATION_CHECKPOINT_MISSING with the command to run; once `irontrellis checkpoint create` (here
// the owner handle's checkpoint()) has written one, the next SessionStart has no such warning. Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadOwnerKeyFile, openHistoryStore, openLocalOwner, ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs"; import { macProjectSet } from "./support/mac-account.mjs"; const MAC = macProjectSet(); // MR-586 addendum 8 (3): on macOS each project of this file has a private test account, published before its first host event

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const RISK = "--i-understand-same-user-risk";
function run(args, { cwd, stdin = "" } = {}) {
  const mac = MAC?.of(cwd); mac?.beforeRun(args); const r = noHang(spawnSync(process.execPath, [BIN, ...(mac ? mac.args(args) : args)], { cwd, input: stdin, encoding: "utf8", env: mac ? mac.env() : { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME }, timeout: HANG_MS }), "irontrellis-hook " + args.join(" "));
  let json;
  try { json = r.stdout.trim() === "" ? undefined : JSON.parse(r.stdout); } catch { json = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json };
}
const sessionStart = (dir, session) => ({ session_id: session, transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" });
const start = (dir, session) => run(["claude-code", "SessionStart"], { cwd: dir, stdin: JSON.stringify(sessionStart(dir, session)) });
const configOf = (dir) => JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8"));
const historyOf = (dir) => resolve(dir, configOf(dir).history);
const ownerOf = (dir) => {
  const config = configOf(dir);
  return openLocalOwner({ historyFile: historyOf(dir), domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
};
/** Everything the reply says, wherever the protocol puts the warning. */
const said = (r) => JSON.stringify(r.json ?? {}) + r.stderr;

test("ROTATED-RESUME-01 hook: SessionStart warns ROTATION_CHECKPOINT_MISSING after a key change with no checkpoint under the new key; the warning goes once one is written", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const dir = MAC?.create("irontrellis-hook-rotated-") ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-rotated-"))));
  t.after(() => { rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); rmSync(STATE_HOME, { recursive: true, force: true, maxRetries: 10 }); });
  assert.equal(run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: dir }).code, 0);
  const first = start(dir, "cc-rotated-1");
  assert.equal(first.code, 0, first.stderr);
  assert.doesNotMatch(said(first), /ROTATION_CHECKPOINT_MISSING/, "nothing to say before a key change");
  // A rotation recorded by a process that died before settling its key files: nothing is signed under the new key yet.
  const history = historyOf(dir);
  const owner = ownerOf(dir);
  const prepared = await owner.prepareOwnerKeyRotation();
  const signer = loadOwnerKeyFile(ownerKeyPathFor(history));
  owner.close();
  const store = openHistoryStore(history, { signer });
  store.append(JSON.parse(JSON.stringify(prepared.event)));
  store.close();
  const warned = start(dir, "cc-rotated-2");
  assert.equal(warned.code, 0, warned.stderr);
  assert.match(said(warned), /IronTrellis: ROTATION_CHECKPOINT_MISSING: owner key \S+ has no resume root since the owner keys changed at position \d+.*Run: irontrellis checkpoint create/);
  // The remedy (what irontrellis checkpoint create calls), then no warning.
  const settled = ownerOf(dir);
  await settled.checkpoint();
  settled.close();
  const after = start(dir, "cc-rotated-3");
  assert.equal(after.code, 0, after.stderr);
  assert.doesNotMatch(said(after), /ROTATION_CHECKPOINT_MISSING/);
});
