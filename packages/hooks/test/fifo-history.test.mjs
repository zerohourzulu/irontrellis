// A FIFO planted where the hook's history should be: PreToolUse answers at once (refused, failOpen off) instead of
// blocking in open(2) until the host's timeout. On a host that lets a timed-out PreToolUse through, that hang disabled
// the guard. Each call runs with a time limit, so a regression fails instead of hanging the suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: a hook call that hangs past its 30 s bound fails its test, named, instead of stalling the run (the PreToolUse call keeps its own named check below). */
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past 30 s: ${what}`); return r; };
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;

test("PreToolUse with a FIFO at the history path is refused at once (exit 2), it does not hang", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, (t) => {
  const home = tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-home-")));
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-proj-"))));
  t.after(() => { rmSync(home, { recursive: true, force: true }); rmSync(dir, { recursive: true, force: true }); });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home };
  const run = (args, stdin = "") => spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input: stdin, encoding: "utf8", env, timeout: 30_000 });
  assert.equal(noHang(run(["init", "--agent", "claude-code", "--allow", "write-file", "--json"]), "irontrellis-hook init").status, 0);
  const history = JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8")).history;
  assert.equal(history, join(home, "projects", createHash("sha256").update(dir).digest("hex").slice(0, 16), "history.jsonl"));
  rmSync(history);
  assert.equal(spawnSync("mkfifo", [history]).status, 0);
  const payload = { session_id: "cc-1", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(dir, "notes.txt"), content: "x" }, tool_use_id: "t1" };
  const r = run(["claude-code", "PreToolUse"], JSON.stringify(payload));
  assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook blocked on the FIFO");
  assert.equal(r.signal, null);
  assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stderr, /not a regular file/);
});
