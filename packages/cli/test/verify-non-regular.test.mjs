// `irontrellis verify` on a history path that is a FIFO (or a directory) fails at once with a plain read error. It used to
// block in open(2) until a writer appeared. Run with a time limit, so a regression fails instead of hanging the suite.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;
const verify = (history) => spawnSync(process.execPath, [BIN, "verify", "--history", history, "--no-remote", "--reason", "test: offline verify of a non-regular history path", "--json"], { encoding: "utf8", timeout: 30_000, env: { ...process.env, NO_COLOR: "1" } });
const tempDir = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-verify-fifo-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };

test("verify on a FIFO at the history path fails at once (READ_UNAVAILABLE, not a regular file); it does not hang", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, (t) => {
  const fifo = join(tempDir(t), "history.jsonl");
  assert.equal(spawnSync("mkfifo", [fifo]).status, 0);
  const r = verify(fifo);
  assert.notEqual(r.error?.code, "ETIMEDOUT", "verify blocked on the FIFO");
  assert.equal(r.signal, null);
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(`${r.stdout}\n${r.stderr}`, /READ_UNAVAILABLE/);
  assert.match(`${r.stdout}\n${r.stderr}`, /not a regular file/);
});

test("verify on a directory at the history path fails with the same plain read error", { skip: !POSIX && "POSIX" }, (t) => {
  const path = join(tempDir(t), "history.jsonl");
  mkdirSync(path);
  const r = verify(path);
  assert.equal(r.signal, null);
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(`${r.stdout}\n${r.stderr}`, /not a regular file/);
});
