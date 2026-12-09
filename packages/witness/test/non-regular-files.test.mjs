// A FIFO (or any non-regular file) at the witness's log, server lock, config or key is refused at once instead of
// blocking the server or `irontrellis-witness check` in open(2). The lock is never removed, not even with
// --force-unlock: no witness server wrote it. Each case runs in a child process with a time limit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { lstatSync, mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const DIST = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const hasMkfifo = process.platform !== "win32" && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;
const mkfifo = (path) => { const r = spawnSync("mkfifo", [path]); assert.equal(r.status, 0, String(r.stderr)); };

function inChild(body, dir) {
  const code = `const w = await import(${JSON.stringify(DIST)}); const dir = process.argv[1];
    const out = (v) => process.stdout.write(JSON.stringify(v));
    try { out({ value: await (${body})(w, dir) ?? null }); } catch (e) { out({ name: e?.name ?? null, message: String(e?.message ?? e) }); }`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", code, "--", dir], { encoding: "utf8", timeout: 20_000 });
  if (r.error?.code === "ETIMEDOUT" || r.signal !== null) return { timedOut: true, stderr: r.stderr };
  return JSON.parse(r.stdout);
}

test("a FIFO at the witness log, server lock, config or key is refused at once, never waited on", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-witness-fifo-")));
  try {
    const cases = [
      ["log.jsonl", "async (w, dir) => { const r = w.checkLog(dir, { verifierKey: 'x', origin: 'x' }); return { ok: r.ok, problems: r.problems.map((p) => p.message) }; }"],
      ["server.lock", "async (w, dir) => { w.acquireServerLock(dir, { warn: () => {} }); }"],
      ["server.lock", "async (w, dir) => { w.acquireServerLock(dir, { warn: () => {}, force: true }); }"],
      ["config.json", "async (w, dir) => { w.loadConfig(dir + '/config.json'); }"],
      ["witness-key.json", "async (w, dir) => { w.loadWitnessKey(dir + '/witness-key.json'); }"],
    ];
    for (const [name, body] of cases) {
      const path = join(dir, name);
      rmSync(path, { force: true });
      mkfifo(path);
      const result = inChild(body, dir);
      assert.notEqual(result.timedOut, true, `${name}: blocked on a FIFO`);
      if (name === "log.jsonl") {
        assert.equal(result.value.ok, false, JSON.stringify(result));
        assert.ok(result.value.problems.some((m) => /not a regular file/.test(m)), JSON.stringify(result));
      } else {
        assert.match(result.message ?? "", /not a regular file/, `${name}: ${JSON.stringify(result)}`);
      }
      assert.ok(lstatSync(path).isFIFO(), `${name}: left where it was`);
      rmSync(path);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The log and checkpoint append handles (async opens): a FIFO there, given directly or swapped in for the log between
// its scan and its append open, is refused at once; a regular log and checkpoint file still create, append, reopen.
const DIST_LOG = fileURLToPath(new URL("../dist/log.js", import.meta.url));
function logChild(body, dir) {
  const code = `const x = await import(${JSON.stringify(DIST_LOG)}); const fs = await import("node:fs"); const cp = await import("node:child_process");
    const dir = process.argv[1]; const out = (v) => process.stdout.write(JSON.stringify(v));
    const ENTRY = { version: "irontrellis-witness-entry/1", kind: "REGISTERED", historyId: "0x" + "ab".repeat(32), receivedAt: 7, genesis: { note: "n", index: 0 } };
    try { out({ value: await (${body})(x, fs, cp, dir, ENTRY) ?? null }); } catch (e) { out({ name: e?.name ?? null, code: e?.code ?? null, message: String(e?.message ?? e) }); }`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", code, "--", dir], { encoding: "utf8", timeout: 20_000 });
  if (r.error?.code === "ETIMEDOUT" || r.signal !== null) return { timedOut: true, stderr: r.stderr };
  return JSON.parse(r.stdout);
}

test("the witness log and checkpoint append opens: a FIFO given directly, or swapped in after the scan, is refused at once", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-witness-append-")));
  try {
    const checkpoint = logChild(`async (x, fs, cp, dir) => { const p = dir + "/checkpoints.jsonl"; cp.spawnSync("mkfifo", [p]); await x.CheckpointFile.open(p); }`, dir);
    assert.notEqual(checkpoint.timedOut, true, "CheckpointFile.open blocked on a FIFO");
    assert.equal(checkpoint.code, "ENOTREGULAR", JSON.stringify(checkpoint));
    rmSync(join(dir, "checkpoints.jsonl"));
    const swapped = logChild(`async (x, fs, cp, dir, ENTRY) => {
      const p = dir + "/log.jsonl";
      fs.writeFileSync(p, x.encodeLogLine({ index: 0, entry: ENTRY }));
      await x.LogFile.open(p, () => { fs.unlinkSync(p); cp.spawnSync("mkfifo", [p]); }, () => {});
    }`, dir);
    assert.notEqual(swapped.timedOut, true, "LogFile.open blocked on a FIFO swapped in after its scan");
    assert.equal(swapped.code, "ENOTREGULAR", JSON.stringify(swapped));
    assert.ok(lstatSync(join(dir, "log.jsonl")).isFIFO(), "the FIFO is left where it was");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a regular witness log and checkpoint file still create, append (fsync), close and reopen as before", () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-witness-append-ok-")));
  try {
    const result = logChild(`async (x, fs, cp, dir, ENTRY) => {
      const p = dir + "/log.jsonl", c = dir + "/checkpoints.jsonl";
      const log = await x.LogFile.open(p, () => {}, () => {});
      await log.append({ index: 0, entry: ENTRY });
      await log.close();
      let seen = 0;
      const again = await x.LogFile.open(p, () => { seen += 1; }, () => {});
      await again.append({ index: 1, entry: { ...ENTRY, receivedAt: 8 } });
      await again.close();
      const cf = await x.CheckpointFile.open(c);
      await cf.append({ note: "n", size: 2, time: 9 });
      await cf.close();
      const cf2 = await x.CheckpointFile.open(c);
      await cf2.append({ note: "m", size: 3, time: 10 });
      await cf2.close();
      return { seen, logLines: fs.readFileSync(p, "utf8").trim().split("\\n").length, checkpointLines: fs.readFileSync(c, "utf8").trim().split("\\n").length, mode: (fs.statSync(p).mode & 0o777).toString(8) };
    }`, dir);
    assert.notEqual(result.timedOut, true);
    assert.deepEqual(result.value, { seen: 1, logLines: 2, checkpointLines: 2, mode: process.platform === "win32" ? result.value?.mode : "600" }, JSON.stringify(result));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("import-key-events: a bundle read from a pipe past the 64 MiB cap is INPUT_TOO_LARGE (--json), exit 1, nothing imported", { skip: process.platform === "win32" && "POSIX pipes" }, async () => {
  const { BIN, tempDir, witnessLib } = await import("./helpers.mjs");
  const { dir, cleanup } = tempDir();
  try {
    witnessLib.initDataDir(dir, "test.witness");
    const r = spawnSync(process.execPath, [BIN, "import-key-events", "--data", dir, "/dev/stdin", "--json"], { encoding: "utf8", input: Buffer.alloc(64 * 1024 * 1024 + 1, 0x20), env: { ...process.env, NO_COLOR: "1" }, timeout: 60_000 });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const error = JSON.parse(r.stdout).error;
    assert.equal(error.code, "INPUT_TOO_LARGE", r.stdout);
    assert.match(error.message, /more than 67108864 bytes/);
  } finally {
    cleanup();
  }
});
