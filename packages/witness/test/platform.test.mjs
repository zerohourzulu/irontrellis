// Windows readiness of the witness (docs/PLATFORMS.md): the signals `serve` answers per platform, the portable
// admin-token reload that stands in for SIGHUP, the skipped directory fsync, the mode checks that do not apply to
// Windows's synthetic modes, and the named CRLF defect in log.jsonl. The win32 branches run with `process.platform`
// reporting "win32" (the file system stays POSIX).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs, { chmodSync, existsSync, statSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BIN, tempDir as makeTemp } from "./helpers.mjs";

const tempDir = (t) => { const { dir, cleanup } = makeTemp("irontrellis-witness-platform-"); t.after(cleanup); return dir; };

const cli = await import("../dist/cli.js");
const config = await import("../dist/config.js");
const log = await import("../dist/log.js");

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const POSIX = process.platform !== "win32";
const collecting = () => {
  const lines = [];
  const at = (level) => (message, fields = {}) => lines.push({ level, message, ...fields });
  return { lines, logger: { info: at("info"), warn: at("warn"), error: at("error") } };
};
const until = async (predicate, ms = 5000) => {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("timed out");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
};

test("serve signals: SIGHUP reloads on POSIX; on Windows (no SIGHUP to send, no SIGTERM delivered) SIGINT, SIGBREAK and SIGHUP stop", () => {
  for (const os of ["linux", "darwin"]) assert.deepEqual({ ...cli.serveSignals(os) }, { SIGTERM: "stop", SIGINT: "stop", SIGHUP: "reload" });
  assert.deepEqual({ ...cli.serveSignals("win32") }, { SIGTERM: "stop", SIGINT: "stop", SIGBREAK: "stop", SIGHUP: "stop" });
  assert.equal(cli.defaultReloadIntervalMs("win32"), 5000);
  assert.equal(cli.defaultReloadIntervalMs("linux"), 0);
  assert.match(cli.HELP, /--reload-interval/);
});

test("watchAdminTokens: a changed config reloads the token hashes; a config that no longer loads keeps the previous ones", async (t) => {
  const dir = tempDir(t);
  const init = config.initDataDir(join(dir, "data"), "platform.witness");
  const loaded = config.loadConfig(init.configPath);
  const seen = [];
  const { lines, logger } = collecting();
  const stop = cli.watchAdminTokens({ setAdminTokenHashes: (hashes) => seen.push([...hashes]) }, init.configPath, 20, logger);
  t.after(stop);
  const hash = config.hashToken(config.newAdminToken());
  config.writePrivateFile(init.configPath, config.configText({ ...loaded, adminTokenHashes: [hash] }));
  await until(() => seen.length === 1);
  assert.deepEqual(seen[0], [hash]);
  assert.ok(lines.some((line) => line.message === "reloaded admin token hashes" && line.trigger === "config changed"));
  writeFileSync(init.configPath, "{ not json", { mode: 0o600 });
  await until(() => lines.some((line) => line.level === "error"));
  assert.equal(seen.length, 1, "an unreadable config is not applied");
  assert.match(lines.find((line) => line.level === "error").message, /keeping the previous tokens/);
});

test("serve --reload-interval takes 0 (off) or 1..86400 seconds; anything else is a usage error before the server starts", async (t) => {
  const dir = tempDir(t);
  let errors = "";
  const io = { out: () => {}, err: (text) => { errors += text; }, env: {}, isTTY: false };
  for (const bad of ["x", "-1", "86401", "1e3", ""]) assert.equal(await cli.main(["serve", "--data", dir, "--reload-interval", bad], io), 2, bad);
  // Review block 3, L4: 0.0001 rounded to setInterval(0), a busy loop. Below the minimum is refused (not clamped), clearly.
  assert.equal(cli.MIN_RELOAD_INTERVAL_SECONDS, 1);
  for (const small of ["0.0001", "0.0004", "0.05", "0.5", "0.999"]) {
    errors = "";
    assert.equal(await cli.main(["serve", "--data", dir, "--reload-interval", small], io), 2, small);
    assert.match(errors, new RegExp(`--reload-interval ${small.replace(".", "\\.")} is below the minimum of 1 second \\(0 turns the reload off\\)`), small);
  }
});

test("fsyncDir is skipped on win32 (a directory cannot be fsynced there); elsewhere a missing directory is an error", async (t) => {
  const missing = join(tempDir(t), "absent");
  if (POSIX) assert.throws(() => log.fsyncDir(missing), (e) => e.code === "ENOENT");
  await asPlatform("win32", () => log.fsyncDir(missing));
});

test("the witness key is not refused for its (synthetic) mode on win32; it is on POSIX", async (t) => {
  const dir = tempDir(t);
  const init = config.initDataDir(join(dir, "data"), "modes.witness");
  chmodSync(init.keyPath, 0o644);
  if (POSIX) assert.throws(() => config.loadWitnessKey(init.keyPath), /accessible by other users/);
  await asPlatform("win32", () => assert.equal(config.loadWitnessKey(init.keyPath).name, "modes.witness"));
});

test("log.jsonl with CRLF line endings is refused, and the message says why", () => {
  const good = '{"entry":{},"index":0}';
  assert.throws(() => log.parseLogLine({ text: `${good}\r`, offset: 0, length: good.length + 2, lineNumber: 1 }),
    (e) => e instanceof log.DataError && /carriage return/.test(e.message) && /LF line endings/.test(e.message));
  assert.throws(() => log.parseLogLine({ text: '{"index":0,"entry":{}}', offset: 0, length: 23, lineNumber: 1 }),
    (e) => e instanceof log.DataError && /not in canonical form$/.test(e.message));
});

// ---------------------------------------------------------------- MR-351 rows 84 and 86 (MR-389): the Windows defaults of serve and the lock
// retry, each with its POSIX contrast. On Windows they run natively; on a POSIX host the Windows half runs as a stand-in
// (process.platform reporting "win32": in this process through asPlatform, in a served child through support/as-win32.mjs).
const AS_WIN32 = fileURLToPath(new URL("./support/as-win32.mjs", import.meta.url));
const onWindows = (fn) => (POSIX ? asPlatform("win32", fn) : fn());

/** `serve` with no --reload-interval in a child (win32: natively or through the stand-in); its JSON log lines on stderr. */
function serveChild(t, dataDir, asWindows) {
  const child = spawn(process.execPath, [...(asWindows && POSIX ? ["--import", pathToFileURL(AS_WIN32).href] : []), BIN, "serve", "--data", dataDir, "--listen", "127.0.0.1:0"], { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, NO_COLOR: "1" } });
  const lines = [];
  let buffer = "";
  child.stderr.on("data", (chunk) => {
    buffer += chunk;
    for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
      const text = buffer.slice(0, i); buffer = buffer.slice(i + 1);
      try { lines.push(JSON.parse(text)); } catch { lines.push({ msg: text }); }
    }
  });
  const exited = new Promise((resolve) => child.once("exit", resolve));
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) { child.kill(); await exited; } });
  return { lines, exited, has: (msg) => lines.some((l) => l.msg === msg) };
}
test("MR-351 row 84: serve with no --reload-interval polls the config every 5 s on Windows and warns of no data-folder mode there; on POSIX it does neither", async (t) => {
  const dir = tempDir(t);
  const start = async (name, asWindows) => {
    const init = config.initDataDir(join(dir, name), `${name}.witness`);
    if (POSIX) chmodSync(join(dir, name), 0o755);
    assert.notEqual(statSync(join(dir, name)).mode & 0o077, 0, "setup: the data folder shows group/other bits");
    const server = serveChild(t, join(dir, name), asWindows);
    await until(() => server.has("listening") || server.lines.some((l) => l.level === "error"), 30_000);
    assert.ok(server.has("listening"), `setup: the server started: ${JSON.stringify(server.lines)}`);
    const hash = config.hashToken(config.newAdminToken());
    config.writePrivateFile(init.configPath, config.configText({ ...config.loadConfig(init.configPath), adminTokenHashes: [hash] }));
    return server;
  };
  const RELOADED = "reloaded admin token hashes", DATA_DIR = "the data directory is accessible by other users; chmod 700 it";
  const win = await start("win", true);
  assert.equal(win.has(DATA_DIR), false, "win32: no data-folder mode warning (the folder's ACL decides there)");
  await until(() => win.has(RELOADED), 15_000).catch(() => {});
  assert.ok(win.lines.some((l) => l.msg === RELOADED && l.trigger === "config changed"), `win32: the changed config is reloaded with no flag: ${JSON.stringify(win.lines.map((l) => l.msg))}`);
  if (!POSIX) return;
  const posix = await start("posix", false);
  assert.equal(posix.has(DATA_DIR), true, "POSIX: the data-folder mode is warned of");
  await new Promise((resolve) => setTimeout(resolve, 7000));
  assert.equal(posix.has(RELOADED), false, "POSIX: no polling by default (SIGHUP reloads)");
});

test("MR-351 row 86: taking server.lock retries Windows's transient errors (a lock just released, delete-pending, or held by a scanner) and gives up after 100; on POSIX the first is final", async (t) => {
  const dir = tempDir(t);
  const path = join(dir, "server.lock");
  let failures = 0, attempts = 0;
  const real = fs.openSync;
  fs.openSync = function (p, flags, ...rest) {
    if (String(p) === path && flags === "wx") {
      attempts += 1;
      if (failures > 0) { failures -= 1; throw Object.assign(new Error(`EPERM: operation not permitted, open '${path}'`), { code: "EPERM", errno: -4048, syscall: "open", path }); }
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = real; syncBuiltinESMExports(); });
  const warn = () => {};
  // Three transient failures, then the lock is taken: retried, not refused.
  failures = 3; attempts = 0;
  let lock;
  await onWindows(() => assert.doesNotThrow(() => { lock = log.acquireServerLock(dir, { warn }); }, "win32: retried past three transient failures"));
  assert.equal(attempts, 4, "three failures and the open that succeeded");
  assert.equal(lock.stillHeld(), true);
  assert.deepEqual(JSON.parse(fs.readFileSync(path, "utf8")).pid, process.pid, "the lock names this process");
  lock.release();
  assert.equal(existsSync(path), false, "released");
  // A lock that stays unavailable: given up after the bound, with no lock left behind.
  failures = Infinity; attempts = 0;
  await onWindows(() => assert.throws(() => log.acquireServerLock(dir, { warn }), (e) => e instanceof log.DataError && /cannot create the lock/.test(e.message)));
  assert.equal(attempts, 101, "100 retries, then the error");
  assert.equal(existsSync(path), false);
  if (!POSIX) return;
  // POSIX: the same error is not transient there; the first one is final.
  failures = 1; attempts = 0;
  assert.throws(() => log.acquireServerLock(dir, { warn }), (e) => e instanceof log.DataError);
  assert.equal(attempts, 1, "POSIX: no retry");
});
