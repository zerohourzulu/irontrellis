// A server lock that a hard stop left (another host name, as after a new container): the next step names --force-unlock, never a
// backup, and the arguments the guide gives for Docker start the server. Real command. Build first.
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = fileURLToPath(new URL("../bin/irontrellis-witness.mjs", import.meta.url));
const GUIDE = readFileSync(new URL("../../../docs/reference/witness-service.md", import.meta.url), "utf8");
const env = { ...process.env, NO_COLOR: "1" };

test("a lock left by a hard stop: the next step is --force-unlock and no backup; the guide's Docker arguments start the server", { timeout: 60_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-witness-lock-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const data = join(dir, "data"), run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", env, timeout: 30_000 });
  assert.equal(run("init", "--data", data, "--name", "lock.witness").status, 0);
  writeFileSync(join(data, "server.lock"), JSON.stringify({ pid: 1, hostname: "0f3c5a7d9e1b", createdAt: Date.now() }), { mode: 0o600 });
  const plain = run("serve", "--data", data, "--listen", "127.0.0.1:0"), json = run("serve", "--data", data, "--listen", "127.0.0.1:0", "--json");
  assert.deepEqual([plain.status, json.status, JSON.parse(json.stdout).error.code], [1, 1, "DATA"], plain.stderr + json.stderr);
  for (const text of [plain.stderr, JSON.parse(json.stdout).error.nextStep]) {
    assert.match(text, /Do not restore a backup for this/);
    assert.match(text, /start it once with --force-unlock/);
    assert.doesNotMatch(text, /restore it from a backup/);
  }
  // The image's start script hands these arguments on as they stand (deploy/docker-entrypoint.sh); only folder and port differ here.
  const given = /^ {4}(serve --data \/data --listen 0\.0\.0\.0:8411 --force-unlock)$/m.exec(GUIDE)?.[1];
  assert.ok(given, "the guide has the Docker form");
  const child = spawn(process.execPath, [BIN, ...given.replace("/data", data).replace("0.0.0.0:8411", "127.0.0.1:0").split(" ")], { env, stdio: ["ignore", "ignore", "pipe"] });
  t.after(() => child.kill("SIGKILL"));
  let log = "";
  await new Promise((done, fail) => { child.stderr.on("data", (chunk) => { log += chunk; if (log.includes('"msg":"listening"')) done(); }); child.on("close", (code) => fail(new Error(`ended ${code}: ${log}`))); });
  assert.match(log, /overriding the server lock \(--force-unlock\)/);
});

test("contrast: damaged data keeps its own step, for the data and not for a lock", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-witness-lock-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const data = join(dir, "data"), run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", env, timeout: 30_000 });
  assert.equal(run("init", "--data", data, "--name", "lock.witness").status, 0);
  writeFileSync(join(data, "log.jsonl"), "not json\n{}\n", { mode: 0o600 });
  const { status, stderr } = run("serve", "--data", data, "--listen", "127.0.0.1:0");
  assert.equal(status, 1, stderr);
  assert.match(stderr, /If a file is damaged or incomplete, keep the service stopped, preserve the directory and run irontrellis-witness check-log on a private copy/);
});

test("the address of --listen is in use: the refusal says so, not that a verifier key is wrong", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-witness-port-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const data = join(dir, "data"), run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", env, timeout: 30_000 });
  assert.equal(run("init", "--data", data, "--name", "port.witness").status, 0);
  const other = createServer();
  t.after(() => other.close());
  await new Promise((done) => other.listen(0, "127.0.0.1", done));
  const { status, stderr } = run("serve", "--data", data, "--listen", "127.0.0.1:" + other.address().port);
  assert.equal(status, 1, stderr);
  assert.match(stderr, /another program already uses the address given with --listen\. \[EADDRINUSE\]/);
  assert.match(stderr, /Next: Choose another address with --listen/);
});

test("a second serve and a second init on the data of a running witness: use the running one, no backup and no new config", { timeout: 60_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-witness-second-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const data = join(dir, "data"), run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", env, timeout: 30_000 });
  assert.equal(run("init", "--data", data, "--name", "second.witness").status, 0);
  const child = spawn(process.execPath, [BIN, "serve", "--data", data, "--listen", "127.0.0.1:0"], { env, stdio: ["ignore", "ignore", "pipe"] });
  t.after(() => child.kill("SIGKILL"));
  let log = "";
  await new Promise((done, fail) => { child.stderr.on("data", (chunk) => { log += chunk; if (log.includes('"msg":"listening"')) done(); }); child.on("close", (code) => fail(new Error(`ended ${code}: ${log}`))); });
  const serve = run("serve", "--data", data, "--listen", "127.0.0.1:0");
  assert.equal(serve.status, 1);
  assert.match(serve.stderr, /already runs on this data directory, on any computer or in any container, use that one, or stop it first\./);
  assert.doesNotMatch(serve.stderr, /from a backup/);
  const init = run("init", "--data", data, "--name", "second.witness");
  assert.equal(init.status, 1);
  assert.match(init.stderr, /Next: This directory already holds a witness, and its key and log stay as they are: start it with irontrellis-witness serve/);
  assert.doesNotMatch(init.stderr, /init writes one/);
});
