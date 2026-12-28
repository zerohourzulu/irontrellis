// MR-223 (1): since MR-221 L5 the gateway reads its case (gateway.json, keys, the history) after the first frame. A
// configuration error must still refuse at spawn: gateway.json is parsed and checked before any frame, with no history read
// and no lease, and the start refuses at once (exit 2, the same one JSON line as a start whose input is empty). At 4ecc526e the
// process waited for a frame instead.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));

async function caseFixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "start-config-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  return f;
}
/** Spawn with the input left open and no frame written; resolves the exit, or "no exit" after 20 s. */
function startWithOpenInput(t, configFile) {
  const p = spawn(process.execPath, [CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => { if (p.exitCode === null && p.signalCode === null) p.kill("SIGKILL"); });
  let out = "", err = "";
  p.stdout.on("data", (c) => { out += c; }); p.stderr.on("data", (c) => { err += c; }); p.stdin.on("error", () => {});
  return Promise.race([new Promise((done) => p.on("exit", (code) => done({ code, out, err: () => err }))), new Promise((done) => setTimeout(() => done("no exit after 20 s with no frame"), 20_000))]);
}

for (const [label, change] of [
  ["gateway.json that is not JSON", () => "{ not json"],
  ["gateway.json that parses but is invalid (an unknown field)", (text) => JSON.stringify({ ...JSON.parse(text), unexpectedField: true }, null, 2) + "\n"],
]) {
  test(`MR-223: ${label} refuses at spawn, before any frame, with exit 2 and the same refusal as with an empty input`, async (t) => {
    const f = await caseFixture(t);
    writeFileSync(f.configFile, change(readFileSync(f.configFile, "utf8")), { mode: 0o600 });
    const storage = join(f.directory, "records");
    const r = await startWithOpenInput(t, f.configFile);
    assert.notEqual(r, "no exit after 20 s with no frame", "refused at spawn");
    assert.equal(r.code, 2, r.err());
    assert.equal(r.out, "", "nothing on stdout");
    const line = r.err().trim().split("\n").pop(), json = JSON.parse(line);
    assert.deepEqual([json.status, json.reason], ["REFUSED", "GATEWAY_CONFIGURATION_UNAVAILABLE"], line);
    assert.match(json.detail, /gateway\.json/, "names gateway.json");
    const empty = spawnSync(process.execPath, [CLI, "--config", f.configFile], { input: "", encoding: "utf8", timeout: 60_000 });
    assert.equal(empty.status, 2);
    assert.equal(empty.stderr.trim().split("\n").pop(), line, "the same refusal line");
    assert.equal(existsSync(join(storage, "gateway-host.lock.json")), false, "no lease taken");
  });
}

test("a missing gateway.json, key file or connector key file is named in the refusal (its label, never its path), at a start and by irontrellis-mcp-ops", async (t) => {
  const f = await caseFixture(t), OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
  const last = (args, said) => { const r = spawnSync(process.execPath, args, { input: "", encoding: "utf8", timeout: 60_000 }); assert.equal(r.status, 2, r.stderr); assert.equal(r.stdout, ""); assert.ok(r.stderr.includes('"detail":' + JSON.stringify(said).slice(0, -1)), r.stderr); return JSON.parse(r.stderr.trim().split("\n").pop()); };
  const missing = (path, label, args) => {
    renameSync(path, path + ".aside");
    try {
      const said = `${label} could not be used: it does not exist (ENOENT).`, line = last(args, said);
      assert.equal(line.errorReason, "ENOENT", JSON.stringify(line));
      assert.ok(line.detail.startsWith(said), line.detail);
      assert.ok(!line.detail.includes(f.directory), "no path in the detail");
    } finally { renameSync(path + ".aside", path); }
  };
  const start = [CLI, "--config", f.configFile];
  missing(f.configFile, "gateway.json", start);
  missing(f.config.keyFile, "The key file (keyFile)", start);
  missing(f.config.connector.keyFile, "The connector key file (connector.keyFile)", start);
  missing(f.configFile, "gateway.json", [OPS, "inspect", "--config", f.configFile]);
});
