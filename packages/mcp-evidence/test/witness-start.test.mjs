// The evidence server's start on a history whose witness is asked before every read (requireOnOpen). The start used to read the
// history without asking; that passed only on an answer sealed with the owner key, and the first call replaced it. The program
// itself is started here. The witness is the core's in-test fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { createDemo } from "../dist/setup.js";
import { TOOL_NAME } from "../dist/index.js";
import { ownHomeEnv } from "./support/home.mjs";
import { tracked } from "./support/tmp.mjs";

const SERVER = fileURLToPath(new URL("../dist/server.js", import.meta.url)), DEMO = fileURLToPath(new URL("../dist/client.js", import.meta.url));
async function witnessed(t, name) {
  const witness = await startFakeWitness({ name }), root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-mcp-witness-")));
  t.after(async () => { await witness.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const demo = await createDemo(join(root, "case"));
  await demo.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: 300 });
  return { ...demo, witness, files: ["", ".head", ".witness.json"].map((end) => demo.config.historyFile + end) };
}
async function collect(f, operationId) {
  const client = new Client({ name: "irontrellis-witness-test", version: "1" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [SERVER, "--config", f.configFile], stderr: "ignore", env: ownHomeEnv() }));
  try { return (await client.callTool({ name: TOOL_NAME, arguments: { operationId, resource: "incident:42" } })).structuredContent; } finally { await client.close(); }
}
/** Not spawnSync: the witness answers from this process. */
async function run(program, ...args) {
  const child = spawn(process.execPath, [program, ...args], { stdio: ["pipe", "pipe", "pipe"], env: ownHomeEnv() });
  let stdout = "", stderr = "";
  child.stdout.on("data", (c) => { stdout += c; }); child.stderr.on("data", (c) => { stderr += c; }); child.stdin.on("error", () => {}); child.stdin.end();
  return { status: await new Promise((done) => child.on("close", done)), stdout, stderr };
}

test("three starts in a row, and the demo command, work with a witness that must be asked", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "evidence-start");
  for (const id of ["one", "two", "three"]) assert.equal((await collect(f, id)).status, "RECORDED", id);
  const demo = await run(DEMO, f.configFile);
  assert.equal(demo.status, 0, demo.stderr);
});

test("a server that keeps running asks again when the answer has run out; without the witness the call is refused, and works again with it", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "evidence-running"), client = new Client({ name: "irontrellis-witness-test", version: "1" });
  t.after(() => client.close().catch(() => {}));
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [SERVER, "--config", f.configFile], stderr: "ignore", env: ownHomeEnv() }));
  const asked = () => f.witness.state.requests.filter((r) => r.startsWith("GET /v1/histories/")).length;
  for (const operationId of ["one", "two", "three"]) {
    await new Promise((done) => setTimeout(done, 1_300)); // an answer counts for a second here (cacheMs is less)
    const before = asked(), said = (await client.callTool({ name: TOOL_NAME, arguments: { operationId, resource: "incident:42" } })).structuredContent;
    assert.equal(said.status, "RECORDED", JSON.stringify(said));
    assert.ok(asked() - before >= 1);
  }
  const call = async () => (await client.callTool({ name: TOOL_NAME, arguments: { operationId: "four", resource: "incident:42" } })).structuredContent;
  await new Promise((done) => setTimeout(done, 1_300));
  f.witness.down = true;
  const refused = await call();
  assert.deepEqual([refused.status, refused.reason, refused.mayHaveCommitted, refused.outcome], ["REFUSED", "WITNESS_UNAVAILABLE", false, "Nothing was dispatched."]);
  f.witness.down = false;
  assert.equal((await call()).status, "RECORDED");
});

test("an older copy is ROLLBACK_DETECTED at the start; with the witness gone the start is refused", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "evidence-older"), older = f.files.map((path) => [path, readFileSync(path)]);
  await f.owner.createRole({ id: "later" });
  f.owner.close();
  await new Promise((done) => setTimeout(done, 600));
  const start = () => { for (const [path, bytes] of older) writeFileSync(path, bytes, { mode: 0o600 }); return run(SERVER, "--config", f.configFile); };
  const behind = await start();
  assert.equal(behind.status, 2, behind.stderr);
  assert.equal(behind.stdout, "");
  assert.match(behind.stderr, /"code":"ROLLBACK_DETECTED"/);
  f.witness.down = true;
  const gone = await start();
  assert.equal(gone.status, 2, gone.stderr);
  assert.equal(gone.stdout, "");
  assert.match(gone.stderr, /"code":"WITNESS_UNAVAILABLE"/);
  assert.match(gone.stderr, /"nextStep":"Check that this computer can reach the witness, then start the server again\./);
});
