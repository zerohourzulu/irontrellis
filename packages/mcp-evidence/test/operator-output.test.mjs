// The evidence server's line for its operator is best effort: whatever the client did with the server's error output, the server answers
// and stays. Three states of that output: closed by the client, open and full with nobody reading, and read as usual. Build first.
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { closeSync, constants, mkdtempSync, openSync, rmSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { createDemo } from "../dist/setup.js";
import { TOOL_NAME } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";
import { ownHomeEnv } from "./support/home.mjs";

const SERVER = fileURLToPath(new URL("../dist/server.js", import.meta.url)), LIMIT = 15_000;
const pause = (ms) => new Promise((done) => setTimeout(done, ms));
/** A pipe that is open and already full, and that nobody reads. */
function unread(t, root) {
  const path = join(root, "unread");
  assert.equal(spawnSync("mkfifo", ["-m", "600", path]).status, 0);
  const holder = openSync(path, constants.O_RDWR | constants.O_NONBLOCK), output = openSync(path, constants.O_WRONLY);
  t.after(() => { closeSync(holder); closeSync(output); });
  for (const size of [4096, 1]) { const bytes = Buffer.alloc(size, 10); try { for (;;) writeSync(holder, bytes); } catch (error) { assert.equal(error.code, "EAGAIN"); } }
  return output;
}

for (const state of ["closed", "full", "read"])
  test(`error output ${state}: after a message that is not MCP the server answers the next call and stays`, { skip: process.platform === "win32" && state === "full" ? "Windows has no mkfifo" : false, timeout: 60_000 }, async (t) => {
    const root = tracked(mkdtempSync(join(tmpdir(), "ite-output-")));
    t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
    const { configFile } = await createDemo(join(root, "case"));
    const child = spawn(process.execPath, [SERVER, "--config", configFile], { stdio: ["pipe", "pipe", state === "full" ? unread(t, root) : "pipe"], env: ownHomeEnv() });
    let ended, stderr = "";
    const exit = new Promise((done) => child.once("exit", (code, signal) => { ended = { code, signal }; done(); })), waiting = new Map();
    t.after(async () => { child.kill("SIGKILL"); await exit; });
    child.stdin.on("error", () => {});
    if (state === "closed") child.stderr.destroy(); else if (state === "read") child.stderr.on("data", (chunk) => { stderr += chunk; });
    createInterface({ input: child.stdout }).on("line", (line) => { const m = JSON.parse(line); waiting.get(m.id)?.(m); });
    const write = (value) => child.stdin.write(JSON.stringify(value) + "\n");
    const ask = async (id, method, params) => {
      const answer = new Promise((done) => waiting.set(id, done));
      write({ jsonrpc: "2.0", id, method, params });
      const got = await Promise.race([answer, exit.then(() => pause(100)), pause(LIMIT)]);
      assert.ok(got !== undefined, ended === undefined ? `the server runs but gave no answer in ${LIMIT} ms` : `the server ended without an answer: ${JSON.stringify(ended)}`);
      return got.result;
    };
    await ask(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test-host", version: "1" } });
    write({ jsonrpc: "2.0", method: "notifications/initialized" });
    write({});
    for (const [id, status] of [[2, "RECORDED"], [3, "RECONCILIATION_ONLY"]]) {
      const result = await ask(id, "tools/call", { name: TOOL_NAME, arguments: { operationId: "collection:42", resource: "incident:42" } });
      assert.equal(result.structuredContent.status, status, JSON.stringify(result.structuredContent));
      await pause(100);
    }
    assert.equal(ended, undefined, "the server stays");
    if (state === "read") assert.match(stderr, /MCP_TRANSPORT_ERROR/, "the message leaves its line");
  });
