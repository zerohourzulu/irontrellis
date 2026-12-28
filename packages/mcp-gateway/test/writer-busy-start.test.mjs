// TWO-GATEWAYS-3: a gateway starts while another program holds the history's writer lock for a moment.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const HOLDER = fileURLToPath(new URL("./support/hold-writer-lock.mjs", import.meta.url));
async function held(t, mode, ms) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-writer-busy-start-"))), f = await setup(join(root, "case"), mode === "per-call" ? { mode, recordCalls: true } : { mode });
  const child = spawn(process.execPath, [HOLDER, f.config.historyFile, String(ms)], { stdio: ["ignore", "pipe", "inherit"] }), gone = new Promise((resolve) => child.on("close", resolve));
  t.after(async () => { child.kill(); await gone; rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await new Promise((resolve, reject) => { child.stdout.once("data", resolve); child.on("close", () => reject(new Error("the holder ended without the lock"))); });
  return { ...f, gone };
}

for (const mode of ["per-call", "exactly-once"]) test(mode + ": the lock is held for 500 ms while the gateway starts: it waits, starts and serves", async (t) => {
  const f = await held(t, mode, 500), start = performance.now();
  const g = await createGateway({ ...f.config, local: f.local });
  t.after(() => g.close());
  assert.ok(performance.now() - start >= 300, "the start waited");
  assert.equal((await g.run("create_incident_ticket", { title: "Synthetic" })).status, mode === "per-call" ? "FORWARDED" : "RESPONSE_RETAINED");
});

test("the lock is held for longer than the bound: the start fails with the store's own refusal, and a later start works", async (t) => {
  const f = await held(t, "per-call", 7500), start = performance.now();
  await assert.rejects(createGateway({ ...f.config, local: f.local }), { code: "STORE_BUSY" });
  const ms = performance.now() - start; assert.ok(ms >= 5000 && ms < 7400, "waited " + ms + " ms");
  await f.gone;
  const g = await createGateway({ ...f.config, local: f.local }); await g.close();
});

test("the command, with the lock held for longer than the bound: the refusal names the busy history, not gateway.json", async (t) => {
  const f = await held(t, "per-call", 9000);
  const first = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test-host", version: "1" } } }) + "\n";
  const r = spawnSync(process.execPath, [fileURLToPath(new URL("../dist/cli.js", import.meta.url)), "--config", join(f.directory, "gateway.json")], { input: first, encoding: "utf8", timeout: 60_000, env: { ...getDefaultEnvironment(), ...homeEnv(f.directory) } });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.equal(r.stdout, "");
  assert.equal(r.stderr, JSON.stringify({ status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", code: "GATEWAY_UNAVAILABLE",
    detail: "another program was writing to this gateway's history and did not finish within the time the gateway waits. Nothing was started: the gateway is not running.", nextStep: "Start the gateway again." }) + "\n");
});
