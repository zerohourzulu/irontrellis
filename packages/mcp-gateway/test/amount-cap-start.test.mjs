// Calls through the gateway carry no amount: the start names the amount caps that do not limit them, and a grant with maxAmount refuses them.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { loadGatewayConfig } from "../dist/config.js";
import { createGateway } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";

const HOUR = 3_600_000, BIN = fileURLToPath(new URL("../bin/irontrellis-mcp-gateway.mjs", import.meta.url));
const MODES = [["exactly-once", {}], ["per-call, recorded", { mode: "per-call", recordCalls: true }], ["per-call, not recorded", { mode: "per-call" }]];
async function made(t, options) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-amount-cap-"))));
  const f = await createDemoCase(join(dir, "case"), options);
  t.after(() => { f.owner.close(); rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); });
  const budget = (budgetId, subjects = {}, more = {}) => f.owner.declareBudget({ budgetId, subjects: { actorIds: null, roleIds: null, actions: null, resources: null, ...subjects }, metric: null, period: { kind: "NONE" }, amountCap: "100", countCap: null, perOperationCap: null, notBefore: null, expiresAt: null, ...more });
  return { ...f, budget, tickets: () => readdirSync(f.directory).filter((n) => /^ticket-\d+\.json$/.test(n)).length };
}
/** The real start: one MCP frame, then the client closes; what the operator reads on stderr. */
const started = (configFile) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, [BIN, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"] });
  let stderr = ""; child.stderr.on("data", (d) => { stderr += d; });
  child.stdout.once("data", () => child.stdin.end()); child.on("error", reject); child.on("close", () => resolve(stderr));
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } } }) + "\n");
});

test("the start names every amount cap in force that covers the worker, and no other budget", async (t) => {
  const f = await made(t, { mode: "per-call", recordCalls: true }), now = Date.now();
  await f.budget("covers:all"); await f.budget("covers:role", { roleIds: ["analyst"], actions: ["create_ticket"] });
  await f.budget("other:agent", { actorIds: ["gateway"] }); await f.budget("other:action", { actions: ["pay"] });
  await f.budget("later", {}, { notBefore: now + HOUR }); await f.budget("count", {}, { amountCap: null, countCap: 5 });
  await f.budget("per:operation", {}, { amountCap: null, perOperationCap: "60" }); await f.budget("closed"); await f.owner.closeBudget({ budgetId: "closed" });
  assert.deepEqual(loadGatewayConfig(f.configFile).amountCaps, ["covers:all", "covers:role", "per:operation"]);
  const said = (await started(f.configFile)).split("\n").filter((line) => line.includes("amount cap"));
  assert.deepEqual(said, ["covers:all", "covers:role", "per:operation"].map((id) => `The amount cap of budget ${id} does not limit calls through this gateway: they carry no amount.`));
});

test("a gateway without such a budget starts without the line", async (t) => {
  const f = await made(t, { mode: "per-call", recordCalls: true });
  await f.budget("count", {}, { amountCap: null, countCap: 5 });
  assert.doesNotMatch(await started(f.configFile), /amount cap/);
});

for (const [name, options] of MODES) test(`${name}: an amount cap lets the call pass with nothing deducted; a grant with maxAmount refuses it`, async (t) => {
  const f = await made(t, options); await f.budget("money");
  const open = async () => { const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner }); t.after(() => g.close()); return g; };
  await f.owner.revoke("write");
  await f.owner.grant({ id: "write:limited", to: "worker", actions: ["create-ticket", "create_ticket"], resources: ["queue:incident"], expiresAt: Date.now() + HOUR, maxAmount: 100n });
  const g = await open(), refused = await g.run("create_incident_ticket", { title: "limited" });
  assert.equal(refused.status, "DENIED", JSON.stringify(refused)); assert.match(JSON.stringify(refused), /AMOUNT_REQUIRED/); assert.equal(f.tickets(), 0);
  await f.owner.grant({ id: "write:again", to: "worker", actions: ["create-ticket", "create_ticket"], resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
  const passed = await g.run("create_incident_ticket", { title: "limited" });
  assert.equal(f.tickets(), 1, JSON.stringify(passed));
  assert.deepEqual([...openHistoryStore(f.config.historyFile, { inspect: true, witness: false }).state().budgetUsage.values()].map((u) => u.amount), options.mode === "per-call" && !options.recordCalls ? [] : ["0"]);
});
