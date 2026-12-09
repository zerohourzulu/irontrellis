// B3 stage 1 (spec r3 §15.5; B2-PACKING-06 §5): the CLI gateway packs at close, under its own lease. Then, end to end on the
// format-2 path, a packed call answers as before once its loose files are gone (AT-050's status and repeated run), with
// zero further upstream calls. Before stage A's removal unit (W5), the originals are removed by hand.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, readdirSync, existsSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { createGateway } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
// MR-464 (pre95 REAL-HOME-CHANGED): the MCP client starts the gateway with the SDK's default environment (HOME, PATH, USER, ...;
// not IRONTRELLIS_HOME), so a refusal the gateway records went to the REAL account's ~/.irontrellis. Every client-started gateway
// gets this file's own home (HOME and USERPROFILE, homeEnv), removed after the file's tests.
const CLIENT_HOME = tracked(mkdtempSync(join(tmpdir(), "it-gwhome-")));
const clientEnv = () => ({ ...getDefaultEnvironment(), ...homeEnv(CLIENT_HOME) });
const title = { title: "Investigate incident 42" };
async function waitFor(predicate, ms = 10_000) { for (let i = 0; i < ms / 20; i++) { if (predicate()) return; await new Promise((r) => setTimeout(r, 20)); } throw new Error("Condition deadline"); }

test("the CLI packs at close; the packed call then answers status and the repeated run as before, from its item, with no new upstream call", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-pack-close-"))), f = await setup(join(root, "case"));
  const gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const dir = join(root, "case"), count = (kind) => (existsSync(join(dir, kind + ".calls.jsonl")) ? readFileSync(join(dir, kind + ".calls.jsonl"), "utf8").trim().split("\n").length : 0);
  const config = readGatewayConfig(f.configFile), packed = join(config.storage, "packed");

  // One dispatched call through the CLI, and its status there.
  const client = new Client({ name: "test-host", version: "1" });
  const transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "pipe", env: clientEnv() });
  let stderr = "";
  transport.stderr?.on("data", (chunk) => { stderr += chunk; });
  await client.connect(transport);
  const first = await client.callTool({ name: "create_incident_ticket", arguments: title });
  assert.equal(first.structuredContent.status, "RESPONSE_RETAINED", JSON.stringify(first.structuredContent));
  assert.equal(count("tickets"), 1);
  assert.equal(existsSync(packed), false, "nothing is packed while the gateway runs");
  await client.close();

  // Close packs: one committed pair, no pending name, no temporary.
  await waitFor(() => existsSync(join(packed, "seg-00000001.index.json")));
  await waitFor(() => readdirSync(packed).sort().join(",") === "seg-00000001.index.json,seg-00000001.jsonl");
  assert.equal(stderr.includes("PACK_AT_CLOSE_SKIPPED"), false, stderr);

  // A fresh format-2 gateway (no lease), before and after the loose files are removed: the same answers.
  const g = await createGateway({ ...f.config, local: f.local, storageId: config.storageId, storageSlot: config.storageSlot });
  gateways.push(g);
  const pick = (s) => ({ status: s.status, responseDigest: s.responseDigest, reportedError: s.reportedError, canonicalResponseRecorded: s.canonicalResponseRecorded });
  const before = g.status("create_incident_ticket");
  assert.equal(before.status, "RESPONSE_RETAINED", JSON.stringify(before));
  const repeatBefore = await g.run("create_incident_ticket", title);
  const stem = readdirSync(config.storage).find((n) => /^[0-9a-f]{64}\.attempt\.json$/.test(n)).slice(0, 64);
  for (const name of readdirSync(config.storage)) if (name.startsWith(`${stem}.`)) unlinkSync(join(config.storage, name));
  assert.equal(existsSync(join(config.storage, `${stem}.attempt.json`)), false);
  const after = g.status("create_incident_ticket");
  assert.deepEqual(pick(after), pick(before), "status, from the item");
  const repeatAfter = await g.run("create_incident_ticket", title);
  assert.deepEqual([repeatAfter.status, JSON.stringify(repeatAfter.upstreamResult)], [repeatBefore.status, JSON.stringify(repeatBefore.upstreamResult)], "the repeated run, from the item");
  assert.equal(count("tickets"), 1, "zero further upstream calls");
});
