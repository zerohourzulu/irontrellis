// KNOWN-ISSUES 85: a repeated call that is answered RECONCILIATION_ONLY while the original attempt's disposition is still
// OUTCOME_UNKNOWN must not look like success to an agent that branches on isError. The reply is a tool error; its
// structured content (status RECONCILIATION_ONLY, disposition OUTCOME_UNKNOWN) is unchanged. The tool is a stand-in that
// returns fixed collection results, so each disposition is exercised through the real server and an MCP client.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLocalDomain, createLocalOwner, generateKeyPair, signHashWith } from "@ramex-labs/irontrellis";
import { openLocalEvidenceTool, selectEvidence } from "@ramex-labs/irontrellis/evidence";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createEvidenceServer, TOOL_NAME } from "../dist/index.js";
import { evidenceToolRefusal } from "../dist/server.js";

const RESOURCE = "incident:42";
async function replyFor(t, result, packetStatus) {
  const tool = { resource: RESOURCE, async collect() { return { result, packet: { status: packetStatus } }; } };
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createEvidenceServer(tool), client = new Client({ name: "repeat-unknown", version: "1" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  t.after(async () => { await client.close(); await server.close(); });
  return client.callTool({ name: TOOL_NAME, arguments: { operationId: "op-85", resource: RESOURCE } });
}

test("KNOWN-ISSUES 85: a repeat answered RECONCILIATION_ONLY with disposition OUTCOME_UNKNOWN is a tool error; its content is unchanged", async (t) => {
  const reply = await replyFor(t, { status: "RECONCILIATION_ONLY", result: { status: "OUTCOME_UNKNOWN" } }, "PACKET_NOT_VERIFIED");
  assert.equal(reply.isError, true);
  assert.deepEqual(reply.structuredContent, { operationId: "op-85", status: "RECONCILIATION_ONLY", disposition: "OUTCOME_UNKNOWN", packetVerified: false, externalOutcome: "NOT_PROVEN" });
  assert.deepEqual(JSON.parse(reply.content[0].text), reply.structuredContent);
});

test("a repeat whose original attempt was submitted is not a tool error", async (t) => {
  const reply = await replyFor(t, { status: "RECONCILIATION_ONLY", invocation: { status: "SUBMITTED" } }, "PACKET_NOT_VERIFIED");
  assert.equal(reply.isError, false);
  assert.deepEqual([reply.structuredContent.status, reply.structuredContent.disposition], ["RECONCILIATION_ONLY", "SUBMITTED"]);
});

test("a finished collection repeated under a new session is refused as one that may have happened, and no new id is advised", async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "it-conflict-"))), inputDirectory = join(dir, "in"), outputDirectory = join(dir, "out"); t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const d of [inputDirectory, outputDirectory]) mkdirSync(d, { mode: 0o700 }); writeFileSync(join(inputDirectory, "a.txt"), "Synthetic.\n", { mode: 0o600 });
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 100 }, owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" }); await owner.createRole({ id: "reviewer" }); await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift", number: 1 });
  await owner.grant({ id: "g", to: "bea", actions: ["collect-evidence-packet"], resources: [RESOURCE], expiresAt: 200 });
  const as = async (session, epoch) => { const pair = generateKeyPair("ed25519", `key:${session}`); await owner.admitRuntime({ session, agent: "bea", epoch, key: `key:${session}`, credential: pair.credential, expiresAt: 200 });
    return openLocalEvidenceTool({ ...config, session, signHash: signHashWith(pair), inputDirectory, outputDirectory, selection: selectEvidence(inputDirectory), resource: RESOURCE, role: "reviewer", tenure: "shift" }); };
  const first = await as("s1", 1); assert.equal((await first.collect({ operationId: "job", resource: RESOURCE })).packet.status, "PACKET_VERIFIED");
  await owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }); const second = await as("s2", 2), error = await second.collect({ operationId: "job", resource: RESOURCE }).then(() => assert.fail("not refused"), (e) => e);
  const answer = evidenceToolRefusal(error, "job"); assert.deepEqual([answer.reason, answer.mayHaveCommitted], ["OPERATION_CONFLICT", true]);
  assert.match(answer.outcome, /may have been recorded/); assert.match(answer.nextStep, /^Do not use a new operationId/); assert.equal(readdirSync(outputDirectory).length, 1);
  // The id is one for the whole history, so another request (here: another selection of files) meets the same refusal; the answer must not say that it is this work.
  writeFileSync(join(inputDirectory, "b.txt"), "Other work.\n", { mode: 0o600 }); await owner.advanceEpoch({ agent: "bea", from: 2, to: 3 }); const other = await as("s3", 3), clash = evidenceToolRefusal(await other.collect({ operationId: "job", resource: RESOURCE }).then(() => assert.fail("not refused"), (e) => e), "job");
  assert.deepEqual([clash.reason, clash.mayHaveCommitted], ["OPERATION_CONFLICT", true]); assert.match(clash.nextStep, /may also have been used for other work: have the operator compare the recorded operation with this request before a new operationId is used\.$/); assert.equal(readdirSync(outputDirectory).length, 1);
});

test("a first call that ends OUTCOME_UNKNOWN stays a tool error", async (t) => {
  const reply = await replyFor(t, { status: "EXECUTION_RESULT", invocation: { status: "OUTCOME_UNKNOWN" } }, "PACKET_NOT_VERIFIED");
  assert.equal(reply.isError, true);
  assert.deepEqual([reply.structuredContent.status, reply.structuredContent.disposition], ["OUTCOME_UNKNOWN", "OUTCOME_UNKNOWN"]);
});
