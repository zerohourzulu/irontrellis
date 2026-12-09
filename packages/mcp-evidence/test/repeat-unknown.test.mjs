// KNOWN-ISSUES 85: a repeated call that is answered RECONCILIATION_ONLY while the original attempt's disposition is still
// OUTCOME_UNKNOWN must not look like success to an agent that branches on isError. The reply is a tool error; its
// structured content (status RECONCILIATION_ONLY, disposition OUTCOME_UNKNOWN) is unchanged. The tool is a stand-in that
// returns fixed collection results, so each disposition is exercised through the real server and an MCP client.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createEvidenceServer, TOOL_NAME } from "../dist/index.js";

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

test("a first call that ends OUTCOME_UNKNOWN stays a tool error", async (t) => {
  const reply = await replyFor(t, { status: "EXECUTION_RESULT", invocation: { status: "OUTCOME_UNKNOWN" } }, "PACKET_NOT_VERIFIED");
  assert.equal(reply.isError, true);
  assert.deepEqual([reply.structuredContent.status, reply.structuredContent.disposition], ["OUTCOME_UNKNOWN", "OUTCOME_UNKNOWN"]);
});
