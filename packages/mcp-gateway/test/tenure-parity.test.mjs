// The Coordinator's rulings 20261122T123317Z (a) and 20261122T160143Z item 2: a call refused because the role tenure is
// closed while the agent's session is current. Settled by parity with the hook: on ONE history in that state, the gateway's
// own run (exactly-once, and per-call with recordCalls: both bind the role tenure, so both answer RUNTIME_NOT_CURRENT) and
// the hook's own decideTool and recordToolRefusal (packages/hooks; the hook decides without a tenure) are compared on what
// each records: the event or none, its source, code, connector code, signer (runtimeSessionId) and request.
// - Only the tenure closed (the grants, the agent's own, allow the request): the hook allows the call and records nothing;
//   the gateway records nothing (68bc631c recorded an A-38.4 CONNECTOR refusal, RUNTIME_NOT_CURRENT; 0a16f361 on: nothing).
// - The tenure closed AND the grants denying (read and write revoked): the hook records the grants' DENY (a CORE refusal,
//   REVOKED, signed by the agent's session); the gateway records the same through the history-decided DENY path (ruling
//   item 2; at d6ccaafb it recorded nothing). Its answer stays RUNTIME_NOT_CURRENT.
// A-23.1 coalesces a refusal against the actor's LATEST refusal record, so the two sides' identical refusals are compared
// with another refusal of the actor between them (the hook's, of the other request). And the hook's rate limit is the
// history's bucket (item 6), rebuilt from the actor's latest refusal (the gateway's here: empty, then one token per 10 s),
// so the hook's two calls are made 11 s and 22 s after the gateway's on the hook's clock.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hashCanonical, openHistoryStore } from "@ramex-labs/irontrellis";
import { readFileSync } from "node:fs";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";

const HOOKS = new URL("../../hooks/dist/index.js", import.meta.url).href;
const shape = (e) => [e.type, e.data.refusalSource ?? null, e.data.decision ?? null, e.data.code ?? null, e.data.connector?.refusalCode ?? null, e.data.runtimeSessionId ?? null, e.data.request?.actorId ?? null, e.data.request?.action ?? null, e.data.request?.resource ?? null];
// The request each gateway call is decided on (a job's action, or a per-call tool's: its upstream tool name), mapped for the
// hook to the same action and resource.
const REQUESTS = {
  "exactly-once": {
    read_incident: { input: { document: "incident" }, tool: "mcp__documents__read_document", action: "read-document", resource: "document:incident" },
    create_incident_ticket: { input: { title: "after the tenure closed" }, tool: "mcp__tickets__create_ticket", action: "create-ticket", resource: "queue:incident" },
  },
  "per-call": {
    read_incident: { input: { document: "incident" }, tool: "mcp__documents__read_document", action: "read_document", resource: "document:incident" },
    create_incident_ticket: { input: { title: "after the tenure closed" }, tool: "mcp__tickets__create_ticket", action: "create_ticket", resource: "queue:incident" },
  },
};

async function tenureClosed(t, mode, recordCalls) {
  const { decideTool, recordToolRefusal, sessionKeyFile, SESSION_KEY_VERSION } = await import(HOOKS);
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-tenure-parity-"))), f = await setup(join(root, "case"), { mode, recordCalls });
  const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner });
  t.after(async () => { await g.close(); f.owner.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const events = () => { const s = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
  await f.owner.unappoint({ agent: "worker", role: "analyst", tenure: "shift:1" });
  const session = f.owner.runtimeSession(f.local.session);
  assert.deepEqual([session.controlEpoch === session.agentControlEpoch, session.agentTerminated, Date.now() < session.expiresAt], [true, false, true], mode + ": the session is current");
  // The hook, on the same history and in the same state: the worker's session as its SessionStart writes it.
  const config = { project: root, path: join(root, "irontrellis-hook.json"), history: f.config.historyFile, owner: f.local.owner, controller: f.local.controller, domain: f.local.domain, agentId: "worker", roleId: undefined, protocol: undefined,
    sessionTtlMs: 86_400_000, askFallback: "deny", failOpen: false, enforceFromReadOnlyHistory: false, connector: undefined, historyId: undefined, decisions: { onAllow: "defer", onReadOnly: "defer" },
    policy: { sideEffecting: Object.values(REQUESTS[mode]).map(({ tool, action, resource }) => ({ tool, action, resource })), readOnly: [], unmapped: "deny" } };
  mkdirSync(f.config.historyFile + ".sessions", { mode: 0o700 });
  writeFileSync(sessionKeyFile(config, "h-1"), JSON.stringify({ version: SESSION_KEY_VERSION, agentId: "worker", sessionId: f.local.session, hostSessionId: "h-1", keyId: f.pair.keyId, scheme: f.pair.scheme, credential: f.pair.credential, privateKey: f.pair.privateKey, admittedAt: Date.now() }), { mode: 0o600 });
  /** One gateway call: its answer and what it appended. */
  const gateway = async (name) => { const from = events().length, answer = await g.run(name, REQUESTS[mode][name].input); return { answer, added: events().slice(from) }; };
  /** One hook call of the same request, `later` ms ahead on the hook's clock: its decision and what it appended. */
  const hook = async (name, later = 0) => {
    const r = REQUESTS[mode][name], from = events().length, now = () => Date.now() + later;
    const decision = decideTool(f.owner, config, { kind: "tool", sessionId: "h-1", cwd: root, toolName: r.tool, toolInput: r.input, toolUseId: undefined, canAsk: true, mcpServer: r.tool.split("__")[1], deferTo: undefined }, now(), { protection: null });
    const recorded = decision.refusal === undefined ? undefined : await recordToolRefusal(config, "h-1", decision.refusal, now);
    return { decision, recorded, added: events().slice(from) };
  };
  return { f, gateway, hook };
}

for (const [mode, recordCalls, name, other] of [["exactly-once", false, "read_incident", "create_incident_ticket"], ["per-call", true, "create_incident_ticket", null]]) {
  test("ruling 20261122T123317Z (a), parity with the hook, " + mode + (recordCalls ? " with recordCalls" : "") + ": only the role tenure closed, the session current: the gateway refuses RUNTIME_NOT_CURRENT and records nothing, and the hook in the same state, on the same history, allows the call and records nothing: the gateway's nothing stands", async (t) => {
    const s = await tenureClosed(t, mode, recordCalls);
    const gw = await s.gateway(name);
    assert.deepEqual([gw.answer.status, gw.answer.reason], ["REFUSED", "RUNTIME_NOT_CURRENT"], mode + ": the gateway refuses for the tenure: " + JSON.stringify(gw.answer));
    const hk = await s.hook(name);
    assert.equal(hk.decision.refusal, undefined, mode + ": the hook has nothing to record (" + hk.decision.verdict + ": " + hk.decision.reason + ")");
    assert.notEqual(hk.decision.verdict, "deny", mode + ": the hook allows the call: the grants are the agent's, its request names no tenure");
    assert.deepEqual(gw.added.map(shape), hk.added.map(shape), mode + ": the gateway records what the hook records");
    assert.deepEqual(gw.added, [], mode + ": nothing, on either side");
  });

  test("ruling 20261122T160143Z item 2, parity with the hook, " + mode + (recordCalls ? " with recordCalls" : "") + ": the role tenure closed AND the grants denying (revoked), the session current: the gateway's answer stays RUNTIME_NOT_CURRENT and it records the grants' DENY through the history-decided DENY path, the same record as the hook's in the same state on the same history: REQUEST_REFUSED, source CORE, decision DENY, code REVOKED, signed by the agent's own session, the same request", async (t) => {
    const s = await tenureClosed(t, mode, recordCalls);
    await s.f.owner.revoke("read"); await s.f.owner.revoke("write");
    const gw = await s.gateway(name);
    assert.deepEqual([gw.answer.status, gw.answer.reason], ["REFUSED", "RUNTIME_NOT_CURRENT"], mode + ": the answer is unchanged: " + JSON.stringify(gw.answer));
    // Another refusal of the actor in between (the hook's, of another request), so the identical refusal is not coalesced.
    const between = await s.hook(other ?? "read_incident", 11_000);
    assert.equal(between.added.length, 1, mode + ": the refusal in between is recorded: " + JSON.stringify(between.recorded));
    const hk = await s.hook(name, 22_000);
    assert.equal(hk.decision.verdict, "deny", mode + ": the hook denies (" + hk.decision.reason + ")");
    assert.equal(typeof hk.recorded?.eventId, "string", mode + ": the hook records it: " + JSON.stringify(hk.recorded));
    assert.deepEqual(gw.added.map(shape), hk.added.map(shape), mode + ": the gateway records what the hook records");
    assert.deepEqual(gw.added.map(shape), [["REQUEST_REFUSED", "CORE", "DENY", "REVOKED", null, s.f.local.session, "worker", REQUESTS[mode][name].action, REQUESTS[mode][name].resource]], mode + ": the grants' DENY, by the agent's session");
  });
}

// The Coordinator's ruling 20261122T170927Z G1 (on Astra-Review 20261122T163736Z): a TEMPLATED per-call request (the
// resource renders an argument) keeps the A-42 CONNECTOR path in that state: exactly what an ordinary templated DENY records
// (a CONNECTOR refusal signed by the gateway's connector session, the template and the digest only, the rendered request in
// the side log), not the CORE refusal of a non-templated request. Compared on ONE history with the ordinary templated DENY.
test("ruling 20261122T170927Z G1, per-call with recordCalls, a templated request (document:{document}), the role tenure closed AND the grants denying: the answer stays RUNTIME_NOT_CURRENT and the gateway records exactly what an ordinary templated DENY records on the same history: code, signer, source, connector fields, template resource, a detail digest of its own rendered request and one side-log line; the hook's record for the same rendered request is reported as an observation", async (t) => {
  const { decideTool, recordToolRefusal, sessionKeyFile, SESSION_KEY_VERSION } = await import(HOOKS);
  const { CONNECTOR_KEY_VERSION, connectorKeyFile } = await import(new URL("../../hooks/dist/paths.js", import.meta.url).href);
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-tenure-template-"))), f = await setup(join(root, "case"), { mode: "per-call", recordCalls: true });
  const g = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner });
  let open = true;
  t.after(async () => { if (open) await g.close(); f.owner.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const history = f.config.historyFile, log = renderedRequestLogPathFor(history);
  const events = () => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
  await f.owner.revoke("read"); await f.owner.revoke("write");
  // 1. The ordinary templated DENY (the tenure open).
  let from = events().length;
  const ordinaryAnswer = await g.run("read_incident", { document: "incident" });
  assert.equal(ordinaryAnswer.status, "DENIED", JSON.stringify(ordinaryAnswer));
  const [ordinary] = events().slice(from);
  // 2. The tenure closed; another refusal of the actor in between (A-23.1 coalesces only against the latest).
  await f.owner.unappoint({ agent: "worker", role: "analyst", tenure: "shift:1" });
  const between = await g.run("create_incident_ticket", { title: "between" });
  assert.deepEqual([between.status, between.reason], ["REFUSED", "RUNTIME_NOT_CURRENT"]);
  // 3. The same templated request with the tenure closed.
  from = events().length;
  const closedAnswer = await g.run("read_incident", { document: "incident" });
  assert.deepEqual(closedAnswer, { status: "REFUSED", reason: "RUNTIME_NOT_CURRENT", mayHaveCommitted: false, detail: "the runtime admission is not current",
  // MR-173 (f22 step 3, G7): publicError adds the client's next step and the effect sentence (keys added, none renamed).
  nextStep: "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT.", outcome: "Nothing was dispatched." }, "the answer is unchanged");
  const added = events().slice(from);
  await g.close(); open = false; // waits for the side lines still running
  assert.equal(added.length, 1, "one record");
  const [closed] = added;
  const fields = (e) => [e.type, e.data.refusalSource, e.data.decision, e.data.code, e.data.connector?.connectorId, e.data.connector?.refusalCode, e.data.runtimeSessionId, e.data.credentialKeyId, e.data.request.actorId, e.data.request.action, e.data.request.resource];
  assert.deepEqual(fields(closed), fields(ordinary), "the record an ordinary templated DENY makes");
  assert.deepEqual(fields(closed), ["REQUEST_REFUSED", "CONNECTOR", "DENY", "CONNECTOR_REFUSED", "gateway", "REVOKED", "gateway", "key:gateway", "worker", "read_document", "document:{document}"], "CONNECTOR, the gateway's connector session, the template");
  const rendered = (e) => ({ actorId: "worker", action: e.data.request.action, resource: "document:incident", claimedAt: e.data.request.claimedAt });
  for (const e of [ordinary, closed]) assert.equal(e.data.connector.detailDigest, hashCanonical(rendered(e), "sha256"), "the digest of its own rendered request");
  for (const e of [ordinary, closed]) assert.ok(!JSON.stringify(e.data).includes("document:incident"), "the rendered resource is not in the record");
  const lines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  for (const e of [ordinary, closed]) assert.deepEqual(lines.filter((l) => l.refusalId === e.data.refusalId), [{ refusalId: e.data.refusalId, detailDigest: e.data.connector.detailDigest, rendered: rendered(e) }], "one side-log line, the ordinary shape");
  // Observation: the hook in the same state, for the same rendered request (its connector given the gateway's identity
  // here, so the shapes compare; in a deployment it is the hook's own hooks:<host> session).
  const config = { project: root, path: join(root, "irontrellis-hook.json"), history, owner: f.local.owner, controller: f.local.controller, domain: f.local.domain, agentId: "worker", roleId: undefined, protocol: undefined,
    sessionTtlMs: 86_400_000, askFallback: "deny", failOpen: false, enforceFromReadOnlyHistory: false, connector: { agentId: "gateway" }, historyId: undefined, decisions: { onAllow: "defer", onReadOnly: "defer" },
    policy: { sideEffecting: [{ tool: "mcp__documents__read_document", action: "read_document", resource: "document:$" + "{document}" }], readOnly: [], unmapped: "deny" } };
  mkdirSync(history + ".sessions", { mode: 0o700 });
  writeFileSync(sessionKeyFile(config, "h-1"), JSON.stringify({ version: SESSION_KEY_VERSION, agentId: "worker", sessionId: f.local.session, hostSessionId: "h-1", keyId: f.pair.keyId, scheme: f.pair.scheme, credential: f.pair.credential, privateKey: f.pair.privateKey, admittedAt: Date.now() }), { mode: 0o600 });
  writeFileSync(connectorKeyFile(history), JSON.stringify({ version: CONNECTOR_KEY_VERSION, agentId: "gateway", sessionId: "gateway", keyId: f.connector.pair.keyId, scheme: f.connector.pair.scheme, credential: f.connector.pair.credential, privateKey: f.connector.pair.privateKey }), { mode: 0o600 });
  const now = () => Date.now() + 11_000; // the hook's bucket, rebuilt from the latest refusal (the gateway's), gives a token 10 s on
  const decision = decideTool(f.owner, config, { kind: "tool", sessionId: "h-1", cwd: root, toolName: "mcp__documents__read_document", toolInput: { document: "incident" }, toolUseId: undefined, canAsk: true, mcpServer: "documents", deferTo: undefined }, now(), { protection: null });
  from = events().length;
  const hookResult = decision.refusal === undefined ? undefined : await recordToolRefusal(config, "h-1", decision.refusal, now);
  const hookAdded = events().slice(from), hookLines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((l) => hookAdded.some((e) => e.data.refusalId === l.refusalId));
  t.diagnostic("observation, the hook for the same rendered request: " + JSON.stringify({ verdict: decision.verdict, result: hookResult?.eventId !== undefined ? "RECORDED" : hookResult, record: hookAdded.map(fields), digestOfRendered: hookAdded.map((e) => e.data.connector?.detailDigest === hashCanonical({ actorId: "worker", action: "read_document", resource: "document:incident", claimedAt: e.data.request.claimedAt }, "sha256")), sideLines: hookLines.length }));
});
