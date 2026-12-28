import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { generateKeyPair, signHashWith, openHistoryStore } from "@ramex-labs/irontrellis";
import { setup, HOUR } from "./fixtures.mjs";
import { LOCK_FILE, recoverAttemptStorage, recoverDeadHost } from "../dist/operations.js";
import { readGatewayConfig } from "../dist/config.js";
import { createGateway, operationIdentity } from "../dist/gateway.js";
import { captureUpstream, connectUpstream } from "../dist/upstream.js";
import { tracked } from "./support/tmp.mjs";
import { onlyRecoveryAppended } from "./support/storage.mjs";
import { homeEnv } from "./support/home-env.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";
const { FORMAT1_TEST_TOOLING } = await import("@ramex-labs/irontrellis/internal-format1"); // A-185.3 / A-194: older formats are test tooling

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
// MR-464 (pre95 REAL-HOME-CHANGED): the MCP client starts the gateway with the SDK's default environment (HOME, PATH, USER, ...;
// not IRONTRELLIS_HOME), so a refusal the gateway records went to the REAL account's ~/.irontrellis. Every client-started gateway
// gets this file's own home (HOME and USERPROFILE, homeEnv), removed after the file's tests.
const CLIENT_HOME = tracked(mkdtempSync(join(tmpdir(), "it-gwhome-")));
const clientEnv = () => ({ ...getDefaultEnvironment(), ...homeEnv(CLIENT_HOME) });
const title = { title: "Investigate incident 42" };
async function fixture(t, options) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-test-"))), f = await setup(join(root, "case"), options), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const dir = join(root, "case");
  return {
    ...f, dir,
    control: (kind, value) => writeFileSync(join(dir, kind + ".control.json"), JSON.stringify(value), { mode: 0o600 }),
    count: (kind) => (existsSync(join(dir, kind + ".calls.jsonl")) ? readFileSync(join(dir, kind + ".calls.jsonl"), "utf8").trim().split("\n").length : 0),
    state: () => openHistoryStore(f.config.historyFile).state(),
    async open(extra = {}) { const g = await createGateway({ ...f.config, local: f.local, ...extra }); gateways.push(g); return g; },
  };
}
async function waitFor(predicate) { for (let i = 0; i < 300; i++) { if (predicate()) return; await new Promise((r) => setTimeout(r, 10)); } throw new Error("Condition deadline"); }
const MODERN = { versionNegotiation: { mode: { pin: "2026-07-28" } } };
async function connectCli(t, configFile, options) {
  const client = new Client({ name: "test-host", version: "1" }, options);
  const transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", configFile], stderr: "pipe", env: clientEnv() });
  await client.connect(transport);
  t.after(() => client.close().catch(() => {}));
  return { client, transport };
}

test("two upstreams perform ordinary MCP operations; exact repeats and restart never repeat effects", async (t) => {
  const f = await fixture(t), g = await f.open();
  writeFileSync(join(f.dir, "incident.txt"), "Test document bytes.");
  const read = await g.run("read_incident", { document: "incident" });
  assert.equal(read.status, "RESPONSE_RETAINED");
  assert.equal(read.upstreamResult.content[0].text, "Test document bytes.");
  const first = await g.run("create_incident_ticket", title);
  assert.equal(first.status, "RESPONSE_RETAINED");
  assert.equal(first.canonicalDisposition, "SUBMITTED");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RECONCILIATION_ONLY");
  await g.close();
  const again = await f.open();
  assert.equal((await again.run("create_incident_ticket", title)).status, "RECONCILIATION_ONLY");
  assert.equal(again.status("create_incident_ticket").canonicalResponseRecorded, true);
  assert.equal(f.count("documents"), 1);
  assert.equal(f.count("tickets"), 1);
  assert.equal(JSON.parse(readFileSync(join(f.dir, "ticket-1.json"))).title, title.title);
  assert.equal(existsSync(join(f.dir, "ticket-2.json")), false);
});

test("client cannot choose actor, operation identity, paths or an unapproved job", async (t) => {
  const f = await fixture(t), g = await f.open();
  for (const extra of [{ operationId: "fresh" }, { businessKey: "fresh" }, { actor: "operator" }, { session: "other" }, { path: "/etc/passwd" }]) {
    assert.equal((await g.run("create_incident_ticket", { ...title, ...extra })).reason, "INVALID_ARGUMENTS");
  }
  assert.equal((await g.run("unknown", {})).reason, "UNKNOWN_TOOL");
  assert.equal(f.count("tickets"), 0);
  assert.equal(f.state().intentAdmissions.size, 0);
});

test("changed arguments or an alias renamed after restart cannot create a second business operation", async (t) => {
  const f = await fixture(t), g = await f.open();
  await g.run("create_incident_ticket", title);
  assert.equal((await g.run("create_incident_ticket", { title: "Changed work" })).reason, "OPERATION_CONFLICT");
  await g.close();
  const operations = structuredClone(f.config.operations);
  operations[1].name = "renamed_ticket";
  const renamed = await f.open({ operations });
  assert.equal((await renamed.run("renamed_ticket", title)).status, "RECONCILIATION_ONLY");
  assert.equal(f.count("tickets"), 1);
});

test("revocation refuses a new job before spawning the upstream", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.owner.revoke("write");
  const denied = await g.run("create_incident_ticket", title);
  assert.equal(denied.status, "DENIED");
  assert.equal(denied.why.decision, "DENY");
  const why = g.why("create_incident_ticket");
  assert.equal(why.decision, "DENY");
  assert.equal(why.executionCapability, false);
  assert.equal(f.count("tickets"), 0);
  assert.equal(f.state().intentAdmissions.size, 0);
});

test("revocation during asynchronous signing cannot cross the core admission boundary", async (t) => {
  const f = await fixture(t);
  let first = true;
  const local = { ...f.local, async signHash(hash) { if (first) { first = false; await f.owner.revoke("write"); } return f.local.signHash(hash); } };
  const g = await f.open({ local });
  const r = await g.run("create_incident_ticket", title);
  assert.equal(r.reason, "HISTORY_CONFLICT");
  assert.equal(f.count("tickets"), 0);
  assert.equal(f.state().intentAdmissions.size, 0);
});

test("retired worker stays connected but cannot run or inspect; an authorized replacement only inspects", async (t) => {
  const f = await fixture(t), g = await f.open();
  await g.run("create_incident_ticket", title);
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  assert.equal((await g.run("read_incident", { document: "incident" })).reason, "RUNTIME_NOT_CURRENT");
  assert.equal(g.status("create_incident_ticket").reason, "RUNTIME_NOT_CURRENT");
  const pair = generateKeyPair("ed25519", "replacement:key");
  await f.owner.createAgent({ id: "replacement" });
  await f.owner.createRole({ id: "reviewer" });
  await f.owner.appoint({ agent: "replacement", role: "reviewer", tenure: "review:1", number: 1 });
  await f.owner.admitRuntime({ agent: "replacement", session: "replacement:1", epoch: 1, key: "replacement:key", credential: pair.credential, expiresAt: Date.now() + HOUR });
  await f.owner.grant({ id: "replacement-inspect", to: "replacement", actions: ["inspect-operation"], resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
  const operations = f.config.operations.map((j) => ({ ...j, role: "reviewer", tenure: "review:1" }));
  const replacement = await f.open({ operations, local: { ...f.local, session: "replacement:1", signHash: signHashWith(pair) } });
  assert.equal(replacement.status("create_incident_ticket").status, "RESPONSE_RETAINED");
  assert.equal(replacement.status("read_incident").reason, "INSPECTION_DENIED");
  assert.equal((await replacement.run("create_incident_ticket", title)).reason, "OPERATION_CONFLICT");
  assert.equal(f.count("tickets"), 1);
});

test("inspection permission is distinct from execution and is checked on repeats", async (t) => {
  const f = await fixture(t), g = await f.open();
  await g.run("create_incident_ticket", title);
  await f.owner.revoke("inspect");
  assert.equal(g.status("create_incident_ticket").reason, "INSPECTION_DENIED");
  assert.equal(g.why("create_incident_ticket").reason, "INSPECTION_DENIED");
  assert.equal((await g.run("create_incident_ticket", title)).reason, "INSPECTION_DENIED");
  assert.equal(f.count("tickets"), 1);
});

test("schema drift refuses before admission; no permission is inferred from discovery", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { changed: true });
  const g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).reason, "TOOL_CHANGED");
  assert.equal(f.state().intentAdmissions.size, 0);
  assert.equal(f.count("tickets"), 0);
});

test("lost upstream reply after a durable effect remains UNKNOWN across repeats and restart", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { crash: true });
  const g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  await g.close();
  const next = await f.open();
  assert.equal((await next.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(next.status("create_incident_ticket").dispatchPerformed, false);
  assert.equal(f.count("tickets"), 1);
});

test("timeout is not cancellation or permission to resend", async (t) => {
  const f = await fixture(t);
  // timeoutMs bounds each upstream step (spawn and initialize, tool listing, the call), so it must leave room for
  // starting the upstream process on a loaded machine; the delay only has to outlast the call's own timeout.
  f.control("tickets", { delay: 6000 });
  const g = await f.open({ timeoutMs: 3000 });
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("late response after retirement is retained separately from canonical consumption", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { delay: 300 });
  const g = await f.open();
  const pending = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  const result = await pending;
  assert.equal(result.status, "RESPONSE_RETAINED");
  assert.equal(result.canonicalDisposition, "OUTCOME_UNKNOWN");
  assert.equal(f.state().intentConsumptions.size, 0);
  assert.equal(f.count("tickets"), 1);
});

test("upstream error is retained as an error report, not business success", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { error: true });
  const g = await f.open();
  const result = await g.run("create_incident_ticket", title);
  assert.equal(result.upstreamResult.isError, true);
  assert.equal(result.externalOutcome, "NOT_PROVEN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RECONCILIATION_ONLY");
  assert.equal(f.count("tickets"), 1);
});

test("a protocol error reply never triggers redelivery", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { protocolError: true });
  const g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("unsupported upstream content preserves uncertainty without retransmission", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { invalidOutput: true });
  const g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("missing and recreated attempt storage refuse without writes until explicit recovery", async (t) => {
  const f = await fixture(t), g = await f.open();
  const before = readFileSync(f.config.historyFile);
  rmSync(f.config.storage, { recursive: true });
  const missing = await g.run("create_incident_ticket", title);
  assert.equal(missing.reason, "STORAGE_UNAVAILABLE");
  assert.match(missing.remedy, /recover-storage/);
  assert.deepEqual(readFileSync(f.config.historyFile), before);
  mkdirSync(f.config.storage, { mode: 0o700 });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  assert.deepEqual(readFileSync(f.config.historyFile), before);
  assert.equal(f.count("tickets"), 0);
  assert.equal((await recoverAttemptStorage(f.configFile, { new: true })).status, "STORAGE_RECOVERED");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.equal(f.count("tickets"), 1);
});

test("a storage directory recreated under ANOTHER inode and recovered: the open gateway answers, as with the same inode (full gate 0729Z)", async (t) => {
  // The test above passes when mkdir happens to reuse the removed directory's inode (the usual case on a quiet machine); under
  // load it got another inode, and the record registry, bound to the first inode, refused the recovered directory for good.
  // Here the replacement is made while the old directory still exists, so its inode always differs.
  const f = await fixture(t), g = await f.open();
  const replacement = `${f.config.storage}.new`;
  mkdirSync(replacement, { mode: 0o700 });
  rmSync(f.config.storage, { recursive: true });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  const { renameSync } = await import("node:fs");
  renameSync(replacement, f.config.storage);
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  assert.equal((await recoverAttemptStorage(f.configFile, { new: true })).status, "STORAGE_RECOVERED");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.equal(f.count("tickets"), 1);
});

test("after storage recovery, an earlier admission cannot replay", async (t) => {
  const f = await fixture(t), g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.equal(f.count("tickets"), 1);
  const before = readFileSync(f.config.historyFile);
  rmSync(f.config.storage, { recursive: true });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  mkdirSync(f.config.storage, { mode: 0o700 });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  assert.equal((await recoverAttemptStorage(f.configFile, { new: true })).status, "STORAGE_RECOVERED");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(g.status("create_incident_ticket").status, "OUTCOME_UNKNOWN");
  onlyRecoveryAppended(f.config.historyFile, before); // 2.4: the recovery is an owner event in the history
  assert.equal(f.count("tickets"), 1);
  assert.equal(f.state().intentAdmissions.size, 1);
});

test("corrupt retained bytes are refused despite an existing canonical response digest", async (t) => {
  const f = await fixture(t), g = await f.open();
  await g.run("create_incident_ticket", title);
  const path = join(f.config.storage, readdirSync(f.config.storage).find((x) => x.endsWith(".report.json")));
  const report = JSON.parse(readFileSync(path));
  report.result.content[0].text = "forged";
  writeFileSync(path, JSON.stringify(report));
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(g.status("create_incident_ticket").status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("overlapping calls are explicitly BUSY; no second effect", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { delay: 300 });
  const g = await f.open();
  const first = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  const second = await g.run("create_incident_ticket", title); assert.equal(second.status, "BUSY"); assert.match(second.nextStep, /Nothing was sent for this call\. Make it again when the other one has ended/);
  await first;
  assert.equal(f.count("tickets"), 1);
});

test("duplicate aliases/business jobs and non-object schemas are not silently accepted", async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.open({ operations: [f.config.operations[0], f.config.operations[0]] }), (e) => e.code === "INVALID_INPUT");
  const ops = structuredClone(f.config.operations);
  ops[0].approval.inputSchema = { type: "array" };
  await assert.rejects(f.open({ operations: ops }), (e) => e.code === "INVALID_INPUT");
  assert.equal(operationIdentity(f.local.domain, "one"), operationIdentity(f.local.domain, "one"));
  assert.notEqual(operationIdentity(f.local.domain, "one"), operationIdentity(f.local.domain, "two"));
});

test("the packaged CLI serves the SDK client, hides host identities and publishes correct annotations", async (t) => {
  const f = await fixture(t), { client } = await connectCli(t, f.configFile);
  const tools = (await client.listTools()).tools;
  assert.deepEqual(tools.map((x) => x.name), ["read_incident", "create_incident_ticket", "irontrellis_status", "irontrellis_why"]);
  const byName = Object.fromEntries(tools.map((x) => [x.name, x]));
  // A read-only upstream approval publishes a read-only, non-destructive job; a mutating job stays destructive and idempotent.
  assert.deepEqual(byName.read_incident.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true });
  assert.deepEqual(byName.create_incident_ticket.annotations, { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true });
  assert.equal(byName.irontrellis_status.annotations.readOnlyHint, true);
  assert.equal(byName.irontrellis_why.annotations.readOnlyHint, true);
  const result = await client.callTool({ name: "read_incident", arguments: { document: "incident" } });
  assert.equal(result.isError, false);
  assert.equal(JSON.stringify(result).includes(f.config.keyFile), false);
  const why = await client.callTool({ name: "irontrellis_why", arguments: { job: "read_incident" } });
  assert.equal(why.structuredContent.executionCapability, false);
  assert.equal(why.structuredContent.decision, "ALLOW");
  const status = await client.callTool({ name: "irontrellis_status", arguments: { job: "read_incident" } });
  assert.equal(status.structuredContent.status, "RESPONSE_RETAINED");
  assert.equal(f.count("documents"), 1);
});

test("a 2026-07-28 client gets the same catalog and structured replies as a 2025-era client", async (t) => {
  const f = await fixture(t), legacy = await connectCli(t, f.configFile);
  const listed = (await legacy.client.listTools()).tools;
  const explain = async (client) => { const { evaluationTime, ...why } = (await client.callTool({ name: "irontrellis_why", arguments: { job: "read_incident" } })).structuredContent; assert.equal(typeof evaluationTime, "number"); return why; };
  const why = await explain(legacy.client);
  await legacy.client.close();
  await waitFor(() => !existsSync(join(f.config.storage, LOCK_FILE)));
  const { client } = await connectCli(t, f.configFile, MODERN);
  const strip = ({ name, description, inputSchema, annotations }) => ({ name, description, inputSchema, annotations });
  assert.deepEqual((await client.listTools()).tools.map(strip), listed.map(strip));
  assert.deepEqual(await explain(client), why);
  const unknown = await client.callTool({ name: "not_a_tool", arguments: {} });
  assert.deepEqual([unknown.isError, unknown.structuredContent], [true, { status: "REFUSED", reason: "UNKNOWN_TOOL" }]);
  const injected = await client.callTool({ name: "create_incident_ticket", arguments: { ...title, actor: "operator" } });
  assert.deepEqual([injected.isError, injected.structuredContent.reason], [true, "INVALID_ARGUMENTS"]);
  const read = await client.callTool({ name: "read_incident", arguments: { document: "incident" } });
  assert.deepEqual([read.isError, read.structuredContent.status], [false, "RESPONSE_RETAINED"]);
  assert.equal(f.count("documents"), 1);
  assert.equal(f.count("tickets"), 0);
});

test("an upstream approved at protocol 2026-07-28 runs jobs exactly once; the era is the operator's, never negotiated", async (t) => {
  const f = await fixture(t), g = await f.open({ upstreams: f.config.upstreams.map((u) => ({ ...u, protocol: "2026-07-28" })) });
  writeFileSync(join(f.dir, "incident.txt"), "Modern bytes.");
  const read = await g.run("read_incident", { document: "incident" });
  assert.equal(read.status, "RESPONSE_RETAINED");
  assert.equal(read.upstreamResult.content[0].text, "Modern bytes.");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.equal((await g.run("create_incident_ticket", title)).status, "RECONCILIATION_ONLY");
  assert.equal(f.count("tickets"), 1);
  for (const [protocol, era] of [[undefined, "2025-11-25"], ["legacy", "2025-11-25"], ["2026-07-28", "2026-07-28"]]) {
    const connection = await connectUpstream({ ...f.config.upstreams[0], ...(protocol === undefined ? {} : { protocol }) }, 5000);
    try { assert.equal(connection.client.getNegotiatedProtocolVersion(), era); } finally { await connection.close(); }
  }
  const base = { id: "x", command: process.execPath, args: [] };
  assert.equal(captureUpstream(base).protocol, undefined);
  assert.equal(captureUpstream({ ...base, protocol: "legacy" }).protocol, "legacy");
  for (const protocol of ["auto", "2025-06-18", "2026-07-28 ", 20260728]) assert.throws(() => captureUpstream({ ...base, protocol }), (e) => e.code === "INVALID_INPUT" && /"protocol"/.test(e.detail));
});

test("a protocol error from a 2026-07-28 upstream never triggers redelivery", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { protocolError: true });
  const g = await f.open({ upstreams: f.config.upstreams.map((u) => ({ ...u, protocol: "2026-07-28" })) });
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("duplicate keys and oversized raw upstream frames are rejected before SDK interpretation", async (t) => {
  for (const behavior of [{ duplicate: true }, { oversized: true }]) {
    const f = await fixture(t);
    f.control("tickets", behavior);
    const g = await f.open();
    assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
    assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
    assert.equal(f.count("tickets"), 1);
  }
});

test("killing the gateway after an upstream effect does not cause replay after restart", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { delay: 300 });
  const { client, transport } = await connectCli(t, f.configFile);
  const pending = client.callTool({ name: "create_incident_ticket", arguments: title }).catch(() => null);
  await waitFor(() => f.count("tickets") === 1);
  assert.ok(transport.pid);
  process.kill(transport.pid, "SIGKILL");
  await pending;
  await client.close().catch(() => {});
  recoverDeadHost(f.config.storage);
  const restarted = await f.open();
  assert.equal((await restarted.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("a wrong signing key cannot impersonate the configured runtime", async (t) => {
  const f = await fixture(t), wrong = generateKeyPair("ed25519", "wrong");
  const g = await f.open({ local: { ...f.local, signHash: signHashWith(wrong) } });
  const r = await g.run("create_incident_ticket", title);
  assert.notEqual(r.status, "RESPONSE_RETAINED");
  assert.equal(f.count("tickets"), 0);
  assert.equal(f.state().intentAdmissions.size, 0);
  // The CLI refuses such a configuration at startup.
  writeFileSync(f.config.keyFile, wrong.privateKey + "\n", { mode: 0o600 });
  const client = new Client({ name: "test-host", version: "1" });
  // The CLI exits at startup; the client sees only the closed connection (the SDK's CONNECTION_CLOSED), not why.
  await assert.rejects(client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "pipe", env: clientEnv() })), (e) => e.code === "CONNECTION_CLOSED");
});

test("report-write failure never returns an unretained response as durable evidence", async (t) => {
  const f = await fixture(t), g = await f.open();
  const op = operationIdentity(f.local.domain, f.config.operations[1].businessKey);
  const { setH2AwaitHook } = await import("../../core/test/support/seams-live.mjs"); setH2AwaitHook((name) => { if (name === "DISPATCH_START") writeFileSync(join(f.config.storage, op.slice(4) + ".report.json"), "blocked", { mode: 0o600 }); }); // put in the reply's place only once the call goes out: there before the run it would be a trace of an earlier sending, and nothing would be sent
  const r = await g.run("create_incident_ticket", title).finally(() => setH2AwaitHook(undefined));
  assert.equal(r.status, "OUTCOME_UNKNOWN");
  assert.equal(r.upstreamResult, undefined);
  assert.equal((await g.run("create_incident_ticket", title)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.count("tickets"), 1);
});

test("permission checks do not mistake an expired session for current authority", async (t) => {
  const f = await fixture(t), g = await f.open({ local: { ...f.local, now: () => Date.now() + 2 * HOUR } });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "RUNTIME_NOT_CURRENT");
  assert.equal(f.count("tickets"), 0);
});

test("an open upstream schema stays pinned while the gateway exposes and enforces a closed schema", async (t) => {
  const f = await fixture(t);
  f.control("tickets", { openSchema: true });
  const operations = structuredClone(f.config.operations);
  delete operations[1].approval.inputSchema.additionalProperties;
  const g = await f.open({ operations });
  assert.equal(g.tools().find((x) => x.name === "create_incident_ticket").inputSchema.additionalProperties, false);
  assert.equal((await g.run("create_incident_ticket", { ...title, session: "injected" })).reason, "INVALID_ARGUMENTS");
  assert.equal(f.count("tickets"), 0);
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.equal(f.count("tickets"), 1);
});

test("the CLI's setup command creates a connectable case and --help documents both modes", async (t) => {
  const { spawnSync } = await import("node:child_process");
  const help = spawnSync(process.execPath, [CLI, "--help"], { encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /per-call/);
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-setup-")));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = spawnSync(process.execPath, [CLI, "setup", join(root, "case"), "--mode", "per-call"], { encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr);
  const configFile = made.stdout.match(/MCP configuration: (.*)$/m)[1];
  assert.equal(spawnSync(process.execPath, [CLI, "setup", join(root, "case")], { encoding: "utf8" }).status, 2); assert.match(spawnSync(process.execPath, [CLI, "setup", join(root, "case")], { encoding: "utf8" }).stderr, /the folder already exists\. Name a new one: setup never writes into a folder that is there/);
  const { client } = await connectCli(t, configFile);
  assert.deepEqual((await client.listTools()).tools.map((x) => x.name), ["read_incident", "create_incident_ticket", "irontrellis_why"]);
  assert.equal((await client.callTool({ name: "read_incident", arguments: { document: "incident" } })).structuredContent.status, "FORWARDED");
  const bare = spawnSync(process.execPath, [CLI], { encoding: "utf8" });
  assert.equal(bare.status, 2);
  assert.match(bare.stderr, /GATEWAY_CONFIGURATION_UNAVAILABLE/);
});

test("A-185.6: gateway.json path fields take one path validator, not the 128-character identifier check: setup under a deep folder writes a configuration the loader reads; a control character in a path field is refused by name", async (t) => {
  const { readGatewayConfig } = await import("../dist/config.js");
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-deep-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const parent = join(root, ...Array.from({ length: 6 }, (_, n) => `nested-folder-${n}-${"x".repeat(24)}`));
  mkdirSync(parent, { recursive: true });
  const f = await setup(join(parent, "case"), { mode: "per-call", recordCalls: true });
  assert.ok(f.config.historyFile.length > 128 && f.config.storage.length > 128 && f.connector.session === "gateway", f.config.historyFile);
  const loaded = readGatewayConfig(f.configFile);
  assert.equal(loaded.historyFile, f.config.historyFile);
  assert.equal(loaded.storage, f.config.storage);
  assert.equal(loaded.connector.keyFile, f.config.connector.keyFile);
  const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
  for (const [field, edit] of [["historyFile", (c) => { c.historyFile += "\u0001"; }], ["storage", (c) => { c.storage = ""; }], ["connector.keyFile", (c) => { c.connector.keyFile = "k".repeat(4097); }]]) {
    const bad = structuredClone(raw);
    edit(bad);
    writeFileSync(f.configFile, JSON.stringify(bad), { mode: 0o600 });
    assert.throws(() => readGatewayConfig(f.configFile), (e) => e.code === "INVALID_INPUT" && String(e.detail).startsWith(`field "${field}"`), field);
  }
});

test("A-41 / A-85: the demo case is format 2 and its gateway.json never opts in; a never-migrated format-1 history is refused without enforceFromReadOnlyHistory from the configuration (naming the earlier writer's format is not the opt-in), warned on every open with it, and a fenced history is refused always", async (t) => {
  const { migrateHistory, createLocalAttemptOwner, createLocalDomain, TRELLIS_FORMAT } = await import("@ramex-labs/irontrellis");
  const { readGatewayConfig } = await import("../dist/config.js");
  const f = await fixture(t);
  assert.equal(f.state().format, "irontrellis-event/2");
  assert.equal(readGatewayConfig(f.configFile).enforceFromReadOnlyHistory, undefined, "A-85 (2): the generated default is false");
  // A format-1 copy of the case's profile, written through the core's test-only format-1 writer.
  const historyFile = join(f.dir, "format-1.jsonl"), pair = generateKeyPair("ed25519", "key:worker"), now = Date.now();
  const plain = { historyFile, domain: createLocalDomain({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }), owner: "operator", controller: "host", session: "worker:1", now: Date.now, signHash: signHashWith(pair) };
  const writer = await createLocalAttemptOwner({ ...plain, format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
  await writer.createAgent({ id: "worker" });
  await writer.createRole({ id: "analyst" });
  await writer.appoint({ agent: "worker", role: "analyst", tenure: "shift:1", number: 1 });
  await writer.admitRuntime({ agent: "worker", session: "worker:1", epoch: 1, key: "key:worker", credential: pair.credential, expiresAt: now + HOUR });
  await writer.grant({ id: "write", to: "worker", actions: ["create-ticket", "create_ticket"], resources: ["queue:incident"], expiresAt: now + HOUR });
  writer.close();
  const open = (local) => f.open({ historyFile, domain: plain.domain, local });
  await assert.rejects(open(plain), (e) => e.code === "FORMAT_READ_ONLY" && e.detail.reason === "FORMAT_1");
  await assert.rejects(open({ ...plain, format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }), (e) => e.code === "FORMAT_READ_ONLY" && e.detail.reason === "FORMAT_1", "A-85 (1): config only");
  const written = [];
  const write = process.stderr.write;
  process.stderr.write = (chunk, ...rest) => { if (/enforcing from the format-1 history/.test(String(chunk))) written.push(String(chunk)); return write.call(process.stderr, chunk, ...rest); };
  try {
    for (let n = 0; n < 2; n += 1) assert.ok(await open({ ...plain, enforceFromReadOnlyHistory: true }));
  } finally { process.stderr.write = write; }
  assert.equal(written.length, 2, "one warning per open");
  // A-185.3 (fail closed): the opt-in is read-only. A call the state allows but that must be recorded (declaration,
  // admission, acknowledgment) is refused before dispatch with an actionable reason; no upstream call, no event.
  const eventsBefore = openHistoryStore(historyFile).state().events.length;
  const g = await open({ ...plain, enforceFromReadOnlyHistory: true });
  const refused = await g.run("create_incident_ticket", title).catch((e) => e);
  assert.deepEqual([refused.status, refused.reason], ["REFUSED", "FORMAT_READ_ONLY"], JSON.stringify(refused));
  assert.match(refused.remedy, /legacy\/format-1 and read-only \(SPEC §16\.1\).*run `irontrellis migrate` to write/);
  assert.equal(f.count("tickets"), 0, "nothing was dispatched");
  assert.equal(openHistoryStore(historyFile).state().events.length, eventsBefore, "nothing was recorded");
  // JOB76-05 / A-206.3: a call the state denies would need a refusal record, which cannot be written either: the same
  // FORMAT_READ_ONLY with the remedy, nothing dispatched, nothing recorded.
  const denied = await g.run("read_incident", { document: "incident" }).catch((e) => e);
  assert.deepEqual([denied.status, denied.reason], ["REFUSED", "FORMAT_READ_ONLY"], JSON.stringify(denied));
  assert.match(denied.remedy, /run `irontrellis migrate` to write/);
  assert.equal(f.count("documents"), 0, "nothing was dispatched");
  assert.equal(openHistoryStore(historyFile).state().events.length, eventsBefore, "nothing was recorded");
  await migrateHistory({ source: historyFile, target: join(f.dir, "history-v2.jsonl"), now: () => Date.now() });
  for (const local of [{ ...plain, enforceFromReadOnlyHistory: true }, plain]) {
    await assert.rejects(open(local), (e) => e.code === "FORMAT_READ_ONLY" && e.detail.reason === "MIGRATED");
  }
});

test("A-22.4: the gateway refuses to decide from a head dated more than 300 s past its clock (CLOCK_AHEAD_OF_READER)", async (t) => {
  const f = await fixture(t), g = await f.open({ local: { ...f.local, now: () => Date.now() - 2 * HOUR } });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "CLOCK_AHEAD_OF_READER");
  assert.equal(f.count("tickets"), 0);
});

test("a refusal by the host's own additional policy is reported as DENIED with reason ADDITIONAL_POLICY, not CORE_POLICY", async (t) => {
  const f = await fixture(t);
  const deny = { identity: "policy:host", evaluate: (request) => ({ identity: "policy:host", requestHash: request.requestHash, decision: "DENY", diagnostics: [] }), record: () => {} };
  const g = await f.open({ local: { ...f.local, additionalPolicy: deny } });
  const denied = await g.run("create_incident_ticket", title);
  assert.equal(denied.status, "DENIED");
  assert.equal(denied.reason, "ADDITIONAL_POLICY");
  assert.equal(f.count("tickets"), 0, "nothing dispatched");
});

test("a configuration whose key file or history lies inside storage is refused at load: snapshots copy storage and say keysIncluded: false", async (t) => {
  const { readGatewayConfig } = await import("../dist/config.js");
  const f = await fixture(t, { mode: "per-call", recordCalls: true });
  assert.ok(readGatewayConfig(f.configFile), "the fixture's own layout loads");
  const original = JSON.parse(readFileSync(f.configFile, "utf8"));
  for (const field of ["keyFile", "historyFile"]) {
    writeFileSync(f.configFile, JSON.stringify({ ...original, [field]: join(original.storage, "inside.json") }), { mode: 0o600 });
    assert.throws(() => readGatewayConfig(f.configFile), (e) => e.code === "INVALID_INPUT" && new RegExp(`"${field}" lies inside "storage"`).test(`${e.message} ${e.detail}`), field);
  }
  writeFileSync(f.configFile, JSON.stringify(original), { mode: 0o600 });
});

test("the storage guard judges physical locations by path components: a '..name' file inside storage and a key reached through a symlinked alias of storage are refused", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const { readGatewayConfig } = await import("../dist/config.js");
  const { symlinkSync, copyFileSync } = await import("node:fs");
  const f = await fixture(t, { mode: "per-call", recordCalls: true });
  const original = JSON.parse(readFileSync(f.configFile, "utf8")), storage = original.storage;
  const refused = (e) => e.code === "INVALID_INPUT" && /lies inside "storage"/.test(`${e.message} ${e.detail}`);
  for (const field of ["keyFile", "historyFile", "connector.keyFile"]) {
    const set = (p) => field === "connector.keyFile" ? { ...original, connector: { ...original.connector, keyFile: p } } : { ...original, [field]: p };
    writeFileSync(f.configFile, JSON.stringify(set(join(storage, "..ordinary-key.json"))), { mode: 0o600 });
    assert.throws(() => readGatewayConfig(f.configFile), refused, `${field}: a '..'-prefixed name inside storage`);
  }
  const alias = join(f.dir, "storage-alias"), name = "copied-session-key.json";
  copyFileSync(original.keyFile, join(storage, name)); symlinkSync(storage, alias);
  writeFileSync(f.configFile, JSON.stringify({ ...original, keyFile: join(alias, name) }), { mode: 0o600 });
  assert.throws(() => readGatewayConfig(f.configFile), refused, "a key reached through a symlinked alias of storage");
  writeFileSync(f.configFile, JSON.stringify({ ...original, keyFile: join(alias, "not-yet-there.json") }), { mode: 0o600 });
  assert.throws(() => readGatewayConfig(f.configFile), refused, "a file that does not exist yet, placed by its parent");
  writeFileSync(f.configFile, JSON.stringify(original), { mode: 0o600 });
  assert.ok(readGatewayConfig(f.configFile), "the fixture's own layout still loads");
});

// SPEC §5.1.1: version set 2.1 writes E8/E9 (E5/E6 with the renamed remote-report acknowledgment). The gateway reads
// the edition from the genesis (policyEnablesAttemptDuties), never a fixed hash, so each pair behaves alike.
test("editions: E5 (2.0) and E8 (2.1), and E6 (2.0) and E9 (2.1), run the same gateway jobs; each admission names its own edition's tuple", async (t) => {
  const core = await import("@ramex-labs/irontrellis");
  for (const [review, older, newer] of [[false, "E5", "E8"], [true, "E6", "E9"]]) {
    const runs = [];
    for (const [versionSet, edition] of [["2.0", older], ["2.1", newer]]) {
      // Version set 2.4 (design 02 §2.6): effect paths need 2.4 and a recorded recovery; an E4–E6 or E7–E9 history gets
      // there by the documented remedy (upgrade, then recover-storage) with its edition unchanged.
      const f = await fixture(t, { versionSet, review });
      await f.owner.upgradeHistoryVersion({ to: "2.4", reason: "storage recovery" });
      await recoverAttemptStorage(f.configFile);
      const { storageId, storageSlot } = readGatewayConfig(f.configFile), g = await f.open({ storageId, storageSlot });
      const hash = f.state().genesis.adapterPolicyHash;
      assert.equal(hash, core.ADAPTER_POLICY_HASHES[edition], `${versionSet}: ${edition}`);
      const read = await g.run("read_incident", { document: "incident" });
      const first = await g.run("create_incident_ticket", title);
      const again = await g.run("create_incident_ticket", title);
      const text = JSON.stringify(f.state().events, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
      assert.ok(text.includes(core.approvedAdapterProfileForPolicy(hash, core.REMOTE_SERVICE_REPORT_ADAPTER_ID).descriptorHash), `${edition}: its own tuple`);
      const otherHash = core.ADAPTER_POLICY_HASHES[edition === older ? newer : older];
      assert.equal(text.includes(core.approvedAdapterProfileForPolicy(otherHash, core.REMOTE_SERVICE_REPORT_ADAPTER_ID).descriptorHash), false, `${edition}: never the other edition's tuple`);
      runs.push({ read: read.status, first: [first.status, first.canonicalDisposition], again: again.status, documents: f.count("documents"), tickets: f.count("tickets"), types: f.state().events.map((e) => e.type) });
      await g.close();
    }
    assert.deepEqual(runs[1], runs[0], `${older} and ${newer} behave alike`);
  }
});

test("editions: an edition without attempt duties is PROFILE_MISMATCH; a 2.1 genesis naming E4–E6 and a 2.0 one naming E7–E9 never replay", async (t) => {
  const core = await import("@ramex-labs/irontrellis");
  const f = await fixture(t, { versionSet: "2.1" });
  const genesis = f.state().events[0];
  for (const e of ["E4", "E5", "E6"]) {
    const r = core.replay([{ ...genesis, data: { ...genesis.data, adapterPolicyHash: core.ADAPTER_POLICY_HASHES[e] } }]);
    assert.deepEqual([r.status, r.code, r.position], ["REJECTED", "EVENT_DATA_INVALID", 0], `2.1 with ${e}`);
  }
  for (const e of ["E7", "E8", "E9"]) {
    const data = { ...genesis.data, adapterPolicyHash: core.ADAPTER_POLICY_HASHES[e], versions: { ...genesis.data.versions, queryEnvelopeVersion: "continuity-query-envelope/0.2" } };
    delete data.writtenBy;
    const r = core.replay([{ ...genesis, data }]);
    assert.deepEqual([r.status, r.code, r.position], ["REJECTED", "EVENT_DATA_INVALID", 0], `2.0 with ${e}`);
  }
  // The edition predicate the gateway uses, over every edition (E1–E4 and E7 have no attempt duties).
  assert.deepEqual(Object.entries(core.ADAPTER_POLICY_HASHES).filter(([, h]) => core.policyEnablesAttemptDuties(h)).map(([e]) => e), ["E5", "E6", "E8", "E9"]);
  assert.deepEqual(Object.entries(core.ADAPTER_POLICY_HASHES).filter(([, h]) => core.policyIsAttemptDutyEdition(h)).map(([e]) => e), ["E5", "E8"]);
});

test("storage loss during signing prevents subsequent intent or admission writes", async (t) => {
  const f = await fixture(t), before = readFileSync(f.config.historyFile);
  let removed = false;
  const local = { ...f.local, async signHash(hash) {
    const signature = await f.local.signHash(hash);
    if (!removed) { removed = true; rmSync(f.config.storage, { recursive: true }); }
    return signature;
  } };
  const g = await f.open({ local });
  const result = await g.run("create_incident_ticket", title);
  assert.equal(removed, true);
  assert.equal(result.status, "REFUSED");
  assert.equal(result.reason, "STORAGE_UNAVAILABLE");
  assert.deepEqual(readFileSync(f.config.historyFile), before);
  assert.equal(f.count("tickets"), 0);
});

test("recorded per-call storage loss during signing does not write or forward", async (t) => {
  const f = await fixture(t, { mode: "per-call", recordCalls: true }), before = readFileSync(f.config.historyFile);
  let removed = false;
  const local = { ...f.local, async signHash(hash) {
    const signature = await f.local.signHash(hash);
    if (!removed) { removed = true; rmSync(f.config.storage, { recursive: true }); }
    return signature;
  } };
  const g = await f.open({ local });
  const result = await g.run("create_incident_ticket", title);
  assert.equal(removed, true);
  assert.equal(result.status, "REFUSED");
  assert.equal(result.reason, "STORAGE_UNAVAILABLE");
  assert.deepEqual(readFileSync(f.config.historyFile), before);
  assert.equal(f.count("tickets"), 0);
});

test("storage loss after forwarding reports an unknown outcome rather than an uncommitted refusal", async (t) => {
  const f = await fixture(t), g = await f.open();
  f.control("tickets", { delay: 300 });
  const pending = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  rmSync(f.config.storage, { recursive: true });
  const result = await pending;
  assert.equal(result.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  assert.equal(result.externalOutcome, "NOT_PROVEN");
  assert.equal(f.count("tickets"), 1);
  mkdirSync(f.config.storage, { mode: 0o700 });
  assert.equal((await g.run("create_incident_ticket", title)).reason, "STORAGE_UNAVAILABLE");
  assert.equal(f.count("tickets"), 1);
});

test("recorded per-call storage loss after forwarding leaves the outcome unknown", async (t) => {
  const f = await fixture(t, { mode: "per-call", recordCalls: true }), g = await f.open();
  f.control("tickets", { delay: 300 });
  const pending = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  rmSync(f.config.storage, { recursive: true });
  const result = await pending;
  assert.equal(result.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  assert.equal(result.externalOutcome, "NOT_PROVEN");
  assert.equal(f.count("tickets"), 1);
});

// Builder HIGH-1 regressions: after a forwarded request whose storage was lost,
// a repeat of the same exactly-once job must not answer "refused, nothing committed".
test("repeat after forwarded storage loss does not claim mayHaveCommitted=false", async (t) => {
  const f = await fixture(t), g = await f.open();
  f.control("tickets", { delay: 300 });
  const pending = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  rmSync(f.config.storage, { recursive: true });
  const first = await pending;
  assert.equal(first.status, "OUTCOME_UNKNOWN", JSON.stringify(first));
  mkdirSync(f.config.storage, { mode: 0o700 });
  const second = await g.run("create_incident_ticket", title);
  assert.equal(f.count("tickets"), 1);
  assert.equal(second.status, "OUTCOME_UNKNOWN", JSON.stringify(second));
  assert.equal(second.externalOutcome, "NOT_PROVEN");
  assert.equal(second.reason, "STORAGE_UNAVAILABLE");
});
test("repeat while storage is still absent reports an unknown outcome", async (t) => {
  const f = await fixture(t), g = await f.open();
  f.control("tickets", { delay: 300 });
  const pending = g.run("create_incident_ticket", title);
  await waitFor(() => f.count("tickets") === 1);
  rmSync(f.config.storage, { recursive: true });
  await pending;
  const second = await g.run("create_incident_ticket", title);
  assert.equal(second.status, "OUTCOME_UNKNOWN", JSON.stringify(second));
  assert.equal(second.externalOutcome, "NOT_PROVEN");
  assert.equal(second.reason, "STORAGE_UNAVAILABLE");
  assert.equal(f.count("tickets"), 1);
});

test('MEDIUM-1: storage check failure after forwarding and final generation check stays outcome unknown', async (t) => {
  const fs = (await import('node:fs')).default, {syncBuiltinESMExports} = await import('node:module');
  const f=await fixture(t), g=await f.open(), original=fs.lstatSync; let injected=false;
  const compiled=readFileSync(new URL('../dist/gateway.js',import.meta.url),'utf8').split('\n');
  const targetLine=compiled.findIndex(line=>line.includes('if (absent() && current(op.operationId).lapse !== undefined)'))+1;
  assert.ok(targetLine>0,'post-generation check must be located in the compiled gateway');
  fs.lstatSync=function(path,...args) {
    const stack=new Error().stack ?? '';
    if(!injected && String(path)===f.config.storage && stack.includes('dispatchStarted') && stack.includes(`gateway.js:${targetLine}:`)) {
      injected=true; throw Object.assign(new Error('synthetic post-generation storage failure'),{code:'EIO'});
    }
    return original.call(this,path,...args);
  };
  syncBuiltinESMExports();
  let result;
  try { result=await g.run('create_incident_ticket',title); }
  finally {fs.lstatSync=original;syncBuiltinESMExports();}
  assert.equal(injected,true,'failure must occur in post-generation absent check');
  assert.equal(f.count('tickets'),1);assert.equal(result.status,'OUTCOME_UNKNOWN',JSON.stringify(result));
  assert.equal(result.externalOutcome,'NOT_PROVEN');
});

test('repeat call with unavailable history does not imply an earlier effect was uncommitted',async t=>{
 const fs=(await import('node:fs')).default, f=await fixture(t),g=await f.open();
 const first=await g.run('create_incident_ticket',title);assert.equal(first.status,'RESPONSE_RETAINED');assert.equal(f.count('tickets'),1);
 const original=f.config.historyFile,moved=original+'.probe-temporary';fs.renameSync(original,moved);
 let second;try{second=await g.run('create_incident_ticket',title);}finally{fs.renameSync(moved,original);}
 assert.equal(second.status,'OUTCOME_UNKNOWN',JSON.stringify(second));assert.equal(second.reason,'ROLLBACK_DETECTED');assert.equal(second.externalOutcome,'NOT_PROVEN');
 assert.equal(f.count('tickets'),1);
});

for (const recreate of [false,true]) test(`status of admitted operation after storage loss (${recreate?'recreated':'absent'}) is unknown`,async t=>{
 const f=await fixture(t),g=await f.open();f.control('tickets',{delay:300});const pending=g.run('create_incident_ticket',title);
 await waitFor(()=>f.count('tickets')===1);rmSync(f.config.storage,{recursive:true});assert.equal((await pending).status,'OUTCOME_UNKNOWN');
 if(recreate)mkdirSync(f.config.storage,{mode:0o700});const status=g.status('create_incident_ticket');
 assert.equal(status.status,'OUTCOME_UNKNOWN',JSON.stringify(status));assert.equal(status.reason,'STORAGE_UNAVAILABLE');assert.equal(status.externalOutcome,'NOT_PROVEN');assert.equal(f.count('tickets'),1);
});

test('status with unavailable history does not imply an earlier effect was uncommitted',async t=>{
 const fs=(await import('node:fs')).default,f=await fixture(t),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');assert.equal(f.count('tickets'),1);
 const original=f.config.historyFile,moved=original+'.probe-status-temporary';fs.renameSync(original,moved);let result;try{result=g.status('create_incident_ticket');}finally{fs.renameSync(moved,original);}
 assert.ok(result.status==='OUTCOME_UNKNOWN'||result.status==='RECONCILIATION_ONLY'||result.mayHaveCommitted===true,JSON.stringify(result));assert.equal(f.count('tickets'),1);
});

for (const phase of ['locked history projection','locked side-file inspection']) test(`status preserves uncertainty if ${phase} fails`, async t => {
 const fs=(await import('node:fs')).default,{syncBuiltinESMExports}=await import('node:module');
 const stackLimit=Error.stackTraceLimit; Error.stackTraceLimit=100; t.after(()=>{Error.stackTraceLimit=stackLimit;});
 const f=await fixture(t),g=await f.open();assert.equal((await g.run('create_incident_ticket',title)).status,'RESPONSE_RETAINED');
 const probe=openHistoryStore(f.config.historyFile),proto=Object.getPrototypeOf(probe),originalState=proto.state,originalStat=fs.lstatSync;probe.close();let injected=false;
 proto.state=function(...args){const stack=new Error().stack??'';
  if(phase==='locked history projection' && !injected && stack.includes('inspectUnderLock') && stack.includes('status')) {injected=true;throw Object.assign(new Error('injected history failure'),{code:'HISTORY_UNEXPECTED'});}
  return originalState.apply(this,args);
 };
 fs.lstatSync=function(path,...args){const stack=new Error().stack??'';
  if(phase==='locked side-file inspection' && !injected && String(path).endsWith('.attempt.json') && stack.includes('shared-snapshot.js')) {injected=true;throw Object.assign(new Error('injected side-file failure'),{code:'EIO'});}
  return originalStat.call(this,path,...args);
 };syncBuiltinESMExports();
 let result;try{result=g.status('create_incident_ticket');}finally{proto.state=originalState;fs.lstatSync=originalStat;syncBuiltinESMExports();}
 assert.equal(injected,true);assert.ok(result.status==='OUTCOME_UNKNOWN'||result.mayHaveCommitted===true,JSON.stringify(result));assert.equal(f.count('tickets'),1);
});

// ---------------------------------------------------------------- B6 item 7: the gateway case of "the fenced session cannot write again"
// runbook-stop-fence RULINGS-01 item 4 (the Coordinator, 21 Nov 2026): "the session's key cannot write again; refusal records of
// its calls can still be written, up to the rate limit. The gateway case goes to the Builder." The test "retired worker stays
// connected ..." above shows the refusal (RUNTIME_NOT_CURRENT); these show what reaches the history and what is recorded.
const fencedFacts = (f) => {
  const bytes = readFileSync(f.config.historyFile), store = openHistoryStore(f.config.historyFile, { inspect: true, witness: false });
  try { const s = store.state(); return { bytes, lines: bytes.toString("utf8").trim().split("\n").length, head: { ...s.head }, refusals: s.refusals.size, events: s.events }; } finally { store.close(); }
};
const fencedListing = (dir) => readdirSync(dir, { recursive: true }).map(String).sort();
// Owner-signed control events carry data.controlAuthorization; the session-signed ones (intents, refusals, effects) do not.
const notOwnerSigned = (events) => events.filter((e) => e.type !== "DEPLOYMENT_INITIALIZED" && e.data?.controlAuthorization === undefined).map((e) => e.type);

test("B6 item 7a, fenced session (exactly-once): after the epoch advance the fenced worker's key signs no history event; refused calls (a new job, a repeat, changed arguments) leave the history file byte for byte, its lines and head unchanged, and every event after the fence is owner-signed, though the worker's session signed the job's records before it", async (t) => {
  const f = await fixture(t), g = await f.open();
  assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
  assert.deepEqual(notOwnerSigned(fencedFacts(f).events), ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED", "TRANSACTION_INTENT_CONSUMED"], "before the fence the session signed the job's records");
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  const before = fencedFacts(f), fence = before.head.position;
  assert.equal(before.events[fence].type, "CONTROL_EPOCH_ADVANCED");
  const calls = [["read_incident", { document: "incident" }], ["create_incident_ticket", title], ["create_incident_ticket", { title: "after the fence" }]];
  const results = [];
  for (const [name, input] of calls) results.push(await g.run(name, input));
  // What reaches the history first, then the answers.
  const after = fencedFacts(f);
  assert.ok(after.bytes.equals(before.bytes), `the history file is unchanged byte for byte (${before.lines} lines before, ${after.lines} after: ${after.events.slice(before.lines).map((e) => e.type).join(", ")})`);
  assert.deepEqual([after.lines, after.head], [before.lines, before.head]);
  results.forEach((r, i) => assert.deepEqual([r.status, r.reason], ["REFUSED", "RUNTIME_NOT_CURRENT"], `${calls[i][0]}: ${JSON.stringify(r)}`));
  // The history still takes writes (an owner write), and nothing from the fence on is signed by a session.
  await f.owner.createAgent({ id: "after-fence" });
  const later = fencedFacts(f);
  assert.deepEqual(later.events.slice(fence).map((e) => e.type), ["CONTROL_EPOCH_ADVANCED", "AGENT_CREATED"]);
  assert.deepEqual(notOwnerSigned(later.events.slice(fence)), [], "no session-signed event after the fence");
  assert.equal(f.count("tickets"), 1, "and nothing more reached the upstream");
});

// A-38.4 fix (Coordinator ruling 20261122T080626Z, "FIX IN rc.3"; SPEC r5.2 10.1.1 item 9(d) [A-38.4]): the three ways a
// current session stops being current, each made so by the owner (a never-admitted session is refused when the gateway
// opens: "A-38.4 never admitted" below). The worker's session expires an hour after setup; the connector's in 30 days.
const NOT_CURRENT = {
  fenced: async (f) => { await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 }); },
  terminated: async (f) => {
    await f.owner.createAgent({ id: "successor" });
    await f.owner.declareSuccession({ id: "rule:worker", from: "worker", to: "successor", role: "analyst" });
    await f.owner.terminate({ agent: "worker", succession: "rule:worker", role: "analyst", tenure: "shift:1" });
  },
  expired: async (_f, clock) => { clock.skew = 2 * HOUR; },
};
// The code the gateway records as connector.refusalCode for each, the code Core derives as the hook does (the Coordinator's ruling
// 20261122T092627Z item 2; SharedRecording.nonCurrentSessionCode): the worker's grants allow both jobs, so a fenced session
// records SESSION_FENCED; for a terminated agent the grants deny AGENT_INACTIVE first.
// The demo's grants expire with the worker's session (an hour after setup), so an hour past it the grants deny first: EXPIRED,
// what the hook records too (SESSION_EXPIRED itself, the grants outliving the session: core shared-non-current-code.test.mjs and
// the hook package's "A-38.4 refusal code").
const NOT_CURRENT_CODE = { fenced: "SESSION_FENCED", terminated: "AGENT_INACTIVE", expired: "EXPIRED" };
// The hook's rule (packages/hooks/src/hook.ts:263-300 sessionStatus, :427-433 decideTool), read from the same history through the
// owner API the hook reads it with, at a time after the calls (the state stays not current): the grants' DENY code, else the
// session's status code.
const hookRuleCode = (f, action, resource, at) => {
  const s = f.owner.runtimeSession(f.local.session), expired = s.expiresAt !== undefined && at >= s.expiresAt, fenced = s.controlEpoch !== s.agentControlEpoch;
  const status = s.agentTerminated || fenced ? "SESSION_FENCED" : expired ? "SESSION_EXPIRED" : undefined;
  const e = f.owner.authorize({ actor: s.agentId, action, resource }, { at }).evidence;
  return status === undefined ? undefined : e.decision === "DENY" ? e.code : status;
};
// The answer to a call of an agent without a current session, the same with or without a recording (publicError's form).
const REFUSED_NOT_CURRENT = { status: "REFUSED", reason: "RUNTIME_NOT_CURRENT", mayHaveCommitted: false, detail: "the runtime admission is not current",
  // MR-173 (f22 step 3, G7): publicError adds the client's next step and the effect sentence (keys added, none renamed).
  nextStep: "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT.", outcome: "Nothing was dispatched." };
const REFUSED_PRIOR_NOT_CURRENT = { ...REFUSED_NOT_CURRENT, mayHaveCommitted: true,
  nextStep: "Do not repeat this call. Ask the operator of this gateway to check what it did first.",
  outcome: "This call may have been committed: do not repeat it before the operator of this gateway has checked the history." };
const JOB_REQUESTS = { read_incident: ["read-document", "document:incident"], create_incident_ticket: ["create-ticket", "queue:incident"] };
const clocked = (f, clock) => ({ ...f.local, now: () => Date.now() + clock.skew });
const withStderr = async (work) => {
  const written = [], write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { written.push(String(chunk)); return write.call(this, chunk, ...rest); };
  try { return { value: await work(), written }; } finally { process.stderr.write = write; }
};

test("B6 item 7b, what the gateway records for a RUNTIME_NOT_CURRENT call (exactly-once), flipped by the A-38.4 fix (Coordinator ruling 20261122T080626Z): with its own connector session the gateway records each refused call as a CONNECTOR refusal through that session (SPEC r5.2 10.1.1 item 9(d) [A-38.4], as the hook does: connector.connectorId gateway, connector.refusalCode the code Core derives as the hook does (ruling 20261122T092627Z item 2: SESSION_FENCED, AGENT_INACTIVE, and EXPIRED, the grants' code, as the demo's grants expire with the session; equal to the hook's rule on the same history), request.actorId worker, connector.detailDigest the sha256 of the canonical rendered request), for a fenced, a terminated and an expired session, appending nothing else and nothing signed by the worker's key; without a connector session it records nothing (no refusal record, no event, no spool or side log, no new file beside the history or in its storage; A-38.4's last sentence); either way the answer is {REFUSED, RUNTIME_NOT_CURRENT} unchanged, with no refusal field, and no line goes to stderr", async (t) => {
  const { hashCanonical, refusalSpoolPathFor, refusalSideLogPathFor } = await import("@ramex-labs/irontrellis");
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  for (const reason of Object.keys(NOT_CURRENT)) for (const withConnector of [false, true]) {
    const label = `${reason}, ${withConnector ? "with the connector session" : "without a connector session"}`;
    const clock = { skew: 0 }, f = await fixture(t);
    const g = await f.open({ local: clocked(f, clock), ...(withConnector ? { connectorSigner: f.connectorSigner } : {}) });
    assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
    await NOT_CURRENT[reason](f, clock);
    const before = { ...fencedFacts(f), files: fencedListing(f.dir) };
    const calls = [["read_incident", { document: "incident" }], ["create_incident_ticket", { title: "after the fence" }]];
    const { value: results, written } = await withStderr(async () => { const out = []; for (const [name, input] of calls) out.push(await g.run(name, input)); return out; });
    const after = { ...fencedFacts(f), files: fencedListing(f.dir) }, added = after.events.slice(before.events.length);
    if (withConnector) {
      assert.ok(after.bytes.subarray(0, before.bytes.length).equals(before.bytes), `${label}: appended only`);
      assert.deepEqual(added.map((e) => e.type), ["REQUEST_REFUSED", "REQUEST_REFUSED"], `${label}: one CONNECTOR refusal per refused call, nothing else`);
      assert.deepEqual([before.refusals, after.refusals], [0, 2], `${label}: the refusal records`);
      added.forEach((e, i) => {
        const [action, resource] = JOB_REQUESTS[calls[i][0]], d = e.data;
        assert.deepEqual([d.refusalSource, d.decision, d.code, d.connector.connectorId, d.connector.refusalCode, d.request.actorId, d.request.action, d.request.resource, d.runtimeSessionId, d.credentialKeyId],
          ["CONNECTOR", "DENY", "CONNECTOR_REFUSED", "gateway", NOT_CURRENT_CODE[reason], "worker", action, resource, "gateway", "key:gateway"], `${label}: ${calls[i][0]}`);
        assert.equal(d.connector.refusalCode, hookRuleCode(f, action, resource, Date.now() + clock.skew), `${label}: ${calls[i][0]}: the hook's code for the same state`);
        assert.equal(d.connector.detailDigest, hashCanonical({ actorId: "worker", action, resource, claimedAt: d.request.claimedAt }, "sha256"), `${label}: detailDigest (A-42, item 10)`);
      });
    } else {
      assert.ok(after.bytes.equals(before.bytes), `${label}: no event appended (${added.map((e) => e.type).join(", ")})`);
      assert.deepEqual([before.refusals, after.refusals], [0, 0], `${label}: no refusal record`);
    }
    assert.deepEqual(added.filter((e) => e.data?.runtimeSessionId === "worker:1" || e.data?.credentialKeyId === "key:worker").map((e) => e.type), [], `${label}: nothing signed by the worker's key`);
    assert.deepEqual([refusalSpoolPathFor, refusalSideLogPathFor, renderedRequestLogPathFor].map((p) => existsSync(p(f.config.historyFile))), [false, false, false], `${label}: no spool, no side log (a job's resource renders nothing)`);
    assert.deepEqual(after.files, before.files, `${label}: no new file in the case directory (history side files, storage)`);
    assert.deepEqual(written, [], `${label}: no stderr line`);
    for (const [i, r] of results.entries()) assert.deepEqual(r, i === 0 ? REFUSED_NOT_CURRENT : REFUSED_PRIOR_NOT_CURRENT, `${label}: the answer, unchanged: ${JSON.stringify(r)}`);
  }
});

test("A-38.4 never admitted (exactly-once and per-call): a gateway configured with a session the history never admitted is refused when it opens (RUNTIME_NOT_CURRENT), with or without its connector session, so no call of that session is answered and nothing is recorded: the history file is unchanged byte for byte", async (t) => {
  for (const mode of ["exactly-once", "per-call"]) for (const withConnector of [false, true]) {
    const f = await fixture(t, mode === "per-call" ? { mode } : undefined), before = fencedFacts(f);
    await assert.rejects(f.open({ local: { ...f.local, session: "worker:never-admitted" }, ...(withConnector ? { connectorSigner: f.connectorSigner } : {}) }), (e) => e.code === "RUNTIME_NOT_CURRENT", `${mode}, connector ${withConnector}`);
    assert.ok(fencedFacts(f).bytes.equals(before.bytes), `${mode}, connector ${withConnector}: nothing appended`);
  }
});

test("A-38.4 bound (exactly-once), the hook's mechanism: refused calls of a fenced worker write at most maxPerMinute (6) CONNECTOR refusals, whatever their number. 40 identical calls: one refusal, the other 39 COALESCED (A-23.1, coalesceMs 60,000), nothing else. 40 calls alternating two jobs (the coalescing alone cannot hold them): at most 6 refusals and no other event, the rest COALESCED or RATE_LIMITED (A-23.2, counted in the process's one running batch, nothing written to the history or the pending file: the Coordinator's ruling 20261122T092627Z item 4), nothing signed by the worker's key; a minute later one refused call writes one refusal and one REFUSALS_RATE_LIMITED signed by the connector (at most 16 batches), and every counted refusal is signed, pending or still running, none lost", async (t) => {
  const { pendingRateCounts, rateCountsOf, runningRateCount, REFUSAL_POLICY_DEFAULTS } = await import("@ramex-labs/irontrellis");
  const { maxPerMinute, coalesceMs } = REFUSAL_POLICY_DEFAULTS;
  assert.deepEqual([maxPerMinute, coalesceMs], [6, 60_000], "the policy defaults the hook uses (REFUSAL_POLICY_DEFAULTS)");
  const signedCounts = (f) => { const s = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return rateCountsOf(s.state()); } finally { s.close(); } };
  const pendingOf = (f) => pendingRateCounts(f.config.historyFile).get("worker")?.count ?? 0;
  const N = 40;
  for (const pattern of ["identical", "alternating"]) {
    const clock = { skew: 0 }, f = await fixture(t), g = await f.open({ local: clocked(f, clock), connectorSigner: f.connectorSigner });
    assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
    await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
    const before = fencedFacts(f), started = Date.now(), answers = [];
    for (let i = 0; i < N; i += 1) answers.push(pattern === "alternating" && i % 2 === 1 ? await g.run("read_incident", { document: "incident" }) : await g.run("create_incident_ticket", { title: `flood ${i}` }));
    const elapsed = Date.now() - started, after = fencedFacts(f), added = after.events.slice(before.events.length);
    answers.forEach((r, i) => assert.deepEqual(r, pattern === "alternating" && i % 2 === 1 ? REFUSED_NOT_CURRENT : REFUSED_PRIOR_NOT_CURRENT, `${pattern} call ${i}`));
    assert.ok(after.bytes.subarray(0, before.bytes.length).equals(before.bytes), `${pattern}: appended only`);
    assert.deepEqual([...new Set(added.map((e) => e.type))], ["REQUEST_REFUSED"], `${pattern}: CONNECTOR refusals only, no other event`);
    for (const e of added) assert.deepEqual([e.data.refusalSource, e.data.runtimeSessionId, e.data.connector.connectorId, e.data.request.actorId], ["CONNECTOR", "gateway", "gateway", "worker"]);
    assert.deepEqual(added.filter((e) => e.data?.runtimeSessionId === "worker:1" || e.data?.credentialKeyId === "key:worker"), [], `${pattern}: nothing signed by the worker's key`);
    assert.deepEqual(signedCounts(f), [], `${pattern}: no count signed during the flood`);
    if (pattern === "identical") {
      assert.equal(added.length, 1, "identical calls: one refusal, the rest coalesced");
      assert.equal(pendingOf(f), 0, "identical calls: nothing rate-limited");
      continue;
    }
    // A token comes back every 60,000 / maxPerMinute ms; the flood takes well under that, but the bound allows for it.
    const tokens = maxPerMinute + Math.floor((elapsed * maxPerMinute) / 60_000), counted = runningRateCount(f.config.historyFile, "worker");
    assert.ok(added.length >= 2 && added.length <= tokens, `alternating: ${added.length} refusals, at most ${tokens} (${elapsed} ms)`);
    assert.ok(counted >= 1 && added.length + counted <= N, `alternating: ${added.length} recorded, ${counted} counted (in the process's running batch), the rest coalesced`);
    assert.equal(pendingOf(f), 0, "alternating: no count written to the pending file during the flood (one in-process aggregate)");
    // A minute later (the gateway's clock): one refused call, recorded with a token back, and the counts signed beside it.
    clock.skew = 61_000;
    const later = fencedFacts(f);
    assert.deepEqual(await g.run("read_incident", { document: "incident" }), REFUSED_NOT_CURRENT);
    const signedNow = fencedFacts(f).events.slice(later.events.length);
    assert.deepEqual(signedNow.map((e) => e.type), ["REQUEST_REFUSED", "REFUSALS_RATE_LIMITED"], "a minute later: one refusal and one count event");
    const count = signedNow[1].data;
    assert.deepEqual([count.actorId, count.signedBy, count.connectorId, count.runtimeSessionId], ["worker", "CONNECTOR", "gateway", "gateway"]);
    assert.ok(count.batches.length >= 1 && count.batches.length <= 16);
    const signed = signedCounts(f).find((a) => a.actorId === "worker")?.total ?? 0, running = runningRateCount(f.config.historyFile, "worker");
    assert.equal(signed + pendingOf(f) + running, counted, `every counted refusal is signed (${signed}), pending (${pendingOf(f)}) or running (${running}), none lost`);
  }
});

test("A-38.4 recorder failures leave the answer unchanged (exactly-once): a connector signer that throws (nothing appended), one that has not answered within recordBudgetMs (RECORD_DEADLINE; its write lands later), and a failure injected at the gateway's own await before the recording (gateway/await-045; nothing appended) each answer {REFUSED, RUNTIME_NOT_CURRENT} exactly as without a connector session", async (t) => {
  const { REFUSAL_POLICY_DEFAULTS } = await import("@ramex-labs/irontrellis");
  const { setH2AwaitHook } = await import("../../core/test/support/seams-live.mjs");
  t.after(() => setH2AwaitHook(undefined));
  let release = () => {};
  const held = new Promise((resolve) => { release = resolve; });
  t.after(() => release());
  const variants = {
    "signer throws": (f) => ({ connectorSigner: { session: f.connectorSigner.session, async signHash() { throw new Error("injected connector signer failure"); } } }),
    "signer late": (f) => ({ connectorSigner: { session: f.connectorSigner.session, async signHash(hash) { await held; return f.connectorSigner.signHash(hash); } },
      local: { ...f.local, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: 50 } } }),
    "gateway await fails": (f) => { setH2AwaitHook((name) => (name === "gateway/await-045" ? Promise.reject(new Error("injected await failure")) : undefined)); return { connectorSigner: f.connectorSigner }; },
  };
  for (const [variant, options] of Object.entries(variants)) {
    const f = await fixture(t), g = await f.open(options(f));
    assert.equal((await g.run("create_incident_ticket", title)).status, "RESPONSE_RETAINED");
    await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
    const before = fencedFacts(f);
    const { value: r, written } = await withStderr(() => g.run("create_incident_ticket", { title: "after the fence" }));
    setH2AwaitHook(undefined);
    assert.deepEqual(r, REFUSED_PRIOR_NOT_CURRENT, `${variant}: ${JSON.stringify(r)}`);
    assert.deepEqual(written, [], `${variant}: no stderr line`);
    if (variant !== "signer late") assert.ok(fencedFacts(f).bytes.equals(before.bytes), `${variant}: nothing appended`);
  }
  release();
});
