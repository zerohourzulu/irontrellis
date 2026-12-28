import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup, HOUR } from "./fixtures.mjs";
import { createGateway, resolveResource } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
// MR-464 (pre95 REAL-HOME-CHANGED): the MCP client starts the gateway with the SDK's default environment (HOME, PATH, USER, ...;
// not IRONTRELLIS_HOME), so a refusal the gateway records went to the REAL account's ~/.irontrellis. Every client-started gateway
// gets this file's own home (HOME and USERPROFILE, homeEnv), removed after the file's tests.
const CLIENT_HOME = tracked(mkdtempSync(join(tmpdir(), "it-gwhome-")));
const clientEnv = () => ({ ...getDefaultEnvironment(), ...homeEnv(CLIENT_HOME) });
async function fixture(t, options = {}) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-percall-test-"))), f = await setup(join(root, "case"), { mode: "per-call", ...options }), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const dir = join(root, "case");
  return {
    ...f, dir,
    count: (kind) => (existsSync(join(dir, kind + ".calls.jsonl")) ? readFileSync(join(dir, kind + ".calls.jsonl"), "utf8").trim().split("\n").length : 0),
    events: () => openHistoryStore(f.config.historyFile).state().events.length,
    async open(extra = {}) { const g = await createGateway({ ...f.config, local: f.local, ...extra }); gateways.push(g); return g; },
  };
}

test("per-call: an allowed tool is forwarded on every call and nothing is written to the history", async (t) => {
  const f = await fixture(t), g = await f.open(), before = f.events();
  assert.equal(g.mode, "per-call");
  for (let i = 1; i <= 3; i++) {
    const r = await g.run("create_incident_ticket", { title: "Ticket " + i });
    assert.equal(r.status, "FORWARDED");
    assert.equal(r.decision, "ALLOW");
    assert.equal(r.recorded, false);
    assert.equal(r.action, "create_ticket");
    assert.equal(r.resource, "queue:incident");
    assert.equal(r.upstreamResult.content[0].text, "Created local ticket " + i + ": Ticket " + i);
    assert.equal(r.upstreamContentTrust, "UNTRUSTED_DATA");
  }
  assert.equal(f.count("tickets"), 3);
  assert.equal(f.events(), before);
  assert.deepEqual(readFileSync(f.config.historyFile), readFileSync(f.config.historyFile));
});

test("per-call: the resource template is filled from the arguments and checked per call", async (t) => {
  const f = await fixture(t), g = await f.open();
  const allowed = await g.run("read_incident", { document: "incident" });
  assert.equal(allowed.status, "FORWARDED");
  assert.equal(allowed.resource, "document:incident");
  assert.equal(resolveResource("document:{document}", { document: "other" }), "document:other");
  assert.throws(() => resolveResource("document:{missing}", {}), /INVALID_ARGUMENTS/);
  assert.equal(g.why("read_incident", { document: "incident" }).decision, "ALLOW");
  assert.equal(g.status("read_incident").reason, "NOT_A_JOB");
});

test("per-call: DENY answers with the WHY summary and never launches the upstream", async (t) => {
  const f = await fixture(t), g = await f.open();
  await f.owner.revoke("write");
  const denied = await g.run("create_incident_ticket", { title: "Blocked" });
  assert.equal(denied.status, "DENIED");
  assert.equal(denied.reason, "CORE_POLICY");
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.why.decision, "DENY");
  assert.ok(typeof denied.why.code === "string");
  assert.ok(Array.isArray(denied.why.failures));
  assert.equal(denied.executionCapability, false);
  assert.equal(f.count("tickets"), 0);
  // A revocation between two calls takes effect on the next call: the read still works, the write does not.
  assert.equal((await g.run("read_incident", { document: "incident" })).status, "FORWARDED");
  assert.equal(g.why("create_incident_ticket").decision, "DENY");
});

test("per-call: retirement, expiry, unknown tools and injected arguments are refused", async (t) => {
  const f = await fixture(t), g = await f.open();
  assert.equal((await g.run("create_incident_ticket", { title: "x", actor: "operator" })).reason, "INVALID_ARGUMENTS");
  assert.equal((await g.run("grant", { to: "worker" })).reason, "UNKNOWN_TOOL");
  const expired = await f.open({ local: { ...f.local, now: () => Date.now() + 2 * HOUR } });
  assert.equal((await expired.run("create_incident_ticket", { title: "late" })).reason, "RUNTIME_NOT_CURRENT");
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  assert.equal((await g.run("create_incident_ticket", { title: "retired" })).reason, "RUNTIME_NOT_CURRENT");
  assert.equal(f.count("tickets"), 0);
});

test("per-call with recordCalls: every call is declared, admitted and consumed as its own intent", async (t) => {
  const f = await fixture(t, { recordCalls: true }), g = await f.open(), before = f.events();
  const first = await g.run("create_incident_ticket", { title: "Recorded 1" });
  assert.equal(first.status, "FORWARDED");
  assert.equal(first.recorded, true);
  assert.equal(first.canonicalDisposition, "SUBMITTED");
  assert.ok(first.operationId.startsWith("mcp-call:"));
  const second = await g.run("create_incident_ticket", { title: "Recorded 1" });
  assert.equal(second.status, "FORWARDED");
  assert.notEqual(second.operationId, first.operationId);
  assert.equal(f.count("tickets"), 2);
  assert.equal(f.events(), before + 6);
  const state = openHistoryStore(f.config.historyFile).state();
  assert.equal(state.intentConsumptions.size, 2);
  await f.owner.revoke("write");
  const denied = await g.run("create_incident_ticket", { title: "Recorded 2" });
  assert.equal(denied.status, "DENIED");
  assert.equal(denied.refusal.recorded, true, "the DENY is recorded as a refusal (format 2)");
  assert.equal(f.count("tickets"), 2);
  assert.equal(f.events(), before + 8);
});

test("per-call: the CLI publishes the tools with their annotations and answers DENY as a tool error", async (t) => {
  const f = await fixture(t);
  const client = new Client({ name: "test-host", version: "1" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "pipe", env: clientEnv() }));
  t.after(() => client.close().catch(() => {}));
  const tools = (await client.listTools()).tools;
  assert.deepEqual(tools.map((x) => x.name), ["read_incident", "create_incident_ticket", "irontrellis_why"]);
  const byName = Object.fromEntries(tools.map((x) => [x.name, x]));
  assert.deepEqual(byName.read_incident.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true });
  assert.deepEqual(byName.create_incident_ticket.annotations, { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true });
  const ok = await client.callTool({ name: "create_incident_ticket", arguments: { title: "From the client" } });
  assert.equal(ok.isError, false);
  assert.equal(ok.structuredContent.status, "FORWARDED");
  await f.owner.revoke("write");
  const denied = await client.callTool({ name: "create_incident_ticket", arguments: { title: "Blocked" } });
  assert.equal(denied.isError, true);
  assert.match(denied.content[0].text, /^DENY: /);
  assert.equal(denied.structuredContent.why.decision, "DENY");
  const why = await client.callTool({ name: "irontrellis_why", arguments: { job: "read_incident", arguments: { document: "incident" } } });
  assert.equal(why.structuredContent.decision, "ALLOW");
  assert.equal(f.count("tickets"), 1);
});

test("per-call: recordCalls needs storage, role and tenure; malformed configurations are refused", async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.open({ recordCalls: true }), (e) => e.code === "INVALID_INPUT");
  await assert.rejects(f.open({ tools: [{ ...f.config.tools[0], name: "irontrellis_why" }] }), (e) => e.code === "INVALID_INPUT");
  await assert.rejects(f.open({ tools: [{ ...f.config.tools[0], resource: "" }] }), (e) => e.code === "INVALID_INPUT");
  writeFileSync(f.configFile, JSON.stringify({ ...f.config, recordCalls: true }), { mode: 0o600 });
  const client = new Client({ name: "test-host", version: "1" });
  // The CLI exits at startup; the client sees only the closed connection (the SDK's CONNECTION_CLOSED), not why.
  await assert.rejects(client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "pipe", env: clientEnv() })), (e) => e.code === "CONNECTION_CLOSED");
});

// B6 item 7 in per-call mode with recordCalls (runbook-stop-fence RULINGS-01 item 4; see gateway.test.mjs, "B6 item 7a/7b"):
// before the fence every call is an intent the worker's session signs; after it the worker's key signs nothing, and the
// gateway records the refusal through its own connector session (the A-38.4 fix, Coordinator ruling 20261122T080626Z).
test("B6 item 7, per-call with recordCalls, fenced session, flipped by the A-38.4 fix (Coordinator ruling 20261122T080626Z): refused calls (RUNTIME_NOT_CURRENT) sign nothing with the worker's key (the history's prefix byte for byte, the intents unchanged; each call before the fence added three session-signed events) and, with the gateway's connector session configured, the first is recorded as a CONNECTOR refusal through that session (SPEC r5.2 10.1.1 item 9(d) [A-38.4], as the hook does: connector.connectorId gateway, connector.refusalCode SESSION_FENCED, the code Core derives as the hook does (ruling 20261122T092627Z item 2), request.actorId worker, connector.detailDigest the sha256 of the canonical rendered request) and the second, identical, is coalesced (A-23.1); no spool or side log, no new file; the answers are {REFUSED, RUNTIME_NOT_CURRENT} with no refusal field", async (t) => {
  const { readdirSync } = await import("node:fs");
  const { hashCanonical, refusalSpoolPathFor, refusalSideLogPathFor } = await import("@ramex-labs/irontrellis");
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  const f = await fixture(t, { recordCalls: true }), g = await f.open({ connectorSigner: f.connectorSigner });
  const facts = () => {
    const bytes = readFileSync(f.config.historyFile), store = openHistoryStore(f.config.historyFile, { inspect: true, witness: false });
    try { const s = store.state(); return { bytes, head: { ...s.head }, events: s.events, refusals: s.refusals.size, admissions: s.intentAdmissions.size, files: readdirSync(f.dir, { recursive: true }).map(String).sort() }; } finally { store.close(); }
  };
  const start = facts();
  const first = await g.run("create_incident_ticket", { title: "Recorded 1" });
  assert.deepEqual([first.status, first.recorded], ["FORWARDED", true]);
  assert.equal(facts().head.position, start.head.position + 3, "one call before the fence: three events");
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  const before = facts();
  const results = [];
  for (const input of [{ title: "Recorded 2" }, { title: "Recorded 3" }]) results.push(await g.run("create_incident_ticket", input));
  // What reaches the history first, then the answers.
  const after = facts(), added = after.events.slice(before.events.length);
  assert.ok(after.bytes.subarray(0, before.bytes.length).equals(before.bytes), `the history's prefix is unchanged byte for byte (head ${before.head.position} before, ${after.head.position} after)`);
  assert.deepEqual(added.map((e) => e.type), ["REQUEST_REFUSED"], "one CONNECTOR refusal; the second, identical call coalesced");
  const d = added[0].data;
  assert.deepEqual([d.refusalSource, d.decision, d.code, d.connector.connectorId, d.connector.refusalCode, d.request.actorId, d.request.action, d.request.resource, d.runtimeSessionId, d.credentialKeyId],
    ["CONNECTOR", "DENY", "CONNECTOR_REFUSED", "gateway", "SESSION_FENCED", "worker", "create_ticket", "queue:incident", "gateway", "key:gateway"]);
  assert.equal(d.connector.detailDigest, hashCanonical({ actorId: "worker", action: "create_ticket", resource: "queue:incident", claimedAt: d.request.claimedAt }, "sha256"));
  for (const r of results) assert.deepEqual([r.status, r.reason, r.refusal], ["REFUSED", "RUNTIME_NOT_CURRENT", undefined], JSON.stringify(r));
  assert.deepEqual([after.head.position, after.admissions], [before.head.position + 1, before.admissions]);
  assert.deepEqual([before.refusals, after.refusals], [0, 1], "the refusal record");
  assert.deepEqual(added.filter((e) => e.data?.runtimeSessionId === "worker:1" || e.data?.credentialKeyId === "key:worker"), [], "nothing signed by the worker's key");
  assert.deepEqual([refusalSpoolPathFor, refusalSideLogPathFor, renderedRequestLogPathFor].map((p) => existsSync(p(f.config.historyFile))), [false, false, false]);
  assert.deepEqual(after.files, before.files, "no new file in the case directory");
  assert.equal(f.count("tickets"), 1);
});

test("A-38.4 with A-42, per-call: a tool whose resource template renders an argument (read_incident, document:{document}) called by a worker whose session is fenced, terminated or expired is recorded, with the connector session, as a CONNECTOR refusal by the template and a digest only: request.resource the template as configured, connector.refusalCode the code Core derives on the rendered request as the hook does (SESSION_FENCED, AGENT_INACTIVE, EXPIRED: the demo's grants expire with the session; ruling 20261122T092627Z item 2), connector.detailDigest the sha256 of the canonical rendered request, which goes only to the local side log <history>.refusals.rendered.log (mode 0600; the hook's file and line: refusalId, detailDigest, rendered), never into the history; without the connector session nothing is recorded and no side log is written; a failure injected at the gateway's own await (gateway/await-046) records nothing; every answer is {REFUSED, RUNTIME_NOT_CURRENT}", async (t) => {
  const { hashCanonical } = await import("@ramex-labs/irontrellis");
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  const { setH2AwaitHook } = await import("../../core/test/support/seams-live.mjs");
  t.after(() => setH2AwaitHook(undefined));
  const reasons = {
    fenced: async (f) => { await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 }); },
    terminated: async (f) => {
      await f.owner.createAgent({ id: "successor" });
      await f.owner.declareSuccession({ id: "rule:worker", from: "worker", to: "successor", role: "analyst" });
      await f.owner.terminate({ agent: "worker", succession: "rule:worker", role: "analyst", tenure: "shift:1" });
    },
    expired: async (_f, clock) => { clock.skew = 2 * HOUR; },
  };
  const answer = { status: "REFUSED", reason: "RUNTIME_NOT_CURRENT", mayHaveCommitted: false, detail: "the runtime admission is not current",
  // MR-173 (f22 step 3, G7): publicError adds the client's next step and the effect sentence (keys added, none renamed).
  nextStep: "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT.", outcome: "Nothing was dispatched." };
  // As in gateway.test.mjs NOT_CURRENT_CODE: the demo's grants expire with the session, so the expired case is the grants' EXPIRED.
  const codes = { fenced: "SESSION_FENCED", terminated: "AGENT_INACTIVE", expired: "EXPIRED" };
  const added = (f, from) => { const s = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return s.state().events.slice(from); } finally { s.close(); } };
  for (const [reason, makeNotCurrent] of Object.entries(reasons)) for (const variant of ["connector", "no connector", "await fails"]) {
    const label = `${reason}, ${variant}`, clock = { skew: 0 }, f = await fixture(t);
    const g = await f.open({ local: { ...f.local, now: () => Date.now() + clock.skew }, ...(variant === "no connector" ? {} : { connectorSigner: f.connectorSigner }) });
    assert.equal((await g.run("read_incident", { document: "incident" })).status, "FORWARDED");
    await makeNotCurrent(f, clock);
    const log = renderedRequestLogPathFor(f.config.historyFile), bytes = readFileSync(f.config.historyFile), from = added(f, 0).length;
    if (variant === "await fails") setH2AwaitHook((name) => (name === "gateway/await-046" ? Promise.reject(new Error("injected await failure")) : undefined));
    const r = await g.run("read_incident", { document: "incident" });
    setH2AwaitHook(undefined);
    assert.deepEqual(r, answer, `${label}: ${JSON.stringify(r)}`);
    const events = added(f, from);
    if (variant !== "connector") {
      assert.ok(readFileSync(f.config.historyFile).equals(bytes), `${label}: nothing appended`);
      assert.equal(existsSync(log), false, `${label}: no side log`);
      continue;
    }
    assert.deepEqual(events.map((e) => e.type), ["REQUEST_REFUSED"], label);
    const d = events[0].data, rendered = { actorId: "worker", action: "read_document", resource: "document:incident", claimedAt: d.request.claimedAt };
    assert.deepEqual([d.refusalSource, d.connector.connectorId, d.connector.refusalCode, d.request.actorId, d.request.action, d.request.resource, d.runtimeSessionId],
      ["CONNECTOR", "gateway", codes[reason], "worker", "read_document", "document:{document}", "gateway"], label);
    assert.equal(d.connector.detailDigest, hashCanonical(rendered, "sha256"), `${label}: the digest of the rendered request`);
    assert.equal(readFileSync(f.config.historyFile).subarray(bytes.length).includes("document:incident"), false, `${label}: the rendered resource is not in the history`);
    // The answer waits for the side line only within recordBudgetMs. On a busy machine the line can land after the answer.
    for (const end = performance.now() + 10_000; !(existsSync(log) && readFileSync(log, "utf8").endsWith("\n")) && performance.now() < end;) await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line)), [{ refusalId: d.refusalId, detailDigest: d.connector.detailDigest, rendered }], `${label}: the side log`);
    if (process.platform !== "win32") assert.equal(statSync(log).mode & 0o777, 0o600, `${label}: side log mode`);
  }
});

// The Coordinator's ruling 20261122T092627Z items 3 and 4 (Astra-Review 20261122T085604Z finding 3, Astra-Sec 20261122T085224Z
// finding 1): one recordBudgetMs for the whole A-38.4 recording, and no local write per refused call. A fenced worker's calls
// alternate the tool whose template renders an argument (read_incident) and one that renders none
// (create_incident_ticket), so neither A-23.1's coalescing nor the template's coalescing key holds them; past the six tokens
// every answer is RATE_LIMITED.
const fencedPerCall = async (t, extra = {}) => {
  const clock = { skew: 0 }, f = await fixture(t);
  const g = await f.open({ local: { ...f.local, now: () => Date.now() + clock.skew, ...(extra.local ?? {}) }, connectorSigner: extra.connectorSigner?.(f) ?? f.connectorSigner });
  assert.equal((await g.run("read_incident", { document: "incident" })).status, "FORWARDED");
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  const events = () => { const s = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
  // read_incident's schema allows one document; the alternation alone defeats the coalescing (the template is the recorded resource).
  const flood = async (n, from = 0) => { const out = []; for (let i = from; i < from + n; i++) out.push(i % 2 === 0 ? await g.run("read_incident", { document: "incident" }) : await g.run("create_incident_ticket", { title: `flood ${i}` })); return out; };
  return { f, g, clock, events, flood };
};
const REFUSED_NOT_CURRENT = { status: "REFUSED", reason: "RUNTIME_NOT_CURRENT", mayHaveCommitted: false, detail: "the runtime admission is not current",
  // MR-173 (f22 step 3, G7): publicError adds the client's next step and the effect sentence (keys added, none renamed).
  nextStep: "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT.", outcome: "Nothing was dispatched." };

test("A-38.4 write bound, per-call (ruling 20261122T092627Z items 4 and 5): 40 distinct, non-coalescing refused calls of a fenced worker make NO pending-file operation (no open or rename of <history>.refusals.ratelimited or its claim files: their RATE_LIMITED counts stay in the process's one running batch, not one durable batch per answer); the rendered-request side log gets one line per RECORDED template refusal only, none for a COALESCED or RATE_LIMITED answer, so its lines and bytes are bounded by A-23 with the records; at close the counts are saved to the pending file once, none lost", async (t) => {
  const fs = (await import("node:fs")).default, { syncBuiltinESMExports } = await import("node:module");
  const { pendingRateCounts, runningRateCount } = await import("@ramex-labs/irontrellis");
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  const { f, g, events, flood } = await fencedPerCall(t), history = f.config.historyFile, log = renderedRequestLogPathFor(history), from = events().length;
  const ops = [], original = { open: fs.openSync, rename: fs.renameSync };
  const counted = (path) => String(path).includes(".refusals.ratelimited");
  fs.openSync = function (path, ...rest) { if (counted(path)) ops.push(`open ${path}`); return original.open.call(this, path, ...rest); };
  fs.renameSync = function (source, target, ...rest) { if (counted(source) || counted(target)) ops.push(`rename ${target}`); return original.rename.call(this, source, target, ...rest); };
  syncBuiltinESMExports();
  let answers;
  try { answers = await flood(40); } finally { fs.openSync = original.open; fs.renameSync = original.rename; syncBuiltinESMExports(); }
  answers.forEach((r, i) => assert.deepEqual(r, REFUSED_NOT_CURRENT, `call ${i}`));
  const added = events().slice(from), running = runningRateCount(history, "worker");
  assert.deepEqual([...new Set(added.map((e) => e.type))], ["REQUEST_REFUSED"], "CONNECTOR refusals only");
  assert.ok(added.length >= 2 && added.length <= 8, `at most the tokens' refusals (${added.length})`);
  // Past the tokens every other call repeats the latest recorded refusal's key (COALESCED); the others are RATE_LIMITED.
  assert.ok(running >= 10, `the RATE_LIMITED answers are counted in the running batch (${running})`);
  assert.deepEqual(ops, [], `no pending-file operation during the flood (${ops.length})`);
  assert.equal(pendingRateCounts(history).get("worker")?.count ?? 0, 0, "nothing in the pending file");
  await g.close(); // waits for every side-log append still running (drain), and saves the running counts
  assert.deepEqual([runningRateCount(history, "worker"), pendingRateCounts(history).get("worker")?.count ?? 0], [0, running], "at close the running counts are saved to the pending file, none lost");
  const templated = added.filter((e) => e.data.request.resource === "document:{document}");
  const lines = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  assert.ok(templated.length >= 1, "a template refusal was recorded");
  assert.deepEqual(lines.map((l) => [l.refusalId, l.detailDigest]), templated.map((e) => [e.data.refusalId, e.data.connector.detailDigest]),
    `one side line per recorded template refusal, in order (${lines.length} lines for ${templated.length} records of 20 template calls)`);
  assert.equal(statSync(log).size, lines.reduce((n, l) => n + Buffer.byteLength(`${JSON.stringify(l)}\n`), 0), "the side log holds those lines only");
});

test("A-38.4 one recordBudgetMs, per-call (ruling 20261122T092627Z item 3): a refused call whose CONNECTOR record lands near the deadline (the connector signer takes 400 ms of a 500 ms budget), whose side-log line is late (held 3 s at records/await-014) and whose actor has rate-limit counts waiting is answered within the one budget (plus the call's own work), not one budget per step; the answer is unchanged, the record lands, its side line is written once it does (after the answer), and the counts are signed or pending, none lost", async (t) => {
  const { REFUSAL_POLICY_DEFAULTS, pendingRateCounts, rateCountsOf, runningRateCount } = await import("@ramex-labs/irontrellis");
  const { renderedRequestLogPathFor } = await import("../dist/records.js");
  const { setH2AwaitHook } = await import("../../core/test/support/seams-live.mjs");
  t.after(() => setH2AwaitHook(undefined));
  const budget = 500, slow = { ms: 0 };
  const { f, g, clock, events, flood } = await fencedPerCall(t, { local: { refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: budget } },
    connectorSigner: (f) => ({ session: f.connectorSigner.session, async signHash(hash) { if (slow.ms > 0) await new Promise((r) => setTimeout(r, slow.ms)); return f.connectorSigner.signHash(hash); } }) });
  const history = f.config.historyFile, log = renderedRequestLogPathFor(history);
  await flood(16);
  const counted = runningRateCount(history, "worker");
  assert.ok(counted >= 1, `counts waiting (${counted})`);
  // A minute later on the gateway's clock: a token is back and the latest refusal is older than coalesceMs, so this call records.
  clock.skew = 61_000;
  const from = events().length, linesBefore = readFileSync(log, "utf8").trim().split("\n").length;
  slow.ms = 400;
  let release = () => {};
  const held = new Promise((resolve) => { release = resolve; });
  t.after(() => release());
  setTimeout(() => release(), 3000).unref();
  setH2AwaitHook((name) => (name === "records/await-014" ? held : undefined));
  const started = performance.now(), r = await g.run("read_incident", { document: "incident" }), elapsed = performance.now() - started;
  assert.deepEqual(r, REFUSED_NOT_CURRENT, JSON.stringify(r));
  t.diagnostic(`answered in ${Math.round(elapsed)} ms (budget ${budget} ms)`);
  // Sweep row (SWEEP-WALL-CLOCK.md, high), left as it is on purpose. The product promises that a per-call refusal's asynchronous
  // waits share one recordBudgetMs (500 ms here) while its side line is held; it is no hard wall-clock bound, because file work,
  // CPU work and the scheduler cannot be interrupted (records.ts, CHANGELOG.md). The 250 ms are for the machine. The limit is not
  // loosened to make a slow runner pass (the Coordinator's rule): repeat a red here alone before anything else, and a red that
  // stays alone goes to the Builder as a product question.
  assert.ok(elapsed < budget + 250, `answered within one budget: ${Math.round(elapsed)} ms (budget ${budget} ms)`);
  const added = events().slice(from).filter((e) => e.type === "REQUEST_REFUSED");
  assert.deepEqual(added.map((e) => e.data.request.resource), ["document:{document}"], "the record landed within the budget");
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, linesBefore, "its side line is still held when the answer is given");
  slow.ms = 0;
  release();
  await g.close(); // waits for the held side line and saves what is still running
  setH2AwaitHook(undefined);
  const lines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(lines.filter((l) => l.refusalId === added[0].data.refusalId).map((l) => l.detailDigest), [added[0].data.connector.detailDigest], "the late side line, once");
  const s = openHistoryStore(history, { inspect: true, witness: false });
  let signed;
  try { signed = rateCountsOf(s.state()).find((a) => a.actorId === "worker")?.total ?? 0; } finally { s.close(); }
  assert.equal(signed + (pendingRateCounts(history).get("worker")?.count ?? 0) + runningRateCount(history, "worker"), counted, `the counts: signed ${signed}, the rest pending, none lost`);
});
