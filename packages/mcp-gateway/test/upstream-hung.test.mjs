// A tool server that stops answering. The gateway asks for its tool list before each call; without an answer in time nothing is sent, the answer
// names the server's side as the cause, one line tells the operator which server it is, and that program is ended, so that the next call starts it
// afresh. It is left alone while a call that was written to it has no answer: it may still be at work on that one. Such a call keeps its unknown
// outcome and is never sent again. Then the neighbours: a permit of the owner, live anchoring, and a report of the server that is not recorded.
// Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { connectUpstream } from "../dist/upstream.js";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { reconcileFencedAdmission } from "../dist/operations.js";
import { UPSTREAM_RATE } from "./support/seams-live.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { relayStorageFixture, relayTitle } from "./support/relay-storage-fixture.mjs";
import { tracked } from "./support/tmp.mjs";

const PROGRAM = fileURLToPath(new URL("./support/hanging-upstream.mjs", import.meta.url)), CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const JOB = "create_incident_ticket", OTHER = "create_second_ticket", ARGS = { title: "made once" };
const later = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The operator's lines of this process while a row runs. */
function operatorLines(t) {
  const lines = [], write = process.stderr.write;
  process.stderr.write = function (chunk, ...rest) { for (const line of String(chunk).split("\n")) if (line.startsWith('{"notice"')) lines.push(JSON.parse(line)); return write.call(this, chunk, ...rest); };
  t.after(() => { process.stderr.write = write; });
  return (notice) => lines.filter((l) => l.notice === notice);
}
function hanging(directory, upstreams) {
  const starts = join(directory, "starts"), controlFile = join(directory, "hang.json");
  return {
    upstreams: upstreams.map((u) => (u.id === "tickets" ? { ...u, args: [PROGRAM, starts, controlFile, ...u.args] } : u)),
    control: (value) => writeFileSync(controlFile, JSON.stringify(value)),
    starts: () => (existsSync(starts) ? readFileSync(starts, "utf8").trim().split("\n").map(Number) : []),
  };
}
async function fixture(t, options = {}, timeoutMs = 1_000) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upstream-hung-"))), f = await setup(join(root, "case"), options), gateways = [], dir = join(root, "case");
  t.after(async () => { for (const g of gateways) await g.close(); f.owner.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const server = hanging(root, f.config.upstreams);
  // A second job at the same server, for the rows where one job waits for the other.
  const operations = f.config.operations?.flatMap((job) => (job.name === JOB ? [job, { ...job, name: OTHER, businessKey: "incident:43:ticket" }] : [job]));
  const config = { ...f.config, timeoutMs, upstreams: server.upstreams, ...(operations === undefined ? {} : { operations }) };
  writeFileSync(f.configFile, JSON.stringify(config) + "\n", { mode: 0o600 });
  return {
    ...f, config, dir, server, lines: operatorLines(t),
    calls: () => (existsSync(join(dir, "tickets.calls.jsonl")) ? readFileSync(join(dir, "tickets.calls.jsonl"), "utf8").trim().split("\n").length : 0),
    files: (end) => (config.storage === undefined ? [] : readdirSync(config.storage).filter((name) => name.endsWith(end))),
    admissions: () => openHistoryStore(f.local.historyFile).state().intentAdmissions.size,
    async open(more = {}) { const g = await createGateway({ ...config, local: f.local, ...more }); gateways.push(g); return g; },
  };
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const PATHS = [["an exactly-once job", {}, "RESPONSE_RETAINED"], ["a recorded per-call call", { mode: "per-call", recordCalls: true }, "FORWARDED"], ["a per-call call that is not recorded", { mode: "per-call" }, "FORWARDED"]];

for (const [label, options, sent] of PATHS) test(`${label}: a server that hangs is named, nothing is sent to it, and the next call starts it afresh`, { timeout: 60_000 }, async (t) => {
  const f = await fixture(t, options), g = await f.open();
  f.server.control({ list: [1] });
  const answer = await g.run(JOB, ARGS), text = JSON.stringify(answer);
  assert.deepEqual([answer.status, answer.reason, answer.outcome, answer.mayHaveCommitted], ["REFUSED", "UPSTREAM_UNAVAILABLE", "Nothing was dispatched.", false], text);
  assert.deepEqual([f.calls(), f.files(".attempt.json").length, f.admissions()], [0, 0, 0], text);
  const told = f.lines("UPSTREAM_NOT_ANSWERING");
  assert.deepEqual(told.map((l) => [l.upstream, l.cause]), [["tickets", "REQUEST_TIMEOUT"]]); assert.match(told[0].detail, /within 1000 ms.*starts it again at the next call/);
  assert.ok(!JSON.stringify(told).includes(f.dir), "no path is printed");
  const next = await g.run(JOB, ARGS);
  assert.equal(next.status, sent, JSON.stringify(next));
  const [first, second, ...more] = f.server.starts();
  assert.deepEqual([f.calls(), alive(first), alive(second), more], [1, false, true, []]);
});

for (const [label, options, sent] of PATHS) for (const order of ["apart", "together"]) test(`${label}: a server that is busy with a call past its time is not ended by the next question for its list; that call's work is finished, and it is not sent again (the call and its cancellation reach it ${order})`, { timeout: 120_000 }, async (t) => {
  const f = await fixture(t, options, 4_000), g = await f.open(), second = f.config.operations === undefined ? JOB : OTHER; // time enough for a loaded machine
  f.server.control({ call: 10_000, order });
  const slow = await g.run(JOB, ARGS);
  assert.equal(slow.status, "OUTCOME_UNKNOWN", JSON.stringify(slow)); assert.equal(f.calls(), 0, "the server is still at work");
  const other = await g.run(second, { title: "the second" }), text = JSON.stringify(other);
  assert.deepEqual([other.status, other.reason, other.outcome], ["REFUSED", "UPSTREAM_UNAVAILABLE", "Nothing was dispatched."], text);
  assert.match(f.lines("UPSTREAM_NOT_ANSWERING")[0].detail, /may still be at work there, so the gateway has not ended it/);
  for (let i = 0; i < 400 && f.calls() === 0; i++) await later(50);
  assert.deepEqual([f.calls(), f.server.starts().length], [1, 1], "the work of the first call was finished by the same program");
  if (second === OTHER) { const repeat = await g.run(JOB, ARGS); assert.equal(repeat.status, "OUTCOME_UNKNOWN", JSON.stringify(repeat)); assert.equal(f.calls(), 1, "sent once"); }
  const after = await g.run(second, { title: "the second" });
  assert.equal(after.status, sent, JSON.stringify(after)); assert.deepEqual([f.calls(), f.server.starts().length], [2, 1]);
  // The server hangs from here on. Read apart, the late call was answered, so nothing can be at work there: it is ended and started afresh. Read
  // together, the call never gets an answer (the SDK gives none to a cancelled request), so the gateway can't know that it is over: left alone.
  f.server.control({ list: [1] });
  if (second === JOB) {
    assert.equal((await g.run(JOB, ARGS)).reason, "UPSTREAM_UNAVAILABLE"); const last = await g.run(JOB, ARGS), [pid] = f.server.starts();
    if (order === "apart") { assert.equal(last.status, sent, JSON.stringify(last)); assert.deepEqual([f.calls(), f.server.starts().length], [3, 2]); }
    else { assert.deepEqual([last.status, last.reason], ["REFUSED", "UPSTREAM_UNAVAILABLE"]); assert.deepEqual([f.calls(), f.server.starts().length, alive(pid)], [2, 1, true]); }
  }
});

for (const [label, options] of PATHS) test(`${label}: a call that ends while the next question for the list waits, and that question is late: the server was busy and is not ended`, { timeout: 60_000 }, async (t) => {
  const f = await fixture(t, options), g = await f.open(), second = f.config.operations === undefined ? JOB : OTHER;
  f.server.control({ call: 1_500 });
  assert.equal((await g.run(JOB, ARGS)).status, "OUTCOME_UNKNOWN");
  f.server.control({ late: 3_000 }); // asked at 1.0 s, the call ends at 1.5 s, given up at 2.0 s
  assert.equal((await g.run(second, { title: "the second" })).reason, "UPSTREAM_UNAVAILABLE");
  assert.deepEqual(f.lines("UPSTREAM_NOT_ANSWERING").map((l) => /may still be at work there, so the gateway has not ended it/.test(l.detail)), [true]);
  const [pid, ...more] = f.server.starts(); assert.deepEqual([f.calls(), alive(pid), more], [1, true, []]);
});

for (const [protocol, swallow] of [["legacy", "none"], ["legacy", "error"], ["2026-07-28", "none"], ["2026-07-28", "error"]]) test(`protocol ${protocol}: a call given up by the gateway that then gets ${swallow === "none" ? "no answer" : "an error"} may go on there: when the server hangs later it is not ended, and the operator is told, at most once a minute`, { timeout: 60_000 }, async (t) => {
  const f = await fixture(t, { mode: "per-call" }), [upstream] = f.server.upstreams.filter((u) => u.id === "tickets"), { approval } = f.config.tools.find((x) => x.name === JOB);
  const c = await connectUpstream({ ...upstream, protocol }, 1_000); t.after(() => c.close());
  f.server.control({ swallow }); await c.verify(approval);
  await assert.rejects(c.call(approval, ARGS), (e) => e.code === "REQUEST_TIMEOUT"); assert.equal(c.callFailure(), "UPSTREAM_TIMEOUT"); await later(300);
  f.server.control({ list: [1] });
  const refused = () => assert.rejects(c.verify(approval), (e) => e.code === "UPSTREAM_UNAVAILABLE"), told = () => f.lines("UPSTREAM_NOT_ANSWERING"), [pid] = f.server.starts();
  await refused(); await refused();
  assert.deepEqual(told().map((l) => [l.pid, /may still be at work there, so the gateway has not ended it/.test(l.detail), /does not restart this server by itself.*end the program with this pid/.test(l.nextStep)]), [[pid, true, true]]);
  const real = performance.now; performance.now = () => real.call(performance) + 61_000; // a minute later the operator is told again
  try { await refused(); } finally { performance.now = real; }
  assert.equal(told().length, 2);
  assert.deepEqual([f.server.starts().length, alive(pid), c.closed()], [1, true, false]);
});

test("a starter that ends while the question for the list waits, and the server it started lives on: the line for the operator gives no pid, because another program can have that number by now", { timeout: 60_000 }, async (t) => {
  const f = await fixture(t, { mode: "per-call" }), [upstream] = f.server.upstreams.filter((u) => u.id === "tickets"), { approval } = f.config.tools.find((x) => x.name === JOB);
  const starter = "require('node:child_process').spawn(process.execPath, process.argv.slice(1), { stdio: 'inherit' }); setTimeout(() => {}, 60000)"; // as npx does
  const c = await connectUpstream({ ...upstream, args: ["-e", starter, "--", ...upstream.args] }, 4_000); t.after(() => c.close());
  const [server] = f.server.starts(), { pid } = c.client.transport; t.after(() => { if (alive(server)) process.kill(server, "SIGKILL"); });
  f.server.control({ swallow: "none" }); await c.verify(approval);
  await assert.rejects(c.call(approval, ARGS), (e) => e.code === "REQUEST_TIMEOUT");
  f.server.control({ list: [1] }); const refused = assert.rejects(c.verify(approval), (e) => e.code === "UPSTREAM_UNAVAILABLE");
  await later(500); assert.notEqual(pid, server); process.kill(pid, "SIGKILL"); await refused;
  assert.deepEqual([alive(server), c.closed()], [true, true]);
  const told = f.lines("UPSTREAM_NOT_ANSWERING");
  assert.deepEqual(told.map((l) => [l.cause, "pid" in l, /then end the program that this upstream's command started; the next call/.test(l.nextStep)]), [["REQUEST_TIMEOUT", false, true]], JSON.stringify(told));
});

test("an exactly-once job whose call was sent keeps its unknown outcome when the hung server is started afresh for another job", { timeout: 60_000 }, async (t) => {
  const f = await fixture(t), g = await f.open();
  writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify({ crash: true }), { mode: 0o600 });
  assert.equal((await g.run(JOB, ARGS)).status, "OUTCOME_UNKNOWN"); assert.equal(f.calls(), 1);
  writeFileSync(join(f.dir, "tickets.control.json"), "{}", { mode: 0o600 });
  f.server.control({ list: [2] });
  assert.equal((await g.run(OTHER, ARGS)).reason, "UPSTREAM_UNAVAILABLE");
  const other = await g.run(OTHER, ARGS); assert.equal(other.status, "RESPONSE_RETAINED", JSON.stringify(other)); assert.deepEqual([f.calls(), f.server.starts().length], [2, 3]);
  const repeat = await g.run(JOB, ARGS); assert.equal(repeat.status, "OUTCOME_UNKNOWN", JSON.stringify(repeat));
  assert.equal(g.status(JOB).status, "OUTCOME_UNKNOWN"); assert.equal(f.calls(), 2, "the first job was sent once");
});

test("1,025 calls without an answer on one connection: one line says so, and the server is not ended when it hangs, also when all but the first call are answered", { timeout: 60_000 }, async (t) => {
  // Answers no call until the last one is there, then every call but the first; after that it hangs at the question for its tool list.
  const program = `const ids = [], say = (id, result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\\n");
    require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => { const m = JSON.parse(line);
      if (m.method === "initialize") say(m.id, { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "silent", version: String(process.pid) } });
      if (m.method === "tools/call" && ids.push(m.id) === 1025) for (const id of ids.slice(1)) say(id, { content: [] }); });`;
  const lines = operatorLines(t), c = await connectUpstream({ id: "silent", command: process.execPath, args: ["-e", program] }, 1_000, { maxFrames: 10_000 });
  t.after(() => c.close());
  const call = () => c.client.request({ method: "tools/call", params: { name: "x", arguments: {} } }, { timeout: 20_000 }), first = call().catch(() => {});
  const others = Array.from({ length: 1_023 }, call); await later(200);
  assert.equal(lines("UPSTREAM_CALLS_UNANSWERED").length, 0, "1,024 are followed one by one");
  await Promise.all([...others, call()]);
  assert.deepEqual(lines("UPSTREAM_CALLS_UNANSWERED").map((l) => l.upstream), ["silent"]);
  await assert.rejects(c.verify({}), (e) => e.code === "UPSTREAM_UNAVAILABLE");
  assert.match(lines("UPSTREAM_NOT_ANSWERING")[0].detail, /may still be at work there, so the gateway has not ended it/);
  assert.equal(alive(Number(c.client.getServerVersion().version)), true); assert.equal(c.closed(), false);
  await c.close(); await first;
});

for (const [maxFrames, reason] of [[4, "UPSTREAM_RATE_LIMIT"], [5, undefined]]) test(`the frames of the server that was ended still count for the new one: with ${maxFrames} slots the call after the new start is ${reason === undefined ? "sent" : "refused"}`, { timeout: 60_000 }, async (t) => {
  Object.assign(UPSTREAM_RATE, { maxFrames, windowMs: 60_000, frameClock: () => 1_000_000 });
  t.after(() => { for (const k of Object.keys(UPSTREAM_RATE)) delete UPSTREAM_RATE[k]; });
  const f = await fixture(t, { mode: "per-call", recordCalls: true }), g = await f.open();
  f.server.control({ list: [1] }); // initialize and tools/list, for each start; then the call
  assert.equal((await g.run(JOB, ARGS)).reason, "UPSTREAM_UNAVAILABLE");
  const answer = await g.run(JOB, ARGS);
  assert.deepEqual([answer.reason, f.calls(), f.server.starts().length], [reason, reason === undefined ? 1 : 0, 2], JSON.stringify(answer));
});

for (const [how, down, up, reason] of [
  ["is down", (f) => f.server.control({ down: true }), (f) => f.server.control({}), "UPSTREAM_UNAVAILABLE"],
  ["hangs", (f) => f.server.control({ list: [2] }), () => {}, "UPSTREAM_UNAVAILABLE"],
  ["lists the tool with another definition", (f) => writeFileSync(join(f.dir, "tickets.control.json"), '{"changed":true}'), (f) => writeFileSync(join(f.dir, "tickets.control.json"), "{}"), "TOOL_CHANGED"],
]) test(`the owner's permit for one more send, and the server ${how}: the answer names that, keeps the outcome unknown, and the permit stays for the next run`, { timeout: 60_000 }, async (t) => {
  const f = await fixture(t), first = await f.open();
  writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify({ crash: true }), { mode: 0o600 });
  assert.equal((await first.run(JOB, ARGS)).status, "OUTCOME_UNKNOWN"); await first.close();
  writeFileSync(join(f.dir, "tickets.control.json"), "{}", { mode: 0o600 });
  const [attempt] = f.files(".attempt.json"); rmSync(join(f.config.storage, attempt)); // the folder lost it
  const operationId = [...openHistoryStore(f.local.historyFile).state().intentAdmissions.keys()][0];
  assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId, allowPossibleSecondSend: true })).status, "RECOVERY_PERMIT_ISSUED");
  down(f);
  const g = await f.open(), answer = await g.run(JOB, ARGS), text = JSON.stringify(answer);
  t.diagnostic(text);
  assert.deepEqual([answer.status, answer.reason, answer.mayHaveCommitted, answer.externalOutcome], ["OUTCOME_UNKNOWN", reason, true, "NOT_PROVEN"], text);
  assert.match(answer.notice, /did not use the owner's permit/); assert.equal(answer.dispatchPerformed, undefined);
  assert.deepEqual([f.calls(), f.files(".attempt.json").length, f.files(".recovery-permit.json").length], [1, 0, 1], text);
  up(f);
  if (how.startsWith("lists")) { await g.close(); }
  const h = how.startsWith("lists") ? await f.open() : g, sent = await h.run(JOB, ARGS);
  assert.equal(sent.status, "RESPONSE_RETAINED", JSON.stringify(sent)); assert.deepEqual([f.calls(), f.files(".recovery-permit.json").length], [2, 0]);
});

for (const [how, control] of [["cannot be started", { down: true }], ["hangs", { list: [2] }]]) test(`with live anchoring, a job that waited, and a server that ${how} when its turn has come: the server is the reason, not the access; nothing is sent, and a later run sends the job once`, { timeout: 60_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: "hung" }), server = hanging(f.directory, f.config.upstreams), lines = operatorLines(t), over = { upstreams: server.upstreams, timeoutMs: 1_000 };
  const before = await f.open(over); assert.equal((await before.run(JOB, relayTitle)).reason, "DELAYED"); await before.close();
  server.control(control); f.persist();
  const g = await f.open(over), answer = await g.run(JOB, relayTitle), text = JSON.stringify(answer);
  t.diagnostic(text);
  assert.deepEqual([answer.reason, answer.dispatchPerformed], ["UPSTREAM_UNAVAILABLE", false], text); assert.notEqual(answer.status, "RESPONSE_RETAINED");
  assert.deepEqual([f.countCalls(), existsSync(f.paths().attempt)], [0, false]);
  assert.equal(lines(control.down ? "UPSTREAM_NOT_CONNECTED" : "UPSTREAM_NOT_ANSWERING").length, 1); assert.equal(lines("ACCESS_NOT_CURRENT").length, 0);
  server.control({});
  const sent = await g.run(JOB, relayTitle); assert.equal(sent.status, "RESPONSE_RETAINED", JSON.stringify(sent)); assert.equal(f.countCalls(), 1);
});

const LONG = Array.from({ length: 65 }, (_, i) => `tool_${i}`), TWICE = ["create_ticket", "create_ticket"];
for (const [reason, tools] of [["CATALOG_LIMIT", LONG], ["CATALOG_CONFLICT", TWICE]]) test(`with live anchoring, a job that waits for its report: a list of the server that is refused (${reason}) is the reason, not the access; the operator reads it once, also after a restart of the server`, { timeout: 60_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: "list" }), server = hanging(f.directory, f.config.upstreams), lines = operatorLines(t);
  const first = await f.open({ upstreams: server.upstreams, timeoutMs: 1_000 }); assert.equal((await first.run(JOB, relayTitle)).reason, "DELAYED", "admitted, and not sent"); await first.close();
  server.control({ tools });
  const g = await f.open({ upstreams: server.upstreams, timeoutMs: 1_000 }), refused = async (why) => { const a = await g.run(JOB, relayTitle), text = JSON.stringify(a); assert.deepEqual([a.status, a.reason, a.dispatchPerformed], ["NOT_DISPATCHED", why, false], text); };
  await refused(reason);
  server.control({ list: [2] }); await refused("UPSTREAM_UNAVAILABLE");
  server.control({ tools }); await refused(reason); assert.equal(server.starts().length, 3, "contrast: the server that hung was started afresh");
  assert.deepEqual(lines(reason).map((l) => l.upstream), ["tickets"]); assert.equal(lines("UPSTREAM_NOT_ANSWERING").length, 1); assert.equal(lines("ACCESS_NOT_CURRENT").length, 0); assert.equal(f.countCalls(), 0);
  server.control({}); f.persist(); const sent = await g.run(JOB, relayTitle); assert.equal(sent.status, "RESPONSE_RETAINED", JSON.stringify(sent)); assert.equal(f.countCalls(), 1);
});

const REPORT = { report: { irontrellis: { effect: { metric: "tickets", unit: "ticket", amount: "1" } } } };
for (const [label, options, list, field] of [["an exactly-once job", {}, "operations", "operationId"], ["a recorded per-call call", { mode: "per-call", recordCalls: true }, "tools", "operationId"]])
  for (const [how, more] of [["the connector can't sign it", {}], ["the outcome itself is not recorded either", { outcome: true }], ["control: it is recorded", { fine: true }]])
    test(`${label}: a measurement that the server reported, and ${how}: ${more.fine ? "no line" : "one line for the operator names the job"}`, { timeout: 60_000 }, async (t) => {
      const f = await fixture(t, options), fail = () => { throw Object.assign(new Error("no signature"), { code: "KEY_UNAVAILABLE" }); };
      writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify(REPORT), { mode: 0o600 });
      const g = await f.open({ [list]: f.config[list].map((x) => ({ ...x, records: ["effect"] })),
        local: { ...f.local, signHash: async (...args) => (more.outcome && f.calls() > 0 ? fail() : f.local.signHash(...args)) },
        connectorSigner: { session: f.connectorSigner.session, signHash: async (...args) => (more.fine ? f.connectorSigner.signHash(...args) : fail()) } });
      const answer = await g.run(JOB, ARGS), told = f.lines("UPSTREAM_REPORT_NOT_RECORDED"), text = JSON.stringify([answer, told]);
      t.diagnostic(text); assert.equal(f.calls(), 1);
      if (more.fine) { assert.equal(answer.effect.recorded, true, text); assert.equal(told.length, 0, text); return; }
      assert.notEqual(answer.effect?.recorded, true, text);
      assert.deepEqual(told.map((l) => [l.job, l[field] === answer.operationId, l.reports.map((r) => r.kind)]), [[JOB, true, ["effect"]]], text);
    });

test("a running gateway whose host lease is no longer its own refuses a call as HOST_NOT_OWNED, with one line in the operator's record, and serves nothing", { timeout: 60_000 }, async (t) => {
  const f = await fixture(t), home = tracked(mkdtempSync(join(tmpdir(), "it-hung-home-"))), client = new Client({ name: "test-host", version: "1" });
  const transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "ignore", env: { ...getDefaultEnvironment(), ...homeEnv(home) } });
  await client.connect(transport); t.after(() => client.close().catch(() => {}));
  const lease = readdirSync(f.config.storage).filter((name) => /host/.test(name)); assert.equal(lease.length, 1, String(lease));
  const file = join(f.config.storage, lease[0]), kept = readFileSync(file, "utf8");
  writeFileSync(file, JSON.stringify({ ...JSON.parse(kept), nonce: "00000000-0000-4000-8000-000000000000" }), { mode: 0o600 });
  const answer = (await client.callTool({ name: JOB, arguments: ARGS })).structuredContent;
  writeFileSync(file, kept, { mode: 0o600 });
  assert.deepEqual([answer.status, answer.reason, answer.outcome], ["REFUSED", "HOST_NOT_OWNED", "Nothing was dispatched."], JSON.stringify(answer));
  assert.match(answer.nextStep, /another process holds its record directory/); assert.deepEqual([f.calls(), f.server.starts()], [0, []]);
  const records = readdirSync(home, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => readFileSync(join(e.parentPath, e.name), "utf8")).join("\n");
  assert.equal(records.split("\n").filter((line) => line.includes('"HOST_NOT_OWNED"')).length, process.platform === "win32" ? 0 : 1, records);
});
