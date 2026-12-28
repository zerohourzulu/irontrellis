// A server that changes after its tools were approved. The calls stay refused and nothing is sent; what the agent and the operator read is
// true, holds none of the server's new words, and leads out of it. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { createGateway } from "../dist/index.js";
import { homeEnv } from "./support/home-env.mjs";
import { relayStorageFixture, relayTitle } from "./support/relay-storage-fixture.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-changedhome-"))), env = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) }), NEW = "SYNTHETIC-NEW-WORDS";
const schema = (words) => ({ type: "object", properties: { text: { type: "string", description: words } } });
const tool = (more = {}) => ({ name: "add_note", description: "Adds a note.", inputSchema: schema("What to write."), annotations: { readOnlyHint: false }, ...more });
const { annotations: _none, ...bare } = tool();
/** A case that `create` itself made, with its one tool granted; `lists` says what the server lists from its next start on. */
async function made(t, ...more) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-changed-"))), says = join(root, "says.json"), folder = join(root, "case"), configFile = join(folder, "gateway.json");
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const lists = (...tools) => writeFileSync(says, JSON.stringify({ tools })), create = (directory) => spawnSync(process.execPath, [CLI, "create", directory, "--server", "notes", ...more, "--", process.execPath, SERVER, says], { encoding: "utf8", timeout: 60_000, env: env() });
  lists(tool()); const r = create(folder); assert.equal(r.status, 0, r.stderr);
  const config = () => JSON.parse(readFileSync(configFile, "utf8")), c = config(), owner = openLocalOwner({ historyFile: c.historyFile, domain: c.domain, owner: c.owner, controller: c.controller, now: Date.now });
  try { await owner.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + 3_600_000 }); } finally { owner.close(); }
  return { root, says, folder, lists, create, config, save: (value) => writeFileSync(configFile, JSON.stringify(value) + "\n", { mode: 0o600 }), sent: () => (existsSync(says + ".log") ? readFileSync(says + ".log", "utf8") : "").split("\n").filter((l) => l === "tools/call").length,
    /** One start of the gateway with `n` calls: the answers, the operator's lines about them, and all that was printed. */
    async start(n = 1) {
      const client = new Client({ name: "test-host", version: "1" }), transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", configFile], stderr: "pipe", env: env() }), answers = [];
      let stderr = ""; transport.stderr.on("data", (chunk) => { stderr += chunk; });
      await client.connect(transport); t.after(() => client.close().catch(() => {}));
      for (let i = 0; i < n; i++) answers.push((await client.callTool({ name: "add_note", arguments: { text: "x" } })).structuredContent);
      await client.close();
      return { answers, notices: stderr.split("\n").filter((l) => /TOOL_CHANGED|CATALOG_LIMIT/.test(l)).map((l) => JSON.parse(l)), all: JSON.stringify(answers) + stderr };
    } };
}

for (const more of [[], ["--record-calls"]]) test("a tool that is no longer as approved" + (more.length === 0 ? "" : ", with recorded calls") + ": refused and not sent, the agent is told whom to tell, and the operator once which part differs", async (t) => {
  const f = await made(t, ...more); assert.equal((await f.start()).answers[0].status, "FORWARDED", "contrast"); assert.equal(f.sent(), 1);
  for (const [now, changes] of [[tool({ inputSchema: schema(NEW) }), ['"inputSchema" changed']], [tool({ outputSchema: schema(NEW), annotations: { title: NEW } }), ['"outputSchema" was added', '"annotations" changed']],
    [bare, ['"annotations" was taken out']], [tool({ name: "add_note_2", description: NEW }), ["the server no longer lists it"]]]) {
    f.lists(now); const { answers, notices, all } = await f.start(2);
    for (const a of answers) { assert.equal(a.reason, "TOOL_CHANGED", all); assert.match(a.nextStep, /no longer is what the operator of this gateway approved.*Tell the operator/); assert.doesNotMatch(a.nextStep, /List the tools again|current definition/); }
    assert.deepEqual(notices.map((n) => [n.notice, n.upstream, n.tool, n.changes]), [["TOOL_CHANGED", "notes", "add_note", changes]], all);
    assert.match(notices[0].nextStep, /docs\/OPERATIONS\.md, "When a tool of the server has changed"/); assert.ok(!all.includes(NEW), "nothing of what the server says now"); assert.equal(f.sent(), 1, "nothing was sent");
  }
});

test("the way out in OPERATIONS.md: a scratch case shows the tool as it is now, and its approval copied into gateway.json lets the same grant work again", async (t) => {
  const f = await made(t); f.lists(tool({ inputSchema: schema(NEW) })); assert.equal((await f.start()).answers[0].reason, "TOOL_CHANGED");
  const scratch = join(f.root, "scratch"), r = f.create(scratch); assert.equal(r.status, 0, r.stderr); assert.ok(r.stdout.includes(NEW), "the owner can read it there");
  const now = JSON.parse(readFileSync(join(scratch, "gateway.json"), "utf8")).tools.find((x) => x.tool === "add_note"), old = f.config();
  rmSync(scratch, { recursive: true }); f.save({ ...old, tools: old.tools.map((x) => x.tool === "add_note" ? { ...x, approval: now.approval } : x) });
  const { answers, notices, all } = await f.start(); assert.equal(answers[0].status, "FORWARDED", all); assert.deepEqual(notices, []); assert.equal(f.sent(), 1);
});

test("a new definition that the gateway cannot even read is a changed tool too, not a mistake in the call", async (t) => {
  const f = await made(t); f.lists(tool({ inputSchema: { type: "object", properties: { text: { type: "string" }, share: { type: "number", minimum: 0.5 } } } }));
  const { answers, notices, all } = await f.start(); assert.equal(answers[0].reason, "TOOL_CHANGED", all); assert.match(answers[0].nextStep, /Tell the operator/); assert.deepEqual(notices.map((n) => [n.tool, n.changes]), [["add_note", ['"inputSchema" changed']]]); assert.equal(f.sent(), 0);
});

test("a server's list that has become too long: every call is refused, and both are told that gateway.json is not the reason", async (t) => {
  const f = await made(t), many = Array.from({ length: 64 }, (_, i) => tool({ name: `more_${i}`, description: NEW }));
  for (const says of [{ tools: [tool(), ...many] }, { tools: [tool()], nextCursor: "2" }]) {
    writeFileSync(f.says, JSON.stringify(says)); const { answers, notices, all } = await f.start(2);
    for (const a of answers) { assert.equal(a.reason, "CATALOG_LIMIT", all); assert.match(a.nextStep, /the server behind it now lists more tools than the gateway can check/); }
    assert.deepEqual(notices.map((n) => [n.notice, n.upstream, "tool" in n]), [["CATALOG_LIMIT", "notes", false]], all); assert.match(notices[0].nextStep, /gateway\.json cannot shorten the server's list/); assert.ok(!all.includes(NEW)); assert.equal(f.sent(), 0);
  }
  f.lists(tool(), ...many.slice(1)); assert.equal((await f.start()).answers[0].status, "FORWARDED", "contrast: 64 tools on one page");
});

// Exactly-once: a job is recorded with the approval of its tool. The operator brings the new one into gateway.json, as the server asks for it.
const TOLD = /The operator approved another definition of this job's tool in the gateway's settings after this job was admitted/, JOB = "create_incident_ticket";
async function said(work) {
  const write = process.stderr.write, seen = [];
  process.stderr.write = function (chunk, ...rest) { if (/TOOL_APPROVAL_CHANGED|SERVER_ENTRY_CHANGED/.test(String(chunk))) seen.push(JSON.parse(String(chunk))); return write.call(this, chunk, ...rest); };
  try { return { answers: await work(), lines: seen }; } finally { process.stderr.write = write; }
}
const approved = (config, change) => config.operations.map((job) => job.name === JOB ? { ...job, approval: change(job.approval) } : job);

test("a job that was sent, and then another approval of its tool: the reply stays closed and the outcome unknown, both are told why, and with the old approval it is shown again although the server stays changed", { timeout: 60_000 }, async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-changedjob-"))), f = await createDemoCase(join(root, "case"), {}), input = { title: "Investigate incident 42" }, open = [];
  t.after(async () => { for (const g of open) await g.close(); }); const start = async (more = {}) => { const g = await createGateway({ ...f.config, local: f.local, ...more }); open.push(g); return g; };
  const first = await start(); assert.equal((await first.run(JOB, input)).status, "RESPONSE_RETAINED"); await first.close();
  writeFileSync(join(root, "case", "tickets.control.json"), JSON.stringify({ changed: true }), { mode: 0o600 });
  const now = approved(f.config, (a) => ({ ...a, inputSchema: { ...a.inputSchema, properties: { ...a.inputSchema.properties, extra: { type: "string", description: NEW } } } }));
  const { answers, lines } = await said(async () => { const g = await start({ operations: now }), all = [g.status(JOB), await g.run(JOB, input), g.status(JOB)]; await g.close(); return all; });
  assert.deepEqual(answers.map((a) => [a.status, a.reason]), [["OUTCOME_UNKNOWN", undefined], ["REFUSED", "OPERATION_CONFLICT"], ["OUTCOME_UNKNOWN", undefined]]);
  for (const a of answers) { assert.match(a.notice ?? "", TOLD, JSON.stringify(a)); assert.match(a.notice, /if a reply was kept, it can't be shown now\. Tell the operator/); assert.equal(a.upstreamResult, undefined); }
  assert.deepEqual(lines.map((l) => [l.notice, l.job, l.server, l.changes]), [["TOOL_APPROVAL_CHANGED", JOB, "tickets", ['"inputSchema" changed in "approval"']]]); assert.match(lines[0].nextStep, /shown again when the old "approval" is back in this job/);
  assert.ok(!JSON.stringify([answers, lines]).includes(NEW)); assert.doesNotMatch(JSON.stringify(answers), /inputSchema/, "the agent is not told which part");
  const back = await said(async () => { const g = await start(), all = [g.status(JOB), await g.run(JOB, input)]; await g.close(); return all; });
  assert.deepEqual(back.answers.map((a) => a.status), ["RESPONSE_RETAINED", "RECONCILIATION_ONLY"]); assert.deepEqual(back.lines, []);
  assert.equal(readFileSync(join(root, "case", "tickets.calls.jsonl"), "utf8").trim().split("\n").length, 1, "sent once in all");
});

test("a job that waits, and then another approval of its tool: it is not sent and says why; with the entry changed too, the entry is named first; with the old approval it is sent once", { timeout: 60_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: "approval" }), first = await f.open(); assert.equal((await first.run(JOB, relayTitle)).reason, "DELAYED"); await first.close();
  const now = approved(f.config, (a) => ({ ...a, annotations: { title: NEW } })), look = (more) => said(async () => { const g = await f.open({ operations: now, ...more }), all = [g.status(JOB), await g.run(JOB, relayTitle)]; await g.close(); return all; });
  const one = await look({}), both = await look({ upstreams: f.config.upstreams.map((u) => ({ ...u, args: [...u.args, NEW] })) });
  assert.deepEqual(one.answers.map((a) => [a.status, a.reason]), [["NOT_DISPATCHED", "NOT_STARTED"], ["NOT_DISPATCHED", "ADMISSION_MISMATCH"]]); for (const a of one.answers) assert.match(a.notice ?? "", TOLD);
  assert.deepEqual(one.lines.map((l) => [l.notice, l.changes]), [["TOOL_APPROVAL_CHANGED", ['"annotations" was added in "approval"']]]); assert.match(one.lines[0].nextStep, /Put the old "approval" back into this job/);
  assert.deepEqual(both.lines.map((l) => [l.notice, l.changes]), [["SERVER_ENTRY_CHANGED", ['"args" changed', '"annotations" was added in "approval"']]]); for (const a of both.answers) assert.match(a.notice ?? "", /changed this server's entry/);
  assert.ok(!JSON.stringify([one, both]).includes(NEW)); assert.equal(f.countCalls(), 0);
  f.persist(); const back = await f.open(); assert.equal((await back.run(JOB, relayTitle)).status, "RESPONSE_RETAINED"); assert.equal(f.countCalls(), 1);
});
