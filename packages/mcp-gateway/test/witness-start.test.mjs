// The gateway's start on a history whose witness is asked before every read (requireOnOpen, the default of irontrellis init
// --witness). A start used to read the history for its settings without asking; that passed only on an answer sealed with the
// owner key, and the first run replaced it, so every later start was refused although the witness answered. The program itself
// is started here, as an AI client starts it. The witness is the core's in-test fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { setWitnessClockForTests } from "../../core/test/support/seams-live.mjs";
import { createGateway } from "../dist/gateway.js";
import { loadWitnessedGatewayConfig } from "../dist/config.js";
import { discoverTools, planCase, writeCase } from "../dist/create-case.js";
import { liveAttempt } from "../dist/dispatch-files.js";
import { reconcileFencedAdmission } from "../dist/operations.js";
import { renewCase } from "../dist/renew-case.js";
import { createAmbiguousStop } from "../dist/stopping-files.js";
import { setup } from "./fixtures.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { relayStorageFixture, relayTitle } from "./support/relay-storage-fixture.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), NOTES_SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** A case whose history needs this witness's answer before it is read; `cacheMs` as given, or the default (a minute). */
async function witnessed(t, name, { mode = "per-call", cacheMs, url, delivery = "sync" } = {}) {
  const witness = await startFakeWitness({ name }), root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-gateway-start-"))));
  t.after(async () => { await witness.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"), { mode }), history = f.local.historyFile, side = history + ".witness.json";
  await f.owner.addWitness({ url: await url?.(witness) ?? witness.url, verifierKey: witness.verifierKey }, { mode: delivery, requireOnOpen: true, ...(cacheMs === undefined ? {} : { cacheMs }) });
  const env = { ...getDefaultEnvironment(), ...homeEnv(root) };
  return { ...f, witness, history, side, env,
    asked: () => witness.state.requests.filter((r) => r.startsWith("GET /v1/histories/")).length,
    tickets: () => readdirSync(f.directory).filter((file) => /^ticket-\d+\.json$/.test(file)).length,
    /** The files an owner's copy of the case holds, put back later as they were. */
    copy: (paths = [history, history + ".head", side]) => { const kept = paths.map((path) => [path, readFileSync(path)]); return () => { for (const [path, bytes] of kept) writeFileSync(path, bytes, { mode: 0o600 }); }; } };
}
async function connected(f) {
  const client = new Client({ name: "test-host", version: "1" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", f.configFile], stderr: "ignore", env: f.env }));
  return client;
}
/** Start, one call, close: what an AI client does each time it is opened. */
async function session(f, name, args) {
  const client = await connected(f);
  try { return await client.callTool({ name, arguments: args }); } finally { await client.close(); }
}
const ticket = async (f, title) => { const before = f.tickets(), r = await session(f, "create_incident_ticket", { title }); assert.notEqual(r.isError, true, JSON.stringify(r)); assert.equal(f.tickets(), before + 1); };
const read = async (f) => { const r = await session(f, "read_incident", { document: "incident" }); assert.notEqual(r.isError, true, JSON.stringify(r)); };
/** A start that is refused: exit 2, nothing on stdout, one refusal line. */
async function refused(f) {
  const child = spawn(process.execPath, [CLI, "--config", f.configFile], { stdio: ["pipe", "pipe", "pipe"], env: f.env });
  let out = "", err = "";
  child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { err += c; }); child.stdin.on("error", () => {}); child.stdin.end();
  assert.equal(await new Promise((done) => child.on("close", done)), 2, err);
  assert.equal(out, "");
  const line = JSON.parse(err.trim().split("\n").pop());
  assert.equal(line.status, "REFUSED", err);
  return line;
}
const LOADER = /load(Witnessed)?GatewayConfig/;
/** A slow machine: ten minutes pass (for the witness clocks only) when the code `where` next looks at the time, so the answer it finds is too old. */
function timePasses(t, where) {
  let ahead = 0;
  const passed = () => {
    if (ahead > 0) return ahead;
    const limit = Error.stackTraceLimit; Error.stackTraceLimit = 80;
    const stack = new Error().stack; Error.stackTraceLimit = limit;
    if (where.test(stack)) ahead = 600_000;
    return ahead;
  };
  t.after(() => setWitnessClockForTests(undefined));
  setWitnessClockForTests({ mono: () => performance.now() + passed(), wall: () => Date.now() + passed() });
  return () => ahead > 0;
}
/** Somebody who only uses the gateway can do this step: no owner command in it. */
const stepWithoutOwnerKey = (line) => { assert.match(line.nextStep, /start the gateway again/); assert.doesNotMatch(line.nextStep, /witness sync/); };

for (const mode of ["per-call", "exactly-once"]) test(`${mode}: a start right after the first one serves calls, and asks the witness once`, { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-" + mode, { mode });
  await read(f);
  assert.equal(Object.values(JSON.parse(readFileSync(f.side, "utf8")).witnesses)[0].latest.seal, undefined, "guard: the first run left an answer without the owner's seal");
  const before = f.asked();
  await ticket(f, "second start");
  assert.equal(f.asked() - before, 1, "one question to the witness for the whole start");
});

test("three starts, each after a wait longer than cacheMs, serve calls", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-waits", { cacheMs: 300 });
  for (const title of ["one", "two", "three"]) { await sleep(600); await ticket(f, title); }
});

test("two starts at once serve calls", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-twice");
  await read(f);
  const both = await Promise.all([connected(f), connected(f)]);
  t.after(() => Promise.allSettled(both.map((client) => client.close())));
  // One call after the other: two copies of the demo upstream that write at the same moment can choose the same ticket number.
  for (const client of both) { const r = await client.callTool({ name: "create_incident_ticket", arguments: { title: "at once" } }); assert.notEqual(r.isError, true, JSON.stringify(r)); }
  assert.equal(f.tickets(), 2);
});

for (const [when, where] of [["before the gateway asks", /gatewaySharedCoreForStore/], ["after the gateway asked, before its first look into the history", /withValidationBoundary/]]) test(`a slow start, the answer runs out ${when}: the witness is asked again and the gateway starts`, { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-slow");
  f.owner.close();
  const passed = timePasses(t, where), before = f.asked(), loaded = await loadWitnessedGatewayConfig(f.configFile);
  assert.equal(passed(), false, "guard: not yet");
  const gateway = await createGateway(loaded.options);
  await gateway.close();
  assert.equal(passed(), true, "guard: the time passed at that place");
  assert.equal(f.asked() - before, 1, "one more question, not more");
});

test("a copy older than the witness's head is ROLLBACK_DETECTED at the start, and WITNESS_UNAVAILABLE while the witness is gone", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-older", { cacheMs: 300 }), older = f.copy();
  await f.owner.revoke("write");
  f.owner.close();
  older();
  await sleep(600);
  assert.equal((await refused(f)).code, "ROLLBACK_DETECTED");
  older();
  f.witness.down = true;
  const line = await refused(f);
  assert.deepEqual([line.code, line.errorReason], ["WITNESS_UNAVAILABLE", "UNREACHABLE"]);
  assert.equal(f.tickets(), 0);
  // The file beside the history still names the newer head: that is said first, as before, also without the witness.
  f.witness.down = false;
  const g = await witnessed(t, "start-older-side", { cacheMs: 300 }), history = g.copy([g.history, g.history + ".head"]);
  await g.owner.revoke("write");
  g.owner.close();
  history();
  g.witness.down = true;
  await sleep(600);
  assert.equal((await refused(g)).code, "ROLLBACK_DETECTED");
});

test("the witness is gone, or its answer does not verify: the start is refused with a step that needs no owner key, and the next start after its return serves calls", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-gone", { cacheMs: 300 });
  await sleep(600);
  f.witness.down = true;
  const gone = await refused(f);
  assert.deepEqual([gone.code, gone.errorReason], ["WITNESS_UNAVAILABLE", "UNREACHABLE"]);
  stepWithoutOwnerKey(gone);
  f.witness.down = false;
  f.witness.state.latestNote = "strip";
  const unproven = await refused(f);
  assert.deepEqual([unproven.code, unproven.errorReason], ["WITNESS_UNAVAILABLE", "INVALID_ANSWER"]);
  stepWithoutOwnerKey(unproven);
  f.witness.state.latestNote = undefined;
  await ticket(f, "back");
});

test("a head the witness refused is remembered: the start is refused as before", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-head-refused", { cacheMs: 300 });
  f.witness.state.rejectHeads = "HEAD_REFUSED_BY_TEST";
  await assert.rejects(f.owner.createAgent({ id: "other" }), (e) => e.code === "COMMITTED_WITH_FINDING" && e.detail.finding.cause === "WITNESS_REJECTED");
  f.owner.close();
  f.witness.state.rejectHeads = undefined;
  assert.notEqual(Object.values(JSON.parse(readFileSync(f.side, "utf8")).witnesses)[0].headRefused, undefined, "guard: the refusal is remembered");
  await sleep(600);
  assert.deepEqual([(await refused(f)).code, f.tickets()], ["WITNESS_UNAVAILABLE", 0]);
});

test("an owner key change that the witness holds and the history does not yet: the start is refused as before, and completes nothing", { timeout: 120_000 }, async (t) => {
  // Between the owner and the witness: the answer to the key change is lost, and everything after it, until `cut` is false again.
  let cut, lost = false;
  const between = async (witness) => {
    const server = createServer((req, res) => {
      if (lost) { req.socket.destroy(); return; }
      const keyChange = cut && req.method === "POST" && req.url.includes("/key-events");
      const on = httpRequest(witness.url + req.url, { method: req.method, headers: req.headers }, (answer) => {
        if (keyChange) { lost = true; answer.resume(); req.socket.destroy(); return; }
        res.writeHead(answer.statusCode, answer.headers); answer.pipe(res);
      });
      on.on("error", () => req.socket.destroy()); req.pipe(on);
    });
    await new Promise((done) => server.listen(0, "127.0.0.1", done));
    t.after(() => new Promise((done) => { server.close(done); server.closeAllConnections(); }));
    return "http://127.0.0.1:" + server.address().port;
  };
  const f = await witnessed(t, "start-key-change", { cacheMs: 300, url: between }), head = () => { const s = openHistoryStore(f.history, { inspect: true, witness: false }); try { return s.state().head; } finally { s.close(); } }, before = head();
  cut = true;
  await assert.rejects(f.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_OUTCOME_UNKNOWN");
  f.owner.close();
  cut = false; lost = false;
  assert.equal(existsSync(f.history + ".rotation.pending.json"), true, "guard: the prepared change is there");
  assert.equal(f.witness.latest(f.config.historyId).position, before.position + 1, "guard: the witness holds it");
  await sleep(600);
  assert.equal((await refused(f)).code, "WITNESS_UNAVAILABLE");
  assert.deepEqual(head(), before);
  assert.equal(existsSync(f.history + ".rotation.pending.json"), true);
});

// The same loader in the owner's commands. There the answer of the command's own writes covers it, unless the command is slow.
test("create in a history with a required witness, slowly: the case is made", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-create"), says = join(f.directory, "says.json");
  f.owner.close();
  writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
  const plan = planCase({ directory: join(f.directory, "second"), history: f.history, agent: "second", server: "notes", command: process.execPath, args: [NOTES_SERVER, says], lastsMs: 3_600_000 }), found = await discoverTools(plan);
  timePasses(t, LOADER);
  const made = await writeCase(plan, found);
  assert.equal(existsSync(made.configFile), true);
});

/** The command, in its own process, where nothing was asked before; not spawnSync, since the witness answers from this one. */
async function command(f, ...args) {
  const child = spawn(process.execPath, [CLI, ...args], { stdio: ["ignore", "pipe", "pipe"], env: f.env });
  let out = "";
  child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { out += c; });
  return { status: await new Promise((done) => child.on("close", done)), out };
}
for (const [cached, wait, delivery, cacheMs] of [["has run out", 1_300, "sync", 300], ["has run out, statements delivered later", 1_300, "async", 300], ["was not sealed by the owner", 0, "async"]]) test(`the commands create --history and renew, when the last answer ${cached}: both ask, then write`, { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-owner", { delivery, ...(cacheMs === undefined ? {} : { cacheMs }) }), says = join(f.directory, "says.json");
  f.owner.close();
  writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
  const unsealed = async () => { if (cacheMs === undefined) await read(f); else await sleep(wait); };
  for (const [name, options] of [["second", []], ["third", ["--record-calls"]]]) {
    await unsealed();
    const made = await command(f, "create", join(f.directory, name), "--server", "notes", "--history", f.history, "--agent", name, ...options, "--", process.execPath, NOTES_SERVER, says);
    assert.equal(made.status, 0, made.out);
  }
  await unsealed();
  const renewed = await command(f, "renew", "--config", f.configFile, "--fence");
  assert.equal(renewed.status, 0, renewed.out);
});

test("renew, slowly: the renewed case is reported, not refused after the change", { timeout: 120_000 }, async (t) => {
  const f = await witnessed(t, "start-renew");
  f.owner.close();
  timePasses(t, LOADER);
  const renewed = await renewCase({ configFile: f.configFile, fence: true });
  assert.equal(renewed.fenced, true);
  assert.equal(JSON.parse(readFileSync(f.configFile, "utf8")).session, renewed.sessions[0].to);
});

test("reconcile-fenced of a stopped job, by the session that admitted it, slowly: closed as not sent", { timeout: 120_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: "start-reconcile" }), witness = await startFakeWitness({ name: "start-reconcile" });
  f.addCleanup(() => witness.close());
  const g = await f.open(); assert.equal((await g.run("create_incident_ticket", relayTitle)).reason, "DELAYED"); await g.close();
  // The stop that the gateway leaves when accounting or authority could not be read.
  const { config, operationId } = f, state = f.state(), admission = state.intentAdmissions.get(operationId), store = openHistoryStore(f.local.historyFile);
  try { store.withExclusiveWriter(() => createAmbiguousStop(config.storage, { version: "irontrellis-mcp-ambiguous/1", operationId, historyId: state.eventHistoryHashes[0], admissionEventId: admission.admissionEventId,
    admissionHead: admission.admissionHead, reason: "ACCOUNTING_OR_AUTHORITY_UNAVAILABLE" }, liveAttempt(config.storage))); } finally { store.close(); }
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true });
  await f.owner.revoke("write");
  f.owner.close();
  const passed = timePasses(t, LOADER), done = await reconcileFencedAdmission({ configFile: f.configFile, operationId, providerShowsNoCall: true });
  assert.equal(passed(), true, "guard: the time passed at that place");
  assert.equal(done.status, "NOT_DISPATCHED_AUTHORITY_LAPSED", JSON.stringify(done));
});
