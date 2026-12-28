// Settings that were taken and had no effect, without a word (Astra 2's reading of trial-42, 26 December 2026): an explicit path beside
// --config that names another case, "records" that nothing records, and a top-level role and tenure that nobody reads.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";

const dist = (name) => fileURLToPath(new URL("../dist/" + name, import.meta.url));
const OPS = dist("ops-cli.js"), CLI = dist("cli.js");
const FRAME = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } } }) + "\n";
const node = (args, options = {}) => spawnSync(process.execPath, args, { input: "", encoding: "utf8", timeout: 120_000, ...options });
const ops = (...args) => node([OPS, ...args]);
const last = (r) => JSON.parse(r.stderr.trim().split("\n").pop());
const revoked = (f) => { const store = openHistoryStore(f.local.historyFile, { inspect: true, witness: false }); try { return store.state().authorities.get("read").revocationEventId !== undefined; } finally { store.close(); } };

function folder(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "options-without-effect-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  return root;
}
async function made(root, name, options) { const f = await setup(join(root, name), options); await f.owner.close(); return f; }

test("--config with a path that names another case is refused: nothing is revoked, removed or copied, and both paths are named", async (t) => {
  const root = folder(t), a = await made(root, "a"), b = await made(root, "b");
  const records = join(b.directory, "records"), lock = join(records, "gateway-host.lock.json");
  const help = ops("--help").stdout; // a wrong use is shown the help first
  assert.match(help, /^◆ IronTrellis MCP gateway operations/);
  const refused = (r, option, setting, nothing, given, configured) => {
    assert.equal(r.status, 2, r.stdout + r.stderr); assert.equal(r.stdout, "");
    assert.equal(r.stderr, help + JSON.stringify({ status: "REFUSED", reason: "USAGE",
      detail: `${option} names another case than --config: "path" is what ${option} gives, "target" is the ${setting} of gateway.json. Give one of the two. ${nothing}`,
      nextStep: "Run irontrellis-mcp-ops --help and check the command's options.", path: given, target: configured }) + "\n");
  };
  refused(ops("revoke", "--config", a.configFile, "--history", b.local.historyFile, "--authority", "read"), "--history", "historyFile", "Nothing was revoked.", b.local.historyFile, a.local.historyFile);
  assert.deepEqual([revoked(a), revoked(b)], [false, false]);
  // A lease that a killed process left in the other case.
  const killed = node(["--input-type=module", "-e", `const { acquireHostLease } = await import(${JSON.stringify(pathToFileURL(dist("operations-lease.js")).href)}); acquireHostLease(${JSON.stringify(records)}); process.kill(process.pid, "SIGKILL"); await new Promise((r) => setTimeout(r, 10_000));`]);
  assert.notEqual(killed.status, 0); assert.ok(existsSync(lock), "the lease is there: " + killed.stderr);
  refused(ops("recover-dead-host", "--config", a.configFile, "--storage", records), "--storage", "storage", "Nothing was changed.", records, join(a.directory, "records"));
  assert.ok(existsSync(lock), "the other case's lease was left alone");
  refused(ops("snapshot", "--config", a.configFile, "--storage", records, "--directory", join(a.directory, "copy")), "--storage", "storage", "No snapshot was created.", records, join(a.directory, "records"));
  assert.equal(existsSync(join(a.directory, "copy")), false);
});

test("--config with the same paths written out, also through a link, works as before", async (t) => {
  const root = folder(t), a = await made(root, "a");
  let history = a.local.historyFile;
  if (process.platform !== "win32") { symlinkSync(root, root + "-link"); t.after(() => rmSync(root + "-link", { force: true })); history = join(root + "-link", "a", "history.jsonl"); }
  const dead = ops("recover-dead-host", "--config", a.configFile, "--storage", join(a.directory, "records"));
  assert.notEqual(last(dead).reason, "USAGE", dead.stderr);
  const r = ops("revoke", "--config", a.configFile, "--history", history, "--authority", "read");
  assert.equal(r.status, 0, r.stderr); assert.equal(revoked(a), true);
});

/** One start with this configuration, up to the first frame and the end of the input; its lines for the operator. */
function start(f, change, env = {}, before = []) {
  writeFileSync(f.configFile, JSON.stringify({ ...JSON.parse(readFileSync(f.configFile, "utf8")), ...change }, null, 2) + "\n", { mode: 0o600 });
  const r = node([...before, CLI, "--config", f.configFile], { input: FRAME, env: { ...process.env, ...env } });
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /"serverInfo"/, "it starts and serves");
  return r.stderr.split("\n").filter((line) => line.includes("warning:"));
}
const withRecords = (list, kinds) => list.map((entry) => ({ ...entry, records: kinds }));

test("\"records\" that nothing can record: the start says so, one line for each cause, and serves", async (t) => {
  const root = folder(t), f = await made(root, "recorded", { mode: "per-call", recordCalls: true });
  // What is lost: the upstream reports an effect, the tool asks for it, and without "connector" the result and the history have none.
  writeFileSync(join(f.directory, "tickets.control.json"), JSON.stringify({ report: { irontrellis: { effect: { metric: "tickets", unit: "ticket", amount: 1 } } } }));
  const g = await createGateway({ ...f.config, local: f.local, tools: withRecords(f.config.tools, ["effect"]) });
  try { const r = await g.run("create_incident_ticket", { title: "measured" }); assert.equal(r.status, "FORWARDED"); assert.equal(r.effect, undefined); } finally { await g.close(); }

  assert.deepEqual(start(f, { tools: withRecords(f.config.tools, ["refusal", "effect"]) }), [], "with the connector and recordCalls: nothing to say");
  const without = start(f, { connector: undefined });
  assert.equal(without.length, 1, without.join("\n")); assert.match(without[0], /"records".*"connector".*nothing of it is recorded/);

  const plain = await made(root, "plain", { mode: "per-call" });
  assert.deepEqual(start(plain, { tools: withRecords(plain.config.tools, ["refusal"]) }), [], "an upstream's refusal is recorded without recordCalls");
  const effects = start(plain, { tools: withRecords(plain.config.tools, ["refusal", "effect", "receipt"]) });
  assert.equal(effects.length, 1, effects.join("\n")); assert.match(effects[0], /"effect" and "receipt".*"recordCalls": true/);
});

test("\"role\" and \"tenure\" at the top level outside recorded per-call mode: the start says that nobody reads them", async (t) => {
  const root = folder(t), once = await made(root, "once"), plain = await made(root, "plain", { mode: "per-call" }), recorded = await made(root, "recorded", { mode: "per-call", recordCalls: true });
  const said = /"role" and "tenure" have no effect here.*Put role and tenure on each exactly-once operation\. For per-call, both apply only with recordCalls enabled\./;
  assert.deepEqual([start(once, {}), start(plain, {}), start(recorded, {})], [[], [], []], "what setup writes says nothing");
  for (const f of [once, plain]) { const lines = start(f, { role: "analyst", tenure: "shift:1" }); assert.equal(lines.length, 1, lines.join("\n")); assert.match(lines[0], said); }
  // docs/OPERATIONS.md: with nothing on standard input the command says it too, serves no call and ends by itself.
  const before = readFileSync(once.local.historyFile), idle = node([CLI, "--config", once.configFile], { input: "" });
  assert.deepEqual([idle.status, idle.signal, idle.stdout], [0, null, ""], idle.stderr); assert.match(idle.stderr, said);
  assert.deepEqual(readFileSync(once.local.historyFile), before, "the history is as it was");
});

test("a minimum witness policy that no witness can meet is named at the start", { skip: process.platform === "win32" ? "the policy file rule is POSIX here" : false }, async (t) => {
  const root = folder(t), f = await made(root, "case"), policy = join(root, "irontrellis-witness-policy.json");
  // The file belongs to the account that runs this test, which the gateway would refuse for its own: declare the reader the operator.
  const reader = join(root, "reader.mjs"); writeFileSync(reader, `import { setWitnessPolicyReader } from ${JSON.stringify(import.meta.resolve("@ramex-labs/irontrellis"))}; setWitnessPolicyReader("operator");\n`);
  const lines = (value) => { writeFileSync(policy, JSON.stringify(value), { mode: 0o600 }); return start(f, {}, { IRONTRELLIS_WITNESS_POLICY: policy }, ["--import", pathToFileURL(reader).href]); };
  assert.deepEqual(lines({ witnesses: [] }), []);
  const unmet = lines({ witnesses: [], requireOnOpen: true, quorum: 2, maxUnwitnessedEvents: 5 });
  assert.equal(unmet.length, 1, unmet.join("\n")); assert.match(unmet[0], /IRONTRELLIS_WITNESS_POLICY.*requireOnOpen, quorum 2, maxUnwitnessedEvents 5.*no remote witness/);
});

test("a start that asks a required witness first still names the unmet quorum, the records and the role, each for itself", { skip: process.platform === "win32" ? "the policy file rule is POSIX here" : false }, async (t) => {
  const root = folder(t), witness = await startFakeWitness({ name: "no-effect-start" }); t.after(() => witness.close());
  const f = await setup(join(root, "case"), { mode: "per-call" });
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true }); await f.owner.close();
  const policy = join(root, "irontrellis-witness-policy.json"); writeFileSync(policy, JSON.stringify({ witnesses: [], quorum: 3 }), { mode: 0o600 });
  const reader = join(root, "reader.mjs"); writeFileSync(reader, `import { setWitnessPolicyReader } from ${JSON.stringify(import.meta.resolve("@ramex-labs/irontrellis"))}; setWitnessPolicyReader("operator");\n`);
  writeFileSync(f.configFile, JSON.stringify({ ...JSON.parse(readFileSync(f.configFile, "utf8")), connector: undefined, role: "analyst", tenure: "shift:1", tools: withRecords(f.config.tools, ["effect"]) }) + "\n", { mode: 0o600 });
  // Not spawnSync: the witness answers from this process.
  const started = () => new Promise((done, failed) => {
    const child = spawn(process.execPath, ["--import", pathToFileURL(reader).href, CLI, "--config", f.configFile], { env: { ...process.env, IRONTRELLIS_WITNESS_POLICY: policy } });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; if (out.includes("\n")) child.stdin.end(); }); child.stdin.on("error", () => {}); child.stderr.on("data", (c) => { err += c; }); child.on("error", failed);
    child.on("close", (status) => done({ status, out, err })); child.stdin.write(FRAME); // held open until the answer, as a client does
  });
  const asked = () => witness.state.requests.filter((r) => r.startsWith("GET /v1/histories/")).length;
  await started(); // it leaves an answer without the owner's seal, so the next start has to ask before it reads
  const before = asked(), r = await started();
  assert.equal(r.status, 0, r.err); assert.match(r.out, /"serverInfo"/); assert.ok(asked() > before, "guard: the witness was asked");
  const lines = r.err.split("\n").filter((line) => line.includes("warning:"));
  assert.equal(lines.length, 3, r.err);
  assert.match(lines[0], /IRONTRELLIS_WITNESS_POLICY asks for quorum 3, and this history has only 1 remote witness/);
  assert.match(lines[1], /"records" has no effect here/); assert.match(lines[2], /"role" and "tenure" have no effect here/);
});
