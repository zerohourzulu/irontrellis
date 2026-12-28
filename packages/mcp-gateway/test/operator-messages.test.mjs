// What an operator reads when a first gateway does not start or a call is refused: each refusal keeps its code and names the
// setting at fault, and an MCP client learns nothing new about the operator's side. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createLocalDomain, createLocalOwner, generateKeyPair } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { packCase, reconcileFencedAdmission, recoverAttemptStorage } from "../dist/operations.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-omhome-")));
const env = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) });
async function demo(t, options = { mode: "per-call" }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-messages-")));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = await createDemoCase(join(root, "case"), options), config = JSON.parse(readFileSync(made.configFile, "utf8"));
  return { ...made, root, config, save: (value) => writeFileSync(made.configFile, JSON.stringify(value) + "\n", { mode: 0o600 }) };
}
/** One start that must be refused: the JSON line the command prints. */
function refusedStart(file) {
  const r = spawnSync(process.execPath, [CLI, "--config", file], { encoding: "utf8", timeout: 30_000, input: "", env: env() });
  assert.equal(r.status, 2, r.stderr); assert.equal(r.stdout, ""); assert.match(r.stderr, /^\{"status":"REFUSED",.*\}\n$/);
  return { text: r.stderr, ...JSON.parse(r.stderr) };
}
async function connect(t, file) {
  const client = new Client({ name: "test-host", version: "1" });
  const transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", file], stderr: "pipe", env: env() });
  let stderr = "";
  transport.stderr.on("data", (chunk) => { stderr += chunk; });
  await client.connect(transport);
  t.after(() => client.close().catch(() => {}));
  return { call: async (name, args = {}) => (await client.callTool({ name, arguments: args })).structuredContent, stderr: () => stderr };
}

for (const mode of ["per-call", "exactly-once"]) test(`an approval that cannot be used is refused with the entry and the field at fault (${mode})`, async (t) => {
  const f = await demo(t, { mode }), key = mode === "per-call" ? "tools" : "operations", word = mode === "per-call" ? "tool" : "operation";
  const entry = f.config[key][0];
  for (const [change, field] of [
    [{ description: "Read the incident" }, /has the field "description", which an approval does not hold; leave it out/],
    [{ name: "another_tool" }, /"approval\.name" must be the same as "tool"/],
    [{ inputSchema: { type: "array" } }, /"approval\.inputSchema" must be a schema of type "object"/],
  ]) {
    f.save({ ...f.config, [key]: [{ ...entry, approval: { ...entry.approval, ...change } }, ...f.config[key].slice(1)] });
    const refusal = refusedStart(f.configFile);
    assert.equal(refusal.code, "INVALID_INPUT");
    assert.match(refusal.detail, field); assert.ok(refusal.detail.includes(word + ' "' + entry.name + '"'), refusal.detail);
  }
});

test("a key file in neither form is refused with the two forms that are taken, and its content is never printed", async (t) => {
  const f = await demo(t), key = readFileSync(f.config.keyFile, "utf8").trim(), hex = key.slice(2);
  assert.match(key, /^0x[0-9a-f]{64}$/i);
  for (const content of [JSON.stringify({ version: "irontrellis-session-key/1", privateKey: key, note: "x".repeat(80) }), hex]) {
    writeFileSync(f.config.keyFile, content, { mode: 0o600 });
    const refusal = refusedStart(f.configFile);
    assert.equal(refusal.code, "KEY_UNAVAILABLE"); assert.match(refusal.detail, /^the key file \(keyFile\)/);
    assert.match(refusal.nextStep, /the file that irontrellis session admit --new-key wrote, as it is, or a file that holds only the private key: 0x and 64 hexadecimal digits/);
    assert.doesNotMatch(refusal.nextStep, /owner key/i, "the owner key is not what is missing");
    assert.ok(!refusal.text.toLowerCase().includes(hex.toLowerCase().slice(0, 12)), "no part of the key is printed");
  }
});

test("a file that others may read is refused with the command that repairs its mode", { skip: process.platform === "win32" && "Windows has no POSIX modes" }, async (t) => {
  const f = await demo(t);
  chmodSync(f.configFile, 0o644);
  const config = refusedStart(f.configFile);
  assert.equal(config.code, "STORAGE_UNAVAILABLE"); assert.match(config.detail, /^gateway\.json has mode 0644; it must be owner-only \(0600\)/);
  assert.match(config.nextStep, /chmod 600/); assert.doesNotMatch(config.nextStep, /record directory/);
  chmodSync(f.configFile, 0o600); chmodSync(f.config.keyFile, 0o640);
  const key = refusedStart(f.configFile);
  assert.equal(key.code, "KEY_UNAVAILABLE"); assert.match(key.nextStep, /chmod 600/);
});

test("an upstream program that is missing is named on the gateway's stderr, once, and the client is told nothing of it", async (t) => {
  const f = await demo(t), tool = f.config.tools[0], gone = join(f.root, "no-such-program");
  f.save({ ...f.config, upstreams: f.config.upstreams.map((u) => u.id === tool.upstream ? { ...u, command: gone } : u) });
  const c = await connect(t, f.configFile);
  const first = await c.call(tool.name, { document: "incident" }), second = await c.call(tool.name, { document: "incident" });
  assert.deepEqual(first, { status: "REFUSED", reason: "GATEWAY_UNAVAILABLE", mayHaveCommitted: false,
    nextStep: "Ask the operator of this gateway to look at the refusal on the gateway's side: its reason is not returned to clients.", outcome: "Nothing was dispatched." });
  assert.deepEqual(second, first);
  const notices = c.stderr().split("\n").filter((l) => l.includes("UPSTREAM_NOT_CONNECTED")).map((l) => JSON.parse(l));
  assert.equal(notices.length, 1, "said once per upstream and cause, however often a client calls: " + c.stderr());
  assert.equal(notices[0].upstream, tool.upstream); assert.equal(notices[0].cause, "ENOENT"); assert.match(notices[0].nextStep, /gateway\.json/);
  assert.ok(!c.stderr().includes(gone), "the program's path stays in gateway.json");
});

for (const mode of ["per-call", "exactly-once"]) test(`asking about no tool says that "job" is missing (${mode})`, async (t) => {
  const f = await demo(t, { mode }), c = await connect(t, f.configFile);
  for (const name of mode === "per-call" ? ["irontrellis_why"] : ["irontrellis_why", "irontrellis_status"]) for (const args of [{}, { job: 5 }]) {
    const answer = await c.call(name, args);
    assert.equal(answer.status, "REFUSED"); assert.equal(answer.reason, "UNKNOWN_TOOL"); assert.match(answer.nextStep, /in "job"/);
  }
  const wrong = await c.call("irontrellis_why", { job: "no_such_tool" });
  assert.equal(wrong.reason, "UNKNOWN_TOOL"); assert.equal(wrong.nextStep, "Call one of the tools the gateway lists.");
});

test("a repeat of a sent job with other arguments: the answer does not contradict itself about what may have happened", async (t) => {
  const f = await demo(t, { mode: "exactly-once" }), c = await connect(t, f.configFile);
  assert.equal((await c.call("create_incident_ticket", { title: "First title" })).status, "RESPONSE_RETAINED");
  const answer = await c.call("create_incident_ticket", { title: "Another title" });
  assert.equal(answer.reason, "OPERATION_CONFLICT");
  assert.equal(answer.mayHaveCommitted, /may have/.test(answer.outcome), JSON.stringify(answer));
  assert.equal(answer.mayHaveCommitted, true, "an earlier attempt of this job was admitted");
  assert.doesNotMatch(answer.outcome, /Nothing was dispatched/);
});

test("PROFILE_MISMATCH says which part of gateway.json does not fit the history, and what to do", async (t) => {
  const f = await demo(t);
  f.save({ ...f.config, domain: createLocalDomain() });
  const domain = refusedStart(f.configFile);
  assert.equal(domain.code, "PROFILE_MISMATCH"); assert.match(domain.detail, /domain is not the one the history was created with/); assert.match(domain.nextStep, /"domain" in gateway\.json/);
  f.save({ ...f.config, owner: "somebody" });
  const owner = refusedStart(f.configFile);
  assert.equal(owner.code, "PROFILE_MISMATCH"); assert.match(owner.detail, /owner is not the owner the history was created with/); assert.match(owner.nextStep, /"owner" in gateway\.json/);
  // The kind of history irontrellis init makes: no attempt duties in its adapter edition.
  const pair = generateKeyPair("ed25519", "key:worker"), historyFile = join(f.root, "own.jsonl"), at = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now };
  const own = await createLocalOwner(at);
  await own.createAgent({ id: "worker" });
  await own.admitRuntime({ agent: "worker", session: "worker:1", epoch: 1, key: "key:worker", credential: pair.credential, expiresAt: Date.now() + 3_600_000 });
  const keyFile = join(f.root, "own.key"); writeFileSync(keyFile, pair.privateKey, { mode: 0o600 });
  const { historyId: _id, connector: _c, ...rest } = f.config;
  f.save({ ...rest, historyFile, keyFile, domain: at.domain });
  const kind = refusedStart(f.configFile);
  assert.equal(kind.code, "PROFILE_MISMATCH"); assert.match(kind.detail, /not created for a gateway/); assert.match(kind.nextStep, /irontrellis init makes a history for the hook/);
  for (const r of [domain, owner, kind]) assert.doesNotMatch(r.detail, /upstreams, operations or tools/, "it does not point at a part of the file that is right");
});

test("the operator commands name the part of gateway.json they miss", async (t) => {
  const f = await demo(t), says = (text) => (e) => { assert.equal(e.code, "PROFILE_MISMATCH", String(e)); assert.match(e.detail ?? "", text); return true; };
  await assert.rejects(packCase(f.configFile), says(/mode "exactly-once"/));
  await assert.rejects(recoverAttemptStorage(f.configFile), says(/no "storage"/));
  const g = await demo(t, { mode: "exactly-once" });
  await assert.rejects(reconcileFencedAdmission({ configFile: g.configFile, operationId: "mcp:" + "f".repeat(64) }), says(/no operation in gateway\.json has this operation id/));
  g.save({ ...g.config, domain: createLocalDomain() });
  await assert.rejects(packCase(g.configFile), says(/"domain" in gateway\.json/));
  const { historyId: _id, ...without } = g.config; g.save(without);
  await assert.rejects(packCase(g.configFile), says(/no "historyId"/));
});
