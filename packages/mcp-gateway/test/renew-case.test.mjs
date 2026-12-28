// `irontrellis-mcp-gateway renew`: new sessions for a case, and nothing else. It needs the owner key, gives no right, and at every
// stop leaves a case that works or says what to do. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createLocalAttemptOwner, createLocalDomain, createOwnerKeyFile, generateKeyPair, openHistoryStore, openLocalOwner, ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { createGateway } from "../dist/index.js";
import { shellWord } from "../dist/create-command.js";
import { reconcileFencedAdmission } from "../dist/operations.js";
import { homeEnv } from "./support/home-env.mjs";
import { relayStorageFixture, relayTitle } from "./support/relay-storage-fixture.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), OWNER_CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)), OPS_CLI = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url)), SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-renewhome-"))), HOUR = 3_600_000;
const env = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) });
const renew = (config, ...more) => spawnSync(process.execPath, [CLI, "renew", "--config", config, ...more], { encoding: "utf8", timeout: 60_000, env: env() });
const stateOf = (history) => { const store = openHistoryStore(history, { inspect: true, witness: false }); try { return store.state(); } finally { store.close(); } };
const tree = (folder) => Object.fromEntries(readdirSync(folder, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => [e.name, readFileSync(join(e.parentPath, e.name), "utf8")]));
async function made(t, { ago = 0, granted = true, recordCalls = false } = {}) {
  const { planCase, discoverTools, writeCase } = await import("../dist/create-case.js");
  const root = tracked(mkdtempSync(join(tmpdir(), "it-renew-"))), says = join(root, "says.json"), folder = join(root, "case");
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
  const plan = planCase({ directory: folder, server: "notes", command: process.execPath, args: [SERVER, says], lastsMs: HOUR, recordCalls });
  const c = await writeCase(plan, await discoverTools(plan), () => Date.now() - ago), config = JSON.parse(readFileSync(c.configFile, "utf8"));
  if (granted) await owned(config, (o) => o.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + 5 * HOUR }));
  return { root, folder, configFile: c.configFile, history: c.historyFile, config: () => JSON.parse(readFileSync(c.configFile, "utf8")) };
}
/** `made` in a history of two owners under `ownerPolicy`: owner:1 beside the history, owner:2 in a file of its own. */
async function madeByTwo(t, ownerPolicy) {
  const { planCase, discoverTools, writeCase } = await import("../dist/create-case.js");
  const root = tracked(mkdtempSync(join(tmpdir(), "it-renew2-"))), says = join(root, "says.json"), history = join(root, "shared.jsonl"), second = join(root, "second.owner-key.json"), cosign = join(root, "cosign");
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] })); mkdirSync(cosign, { mode: 0o700 });
  const signer = createOwnerKeyFile(ownerKeyPathFor(history), "owner:1"), { keyId, scheme, credential } = createOwnerKeyFile(second, "owner:2");
  (await createLocalAttemptOwner({ historyFile: history, domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now, signer, reuseExistingKey: true, witness: false, coOwnerKeys: [{ keyId, scheme, credential }] })).close();
  const plan = planCase({ directory: join(root, "case"), server: "notes", command: process.execPath, args: [SERVER, says], lastsMs: HOUR, history }), c = await writeCase(plan, await discoverTools(plan));
  await owned(JSON.parse(readFileSync(c.configFile, "utf8")), async (o) => { await o.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + 5 * HOUR }); await o.rotateOwnerPolicy({ ownerPolicy }); });
  return { root, folder: plan.directory, configFile: c.configFile, history, second, cosign };
}
async function owned(config, step) {
  const o = openLocalOwner({ historyFile: config.historyFile, domain: config.domain, owner: config.owner, controller: config.controller, now: Date.now });
  try { await step(o); } finally { o.close(); }
}
async function connect(t, config) {
  const client = new Client({ name: "test-host", version: "1" }), transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", config], stderr: "pipe", env: env() });
  let stderr = "";
  transport.stderr.on("data", (chunk) => { stderr += chunk; });
  await client.connect(transport); t.after(() => client.close().catch(() => {}));
  return { call: async () => { const r = await client.callTool({ name: "add_note", arguments: {} }); return { text: JSON.stringify(r), ...r.structuredContent }; }, close: () => client.close(), notices: () => stderr.split("\n").filter((l) => l.includes('"notice"')).map((l) => JSON.parse(l)) };
}
const passes = (r) => /synthetic reply of add_note/.test(r.text);
const refused = (r, detail) => { assert.equal(r.status, 2, r.stdout + r.stderr); assert.match(r.stderr, /"status":"REFUSED"/); const line = JSON.parse(r.stderr.trim().split("\n").at(-1)); assert.match(line.detail, detail); assert.doesNotMatch(line.detail, /\.\.\./, "not cut off"); return line; };

test("after the sessions have ended every call is refused; the operator reads what to do, the agent nothing new; a renewal makes the same grants work again", async (t) => {
  const f = await made(t, { ago: 2 * HOUR }), before = await connect(t, f.configFile), first = await before.call();
  assert.equal(first.reason, "RUNTIME_NOT_CURRENT", first.text); assert.equal((await before.call()).reason, "RUNTIME_NOT_CURRENT");
  assert.doesNotMatch(first.text, /renew|owner key|gateway\.json/); await before.close();
  assert.deepEqual(before.notices().map((n) => n.notice), ["SESSIONS_ENDED", "SESSIONS_NOT_CURRENT"], "each said once");
  for (const n of before.notices()) assert.ok(n.nextStep.startsWith(`Run irontrellis-mcp-gateway renew --config ${shellWord(f.configFile)} where the owner key is`), n.nextStep);
  const old = f.config(), rights = [...stateOf(f.history).authorities.keys()], r = renew(f.configFile);
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /worker:1 -> worker:2/); assert.match(r.stdout, /gateway:1 -> gateway:2/); assert.match(r.stdout, /1 grant of the agent's own is still in force, the next one to end does so on .*:\nwhat it allows works again as soon as the client has been restarted\. What the agent may do through a role is not counted here\.\n\nIf this history was restored from a backup, keep the client stopped\. Compare its head with independent records and recover the latest verified history\. Check withdrawn permissions, usage and open operations against your own and the provider's records\. Do not repeat calls to rebuild usage\. If records disagree or are missing, stay stopped and ask for help\.\n/);
  assert.match(r.stdout, /^This admits a new session for each of these two agents.*\n  the agent: worker, now with the session worker:1\n  the gateway itself: gateway, now with the session gateway:1\n/); assert.doesNotMatch(r.stdout, /It first ends every session/, "they had ended already");
  const now = f.config(), state = stateOf(f.history);
  assert.deepEqual([now.session, now.connector.session], ["worker:2", "gateway:2"]);
  assert.deepEqual({ ...now, session: old.session, keyFile: old.keyFile, connector: old.connector }, old, "every other field of gateway.json is kept");
  assert.deepEqual([...state.authorities.keys()], rights, "no right was given or taken");
  const ends = [state.runtimeSessions.get("worker:2").expiresAt, state.runtimeSessions.get("gateway:2").expiresAt];
  assert.equal(ends[0], ends[1]); assert.ok(Math.abs(ends[0] - Date.now() - 168 * HOUR) < HOUR);
  for (const file of [old.keyFile, old.connector.keyFile]) { assert.ok(existsSync(file), "the old key files stay"); assert.ok(r.stdout.includes(file)); }
  for (const file of [now.keyFile, now.connector.keyFile]) { if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600); assert.ok(!(r.stdout + r.stderr).includes(readFileSync(file, "utf8").trim().slice(2)), "no key is printed"); }
  const after = await connect(t, f.configFile); assert.ok(passes(await after.call())); await after.close(); assert.deepEqual(after.notices(), []);
});

/** A case whose two sessions don't end together: `whose` ended an hour ago, the other one goes on for ten days. */
async function halfEnded(t, whose) {
  const f = await made(t, { ago: 2 * HOUR, granted: false }), config = f.config(), kept = whose === "worker" ? "gateway" : "worker", pair = generateKeyPair("ed25519", `key:${kept}:9`), keyFile = join(f.folder, `${kept}-9.key`);
  const early = openLocalOwner({ historyFile: config.historyFile, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() - 2 * HOUR });
  try { await early.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() - HOUR }); } finally { early.close(); }
  await owned(config, (o) => o.admitRuntime({ agent: kept, session: `${kept}:9`, epoch: 1, key: `key:${kept}:9`, credential: pair.credential, expiresAt: Date.now() + 240 * HOUR }));
  writeFileSync(keyFile, pair.privateKey + "\n", { mode: 0o600 });
  writeFileSync(f.configFile, JSON.stringify(kept === "worker" ? { ...config, session: "worker:9", keyFile } : { ...config, connector: { session: "gateway:9", keyFile } }), { mode: 0o600 });
  return f;
}
test("the agent's session has ended and the gateway's own has not: the printed step works, each session is named with its end, and the ended grant is printed as a command that works", async (t) => {
  const f = await halfEnded(t, "worker"), c = await connect(t, f.configFile); assert.equal((await c.call()).reason, "RUNTIME_NOT_CURRENT"); await c.close();
  assert.deepEqual(c.notices().map((n) => n.notice), ["SESSIONS_ENDED", "SESSIONS_NOT_CURRENT"]);
  assert.match(c.notices()[0].detail, /^the agent's session ended at \d{4}-[^,]*, the gateway's own session ends at \d{4}-[^,]*; every call is refused$/);
  for (const n of c.notices()) assert.ok(n.nextStep.startsWith(`Run irontrellis-mcp-gateway renew --config ${shellWord(f.configFile)} --fence where the owner key is`), n.nextStep);
  const plain = refused(renew(f.configFile), /still in force, until \d{4}-.*Nothing was changed\.$/);
  assert.match(plain.detail, /^a session is still.*the agent's session worker:1 ended at \d{4}-[^,]*, the gateway's own session gateway:9 is in force until \d{4}-/);
  const r = renew(f.configFile, "--fence"); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /1 grant of the agent's own ended with its old session or since, and what it allowed is refused now/);
  const denied = await connect(t, f.configFile); assert.equal((await denied.call()).status, "DENIED", "the renewal gave no right"); await denied.close();
  const printed = r.stdout.split("\n").filter((l) => l.startsWith("  irontrellis ")); assert.equal(printed.length, 1, r.stdout); assert.match(printed[0], / grant g-2 --to worker --actions add_note --resources notes:add_note --expires \+(1h|5\dm|6\dm)$/);
  assert.ok(printed[0].includes(`--history ${shellWord(f.history)} `), printed[0]);
  const gave = spawnSync(process.execPath, [OWNER_CLI, "--history", f.history, ...printed[0].slice(printed[0].indexOf(" grant ") + 1).split(" ")], { encoding: "utf8", timeout: 60_000, env: env() }); assert.equal(gave.status, 0, gave.stdout + gave.stderr);
  const again = await connect(t, f.configFile); assert.ok(passes(await again.call())); await again.close();
  assert.doesNotMatch(renew(f.configFile, "--fence").stdout, /ended with its old session/, "given again already");
});
test("after a handover the notices and renew name the same way on with the successor, never a renewal, and those steps, as the guide shows them, lead to a call and a renewal", { timeout: 120_000 }, async (t) => {
  const f = await made(t, { ago: 2 * HOUR, recordCalls: true }), config = f.config(), keyFile = join(f.folder, "fay-1.key"), owner = (...args) => { const r = spawnSync(process.execPath, [OWNER_CLI, "--history", f.history, ...args], { encoding: "utf8", timeout: 60_000, env: env() }); assert.equal(r.status, 0, r.stdout + r.stderr); };
  await owned(config, (o) => o.createAgent({ id: "fay" }));
  owner("succession", "declare", "worker-to-fay", "--from", "worker", "--to", "fay", "--role", config.role);
  owner("succeed", "handover-1", "--rule", "worker-to-fay", "--from", "worker", "--from-tenure", config.tenure, "--to", "fay", "--to-tenure", "next:2", "--role", config.role, "--number", "2");
  const line = refused(renew(f.configFile, "--fence"), /was ended in the history, for example by a handover/); assert.doesNotMatch(line.nextStep, /[Mm]ake a new case/); assert.doesNotMatch(line.nextStep, /\.\.\./, "not cut off");
  for (const step of ["1. admit a session for it", "2. in gateway.json set", "3. grant the agent", "4. restart the MCP client"]) assert.ok(line.nextStep.includes(step), line.nextStep);
  const late = await connect(t, f.configFile); assert.equal((await late.call()).reason, "RUNTIME_NOT_CURRENT"); await late.close();
  assert.deepEqual(late.notices().map((n) => [n.notice, n.nextStep]), [["SESSIONS_ENDED", line.nextStep], ["SESSIONS_NOT_CURRENT", line.nextStep]]); assert.doesNotMatch(line.nextStep, /renew/);
  const { AGENT_ENDED, sessionsEndNotice } = await import("../dist/session-notice.js"), whole = { at: 5, retired: false }, own = JSON.parse(sessionsEndNotice(1, 2, f.configFile, { agent: { ...whole, agentEnded: true }, gateway: { at: 1, retired: true, agentEnded: true } }));
  assert.equal(own.nextStep, AGENT_ENDED.gateway); assert.match(own.nextStep, /Make a new case/); assert.doesNotMatch(own.nextStep, /renew/);
  owner("session", "admit", "fay:1", "--agent", "fay", "--epoch", "1", "--key", "fay:1", "--expires", "+7d", "--new-key", keyFile);
  writeFileSync(f.configFile, JSON.stringify({ ...config, session: "fay:1", keyFile, tenure: "next:2" }), { mode: 0o600 });
  owner("grant", "fay-note", "--to", "fay", "--actions", "add_note", "--resources", "notes:add_note", "--expires", "+7d");
  const c = await connect(t, f.configFile); assert.ok(passes(await c.call())); await c.close();
  assert.equal(renew(f.configFile, "--fence").status, 0); assert.equal(f.config().session, "fay:2"); const again = await connect(t, f.configFile); assert.ok(passes(await again.call())); await again.close();
});
test("a budget that names the ended agent does not limit its successor, one for the role goes on counting, and the way on after a handover says so", { timeout: 120_000 }, async (t) => {
  const f = await made(t, { recordCalls: true }), config = f.config(), keyFile = join(f.folder, "fay-1.key"), owner = (...args) => { const r = spawnSync(process.execPath, [OWNER_CLI, "--history", f.history, ...args], { encoding: "utf8", timeout: 60_000, env: env() }); assert.equal(r.status, 0, r.stdout + r.stderr); };
  owner("budget", "declare", "by-name", "--count-cap", "1", "--actors", "worker"); owner("budget", "declare", "by-role", "--count-cap", "2", "--roles", config.role);
  const old = await connect(t, f.configFile); assert.ok(passes(await old.call())); assert.equal((await old.call()).status, "DENIED", "the budget by name is used up"); await old.close();
  owner("agent", "create", "fay"); owner("succession", "declare", "worker-to-fay", "--from", "worker", "--to", "fay", "--role", config.role);
  owner("succeed", "handover-1", "--rule", "worker-to-fay", "--from", "worker", "--from-tenure", config.tenure, "--to", "fay", "--to-tenure", "next:2", "--role", config.role, "--number", "2");
  owner("session", "admit", "fay:1", "--agent", "fay", "--epoch", "1", "--key", "fay:1", "--expires", "+7d", "--new-key", keyFile); owner("grant", "fay-note", "--to", "fay", "--actions", "add_note", "--resources", "notes:add_note", "--expires", "+7d");
  const said = refused(renew(f.configFile, "--fence"), /was ended in the history/).nextStep; writeFileSync(f.configFile, JSON.stringify({ ...config, session: "fay:1", keyFile, tenure: "next:2" }), { mode: 0o600 });
  const next = await connect(t, f.configFile); assert.ok(passes(await next.call()), "not held back by the budget that names worker"); assert.equal((await next.call()).status, "DENIED", "the budget for the role counts worker's call too"); await next.close();
  assert.ok(said.includes("A budget or grant limit that names the old agent does not limit the successor: set it again before the restart."), said);
});
test("only the gateway's own session has ended: the notice says so, not that every call is refused, and the call is forwarded", async (t) => {
  const f = await halfEnded(t, "gateway"); await owned(f.config(), (o) => o.grant({ id: "now", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + HOUR }));
  const c = await connect(t, f.configFile); assert.ok(passes(await c.call())); await c.close();
  assert.deepEqual(c.notices().map((n) => n.notice), ["SESSIONS_ENDED"]); const [n] = c.notices();
  assert.match(n.detail, /^the agent's session ends at \d{4}-[^,]*, the gateway's own session ended at \d{4}-[^,]*; the agent's calls go on until its own session ends$/); assert.ok(n.nextStep.includes(" --fence where the owner key is"), n.nextStep);
  assert.equal(renew(f.configFile, "--fence").status, 0);
});

test("an agent without a grant has none after a renewal", async (t) => {
  const f = await made(t, { granted: false }), r = renew(f.configFile, "--fence", "--expires", "+12h"); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /has no grant of its own that is in force\. What it may do through a role is not counted here/);
  const c = await connect(t, f.configFile); assert.equal((await c.call()).status, "DENIED"); await c.close();
  assert.deepEqual(c.notices().map((n) => n.notice), ["SESSIONS_END_SOON"], "sessions that end within a day are named at the start");
});

test("without the owner key, or with a gateway.json it does not know, nothing is changed", async (t) => {
  const f = await made(t), key = f.history + ".owner-key.json", away = join(f.root, "owner-key.json");
  renameSync(key, away); const before = tree(f.folder);
  assert.equal(refused(renew(f.configFile), /only the owner can renew.*Nothing was changed\.$/).code, "KEY_UNAVAILABLE"); assert.deepEqual(tree(f.folder), before);
  renameSync(away, key); const whole = tree(f.folder);
  refused(renew(f.configFile, "--expires", "+31d"), /between \+1m and \+30d/); assert.deepEqual(tree(f.folder), whole);
  for (const [drop, pattern] of [["connector", /has no "connector"/], ["historyId", /has no "historyId"/]]) {
    const { [drop]: _gone, ...rest } = JSON.parse(whole["gateway.json"]); writeFileSync(f.configFile, JSON.stringify(rest), { mode: 0o600 });
    const now = tree(f.folder); refused(renew(f.configFile), pattern); assert.deepEqual(tree(f.folder), now);
  }
  writeFileSync(f.configFile, whole["gateway.json"], { mode: 0o600 }); assert.equal(renew(f.configFile, "--fence").status, 0, "contrast");
});

test("sessions in force are ended only when the owner says so; then a running gateway refuses from the next call, until it is started again", async (t) => {
  const f = await made(t, { recordCalls: true }), running = await connect(t, f.configFile); assert.ok(passes(await running.call()));
  const history = readFileSync(f.history, "utf8"), config = readFileSync(f.configFile, "utf8"), plain = refused(renew(f.configFile), /still in force, until \d{4}-.*one session at a time.*Nothing was changed\.$/);
  assert.match(plain.nextStep, /--fence: it first ends every session of these two agents, also one that another gateway\.json or a hook uses/); assert.equal(readFileSync(f.history, "utf8"), history); assert.equal(readFileSync(f.configFile, "utf8"), config); assert.ok(!readdirSync(f.folder).some((n) => n.endsWith("-2.key")));
  assert.ok(passes(await running.call()), "the running gateway goes on");
  const fenced = renew(f.configFile, "--fence", "--json"); assert.equal(fenced.status, 0, fenced.stderr); assert.match(fenced.stderr, /^This admits a new session for each of these two agents/); assert.match(fenced.stderr, /It first ends every session of these two agents, also one that another gateway\.json or a hook uses\. [^]*refuses every call, until you restart/);
  const said = JSON.parse(fenced.stdout); assert.equal(said.fenced, true); assert.equal(said.sessions[0].to, "worker:2");
  const next = await running.call(); assert.ok(!passes(next), next.text); assert.equal(next.reason, "RUNTIME_NOT_CURRENT", next.text); await running.close();
  const again = await connect(t, f.configFile); assert.ok(passes(await again.call()));
});

test("an edit of gateway.json made during a renewal is kept, the old sessions are ended and not half in use, and a second renewal succeeds", async (t) => {
  const f = await made(t), { renewCase } = await import("../dist/renew-case.js"), edited = JSON.stringify({ ...f.config(), timeoutMs: 20_000 }), stages = [];
  await assert.rejects(renewCase({ configFile: f.configFile, fence: true }, Date.now, (stage) => { stages.push(stage); writeFileSync(f.configFile, edited, { mode: 0o600 }); }, (plan) => { stages.push([plan.agents.map((a) => a.agent), plan.fence]); }), (e) => e.code === "FILE_CHANGED");
  assert.deepEqual(stages, [[["worker", "gateway"], true], "FENCED", "FENCED"], "said before the first session is ended"); assert.equal(readFileSync(f.configFile, "utf8"), edited);
  assert.ok(!readdirSync(f.folder).some((n) => /-2\.key$|\.tmp$/.test(n)), "no key file that nothing names");
  const c = await connect(t, f.configFile); assert.equal((await c.call()).reason, "RUNTIME_NOT_CURRENT"); await c.close();
  const r = renew(f.configFile, "--fence"); assert.equal(r.status, 0, r.stderr); assert.equal(f.config().timeoutMs, 20_000); assert.equal(f.config().session, "worker:3");
});

test("renew signs only for the sessions whose keys are in use here: another agent's session, another key or a missing one changes nothing, with --fence and without", async (t) => {
  const f = await made(t, { ago: 2 * HOUR }), config = f.config(), pair = generateKeyPair("ed25519", "key:other:1");
  // Another agent of the same history, with a session of its own that is in force.
  await owned(config, async (o) => { await o.createAgent({ id: "other" }); await o.admitRuntime({ agent: "other", session: "other:1", epoch: 1, key: "key:other:1", credential: pair.credential, expiresAt: Date.now() + HOUR }); });
  const save = (c) => writeFileSync(f.configFile, JSON.stringify(c), { mode: 0o600 }), unknown = generateKeyPair("ed25519", "x"), away = join(f.root, "away.key"), strange = join(f.folder, "strange.key");
  writeFileSync(strange, unknown.privateKey + "\n", { mode: 0o600 });
  const unchanged = (pattern, code) => { const before = tree(f.folder); for (const more of [[], ["--fence"]]) { const line = refused(renew(f.configFile, ...more), pattern); assert.equal(line.code, code); assert.match(line.detail, /Nothing was changed\.$/); assert.match(line.nextStep, /find out who changed them.*Or make a new case\.$/); assert.deepEqual(tree(f.folder), before, "no event, no key file, the same gateway.json"); } };
  save({ ...config, session: "other:1" }); unchanged(/the agent's session does not hold the key the history admitted/, "KEY_MISMATCH");
  save({ ...config, connector: { ...config.connector, session: "other:1" } }); unchanged(/the gateway's own session does not hold the key the history admitted/, "KEY_MISMATCH");
  save({ ...config, keyFile: strange }); unchanged(/the agent's session does not hold the key/, "KEY_MISMATCH");
  save(config); renameSync(config.connector.keyFile, away); unchanged(/the gateway's own session is missing or cannot be read as one/, "KEY_UNAVAILABLE");
  assert.equal(stateOf(f.history).agents.get("other").currentControlEpoch, 1);
  renameSync(away, config.connector.keyFile); assert.equal(renew(f.configFile).status, 0, "contrast"); assert.ok(stateOf(f.history).runtimeSessions.has("other:1"));
});

test("the way by hand that renew names for lost key files leads out: for each agent an epoch advance, a new session, and its key file in gateway.json", async (t) => {
  const f = await made(t), config = f.config(); for (const file of [config.keyFile, config.connector.keyFile]) rmSync(file);
  assert.match(refused(renew(f.configFile, "--fence"), /the agent's session is missing/).nextStep, /irontrellis epoch advance <agent> --from <n> --to <n\+1>.*irontrellis session admit.*--new-key <file>.*in gateway\.json.*irontrellis handover <agent> shows the epoch of a session marked current\. If none is, irontrellis export .*toEpoch.*docs\/OPERATIONS\.md, Renew the sessions\./);
  assert.match(readFileSync(new URL("../docs/OPERATIONS.md", import.meta.url), "utf8"), /^## Renew the sessions$/m);
  const owner = (...args) => spawnSync(process.execPath, [OWNER_CLI, "--history", f.history, ...args], { encoding: "utf8", timeout: 60_000, env: env(), cwd: f.root });
  const key = (agent) => join(f.folder, `${agent}-2.key`), admit = (agent, epoch) => owner("session", "admit", `${agent}:2`, "--agent", agent, "--epoch", epoch, "--key", `key:${agent}:2`, "--expires", "+7d", "--new-key", key(agent));
  assert.notEqual(admit("worker", "1").status, 0, "a session alone, as the step said before, is refused"); rmSync(key("worker"), { force: true });
  for (const agent of ["worker", "gateway"]) {
    assert.match(owner("handover", agent).stdout, /epoch 1.*current/);
    const epoch = () => JSON.parse(owner("export").stdout).findLast((e) => e.type === "CONTROL_EPOCH_ADVANCED" && e.data.agentId === agent)?.data.toEpoch ?? 1;
    assert.equal(epoch(), 1, "no advance yet");
    const ended = owner("epoch", "advance", agent, "--from", "1", "--to", "2"); assert.equal(ended.status, 0, ended.stderr);
    assert.doesNotMatch(owner("handover", agent).stdout, /epoch \d+.* (?<!not )current$/m, "between the two steps no session is current");
    assert.equal(epoch(), 2, "the export shows it"); const made = admit(agent, "2"); assert.equal(made.status, 0, made.stderr);
  }
  writeFileSync(f.configFile, JSON.stringify({ ...config, session: "worker:2", keyFile: key("worker"), connector: { session: "gateway:2", keyFile: key("gateway") } }), { mode: 0o600 });
  const c = await connect(t, f.configFile), answer = await c.call(); assert.ok(passes(answer), answer.text); await c.close();
  assert.equal(renew(f.configFile, "--fence").status, 0, "renew works again");
});

test("a relay policy that names the old session of the gateway is named after a renewal, with the owner's step that opens the relay again", async (t) => {
  const { checkRelayOpening } = await import("../dist/outbox-relay.js"), f = await made(t), config = f.config();
  const opens = (session) => { const policy = stateOf(f.history).relayPolicy; checkRelayOpening({ withCurrentVersionGate: (step) => step(true), facts: () => ({ initialRelay: { policy } }) }, session, f.folder); };
  await owned(config, (o) => o.setRelayPolicy({ connectorSession: "gateway:1", operatorSession: null, reason: "test" })); opens("gateway:1");
  const r = renew(f.configFile, "--fence"); assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /relay policy in the history names the session gateway:1 for the gateway\..*\n.*RELAY_SIGNER.*setRelayPolicy with the connectorSession gateway:2\. /);
  assert.throws(() => opens("gateway:2"), (e) => e.code === "RELAY_SIGNER", "what the text says is so");
  await owned(config, (o) => o.setRelayPolicy({ connectorSession: "gateway:2", operatorSession: null, reason: "test" })); opens("gateway:2");
  const plain = await made(t); assert.doesNotMatch(renew(plain.configFile, "--fence").stdout, /relay/, "contrast: no relay policy");
});

test("a gateway.json renew would refuse is not told to use it: the notice names the way by hand", async (t) => {
  const f = await made(t, { ago: 2 * HOUR }), { connector: _gone, ...rest } = f.config(); writeFileSync(f.configFile, JSON.stringify(rest), { mode: 0o600 });
  const c = await connect(t, f.configFile); await c.call(); await c.close(); assert.deepEqual(c.notices().map((n) => n.notice), ["SESSIONS_ENDED", "SESSIONS_NOT_CURRENT"]);
  for (const n of c.notices()) { assert.match(n.nextStep, /irontrellis session admit/); assert.doesNotMatch(n.nextStep, /^Run irontrellis-mcp-gateway renew/); }
});

test("what has come to a new key file's name meanwhile is left alone, a link's target too, and nothing is signed", { skip: process.platform === "win32" }, async (t) => {
  const f = await made(t), { renewCase } = await import("../dist/renew-case.js"), name = join(f.folder, "worker-2.key"), target = join(f.root, "elsewhere"), history = readFileSync(f.history, "utf8"), config = readFileSync(f.configFile, "utf8");
  // The clock is asked after the names were chosen and before the files are made.
  const now = () => { if (!lstatSync(name, { throwIfNoEntry: false })) symlinkSync(target, name); return Date.now(); };
  await assert.rejects(renewCase({ configFile: f.configFile, fence: true }, now), (e) => e.code === "FILE_CHANGED" && /was left alone/.test(e.detail ?? e.message));
  assert.ok(lstatSync(name).isSymbolicLink()); assert.equal(existsSync(target), false); assert.equal(readFileSync(f.history, "utf8"), history); assert.equal(readFileSync(f.configFile, "utf8"), config);
  assert.equal(renew(f.configFile, "--fence").status, 0); assert.equal(f.config().session, "worker:3", "the next free number"); assert.equal(existsSync(target), false);
});

for (const mode of ["per-call", "exactly-once"]) test(`a case made by setup is renewed too (${mode})`, async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-renew-setup-"))); t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const demo = await createDemoCase(join(root, "case"), { mode }); demo.owner.close();
  const r = renew(demo.configFile, "--fence"); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /gateway -> gateway:1/);
  assert.equal((JSON.parse(readFileSync(demo.configFile, "utf8"))).session, "worker:2");
});

test("what is planned and what is written come from one reading of gateway.json: an edit made right after that reading is kept, and named", async (t) => {
  const f = await made(t, { ago: 2 * HOUR }), { renewCase } = await import("../dist/renew-case.js"), edited = JSON.stringify({ ...f.config(), timeoutMs: 20_000 }), { openSync, closeSync } = fs;
  let reading, readings = 0;
  fs.openSync = (path, ...more) => { const fd = openSync(path, ...more); if (path === f.configFile && ++readings === 1) reading = fd; return fd; };
  fs.closeSync = (fd) => { closeSync(fd); if (fd === reading) { reading = undefined; writeFileSync(f.configFile, edited, { mode: 0o600 }); } };
  syncBuiltinESMExports();
  try { await assert.rejects(renewCase({ configFile: f.configFile }), (e) => e.code === "FILE_CHANGED"); }
  finally { Object.assign(fs, { openSync, closeSync }); syncBuiltinESMExports(); }
  assert.ok(readings > 1, "the file was read again before it would be replaced"); assert.equal(readFileSync(f.configFile, "utf8"), edited);
  const again = renew(f.configFile, "--fence"); assert.equal(again.status, 0, again.stderr); assert.equal(f.config().timeoutMs, 20_000);
});

test("the old key files are printed so that a path can't look like a line of the command's own", async () => {
  const { renewedText } = await import("../dist/renew-command.js"), session = (oldKeyFile) => ({ whose: "agent", from: "a:1", to: "a:2", keyFile: "a-2.key", oldKeyFile });
  const said = (first, second) => renewedText({ configFile: "/c/gateway.json", fenced: false, expiresAt: 0, grants: { count: 0, firstEnds: undefined }, sessions: [session(first), session(second)] }).trimEnd().split("\n").slice(-2);
  assert.deepEqual(said("/c/a-1.key", "/c/b-1.key"), ["  /c/a-1.key", "  /c/b-1.key"]);
  if (process.platform !== "win32") assert.deepEqual(said("/my case/a-1.key", "/c/b 1.key"), ["  '/my case/a-1.key'", "  '/c/b 1.key'"]);
  const paths = ["/c/a\nRenewed.key", "/c/b\u{202e}.key"], lines = said(...paths);
  for (const [i, line] of lines.entries()) { const m = /^  (".*") \(written with escapes\)$/.exec(line); assert.ok(m, line); assert.equal(JSON.parse(m[1]), paths[i]); assert.doesNotMatch(line, /\u{202e}/u); }
});

/** Loaded before the command: the replacement of the pinned head fails. The event is in the history by then, and the write is reported as not confirmed. */
const PIN_FAILS = `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module"; const { renameSync } = fs;
fs.renameSync = (from, to) => { if (String(to).endsWith("history.jsonl.head")) throw Object.assign(new Error("synthetic"), { code: "EIO", syscall: "rename" }); return renameSync(from, to); }; syncBuiltinESMExports();`;
for (const [fence, ago] of [[true, 0], [false, 2 * HOUR]]) test(`a first signature that reached the history is never followed by "Nothing was changed" (${fence ? "an old session ended" : "a new session admitted"})`, async (t) => {
  const f = await made(t, { ago }), preload = join(f.root, "pin-fails.mjs"), config = readFileSync(f.configFile, "utf8"), events = readFileSync(f.history, "utf8").length;
  writeFileSync(preload, PIN_FAILS);
  const line = refused(spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, CLI, "renew", "--config", f.configFile, ...(fence ? ["--fence"] : [])], { encoding: "utf8", timeout: 60_000, env: env() }), /The first signature was begun, so the history may have changed/);
  assert.equal(line.code, "WRITE_UNCONFIRMED"); assert.ok(readFileSync(f.history, "utf8").length > events, "the premise: the first event is in the history");
  assert.doesNotMatch(line.detail, /nothing (was|has been)/i); assert.match(line.detail, /gateway\.json was not changed\. To see which sessions are in force, run irontrellis --history <[^>]+> handover <agent>/);
  assert.equal(readFileSync(f.configFile, "utf8"), config); assert.ok(!readdirSync(f.folder).some((n) => n.endsWith("-2.key")), "no key file that nothing names");
  const again = renew(f.configFile, "--fence"); assert.equal(again.status, 0, again.stderr);
});

test("a stop after gateway.json was replaced names a command that shows the new sessions, also for a case without a storage directory", async (t) => {
  const f = await made(t), preload = join(f.root, "read-fails.mjs"); assert.equal(f.config().storage, undefined, "the premise");
  // The new gateway.json is in its place, and reading it back fails.
  writeFileSync(preload, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module"; const { renameSync, openSync } = fs, file = ${JSON.stringify(f.configFile)}; let replaced = false;
fs.renameSync = (from, to) => { renameSync(from, to); if (to === file) replaced = true; }; fs.openSync = (path, ...more) => { if (replaced && path === file) throw Object.assign(new Error("synthetic"), { code: "EIO", syscall: "open" }); return openSync(path, ...more); }; syncBuiltinESMExports();`);
  const line = refused(spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, CLI, "renew", "--config", f.configFile, "--fence"], { encoding: "utf8", timeout: 60_000, env: env() }), /gateway\.json names the new sessions already\./), now = f.config();
  assert.equal(now.session, "worker:2"); assert.equal(now.connector.session, "gateway:2"); assert.doesNotMatch(line.detail, /nothing (was|has been)/i);
  // The command as it is printed, with the names filled in, run for each of the two agents.
  const [, program, words] = /(?:run|with) (irontrellis\S*) (.+?)(?: for each of the two agents| before you start the gateway)\./.exec(line.detail) ?? assert.fail(line.detail), programs = { irontrellis: OWNER_CLI, "irontrellis-mcp-ops": OPS_CLI };
  for (const [agent, session] of [["worker", "worker:2"], ["gateway", "gateway:2"]]) {
    const names = { "<the historyFile of gateway.json>": f.history, "<gateway.json>": f.configFile, "<agent>": agent };
    const r = spawnSync(process.execPath, [programs[program], ...words.match(/<[^>]+>|\S+/g).map((word) => names[word] ?? word)], { encoding: "utf8", timeout: 60_000, env: env() });
    assert.equal(r.status, 0, line.detail + "\n" + r.stderr); assert.match(r.stdout, new RegExp(`\\n  ${session} .* current\\n`)); assert.doesNotMatch(r.stdout, new RegExp(`\\n  ${session} .*not current`)); assert.match(r.stdout, new RegExp(`\\n  ${agent}:1 .*not current`));
  }
  const c = await connect(t, f.configFile); assert.ok(passes(await c.call()), "and the gateway works with them");
});

/** Two exactly-once jobs that were admitted and wait for their anchor report. */
async function twoWaiting(t) {
  const f = await relayStorageFixture(t, { label: "renew" }), g = await f.open();
  assert.equal((await g.run("read_incident", { document: "incident" })).reason, "DELAYED"); assert.equal((await g.run("create_incident_ticket", relayTitle)).reason, "DELAYED"); await g.close();
  return { f, ids: [...f.state().intentAdmissions.keys()] };
}
test("exactly-once jobs that wait under the sessions: --fence says how many and that the owner has to close them, and changes nothing until that number is confirmed", { timeout: 120_000 }, async (t) => {
  const { f, ids } = await twoWaiting(t), folder = dirname(f.configFile), before = tree(folder); assert.equal(ids.length, 2);
  refused(renew(f.configFile), /still in force, until .*Nothing was changed\.$/);
  for (const more of [[], ["--confirm-waiting-jobs", "1"], ["--confirm-waiting-jobs", "3"], ["--json"]]) {
    const r = renew(f.configFile, "--fence", ...more), line = refused(r, /^2 jobs admitted under the present sessions have no result in the history yet\. .*you have to close them one by one\. Nothing was changed\.$/);
    assert.equal(line.code, "INVALID_INPUT"); assert.match(line.nextStep, /with --fence --confirm-waiting-jobs 2\. .*irontrellis-mcp-ops reconcile-fenced --config <gateway\.json> --operation <operation-id>/); assert.equal(r.stdout, ""); assert.deepEqual(tree(folder), before);
  }
  const done = renew(f.configFile, "--fence", "--confirm-waiting-jobs", "2"); assert.equal(done.status, 0, done.stderr);
  const [plan, after] = done.stdout.split("Renewed, signed with your owner key:"); assert.match(plan, /\n2 jobs admitted under these sessions have no result/); for (const id of ids) assert.ok(plan.includes(`\n  ${id}\n`), "each is named before the first signature");
  assert.match(after, /\n2 jobs listed above wait for you now\. For each: look at the provider, then run irontrellis-mcp-ops reconcile-fenced/);
  // What was said is so: the gateway does not go on with them, the owner closes each, and then nothing waits any more.
  const g = await f.open(), again = await g.run("create_incident_ticket", relayTitle); assert.equal(again.dispatchPerformed, false, JSON.stringify(again)); assert.equal(f.countCalls(), 0); await g.close();
  for (const operationId of ids) assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId, providerShowsNoCall: true })).status, "NOT_DISPATCHED_AUTHORITY_LAPSED");
  assert.equal(renew(f.configFile, "--fence").status, 0);
});

test("a renewal with waiting jobs names them in its JSON; with none that waits, or one that has its result, the answer and the texts are as before", { timeout: 120_000 }, async (t) => {
  const { f, ids } = await twoWaiting(t), r = renew(f.configFile, "--fence", "--confirm-waiting-jobs", "2", "--json"); assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).waitingJobs, ids); assert.match(r.stderr, /\n2 jobs admitted under these sessions/);
  const next = renew(f.configFile, "--fence"); assert.equal(next.status, 0, next.stderr); assert.doesNotMatch(next.stdout + next.stderr, /job/i, "they wait for the owner already, so a second renewal takes nothing from them");
  const d = await relayStorageFixture(t, { label: "renewdone" }), g = await d.open(); assert.equal((await g.run("create_incident_ticket", relayTitle)).reason, "DELAYED"); d.persist();
  assert.equal((await g.run("create_incident_ticket", relayTitle)).status, "RESPONSE_RETAINED"); await g.close(); assert.equal(d.state().intentAdmissions.size, 1);
  for (const more of [["--json"], []]) {
    const quiet = renew(d.configFile, "--fence", ...more); assert.equal(quiet.status, 0, quiet.stderr); assert.doesNotMatch(quiet.stdout + quiet.stderr, /job/i);
  }
});

/** Loaded before the command: it stops at its first new key file, after the jobs were counted and before anything is signed, until the row says go. */
const HOLDS = (folder) => `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module"; const { openSync } = fs, at = ${JSON.stringify(join(folder, "held"))}, go = ${JSON.stringify(join(folder, "go"))}; let held = false;
fs.openSync = (path, ...more) => { if (!held && String(path).endsWith(".key") && !fs.existsSync(path)) { held = true; fs.writeFileSync(at, ""); for (let i = 0; i < 2400 && !fs.existsSync(go); i += 1) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); } return openSync(path, ...more); }; syncBuiltinESMExports();`;
/** renew --fence as a process of its own, held there; what is returned lets it go on and gives its answer. */
async function renewHeld(root, config, ...more) {
  writeFileSync(join(root, "holds.mjs"), HOLDS(root));
  const child = spawn(process.execPath, ["--import", pathToFileURL(join(root, "holds.mjs")).href, CLI, "renew", "--config", config, "--fence", ...more], { env: env(), stdio: ["ignore", "pipe", "pipe"] }), r = { stdout: "", stderr: "" };
  for (const name of ["stdout", "stderr"]) child[name].setEncoding("utf8").on("data", (text) => { r[name] += text; });
  const ended = new Promise((done, failed) => { child.on("error", failed); child.on("close", (status) => { r.status = status; done(r); }); });
  while (!existsSync(join(root, "held"))) { assert.equal(child.exitCode, null, r.stdout + r.stderr); await new Promise((done) => setTimeout(done, 25)); }
  return () => { writeFileSync(join(root, "go"), ""); return ended; };
}
for (const [from, to] of [[1, 2], [0, 1], [1, 0]]) test(`a running gateway that brings the waiting jobs from ${from} to ${to} while renew works: it stops before the first signature and names the new number`, { timeout: 120_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: `renewrace${from}${to}` }), g = await f.open(), folder = dirname(f.configFile), root = tracked(mkdtempSync(join(tmpdir(), "it-renew-hold-"))), config = readFileSync(f.configFile, "utf8");
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  if (from === 1) assert.equal((await g.run("create_incident_ticket", relayTitle)).reason, "DELAYED");
  const goOn = await renewHeld(root, f.configFile, ...(from === 0 ? [] : ["--confirm-waiting-jobs", String(from)]));
  if (to === 0) { f.persist(); assert.equal((await g.run("create_incident_ticket", relayTitle)).status, "RESPONSE_RETAINED"); }
  else assert.equal((await g.run(...(from === 1 ? ["read_incident", { document: "incident" }] : ["create_incident_ticket", relayTitle]))).reason, "DELAYED");
  assert.equal(f.state().intentAdmissions.size, Math.max(from, to), "the premise"); const history = readFileSync(f.config.historyFile, "utf8"), keys = readdirSync(folder).filter((n) => n.endsWith(".key"));
  const r = await goOn();
  const line = refused(r, new RegExp(`^the number of waiting jobs has changed meanwhile, from ${from} to ${to}\\b.*Nothing was changed\\.$`)); assert.equal(line.code, "INVALID_INPUT"); assert.equal(r.stdout, "", "no plan was said");
  assert.match(line.nextStep, to === 0 ? /with --fence, without --confirm-waiting-jobs\.$/ : new RegExp(`with --fence --confirm-waiting-jobs ${to}\\. `));
  assert.equal(readFileSync(f.config.historyFile, "utf8"), history, "nothing was signed"); assert.equal(readFileSync(f.configFile, "utf8"), config); assert.deepEqual(readdirSync(folder).filter((n) => n.endsWith(".key")), keys, "no key file that nothing names");
  await g.close(); const again = renew(f.configFile, "--fence", ...(to === 0 ? [] : ["--confirm-waiting-jobs", String(to)])); assert.equal(again.status, 0, again.stderr);
});

/** A per-call case that records its calls; `call(lost)` makes one, answered or with its reply lost, and gives its operation id. */
async function recordedCalls(t) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-renew-calls-"))); t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const demo = await createDemoCase(join(root, "case"), { mode: "per-call", recordCalls: true }), control = join(demo.directory, "tickets.control.json"); demo.owner.close();
  const call = async (lost) => {
    if (lost) writeFileSync(control, JSON.stringify({ crash: true }), { mode: 0o600 });
    const g = await createGateway({ ...demo.config, local: demo.local, connectorSigner: demo.connectorSigner });
    try { const r = await g.run(g.tools().map((tool) => tool.name).find((name) => /ticket/.test(name)), { title: "Synthetic" }); assert.equal(r.status, lost ? "OUTCOME_UNKNOWN" : "FORWARDED", JSON.stringify(r)); return r.operationId; }
    finally { await g.close(); rmSync(control, { force: true }); }
  };
  return { root, folder: demo.directory, configFile: demo.configFile, history: demo.local.historyFile, call, demo };
}
/** Every irontrellis command a text names, run with its names filled in: none may refuse. */
function runNamed(text, names) {
  const programs = { irontrellis: OWNER_CLI, "irontrellis-mcp-ops": OPS_CLI, "irontrellis-mcp-gateway": CLI };
  return [...text.matchAll(/\b(irontrellis(?:-mcp-\w+)?)((?: (?:<[^>]+>|[^\s<>]*[^\s<>.:,]))+)/g)].map(([said, program, words]) => {
    const r = spawnSync(process.execPath, [programs[program], ...words.match(/<[^>]+>|\S+/g).map((word) => names[word] ?? word)], { encoding: "utf8", timeout: 60_000, env: env() });
    assert.equal(r.status, 0, said + "\n" + r.stderr); return { said, stdout: r.stdout };
  });
}
test("recorded per-call calls: one whose reply was lost is named as a call without a recorded outcome, nothing is asked, and the command named for it works", { timeout: 120_000 }, async (t) => {
  const f = await recordedCalls(t), answered = await f.call(false), lost = await f.call(true), before = tree(f.folder);
  const line = refused(renew(f.configFile, "--fence", "--confirm-waiting-jobs", "1"), /mode "per-call", so there is nothing to confirm .*Nothing was changed\.$/); assert.equal(line.code, "INVALID_INPUT"); assert.equal(line.nextStep, "Run the command again without --confirm-waiting-jobs."); assert.deepEqual(tree(f.folder), before);
  const r = renew(f.configFile, "--fence"); assert.equal(r.status, 0, r.stderr); assert.equal(r.stderr, "");
  assert.match(r.stdout, new RegExp(`\\n1 call whose outcome isn't recorded in the history, made under these sessions\\. .*:\\n  ${lost}\\nLook at the provider for a call of that time and content`)); assert.ok(!r.stdout.includes(answered), "the answered one is not named");
  assert.match(r.stdout, /No command closes such a call: it stays in the history\nwith its outcome unknown\./); assert.doesNotMatch(r.stdout, /\bjobs?\b|let the gateway finish|reconcile|confirm/i);
  assert.ok(r.stdout.indexOf(lost) < r.stdout.indexOf("Renewed, signed"), "said before the first signature");
  const ran = runNamed(r.stdout, { "<the historyFile of gateway.json>": f.history, "<call-id>": lost }); assert.equal(ran.length, 1, "one command is named"); assert.match(ran[0].said, / why --intent /);
  assert.match(ran[0].stdout, /worker: create_ticket on queue:incident at \d{4}-\d\d-\d\dT/, "the time, the action and on what");
  assert.equal(stateOf(f.history).admissionLapses.size, 0, "the call is as it was"); assert.equal(stateOf(f.history).intentOutcomeStates.has(lost), false);
  const next = renew(f.configFile, "--fence"); assert.equal(next.status, 0, next.stderr); assert.doesNotMatch(next.stdout, /outcome|\bjobs?\b/i, "it was made under earlier sessions");
});

test("recorded per-call calls that were all answered: a renewal says nothing about them", { timeout: 120_000 }, async (t) => {
  const f = await recordedCalls(t), ids = [await f.call(false), await f.call(false)], r = renew(f.configFile, "--fence"); assert.equal(stateOf(f.history).intentAdmissions.size, 2, "the premise"); assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.stdout + r.stderr, /outcome|\bjobs?\b|reconcile|confirm/i); for (const id of ids) assert.ok(!r.stdout.includes(id)); assert.deepEqual(runNamed(r.stdout, {}), [], "no command is named");
  const json = renew(f.configFile, "--fence", "--json"); assert.equal(json.status, 0, json.stderr); assert.match(JSON.parse(json.stdout).afterARestore, /^If this history was restored from a backup, keep the client stopped\..*Do not repeat calls to rebuild usage\./); for (const field of ["waitingJobs", "callsWithoutOutcome"]) assert.equal(field in JSON.parse(json.stdout), false);
});

test("a recorded call whose reply is lost while renew works does not stop the renewal, and is named too", { timeout: 120_000 }, async (t) => {
  const f = await recordedCalls(t), first = await f.call(true), root = join(f.root, "hold"); mkdirSync(root); const goOn = await renewHeld(root, f.configFile, "--json"), second = await f.call(true), r = await goOn();
  assert.equal(r.status, 0, r.stderr); const said = JSON.parse(r.stdout); assert.deepEqual(said.callsWithoutOutcome, [first, second]); assert.equal("waitingJobs" in said, false); assert.match(r.stderr, /\n2 calls whose outcome isn't recorded/);
});

const CALL_LASTS = 8_000; // longer than a renewal; the gateway's own limit is set above it, or the call would end as unknown without any renewal
for (const during of [false, true]) test(`a recorded call that is still running ${during ? "when renew --fence ends its session gets its answer, its outcome is not recorded, and the text says so" : "and no renewal (the control): it gets its answer, and its outcome is recorded"}`, { timeout: 120_000 }, async (t) => {
  const f = await recordedCalls(t), { demo } = f; writeFileSync(join(f.folder, "tickets.control.json"), JSON.stringify({ delay: CALL_LASTS }), { mode: 0o600 });
  const g = await createGateway({ ...demo.config, local: demo.local, connectorSigner: demo.connectorSigner, timeoutMs: 30_000 }); let ended = false, answer;
  try {
    const pending = g.run(g.tools().map((tool) => tool.name).find((name) => /ticket/.test(name)), { title: "Synthetic" }).finally(() => { ended = true; });
    while (!existsSync(join(f.folder, "tickets.calls.jsonl"))) { assert.equal(ended, false, "the call reaches the provider"); await new Promise((done) => setTimeout(done, 25)); }
    if (during) {
      const root = join(f.root, "hold"); mkdirSync(root); const r = await (await renewHeld(root, f.configFile))(); assert.equal(r.status, 0, r.stderr); assert.equal(ended, false, "the premise: the call is still running after the renewal");
      const [id] = stateOf(f.history).intentAdmissions.keys(); assert.ok(r.stdout.includes(`\n  ${id}\n`), r.stdout);
      assert.match(r.stdout, /For a call whose reply was lost the renewal changes nothing\. A call that is still running gets its answer, but\nits outcome is no longer recorded, because its session ends here\./);
    }
    answer = await pending;
  } finally { await g.close(); }
  assert.equal(answer.status, "FORWARDED", JSON.stringify(answer)); assert.match(JSON.stringify(answer.upstreamResult), /Created local ticket 1/, "the caller has the answer");
  const state = stateOf(f.history), recorded = state.intentConsumptions.has(answer.operationId) || state.intentOutcomeStates.has(answer.operationId); assert.ok(state.intentAdmissions.has(answer.operationId)); assert.equal(recorded, !during);
});

test("--confirm-waiting-jobs is a number above 0, given once, and only with --fence", async (t) => {
  const f = await made(t), before = tree(f.folder);
  for (const [more, says] of [[["--fence", "--confirm-waiting-jobs"], /needs the number/], [["--fence", "--confirm-waiting-jobs", "0"], /needs the number/], [["--fence", "--confirm-waiting-jobs", "all"], /needs the number/],
    [["--fence", "--confirm-waiting-jobs", "1", "--confirm-waiting-jobs", "1"], /given twice/], [["--confirm-waiting-jobs", "1"], /goes with --fence/]]) { assert.equal(refused(renew(f.configFile, ...more), says).code, "USAGE"); assert.deepEqual(tree(f.folder), before); }
});

test("a job the owner closed while its session was still in force does not wait any more", { timeout: 120_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: "renewclosed" }), g = await f.open(); assert.equal((await g.run("create_incident_ticket", relayTitle)).reason, "DELAYED"); await g.close();
  refused(renew(f.configFile, "--fence"), /^1 job admitted under the present sessions has no result in the history yet\. .*you have to close it\. Nothing was changed\.$/);
  // Another case of the same history: its two agents are others, so its renewal takes nothing from this job and does not ask.
  const other = { ...JSON.parse(readFileSync(f.configFile, "utf8")) }, file = join(dirname(f.configFile), "other.json"), named = {};
  for (const agent of ["other", "door"]) { const pair = generateKeyPair("ed25519", agent), keyFile = join(dirname(f.configFile), agent + ".key"); writeFileSync(keyFile, pair.privateKey + "\n", { mode: 0o600 });
    await f.owner.createAgent({ id: agent }); await f.owner.admitRuntime({ agent, session: agent + ":1", epoch: 1, key: "key:" + agent, credential: pair.credential, expiresAt: Date.now() + HOUR }); named[agent] = { session: agent + ":1", keyFile }; }
  writeFileSync(file, JSON.stringify({ ...other, ...named.other, connector: named.door }), { mode: 0o600 });
  const beside = renew(file, "--fence"); assert.equal(beside.status, 0, beside.stderr); assert.doesNotMatch(beside.stdout, /job/i);
  await f.owner.prohibit({ id: "stop", actions: ["create-ticket"], resources: ["queue:incident"], global: true });
  const key = f.config.keyFile, away = key + ".away"; renameSync(key, away);
  try { assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, providerShowsNoCall: true })).status, "NOT_DISPATCHED_AUTHORITY_LAPSED"); } finally { renameSync(away, key); }
  const r = renew(f.configFile, "--fence"); assert.equal(r.status, 0, r.stderr); assert.doesNotMatch(r.stdout, /job/i);
});

test("the sessions of a history migrated from format 1 that have no end date are not in force: renew admits new ones without --fence, Core refuses the old ones, and the new ones ask for --fence", async (t) => {
  const { createLocalAttemptOwner, createLocalDomain, loadOwnerKeyFile, migrateHistory, signControlEvent, TRELLIS_FORMAT } = await import("@ramex-labs/irontrellis");
  const { FORMAT1_TEST_TOOLING, openHistoryStoreInternal } = await import("@ramex-labs/irontrellis/internal-format1");
  const f = await made(t, { granted: false }), config = f.config(), at = Date.now(), old = { format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true };
  const source = join(f.root, "format1.jsonl"), history = join(f.folder, "old.jsonl"), who = { owner: config.owner, controller: config.controller };
  const writer = await createLocalAttemptOwner({ historyFile: source, domain: createLocalDomain(old), ...who, now: () => at, ...old });
  try { for (const id of ["worker", "gateway"]) await writer.createAgent({ id }); } finally { writer.close(); }
  const present = stateOf(config.historyFile).runtimeSessions, signer = loadOwnerKeyFile(source + ".owner-key.json"), format1 = openHistoryStoreInternal(source, { signer, witness: false, readOnlyFormats: false });
  try {
    for (const agentId of ["worker", "gateway"]) {
      const s = present.get(agentId + ":1");
      format1.append(await signControlEvent(signer, { id: "event:" + agentId, type: "RUNTIME_SESSION_ADMITTED", timestamp: at, data: { sessionId: s.id, agentId, controllerId: config.controller,
        controlEpoch: 1, credentialKeyId: s.credentialKeyId, credentialScheme: s.credentialScheme, credentialPublicKey: s.credentialAddressKey } }, format1.state().genesis.domain, format1.head(), "sha256"));
    }
  } finally { format1.close(); }
  assert.deepEqual([...(await migrateHistory({ source, target: history, now: () => at })).sessionsWithoutExpiry], ["gateway:1", "worker:1"]);
  const state = stateOf(history);
  writeFileSync(f.configFile, JSON.stringify({ ...config, historyFile: history, historyId: state.eventHistoryHashes[0], domain: state.genesis.domain }), { mode: 0o600 });
  await owned(f.config(), (o) => o.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: at + 5 * HOUR }));
  const before = f.config(), r = renew(f.configFile);
  assert.equal(r.status, 0, r.stderr); assert.doesNotMatch(r.stdout, /It first ends every session/);
  assert.deepEqual([f.config().session, f.config().connector.session], ["worker:2", "gateway:2"]);
  assert.ok(stateOf(history).runtimeSessions.get("worker:2").expiresAt > at);
  // Nothing fenced the old sessions (the epoch is the same), and they still can't act: Core refuses the call. The new one, with the same grant, can.
  assert.equal(stateOf(history).agents.get("worker").currentControlEpoch, 1);
  const oldFile = join(f.folder, "gateway-old.json"); writeFileSync(oldFile, JSON.stringify(before), { mode: 0o600 });
  const withOld = await connect(t, oldFile), answer = await withOld.call(); await withOld.close();
  assert.equal(answer.reason, "RUNTIME_NOT_CURRENT", answer.text); assert.ok(!passes(answer));
  const withNew = await connect(t, f.configFile), done = await withNew.call(); await withNew.close(); assert.ok(passes(done), done.text);
  // A session with an end date in the future: renew asks for --fence, as before.
  const now = f.config(); refused(renew(f.configFile), /still in force, until /); assert.deepEqual(f.config(), now);
});

test("under a policy that asks for two owner signatures renew refuses before the first one, also when ending the sessions needs only one; nothing is changed", { timeout: 120_000 }, async (t) => {
  for (const policy of [{ threshold: 2 }, { threshold: 2, byType: { CONTROL_EPOCH_ADVANCED: 1 } }]) {
    const f = await madeByTwo(t, policy), before = tree(f.root), line = refused(renew(f.configFile, "--fence"), /asks for 2 owner signatures, and this command can make only one.*Nothing was changed\.$/);
    assert.equal(line.code, "CONTROL_AUTHORIZATION_INVALID"); assert.deepEqual(tree(f.root), before);
    const running = await connect(t, f.configFile); assert.ok(passes(await running.call()), "the present sessions still work"); await running.close();
  }
});

test("the commands that renew prints for several owners, run as printed and co-signed, give the gateway new sessions with the same permission", { timeout: 180_000 }, async (t) => {
  const f = await madeByTwo(t, { threshold: 2 }), { nextStep } = refused(renew(f.configFile, "--fence", "--expires", "+2h"), /asks for 2 owner signatures/);
  const commands = [...nextStep.matchAll(/\(\d\) irontrellis (.*?)(?= \(\d\) irontrellis | \(\d\) write into gateway\.json )/g)].map((m) => m[1].replace("<private-directory>", f.cosign).split(" "));
  assert.equal(commands.length, 4, nextStep);
  const seen = new Set();
  for (const args of commands) {
    const child = spawn(process.execPath, [OWNER_CLI, ...args, "--cosign-timeout", "40s"], { env: env(), stdio: ["ignore", "ignore", "pipe"] }); let said = "";
    child.stderr.on("data", (chunk) => { said += chunk; });
    const ended = new Promise((resolve) => { child.once("exit", resolve); });
    let asked;
    for (let i = 0; i < 400 && asked === undefined && child.exitCode === null; i += 1) { await new Promise((resolve) => { setTimeout(resolve, 100); }); asked = readdirSync(f.cosign).find((n) => n.endsWith(".prepared.json") && !seen.has(n)); }
    assert.ok(asked !== undefined, said); seen.add(asked);
    const signed = spawnSync(process.execPath, [OWNER_CLI, "cosign", join(f.cosign, asked), "--key", f.second, "--yes"], { encoding: "utf8", timeout: 60_000, env: env() });
    assert.equal(signed.status, 0, signed.stderr); assert.equal(await ended, 0, said);
  }
  const named = JSON.parse(/\(\d\) write into gateway\.json (\{.*\}), and restart the MCP client/.exec(nextStep)[1]);
  writeFileSync(f.configFile, JSON.stringify({ ...JSON.parse(readFileSync(f.configFile, "utf8")), ...named }), { mode: 0o600 });
  const client = await connect(t, f.configFile), done = await client.call(); await client.close(); assert.ok(passes(done), done.text);
});
