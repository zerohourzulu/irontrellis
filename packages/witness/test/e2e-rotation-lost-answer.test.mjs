// End to end, real command line and real witness: a server in front of the witness gives up (504) while the witness still works on
// the key change that `irontrellis owner rotate-key` delivered. The witness shows the old head until it has stored it. The command
// says that the outcome is unknown and keeps both keys; the next owner command finishes that one key change, whether the witness
// stores the first delivery before it or after it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmodSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { openOwner, runHook } from "../../hooks/dist/hook.js";
import { PROTOCOLS } from "../../hooks/dist/protocols/index.js";
import { validateConfig } from "../../hooks/dist/config.js";
import { renewConnector } from "../../hooks/dist/connector-renewal.js";
import { cliFor, core, diskHead, freshProcess, diskState, historyIdOf, scratch, startProxy, startWitnessServer, witnessLatest } from "./e2e-harness.mjs";

const T = { timeout: 300_000 }, OPS_BIN = fileURLToPath(new URL("../../mcp-gateway/dist/ops-cli.js", import.meta.url));
const GATEWAY_BIN = fileURLToPath(new URL("../../mcp-gateway/dist/cli.js", import.meta.url)), NOTES_SERVER = fileURLToPath(new URL("../../mcp-gateway/test/support/notes-server.mjs", import.meta.url));
const CLOSED_STEP = "Run irontrellis witness sync again. If a witness keeps replying without deciding this key change, ask its operator to fix the problem first. Do not use irontrellis owner rotate-key --emergency here. With checks before reads, a refused key change can leave the history locked even after service returns (known issue 171).";
const staged = (history) => ["rotation", "owner-key", "owner-next-key"].map((name) => `${history}.${name}.pending.json`);
const typesAfter = (h) => diskState(h.history).events.slice(h.before.position + 1).map((event) => event.type);

/** rotate-key whose deliveries get a 504; `land` gives the witness the first one. */
async function gatewayTimeout(t, { prepare, init = [], change = ["owner", "rotate-key"] } = {}) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "lost-answer.witness" }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, ...init]);
  await cli.ok(["agent", "create", "agent:1"]);
  await prepare?.({ history, cli, server, proxy });
  await cli.ok(["witness", "sync"]);
  const before = diskHead(history), keyFile = core.ownerKeyPathFor(history), inForce = readFileSync(keyFile, "utf8"), held = [];
  const noAnswer = (request) => {
    if (request.method !== "POST" || !request.path.endsWith("/key-events")) return undefined;
    held.push(request);
    return { status: 504, headers: { "content-type": "text/html" }, body: "<html>504 Gateway Time-out</html>" };
  };
  proxy.before = noAnswer;
  const rotated = await cli(change, { json: true });
  proxy.before = undefined;
  assert.deepEqual([rotated.code, rotated.json.error?.context?.reason], [1, "ROTATION_OUTCOME_UNKNOWN"], rotated.stdout);
  assert.match(rotated.json.error.message, /^The owner key change was prepared and sent, but no bound witness confirmed it, and at least one may still record it: its outcome is unknown\./);
  assert.equal(rotated.json.error.nextStep, "Run irontrellis witness sync when the witnesses answer. Check the result before doing anything else. Do not start another rotation.");
  assert.deepEqual(diskHead(history), before);
  assert.equal(readFileSync(keyFile, "utf8"), inForce, "the owner key in force, byte for byte");
  assert.deepEqual(staged(history).map((path) => existsSync(path)), [true, change[1] === "rotate-key", true], "the prepared record and the new keys are kept");
  assert.deepEqual((await witnessLatest(server, historyIdOf(history))).position, before.position, "guard: the witness shows the old head");
  const newKey = existsSync(staged(history)[1]) ? JSON.parse(readFileSync(staged(history)[1], "utf8")).keyId : undefined;
  const land = async () => (await fetch(new URL(held[0].url, server.url), { method: "POST", headers: { "content-type": "application/json" }, body: held[0].body })).status;
  return { history, cli, server, proxy, noAnswer, before, newKey, land };
}
async function finished(h, types) {
  assert.deepEqual(typesAfter(h), types);
  assert.ok(staged(h.history).every((path) => !existsSync(path)), "nothing is left over");
  assert.equal(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId, h.newKey);
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
  const verdict = await h.cli(["verify"], { json: true });
  assert.equal(verdict.code, 0, verdict.stdout);
}

test("rotate-key, the witness stores the key change after the 504: the next owner command completes it", T, async (t) => {
  const h = await gatewayTimeout(t);
  assert.equal(await h.land(), 201);
  await h.cli.ok(["agent", "create", "agent:after"]);
  await h.cli.ok(["status"]);
  await finished(h, ["OWNER_KEYS_ROTATED", "AGENT_CREATED"]);
});

test("rotate-key, the next owner command comes first: it delivers the same key change again and completes it; the first delivery, stored late, is no second one and no fork", T, async (t) => {
  const h = await gatewayTimeout(t);
  await h.cli.ok(["agent", "create", "agent:after"]);
  assert.equal(await h.land(), 200);
  await h.cli.ok(["agent", "create", "agent:later"]);
  await h.cli.ok(["status"]);
  await finished(h, ["OWNER_KEYS_ROTATED", "AGENT_CREATED", "AGENT_CREATED"]);
});

test("rotate-key with an unknown outcome, then a new key file is deleted: the next owner command drops the key change and says on standard error what a later WITNESS_AHEAD would mean", T, async (t) => {
  const h = await gatewayTimeout(t);
  rmSync(staged(h.history)[1]);
  const done = await h.cli(["agent", "create", "agent:after"], { json: true });
  assert.deepEqual([done.code, typesAfter(h)], [0, ["AGENT_CREATED"]], done.stdout + done.stderr);
  assert.match(done.stderr, /the owner key change prepared at position \d+ was discarded: its staged owner key file .* is gone\. A witness may still record it from an earlier delivery; a later WITNESS_AHEAD may concern this key change/);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  assert.equal(await h.land(), 409, "the history went on: the late delivery is no fork");
});

test("a new key file is gone, witness sync drops the key change, and the witness stores the delivery after all: the refusal does not send the operator looking for a copy that never was", T, async (t) => {
  const h = await gatewayTimeout(t);
  rmSync(staged(h.history)[1]);
  const sync = await h.cli.ok(["witness", "sync"]);
  assert.match(sync.stderr, /a later WITNESS_AHEAD may concern this key change/);
  assert.equal(await h.land(), 201);
  const ahead = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.deepEqual([ahead.code, ahead.json.error.code, ahead.json.error.context.reason], [1, "ROLLBACK_DETECTED", "WITNESS_AHEAD"], ahead.stdout);
  assert.match(ahead.json.error.message, /If an owner key change was dropped here shortly before because its new key file was gone, the witness may hold that change\. Then no copy has this head, and going on without that witness \(irontrellis witness remove --accept-loss\) gives up its protection: a separate owner decision\./);
});

test("while no answer comes, writes are refused for the unfinished key change, witness sync does not say that all is in step, and everything is kept", T, async (t) => {
  const h = await gatewayTimeout(t);
  h.proxy.before = h.noAnswer;
  const refused = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.deepEqual([refused.code, refused.json.error.code, refused.json.error.context.reason], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING"], refused.stdout);
  assert.match(refused.json.error.message, /^An owner key change was prepared here and is not finished: a bound witness may have recorded it already/);
  assert.match(refused.json.error.message, /A witness answered questions and gave no decision on this key change\./);
  assert.equal(refused.json.error.nextStep, CLOSED_STEP);
  const sync = await h.cli(["witness", "sync"], { json: true });
  assert.deepEqual([sync.code, sync.json.synced, sync.json.error.code], [1, false, "WITNESS_UNAVAILABLE"], sync.stdout);
  assert.match(sync.json.error.message, /^the owner key change prepared here for position \d+ is still pending\. .* answered questions and gave no decision on it/);
  assert.deepEqual([typesAfter(h), staged(h.history).every((path) => existsSync(path))], [[], true]);
  h.proxy.before = undefined;
  await h.cli.ok(["witness", "sync"]);
  await finished(h, ["OWNER_KEYS_ROTATED"]);
});

for (const recorded of [false, true]) {
  test(`rotate-key with an unknown outcome${recorded ? " that the witness recorded" : ""}, then a new key file cannot be used: owner commands name the file and change nothing; put right, the key change is completed`, { ...T, skip: process.platform === "win32" ? "POSIX modes" : false }, async (t) => {
    const h = await gatewayTimeout(t), path = staged(h.history)[1];
    if (recorded) assert.equal(await h.land(), 201);
    chmodSync(path, 0o644);
    for (const args of [["agent", "create", "agent:refused"], ["owner", "rotate-key"]]) {
      const { code, json, stdout } = await h.cli(args, { json: true });
      assert.deepEqual([code, json.error.code, json.error.context.reason, json.error.context.keyFile, json.error.context.keyFileGone], [1, ...(recorded ? ["ROLLBACK_DETECTED", "WITNESS_AHEAD"] : ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]), path, false], stdout);
      assert.match(json.error.message, /IronTrellis cannot confirm or use a new key file that belongs to it \(its permissions, its owner or its content\)/);
      assert.equal(json.error.nextStep, `Put ${JSON.stringify(path)} right (its own content, mode 0600, owned by the user that runs IronTrellis), then run irontrellis witness sync.${recorded ? "" : " If it is beyond repair, move it to a private folder and keep it there, then run irontrellis witness sync when every witness answers: it drops this key change, and the key in force stays."}`); // a witness holds it: no way that would drop it
    }
    const sync = await h.cli(["witness", "sync"], { json: true });
    assert.equal(sync.code, 1, sync.stdout);
    assert.ok(JSON.stringify(sync.json.error).includes(path), sync.stdout);
    assert.deepEqual([typesAfter(h), staged(h.history).every((file) => existsSync(file))], [[], true]);
    chmodSync(path, 0o600);
    await h.cli.ok(["witness", "sync"]);
    await h.cli.ok(["agent", "create", "agent:after"]);
    await finished(h, ["OWNER_KEYS_ROTATED", "AGENT_CREATED"]);
  });
}

test("the witness recorded the key change and a new key file is gone: the refusal says so instead of a cut-off history, and the way out it names works", T, async (t) => {
  const h = await gatewayTimeout(t), path = staged(h.history)[1];
  assert.equal(await h.land(), 201);
  rmSync(path);
  const { code, json, stdout } = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.deepEqual([code, json.error.code, json.error.context.reason, json.error.context.keyFileGone], [1, "ROLLBACK_DETECTED", "WITNESS_AHEAD", true], stdout);
  assert.match(json.error.message, /a new key file that belongs to it is gone, so it is not taken over: nobody would hold that key\. No event was removed\./);
  assert.ok(json.error.nextStep.includes(JSON.stringify(path)) && json.error.nextStep.endsWith(`irontrellis witness remove ${h.proxy.url} --accept-loss --reason <text>.`), json.error.nextStep);
  await h.cli.ok(["witness", "remove", h.proxy.url, "--accept-loss", "--reason", "the new key is lost"]);
  await h.cli.ok(["agent", "create", "agent:after"]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("a new key file is gone and the witness gives no answer yet: the step says to put it back or to wait, never to give up the witness; when the witness answers, the change is dropped", T, async (t) => {
  const h = await gatewayTimeout(t), path = staged(h.history)[1];
  rmSync(path);
  h.proxy.down = true;
  const refused = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.equal(refused.code, 1, refused.stdout);
  assert.ok(!refused.stdout.includes("--accept-loss"), refused.stdout);
  const sync = await h.cli(["witness", "sync"], { json: true });
  assert.ok(sync.code === 1 && !sync.stdout.includes("--accept-loss"), sync.stdout);
  h.proxy.down = false;
  await h.cli.ok(["agent", "create", "agent:after"]);
  assert.deepEqual([typesAfter(h), staged(h.history).some((file) => existsSync(file))], [["AGENT_CREATED"], false]);
});

test("the witness answers questions and never lets this key change through: rotate-key --emergency records the prepared change, and the witness gets it later", T, async (t) => {
  const h = await gatewayTimeout(t);
  h.proxy.before = (request) => request.method === "POST" && request.path.endsWith("/key-events") ? { status: 403, body: "<html>403</html>", headers: { "content-type": "text/html" } } : undefined;
  const stuck = await h.cli(["witness", "sync"], { json: true });
  assert.equal(stuck.code, 1, stuck.stdout);
  assert.ok(stuck.json.error.message.endsWith(CLOSED_STEP), stuck.json.error.message);
  await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the witness never answers"], { json: true });
  assert.equal(typesAfter(h)[0], "OWNER_KEYS_ROTATED");
  assert.equal(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId, h.newKey);
  h.proxy.before = undefined;
  await h.cli.ok(["witness", "sync"]);
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
});

for (const closed of [true, false]) {
  test(`no witness decides on a kept key change ${closed ? "and the history asks its witnesses before every read: no step names rotate-key --emergency as a way" : "with --no-require-on-open: every step names rotate-key --emergency"}`, T, async (t) => {
    const h = await gatewayTimeout(t, closed ? {} : { init: ["--no-require-on-open", "--reason", "the witness is asked later"] });
    h.proxy.before = h.noAnswer;
    const again = closed ? CLOSED_STEP : "Run irontrellis witness sync again. If a witness keeps answering without a decision on this key change, ask its operator why, or run irontrellis owner rotate-key --emergency: it records the prepared change here without that witness, which accepts statements by the retired key until it records the change too.";
    for (const args of [["agent", "create", "agent:refused"], ["owner", "rotate-key"]]) {
      const { code, json, stdout } = await h.cli(args, { json: true });
      assert.deepEqual([code, json.error.code, json.error.context.reason, json.error.context.requireOnOpen, json.error.nextStep], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING", closed ? true : undefined, again], stdout);
    }
    const sync = await h.cli(["witness", "sync"], { json: true });
    assert.equal(sync.code, 1, sync.stdout);
    assert.ok(sync.json.error.message.endsWith(again), sync.json.error.message);
    assert.deepEqual([typesAfter(h), staged(h.history).every((path) => existsSync(path))], [[], true]);
    h.proxy.before = undefined;
    await h.cli.ok(["witness", "sync"]);
    await finished(h, ["OWNER_KEYS_ROTATED"]);
  });
}

/** Everything of this product that opens the history with the owner key and without a person before it. */
const unattended = {
  "the hook": async (h) => {
    const owner = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
    try {
      if (owner.witnessStatus().checkRequired) await owner.checkWitnesses();
      await owner.createAgent({ id: "agent:hook" });
      await owner.flush();
    } finally { owner.close(); }
  },
  "a connector renewal": (h) => renewConnector({ history: h.history, historyId: historyIdOf(h.history), agent: "hooks:trial" }, () => Date.now(), () => {}),
};
for (const [who, act] of Object.entries(unattended)) for (const recorded of [false, true]) {
  test(`${who} leaves an unfinished key change alone${recorded ? " that the witness recorded" : ""}: refused, nothing sent, nothing written, nothing removed; witness sync settles it`, T, async (t) => {
    const h = await gatewayTimeout(t, { prepare: async ({ history }) => {
      const owner = core.openLocalOwner({ historyFile: history, owner: "ops", controller: "ops", domain: diskState(history).genesis.domain, now: () => Date.now() }), at = Date.now(), session = `hooks:trial:${at}`;
      await owner.createAgent({ id: "hooks:trial" });
      await owner.admitRuntime({ session, agent: "hooks:trial", epoch: 1, key: session, credential: core.generateKeyPair("ed25519", session).credential, expiresAt: at + 60_000 });
      await owner.flush();
      owner.close();
    } });
    if (recorded) assert.equal(await h.land(), 201);
    const kept = staged(h.history).map((path) => readFileSync(path, "utf8")), before = readFileSync(h.history), posts = () => h.proxy.log.filter((line) => line.startsWith("POST ")).length, sent = posts();
    freshProcess();
    await assert.rejects(act(h), (error) => { assert.deepEqual([error.code, error.detail?.reason], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"], String(error?.stack)); return true; });
    assert.deepEqual([staged(h.history).map((path) => readFileSync(path, "utf8")), readFileSync(h.history), posts()], [kept, before, sent]);
    await h.cli.ok(["witness", "sync"]);
    await finished(h, ["OWNER_KEYS_ROTATED"]);
    await h.cli.ok(["agent", "create", "agent:after"]); // an answer of the witness, sealed by the new key: a connector renewal asks for none itself
    freshProcess();
    await act(h);
  });
}

/** A program of ours beside this process. Never spawnSync: the proxy in front of the witness answers from this process. */
const program = (args, options = {}) => new Promise((resolve) => execFile(process.execPath, args, { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, timeout: 120_000, ...options },
  (error, stdout, stderr) => resolve({ status: error === null ? 0 : error.code ?? "killed", stdout, stderr, all: stdout + stderr })));
const opsRevoke = (h, authority) => program([OPS_BIN, "revoke", "--history", h.history, "--authority", authority]);
const revoked = (h) => diskState(h.history).events.filter((event) => event.type === "AUTHORITY_REVOKED").map((event) => event.data.authorityId).sort();
const twoGrants = async ({ cli }) => { for (const id of ["grant:cli", "grant:ops"]) await cli.ok(["grant", id, "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", "+1d"]); };
/** A revocation by the command line and by irontrellis-mcp-ops, both refused for the unfinished key change; `way`: what both say for one that cannot wait. */
async function revokeRefused(h, way) {
  const refused = await h.cli(["revoke", "grant:cli"], { json: true });
  assert.deepEqual([refused.code, refused.json.error.context.reason], [1, "ROTATION_PENDING"], refused.stdout);
  assert.match(refused.json.error.nextStep, way);
  const other = await opsRevoke(h, "grant:ops"), said = JSON.parse(other.stderr.trim().split("\n").at(-1));
  assert.equal(other.status, 2, other.stderr);
  assert.equal(other.stdout, "");
  assert.match(other.stderr, /"reason":\s*"WITNESS_UNAVAILABLE"/);
  assert.deepEqual([said.reason, said.errorReason], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"], other.stderr);
  assert.match(said.detail, /^An owner key change of this history is not finished, and every other write waits for it\. Nothing was revoked\./);
  assert.match(said.nextStep, way);
  assert.deepEqual(typesAfter(h), []);
}

test("a revocation while a key change is open and the witness is silent, in a history that asks its witness before writes only: refused, and the way both refusals name works without the witness", T, async (t) => {
  const h = await gatewayTimeout(t, { prepare: twoGrants, init: ["--no-require-on-open", "--reason", "the row"] });
  h.proxy.down = true;
  await revokeRefused(h, /If it can't wait for them \(a revocation\), run irontrellis owner rotate-key --emergency first: it records the prepared key change here without their answer\./);
  await h.cli(["owner", "rotate-key", "--emergency", "--reason", "a revocation can't wait"], { json: true });
  assert.equal(typesAfter(h)[0], "OWNER_KEYS_ROTATED");
  assert.equal(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId, h.newKey);
  const cli = await h.cli(["revoke", "grant:cli"], { json: true }), done = await opsRevoke(h, "grant:ops");
  assert.deepEqual(revoked(h), ["grant:cli", "grant:ops"], `${cli.stdout}\n${done.stdout}\n${done.stderr}`);
  h.proxy.down = false;
  await h.cli.ok(["witness", "sync"]);
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("the same in a history that asks its witness before every read (the default): both refusals say that no owner command works without it, and to stop the agent's programs; with the witness back the revocation goes through", T, async (t) => {
  const h = await gatewayTimeout(t, { prepare: async (at) => {
    await twoGrants(at);
    await at.cli.ok(["witness", "add", at.proxy.url, "--verifier-key", at.server.verifierKey, "--token", at.server.token, "--require-on-open", "--cache-ms", "600000"]); // its last answer opens the history for ten minutes
  } });
  h.proxy.down = true;
  await revokeRefused(h, /This history takes no owner command without its witnesses, revocations included\. If a revocation can't wait for them, stop the programs that act for the agent\.$/);
  h.proxy.down = false;
  const cli = await h.cli(["revoke", "grant:cli"], { json: true }), done = await opsRevoke(h, "grant:ops");
  assert.deepEqual(revoked(h), ["grant:cli", "grant:ops"], `${cli.stdout}\n${done.stdout}\n${done.stderr}`);
  assert.equal(typesAfter(h)[0], "OWNER_KEYS_ROTATED", "the key change first, by the revocation itself");
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("the record of an unfinished key change with a field of a later release: every owner command is refused and says what to do, and nothing is removed; the record back as it was, witness sync settles it", T, async (t) => {
  const h = await gatewayTimeout(t), path = staged(h.history)[0], sealed = readFileSync(path, "utf8");
  writeFileSync(path, JSON.stringify({ ...JSON.parse(sealed), laterField: 1 }));
  const files = staged(h.history).map((name) => readFileSync(name, "utf8"));
  for (const command of [["agent", "create", "agent:refused"], ["witness", "sync"], ["owner", "rotate-key"]]) {
    const refused = await h.cli(command, { json: true });
    assert.deepEqual([refused.code, refused.json.error?.code, refused.json.error?.context?.reason], [1, "READ_UNAVAILABLE", "ROTATION_RECORD_UNKNOWN"], `${command.join(" ")}: ${refused.stdout}`);
    assert.match(refused.json.error.message, /^The record of an owner key change beside the history cannot be read by this release: it is damaged, or a later release wrote it\. A witness may hold that change\./);
    assert.match(refused.json.error.nextStep, /^Keep the record and the new key files\. Update every IronTrellis package that uses this history to the release that wrote the record, then run irontrellis witness sync\./);
  }
  assert.deepEqual([typesAfter(h), staged(h.history).map((name) => readFileSync(name, "utf8"))], [[], files]);
  writeFileSync(path, sealed);
  await h.cli.ok(["witness", "sync"]);
  await finished(h, ["OWNER_KEYS_ROTATED"]);
});

test("SessionStart of a hook on an unfinished key change tells the person at once: the first line on standard error names the cause and the command, and no session is admitted", T, async (t) => {
  const h = await gatewayTimeout(t), project = dirname(h.history), session = { session_id: "s-1", transcript_path: join(project, "transcript.jsonl"), cwd: project, permission_mode: "default" };
  writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }), { mode: 0o600 });
  const start = () => { freshProcess(); return runHook(PROTOCOLS["claude-code"], "SessionStart", { ...session, hook_event_name: "SessionStart", source: "startup" }, { env: { IRONTRELLIS_HOME: join(project, "state") }, cwd: project, now: () => Date.now() }); };
  const before = readFileSync(h.history), refused = await start();
  assert.notEqual(refused.exitCode, 0, refused.stdout);
  assert.match(refused.stderr.split("\n")[0], /An owner key change of this history is not finished\. .*\[WITNESS_UNAVAILABLE ROTATION_PENDING\].* Next: The owner runs irontrellis witness sync while the witnesses answer\./);
  assert.deepEqual(readFileSync(h.history), before);
  assert.ok(staged(h.history).every((path) => existsSync(path)));
  await h.cli.ok(["witness", "sync"]);
  const started = await start();
  assert.equal(started.exitCode, 0, started.stderr);
});

const rotations = (h) => diskState(h.history).events.filter((event) => event.type === "OWNER_KEYS_ROTATED");
const preparedId = (h) => JSON.parse(readFileSync(staged(h.history)[0], "utf8")).event.id;

for (const stored of [true, false]) {
  test(`rotate-key run again after an unknown outcome${stored ? " that the witness stored" : ""}: it finishes the first key change, says so and stops there; only one more run changes the key again`, T, async (t) => {
    const h = await gatewayTimeout(t), eventId = preparedId(h), first = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId;
    if (stored) assert.equal(await h.land(), 201);
    const again = await h.cli(["owner", "rotate-key", "--reason", "second try"], { json: true });
    assert.deepEqual([again.code, again.json.rotated, again.json.finishedEarlierChange, again.json.eventId, again.json.keyId, again.json.ownerKeys, again.json.retired], [0, true, true, eventId, h.newKey, [h.newKey], [first]], again.stdout + again.stderr);
    assert.deepEqual([again.json.head.position, again.json.fromPosition, again.json.keyFile], [h.before.position + 1, h.before.position + 2, core.ownerKeyPathFor(h.history)]);
    assert.equal(core.loadOwnerKeyFile(again.json.retiredKeyFile).keyId, first, "the retired key's file is named");
    assert.deepEqual(rotations(h).map((event) => event.id), [eventId]);
    await finished(h, ["OWNER_KEYS_ROTATED"]);
    const next = await h.cli(["owner", "rotate-key"], { json: true });
    assert.deepEqual([next.code, next.json.rotated, next.json.finishedEarlierChange], [0, true, undefined], next.stdout);
    assert.deepEqual([rotations(h).length, next.json.retired], [2, [h.newKey]]);
  });
}

test("rotate-key run again, in words: the earlier key change, its event and the new key are named, and that one more key needs one more run", T, async (t) => {
  const h = await gatewayTimeout(t), eventId = preparedId(h), { code, stdout } = await h.cli(["owner", "rotate-key"]);
  assert.equal(code, 0, stdout);
  assert.match(stdout, new RegExp(`^FINISHED  an earlier owner key change: \\S+ → ${h.newKey}$`, "m"));
  assert.ok(stdout.includes(eventId), stdout);
  assert.match(stdout, /This run made no further key change and used none of its options\. For one more new key, run irontrellis owner rotate-key again\./);
  assert.match(stdout, /Keep the retired key \(\S+\) until every witness bound to the history has recorded the rotation/);
});

test("rotate-key run again while no answer comes: refused, nothing is prepared or thrown away, and the next step starts no second key change", T, async (t) => {
  const h = await gatewayTimeout(t), files = staged(h.history).map((path) => readFileSync(path, "utf8"));
  h.proxy.before = h.noAnswer;
  const again = await h.cli(["owner", "rotate-key"], { json: true });
  assert.deepEqual([again.code, again.json.error.code, again.json.error.context.reason, again.json.error.context.earlierKeyChange], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING", true], again.stdout);
  assert.equal(again.json.error.nextStep, CLOSED_STEP);
  assert.deepEqual([typesAfter(h), staged(h.history).map((path) => readFileSync(path, "utf8"))], [[], files]);
  h.proxy.before = undefined;
  await h.cli.ok(["witness", "sync"]);
  await finished(h, ["OWNER_KEYS_ROTATED"]);
});

test("rotate-key run again while one of several witnesses is silent: the next step settles the earlier change and names a second one as such", async () => {
  const { keyChangeStep } = await import("../../cli/dist/messages.js");
  const step = keyChangeStep({ reason: "ROTATION_PENDING", earlierKeyChange: true, position: 4 });
  assert.equal(step, "Run irontrellis witness sync when the witnesses answer: it tries to settle that key change. Run irontrellis owner rotate-key again only for one more new key.");
});

test("rotate-key run again when the witness refuses the first key change by its own answer: that one is dropped, and the change asked for now is made, once", T, async (t) => {
  const h = await gatewayTimeout(t), eventId = preparedId(h);
  let refused = 0;
  h.proxy.before = (request) => {
    if (request.method !== "POST" || !request.path.endsWith("/key-events") || JSON.parse(request.body).event.id !== eventId) return undefined;
    refused += 1;
    return { status: 409, headers: { "content-type": "application/json" }, body: JSON.stringify({ error: { code: "KEY_EVENT_INVALID", message: "refused for the row" } }) };
  };
  const again = await h.cli(["owner", "rotate-key"], { json: true });
  assert.deepEqual([again.code, again.json.rotated, again.json.finishedEarlierChange, refused], [0, true, undefined, 1], again.stdout);
  assert.deepEqual(rotations(h).map((event) => event.id), [again.json.eventId]);
  assert.notEqual(again.json.eventId, eventId);
});

for (const away of [true, false]) {
  test(`rotate-key --emergency after an unknown outcome, the witness ${away ? "still away: it records the prepared key change now, and the override from its disposition log, which claims no append of its own" : "back: it finishes the first key change and stops there"}`, T, async (t) => {
    const h = await gatewayTimeout(t), eventId = preparedId(h);
    if (away) h.proxy.down = true;
    const again = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the key leaked"], { json: true });
    if (away) {
      assert.deepEqual([again.code, again.json.eventId, again.json.keyId, again.json.finishedEarlierChange, again.json.emergency], [0, eventId, h.newKey, true, true], again.stdout + again.stderr);
      assert.match(again.stderr, new RegExp(`^irontrellis: an earlier owner key change, prepared at position ${h.before.position + 1}, is recorded now without a witness's confirmation \\(event ${eventId}\\)$`, "m"));
      const records = diskState(h.history).events.filter((event) => event.type === "OVERRIDE_DISPOSITION_RECORDED");
      assert.deepEqual(records.map(({ id, data }) => [id, data.path, data.reason, data.recordedFrom, data.outcome, data.coveredEventIds, data.log?.intentSignature, data.log?.outcomeSignature]), [[...again.json.dispositionEventIds, "owner rotate-key --emergency", "the key leaked", "LOG_IMPORT", "done", [], "VERIFIED", "VERIFIED"]]);
      assert.equal(again.json.dispositionOwed, undefined);
      assert.doesNotMatch(again.stderr, /could not be written|Do not run this command again/);
    } else assert.deepEqual([again.code, again.json.eventId, again.json.keyId, again.json.finishedEarlierChange], [0, eventId, h.newKey, true], again.stdout + again.stderr);
    assert.deepEqual(rotations(h).map((event) => event.id), [eventId]);
    assert.equal(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId, h.newKey);
    h.proxy.down = false;
    await h.cli.ok(["witness", "sync"]);
    assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
  });
}

test("a new key file that can't be used: \"beyond repair\" is offered only while no witness is known to hold the key change", async () => {
  const { keyChangeStep } = await import("../../cli/dist/messages.js");
  const about = (more) => keyChangeStep({ reason: "ROTATION_PENDING", keyFile: "/keys/new.json", keyFileGone: false, ...more }), first = 'Put "/keys/new.json" right (its own content, mode 0600, owned by the user that runs IronTrellis), then run irontrellis witness sync.';
  assert.equal(about({ errors: [] }), first);
  assert.ok(about({}).startsWith(`${first} If it is beyond repair, move it to a private folder`), about({}));
});

test("rotate-key --emergency records the earlier key change and can't write its disposition log any more: the report stays, exit 4, and it says not to run it again but to record the override later", { ...T, skip: process.platform === "win32" ? "POSIX modes" : false }, async (t) => {
  const h = await gatewayTimeout(t), eventId = preparedId(h), log = `${h.history}.dispositions.jsonl`;
  h.proxy.before = () => { if (!existsSync(staged(h.history)[0])) chmodSync(log, 0o400); return { status: 503, headers: { "content-type": "text/plain" }, body: "away" }; };
  const again = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the key leaked"], { json: true });
  assert.deepEqual([again.code, again.json.eventId, again.json.keyId, again.json.finishedEarlierChange, again.json.dispositionEventIds], [4, eventId, h.newKey, true, []], again.stdout + again.stderr);
  const owed = new RegExp(`The owner key change is recorded \\(event ${eventId}\\)\\. The record of this override is not confirmed in the signed history \\(.*\\)\\. Do not run this command again\\. Look first, then record it: irontrellis dispositions record --dry-run --history `);
  assert.match(again.json.dispositionOwed, owed);
  assert.match(again.stderr, owed);
  assert.deepEqual([rotations(h).map((event) => event.id), typesAfter(h).includes("OVERRIDE_DISPOSITION_RECORDED")], [[eventId], false]);
  chmodSync(log, 0o600);
  h.proxy.before = undefined;
  await h.cli.ok(["witness", "sync"]);
  const later = await h.cli(["dispositions", "record", "--dry-run", "--history", h.history, "--disposition-log", log], { json: true });
  assert.deepEqual([later.code, later.json?.imports?.map((one) => one.path)], [0, ["owner rotate-key --emergency"]], later.stdout + later.stderr);
  await h.cli.ok(["dispositions", "record", "--history", h.history, "--disposition-log", log]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("a run that stopped after it recorded the key change, before its key files were settled: rotate-key settles them, says so and stops there", T, async (t) => {
  const h = await gatewayTimeout(t), eventId = preparedId(h), keyFile = core.ownerKeyPathFor(h.history), nextFile = core.nextOwnerKeyPathFor(h.history);
  const left = [...staged(h.history), keyFile, nextFile].map((path) => [path, readFileSync(path, "utf8")]);
  await h.cli.ok(["witness", "sync"]);
  await finished(h, ["OWNER_KEYS_ROTATED"]);
  for (const [path, text] of left) writeFileSync(path, text, { mode: 0o600 }); // what the stopped run left: the record, the new keys beside the old ones
  const again = await h.cli(["owner", "rotate-key"], { json: true });
  assert.deepEqual([again.code, again.json.finishedEarlierChange, again.json.eventId, again.json.keyId], [0, true, eventId, h.newKey], again.stdout + again.stderr);
  await finished(h, ["OWNER_KEYS_ROTATED"]);
});

test("an unfinished commit-next-key is no change of the owner key: rotate-key finishes it and then makes the change it was asked for", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-next-key", "--reason", "committed later"], change: ["owner", "commit-next-key"] }), committed = preparedId(h);
  const first = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId, done = await h.cli(["owner", "rotate-key"], { json: true });
  assert.deepEqual([done.code, done.json.rotated, done.json.finishedEarlierChange, done.json.retired, done.json.preRotated], [0, true, undefined, [first], true], done.stdout + done.stderr);
  assert.deepEqual(rotations(h).map((event) => event.id), [committed, done.json.eventId]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

/** What docs/reference/operator-keys.md says to do about a damaged record: look, keep copies of the three files, move only the record away, write once. */
for (const recorded of [false, true]) {
  test(`a damaged record of a key change${recorded ? " that the history already holds" : ""}: every write is refused; after the look at the witnesses, with copies kept and only the record moved away, owner commands work again with the right key`, T, async (t) => {
    const h = await gatewayTimeout(t), files = staged(h.history), keyFile = core.ownerKeyPathFor(h.history), first = core.loadOwnerKeyFile(keyFile).keyId;
    if (recorded) {
      const left = [...files, keyFile, core.nextOwnerKeyPathFor(h.history)].map((path) => [path, readFileSync(path, "utf8")]);
      await h.cli.ok(["witness", "sync"]);
      for (const [path, text] of left) writeFileSync(path, text, { mode: 0o600 }); // a run that stopped after it recorded the change, before its key files were settled
    }
    writeFileSync(files[0], readFileSync(files[0], "utf8").slice(0, 200));
    const refused = await h.cli(["agent", "create", "agent:refused"], { json: true });
    assert.deepEqual([refused.json.error?.context?.reason, files.map((path) => existsSync(path))], ["ROTATION_RECORD_UNKNOWN", [true, true, true]], refused.stdout);
    assert.match(refused.json.error.nextStep, /If the record is damaged, put a trusted copy of it back, or follow "A key change that can't be finished" in docs\/reference\/operator-keys\.md\.$/);
    const looked = await h.cli(["witness", "status"], { json: true }), own = diskHead(h.history);
    assert.deepEqual([looked.json.head.hash, looked.json.head.position, looked.json.remote.map((w) => [w.bound, w.latest.hash, w.latest.position])], [own.hash, own.position, [[true, own.hash, own.position]]], looked.stdout);
    const kept = files.map((path) => [`${path}.kept`, readFileSync(path, "utf8")]);
    for (const [path, text] of kept) writeFileSync(path, text, { mode: 0o600 });
    rmSync(files[0]);
    await h.cli.ok(["agent", "create", "agent:after"]);
    await h.cli.ok(["witness", "sync"]);
    assert.equal(core.loadOwnerKeyFile(keyFile).keyId, recorded ? h.newKey : first);
    assert.deepEqual([files.some((path) => existsSync(path)), kept.every(([path, text]) => readFileSync(path, "utf8") === text)], [false, true]);
    if (!recorded) assert.equal(await h.land(), 409, "a delivery still under way is no fork any more");
    assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
    assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  });
}

// The witness holds the first change and is silent for the first `n` requests of the second command, then answers: at whatever step the earlier change is finished, one command makes one change.
for (const flags of [["--emergency", "--reason", "the key leaked"], []]) {
  test(`rotate-key${flags.length === 0 ? "" : " --emergency"} run again over an unfinished change, the witness answering again at any request of the command: never two key changes`, { timeout: 900_000 }, async (t) => {
    const seen = [];
    for (let n = 0; n < 40; n += 1) {
      const h = await gatewayTimeout(t, { init: ["--no-require-on-open", "--reason", "the row"] }), eventId = preparedId(h);
      assert.equal(await h.land(), 201);
      let asked = 0;
      h.proxy.before = () => { asked += 1; return asked <= n ? { status: 503, headers: { "content-type": "text/plain" }, body: "away" } : undefined; };
      const again = await h.cli(["owner", "rotate-key", ...flags], { json: true });
      const ids = rotations(h).map((event) => event.id);
      seen.push([n, asked, again.code, ids.length]);
      if (ids.length > 0) assert.deepEqual([again.json?.eventId, again.json?.keyId], [eventId, h.newKey], again.stdout + again.stderr);
      if (asked > n) assert.deepEqual([again.code, again.json?.finishedEarlierChange], [0, true], `silent for ${n} of ${asked} requests\n${again.stdout}\n${again.stderr}`);
      assert.deepEqual(ids, ids.length === 0 ? [] : [eventId], `silent for ${n} of ${asked} requests: ${JSON.stringify(seen)}\n${again.stdout}\n${again.stderr}`);
      if (asked <= n) break; // silent for the whole command
    }
    t.diagnostic(JSON.stringify(seen));
    assert.ok(seen.at(-1)[1] <= seen.at(-1)[0], "guard: the sweep reached a command with a silent witness throughout");
  });
}

test("owner commit-next-key run again after a lost answer: the earlier commitment is recorded and named first, then the second one is refused", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-next-key", "--reason", "committed later"], change: ["owner", "commit-next-key"] }), eventId = preparedId(h);
  const again = await h.cli(["owner", "commit-next-key"], { json: true });
  assert.deepEqual([again.code, again.json.error?.code, rotations(h).map((event) => event.id)], [1, "TRANSITION_REJECTED", [eventId]], again.stdout + again.stderr);
  assert.match(again.stderr, new RegExp(`^irontrellis: an earlier owner key change, prepared at position ${h.before.position + 1}, was completed first and is recorded now \\(event ${eventId}\\)\\n`));
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("a new key file is gone and the only witness is lost for good: the refusal names the guide's steps, and with them the witness is removed and the key in force stays", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-require-on-open", "--reason", "the row"] }), files = staged(h.history), keyFile = core.ownerKeyPathFor(h.history), first = readFileSync(keyFile, "utf8");
  rmSync(files[1]);
  h.proxy.before = () => ({ status: 503, headers: { "content-type": "text/plain" }, body: "away" });
  const refused = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.deepEqual([refused.json.error?.context?.reason, refused.json.error?.context?.keyFileGone], ["ROTATION_PENDING", true], refused.stdout);
  assert.match(refused.json.error.nextStep, /If a witness never answers again, follow "A key change that can't be finished" in docs\/reference\/operator-keys\.md\.$/);
  const kept = [files[0], files[2]].map((path) => [`${path}.kept`, readFileSync(path, "utf8")]);
  for (const [path, text] of kept) writeFileSync(path, text, { mode: 0o600 });
  rmSync(files[0]);
  await h.cli.ok(["witness", "remove", h.proxy.url]);
  await h.cli.ok(["agent", "create", "agent:after"]);
  assert.deepEqual([readFileSync(keyFile, "utf8"), files.some((path) => existsSync(path)), rotations(h).length], [first, false, 0]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("a new key file beyond repair: moved to another folder as the refusal says, witness sync drops the key change and the key in force stays", T, async (t) => {
  const h = await gatewayTimeout(t), files = staged(h.history), keyFile = core.ownerKeyPathFor(h.history), first = readFileSync(keyFile, "utf8"), away = join(dirname(h.history), "kept.json");
  writeFileSync(files[1], "{}", { mode: 0o600 });
  const refused = await h.cli(["witness", "sync"], { json: true });
  assert.deepEqual([refused.code, files.every((path) => existsSync(path))], [1, true], refused.stdout);
  const write = await h.cli(["agent", "create", "agent:refused"], { json: true });
  assert.match(write.json.error.nextStep, /then run irontrellis witness sync\. If it is beyond repair, move it to a private folder and keep it there, then run irontrellis witness sync when every witness answers: it drops this key change, and the key in force stays\.$/);
  renameSync(files[1], away);
  const synced = await h.cli(["witness", "sync"], { json: true });
  assert.equal(synced.code, 0, synced.stdout + synced.stderr);
  assert.match(synced.stderr, /was discarded: .*a later WITNESS_AHEAD may concern this key change/);
  assert.deepEqual([readFileSync(keyFile, "utf8"), files.some((path) => existsSync(path)), readFileSync(away, "utf8")], [first, false, "{}"]);
  await h.cli.ok(["agent", "create", "agent:after"]);
});

test("irontrellis-mcp-gateway create and renew are run by a person: what they settle of an interrupted key change stands on their standard error", T, async (t) => {
  const run = (h, args) => program([GATEWAY_BIN, ...args], { env: { ...process.env, HOME: dirname(h.history) }, cwd: dirname(h.history) });
  const create = (h, folder, agent) => {
    const says = join(dirname(h.history), "says.json");
    writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
    return run(h, ["create", join(dirname(h.history), folder), "--server", "notes", "--history", h.history, "--agent", agent, "--json", "--", process.execPath, NOTES_SERVER, says]);
  };
  const line = /^irontrellis: the owner key change prepared at position \d+ was discarded: .*a later WITNESS_AHEAD may concern this key change$/m;
  const init = ["--for", "gateway"];
  const one = await gatewayTimeout(t, { init });
  rmSync(staged(one.history)[1]);
  const created = await create(one, "case", "notes");
  assert.equal(created.status, 0, created.all);
  assert.match(created.stderr, line);
  const two = await gatewayTimeout(t, { init, prepare: async (h) => { const made = await create(h, "case", "notes"); assert.equal(made.status, 0, made.all); } });
  rmSync(staged(two.history)[1]);
  const renewed = await run(two, ["renew", "--config", join(dirname(two.history), "case", "gateway.json"), "--fence", "--json"]);
  assert.equal(renewed.status, 0, renewed.all);
  assert.match(renewed.stderr, line);
});

test("an unfinished commit-next-key and rotate-key --emergency while the witness is away: the commitment is recorded and named first, then the owner key is changed, as asked", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-next-key", "--no-require-on-open", "--reason", "committed later"], change: ["owner", "commit-next-key"] }), committed = preparedId(h), first = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).keyId;
  h.proxy.down = true;
  const done = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the key leaked"], { json: true });
  assert.deepEqual([done.code, done.json.finishedEarlierChange, done.json.retired, done.json.preRotated], [0, undefined, [first], true], done.stdout + done.stderr);
  assert.ok(done.stderr.includes(`is recorded now without a witness's confirmation (event ${committed})`), done.stderr);
  assert.deepEqual(rotations(h).map((event) => event.id), [committed, done.json.eventId]);
  h.proxy.down = false;
  await h.cli.ok(["witness", "sync"]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
});

test("an unfinished rotate-key --reset-policy, then --emergency while the witness is away: recorded with its own override and that of --emergency, and the history stays usable", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-require-on-open", "--reason", "the row"], change: ["owner", "rotate-key", "--reset-policy", "--reason", "back to one key"] }), prepared = preparedId(h);
  h.proxy.down = true;
  const done = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the key leaked"], { json: true });
  assert.deepEqual([done.code, done.json.eventId, done.json.finishedEarlierChange, done.json.keyId], [0, prepared, true, h.newKey], done.stdout + done.stderr);
  const records = diskState(h.history).events.slice(h.before.position + 1).filter((event) => event.type === "OVERRIDE_DISPOSITION_RECORDED");
  assert.deepEqual([typesAfter(h).slice(0, 2), records.map(({ data }) => [data.path, data.recordedFrom, data.coveredEventIds])],
    [["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED"], [["owner rotate-key --reset-policy", "SAME_APPEND", [prepared]], ["owner rotate-key --emergency", "LOG_IMPORT", []]]]);
  assert.equal((await h.cli(["verify", "--allow-unreachable-witness"], { json: true })).json.error?.context?.reason, undefined);
  h.proxy.down = false;
  await h.cli.ok(["witness", "sync"]);
  await h.cli.ok(["agent", "create", "agent:after"]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  assert.ok(staged(h.history).every((path) => !existsSync(path)), "nothing is left over");
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
});

test("rotate-key --emergency --reset-policy over an unfinished change is refused before anything is written: that change keeps the options it was prepared with", T, async (t) => {
  const h = await gatewayTimeout(t, { init: ["--no-require-on-open", "--reason", "the row"] });
  h.proxy.down = true;
  const refused = await h.cli(["owner", "rotate-key", "--emergency", "--reset-policy", "--reason", "the key leaked"], { json: true });
  assert.deepEqual([refused.json.error?.code, diskHead(h.history), staged(h.history).map((path) => existsSync(path))], ["INVALID_INPUT", h.before, [true, true, true]], refused.stdout + refused.stderr);
  const done = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "the key leaked"], { json: true });
  assert.deepEqual([done.code, done.json.finishedEarlierChange, done.json.keyId], [0, true, h.newKey], done.stdout + done.stderr);
});

test("doctor beside an unfinished key change names witness sync for its key files, and no owner write", T, async (t) => {
  const h = await gatewayTimeout(t), { json, stdout } = await h.cli(["doctor"], { json: true }), files = json.findings.filter((f) => f.code === "KEY_FILE_PENDING");
  assert.equal(files.length > 0, true, stdout);
  for (const f of files) {
    assert.match(f.fix, /^irontrellis witness sync: it settles the key change this file belongs to\. Keep the file until then$/);
    assert.doesNotMatch(f.message, /owner write/);
  }
});
