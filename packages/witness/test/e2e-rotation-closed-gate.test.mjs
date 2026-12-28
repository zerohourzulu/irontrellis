// End to end, real command line and real witness: `irontrellis owner rotate-key` stops after the witness took the rotation's head
// and before the history holds it, and the next command comes when no fresh answer of the witness is at hand (the cached one is
// taken out here instead of waiting 60 s). Witnesses are checked before reads, the default of `init --witness`. The next owner
// command completes the rotation; before, every command was refused WITNESS_UNAVAILABLE, `witness sync` included.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { haveOpenSsh, scratchDir, sshKeygen, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
import { openOwner } from "../../hooks/dist/hook.js";
import { validateConfig } from "../../hooks/dist/config.js";
import { CLI_BIN, cliFor, core, diskHead, diskState, freshProcess, historyIdOf, scratch, startProxy, startWitnessServer, witnessLatest } from "./e2e-harness.mjs";

const { witnessConfigFingerprint } = await import(new URL("../../core/dist/witness-state.js", import.meta.url).href);

const T = { timeout: 300_000 };
const keyIdOf = (history) => core.loadOwnerKeyFile(core.ownerKeyPathFor(history)).keyId;
/** rotate-key against a witness that takes the rotation; `how`: the command is killed before the answer, or the answer is lost and the witness stays away. */
async function cutOff(t, how, { env = {}, init = [], rotate = [], prepare, cached = false } = {}) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: `closed-gate-${how}.witness` }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl");
  await prepare?.({ space, history });
  const cli = cliFor(history, env);
  await cli.ok(["init", "--owner", "ops", ...init, "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["witness", "sync"]);
  const before = diskHead(history), oldKey = init.length === 0 ? keyIdOf(history) : undefined;
  const child = spawn(process.execPath, [CLI_BIN, "owner", "rotate-key", ...rotate, "--json"], { env: { ...process.env, ...env, NO_COLOR: "1", IRONTRELLIS_HISTORY: history }, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.resume();
  const ended = new Promise((done) => child.on("close", (code, signal) => done(signal ?? code)));
  proxy.transform = async (request, response) => {
    if (request.method !== "POST" || !request.path.endsWith("/key-events") || response.status >= 300) return undefined;
    if (how === "killed") { child.kill("SIGKILL"); await ended; }
    else proxy.down = true; // the answer does not arrive, and nothing after it
    return undefined;
  };
  const end = await ended;
  proxy.transform = undefined;
  proxy.down = false;
  if (how === "killed") assert.equal(end, "SIGKILL");
  else assert.deepEqual([end, JSON.parse(stdout).error?.context?.reason], [1, "ROTATION_OUTCOME_UNKNOWN"], stdout);
  assert.deepEqual(diskHead(history), before, "guard: the history does not hold the rotation");
  assert.equal((await witnessLatest(server, historyIdOf(history))).position, before.position + 1, "guard: the witness does");
  assert.equal(existsSync(`${history}.rotation.pending.json`), true, "guard: the prepared record is there");
  const side = `${history}.witness.json`, doc = JSON.parse(readFileSync(side, "utf8"));
  for (const entry of Object.values(doc.witnesses)) if (!cached) delete entry.latest;
  writeFileSync(side, JSON.stringify(doc), { mode: 0o600 });
  return { history, cli, server, proxy, before, oldKey, space };
}
/** witness add for a witness the history already names, by the way that asks the witnesses before the approvals (cli/src/history.ts, pendingWitness). */
function signedAdd(space, proxy, server) {
  const folder = space.path("cosign");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  return ["witness", "add", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--allow-insecure-http", "--reason", "test", "--cosign-dir", folder, "--cosign-timeout", "20s"];
}
for (const how of ["killed", "answer-lost"]) {
  test(`rotate-key ${how}, no fresh answer at hand: irontrellis witness sync completes the rotation, and the history goes on with the new key`, T, async (t) => {
    const h = await cutOff(t, how);
    for (const question of [["status"], ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"]]) {
      const asked = await h.cli(question, { json: true });
      assert.deepEqual([asked.code, asked.json.error.code], [1, "WITNESS_UNAVAILABLE"], asked.stdout);
      assert.match(asked.json.error.message, /^A witness holds the prepared owner key change\. This history has yet to record it\. Too few witness answers counted to finish the check\./);
      assert.match(asked.json.error.context.errors[0].message, /completed by an owner command \(irontrellis witness sync\)/);
      assert.equal(asked.json.error.nextStep, "Run irontrellis witness sync while the witnesses can be reached, then run the command again.");
    }
    const plain = await h.cli(["status"]);
    assert.match(plain.stderr, /^error: WITNESS_UNAVAILABLE \[ROTATION_PENDING\] — A witness holds the prepared owner key change\. This history has yet to record it\. Too few witness answers counted/m);
    assert.match(plain.stderr, /^  Next: Run irontrellis witness sync/m);
    // Co-signed and over plain http, witness add checks the history before anything is sent: that check completes nothing and keeps the cause.
    const added = await h.cli(signedAdd(h.space, h.proxy, h.server), { json: true });
    assert.deepEqual([added.code, added.json?.error?.code, added.json?.error?.context?.reason], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING"], added.stdout + added.stderr);
    assert.match(added.json.error.nextStep, /^Run irontrellis witness sync/);
    assert.deepEqual(diskHead(h.history), h.before, "a question completes nothing");
    await h.cli.ok(["witness", "sync"]);
    assert.equal(diskState(h.history).events[h.before.position + 1].type, "OWNER_KEYS_ROTATED");
    await h.cli.ok(["agent", "create", "agent:after"]);
    await h.cli.ok(["status"]);
    assert.equal(existsSync(`${h.history}.rotation.pending.json`), false);
    assert.notEqual(keyIdOf(h.history), h.oldKey);
    assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
    const verdict = await h.cli(["verify"], { json: true });
    assert.equal(verdict.code, 0, verdict.stdout);
  });
}
for (const cached of [false, true]) test(`a key change with a disposition, cut off, and the history is another file (${cached ? "a" : "no"} fresh answer at hand): the refusals say so and send nobody to witness sync; the original put back finishes it`, T, async (t) => {
  const h = await cutOff(t, "killed", { rotate: ["--reset-policy", "--reason", "test"], cached }), record = `${h.history}.rotation.pending.json`, sealed = readFileSync(record);
  const copied = () => { renameSync(h.history, h.history + ".original"); copyFileSync(h.history + ".original", h.history); };
  const back = () => renameSync(h.history + ".original", h.history);
  const step = "Keep all files. Use the original folder on its original disk. If its identity still differs, stay stopped and ask for help.", other = "The history file identity differs from the pending record.";
  copied();
  const sync = await h.cli(["witness", "sync"], { json: true }), plain = await h.cli(["witness", "sync"]);
  assert.deepEqual([sync.code, sync.json.error.code, sync.json.synced], [1, "WITNESS_UNAVAILABLE", cached ? false : undefined], sync.stdout);
  if (cached) assert.deepEqual(sync.json.error, { code: "WITNESS_UNAVAILABLE", message: other, nextStep: step });
  else assert.match(sync.json.error.nextStep, /^The files of the prepared key change could not be used\. Keep all files\. Use the original folder on its original disk\./);
  assert.match(cached ? plain.stdout : plain.stderr, /^  Next: .*Keep all files\. Use the original folder on its original disk\./m);
  assert.doesNotMatch(plain.stdout + plain.stderr, /witness sync|did not answer/);
  back();
  await h.cli.ok(["witness", "sync"]);
  assert.equal(diskHead(h.history).position, h.before.position + 2, "the key change and its disposition");
  // Cut off after the file took the history's name: the record is still there.
  writeFileSync(record, sealed, { mode: 0o600 });
  copied();
  const refused = async () => (await h.cli(["agent", "create", "agent:after"], { json: true })).json.error;
  const moved = await refused();
  assert.deepEqual([moved.code, moved.context.reason, moved.nextStep], ["READ_UNAVAILABLE", "ROTATION_BATCH_INCOMPLETE", step]);
  assert.ok(moved.message.startsWith(other), moved.message);
  back();
  await h.cli.ok(["witness", "sync"]);
  assert.equal(existsSync(record), false);
  await h.cli.ok(["agent", "create", "agent:after"]);
  // The same reason for a quarantine: its own words, and no witness sync.
  writeFileSync(`${h.history}.rotation.incomplete`, "", { mode: 0o600 });
  const fenced = await refused();
  assert.deepEqual([fenced.code, fenced.context.reason, fenced.nextStep], ["READ_UNAVAILABLE", "ROTATION_BATCH_INCOMPLETE", "Keep the history and side files. Inspect with irontrellis inspect rotation-batch --history <file>."]);
  assert.ok(fenced.message.startsWith("This history cannot be used for writes."), fenced.message);
});
for (const [name, args] of [["agent create", () => ["agent", "create", "agent:after"]], ["witness add for the same witness", (h) => ["witness", "add", h.proxy.url, "--verifier-key", h.server.verifierKey, "--token", h.server.token]]]) {
  test(`the next owner command does it too, without witness sync before it: ${name}`, T, async (t) => {
    const h = await cutOff(t, "killed");
    await h.cli.ok(args(h));
    assert.equal(diskState(h.history).events.filter((event) => event.type === "OWNER_KEYS_ROTATED").length, 1);
    assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  });
}
test("the hook's own check completes no key change: refused until the owner's command, then it reads again", T, async (t) => {
  const h = await cutOff(t, "killed");
  /** The hook's opening and its question to the witnesses (hooks/src/hook.ts), as a new process. */
  const hook = async () => {
    freshProcess();
    const owner = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
    try {
      const asks = owner.witnessStatus().checkRequired;
      if (asks) await owner.checkWitnesses();
      return owner.authorize({ actor: "agent:1", action: "pay", resource: "invoice" }).decision;
    } finally { owner.close(); }
  };
  await assert.rejects(hook(), (error) => { assert.deepEqual([error.code, error.detail.reason], ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]); return true; });
  assert.deepEqual(diskHead(h.history), h.before, "nothing appended");
  await h.cli.ok(["witness", "sync"]);
  assert.equal(await hook(), "DENY");
});
/**
 * Three commands that finish the same key change race for it. One of them can read the key file, the history or the witness state
 * just before another command changes it, and is then refused, with nothing written. Known unevenness, to be repaired: the code words
 * it gets (the ones here) don't say that the command only has to be given again.
 */
const NOT_CHECKED = "WITNESS_UNAVAILABLE NOT_CHECKED", RACE_REFUSALS = { "witness sync": ["KEY_UNAVAILABLE", NOT_CHECKED], "agent create": ["CONTROL_AUTHORIZATION_INVALID", NOT_CHECKED] };
const codeOf = (end) => [end.json.error?.code, end.json.error?.context?.reason].filter((word) => word !== undefined).join(" ");
/** At most one command of the three is refused, with exactly one of its own codes; every other one says that it is done. Returns the refused one and its code. */
function refusedInRace(commands, ends) {
  const told = ends.map((end) => `${end.code} ${end.stdout}${end.stderr}`).join("\n");
  for (const end of ends) assert.ok(end.json !== undefined && [0, 1].includes(end.code), "every command ends by itself and gives its answer: " + told);
  const refused = commands.flatMap((args, i) => ends[i].code === 0 ? [] : [{ args, code: codeOf(ends[i]) }]);
  assert.ok(refused.length <= 1, "at most one refusal: " + told);
  for (const end of ends) if (end.code === 0) assert.equal(end.json.error, undefined, told);
  for (const { args, code } of refused) assert.ok(RACE_REFUSALS[args.slice(0, 2).join(" ")].includes(code), "no refusal of this race: " + told);
  return refused[0];
}
/** Exactly one key change is in the history, and the key file holds the key in force. */
function oneKeyChange(state, keyId) {
  assert.equal(state.events.filter((event) => event.type === "OWNER_KEYS_ROTATED").length, 1, "one key change");
  assert.deepEqual(core.ownerKeysAt(state, state.head.position + 1).map((key) => key.keyId), [keyId], "the key file holds the key in force");
}
test("three owner commands at once: one rotation in the file, and every command's own result is there", T, async (t) => {
  const h = await cutOff(t, "killed"), commands = [["witness", "sync"], ["agent", "create", "agent:one"], ["agent", "create", "agent:two"]];
  const refused = refusedInRace(commands, await Promise.all(commands.map((args) => h.cli(args, { json: true }))));
  if (refused !== undefined) t.diagnostic(`RACE: ${refused.args.join(" ")} was refused with ${refused.code}`);
  const agents = (state) => state.events.filter((event) => event.type === "AGENT_CREATED").map((event) => event.data.agentId).filter((id) => id !== "agent:1").sort();
  const state = diskState(h.history);
  oneKeyChange(state, keyIdOf(h.history));
  assert.notEqual(keyIdOf(h.history), h.oldKey);
  assert.deepEqual(agents(state), ["agent:one", "agent:two"].filter((id) => id !== refused?.args[2]), "a refused command wrote nothing, the others are there");
  if (refused?.args[0] === "agent") await h.cli.ok(refused.args);
  await h.cli.ok(["witness", "sync"]);
  assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  const after = diskState(h.history);
  oneKeyChange(after, keyIdOf(h.history));
  assert.deepEqual(agents(after), ["agent:one", "agent:two"]);
  // Contrast: a second key change, and a key file that isn't the key in force, are found.
  const change = after.events.find((event) => event.type === "OWNER_KEYS_ROTATED");
  assert.throws(() => oneKeyChange({ ...after, events: [...after.events, change] }, keyIdOf(h.history)), /one key change/);
  assert.throws(() => oneKeyChange(after, h.oldKey), /the key file holds the key in force/);
});
test("contrast: of three commands at once, only one may be refused, and only with its own code", () => {
  const commands = [["witness", "sync"], ["agent", "create", "agent:one"], ["agent", "create", "agent:two"]];
  const done = { code: 0, json: {}, stdout: "{}", stderr: "" }, no = (code, exit = 1, reason) => ({ ...done, code: exit, json: { error: { code, context: { reason } } } });
  assert.equal(refusedInRace(commands, [done, done, done]), undefined);
  assert.equal(refusedInRace(commands, [no("KEY_UNAVAILABLE"), done, done]).args, commands[0]);
  assert.equal(refusedInRace(commands, [done, done, no("CONTROL_AUTHORIZATION_INVALID")]).args, commands[2]);
  for (const i of [0, 1, 2]) assert.equal(refusedInRace(commands, commands.map((_, k) => k === i ? no("WITNESS_UNAVAILABLE", 1, "NOT_CHECKED") : done)).args, commands[i]);
  for (const [ends, why] of [
    [[no("CONTROL_AUTHORIZATION_INVALID"), done, done], /CONTROL_AUTHORIZATION_INVALID/], [[done, no("KEY_UNAVAILABLE"), done], /KEY_UNAVAILABLE/], [[done, no("WITNESS_UNAVAILABLE"), done], /WITNESS_UNAVAILABLE/], [[done, no("WITNESS_UNAVAILABLE", 1, "ROTATION_PENDING"), done], /ROTATION_PENDING/],
    [[no("KEY_UNAVAILABLE"), done, no("CONTROL_AUTHORIZATION_INVALID")], /at most one refusal/], [[no("KEY_UNAVAILABLE", null), done, done], /ends by itself/], [[no("KEY_UNAVAILABLE", 2), done, done], /ends by itself/],
    [[done, { ...done, json: undefined, stdout: "" }, done], /gives its answer/], [[done, { ...done, json: { error: { code: "KEY_UNAVAILABLE" } } }, done], /KEY_UNAVAILABLE/],
  ]) assert.throws(() => refusedInRace(commands, ends.map((end) => ({ ...end, stdout: end.json === undefined ? "" : JSON.stringify(end.json) }))), why);
});
test("the owner keys live in an ssh-agent that is gone: witness sync completes the rotation without it, and a new agent goes on", { ...T, ...(haveOpenSsh ? {} : { skip: "OpenSSH is not installed" }) }, async (t) => {
  let agent, keys, ref;
  const env = {}, init = [], rotate = [];
  const h = await cutOff(t, "killed", { env, init, rotate, prepare: async ({ space, history }) => {
    agent = await startSshAgent(t, space.dir);
    keys = ["owner1", "owner2", "owner3"].map((name) => sshKeygen(space.dir, name));
    for (const key of keys.slice(0, 2)) agent.add(key.file);
    env.SSH_AUTH_SOCK = agent.socket;
    init.push("--signer", "ssh-agent", "--public-key", keys[0].pub, "--next-public-key", keys[1].pub);
    ref = space.path("owner2.owner-next-key-ref.json");
    await cliFor(history, env).ok(["signer", "ref", "--out", ref, "--next", "--key-id", "owner:2", "--signer", "ssh-agent", "--public-key", keys[1].pub]);
    rotate.push("--next-key-ref", ref, "--new-next-public-key", keys[2].pub);
  } });
  await agent.kill();
  const alone = await cliFor(h.history, env)(["witness", "sync"], { json: true });
  assert.equal(alone.code, 0, alone.stdout);
  assert.equal(diskState(h.history).events[h.before.position + 1].type, "OWNER_KEYS_ROTATED");
  const again = await startSshAgent(t, scratchDir(t, "itw-ag-"));
  again.add(keys[1].file);
  const next = cliFor(h.history, { SSH_AUTH_SOCK: again.socket });
  await next.ok(["witness", "sync"]);
  await next.ok(["agent", "create", "agent:after"]);
  assert.equal(diskState(h.history).events.filter((event) => event.type === "OWNER_KEYS_ROTATED").length, 1);
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
});
test("the witness holds the rotation and has a remembered head refusal: the refusal and its next step promise nothing of witness sync alone", T, async (t) => {
  const h = await cutOff(t, "killed");
  const side = `${h.history}.witness.json`, doc = JSON.parse(readFileSync(side, "utf8"));
  const policy = doc.policy.witnesses[0];
  for (const entry of Object.values(doc.witnesses)) entry.headRefused = { code: "WITNESS_REJECTED", message: "refused (test)", position: h.before.position, detectedAt: Date.now(), config: witnessConfigFingerprint(policy) };
  writeFileSync(side, JSON.stringify(doc), { mode: 0o600 });
  for (const args of [["status"], ["witness", "sync"], signedAdd(h.space, h.proxy, h.server)]) {
    const { code, json, stdout } = await h.cli(args, { json: true });
    assert.deepEqual([code, json.error.code, json.error.context.reason, json.error.context.headRefused], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING", [h.proxy.url]], stdout);
    assert.match(json.error.message, /At least one witness holding the change refused an earlier head statement\. Its answer cannot count until it accepts one\./, stdout);
    assert.match(json.error.nextStep, /^Run irontrellis witness status\. The "remembered" line identifies the earlier refusal\. Run irontrellis witness sync when enough witnesses can answer, including one that holds the change and can count\.$/);
  }
  assert.match((await h.cli(["witness", "status"])).stdout, /remembered/);
  assert.deepEqual(diskHead(h.history), h.before, "nothing appended");
});
test("witness add for a witness that answers but is left out for a remembered head refusal does not say that its connection must be restored", T, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "left-out.witness" }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  proxy.before = (request) => (request.method === "POST" && request.path.endsWith("/heads") ? { status: 400, body: JSON.stringify({ error: { code: "INVALID_REQUEST", message: "refused" } }) } : undefined);
  await cli(["agent", "create", "agent:1"]);
  proxy.before = undefined;
  const add = signedAdd(space, proxy, server), lost = /Restore its connection/;
  const leftOut = await cli(add, { json: true });
  assert.deepEqual([leftOut.code, leftOut.json.error.code, leftOut.json.error.context.reason, leftOut.json.error.context.errors], [1, "WITNESS_UNAVAILABLE", "UNREACHABLE", []], leftOut.stdout);
  assert.doesNotMatch(leftOut.json.error.message, lost);
  // Contrast: a witness that does not answer keeps the sentence it had.
  proxy.down = true;
  const away = await cli(add, { json: true });
  assert.equal(away.json.error.code, "WITNESS_UNAVAILABLE", away.stdout);
  assert.match(away.json.error.message, lost, away.stdout);
});
