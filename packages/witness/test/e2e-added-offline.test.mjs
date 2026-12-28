// End to end, real command line and real witness: `irontrellis witness add --allow-offline` binds a witness while it is away, on a history
// whose witnesses are checked before reads (the default of `init --witness`). The binding carries no receipt, so the witness's
// "not registered" is no answer for a reader. The next owner command registers the history when the witness is back; before, every
// command was refused WITNESS_UNAVAILABLE for good, `witness sync`, `witness add` and `witness remove` included.
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, cpSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { rotationCompletingCheck } from "@ramex-labs/irontrellis/internal-operator";
import { haveOpenSsh, sshKeygen, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
import { checkpointOf, cliFor, core, diskHead, diskState, freshProcess, historyIdOf, historyLog, scratch, startProxy, startWitnessServer, witnessHistory, witnessLatest } from "./e2e-harness.mjs";

const T = { timeout: 300_000 };
const QUESTIONS = [["status"], ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"]];
const sideOf = (history) => `${history}.witness.json`;
const addArgs = (h, token = h.two.token) => ["witness", "add", h.proxy.url, "--verifier-key", h.two.verifierKey, ...(token === "" ? [] : ["--token", token])];
/** No answer younger than cacheMs at hand, as after 60 s: the remembered answers are taken out. */
function later(history) {
  const doc = JSON.parse(readFileSync(sideOf(history), "utf8"));
  for (const entry of Object.values(doc.witnesses)) delete entry.latest;
  writeFileSync(sideOf(history), JSON.stringify(doc), { mode: 0o600 });
}
/** A history that `two` (behind `proxy`) was added to while it was away: beside `one`, or (`only`) as the only witness. */
async function added(t, { only = false, token, env = {}, init = [], prepare } = {}) {
  const space = scratch();
  t.after(() => space.cleanup());
  const one = only ? undefined : await startWitnessServer(space, { name: "first.witness" }), two = await startWitnessServer(space, { name: "added.witness" });
  const near = only ? undefined : await startProxy(space, one), proxy = await startProxy(space, two);
  mkdirSync(space.path("h"), { mode: 0o700 });
  const history = space.path("h", "history.jsonl");
  await prepare?.({ space, history });
  const cli = cliFor(history, env);
  await cli.ok(["init", "--owner", "ops", ...init, ...(only ? [] : ["--witness", near.url, "--verifier-key", one.verifierKey, "--token", one.token])]);
  await cli.ok(["agent", "create", "agent:1"]);
  const h = { space, one, two, near, proxy, history, cli };
  proxy.down = true;
  const add = await cli([...addArgs(h, token), "--allow-offline", "--reason", "test: it is down", ...(only ? ["--require-on-open"] : [])], { json: true });
  assert.deepEqual([add.code, add.json.registered], [0, false], add.stdout + add.stderr);
  proxy.down = false;
  later(history);
  assert.equal(await witnessHistory(two, historyIdOf(history)), undefined, "guard: the witness doesn't know the history");
  return { ...h, before: diskHead(history), size: (await checkpointOf(two)).size };
}
/** Puts the history's folder aside; the returned function brings that older copy back. */
function olderCopy(h) {
  const folder = dirname(h.history), aside = h.space.path("aside");
  cpSync(folder, aside, { recursive: true, preserveTimestamps: true });
  return () => { rmSync(folder, { recursive: true }); cpSync(aside, folder, { recursive: true, preserveTimestamps: true }); };
}
const asks = (request) => request.method === "GET" && request.path.startsWith("/v1/histories/");
const NOT_KNOWN = { status: 404, body: { error: { code: "HISTORY_UNKNOWN", message: "not registered" } } };
const registered = async (h) => (await historyLog(h.two, historyIdOf(h.history))).filter((kind) => kind === "REGISTERED").length;
/** Refused, nothing appended, nothing at the added witness. */
async function refused(h, args, code, reason) {
  const { json, stdout, stderr } = await h.cli(args, { json: true });
  assert.deepEqual([json?.error?.code, json?.error?.context?.reason], [code, reason], `${args.join(" ")}: ${stdout}${stderr}`);
  assert.deepEqual(diskHead(h.history), h.before, "nothing appended");
}

for (const only of [false, true]) {
  const which = only ? "the only witness" : "a second witness";
  test(`added while it was away, ${which}: a question registers nothing and stays refused; irontrellis witness sync registers, and everything goes on`, T, async (t) => {
    const h = await added(t, { only });
    for (const question of QUESTIONS) await refused(h, question, "WITNESS_UNAVAILABLE", "UNREACHABLE");
    assert.equal((await checkpointOf(h.two)).size, h.size, "a question registers nothing");
    await h.cli.ok(["witness", "sync"]);
    assert.deepEqual(await witnessLatest(h.two, historyIdOf(h.history)), diskHead(h.history));
    for (const question of QUESTIONS) { later(h.history); const asked = await h.cli(question, { json: true }); assert.equal(asked.json.error, undefined, asked.stdout); }
    await h.cli.ok(["agent", "create", "agent:2"]);
    assert.equal(await registered(h), 1);
    assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  });
  for (const [name, args, check] of [
    ["agent create", () => ["agent", "create", "agent:2"], () => {}],
    ["witness add again", addArgs, (h) => assert.ok(core.boundRegistrationOf(diskState(h.history), h.two.verifierKey) !== undefined, "the receipt is recorded")],
    ["witness remove", (h) => ["witness", "remove", h.proxy.url], (h) => assert.ok(!core.boundWitnessesOf(diskState(h.history)).some((w) => w.verifierKey === h.two.verifierKey), "it is unbound")],
  ]) {
    test(`the next owner command does it too, ${which}: ${name}`, T, async (t) => {
      const h = await added(t, { only });
      await h.cli.ok(args(h));
      check(h);
      later(h.history);
      await h.cli.ok(["status"]);
      assert.equal((await h.cli(["verify"], { json: true })).code, 0);
    });
  }
}
test("three owner commands at once: the witness registers the history once, and every command's own result is there", T, async (t) => {
  const h = await added(t);
  const ends = await Promise.all([["witness", "sync"], ["agent", "create", "agent:one"], ["agent", "create", "agent:two"]].map((args) => h.cli(args, { json: true })));
  assert.deepEqual(ends.map((end) => end.json?.error?.code ?? end.code), [0, 0, 0]);
  assert.ok(["agent:one", "agent:two"].every((id) => diskState(h.history).events.some((event) => event.type === "AGENT_CREATED" && event.data.agentId === id)));
  await h.cli.ok(["witness", "sync"]);
  assert.equal(await registered(h), 1);
  assert.deepEqual(await witnessLatest(h.two, historyIdOf(h.history)), diskHead(h.history));
});
test("without the owner key, or with a key that isn't in force, the same commands stay refused and register nothing", T, async (t) => {
  const h = await added(t), key = core.ownerKeyPathFor(h.history), aside = h.space.path("key.aside");
  renameSync(key, aside);
  await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", "UNREACHABLE");
  const other = h.space.path("other.jsonl");
  await cliFor(other).ok(["init", "--owner", "ops"]);
  copyFileSync(core.ownerKeyPathFor(other), key);
  await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", "UNREACHABLE");
  // A reader's own check, and one that is marked but holds no key: the same.
  renameSync(aside, key);
  for (const options of [{}, { force: true }, rotationCompletingCheck(), rotationCompletingCheck({ signer: () => undefined })]) {
    freshProcess();
    const store = core.openHistoryStore(h.history);
    try { await assert.rejects(store.checkWitnesses(options), (error) => { assert.deepEqual([error.code, error.detail.reason], ["WITNESS_UNAVAILABLE", "UNREACHABLE"]); return true; }); }
    finally { store.close(); }
  }
  assert.equal((await checkpointOf(h.two)).size, h.size, "nothing registered");
  await h.cli.ok(["witness", "sync"]);
});
test("the other witness is away, or holds a later head than this copy: the added one isn't registered, and the command is refused", T, async (t) => {
  const h = await added(t);
  h.near.down = true;
  await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", "UNREACHABLE");
  h.near.down = false;
  const back = olderCopy(h);
  // The added witness learns nothing of what follows: another one with its key stands in.
  const other = h.proxy.target = await startWitnessServer(h.space, { name: "added.witness", sub: "stand-in", keyFrom: h.two.dataDir });
  await core.remoteWitness({ url: other.url, verifierKey: other.verifierKey, token: other.token }).register(diskState(h.history).events[0]);
  await h.cli.ok(["agent", "create", "agent:later"]);
  h.proxy.target = h.two;
  back();
  await refused(h, ["witness", "sync"], "ROLLBACK_DETECTED", "WITNESS_AHEAD");
  assert.equal((await checkpointOf(h.two)).size, h.size, "nothing registered");
});
test("the added witness holds a later head than this copy: ROLLBACK_DETECTED, also when the way there says \"not registered\" for it", T, async (t) => {
  for (const lies of ["none", "first", "all"]) {
    const h = await added(t, { only: true }), back = olderCopy(h);
    await h.cli.ok(["agent", "create", "agent:later"]);
    back();
    let asked = 0;
    h.proxy.before = (request) => (asks(request) && lies !== "none" && (lies === "all" || asked++ === 0) ? NOT_KNOWN : undefined);
    if (lies === "all") await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", "INVALID_ANSWER");
    else await refused(h, ["witness", "sync"], "ROLLBACK_DETECTED", "WITNESS_AHEAD");
    assert.equal(await registered(h), 1);
  }
});
test("a witness that this side file saw registered and that now says \"not registered\" isn't taken for a new one", T, async (t) => {
  const h = await added(t);
  await h.cli.ok(["witness", "sync"]);
  later(h.history);
  h.before = diskHead(h.history);
  h.proxy.before = (request) => (asks(request) ? NOT_KNOWN : undefined);
  h.proxy.log.length = 0;
  await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", "UNREACHABLE");
  assert.ok(!h.proxy.log.some((line) => line.startsWith("POST")), "no registration is sent");
});
test("an answer other than \"not registered\" is never taken for a new witness: an error, no JSON, another history's answer, another witness", T, async (t) => {
  const h = await added(t);
  await cliFor(h.space.path("other.jsonl")).ok(["init", "--owner", "ops", "--witness", h.two.url, "--verifier-key", h.two.verifierKey, "--token", h.two.token]);
  const other = await witnessHistory(h.two, historyIdOf(h.space.path("other.jsonl")));
  h.size = (await checkpointOf(h.two)).size;
  h.proxy.log.length = 0;
  for (const answer of [{ status: 500, body: { error: { code: "INTERNAL", message: "x" } } }, { status: 403, body: { error: { code: "FORBIDDEN", message: "x" } } }, { status: 200, body: "no JSON" }, { status: 200, body: other }]) {
    h.proxy.before = (request) => (asks(request) ? answer : undefined);
    await refused(h, ["witness", "sync"], "WITNESS_UNAVAILABLE", answer.body === other ? "INVALID_ANSWER" : "UNREACHABLE");
  }
  h.proxy.before = undefined;
  h.proxy.target = await startWitnessServer(h.space, { name: "foreign.witness" });
  const foreign = await h.cli(["witness", "sync"], { json: true });
  assert.equal(foreign.json?.error?.code, "WITNESS_UNAVAILABLE", foreign.stdout);
  assert.ok(!h.proxy.log.some((line) => line.startsWith("POST")), "no registration is sent");
  assert.equal((await checkpointOf(h.two)).size, h.size, "nothing registered");
});
test("the witness comes back and refuses the registration (added without its token): WITNESS_REJECTED, and witness add with the token goes on", T, async (t) => {
  const h = await added(t, { token: "" });
  for (const args of [["agent", "create", "agent:2"], ["witness", "sync"]]) await refused(h, args, "WITNESS_REJECTED", "REGISTRATION_REFUSED");
  for (const question of QUESTIONS) await refused(h, question, "WITNESS_UNAVAILABLE", "UNREACHABLE");
  assert.equal((await checkpointOf(h.two)).size, h.size);
  await refused(h, addArgs(h, "wrong-token"), "WITNESS_REJECTED", "REGISTRATION_REFUSED");
  const fixed = await h.cli(addArgs(h), { json: true });
  assert.deepEqual([fixed.code, fixed.json.registered], [0, true], fixed.stdout + fixed.stderr);
  later(h.history);
  await h.cli.ok(["agent", "create", "agent:2"]);
  assert.equal((await h.cli(["witness", "status"], { json: true })).json.rejected, undefined);
  assert.deepEqual(await witnessLatest(h.two, historyIdOf(h.history)), diskHead(h.history));
});
test("the owner key lives in an ssh-agent: witness sync registers and submits; with the agent gone it registers and leaves the head statement queued", { ...T, ...(haveOpenSsh ? {} : { skip: "OpenSSH is not installed" }) }, async (t) => {
  for (const gone of [false, true]) {
    let agent;
    const env = {}, init = [];
    const h = await added(t, { env, init, prepare: async ({ space }) => {
      agent = await startSshAgent(t, space.dir);
      const keys = ["owner1", "owner2"].map((name) => sshKeygen(space.dir, name));
      agent.add(keys[0].file);
      env.SSH_AUTH_SOCK = agent.socket;
      init.push("--signer", "ssh-agent", "--public-key", keys[0].pub, "--next-public-key", keys[1].pub);
    } });
    if (gone) await agent.kill();
    const end = await h.cli(["witness", "sync"], { json: true });
    assert.equal(end.code, gone ? 1 : 0, end.stdout);
    assert.equal(await registered(h), 1);
    assert.deepEqual(await witnessLatest(h.two, historyIdOf(h.history)), gone ? null : diskHead(h.history));
  }
});
