// End to end, real command line and real witness: the owner key file is lost, `irontrellis owner recover` prepares the recovery, and its
// delivery gets no answer. No command here holds an owner key in force, and still witness sync, or owner recover again, finishes that
// one recovery; before, every owner write stayed refused for good. A question and a hook send nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { validateConfig } from "../../hooks/dist/config.js";
import { openOwner } from "../../hooks/dist/hook.js";
import { cliFor, core, diskHead, diskState, entriesOf, historyIdOf, ownerOn, scratch, startProxy, startWitnessServer, witnessLatest } from "./e2e-harness.mjs";

const T = { timeout: 300_000 };
/** What the server in front of the witness does with a delivery of the key change; "late": the witness gets it when `land` is called. */
const BREAKS = { "the line breaks": undefined, "a bare 429": { status: 429, headers: { "content-type": "text/plain" }, body: "slow down" }, "a late answer (504)": { status: 504, headers: { "content-type": "text/html" }, body: "<html>504</html>" } };

/** The same command with another new next key than the recorded change commits to. */
const otherNextKey = (recover) => recover.map((arg, i) => (recover[i - 1] === "--new-next-public-key" ? core.generateKeyPair("ed25519", "fresh:2").credential : arg));

/**
 * `first`: what the owner began before the line broke: a recovery, `owner rotate-key`, or `owner commit-next-key` with the policy that allows
 * recoveries (no new owner key in it). The owner key is lost before a recovery, after the two others.
 */
async function lostRecovery(t, { how, gate = "--no-require-on-open", first: began = "recover" }) {
  const space = scratch("itw-recovery-lost-");
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "recovery-lost.witness" }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history), held = [];
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync", ...(gate === "" ? [] : [gate, ...(began === "commit" ? ["--no-next-key"] : []), "--reason", "test: opened without asking the witness"])]);
  await cli.ok(["agent", "create", "agent:1"]);
  const owner = ownerOn(history), keys = owner.ownerKeyStatus();
  if (began !== "commit") {
    const change = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: keys.ownerKeys, nextKeyDigests: keys.commitment.nextKeyDigests, ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
    await owner.submitControlEvent(change, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)), change)]);
    await owner.flush();
  }
  owner.close();
  const loseKey = () => renameSync(core.ownerKeyPathFor(history), space.path("owner-key.away.json"));
  if (began === "recover") loseKey();
  const nextFile = began === "commit" ? space.path("next-key.json") : core.nextOwnerKeyPathFor(history), policy = space.path("policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }));
  const begin = { rotate: () => ["owner", "rotate-key", "--reset-policy", "--reason", "test"], commit: () => ["owner", "commit-next-key", "--public-key", core.createNextOwnerKeyFile(nextFile, "next:1").credential, "--owner-policy", policy], recover: () => recover };
  const recover = ["owner", "recover", "--next-key", nextFile, "--new-next-public-key", core.generateKeyPair("ed25519", "fresh:1").credential, "--yes", "--reason", "test: the owner key is lost"];
  const before = diskHead(history), broken = (request) => {
    if (request.method !== "POST" || !request.path.endsWith("/key-events")) return undefined;
    held.push(request);
    if (BREAKS[how] === undefined) throw new Error("the line breaks (test)"); // the proxy cuts the connection
    return BREAKS[how];
  };
  proxy.before = broken;
  const first = await cli(begin[began](), { json: true });
  assert.deepEqual([first.code, first.json.error?.context?.reason], [1, "ROTATION_OUTCOME_UNKNOWN"], first.stdout);
  proxy.before = undefined;
  if (began !== "recover") loseKey();
  assert.deepEqual([diskHead(history), existsSync(`${history}.rotation.pending.json`)], [before, true]);
  const tries = held.length, land = async () => (await fetch(new URL(held[0].url, server.url), { method: "POST", headers: { "content-type": "application/json" }, body: held[0].body })).status;
  return { space, server, proxy, history, cli, recover, before, broken, land, record: `${history}.rotation.pending.json`, sent: () => held.length - tries };
}
/** The recovery is recorded once, at the witness too; the new owner key put in place signs, and verify passes. */
async function finished(h, types = ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED"]) {
  assert.deepEqual([diskState(h.history).events.slice(h.before.position + 1).map((event) => event.type), existsSync(h.record)], [types, false]);
  const next = core.loadNextOwnerKeyFile(core.nextOwnerKeyPathFor(h.history));
  const { version: _version, ...key } = JSON.parse(readFileSync(core.nextOwnerKeyPathFor(h.history), "utf8"));
  writeFileSync(core.ownerKeyPathFor(h.history), JSON.stringify({ version: core.OWNER_KEY_VERSION, ...key }), { mode: 0o600 });
  assert.equal(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history)).credential, next.credential);
  await h.cli.ok(["agent", "create", "agent:after"]);
  await h.cli.ok(["witness", "sync"]);
  assert.equal((await entriesOf(h.server)).filter((entry) => entry.recovery !== undefined).length, 1, "one recovery at the witness");
  assert.deepEqual(await witnessLatest(h.server, historyIdOf(h.history)), diskHead(h.history));
  const verdict = await h.cli(["verify"], { json: true });
  assert.equal(verdict.code, 0, verdict.stdout);
}

for (const how of Object.keys(BREAKS)) for (const gate of ["--no-require-on-open", ""]) {
  test(`owner recover, ${how}${gate === "" ? ", requireOnOpen" : ""}: witness sync finishes that recovery without an owner key`, T, async (t) => {
    const h = await lostRecovery(t, { how, gate });
    const sync = await h.cli(["witness", "sync"], { json: true });
    // The head above the recovery still waits for the new owner key, and the answer says so; the key change itself is settled.
    assert.deepEqual([existsSync(h.record), sync.json.error?.code ?? "SYNCED"], [false, "KEY_UNAVAILABLE"], sync.stdout);
    // What comes next is the new key's file; and the recovery given again is told that it is recorded, not what a new one would need.
    assert.match(sync.json.error.nextStep, /^Do not run the recovery again\. .* --out <history>\.owner-key\.json\.$/);
    const head = diskHead(h.history), again = await h.cli(h.recover, { json: true });
    assert.deepEqual([again.code, again.json.error?.code, again.json.error?.context?.reason, again.json.error?.nextStep, diskHead(h.history)], [1, "INVALID_INPUT", "ALREADY_IN_FORCE", sync.json.error.nextStep, head], again.stdout);
    const later = await h.cli(["witness", "sync"]);
    assert.doesNotMatch(later.stdout, /Do not run the recovery again/, "only the run that finished it says so");
    if (how.startsWith("a late")) assert.equal(await h.land(), 200, "the first delivery, late, is no second recovery");
    await finished(h);
  });
}

for (const other of [false, true]) {
  test(`owner recover again${other ? ", with another next key," : ""} finishes the first recovery, names it and stops there: one change`, T, async (t) => {
    const h = await lostRecovery(t, { how: "the line breaks" }), prepared = JSON.parse(readFileSync(h.record, "utf8")).event;
    const again = await h.cli(other ? otherNextKey(h.recover) : h.recover, { json: true });
    assert.deepEqual([again.code, again.json?.recovered, again.json?.rotated, again.json?.finishedEarlierChange, again.json?.eventId], [0, true, undefined, true, prepared.id], again.stdout + again.stderr);
    assert.deepEqual([again.json.ownerKeys, again.json.nextKeyDigests], [prepared.data.ownerKeys.map((key) => key.keyId), prepared.data.nextKeyDigests], "the keys of the recorded change, not of the one asked for now");
    assert.deepEqual(again.json.ownerKeySteps.map((step) => step.keyId), again.json.ownerKeys, "the way to a key file for the new key");
    await finished(h);
  });
}

test("the lines of owner recover, given with another next key, that finished an earlier one: what was recorded, which key is in force, that nothing else was, and how the new key is put in place", T, async (t) => {
  const h = await lostRecovery(t, { how: "the line breaks" });
  const [key] = JSON.parse(readFileSync(h.record, "utf8")).event.data.ownerKeys, { stdout } = await h.cli.ok(otherNextKey(h.recover));
  assert.ok(stdout.includes(`${key.keyId} from position ${h.before.position + 2}\n`), stdout);
  assert.match(stdout, /^FINISHED {2}an earlier owner key change: /m);
  assert.match(stdout, /This run made no further key change and used none of its options\. Run irontrellis owner recover again only for one more recovery\./);
  assert.match(stdout, /no owner key file beside the history now: further owner writes here need a key of the new set as /);
  assert.equal(stdout.includes("rotate-key again"), false, stdout);
  await finished(h);
});

test("rotate-key was prepared, its line broke, then the owner key was lost: witness sync finishes that rotation, and its new key file is in force", T, async (t) => {
  const h = await lostRecovery(t, { how: "the line breaks", first: "rotate" });
  await h.cli(["witness", "sync"]);
  assert.equal(existsSync(h.record), false);
  assert.deepEqual(diskState(h.history).events.slice(h.before.position + 1).map((event) => event.type).slice(0, 1), ["OWNER_KEYS_ROTATED"]);
  await h.cli.ok(["agent", "create", "agent:after"]);
  await h.cli.ok(["witness", "sync"]);
  const verdict = await h.cli(["verify"], { json: true });
  assert.equal(verdict.code, 0, verdict.stdout);
});

/** The one event of the owner's key changes since the line broke. */
const changes = (h) => diskState(h.history).events.slice(h.before.position + 1).filter((event) => event.type === "OWNER_KEYS_ROTATED").map((event) => event.id);

for (const json of [false, true]) {
  test(`rotate-key was prepared, its line broke, then the owner key was lost: owner recover${json ? " --json" : ""} finishes that rotation and says that no recovery was made`, T, async (t) => {
    const h = await lostRecovery(t, { how: "the line breaks", first: "rotate" }), prepared = JSON.parse(readFileSync(h.record, "utf8")).event, [key] = prepared.data.ownerKeys;
    const again = await h.cli(h.recover, { json });
    assert.equal(again.code, 0, again.stdout + again.stderr);
    if (json) assert.deepEqual([again.json.rotated, again.json.recovered, again.json.finishedEarlierChange, again.json.eventId, again.json.keyId, again.json.ownerKeySteps], [true, undefined, true, prepared.id, key.keyId, null]);
    else {
      assert.match(again.stdout, /^FINISHED {2}an earlier owner key change: /m);
      assert.match(again.stdout, /This run made no further key change and used none of its options\. If the owner keys above are lost, run irontrellis owner recover again\./);
      assert.ok(again.stdout.includes(`${key.keyId} from position ${h.before.position + 2}\n`), again.stdout);
    }
    assert.deepEqual([existsSync(h.record), changes(h)], [false, [prepared.id]]);
    await h.cli.ok(["agent", "create", "agent:after"]);
    assert.equal((await h.cli(["verify"], { json: true })).code, 0);
  });

  // The recorded change brings no new key id: it is told by its event, not by the keys it added. owner recover given once more makes the recovery.
  test(`a first next key and the policy that allows recoveries were prepared (commit-next-key), the line broke, then the owner key was lost: owner recover${json ? " --json" : ""} finishes only that change, and says that the owner keys stay`, T, async (t) => {
    const h = await lostRecovery(t, { how: "the line breaks", first: "commit" }), prepared = JSON.parse(readFileSync(h.record, "utf8")).event, [key] = prepared.data.ownerKeys;
    const again = await h.cli(h.recover, { json });
    assert.deepEqual([again.code, existsSync(h.record), changes(h)], [0, false, [prepared.id]], again.stdout + again.stderr);
    if (json) assert.deepEqual([again.json.rotated, again.json.recovered, again.json.finishedEarlierChange, again.json.eventId, again.json.keyId, again.json.ownerKeys, again.json.nextKeyDigests, again.json.ownerKeySteps], [false, undefined, true, prepared.id, null, [key.keyId], prepared.data.nextKeyDigests, null]);
    else {
      assert.match(again.stdout, /^FINISHED {2}an earlier owner key change: the owner keys stay as they were$/m);
      assert.match(again.stdout, /This run made no further key change and used none of its options\. If the owner keys above are lost, run irontrellis owner recover again\./);
    }
    const recovered = await h.cli(h.recover, { json: true });
    assert.deepEqual([recovered.code, recovered.json?.recovered, recovered.json?.finishedEarlierChange, changes(h).length], [0, true, undefined, 2], recovered.stdout + recovered.stderr);
  });
}

// A bare 429 to every delivery: the witness answers questions and never decides.
test("no witness decides and the owner key is lost: the steps don't name rotate-key --emergency, which can't help here, and name the way of operator-keys.md", T, async (t) => {
  const WAY = /Without the owner key this change can't be recorded here before a witness decides\. If no witness will ever decide, follow "A key change that can't be finished" in docs\/reference\/operator-keys\.md\./;
  for (const first of ["recover", "rotate"]) {
    const h = await lostRecovery(t, { how: "a bare 429", first }), record = readFileSync(h.record, "utf8");
    h.proxy.before = h.broken;
    for (const args of [["witness", "sync"], h.recover, [...h.recover, "--dry-run"]]) {
      const { code, stdout, stderr } = await h.cli(args);
      assert.deepEqual([code, WAY.test(stdout + stderr), (stdout + stderr).includes("--emergency")], [1, true, false], `${first}: ${args.join(" ")}\n${stdout}${stderr}`);
    }
    const emergency = await h.cli(["owner", "rotate-key", "--emergency", "--reason", "test"], { json: true });
    assert.deepEqual([emergency.code === 0, diskHead(h.history), readFileSync(h.record, "utf8")], [false, h.before, record], first + ": " + emergency.stdout);
  }
});

test("no witness decides, the owner key is lost and the history asks its witnesses before every read: witness sync and owner recover name the way of operator-keys.md there too", T, async (t) => {
  const STEP = "Run irontrellis witness sync again. If a witness keeps answering without a decision on this key change, ask its operator why. Without the owner key this change can't be recorded here before a witness decides. If no witness will ever decide, follow \"A key change that can't be finished\" in docs/reference/operator-keys.md.";
  for (const first of ["recover", "rotate"]) {
    const h = await lostRecovery(t, { how: "a bare 429", gate: "", first });
    h.proxy.before = h.broken;
    const again = await h.cli(h.recover, { json: true });
    assert.deepEqual([again.code, again.json.error.context.reason, again.json.error.context.requireOnOpen, again.json.error.context.noOwnerKey, again.json.error.nextStep], [1, "ROTATION_PENDING", true, true, STEP], again.stdout);
    const sync = await h.cli(["witness", "sync"], { json: true });
    assert.deepEqual([sync.code, sync.json.error.message.endsWith(STEP), diskHead(h.history)], [1, true, h.before], sync.stdout);
  }
});

// docs/reference/operator-keys.md, "A key change that can't be finished", with the owner key lost: no witness has the change, and its record is moved aside.
test("the owner key is lost and the witness answers but never decides: with the record moved aside, owner recover --emergency makes one recovery, and its new key signs", T, async (t) => {
  const h = await lostRecovery(t, { how: "a bare 429" });
  h.proxy.before = h.broken;
  renameSync(h.record, h.space.path("aside.json"));
  const recovered = await h.cli([...h.recover, "--emergency"], { json: true });
  assert.deepEqual([recovered.code, recovered.json?.recovered, recovered.json?.finishedEarlierChange, changes(h)], [0, true, undefined, [recovered.json?.eventId]], recovered.stdout + recovered.stderr);
  h.proxy.before = undefined;
  await finished(h, ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", "OVERRIDE_DISPOSITION_RECORDED", "STATE_CHECKPOINT"]); // owner recover and --emergency, one each
});
test("the owner key is lost and the witness doesn't answer at all: also with the record moved aside a recovery is refused; the record put back is finished when the witness answers", T, async (t) => {
  const h = await lostRecovery(t, { how: "the line breaks" }), aside = h.space.path("aside.json");
  h.proxy.before = () => { throw new Error("the witness is away (test)"); };
  renameSync(h.record, aside);
  const refused = await h.cli([...h.recover, "--emergency"], { json: true });
  assert.deepEqual([refused.code, refused.json?.error?.context?.reason, diskHead(h.history)], [1, "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES", h.before], refused.stdout);
  renameSync(aside, h.record);
  h.proxy.before = undefined;
  await h.cli(["witness", "sync"]);
  await finished(h);
});

test("while no answer comes, the record is kept; a question, another owner command and a hook send nothing", T, async (t) => {
  const h = await lostRecovery(t, { how: "the line breaks" }), record = readFileSync(h.record, "utf8");
  h.proxy.before = h.broken;
  for (const args of [["status"], ["witness", "status"], ["verify"], ["doctor"], ["agent", "create", "agent:refused"]]) await h.cli(args, { json: true });
  const hook = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
  await hook.flush().catch(() => {});
  hook.close();
  assert.equal(h.sent(), 0);
  const sync = await h.cli(["witness", "sync"], { json: true });
  assert.deepEqual([sync.code, sync.json.error.code, h.sent() > 0], [1, "WITNESS_UNAVAILABLE", true], sync.stdout);
  assert.deepEqual([diskHead(h.history), readFileSync(h.record, "utf8")], [h.before, record]);
  h.proxy.before = undefined;
  await h.cli(["witness", "sync"]);
  await finished(h);
});
