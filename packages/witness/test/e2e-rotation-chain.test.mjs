// End to end against the REAL witness server process and the real CLI: a thief of the retired key gives a slower witness the
// rotation's own head, then its own head, then the rotation without a chain. (a) The witness refuses that rotation, and the
// owner's "irontrellis witness sync" delivers it with its chain. (b) A witness that 1.0.0-rc.4 left in the bad state (the
// rotation recorded, the retired key's head its latest): the owner's commands stop with ROLLBACK_DETECTED; the way out is
// to remove that witness with --accept-loss and to add another one. (c) As (a), after the owner's side file was lost.
// (d) A recovery whose old key was lost afterwards, at a witness that was behind: what the owner can still do.
// (e) The rotation's hash with another time is held first (rotation-head-time.test.mjs): "witness sync" delivers the chain.
// (f), (g) As (e), but that head is the first one the witness ever held, so there is no chain: the way out that
// docs/reference/witness-operations.md §7.4 names, step by step, and where it ends under requireOnOpen.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkLog, cliFor, core, diskHead, diskState, historyIdOf, historyLog, http, ownerOn, scratch, startProxy, startWitnessServer, t, witnessLatest } from "./e2e-harness.mjs";

const ref = (head) => ({ hash: head.hash, position: head.position });

/** The owner's key leaks and is replaced at once while the witness is out of reach; the thief is there first. */
async function attacked(space, name) {
  const server = await startWitnessServer(space, { name }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync", "--no-require-on-open", "--reason", "test: read with the witness cut off"]);
  await cli.ok(["agent", "create", "agent:1"]);
  const id = historyIdOf(history), stolen = core.loadOwnerKeyFile(`${history}.owner-key.json`), last = await witnessLatest(server, id);
  proxy.down = true;
  const rotated = await cli(["owner", "rotate-key", "--reason", "leaked owner key", "--emergency", "--next-key", `${history}.owner-next-key.json`], { json: true });
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  const state = diskState(history), r = rotated.json.head.position;
  const at = (position) => ({ hash: state.eventHistoryHashes[position], position, canonicalTime: state.events[position].timestamp });
  const forged = { hash: `0x${"d9".repeat(32)}`, position: r + 5, canonicalTime: at(r).canonicalTime + 9 };
  for (const [head, previous] of [[at(r), last], [forged, at(r)]]) {
    const signed = await t.signHeadStatement(stolen, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: state.genesis.domain, head, previous: ref(previous) });
    assert.equal((await http(server.url, "POST", `/v1/histories/${id}/heads`, signed)).status, 201);
  }
  const rotation = { event: state.events[r], previousHead: ref(at(r - 1)), eventHead: ref(at(r)) };
  const early = await http(server.url, "POST", `/v1/histories/${id}/key-events`, rotation);
  assert.deepEqual([early.status, early.json.error?.code], [409, "STALE_PREVIOUS"], early.text);
  assert.match(early.json.error.message, /with its chain .*irontrellis witness sync does this/);
  return { server, proxy, history, cli, id, r, forged, rotation };
}

test("(a) the rotation without its chain is refused; witness sync delivers it with its chain; verify passes with the note; check-log is VALID", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { server, proxy, history, cli, id, r } = await attacked(space, "chain-a.witness");
    proxy.down = false;
    await cli.ok(["witness", "sync"]);
    assert.deepEqual(await witnessLatest(server, id), diskHead(history));
    const log = await historyLog(server, id), at = log.indexOf("SUPERSEDED");
    assert.deepEqual([log[at + 1].split(" ").slice(0, 2).join(" "), log[at + 2]], [`HEAD ${r}`, `ROTATED ${r - 1}->${r}`], log.join(" | "));
    const verdict = await cli.ok(["verify"], { json: true });
    assert.ok(verdict.json.notes.some((note) => note.startsWith("REMOTE_WITNESS_SUPERSEDED 1")), verdict.stdout);
    assert.equal(checkLog(server.dataDir).status, "VALID");
  } finally { await space.cleanup(); }
});

test("(b) a witness that 1.0.0-rc.4 left with the retired key's head as its latest: its log stays valid; the owner is told ROLLBACK_DETECTED, removes that witness with --accept-loss and adds another, which gets the rotation", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { server, proxy, history, cli, id, r, forged, rotation } = await attacked(space, "chain-b.witness");
    // The line 1.0.0-rc.4 appended for that request.
    await server.stop();
    const path = join(server.dataDir, "log.jsonl"), index = readFileSync(path, "utf8").split("\n").filter((line) => line !== "").length;
    const entry = { version: t.WITNESS_ENTRY_VERSION, kind: "ROTATED", historyId: id, rotation: rotation.event, previousHead: rotation.previousHead, rotationHead: rotation.eventHead, receivedAt: 1 };
    appendFileSync(path, `${core.canonicalEncode({ index, entry })}\n`);
    await server.start();
    assert.equal(checkLog(server.dataDir).status, "VALID");
    assert.deepEqual(await witnessLatest(server, id), forged);
    proxy.down = false;
    for (const args of [["witness", "sync"], ["owner", "rotate-key", "--emergency", "--reason", "again", "--next-key", `${history}.owner-next-key.json`]]) {
      const stopped = await cli(args, { json: true });
      assert.deepEqual([stopped.code, stopped.json?.error?.code], [1, "ROLLBACK_DETECTED"], stopped.stdout + stopped.stderr);
    }
    await cli.ok(["witness", "remove", proxy.url, "--accept-loss", "--reason", "its latest head is the retired key's"]);
    const fresh = await startWitnessServer(space, { name: "chain-new.witness" });
    await cli.ok(["witness", "add", fresh.url, "--verifier-key", fresh.verifierKey, "--token", fresh.token]);
    await cli.ok(["witness", "sync"]);
    assert.ok((await historyLog(fresh, id)).includes(`ROTATED ${r - 1}->${r}`), "the new witness has the rotation");
    assert.deepEqual(await witnessLatest(fresh, id), diskHead(history));
    await cli.ok(["verify"]);
  } finally { await space.cleanup(); }
});

test("(c) the side file with the witness's receipts is lost: witness sync asks the witness for the last good head and delivers the rotation with its chain", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { server, proxy, history, cli, id, r } = await attacked(space, "chain-c.witness");
    rmSync(`${history}.witness.json`);
    proxy.down = false;
    await cli.ok(["witness", "sync"]);
    assert.ok((await historyLog(server, id)).includes(`ROTATED ${r - 1}->${r}`));
    assert.deepEqual(await witnessLatest(server, id), diskHead(history));
    await cli.ok(["verify"]);
    assert.equal(checkLog(server.dataDir).status, "VALID");
  } finally { await space.cleanup(); }
});

test("(d) an emergency recovery, a witness that was behind, and the old key lost afterwards: nobody can sign the chain; the owner can remove that witness, but another one cannot be added until the retired key file is back", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const server = await startWitnessServer(space, { name: "chain-d.witness" }), proxy = await startProxy(space, server);
    const history = space.path("history.jsonl"), cli = cliFor(history), nextFile = core.nextOwnerKeyPathFor(history), keyFile = core.ownerKeyPathFor(history);
    await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "async", "--no-require-on-open", "--reason", "test: read with the witness cut off"]);
    const id = historyIdOf(history), stolen = core.loadOwnerKeyFile(keyFile), owner = ownerOn(history), keys = owner.ownerKeyStatus();
    const policy = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: keys.ownerKeys, nextKeyDigests: keys.commitment.nextKeyDigests, ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
    await owner.submitControlEvent(policy, [await core.authorizeControlEvent(stolen, policy)]);
    await owner.flush();
    owner.close();
    // The witness misses an event; the recovery is recorded here first.
    proxy.down = true;
    await cli.ok(["agent", "create", "agent:1"]);
    const recovered = await cli(["owner", "recover", "--next-key", nextFile, "--new-next-public-key", core.generateKeyPair("ed25519", "fresh:1").credential, "--yes", "--emergency", "--reason", "the owner key leaked"], { json: true });
    assert.equal(recovered.code, 0, recovered.stdout + recovered.stderr);
    const state = diskState(history), r = recovered.json.head.position, last = await witnessLatest(server, id);
    assert.ok(last.position < r - 1, "the witness does not hold the head before the recovery");
    const at = { hash: state.eventHistoryHashes[r], position: r, canonicalTime: state.events[r].timestamp };
    for (const [head, previous] of [[at, last], [{ hash: `0x${"da".repeat(32)}`, position: r + 9, canonicalTime: at.canonicalTime + 9 }, at]]) {
      const signed = await t.signHeadStatement(stolen, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: state.genesis.domain, head, previous: ref(previous) });
      assert.equal((await http(server.url, "POST", `/v1/histories/${id}/heads`, signed)).status, 201);
    }
    // The revealed key becomes this host's owner key file; the retired one is lost.
    const retiredFile = recovered.json.retiredKeyFile, away = space.path("retired-key.json");
    writeFileSync(keyFile, JSON.stringify({ ...JSON.parse(readFileSync(nextFile, "utf8")), version: JSON.parse(readFileSync(retiredFile, "utf8")).version }), { mode: 0o600 });
    renameSync(retiredFile, away);
    proxy.down = false;
    const stopped = await cli(["witness", "sync"], { json: true });
    assert.deepEqual([stopped.code, stopped.json?.error?.code], [1, "ROLLBACK_DETECTED"], stopped.stdout + stopped.stderr);
    assert.equal((await historyLog(server, id)).includes(`ROTATED ${r - 1}->${r}`), false, "nothing was recorded");
    await cli.ok(["witness", "remove", proxy.url, "--accept-loss", "--reason", "its latest head is the retired key's"]);
    await cli.ok(["verify"]);
    const fresh = await startWitnessServer(space, { name: "chain-d-new.witness" }), add = ["witness", "add", fresh.url, "--verifier-key", fresh.verifierKey, "--token", fresh.token];
    const refused = await cli(add, { json: true });
    assert.deepEqual([refused.code, refused.json?.error?.code], [1, "KEY_UNAVAILABLE"], refused.stdout + refused.stderr);
    renameSync(away, retiredFile);
    await cli.ok(add);
    await cli.ok(["witness", "sync"]);
    assert.ok((await historyLog(fresh, id)).includes(`ROTATED ${r - 1}->${r}`));
    await cli.ok(["verify"]);
  } finally { await space.cleanup(); }
});

for (const [shift, when] of [[1000, "a second later"], [-1, "one millisecond earlier"]]) test(`(e) the thief gives the witness the rotation's hash with another time (${when}) before the rotation arrives: witness sync delivers the rotation with its chain, which replaces that head; verify passes with the note; check-log is VALID`, { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const server = await startWitnessServer(space, { name: "chain-e.witness" }), proxy = await startProxy(space, server);
    const history = space.path("history.jsonl"), cli = cliFor(history);
    await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync", "--no-require-on-open", "--reason", "test: read with the witness cut off"]);
    const id = historyIdOf(history), stolen = core.loadOwnerKeyFile(`${history}.owner-key.json`), last = await witnessLatest(server, id);
    proxy.down = true;
    const rotated = await cli(["owner", "rotate-key", "--reason", "leaked owner key", "--emergency", "--next-key", `${history}.owner-next-key.json`], { json: true });
    assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
    const state = diskState(history), r = rotated.json.head.position;
    const retimed = { hash: state.eventHistoryHashes[r], position: r, canonicalTime: state.events[r].timestamp + shift };
    const signed = await t.signHeadStatement(stolen, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: state.genesis.domain, head: retimed, previous: ref(last) });
    assert.equal((await http(server.url, "POST", `/v1/histories/${id}/heads`, signed)).status, 201);
    proxy.down = false;
    assert.deepEqual(await witnessLatest(server, id), retimed);
    await cli.ok(["witness", "sync"]);
    assert.deepEqual(await witnessLatest(server, id), diskHead(history));
    const log = await historyLog(server, id), at = log.indexOf("SUPERSEDED");
    assert.deepEqual([log[at + 1].split(" ").slice(0, 2).join(" "), log[at + 2]], [`HEAD ${r}`, `ROTATED ${r - 1}->${r}`], log.join(" | "));
    const verdict = await cli.ok(["verify"], { json: true });
    assert.ok(verdict.json.notes.some((note) => note.startsWith("REMOTE_WITNESS_SUPERSEDED 1")), verdict.stdout);
    assert.equal(checkLog(server.dataDir).status, "VALID");
    // The owner sends it again: nothing more is recorded.
    await cli.ok(["witness", "sync"]);
    assert.deepEqual(await historyLog(server, id), log);
  } finally { await space.cleanup(); }
});

/** The first head a witness ever holds of this history is the thief's: the rotation's own hash with another time. */
/** Whether `witness status --json` shows the witness's latest head with the position and the hash of the queued key change. */
async function holdsOwnKeyChange(cli) {
  const { json } = await cli(["witness", "status"], { json: true }), { latest } = json.remote[0];
  const own = json.pending.find((item) => item.kind === "rotation")?.rotationHead;
  return own !== undefined && latest.position === own.position && latest.hash === own.hash;
}
const copyOf = (history) => ["", ".head", ".witness.json", ".owner-key.json", ".owner-next-key.json"].map((end) => [history + end, readFileSync(history + end)]);
const putCopy = (saved) => { for (const [path, bytes] of saved) writeFileSync(path, bytes, { mode: 0o600 }); };
async function firstHeadRetimed(space, name, initOptions) {
  const server = await startWitnessServer(space, { name }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  proxy.before = (request) => (request.method === "POST" && /\/(heads|key-events)$/.test(request.path) ? { status: 503, body: { error: { code: "UNAVAILABLE", message: "test: nothing is delivered yet" } } } : undefined);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "async", ...initOptions]);
  const id = historyIdOf(history), stolen = core.loadOwnerKeyFile(`${history}.owner-key.json`), beforeKeyChange = copyOf(history);
  const rotated = await cli(["owner", "rotate-key", "--reason", "leaked owner key", "--emergency", "--next-key", `${history}.owner-next-key.json`], { json: true });
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  const state = diskState(history), r = rotated.json.head.position;
  const retimed = { hash: state.eventHistoryHashes[r], position: r, canonicalTime: state.events[r].timestamp - 1 };
  const signed = await t.signHeadStatement(stolen, { version: t.HEAD_STATEMENT_VERSION, historyId: id, domain: state.genesis.domain, head: retimed, previous: null });
  assert.equal((await http(server.url, "POST", `/v1/histories/${id}/heads`, signed)).status, 201);
  proxy.before = undefined;
  // Blocked: there is no earlier head for a chain, and nothing counts as lost, because the history has that hash.
  const refused = async (args, code) => {
    const before = readFileSync(history, "utf8"), result = await cli(args, { json: true });
    assert.deepEqual([result.code, result.json?.error?.code], [1, code], `${args.join(" ")}: ${result.stdout}${result.stderr}`);
    assert.equal(readFileSync(history, "utf8"), before, "nothing was written");
  };
  await refused(["witness", "sync"], "ROLLBACK_DETECTED");
  await refused(["verify"], "ROLLBACK_DETECTED");
  await refused(["witness", "remove", proxy.url, "--accept-loss", "--reason", "the thief was there first"], "TRANSITION_REJECTED");
  assert.equal(await holdsOwnKeyChange(cli), true, "what the guide compares (docs/reference/witness-operations.md §7.4)");
  assert.deepEqual(await witnessLatest(server, id), retimed);
  return { server, proxy, history, cli, id, r, refused, beforeKeyChange };
}

test("(f) the first head a witness ever held is the rotation's with another time: --accept-loss answers TRANSITION_REJECTED; with that witness stopped, witness remove, witness add, witness sync and verify succeed", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { server, proxy, history, cli, id, r } = await firstHeadRetimed(space, "chain-f.witness", ["--no-require-on-open", "--reason", "test: read with the witness stopped"]);
    await server.stop();
    await cli.ok(["witness", "remove", proxy.url]);
    const fresh = await startWitnessServer(space, { name: "chain-f-new.witness" });
    await cli.ok(["witness", "add", fresh.url, "--verifier-key", fresh.verifierKey, "--token", fresh.token]);
    await cli.ok(["witness", "sync"]);
    await cli.ok(["verify"]);
    assert.ok((await historyLog(fresh, id)).includes(`ROTATED ${r - 1}->${r}`), "the new witness has the rotation");
    assert.deepEqual(await witnessLatest(fresh, id), diskHead(history));
  } finally { await space.cleanup(); }
});

for (const side of ["the side file is lost", "the side file's last good answer is older than cacheMs"]) test(`(g) as (f) under requireOnOpen, the default of init --witness, and ${side}: with its only witness stopped, the history can't be written (WITNESS_UNAVAILABLE); it can still be verified as evidence, and a new history can be started${side.endsWith("lost") ? "" : "; with policy.cacheMs raised to 24 hours in the side file, witness remove, witness add, witness sync and verify succeed"}`, { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { server, proxy, history, cli, id, r, refused } = await firstHeadRetimed(space, "chain-g.witness", []), sideFile = `${history}.witness.json`;
    const setCacheMs = (cacheMs) => {
      const doc = JSON.parse(readFileSync(sideFile, "utf8"));
      writeFileSync(sideFile, JSON.stringify({ ...doc, policy: { ...doc.policy, cacheMs } }), { mode: 0o600 });
    };
    if (side.endsWith("lost")) rmSync(sideFile);
    else setCacheMs(0); // The reader freshness window (60 s by default) is over at once.
    await server.stop();
    const fresh = await startWitnessServer(space, { name: "chain-g-new.witness" }), add = [fresh.url, "--verifier-key", fresh.verifierKey, "--token", fresh.token];
    await refused(["witness", "remove", proxy.url], "WITNESS_UNAVAILABLE");
    await refused(["witness", "add", ...add], "WITNESS_UNAVAILABLE");
    await refused(["agent", "create", "agent:1"], "WITNESS_UNAVAILABLE");
    await cli.ok(["verify", "--allow-unreachable-witness", "--reason", "kept as evidence; its witness is stopped"]);
    const next = cliFor(space.path("next.jsonl"));
    await next.ok(["init", "--owner", "ops", "--witness", ...add]);
    await next.ok(["witness", "sync"]);
    await next.ok(["verify"]);
    if (side.endsWith("lost")) return;
    // The last good answer, sealed with the owner key before the thief came, counts for 24 hours at most; nothing else is changed.
    setCacheMs(86_400_000);
    await cli.ok(["witness", "remove", proxy.url]);
    const last = await startWitnessServer(space, { name: "chain-g-last.witness" });
    await cli.ok(["witness", "add", last.url, "--verifier-key", last.verifierKey, "--token", last.token, "--require-on-open", "--cache-ms", "60000"]);
    await cli.ok(["witness", "sync"]);
    await cli.ok(["verify"]);
    assert.ok((await historyLog(last, id)).includes(`ROTATED ${r - 1}->${r}`), "the new witness has the rotation");
    assert.deepEqual(await witnessLatest(last, id), diskHead(history));
    const { policy } = (await cli.ok(["witness", "status"], { json: true })).json;
    assert.deepEqual([policy.cacheMs, policy.requireOnOpen], [60_000, true], "the one-minute limit is back");
  } finally { await space.cleanup(); }
});

test("(h) as (f), and a copy without the records after the key change: the answer and the comparison are the same, so they don't show that a copy is the latest; with a copy from before the key change the loss is accepted instead", { timeout: 180_000 }, async () => {
  const space = scratch();
  try {
    const { proxy, history, cli, refused, beforeKeyChange } = await firstHeadRetimed(space, "chain-h.witness", ["--no-require-on-open", "--reason", "test: written with the witness stopped"]);
    const accept = ["witness", "remove", proxy.url, "--accept-loss", "--reason", "which copy is this"], early = copyOf(history);
    proxy.down = true;
    await cli.ok(["agent", "create", "agent:later"]);
    proxy.down = false;
    for (const [saved, name] of [[copyOf(history), "the latest"], [early, "without the later record"]]) {
      putCopy(saved);
      await refused(accept, "TRANSITION_REJECTED");
      assert.equal(await holdsOwnKeyChange(cli), true, name);
    }
    putCopy(beforeKeyChange);
    assert.equal(await holdsOwnKeyChange(cli), false);
    await cli.ok(accept); // here something is lost, and the owner accepts it
  } finally { await space.cleanup(); }
});
