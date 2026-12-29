import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { openOwner } from "../../hooks/dist/hook.js";
import { validateConfig } from "../../hooks/dist/config.js";
import { cliFor, core, diskHead, freshProcess, ownerOn, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

/**
 * The witness's machine dies for good and nobody attacks: what the owner can still do, with the real CLI and the real
 * witness server. `init --witness` turns requireOnOpen on, so a check that too few witnesses answer closes the history once
 * the last answer is older than cacheMs. These rows write down today's answers. One row waits the default 60 seconds; the
 * others set a short cacheMs in the side file while the witness still answers.
 *
 * An owner command opens the history twice, and only the first open asks a witness. If the answer is too old at the second,
 * the command says WITNESS_UNAVAILABLE NOT_CHECKED, although the witness answers. So no row lets an answer that a command needs
 * come near its end: a command that must be refused meets an answer that is surely too old (waiting longer only makes it
 * older), and one that must succeed while a witness answers has the default minute, or SHORT with an answer older than that.
 */
/** The longest row sets up eight histories and took up to 269 s on our own machines, and more than 300 s on GitHub's. */
const T = { timeout: 900_000 };
/** Longer than any one command takes from its question to its end; a wait of OLD makes every earlier answer too old for it. */
const SHORT = 8_000, OLD = SHORT + 500;
const WINDOW = 10_000, DAY = 86_400_000;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const PAY = { actor: "agent:1", action: "pay", resource: "invoice" };
const ASK = ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"];
const REVOKE = ["revoke", "grant:1"];
const FAR = "2030-01-01T00:00:00Z";

const bindArgs = (proxy, server) => [proxy.url, "--verifier-key", server.verifierKey, "--token", server.token];
async function witnessAt(space, name) {
  const server = await startWitnessServer(space, { name });
  return { server, proxy: await startProxy(space, server) };
}

/** A history with one witness and the defaults of init, an agent with a grant, a role and a rule for who follows it. */
async function make(space, name, { init = [], more = [] } = {}) {
  const { server, proxy } = await witnessAt(space, `${name}.witness`);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", ...bindArgs(proxy, server), ...init]);
  const others = [];
  for (const [i, options] of more.entries()) {
    const other = await witnessAt(space, `${name}-${i + 2}.witness`);
    await cli.ok(["witness", "add", ...bindArgs(other.proxy, other.server), ...options]);
    others.push(other);
  }
  for (const agent of ["agent:1", "agent:2"]) await cli.ok(["agent", "create", agent]);
  await cli.ok(["grant", "grant:1", "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", FAR]);
  await cli.ok(["role", "create", "role:1"]);
  await cli.ok(["succession", "declare", "rule:1", "--from", "agent:1", "--to", "agent:2", "--role", "role:1"]);
  await cli.ok(["appoint", "agent:1", "--role", "role:1", "--tenure", "tenure:1", "--number", "1", "--succession", "rule:1"]);
  await cli.ok(["witness", "sync"]);
  return { server, proxy, others, history, cli, side: `${history}.witness.json` };
}
const setCache = (side, cacheMs) => {
  const saved = JSON.parse(readFileSync(side, "utf8"));
  writeFileSync(side, JSON.stringify({ ...saved, policy: { ...saved.policy, cacheMs } }), { mode: 0o600 });
};
/** The last answer of one witness loses its seal, as after any check without the owner key: it opens nothing, whatever cacheMs is. */
const unseal = (h, { url }) => {
  const saved = JSON.parse(readFileSync(h.side, "utf8")), entry = Object.values(saved.witnesses).find((e) => e.url === url);
  assert.ok(entry.latest, "guard: this witness has answered");
  delete entry.latest.seal;
  writeFileSync(h.side, JSON.stringify(saved), { mode: 0o600 });
};
/** The witness's process is killed and its address answers nothing. */
const die = async ({ server, proxy }) => { proxy.down = true; await server.stop("SIGKILL"); };

/** The same witness key over another, longer log answers at the witness's address. */
async function otherLog(s, h) {
  const other = await startWitnessServer(s, { name: h.server.name, sub: "second", keyFrom: h.server.dataDir, config: { registration: "open" } });
  const elsewhere = cliFor(s.path("elsewhere.jsonl"));
  await elsewhere.ok(["init", "--owner", "ops", "--witness", ...bindArgs(other, other), "--mode", "sync"]);
  for (let n = 0; n < 12; n += 1) await elsewhere.ok(["agent", "create", `agent:${n}`]);
  setCache(h.side, 1_000);
  h.proxy.target = other;
}

let copies = 0;
/** The history and the files beside it in a folder of their own, so that each command meets the same state. */
function copyOf(h) {
  const from = dirname(h.history), to = join(from, `copy-${++copies}`), name = "history.jsonl";
  mkdirSync(to, { mode: 0o700 });
  // Without the record that names the original's disposition log: a copy with it is refused (disposition-log-moved.test.mjs).
  for (const file of readdirSync(from)) if (file.startsWith(name) && !file.endsWith(".dispositions-binding.json")) copyFileSync(join(from, file), join(to, file));
  const history = join(to, name);
  return { ...h, history, side: `${history}.witness.json`, cli: cliFor(history) };
}
const answer = (r) => {
  if (r.json?.decision !== undefined) return r.json.decision;
  if (r.code === 0) return "done";
  const { code, context } = r.json.error;
  return context?.reason === undefined ? code : `${code} ${context.reason}`;
};
/** Runs one command on a copy; a refusal must leave the copy's head where it was. */
async function onCopy(h, args, env = {}) {
  const copy = copyOf(h), before = diskHead(copy.history).position, r = await cliFor(copy.history, env)(args, { json: true });
  const said = answer(r);
  if (r.code !== 0) assert.equal(diskHead(copy.history).position, before, `${args.join(" ")} wrote nothing`);
  else if (args[0] === "revoke") assert.equal(diskHead(copy.history).position, before + 1);
  return said;
}
const STOPS = (h) => ({
  "agent terminate": ["agent", "terminate", "agent:1", "--succession", "rule:1", "--role", "role:1", "--tenure", "tenure:1"],
  revoke: REVOKE,
  "epoch advance": ["epoch", "advance", "agent:1", "--from", "1", "--to", "2"],
  "owner rotate-key --emergency": ["owner", "rotate-key", "--emergency", "--reason", "the witness is gone"],
  "witness remove": ["witness", "remove", h.proxy.url],
});
const OTHERS = (h) => ({ "agent create": ["agent", "create", "agent:3"], "witness sync": ["witness", "sync"], status: ["status"], authorize: ASK });
async function answers(h, commands, env) {
  const said = {};
  for (const [name, args] of Object.entries(commands)) said[name] = await onCopy(h, args, env);
  return said;
}
const same = (commands, value) => Object.fromEntries(Object.keys(commands).map((name) => [name, value]));
const space = (t) => { const s = scratch(); t.after(() => s.cleanup()); return s; };

test("witness gone, defaults of init: a minute after the last answer the owner can stop nothing", T, async (t) => {
  const h = await make(space(t), "default");
  assert.equal(JSON.parse(readFileSync(h.side, "utf8")).policy.cacheMs ?? 60_000, 60_000);
  await die(h);
  const asked = Date.now(), stops = STOPS(h), others = OTHERS(h);
  assert.deepEqual(await answers(h, stops), same(stops, "done"), "inside the window every stop is written");
  assert.ok(Date.now() - asked < 45_000, "the commands above ran inside the window");
  await sleep(asked + 62_000 - Date.now());
  assert.deepEqual(await answers(h, { ...stops, ...others }), same({ ...stops, ...others }, "WITNESS_UNAVAILABLE UNREACHABLE"));
  assert.equal(await onCopy(h, ["verify"]), "VERIFICATION_FAILED");
  assert.equal(await onCopy(h, ["verify", "--allow-unreachable-witness", "--reason", "it is gone"]), "done", "for this one command");
  assert.equal(await onCopy(h, [...ASK, "--no-witness", "--reason", "it is gone"]), "ALLOW", "a question that asks no witness is still answered");
  assert.equal(await onCopy(h, REVOKE), "WITNESS_UNAVAILABLE UNREACHABLE", "neither option opened the history for a write");
});

test("witness gone: cacheMs in the side file reaches back to the last sealed answer, for a day at most", T, async (t) => {
  const s = space(t), h = await make(s, "raise"), stops = STOPS(h);
  setCache(h.side, 1_000);
  await die(h);
  await sleep(2_500);
  assert.equal(await onCopy(h, REVOKE), "WITNESS_UNAVAILABLE UNREACHABLE");
  setCache(h.side, 2_000);
  assert.equal(await onCopy(h, REVOKE), "WITNESS_UNAVAILABLE UNREACHABLE", "raised, but the last answer is older than that");
  setCache(h.side, DAY);
  assert.deepEqual(await answers(h, stops), same(stops, "done"));
  assert.equal(await onCopy(h, ASK), "ALLOW", "the agent's checks run again too");
  const minimum = s.path("minimum.json");
  writeFileSync(minimum, JSON.stringify({ witnesses: [{ url: h.proxy.url, verifierKey: h.server.verifierKey }], cacheMs: 1_000 }), { mode: 0o600 });
  assert.deepEqual(await answers(h, stops, { IRONTRELLIS_WITNESS_POLICY: minimum }), same(stops, "WITNESS_UNAVAILABLE UNREACHABLE"), "a lower cacheMs in the environment's policy wins");
  setCache(h.side, DAY + 1);
  assert.deepEqual(await answers(h, stops), same(stops, "WITNESS_UNREADABLE WITNESS_STATE_UNREADABLE"), "one step above the most it may be");
  rmSync(h.side);
  assert.deepEqual(await answers(h, stops), same(stops, "WITNESS_UNAVAILABLE UNREACHABLE"), "without the side file there is no last answer");
});

test("witness back at its address without its data or with another key: stops are refused, also after raising cacheMs", T, async (t) => {
  for (const [name, options, reason] of [["empty", (h) => ({ keyFrom: h.server.dataDir }), "WITNESS_INVALID_RESPONSE REGISTRATION_DENIED"], ["rekeyed", () => ({}), "WITNESS_UNAVAILABLE INVALID_ANSWER"]]) {
    const s = space(t), h = await make(s, name), stops = STOPS(h);
    setCache(h.side, 1_000);
    await h.server.stop("SIGKILL");
    h.proxy.target = await startWitnessServer(s, { name: h.server.name, sub: "second", ...options(h) });
    await sleep(1_500);
    assert.deepEqual(await answers(h, stops), same(stops, reason), name);
    setCache(h.side, DAY);
    const { "witness remove": remove, ...rest } = stops, denied = name === "empty";
    assert.deepEqual(await answers(h, rest), same(rest, denied ? "WITNESS_UNAVAILABLE REGISTRATION_DENIED" : reason), `${name}: the write asks that server`);
    assert.equal(await onCopy(h, remove), denied ? "done" : reason, `${name}: only a witness that denies its own registration can be removed`);
    h.proxy.down = true;
    assert.deepEqual(await answers(h, stops), same(stops, "done"), `${name}: with that server off, the last sealed answer counts`);
  }
});

/** Whether the side file's cached answer carries the owner's seal. */
const sealed = (side) => Object.values(JSON.parse(readFileSync(side, "utf8")).witnesses)[0].latest.seal !== undefined;
const look = async (h) => (await h.cli(["witness", "status", "--no-remote"])).stdout;

test("a check without the owner key replaces the sealed answer: raising cacheMs then opens nothing, a copy kept after the owner's last command does", T, async (t) => {
  const asLibrary = async (h) => { freshProcess(); const store = core.openHistoryStore(h.history); try { await store.checkWitnesses(); } finally { store.close(); } };
  const asHook = async (h) => {
    freshProcess();
    const hook = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
    try { await hook.checkWitnesses(); } finally { hook.close(); }
  };
  const awayFromKey = async (h) => { const key = `${h.history}.owner-key.json`; renameSync(key, `${key}.away`); try { await asHook(h); } finally { renameSync(`${key}.away`, key); } };
  const asks = { "witness sync": [(h) => h.cli.ok(["witness", "sync"]), true], verify: [(h) => h.cli.ok(["verify"]), true], "witness status": [(h) => h.cli.ok(["witness", "status"]), true], "hook beside the key file": [asHook, true],
    status: [(h) => h.cli.ok(["status"]), false], authorize: [(h) => h.cli.ok(ASK), false], "library without the key": [asLibrary, false], "hook without the key": [awayFromKey, false] };
  for (const [name, [ask, stays]] of Object.entries(asks)) {
    const h = await make(space(t), "seal");
    await h.cli.ok(["witness", "sync"]);
    setCache(h.side, SHORT);
    const kept = readFileSync(h.side);
    await sleep(OLD);
    await ask(h);
    await die(h);
    assert.equal(sealed(h.side), stays, name);
    assert.match(await look(h), stays ? / SEALED-CACHE/ : /UNSEALED-CACHE/, name);
    setCache(h.side, DAY);
    const two = { revoke: REVOKE, "witness remove": STOPS(h)["witness remove"] };
    assert.deepEqual(await answers(h, two), same(two, stays ? "done" : "WITNESS_UNAVAILABLE UNREACHABLE"), name);
    writeFileSync(h.side, kept, { mode: 0o600 });
    setCache(h.side, DAY);
    assert.deepEqual(await answers(h, two), same(two, "done"), `${name}: with the kept copy`);
  }
});

test("a kept side file does not open an older history; an older history with its own older side file is not noticed", T, async (t) => {
  const h = await make(space(t), "older"), dir = dirname(h.history);
  await h.cli.ok(["witness", "sync"]);
  const older = new Map(readdirSync(dir).filter((name) => name.startsWith("history.jsonl")).map((name) => [name, readFileSync(join(dir, name))]));
  await h.cli.ok(REVOKE);
  await h.cli.ok(["witness", "sync"]);
  await die(h);
  const side = "history.jsonl.witness.json";
  for (const [name, bytes] of older) if (name !== side) writeFileSync(join(dir, name), bytes, { mode: 0o600 });
  setCache(h.side, DAY);
  assert.match(await look(h), /ROLLBACK_DETECTED/, "the look before anything else shows it");
  for (const args of [ASK, ["agent", "create", "agent:3"], ["witness", "remove", h.proxy.url]]) assert.equal(await onCopy(h, args), "WITNESS_UNAVAILABLE UNREACHABLE", args.join(" "));
  writeFileSync(h.side, older.get(side), { mode: 0o600 });
  setCache(h.side, DAY);
  assert.doesNotMatch(await look(h), /ROLLBACK_DETECTED/);
  assert.equal(await onCopy(h, ASK), "ALLOW", "the grant revoked later is back: only another copy of the history can tell");
});

test("witness gone: the way back as the guide prints it (docs/reference/witness-operations.md §6.4)", T, async (t) => {
  const guide = readFileSync(new URL("../../../docs/reference/witness-operations.md", import.meta.url), "utf8").split("### 6.4 ")[1].split("\n## ")[0];
  const [prepare, first, stop, replace] = [...guide.matchAll(/```sh\n([\s\S]*?)\n```/g)].map((block) => block[1].split("\n"));
  const cacheMs = Number(/change `policy\.cacheMs`, and nothing else, to `(\d+)`/.exec(guide)[1]);
  assert.match(guide, /From this moment the agent's requests are allowed again until you have revoked/);
  const s = space(t), h = await make(s, "guide"), next = await witnessAt(s, "guide-next.witness"), kept = s.path("kept.json");
  const value = { "<history>": h.history, "<authority>": "grant:1", "<agent>": "agent:1", "<epoch>": "1", "<next-epoch>": "2", "<dead-url>": h.proxy.url, "<new-url>": next.proxy.url, "<key>": next.server.verifierKey, "<token>": next.server.token };
  const run = async (line) => { const [program, ...words] = line.split(" ").map((word) => value[word] ?? word); assert.equal(program, "irontrellis"); return h.cli(words, { json: !words.includes("--json") }); };
  assert.match((await h.cli.ok(prepare[0].split(" ").slice(3))).stdout, /SYNCED/);
  setCache(h.side, SHORT);
  assert.equal(prepare[1], "cp <history>.witness.json <kept-copy>");
  copyFileSync(h.side, kept);
  assert.ok(readFileSync(kept, "utf8").includes(/the copy contains `("seal")`/.exec(guide)[1]));
  const { latest } = Object.values(JSON.parse(readFileSync(kept, "utf8")).witnesses)[0];
  assert.ok((await h.cli.ok(prepare[2].split(" ").slice(3))).stdout.includes(`sealed-cache, ${new Date(latest.fetchedAt).toISOString()}`), "the look shows the time of this sync");
  await sleep(OLD);
  await h.cli.ok(["status"]);
  await die(h);
  setCache(h.side, 1);
  assert.equal(answer(await run(stop[0])), "WITNESS_UNAVAILABLE UNREACHABLE");
  const untouched = readFileSync(h.side);
  assert.equal((await run(first[0])).code, 0, "the look works while everything else refuses");
  assert.match(await look(h), /UNSEALED-CACHE/);
  assert.deepEqual(readFileSync(h.side), untouched);
  copyFileSync(kept, h.side);
  assert.match(await look(h), / SEALED-CACHE/);
  assert.equal(await onCopy(h, ASK), "WITNESS_UNAVAILABLE UNREACHABLE");
  setCache(h.side, cacheMs);
  assert.equal(await onCopy(h, ASK), "ALLOW", "step 3 opens the agent's checks too");
  assert.equal(answer(await run(stop[0])), "done", stop[0]);
  assert.equal(await onCopy(h, ASK), "DENY", "the first command stops the agent");
  assert.equal(answer(await run(stop[1])), "done", stop[1]);
  const back = copyOf(h);
  setCache(back.side, 1);
  assert.equal(await onCopy(back, ASK), "WITNESS_UNAVAILABLE UNREACHABLE", "with the earlier value back, the old answer no longer counts");
  for (const line of replace.slice(0, -1)) assert.equal(answer(await run(line)), "done", line);
  const { policy, bound } = JSON.parse((await run(replace.at(-1))).stdout);
  assert.deepEqual([policy.requireOnOpen, policy.cacheMs, bound.map((witness) => witness.url)], [true, 60_000, [next.proxy.url]]);
  // Without the two options the new witness has neither.
  await h.cli.ok(["witness", "remove", next.proxy.url]);
  await h.cli.ok(["witness", "add", ...bindArgs(next.proxy, next.server)]);
  assert.equal(JSON.parse(readFileSync(h.side, "utf8")).policy.requireOnOpen, false);
});

test("witness back after the way back by hand: the saved side file goes back in its place and the stop stands", T, async (t) => {
  const s = space(t), h = await make(s, "back"), kept = readFileSync(h.side), saved = s.path("saved.json");
  setCache(h.side, SHORT);
  await sleep(OLD);
  await h.cli.ok(["status"]);
  h.proxy.down = true;
  copyFileSync(h.side, saved);
  assert.ok(!readFileSync(saved, "utf8").includes('"seal"'), "guard: the live file holds no sealed answer");
  writeFileSync(h.side, kept, { mode: 0o600 });
  setCache(h.side, DAY);
  assert.equal(answer(await h.cli(REVOKE, { json: true })), "done");
  h.proxy.down = false;
  copyFileSync(saved, h.side);
  assert.match((await h.cli.ok(["witness", "sync"])).stdout, /SYNCED/);
  assert.equal(await onCopy(h, ASK), "DENY");
  assert.equal(answer(await h.cli(["verify"], { json: true })), "done");
});

test("daily copy: one from before a key rotation no longer opens the history, one from after it does", T, async (t) => {
  const h = await make(space(t), "copy-rotated"), before = readFileSync(h.side);
  await h.cli.ok(["owner", "rotate-key"]);
  await h.cli.ok(["witness", "sync"]);
  const after = readFileSync(h.side);
  h.proxy.down = true;
  for (const [copy, wanted] of [[before, "WITNESS_UNAVAILABLE UNREACHABLE"], [after, "done"]]) {
    writeFileSync(h.side, copy, { mode: 0o600 });
    setCache(h.side, DAY);
    assert.equal(await onCopy(h, REVOKE), wanted);
  }
});

/** A program that is killed while it holds the side file's lock leaves the lock file. */
function killedWithLock(h) {
  const killed = spawnSync(process.execPath, ["-e", "import(process.argv[1]).then((m) => { m.acquireWitnessLock(process.argv[2]); process.kill(process.pid, 'SIGKILL'); })", new URL("../../core/dist/witness-state-lock.js", import.meta.url).href, h.side]);
  assert.deepEqual([killed.signal, existsSync(`${h.side}.lock`)], ["SIGKILL", true], "guard");
}

test("daily copy: with a killed program's lock beside the side file, witness sync says SYNCED and the sealed answer stays old; the time shown tells, and recover-lock ends it", { ...T, skip: process.platform === "win32" && "witness recover-lock removes nothing on Windows" }, async (t) => {
  const h = await make(space(t), "left-lock"), lock = `${h.side}.lock`;
  const sealedAt = () => { const { latest } = Object.values(JSON.parse(readFileSync(h.side, "utf8")).witnesses)[0]; assert.ok(latest.seal, "the side file holds a sealed answer"); return latest.fetchedAt; };
  const shows = async (at) => { const said = await look(h); assert.match(said, /SEALED-CACHE/); return said.includes(`sealed-cache, ${new Date(at).toISOString()}`); };
  killedWithLock(h);
  const old = sealedAt();
  for (let n = 0; n < 2; n += 1) {
    await sleep(50);
    assert.match((await h.cli.ok(["witness", "sync"])).stdout, /SYNCED/);
    assert.equal(sealedAt(), old, "not stored");
  }
  assert.ok(await shows(old), "the look shows the old time");
  await h.cli.ok(["witness", "recover-lock", "--confirm-all-stopped"]);
  assert.equal(existsSync(lock), false);
  await h.cli.ok(["witness", "sync"]);
  assert.ok(sealedAt() > old);
  assert.ok(await shows(sealedAt()));
});

test("a lock from another place: rotate-key and witness remove are recorded and name the lock; without a witness everything is then refused, after the removal until the lock is removed and the side file moved aside", { ...T, skip: process.platform === "win32" && "on Windows the system deletes the lock when the program ends" }, async (t) => {
  const next = await witnessAt(space(t), "place-next.witness");
  const locked = async (name) => {
    const h = await make(space(t), name), lock = `${h.side}.lock`;
    killedWithLock(h);
    // What a restarted Linux machine or a container that is gone leaves: the record names another place than this one.
    writeFileSync(lock, JSON.stringify({ ...JSON.parse(readFileSync(lock, "utf8")), host: "another-container" }), { mode: 0o600 });
    const kept = await h.cli(["witness", "recover-lock", "--confirm-all-stopped"]);
    assert.deepEqual([kept.code, /KEPT .*OTHER_PLACE/.test(kept.stdout), existsSync(lock)], [1, true, true]);
    return h;
  };
  const recorded = async (h, args) => {
    const before = diskHead(h.history).position, r = await h.cli(args, { json: true });
    assert.equal(answer(r), "COMMITTED_WITH_FINDING", args.join(" "));
    assert.deepEqual([r.json.error.context.finding.code, r.json.error.context.finding.reason], ["STORE_BUSY", "WITNESS_LOCK_OTHER_PLACE"], args.join(" "));
    assert.ok(diskHead(h.history).position > before, `${args.join(" ")}: recorded`);
  };
  const tells = async (h, wanted, why) => assert.equal(answer(await h.cli(REVOKE, { json: true })), wanted, why);

  const rotated = await locked("rotated");
  await recorded(rotated, ["owner", "rotate-key"]);
  for (const args of [["verify"], ["witness", "status"]]) assert.equal((await rotated.cli(args)).code, 0, `${args.join(" ")}: no finding`);
  setCache(rotated.side, DAY);
  rotated.proxy.down = true;
  await tells(rotated, "WITNESS_UNAVAILABLE UNREACHABLE", "the answer in the side file is from before the rotation");
  rotated.proxy.down = false;
  rmSync(`${rotated.side}.lock`);
  await rotated.cli.ok(["witness", "sync"]);
  rotated.proxy.down = true;
  await tells(rotated, "done", "with the lock removed, one sync brings the way back again");

  const h = await locked("removed");
  await die(h);
  setCache(h.side, DAY);
  await recorded(h, ["witness", "remove", h.proxy.url]);
  await tells(h, "WITNESS_UNAVAILABLE UNREACHABLE");
  rmSync(`${h.side}.lock`);
  await tells(h, "WITNESS_UNAVAILABLE UNREACHABLE", "the side file still names the removed witness");
  renameSync(h.side, `${h.side}.kept`);
  for (const args of [["witness", "add", ...bindArgs(next.proxy, next.server), "--require-on-open"], ["witness", "sync"], REVOKE, ["verify"]]) assert.equal(answer(await h.cli(args, { json: true })), "done", args.slice(0, 2).join(" "));
  assert.equal(JSON.parse(readFileSync(h.side, "utf8")).policy.requireOnOpen, true);
});

test("a witness that showed two logs: while the side file records it, neither witness remove nor witness add opens the history", T, async (t) => {
  for (const [name, init] of [["strict", []], ["lax", ["--no-require-on-open", "--reason", "an outage must not stop the owner"]]]) {
    const s = space(t), h = await make(s, `split-${name}`, { init });
    await otherLog(s, h);
    await sleep(1_500);
    assert.equal(answer(await h.cli(REVOKE, { json: true })), "WITNESS_SPLIT_VIEW");
    assert.deepEqual(await answers(h, STOPS(h)), same(STOPS(h), "WITNESS_SPLIT_VIEW"), name);
    h.proxy.target = h.server;
    assert.equal(await onCopy(h, ["witness", "add", ...bindArgs(h.proxy, h.server)]), "WITNESS_SPLIT_VIEW", `${name}: also with the first log back`);
    const aside = copyOf(h);
    rmSync(aside.side);
    assert.equal(answer(await aside.cli(["witness", "remove", h.proxy.url], { json: true })), "done", `${name}: with the side file moved aside, the first log is asked again`);
  }
});

test("a witness that showed two logs: the refusal leaves the side file in place; the way of the operations guide, for a known cause and the first log back, works", T, async (t) => {
  const s = space(t), h = await make(s, "split-out"), next = await witnessAt(s, "split-next.witness"), aside = `${h.side}.evidence`;
  await otherLog(s, h);
  await sleep(1_500);
  const refused = await h.cli(REVOKE, { json: true });
  assert.equal(answer(refused), "WITNESS_SPLIT_VIEW");
  // The printed step leaves the file where it is: after a restored backup it can be the only thing that still shows lost entries (known issue 173).
  assert.equal(refused.json.error.nextStep, "Stop all writers. Leave <history>.witness.json in place and find out why the witness showed two versions of its log. While this file records the alarm, witness remove and witness add are refused. If either the history or the witness was restored from a backup, or you're unsure, preserve both logs and contact us privately. Moving the file can hide lost entries, including a revocation.");
  assert.doesNotMatch(refused.json.error.nextStep, /aside|run irontrellis witness remove/);
  assert.match(await look(h), /WITNESS_SPLIT_VIEW/);
  const early = copyOf(h);
  rmSync(early.side);
  assert.notEqual(answer(await early.cli(["witness", "remove", h.proxy.url], { json: true })), "done", "moved aside while the second log still answers");
  h.proxy.target = h.server;
  renameSync(h.side, aside);
  for (const args of [["witness", "remove", h.proxy.url], ["witness", "add", ...bindArgs(next.proxy, next.server), "--require-on-open"], REVOKE, ["verify"]]) assert.equal(answer(await h.cli(args, { json: true })), "done", args.slice(0, 2).join(" "));
  assert.equal(answer(await h.cli(ASK, { json: true })), "DENY");
  assert.ok(existsSync(aside) && readFileSync(aside, "utf8").includes('"splitView"'), "the evidence is kept");
});

test("two witnesses: quorum 1 needs both, quorum 2 goes on with one, also when raised later; three with quorum 2 too", T, async (t) => {
  for (const [name, more, open] of [["q1", [[]], false], ["raised", [[]], true], ["q2", [["--quorum", "2"]], true], ["three", [[], ["--quorum", "2"]], true]]) {
    const h = await make(space(t), name, { more });
    // The guide's command for two witnesses already bound: one of them again, with the higher quorum.
    if (name === "raised") await h.cli.ok(["witness", "add", ...bindArgs(h.others[0].proxy, h.others[0].server), "--quorum", "2"]);
    await die(h);
    unseal(h, h.proxy);
    if (!open) { assert.deepEqual(await answers(h, STOPS(h)), same(STOPS(h), "WITNESS_UNAVAILABLE UNREACHABLE"), name); continue; }
    assert.equal(answer(await h.cli(ASK, { json: true })), "ALLOW", name);
    for (const command of ["revoke", "epoch advance", "agent terminate", "witness remove"]) assert.equal(answer(await h.cli(STOPS(h)[command], { json: true })), "done", `${name}: ${command}`);
    assert.equal(answer(await h.cli(ASK, { json: true })), "DENY", name);
  }
});

test("two witnesses, quorum 2, one dead for good: the owner writes up to the limit of unwitnessed events, stops the agent and replaces the witness", T, async (t) => {
  const s = space(t), h = await make(s, "end", { more: [["--quorum", "2", "--max-unwitnessed", "3"]] });
  const does = async (args) => answer(await h.cli(args, { json: true })), write = (id) => does(["agent", "create", id]);
  await die(h);
  // With quorum 2 one answer is enough, and the default minute is longer than these commands take.
  // Nothing counts as witnessed by two while one is dead, so ordinary writes end at the limit; stops do not.
  assert.deepEqual([await write("agent:a"), await write("agent:b"), await write("agent:c")], ["done", "done", "done"]);
  assert.equal(await write("agent:d"), "WITNESS_UNAVAILABLE MAX_UNWITNESSED");
  assert.equal(await does(ASK), "ALLOW");
  for (const name of ["epoch advance", "revoke", "agent terminate", "witness remove"]) assert.equal(await does(STOPS(h)[name]), "done", name);
  assert.equal(await write("agent:d"), "done", "removing the dead witness frees ordinary writes");
  // The removal leaves one witness and quorum 1, so the next one has to be added with --quorum 2 again.
  const next = await witnessAt(s, "end-next.witness");
  await h.cli.ok(["witness", "add", ...bindArgs(next.proxy, next.server)]);
  await die(next);
  unseal(h, next.proxy);
  assert.equal(await write("agent:e"), "WITNESS_UNAVAILABLE UNREACHABLE", "added without --quorum 2, the pair needs both");
  next.proxy.down = false;
  await next.server.start();
  await h.cli.ok(["witness", "add", ...bindArgs(next.proxy, next.server), "--quorum", "2"]);
  await die(next);
  assert.equal(await write("agent:e"), "done");
});

test("without requireOnOpen the owner stops the agent and replaces the dead witness", T, async (t) => {
  const s = space(t), h = await make(s, "lax", { init: ["--no-require-on-open", "--reason", "an outage must not stop the owner"] });
  setCache(h.side, 1_000);
  await die(h);
  await sleep(1_500);
  assert.deepEqual(await answers(h, STOPS(h)), same(STOPS(h), "done"));
  const next = await witnessAt(s, "lax-next.witness");
  await h.cli.ok(["witness", "remove", h.proxy.url]);
  await h.cli.ok(["witness", "add", ...bindArgs(next.proxy, next.server)]);
  assert.equal(answer(await h.cli(["verify"], { json: true })), "done");
});

test("witness gone: what already has the history open", T, async (t) => {
  const h = await make(space(t), "open");
  await h.cli.ok(["grant", "grant:short", "--to", "agent:1", "--actions", "pay-short", "--resources", "invoice", "--expires", "+20s"]);
  const granted = Date.now();
  await h.cli.ok(["witness", "sync"]);
  setCache(h.side, WINDOW);
  freshProcess();
  const { witnesses } = JSON.parse(readFileSync(h.side, "utf8")).policy;
  const plain = ownerOn(h.history), long = ownerOn(h.history, { extra: { witness: { witnesses, requireOnOpen: true, cacheMs: DAY } } }), none = ownerOn(h.history, { extra: { witness: false } });
  const hook = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
  for (const owner of [plain, long, none, hook]) t.after(() => owner.close());
  const ask = (owner, request = PAY) => owner.authorize(request).decision;
  /** As the hook does before each decision (hook.ts): ask when the last answer no longer counts. */
  const perEvent = async (owner) => { if (owner.witnessStatus()?.checkRequired === true) await owner.checkWitnesses(); return ask(owner); };
  await plain.checkWitnesses();
  await hook.checkWitnesses();
  assert.deepEqual([ask(plain), await perEvent(hook), await perEvent(long), ask(none)], ["ALLOW", "ALLOW", "ALLOW", "ALLOW"]);
  await die(h);
  await sleep(WINDOW + 1_000);
  assert.equal(await onCopy(h, REVOKE), "WITNESS_UNAVAILABLE UNREACHABLE", "the owner can no longer stop the agent");
  assert.deepEqual(await onCopy(h, ASK), "WITNESS_UNAVAILABLE UNREACHABLE", "and a new check is refused");
  await assert.rejects(perEvent(hook), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "UNREACHABLE", "the hook asks before each decision and stops with the owner");
  assert.equal(ask(plain), "ALLOW", "an open library handle that does not ask again goes on");
  await assert.rejects(plain.checkWitnesses(), (e) => e.code === "WITNESS_UNAVAILABLE");
  assert.equal(ask(plain), "ALLOW", "a failed check does not close it either");
  assert.equal(await perEvent(long), "ALLOW", "a host with a longer cacheMs of its own goes on for that long");
  assert.equal(ask(none), "ALLOW", "a host that opened without witnesses never stops for them");
  const short = { ...PAY, action: "pay-short" };
  assert.equal(ask(plain, short), "ALLOW");
  await sleep(granted + 21_000 - Date.now());
  assert.equal(ask(plain, short), "DENY", "the grant's own end date still ends it");
  assert.equal(ask(plain), "ALLOW");
  // A revocation that is written (here from the last sealed answer) reaches the handles that are open.
  setCache(h.side, DAY);
  await h.cli.ok(REVOKE);
  assert.deepEqual([ask(plain), ask(long), ask(none)], ["DENY", "DENY", "DENY"]);
});

test("only the owner is cut off: the agent's side still reaches the witness and is allowed", T, async (t) => {
  const s = space(t), h = await make(s, "cut");
  setCache(h.side, SHORT);
  // One address that is down for the owner's command and up for the agent's stands for two networks.
  h.proxy.down = true;
  await sleep(OLD);
  assert.equal(await onCopy(h, REVOKE), "WITNESS_UNAVAILABLE UNREACHABLE");
  h.proxy.down = false;
  assert.equal(await onCopy(h, ASK), "ALLOW");
});
