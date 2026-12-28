import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { openOwner } from "../../hooks/dist/hook.js";
import { validateConfig } from "../../hooks/dist/config.js";
import { cliFor, freshProcess, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

/**
 * Several witnesses, a quorum that lets one of them miss records, and an older copy of the history: A holds the records the
 * copy lacks, B is as old as the copy. With the real CLI, the real witness server and the hook's own opening, a new process
 * for each. The copy's saved answers are too old (cacheMs is short and the rows wait), so the first program has to ask.
 * After the finding, every program has to ask again and is refused. A denied registration
 * stays as it was (KNOWN-ISSUES 157), and the owner's ways out stay open. The same rows inside one process and with an
 * asynchronous signer: packages/core/test/witness-seal-after-alarm.test.mjs.
 */
const T = { timeout: 300_000 };
const CACHE = 20_000, OLD = CACHE + 500;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const PAY = { actor: "agent:1", action: "pay", resource: "invoice" };
const ASK = ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"];
const REVOKE = ["revoke", "grant:1"];
const space = (t) => { const s = scratch(); t.after(() => s.cleanup()); return s; };

/** A history with `count` witnesses, all of which may be missing but one, and an agent with a grant. */
async function make(s, count = 2) {
  const history = s.path("history.jsonl"), cli = cliFor(history), side = `${history}.witness.json`, witnesses = [];
  for (let n = 1; n <= count; n += 1) {
    const server = await startWitnessServer(s, { name: `w${n}.witness` }), proxy = await startProxy(s, server);
    const bind = [proxy.url, "--verifier-key", server.verifierKey, "--token", server.token];
    await cli.ok(n === 1 ? ["init", "--owner", "ops", "--witness", ...bind] : ["witness", "add", ...bind, "--quorum", String(n)]);
    witnesses.push({ server, proxy });
  }
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["grant", "grant:1", "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", "2030-01-01T00:00:00Z"]);
  await cli.ok(["witness", "sync"]);
  const saved = JSON.parse(readFileSync(side, "utf8"));
  writeFileSync(side, JSON.stringify({ ...saved, policy: { ...saved.policy, cacheMs: CACHE } }), { mode: 0o600 });
  return { history, cli, side, witnesses };
}
const files = (h) => readdirSync(dirname(h.history)).filter((name) => name.startsWith("history.jsonl")).map((name) => join(dirname(h.history), name)).map((path) => [path, readFileSync(path)]);
const put = (saved) => { for (const [path, bytes] of saved) writeFileSync(path, bytes, { mode: 0o600 }); };
/** The grant is revoked while only `ahead` answers, then the copy from before is back. Returns the right copy's files. */
async function rollBack(h, ahead) {
  const old = files(h), missing = h.witnesses.filter((w) => w !== ahead);
  for (const { proxy } of missing) proxy.down = true;
  await h.cli(REVOKE);
  const right = files(h);
  for (const { proxy } of missing) proxy.down = false;
  put(old);
  assert.notDeepEqual(right[0][1], old[0][1], "guard: the revocation was written");
  return right;
}
/** This witness has lost its data, and denies the registration it once signed. */
const loseData = async (s, { server, proxy }) => { proxy.target = await startWitnessServer(s, { name: server.name, sub: `${server.name}-empty`, keyFrom: server.dataDir }); };

/** A refusal by its code; a denied registration by its reason (it comes under two codes). */
const named = (code, reason) => (reason === "REGISTRATION_DENIED" ? reason : code);
/** One call of the hook: a new process opens the history with the owner's key, asks if it has to, and decides. */
async function hook(h) {
  freshProcess();
  let owner;
  try {
    owner = openOwner(validateConfig({ history: h.history, owner: "ops", controller: "ops", agentId: "agent:1", policy: { readOnly: [], sideEffecting: [] } }, join(dirname(h.history), "irontrellis-hook.json")), () => Date.now());
    if (owner.witnessStatus()?.checkRequired === true) await owner.checkWitnesses();
    return owner.authorize(PAY).decision;
  } catch (error) { return named(error.code, error.detail?.reason); } finally { owner?.close(); }
}
const command = async (h, args) => {
  const r = await h.cli(args, { json: true });
  return r.json?.decision ?? (r.code === 0 ? "done" : named(r.json.error.code, r.json.error.context?.reason));
};
const sealed = (h, { proxy }) => Object.values(JSON.parse(readFileSync(h.side, "utf8")).witnesses).find((e) => e.url === proxy.url).latest?.seal !== undefined;

test("one witness ahead of the copy, one as old as it: every call of the hook and every command refuses; with the right copy back all go on at once", T, async (t) => {
  const h = await make(space(t)), right = await rollBack(h, h.witnesses[0]);
  await sleep(OLD);
  assert.deepEqual([await hook(h), await hook(h), await command(h, ASK), await command(h, REVOKE), await hook(h)], Array(5).fill("ROLLBACK_DETECTED"));
  assert.equal(sealed(h, h.witnesses[1]), false);
  put(right);
  assert.deepEqual([await command(h, ["witness", "sync"]), await hook(h), await command(h, ASK), await command(h, ["agent", "create", "agent:2"])], ["done", "DENY", "DENY", "done"]);
});

test("contrast: the witness that is ahead only doesn't answer: the other's answer is sealed and the copy is read, as quorum 2 allows", T, async (t) => {
  const h = await make(space(t));
  await rollBack(h, h.witnesses[0]);
  await sleep(OLD);
  h.witnesses[0].proxy.down = true;
  assert.deepEqual([await hook(h), sealed(h, h.witnesses[1]), await command(h, ASK)], ["ALLOW", true, "ALLOW"]);
});

for (const [order, ahead, denies] of [["the first witness is ahead, the third denies", 0, 2], ["the first denies, the third is ahead", 2, 0]]) test(`three witnesses, a rollback and a denial in one round (${order}): the second is as old as the copy and its answer is not sealed`, T, async (t) => {
  const s = space(t), h = await make(s, 3);
  await rollBack(h, h.witnesses[ahead]);
  await loseData(s, h.witnesses[denies]);
  await sleep(OLD);
  assert.deepEqual([await hook(h), sealed(h, h.witnesses[1]), await hook(h), await command(h, ASK)], ["ROLLBACK_DETECTED", false, "ROLLBACK_DETECTED", "ROLLBACK_DETECTED"]);
});

for (const before of [false, true]) test(`the owner's way out after a rollback, ${before ? "after two calls of the hook" : "without a call of the hook before"}: witness remove --accept-loss goes through`, T, async (t) => {
  const h = await make(space(t));
  await rollBack(h, h.witnesses[0]);
  await sleep(OLD);
  if (before) assert.deepEqual([await hook(h), await hook(h)], ["ROLLBACK_DETECTED", "ROLLBACK_DETECTED"]);
  assert.equal(await command(h, ["witness", "remove", h.witnesses[0].proxy.url, "--accept-loss", "--reason", "the later records are lost"]), "done");
  assert.deepEqual([await command(h, REVOKE), await hook(h)], ["done", "DENY"], "and the owner can stop the agent");
});

for (const before of [false, true]) test(`a denied registration stays as it was, ${before ? "after a call of the hook: its witness can be removed" : "without a call of the hook before: every command is refused"}`, T, async (t) => {
  const s = space(t), h = await make(s);
  await loseData(s, h.witnesses[0]);
  await sleep(OLD);
  const remove = ["witness", "remove", h.witnesses[0].proxy.url];
  if (!before) assert.deepEqual([await command(h, remove), await command(h, ASK)], ["REGISTRATION_DENIED", "REGISTRATION_DENIED"]);
  else assert.deepEqual([await hook(h), sealed(h, h.witnesses[1]), await hook(h), await command(h, remove)], ["REGISTRATION_DENIED", true, "ALLOW", "done"]);
});

test("known limit (KNOWN-ISSUES 157): one witness denies, the other is as old as the copy: a later call can be allowed", T, async (t) => {
  const s = space(t), h = await make(s);
  await rollBack(h, h.witnesses[0]);
  await loseData(s, h.witnesses[0]);
  await sleep(OLD);
  assert.deepEqual([await hook(h), await hook(h), await command(h, ASK)], ["REGISTRATION_DENIED", "ALLOW", "ALLOW"], "the grant is revoked in the newer history");
  await sleep(OLD);
  assert.equal(await hook(h), "REGISTRATION_DENIED");
});

test("a split view at one of two witnesses: every call refuses; the way out that the refusal prints works", T, async (t) => {
  const s = space(t), h = await make(s), [{ server, proxy }] = h.witnesses;
  const other = await startWitnessServer(s, { name: server.name, sub: "second-log", keyFrom: server.dataDir, config: { registration: "open" } });
  const elsewhere = cliFor(s.path("elsewhere.jsonl"));
  await elsewhere.ok(["init", "--owner", "ops", "--witness", other.url, "--verifier-key", other.verifierKey, "--token", other.token, "--mode", "sync"]);
  for (let n = 0; n < 12; n += 1) await elsewhere.ok(["agent", "create", `agent:${n}`]);
  proxy.target = other;
  await sleep(OLD);
  assert.deepEqual([await hook(h), sealed(h, h.witnesses[1]), await hook(h), await command(h, REVOKE)], ["WITNESS_SPLIT_VIEW", false, "WITNESS_SPLIT_VIEW", "WITNESS_SPLIT_VIEW"]);
  proxy.target = server;
  renameSync(h.side, `${h.side}.evidence`);
  assert.deepEqual([await command(h, ["witness", "remove", proxy.url]), await command(h, REVOKE), await hook(h)], ["done", "done", "DENY"]);
});
