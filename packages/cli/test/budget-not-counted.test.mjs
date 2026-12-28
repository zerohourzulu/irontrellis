// "budget show" says which calls a money budget counted without an amount, and that a metric was never used.
// Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { commitTerms, generateKeyPair, signHashWith } from "@ramex-labs/irontrellis";
import { createLocalAttemptOwner, createLocalDomain } from "@ramex-labs/irontrellis/local";
import * as core from "@ramex-labs/irontrellis/adapter";
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), HOUR = 3_600_000;
const open = { roleIds: null, actions: null, resources: null };
/** A history with an agent bea, the budgets named, and a runner for bea's calls (the plain library's run()). */
async function world(t, budgets, start = Date.now()) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-not-counted-"))));
  let clock = start, n = 0;
  const pair = generateKeyPair("ed25519", "key:bea");
  const local = { historyFile: join(dir, "h.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => clock, session: "s:bea", signHash: signHashWith(pair), witness: false };
  const owner = await createLocalAttemptOwner(local);
  await owner.createAgent({ id: "bea" }); await owner.createRole({ id: "buyer" });
  await owner.appoint({ agent: "bea", role: "buyer", tenure: "shift:1", number: 1 });
  await owner.admitRuntime({ agent: "bea", session: local.session, epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: start + 9 * HOUR });
  await owner.grant({ id: "pay", to: "bea", actions: ["pay"], resources: ["vendor:1", "vendor:2"], expiresAt: start + 9 * HOUR });
  for (const b of budgets) await owner.declareBudget({ subjects: { actorIds: ["bea"], ...open }, metric: null, period: { kind: "NONE" }, amountCap: "100", countCap: null, perOperationCap: null, notBefore: null, expiresAt: null, ...b });
  const store = core.openConfiguredEventStore(local);
  t.after(() => { store.close(); rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); });
  const adapter = {
    adapterProfile: core.approvedAdapterProfileForPolicy(store.state().genesis.adapterPolicyHash, core.REMOTE_SERVICE_REPORT_ADAPTER_ID),
    submit: (s) => { const i = core.deriveAdapterIdentity(s); return { status: "OUTCOME_UNKNOWN", idempotencyKey: i.idempotencyKey, submissionFingerprint: i.submissionFingerprint }; },
    reconcile: () => { throw new Error("no second delivery in this test"); },
  };
  const execution = core.openLocalExecution(local, adapter, "REMOTE_REPORT");
  return {
    owner,
    at: (value) => { clock = value; },
    call: async (more = {}) => { const id = `job:${++n}`; await execution.run({ id, intentId: id, action: "pay", resource: "vendor:1", role: "buyer", tenure: "shift:1", termsCommitment: commitTerms({ id }), ...more }); return store.state().intentAdmissions.has(id); },
    show: async (...args) => {
      const r = await runBounded(process.execPath, [BIN, "--history", local.historyFile, "--at", String(clock), "budget", "show", ...args], { env: { ...process.env, NO_COLOR: "1" } });
      assert.equal(r.code, 0, r.stdout + r.stderr); return r.stdout;
    },
  };
}

test("calls without an amount pass a money budget, and budget show says that nothing was deducted for them", async (t) => {
  const w = await world(t, [{ budgetId: "day" }, { budgetId: "calls", amountCap: null, countCap: 9 }]);
  for (let i = 0; i < 3; i++) assert.equal(await w.call(), true);
  const one = await w.show("day");
  assert.match(one, /remaining +100 \(amount\)/);
  assert.match(one, /^ +3 calls carried no amount: nothing was deducted for them$/m);
  assert.equal((await w.show()).match(/carried no amount/g)?.length, 1, "the list says it for the money budget and not for the count budget");
  assert.deepEqual(JSON.parse(await w.show("--json")).readNotes, ["budget day: 3 calls carried no amount: nothing was deducted for them"]);
});

test("budget declare and budget update say what an amount cap counts, and only for an amount cap", async (t) => {
  const history = join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-not-counted-")))), "h.jsonl");
  const run = async (...args) => { const r = await runBounded(process.execPath, [BIN, "--history", history, ...args], { env: { ...process.env, NO_COLOR: "1" } }); assert.equal(r.code, 0, r.stdout + r.stderr); return r.stdout; };
  const said = /An amount cap counts only calls that carry an amount\. Calls through the hook and through an MCP gateway that runs from gateway\.json carry none\. For the gateway, --count-cap \(it counts jobs and recorded calls only\) and the provider's own spending limit still limit them\. No budget counts a hook call, though a count cap that other calls have used up can still refuse it\. A grant with maxAmount \(--max-amount\) refuses every such call\./;
  await run("init", "--owner", "ops"); await run("agent", "create", "bea");
  assert.match(await run("budget", "declare", "day", "--actors", "bea", "--amount-cap", "100"), said);
  assert.match(await run("budget", "update", "day", "--amount-cap", "80"), said);
  assert.match(JSON.parse(await run("budget", "update", "day", "--amount-cap", "70", "--json")).warnings.join("\n"), said);
  assert.match(await run("budget", "declare", "each", "--actors", "bea", "--per-operation-cap", "60"), said, "a cap per operation has nothing to compare either");
  assert.match(await run("budget", "update", "each", "--per-operation-cap", "50"), said);
  assert.doesNotMatch(await run("budget", "update", "day", "--count-cap", "5"), /amount cap/);
  assert.doesNotMatch(await run("budget", "declare", "calls", "--actors", "bea", "--count-cap", "5"), /amount cap/);
});

test("only the calls of the period shown are named", async (t) => {
  const start = Date.now(), w = await world(t, [{ budgetId: "hourly", period: { kind: "FIXED_WINDOW", lengthMs: HOUR, originMs: start, carryUnused: false, carryCap: null } }], start);
  assert.equal(await w.call(), true); assert.equal(await w.call(), true);
  w.at(start + HOUR); assert.equal(await w.call(), true);
  assert.match(await w.show("hourly"), /^ +1 call carried no amount/m);
  w.at(start + 2 * HOUR); assert.doesNotMatch(await w.show("hourly"), /carried no amount/);
});

test("calls with and without an amount are told apart; after a change of the budget's subjects only Core's totals speak", async (t) => {
  const w = await world(t, [{ budgetId: "day" }, { budgetId: "free" }]);
  assert.equal(await w.call(), true); assert.equal(await w.call(), true);
  const other = { subjects: { actorIds: null, ...open, resources: ["vendor:2"] }, amountCap: "100", countCap: null, perOperationCap: null, expiresAt: null };
  await w.owner.updateBudget({ budgetId: "free", ...other });
  assert.match(await w.show("free"), /^ +nothing was deducted for the 2 calls counted$/m);
  assert.equal(await w.call({ amount: 30n }), true);
  const day = await w.show("day");
  assert.match(day, /remaining +70 \(amount\)/); assert.match(day, /^ +2 calls carried no amount/m);
  await w.owner.updateBudget({ budgetId: "day", ...other });
  assert.doesNotMatch(await w.show("day"), /carried no amount|nothing was deducted/, "a number that cannot be shown exactly is not shown");
});

test("differences that cancel out never give a wrong number: after an update, and with a role held but not used", async (t) => {
  const start = Date.now(), vendor = (id) => ({ subjects: { actorIds: null, ...open, resources: [id] } });
  const w = await world(t, [{ budgetId: "said", ...vendor("vendor:1") }, { budgetId: "silent", ...vendor("vendor:2") }, { budgetId: "role", subjects: { actorIds: null, ...open, roleIds: ["buyer"] }, notBefore: start + HOUR }], start);
  assert.equal(await w.call({ amount: 30n }), true); assert.equal(await w.call({ resource: "vendor:2" }), true);
  const caps = { amountCap: "100", countCap: null, perOperationCap: null, expiresAt: null };
  await w.owner.updateBudget({ budgetId: "said", ...vendor("vendor:2"), ...caps }); await w.owner.updateBudget({ budgetId: "silent", ...vendor("vendor:1"), ...caps });
  const said = await w.show("said"), silent = await w.show("silent");
  assert.match(said, /used +30 \(amount\) · 1 \(count\)/); assert.doesNotMatch(said, /carried no amount|nothing was deducted/, "the one call it counted was deducted");
  assert.match(silent, /used +0 \(amount\) · 1 \(count\)/); assert.match(silent, /^ +nothing was deducted for the 1 call counted$/m);
  await w.owner.createRole({ id: "clerk" }); await w.owner.appoint({ agent: "bea", role: "clerk", tenure: "shift:2", number: 1 });
  w.at(start + HOUR); for (const amount of [10n, 20n]) assert.equal(await w.call({ role: "clerk", tenure: "shift:2", amount }), true);
  w.at(start + HOUR + 1); assert.equal(await w.call({ amount: 20n, resource: "vendor:2" }), true);
  const role = await w.show("role");
  assert.match(role, /used +50 \(amount\) · 3 \(count\)/); assert.doesNotMatch(role, /carried no amount|nothing was deducted/, "the call without an amount came before its start");
});

test("a metric that no call has used is named with the metric the calls used", async (t) => {
  const w = await world(t, [{ budgetId: "eur", metric: "EUR" }]);
  assert.equal(await w.call({ amount: 80n }), true); assert.equal(await w.call({ amount: 500n }), true);
  assert.match(await w.show("eur"), /^ +no admitted call has used the metric EUR: 2 calls used amount, and this budget does not count them$/m);
  assert.equal(await w.call({ amount: 80n, metric: "EUR" }), true);
  assert.doesNotMatch(await w.show("eur"), /no admitted call/);
});

test("a budget that counts as it should gets no extra line and no JSON field", async (t) => {
  const w = await world(t, [{ budgetId: "eur", metric: "EUR" }, { budgetId: "day" }]);
  const quiet = async () => { assert.doesNotMatch(await w.show(), /carried no amount|no admitted call/); assert.equal(Object.hasOwn(JSON.parse(await w.show("--json")), "readNotes"), false); };
  await quiet();
  assert.equal(await w.call({ amount: 80n, metric: "EUR" }), true); await quiet();
  assert.equal(await w.call({ amount: 80n, metric: "EUR" }), false, "over the cap");
  assert.match(await w.show("eur"), /remaining +20 \(amount\)/);
});
