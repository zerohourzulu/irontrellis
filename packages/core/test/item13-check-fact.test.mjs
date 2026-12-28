// Item 13, the fact beside the check: a host can read how the last full check of its history ran, and why when it was hashed.
// The host cannot infer it: Core hashes for several reasons that the file's length does not show. The fact is an observation; no
// check, no bound and no answer of Core's depends on it.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { tracked } from "./support/tmp.mjs";
import * as seams from "#test-seams";

// Each test says what is kept. A setting of the machine that runs the suite must not answer for it.
delete process.env.IRONTRELLIS_KEPT_HISTORY_MIB;
delete process.env.IRONTRELLIS_TEST_KEPT_HISTORY;

const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { openGatewaySharedCore, openHistoryStore, enablePooledPrefixChecks, historyCheckOf, EXECUTION_PREFIX_DIGEST } = await import("../src/store.ts");
const kept = await import("../src/kept-history.ts");

const MIB = 1024 * 1024;
const ON = Object.freeze({ chunkBytes: 512, minBytes: 0, boundBytes: 256 * MIB });
const keep = (options) => seams.setKeptHistoryForTests(options);
test.afterEach(() => keep(undefined));

async function fixture(t) {
  const directory = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13fact-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "item13-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  return { ...config, session: "session:1", signHash: signHashWith(pair) };
}
async function plain(t) {
  const local = await fixture(t);
  const store = openHistoryStore(local.historyFile, { witness: false, fsync: false, [EXECUTION_PREFIX_DIGEST]: true });
  t.after(() => { try { store.close(); } catch { /* closed by the test */ } });
  enablePooledPrefixChecks(store);
  const check = () => { store.withExclusiveWriter(() => {}); return historyCheckOf(store); };
  return { file: local.historyFile, store, check };
}

// First in this file: the process has no account and no scratch yet, so the whole charge is this store's.
test("item 13 fact: the need equals the account's own balance after a seeding check", async (t) => {
  keep({ ...ON, freshReserve: true });
  const before = seams.keptHistoryAccountForTests().grantedBytes ?? 0;
  assert.equal(before, 0, "nothing was charged before");
  const { check } = await plain(t);
  const fact = check();
  assert.equal(seams.keptHistoryAccountForTests().grantedBytes - before, fact.needBytes);
});

test("item 13 fact: nothing is claimed before a check; then the seeding check and the comparisons are named as such", async (t) => {
  keep(ON);
  const { file, store, check } = await plain(t);
  assert.equal(historyCheckOf(store), undefined, "no full check has run yet: not known");
  const first = check(), second = check();
  assert.deepEqual([first.how, first.reason], ["seeded", undefined]);
  assert.deepEqual([second.how, second.reason], ["compared", undefined]);
  const size = statSync(file).size;
  assert.equal(second.bytes, size);
  assert.equal(second.needBytes, kept.keptHistoryNeedBytes(size));
  assert.equal(second.limitBytes, ON.boundBytes);
  assert.ok(second.milliseconds >= 0 && Number.isFinite(second.milliseconds));
  assert.ok(Object.isFrozen(second), "a fact, and nobody's to change");
});

for (const [label, options, reason] of [
  ["keeping is off", undefined, "off"],
  ["the history is below the smallest size kept", { ...ON, minBytes: 1024 * MIB }, "small"],
  ["the bound refuses the memory", { ...ON, boundBytes: 1024 }, "denied"],
  ["an allocation fails", { ...ON, allocFault: 1, freshReserve: true }, "denied"],
]) test("item 13 fact: hashed, because " + label, async (t) => {
  keep(options);
  const { check } = await plain(t);
  const fact = check();
  assert.deepEqual([fact.how, fact.reason], ["hashed", reason]);
  assert.equal(fact.limitBytes, options?.boundBytes ?? 0);
});

test("item 13 fact: hashed, because another store of the process holds the memory, although this file alone would fit", async (t) => {
  keep({ ...ON, freshReserve: true });
  const a = await plain(t), b = await plain(t);
  a.check();
  const taken = seams.keptHistoryAccountForTests().grantedBytes;
  keep({ ...ON, boundBytes: taken + 1024 });
  const fact = b.check();
  assert.deepEqual([fact.how, fact.reason], ["hashed", "denied"]);
  assert.ok(statSync(b.file).size < fact.limitBytes, "the length alone would have said that it fits");
});

test("item 13 fact: a changed byte is found and the fact of the failed check is still told", async (t) => {
  keep(ON);
  const { file, store, check } = await plain(t);
  check(); check();
  const b = readFileSync(file); b[b.length >> 1] ^= 1; writeFileSync(file, b);
  assert.throws(() => store.withExclusiveWriter(() => {}), { code: "INVALID_HISTORY" });
  assert.equal(historyCheckOf(store).how, "compared");
});

test("item 13 fact: the shared handle passes it on for a recorded call, with the store's owner gone", async (t) => {
  keep(ON);
  const local = await fixture(t), shared = await openGatewaySharedCore(local);
  t.after(() => shared.close().catch(() => {}));
  for (let i = 0; i < 3; i += 1) shared.permission({ action: "read", resource: "incident:42" });
  const fact = historyCheckOf(shared);
  assert.deepEqual([fact.how, fact.reason], ["compared", undefined]);
});

test("item 13 fact: a worker thread and a wrong setting are told apart from a refused memory", async () => {
  const run = (setting, main) => new Promise((resolve, reject) => {
    const body = "import(" + JSON.stringify(new URL("../src/kept-history.ts", import.meta.url).href) + ").then((m) => require('node:worker_threads').parentPort.postMessage([m.keptHistoryReason(2 * 1024 * 1024), m.keptHistoryLimitBytes()]));";
    const w = new Worker(body, { eval: true, env: { ...process.env, IRONTRELLIS_KEPT_HISTORY_MIB: setting } });
    w.once("message", resolve); w.once("error", reject); void main;
  });
  assert.deepEqual(await run("128"), ["worker", 0]);
  assert.deepEqual(await run("128MiB"), ["off", 0]);
  assert.deepEqual(await run("0128"), ["off", 0]);
});

test("item 13 fact: the need of a file is what a fresh store is charged: 126 MiB fit under 128, one byte more does not", () => {
  assert.ok(kept.keptHistoryNeedBytes(126 * MIB) <= 128 * MIB);
  assert.ok(kept.keptHistoryNeedBytes(126 * MIB + 1) > 128 * MIB);
  assert.ok(kept.keptHistoryNeedBytes(126 * MIB + 1) <= 129 * MIB);
  assert.ok(kept.keptHistoryNeedBytes(16366 * MIB) <= 16384 * MIB);
  assert.ok(kept.keptHistoryNeedBytes(16366 * MIB + 1) > 16384 * MIB);
});
