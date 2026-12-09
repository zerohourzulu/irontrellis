import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, existsSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openHistoryStore, createLocalAttemptOwner, createLocalDomain, generateKeyPair, signHashWith, TRELLIS_FORMAT } from "@ramex-labs/irontrellis";
import { FORMAT1_TEST_TOOLING } from "@ramex-labs/irontrellis/internal-format1";
import { resetStoreCountersForTests, storeCounters, h2Trace, setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { createGateway } from "../dist/gateway.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

async function fixture(t, options = { mode: "per-call" }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-shared-runtime-")));
  const f = await setup(join(root, "case"), options), gateways = [];
  t.after(async () => { for (const gateway of gateways) await gateway.close(); f.owner.close(); rmSync(root, { recursive: true, force: true }); });
  return { ...f, directory: join(root, "case"), async open(extra = {}) {
    const gateway = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, ...extra });
    gateways.push(gateway); return gateway;
  } };
}
async function waitFor(predicate) {
  for (let i = 0; i < 300; i++) { if (predicate()) return; await new Promise((resolve) => setTimeout(resolve, 10)); }
  throw new Error("test condition deadline");
}

test("modern unrecorded gateway owns one replay and borrows refusal/connector writers", async (t) => {
  const f = await fixture(t); resetStoreCountersForTests();
  const gateway = await f.open();
  assert.equal(storeCounters.fullReplays, 1);
  assert.equal(storeCounters.resumes, 0);
  resetStoreCountersForTests();
  assert.equal((await gateway.run("create_incident_ticket", { title: "synthetic" })).status, "FORWARDED");
  await f.owner.revoke("write");
  resetStoreCountersForTests();
  const denied = await gateway.run("create_incident_ticket", { title: "denied" });
  assert.equal(denied.status, "DENIED"); assert.equal(denied.refusal.recorded, true);
  assert.equal(storeCounters.fullReplays, 0); assert.equal(storeCounters.resumes, 0);
  assert.equal(gateway.why("create_incident_ticket").decision, "DENY");
  assert.equal(storeCounters.fullReplays, 0); assert.equal(storeCounters.resumes, 0);
});

test("gateway close drains an admitted upstream call before disposing the shared owner and connection", async (t) => {
  const f = await fixture(t), gateway = await f.open();
  writeFileSync(join(f.directory, "tickets.control.json"), JSON.stringify({ delay: 150 }));
  const run = gateway.run("create_incident_ticket", { title: "closing" });
  await waitFor(() => existsSync(join(f.directory, "tickets.calls.jsonl")));
  let closed = false;
  const close = gateway.close(); assert.equal(gateway.close(), close);
  close.then(() => { closed = true; });
  assert.equal((await gateway.run("create_incident_ticket", { title: "too late" })).status, "REFUSED");
  await new Promise((resolve) => setTimeout(resolve, 20)); assert.equal(closed, false);
  assert.equal((await run).status, "FORWARDED");
  await close; assert.equal(closed, true);
  assert.equal(gateway.why("create_incident_ticket").status, "REFUSED");
});

test("gateway close drains a late borrowed refusal after its response budget expires", async (t) => {
  const f = await fixture(t); await f.owner.revoke("write");
  const keepAlive = setTimeout(() => {}, 5000); t.after(() => clearTimeout(keepAlive));
  let release, entered;
  const held = new Promise((resolve) => { release = resolve; });
  const signing = new Promise((resolve) => { entered = resolve; });
  t.after(() => release());
  const gateway = await f.open({ local: { ...f.local,
    refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 1 },
    async signHash(hash) { entered(); await held; return f.local.signHash(hash); },
  } });
  const run = gateway.run("create_incident_ticket", { title: "denied" });
  await signing;
  const result = await run; assert.equal(result.status, "DENIED"); assert.equal(result.refusal.recorded, false);
  let closed = false; const close = gateway.close().then(() => { closed = true; });
  await new Promise((resolve) => setTimeout(resolve, 20)); assert.equal(closed, false);
  release(); await close;
  const store = openHistoryStore(f.config.historyFile);
  try { assert.equal(store.state().refusals.size, 1); } finally { store.close(); }
});

test("older unrecorded gateway falls back only to fully verified opted-in read-only enforcement", async (t) => {
  const f = await fixture(t), historyFile = join(f.directory, "older.jsonl"), pair = generateKeyPair("ed25519", "key:older");
  const local = { historyFile, domain: createLocalDomain({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }),
    owner: "operator", controller: "host", session: "worker:1", now: Date.now, signHash: signHashWith(pair) };
  const writer = await createLocalAttemptOwner({ ...local, format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
  try {
    await writer.createAgent({ id: "worker" });
    await writer.admitRuntime({ agent: "worker", session: "worker:1", epoch: 1, key: "key:older", credential: pair.credential, expiresAt: Date.now() + 3600000 });
    await writer.grant({ id: "write", to: "worker", actions: ["create_ticket"], resources: ["queue:incident"], expiresAt: Date.now() + 3600000 });
  } finally { writer.close(); }
  await assert.rejects(f.open({ local, connectorSigner: undefined }), (error) => error.code === "FORMAT_READ_ONLY" && error.detail.reason === "FORMAT_1");
  const before = readFileSync(historyFile);
  const gateway = await f.open({ local: { ...local, enforceFromReadOnlyHistory: true }, connectorSigner: undefined });
  assert.equal((await gateway.run("create_incident_ticket", { title: "older" })).status, "FORWARDED");
  assert.deepEqual(readFileSync(historyFile), before);
});

test("modern profile and integrity failures never fall back to another runtime", async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.open({ local: { ...f.local, controller: "other-host" } }), (error) => error.code === "RUNTIME_NOT_CURRENT");
  await assert.rejects(f.open({ local: { ...f.local, format: TRELLIS_FORMAT, enforceFromReadOnlyHistory: true } }), (error) => error.code === "HISTORY_CONFLICT");
  const bytes = readFileSync(f.config.historyFile, "utf8");
  const lines = bytes.trimEnd().split("\n"), last = JSON.parse(lines.at(-1)); last.eventHash = "0x" + "00".repeat(32);
  lines[lines.length - 1] = JSON.stringify(last); writeFileSync(f.config.historyFile, lines.join("\n") + "\n");
  await assert.rejects(f.open(), (error) => error.code === "INVALID_HISTORY");
});

test("recorded gateway uses the sole owner with exactly V1 and V2 validations on first dispatch", async (t) => {
  const f = await fixture(t, { mode: "exactly-once" }); resetStoreCountersForTests();
  const gateway = await f.open();
  assert.equal(storeCounters.fullReplays, 1); assert.equal(storeCounters.resumes, 0);
  resetStoreCountersForTests(); h2Trace.length = 0;
  const result = await gateway.run("create_incident_ticket", { title: "recorded" });
  assert.equal(result.status, "RESPONSE_RETAINED", JSON.stringify(result));
  assert.equal(storeCounters.fullReplays, 0); assert.equal(storeCounters.resumes, 0);
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V1", "V2"]);
  assert.equal(storeCounters.poolPrefixHashes, 2);
  const start = h2Trace.findIndex((entry) => entry.kind === "DISPATCH_START"), v1 = h2Trace.findIndex((entry) => entry.kind === "VALIDATE" && entry.name === "V1");
  const v2 = h2Trace.findIndex((entry) => entry.kind === "VALIDATE" && entry.name === "V2");
  assert.ok(v1 >= 0 && start > v1 && v2 > start);
  assert.equal(h2Trace.slice(v1 + 1, start).some((entry) => entry.kind === "AWAIT" || entry.kind === "UNLOCK"), false);
  assert.equal(gateway.status("create_incident_ticket").canonicalResponseRecorded, true);
  assert.equal(gateway.why("create_incident_ticket").decision, "ALLOW");
  assert.equal(storeCounters.fullReplays, 0); assert.equal(storeCounters.resumes, 0);
});

test("a fault at the durable dispatch start stays unknown after reopen without forwarding", async (t) => {
  const f = await fixture(t, { mode: "exactly-once" }), gateway = await f.open();
  t.after(() => setH2AwaitHook(undefined));
  let starts = 0;
  setH2AwaitHook((name) => { if (name === "DISPATCH_START") { starts++; throw new Error("synthetic dispatch-fence fault"); } });
  const result = await gateway.run("create_incident_ticket", { title: "fenced" });
  setH2AwaitHook(undefined);
  assert.equal(starts, 1); assert.equal(result.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  assert.equal(existsSync(join(f.directory, "tickets.calls.jsonl")), false);
  await gateway.close();
  const restarted = await f.open();
  assert.equal(restarted.status("create_incident_ticket").status, "OUTCOME_UNKNOWN");
  assert.equal((await restarted.run("create_incident_ticket", { title: "fenced" })).status, "OUTCOME_UNKNOWN");
  assert.equal(existsSync(join(f.directory, "tickets.calls.jsonl")), false);
});

test("a host revocation after durable dispatch start cannot recall transmission", async (t) => {
  const f = await fixture(t, { mode: "exactly-once" }), gateway = await f.open();
  t.after(() => setH2AwaitHook(undefined));
  let current = true;
  setH2AwaitHook((name) => { if (name === "DISPATCH_START") current = false; });
  const result = await gateway.run("create_incident_ticket", { title: "already started" }, { assertCurrent() {
    if (!current) throw new Error("synthetic host revocation");
  } });
  setH2AwaitHook(undefined);
  assert.equal(existsSync(join(f.directory, "tickets.calls.jsonl")), true);
  assert.equal(result.canonicalDisposition, "OUTCOME_UNKNOWN", JSON.stringify(result));
  const store = openHistoryStore(f.config.historyFile);
  try { assert.equal(store.state().intentConsumptions.size, 0); } finally { store.close(); }
});
