// r4 AT-092..095: actual relay rows. The earlier stand-in receipt remains
// historical scheduling evidence, not evidence for these real-body controls.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdirSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { h2Trace, storeCounters, resetStoreCountersForTests, setH2AwaitHook, STORE_CUT, POST_APPEND, HISTORY_READS, setWitnessClockForTests } from "#test-seams";
import { createRelayFixture, deferred, turn, sleep, closedStep, hooksWith } from "./support/relay-fixture.mjs";
const { confirmRelay } = await import("../src/adapter.ts");
const { openHistoryStore, openRelayOperator } = await import("../src/store.ts");
const core = await import("../src/index.ts");
const { configuration } = await import("../src/owner.ts");
const { relayWrites } = await import("../src/session-writes.ts");

const capture = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));
const submitted = (result) => assert.equal(result.invocation?.status, "SUBMITTED", JSON.stringify(result));
const kind = ({ event }) => event.data.kind ?? event.type;
const indexOf = (f, type, id) => f.events().findIndex((event) => event.type === type && event.data.intentId === id);
const awaits = () => h2Trace.filter((entry) => entry.kind === "AWAIT");
const v1 = () => h2Trace.some((entry) => entry.kind === "VALIDATE" && entry.name === "V1");
async function enteredFirst(entered, running) {
  await Promise.race([entered.promise, running.then(() => assert.fail("run settled before parked SIGN"))]);
}
async function stable(f) { const bytes = f.historyBytes(); await sleep(1000); assert.deepEqual(f.historyBytes(), bytes, "no append after close"); }

test("real writer: durable production hook gets the frozen three-method surface without a stand-in", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("real");
  let count, row;
  submitted(await shared.run(op, f.adapter(), hooksWith(async (...args) => {
    count = args.length; const relay = args[1];
    assert.ok(Object.isFrozen(relay));
    assert.deepEqual(Object.keys(relay).sort(), ["recordRelayExpired", "recordRelayIntent", "recordRelayResult"]);
    row = await relay.recordRelayIntent(f.intentInput(op.intentId)); return { status: "READY" };
  })));
  assert.equal(count, 2);
  assert.deepEqual(f.rows(op.intentId).map(({ event }) => [event.type, event.id]), [["RELAY_INTENT_RECORDED", row.eventId]]);
  assert.equal(f.events().some((event) => event.data.connector?.refusalCode === "RELAY_STANDIN"), false);
});

test("predicted staged-first admission has no writer before durable admission", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("staged"); let count;
  submitted(await shared.run(op, f.adapter(), { ...hooksWith(async (...args) => { count = args.length; return { status: "READY" }; }), stageFirstAdmission: true }));
  assert.equal(count, 1); assert.equal(f.rows().length, 0);
  assert.equal(f.events().filter((event) => event.type === "TRANSACTION_INTENT_ADMITTED").length, 1);
});

test("no connector signer gives no relay writer", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared({ connectorSigner: undefined }); let count;
  await shared.run(f.operation("no-connector"), f.adapter(), hooksWith(async (...args) => { count = args.length; return { status: "READY" }; }));
  assert.equal(count, 1); assert.equal(f.rows().length, 0);
});

test("AT-092: outside queued expiry then real EXPIRED/INTENT/ANCHORED hook steps complete before V1", async (t) => {
  const f = await createRelayFixture(t), queued = await f.seedOverdue("queued"), old = await f.seedOverdue("old");
  const shared = await f.openShared(), op = f.operation("at092"), written = [], counters = [];
  const outside = await shared.recording().connector.recordRelayExpired({ intentId: queued.intentId });
  assert.equal(f.rows(queued.intentId).at(-1).event.id, outside.eventId);
  assert.equal(f.state().relays.get(queued.intentId).status, "EXPIRED");
  h2Trace.length = 0;
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    for (const call of [() => relay.recordRelayExpired({ intentId: old.intentId }), () => relay.recordRelayIntent(f.intentInput(op.intentId)), () => relay.recordRelayResult(f.resultInput(op.intentId))]) {
      resetStoreCountersForTests(); const start = h2Trace.length;
      written.push(await call()); counters.push({ ...storeCounters });
      assert.equal(h2Trace.slice(start).filter((entry) => entry.kind === "AWAIT" && entry.name === "execution/gatewaySharedCoreForStore/relayStep/work:1").length, 1);
    }
    return { status: "READY" };
  })));
  const rows = f.rows().filter(({ event }) => written.some((result) => result.eventId === event.id));
  assert.deepEqual(rows.map(kind), ["EXPIRED", "RELAY_INTENT_RECORDED", "ANCHORED"]);
  assert.deepEqual(rows.map(({ event }) => event.data.intentId), [old.intentId, op.intentId, op.intentId]);
  assert.deepEqual(rows.map(({ event }) => event.id), written.map((result) => result.eventId));
  const admission = indexOf(f, "TRANSACTION_INTENT_ADMITTED", op.intentId), consumption = indexOf(f, "TRANSACTION_INTENT_CONSUMED", op.intentId);
  assert.ok(rows.every(({ index }) => admission < index && index < consumption)); assert.equal(consumption, rows.at(-1).index + 1);
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE" && ["V1", "V2"].includes(entry.name)).map((entry) => entry.name), ["V1", "V2"]);
  for (const counts of counters) { assert.ok(counts.poolPrefixHashes > 0); assert.equal(counts.fullReplays, 0); assert.equal(counts.resumes, 0); }
});

test("AT-092 contrast: a queued real expiry cannot settle inside its run's hook", { timeout: 10_000 }, async (t) => {
  const f = await createRelayFixture(t), old = await f.seedOverdue("contrast-old"), shared = await f.openShared(); let pending, race;
  submitted(await shared.run(f.operation("contrast"), f.adapter(), hooksWith(async () => {
    pending = shared.recording().connector.recordRelayExpired({ intentId: old.intentId });
    race = await Promise.race([pending.then(() => "settled", () => "settled"), sleep(2000).then(() => "guard")]); return { status: "READY" };
  })));
  assert.equal(race, "guard");
  const written = await pending;
  assert.equal(f.rows(old.intentId).at(-1).event.id, written.eventId);
});

test("AT-094(f): unawaited successful real step drains before V1", async (t) => {
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { await sleep(20); return sign(hash); } });
  const shared = await f.openShared(), op = f.operation("unawaited"); let pending;
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => { pending = relay.recordRelayIntent(f.intentInput(op.intentId)); return { status: "READY" }; })));
  const written = await pending, row = f.rows(op.intentId).find(({ event }) => event.id === written.eventId);
  assert.ok(row); assert.ok(row.index < indexOf(f, "TRANSACTION_INTENT_CONSUMED", op.intentId));
});

test("AT-094(e): real steps fired together sign serially in call order", async (t) => {
  let signing = 0, overlaps = 0;
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { if (++signing > 1) overlaps++; try { await sleep(10); return await sign(hash); } finally { signing--; } } });
  const old = await f.seedOverdue("serial-old"), shared = await f.openShared(), op = f.operation("serial");
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    await Promise.all([relay.recordRelayIntent(f.intentInput(op.intentId)), relay.recordRelayResult(f.resultInput(op.intentId)), relay.recordRelayExpired({ intentId: old.intentId })]); return { status: "READY" };
  })));
  assert.equal(overlaps, 0); assert.deepEqual(f.rows().slice(-3).map(kind), ["RELAY_INTENT_RECORDED", "ANCHORED", "EXPIRED"]);
});

test("complete validation refuses a real row after a restored-mtime old-byte edit", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("tamper"); let original, refused;
  try {
    await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
      await relay.recordRelayIntent(f.intentInput(op.intentId)); const input = f.resultInput(op.intentId), before = statSync(f.local.historyFile);
      original = f.historyBytes(); const changed = Buffer.from(original); changed[10] ^= 1;
      writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
      refused = await capture(relay.recordRelayResult(input)); return { status: "NOT_DISPATCHED", reason: "SYNTHETIC_TAMPER" };
    })).catch(() => {});
    assert.ok(refused?.error); assert.equal(f.historyBytes().length, original.length);
  } finally { if (original !== undefined) writeFileSync(f.local.historyFile, original); }
});

test("AT-094(c): foreign intents refuse without signing; EXPIRED accepts another actual overdue chain", async (t) => {
  const f = await createRelayFixture(t), old = await f.seedOverdue("foreign-old"), shared = await f.openShared(), op = f.operation("own");
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    const signs = f.signs(), bytes = f.historyBytes();
    for (const call of [() => relay.recordRelayIntent(f.intentInput("intent:other")), () => relay.recordRelayResult(f.resultInput("intent:other")), () => relay.recordRelayIntent(null), () => relay.recordRelayIntent([op.intentId])]) {
      await assert.rejects(call, (error) => error.code === "INVALID_INPUT");
    }
    assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), bytes);
    await relay.recordRelayExpired({ intentId: old.intentId }); return { status: "READY" };
  })));
  assert.equal(f.rows(old.intentId).at(-1).event.data.kind, "EXPIRED");
});

test("AT-094(a,b): retained writer is closed in submit and after the run", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("closed"), simulator = f.adapter(); let relay;
  const noWrite = async (call) => { const signs = f.signs(), bytes = f.historyBytes(); await assert.rejects(call, closedStep); assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), bytes); };
  submitted(await shared.run(op, { ...simulator, async submit(value) { await noWrite(() => relay.recordRelayIntent(f.intentInput(op.intentId))); return simulator.submit(value); } }, hooksWith(async (_context, writer) => { relay = writer; return { status: "READY" }; })));
  for (const [method, input] of [["recordRelayIntent", f.intentInput(op.intentId)], ["recordRelayResult", f.resultInput(op.intentId)], ["recordRelayExpired", { intentId: op.intentId }]]) await noWrite(() => relay[method](input));
});

test("AT-094(d): reentry from relayDispatchNotStarted refuses READ_UNAVAILABLE", async (t) => {
  const f = await createRelayFixture(t), old = await f.seedOverdue("callback-old"), op = f.operation("callback"); let relay, nested;
  const shared = await f.openShared({ relayDispatchNotStarted() { nested = capture(relay.recordRelayIntent(f.intentInput(op.intentId))); return true; } });
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, writer) => { relay = writer; await relay.recordRelayExpired({ intentId: old.intentId }); return { status: "READY" }; })));
  assert.equal((await nested).error?.code, "READ_UNAVAILABLE"); assert.equal(f.rows(op.intentId).length, 0);
});

test("inspection callback also refuses step reentry", async (t) => {
  const f = await createRelayFixture(t), op = f.operation("inspection"); let relay, nested;
  const shared = await f.openShared({ inspectOperation() { nested = capture(relay.recordRelayIntent(f.intentInput(op.intentId))); return { ok: true }; } });
  await shared.run(op, f.adapter(), hooksWith(async (_context, writer) => { relay = writer; shared.inspectOperationLocked(op.intentId); return { status: "READY" }; }));
  assert.equal((await nested).error?.code, "READ_UNAVAILABLE"); assert.equal(f.rows(op.intentId).length, 0);
});

test("AT-093: parked real write conflicts across processes; retry then run2 then recorder stay FIFO", { timeout: 15_000 }, async (t) => {
  const gate = deferred(), entered = deferred(); let park = true;
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { if (park) { entered.resolve(); await gate.promise; } return sign(hash); } });
  const shared = await f.openShared(), one = f.operation("fifo-one"), two = f.operation("fifo-two"), order = []; let retry;
  const running = shared.run(one, f.adapter(), hooksWith(async (_context, relay) => {
    assert.equal((await capture(relay.recordRelayIntent(f.intentInput(one.intentId)))).error?.code, "HISTORY_CONFLICT");
    retry = await relay.recordRelayIntent(f.intentInput(one.intentId)); return { status: "READY" };
  })).then((result) => { order.push("run1"); return result; });
  let second, recorder;
  try {
    await enteredFirst(entered, running); const marks = awaits().length;
    second = shared.run(two, f.adapter(), hooksWith(async () => { order.push("hook2"); return { status: "READY" }; })).then((result) => { order.push("run2"); return result; });
    recorder = shared.recording().connector.recordRefusal({ refusalId: "refusal:fifo", request: { actorId: "bea", action: "queued-denied", resource: "incident:42", claimedAt: f.clock.now() }, connector: { connectorId: "connector", refusalCode: "UPSTREAM_TEST", detailDigest: "0x" + "ef".repeat(32) } }).then((result) => { order.push("recorder"); return result; });
    await turn(); assert.deepEqual(order, []); assert.equal(awaits().length, marks);
    const source = [`const core=await import(${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)});`, `const owner=core.openLocalOwner({...${JSON.stringify({ historyFile: f.local.historyFile, domain: f.local.domain, owner: f.local.owner, controller: f.local.controller, witness: false })},now:()=>100});`, "try{await owner.createAgent({id:'foreign-during-sign'});await owner.flush();}finally{owner.close();}"].join("\n");
    const child = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", source], { encoding: "utf8", timeout: 10_000 }); assert.equal(child.status, 0, child.stderr);
  } finally { park = false; gate.resolve(); }
  const [firstResult, secondResult, recorded] = await Promise.all([running, second, recorder]); submitted(firstResult); submitted(secondResult);
  assert.deepEqual(order, ["run1", "hook2", "run2", "recorder"]); assert.equal(f.rows(one.intentId).length, 1); assert.equal(f.rows(one.intentId)[0].event.id, retry.eventId);
  const foreign = f.events().findIndex((event) => event.type === "AGENT_CREATED" && event.data.agentId === "foreign-during-sign"); assert.ok(foreign >= 0 && foreign < f.rows(one.intentId)[0].index);
  assert.ok(indexOf(f, "TRANSACTION_INTENT_ADMITTED", two.intentId) < f.events().findIndex((event) => event.id === recorded.eventId));
});

test("AT-093 cross-writer: next real step reloads an intervening owner append", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("reload");
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => { await relay.recordRelayIntent(f.intentInput(op.intentId)); await f.owner.createAgent({ id: "cara" }); await relay.recordRelayResult(f.resultInput(op.intentId)); return { status: "READY" }; })));
  const rows = f.rows(op.intentId), at = f.events().findIndex((event) => event.type === "AGENT_CREATED" && event.data.agentId === "cara"); assert.equal(rows.length, 2); assert.ok(rows[0].index < at && at < rows[1].index);
});

for (const step of ["intent", "ANCHORED"]) test(`AT-095 Core: close during real ${step} SIGN owns the native body`, { timeout: 10_000 }, async (t) => {
  const gate = deferred(), entered = deferred(); let park = false;
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { if (park) { entered.resolve(); await gate.promise; } return sign(hash); } });
  const shared = await f.openShared(), op = f.operation(`close-${step}`); let runSettled = false, closeSettled = false, closing;
  const running = shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    if (step === "ANCHORED") await relay.recordRelayIntent(f.intentInput(op.intentId)); park = true;
    await (step === "intent" ? relay.recordRelayIntent(f.intentInput(op.intentId)) : relay.recordRelayResult(f.resultInput(op.intentId))); return { status: "READY" };
  })).then((result) => { runSettled = true; return result; });
  try { await enteredFirst(entered, running); closing = shared.close().then(() => { closeSettled = true; });
    await assert.rejects(async () => shared.run(f.operation("after-close"), f.adapter(), hooksWith(async () => ({ status: "READY" }))), (error) => error.code === "READ_UNAVAILABLE");
    await turn(); assert.equal(runSettled, false); assert.equal(closeSettled, false);
  } finally { park = false; gate.resolve(); }
  submitted(await running); await closing; assert.equal(f.rows(op.intentId).length, step === "intent" ? 1 : 2); await stable(f);
});

test("AT-095 Core: close between steps accepts the admitted run's ANCHORED follow-on", { timeout: 10_000 }, async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("close-between"); let closing, closed = false;
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => { await relay.recordRelayIntent(f.intentInput(op.intentId)); closing = shared.close().then(() => { closed = true; }); await turn(); assert.equal(closed, false); await relay.recordRelayResult(f.resultInput(op.intentId)); return { status: "READY" }; })));
  await closing; assert.deepEqual(f.rows(op.intentId).map(kind), ["RELAY_INTENT_RECORDED", "ANCHORED"]);
  await assert.rejects(async () => shared.run(f.operation("too-late"), f.adapter(), hooksWith(async () => ({ status: "READY" }))), (error) => error.code === "READ_UNAVAILABLE"); await stable(f);
});

test("AT-094(g): synchronous hook throw closes queued work without late writes", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("sync-throw"); let pending, relay;
  const unhandled = [], listener = (error) => unhandled.push(error); process.on("unhandledRejection", listener); t.after(() => process.off("unhandledRejection", listener));
  const result = await shared.run(op, f.adapter(), hooksWith((_context, writer) => { relay = writer; pending = relay.recordRelayIntent(f.intentInput(op.intentId)); throw new Error("SYNTHETIC_SYNC_THROW"); }));
  // With a microtask-started chain, no body need have begun at a synchronous
  // throw. Drain work already begun or refuse it before signing; (h) separately
  // guarantees an in-flight SIGN and proves that close cannot race it.
  const settled = await capture(pending);
  if (settled.error !== undefined) assert.ok(closedStep(settled.error)); else assert.equal(f.rows(op.intentId).at(-1).event.id, settled.value.eventId);
  assert.equal(result.status, "NOT_DISPATCHED", JSON.stringify(result)); await assert.rejects(relay.recordRelayIntent(f.intentInput(op.intentId)), closedStep);
  await shared.close(); await stable(f); assert.deepEqual(unhandled, []);
});

for (const second of [false, true]) test(second ? "AT-094(i): failed hook cancels unbegun second step and drains first" : "AT-094(h): rejecting hook drains parked real write before run and close", { timeout: 10_000 }, async (t) => {
  const gate = deferred(), entered = deferred();
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { entered.resolve(); await gate.promise; return sign(hash); } });
  const shared = await f.openShared(), op = f.operation(second ? "reject-two" : "reject-one"), unhandled = [];
  const listener = (error) => unhandled.push(error); process.on("unhandledRejection", listener); t.after(() => process.off("unhandledRejection", listener));
  let pending, queued, retained, runSettled = false, closeSettled = false, closing, dispatchChecks = 0, checksAtHook; h2Trace.length = 0;
  const hooks = { ...hooksWith(async (_context, relay) => { checksAtHook = dispatchChecks; retained = relay; pending = relay.recordRelayIntent(f.intentInput(op.intentId)); await entered.promise; if (second) queued = relay.recordRelayResult(f.resultInput(op.intentId)); throw new Error("SYNTHETIC_HOOK_REJECTION"); }), noDispatchStart() { dispatchChecks++; return true; } };
  const running = shared.run(op, f.adapter(), hooks).then((result) => { runSettled = true; return result; });
  try { await enteredFirst(entered, running); await turn(); closing = shared.close().then(() => { closeSettled = true; }); await assert.rejects(retained.recordRelayIntent(f.intentInput(op.intentId)), closedStep); await turn(); assert.equal(runSettled, false); assert.equal(closeSettled, false); assert.equal(v1(), false); assert.equal(dispatchChecks, checksAtHook, "failed-hook dispatch-start check must wait for native drain"); }
  finally { gate.resolve(); }
  const row = await pending, result = await running; await closing; assert.equal(result.status, "NOT_DISPATCHED", JSON.stringify(result)); assert.equal(f.rows(op.intentId)[0].event.id, row.eventId); assert.equal(f.rows(op.intentId).length, 1);
  if (second) await assert.rejects(queued, closedStep); assert.equal(f.signs(), 1); await stable(f); assert.deepEqual(unhandled, []);
});

test("AT-094(j): an unawaited before-append rejection has no unhandled rejection or late row", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("late-reject"), unhandled = [];
  const listener = (error) => unhandled.push(error); process.on("unhandledRejection", listener); t.after(() => { process.off("unhandledRejection", listener); delete STORE_CUT.hook; }); let pending, beforeCut;
  const result = await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    STORE_CUT.hook = (name) => { if (name === "before-append") { beforeCut = f.historyBytes(); delete STORE_CUT.hook; throw new Error("SYNTHETIC_BEFORE_APPEND"); } };
    pending = relay.recordRelayIntent(f.intentInput(op.intentId)); return { status: "READY" };
  }));
  assert.ok(result); await assert.rejects(pending, (error) => error.code === "WRITE_UNCONFIRMED" && /SYNTHETIC_BEFORE_APPEND/.test(error.message));
  const physical = f.historyBytes();
  // Optional retained diagnostics never replace the live negative oracles.
  const evidence = process.env.IRONTRELLIS_RELAY_EVIDENCE_DIR;
  if (evidence !== undefined) {
    mkdirSync(evidence, { recursive: true });
    writeFileSync(join(evidence, "at094j-before-cut.jsonl"), beforeCut, { flag: "wx" });
    writeFileSync(join(evidence, "at094j-after-run.jsonl"), physical, { flag: "wx" });
    writeFileSync(join(evidence, "at094j-result.json"), JSON.stringify(result, null, 2) + "\n", { flag: "wx" });
  }
  assert.deepEqual(physical.subarray(0, beforeCut.length), beforeCut, "the fault did not alter the physical prefix");
  assert.equal(f.rows(op.intentId).length, 0);
  const fresh = openHistoryStore(f.local.historyFile, { inspect: true, witness: false });
  try {
    const state = fresh.state();
    assert.equal(state.relays.has(op.intentId), false, "fresh replay must not inherit a refused row from a failed append cache");
    assert.equal(state.events.some((event) => event.type === "RELAY_INTENT_RECORDED" && event.data.intentId === op.intentId), false);
  } finally { fresh.close(); }
  await shared.close(); await turn(); assert.deepEqual(unhandled, []);
  // Core drains this failure but does not convert a host READY into refusal.
  // S4A-N1's no-send oracle is exercised on the actual gateway, not inferred here.
});

for (const failed of ["intent", "ANCHORED"]) test(`S4A-N1 V1 facts: unawaited failed ${failed} row is not successful relay evidence`, async (t) => {
  let reject = false, sends = 0, blocked;
  const f = await createRelayFixture(t, { connectorSignHash(hash, sign) { if (reject) throw new Error("SYNTHETIC_REQUIRED_STEP_FAILURE"); return sign(hash); } });
  const shared = await f.openShared(), op = f.operation(`unawaited-failed-${failed}`), simulator = f.adapter();
  let pending;
  // Ordinary shared-Core adapter receives the actual detached V1 facts and
  // uses the production confirm. No fabricated RelayRecord or new escape is
  // supplied. The real gateway caller-handling controls live in its own file.
  const adapter = { ...simulator, submit(submission, facts) {
    blocked = confirmRelay(facts, true);
    if (blocked !== undefined) throw new Error(blocked);
    sends++; return simulator.submit(submission);
  } };
  await shared.run(op, adapter, hooksWith(async (_context, relay) => {
    if (failed === "ANCHORED") await relay.recordRelayIntent(f.intentInput(op.intentId));
    reject = true;
    pending = failed === "intent" ? relay.recordRelayIntent(f.intentInput(op.intentId)) : relay.recordRelayResult(f.resultInput(op.intentId));
    return { status: "READY" };
  }));
  await assert.rejects(pending, (error) => error.code === "SIGNER_FAILED");
  assert.equal(blocked, "RELAY_NOT_ANCHORED"); assert.equal(sends, 0);
  assert.equal(f.rows(op.intentId).length, failed === "intent" ? 0 : 1);
  assert.equal(f.rows(op.intentId).some(({ event }) => event.type === "RELAY_RESULT_RECORDED"), false);
});

test("R4-N2: hook microtask before Core-observed closure drains before V1 and close", { timeout: 10_000 }, async (t) => {
  const gate = deferred(), entered = deferred();
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { entered.resolve(); await gate.promise; return sign(hash); } });
  const shared = await f.openShared(), op = f.operation("microtask"); let retained, pending, runSettled = false, closeSettled = false, closing; h2Trace.length = 0;
  const running = shared.run(op, f.adapter(), hooksWith((_context, relay) => { retained = relay; queueMicrotask(() => { pending = relay.recordRelayIntent(f.intentInput(op.intentId)); }); return Promise.resolve({ status: "READY" }); })).then((result) => { runSettled = true; return result; });
  try { await enteredFirst(entered, running); await turn(); closing = shared.close().then(() => { closeSettled = true; }); await assert.rejects(retained.recordRelayIntent(f.intentInput(op.intentId)), closedStep); assert.equal(runSettled, false); assert.equal(closeSettled, false); assert.equal(v1(), false); }
  finally { gate.resolve(); }
  const row = await pending; submitted(await running); await closing; assert.equal(f.rows(op.intentId)[0].event.id, row.eventId); await stable(f);
});

test("durable resume has a fresh writer for the same real admission", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("resume"), flags = []; let firstWriter;
  const first = await shared.run(op, f.adapter(), hooksWith(async (context, relay) => { flags.push(context.resumed); firstWriter = relay; await relay.recordRelayIntent(f.intentInput(op.intentId)); return { status: "NOT_DISPATCHED", reason: "REVIEW_DELAY" }; })); assert.equal(first.status, "NOT_DISPATCHED");
  submitted(await shared.run(op, f.adapter(), { ...hooksWith(async (context, relay) => { flags.push(context.resumed); assert.notStrictEqual(relay, firstWriter); await assert.rejects(firstWriter.recordRelayResult(f.resultInput(op.intentId)), closedStep); await relay.recordRelayResult(f.resultInput(op.intentId)); return { status: "READY" }; }), stageFirstAdmission: true }));
  assert.deepEqual(flags, [false, true]); assert.equal(f.events().filter((event) => event.type === "TRANSACTION_INTENT_ADMITTED").length, 1); assert.deepEqual(f.rows(op.intentId).map(kind), ["RELAY_INTENT_RECORDED", "ANCHORED"]);
});

test("real input is captured before queueing; accessors are not evaluated", async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation("capture"); let getters = 0, original;
  submitted(await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => { await assert.rejects(relay.recordRelayIntent({ get intentId() { getters++; return op.intentId; } }), (error) => error.code === "INVALID_INPUT"); assert.equal(getters, 0); const input = f.intentInput(op.intentId); original = { ...input }; const pending = relay.recordRelayIntent(input); input.intentId = "intent:mutated"; input.target = "target:mutated"; input.expiresAt++; await pending; return { status: "READY" }; })));
  const data = f.rows(op.intentId)[0].event.data; assert.deepEqual([data.intentId, data.target, data.expiresAt], [original.intentId, original.target, original.expiresAt]);
});

// AT-097/098/103/104 use the same real history fixture. No shared helper is
// modified here, and no standalone format/replay AT-001..026 is claimed.
const operatorOptions = (f, extra = {}) => ({ ...f.local, ...f.operatorSigner, storageBinding: { ...f.storageBinding }, ...extra });
const operatorInput = (intentId, kind = "HELD", commandId = `command:${kind}`) => ({ intentId, kind, commandId, reason: "test-operator", ...(kind === "RESCHEDULED" ? { expiresAt: 120_000 } : {}) });
const openOperator = (f, extra = {}, host = { dispatchNotStarted: () => true }) => openRelayOperator(operatorOptions(f, extra), host);
async function anchoredPending(f, label) {
  const seeded = await f.seedPending(label);
  const result = await seeded.shared.run(seeded.op, f.adapter(), hooksWith(async (_context, relay) => {
    await relay.recordRelayResult(f.resultInput(seeded.intentId)); return { status: "NOT_DISPATCHED", reason: "FIXTURE_ANCHORED" };
  }));
  assert.equal(result.status, "NOT_DISPATCHED");
  assert.equal(f.state().relays.get(seeded.intentId).status, "ANCHORED");
  assert.equal(f.state().intentConsumptions.has(seeded.intentId), false);
  return seeded;
}
function internalFactory(f, identity, storageBinding) {
  const store = openHistoryStore(f.local.historyFile, { witness: false, now: f.clock.now });
  const config = configuration({ ...f.local, ...identity });
  const session = f.state().runtimeSessions.get(identity.session);
  let calls = 0;
  const writes = relayWrites(store, config, identity.session, session, (hash) => { calls++; return identity.signHash(hash); }, undefined, storageBinding);
  return { store, writes, signs: () => calls };
}

test("AT-097: runtime handles and package source entry points expose no relay writer", async (t) => {
  const f = await createRelayFixture(t);
  for (const identity of [f.operatorSigner, f.connectorSigner]) {
    const runtime = core.openLocalRuntime({ ...f.local, ...identity });
    assert.equal(Object.keys(runtime).some((key) => /relay/i.test(key)), false);
    for (const key of ["recordRelayIntent", "recordRelayResult", "recordRelayCompensation", "relayWrites"]) assert.equal(runtime[key], undefined);
  }
  const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
  for (const [name, value] of Object.entries(manifest.exports)) {
    const target = typeof value === "string" ? value : value.default ?? value["irontrellis-test"];
    if (target === "./package.json") continue;
    const sourcePath = target.startsWith("./dist/") ? target.replace("./dist/", "../src/") : "../" + target.slice(2);
    // TypeScript entry points emit .js; private JavaScript helpers retain .js.
    // Visit every exported entry point and fail if neither source exists.
    const tsPath = sourcePath.replace(/\.js$/, ".ts");
    const path = target.startsWith("./dist/") && existsSync(new URL(tsPath, import.meta.url)) ? tsPath : sourcePath;
    const exports = await import(new URL(path, import.meta.url));
    assert.equal(Object.keys(exports).some((key) => key === "relayWrites" || /^recordRelay/.test(key)), false, name);
  }
  // This is the source surface check. Packed inventories remain the separately
  // owned AT-021 gate; loading source entry points is not a package-pack proof.
});

test("AT-097: internal compensation requires a function host for all five kinds before signing", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("factory-host");
  const factory = internalFactory(f, f.operatorSigner, f.storageBinding);
  try {
    const bytes = f.historyBytes();
    for (const kind of ["EXPIRED", "CANCELLED", "RESCHEDULED", "HELD", "RELEASED"]) {
      const input = kind === "EXPIRED" ? { intentId: seeded.intentId, kind, reason: "deadline" } : operatorInput(seeded.intentId, kind);
      for (const host of [undefined, 1]) await assert.rejects(factory.writes.compensation(input, host), (error) => error.code === "INVALID_INPUT" && error.detail?.reason === "PRECONDITION_REQUIRED");
    }
    assert.equal(factory.signs(), 0); assert.deepEqual(f.historyBytes(), bytes);
  } finally { factory.store.close(); }
});

test("AT-097: every internal writer requires storage with an id, and compensation requires the right command-id presence", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("factory-storage");
  for (const storage of [undefined, { slot: f.storageBinding.slot }]) {
    const factory = internalFactory(f, f.connectorSigner, storage), bytes = f.historyBytes();
    try {
      for (const call of [() => factory.writes.intent(f.intentInput(seeded.intentId)), () => factory.writes.result(f.resultInput(seeded.intentId)), () => factory.writes.compensation({ intentId: seeded.intentId, kind: "EXPIRED", reason: "deadline" }, () => {})]) {
        await assert.rejects(call, (error) => error.code === "INVALID_INPUT" && error.detail?.reason === "RELAY_STORAGE_REQUIRED");
      }
      assert.equal(factory.signs(), 0); assert.deepEqual(f.historyBytes(), bytes);
    } finally { factory.store.close(); }
  }
  const factory = internalFactory(f, f.operatorSigner, f.storageBinding), bytes = f.historyBytes();
  try {
    for (const kind of ["CANCELLED", "RESCHEDULED", "HELD", "RELEASED"]) {
      const { commandId: _omitted, ...input } = operatorInput(seeded.intentId, kind);
      await assert.rejects(factory.writes.compensation(input, () => {}), (error) => error.code === "INVALID_INPUT" && error.detail?.reason === "COMMAND_ID_REQUIRED");
    }
    await assert.rejects(factory.writes.compensation({ intentId: seeded.intentId, kind: "EXPIRED", reason: "deadline", commandId: "forbidden" }, () => {}), (error) => error.code === "INVALID_INPUT" && error.detail?.reason === "COMMAND_ID_REQUIRED");
    assert.equal(factory.signs(), 0); assert.deepEqual(f.historyBytes(), bytes);
  } finally { factory.store.close(); }
});

test("AT-097 E02: an actual attempt file prevents all four operator kinds in their legal chain states", async (t) => {
  const f = await createRelayFixture(t), allow = await openOperator(f);
  try {
    for (const kind of ["CANCELLED", "RESCHEDULED", "HELD", "RELEASED"]) {
      const seeded = kind === "RESCHEDULED" ? await f.seedPending(`attempt-${kind}`) : await anchoredPending(f, `attempt-${kind}`);
      if (kind === "RELEASED") await allow.record(operatorInput(seeded.intentId, "HELD", "prepare-held"));
      assert.equal(f.state().relays.get(seeded.intentId).status, kind === "RESCHEDULED" ? "PENDING" : "ANCHORED");
      const path = join(f.directory, `attempt-${kind}.json`); writeFileSync(path, "synthetic attempt\n", { mode: 0o600 });
      const operator = await openOperator(f, {}, { dispatchNotStarted: () => !existsSync(path) });
      try {
        const bytes = f.historyBytes();
        await assert.rejects(operator.record(operatorInput(seeded.intentId, kind)), (error) => error.code === "TRANSITION_REJECTED" && error.detail?.hostCode === "DISPATCH_STARTED");
        assert.deepEqual(f.historyBytes(), bytes);
      } finally { await operator.close(); }
    }
  } finally { await allow.close(); }
});

test("AT-097 component: legal-state attempt refusal and ANCHORED reschedule priority", async (t) => {
  // Accepted E02 (Review 052403Z section 4): retain this independent legal-state
  // matrix and fresh ANCHORED RESCHEDULED guard before SIGN/host. The original
  // all-ANCHORED literal red remains sealed historical evidence.
  const f = await createRelayFixture(t), allow = await openOperator(f);
  try {
    for (const kind of ["CANCELLED", "RESCHEDULED", "HELD", "RELEASED"]) {
      const seeded = kind === "RESCHEDULED" ? await f.seedPending("legal-attempt-reschedule") : await anchoredPending(f, `legal-attempt-${kind}`);
      if (kind === "RELEASED") await allow.record(operatorInput(seeded.intentId, "HELD", "prepare-legal-held"));
      const attempt = join(f.directory, `legal-attempt-${kind}.json`); writeFileSync(attempt, "actual synthetic attempt\n", { mode: 0o600 });
      const operator = await openOperator(f, {}, { dispatchNotStarted: () => !existsSync(attempt) });
      try {
        const bytes = f.historyBytes();
        await assert.rejects(operator.record(operatorInput(seeded.intentId, kind)), (error) => error.code === "TRANSITION_REJECTED" && error.detail?.hostCode === "DISPATCH_STARTED");
        assert.deepEqual(f.historyBytes(), bytes);
      } finally { await operator.close(); }
    }
    const seeded = await anchoredPending(f, "reschedule-priority"); let signs = 0, hostCalls = 0;
    const operator = await openOperator(f, { signHash: (hash) => { signs++; return f.operatorSigner.signHash(hash); } }, { dispatchNotStarted() { hostCalls++; return false; } });
    try {
      const bytes = f.historyBytes();
      await assert.rejects(operator.record(operatorInput(seeded.intentId, "RESCHEDULED")), (error) => error.code === "TRANSITION_REJECTED" && error.detail?.reason === "RELAY_NOT_PENDING");
      assert.equal(signs, 0); assert.equal(hostCalls, 0); assert.deepEqual(f.historyBytes(), bytes);
    } finally { await operator.close(); }
  } finally { await allow.close(); }
});

test("AT-098(a,c,g): frozen operator inventory, four real command kinds and repeat identity", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("operator-kinds"); let signs = 0, hostCalls = 0;
  const extra = { signHash: (hash) => { signs++; return f.operatorSigner.signHash(hash); } };
  const host = { dispatchNotStarted() { hostCalls++; return true; } };
  const operator = await openOperator(f, extra, host);
  const inputs = ["HELD", "RELEASED", "RESCHEDULED", "CANCELLED"].map((kind) => operatorInput(seeded.intentId, kind));
  const recorded = [];
  try {
    assert.ok(Object.isFrozen(operator)); assert.deepEqual(Object.keys(operator).sort(), ["close", "record", "recordReadFacts", "view"]);
    for (const key of ["store", "state", "writer", "append", "repin", "setSigner", "reopen"]) assert.equal(operator[key], undefined, key);
    for (const input of inputs) {
      resetStoreCountersForTests();
      const row = await operator.record(input); recorded.push(row);
      assert.equal(row.eventId, core.relayCommandRowId(input.intentId, input.commandId)); assert.ok(Object.isFrozen(row));
      assert.ok(storeCounters.poolPrefixHashes > 0); assert.equal(storeCounters.fullReplays, 0);
    }
    assert.deepEqual(f.rows(seeded.intentId).slice(1).map(kind), ["HELD", "RELEASED", "RESCHEDULED", "CANCELLED"]);
    const bytes = f.historyBytes(), beforeSigns = signs, beforeHost = hostCalls;
    for (let i = 0; i < inputs.length; i++) {
      const repeated = await operator.record(inputs[i]);
      assert.equal(repeated.alreadyRecorded, true); assert.equal(repeated.eventId, recorded[i].eventId);
      assert.equal(repeated.position, recorded[i].receipt.position); assert.equal(repeated.seq, recorded[i].receipt.seq);
    }
    assert.equal(signs, beforeSigns); assert.equal(hostCalls, beforeHost); assert.deepEqual(f.historyBytes(), bytes);
    await assert.rejects(operator.record({ intentId: seeded.intentId, kind: "EXPIRED", commandId: "bad-expiry", reason: "deadline" }), (error) => error.code === "INVALID_INPUT");
    await assert.rejects(operator.record({ intentId: seeded.intentId, kind: "HELD", reason: "missing-id" }), (error) => error.code === "INVALID_INPUT");
  } finally { await operator.close(); }
  const reopened = await openOperator(f, extra, host);
  try { const before = f.historyBytes(), calls = signs; const repeated = await reopened.record(inputs[0]); assert.equal(repeated.alreadyRecorded, true); assert.equal(repeated.eventId, recorded[0].eventId); assert.equal(signs, calls); assert.deepEqual(f.historyBytes(), before); }
  finally { await reopened.close(); }
});

test("AT-098(b): constructor validation, credential matching, expired read and rollback refusal", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("constructor");
  const host = { dispatchNotStarted: () => true };
  for (const options of [operatorOptions(f, { session: "session:unknown" }), operatorOptions(f, { credential: core.generateKeyPair("ed25519", "wrong-operator").credential }), operatorOptions(f, { storageBinding: undefined }), operatorOptions(f, { storageBinding: { slot: "attempts" } })]) {
    const expected = options.session === "session:unknown" ? "RUNTIME_NOT_CURRENT" : options.credential !== undefined ? "KEY_MISMATCH" : "INVALID_INPUT";
    await assert.rejects(openRelayOperator(options, host), (error) => error.code === expected);
  }
  const credential = f.state().runtimeSessions.get(f.operatorSigner.session).credentialAddressKey;
  const matching = await openOperator(f, { credential }); await matching.close();
  const original = f.historyBytes(), ends = [...original.keys()].filter((i) => original[i] === 10), cut = original.subarray(0, ends.at(-2) + 1);
  try {
    writeFileSync(f.local.historyFile, cut);
    await assert.rejects(openOperator(f), (error) => error.code === "ROLLBACK_DETECTED");
    for (const forbidden of [{ acceptRollback: true }, { inspect: true }]) await assert.rejects(openOperator(f, forbidden), (error) => error.code === "INVALID_INPUT");
    assert.deepEqual(f.historyBytes(), cut);
  } finally { writeFileSync(f.local.historyFile, original); }
  f.clock.set(10_000_001); let signs = 0;
  const expired = await openOperator(f, { signHash: (hash) => { signs++; return f.operatorSigner.signHash(hash); } });
  try {
    assert.equal(expired.view({ now: f.clock.now(), intents: [seeded.intentId] }).relays[0].intentId, seeded.intentId);
    const bytes = f.historyBytes(); await assert.rejects(expired.record(operatorInput(seeded.intentId)), (error) => error.code === "RUNTIME_NOT_CURRENT");
    assert.equal(signs, 0); assert.deepEqual(f.historyBytes(), bytes);
  } finally { await expired.close(); }
});

test("AT-098 constructor: an absent or non-function host is rejected", async (t) => {
  const f = await createRelayFixture(t);
  for (const host of [undefined, {}, { dispatchNotStarted: 1 }]) {
    const bytes = f.historyBytes();
    await assert.rejects(openRelayOperator(operatorOptions(f), host), (error) => error.code === "INVALID_INPUT");
    assert.deepEqual(f.historyBytes(), bytes);
  }
});

test("AT-098 capture: options/host are captured once and configuration accessors are not evaluated", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("captured-operator"); let signs = 0, hostCalls = 0, replacements = 0, getterCalls = 0;
  const options = operatorOptions(f, { signHash: (hash) => { signs++; return f.operatorSigner.signHash(hash); } });
  const host = { dispatchNotStarted() { hostCalls++; return true; } };
  const operator = await openRelayOperator(options, host);
  try {
    options.storageBinding.id = "0x" + "cd".repeat(32); options.signHash = () => { replacements++; throw Error("replaced"); };
    host.dispatchNotStarted = () => { replacements++; return false; };
    await operator.record(operatorInput(seeded.intentId)); assert.equal(signs, 1); assert.equal(hostCalls, 1); assert.equal(replacements, 0);
  } finally { await operator.close(); }
  const bad = { ...operatorOptions(f), get credential() { getterCalls++; return "unreachable"; } };
  await assert.rejects(openRelayOperator(bad, { dispatchNotStarted: () => true }), (error) => error.code === "INVALID_INPUT"); assert.equal(getterCalls, 0);
});

test("AT-098(d): host boolean/promise/thenable/scalar matrix receives frozen locked facts", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("operator-host");
  const expectedStorage = core.storageGenerationView(f.state(), f.storageBinding), commitment = f.state().intentDeclarations.get(seeded.intentId).data.termsCommitment;
  let thenCalls = 0;
  const vectors = [
    ["false", () => false, "TRANSITION_REJECTED", "DISPATCH_STARTED"], ["throw", () => { throw Error("untrusted thrown value"); }, "TRANSITION_REJECTED", "STORAGE_UNAVAILABLE"],
    ["promise true", () => Promise.resolve(true), "INVALID_INPUT"], ["promise false", () => Promise.resolve(false), "INVALID_INPUT"], ["promise reject", () => Promise.reject(Error("synthetic rejected host")), "INVALID_INPUT"],
    ["thenable", () => ({ then(resolve) { thenCalls++; resolve(true); } }), "INVALID_INPUT"], ["never-settling promise", () => new Promise(() => {}), "INVALID_INPUT"],
    ...[1, "true", null, undefined].map((value) => [String(value), () => value, "INVALID_INPUT"]),
  ];
  const unhandled = [], listener = (error) => unhandled.push(error); process.on("unhandledRejection", listener); t.after(() => process.off("unhandledRejection", listener));
  for (const [label, answer, code, hostCode] of vectors) {
    await t.test(`AT-098(d) ${label}`, async () => {
      let called = 0, replaced = 0;
      const host = { dispatchNotStarted(...args) {
        called++; assert.equal(args.length, 2); assert.equal(args[0], seeded.intentId);
        const facts = args[1]; assert.ok(Object.isFrozen(facts)); assert.deepEqual(Object.keys(facts).sort(), ["recordRead", "storage", "termsCommitment"]);
        assert.equal(facts.recordRead.scope, "LOCKED_RELAY_CURRENT");
        assert.deepEqual(facts.recordRead.selector, { operationId: seeded.intentId, packedItem: null });
        assert.equal(facts.recordRead.operation.intentId, seeded.intentId);
        assert.deepEqual(facts.recordRead.operation.head, f.state().head);
        assert.deepEqual(facts.recordRead.operation.storageGeneration, expectedStorage);
        assert.deepEqual(facts.storage, expectedStorage); assert.equal(facts.termsCommitment, commitment); assert.ok(existsSync(f.local.historyFile + ".writer-lock"));
        const copy = structuredClone(facts); copy.storage.record.retired = true;
        return answer();
      } };
      const operator = await openOperator(f, {}, host); host.dispatchNotStarted = () => { replaced++; return true; };
      try {
        const bytes = f.historyBytes();
        const result = await Promise.race([capture(operator.record(operatorInput(seeded.intentId, "HELD", "host:matrix"))), sleep(250).then(() => ({ timeout: true }))]);
        assert.equal(result.timeout, undefined, "host return is never awaited"); assert.equal(result.error?.code, code); assert.equal(result.error?.mayHaveCommitted, false);
        if (hostCode !== undefined) assert.equal(result.error?.detail?.hostCode, hostCode);
        assert.equal(called, 1); assert.equal(replaced, 0); assert.deepEqual(f.historyBytes(), bytes); assert.equal(f.state().storageGenerations.get(f.storageBinding.id).retired, false);
      } finally { await operator.close(); }
    });
  }
  let operator, innerCalls = 0;
  operator = await openOperator(f, {}, { dispatchNotStarted() {
    for (const call of [() => operator.view({ now: f.clock.now(), intents: [seeded.intentId] }), () => operator.record(operatorInput(seeded.intentId)), () => operator.close()]) { assert.throws(call, (error) => error.code === "READ_UNAVAILABLE"); innerCalls++; }
    return true;
  } });
  try { await operator.record(operatorInput(seeded.intentId, "HELD", "host:reentry")); assert.equal(innerCalls, 3); }
  finally { await operator.close(); }
  assert.equal(thenCalls, 0); await turn(); await turn(); assert.deepEqual(unhandled, []);
});

test("AT-098(e): parked operator native write owns close and rejects new work", { timeout: 10_000 }, async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("operator-close"), gate = deferred(), entered = deferred(), order = []; let signs = 0;
  const operator = await openOperator(f, { async signHash(hash) { signs++; entered.resolve(); await gate.promise; return f.operatorSigner.signHash(hash); } });
  let closing;
  const recording = operator.record(operatorInput(seeded.intentId)).then((result) => { order.push("record"); return result; });
  try {
    await enteredFirst(entered, recording); closing = operator.close(); assert.strictEqual(operator.close(), closing);
    const observedClose = closing.then(() => { order.push("close"); });
    assert.throws(() => operator.view({ now: f.clock.now() }), (error) => error.code === "READ_UNAVAILABLE");
    await assert.rejects(operator.record(operatorInput(seeded.intentId, "CANCELLED", "late")), (error) => error.code === "READ_UNAVAILABLE");
    await turn(); assert.deepEqual(order, []); assert.equal(signs, 1); gate.resolve();
    const result = await recording; await observedClose; assert.deepEqual(order, ["record", "close"]);
    assert.equal(f.rows(seeded.intentId).at(-1).event.id, result.eventId); await stable(f);
  } finally { gate.resolve(); await operator.close(); }
});

test("AT-098(f): post-commit finding keeps its real event id and close resolves", async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedPending("operator-post"), operator = await openOperator(f); let committed;
  POST_APPEND.attestation = (value) => { committed = value; throw Error("SYNTHETIC_POST_COMMIT_FINDING"); };
  try {
    const outcome = await capture(operator.record(operatorInput(seeded.intentId)));
    assert.equal(outcome.error?.code, "COMMITTED_WITH_FINDING"); assert.equal(outcome.error?.mayHaveCommitted, true);
    assert.equal(outcome.error?.detail?.eventId, committed.eventId); assert.equal(f.rows(seeded.intentId).at(-1).event.id, committed.eventId);
  } finally { delete POST_APPEND.attestation; await operator.close(); }
});

const QUEUED_WORK = "execution/gatewaySharedCoreForStore/queuedRecording/work:1", POOLED_ENTRY = "store/#checkPooledPrefix/entry";
/** The call stack as text, deep enough to show the product frame that made this call (rerunWithinBudget, renewOnceAfterEntryExpiry). */
const callStack = () => { const limit = Error.stackTraceLimit; Error.stackTraceLimit = 64; try { return new Error().stack ?? ""; } finally { Error.stackTraceLimit = limit; } };
/**
 * AT-103's accounting (Astra 20261214T203618Z; G54, MAC-M22C-TRIAGE-01). The Mac m22c gate counted a fourth visit of the queued
 * recording's work (4 !== 3), consistent only with one allowed MR-413 rerun: the test counted attempts, not operations. The checks:
 *  - no witness: exactly three visits, one first attempt per operation (the control, unchanged);
 *  - witness: three logical operations in FIFO order, each with one or two attempts; a second attempt only after the store's own
 *    NOT_CHECKED (the one renewal renewOnceAfterEntryExpiry makes for it, and only for it) and with nothing appended between;
 *  - the three frozen results carry three distinct ids that are exactly the three new events, in FIFO order from the pre-call
 *    history length (a missing first id, index -1, can no longer pass), with all three types;
 *  - the one stall is on the expiry's FIRST visit, and the view was renewed before the expiry's FIRST signature (a later signature
 *    never replaces what the first observed).
 */
function queuedAccounting(r) {
  for (const result of r.results) { assert.ok(Object.isFrozen(result), "a frozen result"); assert.equal(typeof result.eventId, "string", "a result with an event id"); }
  const ids = r.results.map((result) => result.eventId);
  assert.equal(new Set(ids).size, 3, "three distinct event ids: " + ids.join(", "));
  assert.equal(r.events.length, r.before + 3, "exactly three events were added after the pre-call length " + r.before);
  assert.deepEqual(ids.map((id) => r.events.findIndex((event) => event.id === id)), [r.before, r.before + 1, r.before + 2],
    "the results are the three new events, in FIFO order from the pre-call history length " + r.before);
  assert.deepEqual(r.events.slice(r.before).map((event) => event.type), ["REQUEST_REFUSED", "RELAY_COMPENSATION_RECORDED", "EFFECT_RECORDED"]);
  if (!r.witnessed) {
    assert.deepEqual(r.visits.map((v) => [v.op, v.attempt]), [[1, 1], [2, 1], [3, 1]], "no witness: exactly three visits, one per operation");
    return;
  }
  assert.deepEqual([...new Set(r.visits.map((v) => v.op))], [1, 2, 3], "three logical operations, in FIFO order");
  let previousFirst;
  for (const op of [1, 2, 3]) {
    const attempts = r.visits.filter((v) => v.op === op);
    assert.ok(attempts.length === 1 || attempts.length === 2, "operation " + op + ": one or two attempts, not " + attempts.length);
    assert.deepEqual(attempts.map((v) => v.rerun), attempts.length === 1 ? [false] : [false, true], "operation " + op + ": a first entry, then at most the one rerun");
    assert.equal(attempts[0].helperRenewalsBefore, 0, "operation " + op + ": its first attempt follows no entry-expiry renewal");
    if (previousFirst !== undefined) assert.ok(attempts[0].historyBytes > previousFirst.historyBytes, "operation " + op + " starts after the previous operation appended");
    else assert.equal(attempts[0].historyBytes, r.beforeBytes, "operation 1 starts on the pre-call history");
    if (attempts.length === 2) {
      assert.equal(attempts[1].helperRenewalsBefore, 1, "operation " + op + ": its second attempt only after the store's own NOT_CHECKED (one entry-expiry renewal)");
      assert.equal(attempts[1].historyBytes, attempts[0].historyBytes, "operation " + op + ": nothing appended between its attempts");
    }
    previousFirst = attempts[0];
  }
  assert.deepEqual(r.stalls, [{ op: 2, attempt: 1 }], "one stall, on the expiry's first visit");
  assert.ok(r.requestsAtExpirySign > r.requestsBeforeExpiry, "stale view renewed before the expiry's first signature (" + r.requestsBeforeExpiry + " requests at its first visit, " + r.requestsAtExpirySign + " at its first signature)");
}
/**
 * The queued refusal, EXPIRED and effect, with the trace printed before any assertion: each visit of the queued work, classified
 * at its call site (a first attempt is queuedRecording's first entry and starts the next operation, the queue being FIFO with one
 * in flight; a rerun is made inside rerunWithinBudget and belongs to the operation in flight), with the history's size, the
 * connector signatures and witness requests so far, and the entry-expiry renewals since the previous visit. `force` (the
 * forced-retry cases): the witness read expires once inside operation force.op's entry, after its recording renewal (MR-413 site
 * 4) or after its signature (site 5), by the seam clock as in mr413-entry-expiry-relay.test.mjs.
 */
async function queuedRecorderOrder(t, witness, force) {
  const trace = { visits: [], signatures: [], stalls: [], forced: [] };
  let observing = false, renewalsSinceVisit = 0, armed = false, offset = 0, requestsBeforeExpiry, requestsAtExpirySign;
  const requests = () => witness?.state.requests.length;
  if (force !== undefined) {
    assert.deepEqual(Reflect.ownKeys(HISTORY_READS), [], "guard: no other history observer");
    setWitnessClockForTests({ mono: () => performance.now() + offset, wall: () => Date.now() + offset, learned() {} });
    Object.defineProperty(HISTORY_READS, "beginEntry", { configurable: true, enumerable: true, value(m) {
      if (armed && m.entry === POOLED_ENTRY) { armed = false; offset += 1001; const at = trace.visits.at(-1); trace.forced.push({ op: at?.op, attempt: at?.attempt, site: force.site }); }
      return undefined;
    } });
    t.after(() => { delete HISTORY_READS.beginEntry; setWitnessClockForTests(undefined); });
  }
  const policy = witness === undefined ? false : { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1, mode: "sync", maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 };
  const f = await createRelayFixture(t, { witness: policy, connectorSignHash(hash, sign) {
    const visit = observing ? trace.visits.at(-1) : undefined;
    if (visit !== undefined) {
      trace.signatures.push({ op: visit.op, attempt: visit.attempt, requests: requests() });
      if (witness !== undefined && visit.op === 2 && requestsAtExpirySign === undefined) requestsAtExpirySign = requests(); // the first only
    }
    const signature = sign(hash);
    if (visit === undefined || force?.site !== 5 || visit.op !== force.op || trace.forced.length > 0 || armed) return signature;
    return Promise.resolve(signature).then((value) => { armed = true; return value; });
  } });
  const old = await f.seedOverdue("queued-order-old"), shared = await f.openShared(), effectOp = f.operation("queued-effect");
  submitted(await shared.run(effectOp, f.adapter(), hooksWith(async () => ({ status: "READY" }))));
  await f.owner.flush();
  const before = f.events().length, beforeBytes = f.historyBytes().length;
  setH2AwaitHook((name) => {
    if (!observing) return;
    if (name === "witness/renew-read") { if (/renewOnceAfterEntryExpiry/.test(callStack())) renewalsSinceVisit += 1; return; }
    if (name !== QUEUED_WORK) return;
    const rerun = /rerunWithinBudget/.test(callStack()), last = trace.visits.at(-1);
    const visit = { op: rerun ? last?.op : (last?.op ?? 0) + 1, attempt: rerun ? (last?.attempt ?? 0) + 1 : 1, rerun,
      historyBytes: f.historyBytes().length, signs: f.signs(), requests: requests(), helperRenewalsBefore: renewalsSinceVisit };
    renewalsSinceVisit = 0;
    trace.visits.push(visit);
    if (force?.site === 4 && visit.op === force.op && visit.attempt === 1) armed = true;
    // The stale view: one stall, on the expiry's FIRST visit (operation 2, attempt 1), whichever visit number that is.
    if (witness !== undefined && visit.op === 2 && visit.attempt === 1) { requestsBeforeExpiry = requests(); trace.stalls.push({ op: 2, attempt: 1 }); return sleep(1100); }
  });
  const connector = shared.recording().connector; observing = true;
  let settled, events;
  try {
    const refusal = connector.recordRefusal({ refusalId: "refusal:queued-order", request: { actorId: "bea", action: "queue-order-denied", resource: "incident:42", claimedAt: f.clock.now() }, connector: { connectorId: "connector", refusalCode: "UPSTREAM_TEST", detailDigest: "0x" + "ef".repeat(32) } });
    const expiry = connector.recordRelayExpired({ intentId: old.intentId });
    const effect = connector.recordEffect({ effectId: "effect:queued-order", intentId: effectOp.intentId, measurer: { kind: "CONNECTOR", id: "connector" }, metric: "count", unit: "items", amount: "1", observedAt: f.clock.now() });
    settled = await Promise.all([refusal, expiry, effect].map(capture));
    events = f.events();
  } finally { observing = false; setH2AwaitHook(undefined); await shared.close(); }
  // The operation and attempt trace, before any assertion (a gate failure names the operation that retried).
  t.diagnostic("AT-103 trace " + JSON.stringify({ witness: witness !== undefined, force, before, beforeBytes,
    results: settled.map((s) => s.error === undefined ? s.value?.eventId : { error: s.error?.code ?? String(s.error), reason: s.error?.detail?.reason }),
    added: events.slice(before).map((event) => ({ id: event.id, type: event.type })), requestsBeforeExpiry, requestsAtExpirySign, ...trace }));
  for (const s of settled) assert.equal(s.error, undefined, String(s.error?.stack ?? s.error));
  queuedAccounting({ witnessed: witness !== undefined, before, beforeBytes, events, results: settled.map((s) => s.value), visits: trace.visits,
    stalls: trace.stalls, requestsBeforeExpiry, requestsAtExpirySign });
  if (force !== undefined) {
    assert.deepEqual(trace.forced, [{ op: force.op, attempt: 1, site: force.site }], "guard: the one forced expiry landed in operation " + force.op + "'s first attempt");
    assert.equal(trace.visits.filter((v) => v.op === force.op).length, 2, "operation " + force.op + " was entered again, once");
  }
}
test("AT-103: actual queued refusal/EXPIRED/effect preserve FIFO and frozen results", async (t) => queuedRecorderOrder(t));
test("AT-103 witness: queued EXPIRED renews its stale view before signing", { timeout: 20_000 }, async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const witness = await startFakeWitness({ name: "relay-queued-order", seed: 12901 });
  try { await queuedRecorderOrder(t, witness); } finally { await witness.close(); }
});
// One allowed MR-413 rerun (G54's forced reproduction, MAC-M22C-TRIAGE-01): the witness read expires once inside one operation's
// entry; that operation is entered again, the accounting above still holds and the stall stays on the expiry's first visit.
for (const site of [4, 5]) for (const op of [1, 2, 3]) test("AT-103 witness, one forced rerun (MR-413 site " + site + ", operation " + op + "): three operations, FIFO results, the stall on the expiry's first visit", { timeout: 30_000 }, async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const witness = await startFakeWitness({ name: "relay-queued-order-forced", seed: 12901 });
  try { await queuedRecorderOrder(t, witness, { site, op }); } finally { await witness.close(); }
});
test("AT-103 accounting contrasts: a missing first id, an append between a rerun's attempts, a rerun without the store's NOT_CHECKED, a third attempt, a stall off the expiry's first visit and a signature before the renewal each fail", () => {
  const event = (id, type) => ({ id, type });
  const valid = () => ({ witnessed: true, before: 20, beforeBytes: 1000,
    events: [...Array.from({ length: 20 }, (_, i) => event("e" + i, "X")), event("a", "REQUEST_REFUSED"), event("b", "RELAY_COMPENSATION_RECORDED"), event("c", "EFFECT_RECORDED")],
    results: ["a", "b", "c"].map((eventId) => Object.freeze({ eventId })),
    visits: [{ op: 1, attempt: 1, rerun: false, historyBytes: 1000, helperRenewalsBefore: 0 }, { op: 1, attempt: 2, rerun: true, historyBytes: 1000, helperRenewalsBefore: 1 },
      { op: 2, attempt: 1, rerun: false, historyBytes: 1500, helperRenewalsBefore: 0 }, { op: 3, attempt: 1, rerun: false, historyBytes: 2000, helperRenewalsBefore: 0 }],
    stalls: [{ op: 2, attempt: 1 }], requestsBeforeExpiry: 40, requestsAtExpirySign: 42 });
  queuedAccounting(valid()); // the control: one legitimate rerun passes
  const fails = (change, reason) => { const r = valid(); change(r); assert.throws(() => queuedAccounting(r), (e) => e.code === "ERR_ASSERTION" && reason.test(e.message), reason.source); };
  // A missing first id: its index is -1, which the earlier order check (p0 < p1 < p2) accepted.
  const old = (p) => p[0] < p[1] && p[1] < p[2];
  assert.ok(old([-1, 21, 22]), "guard: the earlier check passes a missing first id");
  fails((r) => { r.results[0] = Object.freeze({ eventId: "event:not-in-history" }); }, /FIFO order from the pre-call history length/);
  fails((r) => { r.visits[1].historyBytes = 1200; }, /nothing appended between its attempts/);
  fails((r) => { r.visits[1].helperRenewalsBefore = 0; }, /only after the store's own NOT_CHECKED/);
  fails((r) => { r.visits.splice(2, 0, { op: 1, attempt: 3, rerun: true, historyBytes: 1000, helperRenewalsBefore: 1 }); }, /one or two attempts/);
  fails((r) => { r.stalls = [{ op: 1, attempt: 2 }]; }, /one stall, on the expiry's first visit/);
  fails((r) => { r.requestsAtExpirySign = 40; }, /stale view renewed before the expiry's first signature/);
  fails((r) => { r.results[2] = r.results[1]; }, /three distinct event ids/);
  fails((r) => { r.events.push(event("d", "EFFECT_RECORDED")); }, /exactly three events were added/);
  fails((r) => { r.witnessed = false; }, /no witness: exactly three visits/);
});

test("AT-104 pure: actual ANCHORED facts and all specified confirm vectors with relay on/off", async (t) => {
  const f = await createRelayFixture(t), seeded = await anchoredPending(f, "confirm-base");
  const base = seeded.shared.operationFacts(seeded.intentId), position = base.relay.anchoredPosition;
  assert.equal(confirmRelay(base, true), undefined);
  const vectors = [
    ["(a) missing", (facts) => { delete facts.relay; }, "RELAY_NOT_ANCHORED"],
    ["(b) PENDING", (facts) => { facts.relay.status = "PENDING"; }, "RELAY_NOT_ANCHORED"],
    ["(c) EXPIRED", (facts) => { facts.relay.status = "EXPIRED"; }, "ANCHOR_EXPIRED"],
    ["(d) CANCELLED", (facts) => { facts.relay.status = "CANCELLED"; }, "RELAY_CANCELLED"],
    ["(e) HELD", (facts) => { facts.relay.held = true; }, "RELAY_HELD"],
    ["(f) admission id differs", (facts) => { facts.relay.admissionEventId = "event:other"; }, "ANCHORED_ADMISSION_MISSING"],
    ["(g) admission hash differs", (facts) => { facts.relay.anchoredHash = "0x" + "ef".repeat(32); }, "ANCHORED_ADMISSION_MISSING"],
    ["(h) deadline passed", (facts) => { facts.relay.expiresAt = 0; }, undefined],
    ["(i) selected report differs", (facts) => { facts.relay.reportDigest = "0x" + "cd".repeat(32); }, undefined],
    ["(j) storage differs", (facts) => { facts.relay.storageId = "0x" + "cd".repeat(32); }, "RELAY_STORAGE_MISMATCH"],
    ["(k1) recovery after admission", (facts) => { facts.storageGeneration.record.recoveryHeadPosition = position + 1; }, "STORAGE_RECOVERED"],
    ["(k2) recovery at admission inclusive", (facts) => { facts.storageGeneration.record.recoveryHeadPosition = position; }, "STORAGE_RECOVERED"],
    ["(k3) recovery head differs from earlier event position", (facts) => { facts.storageGeneration.record.eventPosition = position - 1; facts.storageGeneration.record.recoveryHeadPosition = position + 1; }, "STORAGE_RECOVERED"],
    ["(l) retired", (facts) => { facts.storageGeneration.record.retired = true; }, "STORAGE_RECOVERED"],
    ["(m) later event position is not recovery head", (facts) => { facts.storageGeneration.record.eventPosition = position + 99; facts.storageGeneration.record.recoveryHeadPosition = position - 1; }, undefined],
  ];
  // The deliberately inconsistent eventPosition/recoveryHead vectors are pure
  // data inputs explicitly required by r4, not accepted histories or writers.
  for (const [name, change, expected] of vectors) for (const relayEnabled of [true, false]) {
    await t.test(`AT-104 pure ${name}, relay ${relayEnabled ? "on" : "off"}`, () => {
      const facts = structuredClone(base); change(facts);
      assert.equal(confirmRelay(facts, relayEnabled), !relayEnabled && name.startsWith("(a)") ? undefined : expected);
    });
  }
});
for (const pending of [false, true]) test(`AT-104 V1: ${pending ? "actual PENDING chain" : "no chain"} cannot authorize the adapter send`, async (t) => {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation(pending ? "v1-pending" : "v1-no-chain"); let blocked, sent = 0, seen;
  const simulator = f.adapter(), adapter = { ...simulator, submit(submission, facts) {
    seen = facts; blocked = confirmRelay(facts, true);
    if (blocked !== undefined) throw Error(blocked); sent++; return simulator.submit(submission);
  } };
  await shared.run(op, adapter, hooksWith(async (_context, relay) => { if (pending) await relay.recordRelayIntent(f.intentInput(op.intentId)); return { status: "READY" }; }));
  assert.equal(seen.relay?.status, pending ? "PENDING" : undefined); assert.equal(blocked, "RELAY_NOT_ANCHORED"); assert.equal(sent, 0);
});
