// Actual gateway/relay lifecycle controls. Reports below are synthetic local
// fixtures for control flow, not chain/provider qualification.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { relayStorageFixture } from "./support/relay-storage-fixture.mjs";

const title = { title: "Synthetic real relay lifecycle" };
const turn = () => new Promise((resolve) => setImmediate(resolve));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const deferred = () => { let resolve; const promise = new Promise((yes) => { resolve = yes; }); return { promise, resolve }; };
const rows = (f) => f.state().events.filter((event) => event.data.intentId === f.operationId && ["RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED"].includes(event.type));

async function fixture(t, label) {
  const f = await relayStorageFixture(t, { label, versionSet: "2.4" });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: "relay-lifecycle" });
  const published = new Set();
  const persistReport = () => {
    const head = f.state().head.hash;
    if (!published.has(head)) { f.persist(); published.add(head); }
  };
  const open = (extra = {}) => f.open({ relay: { expiresAfterMs: 60_000 }, ...extra });
  const assertN0 = () => assert.equal(readdirSync(f.config.storage).some((name) => name.includes("relay")), false, "no host relay journal/marker");
  return { ...f, paths: f.paths(), open, persistReport, assertN0 };
}

async function enteredFirst(entered, running) {
  await Promise.race([entered.promise, running.then((result) => assert.fail(`run settled before relay SIGN: ${JSON.stringify(result)}`))]);
}

for (const timing of ["intent", "ANCHORED", "between"]) {
  test(`AT-095 gateway: close at real ${timing} timing drains the admitted run`, { timeout: 20_000 }, async (t) => {
    const f = await fixture(t, `lifecycle-${timing}`), gate = deferred(), entered = deferred();
    let gateway, closing, runSettled = false, closeSettled = false, parked = false;
    const connectorSigner = { session: f.connectorSigner.session, async signHash(hash) {
      const chain = f.state().relays.get(f.operationId);
      if (!parked && ((timing === "intent" && chain === undefined) || (timing === "ANCHORED" && chain?.status === "PENDING"))) {
        parked = true; entered.resolve(); await gate.promise;
      }
      return f.connectorSigner.signHash(hash);
    } };
    // Dispatch-start is a synchronous boundary. Only this named relay await
    // may park; an async function would also return a promise on every other
    // mark and would correctly be refused at synchronous Core boundaries.
    setH2AwaitHook((name) => {
      if (name === "gateway/await-018") f.persistReport();
      if (timing === "between" && name === "gateway/relay-await-003" && closing === undefined) {
        assert.equal(f.state().relays.get(f.operationId)?.status, "PENDING");
        closing = gateway.close().then(() => { closeSettled = true; });
        entered.resolve(); return gate.promise;
      }
    });
    try {
      gateway = await f.open({ connectorSigner });
      const running = gateway.run("create_incident_ticket", title).then((result) => { runSettled = true; return result; });
      try {
        await enteredFirst(entered, running);
        if (closing === undefined) closing = gateway.close().then(() => { closeSettled = true; });
        const late = await gateway.run("create_incident_ticket", title);
        assert.equal(late.reason ?? late.status, "GATEWAY_UNAVAILABLE", JSON.stringify(late));
        await turn(); assert.equal(runSettled, false); assert.equal(closeSettled, false);
      } finally { gate.resolve(); }
      const result = await running; await closing;
      assert.equal(result.dispatchPerformed, true, JSON.stringify(result));
      assert.equal(f.countCalls(), 1);
      assert.deepEqual(rows(f).map((event) => event.data.kind ?? event.type), ["RELAY_INTENT_RECORDED", "ANCHORED"]);
      const atClose = readFileSync(f.local.historyFile); await sleep(1000);
      assert.deepEqual(readFileSync(f.local.historyFile), atClose);
      f.assertN0();
    } finally { gate.resolve(); setH2AwaitHook(undefined); await gateway?.close(); }
  });
}

for (const rejected of ["intent", "ANCHORED"]) {
  test(`S4A-N1: rejected required ${rejected} row prevents send; explicit successful retry sends once`, { timeout: 20_000 }, async (t) => {
    const f = await fixture(t, `required-${rejected}`);
    let gateway, failed = false;
    const connectorSigner = { session: f.connectorSigner.session, async signHash(hash) {
      const chain = f.state().relays.get(f.operationId);
      if (!failed && ((rejected === "intent" && chain === undefined) || (rejected === "ANCHORED" && chain?.status === "PENDING"))) { failed = true; throw new Error("SYNTHETIC_REQUIRED_ROW_FAILURE"); }
      return f.connectorSigner.signHash(hash);
    } };
    setH2AwaitHook((name) => { if (name === "gateway/await-018") f.persistReport(); });
    try {
      gateway = await f.open({ connectorSigner });
      const first = await gateway.run("create_incident_ticket", title);
      assert.equal(failed, true, "the actual required row reached its signer");
      assert.equal(first.reason, "SIGNER_FAILED", JSON.stringify(first));
      assert.equal(first.dispatchPerformed, false); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths.attempt), false);
      assert.equal(rows(f).some((event) => event.type === "RELAY_RESULT_RECORDED"), false);
      if (rejected === "intent") assert.equal(rows(f).length, 0);
      const retried = await gateway.run("create_incident_ticket", title);
      assert.equal(retried.dispatchPerformed, true, JSON.stringify(retried)); assert.equal(f.countCalls(), 1);
      assert.deepEqual(rows(f).map((event) => event.data.kind ?? event.type), ["RELAY_INTENT_RECORDED", "ANCHORED"]);
      assert.equal(f.state().relays.get(f.operationId).status, "ANCHORED");
      f.assertN0();
    } finally { setH2AwaitHook(undefined); await gateway?.close(); }
  });
}
