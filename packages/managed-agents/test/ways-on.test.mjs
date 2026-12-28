// The ways on that the README names, tried as it says.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { generateKeyPair, openHistoryStore, receiptCountOf, signHashWith } from "@ramex-labs/irontrellis";
import { governed } from "../dist/index.js";
import { setup, page, event } from "./helpers.mjs";

test("an event without an actor blocks its page each time; the page without it advances, and the event's evidence is kept", async (t) => {
  const s = await setup(t), rec = s.makeRec(), status = { id: "status1", type: "session.status", data: {} };
  let kept;
  for (let i = 0; i < 2; i++) {
    const blocked = await rec.reconcile(page(s, [event("e1"), status, event("e2")]));
    assert.equal(blocked.checkpointAdvanced, false);
    assert.deepEqual(blocked.outcomes.map((o) => o.status), [i ? "DUPLICATE" : "ACCEPTED", "UNREPRESENTABLE", i ? "DUPLICATE" : "ACCEPTED"]);
    kept = blocked.outcomes[1].sourceFile;
  }
  const next = await rec.reconcile(page(s, [event("e1"), event("e2")]));
  assert.equal(next.checkpointAdvanced, true);
  assert.equal(next.cursor, "page1");
  assert.equal(existsSync(kept), true);
});

test("a new session with a new journal: calls of the old session are looked up in the history", async (t) => {
  let pending = false;
  const s = await setup(t, { options: { awaitFinality: async (i) => pending ? { status: "PENDING" } : { status: "FINALIZED", idempotencyKey: i.idempotencyKey, admissionHeadHash: i.admissionHead.hash, fencingToken: "lease-1" } } });
  const open = { ...s.call, callId: "open" };
  assert.equal((await s.backend.record(s.call)).status, "CORE_RESULT");
  pending = true;
  assert.equal((await s.backend.record(open)).status, "UNCERTAIN");
  pending = false;
  s.backend.close();
  const key = generateKeyPair("ed25519", "key:a2");
  await s.owner.advanceEpoch({ agent: "a", from: 1, to: 2 });
  await s.owner.admitRuntime({ agent: "a", session: "session:a2", epoch: 2, key: "key:a2", credential: key.credential, expiresAt: 1000 });
  const local = { ...s.local, session: "session:a2", signHash: signHashWith(key) };
  assert.throws(() => governed({ ...s.options, local, initializeJournal: false }), /JOURNAL_INVALID/);
  const next = governed({ ...s.options, local, journalPath: join(s.dir, "recovery-2.json") });
  t.after(() => next.close());
  const old = JSON.parse(readFileSync(s.options.journalPath, "utf8")).calls, store = openHistoryStore(s.local.historyFile, { witness: false });
  t.after(() => store.close());
  for (const [call, receipts] of [[s.call, 1], [open, 0]]) {
    const r = await next.record(call);
    assert.deepEqual([r.status, r.error?.code], ["UNCERTAIN", "OPERATION_CONFLICT"]);
    const name = Object.keys(old).find((k) => old[k].digest === r.callHash);
    assert.equal(receiptCountOf(store.state(), "managed:" + name), receipts, call.callId);
  }
  assert.equal(s.effects, 1);
  assert.equal((await next.record({ ...s.call, callId: "new" })).status, "CORE_RESULT");
});

test("record is no log for a declined preview: it checks again and runs the tool when the authority is back", async (t) => {
  const s = await setup(t);
  await s.revoke();
  assert.equal((await s.backend.decide(s.call)).verdict, "DENY");
  await s.owner.grant({ id: "again", to: "a", actions: ["write"], resources: ["notes"], expiresAt: 500 });
  assert.equal(s.effects, 0);
  assert.equal((await s.backend.record(s.call)).status, "CORE_RESULT");
  assert.equal(s.effects, 1);
});
