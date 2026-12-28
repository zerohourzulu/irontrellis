// Governed calls and their reconciler on a history whose witness must be asked before it is read (requireOnOpen): the program works on after
// the witness's answer has run out, and without the witness it refuses before anything is admitted or sent. The witness is the core's in-test fake.
import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { governed } from "../dist/index.js";
import { setup, page, event } from "./helpers.mjs";

const CACHE_MS = 2000,
  runOut = () => new Promise((done) => setTimeout(done, CACHE_MS + 200));
async function witnessed(t, overrides) {
  const witness = await startFakeWitness({ name: "managed-agents" });
  t.after(() => witness.close());
  const s = await setup(t, {
      local: { witness: undefined },
      ...overrides,
    }),
    reconciler = s.makeRec();
  await s.owner.addWitness(
    { url: witness.url, verifierKey: witness.verifierKey },
    { mode: "sync", requireOnOpen: true, cacheMs: CACHE_MS },
  );
  return {
    s,
    witness,
    reconciler,
    call: (n) => ({ ...s.call, callId: "call:" + n }),
  };
}
const recorded = (r) => assert.equal(r.status, "CORE_RESULT", JSON.stringify(r));

test("a backend and a reconciler opened before the witness was bound work on after the answer has run out", { timeout: 60000 }, async (t) => {
  const { s, reconciler, call } = await witnessed(t);
  recorded(await s.backend.record(call(1)));
  await runOut();
  assert.equal((await s.backend.decide(call(2))).verdict, "ALLOW");
  await runOut();
  recorded(await s.backend.record(call(2)));
  await runOut();
  const result = await reconciler.reconcile(page(s, [event()]));
  assert.equal(result.checkpointAdvanced, true, JSON.stringify(result.outcomes));
  assert.equal(s.effects, 2);
});

test("a backend opened after the host has asked works on after the answer has run out", { timeout: 60000 }, async (t) => {
  const { s, call } = await witnessed(t),
    store = openHistoryStore(s.local.historyFile);
  await store.checkWitnesses();
  store.close();
  const backend = governed({ ...s.options, journalPath: join(s.dir, "second.json") });
  t.after(() => backend.close());
  for (const n of [1, 2]) {
    await runOut();
    recorded(await backend.record(call(n)));
  }
  assert.equal(s.effects, 2);
});

test("a handler that works longer than the answer counts is called once and its result is recorded", { timeout: 60000 }, async (t) => {
  const { s, call } = await witnessed(t, {
    mapping: {
      async execute() {
        await runOut();
        return { ok: true };
      },
    },
  });
  await runOut();
  for (const n of [1, 1]) recorded(await s.backend.record(call(n)));
});

test("witness gone: no verdict and no call, and the same call works when it is back", { timeout: 60000 }, async (t) => {
  const { s, witness, call } = await witnessed(t);
  await runOut();
  witness.down = true;
  assert.equal((await s.backend.decide(call(1))).verdict, "INDETERMINATE");
  const refused = await s.backend.record(call(1));
  assert.deepEqual([refused.status, refused.error?.code, s.effects], ["INDETERMINATE", "WITNESS_UNAVAILABLE", 0]);
  witness.down = false;
  recorded(await s.backend.record(call(1)));
  assert.equal(s.effects, 1);
});
