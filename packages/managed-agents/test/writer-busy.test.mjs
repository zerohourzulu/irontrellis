// Another program holds the history's writer lock at the moment a call's handler is about to be entered (an owner command, a
// second backend). The call waits for the lock, within Core's bound, and makes every check again once it has it. It tries
// again only when the lock was refused: nothing that ran under the lock is ever repeated.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { WRITER_LOCK_WAIT_MS } from "../../core/dist/writer-wait.js";
import { governed } from "../dist/index.js";
import { setup } from "./helpers.mjs";

const HOLDER = fileURLToPath(new URL("./support/hold-writer-lock.mjs", import.meta.url));
/** A backend whose finality answer comes just after another program took the writer lock for `hold` ms; `held` runs then. */
async function busy(t, hold, { mapping, options, held } = {}) {
  let s, ended;
  s = await setup(t, {
    mapping,
    options: {
      async awaitFinality(i) {
        const child = spawn(process.execPath, [HOLDER, s.local.historyFile, String(hold)], { stdio: ["ignore", "pipe", "inherit"] });
        t.after(() => child.kill());
        ended = once(child, "exit");
        assert.equal(String((await once(child.stdout, "data"))[0]), "held\n", "setup: the other program has the lock");
        held?.(s);
        return { status: "FINALIZED", idempotencyKey: i.idempotencyKey, admissionHeadHash: i.admissionHead.hash, fencingToken: "lease-1" };
      },
      ...options,
    },
  });
  const phases = () => Object.values(JSON.parse(readFileSync(s.options.journalPath, "utf8")).calls).map((c) => c.phase);
  return { s, phases, released: () => ended };
}

test("a call whose handler entry finds the writer lock taken waits for it and finishes", async (t) => {
  const { s, phases } = await busy(t, 600);
  const r = await s.backend.record(s.call);
  assert.equal(r.status, "CORE_RESULT", JSON.stringify(r));
  assert.equal(s.effects, 1);
  assert.deepEqual(phases(), ["RESULT"]);
});

test("a lock held past the bound leaves the call uncertain, and the answer says that the handler was not entered", async (t) => {
  const { s, phases, released } = await busy(t, WRITER_LOCK_WAIT_MS + 3000);
  const before = performance.now(), r = await s.backend.record(s.call);
  assert.ok(performance.now() - before >= WRITER_LOCK_WAIT_MS, "it waited as long as Core does");
  assert.equal(r.status, "UNCERTAIN", JSON.stringify(r));
  assert.equal(r.error.code, "STORE_BUSY");
  assert.equal(r.error.detail.handlerEntered, false);
  assert.equal(s.effects, 0);
  assert.deepEqual(phases(), ["PREPARED"]);
  await released();
  const again = await s.backend.record(s.call);
  assert.equal(again.status, "UNCERTAIN", "a repeat only looks up the status, as before");
  assert.equal(again.error?.detail?.handlerEntered, undefined, "a repeat did not see the first try, so it claims nothing");
  assert.equal(s.effects, 0);
});

for (const [name, end, code] of [
  ["fence", (s) => s.setFenced(true), "FENCED"],
  ["grant", (s) => s.setTime(600), "ADMISSION_NO_LONGER_CURRENT"],
  ["host session", (s) => s.setActive(false), "HOST_REVOKED"],
])
  test(`the ${name} ends while the call waits for the writer lock: the handler is not entered`, async (t) => {
    const { s } = await busy(t, 600, { held: (s) => setTimeout(() => end(s), 200) });
    const r = await s.backend.record(s.call);
    assert.equal(r.status, "UNCERTAIN", JSON.stringify(r));
    assert.equal(r.error.code, code);
    assert.equal(s.effects, 0);
  });

test("two backends with the same call at once: the handler is entered once", async (t) => {
  const { s } = await busy(t, 600);
  const other = governed({ ...s.options, initializeJournal: false });
  t.after(() => other.close());
  const both = await Promise.all([s.backend.record(s.call), other.record(s.call)]);
  assert.equal(s.effects, 1);
  assert.ok(both.some((r) => r.status === "CORE_RESULT"), JSON.stringify(both));
  assert.equal((await other.record(s.call)).status, "CORE_RESULT");
  assert.equal(s.effects, 1);
});

/** A backend whose first signature (before the admission) comes just after another program took the writer lock for `hold` ms. */
async function busyBefore(t, hold, held) {
  const s = await setup(t);
  let first = true;
  const signHash = async (hash) => {
    const signature = await s.local.signHash(hash);
    if (first) {
      first = false;
      const child = spawn(process.execPath, [HOLDER, s.local.historyFile, String(hold)], { stdio: ["ignore", "pipe", "inherit"] });
      t.after(() => child.kill());
      await once(child.stdout, "data");
      held?.(s);
    }
    return signature;
  };
  const backend = governed({ ...s.options, local: { ...s.local, signHash }, initializeJournal: false });
  t.after(() => backend.close());
  return { s, backend, admitted: () => s.events().filter((e) => e.type === "TRANSACTION_INTENT_ADMITTED").length };
}
test("the lock taken before the admission: the call waits, is admitted once and finishes", async (t) => {
  const { s, backend, admitted } = await busyBefore(t, 600);
  const r = await backend.record(s.call);
  assert.equal(r.status, "CORE_RESULT", JSON.stringify(r));
  assert.deepEqual([s.effects, admitted()], [1, 1]);
});
test("the grant ends while the call waits for the lock before its admission: it is refused, and nothing is admitted", async (t) => {
  const { s, backend, admitted } = await busyBefore(t, 600, (s) => setTimeout(() => s.setTime(600), 200));
  const r = await backend.record(s.call);
  assert.equal(r.status, "DENIED", JSON.stringify(r));
  assert.deepEqual([s.effects, admitted()], [0, 0]);
});

test("a write by another program before the admission: the answer says that nothing was admitted, and the same call may be repeated", async (t) => {
  const s = await setup(t);
  let writes = 0;
  const signHash = async (hash) => {
    if (writes++ === 0) await s.owner.createAgent({ id: "written-meanwhile" });
    return s.local.signHash(hash);
  };
  const backend = governed({ ...s.options, local: { ...s.local, signHash }, initializeJournal: false });
  t.after(() => backend.close());
  const r = await backend.record(s.call);
  assert.deepEqual([r.status, r.error?.code, r.error?.mayHaveCommitted, s.effects], ["INDETERMINATE", "HISTORY_CONFLICT", false, 0]);
  assert.equal(s.events().some((e) => e.type === "TRANSACTION_INTENT_ADMITTED"), false);
  assert.match(r.error.detail?.message ?? "", /Nothing was admitted; the same call may be repeated\.$/);
  assert.equal((await backend.record(s.call)).status, "CORE_RESULT");
  assert.equal(s.effects, 1);
});

const storeBusy = () => { throw Object.assign(Error("the host's own error"), { code: "STORE_BUSY" }); };
test("an error from inside the locked section is never tried again, whatever its code", async (t) => {
  let fences = 0, entries = 0;
  const a = await setup(t, { options: { assertFence() { fences++; storeBusy(); } } });
  const refused = await a.backend.record(a.call);
  assert.deepEqual([refused.status, refused.error.code, refused.error.detail, fences, a.effects], ["UNCERTAIN", "STORE_BUSY", undefined, 1, 0]);
  const b = await setup(t, { mapping: { execute() { entries++; storeBusy(); } } });
  const threw = await b.backend.record(b.call);
  assert.deepEqual([threw.status, threw.error.code, threw.error.detail, entries], ["UNCERTAIN", "STORE_BUSY", undefined, 1]);
});
