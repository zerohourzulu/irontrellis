// A framework starts the tool calls of one turn together. One backend takes them one after the other, in the order they came,
// and none waits for another one's host: a slow or nested handler holds up nobody.
import test from "node:test";
import assert from "node:assert/strict";
import { setup, deferred } from "./helpers.mjs";

/** A backend that notes the order in which its handler is entered; a call names its resource, and `handler` may do more. */
async function noting(t, handler = () => ({ ok: true })) {
  const entered = [];
  const s = await setup(t, { mapping: { map: (args) => ({ resource: args.resource ?? "notes" }), execute(args) { entered.push(args.text); return handler(args); } } });
  const call = (text, more = {}) => ({ ...s.call, callId: `call-${text}`, arguments: { text, ...more } });
  return { s, entered, call };
}

for (const n of [2, 5])
  test(`${n} calls at once all run, in the order they came`, async (t) => {
    const { s, entered, call } = await noting(t), names = [..."abcde"].slice(0, n);
    const results = await Promise.all(names.map((x) => s.backend.record(call(x))));
    assert.deepEqual(results.map((r) => r.status), names.map(() => "CORE_RESULT"), JSON.stringify(results.map((r) => r.error)));
    assert.deepEqual(entered, names);
  });

test("a call that is refused, one whose handler fails and one that is not valid stop only themselves", async (t) => {
  const { s, entered, call } = await noting(t, (args) => { if (args.text === "fails") throw Error("disk full"); return { ok: true }; });
  const results = await Promise.allSettled([
    s.backend.record(call("a")), s.backend.record(call("refused", { resource: "private" })), s.backend.record(call("fails")),
    s.backend.record({ ...call("wrong"), workflowId: "other" }), s.backend.record(call("b")),
  ]);
  assert.deepEqual(results.map((r) => r.value?.status ?? r.reason.message), ["CORE_RESULT", "DENIED", "UNCERTAIN", "authenticated route mismatch", "CORE_RESULT"]);
  assert.deepEqual(entered, ["a", "fails", "b"]);
});

test("a handler that is still running holds up no other call", async (t) => {
  const slow = deferred(), { s, entered, call } = await noting(t, (args) => (args.text === "slow" ? slow.promise : { ok: true }));
  const first = s.backend.record(call("slow"));
  assert.equal((await s.backend.record(call("b"))).status, "CORE_RESULT");
  assert.deepEqual(entered, ["slow", "b"]);
  slow.resolve({ ok: true });
  assert.equal((await first).status, "CORE_RESULT");
});

test("a handler may record a call of its own on the same backend", async (t) => {
  let inner;
  const { s, entered, call } = await noting(t, async (args) => {
    if (args.text === "outer") inner = await s.backend.record(call("inner"));
    return { ok: true };
  });
  assert.equal((await s.backend.record(call("outer"))).status, "CORE_RESULT");
  assert.equal(inner.status, "CORE_RESULT");
  assert.deepEqual(entered, ["outer", "inner"]);
});
