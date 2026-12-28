// What status() may answer for a call whose reply was lost: only a finished result is recorded, and "not known" leaves the call open.
import test from "node:test";
import assert from "node:assert/strict";
import { setup } from "./helpers.mjs";

for (const [name, answer, code] of [
  ["null", async () => null, "STATUS_RESULT_INVALID"],
  ["false", async () => false, "STATUS_RESULT_INVALID"],
  ["an object that says UNKNOWN", async () => ({ status: "UNKNOWN" }), "STATUS_RESULT_INVALID"],
  ["an object that says OUTCOME_UNKNOWN", async () => ({ status: "OUTCOME_UNKNOWN" }), "STATUS_RESULT_INVALID"],
  ["a promise that fails", async () => { throw Error("LOOKUP_FAILED"); }, "LOOKUP_FAILED"],
  ["undefined", async () => undefined, undefined],
])
  test(`status answers ${name}: nothing is recorded, and a later real result finishes the call`, async (t) => {
    let known = answer, runs = 0;
    const s = await setup(t, { mapping: { execute() { runs++; throw Error("reply lost"); }, status: () => known() } });
    assert.equal((await s.backend.record(s.call)).status, "UNCERTAIN");
    for (let i = 0; i < 2; i++) {
      const r = await s.backend.record(s.call);
      assert.deepEqual([r.status, r.receipt, r.error?.code], ["UNCERTAIN", undefined, code]);
      if (code === "STATUS_RESULT_INVALID") assert.match(r.error.detail.message, /return undefined while the result is not known/);
    }
    known = async () => ({ status: "DONE" });
    assert.equal((await s.backend.record(s.call)).status, "CORE_RESULT");
    assert.equal(runs, 1);
  });
