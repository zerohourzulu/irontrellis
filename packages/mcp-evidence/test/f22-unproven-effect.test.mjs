// M3 (FABLE-REVIEW-01, MR-212): the evidence tool flattens an error without a client-safe code (a raw file error, a plain
// Error) to GATEWAY_UNAVAILABLE. Collecting writes the packet and the history, and such an error proves nothing about the step
// it stopped, so its outcome is "possible", never "Nothing was dispatched.". A client-safe refusal whose row says "none"
// (INVALID_INPUT) keeps it. Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { evidenceToolRefusal } from "../dist/server.js";

test("M3: a flattened unknown error or raw file error from collect is 'possible', never 'Nothing was dispatched.'", () => {
  const eio = Object.assign(new Error("EIO: canary system text, write '/cases/x/packet/body'"), { code: "EIO", errno: -5, syscall: "write", path: "/cases/x/packet/body" });
  for (const [label, error] of [["plain Error", new Error("canary internal message")], ["TypeError", new TypeError("canary")], ["raw EIO", eio], ["raw ENOENT", Object.assign(new Error("ENOENT"), { code: "ENOENT", syscall: "open" })]]) {
    const r = evidenceToolRefusal(error, "op-1");
    assert.equal(r.reason, "GATEWAY_UNAVAILABLE", label);
    assert.notEqual(r.outcome, "Nothing was dispatched.", label + ": " + JSON.stringify(r));
    assert.match(String(r.outcome), /may have been recorded; repeat the same operationId/, label + ": " + JSON.stringify(r));
    assert.doesNotMatch(JSON.stringify(r), /canary|\/cases\//, label + ": no message or path leaves");
  }
});

test("M3 control: a client-safe refusal whose row says none keeps 'Nothing was dispatched.'", () => {
  const r = evidenceToolRefusal(Object.assign(new Error("x"), { code: "INVALID_INPUT" }), "op-1");
  assert.deepEqual([r.reason, r.outcome], ["INVALID_INPUT", "Nothing was dispatched."]);
});
