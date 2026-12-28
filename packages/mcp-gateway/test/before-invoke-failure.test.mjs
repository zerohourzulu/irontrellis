// Next 25. Exercise only the private translations and the existing in-memory H2 trace.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { h2Trace } from "../../core/test/support/seams-live.mjs";
import { coreBeforeInvokeReason } from "../../core/src/before-invoke-failure.ts";
import * as gateway from "../src/before-invoke-failure.ts";

const codes = ["ACCESS_NOT_CURRENT", "CLOCK_AHEAD_OF_READER", "CLOCK_INVALID", "RUNTIME_NOT_CURRENT",
  "UPSTREAM_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "WITNESS_UNAVAILABLE"];
const fallback = "ACCESS_NOT_CURRENT";
const refused = (reason) => ({ status: "NOT_DISPATCHED", reason });
const checkTrace = (start, name) => assert.deepEqual(h2Trace.slice(start), [{ kind: "ACCESS_FAILURE", name }]);

test("the Gateway preserves its named decisions and Core preserves the returned reason without a duplicate trace", () => {
  const start = h2Trace.length;
  for (const code of ["RELAY_NOT_ANCHORED", "ANCHOR_EXPIRED", "ANCHORED_ADMISSION_MISSING", "REPORT_HEAD_BEFORE_ADMISSION",
    "REPORT_HEAD_MISMATCH", "COMMITTED_WITH_FINDING", "WRITE_UNCONFIRMED", "STORAGE_RECOVERED", "STOPPED",
    "ADMISSION_MISMATCH", "HISTORY_DIVERGED", "INTENT_NOT_OPEN", "RESUME_HORIZON", "DELAYED", "STORAGE_UNAVAILABLE",
    "TOOL_CHANGED", "DISPATCH_STARTED", "UPSTREAM_RATE_LIMIT", "ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"]) {
    const expected = ["ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"].includes(code) ? "HISTORY_DIVERGED" : code;
    const result = gateway.gatewayBeforeInvokeFailure({ code }, "barrier-wait");
    assert.deepEqual(result, refused(expected));
    assert.equal(coreBeforeInvokeReason(result), expected);
  }
  assert.equal(coreBeforeInvokeReason(refused(fallback)), fallback);
  assert.equal(gateway.closedReason({ code: "CLOCK_INVALID" }), fallback, "submit keeps its existing translation");
  assert.deepEqual(h2Trace.slice(start), []);
});

for (const origin of ["core", "gateway"]) {
  const stage = origin === "core" ? "callback" : "barrier-wait";
  const check = (error, code, at = stage, seen = at) => {
    const start = h2Trace.length;
    if (origin === "core") assert.equal(coreBeforeInvokeReason(undefined, at, error), fallback);
    else assert.deepEqual(gateway.gatewayBeforeInvokeFailure(error, at), refused(fallback));
    checkTrace(start, `${origin}/${seen}/${code}`);
  };
  test(`${origin} records every listed cause with its stage and keeps the public fallback`, () => {
    for (const code of codes) check({ code, message: "private", detail: { code: "unrelated" } }, code);
  });
  test(`${origin} uses unknown for unlisted and malformed causes without copying text`, () => {
    for (const error of [undefined, null, false, "CLOCK_INVALID", {}, { code: 0 }, { code: ["CLOCK_INVALID"] },
      { code: "OTHER_CODE" }, { code: "CLOCK_INVALID\n" }, { code: "private", message: "private", cause: { code: "CLOCK_INVALID" } }]) {
      check(error, "unknown");
    }
    check({ code: "CLOCK_INVALID" }, "CLOCK_INVALID", "private-stage", "unknown");
  });
  test(`${origin} accepts only the named operation stages`, () => {
    const stages = origin === "core" ? ["wait", "callback", "renewal", "answer"]
      : ["dispatch-state", "stopping", "barrier-chain", "authority", "relay-begin", "connect", "verify",
        "post-verify", "reserve", "barrier-wait", "relay-after-wait"];
    for (const at of stages) check({ code: "WITNESS_UNAVAILABLE" }, "WITNESS_UNAVAILABLE", at);
  });
}

test("the Gateway consumes the existing public code lookup once and never reads private fields", () => {
  const start = h2Trace.length;
  let reads = 0;
  const error = {
    get code() { reads++; return "CLOCK_INVALID"; },
    get detail() { assert.fail("detail read"); },
    get message() { assert.fail("message read"); },
  };
  assert.deepEqual(gateway.gatewayBeforeInvokeFailure(error, "authority"), refused(fallback));
  assert.equal(reads, 2, "codeOf checks the type then fetches the code, with no added reads");
  checkTrace(start, "gateway/authority/CLOCK_INVALID");
});

test("Core ignores inherited codes and accessors, and distinguishes a missing answer", () => {
  for (const error of [Object.create({ code: "CLOCK_INVALID" }), { get code() { assert.fail("code getter read"); } }]) {
    const start = h2Trace.length;
    assert.equal(coreBeforeInvokeReason(undefined, "callback", error), fallback);
    checkTrace(start, "core/callback/unknown");
  }
  const start = h2Trace.length;
  assert.equal(coreBeforeInvokeReason(undefined), fallback);
  checkTrace(start, "core/answer/unknown");
});

test("the separate Gateway policy catch keeps the clock cause before the public wrapper", () => {
  assert.equal(typeof gateway.recordPolicyFailure, "function");
  for (const [error, code] of [[{ code: "CLOCK_INVALID" }, "CLOCK_INVALID"], [{ code: "unlisted" }, "unknown"],
    [{ get code() { assert.fail("code getter read"); } }, "unknown"]]) {
    const start = h2Trace.length;
    gateway.recordPolicyFailure(error);
    checkTrace(start, `gateway/policy/${code}`);
  }
});
