/** The first refusals an MCP client reads: whom to ask, no path, and never a repeat where the call may have been sent. */
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { EngineError, IronTrellisError } from "@ramex-labs/irontrellis";
import { publicError } from "../dist/gateway-public-error.js";
const NO_REPEAT = "Do not repeat this call. Ask the operator of this gateway to check what it did first.";

test("a session that is not current: the client asks the operator, and no repeat is advised where the call may have been sent", () => {
  const error = new IronTrellisError("RUNTIME_NOT_CURRENT", false), step = publicError(error, "NOT_DISPATCHED").nextStep;
  assert.equal(step, "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT.");
  assert.doesNotMatch(step, /irontrellis /, "no command for the agent");
  for (const dispatch of ["DISPATCHED", "UNKNOWN"]) assert.equal(publicError(error, dispatch).nextStep, NO_REPEAT, dispatch);
});

test("a witness that is not available: the client asks the operator, and no repeat is advised where the call may have been sent", () => {
  const error = new EngineError("WITNESS_UNAVAILABLE", "core text that stays inside /private/history.jsonl", { reason: "UNREACHABLE" }), answer = publicError(error, "NOT_DISPATCHED");
  assert.equal(answer.nextStep, "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under WITNESS_UNAVAILABLE. Do not submit the call again while its outcome is unknown."); assert.doesNotMatch(answer.nextStep, /irontrellis /, "no command for the agent");
  assert.doesNotMatch(JSON.stringify(answer), /private|core text/);
  for (const dispatch of ["DISPATCHED", "UNKNOWN"]) assert.equal(publicError(error, dispatch).nextStep, NO_REPEAT, dispatch);
});

test("one event that is too large: the client is not told that the history is full", () => {
  const answer = publicError(new EngineError("CAPACITY_EVENT_LIMIT", "event exceeds the legacy per-event bounds"), "NOT_DISPATCHED");
  assert.equal(answer.detail, "the event is larger than this history's per-event bound allows"); assert.equal(answer.nextStep, "Make the call again with smaller arguments.");
});
