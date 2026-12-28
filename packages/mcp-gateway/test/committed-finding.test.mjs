// CHECKPOINT-OUTCOME-01 in the gateway: COMMITTED_WITH_FINDING (a record of this call committed, then a step after it
// found rollback or tamper evidence, or an unknown failure) is reported as its own status, never REFUSED, GATEWAY_UNAVAILABLE
// or OUTCOME_UNKNOWN. It carries committed: true and the finding's code, and is an MCP tool error, so no client re-submits
// it (a re-submission would duplicate the record). Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { IronTrellisError } from "@ramex-labs/irontrellis";

const { publicError } = await import("../dist/gateway.js");
const { reply } = await import("../dist/server.js");
const committed = (finding) => new IronTrellisError("COMMITTED_WITH_FINDING", true, "event:x was committed at position 7 (do not retry it); then ... found " + finding,
  { committed: true, eventId: "event:x", position: 7, step: "the witness delivery", finding: { code: finding } });

test("gateway: COMMITTED_WITH_FINDING has its own public status (committed: true, the finding's code), never REFUSED or unknown", () => {
  const result = publicError(committed("ROLLBACK_DETECTED"));
  // MR-173 (f22 step 3, G7): keys added, none renamed: the client is told the call is recorded and must not be repeated.
  assert.deepEqual(result, { status: "COMMITTED_WITH_FINDING", reason: "ROLLBACK_DETECTED", committed: true, mayHaveCommitted: true,
    nextStep: "Do not repeat the call: it is recorded. Ask the operator of this gateway to check the finding.", outcome: "The change was recorded." });
  assert.notEqual(result.status, "REFUSED");
  assert.notEqual(result.status, "OUTCOME_UNKNOWN");
});

test("gateway: an unexpected finding code is bounded to UNKNOWN in the public form (no free text leaks)", () => {
  const result = publicError(new IronTrellisError("COMMITTED_WITH_FINDING", true, "x", { committed: true, eventId: "e", position: 1, finding: { code: "not a code; <script>" } }));
  assert.deepEqual([result.status, result.reason], ["COMMITTED_WITH_FINDING", "UNKNOWN"]);
});

test("gateway: the MCP reply for COMMITTED_WITH_FINDING is a tool error carrying the structured result", () => {
  const out = reply(publicError(committed("WITNESS_SPLIT_VIEW")));
  assert.equal(out.isError, true);
  assert.deepEqual([out.structuredContent.status, out.structuredContent.committed, out.structuredContent.reason], ["COMMITTED_WITH_FINDING", true, "WITNESS_SPLIT_VIEW"]);
});
