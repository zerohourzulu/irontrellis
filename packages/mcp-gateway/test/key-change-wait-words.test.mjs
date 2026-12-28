/** An operator's command during an unfinished owner key change: the step also says what protects until a revocation is recorded. */
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { EngineError } from "@ramex-labs/irontrellis";
import { completeRefusal } from "../dist/refusal-complete.js";

test("an unfinished key change: the step says to stop the agent's programs until a revocation is recorded", () => {
  const step = (detail) => completeRefusal(new EngineError("WITNESS_UNAVAILABLE", "an owner key change is not finished", { reason: "ROTATION_PENDING", ...detail }), { operation: "revoke" }).nextStep;
  assert.match(step({}), /rotate-key --emergency first: .* Then run this command again\. Until a revocation has gone through, stop the programs that act for the agent\.$/);
  assert.match(step({ requireOnOpen: true }), /stop the programs that act for the agent\.$/);
  assert.doesNotMatch(step({ signaturesNeeded: 2 }), /--emergency/, "it can't record a change that needs two signatures");
});
