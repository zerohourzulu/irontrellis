/** A revocation that waits for an unfinished owner key change: the step also says what protects meanwhile. */
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { keyChangeStep } from "../dist/messages.js";

test("an unfinished key change: the step names the way without the witnesses and says to stop the agent's programs until a revocation is recorded", () => {
  const step = keyChangeStep({ reason: "ROTATION_PENDING" });
  assert.match(step, /If it can't wait for them \(a revocation\), run irontrellis owner rotate-key --emergency first: .* Then run the command again\. Until a revocation has gone through, stop the programs that act for the agent\.$/);
  assert.match(keyChangeStep({ reason: "ROTATION_PENDING", requireOnOpen: true }), /stop the programs that act for the agent\.$/);
  assert.doesNotMatch(keyChangeStep({ reason: "ROTATION_PENDING", signaturesNeeded: 2 }), /--emergency/, "it can't record a change that needs two signatures");
});
