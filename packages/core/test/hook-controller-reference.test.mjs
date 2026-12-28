import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { hookWriteFailure } from "../dist/hook-record-ids.js";

for (const prefix of ["grant-sha256:", "tenure-sha256:"]) {
  test(`an existing ${prefix} controller remains a reference for the same principal`, () => {
    const controllerId = prefix + "controller";
    const principalId = prefix + "owner";
    const state = { agents: new Map([["first", { id: "first", controllerId, principalId }]]) };
    const check = (agentId, owner, controller) => hookWriteFailure(state, {
      type: "AGENT_CREATED", id: "create-agent",
      data: { agentId, principalId: owner, controllerId: controller, initialControlEpoch: 1 },
    }, false);
    assert.equal(check("second", principalId, controllerId), undefined);
    assert.equal(check("second", principalId, "new-controller"), undefined);
    assert.equal(check("second", principalId, prefix + "new"), "reserved hook identifier");
    assert.equal(check("second", "other", controllerId), "reserved hook identifier");
    assert.equal(check(prefix + "agent", principalId, controllerId), "reserved hook identifier");
    assert.equal(hookWriteFailure(state, {
      type: "PRINCIPAL_CREATED", id: "create-owner", data: { principalId: prefix + "new" },
    }, false), "reserved hook identifier");
  });
}
