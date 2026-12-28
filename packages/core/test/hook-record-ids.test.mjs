import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { compactHookId, hookCreationId, hookWriteFailure, validHookNames } from "../dist/hook-record-ids.js";

const agent = "a".repeat(128), role = "r".repeat(128);
const grantId = compactHookId("grant", agent, 7);
const tenureId = compactHookId("tenure", role, 1);
const permission = { authorityId: grantId, granteeId: agent, kind: "PERMISSION", rootAuthorityId: grantId, independent: true };
const appointment = { roleTenureId: tenureId, roleId: role, tenureNumber: 1 };

test("the write validator reserves each new identity and the successor's tenure", () => {
  for (const name of ["grant-sha256:chosen", "tenure-sha256:chosen"]) {
    for (const [type, data] of [
      ["PRINCIPAL_CREATED", { principalId: name }],
      ["AGENT_CREATED", { agentId: name, controllerId: "controller" }],
      ["AGENT_CREATED", { agentId: "agent", controllerId: name }],
      ["ROLE_CREATED", { roleId: name }],
      ["ROLE_TRANSFERRED", { toRoleTenureId: name }],
    ]) assert.equal(validHookNames(type, "event", data), false, type);
  }
  assert.equal(validHookNames("ROLE_TRANSFERRED", "event", { toRoleTenureId: "next" }), true);
});

test("compact grants require the exact subject, creation ID and independent root permission", () => {
  const valid = (grant, id = hookCreationId(grantId)) => validHookNames("AUTHORITY_GRANTED", id, { grant });
  assert.equal(valid(permission), true);
  assert.equal(valid(permission, "event"), false);
  for (const form of [
    { kind: "PROHIBITION" }, { independent: false }, { parentAuthorityId: "p" },
    { rootAuthorityId: "root" }, { granteeId: "b".repeat(128) }, { granteeId: "short" },
  ]) assert.equal(valid({ ...permission, ...form }), false, Object.keys(form)[0]);
});

test("compact tenure requires a positive number, matching role and no succession rule", () => {
  const valid = data => validHookNames("AGENT_APPOINTED", hookCreationId(data.roleTenureId), data);
  assert.equal(valid(appointment), true);
  assert.equal(valid({ ...appointment, successionRuleId: "rule" }), false);
  assert.equal(valid({ ...appointment, roleId: "x".repeat(128) }), false);
  assert.equal(valid({ ...appointment, roleTenureId: compactHookId("tenure", role, 0), tenureNumber: 0 }), false);
});

test("the generated grant rule requires an agent and reserves an occupied name across record kinds", () => {
  const state = { agents: new Map(), authorities: new Map(), tenures: new Map(), principals: new Map(),
    roles: new Map(), eventPositionsById: new Map() };
  const event = { type: "AUTHORITY_GRANTED", id: hookCreationId(grantId), data: { grant: permission } };
  assert.match(hookWriteFailure(state, event, true), /needs an agent/);
  state.agents.set(agent, { controllerId: "controller" });
  assert.equal(hookWriteFailure(state, event, true), undefined);
  assert.match(hookWriteFailure(state, event, false), /requires Core generation/);
  for (const map of ["authorities", "tenures", "principals", "agents", "roles", "eventPositionsById"]) {
    const prior = { ...state, [map]: new Map([...state[map], [grantId, 1]]) };
    assert.match(hookWriteFailure(prior, event, true), /already exists/, map);
  }
  const prior = { ...state, agents: new Map([[agent, { controllerId: grantId }]]) };
  assert.match(hookWriteFailure(prior, event, true), /already exists/);
});
