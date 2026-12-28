import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

test("production access notices keep the decision bytes and disclose only closed labels", () => {
  const script = `
    import { coreBeforeInvokeReason as core } from "../../core/dist/before-invoke-failure.js";
    import { gatewayBeforeInvokeFailure as gateway, recordPolicyFailure, closedReason } from "./before-invoke-failure.js";
    import { GatewayError } from "./data.js";
    import { startOperatorOutput } from "./operator-output.js";
    core(undefined, "callback", { code: "CLOCK_INVALID" }); // Core alone writes nothing
    startOperatorOutput();
    const wrapper = new GatewayError("ACCESS_NOT_CURRENT");
    const decisions = [
      core(undefined, "callback", { code: "CLOCK_INVALID" }),
      gateway({ code: "UPSTREAM_UNAVAILABLE" }, "verify"),
    ];
    recordPolicyFailure({ code: "READ_UNAVAILABLE" }, wrapper);
    decisions.push(gateway(wrapper, "authority"),
      core(undefined, "answer", new TypeError("ordinary message")),
      closedReason(Object.assign(new Error("ordinary message"), { code: "OTHER_CODE" }), "submit"),
      core({ status: "NOT_DISPATCHED", reason: "STOPPED" }),
      closedReason({ code: "DELAYED" }, "barrier-wait"));
    process.stdout.write(JSON.stringify(decisions));
  `;
  const result = spawnSync(process.execPath, ["--input-type=module", "--eval", script], {
    cwd: new URL("../dist/", import.meta.url), encoding: "utf8", timeout: 30000,
  });
  assert.equal(result.status, 0, result.stderr);
  const reason = "ACCESS_NOT_CURRENT", decision = { status: "NOT_DISPATCHED", reason };
  assert.equal(result.stdout, JSON.stringify([reason, decision, decision, reason, reason, "STOPPED", "DELAYED"]));
  const expected = [
    { notice: reason, source: "core", stage: "callback", inner: "CLOCK_INVALID" },
    { notice: reason, source: "gateway", stage: "verify", inner: "UPSTREAM_UNAVAILABLE" },
    { notice: reason, source: "gateway", stage: "policy", inner: "READ_UNAVAILABLE" },
    { notice: reason, source: "core", stage: "answer", inner: "UNLISTED", class: "TypeError" },
    { notice: reason, source: "gateway", stage: "submit", inner: "UNLISTED", class: "Error" },
  ];
  assert.equal(result.stderr, expected.map(row => JSON.stringify(row) + "\n").join(""));
});
