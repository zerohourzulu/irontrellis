// H8: fixed guard cause in the existing L2 refusal path. No client, worker or host.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { frontRefusal, frontReasonText, hostFormProblem, isDenialForm } from "../dist/front.js";
import { PROTOCOLS } from "../dist/protocols/index.js";

test("H8: the guard's refusal is fixed and blocking on all three tool hosts", () => {
  const cause = { kind: "guard", message: "ignored fixture detail" };
  const refusal = frontRefusal("HOOK_NO_ANSWER", { cause });
  const message = "the guard gave no answer that counts. The call is refused";
  assert.deepEqual(refusal, { code: "HOOK_NO_ANSWER", message, effect: "possible" });
  const text = frontReasonText(refusal);
  assert.equal(text, "IronTrellis: " + message +
    ". [HOOK_NO_ANSWER] Some files may have been written; check the history with irontrellis status. " +
    "Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.");
  for (const agent of ["claude-code", "codex", "cursor"]) {
    const reply = PROTOCOLS[agent].replyError(text, true);
    assert.equal(reply.exitCode, 2);
    assert.equal(hostFormProblem(agent, reply), undefined);
    assert.ok(isDenialForm(agent, reply));
    assert.equal(reply.stderr, agent === "claude-code" ? "\nIronTrellis · DENY: " + text.slice("IronTrellis: ".length) : text);
    if (agent === "cursor") assert.deepEqual(JSON.parse(reply.stdout), {
      permission: "deny", user_message: text, agent_message: text,
    });
    else assert.equal(reply.stdout, "");
  }
});

test("L2: the guard cause changes none of the four worker messages or the default", () => {
  for (const [cause, reason] of [
    [{ kind: "not-started" }, "the worker could not be started"],
    [{ kind: "exit", code: 3 }, "the worker left with exit code 3 and no reply"],
    [{ kind: "signal", signal: "SIGTERM" }, "a signal (SIGTERM) ended the worker before its reply"],
    [{ kind: "unreadable" }, "the worker's reply could not be read"],
  ]) {
    const expected = { code: "HOOK_NO_ANSWER", message: "the check gave no answer (" + reason + "); the call is refused" };
    const refusal = frontRefusal("HOOK_NO_ANSWER", { cause });
    assert.deepEqual(refusal, expected);
    assert.equal(frontReasonText(refusal), "IronTrellis: " + expected.message +
      ". [HOOK_NO_ANSWER] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.");
    if (cause.kind === "unreadable") assert.deepEqual(frontRefusal("HOOK_NO_ANSWER"), expected);
  }
});
