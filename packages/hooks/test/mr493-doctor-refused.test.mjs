// MR-493 (batch 13): the owner-run diagnostics show signer paths and the signer's own output on purpose (doctor; signer test, with
// the owner-only diagnostic). In the single-account setup they run under the agent's account, so their protection is that the hook
// refuses them to the agent: every `irontrellis signer ...` already was (a control command); doctor is now refused too, with its own
// reason. `doctor --as-agent` stays a command the OWNER runs in the agent's environment (docs/CUSTODY.md §8), never a tool call.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";

const { protection, DIAGNOSTIC_REASON, controlCommand } = await import("../src/protect.ts");
const config = { policy: { sideEffecting: [] }, protocol: "claude-code", history: "/h/h.jsonl" };

for (const command of ["irontrellis doctor h.jsonl", "irontrellis doctor h.jsonl --as-agent", "irontrellis doctor --json h.jsonl", "cd /tmp && irontrellis doctor h.jsonl", "npx irontrellis doctor h.jsonl"]) {
  test(`MR-493: "${command}" through the hook is refused PROTECTED_COMMAND, named as the owner's diagnostic`, () => {
    assert.notEqual(controlCommand(command), undefined, "doctor is a command the agent may not run");
    const r = protection(config, "Bash", { command }, "/p");
    assert.equal(r?.code, "PROTECTED_COMMAND", JSON.stringify(r));
    assert.equal(r.reason, DIAGNOSTIC_REASON);
    assert.match(r.reason, /signer paths and the signer configuration: run it yourself/);
  });
}
for (const command of ["irontrellis signer test --ref /h/x.owner-key-ref.json", "irontrellis signer test --key current --history h.jsonl", "irontrellis signer list"]) {
  test(`MR-493 control: "${command}" (the other owner-run diagnostic) stays refused as a control command`, () => {
    const r = protection(config, "Bash", { command }, "/p");
    assert.equal(r?.code, "PROTECTED_COMMAND", JSON.stringify(r));
  });
}
test("MR-493 control: a reading command the hook lets through is still let through (irontrellis status)", () => {
  assert.equal(controlCommand("irontrellis status h.jsonl"), undefined);
});
