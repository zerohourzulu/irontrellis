// MR-308 (audit M7): the SDK's approve-helper refuses an account name the elevated step's key=value parser could split (a
// newline, any control character), with the same validator the CLI uses, before anything runs.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { checkWindowsAccountName, windowsApproveHelper } from "../src/windows-rotation.ts";

const c = (n) => String.fromCharCode(n);
const BAD = ["QA" + c(10) + "team=west", "QA" + c(13) + "team", "a" + c(0) + "b", "tab" + c(9) + "here", "del" + c(127), "x".repeat(257), c(0xd800)];
for (const bad of BAD) {
  test(`MR-308 M7: the account name ${JSON.stringify(bad.slice(0, 20))} is refused, by the shared validator and by the SDK before any child`, () => {
    assert.throws(() => checkWindowsAccountName(bad), (e) => e.code === "INVALID_INPUT");
    assert.throws(() => windowsApproveHelper("/no/such/history.jsonl", { kind: "always", account: bad }), (e) => e.code === "INVALID_INPUT");
  });
}
test("MR-308 M7: an ordinary account name passes", () => {
  assert.equal(checkWindowsAccountName("DESKTOP-01\\itrunner"), "DESKTOP-01\\itrunner");
  assert.equal(checkWindowsAccountName("S-1-5-21-1-2-3-1001"), "S-1-5-21-1-2-3-1001");
});
