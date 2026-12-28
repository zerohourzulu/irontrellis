// The __proto__ audit (10 Nov 2026): a command signer's `env` with a variable named "__proto__" kept it (Object.assign ran the
// legacy setter and dropped a string value before), and nothing leaks onto Object.prototype.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
const { commandEnvironment } = await import("../src/custody/command.ts");

test("commandEnvironment keeps a signer env variable named __proto__ as its own variable", () => {
  const env = JSON.parse('{"A":"1","__proto__":"x"}');
  const out = commandEnvironment({ command: ["/bin/true"], env }, {});
  assert.equal(Object.hasOwn(out, "__proto__"), true);
  assert.equal(out.__proto__, "x");
  assert.equal(out.A, "1");
  assert.equal(Object.getPrototypeOf(out), Object.prototype);
  assert.equal(({}).A, undefined);
});
