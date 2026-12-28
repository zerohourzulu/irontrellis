import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const CHILD = fileURLToPath(new URL("./support/access-answer-child.mjs", import.meta.url));

// The answer below was read from the build before the operator's line existed. Only the operator may learn more than it says.
test("a call refused because access is not current: the client reads the same bytes as before, and only the operator's log names the reason", () => {
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env;
  const child = spawnSync(process.execPath, [CHILD], { encoding: "utf8", timeout: 60_000, env });
  assert.equal(child.status, 0, child.stderr);
  const { first, operationId, answer } = JSON.parse(child.stdout.split("\n").find((line) => line.startsWith('{"first":')));
  assert.equal(first, "DELAYED");
  assert.match(operationId, /^mcp:[0-9a-f]{64}$/);
  assert.equal(answer, '{"status":"NOT_DISPATCHED","reason":"ACCESS_NOT_CURRENT","operationId":"' + operationId + '","dispatchPerformed":false}');
  assert.equal(child.stderr, '{"notice":"ACCESS_NOT_CURRENT","source":"gateway","stage":"anchored","inner":"RUNTIME_NOT_CURRENT"}\n');
});
