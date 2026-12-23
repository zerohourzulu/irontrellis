import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const client = fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url));
const message = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n";

function invoke(args) {
  const result = spawnSync(process.execPath, [client, ...args], {
    input: "", encoding: "utf8", timeout: 15000, windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

test("the client refuses a tool event without a supported host", () => {
  for (const args of [["gemini", "PreToolUse"], ["PreToolUse"], ["plugin", "gemini", "PreToolUse"]]) {
    const result = invoke(args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, message);
  }
});

test("the client keeps the ordinary version command", () => {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const result = invoke(["version"]);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, version + "\n");
  assert.equal(result.stderr, "");
});
