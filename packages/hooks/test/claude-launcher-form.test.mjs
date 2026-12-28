// Check the shipped launch programs as text. Neither script runs here.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { claudeEntryScript } from "../src/protect.ts";
import { CLAUDE_ENTRY_SHA256 } from "../src/guard-account.ts";

const read = path => readFileSync(new URL(path, import.meta.url), "utf8");
const prefix = "#!/bin/sh\nexec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c ";

// The literal command is single quoted. An embedded apostrophe closes
// the quote, emits one literal apostrophe and opens the quote again.
// Pin the whole file so a different program cannot pass on shape alone.
function checkScript(text, tail, apostrophe, digest) {
  assert.ok(text.startsWith(prefix + "'"));
  assert.ok(text.endsWith("'" + tail + "\n"));
  const literal = text.slice(prefix.length + 1, -(tail.length + 2));
  assert.ok(literal.length > 0);
  assert.ok(!literal.replaceAll(apostrophe, "").includes("'"));
  assert.equal(createHash("sha256").update(text).digest("hex"), digest);
}

test("the direct Claude Code launcher starts with the fixed clean environment", () => {
  const digest = "6c2d8d6a85185b610a6e8bcd4aba93e7b83a78b555642709596f31b9f00dc4d1";
  checkScript(claudeEntryScript(), ' "$@"', "'\\''", digest);
  assert.equal(CLAUDE_ENTRY_SHA256, digest);
  assert.ok(read("../../cli/src/hook-approvals.ts").includes('const claudeEntrySha256 = "' + digest + '";'));
});

test("the Claude Code plugin starts with the same clean environment", () => {
  const digest = "50f697ece0ccd97d1be66b5781a4c9c11e72c7509ce3878cfaca6c88bb143ed7";
  checkScript(read("../../../plugins/irontrellis/scripts/launch.sh"), ' "$0" "$@"', "'\"'\"'", digest);
  assert.ok(read("../src/guard-account-reader.ts").includes('const scriptDigest = "' + digest + '";'));
});
