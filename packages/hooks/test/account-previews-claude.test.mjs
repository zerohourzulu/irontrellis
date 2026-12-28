import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import { checkPreviews } from "./support/account-previews.mjs";

test("claude-code project previews leave the Mac account and handlers unchanged", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, t => checkPreviews(t, "claude-code", ".claude/settings.json", [
  "SessionStart", "PreToolUse", "Stop", "SessionEnd",
]));
