import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import { checkPreviews } from "./support/account-previews.mjs";

test("cursor project previews leave the Mac account and handlers unchanged", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, t => checkPreviews(t, "cursor", ".cursor/hooks.json", [
  "sessionStart", "beforeShellExecution", "beforeMCPExecution", "preToolUse", "stop", "sessionEnd",
]));
