/** A file in use on Windows: the texts say what Windows reported after the retries, not how long another program held it. */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { ROTATION_BLOCKED_TEXT } from "../dist/windows-rotation.js";

test("the history file is in use on Windows: no duration is claimed, at either stage", () => {
  for (const stage of ["preparation", "publication"]) {
    assert.match(ROTATION_BLOCKED_TEXT.EBUSY[stage], /Windows still reported .* in use when the retries ended\./, stage);
    assert.doesNotMatch(ROTATION_BLOCKED_TEXT.EBUSY[stage], /second/, stage);
  }
});
