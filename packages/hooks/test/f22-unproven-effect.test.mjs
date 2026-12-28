// FABLE-REVIEW-01 M3 follow-up (MR-212; the MR-183 rule): the hook's steps write (its configuration, keys, session and the
// decisions it records), so a raw file error (FILE_UNAVAILABLE) proves nothing about the step it stopped: its failure line
// says "possible", never "Nothing was changed.", for every errno (a write-class one included). Control: a refusal the hook
// raises before it does anything (HOOK_INPUT_INVALID) keeps "Nothing was changed.". Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { hookFailureText, HookError } from "../dist/failure-text.js";

const errno = (code) => Object.assign(new Error(code + ": canary system text, open '/cases/x/history.jsonl'"), { code, errno: -1, syscall: "open", path: "/cases/x/history.jsonl" });

test("M3: a raw file error in the hook says 'possible', never 'Nothing was changed.'", () => {
  for (const code of ["EACCES", "ENOENT", "EPERM", "ENOSPC", "EIO", "EROFS", "EDQUOT"]) {
    const line = hookFailureText(errno(code));
    assert.match(line, /\[FILE_UNAVAILABLE /, line);
    assert.doesNotMatch(line, /Nothing was changed/, code + ": " + line);
    assert.match(line, /Some files may have been written; check the history with irontrellis status\./, code + ": " + line);
    assert.doesNotMatch(line, /canary|\/cases\//, code + ": no system text or path");
  }
});

test("M3 control: a refusal raised before the hook does anything keeps 'Nothing was changed.'", () => {
  const line = hookFailureText(new HookError("stdin is not JSON (PreToolUse)", "HOOK_INPUT_INVALID"));
  assert.match(line, /\[HOOK_INPUT_INVALID\] Nothing was changed\./, line);
});
