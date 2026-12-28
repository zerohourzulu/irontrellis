// M3 (FABLE-REVIEW-01, MR-212; the MR-183 rule): the irontrellis command's FILE_UNAVAILABLE (a raw file error) on a command that
// writes may have come after a write, so it says "possible", unless a no-write test lists it (PROVEN_PRE_WRITE); a write-class
// errno (ENOSPC, EIO, EROFS, EDQUOT, EFBIG) is "possible" on every command; a read-only command (status, verify) keeps "Nothing
// was changed." for any other errno. Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { writeCliError } from "../dist/error-output.js";
import { style } from "../dist/output.js";

const plain = style({ isTTY: false, env: {} }, false);
const errno = (code) => Object.assign(new Error(code + ": canary system text, open '/cases/x/history.jsonl'"), { code, errno: -1, syscall: "open", path: "/cases/x/history.jsonl" });
function render(command, error, json) {
  let stdout = "", stderr = "";
  const argv = [...command.split(" "), "--history", "/cases/x/history.jsonl", ...(json ? ["--json"] : [])];
  writeCliError(error, { argv, style: plain, json, io: { stdout: (t) => { stdout += t; }, stderr: (t) => { stderr += t; } }, commandName: () => command });
  return json ? JSON.parse(stdout).error : stderr;
}

test("M3: FILE_UNAVAILABLE on a writing command (grant, anchor, witness add) is 'possible', never 'Nothing was changed.'", () => {
  for (const command of ["grant", "anchor", "witness add", "init"]) for (const code of ["EACCES", "ENOENT", "EPERM"]) {
    const text = render(command, errno(code), false);
    assert.match(text, /^error: FILE_UNAVAILABLE \[/, text);
    assert.doesNotMatch(text, /Nothing was changed/, command + " " + code + ": " + text);
    assert.match(text, /Some files may have been written; check the history with irontrellis status\./, command + " " + code + ": " + text);
    const json = render(command, errno(code), true);
    assert.doesNotMatch(json.outcome, /Nothing/, command + " " + code + " --json: " + JSON.stringify(json));
  }
});

test("M3: a write-class errno is 'possible' on every command, read-only ones included", () => {
  for (const command of ["status", "verify", "grant"]) for (const code of ["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]) {
    const json = render(command, errno(code), true);
    assert.equal(json.code, "FILE_UNAVAILABLE", JSON.stringify(json));
    assert.match(json.outcome, /Some files may have been written/, command + " " + code + ": " + JSON.stringify(json));
  }
});

test("M3 control: a read-only command keeps 'nothing' for an errno that is not a write-class one", () => {
  for (const [command, sentence] of [["status", "Nothing was changed."], ["verify", "Nothing was verified."]]) for (const code of ["EACCES", "ENOENT"]) {
    const json = render(command, errno(code), true);
    assert.equal(json.outcome, sentence, command + " " + code + ": " + JSON.stringify(json));
  }
});
