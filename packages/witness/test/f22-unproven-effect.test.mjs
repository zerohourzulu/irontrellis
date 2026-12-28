// FABLE-REVIEW-01 M3 follow-up (MR-212; the MR-183 rule): the witness command's raw file error (FILE_UNAVAILABLE) says
// "possible" on a command that writes (init, serve, import-key-events, token create) or one not named, and a write-class errno
// (ENOSPC, EIO, EROFS, EDQUOT, EFBIG) on every command; a command that only reads (check-log, verifier-key) keeps "Nothing
// was changed." for any other errno. Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { writeWitnessError } from "../dist/cli.js";

const errno = (code) => Object.assign(new Error(code + ": canary system text, open '/data/w/log'"), { code, errno: -1, syscall: "open", path: "/data/w/log" });
function render(error, command) {
  let out = "", err = "";
  writeWitnessError(error, true, { out: (t) => { out += t; }, err: (t) => { err += t; } }, command);
  return JSON.parse(out).error;
}
const POSSIBLE = "Some files may have been written; check the witness data directory.";

test("M3: FILE_UNAVAILABLE on a writing witness command (or none named) is 'possible'", () => {
  for (const command of ["init", "serve", "import-key-events", "token", undefined]) for (const code of ["EACCES", "ENOENT", "EPERM"]) {
    const e = render(errno(code), command);
    assert.equal(e.code, "FILE_UNAVAILABLE", JSON.stringify(e));
    assert.equal(e.outcome, POSSIBLE, String(command) + " " + code + ": " + JSON.stringify(e));
  }
});

test("M3: a write-class errno is 'possible' on the read-only commands too", () => {
  for (const command of ["check-log", "verifier-key"]) for (const code of ["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]) {
    assert.equal(render(errno(code), command).outcome, POSSIBLE, command + " " + code);
  }
});

test("M3 control: a read-only command keeps 'Nothing was changed.' for an errno that is not a write-class one", () => {
  for (const command of ["check-log", "verifier-key"]) for (const code of ["EACCES", "ENOENT"]) {
    assert.equal(render(errno(code), command).outcome, "Nothing was changed.", command + " " + code);
  }
});
