// MR-308 (audit L2): the elevated step's argument is carried in a file, so a history path the step's validator accepts (up to
// 32,000 characters) can be approved; on the command line ("h" + hex) the whole argument was capped at 4,096 bytes.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { approvalArgument, approvalArgumentFile } from "../src/windows-rotation.ts";
import { WINDOWS_APPROVAL_STEP_TEXT } from "../src/platform.ts";

for (const length of [4100, 32000]) {
  test(`MR-308 L2: a ${length}-character history path is carried to the step in a file`, (t) => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "it-l2-"));
    t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
    const scope = "C:\\" + "d".repeat(length - "C:\\\\history.jsonl".length) + "\\history.jsonl";
    assert.equal(scope.length, length);
    const arg = approvalArgument({ kind: "always", account: "S-1-5-21-1-2-3-1001", accountName: "u", path: scope, requester: "S-1-5-21-1-2-3-1001", method: "already elevated", binding: { vol64: "1", dir: "2" } });
    // Contrast: on the command line the argument is over the step's 4,096-byte cap (the old refusal, exit 31).
    assert.ok((arg.length - 1) / 2 > 4096, "the hex form is over the cap: " + (arg.length - 1) / 2);
    const fileArg = approvalArgumentFile(arg, temp);
    assert.match(fileArg, /^p([0-9a-f]{2}){1,2048}$/, "the file form fits the step's p pattern");
    const file = Buffer.from(fileArg.slice(1), "hex").toString("utf8");
    assert.equal(fs.readFileSync(file).toString("hex"), arg.slice(1), "the file holds exactly the argument");
    assert.ok(fs.statSync(file).size <= 131072, "within the step's file limit");
    assert.ok(fs.readFileSync(file, "utf8").includes("path=" + scope + "\n"));
  });
}
test("MR-308 L2: the step accepts the file form and reads it, and still accepts the hex form", () => {
  assert.match(WINDOWS_APPROVAL_STEP_TEXT, /if\(\$h -match '\^p\(\[0-9a-f\]\{2\}\)\{1,2048\}\$'\)\{/);
  assert.match(WINDOWS_APPROVAL_STEP_TEXT, /\$bytes=\[IO\.File\]::ReadAllBytes\(\$ap\)/);
  assert.match(WINDOWS_APPROVAL_STEP_TEXT, /\}elseif\(\$h -match '\^h\(\[0-9a-f\]\{2\}\)\{1,4096\}\$'\)\{ \$bytes=Unhex \$h\.Substring\(1\) \}/);
  assert.match(WINDOWS_APPROVAL_STEP_TEXT, /\$f\['path'\]\.Length -gt 32000/, "the validator's own limit is unchanged");
});
