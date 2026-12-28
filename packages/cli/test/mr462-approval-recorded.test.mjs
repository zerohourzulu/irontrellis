// MR-462 (b): irontrellis windows approve-helper and revoke-helper say when their echo line did not reach this account's
// operator-record file, in the text (one more line) and in --json (approval.recorded, approval.recordsFolderMissing). The exit
// stays 0: the approval itself (HKLM) stands. The commands exist on Windows only, so their output step (approvalOutcome) is run
// directly, on every host, with the results Core gives (core/test/mr462-approval-recorded.test.mjs runs Core's side).
// Red at 198c1a28: the output step did not exist; the command printed the same text whether the echo was written or not.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";

const commands = await import("../dist/windows-commands.js");
const { Lines } = await import("../dist/output.js");
const STEP = "An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again.";
const HISTORY = "C:\\it\\h.jsonl";
const record = (kind) => ({ id: "a".repeat(32), kind, account: "S-1-5-21-1-2-3-1001", accountName: "HOST\\op", approver: "HOST\\admin", method: "already elevated",
  tombBy: "HOST\\admin", tombMethod: "already elevated", audit: "off" });
const style = { paint: (t) => t, state: (w) => w, strong: (t) => t, glyph: "*" };
function shown(kind, echo) {
  assert.equal(typeof commands.approvalOutcome, "function", "windows-commands.ts exports the approval output step");
  const outcome = commands.approvalOutcome(kind, HISTORY, { ok: true, record: record(kind === "revoke" ? "always" : kind), ...echo });
  const out = new Lines(); outcome.render(style, out);
  return { text: out.text(), json: outcome.json };
}

for (const kind of ["once", "always", "revoke"]) {
  const what = kind === "revoke" ? "revocation" : "approval";
  test(`MR-462 (b) ${kind}: not recorded (no record folder) adds one line and approval.recorded false; recorded adds nothing`, () => {
    const line = "This " + what + " was not recorded: the operator-records folder does not exist yet. " + STEP;
    const missing = shown(kind, { recorded: false, recordsFolderMissing: true, notRecorded: line });
    assert.ok(missing.text.split("\n").includes(line), "the not-recorded line: " + missing.text);
    assert.equal(missing.json.approval.recorded, false); assert.equal(missing.json.approval.recordsFolderMissing, true);
    assert.match(missing.text, /^Recorded under HKLM\\SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals by /m, "the HKLM line stays (the approval stands)");
    // A blocked file: its own reason, and the folder is not called missing.
    const blocked = "This " + what + " was not recorded in the operator-record store: the file C:\\ProgramData\\IronTrellis\\operator-records\\S-1-5-21-1-2-3-1001.jsonl is a link or not a single regular file.";
    const b = shown(kind, { recorded: false, notRecorded: blocked });
    assert.ok(b.text.split("\n").includes(blocked), b.text); assert.equal(b.json.approval.recorded, false); assert.equal("recordsFolderMissing" in b.json.approval, false);
    // Contrast: recorded: no added line, approval.recorded true.
    const ok = shown(kind, { recorded: true });
    assert.doesNotMatch(ok.text, /was not recorded/, ok.text);
    assert.equal(ok.json.approval.recorded, true); assert.equal("recordsFolderMissing" in ok.json.approval, false);
    assert.equal(ok.text.split("\n").length + 1, missing.text.split("\n").length, "exactly one line more when not recorded");
  });
}
