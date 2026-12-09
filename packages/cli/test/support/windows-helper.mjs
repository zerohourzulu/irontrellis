// MR-464: the Windows publication helper in cli tests that rotate with signed dispositions for another purpose (recovery,
// repair guidance, the heap guard, the plan binding). On Windows such a rotation needs an administrator's approval of the helper
// for the history (f24 A1); a temporary test history never has one, so the product refuses HELPER_NOT_APPROVED, its correct
// answer. These tests then run the real path with the helper approved through the test seams (the MR-301 pattern of
// core/test/support/windows-test-approval.mjs: honored only in a with-test-seams build; record lines go to a private temporary
// folder, never to %ProgramData%). The refusal itself, where no approval exists, is asserted by mr464-helper-not-approved.test.mjs
// (and f24's own tests). Off Windows nothing here does anything: there is no helper and no gate.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setWindowsRotationSeamsForTests } from "@ramex-labs/irontrellis/test-seams";

export const HELPER_GATE = process.platform === "win32";
/** The environment that approves the helper for a spawned CLI (with-test-seams builds only); empty off Windows. */
export const helperApprovedEnv = () => (HELPER_GATE ? { IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: "1" } : {});
/** Approves the helper for this test process until the test ends (in-process rotations). Call it after Core has loaded. */
export function approveHelperForTest(t) {
  if (!HELPER_GATE) return;
  const records = mkdtempSync(join(tmpdir(), "it-wta-"));
  setWindowsRotationSeamsForTests({ approved: true, records });
  t.after(() => { setWindowsRotationSeamsForTests(undefined); rmSync(records, { recursive: true, force: true }); });
}
/** The refusal where no approval exists: from --json ({ code, message, context }) or in-process (IronTrellisError: code, message, detail). */
export function assertHelperNotApproved(error, historyPath, label = "") {
  const context = error?.context ?? error?.detail;
  assert.equal(error?.code, "READ_UNAVAILABLE", label + ": " + JSON.stringify(error));
  assert.deepEqual([context?.reason, context?.token, context?.stage, context?.mayHaveCommitted], ["ROTATION_PUBLICATION_BLOCKED", "HELPER_NOT_APPROVED", "preparation", false], label);
  assert.ok(String(error.message).startsWith("This key rotation was not started: publishing it on Windows uses a small Windows PowerShell helper, and no administrator has approved that helper for the history file " + historyPath + " on this computer."), label + ": " + error.message);
}
