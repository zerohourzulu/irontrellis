// MR-190 item 1: the hook's per-reason rows carry the remedy Core's message carried; Core's message never leaves; a path is a
// named field (MR-185).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { IronTrellisError, EngineError } from "@ramex-labs/irontrellis";

const { hookFailureText } = await import("../dist/failure-text.js");
const { PrivateFileError } = await import("../dist/paths.js");
const CANARY = "core-message-canary";
const CASES = [
  ["not a regular file", new EngineError("READ_UNAVAILABLE", CANARY, { cause: "ENOTREGULAR" }), /The history file is not a regular file \(a FIFO, a device or a directory\), so it is not read\. \[READ_UNAVAILABLE ENOTREGULAR\]/],
  ["format-1 session", new IronTrellisError("FORMAT_READ_ONLY", false, CANARY, { reason: "FORMAT_1", scope: "SESSION" }), /format-1 and read-only \(SPEC §16\.1\).*run `irontrellis migrate` to write/],
  ["format-1 enforcement", new IronTrellisError("FORMAT_READ_ONLY", false, CANARY, { reason: "FORMAT_1", scope: "ENFORCEMENT" }), /enforcement callers refuse it \(A-41\).*"enforceFromReadOnlyHistory": true/],
  ["not yet witnessed", new IronTrellisError("WITNESS_UNAVAILABLE", false, CANARY, { reason: "MAX_UNWITNESSED", unwitnessed: 2, maxUnwitnessedEvents: 1 }), /2 events are not yet witnessed by the remote witnesses \(maxUnwitnessedEvents 1\).*Next: Run irontrellis witness sync/],
  ["owner key not in the ssh-agent", new IronTrellisError("KEY_UNAVAILABLE", false, CANARY, { signer: "ssh-agent", reason: "KEY_NOT_IN_AGENT", agentKeys: 1 }), /The ssh-agent does not hold the owner key that the key reference names\. \[KEY_UNAVAILABLE KEY_NOT_IN_AGENT\].*Next: Have the operator add that key to the agent \(ssh-add /],
  ["ssh-agent at another address", new EngineError("SIGNER_FAILED", CANARY, { signer: "ssh-agent", reason: "UNREACHABLE", cause: "ENOENT" }), /The ssh-agent that holds the owner key was not reached\..*the address kept at the installation.*\[SIGNER_FAILED UNREACHABLE\].*Nothing was changed\. Next: Ask the owner to check the hook's signing service on this account \(custody-signers\.md, 4\.1\)\. Then start a new session\.$/],
  ["another signer not reached", new EngineError("SIGNER_FAILED", CANARY, { signer: "vault-transit", reason: "UNREACHABLE" }), /The signer that holds the owner key was not reached\. \[SIGNER_FAILED UNREACHABLE\].*Next: Ask the owner to check/],
  ["empty history", new EngineError("HISTORY_EMPTY", CANARY), /The history file has no events\. \[HISTORY_EMPTY\] \(history: "\/h\/x\.jsonl"\)/, { history: "/h/x.jsonl" }],
  ["history rejected", new EngineError("INVALID_HISTORY", CANARY, { reason: "HISTORY_REJECTED", code: "EVENT_DATA_INVALID" }), /\[INVALID_HISTORY HISTORY_REJECTED\].* Next: Stop writers\. Keep the original and its side files\. Verify a private copy on another trusted computer with the same release\./],
  ["private file", new PrivateFileError("a private file is a symlink or not a regular file; refusing to write it", "/h/handover.json"), /a private file is a symlink or not a regular file; refusing to write it\. \[PRIVATE_FILE_REFUSED\] \(path: "\/h\/handover\.json"\)/],
];
for (const [label, error, remedy, fields] of CASES) {
  test("hook remedy row: " + label, () => {
    const text = hookFailureText(error, undefined, fields ?? {});
    assert.match(text, remedy, text);
    assert.ok(!text.includes(CANARY), text);
  });
}
