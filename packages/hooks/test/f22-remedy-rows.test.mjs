// MR-190 item 1: the hook's per-reason rows carry the remedy Core's message carried; Core's message never leaves; a path is a
// named field (MR-185).
import test from "node:test";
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
  ["empty history", new EngineError("HISTORY_EMPTY", CANARY), /The history file has no events\. \[HISTORY_EMPTY\] \(history: "\/h\/x\.jsonl"\)/, { history: "/h/x.jsonl" }],
  ["private file", new PrivateFileError("a private file is a symlink or not a regular file; refusing to write it", "/h/handover.json"), /a private file is a symlink or not a regular file; refusing to write it\. \[PRIVATE_FILE_REFUSED\] \(path: "\/h\/handover\.json"\)/],
];
for (const [label, error, remedy, fields] of CASES) {
  test("hook remedy row: " + label, () => {
    const text = hookFailureText(error, undefined, fields ?? {});
    assert.match(text, remedy, text);
    assert.ok(!text.includes(CANARY), text);
  });
}
