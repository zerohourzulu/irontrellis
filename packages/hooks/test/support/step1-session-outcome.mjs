// T29 observation only. Check the launcher's own child outcomes.
// Do not include arguments, paths, session keys or any input bytes in the receipt.
import assert from "node:assert/strict";

// The per-test admission record identifies the actual writer independently of the reply.
// Neither a signal without that identity nor a generic front failure is evidence by itself.
export function checkSessionOutcome(result, receipt, writerPid, marker) {
  assert.equal(result.error, undefined, "front error");
  assert.equal(result.signal, null, "front signal");
  assert.equal(result.status, 1, "front status");
  assert.equal(result.stdout, "", "front stdout");
  assert.match(result.stderr, /\[HOOK_NO_ANSWER\]/, "front stderr");
  assert.ok(Number.isSafeInteger(result.pid) && result.pid > 0);
  assert.equal(receipt.frontPid, result.pid, "front identity");
  assert.ok(Number.isSafeInteger(writerPid) && writerPid > 0 && writerPid !== result.pid, "admission writer identity");
  assert.deepEqual(receipt.workers, [{ pid: writerPid, code: null, signal: "SIGKILL" }], "worker outcome for admission writer");
  assert.ok(typeof marker === "string" && marker.trim().length > 0, "case record required");
}
