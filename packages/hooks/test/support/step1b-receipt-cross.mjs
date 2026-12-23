// S43 offline comparison. The only child is the supplied C receipt fixture.
import assert from "node:assert/strict";
import { plain } from "./spawn-guard.mjs";
import { resolve } from "node:path";
import { ClientReceipt } from "../../dist/guard-receipt.js";
import { verdictSha256 } from "./step1b-reply.mjs";

assert.equal(process.argv.length, 3);
const program = resolve(process.argv[2]);
const counts = { done: 0, more: 0, stop: 0 };
const line = obj => Buffer.from(JSON.stringify(obj) + "\n");
for (const [id, reason] of [["0123456789abcdef".repeat(2), "denied π\n"], ["f".repeat(32), "a\0b\n"]]) {
  // The receipt carries the digest bound to the tool formatter, the only kind that earns a written word.
  const sha256 = verdictSha256("replyTool", { stdout: "", stderr: reason, exitCode: 2 });
  const written = line({ v: 2, kind: "written", id, sha256 });
  const done = line({ v: 2, kind: "done", id });
  for (const [expected, input] of [
    ["done", done], ["more", done.subarray(0, -1)], ["more", done.subarray(0, 1)],
    ["stop", Buffer.alloc(0)], ["stop", line({ v: 2, kind: "done", id: "0".repeat(32) })],
    ["stop", line({ v: 1, kind: "done", id })], ["stop", written],
    ["stop", Buffer.concat([done, done])], ["stop", Buffer.concat([done, Buffer.of(0)])],
  ]) {
    const h = new ClientReceipt(id, sha256, true, 24_000);
    const receipt = h.delivered("in-time", 200);
    assert.deepEqual(receipt, written);
    assert.equal(h.delivered("in-time", 201), undefined);
    assert.equal(h.remainingMs(200), 250);
    const state = h.receive(input, 449.5);
    assert.equal(state, expected);
    assert.equal(h.remainingMs(449.5), expected === "more" ? 0.5 : 0);
    h.close();
    assert.equal(h.receive(done, 449.75), "stop");
    const c = plain.spawnSync(program, [id, sha256], { input, timeout: 5000 });
    assert.ifError(c.error);
    assert.equal(c.status, 0, c.stderr.toString());
    assert.equal(c.stderr.length, 0);
    assert.equal(h.recording, expected === "done" ? "done" : "possible");
    const status = h.operatorLine() ?? "-";
    assert.equal(status, expected === "done" ? "-" : "Some files may have been written; check the history with irontrellis status.");
    const split = [200, 449.5, 450, 451].map(at => {
      const probe = new ClientReceipt(id, sha256, true, 24_000);
      assert.deepEqual(probe.delivered("in-time", 200), written);
      const first = input.length ? probe.receive(input.subarray(0, 1), 200) : "more";
      const last = first === "more" ? probe.receive(input.subarray(1), at) : first;
      assert.equal(last, at >= 450 || input.length <= 1 ? "stop" : expected);
      return last;
    });
    assert.deepEqual(c.stdout, Buffer.concat([receipt, Buffer.from([status, state, ...split, ""].join("\n"))]));
    counts[state]++;
  }
}
assert.deepEqual(counts, { done: 2, more: 4, stop: 12 });
console.log("receipt PASS", counts, "plus 72 split-input clock checks");
