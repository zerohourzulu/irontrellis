// Complete, ordinary byte streams only. Use the production collector,
// writer and worker reader, including backpressure on a short buffer.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { PassThrough, Readable } from "node:stream";
import { GUARD_EVENTS, frontIsOn } from "../bin/guard-events.mjs";
import { nodeGuardBudget } from "../dist/guard-clock.js";
import { collectGuardInput } from "../dist/guard-input.js";
import { workerInput, receiveWorkerInput } from "../dist/guard-input-frame.js";
import { MAX_REQUEST_BYTES as cap } from "../dist/guard-limits.js";
import { droppedRouteSkip } from "./support/dropped-route.mjs";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
function* parts(data) {
  for (let i = 0; i < data.length; i += 32767) yield data.subarray(i, i + 32767);
}
function positionBytes(length) {
  const data = Buffer.alloc(length, 10);
  for (let i = 0; i + 4 <= length; i += 4) data.writeUInt32BE(i, i);
  return data;
}
for (const [host, events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    const args = [host, event];
    test("complete local input through the worker reader for " + args.join(" "), {
      skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 30000,
    }, async t => {
      for (const data of [Buffer.alloc(0), Buffer.from('{"text":"café/🪴"}\r\n'),
        ...[65535, 65536, 65537, cap - 1, cap, cap + 1, cap + 131073].map(positionBytes)]) {
        const { budget } = nodeGuardBudget(args);
        assert.ok(budget);
        const source = Readable.from(parts(data), { objectMode: false });
        const { input } = await collectGuardInput(source, budget);
        assert.ok(input);
        const pipe = new PassThrough({ highWaterMark: 8192 });
        const [received] = await Promise.all([
          receiveWorkerInput(pipe),
          workerInput(input).send(pipe, () => budget.elapsed() < budget.limitMs),
        ]);
        assert.equal(received.length, data.length);
        assert.equal(sha(received), sha(data));
        assert.deepEqual(received, data);
        assert.ok(source.readableEnded && pipe.readableEnded);
        t.diagnostic(data.length + " bytes " + sha(received));
      }
    });
  }
}
