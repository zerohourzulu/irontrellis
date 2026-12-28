// Ordinary, complete stdin only. Compare the bytes before any text decoding.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { nodeGuardBudget } from "../dist/guard-clock.js";
import { collectGuardInput } from "../dist/guard-input.js";
import { MAX_REQUEST_BYTES as cap } from "../dist/guard-limits.js";
import { frontIsOn } from "../bin/guard-events.mjs";
import { droppedRouteSkip } from "./support/dropped-route.mjs";
import { rowClock } from "./support/row-clock.mjs";

const args = ["claude-code", "PreToolUse"];
const binary = { objectMode: false, highWaterMark: 16384 };
function* pieces(text, width) {
  for (let pos = 0; pos < text.length; pos += width) yield text.subarray(pos, pos + width);
}
const options = { skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 15000 };
async function verify(original, width) {
  const { budget: entry } = nodeGuardBudget(args);
  assert.ok(entry);
  const budget = rowClock(entry);
  const stream = Readable.from(pieces(original, width), binary);
  const result = await collectGuardInput(stream, budget);
  assert.ok(result.input);
  const { input } = result;
  assert.equal(input.prefixBytes, Math.min(cap, original.length));
  if (original.length < cap) assert.deepEqual(input.requestInput, original);
  else assert.equal(input.requestInput, undefined);
  const out = createHash("sha256");
  let bytes = 0;
  for await (const piece of input.take()) {
    assert.ok(piece.length > 0 && piece.length <= 65536);
    out.update(piece);
    bytes += piece.length;
  }
  assert.equal(bytes, original.length);
  assert.equal(out.digest("hex"), createHash("sha256").update(original).digest("hex"));
  assert.ok(stream.readableEnded);
}

test("the original empty stream completes without a data piece", options, () => verify(Buffer.alloc(0), 1));
test("a complete input keeps its leading bytes, Unicode and CRLF", options, () =>
  verify(Buffer.from('\uFEFF{"path":"café/🪴"}\r\n'), 1));
for (const n of [cap - 1, cap, cap + 1, cap + 131073]) {
  test("the collected prefix and ordinary suffix preserve all " + n + " bytes", options, () => {
    const body = Buffer.alloc(n, 120);
    const start = body.write('{"data":"');
    for (let at = start; at < n - 2; at += 4093)
      body.write(at.toString(16).padStart(8, "0"), at, Math.min(8, n - 2 - at));
    body.write('"}', n - 2);
    return verify(body, 32767);
  });
}
