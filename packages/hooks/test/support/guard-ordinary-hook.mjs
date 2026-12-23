// TEST ONLY (MR-586 addendum 6). What a hand-back leads to, observed on the real Node client route
// (prepareNodeTool, as guard-node-route.test.mjs observes it): the client's one action is run-full-hook, and the input
// that action carries to the ordinary hook is the original input, byte for byte. A label alone shows neither.
// The real selector or reply bytes come from the caller. No daemon, transport or host effects.
import assert from "node:assert/strict";
import { PassThrough, Readable } from "node:stream";
import { nodeClientEntry } from "../../dist/guard-clock.js";
import { receiveWorkerInput } from "../../dist/guard-input-frame.js";
import { prepareNodeTool } from "../../dist/guard-node-route.js";
import { rowClock } from "./row-clock.mjs";

const args = Object.freeze(["claude-code", "PreToolUse"]);
// Non-ASCII text and a CRLF ending: bytes that a decode and re-encode, or a trim, would not keep.
const text = JSON.stringify({ cwd: "/project", session_id: "one", hook_event_name: "PreToolUse",
  tool_name: "Read", tool_input: { file_path: "café.txt" } }) + "\r\n";

/**
 * One tool call of a client of build `clientVersion`. `replyTo(request)` gets the request the client sent (decoded) and
 * returns the reply bytes for it. Resolves true after these held: no action before the reply, then exactly one action,
 * run-full-hook with the client's own budget, whose input reads back equal to the original bytes.
 * Where this platform has no guard client for the route (the front is off, as on Windows), the entry keeps the ordinary
 * launcher and its arguments and there is no exchange: that is asserted, `replyTo` is not called, and it resolves false.
 */
export async function ordinaryHookRunsOnOriginalInput(clientVersion, replyTo) {
  const original = Buffer.from(text), given = Buffer.from(text);
  const entry = nodeClientEntry(args);
  if (!entry.budget) {
    assert.equal(entry.ordinary, args, "no guard client on this platform: the ordinary launcher keeps its arguments");
    return false;
  }
  const budget = rowClock(entry.budget); // the time of this call, not of the test file (row-clock.mjs)
  const call = await prepareNodeTool(budget, {
    source: Readable.from([given], { objectMode: false }), cwd: process.cwd(), env: { HOME: "/home-fixture" }, clientVersion,
  });
  assert.equal(call.kind, "connect");
  const actions = [];
  const link = call.arm(action => actions.push(action));
  assert.ok(link);
  const line = link.begin();
  assert.ok(Buffer.isBuffer(line));
  const request = JSON.parse(line.toString());
  assert.equal(request.clientVersion, clientVersion);
  assert.equal(request.stdin, text);
  const reply = replyTo(request);
  assert.ok(Buffer.isBuffer(reply));
  assert.equal(actions.length, 0);
  link.receive(reply);
  assert.equal(actions.length, 1, "the hand-back gives the client exactly one action");
  const [action] = actions;
  assert.equal(action.kind, "run-full-hook", "after a hand-back the client runs the ordinary hook");
  assert.equal(action.budget, budget);
  const pipe = new PassThrough({ highWaterMark: 8192 });
  const [read] = await Promise.all([
    receiveWorkerInput(pipe),
    action.input.send(pipe, () => budget.elapsed() < budget.limitMs),
  ]);
  assert.deepEqual(read, original, "the ordinary hook gets the original input, unchanged");
  assert.equal(read.toString("hex"), original.toString("hex"));
  link.stop();
  assert.equal(actions.length, 1);
  return true;
}
