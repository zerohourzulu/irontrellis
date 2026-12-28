// run(name, input, { assertCurrent }): the guard stops a call by throwing. A guard that returned false, or a promise, stopped
// nothing, and the call was sent. Now such an answer refuses the call, and standard error tells the programmer why.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDemoCase, createGateway } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

async function run(t, options, assertCurrent) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "guard-answer-")))), demo = await createDemoCase(join(dir, "case"), options);
  const gateway = await createGateway({ ...demo.config, local: demo.local, connectorSigner: demo.connectorSigner }), lines = [];
  const write = process.stderr.write;
  process.stderr.write = (text, ...rest) => { lines.push(String(text)); const done = rest.at(-1); if (typeof done === "function") done(); return true; };
  try { return { answer: await gateway.run("read_incident", { document: "incident" }, { assertCurrent }), told: lines.filter((line) => line.includes("assertCurrent")) }; }
  finally { process.stderr.write = write; await gateway.close(); }
}
const MODES = [["exactly-once", { mode: "exactly-once" }], ["per-call", { mode: "per-call" }], ["per-call, recorded", { mode: "per-call", recordCalls: true }]];
for (const [mode, options] of MODES) {
  for (const [what, guard] of [["false", () => false], ["a promise", async () => {}], ["a promise that rejects", async () => { throw Error("not current"); }], ["null", () => null]])
    test(`${mode}: a guard that answers ${what} refuses the call, and the programmer is told once`, async (t) => {
      const { answer, told } = await run(t, options, guard);
      assert.deepEqual([answer.status, answer.reason, answer.upstreamResult], ["REFUSED", "ACCESS_NOT_CURRENT", undefined], JSON.stringify(answer));
      assert.equal(told.length, 1);
      assert.match(told[0], /must check synchronously, throw to stop the call/);
    });
  for (const [what, guard] of [["nothing", () => {}], ["true", () => true]])
    test(`${mode}: a guard that answers ${what} lets the call go on`, async (t) => {
      const { answer, told } = await run(t, options, guard);
      assert.ok(["RESPONSE_RETAINED", "FORWARDED"].includes(answer.status), JSON.stringify(answer));
      assert.deepEqual(told, []);
    });
}
