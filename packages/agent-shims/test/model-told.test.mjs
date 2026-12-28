// What the model is told after an error (walk w9, INT-3): the OpenAI Agents SDK's own text is "Please try again", also after the
// tool has run. The offline model does what the text says: told to try again, it calls the tool again.
import test from "node:test";
import assert from "node:assert/strict";
import { tool, Agent, Runner, setTraceProcessors, setTracingDisabled } from "@openai/agents";
import { ScriptedModel, assistantMessage, functionCall, modelResponder } from "@openai/agents/testing";
import { z } from "zod";
import * as shims from "../dist/index.js";
import { Annotation, StateGraph, MemorySaver, START, END, Command } from "@langchain/langgraph";
import { setup } from "../../managed-agents/test/helpers.mjs";

const { openAIToolShim, releaseResult } = shims;
const WITHHELD = "Tool result withheld after dispatch; do not retry the effect";

/** One run with approvals given; answers what the model was told after each call. */
async function told(t, { wrap = (shim) => shim, guard = () => {}, backend = (b) => b, traced = false, after = {} } = {}) {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }), texts = [];
  const callOf = (input, callId) => ({ ...s.call, callId, arguments: input });
  const shim = openAIToolShim({
    backend: backend(s.backend), route: s.route, assertCurrent: () => guard(s),
    executionCall: (input, _context, details) => callOf(input, details.toolCall.callId),
    guardrailCall: (data) => callOf(JSON.parse(data.toolCall.arguments), data.toolCall.callId),
  });
  const write = tool({ name: "write", description: "Synthetic local notes", parameters: z.object({ text: z.string() }), ...wrap(shim, s, callOf), ...after });
  const step = (n) => modelResponder((request) => {
    const input = (request.request ?? request).input;
    const last = Array.isArray(input) ? input.filter((item) => item.type === "function_call_result").at(-1) : undefined;
    const text = last === undefined ? undefined : typeof last.output === "string" ? last.output : last.output.text;
    if (text !== undefined) texts.push(text);
    return text === undefined || /try again/i.test(text) ? [functionCall("write", { text: "hello" }, { callId: "call" + n })] : [assistantMessage("done")];
  });
  const agent = new Agent({ name: "offline", model: new ScriptedModel([step(1), step(2), [assistantMessage("done")]]), tools: [write] }), runner = new Runner({ tracingDisabled: !traced });
  let result = await runner.run(agent, "write one note");
  for (let i = 0; i < 3 && result.interruptions.length > 0; i++) {
    for (const interruption of result.interruptions) result.state.approve(interruption);
    result = await runner.run(agent, result.state);
  }
  return { texts, effects: s.effects };
}
const withholding = (shim, s, callOf) => ({
  ...shim,
  execute: async (input, context, details) => releaseResult(callOf(input, details.toolCall.callId), await shim.execute(input, context, details), { route: s.route, assertCurrent() {}, release: () => false, observe: async () => {} }),
});

test("a result withheld after the tool ran: the model is told not to retry, and the tool runs once", async (t) => {
  assert.deepEqual(await told(t, { wrap: withholding }), { texts: [WITHHELD], effects: 1 });
});
test("the host session ends while the tool runs: the model is told not to retry, and the tool runs once", async (t) => {
  assert.deepEqual(await told(t, { guard: (s) => { if (s.effects > 0) throw Error("host session not current"); } }), { texts: [WITHHELD], effects: 1 });
});
test("authority refused at the execution: the model gets that answer, and the tool does not run", async (t) => {
  let asked = 0;
  const backend = (b) => ({ record: b.record, decide: async (call) => (++asked === 1 ? b.decide(call) : { verdict: "DENY" }) });
  assert.deepEqual(await told(t, { backend }), { texts: ["IronTrellis refused or could not determine authority"], effects: 0 });
});
test("any other error: the model is told that nobody knows whether the tool acted, and nothing of the error", async (t) => {
  const backend = (b) => ({ decide: b.decide, async record(...args) { await b.record(...args); throw Error("disk full at /data/secret-path"); } });
  const { texts, effects } = await told(t, { backend });
  assert.equal(effects, 1);
  assert.equal(texts.length, 1);
  assert.match(texts[0], /not known whether the tool acted\. Do not repeat the call/);
  assert.doesNotMatch(texts[0], /secret|disk/);
});
test("an errorFunction written after the shim replaces the shim's; toolErrorText keeps the text in it", async (t) => {
  assert.deepEqual((await told(t, { wrap: withholding, after: { errorFunction: () => "mine" } })).texts, ["mine"]);
  assert.deepEqual((await told(t, { wrap: withholding, after: { errorFunction: (_context, error) => "mine: " + shims.toolErrorText(error) } })).texts, ["mine: " + WITHHELD]);
});
test("the SDK's trace gets nothing of another error either, and the error itself stays as it is", async (t) => {
  const spans = [], cause = Object.assign(Error("disk full at /data/secret-path"), { code: "ENOSPC" }), seen = [];
  setTraceProcessors([{ async onTraceStart() {}, async onTraceEnd() {}, async onSpanStart() {}, async onSpanEnd(span) { spans.push(JSON.stringify([span.spanData, span.error])); }, async shutdown() {}, async forceFlush() {} }]);
  setTracingDisabled(false);
  t.after(() => { setTracingDisabled(true); setTraceProcessors([]); });
  const backend = (b) => ({ decide: b.decide, async record() { throw cause; } });
  await told(t, { backend, traced: true, after: { errorFunction: (_context, error) => { seen.push(error); return shims.toolErrorText(error); } } });
  assert.equal(seen[0], cause);
  assert.equal(seen[0].message, "disk full at /data/secret-path");
  assert.ok(spans.some((span) => span.includes("Error running tool")), "the trace reached the collector");
  assert.equal(spans.some((span) => span.includes("secret-path")), false);
});
test("LangGraph: an error of record reaches the host as it is, with the fact that the call may be recorded", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } });
  for (const [known, expected] of [[{}, true], [{ admissionMayHavePersisted: false }, false]]) {
    const thrown = Object.assign(Error("journal busy"), { code: "EEXIST" }, known), backend = { decide: s.backend.decide, async record() { throw thrown; } };
    const node = async () => ({ result: await shims.langGraphInterrupt(s.call, { backend, route: s.route, assertCurrent() {}, observe: async () => {} }) });
    const graph = new StateGraph(Annotation.Root({ result: Annotation() })).addNode("effect", node).addEdge(START, "effect").addEdge("effect", END).compile({ checkpointer: new MemorySaver() }), config = { configurable: { thread_id: "t" + expected } };
    await graph.invoke({ result: null }, config);
    await assert.rejects(graph.invoke(new Command({ resume: { approved: true, callHash: shims.approvalHash(s.call) } }), config), (error) => {
      assert.deepEqual([error.message, error.code, error.admissionMayHavePersisted], ["journal busy", "EEXIST", expected]);
      assert.match(error.notice, expected ? /not known whether this call was recorded.*before you repeat it/ : /was not admitted, and the tool did not run/);
      return true;
    });
  }
  assert.equal(s.effects, 0);
});
