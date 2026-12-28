import test from "node:test";
import assert from "node:assert/strict";
import {
  tool,
  Agent,
  Runner,
  RunContext,
  runToolInputGuardrails,
} from "@openai/agents";
import {
  ScriptedModel,
  assistantMessage,
  functionCall,
} from "@openai/agents/testing";
import {
  Annotation,
  StateGraph,
  MemorySaver,
  START,
  END,
  Command,
} from "@langchain/langgraph";
import { z } from "zod";
import {
  openAIToolShim,
  langGraphInterrupt,
  releaseResult,
  approvalHash,
  GovernanceBlocked,
  ResultWithheld,
} from "../dist/index.js";
import { setup, page, event } from "../../managed-agents/test/helpers.mjs";
function sdkTool(s) {
  const shim = openAIToolShim({
    backend: s.backend,
    route: s.route,
    assertCurrent: s.options.assertCurrent,
    executionCall(input, ctx, details) {
      return { ...s.call, callId: details.toolCall.callId, arguments: input };
    },
    guardrailCall(data) {
      return {
        ...s.call,
        callId: data.toolCall.callId,
        arguments: JSON.parse(data.toolCall.arguments),
      };
    },
  });
  return tool({
    name: "write",
    description: "Synthetic local notes",
    parameters: z.object({ text: z.string() }),
    ...shim,
  });
}
function graph(s, observe = async () => {}) {
  const state = Annotation.Root({ result: Annotation() });
  return new StateGraph(state)
    .addNode("effect", async () => ({
      result: await langGraphInterrupt(s.call, {
        backend: s.backend,
        route: s.route,
        assertCurrent: s.options.assertCurrent,
        observe,
      }),
    }))
    .addEdge(START, "effect")
    .addEdge("effect", END)
    .compile({ checkpointer: new MemorySaver() });
}

test("real Agents SDK runner approval pause resumes into native Core execution", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }),
    ft = sdkTool(s);
  const model = new ScriptedModel([
      [functionCall("write", { text: "hello" }, { callId: "call1" })],
      [assistantMessage("complete")],
    ]),
    agent = new Agent({ name: "offline", model, tools: [ft] }),
    runner = new Runner({ tracingDisabled: true });
  const paused = await runner.run(agent, "run the synthetic tool");
  assert.equal(paused.interruptions.length, 1);
  assert.equal(s.effects, 0);
  paused.state.approve(paused.interruptions[0]);
  const result = await runner.run(agent, paused.state);
  assert.equal(result.finalOutput, "complete");
  assert.equal(s.effects, 1);
  assert.ok(s.events().some((e) => e.type === "TRANSACTION_INTENT_ADMITTED"));
  model.assertComplete();
});
/** A backend whose handler notes its order; a text starting with "refuse" maps to a resource that nobody was granted. */
async function noting(t, host) {
  const entered = [],
    s = await setup(t, {
      route: { host },
      mapping: {
        map: (args) => ({ resource: args.text.startsWith("refuse") ? "private" : "notes" }),
        execute(args) {
          entered.push(args.text);
          return { ok: true };
        },
      },
    });
  return { s, entered };
}
for (const texts of [["a", "b"], ["a", "b", "c", "d", "e"], ["a", "refuse", "b"]]) {
  const allowed = texts.filter((x) => x !== "refuse");
  test(`real Agents SDK: the calls ${texts} of one turn run in order`, async (t) => {
    const { s, entered } = await noting(t, "openai-agents-sdk"),
      model = new ScriptedModel([
        texts.map((text) => functionCall("write", { text }, { callId: `call-${text}` })),
        [assistantMessage("complete")],
      ]),
      agent = new Agent({ name: "offline", model, tools: [sdkTool(s)] }),
      runner = new Runner({ tracingDisabled: true });
    const paused = await runner.run(agent, "request");
    assert.equal(paused.interruptions.length, texts.length);
    for (const i of paused.interruptions) paused.state.approve(i);
    const outputs = (await runner.run(agent, paused.state)).newItems
      .filter((i) => i.type === "tool_call_output_item")
      .map((i) => (typeof i.output === "string" ? i.output : i.output.status));
    assert.deepEqual(entered, allowed);
    assert.equal(outputs.filter((x) => x === "CORE_RESULT").length, allowed.length, JSON.stringify(outputs));
  });
  test(`real LangGraph: the calls ${texts} of one step run in order`, async (t) => {
    const { s, entered } = await noting(t, "langgraph");
    let g = new StateGraph(Annotation.Root({ out: Annotation({ reducer: (a, x) => [...a, ...x], default: () => [] }) }));
    for (const text of texts)
      g = g
        .addNode(text, async () => {
          const call = { ...s.call, callId: `call-${text}`, arguments: { text } };
          try {
            return { out: [[text, (await langGraphInterrupt(call, { backend: s.backend, route: s.route, assertCurrent: s.options.assertCurrent, observe: async () => {} })).status]] };
          } catch (error) {
            if (error instanceof GovernanceBlocked) return { out: [[text, "blocked"]] };
            throw error;
          }
        })
        .addEdge(START, text)
        .addEdge(text, END);
    const graph = g.compile({ checkpointer: new MemorySaver() }), config = { configurable: { thread_id: "together" } };
    const paused = await graph.invoke({}, config);
    assert.equal(paused.__interrupt__.length, texts.length);
    const resume = Object.fromEntries(paused.__interrupt__.map((i) => [i.id, { approved: true, callHash: i.value.callHash }]));
    const { out } = await graph.invoke(new Command({ resume }), config);
    assert.deepEqual(Object.fromEntries(out), Object.fromEntries(texts.map((x) => [x, x === "refuse" ? "blocked" : "CORE_RESULT"])));
    assert.deepEqual(entered, allowed);
  });
}
test("real Agents SDK guardrail denies revoked authority before tool dispatch", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }),
    ft = sdkTool(s);
  await s.revoke();
  const result = await runToolInputGuardrails({
    guardrails: ft.inputGuardrails,
    context: new RunContext(),
    agent: new Agent({ name: "offline" }),
    toolCall: functionCall("write", { text: "hello" }, { callId: "call1" }),
  });
  assert.equal(result.type, "reject");
  assert.equal(s.effects, 0);
});
test("real Agents SDK resumed approval rechecks revocation and does not dispatch", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }),
    model = new ScriptedModel([
      [functionCall("write", { text: "hello" }, { callId: "call1" })],
      [assistantMessage("refused")],
    ]),
    agent = new Agent({ name: "offline", model, tools: [sdkTool(s)] }),
    runner = new Runner({ tracingDisabled: true });
  const paused = await runner.run(agent, "request");
  await s.revoke();
  paused.state.approve(paused.interruptions[0]);
  await runner.run(agent, paused.state);
  assert.equal(s.effects, 0);
});
test("real LangGraph checkpointer interrupt and resume reauthorizes native record", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } }),
    g = graph(s),
    config = { configurable: { thread_id: "approved" } };
  const paused = await g.invoke({ result: null }, config);
  assert.equal(paused.__interrupt__.length, 1);
  assert.equal(s.effects, 0);
  const result = await g.invoke(
    new Command({ resume: { approved: true, callHash: approvalHash(s.call) } }),
    config,
  );
  assert.equal(result.result.status, "CORE_RESULT");
  assert.equal(s.effects, 1);
});
test("LangGraph stale approval after revocation fails closed", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } }),
    g = graph(s),
    config = { configurable: { thread_id: "revoked" } };
  await g.invoke({ result: null }, config);
  await s.revoke();
  await assert.rejects(
    g.invoke(
      new Command({
        resume: { approved: true, callHash: approvalHash(s.call) },
      }),
      config,
    ),
    GovernanceBlocked,
  );
  assert.equal(s.effects, 0);
});
test("LangGraph approval mismatch persists native observation and never dispatches", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } }),
    rec = s.makeRec();
  const observe = async (info) => {
    const result = await rec.reconcile(
      page(s, [event(info.kind, { actorId: info.call.actorId })]),
    );
    assert.equal(result.checkpointAdvanced, true);
  };
  const g = graph(s, observe),
    config = { configurable: { thread_id: "mismatch" } };
  await g.invoke({ result: null }, config);
  await assert.rejects(
    g.invoke(
      new Command({ resume: { approved: true, callHash: "wrong" } }),
      config,
    ),
    (error) => error instanceof GovernanceBlocked && error.reason === "HUMAN_REJECTED" && /did not approve/.test(error.message),
  );
  assert.equal(s.effects, 0);
  assert.equal(s.events().at(-1).type, "RECONCILIATION_OBSERVED");
});
test("output withholding writes native observation while original effect remains", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } }),
    rec = s.makeRec(),
    result = await s.backend.record(s.call);
  await assert.rejects(
    releaseResult(s.call, result, {
      route: s.route,
      assertCurrent: s.options.assertCurrent,
      release: () => false,
      observe: async (info) => {
        await rec.reconcile(
          page(s, [event(info.kind, { actorId: info.call.actorId })]),
        );
      },
    }),
    ResultWithheld,
  );
  assert.equal(s.effects, 1);
  assert.equal(s.events().at(-1).type, "RECONCILIATION_OBSERVED");
});
test("shim route cannot be selected by model arguments or rebound workflow", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }),
    shim = openAIToolShim({
      backend: s.backend,
      route: s.route,
      assertCurrent: s.options.assertCurrent,
      executionCall: () => ({ ...s.call, workflowId: "other" }),
      guardrailCall: () => s.call,
    });
  await assert.rejects(shim.execute({ text: "x" }), /route/);
  assert.equal(s.effects, 0);
});
const withheld = (cause) => (error) => {
  assert.ok(error instanceof ResultWithheld, String(error));
  assert.match(error.message, /do not retry the effect/);
  assert.equal(error.cause?.message, cause);
  return true;
};
test("a guard that fails after the effect withholds the result and says do not retry", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } });
  let recorded = false;
  const shim = openAIToolShim({
    backend: {
      decide: s.backend.decide,
      async record(...args) {
        const result = await s.backend.record(...args);
        recorded = true;
        return result;
      },
    },
    route: s.route,
    assertCurrent() {
      if (recorded) throw Error("HOST_REVOKED");
    },
    executionCall: () => s.call,
    guardrailCall: () => s.call,
  });
  await assert.rejects(shim.execute({ text: "x" }), withheld("HOST_REVOKED"));
  assert.equal(s.effects, 1);
});
test("a guard that fails before the effect is not called a withheld result", async (t) => {
  const s = await setup(t, { route: { host: "openai-agents-sdk" } }),
    shim = openAIToolShim({
      backend: s.backend,
      route: s.route,
      assertCurrent() {
        throw Error("HOST_REVOKED");
      },
      executionCall: () => s.call,
      guardrailCall: () => s.call,
    });
  await assert.rejects(
    shim.execute({ text: "x" }),
    (error) =>
      !(error instanceof ResultWithheld) && error.message === "HOST_REVOKED",
  );
  assert.equal(s.effects, 0);
});
test("every error while a result is released withholds it and says do not retry", async (t) => {
  const s = await setup(t, { route: { host: "langgraph" } }),
    result = await s.backend.record(s.call);
  const fail = (message) => () => {
    throw Error(message);
  };
  let guards = 0;
  const base = {
    route: s.route,
    assertCurrent: s.options.assertCurrent,
    release: () => false,
    observe: async () => {},
  };
  for (const [cause, change] of [
    [undefined, {}],
    ["OBSERVE_THREW", { observe: fail("OBSERVE_THREW") }],
    ["OBSERVE_REJECTED", { observe: async () => fail("OBSERVE_REJECTED")() }],
    ["RELEASE_THREW", { release: fail("RELEASE_THREW") }],
    ["GUARD_BEFORE", { assertCurrent: fail("GUARD_BEFORE") }],
    [
      "GUARD_AFTER",
      {
        release: () => true,
        assertCurrent() {
          if (++guards === 2) throw Error("GUARD_AFTER");
        },
      },
    ],
    ["authenticated route mismatch", { route: { ...s.route, workflowId: "other" } }],
  ])
    await assert.rejects(
      releaseResult(s.call, result, { ...base, ...change }),
      withheld(cause),
    );
  assert.equal(s.effects, 1);
});
