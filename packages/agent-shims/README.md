# IronTrellis agent shims

IronTrellis (formerly Continuity) keeps a checkable record of who may act for whom, and which duties survive when an AI agent is replaced. This package, `@ramex-labs/irontrellis-agent-shims` 1.0.0-rc.5, connects the OpenAI Agents SDK (0.20.0) and LangGraph (1.4.21) to the [managed-agents adapter](../managed-agents/README.md). The framework's own approval or interrupt pauses a tool call; when it resumes, IronTrellis checks the agent's authority again before anything runs. An approval, or a resumed checkpoint, is never permission to run.

```sh
npm install @ramex-labs/irontrellis-agent-shims@next
```

The frameworks need `@langchain/core` and `zod` as peers; this release accepts `@langchain/core` 1.3.2 or a later 1.x (tested with 1.3.2) and is tested with `zod` 4.6.6.

For guide links, find `version` in this npm package’s `package.json`, select [tag `v<version>`](https://github.com/zerohourzulu/irontrellis/tags) and open `packages/agent-shims/README.md`.

## A stale approval, caught

A model asks to call the tool `write`, and the OpenAI Agents SDK pauses the run for a person's approval. Before the person approves, the owner revokes the agent's grant. The run resumes with the approval; the shim asks the backend, the backend refuses, and the handler never runs. The tests play this story, and the same one in LangGraph, with the real frameworks offline.

## What it exports

| Export | What it does |
| --- | --- |
| `openAIToolShim(options)` | Real OpenAI Agents SDK tool options to spread into `tool({ name, parameters, ...shim })`: required approval, a tool-input guardrail (`irontrellis_authority`) and an execution callback |
| `langGraphInterrupt(call, options)` | Inside a LangGraph node: invokes the actual `interrupt`; when the graph resumes with an approval, authorizes and records the call |
| `releaseResult(call, result, options)` | Releases an already produced result, or withholds it |
| `approvalHash(call)` | Computes the call's approval digest (`irontrellis-shim-approval/1`, SHA-256, unchanged); the call now names its workflow explicitly |
| `GovernanceBlocked`, `ResultWithheld` | Thrown when authority is refused or undetermined (or a LangGraph approval is rejected), and when a result is withheld |
| `toolErrorText(error)` | The text the model gets when an OpenAI tool call throws: see [What the model is told after an error](#what-the-model-is-told-after-an-error) |
| `ExecutionBackend`, `Observer`, `Call` | Types. The managed-agents `governed(options)` backend is an `ExecutionBackend` |

## OpenAI Agents SDK

| Step | What happens |
| --- | --- |
| Approval | The run pauses until a person approves in the SDK's approval state |
| Guardrail | After the approval, `decide` must answer ALLOW, or the tool input is rejected |
| Execution | `decide` again (anything but ALLOW throws `GovernanceBlocked`), then the backend's admitted `record`, with a synchronous live guard |

Your trusted binders (`executionCall`, `guardrailCall`) build the call from the authenticated runner context and call details; model arguments supply only the bounded tool input. The shim fixes tenant, actor, host (`openai-agents-sdk`), full workflow and session, so a call naming another route is refused. By default the SDK runs the guardrail only after the approval, so a person can be asked to approve a call IronTrellis then refuses; the runner option `toolExecution.preApprovalInputGuardrails: true` also runs it before the pause.

**A person's "no" is not final by itself.** The SDK handles it without calling the shim, so the shim cannot remember it. If the same saved run state is answered "yes" later, the tool runs, provided the agent's authority is current. The same holds for a "yes" that IronTrellis refused: used again after a new grant, it runs. Delete the saved state after each answer, a "no" and a refused "yes" included, and let only one person answer a state at a time.

See the [official OpenAI guardrail and approval guidance](https://developers.openai.com/api/docs/guides/agents/guardrails-approvals) for the SDK boundary; effective authority enforcement belongs at tool execution.

### What the model is told after an error

By default the SDK answers every error of a tool with "An error occurred while running the tool. Please try again.", also when the tool has already run. The shim brings its own `errorFunction`:

| Error | The model is told |
| --- | --- |
| `ResultWithheld`: the tool has run | "Tool result withheld after dispatch; do not retry the effect" |
| `GovernanceBlocked`: the tool did not run | "IronTrellis refused or could not determine authority" |
| Any other error | That it is not known whether the tool acted, and not to repeat the call until someone has checked. Nothing of the error itself, which can hold secrets; the SDK's trace gets none of it either |

An `errorFunction` of your own written after `...shim` replaces the shim's, and these texts are then lost. Return `toolErrorText(error)` from yours, alone or with your own words added. Written before `...shim`, yours is never called. A tool with an `outputSchema` needs its own `errorFunction` after `...shim`: `null` to end the run with the error, or a value that fits the schema. If you set `timeoutMs`, also set `timeoutErrorFunction`: a tool that timed out may have acted.

The shim of 1.0.0-rc.4 has no `errorFunction`. If you still use it, add this line after `...shim`:

```js
errorFunction: (_context, error) => error instanceof ResultWithheld || error instanceof GovernanceBlocked ? error.message : "It is not known whether the tool acted. Do not repeat the call until someone has checked.",
```

## LangGraph

| Step | What happens |
| --- | --- |
| Pause | `interrupt({ type: "irontrellis_approval", callHash, call })`. Let the framework interrupt escape, so its checkpointer can persist it |
| Resume | Requires `approved: true` and the exact approval hash (`callHash`) |
| Rejected, or a wrong hash | `observe` is called with `HUMAN_REJECTED`, then `GovernanceBlocked` is thrown |
| Approved | The restarted node captures its fixed call and rechecks native authority before `record` |

The route's host must be `langgraph`.

## What the history shows of a refused call

The shims ask `decide`, which writes nothing. So a refused call is stopped, but unlike a refusal by `record` it leaves no `REQUEST_REFUSED` in the history:

| What happened | In the history |
| --- | --- |
| `decide` does not answer ALLOW (no grant, a revoked grant, undetermined), in either framework | Nothing |
| A person rejects the call, OpenAI Agents SDK | Nothing: the SDK does not call the shim |
| A person rejects the call, LangGraph | Only what your `observe` writes |

If you need these refusals, log them in your host: the rejected tool output or `GovernanceBlocked`. Do not call `record` to get a refusal recorded: if the authority has come back by then, it runs the tool.

## Withholding a result

`releaseResult` releases the result only when `release()` returns `true` synchronously and the guard checks pass. Any other return value, including a promise, triggers `observe` with `RESULT_WITHHELD`. If `release()` throws, the shim skips observation. All withholding paths raise `ResultWithheld`. Withholding cannot undo the effect.

Supply `observe` with a configured native writer or reconciler of `RECONCILIATION_OBSERVED` observations (event type 42), such as a managed-agents reconciler. Rejected approvals and withheld results do not use a second signed adapter ledger. A failed observation also withholds the output.

After `record` has returned, an error is always `ResultWithheld` ("do not retry the effect"): a live guard that fails then, and every error inside `releaseResult`, a failing `release` or `observe` included. Its `cause` holds the original error. What `record` itself throws is the same error for the host, in both frameworks, with two facts added: `admissionMayHavePersisted` (`false` only if the error already said so, otherwise `true`) and `notice`, one sentence for the operator. With `true`, look the call up before you repeat it. Nothing is repeated by itself. If you write your own backend, throw `ResultWithheld` there once the effect may have happened.

## Limits

The shim passes through the backend's result. With the managed-agents backend, check `status` first. `core` and `receipt` are optional. An `UNCERTAIN` result can follow an effect. Keep the original tenant, host, workflow, session and call ID together. Changing any of them creates a different operation identity. The result [never includes the value your handler returned](../managed-agents/README.md#results-of-record).

These shims need a real, configured backend. They do not grant authority or implement chain finality, dispatch leases, external outcome proof or provider authentication themselves. Call and observer signatures changed to include fixed workflow routes and native observations; no legacy compatibility alias is claimed.

## Check it yourself

From a checkout of the repository:

```sh
pnpm install
pnpm -r build
pnpm --filter @ramex-labs/irontrellis-agent-shims test
```

The tests use @openai/agents 0.20.0's actual `Runner`, tool guardrails and approval state with its official offline `ScriptedModel`; no LLM endpoint is contacted. The LangGraph 1.4.21 tests use the actual `StateGraph`, `MemorySaver`, `interrupt` and `Command` resume against native Core execution. The offline model is a test fixture, not an authority. The managed-agents `test/verify-install.py` packs both packages and unchanged Core, checks them in a clean consumer, and instantiates both frameworks with strict installed types.

The test commands above are the package's own checks; this page does not report their results. Deployment boundaries and untested profiles are as stated above.

Apache-2.0. The package carries the repository NOTICE, with any required attribution appended.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
