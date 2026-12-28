/** Framework interceptors: all effect authority remains inside the fixed backend record route. */
import { types } from "node:util";
import { hashCanonical } from "@ramex-labs/irontrellis/adapter";
import {
  assertGuard,
  capture,
  captureCall,
  type GovernedCall,
  type Route,
  type Guard,
} from "@ramex-labs/irontrellis-managed-agents";
import {
  ToolGuardrailFunctionOutputFactory,
  defineToolInputGuardrail,
  type RunContext,
  type ToolInputGuardrailData,
} from "@openai/agents";
import { interrupt } from "@langchain/langgraph";
export type Call = GovernedCall;
export interface ExecutionBackend<R> {
  /** Advisory: the answer for this moment. It reserves nothing; ALLOW lets the shim go on to `record`, which must decide again. */
  decide(call: Call): Promise<Readonly<{ verdict: string }>>;
  record(call: Call, guards: Readonly<{ assertCurrent: Guard }>): Promise<R>;
}
/** Implement with the configured native observation writer/reconciler, never a second signed findings ledger. */
export type Observer = (
  event: Readonly<{
    kind: "HUMAN_REJECTED" | "RESULT_WITHHELD";
    call: Call;
    callHash: string;
    externalOutcome: "NOT_PROVEN";
  }>,
) => Promise<void>;
export const approvalHash = (call: Call): string =>
  hashCanonical(
    { domain: "irontrellis-shim-approval/1", call: capture(call) },
    "sha256",
  );
/** Why a call was blocked: IronTrellis's authority answer, or the person asked for approval (no approval, or not for this call). */
export type GovernanceBlockedReason = "AUTHORITY" | "HUMAN_REJECTED";
export class GovernanceBlocked extends Error {
  readonly reason: GovernanceBlockedReason;
  constructor(reason: GovernanceBlockedReason = "AUTHORITY") {
    super(reason === "HUMAN_REJECTED" ? "the person asked to approve this call did not approve it (rejected, no answer, or an answer for another call)" : "IronTrellis refused or could not determine authority");
    this.name = "GovernanceBlocked";
    this.reason = reason;
  }
}
export class ResultWithheld extends Error {
  constructor(options?: ErrorOptions) {
    super("Tool result withheld after dispatch; do not retry the effect", options);
    this.name = "ResultWithheld";
  }
}
/**
 * What the model is told when the tool call throws. The SDK's own text is "Please try again", also after the tool has run.
 * Fixed texts only: nothing of any other error is passed on, because it can hold secrets.
 */
export function toolErrorText(error: unknown): string {
  return error instanceof ResultWithheld || error instanceof GovernanceBlocked
    ? error.message
    : "The tool call ended with an error. It is not known whether the tool acted. Do not repeat the call until someone has checked.";
}
/**
 * Once a tool has an errorFunction, the SDK writes String(error) into its trace, which by default leaves this machine. So for
 * errors that are not the shim's only that answer is replaced; the error itself, its message, code and cause stay as they are.
 */
function withoutTraceText(error: unknown): unknown {
  if (typeof error === "object" && error !== null && !(error instanceof ResultWithheld || error instanceof GovernanceBlocked))
    Reflect.defineProperty(error, "toString", { value: () => "Error: details withheld from the trace; read the error's message", configurable: true });
  return error;
}
/** After the effect: whatever goes wrong here must not read as "try again". The cause stays on the error for the operator. */
async function afterEffect<R>(step: () => R | Promise<R>): Promise<R> {
  try {
    return await step();
  } catch (cause) {
    throw cause instanceof ResultWithheld ? cause : new ResultWithheld({ cause });
  }
}
/**
 * What the host may conclude from an error that `record` threw: that the call was not admitted only if the error itself says so. The two
 * facts are added to the error; it stays the same error otherwise, and nothing is repeated.
 */
function withRecordFacts(error: unknown): unknown {
  if (typeof error !== "object" || error === null || error instanceof ResultWithheld) return error;
  const persisted = (error as { admissionMayHavePersisted?: unknown }).admissionMayHavePersisted !== false;
  const notice = persisted
    ? "It is not known whether this call was recorded or the tool acted. Look the call up before you repeat it."
    : "This call was not admitted, and the tool did not run.";
  for (const [name, value] of Object.entries({ admissionMayHavePersisted: persisted, notice }))
    Reflect.defineProperty(error, name, { value, enumerable: true, configurable: true, writable: true });
  return error;
}
async function run<R>(
  backend: ExecutionBackend<R>,
  call: Call,
  guard: Guard,
): Promise<R> {
  assertGuard(guard);
  const decision = await backend.decide(call);
  assertGuard(guard);
  if (decision.verdict !== "ALLOW") throw new GovernanceBlocked();
  let result: R;
  try {
    result = await backend.record(call, { assertCurrent: guard });
  } catch (error) {
    throw withRecordFacts(error);
  }
  return afterEffect(() => {
    assertGuard(guard);
    return result;
  });
}
/**
 * Spread these options into the real SDK tool(). Binders read authenticated runner context, never argument identity.
 *
 * The SDK handles a person's "no" without calling the shim, so the shim cannot remember it: the same saved run state answered
 * "yes" later runs the tool if the agent's authority is current. Delete the saved state after each answer.
 */
export function openAIToolShim<R, I, C>(
  raw: Readonly<{
    backend: ExecutionBackend<R>;
    route: Route;
    assertCurrent: Guard;
    executionCall(
      input: I,
      context: RunContext<C> | undefined,
      details:
        | Readonly<{ toolCall?: ToolInputGuardrailData<C>["toolCall"] }>
        | undefined,
    ): Call;
    guardrailCall(data: ToolInputGuardrailData<C>): Call;
  }>,
) {
  const options = { ...raw, route: capture(raw.route) };
  if (options.route.host !== "openai-agents-sdk")
    throw TypeError("OpenAI route required");
  return Object.freeze({
    needsApproval: true as const,
    /** An `errorFunction` written after the spread replaces this one: return `toolErrorText(error)` from it. */
    errorFunction: (_context: unknown, error: unknown): string => toolErrorText(error),
    inputGuardrails: [
      defineToolInputGuardrail<C>({
        name: "irontrellis_authority",
        async run(data) {
          const call = captureCall(options.guardrailCall(data), options.route);
          assertGuard(options.assertCurrent);
          const decision = await options.backend.decide(call);
          assertGuard(options.assertCurrent);
          return decision.verdict === "ALLOW"
            ? ToolGuardrailFunctionOutputFactory.allow()
            : ToolGuardrailFunctionOutputFactory.rejectContent(
                "IronTrellis authority check refused this call",
              );
        },
      }),
    ],
    async execute(
      input: I,
      context?: RunContext<C>,
      details?: Readonly<{ toolCall?: ToolInputGuardrailData<C>["toolCall"] }>,
    ): Promise<R> {
      try {
        const call = captureCall(
          options.executionCall(input, context, details),
          options.route,
        );
        return await run(options.backend, call, options.assertCurrent);
      } catch (error) {
        // Only the SDK passes the details of a tool call, and only the SDK writes a trace.
        throw details?.toolCall === undefined ? error : withoutTraceText(error);
      }
    },
  });
}
/** Actual LangGraph interrupt escapes unchanged; resumed nodes capture and authorize the call again. */
export async function langGraphInterrupt<R>(
  raw: Call,
  options: Readonly<{
    backend: ExecutionBackend<R>;
    route: Route;
    assertCurrent: Guard;
    observe: Observer;
  }>,
): Promise<R> {
  const route = capture(options.route);
  if (route.host !== "langgraph") throw TypeError("LangGraph route required");
  const call = captureCall(raw, route),
    callHash = approvalHash(call);
  assertGuard(options.assertCurrent);
  const answer = capture(
    interrupt({ type: "irontrellis_approval", callHash, call }),
  ) as { approved?: boolean; callHash?: string };
  assertGuard(options.assertCurrent);
  if (
    !answer ||
    typeof answer !== "object" ||
    answer.approved !== true ||
    answer.callHash !== callHash
  ) {
    await options.observe({
      kind: "HUMAN_REJECTED",
      call,
      callHash,
      externalOutcome: "NOT_PROVEN",
    });
    assertGuard(options.assertCurrent);
    throw new GovernanceBlocked("HUMAN_REJECTED");
  }
  return run(options.backend, call, options.assertCurrent);
}
/** Withholding preserves the already incurred effect; any error in here, a failed observation included, also withholds. */
export async function releaseResult<R>(
  raw: Call,
  result: R,
  options: Readonly<{
    route: Route;
    assertCurrent: Guard;
    release: () => boolean;
    observe: Observer;
  }>,
): Promise<R> {
  return afterEffect(async () => {
    const call = captureCall(raw, capture(options.route));
    assertGuard(options.assertCurrent);
    const released: unknown = options.release();
    if (types.isPromise(released))
      Promise.prototype.then.call(released, undefined, () => undefined);
    if (released === true) {
      assertGuard(options.assertCurrent);
      return result;
    }
    await options.observe({
      kind: "RESULT_WITHHELD",
      call,
      callHash: approvalHash(call),
      externalOutcome: "NOT_PROVEN",
    });
    assertGuard(options.assertCurrent);
    throw new ResultWithheld();
  });
}
