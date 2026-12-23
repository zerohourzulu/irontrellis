/**
 * MR-539 addendum 08. One client, one local tool route and exchange.
 * No transport, host writes or hook invocation. The caller consumes the
 * terminal action exactly once. Generic codec acceptance is not delivery.
 */
import { frontLimitMs, isGuardEvent } from "../bin/guard-events.mjs";
import { GuardWait } from "./guard-wait.ts";
import { ClientReceipt } from "./guard-receipt.ts";
import type { Reply } from "./protocols/types.ts";

type Reason = "NO_VALID_RESPONSE" | "NOT_A_DENIAL" | "MISSING_INTENT" | "EXPIRED";
export type ClientAction = Readonly<{ kind: "run-full-hook" }> |
  Readonly<{ kind: "refuse"; code: "HOOK_NO_ANSWER"; cause: "guard"; effect: "possible"; reason: Reason }> |
  Readonly<{ kind: "deliver-denial"; reply: Reply; receipt: ClientReceipt }>;

function refuse(reason: Reason): ClientAction {
  return { kind: "refuse", code: "HOOK_NO_ANSWER", cause: "guard", effect: "possible", reason };
}

// Addendum 12 H2. Match the emitted replyTool streams, including the
// final LF. Generic error replies do not establish a structured verdict.
const claudeDeny = "\nIronTrellis · DENY: ";
function denial(host: string, { stdout, stderr, exitCode }: Reply): boolean {
  if (host === "claude-code") {
    return exitCode === 2 && stdout === "" && stderr.startsWith(claudeDeny) &&
      stderr.endsWith("\n") && stderr.slice(claudeDeny.length, -1).trim() !== "";
  }
  if (exitCode !== 0 || stderr !== "" || !stdout) return false;
  let value;
  try { value = JSON.parse(stdout); } catch { return false; }
  if (host === "codex") {
    const reason = value?.hookSpecificOutput?.permissionDecisionReason;
    return typeof reason === "string" && stdout === JSON.stringify({ hookSpecificOutput: {
      hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason,
    } }) + "\n";
  }
  const message = value?.user_message;
  return host === "cursor" && typeof message === "string" &&
    stdout === JSON.stringify({ permission: "deny", user_message: message, agent_message: message }) + "\n";
}

function read(now: () => number): number {
  try { return now(); } catch { return NaN; }
}

export class GuardClient {
  readonly #host: string;
  readonly #limit: number;
  readonly #wait: GuardWait;

  constructor(id: string, host: string, event: string) {
    if (typeof host !== "string" || typeof event !== "string" || !isGuardEvent([host, event]))
      throw new TypeError("invalid guard tool route");
    const limit = frontLimitMs(host, event);
    if (!limit) throw new TypeError("missing front limit");
    this.#host = host;
    this.#limit = limit;
    this.#wait = new GuardWait(id);
  }

  remainingMs(elapsedMs: number): number { return this.#wait.remainingMs(elapsedMs); }
  beginRequest(elapsedMs: number): boolean { return this.#wait.beginRequest(elapsedMs); }
  receive(bytes: Buffer, elapsedMs: number) { return this.#wait.receive(bytes, elapsedMs); }

  /** Synchronous readings from the original clock. A completed request
   * cannot use a hand-back path after a malformed or uncertain verdict. */
  finish(now: () => number): ClientAction | undefined {
    const action = this.#wait.finishAction(read(now));
    if (!action) return;
    if (action.kind === "run-full-hook") return { kind: "run-full-hook" };
    if (action.kind !== "check-verdict") return refuse("NO_VALID_RESPONSE");
    const { id, verdictKind, sha256, reply, unverifiedWrites } = action.candidate;
    // Even byte-identical replyError output is ineligible on every host.
    if (verdictKind !== "replyTool" || !denial(this.#host, reply)) return refuse("NOT_A_DENIAL");
    if (unverifiedWrites !== true) return refuse("MISSING_INTENT");
    const receipt = new ClientReceipt(id, sha256, true, this.#limit);
    if (!this.#wait.remainingMs(read(now))) return refuse("EXPIRED");
    return { kind: "deliver-denial", reply: Object.freeze(reply), receipt };
  }

  abort(): ClientAction | undefined {
    const action = this.#wait.abortAction();
    if (!action) return;
    return action.kind === "run-full-hook" ? { kind: "run-full-hook" } : refuse("NO_VALID_RESPONSE");
  }
}
