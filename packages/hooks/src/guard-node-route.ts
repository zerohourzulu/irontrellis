/** One installed Node tool call, after nodeClientEntry has selected the
 * route and started the budget. No sockets, launcher or host writes here.
 * Only a returned run-full-hook action passes the original input onward. */
import type { Readable } from "node:stream";
import { GuardClient, type ClientAction } from "./guard-client.ts";
import type { GuardBudget } from "./guard-clock.ts";
import { collectGuardInput, type Intake } from "./guard-input.ts";
import { workerInput, type WorkerInput } from "./guard-input-frame.ts";
import { guardRequestFromFront } from "./guard-request.ts";
import { GUARD_LAST_SEND_MS, GUARD_MIN_SEND_MS } from "./guard-wait.ts";

type Setup = Readonly<{
  source: Readable;
  cwd: string;
  env: Readonly<Record<string, string | undefined>>;
  clientVersion: string;
}>;
type LocalFailure = Extract<Intake, { refused: string }>["refused"];
export type NodeAction = Readonly<{ budget: GuardBudget }> & (
  Readonly<{ kind: "run-full-hook"; input: WorkerInput }> |
  Readonly<{ kind: "input-refused"; reason: LocalFailure }> |
  Exclude<ClientAction, { kind: "run-full-hook" }>
);
/** The supervisor must take ownership synchronously and without throwing.
 * It must handle its own errors, including when called by the wait timer.
 * Only the supervisor knows whether host output has already started. */
type Handoff = (action: NodeAction) => void;
export type NodeLink = Readonly<{
  begin: () => Buffer | undefined;
  receive: (data: Buffer) => void;
  stop: () => void;
}>;
export type NodeExchange = Readonly<{
  kind: "connect";
  arm: (handoff: Handoff) => NodeLink | undefined;
}>;

/** Arm exactly once, before connecting. Expiry during the first arm
 * hands off immediately and returns no link. Later arms are inert.
 * To select the local route without connecting, arm and call stop on
 * the returned link. No link means there is no transport work to do.
 *
 * Submit the line returned by begin in that same turn. Forward data
 * only after begin. Stop on a connection, write or read failure or early
 * close. The supervisor closes or transfers the connection at handoff.
 * No allowance is restarted. */
export async function prepareNodeTool(budget: GuardBudget, setup: Setup): Promise<NodeAction | NodeExchange> {
  const intake = await collectGuardInput(setup.source, budget);
  if ("refused" in intake) return { kind: "input-refused", reason: intake.refused, budget };
  const { input } = intake;
  function local(): NodeAction {
    const age = budget.elapsed();
    if (age < budget.limitMs) return { kind: "run-full-hook", budget, input: workerInput(input) };
    input.discard();
    return { kind: "input-refused", reason: Number.isFinite(age) ? "TIME_LIMIT" : "BUDGET_UNAVAILABLE", budget };
  }

  const stdin = input.requestInput;
  if (!stdin || !(budget.elapsed() <= GUARD_LAST_SEND_MS)) return local();
  const request = guardRequestFromFront({
    args: [budget.host, budget.event], stdin, env: setup.env, cwd: setup.cwd, clientVersion: setup.clientVersion,
  }, budget.origin);
  if (!request || !(budget.elapsed() <= GUARD_LAST_SEND_MS)) return local();

  const { id } = request;
  let encoded: Buffer | undefined = request.line;
  const client = new GuardClient(id, budget.host, budget.event);
  let armed = false;
  function arm(handoff: Handoff): NodeLink | undefined {
    if (armed) return;
    armed = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let started = false, settled = false;
    function settle(action: ClientAction | undefined): void {
      if (settled || !action) return;
      settled = true;
      encoded = undefined;
      clearTimeout(timer);
      if (action.kind === "run-full-hook") return handoff(local());
      input.discard();
      handoff({ ...action, budget });
    }
    function stop(): void {
      if (!settled) settle(client.abort());
    }
    // Keep one timer referenced through connection and the complete
    // response. Wakeups can be early. Only the original clock supplies
    // remaining time, including after request encoding or a slow connect.
    function wake(): void {
      if (settled) return;
      const left = client.remainingMs(budget.elapsed());
      // While connecting, wake at the send floor. Equality still permits
      // beginRequest. After begin, only the original reply deadline applies.
      if (started ? !(left > 0) : !(left >= GUARD_MIN_SEND_MS)) return stop();
      timer = setTimeout(wake, Math.max(1, Math.ceil(started ? left : left - GUARD_MIN_SEND_MS)));
    }
    wake();
    if (settled) return;
    return Object.freeze({
      begin(): Buffer | undefined {
        if (started || settled) return;
        if (!client.beginRequest(budget.elapsed())) { stop(); return; }
        started = true;
        const line = encoded;
        encoded = undefined; // ownership passes to the single write
        return line;
      },
      receive(data: Buffer): void {
        if (settled) return;
        // Nothing could have been sent. Keep the unsent disposition
        // instead of asking the reply parser to classify these bytes.
        if (!started) return stop();
        const next = client.receive(data, budget.elapsed());
        if (next === "ready") settle(client.finish(budget.elapsed));
        else if (next === "stop") stop();
      },
      stop,
    });
  }
  return Object.freeze({ kind: "connect", arm });
}
