/**
 * Part B H8, first response only. The caller arms one timer before connecting,
 * using the time LEFT from client start. Each elapsed reading includes startup,
 * connection and all earlier reads. Use one monotonic origin for every reading.
 * No per-chunk timer and no wait for EOF. Input before a send is a refusal.
 * No socket, host output, permission decision or effects in this module.
 */
import { exchange, readHandBack, type ReceivedHandBack } from "./guard-handback-wire.ts";
import { GUARD_WAIT_MS } from "./guard-limits.ts";
import { decodeVerdict, VERDICT_LINE_LIMIT, type DecodedVerdict } from "./guard-verdict.ts";

export { GUARD_WAIT_MS };
// MR-539 addendum 13. The floor applies through the first possible send
// only. A sent request has the rest of the original two seconds.
export const GUARD_MIN_SEND_MS = 250;
export const GUARD_LAST_SEND_MS = GUARD_WAIT_MS - GUARD_MIN_SEND_MS;
type Candidate =
  | Readonly<{ kind: "hand-back"; answer: ReceivedHandBack }>
  | Readonly<{ kind: "check-verdict"; candidate: DecodedVerdict }>;
export type GuardResult = Candidate | Readonly<{ kind: "unsent" }> | Readonly<{ kind: "refuse" }>;

/** The client consumes only this action. No label reaches the dispatch decision.
 * A hand-back must already have passed the full H8 framing, ID and time checks. */
export type GuardAction = Readonly<{ kind: "run-full-hook" | "refuse" }> |
  Readonly<{ kind: "check-verdict"; candidate: DecodedVerdict }>;

function action(result: GuardResult | undefined): GuardAction | undefined {
  if (result === undefined) return;
  if (result.kind === "unsent" || result.kind === "hand-back") return { kind: "run-full-hook" };
  if (result.kind === "check-verdict") return result;
  return { kind: "refuse" };
}

/** A new object for one exchange. Only unsent and hand-back route to the ordinary hook.
 * check-verdict still requires host form and recording intent validation before delivery.
 * An invalid verdict never goes back to the ordinary hook. */
export class GuardWait {
  readonly #id: string;
  #phase: "unsent" | "sent" | "ready" | "failed" | "finished" = "unsent";
  #elapsed = 0;
  #bytes: Buffer | undefined;
  #used = 0;
  #result: Candidate | undefined;

  constructor(id: string) {
    if (!exchange(id)) throw new TypeError("invalid guard exchange id");
    this.#id = id;
  }

  remainingMs(elapsedMs: number): number {
    // Neither a backwards reading nor a later good one can revive a spent budget.
    this.#elapsed = Number.isFinite(elapsedMs) && elapsedMs >= 0
      ? Math.max(this.#elapsed, elapsedMs) : GUARD_WAIT_MS;
    return Math.max(0, GUARD_WAIT_MS - this.#elapsed);
  }

  /** Immediately before the first write attempt. Even a write error may follow a partial send. */
  beginRequest(elapsedMs: number): boolean {
    if (this.#phase !== "unsent" || this.remainingMs(elapsedMs) < GUARD_MIN_SEND_MS) return false;
    this.#phase = "sent";
    return true;
  }

  #fail(): "stop" {
    this.#phase = "failed";
    this.#result = undefined;
    this.#bytes = undefined;
    return "stop";
  }

  /** Pass all observed data up to the handoff. A complete line is provisional
   * until finish. A second line or even one extra byte invalidates it. On ready,
   * call finish within this callback before routing a later close to abort. */
  receive(chunk: Buffer, elapsedMs: number): "more" | "ready" | "stop" {
    if (this.#phase === "finished" || this.#phase === "failed") return "stop";
    if (this.#phase === "unsent" || !Buffer.isBuffer(chunk) || this.remainingMs(elapsedMs) === 0) return this.#fail();
    if (!chunk.length) return this.#phase === "ready" ? "ready" : "more";
    if (this.#phase === "ready" || chunk.length > VERDICT_LINE_LIMIT - this.#used) return this.#fail();
    const lf = chunk.indexOf(10);
    if (lf !== -1 && lf !== chunk.length - 1) return this.#fail();
    // One fixed allocation even when the whole reply arrives one byte at a time.
    const bytes = this.#bytes ??= Buffer.alloc(VERDICT_LINE_LIMIT);
    bytes.set(chunk, this.#used);
    this.#used += chunk.length;
    if (lf === -1) return this.#used === VERDICT_LINE_LIMIT ? this.#fail() : "more";

    const line = bytes.subarray(0, this.#used);
    this.#bytes = undefined;
    const answer = readHandBack(line, this.#id);
    if (answer) this.#result = { kind: "hand-back", answer };
    else {
      const candidate = decodeVerdict(line, this.#id);
      if (!candidate) return this.#fail();
      this.#result = { kind: "check-verdict", candidate };
    }
    this.#phase = "ready";
    return "ready";
  }

  /** Read the elapsed time again AFTER decoding. On failure or timeout use abort.
   * All subsequent callbacks get no action, including a late close or timeout. */
  finish(elapsedMs: number): GuardResult | undefined {
    const phase = this.#phase;
    if (phase === "finished") return;
    this.#phase = "finished";
    const result = this.#result;
    this.#bytes = this.#result = undefined;
    if (phase === "unsent") return { kind: "unsent" };
    if (phase === "ready" && result && this.remainingMs(elapsedMs) > 0) return result;
    return { kind: "refuse" };
  }

  /** Client entry points. finish and abort expose the detail for protocol checks. */
  finishAction(elapsedMs: number): GuardAction | undefined { return action(this.finish(elapsedMs)); }
  abortAction(): GuardAction | undefined { return action(this.abort()); }

  abort(): GuardResult | undefined {
    return this.finish(GUARD_WAIT_MS);
  }
}
