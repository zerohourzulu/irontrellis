/** Addendum 09 item 2. Call once, on a fresh binary stream for an eligible
 * tool only. Collection ends before any send. H8 still decides whether the
 * input may be passed to the ordinary hook. No I/O to the guard here. */
import { HookError } from "./hook-error.ts";
import type { Readable } from "node:stream";
import type { GuardBudget } from "./guard-clock.ts";
import { MAX_REQUEST_BYTES } from "./guard-limits.ts";
import { GUARD_LAST_SEND_MS } from "./guard-wait.ts";

export type SavedInput = Readonly<{
  // This view shares the saved bytes. Pass it only to the read-only encoder.
  // Never mutate it. Recheck time before sending. Even a complete empty
  // input can only be handed back as MALFORMED_INPUT, never decided here.
  requestInput?: Buffer;
  prefixBytes: number;
  take: () => AsyncGenerator<Buffer>;
  discard: () => void;
}>;
type Failure = "UNREADABLE" | "TIME_LIMIT" | "BUDGET_UNAVAILABLE";
export type Intake = Readonly<{ input: SavedInput }> | Readonly<{ refused: Failure }>;

const piece = 65_536;
// A discarded source is terminal. Do not retain the collection closure
// while a late error is still possible, including on autoDestroy:false.
const afterDiscard = (): void => {};
export function collectGuardInput(source: Readable, budget: GuardBudget): Promise<Intake> {
  return new Promise(resolve => {
    if (source.readableObjectMode || source.readableEncoding || source.readableDidRead ||
        source.readableFlowing || source.errored || (source.destroyed && !source.readableEnded)) {
      resolve({ refused: "UNREADABLE" });
      return;
    }
    const prefix = Buffer.alloc(MAX_REQUEST_BYTES);
    let n = 0, collecting = true, failed = false, claimed = false, discarded = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    function elapsed(): number {
      try { return budget.elapsed(); } catch { return Infinity; }
    }
    function release(): void {
      clearTimeout(timer);
      source.off("readable", collect);
      source.off("end", end);
      source.off("close", close);
    }
    function discard(): void {
      if (discarded) return;
      discarded = true;
      source.on("error", afterDiscard);
      source.off("error", error);
      if (!source.readableEnded) source.destroy();
    }
    function refuse(refused: Failure): void {
      if (!collecting) return;
      collecting = false;
      release();
      discard();
      resolve({ refused });
    }
    function error(): void { failed = true; refuse("UNREADABLE"); }
    function close(): void { if (source.readableEnded) end(); else error(); }
    function end(): void { finish(true); }
    function finish(eof: boolean): void {
      if (!collecting) return;
      const age = elapsed();
      if (!Number.isFinite(age)) return refuse("BUDGET_UNAVAILABLE");
      if (age >= budget.limitMs) return refuse("TIME_LIMIT");
      collecting = false;
      release();
      // No second copy. The caller owns the sole reader from this point.
      // Its supervisor cancels the stream on expiry, refusal or output failure.
      const bytes = prefix.subarray(0, n);
      function check(): void {
        if (failed || discarded || source.errored || (source.destroyed && !source.readableEnded) ||
            !(elapsed() < budget.limitMs)) throw new HookError("input unavailable");
      }
      async function* replay(): AsyncGenerator<Buffer> {
        try {
          for (let i = 0; i < bytes.length; i += piece) {
            check();
            yield bytes.subarray(i, i + piece);
          }
          if (!eof) {
            // Pull the unread suffix only as the receiver requests it.
            for await (const chunk of source) {
              if (!Buffer.isBuffer(chunk)) throw new HookError("binary input required");
              for (let i = 0; i < chunk.length; i += piece) {
                check();
                yield chunk.subarray(i, i + piece);
              }
            }
          }
          check();
          if (!source.readableEnded) throw new HookError("input incomplete");
        } finally { discard(); }
      }
      function take(): AsyncGenerator<Buffer> {
        if (claimed || discarded) throw new HookError("input already claimed");
        claimed = true;
        return replay();
      }
      const ready = eof && n < MAX_REQUEST_BYTES && age <= GUARD_LAST_SEND_MS;
      resolve({ input: { prefixBytes: n, ...(ready ? { requestInput: bytes } : {}), take, discard } });
    }
    function collect(): void {
      try {
        while (collecting) {
          if (n === prefix.length || !(elapsed() <= GUARD_LAST_SEND_MS)) return finish(false);
          if (source.readableEnded) return end();
          const count = Math.min(source.readableLength, piece, prefix.length - n);
          if (!count) { source.read(0); return; }
          const part: unknown = source.read(count);
          if (part === null) return;
          if (!Buffer.isBuffer(part) || !part.length || part.length > count) return refuse("UNREADABLE");
          n += part.copy(prefix, n);
        }
      } catch { error(); }
    }
    // The timer uses the time remaining from the original start. No chunk
    // extends it. A timer may fire early, so check the clock on wake too.
    function wake(): void {
      if (!collecting) return;
      const left = GUARD_LAST_SEND_MS - elapsed();
      if (!(left >= 0)) return finish(false);
      timer = setTimeout(wake, Math.max(1, Math.ceil(left)));
    }
    source.pause();
    source.on("error", error);
    source.on("end", end);
    source.on("close", close);
    source.on("readable", collect);
    wake();
    collect();
  });
}
