/**
 * Offline Part B, design notes 4. One instance per end of one exchange.
 * This layer neither validates a host verdict nor starts I/O. Callers bind
 * the exchange and canonical {verdictKind, reply} digest after checking form and intent.
 * Never take intent from an unverified writes bit. No result here permits
 * sending another answer, running the hook or retrying a lost receipt.
 */
import { RECORDING_ALLOWANCE_MS } from "../bin/guard-events.mjs";
import type { DeliveryVerdict } from "./front.ts";
import { exchange } from "./guard-handback-wire.ts";
import { refusalShape } from "./refusal-shape.ts";

// Must agree with front.deliveryVerdict. The exit reserve is independent of
// the recording allowance. Keep the offline receipt free of front imports.
const EXIT_RESERVE_MS = 250;

function binding(id: string, sha256: string, writes: boolean) {
  if (!exchange(id) || typeof sha256 !== "string" || sha256.length !== 64 ||
      !/^[a-f0-9]+$/.test(sha256) || typeof writes !== "boolean") throw new TypeError("invalid receipt binding");
  return {
    written: Buffer.from(JSON.stringify({ v: 2, kind: "written", id, sha256 }) + "\n"),
    done: Buffer.from(JSON.stringify({ v: 2, kind: "done", id }) + "\n"),
  };
}

// Only one possible byte string. Match in place without retaining input,
// accumulating a line or waiting for EOF. Extra data is never a second word.
class Match {
  readonly #expected: Buffer;
  #used = 0;
  constructor(expected: Buffer) { this.#expected = expected; }
  add(chunk: Buffer): "more" | "ready" | "stop" {
    if (!Buffer.isBuffer(chunk) || chunk.length === 0 || chunk.length > this.#expected.length - this.#used ||
        !chunk.equals(this.#expected.subarray(this.#used, this.#used + chunk.length))) return "stop";
    this.#used += chunk.length;
    return this.#used === this.#expected.length ? "ready" : "more";
  }
}

export class ClientReceipt {
  readonly #written: Buffer;
  readonly #done: Match;
  readonly #limit: number;
  #phase: "delivering" | "waiting" | "closed";
  #elapsed = 0;
  #until = 0;
  #recording: "unsent" | "possible" | "done" = "unsent";

  /** A written word acknowledges host delivery only. Even a full send
   * cannot tell this side whether the guard claimed the recording. */
  get recording() { return this.#recording; }

  /** Operator status only. Never append this to the delivered host reply. */
  operatorLine(): string | undefined {
    if (this.#recording === "possible")
      return refusalShape.effectSentence("possible", { where: "the history with irontrellis status" });
    return;
  }

  #release(): Buffer {
    this.#recording = "possible";
    return this.#written;
  }

  constructor(id: string, sha256: string, writes: boolean, hostLimitMs: number) {
    const words = binding(id, sha256, writes);
    if (!Number.isFinite(hostLimitMs) || hostLimitMs <= 0) throw new TypeError("invalid host limit");
    this.#limit = hostLimitMs;
    this.#written = words.written;
    this.#done = new Match(words.done);
    this.#phase = writes ? "delivering" : "closed";
  }

  /** Supply the front's L4 classification and the same completion reading.
   * Close on partial output. Only full system acceptance can reach this step.
   * Even if sending the returned word fails, never ask for it again. */
  delivered(result: DeliveryVerdict, twMs: number): Buffer | undefined {
    if (this.#phase !== "delivering") return;
    this.#phase = "closed";
    if (!Number.isFinite(twMs) || twMs < 0) return;
    if (result === "late-denial") {
      const timeout = (this.#limit * 5) / 4;
      if (twMs >= this.#limit && Number.isFinite(timeout) && timeout - twMs > EXIT_RESERVE_MS) return this.#release();
      return;
    }
    if (result !== "in-time" || twMs >= this.#limit) return;
    this.#elapsed = twMs;
    this.#until = Math.min(this.#limit, twMs + RECORDING_ALLOWANCE_MS);
    this.#phase = "waiting";
    return this.#release();
  }

  remainingMs(elapsedMs: number): number {
    if (this.#phase !== "waiting") return 0;
    if (Number.isFinite(elapsedMs) && elapsedMs >= 0) {
      this.#elapsed = Math.max(this.#elapsed, elapsedMs);
      if (this.#elapsed < this.#until) return this.#until - this.#elapsed;
    }
    this.close();
    return 0;
  }

  receive(chunk: Buffer, elapsedMs: number): "more" | "done" | "stop" {
    const state = this.remainingMs(elapsedMs) > 0 ? this.#done.add(chunk) : "stop";
    if (state === "more") return "more";
    if (state === "ready") this.#recording = "done";
    this.close();
    return state === "ready" ? "done" : "stop";
  }

  close(): void { this.#phase = "closed"; }
}

export class GuardReceipt {
  readonly #written: Match;
  readonly #done: Buffer;
  #phase: "waiting" | "ready" | "recording" | "closed";
  #notWritten: string | undefined;

  /** Local diagnosis only. Never infer this reason on the client from
   * a missing done. No line is sent or persisted by the receipt. */
  get notWrittenReason() { return this.#notWritten; }

  constructor(id: string, sha256: string, writes: boolean) {
    const words = binding(id, sha256, writes);
    this.#written = new Match(words.written);
    this.#done = words.done;
    this.#phase = writes ? "waiting" : "closed";
  }

  receive(chunk: Buffer): "more" | "ready" | "stop" {
    const state = this.#phase === "waiting" ? this.#written.add(chunk) : "stop";
    if (state === "ready") this.#phase = "ready";
    if (state === "stop") {
      if (this.#phase === "waiting" || this.#phase === "ready")
        this.#notWritten = "Not written. The receipt was malformed before the recording claim.";
      this.close();
    }
    return state;
  }

  /** Claim immediately after verifying all bytes observed with the receipt.
   * Extra bytes before claim invalidate the receipt. After claim, further
   * input cannot cancel or repeat the recording. Never wait for EOF. */
  claim(): boolean {
    if (this.#phase !== "ready") { this.close(); return false; }
    this.#phase = "recording";
    return true;
  }

  /** Only after the claimed work has finished. */
  recorded(): Buffer | undefined {
    if (this.#phase !== "recording") return;
    this.#phase = "closed";
    return this.#done;
  }

  /** Losing the channel cannot undo an accepted receipt or start a second recording. */
  close(): void {
    if (this.#phase === "recording") return;
    if (this.#phase === "ready" || this.#phase === "waiting")
      this.#notWritten ??= "Not written. The receipt closed before the recording claim.";
    this.#phase = "closed";
  }
}
