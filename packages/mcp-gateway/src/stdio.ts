import { h2Await } from "./h2-trace.ts";
/**
 * Protected stdio transport for upstream MCP servers: an SDK `Transport` that
 * spawns the approved executable without a shell, with a default environment
 * (no tool-selected variables), discards its stderr (it may print secrets) and
 * validates every received frame as bounded strict JSON before the SDK parses
 * it. Frames: 64 KiB each, 128 KiB buffered, and at most 1,024 in any 60
 * seconds (a rate, not a per-process total: GATEWAY-RATE-01).
 *
 * Two bounds, both in one UpstreamFrameWindow per gateway per upstream id that a
 * reconnect does not reset:
 * - the send-admission quota: a request takes its reply's slot before it is
 *   written; with no slot free it is refused before anything reaches the
 *   upstream (UPSTREAM_RATE_LIMIT, BEFORE_DISPATCH), and its reply uses that
 *   slot. Any other frame takes a quota slot as it arrives.
 * - the raw arrival cap: every frame received from the upstream counts at its
 *   arrival time, reserved or not (a delayed reply counts when it comes). Over
 *   the cap in any window the connection closes (UPSTREAM_RATE_LIMIT,
 *   AFTER_DISPATCH: a request in flight may have reached the upstream).
 */
import { spawn, type ChildProcess } from "node:child_process";
import type { JSONRPCMessage, Transport } from "@modelcontextprotocol/client";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { check, GatewayError } from "./data.ts";
import { parseStrictJson } from "./strict-json.ts";

/** `protocol`: the upstream's protocol era. Absent or "legacy": the 2025 `initialize` handshake; "2026-07-28": that revision exactly, no fallback. */
export type UpstreamConfig = Readonly<{ id: string; command: string; args: readonly string[]; cwd?: string; protocol?: UpstreamProtocol }>;
export type UpstreamProtocol = "legacy" | "2026-07-28";
/**
 * The upstream frame rate (defaults 1,024 frames in any 60,000 ms); `now` is for tests. Not part of the approved
 * configuration. `window` shares one window across connections (the gateway passes one per upstream id).
 */
export type UpstreamFrameRate = Readonly<{ maxFrames?: number; windowMs?: number; now?: () => number; window?: UpstreamFrameWindow }>;

/**
 * GATEWAY-RATE-01: the send-admission quota (frames reserved for replies or arrived unsolicited) and the raw arrival cap
 * (every received frame at its arrival time), each at most `maxFrames` in any `windowMs`.
 */
export class UpstreamFrameWindow {
  readonly #times: number[] = [];
  readonly #arrivals: number[] = [];
  readonly #max: number;
  readonly #windowMs: number;
  readonly #now: () => number;
  constructor(rate: UpstreamFrameRate = {}) {
    this.#max = rate.maxFrames ?? 1024; this.#windowMs = rate.windowMs ?? 60_000; this.#now = rate.now ?? Date.now;
    check(Number.isSafeInteger(this.#max) && this.#max > 0 && Number.isSafeInteger(this.#windowMs) && this.#windowMs > 0);
  }
  /** Milliseconds until a slot is free; 0 when one is free now. */
  waitMs(): number {
    const t = this.#now();
    while (this.#times.length > 0 && this.#times[0]! <= t - this.#windowMs) this.#times.shift();
    return this.#times.length < this.#max ? 0 : Math.max(1, this.#times[this.#times.length - this.#max]! + this.#windowMs - t);
  }
  /** Takes a slot; false when none is free. */
  take(): boolean {
    if (this.waitMs() !== 0) return false;
    this.#times.push(this.#now());
    return true;
  }
  /** Counts one received frame at its arrival time (the raw arrival cap); false when the cap is reached. */
  arrive(): boolean {
    const t = this.#now();
    while (this.#arrivals.length > 0 && this.#arrivals[0]! <= t - this.#windowMs) this.#arrivals.shift();
    if (this.#arrivals.length >= this.#max) return false;
    this.#arrivals.push(t);
    return true;
  }
  /** Milliseconds until one more arrival is within the cap; 0 when it is now. */
  arrivalWaitMs(): number {
    const t = this.#now();
    while (this.#arrivals.length > 0 && this.#arrivals[0]! <= t - this.#windowMs) this.#arrivals.shift();
    return this.#arrivals.length < this.#max ? 0 : Math.max(1, this.#arrivals[this.#arrivals.length - this.#max]! + this.#windowMs - t);
  }
  /** Takes a slot for a reply not yet requested, or refuses before anything is written. */
  reserve(): void {
    const wait = this.waitMs();
    if (wait !== 0) throw rateLimited("BEFORE_DISPATCH", wait);
    this.#times.push(this.#now());
  }
}
/** The refusal for the upstream frame rate: `retryAfterSeconds` is how long until a slot is free (at least 1). */
export class UpstreamRateLimited extends GatewayError {
  readonly retryAfterSeconds: number;
  constructor(reason: "BEFORE_DISPATCH" | "AFTER_DISPATCH", waitMs: number) {
    const seconds = Math.max(1, Math.ceil(waitMs / 1000));
    super("UPSTREAM_RATE_LIMIT", false, `the upstream frame rate (GATEWAY-RATE-01) is used up; wait ${seconds} s`, reason);
    this.retryAfterSeconds = seconds;
  }
}
const rateLimited = (reason: "BEFORE_DISPATCH" | "AFTER_DISPATCH", waitMs: number): UpstreamRateLimited => new UpstreamRateLimited(reason, waitMs);
const isRequest = (m: unknown): m is { id: string | number; method: string } =>
  m !== null && typeof m === "object" && typeof (m as { method?: unknown }).method === "string" && (typeof (m as { id?: unknown }).id === "string" || typeof (m as { id?: unknown }).id === "number");
const isResponse = (m: unknown): m is { id: string | number } =>
  m !== null && typeof m === "object" && (m as { method?: unknown }).method === undefined && (typeof (m as { id?: unknown }).id === "string" || typeof (m as { id?: unknown }).id === "number");

export class ProtectedStdioTransport implements Transport {
  readonly #config: UpstreamConfig;
  #child: ChildProcess | undefined;
  #exited: Promise<void> | undefined;
  #pending = Buffer.alloc(0);
  readonly #window: UpstreamFrameWindow;
  /** Requests written whose reply slot is already taken: a reply with one of these ids takes no new slot. Bounded. */
  readonly #awaiting = new Set<string | number>();
  /** A slot taken ahead (reserveRequest) for the next request this transport writes. */
  #prepaid = false;
  /** The code that closed this transport, if it closed on a refused frame. */
  #failure: string | undefined;
  /** The last request refused before it was written (the SDK may wrap the error it rejects with). */
  #refused: UpstreamRateLimited | undefined;
  #closed = false;
  #frameTimer: NodeJS.Timeout | undefined;
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;

  constructor(config: UpstreamConfig, rate: UpstreamFrameRate = {}) {
    this.#config = config;
    this.#window = rate.window ?? new UpstreamFrameWindow(rate);
  }

  /** The code that closed this transport on a refused frame (UPSTREAM_RATE_LIMIT or UPSTREAM_INVALID_FRAME), if any. */
  get failure(): string | undefined { return this.#failure; }
  /** The refusal of the last request refused before it was written, once (then cleared). */
  takeRefusal(): UpstreamRateLimited | undefined { const r = this.#refused; this.#refused = undefined; return r; }
  /** The refusal for a governed call whose connection closed on the frame rate before the call was written. */
  limitRefusal(): UpstreamRateLimited { return rateLimited("BEFORE_DISPATCH", this.#window.waitMs()); }

  /**
   * Takes the reply slot for the next request now, before the caller records anything: with no slot free this refuses
   * (UPSTREAM_RATE_LIMIT, BEFORE_DISPATCH) while nothing is written. Idempotent until that request is written.
   */
  reserveRequest(): void {
    if (this.#prepaid) return;
    this.#window.reserve();
    this.#prepaid = true;
  }

  async start(): Promise<void> {
    check(this.#child === undefined && !this.#closed);
    const c = spawn(this.#config.command, [...this.#config.args], {
      ...(this.#config.cwd === undefined ? {} : { cwd: this.#config.cwd }), env: getDefaultEnvironment(), shell: false, stdio: ["pipe", "pipe", "ignore"],
    });
    this.#child = c;
    this.#exited = new Promise((resolve) => c.once("close", () => { clearTimeout(this.#frameTimer); this.#closed = true; this.onclose?.(); resolve(); }));
    const reject = (error: Error = new GatewayError("UPSTREAM_INVALID_FRAME")): void => {
      this.#failure ??= (error as GatewayError).code ?? "UPSTREAM_INVALID_FRAME"; this.onerror?.(error); void this.close();
    };
    c.stdin!.on("error", () => reject());
    c.stdout!.on("error", () => reject());
    c.stdout!.on("data", (chunk: Buffer) => {
      if (this.#closed) return;
      try {
        // Bound the raw receive buffer as well as each complete frame.
        check(this.#pending.length + chunk.length <= 131072);
        this.#pending = Buffer.concat([this.#pending, chunk]);
        let end: number;
        while ((end = this.#pending.indexOf(10)) !== -1) {
          const frame = this.#pending.subarray(0, end);
          this.#pending = this.#pending.subarray(end + 1);
          const message = parseStrictJson(frame, { maxBytes: 65536, maxDepth: 24, maxNodes: 8192 });
          // The raw arrival cap counts every received frame now, reserved or not.
          if (!this.#window.arrive()) { reject(rateLimited("AFTER_DISPATCH", this.#window.arrivalWaitMs())); return; }
          // The send quota: a reply to a written request uses the slot its request took; any other frame takes one now.
          if (!(isResponse(message) && this.#awaiting.delete(message.id)) && !this.#window.take()) { reject(rateLimited("AFTER_DISPATCH", this.#window.waitMs())); return; }
          this.onmessage?.(message as JSONRPCMessage);
        }
        check(this.#pending.length <= 65536);
        clearTimeout(this.#frameTimer);
        if (this.#pending.length) this.#frameTimer = setTimeout(reject, 5000);
      } catch {
        reject();
      }
    });
    c.stdout!.on("end", () => { if (this.#pending.length) reject(); });
    // Subscribe before an async test injection can yield: spawn may fire while
    // the injection is pending. The named wait must retain that event.
    const started = new Promise<void>((resolve, rejectSpawn) => { c.once("spawn", () => resolve()); c.once("error", rejectSpawn); });
    // An injected wait can also outlast a failed spawn. Observe rejection now;
    // awaiting the original promise below still returns the original error.
    void started.catch(() => {});
    await h2Await("stdio/await-001", () => started);
  }

  async send(message: JSONRPCMessage): Promise<void> {
    check(this.#child !== undefined && !this.#closed, "UPSTREAM_UNAVAILABLE");
    const bytes = Buffer.from(JSON.stringify(message) + "\n");
    check(bytes.length <= 65536, "UPSTREAM_REQUEST_LIMIT");
    if (isRequest(message)) {
      // The reply's slot is taken before the write (or was, by reserveRequest): refused here, nothing reaches the upstream.
      if (this.#prepaid) this.#prepaid = false;
      else try { this.#window.reserve(); } catch (error) { this.#refused = error as UpstreamRateLimited; throw error; }
      if (this.#awaiting.size >= 1024) this.#awaiting.delete(this.#awaiting.values().next().value!);
      this.#awaiting.add(message.id);
    }
    await h2Await("stdio/await-002", () => (new Promise<void>((resolve, reject) => this.#child!.stdin!.write(bytes, (error) => (error ? reject(error) : resolve())))));
  }

  async close(): Promise<void> {
    if (this.#child === undefined || this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#frameTimer);
    this.#child.stdin!.end();
    this.#child.kill("SIGTERM");
    const timer = setTimeout(() => this.#child?.kill("SIGKILL"), 1000);
    timer.unref();
    await h2Await("stdio/await-003", () => (this.#exited));
    clearTimeout(timer);
  }
}
