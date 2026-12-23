/**
 * MR-539 addendum 09. One tool budget from entry through delivery. The
 * ordinary launcher does not consume a word. Only the paired C entry
 * calls cGuardBudget, with its first hrtime reading before module loads.
 * No process launch, routing, input, admission or host output here.
 */
import { frontIsOn, frontLimitMs, isGuardEvent } from "../bin/guard-events.mjs";
import { frontOrigin, frontRefusal } from "./front.ts";

const ns = 1_000_000n;
const word = /^--client-clock=(0|[1-9][0-9]{0,19})\.([1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,4})$/;
type Pair = Readonly<{ mono: bigint; wall: number }>;
type Reading = Readonly<{ perfMs: number; wallMs: number; elapsedMs: number }>;
export type GuardBudget = Readonly<{
  host: string; event: string; limitMs: number;
  origin: ReturnType<typeof frontOrigin>;
  elapsedAtPairMs: number;
  read: () => Reading;
  elapsed: () => number;
}>;
type Failure = Readonly<{ refusal: ReturnType<typeof frontRefusal>; diagnostic: "time budget could not be established" }>;
type Result = Readonly<{ budget: GuardBudget }> | Failure;

function failed(): Failure {
  return { refusal: frontRefusal("HOOK_TIME_LIMIT"), diagnostic: "time budget could not be established" };
}

function checked(arg: string, first: bigint, limit: number): Pair | undefined {
  if (typeof arg !== "string" || arg.length > 64 || typeof first !== "bigint" || first < 0n) return;
  const fields = word.exec(arg);
  if (!fields) return;
  const mono = BigInt(fields[1]!), wall = Number(fields[2]), used = BigInt(fields[3]!);
  if (mono > 0xffffffffffffffffn || mono > first || !Number.isSafeInteger(wall) ||
      wall > 8.64e15 || used > BigInt(limit)) return;
  // Bound Node's own origin BEFORE the kernel lead. A rounded-up U > 0
  // means the last client observation was at least (U-1) ms + 1 ns later.
  const a = process.hrtime.bigint(), p = performance.now(), b = process.hrtime.bigint();
  if (a < first || b < a || !Number.isFinite(p) || p < 0) return;
  const earliestEnd = mono + (used === 0n ? 0n : (used - 1n) * ns + 1n);
  if (earliestEnd > b - BigInt(Math.floor(p)) * ns) return;
  return { mono, wall };
}

function open(args: readonly string[], c?: Readonly<{ first: bigint }>): Result {
  try {
    const [host, event] = args;
    if (args.length !== (c ? 3 : 2) || typeof host !== "string" || typeof event !== "string" ||
        !isGuardEvent([host, event]) || !frontIsOn([host, event])) return failed();
    const limitMs = frontLimitMs(host, event) ?? 0;
    if (limitMs <= 0) return failed();
    const prior = c && checked(args[2]!, c.first, limitMs);
    if (c && !prior) return failed();
    const own = frontOrigin();
    const monoStart = prior ? Math.min(own.monoStart, Number(prior.mono / ns)) : own.monoStart;
    const wallStart = prior ? Math.min(own.wallStart, prior.wall) : own.wallStart;
    const origin = Object.freeze({ ...own, monoStart, wallStart });
    const timeOrigin = performance.timeOrigin;
    if (![monoStart, wallStart, timeOrigin, own.perfAtPair, own.wallAtPair, own.leadMs].every(Number.isFinite) ||
        !(wallStart > 0) || own.leadMs < 0 || own.perfAtPair < 0) return failed();

    // Preserve the existing raw floor, including the original lead. Split
    // the monotonic reading before conversion to keep fractional milliseconds.
    let spent = false, unavailable = false, last = c?.first ?? 0n;
    function measure(perf: number, wall: number, tick: bigint): number {
      if (unavailable || tick < last || !Number.isFinite(perf) || perf < 0 || !Number.isSafeInteger(wall)) {
        unavailable = true;
        return Infinity;
      }
      last = tick;
      const raw = Math.max(perf, wall - timeOrigin) + own.leadMs;
      const mono = Number(tick / ns) - monoStart + Number(tick % ns) / 1_000_000;
      const age = Math.max(raw, mono, wall - wallStart);
      if (age >= limitMs) spent = true;
      return spent ? Math.max(age, limitMs) : age;
    }
    const elapsedAtPairMs = measure(own.perfAtPair, own.wallAtPair, process.hrtime.bigint());
    if (!Number.isFinite(elapsedAtPairMs)) return failed();
    function read(): Reading {
      try {
        const perfMs = performance.now(), wallMs = Date.now();
        return { perfMs, wallMs, elapsedMs: measure(perfMs, wallMs, process.hrtime.bigint()) };
      } catch {
        unavailable = true;
        return { perfMs: NaN, wallMs: NaN, elapsedMs: Infinity };
      }
    }
    return { budget: Object.freeze({ host, event, limitMs, origin, elapsedAtPairMs,
      read, elapsed: () => read().elapsedMs }) };
  } catch { return failed(); }
}

/** Capture once before any exchange. Keep this same object on hand-back. */
export const nodeGuardBudget = (args: readonly string[]): Result => open(args);
/** Dispatch before collecting input. Sessions, plugins and every other
 * non-client form retain the ordinary launcher and its original arguments. */
export function nodeClientEntry(args: readonly string[]): Result | Readonly<{ ordinary: readonly string[] }> {
  if (args.length !== 2 || !isGuardEvent(args) || !frontIsOn(args)) return { ordinary: args };
  return nodeGuardBudget(args);
}
/** For the private versioned launcher only. Requires the final word. */
export const cGuardBudget = (args: readonly string[], first: bigint): Result => open(args, { first });
