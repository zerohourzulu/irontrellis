/**
 * SPEC-HEAP-SELF-RAISE-05: option B (the command raises its own V8 heap limit at start, by a restart in place, when the machine
 * or its container has the memory) and option A's shared parts (the heap need, the refusal's message and details, the gateway
 * server's start warning). This module imports only Node built-ins, the core's test seams and its own restart helpers, so an entry that imports it first still runs it first.
 *
 * The heap need (R37 to R40, R42): the smallest completing --max-old-space-size, bisected on Linux (run G0's sealed receipts),
 * plus the 192 MiB young generation, at three history sizes per measured route, joined by straight segments; below the first
 * point the first segment is extended; above the last point the last segment is extended and the margin is added once, on the
 * whole need. A route that was not measured takes the highest measured need at that size, plus the margin.
 */
import { closeSync, constants, existsSync, openSync, readSync, statSync } from "node:fs";
import { totalmem } from "node:os";
import { join, sep } from "node:path";
import { getHeapStatistics } from "node:v8";
import { HEAP_START, type HeapStartTraceRecord } from "#test-seams";
import { ownSeam } from "../seam-read.ts";
import {
  execPathExecutable, execveHidingWarning, isV8Option, nodeOptionsTokens, processExecve, startupHook, startupSnapshot,
  stopsOnContradictoryFlags, v8BoolStates,
} from "./start-reexec.ts";

// ---------------------------------------------------------------- constants (4.4)

/** The young generation V8 adds to --max-old-space-size in the heap limit it reports (history.ts:56 at H10; gate1 and the Mac). */
export const YOUNG_GENERATION_MIB = 192;
/** R42: the margin, one constant (provisional 15%; the Coordinator rules the final figure at G0's readout). */
export const HEAP_NEED_MARGIN = 0.15;
/** R18: the setting A prints and B uses is the need times this, rounded up to a multiple of SETTING_STEP_MIB. */
export const SETTING_HEADROOM = 1.25;
export const SETTING_STEP_MIB = 256;
/** R17, R25: the largest ratio of peak memory to heap limit over the sealed runs at a printed setting, rounded up to two
 * decimals (b-measure-01: witness add 6,397.2 / 6,080 = 1.052; owner rotate-key 5,672.4 / 5,312 = 1.068). */
export const PEAK_PER_LIMIT = 1.07;
/** R16: the raise is allowed when 4 x expected peak <= 3 x the smallest trusted memory figure. */
export const MEMORY_SHARE_NUMERATOR = 3;
export const MEMORY_SHARE_DENOMINATOR = 4;
/** R15: the private marker; its value is "1:" + pid + ":" + N and nothing else. */
export const HEAP_RAISE_MARKER = "IRONTRELLIS_HEAP_RAISE";

/** One measured point: the history's size in bytes, and the smallest completing --max-old-space-size there (a setting that
 * completed in the bisection, never a guess between two tries). The need is that setting plus the young generation. */
export type HeapNeedPoint = Readonly<{ historyBytes: number; oldSpaceMiB: number; receipt: string }>;
const point = (historyBytes: number, oldSpaceMiB: number, receipt: string): HeapNeedPoint => Object.freeze({ historyBytes, oldSpaceMiB, receipt });
/**
 * R37: the five measured routes, three points each, from run G0's sealed receipts (gate1, Linux, Node 24.19.0, at H10). The
 * route names are the CLI's command names and "irontrellis-mcp-ops revoke". Where a route was measured in more than one form
 * (with and without a bound witness; plain and --reset-policy) the highest figure is the point; where the Mac's 22 Nov figure
 * was higher for the same route and size, that figure is the point. test/heap-need-points.test.mjs checks every figure here
 * against test/fixtures/heap-need-receipts.json, the record of the sealed receipts.
 */
export const MEASURED_HEAP_POINTS: Readonly<Record<string, readonly HeapNeedPoint[]>> = Object.freeze({
  "owner rotate-key": Object.freeze([
    point(10_486_718, 112, "b-refit-02 R10-rotate (gate1 112; the Mac's 22 Nov 95 is lower, the higher is kept)"),
    point(104_860_990, 832, "b-refit-01 R100-rotate"),
    point(584_063_101, 4480, "b-refit-01 R557-rotate; R557-plain-confirm 4480"),
  ]),
  "witness add": Object.freeze([
    point(10_486_718, 112, "b-refit-02 R10-witness-add (gate1 112; the Mac's 22 Nov 111 is lower, the higher is kept)"),
    point(104_860_990, 832, "b-refit-01 R100-witness-add"),
    point(584_063_101, 4480, "b-refit-01 R557-witness-add"),
  ]),
  "owner recover": Object.freeze([
    point(10_488_698, 96, "b-refit-02 R10-recover"),
    point(104_862_973, 720, "b-refit-01 R100-recover"),
    point(584_065_087, 3840, "b-refit-04 R557-recover-low"),
  ]),
  "revoke": Object.freeze([
    point(10_486_718, 112, "b-refit-02 R10-revoke"),
    point(104_860_990, 832, "b-refit-02 R100-revoke"),
    point(584_063_101, 4480, "b-refit-02 R557-revoke"),
  ]),
  "irontrellis-mcp-ops revoke": Object.freeze([
    point(10_486_718, 128, "b-refit-02 R10-ops-revoke"),
    point(104_860_990, 832, "b-refit-02 R100-ops-revoke"),
    point(584_063_101, 4480, "b-refit-02 R557-ops-revoke"),
  ]),
});
/** R21: the gateway server's start, two points (run G4), used for its start warning only, never for a refusal or a raise and
 * never as one of the measured routes (b-refit-03, sealed; with fewer than two points the warning would use an unmeasured route's need). */
export const GATEWAY_START_HEAP_POINTS: readonly HeapNeedPoint[] = Object.freeze([
  point(104_860_990, 416, "b-refit-03 G4-100"),
  point(584_063_101, 2176, "b-refit-03 G4-557"),
]);

// ---------------------------------------------------------------- the need (R37 to R40)

const MiB = 2 ** 20;
const sizeMiB = (bytes: number): number => bytes / MiB;
const needOf = (p: HeapNeedPoint): number => p.oldSpaceMiB + YOUNG_GENERATION_MIB;
/** The straight-segment value of a route's points at this size (first segment extended below, last above), unrounded. */
function segmentValue(points: readonly HeapNeedPoint[], mib: number): Readonly<{ value: number; ratePerMiB: number; lower: number; upper: number }> {
  const n = points.length;
  let i = 0;
  while (i < n - 2 && mib > sizeMiB(points[i + 1]!.historyBytes)) i += 1;
  const a = points[i]!, b = points[i + 1]!;
  const xa = sizeMiB(a.historyBytes), xb = sizeMiB(b.historyBytes), ya = needOf(a), yb = needOf(b);
  const ratePerMiB = (yb - ya) / (xb - xa);
  const value = mib === xb ? yb : mib === xa ? ya : ya + ratePerMiB * (mib - xa);
  return { value, ratePerMiB, lower: i, upper: i + 1 };
}
const largestMiB = (points: readonly HeapNeedPoint[]): number => sizeMiB(points[points.length - 1]!.historyBytes);
const measuredRoute = (command: string | undefined): readonly HeapNeedPoint[] | undefined =>
  command !== undefined && Object.hasOwn(MEASURED_HEAP_POINTS, command) ? MEASURED_HEAP_POINTS[command] : undefined;
/** The need of one measured route at this size, unrounded: the segment value, times (1 + margin) above its largest point. */
const routeNeed = (points: readonly HeapNeedPoint[], mib: number): number => {
  const v = segmentValue(points, mib).value;
  return mib > largestMiB(points) ? v * (1 + HEAP_NEED_MARGIN) : v;
};
/** The heap limit, in whole MiB, below which `command` is refused on a history of `historyBytes` (the signature of history.ts:64
 * at H10). A measured route uses its own points; anything else (undefined included) the highest measured route plus the margin. */
export function ownerWriteHeapNeedMiB(historyBytes: number, command: string | undefined): number {
  const mib = sizeMiB(historyBytes);
  const own = measuredRoute(command);
  if (own !== undefined) return Math.ceil(routeNeed(own, mib));
  const highest = Math.max(...Object.values(MEASURED_HEAP_POINTS).map((points) => segmentValue(points, mib).value));
  return Math.ceil(highest * (1 + HEAP_NEED_MARGIN));
}
/** The gateway server's predicted start need: its own two points (run G4), else an unmeasured route's need. */
export function gatewayStartHeapNeedMiB(historyBytes: number): number {
  if (GATEWAY_START_HEAP_POINTS.length < 2) return ownerWriteHeapNeedMiB(historyBytes, undefined);
  return Math.ceil(routeNeed(GATEWAY_START_HEAP_POINTS, sizeMiB(historyBytes)));
}
/** R18 (history.ts:89 at H10): the setting A prints and B raises to. */
export const suggestedOldSpaceMiB = (needMiB: number): number => Math.ceil((needMiB * SETTING_HEADROOM) / SETTING_STEP_MIB) * SETTING_STEP_MIB;
/** R17: the expected peak memory, in MiB, of a process run with --max-old-space-size=oldSpaceMiB. */
export const expectedPeakMemoryMiB = (oldSpaceMiB: number): number => Math.ceil(PEAK_PER_LIMIT * (oldSpaceMiB + YOUNG_GENERATION_MIB));

/** What the rule clause of 4.7 prints, and the details' heapRule. */
export type HeapNeedRule = Readonly<{ measured: boolean; above: boolean; points: readonly Readonly<{ historyMiB: number; needMiB: number }>[]; ratePerMiB: number | null; marginPercent: number }>;
const wholeMiB = (bytes: number): number => Math.round(sizeMiB(bytes));
const ceilTenth = (x: number): number => Math.ceil(x * 10) / 10;
export function heapNeedRule(historyBytes: number, command: string | undefined, points: readonly HeapNeedPoint[] | undefined = measuredRoute(command)): HeapNeedRule {
  const mib = sizeMiB(historyBytes), marginPercent = Math.round(HEAP_NEED_MARGIN * 100);
  if (points !== undefined) {
    const s = segmentValue(points, mib), above = mib > largestMiB(points);
    const shown = above ? [points[points.length - 1]!] : [points[s.lower]!, points[s.upper]!];
    return Object.freeze({ measured: true, above, points: Object.freeze(shown.map((p) => Object.freeze({ historyMiB: wholeMiB(p.historyBytes), needMiB: needOf(p) }))), ratePerMiB: above ? ceilTenth(s.ratePerMiB) : null, marginPercent });
  }
  // Unmeasured: the highest measured route at each measured size (the same index across routes).
  const routes = Object.values(MEASURED_HEAP_POINTS);
  const top = routes.reduce((best, r) => (segmentValue(r, mib).value > segmentValue(best, mib).value ? r : best), routes[0]!);
  const s = segmentValue(top, mib), above = mib > largestMiB(top);
  const highestAt = (index: number) => Object.freeze({ historyMiB: wholeMiB(top[index]!.historyBytes), needMiB: Math.max(...routes.map((r) => needOf(r[index]!))) });
  const shown = above ? [highestAt(top.length - 1)] : [highestAt(s.lower), highestAt(s.upper)];
  return Object.freeze({ measured: false, above, points: Object.freeze(shown), ratePerMiB: above ? ceilTenth(s.ratePerMiB) : null, marginPercent });
}
const ruleClause = (rule: HeapNeedRule, measuredFor = "this command"): string => {
  const [a, b] = rule.points;
  if (rule.measured) {
    return rule.above
      ? ` (measured for ${measuredFor}: ${a!.needMiB} MiB at ${a!.historyMiB} MiB of history; beyond that, about ${rule.ratePerMiB} MiB for each further MiB, with ${rule.marginPercent}% added because no larger history was measured)`
      : ` (measured for ${measuredFor}: ${a!.needMiB} MiB at ${a!.historyMiB} MiB of history and ${b!.needMiB} MiB at ${b!.historyMiB} MiB)`;
  }
  return rule.above
    ? ` (this command was not measured itself: the highest measured write needs ${a!.needMiB} MiB at ${a!.historyMiB} MiB of history and about ${rule.ratePerMiB} MiB for each further MiB, and ${rule.marginPercent}% is added)`
    : ` (this command was not measured itself: the highest measured write needs ${a!.needMiB} MiB at ${a!.historyMiB} MiB of history and ${b!.needMiB} MiB at ${b!.historyMiB} MiB, and ${rule.marginPercent}% is added)`;
};

// ---------------------------------------------------------------- heap limit and operator settings (R10, 4.8)

/** R10 (Q7, the sealed Node 24.19.0 scan): exactly the options that fix the old-space limit directly or by implication. */
export const OPERATOR_HEAP_OPTIONS = Object.freeze(["max-old-space-size", "max-old-space-size-percentage", "max-heap-size"] as const);
/** R10, as the Coordinator ruled on editions 03 and 04 (the same scan): the options that change only the young generation. R17's (N + 192) estimate assumes the
 * default young generation, so any of these stops B and A decides on the real limit. Eight are V8 booleans (on when the last of
 * the flag and its negations given turns it on); two take a value (any value counts). */
export const YOUNG_GENERATION_BOOLEAN_OPTIONS = Object.freeze(["lite-mode", "optimize-for-size", "stress-compaction", "predictable-gc-schedule", "minor-ms",
  "cppgc-young-generation", "stress-scavenger-conservative-object-pinning", "stress-scavenger-conservative-object-pinning-random"] as const);
export const YOUNG_GENERATION_VALUED_OPTIONS = Object.freeze(["max-semi-space-size", "scavenger-max-new-space-capacity-mb"] as const);
/** The first operator heap option among these tokens, by its name only (never its value): an old-space option (R10's first
 * set), else a young-generation option that is in effect. */
const operatorHeapOption = (tokens: readonly string[]): string | undefined => {
  for (const t of tokens) for (const name of OPERATOR_HEAP_OPTIONS) if (isV8Option(t, name)) return "--" + name;
  for (const t of tokens) for (const name of YOUNG_GENERATION_VALUED_OPTIONS) if (isV8Option(t, name)) return "--" + name;
  const on = v8BoolStates(tokens, YOUNG_GENERATION_BOOLEAN_OPTIONS);
  for (const name of YOUNG_GENERATION_BOOLEAN_OPTIONS) if (on.get(name) === true) return "--" + name;
  return undefined;
};
/**
 * MR-513: on Node before 24, --lite-mode turns WebAssembly off, and Node's network client (undici) needs it, so a command could
 * finish its write and then exit 1, telling a caller it failed (a retry could repeat a grant or a revoke). Every entry point the
 * heap step serves, and the gateway server, refuses it at start, before the history is read or anything is written: the cli, the
 * hook, the gateway's ops command and the gateway server. True when this process runs with --lite-mode in effect (the command line or NODE_OPTIONS) on Node < 24.
 */
export const LITE_MODE_REFUSAL_CODE = "NODE_LITE_MODE_UNSUPPORTED";
/** The hook's entry has the same check (scripts/hook-host-writer.mjs): one floor for every command, the packages' own "engines". */
export const NODE_FLOOR = "22.18.0";
/** What a command says on a Node below the floor, or undefined. The start modules call it first: core itself does not load there. */
export function nodeTooOld(version: string = process.versions.node): string | undefined {
  const [major = 0, minor = 0] = version.split(".").map(Number);
  return major < 22 || (major === 22 && minor < 18) ? `IronTrellis requires Node ${NODE_FLOOR} or later. This is Node ${version}.` : undefined;
}
export const LITE_MODE_SENTENCE = "Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off.";
export const LITE_MODE_NEXT_STEP = "Remove --lite-mode or use Node 24.";
export const LITE_MODE_REFUSAL = LITE_MODE_SENTENCE + " " + LITE_MODE_NEXT_STEP;
export function liteModeUnsupported(): boolean {
  if (!(Number(process.versions.node.split(".")[0]) < 24)) return false;
  return v8BoolStates([...nodeOptionsTokens(process.env.NODE_OPTIONS ?? ""), ...process.execArgv], ["lite-mode"]).get("lite-mode") === true;
}
/** Whether a heap option is in effect without reading any file: execArgv and NODE_OPTIONS as this process sees it. */
const heapOptionInEffect = (): boolean =>
  operatorHeapOption([...process.execArgv, ...nodeOptionsTokens(process.env.NODE_OPTIONS ?? "")]) !== undefined;
/** V8's heap_size_limit floored to whole MiB; the seam's default stands in only when no heap option is in effect (4.8). */
export function heapLimitMiB(): number {
  const seamed = ownSeam(HEAP_START, "defaultHeapLimitMiB");
  if (seamed !== undefined && !heapOptionInEffect()) return seamed;
  return Math.floor(getHeapStatistics().heap_size_limit / MiB);
}

// ---------------------------------------------------------------- trusted memory: the machine, Node's figure and every control group

const isKnownBytes = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
/** At most maxBytes of a regular file, or undefined (missing, unreadable, not a file, over the bound). Never throws. The trace
 * records the path read (never its content), so a test can see that no read leaves the control-group trees (T27). */
function readSmall(path: string, maxBytes: number): string | undefined {
  trace({ kind: "cgroup-read", file: path });
  let fd: number | undefined;
  try {
    const st = statSync(path);
    if (!st.isFile() && !path.startsWith("/proc/")) return undefined;
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)); // never waits: a FIFO put in a control-group path is not read
    const buf = Buffer.alloc(maxBytes + 1);
    let length = 0;
    for (;;) { const n = readSync(fd, buf, length, buf.length - length, null); if (n === 0) break; length += n; if (length > maxBytes) return undefined; }
    return buf.toString("utf8", 0, length);
  } catch { return undefined; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } }
}
/** The deepest control-group path the reader walks. A deeper path is not cut short silently: the reader reports it incomplete. */
export const CONTROL_GROUP_MAX_DEPTH = 64;
/**
 * R41: the smallest control-group memory limit up the whole parent chain, version 2 and version 1, or undefined when there is
 * none; "incomplete" when the process's group path is deeper than CONTROL_GROUP_MAX_DEPTH, so a parent the walk did not reach
 * could hold a tighter limit (Astra-Sec 20261125T215820Z finding 1). The root is still read, and a path with ".." is still
 * read at the root only.
 */
export function controlGroupLimitBytes(): Readonly<{ bytes: number; file: string }> | "incomplete" | undefined {
  const root = ownSeam(HEAP_START, "cgroupRoot");
  if (root === undefined && process.platform !== "linux") return undefined;
  const base = root ?? sep;
  const at = (...parts: string[]): string => join(base, ...parts);
  const self = readSmall(at("proc", "self", "cgroup"), 64 * 1024);
  if (self === undefined) return undefined;
  let v2: string | undefined, v1: string | undefined;
  for (const line of self.split("\n")) {
    const first = line.indexOf(":"), second = line.indexOf(":", first + 1);
    if (first < 0 || second < 0) continue;
    const controllers = line.slice(first + 1, second), path = line.slice(second + 1);
    if (line.startsWith("0::")) v2 ??= path;
    else if (controllers.split(",").includes("memory")) v1 ??= path;
  }
  const trees: [string, string, string][] = [];
  if (v2 !== undefined) {
    const tree = existsSync(at("sys", "fs", "cgroup", "cgroup.controllers")) ? at("sys", "fs", "cgroup") : existsSync(at("sys", "fs", "cgroup", "unified", "cgroup.controllers")) ? at("sys", "fs", "cgroup", "unified") : undefined;
    if (tree !== undefined) trees.push([tree, v2, "memory.max"]);
  }
  if (v1 !== undefined && existsSync(at("sys", "fs", "cgroup", "memory"))) trees.push([at("sys", "fs", "cgroup", "memory"), v1, "memory.limit_in_bytes"]);
  let best: { bytes: number; file: string } | undefined, incomplete = false;
  for (const [tree, groupPath, name] of trees) {
    const parts = groupPath.split("/").filter((p) => p !== "");
    const levels = parts.includes("..") ? [] : parts;
    if (levels.length > CONTROL_GROUP_MAX_DEPTH) incomplete = true;
    for (let depth = Math.min(levels.length, CONTROL_GROUP_MAX_DEPTH); depth >= 0; depth -= 1) {
      const file = join(tree, ...levels.slice(0, depth), name);
      const text = readSmall(file, 64)?.trim();
      if (text === undefined || !/^\d+$/.test(text)) continue;
      const bytes = Number(text);
      if (isKnownBytes(bytes) && (best === undefined || bytes < best.bytes)) best = { bytes, file };
    }
  }
  if (incomplete) return "incomplete";
  return best === undefined ? undefined : Object.freeze(best);
}
/** R16: the smallest trusted memory figure in MiB and its source, or undefined when the machine's total is unknown or the
 * control-group walk was incomplete (no raise then: A decides). */
export function trustedMemory(): Readonly<{ mib: number; source: "machine" | "limit" }> | undefined {
  const total = ownSeam(HEAP_START, "totalMemoryBytes") ?? totalmem();
  if (!isKnownBytes(total)) return undefined;
  let mib = Math.floor(total / MiB), source: "machine" | "limit" = "machine";
  const seamed = ownSeam(HEAP_START, "constrainedMemoryBytes");
  const constrained = seamed !== undefined ? seamed : typeof (process as { constrainedMemory?: () => number }).constrainedMemory === "function" ? (process as { constrainedMemory: () => number }).constrainedMemory() : 0;
  if (isKnownBytes(constrained) && Math.floor(constrained / MiB) < mib) { mib = Math.floor(constrained / MiB); source = "limit"; }
  const group = controlGroupLimitBytes();
  if (group === "incomplete") return undefined;
  if (group !== undefined && Math.floor(group.bytes / MiB) < mib) { mib = Math.floor(group.bytes / MiB); source = "limit"; }
  return Object.freeze({ mib, source });
}

// ---------------------------------------------------------------- the step (R1 to R18, 4.5)

export type HeapStartReason = "marker" | "preload" | "start unverifiable" | "operator setting" | "contradictory flags" | "cannot restart in place" | "memory unknown" | "not enough memory";
export type HeapStartOutcome =
  | Readonly<{ outcome: "not run" }>
  | Readonly<{ outcome: "no raise needed" }>
  | Readonly<{ outcome: "raised"; oldSpaceMiB: number }>
  | Readonly<{ outcome: "not raised"; reason: HeapStartReason; flagName?: string; trustedMemoryMiB?: number; memorySource?: "machine" | "limit"; expectedPeakMiB?: number }>;
let decided: HeapStartOutcome = Object.freeze({ outcome: "not run" });
/** What the step decided in this process (4.6). */
export const heapStartOutcome = (): HeapStartOutcome => decided;
const trace = (record: HeapStartTraceRecord): void => { try { ownSeam(HEAP_START, "trace")?.({ pid: process.pid, ...record }); } catch { /* tracing never changes the outcome */ } };
const settle = (outcome: HeapStartOutcome, extra: Record<string, unknown> = {}): void => {
  decided = Object.freeze(outcome);
  trace({ kind: "decision", ...outcome, ...extra, execArgv: [...process.execArgv] });
};
/** The plan of an entry: which history a write would open, and the route name its need is read for. */
export type HeapRaisePlan = Readonly<{ historyPath: string; command: string }>;
/**
 * The start-up step (4.5). argv is process.argv; plan returns the write's history and route, or undefined. Returns only when no
 * restart happens; never throws (an exception from plan, or anything unexpected, means no restart, and A decides).
 */
export function raiseHeapAtStart(argv: readonly string[], plan: () => HeapRaisePlan | undefined): void {
  try {
    // S0: the marker, read first and removed from the environment before any command code can see it.
    const marker = process.env[HEAP_RAISE_MARKER];
    if (marker !== undefined) {
      delete process.env[HEAP_RAISE_MARKER];
      const m = /^1:(\d+):(\d+)$/.exec(marker);
      const own = m !== null && Number(m[1]) === process.pid && process.execArgv.includes("--max-old-space-size=" + m[2]);
      if (own) { settle({ outcome: "raised", oldSpaceMiB: Number(m![2]) }, { marker: true, reasonDetail: "own marker" }); return; }
      settle({ outcome: "not raised", reason: "marker" }, { marker: true });
      return;
    }
    // S1, S2: the plan (one argument parse) and one stat of the history.
    let planned: HeapRaisePlan | undefined;
    try { planned = plan(); } catch { planned = undefined; }
    if (planned === undefined) { settle({ outcome: "no raise needed" }, { why: "no plan", parses: 1, stats: 0 }); return; }
    let bytes: number;
    try { const st = statSync(planned.historyPath); if (!st.isFile()) { settle({ outcome: "no raise needed" }, { why: "not a regular file", parses: 1, stats: 1 }); return; } bytes = st.size; }
    catch { settle({ outcome: "no raise needed" }, { why: "stat failed", parses: 1, stats: 1 }); return; }
    // S3: the cheap path.
    const need = ownerWriteHeapNeedMiB(bytes, planned.command), limit = heapLimitMiB();
    if (limit >= need) { settle({ outcome: "no raise needed" }, { need, limit, command: planned.command, parses: 1, stats: 1 }); return; }
    const figures = { need, limit, command: planned.command };
    const startup = startupSnapshot();
    // S4 to S7.
    if (startupHook(startup) !== undefined) { settle({ outcome: "not raised", reason: "preload" }, figures); return; }
    const flagName = operatorHeapOption([...startup.execArgv, ...nodeOptionsTokens(startup.nodeOptions), ...nodeOptionsTokens(startup.execNodeOptions ?? "")]);
    if (flagName !== undefined) { settle({ outcome: "not raised", reason: "operator setting", flagName }, figures); return; }
    if (stopsOnContradictoryFlags(startup)) { settle({ outcome: "not raised", reason: "contradictory flags" }, figures); return; }
    const execve = processExecve();
    if (execve === undefined || !execPathExecutable()) { settle({ outcome: "not raised", reason: "cannot restart in place" }, figures); return; }
    // S7b (Astra-Sec finding 3; the Coordinator's ruling AS-3, option b): where NODE_OPTIONS as this image started cannot be read
    // (outside Linux, or /proc/self/environ unreadable), a NODE_OPTIONS --import may have run and removed itself from the current
    // value; a restart would leave it out. So B does not raise there; A decides and prints the setting.
    if (startup.execNodeOptions === undefined && ownSeam(HEAP_START, "startOptionsVerified") !== true) { settle({ outcome: "not raised", reason: "start unverifiable" }, figures); return; }
    // S8: the memory test.
    const n = suggestedOldSpaceMiB(need), expectedPeakMiB = expectedPeakMemoryMiB(n);
    const trusted = trustedMemory();
    if (trusted === undefined) { settle({ outcome: "not raised", reason: "memory unknown", expectedPeakMiB }, { ...figures, n }); return; }
    if (MEMORY_SHARE_DENOMINATOR * expectedPeakMiB > MEMORY_SHARE_NUMERATOR * trusted.mib) {
      settle({ outcome: "not raised", reason: "not enough memory", trustedMemoryMiB: trusted.mib, memorySource: trusted.source, expectedPeakMiB }, { ...figures, n });
      return;
    }
    // S9: the restart in place, with the one flag after the existing node options and the marker as the only new variable.
    const args = [process.execPath, ...process.execArgv, "--max-old-space-size=" + n, ...argv.slice(1)];
    const env = { ...process.env, [HEAP_RAISE_MARKER]: "1:" + process.pid + ":" + n };
    trace({ kind: "restart", command: planned.command, n, need, limit, expectedPeakMiB, trustedMemoryMiB: trusted.mib, memorySource: trusted.source, execArgv: [...process.execArgv] });
    execveHidingWarning(execve, process.execPath, args, env);
    settle({ outcome: "not raised", reason: "cannot restart in place" }, { ...figures, n, why: "execve threw" });
  } catch {
    decided = Object.freeze({ outcome: "not run" });
  }
}

// ---------------------------------------------------------------- A: the refusal (R27 to R29, 4.7)

const WHY_NOT_RAISED: Readonly<Record<HeapStartReason, (o: Extract<HeapStartOutcome, { outcome: "not raised" }>) => string>> = Object.freeze({
  "not enough memory": (o) => o.memorySource === "limit"
    ? ` IronTrellis did not raise the limit itself: the write could use about ${o.expectedPeakMiB} MiB of memory and this process is limited to ${o.trustedMemoryMiB} MiB by its container or control group; it raises the limit only when the write fits in three quarters of the memory.`
    : ` IronTrellis did not raise the limit itself: the write could use about ${o.expectedPeakMiB} MiB of memory and this machine has ${o.trustedMemoryMiB} MiB; it raises the limit only when the write fits in three quarters of the memory.`,
  "memory unknown": () => " IronTrellis did not raise the limit itself: it could not establish how much memory it may use.",
  "operator setting": (o) => ` IronTrellis did not raise the limit itself: the heap limit was set with ${o.flagName} (in NODE_OPTIONS or on the node command line), and your setting is kept.`,
  "preload": () => " IronTrellis did not raise the limit itself: Node was started with a preload, a loader or a startup configuration file, and a restart would run it twice.",
  "start unverifiable": () => " IronTrellis did not raise the limit itself: on this system it cannot read the options Node was started with, so it cannot rule out a preload that a restart would leave out.",
  "contradictory flags": () => " IronTrellis did not raise the limit itself: Node was started with an option that stops on contradictory flags, so IronTrellis adds no option of its own.",
  "cannot restart in place": () => " IronTrellis did not raise the limit itself: this Node or this platform cannot restart a command in place.",
  "marker": () => ` IronTrellis did not raise the limit itself: the variable ${HEAP_RAISE_MARKER} was already set in the environment; remove it.`,
});
const whySentence = (limit: number): string => {
  const o = decided;
  if (o.outcome === "raised") return ` IronTrellis already restarted this command with --max-old-space-size=${o.oldSpaceMiB}, and this Node still allows only ${limit} MiB.`;
  if (o.outcome === "not raised") return WHY_NOT_RAISED[o.reason](o);
  return "";
};
export type HeapRefusal = Readonly<{ code: "OWNER_WRITE_HEAP_TOO_SMALL"; message: string; detail: Readonly<Record<string, unknown>> }>;
/**
 * A's decision for a write about to open `historyPath` whole: undefined when the heap limit is enough or the path is not a
 * regular file (the open reports it), else the refusal's code, message and details. options.noun names a write that is not an
 * owner write (history.ts:79-82); callers wrap it in their own error type and change no word of it: one text everywhere.
 */
export function heapRefusal(historyPath: string, command: string | undefined, options: Readonly<{ noun?: string }> = {}): HeapRefusal | undefined {
  let bytes: number;
  try { const st = statSync(historyPath); if (!st.isFile()) return undefined; bytes = st.size; } catch { return undefined; }
  const need = ownerWriteHeapNeedMiB(bytes, command), limit = heapLimitMiB();
  trace({ kind: "check", command: command ?? null, need, limit, refused: limit < need });
  if (limit >= need) return undefined;
  const n = suggestedOldSpaceMiB(need), memory = expectedPeakMemoryMiB(n), rule = heapNeedRule(bytes, command);
  const what = options.noun ?? "an owner write";
  const message = `This history is ${Math.round(sizeMiB(bytes))} MiB; ${what} needs about ${need} MiB of JavaScript heap${ruleClause(rule)} and this process allows ${limit} MiB.${whySentence(limit)} Nothing was written. Run again with NODE_OPTIONS=--max-old-space-size=${n} (MiB of heap) on a machine with about ${memory} MiB of memory free for it.`;
  const o = decided;
  const selfRaise = o.outcome === "not raised"
    ? { outcome: o.outcome, reason: o.reason, ...(o.reason === "not enough memory" ? { trustedMemoryMiB: o.trustedMemoryMiB, memorySource: o.memorySource } : {}) }
    : { outcome: o.outcome, reason: null };
  return Object.freeze({ code: "OWNER_WRITE_HEAP_TOO_SMALL", message, detail: Object.freeze({
    historyBytes: bytes, command: command ?? null, neededHeapMiB: need, heapLimitMiB: limit, suggestedMaxOldSpaceSizeMiB: n,
    neededMemoryMiB: memory, heapRule: { measured: rule.measured, points: rule.points, ratePerMiB: rule.ratePerMiB, marginPercent: rule.marginPercent }, selfRaise,
  }) });
}

// ---------------------------------------------------------------- the gateway server's start warning (R20, R21, 4.7)

/** The warning line of R20, or undefined when the predicted need is at or under the limit or the history cannot be stat'ed. */
export function gatewayStartHeapWarning(historyPath: string): string | undefined {
  let bytes: number;
  try { const st = statSync(historyPath); if (!st.isFile()) return undefined; bytes = st.size; } catch { return undefined; }
  const need = gatewayStartHeapNeedMiB(bytes), limit = heapLimitMiB();
  if (limit >= need) return undefined;
  const n = suggestedOldSpaceMiB(need);
  const rule = GATEWAY_START_HEAP_POINTS.length >= 2 ? heapNeedRule(bytes, undefined, GATEWAY_START_HEAP_POINTS) : heapNeedRule(bytes, undefined);
  return `irontrellis-mcp-gateway: warning: this history is ${Math.round(sizeMiB(bytes))} MiB; starting the gateway needs about ${need} MiB of JavaScript heap${ruleClause(rule, "the gateway's start")} and this process allows ${limit} MiB. The gateway never raises the limit itself; it goes on starting and may run out of memory. If the system ends it for lack of memory, its host lease stays behind, and the next start takes it over once that process has ended; that changes neither the history nor any authority. To set the limit for a service, start it with NODE_OPTIONS=--max-old-space-size=${n} in its environment (in a systemd unit: Environment=NODE_OPTIONS=--max-old-space-size=${n}).\n`;
}
