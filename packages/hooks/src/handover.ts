/**
 * Item 17, step 1 (STEP-1-DESIGN-04.md L4, L6): the hand-over of a tool call's reply before its writes, and the worker's
 * request to stop. No imports beyond the protocol types, so every hook module can call it.
 *
 * On the direct path and in a session worker no gate is set. A session worker sends its final reply after the event
 * completes (design L7). In a tool worker (worker.ts) the gate hands the reply to the
 * front as one frame and returns only once the front has said "written" for it; without that "written" the worker writes
 * nothing and leaves (design L5), so nothing after a handOver runs.
 */
import type { Reply } from "./protocols/types.ts";

type Gate = (reply: Reply, writes: boolean) => Promise<void>;
let gate: Gate | undefined;
let handed = false;

/** worker.ts only. */
export function setHandOverGate(g: Gate | undefined): void { gate = g; handed = false; }
/** Whether this call's reply has been handed over already. */
export const handedOver = (): boolean => handed;
/**
 * L4 point 1: called with the final reply of a tool call where it is built, BEFORE any write that depends on it (a record, a
 * spool entry, a count, a side-log line, an operator line). `writes`: whether writes follow (an allow, a defer and an ask write
 * nothing). Only the first call of a process hands over.
 */
export async function handOver(reply: Reply, writes = true): Promise<void> {
  if (gate === undefined || handed) return;
  handed = true;
  await gate(reply, writes);
}

// ---------------------------------------------------------------- L6: the request to stop
const TEN_MINUTES_MS = 10 * 60_000;
let started: { wall: number; mono: number } | undefined;
/** worker.ts: the worker's start, on both clocks. */
export function startStopClock(): void { started = { wall: Date.now(), mono: performance.now() }; }
/**
 * Whether the worker is ten minutes old by the larger of its two clocks: then it begins no further unit (design L6). A unit under way
 * is finished first; this is only asked between units. Always false on the direct path.
 */
export function stopRequested(): boolean {
  if (started === undefined) return false;
  return Math.max(Date.now() - started.wall, performance.now() - started.mono) >= TEN_MINUTES_MS;
}
