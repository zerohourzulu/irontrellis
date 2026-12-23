/**
 * The recording's own completion (STEP-1-DESIGN-05-r3 section 3.2, the Builder's B1, Astra: "Neither that message, a returned
 * hook nor an idle handle proves the last write settled"), scoped to its owner (Astra 20261213T060353Z): the worker begins ONE
 * scope for its one invocation, and only inside it does the recorder enter the runtimes it opens (early returns included) and
 * the units of work that can outlive the call that started them (a write that may still run past its budget, the connector's
 * side line). Outside a scope (an embedding caller of the public recordToolRefusal or runHook) nothing is enrolled or retained.
 * settleRecording awaits every unit of the scope, those handed in meanwhile included, until none can be handed in; then it
 * closes each runtime once and awaits the close (Core's close waits for the work the runtime owns), also when a close fails:
 * that is counted for a bounded diagnostic, never thrown, and never a second verdict. Then the scope's references are released.
 * Only then is the mark cleared (worker.ts). Nothing here holds a key, a decision's text or a session id.
 */
type Closable = { close(): Promise<void> };
type Scope = { runtimes: Closable[]; closed: Set<Closable>; work: Set<Promise<void>> };
let scope: Scope | undefined;

/** Begins the worker's one recording scope. */
export function beginRecordingScope(): void {
  scope = { runtimes: [], closed: new Set(), work: new Set() };
}
/** Enters a runtime the recorder opened (inside a scope only); it is closed once, at settleRecording. */
export function trackRuntime<T extends Closable>(runtime: T): T {
  scope?.runtimes.push(runtime);
  return runtime;
}
/** Enters a unit of the recording's work (inside a scope only); the unit itself is returned unchanged (its failure stays the caller's). */
export function trackWork<T>(unit: Promise<T>): Promise<T> {
  const s = scope;
  if (s === undefined) return unit;
  const settled: Promise<void> = unit.then(() => undefined, () => undefined);
  s.work.add(settled);
  void settled.then(() => { s.work.delete(settled); });
  return unit;
}
/** How many runtimes the current scope holds (none outside a scope, none after its settlement). */
export function trackedCount(): number {
  return scope === undefined ? 0 : scope.runtimes.length;
}
/** Awaits every unit of the scope, then closes each runtime once and awaits it, then releases the scope's references and ends it; the number of closes that failed. */
export async function settleRecording(): Promise<{ closeFailures: number }> {
  const s = scope;
  if (s === undefined) return { closeFailures: 0 };
  while (s.work.size > 0) await Promise.allSettled([...s.work]);
  let closeFailures = 0;
  for (const runtime of s.runtimes) {
    if (s.closed.has(runtime)) continue;
    s.closed.add(runtime);
    try { await runtime.close(); } catch { closeFailures += 1; }
    while (s.work.size > 0) await Promise.allSettled([...s.work]);
  }
  s.runtimes.length = 0;
  s.closed.clear();
  if (scope === s) scope = undefined; // the scope ends with its settlement: nothing is enrolled after it
  return { closeFailures };
}
