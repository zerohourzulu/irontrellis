import { H2_TRACE } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

/** Test-only telemetry. The packed seam is inert; no production hook runs. */
export function h2Mark(kind: string, name?: string): void {
  ownSeam(H2_TRACE, "record")?.(name === undefined ? { kind } : { kind, name });
}

/** Call immediately before a named await; only test hooks can add an await. */
export function h2BeforeAwait(name: string): void | Promise<void> {
  h2Mark("AWAIT", name);
  return ownSeam(H2_TRACE, "awaitHook")?.(name);
}

/** Evaluate the awaited work only after the test injection point. With inert
 * seams the work starts synchronously, including any V1 writer-lock entry. */
export async function h2Await<T>(name: string, work: () => T | PromiseLike<T>): Promise<T> {
  const hook = h2BeforeAwait(name);
  if (hook !== undefined) await hook;
  return work();
}
