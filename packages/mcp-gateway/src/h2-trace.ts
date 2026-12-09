import { types } from "node:util";
import { H2_TRACE } from "#test-seams";
import { GatewayError } from "./data.ts";

/** This boundary is synchronous: its attempt and optional consumed permit
 * have been fsynced under V1. No test hook may yield between it and call entry.
 * Production has no hook (frozen null-prototype seam). */
export function markDispatchStart(): void {
  const record = Object.getOwnPropertyDescriptor(H2_TRACE, "record")?.value;
  const hook = Object.getOwnPropertyDescriptor(H2_TRACE, "awaitHook")?.value;
  if (typeof record === "function") record({ kind: "DISPATCH_START" });
  const result: unknown = typeof hook === "function" ? hook("DISPATCH_START") : undefined;
  if (types.isPromise(result)) void Promise.prototype.then.call(result, undefined, () => {});
  if (result !== undefined) throw new GatewayError("INVALID_INPUT");
}

/** Named test-only injection point at an actual gateway await. With inert
 * packed seams the work begins synchronously, preserving dispatch entry. */
export async function h2Await<T>(name: string, work: () => T | PromiseLike<T>): Promise<T> {
  const record = Object.getOwnPropertyDescriptor(H2_TRACE, "record")?.value;
  const hook = Object.getOwnPropertyDescriptor(H2_TRACE, "awaitHook")?.value;
  if (typeof record === "function") record({ kind: "AWAIT", name });
  const pending: unknown = typeof hook === "function" ? hook(name) : undefined;
  if (pending !== undefined) await pending;
  return work();
}
