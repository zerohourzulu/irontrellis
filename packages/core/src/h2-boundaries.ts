import { AsyncLocalStorage } from "node:async_hooks";
import type { EventStore, EventStoreWriter } from "./coordinators.ts";

/** Internal phase labels, never a switch to skip validation. */
type Boundary = "V1" | "V2" | "QUERY" | "INIT" | "AUXILIARY";
const active = new WeakMap<object, Boundary>();
// Auxiliary session writers share the original store identity, including its
// witness binding. This scope only strengthens reads/locks; it cannot select
// cheap validation and never escapes through the opaque composite.
const complete = new AsyncLocalStorage<ReadonlySet<object>>();
export const completeValidationOf = (store: object): boolean => complete.getStore()?.has(store) === true;
export const validationBoundaryOf = (store: object): Boundary | undefined => active.get(store) ?? (completeValidationOf(store) ? "AUXILIARY" : undefined);
export function withCompleteValidation<T>(store: object, work: () => T): T {
  return complete.run(new Set([...(complete.getStore() ?? []), store]), work);
}

/** Both current users execute synchronous work under the writer lock. */
export function withValidationBoundary<T>(store: EventStore, boundary: Boundary, work: (writer: EventStoreWriter) => T): T {
  if (active.has(store)) throw new Error("Nested H2 validation boundary");
  active.set(store, boundary);
  try { return store.withExclusiveWriter(work); }
  finally { active.delete(store); }
}
