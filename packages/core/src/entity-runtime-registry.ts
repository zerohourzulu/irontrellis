import type { EntityRuntime } from "./entity-runtime.ts";
/** Private owner lookup separated from implementation to avoid public projection import cycles. */
export const runtimes = new WeakMap<object, EntityRuntime>();
export const entityRuntime = (state: object) => runtimes.get(state);
