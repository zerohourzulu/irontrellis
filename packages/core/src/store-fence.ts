import { types } from "node:util";
import { EngineError } from "./errors.ts";
import type { StoreOptions } from "./store.ts";
import type { CanonicalEvent } from "./types.ts";
/**
 * The format-2 fence of the public store (A-185.3; independent review JOB75-01 and step 5b §0, P1-b). Core-internal: no
 * package subpath maps here and no public module re-exports it, so the mark can only be set inside Core.
 */
/**
 * Stores whose first write must be a format-2 batch: every store opened without the format-1 test mark. TEST-SEAMS-01: not
 * exported (dist/store-fence.js is reachable by a file path), so nothing outside this module can remove a store from it.
 */
const FORMAT2_ONLY = new WeakSet<object>();
/** Marks `store` format-2-only. It can only restrict a store, never relax one. */
export function restrictToFormat2<T extends object>(store: T): T { FORMAT2_ONLY.add(store); return store; }
/** Whether `store` is format-2-only. */
export const isFormat2Only = (store: object): boolean => FORMAT2_ONLY.has(store);

/**
 * TEST-SEAMS-01 (Astra-Sec 20261109T131736Z, finding 2): the checks below were store-public.ts's; they now guard store.ts's own
 * openHistoryStore and createHistoryStore, so the raw writers in a packed dist/store.js (reachable by a file path, past the
 * package "exports") refuse exactly what the public entry points refuse, unless the options carry the format-1 test mark
 * (test-only: no published install has one).
 */
export const refuseFormat1Writer = (what: string): never => {
  throw new EngineError("INVALID_INPUT", `${what}: the public store writes format 2 only (SPEC §16.1); legacy and format-1 files open read only`);
};
/**
 * Step 5d (P0-1, P2-4): one shallow copy of the caller's options, taken once, so what is checked is what the store reads. A
 * Proxy, another prototype, an accessor, a non-enumerable or symbol key, or `__proto__` is refused (`INVALID_INPUT`). On the copy
 * `readOnlyFormats: false` is refused and `readOnlyFormats` is then forced to `true`; replay `hooks`, which replace the write-time
 * validators, are refused unless the store is opened for inspection only (it then never writes).
 */
export function format2StoreOptions(options: unknown, allowedSymbols: readonly symbol[] = []): StoreOptions {
  if (options === undefined) return Object.freeze({ readOnlyFormats: true });
  if (options === null || typeof options !== "object" || types.isProxy(options)) return refuseFormat1Writer("store options that are not a plain record");
  const proto = Object.getPrototypeOf(options);
  if (proto !== Object.prototype && proto !== null) refuseFormat1Writer("store options that are not a plain record");
  const copy: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(options)) {
    const d = Object.getOwnPropertyDescriptor(options, key);
    // H2 x TEST-SEAMS: the only symbol key taken is one the store names (EXECUTION_PREFIX_DIGEST), as a boolean; it only adds work.
    const allowedSymbol = typeof key === "symbol" && allowedSymbols.includes(key) && d !== undefined && typeof d.value === "boolean";
    if ((typeof key !== "string" && !allowedSymbol) || key === "__proto__" || d === undefined || !Object.hasOwn(d, "value") || !d.enumerable) refuseFormat1Writer("store options that are not a plain record");
    Object.defineProperty(copy, key, { value: d!.value, enumerable: true, writable: true, configurable: true });
  }
  if (copy.readOnlyFormats === false) refuseFormat1Writer("readOnlyFormats: false");
  if (copy.hooks !== undefined && copy.inspect !== true) refuseFormat1Writer("replay hooks on a store that can write");
  return Object.freeze({ ...copy, readOnlyFormats: true }) as StoreOptions;
}
/**
 * Independent review step 5b P1-b: one plain-data copy of the caller's genesis batch, taken once, so the format check and the
 * write read the same values. Only arrays and plain records of own, enumerable data properties with string keys are copied;
 * a Proxy, an accessor, a symbol key, another prototype or a cycle is refused (`INVALID_INPUT`) before anything is written.
 */
export function genesisSnapshot(genesis: unknown): CanonicalEvent[] {
  const active = new Set<object>();
  const copy = (value: unknown, depth: number): unknown => {
    if (value === null || typeof value !== "object") return value;
    if (depth > 64 || types.isProxy(value) || active.has(value)) refuseFormat1Writer("a genesis that is not plain data");
    const array = Array.isArray(value), proto = Object.getPrototypeOf(value);
    if (array ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) refuseFormat1Writer("a genesis that is not plain data");
    const keys = Reflect.ownKeys(value);
    if (keys.some((key) => typeof key !== "string")) refuseFormat1Writer("a genesis that is not plain data");
    active.add(value);
    try {
      const out: Record<string, unknown> | unknown[] = array ? [] : {};
      for (const key of keys as string[]) {
        const d = Object.getOwnPropertyDescriptor(value, key)!;
        if (array && key === "length") continue;
        if (!Object.hasOwn(d, "value") || !d.enumerable || typeof d.value === "function") refuseFormat1Writer("a genesis that is not plain data");
        // Step 5d P2-5: defineProperty, so a `__proto__` key is an own property of the copy, never its prototype.
        Object.defineProperty(out, key, { value: copy(d.value, depth + 1), enumerable: true, writable: true, configurable: true });
      }
      if (array && (out as unknown[]).length !== (value as unknown[]).length) refuseFormat1Writer("a genesis that is not plain data");
      return out;
    } finally { active.delete(value); }
  };
  if (!Array.isArray(genesis)) refuseFormat1Writer("a genesis that is not an array");
  return copy(genesis, 0) as CanonicalEvent[];
}
