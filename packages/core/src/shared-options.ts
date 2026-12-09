import { types } from "node:util";
import { requireCondition } from "./input.ts";

/**
 * Capture trusted-host configuration before opening a shared store. Data is
 * copied from own descriptors; callable host hooks are captured by identity.
 * This is internal to the new composite and does not change older factories.
 */
export function captureSharedOptions<T>(input: T): T {
  const ancestors = new Set<object>();
  let nodes = 0;
  const copy = (value: unknown, depth: number): unknown => {
    requireCondition(++nodes <= 8192 && depth <= 16);
    if (value === null || value === undefined || ["string", "number", "boolean", "bigint"].includes(typeof value)) return value;
    if (typeof value === "function") { requireCondition(!types.isProxy(value)); return value; }
    requireCondition(typeof value === "object" && !types.isProxy(value) && !ancestors.has(value));
    const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
    requireCondition(array ? prototype === Array.prototype : prototype === Object.prototype || prototype === null);
    const keys = Reflect.ownKeys(value);
    requireCondition(keys.length <= 8192 && keys.every((key) => typeof key === "string"));
    ancestors.add(value);
    try {
      if (array) {
        const length = Object.getOwnPropertyDescriptor(value, "length");
        requireCondition(length !== undefined && Object.hasOwn(length, "value") && Number.isSafeInteger(length.value) && length.value >= 0 && length.value <= 8192 && keys.length === length.value + 1);
        const result: unknown[] = [];
        for (let i = 0; i < length.value; i++) {
          const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
          requireCondition(descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, "value"));
          result.push(copy(descriptor.value, depth + 1));
        }
        return Object.freeze(result);
      }
      const result: Record<string, unknown> = Object.create(null);
      for (const key of keys as string[]) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        requireCondition(descriptor !== undefined && descriptor.enumerable && Object.hasOwn(descriptor, "value"));
        Object.defineProperty(result, key, { value: copy(descriptor.value, depth + 1), enumerable: true });
      }
      return Object.freeze(result);
    } finally { ancestors.delete(value); }
  };
  return copy(input, 0) as T;
}
