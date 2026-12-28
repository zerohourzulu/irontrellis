/// <reference lib="esnext.collection" />

// Node 22 provides these methods. Keep the operand structural so emitted
// declarations also work for applications using the ES2023 library.
type Operand<T> = { readonly size: number; has(value: T): boolean; keys(): Iterator<T> };

/** Snapshot only on an explicit composition request. Native operations require
 * a branded receiver and preserve the size-dependent order of intersection.
 * Read through values() on every call so view lifetime checks still apply. */
export abstract class SetOperations<T> {
  abstract values(): SetIterator<T>;
  union<U>(other: Operand<U>): Set<T | U> { return new Set(this.values()).union(other); }
  intersection<U>(other: Operand<U>): Set<T & U> { return new Set(this.values()).intersection(other); }
  difference<U>(other: Operand<U>): Set<T> { return new Set(this.values()).difference(other); }
  symmetricDifference<U>(other: Operand<U>): Set<T | U> { return new Set(this.values()).symmetricDifference(other); }
  isSubsetOf(other: Operand<unknown>): boolean { return new Set(this.values()).isSubsetOf(other); }
  isSupersetOf(other: Operand<unknown>): boolean { return new Set(this.values()).isSupersetOf(other); }
  isDisjointFrom(other: Operand<unknown>): boolean { return new Set(this.values()).isDisjointFrom(other); }
}
