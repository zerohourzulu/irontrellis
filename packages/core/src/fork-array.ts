/** Array-shaped copy-on-write fork. The base must stay unchanged while the fork is in use. */
export function forkArray<T>(base: readonly T[]): T[] {
  const baseLength = base.length, tail: T[] = [], target: T[] = [];
  let own = false;
  const length = (): number => baseLength + tail.length;
  const indexOf = (p: PropertyKey): number | undefined => typeof p === "string" && /^(0|[1-9]\d*)$/.test(p) && Number(p) < 4294967295 ? Number(p) : undefined;
  const at = (i: number): T | undefined => i < baseLength ? base[i] : tail[i - baseLength];
  const present = (i: number): boolean => i < baseLength ? i in base : i < length();
  const materialize = (): void => {
    if (own) return;
    target.length = baseLength;
    for (let i = 0; i < baseLength; i++) if (i in base) target[i] = base[i]!;
    for (const item of tail) target.push(item);
    own = true;
  };
  return new Proxy(target, {
    get(t, p, r) { if (own) return Reflect.get(t, p, r); if (p === "length") return length(); const i = indexOf(p); if (i !== undefined) return i < length() ? at(i) : undefined; return Reflect.get(t, p, r); },
    has(t, p) { if (own) return Reflect.has(t, p); const i = indexOf(p); return i !== undefined ? present(i) : Reflect.has(t, p); },
    set(t, p, v, r) { if (own) return Reflect.set(t, p, v, r); const i = indexOf(p); if (i === length()) { tail.push(v); return true; } if (p === "length" && v === length()) return true; materialize(); return Reflect.set(t, p, v, r); },
    deleteProperty(t, p) { if (!own) materialize(); return Reflect.deleteProperty(t, p); },
    defineProperty(t, p, d) { if (!own) materialize(); return Reflect.defineProperty(t, p, d); },
    ownKeys(t) { if (own) return Reflect.ownKeys(t); return [...Array.from({ length: length() }, (_, i) => i).filter(present).map(String), "length"]; },
    getOwnPropertyDescriptor(t, p) { if (own) return Reflect.getOwnPropertyDescriptor(t, p); if (p === "length") return { value: length(), writable: true, enumerable: false, configurable: false }; const i = indexOf(p); if (i !== undefined && present(i)) return { value: at(i), writable: true, enumerable: true, configurable: true }; return Reflect.getOwnPropertyDescriptor(t, p); },
    setPrototypeOf(t, prototype) { if (!own) materialize(); return Reflect.setPrototypeOf(t, prototype); },
    preventExtensions(t) { if (!own) materialize(); return Reflect.preventExtensions(t); },
  });
}
