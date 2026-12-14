/**
 * Step 5d (P1-2; the coordinator's step 5b review, ruling): the exported type sets that enforcement reads are read-only views
 * over module-private collections. A view has the reading half of `ReadonlySet` / `ReadonlyMap` (`has`, `get`, `size`,
 * `forEach` and iteration) and is frozen: there is no `add`, `delete`, `set` or `clear`, `Set.prototype.add.call(view, …)` throws
 * (the view is not a Set), and the collection it reads cannot be reached.
 */
export function readonlySet(values) {
    const set = new Set(values);
    const view = {
        has: (value) => set.has(value),
        get size() { return set.size; },
        forEach(callback, thisArg) { for (const value of set)
            callback.call(thisArg, value, value, view); },
        entries: () => set.entries(),
        keys: () => set.keys(),
        values: () => set.values(),
        [Symbol.iterator]: () => set.values(),
    };
    return Object.freeze(view);
}
export function readonlyMap(entries) {
    const map = new Map(entries);
    const view = {
        has: (key) => map.has(key),
        get: (key) => map.get(key),
        get size() { return map.size; },
        forEach(callback, thisArg) { for (const [key, value] of map)
            callback.call(thisArg, value, key, view); },
        entries: () => map.entries(),
        keys: () => map.keys(),
        values: () => map.values(),
        [Symbol.iterator]: () => map.entries(),
    };
    return Object.freeze(view);
}
//# sourceMappingURL=readonly-collections.js.map