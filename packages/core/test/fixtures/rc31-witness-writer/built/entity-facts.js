const owners = new WeakMap();
export const entityFacts = (state) => owners.get(state);
export const bindEntityFacts = (state, facts) => { owners.set(state, facts); };
export function boundedFacts(facts) {
    const rows = [], seen = new Set();
    for (const [id, period] of facts) {
        if (rows.length === 16 || typeof id !== "string" || seen.has(id) ||
            (period !== null && (!Number.isSafeInteger(period) || period < 0)))
            throw new Error("ADMISSION_FACT_DOMAIN");
        seen.add(id);
        rows.push(Object.freeze([id, period]));
    }
    return Object.freeze(rows);
}
export function inheritEntityFacts(base, fork) {
    const source = owners.get(base);
    if (source === undefined)
        return;
    const own = new Map(); // Trial-only bounded per-admission facts, never published.
    bindEntityFacts(fork, {
        get: id => own.has(id) ? new Map(own.get(id)) : source.get(id),
        set: (id, facts) => { own.set(id, boundedFacts(facts)); },
    });
}
//# sourceMappingURL=entity-facts.js.map