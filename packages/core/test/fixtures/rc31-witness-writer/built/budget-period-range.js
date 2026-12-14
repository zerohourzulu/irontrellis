import { EngineError } from "./errors.js";
const fail = () => { throw new Error("BUDGET_PERIOD_BACKING_INVALID"); };
const u53 = (n) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
function checked(key, value) {
    if (typeof value !== "object" || value === null || typeof value.budgetId !== "string" || !u53(value.periodIndex) || key !== `${value.budgetId}/${value.periodIndex}` || typeof value.amount !== "string" || !/^(0|[1-9][0-9]*)$/.test(value.amount) || !u53(value.count))
        fail();
    return value;
}
class PeriodRangeUsageView {
    [Symbol.toStringTag] = "Map";
    #backing;
    constructor(backing) { this.#backing = backing; this.#count(); }
    static is(value) { return typeof value === "object" && value !== null && #backing in value; }
    #count() { const b = this.#backing; if (!u53(b.size) || !u53(b.selectorEntryCount) || b.size !== b.selectorEntryCount)
        fail(); return b.size; }
    get size() { return this.#count(); }
    get selectorEntryCount() { return this.#count(); }
    has(key) { return this.#backing.has(key); }
    get(key) { const r = this.#backing.get(key); return r === undefined ? undefined : checked(key, r); }
    set(key, value) { const r = checked(key, value); if (this.#backing.set === undefined)
        throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED"); this.#backing.set(key, r); this.#count(); return this; }
    delete(key) { if (this.#backing.delete === undefined)
        throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED"); const deleted = this.#backing.delete(key); this.#count(); return deleted; }
    clear() { if (this.#backing.clear === undefined)
        throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED"); this.#backing.clear(); this.#count(); }
    *range(budgetId, from, to) {
        if (typeof budgetId !== "string" || !u53(from) || !u53(to) || to < from)
            fail();
        if (from === to)
            return;
        let previous;
        for (const row of this.#backing.range(budgetId, from, to)) {
            if (typeof row !== "object" || row === null || typeof row.key !== "string")
                fail();
            const record = checked(row.key, row.record), p = record.periodIndex;
            if (record.budgetId !== budgetId || p < from || p >= to || (previous !== undefined && p <= previous))
                fail();
            previous = p;
            yield record;
        }
    }
    keys() { throw new EngineError("READ_UNAVAILABLE", "logical field does not support iteration", { reason: "PROJECTION_UNSUPPORTED", field: "budgetUsage" }); }
    values() { throw new EngineError("READ_UNAVAILABLE", "logical field does not support iteration", { reason: "PROJECTION_UNSUPPORTED", field: "budgetUsage" }); }
    entries() { throw new EngineError("READ_UNAVAILABLE", "logical field does not support iteration", { reason: "PROJECTION_UNSUPPORTED", field: "budgetUsage" }); }
    [Symbol.iterator]() { return this.entries(); }
    forEach(_callback, _thisArg) { throw new EngineError("READ_UNAVAILABLE", "logical field does not support iteration", { reason: "PROJECTION_UNSUPPORTED", field: "budgetUsage" }); }
}
/** Factory is private-Core plumbing; brand establishes implementation route only. */
export const createBudgetUsageRangeView = (backing) => new PeriodRangeUsageView(backing);
export const budgetPeriodRangeRows = (usage, budgetId, from, to) => PeriodRangeUsageView.is(usage) ? usage.range(budgetId, from, to) : undefined;
export const budgetPeriodSelectorEntries = (usage) => PeriodRangeUsageView.is(usage) ? usage.selectorEntryCount : undefined;
//# sourceMappingURL=budget-period-range.js.map