import { compareWellFormed } from "./canonical.js";
import { withOwnedStateRead } from "./owned-state-read.js";
import { budgetPeriodRangeRows } from "./budget-period-range.js";
/** SPEC §9.3: `0` for NONE; for FIXED_WINDOW `null` before the origin, else `floor((t − originMs) / lengthMs)`. */
export function periodIndex(period, t) {
    if (period.kind === "NONE")
        return 0;
    return t < period.originMs ? null : Math.floor((t - period.originMs) / period.lengthMs);
}
export const usageKey = (budgetId, k) => `${budgetId}/${k}`;
/** Rebuildable admission-time matching facts, kept outside the wire records. */
export const admissionBudgetFactsKey = (intentId) => `admissionBudgetFacts\u0000${intentId}`;
/** The roles `actorId` currently holds (tenures with status CURRENT), SPEC §9.2. */
export function rolesHeldBy(state, actorId) {
    const held = new Set();
    for (const tenureId of state.currentTenureIdsByAgent.get(actorId) ?? []) {
        const tenure = state.tenures.get(tenureId);
        if (tenure !== undefined && !tenure.closed)
            held.add(tenure.roleId);
    }
    return held;
}
/**
 * A-43.2: whether some request by `actorId` at `t` could match `b` (status, window, actor and role selectors; any
 * action, resource and metric) — the budgets a runtime handle's `headroom` may answer for.
 */
export function budgetConcernsActor(state, b, actorId, t) {
    if (b.status !== "ACTIVE" || (b.notBefore !== null && t < b.notBefore) || (b.expiresAt !== null && t >= b.expiresAt))
        return false;
    if (b.subjects.actorIds !== null && !b.subjects.actorIds.includes(actorId))
        return false;
    if (b.subjects.roleIds !== null) {
        const held = rolesHeldBy(state, actorId);
        if (!b.subjects.roleIds.some((roleId) => held.has(roleId)))
            return false;
    }
    return true;
}
/** SPEC §9.2: whether `request` (metric absent ≡ "amount") evaluated at `t` matches budget `b`. */
export function budgetMatches(state, b, request, t) {
    if (b.status !== "ACTIVE")
        return false;
    if (b.notBefore !== null && t < b.notBefore)
        return false;
    if (b.expiresAt !== null && t >= b.expiresAt)
        return false;
    if (b.subjects.actorIds !== null && !b.subjects.actorIds.includes(request.actorId))
        return false;
    if (b.subjects.roleIds !== null) {
        const held = rolesHeldBy(state, request.actorId);
        if (!b.subjects.roleIds.some((roleId) => held.has(roleId)))
            return false;
    }
    if (b.subjects.actions !== null && !b.subjects.actions.includes(request.action))
        return false;
    if (b.subjects.resources !== null && !b.subjects.resources.includes(request.resource))
        return false;
    // A-26.1: a `null` metric matches every metric (the budget charges `request.amount` as it stands).
    return b.metric === null || (request.metric ?? "amount") === b.metric;
}
/** The matching budgets of a request in `budgetId` byte order (SPEC §9.4). */
export function matchingBudgets(state, request, t) {
    const out = [];
    for (const record of state.budgets.values()) {
        const b = record;
        if (budgetMatches(state, b, request, t))
            out.push(b);
    }
    return out.sort((x, y) => compareWellFormed(x.budgetId, y.budgetId));
}
export const MAX_AMOUNT = (1n << 256n) - 1n;
const minAmount = (a, b) => (a < b ? a : b);
const usedAmount = (state, budgetId, k) => BigInt((state.budgetUsage.get(usageKey(budgetId, k))?.amount) ?? "0");
/**
 * A-44.1: the rollover index — per budget, the ascending list of periods with usage, derived from the `budgetUsage`
 * records (rebuildable, not a format change), cached per usage map and rebuilt when the map changes size or identity
 * (usage records are only added or updated in place, never removed). `usedPeriods` is then a binary-search slice, so
 * `carryIn` costs O(log n + periods with usage in [p0, k)) instead of a scan of every usage record.
 */
const periodIndexCache = new WeakMap();
const carryCache = new WeakMap();
/** Tracks direct Map writes; untracked maps use the reference implementation. */
export class BudgetUsageMap extends Map {
    set(key, value) {
        const cache = carryCache.get(this), id = value.budgetId, period = value.periodIndex;
        const previous = this.get(key);
        if (cache !== undefined && previous !== undefined && previous.budgetId !== id)
            cache.clear();
        if (cache !== undefined && typeof id === "string") {
            const entry = cache.get(id);
            if (entry !== undefined) {
                if (typeof period !== "number" || !Number.isSafeInteger(period) || period < entry.period || key !== usageKey(id, period) || typeof value.amount !== "string" || !/^(0|[1-9][0-9]*)$/.test(value.amount))
                    cache.delete(id);
                else {
                    const nextCarry = carryFromEntry(entry, period);
                    entry.period = period;
                    entry.carry = nextCarry;
                    entry.used = BigInt(value.amount);
                }
            }
        }
        if (!this.has(key))
            periodIndexCache.delete(this);
        return super.set(key, value);
    }
    delete(key) { carryCache.delete(this); periodIndexCache.delete(this); return super.delete(key); }
    clear() { carryCache.delete(this); periodIndexCache.delete(this); super.clear(); }
}
const usedPeriodsOf = (state, budgetId) => {
    const usage = state.budgetUsage;
    let cached = periodIndexCache.get(usage);
    if (cached === undefined || cached.size !== usage.size) {
        const byBudget = new Map();
        for (const key of usage.keys()) {
            const slash = key.lastIndexOf("/");
            const id = key.slice(0, slash), j = Number(key.slice(slash + 1));
            const list = byBudget.get(id);
            if (list === undefined)
                byBudget.set(id, [j]);
            else
                list.push(j);
        }
        for (const list of byBudget.values())
            list.sort((a, b) => a - b);
        cached = Object.freeze({ size: usage.size, byBudget });
        periodIndexCache.set(usage, cached);
    }
    return cached.byBudget.get(budgetId) ?? [];
};
const lowerBound = (list, value) => { let lo = 0, hi = list.length; while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (list[mid] < value)
        lo = mid + 1;
    else
        hi = mid;
} return lo; };
/** The periods `j` in `[from, to)` that hold usage of `budgetId`, ascending (from the A-44.1 index). */
const usedPeriods = (state, budgetId, from, to) => {
    const list = usedPeriodsOf(state, budgetId);
    return list.slice(lowerBound(list, from), lowerBound(list, to));
};
/** Private ranged maps stream verified row bodies; ordinary maps keep the original cached path.
 * No historical logical get is used on the range path, so a frame need not pin every period.
 */
function* usedPeriodAmounts(state, budgetId, from, to) {
    const rows = budgetPeriodRangeRows(state.budgetUsage, budgetId, from, to);
    if (rows !== undefined) {
        for (const row of rows)
            yield { periodIndex: row.periodIndex, used: BigInt(row.amount) };
    }
    else {
        for (const periodIndex of usedPeriods(state, budgetId, from, to))
            yield { periodIndex, used: usedAmount(state, budgetId, periodIndex) };
    }
}
/**
 * SPEC §9.5 rollover `carryIn(B, k)` as amended by A-50: `f(p0) = c0`, `f(j+1) = min(C, max(0, min(MAX, cap + f(j)) − used(j)))`
 * (the unused part of the saturated effective allowance; intermediate sums are exact bigints), and an
 * idle stretch of `n` periods is `f(j+n) = min(C, f(j) + n·cap)`. The start `(p0, c0)` is `carryBase` when `k` is past
 * it, else `(firstPeriod, 0)`; `carryIn(B, carryBase.periodIndex) = carryBase.carryIn` exactly; `0` for `k ≤ p0`.
 * Work is O(periods with usage between p0 and k), never O(k).
 */
function carryInReference(state, b, k) {
    if (b.period.kind === "NONE" || !b.period.carryUnused || b.amountCap === null)
        return 0n;
    const cap = BigInt(b.amountCap), ccap = BigInt(b.period.carryCap);
    let p0 = b.firstPeriod, c0 = 0n;
    if (b.carryBase !== null) {
        if (k === b.carryBase.periodIndex)
            return BigInt(b.carryBase.carryIn);
        if (k > b.carryBase.periodIndex) {
            p0 = b.carryBase.periodIndex;
            c0 = BigInt(b.carryBase.carryIn);
        }
    }
    if (k <= p0)
        return 0n;
    let current = p0, carry = c0;
    for (const { periodIndex: j, used } of usedPeriodAmounts(state, b.budgetId, p0, k)) {
        if (j > current)
            carry = minAmount(ccap, carry + BigInt(j - current) * cap);
        // A-50: unused EFFECTIVE (saturated) allowance — `max(0, min(MAX, cap + f(j)) − used(j))`.
        let unused = minAmount(MAX_AMOUNT, cap + carry) - used;
        if (unused < 0n)
            unused = 0n;
        carry = minAmount(ccap, unused);
        current = j + 1;
    }
    if (k > current)
        carry = minAmount(ccap, carry + BigInt(k - current) * cap);
    return carry;
}
/** Advance from a cached period to a later one using the identical saturation rules. */
function carryFromEntry(entry, k) {
    if (k === entry.period)
        return entry.carry;
    const b = entry.budget;
    if (b.period.kind !== "FIXED_WINDOW" || b.amountCap === null || b.period.carryCap === null)
        return 0n;
    const cap = BigInt(b.amountCap), ccap = BigInt(b.period.carryCap);
    let carry = minAmount(MAX_AMOUNT, cap + entry.carry) - entry.used;
    if (carry < 0n)
        carry = 0n;
    carry = minAmount(ccap, carry);
    return minAmount(ccap, carry + BigInt(k - entry.period - 1) * cap);
}
/** Fast for nondecreasing-time queries on tracked live maps; past/untracked queries use the reference path. */
export function carryIn(state, b, k) {
    if (b.period.kind === "NONE" || !b.period.carryUnused || b.amountCap === null)
        return 0n;
    const usage = state.budgetUsage;
    if (!(usage instanceof BudgetUsageMap))
        return carryInReference(state, b, k);
    let byBudget = carryCache.get(usage);
    if (byBudget === undefined) {
        byBudget = new Map();
        carryCache.set(usage, byBudget);
    }
    let entry = byBudget.get(b.budgetId);
    // A normal budget update freezes carry at its current period. When all
    // cached usage is at or before that base, re-anchor without rescanning.
    if (entry !== undefined && entry.budget !== b && b.carryBase !== null && entry.period <= b.carryBase.periodIndex) {
        const base = b.carryBase.periodIndex;
        entry = { budget: b, period: base, carry: BigInt(b.carryBase.carryIn), used: usedAmount(state, b.budgetId, base) };
        byBudget.set(b.budgetId, entry);
    }
    if (entry === undefined || entry.budget !== b) {
        const periods = usedPeriodsOf(state, b.budgetId);
        const last = Math.max(b.firstPeriod, b.carryBase?.periodIndex ?? 0, periods.at(-1) ?? 0);
        entry = { budget: b, period: last, carry: carryInReference(state, b, last), used: usedAmount(state, b.budgetId, last) };
        byBudget.set(b.budgetId, entry);
    }
    return k < entry.period ? carryInReference(state, b, k) : carryFromEntry(entry, k);
}
/** SPEC §9.4: `allowed(B, k) = min(MAX, amountCap + carryIn(B, k))`, `remaining = max(0, allowed − used)`; `null` without an amountCap. */
export function remainingAmount(state, b, k) {
    if (b.amountCap === null)
        return null;
    const allowed = minAmount(MAX_AMOUNT, BigInt(b.amountCap) + carryIn(state, b, k));
    const remaining = allowed - usedAmount(state, b.budgetId, k);
    return remaining < 0n ? 0n : remaining;
}
/** SPEC §9.1 state of an accepted BUDGET_DECLARED at `position` (`firstPeriod` = periodIndex at max(timestamp, notBefore ?? 0), or 0). */
export function declaredBudgetRecord(effect, position, timestamp) {
    const d = effect;
    return Object.freeze({ ...d, status: "ACTIVE", declaredAtPosition: position, firstPeriod: periodIndex(d.period, Math.max(timestamp, d.notBefore ?? 0)) ?? 0, carryBase: null, updatedAtPosition: null, closedAtPosition: null });
}
/** SPEC §9.1/§9.5 state of an accepted BUDGET_UPDATED: new caps and subjects, `carryBase` frozen under the caps in force before it. */
export function updatedBudgetRecord(state, old, effect, position, timestamp) {
    const d = effect;
    const k = periodIndex(old.period, timestamp);
    const carryBase = old.period.kind === "FIXED_WINDOW" && old.period.carryUnused && k !== null ? Object.freeze({ periodIndex: k, carryIn: carryIn(state, old, k).toString() }) : null;
    return Object.freeze({ ...old, subjects: d.subjects, amountCap: d.amountCap, countCap: d.countCap, perOperationCap: d.perOperationCap, expiresAt: d.expiresAt, carryBase, updatedAtPosition: position });
}
export function closedBudgetRecord(old, position) {
    return Object.freeze({ ...old, status: "CLOSED", closedAtPosition: position });
}
/** SPEC §9.6: the `budgetUsage` records an admission charges (every matching budget's current period: count + 1, amount + a). */
export function chargedUsage(state, request, t) {
    const amount = request.amount ?? 0n;
    const out = [];
    for (const b of matchingBudgets(state, request, t)) {
        const k = periodIndex(b.period, t);
        if (k === null)
            continue;
        const current = state.budgetUsage.get(usageKey(b.budgetId, k));
        out.push(Object.freeze({ budgetId: b.budgetId, periodIndex: k, amount: (BigInt(current?.amount ?? "0") + amount).toString(), count: (current?.count ?? 0) + 1 }));
    }
    return out;
}
export const MAX_MATCHING_BUDGETS = 16;
/**
 * SPEC §9.4 over the pre-event state at `evaluationTime`: `null` (pass) or `{code, budgetId}`. Called from
 * `finalizeCandidate` (every `authorize`, and so every admission re-derivation and every CORE/BUDGET refusal
 * re-derivation). The request's amount is the engine bigint (0 when absent) and its metric defaults to `"amount"`.
 * Order: BUDGET_SET_TOO_LARGE above 16 matching budgets (budgetId = the 17th), then per budget in byte order:
 * PERIOD_UNDEFINED, PER_OPERATION_EXCEEDED, COUNT_EXCEEDED, AMOUNT_EXCEEDED, AMOUNT_OVERFLOW (SPEC §3.3 closure).
 */
export function budgetCheckAfterAllow(state, request, evaluationTime) {
    const matching = matchingBudgets(state, request, evaluationTime);
    if (matching.length > MAX_MATCHING_BUDGETS)
        return { code: "BUDGET_SET_TOO_LARGE", budgetId: matching[MAX_MATCHING_BUDGETS].budgetId };
    const amount = request.amount ?? 0n;
    for (const b of matching) {
        const k = periodIndex(b.period, evaluationTime);
        if (k === null)
            return { code: "BUDGET_PERIOD_UNDEFINED", budgetId: b.budgetId };
        const used = state.budgetUsage.get(usageKey(b.budgetId, k));
        if (b.perOperationCap !== null && amount > BigInt(b.perOperationCap))
            return { code: "BUDGET_PER_OPERATION_EXCEEDED", budgetId: b.budgetId };
        if (b.countCap !== null && (used?.count ?? 0) + 1 > b.countCap)
            return { code: "BUDGET_COUNT_EXCEEDED", budgetId: b.budgetId };
        if (b.amountCap !== null && amount > remainingAmount(state, b, k))
            return { code: "BUDGET_AMOUNT_EXCEEDED", budgetId: b.budgetId };
        if (BigInt(used?.amount ?? "0") + amount > MAX_AMOUNT)
            return { code: "AMOUNT_OVERFLOW", budgetId: b.budgetId };
    }
    return null;
}
export function admittedBudgetFacts(state, request, admittedAt) {
    return new Map(matchingBudgets(state, request, admittedAt).map(b => [b.budgetId, periodIndex(b.period, admittedAt)]));
}
export function budgetCheckForAdmitted(state, admissionState, request, admittedAt, evaluationTime) {
    return budgetCheckForAdmittedFacts(state, admittedBudgetFacts(admissionState, request, admittedAt), request, evaluationTime);
}
export function budgetCheckForAdmittedFacts(state, facts, request, evaluationTime) {
    const matching = matchingBudgets(state, request, evaluationTime);
    if (matching.length > MAX_MATCHING_BUDGETS)
        return { code: "BUDGET_SET_TOO_LARGE", budgetId: matching[MAX_MATCHING_BUDGETS].budgetId };
    const amount = request.amount ?? 0n;
    for (const b of matching) {
        const k = periodIndex(b.period, evaluationTime);
        if (k === null)
            return { code: "BUDGET_PERIOD_UNDEFINED", budgetId: b.budgetId };
        if (b.perOperationCap !== null && amount > BigInt(b.perOperationCap))
            return { code: "BUDGET_PER_OPERATION_EXCEEDED", budgetId: b.budgetId };
        const wasCharged = facts.has(b.budgetId);
        const oldPeriod = facts.get(b.budgetId);
        if (wasCharged && oldPeriod !== null && oldPeriod !== undefined && oldPeriod !== k)
            continue;
        const used = state.budgetUsage.get(usageKey(b.budgetId, k));
        const checkedCount = (used?.count ?? 0) + (wasCharged ? 0 : 1);
        const checkedAmount = BigInt(used?.amount ?? "0") + (wasCharged ? 0n : amount);
        if (b.countCap !== null && checkedCount > b.countCap)
            return { code: "BUDGET_COUNT_EXCEEDED", budgetId: b.budgetId };
        if (b.amountCap !== null) {
            const allowed = minAmount(MAX_AMOUNT, BigInt(b.amountCap) + carryIn(state, b, k));
            if (checkedAmount > allowed)
                return { code: "BUDGET_AMOUNT_EXCEEDED", budgetId: b.budgetId };
        }
        if (checkedAmount > MAX_AMOUNT)
            return { code: "AMOUNT_OVERFLOW", budgetId: b.budgetId };
    }
    return null;
}
/**
 * SPEC §9.7 headroom (pure view): `null` for an unknown budget. `at` is any U53; a view of the past is computed as-of
 * that time over the current record set. Adapter op `headroom`.
 */
export function headroom(state, budgetId, at) { return withOwnedStateRead(state, () => headroomOwned(state, budgetId, at)); }
function headroomOwned(state, budgetId, at) {
    const b = state.budgets.get(budgetId);
    if (b === undefined)
        return null;
    const k = periodIndex(b.period, at);
    const active = b.status === "ACTIVE" && (b.notBefore === null || at >= b.notBefore) && (b.expiresAt === null || at < b.expiresAt) && k !== null;
    const used = k === null ? undefined : state.budgetUsage.get(usageKey(b.budgetId, k));
    const carry = k === null ? 0n : carryIn(state, b, k);
    const remaining = b.amountCap === null ? null : (k === null ? BigInt(b.amountCap) : remainingAmount(state, b, k)).toString();
    return Object.freeze({
        budgetId, active, periodIndex: k, usedAmount: used?.amount ?? "0", usedCount: used?.count ?? 0, carryIn: carry.toString(), remainingAmount: remaining,
        remainingCount: b.countCap === null ? null : Math.max(0, b.countCap - (used?.count ?? 0)),
    });
}
//# sourceMappingURL=budgets.js.map