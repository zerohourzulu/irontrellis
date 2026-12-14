/**
 * Input capture for the local owner API (port of Core 0.3 `input.ts`).
 *
 * The facade accepts data, never behaviour: getters, proxies, symbols, cycles,
 * sparse arrays and executable object shapes are refused before any user code
 * could run. Errors thrown to callers are `IronTrellisError` (the Core 0.3
 * `ContinuityError`, kept as an alias) with a stable `code`.
 */
import { types } from "node:util";
import { captureValue, codePointLength, isProtocolString } from "./canonical.js";
export class IronTrellisError extends Error {
    code;
    /** True when an I/O failure may have left bytes behind: inspect the file, never retry blindly. */
    mayHaveCommitted;
    /** Machine-readable context for some codes (e.g. the administrative producer's `{ producerError: "PREPARE:POLICY_UNAVAILABLE", phase, code }`). */
    detail;
    constructor(code, mayHaveCommitted = false, message, detail) {
        super(message ?? code);
        this.name = "IronTrellisError";
        this.code = code;
        this.mayHaveCommitted = mayHaveCommitted;
        this.detail = detail;
    }
}
/** @deprecated alias kept for one release; the class is `IronTrellisError`. */
export const ContinuityError = IronTrellisError;
export function requireCondition(value, code = "INVALID_INPUT", detail) {
    // MR-346: an optional detail (INVALID_HISTORY's closed reason); without one, the refusal is exactly as before.
    if (!value)
        throw detail === undefined ? new IronTrellisError(code) : new IronTrellisError(code, false, undefined, detail);
}
/**
 * Whether assigning `key` on a fresh copy whose prototype is `proto` creates an own data field and runs no code (Astra-Sec
 * B3-ARRAY-GUARD-01): a null prototype; Object.prototype (its own prototype is immutably null); or Array.prototype while its
 * prototype is still Object.prototype. The topology is read with Object.getPrototypeOf only, which runs no trap on these
 * ordinary objects; only then may `in` look, and only along that standard chain. Anything else (a Proxy or other object
 * placed above Array.prototype) is never touched by `in` or by assignment: the field is defined instead.
 */
function assignable(proto, key) {
    if (proto === null)
        return true;
    if (proto === Object.prototype)
        return !(key in Object.prototype);
    if (proto === Array.prototype)
        return Object.getPrototypeOf(Array.prototype) === Object.prototype && !(key in Array.prototype);
    return false;
}
function defineField(target, key, value) {
    if (assignable(Object.getPrototypeOf(target), key))
        target[key] = value;
    else
        Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}
/** Copy `input` from own data descriptors only; any accessor, proxy, symbol key, cycle or exotic shape is refused unread. */
export function captureData(input, maxBytes = 16_384, maxNodes = 2048, maxDepth = 16) {
    let nodes = 0;
    const ancestors = new Set();
    const copy = (value, depth) => {
        requireCondition(++nodes <= maxNodes && depth <= maxDepth);
        if (value === null || ["string", "number", "bigint", "boolean"].includes(typeof value))
            return value;
        requireCondition(typeof value === "object" && !types.isProxy(value) && !ancestors.has(value));
        const array = Array.isArray(value), proto = Object.getPrototypeOf(value);
        requireCondition(array ? proto === Array.prototype : proto === Object.prototype || proto === null);
        const keys = Reflect.ownKeys(value);
        requireCondition(keys.length <= maxNodes && keys.every((key) => typeof key === "string"));
        ancestors.add(value);
        try {
            if (array) {
                const length = Object.getOwnPropertyDescriptor(value, "length");
                requireCondition(length !== undefined && Object.hasOwn(length, "value") && Number.isSafeInteger(length.value) && length.value >= 0 && length.value <= maxNodes);
                requireCondition(keys.length === length.value + 1);
                const result = [];
                for (let i = 0; i < length.value; i++) {
                    const d = Object.getOwnPropertyDescriptor(value, String(i));
                    requireCondition(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
                    defineField(result, i, copy(d.value, depth + 1));
                }
                return result;
            }
            const result = {};
            for (const key of keys) {
                const d = Object.getOwnPropertyDescriptor(value, key);
                requireCondition(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
                // Defined, never assigned: assignment consults Object.prototype (its legacy __proto__ setter, or any planted
                // accessor), which would drop, take or refuse the field.
                defineField(result, key, copy(d.value, depth + 1));
            }
            return result;
        }
        finally {
            ancestors.delete(value);
        }
    };
    const copied = copy(input, 0);
    try {
        return captureValue(copied, { maxTotalBytes: maxBytes });
    }
    catch {
        throw new IronTrellisError("INVALID_INPUT");
    }
}
/** A closed record: every required key present, no key outside required ∪ optional. */
export function record(input, required, optional = []) {
    const value = captureData(input);
    requireCondition(value !== null && typeof value === "object" && !Array.isArray(value));
    const r = value;
    requireCondition(required.every((key) => Object.hasOwn(r, key)) && Object.keys(r).every((key) => required.includes(key) || optional.includes(key)));
    return r;
}
export function identifier(value) {
    // Well-formed Unicode too: a lone surrogate otherwise passed here and escaped later as a raw CanonicalError. "1–128
    // characters" counts code points (A-89.2); the event grammar's UTF-8 byte bound still applies where the field is an Identifier.
    requireCondition(typeof value === "string" && value.length > 0 && codePointLength(value, 128) <= 128 && !/[\u0000-\u001f\u007f]/.test(value) && isProtocolString(value));
    return value;
}
export function time(value) {
    requireCondition(typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0));
    return value;
}
export function identifiers(value) {
    requireCondition(Array.isArray(value) && value.length > 0 && value.length <= 32);
    const items = value.map(identifier);
    requireCondition(new Set(items).size === items.length);
    return Object.freeze(items);
}
export function amount(value) {
    requireCondition(typeof value === "bigint" && value >= 0n && value < (1n << 256n));
    return value;
}
export function contentHash(value) {
    requireCondition(typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value));
    return value;
}
/** Keeps a field only when the caller supplied it (spread helper for optional event fields); `as` renames it. */
export const optional = (r, key, convert, as = key) => Object.hasOwn(r, key) ? { [as]: convert(r[key]) } : {};
//# sourceMappingURL=input.js.map