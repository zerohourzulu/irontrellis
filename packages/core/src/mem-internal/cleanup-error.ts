// Typed restoration from the retained cleanup arbitration implementation.
/** Private cleanup arbitration. Preserve original values/types; no new acceptance or public protocol. */
import { types } from 'node:util';
const PRIMARY = new WeakMap<object, unknown>();
function previousCleanup(error: Error): unknown[] | undefined {
    const descriptor = Object.getOwnPropertyDescriptor(error, 'cleanupErrors');
    if (descriptor === undefined)
        return [];
    if (descriptor.configurable !== true || !Object.hasOwn(descriptor, 'value') ||
        !Array.isArray(descriptor.value) || types.isProxy(descriptor.value) || !Object.isFrozen(descriptor.value))
        return undefined;
    const out: unknown[] = [];
    for (let i = 0; i < descriptor.value.length; i++) {
        const item = Object.getOwnPropertyDescriptor(descriptor.value, String(i));
        if (item === undefined || !Object.hasOwn(item, 'value'))
            return undefined;
        out.push(item.value);
    }
    return out;
}
export function throwWithCleanup(primary: unknown, more: readonly unknown[], context: string): never {
    if (more.length === 0)
        throw primary;
    let attached = false;
    try {
        if (!types.isProxy(primary) && primary instanceof Error && Object.isExtensible(primary)) {
            const before = previousCleanup(primary);
            if (before !== undefined) {
                Object.defineProperty(primary, 'cleanupErrors', { value: Object.freeze([...before, ...more]), configurable: true });
                attached = true;
            }
        }
    }
    catch { /* Keep the primary and cleanup values below if attachment is unsafe. */ }
    if (attached)
        throw primary;
    const combined = new AggregateError([primary, ...more], context, { cause: primary });
    PRIMARY.set(combined, primary);
    throw combined;
}
/** Display only the original refusal; private callers still retain the complete aggregate. */
export function primaryCleanupFailure(error: unknown): unknown {
    while (typeof error === 'object' && error !== null && PRIMARY.has(error))
        error = PRIMARY.get(error);
    return error;
}
