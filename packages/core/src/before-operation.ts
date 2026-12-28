const refusals = new WeakSet<object>();
/** Marks a refusal from before an execution handle's operation (its question to the witnesses, its opening of the history): nothing of the operation was done. */
export function refusedBeforeOperation(error: unknown): unknown { if (error !== null && typeof error === "object") refusals.add(error); return error; }
export const isRefusedBeforeOperation = (error: unknown): boolean => error !== null && typeof error === "object" && refusals.has(error);
