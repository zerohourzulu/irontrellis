/** Private owner lookup separated from implementation to avoid public projection import cycles. */
export const runtimes = new WeakMap();
export const entityRuntime = (state) => runtimes.get(state);
//# sourceMappingURL=entity-runtime-registry.js.map