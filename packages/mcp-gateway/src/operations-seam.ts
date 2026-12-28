/**
 * TEST-SEAMS-01 (Astra-Sec 20261109T131736Z, finding 1): a seam is read from the seams object's OWN data property only,
 * never through its prototype chain, so a polluted `Object.prototype` can never supply a hook, a counter, a connector or a
 * replacement check. The inert seams are also null-prototype objects; this read holds even for one that is not.
 */
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(seams, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? (descriptor.value as T[K]) : undefined;
}

export { ownSeam };
