import { types } from "node:util";
import { EngineError } from "./errors.ts";
import { FORMAT1_TEST_TOOLING as SEAM_MARK } from "#test-seams";
/**
 * A-185.3 / A-194: the mark that lets the legacy and format-1 writers run. The public API writes format 2 only
 * (`createLocalOwner({format})` and every handle built from owner options refuse another format; the public store entry
 * points refuse `readOnlyFormats: false` and older genesis formats). Test tooling reaches the older writers through the
 * non-public subpath `@ramex-labs/irontrellis/internal-format1`, whose helpers put this mark on the options they pass.
 * A-206.1: an unregistered symbol (a `Symbol.for` key could be built from its string by any caller of the public entry).
 * TEST-SEAMS-01: the mark comes from `#test-seams`. The live module (test-only, `--conditions=irontrellis-test`) holds one
 * symbol per process, shared by `src/` and `dist/`. The published, inert module holds none: FORMAT1_TEST_TOOLING is
 * `undefined` there, every check below refuses, and nothing builds or accepts a substitute symbol.
 */
export const FORMAT1_TEST_TOOLING: symbol | undefined = SEAM_MARK;
/**
 * Whether `options` carries the test-tooling mark: an own data property equal to `true` (an own enumerable property, so object
 * spreads keep it). A Proxy is refused before anything is read (independent review JOB75-02): any trap it has (`get`, `has`,
 * `getOwnPropertyDescriptor`) would be handed the unregistered symbol and could keep it. Only a same-realm plain record is read
 * (prototype `Object.prototype` or `null`), so an exotic object that `isProxy` does not report, such as a `vm` context's
 * global, is refused before its descriptor is asked for (independent review step 5b §3, defence in depth).
 */
export const hasFormat1TestTooling = (options: unknown): boolean => {
  const mark = SEAM_MARK;
  // TEST-SEAMS-01 (Astra-Sec condition 1): no mark, no format 1. Checked first: getOwnPropertyDescriptor(options, undefined)
  // would read the key "undefined", so `{ undefined: true }` must never get this far.
  if (typeof mark !== "symbol") return false;
  if (options === null || typeof options !== "object" || types.isProxy(options)) return false;
  const proto = Object.getPrototypeOf(options);
  if (proto !== Object.prototype && proto !== null) return false;
  const descriptor = Object.getOwnPropertyDescriptor(options, mark);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") && descriptor.value === true;
};
/**
 * `options` with the test-tooling mark (a copy). Only with the live seams: published, there is no mark, and this refuses
 * (INVALID_INPUT) rather than return options that would be refused later for a less clear reason.
 */
export const withFormat1TestTooling = <T extends object>(options: T): T => {
  const mark = SEAM_MARK;
  if (typeof mark !== "symbol") throw new EngineError("INVALID_INPUT", "the format-1 test tooling needs the test-only seams: run the tests with --conditions=irontrellis-test (a published install has none)");
  return { ...options, [mark]: true } as T;
};
