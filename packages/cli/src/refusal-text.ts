/**
 * f22 step 4 (LAYER-DESIGN-02 §3, §7; MR-175): the irontrellis command's refusal helpers, over its verbatim copy of Core's
 * refusal-shape.ts (MR-190: one source of the rules; scripts/refusal-shape-parity.test.mjs checks the copy).
 */
import { refusalShape, type RefusalEffect } from "./refusal-shape.ts";

export type Effect = RefusalEffect;
/** An own data property that is a closed token of at most 64 characters. */
export const ownToken = (value: unknown, key: string): string | undefined => refusalShape.ownToken(value, key, 64);
/** The closed errno of a system file error (§7), or undefined. */
export const fileErrnoOf = (error: unknown): string | undefined => refusalShape.fileErrno(error)?.errno;
export const effectSentence = (effect: Effect, words: Readonly<{ none: string; where: string }>): string => refusalShape.effectSentence(effect, words);
export const withoutNoneClaims = (text: string): string => refusalShape.withoutNoneClaims(text);
export const statesEffect = (text: string, effect: Effect): boolean => refusalShape.statesEffect(text, effect);
/**
 * f22 step 6 (MR-193): a caught error's closed cause, for a refusal's text: its own code token (an engine code, an errno), else
 * its class name ("SyntaxError"), else "error". Never its message.
 */
export function causeToken(error: unknown): string {
  const code = refusalShape.ownToken(error, "code", 64);
  if (code !== undefined) return code;
  const name = error instanceof Error ? refusalShape.ownData(error, "name") ?? error.name : undefined;
  return typeof name === "string" && /^[A-Z][A-Za-z]{2,40}$/.test(name) ? name : "error";
}

/**
 * MR-185 applied to the irontrellis command (MR-190 item 2): a path a refusal names is a named field, rendered on its own line
 * as a quoted value (text) or under error.fields (--json), never inside the sentence. A CliError carries its fields as an own,
 * non-enumerable data property (withFields); an engine error's path-carrying detail keys are fields too.
 */
export function withFields<E extends object>(error: E, fields: Readonly<Record<string, string | undefined>>): E {
  const kept = Object.fromEntries(Object.entries(fields).filter((e): e is [string, string] => typeof e[1] === "string"));
  if (Object.keys(kept).length === 0 || Object.hasOwn(error, "refusalFields")) return error;
  Object.defineProperty(error, "refusalFields", { value: Object.freeze(kept), enumerable: false });
  return error;
}
/**
 * A new key file that the command made and leaves there, and what to do with it: said before the code's own next step. Kept beside the
 * error, because Core's errors are frozen and take no field.
 */
const keptKeys = new WeakMap<object, Readonly<{ keyFile: string; step: string }>>();
export function withKeptKey(error: unknown, keyFile: string, step: string): unknown {
  if (error !== null && typeof error === "object") keptKeys.set(error, Object.freeze({ keyFile, step }));
  return error;
}
export const keptKeyOf = (error: unknown): Readonly<{ keyFile: string; step: string }> | undefined => (error !== null && typeof error === "object" ? keptKeys.get(error) : undefined);
/** The detail keys of engine errors that carry a path (they are fields, never sentence text). */
// MR-491: a signer failure names the key reference FILE (referencePath), never the socket or address in it.
export const CONTEXT_PATH_KEYS = Object.freeze(["pinPath", "anchorLogPath", "lockPath", "witnessPath", "keyPath", "nextKeyFile", "plan", "journal", "referencePath"] as const);
export function fieldsOf(error: unknown, context: unknown): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  const own = refusalShape.ownData(error, "refusalFields");
  if (own !== null && typeof own === "object") for (const [k, v] of Object.entries(own)) if (/^[a-zA-Z]{1,40}$/.test(k) && typeof v === "string") out[k] = v;
  for (const k of CONTEXT_PATH_KEYS) { const v = refusalShape.ownData(context, k); if (typeof v === "string" && out[k] === undefined) out[k] = v; }
  return out;
}
