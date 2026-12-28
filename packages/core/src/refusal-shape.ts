/**
 * f22 step 2 (LAYER-DESIGN-02 §2 "Shared helpers", §3, §7; MR-175): pure helpers for the public refusal layer of the
 * commands. Not a public API: reached only through the internal Gateway bridge (internal-memory-gateway.ts, one runtime
 * symbol, refusalShape). Every reader here takes own data properties only: no accessor, Proxy trap or inherited property
 * runs, and nothing reads an error's message.
 *
 * The effect of a refusal (none | possible | recorded) is an internal field only (MR-175): a surface prints the sentence
 * effectSentence() gives for it, never the token.
 */
import { types } from "node:util";

/** What a refused command may have changed: an internal field, rendered only as a sentence (MR-175). */
export type RefusalEffect = "none" | "possible" | "recorded";
/** One row of a refusal table (route C/E): the default next step and effect for a code. */
export type RefusalRow = Readonly<{ nextStep: string; effect: RefusalEffect }>;

/** An own data property of an ordinary object, or undefined (never an accessor, a Proxy or an inherited value). */
function ownData(value: unknown, key: string): unknown {
  if (value === null || typeof value !== "object" || types.isProxy(value)) return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor !== undefined && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}
/** A closed reason token: upper-case letters, digits and underscores, starting with a letter, at most `max` characters. */
function isToken(value: unknown, max = 40): value is string {
  return typeof value === "string" && value.length <= max && /^[A-Z][A-Z0-9_]*$/.test(value);
}
/** An own data property that is a closed token, or undefined. */
function ownToken(value: unknown, key: string, max = 40): string | undefined {
  const found = ownData(value, key);
  return isToken(found, max) ? found : undefined;
}

/** §7: the one closed errno list a public refusal may name; every other errno is OTHER. */
export const FILE_ERRNO = Object.freeze(["ENOENT", "EACCES", "EPERM", "EISDIR", "ENOTDIR", "ELOOP", "EMFILE", "ENFILE", "ENOSPC", "EIO", "EROFS", "EBUSY"] as const);
export type FileErrno = (typeof FILE_ERRNO)[number] | "OTHER";
const FILE_ERRNO_SET: ReadonlySet<string> = new Set(FILE_ERRNO);
/** Codes that are system errno names when they reach an output step as a code (a raw fs error, or one that explained() kept). */
const ERRNO_CODES: ReadonlySet<string> = new Set([...FILE_ERRNO, "EEXIST", "EAGAIN", "EINVAL", "ENAMETOOLONG", "EXDEV", "ENOTEMPTY", "EDQUOT", "EFBIG",
  "ETIMEDOUT", "ESPIPE", "EBADF", "ENXIO", "ENODEV", "ETXTBSY", "EOVERFLOW", "ECONNREFUSED", "ECONNRESET", "EPIPE", "ENOTSUP", "EOPNOTSUPP", "ESTALE", "ENOMEM"]);
/** The closed errno token for a code: one of FILE_ERRNO, or OTHER. */
function errnoReason(code: unknown): FileErrno {
  return typeof code === "string" && FILE_ERRNO_SET.has(code) ? code as FileErrno : "OTHER";
}
/** Plain words for each closed errno (never the system's own text). */
export const ERRNO_TEXT: Readonly<Record<FileErrno, string>> = Object.freeze({
  ENOENT: "it does not exist", EACCES: "permission was denied", EPERM: "the operation was not permitted", EISDIR: "it is a directory",
  ENOTDIR: "a part of its path is not a directory", ELOOP: "it is a symbolic link, which is refused", EMFILE: "this process has too many open files",
  ENFILE: "the system has too many open files", ENOSPC: "the disk is full", EIO: "the disk reported an input/output error", EROFS: "it is on a read-only file system",
  EBUSY: "it is busy", OTHER: "the system refused the file operation",
});
/** A system file error by shape: an own string code that is an errno name, with an own syscall or errno field, or any error
 * whose own code is an errno name (explained() keeps the code on a GatewayError). Its own path, when a string, is returned
 * for the output step to match against the command's named inputs; it is never printed. */
function fileErrno(error: unknown): Readonly<{ errno: FileErrno; path?: string }> | undefined {
  if (error === null || typeof error !== "object" || types.isProxy(error)) return undefined;
  const code = ownData(error, "code");
  if (typeof code !== "string" || !ERRNO_CODES.has(code)) return undefined;
  const path = ownData(error, "path");
  return Object.freeze({ errno: errnoReason(code), ...(typeof path === "string" ? { path } : {}) });
}

/** §3 (MR-175): the sentence that states a refusal's effect. none: "Nothing was <verb>."; possible: "Some files may have been
 * written; check <where>."; recorded: "The change was recorded." */
function effectSentence(effect: RefusalEffect, words: Readonly<{ none?: string | undefined; where?: string | undefined }> = {}): string {
  if (effect === "recorded") return "The change was recorded.";
  if (effect === "possible") return `Some files may have been written; check ${words.where ?? "what was done before running the command again"}.`;
  return words.none ?? "Nothing was changed.";
}
/** A sentence that says nothing happened ("Nothing was deleted and no call is sent.", "nothing was replaced"). */
const NONE_CLAIM = /^(?:nothing (?:was|is|has been) [a-z]+|no [a-z]+ (?:was|is) (?:created|written|changed|recorded|sent|dispatched|deleted|packed))\b/i;
/** f22 MR-190: what withoutNoneClaims removes: the claims above, and "nothing of <x> was <verbed>" / "no <thing> was signed". */
const NONE_STRIP = /^(?:nothing (?:of [^;.]+ )?(?:was|is|has been) [a-z]+|no [a-z]+ (?:was|is) (?:created|written|changed|recorded|sent|dispatched|deleted|packed|signed))\b/i;
/** The text without its sentences that say nothing happened: used where the effect is possible or recorded, so a site's
 * "Nothing was deleted." can never stand beside a write that may have happened. A clause after "; " is dropped alone. */
function withoutNoneClaims(text: string): string {
  // Sentences end at ". " (or "; " for a clause) before the next word: "2.4", "x.json" and "..." never split a sentence.
  const sentences = text.split(/(?<=[.!?])\s+(?=\S)/);
  let changed = false;
  const kept: string[] = [];
  for (const sentence of sentences) {
    const clauses = sentence.split(/;\s+/);
    const remaining = clauses.filter((clause) => !NONE_STRIP.test(clause.trim()));
    if (remaining.length === clauses.length) { kept.push(sentence); continue; }
    changed = true;
    if (remaining.length === 0) continue;
    let joined = remaining.join("; ").trim();
    if (!/[.!?]$/.test(joined)) joined += ".";
    kept.push(joined);
  }
  return changed ? kept.join(" ").trim() : text;
}
/** Whether the text already carries a sentence of this effect (so the output step adds none). */
function statesEffect(text: string, effect: RefusalEffect): boolean {
  if (effect === "recorded") return /\b(the change was recorded|is recorded|was recorded|stays recorded|stay recorded)\b/i.test(text);
  if (effect === "possible") return /\b(some files may have been written|may have (been )?committed|may have reached|may or may not be complete|is not complete|was not confirmed)\b/i.test(text);
  return text.split(/(?<=\.)\s+|;\s+/).some((part) => NONE_CLAIM.test(part.trim()));
}

// Only these literals may appear in the operator line. Never stringify an exception.
const ACCESS_CODES = ["ACCESS_NOT_CURRENT", "CLOCK_AHEAD_OF_READER", "CLOCK_INVALID", "RUNTIME_NOT_CURRENT",
  "UPSTREAM_UNAVAILABLE", "WITNESS_INVALID_RESPONSE", "WITNESS_SPLIT_VIEW", "WITNESS_UNAVAILABLE",
  "READ_UNAVAILABLE", "INVALID_INPUT", "OUTPUT_LIMIT_EXCEEDED",
  "ROLLBACK_DETECTED", "HISTORY_IDENTITY_MISMATCH", "HISTORY_CONFLICT"] as const;

function accessClass(error: unknown): string {
  if (error === null || typeof error !== "object" || types.isProxy(error) || !types.isNativeError(error)) return "Other";
  const prototype = Object.getPrototypeOf(error);
  if (prototype === TypeError.prototype) return "TypeError";
  if (prototype === RangeError.prototype) return "RangeError";
  if (prototype === SyntaxError.prototype) return "SyntaxError";
  if (prototype === ReferenceError.prototype) return "ReferenceError";
  return "Error";
}

function accessNotice(source: "core" | "gateway", stage: string, code: unknown, error: unknown): string {
  const inner = ACCESS_CODES.find(item => item === code) ?? "UNLISTED";
  return JSON.stringify({ notice: "ACCESS_NOT_CURRENT", source, stage, inner,
    ...(inner === "UNLISTED" ? { class: accessClass(error) } : {}) }) + "\n";
}

/** The one runtime symbol of this module on the internal bridge. */
export const refusalShape = Object.freeze({ accessNotice, ownData, ownToken, isToken, FILE_ERRNO, ERRNO_TEXT, errnoReason, fileErrno, effectSentence, withoutNoneClaims, statesEffect });
