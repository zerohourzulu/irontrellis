/**
 * Bounded data helpers shared by every gateway module: closed-record checks,
 * canonical hashing, and private-file I/O (0600 files in 0700 directories,
 * read through O_NOFOLLOW, written create-exclusive and fsynced).
 */
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { types } from "node:util";
import { CanonicalError, captureValue, hashCanonical, hashAlgorithmForDomain, type ContentHash } from "@ramex-labs/irontrellis";
import { openNewFileAtName, ownerOnlyModeEnforced, windowsInoExact } from "@ramex-labs/irontrellis/platform";
import { dedicatedRead, permissionSnapshotLimit, refusalShape } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { parseStrictJson } from "./strict-json.ts";
import { computedCode, type GatewayCodeArg } from "./gateway-codes.ts";

export type HashAlgorithm = "keccak256" | "sha256";
export type Json = Readonly<Record<string, unknown>>;

/**
 * Every refusal the gateway raises carries a stable upper-case code. `detail`
 * is an optional operator-facing sentence (why a file or setting was refused);
 * it names settings and limits, never configuration values or payloads, and
 * is printed only by the command-line tools, never returned to an MCP client.
 */
export class GatewayError extends Error {
  /** f22 step 6: typed as GatewayCodeArg in the constructor (a closed literal, or a computedCode() site the scan lists). */
  readonly code: string;
  readonly mayHaveCommitted: boolean;
  readonly detail: string | undefined;
  /** The reason the specification gives under the code, as in `TRUST_ROOT_INVALID {reason: …}` (KNOWN-ISSUES 86); undefined where it names none. */
  readonly reason: string | undefined;
  /** Protocol filename for packed findings whose historical detail only names the sequence. */
  declare readonly packedFile?: string;
  constructor(code: GatewayCodeArg, mayHaveCommitted = false, detail?: string, reason?: string, packedFile?: string) {
    super(code);
    this.name = "GatewayError";
    this.code = code;
    this.mayHaveCommitted = mayHaveCommitted;
    this.detail = detail;
    this.reason = reason;
    if (packedFile !== undefined) this.packedFile = packedFile;
  }
}
/**
 * f22 §6, one cause-chain rule (LAYER-DESIGN-02 §6; MR-170, MR-173): a wrapper keeps the cause it wraps as `inner`, an own,
 * non-enumerable data property {code, reason?, lift}, always the innermost closed pair (a wrapper of a wrapper keeps the first
 * cause). It replaces the narrow packedReason (data.ts) and packedCode (snapshot2.ts) of 09ccee00. `lift` says what the public
 * form shows: "transparent", the inner code as the reason (inspect's packedUnavailable); "wrapping", the wrapper's own code
 * with the inner pair as errorReason (snapshot2's verify wrapper, explained(), mcp-gateway setup and start). The thrown code,
 * reason and detail are unchanged; only the output steps read `inner`, through innerOf (own data only, never a Proxy).
 */
export type InnerCause = Readonly<{ code: string; reason?: string; lift: "transparent" | "wrapping" }>;
export function innerOf(error: unknown): InnerCause | undefined {
  const inner = refusalShape.ownData(error, "inner");
  const code = refusalShape.ownToken(inner, "code", 64), reason = refusalShape.ownToken(inner, "reason", 64), lift = refusalShape.ownData(inner, "lift");
  if (code === undefined || (lift !== "transparent" && lift !== "wrapping")) return undefined;
  return Object.freeze({ code, ...(reason === undefined ? {} : { reason }), lift });
}
/** The closed pair of an error: its code and its subreason (a GatewayError's reason, or a Core error's detail.reason). */
export function causeOf(error: unknown): Readonly<{ code: string; reason?: string }> | undefined {
  const nested = innerOf(error);
  if (nested !== undefined) return Object.freeze({ code: nested.code, ...(nested.reason === undefined ? {} : { reason: nested.reason }) });
  const code = refusalShape.ownToken(error, "code", 64);
  if (code === undefined) return undefined;
  const reason = error instanceof GatewayError ? refusalShape.ownToken(error, "reason", 64) : refusalShape.ownToken(refusalShape.ownData(error, "detail"), "reason", 64);
  return Object.freeze({ code, ...(reason === undefined ? {} : { reason }) });
}
/** Attach `cause`'s innermost closed pair to `wrapper` as its inner cause (§6). A cause with no closed code adds nothing. */
export function withInner<T extends object>(wrapper: T, cause: unknown, lift: InnerCause["lift"]): T {
  const pair = causeOf(cause);
  if (pair !== undefined) Object.defineProperty(wrapper, "inner", { value: Object.freeze({ ...pair, lift }) });
  return wrapper;
}
/** MR-167/MR-170 (f22): inspect and the gateway's record lookup wrap a loader finding as STORAGE_UNAVAILABLE {<loader code>}.
 * The wrapper is transparent (§6): the public form names the loader's own pair (for example PACK_TAMPERED {PRUNE_UNAUTHORIZED},
 * PACK_INVALID), as snapshot does for the same file. The thrown code and reason are unchanged.
 */
export function packedUnavailable(error: GatewayError): GatewayError {
  // MR-185: the cause's named path fields stay on the wrapper.
  return withFields(withInner(new GatewayError("STORAGE_UNAVAILABLE", false, error.detail, error.code, error.packedFile), error, "transparent"), fieldsOf(error));
}
/** Keep the measured counts separate from the API detail used by existing callers. */
export function historySizeError(bytes: bigint | number, limit: number): GatewayError {
  const error = new GatewayError("PRIVATE_FILE_TOO_LARGE", false, `the history is ${bytes} bytes; its format's limit is ${limit}`);
  return Object.defineProperties(error, {historyBytes: {value: BigInt(bytes)}, historyLimit: {value: limit}});
}
export const fail = (code: GatewayCodeArg, detail?: string, reason?: string): never => { throw new GatewayError(code, false, detail, reason); };
/**
 * f22, MR-185 (the Coordinator's ruling 2026-11-29T16:35:36Z): a path an authored detail would name goes in a named field
 * instead, so the detail itself is path-free. The fields are an own, non-enumerable data property {name: value} of the
 * error (names from REFUSAL_FIELD_NAMES only), and each output step renders them as their own quoted JSON values beside the
 * detail (fieldsOf): the operator keeps the full path, and the judged text is the authored detail alone.
 */
export const REFUSAL_FIELD_NAMES = Object.freeze(["path", "target", "storageDirectory", "leaseDirectory"] as const);
export type RefusalFields = Partial<Record<(typeof REFUSAL_FIELD_NAMES)[number], string>>;
export function withFields<E extends object>(error: E, fields: RefusalFields): E {
  if (Object.keys(fields).length === 0 || Object.hasOwn(error, "refusalFields")) return error;
  Object.defineProperty(error, "refusalFields", { value: Object.freeze({ ...fields }), enumerable: false, configurable: false, writable: false });
  return error;
}
/**
 * The next step of one refusal where its site knows better than the code's row what to do (a file mode, a key file's form): a
 * fixed sentence of this package, never file content. Own, non-enumerable data, printed only on the operator's side
 * (refusal-complete.ts); publicError never reads it, so an MCP client is told nothing new.
 */
export function withOperatorStep<E extends object>(error: E, step: string | undefined): E {
  if (step !== undefined && !Object.hasOwn(error, "operatorStep")) Object.defineProperty(error, "operatorStep", { value: step });
  return error;
}
export function operatorStepOf(error: unknown): string | undefined {
  const step = refusalShape.ownData(error, "operatorStep");
  return typeof step === "string" ? step : undefined;
}
/** PROFILE_MISMATCH's sentences and steps that more than one command prints. */
export const PROFILE_DOMAIN = 'the "domain" in gateway.json is not the one the history was created with';
export const PROFILE_HISTORY = 'the history is not the one "historyId" in gateway.json names';
/** By Core's detail.mismatch (owner.ts profileMismatch): the part that does not fit. Fixed text here, so no caught message is passed on. */
export const PROFILE_SENTENCES: Readonly<Record<string, string>> = Object.freeze({
  POLICY_VERSION: "the history's policy version is not one this release writes to",
  DOMAIN: "the configured domain is not the one the history was created with",
  CREATION: "the history holds only the first record of its creation, so it names no owner yet: its creation was not finished, or the file was cut back to it",
  OWNER: "the configured owner is not the owner the history was created with",
  FORMAT: "the history is not in format 2, which a gateway needs",
  ADAPTER_EDITION: "the history was not created for a gateway: its adapter edition has no attempt duties",
});
/** By the same cause: what to do about it in gateway.json. */
export const PROFILE_STEPS: Readonly<Record<string, string>> = Object.freeze({
  DOMAIN: 'Set "domain" in gateway.json to the domain in the first record of the history, or name the history this gateway serves, then start the gateway again.',
  OWNER: 'Set "owner" in gateway.json to the owner the history was created with, or name the history this gateway serves, then start the gateway again.',
  ADAPTER_EDITION: "Name a history that was made for a gateway: irontrellis-mcp-gateway create <new-folder> makes one with the whole case, irontrellis init --for gateway makes one alone. Without that switch irontrellis init makes a history for the hook and the command line, which a gateway cannot serve.",
});
export const OWNER_ONLY_FILE_STEP = "Make that file readable and writable by its owner only (chmod 600 <file>), then run the command again.";
/** check() with the path as a named field (MR-185): the detail names no path. */
export function checkAt(ok: unknown, code: GatewayCodeArg, fields: RefusalFields, detail: string, reason?: string): asserts ok {
  if (!ok) throw withFields(new GatewayError(code, false, detail, reason), fields);
}
/** The named fields of a refusal (own data only, string values only, known names only); {} when it has none. */
export function fieldsOf(error: unknown): RefusalFields {
  const fields = refusalShape.ownData(error, "refusalFields");
  const out: Record<string, string> = {};
  for (const name of REFUSAL_FIELD_NAMES) {
    const value = refusalShape.ownData(fields, name);
    if (typeof value === "string") out[name] = value;
  }
  return out;
}
export function check(ok: unknown, code: GatewayCodeArg = "INVALID_INPUT", detail?: string, reason?: string): asserts ok {
  if (!ok) fail(code, detail, reason);
}
export const codeOf = (error: unknown): string | undefined =>
  error !== null && typeof error === "object" && typeof (error as { code?: unknown }).code === "string" ? (error as { code: string }).code : undefined;

const ERRNO: Readonly<Record<string, string>> = {
  ENOENT: "does not exist", EACCES: "permission denied", EPERM: "operation not permitted", ELOOP: "is a symbolic link (refused)",
  ENOTDIR: "a component of the path is not a directory", EISDIR: "is a directory", EEXIST: "already exists", EROFS: "is on a read-only file system",
};
const JSON_ERRORS: Readonly<Record<string, string>> = {
  INVALID_JSON: "is not valid JSON", INVALID_UTF8: "is not valid UTF-8", DUPLICATE_KEY: "has a duplicate key", INVALID_JSON_NUMBER: "has a non-finite number",
  JSON_BYTES_EXCEEDED: "is too large", JSON_NODES_EXCEEDED: "has too many values", JSON_DEPTH_EXCEEDED: "is nested too deeply",
};
/** One operator-facing sentence for a refusal: the gateway's own detail, a file-system or JSON cause, or the code. Bounded to 300 characters. */
export function describeError(error: unknown): string {
  const code = codeOf(error);
  let text: string;
  if (error instanceof GatewayError) text = error.detail ?? error.code;
  else if (code !== undefined && ERRNO[code] !== undefined) text = ERRNO[code]!;
  else if (code !== undefined && JSON_ERRORS[code] !== undefined) text = JSON_ERRORS[code]!;
  else if (code !== undefined && error instanceof Error && error.message !== code) text = `${code}: ${error.message}`;
  else text = code ?? (error instanceof Error ? error.message : "unknown error");
  // SPEC-HEAP-SELF-RAISE-05 R29: the heap refusal is one text across the CLI, this command and the hook, and its last sentence
  // is the next step, so it is never cut. It is built only from figures (sizes, limits, a flag name), never from input text, and
  // stays under 1 KiB.
  if (error instanceof GatewayError && error.code === "OWNER_WRITE_HEAP_TOO_SMALL" && text.length <= 1024) return text;
  return text.length > 300 ? text.slice(0, 297) + "..." : text;
}
/** Run `step` and re-raise any failure as a GatewayError keeping its code, with `label` prefixed to the detail. */
export function explained<T>(label: string, step: () => T): T {
  // f22 §6: a wrapping wrapper; the cause's subreason stays reachable as errorReason (inner), the code is unchanged.
  // MR-185: the cause's named path fields stay on the wrapper (the operator keeps the path; the detail names none).
  try { return step(); } catch (error) { throw withOperatorStep(withFields(withInner(new GatewayError(computedCode(codeOf(error) ?? "INVALID_INPUT"), false, `${label} ${describeError(error)}`), error, "wrapping"), fieldsOf(error)), operatorStepOf(error)); }
}

/**
 * Whether assigning `key` on a fresh copy whose prototype is `proto` creates an own data field and runs no code (Astra-Sec
 * B3-ARRAY-GUARD-01): a null prototype; Object.prototype (its own prototype is immutably null); or Array.prototype while its
 * prototype is still Object.prototype. The topology is read with Object.getPrototypeOf only, which runs no trap on these
 * ordinary objects; only then may `in` look, and only along that standard chain. Anything else (a Proxy or other object
 * placed above Array.prototype) is never touched by `in` or by assignment: the field is defined instead.
 */
function assignable(proto: object | null, key: string | number): boolean {
  if (proto === null) return true;
  if (proto === Object.prototype) return !(key in Object.prototype);
  if (proto === Array.prototype) return Object.getPrototypeOf(Array.prototype) === Object.prototype && !(key in Array.prototype);
  return false;
}
/** An own data field, assigned only where `assignable` says that runs no code; defined otherwise. */
export function defineField(target: object, key: string | number, value: unknown): void {
  if (assignable(Object.getPrototypeOf(target), key)) (target as Record<string | number, unknown>)[key] = value;
  else Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}
/** Copy `input` from own data descriptors only (no accessors, proxies, symbol keys, cycles or exotic shapes) within bounds; the copy is frozen. */
export function captureData(input: unknown, maxBytes = 131072, maxNodes = 8192, maxDepth = 24, output?: "permission"): unknown {
  let nodes = 0;
  const ancestors = new Set<object>();
  const copy = (value: unknown, depth: number): unknown => {
    const within = ++nodes <= maxNodes && depth <= maxDepth;
    if (!within && output === "permission") permissionSnapshotLimit();
    check(within);
    if (value === null || ["string", "number", "bigint", "boolean"].includes(typeof value)) return value;
    check(typeof value === "object" && !types.isProxy(value) && !ancestors.has(value));
    const array = Array.isArray(value), proto = Object.getPrototypeOf(value);
    check(array ? proto === Array.prototype : proto === Object.prototype || proto === null);
    const keys = Reflect.ownKeys(value);
    check(keys.length <= maxNodes && keys.every((key) => typeof key === "string"));
    ancestors.add(value);
    try {
      if (array) {
        const length = Object.getOwnPropertyDescriptor(value, "length");
        check(length !== undefined && Object.hasOwn(length, "value") && Number.isSafeInteger(length.value) && length.value >= 0 && length.value <= maxNodes && keys.length === length.value + 1);
        const result: unknown[] = [];
        for (let i = 0; i < (length.value as number); i++) {
          const d = Object.getOwnPropertyDescriptor(value, String(i));
          check(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
          defineField(result, i, copy(d.value, depth + 1));
        }
        return result;
      }
      const result: Record<string, unknown> = {};
      for (const key of keys as string[]) {
        const d = Object.getOwnPropertyDescriptor(value, key);
        check(d !== undefined && d.enumerable && Object.hasOwn(d, "value"));
        defineField(result, key, copy(d.value, depth + 1));
      }
      return result;
    } finally {
      ancestors.delete(value);
    }
  };
  const copied = copy(input, 0);
  try { return captureValue(copied, { maxTotalBytes: maxBytes, maxDepth }); }
  catch (error) {
    if (output === "permission" && error instanceof CanonicalError && error.limit) permissionSnapshotLimit();
    return fail("INVALID_INPUT");
  }
}
/** Capture plain data within the gateway's bounds (128 KiB, 8,192 nodes, depth 24). */
export const data = <T = unknown>(value: unknown): T => captureData(value) as T;
/** Canonical hash of captured data (sha256 unless the domain selects keccak). */
export const hash = (value: unknown, algorithm: HashAlgorithm = "sha256"): ContentHash => hashCanonical(data(value), algorithm);
export const algorithmFor = (domain: unknown): HashAlgorithm => hashAlgorithmForDomain(domain as Readonly<{ protocol?: unknown }>);
export const same = (a: unknown, b: unknown): boolean => hash(a) === hash(b);

/** A plain object with exactly the required keys plus a subset of the optional ones. */
export function exact<T extends Json = Json>(value: unknown, required: readonly string[], optional: readonly string[] = []): T {
  check(value !== null && typeof value === "object" && !Array.isArray(value), "INVALID_INPUT", "must be a JSON object");
  const keys = Object.keys(value as object);
  const missing = required.find((k) => !Object.hasOwn(value as object, k));
  check(missing === undefined, "INVALID_INPUT", `is missing the required field "${missing}"`);
  const unknown = keys.find((k) => !required.includes(k) && !optional.includes(k));
  check(unknown === undefined, "INVALID_INPUT", `has an unknown field "${String(unknown).slice(0, 64)}"`);
  return value as T;
}
/**
 * A-185.6: a path field of gateway.json (`historyFile`, `keyFile`, `connector.keyFile`, `storage`): a non-empty string without
 * NUL or other control characters, at most 4,096 UTF-8 bytes. One validator for `setup` and the loader, never `id()`.
 */
export function pathField(value: unknown): string {
  check(typeof value === "string" && value.length > 0 && Buffer.byteLength(value, "utf8") <= 4096 && !/[\u0000-\u001f\u007f]/u.test(value));
  return value;
}
/** A bounded identifier: 1–128 characters without control characters. */
export function id(value: unknown): string {
  check(typeof value === "string" && value.length > 0 && value.length <= 128 && !/[\u0000-\u001f\u007f]/u.test(value));
  return value;
}
/** Owner-only permission bits; always true on Windows, whose mode bits are synthetic (the ACL protects the file there: docs/PLATFORMS.md §3). */
export const isPrivateMode = (mode: number): boolean => !ownerOnlyModeEnforced() || (mode & 0o077) === 0;
const octal = (mode: number): string => "0" + (mode & 0o777).toString(8).padStart(3, "0");
/** Why a file is not a private single-link regular file, or undefined when it is. */
function privateFileProblem(s: ReturnType<typeof fstatSync>, maximum: number): [code: string, detail: string] | undefined {
  if (!s.isFile()) return ["PRIVATE_FILE_INVALID", "is not a regular file"];
  if (s.nlink !== 1) return ["PRIVATE_FILE_INVALID", `has ${s.nlink} hard links; it must have exactly one`];
  if (!isPrivateMode(Number(s.mode))) return ["PRIVATE_FILE_INVALID", `has mode ${octal(Number(s.mode))}; it must be owner-only (0600)`];
  if (Number(s.size) > maximum) return ["PRIVATE_FILE_TOO_LARGE", `is ${s.size} bytes; the limit is ${maximum} bytes`];
  return undefined;
}
/** Raw fs errors (ENOENT, ELOOP, …) propagate with their code: callers branch on them, and `describeError` explains them. */
// f21 round 3: `forSync` on Windows opens for reading and writing, because Windows flushes a file only through a descriptor
// that may write to it (FlushFileBuffers; a read-only descriptor's fsync fails EPERM there). Nothing is written through it.
const openPrivate = (path: string, forSync = false): number => openSync(path, (forSync && process.platform === "win32" ? constants.O_RDWR : constants.O_RDONLY) | constants.O_NOFOLLOW | constants.O_NONBLOCK);

/** An existing, canonical, owner-only directory. */
export function privateDirectory(value: string): string {
  const path = resolve(value);
  let s;
  try { s = lstatSync(path); } catch (error) { throw withFields(new GatewayError("STORAGE_UNAVAILABLE", false, `the directory ${describeError(error)}`), { path }); }
  checkAt(s.isDirectory(), "STORAGE_UNAVAILABLE", { path }, "the directory is not a directory");
  checkAt(realpathSync(path) === path, "STORAGE_UNAVAILABLE", { path }, "the directory is not a canonical path (it is or passes through a symbolic link)");
  checkAt(isPrivateMode(s.mode), "STORAGE_UNAVAILABLE", { path }, `the directory has mode ${octal(s.mode)}; it must be owner-only (0700)`);
  return path;
}
/** Read one owner-only regular file (no links, single hard link, unchanged while read) as strict JSON. */
export function readPrivate<T = unknown>(path: string, maximum = 131072, maxNodes = 8192): T {
  const fd = openPrivate(path);
  try {
    const s = fstatSync(fd), problem = privateFileProblem(s, maximum);
    if (problem !== undefined) throw withOperatorStep(new GatewayError("STORAGE_UNAVAILABLE", false, problem[1]), s.isFile() && s.nlink === 1 && !isPrivateMode(s.mode) ? OWNER_ONLY_FILE_STEP : undefined);
    // MR-267: the name is compared with the open file by exact (bigint) identity
    const held = fstatSync(fd, { bigint: true });
    const bytes = dedicatedRead(readFileSync(fd)), after = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    check(BigInt(bytes.length) === held.size && after.size === held.size && after.mtimeNs === held.mtimeNs && after.ctimeNs === held.ctimeNs &&
      named.ino === held.ino && named.dev === held.dev && windowsInoExact(held.dev, held.ino) && !named.isSymbolicLink(), "STORAGE_UNAVAILABLE", "changed while being read");
    return parseStrictJson(bytes, { maxBytes: maximum, maxDepth: 24, maxNodes }) as T;
  } finally {
    closeSync(fd);
  }
}
/** fsyncs a directory; skipped on Windows, which cannot open a directory for fsync (NTFS journals directory changes). */
export function syncDirectory(path: string): void {
  if (process.platform === "win32") return;
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
/** Create-exclusive, 0600, fsynced file and directory. Throws EEXIST (as `code`) when the path exists. */
export function durableCreate(path: string, value: unknown, indent?: number): void {
  const bytes = Buffer.from(indent === undefined ? JSON.stringify(data(value)) : `${JSON.stringify(data(value), null, indent)}\n`);
  check(bytes.length <= 131072, "STORAGE_UNAVAILABLE");
  // Batch 15: O_NOFOLLOW does not exist on Windows, where an exclusive create follows a link at the name; the opened file must be the file at the name.
  const fd = openNewFileAtName(path, 0o600, (constants.O_NOFOLLOW as number | undefined) ?? 0);
  // Batch 15 (Astra's implementation review point 4): a write or fsync failure is the primary error; a close that fails after it
  // is secondary and never replaces it. The file is kept (design-03 section 3c).
  try { writeFileSync(fd, bytes); fsyncSync(fd); } catch (error) { try { closeSync(fd); } catch { /* secondary */ } throw error; }
  closeSync(fd);
  syncDirectory(dirname(path));
}
/** Re-establish durability after an earlier create or sync may have failed. */
export function syncPrivateFileAndDirectory(path: string): void {
  const fd = openPrivate(path, true);
  try {
    const problem = privateFileProblem(fstatSync(fd), 131072);
    check(problem === undefined, "STORAGE_UNAVAILABLE", problem?.[1]);
    // MR-267: exact (bigint) identity before and after the sync, and of the name
    const before = fstatSync(fd, { bigint: true });
    fsyncSync(fd);
    const after = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    check(before.ino === after.ino && before.dev === after.dev && before.size === after.size &&
      before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs &&
      named.ino === after.ino && named.dev === after.dev && windowsInoExact(after.dev, after.ino) && !named.isSymbolicLink(), "STORAGE_UNAVAILABLE", "changed while being synced");
  } finally { closeSync(fd); }
  syncDirectory(dirname(path));
}
/** Check, without reading it, that `path` is a private single-link regular file of at most `limit` bytes (PRIVATE_FILE_TOO_LARGE names both sizes). */
export function privateFileCheck(path: string, limit: number): void {
  const fd = openPrivate(path);
  try {
    const problem = privateFileProblem(fstatSync(fd), limit);
    if (problem !== undefined) throw withFields(new GatewayError(computedCode(problem[0]), false, `the file ${problem[1]}`), { path });
  } finally {
    closeSync(fd);
  }
}
/** Read the raw bytes of a private file (diagnostics and snapshots), refusing anything that changed while being read. */
export function privateFileBytes(path: string, limit: number): Buffer {
  return privateFileRead(path, limit).bytes;
}
/** privateFileBytes, plus the (dev, ino) of the file actually read: the identity to bind a later step to (B2 step 3 F2). */
/**
 * A file's exact identity, from BigInt stat fields (B2 step 3 F2, Astra-Sec 20261111T040224Z): device and inode numbers can
 * exceed 2^53 (a 64-bit NTFS file id), so a Number comparison could call two files equal; timestamps are nanoseconds.
 */
export type ExactIdentity = Readonly<{ dev: bigint; ino: bigint; nlink: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint }>;
export const exactIdentityOf = (s: Readonly<{ dev: bigint; ino: bigint; nlink: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint }>): ExactIdentity =>
  Object.freeze({ dev: s.dev, ino: s.ino, nlink: s.nlink, size: s.size, mtimeNs: s.mtimeNs, ctimeNs: s.ctimeNs });
/**
 * The fields that decide "this is still the file this transaction created" before an unlink: the same file (dev, ino) with
 * unchanged content (size, mtimeNs), as BigInt. Link count and ctime are left out only here, because the transaction's
 * own link and unlink calls change them.
 */
export const OWNED_FIELDS: readonly (keyof ExactIdentity)[] = Object.freeze(["dev", "ino", "size", "mtimeNs"]);
/** Equality of the named exact-identity fields (all of them by default), compared as BigInt. */
export const sameFile = (a: ExactIdentity, b: ExactIdentity, fields: readonly (keyof ExactIdentity)[] = ["dev", "ino", "nlink", "size", "mtimeNs", "ctimeNs"]): boolean =>
  fields.every((f) => a[f] === b[f]);
export function privateFileRead(path: string, limit: number): Readonly<{ bytes: Buffer; exact: ExactIdentity }> {
  const fd = openPrivate(path);
  try {
    const problem = privateFileProblem(fstatSync(fd), limit); // the file-kind, link-count, mode and size policy
    if (problem !== undefined) throw withFields(new GatewayError(computedCode(problem[0]), false, `the file ${problem[1]}`), { path });
    // Stability is decided on exact BigInt identities only (Astra-Sec 20261111T041155Z): the descriptor before and after the
    // read, and the name after it, must be the same file in all six fields, and the bytes read must be its whole size.
    const before = exactIdentityOf(fstatSync(fd, { bigint: true }));
    const bytes = dedicatedRead(readFileSync(fd));
    const after = exactIdentityOf(fstatSync(fd, { bigint: true })), namedStat = lstatSync(path, { bigint: true });
    // MR-185: the path is a named field, not part of the detail.
    if (!(!namedStat.isSymbolicLink() && sameFile(after, before) && sameFile(exactIdentityOf(namedStat), before) && before.size === BigInt(bytes.length))) {
      throw withFields(new GatewayError("FILE_CHANGED", false, "the file changed while being read"), { path });
    }
    return Object.freeze({ bytes, exact: before });
  } finally {
    closeSync(fd);
  }
}
