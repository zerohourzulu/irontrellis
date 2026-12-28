/**
 * MR-457: the Windows profile rule for owner-key references (H1 on Windows). Where file modes mean nothing (Windows), the key
 * loaders cannot refuse a reference another account planted beside a history by its mode or owner (MR-436). So there a
 * reference is used only when it, and every file it names (a vault-transit tokenFile and caFile), lies inside the current
 * account's own profile folder with no link, junction or network path on the way (windowsProfileRefusal below). Anything
 * else is refused (KEY_UNAVAILABLE, reason OUTSIDE_PROFILE) before a named file is read or a signer is contacted. Off Windows
 * nothing changes. Not under the rule (MR-457 record): an ssh-agent socket (on Windows a named pipe; the agent is sent only
 * the public key and the hash) and a command signer's program and arguments (run, not read and sent; normally under Program
 * Files) — the reference that names them is under it.
 */
import { TEST_ENV, TEST_HOOKS } from "#test-seams";
import { EngineError } from "../errors.ts";
import { closeSync, fstatSync, lstatSync, readFileSync, realpathSync, type BigIntStats } from "node:fs";
import { dirname, resolve as resolvePath } from "node:path";
import { openRegularFileSync, windowsFileRules, windowsInoExact, type PlatformOption } from "../platform.ts";
import { ownSeam } from "../seam-read.ts";
import { userInfo } from "node:os";
import type { SignerSpec } from "./registry.ts";

/** The options of `windowsProfileRefusal`: the platform (as in platform.ts) and, for tests, the profile folder. */
export type ProfileRuleOptions = PlatformOption & Readonly<{ homedir?: string }>;
/**
 * Why `path` fails the profile rule, in plain words, or undefined when it passes (always undefined off Windows): a network
 * (UNC) or device path (\\server\share, \\?\, \\.\); a symbolic link or junction at the path or a folder above it, or a component
 * that could not be checked (MR-463: custodyAncestry below, CLEAR only); a path Windows reports elsewhere (its final path differs: a link Node does not report,
 * a subst or mapped drive, a short name); or a final path that is not inside the profile folder's own final path
 * (os.userInfo().homedir; letter case ignored, at a separator). Nothing is read from the file.
 */
export function windowsProfileRefusal(path: string, options?: ProfileRuleOptions): string | undefined {
  if (!windowsFileRules(options)) return undefined;
  if (/^[\\/]{2}/.test(path)) return "is a network (UNC) or device path";
  const absolute = resolvePath(path);
  const ancestry = custodyAncestry(absolute);
  if (ancestry !== "CLEAR") return ANCESTRY_WHY[ancestry];
  let final: string;
  try { final = realpathSync.native(absolute); } catch { return "cannot be resolved to its final path"; }
  const fold = (p: string): string => resolvePath(p).toLowerCase();
  if (fold(final) !== fold(absolute)) return "is not where Windows reports it (a link or junction, a subst or mapped drive, or a short name on its path)";
  let home: string;
  try { home = realpathSync.native(options?.homedir ?? userInfo().homedir); } catch { return "cannot be compared with your profile folder (the profile folder cannot be resolved)"; }
  const top = fold(home).replace(/[\\/]+$/, "");
  const sep = /^[a-z]:\\/i.test(top) || top.includes("\\") ? "\\" : "/";
  if (!fold(final).startsWith(top + sep)) return `is outside your profile folder ${home}`;
  return undefined;
}

// ---------------------------------------------------------------- MR-463: the custody ancestry walk (CLEAR / LINK / UNKNOWN)
// The custody decision's own walk over a path and every folder above it (platform.ts windowsLinkOnPath is a diagnostic: it passes
// over a folder it cannot examine and answers "no link" when its depth runs out, so its "false" can mean "not checked"). Here each
// component is examined with lstat: a symbolic link or junction (as Node's lstat reports one) is LINK; a component that cannot be
// examined, a walk deeper than ANCESTRY_LIMIT components, or an unexpected type (the path itself not a regular file or a folder,
// a folder above it not a folder) is UNKNOWN. Only CLEAR passes; LINK and UNKNOWN refuse.
// MR-476: a component that cannot be examined does not end the walk: the folders above it are still examined, and a link or
// junction among them makes the answer LINK (Windows Redirection Guard: a junction a standard user made is not followed for that
// user, so everything below it fails with a raw errno such as UNKNOWN, while lstat of the junction itself still reads it). A junction Node does not report as a link
// (one to a volume-name path, probe P9) is caught by the final-path comparison instead.
export const ANCESTRY_LIMIT = 64;
export type CustodyAncestry = "CLEAR" | "LINK" | "UNKNOWN";
const ANCESTRY_WHY: Readonly<Record<Exclude<CustodyAncestry, "CLEAR">, string>> = Object.freeze({
  LINK: "is reached through a symbolic link or junction",
  UNKNOWN: "could not be checked for links or junctions on its path (a folder on it could not be examined, or the path is too deep)",
});
/** Tests (live seams): stands in for the walk's lstat (to make a component fail); undefined: node:fs lstatSync. */
let ancestryLstatForTests: ((path: string) => ReturnType<typeof lstatSync>) | undefined;
function setProfileAncestryLstatForTests(lstat: ((path: string) => ReturnType<typeof lstatSync>) | undefined): void { ancestryLstatForTests = lstat; }
ownSeam(TEST_HOOKS, "register")?.("setProfileAncestryLstatForTests", setProfileAncestryLstatForTests);
/** MR-463: CLEAR only when every component of `target` (absolute), from itself up to its root, was examined and none is a link. */
export function custodyAncestry(target: string): CustodyAncestry {
  let current = resolvePath(target), unexamined = false;
  for (let level = 0; level < ANCESTRY_LIMIT; level++) {
    let info: ReturnType<typeof lstatSync> | undefined;
    try { info = ancestryLstatForTests !== undefined ? ancestryLstatForTests(current) : lstatSync(current); } catch { info = undefined; }
    if (info === undefined) unexamined = true; // MR-476: not examined; the folders above it still are (a link there is LINK)
    else if (info.isSymbolicLink()) return "LINK";
    else if (!unexamined && (level === 0 ? !(info.isFile() || info.isDirectory()) : !info.isDirectory())) return "UNKNOWN";
    const up = dirname(current);
    if (up === current) return unexamined ? "UNKNOWN" : "CLEAR";
    current = up;
  }
  return "UNKNOWN"; // the depth limit ran out before the root: not every component was checked
}

/** MR-476: the errno of a raw file-system error (node:fs's own, with its syscall), or undefined for anything else (a refusal). */
export const rawFsErrno = (error: unknown): string | undefined => {
  const e = error as { code?: unknown; syscall?: unknown } | null;
  return e !== null && typeof e === "object" && typeof e.syscall === "string" && typeof e.code === "string" ? e.code : undefined;
};
/**
 * MR-476: a raw errno met on a path under the profile rule, as the rule's own answer (never an internal error): UNKNOWN, or
 * EPERM/EACCES where a link or junction lies on the path, is "reached through a symbolic link or junction" when one does
 * (custodyAncestry examines the folders above a component it could not examine), else "could not be checked". Undefined: another
 * errno (the caller's own "cannot be read", as before).
 */
export function profileErrnoRefusal(path: string, error: unknown): string | undefined {
  const errno = rawFsErrno(error);
  if (errno !== "UNKNOWN" && errno !== "EPERM" && errno !== "EACCES") return undefined;
  if (custodyAncestry(resolvePath(path)) === "LINK") return ANCESTRY_WHY.LINK;
  return errno === "UNKNOWN" ? ANCESTRY_WHY.UNKNOWN : undefined;
}

/** Tests (live seams only): "win32" applies the rule on any host; a folder stands in for the profile folder. */
export const PROFILE_RULE_PLATFORM_TEST_ENV = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM";
export const PROFILE_RULE_HOME_TEST_ENV = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";
const ruleOptions = (): ProfileRuleOptions | undefined => {
  const env = ownSeam(TEST_ENV, "envValue");
  const platform = env?.(PROFILE_RULE_PLATFORM_TEST_ENV), home = env?.(PROFILE_RULE_HOME_TEST_ENV);
  if (platform !== "win32" && (home === undefined || home === "")) return undefined;
  return { ...(platform === "win32" ? { platform: "win32" as const } : {}), ...(home === undefined || home === "" ? {} : { homedir: home }) };
};
/** Why `path` fails the profile rule here, or undefined (always undefined off Windows). */
export const profileRefusal = (path: string): string | undefined => windowsProfileRefusal(path, ruleOptions());
/** The profile folder the rule compares with, for a refusal's next step. */
export const profileFolder = (): string => ruleOptions()?.homedir ?? userInfo().homedir;
/** MR-460: whether the profile rule applies here (Windows; on any host through the test seams above). */
export const profileRuleApplies = (): boolean => windowsFileRules(ruleOptions());

// ---------------------------------------------------------------- MR-460: the rule decided on the opened object
// A decision on a pathname alone can be outrun: the name can be made to point elsewhere between the check and the open. So a
// file under the rule is opened ONCE, and the rule is decided on that opened object: its identity (fstat of the handle: dev and
// ino as bigints, the file index on Windows) must be the identity of what the name resolves to now (realpath.native, then lstat
// of that final path), with no link or reparse point on the way, and the final path inside the profile folder. Its bytes are read
// only from that handle, and the identity is checked again after the read. Anything inconclusive (an error, a missing or
// inexact file index) is refused.
const INCONCLUSIVE = "could not be confirmed as the file that was opened (its file identity could not be read)";
const REPLACED = "is not the file that was opened (the name was pointed elsewhere while it was being checked)";
const CHANGED = "changed while it was read (the name no longer points at the file that was opened)";
/** Tests (live seams): runs between the open and the decision ("opened"), and between the decision and the read ("checked"). */
let readHook: ((stage: "opened" | "checked", path: string) => void) | undefined;
function setProfileReadHookForTests(hook: ((stage: "opened" | "checked", path: string) => void) | undefined): void { readHook = hook; }
ownSeam(TEST_HOOKS, "register")?.("setProfileReadHookForTests", setProfileReadHookForTests);
export const profileReadHook = (stage: "opened" | "checked", path: string): void => { readHook?.(stage, path); };
/** The part of the rule decided on the name alone, before anything is opened: a network or device path is never opened. */
export function profilePathRefusal(path: string): string | undefined {
  return profileRuleApplies() && /^[\\/]{2}/.test(path) ? "is a network (UNC) or device path" : undefined;
}
/**
 * MR-460: why the object open on `fd`, which `path` named, fails the profile rule, or undefined when it passes (always
 * undefined where the rule does not apply). Reads no bytes.
 */
export function profileHandleRefusal(path: string, fd: number): string | undefined {
  const options = ruleOptions();
  if (!windowsFileRules(options)) return undefined;
  if (/^[\\/]{2}/.test(path)) return "is a network (UNC) or device path";
  let held: BigIntStats;
  try { held = fstatSync(fd, { bigint: true }); } catch { return INCONCLUSIVE; }
  const absolute = resolvePath(path);
  let final: string;
  try { final = realpathSync.native(absolute); } catch { return "cannot be resolved to its final path"; }
  let named: BigIntStats;
  try { named = lstatSync(final, { bigint: true }); } catch { return INCONCLUSIVE; }
  if (named.isSymbolicLink()) return ANCESTRY_WHY.LINK;
  // MR-463: both the path as given and its final path, each walked to its root; only CLEAR passes.
  for (const walked of [absolute, final]) { const ancestry = custodyAncestry(walked); if (ancestry !== "CLEAR") return ANCESTRY_WHY[ancestry]; }
  if (held.ino === 0n || named.ino === 0n || !windowsInoExact(held.dev, held.ino) || !windowsInoExact(named.dev, named.ino)) return INCONCLUSIVE;
  if (held.dev !== named.dev || held.ino !== named.ino || !named.isFile()) return REPLACED;
  const fold = (p: string): string => resolvePath(p).toLowerCase();
  if (fold(final) !== fold(absolute)) return "is not where Windows reports it (a link or junction, a subst or mapped drive, or a short name on its path)";
  let home: string;
  try { home = realpathSync.native(options?.homedir ?? userInfo().homedir); } catch { return "cannot be compared with your profile folder (the profile folder cannot be resolved)"; }
  const top = fold(home).replace(/[\\/]+$/, "");
  const sep = /^[a-z]:\\/i.test(top) || top.includes("\\") ? "\\" : "/";
  if (!fold(final).startsWith(top + sep)) return `is outside your profile folder ${home}`;
  return undefined;
}
/** MR-460: after the bytes were read from `fd`, the name must still point at that same object. */
export function profileRecheck(path: string, fd: number): string | undefined {
  return profileHandleRefusal(path, fd) === undefined ? undefined : CHANGED;
}
/**
 * MR-460: reads a regular file a reference names (a tokenFile, a caFile) under the profile rule: opened once, decided on the
 * opened object, read only from that handle, checked again after the read. An open error is thrown as it is (the caller's
 * "cannot be read" refusal); a refusal of the rule is returned. Call only where `profileRuleApplies()`. MR-476: an open that
 * fails with a raw UNKNOWN, or EPERM/EACCES through a link or junction, is the rule's refusal (profileErrnoRefusal), not an error.
 */
export function readFileInProfile(path: string): Readonly<{ bytes: Buffer }> | Readonly<{ refused: string }> {
  const before = profilePathRefusal(path);
  if (before !== undefined) return { refused: before };
  let fd: number;
  try { fd = openRegularFileSync(path); } catch (error) { const why = profileErrnoRefusal(path, error); if (why !== undefined) return { refused: why }; throw error; }
  try {
    profileReadHook("opened", path);
    const why = profileHandleRefusal(path, fd);
    if (why !== undefined) return { refused: why };
    profileReadHook("checked", path);
    const bytes = readFileSync(fd);
    const after = profileRecheck(path, fd);
    return after === undefined ? { bytes } : { refused: after };
  } finally { closeSync(fd); }
}

/** The files a reference's signer names, by field (vault-transit: tokenFile, caFile). */
export function namedFiles(spec: SignerSpec): ReadonlyArray<readonly [field: string, path: string]> {
  if (spec.kind !== "vault-transit") return [];
  return (["tokenFile", "caFile"] as const).filter((field) => typeof spec[field] === "string").map((field) => [field, spec[field] as string] as const);
}

const next = (): string => `move the reference and the files it names into your own profile folder, ${profileFolder()}, and write it again there (irontrellis signer ref --out … --key-id <the id it has now>); if you did not put it where it is, someone who can write that folder did (docs/CUSTODY.md §8)`;
/**
 * Refuses the key reference at `path` itself under the profile rule (KEY_UNAVAILABLE, reason OUTSIDE_PROFILE). `what` names
 * it ("key reference", "owner key file", …). Called before anything it names is read.
 */
export function checkReferenceInProfile(path: string, what: string): void {
  const why = profileRefusal(path);
  if (why === undefined) return;
  throw referenceRefusal(path, what, why);
}
/** The refusal of a key reference under the profile rule (KEY_UNAVAILABLE, reason OUTSIDE_PROFILE), for `why`. */
export function referenceRefusal(path: string, what: string, why: string): EngineError {
  return new EngineError("KEY_UNAVAILABLE", `${what} ${path} ${why}: on Windows a key reference is used only from inside your own profile folder, where no other account can put one; it was not used, nothing it names was read and its signer was not contacted. Next step: ${next()}`,
    { path, reason: "OUTSIDE_PROFILE" });
}
/** Refuses a reference (at `path`) whose signer names a file outside the profile rule; nothing named is read. */
export function checkNamedFilesInProfile(path: string, what: string, spec: SignerSpec): void {
  for (const [field, named] of namedFiles(spec)) {
    const why = profileRefusal(named);
    if (why === undefined) continue;
    // MR-493: the file the reference names is not shown (it is a value from the reference): its field and the reference's own path are.
    throw new EngineError("KEY_UNAVAILABLE", `${what} ${path} names a ${field === "tokenFile" ? "token file" : field === "caFile" ? "CA file" : "file"} that ${why}: on Windows the files a key reference names are used only from inside your own profile folder; the reference was not used, the file was not read and its signer was not contacted. Next step: ${next()}`,
      { path, reason: "OUTSIDE_PROFILE", field });
  }
}
