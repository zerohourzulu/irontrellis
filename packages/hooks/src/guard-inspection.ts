/** What one check of a tool call works with: its limits, its memory of paths, and how a path is spelled, resolved and compared. */
import { homedir } from "node:os";
import { resolve, sep, win32 } from "node:path";
import type { HookConfig } from "./config.ts";
import { newResolveCache, physicalPathChecked, type ResolveCache } from "./paths.ts";

export const caseFold = process.platform === "linux" ? (s: string): string => s : (s: string): string => s.toLowerCase();

/**
 * MR-458 (b): Windows path rules, decided at each call from process.platform (so a test that forces win32 runs them on any
 * host). A Windows path is compared in one spelling: backslash separators (a slash is one too), no repeated or trailing
 * separator, one case; C:\x, C:/x and Git Bash's /c/x name the same file. POSIX keeps its own rules, unchanged.
 */
export const onWindows = (): boolean => CALL?.win ?? process.platform === "win32";
/** Git Bash (MSYS) spells a drive path `/c/Users/…`; Windows reads that file as `C:\Users\…`. Undefined when `p` is not one. */
export const msysDrivePath = (p: string): string | undefined => {
  const m = /^[\\/]([A-Za-z])(?:[\\/](.*))?$/.exec(p);
  return m === null ? undefined : `${m[1]!.toUpperCase()}:\\${(m[2] ?? "").replace(/\//g, "\\")}`;
};
/** The comparable spelling of a Windows path (see above). */
export const win32PathKey = (p: string): string => {
  const memo = CALL?.keys, known = memo?.get(p);
  if (known !== undefined) return known;
  const key = p.replace(/\//g, "\\").replace(/(?<!^)\\{2,}/g, "\\").replace(/\\+$/, "").toLowerCase();
  memo?.set(p, key);
  return key;
};
/**
 * MR-461 (performance): a path as the rules compare it (Windows: win32PathKey; POSIX: caseFold), and that key with a separator
 * after it (for "below it"); computed once per path per call.
 */
type Keyed = Readonly<{ key: string; under: string }>;
export const keyed = (p: string): Keyed => {
  const memo = CALL?.keyed, known = memo?.get(p);
  if (known !== undefined) return known;
  const win = onWindows(), key = win ? win32PathKey(p) : caseFold(p), s = win ? "\\" : sep;
  // POSIX: the separator test is on the path as given, as before (folding does not change it).
  const out = { key, under: (win ? key.endsWith(s) : p.endsWith(sep)) ? key : key + s };
  memo?.set(p, out);
  return out;
};
/** The absolute paths a raw path names from `base`: as resolved (Windows: win32 rules, and the Git Bash drive spelling too). */
export const resolvedSpellings = (base: string, raw: string): string[] => {
  if (!onWindows()) return [resolve(base, raw)];
  const memo = CALL?.spellings, key = `${base}\0${raw}`, known = memo?.get(key);
  if (known !== undefined) return known;
  const msys = msysDrivePath(raw);
  const out = [...new Set([win32.resolve(base, raw), ...(msys === undefined ? [] : [msys])])];
  memo?.set(key, out);
  return out;
};
export type Target = Readonly<{ path: string; prefix: boolean; what: string }>;
export type Env = Readonly<Record<string, string | undefined>>;

export const within = (candidate: string, target: Target): boolean => {
  const c = keyed(candidate).key, p = keyed(target.path);
  return c === p.key || (target.prefix ? c.startsWith(p.key) : c.startsWith(p.under));
};

// Any single line could be a path relative to the cwd (a bare "notes.json" may be a symlink into the state directory).
/**
 * MR-460 (3): the longest string that can name a file. POSIX refuses a longer path (ENAMETOOLONG: PATH_MAX is 4,096 bytes on
 * Linux, 1,024 on macOS), so a longer word can open nothing and is not a path to check; Windows long paths reach 32,767
 * UTF-16 units, so there every word up to that length is checked.
 */
const pathMax = (): number => (onWindows() ? 32_767 : 4096);
export const looksLikePath = (s: string): boolean => s.length > 0 && s.length <= pathMax() && !/[\n\r\0]/.test(s);
/**
 * MR-460 (3), MR-461 (iii): the most characters one hook call reads word by word, over all its values (a shell command
 * segment, a tool-input string, a heredoc body that is code). One call at the limit takes under 50 ms at p99 on Windows and
 * under 12 ms on macOS (the benchmark below). Past it: UNCHECKABLE_INPUT.
 */
export const INSPECT_MAX_VALUE_POSIX = 65_536;
/**
 * MR-461 (Coordinator's ruling): one limit on every platform. Measured with the optimised reading (mr461-inspect-bench-v2.mjs,
 * 30 runs, p99): Windows (itagent) shell 28.9/47.7/81.3/128.8 ms and MCP 29.4/28.4/42.4/62.3 ms at 16K/64K/128K/256K; macOS
 * shell 4.5/11.5/21.2/39.5 ms and MCP 3.8/8.6/16.9/16.0 ms.
 */
export const INSPECT_MAX_VALUE_WINDOWS = 65_536;
/** The limit for this call: the platform's, unless a test or benchmark seam (GuardFs.inspectMaxValue) gives one. */
export const cap = (): number => CALL?.max ?? (onWindows() ? INSPECT_MAX_VALUE_WINDOWS : INSPECT_MAX_VALUE_POSIX);
/**
 * MR-460 (3), fail closed: part of the tool input that the rules cannot inspect completely (a value past INSPECT_MAX_VALUE, a
 * shell command that is not text). protection() refuses the call UNCHECKABLE_INPUT; the exported
 * rule functions answer with the reason (a refusal), never "nothing protected".
 */
export class InspectionIncomplete extends Error {
  readonly why: string;
  constructor(why: string) { super(why); this.name = "InspectionIncomplete"; this.why = why; }
}
/** MR-461 (ii): the guard's file-system seam: the realpath that resolves a path's existing part on Windows (tests make it throw). */
export type GuardFs = Readonly<{ realpath?: (path: string) => string; inspectMaxValue?: number }>;
/**
 * MR-461 (performance): what one call has learnt about paths: directory listings, real paths, link targets, each candidate's
 * resolution and comparable spelling. Made when a call starts and dropped when it ends: never reused across calls (a later
 * call reads the file system again).
 */
type CallCache = ResolveCache & { win: boolean; walked: number; keyed: Map<string, Keyed>; max: number | undefined; spellings: Map<string, string[]>; keys: Map<string, string>; physicalOf: Map<string, string | undefined>; guarded: Map<string, Guarded>; targets: Map<HookConfig, readonly Target[]> };
export let CALL: CallCache | undefined;
export function withCall<T>(fs: GuardFs, work: () => T): T {
  if (CALL !== undefined) return work();
  CALL = { ...newResolveCache(), win: process.platform === "win32", walked: 0, keyed: new Map(), max: fs.inspectMaxValue, spellings: new Map(), keys: new Map(), physicalOf: new Map(), guarded: new Map(), targets: new Map() };
  try { return work(); } finally { CALL = undefined; }
}
/** The characters of the paths that one call may follow on the file system: each look costs more the deeper it is. Only thousands of
 * words in a folder with a very long path reach this. Some hosts let a call through that they waited too long for: refused. */
const WALK_MAX = 16_000_000;
/** MR-461 (ii): where a path leads on the file system; on Windows a path whose existing part cannot be resolved is not inspected: refused. */
export const physicalOrIncomplete = (raw: string, base: string, fs: GuardFs): string => {
  const memo = CALL?.physicalOf, key = `${base}\0${raw}`;
  let p: string | undefined;
  if (memo !== undefined && memo.has(key)) p = memo.get(key);
  else {
    if (CALL !== undefined && (CALL.walked += key.length) > WALK_MAX) throw new InspectionIncomplete(TOO_MANY);
    p = physicalPathChecked(raw, base, fs.realpath, CALL); memo?.set(key, p);
  }
  if (p === undefined) throw new InspectionIncomplete("a path in the tool input could not be resolved on this computer");
  return p;
};
export const TOO_MUCH = (): string => `the tool input holds more than ${cap().toLocaleString("en-US")} characters to check word by word`;
export const TOO_MANY = "the tool input names too many files and folders to look up (use a shorter command, or split it in parts)";
export const TOO_LONG = (): string => `a value in the tool input is longer than ${cap().toLocaleString("en-US")} characters`;
export const tooLong = (s: string): string => { if (s.length > cap()) throw new InspectionIncomplete(TOO_LONG()); return s; };
// `~\x` too: PowerShell expands it, and the Windows separator is either slash.
export const expandHome = (s: string): string => (s === "~" || s.startsWith("~/") || s.startsWith("~\\") ? homedir() + s.slice(1) : s);

export type Guarded = Readonly<{ protect: readonly Target[]; exempt: readonly Target[]; planted: readonly Target[]; uncertain: string | undefined; namesOnly?: true }>;
