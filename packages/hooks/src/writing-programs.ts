/** Which programs write, remove, copy or extract files, for rule 3 of protect.ts. */
import { programOf } from "./shell-words.ts";

/** A shell command that could write a file it names (best effort: a path built at run time is not seen). */
export const SHELL_WRITERS = /(?:^|[\s;&|(])(?:>|>>|tee|sed|perl|awk|mv|cp|rm|ln|truncate|dd|install|python3?|node|ruby|sponge|ed|ex|vi|vim|nano|chmod|chown|rsync|ditto|tar|unzip|curl|wget|git|mkfifo|mknod)(?=$|[\s;&|)<>])|>/;
/**
 * Programs that only read what they are given: a shell command segment that names a guarded or Claude Code configuration
 * path is refused unless its program is one of these (git only with a reading subcommand, jq only without --in-place).
 */
export const READ_ONLY_PROGRAMS: readonly string[] = Object.freeze([
  "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ls", "stat", "wc", "file", "sha256sum", "sha1sum", "sha512sum", "shasum", "md5", "md5sum",
  "b2sum", "diff", "cmp", "jq", "git", "cd", "pushd", "popd", "pwd", "echo", "printf", "test", "[", "realpath", "readlink", "basename", "dirname", "which", "type",
  "od", "xxd", "hexdump", "sort", "uniq", "cut", "tr",
]);
const GIT_READ_ONLY: readonly string[] = Object.freeze(["show", "diff", "log", "status", "blame", "ls-files", "rev-parse", "cat-file", "grep"]);
/** Programs that move or delete whatever path they are given (and below it). */
export const REMOVERS: readonly string[] = Object.freeze(["mv", "rm", "rmdir", "unlink", "trash", "shred", "find", "srm"]);
/** Programs that write into the last path they are given (a directory holding protected files would be overwritten). */
export const COPIERS: readonly string[] = Object.freeze(["cp", "rsync", "ditto", "ln", "install"]);
const gitSubcommand = (args: readonly string[]): string | undefined => {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-")) i += ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].includes(args[i]!) ? 2 : 1;
  return args[i];
};
/** Whether a READ_ONLY_PROGRAMS program, with these words, only reads: the forms that write or run something are not. */
export const readsOnly = (program: string, args: readonly string[]): boolean => {
  if (!READ_ONLY_PROGRAMS.includes(program) || args.some((a) => /^(?:\d*|&)>/.test(a))) return false;
  const positional = args.filter((a) => !a.startsWith("-"));
  const has = (...flags: string[]): boolean => args.some((a) => flags.some((f) => a === f || (f.startsWith("--") && a.startsWith(`${f}=`)) || (!f.startsWith("--") && f.length === 2 && a.startsWith(f) && a.length > 2)));
  switch (program) {
    case "git": {
      const sub = gitSubcommand(args), before = args.slice(0, Math.max(0, args.indexOf(sub ?? "")));
      if (sub === undefined || !GIT_READ_ONLY.includes(sub) || before.some((a) => a === "-c" || a.startsWith("--config-env") || a.startsWith("--exec-path"))) return false;
      if (args.some((a) => a === "--output" || a.startsWith("--output=") || a.startsWith("--ext-diff"))) return false;
      return sub !== "grep" || !args.some((a) => a === "-O" || a.startsWith("--open-files-in-pager") || /^-[A-Za-z]*O/.test(a));
    }
    case "jq": return !has("-i", "--in-place");
    case "sort": return !has("-o", "--output") && !args.some((a) => /^-[A-Za-z]*o/.test(a)); // -o, also clustered (-uo F)
    case "uniq": return positional.length < 2;
    case "xxd": return !has("-r", "-revert") && !args.some((a) => /^-[A-Za-z]*r/.test(a)) && positional.length < 2; // -r, also clustered (-pr)
    case "rg": return !has("--pre", "--pre-glob");
    case "file": return !has("-C", "--compile");
    case "less": return !has("-o", "-O", "--log-file", "--LOG-FILE");
    default: return true;
  }
};
const NPM_LIKE: readonly string[] = Object.freeze(["npm", "pnpm", "yarn", "bun"]);
const NPM_WRITES: readonly string[] = Object.freeze(["install", "i", "add", "uninstall", "remove", "rm", "un", "r", "unlink", "link", "ln", "update", "up", "upgrade", "global"]);
const BREW_WRITES: readonly string[] = Object.freeze(["unlink", "uninstall", "remove", "rm", "upgrade", "reinstall", "link", "switch", "cleanup"]);
/** The options with a value of its own ("--x value") that developers write before the subcommand, and those without one. */
const PM_VALUED: Readonly<Record<string, readonly string[]>> = Object.freeze({
  npm: ["--prefix", "-C", "--loglevel", "--registry", "--cache", "--userconfig", "--globalconfig", "--workspace", "-w", "--location", "--script-shell", "--omit", "--include", "--tag", "--otp", "--scope"],
  pnpm: ["--dir", "-C", "--filter", "-F", "--filter-prod", "--loglevel", "--reporter", "--registry", "--store-dir", "--workspace-concurrency"],
  yarn: ["--cwd", "--registry", "--cache-folder", "--modules-folder", "--global-folder", "--link-folder", "--mutex", "--network-timeout", "--network-concurrency"],
  bun: ["--cwd", "--config", "-c", "--filter", "-F", "--registry", "--cache-dir"], brew: [],
});
const PM_FLAG = /^(?:--|--no-.*|--(?:silent|quiet|verbose|debug|yes|force|offline|prefer-offline|if-present|workspaces|workspace-root|recursive|stream|parallel|ignore-scripts|frozen-lockfile|json|global|bun|watch|hot)|-(?:s|q|v|d+|y|f|r|g|b|ws))$/;
/** Where the subcommand can be: after the options and their values. An option that is not known is read with a value and without. */
const subcommandPlaces = (program: string, args: readonly string[]): readonly number[] => {
  const places = new Set<number>(), seen = new Set([0]);
  for (const i of seen) { // grows while it is read
    const a = args[i];
    if (a === undefined) continue;
    if (!a.startsWith("-")) { places.add(i); continue; }
    const valued = PM_VALUED[program]?.includes(a) === true, alone = a.includes("=") || PM_FLAG.test(a) || (program === "pnpm" && a === "-w");
    if (!valued) seen.add(i + 1);
    if (!alone) seen.add(i + 2);
  }
  return [...places];
};
/**
 * Best effort: a package-manager command that could replace or remove the installed IronTrellis guard or the node it
 * runs with: npm, pnpm, yarn or bun installing, removing or linking globally or naming an IronTrellis package; brew
 * changing node (or upgrading everything).
 */
export const packageManagerHit = (program: string, args: readonly string[], assignments: readonly string[] = []): boolean => {
  const sub = args.find((a) => !a.startsWith("-"));
  if (NPM_LIKE.includes(program) && sub !== undefined && NPM_WRITES.includes(sub)) {
    const named = args.filter((a) => !a.startsWith("-") && a !== sub);
    // `npm link` with no package links the current one globally; npm_config_global / npm_config_location and --prefix install elsewhere.
    return sub === "global" || ((sub === "link" || sub === "ln") && named.length === 0) || args.some((a) => a === "-g" || a === "--global" || a === "--location=global" || a === "--prefix" || a.startsWith("--prefix=")) ||
      assignments.some((a) => /^npm_config_(global|location|prefix)=/i.test(a)) || args.some((a) => /irontrellis/i.test(a));
  }
  if (program === "brew" && sub !== undefined && BREW_WRITES.includes(sub)) {
    const formulae = args.filter((a) => !a.startsWith("-") && a !== sub);
    if (formulae.some((f) => /^node(@\d+)?$/.test(f)) || ((sub === "upgrade" || sub === "cleanup") && formulae.length === 0)) return true;
  }
  // The same behind options with a value ("--x value"), which hide the subcommand from the reading above. A --prefix there is
  // no hit by itself (npm --prefix client install); a protected folder in it is refused as a path.
  const brew = program === "brew", writes = brew ? BREW_WRITES : NPM_LIKE.includes(program) ? NPM_WRITES : [];
  const places = writes.length === 0 ? [] : subcommandPlaces(program, args).filter((at) => writes.includes(args[at]!));
  if (places.length === 0) return false;
  // What follows a place is looked for once, not once per place: one long command can hold thousands of them.
  const last = (is: (a: string) => boolean): number => { let i = args.length - 1; while (i >= 0 && !is(args[i]!)) i -= 1; return i; };
  const named = last((a) => !a.startsWith("-")), ours = last((a) => (brew ? /^node(@\d+)?$/ : /irontrellis/i).test(a));
  const elsewhere = !brew && (args.some((a) => a === "-g" || a === "--global" || a === "--location=global") || assignments.some((a) => /^npm_config_(global|location|prefix)=/i.test(a)));
  const alone: readonly string[] = brew ? ["upgrade", "cleanup"] : ["link", "ln"];
  return places.some((at) => elsewhere || ours > at || (named === at && alone.includes(args[at]!)) || (!brew && args[at] === "global"));
};
/**
 * Where a segment extracts, patches or checks out files: tar -x (its -C), unzip (its -d), patch (its -d), git apply, am,
 * checkout, switch, restore, stash, pull, merge, rebase, cherry-pick, revert, read-tree -u and reset --hard|--merge|--keep
 * (git -C), else the cwd.
 */
export const extractsInto = (program: string, args: readonly string[], cwd: string): string | undefined => {
  const value = (...flags: string[]): string | undefined => {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      for (const f of flags) { if (a === f) return args[i + 1]; if (f.startsWith("--") && a.startsWith(`${f}=`)) return a.slice(f.length + 1); if (!f.startsWith("--") && a.startsWith(f) && a.length > f.length) return a.slice(f.length); }
    }
    return undefined;
  };
  if (program === "tar" && args.some((a) => a === "--extract" || a === "--get" || /^-?[A-Za-z]*x/.test(a))) return value("-C", "--directory") ?? cwd;
  if (program === "unzip") return value("-d") ?? cwd;
  if (program === "patch") return value("-d", "--directory") ?? cwd;
  if (program === "git") {
    const sub = gitSubcommand(args), rest = args.slice(args.indexOf(sub ?? "") + 1), dir = value("-C") ?? cwd;
    if (["apply", "am", "checkout", "switch", "restore", "stash", "pull", "merge", "rebase", "cherry-pick", "revert"].includes(sub ?? "")) return dir;
    if (sub === "read-tree" && rest.some((a) => a === "-u" || a === "--reset" || /^-[A-Za-z]*u/.test(a))) return dir;
    if (sub === "reset" && rest.some((a) => a === "--hard" || a === "--merge" || a === "--keep")) return dir;
  }
  return undefined;
};
export const gitRemovesUntracked = (tokens: readonly string[]): boolean => {
  const at = tokens.findIndex((t) => programOf(t) === "git");
  if (at < 0) return false;
  let i = at + 1;
  while (i < tokens.length && tokens[i]!.startsWith("-")) i += ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].includes(tokens[i]!) ? 2 : 1;
  const sub = tokens[i], rest = tokens.slice(i + 1);
  return sub === "clean" || (sub === "stash" && rest.some((t) => /^-[A-Za-z]*[ua]/.test(t) || t === "--include-untracked" || t === "--all"));
};
