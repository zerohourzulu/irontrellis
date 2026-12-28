/** Reading a shell command: its segments, its words, their spellings and the program they run. */
import { InspectionIncomplete } from "./guard-inspection.ts";

/** Tools whose input is a shell command, in each host's spelling. MR-458 (b): Claude Code's PowerShell tool ("PowerShell", its
 * command in tool_input.command; on by default on Windows) is one: Codex and Cursor name theirs "Bash" and "Shell". */
export const SHELL_TOOLS: readonly string[] = Object.freeze(["Bash", "Monitor", "Shell", "shell", "local_shell", "exec_command", "container.exec", "PowerShell"]);
/** MR-458 (b): tools whose command is read by PowerShell on every platform (a backslash is a character there, not an escape). */
export const POWERSHELL_TOOLS: readonly string[] = Object.freeze(["PowerShell"]);

export const SEGMENT = /\|\||&&|[;|&\n\r`()]|\$\(|<\(|>\(/;
export const stripQuotes = (token: string): string => token.replace(/^['"]+|['"]+$/g, "");
export const unquote = (token: string): string => stripQuotes(token).replace(/\\(.)/g, "$1");
/** An npm package spec's version or tag suffix (`irontrellis@next`, `@ramex-labs/irontrellis-hooks@1.0.0-rc.2`). */
export const withoutVersion = (name: string): string => name.replace(/(?<=.)@[^@/\\]*$/, "");
export const baseName = (token: string): string => (unquote(token).split(/[\\/]/).pop() ?? "").toLowerCase();

/**
 * The spellings of a shell command the tripwire matches: as written, and with shell quoting normalized so
 * that quoting cannot splice a name or a subcommand together:
 *   - POSIX: `$'…'` and `$"…"` become plain quotes, every `'` and `"` is deleted (`irontrel''lis`, `gr""ant`, `'gr'ant`),
 *     backslash escapes are resolved, and command substitutions (`$(…)`, backticks) and parentheses no longer split
 *     the command, so `node $(command -v irontrellis) grant` keeps the binary and the subcommand together;
 *   - Windows: `cmd` carets (`iron^trellis`) and PowerShell backticks (`iron\`trellis`) are deleted, quotes too, and
 *     backslashes are kept (they are path separators there).
 * Both are also given without its line continuations: the shell removes a backslash at the end of a line together with the line
 * feed, so a name split there is one word (`iron\<newline>trellis`).
 * A command is flagged when any spelling is. This is still a tripwire: a variable (`i=irontrellis; $i grant`), an
 * alias, a script written earlier or PowerShell string arithmetic is not seen (docs/SECURITY.md).
 */
export function commandSpellings(command: string): string[] {
  return [...new Set([command, command.replace(/\\\r?\n/g, "")].flatMap((c) => [c, redirectionsApart(c)]).flatMap(spellings))];
}
/** A substitution without quotes, brackets or a heredoc of its own, inside "…". */
const PLAIN_IN_QUOTES = /\$\([^()"'`\\<>]{0,500}\)|\$\{[^{}"'`\\]{0,500}\}/y;
/** The quoted parts of a command, first and last character; undefined when they cannot be paired here (a heredoc, a substitution with quotes of its own). */
function quotedParts(command: string): readonly (readonly [number, number])[] | undefined {
  if (command.includes("<<")) return undefined;
  const parts: [number, number][] = [], n = command.length;
  for (let i = 0; i < n; i += 1) {
    const c = command[i] as string;
    if (c === "\\") { i += 1; continue; }
    if (c === "#" && (i === 0 || /[\s;&|()]/.test(command[i - 1]!))) { const end = command.indexOf("\n", i); if (end < 0) break; i = end; continue; }
    if (c !== "'" && c !== "\"") continue;
    const from = i, dollar = c === "'" && command[i - 1] === "$";
    for (i += 1; i < n && command[i] !== c; i += 1) {
      if (command[i] === "\\") { if (dollar) return undefined; if (c === "\"") i += 1; continue; }
      if (c === "'" || (command[i] !== "`" && !(command[i] === "$" && /[({]/.test(command[i + 1] ?? "")))) continue;
      PLAIN_IN_QUOTES.lastIndex = i;
      const plain = PLAIN_IN_QUOTES.exec(command);
      if (plain === null) return undefined;
      i += plain[0].length - 1;
    }
    if (i >= n) return undefined;
    parts.push([from, i]);
  }
  return parts;
}
/**
 * The command with each redirection apart from the words around it, as the shell reads it: `x>file` is the word x and a
 * redirection, `>file` one and its file. Not inside quotes; where the quotes cannot be paired, everywhere (it only adds a
 * spelling). `<>` opens its file for writing too: given as `>`. A redirection to /dev/null or to a file number names no file: it
 * is left out here, and the word before it ends there.
 */
function redirectionsApart(command: string): string {
  const quoted = quotedParts(command) ?? [];
  let q = 0;
  return command.replace(/((?<![^\s;&|()])\d*)?(?<![<>])([<>]+)(?![(<>])(&(?:\d+-?|-)(?![^\s;&|()<>])|[ \t]*\/dev\/null(?![^\s;&|()<>]))?/g, (all: string, fd: string | undefined, op: string, none: string | undefined, at: number) => {
    while (q < quoted.length && quoted[q]![1] < at) q += 1;
    if (q < quoted.length && quoted[q]![0] < at) return all;
    if (none !== undefined && !op.includes("<<")) return " ";
    const as = op === "<>" ? ">" : op, next = command[at + all.length] ?? "";
    return (fd === undefined ? " " + as : fd + as) + (none ?? (next === "&" || next === "|" ? "" : " "));
  });
}
function spellings(command: string): string[] {
  let posix = "";
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string, next = command[i + 1];
    if (c === "\\" && next !== undefined) { posix += next === "\n" ? " " : next; i += 1; continue; } // an escaped character is literal
    if (c === "$" && (next === "'" || next === "\"")) continue; // $'…' and $"…": quoting like '…' and "…"
    if (c === "'" || c === "\"") continue;
    if ((c === "$" || c === "<" || c === ">") && next === "(") { posix += " "; i += 1; continue; }
    if (c === "`" || c === "(" || c === ")") { posix += " "; continue; }
    posix += c;
  }
  const windows = command.replace(/[\^`'"]/g, "").replace(/\$\(|[()]/g, " ");
  return [...new Set([command, posix, windows, posix.replace(/\^/g, "")])];
}

/**
 * A shell tool's command (command, else cmd): a string, or a list of strings joined. MR-460 (3): a command that is neither (an
 * object, a number, a list holding anything but strings) cannot be read as a command: refused, never taken as no command.
 * No command at all: [] (the tool's other strings are then checked as any other tool's).
 */
export const shellCommands = (toolInput: Readonly<Record<string, unknown>>): string[] => {
  if (toolInput.command != null && toolInput.cmd != null) return [[...shellCommands({ command: toolInput.command }), ...shellCommands({ cmd: toolInput.cmd })].join("\n")];
  const c = toolInput.command ?? toolInput.cmd;
  if (c === undefined) return [];
  if (typeof c === "string") return [c];
  if (Array.isArray(c) && c.every((x) => typeof x === "string")) return [c.join(" ")];
  throw new InspectionIncomplete("the shell command (tool_input.command) is not text or a list of strings");
};

/**
 * MR-458 (b): the words of a command as cmd or PowerShell reads them: single and double quotes honoured ('' inside '…' is one
 * '), a backslash is a
 * character (a path separator), PowerShell's escape (a backtick) keeps the next character, `^` (cmd's escape) is dropped.
 */
export function windowsShellWords(command: string): string[] {
  const out: string[] = [];
  let word = "", inWord = false, quote: string | undefined;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string;
    if (quote !== undefined) {
      if (c === quote && quote === "'" && command[i + 1] === "'") { word += "'"; i += 1; } // PowerShell: '' in '…' is one '
      else if (c === quote) quote = undefined; else if (c === "`" && quote === "\"" && i + 1 < command.length) { word += command[i + 1]; i += 1; } else word += c;
      continue;
    }
    if (c === "'" || c === "\"") { quote = c; inWord = true; continue; }
    if ((c === "`" || c === "^") && i + 1 < command.length) { word += command[i + 1]; i += 1; inWord = true; continue; }
    if (/\s/.test(c)) { if (inWord) out.push(word); word = ""; inWord = false; continue; }
    word += c; inWord = true;
  }
  if (inWord) out.push(word);
  return out;
}
/** The words of a shell command or hook entry, with single and double quotes honoured (no expansion). */
export function shellWords(command: string): string[] {
  const out: string[] = [];
  let word = "", inWord = false, quote: string | undefined;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string;
    if (quote !== undefined) { if (c === quote) quote = undefined; else if (c === "\\" && quote === "\"" && i + 1 < command.length) { word += command[i + 1]; i += 1; } else word += c; continue; }
    if (c === "'" || c === "\"") { quote = c; inWord = true; continue; }
    if (c === "\\" && i + 1 < command.length) { word += command[i + 1]; i += 1; inWord = true; continue; }
    if (/\s/.test(c)) { if (inWord) out.push(word); word = ""; inWord = false; continue; }
    word += c; inWord = true;
  }
  if (inWord) out.push(word);
  return out;
}
/** Leading words that run the next one: the segment's program is the word after them (and after VAR=value assignments). */
const RUNNERS: readonly string[] = Object.freeze(["env", "command", "builtin", "exec", "nohup", "time", "nice", "sudo", "doas", "xargs", "timeout", "stdbuf", "ionice", "chrt", "caffeinate", "npx", "corepack"]);
/** A runner's options that take their value as the next word (`nice -n 5`, `sudo -u root`, `timeout -s KILL 5`). */
const RUNNER_VALUE_FLAGS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  nice: ["-n", "--adjustment"], sudo: ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"], doas: ["-u", "-C"], env: ["-u", "-C", "-S", "--unset", "--chdir"],
  timeout: ["-s", "-k", "--signal", "--kill-after"], npx: ["-p", "--package", "-c", "--call"], stdbuf: ["-i", "-o", "-e"], xargs: ["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"], time: ["-f", "-o"], ionice: ["-c", "-n", "-p"], chrt: ["-p"],
});
/** Shells whose `-c` runs the next word as a command (in the quote-stripped spelling its words follow). */
const SHELL_PROGRAMS: readonly string[] = Object.freeze(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
export const programOf = (token: string): string => (token.split(/[\\/]/).pop() ?? "").replace(/\.exe$/i, "").toLowerCase();
/** `git clean …` and `git stash -u|-a|--include-untracked|--all`: they remove untracked files, the IronTrellis config and .claude/settings.local.json among them. */
/** A segment's program, the words after it, and the VAR=value assignments before it (through runners and `sh -c`). */
export const programAndArgs = (tokens: readonly string[]): readonly [string, readonly string[], readonly string[]] => {
  let i = 0;
  const assignments: string[] = [];
  while (i < tokens.length) {
    const token = tokens[i]!, program = programOf(token);
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) { assignments.push(token); i += 1; continue; }
    if (RUNNERS.includes(program)) {
      i += 1;
      while (i < tokens.length && tokens[i]!.startsWith("-")) { const flag = tokens[i]!; i += (RUNNER_VALUE_FLAGS[program] ?? []).includes(flag) ? 2 : 1; }
      if (program === "timeout" && i < tokens.length) i += 1; // the duration
      continue;
    }
    if (SHELL_PROGRAMS.includes(program) && /^-[A-Za-z]*c[A-Za-z]*$/.test(tokens[i + 1] ?? "")) { i += 2; continue; }
    break;
  }
  return [withoutVersion(programOf(tokens[i] ?? "")), tokens.slice(i + 1), assignments]; // `npx npm@10 …` runs npm
};
