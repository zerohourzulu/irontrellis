/** Reading heredocs in a shell command: which bodies are data, which are code, and what an unquoted body expands. */
import { InspectionIncomplete } from "./guard-inspection.ts";
import { POWERSHELL_TOOLS, programAndArgs, shellWords } from "./shell-words.ts";

// ---------------------------------------------------------------- heredocs (MR-461 (iii))

/**
 * MR-461 (iii): commands whose standard input is data, never run. A heredoc body one of them reads is content: the command
 * line, its redirection targets and the paths it names are inspected, the body is not (it is checked as written by rule 1's
 * names only). Pinned by a test; any other program reading a heredoc runs it or may (below).
 */
export const HEREDOC_DATA_SINKS: readonly string[] = Object.freeze(["cat", "tee", "base64", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "fgrep", "jq"]);
/** MR-461 (iii): shells: a heredoc body one of them reads is shell code, inspected as commands (the same rules and limit). */
export const HEREDOC_SHELLS: readonly string[] = Object.freeze(["sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "pwsh", "powershell", "cmd"]);
export type HeredocView = Readonly<{ text: string; content: readonly string[]; code: readonly Readonly<{ program: string; body: string }>[] }>;
/** The program a segment runs (after runners and assignments), lower case, no .exe. */
const segmentProgram = (segment: string): string => { const tokens = shellWords(segment); return tokens.length === 0 ? "" : programAndArgs(tokens)[0]; };
const isSeparator = (c: string | undefined): boolean => c === undefined || /[;&|\n`()]/.test(c);
/** The segment of `text` around [from, to) (between command separators), without that range, and where it starts and ends. */
const segmentAround = (text: string, from: number, to: number): Readonly<{ segment: string; a: number; b: number }> => {
  let a = from; while (a > 0 && !isSeparator(text[a - 1])) a -= 1;
  let b = to; while (b < text.length && !isSeparator(text[b])) b += 1;
  return { segment: text.slice(a, from) + " " + text.slice(to, b), a, b };
};
/** MR-463 (3): the most data commands a heredoc's body is followed through in one pipe; past it the reader is not known. */
const HEREDOC_MAX_PIPE = 64;
/**
 * MR-461 (iii): who reads a heredoc's body in the end. The program of its segment; when that is a data command whose output
 * is piped (|), the next program in the pipe, and so on; a data command whose output is captured (inside $(…), `…` or a
 * process substitution) gives it to a program this reading does not see: "" (refused as code). Returns the data command's
 * name when the body only ever reaches data commands. MR-463 (3): a pipe of more than HEREDOC_MAX_PIPE data commands is not
 * followed to its end: refused (InspectionIncomplete), never taken as its last data command.
 */
const heredocReader = (text: string, from: number, to: number): string => {
  let { segment, a, b } = segmentAround(text, from, to);
  let program = segmentProgram(segment);
  const captured = (): boolean => { const left = text.slice(0, a).trimEnd(); return /(?:\$\(|[<>]\(|`)$/.test(left) || /^\s*[)`]/.test(text.slice(b)); };
  for (let seen = 1; HEREDOC_DATA_SINKS.includes(program); seen += 1) {
    if (seen > HEREDOC_MAX_PIPE) throw new InspectionIncomplete(`a heredoc's body is piped through more than ${HEREDOC_MAX_PIPE} data commands (IronTrellis follows a pipe that far to find what reads it)`);
    if (captured()) return "";
    if (!(text[b] === "|" && text[b + 1] !== "|")) return program;
    let c = b + 1; while (c < text.length && !isSeparator(text[c])) c += 1;
    segment = text.slice(b + 1, c); a = b + 1; b = c;
    program = segmentProgram(segment);
  }
  return program;
};
/** MR-463 (2): the advice every refusal of an unquoted heredoc body ends with. */
const QUOTE_THE_DELIMITER = "(quote the delimiter, as in <<'EOF', to keep the body as written)";
const UNREADABLE_SUBSTITUTION = (): InspectionIncomplete => new InspectionIncomplete(`a heredoc whose delimiter is not quoted runs a command substitution IronTrellis cannot read to its end ${QUOTE_THE_DELIMITER}`);
/** MR-463 (2): where a backquoted command substitution that starts at s[from] (after the opening backquote) ends. */
const backquoteEnd = (s: string, from: number): number => {
  for (let k = from; k < s.length; k += 1) { if (s[k] === "\\") k += 1; else if (s[k] === "`") return k; }
  throw UNREADABLE_SUBSTITUTION();
};
/** MR-463 (2): where a "…" string that starts at s[from] (after the opening quote) ends, its own substitutions read through. */
const doubleQuotedEnd = (s: string, from: number): number => {
  for (let k = from; k < s.length; k += 1) {
    const c = s[k];
    if (c === "\\") k += 1;
    else if (c === "\"") return k;
    else if (c === "`") k = backquoteEnd(s, k + 1);
    else if (c === "$" && s[k + 1] === "(") k = substitutionEnd(s, k + 2);
    else if (c === "$" && s[k + 1] === "{") k = braceEnd(s, k + 2);
  }
  throw UNREADABLE_SUBSTITUTION();
};
/** MR-463 (2): where a ${…} that starts at s[from] (after the brace) ends. */
const braceEnd = (s: string, from: number): number => {
  let depth = 0;
  for (let k = from; k < s.length; k += 1) {
    const c = s[k];
    if (c === "\\") k += 1;
    else if (c === "'") { const e = s.indexOf("'", k + 1); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e; }
    else if (c === "\"") k = doubleQuotedEnd(s, k + 1);
    else if (c === "`") k = backquoteEnd(s, k + 1);
    else if (c === "$" && s[k + 1] === "(") k = substitutionEnd(s, k + 2);
    else if (c === "{") depth += 1;
    else if (c === "}") { if (depth === 0) return k; depth -= 1; }
  }
  throw UNREADABLE_SUBSTITUTION();
};
/**
 * MR-463 (2): where a $(…) that starts at s[from] (after the parenthesis) ends, read as shell code: quotes, escapes, nested
 * substitutions, ${…} and comments. Its text is then refused when it holds what this reading does not follow (a case
 * statement, whose patterns close with ")", a heredoc, or $'…' quoting): never read to a wrong end.
 */
function substitutionEnd(s: string, from: number): number {
  let depth = 0, wordStart = true;
  for (let k = from; k < s.length; k += 1) {
    const c = s[k] as string;
    if (c === "\\") { k += 1; wordStart = false; continue; }
    if (c === "'") { const e = s.indexOf("'", k + 1); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e; wordStart = false; continue; }
    if (c === "\"") { k = doubleQuotedEnd(s, k + 1); wordStart = false; continue; }
    if (c === "`") { k = backquoteEnd(s, k + 1); wordStart = false; continue; }
    if (c === "$" && s[k + 1] === "(") { k = substitutionEnd(s, k + 2); wordStart = false; continue; }
    if (c === "$" && s[k + 1] === "{") { k = braceEnd(s, k + 2); wordStart = false; continue; }
    if (c === "#" && wordStart) { const e = s.indexOf("\n", k); if (e < 0) throw UNREADABLE_SUBSTITUTION(); k = e - 1; continue; }
    if (c === "(") depth += 1;
    else if (c === ")") {
      if (depth === 0) {
        const inner = s.slice(from, k);
        if (/(?:^|[\s;&|(])case(?=\s|$)/.test(inner) || inner.includes("<<") || inner.includes("$'")) throw UNREADABLE_SUBSTITUTION();
        return k;
      }
      depth -= 1;
    }
    wordStart = /[\s;&|()]/.test(c);
  }
  throw UNREADABLE_SUBSTITUTION();
}
/**
 * MR-463 (2): an unquoted heredoc body is expanded by the shell that runs the command before any program reads it (POSIX: no
 * part of the delimiter quoted). Returns the command substitutions it runs ($(…) and `…`), each to be inspected as shell
 * commands. Refused (InspectionIncomplete): a parameter expansion ($NAME, ${…}, $1, $@, …) or an arithmetic one ($((…))),
 * which cannot be resolved here, a substitution not read to its end, and a line ending in an unescaped backslash, which the
 * shell joins to the next line (so the body may end at another line than the one this reading takes). \$, \` and \\ are
 * literal characters. A body with no $ and no backquote expands nothing.
 */
function bodyExpansions(body: string): string[] {
  const runs: string[] = [];
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i], next = body[i + 1];
    if (c === "\\") {
      if (next === undefined || next === "\n" || next === "\r") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted has a line ending in a backslash, which the shell joins to the next line ${QUOTE_THE_DELIMITER}`);
      if (next === "$" || next === "`" || next === "\\") i += 1;
      continue;
    }
    if (c === "`") { const end = backquoteEnd(body, i + 1); runs.push(body.slice(i + 1, end).replace(/\\([\\`$])/g, "$1")); i = end; continue; }
    if (c !== "$") continue;
    if (next === "(" && body[i + 2] === "(") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands an arithmetic expression ($((...))) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    // MR-471: bash's (and zsh's) older bracket arithmetic, $[...].
    if (next === "[") throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands an arithmetic expression ($[...]) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    if (next === "(") { const end = substitutionEnd(body, i + 2); runs.push(body.slice(i + 2, end)); i = end; continue; }
    if (next !== undefined && /[A-Za-z0-9_{@*#?$!-]/.test(next)) throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted expands a variable ($NAME or \${...}) in its body, which IronTrellis cannot resolve ${QUOTE_THE_DELIMITER}`);
    // MR-471: a $ is a literal character only before what /bin/bash and /bin/zsh both leave alone in an unquoted heredoc body
    // (checked on macOS, receipts mr471/heredoc-forms): the body's end, white space, ' " . , / : % ] } ) ; < > | & \ and a
    // backquote (read on its own above). Anything else ($= $~ $^ $+ are zsh parameter forms; any other character) is a form
    // this reading does not know: refused, never taken as text.
    if (next === undefined || /[\s'".,/:%\]});<>|&\\`]/.test(next)) continue;
    throw new InspectionIncomplete(`a heredoc whose delimiter is not quoted has a $ form IronTrellis does not read in its body (${JSON.stringify("$" + next)}), which the shell may expand ${QUOTE_THE_DELIMITER}`);
  }
  return runs;
}
/**
 * MR-461 (iii): a shell command's heredocs (<<WORD, <<'WORD', <<"WORD", <<\WORD, <<-WORD), each delimited exactly: the body
 * runs from the line after the operator's line to a line that is exactly WORD (for <<-, after leading tabs). Returns the
 * command with every body and terminator line removed, and the bodies by what reads them; undefined when there is none, or
 * when one is not delimited exactly (unterminated, or no word), which then stays under the length rule as written.
 * MR-463 (2): a body is as written only when some part of its word is quoted ('EOF', "EOF", \EOF, E'O'F); an unquoted body is
 * expanded first (bodyExpansions): each command substitution in it is a shell's code, and so is the whole body when it has one
 * (its quotes are characters there, so they cannot hide a command from the reading), whoever reads it in the end.
 */
function heredocView(command: string): HeredocView | undefined {
  const n = command.length;
  let text = "", quote: string | undefined, found = false, i = 0;
  let pending: { delim: string; dash: boolean; quoted: boolean; from: number; to: number }[] = [];
  const content: string[] = [], code: { program: string; body: string }[] = [];
  while (i < n) {
    const c = command[i] as string;
    if (quote !== undefined) {
      text += c;
      if (c === quote) quote = undefined; else if (c === "\\" && quote === "\"" && i + 1 < n) { text += command[i + 1]; i += 1; }
      i += 1; continue;
    }
    if (c === "\\" && i + 1 < n && command[i + 1] !== "\n") { text += c + command[i + 1]; i += 2; continue; }
    if (c === "'" || c === "\"") { quote = c; text += c; i += 1; continue; }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<" && command[i - 1] !== "<") {
      let j = i + 2, dash = false;
      if (command[j] === "-") { dash = true; j += 1; }
      while (command[j] === " " || command[j] === "\t") j += 1;
      let delim = "", k = j, bad = false, quoted = false;
      while (k < n && !/[\s;&|<>()`]/.test(command[k] as string)) {
        const d = command[k] as string;
        if (d === "'" || d === "\"") { const close = command.indexOf(d, k + 1); if (close < 0) { bad = true; break; } delim += command.slice(k + 1, close); quoted = true; k = close + 1; continue; }
        if (d === "\\" && k + 1 < n) { delim += command[k + 1]; quoted = true; k += 2; continue; }
        delim += d; k += 1;
      }
      if (bad || delim === "") return undefined;
      const from = text.length;
      text += " ".repeat(k - i); // the operator and its word are not part of the command's words
      pending.push({ delim, dash, quoted, from, to: text.length });
      found = true; i = k; continue;
    }
    if (c === "\n" && pending.length > 0) {
      let pos = i + 1;
      for (const h of pending) {
        const start = pos;
        let end = -1;
        for (;;) {
          const nl = command.indexOf("\n", pos), lineEnd = nl < 0 ? n : nl;
          const line = command.slice(pos, lineEnd).replace(/\r$/, "");
          if ((h.dash ? line.replace(/^\t+/, "") : line) === h.delim) { end = pos; pos = nl < 0 ? n : nl + 1; break; }
          if (nl < 0) break;
          pos = nl + 1;
        }
        if (end < 0) return undefined; // unterminated: not delimited exactly
        const body = command.slice(start, end);
        const program = heredocReader(text, h.from, h.to);
        const runs = h.quoted ? [] : bodyExpansions(body);
        const posixShell = HEREDOC_SHELLS.includes(program) && !["pwsh", "powershell", "cmd"].includes(program);
        if (runs.length > 0) code.push(...runs.map((run) => ({ program: "sh", body: run })), ...(posixShell ? [] : [{ program: "sh", body }]));
        if (!HEREDOC_DATA_SINKS.includes(program)) code.push({ program, body });
        else if (runs.length === 0) content.push(body);
      }
      pending = [];
      text += "\n"; i = pos; continue;
    }
    text += c; i += 1;
  }
  if (pending.length > 0) return undefined; // an operator with no body line after it
  return found ? { text, content, code } : undefined;
}
/** MR-461 (iii): the heredoc bodies that are code and are not a shell's: never inspected, so refused. */
export const interpretedHeredoc = (view: HeredocView | undefined): void => {
  const other = view?.code.find((c) => !HEREDOC_SHELLS.includes(c.program));
  if (other !== undefined) throw new InspectionIncomplete(`a heredoc is read by ${other.program === "" ? "a program IronTrellis cannot name" : other.program}, which may run it as code IronTrellis cannot check`);
};
/** A shell tool's command as the rules read it: heredoc bodies apart (PowerShell has no heredocs: as written). */
export const commandView = (toolName: string, command: string): HeredocView | undefined => (POWERSHELL_TOOLS.includes(toolName) ? undefined : heredocView(command));
