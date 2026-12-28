/** Quoting a path or a word for a command line that is written or printed. */
import { onWindows } from "./guard-inspection.ts";

/** A path quoted for a POSIX shell when it needs it. */
export const shellQuote = (s: string): string => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);
/** The path below `home` as `~/…` for reading (POSIX only; elsewhere, or outside `home`, the path as is). */
export const homeShort = (p: string, home: string | undefined): string =>
  process.platform !== "win32" && home !== undefined && home.length > 1 && p.startsWith(`${home.replace(/\/+$/, "")}/`) ? `~${p.slice(home.replace(/\/+$/, "").length)}` : p;
/**
 * MR-458 (c)4 (the same rule as the cli's output.ts shellWord): a word of a command printed for Windows, in PowerShell's single
 * quotes unless it is bare-safe (/^[A-Za-z0-9_%+=:./-]+$/, the POSIX bare set without @ and the comma) and does not look like a
 * PowerShell number (/^[+-]?\.?[0-9]/: in argument mode PowerShell reads +7d as the decimal 7 and 1kb as 1024 before a native
 * program sees it; shared rule v2, the same as the cli's). Inside the quotes every
 * ' is doubled, and so is every curly single quote (U+2018 to U+201B), which PowerShell also reads as a quote; a backslash is a
 * character.
 */
export const powershellQuote = (s: string): string => (/^[A-Za-z0-9_%+=:./-]+$/.test(s) && !/^[+-]?\.?[0-9]/.test(s) ? s : powershellQuoted(s));
/** Always in PowerShell's single quotes (see powershellQuote). */
export const powershellQuoted = (s: string): string => `'${s.replace(/['\u2018-\u201B]/g, (q) => q + q)}'`;
/** A word of a printed command line: PowerShell's quoting on Windows, a POSIX shell's elsewhere. */
export const printedWord = (s: string): string => (onWindows() ? powershellQuote(s) : shellQuote(s));
/** A path for a command line the user may copy: `~/` (left unquoted, so the shell expands it) and the rest quoted when it needs it. */
export const shellPath = (p: string, home: string | undefined): string => {
  const short = homeShort(p, home);
  return short.startsWith("~/") ? `~/${shellQuote(short.slice(2))}` : printedWord(p);
};
