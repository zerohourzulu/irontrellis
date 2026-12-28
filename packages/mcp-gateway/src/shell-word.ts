/**
 * One word of a command line, for the shell a person pastes it into. Only the operator's own paths ever need the quotes.
 *
 * Windows: double quotes mean the same to PowerShell and to cmd, as long as neither finds something to expand in them. PowerShell
 * expands $ and the backtick there (and takes the curly double quotes for the plain one); cmd expands %NAME%, whatever the quotes. No
 * form is safe for both then, so such a word is written for PowerShell: in single quotes, where nothing is expanded and a single
 * quote (straight or curly) stands twice.
 */
export function shellWord(text: string, windows = process.platform === "win32"): string {
  if (windows) {
    if (/^[A-Za-z0-9_./:@+=\\-]+$/.test(text)) return text;
    return /[$`%"\u{201c}-\u{201e}]/u.test(text) ? `'${text.replace(/['\u{2018}-\u{201b}]/gu, (quote) => quote + quote)}'` : `"${text}"`;
  }
  return /^[A-Za-z0-9_./:@%+=-]+$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`;
}
