/**
 * f25 (MR-244 N4): the one way a text taken from a record, the OS or a file is printed. Removed: control and format
 * characters, private-use and unassigned code points, lone surrogates, line and paragraph separators, every space other
 * than U+0020, and the invisible fillers (Hangul fillers, the blank Braille pattern). A combining mark is kept only after a
 * base character (at most three in a row). The result is capped; when nothing printable is left, the fallback is returned.
 */
const FILLERS: ReadonlySet<number> = new Set([0x115f, 0x1160, 0x3164, 0xffa0, 0x2800]);
const DROP = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Cn}\p{Zl}\p{Zp}]/u, SPACE = /\p{Zs}/u, MARK = /\p{M}/u;
export function printable(value: unknown, cap = 80, fallback = ""): string {
  if (typeof value !== "string") return fallback;
  const out: string[] = [];
  let afterBase = false, marks = 0;
  for (const ch of value) {
    if (DROP.test(ch) || FILLERS.has(ch.codePointAt(0) ?? 0)) continue;
    if (SPACE.test(ch)) { if (ch === " ") { out.push(" "); afterBase = false; marks = 0; } continue; }
    if (MARK.test(ch)) { if (afterBase && marks < 3) { out.push(ch); marks += 1; } continue; }
    out.push(ch); afterBase = true; marks = 0;
  }
  const text = out.join("");
  if (text.trim() === "") return fallback;
  return out.length > cap ? out.slice(0, cap).join("") + "..." : text;
}
/** A name from a record: printable, or "(unprintable name)" when a name was given and nothing printable is left. */
export const printableName = (value: unknown, cap = 64): string | undefined =>
  typeof value !== "string" || value === "" ? undefined : printable(value, cap, "(unprintable name)");
