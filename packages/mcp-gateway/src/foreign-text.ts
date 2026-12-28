/**
 * A server's texts as a person sees them before they are approved. An agent reads every value and every name in a tool's
 * definition, so all of them count, wherever they stand: the walk goes over the published entry itself (gateway.ts perCallListing)
 * and knows no field by name.
 */
import { printable } from "@ramex-labs/irontrellis/internal-operator";

/** No character that a reader would not see: tab and line breaks are allowed, because they are printed escaped (quoted). */
export function visible(text: string): boolean {
  const line = text.replace(/[\t\n\r]/g, " ");
  return /^ *$/.test(line) || printable(line, Number.MAX_SAFE_INTEGER) === line;
}
export type Leaf = Readonly<{ at: string; value: unknown }>;
const step = (key: string): string => /^[A-Za-z_$][A-Za-z0-9_$-]*$/.test(key) ? `.${key}` : `[${JSON.stringify(key)}]`;
/** A place inside a value, as it is printed. */
export const placeOf = (path: readonly (string | number)[]): string => path.map((p) => typeof p === "number" ? `[${p}]` : step(p)).join("").replace(/^\./, "");
/** Every value of `value` with its place; each name inside is part of a place. An empty list or object is a value of its own. */
export function leaves(value: unknown, at = ""): readonly Leaf[] {
  if (value === null || typeof value !== "object" || Object.keys(value).length === 0) return [{ at: at.replace(/^\./, ""), value }];
  return Array.isArray(value) ? value.flatMap((inner, i) => leaves(inner, `${at}[${i}]`)) : Object.entries(value).flatMap(([key, inner]) => leaves(inner, at + step(key)));
}
/** Whether a person can see all of it: each text and each name. */
export const allVisible = (value: unknown): boolean => value === null || typeof value !== "object" ? typeof value !== "string" || visible(value)
  : Object.entries(value).every(([key, inner]) => visible(key) && allVisible(inner));
/** JSON in which every character a reader would not see is written as an escape: the same value, and nothing hidden in the file. */
export function visibleJson(value: unknown): string {
  return [...JSON.stringify(value, null, 2)].map((ch) => ch < "\x7f" || printable(ch) === ch ? ch : [...Array(ch.length).keys()].map((i) => "\\u" + ch.charCodeAt(i).toString(16).padStart(4, "0")).join("")).join("");
}
