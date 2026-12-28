/**
 * One tool's published entry as lines a person reads before approving it (create). Every value and every name is there: the entry is
 * walked whole and what stands together is only written together, so a field nobody thought of has its line too. Values are JSON,
 * so nothing a server writes can look like a line, a place or a name of ours.
 */
import { placeOf } from "./foreign-text.ts";

/** A text up to this length, as JSON, may share a line. A description never does, whatever its length: it steers the agent most. */
const SHORT = 60;
type Path = readonly (string | number)[];
type Found = Readonly<{ path: Path; value: unknown }>;
const isObject = (value: unknown): value is Readonly<Record<string, unknown>> => value !== null && typeof value === "object" && !Array.isArray(value);
const fits = (value: unknown): boolean => JSON.stringify(value).length <= SHORT;

/** Every value with its place. A list of short plain values is one value; any other is taken apart. */
function walk(value: unknown, path: Path = []): readonly Found[] {
  if (value === undefined) return []; // not in the entry a client gets
  if (value === null || typeof value !== "object" || Object.keys(value).length === 0) return [{ path, value }];
  if (Array.isArray(value)) return value.every((v) => (v === null || typeof v !== "object") && fits(v)) ? [{ path, value }] : value.flatMap((v, i) => walk(v, [...path, i]));
  if (!isObject(value)) return [{ path, value }];
  const properties = isObject(value["properties"]) ? value["properties"] : {}, required = value["required"];
  return Object.entries(value).flatMap(([key, inner]) => {
    // A required argument is named on its own line; a name in "required" that is no argument here stays where it stands.
    if (key !== "required" || !Array.isArray(required) || required.length === 0) return walk(inner, [...path, key]);
    return required.flatMap((name: unknown, i) => typeof name === "string" && Object.hasOwn(properties, name) ? [{ path: [...path, "properties", name], value: REQUIRED }] : walk(name, [...path, key, i]));
  });
}
const REQUIRED = Symbol("required");

/** The part of a place that has a line of its own: the argument it belongs to, or the entry's own field. */
function headOf(path: Path): number {
  let head = Math.min(1, path.length);
  for (let i = 0; i + 1 < path.length;) { if (path[i] === "properties") { head = i + 2; i += 2; } else i += 1; }
  return head;
}

export function listingLines(entry: Readonly<Record<string, unknown>>, serverHints: unknown): readonly string[] {
  const said = isObject(serverHints) ? serverHints : {}, groups = new Map<string, { lead: string[]; own: string[]; short: string[] }>(), hints: Record<"server" | "gateway", string[]> = { server: [], gateway: [] };
  for (const { path, value } of walk(entry)) {
    const key = path[1];
    // Whose word a hint is. Where the server says nothing, or says it reads only, the gateway fills in the rest (toolAnnotations).
    if (path[0] === "annotations" && path.length === 2 && typeof key === "string" && /^\w+Hint$/.test(key) && typeof value === "boolean") { hints[said[key] === value ? "server" : "gateway"].push(`${key} ${value}`); continue; }
    const head = headOf(path), at = placeOf(path.slice(0, head)), rest = path.slice(head), group = groups.get(at) ?? { lead: [], own: [], short: [] };
    groups.set(at, group);
    const lead = value === REQUIRED ? "required" : rest.length === 1 && rest[0] === "type" && fits(value) ? `type ${JSON.stringify(value)}` : undefined;
    if (lead !== undefined) group.lead.push(lead);
    else if (rest.length === 0) group.short.push(JSON.stringify(value));
    else if (rest.at(-1) === "description" || !fits(value)) group.own.push(`        ${placeOf(rest)}: ${JSON.stringify(value)}`);
    else group.short.push(`${placeOf(rest)} ${JSON.stringify(value)}`);
  }
  const lines = [...groups].map(([at, { lead, own, short }]) => ({ at, text: [`      ${at}:${[...lead.sort(), ...short].map((s, i) => (i === 0 ? " " : ", ") + s).join("")}`, ...own] }));
  const told = [hints.server.length === 0 ? "" : `from the server: ${hints.server.join(", ")}`, hints.gateway.length === 0 ? "" : `filled in by the gateway: ${hints.gateway.join(", ")}`].filter((s) => s !== "");
  // The description and the title come first: they are what a person looks for.
  const first = lines.filter((l) => l.at === "description" || l.at === "annotations").sort((a, b) => Number(a.at !== "description") - Number(b.at !== "description"));
  return [...first.flatMap((l) => l.text), ...(told.length === 0 ? [] : [`      hints ${told.join("; ")}`]), ...lines.filter((l) => !first.includes(l)).flatMap((l) => l.text)];
}
