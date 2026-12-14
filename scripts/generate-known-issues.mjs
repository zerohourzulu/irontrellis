#!/usr/bin/env node
/**
 * packages/cli/known-issues.json: the known-issues list as data, shipped in the irontrellis package (f25, SPEC-F25-02
 * section 14), generated from docs/records/KNOWN-ISSUES-r3.2.md, the one source (the list of 1.0.0-rc.3.2; earlier lists stay as published).
 *
 *   node scripts/generate-known-issues.mjs           # rewrite packages/cli/known-issues.json from the document
 *   node scripts/generate-known-issues.mjs --check   # exit 1 when the file differs from the document, or the document has
 *                                                    # an entry whose status cannot be read
 *
 * The document's numbered entries each start at the beginning of a line with "N. **title**" and end with a status sentence,
 * "Status: <status>" (its last one is the entry's status). The status must begin with one of the four closed values (open,
 * by design, partly resolved, resolved); an entry whose status does not is an error here, fixed in the document and never
 * special-cased in this script. An entry is "read first" when the document's "Read these first" table names it; its
 * audience tags are the closed tags of the rows that name it (READ_FIRST_ROWS below: a new row needs a tag here first).
 * packages/cli/test/f25-known-issues.test.mjs checks the file against the document.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const SOURCE = "docs/records/KNOWN-ISSUES-r3.2.md";
export const OUTPUT = "packages/cli/known-issues.json";
export const VERSION = "irontrellis-known-issues/1";
/** The closed statuses, by the words the document uses. */
export const STATUS_WORDS = Object.freeze([["partly resolved", "partly-resolved"], ["by design", "by-design"], ["resolved", "resolved"], ["open", "open"]]);
/** The rows of the "Read these first" table, by the start of their first cell, and the audience tag each gives. */
export const READ_FIRST_ROWS = Object.freeze([
  ["run Claude Code, Codex or Cursor under the coding-agent hook", "hook"],
  ["upgrade a history that an older release still reads", "upgrade"],
  ["admit agents you do not fully control", "agents"],
  ["audit overrides", "overrides"],
  ["use or operate a witness", "witness"],
  ["rely on anchors on a public chain", "anchors"],
  ["write another implementation, or check this one against the specification", "implementers"],
  ["keep histories of several hundred MiB", "large-history"],
  ["hand over between operators with", "operators"],
]);

/** The status an entry's last "Status:" sentence gives, or undefined. */
export function statusOf(body) {
  const at = body.lastIndexOf("Status: ");
  if (at < 0) return undefined;
  const rest = body.slice(at + 8).toLowerCase();
  for (const [words, status] of STATUS_WORDS) if (rest.startsWith(words) && !/[a-z]/.test(rest.charAt(words.length))) return status;
  return undefined;
}

/** The ids a "Read entries" cell names: whole numbers outside parentheses, links and code. */
export function idsInCell(cell) {
  let text = cell.replace(/\[[^\]]*\]\([^)]*\)/g, " ").replace(/`[^`]*`/g, " ");
  for (let before = ""; before !== text;) { before = text; text = text.replace(/\([^()]*\)/g, " "); }
  return [...text.matchAll(/(?<![\w.])(\d+)(?![\w.])/g)].map((m) => Number(m[1]));
}

/** Parse the document: {release, entries: [{id, title, status, readFirst, audience}], problems: [string]}. */
export function parseKnownIssues(text) {
  const lines = text.split("\n"), problems = [];
  const release = /^# Known issues: IronTrellis (\S+)\s*$/.exec(lines[0] ?? "")?.[1];
  if (release === undefined) problems.push("line 1: the title is not \"# Known issues: IronTrellis <release>\"");
  const found = [];
  let current, section = "";
  const close = () => { if (current !== undefined) found.push(current); current = undefined; };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^#{1,6} /.test(line)) { close(); section = line.replace(/^#+ /, ""); continue; }
    const m = /^(\d+)\. \*\*(.+?)\*\*/.exec(line);
    if (m !== null && section !== "Changes since the previous list") { close(); current = { id: Number(m[1]), title: m[2], line: i + 1, body: [line] }; continue; }
    if (current !== undefined) current.body.push(line);
  }
  close();
  // The "Read these first" table.
  const audience = new Map();
  const start = lines.findIndex((l) => l === "## Read these first");
  if (start < 0) problems.push("no \"## Read these first\" section");
  else for (let i = start + 1; i < lines.length && !/^## /.test(lines[i]); i++) {
    const row = /^\|(.*)\|\s*$/.exec(lines[i]);
    if (row === null) continue;
    const cells = row[1].split("|").map((c) => c.trim());
    if (cells.length < 2 || /^-+$/.test(cells[0]) || cells[0] === "If you") continue;
    const tag = READ_FIRST_ROWS.find(([prefix]) => cells[0].startsWith(prefix))?.[1];
    if (tag === undefined) { problems.push("line " + (i + 1) + ": a \"Read these first\" row with no audience tag in scripts/generate-known-issues.mjs: " + cells[0]); continue; }
    for (const id of idsInCell(cells.slice(1).join(" | "))) (audience.get(id) ?? audience.set(id, new Set()).get(id)).add(tag);
  }
  const seen = new Set(), entries = [];
  for (const e of found) {
    if (seen.has(e.id)) problems.push("line " + e.line + ": entry " + e.id + " is numbered twice");
    seen.add(e.id);
    const status = statusOf(e.body.join("\n"));
    if (status === undefined) problems.push("line " + e.line + ": entry " + e.id + " has no status that reads as open, by design, partly resolved or resolved");
    const tags = [...(audience.get(e.id) ?? [])].sort();
    entries.push({ id: e.id, title: e.title, status: status ?? "unknown", readFirst: tags.length > 0, audience: tags });
  }
  for (const id of audience.keys()) if (!seen.has(id)) problems.push("\"Read these first\" names entry " + id + ", which the list does not have");
  entries.sort((a, b) => a.id - b.id);
  return { release, entries, problems };
}

/** The JSON file for a document's text. Throws with every problem when the document cannot be read as the list. */
export function renderKnownIssues(text, source = SOURCE) {
  const { release, entries, problems } = parseKnownIssues(text);
  if (problems.length > 0) throw Object.assign(new Error(source + ": " + problems.length + " problem(s):\n" + problems.join("\n")), { problems });
  const sha256 = createHash("sha256").update(text, "utf8").digest("hex");
  return JSON.stringify({ version: VERSION, release, source: { path: source, sha256 }, entries }, null, 1) + "\n";
}

const isMain = process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  const text = readFileSync(join(ROOT, SOURCE), "utf8");
  let data;
  try { data = renderKnownIssues(text); } catch (error) { process.stderr.write(String(error.message) + "\n"); process.exit(1); }
  if (process.argv.includes("--check")) {
    let current = "";
    try { current = readFileSync(join(ROOT, OUTPUT), "utf8"); } catch { /* absent: differs */ }
    if (current !== data) { process.stderr.write(OUTPUT + " differs from " + SOURCE + ": run node scripts/generate-known-issues.mjs\n"); process.exit(1); }
    process.stdout.write(OUTPUT + " matches " + SOURCE + "\n");
  } else { writeFileSync(join(ROOT, OUTPUT), data); process.stdout.write("wrote " + OUTPUT + "\n"); }
}
