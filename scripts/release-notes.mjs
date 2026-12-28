// Both tag workflows check the same entry before publication. Ordinary builds allow drafts.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function releaseNotes(changelog, version) {
  const lines = changelog.split(/\r?\n/);
  if (lines.at(-1) === "") lines.pop();
  const entry = (line) => line.startsWith("## [");
  const first = lines.findIndex(entry);
  const heading = `## [${version}]`;
  if (first < 0 || !lines[first].startsWith(heading)) {
    throw new Error(`CHANGELOG.md must start its release entries with ${heading}`);
  }
  if (lines.slice(first + 1).some((line) => line.startsWith(heading))) {
    throw new Error(`CHANGELOG.md repeats ${heading}`);
  }

  const next = lines.findIndex((line, i) => i > first && entry(line));
  const section = lines.slice(first, next < 0 ? undefined : next);
  const drafts = [];
  for (const [i, line] of section.entries()) {
    if (/[⟦⟧]/u.test(line)) drafts.push(first + i + 1);
  }
  if (drafts.length) throw new Error(`Resolve draft markers in CHANGELOG.md on lines ${drafts.join(", ")}`);
  const body = section.slice(1).join("\n");
  if (!body.trim()) throw new Error(`CHANGELOG.md has no release notes for ${version}`);
  return body + "\n";
}

const DEADLINE_HEADING = "### When a tool check takes too long";
const DEADLINE_HEADER = "| Host | Host version | System | Installation | Tool events | Hook target | Host timeout |";

/**
 * The entry whose deadline table is the current one: this release's, if it has the heading or the table, else the
 * 1.0.0-rc.4 entry, to which the known issues link. So a release without a table of its own is still checked.
 */
export function deadlineEntry(changelog, body) {
  if (body.split("\n").some((line) => [DEADLINE_HEADING, DEADLINE_HEADER].includes(line.trim()))) return body;
  const lines = changelog.split(/\r?\n/);
  const first = lines.findIndex((line) => line.startsWith("## [1.0.0-rc.4]"));
  if (first < 0) throw new Error("CHANGELOG.md has no entry with the Hooks deadline table");
  const next = lines.findIndex((line, i) => i > first && line.startsWith("## ["));
  return lines.slice(first + 1, next < 0 ? undefined : next).join("\n");
}

// Check the deadline table against the same source shipped with Hooks.
// The release owner still matches each named host version to its real-host results.
export function checkDeadlineTable(body, source, events) {
  if (source.includes("TODO(item 17, S36)")) {
    throw new Error("Finish selecting the qualified Hooks routes in packages/hooks/bin/guard-events.mjs");
  }
  const { FRONT_COMBINATIONS, GUARD_EVENTS, HOOK_TIMEOUTS, frontLimitMs, WORKERS_PER_ROUTE } = events;
  const pending = new Set(FRONT_COMBINATIONS);
  if (pending.size !== FRONT_COMBINATIONS.length) throw new Error("Duplicate Hooks route in FRONT_COMBINATIONS");
  const heading = DEADLINE_HEADING;
  const counts = [...body.matchAll(/\ball (\d+) places for the same host/g)];
  if (counts.some((m) => m[1] !== String(WORKERS_PER_ROUTE))) throw new Error("Check the worker count in CHANGELOG.md");

  const header = DEADLINE_HEADER;
  const lines = body.split("\n").map((line) => line.trim());
  const start = lines.indexOf(header);
  if (start < 0 && pending.size === 0) return;
  if (start < 0 || start !== lines.lastIndexOf(header) || !/^\|(?:\s*:?-{3,}:?\s*\|){7}$/.test(lines[start + 1])) {
    throw new Error("Expected one Hooks deadline table in CHANGELOG.md");
  }

  // Known issue 141 points readers here for the per-route limit.
  if (pending.size) {
    const title = lines.indexOf(heading);
    if (title < 0 || title !== lines.lastIndexOf(heading)) throw new Error("Check the Hooks deadline heading in CHANGELOG.md");
    const next = lines.findIndex((line, i) => i > title && /^#{1,3}\s/.test(line));
    const end = next < 0 ? lines.length : next;
    if (start <= title || start >= end) throw new Error("Keep the Hooks deadline table under its heading");
    const section = lines.slice(title + 1, end).join("\n");
    if (counts.length !== 1 || !section.includes(counts[0][0])) throw new Error("Include one worker count in the Hooks deadline section");
  }

  const hosts = new Map([["Claude Code", "claude-code"], ["Codex", "codex"], ["Cursor", "cursor"]]);
  const systems = new Map([["Linux", "linux"], ["macOS", "darwin"]]);
  const routes = new Map([["Direct", "entry"], ["Plugin", "plugin"]]);
  for (const line of lines.slice(start + 2)) {
    if (!line.startsWith("|")) break;
    const fields = line.slice(1, -1).split("|").map((field) => field.trim());
    if (!line.endsWith("|") || fields.length !== 7) throw new Error("Malformed Hooks deadline row in CHANGELOG.md");
    const [name, version, system, method, tools, target, timeout] = fields;
    const host = hosts.get(name);
    const key = [host, systems.get(system), routes.get(method)].join("/");
    if (!pending.delete(key)) throw new Error(`Unexpected or repeated Hooks row for ${name} on ${system} (${method})`);
    if (!version || /[⟦⟧]/u.test(version)) throw new Error(`Name the verified host version for ${key}`);
    const names = GUARD_EVENTS[host];
    if (tools !== names.map((event) => "`" + event + "`").join(", ")) throw new Error(`Check tool events for ${key}`);
    for (const event of names) {
      if (target !== frontLimitMs(host, event) / 1000 + " s" || timeout !== HOOK_TIMEOUTS[host][event] + " s") {
        throw new Error(`Check target and timeout for ${key} (${event})`);
      }
    }
  }
  if (pending.size) throw new Error(`Missing Hooks rows for ${[...pending].join(", ")}`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const read = (file) => readFileSync(new URL("../" + file, import.meta.url), "utf8");
  try {
    const mode = process.argv[2];
    if (process.argv.length !== 3 || !["--check", "--print"].includes(mode)) {
      throw new Error("Usage: node scripts/release-notes.mjs --check|--print");
    }
    const { version } = JSON.parse(read("packages/core/package.json"));
    const witness = JSON.parse(read("packages/witness/package.json"));
    if (!version || version !== witness.version) throw new Error("Core and witness need the same release version");
    const changelog = read("CHANGELOG.md");
    const body = releaseNotes(changelog, version);
    const source = read("packages/hooks/bin/guard-events.mjs");
    checkDeadlineTable(deadlineEntry(changelog, body), source, await import("../packages/hooks/bin/guard-events.mjs"));
    if (mode === "--print") process.stdout.write(body);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
