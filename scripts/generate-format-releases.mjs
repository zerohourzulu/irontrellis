#!/usr/bin/env node
/**
 * docs/reference/format-releases.md: the table of packages/core/src/format-releases.ts, for readers.
 *
 *   node scripts/generate-format-releases.mjs           # rewrite the page
 *   node scripts/generate-format-releases.mjs --check   # exit 1 when the page differs from the table
 *
 * The whole page is generated (the coherence gate allows generated-block markers in one file only);
 * packages/core/test/format-releases.test.mjs runs the same check.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export const PAGE = fileURLToPath(new URL("../docs/reference/format-releases.md", import.meta.url));

const SECTIONS = [
  ["history-format", "History formats (genesis `versions.eventSchemaVersion`)"],
  ["genesis-version", "Other genesis literals"],
  ["signature-scheme", "Signature schemes (genesis `versions.signatureScheme`)"],
  ["store-line", "Store line formats (each line's `version`)"],
  ["side-file", "Side files"],
  ["artifact", "Witness protocol artifacts"],
  ["event-data", "Literals inside event data"],
  ["operation", "Operation versions a call names"],
];

const cell = (text) => String(text).replaceAll("|", "\\|")
  // Keep the complete side-file path visible when Markdown treats <history> as a tag.
  .replace(/<history>\.[A-Za-z0-9.<>-]+/g, (path) => "`" + path + "`");

/** The page, from the module's table. */
export function render(m) {
  const lines = [
    "# Format and version labels: which release reads them",
    "",
    "The format and version labels IronTrellis readers check, and the first IronTrellis release that reads each. When a",
    "reader refuses a label, its message names the label and this release (\"this history needs IronTrellis `<release>` or",
    "later\"), or, for a label not in this table, says that the label is not known to this release and may come from a",
    "newer IronTrellis. The error code and the verdict do not change; where the error carries a detail record, the",
    "refused label is also in `detail.formatLabel` (`label`, `expected`, `known`, and for a known label `firstRelease`,",
    "`predatesPublicHistory` and `readAs`). A refused label is repeated only when it is a lowercase `name/version` of",
    "printable ASCII, at most 96 bytes; anything else gets the generic refusal, without `detail.formatLabel`.",
    "",
    `The public history starts at ${m.FIRST_PUBLIC_RELEASE}. A label marked \"(first public release)\" was already read`,
    "by the first public commit: it may be older than that release, but no earlier release is public.",
    "",
    "The table is `FORMAT_RELEASES` in `packages/core/src/format-releases.ts`, exported by `@ramex-labs/irontrellis`.",
    "This page is generated from it by `node scripts/generate-format-releases.mjs`; the Core test",
    "`format-releases.test.mjs` fails when the page and the table differ, or when one of three forms in the reader",
    "packages (Core, the CLI, the witness, the hooks, managed agents, remote and remote tools; `.ts` and `.mjs`) has no",
    "entry:",
    "",
    "- a quoted `name/version` literal;",
    "- a label built from parts, in one of two forms on a single line: a template literal that starts with `irontrellis-`",
    "  or `continuity-` and holds a `${…}` and a `/`; or a quoted fragment that starts with `irontrellis-` or",
    "  `continuity-` followed by `+`, or a `+` followed by a quoted `/` and a digit. Each must be the direct argument of",
    "  `knownFormatLabel(…)` (which throws for a label without an entry) or start with a template listed in",
    "  `FORMAT_LABELS_CONSTRUCTED`. Comment lines are skipped;",
    "- an expected label a refusal names (`formatLabelNote` throws for one without an entry).",
    "",
    "The scan does not see a template over several lines, a label whose `irontrellis-` or `continuity-` prefix is itself",
    "a variable or a `${…}`, a label joined with `concat()` or `join()`, or a label read from a value set elsewhere.",
    "Such a label is outside the check.",
    "",
  ];
  for (const [kind, title] of SECTIONS) {
    const rows = m.FORMAT_RELEASES.filter((e) => e.kind === kind);
    if (rows.length === 0) continue;
    lines.push(`## ${title}`, "", "| Label | Read as | First release that reads it |", "|---|---|---|");
    for (const e of rows) lines.push(`| \`${cell(e.label)}\` | ${cell(e.readAs)} | ${cell(m.releaseText(e))} |`);
    lines.push("");
  }
  const kinds = new Set(SECTIONS.map(([kind]) => kind));
  const stray = m.FORMAT_RELEASES.filter((e) => !kinds.has(e.kind));
  if (stray.length > 0) throw new Error(`no section for kind ${stray[0].kind}`);
  lines.push("## Labels no reader compares on their own", "", "These literals appear in the code but are hashed, derived or written, never checked on their own, so no refusal names them.", "", "| Label | Why |", "|---|---|");
  for (const [label, why] of Object.entries(m.FORMAT_LABELS_NOT_READ)) lines.push(`| \`${cell(label)}\` | ${cell(why)} |`);
  lines.push("");
  return lines.join("\n");
}

export async function loadTable() {
  return import(new URL("../packages/core/src/format-releases.ts", import.meta.url).href);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const next = render(await loadTable());
  let page = "";
  try { page = readFileSync(PAGE, "utf8"); } catch { /* first run */ }
  if (process.argv.includes("--check")) {
    if (next !== page) { console.error(`${PAGE} differs from packages/core/src/format-releases.ts; run node scripts/generate-format-releases.mjs`); process.exit(1); }
    console.log("docs/reference/format-releases.md matches the table");
  } else if (next !== page) {
    writeFileSync(PAGE, next);
    console.log(`wrote ${PAGE}`);
  }
}
