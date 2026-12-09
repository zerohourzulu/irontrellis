#!/usr/bin/env node
/**
 * docs/reference/override-notices.md: the override notice catalog of packages/core/src/notices.ts, for readers and
 * auditors.
 *
 *   node scripts/generate-override-notices.mjs           # rewrite the page
 *   node scripts/generate-override-notices.mjs --check   # exit 1 when the page differs from the catalog
 *
 * packages/core/test/notices.test.mjs runs the same check.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export const PAGE = fileURLToPath(new URL("../docs/reference/override-notices.md", import.meta.url));

/** The page, from the catalog module. */
export function render(m) {
  const lines = [
    "# Override notices: the exact texts",
    "",
    "When an IronTrellis CLI command records an override, it displays its notice and asks the operator",
    "for a disposition comment (one line, up to 200 characters, at the prompt or with `--reason`). The disposition records",
    "the notice's id and the sha256 of its exact text, so an auditor can see which words the operator was shown.",
    "",
    "The history format also registers `hook init --allow run-shell`. Its notice is available by path and ID.",
    "Hook init does not yet record a disposition for this path.",
    "",
    "- **The hash** is sha256 over the exact text below as UTF-8, with LF line endings and exactly one trailing LF.",
    "- **Catalog history.** Fifteen proposed notice IDs were withdrawn during 1.0.0-rc.3 development. The hook init notice",
    "  was restored before publication because the history format already registers its path.",
    "- **After publication, the catalog is append-only.** Each entry keeps its published text, including after retirement.",
    "  A wording change gets a new edition (`/2`), so earlier records still resolve to the words shown.",
    "- **An id this release does not know** (a newer release, or a fork) resolves to: \"notice text not in this",
    "  release's catalog; the signed hash identifies which text was shown, but not what it said\".",
    "",
    "The catalog is `OVERRIDE_NOTICES` in `packages/core/src/notices.ts`, exported by `@ramex-labs/irontrellis`. This page",
    "is generated from it by `node scripts/generate-override-notices.mjs`.",
    "",
    "| Notice | Path | sha256 |",
    "|---|---|---|",
  ];
  for (const n of m.OVERRIDE_NOTICES) lines.push(`| \`${n.noticeId}\` | ${n.pathIds.length === 0 ? "retired: no path shows it" : n.pathIds.map((p) => `\`${p}\``).join(", ")} | \`${m.noticeSha256(n.text)}\` |`);
  for (const n of m.OVERRIDE_NOTICES) {
    lines.push("", `## \`${n.noticeId}\``, "", `First shipped in ${n.firstRelease}.${n.pathIds.length === 0 ? " Retired: no path shows it; a recorded id still resolves to this text." : ""} sha256 \`${m.noticeSha256(n.text)}\`.`, "", "```text", n.text.replace(/\n$/, ""), "```");
  }
  return `${lines.join("\n")}\n`;
}

export async function loadCatalog() {
  return import(new URL("../packages/core/src/notices.ts", import.meta.url).href);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const page = render(await loadCatalog());
  if (process.argv.includes("--check")) {
    let current = "";
    try { current = readFileSync(PAGE, "utf8"); } catch { /* missing */ }
    if (current !== page) { process.stderr.write("docs/reference/override-notices.md differs from the catalog: run node scripts/generate-override-notices.mjs\n"); process.exit(1); }
  } else {
    writeFileSync(PAGE, page);
    process.stdout.write(`wrote ${PAGE}\n`);
  }
}
