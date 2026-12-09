// MR-415.2 / MR-418 (gate69, Windows): Node loads a preload (--import, --loader, --experimental-loader) and a dynamic import()
// from a URL; on Windows a bare path (C:\...) is read as a URL scheme and fails (ERR_UNSUPPORTED_ESM_URL_SCHEME). This static check
// runs on every platform: in the test sources of every package (reference-0.3 is frozen and skipped) and in scripts/, the value
// after a preload flag must be a file URL (pathToFileURL(...).href, new URL(...).href, import.meta.resolve, a file: literal, or a
// name bound to one), and import() must not take a name built by fileURLToPath plus a suffix.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", "reference-0.3"]);
function sources(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) { if (!SKIP_DIRS.has(entry.name)) sources(join(dir, entry.name), out); }
    else if (/\.(mjs|cjs|js|ts)$/.test(entry.name)) out.push(join(dir, entry.name));
  }
  return out;
}
const files = [...sources(join(ROOT, "scripts")), ...readdirSync(join(ROOT, "packages")).filter((p) => !SKIP_DIRS.has(p))
  .flatMap((p) => { try { return sources(join(ROOT, "packages", p, "test")); } catch { return []; } })];
const URLISH = /pathToFileURL\([\s\S]*\)\.href|new URL\([\s\S]*\)\.href|import\.meta\.resolve\(|^['"`]file:/;
const bound = (src, name) => new RegExp(`(?:const|let|var)\\s+(?:[^;=]*[,{\\s])?${name.replace(/\$/g, "\\$")}\\s*=\\s*([^;\\n]+)`).exec(src)?.[1];
// Read and kept: each names its file, the exact text, and why it is no bare path. A stale entry (its text gone) fails the check.
const EXEMPT = [
  { file: "packages/mcp-gateway/test/public-refusals-cli.test.mjs", text: "['--import', preload]", why: "run()'s preload parameter; its only callers pass hook, new URL(...).href" },
];

test("MR-418: every preload flag in the tests and scripts names a file URL, and no import() takes a fileURLToPath path", () => {
  const found = [], exemptSeen = new Set();
  for (const path of files) {
    const rel = relative(ROOT, path).split("\\").join("/"), src = readFileSync(path, "utf8");
    if (rel === "scripts/import-url-check.test.mjs") continue;
    // A flag as one array element, the value the next element.
    for (const m of src.matchAll(/(['"`])(--import|--loader|--experimental-loader)\1\s*,\s*([^\n]+)/g)) {
      const rest = m[3].trim(), line = src.slice(0, m.index).split("\n").length;
      const expr = /^(pathToFileURL|new URL|import\.meta\.resolve)\b/.test(rest) ? rest : (/^[A-Za-z_$][\w$]*/.exec(rest)?.[0] ?? rest.split(/[,\]\)]/)[0]).trim();
      if (/^['"`]--/.test(expr) || expr.startsWith("[")) continue; // a list of flags, not a flag and its value
      const exempt = EXEMPT.find((e) => e.file === rel && m[0].includes(e.text.slice(1, -1).split(",")[1]?.trim() ?? "\0") && src.includes(e.text));
      if (exempt) { exemptSeen.add(exempt.text); continue; }
      const value = /^[A-Za-z_$][\w$]*$/.test(expr) ? bound(src, expr) ?? "" : expr;
      if (!URLISH.test(value.trim())) found.push(`${rel}:${line} ${m[2]} ${expr}${value !== expr ? " = " + value.slice(0, 80) : ""}`);
    }
    // A flag joined to its value (--import=..., "--import " + x).
    for (const m of src.matchAll(/(['"`])(--import|--loader|--experimental-loader)[= ]\1\s*\+\s*([^\n]+)/g)) {
      const rest = m[3].trim();
      const expr = /^(pathToFileURL|new URL|import\.meta\.resolve)\b/.test(rest) ? rest : (/^[A-Za-z_$][\w$]*/.exec(rest)?.[0] ?? rest.split(/[,\]\)]/)[0]).trim();
      const value = /^[A-Za-z_$][\w$]*$/.test(expr) ? bound(src, expr) ?? "" : expr;
      if (!URLISH.test(value.trim())) found.push(`${rel}:${src.slice(0, m.index).split("\n").length} ${m[2]}= ${expr.slice(0, 80)}`);
    }
    // import(name + "...") where name is a fileURLToPath path.
    for (const m of src.matchAll(/\bimport\(\s*([A-Za-z_$][\w$]*)\s*\+/g)) {
      if (/fileURLToPath\(/.test(bound(src, m[1]) ?? "")) found.push(`${rel}:${src.slice(0, m.index).split("\n").length} import(${m[1]} + ...) with ${m[1]} a fileURLToPath path`);
    }
  }
  assert.deepEqual(found, [], "a bare path where Node needs a file URL (fails on Windows):\n" + found.join("\n"));
  for (const e of EXEMPT) assert.ok(exemptSeen.has(e.text), `the exemption for ${e.file} (${e.text}) still matches a flag: else remove it`);
});
