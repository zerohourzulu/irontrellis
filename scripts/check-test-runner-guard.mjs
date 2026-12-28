#!/usr/bin/env node
// Every test file under packages/ imports scripts/test-runner-only.mjs, itself or through the modules it imports statically, so a
// file started without its package's runner stops before its first test (that module says why). Exit 0 when all do, 1 with the
// names of those that do not, 2 when it could not look. With --write it adds the import to each of them, in front of the file's
// first import and on the same line: no line number of a test file moves (scripts/check-test-asserts-baseline.txt and
// scripts/check-exit-streams.mjs name lines).
//   node scripts/check-test-runner-guard.mjs [--write] [--root=<checkout>]     (--root is for the checker's own tests)
// Read with the repository's typescript: an import inside a string (a child program's text) does not count, and neither does
// import(), which runs after the file's own code has begun.
import { createRequire } from "node:module";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const unknown = args.filter((a) => a !== "--write" && !/^--root=./.test(a));
if (unknown.length > 0) { console.error("check-test-runner-guard: unknown argument " + unknown.join(" ")); process.exit(2); }
const root = resolve(args.find((a) => a.startsWith("--root="))?.slice("--root=".length) ?? HERE);
/** Not ours to change: reference-0.2 and reference-0.3 are frozen copies of earlier releases (reference-0.3/verify-freeze.mjs). */
const FROZEN = new Set(["reference-0.2", "reference-0.3"]);

let ts;
for (const name of readdirSync(join(HERE, "packages"))) {
  try { ts = createRequire(join(HERE, "packages", name, "package.json"))("typescript"); break; } catch { /* the next package */ }
}
if (ts === undefined) { console.error("check-test-runner-guard: typescript is not installed in any package (run pnpm install first)"); process.exit(2); }

const GUARD = join(root, "scripts", "test-runner-only.mjs");
const files = [];
const walk = (dir) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === "node_modules" || e.name === "dist" || e.name.startsWith(".")) continue;
    if (e.isDirectory()) walk(join(dir, e.name));
    else if (e.name.endsWith(".test.mjs")) files.push(join(dir, e.name));
  }
};
for (const name of readdirSync(join(root, "packages")).sort()) if (!FROZEN.has(name) && statSync(join(root, "packages", name)).isDirectory()) walk(join(root, "packages", name));
if (files.length === 0) { console.error("check-test-runner-guard: no test files found under " + join(root, "packages")); process.exit(2); }

const known = new Map();
/** A module's static imports: the relative ones as paths, and where the first import statement starts. */
function importsOf(file) {
  let found = known.get(file);
  if (found === undefined) {
    const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, false, file.endsWith(".ts") || file.endsWith(".mts") ? ts.ScriptKind.TS : ts.ScriptKind.JS);
    const statements = source.statements.filter((s) => (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) && s.moduleSpecifier !== undefined && !s.importClause?.isTypeOnly && !s.isTypeOnly);
    found = { paths: statements.map((s) => s.moduleSpecifier.text).filter((t) => /^\.\.?\//.test(t)).map((t) => resolve(dirname(file), t.replace(/[?#].*$/, ""))),
      first: statements.length === 0 ? undefined : statements[0].getStart(source) };
    known.set(file, found);
  }
  return found;
}
function guarded(file) {
  const seen = new Set([file]), queue = [file];
  while (queue.length > 0) {
    for (const path of importsOf(queue.pop()).paths) {
      if (path === GUARD) return true;
      if (!seen.has(path) && existsSync(path) && /\.(?:mjs|js|mts|ts)$/.test(path)) { seen.add(path); queue.push(path); }
    }
  }
  return false;
}

const name = (file) => relative(root, file).split(sep).join("/");
let missing = files.filter((file) => !guarded(file));
if (args.includes("--write")) {
  for (const file of missing) {
    const text = readFileSync(file, "utf8"), at = importsOf(file).first;
    if (at === undefined) { console.error("check-test-runner-guard: " + name(file) + " has no import to put it in front of"); continue; }
    const from = relative(dirname(file), GUARD).split(sep).join("/");
    writeFileSync(file, text.slice(0, at) + "import " + JSON.stringify(from) + "; " + text.slice(at));
    known.delete(file);
    console.log("added to " + name(file));
  }
  missing = files.filter((file) => !guarded(file));
}
for (const file of missing) console.error("FAIL " + name(file) + " does not import scripts/test-runner-only.mjs, itself or through a support module: started by hand it would run with the caller's own ~/.irontrellis (add it with --write)");
console.log("check-test-runner-guard: " + files.length + " test files, " + missing.length + " without the guard");
process.exit(missing.length === 0 ? 0 : 1);
