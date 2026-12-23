// The packed account override is undefined. The object inventory in TS-PACK-8
// covers frozen objects, whose reads must use own properties. Here the exact
// optional reads and their fallbacks are part of the startup contract.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

export function checkAccountStartReads(root, paths) {
  const statements = [];
  const scripts = paths.filter(path => /\.[cm]?js$/.test(path));
  for (const path of scripts) {
    const text = readFileSync(join(root, path), "utf8");
    const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
    assert.equal(file.parseDiagnostics.length, 0, path);
    // Count each statement once, even when the imported name and module
    // specifier both match. Preserve distinct occurrences of identical reads.
    const found = new Set();
    function visit(node) {
      if ((ts.isIdentifier(node) && node.text === "ACCOUNT_START") ||
          (ts.isStringLiteralLike(node) && (node.text === "#test-seams" || node.text === "ACCOUNT_START"))) {
        const statement = ts.findAncestor(node, ts.isStatement);
        assert.ok(statement, path);
        found.add(statement);
      }
      ts.forEachChild(node, visit);
    }
    visit(file);
    for (const statement of found) statements.push(path + " " + statement.getText(file));
  }
  assert.deepEqual(statements.sort(), [
    'dist/front.js import { HOOK_TIMING } from "#test-seams";',
    'dist/guard-account-reader.js import { ACCOUNT_START } from "#test-seams";',
    "dist/guard-account-reader.js const homedir = ACCOUNT_START?.home() ?? accountHome;",
    'dist/guard-entry.js import { ACCOUNT_START } from "#test-seams";',
    "dist/guard-entry.js if (!validAccountStartEnvironment(process.platform, ACCOUNT_START?.environment ?? process.env, process.getuid?.()))\n        return;",
    "dist/guard-entry.js const form = accountEventWords(ACCOUNT_START?.words(args) ?? args);",
    "dist/seams-inert.js export const ACCOUNT_START = undefined;",
    'hook-launch.mjs const { HOOK_TIMING } = await import("#test-seams");',
  ].sort());
  return { scripts: scripts.length, statements };
}
