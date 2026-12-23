// Inspect packed Core without looking up an install owner or opening an account.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

export function checkInstallHomeReads(root, paths) {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.name, "@ramex-labs/irontrellis");
  assert.equal(manifest.imports["#test-seams"].default, "./dist/seams-inert.js");
  const markers = ["irontrellis-account-", "with-test-seams-v1", "No checkout account home is bound",
    "bindAccountHomeForTests", "makeAccountHomeForChild", "createAccountHomeForTests",
    "publishAccountForTests", "step1-account-preload.mjs", "step1-account-publish.mjs"];
  const statements = [];
  let scripts = 0;
  for (const path of paths) {
    assert.ok(!path.startsWith("test/"), path);
    const data = readFileSync(join(root, path));
    for (const marker of markers) assert.ok(!data.includes(marker), path + " includes " + marker);
    if (!/\.[cm]?js$/.test(path)) continue;
    scripts++;
    const file = ts.createSourceFile(path, data.toString("utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
    assert.equal(file.parseDiagnostics.length, 0, path);
    const owner = path === "dist/install-owner.js";
    const found = new Set();
    function visit(node) {
      // A conditional can mention the binding twice. Keep each distinct statement once.
      if ((ts.isIdentifier(node) || ts.isStringLiteralLike(node)) &&
          (node.text === "INSTALL_HOME" || (owner && ["userInfo", "account", "homedir", "#test-seams"].includes(node.text)))) {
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
    'dist/install-owner.js import { INSTALL_HOME } from "#test-seams";',
    'dist/install-owner.js import { hostname, userInfo } from "node:os";',
    "dist/install-owner.js const account = userInfo();",
    "dist/install-owner.js const { uid } = account;",
    "dist/install-owner.js const homedir = INSTALL_HOME ? INSTALL_HOME() : account.homedir;",
    'dist/install-owner.js const lock = join(homedir, ".irontrellis", "guard", "install.lock");',
    "dist/seams-inert.js export const INSTALL_HOME = undefined;",
  ].sort());
  return { scripts, statements };
}
