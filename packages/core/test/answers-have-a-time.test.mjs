// An "allowed" is good for one state and one time (Astra, 26 December 2026, B17). What a caller of the package reads at the
// name they import must say so: the words are looked up as an editor does, through the built declarations of each public
// entry point, aliases and destructured exports included.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const PKG = join(dirname(fileURLToPath(import.meta.url)), "..");
const { exports } = JSON.parse(readFileSync(join(PKG, "package.json"), "utf8"));
const entry = (name) => join(PKG, exports[name].types);
const program = ts.createProgram([".", "./local", "./policy", "./adapter"].map(entry), {
  module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, target: ts.ScriptTarget.ES2023, strict: true, skipLibCheck: true, noEmit: true, types: [],
});
const checker = program.getTypeChecker();
const words = (symbol) => ts.displayPartsToString(symbol.getDocumentationComment(checker)).replace(/\s+/g, " ");
const exported = (from, name) => {
  const symbol = checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(entry(from)))).find((s) => s.name === name);
  assert.ok(symbol, `${name} is exported from ${from}`);
  return symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
};

for (const [from, name, ...says] of [
  [".", "authorizeState", /supplied state and evaluation time only/, /reserves nothing/, /current session, role tenure and remaining budget/, /recording path/],
  [".", "authorizePortable", /supplied events and evaluation time only/, /reserves nothing/, /whole or the latest history/, /current session, role tenure and remaining budget/],
  [".", "evaluateAuthorityPath", /supplied scope and evaluation time only/, /reserves nothing/, /No history is replayed/, /current trusted history and time/],
  [".", "evaluatePolicy", /one policy's answer/, /not Core's approval/, /reserves nothing/, /decides again/],
  ["./local", "evaluatePolicy", /not Core's approval/],
  ["./policy", "evaluatePolicy", /not Core's approval/],
  [".", "PolicyDecision", /not Core's approval/],
  [".", "ObservationDecision", /never a permission to act later/, /reserves nothing/, /not at the runtime session or the role tenure/],
  ["./local", "Decision", /never a permission to act later/],
  [".", "observeHistory", /Give at to ask about now|Give `at` to ask about now/],
]) test(`the words at ${name} (${from}) say for when and for what an ALLOW is good`, () => {
  const text = words(exported(from, name));
  for (const pattern of says) assert.match(text, pattern);
});

test("owner.authorize names the head and the time of its answer", () => {
  const owner = checker.getDeclaredTypeOfSymbol(exported(".", "LocalOwner"));
  assert.match(words(owner.getProperty("authorize")), /current head and .*not a permission to act later/);
});

test("owner.grant and owner.prohibit say what an end date in the past, or in seconds, does", () => {
  const owner = checker.getDeclaredTypeOfSymbol(exported(".", "LocalOwner"));
  assert.match(words(owner.getProperty("grant")), /milliseconds since 1970.*already past, or was given in seconds, is recorded without a warning, and the grant then allows nothing/);
  assert.match(words(owner.getProperty("prohibit")), /already past, or was given in seconds.*the prohibition then forbids nothing/);
});
