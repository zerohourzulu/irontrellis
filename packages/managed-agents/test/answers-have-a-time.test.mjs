// The words an editor shows at resolveAlwaysAsk say how long its answer is good (Astra, 26 December 2026, B17).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const entry = fileURLToPath(new URL("../dist/index.d.ts", import.meta.url));
const program = ts.createProgram([entry], { module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, target: ts.ScriptTarget.ES2023, strict: true, skipLibCheck: true, noEmit: true, types: [] });
const checker = program.getTypeChecker();
const words = (symbol) => ts.displayPartsToString(symbol.getDocumentationComment(checker)).replace(/\s+/g, " ");
const exported = (name) => {
  const symbol = checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(entry))).find((s) => s.name === name);
  assert.ok(symbol, `${name} is exported`);
  return symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
};

test("the words at resolveAlwaysAsk say that a confirmation sent later needs a new call", () => {
  const text = words(exported("resolveAlwaysAsk"));
  for (const pattern of [/this one asking event/, /reserves nothing and records nothing/, /sent later needs a new call/, /live request, the host's configuration and the agent's authority again/]) assert.match(text, pattern);
});

test("the words at governed say that decide is advisory and that record decides again", () => {
  assert.match(words(exported("governed")), /decide.* is advisory: .*reserves nothing and records nothing; .*record.* decides again/);
});
