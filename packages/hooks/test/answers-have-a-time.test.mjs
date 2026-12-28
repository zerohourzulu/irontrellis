// The words an editor shows at decideTool say for what its answer is good (Astra, 26 December 2026, B17).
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

test("the words at decideTool say that an answer is for one call and uses up nothing", () => {
  const text = words(exported("decideTool"));
  for (const pattern of [/this one tool call/, /Do not keep it for a later call/, /records nothing and uses up nothing/]) assert.match(text, pattern);
});
