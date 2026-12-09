// AT-M10 source inventory. Run with Node from a Core checkout with its dev dependencies.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 2 && args[0] === '--check'),
  'usage: node mem52-inventory.mjs [--check source-inventory.json]');
const core = fileURLToPath(new URL('../../', import.meta.url));
const configPath = resolve(core, 'tsconfig.json');
const formatError = diagnostic => ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n');
const config = ts.readConfigFile(configPath, ts.sys.readFile);
if (config.error) throw Error(formatError(config.error));
const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, dirname(configPath));
assert.equal(parsed.errors.length, 0, parsed.errors.map(formatError).join('\n'));
const program = ts.createProgram(parsed.fileNames, parsed.options);
const checker = program.getTypeChecker();
const syntaxErrors = program.getSyntacticDiagnostics();
assert.equal(syntaxErrors.length, 0, syntaxErrors.map(formatError).join('\n'));

function exportedType(file, name) {
  const source = program.getSourceFile(resolve(core, 'src', file));
  const symbol = checker.getExportsOfModule(checker.getSymbolAtLocation(source))
    .find(entry => entry.name === name);
  assert(symbol, `missing export ${name} in ${file}`);
  return symbol.flags & ts.SymbolFlags.Value
    ? checker.getTypeOfSymbolAtLocation(symbol, symbol.valueDeclaration)
    : checker.getDeclaredTypeOfSymbol(symbol);
}

function stringTuple(file, name) {
  const type = exportedType(file, name);
  assert(checker.isTupleType(type), `${name} is not a tuple`);
  const result = checker.getTypeArguments(type).map(item => {
    assert(item.isStringLiteral(), `nonliteral member of ${name}`);
    return item.value;
  });
  assert(result.length && new Set(result).size === result.length, `empty or duplicate ${name}`);
  return result;
}

// Keep all fields so an alias, an inherited field or an optional union cannot
// disappear merely because its declared type doesn't spell Map, Set or Array.
function fieldsOf(file, name) {
  const fields = Object.create(null);
  for (const field of checker.getPropertiesOfType(exportedType(file, name))) {
    const decl = field.valueDeclaration;
    assert(decl?.type, `state field without a type declaration: ${field.name}`);
    fields[field.name] = {
      optional: Boolean(field.flags & ts.SymbolFlags.Optional),
      type: decl.type.getText(),
    };
  }
  return { ...fields };
}

// Resolve the constructed instance to the standard library declaration. This
// includes aliases and qualified constructors while excluding user-defined namesakes.
const weakTypes = new Set(['WeakMap', 'WeakSet', 'WeakRef', 'FinalizationRegistry']);
function weakConstructor(node) {
  if (!ts.isNewExpression(node)) return undefined;
  const symbol = checker.getTypeAtLocation(node).getSymbol();
  if (weakTypes.has(symbol?.name) && symbol.declarations?.some(
    declaration => program.isSourceFileDefaultLibrary(declaration.getSourceFile()))) {
    return symbol.name;
  }
}

const weakCollectionSites = [];
for (const file of parsed.fileNames.toSorted()) {
  const source = program.getSourceFile(file);
  function visit(node) {
    const constructor = weakConstructor(node);
    if (constructor) {
      weakCollectionSites.push({
        file: relative(core, file),
        line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
        binding: node.parent.name?.getText(source) ?? null,
        constructor,
        keyType: node.typeArguments?.[0]?.getText(source) ?? null,
      });
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}

const inventory = {
  recordKinds: stringTuple('state-records.ts', 'STATE_RECORD_KINDS'),
  eventTypes: stringTuple('types.ts', 'EVENT_TYPES'),
  stateFields: fieldsOf('state.ts', 'MutableReplayState'),
  replayStateFields: fieldsOf('types.ts', 'ReplayState'),
  weakCollectionSites,
};
if (args.length) {
  // Locations are navigation hints. Keep every occurrence for the comparison.
  const comparable = ({ weakCollectionSites, ...rest }) => ({
    ...rest,
    weakCollectionSites: weakCollectionSites.map(({ line, ...site }) => site),
  });
  const expected = JSON.parse(readFileSync(args[1], 'utf8'));
  assert.deepEqual(comparable(inventory), comparable(expected), 'Core inventory differs');
} else {
  process.stdout.write(JSON.stringify(inventory, null, 2) + '\n');
}
