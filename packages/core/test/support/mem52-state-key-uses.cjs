// Usage: node scan-state-keys.cjs path/to/packages/core
const {createRequire} = require('node:module');
const path = require('node:path');
const assert = require('node:assert/strict');
const core = path.resolve(process.argv[2]);
const ts = createRequire(path.join(core, 'package.json'))('typescript');
const config = ts.readConfigFile(path.join(core, 'tsconfig.json'), ts.sys.readFile);
assert(!config.error);
const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, core);
assert.equal(parsed.errors.length, 0);
const program = ts.createProgram(parsed.fileNames, parsed.options);
const checker = program.getTypeChecker();
const types = program.getSourceFile(path.join(core, 'src/types.ts'));
const symbol = checker.getExportsOfModule(checker.getSymbolAtLocation(types)).find(s => s.name === 'ReplayState');
const state = checker.getDeclaredTypeOfSymbol(symbol);
const sites = [];
const operations = new Set(['add', 'get', 'set', 'delete', 'has']);
for (const file of parsed.fileNames.toSorted()) {
  const source = program.getSourceFile(file);
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
        && operations.has(node.expression.name.text) && node.arguments.length) {
      const key = node.arguments[0];
      const type = checker.getNonNullableType(checker.getTypeAtLocation(key));
      if (!(type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Never))
          && checker.isTypeAssignableTo(type, state)) {
        sites.push({file: path.relative(core,file), line: source.getLineAndCharacterOfPosition(node.getStart()).line + 1,
          receiver: node.expression.expression.getText(source), method: node.expression.name.text, key: key.getText(source)});
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
assert(sites.length, 'no typed state keys discovered');
console.log(JSON.stringify(sites,null,2));
