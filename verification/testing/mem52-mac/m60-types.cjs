// m60-types01: use a compiler host overlay for the rename; no source edits.
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const ts = require(path.resolve(process.argv[2], 'typescript'));
const root = path.resolve(__dirname, '../../..'), core = path.join(root,'packages/core');
const gateway = path.join(root,'packages/mcp-gateway/src'), decl = path.join(core,'src/record-read-facts.ts');
const pkg = require(path.join(core,'package.json')), paths = {};
for (const [sub, entry] of Object.entries(pkg.exports)) {
  if (entry.types?.startsWith('./dist/')) paths[pkg.name + sub.slice(1)] =
    [path.join(core, entry.types.replace('dist/','src/').replace('.d.ts','.ts'))];
}
const probes = new Map();
for (const [label, type] of [['operator','RecordReadFacts'],['relay','RelayRecordReadFacts["operation"]']]) {
  probes.set(path.join(__dirname,label + '.mts'), [
    'import type {RecordReadFacts, RelayRecordReadFacts} from "@ramex-labs/irontrellis/adapter";',
    'import {factsView} from "../../../packages/mcp-gateway/src/verify-family.ts";',
    'declare const row: ' + type + ';', 'const id: string = row.intentId;', 'factsView(row, undefined, "sha256");'
  ].join('\n'));
}
const config = ts.readConfigFile(path.join(root,'tsconfig.base.json'), ts.sys.readFile);
const opts = ts.convertCompilerOptionsFromJson(config.config.compilerOptions, root).options;
Object.assign(opts, {noEmit:true, allowImportingTsExtensions:true, paths, typeRoots:[path.resolve(process.argv[2],'@types')]});
const sourceFiles = fs.readdirSync(gateway,{recursive:true}).filter(name => name.endsWith('.ts'));
let casts = 0;
let unionSeen = 0;
for (const name of sourceFiles) {
  const file = ts.createSourceFile(name,fs.readFileSync(path.join(gateway,name),'utf8'),ts.ScriptTarget.Latest,true);
  function visit(n) {
    if (ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)) {
      assert.doesNotMatch(n.type.getText(),/\bSharedOperationFacts\b/,name);
      casts++;
    }
    if (ts.isFunctionDeclaration(n) && n.name?.text === 'factsView') {
      unionSeen++;
      assert.deepEqual(n.parameters[0].type.types.map(t => t.getText()).sort(), ['RecordReadFacts','SharedOperationFacts']);
    }
    ts.forEachChild(n, visit);
  }
  visit(file);
}
assert.equal(unionSeen,1);
function check(mutate) {
  const host = ts.createCompilerHost(opts), get = host.getSourceFile;
  host.resolveModuleNameLiterals = (names, importer) => names.map(({text}) => {
    if (text === '#test-seams') {
      const src = importer.startsWith(core + path.sep) ? path.join(core,'src') : gateway;
      return {resolvedModule:{resolvedFileName:path.join(src,'seams-inert.ts'), extension:ts.Extension.Ts}};
    }
    return ts.resolveModuleName(text, importer, opts, host);
  });
  host.getSourceFile = (name,version,...rest) => {
    if (probes.has(name)) return ts.createSourceFile(name,probes.get(name),version,true);
    if (mutate && name === decl) {
      const raw = fs.readFileSync(name,'utf8'), needle = '  intentId: string;';
      assert.equal(raw.split(needle).length,2);
      return ts.createSourceFile(name,raw.replace(needle,'  renamedIntentId: string;'),version,true);
    }
    return get(name,version,...rest);
  };
  const program = ts.createProgram([...probes.keys(),path.join(gateway,'retained-request.ts'),path.join(gateway,'snapshot2.ts')],opts,host);
  return ts.getPreEmitDiagnostics(program).map(d => ({
    file:d.file?.fileName, code:d.code, message:ts.flattenDiagnosticMessageText(d.messageText,'\n')}));
}
const baseline = check(false), mutant = check(true);
console.log(JSON.stringify({compiler:ts.version, filesAudited:sourceFiles.length, casts, baseline,mutant},null,2));
assert.deepEqual(baseline,[]);
for (const probe of probes.keys()) assert.ok(mutant.some(d => d.file===probe && d.code===2339 && d.message.includes('intentId')));

assert.ok(mutant.some(d=>d.file===path.join(gateway,'retained-request.ts') && d.code===2339 && d.message.includes('intentId')));
