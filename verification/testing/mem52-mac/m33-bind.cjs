// Check every retained executable against the corresponding H10 source.
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const root = path.resolve(process.argv[2]);
const ts = require(path.join(root,'packages/core/node_modules/typescript'));
const cfg = require(path.join(root,'tsconfig.base.json')).compilerOptions;
const opts = ts.convertCompilerOptionsFromJson(cfg,root).options;
const sha = b=>createHash('sha256').update(b).digest('hex');
for (const pkg of ['core','mcp-gateway']) {
  const base=path.join(root,'packages',pkg), dist=path.join(base,'dist');
  for (const rel of fs.readdirSync(dist,{recursive:true}).filter(f=>/\.(?:mjs|js)$/.test(f)).sort()) {
    const js = fs.readFileSync(path.join(dist,rel),'utf8');
    const src = path.join(base,'src',rel.replace(/\.js$/,'.ts'));
    const input = fs.readFileSync(src,'utf8');
    if (rel.endsWith('.mjs')) {
      // copy-esm copies these hand-written modules verbatim.
      assert.equal(js,input,rel);
    } else {
      const map=JSON.parse(fs.readFileSync(path.join(dist,rel+'.map')));
      assert.deepEqual(map.sourcesContent,[input],rel);
      const built=ts.transpileModule(input,{compilerOptions:{...opts,module:ts.ModuleKind.ESNext},fileName:src}).outputText;
      assert.equal(sha(js),sha(built),rel);
    }
    console.log(pkg,rel,sha(input),sha(js));
  }
}
