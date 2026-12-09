import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('../../../../',import.meta.url));
const baseline = new URL('./mem52-private-callers.json',import.meta.url);
const watched = new Set(['recordRefs','admissionBudgetFacts','admissionBudgetFactsKey',
  'readAdmissionBudgetFacts','rememberAdmissionBudgetFacts','entityFacts','bindEntityFacts',
  'withFork','withRead','openCombinedReplaySession','CombinedReplaySession','CombinedSessionFork','forkReplayStatePrivate','withPrivateProspectiveEvent','prospectiveEvent']);
const hash = s => createHash('sha256').update(s).digest('hex');
// Include package roots, bin scripts and nested production packages as well as src.
function packageFiles() {
  const names = execFileSync('git',['ls-files','--cached','--others','--exclude-standard','-z','--','packages/'],{cwd:root,encoding:'utf8'});
  return names.split('\0').filter(name => name && !name.split('/').some(part=>part==='test'||part==='tests')).sort();
}
function owner(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isFunctionLike(p)) {
      if (p.name) return p.name.getText();
      if (p.parent.name) return p.parent.name.getText();
    }
  }
  return '<module>';
}
const [mode] = process.argv.slice(2);
// These examples are appended only to the in-memory source seen by this checker.
const controls = {
  '--gateway-caller': 'function newReader(session){ return session.withFork("private", fork => fork?.withRead(s => s.recordRefs.keys())); }',
  '--gateway-computed': 'function newReader(s,parts){ return Reflect.get(s,parts.join("")); }',
  '--raw': 'function newPrivateReader(s,id){return s.recordRefs.has(admissionBudgetFactsKey(id));}',
  '--alias': 'function enumeratePrivate(s){const {recordRefs: refs}=s;return [...refs];}',
  '--caller': 'function prospectiveReader(session,fn){return session.withFork("private",fn);}',
  '--computed': 'function reflectPrivate(s,parts){return Array.from(Reflect.get(s,parts.join("")).keys());}'
};
assert.ok(mode===undefined || mode==='--snapshot' || Object.hasOwn(controls,mode),'unknown mode');
const tree = [];
const sites = [];
const packages = {};
const injected = mode?.startsWith('--gateway-') ? 'packages/mcp-gateway/src/inspect-history-facts.ts' : 'packages/core/src/replay.ts';
for (const name of packageFiles()) {
  const pkg=name.split('/')[1];
  packages[pkg]=(packages[pkg]??0)+1;
  let bytes = readFileSync(join(root,name));
  if (name===injected && Object.hasOwn(controls,mode)) bytes = Buffer.concat([bytes, Buffer.from('\n'+controls[mode])]);
  tree.push([name,hash(bytes)]);
  if (!/\.[cm]?[jt]sx?$/.test(name)) continue;
  const source = ts.createSourceFile(name,bytes.toString(),ts.ScriptTarget.Latest,true);
  function visit(node) {
    if ((ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isTemplateHead(node)) &&
        (watched.has(node.text) || node.text.startsWith('admissionBudgetFacts\0'))) {
      // Pin the expression as well as its enclosing caller and multiplicity.
      const expression = node.parent.getText(source).replace(/\s+/g,' ');
      sites.push({file:name,caller:owner(node),symbol:node.text,expressionSha256:hash(expression)});
    }
    ts.forEachChild(node,visit);
  }
  visit(source);
}
const current = {packages,fileCount:tree.length,sourceTreeSha256:hash(JSON.stringify(tree)),sites};
if (mode==='--snapshot') console.log(JSON.stringify(current,null,2));
else {
  const expected = JSON.parse(readFileSync(baseline));
  if (JSON.stringify(expected.sites)!==JSON.stringify(sites)) {
    const mismatch = sites.findIndex((s,i)=>JSON.stringify(s)!==JSON.stringify(expected.sites[i]));
    throw Error('private caller inventory changed at '+JSON.stringify(sites[mismatch]??expected.sites[sites.length]));
  }
  // MR-406 (Astra's delta finding R1/P-22): the per-package counts and the file count are checked too, so they cannot go stale
  // while the tree pin moves (they summed to 898 against 900 files).
  assert.deepEqual(current.packages,expected.packages,'package file counts changed: re-pin with --snapshot');
  assert.equal(current.fileCount,expected.fileCount,'file count changed: re-pin with --snapshot');
  const region=mode==='--computed'?'Core':'Package';
  assert.equal(current.sourceTreeSha256,expected.sourceTreeSha256,region+' source changed outside the named-site comparison; H10 caller evidence needs rechecking');
  console.log(JSON.stringify({packages,files:tree.length,sites:sites.length,sourceTreeSha256:current.sourceTreeSha256}));
}
