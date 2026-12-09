import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { registerHooks } from 'node:module';
import { createHash } from 'node:crypto';
const [tree, historyFile, storage, mutant] = process.argv.slice(2);
// MR-335 class H: Node loads modules at their real path, so a hook URL built from a symlinked tree never matches (TRIAGE 5 Dec row 6).
const dist=pathToFileURL(fs.realpathSync(path.resolve(tree,'packages/mcp-gateway/dist'))+'/');
const file=new URL(mutant==='unlimited'?'operations.js':'inspect-record-directory.js',dist).href;
let hits=0, sample;
globalThis.mem52List = names => {
  hits++;
  global.gc();
  sample={names:names.length,heapWithList:process.memoryUsage().heapUsed};
};
registerHooks({load(url,ctx,next){
  const r=next(url,ctx);
  if(url!==file)return r;
  let s=String(r.source);
  const sha=createHash('sha256').update(s).digest('hex');
  const replace=(from,to)=>{assert.equal(s.split(from).length,2);s=s.replace(from,to);};
  if(mutant==='unlimited'){
    replace('check(names.length <= RECORD_ENTRIES, "RECORD_CAPACITY");','globalThis.mem52List(names);');
  } else {
    replace('rootName(name);\n                yield', "rootName(name);\n                const stat=inspectStat(root,name); if(stat.isFile()) check(isPrivateMode(Number(stat.mode)),'PRIVATE_FILE_INVALID');\n                yield");
  }
  console.error(JSON.stringify({mutant,file,sha}));
  return {...r,source:s};
}});
if(mutant==='unlimited'){
  const {inspectCase}=await import(new URL('operations.js',dist));
  const v=inspectCase({historyFile,storage});
  assert.equal(hits,1);
  console.log(JSON.stringify({mutant,...sample,recordFiles:v.recordFiles}));
} else {
  const {inspectRecordDirectory}=await import(new URL('inspect-record-directory.js',dist));
  assert.throws(()=>inspectRecordDirectory(storage), e=>{
    console.log(JSON.stringify({mutant,code:e.code,message:e.message}));
    return e.code==='PRIVATE_FILE_INVALID';
  });
}
