// Child-process-only fault sites (a module hook for public-refusals-cli.test.mjs): injected I/O failures and a same-length rewrite,
// run against a private copy of a history.
import fs from 'node:fs';
import path from 'node:path';
import {registerHooks,syncBuiltinESMExports} from 'node:module';
import assert from 'node:assert/strict';
import {WALK} from './seams-live.mjs';
const {MEM52_TARGET:target,MEM52_FAULT:fault,MEM52_HISTORY:history,MEM52_MARK:mark}=process.env;
assert.ok(path.isAbsolute(target)&&path.isAbsolute(history)&&path.isAbsolute(mark));
if(process.env.MEM52_ROUTE==='A')WALK.ancestry=true;
const originals={read:fs.readSync,write:fs.writeSync,sync:fs.fsyncSync};
const writeMark=stage=>fs.writeFileSync(mark,stage,{flag:'wx',mode:0o600});
const fail=()=>{throw Object.assign(new Error('injected test I/O failure'),{code:'EIO'});};
const identity=p=>{const s=fs.statSync(p);return [s.dev,s.ino];};
function refers(fd,p){if(!fs.existsSync(p))return false;const held=fs.fstatSync(fd);const [dev,ino]=identity(p);return dev===held.dev&&ino===held.ino;}
function rewrite(file) {
  const before=fs.readFileSync(file), lines=before.toString().split('\n');
  const obj=JSON.parse(lines[0]);
  lines[0]=JSON.stringify(Object.fromEntries(Object.entries(obj).reverse()));
  const after=Buffer.from(lines.join('\n'));assert.equal(after.length,before.length);assert.notDeepEqual(after,before);
  fs.writeFileSync(file,after);fs.utimesSync(file,1000000000,1000000000);
}
function mutate(stage,file=history){writeMark(stage);rewrite(file);}
if(['append-pass','cut-pass','change-lf'].includes(fault)) {
  fs.readSync=function(fd,b,offset,length,at){
    const count=originals.read.apply(this,arguments);
    if(!fs.existsSync(mark)&&Number.isInteger(at)&&refers(fd,history)&&/foundation\.(?:js|ts)/.test(new Error().stack)){
      if(fault==='change-lf'&&at===fs.statSync(history).size-1&&length===1){
        writeMark('last byte examined');const r=fs.openSync(history,'r+');try{originals.write(r,Buffer.from(' '),0,1,at);}finally{fs.closeSync(r);}
      }else if(fault!=='change-lf'&&at===0&&length>1){
        writeMark('scan read');if(fault==='append-pass')fs.appendFileSync(history,'{}\n');else fs.truncateSync(history,Math.floor(count/2));
      }
    }return count;
  };
}
if(fault==='before-copy'||fault==='swap-file'||fault==='swap-directory'){
  WALK.between=stage=>{
    if(stage!=='plan')return;delete WALK.between;
    if(fault==='before-copy')return mutate(stage);
    writeMark(stage);
    if(fault==='swap-file'){fs.copyFileSync(history,history+'.new');fs.renameSync(history+'.new',history);}
    else {const dir=path.dirname(history);fs.renameSync(dir,dir+'.held');fs.renameSync(dir+'.other',dir);}
  };
}
if(fault==='verify-rewrite')WALK.between=stage=>{if(stage==='semantic'){delete WALK.between;mutate(stage);}};
if(['after-copy','pin-after-copy','anchor-after-copy'].includes(fault)){
  globalThis.__mem52PostCopy=()=>mutate('after record copy',history+({'after-copy':'','pin-after-copy':'.head','anchor-after-copy':'.anchors'}[fault]));
  registerHooks({load(url,ctx,next){const loaded=next(url,ctx);if(!url.endsWith('/mcp-gateway/dist/operations-snapshot.js'))return loaded;
    const src=Buffer.from(loaded.source).toString(),site=/const copyCollectionEntries\s*=/g;
    assert.equal([...src.matchAll(site)].length,1);return {...loaded,source:src.replace(site,'globalThis.__mem52PostCopy(); const copyCollectionEntries =')};}});
}
if(fault==='record-copy'){
  fs.writeSync=function(fd,...args){
    const file=fs.readlinkSync('/proc/self/fd/'+fd);
    if(file.startsWith(path.join(target,'records')+path.sep)&&!fs.existsSync(mark)){
      writeMark('record copy');fail();
    }
    return originals.write.call(this,fd,...args);
  };
}
if(fault==='trailer'||fault==='partial-trailer'){
  fs.writeSync=function(fd,b,offset,length,at){
    if(ArrayBuffer.isView(b)&&b.length<1024&&Buffer.from(b).toString().includes('"sha256OfLines"')&&refers(fd,path.join(target,'snapshot.jsonl'))){
      writeMark('trailer write');
      if(fault==='partial-trailer')originals.write.call(this,fd,b,offset??0,8,at??null);
      fail();
    }return originals.write.apply(this,arguments);
  };
}
if(fault==='records-sync'||fault==='target-sync'){
  fs.fsyncSync=function(fd){if(refers(fd,fault==='target-sync'?target:path.join(target,'records'))&&fs.existsSync(path.join(target,'snapshot.jsonl'))&&fs.readFileSync(path.join(target,'snapshot.jsonl'),'utf8').includes('"sha256OfLines"')){
    writeMark('post-trailer fsync');fail();}return originals.sync.call(this,fd);};
}
syncBuiltinESMExports();

if(fault==='facts-close'){
  registerHooks({load(url,ctx,next){
    const r=next(url,ctx);
    if(url.endsWith('/mcp-gateway/dist/held-core-facts.js')){
      const s=Buffer.from(r.source).toString(), site=/bodyBudgetBytes:\s*options\.bodyBudgetBytes\s*\?\?\s*THREE_COMMAND_BODY_BUDGET_BYTES/g;
      assert.equal([...s.matchAll(site)].length,1);
      return {...r,source:s.replace(site,'bodyBudgetBytes: 0')};
    }
    if(!url.endsWith('/core/dist/s1/work-file.js'))return r;
    const s=Buffer.from(r.source).toString(),site=/this\.hooks\s*=\s*options;/g;
    assert.equal([...s.matchAll(site)].length,1);
    return {...r,source:s.replace(site,'this.hooks = { ...options, fault(op,ctx){ globalThis.__mem52Close(op,ctx);return options.fault?.(op,ctx); } };')};
  }});
  globalThis.__mem52Close=(op,ctx)=>{
    if(op==='close'&&ctx.fd!==undefined&&!fs.existsSync(mark)&&fs.existsSync(path.join(target,'snapshot.jsonl'))){
      writeMark('work-file close before trailer'); fail();
    }
  };
}
if(fault==='copy-control'||fault==='copy-control-mutant'){
  WALK.chunks=function(file,chunks){
    if(file!==history||!new Error().stack.includes('copyHeld'))return chunks;
    return (function*(){let first=true;for(const chunk of chunks){
      if(first){first=false;const wrong=Buffer.from(chunk);wrong[0]=33;writeMark('changed copy bytes');yield wrong;}else yield chunk;
    }})();
  };
  if(fault==='copy-control-mutant')registerHooks({load(url,ctx,next){
    const r=next(url,ctx);if(!url.endsWith('/mcp-gateway/dist/operations-snapshot.js'))return r;
    const s=Buffer.from(r.source).toString(),site=/h\.bytes === opened\.identity\.bytes && h\.sha256 === opened\.identity\.sha256/g;
    assert.equal([...s.matchAll(site)].length,1);
    return {...r,source:s.replace(site,'true')};
  }});
}
if(fault==='early-success'){
  fs.fsyncSync=function(fd){
    if(refers(fd,path.join(target,'records'))&&fs.existsSync(path.join(target,'snapshot.jsonl'))&&fs.readFileSync(path.join(target,'snapshot.jsonl'),'utf8').includes('"sha256OfLines"')){
      writeMark('published before failed sync');fs.writeSync(1,JSON.stringify({status:'PRIVATE_SNAPSHOT_CREATED'})+'\n');fail();
    }
    return originals.sync.call(this,fd);
  };
  syncBuiltinESMExports();
}
