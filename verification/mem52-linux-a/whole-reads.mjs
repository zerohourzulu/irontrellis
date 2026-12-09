// Preload for the M12 operator commands. Log whole-file consumers independently of the copy-loop probe.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { registerHooks, syncBuiltinESMExports } from 'node:module';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

const history=process.env.MEM52_HISTORY, out=process.env.MEM52_READ_TRACE;
const root=path.resolve(process.env.MEM52_TREE,'packages');
const names=new Set(['history.jsonl',path.basename(history)]);
const opened=new Map(), hits=[], loaded=[];
function target(arg) {
  if (typeof arg==='number') return opened.get(arg);
  const p=arg instanceof URL ? fileURLToPath(arg) : Buffer.isBuffer(arg) ? arg.toString() : arg;
  if (typeof p!=='string') return;
  const name=path.basename(p);
  if (names.has(name) || (name.endsWith('.anchors') && names.has(name.slice(0,-8)))) return p;
}
let enabled=true;
globalThis.mem52WholeRead=(api,arg)=>{
  const file=target(arg);
  if (file && enabled) hits.push({api,file,stack:new Error().stack.split('\n').slice(2,8)});
};
const open=fs.openSync, close=fs.closeSync, read=fs.readFileSync;
fs.openSync=function(...args) {
  const fd=Reflect.apply(open,this,args), p=target(args[0]);
  if (p) opened.set(fd,p);
  return fd;
};
fs.closeSync=function(fd) { const x=Reflect.apply(close,this,[fd]);opened.delete(fd);return x; };
fs.readFileSync=function(...args) { globalThis.mem52WholeRead('readFileSync',args[0]);return Reflect.apply(read,this,args); };
syncBuiltinESMExports();
const functions=new Map([
  ['core/dist/platform.js',['export function readRegularFileSync(path, encoding) {','readRegularFileSync']],
  ['core/dist/store.js',['const readHistoryBytes = (path) => {','readHistoryBytes']],
  ['mcp-gateway/dist/data.js',['export function privateFileBytes(path, limit) {','privateFileBytes']],
].map(([file,entry])=>[pathToFileURL(path.join(root,file)).href,entry]));
registerHooks({load(url,ctx,next){
  const result=next(url,ctx);
  if (!functions.has(url)) return result;
  const [mark,name]=functions.get(url), source=String(result.source);
  assert.equal(source.split(mark).length,2);
  loaded.push({name,sha256:createHash('sha256').update(source).digest('hex')});
  return {...result,source:source.replace(mark,mark+' globalThis.mem52WholeRead('+JSON.stringify(name)+',path);')};
}});
process.on('exit',()=>{
  enabled=false;
  const before=hits.length;
  enabled=true;
  // Positive control on the very input checked by this invocation, after the operator has finished.
  const fd=fs.openSync(history,'r');
  try {fs.readFileSync(fd);} finally {fs.closeSync(fd);}
  enabled=false;
  fs.writeFileSync(out,JSON.stringify({loaded,hits:hits.slice(0,before),positive:hits.slice(before)})+'\n');
});
