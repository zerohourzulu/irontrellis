// In-memory controls for the three required observable behavioral contrasts.
import {registerHooks} from 'node:module';
import assert from 'node:assert/strict';
const mode=process.env.MEM52_CONTROL;
const dir=new URL('../../../packages/core/src/s1/',import.meta.url);
registerHooks({load(url,c,next) {
  const r=next(url,c), work=url===new URL('work-file.ts',dir).href;
  const rows=url===new URL('compact-record-store.ts',dir).href;
  if(!work && !rows)return r;
  let source=String(r.source);
  function replace(mark,to){assert.equal(source.split(mark).length,2,mark);source=source.replace(mark,to);}
  if(mode==='leaf' && rows) {
    replace('!leafBytes(kind, key, body).equals(row.subarray(0, 32))) throw','false) throw');
    replace('!leafHash.digest().equals(row.subarray(0, 32))) throw new RecordStoreError(\'WORK_FILE_MISMATCH\');\n        return','false) throw new RecordStoreError(\'WORK_FILE_MISMATCH\');\n        return');
  }
  if(mode==='raw' && work) replace('const value = token(error);','throw error;\n  const value = token(error);');
  if(mode==='named' && work) {
    replace('#open(): number {','#open(first?:Uint8Array): number {');
    replace('const fd = this.#open(); const start = this.length','const fd = this.#open(bytes); const start = this.length');
    replace("this.hooks.fault?.('unlink', { fd });","if(first) fs.writeSync(fd,first);\n      this.hooks.fault?.('unlink', { fd });");
  }
  return {...r,source};
}});
