import fs from 'node:fs';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
import {CompactRecordStore} from '../../../packages/core/src/s1/compact-record-store.ts';
const [tempParent,stage] = process.argv.slice(2);
let inCommit=false;
const listing = {entries:0};
if(stage==='next') {
  const readdir=fs.readdirSync, opendir=fs.opendirSync;
  fs.readdirSync=function(dir,...args) {
    const rows=readdir(dir,...args);
    if (path.resolve(dir)===tempParent) listing.entries+=rows.length;
    return rows;
  };
  fs.opendirSync=function(dir,...args) {
    const handle=opendir(dir,...args);
    if(path.resolve(dir)===tempParent) {
      const read=handle.readSync.bind(handle);
      handle.readSync=()=>{const e=read();if(e)listing.entries++;return e;};
    }
    return handle;
  };
  syncBuiltinESMExports();
}
function reached(where) {
  if(where!==stage)return;
  fs.writeSync(1,JSON.stringify({ready:stage})+'\n');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,30000);
  throw Error('parent did not send kill');
}
const store = new CompactRecordStore({tempParent,bodyBudgetBytes:0,compactionAllowanceBytes:1,
  fault(op){if(op==='create') reached('before-create'); if(op==='unlink')reached('before-unlink');},
  wrote(){reached(inCommit?'copying':'writing');}});
try {
  for(let i=0;i<15;i++) {
    store.put('agent','agent:kill',{record:'M26-kill-test-body',iteration:i});
    inCommit=true;store.commit();inCommit=false;
  }
  console.log(JSON.stringify({stage,scannedEntries:listing.entries,metrics:store.metrics()}));
} finally {store.close();}
