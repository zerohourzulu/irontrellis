// Exercise the Mac store directly. Disk reads, writes and descriptor sizes are
// real. Only requested syscall failures use the existing WorkFile hook.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {CompactRecordStore} from '../../../packages/core/src/s1/compact-record-store.ts';
import {WorkFile} from '../../../packages/core/src/s1/work-file.ts';
const [mode,parentArg]=process.argv.slice(2), tempParent=fs.realpathSync(parentArg);
const body=Buffer.from('M26 synthetic body'), sha=b=>createHash('sha256').update(b).digest('hex');
function mapped(fn,reason,token) {
  assert.throws(fn,e=>{
    assert.equal(e.code,'READ_UNAVAILABLE');
    assert.equal(e.message,reason);
    assert.deepEqual(e.detail,token===undefined?{reason}:{reason,token});
    assert.ok(!(e.message+JSON.stringify(e.detail)).includes(tempParent));
    console.log(JSON.stringify({refusal:e.code,message:e.message,detail:e.detail}));
    return true;
  });
}
function errno(code) {return Object.assign(Error('synthetic system text '+tempParent),{code});}
function flip(fd,offset,length) {
  const data=Buffer.alloc(length);
  assert.equal(fs.readSync(fd,data,0,length,offset),length);
  const at=data.indexOf('"A"');
  assert.notEqual(at,-1);
  fs.writeSync(fd,Buffer.from('B'),0,1,offset+at+1);
}
if(mode==='faults') {
  for(const [phase,codes,reason] of [
    ['create',['EACCES','EROFS','EMFILE'],'WORK_SPACE_UNAVAILABLE'],
    ['unlink',['EACCES'],'WORK_SPACE_UNAVAILABLE'],
    ['write',['ENOSPC','EDQUOT','EFBIG'],'WORK_SPACE_UNAVAILABLE'],
    ['write',['EIO'],'WORK_FILE_IO'],['read',['EIO'],'WORK_FILE_IO'],['close',['EIO'],'WORK_FILE_IO']]) {
    for(const code of codes) {
      let writes=0, attempts=0;
      const f=new WorkFile({tempParent,fault(op){if(op===phase){attempts++;throw errno(code);}},wrote(){writes++;}});
      try {
        if(phase==='read'||phase==='close') f.append(body);
        mapped(()=>phase==='read'?f.read(0,body.length):phase==='close'?f.close():f.append(body),reason,code);
        assert.equal(attempts,1);
        assert.equal(writes,phase==='read'||phase==='close'?1:0);
        console.log(JSON.stringify({phase,code,writes,fixtureSha256:sha(body)}));
      } finally {f.close();}
    }
  }
  for(const kind of ['short','cut']) {
    const f=new WorkFile({tempParent,fault(op,c){if(op==='read'){
      if(kind==='short')return {maximumBytes:c.length-1};
      fs.ftruncateSync(c.fd,c.length-1);
    }}});
    try {f.append(body);mapped(()=>f.read(0,body.length),'WORK_FILE_MISMATCH');} finally {f.close();}
  }
} else if(mode==='corrupt' || mode==='mutant-corrupt') {
  let extent;
  const s=new CompactRecordStore({tempParent,bodyBudgetBytes:0,wrote(...args){extent=args;}});
  try {
    s.put('agent','agent:keep',{value:'A'});
    assert.deepEqual(s.get('agent','agent:keep'),{value:'A'});
    flip(...extent);
    if(mode==='corrupt')mapped(()=>s.get('agent','agent:keep'),'WORK_FILE_MISMATCH');
    else {const wrong=s.get('agent','agent:keep');assert.deepEqual(wrong,{value:'B'});console.log('mutant returned changed fact',wrong);}
  } finally {s.close();}
} else if(mode==='mutant-raw') {
  const f=new WorkFile({tempParent,fault(op){if(op==='write')throw errno('ENOSPC');}});
  try {
    assert.throws(()=>f.append(body),e=>e.code==='ENOSPC' && e.message.includes(tempParent));
    console.log('mutant leaked raw ENOSPC and synthetic path');
  } finally {f.close();}
} else if(mode==='inherit') {
  let checked=0;
  const s=new CompactRecordStore({tempParent, bodyBudgetBytes:0,wrote(fd){
    const {dev,ino}=fs.fstatSync(fd,{bigint:true});
    const probe="import os,json,sys\ndef matches(n):\n try:\n  s=os.fstat(int(n));return (s.st_dev,s.st_ino)==tuple(map(int,sys.argv[1:]))\n except OSError:return False\nprint(json.dumps([n for n in os.listdir('/dev/fd') if n.isdigit() and matches(n)]))";
    for(const carry of [false,true]) {
      const stdio=['ignore','pipe','pipe'];if(carry)stdio.push(fd);
      const r=spawnSync('/usr/bin/python3',['-c',probe,String(dev),String(ino)],{stdio,encoding:'utf8'});
      assert.equal(r.status,0,r.stderr);
      const matches=JSON.parse(r.stdout);assert.deepEqual(matches,carry?['3']:[]);
      console.log(JSON.stringify({explicitlyPassed:carry,matchingChildFds:matches}));
    }checked++;
  }});
  try {s.put('agent','agent:fd',{value:'A'});assert.equal(checked,1);}finally{s.close();}
} else if(mode==='compaction' || mode==='compaction-corrupt') {
  const allowance=256;
  let before,s,fd,copying=false,appended=0,samples=0,copies=0,last,keep;
  s=new CompactRecordStore({tempParent,bodyBudgetBytes:0,compactionAllowanceBytes:allowance,wrote(f,off,len) {
    const m=s.metrics();samples++;
    if(copying) {
      copies++;
      assert.equal(m.workFileLength,fs.fstatSync(fd).size+fs.fstatSync(f).size);
      assert.ok(m.workFileLength<=before.workFileLength+before.workFileLiveBytes);
    } else {
      appended+=len; fd=f;
      assert.equal(m.workFileLength,fs.fstatSync(f).size);
      assert.ok(m.workFileLength<=2*last.workFileLiveBytes+allowance+appended);
      if(keep===undefined)keep=[f,off,len];
    }
    console.log(JSON.stringify({sample:copying?'copy':'append',offset:off,bytes:len,length:m.workFileLength,
      live:m.workFileLiveBytes,appended:m.workFileAppendedBytes,limit:copying?before.workFileLength+before.workFileLiveBytes:2*last.workFileLiveBytes+allowance+appended}));
  }});
  try {
    last=s.metrics();
    s.put('agent','agent:keep',{value:'A'});
    for(let i=0;i<40;i++) {
      s.put('agent','agent:growing',{version:i,pad:'p'.repeat(10+i*4)});
      before=s.metrics();copying=true;
      if(mode==='compaction-corrupt' && before.workFileLength-before.workFileLiveBytes>Math.max(allowance,before.workFileLiveBytes)) {
        flip(...keep);mapped(()=>s.commit(),'WORK_FILE_MISMATCH');break;
      }
      s.commit();copying=false;
      const m=s.metrics();
      assert.ok(m.workFileLength<=2*m.workFileLiveBytes+allowance);
      assert.ok(m.workFileAppendedBytes>last.workFileAppendedBytes);
      if(m.workFileCompactions>last.workFileCompactions) assert.equal(m.workFileLength,m.workFileLiveBytes);
      console.log(JSON.stringify({sample:'settled',commit:i,length:m.workFileLength,live:m.workFileLiveBytes,
        allowance,appended:m.workFileAppendedBytes,compactions:m.workFileCompactions}));
      last=m;appended=0;
    }
    if(mode==='compaction-corrupt')assert.ok(copying && before.workFileLength>before.workFileLiveBytes);
    else {assert.ok(last.workFileCompactions>0 && copies>0);console.log({samples,copies,compactions:last.workFileCompactions});}
  } finally {s.close();}
} else throw Error('unknown test');
