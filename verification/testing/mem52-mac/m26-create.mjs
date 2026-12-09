// Separate directory-create, file-create and actual unlink syscall sites.
// Bind only this test's private parent; release and inspect after each fault.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {syncBuiltinESMExports} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {WorkFile} from '../../../packages/core/src/s1/work-file.ts';
for(const syscall of ['mkdtempSync','openSync','unlinkSync']) {
  for(const token of syscall==='unlinkSync'?['EACCES']:['EACCES','EROFS','EMFILE']) {
    const tempParent=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'create-')));
    const original=fs[syscall];
    let fired=0,writes=0;
    fs[syscall]=function(name,...args){
      if(!fired && typeof name==='string' && name.startsWith(tempParent+'/mem01-record-work-')){
        fired++;
        throw Object.assign(Error('synthetic private syscall text '+tempParent),{code:token});
      }
      return original(name,...args);
    };
    syncBuiltinESMExports();
    const file=new WorkFile({tempParent,wrote(){writes++;}});
    try {
      assert.throws(()=>file.append(Buffer.from('M26 syscall fixture')),e=>{
        assert.equal(e.code,'READ_UNAVAILABLE');
        assert.equal(e.message,'WORK_SPACE_UNAVAILABLE');
        assert.deepEqual(e.detail,{reason:'WORK_SPACE_UNAVAILABLE',token});
        console.log(JSON.stringify({syscall,token,code:e.code,message:e.message,detail:e.detail,writes}));
        return true;
      });
      assert.equal(fired,1);assert.equal(writes,0);
    }finally{
      fs[syscall]=original;syncBuiltinESMExports();file.close();
      for(const rel of fs.readdirSync(tempParent,{recursive:true})){
        const s=fs.lstatSync(path.join(tempParent,rel));if(s.isFile())assert.equal(s.size,0);
      }
      fs.rmSync(tempParent,{recursive:true});
    }
  }
}
