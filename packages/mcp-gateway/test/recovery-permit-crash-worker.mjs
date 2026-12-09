import fs, {readFileSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {openHistoryStore} from '@ramex-labs/irontrellis';
import {readRecoveryPermit,consumeRecoveryPermit} from '../dist/recovery-permit.js';
import {dispatchPaths} from '../dist/dispatch-files.js';
import {durableCreate} from '../dist/data.js';
const {historyFile,storage,operationId,stage}=JSON.parse(readFileSync(0,'utf8'));
const store=openHistoryStore(historyFile);
if(stage==='after-link') { const unlink=fs.unlinkSync;fs.unlinkSync=function(path,...args){if(String(path).endsWith('.recovery-permit.json'))process.kill(process.pid,'SIGKILL');return unlink.call(this,path,...args);};syncBuiltinESMExports(); }
store.withExclusiveWriter(()=>{const p=readRecoveryPermit(storage,operationId);durableCreate(dispatchPaths(storage,operationId).attempt,{version:'irontrellis-mcp-attempt/1',identity:{},terms:{}});if(stage==='after-attempt')process.kill(process.pid,'SIGKILL');consumeRecoveryPermit(storage,p);process.kill(process.pid,'SIGKILL');});
