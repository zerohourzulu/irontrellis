import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {reconcileFencedAdmission} from '../dist/operations.js';
const {configFile,operationId,stage}=JSON.parse(fs.readFileSync(0,'utf8'));
const rename=fs.renameSync;
fs.renameSync=function(from,to,...args){if(String(from).includes('.recovery-permit-') && String(to).endsWith('.recovery-permit.json')){if(stage==='before-rename')process.kill(process.pid,'SIGKILL');const result=rename.call(this,from,to,...args);process.kill(process.pid,'SIGKILL');return result;}return rename.call(this,from,to,...args);};
syncBuiltinESMExports();
await reconcileFencedAdmission({configFile,operationId,allowPossibleSecondSend:true});
