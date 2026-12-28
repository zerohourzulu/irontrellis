import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {reconcileFencedAdmission} from '../dist/operations.js';
const {configFile,operationId,marker}=JSON.parse(fs.readFileSync(0,'utf8'));
const unlink=fs.unlinkSync;
fs.unlinkSync=function(path,...args){if(String(path)===marker)process.kill(process.pid,'SIGKILL');return unlink.call(this,path,...args);};syncBuiltinESMExports();
await reconcileFencedAdmission({configFile,operationId,allowPossibleSecondSend:true});
