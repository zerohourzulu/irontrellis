// Synthetic worker: die after ambiguous marker and directory have been synced.
import {readFileSync} from 'node:fs';
import {openHistoryStore} from '@ramex-labs/irontrellis';
import {createAmbiguousStop} from '../dist/stopping-files.js';
import {liveAttempt} from '../dist/dispatch-files.js';
const {historyFile,storage,record}=JSON.parse(readFileSync(0,'utf8'));
const store=openHistoryStore(historyFile);
store.withExclusiveWriter(()=>{createAmbiguousStop(storage,record, liveAttempt(storage));process.kill(process.pid,'SIGKILL');});
