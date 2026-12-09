// Synthetic test worker dies only after the marker's file and directory fsyncs.
import {readFileSync} from 'node:fs';
import {openHistoryStore} from '@ramex-labs/irontrellis';
import {createStopping} from '../dist/stopping-files.js';
import {liveAttempt} from '../dist/dispatch-files.js';
const {historyFile,storage,record}=JSON.parse(readFileSync(0,'utf8'));
const store=openHistoryStore(historyFile);
store.withExclusiveWriter(()=>{
  createStopping(storage,record, liveAttempt(storage));
  process.kill(process.pid,'SIGKILL');
});
