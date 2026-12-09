import './named-work-file.mjs';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openHistoryFacts } from '@ramex-labs/irontrellis/adapter';

const history = fileURLToPath(new URL('../../../../conformance/history-corpus/corpus/irontrellis-1.0.0-rc.2/native/h.jsonl', import.meta.url));
const unlink = fs.unlinkSync;
let spills = 0, maxBodyBytes = 0;
fs.unlinkSync = (name, ...args) => {
  // Count this adapter's newly created spills. Recovery also unlinks an old
  // body through a pinned directory alias outside the public TMPDIR path.
  if (path.basename(name) === 'body' && name.startsWith(process.env.TMPDIR + path.sep)) {
    spills++;
    maxBodyBytes = Math.max(maxBodyBytes, Buffer.byteLength(name));
    if (process.argv[2] === 'kill') process.kill(process.pid, 'SIGKILL');
  }
  return unlink(name, ...args);
};
syncBuiltinESMExports();

const fd = fs.openSync(history, 'r'), anchors = fs.openSync(history + '.anchors', 'r');
try {
  const facts = openHistoryFacts({
    history: {fd, size:fs.fstatSync(fd).size},
    companions: {
      pin: {label:'head', bytes:fs.readFileSync(history + '.head')},
      anchors: {label:'anchors', fd:anchors, size:fs.fstatSync(anchors).size}
    },
    witness:false
  });
  let position;
  try { position = facts.identity().head?.position; }
  finally { facts.close(); }
  console.log(JSON.stringify({position, spills, maxBodyBytes}));
} finally {
  fs.closeSync(anchors);
  fs.closeSync(fd);
}
