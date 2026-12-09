import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {openHistoryFacts} from '../../../packages/core/src/history-facts.ts';
import {parseIndex, decodeSegment} from '../../../packages/mcp-gateway/src/pack-format.ts';

export function packedCase(dir, run) {
  const read = name => {
    const bytes = fs.readFileSync(path.join(dir, name));
    console.log('fixture', createHash('sha256').update(bytes).digest('hex'), name);
    return bytes;
  };
  const history = read('history.jsonl');
  const pin = read('history.jsonl.head');
  const index = parseIndex(read('records/packed/seg-00000001.index.json'));
  const segment = read('records/packed/seg-00000001.jsonl');
  const {storageSlot: slot, storageId: id} = JSON.parse(read('gateway.json'));
  const fd = fs.openSync(path.join(dir, 'history.jsonl'), 'r');
  try {
    const binding = {slot, id};
    const facts = openHistoryFacts({history:{fd, size:history.length},
      companions:{pin:{label:'history.jsonl.head', bytes:pin}}, witness:false, storageBinding:binding});
    try {
      const [item] = decodeSegment(segment, index, {seq:1, historyId:facts.identity().historyId, storageBound: key => key === id});
      return run({facts, item, history, binding});
    } finally { facts.close(); }
  } finally { fs.closeSync(fd); }
}
