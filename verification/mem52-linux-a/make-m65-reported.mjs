// Produce one portable, genuinely accepted packed item for MR-2. Export only public inputs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDemoCase } from '../../packages/mcp-gateway/dist/demo.js';
import { createGateway } from '../../packages/mcp-gateway/dist/gateway.js';
import { packCase } from '../../packages/mcp-gateway/dist/operations.js';

const [destination] = process.argv.slice(2);
const parent = fs.mkdtempSync(path.join(path.dirname(destination), 'generate-'));
const live = path.join(parent, 'case');
const f = await createDemoCase(live, { versionSet: '2.4' });
try {
  const script = fileURLToPath(new URL('../../packages/mcp-gateway/dist/demo-upstream.js', import.meta.url));
  const upstreams = f.config.upstreams.map(({ id }) => ({
    id, command: '/usr/bin/env', args: ['node', path.relative(process.cwd(), script), path.relative(process.cwd(), live), id]
  }));
  const config = { ...f.config, upstreams };
  fs.writeFileSync(f.configFile, JSON.stringify(config));
  const gateway = await createGateway({ ...config, local: f.local });
  let answer;
  try {
    answer = await gateway.run('create_incident_ticket', { title: 'MR-2 reported control' });
    assert.equal(answer.status, 'RESPONSE_RETAINED');
  } finally { await gateway.close(); }
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const output = path.join(destination, 'case');
  fs.mkdirSync(path.join(output, 'records'), { recursive: true, mode: 0o700 });
  for (const file of ['history.jsonl', 'history.jsonl.head', 'records/packed']) {
    fs.cpSync(path.join(live, file), path.join(output, file), { recursive: true });
  }
  fs.chmodSync(path.join(output, 'records/packed'), 0o700);
  const { storageSlot, storageId } = config;
  fs.writeFileSync(path.join(output, 'gateway.json'), JSON.stringify({
    storageSlot, storageId, historyFile: 'case/history.jsonl', storage: 'case/records'
  }) + '\n');
  console.log(JSON.stringify({ status: answer.status, operationId: answer.operationId, packedSegments: 1 }));
} finally {
  f.owner.close();
  fs.rmSync(parent, { recursive: true, force: true });
}
