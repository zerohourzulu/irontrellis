// f25 test 28: refused HTTP requests to a witness service in one hour. Starts the real witness service in-process (its data folder
// made by initDataDir), sends F25_FLOOD_REQUESTS requests that it refuses (an unknown route, then its own rate limit), closes it,
// and prints the kinds of the operator-record lines this process's account then holds.
//   node --import ./f25-mutant-hook.mjs f25-witness-flood.mjs <dir>   (IRONTRELLIS_HOME and IRONTRELLIS_TEST_F25 {now} set)
import {Agent, request} from 'node:http';
import {existsSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {storeFileOf} from './f25-store.mjs';

const ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const witness = await import(pathToFileURL(join(ROOT, 'packages', 'witness', 'dist', 'index.js')).href);
const dir = process.argv[2], total = Number(process.env.F25_FLOOD_REQUESTS ?? 10000);
const dataDir = join(dir, 'data');
witness.initDataDir(dataDir, 'f25.witness');
const silent = {info: () => {}, warn: () => {}, error: () => {}};
const handle = await witness.serve({dataDir, listen: '127.0.0.1:0', logger: silent, configOverride: {rateLimit: {perIpPerMinute: 600, perHistoryPerMinute: 60, monitoringPerIpPerMinute: 600}}});
const url = new URL(handle.url), agent = new Agent({keepAlive: true, maxSockets: 16});
const statuses = {};
const one = () => new Promise((resolve, reject) => {
  const req = request({host: url.hostname, port: url.port, path: '/v1/no-such-route', method: 'GET', agent}, (res) => { statuses[res.statusCode] = (statuses[res.statusCode] ?? 0) + 1; res.resume(); res.on('end', resolve); });
  req.on('error', reject); req.end();
});
let sent = 0;
await Promise.all(Array.from({length: 16}, async () => { while (sent < total) { sent += 1; await one(); } }));
agent.destroy();
await handle.close();
// On Windows the <SID>.jsonl the parent made this home own (support/f25-store.mjs).
const file = storeFileOf(process.env.IRONTRELLIS_HOME);
const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter((l) => l !== '').map((l) => JSON.parse(l)) : [];
const kinds = {};
for (const l of lines) kinds[l.kind] = (kinds[l.kind] ?? 0) + 1;
process.stdout.write(JSON.stringify({sent, statuses, kinds, counts: lines.filter((l) => l.kind === 'refusal-count').map((l) => ({scope: l.scope, surface: l.surface, body: l.body}))}) + '\n');
