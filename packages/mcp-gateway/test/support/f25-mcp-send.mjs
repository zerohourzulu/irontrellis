// f25 tests 14, 27 and 30 (the gateway and MCP rows): tool calls through the real MCP send points (the stdio gatewayServer, the
// HTTP-mode httpGatewayServer, the evidence server), each over an in-memory MCP connection, in a child process (so a contrast's
// mutant can be applied). Prints {results, lines, cache} as JSON: what each client was handed, the operator-record lines of this
// process's account (on Windows the <SID>.jsonl the parent made this home own: support/f25-store.mjs), and the operator cache.
//   node --import ./f25-mutant-hook.mjs f25-mcp-send.mjs <scenario>   (IRONTRELLIS_HOME and, optionally, IRONTRELLIS_TEST_F25 set)
import {existsSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {Client, InMemoryTransport} from '@modelcontextprotocol/client';
import {storeFileOf} from './f25-store.mjs';

const ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const dist = (pkg, rel) => pathToFileURL(join(ROOT, 'packages', pkg, 'dist', rel)).href;
const [server, httpServer, gatewayMod, data, evidence, input] = await Promise.all([import(dist('mcp-gateway', 'server.js')), import(dist('mcp-gateway', 'http-server.mjs')),
  import(dist('mcp-gateway', 'gateway.js')), import(dist('mcp-gateway', 'data.js')), import(dist('mcp-evidence', 'server.js')), import(dist('core', 'input.js'))]);
const scenario = process.argv[2], canary = process.env.F25_CANARY ?? 'no-canary';
const tool = {name: 'f25_tool', description: 'f25', inputSchema: {type: 'object', properties: {}, additionalProperties: true}, annotations: {readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true}};
let run = async () => ({status: 'FORWARDED'});
const fakeGateway = {mode: 'exactly-once', tools: () => [tool], run: (...a) => run(...a), status: () => ({status: 'NOT_STARTED', operationId: 'mcp:f25', dispatchPerformed: false}),
  why: () => ({status: 'EXPLAINED', decision: 'ALLOW'}), relayQueue: () => ({status: 'REFUSED', reason: 'NOT_A_JOB'}), close: async () => {}};
let collect = async () => { throw new input.IronTrellisError('WRITE_UNCONFIRMED', true, 'core-internal-message'); };
const fakeTool = {resource: 'incident:f25', collect: (...a) => collect(...a)};
async function connect(made) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({name: 'f25-send', version: '1'});
  await made.connect(serverTransport);
  await client.connect(clientTransport);
  return client;
}
const results = [];
const call = async (client, name, args) => { const r = await client.callTool({name, arguments: args}).then((v) => v, (e) => ({thrown: String(e?.message ?? e)})); results.push(r); return r; };
const stdio = await connect(server.gatewayServer(fakeGateway));
const http = await connect(httpServer.httpGatewayServer(fakeGateway, {assertCurrent: () => {}}));
const ev = await connect(evidence.createEvidenceServer(fakeTool));
if (scenario === 'twice') {
  // A refusal whose value is built twice (gateway.ts: a known job's WITNESS_UNAVAILABLE spreads publicError; relay-history-halt.ts
  // reads publicError's detail) and is sent once; the evidence tool's value built by the harness and again by its server.
  run = async () => { const failure = new data.GatewayError('WITNESS_UNAVAILABLE', true); void gatewayMod.publicError(failure, 'NOT_DISPATCHED').detail; return {...gatewayMod.publicError(failure, 'UNKNOWN'), mayHaveCommitted: true, externalOutcome: 'NOT_PROVEN'}; };
  await call(stdio, tool.name, {});
  const failure = new input.IronTrellisError('WRITE_UNCONFIRMED', true, 'core-internal-message');
  collect = async () => { throw failure; };
  void evidence.evidenceToolRefusal(failure, 'op-1');
  await call(ev, evidence.TOOL_NAME, {operationId: 'op-1', resource: fakeTool.resource});
} else if (scenario === 'literals') {
  // The value-returned REFUSED results (f22's refused-literal sites) at each send point.
  await call(stdio, 'not_a_tool', {});
  await call(http, 'irontrellis_why', {job: 5});
  await call(ev, 'not_a_tool', {});
  await call(ev, evidence.TOOL_NAME, {operationId: 'op-1'});
} else if (scenario === 'refusal') {
  // One refused tool call on each send point, with canaries in the tool name and the arguments (test 30), and the success path.
  run = async () => gatewayMod.publicError(new data.GatewayError('STORAGE_UNAVAILABLE', false, 'the record directory was changed', 'RECORDS_AHEAD_OF_HISTORY'), 'NOT_DISPATCHED');
  await call(stdio, tool.name, {note: canary});
  await call(stdio, 'tool_' + canary.replace(/[^a-z0-9_]/gi, '_'), {note: canary});
  await call(http, tool.name, {note: canary});
  await call(ev, evidence.TOOL_NAME, {operationId: 'op-' + canary, resource: fakeTool.resource});
  run = async () => ({status: 'FORWARDED', name: tool.name});
  await call(stdio, tool.name, {note: canary});
}
for (const c of [stdio, http, ev]) await c.close();
const home = process.env.IRONTRELLIS_HOME, file = storeFileOf(home), cache = join(home, 'operator-state.json');
const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter((l) => l !== '').map((l) => JSON.parse(l)) : [];
process.stdout.write(JSON.stringify({results, lines, cache: existsSync(cache) ? readFileSync(cache, 'utf8') : null}) + '\n');
