// f25 test 14: walks f22's render harness rows (scripts/refusal-render.test.mjs, loaded through the 'expose-render-harness'
// load hook so its own tests do not run) on the surfaces of P2 this part owns (ops, gateway start, the MCP client, the witness
// command, the evidence start and the evidence tool), and records, for each row, the operator-record lines it left.
// The rows are built and rendered by the harness's own code; ops, start, witness and evidence-start rows go through their real
// output functions (which hold the writer); an MCP and an evidence tool row go through the real MCP servers' tools/call send
// points (gatewayServer, createEvidenceServer), with the value built a second time there (the harness built it once to judge
// it): a refusal whose value is built twice must still leave exactly one line.
// Run as a child: node --import ./f25-mutant-hook.mjs f25-row-walk.mjs, with IT_F25_MUTANT naming 'expose-render-harness'
// (and a contrast's mutant), F25_WALK_OUT (the summary file), F25_WALK_HOME (a private folder) and F25_WALK_SURFACES (optional).
import assert from 'node:assert/strict';
import {mkdirSync, readFileSync, existsSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {Client, InMemoryTransport} from '@modelcontextprotocol/client';
import {ownStore, storeFileOf} from './f25-store.mjs';

const ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const dist = (pkg, rel) => pathToFileURL(join(ROOT, 'packages', pkg, 'dist', rel)).href;
const harness = await import(pathToFileURL(join(ROOT, 'scripts', 'refusal-render.test.mjs')).href);
assert.equal(typeof harness.buildError, 'function', 'the harness exposes its row builders (expose-render-harness)');
const {buildError, tableSpecs, SURFACES, loadSurfaces, wrapLoader, specsFromSites, judge, ERRNO} = harness;
const {scanRefusals} = await import(pathToFileURL(join(ROOT, 'scripts', 'refusal-scan.mjs')).href);
const [records, server, gatewayMod, evidence] = await Promise.all([import('@ramex-labs/irontrellis/internal-operator'), import(dist('mcp-gateway', 'server.js')), import(dist('mcp-gateway', 'gateway.js')), import(dist('mcp-evidence', 'server.js'))]);

const OWN = new Set((process.env.F25_WALK_SURFACES ?? 'ops,gateway-start,mcp,witness,evidence-start,evidence-tool').split(','));
const LINE_SURFACE = {ops: 'irontrellis-mcp-ops', 'gateway-start': 'irontrellis-mcp-gateway', mcp: 'mcp-client', witness: 'irontrellis-witness', 'evidence-start': 'irontrellis-evidence', 'evidence-tool': 'irontrellis-evidence'};
const lineOperation = (surface, operation) => surface === 'ops' ? (operation === 'snapshot-after-target' ? 'snapshot' : operation) : surface === 'gateway-start' || surface === 'evidence-start' ? 'start'
  : surface === 'witness' ? 'unknown' : 'tools/call';

// The send points: a fake gateway behind the real stdio server (gatewayServer), a fake evidence tool behind the real evidence server.
let pendingValue, pendingError;
const tool = {name: 'f25_tool', description: 'f25', inputSchema: {type: 'object', properties: {}, additionalProperties: true}, annotations: {readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true}};
const fakeGateway = {mode: 'per-call', tools: () => [tool], run: async () => pendingValue, status: () => ({status: 'NOT_STARTED'}), why: () => ({status: 'EXPLAINED'}), relayQueue: () => ({status: 'REFUSED'}), close: async () => {}};
const fakeTool = {resource: 'incident:f25', collect: async () => { throw pendingError; }};
async function connect(made) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({name: 'f25-walk', version: '1'});
  await made.connect(serverTransport);
  await client.connect(clientTransport);
  return client;
}
const gatewayClient = await connect(server.gatewayServer(fakeGateway));
const evidenceClient = await connect(evidence.createEvidenceServer(fakeTool));

// The operator-record store of this process's account, under a private IRONTRELLIS_HOME rotated before P6's daily cap (on
// Windows each home owns its <SID>.jsonl and the cache facts naming it: support/f25-store.mjs).
const base = process.env.F25_WALK_HOME;
assert.ok(base !== undefined && existsSync(base), 'F25_WALK_HOME');
let homeIndex = 0, rowsInHome = 0, offset = 0;
const rotate = () => { homeIndex += 1; rowsInHome = 0; offset = 0; const home = join(base, 'home-' + homeIndex); mkdirSync(home, {mode: 0o700}); ownStore(home); process.env.IRONTRELLIS_HOME = home; };
rotate();
const storeFile = () => storeFileOf(process.env.IRONTRELLIS_HOME);
const newLines = () => {
  if (!existsSync(storeFile())) return [];
  const text = readFileSync(storeFile(), 'utf8');
  const added = text.slice(offset);
  offset = text.length;
  return added.split('\n').filter((l) => l !== '').map((l) => JSON.parse(l));
};

const scan = process.env.REFUSAL_PATHS !== undefined && existsSync(process.env.REFUSAL_PATHS) ? JSON.parse(readFileSync(process.env.REFUSAL_PATHS, 'utf8')) : scanRefusals({root: ROOT});
const {specs} = specsFromSites(scan.sites);
const tables = await tableSpecs();
const surfaces = await loadSurfaces();
const internal = ['Error', 'TypeError'].map((cls) => ({pkg: '(any)', kind: 'internal', cls, classDeclaredIn: null, code: null, reason: null, mayHaveCommitted: null, detailKind: 'computed', text: null, firstSite: '(internal)', sites: 0, source: 'internal', computed: false}));
const errno = ERRNO.map((code) => ({pkg: '(fs)', kind: 'errno', cls: 'Error', classDeclaredIn: null, code, reason: null, mayHaveCommitted: null, detailKind: 'computed', text: null, firstSite: '(errno)', sites: 0, source: 'errno', computed: false}));
const summary = {}, mismatches = [];
const same = (a, b) => (a ?? null) === (b ?? null);
for (const def of SURFACES) {
  if (!OWN.has(def.surface)) continue;
  const tally = summary[def.surface] = {rows: 0, persisted: 0, notPersisted: 0, oneLine: 0, fieldsEqual: 0, effectJudged: 0, effectNotJudged: 0, resultEqual: 0, lineCounts: {}};
  const own = specs.filter((s) => def.packages.includes(s.pkg));
  const seen = new Set(own.map((s) => s.code));
  const fromTables = def.tables.flatMap((k) => tables[k]).filter((s) => !seen.has(s.code) && (seen.add(s.code), true));
  const list = [...own, ...fromTables, ...internal, ...(def.errno ? errno : [])];
  for (const spec of list) {
    const variants = Array.isArray(spec.detailKeys) && spec.detailKeys.some((k) => k !== 'reason') ? ['as-thrown', 'degraded'] : ['as-thrown'];
    const loader = spec.cls === 'GatewayError' && /packed-namespace.ts|pack-format.ts|inspect-index-stream.ts/.test(spec.firstSite ?? '');
    if (loader && (def.surface === 'ops' || def.surface === 'mcp')) variants.push('wrapped');
    for (const variant of variants) for (const operation of def.operations) for (const mode of def.modes) {
      if (variant === 'wrapped' && !['inspect', 'verify', 'tools/call'].includes(operation)) continue;
      if (rowsInHome >= 400) rotate();
      rowsInHome += 1;
      let {error} = await buildError(spec, variant === 'wrapped' ? 'as-thrown' : variant);
      if (variant === 'wrapped') ({error} = await wrapLoader(error, operation));
      let r, resultEqual = null;
      if (def.surface === 'ops') r = await surfaces.ops(error, operation);
      else if (def.surface === 'gateway-start') r = await surfaces.start(error);
      else if (def.surface === 'witness') r = await surfaces.witness(error, operation, mode === 'json');
      else if (def.surface === 'evidence-start') r = await surfaces.evidenceStart(error);
      else if (def.surface === 'mcp') {
        r = await surfaces.mcp(error);
        // The send point: the value built again (as a call site does) and handed to the client by the real server.
        pendingValue = gatewayMod.publicError(error, 'NOT_DISPATCHED');
        const sent = await gatewayClient.callTool({name: tool.name, arguments: {}});
        resultEqual = JSON.stringify(sent.structuredContent) === JSON.stringify(r.obj);
      } else {
        r = await surfaces.evidenceTool(error);
        pendingError = error;
        const sent = await evidenceClient.callTool({name: evidence.TOOL_NAME, arguments: {operationId: 'op-1', resource: fakeTool.resource}});
        resultEqual = JSON.stringify(sent.structuredContent) === JSON.stringify(r.obj);
      }
      const lines = newLines().filter((l) => l.kind === 'refusal' || l.kind === 'fail-open');
      const j = judge(spec, operation, def.surface, r.view);
      const code = def.surface === 'evidence-start' ? (r.obj?.code ?? 'GATEWAY_CONFIGURATION_UNAVAILABLE') : r.view.code;
      // P4: USAGE and the like are never persisted; a client result that is no refusal (COMMITTED_WITH_FINDING: the call IS
      // recorded) leaves no line.
      const refusal = def.surface !== 'mcp' || r.obj?.status === 'REFUSED';
      const persisted = refusal && !records.NOT_PERSISTED.has(code);
      tally.rows += 1;
      if (persisted) tally.persisted += 1; else tally.notPersisted += 1;
      tally.lineCounts[lines.length] = (tally.lineCounts[lines.length] ?? 0) + 1;
      if (resultEqual === true) tally.resultEqual += 1;
      const row = def.surface + (mode === null ? '' : ':' + mode) + ' ' + operation + ' ' + (spec.code ?? '(no code)') + (spec.reason === null ? '' : '{' + spec.reason + '}') + ' ' + variant + ' at ' + spec.firstSite;
      if (resultEqual === false) mismatches.push({row, why: 'the client result differs from the refusal value'});
      if (lines.length !== (persisted ? 1 : 0)) { mismatches.push({row, why: 'lines ' + lines.length + ', expected ' + (persisted ? 1 : 0), code}); continue; }
      if (!persisted) continue;
      tally.oneLine += 1;
      const [line] = lines, body = line.body ?? {};
      const expect = {surface: LINE_SURFACE[def.surface], operation: lineOperation(def.surface, operation), code, errorReason: r.view.errorReason ?? null};
      const got = {surface: line.surface, operation: body.operation, code: body.code, errorReason: body.errorReason ?? null};
      if (!(same(got.surface, expect.surface) && same(got.operation, expect.operation) && same(got.code, expect.code) && same(got.errorReason, expect.errorReason))) { mismatches.push({row, why: 'fields', expect, got}); continue; }
      // A relay command's refusal states its effect in its own field (written: false, "UNKNOWN", true); every other refusal in
      // its text (MR-175), as the harness judges it (d).
      const written = def.surface === 'ops' && operation.startsWith('relay-') ? r.obj?.written : undefined;
      if (written !== undefined) {
        tally.effectJudged += 1;
        const stated = written === true ? 'recorded' : written === 'UNKNOWN' ? 'possible' : 'none';
        if (j.renderedEffect !== null && j.renderedEffect !== stated) tally.relayWrittenDisagrees = (tally.relayWrittenDisagrees ?? 0) + 1;
        if (body.effect !== stated) { mismatches.push({row, why: 'effect ' + body.effect + ', the relay refusal states written ' + JSON.stringify(written)}); continue; }
      } else if (j.d === true) {
        tally.effectJudged += 1;
        if (body.effect !== j.expectedEffect && body.effect !== j.renderedEffect) { mismatches.push({row, why: 'effect ' + body.effect + ', the refusal states ' + j.renderedEffect + ' (expected ' + j.expectedEffect + ')'}); continue; }
      } else tally.effectNotJudged += 1;
      tally.fieldsEqual += 1;
    }
  }
}
await gatewayClient.close();
await evidenceClient.close();
const byWhy = {};
for (const m of mismatches) { const k = m.why.replace(/\d+/g, 'N'); (byWhy[k] ??= []).push(m); }
const sample = Object.fromEntries(Object.entries(byWhy).map(([k, v]) => [k, {count: v.length, first: v.slice(0, 6)}]));
writeFileSync(process.env.F25_WALK_OUT, JSON.stringify({summary, mismatchCount: mismatches.length, byWhy: sample, homes: homeIndex}));
